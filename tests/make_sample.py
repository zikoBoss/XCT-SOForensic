#!/usr/bin/env python3
"""
make_sample.py — build a synthetic ARMv7 ELF shared object used to exercise
soforensic's detectors (it is a *test fixture*, not real malware).

The generated file is structurally valid ELF32/ARM (readelf can read it) and
deliberately carries high-risk traits:
  * RWX PT_LOAD segment, executable PT_GNU_STACK, DT_TEXTREL, DT_RPATH
  * DT_NEEDED libfrida-gadget.so
  * JNI exports + shell/anti-debug/network API imports
  * C2 URL, hard-coded IP, su path, PRIVATE KEY marker in .rodata

Usage: python3 tests/make_sample.py [outdir]
"""

import os
import struct
import sys

# --- helpers ---------------------------------------------------------------

def u32(v):
    return struct.pack("<I", v)


def u16(v):
    return struct.pack("<H", v)


def align(n, a):
    return (n + a - 1) // a * a


VADDR_BASE = 0x1000
PT_LOAD, PT_DYNAMIC, PT_GNU_STACK = 1, 2, 0x6474E551
SHT_NULL, SHT_PROGBITS, SHT_SYMTAB, SHT_STRTAB, SHT_RELA, SHT_HASH = 0, 1, 2, 3, 4, 5
SHT_DYNAMIC, SHT_DYNSYM = 6, 11
SHT_ARM_ATTRIBUTES = 0x70000003
SHF_WRITE, SHF_ALLOC, SHF_EXECINSTR = 1, 2, 4
STB_LOCAL, STB_GLOBAL, STT_NOTYPE, STT_FUNC = 0, 1, 0, 2


def build() -> bytes:
    # ---------------- strings -------------------------------------------
    rodata = b""
    def ro(s: str) -> int:
        nonlocal rodata
        off = len(rodata)
        rodata += s.encode() + b"\x00"
        return off

    payload_strings = [
        "http://c2.evil-example.com/gate.php",
        "https://10.13.37.5:8443/api/beacon",
        "10.13.37.5",
        "/system/bin/su",
        "/proc/self/maps",
        "/proc/self/status",
        "chmod 777 /data/local/tmp/payload",
        "-----BEGIN RSA PRIVATE KEY-----",
        "frida",
        "ptrace",
        "getDeviceId",
        "SmsManager",
        "libjiagu.so",
        "UPX!",
    ]
    for _s in payload_strings:
        ro(_s)

    # ---------------- dynstr / dynsym -----------------------------------
    dynstr = b"\x00"
    def ds(s: str) -> int:
        nonlocal dynstr
        off = len(dynstr)
        dynstr += s.encode() + b"\x00"
        return off

    imported = ["dlopen", "dlsym", "ptrace", "system", "socket", "connect",
                "__system_property_get", "mprotect", "fork"]
    exported = ["JNI_OnLoad", "Java_com_evil_Main_doThing",
                "Java_com_evil_Main_getToken"]
    needed = ["libc.so", "liblog.so", "libdl.so", "libfrida-gadget.so"]
    soname = "libevil.so"
    rpath = "/data/local/tmp"

    sym_names = [""] + imported + exported
    sym_strs = {n: ds(n) for n in sym_names if n}
    shstr = b"\x00"
    def ss(s: str) -> int:
        nonlocal shstr
        off = len(shstr)
        shstr += s.encode() + b"\x00"
        return off

    # ---------------- .text (valid ARM instructions) --------------------
    # push {r4,lr} ; mov r0,#0 ; pop {r4,pc}
    text = b"\x10\x40\x2d\xe9" + b"\x00\x00\xa0\xe3" + b"\x10\x80\xbd\xe8"
    text = text * 8

    # ---------------- .dynamic ------------------------------------------
    dyn_strtab_placeholder = 0
    dyn_symtab_placeholder = 0
    dyn_hash_placeholder = 0

    # ---------------- build sections -------------------------------------
    sections = []  # (name, type, flags, data, link, info, entsize, addralign)
    nul = ("", SHT_NULL, 0, b"", 0, 0, 0, 0)

    # reserve layout: we will place every section at a file offset, and all
    # allocatable sections get vaddr = offset + VADDR_BASE (single RWX LOAD).
    # dynamic content depends on offsets, so compute in two passes.
    def layout(dynamic_data: bytes):
        secs = [nul]
        secs.append((".dynstr", SHT_STRTAB, SHF_ALLOC, dynstr, 0, 0, 0, 1))
        secs.append((".dynsym", SHT_DYNSYM, SHF_ALLOC, dynsym, 1, 1, 16, 4))
        secs.append((".hash", SHT_HASH, SHF_ALLOC, hashdata, 2, 0, 4, 4))
        secs.append((".dynamic", SHT_DYNAMIC, SHF_ALLOC | SHF_WRITE, dynamic_data,
                     1, 0, 8, 4))
        secs.append((".text", SHT_PROGBITS, SHF_ALLOC | SHF_EXECINSTR, text, 0, 0, 0, 4))
        secs.append((".rodata", SHT_PROGBITS, SHF_ALLOC, rodata, 0, 0, 0, 4))
        secs.append((".ARM.attributes", SHT_ARM_ATTRIBUTES, 0, arm_attrs, 0, 0, 0, 1))
        secs.append((".shstrtab", SHT_STRTAB, 0, shstr_final, 0, 0, 0, 1))
        return secs

    # --- symbol table -----------------------------------------------------
    def build_symtab():
        out = b""
        # index 0: null
        out += struct.pack("<IIIBBH", 0, 0, 0, 0, 0, 0)
        for name in imported:
            out += struct.pack("<IIIBBH", sym_strs[name], 0, 0,
                               (STB_GLOBAL << 4) | STT_NOTYPE, 0, 0)
        for i, name in enumerate(exported):
            out += struct.pack("<IIIBBH", sym_strs[name], VADDR_BASE + 0x400 + i * 16,
                               16, (STB_GLOBAL << 4) | STT_FUNC, 0, 5)  # shndx=5 (.text)
        return out

    dynsym = build_symtab()
    nsym = 1 + len(imported) + len(exported)

    # --- hash table (sysv) ------------------------------------------------
    nbucket = 1
    buckets = [0] * nbucket
    chains = [0] * nsym
    def elf_hash(name: str) -> int:
        h = 0
        for ch in name.encode():
            h = (h << 4) + ch
            g = h & 0xF0000000
            if g:
                h ^= g >> 24
            h &= ~g
        return h
    for i, name in enumerate(sym_names):
        if not name:
            continue
        b = elf_hash(name) % nbucket
        chains[i] = buckets[b]
        buckets[b] = i
    hashdata = u32(nbucket) + u32(nsym) + b"".join(u32(b) for b in buckets) + \
        b"".join(u32(c) for c in chains)

    # --- ARM attributes ---------------------------------------------------
    attrs_body = b"\x05" + b"ARM v7\x00" + b"\x06\x0a" + b"\x07A" + b"\x08\x01" + \
                 b"\x09\x02" + b"\x0a\x03"
    sublen = 4 + 4 + len(attrs_body) + len(b"aeabi\x00") + 1
    vendor = b"aeabi\x00"
    arm_attrs = b"A" + u32(4 + len(vendor) + 1 + 4 + len(attrs_body)) + vendor + \
        b"\x01" + u32(5 + len(attrs_body)) + attrs_body

    # --- shstrtab ---------------------------------------------------------
    names = [".dynstr", ".dynsym", ".hash", ".dynamic", ".text", ".rodata",
             ".ARM.attributes", ".shstrtab"]
    name_offs = {n: ss(n) for n in names}
    shstr_final = shstr

    # --- first pass to learn offsets -------------------------------------
    def assign_offsets(secs):
        off = 52 + 3 * 32  # ehdr + program headers
        placed = []
        for i, (nm, typ, flags, data, link, info, ent, al) in enumerate(secs):
            if typ == SHT_NULL:
                placed.append(0)
                continue
            off = align(off, max(al, 1))
            placed.append(off)
            off += len(data)
        return placed, off

    dynamic_strs = {}

    # DT_NEEDED / SONAME / RPATH strings must exist before offsets are fixed
    for extra in needed + [soname, rpath]:
        dynamic_strs[extra] = len(dynstr)
        dynstr += extra.encode() + b"\x00"

    # reserve 13 dynamic entries (same size as the final table) so the layout
    # does not shift between the bootstrap pass and the real pass
    secs0 = layout(b"\x00" * 8 * 13)
    offs, end0 = assign_offsets(secs0)
    shoff = align(end0, 4)

    # offsets of key sections
    o_dynstr, o_dynsym, o_hash, o_dynamic = offs[1], offs[2], offs[3], offs[4]

    def dyn_entries(dyn_off):
        e = []
        e.append((1, ds_offset(needed[0])))
        e.append((1, ds_offset(needed[1])))
        e.append((1, ds_offset(needed[2])))
        e.append((1, ds_offset(needed[3])))
        e.append((14, ds_offset(soname)))
        e.append((15, ds_offset(rpath)))          # DT_RPATH (suspicious)
        e.append((22, 0))                          # DT_TEXTREL (suspicious)
        e.append((4, o_hash + VADDR_BASE))         # DT_HASH
        e.append((5, o_dynstr + VADDR_BASE))       # DT_STRTAB
        e.append((6, o_dynsym + VADDR_BASE))       # DT_SYMTAB
        e.append((10, len(dynstr)))                # DT_STRSZ
        e.append((11, 16))                         # DT_SYMENT
        e.append((0, 0))                           # DT_NULL
        return b"".join(struct.pack("<iI", t, v) for t, v in e)

    _dyn_offsets = {}

    def ds_offset(name: str) -> int:
        # stable index of the string in .dynstr
        return sym_strs.get(name) or dynamic_strs[name]

    boostrap_dyn = b"\x00" * 8 * 13
    secs1 = layout(boostrap_dyn)
    offs1, end1 = assign_offsets(secs1)
    o_dynamic = offs1[4]
    dyn_data = dyn_entries(o_dynamic)
    secs2 = layout(dyn_data)
    offs2, end2 = assign_offsets(secs2)
    assert offs2 == offs1, "layout changed between passes"
    shoff = align(end2, 4)

    # --- section headers --------------------------------------------------
    def shdr(name_off, typ, flags, addr, off, size, link, info, al, ent):
        return struct.pack("<IIIIIIIIII", name_off, typ, flags, addr, off,
                           size, link, info, al, ent)

    headers = b""
    shnum = len(secs2)
    for i, (nm, typ, flags, data, link, info, ent, al) in enumerate(secs2):
        if typ == SHT_NULL:
            headers += shdr(0, 0, 0, 0, 0, 0, 0, 0, 0, 0)
            continue
        addr = VADDR_BASE + offs2[i] if flags & SHF_ALLOC else 0
        headers += shdr(name_offs[nm], typ, flags, addr, offs2[i], len(data),
                        link, info, al, ent)
    shstrndx = len(secs2) - 1

    # --- program headers --------------------------------------------------
    total_size = end2
    phdrs = b""
    # one RWX LOAD covering the whole file  (deliberately bad)
    phdrs += struct.pack("<IIIIIIII", PT_LOAD, 0, VADDR_BASE, VADDR_BASE,
                         total_size, total_size, 7, 0x1000)
    phdrs += struct.pack("<IIIIIIII", PT_DYNAMIC, o_dynamic, VADDR_BASE + o_dynamic,
                         VADDR_BASE + o_dynamic, len(dyn_data), len(dyn_data), 6, 4)
    phdrs += struct.pack("<IIIIIIII", PT_GNU_STACK, 0, 0, 0, 0, 0, 7, 16)  # RWE stack

    # --- ELF header -------------------------------------------------------
    ident = b"\x7fELF" + bytes([1, 1, 1, 0]) + b"\x00" * 8
    ehdr = ident + struct.pack("<HHIIIIIHHHHHH",
                               3,          # ET_DYN
                               40,         # EM_ARM
                               1,          # EV_CURRENT
                               0,          # e_entry
                               52,         # e_phoff
                               shoff,      # e_shoff
                               0x5000400,  # EABI5 | hard-float
                               52, 32, 3,
                               40, shnum, shstrndx)

    # --- assemble ---------------------------------------------------------
    buf = bytearray()
    buf += ehdr + phdrs
    for i, (nm, typ, flags, data, link, info, ent, al) in enumerate(secs2):
        if typ == SHT_NULL:
            continue
        if len(buf) < offs2[i]:
            buf += b"\x00" * (offs2[i] - len(buf))
        buf += data
    if len(buf) < shoff:
        buf += b"\x00" * (shoff - len(buf))
    buf += headers
    return bytes(buf)


if __name__ == "__main__":
    outdir = sys.argv[1] if len(sys.argv) > 1 else os.path.join(
        os.path.dirname(os.path.abspath(__file__)), "samples")
    os.makedirs(outdir, exist_ok=True)
    path = os.path.join(outdir, "libevil-armv7.so")
    blob = build()
    with open(path, "wb") as fh:
        fh.write(blob)
    print("wrote %s (%d bytes)" % (path, len(blob)))
