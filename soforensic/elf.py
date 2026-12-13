"""
elf.py — minimal, dependency-free ELF reader.

Designed for forensic triage of Android native libraries (lib*.so, arm / arm64 /
x86), but works on any ELF32/ELF64 object, little or big endian.

The parser is deliberately *defensive*: a malformed file never raises an
unhandled exception, it records an anomaly and keeps going. That is exactly what
you want when the input is potentially hostile or intentionally corrupted.
"""

from __future__ import annotations

import struct

# ----------------------------------------------------------------------------
# constants
# ----------------------------------------------------------------------------

ELF_MAGIC = b"\x7fELF"

ELFCLASSNONE, ELFCLASS32, ELFCLASS64 = 0, 1, 2
ELFDATANONE, ELFDATA2LSB, ELFDATA2MSB = 0, 1, 2

ET = {
    0: "NONE", 1: "REL", 2: "EXEC", 3: "DYN", 4: "CORE",
    0xFE00: "LOOS", 0xFEFF: "HIOS", 0xFF00: "LOPROC", 0xFFFF: "HIPROC",
}

EM = {
    0: "NONE", 2: "SPARC", 3: "386", 4: "M68K", 8: "MIPS", 20: "PPC",
    21: "PPC64", 22: "S390", 40: "ARM", 42: "SH", 50: "IA64", 62: "X86_64",
    183: "AARCH64", 243: "RISCV",
}

EM_ARM = 40
EM_AARCH64 = 183

SHT = {
    0: "NULL", 1: "PROGBITS", 2: "SYMTAB", 3: "STRTAB", 4: "RELA",
    5: "HASH", 6: "DYNAMIC", 7: "NOTE", 8: "NOBITS", 9: "REL",
    10: "SHLIB", 11: "DYNSYM", 14: "INIT_ARRAY", 15: "FINI_ARRAY",
    16: "PREINIT_ARRAY", 17: "GROUP", 18: "SYMTAB_SHNDX",
    0x6FFFFFF5: "GNU_ATTRIBUTES", 0x6FFFFFF6: "GNU_HASH",
    0x6FFFFFF7: "GNU_LIBLIST", 0x6FFFFFF8: "CHECKSUM",
    0x6FFFFFFD: "GNU_VERDEF", 0x6FFFFFFE: "GNU_VERNEED",
    0x6FFFFFFF: "GNU_VERSYM", 0x70000001: "ARM_EXIDX",
    0x70000002: "ARM_PREEMPTMAP", 0x70000003: "ARM_ATTRIBUTES",
    0x70000004: "ARM_DEBUGOVERLAY", 0x70000005: "ARM_OVERLAYSECTION",
    0x70000006: "ARM_DEBUGOVERLAY2",
}

SHF_WRITE = 0x1
SHF_ALLOC = 0x2
SHF_EXECINSTR = 0x4
SHF_MERGE = 0x10
SHF_STRINGS = 0x20
SHF_INFO_LINK = 0x40
SHF_LINK_ORDER = 0x80
SHF_OS_NONCONFORMING = 0x100
SHF_GROUP = 0x200
SHF_TLS = 0x400
SHF_COMPRESSED = 0x800

PT = {
    0: "NULL", 1: "LOAD", 2: "DYNAMIC", 3: "INTERP", 4: "NOTE",
    5: "SHLIB", 6: "PHDR", 7: "TLS",
    0x6474E550: "GNU_EH_FRAME", 0x6474E551: "GNU_STACK",
    0x6474E552: "GNU_RELRO", 0x6474E553: "GNU_PROPERTY",
}
PT_LOAD = 1
PT_DYNAMIC = 2
PT_GNU_STACK = 0x6474E551
PT_GNU_RELRO = 0x6474E552

PF_X, PF_W, PF_R = 0x1, 0x2, 0x4

DT = {
    0: "DT_NULL", 1: "DT_NEEDED", 2: "DT_PLTRELSZ", 3: "DT_PLTGOT",
    4: "DT_HASH", 5: "DT_STRTAB", 6: "DT_SYMTAB", 7: "DT_RELA",
    8: "DT_RELASZ", 9: "DT_RELAENT", 10: "DT_STRSZ", 11: "DT_SYMENT",
    12: "DT_INIT", 13: "DT_FINI", 14: "DT_SONAME", 15: "DT_RPATH",
    16: "DT_SYMBOLIC", 17: "DT_REL", 18: "DT_RELSZ", 19: "DT_RELENT",
    20: "DT_PLTREL", 21: "DT_DEBUG", 22: "DT_TEXTREL", 23: "DT_JMPREL",
    24: "DT_BIND_NOW", 25: "DT_INIT_ARRAY", 26: "DT_FINI_ARRAY",
    27: "DT_INIT_ARRAYSZ", 28: "DT_FINI_ARRAYSZ", 29: "DT_RUNPATH",
    30: "DT_FLAGS", 32: "DT_PREINIT_ARRAY", 33: "DT_PREINIT_ARRAYSZ",
    34: "DT_SYMTAB_SHNDX", 35: "DT_RELRSZ", 36: "DT_RELR", 37: "DT_RELRENT",
    0x6FFFFEF5: "DT_GNU_HASH", 0x6FFFFFF0: "DT_VERSYM",
    0x6FFFFFF9: "DT_RELACOUNT", 0x6FFFFFFA: "DT_RELCOUNT",
    0x6FFFFFFB: "DT_FLAGS_1", 0x6FFFFFFC: "DT_VERDEF",
    0x6FFFFFFD: "DT_VERDEFNUM", 0x6FFFFFFE: "DT_VERNEED",
    0x6FFFFFFF: "DT_VERNEEDNUM",
}

DF_1_NOW = 0x00000001
DF_1_PIE = 0x08000000

STT = {
    0: "NOTYPE", 1: "OBJECT", 2: "FUNC", 3: "SECTION", 4: "FILE",
    5: "COMMON", 6: "TLS", 10: "GNU_IFUNC",
}
STB = {0: "LOCAL", 1: "GLOBAL", 2: "WEAK", 10: "GNU_UNIQUE"}

VER_NDX_LOCAL = 0
VER_NDX_GLOBAL = 1

ARM_CPU_ARCH = {
    0: "Pre-v4", 1: "ARMv4", 2: "ARMv4T", 3: "ARMv5T", 4: "ARMv5TE",
    5: "ARMv5TEJ", 6: "ARMv6", 7: "ARMv6KZ", 8: "ARMv6T2", 9: "ARMv6K",
    10: "ARMv7", 11: "ARMv6-M", 12: "ARMv6S-M", 13: "ARMv7E-M",
    14: "ARMv8", 15: "ARMv8-R", 16: "ARMv8-M.baseline",
    17: "ARMv8-M.mainline", 18: "ARMv8.1-A", 19: "ARMv8.2-A",
    20: "ARMv8.3-A", 21: "ARMv8.1-M.mainline", 22: "ARMv9-A",
}

ARM_FP_ARCH = {
    0: "none", 1: "VFPv1", 2: "VFPv2", 3: "VFPv3", 4: "VFPv3-D16",
    5: "VFPv4", 6: "VFPv4-D16", 7: "FPv5 (ARMv8)", 8: "FPv5-D16 (ARMv8)",
}

ARM_ISA_USE = {0: "none", 1: "ARM", 2: "Thumb", 3: "ARM+Thumb"}
ARM_THUMB_USE = {0: "none", 1: "Thumb-1", 2: "Thumb-2", 3: "Thumb-1+Thumb-2"}

# relocation type names (ARM 32-bit)
R_ARM = {
    0: "R_ARM_NONE", 2: "R_ARM_ABS32", 3: "R_ARM_REL32", 10: "R_ARM_THM_CALL",
    17: "R_ARM_TLS_DTPMOD32", 18: "R_ARM_TLS_DTPOFF32", 19: "R_ARM_TLS_TPOFF32",
    20: "R_ARM_COPY", 21: "R_ARM_GLOB_DAT", 22: "R_ARM_JUMP_SLOT",
    23: "R_ARM_RELATIVE", 24: "R_ARM_GOTOFF32", 25: "R_ARM_BASE_PREL",
    26: "R_ARM_GOT_BREL", 27: "R_ARM_PLT32", 28: "R_ARM_CALL",
    29: "R_ARM_JUMP24", 30: "R_ARM_THM_JUMP24", 31: "R_ARM_BASE_ABS",
    38: "R_ARM_TARGET1", 39: "R_ARM_V4BX", 40: "R_ARM_TARGET2",
    41: "R_ARM_PREL31", 42: "R_ARM_MOVW_ABS_NC", 43: "R_ARM_MOVT_ABS",
    44: "R_ARM_MOVW_PREL_NC", 45: "R_ARM_MOVT_PREL", 46: "R_ARM_THM_MOVW_ABS_NC",
    47: "R_ARM_THM_MOVT_ABS", 48: "R_ARM_THM_MOVW_PREL_NC",
    49: "R_ARM_THM_MOVT_PREL", 50: "R_ARM_THM_JUMP19", 51: "R_ARM_THM_JUMP6",
    52: "R_ARM_THM_ALU_PREL_11_0", 53: "R_ARM_THM_PC12",
    54: "R_ARM_ABS32_NOI", 55: "R_ARM_REL32_NOI", 57: "R_ARM_ALU_PC_G0_NC",
    58: "R_ARM_ALU_PC_G0", 59: "R_ARM_ALU_PC_G1_NC", 60: "R_ARM_ALU_PC_G1",
    61: "R_ARM_ALU_PC_G2", 62: "R_ARM_LDR_PC_G0", 63: "R_ARM_LDR_PC_G1",
    64: "R_ARM_LDR_PC_G2", 65: "R_ARM_LDRS_PC_G0", 66: "R_ARM_LDRS_PC_G1",
    67: "R_ARM_LDRS_PC_G2", 68: "R_ARM_LDC_PC_G0", 69: "R_ARM_LDC_PC_G1",
    70: "R_ARM_LDC_PC_G2", 71: "R_ARM_ALU_SB_G0_NC", 72: "R_ARM_ALU_SB_G0",
    73: "R_ARM_ALU_SB_G1_NC", 74: "R_ARM_ALU_SB_G1", 75: "R_ARM_ALU_SB_G2",
    76: "R_ARM_LDR_SB_G0", 77: "R_ARM_LDR_SB_G1", 78: "R_ARM_LDR_SB_G2",
    79: "R_ARM_LDRS_SB_G0", 80: "R_ARM_LDRS_SB_G1", 81: "R_ARM_LDRS_SB_G2",
    82: "R_ARM_LDC_SB_G0", 83: "R_ARM_LDC_SB_G1", 84: "R_ARM_LDC_SB_G2",
    85: "R_ARM_MOVW_BREL_NC", 86: "R_ARM_MOVT_BREL", 87: "R_ARM_MOVW_BREL",
    88: "R_ARM_THM_MOVW_BREL_NC", 89: "R_ARM_THM_MOVT_BREL",
    90: "R_ARM_THM_MOVW_BREL", 92: "R_ARM_TLS_GOTDESC",
    93: "R_ARM_TLS_CALL", 94: "R_ARM_TLS_DESCSEQ", 95: "R_ARM_THM_TLS_CALL",
    96: "R_ARM_PLT32_ABS", 97: "R_ARM_GOT_ABS", 98: "R_ARM_GOT_PREL",
    99: "R_ARM_GOT_BREL12", 100: "R_ARM_GOTOFF12", 101: "R_ARM_GOTRELAX",
    102: "R_ARM_GNU_VTENTRY", 103: "R_ARM_GNU_VTINHERIT",
    104: "R_ARM_THM_JUMP11", 105: "R_ARM_THM_JUMP8",
    106: "R_ARM_TLS_GD32", 107: "R_ARM_TLS_LDM32", 108: "R_ARM_TLS_LDO32",
    109: "R_ARM_TLS_IE32", 110: "R_ARM_TLS_LE32", 111: "R_ARM_TLS_LDO12",
    112: "R_ARM_TLS_LE12", 113: "R_ARM_TLS_IE12GP",
    114: "R_ARM_PRIVATE_0", 128: "R_ARM_IRELATIVE",
}

NT_GNU_BUILD_ID = 3


class ELFError(Exception):
    pass


# ----------------------------------------------------------------------------
# helpers
# ----------------------------------------------------------------------------

def cstr(buf: bytes, off: int, limit: int | None = None) -> str:
    """Read a NUL-terminated string, tolerating a missing terminator."""
    if off < 0 or off >= len(buf):
        return ""
    end = len(buf) if limit is None else min(len(buf), off + limit)
    nul = buf.find(b"\x00", off, end)
    if nul < 0:
        nul = end
    return buf[off:nul].decode("utf-8", "replace")


def uleb128(buf: bytes, off: int) -> tuple[int, int]:
    """Decode an unsigned LEB128 integer; returns (value, new_offset)."""
    result = 0
    shift = 0
    while off < len(buf) and shift < 70:
        b = buf[off]
        off += 1
        result |= (b & 0x7F) << shift
        if not (b & 0x80):
            break
        shift += 7
    return result, off


# ----------------------------------------------------------------------------
# data holders
# ----------------------------------------------------------------------------

class Section:
    __slots__ = ("index", "name", "name_off", "type", "flags", "addr",
                 "offset", "size", "link", "info", "addralign", "entsize",
                 "_data", "elf")

    def __init__(self, elf: "ELF", index: int, raw: tuple):
        self.elf = elf
        self.index = index
        (self.name_off, self.type, self.flags, self.addr, self.offset,
         self.size, self.link, self.info, self.addralign, self.entsize) = raw
        self.name = ""
        self._data = None

    # -- convenience -------------------------------------------------------
    @property
    def data(self) -> bytes:
        if self._data is None:
            if self.type == 8 or self.name == ".bss":
                self._data = b""
            else:
                self._data = self.elf.read_at(self.offset, self.size, self.name)
        return self._data

    @property
    def type_name(self) -> str:
        if self.type in SHT:
            return SHT[self.type]
        if 0x60000000 <= self.type <= 0x6FFFFFFF:
            return "OSSPEC(%#x)" % self.type
        if 0x70000000 <= self.type <= 0x7FFFFFFF:
            return "PROC(%#x)" % self.type
        return "%#x" % self.type

    @property
    def perms(self) -> str:
        p = ""
        p += "R" if self.flags & SHF_ALLOC else " "          # allocated
        p += "W" if self.flags & SHF_WRITE else " "
        p += "X" if self.flags & SHF_EXECINSTR else " "
        return p

    @property
    def is_exec(self) -> bool:
        return bool(self.flags & SHF_EXECINSTR)

    @property
    def is_write(self) -> bool:
        return bool(self.flags & SHF_WRITE)

    def __repr__(self) -> str:
        return "<Section %s %#x size=%d>" % (self.name, self.type, self.size)


class Segment:
    __slots__ = ("index", "type", "flags", "offset", "vaddr", "paddr",
                 "filesz", "memsz", "align")

    def __init__(self, index: int, raw: tuple):
        self.index = index
        (self.type, self.flags, self.offset, self.vaddr, self.paddr,
         self.filesz, self.memsz, self.align) = raw

    @property
    def type_name(self) -> str:
        return PT.get(self.type, "%#x" % self.type)

    @property
    def perms(self) -> str:
        return ("R" if self.flags & PF_R else " ") + \
               ("W" if self.flags & PF_W else " ") + \
               ("X" if self.flags & PF_X else " ")

    @property
    def end(self) -> int:
        return self.offset + self.filesz

    def __repr__(self) -> str:
        return "<Segment %s %s %#x+%#x>" % (self.type_name, self.perms,
                                            self.offset, self.filesz)


class Symbol:
    __slots__ = ("name", "value", "size", "bind", "type", "other", "shndx",
                 "index", "version", "version_lib", "hidden")

    def __init__(self, name, value, size, bind, stype, other, shndx, index):
        self.name = name
        self.value = value
        self.size = size
        self.bind = bind
        self.type = stype
        self.other = other
        self.shndx = shndx
        self.index = index
        self.version = None
        self.version_lib = None
        self.hidden = False

    @property
    def bind_name(self) -> str:
        return STB.get(self.bind, str(self.bind))

    @property
    def type_name(self) -> str:
        return STT.get(self.type, str(self.type))

    def __repr__(self) -> str:
        return "<Symbol %s %s>" % (self.type_name, self.name)


# ----------------------------------------------------------------------------
# main object
# ----------------------------------------------------------------------------

class ELF:
    """Parse one ELF image held in memory (bytes)."""

    def __init__(self, data: bytes, path: str = "<memory>", max_size: int = 512 * 1024 * 1024):
        self.path = path
        self.warnings: list[str] = []
        self.data = data
        self.size = len(data)
        if self.size < 16 or data[:4] != ELF_MAGIC:
            raise ELFError("not an ELF file (bad magic)")
        if self.size > max_size:
            raise ELFError("file too large for in-memory analysis")

        self._parse_ident()
        self._parse_header()
        self._parse_sections()
        self._parse_segments()
        self._resolve_section_names()
        self._parse_dynamic()
        self._parse_symbols()
        self._parse_versions()
        self._parse_notes()
        self._parse_arm_attributes()
        self._parse_relocations()

    # -- low level ---------------------------------------------------------
    def read_at(self, off: int, size: int, what: str = "") -> bytes:
        if off < 0 or size < 0:
            self.warnings.append("negative read %s" % what)
            return b""
        if off + size > self.size:
            self.warnings.append("read out of bounds: %s off=%#x size=%#x" %
                                 (what, off, size))
            return self.data[off:self.size]
        return self.data[off:off + size]

    def _unpack(self, fmt: str, off: int, what: str):
        sz = struct.calcsize(fmt)
        chunk = self.read_at(off, sz, what)
        if len(chunk) != sz:
            raise ELFError("truncated %s at %#x" % (what, off))
        return struct.unpack(self.endian + fmt, chunk)

    # -- ident / header ----------------------------------------------------
    def _parse_ident(self):
        ident = self.data[:16]
        self.ei_class = ident[4]
        self.ei_data = ident[5]
        self.ei_version = ident[6]
        self.ei_osabi = ident[7]
        self.ei_abiversion = ident[8]
        if self.ei_class not in (ELFCLASS32, ELFCLASS64):
            raise ELFError("bad EI_CLASS %d" % self.ei_class)
        if self.ei_data not in (ELFDATA2LSB, ELFDATA2MSB):
            raise ELFError("bad EI_DATA %d" % self.ei_data)
        self.bits = 32 if self.ei_class == ELFCLASS32 else 64
        self.endian = "<" if self.ei_data == ELFDATA2LSB else ">"
        self.endian_name = "little" if self.endian == "<" else "big"

    def _parse_header(self):
        if self.bits == 32:
            fmt = "HHIIIIIHHHHHH"
        else:
            fmt = "HHIQQQIHHHHHH"
        (self.type, self.machine, self.version, self.entry, self.phoff,
         self.shoff, self.flags, self.ehsize, self.phentsize, self.phnum,
         self.shentsize, self.shnum, self.shstrndx) = self._unpack(fmt, 16, "ehdr")

        # extended numbering
        if self.shnum == 0 and self.shoff:
            try:
                raw = self._unpack("IIIIIIIIII" if self.bits == 32 else "IIQQQQIIQQ",
                                   self.shoff, "shdr0")
                self.shnum = raw[5]
            except ELFError:
                pass
        if self.phnum == 0xFFFF:
            try:
                fmt2 = "IIIIIIII" if self.bits == 32 else "IIQQQQQQ"
                self.phnum = self._unpack(fmt2, self.phoff, "phdr0")[5]
            except ELFError:
                self.phnum = 0

    def _parse_sections(self):
        self.sections: list[Section] = []
        if not self.shoff or not self.shnum:
            self.warnings.append("no section header table")
            return
        shfmt = "IIIIIIIIII" if self.bits == 32 else "IIQQQQIIQQ"
        shsz = struct.calcsize(shfmt)
        self.shentsize = self.shentsize or shsz
        if self.shoff + shsz * self.shnum > self.size:
            self.warnings.append("section header table reaches past EOF; truncating list")
        n = min(self.shnum, (self.size - self.shoff) // max(1, self.shentsize))
        for i in range(n):
            off = self.shoff + i * self.shentsize
            if off + shsz > self.size:
                self.warnings.append("section %d header truncated" % i)
                break
            raw = struct.unpack(self.endian + shfmt, self.data[off:off + shsz])
            self.sections.append(Section(self, i, raw))

    def _parse_segments(self):
        self.segments: list[Segment] = []
        if not self.phoff or not self.phnum:
            self.warnings.append("no program header table")
            return
        phfmt = "IIIIIIII" if self.bits == 32 else "IIQQQQQQ"
        phsz = struct.calcsize(phfmt)
        self.phentsize = self.phentsize or phsz
        for i in range(min(self.phnum, 4096)):
            off = self.phoff + i * self.phentsize
            if off + phsz > self.size:
                self.warnings.append("program header %d truncated" % i)
                break
            if self.bits == 32:
                (p_type, p_offset, p_vaddr, p_paddr, p_filesz, p_memsz,
                 p_flags, p_align) = struct.unpack(self.endian + phfmt,
                                                   self.data[off:off + phsz])
            else:
                (p_type, p_flags, p_offset, p_vaddr, p_paddr, p_filesz,
                 p_memsz, p_align) = struct.unpack(self.endian + phfmt,
                                                   self.data[off:off + phsz])
            self.segments.append(Segment(i, (p_type, p_flags, p_offset, p_vaddr,
                                             p_paddr, p_filesz, p_memsz, p_align)))

    def _resolve_section_names(self):
        if not self.sections:
            return
        shstr = b""
        if 0 <= self.shstrndx < len(self.sections):
            s = self.sections[self.shstrndx]
            shstr = self.read_at(s.offset, s.size, ".shstrtab")
        for sec in self.sections:
            sec.name = cstr(shstr, sec.name_off) if shstr else ""

    # -- dynamic -----------------------------------------------------------
    def _parse_dynamic(self):
        self.dynamic: list[tuple[int, int]] = []
        sec = self.section_by_name(".dynamic")
        if sec is None:
            for seg in self.segments:
                if seg.type == PT_DYNAMIC:
                    sec = Section(self, -1, (0, 6, 0, seg.vaddr, seg.offset,
                                             seg.filesz, 0, 0, 0, 0))
                    sec.name = "<PT_DYNAMIC>"
                    break
        if sec is None:
            return
        data = self.read_at(sec.offset, sec.size, ".dynamic")
        ent = struct.calcsize(self.endian + ("iI" if self.bits == 32 else "qQ"))
        for off in range(0, len(data) - ent + 1, ent):
            tag, val = struct.unpack(self.endian + ("iI" if self.bits == 32 else "qQ"),
                                     data[off:off + ent])
            self.dynamic.append((tag, val))
            if tag == 0:  # DT_NULL terminates
                break

    def dyn(self, tag: int) -> list[int]:
        return [v for t, v in self.dynamic if t == tag]

    def dyn_one(self, tag: int, default: int = 0) -> int:
        vals = self.dyn(tag)
        return vals[0] if vals else default

    def has_dyn(self, tag: int) -> bool:
        return any(t == tag for t, _ in self.dynamic)

    # -- symbols -----------------------------------------------------------
    def _parse_symbols(self):
        self.dynsym: list[Symbol] = []
        self.symtab: list[Symbol] = []
        self.dynstr: bytes = b""
        for sec in self.sections:
            if sec.type == 11:  # SHT_DYNSYM
                if 0 <= sec.link < len(self.sections):
                    st = self.sections[sec.link]
                    self.dynstr = self.read_at(st.offset, st.size, ".dynstr")
                self.dynsym = self._read_symbols(sec, self.dynstr)
            elif sec.type == 2:  # SHT_SYMTAB
                st = self.sections[sec.link] if 0 <= sec.link < len(self.sections) else None
                strtab = self.read_at(st.offset, st.size, ".strtab") if st else b""
                self.symtab = self._read_symbols(sec, strtab)
        if not self.dynsym and self.dynamic:
            # stripped section headers: rebuild from PT_DYNAMIC
            self.dynsym = self._read_dynsym_from_dynamic()

    def _read_symbols(self, sec: Section, strtab: bytes) -> list[Symbol]:
        out: list[Symbol] = []
        data = self.read_at(sec.offset, sec.size, sec.name or "symtab")
        if self.bits == 32:
            fmt, ent = "IIIBBH", 16
        else:
            fmt, ent = "IBBHQQ", 24
        ent = sec.entsize or ent
        if ent <= 0:
            return out
        for i, off in enumerate(range(0, len(data) - ent + 1, ent)):
            if self.bits == 32:
                st_name, st_value, st_size, st_info, st_other, st_shndx = struct.unpack(
                    self.endian + fmt, data[off:off + ent])
            else:
                st_name, st_info, st_other, st_shndx, st_value, st_size = struct.unpack(
                    self.endian + fmt, data[off:off + ent])
            sym = Symbol(cstr(strtab, st_name), st_value, st_size,
                         st_info >> 4, st_info & 0xF, st_other, st_shndx, i)
            sym.hidden = bool(st_other & 0x3)
            out.append(sym)
        return out

    def _read_dynsym_from_dynamic(self) -> list[Symbol]:
        out: list[Symbol] = []
        symtab_v = self.dyn_one(6)
        strtab_v = self.dyn_one(5)
        strsz = self.dyn_one(10)
        syment = self.dyn_one(11) or (16 if self.bits == 32 else 24)
        # how many symbols? prefer DT_HASH nchain, else GNU_HASH walk, else bound
        count = 0
        hash_v = self.dyn_one(4)
        if hash_v:
            off = self.vaddr_to_offset(hash_v)
            raw = self.read_at(off, 8, "dt_hash")
            if len(raw) == 8:
                _, count = struct.unpack(self.endian + "II", raw)
        if not count:
            count = self._gnu_hash_count(self.dyn_one(0x6FFFFEF5))
        if not count:
            return out
        sym_off = self.vaddr_to_offset(symtab_v)
        str_off = self.vaddr_to_offset(strtab_v)
        strtab = self.read_at(str_off, strsz or 0, ".dynstr")
        if not syment:
            return out
        for i in range(min(count, 200000)):
            off = sym_off + i * syment
            raw = self.read_at(off, syment, "dynsym")
            if len(raw) < syment:
                break
            if self.bits == 32:
                st_name, st_value, st_size, st_info, st_other, st_shndx = struct.unpack(
                    self.endian + "IIIBBH", raw)
            else:
                st_name, st_info, st_other, st_shndx, st_value, st_size = struct.unpack(
                    self.endian + "IBBHQQ", raw)
            sym = Symbol(cstr(strtab, st_name), st_value, st_size,
                         st_info >> 4, st_info & 0xF, st_other, st_shndx, i)
            sym.hidden = bool(st_other & 0x3)
            out.append(sym)
        return out

    def _gnu_hash_count(self, vaddr: int) -> int:
        if not vaddr:
            return 0
        off = self.vaddr_to_offset(vaddr)
        hdr = self.read_at(off, 16, "gnu_hash")
        if len(hdr) < 16:
            return 0
        nbuckets, symoffset, bloom_size, bloom_shift = struct.unpack(
            self.endian + "IIII", hdr)
        if nbuckets > 1_000_000 or bloom_size > 1_000_000:
            return 0
        # highest chain index tells us the symbol count
        chains_off = off + 16 + bloom_size * (8 if self.bits == 64 else 4) + nbuckets * 4
        last = 0
        for i in range(min(nbuckets, 100000)):
            raw = self.read_at(off + 16 + bloom_size * (8 if self.bits == 64 else 4) + i * 4, 4, "bucket")
            if len(raw) < 4:
                break
            b = struct.unpack(self.endian + "I", raw)[0]
            last = max(last, b)
        if last < symoffset:
            return symoffset
        idx = last - symoffset
        for i in range(200000):
            raw = self.read_at(chains_off + (idx + i) * 4, 4, "chain")
            if len(raw) < 4:
                return idx + i
            v = struct.unpack(self.endian + "I", raw)[0]
            if v & 1:
                return idx + i + 1
        return idx

    # -- symbol versioning -------------------------------------------------
    def _parse_versions(self):
        self.version_map: dict[int, tuple[str, str]] = {}  # idx -> (lib, version)
        secs = {s.name: s for s in self.sections}
        versym = secs.get(".gnu.version")
        verneed = secs.get(".gnu.version_r")
        if not versym or not verneed:
            return
        vdata = self.read_at(versym.offset, versym.size, ".gnu.version")
        ndata = self.read_at(verneed.offset, verneed.size, ".gnu.version_r")
        strtab = b""
        if 0 <= verneed.link < len(self.sections):
            st = self.sections[verneed.link]
            strtab = self.read_at(st.offset, st.size, ".dynstr")
        idx = 2  # 0 = local, 1 = global
        off = 0
        guard = 0
        while off + 16 <= len(ndata) and guard < 1024:
            guard += 1
            vn_version, vn_cnt, vn_file, vn_aux, vn_next = struct.unpack(
                self.endian + "HHIII", ndata[off:off + 16])
            lib = cstr(strtab, vn_file)
            aoff = off + vn_aux
            for _ in range(vn_cnt):
                if aoff + 16 > len(ndata):
                    break
                vna_hash, vna_flags, vna_other, vna_name, vna_next = struct.unpack(
                    self.endian + "IHHII", ndata[aoff:aoff + 16])
                self.version_map[idx] = (lib, cstr(strtab, vna_name))
                idx += 1
                if not vna_next:
                    break
                aoff += vna_next
            if not vn_next:
                break
            off += vn_next
        # attach to dynsyms
        for i, sym in enumerate(self.dynsym):
            if i * 2 + 2 > len(vdata):
                break
            v = struct.unpack(self.endian + "H", vdata[i * 2:i * 2 + 2])[0]
            hidden = bool(v & 0x8000)
            vi = v & 0x7FFF
            if vi >= 2 and vi in self.version_map:
                sym.version_lib, sym.version = self.version_map[vi]
                sym.hidden = sym.hidden or hidden

    # -- notes -------------------------------------------------------------
    def _parse_notes(self):
        self.notes: list[dict] = []
        self.build_id = ""
        self.android_api = None
        for sec in self.sections:
            if sec.type != 7:  # SHT_NOTE
                continue
            data = self.read_at(sec.offset, sec.size, sec.name)
            off = 0
            guard = 0
            while off + 12 <= len(data) and guard < 256:
                guard += 1
                namesz, descsz, ntype = struct.unpack(self.endian + "III", data[off:off + 12])
                off += 12
                if namesz > 4096 or descsz > 65536:
                    break
                name = data[off:off + namesz].rstrip(b"\x00").decode("utf-8", "replace")
                off += (namesz + 3) & ~3
                desc = data[off:off + descsz]
                off += (descsz + 3) & ~3
                self.notes.append({"section": sec.name, "name": name,
                                   "type": ntype, "desc": desc})
                if name == "GNU" and ntype == NT_GNU_BUILD_ID:
                    self.build_id = desc.hex()
                elif name == "Android" and ntype == 1 and len(desc) >= 4:
                    self.android_api = struct.unpack(self.endian + "I", desc[:4])[0]
                if not descsz and not namesz:
                    break

    # -- ARM EABI attributes ----------------------------------------------
    def _parse_arm_attributes(self):
        self.arm_attributes: dict[str, object] = {}
        sec = None
        for s in self.sections:
            if s.name in (".ARM.attributes", ".ARM.ATTRIBUTES") or s.type == 0x70000003:
                sec = s
                break
        if sec is None:
            return
        data = self.read_at(sec.offset, sec.size, ".ARM.attributes")
        if not data or data[:1] != b"A":
            return
        off = 1
        guard = 0
        # ARM EABI attributes: a sequence of vendor sub-sections, each made of
        #   uint32 length (self-inclusive), NTBS vendor name,
        #   then records of: ULEB128 tag, uint32 length, payload.
        while off + 4 <= len(data) and guard < 32:
            guard += 1
            sub_start = off
            sub_len = struct.unpack(self.endian + "I", data[off:off + 4])[0]
            off += 4
            if sub_len < 5:
                break
            sub_end = min(len(data), sub_start + sub_len)
            vendor = cstr(data, off, 64)
            off += len(vendor) + 1
            self.arm_attributes["vendor"] = vendor
            section_scopes = 0
            while off + 5 <= sub_end:
                tag, off = uleb128(data, off)
                length = struct.unpack(self.endian + "I", data[off:off + 4])[0]
                off += 4
                # ARM ABI: length covers the tag byte, this length field and
                # the payload, i.e. payload = length - 5.
                payload = max(0, length - 5)
                if payload > len(data) - off:
                    payload = len(data) - off
                body = data[off:off + payload]
                off += payload
                if tag == 1:  # Tag_File -> whole-object attributes
                    try:
                        self._parse_arm_file_attrs(body)
                    except Exception:
                        pass
                else:
                    section_scopes += 1
            if section_scopes:
                self.arm_attributes["section_scopes"] = section_scopes
            off = sub_end

    def _parse_arm_file_attrs(self, body: bytes):
        off = 0
        guard = 0
        while off < len(body) and guard < 64:
            guard += 1
            tag, off = uleb128(body, off)
            if tag in (4, 5):  # CPU_raw_name / CPU_name -> NTBS
                end = body.find(b"\x00", off)
                if end < 0:
                    end = len(body)
                key = "cpu_name" if tag == 5 else "cpu_raw_name"
                self.arm_attributes[key] = body[off:end].decode("utf-8", "replace")
                off = end + 1
                continue
            if tag == 32:  # Tag_compatibility: uleb + NTBS
                _, off = uleb128(body, off)
                end = body.find(b"\x00", off)
                off = (end + 1) if end >= 0 else len(body)
                continue
            val, off = uleb128(body, off)
            if tag == 6:
                self.arm_attributes["cpu_arch"] = ARM_CPU_ARCH.get(val, str(val))
            elif tag == 7:
                ch = chr(val) if 32 <= val < 127 else str(val)
                self.arm_attributes["cpu_arch_profile"] = ch
            elif tag == 8:
                self.arm_attributes["arm_isa_use"] = ARM_ISA_USE.get(val, str(val))
            elif tag == 9:
                self.arm_attributes["thumb_isa_use"] = ARM_THUMB_USE.get(val, str(val))
            elif tag == 10:
                self.arm_attributes["fp_arch"] = ARM_FP_ARCH.get(val, str(val))
            elif tag == 11:
                self.arm_attributes["wmmx_arch"] = val
            elif tag == 12:
                self.arm_attributes["simd_arch"] = val
            elif tag == 24:
                self.arm_attributes["abi_align_needed"] = val
            elif tag == 26:
                self.arm_attributes["abi_enum_size"] = {0: "unspecified", 1: "small",
                                                        2: "int", 3: "forced-int"}.get(val, str(val))
            elif tag == 28:
                self.arm_attributes["abi_vfp_args"] = {0: "base", 1: "VFP",
                                                       2: "toolchain", 3: "compatible"}.get(val, str(val))
            elif tag == 34:
                self.arm_attributes["cpu_unaligned_access"] = {0: "none", 1: "v6",
                                                               2: "v6", 3: "v7"}.get(val, str(val))

    # -- relocations -------------------------------------------------------
    def _parse_relocations(self):
        self.relocations: list[dict] = []
        for sec in self.sections:
            if sec.type not in (4, 9):  # RELA / REL
                continue
            data = self.read_at(sec.offset, sec.size, sec.name)
            if self.bits == 32:
                ent = 8 if sec.type == 9 else 12
            else:
                ent = 16 if sec.type == 9 else 24
            if ent <= 0:
                continue
            for off in range(0, len(data) - ent + 1, ent):
                try:
                    if self.bits == 32:
                        r_offset, r_info = struct.unpack(self.endian + "II", data[off:off + 8])
                        r_type = r_info & 0xFF
                        sym_idx = r_info >> 8
                    else:
                        r_offset, r_info = struct.unpack(self.endian + "QQ", data[off:off + 16])
                        r_type = r_info & 0xFFFFFFFF
                        sym_idx = r_info >> 32
                except struct.error:
                    break
                self.relocations.append({
                    "section": sec.name, "offset": r_offset,
                    "type": r_type, "symbol_index": sym_idx,
                    "name": R_ARM.get(r_type) if self.machine == EM_ARM else str(r_type),
                })
                if len(self.relocations) > 500000:
                    return
        if not self.relocations and self.dynamic:
            self._relocations_from_dynamic()

    def _relocations_from_dynamic(self):
        """Rebuild relocation list from DT_* entries (section headers stripped)."""
        jobs = []
        rel_v, rel_sz, rel_ent = self.dyn_one(17), self.dyn_one(18), self.dyn_one(19)
        if rel_v and rel_sz:
            jobs.append((rel_v, rel_sz, rel_ent or (8 if self.bits == 32 else 16), False))
        rela_v, rela_sz, rela_ent = self.dyn_one(7), self.dyn_one(8), self.dyn_one(9)
        if rela_v and rela_sz:
            jobs.append((rela_v, rela_sz, rela_ent or (12 if self.bits == 32 else 24), True))
        jmprel, pltsz = self.dyn_one(23), self.dyn_one(2)
        if jmprel and pltsz:
            pltrel = self.dyn_one(20)          # DT_PLTREL: 17 = REL, 7 = RELA
            if pltrel == 7:
                ent = 12 if self.bits == 32 else 24
            else:
                ent = 8 if self.bits == 32 else 16
            jobs.append((jmprel, pltsz, ent, pltrel == 7))
        for vaddr, size, ent, is_rela in jobs:
            off = self.vaddr_to_offset(vaddr)
            data = self.read_at(off, min(size, 8 * 1024 * 1024), "dynamic relocs")
            if ent <= 0 or ent > 64:
                continue
            for pos in range(0, len(data) - ent + 1, ent):
                try:
                    if self.bits == 32:
                        r_offset, r_info = struct.unpack(self.endian + "II", data[pos:pos + 8])
                        r_type = r_info & 0xFF
                        sym_idx = r_info >> 8
                    else:
                        r_offset, r_info = struct.unpack(self.endian + "QQ", data[pos:pos + 16])
                        r_type = r_info & 0xFFFFFFFF
                        sym_idx = r_info >> 32
                except struct.error:
                    break
                self.relocations.append({
                    "section": "<dynamic>", "offset": r_offset,
                    "type": r_type, "symbol_index": sym_idx,
                    "name": R_ARM.get(r_type) if self.machine == EM_ARM else str(r_type),
                })
                if len(self.relocations) > 500000:
                    return

    # -- lookups -----------------------------------------------------------
    def section_by_name(self, name: str) -> Section | None:
        for s in self.sections:
            if s.name == name:
                return s
        return None

    def vaddr_to_offset(self, vaddr: int) -> int:
        for seg in self.segments:
            if seg.type == PT_LOAD and seg.vaddr <= vaddr < seg.vaddr + seg.filesz:
                return seg.offset + (vaddr - seg.vaddr)
        for sec in self.sections:
            if sec.addr <= vaddr < sec.addr + sec.size and sec.type != 8:
                return sec.offset + (vaddr - sec.addr)
        return vaddr  # last resort: identity

    # -- reported facts ----------------------------------------------------
    @property
    def arch_name(self) -> str:
        name = EM.get(self.machine, "EM_%d" % self.machine)
        if self.machine in (EM_ARM, EM_AARCH64):
            return name
        return name

    @property
    def elf_type_name(self) -> str:
        return ET.get(self.type, str(self.type))

    @property
    def soname(self) -> str:
        idx = self.dyn_one(14)
        if idx and self.dynstr:
            return cstr(self.dynstr, idx)
        return ""

    @property
    def needed(self) -> list[str]:
        out = []
        for v in self.dyn(1):
            name = cstr(self.dynstr, v)
            if name:
                out.append(name)
        return out

    @property
    def rpath(self) -> list[str]:
        out = []
        for tag in (15, 29):
            for v in self.dyn(tag):
                s = cstr(self.dynstr, v)
                if s:
                    out.append(s)
        return out

    def exported_symbols(self) -> list[Symbol]:
        """Symbols a dynamic linker may bind against (global/weak, defined)."""
        out = []
        for s in self.dynsym:
            if s.bind in (STB_REV["GLOBAL"], STB_REV["WEAK"]) and s.shndx != 0 and s.name:
                out.append(s)
        return out

    def imported_symbols(self) -> list[Symbol]:
        return [s for s in self.dynsym if s.shndx == 0 and s.name]

    def executable_sections(self) -> list[Section]:
        return [s for s in self.sections if s.is_exec and s.size]

    def __repr__(self) -> str:
        return "<ELF %s %s>" % (self.arch_name, self.path)


STB_REV = {"LOCAL": 0, "GLOBAL": 1, "WEAK": 2, "GNU_UNIQUE": 10}
