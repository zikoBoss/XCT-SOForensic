"""
analyzer.py — turns a parsed ELF into a forensic report (dict).

Everything here is heuristics + hard facts from the file. No network, no
execution of the sample: static triage only.
"""

from __future__ import annotations

import hashlib
import os
import re
import time

from . import elf as E
from .strings import (extract_strings, keyword_hits, mine_iocs, shannon_entropy,
                      printable_ratio, SENSITIVE_SUBSTRINGS)

TOOL_NAME = "XCT SOForensic"
TOOL_VERSION = "1.0.0"

# ---------------------------------------------------------------------------
# API knowledge
# ---------------------------------------------------------------------------

API_CATEGORIES = {
    "process_exec": [
        "system", "popen", "execve", "execv", "execl", "execlp", "execvp",
        "fork", "vfork", "posix_spawn", "kill", "raise", "setuid", "setgid",
        "seteuid", "setresuid", "chroot", "prctl", "daemon",
    ],
    "dynamic_loading": [
        "dlopen", "dlsym", "dlclose", "dlerror", "android_dlopen_ext",
        "__loader_dlopen", "__loader_android_dlopen_ext", "__system_property_get",
        "dl_iterate_phdr",
    ],
    "memory_protection": [
        "mprotect", "mmap", "mmap64", "munmap", "mremap", "memfd_create",
        "shm_open", "ptrace",
    ],
    "network": [
        "socket", "connect", "bind", "listen", "accept", "send", "sendto",
        "sendmsg", "recv", "recvfrom", "recvmsg", "getaddrinfo",
        "gethostbyname", "gethostbyname2", "inet_addr", "inet_pton",
        "setsockopt", "SSL_CTX_new", "SSL_new", "SSL_write", "SSL_read",
        "X509_verify_cert", "BIO_new", "HTTP_", "curl_easy_init",
    ],
    "crypto": [
        "AES_set_encrypt_key", "AES_encrypt", "AES_cbc_encrypt",
        "EVP_EncryptInit", "EVP_EncryptUpdate", "EVP_DecryptInit",
        "MD5", "MD5_Init", "SHA1", "SHA256", "SHA256_Init", "HMAC",
        "RC4", "RC4_set_key", "RAND_bytes", "base64_encode", "base64_decode",
        "DES_set_key", "RSA_public_encrypt", "EC_POINT_mul",
    ],
    "file_io": [
        "open", "openat", "fopen", "fopen64", "close", "read", "write",
        "unlink", "unlinkat", "rename", "chmod", "fchmod", "stat", "lstat",
        "readlink", "mkdir", "rmdir", "truncate", "fsync",
    ],
    "identity_env": [
        "getprop", "__system_property_get", "__system_property_find",
        "getenv", "setenv", "uname", "sysinfo", "gethostname", "getuid",
        "geteuid", "getpid", "getppid", "gettid",
    ],
    "reflection_jni": [
        "JNI_OnLoad", "JNI_OnUnload", "JNI_GetCreatedJavaVMs",
        "JNI_CreateJavaVM", "GetStaticMethodID", "CallStaticObjectMethod",
        "FindClass", "GetMethodID", "NewStringUTF", "RegisterNatives",
    ],
}

# imported symbol prefix -> (category, severity, label)
API_RULES = [
    (r"^execve$|^execlp?$|^execvp?$|^posix_spawn$", "process_exec", "high", "Process execution"),
    (r"^system$|^popen$", "process_exec", "high", "Shell command execution"),
    (r"^fork$|^vfork$", "process_exec", "medium", "Forks a child process"),
    (r"^setuid$|^setgid$|^seteuid$", "process_exec", "high", "Privilege change"),
    (r"^ptrace$", "anti_debug", "high", "ptrace (debugging / injection)"),
    (r"^prctl$", "anti_debug", "medium", "prctl (anti-debug tricks)"),
    (r"^dlopen$|^android_dlopen_ext$|^__loader_dlopen$", "dynamic_loading", "high", "Runtime library loading"),
    (r"^dlsym$", "dynamic_loading", "medium", "Runtime symbol resolution"),
    (r"^mprotect$", "memory_protection", "high", "Changes memory protection (RWX / unpacking)"),
    (r"^memfd_create$", "memory_protection", "high", "Anonymous executable memory"),
    (r"^mmap$|^mmap64$", "memory_protection", "low", "Memory mapping"),
    (r"^socket$|^connect$|^sendto?$|^recv(from)?$", "network", "medium", "Raw socket I/O"),
    (r"^getaddrinfo$|^gethostbyname2?$", "network", "low", "DNS resolution"),
    (r"^SSL_(read|write|new|connect)$|^SSL_CTX_new$", "network", "low", "TLS traffic"),
    (r"^AES_|^EVP_|^RC4$|^MD5$|^SHA1$|^SHA256$", "crypto", "low", "Cryptography"),
    (r"^__system_property_get$|^getprop$", "identity_env", "medium", "Reads Android properties"),
    (r"^__android_log_(print|vprint)$", "logging", "info", "Android logging"),
    (r"^abort$|^__stack_chk_fail$|^__stack_chk_guard$", "hardening", "info", "Stack protector / abort"),
    (r"^__cxa_throw$|^__cxa_allocate_exception$", "runtime", "info", "C++ exceptions"),
    (r"^JNI_OnLoad$|^JNI_OnUnload$", "jni", "info", "JNI entry point"),
    (r"^pthread_create$", "threads", "info", "Creates threads"),
    (r"^getpwuid$|^getpwnam$", "identity_env", "low", "Passwd database lookup"),
]

JNI_EXPORT_RE = re.compile(r"^Java_[A-Za-z0-9_$]{1,200}$")

PACKER_LIBS = {
    "libjiagu.so": "360 Jiagu",
    "libjiagu_art.so": "360 Jiagu (ART)",
    "libjiagu_x86.so": "360 Jiagu (x86)",
    "libshella.so": "Tencent Legu",
    "libshellx.so": "Tencent Legu",
    "libmobisec.so": "Alibaba MobiSec",
    "libnesec.so": "NetEase Yidun",
    "libDexHelper.so": "Bangcle",
    "libexec.so": "Bangcle stub",
    "libexecmain.so": "Bangcle stub",
    "libbaiduprotect.so": "Baidu Protect",
    "libkwscmm.so": "Kiwi Protect",
    "libnqshield.so": "NQ Shield",
    "libnesec.so": "NetEase",
    "libapp.so": "Flutter AOT payload",
    "libreactnativejni.so": "React Native",
    "libhermes.so": "Hermes JS engine",
    "libflutter.so": "Flutter engine",
}

SUSPICIOUS_NEEDED = {
    "libfrida-gadget.so": ("critical", "Frida gadget library linked"),
    "libsubstrate.so": ("critical", "Cydia Substrate linked"),
    "libxposed": ("critical", "Xposed framework linked"),
    "libmagisk": ("high", "Magisk component linked"),
    "libsqlcipher.so": ("low", "SQLCipher (encrypted DB)"),
    "libcrypto.so": ("info", "OpenSSL crypto"),
}

SEVERITY_SCORE = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
SEVERITY_WEIGHT = {"critical": 25, "high": 14, "medium": 6, "low": 3, "info": 0}


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------

def hash_file(data: bytes) -> dict:
    return {
        "md5": hashlib.md5(data).hexdigest(),
        "sha1": hashlib.sha1(data).hexdigest(),
        "sha256": hashlib.sha256(data).hexdigest(),
        "size": len(data),
    }


def _finding(fid: str, title: str, severity: str, detail: str, evidence=None) -> dict:
    return {
        "id": fid,
        "title": title,
        "severity": severity,
        "detail": detail,
        "evidence": evidence or [],
    }


def _looks_obfuscated(name: str) -> bool:
    if len(name) <= 2:
        return True
    if re.match(r"^(?:[a-zA-Z]{1,2}\d{0,2}|_[A-Za-z0-9]{1,3})$", name):
        return True
    if len(name) >= 8:
        ent = shannon_entropy(name.encode())
        if ent > 4.4 and not re.search(r"[aeiouAEIOU]{2}", name):
            return True
    return False


def _section_entropy(sec) -> float:
    try:
        if sec.size == 0:
            return 0.0
        if sec.size > 8 * 1024 * 1024:
            data = sec.data[: 8 * 1024 * 1024]
        else:
            data = sec.data
        return shannon_entropy(data)
    except Exception:
        return 0.0


# ---------------------------------------------------------------------------
# main entry point
# ---------------------------------------------------------------------------

def analyze_bytes(data: bytes, path: str = "<memory>", display_name: str | None = None,
                  deep: bool = True, top_strings: int = 40) -> dict:
    """Analyse one ELF image. Never raises for malformed input."""
    name = display_name or os.path.basename(path) or "<memory>"
    started = time.time()
    report: dict = {
        "tool": {"name": TOOL_NAME, "version": TOOL_VERSION,
                 "mode": "static", "generated": time.strftime("%Y-%m-%d %H:%M:%S")},
        "file": {"name": name, "path": path, "size": len(data),
                 "hashes": hash_file(data)},
        "format": {},
        "android": {},
        "hardening": {},
        "sections": [],
        "segments": [],
        "symbols": {},
        "relocations": {},
        "strings": {},
        "anomalies": [],
        "findings": [],
        "risk": {"score": 0, "level": "low"},
        "verdict": "",
    }

    try:
        elf = E.ELF(data, path)
    except E.ELFError as exc:
        report["format"] = {"valid": False, "error": str(exc)}
        report["anomalies"].append({"kind": "parse_error", "detail": str(exc)})
        report["verdict"] = "Not a valid ELF image: %s" % exc
        report["risk"] = {"score": 0, "level": "unknown"}
        report["elapsed_ms"] = int((time.time() - started) * 1000)
        return report

    report["format"] = {
        "valid": True,
        "elf_class": "ELF32" if elf.bits == 32 else "ELF64",
        "bits": elf.bits,
        "endian": elf.endian_name,
        "osabi": elf.ei_osabi,
        "abi_version": elf.ei_abiversion,
        "machine": E.EM.get(elf.machine, "EM_%d" % elf.machine),
        "machine_id": elf.machine,
        "arch": elf.arch_name,
        "type": elf.elf_type_name,
        "entry": elf.entry,
        "flags": elf.flags,
        "section_count": len(elf.sections),
        "segment_count": len(elf.segments),
        "has_section_headers": bool(elf.sections),
        "has_program_headers": bool(elf.segments),
    }

    # -- Android / ABI metadata --------------------------------------------
    abi = _guess_abi(elf)
    report["android"] = {
        "abi": abi,
        "api_level": elf.android_api,
        "soname": elf.soname,
        "needed": elf.needed,
        "rpath": elf.rpath,
        "build_id": elf.build_id,
        "arm_attributes": elf.arm_attributes,
        "comment": _section_text(elf, ".comment"),
        "toolchain": _toolchain_hint(elf),
        "eabi_version": (elf.flags >> 24) & 0xFF if elf.machine == E.EM_ARM else None,
        "hard_float": bool(elf.flags & 0x400) if elf.machine == E.EM_ARM else None,
        "thumb": bool(elf.entry & 1) if elf.machine == E.EM_ARM else None,
    }

    # -- sections / segments ------------------------------------------------
    report["sections"] = _section_table(elf)
    report["segments"] = _segment_table(elf)

    # -- hardening ----------------------------------------------------------
    hardening = _hardening(elf)
    report["hardening"] = hardening

    # -- symbols ------------------------------------------------------------
    report["symbols"] = _symbols(elf)

    # -- relocations --------------------------------------------------------
    report["relocations"] = _relocation_summary(elf)

    # -- strings + IOCs -----------------------------------------------------
    if deep:
        strings = extract_strings(data)
        iocs = mine_iocs(strings)
        hits = keyword_hits(strings)
        report["strings"] = {
            "count": len(strings),
            "printable_ratio": printable_ratio(data),
            "entropy": shannon_entropy(data[: 4 * 1024 * 1024]),
            "iocs": {k: _ioc_list(v) for k, v in iocs.items()},
            "keyword_hits": hits,
            "sample": [s for _o, s, _e in strings[:top_strings]],
        }
        report["_strings_raw"] = strings
    else:
        report["strings"] = {"count": 0, "skipped": True}

    # -- anomalies ----------------------------------------------------------
    anomalies = _anomalies(elf, data)
    report["anomalies"] = anomalies

    # -- findings + risk ----------------------------------------------------
    findings = _findings(elf, report, hardening, anomalies)
    report["findings"] = sorted(findings, key=lambda f: SEVERITY_SCORE.get(f["severity"], 9))
    score = 0
    for f in report["findings"]:
        score += SEVERITY_WEIGHT.get(f["severity"], 0)
    score = min(100, score)
    report["risk"] = {"score": score, "level": _risk_level(score)}
    report["verdict"] = _verdict(report, elf)
    report["elapsed_ms"] = int((time.time() - started) * 1000)
    report.pop("_strings_raw", None)
    return report


# ---------------------------------------------------------------------------
# section / segment helpers
# ---------------------------------------------------------------------------

def _section_table(elf: E.ELF) -> list[dict]:
    out = []
    for sec in elf.sections:
        if sec.index == 0 and sec.type == 0:
            continue
        out.append({
            "index": sec.index,
            "name": sec.name,
            "type": sec.type_name,
            "flags": _section_flags(sec),
            "addr": sec.addr,
            "offset": sec.offset,
            "size": sec.size,
            "entsize": sec.entsize,
            "link": sec.link,
            "info": sec.info,
            "entropy": round(_section_entropy(sec), 4) if sec.size else 0.0,
            "alloc": bool(sec.flags & E.SHF_ALLOC),
            "write": sec.is_write,
            "exec": sec.is_exec,
        })
    return out


def _section_flags(sec) -> str:
    f = []
    if sec.flags & E.SHF_ALLOC:
        f.append("A")
    if sec.flags & E.SHF_WRITE:
        f.append("W")
    if sec.flags & E.SHF_EXECINSTR:
        f.append("X")
    if sec.flags & E.SHF_MERGE:
        f.append("M")
    if sec.flags & E.SHF_STRINGS:
        f.append("S")
    if sec.flags & E.SHF_TLS:
        f.append("T")
    if sec.flags & E.SHF_COMPRESSED:
        f.append("C")
    return "".join(f) or "-"


def _segment_table(elf: E.ELF) -> list[dict]:
    out = []
    for seg in elf.segments:
        out.append({
            "index": seg.index,
            "type": seg.type_name,
            "flags": seg.perms,
            "offset": seg.offset,
            "vaddr": seg.vaddr,
            "filesz": seg.filesz,
            "memsz": seg.memsz,
            "align": seg.align,
            "exec": bool(seg.flags & E.PF_X),
            "write": bool(seg.flags & E.PF_W),
        })
    return out


def _section_text(elf: E.ELF, name: str, limit: int = 4000) -> str:
    sec = elf.section_by_name(name)
    if not sec or not sec.size:
        return ""
    raw = sec.data[:limit]
    return raw.decode("utf-8", "replace").strip("\x00 \n\t")


def _guess_abi(elf: E.ELF) -> str:
    m = elf.machine
    if m == E.EM_ARM:
        cpu = str(elf.arm_attributes.get("cpu_arch", ""))
        v7 = cpu in ("ARMv7", "ARMv7E-M", "ARMv6", "ARMv6T2", "ARMv6K")
        base = "armeabi-v7a" if v7 else "armeabi"
        if elf.flags & 0x400:      # EF_ARM_ABI_FLOAT_HARD
            return base + " (hard-float)"
        if elf.flags & 0x200:      # EF_ARM_ABI_FLOAT_SOFT
            return base + " (soft-float)"
        return base
    if m == E.EM_AARCH64:
        return "arm64-v8a"
    if m == 3:
        return "x86"
    if m == 62:
        return "x86_64"
    if m == 8:
        return "mips"
    return E.EM.get(m, "unknown")


def _toolchain_hint(elf: E.ELF) -> str:
    comment = _section_text(elf, ".comment")
    if not comment:
        return ""
    parts = [p.strip() for p in comment.split("\x00") if p.strip()]
    return "; ".join(parts[:5])


def _ioc_list(d: dict, limit: int = 60) -> list[dict]:
    items = sorted(d.items(), key=lambda kv: kv[1])
    return [{"value": k, "offset": v} for k, v in items[:limit]]


# ---------------------------------------------------------------------------
# hardening
# ---------------------------------------------------------------------------

def _hardening(elf: E.ELF) -> dict:
    flags = elf.dyn_one(30)
    flags_1 = elf.dyn_one(0x6FFFFFFB)
    bind_now = elf.has_dyn(24) or bool(flags & 0x8) or bool(flags_1 & E.DF_1_NOW)
    relro = any(s.type == E.PT_GNU_RELRO for s in elf.segments)
    stack = [s for s in elf.segments if s.type == E.PT_GNU_STACK]
    nx = None
    if stack:
        nx = not (stack[0].flags & E.PF_X)
    imported = {s.name for s in elf.imported_symbols()}
    canary = "__stack_chk_fail" in imported or "__stack_chk_guard" in imported
    fortify = any(n.endswith("_chk") and n.startswith("__") for n in imported)
    rwx = [s for s in elf.segments
           if s.type == E.PT_LOAD and (s.flags & E.PF_X) and (s.flags & E.PF_W)]
    if elf.type == 3 and (flags_1 & E.DF_1_PIE):
        pie = "yes"
    elif elf.type == 3:
        pie = "n/a (shared object)"
    else:
        pie = "no"
    textrel = elf.has_dyn(22)
    return {
        "pie": pie,
        "relro": ("full" if (relro and bind_now) else "partial" if relro else "none"),
        "bind_now": bind_now,
        "nx": "yes" if nx else ("no" if nx is False else "unspecified"),
        "stack_canary": canary,
        "fortify_source": fortify,
        "rwx_segments": len(rwx),
        "text_relocations": textrel,
        "rpath": elf.rpath,
        "symbolic": elf.has_dyn(16),
        "static_tls": any(s.type == 7 for s in elf.segments),
        "init_array": bool(elf.dyn(25)),
        "stripped": len(elf.symtab) == 0,
        "debug_sections": [s.name for s in elf.sections
                           if s.name.startswith((".debug", ".symtab", ".line"))],
    }


# ---------------------------------------------------------------------------
# symbols
# ---------------------------------------------------------------------------

def _symbols(elf: E.ELF) -> dict:
    exported = elf.exported_symbols()
    imported = elf.imported_symbols()

    jni = [s.name for s in exported if JNI_EXPORT_RE.match(s.name)]
    jni_entry = [s.name for s in exported if s.name in ("JNI_OnLoad", "JNI_OnUnload")]
    obf = [s.name for s in exported
           if not JNI_EXPORT_RE.match(s.name) and _looks_obfuscated(s.name)]

    by_lib: dict[str, list[str]] = {}
    unversioned = []
    for s in imported:
        if s.version_lib:
            by_lib.setdefault(s.version_lib, []).append(s.name)
        else:
            unversioned.append(s.name)
    if unversioned:
        by_lib["<unversioned>"] = unversioned

    api_categories: dict[str, list[str]] = {}
    api_rules_hit = []
    imported_names = {s.name for s in imported}
    for pat, cat, sev, label in API_RULES:
        rx = re.compile(pat)
        matched = sorted(n for n in imported_names if rx.match(n))
        if matched:
            api_categories.setdefault(cat, [])
            for n in matched:
                if n not in api_categories[cat]:
                    api_categories[cat].append(n)
            api_rules_hit.append({"category": cat, "severity": sev,
                                 "label": label, "symbols": matched[:10],
                                 "count": len(matched)})

    import_names = sorted({s.name.lower() for s in imported if s.name})
    imphash = hashlib.md5(",".join(import_names).encode()).hexdigest() \
        if import_names else ""
    export_names = sorted({s.name for s in exported})
    exphash = hashlib.md5(",".join(export_names).encode()).hexdigest() \
        if export_names else ""
    biggest = sorted((s for s in exported if s.size), key=lambda x: -x.size)[:15]

    return {
        "imphash": imphash,
        "exphash": exphash,
        "largest_functions": [{"name": x.name, "size": x.size} for x in biggest],
        "exported_count": len(exported),
        "imported_count": len(imported),
        "has_symtab": len(elf.symtab) > 0,
        "exported": [{"name": s.name, "value": s.value, "size": s.size,
                      "type": s.type_name} for s in exported[:600]],
        "jni_exports": jni,
        "jni_entry_points": jni_entry,
        "obfuscated_export_count": len(obf),
        "obfuscated_exports_sample": obf[:25],
        "imports_by_library": {k: sorted(set(v))[:80] for k, v in
                               sorted(by_lib.items(), key=lambda kv: -len(kv[1]))[:30]},
        "api_categories": api_categories,
        "api_rules": sorted(api_rules_hit,
                            key=lambda h: SEVERITY_SCORE.get(h["severity"], 9)),
    }


def _relocation_summary(elf: E.ELF) -> dict:
    total = len(elf.relocations)
    by_type: dict[str, int] = {}
    for r in elf.relocations:
        key = r["name"] or str(r["type"])
        by_type[key] = by_type.get(key, 0) + 1
    # relocations whose target lands inside an executable segment => textrels
    exec_ranges = [(s.vaddr, s.vaddr + s.memsz) for s in elf.segments
                   if s.type == E.PT_LOAD and s.flags & E.PF_X]
    text_rel = 0
    for r in elf.relocations:
        off = r["offset"]
        for lo, hi in exec_ranges:
            if lo <= off < hi:
                text_rel += 1
                break
    return {
        "total": total,
        "by_type": dict(sorted(by_type.items(), key=lambda kv: -kv[1])[:15]),
        "text_relocations": text_rel,
        "plt_relocations": sum(1 for r in elf.relocations
                               if "JUMP_SLOT" in (r["name"] or "")),
    }


# ---------------------------------------------------------------------------
# anomalies
# ---------------------------------------------------------------------------

def _anomalies(elf: E.ELF, data: bytes) -> list[dict]:
    out: list[dict] = []

    for w in elf.warnings:
        out.append({"kind": "parser_warning", "detail": w})

    # section sizes/offsets outside the file
    for sec in elf.sections:
        if sec.type in (0, 8):
            continue
        if sec.offset + sec.size > len(data) and sec.size:
            out.append({"kind": "section_out_of_bounds",
                        "detail": "%s: offset %#x + size %#x exceeds file (%#x)"
                                  % (sec.name or "#%d" % sec.index, sec.offset,
                                     sec.size, len(data))})

    # exec + write sections
    for sec in elf.sections:
        if sec.is_exec and sec.is_write:
            out.append({"kind": "wx_section",
                        "detail": "section %s is both writable and executable" % sec.name})

    # overlapping LOAD segments
    loads = [s for s in elf.segments if s.type == E.PT_LOAD]
    for i in range(len(loads)):
        for j in range(i + 1, len(loads)):
            a, b = loads[i], loads[j]
            if a.offset < b.offset + b.filesz and b.offset < a.offset + a.filesz:
                out.append({"kind": "overlapping_segments",
                            "detail": "LOAD #%d and #%d overlap in file" % (a.index, b.index)})

    # entry point outside any executable range
    if elf.entry and elf.type in (2, 3):
        inside = any(s.type == E.PT_LOAD and (s.flags & E.PF_X) and
                     s.vaddr <= elf.entry < s.vaddr + s.memsz for s in elf.segments)
        if not inside:
            out.append({"kind": "entry_not_exec",
                        "detail": "entry point %#x is not inside an executable segment"
                                  % elf.entry})

    # header sanity
    expect_ehsize = 52 if elf.bits == 32 else 64
    if elf.ehsize != expect_ehsize:
        out.append({"kind": "bad_ehsize",
                    "detail": "e_ehsize=%d, expected %d" % (elf.ehsize, expect_ehsize)})
    if elf.sections and not elf.section_by_name(".shstrtab"):
        out.append({"kind": "missing_shstrtab",
                    "detail": "no section name string table"})
    if not elf.sections:
        out.append({"kind": "no_sections",
                    "detail": "section headers stripped (dynamic segment only)"})

    # dynamic segment inconsistencies
    if elf.has_dyn(15) and elf.has_dyn(29):
        out.append({"kind": "rpath_and_runpath",
                    "detail": "both DT_RPATH and DT_RUNPATH present"})
    if elf.dyn_one(27) and not elf.dyn_one(25):
        out.append({"kind": "init_array_size_without_addr",
                    "detail": "DT_INIT_ARRAYSZ without DT_INIT_ARRAY"})
    if elf.dyn_one(10) > 0 and not elf.dyn_one(5):
        out.append({"kind": "strsz_without_strtab",
                    "detail": "DT_STRSZ without DT_STRTAB"})

    # implausible section memory layout (forensic: may indicate tampering)
    alloc = sorted((s for s in elf.sections if s.flags & E.SHF_ALLOC and s.size),
                   key=lambda s: s.addr)
    for a, b in zip(alloc, alloc[1:]):
        if a.addr + a.size > b.addr and a.name != b.name:
            out.append({"kind": "section_overlap",
                        "detail": "%s (%#x+%#x) overlaps %s (%#x)"
                                  % (a.name, a.addr, a.size, b.name, b.addr)})
            break

    if len(out) > 40:
        out = out[:40]
    return out


# ---------------------------------------------------------------------------
# findings
# ---------------------------------------------------------------------------

def _findings(elf: E.ELF, report: dict, hard: dict, anomalies: list[dict]) -> list[dict]:
    F: list[dict] = []

    def add(*a, **kw):
        F.append(_finding(*a, **kw))

    # --- structure / hardening -------------------------------------------
    if hard["rwx_segments"]:
        add("RWX_SEGMENT", "Writable+executable memory segment",
            "critical",
            "%d PT_LOAD segment(s) are mapped RWX; typical of unpackers / "
            "self-modifying code." % hard["rwx_segments"])
    if hard["nx"] == "no":
        add("EXEC_STACK", "Executable stack", "critical",
            "PT_GNU_STACK requests an executable stack (code execution risk).")
    if hard["nx"] == "unspecified":
        add("NO_GNU_STACK", "No PT_GNU_STACK marker", "low",
            "Executable-stack policy is left to the loader default.")
    if hard["relro"] == "none":
        add("NO_RELRO", "No RELRO", "low",
            "GOT/PLT are writable at runtime; trivial to hijack if an "
            "arbitrary write is available.")
    elif hard["relro"] == "partial":
        add("PARTIAL_RELRO", "Partial RELRO", "info",
            "RELRO present but not bind-now: .got.plt stays writable.")
    if hard["text_relocations"]:
        add("TEXTREL", "Text relocations present", "high",
            "DT_TEXTREL set: relocations patch executable code at load time.")
    if not hard["stack_canary"]:
        add("NO_CANARY", "No stack protector", "low",
            "No __stack_chk_fail import: stack buffer overflows are easier to exploit.")
    if hard["rpath"]:
        add("RPATH", "RPATH/RUNPATH set", "medium",
            "Library search path is overridden: %s" % ", ".join(hard["rpath"]))
    if hard["symbolic"]:
        add("SYMBOLIC", "DT_SYMBOLIC binding", "low",
            "Symbol resolution prefers this library's own definitions.")
    if hard["stripped"]:
        add("STRIPPED", "Symbol table stripped", "info",
            "No .symtab: function names are not available for analysis.")
    if hard["debug_sections"]:
        add("DEBUG_INFO", "Debug information present", "info",
            "Sections: %s" % ", ".join(hard["debug_sections"][:6]))

    if not report["android"]["build_id"]:
        add("NO_BUILD_ID", "No GNU build-id", "low",
            "Build-id missing, so the binary cannot be matched to a build server record.")

    # --- anomalies -------------------------------------------------------
    for a in anomalies:
        if a["kind"] in ("parser_warning", "no_sections"):
            sev = "low"
        elif a["kind"] in ("wx_section", "overlapping_segments", "entry_not_exec",
                           "section_out_of_bounds"):
            sev = "high"
        else:
            sev = "medium"
        add("ANOMALY_" + a["kind"].upper(),
            "Structural anomaly: %s" % a["kind"].replace("_", " "),
            sev, a["detail"])

    # --- dependencies ----------------------------------------------------
    for lib, (sev, why) in SUSPICIOUS_NEEDED.items():
        for needed in report["android"]["needed"]:
            if needed.startswith(lib):
                add("SUSPICIOUS_NEEDED", "Suspicious dependency: %s" % needed,
                    sev, why)

    for needed in report["android"]["needed"]:
        base = needed.split("/")[-1]
        if base in PACKER_LIBS:
            add("PACKER_LIB", "Packer / protector library: %s" % base,
                "high", "Linked against %s." % PACKER_LIBS[base])

    # --- strings / indicators -------------------------------------------
    hits = report["strings"].get("keyword_hits", [])
    grouped: dict[str, list[dict]] = {}
    for h in hits:
        grouped.setdefault(h["category"], []).append(h)

    cat_sev = {
        "packer": ("high", "Packer artefacts in strings"),
        "hook_framework": ("critical", "Instrumentation / hooking framework referenced"),
        "anti_debug": ("medium", "Anti-debugging logic referenced"),
        "root_check": ("low", "Root detection logic referenced"),
        "emulator": ("low", "Emulator detection logic referenced"),
        "exec": ("high", "Shell / process execution strings"),
        "sms": ("high", "SMS capability referenced"),
        "spyware": ("critical", "Spyware behaviour strings"),
        "ransomware": ("critical", "Ransomware-style strings"),
        "privacy": ("medium", "Privacy-invasive capability referenced"),
        "credential": ("medium", "Credential-related strings"),
        "crypto": ("low", "Cryptography referenced"),
        "network": ("low", "Networking referenced"),
    }
    for cat, items in grouped.items():
        sev, title = cat_sev.get(cat, ("low", "Suspicious strings: %s" % cat))
        worst = min((SEVERITY_SCORE.get(i["severity"], 9) for i in items), default=9)
        cat_rank = SEVERITY_SCORE.get(sev, 9)
        if worst < cat_rank:
            sev = [k for k, v in SEVERITY_SCORE.items() if v == worst][0]
            title = "High-risk strings: %s" % ", ".join(i["label"] for i in items[:2])
        evidence = ["%s ×%d" % (i["keyword"], i["count"]) for i in items[:6]]
        detail = "; ".join("%s (%s)" % (i["label"], i["keyword"]) for i in items[:6])
        add("STRINGS_" + cat.upper(), title, sev, detail, evidence)

    iocs = report["strings"].get("iocs", {})
    if iocs.get("urls"):
        add("NETWORK_URLS", "Embedded URLs", "medium",
            "%d URL(s) found." % len(iocs["urls"]),
            [u["value"] for u in iocs["urls"][:8]])
    if iocs.get("ipv4"):
        add("NETWORK_IPS", "Hardcoded IPv4 addresses", "medium",
            "%d address(es) found." % len(iocs["ipv4"]),
            [u["value"] for u in iocs["ipv4"][:8]])
    if iocs.get("btc_addresses"):
        add("CRYPTO_WALLET", "Cryptocurrency wallet addresses", "high",
            "%d address(es) found." % len(iocs["btc_addresses"]),
            [u["value"] for u in iocs["btc_addresses"][:5]])

    # --- API usage -------------------------------------------------------
    api_cats = report["symbols"].get("api_categories", {})
    api_sev = {
        "process_exec": ("high", "Process/shell execution APIs"),
        "dynamic_loading": ("medium", "Runtime code loading (dlopen/dlsym)"),
        "memory_protection": ("medium", "Memory protection changes (mprotect/memfd)"),
        "network": ("medium", "Network APIs"),
        "crypto": ("low", "Cryptographic APIs"),
        "identity_env": ("low", "Property/environment inspection"),
        "reflection_jni": ("info", "JNI reflection APIs"),
        "anti_debug": ("high", "Anti-debug APIs"),
    }
    for cat, syms in api_cats.items():
        if cat in ("logging", "runtime", "hardening", "threads", "jni"):
            continue  # low-signal imports, kept out of the findings list
        sev, title = api_sev.get(cat, ("low", "API usage: %s" % cat))
        add("API_" + cat.upper(), title, sev,
            ", ".join(syms[:10]) + (" …" if len(syms) > 10 else ""),
            syms[:12])

    # --- obfuscation -----------------------------------------------------
    symbols = report["symbols"]
    if symbols["exported_count"] and symbols["obfuscated_export_count"]:
        ratio = symbols["obfuscated_export_count"] / symbols["exported_count"]
        if ratio > 0.35 and symbols["exported_count"] >= 5:
            add("OBFUSCATED_EXPORTS", "Obfuscated export names", "medium",
                "%.0f%% of %d exports look machine-generated."
                % (ratio * 100, symbols["exported_count"]),
                symbols["obfuscated_exports_sample"][:12])

    ent_sections = [s for s in report["sections"]
                    if s["alloc"] and s["size"] >= 4096
                    and s["entropy"] > 7.2 and s["type"] == "PROGBITS"]
    if ent_sections:
        add("HIGH_ENTROPY_SECTION", "High-entropy sections (packed/encrypted)",
            "medium",
            "Sections close to random data — packed, encrypted or compressed "
            "payload: %s" % ", ".join(
                "%s (%.2f)" % (s["name"], s["entropy"]) for s in ent_sections[:6]))

    file_ent = report["strings"].get("entropy") if report["strings"] else None
    if file_ent and file_ent > 7.2:
        add("HIGH_ENTROPY_FILE", "Whole-file entropy is very high", "high",
            "Entropy %.2f/8.0 — the library is probably packed or encrypted."
            % file_ent)

    # --- packer by name --------------------------------------------------
    base = os.path.basename(report["file"]["name"]).lower()
    for lib, vendor in PACKER_LIBS.items():
        if base == lib.lower():
            add("PACKER_NAME", "File is a known packer component (%s)" % vendor,
                "high", "Filename matches %s." % lib)

    # --- JNI -------------------------------------------------------------
    if symbols.get("jni_exports"):
        add("JNI_EXPORTS", "Native JNI methods exported", "info",
            "%d Java_* entry point(s)." % len(symbols["jni_exports"]),
            symbols["jni_exports"][:10])

    return F


def _risk_level(score: int) -> str:
    if score >= 70:
        return "critical"
    if score >= 45:
        return "high"
    if score >= 22:
        return "medium"
    return "low"


def _verdict(report: dict, elf: E.ELF) -> str:
    f = report["findings"]
    crit = [x for x in f if x["severity"] == "critical"]
    high = [x for x in f if x["severity"] == "high"]
    bits = ["%s %s %s" % (report["format"]["arch"], report["format"]["type"],
                          report["android"]["abi"] or "")]
    if report["strings"].get("skipped"):
        bits.append("structure-only analysis")
    if crit:
        bits.append("CRITICAL: " + ", ".join(x["title"] for x in crit[:3]))
    elif high:
        bits.append("HIGH: " + ", ".join(x["title"] for x in high[:3]))
    else:
        bits.append("no critical indicators")
    return " | ".join(bits).strip()


# ---------------------------------------------------------------------------
# batch helpers
# ---------------------------------------------------------------------------

def analyze_file(path: str, **kw) -> dict:
    with open(path, "rb") as fh:
        data = fh.read()
    rep = analyze_bytes(data, path, **kw)
    try:
        st = os.stat(path)
        rep["file"]["mtime"] = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(st.st_mtime))
        rep["file"]["mode"] = oct(st.st_mode & 0o777)
    except OSError:
        pass
    return rep


def is_elf(data: bytes) -> bool:
    return len(data) >= 4 and data[:4] == E.ELF_MAGIC
