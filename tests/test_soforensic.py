#!/usr/bin/env python3
"""
test_soforensic.py — self-checking regression tests (no pytest needed).

run: python3 tests/test_soforensic.py
"""

import os
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)

from soforensic import analyze_bytes  # noqa: E402
from soforensic.elf import ELF  # noqa: E402

PASS, FAIL = 0, 0


def check(cond, what):
    global PASS, FAIL
    if cond:
        PASS += 1
        print("  ok   %s" % what)
    else:
        FAIL += 1
        print("  FAIL %s" % what)


def build_sample(tmpdir):
    out = os.path.join(tmpdir, "libevil-armv7.so")
    subprocess.run([sys.executable, os.path.join(HERE, "make_sample.py"), tmpdir],
                   check=True, stdout=subprocess.DEVNULL)
    return out


def main():
    tmp = tempfile.mkdtemp(prefix="soforensic-test-")
    sample = build_sample(tmp)
    data = open(sample, "rb").read()

    print("[1] ELF structure")
    elf = ELF(data, sample)
    check(elf.bits == 32, "32-bit ELF")
    check(elf.machine == 40, "machine = ARM")
    check(elf.elf_type_name == "DYN", "type = shared object")
    check(elf.soname == "libevil.so", "SONAME parsed")
    check("libfrida-gadget.so" in elf.needed, "DT_NEEDED parsed")
    check(elf.rpath == ["/data/local/tmp"], "DT_RPATH parsed")
    check(elf.arm_attributes.get("cpu_arch") == "ARMv7", "ARM attributes decoded")
    check(len(elf.dynsym) == 13, "dynamic symbol table read (%d)" % len(elf.dynsym))
    check(elf.has_dyn(22), "DT_TEXTREL flagged")

    print("[2] findings on the malicious fixture")
    rep = analyze_bytes(data, sample)
    ids = {f["id"] for f in rep["findings"]}
    for fid in ("RWX_SEGMENT", "EXEC_STACK", "TEXTREL", "RPATH",
                "SUSPICIOUS_NEEDED", "STRINGS_PACKER", "STRINGS_HOOK_FRAMEWORK",
                "API_ANTI_DEBUG", "API_PROCESS_EXEC", "JNI_EXPORTS"):
        check(fid in ids, "finding %s" % fid)
    check(rep["risk"]["level"] == "critical", "risk = critical")
    check(rep["strings"]["iocs"]["urls"], "URL extracted")
    check(any(u["value"] == "10.13.37.5" for u in rep["strings"]["iocs"]["ipv4"]),
          "hard-coded IPv4 extracted")
    check(len(rep["symbols"]["jni_exports"]) == 2, "JNI exports enumerated")
    check(rep["symbols"]["imphash"], "imphash computed")

    print("[3] stripped section headers")
    stripped = os.path.join(tmp, "noshdr.so")
    subprocess.run([sys.executable, os.path.join(HERE, "strip_sections.py"),
                    sample, stripped], check=True, stdout=subprocess.DEVNULL)
    rep2 = analyze_bytes(open(stripped, "rb").read(), stripped)
    check(not rep2["format"]["has_section_headers"], "section headers gone")
    check(rep2["symbols"]["exported_count"] == 3,
          "exports recovered from PT_DYNAMIC (%d)" % rep2["symbols"]["exported_count"])
    check(rep2["symbols"]["imported_count"] == 9,
          "imports recovered from PT_DYNAMIC (%d)" % rep2["symbols"]["imported_count"])
    check(rep2["file"]["hashes"]["sha256"] != rep["file"]["hashes"]["sha256"],
          "stripped copy has a different hash")

    print("[4] malformed input never raises")
    for label, blob in (("empty", b""), ("text", b"hello world" * 10),
                        ("truncated", data[:120]), ("magic only", b"\x7fELF")):
        r = analyze_bytes(blob, label)
        check(r["format"]["valid"] is False or label == "truncated",
              "%s handled with a report" % label)

    print("[5] CLI end-to-end")
    outdir = os.path.join(tmp, "out")
    rc = subprocess.run([sys.executable, os.path.join(ROOT, "soforensic.py"), sample,
                         "-f", "json,html,md", "-o", outdir, "-q", "--fail-on", "high"],
                        stdout=subprocess.DEVNULL).returncode
    check(rc == 2, "--fail-on high returns exit code 2")
    produced = sorted(os.listdir(outdir))
    check("libevil-armv7.so.html" in produced, "html written")
    check("libevil-armv7.so.json" in produced, "json written")
    check("libevil-armv7.so.md" in produced, "markdown written")

    print("\n%d passed, %d failed" % (PASS, FAIL))
    return 0 if FAIL == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
