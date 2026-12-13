"""
cli.py — command line interface for XCT SOForensic.
"""

from __future__ import annotations

import argparse
import io
import json
import os
import sys
import time
import zipfile
from concurrent.futures import ThreadPoolExecutor

from . import analyzer as A
from . import report as R

SEVERITY_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}

BANNER = "XCT SOForensic %s — static forensics for ELF / Android native libraries" % A.TOOL_VERSION


# ---------------------------------------------------------------------------
# input expansion
# ---------------------------------------------------------------------------

ARCHIVE_EXT = (".apk", ".zip", ".aar", ".jar", ".xapk", ".apks")


def _is_archive(path: str) -> bool:
    low = path.lower()
    if low.endswith(ARCHIVE_EXT):
        return True
    try:
        with open(path, "rb") as fh:
            head = fh.read(4)
        return head[:2] == b"PK"
    except OSError:
        return False


def expand_inputs(paths: list[str], recursive: bool, follow_links: bool = False) -> list[tuple[str, bytes | None, str]]:
    """Return [(display_name, data_or_None, path)] to analyse."""
    jobs: list[tuple[str, bytes | None, str]] = []
    for p in paths:
        if os.path.isdir(p):
            for root, dirs, files in os.walk(p, followlinks=follow_links):
                if not recursive:
                    dirs[:] = []
                for fn in sorted(files):
                    fp = os.path.join(root, fn)
                    if _is_archive(fp):
                        jobs.extend(_archive_jobs(fp))
                    elif _looks_like_elf(fp):
                        jobs.append((fn, None, fp))
        elif os.path.exists(p):
            if _is_archive(p):
                jobs.extend(_archive_jobs(p))
            else:
                jobs.append((os.path.basename(p), None, p))
        else:
            jobs.append((os.path.basename(p), b"", p))  # missing -> reported as error
    return jobs


def _looks_like_elf(path: str) -> bool:
    try:
        with open(path, "rb") as fh:
            return fh.read(4) == b"\x7fELF"
    except OSError:
        return False


def _archive_jobs(archive: str) -> list[tuple[str, bytes | None, str]]:
    """Pull every .so out of an APK/AAR/ZIP; keep it in memory."""
    jobs = []
    try:
        with zipfile.ZipFile(archive) as zf:
            for info in zf.infolist():
                name = info.filename
                if not name.lower().endswith(".so"):
                    continue
                if info.file_size > 256 * 1024 * 1024:
                    continue
                try:
                    data = zf.read(info)
                except (zipfile.BadZipFile, OSError, RuntimeError):
                    continue
                base = os.path.basename(name)
                abi = ""
                parts = name.split("/")
                if len(parts) >= 3 and parts[0] == "lib":
                    abi = parts[1]
                label = "%s [%s]" % (base, abi) if abi else base
                jobs.append((label, data, archive + "!" + name))
    except (zipfile.BadZipFile, OSError) as exc:
        print("  ! cannot open archive %s: %s" % (archive, exc), file=sys.stderr)
    return jobs


# ---------------------------------------------------------------------------
# analysis driver
# ---------------------------------------------------------------------------

def run_one(job: tuple[str, bytes | None, str], deep: bool, top_strings: int) -> dict:
    name, data, path = job
    if data is None:
        try:
            with open(path, "rb") as fh:
                data = fh.read()
        except OSError as exc:
            return _error_report(name, path, str(exc))
    if not data:
        return _error_report(name, path, "file is empty or unreadable")
    rep = A.analyze_bytes(data, path, display_name=name, deep=deep,
                          top_strings=top_strings)
    if os.path.exists(path) and not path.startswith("<"):
        try:
            st = os.stat(path)
            rep["file"]["mtime"] = time.strftime("%Y-%m-%d %H:%M:%S",
                                                 time.localtime(st.st_mtime))
            rep["file"]["mode"] = oct(st.st_mode & 0o777)
        except OSError:
            pass
    return rep


def _error_report(name: str, path: str, error: str) -> dict:
    return {
        "tool": {"name": A.TOOL_NAME, "version": A.TOOL_VERSION, "mode": "static",
                 "generated": time.strftime("%Y-%m-%d %H:%M:%S")},
        "file": {"name": name, "path": path, "size": 0,
                 "hashes": {"md5": "", "sha1": "", "sha256": "", "size": 0}},
        "format": {"valid": False, "error": error},
        "android": {}, "hardening": {}, "sections": [], "segments": [],
        "symbols": {}, "relocations": {}, "strings": {"skipped": True},
        "anomalies": [{"kind": "io_error", "detail": error}],
        "findings": [], "risk": {"score": 0, "level": "unknown"},
        "verdict": "Could not read file: %s" % error,
        "elapsed_ms": 0,
    }


# ---------------------------------------------------------------------------
# output
# ---------------------------------------------------------------------------

def _safe(name: str) -> str:
    keep = "".join(c if c.isalnum() or c in "._-" else "_" for c in name)
    return keep[:120] or "report"


def write_outputs(reports: list[dict], outdir: str, formats: list[str]) -> list[str]:
    os.makedirs(outdir, exist_ok=True)
    written: list[str] = []
    used: dict[str, int] = {}

    for rep in reports:
        base = _safe(rep["file"]["name"])
        if base in used:
            used[base] += 1
            base = "%s_%d" % (base, used[base])
        else:
            used[base] = 1
        if "json" in formats:
            p = os.path.join(outdir, base + ".json")
            with open(p, "w", encoding="utf-8") as fh:
                fh.write(R.render_json(rep))
            written.append(p)
        if "html" in formats:
            p = os.path.join(outdir, base + ".html")
            with open(p, "w", encoding="utf-8") as fh:
                fh.write(R.render_html(rep))
            written.append(p)
        if "md" in formats:
            p = os.path.join(outdir, base + ".md")
            with open(p, "w", encoding="utf-8") as fh:
                fh.write(R.render_markdown(rep))
            written.append(p)

    if len(reports) > 1:
        if "html" in formats:
            p = os.path.join(outdir, "index.html")
            with open(p, "w", encoding="utf-8") as fh:
                fh.write(R.render_index_html(reports))
            written.append(p)
        if "json" in formats:
            p = os.path.join(outdir, "summary.json")
            with open(p, "w", encoding="utf-8") as fh:
                json.dump({"count": len(reports),
                           "reports": [{"file": r["file"]["name"],
                                        "sha256": r["file"]["hashes"]["sha256"],
                                        "abi": r["android"].get("abi"),
                                        "risk": r["risk"],
                                        "findings": [f["title"] for f in r["findings"]]}
                                       for r in reports]},
                          fh, indent=2, ensure_ascii=False)
            written.append(p)
    return written


# ---------------------------------------------------------------------------
# cli
# ---------------------------------------------------------------------------

def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="xct-soforensic",
        description="Static forensic triage for ELF shared libraries (Android "
                    "armeabi-v7a / arm64-v8a / x86). Works offline, no dependencies.",
        epilog="examples:\n"
               "  xct-soforensic libfoo.so\n"
               "  xct-soforensic libfoo.so -f console,json,html -o report/\n"
               "  xct-soforensic app.apk -f html -o report/          # every .so inside\n"
               "  xct-soforensic samples/ --recursive -f json,html\n",
        formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("paths", nargs="+", help="files, directories, or APK/ZIP archives")
    p.add_argument("-o", "--out", default=None,
                   help="output directory (default: soforensic-report-<timestamp>)")
    p.add_argument("-f", "--format", default="console",
                   help="comma list of: console,json,html,md (default: console)")
    p.add_argument("--no-color", action="store_true", help="disable ANSI colors")
    p.add_argument("--no-strings", action="store_true",
                   help="skip string/IOC mining (structure only, much faster)")
    p.add_argument("--top-strings", type=int, default=40,
                   help="how many raw strings to keep in the report (default 40)")
    p.add_argument("--workers", type=int, default=min(8, (os.cpu_count() or 4)),
                   help="parallel analysis workers (default: min(8, cpus))")
    p.add_argument("--no-recursive", action="store_true",
                   help="do not descend into sub-directories")
    p.add_argument("--min-severity", default="info",
                   choices=["info", "low", "medium", "high", "critical"],
                   help="only print findings at or above this severity")
    p.add_argument("--fail-on", default="none",
                   choices=["none", "low", "medium", "high", "critical"],
                   help="exit code 2 if any sample reaches this risk level")
    p.add_argument("-q", "--quiet", action="store_true",
                   help="suppress console report (only write files)")
    p.add_argument("--stats", action="store_true",
                   help="print a one-line-per-file summary table instead of full reports")
    p.add_argument("--version", action="version", version=BANNER)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    formats = [f.strip().lower() for f in args.format.split(",") if f.strip()]
    for f in formats:
        if f not in ("console", "json", "html", "md"):
            print("unknown format: %s" % f, file=sys.stderr)
            return 1

    jobs = expand_inputs(args.paths, recursive=not args.no_recursive)
    if not jobs:
        print("no ELF files / archives found in: %s" % " ".join(args.paths),
              file=sys.stderr)
        return 1

    if not args.quiet:
        print(BANNER)
        print("analysing %d sample(s)…" % len(jobs))

    reports: list[dict] = []
    if len(jobs) == 1 or args.workers <= 1:
        for job in jobs:
            reports.append(run_one(job, not args.no_strings, args.top_strings))
    else:
        with ThreadPoolExecutor(max_workers=args.workers) as pool:
            futures = [pool.submit(run_one, j, not args.no_strings, args.top_strings)
                       for j in jobs]
            for fut in futures:
                reports.append(fut.result())

    min_rank = SEVERITY_RANK[args.min_severity]

    if args.stats:
        print("\n%-46s %-22s %6s %-9s %s" % ("LIBRARY", "ABI", "RISK", "LEVEL", "TOP FINDING"))
        print("-" * 118)
        for r in sorted(reports, key=lambda x: -x["risk"]["score"]):
            top = r["findings"][0]["title"] if r["findings"] else "—"
            print("%-46s %-22s %6d %-9s %s" % (
                r["file"]["name"][:46], (r["android"].get("abi") or "—")[:22],
                r["risk"]["score"], r["risk"]["level"].upper(), top[:48]))
        print("-" * 118)
        print("%d sample(s), %d critical, %d high, %d medium, %d low" % (
            len(reports),
            sum(1 for r in reports if r["risk"]["level"] == "critical"),
            sum(1 for r in reports if r["risk"]["level"] == "high"),
            sum(1 for r in reports if r["risk"]["level"] == "medium"),
            sum(1 for r in reports if r["risk"]["level"] == "low")))
    elif "console" in formats and not args.quiet:
        for i, rep in enumerate(reports):
            if i:
                print()
            view = _filter_view(rep, min_rank)
            print(R.render_console(view, color=not args.no_color))

    if any(f in formats for f in ("json", "html", "md")):
        outdir = args.out or ("soforensic-report-" + time.strftime("%Y%m%d-%H%M%S"))
        written = write_outputs(reports, outdir, formats)
        if not args.quiet:
            print("\nwrote %d file(s) to %s" % (len(written), os.path.abspath(outdir)))
            for p in written[:12]:
                print("  %s" % p)
            if len(written) > 12:
                print("  … %d more" % (len(written) - 12))

    if args.fail_on != "none":
        threshold = SEVERITY_RANK[args.fail_on]
        if any(SEVERITY_RANK.get(r["risk"]["level"], -1) >= threshold for r in reports):
            return 2
    return 0


def _filter_view(rep: dict, min_rank: int) -> dict:
    """Copy of the report with findings below min_rank removed (console only)."""
    if min_rank <= 0:
        return rep
    view = dict(rep)
    view["findings"] = [f for f in rep.get("findings", [])
                        if SEVERITY_RANK.get(f["severity"], 0) >= min_rank]
    return view


if __name__ == "__main__":
    raise SystemExit(main())
