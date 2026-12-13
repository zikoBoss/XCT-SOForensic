"""
report.py — renderers for the forensic report: console, JSON, Markdown, HTML.
"""

from __future__ import annotations

import html
import json

SEV_ORDER = ["critical", "high", "medium", "low", "info"]

SEV_COLOR = {
    "critical": "\033[97;41m",
    "high": "\033[91m",
    "medium": "\033[93m",
    "low": "\033[96m",
    "info": "\033[90m",
}
RESET = "\033[0m"
BOLD = "\033[1m"
DIM = "\033[2m"

LEVEL_COLOR = {"critical": "\033[97;41m", "high": "\033[91m",
               "medium": "\033[93m", "low": "\033[92m", "unknown": "\033[90m"}

RISK_HEX = {"critical": "#e5484d", "high": "#f76808", "medium": "#f5a524",
            "low": "#30a46c", "unknown": "#8b8d98"}


# ---------------------------------------------------------------------------
# console
# ---------------------------------------------------------------------------

def render_console(rep: dict, color: bool = True, width: int = 78) -> str:
    def c(code: str, text: str) -> str:
        return "%s%s%s" % (code, text, RESET) if color else text

    out: list[str] = []
    line = "─" * width
    out.append(c(BOLD, line))
    meta = rep.get("format", {})
    risk = rep.get("risk", {})
    name = rep["file"]["name"]
    lvl = risk.get("level", "unknown").upper()
    score = risk.get("score", 0)
    header = " %s   [%s %s/100]" % (name, lvl, score)
    out.append(c(BOLD, header))
    out.append(c(BOLD, line))

    if not meta.get("valid", True):
        out.append("  %s  %s" % (c("\033[91m", "INVALID ELF"),
                                 meta.get("error", "")))
        return "\n".join(out)

    h = rep["file"]["hashes"]
    out.append("  %-10s %s" % ("SHA256", h["sha256"]))
    out.append("  %-10s %s" % ("MD5", h["md5"]))
    out.append("  %-10s %d bytes" % ("SIZE", h["size"]))
    out.append("  %-10s %s %s %s-bit %s-endian %s" % (
        "FORMAT", meta["arch"], meta["type"], meta["bits"],
        meta["endian"], meta["elf_class"]))
    andr = rep.get("android", {})
    abi_line = andr.get("abi") or "-"
    out.append("  %-10s %s%s" % ("ABI", abi_line,
                                 "  API %s" % andr["api_level"] if andr.get("api_level") else ""))
    if andr.get("soname"):
        out.append("  %-10s %s" % ("SONAME", andr["soname"]))
    if andr.get("needed"):
        out.append("  %-10s %s" % ("NEEDED", ", ".join(andr["needed"][:8])))
    if andr.get("build_id"):
        out.append("  %-10s %s" % ("BUILD-ID", andr["build_id"]))
    attrs = andr.get("arm_attributes") or {}
    if attrs:
        bits = []
        for k, label in (("cpu_name", "cpu"), ("cpu_arch", "arch"),
                         ("cpu_arch_profile", "profile"), ("thumb_isa_use", "thumb"),
                         ("fp_arch", "fp"), ("abi_enum_size", "enum")):
            if attrs.get(k) not in (None, ""):
                bits.append("%s=%s" % (label, attrs[k]))
        out.append("  %-10s %s" % ("ARM ATTRS", "  ".join(bits)))
    if andr.get("toolchain"):
        out.append("  %-10s %s" % ("COMMENT", andr["toolchain"][:120]))

    hd = rep.get("hardening", {})
    flags = []
    flags.append("PIE:%s" % hd.get("pie", "?"))
    flags.append("RELRO:%s" % hd.get("relro", "?"))
    flags.append("NX:%s" % hd.get("nx", "?"))
    flags.append("Canary:%s" % ("yes" if hd.get("stack_canary") else "no"))
    flags.append("FORTIFY:%s" % ("yes" if hd.get("fortify_source") else "no"))
    flags.append("STRIPPED:%s" % ("yes" if hd.get("stripped") else "no"))
    out.append("  %-10s %s" % ("HARDENING", "  ".join(flags)))

    sym = rep.get("symbols", {})
    if sym.get("imphash"):
        out.append("  %-10s %s" % ("IMPHASH", sym["imphash"]))
    out.append("  %-10s %d exported / %d imported  JNI:%d  obfuscated:%d" % (
        "SYMBOLS", sym.get("exported_count", 0), sym.get("imported_count", 0),
        len(sym.get("jni_exports", [])), sym.get("obfuscated_export_count", 0)))

    rel = rep.get("relocations", {})
    if rel:
        out.append("  %-10s %d total, %d to executable code" % (
            "RELOCS", rel.get("total", 0), rel.get("text_relocations", 0)))

    # findings
    out.append("")
    findings = rep.get("findings", [])
    if findings:
        out.append(c(BOLD, " FINDINGS (%d)" % len(findings)))
        for i, f in enumerate(findings, 1):
            sev = f["severity"]
            tag = c(SEV_COLOR.get(sev, ""), "[%-8s]" % sev.upper())
            out.append("  %2d. %s %s" % (i, tag, f["title"]))
            detail = f.get("detail", "")
            if detail:
                out.append("      %s" % c(DIM, detail[:200]))
            ev = f.get("evidence") or []
            if ev:
                out.append("      %s" % c(DIM, "• " + "  • ".join(str(e)[:60] for e in ev[:4])))
    else:
        out.append(" FINDINGS: none")

    # strings summary
    st = rep.get("strings", {})
    if st and not st.get("skipped"):
        iocs = st.get("iocs", {})
        counts = {k: len(v) for k, v in iocs.items() if v}
        if counts:
            out.append("")
            out.append(c(BOLD, " INDICATORS"))
            for k, v in sorted(counts.items(), key=lambda kv: -kv[1]):
                out.append("  %-22s %d" % (k, v))

    # anomalies
    an = rep.get("anomalies", [])
    if an:
        out.append("")
        out.append(c(BOLD, " STRUCTURAL ANOMALIES (%d)" % len(an)))
        for a in an[:12]:
            out.append("  - %s: %s" % (a["kind"], a["detail"][:160]))

    out.append("")
    out.append(" VERDICT: %s" % rep.get("verdict", ""))
    out.append(c(DIM, " analysed in %d ms" % rep.get("elapsed_ms", 0)))
    return "\n".join(out)


# ---------------------------------------------------------------------------
# json / markdown
# ---------------------------------------------------------------------------

def render_json(rep) -> str:
    if isinstance(rep, list):
        payload = {"tool": {"name": "XCT SOForensic"}, "reports": rep,
                   "count": len(rep)}
    else:
        payload = rep
    return json.dumps(payload, indent=2, ensure_ascii=False, default=str)


def render_markdown(rep: dict) -> str:
    meta = rep.get("format", {})
    risk = rep.get("risk", {})
    out = ["# Forensic report: `%s`" % rep["file"]["name"], ""]
    out.append("**Risk:** %s (%s/100)  " % (risk.get("level", "?").upper(),
                                            risk.get("score", 0)))
    out.append("**Verdict:** %s" % rep.get("verdict", ""))
    out.append("")
    out.append("## File")
    out.append("")
    h = rep["file"]["hashes"]
    out.append("| field | value |")
    out.append("|---|---|")
    out.append("| path | `%s` |" % rep["file"].get("path", ""))
    out.append("| size | %d bytes |" % h["size"])
    out.append("| md5 | `%s` |" % h["md5"])
    out.append("| sha1 | `%s` |" % h["sha1"])
    out.append("| sha256 | `%s` |" % h["sha256"])
    out.append("| generated | %s |" % rep["tool"].get("generated", ""))
    out.append("")
    out.append("## Format")
    out.append("")
    out.append("| field | value |")
    out.append("|---|---|")
    for k in ("arch", "type", "bits", "endian", "elf_class", "machine", "entry"):
        if k in meta:
            out.append("| %s | %s |" % (k, meta[k]))
    andr = rep.get("android", {})
    for k in ("abi", "api_level", "soname", "build_id", "toolchain", "rpath"):
        v = andr.get(k)
        if v:
            out.append("| %s | %s |" % (k, v if not isinstance(v, list) else ", ".join(v)))
    if andr.get("needed"):
        out.append("| NEEDED | %s |" % ", ".join(andr["needed"]))
    out.append("")
    hd = rep.get("hardening", {})
    out.append("## Hardening")
    out.append("")
    out.append("| control | state |")
    out.append("|---|---|")
    for k in ("pie", "relro", "bind_now", "nx", "stack_canary",
              "fortify_source", "text_relocations", "rwx_segments", "stripped"):
        out.append("| %s | %s |" % (k, hd.get(k)))
    out.append("")
    out.append("## Findings")
    out.append("")
    if rep.get("findings"):
        out.append("| # | severity | finding | detail |")
        out.append("|---|---|---|---|")
        for i, f in enumerate(rep["findings"], 1):
            out.append("| %d | %s | %s | %s |" % (
                i, f["severity"].upper(), f["title"],
                f["detail"].replace("|", "\\|")))
    else:
        out.append("_No findings._")
    out.append("")
    if rep.get("anomalies"):
        out.append("## Structural anomalies")
        out.append("")
        for a in rep["anomalies"]:
            out.append("- `%s` — %s" % (a["kind"], a["detail"]))
        out.append("")
    sym = rep.get("symbols", {})
    if sym.get("jni_exports"):
        out.append("## JNI exports")
        out.append("")
        for n in sym["jni_exports"][:60]:
            out.append("- `%s`" % n)
        out.append("")
    if sym.get("imports_by_library"):
        out.append("## Imports by library")
        out.append("")
        for lib, syms in sym["imports_by_library"].items():
            out.append("**%s** (%d): %s" % (lib, len(syms), ", ".join(syms[:20])))
            out.append("")
    st = rep.get("strings", {})
    if st and not st.get("skipped"):
        out.append("## Indicators")
        out.append("")
        for k, vals in st.get("iocs", {}).items():
            if vals:
                out.append("**%s** (%d)" % (k, len(vals)))
                out.append("")
                for v in vals[:15]:
                    out.append("- `%s`" % v["value"])
                out.append("")
    return "\n".join(out)


# ---------------------------------------------------------------------------
# html
# ---------------------------------------------------------------------------

CSS = """
:root{
  --bg:#0d1117; --panel:#151b23; --panel2:#1b232e; --line:#283241;
  --fg:#e6edf3; --muted:#8b98a5; --accent:#4493f8;
  --critical:#e5484d; --high:#f76808; --medium:#f5a524; --low:#30a46c;
  --info:#8b98a5;
}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--fg);
  font:14px/1.55 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,"Helvetica Neue",Arial,"Noto Sans Arabic",sans-serif}
.wrap{max-width:1180px;margin:0 auto;padding:28px 20px 80px}
h1,h2,h3{margin:0 0 10px;font-weight:650;letter-spacing:-0.01em}
h1{font-size:24px}
h2{font-size:16px;text-transform:uppercase;letter-spacing:.08em;color:var(--muted);
  margin:34px 0 12px;border-bottom:1px solid var(--line);padding-bottom:8px}
h3{font-size:14px;color:var(--muted);text-transform:uppercase;letter-spacing:.06em}
code,.mono{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:12.5px}
a{color:var(--accent);text-decoration:none}
a:hover{text-decoration:underline}
.top{display:flex;flex-wrap:wrap;gap:18px;align-items:flex-start;justify-content:space-between;margin-bottom:18px}
.title{display:flex;flex-direction:column;gap:6px;min-width:280px}
.sub{color:var(--muted);font-size:13px}
.badge{display:inline-block;padding:2px 9px;border-radius:999px;font-size:11.5px;
  font-weight:700;letter-spacing:.06em;text-transform:uppercase}
.badge.critical{background:rgba(229,72,77,.16);color:var(--critical);border:1px solid rgba(229,72,77,.45)}
.badge.high{background:rgba(247,104,8,.14);color:var(--high);border:1px solid rgba(247,104,8,.42)}
.badge.medium{background:rgba(245,165,36,.14);color:var(--medium);border:1px solid rgba(245,165,36,.42)}
.badge.low{background:rgba(48,164,108,.14);color:var(--low);border:1px solid rgba(48,164,108,.42)}
.badge.info,.badge.unknown{background:rgba(139,152,165,.14);color:var(--info);border:1px solid rgba(139,152,165,.35)}
.score{display:flex;flex-direction:column;gap:8px;min-width:230px}
.score .num{font-size:38px;font-weight:700;line-height:1}
.score .num small{font-size:13px;color:var(--muted);font-weight:400}
.bar{height:8px;border-radius:99px;background:#20262f;overflow:hidden}
.bar > i{display:block;height:100%;border-radius:99px}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(215px,1fr));gap:12px}
.card{background:var(--panel);border:1px solid var(--line);border-radius:10px;padding:14px}
.card .k{color:var(--muted);font-size:11.5px;text-transform:uppercase;letter-spacing:.07em;margin-bottom:6px}
.card .v{font-size:14px;word-break:break-word}
table{width:100%;border-collapse:collapse;background:var(--panel);
  border:1px solid var(--line);border-radius:10px;overflow:hidden}
th,td{text-align:left;padding:8px 11px;border-bottom:1px solid var(--line);
  vertical-align:top;font-size:13px}
th{background:var(--panel2);color:var(--muted);font-weight:600;font-size:11.5px;
  text-transform:uppercase;letter-spacing:.06em;position:sticky;top:0}
tr:last-child td{border-bottom:none}
tr:hover td{background:rgba(255,255,255,.02)}
td.num,th.num{text-align:right;font-variant-numeric:tabular-nums}
.sev{font-weight:700;font-size:11px;letter-spacing:.05em}
.sev.critical{color:var(--critical)} .sev.high{color:var(--high)}
.sev.medium{color:var(--medium)} .sev.low{color:var(--low)} .sev.info{color:var(--info)}
.grid2{display:grid;grid-template-columns:1fr 1fr;gap:18px}
@media(max-width:820px){.grid2{grid-template-columns:1fr}}
.kv{display:grid;grid-template-columns:150px 1fr;gap:6px 14px;background:var(--panel);
  border:1px solid var(--line);border-radius:10px;padding:14px}
.kv .k{color:var(--muted)}
.kv .v{word-break:break-all}
.hash{font-family:ui-monospace,Menlo,monospace;font-size:12px;word-break:break-all;
  background:var(--panel);border:1px solid var(--line);border-radius:8px;padding:10px 12px;margin-bottom:8px}
.hash b{display:inline-block;width:74px;color:var(--muted);font-weight:500}
.pill{display:inline-block;padding:1px 7px;border-radius:6px;background:#1f2733;
  border:1px solid var(--line);font-size:11.5px;margin:2px 3px 2px 0}
.ent{display:inline-block;width:52px;height:5px;border-radius:99px;background:#20262f;vertical-align:middle;margin-right:6px}
.ent > i{display:block;height:100%;border-radius:99px}
details{margin:6px 0}
summary{cursor:pointer;color:var(--accent)}
.foot{margin-top:40px;color:var(--muted);font-size:12px;border-top:1px solid var(--line);padding-top:14px}
.verdict{background:linear-gradient(180deg,rgba(68,147,248,.10),rgba(68,147,248,.02));
  border:1px solid rgba(68,147,248,.30);border-radius:10px;padding:14px 16px;margin:18px 0}
.hide{display:none}
input.filter{background:var(--panel);border:1px solid var(--line);color:var(--fg);
  border-radius:8px;padding:8px 10px;width:260px;font-size:13px}
"""

JS = """
function filterTable(inputId, tableId){
  const q = document.getElementById(inputId).value.toLowerCase();
  document.querySelectorAll('#'+tableId+' tbody tr').forEach(tr=>{
    tr.style.display = tr.innerText.toLowerCase().includes(q) ? '' : 'none';
  });
}
"""


def _e(x) -> str:
    return html.escape(str(x), quote=True)


def _sev_badge(sev: str) -> str:
    return '<span class="badge %s">%s</span>' % (_e(sev), _e(sev.upper()))


def render_html(rep: dict, title: str | None = None) -> str:
    meta = rep.get("format", {})
    risk = rep.get("risk", {})
    lvl = risk.get("level", "unknown")
    score = risk.get("score", 0)
    andr = rep.get("android", {})
    hd = rep.get("hardening", {})
    sym = rep.get("symbols", {})
    st = rep.get("strings", {})
    h = rep["file"]["hashes"]
    color = RISK_HEX.get(lvl, "#8b8d98")

    parts: list[str] = []
    parts.append("<!doctype html><html lang='en'><head><meta charset='utf-8'>")
    parts.append("<meta name='viewport' content='width=device-width,initial-scale=1'>")
    parts.append("<title>%s — forensic report</title>" % _e(title or rep["file"]["name"]))
    parts.append("<style>%s</style></head><body><div class='wrap'>" % CSS)

    # header
    parts.append("<div class='top'><div class='title'>")
    parts.append("<h1 class='mono'>%s</h1>" % _e(rep["file"]["name"]))
    parts.append("<div class='sub'>static ELF / Android native library triage · "
                 "%s %s · %s</div>" % (_e(meta.get("arch", "")),
                                       _e(meta.get("type", "")),
                                       _e(rep["tool"].get("generated", ""))))
    parts.append("</div><div class='score'>")
    parts.append("<div class='num' style='color:%s'>%d<small>/100 &nbsp;%s</small></div>"
                 % (color, score, _sev_badge(lvl)))
    parts.append("<div class='bar'><i style='width:%d%%;background:%s'></i></div>"
                 % (score, color))
    parts.append("<div class='sub'>risk score = weighted findings</div>")
    parts.append("</div></div>")

    if not meta.get("valid", True):
        parts.append("<div class='verdict'><b>Not a valid ELF image.</b> %s</div>"
                     % _e(meta.get("error", "")))
        parts.append("</div></body></html>")
        return "".join(parts)

    parts.append("<div class='verdict'><b>Verdict.</b> %s</div>" % _e(rep.get("verdict", "")))

    # hashes
    for algo in ("sha256", "sha1", "md5"):
        parts.append("<div class='hash'><b>%s</b>%s</div>" % (algo.upper(), _e(h[algo])))

    # cards
    parts.append("<h2>Profile</h2><div class='cards'>")
    cards = [
        ("Architecture", "%s · %s-bit · %s-endian" % (meta.get("arch", "?"),
                                                      meta.get("bits", "?"),
                                                      meta.get("endian", "?"))),
        ("ELF type", meta.get("type", "?")),
        ("ABI", andr.get("abi") or "—"),
        ("Android API", andr.get("api_level") or "—"),
        ("SONAME", andr.get("soname") or "—"),
        ("Build ID", andr.get("build_id") or "—"),
        ("Size", "%d bytes" % h["size"]),
        ("Sections / Segments", "%s / %s" % (meta.get("section_count"),
                                             meta.get("segment_count"))),
        ("Symbols", "%d exported · %d imported" % (sym.get("exported_count", 0),
                                                  sym.get("imported_count", 0))),
        ("JNI exports", len(sym.get("jni_exports", []))),
        ("Toolchain", andr.get("toolchain") or "—"),
    ]
    for k, v in cards:
        parts.append("<div class='card'><div class='k'>%s</div><div class='v'>%s</div></div>"
                     % (_e(k), _e(v)))
    parts.append("</div>")

    # findings
    parts.append("<h2>Findings (%d)</h2>" % len(rep.get("findings", [])))
    if rep.get("findings"):
        parts.append("<table id='ftab'><thead><tr><th style='width:34px'>#</th>"
                     "<th style='width:96px'>Severity</th><th>Finding</th>"
                     "<th>Detail / evidence</th></tr></thead><tbody>")
        for i, f in enumerate(rep["findings"], 1):
            ev = ""
            if f.get("evidence"):
                ev = "<div class='sub mono' style='margin-top:6px'>%s</div>" % _e(
                    " · ".join(str(x) for x in f["evidence"][:8]))
            parts.append("<tr><td class='num'>%d</td><td><span class='sev %s'>%s</span></td>"
                         "<td><b>%s</b></td><td>%s%s</td></tr>"
                         % (i, _e(f["severity"]), _e(f["severity"].upper()),
                            _e(f["title"]), _e(f.get("detail", "")), ev))
        parts.append("</tbody></table>")
    else:
        parts.append("<div class='card'>No findings.</div>")

    # hardening + anomalies
    parts.append("<h2>Hardening &amp; anomalies</h2><div class='grid2'>")
    parts.append("<div class='kv'>")
    for k in ("pie", "relro", "bind_now", "nx", "stack_canary", "fortify_source",
              "text_relocations", "rwx_segments", "symbolic", "stripped"):
        v = hd.get(k)
        parts.append("<div class='k'>%s</div><div class='v'>%s</div>"
                     % (_e(k), _e(v)))
    parts.append("</div>")
    parts.append("<div class='kv' style='grid-template-columns:1fr'>")
    if rep.get("anomalies"):
        for a in rep["anomalies"]:
            parts.append("<div class='v'><span class='pill'>%s</span> %s</div>"
                         % (_e(a["kind"]), _e(a["detail"])))
    else:
        parts.append("<div class='v sub'>No structural anomalies detected.</div>")
    parts.append("</div></div>")

    # dependencies
    parts.append("<h2>Dependencies</h2><div class='card'>")
    if andr.get("needed"):
        parts.append("".join("<span class='pill mono'>%s</span>" % _e(n)
                             for n in andr["needed"]))
    else:
        parts.append("<span class='sub'>none</span>")
    if andr.get("rpath"):
        parts.append("<div class='sub' style='margin-top:8px'>RPATH/RUNPATH: %s</div>"
                     % _e(", ".join(andr["rpath"])))
    parts.append("</div>")

    # sections
    parts.append("<h2>Sections (%d)</h2>" % len(rep.get("sections", [])))
    if rep.get("sections"):
        parts.append("<table><thead><tr><th class='num'>#</th><th>Name</th><th>Type</th>"
                     "<th>Perm</th><th class='num'>Vaddr</th><th class='num'>Offset</th>"
                     "<th class='num'>Size</th><th>Entropy</th></tr></thead><tbody>")
        for s in rep["sections"]:
            ent = s.get("entropy", 0)
            pw = min(100, int(ent / 8 * 100))
            ecol = "#30a46c" if ent < 6.5 else ("#f5a524" if ent < 7.2 else "#e5484d")
            parts.append(
                "<tr><td class='num'>%d</td><td class='mono'>%s</td><td class='mono'>%s</td>"
                "<td class='mono'>%s</td><td class='num mono'>%#x</td>"
                "<td class='num mono'>%#x</td><td class='num mono'>%d</td>"
                "<td><span class='ent'><i style='width:%d%%;background:%s'></i></span>"
                "<span class='mono'>%.2f</span></td></tr>"
                % (s["index"], _e(s["name"] or "—"), _e(s["type"]), _e(s["flags"]),
                   s["addr"], s["offset"], s["size"], pw, ecol, ent))
        parts.append("</tbody></table>")

    # segments
    if rep.get("segments"):
        parts.append("<h2>Segments (%d)</h2><table><thead><tr><th class='num'>#</th>"
                     "<th>Type</th><th>Perm</th><th class='num'>Vaddr</th>"
                     "<th class='num'>Filesz</th><th class='num'>Memsz</th>"
                     "<th class='num'>Align</th></tr></thead><tbody>"
                     % len(rep["segments"]))
        for s in rep["segments"]:
            parts.append("<tr><td class='num'>%d</td><td class='mono'>%s</td>"
                         "<td class='mono'>%s</td><td class='num mono'>%#x</td>"
                         "<td class='num mono'>%#x</td><td class='num mono'>%#x</td>"
                         "<td class='num mono'>%#x</td></tr>"
                         % (s["index"], _e(s["type"]), _e(s["flags"]), s["vaddr"],
                            s["filesz"], s["memsz"], s["align"]))
        parts.append("</tbody></table>")

    # indicators
    iocs = st.get("iocs", {}) if st and not st.get("skipped") else {}
    if any(iocs.values()):
        parts.append("<h2>Indicators</h2><div class='grid2'>")
        for key in ("urls", "ipv4", "domains", "unix_paths", "emails", "base64_blobs",
                    "btc_addresses", "eth_addresses", "user_agents", "windows_paths",
                    "hex_blobs", "high_entropy_strings"):
            vals = iocs.get(key) or []
            if not vals:
                continue
            parts.append("<div class='card'><h3>%s · %d</h3>" % (_e(key), len(vals)))
            for v in vals[:25]:
                parts.append("<div class='mono' style='word-break:break-all;font-size:12px'>%s</div>"
                             % _e(v["value"][:160]))
            if len(vals) > 25:
                parts.append("<div class='sub'>… %d more</div>" % (len(vals) - 25))
            parts.append("</div>")
        parts.append("</div>")

    # keyword hits
    hits = st.get("keyword_hits", []) if st else []
    if hits:
        parts.append("<h2>Matched signatures (%d)</h2>" % len(hits))
        parts.append("<table><thead><tr><th>Severity</th><th>Category</th><th>Signature</th>"
                     "<th class='num'>Hits</th><th>Examples</th></tr></thead><tbody>")
        for hit in hits[:80]:
            parts.append("<tr><td><span class='sev %s'>%s</span></td><td class='mono'>%s</td>"
                         "<td><b>%s</b><div class='sub'>%s</div></td><td class='num'>%d</td>"
                         "<td class='mono sub'>%s</td></tr>"
                         % (_e(hit["severity"]), _e(hit["severity"].upper()),
                            _e(hit["category"]), _e(hit["keyword"]),
                            _e(hit["label"]), hit["count"],
                            _e(" · ".join(hit.get("examples", [])[:2])[:180])))
        parts.append("</tbody></table>")

    # imports by library
    if sym.get("imports_by_library"):
        parts.append("<h2>Imports by library</h2>")
        for lib, syms in sym["imports_by_library"].items():
            parts.append("<details><summary><b>%s</b> — %d symbol(s)</summary>"
                         "<div class='card mono' style='margin-top:8px'>%s</div></details>"
                         % (_e(lib), len(syms),
                            ", ".join(_e(s) for s in syms[:80])))

    # jni
    if sym.get("jni_exports"):
        parts.append("<h2>JNI exports (%d)</h2><div class='card mono' style='font-size:12px'>"
                     % len(sym["jni_exports"]))
        parts.append("<br>".join(_e(n) for n in sym["jni_exports"][:120]))
        parts.append("</div>")

    # raw strings
    sample = st.get("sample", []) if st else []
    if sample:
        parts.append("<h2>String sample</h2><div class='card mono' style='font-size:12px;"
                     "max-height:420px;overflow:auto;white-space:pre-wrap'>%s</div>"
                     % _e("\n".join(sample[:40])))

    parts.append("<div class='foot'>Generated by %s %s · static analysis only, "
                 "the sample was never executed. Findings are heuristics and must be "
                 "correlated with dynamic analysis.</div>"
                 % (_e(rep["tool"]["name"]), _e(rep["tool"]["version"])))
    parts.append("</div><script>%s</script></body></html>" % JS)
    return "".join(parts)


def render_index_html(reports: list[dict], title: str = "Batch triage") -> str:
    parts = ["<!doctype html><html lang='en'><head><meta charset='utf-8'>",
             "<meta name='viewport' content='width=device-width,initial-scale=1'>",
             "<title>%s</title><style>%s</style></head><body><div class='wrap'>"
             % (_e(title), CSS)]
    parts.append("<h1>%s</h1>" % _e(title))
    crit = sum(1 for r in reports if r["risk"]["level"] == "critical")
    high = sum(1 for r in reports if r["risk"]["level"] == "high")
    med = sum(1 for r in reports if r["risk"]["level"] == "medium")
    low = sum(1 for r in reports if r["risk"]["level"] == "low")
    parts.append("<div class='cards' style='margin:18px 0'>")
    for k, v, c in (("Libraries", len(reports), "#4493f8"),
                    ("Critical", crit, RISK_HEX["critical"]),
                    ("High", high, RISK_HEX["high"]),
                    ("Medium", med, RISK_HEX["medium"]),
                    ("Low", low, RISK_HEX["low"])):
        parts.append("<div class='card'><div class='k'>%s</div><div class='v' "
                     "style='font-size:26px;font-weight:700;color:%s'>%d</div></div>"
                     % (k, c, v))
    parts.append("</div>")
    parts.append("<p><input class='filter' id='q' placeholder='filter by name…' "
                 "oninput=\"filterTable('q','t')\"></p>")
    parts.append("<table id='t'><thead><tr><th>Library</th><th>ABI</th>"
                 "<th class='num'>Risk</th><th>Level</th><th>Top findings</th></tr></thead><tbody>")
    for r in sorted(reports, key=lambda x: -x["risk"]["score"]):
        lvl = r["risk"]["level"]
        top = ", ".join(f["title"] for f in r["findings"][:3]) or "—"
        parts.append("<tr><td><a class='mono' href='%s.html'>%s</a></td><td>%s</td>"
                     "<td class='num'>%d</td><td><span class='badge %s'>%s</span></td>"
                     "<td class='sub'>%s</td></tr>"
                     % (_e(r["file"]["name"]), _e(r["file"]["name"]),
                        _e(r.get("android", {}).get("abi") or "—"),
                        r["risk"]["score"], _e(lvl), _e(lvl.upper()), _e(top[:180])))
    parts.append("</tbody></table>")
    parts.append("<div class='foot'>Generated by XCT SOForensic · static analysis only</div>")
    parts.append("</div><script>%s</script></body></html>" % JS)
    return "".join(parts)
