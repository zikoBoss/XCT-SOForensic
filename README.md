<div align="center">

# XCT SOForensic

### Static forensic triage for Android native libraries and ELF binaries

**Inspect the evidence. Score the risk. Never execute the sample.**

[![Python](https://img.shields.io/badge/Python-3.8%2B-3776AB?style=for-the-badge&logo=python&logoColor=white)](https://www.python.org/)
[![Android](https://img.shields.io/badge/Android-native%20libraries-3DDC84?style=for-the-badge&logo=android&logoColor=white)](https://developer.android.com/ndk)
[![Linux](https://img.shields.io/badge/Linux-ELF-FCC624?style=for-the-badge&logo=linux&logoColor=black)](https://en.wikipedia.org/wiki/Executable_and_Linkable_Format)
[![HTML5](https://img.shields.io/badge/Reports-HTML5-E34F26?style=for-the-badge&logo=html5&logoColor=white)](#reports)
[![JSON](https://img.shields.io/badge/Reports-JSON-000000?style=for-the-badge&logo=json&logoColor=white)](#reports)
[![Markdown](https://img.shields.io/badge/Reports-Markdown-000000?style=for-the-badge&logo=markdown&logoColor=white)](#reports)
[![GitHub Actions](https://img.shields.io/badge/CI-GitHub%20Actions-2088FF?style=for-the-badge&logo=githubactions&logoColor=white)](https://github.com/zikoBoss/XCT-SOForensic/actions)
[![Telegram](https://img.shields.io/badge/Telegram-XCT%20Team-26A5E4?style=for-the-badge&logo=telegram&logoColor=white)](https://t.me/XcT_v_TeaM)

<p>
  <img src="https://cdn.simpleicons.org/python/3776AB" width="42" alt="Python" />
  <img src="https://cdn.simpleicons.org/android/3DDC84" width="42" alt="Android" />
  <img src="https://cdn.simpleicons.org/linux/FCC624" width="42" alt="Linux" />
  <img src="https://cdn.simpleicons.org/html5/E34F26" width="42" alt="HTML5" />
  <img src="https://cdn.simpleicons.org/json/FFFFFF" width="42" alt="JSON" />
  <img src="https://cdn.simpleicons.org/markdown/FFFFFF" width="42" alt="Markdown" />
  <img src="https://cdn.simpleicons.org/githubactions/2088FF" width="42" alt="GitHub Actions" />
  <a href="https://t.me/XcT_v_TeaM"><img src="https://cdn.simpleicons.org/telegram/26A5E4" width="42" alt="Telegram" /></a>
</p>

**[Join XCT on Telegram](https://t.me/XcT_v_TeaM)** · **[All XCT channels](https://t.me/addlist/3dwlxi0W74Q1ZDM8)** · **[XCT website](https://xct.codes)**

</div>

---

## What is XCT SOForensic?

**XCT SOForensic** is a dependency-free command-line tool for static forensic triage of Android native libraries (`lib*.so`) and other ELF binaries. It is written from scratch using only the Python standard library: no `pip install`, no network access, and no execution of the sample.

It parses the ELF structure, extracts evidence, evaluates hardening and suspicious indicators, calculates a transparent **0–100 risk score**, and produces reports suitable for a terminal, an investigation file, a CI gate, or a security pipeline.

> The sample is **never executed** and is **never uploaded**. Analysis happens locally, in memory.

## Why use it?

- **Zero dependencies** — Python 3.8+ standard library only.
- **Android-first ELF parsing** — ARMv7, ARM64, x86, and x86_64; 32/64-bit; little- and big-endian.
- **Malformed-file resistant** — damaged, stripped, packed, or hand-edited files produce anomalies and evidence instead of crashing the tool.
- **APK aware** — scan one `.so`, a directory, or every native library inside an APK/ZIP/AAR/JAR/XAPK/APKS package.
- **Evidence, not guesses** — findings explain what was observed and why it matters. The score is a triage priority, not a malware verdict.
- **CI ready** — deterministic exit codes and `--fail-on` thresholds.

## What it examines

### ELF structure and integrity

- ELF header: class, endianness, machine, type, flags, entry point, counts.
- Sections and segments with addresses, offsets, sizes, and permissions.
- Structural anomalies such as out-of-file sections, overlapping regions, unexpected header sizes, entry points outside executable segments, missing string tables, and stripped section headers.
- Android metadata: `SONAME`, `DT_NEEDED`, `RPATH`/`RUNPATH`, build ID, Android API identity, and `.comment` toolchain data.

### Hardening

Checks PIE, RELRO, `BIND_NOW`, NX/`GNU_STACK`, stack canary, `FORTIFY_SOURCE`, `DT_TEXTREL`, RWX segments, `DT_SYMBOLIC`, and stripped symbols.

### Symbols, imports, and JNI

- Exported and imported symbols.
- Import-to-library/version resolution through `.gnu.version_r`.
- JNI entry points such as `Java_*`, `JNI_OnLoad`, and `JNI_OnUnload`.
- Obfuscated or machine-generated export names.
- `imphash` and `exphash` fingerprints for clustering related samples.
- Relocation counts, types, and relocations inside executable code.

### Indicators and strings

- URLs, domains, IPv4 addresses, email addresses, Unix/Windows paths, BTC/ETH addresses, user agents, Base64/Hex blocks, and high-entropy strings.
- Signatures for root and emulator checks, anti-debug behavior, Frida/Xposed and other hooking frameworks, known packers, command execution, networking, SMS access, and privacy-sensitive behavior.
- Shannon entropy for the whole file and individual sections to highlight likely packing or encryption.

### Dangerous APIs

Imports are grouped into process execution, dynamic loading, memory-protection changes, networking, cryptography, and environment/property inspection.

### Risk score

| Score | Level |
|---:|:---|
| 70–100 | `critical` |
| 45–69 | `high` |
| 22–44 | `medium` |
| 0–21 | `low` |

A high score means **review this sample first**. It does not prove that the library is malicious.

## Quick start

```bash
git clone https://github.com/zikoBoss/XCT-SOForensic.git
cd XCT-SOForensic
python3 xct-soforensic.py --version
```

Analyze one native library:

```bash
python3 xct-soforensic.py libtarget.so
```

Generate terminal, JSON, HTML, and Markdown reports:

```bash
python3 xct-soforensic.py libtarget.so -f console,json,html,md -o report/
```

Scan every native library inside an APK:

```bash
python3 xct-soforensic.py app.apk -f html -o report/
```

Scan a directory and print only the summary table:

```bash
python3 xct-soforensic.py samples/ --stats
```

Use it as a CI gate:

```bash
python3 xct-soforensic.py samples/ -f json -o out/ --fail-on high
```

## Example

The included synthetic fixture demonstrates the full detection path and is expected to score **CRITICAL 100/100**:

```bash
python3 tests/make_sample.py tests/samples
python3 xct-soforensic.py tests/samples/libevil-armv7.so
```

```text
libevil-armv7.so   [CRITICAL 100/100]
  FORMAT     ARM DYN 32-bit little-endian ELF32
  ABI        armeabi-v7a
  NEEDED     libfrida-gadget.so, liblog.so, libc.so, libdl.so
  FINDINGS   RWX segment, executable stack, DT_TEXTREL,
             suspicious RPATH, packer strings, anti-debug APIs
```

## Reports

| Format | Best for |
|---|---|
| Console | Fast manual triage |
| JSON | Pipelines, SIEM ingestion, databases, automation |
| HTML | Standalone investigation reports with embedded CSS |
| Markdown | Notes, tickets, and documentation |

For multiple samples, HTML mode also creates an `index.html` summary and a machine-readable `summary.json`. See the [`demo/`](demo/) directory for example reports.

## Command-line options

| Option | Purpose |
|---|---|
| `-o, --out DIR` | Output directory |
| `-f, --format LIST` | `console,json,html,md` |
| `--no-strings` | Structure-only analysis for speed |
| `--top-strings N` | Raw strings retained in the report |
| `--workers N` | Parallel analysis for multiple files |
| `--no-recursive` | Do not descend into subdirectories |
| `--min-severity` | Minimum severity shown in the terminal |
| `--fail-on LEVEL` | Exit with code `2` at or above a risk level |
| `--stats` | One summary row per sample |
| `-q, --quiet` | Write files without terminal output |

Exit codes: `0` success, `1` input error, `2` risk threshold reached.

## How it works

```text
ELF / APK input
      │
      ▼
Resilient ELF parser ──► structure, symbols, relocations, metadata
      │
      ├──► hardening checks
      ├──► string and IOC mining
      ├──► dangerous-API classification
      └──► anomaly and signature rules
      │
      ▼
Weighted findings ──► 0–100 risk score
      │
      ▼
Console / JSON / HTML / Markdown reports
```

```text
xct-soforensic.py          Main entry point
soforensic.py              Compatibility entry point
soforensic/
  elf.py                   Resilient ELF32/ELF64 parser
  strings.py               String extraction, IOC mining, signatures
  analyzer.py              Findings, hardening, APIs, risk scoring
  report.py                Console, JSON, Markdown, HTML renderers
  cli.py                   CLI, archive expansion, parallelism, exit codes
tests/
  make_sample.py           Synthetic high-risk ARMv7 fixture builder
  strip_sections.py        Stripped-section-header recovery test helper
  test_soforensic.py       Self-checking regression suite
demo/                      Example reports
```

## Tests

```bash
python3 tests/test_soforensic.py
```

The suite currently contains **36 checks** covering ELF parsing, malicious-fixture findings, stripped section-header recovery, malformed inputs, report generation, and CI exit codes.

## Scope and limitations

- **Static analysis only:** no execution, emulation, live tracing, or network-traffic analysis.
- **Heuristics can false-positive:** a legitimate library may use `dlopen`, contain a hooking-framework name in a string, or trigger another rule.
- **Packed code is reported, not unpacked:** high entropy and RWX regions are evidence for deeper manual analysis.
- **No disassembly:** XCT SOForensic classifies, prioritizes, and collects evidence before tools such as Ghidra, IDA, or radare2.
- Samples are analyzed in memory with a 512 MB per-file safety ceiling.

Use it only on files you own or are authorized to inspect.

## العربية — ملخص سريع

**XCT SOForensic** أداة تحليل جنائي ساكن لمكتبات أندرويد الأصلية `lib*.so` وملفات ELF، مكتوبة ببايثون القياسي فقط وبدون أي مكتبات خارجية. تقرأ بنية ELF والمقاطع والقطاعات والرموز والاستيرادات والإزاحات، وتفحص الحصانة والنصوص والمؤشرات وواجهات النظام الخطرة، ثم تحسب درجة خطورة من 0 إلى 100 وتُخرج تقارير طرفية وJSON وHTML وMarkdown.

العيّنة **لا تُنفَّذ أبداً** ولا تُرفع إلى أي شبكة. الدرجة مؤشر أولوية للفحص، وليست حكماً بأن المكتبة خبيثة.

```bash
python3 xct-soforensic.py libtarget.so
python3 xct-soforensic.py app.apk -f html -o report/
python3 xct-soforensic.py samples/ --stats
```

## Community

Questions, ideas, and XCT updates:

[![Telegram](https://img.shields.io/badge/Join%20XCT%20on%20Telegram-26A5E4?style=for-the-badge&logo=telegram&logoColor=white)](https://t.me/XcT_v_TeaM)

## License

Released under the [MIT License](LICENSE).

<div align="center">

**Built by XCT Team**

</div>
