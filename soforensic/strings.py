"""
strings.py — string extraction and indicator (IOC) mining.

Pure regex over raw bytes: fast, no dependencies, no risk of executing anything.
"""

from __future__ import annotations

import math
import re
from collections import Counter

ASCII_RE = re.compile(rb"[\x09\x20-\x7e]{4,}")
UTF16LE_RE = re.compile(rb"(?:[\x20-\x7e]\x00){4,}")
UTF16BE_RE = re.compile(rb"(?:\x00[\x20-\x7e]){4,}")

URL_RE = re.compile(r"(?i)\b(?:https?|ftp|ws|wss)://[^\s\"'<>\\]{4,200}")
DOMAIN_RE = re.compile(
    r"\b(?:[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?\.)+"
    r"(?:com|net|org|io|ru|cn|xyz|top|info|biz|cc|tk|ml|ga|cf|gq|onion|su|me|tv|"
    r"app|dev|cloud|site|online|shop|link|live|pw|ws|club|pro|icu|vip|link)\b",
    re.I)
IPV4_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")
EMAIL_RE = re.compile(r"\b[\w.+\-]{1,64}@[\w\-]{1,63}(?:\.[\w\-]{2,63})+\b")
UNIX_PATH_RE = re.compile(r"(?<![\w/])/(?:system|vendor|data|data/data|sdcard|storage|proc|"
                          r"sys|dev|etc|tmp|su|bin|sbin|xbin|apex|product|odm|carrier|"
                          r"mnt|root|cache|config|acct|debug_ramdisk)[\w\-./@+]{0,120}")
WIN_PATH_RE = re.compile(r"(?i)\b[A-Z]:\\[\w\- .\\]{2,160}")
BTC_RE = re.compile(r"\b(?:bc1[a-z0-9]{25,62}|[13][a-km-zA-HJ-NP-Z1-9]{25,34})\b")
ETH_RE = re.compile(r"\b0x[a-fA-F0-9]{40}\b")
B64_RE = re.compile(r"^[A-Za-z0-9+/]{40,}={0,2}$")
HEX_RE = re.compile(r"^[0-9a-fA-F]{64,}$")
USER_AGENT_RE = re.compile(r"(?i)\b(?:Mozilla/5\.0|Dalvik/|okhttp/|curl/|okhttp|HttpURLConnection|"
                           r"python-requests|Go-http-client|Apache-HttpClient|CFNetwork)")

# keyword -> (category, severity, human label)
KEYWORD_SIGNATURES = [
    # root / integrity / emulator
    ("/system/bin/su", "root_check", "high", "Path to su binary"),
    ("/system/xbin/su", "root_check", "high", "Path to su binary"),
    ("/sbin/su", "root_check", "high", "Path to su binary"),
    ("busybox", "root_check", "medium", "BusyBox reference"),
    ("Superuser", "root_check", "high", "Superuser reference"),
    ("magisk", "root_check", "high", "Magisk reference"),
    ("test-keys", "root_check", "medium", "Test-keys ROM check"),
    ("ro.debuggable", "root_check", "medium", "ro.debuggable check"),
    ("ro.secure", "root_check", "low", "ro.secure check"),
    ("isDebuggerConnected", "anti_debug", "high", "Debugger detection"),
    ("android.os.Debug", "anti_debug", "medium", "Debug class reference"),
    ("ptrace", "anti_debug", "high", "ptrace (anti-debug)"),
    ("TracerPid", "anti_debug", "high", "TracerPid anti-debug"),
    ("/proc/self/maps", "anti_debug", "high", "Reads own memory map"),
    ("/proc/self/status", "anti_debug", "medium", "Reads own process status"),
    ("/proc/self/cmdline", "anti_debug", "medium", "Reads own cmdline"),
    ("/proc/net/tcp", "anti_debug", "low", "Reads kernel socket table"),
    ("qemu", "emulator", "medium", "QEMU / emulator check"),
    ("goldfish", "emulator", "medium", "Goldfish emulator check"),
    ("ranchu", "emulator", "medium", "Ranchu emulator check"),
    ("genymotion", "emulator", "high", "Genymotion check"),
    ("bluestacks", "emulator", "high", "BlueStacks check"),
    ("x86_64", "emulator", "low", "Architecture probe"),
    # hooking / instrumentation
    ("frida", "hook_framework", "critical", "Frida instrumentation"),
    ("gadget", "hook_framework", "high", "Frida gadget / library injection"),
    ("substrate", "hook_framework", "critical", "Cydia Substrate hooking"),
    ("xposed", "hook_framework", "critical", "Xposed framework"),
    ("SandHook", "hook_framework", "high", "SandHook inline hooking"),
    ("inline hook", "hook_framework", "medium", "Inline hook string"),
    # packers / protectors
    ("libjiagu", "packer", "high", "360 Jiagu packer"),
    ("libshella", "packer", "high", "Tencent Legu/Shell packer"),
    ("libmobisec", "packer", "high", "Alibaba MobiSec packer"),
    ("libnesec", "packer", "high", "NetEase packer"),
    ("libDexHelper", "packer", "high", "Bangcle packer"),
    ("libexec.so", "packer", "medium", "Packer stub library"),
    ("libexecmain", "packer", "high", "Packer stub (Bangcle)"),
    ("libbaiduprotect", "packer", "high", "Baidu protect"),
    ("libkwscmm", "packer", "medium", "Kiwi protect"),
    ("DexProtector", "packer", "high", "DexProtector"),
    ("upx", "packer", "high", "UPX packer"),
    ("UPX!", "packer", "critical", "UPX magic"),
    # dynamic code / shell
    ("/system/bin/sh", "exec", "critical", "Shell invocation"),
    ("/bin/sh", "exec", "high", "Shell invocation"),
    ("chmod", "exec", "medium", "Permission change"),
    ("dex2oat", "exec", "medium", "ART compilation"),
    ("app_process", "exec", "high", "Spawns Java runtime"),
    ("dalvikvm", "exec", "high", "Spawns Dalvik VM"),
    ("Runtime.exec", "exec", "high", "Java exec via JNI"),
    ("execve", "exec", "high", "execve syscall"),
    # network
    ("/proc/net/", "network", "low", "Network state probe"),
    ("WebSocket", "network", "low", "WebSocket client"),
    ("getDeviceId", "telephony", "medium", "IMEI access"),
    ("getSubscriberId", "telephony", "high", "IMSI access"),
    ("getSimSerialNumber", "telephony", "medium", "SIM serial access"),
    ("getLine1Number", "telephony", "high", "Phone number access"),
    ("SmsManager", "sms", "high", "SMS capability"),
    ("sendTextMessage", "sms", "high", "SMS sending"),
    ("ContentResolver", "data_access", "medium", "Content provider access"),
    ("query(", "data_access", "low", "Content provider query"),
    ("Camera", "privacy", "medium", "Camera access"),
    ("MediaRecorder", "privacy", "high", "Audio recording"),
    ("AudioRecord", "privacy", "high", "Microphone access"),
    ("getLastKnownLocation", "location", "medium", "Location access"),
    ("requestLocationUpdates", "location", "medium", "Location tracking"),
    ("AccessibilityService", "privacy", "high", "Accessibility abuse vector"),
    ("SYSTEM_ALERT_WINDOW", "privacy", "high", "Overlay attack vector"),
    ("DevicePolicyManager", "privacy", "high", "Device admin abuse vector"),
    ("installPackage", "privacy", "high", "Silent APK install vector"),
    ("PackageInstaller", "privacy", "medium", "Package installation"),
    ("android_id", "privacy", "low", "Android ID"),
    ("/data/data/", "privacy", "medium", "Private app data access"),
    ("/sdcard/", "privacy", "low", "External storage access"),
    ("keylog", "spyware", "critical", "Keylogging"),
    ("screenshot", "spyware", "high", "Screen capture"),
    ("ransom", "ransomware", "critical", "Ransomware artefact"),
    ("decrypt", "ransomware", "medium", "Decryption routine"),
    ("bitcoin", "finance", "medium", "Bitcoin reference"),
    # toolchain / build leakage
    ("Android NDK", "build", "info", "NDK build reference"),
    ("clang version", "build", "info", "Clang toolchain string"),
    ("GCC:", "build", "info", "GCC toolchain string"),
    ("/home/", "build", "low", "Build machine path (leak)"),
    ("/build/", "build", "low", "Build path (leak)"),
    ("jenkins", "build", "low", "CI reference"),
    ("android-ndk-", "build", "info", "NDK path"),
    # misc
    ("--- BEGIN", "crypto", "medium", "Embedded key material"),
    ("PRIVATE KEY", "crypto", "critical", "Embedded private key"),
    ("ssh-rsa", "crypto", "high", "Embedded SSH key"),
    ("password", "credential", "medium", "Credential keyword"),
    ("api_key", "credential", "high", "API key keyword"),
    ("secret", "credential", "medium", "Secret keyword"),
]

SENSITIVE_SUBSTRINGS = [k for k, _, _, _ in KEYWORD_SIGNATURES]


def shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = Counter(data)
    n = len(data)
    ent = 0.0
    for c in counts.values():
        p = c / n
        ent -= p * math.log2(p)
    return round(ent, 4)


def printable_ratio(data: bytes) -> float:
    if not data:
        return 0.0
    printable = sum(1 for b in data if 0x20 <= b <= 0x7E or b in (0x09, 0x0A, 0x0D))
    return round(printable / len(data), 4)


def extract_strings(data: bytes, min_len: int = 4, limit: int = 200000,
                    scan_limit: int = 64 * 1024 * 1024) -> list[tuple[int, str, str]]:
    """Return [(offset, text, encoding)] for ASCII + UTF-16 strings."""
    out: list[tuple[int, str, str]] = []
    blob = data[:scan_limit]
    for m in ASCII_RE.finditer(blob):
        s = m.group().decode("ascii", "ignore")
        if len(s) >= min_len:
            out.append((m.start(), s, "ascii"))
            if len(out) >= limit:
                return out
    for m in UTF16LE_RE.finditer(blob):
        s = m.group().decode("utf-16-le", "ignore")
        if len(s) >= min_len:
            out.append((m.start(), s, "utf-16le"))
            if len(out) >= limit:
                return out
    for m in UTF16BE_RE.finditer(blob):
        s = m.group().decode("utf-16-be", "ignore")
        if len(s) >= min_len:
            out.append((m.start(), s, "utf-16be"))
            if len(out) >= limit:
                return out
    out.sort(key=lambda t: t[0])
    return out


def mine_iocs(strings: list[tuple[int, str, str]], max_each: int = 400) -> dict:
    """Bucketed indicators found in extracted strings."""
    buckets: dict[str, dict[str, int]] = {
        "urls": {}, "domains": {}, "ipv4": {}, "emails": {}, "unix_paths": {},
        "windows_paths": {}, "btc_addresses": {}, "eth_addresses": {},
        "user_agents": {}, "base64_blobs": {}, "hex_blobs": {},
    }

    def add(bucket: str, value: str, off: int):
        d = buckets[bucket]
        if value not in d:
            if len(d) >= max_each:
                return
            d[value] = off

    for off, s, _enc in strings:
        if len(s) > 4:
            if "://" in s:
                for m in URL_RE.finditer(s):
                    add("urls", m.group()[:200], off)
            if "." in s and len(s) < 260:
                for m in DOMAIN_RE.finditer(s):
                    add("domains", m.group().lower(), off)
                for m in IPV4_RE.finditer(s):
                    add("ipv4", m.group(), off)
            if "@" in s and len(s) < 200:
                for m in EMAIL_RE.finditer(s):
                    add("emails", m.group(), off)
            if "/" in s:
                for m in UNIX_PATH_RE.finditer(s):
                    add("unix_paths", m.group()[:160], off)
            if "\\" in s:
                for m in WIN_PATH_RE.finditer(s):
                    add("windows_paths", m.group()[:160], off)
            if s.startswith("0x") and len(s) == 42:
                for m in ETH_RE.finditer(s):
                    add("eth_addresses", m.group(), off)
            if len(s) >= 26:
                for m in BTC_RE.finditer(s):
                    add("btc_addresses", m.group(), off)
            if "Mozilla/" in s or "Dalvik/" in s or "okhttp" in s.lower():
                for m in USER_AGENT_RE.finditer(s):
                    add("user_agents", m.group()[:80], off)
        if B64_RE.match(s) and len(s) >= 40:
            if sum(1 for c in s if c.isupper()) and sum(1 for c in s if c.islower()) \
                    and sum(1 for c in s if c.isdigit()):
                add("base64_blobs", s[:160], off)
        elif HEX_RE.match(s):
            add("hex_blobs", s[:160], off)

    # high-entropy printable runs -> possible encrypted/obfuscated payloads
    noisy = [s for _o, s, _e in strings
             if len(s) >= 32 and shannon_entropy(s.encode("utf-8", "ignore")) > 4.8]
    buckets["high_entropy_strings"] = {s[:120]: 0 for s in noisy[:60]}
    return buckets


_WORD_RE = re.compile(r"^[A-Za-z0-9_]+$")
_MATCHERS: dict[str, re.Pattern] = {}


def _matcher(kw: str) -> re.Pattern:
    """Word-boundary match for plain identifiers, substring for paths/symbols."""
    rx = _MATCHERS.get(kw)
    if rx is None:
        if _WORD_RE.match(kw):
            rx = re.compile(r"(?<![A-Za-z0-9_])" + re.escape(kw) + r"(?![A-Za-z0-9_])",
                            re.IGNORECASE)
        else:
            rx = re.compile(re.escape(kw), re.IGNORECASE)
        _MATCHERS[kw] = rx
    return rx


def keyword_hits(strings: list[tuple[int, str, str]], limit_per_sig: int = 12) -> list[dict]:
    """Match strings against the suspicious keyword table."""
    hits: list[dict] = []
    counts: Counter = Counter()
    examples: dict[str, list[str]] = {}
    meta: dict[str, tuple[str, str, str]] = {}
    matchers = [(kw, cat, sev, label, _matcher(kw))
                for kw, cat, sev, label in KEYWORD_SIGNATURES]
    for _off, s, _enc in strings:
        for kw, cat, sev, label, rx in matchers:
            if rx.search(s):
                meta[kw] = (cat, sev, label)
                counts[kw] += 1
                ex = examples.setdefault(kw, [])
                if len(ex) < 3 and s[:100] not in ex:
                    ex.append(s[:100])
    for kw, n in counts.items():
        cat, sev, label = meta[kw]
        hits.append({
            "keyword": kw,
            "category": cat,
            "severity": sev,
            "label": label,
            "count": n,
            "examples": examples.get(kw, []),
        })
    hits.sort(key=lambda h: ({"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
                             .get(h["severity"], 5), -h["count"]))
    return hits
