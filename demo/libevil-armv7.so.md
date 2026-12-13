# Forensic report: `libevil-armv7.so`

**Risk:** CRITICAL (100/100)  
**Verdict:** ARM DYN armeabi-v7a (hard-float) | CRITICAL: Writable+executable memory segment, Executable stack, Suspicious dependency: libfrida-gadget.so

## File

| field | value |
|---|---|
| path | `tests/samples/libevil-armv7.so` |
| size | 1556 bytes |
| md5 | `0aa8f9757e5d93d3548611096af163be` |
| sha1 | `3ce601488f6bdd8ca02ef7130c35da4803bb1d71` |
| sha256 | `b624ec4889a8b376baaa34e77f549b5f125fd107847aa0469ef2005cc54e194f` |
| generated | 2026-12-13 17:58:25 |

## Format

| field | value |
|---|---|
| arch | ARM |
| type | DYN |
| bits | 32 |
| endian | little |
| elf_class | ELF32 |
| machine | ARM |
| entry | 0 |
| abi | armeabi-v7a (hard-float) |
| soname | libevil.so |
| rpath | /data/local/tmp |
| NEEDED | libc.so, liblog.so, libdl.so, libfrida-gadget.so |

## Hardening

| control | state |
|---|---|
| pie | n/a (shared object) |
| relro | none |
| bind_now | False |
| nx | no |
| stack_canary | False |
| fortify_source | False |
| text_relocations | True |
| rwx_segments | 1 |
| stripped | True |

## Findings

| # | severity | finding | detail |
|---|---|---|---|
| 1 | CRITICAL | Writable+executable memory segment | 1 PT_LOAD segment(s) are mapped RWX; typical of unpackers / self-modifying code. |
| 2 | CRITICAL | Executable stack | PT_GNU_STACK requests an executable stack (code execution risk). |
| 3 | CRITICAL | Suspicious dependency: libfrida-gadget.so | Frida gadget library linked |
| 4 | CRITICAL | High-risk strings: Embedded private key | Embedded private key (PRIVATE KEY) |
| 5 | CRITICAL | Instrumentation / hooking framework referenced | Frida instrumentation (frida); Frida gadget / library injection (gadget) |
| 6 | CRITICAL | High-risk strings: UPX magic, 360 Jiagu packer | UPX magic (UPX!); 360 Jiagu packer (libjiagu); UPX packer (upx) |
| 7 | HIGH | Text relocations present | DT_TEXTREL set: relocations patch executable code at load time. |
| 8 | HIGH | High-risk strings: ptrace (anti-debug), Reads own memory map | ptrace (anti-debug) (ptrace); Reads own memory map (/proc/self/maps); Reads own process status (/proc/self/status) |
| 9 | HIGH | High-risk strings: Path to su binary | Path to su binary (/system/bin/su) |
| 10 | HIGH | SMS capability referenced | SMS capability (SmsManager) |
| 11 | HIGH | Shell / process execution strings | Permission change (chmod) |
| 12 | HIGH | Process/shell execution APIs | system, fork |
| 13 | HIGH | Anti-debug APIs | ptrace |
| 14 | MEDIUM | RPATH/RUNPATH set | Library search path is overridden: /data/local/tmp |
| 15 | MEDIUM | High-risk strings: IMEI access | IMEI access (getDeviceId) |
| 16 | MEDIUM | Embedded URLs | 2 URL(s) found. |
| 17 | MEDIUM | Hardcoded IPv4 addresses | 1 address(es) found. |
| 18 | MEDIUM | Runtime code loading (dlopen/dlsym) | dlopen, dlsym |
| 19 | MEDIUM | Memory protection changes (mprotect/memfd) | mprotect |
| 20 | MEDIUM | Network APIs | connect, socket |
| 21 | LOW | No RELRO | GOT/PLT are writable at runtime; trivial to hijack if an arbitrary write is available. |
| 22 | LOW | No stack protector | No __stack_chk_fail import: stack buffer overflows are easier to exploit. |
| 23 | LOW | No GNU build-id | Build-id missing, so the binary cannot be matched to a build server record. |
| 24 | LOW | Property/environment inspection | __system_property_get |
| 25 | INFO | Symbol table stripped | No .symtab: function names are not available for analysis. |
| 26 | INFO | Native JNI methods exported | 2 Java_* entry point(s). |

## JNI exports

- `Java_com_evil_Main_doThing`
- `Java_com_evil_Main_getToken`

## Imports by library

**<unversioned>** (9): __system_property_get, connect, dlopen, dlsym, fork, mprotect, ptrace, socket, system

## Indicators

**urls** (2)

- `http://c2.evil-example.com/gate.php`
- `https://10.13.37.5:8443/api/beacon`

**domains** (1)

- `c2.evil-example.com`

**ipv4** (1)

- `10.13.37.5`

**unix_paths** (5)

- `/data/local/tmp`
- `/system/bin/su`
- `/proc/self/maps`
- `/proc/self/status`
- `/data/local/tmp/payload`
