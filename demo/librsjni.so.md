# Forensic report: `librsjni.so`

**Risk:** LOW (6/100)  
**Verdict:** ARM DYN armeabi-v7a (soft-float) | no critical indicators

## File

| field | value |
|---|---|
| path | `/usr/lib/android-sdk/build-tools/35.0.0/renderscript/lib/packaged/armeabi-v7a/librsjni.so` |
| size | 59888 bytes |
| md5 | `9a8968c6b8aac9a95ec3b6a3a90c4286` |
| sha1 | `658ef6ae68b29c41329f616a43ad6ffc83d3ab32` |
| sha256 | `ca754bc0d51764af3286ce6ef088473479062738648c596c8ff61fa21ab3530e` |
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
| abi | armeabi-v7a (soft-float) |
| soname | librsjni.so |
| build_id | b23c23135fbe112c85fa7a7f808fcca2 |
| NEEDED | libjnigraphics.so, liblog.so, libc.so, libm.so, libdl.so |

## Hardening

| control | state |
|---|---|
| pie | n/a (shared object) |
| relro | full |
| bind_now | True |
| nx | yes |
| stack_canary | True |
| fortify_source | False |
| text_relocations | False |
| rwx_segments | 0 |
| stripped | True |

## Findings

| # | severity | finding | detail |
|---|---|---|---|
| 1 | MEDIUM | Runtime code loading (dlopen/dlsym) | dlopen, dlsym |
| 2 | INFO | Symbol table stripped | No .symtab: function names are not available for analysis. |

## Imports by library

**libc.so** (12): __cxa_atexit, __cxa_finalize, __sF, __stack_chk_fail, __stack_chk_guard, abort, calloc, fflush, fprintf, free, malloc, snprintf

**<unversioned>** (8): AndroidBitmap_getInfo, AndroidBitmap_lockPixels, AndroidBitmap_unlockPixels, __aeabi_memclr4, __aeabi_memclr8, __aeabi_memcpy, __android_log_print, __gnu_Unwind_Find_exidx

**libdl.so** (5): dladdr, dlclose, dlerror, dlopen, dlsym

## Indicators

**base64_blobs** (1)

- `android/support/v8/renderscript/RenderScript`
