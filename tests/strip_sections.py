#!/usr/bin/env python3
"""Zero the section header table of an ELF -> exercises the "stripped headers"
fallback path (symbols rebuilt from PT_DYNAMIC).

usage: python3 tests/strip_sections.py in.so out.so
"""
import struct
import sys

src, dst = sys.argv[1], sys.argv[2]
data = bytearray(open(src, "rb").read())
is64 = data[4] == 2
if is64:
    struct.pack_into("<Q", data, 0x28, 0)   # e_shoff
    struct.pack_into("<H", data, 0x3C, 0)   # e_shnum
    struct.pack_into("<H", data, 0x3E, 0)   # e_shstrndx
else:
    struct.pack_into("<I", data, 0x20, 0)   # e_shoff
    struct.pack_into("<H", data, 0x30, 0)   # e_shnum
    struct.pack_into("<H", data, 0x32, 0)   # e_shstrndx
open(dst, "wb").write(bytes(data))
print("wrote %s (%d bytes, sections stripped)" % (dst, len(data)))
