#!/usr/bin/env python3
"""Wrap an Xbox 360 memory-image PE (xex basefile) into a big-endian ELF32 PPC.

The PE dumped from the XEX is a *memory image*: every section lives at
file offset == RVA (PointerToRawData in the section table is stale).
This writes an ELF whose sections point at the RVA offsets so that
XenonAnalyse / llvm-objdump / Ghidra load the code at the right VA.
Discardable sections (.reloc) are skipped; they are not present in the image.

Usage: python pe_to_elf.py Race.Main.pe Race.Main.elf
"""
import argparse
import struct
from pathlib import Path

IMAGE_SCN_MEM_DISCARDABLE = 0x02000000
IMAGE_SCN_MEM_EXECUTE = 0x20000000
IMAGE_SCN_MEM_WRITE = 0x80000000


def read_pe(data):
    if data[:2] != b"MZ":
        raise SystemExit("not an MZ file")
    pe = struct.unpack_from("<I", data, 0x3C)[0]
    if data[pe:pe + 4] != b"PE\0\0":
        raise SystemExit("PE signature missing")
    nsec = struct.unpack_from("<H", data, pe + 6)[0]
    optsz = struct.unpack_from("<H", data, pe + 20)[0]
    opt = pe + 24
    base = struct.unpack_from("<I", data, opt + 28)[0]
    entry = struct.unpack_from("<I", data, opt + 16)[0]
    secs = []
    for i in range(nsec):
        o = opt + optsz + i * 40
        name = data[o:o + 8].split(b"\0")[0].decode("ascii", "replace")
        vsize, rva = struct.unpack_from("<II", data, o + 8)
        ch = struct.unpack_from("<I", data, o + 36)[0]
        secs.append((name, rva, vsize, ch))
    return base, entry, secs


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("pe", type=Path)
    ap.add_argument("elf", type=Path)
    a = ap.parse_args()
    data = a.pe.read_bytes()
    base, entry, secs = read_pe(data)

    kept = []
    for name, rva, vsize, ch in secs:
        if ch & IMAGE_SCN_MEM_DISCARDABLE:
            print(f"skip {name:10s} (discardable, not in memory image)")
            continue
        if rva + vsize > len(data):
            raise SystemExit(f"{name} extends past image end: 0x{rva + vsize:X} > 0x{len(data):X}")
        kept.append((name, rva, vsize, ch))

    # layout: [ehdr][phdr][image bytes at 0x1000 + rva][shstrtab][shdrs]
    IMG = 0x1000
    shstr = b"\0"
    name_off = {}
    for name, *_ in kept:
        name_off[name] = len(shstr)
        shstr += name.encode() + b"\0"
    name_off[".shstrtab"] = len(shstr)
    shstr += b".shstrtab\0"

    img_end = max(rva + vs for _, rva, vs, _ in kept)
    shstr_off = IMG + img_end
    shoff = (shstr_off + len(shstr) + 3) & ~3
    shnum = len(kept) + 2

    out = bytearray(shoff + shnum * 40)
    out[IMG:IMG + img_end] = data[:img_end]
    out[shstr_off:shstr_off + len(shstr)] = shstr

    ident = b"\x7fELF" + bytes([1, 2, 1, 0]) + b"\0" * 8
    struct.pack_into(">16sHHIIIIIHHHHHH", out, 0, ident, 2, 20, 1, base + entry,
                     52, shoff, 0, 52, 32, 1, 40, shnum, shnum - 1)
    # single PT_LOAD covering the image (XenonRecomp takes base from it)
    struct.pack_into(">IIIIIIII", out, 52, 1, IMG, base, base, img_end, img_end, 7, 0x10000)

    sh = shoff + 40  # index 0 is the null section
    for name, rva, vsize, ch in kept:
        flags = 2  # SHF_ALLOC
        if ch & IMAGE_SCN_MEM_EXECUTE:
            flags |= 4
        if ch & IMAGE_SCN_MEM_WRITE:
            flags |= 1
        struct.pack_into(">IIIIIIIIII", out, sh, name_off[name], 1, flags,
                         base + rva, IMG + rva, vsize, 0, 0, 4, 0)
        sh += 40
    struct.pack_into(">IIIIIIIIII", out, sh, name_off[".shstrtab"], 3, 0, 0,
                     shstr_off, len(shstr), 0, 0, 1, 0)

    a.elf.write_bytes(out)
    print(f"base=0x{base:08X} entry=0x{base + entry:08X} sections={len(kept)} -> {a.elf}")


if __name__ == "__main__":
    main()
