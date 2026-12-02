#!/usr/bin/env python3
"""Generate IDA IDC function-start declarations from an Xbox 360 PE .pdata section.

Usage:
  python generate_pdata_idc.py Race.Main.pe Race.Main_pdata_functions.idc

The first 32-bit big-endian word in each 8-byte .pdata record is treated as a
candidate function start. The second word is retained as opaque unwind metadata.
This does not disassemble or execute the PE.
"""
import argparse
import struct
from pathlib import Path

def u16(data, off):
    return struct.unpack_from("<H", data, off)[0]

def u32(data, off):
    return struct.unpack_from("<I", data, off)[0]

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("pe", type=Path)
    ap.add_argument("output", type=Path)
    ap.add_argument("--image-base", type=lambda x: int(x, 0), default=None)
    args = ap.parse_args()
    data = args.pe.read_bytes()
    if data[:2] != b"MZ":
        raise SystemExit("Input is not an MZ/PE file")
    peoff = u32(data, 0x3C)
    if data[peoff:peoff+4] != b"PE\\0\\0":
        raise SystemExit("PE signature not found")
    nsec = u16(data, peoff+6)
    opt_size = u16(data, peoff+20)
    opt = peoff+24
    image_base = args.image_base if args.image_base is not None else u32(data, opt+28)
    size_image = u32(data, opt+56)
    sh = opt+opt_size
    pdata = None
    for i in range(nsec):
        off = sh+i*40
        name = data[off:off+8].split(b"\\0")[0]
        if name == b".pdata":
            virtual_size, rva, raw_size, raw_ptr = struct.unpack_from("<IIII", data, off+8)
            pdata = (rva, raw_size, raw_ptr)
            break
    if pdata is None:
        raise SystemExit(".pdata section not found")
    rva, raw_size, raw_ptr = pdata
    if raw_ptr >= len(data):
        raise SystemExit(".pdata raw pointer is outside file")
    available = min(raw_size, len(data)-raw_ptr)
    if available < 8:
        raise SystemExit(".pdata contains no complete records")
    records = []
    for pos in range(raw_ptr, raw_ptr+available-7, 8):
        start, unwind = struct.unpack_from(">II", data, pos)
        if image_base <= start < image_base+size_image:
            records.append((start, unwind))
    starts = sorted(set(a for a, _ in records))
    args.output.parent.mkdir(parents=True, exist_ok=True)
    lines = [
        "#include <idc.idc>",
        "",
        "static main() {",
        "  // Candidate function starts recovered from Xbox 360 .pdata.",
        f"  // Valid unique addresses: {len(starts)}",
    ]
    lines.extend(f"  MakeFunction(0x{a:08X}, BADADDR);" for a in starts)
    lines.append("}")
    args.output.write_text("\\n".join(lines)+"\\n", encoding="utf-8")
    list_path = args.output.with_suffix(".txt")
    list_path.write_text(
        "\\n".join(f"0x{a:08X}  unwind=0x{b:08X}" for a, b in records)+"\\n",
        encoding="utf-8",
    )
    print(f".pdata RVA=0x{rva:X}, raw size=0x{raw_size:X}, available=0x{available:X}")
    print(f"Generated {len(starts)} unique candidate function starts")
    print(f"IDC: {args.output}")
    print(f"Address list: {list_path}")
    if raw_size > available:
        print(f"WARNING: .pdata raw size exceeds bytes available in file by {raw_size-available} bytes")

if __name__ == "__main__":
    main()
