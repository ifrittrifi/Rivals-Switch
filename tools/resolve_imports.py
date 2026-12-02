#!/usr/bin/env python3
"""Resolve Xbox 360 import thunks in a memory-image PE to API names.

Reads every thunk listed by xex2ool (Imports/*_imports.json), takes the
import record word stored in the thunk itself (0x01LLOOOO: library index,
ordinal) and looks the ordinal up in tools/data/xbox_export_ordinals.json
(generated from Xenia's export tables). The library index is checked
against the JSON library order, so a mismatch is reported, not guessed.

Usage: python resolve_imports.py Race.Main.pe Race.Main_imports.json out.txt [--idc out.idc]
"""
import argparse
import json
import struct
from pathlib import Path

HERE = Path(__file__).resolve().parent


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("pe", type=Path)
    ap.add_argument("imports_json", type=Path)
    ap.add_argument("out", type=Path)
    ap.add_argument("--idc", type=Path)
    a = ap.parse_args()
    d = a.pe.read_bytes()
    base = struct.unpack_from("<I", d, struct.unpack_from("<I", d, 0x3C)[0] + 24 + 28)[0]
    table = json.loads((HERE / "data" / "xbox_export_ordinals.json").read_text())["exports"]
    libs = json.loads(a.imports_json.read_text())["libraries"]

    lines, idc, unknown = [], ["#include <idc.idc>", "static main() {"], 0
    for li, lib in enumerate(libs):
        name = lib["name"]
        names = table.get(name, {})
        rec = lib["records"]
        lines.append(f"== {name} ({len(rec)} records)")
        k = 0
        while k < len(rec):
            iat = rec[k]
            w_iat = struct.unpack_from(">I", d, iat - base)[0]
            thunk = None
            if k + 1 < len(rec):
                w_nx = struct.unpack_from(">I", d, rec[k + 1] - base)[0]
                if w_nx >> 24 == 1 and (w_nx & 0xFFFF) == (w_iat & 0xFFFF):
                    thunk = rec[k + 1]
            k += 2 if thunk else 1
            libidx, ordn = (w_iat >> 16) & 0xFF, w_iat & 0xFFFF
            if w_iat >> 24 != 0:
                lines.append(f"  !! IAT 0x{iat:08X} record 0x{w_iat:08X} unexpected type")
                continue
            if libidx != li:
                lines.append(f"  !! IAT 0x{iat:08X} library index {libidx} != {li}")
            ent = names.get(str(ordn))
            api = ent[0] if ent else f"{name.split('.')[0]}_ord_{ordn}"
            kind = ent[1] if ent else "?"
            unknown += ent is None
            where = f"thunk 0x{thunk:08X}" if thunk else "variable (IAT only)"
            lines.append(f"  ord {ordn:4d}  IAT 0x{iat:08X}  {where:22s}  {api}  ({kind})")
            if thunk:
                idc.append(f'  MakeName(0x{thunk:08X}, "__imp__{api}");')
            else:
                idc.append(f'  MakeName(0x{iat:08X}, "__imp__{api}");')
    idc.append("}")
    lines.append(f"\nunresolved ordinals: {unknown}")
    a.out.write_text("\n".join(lines) + "\n")
    if a.idc:
        a.idc.write_text("\n".join(idc) + "\n")
    print(f"resolved -> {a.out} (unresolved {unknown})")


if __name__ == "__main__":
    main()
