#!/usr/bin/env python3
"""Locate the compiler helper routines XenonRecomp needs, with verification.

Every address is accepted only if
  * its byte pattern (XenonRecomp README) occurs exactly once in code, and
  * the full register sequence that follows matches (r14..r31, f14..f31,
    v14..v31 / v64..v127), ending in blr.
setjmp / longjmp are identified structurally:
  * setjmp: stores f14-f31, r13-r31, v-regs, LR, CR, r1 into the buffer in
    r3 and returns 0.
  * longjmp: reloads f14.. from the same buffer layout and calls RtlUnwind
    (thunk resolved by resolve_imports.py's ordinal table: xboxkrnl #327).
Anything that fails a check is reported as UNVERIFIED and left out of the TOML.

Usage: python find_xenon_helpers.py Race.Main.pe Race.Main_imports.json helpers.toml
"""
import argparse
import json
import struct
from pathlib import Path

HERE = Path(__file__).resolve().parent


def u32(d, o):
    return struct.unpack_from(">I", d, o)[0]


def pe(d):
    p = struct.unpack_from("<I", d, 0x3C)[0]
    n = struct.unpack_from("<H", d, p + 6)[0]
    osz = struct.unpack_from("<H", d, p + 20)[0]
    base = struct.unpack_from("<I", d, p + 24 + 28)[0]
    code = []
    for i in range(n):
        o = p + 24 + osz + i * 40
        vs, rva = struct.unpack_from("<II", d, o + 8)
        if struct.unpack_from("<I", d, o + 36)[0] & 0x20000000:
            code.append((rva, vs))
    return base, code


def find_all(d, code, pat):
    hits = []
    for rva, vs in code:
        i = d.find(pat, rva, rva + vs)
        while i != -1:
            if i % 4 == 0:
                hits.append(i)
            i = d.find(pat, i + 4, rva + vs)
    return hits


def seq_gpr(d, o, opcode):  # std/ld rN, -0x98+8k(r1)  N=14..31
    for k, r in enumerate(range(14, 32)):
        want = (opcode << 26) | (r << 21) | (1 << 16) | ((-0x98 + 8 * k) & 0xFFFF)
        if u32(d, o + 4 * k) != want:
            return f"r{r} mismatch at +0x{4 * k:X}"
    return None


def seq_fpr(d, o, opcode):  # stfd/lfd fN, -0x90+8k(r12)
    for k, r in enumerate(range(14, 32)):
        want = (opcode << 26) | (r << 21) | (12 << 16) | ((-0x90 + 8 * k) & 0xFFFF)
        if u32(d, o + 4 * k) != want:
            return f"f{r} mismatch at +0x{4 * k:X}"
    if u32(d, o + 18 * 4) != 0x4E800020:
        return "no blr after f31"
    return None


def seq_vmx(d, o, first, last, start_off, xo, vx128):
    k = 0
    for r in range(first, last + 1):
        li = 0x39600000 | ((start_off + 16 * (r - first)) & 0xFFFF)  # li r11, off
        if u32(d, o + 8 * k) != li:
            return f"li for v{r} mismatch at +0x{8 * k:X}"
        w = u32(d, o + 8 * k + 4)
        if vx128:
            ok = (w >> 26) == 4 and (w & 0x7F0) == xo and ((w >> 21) & 31) | (((w >> 2) & 3) << 5) == r \
                and ((w >> 16) & 31) == 11 and ((w >> 11) & 31) == 12
        else:
            ok = w == ((31 << 26) | (r << 21) | (11 << 16) | (12 << 11) | (xo << 1))
        if not ok:
            return f"v{r} store/load mismatch at +0x{8 * k + 4:X} (0x{w:08X})"
        k += 1
    if u32(d, o + 8 * k) != 0x4E800020:
        return f"no blr after v{last}"
    return None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("pe", type=Path)
    ap.add_argument("imports_json", type=Path)
    ap.add_argument("out", type=Path)
    a = ap.parse_args()
    d = a.pe.read_bytes()
    base, code = pe(d)
    found, report = {}, []

    def one(key, pat, check):
        hits = find_all(d, code, bytes.fromhex(pat))
        if len(hits) != 1:
            report.append(f"UNVERIFIED {key}: pattern {pat} hits={len(hits)}")
            return
        err = check(hits[0])
        if err:
            report.append(f"UNVERIFIED {key} @0x{base + hits[0]:08X}: {err}")
            return
        found[key] = base + hits[0]
        report.append(f"OK {key} = 0x{base + hits[0]:08X}")

    def gpr_tail(o, save):
        e = seq_gpr(d, o, 62 if save else 58)
        if e:
            return e
        tail = [u32(d, o + 18 * 4 + 4 * i) for i in range(4)]
        if save:
            return None if tail[:2] == [0x9181FFF8, 0x4E800020] else f"tail {tail[:2]}"
        return None if 0x8181FFF8 in tail and 0x7D8803A6 in tail and 0x4E800020 in tail else f"tail {tail}"

    one("savegprlr_14", "f9c1ff68", lambda o: gpr_tail(o, True))
    one("restgprlr_14", "e9c1ff68", lambda o: gpr_tail(o, False))
    one("savefpr_14", "d9ccff70", lambda o: seq_fpr(d, o, 54))
    one("restfpr_14", "c9ccff70", lambda o: seq_fpr(d, o, 50))
    one("savevmx_14", "3960fee07dcb61ce", lambda o: seq_vmx(d, o, 14, 31, -0x120, 231, False))
    one("restvmx_14", "3960fee07dcb60ce", lambda o: seq_vmx(d, o, 14, 31, -0x120, 103, False))
    one("savevmx_64", "3960fc00100b61cb", lambda o: seq_vmx(d, o, 64, 127, -0x400, 0x1C0, True))
    one("restvmx_64", "3960fc00100b60cb", lambda o: seq_vmx(d, o, 64, 127, -0x400, 0x0C0, True))

    # --- setjmp: stfd f14,0(r3) ... std r13..r31 ... li r3,0 ; blr
    sj = []
    for o in find_all(d, code, bytes.fromhex("d9c30000")):
        if all(u32(d, o + 4 * k) == ((54 << 26) | ((14 + k) << 21) | (3 << 16) | (8 * k)) for k in range(18)) \
                and all(u32(d, o + 72 + 4 * k) == ((62 << 26) | ((13 + k) << 21) | (3 << 16) | (152 + 8 * k))
                        for k in range(19)):
            # function start: walk back to the previous padding / blr
            s = o
            while u32(d, s - 4) not in (0, 0x4E800020):
                s -= 4
            # must end with li r3,0 ; blr within 0x400
            end = next((e for e in range(o, o + 0x400, 4) if u32(d, e) == 0x4E800020), None)
            if end and u32(d, end - 4) == 0x38600000:
                sj.append((s, o, end))
    if len(sj) == 1:
        found["setjmp"] = base + sj[0][0]
        report.append(f"OK setjmp = 0x{base + sj[0][0]:08X} (buffer save at 0x{base + sj[0][1]:08X}, returns 0)")
    else:
        report.append(f"UNVERIFIED setjmp: candidates={len(sj)}")

    # --- longjmp: calls RtlUnwind, reloads lfd f14,0(rX) from the same layout
    ords = json.loads((HERE / "data" / "xbox_export_ordinals.json").read_text())["exports"]["xboxkrnl.exe"]
    rtl = [int(k) for k, v in ords.items() if v[0] == "RtlUnwind"][0]
    libs = json.loads(a.imports_json.read_text())["libraries"]
    thunk = None
    for li, lib in enumerate(libs):
        for r in lib["records"]:
            w = u32(d, r - base)
            if w >> 24 == 1 and (w & 0xFFFF) == rtl and lib["name"] == "xboxkrnl.exe":
                thunk = r
    lj = []
    if thunk:
        pd = []
        p = struct.unpack_from("<I", d, 0x3C)[0]
        for i in range(struct.unpack_from("<H", d, p + 6)[0]):
            o = p + 24 + struct.unpack_from("<H", d, p + 20)[0] + i * 40
            if d[o:o + 6] == b".pdata":
                vs, rva = struct.unpack_from("<II", d, o + 8)
                pd = [(s, ((w >> 8) & 0x3FFFFF) * 4) for s, w in
                      (struct.unpack_from(">II", d, x) for x in range(rva, rva + vs - 7, 8)) if s]
        for s, ln in pd:
            body = range(s - base, s - base + ln, 4)
            calls = any((u32(d, x) >> 26) == 18 and u32(d, x) & 1 and
                        (base + x + (((u32(d, x) & 0x03FFFFFC) ^ 0x02000000) - 0x02000000)) == thunk for x in body)
            if not calls:
                continue
            reload = any((u32(d, x) & 0xFFE0FFFF) == ((50 << 26) | (14 << 21)) and
                         all(u32(d, x + 4 * k) == ((50 << 26) | ((14 + k) << 21) | (u32(d, x) & 0x1F0000) | 8 * k)
                             for k in range(18)) for x in body)
            if reload:
                lj.append(s)
    if len(lj) == 1:
        found["longjmp"] = lj[0]
        report.append(f"OK longjmp = 0x{lj[0]:08X} (calls RtlUnwind thunk 0x{thunk:08X}, reloads f14-f31)")
    else:
        report.append(f"UNVERIFIED longjmp: candidates={len(lj)} (RtlUnwind thunk={thunk})")

    keys = ["restgprlr_14", "savegprlr_14", "restfpr_14", "savefpr_14", "restvmx_14", "savevmx_14",
            "restvmx_64", "savevmx_64", "longjmp", "setjmp"]
    toml = ["# Generated by tools/find_xenon_helpers.py — verified addresses only"]
    toml += [f"{k}_address = 0x{found[k]:08X}" for k in keys if k in found]
    a.out.write_text("\n".join(toml) + "\n")
    print("\n".join(report))


if __name__ == "__main__":
    main()
