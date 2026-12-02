#!/usr/bin/env python3
"""Find PPC jump tables (switch) in an Xbox 360 memory-image PE and emit
XenonRecomp [[switch]] TOML.

Why: stock XenonAnalyse finds 0 tables in Race.Main because this XDK build
orders the sequence  lis / rlwinm / addi / lwzx / mtctr / bctr  (rlwinm
before addi), which its fixed patterns do not match.

Method (no guessing): for every bctr in an executable section
  1. walk back (max 32 insns) for  bgt/ble crN  and  cmplwi crN, rIdx, N
  2. symbolically execute the insns between that branch and the bctr with
     rIdx = INDEX; track lis/addi/addis/ori/rlwinm/slwi/lwzx/lbzx/lhzx/add/mr
  3. CTR must resolve to  add + (LOAD[table + (INDEX<<s)] << o)  or a
     direct LOAD of an absolute table; read N+1 entries from the image
  4. every label must lie inside the same .pdata function as the bctr
     (or, for leaf code without a .pdata entry, inside the gap before the
     next entry), otherwise the table is rejected and logged.

Leaf functions (no .pdata entry) that contain a switch are also given
explicit bounds (--functions): XenonRecomp's gap analysis does not know the
tables, stops at the bctr and then mis-analyses the case blocks (it ran out
of memory on Race.Main). Bounds come from a control-flow walk that follows
fallthrough, conditional/unconditional branches inside the gap and the table
labels, starting from the nearest candidate entry (after padding or after an
unconditional branch/blr) from which the bctr is reachable.

Secondary entry points (bl targets inside any .pdata function or leaf region)
are emitted as  { address = T, size = end - T, region_start = S }  so the
patched XenonRecomp (recomp/xenonrecomp.patch.py) compiles the whole region
and enters at T; otherwise a case label before T would fall outside T.

Cross-function branch targets (b / bc into the middle of another .pdata
function, e.g. shared tails and SEH continuations) get the same treatment:
{ address = T, size = E - T, region_start = S } for the .pdata function
[S, E) that contains T. Targets inside gaps use the gap walk.

Usage: python find_switch_tables.py Race.Main.pe switch_tables.toml
           [--log rejects.txt] [--functions leaf_functions.toml]
"""
import argparse
import bisect
import struct
from pathlib import Path


def pe_info(d):
    pe = struct.unpack_from("<I", d, 0x3C)[0]
    nsec = struct.unpack_from("<H", d, pe + 6)[0]
    optsz = struct.unpack_from("<H", d, pe + 20)[0]
    opt = pe + 24
    base = struct.unpack_from("<I", d, opt + 28)[0]
    secs = []
    for i in range(nsec):
        o = opt + optsz + i * 40
        name = d[o:o + 8].split(b"\0")[0].decode()
        vs, rva = struct.unpack_from("<II", d, o + 8)
        ch = struct.unpack_from("<I", d, o + 36)[0]
        secs.append((name, rva, vs, ch))
    return base, secs


def load_pdata(d, base, secs):
    for name, rva, vs, _ in secs:
        if name == ".pdata":
            starts, ends = [], []
            for off in range(rva, rva + vs - 7, 8):
                s, w = struct.unpack_from(">II", d, off)
                if s == 0:
                    continue
                ln = (w >> 8) & 0x3FFFFF
                starts.append(s)
                ends.append(s + ln * 4)
            order = sorted(range(len(starts)), key=lambda i: starts[i])
            return [starts[i] for i in order], [ends[i] for i in order]
    raise SystemExit(".pdata not found")


def simm(x):
    return x - 0x10000 if x & 0x8000 else x


def u32(d, o):
    return struct.unpack_from(">I", d, o)[0]


def is_uncond(ins):
    op = ins >> 26
    if op == 18:
        return True
    if op in (16, 19):
        bo = (ins >> 21) & 31
        if op == 19 and ((ins >> 1) & 0x3FF) not in (16, 528):
            return False
        return (bo & 0x14) == 0x14
    return False


def find_guard(d, base, a):
    """Return (cr, idx_reg, count, default, branch_addr, cmp_addr) or None."""
    cr = None
    default = None
    baddr = None
    for i in range(1, 33):
        o = a - base - 4 * i
        ins = u32(d, o)
        op = ins >> 26
        if is_uncond(ins):
            return None  # crossed an unconditional branch: not a guarded switch
        if cr is None:
            if op == 16:  # bc
                bo = (ins >> 21) & 31
                bi = (ins >> 16) & 31
                if bi % 4 == 1 and (bo & 0x1E) == 12:  # bgt crN (fallthrough = in range)
                    cr = bi // 4
                    baddr = a - 4 * i
                    bd = ins & 0xFFFC
                    if bd & 0x8000:
                        bd -= 0x10000
                    default = (baddr + bd) & 0xFFFFFFFF if not (ins & 2) else bd & 0xFFFFFFFF
            elif op == 19 and ((ins >> 1) & 0x3FF) == 16:  # bgtlr crN
                bi = (ins >> 16) & 31
                if bi % 4 == 1 and ((ins >> 21) & 0x1E) == 12:
                    cr = bi // 4
                    baddr = a - 4 * i
                    default = 0
        else:
            if op == 10 and ((ins >> 23) & 7) == cr and not (ins >> 21) & 1:  # cmplwi
                return cr, (ins >> 16) & 31, (ins & 0xFFFF) + 1, default, baddr, a - 4 * i
    return None


def gpr_writes(ins):
    """GPRs written by an instruction (conservative: unknown ops -> rD)."""
    op = ins >> 26
    rd = (ins >> 21) & 31
    ra = (ins >> 16) & 31
    if op in (24, 25, 26, 27, 28, 29, 20, 21, 23, 30):
        return {ra}
    if op == 31:
        xo = (ins >> 1) & 0x3FF
        if xo in (151, 183, 215, 247, 407, 439, 150, 662, 918, 982, 0, 32, 1014, 86, 54, 278, 470, 467, 144):
            return set()  # stores, compares, cache ops, mtspr, mtcrf
        if xo in (28, 60, 124, 284, 316, 412, 444, 476, 536, 792, 824, 24, 954, 922, 26, 58):
            return {ra}  # logical / shifts / exts / cntlz: dest in rA
        if xo in (55, 119, 311, 375, 343, 375, 533, 567, 631, 695, 790):
            return {rd, ra}  # update forms
        return {rd}
    if 36 <= op <= 47:
        if op in (37, 39, 45, 47):
            return {ra}  # stwu / stbu / sthu / stmw(n/a)
        return set()
    if op in (33, 35, 41, 43):
        return {rd, ra}  # lwzu lbzu lhzu lhau
    if op in (10, 11, 16, 18, 19, 3, 2, 50, 51, 52, 53, 54, 55, 48, 49, 59, 63, 4, 62):
        if op in (49, 51, 53, 55):
            return {ra}  # lfsu/lfdu/stfsu/stfdu update rA
        return set()
    return {rd}


def written_between(d, base, reg, lo, hi):
    """True if reg is written by any insn in [lo, hi)."""
    for a in range(lo, hi, 4):
        if reg in gpr_writes(u32(d, a - base)):
            return True
    return False


def resolve(d, base, start, bctr, idx, alias=None, alias_def=None):
    R = {idx: ("idx", 0)}
    if alias is not None:
        R[alias] = ("idx", 0)
    for addr in range(start, bctr, 4):
        if addr == alias_def:
            R[alias] = ("idx", 0)  # proven copy of the index (see prove_alias)
            continue
        ins = u32(d, addr - base)
        op = ins >> 26
        rd = (ins >> 21) & 31
        ra = (ins >> 16) & 31
        rb = (ins >> 11) & 31
        imm = ins & 0xFFFF
        g = lambda r: R.get(r)
        if op == 15:  # addis / lis
            src = ("c", 0) if ra == 0 else g(ra)
            R[rd] = ("c", (src[1] + (simm(imm) << 16)) & 0xFFFFFFFF) if src and src[0] == "c" else None
        elif op == 14:  # addi / li
            src = ("c", 0) if ra == 0 else g(ra)
            if src and src[0] == "c":
                R[rd] = ("c", (src[1] + simm(imm)) & 0xFFFFFFFF)
            elif src and src[0] == "ld":
                k, sz, tb, ish, osh, add = src
                R[rd] = (k, sz, tb, ish, osh, (add + simm(imm)) & 0xFFFFFFFF)
            else:
                R[rd] = None
        elif op == 24:  # ori rA,rS,imm
            src = g(rd)
            R[ra] = ("c", src[1] | imm) if src and src[0] == "c" else (src if imm == 0 else None)
        elif op == 21:  # rlwinm rA,rS,sh,mb,me
            sh, mb, me = (ins >> 11) & 31, (ins >> 6) & 31, (ins >> 1) & 31
            src = g(rd)
            res = None
            if src and src[0] == "idx":
                if mb == 0 and me == 31 - sh:
                    res = ("idx", src[1] + sh)
                elif sh == 0 and me == 31:
                    res = src  # clrlwi: index already bounded by cmplwi
            elif src and src[0] == "ld" and src[5] == 0 and mb == 0 and me == 31 - sh:
                k, sz, tb, ish, osh, add = src
                res = (k, sz, tb, ish, osh + sh, 0)
            R[ra] = res
        elif op == 31:
            xo = (ins >> 1) & 0x3FF
            if xo in (23, 87, 279):  # lwzx lbzx lhzx
                sz = {23: 4, 87: 1, 279: 2}[xo]
                A = ("c", 0) if ra == 0 else g(ra)
                B = g(rb)
                res = None
                for c, i in ((A, B), (B, A)):
                    if c and i and c[0] == "c" and i[0] == "idx":
                        res = ("ld", sz, c[1], i[1], 0, 0)
                R[rd] = res
            elif xo == 266:  # add
                A, B = g(ra), g(rb)
                res = None
                for c, l in ((A, B), (B, A)):
                    if c and l and c[0] == "c" and l[0] == "ld" and l[5] == 0:
                        k, sz, tb, ish, osh, _ = l
                        res = (k, sz, tb, ish, osh, c[1])
                R[rd] = res
            elif xo == 444:  # or (mr)
                R[ra] = g(rd) if rd == rb else None
            elif xo == 467 and ((ins >> 11) & 0x3FF) == 0x120:  # mtctr  (spr 9)
                return g(rd)
            elif xo in (151, 183, 215, 247, 407, 439, 150, 662, 918, 982, 0, 32, 1014):
                pass  # stores / compares / cache ops: no GPR result
            else:
                R[rd] = None
        elif 36 <= op <= 47 or op in (10, 11, 16, 18, 19, 3, 2):
            pass  # stores, compares, branches, traps
        elif op in (24, 25, 26, 27, 28, 29, 20, 21, 23, 30):
            R[ra] = None  # logical/rotate: dest in rA
        else:
            R[rd] = None
    return None



def branch_targets(d, base, lo, hi):
    t = set()
    for a in range(lo, hi, 4):
        ins = u32(d, a - base)
        op = ins >> 26
        if op == 18 and not ins & 2:
            li = ins & 0x03FFFFFC
            if li & 0x02000000:
                li -= 0x04000000
            t.add((a + li) & 0xFFFFFFFF)
        elif op == 16 and not ins & 2:
            bd = ins & 0xFFFC
            if bd & 0x8000:
                bd -= 0x10000
            t.add((a + bd) & 0xFFFFFFFF)
    return t


def last_writer(d, base, reg, before, limit=64):
    for i in range(1, limit + 1):
        a = before - 4 * i
        if reg in gpr_writes(u32(d, a - base)):
            return a
    return None


def prove_alias(d, base, idx, x, cmp_a, bctr, targets):
    """Prove register x holds the same value as idx at the switch (straight-line only)."""
    m = last_writer(d, base, x, bctr)
    if m is None:
        return None
    ins = u32(d, m - base)
    lo = min(m, cmp_a)
    if any(lo < t <= bctr for t in targets):
        return None  # a join point inside the window: cannot prove
    op, xo = ins >> 26, (ins >> 1) & 0x3FF
    rs, ra, rb = (ins >> 21) & 31, (ins >> 16) & 31, (ins >> 11) & 31
    if op == 31 and xo == 444 and rs == rb and ra == x and rs == idx:  # mr x, idx
        a0, a1 = (m + 4, cmp_a) if m < cmp_a else (cmp_a + 4, m)
        if not written_between(d, base, idx, a0, a1):
            return f"mr r{x},r{idx} @0x{m:08X}"
    if op == 32 and ra == 1:  # lwz x, off(r1)
        off = ins & 0xFFFF
        mi = last_writer(d, base, idx, cmp_a)
        if mi is None:
            return None
        ii = u32(d, mi - base)
        if ii >> 26 == 32 and (ii >> 16) & 31 == 1 and ii & 0xFFFF == off:
            a0, a1 = sorted((mi, m))
            if any(lo < t <= a1 for t in targets):
                return None
            for a in range(a0 + 4, a1, 4):
                w = u32(d, a - base)
                if 1 in gpr_writes(w):
                    return None
                if 36 <= (w >> 26) <= 47 or (w >> 26) in (62, 54, 55, 52, 53):
                    if (w >> 16) & 31 == 1:
                        return None  # any store through r1 in between: be conservative
            return f"reload {simm(off)}(r1) @0x{mi:08X}/0x{m:08X}"
    return None


def walk(d, base, S, lo, hi, switch_at):
    """Control-flow walk from S inside [lo,hi). Returns set of reached insn addresses."""
    seen, stack = set(), [S]
    while stack:
        a = stack.pop()
        while lo <= a < hi and a not in seen:
            seen.add(a)
            ins = u32(d, a - base)
            op = ins >> 26
            if ins == 0:
                seen.discard(a)
                break
            if ins == 0x4E800420:  # bctr
                stack.extend(switch_at.get(a, []))
                break
            if op == 18:
                if ins & 1:  # bl: continues
                    a += 4
                    continue
                li = ((ins & 0x03FFFFFC) ^ 0x02000000) - 0x02000000
                t = (a + li) & 0xFFFFFFFF if not ins & 2 else li & 0xFFFFFFFF
                if lo <= t < hi:
                    stack.append(t)
                break
            if op == 16:
                bd = ((ins & 0xFFFC) ^ 0x8000) - 0x8000
                t = (a + bd) & 0xFFFFFFFF
                if not ins & 1 and lo <= t < hi:
                    stack.append(t)
                if ((ins >> 21) & 0x14) == 0x14:
                    break
                a += 4
                continue
            if op == 19 and ((ins >> 1) & 0x3FF) in (16, 528) and ((ins >> 21) & 0x14) == 0x14 and not ins & 1:
                break  # blr / bctr unconditional
            a += 4
    return seen


def leaf_bounds(d, base, A, lo, hi, switch_at):
    """All candidate entries in the gap from which the bctr is reachable.

    Returns (entries, end): entries sorted ascending; end = past the last
    reached instruction over all of them. The first entry is the region start.
    """
    cands = []
    for a in range(lo, A + 4, 4):
        prev = u32(d, a - 4 - base) if a > lo else 0
        cur = u32(d, a - base)
        if cur != 0 and (a == lo or prev == 0 or is_uncond(prev) or a == A):
            cands.append(a)
    entries, end = [], 0
    for S in cands:
        r = walk(d, base, S, lo, hi, switch_at)
        if A in r and min(r) >= S:
            entries.append(S)
            end = max(end, max(r) + 4)
    if not entries:
        return None
    return entries, end


def write_functions(path, d, base, secs, code, fstarts, fends, switch_at, table_data, rejects):
    """Explicit function bounds for XenonRecomp.

    1. Gap partition: code not covered by .pdata (leaf functions) is split by a
       control-flow walk (fallthrough, branches inside the gap, jump-table
       labels) instead of XenonRecomp's own gap analysis, which cuts functions
       short at jump tables and branches.
    2. Multi-entry functions: every bl target and every cross-function b/bc
       target T that is not a region start gets { T, end-T, region_start=S }
       for the region [S, end) holding it.
    Skipped as non-code: zero padding, import thunks (16 bytes), SEH words in
    front of .pdata functions with ExceptionFlag (8 bytes), jump-table data.
    """
    p = struct.unpack_from("<I", d, 0x3C)[0]
    skip = []
    thunk_starts = set()
    for lo, hi in table_data:
        skip.append((lo, hi))
    # .pdata flags for SEH words
    pd = [x for x in secs if x[0] == ".pdata"][0]
    for off in range(pd[1], pd[1] + pd[2] - 7, 8):
        fs_, w = struct.unpack_from(">II", d, off)
        if fs_ and w >> 31:
            skip.append((fs_ - 8, fs_))
    # import thunks: 0x01LLOOOO record word followed by its 3 instructions
    for rva, vs in code:
        for o in range(rva, rva + vs, 4):
            if u32(d, o) >> 24 == 1 and u32(d, o + 8) == 0x7D6903A6 and u32(d, o + 12) == 0x4E800420:
                skip.append((base + o, base + o + 16))
                thunk_starts.add(base + o)
    skip.sort()
    starts_skip = [x[0] for x in skip]

    def skipped(a):
        k = bisect.bisect_right(starts_skip, a) - 1
        return skip[k][1] if k >= 0 and skip[k][0] <= a < skip[k][1] else None

    gaps = []
    for rva, vs in code:
        lo_s, hi_s = base + rva, base + rva + vs
        k = bisect.bisect_left(fstarts, lo_s)
        cur = lo_s
        while cur < hi_s:
            nxt = fstarts[k] if k < len(fstarts) and fstarts[k] < hi_s else hi_s
            if cur < nxt:
                gaps.append((cur, nxt))
            if k < len(fstarts) and fstarts[k] < hi_s:
                cur = max(cur, fends[k])
                k += 1
                while k < len(fstarts) and fstarts[k] < cur:
                    cur = max(cur, fends[k])
                    k += 1
            else:
                break

    gap_funcs = []
    for lo, hi in gaps:
        a = lo
        while a < hi:
            e = skipped(a)
            if e:
                a = e
                continue
            if u32(d, a - base) == 0:
                a += 4
                continue
            r = walk(d, base, a, a, hi, switch_at)
            r = {x for x in r if not skipped(x)}
            if not r:
                a += 4
                continue
            end = max(r) + 4
            gap_funcs.append((a, end))
            a = end

    regions = sorted(set(zip(fstarts, fends)) | set(gap_funcs))
    rstarts = [x[0] for x in regions]
    starts_set = set(rstarts)

    def region_of(x):
        k = bisect.bisect_right(rstarts, x) - 1
        while k >= 0:
            if regions[k][0] <= x < regions[k][1]:
                return regions[k]
            if regions[k][1] <= x and k > 0 and regions[k - 1][1] <= x:
                return None
            k -= 1
        return None

    entries = {}
    unresolved = 0
    for rva, vs in code:
        for o in range(rva, rva + vs, 4):
            w = u32(d, o)
            op = w >> 26
            if op not in (16, 18) or w & 2:
                continue
            X = base + o
            if skipped(X):
                continue
            if op == 18:
                T = (X + (((w & 0x03FFFFFC) ^ 0x02000000) - 0x02000000)) & 0xFFFFFFFF
            else:
                T = (X + (((w & 0xFFFC) ^ 0x8000) - 0x8000)) & 0xFFFFFFFF
            if T in starts_set or T in thunk_starts:
                continue  # function start, or import thunk (named by XenonRecomp from the XEX)
            link = w & 1
            src = region_of(X)
            if not link and src and src[0] <= T < src[1]:
                continue  # ordinary branch inside its own function
            dst = region_of(T)
            if not dst:
                unresolved += 1
                rejects.append(f"0x{X:08X} -> 0x{T:08X}: target not inside any function region")
                continue
            if T not in entries or dst[1] - dst[0] > entries[T][1] - entries[T][0]:
                entries[T] = dst

    fl = ["# Generated by tools/find_switch_tables.py",
          f"# {len(gap_funcs)} leaf functions (code outside .pdata, bounded by control-flow walk)",
          f"# {len(entries)} secondary entries (bl / cross-function branch targets; region_start",
          "# needs the patched XenonRecomp: recomp/xenonrecomp_patch.py)",
          "functions = ["]
    fl += [f"    {{ address = 0x{s_:08X}, size = 0x{e - s_:X} }}," for s_, e in gap_funcs]
    fl += [f"    {{ address = 0x{T:08X}, size = 0x{E - T:X}, region_start = 0x{S:08X} }},"
           for T, (S, E) in sorted(entries.items())]
    fl += ["]"]
    path.write_text("\n".join(fl) + "\n")
    print(f"leaf functions: {len(gap_funcs)}, secondary entries: {len(entries)}, unresolved targets: {unresolved} -> {path}")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("pe", type=Path)
    ap.add_argument("out", type=Path)
    ap.add_argument("--log", type=Path)
    ap.add_argument("--functions", type=Path)
    a = ap.parse_args()
    d = a.pe.read_bytes()
    base, secs = pe_info(d)
    fstarts, fends = load_pdata(d, base, secs)
    code = [(rva, vs) for n, rva, vs, ch in secs if ch & 0x20000000]

    tables, rejects, nbctr, leaf_gaps, pdata_regions = [], [], 0, [], []
    table_data, switch_at = [], {}
    bl_targets = set()
    for rva, vs in code:
        for o in range(rva, rva + vs, 4):
            w = u32(d, o)
            if (w >> 26) == 18 and (w & 3) == 1:
                bl_targets.add((base + o + (((w & 0x03FFFFFC) ^ 0x02000000) - 0x02000000)) & 0xFFFFFFFF)
    for rva, vs in code:
        for o in range(rva, rva + vs, 4):
            if u32(d, o) != 0x4E800420:
                continue
            nbctr += 1
            A = base + o
            gd = find_guard(d, base, A)
            if not gd:
                continue  # unguarded bctr: virtual call / tail call / thunk
            cr, idx, count, default, baddr, cmp_a = gd
            expr = resolve(d, base, baddr + 4, A, idx)
            r_out, proof = idx, ""
            if not expr or expr[0] != "ld":
                fi = bisect.bisect_right(fstarts, A) - 1
                lo_r = fstarts[fi] if fi >= 0 else A - 0x1000
                targets = branch_targets(d, base, lo_r, A + 0x400)
                for x in range(32):
                    if x in (idx, 0, 1):
                        continue
                    pr = prove_alias(d, base, idx, x, cmp_a, A, targets)
                    if pr:
                        e2 = resolve(d, base, baddr + 4, A, idx, alias=x,
                                     alias_def=last_writer(d, base, x, A))
                        if e2 and e2[0] == "ld":
                            expr, proof = e2, pr
                            r_out = idx if not written_between(d, base, idx, cmp_a + 4, A) else x
                            break
            if not expr or expr[0] != "ld":
                why = "CTR = index itself (loop counter, not a jump table)" if expr == ("idx", 0) else f"CTR unresolved ({expr})"
                rejects.append(f"0x{A:08X}: guard cmplwi r{idx},{count - 1}: {why}")
                continue
            _, sz, tb, ish, osh, add = expr
            labels = []
            for i in range(count):
                off = tb + (i << ish) - base
                v = {4: lambda: u32(d, off), 2: lambda: struct.unpack_from(">H", d, off)[0],
                     1: lambda: d[off]}[sz]()
                labels.append(((v << osh) + add) & 0xFFFFFFFF)
            fi = bisect.bisect_right(fstarts, A) - 1
            fs, fe = fstarts[fi], fends[fi]
            if not (fs <= A < fe):
                # leaf code with no .pdata entry: region is the gap up to the next entry
                fs = fe
                fe = fstarts[fi + 1] if fi + 1 < len(fstarts) else base + rva + vs
            bad = [l for l in labels if not (fs <= l < fe)]
            if fi < 0 or bad:
                rejects.append(f"0x{A:08X}: labels outside function 0x{fs:08X}-0x{fe:08X}: "
                               + ", ".join(f"0x{x:08X}" for x in bad[:4]))
                continue
            kind = {4: "absolute", 2: "short-offset", 1: "byte-offset"}[sz]
            if not (fstarts[fi] <= A < fends[fi]):
                leaf_gaps.append((A, fs, fe, labels))
            else:
                pdata_regions.append((fs, fe))
            tables.append((baddr + 4, r_out, default, labels, kind + (f"; index alias {proof}" if proof else ""), A))
            table_data.append((tb, tb + (count << ish)))
            switch_at[A] = labels

    lines = ["# Generated by tools/find_switch_tables.py",
             f"# bctr scanned: {nbctr}, switch tables: {len(tables)}, rejected: {len(rejects)}", ""]
    for b, idx, default, labels, kind, A in tables:
        lines += [f"# {kind}, bctr at 0x{A:08X}", "[[switch]]", f"base = 0x{b:08X}", f"r = {idx}",
                  f"default = 0x{default:08X}", "labels = ["]
        lines += [f"    0x{x:08X}," for x in labels]
        lines += ["]", ""]
    a.out.write_text("\n".join(lines) + "\n")
    if a.functions:
        write_functions(a.functions, d, base, secs, code, fstarts, fends, switch_at, table_data, rejects)
    if a.log:
        a.log.write_text("\n".join(rejects) + "\n")
    print(f"bctr={nbctr} tables={len(tables)} rejected={len(rejects)} -> {a.out}")


if __name__ == "__main__":
    main()
