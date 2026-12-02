#!/usr/bin/env python3
"""Patch a XenonRecomp checkout for NFS Rivals (Race.Main).

Upstream: https://github.com/hedge-dev/XenonRecomp  (pinned: see XENONRECOMP_COMMIT)
Usage:    python xenonrecomp_patch.py /path/to/XenonRecomp

Changes (every one was hit by Race.Main; sources for semantics noted inline):
 1. disasm: PPC405 MAC opcodes shadowed VMX128 encodings in major opcode 4
    (0x1108FB11 decoded as mullhwu.); PPC405 now maps to the 440 flag, off for Xenon.
 2. The 64 instructions upstream reported as unrecognized: subfze addme addc eqv mulhd(u), update-form loads/stores
    (lhzu lhau sthu lfsu stfsu lfdu stfdu l*ux st*ux lfsux lfdux stfdux), lvehx, dcbst,
    bdzf bdnzt bso bns, VMX: vsububm vsubuwm vsubuws vaddsws vmax/min ub uh sw,
    vandc vnor(128) vsel128 vsl vslo(128) vsro(128) vsrb vsrh vslh vrlw128 vspltish
    vcmpgtuw(.) vcmpgtsw(.) vcmpequh(.) vpkswss(128) vpkswus128 vpkuwus128 vpkshss128
    vpkuhus vctuxs vcfpuxws128 vrfip.
 3. bdnzf used a hard-coded eq bit; now uses the CR bit named by BI.
 4. Multi-entry functions: functions = [{ address, size, region_start }] compiles the
    region [region_start, address+size) and enters at address (shared tails, SEH
    continuations, bl targets inside other functions).
 5. vpkd3d128 float16_4 with pack=3 (same permute as pack=2 for shift 0..2 in Xenia).
 6. rldicl. / rlwimi. record forms now update CR0.
 7. vupkd3d128 type 5 (float16_4) and vcmpbfp(128)(.) implemented (were debugtrap).
 8. blrl implemented as an indirect call through LR (when skip_lr = false).
 9. vpkd3d128 float16_2 (type 3) with VPACK_32 (pack 1), from Xenia's Pack/permute tables.
"""
import sys

root = sys.argv[1]
# 1) disassembler: PPC405-only opcodes (e.g. mullhwu.) shadow VMX128 encodings in major opcode 4
p=root+'/thirdparty/disasm/ppc-dis.c'
s=open(p).read()
assert '#define PPC405\tPPC403' in s
s=s.replace('#define PPC405\tPPC403','#define PPC405\tPPC_OPCODE_440 /* Xenon: 405 MAC opcodes would shadow VMX128 (op 4) */')
open(p,'w').write(s)

# 2) recompiler: missing instructions
p=root+'/XenonRecomp/recompiler.cpp'
s=open(p).read()
new_cases=r'''
    // ---- Rivals-Switch additions (instructions used by NFS Rivals Race.Main) ----
    case PPC_INST_SUBFZE:
        println("\t{}.u8 = (~{}.u32 + {}.ca) < {}.ca;", temp(), r(insn.operands[1]), xer(), xer());
        println("\t{}.u64 = ~{}.u64 + {}.ca;", r(insn.operands[0]), r(insn.operands[1]), xer());
        println("\t{}.ca = {}.u8;", xer(), temp());
        if (strchr(insn.opcode->name, '.'))
            println("\t{}.compare<int32_t>({}.s32, 0, {});", cr(0), r(insn.operands[0]), xer());
        break;

    case PPC_INST_ADDME:
        println("\t{}.u8 = ({}.u32 != 0) | {}.ca;", temp(), r(insn.operands[1]), xer());
        println("\t{}.u64 = {}.u64 + {}.ca - 1;", r(insn.operands[0]), r(insn.operands[1]), xer());
        println("\t{}.ca = {}.u8;", xer(), temp());
        if (strchr(insn.opcode->name, '.'))
            println("\t{}.compare<int32_t>({}.s32, 0, {});", cr(0), r(insn.operands[0]), xer());
        break;

    case PPC_INST_ADDC:
        println("\t{}.ca = {}.u32 + {}.u32 < {}.u32;", xer(), r(insn.operands[1]), r(insn.operands[2]), r(insn.operands[1]));
        println("\t{}.u64 = {}.u64 + {}.u64;", r(insn.operands[0]), r(insn.operands[1]), r(insn.operands[2]));
        if (strchr(insn.opcode->name, '.'))
            println("\t{}.compare<int32_t>({}.s32, 0, {});", cr(0), r(insn.operands[0]), xer());
        break;

    case PPC_INST_EQV:
        println("\t{}.u64 = ~({}.u64 ^ {}.u64);", r(insn.operands[0]), r(insn.operands[1]), r(insn.operands[2]));
        if (strchr(insn.opcode->name, '.'))
            println("\t{}.compare<int32_t>({}.s32, 0, {});", cr(0), r(insn.operands[0]), xer());
        break;

    case PPC_INST_MULHD:
        println("\t{}.s64 = int64_t((__int128_t({}.s64) * __int128_t({}.s64)) >> 64);", r(insn.operands[0]), r(insn.operands[1]), r(insn.operands[2]));
        if (strchr(insn.opcode->name, '.'))
            println("\t{}.compare<int64_t>({}.s64, 0, {});", cr(0), r(insn.operands[0]), xer());
        break;

    case PPC_INST_MULHDU:
        println("\t{}.u64 = uint64_t((__uint128_t({}.u64) * __uint128_t({}.u64)) >> 64);", r(insn.operands[0]), r(insn.operands[1]), r(insn.operands[2]));
        if (strchr(insn.opcode->name, '.'))
            println("\t{}.compare<int64_t>({}.s64, 0, {});", cr(0), r(insn.operands[0]), xer());
        break;

    // update-form loads/stores: D-form {RT, D, RA}, X-form {RT, RA, RB}
    case PPC_INST_LHZU:
    case PPC_INST_LHAU:
        println("\t{} = {} + {}.u32;", ea(), int32_t(insn.operands[1]), r(insn.operands[2]));
        if (id == PPC_INST_LHZU) println("\t{}.u64 = PPC_LOAD_U16({});", r(insn.operands[0]), ea());
        else println("\t{}.s64 = int16_t(PPC_LOAD_U16({}));", r(insn.operands[0]), ea());
        println("\t{}.u32 = {};", r(insn.operands[2]), ea());
        break;

    case PPC_INST_STHU:
        println("\t{} = {} + {}.u32;", ea(), int32_t(insn.operands[1]), r(insn.operands[2]));
        println("\t{}{}, {}.u16);", mmioStore() ? "PPC_MM_STORE_U16(" : "PPC_STORE_U16(", ea(), r(insn.operands[0]));
        println("\t{}.u32 = {};", r(insn.operands[2]), ea());
        break;

    case PPC_INST_LFSU:
        printSetFlushMode(false);
        println("\t{} = {} + {}.u32;", ea(), int32_t(insn.operands[1]), r(insn.operands[2]));
        println("\t{}.u32 = PPC_LOAD_U32({});", temp(), ea());
        println("\t{}.f64 = double({}.f32);", f(insn.operands[0]), temp());
        println("\t{}.u32 = {};", r(insn.operands[2]), ea());
        break;

    case PPC_INST_STFSU:
        printSetFlushMode(false);
        println("\t{} = {} + {}.u32;", ea(), int32_t(insn.operands[1]), r(insn.operands[2]));
        println("\t{}.f32 = float({}.f64);", temp(), f(insn.operands[0]));
        println("\t{}{}, {}.u32);", mmioStore() ? "PPC_MM_STORE_U32(" : "PPC_STORE_U32(", ea(), temp());
        println("\t{}.u32 = {};", r(insn.operands[2]), ea());
        break;

    case PPC_INST_LFDU:
        printSetFlushMode(false);
        println("\t{} = {} + {}.u32;", ea(), int32_t(insn.operands[1]), r(insn.operands[2]));
        println("\t{}.u64 = PPC_LOAD_U64({});", f(insn.operands[0]), ea());
        println("\t{}.u32 = {};", r(insn.operands[2]), ea());
        break;

    case PPC_INST_STFDU:
        printSetFlushMode(false);
        println("\t{} = {} + {}.u32;", ea(), int32_t(insn.operands[1]), r(insn.operands[2]));
        println("\t{}{}, {}.u64);", mmioStore() ? "PPC_MM_STORE_U64(" : "PPC_STORE_U64(", ea(), f(insn.operands[0]));
        println("\t{}.u32 = {};", r(insn.operands[2]), ea());
        break;

    case PPC_INST_LBZUX:
    case PPC_INST_LHZUX:
    case PPC_INST_LWZUX:
    case PPC_INST_LDUX:
    {
        const char* ld = id == PPC_INST_LBZUX ? "PPC_LOAD_U8" : id == PPC_INST_LHZUX ? "PPC_LOAD_U16" : id == PPC_INST_LWZUX ? "PPC_LOAD_U32" : "PPC_LOAD_U64";
        println("\t{} = {}.u32 + {}.u32;", ea(), r(insn.operands[1]), r(insn.operands[2]));
        println("\t{}.u64 = {}({});", r(insn.operands[0]), ld, ea());
        println("\t{}.u32 = {};", r(insn.operands[1]), ea());
        break;
    }

    case PPC_INST_LFSUX:
        printSetFlushMode(false);
        println("\t{} = {}.u32 + {}.u32;", ea(), r(insn.operands[1]), r(insn.operands[2]));
        println("\t{}.u32 = PPC_LOAD_U32({});", temp(), ea());
        println("\t{}.f64 = double({}.f32);", f(insn.operands[0]), temp());
        println("\t{}.u32 = {};", r(insn.operands[1]), ea());
        break;

    case PPC_INST_LFDUX:
        printSetFlushMode(false);
        println("\t{} = {}.u32 + {}.u32;", ea(), r(insn.operands[1]), r(insn.operands[2]));
        println("\t{}.u64 = PPC_LOAD_U64({});", f(insn.operands[0]), ea());
        println("\t{}.u32 = {};", r(insn.operands[1]), ea());
        break;

    case PPC_INST_STBUX:
    case PPC_INST_STHUX:
    case PPC_INST_STDUX:
    {
        const bool mm = mmioStore();
        const char* st = id == PPC_INST_STBUX ? (mm ? "PPC_MM_STORE_U8" : "PPC_STORE_U8") : id == PPC_INST_STHUX ? (mm ? "PPC_MM_STORE_U16" : "PPC_STORE_U16") : (mm ? "PPC_MM_STORE_U64" : "PPC_STORE_U64");
        const char* fld = id == PPC_INST_STBUX ? "u8" : id == PPC_INST_STHUX ? "u16" : "u64";
        println("\t{} = {}.u32 + {}.u32;", ea(), r(insn.operands[1]), r(insn.operands[2]));
        println("\t{}({}, {}.{});", st, ea(), r(insn.operands[0]), fld);
        println("\t{}.u32 = {};", r(insn.operands[1]), ea());
        break;
    }

    case PPC_INST_STFDUX:
        printSetFlushMode(false);
        println("\t{} = {}.u32 + {}.u32;", ea(), r(insn.operands[1]), r(insn.operands[2]));
        println("\t{}{}, {}.u64);", mmioStore() ? "PPC_MM_STORE_U64(" : "PPC_STORE_U64(", ea(), f(insn.operands[0]));
        println("\t{}.u32 = {};", r(insn.operands[1]), ea());
        break;

    case PPC_INST_LVEHX:
        // element loads: the other lanes are undefined, so load the aligned quadword like LVEWX
        print("\tsimde_mm_store_si128((simde__m128i*){}.u8, simde_mm_shuffle_epi8(simde_mm_load_si128((simde__m128i*)(base + ((", v(insn.operands[0]));
        if (insn.operands[1] != 0)
            print("{}.u32 + ", r(insn.operands[1]));
        println("{}.u32) & ~0xF))), simde_mm_load_si128((simde__m128i*)VectorMaskL)));", r(insn.operands[2]));
        break;

    case PPC_INST_DCBST:
        // data cache block store: no-op on the host
        break;

    // conditional branches with CTR decrement: BI selects one CR bit (field BI/4, bit BI%4)
    case PPC_INST_BDZF:
    case PPC_INST_BDNZT:
    {
        static const char* bits[] = { "lt", "gt", "eq", "so" };
        const bool dz = id == PPC_INST_BDZF;
        println("\t--{}.u64;", ctr());
        const auto cond = fmt::format("{}.u32 {} 0 && {}{}.{}", ctr(), dz ? "==" : "!=", dz ? "!" : "", cr(insn.operands[0] / 4), bits[insn.operands[0] % 4]);
        if (insn.operands[1] < fn.base || insn.operands[1] >= fn.base + fn.size)
        {
            println("\tif ({}) {{", cond);
            print("\t");
            printFunctionCall(insn.operands[1]);
            println("\t\treturn;");
            println("\t}}");
        }
        else
            println("\tif ({}) goto loc_{:X};", cond, insn.operands[1]);
        break;
    }

    case PPC_INST_BSO:
        printConditionalBranch(false, "so");
        break;

    case PPC_INST_BNS:
        printConditionalBranch(true, "so");
        break;

    // ---- VMX. Vectors are stored fully byte-reversed (see LVX): storage lane i = BE element (n-1-i),
    // and the 16 bytes read as one little-endian 128-bit integer equal the big-endian register value.
    case PPC_INST_VSUBUBM:
        println("\tsimde_mm_store_si128((simde__m128i*){}.u8, simde_mm_sub_epi8(simde_mm_load_si128((simde__m128i*){}.u8), simde_mm_load_si128((simde__m128i*){}.u8)));", v(insn.operands[0]), v(insn.operands[1]), v(insn.operands[2]));
        break;

    case PPC_INST_VSUBUWM:
        println("\tsimde_mm_store_si128((simde__m128i*){}.u32, simde_mm_sub_epi32(simde_mm_load_si128((simde__m128i*){}.u32), simde_mm_load_si128((simde__m128i*){}.u32)));", v(insn.operands[0]), v(insn.operands[1]), v(insn.operands[2]));
        break;

    case PPC_INST_VSUBUWS:
        for (size_t i = 0; i < 4; i++)
            println("\t{}.u32[{}] = {}.u32[{}] > {}.u32[{}] ? {}.u32[{}] - {}.u32[{}] : 0;", v(insn.operands[0]), i, v(insn.operands[1]), i, v(insn.operands[2]), i, v(insn.operands[1]), i, v(insn.operands[2]), i);
        break;

    case PPC_INST_VADDSWS:
        for (size_t i = 0; i < 4; i++)
        {
            println("\t{}.s64 = int64_t({}.s32[{}]) + int64_t({}.s32[{}]);", temp(), v(insn.operands[1]), i, v(insn.operands[2]), i);
            println("\t{}.s32[{}] = {}.s64 > INT_MAX ? INT_MAX : {}.s64 < INT_MIN ? INT_MIN : {}.s64;", v(insn.operands[0]), i, temp(), temp(), temp());
        }
        break;

    case PPC_INST_VMAXUB:
    case PPC_INST_VMINUB:
        println("\tsimde_mm_store_si128((simde__m128i*){}.u8, simde_mm_{}_epu8(simde_mm_load_si128((simde__m128i*){}.u8), simde_mm_load_si128((simde__m128i*){}.u8)));", v(insn.operands[0]), id == PPC_INST_VMAXUB ? "max" : "min", v(insn.operands[1]), v(insn.operands[2]));
        break;

    case PPC_INST_VMAXUH:
    case PPC_INST_VMINUH:
        println("\tsimde_mm_store_si128((simde__m128i*){}.u16, simde_mm_{}_epu16(simde_mm_load_si128((simde__m128i*){}.u16), simde_mm_load_si128((simde__m128i*){}.u16)));", v(insn.operands[0]), id == PPC_INST_VMAXUH ? "max" : "min", v(insn.operands[1]), v(insn.operands[2]));
        break;

    case PPC_INST_VMINSW:
        println("\tsimde_mm_store_si128((simde__m128i*){}.u32, simde_mm_min_epi32(simde_mm_load_si128((simde__m128i*){}.u32), simde_mm_load_si128((simde__m128i*){}.u32)));", v(insn.operands[0]), v(insn.operands[1]), v(insn.operands[2]));
        break;

    case PPC_INST_VANDC:
        println("\tsimde_mm_store_si128((simde__m128i*){}.u8, simde_mm_andnot_si128(simde_mm_load_si128((simde__m128i*){}.u8), simde_mm_load_si128((simde__m128i*){}.u8)));", v(insn.operands[0]), v(insn.operands[2]), v(insn.operands[1]));
        break;

    case PPC_INST_VNOR:
    case PPC_INST_VNOR128:
        println("\tsimde_mm_store_si128((simde__m128i*){}.u8, simde_mm_xor_si128(simde_mm_or_si128(simde_mm_load_si128((simde__m128i*){}.u8), simde_mm_load_si128((simde__m128i*){}.u8)), simde_mm_set1_epi32(-1)));", v(insn.operands[0]), v(insn.operands[1]), v(insn.operands[2]));
        break;

    case PPC_INST_VSEL128:
        // vsel128 vD, vA, vB: the select mask is vD itself (VS128 == VD128 field)
        println("\tsimde_mm_store_si128((simde__m128i*){}.u8, simde_mm_or_si128(simde_mm_andnot_si128(simde_mm_load_si128((simde__m128i*){}.u8), simde_mm_load_si128((simde__m128i*){}.u8)), simde_mm_and_si128(simde_mm_load_si128((simde__m128i*){}.u8), simde_mm_load_si128((simde__m128i*){}.u8))));", v(insn.operands[0]), v(insn.operands[3]), v(insn.operands[1]), v(insn.operands[3]), v(insn.operands[2]));
        break;

    case PPC_INST_VSL:
    case PPC_INST_VSLO:
    case PPC_INST_VSLO128:
    case PPC_INST_VSRO:
    case PPC_INST_VSRO128:
    {
        // whole-register shifts; shift count comes from BE byte 15 of vB == storage byte 0
        const bool left = id == PPC_INST_VSL || id == PPC_INST_VSLO || id == PPC_INST_VSLO128;
        const bool octet = id != PPC_INST_VSL;
        println("\t{{");
        println("\t\t__uint128_t q; memcpy(&q, {}.u8, 16);", v(insn.operands[1]));
        if (octet)
            println("\t\tq {}= unsigned(({}.u8[0] >> 3) & 0xF) * 8;", left ? "<<" : ">>", v(insn.operands[2]));
        else
            println("\t\tq {}= unsigned({}.u8[0] & 0x7);", left ? "<<" : ">>", v(insn.operands[2]));
        println("\t\tmemcpy({}.u8, &q, 16);", v(insn.operands[0]));
        println("\t}}");
        break;
    }

    case PPC_INST_VSRB:
        for (size_t i = 0; i < 16; i++)
            println("\t{}.u8[{}] = {}.u8[{}] >> ({}.u8[{}] & 0x7);", v(insn.operands[0]), i, v(insn.operands[1]), i, v(insn.operands[2]), i);
        break;

    case PPC_INST_VSRH:
    case PPC_INST_VSLH:
        for (size_t i = 0; i < 8; i++)
            println("\t{}.u16[{}] = uint16_t({}.u16[{}] {} ({}.u16[{}] & 0xF));", v(insn.operands[0]), i, v(insn.operands[1]), i, id == PPC_INST_VSRH ? ">>" : "<<", v(insn.operands[2]), i);
        break;

    case PPC_INST_VRLW128:
        for (size_t i = 0; i < 4; i++)
        {
            println("\t{}.u32 = {}.u32[{}] & 0x1F;", temp(), v(insn.operands[2]), i);
            println("\t{}.u32[{}] = ({}.u32[{}] << {}.u32) | ({}.u32[{}] >> ((32 - {}.u32) & 0x1F));", v(insn.operands[0]), i, v(insn.operands[1]), i, temp(), v(insn.operands[1]), i, temp());
        }
        break;

    case PPC_INST_VSPLTISH:
        println("\tsimde_mm_store_si128((simde__m128i*){}.u16, simde_mm_set1_epi16(short({})));", v(insn.operands[0]), int32_t(insn.operands[1]));
        break;

    case PPC_INST_VCMPGTUW:
        println("\tsimde_mm_store_si128((simde__m128i*){}.u8, simde_mm_cmpgt_epi32(simde_mm_xor_si128(simde_mm_load_si128((simde__m128i*){}.u32), simde_mm_set1_epi32(int(0x80000000))), simde_mm_xor_si128(simde_mm_load_si128((simde__m128i*){}.u32), simde_mm_set1_epi32(int(0x80000000)))));", v(insn.operands[0]), v(insn.operands[1]), v(insn.operands[2]));
        if (strchr(insn.opcode->name, '.'))
            println("\t{}.setFromMask(simde_mm_load_ps({}.f32), 0xF);", cr(6), v(insn.operands[0]));
        break;

    case PPC_INST_VCMPGTSW:
        println("\tsimde_mm_store_si128((simde__m128i*){}.u8, simde_mm_cmpgt_epi32(simde_mm_load_si128((simde__m128i*){}.u32), simde_mm_load_si128((simde__m128i*){}.u32)));", v(insn.operands[0]), v(insn.operands[1]), v(insn.operands[2]));
        if (strchr(insn.opcode->name, '.'))
            println("\t{}.setFromMask(simde_mm_load_ps({}.f32), 0xF);", cr(6), v(insn.operands[0]));
        break;

    case PPC_INST_VCMPEQUH:
        println("\tsimde_mm_store_si128((simde__m128i*){}.u8, simde_mm_cmpeq_epi16(simde_mm_load_si128((simde__m128i*){}.u16), simde_mm_load_si128((simde__m128i*){}.u16)));", v(insn.operands[0]), v(insn.operands[1]), v(insn.operands[2]));
        if (strchr(insn.opcode->name, '.'))
            println("\t{}.setFromMask(simde_mm_load_si128((simde__m128i*){}.u8), 0xFFFF);", cr(6), v(insn.operands[0]));
        break;

    // packs: BE result = pack(vA) in high-order (BE first) half, pack(vB) second; with reversed
    // storage that is the low half = vB, high half = vA (same convention as VPKSHUS above)
    case PPC_INST_VPKSWSS:
    case PPC_INST_VPKSWSS128:
        println("\tsimde_mm_store_si128((simde__m128i*){}.s16, simde_mm_packs_epi32(simde_mm_load_si128((simde__m128i*){}.s32), simde_mm_load_si128((simde__m128i*){}.s32)));", v(insn.operands[0]), v(insn.operands[2]), v(insn.operands[1]));
        break;

    case PPC_INST_VPKSWUS128:
        println("\tsimde_mm_store_si128((simde__m128i*){}.u16, simde_mm_packus_epi32(simde_mm_load_si128((simde__m128i*){}.s32), simde_mm_load_si128((simde__m128i*){}.s32)));", v(insn.operands[0]), v(insn.operands[2]), v(insn.operands[1]));
        break;

    case PPC_INST_VPKUWUS128:
        println("\tsimde_mm_store_si128((simde__m128i*){}.u16, simde_mm_packus_epi32(simde_mm_min_epu32(simde_mm_load_si128((simde__m128i*){}.u32), simde_mm_set1_epi32(0xFFFF)), simde_mm_min_epu32(simde_mm_load_si128((simde__m128i*){}.u32), simde_mm_set1_epi32(0xFFFF))));", v(insn.operands[0]), v(insn.operands[2]), v(insn.operands[1]));
        break;

    case PPC_INST_VPKSHSS128:
        println("\tsimde_mm_store_si128((simde__m128i*){}.s8, simde_mm_packs_epi16(simde_mm_load_si128((simde__m128i*){}.s16), simde_mm_load_si128((simde__m128i*){}.s16)));", v(insn.operands[0]), v(insn.operands[2]), v(insn.operands[1]));
        break;

    case PPC_INST_VPKUHUS:
        println("\tsimde_mm_store_si128((simde__m128i*){}.u8, simde_mm_packus_epi16(simde_mm_min_epu16(simde_mm_load_si128((simde__m128i*){}.u16), simde_mm_set1_epi16(0xFF)), simde_mm_min_epu16(simde_mm_load_si128((simde__m128i*){}.u16), simde_mm_set1_epi16(0xFF))));", v(insn.operands[0]), v(insn.operands[2]), v(insn.operands[1]));
        break;

    case PPC_INST_VCTUXS:
    case PPC_INST_VCFPUXWS128:
        // float -> uint32, saturating, round toward zero, scaled by 2^UIMM; NaN -> 0
        printSetFlushMode(true);
        for (size_t i = 0; i < 4; i++)
        {
            println("\t{}.f64 = double({}.f32[{}]) * {}.0;", temp(), v(insn.operands[1]), i, 1u << insn.operands[2]);
            println("\t{}.u32[{}] = ({}.f64 != {}.f64 || {}.f64 <= 0.0) ? 0u : ({}.f64 >= 4294967295.0 ? 0xFFFFFFFFu : uint32_t({}.f64));", vTemp(), i, temp(), temp(), temp(), temp(), temp());
        }
        println("\t{} = {};", v(insn.operands[0]), vTemp());
        break;

    case PPC_INST_VRFIP:
        printSetFlushMode(true);
        println("\tsimde_mm_store_ps({}.f32, simde_mm_round_ps(simde_mm_load_ps({}.f32), SIMDE_MM_FROUND_TO_POS_INF | SIMDE_MM_FROUND_NO_EXC));", v(insn.operands[0]), v(insn.operands[1]));
        break;
    // ---- end Rivals-Switch additions ----
'''
anchor='    switch (id)\n    {\n'
assert s.count(anchor)==1
s=s.replace(anchor, anchor+new_cases,1)
# fix BDNZF: use the CR bit selected by BI instead of assuming eq
old='''    case PPC_INST_BDNZF:
        // NOTE: assuming eq here as a shortcut because all the instructions in the game do that
        println("\\t--{}.u64;", ctr());
        println("\\tif ({}.u32 != 0 && !{}.eq) goto loc_{:X};", ctr(), cr(insn.operands[0] / 4), insn.operands[1]);
        break;'''
assert old in s, 'bdnzf'
s=s.replace(old,'''    case PPC_INST_BDNZF:
    {
        static const char* bitsF[] = { "lt", "gt", "eq", "so" };
        println("\\t--{}.u64;", ctr());
        println("\\tif ({}.u32 != 0 && !{}.{}) goto loc_{:X};", ctr(), cr(insn.operands[0] / 4), bitsF[insn.operands[0] % 4], insn.operands[1]);
        break;
    }''')
open(p,'w').write(s)
print('patched')

# 3) multi-entry functions: an entry T inside a region [S, end) whose code (e.g. a shared switch
#    case block) lies before T. Config: functions = [{ address = T, size = end - T, region_start = S }]
p=root+'/XenonRecomp/recompiler_config.h'
s=open(p).read()
s=s.replace('    std::unordered_map<uint32_t, uint32_t> functions;','    std::unordered_map<uint32_t, uint32_t> functions;\n    std::unordered_map<uint32_t, uint32_t> functionRegionStart; // entry -> region start (< entry)')
open(p,'w').write(s)
p=root+'/XenonRecomp/recompiler_config.cpp'
s=open(p).read()
old='''                uint32_t size = *funcTable["size"].value<uint32_t>();
                functions.emplace(address, size);'''
assert old in s
s=s.replace(old,'''                uint32_t size = *funcTable["size"].value<uint32_t>();
                functions.emplace(address, size);
                uint32_t regionStart = funcTable["region_start"].value_or(0u);
                if (regionStart != 0 && regionStart < address)
                    functionRegionStart.emplace(address, regionStart);''')
open(p,'w').write(s)
p=root+'/XenonRecomp/recompiler.cpp'
s=open(p).read()
old='''bool Recompiler::Recompile(const Function& fn)
{
    auto base = fn.base;
    auto end = base + fn.size;'''
assert old in s
s=s.replace(old,'''bool Recompiler::Recompile(const Function& entryFn)
{
    // multi-entry support: compile the whole region, enter at the entry label
    Function fn = entryFn;
    auto regionIt = config.functionRegionStart.find(uint32_t(entryFn.base));
    if (regionIt != config.functionRegionStart.end())
    {
        fn.base = regionIt->second;
        fn.size = entryFn.base + entryFn.size - regionIt->second;
    }
    auto base = fn.base;
    auto end = base + fn.size;''')
old='''    auto symbol = image.symbols.find(fn.base);
    std::string name;
    if (symbol != image.symbols.end())
    {
        name = symbol->name;
    }
    else
    {
        name = fmt::format("sub_{}", fn.base);
    }'''
assert old in s
s=s.replace(old,'''    auto symbol = image.symbols.find(entryFn.base);
    std::string name;
    if (symbol != image.symbols.end())
    {
        name = symbol->name;
    }
    else
    {
        name = fmt::format("sub_{}", entryFn.base);
    }
    if (fn.base != entryFn.base)
        labels.emplace(entryFn.base);''')
old='''    ppc_insn insn;
    while (base < end)
    {
        if (labels.find(base) != labels.end())'''
assert old in s
s=s.replace(old,'''    ppc_insn insn;
    if (fn.base != entryFn.base)
        println("\\tgoto loc_{:X};", entryFn.base);
    while (base < end)
    {
        if (labels.find(base) != labels.end())''')
open(p,'w').write(s)
print('patched multi-entry')

# 4) vpkd3d128 float16_4: Xenia's ppc_emit_altivec.cc uses identical permute masks for
#    pack 2 and pack 3 when shift is 0..2, so pack 3 takes the existing pack-2 path.
p=root+'/XenonRecomp/recompiler.cpp'
s=open(p).read()
old='''            if (insn.operands[3] != 2 || insn.operands[4] > 2)
                fmt::println("Unexpected float16_4 pack instruction at {:X}", base);'''
assert old in s
s=s.replace(old,'''            // pack 3 == pack 2 for shift 0..2 (same permute masks in Xenia's vpkd3d128)
            if ((insn.operands[3] != 2 && insn.operands[3] != 3) || insn.operands[4] > 2)
                fmt::println("Unexpected float16_4 pack instruction at {:X}", base);''')
# 5) record forms missing CR0 update
old='''    case PPC_INST_RLDICL:
        println("\\t{}.u64 = __builtin_rotateleft64({}.u64, {}) & 0x{:X};", r(insn.operands[0]), r(insn.operands[1]), insn.operands[2], ComputeMask(insn.operands[3], 63));
        break;'''
assert old in s, 'rldicl'
s=s.replace(old,'''    case PPC_INST_RLDICL:
        println("\\t{}.u64 = __builtin_rotateleft64({}.u64, {}) & 0x{:X};", r(insn.operands[0]), r(insn.operands[1]), insn.operands[2], ComputeMask(insn.operands[3], 63));
        if (strchr(insn.opcode->name, '.'))
            println("\\t{}.compare<int64_t>({}.s64, 0, {});", cr(0), r(insn.operands[0]), xer());
        break;''')
i=s.index('    case PPC_INST_RLWIMI:')
j=s.index('        break;', i)
blk=s[i:j]
assert 'compare' not in blk
s=s[:j]+'''        if (strchr(insn.opcode->name, '.'))
            println("\\t{}.compare<int32_t>({}.s32, 0, {});", cr(0), r(insn.operands[0]), xer());
'''+s[j:]
open(p,'w').write(s)
print('patched vpkd3d/rc')

# 6) vupkd3d128 type 5 (FLOAT16_4) and vcmpbfp(128)(.)
p=root+'/XenonUtils/ppc_context.h'
s=open(p).read()
anchor='inline simde__m128i simde_mm_vsr(simde__m128i a, simde__m128i b)'
assert anchor in s
s=s.replace(anchor,'''// IEEE 754 binary16 -> binary32 (denormals, inf and NaN preserved)
inline float ppc_half_to_float(uint16_t h)
{
    uint32_t sign = uint32_t(h & 0x8000) << 16;
    uint32_t exp = (h >> 10) & 0x1F;
    uint32_t man = h & 0x3FF;
    uint32_t bits;
    if (exp == 0)
    {
        if (man == 0)
            bits = sign;
        else
        {
            exp = 127 - 15 + 1;
            while (!(man & 0x400)) { man <<= 1; --exp; }
            bits = sign | (exp << 23) | ((man & 0x3FF) << 13);
        }
    }
    else if (exp == 31)
        bits = sign | 0x7F800000 | (man << 13);
    else
        bits = sign | ((exp + 127 - 15) << 23) | (man << 13);
    float f;
    memcpy(&f, &bits, 4);
    return f;
}

'''+anchor)
open(p,'w').write(s)

p=root+'/XenonRecomp/recompiler.cpp'
s=open(p).read()
old='''            println("\\t{}.f32[1] = 0.0f;", vTemp());
            println("\\t{}.f32[0] = 1.0f;", vTemp());
            println("\\t{} = {};", v(insn.operands[0]), vTemp());
            break;

        default:'''
assert old in s, 'vupkd3d'
s=s.replace(old,'''            println("\\t{}.f32[1] = 0.0f;", vTemp());
            println("\\t{}.f32[0] = 1.0f;", vTemp());
            println("\\t{} = {};", v(insn.operands[0]), vTemp());
            break;

        case 5: // float16_4 (Xenia: BE float i = half(BE halfword 4+i)); reversed storage: f32[j] = half(u16[j])
            for (size_t i = 0; i < 4; i++)
                println("\\t{}.f32[{}] = ppc_half_to_float({}.u16[{}]);", vTemp(), i, v(insn.operands[1]), i);
            println("\\t{} = {};", v(insn.operands[0]), vTemp());
            break;

        default:''')
old='''    case PPC_INST_VCMPBFP:
    case PPC_INST_VCMPBFP128:
        println("\\t__builtin_debugtrap();");
        break;'''
assert old in s, 'vcmpbfp'
s=s.replace(old,'''    case PPC_INST_VCMPBFP:
    case PPC_INST_VCMPBFP128:
        // PowerISA: bit0 = !(a <= b), bit1 = !(a >= -b) (NaN sets both); Rc: CR6 = 0 | 0 | all-in-bounds | 0
        printSetFlushMode(true);
        for (size_t i = 0; i < 4; i++)
            println("\\t{}.u32[{}] = (!({}.f32[{}] <= {}.f32[{}]) ? 0x80000000u : 0u) | (!({}.f32[{}] >= -{}.f32[{}]) ? 0x40000000u : 0u);", vTemp(), i, v(insn.operands[1]), i, v(insn.operands[2]), i, v(insn.operands[1]), i, v(insn.operands[2]), i);
        println("\\t{} = {};", v(insn.operands[0]), vTemp());
        if (strchr(insn.opcode->name, '.'))
        {
            println("\\t{}.lt = 0; {}.gt = 0; {}.so = 0;", cr(6), cr(6), cr(6));
            println("\\t{}.eq = ({}.u64[0] | {}.u64[1]) == 0;", cr(6), vTemp(), vTemp());
        }
        break;''')
open(p,'w').write(s)
print('patched vupkd3d/vcmpbfp')

# 7) blrl: indirect call through LR (used by the CRT's SEH frame helper)
p=root+'/XenonRecomp/recompiler.cpp'
s=open(p).read()
old='''    case PPC_INST_BLRL:
        println("__builtin_debugtrap();");
        break;'''
assert old in s, 'blrl'
s=s.replace(old,'''    case PPC_INST_BLRL:
        if (config.skipLr)
        {
            println("__builtin_debugtrap();"); // target lives in LR, which is not tracked with skip_lr
        }
        else
        {
            println("\\t{}.u64 = ctx.lr;", temp());
            println("\\tctx.lr = 0x{:X};", base + 4);
            println("\\tPPC_CALL_INDIRECT_FUNC({}.u32);", temp());
            csrState = CSRState::Unknown;
        }
        break;''')
open(p,'w').write(s)
print('patched blrl')

# 9) vpkd3d128 type 3 (FLOAT16_2), pack 1 (VPACK_32). Xenia: packed word = half(x)<<16 | half(y),
#    float->half rounds toward zero; pack 1 masks put it in BE word (3 - shift) = storage u32[shift].
p=root+'/XenonUtils/ppc_context.h'
s=open(p).read()
anchor='inline simde__m128i simde_mm_vsr(simde__m128i a, simde__m128i b)'
s=s.replace(anchor,'''// binary32 -> binary16, round toward zero (overflow -> max finite), as Xenia's float2half<round_toward_zero>
inline uint16_t ppc_float_to_half_rtz(float f)
{
    uint32_t b;
    memcpy(&b, &f, 4);
    uint16_t sign = uint16_t((b >> 16) & 0x8000);
    int32_t exp = int32_t((b >> 23) & 0xFF);
    uint32_t man = b & 0x7FFFFF;
    if (exp == 0xFF)
        return sign | 0x7C00 | (man ? (0x200 | (man >> 13)) : 0);
    int32_t e = exp - 127 + 15;
    if (e >= 31)
        return sign | 0x7BFF;
    if (e <= 0)
    {
        if (e < -10)
            return sign;
        return sign | uint16_t((man | 0x800000) >> (14 - e));
    }
    return sign | uint16_t(e << 10) | uint16_t(man >> 13);
}

'''+anchor)
open(p,'w').write(s)
p=root+'/XenonRecomp/recompiler.cpp'
s=open(p).read()
old='''        case 5: // float16_4
'''
assert s.count(old)==1, 'vpkd3d case5'
s=s.replace(old,'''        case 3: // float16_2
            if (insn.operands[3] != 1)
            {
                fmt::println("Unexpected float16_2 pack instruction at {:X}", base);
                println("\\t__builtin_debugtrap();");
                break;
            }
            println("\\t{}.u32[{}] = (uint32_t(ppc_float_to_half_rtz({}.f32[3])) << 16) | ppc_float_to_half_rtz({}.f32[2]);", v(insn.operands[0]), insn.operands[4], v(insn.operands[1]), v(insn.operands[1]));
            break;

'''+old,1)
open(p,'w').write(s)
print('patched vpkd3d float16_2')
