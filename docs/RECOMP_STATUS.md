# Race.Main → C++ static recompilation: status

Date: 2026-12-02. Input: `PE/Race.Main.pe` from `NFS_RIVALS_REPORTS.zip`
(memory image of Race.Main.xex, base 0x88000000, entry 0x88FB6EA0).
Pipeline: `.github/workflows/recompile.yml`.
Recompiler input: `recomp/input/Race.Main.xex` (SHA-1 54f83c8c9133dbb7146d8c717b1e6f20249744e2).

## Result (local run, same pipeline)

| Item | Value |
|---|---|
| Functions emitted | 130,466 (XEX input; import thunks are named imports, not functions) |
| `.pdata` functions | 80,478 |
| Leaf functions (no `.pdata`, bounded by walk) | 49,713 (98 entries inside save/restore helpers dropped) |
| Multi-entry functions (`region_start`) | 46 |
| Jump tables found | 448 (stock XenonAnalyse: 0) |
| Unrecognized instructions | 0 (upstream XenonRecomp: 9,199 sites, 64 opcodes) |
| Switch labels outside function | 0 |
| `__builtin_debugtrap` left | 0 |
| Remaining errors | 0 (6 undecodable words at 0x896282F8-0x89628327: data after the last import thunk, emitted as comments only) |
| Generated C++ | ~365 MB, 511 files; all files pass `clang++ -fsyntax-only` (x86-64 host) |

## Verified addresses (`tools/find_xenon_helpers.py`)

| Helper | Address | Check |
|---|---|---|
| `__savegprlr_14` | 0x88FB6F50 | std r14..r31 sequence + `stw r12,-8(r1)`, blr |
| `__restgprlr_14` | 0x88FB6FA0 | ld r14..r31 + lwz/mtlr r12, blr |
| `__savefpr_14` | 0x88FB7A70 | stfd f14..f31 (r12), blr |
| `__restfpr_14` | 0x88FB7ABC | lfd f14..f31 (r12), blr |
| `__savevmx_14` | 0x88FB8610 | li r11 / stvx v14..v31, blr |
| `__restvmx_14` | 0x88FB88A8 | li r11 / lvx v14..v31, blr |
| `__savevmx_64` | 0x88FB86A4 | li r11 / stvx128 v64..v127, blr |
| `__restvmx_64` | 0x88FB893C | li r11 / lvx128 v64..v127, blr |
| `setjmp` | 0x88FBE4A0 | saves f14-f31, r13-r31, VMX, LR, CR, r1 to [r3]; returns 0 |
| `longjmp` | 0x88FBE770 | same buffer layout; calls RtlUnwind (xboxkrnl #327) |

All 365 imports (functions and variables) resolve to names,
using Xenia's export tables (`tools/data/xbox_export_ordinals.json`).

## Tools

| Script | Purpose |
|---|---|
| `tools/pe_to_elf.py` | Memory-image PE → big-endian ELF (correct VAs) |
| `tools/resolve_imports.py` | Import thunk → API name (+ IDC) |
| `tools/find_xenon_helpers.py` | Helper / setjmp / longjmp addresses, verified |
| `tools/find_switch_tables.py` | Jump tables (symbolic execution, alias proofs), leaf-function bounds, multi-entry functions |
| `tools/make_recomp_config.py` | Builds the XenonRecomp TOML |
| `recomp/xenonrecomp_patch.py` | Patches pinned XenonRecomp (see docstring for the 9 changes) |

Self-tests done: binary16 <-> binary32 helpers round-trip all 65,536 halfs;
round-toward-zero and overflow (-> 0x7BFF) match Xenia's `float2half<round_toward_zero>`;
the 128-bit `vslo` on byte-reversed storage gives the big-endian result.

## Not verified yet

- Generated C++ is only syntax-checked; nothing has been built for ARM64 or run.
- Instruction semantics added in the patch follow the PowerISA / Xenia sources
  noted in the patch; there are no unit tests against hardware results yet.
- Function pointers (vtables) that point at leaf code in the middle of a leaf
  region are not yet cross-checked against `.rdata`/`.data` pointer tables.
- `Default.xex` and `Race.Splash.xex` are not processed; which module boots
  `Race.Main` and with what arguments is not yet traced.

## Next stage

The recompiled code needs a runtime on Switch: guest memory (4 GB mapping with
the 0x88000000 image), the 204 xboxkrnl + 154 xam imports as host functions,
and the Xenos GPU (D3D9-style command buffers, `VdSwap`) translated to
deko3d/Vulkan. That runtime does not exist yet.
