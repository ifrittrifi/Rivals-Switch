# Rivals-Switch

Port **Need for Speed: Rivals (Xbox 360)** ke **Nintendo Switch** (homebrew, NRO) lewat
rekompilasi statis: kode PowerPC Xbox 360 → C++ → ARM64.

> Repo ini tidak berisi data game. Data game diambil dari ISO milik sendiri.

---

## Ringkasan status

| Tahap | Status |
|---|---|
| 1. Inventaris ISO, XEX, header | ✅ selesai |
| 2. Analisis statis Race.Main | ✅ selesai |
| 3. Rekompilasi PPC → C++ (XenonRecomp) | ✅ selesai, 0 error |
| 4. Runtime dasar (memori, loader, boot) | ⏳ berikutnya |
| 5. Kernel / XAM (HLE import) | ⬜ |
| 6. File system & data Frostbite | ⬜ |
| 7. Audio, input, thread | ⬜ |
| 8. GPU Xenos → deko3d | ⬜ |
| 9. Gameplay, performa, opsi | ⬜ |

Detail angka dan yang belum terverifikasi: [`docs/RECOMP_STATUS.md`](docs/RECOMP_STATUS.md).

---

## Data game

**ISO:** *Need for Speed - Rivals (USA, Europe) (En,Ja,Fr,De,Es,It,Nl,Pt,Zh,Pl,Ru).iso* (XGD3, 8,7 GB).
Daftar isi: [`analysis/iso_file_listing.txt`](analysis/iso_file_listing.txt).

| File | Ukuran | Keterangan |
|---|---|---|
| `Default.xex` | 270 KB | Launcher (base 0x82000000) |
| `Race.Splash.xex` | 5,4 MB | Modul splash |
| `Race.Main.xex` | 10,5 MB | **Game utama** (base 0x88000000, entry 0x88FB6EA0) |
| `Engine.BuildInfo.xex` | 100 KB | Info build engine |
| `Data/initfs_Xenon`, `Data/layout.toc` | — | Data awal Frostbite |
| `Data/Xenon/*.sb` + `*.toc` | ~7 GB | Superbundle Frostbite 3 (level HP2, kendaraan, UI, video, cutscene, lokalisasi) |
| `Content/.../454109C6/...` | 1,5 GB | Konten tambahan (title ID 454109C6) |

`recomp/input/Race.Main.xex` SHA-1: `54f83c8c9133dbb7146d8c717b1e6f20249744e2`.

Engine: **Frostbite 3** (format `.sb`/`.toc`, `initfs_Xenon`).

---

## Yang sudah dikerjakan

### Analisis Race.Main

- PE (`NFS_RIVALS_REPORTS.zip` → `PE/Race.Main.pe`) adalah **memory image**: offset file = alamat memori.
  `.XBLD` dan `.reloc` memang dibuang saat dimuat. Catatan lama "PE terpotong" sudah dikoreksi.
- 80.478 fungsi dari `.pdata` + 49.713 fungsi leaf (tanpa `.pdata`).
- **365 import** (xam.xex + xboxkrnl.exe, fungsi dan variabel) semuanya punya nama
  (tabel ordinal dari Xenia: `tools/data/xbox_export_ordinals.json`).
- **448 jump table** (`switch`) ditemukan. XenonAnalyse bawaan menemukan 0 karena
  compiler game ini mengurutkan instruksi `lis/rlwinm/addi` berbeda.
- Fungsi penting yang sudah terverifikasi alamatnya:

| Fungsi | Alamat |
|---|---|
| `__savegprlr_14` / `__restgprlr_14` | 0x88FB6F50 / 0x88FB6FA0 |
| `__savefpr_14` / `__restfpr_14` | 0x88FB7A70 / 0x88FB7ABC |
| `__savevmx_14` / `__restvmx_14` | 0x88FB8610 / 0x88FB88A8 |
| `__savevmx_64` / `__restvmx_64` | 0x88FB86A4 / 0x88FB893C |
| `setjmp` / `longjmp` | 0x88FBE4A0 / 0x88FBE770 |
| Handler SEH | 0x88FC21B8, 0x88FD14F0, 0x89626DD4 |

### Rekompilasi (XenonRecomp)

XenonRecomp versi asli gagal di 9.199 tempat (64 jenis instruksi). Patch di
[`recomp/xenonrecomp_patch.py`](recomp/xenonrecomp_patch.py) menambahkan:

1. Perbaikan decoder: opcode PPC405 (mis. `mullhwu.`) menutupi instruksi VMX128.
2. 64 instruksi yang belum ada (integer, load/store update, branch CTR, VMX/VMX128).
3. `bdnzf` memakai bit CR yang benar (sebelumnya selalu `eq`).
4. Fungsi multi-entry (`region_start`) untuk tail bersama, lanjutan SEH, dan target `bl` di tengah fungsi.
5. `vpkd3d128` float16_4 pack 3, float16_2 pack 1.
6. Update CR0 untuk `rldicl.` / `rlwimi.`.
7. `vupkd3d128` float16_4 dan `vcmpbfp(128)(.)`.
8. `blrl` sebagai panggilan tidak langsung lewat LR.

Semantik diambil dari PowerISA dan source Xenia (`ppc_emit_altivec.cc`, `x64_seq_vector.cc`).

**Hasil:** 130.466 fungsi C++, 0 instruksi tak dikenal, 0 error branch, 0 `debugtrap`,
semua file lolos `clang++ -fsyntax-only`. Belum di-build untuk ARM64 dan belum dijalankan.

---

## Struktur repo

```
.github/workflows/
  recompile.yml         analisis → config → XenonRecomp (patched) → C++ (artifact)
analysis/
  race_main_static_audit.txt  audit statis Race.Main
  iso_file_listing.txt        daftar file ISO
  xex_header_audit.txt        header XEX (Default, Race.Splash, Race.Main, Engine.BuildInfo)
  xex_metadata_audit.txt      isi optional header XEX (untuk menelusuri boot)
docs/RECOMP_STATUS.md   angka hasil rekompilasi dan hal yang belum terverifikasi
recomp/
  XENONRECOMP_COMMIT    commit XenonRecomp yang dipakai
  xenonrecomp_patch.py  patch XenonRecomp
  input/Race.Main.xex   input rekompilasi
tools/
  pe_to_elf.py          PE memory image → ELF big-endian (alamat benar)
  resolve_imports.py    nama import (+ script IDC)
  find_xenon_helpers.py alamat save/restore, setjmp, longjmp (terverifikasi)
  find_switch_tables.py jump table, batas fungsi leaf, fungsi multi-entry
  make_recomp_config.py membuat Race.Main.toml untuk XenonRecomp
  data/                 tabel ordinal export Xbox 360 (dari Xenia, BSD)
NFS_RIVALS_REPORTS.zip  PE, import, resource hasil ekstraksi
```

### Menjalankan pipeline

Otomatis di GitHub Actions saat `tools/`, `recomp/`, atau workflow berubah
(atau manual: *Actions → Recompile Race.Main → Run workflow*).
Hasil: artifact `race-main-recomp` berisi `ppc/*.cpp`, config, log, dan daftar import.

Manual (Linux/Termux dengan clang, cmake, ninja):

```sh
python3 tools/pe_to_elf.py Race.Main.pe Race.Main.elf
python3 tools/find_xenon_helpers.py Race.Main.pe Race.Main_imports.json helpers.toml
python3 tools/find_switch_tables.py Race.Main.pe switch_tables.toml --functions functions.toml
python3 tools/make_recomp_config.py Race.Main.pe Race.Main_imports.json helpers.toml \
        functions.toml Race.Main.toml --input Race.Main.xex --switch switch_tables.toml --out-dir ppc
XenonRecomp Race.Main.toml XenonUtils/ppc_context.h
```

---

## Rencana sampai gameplay

### Tahap 4 — Runtime dasar
- Pakai ulang runtime dari port PES 2017 (Pes2017-NX, juga hasil XenonRecomp): memori guest, loader, pemetaan fungsi.
- Reservasi ruang alamat guest 4 GB, salin image Race.Main ke 0x88000000, isi tabel fungsi untuk panggilan tidak langsung.
- Telusuri urutan boot `Default.xex` → `Race.Splash.xex` → `Race.Main.xex` (argumen, `XLaunchNewImage`) dari kode exe.
- NRO pertama: jalankan `_xstart`, catat setiap import yang belum ada beserta alamat pemanggilnya.
- Build ARM64 dengan devkitPro (devkitA64 + libnx), via GitHub Actions.

### Tahap 5 — Kernel dan XAM
- Implementasi import sesuai urutan yang benar-benar dipanggil game (dari log tahap 4).
- Prioritas: memori (`NtAllocateVirtualMemory`, `MmAllocatePhysicalMemoryEx`), thread dan sinkronisasi
  (`ExCreateThread`, `KeWaitForSingleObject`, critical section), TLS, waktu, `Xex*`.
- XAM: profil dan sign-in offline, UI sistem dimatikan, save data ke SD, fungsi online dibalas "tidak tersedia".

### Tahap 6 — File system dan data Frostbite
- Petakan `game:\` ke folder SD dengan struktur asli ISO (`Data/`, `Content/`, `*.xex`).
- `NtCreateFile` / `NtReadFile` / async I/O dibaca langsung dari SD.
- Cek apakah file `.sb` bisa dibaca tanpa konversi.

### Tahap 7 — Thread, audio, input
- 6 hardware thread Xenon dipetakan ke 3 core Switch.
- Audio XMA → decoder ke audren.
- Input XInput → HID Switch (Joy-Con / Pro Controller). Pemetaan tombol diambil dari data game, bukan dari tes manual.

### Tahap 8 — GPU Xenos
- Terjemahkan command buffer PM4, register Xenos, `VdSwap` → deko3d.
- Shader microcode Xenos → shader Maxwell (lewat translator dari Xenia/UnleashedRecomp, dikompilasi offline).
- Tekstur tiled + EDRAM (resolve) ditangani sendiri.
- Bagian paling besar dan paling lama.

### Tahap 9 — Gameplay dan performa
- Main menu → race → pursuit → free roam.
- Performa dengan clock standar Switch: optimisasi register lokal XenonRecomp (`*_as_local`), LTO/PGO,
  resolusi dan efek disesuaikan.
- Config `config.ini` di folder SD.

---

## Aturan kerja proyek

- **Tanpa menebak:** semua nilai dan perilaku harus terverifikasi dari exe/data. Yang belum terverifikasi ditulis jelas.
- Analisis statis dulu, tes di hardware sesedikit mungkin.
- Setiap perubahan pipeline harus lolos CI (`recompile.yml`).

## Referensi

- XenonRecomp: https://github.com/hedge-dev/XenonRecomp
- UnleashedRecomp: https://github.com/hedge-dev/UnleashedRecomp
- Xenia (semantik instruksi, tabel export): https://github.com/xenia-project/xenia
- devkitPro / libnx: https://github.com/switchbrew/libnx
