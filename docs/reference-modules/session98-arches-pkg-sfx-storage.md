<a id="session98-arches-pkg-sfx-storage"></a>
# Session 98: PA-RISC64 ELF, Linux s390x ELF, AIX 0x01EF/<aiaff>, WinCE ARM32/ARM64 PE, DOS .SYS, Intel OMF .LIB, RPM/DEB/zstd/shar, CAB LZX, LHA -lh6-/-lh7-, SFX Carver & IBM Storage Firmware

Session 98 closes all Tier 1 core architecture gaps and Tier 2 container, package, legacy archive, and storage firmware gaps identified across the 215-collection IBM-RE corpus using pure Python standard library implementations with zero target binary execution, zero disk or ISO mounting, and zero external subprocess dependencies.

## Tier 1 Core `BinaryContext` & `WindowAnalyzer` Upgrades

1. **HP-UX 64-bit PA-RISC ELF (`EM_PARISC` = 15):**
   - Adds `parisc64` / `parisc` detection, `.rela.plt` PLT descriptor mapping, `.opd` and `.PARISC.unwind` function-start extraction, big-endian `BL`/`B,L` (`0x3A` subops `0`/`5`) call-graph scanning in `BinaryContext`, and `PaRiscDecoder` disassembly in `WindowAnalyzer`.
2. **Linux on z (`s390x` / `EM_S390` = 22) ELF64/32:**
   - Adds `s390x` / `s390` detection, `.rela.plt` + `.plt` `LARL` stub matching, `STMG` prologue and `BRASL`/`BRAS` call-graph recovery, `LARL` PC-relative string-xref indexing in `BinaryContext`, and `S390Decoder` disassembly in `WindowAnalyzer`.
3. **AIX Legacy `XCOFF64` (`0x01EF`) & Classic `<aiaff>` Small Archives:**
   - Wires `0x01EF` (`XCOFF64_MAGIC_ALT`) into `BinaryContext._build()` and `WindowAnalyzer._load_lief()`/`_elf_arch()`, plus VA-to-file-offset section mapping in `_load_xcoff()` for high-VA 64-bit binaries (`0x100000000+`).
   - Extends `AixBigArExtractor` and `ablation aix` (`bigaf-info`/`bigaf-extract`/`aiaff-info`/`aiaff-extract`/`xcoff-info`) to support classic AIX `<aiaff>` small archives (`68`-byte global header, `88`-byte fixed member header) alongside `<bigaf>`.
4. **WinCE ARM32 & ARM64 PE Call-Graph & String-Xref Support:**
   - Extends `_extract_plt_pe`, `_extract_func_starts_pe`, `_build_call_graph_pe`, and `_build_string_xref_index_pe` with ordinal import resolution, ARM32 IAT thunk recognition, `.pdata` function tables, ARM32 `BL`/`BLX` and ARM64 `BL` call-graph scanning, ARM32 PC-relative `LDR` literal-pool string xrefs, and ARM64 `ADRP+ADD` string xrefs.
5. **Quiet LIEF Scope & `ppc_as` Sentinel Guard:**
   - Wraps `lief.parse()` unconditionally in `_quiet_lief_scope()` in `BinaryContext` (zero stderr on SPARC64, PA-RISC64, and s390x ELFs) and guards `0x00000000`/`0xFFFFFFFF` erased-flash words in `ablation/ibm_timi/ppc_as.py`.

## Tier 2 Container, Archive & Firmware Parsers

6. **DOS / OS/2 `.SYS` Device Drivers (`ablation/rom/dos_sys.py`, `ablation rom sys-info`):**
   - Parses chained MS-DOS/PC-DOS 18-byte `DEVHEADER` drivers (attribute flags, Strategy/Interrupt offsets, 8-byte device name / block units) with `BinaryContext` and `WindowAnalyzer` x86-16 integration, and identifies MZ-wrapped OS/2 NE/LX and PE `.SYS` drivers.
7. **Intel / OS/2 x86 OMF `.LIB` & `.OBJ` (`ablation/os2/omf_lib.py`, `ablation os2 omf-info`):**
   - Parses OMF `0xF0` `LIBHDR`/`0xF1` `LIBEND` paged libraries and `0x80` `THEADR`/`0x88` `COMENT` (including `0xA0` `IMPDEF`/`EXPDEF`), `0x8C` `EXTDEF`, `0x90`/`0x91` `PUBDEF`, and `0x96` `LNAMES` records.
8. **Pure-Stdlib `RPM`, `DEB`, `zstd`, Static `shar`, & Sparse-Tar Bomb Guard (`ablation/parsers/pkg_archives.py`, `ablation pkg`):**
   - `rpm-info` / `rpm-extract`: RPM v3/v4 headers + gzip/bzip2/xz/raw LZMA-alone/zstd CPIO payloads.
   - `deb-info` / `deb-extract`: GNU `ar` `debian-binary` + `control.tar.*` + `data.tar.*`.
   - `shar-info`: pure-static UNIX/HP-UX `shar` decoder (`begin <mode> <file>` uuencode + optional `compress(1)` `.Z` LZW + `sed`/`cat` heredocs; zero shell execution) with HP-UX SD-UX `.depot` detection.
   - `tar-audit`: sparse-file and compression-ratio bomb guard (supports GNU base-256 sizes >= 8 GiB, halting before expansion).
9. **CAB `LZX`, LHA `-lh6-`/`-lh7-`, IBM `ZZ0100`, InstallShield `ISc(`, OS/2 `PACK`/`PACK2`, & SFX Carver (`ablation/parsers/legacy_archives.py`, `ablation/parsers/sfx_containers.py`, `ablation sfx`):**
   - Adds stateful Microsoft CAB `LZX` (`window_bits 15..21`, verbatim/aligned/uncompressed blocks, Intel E8 reversal) and LHA `-lh6-` (`15`-bit) / `-lh7-` (`16`-bit) decoding.
   - Adds IBM ViaVoice `ZZ\x01\x00`, InstallShield 5/6 `ISc(`, OS/2 `PACK`/`PACK2` (`A5 96`), and unified PE/NE/LX/MZ SFX payload carving (`ablation sfx carve`).
10. **PReP Multi-Module Scanner & IBM Storage Firmware (`ablation/powerfw/pseries.py`, `ablation/powerfw/storage_fw.py`, `ablation powerfw`):**
    - `powerfw prep-scan`: scans FAT12 SMS disks (e.g., `sms128.dd`) and raw PReP flash dumps for embedded `0x00000200` PPC32 `.6XE`/`.6DG` modules.
    - `powerfw storage-info`: parses IBM 357x LTO `.fmrz` (`AJEFDAF*`), TS2900 Tape Autoloader `JACK` `.fmg` (BCD build date + SuperH `sh2_be` prologue detection), and IBM 3995 / 0632 Sony optical drive microcode (`c4bcode.dat` / `c4dcode.dat`).

## Validated Evidence (Session 98)

Verified in deterministic isolated dual-pass run `analysis/session98/20261218T010500Z-parisc64-s390x-xcoffef-aiaff-sys-omf-pkg-sfx-storage/` (`diff -qr results rerun` = `0`, `5 / 5` `results.sha256 OK`, `STDERR_BYTES=0+0`):

- **PA-RISC64 ELF (`Informix CSDK 2.81 HP64 esqlc`):** `arch=parisc64`, `164` PLT, `2,204` exports, `3,226` funcs, `21,766` call edges, `688` strings, `wa_arch=pa-risc`.
- **Linux `s390x` ELF (`zLinux-XLC-s390x xlc.rpm -> xlc`):** `arch=s390x`, `168` PLT, `1,330` funcs, `7,613` call edges, `863` strings, `632` `LARL` string xrefs, `wa_arch=s390`.
- **AIX64 `0x01EF` (`Informix CSDK 2.81 AIX64 esqlc`):** `arch=ppc64`, `2,555` exports, `2,554` funcs, `17,271` call edges, `4,740` strings, `wa_arch=ppc64`.
- **AIX `<aiaff>` (`ImagePlus/libfrnxtk.a`):** `13 / 13` XCOFF32 object members extracted.
- **Intel/OS2 OMF `.LIB` (`acs32.lib`):** `48` modules, `48` `IMPDEF` imports across `13` OS/2 DLLs (`ACDI`, `APPC`, `REMAPI`, `TN32DLL`, `X25`, etc.).
- **Packages & Bomb Guard:** `xlc.1.2.0-1.2.0.1-160217.s390x.rpm` (`122` CPIO entries, `lzma`), `libxlc-devel.16.1.1_ppc64el.deb` (`13` members, `xz`), `Encina/A.42.01.10-hpux.bin` (`6` static `shar` members -> `86.20 MB` `A.42.01.10.depot` `is_sdux_depot=True`), `SDMC/dvmdisk2.tar.gz` (`80,530,636,800` B / `75 GiB`, ratio `233,789.42x`, `sparse_or_bomb_flagged=True`).
- **PReP & Storage Firmware:** `sms128.dd` (`23` PReP PPC32 modules, `709,012` B code, `1,979` `blr`, `1,011` `mflr`); `D1I4_287.fmrz` (`4287`/`AJEFDAF1`), `D1I5_466.fmrz` (`5466`/`AJEFDAF7`), `TS2900_0003.0000.fmg` (`JACK`, `0003`, `2008-07-30`, `sh2_be`), `c4bcode.dat` (`0632C4B` `1.33`), `c4dcode.dat` (`0632C4D` `2.25`).

These are static format, container, symbol, and disassembly measurements only; no target binary was executed, no image was mounted, and no vulnerability verdict is made.
