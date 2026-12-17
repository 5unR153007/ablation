<a id="tandem-rom-aix-xar-linker"></a>
# Tandem NonStop, Hardware ROMs, Structural AIX BFF, macOS XAR & z/OS Multi-CSECT Linker

Session 93 closes all four remaining implementable format gaps across the IBM-RE corpus using pure Python standard library implementations with zero target code execution, zero disk mounting, and zero external binary dependencies.

## Capabilities

1. **Tandem / Compaq NonStop Kernel (`ablation.tandem` + `guardian_pak_extractor.py` fix):**
   - Parses Tandem `PAK` v1 archives with both legacy 10-byte and extended 54-byte (`0x0036`) headers, inflates all zlib-compressed Guardian `BACKUP` chunks under strict output ceilings, strips 10-byte Guardian data-record framing, trims binaries to exact declared 32-bit EOF lengths (`+0x1E`/`+0xEE`), and classifies Guardian file codes (`100` TNS Object, `101` EDIT Text, `700` TNS/R MIPS32-BE ELF, `800` TNS/E IA64 ELF).
   - Summarizes `Code 700` big-endian MIPS32 ELF sections, symbol tables, defined functions, and MIPS instruction word counts, plus full `Code 100` TNS Binder object tables (128 KiB code spaces, PEP tables, defined procedure directory with PEP cross-verification, external symbol directory, and compiler stamps) and `Code 101` EDIT text previews (`ablation tandem`).
2. **PCI / PnP Option ROMs & Real-Mode x86-16 ROMs (`ablation.rom`):**
   - Parses `0x55AA` chained PCI/ISA/PnP Option ROM images, verifying 8-bit sum-to-zero checksums, decoding `+0x03` init jumps, `PCIR` Vendor/Device/Class/CodeType records, `$PnP` Manufacturer/Product strings and checksums, and trailing NIC firmware payloads.
   - Parses flat `32 KB`..`512 KB` x86-16 / NEC V25 real-mode embedded ROMs, decoding hardware reset vectors at `len - 16` (`jmp far CS:IP` -> physical address and file offset), extracting banners and CPU hints, computing 8/16-bit and IBM 7527 `sum8[:-1] == 0` checksums, and wiring both Option ROMs and flat x86-16 ROMs into `BinaryContext` and `WindowAnalyzer` (`ablation rom`).
3. **Structural AIX `BFF` (`ablation.aix`) & Apple macOS `XAR` (`ablation.parsers.xar`):**
   - Parses AIX `dumprestor.h` backup-by-name records (`FS_VOLUME=0`, `FS_NAME=3`, `FS_NAME_X=11` with ACL/PCL security trailers, `FS_END=7`) for both `60011` uncompressed and `60012` Unix `pack(1)` right-leaf canonical Huffman compressed files, preserving full POSIX paths, modes, timestamps, and `lpp_name` metadata (`ablation aix`).
   - Parses Apple `xar!` `.pkg` installers (28-byte header, bounded zlib XML TOC with DTD/ENTITY rejection, SHA-1/SHA-256 TOC and heap verification, nested gzip+`cpio` `Payload`/`Scripts` inspection, and traversal/symlink/overwrite-safe extraction via `ablation xar`).
4. **IBM z/OS Multi-CSECT S/390 OMF Static Link-Editor (`ablation/ibm_zos/linker.py`):**
   - Links concatenated or multi-`++MOD` S/390 80-byte OMF object decks (`SD`/`SD_QUAD`/`PC`/`CM` layout, global `SD`/`LD` symbol table, intra-CSECT `A`-con and cross-CSECT `ER` `V`-con RLD fixups with AMODE-31 bit preservation, explicit unresolved external reporting, and `LoadImage` `OMF_LINKED` output via `ablation ibm-zos obj-link`).

## Usage

```bash
ablation tandem pak-info IC44753 [--summary-only]
ablation tandem pak-extract IC44753 OUT_DIR
ablation tandem obj-info IC44753::MQMLIBN
ablation tandem inventory MQSeries-RarePlatforms/cpqnsk51
ablation rom option-info multi.rom
ablation rom x86-info 7526b323.bin
ablation rom inventory collections/dhe/dcconnect/hardware
ablation aix bff-info U828079.bff [--summary-only]
ablation aix bff-extract U828079.bff OUT_DIR
ablation aix bff-inventory VIOS/sp01
ablation xar info ibm-iaccess-1.1.0.29.pkg --inspect-payloads
ablation xar extract ibm-iaccess-1.1.0.29.pkg OUT_DIR
ablation ibm-zos obj-link uq33629 --base 0x10000 [--mod NAME] [--relocations]
```

## Validated Evidence (Session 93)

Verified in deterministic isolated run `analysis/session93/20261217T211500Z-tandem-rom-bff-xar-linker/` (`diff -qr results rerun` = `0` across `12` JSONs + extracted AIX BFF and macOS XAR trees, `24` empty `.stderr` files):

- **Tandem `IC44753` (`13,895,752` B):** `1,742` zlib chunks -> `49,524,504` B, `6 / 6` Guardian files unpacked including three `Code 700` MIPS32-BE ELFs (`MQMLIBN` `14.58 MB` / `11,985` symbols / `2,505` functions / `671,880` MIPS words; `MQSRLLIB` `6.17 MB` / `1,090,700` MIPS words; `MQSRLLNK` `22.30 MB` / `23,005` symbols / `3,079` functions / `1,091,272` MIPS words = **`2,853,852` MIPS32-BE instruction words**), plus `MQMLIB` (`Code 100` `6.44 MB`) and `INSTAPAR` / `README` (`Code 101`).
- **Hardware ROMs:** `multi.rom` (`53,171` B, `checksum_valid=True`, `PCIR` `0x10B6:0x0002`, `$PnP` `Madge Networks` / `Smart 16/4 Ringnode`, `44,979` B trailing payload); `dcconnect/hardware/` `8 / 8` x86-16 reset-vector ROMs (`4` IBM 7526 NEC V25 + `4` IBM 7527) plus `36` DOS MZ executables.
- **AIX `BFF` & macOS `XAR`:** `VIOS/sp01/` **`113 / 113` (`100.0%`)** clean `FS_END` structural parses (`3,414` members: `2,841` regular files including `1,576` `60012` Huffman packed + `573` dirs); `U828079.bff` extracted `67 / 67` files (`9,354,338` B uncompressed); `ibm-iaccess-1.1.0.29.pkg` passed SHA-1 TOC/heap verification (`45` TOC members, nested `Payload` `odc` CPIO `432` entries / `10,138,624` B + `Scripts` `2` entries).
- **IBM z/OS Multi-CSECT Linker:** `uq33628` linked `15` modules / `15` CSECTs (`543,884` B, `1,077 / 1,206` relocations resolved); `uq33629` linked `327` modules / `53` CSECTs / `810` global symbols (`926,788` B, **`3,787 / 4,326` = `87.5%`** relocations resolved including `2,118` cross-CSECT externals).

- **Session 94 Deep Recovery (`analysis/session94/20261217T220000Z-dbrm-tns100-chrp-xcoff64-rom/`):**
  - **Tandem `IC44753::MQMLIB` (`Code 100` TNS Binder):** Parsed all `7` x `128 KiB` code spaces (`1,225` PEP entries), `1,211 / 1,211` (`100.0%`) PEP-verified defined procedures, `104 / 104` external symbols, and `4` Tandem compiler/product stamps (`T0085D42`, `T0085D45`, `T9250D00`, `T9255D44`).
  - **IBM z/OS DB2 DBRMs (`z390-PTFs` `uq33628`/`uq33629`/`uq33906`):** Parsed `22 / 22` (`100.0%` byte-covered) DB2 DBRMs recovering `721` SQL statements and `2,470` binary host-variable descriptors (`0` anomalies, all IBM DB2 `SQLTYPE`s resolved).
  - **AIX XCOFF64 `ldsym_64`/`syment_64`/`aouthdr_64` Fix:** Recovered `5,594` named exports (`0` anonymous) on `AIX-Libs/shr_64.o`, `3,020` named exports (`0` anonymous) on `VIOS/sp01/U828079.bff::nfs.ext`, and `20,524` named exports (`0` anonymous) on the LZW-decompressed `cd7200` AIX64 kernel.
  - **Hardware ROMs & `BinaryContext`:** Verified `4 / 4` IBM 7527 ROMs (`sum8[:-1] == 0x00`) and `3 / 3` IBM 7526 ROMs (`sum16_le == 0xefc5`); wired `7526b323.bin` (`820` funcs / `931` calls), `7527v122.bin` (`547` funcs / `450` calls), `multi.rom` (`37` funcs / `93` calls), and `cd7200_bootfile.exe` (`334` funcs / `2,196` calls) into `BinaryContext` and `WindowAnalyzer`.
- **Session 95 CLI Parity, TNS/16 Decoder & Core Integration (`analysis/session95/20261217T223000Z-cli-fat-uefi-cab-lha-mz-tns-core/`):**
  - Added `ablation aix bigaf-info` / `bigaf-extract` / `xcoff-info` (`AIX-Libs/libc.a`: `105` `<bigaf>` members; `libc.a::shr_64.o`: `5,594` named exports, `0` anonymous, `618` imports), `ablation rom mz-info` (pure 16-bit DOS MZ excluding PE/NE/LX/LE), and `ablation tandem tns-disasm` (verified Guardian opcodes `0o027` `PCAL`, `0o125` `EXIT`, `0o127` `XCAL`, `0x04xx` `ADDS`, resolving `2,110 / 2,148` = `98.2%` intra-space `PCAL` call edges across `IC44753::MQMLIB`).
  - Wired `ibm-zos`, `ibm-timi`, `os2`, `uefi`, `fat`, `cab`, and `lha` directly onto top-level `ablation`, expanded IBM i `ppc_as.py` (`01-QZRDPDSP.bin`: `595 / 706` = `84.3%`; `03-QZRDPEXT.bin`: `1,667 / 2,031` = `82.1%`), and integrated OS/2 NE/LX, 16-bit DOS MZ, SPARC ELF32/64 & SunOS `a.out`, z/OS S/390, IBM i TIMI, and Tandem Code 100 TNS directly into `BinaryContext` and `WindowAnalyzer`. See `docs/reference-modules/legacy-archives-uefi-fat.md`.

These are static format, container, and link-editing measurements only, not a vulnerability verdict or dynamic emulation claim.
