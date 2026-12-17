<a id="legacy-archives-uefi-fat"></a>
# FAT12/16, El Torito, UEFI PI _FVH / BoMC, CAB, LHA, DOS MZ & Core Analyzer Integration

Session 95 closes all remaining implementable CLI, legacy archive/disk-image, firmware container, ISA decoder, and `BinaryContext` / `WindowAnalyzer` core integration gaps using pure Python standard library implementations with zero target execution, zero disk or ISO mounting, and zero external binary dependencies.

## Capabilities

1. **Top-Level CLI Parity (`ablation/cli.py`, `ablation/aix/cli.py`, `ablation/rom/cli.py`, `ablation/tandem/cli.py`):**
   - Exposes `ablation ibm-zos`, `ablation ibm-timi`, `ablation os2`, `ablation uefi`, `ablation fat`, `ablation cab`, and `ablation lha` directly on the top-level CLI alongside `dynix`, `flexos`, `powerfw`, `tandem`, `rom`, `aix`, and `xar`.
   - Adds `ablation aix bigaf-info`, `ablation aix bigaf-extract`, and `ablation aix xcoff-info` (with `archive.a::member` syntax), `ablation rom mz-info`, and `ablation tandem tns-disasm`.
2. **Raw FAT12/FAT16 & ISO 9660 El Torito (`ablation/parsers/fat_eltorito.py`):**
   - Parses raw FAT12 and FAT16 BPB headers, FAT tables, root directories, and subdirectories with bounded safe extraction (symlink, traversal, overwrite, and byte-ceiling checks).
   - Parses ISO 9660 El Torito sector-17 boot records and boot catalogs without mounting, verifying the 16-bit validation checksum and inspecting embedded boot FAT images automatically.
3. **UEFI PI `_FVH` Firmware Volumes & IBM/Lenovo BoMC `.uxz`/`.upd` (`ablation/parsers/uefi_fv.py`):**
   - Scans UEFI PI `_FVH` headers, verifies 16-bit header checksums, identifies FFS2/FFS3/FFS1/NV_DATA GUIDs, and walks FFS files and `EFI_SECTION_USER_INTERFACE` names.
   - Unwraps IBM/Lenovo XClarity / IMM2 `.uxz` ZIP packages and `0xDEADC0DE` `.upd` containers (bounded gzip decode of embedded `CAPSULE_OEM_*.scap` images) and scans BoMC ISOs without mounting.
4. **Microsoft Cabinet (`MSCF`) & LHA/LZH (`-lh0-` / `-lh5-`) (`ablation/parsers/legacy_archives.py`):**
   - Locates standalone or SFX-embedded `MSCF` cabinets and decompresses `NONE` and `MSZIP` (`CK` raw deflate with 32 KiB sliding history across blocks) folders under strict output ceilings.
   - Parses LHA Level 0 and Level 1 headers (including SFX-embedded archives) and decompresses `-lh0-` and `-lh5-` (13-bit canonical Huffman + 8 KiB LZSS) streams in pure stdlib with CRC-16/ARC verification.
5. **16-bit DOS MZ (`ablation/rom/dos_mz.py`), Tandem/16 TNS ISA (`ablation/tandem/tns_isa.py`), and PowerPC AS Expansion (`ablation/ibm_timi/ppc_as.py`):**
   - Parses pure 16-bit DOS MZ executables (explicitly excluding PE, NE, LX, and LE via `e_lfanew`).
   - Decodes 16-bit big-endian Tandem/16 TNS Code 100 instruction words using verified Guardian opcodes (`0o027` `PCAL`, `0o125` `EXIT`, `0o127` `XCAL`, `0x04xx` `ADDS`, `0x1100` `ENTER`) with intra-space PEP callee attribution.
   - Expands IBM i PowerPC AS Book I/II/AS decoding (`tdi`, `rfid`, `lq`, `stq`, `popcntb`, `mtmsr`/`mtmsrd`, cache ops, `ldbrx`/`stdbrx`, and IEEE single/double floating-point opcodes `59`/`63`).
6. **`BinaryContext` & `WindowAnalyzer` Core Integration (`ablation/analyzers/binary_context.py`, `ablation/analyzers/window_analyzer.py`):**
   - Adds native `BinaryContext.build()` and `WindowAnalyzer.from_path()` support for OS/2 1.x NE (`x86_16`), OS/2 2.x LX/LE (`x86_32`), 16-bit DOS MZ (`x86_16`), Solaris SPARC ELF32/64 & SunOS SPARC `a.out` (`sparc`/`sparc64` with `.rela.plt` + direct `call` scan + Capstone SPARC), IBM z/OS S/390 (`s390` via `S390Decoder`), IBM i TIMI (`ppc_as`/`timi_opm`), and Tandem Code 100 TNS (`tns16` via `decode_tns_word`).

## Usage

```bash
ablation aix bigaf-info libc.a
ablation aix xcoff-info libc.a::shr_64.o
ablation fat info sms128.dd
ablation fat el-torito 26k3218.iso
ablation uefi bomc-iso 7042CR9_IMM470_uEFI261_DSA102.iso --limit 2
ablation cab info IBMEVVMS_DEDE_1.1.3.exe
ablation lha verify atalk.exe
ablation rom mz-info SETRAMD.EXE
ablation tandem tns-disasm IC44753::MQMLIB --proc ConfigureErrorHFromIniFiles
ablation ibm-timi ppc-disasm 01-QZRDPDSP.bin
```

## Validated Evidence (Session 95)

Verified in deterministic isolated run `analysis/session95/20261217T223000Z-cli-fat-uefi-cab-lha-mz-tns-core/` (`diff -qr results rerun` = `0` across `12 / 12` JSONs, `24 / 24` empty `.stderr` files, `14 / 14` `input.sha256 OK`, `12 / 12` `results.sha256 OK`):

- **AIX `<bigaf>` & XCOFF64:** `AIX-Libs/libc.a` (`105` members, `12,476,386` B); `libc.a::shr_64.o` (`ppc64`, `5,594` named exports, `0` anonymous, `618` imports).
- **FAT12 & El Torito:** `sms128.dd` (`FAT12`, OEM `"IBM 20.0"`, `32` files, `983,762` B); `26k3218.iso` (El Torito `catalog_lba=28`, `validation_checksum_valid=True`, embedded FAT12 `18` files including `SETRAMD.EXE`, `SETCD.EXE`, `MSCDEX.EXE`).
- **UEFI PI `_FVH` / BoMC:** `7042CR9_IMM470_uEFI261_DSA102.iso` (`2` `.uxz` packages scanned non-mounting -> `10 / 10` checksum-valid `_FVH` volumes, `34` FFS files).
- **MSCF CAB & LHA `-lh5-`:** `IBMEVVMS_DEDE_1.1.3.exe` (embedded `MSCF` at `0x1fcbf`, `17` files, `59` MSZIP blocks -> `1,904,906` B); `LotusNotes/OS2/atalk.exe` (`15 / 15` `-lh5-`, `1,772,526` B) and `datalo.exe` (`59 / 59` `-lh5-`, `979,907` B) = `74 / 74` CRC-16 verified.
- **IBM i PowerPC AS:** `01-QZRDPDSP.bin` (`595 / 706` = `84.3%` known instructions); `03-QZRDPEXT.bin` (`1,667 / 2,031` = `82.1%` known instructions).
- **Core `BinaryContext` / `WindowAnalyzer` Matrix:**
  - `11ba140c.exe` (`x86_16` OS/2 NE: `109` funcs, `248` calls, `105` strings)
  - `IDESK.DLL` (`x86_32` OS/2 LX: `1,326` PLT imports, `409` exports, `20,762` funcs, `23,408` calls, `5,241` strings)
  - `SETRAMD.EXE` (`x86_16` DOS MZ: `192` funcs, `386` calls, `148` strings)
  - `hainformix_fmon` (`sparc` ELF32: `47` PLT, `3,232` exports, `3,580` funcs, `22,830` calls, `309` strings)
  - `iocchk` (`s390` `IEWPLMH`: `86` exports, `93` funcs, `804` strings)
  - `IC44753::MQMLIB` (`tns16` Code 100: `1,211` exports/funcs, `2,110` PEP-resolved `PCAL` call edges, `117,945` strings)
  - `01-QZRDPDSP.bin` / `03-QZRDPEXT.bin` (`ppc_as`: `4` / `14` recovered entries, `93` / `272` strings)

These are static format, container, and disassembly measurements only, not a vulnerability verdict or dynamic emulation claim.
