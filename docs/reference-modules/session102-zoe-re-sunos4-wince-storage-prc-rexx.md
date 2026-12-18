# Session 102: Zoe + Ablation Multi-ISA RE Pipeline, SunOS 4 ZMAGIC, WinCE MIPS/SH3, Storage FW, PalmOS PRC, and z/OS Compiled REXX

Pure static reverse-engineering and neuro-symbolic comprehension upgrades closing all 8 tool gaps surfaced during IBM-RE Sessions 99-101. Zero target binary execution, zero cloud tokens, and strict constitutional advisory invariants (`advisory_only=True`, `clinical_action_authorized=False`, `cure_claim=False`, `wet_lab_validation_required=True`, `sentience_claimed=False`, `zoe_clone_claimed=False`, `l5_agi_qualified=False`).

## Group A: Zoe + Ablation Neuro-Symbolic Upgrades

1. **Enterprise Trace-Wrapper Boilerplate Filter (`ablation/zoe_stem/cellgemma_re.py`):**
   - `ENTERPRISE_TRACE_SYMBOLS`, `is_enterprise_trace_symbol()`, and `filter_enterprise_trace_callees()` separate domain callees from enterprise middleware logging wrappers (`CmnLogFunc`, `trace_preloadFormatWithParentAndType`, `trace_output_v2`, `OutputDebugString`, `__0fROutputDebugStringPcC`, `udt_err_printf`, etc.) and collapse them into Stage-0 `LOG_PRINT_INFO` baseline subtraction inside `CellGemmaResidualAnalyzer.analyze_binary_context()`.
2. **BPE Multi-Subword Prefix Alignment & Cross-Family Theorem 15 `D_K` (`ablation/zoe_stem/whitebox_control.py`):**
   - `aggregate_bpe_label_distribution()` aligns first-token BPE subwords (e.g., `DI` -> `DIAGNOSTIC_LOG`, `CR` -> `CRYPTO_AUTH`, `DB` -> `DATABASE_SQL`, `AM` -> `AMBIGUOUS_STRIPPED`) onto canonical multi-token functional taxonomies so `cross_family_label_divergence()` evaluates exact normalized Brier divergence $D_K(p, q) = \frac{1}{2}\|p - q\|_2^2$ across mismatched tokenizers (`Qwen4-35B-A3B` `:8088` and `Ollama gemma4:e4b` `:11434`).
3. **Reusable Multi-ISA Zoe + Ablation Pipeline (`ablation/zoe_stem/re_pipeline.py`, `ablation zoe-re`):**
   - One-command CLI (`ablation zoe-re <binary> [--va HEX] [--max-functions N] [--offline] [--json]`) combining `BinaryContext`, `WindowAnalyzer`, multi-ISA intra-function CFG extraction (`build_intra_function_cfg`), `CellGemmaResidualAnalyzer`, classical Edmonds-Karp min-cut crux slicing, `Gear1ElizaEngine`, 9-Sister Honeycomb council routing, loopback-only White-Box Control Gate + cross-family consensus, and SHA-384 `MerkleReceiptChain`.

## Group B: Core `BinaryContext` & `WindowAnalyzer` Architecture / Hygiene Fixes

4. **SunOS 4 SPARC Dynamic `ZMAGIC` (`0x8103010b`) `a.out` (`ablation/analyzers/sunos_aout.py`, `binary_context.py`, `window_analyzer.py`):**
   - Supports static and dynamic `OMAGIC`/`NMAGIC`/`ZMAGIC` (`0x01030107`, `0x01030108`, `0x0103010b`, `0x81030107`, `0x81030108`, `0x8103010b`) with exact ZMAGIC page-0 header layout (`text_file_offset=0`, code at `0x20`, `data` at `text_size`), stripped SPARC `save %sp, -imm, %sp` prologue scanning, direct `call` graph construction, and Capstone SPARC disassembly.
   - Verified on `DataExplorer/dx314/dx_sun4.tar.Z`: `builder` (`5,524` funcs / `47,648` edges), `dxexec` (`5,361` funcs / `75,407` edges), `dxui` (`8,439` funcs / `161,522` edges).
5. **WinCE MIPS (`0x0166`) & SuperH SH3/SH4 (`0x01A2`) PE (`binary_context.py`, `window_analyzer.py`):**
   - Adds PE machine detection (`0x0162`/`0x0166`/`0x0168`/`0x0266`/`0x0366`/`0x0466` -> `mips32`, `0x01A2`..`0x01A4` -> `sh3`, `0x01A6`/`0x01A8` -> `sh4`), 20-byte WinCE MIPS `.pdata` + `JAL`/`BAL`/IAT-thunk call graph, 8-byte WinCE SH3/SH4 `.pdata` + `BSR`/literal-pool `JSR` call graph, and Capstone little-endian MIPS32 & SH3/SH4 disassembly with PE section `_va_to_offset` mapping.
   - Verified on `DB2-Everyplace/tools/QBE_PPC.zip`: `Qbe_PPCMIPSRel.exe` (`216` funcs / `1,964` edges / `132` IAT) and `Qbe_PPCSH3Rel.exe` (`293` funcs / `1,912` edges / `80` IAT).
6. **Zero-Stderr LIEF `.note` Suppression (`binary_context.py`, `window_analyzer.py`, `i386_absolute_xref_scanner.py`):**
   - Upgrades `_quiet_lief_scope()` to `lief.logging.LEVEL.OFF` and wraps all `lief.parse()` call sites including `I386AbsoluteXrefScanner.scan_full()`, eliminating `2,127` bytes of LIEF `"Failed to parse note"` stderr noise on legacy `CS-LINUX-6.0.1.1` ELF32 binaries (`STDERR_BYTES=0+0`).

## Group C: Permanent Format & Firmware Parsers

7. **IBM Tucson `0xA1700Dxx` Tape FW & IBM 3583 `PTIMGHDRFILE_IMG` (`ablation/powerfw/storage_fw.py`, `ablation powerfw storage-info`):**
   - Parses `TS3400` `.fmrz` (`0x48001020` PPC32 vector + `0xA1700D5C`/`6D` + GSA extract paths), `TS2240`/`TS2350` `.ro` (`0xFFFFFFFF` NOR flash vector + `0xA1700D71`/`75` + CP500 EBCDIC `AJEFAX*` tag + `sh2_be`/`ppc32_be` detection), and `3583` `PTIMGHDRFILE_IMG` (`vxWorks.st` embedded `elf32_ppc_be` payload at `+0x100`).
8. **PalmOS 68k `.prc` (`ablation/parsers/palmos_prc.py`, `ablation prc`) & z/OS Compiled REXX 4.0 (`ablation/ibm_zos/rexx.py`, `ablation ibm-zos rexx-info`):**
   - `ablation prc`: 78-byte PRC header + 10-byte resource table + `tSTR`/`tver` strings + Capstone Motorola 68000 (`CS_ARCH_M68K`) disassembly (verified on `DB2-Everyplace/QBE.prc`: `73` resources, `4` `code` = `117,682` B).
   - `ablation ibm-zos rexx-info`: S/390 `0x47FF....` + CP500 EBCDIC `EXECPROCEAGRTPRC` / `Compiled REXX 4.0` header, APAR level, source PDS dataset, S/390 entry disassembly via `S390Decoder`, and EBCDIC string extraction (verified on `CommServer-6.4/downloads/nfilter`: `LVL PK04822`, `SVT390.COMMON.CLIST(NFILTER7)`, `693` EBCDIC strings).

## CLI Quick Reference

```bash
ablation zoe-re <binary> --offline --json
ablation zoe-re <binary> --va 0x11000 --json
ablation prc QBE.prc --summary-only --disasm-code 1 --max-insns 16
ablation powerfw storage-info D3I1_C91.fmrz
ablation powerfw storage-info v042006.bin
ablation ibm-zos rexx-info nfilter --insns-limit 16 --strings-limit 40
```

## Verification

```bash
pytest -q tests/test_session102_formats.py tests/test_session98_formats.py tests/test_session95_formats.py tests/test_sunos_aout.py tests/test_zoe* tests/test_whitebox*
```
