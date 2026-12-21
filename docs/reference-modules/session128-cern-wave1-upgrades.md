# Session 128 CERN Wave 1 Tool-Gap Closures (`ablation v3.10.0`, `S128-GAP-1..7`)

Non-clinical computational research record (`advisory_only=True`, `clinical_action_authorized=False`, `cure_claim=False`, `wet_lab_validation_required=True`, `sentience_claimed=False`, `zoe_clone_claimed=False`, `l5_agi_qualified=False`).

## Overview

Session 128 closes all 7 byte-verified static-analysis engine bugs and container/architecture gaps surfaced during **CERN Wave 1** static reverse engineering across 29 binaries and 7 source containers from `/media/cowboy/research/CERN/Boutique/` (`Good_SD_vUnknown/image.ub` Versal GEP ramdisk, `BOOT_Sandbox_GCM4-v0.159.57_CERN_ipbus.tar.gz`, `fw/emp/BOOT.BIN` ZynqMP boot image, `yuvaraj_xsa_25.2/gcm4_s5_240_no_links.xsa`, `sw/timsoft.tar.gz` ATLAS SCT TIMSOFT, `CAEN-1075174/a1676_3_02.zip`, and `atlasupstrip_software_sctdaq_trunk.r3056.tar.gz`).

## Closed Tool Gaps (`S128-GAP-1..7`)

| Gap ID | Files Changed | Before (`v3.9.0`) | After (`v3.10.0`) |
|---|---|---|---|
| `S128-GAP-1` | `ablation/analyzers/zynqmp_boot.py` | Combined BootROM partition 0 treated as single opaque FSBL blob (`232,704 B`) | Parses UG1085 Table 11-4 `source_offset` (`0x30`), `pmufw_length` (`0x34`), `fsbl_length` (`0x3C`); adds `split_pmufw_and_fsbl()` & `extract_all(..., split_pmufw=True)` splitting EMP `BOOT.BIN` cleanly into `129,760 B` MicroBlaze LE `PMUFW` (`0xFFDC0000`) + `102,944 B` AArch64 `FSBL` (`0xFFFC0000`) |
| `S128-GAP-2` | `ablation/analyzers/binary_context.py`, `window_analyzer.py`, `modules/elf_anomaly_scanner.py` | LIEF emitted `RuntimeWarning: 189 is not a valid ARCH.` on Versal `EM_MICROBLAZE` ELFs; `ELFAnomalyScanner` Check 6 flagged `4` false anomalies on `plm.elf`, `psm_fw.elf`, `libcmem_rcc.so`, `librcc_time_stamp.so` | Raw ELF header `EM_MICROBLAZE (189 / 0xBAAB)` detection with `0` LIEF stderr; Check 6 counts `SHF_ALLOC` sections only and permits bare-metal single-`PT_LOAD` ELFs: `4 -> 0` false anomalies across all `29/29` CERN Wave 1 binaries |
| `S128-GAP-3` | `ablation/analyzers/taint_tracker_arm64.py` | Stale `x1` triggered false positive on `fpgautil` `0x2210 -> system("rm state.txt")`; missed `optarg -> __snprintf_chk -> system` in `fpgautil::main` (`0x1000`) and missed `recv -> sub sp, sp, x1` dynamic stack VLA (`0x5ff0`) + `memcpy` (`0x63b0`) in `versalTcpIpbusShim` | Sink-specific arg sets (`_SINK_ARG_REGS`), GOT `optarg`/`environ` tracking, `__snprintf_chk`/`snprintf` stack-buffer propagation, early-`ret` snapshot recovery, `_check_dynamic_stack_vla()`, and AAPCS64 `x8` indirect-return propagation: `fpgautil` `0x2210` FP `1 -> 0`, catches `16` `optarg -> system` sites in `main` (`0x1000`) and `5` interprocedural `recv` findings in `versalTcpIpbusShim` (incl. `CRITICAL` `dynamic_stack_vla @ 0x5ff0` + `HIGH` `memcpy @ 0x63b0`) |
| `S128-GAP-4` | `ablation/analyzers/window_analyzer.py` | `ET_REL` `i386` `.rel.text` synthetic PLTs and COFF `.obj` PLTs diverged between `BinaryContext` and `WindowAnalyzer` | Mirrored `R_386_PC32`/`R_386_PLT32` synthetic PLTs (`TimModule.o` `45==45`, `RCCVmeInterface.o` `72==72`) and removed duplicate COFF export-into-`plt` entry (`TimSequin.obj` `2==2`): **`29/29` exact `BC.plt == WA.plt` and `BC.strings == WA.strings` parity** |
| `S128-GAP-5` | `ablation/core/firmware_analyzer.py` | Raw 3-byte magic scans emitted `470+` false `LZMA`/`gzip`/`SquashFS` hits across CERN ELFs/PEs/raw firmware | Added strict header + bounded decompression validation for `LZMA` (`5d 00 00`), `gzip` (`1f 8b`), and `SquashFS` superblocks: **`470+ -> 0` false compression/FS hits across `29/29` targets** while keeping genuine payloads |
| `S128-GAP-6` | `modules/uninitialized_var_path_scanner.py` | Missed ARM64 `[sp, #off]` bracket-comma-hash slots, flagged `[sp]` outgoing-arg slot (`uhal_grammars` `15`, `tcf-agent` `7`, `DummyHardwareTcp` `1`), and had `O(N^2)` `insns.index` lookup | Added ARM64 `[sp, #off]` parsing, excluded `[sp]` (`sp+0x0`), replaced `O(N^2)` lookup with `enumerate` + `addr_set` guard: `uhal_grammars` `15 -> 0`, `DummyHardwareTcp` `1 -> 0`, `tcf-agent` `7 -> 2` |
| `S128-GAP-7` | `ablation/dynix/coff.py`, `ablation/analyzers/binary_context.py`, `ablation/analyzers/insn_arm64.py` | `MAX_COFF_SECTIONS=128` rejected MSVC `/Gy` COMDAT `TimSequin.obj` (`203` sections -> `0` funcs); Unix `!<arch>` (`libTimModule.so`) and raw MicroBlaze/AArch64 boot blobs fell back to `x86_64`; Python 3.14 `re.split` DeprecationWarning | Raised `MAX_COFF_SECTIONS=4096` (`TimSequin.obj` `0 -> 179` funcs, `0 -> 35` strings); detects `ar_archive` (`libTimModule.so`), `microblaze_raw` (`pmufw`), and `arm64_raw` (`fsbl`, `bl31`, `u-boot`); fixed `maxsplit=1` (`0` warnings) |

## CLI & Verification Commands

```bash
cd /home/cowboy/research/ablation
pytest -q tests/test_session128_cern_upgrades.py tests/test_session127_tool_gaps.py tests/test_taint_arm64.py tests/test_zynqmp_boot.py tests/test_xsa.py
```

## Proof Receipts

- **Regression Tests:** `92 passed, 1 skipped, 0 failed, 0 warnings` (`11/11` new `tests/test_session128_cern_upgrades.py`).
- **Dual-Pass Static Proof:** `DIFF_RC=0`, `STDERR_BYTES=0+0`, `input.sha256` (`36/36 OK`), `results.sha256` (`3/3 OK`), `29/29` exact `BC.plt == WA.plt` & `BC.strings == WA.strings` parity, `0/29` ELF anomalies, `0/29` false compression/FS hits, Book #6 `-86.6%` SCC worklist cut (`7.46x` across 24 functions spanning 5 CERN ISAs; peak `-94.46%` on `timConsole`), Deterministic Merkle SHA-384 `e3fef6be6dc79efd113ac5e7caa9de1550b6ac078d73d833773d07c27c03d63a90bc70738827f4ae649cc4ff883ac0c8`.
- **Validated 10-Slide PPTX:** `/home/cowboy/research/Zoe/docs/ablation_session128_cern_wave1_tool_gaps_proof.pptx` (sealed in `evidence/ablation-session128/SHA384SUMS.s128`, verified via MCP `meta_validate_pptx_deck`).
