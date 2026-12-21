# Session 127 Tool-Gap Closures (`ablation v3.9.0`, `S126-GAP-1..8`)

Non-clinical computational research record (`advisory_only=True`, `clinical_action_authorized=False`, `cure_claim=False`, `wet_lab_validation_required=True`, `sentience_claimed=False`, `zoe_clone_claimed=False`, `l5_agi_qualified=False`).

## Overview

Session 127 closes all 8 byte-verified static-analysis engine bugs and container parser gaps surfaced during Session 126's 22-binary, 6-CPU archival IBM middleware audit (`TXSeries 5.0`, `Expedite`, `SolidDB 6.0/6.5`, `WPAR-Manager 2.1 FP2`, `Firewall-AIX v3.3`, `Cryptolope`).

## Closed Tool Gaps (`S126-GAP-1..8`)

| Gap ID | Files Changed | Before (`v3.8.0`) | After (`v3.9.0`) |
|---|---|---|---|
| `S126-GAP-1` | `ablation/aix/bff.py` | Crashed at record 20 (`0x628c`) on `mcr.rte` `FS_NAME_X` symlinks | Skips `[uid, gid, ACL, PCL]` on `S_IFLNK`; parses all `241` members cleanly (`179` files, `56` dirs, `6` symlinks) |
| `S126-GAP-2` | `modules/uninitialized_var_path_scanner.py` | `560` phantom ARM64 `x30` alerts on AIX PPC64 `shr_64.o`; `1,930` Win32 `symcjit.dll` hits | Word-boundary ISA-aware stack parser + entry-block store exclusion: `0` phantom `x30` on `shr_64.o`, `73` on `symcjit.dll` (`-96.22%`) |
| `S126-GAP-3` | `modules/elf_anomaly_scanner.py` | LIEF 0.17 `file_size` `AttributeError` + false `.bss` overlap/past-EOF alerts | Uses `physical_size`, excludes `SHT_NOBITS`/`.bss`, silences LIEF stderr (`0` false alerts on Solaris SPARC) |
| `S126-GAP-4` | `ablation/analyzers/binary_context.py`, `window_analyzer.py` | `libEncina.sl` `BC.plt=333` vs `WA.plt=5,869`; `Encina_shr.o` `327` vs `3,277` | SOM `STUB`/`MILLICODE` PLTs + `_sym_names` export separation + `0xffffffff` filter: exact `BC.plt == WA.plt` (`2,046==2,046`, `1,033==1,033`, `327==327`, `392==392`) |
| `S126-GAP-5` | `ablation/analyzers/binary_context.py`, `window_analyzer.py` | `0` call edges across 4 VxWorks PPC32 `-mlongcall` `.o` files; `0` `.rodata.str1.4` strings | `ADDR16_HA`/`LO` -> `mtctr`/`bctrl` call recovery + `.rodata.*` scan: `180` call edges, `114` synthetic PLTs, exact `BC==WA` strings |
| `S126-GAP-6` | `ablation/parsers/sfx_containers.py`, `ablation/cli.py` | `solidDB.bin` `payload_count=0`; `data1.cab` `major_version=0`, no extractor | POSIX `shell_sfx` gzip-tar carver (`27` files at `0xe157`) + pure-stdlib `extract_iscab()` & `ablation sfx iscab-extract` (`15/15` Cryptolope files OK) |
| `S126-GAP-7` | `modules/hardcoded_credential_scanner.py`, `ablation/core/firmware_analyzer.py` | False `[HIGH]` JFFS1 hits (`0x31180000` PPC opcode) & STABS DER key hits on AIX XCOFF | JFFS1 skipped inside XCOFF/PE + PEM boundary & STABS filter: `0` false hits across `Encina_shr.o`, `stunnel`, `openssl` |
| `S126-GAP-8` | `ablation/analyzers/taint_tracker_ppc32.py` | ELF-only loader (`0` funcs on AIX `cfer_aix`); no length-underflow rule | AIX XCOFF32 loader + network-header stack-slot underflow tracking: auto-catches `main (0x10000318) -> recv[len_underflow](r5) @ 0x10000c60` (`addi -3`) |

## CLI & Verification Commands

```bash
ablation sfx carve /media/cowboy/research/IBM-RE/SolidDB/solidDB-6.0.1061-vpx6.0.bin
ablation sfx iscab-extract /path/to/data1.cab --out-dir /path/to/out
pytest -q tests/test_hpux_som.py tests/test_session125_tool_gaps.py tests/test_session127_tool_gaps.py tests/test_taint_ppc.py
```

## Proof Receipts

- **Regression Tests:** `68 passed` across Session 127, Session 125, HP-UX SOM, and PPC32 taint suites (`13/13` new `tests/test_session127_tool_gaps.py`).
- **Dual-Pass Static Proof:** `DIFF_RC=0`, `STDERR_BYTES=0+0`, `input.sha256` (`18/18 OK`), `results.sha256` (`3/3 OK`), Book #6 `-82.5%` worklist cut (`5.72x` across 24 functions), Deterministic Merkle SHA-384 `a5b45eb87a63d263c954e615a6fc3f4f78ae65395075833f28b678783fb93e376d912e26bb143a71b8beec860dc43417`.
- **Live 0-Cloud Proof:** `8/8` 6-ISA triages (`3/8 LOCAL_COMMIT`, `+15,109` tokens saved; persistent ledger `251 -> 259` calls / `118` local settlements / `428,881` cumulative tokens saved at `$0.00` cloud), `8/8` exact Cooper-Harvey-Kennedy dominator parity (`1.16x` mean, `1.74x` peak), Live Merkle SHA-384 `cf0a90133216ba7670705e3b...`.
- **Validated 10-Slide PPTX:** `/home/cowboy/research/Zoe/docs/ablation_session127_tool_gaps_creation_proof.pptx` (`51,641 B`, MCP `meta_validate_pptx_deck` `passed=true`).
