# Session 125 (`ablation v3.8.0`) Tool-Gap Closures Reference

**Release:** `ablation v3.8.0`  
**9-Sister Council (0 Cloud Tokens):** Lead `Tosi (1,-1)` | Support `Zoe (0,0)` | Verifier `Mono (2,-1)`  
**Constitutional Invariants:** `advisory_only=True`, `clinical_action_authorized=False`, `cure_claim=False`, `wet_lab_validation_required=True`, `sentience_claimed=False`, `zoe_clone_claimed=False`, `l5_agi_qualified=False`  
**Operational Guardrails:** `binaries_executed=0`, `disk_images_mounted=0`, `cloud_tokens_used=0`

---

## Executive Summary

Session 125 (`ablation v3.8.0`) closes all **7 byte-verified engine bugs and parser gaps (`S124-GAP-1..7`)** surfaced during Session 124 reverse engineering across 12 CPU architectures + AMD `gfx90a` GPU + PalmOS `m68k`.

- **Cross-Session Regression Suite:** **`170 passed, 0 failed, 3 skipped`** across 19 pytest suites (including 12 new synthetic + real-corpus tests in `tests/test_session125_tool_gaps.py`).
- **Isolated Dual-Pass Deterministic Proof:** `input.sha256` **`15/15 OK`**, **`DIFF_RC=0`**, **`STDERR_BYTES=0+0`**, `results.sha256` **`5/5 OK`**, **`30/30`** functions executing **`7/7` active Book #6 engines** across **`9` CPU ISAs (`arm32`, `ppc32`, `ppc64`, `x86_64`, `m88k`, `alpha`, `sh3`, `x86_32`, `mips32`)**, **`-88.60%`** Book #6 SCC worklist reduction (`11,137 -> 1,270` = **`8.77x`**; peak `-94.79%` on `DX-M88K-TUTOR::0x176988`), Deterministic Merkle SHA-384 `e337a35f153533011c34926ea5528a5d884aca4aa9a356345440cb6a1c9e737c8576c12ece26a8d183277462eeaaddb2`.
- **Live 0-Cloud-Token Verification:** `8/8` live triages across 8 upgraded CPU ISAs (`Qwen4-35B-A3B` `:8088` + CPU-budgeted `ministral-3:8b` `:11434`, `3/8` exact cross-family agreement including PocketPC WinCE SH-3 `DB2E-SH3-THUNK::0x11b88` **`LOCAL_COMMIT CRYPTO_AUTH`** `D_K=0.001118`, ARM32 OABI `esyncGo` `DIAGNOSTIC_LOG == DIAGNOSTIC_LOG` with `64` anchors, and DEC Alpha `__dt__7CommandXv` `MEMORY_MGR == MEMORY_MGR`; `+18,979` baseline tokens saved, persistent SHA-384 ledger **`234 -> 242`** runs / **`109 -> 110`** local settlements / **`398,501`** cumulative baseline tokens saved at `$0` cloud cost), **`8/8` exact Book #6 `idom` parity (`1.29x` mean, `1.94x` peak)**, `SHA384SUMS.live OK`, Live Merkle SHA-384 `8677fb95b4786b4940e454dfcff4aeb2a4406418cc8102bea19bcdbba320f064f6ac552619a11faf4cf55c8c100bc160`.

---

## Closed Gaps & Grounded Before -> After Proof

### 1. `S124-GAP-1` (CRITICAL) - ARM32 OABI 16-Byte & EABI 12-Byte Instruction-Decoded PLT Resolution
- **Modified Modules:** `ablation/analyzers/binary_context.py` (`extract_arm32_plt`, `_extract_plt_arm32`), `ablation/analyzers/window_analyzer.py` (`_build_plt_arm32`), `ablation/analyzers/arm32_reg_annotator.py`, `ablation/analyzers/xref_graph.py`
- **Root Cause (`v3.7.0`):** Hardcoded `plt_va + 20 + i * 12` EABI stride silently shifted all `506/506` ARM32 OABI PLT stubs (which use a 16-byte resolver + 16-byte stubs: `ldr ip, [pc, #4]; add ip, pc, ip; ldr pc, [ip]; .word disp` where `got_va = stub_va + 12 + disp`). Stub `0x4764` in `db2e_arm32_libisyncore.so` was mislabeled `srand` instead of `secFunc`.
- **Closure (`v3.8.0`):** Shared `extract_arm32_plt()` directly decodes 16-byte OABI stubs and 12-byte EABI stubs (`add ip, pc, #hi; add ip, ip, #mid; ldr pc, [ip, #lo]!`) against `.rel.plt` / `JUMP_SLOT` GOT slots before falling back to stride heuristics.
- **Verified Proof:** `506/506` exact `BC==WA` PLTs across all 4 `DB2-Everyplace` ARM32 binaries (`libisyncore.so` `196==196`, `0x4764 == 'secFunc'`, `1,374/1,374 = 100.0%` named; `libpvcpkcs11.so` `187==187`, `1,219/1,219`; `libdb2e.so` `69==69`, `1,114/1,114`; `DB2eCLP` `54==54`, `1,004/1,004`). False-positive `0xc5bc` `srand()` WeakPRNG alert eliminated.

### 2. `S124-GAP-2` (CRITICAL) - ARM32 `FuncProfiler`, AIX XCOFF `load_or_build()`, `Xcoff32Decompiler.from_context()`, & Section-Mapped `modules/_disasm_helper.py`
- **Modified Modules:** `ablation/analyzers/arm32_reg_annotator.py`, `ablation/analyzers/binary_context.py`, `ablation/analyzers/xcoff32_decompiler.py`, `modules/_disasm_helper.py`
- **Closure (`v3.8.0`):** Added `self._arg_regs = list(_ARM32_ARG_REGS)` in `ARM32RegAnnotator.__init__`; dispatched XCOFF32/64 (`0x01df`/`0x01f7`/`0x01ef`) natively before LIEF in `BinaryContext._build()` and removed stale XCOFF/Mach-O warnings from `load_or_build()`; fixed `Xcoff32Decompiler.from_context()` `>H -> >I` big-endian `s_flags` unpack (+ XCOFF64 support and `xcoff_parser` fallback for cached contexts); upgraded `modules/_disasm_helper.py` with ELF/XCOFF32/XCOFF64/PE section VA-to-file-offset mapping and `arm32`/`ppc32`/`ppc64`/`mips32` support.
- **Verified Proof:** `FuncProfiler` on ARM32 `0xc590..0xc600` cleanly reports `0xc5bc secFunc(r1=0x1, r2=copy of ip)`; `BinaryContext.load_or_build('dx314_ibm6000_tutor')` returns `0` warnings / `1,099` exports / `198` PLTs / `3,475` edges; `Xcoff32Decompiler.from_context()` produces `557` chars Pseudo-C for `HelpOn@0x28408` (`fresh == cached`); `disasm_func()` disassembles `32` insns on both AIX32 and AIX64.

### 3. `S124-GAP-3` (HIGH) - SVR4 `cpio newc` Hardlinked RPM Streaming (`4 GiB` Cap) & `tar.gz` `.ipk` Support
- **Modified Module:** `ablation/parsers/pkg_archives.py` (`extract_rpm_member`, `is_deb`, `parse_deb`, `extract_deb`)
- **Closure (`v3.8.0`):** Tracked deferred `(ino, devmajor, devminor)` hardlink keys when a matched cpio entry has `filesize == 0 and nlink > 1`, returning actual bytes from the final link; raised default `max_stream_bytes` to `4 GiB`; added `_parse_deb_outer_members()` supporting both GNU `ar` `.deb` and outer `tar.gz` OpenEmbedded/Zaurus `.ipk`.
- **Verified Proof:** `extract_rpm_member()` streamed hardlinked `opt/at17.0/bin/powerpc64le-linux-gnu-as` (`0 B -> 7,986,864 B` valid `x86_64` ELF, `103==103` PLTs, `2,896` funcs, `14,450` edges, SHA-256 `60a31797...`); `is_deb`/`parse_deb` decoded `db2e-libs_8.2.0.0_arm_enu.ipk` (`format 2.0`, `Package: db2e-libs`, `21` members).

### 4. `S124-GAP-4` (HIGH) - Native PalmOS Motorola 68k `.prc` Analyzer Dispatch
- **Modified Modules:** `ablation/analyzers/binary_context.py` (`_build_palmos_prc`), `ablation/analyzers/window_analyzer.py` (`_elf_arch`, `_load_palmos_prc`)
- **Verified Proof:** `db2e_palmos_QBE.prc` jumped `arch='x86_64' (0 funcs, 0 strings) -> arch='m68k' (BC==WA)` with `3` code exports, `7` `func_starts`, `4` call edges, and `266==266` exact `BC==WA` strings.

### 5. `S124-GAP-5` (HIGH) - Motorola `m88k` ELF `SHT_SYMTAB` & DEC Alpha Static ECOFF `.lita` / `+8` Local Entries
- **Modified Modules:** `ablation/core/coff_m88k_parser.py`, `ablation/core/elf_m88k_parser.py`, `ablation/alpha/ecoff.py`, `ablation/analyzers/binary_context.py`, `ablation/analyzers/window_analyzer.py`
- **Verified Proof:**
  - `dx314_aviion_tutor` (`m88k`): exports **`0 -> 7,524`** (`WA_syms=7,175`), named calls **`0.0% -> 97.02%` (`20,415/21,041`)**.
  - `dx314_alphax_tutor` (`alpha`): call edges **`5,143 -> 26,102` (`5.08x`)**, named calls **`0.0% -> 80.06%` (`20,897/26,102`)** via `.lita` fallback + local PDR indexing + `+8` GP-prologue skip resolution.

### 6. `S124-GAP-6` (MEDIUM) - PocketPC WinCE 4-ISA `.text` IAT Thunk Aliasing & SGI IRIX MIPS `WA` String Parity
- **Modified Modules:** `ablation/analyzers/binary_context.py` (`_alias_pe_iat_thunks`), `ablation/analyzers/window_analyzer.py` (`_load_pe`, `_load_mips`)
- **Verified Proof:**
  - `db2e_wince_sh3_Qbe.exe`: **`1.8% -> 67.63%`** named (`1,293/1,912`), `143==143` PLTs.
  - `db2e_wince_x86_Qbe.exe`: **`4.8% -> 67.35%`** named (`1,246/1,850`), `148==148` PLTs.
  - `db2e_wince_mips32_Qbe.exe` (`67.87%`, `132==132`) & `db2e_wince_arm32_Qbe.exe` (`67.19%`, `142==142`) complete 4-ISA lockstep parity.
  - `dx314_sgi_builder`: `WA` strings **`1,883 -> 3,004`** (`3,004==3,004` exact `BC==WA`).

### 7. `S124-GAP-7` (MEDIUM) - Scanner Function-Boundary Clipping & 64-Bit `movsxd` False-Positive Suppression
- **Modified Modules:** `modules/_disasm_helper.py`, `ablation/analyzers/format_string_scanner.py`, `ablation/analyzers/heap_vuln_scanner.py`
- **Verified Proof:** On `at17_x86_64_ppc64le_strings`, `SignedLengthArgScanner` (`11 == 11` unique call VAs) and `FormatStringScanner` (`252 == 252` unique sites) achieved **`0` cross-function spillover duplicates**; `HeapVulnScanner` eliminated the `0x40415d` bounded 64-bit `movsxd` + `shl 6` false positive (`1 -> 0`).

---

## Verification Artifacts

- **Unit & Integration Tests:** `tests/test_session125_tool_gaps.py` (`12/12` passing; `170/170` across 19 suites)
- **Deterministic Proof Run:** `/media/cowboy/research/IBM-RE/analysis/session125/20261221T175500Z-v380-tool-gap-closure/` (`input.sha256` `15/15 OK`, `results.sha256` `5/5 OK`, `DIFF_RC=0`, `STDERR_BYTES=0+0`)
- **Live 0-Cloud Proof:** `live/06_live_session125_triage_and_dom.json` (`SHA384SUMS.live OK`)
- **10-Slide Validated Proof Deck:** `Zoe/docs/ablation_session125_tool_gaps_creation_proof.pptx` (`Zoe/evidence/ablation-session125/SHA384SUMS.s125`)
