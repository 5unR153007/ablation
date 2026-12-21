# Session 121 Tool Gap Closures (`ablation v3.6.0`)

Five field tool gaps surfaced during the read-only IBM-RE Session 120 8-ISA audit were engineered, unit-tested, and verified end-to-end with zero target execution, zero disk image mounting, and zero cloud tokens.

## Constitutional & Verification Envelope

- `advisory_only=True`, `clinical_action_authorized=False`, `cure_claim=False`, `wet_lab_validation_required=True`, `sentience_claimed=False`, `zoe_clone_claimed=False`, `l5_agi_qualified=False`
- `binaries_executed=0`, `disk_images_mounted=0`, `cloud_tokens_used=0`, `vulnerability_verdicts=0`
- 9-Sister Honeycomb Council (`0` cloud tokens): Lead `Zoe (0,0)` | Support `Gemma (0,-1)` | Verifier `Mono (2,-1)`
- Regression tests: `tests/test_session121_tool_gaps.py` (`8/8` passed) and **`121 passed, 0 failed`** across 14 combined cross-session suites
- Dual-pass deterministic proof: `DIFF_RC=0`, `STDERR_BYTES=0+0`, `input.sha256` `13/13 OK`, `results.sha256` `5/5 OK`, Merkle SHA-384 `b8f4fe9681fe2e78a23167e83510dfc024b0bf3d8c0e6c13f787491146c4e9605a2c9094216571cd3db66c27f13f62eb`
- Live 0-cloud-token proof (`Qwen4-35B-A3B` `:8088` + `ministral-3:8b` `:11434`): `6/6` triages (`3/6` cross-family label agreement across ROCm `ppc64le`, xCAT `ppc32`, ViaVoice `x86_32`), `6/6` exact Book #6 `idom` parity (peak `1.17x`), persistent SHA-384 ledger `204 -> 210` runs (`334,678` cumulative baseline tokens saved at `$0` cloud cost), Live Merkle SHA-384 `0118f1a8eec8fd61ad6dd511183b414098c20136038b056e749fc6a7ee6ff0d4a5d28a968db9147c9697500d9b7ecb43`

## Summary of Closures

| Gap ID | Archival Trigger | Before (`v3.5.0`) | After (`v3.6.0`) | Modules Touched |
|---|---|---|---|---|
| `S120-GAP-1` | AMD ROCm 7.14.0 `ppc64le` (`all_gather_perf`, `libhiprtc.so`, `libhsa_runtime64.so`) | `WindowAnalyzer` PLT `0` across all 3 (`0` live anchors) | **`677/677` (`100%`) `BC == WA` exact PLT parity** (`158`, `175`, `344`) | `ablation/analyzers/window_analyzer.py` |
| `S120-GAP-2` | LoadLeveler `liblljni.so` & xCAT `libxcatcim.so`, `xCAT_cim_client` (PPC32 Secure-PLT) | `1` & `6` edges on `.so`; `176 vs 88` PLT double-count | **`1 -> 1,519` (`100%`)** & **`6 -> 5,403` (`99.96%`)** edges; exact `121==121`, `181==181`, `88==88` PLT | `ablation/analyzers/binary_context.py`, `ablation/analyzers/window_analyzer.py` |
| `S120-GAP-3` | ViaVoice-SDK non-PIC Linux `i386` `DT_TEXTREL` (`audfile.so`, `libvtbnfc31.so`) | `3` & `3` call edges out of `3,419` `0xE8` calls | **`3 -> 410` (`100%`)** & **`3 -> 2,437` (`100%`)** edges (`474.5x`) | `ablation/analyzers/binary_context.py` |
| `S120-GAP-4` | AMD ROCm `rccl_gfx90a.kpack` + HP-UX IA-64 ClearCase (`libatriasquidcore`, `libatriadbrpc`, `libatriafxds`) | No `KPAK` parser; IA-64 `15.6%`/`57.9%`/`59.6%` named | **`15` `gfx90a` `hsaco` (`193.4 MB`, `EM_AMDGPU` frame extracted)** + **`24,859/24,859` (`100.0%`) IA-64 named** | `ablation/parsers/rocm_kpack.py`, `ablation/analyzers/insn_ia64.py`, `ablation/parsers/pkg_archives.py`, `ablation/cli.py` |
| `S120-GAP-5` | `PPC476-Toolchain/ppc476-tools-cross-1.0-1.1.i686.rpm` (`105 MB` `.xz`, `498.1 MB` unpacked) | `PkgArchiveError: xz payload exceeds max_bytes (268435456)` | **`6,032` header files at `0` decompression** + streamed `62,908 B` ELF member in `0.27s` | `ablation/parsers/pkg_archives.py`, `ablation/cli.py` |

## Mechanism & CLI Usage

### 1. `S120-GAP-1`: Linux `ppc64le` ELFv2 Medium/Large-TOC 5-Insn PLT Stubs + `.init`
Upgraded `WindowAnalyzer._build_plt_ppc64le_elfv2()` to recognize both 4-instruction small-TOC and 5-instruction medium/large-TOC ELFv2 PLT stubs (`std r2, 0x18(r1); addis r12, r2, HI; ld r12, LO(r12); mtctr r12; bctr`) across both `.text` and `.init` (capturing `__gmon_start__`).

### 2. `S120-GAP-2`: PPC32 Secure-PLT PIC `r30`-Relative Stubs & Double-Count Elimination
Upgraded `BinaryContext._extract_plt_ppc32be()` and `WindowAnalyzer._build_plt_ppc32_bss()` to scan `.text` Secure-PLT stubs first, resolving both non-PIC (`lis r11; lwz r11; mtctr r11; bctr`) and PIC `-fPIC` (`lwz r11, disp(r30); mtctr r11; bctr`) stubs via per-caller `mflr r30; addis r30, r30, HI; addi r30, r30, LO` tracking, falling back to BSS-PLT `.plt` slots only when zero `.text` Secure-PLT stubs exist.

### 3. `S120-GAP-3`: Non-PIC Linux `x86_32` `ET_DYN` `DT_TEXTREL` `.rel.text` Call Graphs
Extended `BinaryContext._build_call_graph()` and `_build_call_graph_et_rel(..., is_et_rel=False)` to parse raw 8-byte `.rel.text` `R_386_PC32`/`PLT32` records against `.dynsym`/`.symtab` on `ET_DYN` `DT_TEXTREL` shared libraries, honoring absolute `ET_DYN` `sym.value` addresses and merging direct linked `0xE8` calls.

### 4. `S120-GAP-4`: Pure-Stdlib AMD ROCm `KPAK` v1 Parser & HP-UX IA-64 32B Import Veneers
- Added pure-stdlib `ablation/parsers/rocm_kpack.py` (`is_rocm_kpack()`, `parse_rocm_kpack()`, `extract_kpack_frame()`) with a bounded pure-stdlib MessagePack TOC decoder and bounded Zstd frame extraction.
- Added pure-stdlib `DT_PLTGOT` (`gp`) parsing and 32-byte `.text` HP-UX IA-64 import veneer aliasing (`addl r15 = imm22, gp; ... br b6` -> `plt_map[gp + imm22]`) to `parse_ia64_elf()` in `ablation/analyzers/insn_ia64.py`.
- CLI:
  ```bash
  ablation pkg kpack-info /path/to/archive.kpack --limit 20 --json
  ```

### 5. `S120-GAP-5`: Pure-Stdlib RPM Header-Only Manifest & Streaming Selective Extraction
- Extended `ablation/parsers/pkg_archives.py` with RPM `STRING_ARRAY` (`ttype=8`) and `INT64` (`ttype=5`) header tag decoding (`RpmHeaderFile`), `parse_rpm_header_only()` (`0` payload decompression), and `extract_rpm_member()` (incremental `newc` cpio state machine over chunked `xz`/`gzip`/`bz2`/`zstd`).
- CLI:
  ```bash
  ablation pkg rpm-stream-extract /path/to/large.rpm --member /opt/ppc476-tools/bin/powerpc-linux-gnuppc476-elfedit --out /tmp/elfedit --json
  ```
