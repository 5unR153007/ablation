# Session 123 (`ablation v3.7.0`) Tool-Gap Closures Reference

**Release:** `ablation v3.7.0`  
**9-Sister Council (0 Cloud Tokens):** Lead `Tetra (1,0)` | Support `Zoe (0,0)` | Verifier `Mono (2,-1)`  
**Constitutional Invariants:** `advisory_only=True`, `clinical_action_authorized=False`, `cure_claim=False`, `wet_lab_validation_required=True`, `sentience_claimed=False`, `zoe_clone_claimed=False`, `l5_agi_qualified=False`  
**Operational Guardrails:** `binaries_executed=0`, `disk_images_mounted=0`, `cloud_tokens_used=0`, `vulnerability_verdicts=0`

---

## Executive Summary

Session 123 (`ablation v3.7.0`) closes all **5 byte-verified tool gaps (`S122-GAP-1..5`)** surfaced during the strictly read-only Session 122 6-ISA + AMDGPU / 12-format field audit of `ablation v3.6.0` on untouched IBM archival software (`ClearQuest`, `AdvanceToolchain 17.0 POWER10`, `PPC476-Toolchain`, `ROCm 7.14.0`, `TestMate Solaris SPARC`).

- **Cross-Session Regression Suite:** **`154 passed, 0 failed`** across all 16 pytest suites (including 9 new synthetic + real-corpus tests in `tests/test_session123_tool_gaps.py`).
- **Isolated Dual-Pass Deterministic Proof:** `input.sha256` **`9/9 OK`**, **`DIFF_RC=0`**, **`STDERR_BYTES=0+0`**, `results.sha256` **`5/5 OK`**, **`10/10`** newly unlocked functions executing **`7/7` active Book #6 engines** across **`5` distinct CPU ISAs (`pa-risc`, `ppc32`, `ppc64le`, `sparc`, `x86_64`) + AMD `gfx90a` (`EM_AMDGPU=224`)**, **`-80.96%`** Book #6 SCC worklist reduction (`1,791 -> 341` = **`5.25x`**), Deterministic Merkle SHA-384 `4985140cf4172ac58e50206b7c5e90eaa8e243610fa494719a5d8980d7fe6a44bc5f6784560fa91ebce3f10770f2abe3`.
- **Live 0-Cloud-Token Verification:** `6/6` live triages across all 5 unlocked CPU ISAs (`Qwen4-35B-A3B` `:8088` + CPU-budgeted `ministral-3:8b` `:11434`, `2/6` exact cross-family agreement including PA-RISC 2.0 `ldap_url_search_direct` `NET_IPC_RPC == NET_IPC_RPC` `D_K=0.02317` with `24` anchors and PPC476 `__divtc3`, `+7,211` baseline tokens saved, persistent SHA-384 ledger **`218 -> 224`** runs / **`108`** local settlements / **`358,364`** cumulative baseline tokens saved at `$0` cloud cost), **`6/6` exact 5-ISA Book #6 `idom` parity (peak `1.10x`)**, `SHA384SUMS.live OK`, Live Merkle SHA-384 `18ef23eb256946f9226912d7704364dde8d5abc8244a623978b7d88b9f59324fd1ab32711100eb8887da7942e111f919`.

---

## Closed Gaps & Grounded Before -> After Proof

### 1. `S122-GAP-1` - Incremental Chunked Zstd Streaming in `extract_rpm_member()`
- **Modified Module:** `ablation/parsers/pkg_archives.py` (`extract_rpm_member`)
- **Root Cause (`v3.6.0`):** Zstandard RPM payloads called single-shot `decompress_zstd(payload)` with a 2 GiB cap, raising `PkgArchiveError: Zstandard output exceeds max_bytes (2147483648)` on the `634,442,257` B (`4,381` files, **`2.64 GB`** unpacked) `AdvanceToolchain/advance-toolchain-at17.0-cross-ppc64le-17.0-3.x86_64.rpm`.
- **Closure (`v3.7.0`):** Implemented true incremental chunked Zstd streaming using Python 3.14 stdlib `compression.zstd.ZstdDecompressor()` (draining `while not dec.needs_input and not dec.eof:` with `max_length=step`, plus `zstandard.ZstdDecompressor().stream_reader()` fallback).
- **Verified Proof:** Streamed `./opt/at17.0/bin/powerpc64le-linux-gnu-addr2line` (**`5,831,728` bytes**, `\x7fELF` x86_64, SHA-256 `fde441702286992656adead3c64bdd92db0544fdb7e421054f01f83095b230ed`) cleanly at bounded memory -> **`96==96` `BC==WA` PLTs**, **`4,501==4,501` strings**, **`7,427/9,867` (`75.27%`) named calls**, `bfd_elf_link_add_symbols` **`-88.18%`** Book #6 SCC cut (`567 -> 67`).

### 2. `S122-GAP-2` - IBM POWER10 ISA 3.1 16-Byte PC-Relative Prefixed ELFv2 PLT Stubs
- **Modified Modules:** `ablation/analyzers/binary_context.py` (`_extract_plt_ppc64le`), `ablation/analyzers/window_analyzer.py` (`_build_plt_ppc64le_elfv2`)
- **Root Cause (`v3.6.0`):** POWER10 `-mcpu=power10 -mpcrel` ELFv2 libraries replace `r2` TOC loads with 16-byte prefixed PC-relative PLT stubs (`pld r12, disp34@pcrel; mtctr r12; bctr`, words `0x0410xxxx 0xE580xxxx 0x7D8903A6 0x4E800420`), leaving `at17_p10_libssl.so.3` and `at17_p10_libz.so.1.3` stuck at `2` PLT stubs.
- **Closure (`v3.7.0`):** Added exact 16-byte POWER10 ISA 3.1 prefixed stub decoding (`disp34 = (sign_ext18(w0 & 0x3FFFF) << 16) | (w1 & 0xFFFF)`, `slot = stub_va + disp34`) in both `BinaryContext` and `WindowAnalyzer` prior to `r2`/`.got` TOC scanning, and guarded `.glink` fallback with `if not self.plt`.
- **Verified Proof:**
  - `at17_p10_libssl.so.3`: `BC_PLT` **`2 -> 496`**, `WA_PLT` **`2 -> 496`** (`496==496` exact), **`7,128/9,629` (`74.03%`)** named calls (`SSL_trace`: `BIO_printf`, `BIO_puts`, `BIO_indent`; `0x9e440`: `EVP_PKEY_CTX_new_from_pkey`, `EVP_PKEY_decrypt_init`, `EVP_PKEY_CTX_ctrl`).
  - `at17_p10_libz.so.1.3`: `BC_PLT` **`2 -> 48`**, `WA_PLT` **`2 -> 48`** (`48==48` exact), **`211/358` (`58.94%`)** named calls (`deflate`: `memcpy`).

### 3. `S122-GAP-3` - Pure-Stdlib `EM_AMDGPU` (`224`) GPU Code Object (`HSACO`) Loader
- **New Module:** `ablation/analyzers/amdgpu_elf.py` (`is_amdgpu_elf`, `parse_amdgpu_elf`, `AmdgpuElfImage`, `EF_AMDGPU_MACH_NAMES`)
- **Wired Into:** `ablation/analyzers/binary_context.py` (`_build`, `_build_amdgpu_elf`), `ablation/analyzers/window_analyzer.py` (`_elf_arch`, `__init__`, `_load_amdgpu`)
- **Root Cause (`v3.6.0`):** `EM_AMDGPU` (`224`) ELF64 GPU code objects extracted from ROCm `KPAK` archives fell through to LIEF, emitting `76 B` of unmuted C++ stderr (`Unsupported relocation architecture AMDGPU`) while returning `arch='unknown'`, `0` exports, `0` kernels, and `0` strings.
- **Closure (`v3.7.0`):** Built a zero-dependency pure-stdlib `EM_AMDGPU` (`224`) ELF64 code-object loader invoked before LIEF in both `BinaryContext` and `WindowAnalyzer`, decoding `e_flags` `EF_AMDGPU_MACH_*` targets (`gfx600`..`gfx1201`), `.note` `NT_AMDGPU_METADATA` (type 32 MessagePack via `rocm_kpack._decode_msgpack`), `.symtab`/`.dynsym` kernels & `.kd` descriptors, and `.rodata`/`.dynstr`/`.comment`/`.data` strings.
- **Verified Proof:** `rocm_fft_gfx90a_hsaco.elf`: `arch` **`unknown -> amdgpu`** (`BC==WA`), `gpu_arch=gfx90a` (`e_flags=0x53f`), **`17`** sections, **`12`** kernels (`12` `func_starts`), **`49`** exports, **`38==38` `BC==WA` strings**, `NT_AMDGPU_METADATA` keys `['amdhsa.kernels', 'amdhsa.target', 'amdhsa.version']`, **`stderr 76 B -> 0 B`**.

### 4. `S122-GAP-4` - PPC32 Book-E GCC `-O2` Scheduled `mflr r30` PIC PLTs & `WindowAnalyzer` `PT_LOAD` String Fallback
- **Modified Modules:** `ablation/analyzers/binary_context.py` (`_extract_plt_ppc32be`), `ablation/analyzers/window_analyzer.py` (`_build_plt_ppc32_bss`, `_build_strings`)
- **Root Cause (`v3.6.0`):** GCC `-O2` on IBM PPC476 Book-E schedules unrelated instructions between `mflr r30` and `addis r30, r30, HI` / `addi r30, r30, LO`, causing the adjacent-word scan to miss `r30` (`BC_PLT=0, WA_PLT=0`). Separately, `WindowAnalyzer._build_strings()` missed readable `PT_LOAD` strings in stripped PPC476 DSOs (`WA_STR=0` vs `BC_STR=884`).
- **Closure (`v3.7.0`):** Widened `mflr r30` lookahead to `1..12` instructions (`+4..+48` bytes) in both `BinaryContext` and `WindowAnalyzer`, and added a readable `PT_LOAD` fallback to `WindowAnalyzer._build_strings()`.
- **Verified Proof:**
  - `ppc476_libgcc_s.so`: `BC_PLT` **`0 -> 75`**, `WA_PLT` **`0 -> 75`** (`75==75` exact), `WA_STR` **`0 -> 884`** (`884==884` exact), **`199/321` (`61.99%`)** named calls (`__divtc3`: `pthread_mutex_lock`, `_Unwind_GetCFA`, `__register_frame_info`, **`-87.58%`** Book #6 SCC cut).
  - `ppc476_libcrypt.so`: `BC_PLT` **`0 -> 11`**, `WA_PLT` **`0 -> 11`** (`11==11` exact), **`17==17`** strings (`81/185` named).

### 5. `S122-GAP-5` - PA-RISC 2.0 22-Bit `b,l` + `bve`, SOM Intra-Function Goto Filter & SPARC `ET_REL` `WindowAnalyzer` PLTs
- **Modified Modules:** `ablation/hpux/pa_risc_opcodes.py`, `ablation/hpux/pa_risc.py`, `ablation/analyzers/binary_context.py` (`_build_som`), `ablation/analyzers/window_analyzer.py` (`_build_plt_sparc`)
- **Root Cause (`v3.6.0`):** `pa_risc_opcodes.py` lacked PA-RISC 2.0 22-bit wide `b,l` (`subop=5`, `0xE800A000`) and `bve` (`0xE800D000`/`0xE800F000`), while `BinaryContext._build_som()` emitted intra-function `b,l ...,%r0` gotos as bogus `sub_*` call edges (`61.37%` named on `cq_hp11_pa_libratlldap.sl`). Separately, `WindowAnalyzer._build_plt_sparc()` did not mirror `BinaryContext`'s synthetic `ET_REL` `.rela.text` PLT slots.
- **Closure (`v3.7.0`):** Added PA-RISC 2.0 22-bit `b,l` (`clnX`, `link_register=2`) and `bve` (`is_return=True` for `bve (%rp)`), filtered intra-function `b,l ...,%r0` gotos while preserving all `is_true_call` sites and named cross-function tail-calls in `BinaryContext._build_som()`, and mirrored SPARC `ET_REL` `.rela.text` synthetic PLTs in `WindowAnalyzer._build_plt_sparc()`.
- **Verified Proof:**
  - `cq_hp11_pa_libratlldap.sl`: **`6,850/6,850`** PA-RISC 2.0 22-bit `b,l` calls decoded & named, **`1,295`** `bve` returns + **`4`** `bve` calls, **`1,995`** bogus intra-function gotos removed -> named calls surged **`61.37% (4,232/6,896) -> 99.99% (7,132/7,133)`** (`ldap_url_search_direct`: `read_ldap_debug`, `PrintDebug`, `ldap_url_parse`, `get_default_connection`).
  - `tm_sol_sparc_etrel_0_ca_coupler.2.o`: `WA_PLT` **`0 -> 19`** (`19==19` exact, `85/85 = 100.0%` named).
  - `tm_sol_sparc_etrel_1_tmca_trace.2.o`: `WA_PLT` **`0 -> 3`** (`3==3` exact, `68/68 = 100.0%` named).

---

## Verification Artifacts

- **Unit & Integration Tests:** `tests/test_session123_tool_gaps.py` (`9/9` passing; `154/154` across all 16 suites)
- **Deterministic Proof Run:** `/media/cowboy/research/IBM-RE/analysis/session123/20261221T170000Z-session122-tool-gap-closures-proof/` (`input.sha256` `9/9 OK`, `results.sha256` `5/5 OK`, `DIFF_RC=0`, `STDERR_BYTES=0+0`)
- **Live 0-Cloud Proof:** `live/06_live_session123_triage_and_dom.json` (`SHA384SUMS.live OK`)
- **10-Slide Validated Proof Deck:** `Zoe/docs/ablation_session123_tool_gaps_creation_proof.pptx` (`Zoe/evidence/ablation-session123/SHA384SUMS.s123`)
