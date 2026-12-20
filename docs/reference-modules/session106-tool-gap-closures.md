# Session 106: Tool Gap Closures (Alpha ECOFF .got, XCOFF32 Strings, x86-16 ROM Trampoline/Jump-Table CFGs, RE String Recovery & 2026 Multi-Family Model Constellation)

Pure-stdlib and core-analyzer engineering fixes closing all 4 field tool gaps surfaced during IBM-RE Session 105, paired with a deterministic 10-vendor, 27-model local Open-Weight Model Constellation (`ablation.zoe_stem.model_constellation`) mapped onto the 9 canonical Zoe Sisters. Zero target binaries executed, zero disk/ISO images mounted, zero cloud tokens spent, and full constitutional advisory invariants preserved (`advisory_only=True`, `clinical_action_authorized=False`, `cure_claim=False`, `wet_lab_validation_required=True`, `sentience_claimed=False`, `zoe_clone_claimed=False`, `l5_agi_qualified=False`).

## 1. Summary of All Four Tool Gap Creations + Multi-Family Constellation

| Gap ID | Module(s) Modified | Root Cause (Session 105) | Engineering Creation (Session 106) | Verified Before -> After Proof |
|---|---|---|---|---|
| **GAP-1** | `ablation/analyzers/binary_context.py`, `ablation/analyzers/window_analyzer.py` | `_build_alpha_ecoff()` and `_load_alpha_ecoff()` registered `sym.got_va` in `plt` only for `sym.is_undefined` imports, and `BinaryContext.callees_of()` discarded resolved edge labels whenever `self.name(tva)` fell back to raw hex, dropping 49,397 resolved symbols across 3 Tru64 Alpha TWS binaries. | Registered all `.dynsym` `got_va` entries (both external and defined/statically linked functions) plus `call_sites` `.got` names into `plt`, and updated `BinaryContext.callees_of()` to preserve format-resolved non-hex edge labels. | Across Alpha TWS (`netman`, `mailman`, `batchman`): **`19,982 -> 69,379` named callees (`+49,397`, `3.47x`, `0` lost labels)**; `TWS_SSL_connect`: `0 -> 8` named OpenSSL callees (`anchors 1 -> 15`, live `LOCAL_COMMIT CRYPTO_AUTH` `D_K=0.00444`); `send_the_mailBDMFT`: `2 -> 23` named callees (`anchors 3 -> 24`, `8.0x`). |
| **GAP-2** | `ablation/analyzers/binary_context.py`, `ablation/analyzers/window_analyzer.py` | `WindowAnalyzer._load_xcoff()` scanned only `.data` using a fragile `0x00`-split loop, and `BinaryContext._build_xcoff()` ignored `.rodata`/`.rdata` and AIX/XLC embedded `.text` string pools, returning only `1` string on `ppc_iplrom_1997.xcoff`. | Added `_extract_embedded_text_strings_into()` + `_is_plausible_text_string()` (NUL-terminated high-signal text filter rejecting 4-byte opcode coincidences) and wired `.data`/`.rodata`/`.text` scanning into both `BinaryContext._build_xcoff()` and `WindowAnalyzer._load_xcoff()`. | `ppc_iplrom_1997.xcoff`: **`1 -> 3,362` strings (`3,362x`)** with exact `BinaryContext == WindowAnalyzer` parity (`3,362 == 3,362`), recovering IBM 7000 microcode banners, SCCS headers, and PowerPC traceback/driver symbols (`iplc` anchors `18 -> 22`, live `LOCAL_COMMIT`). |
| **GAP-3** | `ablation/zoe_stem/re_pipeline.py` | `build_intra_function_cfg()` inspected only one contiguous window, stopping before `$PnP` ROM trampoline targets (`0x15: jmp 0x12c`) and treating real-mode `x86_16` `jmp word ptr cs:[bx + 0xDISP]` inline switch tables as bogus instructions (`1/4` reachable blocks). | Added `collect_function_disasm()` (up to 2-hop leading unconditional jump trampoline following + paragraph-aligned real-mode `x86_16` inline `cs:` jump-table decoder) and `extra_edges` support in `build_intra_function_cfg()`. | `rom_madge_multi::_rom0_init_target`: **`0 -> 88` edges, `1 -> 39` reachable blocks (`39x`), `0/7 -> 7/7` engines** (`-87.05%` Book #6 worklist cut `826 -> 107`, `1.44x` dom); `7526b323::sub_aa32`: `2 -> 46` edges, **`1/4 -> 25/25` blocks (`100%`, `25x`)** via 64-entry `cs:` table; bonus 43-entry `cs:` table on `7526b323::sub_191f4`: **`13/49 -> 43/45` blocks (`95.6%`)**, `1.48x` dom. |
| **GAP-4** | `ablation/zoe_stem/re_pipeline.py` | `triage_function()` and `_pick_default_functions()` called nonexistent `ctx.strings_for_func()` (`AttributeError`) and `ctx.strings_near(..., window=256)` (`TypeError` + tuple mismatch), silently dropping `100%` of function strings across all architectures. | Added `_extract_ctx_strings()` calling `ctx.strings_in_func()` first, then filtered `ctx.strings_near(va, 256)` via `_is_plausible_text_string()` plus inline `; "..."` disassembly annotations, keeping `sparse_evidence_guard` intact against opcode noise (`"AFG;~"`). | `ppc_cd7200::sub_44e0`: `[] -> ["init_phandle_array"]` (`anchors 0 -> 1`, live `LOCAL_COMMIT`); `rom_madge_multi@0x3`: `[] -> 6` BootROM strings (`anchors 1 -> 9`); `rom_7526b323@0x32`: copyright banner recovered; stripped `7526b323::sub_aa32` & `7527v122::sub_110d2` still caught `2/2` live (`sparse=True -> ESCALATE_CRUX`). |
| **CONSTELLATION** | `ablation/zoe_stem/model_constellation.py`, `router.py`, `re_pipeline.py`, `cli.py` | Cross-family consensus defaulted only to `:8088` Qwen4 + `:11434` `gemma4:e4b` with no role-aware discovery across newly released 2026 Google, Alibaba, NVIDIA, OpenAI, Ai2, IBM, Mistral, Perplexity, and Recursive open-weight models. | Created pure-stdlib `LOCAL_MODEL_CONSTELLATION` (27 models across 10 independent vendor families mapped onto the 9 Zoe Sisters), `discover_constellation()`, `select_model_for_role()`, `select_cross_family_panel()`, and `ablation zoe-re --auto-peer --peer-role`. | Zero-token deterministic routing across Google (`gemma4:26b/12b/e4b/e2b`, `medgemma2`, `embeddinggemma-biomed`, `functiongemma`, `shieldgemma:2b`), Alibaba (`Qwen4-35B-A3B`, `qwen3-coder:30b`, `qwen3.5`, `qwen3-embedding`), NVIDIA (`nemotron-3.5-decision`, `nemotron-3-nano`), OpenAI (`gpt-oss:20b`), Ai2 (`molmo3`), Recursive (`flint-1.1`), Mistral (`ministral-3:8b`), IBM (`granite4:3b`), and Perplexity (`pplx-decider-flash`). |

## 2. Aggregate Verified Proof Metrics

- **Unit & Regression Tests:** `110 passed, 2 skipped` (`0` failed) across `tests/test_session106_tool_gaps.py`, `tests/test_session104_tool_gaps.py`, `tests/test_session102_formats.py`, `tests/test_alpha_ecoff.py`, `tests/test_zoe*.py`, `tests/test_whitebox*.py`, `tests/test_cfg_builder.py`, `tests/test_window_analyzer*.py`, and `tests/test_xcoff*.py`.
- **Dual-Pass Reproducible IBM-RE Run (`session106`):** `RC1=0`, `RC2=0`, `DIFF_RC=0`, `STDERR_BYTES=0+0`, `results.sha256` `5/5 OK`, all `4/4` bare-metal `x86_16` ROM targets hitting `7/7` active inverse-spine engines (`45/45` = `100%` across Session 105).
- **Live Loopback Verification (`0` Cloud Tokens):** `8/8` targeted functions verified live against Qwen4-35B-A3B (`:8088`) + Ollama `gemma4:e4b` (`:11434`), logging `+8` SHA-384 receipts (`SHA384SUMS.live OK`, Merkle `b6de146a66ab0531...9a5f14a9`, persistent SQLite/JSONL ledger `79` total events), `3` clean `LOCAL_COMMIT`s (`alpha_netman::TWS_SSL_connect`, `iplrom1997::iplc`, `cd7200::sub_44e0`), and `2/2` stripped bare-metal `sparse_evidence_guard` catches (`7526b323::sub_aa32`, `7527v122::sub_110d2`).
- **Newly Unlocked `x86_16` Book #6 Dominator Benchmark (`4/4` `100%` exact `idom` parity):** `1.31x` mean speedup (`1.48x` on `7526b323::sub_191f4`, `1.44x` on `madge_multi::_rom0_init_target`, `1.40x` on `7527v122::sub_110d2`).

## 3. CLI & Python Usage

```bash
# Re-run all Session 106 tool-gap and constellation tests
python3 -m pytest tests/test_session106_tool_gaps.py tests/test_session104_tool_gaps.py tests/test_alpha_ecoff.py tests/test_xcoff*.py -q

# Auto-select strongest installed cross-family Ollama peer for multi-ISA Zoe + Ablation triage
ablation zoe-re /path/to/binary --va 0x120120e00 --auto-peer --peer-role re_peer_consensus --json
```

```python
from ablation.zoe_stem import (
    ZoeReConfig,
    collect_function_disasm,
    discover_constellation,
    probe_local_endpoints,
    select_cross_family_panel,
    select_model_for_role,
    triage_function,
)

probe = probe_local_endpoints()
print(probe["constellation"]["by_vendor"])
peer = select_model_for_role("re_peer_consensus", probe["ollama"]["models"], exclude_vendor="Alibaba")
res = triage_function("/path/to/tws_osf_alpha_netman", va=0x120120E00, config=ZoeReConfig(ollama_model=peer))
```
