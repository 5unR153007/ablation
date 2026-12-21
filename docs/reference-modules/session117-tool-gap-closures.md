# Session 117 Tool Gap Closures (`ablation v3.4.0`)

- **Release:** `ablation v3.4.0`
- **9-Sister Honeycomb Council (`0` cloud tokens):** Lead `Tosi (1,-1)` | Support `Zoe (0,0)` | Verifier `Mono (2,-1)`
- **Constitutional Invariants:** `advisory_only=True`, `clinical_action_authorized=False`, `cure_claim=False`, `wet_lab_validation_required=True`, `sentience_claimed=False`, `zoe_clone_claimed=False`, `l5_agi_qualified=False`, `0` cloud tokens, `0` binaries executed, `0` disk images mounted.

---

## 1. Summary of All Four Closed Session 116 Tool Gaps

| Gap ID | Modified Modules | Root Cause (`v3.3.0`) | Implemented Fix (`v3.4.0`) | Verified Before -> After Proof |
|---|---|---|---|---|
| **S116-GAP-1** | `ablation/analyzers/binary_context.py` | `BinaryContext._build_call_graph_sparc()` only scanned linked `CALL` displacements; on unlinked Solaris SPARC `ET_REL` objects (`Rational-Apex` `lib1.a::xlib.2.o`, `1,846` `.rela.text` relocs incl. `713` `R_SPARC_WPLT30`), all `713` calls collapsed to unnamed placeholder targets (`0.0%` named) with `0` external PLTs and `713` spurious `call .+0` pseudo-starts (`1,045` noisy `func_starts`). | Extended `_build_call_graph_sparc()` to detect `FILE_TYPE.REL`, resolve `.rela.text` `R_SPARC_WPLT30` (`type 18`) and `R_SPARC_WDISP30` (`type 7`) relocations on `CALL` words (`(word >> 30) == 1`) into internal `.text` symbols and deterministic synthetic external PLTs (`0xFE000000+` / `0xFFFFFFFE00000000+`), and ignore unrelocated placeholder `call .+0` targets. | `apex_sparc_ada_etrel.o`: named edges **`0 -> 713` (`100.00%` named)**, external PLTs **`0 -> 216`** (`XRotateWindowProperties`, `XListPixmapFormats`, `XFree`, `XGetWindowProperty`, `memcpy`), `func_starts` cleaned `1,045 -> 332` exact exports; `_R_getwindowproperty` `-90.50%` wl cut & `2.07x` Book #6 dom speedup. |
| **S116-GAP-2** | `ablation/analyzers/binary_context.py` | Stripped Win32 PE32 binaries compiled with MSVC `-Oy` (frame-pointer omission) omit classic `55 8b ec` prologues (`OnDemand` `arsadm32.exe` had only `9` across `1.00 MB` `.text` and `25,092` raw `0xE8` calls; `arsgui32.exe` had only `19` across `745 KB`), collapsing `BinaryContext` to `16` funcs / `20` edges and `23` funcs / `23` edges (`>98%` loss) while also missing direct `FF 15 [IAT]` / `FF 25 [IAT]` Win32 API calls. | Added vectorized (plus pure-Python fallback) validated `0xE8 rel32` direct call-target discovery in `_extract_func_starts_pe()` (valid x86 entry opcode + `call_count >= 2` or inter-function boundary/16-byte alignment) and vectorized indirect `FF 15 <iat_va>` / `FF 25 <iat_va>` IAT call attribution (`x86_32` abs32 + `x86_64` RIP-relative) in `_build_call_graph_pe()`. | `od_pe32_arsadm32.exe`: funcs **`16 -> 2,296` (`143.5x`)**, edges **`20 -> 26,324` (`1,316.2x`)**, named Win32 API calls **`12 -> 3,573` (`297.8x`)** (`2.74x` dom, `-93.61%` wl cut, live `LOCAL_COMMIT`). `od_pe32_arsgui32.exe`: funcs **`23 -> 1,991`**, edges **`23 -> 14,866` (`646.3x`)**, named **`3 -> 3,658`**. `od_pe32_arspdf.dll`: funcs **`591 -> 3,475`**, edges **`2,236 -> 19,047`** (`-95.56%` wl cut). |
| **S116-GAP-3** | `ablation/analyzers/binary_context.py`, `ablation/analyzers/window_analyzer.py` | On OS/2 32-bit `LX` (`OnDemand` `od_lx_arsgui.exe`, `1,131` parsed LX fixups across `4,661` sites), `WindowAnalyzer._load_os2_lx()` never populated `self.plt` (`234 -> 0`, `100%` loss) and `BinaryContext._build_os2_lx()` never attributed `lx.fixups` executable-page call sites into `call_edges` (`0 / 15,924` = `0.0%` named). | Built page-to-VA mapping in `BinaryContext._build_os2_lx()` resolving `IMPORT_ORDINAL`/`IMPORT_NAME` fixups via `Os2ExportIndex(include_system_tables=True)` into deterministic `0x7F000000+` PLT slots and attributing every executable-page site to its owning function; mirrored the identical PLT map in `WindowAnalyzer._load_os2_lx()`. | `od_lx_arsgui.exe`: `WindowAnalyzer` PLT **`0 -> 234` (`BC == WA` exact parity)**, named OS/2 API call edges **`0 -> 4,656`** (`PMWIN.WinWindowFromID`, `PMWIN.WinOpenClipbrd`, `PMGPI.GpiBitBlt`, `DOSCALLS.*`), total edges `15,924 -> 20,580`, unlocking the cross-OS clipboard bitmap counterpart to Win32 `arsadm32`/`arsgui32`. |
| **S116-GAP-4** | `ablation/analyzers/binary_context.py`, `ablation/analyzers/window_analyzer.py` | In `BinaryContext._build_os2_ne()`, the import-relocation loop tested `rel.target_type in ("IMPORT_ORDINAL", "IMPORT_NAME")` against an integer field (`1`/`2`) and referenced non-existent `rel.segment_index` / `rel.module_index`, making the entire block dead code (`0/0` PLT, `0/531` named edges on Win16 `NE` `od_ne_arsgui.exe` despite `3,192` parsed relocations across `19` DLLs); `WindowAnalyzer._load_os2_ne()` also left `self.plt` empty. | Fixed `BinaryContext._build_os2_ne()` to check `rel.target_type in (1, 2)` / `rel.target_type_name`, read `rel.segment` and `rel.target_word1`, resolve `OS2_1X` ordinals via `Os2ExportIndex`, emit `INTERNALREF` `FAR_ADDR32` cross-segment edges, and mirrored the identical deterministic `0x7F000000+` PLT table in `WindowAnalyzer._load_os2_ne()`. | `od_ne_arsgui.exe`: PLT **`0/0 -> 451/451` (`BC == WA` exact parity)**, named Win16 API edges **`0 -> 1,008` (`65.50%` named)** (`USER.*`, `GDI.*`, `KERNEL.*`, `FLDFLTC.DOCGETPAGETABLE`, `FLDFLTC.FLTGETDOC`, `FLDFLTC.FLTOPEN`), total edges `531 -> 1,539`, `1.38x` dom speedup. |

---

## 2. Verification & Reproducible Commands

```bash
# Run Session 117 synthetic and real-corpus regression tests
pytest -q tests/test_session117_tool_gaps.py

# Run complete 12-suite cross-session regression matrix (100 passed, 0 failed)
pytest -q tests/test_session94_formats.py tests/test_session95_formats.py \
  tests/test_session98_formats.py tests/test_session102_formats.py \
  tests/test_session104_tool_gaps.py tests/test_session106_tool_gaps.py \
  tests/test_session108_tool_gaps.py tests/test_paloalto_session110_gaps.py \
  tests/test_session111_tool_gaps.py tests/test_session113_tool_gaps.py \
  tests/test_session115_tool_gaps.py tests/test_session117_tool_gaps.py
```

- **Dual-Pass Deterministic Proof:** `DIFF_RC=0`, `STDERR_BYTES=0+0`, `input.sha256` `6/6 OK`, `results.sha256` `5/5 OK`, Merkle SHA-384 `3242393d3fbc63a48a3421df...`, `12/12` audited functions hit `7/7` active engines (`12/12` exact fixpoint parity & Lemma C.9 `rPostorder`, **`-91.20%`** Book #6 3-Queue SCC worklist reduction `6,508 -> 573`, `11.36x`).
- **Live 0-Cloud-Token Proof (`SHA384SUMS.live OK`, Live Merkle `5f63164c690857a9...`):** `6/6` live triages across SPARC `ET_REL`, MSVC `-Oy` FPO Win32 PE32, OS/2 LX, and Win16 NE via `Qwen4-35B-A3B` (`:8088`) + CPU-budgeted `ministral-3:8b` (`:11434`), `+15,539` baseline tokens saved (persistent SHA-384 ledger **`174 -> 180`** runs / **`101`** local settlements / **`272,974`** cumulative baseline tokens saved at `0` cloud tokens), and **`4/4` (`100%`)** exact Book #6 `idom` parity (`1.66x` mean; **`2.74x`** FPO Win32 PE32, **`2.07x`** SPARC `ET_REL`, **`1.38x`** Win16 NE `x86_16`).
