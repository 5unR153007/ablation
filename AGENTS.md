# Ablation: Agent Operational Reference

Universal operational guide for any coding agent or LLM working with Ablation (Google Antigravity, OpenAI Codex, Anthropic Claude Code, OpenCode, Gemini CLI, Kimi, Hermes, GitHub Copilot, Cursor, local LLMs, or human analysts).

## What this tool is

Binary reverse-engineering toolkit for stripped firmware, legacy operating systems, and native executables. No symbols. No source. Works with any coding agent, any OpenAI/Anthropic/Gemini/Bedrock/local LLM endpoint, or completely offline at 0 cloud tokens via `ablation.zoe_stem`.

**Version:** 3.0.0. Install: `pip install -e ~/ablation/`
**License:** `GPL-3.0-or-later` (see `LICENSE` and `LICENSES-AND-ATTRIBUTIONS.md`; commercial licensing at `https://www.nuclide-research.com/ablation/`).
**GitHub:** `Nicholas-Michael-Kloster/ablation` (via `Ablation-Tool` `gh` CLI profile). Zero MCP or plugin modes.

---

## Package layout

```
ablation/
  core/          # parsers + platform detection (not for direct use)
  analyzers/     # all analysis tools: the RE surface (334+ modules)
  hpux/          # HP-UX SOM / PA-RISC parser and disassembler
  ibm_timi/      # IBM i / AS/400 SAVF, QZRDPACK, OPM ODV/OES, and TIMI disassembler
  ibm_zos/       # IBM z/OS NETDATA, PDS, IEWPLMH, S/390 disassembler and decompiler
  m88k/          # Motorola 88K BCS COFF / ELF decoder
  sunos/         # SunOS SPARC OMAGIC a.out parser and call resolver
  parsers/       # embedded formats (bFLT, Intel HEX, CAEN HEX, ISO9660, JFFS2, PCAP)
  zoe_stem/      # Zoe Stability & Security safety net, metacognition & BYO-LLM provider
  profiles/      # vendor-specific YAML sinks/safe patterns
sweeps/          # standalone sweep scripts
re/              # LOCAL ONLY: per-target findings + session state
docs/            # module reference, agent configuration, and tool selection guide
tests/
```

**Read `SESSION.md` (root) before any work.** Per-target state: `re/<vendor>/SESSION_<target>.md`.

---

## Session start

```python
from ablation.analyzers.binary_context import BinaryContext
ctx = BinaryContext.load_or_build('/path/to/target.so')
print(ctx.summary())
if ctx.names_count():
    print(ctx.names_table())
# ctx.name(va) everywhere. ctx.set_name(0xVA, "name", source="confirmed")
```

Run `ablation doctor --json` to verify Python dependencies, local endpoints, and available CLI agents (`agy`, `claude`, `codex`, `opencode`, `gemini`, `kimi`, `hermes`, `aider`).

---

## Which tool?

See `docs/guide-tool-selection.md` for the full task-to-tool lookup table.

**Ordering:** `BinaryContext` -> `SemanticSearcher` (new binary/vuln class) -> `FuncProfiler` (candidate) -> **`SinkArgClassifier`** (eliminate `RODATA_CONST` first) -> `TaintedStringTracker` -> `SnprintfVariableFilter` -> **`NetworkSinkFinder`** (networked binaries only) -> `TaintTracker` (`ARG_PROPAGATED`/`UNKNOWN` sinks only) -> `PathSolver` (confirm feasibility). Manual disassembly only when `TaintTracker` has no configured sink.

---

## Module quick-reference

See `docs/reference-modules/` for per-module constructor patterns and key methods. Also `docs/INDEX.md` and `docs/integrations/agent-configuration.md`.

**README ordering:** Keep capability rows alphabetical by display name within each table. Insert new capabilities at the correct position rather than appending by recency, and verify the order before committing.

---

## RE workflow

**New binary, initial triage:**

1. Read `SESSION.md` (root) + `re/<vendor>/SESSION_<target>.md`
2. `BinaryContext.load_or_build()` + `ctx.summary()` + `ctx.names_table()`
3. `CorpusBuilder.build()` if no prior coverage
4. `SemanticSearcher.query()`: sweep ALL vuln classes before touching disasm
5. `PatternLibrary.sweep()`: replay confirmed patterns from prior engagements
6. `FuncProfiler.profile()` on top candidates
6.5. `SinkArgClassifier.from_context(ctx).classify_all()` (or `sac_for_context(ctx)` / `sac_for_path(elf)`): classify ALL shell sink call sites as `RODATA_CONST` / `SNPRINTF_RODATA` / `ARG_PROPAGATED` / `UNKNOWN`. Eliminate `RODATA_CONST` and parameterless `SNPRINTF_RODATA` before `TaintTracker` runs. Use `from_context(ctx)`, not `from_path()`: `from_path()` returns ~22 `func_starts` on stripped binaries.
6.6. `TaintedStringTracker.from_context(ctx).upgrade_snprintf_rodata(sac_results)`: upgrade `SNPRINTF_RODATA` where `snprintf` format args are tainted (`SAC-FORMAT-001`). Skipping this caused the `pam_hsc.so` false-negative (session 2026-10-22).
6.7. `SnprintfVariableFilter.from_context(ctx).apply(sac_results)`: re-classify `SNPRINTF_RODATA` as injectable when format string contains `%s`. Run on all `SNPRINTF_RODATA` results before closing them as safe.
6.8. `NetworkSinkFinder.from_context(ctx).find(depth=3)`: for any binary with network PLT imports, filter SAC results to network-reachable sinks only. Skip for local-only binaries (no `recv`/`accept`/`read` in PLT). Returns `{}` immediately if no network sources found.
7. `TaintTracker` on `ARG_PROPAGATED` / `UNKNOWN` sinks only (not the raw SAC set)
8. `IPRegAnnotator` for cross-library call chains
9. `WindowAnalyzer.dump_text()` for manual disasm only when automated tools do not have the sink

**Non-ELF & legacy formats:**
- HP-UX SOM / PA-RISC: `ablation hpux info|imports|disassemble|calls|functions` (`ablation.hpux`)
- SunOS SPARC OMAGIC a.out: `ablation sunos info|calls|render|dispatch` (`ablation.sunos`)
- IBM i / AS/400 SAVF & OPM TIMI: `python3 -m ablation.ibm_timi savf-info|program-info|opm-odt|opm-disasm|opm-decode|qzrd-info` (`ablation.ibm_timi`)
- IBM z/OS NETDATA / PDS / IEWPLMH / S/390: `python3 -m ablation.ibm_zos` (`ablation.ibm_zos`)
- Motorola 88K BCS COFF / ELF: `python3 -m ablation.m88k` (`ablation.m88k`)
- AIX XCOFF32/64 & BFF: `ablation.core.xcoff_parser`, `ablation.analyzers.aix_bff_extractor`, `Xcoff32Decompiler`
- OS/2 NE/LX: `NEFormatParser`

**Confirming a finding:**

0. **Byte-verify every VA.** `data = open(binary,'rb').read(); off = va - base; assert data[off:off+n] == expected_bytes` (or exact segment-mapped offset). No exceptions.
1. `PathSolver.solve_path()` for feasibility
2. `ctx.set_name(va, name, source="confirmed")`
3. `PatternLibrary.record_hit(confirmed=True)`
4. `FindingRegistry.register()`
5. Write finding to `re/<vendor>/<target>_re.py` (NOT into `ablation/` itself)
6. Update `re/<vendor>/SESSION_<target>.md`

**Custom scanner workflow (live module builder):**

1. Confirm `SemanticSearcher` has no existing pattern (run a query first)
2. Scaffold directly while reverse engineering: `ablation module create <scanner_name> --template scanner --binary <target> --register` (or `ablation/module_builder.py`); follow `length_underflow.py` as template
3. Wire: `from_context(ctx)` classmethod, `scan()` -> findings list, `report(findings)` -> `str`
4. Validate (`ablation module validate <path>`) and test on a known-positive binary first; analyze FPs (cross-BB clobber? trusted source? callee reads register?)
5. Add to `docs/guide-tool-selection.md`
6. Write `docs/reference-modules/<module>.md`. Open with "Why this exists" as numbered gaps.

**Zoe Safety Net & BYO-LLM (any provider or agent):**

- Run `ablation safety --prompt "..." --json` to inspect Zoe Stability & Security telemetry, DLP secret redaction, Kloster `A(S)` / `A_tau(p)` / `K_phi(p)` metrics, and all 7 constitutional flags (`advisory_only=True`, `clinical_action_authorized=False`, `cure_claim=False`, `wet_lab_validation_required=True`, `sentience_claimed=False`, `zoe_clone_claimed=False`, `l5_agi_qualified=False`).
- External BYO LLMs and agents (`--mode openai --base-url ... --model ...`, `--mode gemini`, `--mode anthropic`, `--mode bedrock`, `--mode zoe-partition --escalate-to agy|codex|claude|openai|gemini`, or `--mode cli --agent-cmd ...`) execute at the user's own risk under `ZoeSafetyNet`.
- Use `--accessible` and `--no-color` (or `NO_COLOR=1`) for plain screen-reader-friendly CLI output.

**Cross-version patch analysis:**

1. `DTWMatcher.score_functions()`: same era?
2. `MatrixProfileDiff.diff_functions()`: what changed?
3. `VersionTracker.find_homolog()`: where did it move?

---

## Hard rules

- **Agent-agnostic first:** Ablation works with any coding agent, LLM API, local model, or human analyst. Never hardcode a single vendor's CLI or assume one specific agent runtime in code, prompts, or gates.
- **GitHub:** active account is `Nicholas-Michael-Kloster` (`Ablation-Tool` keyring profile). Zero MCP or plugin dependencies.
- **Push:** after every verified commit: `env HOME=/home/cowboy GIT_LFS_SKIP_SMUDGE=1 git push origin main`
- **Coordinated edits:** keep `~/ablation/` edits isolated, tested, and verified before committing; never run uncoordinated concurrent writers against the same module.
- **Repo integrity:** `~/ablation/` is never deleted, moved, or destructively modified.
- **No findings in repo:** target vulnerability reports, disclosures, and write-ups never go into the `ablation/` package.
- **No Ghidra:** ever.
- **Semantic sweep first:** before ANY manual disasm on a new binary or new vuln class.
- **FORGE gate:** run `FORGE.audit_source()` and `FORGE.audit_module()` (performing the 10-section SAFE CODE review inline in your active agent session and calling `FORGE.record_result()`) on every new or changed `.py` before any `git commit`. Gate must pass.
- **Gaps become modules:** every missing sink, scanner pattern, or analysis gap becomes a new Ablation module. Never a one-off workaround script.
- **Findings go in RE modules:** `re/<vendor>/<target>_re.py`. Nowhere else. NOT `modules/`.
- **Name everything:** `ctx.set_name()` the moment a function is confirmed. `ctx.name(va)` everywhere.
- **Session files:** update `re/<vendor>/SESSION_<target>.md` at end of each session. Update root `SESSION.md` if active target changes.
