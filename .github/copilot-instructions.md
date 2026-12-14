# Ablation: Repository Instructions

Read `AGENTS.md` at the repository root for the canonical, agent-agnostic operational reference for Ablation.

Key rules:
- Start binary triage with `BinaryContext.load_or_build()`, `SemanticSearcher`, `PatternLibrary`, `FuncProfiler`, `SinkArgClassifier.from_context(ctx)`, `TaintedStringTracker`, `SnprintfVariableFilter`, `NetworkSinkFinder`, `TaintTracker`, and `PathSolver`.
- Consult `docs/guide-tool-selection.md` and `docs/reference-modules/` before writing new scanners or decoders; use `ablation.hpux`, `ablation.sunos`, `ablation.ibm_timi`, `ablation.ibm_zos`, and `ablation.m88k` for legacy/non-ELF targets.
- Byte-verify every confirmed VA; keep target findings in `re/<vendor>/<target>_re.py`, never inside `ablation/`.
- Run `FORGE.audit_source()` and `FORGE.audit_module()` (with `FORGE.record_result()`) before committing Python changes.
- Keep Ablation vendor-neutral across all coding agents, LLM APIs, and local models, and preserve all 7 constitutional flags (`advisory_only=True`, `clinical_action_authorized=False`, `cure_claim=False`, `wet_lab_validation_required=True`, `sentience_claimed=False`, `zoe_clone_claimed=False`, `l5_agi_qualified=False`).
