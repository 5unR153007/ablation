# Ablation: Gemini & Antigravity Entry Point

Read `AGENTS.md` in this repository root as the canonical, agent-agnostic operational reference for Ablation.

## Quick start

1. Read `AGENTS.md`, `SESSION.md`, and `docs/guide-tool-selection.md` before starting reverse-engineering or module work.
2. Run `ablation doctor --json` to inspect local Python dependencies, loopback LLM endpoints, and available CLI agents (`agy`, `claude`, `codex`, `opencode`, `gemini`, `kimi`, `hermes`, `aider`).
3. Follow the canonical RE pipeline (`BinaryContext` -> `SemanticSearcher` -> `PatternLibrary` -> `FuncProfiler` -> `SinkArgClassifier` -> `TaintedStringTracker` -> `SnprintfVariableFilter` -> `NetworkSinkFinder` -> `TaintTracker` -> `PathSolver`), byte-verify every confirmed VA, and keep target findings in `re/<vendor>/<target>_re.py`.
4. Run `FORGE.audit_source()` and `FORGE.audit_module()` / `FORGE.record_result()` on every new or modified Python module before committing.
5. Keep all edits, docs, and prompts agent-agnostic and preserve all 7 constitutional flags (`advisory_only=True`, `clinical_action_authorized=False`, `cure_claim=False`, `wet_lab_validation_required=True`, `sentience_claimed=False`, `zoe_clone_claimed=False`, `l5_agi_qualified=False`).
