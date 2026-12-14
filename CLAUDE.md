# Ablation: Claude Code Entry Point

@AGENTS.md

The canonical, agent-agnostic operational reference for Ablation lives in `AGENTS.md` (shared across Google Antigravity, OpenAI Codex, Anthropic Claude Code, OpenCode, Gemini CLI, Kimi, Hermes, GitHub Copilot, and any other coding agent or LLM).

## Quick start (for tools that do not expand `@AGENTS.md`)

1. Read `AGENTS.md`, `SESSION.md`, `docs/guide-tool-selection.md`, and `re/<vendor>/SESSION_<target>.md`.
2. Start every binary session with `BinaryContext.load_or_build()` -> `SemanticSearcher.query()` -> `PatternLibrary.sweep()` -> `FuncProfiler` -> `SinkArgClassifier.from_context(ctx)` -> `TaintedStringTracker` -> `SnprintfVariableFilter` -> `NetworkSinkFinder` -> `TaintTracker` -> `PathSolver`.
3. Byte-verify every confirmed VA before recording findings in `re/<vendor>/<target>_re.py`.
4. Run `FORGE.audit_source()` and `FORGE.audit_module()` (recording inline 10-section SAFE CODE reviews via `FORGE.record_result()`) before committing any Python module change.
5. Preserve all 7 constitutional flags (`advisory_only=True`, `clinical_action_authorized=False`, `cure_claim=False`, `wet_lab_validation_required=True`, `sentience_claimed=False`, `zoe_clone_claimed=False`, `l5_agi_qualified=False`).
6. Pricing: single flat **$200 one-time purchase** (teams & updates included; zero free tier, zero subscriptions; zero MCP or plugin modes).
