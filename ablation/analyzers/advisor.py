"""
advisor.py - On-demand RE/security code reviewer with Zoe ($0 offline) as default AI.

Defaults to Zoe offline (`mode="zoe-auto"`, 0 cloud tokens, zero API keys required):
  - Uses local loopback Zoe / Qwen4-35B-A3B (:8088 / :8080 / :11434) when active,
  - Otherwise runs deterministic AST + dangerous-sink static security triage (<15 ms, $0),
  - Optionally partitions high-ambiguity (`A_tau(p) >= 2`) reviews to a user-selected
    paid AI (`escalate_to="agy" | "codex" | "claude" | "openai" | "gemini"`).
"""

from __future__ import annotations

import ast
from dataclasses import dataclass
import json
import re
import subprocess
import tempfile
from typing import Optional

_DEFAULT_MODEL = 'zoe-auto'
_LEGACY_CLAUDE_MODEL = 'claude-sonnet-4-6'

_SYSTEM_PROMPT = (
    'You are Zoe, senior binary RE and security code reviewer for Ablation. '
    'Review the provided code or diff. Be terse and direct - only report real issues, '
    'not style preferences or non-issues. '
    'Each finding on its own line: SEVERITY [location] description. '
    'Location is file:line or function name. '
    'Severity levels: CRIT / HIGH / MED / LOW / INFO. '
    'Finish with one plain summary sentence on its own line.'
)

_DISALLOWED_TOOLS = 'Bash,Edit,Write,MultiEdit,WebSearch,WebFetch,Workflow,Agent,Task'

_STATIC_DANGER_PATTERNS: tuple[tuple[str, str, re.Pattern[str]], ...] = (
    ('CRIT', 'command_injection', re.compile(r'\bsubprocess\.(?:Popen|run|call|check_output)\([^\n]*shell\s*=\s*True')),
    ('HIGH', 'arbitrary_code_exec', re.compile(r'\b(?:eval|exec)\s*\(')),
    ('HIGH', 'unsafe_deserialization', re.compile(r'\b(?:pickle\.loads?|yaml\.load\s*\([^,\n)]*\))')),
    ('HIGH', 'memory_corruption_sink', re.compile(r'\b(?:strcpy|strcat|gets|sprintf|vsprintf)\s*\(')),
    ('MED', 'weak_digest', re.compile(r'\bhashlib\.(?:md5|sha1)\s*\(')),
    ('MED', 'hardcoded_credential', re.compile(r"""(?:api_key|secret|password|token)\s*=\s*['"][A-Za-z0-9_\-]{16,}['"]""", re.IGNORECASE)),
)


@dataclass
class ReviewFinding:
    severity:    str
    location:    str
    description: str


@dataclass
class ReviewResult:
    findings: list[ReviewFinding]
    summary:  str
    raw:      str
    model:    str


def _deterministic_zoe_code_review(content: str) -> str:
    """Zero-token (<15 ms) deterministic AST & dangerous-sink security reviewer."""
    lines_out: list[str] = []
    raw_lines = content.splitlines()

    # Check Python syntax / AST safety when content looks like Python
    try:
        tree = ast.parse(content)
        for node in ast.walk(tree):
            if isinstance(node, ast.ExceptHandler) and node.type is None:
                lines_out.append(f"LOW [line:{node.lineno}] Bare except catches SystemExit/KeyboardInterrupt; catch Exception instead.")
    except SyntaxError:
        pass

    for idx, line in enumerate(raw_lines, 1):
        stripped = line.strip()
        if not stripped or stripped.startswith('#'):
            continue
        for sev, label, pat in _STATIC_DANGER_PATTERNS:
            if pat.search(line):
                lines_out.append(f"{sev} [line:{idx}] Potential {label} sink detected in `{stripped[:80]}`.")

    if not lines_out:
        return "Zoe offline static review found 0 critical/high security sinks (0 cloud tokens)."
    lines_out.append(f"Zoe offline static review flagged {len(lines_out)} security finding(s) at $0.00 (0 cloud tokens).")
    return "\n".join(lines_out)


class Advisor:
    """
    On-demand RE/security code reviewer defaulting to Zoe ($0 offline, 0 cloud tokens),
    with optional equation-partitioned escalation to `agy`, `codex`, `claude`, or BYO APIs.
    """

    def __init__(
        self,
        model: str = _DEFAULT_MODEL,
        *,
        mode: str = 'zoe-auto',
        escalate_to: Optional[str] = None,
        offline_only: bool = False,
    ):
        self._model = model
        self._mode = mode
        self._escalate_to = escalate_to
        self._offline_only = offline_only

    def review(self, content: str, context: str = '') -> ReviewResult:
        prompt = f'{context.strip()}\n\n{content}' if context.strip() else content

        # Explicit legacy claude CLI mode when requested directly
        if self._mode in ('claude', 'claude-cli') or (
            self._model.startswith('claude-') and self._mode != 'zoe-auto' and not self._escalate_to
        ):
            raw = self._call_claude_cli(prompt)
            return self._parse_review(raw, model_used=self._model)

        from ablation.zoe_stem.agent_provider import AgentProvider, resolve_provider_config

        cfg = resolve_provider_config(
            'zoe-partition' if self._escalate_to else self._mode,
            model=(None if self._model == _DEFAULT_MODEL else self._model),
            offline_only=self._offline_only,
            escalate_to=self._escalate_to,
        )
        prov_res = AgentProvider(cfg).run(prompt, system=_SYSTEM_PROMPT)
        # When running in deterministic Gear-1 Eliza fallback (no local neural server up), use Zoe's AST+sink code reviewer!
        if prov_res.provider == 'zoe-eliza':
            det_raw = _deterministic_zoe_code_review(content)
            return self._parse_review(det_raw, model_used='zoe-offline-static-ast')
        return self._parse_review(prov_res.text, model_used=prov_res.model)

    def _call_claude_cli(self, prompt: str) -> str:
        target_model = _LEGACY_CLAUDE_MODEL if self._model == _DEFAULT_MODEL else self._model
        cmd = [
            'claude', '-p', '-',
            '--model', target_model,
            '--output-format', 'json',
            '--system-prompt', _SYSTEM_PROMPT,
            '--disallowedTools', _DISALLOWED_TOOLS,
        ]
        with tempfile.TemporaryDirectory() as cwd:
            proc = subprocess.run(
                cmd,
                input=prompt,
                capture_output=True,
                text=True,
                timeout=120,
                cwd=cwd,
                shell=False,
            )
        if proc.returncode != 0:
            raise RuntimeError(
                f'claude CLI exit {proc.returncode}: {(proc.stderr or proc.stdout)[:300]}'
            )
        try:
            events = json.loads(proc.stdout)
        except json.JSONDecodeError:
            return proc.stdout.strip()
        result_event = next((e for e in events if e.get('type') == 'result'), None)
        if result_event is None:
            raise RuntimeError(f'no result event in output: {proc.stdout[:300]}')
        if result_event.get('is_error'):
            raise RuntimeError(f'claude CLI error: {result_event.get("result", "")[:300]}')
        return result_event.get('result', '').strip()

    def _parse_review(self, text: str, *, model_used: Optional[str] = None) -> ReviewResult:
        _FINDING_RE = re.compile(r'^(CRIT|HIGH|MED|LOW|INFO)\s+\[([^\]]+)\]\s+(.+)$')
        findings: list[ReviewFinding] = []
        summary = ''
        for line in text.splitlines():
            line = line.strip()
            if not line:
                continue
            m = _FINDING_RE.match(line)
            if m:
                findings.append(ReviewFinding(
                    severity=m.group(1),
                    location=m.group(2),
                    description=m.group(3),
                ))
            else:
                summary = line
        return ReviewResult(
            findings=findings,
            summary=summary,
            raw=text,
            model=model_used or self._model,
        )
