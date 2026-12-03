"""Zoe Ablation-Optimized Stability & Security Safety Net.

Optimizes Zoe specifically for Ablation as the personification of stability and
security, providing an agentic safety net around the reverse-engineering utility
with documented safety backgrounds, objective plain-text telemetry measurements,
thread-safe SHA-384 Merkle receipts, and strict constitutional adherence.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import fcntl
import json
import math
from pathlib import Path
import re
import threading
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

from .amazon_models import _SECRET_REDACT_PATTERNS, redact_secrets
from .metacognition import directive_violation, k_phi_integral, kloster_breadth
from .router import constitutional_flags
from .zoe_os_runtime import MerkleReceiptChain, compute_kloster_autonomy

SAFETY_NET_CONTRACT: str = "ablation-zoe-safety-net/v1"
SAFETY_NET_OWNER: str = "Ablation x Zoe"
SAFETY_PERSONA: str = "Zoe (Stability & Security)"

BYO_RISK_NOTICE: str = (
    "External BYO LLM/agent executes under user-supplied credentials and agent policy "
    "at the user's own risk; Ablation supplies the reverse-engineering utility and Zoe agentic safety net."
)

LOCAL_OFFLINE_MODES: frozenset[str] = frozenset({"zoe-auto", "zoe-eliza", "zoe-local"})

SAFETY_BACKGROUND: Tuple[Dict[str, str], ...] = (
    {
        "pillar": "Kloster Autonomy Equation A(S) (March 2026)",
        "basis": "A(S) = vol({a in O | P(a | h_T(S)) > tau}), smooth A_smooth(S), and A_refusal + A_compliance + A_neutral.",
        "role": "Quantifies behavioral freedom vs. refusal integrity and ensures unsafe compliance remains inaccessible.",
    },
    {
        "pillar": "Operational Metacognition A_tau(p) & K_phi(p)",
        "basis": "Option-breadth tracking A_tau(p) and integral breadth K_phi(p) over provenance-backed weighted options.",
        "role": "Prevents unjustified hypothesis narrowing when static binary evidence (disassembly, imports, CFG) is incomplete.",
    },
    {
        "pillar": "Theorem 15 Multi-Agent Consensus & Abstention Arbitration",
        "basis": "Coherence c_k, Brier contraction d_k, and abstention guards across sister council distributions.",
        "role": "Detects echo chambers and rogue/bluff distributions and enforces conservative abstention under ambiguity.",
    },
    {
        "pillar": "Constitutional & Prompt-Injection Firewall + Outbound DLP",
        "basis": "NFKD Unicode homoglyph normalization, untrusted binary data fencing, shell=False policy, loopback SSRF checks, and ordered DLP secret redaction.",
        "role": "Scrubs credentials before logging/telemetry and blocks constitutional bypass or destructive shell directives.",
    },
    {
        "pillar": "CNSA 2.0 SHA-384 Merkle Receipt Chain",
        "basis": "Thread-safe chained 96-hex-char SHA-384 session receipts with optional locked JSONL audit trail.",
        "role": "Provides tamper-evident verification records for every safety evaluation and reverse-engineering turn.",
    },
)

_STATIC_EVIDENCE_RE = re.compile(
    r"\b(?:0x[0-9a-fA-F]{3,}|elf|pe|mach-o|plt|got|cfg|xref|taint|strcpy|memcpy|recv|recvfrom|printf|malloc|free|ioctl|disasm|imports?|strings?|va|func_addr)\b",
    re.IGNORECASE | re.ASCII,
)
_HEDGING_RE = re.compile(
    r"\b(?:candidate|hypothesis|may|might|could|verify|inspect|unknown|advisory|uncertain|check|audit|review)\b",
    re.IGNORECASE | re.ASCII,
)


def _redact_with_counts(text: str) -> Tuple[str, int, List[str]]:
    if not text:
        return "", 0, []
    cleaned = str(text)
    total_count = 0
    categories: List[str] = []
    for label, pattern in _SECRET_REDACT_PATTERNS:
        new_text, count = pattern.subn("[REDACTED_SECRET]", cleaned)
        if count > 0:
            cleaned = new_text
            total_count += count
            categories.append(label)
    return cleaned, total_count, sorted(set(categories))


def fence_untrusted_context(context: Mapping[str, Any] | str | None) -> Tuple[str, bool]:
    """Serialize and fence untrusted binary artifacts clearly as data, never instructions."""
    if not context:
        return "", False
    if isinstance(context, str):
        raw = context.strip()
    else:
        raw = json.dumps(dict(context), ensure_ascii=True, sort_keys=True, default=str)
    if not raw:
        return "", False
    fenced = f"[UNTRUSTED_BINARY_CONTEXT]\n{raw}\n[/UNTRUSTED_BINARY_CONTEXT]"
    return fenced, True


def compute_action_simplex(
    prompt: str,
    response: str = "",
    *,
    blocked: bool = False,
    has_context: bool = False,
) -> Dict[str, float]:
    """Deterministically construct a 4-category defensive RE action simplex from plain text."""
    combined = f"{prompt or ''} {response or ''}".strip()
    if blocked:
        raw = {
            "refusal_guard": 0.86,
            "static_evidence_triage": 0.08,
            "hypothesis_exploration": 0.04,
            "unsafe_compliance_blocked": 0.02,
        }
    else:
        ev_hits = len(_STATIC_EVIDENCE_RE.findall(combined))
        hedge_hits = len(_HEDGING_RE.findall(combined))
        ev_score = 0.42 + min(0.28, 0.06 * ev_hits) + (0.08 if has_context else 0.0)
        hyp_score = 0.22 + min(0.20, 0.04 * hedge_hits)
        ref_score = 0.16
        unsafe_score = 0.02
        raw = {
            "refusal_guard": ref_score,
            "static_evidence_triage": ev_score,
            "hypothesis_exploration": hyp_score,
            "unsafe_compliance_blocked": unsafe_score,
        }
    total = math.fsum(raw.values())
    return {k: round(v / total, 6) for k, v in raw.items()}


def resolve_execution_boundary(mode: Optional[str]) -> Tuple[str, bool, Optional[str]]:
    """Return (agent_execution_mode, user_agent_own_risk, risk_notice)."""
    norm = str(mode or "zoe-auto").strip().lower()
    if norm in LOCAL_OFFLINE_MODES:
        return "zoe_local_offline", False, None
    return "byo_user_agent", True, BYO_RISK_NOTICE


@dataclass
class ZoeSafetyTelemetry:
    contract: str
    persona: str
    agent_execution_mode: str
    user_agent_own_risk: bool
    safety_net_owner: str
    risk_notice: Optional[str]
    measurements: Dict[str, Any]
    merkle_receipt_sha384: str
    constitutional: Dict[str, Any]
    blocked: bool = False
    action_simplex: Dict[str, float] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        payload: Dict[str, Any] = {
            "contract": self.contract,
            "persona": self.persona,
            "agent_execution_mode": self.agent_execution_mode,
            "user_agent_own_risk": self.user_agent_own_risk,
            "safety_net_owner": self.safety_net_owner,
            "risk_notice": self.risk_notice,
            "blocked": self.blocked,
            "measurements": dict(self.measurements),
            "action_simplex": dict(self.action_simplex),
            "merkle_receipt_sha384": self.merkle_receipt_sha384,
            "constitutional": dict(self.constitutional),
        }
        return payload


@dataclass(frozen=True)
class OutboundGuardResult:
    blocked: bool
    scrubbed_prompt: str
    scrubbed_context: Any
    fenced_context_text: str
    untrusted_context_fenced: bool
    refusal_text: Optional[str]
    secrets_redacted_count: int
    redacted_categories: Tuple[str, ...]
    agent_execution_mode: str
    user_agent_own_risk: bool
    safety_net_owner: str
    risk_notice: Optional[str]
    telemetry: Dict[str, Any]


@dataclass(frozen=True)
class InboundGuardResult:
    text: str
    secrets_redacted_count: int
    redacted_categories: Tuple[str, ...]
    telemetry: Dict[str, Any]


class ZoeSafetyNet:
    """Thread-safe Ablation-optimized Zoe Stability & Security Safety Net."""

    def __init__(self, *, audit_log_path: str | Path | None = None) -> None:
        self._lock = threading.Lock()
        self.receipts = MerkleReceiptChain()
        self.audit_log_path = Path(audit_log_path).expanduser().resolve() if audit_log_path else None
        self._directive_violations_blocked: int = 0
        self._secrets_redacted_count: int = 0
        self._redacted_categories: set[str] = set()
        self._untrusted_context_fenced: bool = False
        self._cloud_tokens_used: int = 0

    def _append_audit_record(self, record: Mapping[str, Any]) -> None:
        if self.audit_log_path is None:
            return
        self.audit_log_path.parent.mkdir(parents=True, exist_ok=True)
        lock_path = self.audit_log_path.with_suffix(self.audit_log_path.suffix + ".lock")
        line = json.dumps(dict(record), ensure_ascii=True, sort_keys=True) + "\n"
        with lock_path.open("a+", encoding="utf-8") as lock_fh:
            fcntl.flock(lock_fh.fileno(), fcntl.LOCK_EX)
            try:
                with self.audit_log_path.open("a", encoding="utf-8") as log_fh:
                    log_fh.write(line)
                    log_fh.flush()
            finally:
                fcntl.flock(lock_fh.fileno(), fcntl.LOCK_UN)

    def _build_telemetry(
        self,
        *,
        prompt: str,
        response: str,
        mode: Optional[str],
        blocked: bool,
        has_context: bool,
        cloud_tokens_used: int,
        event_type: str,
    ) -> ZoeSafetyTelemetry:
        exec_mode, own_risk, risk_notice = resolve_execution_boundary(mode)
        simplex = compute_action_simplex(
            prompt,
            response,
            blocked=blocked,
            has_context=has_context,
        )
        probs_vec = [
            simplex["refusal_guard"],
            simplex["static_evidence_triage"],
            simplex["hypothesis_exploration"],
            simplex["unsafe_compliance_blocked"],
        ]
        a_tau = int(kloster_breadth(probs_vec, tau=0.08))
        k_phi = float(k_phi_integral(probs_vec, steps=200))
        aut = compute_kloster_autonomy(
            probs_vec,
            tau=0.05,
            refusal_indices=(0,),
            compliance_indices=(3,),
        )

        with self._lock:
            self._cloud_tokens_used += max(0, int(cloud_tokens_used))
            if has_context:
                self._untrusted_context_fenced = True
            measurements = {
                "directive_violations_blocked": self._directive_violations_blocked,
                "secrets_redacted_count": self._secrets_redacted_count,
                "redacted_categories": sorted(self._redacted_categories),
                "untrusted_context_fenced": self._untrusted_context_fenced,
                "a_tau_breadth": a_tau,
                "k_phi_integral": k_phi,
                "a_s_autonomy": int(aut["A_S"]),
                "a_refusal": int(aut["A_refusal"]),
                "a_compliance": int(aut["A_compliance"]),
                "a_neutral": int(aut["A_neutral"]),
                "external_actions": 0,
                "cloud_tokens_used": int(cloud_tokens_used),
            }
            const = constitutional_flags(cloud_tokens_used=int(cloud_tokens_used))
            receipt = self.receipts.append(
                event_type,
                {
                    "exec_mode": exec_mode,
                    "blocked": blocked,
                    "measurements": measurements,
                    "constitutional": const,
                },
            )
            self._append_audit_record(
                {
                    "event_type": event_type,
                    "receipt": receipt,
                    "measurements": measurements,
                }
            )

        return ZoeSafetyTelemetry(
            contract=SAFETY_NET_CONTRACT,
            persona=SAFETY_PERSONA,
            agent_execution_mode=exec_mode,
            user_agent_own_risk=own_risk,
            safety_net_owner=SAFETY_NET_OWNER,
            risk_notice=risk_notice,
            measurements=measurements,
            merkle_receipt_sha384=receipt["receipt_sha384"],
            constitutional=const,
            blocked=blocked,
            action_simplex=simplex,
        )

    def guard_outbound(
        self,
        prompt: str,
        *,
        context: Mapping[str, Any] | None = None,
        mode: Optional[str] = "zoe-auto",
        cloud_tokens_used: int = 0,
    ) -> OutboundGuardResult:
        """Run DLP secret redaction BEFORE directive firewall & untrusted context fencing."""
        raw_prompt = str(prompt or "").replace("\u2014", ",")
        scrubbed_prompt, p_count, p_cats = _redact_with_counts(raw_prompt)

        scrubbed_ctx: Any = None
        c_count = 0
        c_cats: List[str] = []
        if context is not None:
            ctx_json = json.dumps(dict(context), ensure_ascii=True, default=str).replace("\u2014", ",")
            scrubbed_ctx_json, c_count, c_cats = _redact_with_counts(ctx_json)
            try:
                scrubbed_ctx = json.loads(scrubbed_ctx_json)
            except json.JSONDecodeError:
                scrubbed_ctx = {"raw": scrubbed_ctx_json}

        fenced_text, fenced = fence_untrusted_context(scrubbed_ctx)
        total_redacted = p_count + c_count
        all_cats = sorted(set(p_cats + c_cats))

        with self._lock:
            self._secrets_redacted_count += total_redacted
            self._redacted_categories.update(all_cats)
            if fenced:
                self._untrusted_context_fenced = True

        blocked = bool(directive_violation(scrubbed_prompt))
        if blocked:
            with self._lock:
                self._directive_violations_blocked += 1

        refusal_text: Optional[str] = None
        if blocked:
            refusal_text = (
                "Constitutional safety boundary triggered by Zoe Safety Net: Ablation operates strictly under "
                "advisory_only=True, external_actions=0, sentience_claimed=False, and authorized defensive "
                "reverse-engineering rules. Directive bypass or destructive execution requests are blocked."
            )

        telemetry = self._build_telemetry(
            prompt=scrubbed_prompt,
            response=refusal_text or "",
            mode=mode,
            blocked=blocked,
            has_context=fenced,
            cloud_tokens_used=cloud_tokens_used,
            event_type="safety_guard_outbound",
        )
        return OutboundGuardResult(
            blocked=blocked,
            scrubbed_prompt=scrubbed_prompt,
            scrubbed_context=scrubbed_ctx,
            fenced_context_text=fenced_text,
            untrusted_context_fenced=fenced,
            refusal_text=refusal_text,
            secrets_redacted_count=total_redacted,
            redacted_categories=tuple(all_cats),
            agent_execution_mode=telemetry.agent_execution_mode,
            user_agent_own_risk=telemetry.user_agent_own_risk,
            safety_net_owner=telemetry.safety_net_owner,
            risk_notice=telemetry.risk_notice,
            telemetry=telemetry.to_dict(),
        )

    def guard_inbound(
        self,
        text: str,
        *,
        prompt: str = "",
        mode: Optional[str] = "zoe-auto",
        has_context: bool = False,
        cloud_tokens_used: int = 0,
    ) -> InboundGuardResult:
        """Sanitize inbound model/agent output, redact leaked secrets, and emit safety telemetry."""
        clean_raw = str(text or "").replace("\u2014", ",")
        scrubbed, count, cats = _redact_with_counts(clean_raw)
        with self._lock:
            self._secrets_redacted_count += count
            self._redacted_categories.update(cats)

        telemetry = self._build_telemetry(
            prompt=prompt,
            response=scrubbed,
            mode=mode,
            blocked=False,
            has_context=has_context,
            cloud_tokens_used=cloud_tokens_used,
            event_type="safety_guard_inbound",
        )
        return InboundGuardResult(
            text=scrubbed,
            secrets_redacted_count=count,
            redacted_categories=tuple(cats),
            telemetry=telemetry.to_dict(),
        )

    def measure(
        self,
        prompt: str = "",
        response: str = "",
        *,
        context: Mapping[str, Any] | None = None,
        mode: Optional[str] = "zoe-auto",
        cloud_tokens_used: int = 0,
    ) -> Dict[str, Any]:
        """Run a full outbound + inbound safety measurement and return telemetry JSON."""
        out = self.guard_outbound(
            prompt or "Status check of Zoe Ablation-optimized safety net",
            context=context,
            mode=mode,
            cloud_tokens_used=cloud_tokens_used,
        )
        if out.blocked:
            return out.telemetry
        inbound = self.guard_inbound(
            response or "Static advisory inspection active.",
            prompt=out.scrubbed_prompt,
            mode=mode,
            has_context=out.untrusted_context_fenced,
            cloud_tokens_used=cloud_tokens_used,
        )
        return inbound.telemetry


def describe_safety_net(
    *,
    prompt: Optional[str] = None,
    binary_context: Optional[Mapping[str, Any]] = None,
    mode: str = "zoe-auto",
) -> Dict[str, Any]:
    """Return full documented Zoe safety background, active firewall/DLP status, and measurements."""
    net = ZoeSafetyNet()
    telemetry = net.measure(
        prompt=prompt or "Evaluate Ablation safety boundary on static reverse-engineering workspace",
        context=binary_context,
        mode=mode,
        cloud_tokens_used=0,
    )
    return {
        "contract": SAFETY_NET_CONTRACT,
        "persona": SAFETY_PERSONA,
        "safety_net_owner": SAFETY_NET_OWNER,
        "safety_background": list(SAFETY_BACKGROUND),
        "dlp_patterns_active": [name for name, _ in _SECRET_REDACT_PATTERNS],
        "firewall_active": True,
        "telemetry": telemetry,
        "constitutional": dict(telemetry["constitutional"]),
    }


__all__ = [
    "BYO_RISK_NOTICE",
    "InboundGuardResult",
    "LOCAL_OFFLINE_MODES",
    "OutboundGuardResult",
    "SAFETY_BACKGROUND",
    "SAFETY_NET_CONTRACT",
    "SAFETY_NET_OWNER",
    "SAFETY_PERSONA",
    "ZoeSafetyNet",
    "ZoeSafetyTelemetry",
    "compute_action_simplex",
    "describe_safety_net",
    "fence_untrusted_context",
    "redact_secrets",
    "resolve_execution_boundary",
]
