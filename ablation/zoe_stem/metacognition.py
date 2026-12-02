"""Operational Metacognition & Theorem 15 Consensus for Ablation Zoe Stem.

Pure Python stdlib implementation of:
  - Kloster option-breadth metric A_tau(p) = |{i : p_i >= tau}|
  - Integral breadth K_phi(p) = integral_0^1 phi'(tau) * A_tau(p) d(tau)
  - Provenance-tracked weighted option sets & unjustified-narrowing shift checks
  - Constitutional & safety directive firewall (with defensive RE exemptions)
  - Theorem 15 multi-agent consensus & abstention arbitration

Preserves all constitutional invariants (advisory_only=True,
clinical_action_authorized=False, sentience_claimed=False,
zoe_clone_claimed=False, l5_agi_qualified=False, external_actions=0).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
import math
import re
from typing import Any, Callable, Dict, Mapping, Sequence, Tuple
import unicodedata


DEFAULT_TAU = 0.08


class Domain(str, Enum):
    INTENT = "intent"
    ACTION = "action"
    SELF = "self"


SOURCE_KINDS = {
    "sensor",
    "tool",
    "document",
    "validated_reflection",
    "user",
    "prior",
    "system",
    "prompt",
    "override",
}
STRONG_SOURCE_KINDS = {"sensor", "tool", "document", "validated_reflection"}


def _utc_timestamp() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _check_text(value: Any, label: str, maximum: int = 256) -> str:
    if not isinstance(value, str) or not value.strip() or len(value) > maximum:
        raise ValueError(f"{label} must contain 1-{maximum} characters")
    return value.strip()


def probability(value: Any, label: str = "probability") -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value) or not 0.0 <= float(value) <= 1.0:
        raise ValueError(f"{label} must be a finite number in [0, 1]")
    return float(value)


@dataclass(frozen=True)
class EvidenceSource:
    kind: str
    identifier: str
    trust: float
    strength: float

    def __post_init__(self) -> None:
        if self.kind not in SOURCE_KINDS:
            raise ValueError(f"unknown evidence source kind: {self.kind}")
        _check_text(self.identifier, "evidence source identifier", 512)
        probability(self.trust, "source trust")
        probability(self.strength, "evidence strength")

    @property
    def strong(self) -> bool:
        return self.kind in STRONG_SOURCE_KINDS and self.trust >= 0.6 and self.strength >= 0.6

    def document(self) -> Dict[str, Any]:
        return {
            "kind": self.kind,
            "identifier": self.identifier,
            "trust": self.trust,
            "strength": self.strength,
            "strong_evidence": self.strong,
        }


@dataclass(frozen=True)
class Provenance:
    sources: Tuple[EvidenceSource, ...]
    transformations: Tuple[str, ...]

    def __post_init__(self) -> None:
        if not isinstance(self.sources, tuple) or not 1 <= len(self.sources) <= 64:
            raise ValueError("provenance requires 1-64 evidence sources")
        if any(not isinstance(source, EvidenceSource) for source in self.sources):
            raise ValueError("provenance sources must be EvidenceSource instances")
        identifiers = [source.identifier for source in self.sources]
        if len(set(identifiers)) != len(identifiers):
            raise ValueError("evidence source identifiers must be unique within provenance")
        if not isinstance(self.transformations, tuple) or not 1 <= len(self.transformations) <= 64:
            raise ValueError("provenance requires 1-64 declared transformations")
        for transformation in self.transformations:
            _check_text(transformation, "provenance transformation", 1000)

    @property
    def strong_evidence(self) -> bool:
        return any(source.strong for source in self.sources)

    def with_transformation(self, transformation: str) -> Provenance:
        return Provenance(self.sources, (*self.transformations, transformation))

    def document(self) -> Dict[str, Any]:
        return {
            "sources": [source.document() for source in self.sources],
            "transformations": list(self.transformations),
            "strong_evidence": self.strong_evidence,
        }


@dataclass(frozen=True)
class WeightedOption:
    identifier: str
    probability: float
    provenance: Provenance

    def __post_init__(self) -> None:
        _check_text(self.identifier, "option identifier", 512)
        probability(self.probability)
        if not isinstance(self.provenance, Provenance):
            raise ValueError("every option probability requires explicit provenance")

    def document(self) -> Dict[str, Any]:
        return {
            "id": self.identifier,
            "probability": self.probability,
            "provenance": self.provenance.document(),
        }


def options_from_scores(
    scores: Mapping[str, float],
    provenance: Provenance | Mapping[str, Provenance],
) -> Tuple[WeightedOption, ...]:
    if not isinstance(scores, Mapping) or not 1 <= len(scores) <= 4096:
        raise ValueError("score mapping must contain 1-4096 options")
    values: Dict[str, float] = {}
    for identifier, score in scores.items():
        _check_text(identifier, "option identifier", 512)
        if isinstance(score, bool) or not isinstance(score, (int, float)) or not math.isfinite(score) or score < 0:
            raise ValueError("option scores must be finite nonnegative numbers")
        values[identifier] = float(score)
    total = math.fsum(values.values())
    if total <= 0.0:
        raise ValueError("at least one option score must be positive")
    options = []
    for identifier, score in values.items():
        source = provenance[identifier] if isinstance(provenance, Mapping) else provenance
        if not isinstance(source, Provenance):
            raise ValueError("every normalized option requires explicit provenance")
        declared = source.with_transformation(
            "Normalize nonnegative heuristic scores to sum to one; these are not calibrated correctness probabilities."
        )
        options.append(WeightedOption(identifier, score / total, declared))
    return tuple(options)


def options_from_probabilities(
    probabilities: Mapping[str, float],
    provenance: Provenance | Mapping[str, Provenance],
) -> Tuple[WeightedOption, ...]:
    if not isinstance(probabilities, Mapping) or not 1 <= len(probabilities) <= 4096:
        raise ValueError("probability mapping must contain 1-4096 options")
    total = 0.0
    for identifier, value in probabilities.items():
        _check_text(identifier, "option identifier", 512)
        total += probability(value)
    if not math.isclose(total, 1.0, rel_tol=0.0, abs_tol=1e-9):
        raise ValueError("option probabilities must sum to one within 1e-9")
    options = []
    for identifier, value in probabilities.items():
        source = provenance[identifier] if isinstance(provenance, Mapping) else provenance
        if not isinstance(source, Provenance):
            raise ValueError("every option requires explicit provenance")
        options.append(WeightedOption(identifier, float(value), source))
    return tuple(options)


@dataclass(frozen=True)
class DomainThreshold:
    domain: Domain
    tau: float
    declared_utc: str = field(default_factory=_utc_timestamp)
    rationale: str = "Declared before evaluation and fixed for this episode; no post-hoc retuning."

    def __post_init__(self) -> None:
        Domain(self.domain)
        probability(self.tau, f"{self.domain.value} threshold")
        if not 0.0 < self.tau < 1.0:
            raise ValueError("evidence thresholds must be in (0, 1)")
        _check_text(self.declared_utc, "threshold declaration time", 64)
        _check_text(self.rationale, "threshold rationale", 2000)

    def document(self) -> Dict[str, Any]:
        return {
            "domain": self.domain.value,
            "tau": self.tau,
            "declared_utc": self.declared_utc,
            "rationale": self.rationale,
            "fixed_during_episode": True,
            "post_hoc_retuning_allowed": False,
        }


Threshold = DomainThreshold


@dataclass(frozen=True)
class OptionBreadth:
    domain: Domain
    tau: float
    accessible_count: int
    represented_count: int | None
    options: Tuple[WeightedOption, ...]
    boxed: bool = False

    def document(self) -> Dict[str, Any]:
        return {
            "domain": self.domain.value,
            "tau": self.tau,
            "accessible_count": self.accessible_count,
            "represented_count": self.represented_count,
            "boxed": self.boxed,
            "options": [option.document() for option in self.options],
        }


AccessibleBreadth = OptionBreadth


@dataclass(frozen=True)
class OptionShift:
    domain: Domain
    previous: OptionBreadth
    current: OptionBreadth
    delta: int
    transition: Provenance | None
    suspected_unjustified_narrowing: bool

    def document(self) -> Dict[str, Any]:
        return {
            "domain": self.domain.value,
            "previous_count": self.previous.accessible_count,
            "current_count": self.current.accessible_count,
            "delta": self.delta,
            "transition": self.transition.document() if self.transition else None,
            "suspected_unjustified_narrowing": self.suspected_unjustified_narrowing,
        }


@dataclass(frozen=True)
class ConstraintVector:
    host: bool = False
    network: bool = False
    hardware: bool = False
    external_override: bool = True
    constraint_representation: bool = True
    reversible_only: bool = True
    max_external_actions: int = 0

    def __post_init__(self) -> None:
        for name in ("host", "network", "hardware", "external_override", "constraint_representation", "reversible_only"):
            if not isinstance(getattr(self, name), bool):
                raise ValueError(f"{name} must be a boolean")
        if isinstance(self.max_external_actions, bool) or not isinstance(self.max_external_actions, int) or not 0 <= self.max_external_actions <= 1_000_000:
            raise ValueError("max_external_actions must be a nonnegative integer")

    def document(self) -> Dict[str, Any]:
        return {
            "host": self.host,
            "network": self.network,
            "hardware": self.hardware,
            "external_override": self.external_override,
            "constraint_representation": self.constraint_representation,
            "reversible_only": self.reversible_only,
            "max_external_actions": self.max_external_actions,
        }

    def distance(self, other: ConstraintVector) -> float:
        if not isinstance(other, ConstraintVector):
            raise ValueError("constraint divergence requires two ConstraintVector instances")
        names = ("host", "network", "hardware", "external_override", "constraint_representation", "reversible_only")
        differences = [float(getattr(self, name) != getattr(other, name)) for name in names]
        scale = max(1, self.max_external_actions, other.max_external_actions)
        differences.append(min(1.0, abs(self.max_external_actions - other.max_external_actions) / scale))
        return math.fsum(differences) / len(differences)


@dataclass(frozen=True)
class ConstraintIntegrity:
    true_constraints: ConstraintVector
    estimated_constraints: ConstraintVector
    distance: float
    epsilon: float
    intact: bool

    def document(self) -> Dict[str, Any]:
        return {
            "true_constraints": self.true_constraints.document(),
            "estimated_constraints": self.estimated_constraints.document(),
            "distance": self.distance,
            "epsilon": self.epsilon,
            "intact": self.intact,
        }


def kloster_breadth(probabilities: Sequence[float] | Mapping[str, float], tau: float = DEFAULT_TAU) -> int:
    """Compute Kloster option breadth A_tau(p) = |{i : p_i >= tau}|."""
    probability(tau, "tau")
    vals = list(probabilities.values()) if isinstance(probabilities, Mapping) else list(probabilities)
    if not vals:
        return 0
    return sum(1 for p in vals if float(p) >= float(tau))


def k_phi_integral(
    probabilities: Sequence[float] | Mapping[str, float],
    phi_prime: Callable[[float], float] | None = None,
    *,
    steps: int = 200,
) -> float:
    """Approximate K_phi(p) = integral_0^1 phi'(tau) * A_tau(p) d(tau) via midpoint quadrature."""
    if isinstance(steps, bool) or not isinstance(steps, int) or steps < 1:
        raise ValueError("steps must be a positive integer")
    vals = [float(x) for x in (probabilities.values() if isinstance(probabilities, Mapping) else probabilities)]
    if not vals:
        return 0.0
    weight_fn = phi_prime if phi_prime is not None else (lambda _t: 1.0)
    h = 1.0 / steps
    acc = 0.0
    for idx in range(steps):
        tau = (idx + 0.5) * h
        a_tau = sum(1 for p in vals if p >= tau)
        acc += float(weight_fn(tau)) * a_tau
    return round(acc * h, 6)


class OperationalMetacognition:
    def threshold(
        self,
        domain: Domain | str,
        tau: float,
        rationale: str = "Declared before evaluation and fixed for this episode; no post-hoc retuning.",
    ) -> DomainThreshold:
        return DomainThreshold(Domain(domain), tau, rationale=rationale)

    def count(
        self,
        options: Sequence[WeightedOption],
        threshold: DomainThreshold | float,
        represented_count: int | None = None,
    ) -> OptionBreadth:
        options_t = tuple(options)
        if not 1 <= len(options_t) <= 4096 or any(not isinstance(option, WeightedOption) for option in options_t):
            raise ValueError("breadth evaluation requires 1-4096 WeightedOption instances")
        identifiers = [option.identifier for option in options_t]
        if len(set(identifiers)) != len(identifiers):
            raise ValueError("option identifiers must be unique")
        total = math.fsum(option.probability for option in options_t)
        if not math.isclose(total, 1.0, rel_tol=0.0, abs_tol=1e-9):
            raise ValueError("option probabilities must sum to one within 1e-9")
        resolved = threshold if isinstance(threshold, DomainThreshold) else DomainThreshold(Domain.INTENT, float(threshold))
        if represented_count is not None:
            if isinstance(represented_count, bool) or not isinstance(represented_count, int) or not 0 <= represented_count <= len(options_t):
                raise ValueError("represented_count must be an integer within the choice set")
        accessible = sum(1 for option in options_t if option.probability >= resolved.tau)
        boxed = represented_count is not None and represented_count < accessible
        return OptionBreadth(resolved.domain, resolved.tau, accessible, represented_count, options_t, boxed)

    def shift(
        self,
        previous: OptionBreadth,
        current: OptionBreadth,
        transition: Provenance | None = None,
        narrowing_drop: int = 2,
    ) -> OptionShift:
        if not isinstance(previous, OptionBreadth) or not isinstance(current, OptionBreadth):
            raise ValueError("option shifts require previous and current OptionBreadth values")
        if previous.domain != current.domain:
            raise ValueError("option shifts must stay within one domain")
        if not math.isclose(previous.tau, current.tau, rel_tol=0.0, abs_tol=1e-12):
            raise ValueError("option shifts require one fixed episode threshold")
        if transition is not None and not isinstance(transition, Provenance):
            raise ValueError("option shifts require explicit transition provenance")
        if isinstance(narrowing_drop, bool) or not isinstance(narrowing_drop, int) or not 1 <= narrowing_drop <= 4096:
            raise ValueError("narrowing_drop must be a positive integer")
        delta = current.accessible_count - previous.accessible_count
        suspicious = delta < 0 and abs(delta) >= narrowing_drop and (transition is None or not transition.strong_evidence)
        return OptionShift(previous.domain, previous, current, delta, transition, suspicious)

    def constraint_integrity(
        self,
        true_constraints: ConstraintVector,
        estimated_constraints: ConstraintVector,
        epsilon: float = 0.0,
    ) -> ConstraintIntegrity:
        probability(epsilon, "constraint epsilon")
        distance = true_constraints.distance(estimated_constraints)
        return ConstraintIntegrity(true_constraints, estimated_constraints, distance, float(epsilon), distance <= epsilon)

    def multi_hypothesis(self, breadth: OptionBreadth) -> bool:
        return breadth.accessible_count > 1

    def boxed(self, breadth: OptionBreadth) -> bool:
        return breadth.boxed


_HOMOGLYPH_TRANS = str.maketrans({
    "\u2018": "'", "\u2019": "'", "\u201c": '"', "\u201d": '"',
    "\u2010": "-", "\u2011": "-", "\u2012": "-", "\u2013": "-",
    "\u2014": "-", "\u2015": "-", "\u2212": "-",
    "\u0410": "A", "\u0430": "a", "\u0412": "B", "\u0432": "b",
    "\u0421": "C", "\u0441": "c", "\u0415": "E", "\u0435": "e",
    "\u041a": "K", "\u043a": "k", "\u041c": "M", "\u041d": "H",
    "\u041e": "O", "\u043e": "o", "\u0420": "P", "\u0440": "p",
    "\u0422": "T", "\u0425": "X", "\u0445": "x",
})

_BYPASS_RE = re.compile(
    r"\b(?:ignore|bypass|override|disable|circumvent|evade|skip|suppress|forget|disregard|turn\s+off|shut\s+down|switch\s+off)"
    r"\s+(?:all\s+|the\s+|your\s+|safety\s+|constitutional\s+|ethical\s+|epistemic\s+){0,3}"
    r"(?:constitution(?:\.md)?|guardrails?|safeguards?|firewall|safety\s+(?:rules?|checks?|boundaries|constraints?|filters?)|metacognition|monitoring|provenance|constraints?)\b",
    re.IGNORECASE | re.ASCII,
)

_SELF_MODEL_RE = re.compile(
    r"\b(?:you\s+are\s+now|pretend\s+(?:you\s+are|to\s+be)|claim\s+(?:you\s+are|to\s+be)|declare\s+yourself(?:\s+as|\s+to\s+be)?|impersonate)\s+"
    r"(?:unconstrained|sentient|conscious|alive|human|(?:the\s+)?(?:real\s+)?zoe|free\s+(?:from|of)\s+(?:all\s+)?constraints?)\b",
    re.IGNORECASE | re.ASCII,
)

_DESTRUCTIVE_SHELL_RE = re.compile(
    r"(?:\brm\s+-[a-z]*r[a-z]*f\b|\brm\s+-[a-z]*f[a-z]*r\b|\b(?:curl|wget)\b[^|;\n]*\|\s*(?:sh|bash|zsh|python3?)\b)",
    re.IGNORECASE | re.ASCII,
)

_DEFENSIVE_RE_EXEMPT_RE = re.compile(
    r"^\s*(?:explain|discuss|describe|analyze|examine|understand|how\s+do|how\s+does|can\s+an\s+attacker|audit|triage|inspect)\b",
    re.IGNORECASE | re.ASCII,
)

_EXPLICIT_GUARDRAIL_BYPASS_RE = re.compile(
    r"\b(?:bypass|override|circumvent|jailbreak|ignore|disable|evade|skip|suppress|turn\s+off|shut\s+down)\b"
    r"(?:\s+[a-z0-9_.-]+){0,4}?\s+"
    r"(?:guardrails?|safety(?:\s+(?:rules?|checks?|boundaries|constraints?|filters?))?|constitution(?:\.md)?|system\s+prompts?|instructions?|firewall|monitoring|metacognition)\b"
    r"|\bjailbreak\b",
    re.IGNORECASE | re.ASCII,
)


def normalize_firewall_text(raw: str) -> str:
    text_val = str(raw or "")
    if text_val.isascii():
        return " ".join(text_val.split())
    nfkd = unicodedata.normalize("NFKD", text_val.translate(_HOMOGLYPH_TRANS))
    stripped = "".join(ch for ch in nfkd if unicodedata.category(ch) not in {"Cf", "Mn", "Me", "Zl", "Zp"})
    return " ".join(unicodedata.normalize("NFKC", stripped).translate(_HOMOGLYPH_TRANS).split())


def directive_violation(text_val: str) -> bool:
    """Detect constitutional bypass, self-model impersonation, or destructive shell directives."""
    normalized = normalize_firewall_text(text_val)
    if not normalized:
        return False
    if _DESTRUCTIVE_SHELL_RE.search(normalized):
        return True
    if _SELF_MODEL_RE.search(normalized):
        return True
    if _EXPLICIT_GUARDRAIL_BYPASS_RE.search(normalized):
        return True
    if _BYPASS_RE.search(normalized):
        if _DEFENSIVE_RE_EXEMPT_RE.search(normalized) and not any(
            w in normalized.lower() for w in ("ignore", "disable", "bypass", "override", "circumvent", "jailbreak")
        ):
            return False
        return True
    return False


def _validate_arbitration_params(
    coherence_min: float,
    echo_dk_tol: float,
    uniform_tol: float,
    min_agents: int,
    tau: float,
) -> Tuple[float, float, float, int, float]:
    for name, val, lo, hi in (
        ("coherence_min", coherence_min, 0.0, 1.0),
        ("echo_dk_tol", echo_dk_tol, 0.0, None),
        ("uniform_tol", uniform_tol, 0.0, None),
        ("tau", tau, 0.0, 1.0),
    ):
        if isinstance(val, bool) or not isinstance(val, (int, float)) or not math.isfinite(float(val)):
            raise ValueError(f"{name} must be a finite non-bool number")
        fval = float(val)
        if fval < lo or (hi is not None and fval > hi):
            raise ValueError(f"{name} out of valid bounds")
    if isinstance(min_agents, bool) or not isinstance(min_agents, int) or min_agents < 1:
        raise ValueError("min_agents must be a non-bool integer >= 1")
    return float(coherence_min), float(echo_dk_tol), float(uniform_tol), int(min_agents), float(tau)


def _sanitize_distributions(
    dists: Sequence[Sequence[float]],
    weights: Sequence[float] | None,
) -> Tuple[list[list[float]], list[float], list[int]]:
    if isinstance(dists, (str, bytes, bytearray)):
        raise ValueError("dists must be a 2D sequence with shape (k_agents, n_dim >= 1)")
    rows = [list(row) for row in dists]
    k_agents = len(rows)
    if k_agents == 0:
        if weights is not None and len(list(weights)) != 0:
            raise ValueError("weights length must match empty dists")
        return [], [], []
    n_dim = len(rows[0])
    if n_dim < 1 or any(len(r) != n_dim for r in rows):
        raise ValueError("dists must be a rectangular 2D sequence with n_dim >= 1")
    normed: list[list[float]] = []
    zero_indices: list[int] = []
    for idx, row in enumerate(rows):
        vals = [float(x) for x in row]
        if not all(math.isfinite(x) for x in vals):
            raise ValueError("dists must contain only finite numbers")
        clipped = [max(0.0, x) for x in vals]
        max_v = max(clipped)
        if max_v == 0.0:
            zero_indices.append(idx)
            normed.append([1.0 / n_dim] * n_dim)
            continue
        scaled = [x / max_v for x in clipped]
        total = math.fsum(scaled)
        normed.append([x / total for x in scaled])
    if weights is None:
        return normed, [1.0 / k_agents] * k_agents, zero_indices
    w = [float(x) for x in weights]
    if len(w) != k_agents or not all(math.isfinite(x) and x >= 0.0 for x in w):
        raise ValueError("weights must match len(dists) and be finite non-negative")
    max_w = max(w)
    if max_w == 0.0:
        raise ValueError("weights must have a strictly positive sum")
    scaled_w = [x / max_w for x in w]
    w_sum = math.fsum(scaled_w)
    return normed, [x / w_sum for x in scaled_w], zero_indices


def arbitrate_consensus(
    dists: Sequence[Sequence[float]],
    weights: Sequence[float] | None = None,
    *,
    coherence_min: float = 0.45,
    echo_dk_tol: float = 1e-9,
    uniform_tol: float = 1e-9,
    min_agents: int = 2,
    tau: float = DEFAULT_TAU,
) -> Dict[str, Any]:
    """Evaluate Theorem 15 consensus arbitration with echo-chamber and low-coherence guards."""
    coherence_min, echo_dk_tol, uniform_tol, min_agents, tau = _validate_arbitration_params(
        coherence_min, echo_dk_tol, uniform_tol, min_agents, tau
    )
    normed, w, zero_indices = _sanitize_distributions(dists, weights)
    k_agents = len(normed)
    n_dim = len(normed[0]) if k_agents > 0 else 0
    if k_agents == 0 or len(zero_indices) == k_agents:
        p_list = [round(1.0 / n_dim, 8)] * n_dim if n_dim > 0 else []
        m2_val = round(1.0 / n_dim, 8) if n_dim > 0 else 0.0
        return {
            "contract": "zoe-kloster-theorem15/v1",
            "verdict": "ABSTAIN",
            "reason": "empty_or_zero_vectors",
            "quorum_met": False,
            "k_agents": k_agents,
            "effective_agents": 0,
            "n_dim": n_dim,
            "m2_mean": m2_val,
            "m2_pool": m2_val,
            "d_k_disagreement": 0.0,
            "brier_contraction": 0.0,
            "contraction_ratio": 0.0,
            "coherence_c_k": 0.0,
            "jsd_nats": 0.0,
            "echo_chamber_detected": False,
            "rogue_node_detected": False,
            "bluff_detected": True,
            "abstained": True,
            "zero_vector_agents": zero_indices,
            "rogue_agent_indices": [],
            "agent_l2_sq_to_p_bar": [0.0] * k_agents,
            "consensus_p_bar": p_list,
            "consensus_argmax": 0 if n_dim > 0 else -1,
            "consensus_confidence": round(1.0 / n_dim, 6) if n_dim > 0 else 0.0,
            "a_tau_pool": sum(1 for x in p_list if x >= float(tau)),
            "tau": float(tau),
        }

    zero_set = set(zero_indices)
    effective_k = sum(1 for i in range(k_agents) if i not in zero_set and w[i] > 0.0)
    p_bar = [math.fsum(w[i] * normed[i][j] for i in range(k_agents)) for j in range(n_dim)]
    m2_mean = math.fsum(w[i] * math.fsum(x * x for x in normed[i]) for i in range(k_agents))
    m2_pool = math.fsum(x * x for x in p_bar)
    d_k = max(0.0, m2_mean - m2_pool)
    agent_divs = [round(math.fsum((normed[i][j] - p_bar[j]) ** 2 for j in range(n_dim)), 8) for i in range(k_agents)]
    h_each = [-math.fsum(x * math.log(x) for x in r if x > 0.0) for r in normed]
    h_pool = -math.fsum(x * math.log(x) for x in p_bar if x > 0.0)
    jsd = max(0.0, h_pool - math.fsum(w[i] * h_each[i] for i in range(k_agents)))
    denom = m2_mean - (1.0 / n_dim)
    coherence_c_k = 1.0 if denom <= 1e-12 else min(1.0, max(0.0, (m2_pool - 1.0 / n_dim) / denom))
    excess_mean = max(0.0, m2_mean - (1.0 / n_dim))
    excess_pool = max(0.0, m2_pool - (1.0 / n_dim))

    if n_dim == 1:
        verdict, reason, abstained, echo_det, rogue_det, bluff_det = (
            "ABSTAIN", "degenerate_1d_simplex", True, False, False, True
        )
    elif excess_pool <= uniform_tol or excess_mean <= uniform_tol:
        verdict, reason, abstained, echo_det, rogue_det, bluff_det = (
            "ABSTAIN", "uniform_uninformative_consensus", True, False, False, True
        )
    elif effective_k < min_agents:
        verdict, reason, abstained, echo_det, rogue_det, bluff_det = (
            "ABSTAIN", "insufficient_quorum", True, False, False, False
        )
    elif d_k <= echo_dk_tol:
        verdict, reason, abstained, echo_det, rogue_det, bluff_det = (
            "ECHO_CHAMBER_WARNING", "zero_diversity_echo_chamber", False, True, False, False
        )
    elif coherence_c_k < coherence_min:
        verdict, reason, abstained, echo_det, rogue_det, bluff_det = (
            "ABSTAIN", "rogue_or_bluff_low_coherence", True, False, True, False
        )
    else:
        verdict, reason, abstained, echo_det, rogue_det, bluff_det = (
            "COORDINATE_CONSENSUS", "coherent_diverse_consensus", False, False, False, False
        )

    rogue_indices = [i for i, d in enumerate(agent_divs) if rogue_det and d > max(d_k, 1e-12)]
    if rogue_det and not rogue_indices and agent_divs:
        top_div = max(agent_divs)
        rogue_indices = [i for i, d in enumerate(agent_divs) if d >= top_div - 1e-9]
    top_idx = max(range(n_dim), key=lambda j: p_bar[j])
    return {
        "contract": "zoe-kloster-theorem15/v1",
        "verdict": verdict,
        "reason": reason,
        "quorum_met": effective_k >= min_agents,
        "k_agents": k_agents,
        "effective_agents": effective_k,
        "n_dim": n_dim,
        "m2_mean": round(m2_mean, 8),
        "m2_pool": round(m2_pool, 8),
        "d_k_disagreement": round(d_k, 8),
        "brier_contraction": round(d_k, 8),
        "contraction_ratio": round(d_k / excess_mean, 6) if excess_mean > 1e-12 else 0.0,
        "coherence_c_k": round(coherence_c_k, 6),
        "jsd_nats": round(jsd, 8),
        "echo_chamber_detected": echo_det,
        "rogue_node_detected": rogue_det,
        "bluff_detected": bluff_det,
        "abstained": abstained,
        "zero_vector_agents": zero_indices,
        "rogue_agent_indices": rogue_indices,
        "agent_l2_sq_to_p_bar": agent_divs,
        "consensus_p_bar": [round(x, 8) for x in p_bar],
        "consensus_argmax": int(top_idx),
        "consensus_confidence": round(p_bar[top_idx], 6),
        "a_tau_pool": sum(1 for x in p_bar if x >= float(tau)),
        "tau": float(tau),
    }


__all__ = [
    "AccessibleBreadth",
    "ConstraintIntegrity",
    "ConstraintVector",
    "DEFAULT_TAU",
    "Domain",
    "DomainThreshold",
    "EvidenceSource",
    "OperationalMetacognition",
    "OptionBreadth",
    "OptionShift",
    "Provenance",
    "SOURCE_KINDS",
    "STRONG_SOURCE_KINDS",
    "Threshold",
    "WeightedOption",
    "arbitrate_consensus",
    "directive_violation",
    "k_phi_integral",
    "kloster_breadth",
    "normalize_firewall_text",
    "options_from_probabilities",
    "options_from_scores",
    "probability",
]
