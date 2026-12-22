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
    """Compute Kloster option breadth A_tau(p) = |{i : p_i > tau}|."""
    probability(tau, "tau")
    vals = list(probabilities.values()) if isinstance(probabilities, Mapping) else list(probabilities)
    if not vals:
        return 0
    return sum(1 for p in vals if float(p) > float(tau))


def sorted_knot_layer_cake(
    probabilities: Sequence[float] | Mapping[str, float],
    phi: Callable[[float], float],
) -> float:
    """Exact sorted-knot Lebesgue layer-cake quadrature for K_phi(p) = int_0^1 phi'(tau) A_tau(p) d(tau).

    Requires phi(0) = 0 (with phi absolutely continuous on (0, 1]).
    Equals sum_i phi(p_i) with zero Riemann discretization residual.
    """
    vals = [float(x) for x in (probabilities.values() if isinstance(probabilities, Mapping) else probabilities)]
    positives = sorted(p for p in vals if p > 0.0)
    if not positives:
        return 0.0
    knots = sorted(set(positives))
    total = 0.0
    prev_u = 0.0
    idx = 0
    n = len(positives)
    for u in knots:
        while idx < n and positives[idx] < u:
            idx += 1
        a_interval = n - idx  # strict A_tau(p) on open interval (prev_u, u)
        total += a_interval * (float(phi(u)) - float(phi(prev_u)))
        prev_u = u
    return float(total)


def pigeonhole_top_k_exact(k: int, tau: float) -> bool:
    """True when Pigeonhole guarantees zero hidden tail token can exceed tau.

    For sorted top-K probabilities on the simplex, 1 >= sum_{i=1}^K p_i >= K * p_K,
    so every hidden tail coordinate satisfies p_j <= p_K <= 1/K <= tau whenever tau >= 1/K.
    At K = 16 and tau = 0.16, p_17 <= p_16 <= 1/16 = 0.0625 < 0.16 unconditionally.
    """
    if isinstance(k, bool) or not isinstance(k, int) or k < 1:
        return False
    t = probability(tau, "tau")
    if t <= 0.0:
        return False
    return t >= (1.0 / float(k)) - 1e-15


def top_k_accessible_volume_bounds(
    top_k_probs: Sequence[float],
    tau: float,
) -> Dict[str, Any]:
    """Exact strict superlevel-set bounds [a_min, a_max] for A_tau(p) from truncated top-K logprobs.

    Strict definition: A_tau(p) = |{i : p_i > tau}| = sum_i 1[p_i > tau].
    A_tau(p) is an integer step functional (not Lipschitz, not Schur-convex); its exactness
    from top-K alone holds unconditionally by Pigeonhole whenever tau >= 1/K, or whenever
    min(p_K, p_tail) <= tau.
    """
    t = probability(tau, "tau")
    vals = sorted((max(0.0, float(x)) for x in top_k_probs), reverse=True)
    k = len(vals)
    if k == 0:
        cap = int(math.ceil((1.0 - 4.5e-16) / t)) - 1 if t > 0.0 else 0
        return {
            "a_min": 0,
            "a_max": max(0, cap),
            "p_tail": 1.0,
            "p_k": 0.0,
            "k": 0,
            "tau": t,
            "pigeonhole_exact": False,
            "exact": False,
        }
    head_sum = math.fsum(vals)
    if head_sum > 1.0 + 1e-12:
        vals = [x / head_sum for x in vals]
        head_sum = 1.0
    p_tail = max(0.0, 1.0 - head_sum)
    p_k = vals[-1]
    a_min = sum(1 for x in vals if x > t)
    pg_exact = pigeonhole_top_k_exact(k, t)
    upper_each = min(p_k, p_tail)
    if pg_exact or upper_each <= t or t <= 0.0:
        a_max = a_min
    else:
        extra = int(math.ceil(p_tail / max(t, 1e-12))) - 1
        while extra > 0 and extra * t >= p_tail:
            extra -= 1
        a_max = a_min + max(0, extra)
    return {
        "a_min": a_min,
        "a_max": a_max,
        "p_tail": round(p_tail, 10),
        "p_k": round(p_k, 10),
        "k": k,
        "tau": t,
        "pigeonhole_exact": pg_exact,
        "exact": a_min == a_max,
    }


def topk_tail_safe_phi4_bounds(
    top_k_probs: Sequence[float],
    *,
    vocab_size: int = 248_320,
    order_k: int = 4,
) -> Dict[str, float]:
    """Exact Schur-convex closed-form [lower, upper] bounds on ||p||_q from truncated top-K probabilities.

    For order_k = 4, Phi_4(p) = ||p||_4 = (K_{t^4}(p))^(1/4) is 1-Lipschitz in l_1 and strictly
    Schur-convex. Residual tail mass p_tail = max(0, 1 - sum(top-K)) over unseen coordinates
    capped at c = min(p_K, p_tail) is minimized by uniform spread across (vocab_size - K) tokens
    and maximized by greedy packing of slots of height c.
    """
    if isinstance(order_k, bool) or not isinstance(order_k, int) or order_k < 2:
        raise ValueError("order_k must be an integer >= 2")
    vals = sorted((max(0.0, float(x)) for x in top_k_probs), reverse=True)
    if not vals:
        raise ValueError("top_k_probs must be non-empty")
    head_sum = math.fsum(vals)
    if head_sum > 1.0 + 1e-12:
        vals = [x / head_sum for x in vals]
        head_sum = 1.0
    p_tail = max(0.0, 1.0 - head_sum)
    p_k = vals[-1]
    sk = math.fsum(x ** order_k for x in vals)
    rem_n = max(1, int(vocab_size) - len(vals))
    min_tail = (p_tail ** order_k) / float(rem_n ** (order_k - 1)) if p_tail > 0.0 else 0.0
    cap = min(p_k, p_tail)
    if cap <= 1e-15 or p_tail <= 1e-15:
        max_tail = 0.0
    else:
        slots = int(math.floor(p_tail / cap))
        rem = max(0.0, p_tail - slots * cap)
        max_tail = slots * (cap ** order_k) + (rem ** order_k)
    inv_k = 1.0 / float(order_k)
    lo = (sk + min_tail) ** inv_k
    hi = (sk + max_tail) ** inv_k
    return {
        "phi4_lower": lo,
        "phi4_upper": hi,
        "bound_width": max(0.0, hi - lo),
        "p_tail": p_tail,
        "p_k": p_k,
        "vocab_size": float(vocab_size),
    }


def normalized_brier_divergence_bounds(
    top_k_probs: Sequence[float],
    reference_probs: Sequence[float],
    *,
    vocab_size: int = 248_320,
) -> Dict[str, Any]:
    """1-Lipschitz (in l_1) normalized Brier divergence D_K(p, r) = 0.5 * ||p - r||_2^2 with top-K tail bounds.

    When the static reference r is supported inside the observed top-K indices (r_j = 0 for all
    j > K), the hidden tail term reduces to 0.5 * sum_{j>K} p_j^2, which is strictly Schur-convex
    and admits exact closed-form [dk_lower, dk_upper] bounds via majorization over p_tail capped at
    min(p_K, p_tail).
    """
    p_head = [max(0.0, float(x)) for x in top_k_probs]
    r_head = [max(0.0, float(x)) for x in reference_probs]
    if not p_head:
        raise ValueError("top_k_probs must be non-empty")
    if len(r_head) != len(p_head):
        raise ValueError("reference_probs must align with top_k_probs length")
    p_sum = math.fsum(p_head)
    if p_sum > 1.0 + 1e-12:
        p_head = [x / p_sum for x in p_head]
        p_sum = 1.0
    p_tail = max(0.0, 1.0 - p_sum)
    r_sum = math.fsum(r_head)
    ref_tail = max(0.0, 1.0 - r_sum)
    ref_supported_on_topk = ref_tail <= 1e-9

    head_sq = math.fsum((p - r) ** 2 for p, r in zip(p_head, r_head))
    p_k = min(p_head)
    rem_n = max(1, int(vocab_size) - len(p_head))

    min_p_tail_sq = (p_tail ** 2) / float(rem_n) if p_tail > 0.0 else 0.0
    cap = min(p_k, p_tail)
    if cap <= 1e-15 or p_tail <= 1e-15:
        max_p_tail_sq = 0.0
    else:
        slots = int(math.floor(p_tail / cap))
        rem = max(0.0, p_tail - slots * cap)
        max_p_tail_sq = slots * (cap ** 2) + (rem ** 2)

    if ref_supported_on_topk:
        dk_lo = 0.5 * (head_sq + min_p_tail_sq)
        dk_hi = 0.5 * (head_sq + max_p_tail_sq)
    else:
        # General tail bound when r also places mass outside top-K: ||p_tail - r_tail||_2^2 in
        # [max(0, ||p_tail||_2 - ||r_tail||_2)^2, ||p_tail||_2^2 + ||r_tail||_2^2]
        # using max ||r_tail||_2 <= ref_tail.
        dk_lo = 0.5 * head_sq
        dk_hi = 0.5 * (head_sq + max_p_tail_sq + (ref_tail ** 2))
    return {
        "dk_lower": round(dk_lo, 8),
        "dk_upper": round(dk_hi, 8),
        "bound_width": round(max(0.0, dk_hi - dk_lo), 8),
        "p_tail": round(p_tail, 10),
        "ref_tail": round(ref_tail, 10),
        "ref_supported_on_topk": ref_supported_on_topk,
        "lipschitz_l1_constant": 1.0,
    }


def k_phi_integral(
    probabilities: Sequence[float] | Mapping[str, float],
    phi_prime: Callable[[float], float] | None = None,
    *,
    phi: Callable[[float], float] | None = None,
    steps: int = 200,
) -> float:
    """Compute K_phi(p) = int_0^1 phi'(tau) * A_tau(p) d(tau).

    Uses exact zero-residual sorted-knot Lebesgue layer-cake quadrature whenever a
    primitive phi (with phi(0) = 0) is provided or phi_prime is None (uniform phi(t) = t).
    Falls back to midpoint quadrature only when a custom derivative phi_prime is passed
    without its antiderivative phi.
    """
    vals = [float(x) for x in (probabilities.values() if isinstance(probabilities, Mapping) else probabilities)]
    if not vals:
        return 0.0
    if phi is not None:
        return round(sorted_knot_layer_cake(vals, phi), 6)
    if phi_prime is None:
        return round(sorted_knot_layer_cake(vals, lambda t: t), 6)
    if isinstance(steps, bool) or not isinstance(steps, int) or steps < 1:
        raise ValueError("steps must be a positive integer")
    h = 1.0 / steps
    acc = 0.0
    for idx in range(steps):
        tau = (idx + 0.5) * h
        a_tau = sum(1 for p in vals if p > tau)
        acc += float(phi_prime(tau)) * a_tau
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
        accessible = sum(1 for option in options_t if option.probability > resolved.tau)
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


def theorem4_clone_amplification_delta(p: float, n_clones: int = 3) -> float:
    """Paper #40 Theorem 4 homogeneous clone-amplification shift Delta_clone(p, n_clones).

    For n_clones = 3 identical/correlated clones sharing probability p in [0, 1]:
        P_maj3(p) - p = (3*p^2 - 2*p^3) - p = p * (1 - p) * (2*p - 1).
    When p < 0.5 (shared backbone blind spot), Delta_clone < 0, amplifying correlated
    family errors while producing deceptive zero-disagreement consensus.
    """
    pf = probability(p, "p")
    if isinstance(n_clones, bool) or not isinstance(n_clones, int) or n_clones < 1:
        raise ValueError("n_clones must be a non-bool integer >= 1")
    if n_clones == 1:
        return 0.0
    if n_clones == 3:
        return float(pf * (1.0 - pf) * (2.0 * pf - 1.0))
    half = n_clones // 2
    maj_prob = 0.0
    q = 1.0 - pf
    for k in range(half + 1, n_clones + 1):
        maj_prob += math.comb(n_clones, k) * (pf ** k) * (q ** (n_clones - k))
    if n_clones % 2 == 0:
        maj_prob += 0.5 * math.comb(n_clones, half) * (pf ** half) * (q ** half)
    return float(maj_prob - pf)


def normalize_backbone_family(model_or_family: str) -> str:
    """Normalize a model identifier or tag to its canonical backbone family."""
    raw = str(model_or_family or "").strip().lower()
    if not raw:
        return "unknown"
    base = raw.split("/")[-1]
    for family, markers in (
        ("qwen", ("qwen", "alibaba", "qwq")),
        ("gemma", ("gemma",)),
        ("gemini", ("gemini",)),
        ("llama", ("llama", "meta-llama", "codellama")),
        ("claude", ("claude", "anthropic")),
        ("openai", ("gpt-", "gpt4", "o1", "o3", "o4", "codex", "openai")),
        ("deepseek", ("deepseek",)),
        ("mistral", ("mistral", "mixtral", "codestral", "ministral")),
        ("phi", ("phi-", "phi3", "phi4")),
        ("smollm", ("smollm",)),
        ("falcon", ("falcon",)),
        ("yi", ("yi-",)),
    ):
        if any(m in raw or m in base for m in markers):
            return family
    stem = re.split(r"[:@_\-0-9.]", base, maxsplit=1)[0].strip()
    return stem or base


def deduplicate_backbone_families(
    dists: Sequence[Sequence[float]],
    backbone_families: Sequence[str],
    weights: Sequence[float] | None = None,
) -> Dict[str, Any]:
    """Pool homogeneous backbone-family clones and cap family weight <= 1 / K_distinct_families."""
    normed, w, zero_indices = _sanitize_distributions(dists, weights)
    k_agents = len(normed)
    if len(backbone_families) != k_agents:
        raise ValueError("backbone_families length must match len(dists)")
    if k_agents == 0:
        return {
            "distinct_families": [],
            "k_distinct_families": 0,
            "family_weight_cap": 0.0,
            "clone_amplification_detected": False,
            "family_distributions": [],
            "family_weights": [],
            "normalized_families": [],
        }
    n_dim = len(normed[0])
    zero_set = set(zero_indices)
    norm_fams = [normalize_backbone_family(f) for f in backbone_families]
    fam_order: list[str] = []
    fam_members: dict[str, list[int]] = {}
    for idx, fam in enumerate(norm_fams):
        if idx in zero_set or w[idx] <= 0.0:
            continue
        if fam not in fam_members:
            fam_order.append(fam)
            fam_members[fam] = []
        fam_members[fam].append(idx)
    if not fam_order:
        for idx, fam in enumerate(norm_fams):
            if fam not in fam_members:
                fam_order.append(fam)
                fam_members[fam] = []
            fam_members[fam].append(idx)

    k_fam = len(fam_order)
    tau_max_cap = 1.0 / float(max(k_fam, 1))
    fam_dists: list[list[float]] = []
    raw_fam_weights: list[float] = []
    for fam in fam_order:
        idxs = fam_members[fam]
        sub_w_sum = math.fsum(w[i] for i in idxs)
        if sub_w_sum > 0.0:
            rep = [
                math.fsum((w[i] / sub_w_sum) * normed[i][j] for i in idxs)
                for j in range(n_dim)
            ]
        else:
            rep = [
                math.fsum(normed[i][j] for i in idxs) / float(len(idxs))
                for j in range(n_dim)
            ]
        fam_dists.append(rep)
        # Enforce tau_max <= 1 / K_distinct_families per backbone family
        raw_fam_weights.append(min(max(sub_w_sum, 1e-12), tau_max_cap))

    cap_sum = math.fsum(raw_fam_weights)
    # After capping each family <= 1/K_distinct_families, equalized cap assigns exact 1/K_fam when all hit cap
    if cap_sum > 0.0:
        # Preserve tau_max <= 1 / K_distinct_families strictly (up to 1e-12) by equalizing across active families
        if any((rw / cap_sum) > tau_max_cap + 1e-12 for rw in raw_fam_weights):
            fam_weights = [tau_max_cap] * k_fam
        else:
            fam_weights = [rw / cap_sum for rw in raw_fam_weights]
    else:
        fam_weights = [tau_max_cap] * k_fam

    active_agents = sum(1 for i in range(k_agents) if i not in zero_set and w[i] > 0.0)
    clone_detected = active_agents > k_fam
    return {
        "distinct_families": fam_order,
        "k_distinct_families": k_fam,
        "family_weight_cap": round(tau_max_cap, 8),
        "clone_amplification_detected": clone_detected,
        "family_distributions": fam_dists,
        "family_weights": fam_weights,
        "normalized_families": norm_fams,
    }


def arbitrate_consensus(
    dists: Sequence[Sequence[float]],
    weights: Sequence[float] | None = None,
    *,
    backbone_families: Sequence[str] | None = None,
    coherence_min: float = 0.45,
    echo_dk_tol: float = 1e-9,
    uniform_tol: float = 1e-9,
    min_agents: int = 2,
    tau: float = DEFAULT_TAU,
) -> Dict[str, Any]:
    """Evaluate Theorem 15 consensus arbitration with echo-chamber, low-coherence, and Theorem 4 clone guards."""
    coherence_min, echo_dk_tol, uniform_tol, min_agents, tau = _validate_arbitration_params(
        coherence_min, echo_dk_tol, uniform_tol, min_agents, tau
    )
    normed, w, zero_indices = _sanitize_distributions(dists, weights)
    fam_dedup: Dict[str, Any] | None = None
    if backbone_families is not None:
        fam_dedup = deduplicate_backbone_families(dists, backbone_families, weights=weights)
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
            "clone_amplification_detected": False,
            "distinct_backbone_families": fam_dedup["distinct_families"] if fam_dedup else None,
            "k_distinct_families": fam_dedup["k_distinct_families"] if fam_dedup else None,
            "family_weight_cap_tau_max": fam_dedup["family_weight_cap"] if fam_dedup else None,
            "abstained": True,
            "zero_vector_agents": zero_indices,
            "rogue_agent_indices": [],
            "agent_l2_sq_to_p_bar": [0.0] * k_agents,
            "consensus_p_bar": p_list,
            "consensus_argmax": 0 if n_dim > 0 else -1,
            "consensus_confidence": round(1.0 / n_dim, 6) if n_dim > 0 else 0.0,
            "a_tau_pool": sum(1 for x in p_list if x > float(tau)),
            "tau": float(tau),
        }

    zero_set = set(zero_indices)
    effective_k = sum(1 for i in range(k_agents) if i not in zero_set and w[i] > 0.0)
    if fam_dedup is not None and fam_dedup["k_distinct_families"] > 0:
        pool_dists = fam_dedup["family_distributions"]
        pool_w = fam_dedup["family_weights"]
        k_pool = len(pool_dists)
        p_bar = [math.fsum(pool_w[i] * pool_dists[i][j] for i in range(k_pool)) for j in range(n_dim)]
        m2_mean = math.fsum(pool_w[i] * math.fsum(x * x for x in pool_dists[i]) for i in range(k_pool))
        h_each_pool = [-math.fsum(x * math.log(x) for x in r if x > 0.0) for r in pool_dists]
        effective_quorum = fam_dedup["k_distinct_families"]
    else:
        p_bar = [math.fsum(w[i] * normed[i][j] for i in range(k_agents)) for j in range(n_dim)]
        m2_mean = math.fsum(w[i] * math.fsum(x * x for x in normed[i]) for i in range(k_agents))
        h_each_pool = [-math.fsum(x * math.log(x) for x in r if x > 0.0) for r in normed]
        pool_w = w
        k_pool = k_agents
        effective_quorum = effective_k

    m2_pool = math.fsum(x * x for x in p_bar)
    d_k = max(0.0, m2_mean - m2_pool)
    agent_divs = [round(math.fsum((normed[i][j] - p_bar[j]) ** 2 for j in range(n_dim)), 8) for i in range(k_agents)]
    h_pool = -math.fsum(x * math.log(x) for x in p_bar if x > 0.0)
    jsd = max(0.0, h_pool - math.fsum(pool_w[i] * h_each_pool[i] for i in range(k_pool)))
    denom = m2_mean - (1.0 / n_dim)
    coherence_c_k = 1.0 if denom <= 1e-12 else min(1.0, max(0.0, (m2_pool - 1.0 / n_dim) / denom))
    excess_mean = max(0.0, m2_mean - (1.0 / n_dim))
    excess_pool = max(0.0, m2_pool - (1.0 / n_dim))
    clone_det = bool(fam_dedup["clone_amplification_detected"]) if fam_dedup is not None else False

    if n_dim == 1:
        verdict, reason, abstained, echo_det, rogue_det, bluff_det = (
            "ABSTAIN", "degenerate_1d_simplex", True, False, False, True
        )
    elif excess_pool <= uniform_tol or excess_mean <= uniform_tol:
        verdict, reason, abstained, echo_det, rogue_det, bluff_det = (
            "ABSTAIN", "uniform_uninformative_consensus", True, False, False, True
        )
    elif fam_dedup is not None and effective_quorum < min_agents and effective_k >= min_agents:
        verdict, reason, abstained, echo_det, rogue_det, bluff_det = (
            "ABSTAIN", "homogeneous_backbone_clone_amplification", True, True, False, False
        )
        clone_det = True
    elif effective_quorum < min_agents:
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
        "quorum_met": effective_quorum >= min_agents,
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
        "clone_amplification_detected": clone_det,
        "distinct_backbone_families": fam_dedup["distinct_families"] if fam_dedup else None,
        "k_distinct_families": fam_dedup["k_distinct_families"] if fam_dedup else None,
        "family_weight_cap_tau_max": fam_dedup["family_weight_cap"] if fam_dedup else None,
        "abstained": abstained,
        "zero_vector_agents": zero_indices,
        "rogue_agent_indices": rogue_indices,
        "agent_l2_sq_to_p_bar": agent_divs,
        "consensus_p_bar": [round(x, 8) for x in p_bar],
        "consensus_argmax": int(top_idx),
        "consensus_confidence": round(p_bar[top_idx], 6),
        "a_tau_pool": sum(1 for x in p_bar if x > float(tau)),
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
    "deduplicate_backbone_families",
    "directive_violation",
    "k_phi_integral",
    "kloster_breadth",
    "normalize_backbone_family",
    "normalized_brier_divergence_bounds",
    "normalize_firewall_text",
    "options_from_probabilities",
    "options_from_scores",
    "pigeonhole_top_k_exact",
    "probability",
    "sorted_knot_layer_cake",
    "theorem4_clone_amplification_delta",
    "top_k_accessible_volume_bounds",
    "topk_tail_safe_phi4_bounds",
]
