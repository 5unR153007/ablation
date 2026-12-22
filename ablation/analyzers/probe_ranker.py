"""
probe_ranker.py - Probe candidate generation and expected-value ranking.

Implements the probe selection formula from active-hypothesis-engine-plan.md:

    probe_value = predicted_disagreement
                * observability
                * analyzer_reliability
                / max(estimated_cost, epsilon)

Probes are generated for a set of surviving hypotheses.
Only probes that could change at least one hypothesis state are ranked.
Probes with identical predicted outcomes across all hypotheses are skipped.
"""
from __future__ import annotations

import math
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

from .hypothesis_models import (
    ConfidenceState, EvidenceRecord, HypothesisRecord, ProbeRecord,
)


# ── Probe kind definitions ────────────────────────────────────────────────────
# cost=1.0 is the baseline; lower = cheaper.

_PROBE_CATALOG: Dict[str, Dict] = {
    "cfg": {
        "analyzer": "CFGBuilder",
        "estimated_cost": 1.0,
        "observability": 0.9,
        "reliability": 0.85,
        "description": "Rebuild CFG from candidate entry point",
    },
    "xref": {
        "analyzer": "XRefGraph",
        "estimated_cost": 0.8,
        "observability": 0.85,
        "reliability": 0.80,
        "description": "Resolve callers, callees, string and PLT references",
    },
    "disassembly": {
        "analyzer": "Capstone",
        "estimated_cost": 0.5,
        "observability": 0.95,
        "reliability": 0.90,
        "description": "Decode ambiguous region under candidate mode/boundary",
    },
    "taint": {
        "analyzer": "ARM64TaintTracker",
        "estimated_cost": 3.0,
        "observability": 0.80,
        "reliability": 0.75,
        "description": "Test whether a source can influence a claimed sink",
    },
    "semantic": {
        "analyzer": "SemanticSearcher",
        "estimated_cost": 2.0,
        "observability": 0.60,
        "reliability": 0.65,
        "description": "Retrieve similar functions for analyst prioritization",
    },
    "version": {
        "analyzer": "DTWMatcher",
        "estimated_cost": 2.5,
        "observability": 0.70,
        "reliability": 0.70,
        "description": "Compare candidate homologs across firmware versions",
    },
    "manual": {
        "analyzer": "analyst",
        "estimated_cost": 10.0,
        "observability": 1.0,
        "reliability": 0.95,
        "description": "Analyst-confirmed evidence (manual inspection)",
    },
    "lifter": {
        "analyzer": "BinaryLifter",
        "estimated_cost": 1.5,
        "observability": 0.80,
        "reliability": 0.80,
        "description": "Lift function to pseudo-C IR and inspect data flow",
    },
    "dynamic": {
        "analyzer": "DynamicSandbox",
        "estimated_cost": 2.0,
        "observability": 0.95,
        "reliability": 0.85,
        "description": "Execute leaf function in Unicorn sandbox; observe return value and memory writes",
    },
}


def probe_kinds() -> List[str]:
    return list(_PROBE_CATALOG.keys())


# ── Disagreement estimators ───────────────────────────────────────────────────

def _confidence_spread(hypotheses: List[HypothesisRecord]) -> float:
    """How spread out are the current confidence values?"""
    if len(hypotheses) < 2:
        return 0.0
    confs = [h.confidence for h in hypotheses]
    return max(confs) - min(confs)


def _predicted_probe_signature(h: HypothesisRecord, probe_kind: str) -> str:
    """Derive a deterministic outcome equivalence-class key for hypothesis h under probe_kind."""
    claim = h.claim if isinstance(h.claim, dict) else {}
    subj = h.subject if isinstance(h.subject, dict) else {}
    if probe_kind in ("cfg", "disassembly", "taint", "lifter", "dynamic"):
        va = claim.get("target_va") or claim.get("callee_va") or claim.get("sink_va") or subj.get("va")
        if va is not None:
            return f"va:{va}"
    for key in ("role", "callee", "sink", "protocol", "homolog", "struct_type", "label", "summary"):
        if claim.get(key) is not None:
            return f"{key}:{claim[key]}"
    if claim:
        items = sorted((str(k), str(v)) for k, v in claim.items())
        return "claim:" + "|".join(f"{k}={v}" for k, v in items[:4])
    return f"hyp:{h.id}:{h.status}"


def kloster_jensen_hypothesis_disagreement(
    hypotheses: List[HypothesisRecord],
    probe_kind: str = "",
) -> float:
    """Compute normalized Theorem 15 Kloster-Jensen Brier Disagreement D_K across competing hypotheses.

    Each surviving hypothesis i (with normalized belief weight alpha_i proportional to confidence)
    projects a forecast vector p^(i) onto the simplex of distinct predicted probe outcomes plus
    an 'other/null' residual coordinate. Normalized D_K = (sum_i alpha_i ||p^(i)||_2^2 - ||p_bar||_2^2)
    scaled onto [0, 1], reaching positive disagreement even when competing hypotheses share equal
    confidence (where naive max - min confidence spread vanishes).
    """
    if len(hypotheses) < 2:
        return 0.0

    outcomes: List[str] = []
    hyp_outcomes: List[str] = []
    for h in hypotheses:
        sig = _predicted_probe_signature(h, probe_kind)
        hyp_outcomes.append(sig)
        if sig not in outcomes:
            outcomes.append(sig)

    m_distinct = len(outcomes)
    if m_distinct <= 1:
        # Identical predicted probe outcome across all surviving hypotheses: measure internal confidence variance
        confs = [max(0.0, min(1.0, float(h.confidence))) for h in hypotheses]
        w_raw = [max(c, 1e-6) for c in confs]
        w_sum = sum(w_raw)
        alphas = [w / w_sum for w in w_raw]
        p_vecs = [[c, 1.0 - c] for c in confs]
        p_bar = [
            sum(alphas[i] * p_vecs[i][0] for i in range(len(hypotheses))),
            sum(alphas[i] * p_vecs[i][1] for i in range(len(hypotheses))),
        ]
        m2_mean = sum(alphas[i] * (p_vecs[i][0] ** 2 + p_vecs[i][1] ** 2) for i in range(len(hypotheses)))
        m2_pool = p_bar[0] ** 2 + p_bar[1] ** 2
        return min(1.0, max(0.0, (m2_mean - m2_pool) * 2.0))

    outcome_idx = {sig: idx for idx, sig in enumerate(outcomes)}
    n_dim = m_distinct + 1  # +1 for residual complement mass (1 - c_i)
    confs = [max(0.0, min(1.0, float(h.confidence))) for h in hypotheses]
    w_raw = [max(c, 1e-6) for c in confs]
    w_sum = sum(w_raw)
    alphas = [w / w_sum for w in w_raw]

    p_vecs: List[List[float]] = []
    for h_i, c_i in enumerate(confs):
        vec = [0.0] * n_dim
        vec[outcome_idx[hyp_outcomes[h_i]]] = c_i
        vec[-1] = 1.0 - c_i
        p_vecs.append(vec)

    p_bar = [
        sum(alphas[i] * p_vecs[i][j] for i in range(len(hypotheses)))
        for j in range(n_dim)
    ]
    m2_mean = sum(alphas[i] * sum(x * x for x in p_vecs[i]) for i in range(len(hypotheses)))
    m2_pool = sum(x * x for x in p_bar)
    d_k = max(0.0, m2_mean - m2_pool)
    max_possible_dk = max(1e-9, 1.0 - (1.0 / float(m_distinct)))
    return min(1.0, d_k / max_possible_dk)


def _hypothesis_disagreement(
    hypotheses: List[HypothesisRecord],
    probe_kind: str,
) -> float:
    """Estimate probe disagreement combining normalized THM-15 Brier D_K and structural diversity."""
    if not hypotheses:
        return 0.0

    statuses = {h.status for h in hypotheses}
    status_diversity = len(statuses) / max(len(ConfidenceState), 1)

    va_diversity = 0.0
    if probe_kind in ("cfg", "disassembly", "taint", "lifter"):
        vas = {h.claim.get("target_va") or h.subject.get("va") for h in hypotheses}
        vas.discard(None)
        va_diversity = min(1.0, len(vas) / max(len(hypotheses), 1))

    spread = _confidence_spread(hypotheses)
    dk_norm = kloster_jensen_hypothesis_disagreement(hypotheses, probe_kind)
    return max(dk_norm, spread, status_diversity * 0.3, va_diversity * 0.4)


def select_shapiro_bisection_probe(
    hypotheses: Sequence[HypothesisRecord],
    candidate_probes: Optional[Sequence[ProbeRecord]] = None,
    *,
    probe_partitions: Optional[Mapping[str, Sequence[str]]] = None,
) -> Optional[ProbeRecord]:
    """Book #7 (Ehud Shapiro 1983) Divide-and-Query weight-balanced bisection selector.

    Given surviving hypotheses H with total weight W = sum_{h in H} w(h), selects the
    probe q minimizing |2 * w(S_q) - W| so each oracle query halves the remaining
    hypothesis weight in O(log W) steps.
    """
    hyps = list(hypotheses)
    if not hyps:
        return None

    weight_by_id: Dict[str, float] = {
        h.id: max(float(h.confidence), 1e-6) for h in hyps
    }
    total_w = sum(weight_by_id.values())
    if total_w <= 0.0:
        return None

    probes: List[ProbeRecord] = list(candidate_probes) if candidate_probes is not None else []
    if not probes:
        # Synthesize cumulative prefix bisection probes over sorted hypothesis targets (e.g. indirect-call VAs)
        ordered = sorted(hyps, key=lambda h: (-weight_by_id[h.id], str(h.id)))
        running_ids: List[str] = []
        for idx, h in enumerate(ordered[:-1] if len(ordered) > 1 else ordered):
            running_ids.append(h.id)
            p = ProbeRecord.create(
                kind="disassembly",
                target_hypothesis_ids=list(running_ids),
                analyzer="ShapiroDivideAndQuery",
                parameters={
                    "partition_hypothesis_ids": list(running_ids),
                    "description": f"Shapiro weight-balanced bisection split #{idx + 1}",
                },
                estimated_cost=1.0,
                observability=0.95,
                predicted_disagreement=0.5,
                notes="Shapiro Divide-and-Query bisection probe",
            )
            probes.append(p)

    best_probe: Optional[ProbeRecord] = None
    best_key: Optional[Tuple[float, float, float]] = None
    best_sub_w: float = 0.0

    for probe in probes:
        part_ids: Optional[Sequence[str]] = None
        if probe_partitions and probe.id in probe_partitions:
            part_ids = probe_partitions[probe.id]
        elif probe_partitions and probe.kind in probe_partitions:
            part_ids = probe_partitions[probe.kind]
        elif isinstance(probe.parameters, dict) and "partition_hypothesis_ids" in probe.parameters:
            part_ids = probe.parameters["partition_hypothesis_ids"]
        else:
            part_ids = probe.target_hypothesis_ids

        sub_set = {str(hid) for hid in (part_ids or ()) if str(hid) in weight_by_id}
        if len(sub_set) == len(weight_by_id) and len(hyps) >= 2:
            # Partition by dominant predicted outcome signature when probe lists all hypotheses
            sigs: Dict[str, List[str]] = {}
            for h in hyps:
                sigs.setdefault(_predicted_probe_signature(h, probe.kind), []).append(h.id)
            if len(sigs) >= 2:
                # Greedily pack outcome clusters closest to W / 2
                running_w = 0.0
                chosen_cluster: set[str] = set()
                for cluster_ids in sorted(sigs.values(), key=lambda ids: -sum(weight_by_id[i] for i in ids)):
                    cw = sum(weight_by_id[i] for i in cluster_ids)
                    if abs(2.0 * (running_w + cw) - total_w) <= abs(2.0 * running_w - total_w) or not chosen_cluster:
                        running_w += cw
                        chosen_cluster.update(cluster_ids)
                sub_set = chosen_cluster

        sub_w = sum(weight_by_id[hid] for hid in sub_set)
        imbalance = abs(2.0 * sub_w - total_w)
        sort_key = (round(imbalance, 9), float(probe.estimated_cost), -float(probe.expected_information_gain))
        if best_key is None or sort_key < best_key:
            best_key = sort_key
            best_probe = probe
            best_sub_w = sub_w

    if best_probe is not None:
        params = dict(best_probe.parameters or {})
        params["shapiro_bisection"] = {
            "total_weight_W": round(total_w, 6),
            "subset_weight_w": round(best_sub_w, 6),
            "imbalance_abs_2w_minus_W": round(abs(2.0 * best_sub_w - total_w), 6),
            "query_bound_ceil_log2": int(math.ceil(math.log2(max(len(hyps), 2)))),
        }
        best_probe.parameters = params
    return best_probe


# ── Probe ranker ──────────────────────────────────────────────────────────────

class ProbeRanker:
    """Generate and rank probe candidates for a set of surviving hypotheses."""

    def __init__(self, configuration: Optional[Dict] = None):
        self._catalog = dict(_PROBE_CATALOG)
        if configuration:
            overrides = configuration.get("probe_catalog_overrides", {})
            for kind, vals in overrides.items():
                if kind in self._catalog:
                    self._catalog[kind].update(vals)
                else:
                    self._catalog[kind] = vals

    def generate(
        self,
        hypotheses: List[HypothesisRecord],
        executed_kinds: Optional[List[str]] = None,
        max_candidates: int = 10,
    ) -> List[ProbeRecord]:
        """Generate ranked probe candidates for the given hypotheses.

        Args:
            hypotheses:     Surviving (non-rejected) hypotheses.
            executed_kinds: Probe kinds already executed this session (reduce repeats).
            max_candidates: Max number of candidates to return.

        Returns:
            Ranked list of ProbeRecord objects, highest expected info gain first.
            These are NOT executed - call HypothesisEngine.execute_probe() to run one.
        """
        if not hypotheses:
            return []

        executed_kinds = list(executed_kinds or [])
        h_ids = [h.id for h in hypotheses]
        candidates: List[ProbeRecord] = []

        for kind, meta in self._catalog.items():
            # De-prioritize already-executed kinds (but don't exclude entirely)
            recent_penalty = 0.3 if kind in executed_kinds else 1.0

            disagreement = _hypothesis_disagreement(hypotheses, kind)
            if disagreement < 0.05:
                # This probe can't meaningfully distinguish the hypotheses
                continue

            reliability = meta["reliability"]
            observability = meta["observability"] * recent_penalty
            cost = meta["estimated_cost"]

            eig = (disagreement * observability * reliability) / max(cost, 1e-6)

            probe = ProbeRecord.create(
                kind=kind,
                target_hypothesis_ids=h_ids,
                analyzer=meta["analyzer"],
                parameters={"description": meta["description"]},
                estimated_cost=cost,
                observability=observability,
                predicted_disagreement=disagreement,
                notes=meta["description"],
            )
            probe.expected_information_gain = eig
            candidates.append(probe)

        candidates.sort(key=lambda p: p.expected_information_gain, reverse=True)
        return candidates[:max_candidates]

    def top_probe(
        self,
        hypotheses: List[HypothesisRecord],
        executed_kinds: Optional[List[str]] = None,
    ) -> Optional[ProbeRecord]:
        """Return the single highest-value probe, or None if none useful."""
        ranked = self.generate(hypotheses, executed_kinds=executed_kinds, max_candidates=1)
        return ranked[0] if ranked else None

    def plan_report(
        self,
        hypotheses: List[HypothesisRecord],
        executed_kinds: Optional[List[str]] = None,
        top_n: int = 5,
    ) -> str:
        """Return a human-readable probe plan for analyst review."""
        candidates = self.generate(hypotheses, executed_kinds=executed_kinds, max_candidates=top_n)
        if not hypotheses:
            return "No surviving hypotheses - nothing to probe."
        lines = [
            f"Probe plan for {len(hypotheses)} surviving hypotheses "
            f"(showing top {min(top_n, len(candidates))}):"
        ]
        for i, p in enumerate(candidates, 1):
            lines.append(
                f"  {i}. [{p.kind}] {p.analyzer}  "
                f"eig={p.expected_information_gain:.3f}  "
                f"cost={p.estimated_cost:.1f}  "
                f"disagree={p.predicted_disagreement:.2f}"
            )
            lines.append(f"     {p.notes}")
        if not candidates:
            lines.append("  (no probes can distinguish the current hypothesis set)")
        return "\n".join(lines)


__all__ = [
    "ProbeRanker",
    "kloster_jensen_hypothesis_disagreement",
    "probe_kinds",
    "select_shapiro_bisection_probe",
]
