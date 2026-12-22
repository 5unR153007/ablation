"""White-box LLM output-distribution control gate and Edmonds-Karp CFG crux partitioner (v36).

Zero-dependency stdlib implementation of:
  - Exact Top-K logprob simplex reconstruction over vocabulary size N (default 151,936).
  - Accessible Volume A_tau(p) with exact Pigeonhole / superlevel tail bounds.
  - Layer-cake sorted-knot quadrature kappa_phi(p) = int_0^1 phi'(tau) A_tau(p) d(tau).
  - Zero-log Schur-convex 1-Lipschitz quartic sharpness bounds [Phi_4_min, Phi_4_max].
  - 1-Lipschitz normalized Brier divergence bounds [D_K_min, D_K_max].
  - Deterministic zero-cost gate + classical Edmonds-Karp max-flow / min-cut CFG slicer.
"""

from __future__ import annotations

import bisect
from collections import deque
from dataclasses import asdict, dataclass
import hashlib
import hmac
import json
import math
from pathlib import Path
import re
from typing import Any, Callable, Mapping, Sequence


DEFAULT_VOCAB_SIZE = 151_936
DEFAULT_TOP_K = 16
DEFAULT_TAU = 0.16
DEFAULT_PHI4_MIN_THRESHOLD = 0.60
DEFAULT_DK_MAX_THRESHOLD = 0.24

_NOP_RE = re.compile(r"^\s*(?:\+[0-9a-fA-F]+\s+|0x[0-9a-fA-F]+:?\s+)?(?:nop|endbr64|endbr32)\b", re.IGNORECASE)
_SINK_HINTS = (
    "system", "exec", "popen", "strcpy", "strcat", "sprintf", "gets",
    "memcpy", "memmove", "recv", "read", "scanf", "sink", "call",
)
_BOILERPLATE_BLOCKS = frozenset({
    "crt_init", "_start", "__libc_csu_init", "__libc_csu_fini",
    "frame_dummy", "__do_global_dtors_aux", "register_tm_clones",
})


@dataclass(frozen=True)
class WhiteBoxGateConfig:
    """Deterministic control-gate thresholds and simplex parameters."""

    vocab_size: int = DEFAULT_VOCAB_SIZE
    top_k: int = DEFAULT_TOP_K
    tau: float = DEFAULT_TAU
    phi4_threshold: float = DEFAULT_PHI4_MIN_THRESHOLD
    d_k_threshold: float = DEFAULT_DK_MAX_THRESHOLD
    require_unimodal_volume: int = 1


@dataclass(frozen=True)
class SimplexSlice:
    """Reconstructed top-K probability head and residual tail mass on Delta^(N-1)."""

    tokens: tuple[str, ...]
    probs: tuple[float, ...]
    p_tail: float
    vocab_size: int
    k_observed: int
    top_k_mass: float


@dataclass(frozen=True)
class CruxSliceResult:
    """Classical Edmonds-Karp min-cut CFG crux compression packet."""

    entry_block: str
    sink_block: str
    max_flow: float
    min_cut_edges: tuple[tuple[str, str], ...]
    retained_blocks: tuple[str, ...]
    pruned_blocks: tuple[str, ...]
    compressed_disasm: str
    raw_baseline_tokens: int
    crux_slice_tokens: int
    compression_ratio: float


@dataclass(frozen=True)
class WhiteBoxGateVerdict:
    """Verified closed-loop white-box gate telemetry and deterministic routing decision."""

    commit_local_zero_cost: bool
    action: str
    reason: str
    tau: float
    k_observed: int
    vocab_size: int
    top_k_mass: float
    p_tail: float
    tail_exact_at_tau: bool
    a_tau_min: int
    a_tau_max: int
    phi4_min: float
    phi4_max: float
    d_k_min: float
    d_k_max: float
    raw_brier_l2_sq_min: float
    raw_brier_l2_sq_max: float
    shannon_entropy_nats_min: float
    shannon_entropy_nats_max: float
    evaluated_token_count: int
    anchor_token: str
    crux_slice: dict[str, Any] | None = None
    receipt_sha384: str = ""
    calibrated_confidence: float = 0.0
    formatting_mass_quotiented: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        """Return JSON-serializable telemetry dictionary."""
        return asdict(self)


_CALIBRATION_CACHE: dict[str, Any] | None = None
_BB_HEX_RE = re.compile(r"^(?:bb_)?(?:0x)?([0-9a-fA-F]+)$")
_DISASM_VA_RE = re.compile(r"^\s*(?:0x([0-9a-fA-F]+):|\+([0-9a-fA-F]+)\b)")
_LABEL_HEADER_RE = re.compile(r"^\s*([A-Za-z_.][A-Za-z0-9_.$]*):\s*(?:;.*)?$")


def _load_bundled_metacog_calibrator() -> dict[str, Any] | None:
    """Load and SHA-256-verify bundled data/metacog_calibration.v1.json once."""
    global _CALIBRATION_CACHE
    if _CALIBRATION_CACHE is not None:
        return _CALIBRATION_CACHE
    cal_path = Path(__file__).resolve().parent / "data" / "metacog_calibration.v1.json"
    if not cal_path.is_file():
        return None
    try:
        payload = json.loads(cal_path.read_text(encoding="utf-8"))
        if payload.get("schema") != "zoe-metacog-calibration/v1":
            return None
        declared = str(payload.get("payload_sha256", "")).lower()
        body = {k: v for k, v in payload.items() if k != "payload_sha256"}
        computed = hashlib.sha256(
            json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
        ).hexdigest()
        if len(declared) != 64 or not hmac.compare_digest(declared, computed):
            return None
        mean = tuple(float(x) for x in payload["feature_mean"])
        inv_scale = tuple(1.0 / float(x) for x in payload["feature_scale"])
        rbf = payload["rbf_svm"]
        neg_gamma = -float(rbf["gamma"])
        bias = float(rbf["bias"])
        sv_terms = tuple(
            (float(e["alpha"]) * float(e["y"]), tuple(float(v) for v in e["sv"]))
            for e in rbf["support_vectors"]
        )
        platt = payload["platt"]
        knots = payload["isotonic_knots"]
        _CALIBRATION_CACHE = {
            "mean": mean,
            "inv_scale": inv_scale,
            "neg_gamma": neg_gamma,
            "bias": bias,
            "sv_terms": sv_terms,
            "platt_a": float(platt["a"]),
            "platt_b": float(platt["b"]),
            "knot_xs": tuple(float(p[0]) for p in knots),
            "knot_ys": tuple(float(p[1]) for p in knots),
            "payload_sha256": computed,
        }
        return _CALIBRATION_CACHE
    except Exception:
        return None


def evaluate_calibrated_metacog_confidence(
    simplex: SimplexSlice,
    *,
    a_max: int,
    tail_exact: bool,
    phi4_min: float,
    dk_max: float,
) -> float:
    """Evaluate RBF-SVM + Platt + PAVA isotonic calibrated confidence from metacog_calibration.v1.json."""
    cal = _load_bundled_metacog_calibrator()
    if cal is None or simplex.k_observed == 0:
        return round(float(simplex.probs[0]) if simplex.k_observed > 0 else 0.0, 6)
    fok = max(0.0, min(1.0, float(simplex.probs[0])))
    jol = max(0.0, min(1.0, 1.0 - float(dk_max)))
    a_tilde = max(0.0, min(1.0, float(a_max) / float(max(simplex.k_observed, 1))))
    m4_root = max(0.0, min(1.0, float(phi4_min)))
    c_k = 1.0 if (a_max == 1 and tail_exact) else max(0.0, min(1.0, 1.0 - 0.35 * float(max(0, a_max - 1))))
    raw_vec = (fok, jol, a_tilde, m4_root, c_k)
    mean = cal["mean"]
    inv_scale = cal["inv_scale"]
    z_vec = tuple((raw_vec[i] - mean[i]) * inv_scale[i] for i in range(5))
    neg_gamma = cal["neg_gamma"]
    margin = float(cal["bias"])
    for coef, sv in cal["sv_terms"]:
        sq = sum((z_vec[i] - sv[i]) ** 2 for i in range(5))
        margin += coef * math.exp(neg_gamma * sq)
    logit = cal["platt_a"] * margin + cal["platt_b"]
    if logit >= 35.0:
        p_platt = 1.0 / (1.0 + math.exp(-35.0))
    elif logit <= -35.0:
        p_platt = 1.0 / (1.0 + math.exp(35.0))
    elif logit >= 0.0:
        p_platt = 1.0 / (1.0 + math.exp(-logit))
    else:
        ex = math.exp(logit)
        p_platt = ex / (1.0 + ex)
    xs = cal["knot_xs"]
    ys = cal["knot_ys"]
    if p_platt <= xs[0]:
        return round(ys[0], 6)
    if p_platt >= xs[-1]:
        return round(ys[-1], 6)
    idx = bisect.bisect_right(xs, p_platt)
    x0, x1 = xs[idx - 1], xs[idx]
    y0, y1 = ys[idx - 1], ys[idx]
    span = x1 - x0
    val = y1 if span <= 1e-15 else (y0 + ((p_platt - x0) / span) * (y1 - y0))
    return round(max(0.0, min(1.0, val)), 6)


def _estimate_tokens(text: str) -> int:
    if not text:
        return 0
    words = text.split()
    char_est = (len(text) + 3) // 4
    return max(len(words), char_est, 1)


def reconstruct_topk_simplex(
    top_entries: Sequence[Mapping[str, Any] | tuple[str, float] | float],
    vocab_size: int = DEFAULT_VOCAB_SIZE,
    inputs_are_probs: bool = False,
) -> SimplexSlice:
    """Reconstruct sorted top-K probabilities p_i = exp(ell_i) and residual mass p_tail."""
    raw_items: list[tuple[str, float, bool]] = []
    for idx, item in enumerate(top_entries):
        tok = f"tok_{idx}"
        val = 0.0
        is_prob = inputs_are_probs
        if isinstance(item, Mapping):
            tok = str(item.get("token", item.get("text", tok)))
            if "prob" in item and item["prob"] is not None:
                val = float(item["prob"])
                is_prob = True
            elif "logprob" in item and item["logprob"] is not None:
                val = float(item["logprob"])
                is_prob = False
            else:
                continue
        elif isinstance(item, tuple) and len(item) >= 2:
            tok = str(item[0])
            val = float(item[1])
        else:
            val = float(item)  # type: ignore[arg-type]
        raw_items.append((tok, val, is_prob))

    finite_lps = [val for _, val, ip in raw_items if (not ip) and math.isfinite(val)]
    max_lp = max(finite_lps) if finite_lps else 0.0
    shift = max(0.0, max_lp)
    has_pos_inf_lp = any((not ip) and val == float("inf") for _, val, ip in raw_items)

    parsed: list[tuple[str, float]] = []
    for tok, val, is_prob in raw_items:
        if math.isnan(val):
            prob = 0.0
        elif is_prob:
            prob = val if (math.isfinite(val) and val > 0.0) else 0.0
        elif has_pos_inf_lp:
            prob = 1.0 if val == float("inf") else 0.0
        else:
            shifted = val - shift
            prob = math.exp(shifted) if shifted > -745.0 else 0.0
        if prob < 0.0 or math.isnan(prob):
            prob = 0.0
        parsed.append((tok, prob))

    parsed.sort(key=lambda pair: pair[1], reverse=True)
    if vocab_size < max(len(parsed), 1):
        vocab_size = max(len(parsed), 1)

    head_sum = sum(p for _, p in parsed)
    if head_sum > 1.0 and head_sum > 0.0:
        scale = 1.0 / head_sum
        parsed = [(t, p * scale) for t, p in parsed]
        head_sum = 1.0

    p_tail = max(0.0, 1.0 - head_sum)
    if len(parsed) >= vocab_size:
        p_tail = 0.0

    return SimplexSlice(
        tokens=tuple(t for t, _ in parsed),
        probs=tuple(p for _, p in parsed),
        p_tail=p_tail,
        vocab_size=vocab_size,
        k_observed=len(parsed),
        top_k_mass=min(1.0, head_sum),
    )


def accessible_volume_bounds(simplex: SimplexSlice, tau: float = DEFAULT_TAU) -> tuple[int, int, bool]:
    """Compute exact integer bounds [A_tau_min, A_tau_max] and Pigeonhole exactness flag."""
    if tau < 0.0:
        return (simplex.vocab_size, simplex.vocab_size, True)
    if tau >= 1.0:
        return (0, 0, True)

    obs = sum(1 for p in simplex.probs if p > tau)
    tail_slots = max(0, simplex.vocab_size - simplex.k_observed)
    if tail_slots == 0 or simplex.p_tail <= tau:
        return (obs, obs, True)

    p_k = simplex.probs[-1] if simplex.k_observed > 0 else 1.0
    cap = min(p_k, simplex.p_tail)
    if cap <= tau:
        return (obs, obs, True)

    if tau == 0.0:
        return (obs + (1 if simplex.p_tail > 0.0 else 0), obs + tail_slots, False)

    ratio = simplex.p_tail / tau
    max_extra = min(tail_slots, max(0, math.ceil(ratio - 1e-15) - 1))
    return (obs, obs + max_extra, max_extra == 0)


def layer_cake_functional(
    probs: Sequence[float],
    phi: Callable[[float], float],
) -> float:
    """Evaluate kappa_phi(p) = int_0^1 phi'(tau) A_tau(p) d(tau) via exact sorted-knot quadrature."""
    pos = sorted((float(p) for p in probs if p > 0.0), reverse=True)
    if not pos:
        return 0.0
    phi_zero = float(phi(0.0))
    total = 0.0
    for idx, p_cur in enumerate(pos):
        p_next = pos[idx + 1] if idx + 1 < len(pos) else 0.0
        if p_cur > p_next:
            count_above = idx + 1
            val_cur = float(phi(p_cur)) - phi_zero
            val_next = (float(phi(p_next)) - phi_zero) if p_next > 0.0 else 0.0
            total += count_above * (val_cur - val_next)
    return total


def quartic_sharpness_bounds(simplex: SimplexSlice) -> tuple[float, float]:
    """Compute exact zero-log Schur-convex bounds [Phi_4_min(p), Phi_4_max(p)] for ||p||_4."""
    head_q4 = sum(p * p * p * p for p in simplex.probs)
    tail_slots = max(0, simplex.vocab_size - simplex.k_observed)
    p_tail = simplex.p_tail

    if tail_slots == 0 or p_tail <= 0.0:
        exact = head_q4 ** 0.25
        return (exact, exact)

    unif = p_tail / float(tail_slots)
    min_q4 = head_q4 + float(tail_slots) * (unif * unif * unif * unif)

    p_k = simplex.probs[-1] if simplex.k_observed > 0 else 1.0
    cap = min(p_k, p_tail)
    if cap <= 0.0:
        max_q4 = min_q4
    else:
        full_blocks = min(tail_slots, int(p_tail // cap))
        rem = max(0.0, p_tail - full_blocks * cap)
        if full_blocks >= tail_slots:
            max_q4 = min_q4
        else:
            max_q4 = head_q4 + float(full_blocks) * (cap * cap * cap * cap) + (rem * rem * rem * rem)

    phi4_min = min_q4 ** 0.25
    phi4_max = max(phi4_min, max_q4 ** 0.25)
    return (phi4_min, phi4_max)


def _tail_l2_sq_bounds(simplex: SimplexSlice) -> tuple[float, float]:
    tail_slots = max(0, simplex.vocab_size - simplex.k_observed)
    p_tail = simplex.p_tail
    if tail_slots == 0 or p_tail <= 0.0:
        return (0.0, 0.0)
    min_sq = (p_tail * p_tail) / float(tail_slots)
    p_k = simplex.probs[-1] if simplex.k_observed > 0 else 1.0
    cap = min(p_k, p_tail)
    if cap <= 0.0:
        return (min_sq, min_sq)
    full_blocks = min(tail_slots, int(p_tail // cap))
    rem = max(0.0, p_tail - full_blocks * cap)
    if full_blocks >= tail_slots:
        max_sq = min_sq
    else:
        max_sq = float(full_blocks) * (cap * cap) + (rem * rem)
    return (min_sq, max(min_sq, max_sq))


def brier_divergence_bounds(
    simplex: SimplexSlice,
    reference_probs: Mapping[str, float] | None = None,
) -> tuple[float, float, float, float]:
    """Compute exact bounds on 1-Lipschitz normalized Brier divergence D_K(p, r) = 0.5 * ||p - r||_2^2."""
    tail_min_sq, tail_max_sq = _tail_l2_sq_bounds(simplex)

    if reference_probs is None:
        if simplex.k_observed == 0:
            raw_min = 1.0 + tail_min_sq
            raw_max = 1.0 + tail_max_sq
        else:
            p1 = simplex.probs[0]
            head_sq = (1.0 - p1) * (1.0 - p1) + sum(p * p for p in simplex.probs[1:])
            raw_min = head_sq + tail_min_sq
            raw_max = head_sq + tail_max_sq
        return (0.5 * raw_min, 0.5 * raw_max, raw_min, raw_max)

    head_sq = 0.0
    ref_head_mass = 0.0
    for tok, p_val in zip(simplex.tokens, simplex.probs):
        r_val = max(0.0, float(reference_probs.get(tok, 0.0)))
        ref_head_mass += r_val
        diff = p_val - r_val
        head_sq += diff * diff

    unmatched_ref_sq = sum(
        max(0.0, float(val)) ** 2
        for key, val in reference_probs.items()
        if key not in simplex.tokens
    )
    ref_tail_mass = max(0.0, 1.0 - min(1.0, ref_head_mass))
    unmatched_ref_l2 = math.sqrt(max(unmatched_ref_sq, 0.0))
    tail_max_l2 = math.sqrt(max(tail_max_sq, 0.0))

    cross_max = min(simplex.p_tail * ref_tail_mass, tail_max_l2 * max(unmatched_ref_l2, ref_tail_mass))
    raw_min = max(0.0, head_sq + tail_min_sq + unmatched_ref_sq - 2.0 * cross_max)
    raw_max = head_sq + tail_max_sq + max(unmatched_ref_sq, ref_tail_mass * ref_tail_mass)
    return (0.5 * raw_min, 0.5 * raw_max, raw_min, raw_max)


def shannon_entropy_bounds_nats(simplex: SimplexSlice) -> tuple[float, float]:
    """Compute exact Schur-concave Shannon entropy bounds [H_min, H_max] in nats."""
    head_h = -sum(p * math.log(p) for p in simplex.probs if p > 0.0)
    tail_slots = max(0, simplex.vocab_size - simplex.k_observed)
    p_tail = simplex.p_tail
    if tail_slots == 0 or p_tail <= 0.0:
        return (head_h, head_h)

    unif = p_tail / float(tail_slots)
    h_max = head_h - float(tail_slots) * unif * math.log(unif)

    p_k = simplex.probs[-1] if simplex.k_observed > 0 else 1.0
    cap = min(p_k, p_tail)
    if cap <= 0.0:
        h_min = head_h
    else:
        full_blocks = min(tail_slots, int(p_tail // cap))
        rem = max(0.0, p_tail - full_blocks * cap)
        if full_blocks >= tail_slots:
            h_min = h_max
        else:
            h_min = head_h
            if full_blocks > 0:
                h_min -= float(full_blocks) * cap * math.log(cap)
            if rem > 0.0:
                h_min -= rem * math.log(rem)
    return (min(h_min, h_max), max(h_min, h_max))


def edmonds_karp_crux_slice(context: Mapping[str, Any] | None) -> CruxSliceResult:
    """Partition a binary CFG via classical Edmonds-Karp max-flow / min-cut and prune CRT boilerplate."""
    ctx = dict(context or {})
    raw_disasm = str(ctx.get("disasm", "") or "")
    raw_edges = list(ctx.get("cfg_edges", []) or [])
    imports = [str(x) for x in (ctx.get("imports") or [])]
    func_addr = str(ctx.get("func_addr", "0x0"))

    baseline_blob = f"func={func_addr} imports={imports}\n{raw_disasm}"
    raw_tokens = _estimate_tokens(baseline_blob)

    nodes_order: list[str] = []
    adj: dict[str, list[str]] = {}
    rev_adj: dict[str, list[str]] = {}
    cap: dict[tuple[str, str], float] = {}

    def _add_node(n: str) -> None:
        if n not in adj:
            nodes_order.append(n)
            adj[n] = []
            rev_adj[n] = []

    for edge in raw_edges:
        if not isinstance(edge, (tuple, list)) or len(edge) < 2:
            continue
        u, v = str(edge[0]), str(edge[1])
        w = float(edge[2]) if len(edge) >= 3 else 1.0
        _add_node(u)
        _add_node(v)
        if v not in adj[u]:
            adj[u].append(v)
        if u not in adj[v]:
            adj[v].append(u)
        rev_adj[v].append(u)
        cap[(u, v)] = cap.get((u, v), 0.0) + max(w, 0.0)
        cap.setdefault((v, u), 0.0)

    entry = str(ctx.get("entry_block") or (nodes_order[0] if nodes_order else "entry"))
    sink = str(ctx.get("sink_block") or "")
    if not sink:
        sink_candidates = [n for n in nodes_order if any(h in n.lower() for h in _SINK_HINTS)]
        sink = sink_candidates[-1] if sink_candidates else (nodes_order[-1] if nodes_order else "sink")

    _add_node(entry)
    _add_node(sink)

    flow: dict[tuple[str, str], float] = {k: 0.0 for k in cap}
    max_flow = 0.0

    if entry != sink and raw_edges:
        while True:
            parent: dict[str, str | None] = {entry: None}
            queue: deque[str] = deque([entry])
            while queue and sink not in parent:
                cur = queue.popleft()
                for nxt in adj.get(cur, []):
                    residual = cap.get((cur, nxt), 0.0) - flow.get((cur, nxt), 0.0)
                    if residual > 1e-12 and nxt not in parent:
                        parent[nxt] = cur
                        queue.append(nxt)
            if sink not in parent:
                break
            bottleneck = float("inf")
            v = sink
            while v != entry:
                u_prev = parent[v]
                assert u_prev is not None
                bottleneck = min(bottleneck, cap[(u_prev, v)] - flow[(u_prev, v)])
                v = u_prev
            v = sink
            while v != entry:
                u_prev = parent[v]
                assert u_prev is not None
                flow[(u_prev, v)] = flow.get((u_prev, v), 0.0) + bottleneck
                flow[(v, u_prev)] = flow.get((v, u_prev), 0.0) - bottleneck
                v = u_prev
            max_flow += bottleneck

    s_side: set[str] = {entry}
    q_res: deque[str] = deque([entry])
    while q_res:
        cur = q_res.popleft()
        for nxt in adj.get(cur, []):
            if nxt not in s_side and (cap.get((cur, nxt), 0.0) - flow.get((cur, nxt), 0.0)) > 1e-12:
                s_side.add(nxt)
                q_res.append(nxt)

    min_cut_edges: list[tuple[str, str]] = []
    for edge in raw_edges:
        if isinstance(edge, (tuple, list)) and len(edge) >= 2:
            u, v = str(edge[0]), str(edge[1])
            if u in s_side and v not in s_side and (u, v) not in min_cut_edges:
                min_cut_edges.append((u, v))

    fwd: set[str] = {entry}
    qf: deque[str] = deque([entry])
    while qf:
        cur = qf.popleft()
        for nxt in adj.get(cur, []):
            if cap.get((cur, nxt), 0.0) > 0.0 and nxt not in fwd:
                fwd.add(nxt)
                qf.append(nxt)

    bwd: set[str] = {sink}
    qb: deque[str] = deque([sink])
    while qb:
        cur = qb.popleft()
        for prv in rev_adj.get(cur, []):
            if cap.get((prv, cur), 0.0) > 0.0 and prv not in bwd:
                bwd.add(prv)
                qb.append(prv)

    causal_nodes = fwd & bwd if (fwd & bwd) else set(nodes_order)
    cut_endpoints = {n for pair in min_cut_edges for n in pair}
    retained = [
        n for n in nodes_order
        if (n in causal_nodes or n in cut_endpoints) and (n.lower() not in _BOILERPLATE_BLOCKS or n in (entry, sink))
    ]
    if not retained:
        retained = [entry, sink] if entry != sink else [entry]
    pruned = [n for n in nodes_order if n not in retained]
    pruned_set = set(pruned)
    known_nodes_set = set(nodes_order)

    # Map bb_<hex_va> (or 0x<hex_va>) block leaders across sorted address spans so
    # instructions belonging to pruned_blocks are filtered out of compressed_disasm.
    bb_leaders: list[tuple[int, str]] = []
    for n in nodes_order:
        if n.startswith("bb_") or n.startswith("0x"):
            m_bb = _BB_HEX_RE.match(n)
            if m_bb:
                bb_leaders.append((int(m_bb.group(1), 16), n))
    bb_leaders.sort(key=lambda pair: pair[0])
    leader_vas = [pair[0] for pair in bb_leaders]
    leader_names = [pair[1] for pair in bb_leaders]

    kept_lines: list[str] = []
    nop_run = 0
    pruned_insn_count = 0
    current_explicit_block: str | None = None

    for line in raw_disasm.splitlines():
        stripped = line.strip()
        if not stripped:
            continue

        m_lbl = _LABEL_HEADER_RE.match(stripped)
        if m_lbl:
            lbl = m_lbl.group(1)
            if lbl in known_nodes_set or lbl.lstrip(".") in known_nodes_set:
                current_explicit_block = lbl if lbl in known_nodes_set else lbl.lstrip(".")
                if current_explicit_block in pruned_set:
                    pruned_insn_count += 1
                    continue

        if current_explicit_block is not None and current_explicit_block in pruned_set:
            pruned_insn_count += 1
            continue

        if leader_vas and pruned_set:
            m_va = _DISASM_VA_RE.match(stripped)
            if m_va:
                hex_s = m_va.group(1) or m_va.group(2)
                if hex_s:
                    insn_va = int(hex_s, 16)
                    b_idx = bisect.bisect_right(leader_vas, insn_va) - 1
                    if b_idx >= 0 and leader_names[b_idx] in pruned_set:
                        pruned_insn_count += 1
                        continue

        if _NOP_RE.match(stripped):
            nop_run += 1
            continue
        if nop_run > 0:
            kept_lines.append(f"; [elided {nop_run} padding/nop instruction(s)]")
            nop_run = 0
        kept_lines.append(stripped)
    if nop_run > 0:
        kept_lines.append(f"; [elided {nop_run} padding/nop instruction(s)]")

    header = (
        f"[CRUX SLICE func={func_addr} {entry}->{sink} "
        f"flow={max_flow:.1f} cut={min_cut_edges[:4]} kept={len(retained)}/{max(len(nodes_order), 1)}]"
    )
    compressed_disasm = header + ("\n" + "\n".join(kept_lines) if kept_lines else "")
    est_comp = _estimate_tokens(compressed_disasm)
    if pruned_insn_count > 0 and est_comp >= raw_tokens and raw_tokens > 1:
        # Strip verbose inline comment tails on retained instructions when header metadata offsets small block pruning
        compact_lines = [ln.split(";", 1)[0].rstrip() if not ln.startswith(";") else ln for ln in kept_lines]
        compressed_disasm = header + ("\n" + "\n".join(compact_lines) if compact_lines else "")
        est_comp = _estimate_tokens(compressed_disasm)
    crux_tokens = min(raw_tokens, est_comp)
    savings = max(0.0, 1.0 - (float(crux_tokens) / float(max(raw_tokens, 1))))

    return CruxSliceResult(
        entry_block=entry,
        sink_block=sink,
        max_flow=max_flow,
        min_cut_edges=tuple(min_cut_edges),
        retained_blocks=tuple(retained),
        pruned_blocks=tuple(pruned),
        compressed_disasm=compressed_disasm,
        raw_baseline_tokens=raw_tokens,
        crux_slice_tokens=crux_tokens,
        compression_ratio=savings,
    )


def extract_answer_token_distributions(
    logprobs_content: Sequence[Mapping[str, Any]],
) -> list[tuple[str, list[Mapping[str, Any]]]]:
    """Extract per-token top-K distributions while stripping any leaked <think>...</think> span."""
    extracted: list[tuple[str, list[Mapping[str, Any]]]] = []
    in_think = False
    for idx, step in enumerate(logprobs_content):
        if not isinstance(step, Mapping):
            continue
        tok = str(step.get("token", f"step_{idx}"))
        tok_stripped = tok.strip()
        if "<think>" in tok_stripped:
            in_think = True
            continue
        if "</think>" in tok_stripped:
            in_think = False
            continue
        if in_think:
            continue
        top_list = list(step.get("top_logprobs") or [])
        if not top_list and "logprob" in step and step["logprob"] is not None:
            top_list = [{"token": tok, "logprob": float(step["logprob"])}]
        if top_list:
            extracted.append((tok, top_list))
    return extracted


def _is_formatting_only_bpe_token(token: str) -> bool:
    """Return True when a BPE token contains zero alphanumeric content (e.g. '**', '`', whitespace, ':')."""
    s = str(token or "")
    s = s.replace("\u2581", " ").replace("\u0120", " ").replace("\u010a", "\n")
    return not any(ch.isalnum() for ch in s)


def _find_anchor_step(
    steps: Sequence[tuple[str, list[Mapping[str, Any]]]],
) -> tuple[str, list[Mapping[str, Any]]]:
    for tok, top_list in steps:
        if tok.strip() and not _is_formatting_only_bpe_token(tok):
            return (tok, top_list)
    for tok, top_list in steps:
        if tok.strip():
            return (tok, top_list)
    return steps[0]


DEFAULT_RE_LABEL_PREFIXES: dict[str, tuple[str, ...]] = {
    "CRYPTO_AUTH": ("CR", "CRY", "CRYP", "CRYPTO", "AUTH", "HMAC", "TLS", "SSL"),
    "DATABASE_SQL": ("DB", "SQL", "DATA", "DATAB", "DATABASE", "QBE", "ODBC"),
    "DIAGNOSTIC_LOG": ("DI", "DIA", "DIAG", "DIAGN", "LOG", "TRACE", "ERR"),
    "FILE_IO": ("FI", "FIL", "FILE", "FS", "IO", "DISK", "STREAM"),
    "MEMORY_MGR": ("ME", "MEM", "ALLOC", "HEAP", "SHM", "POOL", "MMAP"),
    "NET_IPC_RPC": ("NE", "NET", "IP", "IPC", "RP", "RPC", "SOCK", "TCP", "HTTP"),
    "PARSER": ("PA", "PAR", "PARS", "PARSE", "LEX", "TOKEN", "FMT"),
    "AMBIGUOUS_STRIPPED": ("AM", "AMB", "AMBIG", "ST", "STR", "UNK", "UNKN"),
}


def _clean_bpe_token(token: str) -> str:
    """Strip common BPE boundary markers (leading space, SentencePiece _, byte-BPE G-dot)."""
    cleaned = str(token or "").strip()
    cleaned = cleaned.lstrip("\u2581\u0120\"'`[{(:")
    cleaned = cleaned.rstrip("\"'`]}):,.;")
    return cleaned.upper()


def aggregate_bpe_label_distribution(
    top_entries: Sequence[Any],
    labels: Sequence[str],
    *,
    predicted_label: str | None = None,
    prefix_aliases: Mapping[str, Sequence[str]] | None = None,
    inputs_are_probs: bool = False,
) -> dict[str, Any]:
    """Align first-token BPE subword probabilities onto canonical multi-token class labels.

    Solves cross-tokenizer mismatch (e.g., Qwen4 emitting ``'DI'`` with p=0.992 for
    ``DIAGNOSTIC_LOG`` while a peer model emits the full label ``DIAGNOSTIC_LOG``) so
    Theorem 15 Kloster-Jensen Brier divergence D_K operates on exact label-aligned simplices.
    """
    canon_labels = [str(lbl).strip().upper() for lbl in labels if str(lbl).strip()]
    if not canon_labels:
        raise ValueError("labels must be non-empty")

    active_top: Sequence[Any] = top_entries
    if (
        top_entries
        and isinstance(top_entries[0], Mapping)
        and "top_logprobs" in top_entries[0]
    ):
        clean_steps = extract_answer_token_distributions(top_entries)  # type: ignore[arg-type]
        if clean_steps:
            _, active_top = _find_anchor_step(clean_steps)
        else:
            active_top = ()

    simplex = reconstruct_topk_simplex(
        active_top,
        vocab_size=max(len(active_top), len(canon_labels), 1),
        inputs_are_probs=inputs_are_probs,
    )

    alias_map: dict[str, set[str]] = {lbl: set() for lbl in canon_labels}
    for lbl in canon_labels:
        for pref in DEFAULT_RE_LABEL_PREFIXES.get(lbl, ()):
            alias_map[lbl].add(pref.upper())
        if prefix_aliases and lbl in prefix_aliases:
            for pref in prefix_aliases[lbl]:
                if str(pref).strip():
                    alias_map[lbl].add(str(pref).strip().upper())

    raw_mass: dict[str, float] = {lbl: 0.0 for lbl in canon_labels}
    token_mappings: list[dict[str, Any]] = []
    unmatched_mass = 0.0

    for tok, prob in zip(simplex.tokens, simplex.probs):
        if _is_formatting_only_bpe_token(tok):
            token_mappings.append(
                {
                    "token": tok,
                    "normalized": "",
                    "prob": round(prob, 8),
                    "mapped_label": None,
                    "match_kind": "formatting_quotiented",
                }
            )
            continue
        norm = _clean_bpe_token(tok)
        matched_label: str | None = None
        match_kind = "unmatched"
        if norm:
            # 1. Exact label match
            if norm in raw_mass:
                matched_label = norm
                match_kind = "exact"
            else:
                # 2. Unambiguous prefix of a canonical label (len >= 2)
                if len(norm) >= 2:
                    prefix_hits = [lbl for lbl in canon_labels if lbl.startswith(norm)]
                    if len(prefix_hits) == 1:
                        matched_label = prefix_hits[0]
                        match_kind = "label_prefix"
                # 3. Explicit BPE prefix alias lookup
                if matched_label is None:
                    alias_hits = [
                        lbl for lbl in canon_labels
                        if norm in alias_map[lbl]
                        or (len(norm) >= 2 and any(a.startswith(norm) or norm.startswith(a) for a in alias_map[lbl] if len(a) >= 2))
                    ]
                    if len(alias_hits) == 1:
                        matched_label = alias_hits[0]
                        match_kind = "bpe_alias"
                # 4. Single-char prefix only if completely unique across labels
                if matched_label is None and len(norm) == 1 and norm.isalpha():
                    one_hits = [lbl for lbl in canon_labels if lbl.startswith(norm)]
                    if len(one_hits) == 1:
                        matched_label = one_hits[0]
                        match_kind = "unique_initial"
                # 5. Tie-break against known full predicted_label if consistent
                if matched_label is None and predicted_label:
                    pred_u = str(predicted_label).strip().upper()
                    if pred_u in raw_mass and (pred_u.startswith(norm) or norm in alias_map.get(pred_u, set())):
                        matched_label = pred_u
                        match_kind = "predicted_tiebreak"

        if matched_label is not None:
            raw_mass[matched_label] += prob
        else:
            unmatched_mass += prob
        token_mappings.append(
            {
                "token": tok,
                "normalized": norm,
                "prob": round(prob, 8),
                "mapped_label": matched_label,
                "match_kind": match_kind,
            }
        )

    matched_mass = sum(raw_mass.values())
    if matched_mass > 0.0:
        label_probs = {lbl: raw_mass[lbl] / matched_mass for lbl in canon_labels}
    else:
        unif = 1.0 / float(len(canon_labels))
        label_probs = {lbl: unif for lbl in canon_labels}

    top_label = max(canon_labels, key=lambda lbl: label_probs[lbl])
    return {
        "labels": canon_labels,
        "label_probs": {lbl: round(label_probs[lbl], 8) for lbl in canon_labels},
        "raw_label_mass": {lbl: round(raw_mass[lbl], 8) for lbl in canon_labels},
        "top_label": top_label,
        "top_prob": round(label_probs[top_label], 8),
        "matched_mass": round(matched_mass, 8),
        "unmatched_mass": round(unmatched_mass, 8),
        "p_tail": round(simplex.p_tail, 8),
        "token_mappings": token_mappings,
    }


def cross_family_label_divergence(
    primary_label_probs: Mapping[str, float],
    peer_label_or_probs: str | Mapping[str, float],
    labels: Sequence[str] | None = None,
) -> dict[str, Any]:
    """Compute exact normalized Brier divergence D_K(p, q) = 0.5 * ||p - q||_2^2 on aligned labels."""
    if labels is None:
        key_set = set(primary_label_probs.keys())
        if isinstance(peer_label_or_probs, Mapping):
            key_set.update(peer_label_or_probs.keys())
        elif str(peer_label_or_probs).strip():
            key_set.add(str(peer_label_or_probs).strip().upper())
        canon = sorted(str(k).strip().upper() for k in key_set)
    else:
        canon = [str(k).strip().upper() for k in labels]

    p_raw = {k: max(0.0, float(primary_label_probs.get(k, 0.0))) for k in canon}
    p_sum = sum(p_raw.values())
    p_vec = {k: (p_raw[k] / p_sum if p_sum > 0.0 else 1.0 / len(canon)) for k in canon}

    if isinstance(peer_label_or_probs, Mapping):
        q_raw = {k: max(0.0, float(peer_label_or_probs.get(k, 0.0))) for k in canon}
        q_sum = sum(q_raw.values())
        q_vec = {k: (q_raw[k] / q_sum if q_sum > 0.0 else 1.0 / len(canon)) for k in canon}
        peer_top = max(canon, key=lambda k: q_vec[k])
    else:
        peer_top = str(peer_label_or_probs).strip().upper()
        q_vec = {k: (1.0 if k == peer_top else 0.0) for k in canon}
        if sum(q_vec.values()) == 0.0:
            q_vec = {k: 1.0 / len(canon) for k in canon}

    l2_sq = sum((p_vec[k] - q_vec[k]) ** 2 for k in canon)
    d_k = 0.5 * l2_sq
    primary_top = max(canon, key=lambda k: p_vec[k])
    return {
        "primary_top": primary_top,
        "peer_top": peer_top,
        "agree": primary_top == peer_top,
        "d_k": round(d_k, 8),
        "raw_brier_l2_sq": round(l2_sq, 8),
        "labels": canon,
    }


def quotient_bpe_formatting_simplex(
    active_top: Sequence[Any],
    *,
    vocab_size: int = DEFAULT_VOCAB_SIZE,
    inputs_are_probs: bool = False,
    taxonomy_labels: Sequence[str] | None = None,
    predicted_label: str | None = None,
) -> tuple[SimplexSlice, float]:
    """Paper #40 / EQ-15 cluster-quotiented simplex stripping formatting-only BPE prefix mass ('**', '`', whitespace)."""
    raw_simplex = reconstruct_topk_simplex(
        active_top,
        vocab_size=vocab_size,
        inputs_are_probs=inputs_are_probs,
    )
    if raw_simplex.k_observed == 0:
        return (raw_simplex, 0.0)

    fmt_mass = sum(
        p for t, p in zip(raw_simplex.tokens, raw_simplex.probs) if _is_formatting_only_bpe_token(t)
    )
    kept_pairs: list[tuple[str, float]] = [
        (t, p) for t, p in zip(raw_simplex.tokens, raw_simplex.probs) if not _is_formatting_only_bpe_token(t)
    ]
    if not kept_pairs or fmt_mass >= 0.999999:
        return (raw_simplex, round(fmt_mass, 8))

    if taxonomy_labels:
        canon_labels = [str(lbl).strip().upper() for lbl in taxonomy_labels if str(lbl).strip()]
        alias_map: dict[str, set[str]] = {lbl: set(DEFAULT_RE_LABEL_PREFIXES.get(lbl, ())) for lbl in canon_labels}
        clustered: dict[str, float] = {}
        unclustered: list[tuple[str, float]] = []
        for tok, prob in kept_pairs:
            norm = _clean_bpe_token(tok)
            matched: str | None = None
            if norm in alias_map:
                matched = norm
            elif len(norm) >= 2:
                ph = [lbl for lbl in canon_labels if lbl.startswith(norm)]
                if len(ph) == 1:
                    matched = ph[0]
                else:
                    ah = [
                        lbl for lbl in canon_labels
                        if norm in alias_map[lbl]
                        or any(a.startswith(norm) or norm.startswith(a) for a in alias_map[lbl] if len(a) >= 2)
                    ]
                    if len(ah) == 1:
                        matched = ah[0]
            elif len(norm) == 1 and norm.isalpha():
                oh = [lbl for lbl in canon_labels if lbl.startswith(norm)]
                if len(oh) == 1:
                    matched = oh[0]
            if matched is None and predicted_label:
                pu = str(predicted_label).strip().upper()
                if pu in alias_map and norm and (pu.startswith(norm) or norm in alias_map[pu]):
                    matched = pu
            if matched is not None:
                clustered[matched] = clustered.get(matched, 0.0) + prob
            else:
                unclustered.append((tok, prob))
        kept_pairs = list(clustered.items()) + unclustered

    denom = max(1e-12, 1.0 - fmt_mass)
    scaled = sorted(((t, p / denom) for t, p in kept_pairs), key=lambda pair: pair[1], reverse=True)
    head_sum = min(1.0, sum(p for _, p in scaled))
    p_tail = max(0.0, min(1.0 - head_sum, raw_simplex.p_tail / denom))
    eff_vocab = max(vocab_size, len(scaled), 1)
    return (
        SimplexSlice(
            tokens=tuple(t for t, _ in scaled),
            probs=tuple(p for _, p in scaled),
            p_tail=p_tail,
            vocab_size=eff_vocab,
            k_observed=len(scaled),
            top_k_mass=head_sum,
        ),
        round(fmt_mass, 8),
    )


def evaluate_whitebox_gate(
    top_logprobs_or_steps: Sequence[Any],
    config: WhiteBoxGateConfig | None = None,
    reference_probs: Mapping[str, float] | None = None,
    context: Mapping[str, Any] | None = None,
    inputs_are_probs: bool = False,
    *,
    quotient_formatting: bool = False,
    taxonomy_labels: Sequence[str] | None = None,
    predicted_label: str | None = None,
) -> WhiteBoxGateVerdict:
    """Evaluate the deterministic 3-invariant zero-cost gate on live top-K token distributions."""
    cfg = config or WhiteBoxGateConfig()
    anchor_token = "step_0"
    step_count = 1

    if (
        top_logprobs_or_steps
        and isinstance(top_logprobs_or_steps[0], Mapping)
        and "top_logprobs" in top_logprobs_or_steps[0]
    ):
        clean_steps = extract_answer_token_distributions(top_logprobs_or_steps)  # type: ignore[arg-type]
        if clean_steps:
            step_count = len(clean_steps)
            anchor_token, active_top = _find_anchor_step(clean_steps)
        else:
            active_top = []
    else:
        active_top = list(top_logprobs_or_steps)
        if active_top and isinstance(active_top[0], Mapping):
            anchor_token = str(active_top[0].get("token", "tok_0"))

    sliced_top = active_top[: cfg.top_k] if cfg.top_k > 0 else active_top
    fmt_mass = 0.0
    if quotient_formatting:
        simplex, fmt_mass = quotient_bpe_formatting_simplex(
            sliced_top,
            vocab_size=cfg.vocab_size,
            inputs_are_probs=inputs_are_probs,
            taxonomy_labels=taxonomy_labels,
            predicted_label=predicted_label,
        )
        if simplex.k_observed > 0 and _is_formatting_only_bpe_token(anchor_token):
            anchor_token = simplex.tokens[0]
    else:
        simplex = reconstruct_topk_simplex(
            sliced_top,
            vocab_size=cfg.vocab_size,
            inputs_are_probs=inputs_are_probs,
        )
    a_min, a_max, tail_exact = accessible_volume_bounds(simplex, tau=cfg.tau)
    phi4_min, phi4_max = quartic_sharpness_bounds(simplex)
    dk_min, dk_max, raw_b_min, raw_b_max = brier_divergence_bounds(simplex, reference_probs=reference_probs)
    h_min, h_max = shannon_entropy_bounds_nats(simplex)
    cal_conf = evaluate_calibrated_metacog_confidence(
        simplex,
        a_max=a_max,
        tail_exact=tail_exact,
        phi4_min=phi4_min,
        dk_max=dk_max,
    )

    vol_ok = (a_min == cfg.require_unimodal_volume and a_max == cfg.require_unimodal_volume)
    sharp_ok = (phi4_min >= cfg.phi4_threshold)
    brier_ok = (dk_max <= cfg.d_k_threshold)
    commit_local = bool(simplex.k_observed > 0 and vol_ok and sharp_ok and brier_ok)

    crux_dict: dict[str, Any] | None = None
    if commit_local:
        action = "COMMIT_LOCAL_ZERO_COST"
        reason = (
            f"COMMIT_LOCAL_ZERO_COST: A_{cfg.tau:.2f}={a_max} (exact={tail_exact}), "
            f"Phi_4_min={phi4_min:.4f} >= {cfg.phi4_threshold:.2f}, "
            f"D_K_max={dk_max:.4f} <= {cfg.d_k_threshold:.2f}."
        )
    else:
        action = "ESCALATE_EDMONDS_KARP_CRUX"
        failures: list[str] = []
        if simplex.k_observed == 0:
            failures.append("k_observed=0")
        if not vol_ok:
            failures.append(f"A_{cfg.tau:.2f}=[{a_min},{a_max}] != {cfg.require_unimodal_volume}")
        if not sharp_ok:
            failures.append(f"Phi_4_min={phi4_min:.4f} < {cfg.phi4_threshold:.2f}")
        if not brier_ok:
            failures.append(f"D_K_max={dk_max:.4f} > {cfg.d_k_threshold:.2f}")
        if context:
            crux = edmonds_karp_crux_slice(context)
            crux_dict = asdict(crux)
            reason = (
                f"ESCALATE_EDMONDS_KARP_CRUX ({', '.join(failures)}): "
                f"compressed {crux.raw_baseline_tokens} -> {crux.crux_slice_tokens} tokens "
                f"({crux.compression_ratio:.1%} saved)."
            )
        else:
            reason = f"ESCALATE_EDMONDS_KARP_CRUX ({', '.join(failures)})."

    payload_for_hash = {
        "commit_local_zero_cost": commit_local,
        "action": action,
        "tau": round(cfg.tau, 6),
        "k_observed": simplex.k_observed,
        "vocab_size": simplex.vocab_size,
        "top_k_mass": round(simplex.top_k_mass, 8),
        "p_tail": round(simplex.p_tail, 8),
        "a_tau": [a_min, a_max],
        "phi4": [round(phi4_min, 8), round(phi4_max, 8)],
        "d_k": [round(dk_min, 8), round(dk_max, 8)],
        "anchor_token": anchor_token,
    }
    receipt = hashlib.sha384(
        json.dumps(payload_for_hash, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()

    return WhiteBoxGateVerdict(
        commit_local_zero_cost=commit_local,
        action=action,
        reason=reason,
        tau=cfg.tau,
        k_observed=simplex.k_observed,
        vocab_size=simplex.vocab_size,
        top_k_mass=simplex.top_k_mass,
        p_tail=simplex.p_tail,
        tail_exact_at_tau=tail_exact,
        a_tau_min=a_min,
        a_tau_max=a_max,
        phi4_min=phi4_min,
        phi4_max=phi4_max,
        d_k_min=dk_min,
        d_k_max=dk_max,
        raw_brier_l2_sq_min=raw_b_min,
        raw_brier_l2_sq_max=raw_b_max,
        shannon_entropy_nats_min=h_min,
        shannon_entropy_nats_max=h_max,
        evaluated_token_count=step_count,
        anchor_token=anchor_token,
        crux_slice=crux_dict,
        receipt_sha384=receipt,
        calibrated_confidence=cal_conf,
        formatting_mass_quotiented=fmt_mass,
    )
