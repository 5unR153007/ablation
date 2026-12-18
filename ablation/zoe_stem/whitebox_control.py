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

from collections import deque
from dataclasses import asdict, dataclass
import hashlib
import json
import math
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

    def to_dict(self) -> dict[str, Any]:
        """Return JSON-serializable telemetry dictionary."""
        return asdict(self)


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
    parsed: list[tuple[str, float]] = []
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

        prob = val if is_prob else (math.exp(val) if val > -745.0 else 0.0)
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

    kept_lines: list[str] = []
    nop_run = 0
    for line in raw_disasm.splitlines():
        stripped = line.strip()
        if not stripped:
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
        f"[CRUX SLICE func={func_addr} entry={entry}->sink={sink} "
        f"max_flow={max_flow:.1f} cut={min_cut_edges} blocks={retained} imports={imports}]"
    )
    compressed_disasm = header + ("\n" + "\n".join(kept_lines) if kept_lines else "")
    crux_tokens = min(raw_tokens, _estimate_tokens(compressed_disasm))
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


def _find_anchor_step(
    steps: Sequence[tuple[str, list[Mapping[str, Any]]]],
) -> tuple[str, list[Mapping[str, Any]]]:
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


def evaluate_whitebox_gate(
    top_logprobs_or_steps: Sequence[Any],
    config: WhiteBoxGateConfig | None = None,
    reference_probs: Mapping[str, float] | None = None,
    context: Mapping[str, Any] | None = None,
    inputs_are_probs: bool = False,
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

    simplex = reconstruct_topk_simplex(
        active_top[: cfg.top_k] if cfg.top_k > 0 else active_top,
        vocab_size=cfg.vocab_size,
        inputs_are_probs=inputs_are_probs,
    )
    a_min, a_max, tail_exact = accessible_volume_bounds(simplex, tau=cfg.tau)
    phi4_min, phi4_max = quartic_sharpness_bounds(simplex)
    dk_min, dk_max, raw_b_min, raw_b_max = brier_divergence_bounds(simplex, reference_probs=reference_probs)
    h_min, h_max = shannon_entropy_bounds_nats(simplex)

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
    )
