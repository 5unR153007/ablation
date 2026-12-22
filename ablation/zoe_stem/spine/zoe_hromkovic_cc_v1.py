#!/usr/bin/env python3
"""zoe_hromkovic_cc_v1.py
Clean-room Communication Complexity & Parallel Bounds Engine (Pure Python Stdlib)
grounded in Juraj Hromkovic, "Communication Complexity and Parallel Computing"
(Springer EATCS, 1997, Chapters 2-5).

Implemented Engines & Exact Theorems:
  - Ch. 2.1-2.2: Exact GF(2) and Q/R Field Rank (Def. 2.1.3.16, Ex. 2.1.5.18,
    Ex. 2.1.5.21 Hadamard IP_2 separation), Mehlhorn-Schmidt rankfix
    (Thm. 2.2.2.7), Exact delta-Fooling Set & sigma-Regularity DAG verifier
    (Defs. 2.2.2.18, 2.2.2.25; Thms. 2.2.2.3, 2.2.2.26, 2.2.2.31), Kronecker
    gadget M_1^(x d) (Lem. 2.2.2.27, Thm. 2.2.2.28), Constructive Row-Dedup
    Monochromatic Tiling & Aho-Ullman-Yannakakis Tiling Sandwich
    (Thms. 2.2.2.12, 2.2.2.15-17, 2.2.2.33).
  - Ch. 2.4: Exact One-Way Communication Complexity cc_1 = ceil(log2 |Row(M)|)
    (Thm. 2.4.3.8, Lemmas 2.4.3.6-7), Two-Way vs. One-Way Interactive Switch
    Detector (Thm. 2.4.4.3), and 2-Way-to-1-Way Leaf Bitvector Bound (Thm. 2.4.4.1).
  - Ch. 2.5: Nondeterministic 1-Monochromatic Cover Cov(M) & ncc (Thm. 2.5.3.5),
    Aho-Ullman-Yannakakis Rectangle-Halving Protocol (Thm. 2.5.4.6), Prime-Modulo
    1-Sided/2-Sided Monte Carlo Fingerprints (Ex. 2.5.5.6, Lem. 2.5.5.8), Las Vegas
    Primorial Block Matching (Lem. 2.5.5.9, corrected primorial pool), and
    Self-Verifying Nondeterministic Abstention semantics ([HrS96], Sec. 2.7).
  - Ch. 2.6: s-Communication Complexity over active crux subsets Z <= X
    (Defs. 2.6.2.1-4, Thm. 2.6.4.1, Lem. 2.6.4.2).
  - Ch. 3: Circuit Area/3D Space (Thms. 3.3.3.4, 3.3.3.6, 3.3.5.5-6), Weak-to-Strong
    Separator Amplification Gamma_s and Sublinear Cut Z_s (Lem. 3.4.2.9, Lem. 3.4.3.2,
    Prop. 3.4.3.5, Thm. 3.4.3.6, Thm. 3.4.5.8 Planar Separator 4*sqrt(2)*sqrt(n)),
    Unbounded Fan-In Gate-Cut ucc(Threshold, r) (Lem. 3.5.2.7, Thm. 3.5.2.8),
    Karchmer-Wigderson Relations & Khrapchenko Depth Bound (Thm. 3.6.4.3, Lem. 3.6.4.6,
    Thm. 3.6.4.7, with corrected monotone relation R_mon(f)).
  - Ch. 4: VLSI Area/AT^2/Border Tradeoffs (Thms. 4.3.2.1, 4.3.3.3-5, 4.3.4.2, 4.3.4.5),
    Interconnection Network Separator Tradeoffs (Thms. 4.4.3.1-3), Multilective
    Alternating-Interval Peeling (Lem. 4.5.3.1) & Overlapping occ_{2k} Bounds
    (Def. 4.5.3.2, Obs. 4.5.3.3, Thms. 4.5.3.4-5).
  - Ch. 5: Uniform One-Way DFA Size Equivalence s(L) = mc(L) = |Row(M(L))|
    (Thm. 5.2.4.8), Generalized 1-Fooling Set NFA Bound (Thm. 5.2.4.10), TM Crossing
    Sequence Time & Off-Line T*S Bounds (Thms. 5.3.2.3, 5.3.3.1-3 with 4x pigeonhole
    constant fix), Oblivious/Leveled k-Times-Only BP Capacity (Thms. 5.4.3.1-6),
    General Decision Tree Depth (Thm. 5.4.4.1), and Wigderson Primality Prime Finder.
"""

from __future__ import annotations

from dataclasses import dataclass
from fractions import Fraction
import math
from typing import Any, Callable, Dict, Iterable, List, Mapping, Optional, Sequence, Set, Tuple

CONTRACT_HROMKOVIC_V1 = "zoe-hromkovic-cc/v1"

CONSTITUTIONAL_FLAGS: Dict[str, Any] = {
    "advisory_only": True,
    "clinical_action_authorized": False,
    "cure_claim": False,
    "wet_lab_validation_required": True,
    "sentience_claimed": False,
    "zoe_clone_claimed": False,
    "l5_agi_qualified": False,
}

# Canonical constants from Hromkovic (1997)
PLANAR_VERTEX_SEPARATOR_COEFF: float = 4.0 * math.sqrt(2.0)  # Thm. 3.4.5.8 (p. 215)
PLANAR_VERTEX_SEPARATOR_TIGHT: float = 2.0 * math.sqrt(2.0)  # Ex. 3.4.6.14 (p. 216)
FOOLING_VANISHING_CONST: int = 20                            # Lem. 2.2.2.21 (p. 44)
MONOCHROMATIC_VANISHING_CONST: int = 3                       # Lem. 2.2.2.22 (p. 45)
VLSI_AREA_FROM_P_CONST: int = 16                             # Obs. 3.3.2.3 / 4.2.3.4
KRONECKER_BASE_M1: Tuple[Tuple[int, ...], ...] = (           # Fig. 2.3 (p. 47)
    (1, 1, 0, 0),
    (0, 1, 1, 0),
    (0, 0, 1, 1),
    (1, 0, 0, 1),
)


# ============================================================================
# CH. 2.1 - 2.2: DUAL-FIELD RANK (GF(2) & Q/R), FOOLING SETS & TILING
# ============================================================================

def _normalize_bool_matrix(matrix: Sequence[Sequence[int]]) -> List[List[int]]:
    if not matrix:
        return []
    width = len(matrix[0])
    return [[1 if int(v) else 0 for v in row] for row in matrix if len(row) == width]


def rank_gf2(matrix: Sequence[Sequence[int]]) -> int:
    """Exact rank over Z_2 / GF(2) via bitmask XOR Gaussian elimination (Def. 2.1.3.15)."""
    mat = _normalize_bool_matrix(matrix)
    basis: Dict[int, int] = {}
    rank = 0
    for row in mat:
        x = 0
        for j, val in enumerate(row):
            if val & 1:
                x |= 1 << j
        while x:
            msb = x.bit_length() - 1
            if msb in basis:
                x ^= basis[msb]
            else:
                basis[msb] = x
                rank += 1
                break
    return rank


def rank_q(matrix: Sequence[Sequence[int]]) -> int:
    """
    Exact rank over Q (proven equal to rank_R(M) = Rank(M) = max_F rank_F(M)
    in Def. 2.1.3.16 & Ex. 2.1.5.18, p. 22). Uses exact Fraction elimination to
    prevent floating-point SVD tolerance drift on ill-conditioned 0/1 matrices.
    """
    mat = _normalize_bool_matrix(matrix)
    if not mat or not mat[0]:
        return 0
    rows = [[Fraction(v) for v in row] for row in mat]
    m, n = len(rows), len(rows[0])
    r = 0
    for col in range(n):
        pivot = None
        for i in range(r, m):
            if rows[i][col] != 0:
                pivot = i
                break
        if pivot is None:
            continue
        rows[r], rows[pivot] = rows[pivot], rows[r]
        pv = rows[r][col]
        if pv != 1:
            rows[r] = [v / pv for v in rows[r]]
        for i in range(r + 1, m):
            factor = rows[i][col]
            if factor != 0:
                rows[i] = [rows[i][j] - factor * rows[r][j] for j in range(n)]
        r += 1
        if r == m:
            break
    return r


def rank_lower_bound_bits(matrix: Sequence[Sequence[int]]) -> Dict[str, Any]:
    """
    Hromkovic Thm. 2.2.2.7 (Mehlhorn-Schmidt rankfix) & Ex. 2.1.5.18/21:
    cc(f, Pi) >= ceil(log2(Rank(M))) where Rank(M) = rank_Q(M) >= rank_GF2(M).
    Handles edge case rank == 0 -> 0 bits cleanly.
    """
    r_gf2 = rank_gf2(matrix)
    r_q = rank_q(matrix)
    bits_gf2 = math.ceil(math.log2(r_gf2)) if r_gf2 > 1 else (1 if r_gf2 == 1 and any(0 in r for r in _normalize_bool_matrix(matrix)) else 0)
    # Note: strictly by Thm. 2.2.2.7, ceil(log2(1)) = 0 (since rank <= 1 needs 0 bits!).
    bits_gf2_exact = math.ceil(math.log2(r_gf2)) if r_gf2 >= 1 else 0
    bits_q_exact = math.ceil(math.log2(r_q)) if r_q >= 1 else 0
    return {
        "rank_gf2": r_gf2,
        "rank_q": r_q,
        "bits_gf2": bits_gf2_exact,
        "bits_q": bits_q_exact,
        "exponential_field_gap": (r_q >= 2 * max(1, r_gf2)) and (r_q - r_gf2 >= 2),
        "non_constant_hint": bits_gf2,
    }


def build_inner_product_mod2_matrix(n: int) -> List[List[int]]:
    """
    Ex. 2.1.5.21 & Thm. 2.2.2.34 benchmark: M(f_{2n}^mod, Pi^n) of size 2^n x 2^n.
    Exact invariants: rank_GF2 == n, rank_Q == 2^n - 1, Fool <= (n + 2)^2.
    """
    dim = 1 << n
    return [[(x & y).bit_count() & 1 for y in range(dim)] for x in range(dim)]


def build_kronecker_fooling_gadget(d: int) -> List[List[int]]:
    """
    Fig. 2.3, Lem. 2.2.2.27 & Thm. 2.2.2.28: M_d = M_1^(x d) of size 4^d x 4^d.
    Exact invariants: 1-fooling matrix of size 4^d with rank_GF2 == rank_Q == 3^d.
    """
    if d < 1:
        return [[1]]
    mat = [list(r) for r in KRONECKER_BASE_M1]
    for _ in range(1, d):
        m = len(mat)
        nxt = [[0] * (4 * m) for _ in range(4 * m)]
        for i in range(m):
            for j in range(m):
                if mat[i][j]:
                    for bi in range(4):
                        for bj in range(4):
                            nxt[4 * i + bi][4 * j + bj] = KRONECKER_BASE_M1[bi][bj]
        mat = nxt
    return mat


def is_delta_fooling_submatrix(
    matrix: Sequence[Sequence[int]],
    pairs: Sequence[Tuple[int, int]],
    delta: int,
) -> bool:
    """
    Def. 2.2.2.14 & Def. 2.2.2.18: verifies pairs [(r_i, c_i)] form a valid
    delta-fooling set in M (distinct rows, distinct cols, M[r_i,c_i] == delta,
    and for all i != j, M[r_i,c_j] != delta or M[r_j,c_i] != delta).
    """
    mat = _normalize_bool_matrix(matrix)
    rows_seen: Set[int] = set()
    cols_seen: Set[int] = set()
    for r, c in pairs:
        if r in rows_seen or c in cols_seen:
            return False
        if mat[r][c] != delta:
            return False
        rows_seen.add(r)
        cols_seen.add(c)
    for i in range(len(pairs)):
        r1, c1 = pairs[i]
        for j in range(i + 1, len(pairs)):
            r2, c2 = pairs[j]
            if mat[r1][c2] == delta and mat[r2][c1] == delta:
                return False
    return True


def is_sigma_regular_fooling_set(
    matrix: Sequence[Sequence[int]],
    pairs: Sequence[Tuple[int, int]],
    sigma: int,
) -> bool:
    """
    Def. 2.2.2.25 & Thm. 2.2.2.26 (pp. 46-47): a sigma-fooling set is sigma-regular
    iff its induced submatrix can be permuted so all strictly upper-triangular entries
    equal 1 - sigma (equivalently, the directed graph r -> s whenever M[r, s] == sigma
    for r != s is a DAG). Guarantees rank(M) >= len(pairs) - (1 if sigma == 0 else 0).
    """
    if not is_delta_fooling_submatrix(matrix, pairs, sigma):
        return False
    mat = _normalize_bool_matrix(matrix)
    k = len(pairs)
    adj: List[List[int]] = [[] for _ in range(k)]
    indeg = [0] * k
    for i in range(k):
        ri, _ = pairs[i]
        for j in range(k):
            if i == j:
                continue
            _, cj = pairs[j]
            if mat[ri][cj] == sigma:
                adj[i].append(j)
                indeg[j] += 1
    queue = [i for i in range(k) if indeg[i] == 0]
    visited = 0
    while queue:
        u = queue.pop()
        visited += 1
        for v in adj[u]:
            indeg[v] -= 1
            if indeg[v] == 0:
                queue.append(v)
    return visited == k


def max_fooling_set_size(
    matrix: Sequence[Sequence[int]],
    *,
    delta: Optional[int] = None,
    max_candidates: int = 64,
) -> Dict[str, Any]:
    """
    Exact (for <= max_candidates delta-entries via Bron-Kerbosch with pivoting)
    or greedy-clique lower bound on Fool_delta(M) (Def. 2.2.2.14, 2.2.2.18, Thm. 2.2.2.3).
    """
    mat = _normalize_bool_matrix(matrix)
    if not mat or not mat[0]:
        return {"fool_0": 0, "fool_1": 0, "fool": 0, "bits": 0, "exact": True}

    def _solve_for(d: int) -> Tuple[int, List[Tuple[int, int]], bool]:
        entries = [(r, c) for r in range(len(mat)) for c in range(len(mat[0])) if mat[r][c] == d]
        if not entries:
            return 0, [], True
        n = len(entries)
        adj: List[Set[int]] = [set() for _ in range(n)]
        for i in range(n):
            r1, c1 = entries[i]
            for j in range(i + 1, n):
                r2, c2 = entries[j]
                if r1 != r2 and c1 != c2 and (mat[r1][c2] != d or mat[r2][c1] != d):
                    adj[i].add(j)
                    adj[j].add(i)

        if n <= max_candidates:
            best: List[int] = []

            def _bk(r_set: List[int], p_set: Set[int], x_set: Set[int]) -> None:
                nonlocal best
                if len(r_set) + len(p_set) <= len(best):
                    return
                if not p_set and not x_set:
                    if len(r_set) > len(best):
                        best = list(r_set)
                    return
                union_px = p_set | x_set
                pivot = max(union_px, key=lambda u: len(p_set & adj[u]))
                for v in list(p_set - adj[pivot]):
                    _bk(r_set + [v], p_set & adj[v], x_set & adj[v])
                    p_set.remove(v)
                    x_set.add(v)

            _bk([], set(range(n)), set())
            return len(best), [entries[i] for i in best], True

        # Deterministic degree-ordered greedy clique lower bound for large matrices
        order = sorted(range(n), key=lambda i: (-len(adj[i]), entries[i]))
        best_clique: List[int] = []
        for start in order[: min(n, 32)]:
            clique = [start]
            cand = sorted(adj[start], key=lambda i: (-len(adj[i]), entries[i]))
            for v in cand:
                if all(v in adj[u] for u in clique):
                    clique.append(v)
            if len(clique) > len(best_clique):
                best_clique = clique
        return len(best_clique), [entries[i] for i in best_clique], False

    if delta in (0, 1):
        sz, pairs, exact = _solve_for(delta)
        bits = math.ceil(math.log2(sz)) if sz >= 1 else 0
        return {
            f"fool_{delta}": sz,
            "fool": sz,
            "bits": bits,
            "witness_pairs": pairs,
            "exact": exact,
        }

    s0, p0, e0 = _solve_for(0)
    s1, p1, e1 = _solve_for(1)
    best_sz = max(s0, s1)
    best_pairs = p1 if s1 >= s0 else p0
    best_delta = 1 if s1 >= s0 else 0
    return {
        "fool_0": s0,
        "fool_1": s1,
        "fool": best_sz,
        "best_delta": best_delta,
        "bits": math.ceil(math.log2(best_sz)) if best_sz >= 1 else 0,
        "witness_pairs": best_pairs,
        "sigma_regular": is_sigma_regular_fooling_set(mat, best_pairs, best_delta) if best_pairs else True,
        "exact": e0 and e1,
    }


def constructive_row_dedup_tiling(matrix: Sequence[Sequence[int]]) -> Dict[str, Any]:
    """
    Thm. 2.2.2.17(i) & Thm. 2.2.2.33: Constructive O(R * C) exact monochromatic cover
    by grouping identical rows (<= 2^rank_GF2(M) classes) and splitting each class
    into at most 2 monochromatic rectangles (0-cols and 1-cols).
    Guaranteed tile count <= 2^(rank_GF2(M) + 1).
    """
    mat = _normalize_bool_matrix(matrix)
    if not mat or not mat[0]:
        return {"distinct_rows": 0, "tile_count": 0, "tiles": [], "one_way_cc1_bits": 0}
    row_groups: Dict[Tuple[int, ...], List[int]] = {}
    for r_idx, row in enumerate(mat):
        row_groups.setdefault(tuple(row), []).append(r_idx)
    tiles: List[Dict[str, Any]] = []
    for pattern, r_indices in row_groups.items():
        cols_1 = [c for c, v in enumerate(pattern) if v == 1]
        cols_0 = [c for c, v in enumerate(pattern) if v == 0]
        if cols_1:
            tiles.append({"value": 1, "rows": r_indices, "cols": cols_1})
        if cols_0:
            tiles.append({"value": 0, "rows": r_indices, "cols": cols_0})
    distinct_rows = len(row_groups)
    one_way_cc1 = math.ceil(math.log2(distinct_rows)) if distinct_rows > 1 else 0
    return {
        "distinct_rows": distinct_rows,
        "tile_count": len(tiles),
        "tiles": tiles,
        "one_way_cc1_bits": one_way_cc1,  # Exact by Thm. 2.4.3.8!
    }


# ============================================================================
# CH. 2.4 - 2.5: ONE-WAY CC, NONDETERMINISTIC COVER, AUY HALVING & RANDOMIZED
# ============================================================================

def one_way_cc1_exact(matrix: Sequence[Sequence[int]]) -> int:
    """Thm. 2.4.3.8 (p. 91): exact cc_1(f, Pi) = ceil(log2(|Row(M(f, Pi))|))."""
    mat = _normalize_bool_matrix(matrix)
    if not mat:
        return 0
    distinct = len({tuple(r) for r in mat})
    return math.ceil(math.log2(distinct)) if distinct > 1 else 0


def two_way_to_one_way_bound(two_way_bits: int) -> int:
    """Thm. 2.4.4.1 (p. 92): COMM_n(m) <= COMM_n^1(2^(m+1))."""
    return 1 << (max(0, int(two_way_bits)) + 1)


def exact_one_monochromatic_cover(
    matrix: Sequence[Sequence[int]],
    *,
    max_ones: int = 32,
) -> Dict[str, Any]:
    """
    Def. 2.5.3.4 & Thm. 2.5.3.5 (pp. 108-109):
    Computes Cov(M) = minimum number of 1-monochromatic submatrices covering all 1s
    and exact ncc(f, Pi) = ceil(log2(Cov(M))).
    Uses exact branch-and-bound over maximal bicliques for small matrices, falling
    back to deterministic greedy maximal-biclique cover for larger matrices.
    """
    mat = _normalize_bool_matrix(matrix)
    if not mat or not mat[0]:
        return {"cov": 0, "ncc_bits": 0, "cover": [], "exact": True}
    m, n = len(mat), len(mat[0])
    row_masks = [sum((1 << c) for c in range(n) if mat[r][c] == 1) for r in range(m)]
    ones = [(r, c) for r in range(m) for c in range(n) if mat[r][c] == 1]
    if not ones:
        return {"cov": 0, "ncc_bits": 0, "cover": [], "exact": True}

    # Enumerate candidate maximal 1-monochromatic rectangles via closure of row intersections
    rects_by_cols: Dict[int, int] = {}
    closures: Set[int] = set()
    for r_mask in row_masks:
        if r_mask:
            new_c = {r_mask}
            for existing in closures:
                inter = existing & r_mask
                if inter:
                    new_c.add(inter)
            closures |= new_c
            if len(closures) > 512:
                break

    for c_mask in closures:
        r_bits = 0
        for r in range(m):
            if (row_masks[r] & c_mask) == c_mask:
                r_bits |= 1 << r
        if r_bits:
            rects_by_cols[c_mask] = r_bits

    # Convert each rectangle to a bitmask over `ones`
    one_index = {pos: i for i, pos in enumerate(ones)}
    rect_list: List[Tuple[int, List[int], List[int]]] = []
    for c_mask, r_bits in rects_by_cols.items():
        rows = [r for r in range(m) if (r_bits >> r) & 1]
        cols = [c for c in range(n) if (c_mask >> c) & 1]
        cov_mask = 0
        for r in rows:
            for c in cols:
                cov_mask |= 1 << one_index[(r, c)]
        rect_list.append((cov_mask, rows, cols))
    # Sort descending by area for fast pruning
    rect_list.sort(key=lambda item: -item[0].bit_count())
    target = (1 << len(ones)) - 1

    if len(ones) <= max_ones and len(rect_list) <= 64:
        best_sol: Optional[List[int]] = None

        def _search(covered: int, chosen: List[int]) -> None:
            nonlocal best_sol
            if best_sol is not None and len(chosen) >= len(best_sol):
                return
            if covered == target:
                best_sol = list(chosen)
                return
            rem = target ^ covered
            first_bit = rem & -rem
            for idx, (rmask, _, _) in enumerate(rect_list):
                if rmask & first_bit:
                    _search(covered | rmask, chosen + [idx])

        _search(0, [])
        assert best_sol is not None
        cov = len(best_sol)
        cover_out = [{"rows": rect_list[i][1], "cols": rect_list[i][2]} for i in best_sol]
        exact = True
    else:
        covered = 0
        cover_out = []
        while covered != target:
            best_idx = max(range(len(rect_list)), key=lambda i: (rect_list[i][0] & ~covered).bit_count())
            rmask, rows, cols = rect_list[best_idx]
            covered |= rmask
            cover_out.append({"rows": rows, "cols": cols})
        cov = len(cover_out)
        exact = False

    ncc_bits = math.ceil(math.log2(cov)) if cov > 1 else 0
    return {"cov": cov, "ncc_bits": ncc_bits, "cover": cover_out, "exact": exact}


def aho_ullman_yannakakis_halving_eval(
    matrix: Sequence[Sequence[int]],
    row_idx: int,
    col_idx: int,
    cover_1: Sequence[Mapping[str, Sequence[int]]],
    cover_0: Sequence[Mapping[str, Sequence[int]]],
) -> Dict[str, Any]:
    """
    Thm. 2.5.4.6 (pp. 113-114): Constructive Aho-Ullman-Yannakakis Rectangle-Halving
    deterministic protocol achieving cc(f, Pi) <= ncc(f, Pi) * (ncc(f^c, Pi) + 2).
    Includes the |H| == 1 direct-check shortcut to prevent off-by-one overshoots.
    """
    mat = _normalize_bool_matrix(matrix)
    active_h = [(set(r["rows"]), set(r["cols"])) for r in cover_1]
    active_c = [(set(r["rows"]), set(r["cols"])) for r in cover_0]
    m_cov = max(1, len(active_c))
    z_bits = math.ceil(math.log2(m_cov)) if m_cov > 1 else 0
    bits_used = 0
    phases = 0

    while True:
        if not active_h:
            return {"output": 0, "exact_match": mat[row_idx][col_idx] == 0, "bits_used": bits_used, "phases": phases}
        if len(active_h) == 1:
            hr, hc = active_h[0]
            bits_used += 1
            out = 1 if (row_idx in hr and col_idx in hc) else 0
            return {"output": out, "exact_match": mat[row_idx][col_idx] == out, "bits_used": bits_used, "phases": phases + 1}

        phases += 1
        ell = len(active_h)
        c1_indices: List[int] = []
        c2_indices: List[int] = []
        for idx, (cr, cc) in enumerate(active_c):
            int_a = sum(1 for hr, _ in active_h if not hr.isdisjoint(cr))
            if int_a <= ell // 2:
                c1_indices.append(idx)
            else:
                c2_indices.append(idx)

        # Round 1 (C_I -> C_II): check if row_idx intersects any C_j in C_1
        hit_c1 = next((j for j in c1_indices if row_idx in active_c[j][0]), None)
        if hit_c1 is not None:
            bits_used += 2 + z_bits
            a_rows = active_c[hit_c1][0]
            active_h = [(hr & a_rows, hc) for hr, hc in active_h if not (hr & a_rows) == set()]
            active_c = [(cr & a_rows, cc) for cr, cc in active_c if not (cr & a_rows) == set()]
            continue

        # Round 2 (C_II -> C_I): check if col_idx intersects any C_d in C_2
        hit_c2 = next((d for d in c2_indices if col_idx in active_c[d][1]), None)
        if hit_c2 is not None:
            bits_used += 2 + z_bits
            b_cols = active_c[hit_c2][1]
            active_h = [(hr, hc & b_cols) for hr, hc in active_h if not (hc & b_cols) == set()]
            active_c = [(cr, cc & b_cols) for cr, cc in active_c if not (cc & b_cols) == set()]
            continue

        # Case 1 ('0', '0'): outside all 0-cover rectangles => guaranteed 1
        bits_used += 2
        return {"output": 1, "exact_match": mat[row_idx][col_idx] == 1, "bits_used": bits_used, "phases": phases}


def sieve_primes_up_to(limit: int) -> List[int]:
    if limit < 2:
        return []
    is_p = bytearray([1]) * (limit + 1)
    is_p[0] = is_p[1] = 0
    for p in range(2, int(limit ** 0.5) + 1):
        if is_p[p]:
            is_p[p * p : limit + 1 : p] = bytearray(len(range(p * p, limit + 1, p)))
    return [i for i, flag in enumerate(is_p) if flag]


def prime_modulo_fingerprint_analysis(x_int: int, y_int: int, bit_len: int) -> Dict[str, Any]:
    """
    Ex. 2.5.5.6 & Lemma 2.5.5.8 (pp. 118-120):
    Exact error analysis over all primes p <= n^2 for 1-sided MC Inequality (Un)
    and 2-sided MC Equality (Eq), requiring only ceil(2 * log2(n)) bits.
    Guaranteed: 1-sided MC (>= 1/2) for all n >= 2; strict 2-sided MC (< 1/3) for n >= 6.
    """
    n = max(2, int(bit_len))
    primes = sieve_primes_up_to(n * n)
    diff = abs(int(x_int) - int(y_int))
    distinguishing = sum(1 for p in primes if diff % p != 0)
    r = len(primes)
    prob_detect_neq = distinguishing / r if r else 0.0
    comm_bits = math.ceil(2.0 * math.log2(n))
    return {
        "n_bits": n,
        "prime_pool_size": r,
        "comm_bits": comm_bits,
        "equal": diff == 0,
        "prob_detect_inequality": round(prob_detect_neq, 6),
        "false_accept_eq_prob": round(1.0 - prob_detect_neq, 6) if diff != 0 else 0.0,
        "meets_1mc_bound": True if diff == 0 else (prob_detect_neq >= 0.5),
        "meets_2mc_strict_bound": True if diff == 0 else ((1.0 - prob_detect_neq) < (1.0 / 3.0)),
    }


def las_vegas_primorial_pool(block_bits: int) -> List[int]:
    """
    Lemma 2.5.5.9 (pp. 122-123, corrected finite-m primorial pool):
    Returns the smallest prefix S of primes such that the product of the smallest
    ceil(|S|/2) primes strictly exceeds 2^m, guaranteeing rigorously that for all
    0 <= a != b < 2^m, |{p in S : a mod p != b mod p}| >= |S| / 2.
    """
    m = max(1, int(block_bits))
    threshold = 1 << m
    limit = max(16, 4 * m + 16)
    while True:
        primes = sieve_primes_up_to(limit)
        for r in range(2, len(primes) + 1):
            half = (r + 1) // 2
            prod = 1
            for p in primes[:half]:
                prod *= p
                if prod > threshold:
                    return primes[:r]
        limit *= 2


# ============================================================================
# CH. 2.6: s-COMMUNICATION COMPLEXITY OVER ACTIVE CRUX SUBSETS Z <= X
# ============================================================================

def is_z_balanced(left_vars: Set[Any], z_subset: Set[Any], *, almost: bool = False) -> bool:
    """Defs. 2.6.2.1-2.6.2.2 (p. 133): Bal_Z(X) or Abal_Z(X) in exact integer arithmetic."""
    k = len(z_subset)
    left_z = len(left_vars & z_subset)
    if almost:
        return k <= 3 * left_z <= 2 * k
    return abs(left_z - (k - left_z)) <= 1


def essential_variable_scc1_upper(essential_count: int) -> int:
    """Lemma 2.6.4.2(i) (p. 140): f in B_2^n(m) => scc_1(f) <= floor(m / 2)."""
    return max(0, int(essential_count) // 2)


# ============================================================================
# CH. 3, 4, 5: CIRCUITS, SEPARATORS, KW DEPTH, VLSI AT^2, DFA & TM BOUNDS
# ============================================================================

def gamma_s_strong_separator(n: int, s_fn: Callable[[float], float]) -> float:
    """Lemma 3.4.2.9 (pp. 189-191): Weak-to-strong separator amplification Gamma_s(n)."""
    if n <= 1:
        return 0.0
    steps = math.ceil(math.log(n, 1.5))
    return sum(float(s_fn(((2.0 / 3.0) ** i) * n)) for i in range(steps + 1))


def z_s_poly_separator_cut(m: int, n: int, k_coeff: float, b_exp: float) -> float:
    """Prop. 3.4.3.5 (p. 194): Z_s(m, n) for polynomial strong separator s(m) = k * m^b."""
    if m < n or n < 1 or not (0.0 < b_exp < 1.0):
        raise ValueError("Requires m >= n >= 1 and 0 < b_exp < 1")
    steps = int(math.floor(math.log2(m / n)))
    return k_coeff * (m ** b_exp) * sum(2.0 ** (-i * b_exp) for i in range(steps + 1))


def circuit_and_vlsi_lower_bounds(
    *,
    cc_bits: int,
    one_way_cc1_bits: int,
    n_inputs: int,
    s_cc_bits: Optional[int] = None,
) -> Dict[str, Any]:
    """
    Aggregates exact Ch. 3, Ch. 4, and Ch. 5 lower bounds induced by a partition cut:
      - 2D Circuit Layout Area AC(f) >= (scc - 1)^2 (Thm. 3.3.3.4)
      - 2D Boundary Area bAC(f) >= (n + 1)(scc - 1) / 2 (Thm. 3.3.3.6)
      - 3D Layout Volume SC(f) >= scc^(3/2) / sqrt(8) (Thm. 3.3.5.5)
      - Planar Circuit Size CC >= ((1 - 2^(-0.5)) * scc / (4 * 4*sqrt(2)))^2 (Thm. 3.4.5.10)
      - Unbounded Fan-In Threshold Size >= cc / ceil(log2(3n)) (Cor. 3.5.2.10)
      - VLSI Area A >= P >= acc_1 (Thm. 4.3.2.1) & AT^2 >= scc^2 / 4 (Thm. 4.3.3.4)
      - VLSI Border bA * T^2 >= n * scc / 6 (Thm. 4.3.3.5)
      - On-Line Sequential Space S >= cc_1 - 1 (Thm. 5.3.3.1)
      - Minimal DFA States s(L) >= 2^(cc_1 - 1) + 1 for cc_1 >= 1 (Thm. 5.2.3.1)
      - Oblivious 1-Time-Only BP Width >= 2^(cc_1 - 1) (Thm. 5.4.3.1)
    """
    s_eff = max(int(cc_bits), int(s_cc_bits if s_cc_bits is not None else cc_bits))
    cc1 = max(0, int(one_way_cc1_bits))
    n = max(1, int(n_inputs))
    planar_factor = (1.0 - math.sqrt(0.5)) / (4.0 * PLANAR_VERTEX_SEPARATOR_COEFF)
    thresh_denom = max(1, math.ceil(math.log2(3 * n)))
    return {
        "circuit_2d_area_lb": max(0, s_eff - 1) ** 2,
        "circuit_2d_border_area_lb": round((n + 1) * max(0, s_eff - 1) / 2.0, 4),
        "circuit_3d_volume_lb": round((s_eff ** 1.5) / math.sqrt(8.0), 4),
        "planar_circuit_size_lb": round((planar_factor * s_eff) ** 2, 4),
        "threshold_unfi_size_lb": round(s_eff / thresh_denom, 4),
        "vlsi_area_and_processors_lb": cc1,
        "vlsi_at2_lb": round((s_eff ** 2) / 4.0, 4),
        "vlsi_border_at2_lb": round((n * s_eff) / 6.0, 4),
        "online_space_bits_lb": max(0, cc1 - 1),
        "min_dfa_states_lb": (1 << (cc1 - 1)) + 1 if cc1 >= 1 else 1,
        "oblivious_1bp_width_lb": (1 << (cc1 - 1)) if cc1 >= 1 else 1,
    }


def khrapchenko_kw_depth_lower_bound(truth_table: Sequence[int], n: int) -> Dict[str, Any]:
    """
    Lemma 3.6.4.6 & Thm. 3.6.4.7 (pp. 235-236):
    Karchmer-Wigderson / Khrapchenko depth lower bound over {OR, AND, NOT}:
        D(f) >= log2(|Neig(f)|^2 / (|N^1(f)| * |N^0(f)|))
    Verified exact on par_n: D(par_n) >= 2 * log2(n).
    """
    expected_len = 1 << n
    if len(truth_table) != expected_len:
        raise ValueError(f"truth_table length {len(truth_table)} != 2^{n}")
    n1 = sum(1 for v in truth_table if int(v) == 1)
    n0 = expected_len - n1
    if n1 == 0 or n0 == 0:
        return {"n1": n1, "n0": n0, "neig": 0, "khrapchenko_formula_lb": 0.0, "depth_lb": 0.0, "depth_lb_int": 0}
    neig = 0
    for a in range(expected_len):
        if int(truth_table[a]) == 1:
            for bit in range(n):
                if int(truth_table[a ^ (1 << bit)]) == 0:
                    neig += 1
    khrap = (neig * neig) / (n1 * n0)
    depth_lb = math.log2(khrap)
    return {
        "n1": n1,
        "n0": n0,
        "neig": neig,
        "khrapchenko_formula_lb": round(khrap, 6),
        "depth_lb": round(depth_lb, 6),
        "depth_lb_int": math.ceil(depth_lb - 1e-12),
    }


def kw_parity_protocol(alpha: Sequence[int], beta: Sequence[int]) -> Tuple[int, int]:
    """
    Ex. 3.6.3.3 (p. 230): Karchmer-Wigderson 2*ceil(log2(n))-bit protocol for R(par_n).
    Requires parity(alpha) != parity(beta). Returns (differing_index, bits_exchanged).
    """
    if len(alpha) != len(beta) or not alpha:
        raise ValueError("alpha and beta must be non-empty of equal length")
    if (sum(alpha) & 1) == (sum(beta) & 1):
        raise ValueError("alpha and beta must have opposite parities")
    lo, hi = 0, len(alpha) - 1
    bits = 0
    while lo < hi:
        mid = (lo + hi) // 2
        p_a = sum(alpha[lo : mid + 1]) & 1
        p_b = sum(beta[lo : mid + 1]) & 1
        bits += 2
        if p_a != p_b:
            hi = mid
        else:
            lo = mid + 1
    return lo, bits


def peel_multilective_sets(
    w_seq: Sequence[Set[Any]],
    u0: Set[Any],
    v0: Set[Any],
    r: int,
) -> Dict[str, Any]:
    """
    Lemma 4.5.3.1 (pp. 273-275): Combinatorial alternating-interval peeling for
    r-multilective VLSI / k-times-only Branching Programs (Thms. 4.5.3.4-5, 5.4.3.3).
    Returns exclusive cores (U, V) with |U|, |V| >= n / 3^(2r) and <= 2r split points.
    """
    u_cur = set(u0)
    v_cur = set(v0)
    d = len(w_seq)
    t_points: List[int] = [-1]
    t_prev = -1

    for _ in range(2 * r):
        if t_prev >= d - 1:
            break
        rem_union: Set[Any] = set()
        for j in range(t_prev + 1, d):
            rem_union |= w_seq[j]
        u_hit_all = u_cur & rem_union
        v_hit_all = v_cur & rem_union
        if len(u_hit_all) * 3 < len(u_cur) and len(v_hit_all) * 3 < len(v_cur):
            u_cur -= u_hit_all
            v_cur -= v_hit_all
            t_points.append(d - 1)
            break

        cum: Set[Any] = set()
        triggered_t = d - 1
        u_triggered = False
        for j in range(t_prev + 1, d):
            cum |= w_seq[j]
            if len(u_cur & cum) * 3 >= len(u_cur):
                triggered_t = j
                u_triggered = True
                break
            if len(v_cur & cum) * 3 >= len(v_cur):
                triggered_t = j
                u_triggered = False
                break

        if u_triggered:
            u_cur = u_cur & cum
            v_cur = v_cur - cum
        else:
            v_cur = v_cur & cum
            u_cur = u_cur - cum
        t_points.append(triggered_t)
        t_prev = triggered_t

    return {
        "U": u_cur,
        "V": v_cur,
        "rounds_b": len(t_points) - 1,
        "split_indices": t_points,
        "min_core_size_bound": len(u0) / (3 ** (2 * r)),
    }


def uniform_dfa_and_nfa_bounds(
    membership_fn: Callable[[str], bool],
    row_prefixes: Sequence[str],
    col_suffixes: Sequence[str],
    candidate_1_fooling_pairs: Optional[Sequence[Tuple[str, str]]] = None,
) -> Dict[str, Any]:
    """
    Thm. 5.2.4.8 (s(L) = mc(L) = #distinct rows of M(L, Sigma)) &
    Thm. 5.2.4.10 (|A| <= cov(M') <= nmc(L) <= ns(L), pp. 290-293).
    Also checks concatenation consistency (Ex. 5.2.5.3/5.2.5.10).
    """
    mat = [[1 if membership_fn(x + y) else 0 for y in col_suffixes] for x in row_prefixes]
    distinct_rows = len({tuple(r) for r in mat})
    ucc1 = (distinct_rows - 1).bit_length() if distinct_rows >= 1 else 0

    fool_valid = True
    fool_size = 0
    if candidate_1_fooling_pairs is not None:
        pairs = list(dict.fromkeys(candidate_1_fooling_pairs))
        for x, y in pairs:
            if not membership_fn(x + y):
                fool_valid = False
                break
        if fool_valid:
            for i in range(len(pairs)):
                x1, y1 = pairs[i]
                for j in range(i + 1, len(pairs)):
                    x2, y2 = pairs[j]
                    if membership_fn(x1 + y2) and membership_fn(x2 + y1):
                        fool_valid = False
                        break
                if not fool_valid:
                    break
        fool_size = len(pairs) if fool_valid else 0

    return {
        "min_dfa_states_lb": distinct_rows,
        "uniform_one_way_bits_lb": ucc1,
        "generalized_1_fooling_valid": fool_valid,
        "min_nfa_states_lb_from_fooling": fool_size,
    }


def ntm_crossing_sequence_bounds(ncc_bits: int, num_states: int, space_bits: Optional[int] = None) -> Dict[str, Any]:
    """
    Thm. 5.3.2.3 & Thm. 5.3.3.3 (pp. 297-301, incorporating the exact 4x pigeonhole fix):
      - NTM Time: T_A(n) >= c_n * (c_n - 2 * log2(c_n)) / (4 * q), q = max(1, ceil(log2(|Q|)))
      - Off-line NTM T*S: T_A(n) * (S_A(n) + 1) >= c_n * (c_n - 2 * log2(c_n)) / 4
    Non-trivial positive bound holds for c_n >= 5.
    """
    c_n = max(0, int(ncc_bits))
    q = max(1, math.ceil(math.log2(max(2, int(num_states)))))
    if c_n < 5:
        return {"ncc_bits": c_n, "state_bits_q": q, "ntm_time_lb": 0.0, "offline_ts_lb": 0.0}
    numer = c_n * (c_n - 2.0 * math.log2(c_n))
    ts_lb = numer / 4.0
    t_lb = ts_lb / q
    out: Dict[str, Any] = {
        "ncc_bits": c_n,
        "state_bits_q": q,
        "ntm_time_lb": round(t_lb, 4),
        "offline_ts_lb": round(ts_lb, 4),
    }
    if space_bits is not None:
        out["offline_time_given_space_lb"] = round(ts_lb / (max(0, int(space_bits)) + 1), 4)
    return out


def find_wigderson_distinguishing_prime(x_prime: int, y_composite: int, n_bits: int) -> int:
    """
    Wigderson (1991) Primality Communication Game (Hromkovic p. 314):
    Given distinct x != y < 2^n (n >= 2), returns the smallest prime p < 2n
    such that x != y (mod p). Guaranteed by CRT for all n >= 2.
    """
    if x_prime == y_composite:
        raise ValueError("x and y must be distinct")
    if n_bits < 2:
        raise ValueError("n_bits must be >= 2 for CRT prime guarantee")
    diff = abs(int(x_prime) - int(y_composite))
    for p in sieve_primes_up_to(2 * n_bits - 1):
        if diff % p != 0:
            return p
    raise RuntimeError(f"No distinguishing prime < {2 * n_bits} found for diff={diff}")


# ============================================================================
# UNIFIED ZOE CUT ANALYZER (BRIDGING CH. 2-5 INTO ZOE-PARTITION & FUZZY-TRACE)
# ============================================================================

def analyze_partition_cut_hromkovic(
    comm_matrix: Sequence[Sequence[int]],
    *,
    n_inputs: int = 0,
    essential_crux_vars: Optional[int] = None,
    observer_states: int = 3,
) -> Dict[str, Any]:
    """
    Complete Hromkovic (1997) Ch. 2-5 analysis of a partition cut communication matrix:
      1. Exact dual-field rank (GF(2) + Q/R) -> Thm. 2.2.2.7 rankfix
      2. Exact/bounded delta-fooling set -> Thm. 2.2.2.3 foolfix
      3. Constructive row-dedup exact tiling & exact one-way cc_1 -> Thms. 2.2.2.17(i), 2.4.3.8
      4. Nondeterministic 1-monochromatic cover Cov(M) & ncc -> Thm. 2.5.3.5
      5. Tightest deterministic 2-way lower bound = max(rank_Q_bits, fool_bits, ncc_bits)
      6. Exponential 1-way vs. 2-round gap trigger -> Thm. 2.4.4.3
      7. Essential-variable scc_1 cap -> Lem. 2.6.4.2
      8. Uniform DFA cut overhead for finite-state safety observer -> Thm. 2.3.5.1 / 5.2.4.8
      9. Induced Ch. 3/4/5 circuit, VLSI AT^2, space, and DFA lower bounds.
    """
    mat = _normalize_bool_matrix(comm_matrix)
    if not mat or not mat[0]:
        return {
            "contract": CONTRACT_HROMKOVIC_V1,
            "rank_gf2": 0,
            "rank_q": 0,
            "yao_rank_bits_gf2": 0,
            "yao_rank_bits_q": 0,
            "fooling_size": 0,
            "fooling_bits": 0,
            "one_way_cc1_bits": 0,
            "ncc_cover_size": 0,
            "ncc_bits": 0,
            "best_deterministic_lb_bits": 0,
            "constructive_tile_count": 0,
            "recommend_interactive_2round": False,
            "observer_dfa_cut_bits": (max(1, observer_states) - 1).bit_length(),
            "constitutional": dict(CONSTITUTIONAL_FLAGS),
        }

    rk = rank_lower_bound_bits(mat)
    fl = max_fooling_set_size(mat)
    tl = constructive_row_dedup_tiling(mat)
    cv = exact_one_monochromatic_cover(mat)

    best_det_lb = max(int(rk["bits_q"]), int(fl["bits"]), int(cv["ncc_bits"]))
    one_way_cc1 = int(tl["one_way_cc1_bits"])
    # Thm. 2.4.4.3 trigger: when 1-way strictly exceeds 2-way rank/det lower bound meaningfully
    recommend_2round = one_way_cc1 > max(1, best_det_lb)
    n_eff = n_inputs if n_inputs > 0 else max(2, len(mat) + len(mat[0]))
    hw_bounds = circuit_and_vlsi_lower_bounds(
        cc_bits=best_det_lb,
        one_way_cc1_bits=one_way_cc1,
        n_inputs=n_eff,
        s_cc_bits=best_det_lb,
    )
    obs_bits = (max(1, int(observer_states)) - 1).bit_length()
    scc1_cap = essential_variable_scc1_upper(essential_crux_vars) if essential_crux_vars is not None else None

    return {
        "contract": CONTRACT_HROMKOVIC_V1,
        "matrix_shape": [len(mat), len(mat[0])],
        "rank_gf2": rk["rank_gf2"],
        "rank_q": rk["rank_q"],
        "yao_rank_bits_gf2": rk["bits_gf2"],
        "yao_rank_bits_q": rk["bits_q"],
        "exponential_field_gap": rk["exponential_field_gap"],
        "fooling_size": fl["fool"],
        "fooling_bits": fl["bits"],
        "fooling_sigma_regular": fl.get("sigma_regular", True),
        "one_way_cc1_bits": one_way_cc1,
        "distinct_rows": tl["distinct_rows"],
        "constructive_tile_count": tl["tile_count"],
        "tiling_upper_bound_check": tl["tile_count"] <= (1 << (rk["rank_gf2"] + 1)),
        "fooling_rank_cap_check": fl["fool"] <= (rk["rank_gf2"] + 2) ** 2,
        "ncc_cover_size": cv["cov"],
        "ncc_bits": cv["ncc_bits"],
        "best_deterministic_lb_bits": best_det_lb,
        "two_way_to_one_way_cap_bits": two_way_to_one_way_bound(best_det_lb),
        "recommend_interactive_2round": recommend_2round,
        "essential_scc1_cap_bits": scc1_cap,
        "observer_dfa_cut_bits": obs_bits,
        "hardware_and_sequential_bounds": hw_bounds,
        "constitutional": dict(CONSTITUTIONAL_FLAGS),
    }


__all__ = [
    "CONTRACT_HROMKOVIC_V1",
    "CONSTITUTIONAL_FLAGS",
    "FOOLING_VANISHING_CONST",
    "KRONECKER_BASE_M1",
    "MONOCHROMATIC_VANISHING_CONST",
    "PLANAR_VERTEX_SEPARATOR_COEFF",
    "PLANAR_VERTEX_SEPARATOR_TIGHT",
    "VLSI_AREA_FROM_P_CONST",
    "aho_ullman_yannakakis_halving_eval",
    "analyze_partition_cut_hromkovic",
    "build_inner_product_mod2_matrix",
    "build_kronecker_fooling_gadget",
    "circuit_and_vlsi_lower_bounds",
    "constructive_row_dedup_tiling",
    "essential_variable_scc1_upper",
    "exact_one_monochromatic_cover",
    "find_wigderson_distinguishing_prime",
    "gamma_s_strong_separator",
    "is_delta_fooling_submatrix",
    "is_sigma_regular_fooling_set",
    "is_z_balanced",
    "khrapchenko_kw_depth_lower_bound",
    "kw_parity_protocol",
    "las_vegas_primorial_pool",
    "max_fooling_set_size",
    "ntm_crossing_sequence_bounds",
    "one_way_cc1_exact",
    "peel_multilective_sets",
    "prime_modulo_fingerprint_analysis",
    "rank_gf2",
    "rank_lower_bound_bits",
    "rank_q",
    "sieve_primes_up_to",
    "two_way_to_one_way_bound",
    "uniform_dfa_and_nfa_bounds",
    "z_s_poly_separator_cut",
]
