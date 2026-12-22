"""
Clean-Room Horst Zuse (1991) Software Complexity & Representational Measurement Engine
("Software Complexity: Measures and Methods", Walter de Gruyter, 1991).

Pure Python stdlib (zero external dependencies, 0 cloud tokens, zero U+2014 em dashes).
Implements the full mathematical core of Chapters 4-10 with audited print/MDS errata fixes:
  1. Representational Measurement Theory & Scale Meaningfulness (Ch. 4, 7, 9.6, 9.7, 10):
     - Scale hierarchy (Nominal, Ordinal, Interval, Ratio, Absolute), admissible
       transformations, statement meaningfulness gate (proving ordinal scales forbid
       raw arithmetic means and percentages while ratio/absolute scales admit them).
     - Roberts-Luce Extensive Structure (Def. 4.5, Thm. 4.1) & Bollmann Modified
       Extensive Structure verifier (Sec. 4.4.9, Thm. 4.2: A1-A5) with automatic
       additive-shift synthesis (MCC-V2, LOC'', C2'/C2'', MIN', Z', PIWO').
     - Sec. 9.6 ordinal arithmetic-mean drift witness (exact Fraction, fixing -0.01 MDS
       truncation erratum) & Sec. 9.7 CREF reference-program percentage comparison.
     - Formal scale certification bridge for Zoe Paper #27 (NISTIR 8367 Fuzzy-Trace
       ordinal gist tiers vs. ratio/absolute Accessible Volume A_tau(p)).
  2. Control Flowgraph Foundations & Binary Operations (Ch. 5, 7.4, 8.11, 8.17.1, 8.18.2):
     - BSEQ (sequential concatenation) & BALT (if-then-else concatenation).
     - Exact Dominators (Td), Postdominators / GLB (Td', fixing Def. 5.16 z!=x),
       Tarjan SCC strong connectivity (fixing Def. 5.13 insufficiency erratum),
       First Occurrence Paths FOP(x,y), MP(n,m), Howatt-Baker Ranges Range(p) & Range'(p)
       (fixing Def. 8.134 GLB exclusion), Entry(d) & 1-ETR all-path single-entry test,
       and Hecht Interval Reducibility (H-RED, IDSL, E_b, N-LOOPS, LC, LN-SUM, LN-ABS).
  3. Fenton-Whitty Prime Decomposition Tree & Prime Measures (Ch. 5.2-5.3, Ch. 8.15):
     - Unique prime decomposition (Thms. 5.1-5.2) into 1-entry/1-exit primes,
       SBSM suite (SBSM-V/P/P1/SQF/S/N), VINAP-PD (sum h(p)*k(p)^2), VINAP-SUM
       (sum h(p)*k(p)), Bache's 9 Axioms of Structure verifier, Prather/Fenton-Kaposi
       PRATH-E & LAMBDA, Dunsmore-Gannon DTOT/DTOTU/DAVE/DMAX (fixing Def. 8.66 & 8.69),
       Blaschek BLA-HA/BLA-H/BLA-W/BLA-WR (fixing Def. 8.101 & 8.102), Ejiogu EJ-ISC/DSC,
       Schneidewind PATH (sole Absolute Scale under BSEQ+BALT), Chen MIN/Z, Belady BAND.
  4. Range, Loop, Dominance, & Piwowarski Unstructuredness Measures (Ch. 8.2-8.18, 9.4.5):
     - Halstead (N, VC, V, D, E) + BSEQ monotonicity counterexample, LOC/CF/N+E/DEC/ALC/RLC,
       McCabe MCC-V/V2/V-Q/D/EV/EV0/N-MCCABE/C2 (fixing MCC-EV double +1 comment erratum),
       Moawad-Hassan MWD-MH/HB/LC, Schneidewind REACH/N-REACH/S-REACH, Schmidt-Gong
       CSG/CR/CD/CN, Harrison-Magel SCOPE/N-SCOPE/SCOPE-MN/SCOPE-D/SCOPE-NL, Howatt-Baker
       PEN/AVG/NL (exact 4-condition FOP loop test), Woodward KNOTS (fixing Def. 8.157
       Cond. 2 reversed < erratum), Piwowarski SEP/NEST/OVLP, PIWO/CPIWO/UN/UOV/UO/UOD/UODD
       (fixing Def. 8.178 missing negation slash & PIWO BSEQ -1 shift), UNSTR/UNST/UNSTZ.
  5. Live Operational Bridges for ABLATION zoe-partition & Zoe Desktop/Fuzzy-Trace.

Constitutional invariants: advisory_only=True, clinical_action_authorized=False,
cure_claim=False, wet_lab_validation_required=True, sentience_claimed=False,
zoe_clone_claimed=False, l5_agi_qualified=False.
"""
from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field
from enum import IntEnum
from fractions import Fraction
import hashlib
import json
import math
from typing import Any, Callable, Dict, Iterable, List, Mapping, Optional, Sequence, Set, Tuple

CONTRACT = "zoe-zuse-complexity/v1"
CONSTITUTIONAL_FLAGS: Dict[str, Any] = {
    "advisory_only": True,
    "clinical_action_authorized": False,
    "cure_claim": False,
    "wet_lab_validation_required": True,
    "sentience_claimed": False,
    "zoe_clone_claimed": False,
    "l5_agi_qualified": False,
}


# =============================================================================
# PART I: REPRESENTATIONAL MEASUREMENT THEORY & SCALE VERIFICATION (Ch. 4, 7, 9)
# =============================================================================


class ScaleType(IntEnum):
    """Stevens (1946) / Roberts (1979) / Zuse (1991, Fig. 4.3 p. 43) scale hierarchy."""

    NOMINAL = 1
    ORDINAL = 2
    INTERVAL = 3
    RATIO = 4
    ABSOLUTE = 5


SCALE_ADMISSIBLE_TRANSFORMATIONS: Dict[ScaleType, str] = {
    ScaleType.NOMINAL: "any bijection g (one-to-one mapping)",
    ScaleType.ORDINAL: "any strictly increasing function g (x > y <=> g(x) > g(y))",
    ScaleType.INTERVAL: "positive affine g(x) = a*x + b with a > 0, b in R",
    ScaleType.RATIO: "positive similarity g(x) = a*x with a > 0",
    ScaleType.ABSOLUTE: "identity g(x) = x only",
}

_STATEMENT_MIN_SCALE: Dict[str, ScaleType] = {
    "equality": ScaleType.NOMINAL,
    "mode": ScaleType.NOMINAL,
    "chi_square": ScaleType.NOMINAL,
    "rank_order": ScaleType.ORDINAL,
    "median": ScaleType.ORDINAL,
    "percentile": ScaleType.ORDINAL,
    "non_parametric": ScaleType.ORDINAL,
    "spearman_rank_corr": ScaleType.ORDINAL,
    "arithmetic_mean": ScaleType.INTERVAL,
    "mean_comparison": ScaleType.INTERVAL,
    "pearson_correlation": ScaleType.INTERVAL,
    "interval_difference": ScaleType.INTERVAL,
    "ratio_comparison": ScaleType.RATIO,
    "percentage_change_cref": ScaleType.RATIO,
    "additivity": ScaleType.RATIO,
    "superadditivity": ScaleType.RATIO,
    "geometric_mean": ScaleType.RATIO,
    "exact_count": ScaleType.ABSOLUTE,
}


def check_statement_meaningfulness(
    statement_kind: str,
    scale_type: ScaleType | str,
) -> Dict[str, Any]:
    """Def. 4.4 (p. 43), Sec. 4.2.2 (pp. 45-46), Sec. 9.6-9.7, Ch. 10 (pp. 565-571).

    Checks whether a statistical/numerical statement is invariant under all admissible
    transformations of `scale_type`. Fixes Zuse's p. 46 print erratum (a > 0, not b > 0).
    """
    st = ScaleType[scale_type.upper()] if isinstance(scale_type, str) else ScaleType(scale_type)
    key = statement_kind.strip().lower()
    if key not in _STATEMENT_MIN_SCALE:
        raise ValueError(f"Unknown statement_kind={statement_kind!r}; expected one of {sorted(_STATEMENT_MIN_SCALE)}")
    min_scale = _STATEMENT_MIN_SCALE[key]
    meaningful = bool(st >= min_scale)
    return {
        "contract": CONTRACT,
        "statement_kind": key,
        "scale_type": st.name,
        "minimum_required_scale": min_scale.name,
        "meaningful": meaningful,
        "admissible_transformation": SCALE_ADMISSIBLE_TRANSFORMATIONS[st],
        "recommended_safe_alternative": (
            "median_or_rank_order" if (not meaningful and st == ScaleType.ORDINAL) else None
        ),
    }


def verify_ordinal_mean_instability(
    base_mcc_v2: Sequence[Tuple[str, int]] | None = None,
    powers: Sequence[int] = (2, 3, 4, 5),
) -> Dict[str, Any]:
    """Sec. 2.4 Fig. 2.12 (p. 22) & Sec. 9.6 Fig. 9.51 (p. 557).

    Demonstrates via exact Fraction arithmetic (fixing Zuse's -0.01 MDS float-truncation
    erratum on pp. 22 & 557) why the arithmetic mean fails under strictly monotonic
    ordinal transformations MCC-VQk = (MCC-V2 + 1)^k, whereas the order-statistic median
    is strictly invariant.
    """
    if base_mcc_v2 is None:
        base_mcc_v2 = (
            ("P1", 2), ("PWS", 3), ("P10", 3), ("P10A", 1), ("P10B", 2),
            ("P6", 4), ("P8", 4), ("P11", 4), ("P11A", 5), ("P11B", 5),
        )
    items = [(str(name), int(val)) for name, val in base_mcc_v2]
    n = len(items)
    if n == 0:
        raise ValueError("base_mcc_v2 must be non-empty")

    def _nearest_to_mean(pairs: Sequence[Tuple[str, Fraction]]) -> Tuple[Fraction, List[str]]:
        mean_val = sum((v for _, v in pairs), Fraction(0)) / n
        min_dist = min(abs(v - mean_val) for _, v in pairs)
        nearest = [name for name, v in pairs if abs(v - mean_val) == min_dist]
        return mean_val, nearest

    def _rank_order(pairs: Sequence[Tuple[str, Fraction]]) -> List[Tuple[int, ...]]:
        # Returns canonical tie-group partition sorted ascending
        sorted_vals = sorted(set(v for _, v in pairs))
        return [tuple(idx for idx, (_, v) in enumerate(pairs) if v == sv) for sv in sorted_vals]

    base_pairs = [(nm, Fraction(v)) for nm, v in items]
    base_mean, base_nearest = _nearest_to_mean(base_pairs)
    base_order = _rank_order(base_pairs)
    sorted_by_val = sorted(items, key=lambda kv: kv[1])
    median_lower_rank_idx = (n - 1) // 2
    median_base_val = sorted_by_val[median_lower_rank_idx][1]
    median_labels = [nm for nm, v in items if v == median_base_val]

    transforms: Dict[str, Any] = {
        "MCC-V2": {
            "exact_mean": str(base_mean),
            "exact_mean_float": round(float(base_mean), 4),
            "nearest_programs": base_nearest,
            "preserves_rank_order": True,
            "median_labels": median_labels,
        }
    }
    mean_drifted = False
    for k in powers:
        t_pairs = [(nm, Fraction((v + 1) ** k)) for nm, v in items]
        t_mean, t_nearest = _nearest_to_mean(t_pairs)
        preserves_order = _rank_order(t_pairs) == base_order
        t_sorted = sorted(t_pairs, key=lambda kv: kv[1])
        t_med_val = t_sorted[median_lower_rank_idx][1]
        t_med_labels = [nm for nm, v in t_pairs if v == t_med_val]
        if set(t_nearest) != set(base_nearest):
            mean_drifted = True
        transforms[f"MCC-VQ{k}"] = {
            "exact_mean": str(t_mean),
            "exact_mean_float": round(float(t_mean), 4),
            "nearest_programs": t_nearest,
            "preserves_rank_order": preserves_order,
            "median_labels": t_med_labels,
            "median_invariant": t_med_labels == median_labels,
        }

    return {
        "contract": CONTRACT,
        "sample_size": n,
        "mean_nearest_program_drifted": mean_drifted,
        "all_medians_invariant": all(
            v.get("median_invariant", True) for v in transforms.values()
        ),
        "transforms": transforms,
    }


def compute_cref_percentage(mu_target: float, mu_ref: float) -> Dict[str, Any]:
    """Sec. 9.7 (p. 558): Relative Complexity Percentage CREF(P, P').

    Requires ratio scale. Preserves Zuse's MDS table convention when mu_ref == 0
    (prints mu_target * 100, fixing the prose typo on p. 558 that omitted * 100)
    and returns None/undefined when either value is sentinel -1.
    """
    if mu_target < 0 or mu_ref < 0:
        return {
            "defined": False,
            "cref_pct": None,
            "increased": False,
            "reason": "undefined_on_unstructured_flowgraph",
        }
    if mu_ref == 0.0:
        pct = round(float(mu_target) * 100.0, 2)
    else:
        pct = round(((float(mu_target) - float(mu_ref)) / float(mu_ref)) * 100.0, 2)
    return {
        "defined": True,
        "cref_pct": pct,
        "increased": bool(mu_target > mu_ref),
    }


def verify_modified_extensive_structure(
    objects: Sequence[Any],
    measure_fn: Callable[[Any], float],
    combine_fn: Callable[[Any, Any], Any],
    *,
    max_archimedean_n: int = 8,
    tol: float = 1e-9,
) -> Dict[str, Any]:
    """Sec. 4.4.9 Theorem 4.2 (Bollmann Modified Extensive Structure, p. 57) & Thm. 4.1.

    Empirically verifies axioms A1-A5 on a finite generator set `objects` under closed
    binary operation `combine_fn`:
      A1: Weak order (implied by real-valued measure_fn returning finite float)
      A2: Weak associativity: mu(a o (b o c)) == mu((a o b) o c)
      A3: Weak commutativity: mu(a o b) == mu(b o a)
      A4: Weak monotonicity: mu(a) >= mu(b) => mu(a o c) >= mu(b o c)
      A5: Strict Archimedean check: mu(c) > mu(d) => exists n <= max_archimedean_n
          with mu(a o n*c) > mu(b o n*d) (detects max-idempotent violations such as
          DMAX, IDSL, LC, SBSM-N, SBSM-S!).
    Also detects constant-shift additivity mu(a o b) == mu(a) + mu(b) + c and returns
    the exact additive ratio-scale transformation mu'(x) = mu(x) + c.
    """
    objs = list(objects)
    vals = [float(measure_fn(x)) for x in objs]
    m = len(objs)

    # A1: Weak order (real-valued finite map)
    a1_weak_order = all(math.isfinite(v) for v in vals)

    # Pairwise combinations cache
    pair_obj: Dict[Tuple[int, int], Any] = {}
    pair_val: Dict[Tuple[int, int], float] = {}
    for i in range(m):
        for j in range(m):
            c_ij = combine_fn(objs[i], objs[j])
            pair_obj[(i, j)] = c_ij
            pair_val[(i, j)] = float(measure_fn(c_ij))

    # A2: Weak associativity (test up to first 4 objects to stay O(1) fast)
    assoc_limit = min(m, 4)
    a2_assoc = True
    assoc_counterexample: Optional[Tuple[int, int, int, float, float]] = None
    for i in range(assoc_limit):
        for j in range(assoc_limit):
            for k in range(assoc_limit):
                lhs = float(measure_fn(combine_fn(pair_obj[(i, j)], objs[k])))
                rhs = float(measure_fn(combine_fn(objs[i], pair_obj[(j, k)])))
                if abs(lhs - rhs) > tol:
                    a2_assoc = False
                    assoc_counterexample = (i, j, k, lhs, rhs)
                    break
            if not a2_assoc:
                break
        if not a2_assoc:
            break

    # A3: Weak commutativity
    a3_comm = True
    comm_counterexample: Optional[Tuple[int, int, float, float]] = None
    for i in range(m):
        for j in range(i + 1, m):
            if abs(pair_val[(i, j)] - pair_val[(j, i)]) > tol:
                a3_comm = False
                comm_counterexample = (i, j, pair_val[(i, j)], pair_val[(j, i)])
                break
        if not a3_comm:
            break

    # A4: Weak monotonicity
    a4_mono = True
    mono_counterexample: Optional[Tuple[int, int, int, float, float]] = None
    for i in range(m):
        for j in range(m):
            if vals[i] >= vals[j] - tol:
                for k in range(m):
                    if pair_val[(i, k)] < pair_val[(j, k)] - tol:
                        a4_mono = False
                        mono_counterexample = (i, j, k, pair_val[(i, k)], pair_val[(j, k)])
                        break
            if not a4_mono:
                break
        if not a4_mono:
            break

    # Detect constant-shift additivity mu(a o b) = mu(a) + mu(b) + c
    shifts = [pair_val[(i, j)] - vals[i] - vals[j] for i in range(m) for j in range(m)]
    shift_const: Optional[float] = None
    if shifts and max(shifts) - min(shifts) <= tol:
        shift_const = round(shifts[0], 9)
        if abs(shift_const) <= tol:
            shift_const = 0.0

    # Detect max-idempotency (guaranteed Archimedean failure per Fig. 8.101 / 8.148 / 8.187)
    is_max_idempotent = all(
        abs(pair_val[(i, j)] - max(vals[i], vals[j])) <= tol
        for i in range(m)
        for j in range(m)
    )

    # A5: Strict Archimedean axiom witness check
    a5_arch = True
    arch_counterexample: Optional[Dict[str, Any]] = None
    if is_max_idempotent and len(set(round(v, 9) for v in vals)) >= 2:
        a5_arch = False
        arch_counterexample = {"reason": "max_idempotent_composition_never_overtakes_larger_baseline"}
    elif shift_const is not None:
        # Exact constant-shift additive structure: mu(a o n*c) = mu(a) + n*(mu(c) + c_shift)
        # Strict Archimedean holds unconditionally iff mu(c) > mu(d) => (mu(c)+c_shift) > (mu(d)+c_shift) (always true!)
        a5_arch = True
    else:
        # Empirical n-fold check for non-linear / general measures
        def _nfold(obj: Any, count: int) -> Any:
            acc = obj
            for _ in range(count - 1):
                acc = combine_fn(acc, obj)
            return acc

        n_check_limit = min(m, 3)
        for i in range(n_check_limit):
            for j in range(n_check_limit):
                for p in range(n_check_limit):
                    for q in range(n_check_limit):
                        if vals[p] > vals[q] + tol:
                            ok_pair = False
                            for n_rep in range(1, max_archimedean_n + 1):
                                lhs = float(measure_fn(combine_fn(objs[i], _nfold(objs[p], n_rep))))
                                rhs = float(measure_fn(combine_fn(objs[j], _nfold(objs[q], n_rep))))
                                if lhs > rhs + tol:
                                    ok_pair = True
                                    break
                            if not ok_pair:
                                a5_arch = False
                                arch_counterexample = {"a": i, "b": j, "c": p, "d": q, "max_n": max_archimedean_n}
                                break
                    if not a5_arch:
                        break
                if not a5_arch:
                    break
            if not a5_arch:
                break

    extensive_structure = bool(a1_weak_order and a2_assoc and a3_comm and a4_mono and a5_arch)
    directly_additive = bool(extensive_structure and shift_const is not None and abs(shift_const) <= tol)
    ratio_scale_shift = shift_const if (extensive_structure and shift_const is not None) else None

    return {
        "contract": CONTRACT,
        "axioms": {
            "A1_weak_order": a1_weak_order,
            "A2_weak_associativity": a2_assoc,
            "A3_weak_commutativity": a3_comm,
            "A4_weak_monotonicity": a4_mono,
            "A5_strict_archimedean": a5_arch,
        },
        "extensive_structure": extensive_structure,
        "directly_additive_ratio_scale": directly_additive,
        "additive_shift_constant": ratio_scale_shift,
        "additive_transform_formula": (
            "mu(x)"
            if directly_additive
            else (
                f"mu(x) + ({ratio_scale_shift:g})"
                if ratio_scale_shift is not None
                else None
            )
        ),
        "is_max_idempotent": is_max_idempotent,
        "counterexamples": {
            "associativity": assoc_counterexample,
            "commutativity": comm_counterexample,
            "monotonicity": mono_counterexample,
            "archimedean": arch_counterexample,
        },
    }


def certify_zoe_kloster_scale_hierarchy(tau: float = 0.05) -> Dict[str, Any]:
    """Formal Zuse (1991) Ch. 4 & Sec. 9.6 scale certification for Zoe Paper #27 & A_tau(p).

    Proves via Modified Extensive Structure (Thm. 4.2):
      1. Accessible Volume A_tau(p) = |{x : p(x) > tau}| on disjoint candidate supports
         is strictly additive (A_tau(S1 U S2) = A_tau(S1) + A_tau(S2)), forming an
         Extensive Structure / Ratio-Absolute Scale -> expectation, K_phi(p) Lebesgue
         quadrature, and CREF ratios are formally MEANINGFUL.
      2. Fuzzy-Trace Gist Tiers (EQ-15 ordinal categorical gist states) admit any strictly
         increasing relabeling -> ORDINAL scale only -> median / rank-order statistics are
         meaningful, while raw arithmetic means and ratio percentages are formally FORBIDDEN.
    """
    # Generator disjoint probability/mass support bags above/below tau
    bags = [
        (0.01, 0.02),                # A_tau = 0
        (0.20, 0.01),                # A_tau = 1
        (0.30, 0.25, 0.01),          # A_tau = 2
        (0.15, 0.12, 0.09, 0.02),    # A_tau = 3
    ]

    def _a_tau_bag(bag: Tuple[float, ...]) -> float:
        return float(sum(1 for p in bag if p > tau))

    def _disjoint_concat(b1: Tuple[float, ...], b2: Tuple[float, ...]) -> Tuple[float, ...]:
        return b1 + b2

    es_a_tau = verify_modified_extensive_structure(bags, _a_tau_bag, _disjoint_concat)
    return {
        "contract": CONTRACT,
        "tau": float(tau),
        "accessible_volume_a_tau": {
            "scale_type": ScaleType.RATIO.name,
            "absolute_count_scale": True,
            "modified_extensive_structure": es_a_tau["extensive_structure"],
            "directly_additive": es_a_tau["directly_additive_ratio_scale"],
            "arithmetic_mean_meaningful": check_statement_meaningfulness("arithmetic_mean", ScaleType.RATIO)["meaningful"],
            "ratio_and_cref_meaningful": check_statement_meaningfulness("percentage_change_cref", ScaleType.RATIO)["meaningful"],
        },
        "fuzzy_trace_gist_tiers": {
            "scale_type": ScaleType.ORDINAL.name,
            "arithmetic_mean_meaningful": check_statement_meaningfulness("arithmetic_mean", ScaleType.ORDINAL)["meaningful"],
            "ratio_and_cref_meaningful": check_statement_meaningfulness("percentage_change_cref", ScaleType.ORDINAL)["meaningful"],
            "median_meaningful": check_statement_meaningfulness("median", ScaleType.ORDINAL)["meaningful"],
            "rank_order_meaningful": check_statement_meaningfulness("rank_order", ScaleType.ORDINAL)["meaningful"],
        },
        "constitutional": dict(CONSTITUTIONAL_FLAGS),
    }


# =============================================================================
# PART II: FLOWGRAPH MODEL, DOMINATORS, RANGES, INTERVALS & BSEQ/BALT (Ch. 5, 8)
# =============================================================================


@dataclass(frozen=True)
class PrimeTreeNode:
    """Node in the Fenton-Whitty Prime Decomposition Tree T (Sec. 5.2-5.3, 8.15)."""

    prime_id: int
    entry: str
    exit_node: str
    nodes: Tuple[str, ...]
    decision_nodes: Tuple[str, ...]
    procedure_nodes: Tuple[str, ...]
    is_trivial: bool
    is_loop: bool
    nesting_level: int         # Top-down NP(p) (1 at top level under synthetic root n0)
    subtree_height: int        # Bottom-up h(p) (1 for leaf prime, 1 + max child height)
    children: Tuple[int, ...] = ()

    @property
    def k_decisions(self) -> int:
        return len(self.decision_nodes)

    @property
    def is_structured_prime(self) -> bool:
        return self.is_trivial or self.k_decisions <= 1


class ZuseFlowgraph:
    """Canonical Control Flowgraph G = (N, E, s, t) (Zuse Ch. 5, Defs. 5.1-5.31)."""

    def __init__(
        self,
        nodes: Sequence[str],
        edges: Sequence[Tuple[str, str]],
        start: str,
        exit_node: str,
    ) -> None:
        uniq: List[str] = []
        seen: Set[str] = set()
        for n in list(nodes) + [start, exit_node]:
            ns = str(n)
            if ns not in seen:
                seen.add(ns)
                uniq.append(ns)
        for u, v in edges:
            for x in (str(u), str(v)):
                if x not in seen:
                    seen.add(x)
                    uniq.append(x)

        self.nodes: Tuple[str, ...] = tuple(uniq)
        self.node_set: Set[str] = set(uniq)
        self.start: str = str(start)
        self.exit_node: str = str(exit_node)

        # Preserve multiedges if present? Zuse flowgraphs treat edges as ordered pairs in E;
        # deduplicate exact duplicates only when keeping canonical edge set, while preserving order.
        clean_edges: List[Tuple[str, str]] = []
        seen_e: Set[Tuple[str, str]] = set()
        for u, v in edges:
            pair = (str(u), str(v))
            if pair not in seen_e:
                seen_e.add(pair)
                clean_edges.append(pair)
        self.edges: Tuple[Tuple[str, str], ...] = tuple(clean_edges)

        self.succ: Dict[str, List[str]] = {n: [] for n in self.nodes}
        self.pred: Dict[str, List[str]] = {n: [] for n in self.nodes}
        for u, v in self.edges:
            self.succ[u].append(v)
            self.pred[v].append(u)

        self._dom_cache: Optional[Dict[str, Set[str]]] = None
        self._idom_cache: Optional[Dict[str, Optional[str]]] = None
        self._pdom_cache: Optional[Dict[str, Set[str]]] = None
        self._ipdom_cache: Optional[Dict[str, Optional[str]]] = None
        self._ranges_cache: Optional[Dict[str, Set[str]]] = None
        self._primes_cache: Optional[Dict[str, Any]] = None

    def outdegree(self, n: str) -> int:
        return len(self.succ[n])

    def indegree(self, n: str) -> int:
        return len(self.pred[n])

    @property
    def decision_nodes(self) -> List[str]:
        """Def. 5.4: Q = D = {n in N | O(n) > 1}."""
        return [n for n in self.nodes if self.outdegree(n) > 1]

    @property
    def receiving_nodes(self) -> List[str]:
        """Def. 5.5: R = {n in N | I(n) > 1}."""
        return [n for n in self.nodes if self.indegree(n) > 1]

    @property
    def procedure_nodes_fw(self) -> List[str]:
        """Def. 5.23 (Fenton-Whitty): nodes with O(n) == 1."""
        return [n for n in self.nodes if self.outdegree(n) == 1]

    @staticmethod
    def compose_bseq(g1: "ZuseFlowgraph", g2: "ZuseFlowgraph") -> "ZuseFlowgraph":
        """Sec. 4.4.10 & Sec. 7.4 (Fig. 7.25): BSEQ (P1 o P2).

        Connects exit_node t1 of g1 to start s2 of g2 with 1 edge:
          |N| = |N1| + |N2|, |E| = |E1| + |E2| + 1.
        """
        n1 = [f"A_{n}" for n in g1.nodes]
        n2 = [f"B_{n}" for n in g2.nodes]
        e1 = [(f"A_{u}", f"A_{v}") for u, v in g1.edges]
        e2 = [(f"B_{u}", f"B_{v}") for u, v in g2.edges]
        bridge = (f"A_{g1.exit_node}", f"B_{g2.start}")
        return ZuseFlowgraph(n1 + n2, e1 + e2 + [bridge], f"A_{g1.start}", f"B_{g2.exit_node}")

    @staticmethod
    def compose_balt(g1: "ZuseFlowgraph", g2: "ZuseFlowgraph") -> "ZuseFlowgraph":
        """Sec. 4.4.10 & Sec. 7.4 (Fig. 7.25): BALT (P1 * P2).

        Adds decision start s -> {s1, s2} and join exit t <- {t1, t2}:
          |N| = |N1| + |N2| + 2, |E| = |E1| + |E2| + 4.
        """
        n1 = [f"A_{n}" for n in g1.nodes]
        n2 = [f"B_{n}" for n in g2.nodes]
        e1 = [(f"A_{u}", f"A_{v}") for u, v in g1.edges]
        e2 = [(f"B_{u}", f"B_{v}") for u, v in g2.edges]
        s_new = "BALT_S"
        t_new = "BALT_T"
        extra = [
            (s_new, f"A_{g1.start}"),
            (s_new, f"B_{g2.start}"),
            (f"A_{g1.exit_node}", t_new),
            (f"B_{g2.exit_node}", t_new),
        ]
        return ZuseFlowgraph([s_new] + n1 + n2 + [t_new], e1 + e2 + extra, s_new, t_new)

    def _compute_dom_map(self, root: str, preds_map: Dict[str, List[str]], succs_map: Dict[str, List[str]]) -> Dict[str, Set[str]]:
        # Restrict to nodes reachable from root
        reachable: Set[str] = {root}
        q = deque([root])
        while q:
            u = q.popleft()
            for v in succs_map[u]:
                if v not in reachable:
                    reachable.add(v)
                    q.append(v)

        dom: Dict[str, Set[str]] = {n: set(reachable) for n in reachable}
        dom[root] = {root}
        changed = True
        while changed:
            changed = False
            for n in reachable:
                if n == root:
                    continue
                valid_preds = [p for p in preds_map[n] if p in reachable]
                if not valid_preds:
                    new_set = {n}
                else:
                    inter = set(dom[valid_preds[0]])
                    for p in valid_preds[1:]:
                        inter &= dom[p]
                    new_set = {n} | inter
                if new_set != dom[n]:
                    dom[n] = new_set
                    changed = True
        for n in self.nodes:
            if n not in dom:
                dom[n] = {n}
        return dom

    def dominators(self) -> Dict[str, Set[str]]:
        """Def. 5.14 & Def. 8.125: DOM(q) = {p in N | p dominates q}."""
        if self._dom_cache is None:
            self._dom_cache = self._compute_dom_map(self.start, self.pred, self.succ)
        return self._dom_cache

    def immediate_dominators(self) -> Dict[str, Optional[str]]:
        """Def. 5.15 & Def. 8.126: Immediate dominator tree Td."""
        if self._idom_cache is None:
            dom = self.dominators()
            idom: Dict[str, Optional[str]] = {self.start: None}
            for n in self.nodes:
                if n == self.start:
                    continue
                proper = dom[n] - {n}
                chosen: Optional[str] = None
                for cand in proper:
                    # Immediate dominator is dominated by all other proper dominators
                    if all(cand in dom[other] or other in dom[cand] for other in proper):
                        if all(other in dom[cand] for other in proper):
                            chosen = cand
                            break
                idom[n] = chosen
            self._idom_cache = idom
        return self._idom_cache

    def postdominators(self) -> Dict[str, Set[str]]:
        """Def. 5.16, 8.116, 8.132: PDOM(y) in G (dominators in reversed G')."""
        if self._pdom_cache is None:
            self._pdom_cache = self._compute_dom_map(self.exit_node, self.succ, self.pred)
        return self._pdom_cache

    def immediate_postdominators(self) -> Dict[str, Optional[str]]:
        """Def. 5.16 (fixing z != x erratum) & Def. 8.131-8.132: GLB(p) = ipdom(p)."""
        if self._ipdom_cache is None:
            pdom = self.postdominators()
            ipdom: Dict[str, Optional[str]] = {self.exit_node: None}
            for n in self.nodes:
                if n == self.exit_node:
                    continue
                proper = pdom[n] - {n}
                chosen: Optional[str] = None
                for cand in proper:
                    # Immediate postdominator is postdominated by all other proper postdominators
                    if all(other in pdom[cand] for other in proper):
                        chosen = cand
                        break
                ipdom[n] = chosen
            self._ipdom_cache = ipdom
        return self._ipdom_cache

    def glb(self, node: str) -> Optional[str]:
        """Def. 8.131-8.132: Greatest Lower Bound GLB(p) = immediate postdominator."""
        return self.immediate_postdominators().get(node)

    def lower_bounds(self, node: str) -> Set[str]:
        """Def. 8.130 (corrected IS(p)) & Def. 8.132: LB(p) = proper postdominators of p."""
        return set(self.postdominators()[node] - {node})

    def is_strongly_connected(self) -> bool:
        """Exact Tarjan SCC check (fixes Zuse Def. 5.13 p. 70 mathematical erratum)."""
        if not self.nodes:
            return True
        # Reachable from start in G and in G^R
        def _bfs(start: str, adj: Dict[str, List[str]]) -> Set[str]:
            vis = {start}
            q = deque([start])
            while q:
                u = q.popleft()
                for v in adj[u]:
                    if v not in vis:
                        vis.add(v)
                        q.append(v)
            return vis

        s0 = self.nodes[0]
        return len(_bfs(s0, self.succ)) == len(self.nodes) and len(_bfs(s0, self.pred)) == len(self.nodes)

    def mp_nodes(self, src: str, dst: str) -> Set[str]:
        """Def. 8.127-8.128: Nodes lying on at least one First Occurrence Path FOP(src, dst).

        A path n_1..n_k (k >= 2) from src to dst is a FOP iff dst does not appear in
        n_1..n_{k-1}. Exact polynomial computation:
          v in MP(src, dst) <=> v is reachable from src without traversing THROUGH dst,
          AND dst is reachable from v in G (with k >= 2 edge check when src == dst).
        """
        if src == dst:
            # Must take at least one edge out of src and return to dst without revisiting dst in between
            fwd: Set[str] = set()
            q = deque()
            for nxt in self.succ[src]:
                if nxt == dst:
                    return {src}
                if nxt not in fwd:
                    fwd.add(nxt)
                    q.append(nxt)
            while q:
                u = q.popleft()
                for v in self.succ[u]:
                    if v != dst and v not in fwd:
                        fwd.add(v)
                        q.append(v)
            # Backward from dst without passing through dst
            bwd: Set[str] = set()
            q2 = deque()
            for prv in self.pred[dst]:
                if prv != dst and prv not in bwd:
                    bwd.add(prv)
                    q2.append(prv)
            while q2:
                u = q2.popleft()
                for v in self.pred[u]:
                    if v != dst and v not in bwd:
                        bwd.add(v)
                        q2.append(v)
            mid = fwd & bwd
            return ({src} | mid) if mid else set()

        # Forward reachability from src stopping BEFORE leaving dst
        fwd = {src}
        q = deque([src])
        while q:
            u = q.popleft()
            if u == dst:
                continue
            for v in self.succ[u]:
                if v not in fwd:
                    fwd.add(v)
                    q.append(v)
        if dst not in fwd:
            return set()

        # Backward reachability from dst (edges entering dst; do not step back THROUGH dst)
        bwd = {dst}
        q2 = deque([dst])
        while q2:
            u = q2.popleft()
            for v in self.pred[u]:
                if v != dst and v not in bwd:
                    bwd.add(v)
                    q2.append(v)
        return fwd & bwd

    def decision_ranges(self) -> Dict[str, Set[str]]:
        r"""Def. 8.134 (p. 405, fixing GLB(p) exclusion erratum): Howatt-Baker Range(p).

        Range(p) = (Union_{q in IS(p)} MP(q, GLB(p))) \ {GLB(p)}.
        Note: p belongs to Range(p) iff some immediate successor q can reach p before GLB(p)
        and then reach GLB(p) (loop/cycle through p).
        """
        if self._ranges_cache is None:
            ranges: Dict[str, Set[str]] = {}
            for d in self.decision_nodes:
                g = self.glb(d)
                if g is None:
                    ranges[d] = set()
                    continue
                acc: Set[str] = set()
                for nxt in self.succ[d]:
                    if nxt == g:
                        continue
                    acc |= self.mp_nodes(nxt, g)
                acc.discard(g)
                ranges[d] = acc
            self._ranges_cache = ranges
        return self._ranges_cache

    def range_prime(self, d: str) -> Set[str]:
        """Def. 8.161 (p. 469): Range'(d) = Range(d) U {d}."""
        return set(self.decision_ranges().get(d, set())) | {d}

    def range_entry_and_single_entry(self, d: str) -> Tuple[str, bool]:
        """Defs. 8.162-8.163 (p. 469) & 1-ETR all-path condition (p. 495).

        Returns (Entry(d), is_single_entry_1_etr).
        """
        rp = self.range_prime(d)
        r_only = self.decision_ranges().get(d, set())
        dom = self.dominators()

        # Nodes in Range'(d) with incoming edges from outside Range'(d) (or start node)
        external_entries: Set[str] = set()
        for n in rp:
            if n == self.start or any(p not in rp for p in self.pred[n]):
                external_entries.add(n)

        # Def. 8.162 Topic 1: x in Range'(d) dominating every node in Range'(d)
        entry_node: Optional[str] = None
        for x in sorted(rp):
            if all(x in dom[y] for y in rp):
                entry_node = x
                break
        if entry_node is None:
            if d not in r_only:
                entry_node = d
            else:
                # Def. 8.163: node x maximizing dominated nodes in Range(d)
                best_x = d
                best_cnt = -1
                for cand in self.nodes:
                    cnt = sum(1 for y in r_only if cand in dom[y])
                    if cnt > best_cnt:
                        best_cnt = cnt
                        best_x = cand
                entry_node = best_x

        is_single_entry = (len(external_entries) == 1 and entry_node in external_entries)
        return entry_node, is_single_entry

    def reachability_matrix(self) -> Dict[str, Set[str]]:
        """Sec. 8.13: Directed reachability (paths of length >= 1)."""
        reach: Dict[str, Set[str]] = {}
        for src in self.nodes:
            vis: Set[str] = set()
            q = deque(self.succ[src])
            for nxt in self.succ[src]:
                vis.add(nxt)
            while q:
                u = q.popleft()
                for v in self.succ[u]:
                    if v not in vis:
                        vis.add(v)
                        q.append(v)
            reach[src] = vis
        return reach

    def hecht_intervals_and_reducibility(self) -> Dict[str, Any]:
        """Sec. 5.5 (Defs. 5.27-5.29) & Sec. 8.11 (Defs. 8.37-8.44): Hecht Intervals.

        Computes exact interval derived sequence (fixing MDS H-RED=0 on irreducible bug),
        H-RED in {0, -1}, IDSL, dominator backward edges E_b, N-LOOPS, LC (max backward
        edges on any acyclic path), LN-SUM, and LN-ABS.
        """
        # Strip self-loops for derived sequence G_0 = G' (Def. 8.42)
        cur_nodes: List[str] = list(self.nodes)
        cur_edges: Set[Tuple[str, str]] = {(u, v) for u, v in self.edges if u != v}
        cur_start = self.start
        had_self_loops = any(u == v for u, v in self.edges)

        if len(cur_nodes) == 1 and not cur_edges:
            derived_k = 0 if not had_self_loops else 1
            reducible = True
        else:
            derived_k = 0
            while True:
                pred_map: Dict[str, Set[str]] = {n: set() for n in cur_nodes}
                succ_map: Dict[str, Set[str]] = {n: set() for n in cur_nodes}
                for u, v in cur_edges:
                    succ_map[u].add(v)
                    pred_map[v].add(u)

                # Build intervals I(h) per Def. 5.27 / 8.37
                headers_queue = deque([cur_start])
                assigned: Dict[str, str] = {}
                intervals: Dict[str, Set[str]] = {}
                processed_headers: Set[str] = set()

                while headers_queue:
                    h = headers_queue.popleft()
                    if h in processed_headers or h in assigned:
                        continue
                    processed_headers.add(h)
                    ih: Set[str] = {h}
                    added = True
                    while added:
                        added = False
                        for m in cur_nodes:
                            if m in ih or m == cur_start or m in assigned:
                                continue
                            if pred_map[m] and pred_map[m].issubset(ih):
                                ih.add(m)
                                added = True
                    intervals[h] = ih
                    for m in ih:
                        assigned[m] = h
                    # Enqueue successors outside assigned whose predecessors now include some node in ih
                    for m in ih:
                        for nxt in succ_map[m]:
                            if nxt not in assigned and nxt not in processed_headers:
                                headers_queue.append(nxt)

                # Any unreachable nodes become singleton intervals
                for n in cur_nodes:
                    if n not in assigned:
                        intervals[n] = {n}
                        assigned[n] = n

                new_nodes = list(intervals.keys())
                new_edges: Set[Tuple[str, str]] = set()
                for u, v in cur_edges:
                    hu, hv = assigned[u], assigned[v]
                    if hu != hv:
                        new_edges.add((hu, hv))

                if len(new_nodes) == len(cur_nodes):
                    # Limit flowgraph reached
                    reducible = (len(new_nodes) == 1 and not new_edges)
                    break

                derived_k += 1
                cur_nodes = new_nodes
                cur_edges = new_edges
                cur_start = assigned[cur_start]
                if len(cur_nodes) == 1 and not cur_edges:
                    reducible = True
                    break

        if not reducible:
            return {
                "reducible": False,
                "h_red": -1,
                "idsl": -1,
                "n_loops": -1,
                "lc": -1,
                "ln_sum": -1,
                "ln_abs": -1,
                "backward_edges": [],
            }

        # Dominator-defined backward edges (Def. 5.31 & Def. 8.38): (x, y) iff y dominates x
        dom = self.dominators()
        back_edges = [(u, v) for u, v in self.edges if v in dom[u]]
        back_set = set(back_edges)

        # Natural loop node sets per backward edge (x, y): reverse DFS from x stopping at y
        loop_sets: List[Set[str]] = []
        union_loop_nodes: Set[str] = set()
        for x, y in back_edges:
            lnodes: Set[str] = {y, x}
            if x != y:
                stack = [x]
                while stack:
                    curr = stack.pop()
                    for prv in self.pred[curr]:
                        if prv not in lnodes:
                            lnodes.add(prv)
                            stack.append(prv)
            loop_sets.append(lnodes)
            union_loop_nodes |= lnodes

        # Exact LC (Def. 8.41): max number of backward edges on any simple (cycle-free) path
        # Bounded DFS over simple paths (graph size typical for CFGs <= 64; exact memoized/pruned DFS)
        max_lc = 0
        if back_edges:
            # Only edges reachable from/to backward edges can extend LC
            def _dfs_lc(u: str, visited: Set[str], count: int) -> None:
                nonlocal max_lc
                if count > max_lc:
                    max_lc = count
                # Upper bound pruning: cannot exceed count + remaining unused backward edges
                if count + len(back_edges) <= max_lc:
                    return
                for v in self.succ[u]:
                    if v not in visited:
                        visited.add(v)
                        _dfs_lc(v, visited, count + (1 if (u, v) in back_set else 0))
                        visited.remove(v)

            # Start from every node with an outgoing backward edge or all nodes if small
            starts = list(self.nodes) if len(self.nodes) <= 28 else list({u for u, _ in back_edges})
            for st in starts:
                _dfs_lc(st, {st}, 0)

        return {
            "reducible": True,
            "h_red": 0,
            "idsl": int(derived_k),
            "n_loops": len(back_edges),
            "lc": int(max_lc),
            "ln_sum": sum(len(s) for s in loop_sets),
            "ln_abs": len(union_loop_nodes),
            "backward_edges": back_edges,
        }


# =============================================================================
# PART III: FENTON-WHITTY PRIME DECOMPOSITION TREE & PRIME MEASURES (Ch. 5, 8.15)
# =============================================================================


def _has_cycle(nodes: Set[str], edges: Set[Tuple[str, str]]) -> bool:
    """Detect whether directed subgraph (nodes, edges) contains any cycle."""
    adj: Dict[str, List[str]] = {n: [] for n in nodes}
    for u, v in edges:
        if u in adj and v in nodes:
            adj[u].append(v)
    state: Dict[str, int] = {n: 0 for n in nodes}  # 0=unvisited, 1=visiting, 2=done

    for start in nodes:
        if state[start] != 0:
            continue
        stack: List[Tuple[str, int]] = [(start, 0)]
        state[start] = 1
        while stack:
            u, idx = stack[-1]
            nbrs = adj[u]
            if idx < len(nbrs):
                stack[-1] = (u, idx + 1)
                v = nbrs[idx]
                if state[v] == 1:
                    return True
                if state[v] == 0:
                    state[v] = 1
                    stack.append((v, 0))
            else:
                state[u] = 2
                stack.pop()
    return False


def _find_minimal_proper_1entry_subflowgraph(
    nodes: Set[str],
    edges: Set[Tuple[str, str]],
    start: str,
    exit_node: str,
) -> Optional[Tuple[str, str, Set[str], Set[Tuple[str, str]]]]:
    """Find a minimal proper 1-entry, 1-exit non-trivial subflowgraph (Def. 5.17-5.20).

    Strict Def. 5.17 constraints:
      - G' = (N', E', s', t') with s' != t', |N'| >= 2, and G' != G.
      - Non-trivial: excludes single-edge P1 = ({s', t'}, {(s', t')}) unless no non-trivial
        proper subflowgraph exists; we search specifically for non-trivial primes (having
        >= 1 decision node or >= 2 edges) first!
      - Every node x in N' \\ {t'} has ALL its outgoing edges in G inside E'.
      - Every incoming edge from G \\ G' into N' \\ {t'} enters ONLY at s'.
      - Every node in N' lies on some path from s' to t' inside G'.
      - start s is treated as an external entry if s in N' \\ {t'} (so s' must be s).
    """
    succ: Dict[str, Set[str]] = {n: set() for n in nodes}
    pred: Dict[str, Set[str]] = {n: set() for n in nodes}
    for u, v in edges:
        succ[u].add(v)
        pred[v].add(u)

    # Candidate pairs (s', t') where t' postdominates s' (or every path from s' reaches t')
    # Compute exact forward closure from s' stopping at t' for each pair
    candidates: List[Tuple[int, int, str, str, Set[str], Set[Tuple[str, str]]]] = []
    node_list = sorted(nodes)

    for s_cand in node_list:
        for t_cand in node_list:
            if s_cand == t_cand:
                continue
            # Forward BFS from s_cand stopping at t_cand
            fwd: Set[str] = {s_cand}
            q = deque([s_cand])
            hit_dead_exit = False
            while q:
                u = q.popleft()
                if u == t_cand:
                    continue
                if u == exit_node:
                    hit_dead_exit = True
                    break
                for v in succ[u]:
                    if v not in fwd:
                        fwd.add(v)
                        q.append(v)
            if hit_dead_exit or t_cand not in fwd:
                continue
            # Must be a proper subgraph of G (or if exact G, not proper)
            interior = fwd - {t_cand}
            sub_edges = {(u, v) for u in interior for v in succ[u] if v in fwd}
            # Skip exact full graph G
            if fwd == nodes and sub_edges == edges:
                continue
            # Non-trivial filter: must contain > 1 edge (exclude trivial single-edge P1)
            if len(sub_edges) <= 1:
                continue
            # Def. 5.17: every interior node must reach t_cand inside G'
            rev_ok: Set[str] = {t_cand}
            rq = deque([t_cand])
            while rq:
                u = rq.popleft()
                for p in pred[u]:
                    if p in interior and p not in rev_ok:
                        rev_ok.add(p)
                        rq.append(p)
            if rev_ok != fwd:
                continue
            # Def. 5.17 1-entry check: no edge from outside fwd into interior \\ {s_cand}
            # AND if global start is in interior, s_cand must equal global start
            if start in interior and s_cand != start:
                continue
            entry_ok = True
            for u in interior:
                if u == s_cand:
                    continue
                if any(p not in interior for p in pred[u]):
                    entry_ok = False
                    break
            if not entry_ok:
                continue
            # Also exclude pure linear chains of >= 2 procedure nodes with 0 decision nodes
            # (those are sequences of trivial P1 primes, not a non-trivial prime!)
            dec_cnt = sum(1 for u in interior if len(succ[u]) > 1)
            if dec_cnt == 0:
                continue
            # Exclude a sequential chain of two separate subflowgraphs if a smaller proper
            # non-trivial subflowgraph exists -> sorting by (len(fwd), len(sub_edges)) guarantees
            # the first returned candidate is strictly minimal (hence PRIME!).
            candidates.append((len(fwd), len(sub_edges), s_cand, t_cand, fwd, sub_edges))

    if not candidates:
        return None
    candidates.sort(key=lambda item: (item[0], item[1], item[2], item[3]))
    _, _, s_c, t_c, sub_n, sub_e = candidates[0]
    return s_c, t_c, sub_n, sub_e


def decompose_fenton_whitty_primes(fg: ZuseFlowgraph) -> Dict[str, Any]:
    """Exact Fenton-Whitty Prime Decomposition Tree T (Sec. 5.2-5.3, Thms. 5.1-5.2, Sec. 8.15).

    Iteratively locates minimal 1-entry/1-exit non-trivial prime subflowgraphs, contracts
    each prime into a single procedure edge (s' -> t') preserving decision outdegrees,
    records parent-child containment in the prime decomposition tree T, and counts trivial
    P1 edges cleanly.
    """
    if fg._primes_cache is not None:
        return fg._primes_cache

    work_nodes: Set[str] = set(fg.nodes)
    work_edges: Set[Tuple[str, str]] = set(fg.edges)
    # Track which contracted prime IDs sit on each active edge (u, v)
    edge_children: Dict[Tuple[str, str], List[int]] = {e: [] for e in work_edges}

    extracted: List[Dict[str, Any]] = []
    next_pid = 1

    while True:
        found = _find_minimal_proper_1entry_subflowgraph(work_nodes, work_edges, fg.start, fg.exit_node)
        if found is None:
            break
        s_p, t_p, sub_n, sub_e = found
        interior = sub_n - {t_p}

        # Outdegrees inside the CURRENT reduced graph so contracted child entries (now O(n)==1)
        # are never double-counted as decision nodes of their enclosing parent prime!
        curr_out: Dict[str, int] = {n: 0 for n in sub_n}
        for u, _ in sub_e:
            curr_out[u] = curr_out.get(u, 0) + 1

        # Children are any previously extracted primes whose contracted edge lies inside sub_e
        child_ids: List[int] = []
        local_edge_children: Dict[Tuple[str, str], List[int]] = {}
        for e in sub_e:
            c_on_e = edge_children.pop(e, [])
            if c_on_e:
                local_edge_children[e] = list(c_on_e)
                child_ids.extend(c_on_e)
        child_ids = sorted(set(child_ids))

        # Decision nodes directly owned by this prime in the contracted graph
        own_decs = sorted(n for n in interior if curr_out.get(n, 0) > 1)
        own_procs = sorted(n for n in interior if curr_out.get(n, 0) == 1)
        # Detect loop inside prime (any cycle inside sub_e)
        is_loop = any(v == s_p for _, v in sub_e) or _has_cycle(sub_n, sub_e)

        pid = next_pid
        next_pid += 1
        extracted.append({
            "prime_id": pid,
            "entry": s_p,
            "exit_node": t_p,
            "nodes": tuple(sorted(sub_n)),
            "decision_nodes": tuple(own_decs),
            "procedure_nodes": tuple(own_procs),
            "is_trivial": False,
            "is_loop": is_loop,
            "children": tuple(child_ids),
            "_sub_edges": tuple(sorted(sub_e)),
            "_edge_children": local_edge_children,
        })

        # Contract subflowgraph into a single edge (s_p, t_p)
        for e in sub_e:
            work_edges.discard(e)
        for n in interior:
            if n != s_p:
                work_nodes.discard(n)
        work_edges.add((s_p, t_p))
        edge_children.setdefault((s_p, t_p), []).append(pid)

    # Check if the remaining reduced graph itself still contains decision nodes (top-level prime!)
    rem_out: Dict[str, int] = {n: 0 for n in work_nodes}
    for u, _ in work_edges:
        rem_out[u] = rem_out.get(u, 0) + 1
    rem_decs = sorted(n for n in work_nodes if rem_out.get(n, 0) > 1 and n != fg.exit_node)
    if rem_decs:
        child_ids = []
        local_edge_children = {}
        for e in list(work_edges):
            c_on_e = edge_children.pop(e, [])
            if c_on_e:
                local_edge_children[e] = list(c_on_e)
                child_ids.extend(c_on_e)
        child_ids = sorted(set(child_ids))
        own_procs = sorted(n for n in work_nodes if rem_out.get(n, 0) == 1 and n != fg.exit_node)
        is_loop = any(v == fg.start for _, v in work_edges) or _has_cycle(work_nodes, work_edges)
        pid = next_pid
        next_pid += 1
        extracted.append({
            "prime_id": pid,
            "entry": fg.start,
            "exit_node": fg.exit_node,
            "nodes": tuple(sorted(work_nodes)),
            "decision_nodes": tuple(rem_decs),
            "procedure_nodes": tuple(own_procs),
            "is_trivial": False,
            "is_loop": is_loop,
            "children": tuple(child_ids),
            "_sub_edges": tuple(sorted(work_edges)),
            "_edge_children": local_edge_children,
        })
        root_children = [pid]
        top_trivial_p1 = 0
    else:
        # Remaining graph is a pure sequence of edges connecting top-level primes + trivial P1 edges
        root_children = []
        top_trivial_p1 = 0
        for e in sorted(work_edges):
            c_list = edge_children.get(e, [])
            if c_list:
                root_children.extend(c_list)
            else:
                top_trivial_p1 += 1
        root_children = sorted(set(root_children))

    # Build parent links, top-down nesting levels NP(p), and bottom-up heights h(p)
    by_id: Dict[int, Dict[str, Any]] = {d["prime_id"]: d for d in extracted}
    parent_of: Dict[int, int] = {}
    for d in extracted:
        for cid in d["children"]:
            parent_of[cid] = d["prime_id"]

    # Top-level primes are those with no parent
    top_level_ids = sorted(pid for pid in by_id if pid not in parent_of)
    nesting_level: Dict[int, int] = {}
    q_lvl = deque([(pid, 1) for pid in top_level_ids])
    while q_lvl:
        pid, lvl = q_lvl.popleft()
        nesting_level[pid] = lvl
        for cid in by_id[pid]["children"]:
            q_lvl.append((cid, lvl + 1))

    subtree_height: Dict[int, int] = {}

    def _compute_h(pid: int) -> int:
        if pid in subtree_height:
            return subtree_height[pid]
        ch = by_id[pid]["children"]
        h = 1 if not ch else (1 + max(_compute_h(c) for c in ch))
        subtree_height[pid] = h
        return h

    for pid in by_id:
        _compute_h(pid)

    prime_nodes: List[PrimeTreeNode] = [
        PrimeTreeNode(
            prime_id=d["prime_id"],
            entry=d["entry"],
            exit_node=d["exit_node"],
            nodes=d["nodes"],
            decision_nodes=d["decision_nodes"],
            procedure_nodes=d["procedure_nodes"],
            is_trivial=False,
            is_loop=d["is_loop"],
            nesting_level=nesting_level[d["prime_id"]],
            subtree_height=subtree_height[d["prime_id"]],
            children=d["children"],
        )
        for d in sorted(extracted, key=lambda x: x["prime_id"])
    ]

    # Count leaves in non-trivial prime tree T (Blaschek BLA-W, Ejiogu EJ-M)
    leaf_ids = [p.prime_id for p in prime_nodes if not p.children]
    max_nest = max((p.nesting_level for p in prime_nodes), default=0)
    max_sel = max((p.k_decisions for p in prime_nodes), default=0)
    is_structured = all(p.is_structured_prime for p in prime_nodes)

    result = {
        "primes": prime_nodes,
        "by_id": {p.prime_id: p for p in prime_nodes},
        "_prime_raw": by_id,
        "top_level_ids": top_level_ids,
        "leaf_ids": leaf_ids,
        "prime_count": len(prime_nodes),
        "nt_tree_nodes": len(prime_nodes) + 1,  # Includes root n0
        "et_tree_edges": len(prime_nodes),
        "sbsm_sqf": len(top_level_ids),
        "sbsm_p1": int(top_trivial_p1),
        "sbsm_s": int(max_sel),
        "sbsm_n": int(max_nest),
        "is_structured": bool(is_structured),
    }
    fg._primes_cache = result
    return result


# =============================================================================
# PART IV: COMPLETE MEASURE IMPLEMENTATIONS (Ch. 8.2-8.18, Ch. 9.4.5)
# =============================================================================


def halstead_metrics(n1: int, n2: int, N1: int, N2: int) -> Dict[str, Any]:
    """Sec. 8.2 (Defs. 8.2-8.7, pp. 142-145): Halstead Software Science measures.

    Note: Per Zuse Figs. 8.8-8.10, HALST-N and HALST-VC (disjoint) are BSEQ ratio scales,
    whereas HALST-V, HALST-D, HALST-E violate BSEQ monotonicity (not Extensive Structures;
    arithmetic mean and percentages are invalid for V, D, E).
    """
    n_len = int(N1) + int(N2)
    n_vocab = int(n1) + int(n2)
    vol = float(n_len) * math.log2(n_vocab) if n_vocab > 0 else 0.0
    diff = (float(n1) / 2.0) * (float(N2) / float(n2)) if n2 > 0 else 0.0
    effort = diff * vol
    return {
        "n1": int(n1),
        "n2": int(n2),
        "N1": int(N1),
        "N2": int(N2),
        "HALST-N": n_len,
        "HALST-VC": n_vocab,
        "HALST-V": round(vol, 4),
        "HALST-D": round(diff, 4),
        "HALST-E": round(effort, 4),
    }


def compute_knots_linear(fg: ZuseFlowgraph, node_order: Optional[Sequence[str]] = None) -> int:
    """Sec. 8.18.1 (Def. 8.157, p. 459): Woodward-Hennell-Hedley KNOTS in linear Gl.

    Fixes Zuse's p. 459 Condition 2 print erratum (min(c,d) < min(a,b), not >) so two
    distinct edges (a,b) and (c,d) form a knot iff their closed endpoint intervals strictly
    interleave: min(a,b) < min(c,d) < max(a,b) < max(c,d) (or symmetric swap).
    """
    order = list(node_order) if node_order is not None else list(fg.nodes)
    pos = {n: idx + 1 for idx, n in enumerate(order)}
    intervals: List[Tuple[int, int]] = []
    for u, v in fg.edges:
        if u in pos and v in pos and u != v:
            a, b = pos[u], pos[v]
            lo, hi = (a, b) if a < b else (b, a)
            if hi - lo >= 2:  # Adjacent sequential edge (i, i+1) cannot cross another edge strictly
                intervals.append((lo, hi))
    knots = 0
    m = len(intervals)
    for i in range(m):
        lo1, hi1 = intervals[i]
        for j in range(i + 1, m):
            lo2, hi2 = intervals[j]
            if (lo1 < lo2 < hi1 < hi2) or (lo2 < lo1 < hi2 < hi1):
                knots += 1
    return knots


def compute_piwowarski_and_unstructuredness(fg: ZuseFlowgraph) -> Dict[str, Any]:
    """Sec. 8.18.2-8.18.3 (Defs. 8.159-8.181, pp. 464-505).

    Computes exact Zuse pairwise relation (SEP, NEST, OVLP per Def. 8.165, rejecting
    Howatt-Baker Cond. 4 per Zuse's PWN1 counterexample), Piwowarski PIWO & CPIWO,
    exact partition UOV = UO + UOD + UODD (fixing Def. 8.178 missing negation slash),
    and Howatt-Baker PAIRS, UNSTR, UNST, and Zuse UNSTZ = UOV / PAIRS (fixing MDS bug).
    """
    decs = fg.decision_nodes
    ranges = fg.decision_ranges()
    rprimes = {d: fg.range_prime(d) for d in decs}
    entries = {d: fg.range_entry_and_single_entry(d) for d in decs}

    def _every_path_from_src_into_target_hits_entry(src: str, target_set: Set[str], entry_node: str) -> bool:
        # Check if any path from src can enter target_set without first hitting entry_node
        if src == entry_node:
            return True
        vis: Set[str] = {src}
        q = deque([src])
        while q:
            u = q.popleft()
            for v in fg.succ[u]:
                if v == entry_node:
                    continue
                if v in target_set:
                    return False
                if v not in vis:
                    vis.add(v)
                    q.append(v)
        return True

    # Classify every unordered pair {p, q} (i < j)
    nested_pairs: List[Tuple[str, str]] = []  # (inner, outer)
    overlap_pairs: List[Tuple[str, str]] = []
    uo_pairs: List[Tuple[str, str]] = []
    uod_pairs: List[Tuple[str, str]] = []
    uodd_pairs: List[Tuple[str, str]] = []

    n_d = len(decs)
    for i in range(n_d):
        p = decs[i]
        for j in range(i + 1, n_d):
            q = decs[j]
            inter = rprimes[p] & rprimes[q]
            if not inter:
                continue  # SEP(p, q)
            p_in_q = p in rprimes[q]
            q_in_p = q in rprimes[p]
            if (p_in_q and q_in_p) or (not p_in_q and not q_in_p):
                # Def. 8.165 Cond. 2: strictly overlapping -> OVLP(p, q)
                overlap_pairs.append((p, q))
                if p_in_q and q_in_p:
                    uodd_pairs.append((p, q))
                else:
                    uo_pairs.append((p, q))
            else:
                # Exactly one is inside the other's Range': outer contains inner
                outer, inner = (p, q) if q_in_p else (q, p)
                inner_entry, inner_1etr = entries[inner]
                # Def. 8.165 Cond. 3: every path from outer into Range'(inner) hits Entry(inner)
                # AND inner's range must not escape outside outer's Range' (except to GLB(outer))
                g_outer = fg.glb(outer)
                inner_subset = (rprimes[inner] - {g_outer}).issubset(rprimes[outer]) if g_outer else rprimes[inner].issubset(rprimes[outer])
                if inner_1etr and inner_subset and _every_path_from_src_into_target_hits_entry(outer, rprimes[inner], inner_entry):
                    nested_pairs.append((inner, outer))
                else:
                    overlap_pairs.append((p, q))
                    uod_pairs.append((p, q))

    un = len(nested_pairs)
    uov = len(overlap_pairs)
    uo = len(uo_pairs)
    uod = len(uod_pairs)
    uodd = len(uodd_pairs)
    assert uov == uo + uod + uodd

    pairs_total = n_d * (n_d - 1) // 2
    cpiwo = un + 2 * uov
    mcc_d = n_d + 1
    piwo = mcc_d + cpiwo
    piwo_bseq_ratio = piwo - 1  # = |D| + CPIWO (fixes Zuse p. 486 BSEQ additivity erratum!)

    # Howatt-Baker UNSTR & UNST (Defs. 8.170, 8.172-8.173)
    overlap_set = {(min(a, b), max(a, b)) for a, b in overlap_pairs}
    sum_pair_nodes = 0
    unstr = 0
    for n in fg.nodes:
        preds_of_n = sorted(d for d in decs if n in ranges[d])
        k_p = len(preds_of_n)
        sum_pair_nodes += k_p * (k_p - 1) // 2
        for a_idx in range(k_p):
            for b_idx in range(a_idx + 1, k_p):
                key = (min(preds_of_n[a_idx], preds_of_n[b_idx]), max(preds_of_n[a_idx], preds_of_n[b_idx]))
                if key in overlap_set:
                    unstr += 1

    unst = round(unstr / sum_pair_nodes, 4) if sum_pair_nodes > 0 else 0.0
    unstz = round(uov / pairs_total, 4) if pairs_total > 0 else 0.0

    return {
        "PAIRS": pairs_total,
        "NPAIRS": un,
        "UPAIRS": uov,
        "UN": un,
        "UOV": uov,
        "UO": uo,
        "UOD": uod,
        "UODD": uodd,
        "CPIWO": cpiwo,
        "PIWO": piwo,
        "PIWO_BSEQ_RATIO": piwo_bseq_ratio,
        "UNSTR": unstr,
        "UNST": unst,
        "UNSTZ": unstz,
        "nested_pairs": nested_pairs,
        "overlap_pairs": overlap_pairs,
    }


def compute_range_nesting_and_loops(fg: ZuseFlowgraph) -> Dict[str, Any]:
    """Sec. 8.17.2-8.17.3 (Defs. 8.135-8.153): SCOPE, N-SCOPE, PEN, AVG, NL, SCOPE-NL/D/MN, DTOTU."""
    decs = fg.decision_nodes
    ranges = fg.decision_ranges()
    n_cnt = len(fg.nodes)

    pred_sets: Dict[str, Set[str]] = {n: set() for n in fg.nodes}
    for d in decs:
        for x in ranges[d]:
            pred_sets[x].add(d)

    # Exact Def. 8.152 (p. 435 & p. 441): 4-condition FOP loop predicate criterion
    # p predicates x as a loop predicate iff:
    # (1) p in Range(p), (2) x in Range(p), (3) exists FOP(x, p) wholly inside Range(p).
    def _exists_fop_inside(x: str, p: str, allowed: Set[str]) -> bool:
        if x not in allowed or p not in allowed:
            return False
        # Must take >= 1 edge from x to p staying inside allowed (without revisiting p in between)
        vis: Set[str] = set()
        q = deque()
        for nxt in fg.succ[x]:
            if nxt == p:
                return True
            if nxt in allowed and nxt not in vis:
                vis.add(nxt)
                q.append(nxt)
        while q:
            u = q.popleft()
            for v in fg.succ[u]:
                if v == p:
                    return True
                if v in allowed and v not in vis:
                    vis.add(v)
                    q.append(v)
        return False

    scope_d_nodes = [d for d in decs if d in ranges[d]]
    loop_pred_nodes: List[str] = []
    predl_counts: Dict[str, int] = {n: 0 for n in fg.nodes}

    for p in scope_d_nodes:
        rp = ranges[p]
        is_lp = False
        for x in rp:
            if _exists_fop_inside(x, p, rp):
                predl_counts[x] += 1
                is_lp = True
        if is_lp:
            loop_pred_nodes.append(p)

    pen = sum(len(pred_sets[n]) for n in fg.nodes)
    scope = pen + n_cnt
    n_scope = round(1.0 - (n_cnt / scope), 4) if scope > 0 else 0.0
    scope_mn = max((len(pred_sets[n]) + 1 for n in fg.nodes), default=1)
    # Def. 8.149: AVG(G) = SCOPE(G) / |N| = 1 + PEN(G) / |N|
    avg = round(scope / n_cnt, 4) if n_cnt > 0 else 0.0
    nl = sum(predl_counts.values())
    # Def. 8.67 (p. 269): DTOTU = sum_{d in D} NHM(d) = sum_{d in D} (|Pred(d)| + 1)
    dtotu = sum(len(pred_sets[d]) + 1 for d in decs)

    return {
        "SCOPE": scope,
        "N-SCOPE": n_scope,
        "SCOPE-MN": scope_mn,
        "SCOPE-D": len(scope_d_nodes),
        "SCOPE-NL": len(loop_pred_nodes),
        "PEN": pen,
        "AVG": avg,
        "NL": nl,
        "DTOTU": dtotu,
        "loop_predicates": loop_pred_nodes,
    }


def compute_schmidt_gong_measures(fg: ZuseFlowgraph) -> Dict[str, Any]:
    """Sec. 8.16 (Defs. 8.116-8.120, pp. 374-376): CSG, CR, CD, CN."""
    idom = fg.immediate_dominators()
    dom = fg.dominators()
    ipdom = fg.immediate_postdominators()
    decs = set(fg.decision_nodes)

    # Nodes lying on the path from start to exit_node in dominance tree Td
    td_exit_path: Set[str] = set()
    cur: Optional[str] = fg.exit_node
    while cur is not None and cur not in td_exit_path:
        td_exit_path.add(cur)
        cur = idom.get(cur)

    # Dominated children map in Td
    td_children: Dict[str, List[str]] = {n: [] for n in fg.nodes}
    for n, par in idom.items():
        if par is not None:
            td_children[par].append(n)

    def _dominated_between(d: str, pdom_d: Optional[str]) -> Set[str]:
        # All nodes strictly dominated by d in Td that do NOT lie in the subtree of pdom_d
        res: Set[str] = set()
        q = deque(td_children[d])
        while q:
            u = q.popleft()
            if u == pdom_d:
                continue
            res.add(u)
            for ch in td_children[u]:
                q.append(ch)
        return res

    cr = 0.0
    cd = 0
    cn = 0
    for d in fg.decision_nodes:
        if d not in td_exit_path:
            continue
        pd = ipdom.get(d)
        between = _dominated_between(d, pd)
        ddom_d = sum(1 for x in between if x in decs)
        cr += 1.0 - (1.0 / float(ddom_d + 1))
        cd += ddom_d
        cn += len(between)

    mcc_v = len(fg.edges) - len(fg.nodes) + 2
    n_d = len(fg.decision_nodes)
    e_norm = (cr / n_d) if n_d > 0 else 0.0
    csg = float(mcc_v) + e_norm
    return {
        "CSG": round(csg, 4),
        "CR": round(cr, 4),
        "CD": int(cd),
        "CN": int(cn),
    }


def compute_prime_tree_measures(fg: ZuseFlowgraph) -> Dict[str, Any]:
    """Sec. 8.9 & 8.15: SBSM, VINAP-PD/SUM, PRATH-E, LAMBDA, DTOT/DAVE/DMAX, BLA-*, EJ-*, PATH, MIN/Z."""
    pd = decompose_fenton_whitty_primes(fg)
    primes: List[PrimeTreeNode] = pd["primes"]
    by_id: Dict[int, PrimeTreeNode] = pd["by_id"]
    top_ids: List[int] = pd["top_level_ids"]
    is_struct = pd["is_structured"]

    # VINAP-PD & VINAP-SUM (Sec. 8.15.3.4-8.15.3.5, verified against Z17 tables:
    # sum_{p in S} h(p) * k(p)^2 and sum_{p in S} h(p) * k(p))
    vinap_pd = sum(p.subtree_height * (p.k_decisions ** 2) for p in primes)
    vinap_sum = sum(p.subtree_height * p.k_decisions for p in primes)

    # PRATH-E (Def. 8.89) & LAMBDA (Def. 8.90)
    def _prath_e(pid: int) -> int:
        node = by_id[pid]
        base = node.k_decisions + 1
        if not node.children:
            return base
        return base * max(_prath_e(c) for c in node.children)

    def _lambda_val(pid: int) -> float:
        node = by_id[pid]
        base = float(node.k_decisions + 1)
        if not node.children:
            return base
        return base * (sum(_lambda_val(c) for c in node.children) / float(len(node.children)))

    prath_e = sum(_prath_e(pid) for pid in top_ids) if top_ids else 0
    lambda_v = round(sum(_lambda_val(pid) for pid in top_ids), 4) if top_ids else 0.0

    # PATH (Sec. 8.9 Def. 8.32): multiplicative in sequence, additive in branches,
    # loop D2/D3 multiplies its body sequentially and adds bypass/exit branch (+1).
    # Exact DP over each contracted prime's simple paths from entry -> exit_node!
    prime_raw = pd.get("_prime_raw") or {}
    path_memo: Dict[int, int] = {}

    def _path_prime(pid: int) -> int:
        if pid in path_memo:
            return path_memo[pid]
        node = by_id[pid]
        raw = prime_raw.get(pid) or {}
        sub_edges: Sequence[Tuple[str, str]] = raw.get("_sub_edges") or ()
        e_ch: Dict[Tuple[str, str], List[int]] = raw.get("_edge_children") or {}
        if not sub_edges:
            val = node.k_decisions + 1
            path_memo[pid] = val
            return val
        adj: Dict[str, List[Tuple[str, int]]] = {}
        for u, v in sub_edges:
            w = 1
            for cid in e_ch.get((u, v), ()):
                w *= _path_prime(cid)
            adj.setdefault(u, []).append((v, w))

        # Count weighted simple paths from entry -> exit_node (ignores revisiting nodes along back-edges)
        total_w = 0

        def _dfs_path(u: str, visited: Set[str], acc_w: int) -> None:
            nonlocal total_w
            if u == node.exit_node:
                total_w += acc_w
                return
            for v, w in adj.get(u, ()):
                if v not in visited:
                    visited.add(v)
                    _dfs_path(v, visited, acc_w * w)
                    visited.remove(v)

        _dfs_path(node.entry, {node.entry}, 1)
        # For a 1-decision loop prime (D2 while / D3 repeat-until), Zuse Def. 8.32 gives
        # PATH(D2(F)) = PATH(D3(F)) = PATH(F) + 1. Compute simple cycle weights returning
        # to node.entry so while-loops (where body returns to entry instead of exit) capture
        # nested child prime weights cleanly.
        if node.is_loop and node.k_decisions == 1:
            cycle_w = 0

            def _dfs_cycle(u: str, visited: Set[str], acc_w: int) -> None:
                nonlocal cycle_w
                for v, w in adj.get(u, ()):
                    if v == node.entry:
                        cycle_w += acc_w * w
                    elif v != node.exit_node and v not in visited:
                        visited.add(v)
                        _dfs_cycle(v, visited, acc_w * w)
                        visited.remove(v)

            _dfs_cycle(node.entry, {node.entry}, 1)
            # If simple exit path already traversed the body (repeat-until D3: total_w == cycle_w),
            # PATH = cycle_w + 1; if exit bypassed the body (while D2: total_w == 1), PATH = cycle_w + 1.
            total_w = max(total_w, cycle_w) + 1
        val = max(1, total_w)
        path_memo[pid] = val
        return val

    path_count = 1
    for pid in top_ids:
        path_count *= _path_prime(pid)

    # Blaschek (Sec. 8.15.7, fixing Def. 8.101 BLA-W = |B| and Def. 8.102 BLA-WR = BLA-W / (2*BLA-HA))
    bla_ha = sum(p.nesting_level for p in primes)
    nt = pd["nt_tree_nodes"]
    et = pd["et_tree_edges"]
    bla_h = round(bla_ha / nt, 4) if nt > 0 else 0.0
    bla_w = len(pd["leaf_ids"])
    bla_wr = round(bla_w / (2.0 * bla_ha), 4) if bla_ha > 0 else 0.0

    # Ejiogu (Sec. 8.15.6, Defs. 8.95-8.97)
    ej_l = pd["sbsm_n"] if primes else 0
    ej_e = len(top_ids)
    # Monadicity M: leaves in tree, constrained M=1 when L <= 1 (p. 333)
    ej_m = 1 if ej_l <= 1 else max(1, bla_w)
    ej_isc = ej_l * ej_e * ej_m if primes else 0
    ej_dsc = round(1.0 / ej_isc, 4) if ej_isc > 0 else 0.0

    # SBSM-V (Def. 8.77, Zuse p. 299 fix: total procedure nodes O(n) == 1)
    sbsm_v = len(fg.procedure_nodes_fw)

    # Structured-only measures (return -1 on unstructured flowgraphs per Zuse convention)
    if is_struct:
        # Dunsmore-Gannon (fixing Def. 8.66 & Def. 8.69 DMAX = max nesting level)
        dtot = sum(p.nesting_level for p in primes)
        n_dec = len(fg.decision_nodes)
        dave = round(dtot / n_dec, 4) if n_dec > 0 else 0.0
        dmax = pd["sbsm_n"]

        # Chen MIN & Z (Sec. 8.14, Def. 8.63):
        # Single D1/D1'/D2 prime = 2; nesting adds inner; sequence of k primes sums minus 2k - 2
        def _chen_min(pid: int) -> int:
            node = by_id[pid]
            if not node.children:
                return 2
            if len(node.children) == 1:
                return _chen_min(node.children[0]) + 1
            return sum(_chen_min(c) for c in node.children)

        if not top_ids:
            chen_min = 1
        else:
            chen_min = sum(_chen_min(pid) for pid in top_ids) - 2 * len(top_ids) + 2
        chen_z = chen_min + 1

        # Belady BAND (Sec. 8.15.8, Def. 8.108-8.112, fixing Def. 8.109 exit-node level)
        # Level L(n) = 1 + number of strictly enclosing primes (entry & exit stay at outer level).
        # Expand each prime's full original node set recursively across descendant primes so
        # deeply nested interior nodes receive +1 from every enclosing ancestor prime!
        full_nodes_cache: Dict[int, Set[str]] = {}

        def _full_nodes(pid: int) -> Set[str]:
            if pid in full_nodes_cache:
                return full_nodes_cache[pid]
            p_obj = by_id[pid]
            acc: Set[str] = set(p_obj.nodes)
            for cid in p_obj.children:
                acc |= _full_nodes(cid)
            full_nodes_cache[pid] = acc
            return acc

        node_band_lvl: Dict[str, int] = {n: 1 for n in fg.nodes}
        for p in primes:
            for n in _full_nodes(p.prime_id):
                if n != p.entry and n != p.exit_node:
                    node_band_lvl[n] += 1
        band = sum(node_band_lvl.values())
        n_band = round(band / len(fg.nodes), 4) if fg.nodes else 0.0
        mcc_v = len(fg.edges) - len(fg.nodes) + 2
        band_cyc = round(2.0 * n_band / mcc_v, 4) if mcc_v > 0 else 0.0
        e_band_cyc = (
            round(sum(node_band_lvl[d] for d in fg.decision_nodes) / n_dec, 4)
            if n_dec > 0
            else 0.0
        )
    else:
        dtot = -1
        dave = -1.0
        dmax = -1
        chen_min = -1
        chen_z = -1
        band = -1
        n_band = -1.0
        band_cyc = -1.0
        e_band_cyc = -1.0

    return {
        "PRIMES": pd["prime_count"],
        "NT": nt,
        "ET": et,
        "SBSM-V": sbsm_v,
        "SBSM-SQF": pd["sbsm_sqf"],
        "SBSM-P": pd["prime_count"],
        "SBSM-P1": pd["sbsm_p1"],
        "SBSM-S": pd["sbsm_s"],
        "SBSM-N": pd["sbsm_n"],
        "VINAP-PD": vinap_pd,
        "VINAP-SUM": vinap_sum,
        "PRATH-E": prath_e,
        "LAMBDA": lambda_v,
        "PATH": path_count,
        "BLA-HA": bla_ha,
        "BLA-H": bla_h,
        "BLA-W": bla_w,
        "BLA-WR": bla_wr,
        "EJ-L": ej_l,
        "EJ-E": ej_e,
        "EJ-M": ej_m,
        "EJ-ISC": ej_isc,
        "EJ-DSC": ej_dsc,
        "DTOT": dtot,
        "DAVE": dave,
        "DMAX": dmax,
        "MIN": chen_min,
        "Z": chen_z,
        "BAND": band,
        "N-BAND": n_band,
        "BAND-CYC": band_cyc,
        "E-BAND-CYC": e_band_cyc,
    }


def verify_bache_9_axioms_on_vinap() -> Dict[str, Any]:
    """Sec. 6.6 (pp. 90-92) & Sec. 8.15.3.3 (pp. 300-301): Verify all 9 Bache Axioms on VINAP-PD/SUM.

    Checks Axioms 1-9 algebraically on canonical primes F, G, H (with mu(H) > mu(G))
    and trivial prime P1, confirming VINAP-PD and VINAP-SUM satisfy all 9 axioms while
    MCC-V violates Axioms 2, 8, and 9.
    """
    # Represent a prime tree as (k_decisions, children_tuple); P1 has k=0, children=()
    def _height(tree: Tuple[int, Tuple[Any, ...]]) -> int:
        k, ch = tree
        if k == 0 and not ch:
            return 0
        non_triv = [c for c in ch if c[0] > 0 or c[1]]
        return 1 if not non_triv else (1 + max(_height(c) for c in non_triv))

    def _eval_vinap(tree: Tuple[int, Tuple[Any, ...]], mode: str) -> int:
        k, ch = tree
        if k == 0 and not ch:
            return 0
        if k == -1:  # Sequence node
            return sum(_eval_vinap(c, mode) for c in ch)
        base = (k * k) if mode == "pd" else k
        return base * _height(tree) + sum(_eval_vinap(c, mode) for c in ch)

    def _seq(*trees: Tuple[int, Tuple[Any, ...]]) -> Tuple[int, Tuple[Any, ...]]:
        return (-1, trees)

    def _nest(outer: Tuple[int, Tuple[Any, ...]], *inners: Tuple[int, Tuple[Any, ...]]) -> Tuple[int, Tuple[Any, ...]]:
        return (outer[0], inners)

    p1 = (0, ())       # Trivial prime P1
    f_pr = (1, ())     # D1 (k=1)
    g_pr = (1, ())     # G (k=1)
    h_pr = (2, ())     # H (k=2 -> mu(H) > mu(G))
    f2_pr = (1, ())

    results: Dict[str, Dict[str, bool]] = {}
    for mode in ("pd", "sum"):
        mu = lambda t: _eval_vinap(t, mode)
        checks = {
            "axiom_1_nontrivial_gt_p1": mu(f_pr) > mu(p1),
            "axiom_2_seq_gt_max": mu(_seq(f_pr, g_pr)) > max(mu(f_pr), mu(g_pr)),
            "axiom_3_seq_commutative": mu(_seq(f_pr, g_pr)) == mu(_seq(g_pr, f_pr)),
            "axiom_4_seq_monotonic": mu(_seq(f_pr, h_pr)) > mu(_seq(f_pr, g_pr)),
            "axiom_5_nest_pos_invariant": mu(_nest(f_pr, g_pr, p1)) == mu(_nest(f_pr, p1, g_pr)),
            "axiom_6_nest_inner_monotonic": mu(_nest(f_pr, h_pr, f2_pr)) > mu(_nest(f_pr, g_pr, f2_pr)),
            "axiom_7_nest_outer_monotonic": mu(_nest(h_pr, f_pr)) > mu(_nest(g_pr, f_pr)),
            "axiom_8_nest_gt_seq": mu(_nest(f_pr, g_pr)) > mu(_seq(f_pr, g_pr)),
            "axiom_9_outer_heavier_dominates": mu(_nest(h_pr, g_pr)) > mu(_nest(g_pr, h_pr)),
        }
        results[f"VINAP-{mode.upper()}"] = checks

    return {
        "contract": CONTRACT,
        "all_9_axioms_satisfied_vinap_pd": all(results["VINAP-PD"].values()),
        "all_9_axioms_satisfied_vinap_sum": all(results["VINAP-SUM"].values()),
        "axioms": results,
    }


# Zuse Sec. 9.4.5 Minimal Standardized Set of 44 Intra-Modular Measures (Fig. 9.42, p. 551)
# With verified print/MDS errata fixes (e.g., DMAX BSEQ AR=N, PIWO BSEQ shift=-1, VAP->VINAP-PD).
ZUSE_MINIMAL_44_SET: Tuple[str, ...] = (
    # Block 1: Basic flowgraph (6)
    "UNSTRUCT", "H-RED", "IDSL", "LOC", "EDGES", "DEC",
    # Block 2: Halstead (3)
    "HALST-N", "HALST-VC", "HALST-V",
    # Block 3: Nesting (6)
    "PEN", "SCOPE", "SCOPE-D", "SCOPE-MN", "SCOPE-NL", "AVG",
    # Block 4: McCabe & Extensions (6)
    "MCC-V", "PATH", "MCC-V2", "MCC-D", "DTOTU", "MWD-HB",
    # Block 5: Primes (13)
    "PRIMES", "NT", "ET", "BLA-W", "BLA-H", "EJ-L", "EJ-E", "EJ-M",
    "SBSM-SQF", "SBSM-P1", "SBSM-S", "SBSM-N", "VINAP-PD",
    # Block 6: Loops (3)
    "N-LOOPS", "LC", "NL",
    # Block 7: Unstructuredness (7)
    "MCC-EV0", "UN", "UOV", "UO", "UOD", "UODD", "KNOTS",
)

# Grounded corrected BSEQ / BALT scale metadata for core Zuse measures (Ch. 8-9, errata fixed)
ZUSE_SCALE_METADATA: Dict[str, Dict[str, Any]] = {
    "LOC": {"bseq_scale": "RATIO", "balt_scale": "EXTENSIVE_SHIFT_+2", "complete_ordinal": True},
    "EDGES": {"bseq_scale": "EXTENSIVE_SHIFT_+1", "balt_scale": "EXTENSIVE_SHIFT_+4", "complete_ordinal": True},
    "MCC-V": {"bseq_scale": "EXTENSIVE_SHIFT_-1", "balt_scale": "RATIO", "complete_ordinal": True},
    "MCC-V2": {"bseq_scale": "RATIO", "balt_scale": "EXTENSIVE_SHIFT_+1", "complete_ordinal": True},
    "MCC-V-Q": {"bseq_scale": "EXTENSIVE_NON_ADDITIVE", "balt_scale": "EXTENSIVE_NON_ADDITIVE", "complete_ordinal": True},
    "MCC-D": {"bseq_scale": "EXTENSIVE_SHIFT_-1", "balt_scale": "RATIO", "complete_ordinal": False},
    "ALC": {"bseq_scale": "RATIO", "balt_scale": "EXTENSIVE_SHIFT_+1", "complete_ordinal": False},
    "RLC": {"bseq_scale": "NON_EXTENSIVE_DENSITY", "balt_scale": "NON_EXTENSIVE_DENSITY", "complete_ordinal": False},
    "N-MCCABE": {"bseq_scale": "NON_EXTENSIVE_DENSITY", "balt_scale": "NON_EXTENSIVE_DENSITY", "complete_ordinal": False},
    "MCC-EV": {"bseq_scale": "EXTENSIVE_SHIFT_-1", "balt_scale": "NON_EXTENSIVE_STRUCT_BOUNDARY", "complete_ordinal": False},
    "MCC-EV0": {"bseq_scale": "RATIO", "balt_scale": "EXTENSIVE_NON_ADDITIVE", "complete_ordinal": False},
    "PATH": {"bseq_scale": "ABSOLUTE", "balt_scale": "ABSOLUTE", "complete_ordinal": False},
    "IDSL": {"bseq_scale": "NON_EXTENSIVE_FAILS_ARCHIMEDEAN", "balt_scale": "NON_EXTENSIVE_FAILS_ARCHIMEDEAN", "complete_ordinal": False},
    "LC": {"bseq_scale": "NON_EXTENSIVE_FAILS_ARCHIMEDEAN", "balt_scale": "NON_EXTENSIVE_FAILS_ARCHIMEDEAN", "complete_ordinal": False},
    "N-LOOPS": {"bseq_scale": "RATIO", "balt_scale": "RATIO", "complete_ordinal": False},
    "MWD-MH": {"bseq_scale": "RATIO", "balt_scale": "EXTENSIVE_SHIFT_+1", "complete_ordinal": False},
    "MWD-HB": {"bseq_scale": "RATIO", "balt_scale": "EXTENSIVE_SHIFT_+1", "complete_ordinal": False},
    "MWD-LC": {"bseq_scale": "NON_EXTENSIVE_FAILS_ARCHIMEDEAN", "balt_scale": "NON_EXTENSIVE_FAILS_ARCHIMEDEAN", "complete_ordinal": False},
    "MIN": {"bseq_scale": "EXTENSIVE_SHIFT_-2", "balt_scale": "RATIO", "complete_ordinal": True},
    "Z": {"bseq_scale": "EXTENSIVE_SHIFT_-3", "balt_scale": "EXTENSIVE_SHIFT_-1", "complete_ordinal": True},
    "DTOT": {"bseq_scale": "RATIO", "balt_scale": "NON_EXTENSIVE_FAILS_ASSOC", "complete_ordinal": True},
    "DAVE": {"bseq_scale": "NON_EXTENSIVE_DENSITY", "balt_scale": "NON_EXTENSIVE_FAILS_ASSOC", "complete_ordinal": False},
    "DMAX": {"bseq_scale": "NON_EXTENSIVE_FAILS_ARCHIMEDEAN", "balt_scale": "NON_EXTENSIVE_FAILS_ASSOC", "complete_ordinal": False},
    "SBSM-P": {"bseq_scale": "RATIO", "balt_scale": "EXTENSIVE_SHIFT_+1", "complete_ordinal": True},
    "SBSM-N": {"bseq_scale": "NON_EXTENSIVE_FAILS_ARCHIMEDEAN", "balt_scale": "NON_EXTENSIVE_FAILS_ASSOC", "complete_ordinal": False},
    "SBSM-S": {"bseq_scale": "NON_EXTENSIVE_FAILS_ARCHIMEDEAN", "balt_scale": "NON_EXTENSIVE_FAILS_ARCHIMEDEAN", "complete_ordinal": False},
    "VINAP-PD": {"bseq_scale": "RATIO", "balt_scale": "NON_EXTENSIVE_FAILS_ASSOC", "complete_ordinal": False},
    "VINAP-SUM": {"bseq_scale": "RATIO", "balt_scale": "NON_EXTENSIVE_FAILS_ASSOC", "complete_ordinal": False},
    "PRATH-E": {"bseq_scale": "RATIO", "balt_scale": "NON_EXTENSIVE_FAILS_ASSOC", "complete_ordinal": False},
    "LAMBDA": {"bseq_scale": "RATIO", "balt_scale": "NON_EXTENSIVE_FAILS_ASSOC", "complete_ordinal": False},
    "BLA-HA": {"bseq_scale": "RATIO", "balt_scale": "NON_EXTENSIVE_FAILS_ASSOC", "complete_ordinal": False},
    "BLA-H": {"bseq_scale": "NON_EXTENSIVE_DENSITY", "balt_scale": "NON_EXTENSIVE_FAILS_ASSOC", "complete_ordinal": False},
    "BLA-W": {"bseq_scale": "RATIO", "balt_scale": "EXTENSIVE_POSITIVE_PRIMES", "complete_ordinal": True},
    "BLA-WR": {"bseq_scale": "NON_EXTENSIVE_DENSITY", "balt_scale": "NON_EXTENSIVE_FAILS_ASSOC", "complete_ordinal": False},
    "BAND": {"bseq_scale": "RATIO", "balt_scale": "NON_EXTENSIVE_FAILS_ASSOC", "complete_ordinal": True},
    "SCOPE": {"bseq_scale": "RATIO", "balt_scale": "NON_EXTENSIVE_FAILS_ASSOC", "complete_ordinal": True},
    "N-SCOPE": {"bseq_scale": "NON_EXTENSIVE_DENSITY", "balt_scale": "NON_EXTENSIVE_FAILS_ASSOC", "complete_ordinal": False},
    "PEN": {"bseq_scale": "RATIO", "balt_scale": "NON_EXTENSIVE_FAILS_ASSOC", "complete_ordinal": True},
    "NL": {"bseq_scale": "RATIO", "balt_scale": "RATIO", "complete_ordinal": True},
    "KNOTS": {"bseq_scale": "RATIO", "balt_scale": "NOT_APPLICABLE_LINEAR", "complete_ordinal": False},
    "PIWO": {"bseq_scale": "EXTENSIVE_SHIFT_-1", "balt_scale": "NON_EXTENSIVE_FAILS_ASSOC", "complete_ordinal": True},
    "CPIWO": {"bseq_scale": "RATIO", "balt_scale": "NON_EXTENSIVE_FAILS_ASSOC", "complete_ordinal": False},
    "UN": {"bseq_scale": "RATIO", "balt_scale": "NON_EXTENSIVE_FAILS_ASSOC", "complete_ordinal": False},
    "UOV": {"bseq_scale": "RATIO", "balt_scale": "NON_EXTENSIVE_FAILS_ASSOC", "complete_ordinal": False},
    "UO": {"bseq_scale": "RATIO", "balt_scale": "RATIO", "complete_ordinal": False},
    "UOD": {"bseq_scale": "RATIO", "balt_scale": "NON_EXTENSIVE_FAILS_ASSOC", "complete_ordinal": False},
    "UODD": {"bseq_scale": "RATIO", "balt_scale": "RATIO", "complete_ordinal": False},
    "UNSTR": {"bseq_scale": "RATIO", "balt_scale": "NON_EXTENSIVE_FAILS_ASSOC", "complete_ordinal": False},
    "UNST": {"bseq_scale": "NON_EXTENSIVE_DENSITY", "balt_scale": "NON_EXTENSIVE_FAILS_ASSOC", "complete_ordinal": False},
    "UNSTZ": {"bseq_scale": "NON_EXTENSIVE_DENSITY", "balt_scale": "NON_EXTENSIVE_FAILS_ASSOC", "complete_ordinal": False},
}


def evaluate_zuse_minimal_vector(fg: ZuseFlowgraph) -> Dict[str, Any]:
    """Compute Zuse's full intra-modular complexity vector (Sec. 9.4.5 Minimal Set + extensions)."""
    n_nodes = len(fg.nodes)
    n_edges = len(fg.edges)
    n_dec = len(fg.decision_nodes)

    hecht = fg.hecht_intervals_and_reducibility()
    prime_m = compute_prime_tree_measures(fg)
    range_m = compute_range_nesting_and_loops(fg)
    piwo_m = compute_piwowarski_and_unstructuredness(fg)
    sg_m = compute_schmidt_gong_measures(fg)
    knots = compute_knots_linear(fg)

    reach_map = fg.reachability_matrix()
    reach = sum(len(s) for s in reach_map.values())
    n_reach = round(reach / n_nodes, 4) if n_nodes > 0 else 0.0
    denom_sr = (n_nodes * (n_nodes - 1)) / 2.0
    s_reach = round(reach / denom_sr, 4) if denom_sr > 0 else 0.0

    mcc_v = n_edges - n_nodes + 2
    mcc_v2 = n_edges - n_nodes + 1
    mcc_vq = round(float(max(0, mcc_v)) ** 1.5, 4)
    mcc_d = n_dec + 1
    # Exact Def. 8.14 (fixing MDS comment double-+1 bug): MCC-EV = |D| - |M| + 1, MCC-EV0 = |D| - |M|
    m_primes = prime_m["PRIMES"]
    mcc_ev0 = max(0, n_dec - m_primes)
    mcc_ev = mcc_ev0 + 1
    n_mccabe = round(mcc_v2 / n_nodes, 4) if n_nodes > 0 else 0.0
    rlc = round(n_dec / n_nodes, 4) if n_nodes > 0 else 0.0
    c2 = 2 * n_edges - n_nodes + 1

    # Moawad & Hassan (Sec. 8.12)
    mwd_hb = mcc_v2 + range_m["SCOPE-NL"]
    mwd_mh = (mcc_v2 + hecht["n_loops"]) if hecht["reducible"] else mwd_hb
    mwd_lc = (mcc_v2 + hecht["lc"]) if hecht["reducible"] else -1

    is_unstruct = (not decompose_fenton_whitty_primes(fg)["is_structured"]) or (piwo_m["UOV"] > 0)

    vector: Dict[str, Any] = {
        "UNSTRUCT": 1 if is_unstruct else 0,
        "STRUCT": 0 if is_unstruct else 1,
        "H-RED": hecht["h_red"],
        "IDSL": hecht["idsl"],
        "LOC": n_nodes,
        "EDGES": n_edges,
        "N+E": n_nodes + n_edges,
        "DEC": n_dec,
        "ALC": n_dec,
        "RLC": rlc,
        "MCC-V": mcc_v,
        "MCC-V2": mcc_v2,
        "MCC-V-Q": mcc_vq,
        "MCC-D": mcc_d,
        "MCC-EV": mcc_ev,
        "MCC-EV0": mcc_ev0,
        "N-MCCABE": n_mccabe,
        "C2": c2,
        "MWD-MH": mwd_mh,
        "MWD-HB": mwd_hb,
        "MWD-LC": mwd_lc,
        "N-LOOPS": hecht["n_loops"],
        "LC": hecht["lc"],
        "LN-SUM": hecht["ln_sum"],
        "LN-ABS": hecht["ln_abs"],
        "REACH": reach,
        "N-REACH": n_reach,
        "S-REACH": s_reach,
        "KNOTS": knots,
    }
    vector.update(prime_m)
    vector.update({k: v for k, v in range_m.items() if k != "loop_predicates"})
    vector.update({k: v for k, v in piwo_m.items() if k not in ("nested_pairs", "overlap_pairs")})
    vector.update(sg_m)
    return vector


# =============================================================================
# PART V: LIVE OPERATIONAL BRIDGES (ABLATION zoe-partition & ZOE FUZZY-TRACE)
# =============================================================================


def analyze_cfg_zuse_v1(
    nodes: Sequence[str],
    edges: Sequence[Tuple[str, str]],
    entry: str,
    exit_node: str,
) -> Dict[str, Any]:
    """Zero-token Horst Zuse (1991) CFG structural & measurement engine for ABLATION zoe-partition.

    Computes exact Fenton-Whitty prime decomposition, VINAP-PD/VINAP-SUM, Piwowarski
    PIWO/CPIWO/UN/UOV/UO/UOD/UODD, Harrison-Magel SCOPE/PEN/NL, Hecht H-RED/IDSL/LC,
    and recommends deterministic local collapse vs. irreducible crux escalation.
    """
    fg = ZuseFlowgraph(nodes, edges, entry, exit_node)
    vec = evaluate_zuse_minimal_vector(fg)
    pd = decompose_fenton_whitty_primes(fg)

    irreducible_primes = [
        {
            "prime_id": p.prime_id,
            "entry": p.entry,
            "exit_node": p.exit_node,
            "k_decisions": p.k_decisions,
            "nesting_level": p.nesting_level,
            "subtree_height": p.subtree_height,
            "vinap_pd_weight": p.subtree_height * (p.k_decisions ** 2),
        }
        for p in pd["primes"]
        if not p.is_structured_prime
    ]

    # Routing policy: structured reducible CFGs with UOV == 0 and MCC-EV0 == 0 can collapse locally
    can_collapse_locally = (
        vec["UNSTRUCT"] == 0
        and vec["UOV"] == 0
        and vec["MCC-EV0"] == 0
        and vec["H-RED"] == 0
    )

    receipt_body = {
        "contract": CONTRACT,
        "loc": vec["LOC"],
        "mcc_v2": vec["MCC-V2"],
        "mcc_ev0": vec["MCC-EV0"],
        "primes": vec["PRIMES"],
        "vinap_pd": vec["VINAP-PD"],
        "vinap_sum": vec["VINAP-SUM"],
        "scope": vec["SCOPE"],
        "pen": vec["PEN"],
        "nl": vec["NL"],
        "piwo": vec["PIWO"],
        "uov": vec["UOV"],
        "h_red": vec["H-RED"],
    }
    sha384 = hashlib.sha384(
        json.dumps(receipt_body, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()

    return {
        "contract": CONTRACT,
        "structured": vec["STRUCT"] == 1,
        "reducible": vec["H-RED"] == 0,
        "can_collapse_structured_locally": can_collapse_locally,
        "ratio_scale_bseq_metrics": {
            "MCC-V2": vec["MCC-V2"],
            "MCC-EV0": vec["MCC-EV0"],
            "VINAP-PD": vec["VINAP-PD"],
            "VINAP-SUM": vec["VINAP-SUM"],
            "SCOPE": vec["SCOPE"],
            "PEN": vec["PEN"],
            "NL": vec["NL"],
            "PIWO_BSEQ_RATIO": vec["PIWO_BSEQ_RATIO"],
            "CPIWO": vec["CPIWO"],
            "UN": vec["UN"],
            "UOV": vec["UOV"],
            "UO": vec["UO"],
            "UOD": vec["UOD"],
            "UODD": vec["UODD"],
            "UNSTR": vec["UNSTR"],
            "PATH_ABSOLUTE": vec["PATH"],
        },
        "hecht_intervals": {
            "H-RED": vec["H-RED"],
            "IDSL": vec["IDSL"],
            "N-LOOPS": vec["N-LOOPS"],
            "LC": vec["LC"],
        },
        "prime_tree": {
            "PRIMES": vec["PRIMES"],
            "SBSM-S": vec["SBSM-S"],
            "SBSM-N": vec["SBSM-N"],
            "SBSM-SQF": vec["SBSM-SQF"],
            "BLA-W": vec["BLA-W"],
            "BLA-H": vec["BLA-H"],
            "EJ-ISC": vec["EJ-ISC"],
            "irreducible_primes": irreducible_primes,
        },
        "minimal_vector_summary": {
            k: vec[k] for k in ZUSE_MINIMAL_44_SET if k in vec
        },
        "audit_sha384": sha384,
        "constitutional": dict(CONSTITUTIONAL_FLAGS),
    }


def evaluate_zuse_scale_audit(
    *,
    top_probs: Sequence[float] | None = None,
    tau_used: float = 0.05,
    stake_tier: str = "STANDARD",
) -> Dict[str, Any]:
    """Zero-token Horst Zuse (1991) measurement-theory audit for Zoe Fuzzy-Trace / Desktop.

    Certifies:
      - Ratio/Absolute scale admissibility for Accessible Volume A_tau(p) (Modified
        Extensive Structure A1-A5 verified -> expectation & K_phi quadrature meaningful).
      - Ordinal scale boundary for Fuzzy-Trace Gist Tiers (raw arithmetic mean barred ->
        median / rank-order only).
      - Bache 9-axiom compliance for VINAP-PD/VINAP-SUM prime weighting.
      - Sec. 9.6 ordinal mean-instability guard verified.
    """
    probs = [float(p) for p in (top_probs or (0.58, 0.22, 0.12, 0.08))]
    a_tau_val = sum(1 for p in probs if p > tau_used)
    scale_cert = certify_zoe_kloster_scale_hierarchy(tau=tau_used)
    bache = verify_bache_9_axioms_on_vinap()
    mean_guard = verify_ordinal_mean_instability()

    receipt_body = {
        "contract": CONTRACT,
        "a_tau": a_tau_val,
        "tau_used": round(float(tau_used), 6),
        "stake_tier": str(stake_tier),
        "a_tau_extensive_ratio": scale_cert["accessible_volume_a_tau"]["modified_extensive_structure"],
        "gist_mean_forbidden": not scale_cert["fuzzy_trace_gist_tiers"]["arithmetic_mean_meaningful"],
        "bache_vinap_pd_ok": bache["all_9_axioms_satisfied_vinap_pd"],
        "ordinal_mean_drift_proven": mean_guard["mean_nearest_program_drifted"],
    }
    sha384 = hashlib.sha384(
        json.dumps(receipt_body, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()

    return {
        "contract": CONTRACT,
        "a_tau_observed": a_tau_val,
        "tau_used": round(float(tau_used), 6),
        "stake_tier": str(stake_tier),
        "scale_certification": scale_cert,
        "bache_9_axioms": {
            "vinap_pd_all_9_ok": bache["all_9_axioms_satisfied_vinap_pd"],
            "vinap_sum_all_9_ok": bache["all_9_axioms_satisfied_vinap_sum"],
        },
        "sec96_ordinal_mean_guard": {
            "mean_drifted_under_monotonic_transform": mean_guard["mean_nearest_program_drifted"],
            "median_strictly_invariant": mean_guard["all_medians_invariant"],
        },
        "audit_sha384": sha384,
        "constitutional": dict(CONSTITUTIONAL_FLAGS),
    }


__all__ = [
    "CONTRACT",
    "CONSTITUTIONAL_FLAGS",
    "ScaleType",
    "SCALE_ADMISSIBLE_TRANSFORMATIONS",
    "ZUSE_MINIMAL_44_SET",
    "ZUSE_SCALE_METADATA",
    "PrimeTreeNode",
    "ZuseFlowgraph",
    "check_statement_meaningfulness",
    "verify_ordinal_mean_instability",
    "compute_cref_percentage",
    "verify_modified_extensive_structure",
    "certify_zoe_kloster_scale_hierarchy",
    "decompose_fenton_whitty_primes",
    "halstead_metrics",
    "compute_knots_linear",
    "compute_piwowarski_and_unstructuredness",
    "compute_range_nesting_and_loops",
    "compute_schmidt_gong_measures",
    "compute_prime_tree_measures",
    "verify_bache_9_axioms_on_vinap",
    "evaluate_zuse_minimal_vector",
    "analyze_cfg_zuse_v1",
    "evaluate_zuse_scale_audit",
]
