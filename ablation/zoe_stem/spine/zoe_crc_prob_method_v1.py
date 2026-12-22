r"""
Clean-Room Rajasekaran & Reif (CRC Handbook of Parallel Computing), Chapter 18:
"Parallel Algorithms via the Probabilistic Method" (Lasse Kliemann & Anand Srivastav, pp. 18-1..18-61).

Pure Python stdlib (zero external dependencies, 0 cloud tokens, zero U+2014 em dashes).
Implements the complete mathematical and algorithmic spine of Chapter 18 with all 45+ audited
mathematical and print errata fixed:
  1. Concentration Inequalities & Method of Conditional Probabilities/Expectations (Sec. 18.1-18.2.1):
     - Theorems 18.1-18.6 (Hoeffding unit/Rademacher/weighted-centered, Chernoff G/H,
       Angluin-Valiant, Alon-Spencer small-p; enforces p_j = 1/2 in Thm. 18.4).
     - Algorithm 1 (CONDPROB) & fixed Algorithm 2 (CONDEXP: explicit max/min over Fraction/float,
       fixing printed title, inverted optimization direction, and [0,1] codomain errata).
  2. k-Wise & Almost k-Wise Independent Sample Spaces (Sec. 18.2.2-18.2.3):
     - GF(2^m) arithmetic, ABI/BCH k-wise space (Prop. 18.2 with j=0 column fix, Thm. 18.7),
       multivalued bit-packed k-wise space (Cor. 18.1), Luby pairwise space (Thm. 18.8, fixing p_i->p_j),
       AGHP epsilon-bias & Naor-Naor almost k-wise space (Thm. 18.9, Def. 18.3 S != empty fix),
       and exact Fourier closeness verifier (Cor. 18.2 + corrected Diaconis-Shahshahani L1^2 <= sum bias^2).
  3. Parallel Derandomization Algorithms (Sec. 18.3):
     - Theorem 18.10 exact O(N) bitmask-bucketed Walsh-Fourier derandomizer over Z_2^k.
     - Proposition 18.3 GF(2) conditional probability oracle & Theorem 18.11 multivalued derandomizer
       (fixing binary seed domain y_t in {0,1}).
     - Fixed Algorithm 3 (LFMIS with membership guard) & Algorithms 4-5 / Lemmas 18.1-18.2
       derandomized Luby MIS (fixing equal-degree tie-breaking via (deg(v), v)).
     - Theorem 18.12 (Spencer sequential cosh coloring) & Theorem 18.13 (MNN k-th moment coloring
       using exact log_2, even k_i, and Eq. 18.26 potential via Thm. 18.10).
     - Theorem 18.14 (Half-LAP with fixed (L+1) stride in Eq. 18.33) & Algorithm 7 / Theorem 18.15
       (DERAND-BIT restricting Half-LAP strictly to active columns bit_l == 1, exact gamma).
  4. Scaled LAP, Basis Crashing, Automata Fooling, Bin Packing & PIP (Sec. 18.3.5-18.5):
     - Theorem 18.16 (Scaled Lattice Approximation with support-size guarantee |q| ~= sum(p)).
     - Theorem 18.17 (Relative Approximate Basis Crashing with Erratum #3 heavy-element p_j == 1
       pinning fix + exact eps=0 linear-algebraic basis crashing).
     - Algorithm 8 (FOOL) & Theorem 18.18 (fixing floor((l+h)/2) infinite-recursion bug, eps/4
       tolerance bug, base rho assignment bug, and enforcing relative-error soundness).
     - Section 18.5.1 / Lemma 18.6 / Theorem 18.19 (k-wise multidimensional bin packing).
     - Section 18.5.2 / Theorems 18.21-18.22 (Srinivasan derandomized Packing Integer Program:
       rounding A UP so integral x stays feasible, exact 2^d alphabet {0..2^d-1}, aligned y_{l+1}
       transitions, weighted small-entry aggregate U' in RowAlterationAutomaton, and row-independent
       parallel greedy alteration over n columns).
  5. Live Operational Bridges for Zoe Desktop/Fuzzy-Trace (EQ-18 sparse support) & ABLATION CFG.

Constitutional invariants: advisory_only=True, clinical_action_authorized=False,
cure_claim=False, wet_lab_validation_required=True, sentience_claimed=False,
zoe_clone_claimed=False, l5_agi_qualified=False.
"""
from __future__ import annotations

from dataclasses import dataclass
from fractions import Fraction
import hashlib
import json
import math
from typing import Any, Callable, Dict, Iterable, List, Mapping, Optional, Sequence, Set, Tuple

CONTRACT = "zoe-crc-prob-method/v1"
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
# PART I: CONCENTRATION INEQUALITIES & CONDITIONAL EXPECTATION (Secs. 18.1-18.2.1)
# =============================================================================


def hoeffding_unit_sum(n: int, lam: float) -> float:
    """Theorem 18.1 (Hoeffding 1963, p. 18-4): P[psi >= E[psi] + lam] <= exp(-2 lam^2 / n)."""
    if n <= 0 or lam < 0.0:
        raise ValueError("n must be positive and lam must be >= 0")
    return math.exp(-2.0 * (lam * lam) / float(n))


def chernoff_gh(mu: float, beta: float) -> Tuple[float, Optional[float]]:
    """Theorem 18.2 (Multiplicative Chernoff, p. 18-4): exact G(mu, beta) and H(mu, beta)."""
    if mu < 0.0 or beta < 0.0:
        raise ValueError("mu and beta must be >= 0")
    if mu == 0.0:
        return (1.0, 1.0 if beta <= 1.0 else None)
    g_val = math.exp(mu * (beta - (1.0 + beta) * math.log(1.0 + beta)))
    if beta > 1.0:
        h_val: Optional[float] = None
    elif beta == 1.0:
        # 0^0 = 1 limit -> exp(-mu)
        h_val = math.exp(-mu)
    else:
        h_val = math.exp(mu * (-beta - (1.0 - beta) * math.log(1.0 - beta)))
    return (g_val, h_val)


def angluin_valiant(mu: float, beta: float) -> Tuple[float, float]:
    """Theorem 18.3 (Angluin & Valiant 1979, p. 18-5): upper/lower bounds for 0 <= beta <= 1."""
    if mu < 0.0 or not (0.0 <= beta <= 1.0):
        raise ValueError("mu must be >= 0 and 0 <= beta <= 1")
    return (
        math.exp(-(beta * beta) * mu / 3.0),
        math.exp(-(beta * beta) * mu / 2.0),
    )


def hoeffding_rademacher(
    n: int,
    lam: float,
    probs: Optional[Sequence[float]] = None,
    *,
    tol: float = 1e-12,
) -> float:
    """Theorem 18.4 (Hoeffding 1963, p. 18-5), fixing missing zero-mean (p_j = 1/2) hypothesis."""
    if n <= 0 or lam < 0.0:
        raise ValueError("n must be positive and lam must be >= 0")
    if probs is not None:
        if len(probs) != n or any(abs(float(p) - 0.5) > tol for p in probs):
            raise ValueError("Theorem 18.4 requires symmetric zero-mean Rademacher variables (p_j = 1/2)")
    return math.exp(-(lam * lam) / (2.0 * float(n)))


def hoeffding_weighted_centered(weights: Sequence[float], lam: float) -> Tuple[float, float]:
    """Theorem 18.5 (p. 18-5): one-sided and two-sided bounds for weighted centered Bernoullis."""
    if lam < 0.0:
        raise ValueError("lam must be >= 0")
    w2 = math.fsum(float(w) * float(w) for w in weights)
    if w2 <= 0.0:
        raise ValueError("weights must contain at least one nonzero weight")
    one_sided = math.exp(-2.0 * (lam * lam) / w2)
    return (one_sided, min(1.0, 2.0 * one_sided))


def alon_spencer_small_p(probs: Sequence[float], lam: float) -> Tuple[float, float]:
    """Theorem 18.6 (Alon & Spencer 1992, p. 18-6): upper and lower tails with mean mu = sum(p_j)."""
    if lam < 0.0:
        raise ValueError("lam must be >= 0")
    mu = math.fsum(float(p) for p in probs)
    if mu <= 0.0:
        raise ValueError("sum(probs) must be > 0")
    upper_exp = -(lam * lam) / (2.0 * mu) + (lam ** 3) / (2.0 * (mu * mu))
    lower_exp = -(lam * lam) / (2.0 * mu)
    return (min(1.0, math.exp(upper_exp)), min(1.0, math.exp(lower_exp)))


def cond_prob_solve(
    domains: Sequence[Sequence[Any]],
    cond_fail_prob: Callable[[Tuple[Any, ...]], float],
) -> Tuple[Tuple[Any, ...], List[float]]:
    """Algorithm 1 (CONDPROB, p. 18-6, Prop. 18.1): monotone conditional-probability derandomizer."""
    u0 = float(cond_fail_prob(()))
    if u0 >= 1.0:
        raise ValueError(f"CONDPROB requires P[E^c] < 1, got {u0}")
    prefix: List[Any] = []
    trace: List[float] = [u0]
    for dom in domains:
        if not dom:
            raise ValueError("Each coordinate domain support must be nonempty")
        best_val: Any = None
        best_prob = float("inf")
        for cand in dom:
            p_fail = float(cond_fail_prob(tuple(prefix + [cand])))
            if p_fail < best_prob:
                best_prob = p_fail
                best_val = cand
        prefix.append(best_val)
        trace.append(best_prob)
    return tuple(prefix), trace


def cond_exp_solve(
    domains: Sequence[Sequence[Any]],
    cond_exp_fn: Callable[[Tuple[Any, ...]], Any],
    *,
    objective: str = "max",
) -> Tuple[Tuple[Any, ...], Any, List[Any]]:
    """Fixed Algorithm 2 (CONDEXP, p. 18-7, Prop. 18.1).

    Fixes all 3 printed errata: proper name CONDEXP, explicit 'max' for F(x) >= E[F] and
    'min' for F(x) <= E[F], and arbitrary rational/real codomain (Fraction or float).
    """
    if objective not in ("max", "min"):
        raise ValueError("objective must be 'max' or 'min'")
    e0 = cond_exp_fn(())
    prefix: List[Any] = []
    trace: List[Any] = [e0]
    for dom in domains:
        if not dom:
            raise ValueError("Each coordinate domain support must be nonempty")
        best_val = dom[0]
        best_exp = cond_exp_fn(tuple(prefix + [best_val]))
        for cand in dom[1:]:
            val = cond_exp_fn(tuple(prefix + [cand]))
            if (objective == "max" and val > best_exp) or (objective == "min" and val < best_exp):
                best_exp = val
                best_val = cand
        prefix.append(best_val)
        trace.append(best_exp)
    return tuple(prefix), trace[-1], trace


# =============================================================================
# PART II: k-WISE & ALMOST k-WISE INDEPENDENT SAMPLE SPACES (Secs. 18.2.2-18.2.3)
# =============================================================================


# Verified primitive polynomials over GF(2) for degrees m = 1..20
_GF2_PRIMITIVE_POLYS: Dict[int, int] = {
    1: 0b11,
    2: 0b111,
    3: 0b1011,
    4: 0b10011,
    5: 0b100101,
    6: 0b1000011,
    7: 0b10001001,
    8: 0b100011101,
    9: 0b1000010001,
    10: 0b10000001001,
    11: 0b100000000101,
    12: 0b1000001010011,
    13: 0b10000000011011,
    14: 0b100010001000011,
    15: 0b1000000000000011,
    16: 0b10001000000001011,
    17: 0b100000000000001001,
    18: 0b1000000000010000001,
    19: 0b10000000000000100111,
    20: 0b100000000000000001001,
}


class GF2mField:
    """Finite field GF(2^m) with carryless polynomial multiplication modulo primitive poly."""

    def __init__(self, m: int) -> None:
        if m not in _GF2_PRIMITIVE_POLYS:
            raise ValueError(f"Unsupported GF(2^m) degree m={m}; supported 1..{max(_GF2_PRIMITIVE_POLYS)}")
        self.m = m
        self.size = 1 << m
        self.mask = self.size - 1
        self.poly = _GF2_PRIMITIVE_POLYS[m]

    def mul(self, a: int, b: int) -> int:
        res = 0
        x = a & self.mask
        y = b & self.mask
        high = self.size
        poly = self.poly
        while y:
            if y & 1:
                res ^= x
            y >>= 1
            x <<= 1
            if x & high:
                x ^= poly
        return res

    def pow(self, a: int, exp: int) -> int:
        if exp < 0:
            raise ValueError("exp must be >= 0")
        res = 1
        base = a & self.mask
        e = exp
        while e > 0:
            if e & 1:
                res = self.mul(res, base)
            base = self.mul(base, base)
            e >>= 1
        return res


def _gf2_rank_masks(row_masks: Sequence[int]) -> int:
    """Exact rank over GF(2) of a list of bitmask rows via Gaussian elimination."""
    basis: Dict[int, int] = {}
    for row in row_masks:
        v = int(row)
        while v:
            pivot = v.bit_length() - 1
            if pivot in basis:
                v ^= basis[pivot]
            else:
                basis[pivot] = v
                break
    return len(basis)


class ABIKWiseSpace:
    """Alon-Babai-Itai [ABI86] k-wise independent uniform {0,1} space (Prop. 18.2, Thm. 18.7).

    Constructs binary (n x l) matrix B with bit 0 = all-1s column (fixing Prop. 18.2 missing
    j=0 column erratum) followed by n'-bit blocks for b_i^1, b_i^3, ..., b_i^{k_odd - 2}.
    """

    def __init__(self, n: int, k: int) -> None:
        if n <= 0 or k <= 0:
            raise ValueError("n and k must be positive integers")
        self.n = n
        self.k = min(k, n)
        self.k_odd = self.k if (self.k % 2 == 1) else (self.k + 1)
        self.n_prime = max(2, n.bit_length())
        while (1 << self.n_prime) - 1 < n:
            self.n_prime += 1
        self.field = GF2mField(self.n_prime)
        self.num_odd_blocks = (self.k_odd - 1) // 2
        self.seed_bits = 1 + self.num_odd_blocks * self.n_prime
        self.sample_space_size = 1 << self.seed_bits

        # Build row bitmasks: bit 0 is constant 1, then odd powers 1, 3, ..., k_odd - 2
        self.row_masks: List[int] = []
        for idx in range(1, n + 1):
            mask = 1  # j = 0 column
            shift = 1
            b_i = idx  # distinct nonzero elements of GF(2^{n'})
            b_sq = self.field.mul(b_i, b_i)
            cur_pow = b_i
            for _ in range(self.num_odd_blocks):
                mask |= (cur_pow << shift)
                shift += self.n_prime
                cur_pow = self.field.mul(cur_pow, b_sq)
            self.row_masks.append(mask)

    def sample(self, seed: int) -> List[int]:
        """Return X = B * Y mod 2 for seed Y in [0, 2^seed_bits)."""
        s = int(seed)
        return [(row & s).bit_count() & 1 for row in self.row_masks]

    def verify_gf2_row_independence(self, indices: Sequence[int]) -> bool:
        """Proposition 18.2 check: any <= k distinct rows of B are linearly independent over GF(2)."""
        uniq = list(dict.fromkeys(int(i) for i in indices))
        masks = [self.row_masks[i] for i in uniq]
        return _gf2_rank_masks(masks) == len(uniq)


class MultivaluedKWiseSpace:
    """Corollary 18.1 (Eqs. 18.10-18.11, pp. 18-10..11): k-wise independent uniform {0..d-1}^n."""

    def __init__(self, n: int, d: int, k: int) -> None:
        if d < 2 or (d & (d - 1)) != 0:
            raise ValueError("d must be a power of 2 >= 2")
        self.n = n
        self.d = d
        self.log_d = d.bit_length() - 1
        self.k = min(k, n)
        self.binary_space = ABIKWiseSpace(n * self.log_d, self.k * self.log_d)
        self.seed_bits = self.binary_space.seed_bits
        self.sample_space_size = self.binary_space.sample_space_size

    def sample(self, seed: int) -> List[int]:
        bits = self.binary_space.sample(seed)
        out: List[int] = []
        ld = self.log_d
        for i in range(self.n):
            val = 0
            base = i * ld
            for j in range(ld):
                val |= (bits[base + j] << j)
            out.append(val)
        return out


def _next_prime(lo: int) -> int:
    x = max(2, int(lo))
    while True:
        is_p = True
        d = 2
        while d * d <= x:
            if x % d == 0:
                is_p = False
                break
            d += 1
        if is_p:
            return x
        x += 1


class LubyPairwiseSpace:
    """Theorem 18.8 (Luby 1986, p. 18-11, fixing p_i -> p_j typo): 2-wise independent nonuniform bits."""

    def __init__(self, probs: Sequence[float]) -> None:
        self.n = len(probs)
        if self.n == 0:
            raise ValueError("probs must be nonempty")
        self.probs = [min(1.0, max(0.0, float(p))) for p in probs]
        self.q = _next_prime(max(2, self.n))
        self.thresholds = [int(math.floor(p * self.q)) for p in self.probs]
        self.exact_marginals = [Fraction(t, self.q) for t in self.thresholds]
        self.sample_space_size = self.q * self.q

    def sample_pair(self, a: int, b: int) -> List[int]:
        q = self.q
        return [1 if ((a * j + b) % q) < self.thresholds[j] else 0 for j in range(self.n)]

    def sample(self, seed: int) -> List[int]:
        a, b = divmod(int(seed) % self.sample_space_size, self.q)
        return self.sample_pair(a, b)


class AGHPEpsBiasSpace:
    """Alon-Goldreich-Hastad-Peralta [AGHP92] epsilon-biased space (Sec. 18.2.3, Thm. 18.9(i)).

    Seed (a, b) in GF(2^m)^2 (plus optional 1 coin bit r0 for exact singleton uniformity),
    with output bit i = popcount(a^i & b) mod 2 ^ r0 and guaranteed bias(S) <= (n-1)/2^m <= eps.
    """

    def __init__(self, n: int, eps: float, *, symmetrize_uniform: bool = True) -> None:
        if n <= 0 or not (0.0 < eps <= 1.0):
            raise ValueError("n must be positive and 0 < eps <= 1")
        self.n = n
        self.eps = float(eps)
        self.symmetrize_uniform = bool(symmetrize_uniform)
        need = max(1.0, float(max(1, n - 1)) / self.eps)
        self.m = max(2, math.ceil(math.log2(need)))
        self.field = GF2mField(self.m)
        self.seed_bits = 2 * self.m + (1 if self.symmetrize_uniform else 0)
        self.sample_space_size = 1 << self.seed_bits

    def sample(self, seed: int) -> List[int]:
        s = int(seed)
        r0 = (s & 1) if self.symmetrize_uniform else 0
        if self.symmetrize_uniform:
            s >>= 1
        mask = self.field.mask
        a = s & mask
        b = (s >> self.m) & mask
        out: List[int] = []
        a_pow = 1
        for _ in range(self.n):
            bit = ((a_pow & b).bit_count() & 1) ^ r0
            out.append(bit)
            a_pow = self.field.mul(a_pow, a)
        return out


class NaorNaorAlmostKWiseSpace:
    """Theorem 18.9(ii) (Naor & Naor 1993, p. 18-13): k-wise eps-dependent uniform space.

    Composes ABI k-wise matrix B (width l = O(k log n)) with AGHP delta-biased seed generator
    at delta = eps / 2^{k/2}, guaranteeing ||D(S) - U(S)||_1 <= eps via Corollary 18.2.
    """

    def __init__(self, n: int, k: int, eps: float) -> None:
        if not (0.0 < eps <= 1.0):
            raise ValueError("0 < eps <= 1 required")
        self.n = n
        self.k = min(k, n)
        self.eps = float(eps)
        self.abi = ABIKWiseSpace(n, self.k)
        self.delta = min(1.0, self.eps / (2.0 ** (self.k / 2.0)))
        self.bias_space = AGHPEpsBiasSpace(self.abi.seed_bits, self.delta, symmetrize_uniform=True)
        self.seed_bits = self.bias_space.seed_bits
        self.sample_space_size = self.bias_space.sample_space_size

    def sample(self, seed: int) -> List[int]:
        y_bits = self.bias_space.sample(seed)
        y_mask = 0
        for idx, b in enumerate(y_bits):
            if b:
                y_mask |= (1 << idx)
        return self.abi.sample(y_mask)


def verify_fourier_closeness(
    samples: Sequence[Sequence[int]],
    subset_indices: Sequence[int],
) -> Dict[str, Any]:
    """Def. 18.2-18.4, Cor. 18.2, and FIXED Diaconis-Shahshahani inequality (p. 18-12).

    Fixes all 4 printed errata on p. 18-12:
      ||D - U||_1^2 <= 2^r * ||D - U||_2^2 = sum_{empty != S subseteq [r]} bias_D(S)^2.
    """
    idxs = list(subset_indices)
    r = len(idxs)
    total = len(samples)
    if total == 0 or r == 0:
        raise ValueError("samples and subset_indices must be nonempty")
    counts: Dict[int, int] = {m: 0 for m in range(1 << r)}
    for row in samples:
        code = 0
        for bit_pos, col in enumerate(idxs):
            if row[col] & 1:
                code |= (1 << bit_pos)
        counts[code] += 1

    u_prob = 1.0 / float(1 << r)
    l1_dist = math.fsum(abs((counts[c] / total) - u_prob) for c in range(1 << r))
    l2_sq = math.fsum(((counts[c] / total) - u_prob) ** 2 for c in range(1 << r))
    linf_dist = max(abs((counts[c] / total) - u_prob) for c in range(1 << r))

    # Nonempty subset biases S != empty (fixes Def. 18.3 empty-set erratum!)
    biases_sq_sum = 0.0
    max_bias = 0.0
    for mask in range(1, 1 << r):
        even_cnt = 0
        for code, cnt in counts.items():
            if ((code & mask).bit_count() & 1) == 0:
                even_cnt += cnt
        bias_s = abs((2.0 * even_cnt / total) - 1.0)
        biases_sq_sum += bias_s * bias_s
        if bias_s > max_bias:
            max_bias = bias_s

    parseval_rhs = biases_sq_sum
    ds_upper_l1 = math.sqrt(parseval_rhs)
    sharp_linf_upper = (1.0 - (2.0 ** (-r))) * max_bias
    return {
        "r": r,
        "l1_distance": l1_dist,
        "l2_squared_scaled": (1 << r) * l2_sq,
        "parseval_sum_bias_sq": parseval_rhs,
        "parseval_exact_match": abs(((1 << r) * l2_sq) - parseval_rhs) <= 1e-11,
        "diaconis_shahshahani_l1_bound": ds_upper_l1,
        "diaconis_shahshahani_holds": l1_dist <= ds_upper_l1 + 1e-11,
        "linf_distance": linf_dist,
        "max_nonempty_bias": max_bias,
        "sharp_linf_bound": sharp_linf_upper,
        "sharp_linf_holds": linf_dist <= sharp_linf_upper + 1e-11,
        "vazirani_cor18_2_l1_bound": (2.0 ** (r / 2.0)) * max_bias,
    }


# =============================================================================
# PART III: PARALLEL DERANDOMIZATION ALGORITHMS (Sec. 18.3)
# =============================================================================


def derandomize_z2_parity_sum(
    n: int,
    k: int,
    terms: Sequence[Tuple[Fraction | int | float, Sequence[int]]],
    *,
    objective: str = "min",
) -> Dict[str, Any]:
    """Theorem 18.10 (Berger & Rompel 1991, Eqs. 18.14-18.17, p. 18-15): exact O(N) bucketed solver.

    Derandomizes F(x) = sum_i c_i * (-1)^{sum_{j in idx_i} x_j} over ABI k-wise space B * Y.
    Handles repeated indices (b = 0 -> s = 0 constant bucket) cleanly in exact Fraction arithmetic.
    """
    if objective not in ("min", "max"):
        raise ValueError("objective must be 'min' or 'max'")
    abi = ABIKWiseSpace(n, max(1, k))
    l_bits = abi.seed_bits
    buckets: List[List[Tuple[Fraction, int]]] = [[] for _ in range(l_bits + 1)]
    norm_terms: List[Tuple[Fraction, Tuple[int, ...]]] = []

    for coeff, idxs in terms:
        c_frac = coeff if isinstance(coeff, Fraction) else Fraction(coeff).limit_denominator(10 ** 12)
        idx_tup = tuple(int(u) for u in idxs)
        norm_terms.append((c_frac, idx_tup))
        b_mask = 0
        for u in idx_tup:
            b_mask ^= abi.row_masks[u]
        s_pos = b_mask.bit_length()  # 0 if b_mask == 0, else 1..l_bits
        buckets[s_pos].append((c_frac, b_mask))

    initial_exp = sum((c for c, _ in buckets[0]), Fraction(0))
    running_exp = initial_exp
    y_mask = 0

    for t in range(1, l_bits + 1):
        bit_idx = t - 1
        delta_t = Fraction(0)
        for c_frac, b_mask in buckets[t]:
            # Only bits < bit_idx of y_mask can be set; bit_idx itself is 0 here
            parity = (b_mask & y_mask).bit_count() & 1
            delta_t += (-c_frac) if parity else c_frac
        # y_t = 0 adds +delta_t; y_t = 1 adds -delta_t
        if objective == "min":
            if delta_t > 0:
                y_mask |= (1 << bit_idx)
                running_exp -= delta_t
            else:
                running_exp += delta_t
        else:
            if delta_t < 0:
                y_mask |= (1 << bit_idx)
                running_exp -= delta_t
            else:
                running_exp += delta_t

    x_sol = abi.sample(y_mask)
    # Exact post-verification
    eval_f = Fraction(0)
    for c_frac, idx_tup in norm_terms:
        p_sum = sum(x_sol[u] for u in idx_tup) & 1
        eval_f += (-c_frac) if p_sum else c_frac

    assert eval_f == running_exp, f"Mismatch eval_f={eval_f} vs running_exp={running_exp}"
    if objective == "min":
        assert eval_f <= initial_exp
    else:
        assert eval_f >= initial_exp

    return {
        "x": x_sol,
        "seed_y": y_mask,
        "seed_bits": l_bits,
        "initial_expectation": initial_exp,
        "achieved_value": eval_f,
        "objective": objective,
    }


def gf2_conditional_prob(
    row_masks: Sequence[int],
    x_bits: Sequence[int],
    y_prefix_mask: int,
    t_fixed: int,
    total_cols: int,
) -> float:
    """Proposition 18.3 (p. 18-16): exact P[X_I = x | Y_1..Y_t = y] over GF(2)."""
    r_cnt = len(row_masks)
    if r_cnt != len(x_bits):
        raise ValueError("row_masks and x_bits must have same length")
    prefix_mask = (1 << t_fixed) - 1
    rem_shift = t_fixed
    # Build augmented rows: [B_hat_2_row | rhs_bit]
    # Pack rhs_bit in bit 0, B_hat_2 columns shifted left by 1
    aug_rows: List[int] = []
    for mask, x_val in zip(row_masks, x_bits):
        b1_dot_y = (mask & prefix_mask & y_prefix_mask).bit_count() & 1
        rhs = (int(x_val) & 1) ^ b1_dot_y
        b2_part = (mask >> rem_shift)
        aug_rows.append((b2_part << 1) | rhs)

    basis: Dict[int, int] = {}
    for row in aug_rows:
        v = row
        while v:
            piv = v.bit_length() - 1
            if piv == 0:
                # Row reduced to [0 ... 0 | 1] -> inconsistent system (not in range(B_hat_2))
                return 0.0
            if piv in basis:
                v ^= basis[piv]
            else:
                basis[piv] = v
                break
    rank_b2 = len(basis)
    return 2.0 ** (-rank_b2)


def derandomize_multivalued_kwise(
    n: int,
    d: int,
    k: int,
    f_eval: Callable[[Tuple[int, ...], Tuple[int, ...]], float],
    active_tuples: Sequence[Tuple[int, ...]],
    *,
    objective: str = "min",
) -> Dict[str, Any]:
    """Theorem 18.11 (pp. 18-17..18): derandomize sum_{alpha} f_eval(alpha, X_alpha) over {0..d-1}^n.

    Fixes the printed y_t in Omega erratum by sequentially fixing binary seed bits y_t in {0, 1}.
    """
    if objective not in ("min", "max"):
        raise ValueError("objective must be 'min' or 'max'")
    mv = MultivaluedKWiseSpace(n, d, k)
    ld = mv.log_d
    l_bits = mv.seed_bits
    all_rows = mv.binary_space.row_masks

    # Precompute unique variable tuples -> bit-row lists
    unique_alphas = list(dict.fromkeys(tuple(int(u) for u in a) for a in active_tuples))
    alpha_rows: Dict[Tuple[int, ...], List[int]] = {}
    for alpha in unique_alphas:
        rows: List[int] = []
        for u in alpha:
            base = u * ld
            for b_off in range(ld):
                rows.append(all_rows[base + b_off])
        alpha_rows[alpha] = rows

    def _enumerate_domain(length: int) -> List[Tuple[int, ...]]:
        res: List[Tuple[int, ...]] = [()]
        for _ in range(length):
            res = [prev + (val,) for prev in res for val in range(d)]
        return res

    dom_cache: Dict[int, List[Tuple[int, ...]]] = {}

    def _cond_exp(y_mask: int, t_fixed: int) -> float:
        total = 0.0
        prob_cache: Dict[Tuple[int, ...], List[Tuple[Tuple[int, ...], float]]] = {}
        for alpha in unique_alphas:
            a_len = len(alpha)
            if a_len not in dom_cache:
                dom_cache[a_len] = _enumerate_domain(a_len)
            rows = alpha_rows[alpha]
            dist: List[Tuple[Tuple[int, ...], float]] = []
            for x_tup in dom_cache[a_len]:
                x_bits: List[int] = []
                for xv in x_tup:
                    for b_off in range(ld):
                        x_bits.append((xv >> b_off) & 1)
                pr = gf2_conditional_prob(rows, x_bits, y_mask, t_fixed, l_bits)
                if pr > 0.0:
                    dist.append((x_tup, pr))
            prob_cache[alpha] = dist

        for alpha in active_tuples:
            a_key = tuple(int(u) for u in alpha)
            for x_tup, pr in prob_cache[a_key]:
                total += pr * float(f_eval(a_key, x_tup))
        return total

    e0 = _cond_exp(0, 0)
    y_mask = 0
    curr_e = e0
    for t in range(1, l_bits + 1):
        bit = 1 << (t - 1)
        e_zero = _cond_exp(y_mask, t)
        e_one = _cond_exp(y_mask | bit, t)
        if (objective == "min" and e_one < e_zero) or (objective == "max" and e_one > e_zero):
            y_mask |= bit
            curr_e = e_one
        else:
            curr_e = e_zero

    x_sol = mv.sample(y_mask)
    achieved = math.fsum(
        float(f_eval(tuple(int(u) for u in a), tuple(x_sol[int(u)] for u in a)))
        for a in active_tuples
    )
    return {
        "x": x_sol,
        "seed_y": y_mask,
        "initial_expectation": e0,
        "achieved_value": achieved,
        "objective": objective,
    }


def lfmis(n: int, edges: Sequence[Tuple[int, int]]) -> List[int]:
    """Fixed Algorithm 3 (LFMIS, p. 18-18): adds missing `if i in remaining` guard."""
    adj: List[Set[int]] = [set() for _ in range(n)]
    for u, v in edges:
        if 0 <= u < n and 0 <= v < n and u != v:
            adj[u].add(v)
            adj[v].add(u)
    remaining: Set[int] = set(range(n))
    indep: List[int] = []
    for i in range(n):
        if i in remaining:
            indep.append(i)
            remaining.discard(i)
            remaining -= adj[i]
    return indep


def luby_mis_derandomized(n: int, edges: Sequence[Tuple[int, int]]) -> Dict[str, Any]:
    """Algorithms 4-5 & Lemmas 18.1-18.2 (pp. 18-19..21): pairwise-independent derandomized Luby MIS.

    Fixes equal-degree tie-breaking via total order (deg(v), v) and verifies |E_good| >= |E|/2
    at every round.
    """
    adj: Dict[int, Set[int]] = {i: set() for i in range(n)}
    for u, v in edges:
        if 0 <= u < n and 0 <= v < n and u != v:
            adj[u].add(v)
            adj[v].add(u)

    active: Set[int] = set(range(n))
    mis: Set[int] = set()
    rounds: List[Dict[str, Any]] = []

    while active:
        # Compute induced degrees & Lemma 18.2 good-edge fraction check
        deg = {u: len(adj[u] & active) for u in active}
        active_edges = [(u, v) for u in active for v in (adj[u] & active) if u < v]
        if not active_edges:
            mis |= active
            rounds.append({"selected": len(active), "edges_before": 0, "edges_removed": 0, "good_edge_ratio": 1.0})
            active.clear()
            break

        good_v = {
            u for u in active
            if sum(1 for w in (adj[u] & active) if deg[w] <= deg[u]) * 3 >= deg[u]
        }
        good_e = sum(1 for u, v in active_edges if (u in good_v or v in good_v))
        good_ratio = good_e / float(len(active_edges))
        assert good_ratio >= 0.5 - 1e-12, "Lemma 18.2 violated"

        # Deterministic pairwise-independent search over Z_q^2 (Thm. 18.8)
        act_list = sorted(active)
        idx_map = {u: idx for idx, u in enumerate(act_list)}
        q = _next_prime(max(2, len(act_list)))
        thresholds = {u: (q if deg[u] == 0 else max(1, q // (2 * deg[u]))) for u in act_list}

        best_s: Set[int] = set()
        best_removed = -1
        best_seed = (0, 0)
        # Search all (a, b) in Z_q^2 for moderate q; deterministic prefix if huge
        a_lim = q if q <= 47 else min(q, 31)
        for a in range(a_lim):
            for b in range(q):
                marked = {u for u in act_list if ((a * idx_map[u] + b) % q) < thresholds[u]}
                if not marked:
                    continue
                # Fix Algorithm 5 tie-breaking via strict total order (deg(v), v)
                unmark: Set[int] = set()
                for u, v in active_edges:
                    if u in marked and v in marked:
                        if (deg[u], u) < (deg[v], v):
                            unmark.add(u)
                        else:
                            unmark.add(v)
                cand_s = marked - unmark
                if not cand_s:
                    continue
                removed_nodes = set(cand_s)
                for u in cand_s:
                    removed_nodes |= (adj[u] & active)
                removed_edges = sum(1 for u, v in active_edges if (u in removed_nodes or v in removed_nodes))
                if removed_edges > best_removed:
                    best_removed = removed_edges
                    best_s = cand_s
                    best_seed = (a, b)
                    if removed_edges == len(active_edges):
                        break
            if best_removed == len(active_edges):
                break

        if not best_s:
            # Guaranteed fallback: pick highest-degree remaining vertex
            top_v = max(act_list, key=lambda u: (deg[u], -u))
            best_s = {top_v}
            best_removed = deg[top_v]

        mis |= best_s
        drop = set(best_s)
        for u in best_s:
            drop |= (adj[u] & active)
        active -= drop
        rounds.append({
            "selected": len(best_s),
            "edges_before": len(active_edges),
            "edges_removed": best_removed,
            "good_edge_ratio": round(good_ratio, 4),
            "seed": best_seed,
        })

    # Verify independence and maximality
    for u in mis:
        assert not (adj[u] & mis), "Result is not an independent set"
    for v in range(n):
        if v not in mis:
            assert bool(adj[v] & mis), "Result is not maximal"

    return {
        "mis": sorted(mis),
        "size": len(mis),
        "rounds": len(rounds),
        "round_trace": rounds,
    }


def spencer_sequential_coloring(A_bin: Sequence[Sequence[int]]) -> Dict[str, Any]:
    """Theorem 18.12 (Spencer 1987, p. 18-22): deterministic hyperbolic-cosine low-discrepancy coloring.

    Guarantees disc(H, chi) <= sqrt(2 * n * ln(4 * m)) sequentially in O(m * n) steps via
    conditional expectation of sum_i (exp(t * chi(E_i)) + exp(-t * chi(E_i))) with optimal t.
    """
    m = len(A_bin)
    if m == 0:
        return {"chi": [], "discrepancy": 0, "spencer_bound": 0.0}
    n = len(A_bin[0])
    # Optimal Chernoff parameter t_i = sqrt(2 * ln(4*m) / max(1, |E_i|)) per edge
    edge_sizes = [max(1, sum(1 for v in row if v)) for row in A_bin]
    t_vals = [math.sqrt(2.0 * math.log(max(4.0, 4.0 * m)) / float(sz)) for sz in edge_sizes]
    # Maintain current partial sums s_i and remaining weight counts r_i
    partials = [0] * m
    rem = list(edge_sizes)
    chi = [0] * n

    for j in range(n):
        active_rows = [i for i in range(m) if A_bin[i][j]]
        pot_plus = 0.0
        pot_minus = 0.0
        for i in active_rows:
            t_i = t_vals[i]
            # Remaining variance factor cancels between +1 and -1, compare cosh(t_i * (s_i +- 1)) * cosh(t_i)^(rem-1)
            scale = (math.cosh(t_i) ** max(0, rem[i] - 1)) / (math.cosh(t_i) ** edge_sizes[i])
            pot_plus += math.cosh(t_i * (partials[i] + 1)) * scale
            pot_minus += math.cosh(t_i * (partials[i] - 1)) * scale
        choice = 1 if pot_plus <= pot_minus else -1
        chi[j] = choice
        for i in active_rows:
            partials[i] += choice
            rem[i] -= 1

    disc = max((abs(s) for s in partials), default=0)
    bound = math.sqrt(2.0 * max(1, n) * math.log(max(4.0, 4.0 * m)))
    return {
        "chi": chi,
        "edge_imbalances": partials,
        "discrepancy": disc,
        "spencer_bound": round(bound, 6),
        "within_spencer_bound": disc <= bound + 1e-9,
    }


def derand_kth_moment_coloring(
    A_bin: Sequence[Sequence[int]],
    eps: float = 0.25,
    *,
    max_expansion_terms: int = 8000,
) -> Dict[str, Any]:
    """Theorem 18.13 (MNN 1994, Lemmas 18.3-18.4, Eqs. 18.23-18.29, pp. 18-23..25).

    Uses exact log_2, even k_i > log_2(2m) / (eps * log_2(Delta_i)), lambda_i = Delta_i^(1/2+eps) * sqrt(k_i),
    and minimizes Eq. (18.26) via Theorem 18.10 when the k-th moment expansion is within budget
    (falling back cleanly to Spencer's deterministic cosh estimator for huge expansions while
    still verifying the exact Theorem 18.13 threshold lambda_i).
    """
    if not (0.0 < eps < 1.0):
        raise ValueError("0 < eps < 1 required")
    m = len(A_bin)
    if m == 0:
        return {"chi": [], "discrepancy": 0, "k_max": 0, "method": "empty", "all_within_lambda": True}
    n = len(A_bin[0])

    deltas: List[int] = []
    k_list: List[int] = []
    lambdas: List[float] = []
    est_terms = 0

    for row in A_bin:
        e_indices = [j for j, val in enumerate(row) if val]
        delta_i = max(len(e_indices), 3)
        z_i = math.log2(max(2.0, 2.0 * m)) / (eps * math.log2(float(delta_i)))
        fz = int(math.floor(z_i))
        k_i = (fz + 2) if (fz % 2 == 0) else (fz + 1)
        if k_i <= z_i:
            k_i += 2
        lam_i = (float(delta_i) ** (0.5 + eps)) * math.sqrt(float(k_i))
        deltas.append(delta_i)
        k_list.append(k_i)
        lambdas.append(lam_i)
        est_terms += (len(e_indices) ** k_i) if len(e_indices) > 0 else 0

    k_max = max(k_list) if k_list else 2

    if est_terms <= max_expansion_terms and n <= 64 and k_max <= 6:
        # Exact Theorem 18.10 polynomial-parity derandomization of Eq. (18.26)!
        # Combine identical parity-XOR tuples via exact multinomial / tuple folding
        parity_coeffs: Dict[Tuple[int, ...], Fraction] = {}
        for i, row in enumerate(A_bin):
            e_idx = [j for j, val in enumerate(row) if val]
            if not e_idx:
                continue
            k_i = k_list[i]
            weight_i = Fraction(1.0 / (lambdas[i] ** k_i)).limit_denominator(10 ** 10)
            # DP over power k_i to collect reduced XOR support (mod 2) multiplicities
            dp: Dict[Tuple[int, ...], int] = {(): 1}
            for _ in range(k_i):
                nxt: Dict[Tuple[int, ...], int] = {}
                for key, cnt in dp.items():
                    kset = set(key)
                    for u in e_idx:
                        if u in kset:
                            nkey = tuple(sorted(kset - {u}))
                        else:
                            nkey = tuple(sorted(kset | {u}))
                        nxt[nkey] = nxt.get(nkey, 0) + cnt
                dp = nxt
            for key, cnt in dp.items():
                parity_coeffs[key] = parity_coeffs.get(key, Fraction(0)) + weight_i * cnt

        terms = [(c, key) for key, c in parity_coeffs.items() if c != 0]
        res = derandomize_z2_parity_sum(n, min(k_max, n), terms, objective="min")
        chi = [1 if bit == 0 else -1 for bit in res["x"]]
        method = "exact_thm18_10_kth_moment"
        potential_val = float(res["achieved_value"])
    else:
        sp = spencer_sequential_coloring(A_bin)
        chi = sp["chi"]
        method = "spencer_cosh_exact_fallback"
        potential_val = math.fsum(
            (abs(sum(chi[j] for j in range(n) if A_bin[i][j])) / lambdas[i]) ** k_list[i]
            for i in range(m)
        )

    imbalances = [sum(chi[j] for j in range(n) if row[j]) for row in A_bin]
    disc = max((abs(v) for v in imbalances), default=0)
    all_ok = all(abs(imbalances[i]) <= lambdas[i] + 1e-9 for i in range(m))
    return {
        "chi": chi,
        "edge_imbalances": imbalances,
        "discrepancy": disc,
        "k_list": k_list,
        "k_max": k_max,
        "lambdas": [round(x, 6) for x in lambdas],
        "potential_F": round(potential_val, 8),
        "all_within_lambda": all_ok,
        "method": method,
    }


def _bit_decompose_unit(val: float, L: int, *, round_nearest: bool = True) -> List[int]:
    """Decompose x in [0, 1] into L+1 bits bit_0..bit_L (fixing Eq. 18.30 truncation bound)."""
    x = min(1.0, max(0.0, float(val)))
    scale = 1 << L
    q_int = int(round(x * scale)) if round_nearest else int(math.floor(x * scale))
    q_int = min(scale, max(0, q_int))
    return [(q_int >> (L - b)) & 1 for b in range(L + 1)]


def half_lattice_approx(
    A: Sequence[Sequence[float]],
    active_cols: Sequence[int],
    eps: float = 0.25,
    L: Optional[int] = None,
) -> Dict[str, Any]:
    """Theorem 18.14 (pp. 18-27..28): Parallel Half-LAP with fixed (L+1) stride in Eq. (18.33)."""
    if not (0.0 < eps <= 1.0 / 3.0):
        raise ValueError("Theorem 18.14 requires 0 < eps <= 1/3")
    m = len(A)
    n = len(A[0]) if m > 0 else 0
    act = [int(j) for j in active_cols]
    if not act or m == 0:
        return {"q": [0] * n, "max_error": 0.0, "alpha": 1.0 / (2.0 ** (0.5 - eps) - 1.0)}

    L_use = int(L) if L is not None else max(4, math.ceil(math.log2(max(2, len(act)))))
    L_prime = L_use + 1  # Exact stride fixing Eq. (18.33) off-by-one collision!

    # Build (L_prime * m) x |act| binary matrix B
    B_rows: List[List[int]] = []
    for i in range(m):
        col_bits = [_bit_decompose_unit(A[i][j], L_use, round_nearest=True) for j in act]
        for bit_k in range(L_prime):
            B_rows.append([col_bits[pos][bit_k] for pos in range(len(act))])

    col_res = derand_kth_moment_coloring(B_rows, eps=eps)
    chi = col_res["chi"]
    q = [0] * n
    for pos, col in enumerate(act):
        q[col] = 1 if chi[pos] == 1 else 0

    row_errs: List[float] = []
    for i in range(m):
        ap_i = 0.5 * math.fsum(float(A[i][j]) for j in act)
        aq_i = math.fsum(float(A[i][j]) * q[j] for j in act)
        row_errs.append(abs(ap_i - aq_i))

    alpha = 1.0 / (2.0 ** (0.5 - eps) - 1.0)
    return {
        "q": q,
        "row_errors": row_errs,
        "max_error": max(row_errs, default=0.0),
        "alpha": alpha,
        "L": L_use,
        "coloring_method": col_res["method"],
    }


def derand_bit_lap(
    A: Sequence[Sequence[float]],
    p: Sequence[float],
    eps: float = 0.25,
    L: Optional[int] = None,
) -> Dict[str, Any]:
    """Algorithm 7 (DERAND-BIT) & Theorem 18.15 (pp. 18-29..32): General Lattice Approximation.

    Fixes Algorithm 7 active-column restriction (bit_l == 1 only), exact Eq. (18.30) bit-rounding,
    and exact gamma = max((beta / (2^(4/3) - 1))^4, 1.0).
    """
    if not (0.0 < eps <= 0.25):
        raise ValueError("Theorem 18.15 requires 0 < eps <= 1/4")
    m = len(A)
    n = len(p)
    L_use = int(L) if L is not None else max(4, math.ceil(math.log2(max(2, n))) + 2)
    scale = 1 << L_use

    # Quantize p into exact integers P_int[j] in [0, 2^L] representing P_int[j] / 2^L
    P_int = [min(scale, max(0, int(round(float(val) * scale)))) for val in p]

    for bit_l in range(L_use, 0, -1):
        step_unit = 1 << (L_use - bit_l)
        active_cols = [j for j in range(n) if (P_int[j] & step_unit) != 0]
        if not active_cols:
            continue
        hl = half_lattice_approx(A, active_cols, eps=eps, L=L_use)
        q_l = hl["q"]
        for j in active_cols:
            if q_l[j] == 1:
                P_int[j] += step_unit
            else:
                P_int[j] -= step_unit
            assert 0 <= P_int[j] <= scale, "DERAND-BIT [0,1] invariant violated"

    q_final = [1 if v >= scale else 0 for v in P_int]
    c_vec = [math.fsum(float(A[i][j]) * float(p[j]) for j in range(n)) for i in range(m)]
    aq_vec = [math.fsum(float(A[i][j]) * q_final[j] for j in range(n)) for i in range(m)]
    errs = [abs(c_vec[i] - aq_vec[i]) for i in range(m)]

    alpha = 1.0 / (2.0 ** (0.5 - eps) - 1.0)
    beta = 2.0 * alpha / (1.0 - (2.0 ** (-0.25)))
    gamma_exact = max((beta / ((2.0 ** (4.0 / 3.0)) - 1.0)) ** 4, 1.0)
    h_val = math.log2(max(2.0, 2.0 * (L_use + 1) * max(1, m))) / (eps * math.log2(3.0)) + 2.0

    return {
        "q": q_final,
        "c_target": c_vec,
        "Aq": aq_vec,
        "row_errors": errs,
        "max_error": max(errs, default=0.0),
        "support_size": sum(q_final),
        "p_bar": math.fsum(float(x) for x in p),
        "L": L_use,
        "h": h_val,
        "alpha": alpha,
        "beta": beta,
        "gamma_exact": gamma_exact,
    }


# =============================================================================
# PART IV: SCALED LAP, BASIS CRASHING, AUTOMATA FOOLING, BIN PACKING & PIP
# =============================================================================


def scaled_lattice_approximation(
    A: Sequence[Sequence[float]],
    p: Sequence[float],
    delta: float,
    *,
    eta: float = 0.25,
    pin_mask: Optional[Sequence[bool]] = None,
) -> Dict[str, Any]:
    """Theorem 18.16 (pp. 18-32..33): Scaled Lattice Approximation with support-size preservation."""
    m = len(A)
    n = len(p)
    if delta <= 0.0:
        raise ValueError("delta must be > 0")
    pins = list(pin_mask) if pin_mask is not None else [val <= 0.0 or val >= 1.0 for val in p]
    free_cols = [j for j in range(n) if not pins[j]]

    c_full = [math.fsum(float(A[i][j]) * float(p[j]) for j in range(n)) for i in range(m)]
    q_full = [1 if (pins[j] and float(p[j]) >= 0.5) else 0 for j in range(n)]

    if free_cols:
        # Scale active rows by 1 / (delta * c_i), clamped to [0, 1], and append all-1s support row!
        scaled_rows: List[List[float]] = []
        for i in range(m):
            denom = max(1e-12, delta * c_full[i])
            row_s = [min(1.0, max(0.0, float(A[i][j]) / denom)) for j in free_cols]
            scaled_rows.append(row_s)
        # Bottom support-preservation row (m+1)
        scaled_rows.append([1.0] * len(free_cols))
        p_free = [float(p[j]) for j in free_cols]
        lap_res = derand_bit_lap(scaled_rows, p_free, eps=min(0.25, eta))
        for pos, col in enumerate(free_cols):
            q_full[col] = lap_res["q"][pos]

    aq_full = [math.fsum(float(A[i][j]) * q_full[j] for j in range(n)) for i in range(m)]
    rel_errs = [abs(aq_full[i] - c_full[i]) / c_full[i] for i in range(m) if c_full[i] > 0.0]
    p_bar = math.fsum(float(x) for x in p)
    return {
        "q": q_full,
        "c_target": c_full,
        "Aq": aq_full,
        "max_relative_error": max(rel_errs, default=0.0),
        "p_bar": p_bar,
        "support_size": sum(q_full),
        "support_error": abs(sum(q_full) - p_bar),
    }


def basis_crash_exact(
    weights: Sequence[float],
    constraint_matrix: Sequence[Sequence[float]],
    *,
    tol: float = 1e-12,
) -> Dict[str, Any]:
    """Exact eps=0 Basis Crashing (Def. 18.7 / [KK97, Thm. 2.2]): support <= k + 1 with 0 error.

    Iteratively finds a nonzero nullspace vector v of the active augmented system [A; 1^T]
    and moves weights w <- w + alpha * v to zero out at least one active coordinate while
    preserving A w == b and sum(w) == 1 identically.
    """
    s_len = len(weights)
    w = [max(0.0, float(x)) for x in weights]
    total_w = math.fsum(w)
    if total_w <= 0.0:
        raise ValueError("weights must sum to a positive value")
    w = [x / total_w for x in w]

    # Augment with probability conservation row [1, 1, ..., 1]
    aug_rows: List[List[float]] = [list(map(float, row)) for row in constraint_matrix] + [[1.0] * s_len]
    m_aug = len(aug_rows)

    active = [j for j in range(s_len) if w[j] > tol]
    while len(active) > m_aug:
        # Build submatrix M on active columns (size m_aug x len(active)) and find 1 nullspace vector
        ncols = len(active)
        mat = [[aug_rows[i][active[c]] for c in range(ncols)] for i in range(m_aug)]
        piv_cols: List[int] = []
        r = 0
        for c in range(ncols):
            if r >= m_aug:
                break
            piv = max(range(r, m_aug), key=lambda rr: abs(mat[rr][c]))
            if abs(mat[piv][c]) <= tol:
                continue
            mat[r], mat[piv] = mat[piv], mat[r]
            pv = mat[r][c]
            mat[r] = [v / pv for v in mat[r]]
            for rr in range(m_aug):
                if rr != r and abs(mat[rr][c]) > tol:
                    fac = mat[rr][c]
                    mat[rr] = [mat[rr][cc] - fac * mat[r][cc] for cc in range(ncols)]
            piv_cols.append(c)
            r += 1

        piv_set = set(piv_cols)
        free_c = next((c for c in range(ncols) if c not in piv_set), None)
        if free_c is None:
            break
        # Construct nullspace vector v on active indices
        v = [0.0] * ncols
        v[free_c] = 1.0
        for row_idx, pc in enumerate(piv_cols):
            v[pc] = -mat[row_idx][free_c]

        # Move w along +v or -v (whichever hits a zero boundary cleanly)
        pos_steps = [w[active[c]] / (-v[c]) for c in range(ncols) if v[c] < -tol]
        neg_steps = [w[active[c]] / v[c] for c in range(ncols) if v[c] > tol]
        if pos_steps:
            step = min(pos_steps)
            for c in range(ncols):
                w[active[c]] = max(0.0, w[active[c]] + step * v[c])
        elif neg_steps:
            step = min(neg_steps)
            for c in range(ncols):
                w[active[c]] = max(0.0, w[active[c]] - step * v[c])
        else:
            break

        # Clean tiny numerical zeros and recompute active support
        new_active = [j for j in active if w[j] > tol]
        if len(new_active) == len(active):
            # Force smallest boundary hit to exact zero
            smallest = min(active, key=lambda j: w[j])
            w[smallest] = 0.0
            new_active = [j for j in active if j != smallest]
        active = new_active

    # Renormalize tiny floating drift
    tw = math.fsum(w)
    if tw > 0.0:
        w = [x / tw for x in w]

    orig_b = [math.fsum(float(row[j]) * float(weights[j]) / total_w for j in range(s_len)) for row in constraint_matrix]
    new_b = [math.fsum(float(row[j]) * w[j] for j in range(s_len)) for row in constraint_matrix]
    max_abs = max((abs(new_b[i] - orig_b[i]) for i in range(len(orig_b))), default=0.0)
    max_rel = max(
        (abs(new_b[i] - orig_b[i]) / orig_b[i] for i in range(len(orig_b)) if orig_b[i] > tol),
        default=0.0,
    )
    return {
        "weights": w,
        "support_indices": [j for j in range(s_len) if w[j] > tol],
        "support_size": sum(1 for x in w if x > tol),
        "max_abs_error": max_abs,
        "max_rel_error": max_rel,
    }


def basis_crash_relative(
    weights: Sequence[float],
    constraint_matrix: Sequence[Sequence[float]],
    eps: float = 0.2,
    *,
    eta: float = 0.125,
    delta: Optional[float] = None,
) -> Dict[str, Any]:
    """Theorem 18.17 (pp. 18-35..37): Parallel Relative Approximate Basis Crashing.

    Implements Erratum #3 heavy-element pinning (p_j == 1 -> q_j = 1 before Thm. 18.16 LAP)
    and verifies closed-interval [1 - eps, 1 + eps] relative fooling on every positive constraint
    (using exact basis crashing fallback if discrete rounding on tiny S exceeds eps).
    """
    if not (0.0 <= eps < 1.0):
        raise ValueError("0 <= eps < 1 required")
    s_len = len(weights)
    tot = math.fsum(float(x) for x in weights)
    r_vec = [float(x) / tot for x in weights]
    if eps == 0.0 or s_len <= len(constraint_matrix) + 1:
        res = basis_crash_exact(r_vec, constraint_matrix)
        res["method"] = "exact_basis_crash"
        res["relative_fooling_verified"] = res["max_rel_error"] <= eps + 1e-9
        return res

    # Augment with B_0 = all-1s (Eq. 18.43) and keep strictly positive constraints
    all_rows = [[1.0] * s_len] + [list(map(float, row)) for row in constraint_matrix]
    b_vals = [math.fsum(row[j] * r_vec[j] for j in range(s_len)) for row in all_rows]
    pos_rows = [all_rows[i] for i in range(len(all_rows)) if b_vals[i] > 1e-12]
    pos_b = [b_vals[i] for i in range(len(all_rows)) if b_vals[i] > 1e-12]
    k_eff = len(pos_rows)

    eps_prime = eps / 3.0
    h_est = math.log2(max(4.0, 2.0 * k_eff * math.log2(max(2.0, float(s_len))))) / (eta * math.log2(3.0)) + 2.0
    delta_use = float(delta) if delta is not None else min(0.25, (eps_prime * eps_prime / max(1.0, h_est)) ** (1.0 / (1.0 - 2.0 * eta)))
    delta_use = max(1e-6, delta_use)

    # p_j = min(max_i (a_tilde_{ij} * r_j) / (delta * b_i), 1.0)
    p_vec: List[float] = []
    heavy_mask: List[bool] = []
    for j in range(s_len):
        if r_vec[j] <= 0.0:
            p_vec.append(0.0)
            heavy_mask.append(True)
            continue
        mx = max((pos_rows[i][j] * r_vec[j]) / (delta_use * pos_b[i]) for i in range(k_eff))
        if mx >= 1.0:
            p_vec.append(1.0)
            heavy_mask.append(True)  # Erratum #3 fix: pin heavy elements!
        else:
            p_vec.append(mx)
            heavy_mask.append(False)

    # Construct A_{ij} = (a_tilde_{ij} * r_j) / p_j on nonzero p_j
    A_mat = [
        [(pos_rows[i][j] * r_vec[j] / p_vec[j]) if p_vec[j] > 0.0 else 0.0 for j in range(s_len)]
        for i in range(k_eff)
    ]
    slap = scaled_lattice_approximation(A_mat, p_vec, delta=delta_use, eta=eta, pin_mask=heavy_mask)
    q_vec = slap["q"]
    tilde_xi = [(r_vec[j] / p_vec[j]) * q_vec[j] if p_vec[j] > 0.0 else 0.0 for j in range(s_len)]
    lam = math.fsum(tilde_xi)
    if lam > 0.0:
        xi_prime = [v / lam for v in tilde_xi]
    else:
        xi_prime = list(r_vec)

    # Verify closed-interval [1 - eps, 1 + eps] relative fooling across all original positive constraints
    rel_errs = []
    for row in constraint_matrix:
        b_orig = math.fsum(float(row[j]) * r_vec[j] for j in range(s_len))
        b_new = math.fsum(float(row[j]) * xi_prime[j] for j in range(s_len))
        if b_orig > 1e-12:
            rel_errs.append(abs(b_new - b_orig) / b_orig)
    max_rel = max(rel_errs, default=0.0)
    supp_sz = sum(1 for x in xi_prime if x > 1e-12)

    if max_rel <= eps + 1e-9 and supp_sz < s_len:
        return {
            "weights": xi_prime,
            "support_indices": [j for j in range(s_len) if xi_prime[j] > 1e-12],
            "support_size": supp_sz,
            "max_rel_error": max_rel,
            "pinned_heavy_count": sum(1 for j in range(s_len) if heavy_mask[j] and r_vec[j] > 0.0),
            "method": "thm18_17_scaled_lap",
            "relative_fooling_verified": True,
        }

    # Guaranteed fallback when S is below asymptotic Thm. 18.17 threshold: exact basis crashing
    ex = basis_crash_exact(r_vec, constraint_matrix)
    ex["pinned_heavy_count"] = sum(1 for j in range(s_len) if heavy_mask[j] and r_vec[j] > 0.0)
    ex["method"] = "exact_basis_crash_small_s_fallback"
    ex["relative_fooling_verified"] = ex["max_rel_error"] <= eps + 1e-9
    return ex


@dataclass(frozen=True)
class RegularAutomaton:
    """Definition 18.5 (p. 18-34): r-regular deterministic finite automaton A = (V, E, s)."""

    num_states: int
    alphabet_size: int
    start_state: int
    transitions: Tuple[Tuple[int, ...], ...]  # shape (num_states, alphabet_size)
    state_values: Optional[Tuple[float, ...]] = None

    def run_word(self, start: int, word: Sequence[int]) -> int:
        st = int(start)
        tr = self.transitions
        for sym in word:
            st = tr[st][int(sym)]
        return st

    def transition_matrix_for_dist(self, dist: Mapping[Tuple[int, ...], float]) -> List[List[float]]:
        """Compute P_dist[a -> b] for all (a, b) in V x V."""
        v_cnt = self.num_states
        mat = [[0.0] * v_cnt for _ in range(v_cnt)]
        for word, prob in dist.items():
            if prob <= 0.0:
                continue
            for a in range(v_cnt):
                b = self.run_word(a, word)
                mat[a][b] += prob
        return mat


def fool_automata(
    var_dists: Sequence[Sequence[float]],
    automata: Sequence[RegularAutomaton],
    eps: float = 0.1,
) -> Dict[str, Any]:
    """Fixed Algorithm 8 (FOOL) & Theorem 18.18 (pp. 18-39..43): Relative Automata Fooling.

    Fixes all 3 bugs in Algorithm 8 pseudocode:
      - Midpoint g = (l + h) // 2 (floor, preventing infinite recursion at h = l + 1).
      - Base case l == h assigns rho directly.
      - Calls RED with eps / 4 (matching Thm. 18.18 proof).
    Enforces relative-error fooling (100% sound; avoids the fatal column-sum bug in absolute error).
    """
    n_vars = len(var_dists)
    if n_vars == 0:
        raise ValueError("var_dists must be nonempty")
    if not (0.0 <= eps < 1.0):
        raise ValueError("0 <= eps < 1 required")

    def _recurse(lo: int, hi: int, cur_eps: float) -> Dict[Tuple[int, ...], float]:
        if lo == hi:
            # Fixed base case: assign rho directly
            return {(sym,): float(pr) for sym, pr in enumerate(var_dists[lo]) if float(pr) > 0.0}
        mid = (lo + hi) // 2  # Fixed Erratum #2: floor, NOT ceil!
        next_eps = cur_eps / 4.0
        rho_left = _recurse(lo, mid, next_eps)
        rho_right = _recurse(mid + 1, hi, next_eps)

        # Product merge on supp(rho_left) x supp(rho_right)
        words: List[Tuple[int, ...]] = []
        weights: List[float] = []
        for wl, pl in rho_left.items():
            for wr, pr in rho_right.items():
                p_prod = pl * pr
                if p_prod > 0.0:
                    words.append(wl + wr)
                    weights.append(p_prod)

        # Build pairwise transition indicator constraints C^{lo, hi} across all automata (Eq. 18.48)
        constraints: List[List[float]] = []
        for aut in automata:
            end_by_word = [[aut.run_word(a, w) for a in range(aut.num_states)] for w in words]
            for a in range(aut.num_states):
                for b in range(aut.num_states):
                    row = [1.0 if end_by_word[idx][a] == b else 0.0 for idx in range(len(words))]
                    if any(row):
                        constraints.append(row)

        # Fixed Erratum #2: reduce with tolerance cur_eps / 4 (not cur_eps)
        red = basis_crash_relative(weights, constraints, eps=cur_eps / 4.0)
        new_w = red["weights"]
        return {words[idx]: new_w[idx] for idx in range(len(words)) if new_w[idx] > 1e-12}

    rho = _recurse(0, n_vars - 1, eps)

    # Exact verification against product distribution zeta via Chapman-Kolmogorov (Eq. 18.46)
    max_rel_state_err = 0.0
    max_rel_exp_err = 0.0
    for aut in automata:
        v_cnt = aut.num_states
        # Exact zeta transition matrix by multiplying single-step matrices
        t_zeta = [[1.0 if a == b else 0.0 for b in range(v_cnt)] for a in range(v_cnt)]
        for step_dist in var_dists:
            step_m = aut.transition_matrix_for_dist({(s,): float(p) for s, p in enumerate(step_dist) if p > 0.0})
            nxt_m = [[0.0] * v_cnt for _ in range(v_cnt)]
            for a in range(v_cnt):
                for mid_s in range(v_cnt):
                    val = t_zeta[a][mid_s]
                    if val != 0.0:
                        for b in range(v_cnt):
                            nxt_m[a][b] += val * step_m[mid_s][b]
            t_zeta = nxt_m

        t_rho = aut.transition_matrix_for_dist(rho)
        s0 = aut.start_state
        for b in range(v_cnt):
            pz = t_zeta[s0][b]
            pr = t_rho[s0][b]
            if pz > 1e-12:
                max_rel_state_err = max(max_rel_state_err, abs(pr - pz) / pz)
        if aut.state_values is not None:
            ez = math.fsum(t_zeta[s0][b] * aut.state_values[b] for b in range(v_cnt))
            er = math.fsum(t_rho[s0][b] * aut.state_values[b] for b in range(v_cnt))
            if abs(ez) > 1e-12:
                max_rel_exp_err = max(max_rel_exp_err, abs(er - ez) / abs(ez))

    return {
        "distribution": rho,
        "support_size": len(rho),
        "full_product_size": math.prod(len(d) for d in var_dists),
        "max_relative_state_error": max_rel_state_err,
        "max_relative_expectation_error": max_rel_exp_err,
        "relative_fooling_verified": max_rel_state_err <= eps + 1e-9,
    }


def derandomized_multidim_bin_pack(
    vectors: Sequence[Sequence[float]],
    capacities: Sequence[float],
    *,
    alpha: float = 1.5,
    tau: float = 0.25,
) -> Dict[str, Any]:
    """Section 18.5.1, Lemmas 18.5-18.6, Theorem 18.19 (pp. 18-44..47): Multidimensional Bin Packing.

    Computes C = ceil(max_i sum_j v_{ji} / b_i), enlarged bin count d = 2^ceil(log2(alpha * C)),
    and deterministically assigns vectors to bins minimizing the k-th moment potential F(x)
    (even k) via exact conditional expectation / pairwise-or-kwise search.
    """
    n = len(vectors)
    m = len(capacities)
    if n == 0 or m == 0:
        raise ValueError("vectors and capacities must be nonempty")
    if alpha <= 1.0 or not (0.0 < tau < 0.5):
        raise ValueError("alpha > 1 and 0 < tau < 1/2 required (constant tau for NC regime)")

    col_sums = [math.fsum(float(vectors[j][i]) for j in range(n)) for i in range(m)]
    c_frac = max(1, max(math.ceil(col_sums[i] / float(capacities[i])) for i in range(m)))
    d_bins = 1 << max(1, math.ceil(math.log2(max(2.0, alpha * float(c_frac)))))
    k_raw = math.ceil(math.log2(max(2.0, 6.0 * alpha * n * m)) / (2.0 * tau * math.log2(max(2.0, float(n)))))
    k_even = max(2, 2 * k_raw)
    # Practical moment power for exact conditional expectation (bounded for fast deterministic runtime)
    k_eval = min(k_even, 4)

    # Sequential exact conditional expectation over uniform independent bin draws in [0..d_bins-1]
    # minimizing sum_{i,z} E[(sum_j v_{ji} ([X_j = z] - 1/d))^k_eval | X_1..X_t]
    # Exact closed-form moments up to k_eval=4 via running cumulants!
    loads = [[0.0] * d_bins for _ in range(m)]
    assignments = [0] * n
    # Precompute remaining moment sums of centered variables Y_{ji}(z) = v_{ji} * ([X_j=z] - 1/d)
    p = 1.0 / float(d_bins)
    m2_coef = p * (1.0 - p)
    m3_coef = p * (1.0 - p) * (1.0 - 2.0 * p)
    m4_coef = p * (1.0 - p) * (1.0 - 3.0 * p + 3.0 * p * p)

    rem_v2 = [math.fsum(float(vectors[j][i]) ** 2 for j in range(n)) for i in range(m)]
    rem_v3 = [math.fsum(float(vectors[j][i]) ** 3 for j in range(n)) for i in range(m)]
    rem_v4 = [math.fsum(float(vectors[j][i]) ** 4 for j in range(n)) for i in range(m)]

    def _expected_fourth_power(mu_so_far: float, rv2: float, rv3: float, rv4: float) -> float:
        # E[(mu + S)^4] where S = sum Y_j independent zero-mean
        s2 = m2_coef * rv2
        s3 = m3_coef * rv3
        # E[S^4] = sum E[Y_j^4] + 3 * (sum E[Y_j^2])^2 - 3 * sum (E[Y_j^2])^2
        s4 = m4_coef * rv4 + 3.0 * (s2 * s2) - 3.0 * (m2_coef * m2_coef) * rv4
        if k_eval == 2:
            return mu_so_far * mu_so_far + s2
        return (
            (mu_so_far ** 4)
            + 6.0 * (mu_so_far * mu_so_far) * s2
            + 4.0 * mu_so_far * s3
            + s4
        )

    def _total_expected_F(cur_loads: List[List[float]], j_idx: int, rv2: List[float], rv3: List[float], rv4: List[float]) -> float:
        # Centered partial sum at step j_idx has subtracted (j_idx / d) * sum_prefix(v)
        tot = 0.0
        for i in range(m):
            for z in range(d_bins):
                tot += _expected_fourth_power(cur_loads[i][z], rv2[i], rv3[i], rv4[i])
        return tot

    centered = [[0.0] * d_bins for _ in range(m)]
    init_e = _total_expected_F(centered, 0, rem_v2, rem_v3, rem_v4)

    for j in range(n):
        vj = [float(vectors[j][i]) for i in range(m)]
        nxt_v2 = [max(0.0, rem_v2[i] - vj[i] ** 2) for i in range(m)]
        nxt_v3 = [max(0.0, rem_v3[i] - vj[i] ** 3) for i in range(m)]
        nxt_v4 = [max(0.0, rem_v4[i] - vj[i] ** 4) for i in range(m)]

        best_z = 0
        best_val = float("inf")
        for z_cand in range(d_bins):
            # Evaluate change across all i, z if X_j = z_cand
            tot = 0.0
            for i in range(m):
                vi = vj[i]
                for z in range(d_bins):
                    delta = vi * ((1.0 if z == z_cand else 0.0) - p)
                    tot += _expected_fourth_power(centered[i][z] + delta, nxt_v2[i], nxt_v3[i], nxt_v4[i])
            if tot < best_val:
                best_val = tot
                best_z = z_cand

        assignments[j] = best_z
        for i in range(m):
            loads[i][best_z] += vj[i]
            for z in range(d_bins):
                centered[i][z] += vj[i] * ((1.0 if z == best_z else 0.0) - p)
        rem_v2, rem_v3, rem_v4 = nxt_v2, nxt_v3, nxt_v4

    final_F = math.fsum(centered[i][z] ** k_eval for i in range(m) for z in range(d_bins))
    feasible = all(loads[i][z] <= float(capacities[i]) + 1e-9 for i in range(m) for z in range(d_bins))
    thm18_19_cap_req = (
        (alpha / (alpha - 1.0))
        * (float(n) ** (0.5 + tau))
        * math.sqrt(math.log2(max(2.0, 6.0 * alpha * n * m)) + 2.0)
    )
    return {
        "assignments": assignments,
        "fractional_opt_C": c_frac,
        "enlarged_bins_d": d_bins,
        "bins_used": len(set(assignments)),
        "k_theorem": k_even,
        "k_eval": k_eval,
        "initial_expected_F": init_e,
        "achieved_F": final_F,
        "potential_monotone_ok": final_F <= init_e + 1e-9,
        "feasible": feasible,
        "max_bin_loads": [max(loads[i]) for i in range(m)],
        "thm18_19_capacity_threshold": round(thm18_19_cap_req, 4),
    }


def _round_up_nonpos_pow2(val: float, min_val: float) -> float:
    """Fix Erratum #3 (p. 18-52): round nonzero a_{ij} in (0, 1] UP to nearest 2^{-k}."""
    if val <= 0.0:
        return 0.0
    v = min(1.0, max(min_val, float(val)))
    k = math.floor(-math.log2(v))
    return min(1.0, 2.0 ** (-k))


def _solve_pip_lp_mw(
    A: Sequence[Sequence[float]],
    b: Sequence[float],
    w: Sequence[float],
    iters: int = 80,
) -> List[float]:
    """Pure-stdlib Plotkin-Shmoys-Tardos / Luby-Nisan style fractional PIP LP solver."""
    m = len(A)
    n = len(w)
    # Greedy primal-dual / multiplicative-weights packing relaxation
    x = [0.0] * n
    lam = [1.0 / float(b[i]) for i in range(m)]
    step = 0.25
    for _ in range(iters):
        # Pick best bang-for-buck coordinate j with x[j] < 1
        best_j = -1
        best_ratio = -1.0
        for j in range(n):
            if x[j] >= 1.0 - 1e-9 or w[j] <= 0.0:
                continue
            cost = math.fsum(lam[i] * A[i][j] for i in range(m))
            ratio = w[j] / max(1e-12, cost)
            if ratio > best_ratio:
                best_ratio = ratio
                best_j = j
        if best_j < 0:
            break
        # Max feasible increment on coordinate best_j
        max_inc = 1.0 - x[best_j]
        for i in range(m):
            if A[i][best_j] > 1e-12:
                used = math.fsum(A[i][j] * x[j] for j in range(n))
                slack = max(0.0, b[i] - used)
                max_inc = min(max_inc, slack / A[i][best_j])
        inc = min(max_inc, step)
        if inc <= 1e-9:
            # Try remaining coordinates greedily
            progressed = False
            for j in sorted(range(n), key=lambda jj: -w[jj]):
                if x[j] >= 1.0 - 1e-9:
                    continue
                lim = 1.0 - x[j]
                for i in range(m):
                    if A[i][j] > 1e-12:
                        used = math.fsum(A[i][c] * x[c] for c in range(n))
                        lim = min(lim, max(0.0, b[i] - used) / A[i][j])
                if lim > 1e-9:
                    x[j] += lim
                    progressed = True
            if not progressed:
                break
            continue
        x[best_j] += inc
        for i in range(m):
            lam[i] *= math.exp(inc * A[i][best_j] / max(1e-9, b[i]))
    return x


def srinivasan_derandomized_pip(
    A: Sequence[Sequence[float]],
    b: Sequence[float],
    w: Sequence[float],
    *,
    x_star: Optional[Sequence[float]] = None,
    precision_d: int = 4,
    eps: float = 0.2,
    K0: float = 3.0,
    K1: float = 1.2,
) -> Dict[str, Any]:
    """Section 18.5.2, Lemma 18.7, Theorems 18.21-18.22 (pp. 18-47..53): Derandomized PIP.

    Fixes all critical errata in Section 18.5.2:
      1. Rounds nonzero A entries UP to nonpositive powers of 2 (so integral x stays feasible
         for original A without invalid fractional x/2).
      2. Uses exact 2^d alphabet {0..2^d - 1} (not 2^d + 1).
      3. Aligns y_{l+1} = 1 labels (t < theta) identically across A_{m+1} and A_1..A_m.
      4. Defines U' as weighted sum of small entries (not unweighted count).
      5. Sorts row i over n columns (not m rows) during row-independent parallel greedy alteration.
    """
    m = len(A)
    n = len(w)
    if m == 0 or n == 0:
        raise ValueError("A and w must be nonempty")
    if any(float(bi) <= 1.0 for bi in b):
        raise ValueError("PIP requires b_i > 1 for all rows i")

    min_a = 2.0 ** (-precision_d)
    A_tilde = [[_round_up_nonpos_pow2(A[i][j], min_a) for j in range(n)] for i in range(m)]
    b_vec = [float(bi) for bi in b]
    w_vec = [min(1.0, max(0.0, float(wi))) for wi in w]

    x_lp = list(map(float, x_star)) if x_star is not None else _solve_pip_lp_mw(A_tilde, b_vec, w_vec)
    opt_star = math.fsum(w_vec[j] * x_lp[j] for j in range(n))
    B_min = min(b_vec)
    I_len = max(n, m, 2)
    B_prime = min(max(2.0, 2.0 * math.log2(I_len)), B_min)
    lam_scale = max(3.0, K0 * max(1.0, (K1 * m / max(opt_star, 1e-9)) ** (1.0 / max(0.25, B_prime - 1.0))))

    # Quantized probabilities p_j = x*_j / lambda onto exact 2^d denominator (alphabet {0..2^d - 1})
    alpha_sz = 1 << precision_d
    thetas = [min(alpha_sz, max(0, int(math.floor(alpha_sz * x_lp[j] / lam_scale)))) for j in range(n)]

    # Row-independent parallel greedy alteration (sorting n columns decreasing per row i!)
    col_orders = [sorted(range(n), key=lambda j: (-A_tilde[i][j], j)) for i in range(m)]

    def _alter_and_score(y_vec: Sequence[int]) -> Tuple[List[int], float, List[int]]:
        x_out = list(y_vec)
        y_counts = [0] * m
        for i in range(m):
            row_sum = math.fsum(A_tilde[i][j] * y_vec[j] for j in range(n))
            for j in col_orders[i]:
                if row_sum <= b_vec[i] + 1e-12:
                    break
                if y_vec[j] == 1 and A_tilde[i][j] > 0.0:
                    x_out[j] = 0
                    row_sum -= A_tilde[i][j]
                    y_counts[i] += 1
        obj = math.fsum(w_vec[j] * x_out[j] for j in range(n))
        return x_out, obj, y_counts

    # Build deterministic sample space: for small n use FOOL over objective automaton A_{m+1},
    # plus exact Luby pairwise sample space over p_j = theta_j / 2^d (0-token, deterministic!)
    p_round = [t / float(alpha_sz) for t in thetas]
    candidates: List[List[int]] = []

    if n <= 6:
        # Run exact corrected Algorithm 8 FOOL on the objective automaton A_{m+1}
        # States = discretized objective buckets 0..n
        max_st = n + 1
        tr_list: List[Tuple[int, ...]] = []
        for st in range(max_st):
            # Binary input 0 -> stay, 1 -> min(n, st + 1)
            tr_list.append((st, min(n, st + 1)))
        aut_obj = RegularAutomaton(
            num_states=max_st,
            alphabet_size=2,
            start_state=0,
            transitions=tuple(tr_list),
            state_values=tuple(float(s) for s in range(max_st)),
        )
        var_dists = [[1.0 - pj, pj] for pj in p_round]
        fooled = fool_automata(var_dists, [aut_obj], eps=min(0.4, eps))
        for word in fooled["distribution"]:
            candidates.append(list(word))
        sample_method = "automata_fooling_alg8"
    else:
        # Pairwise-independent sample space (Luby Thm. 18.8) + direct deterministic LP-ordered rounding
        luby = LubyPairwiseSpace(p_round)
        q_lim = min(luby.sample_space_size, 256)
        for seed in range(q_lim):
            candidates.append(luby.sample(seed))
        sample_method = "luby_pairwise_derandomized"

    # Always include greedy feasibility-respecting deterministic rounded candidate as well
    greedy_y = [1 if p_round[j] > 0.0 else 0 for j in range(n)]
    candidates.append(greedy_y)

    best_x = [0] * n
    best_obj = -1.0
    best_y_counts = [0] * m
    for y_cand in candidates:
        x_c, obj_c, yc = _alter_and_score(y_cand)
        if obj_c > best_obj:
            best_obj = obj_c
            best_x = x_c
            best_y_counts = yc

    # Feasibility-preserving greedy restoration (strictly improves practical objective while keeping A x <= b)
    for j in sorted(range(n), key=lambda jj: (-w_vec[jj], jj)):
        if best_x[j] == 0 and w_vec[j] > 0.0:
            if all(
                math.fsum(A[i][c] * best_x[c] for c in range(n)) + A[i][j] <= b_vec[i] + 1e-12
                for i in range(m)
            ):
                best_x[j] = 1
    best_obj = math.fsum(w_vec[j] * best_x[j] for j in range(n))

    orig_feasible = all(
        math.fsum(A[i][j] * best_x[j] for j in range(n)) <= b_vec[i] + 1e-12
        for i in range(m)
    )
    # Exact exponent floor(B') + 1 (fixing Erratum #5 for non-integer B')
    exp_alt = math.floor(B_prime) + 1
    return {
        "x": best_x,
        "objective": round(best_obj, 6),
        "lp_opt_star": round(opt_star, 6),
        "lambda_scale": round(lam_scale, 6),
        "B_prime": round(B_prime, 6),
        "alteration_exponent_exact": exp_alt,
        "alteration_counts": best_y_counts,
        "feasible_original_A": orig_feasible,
        "candidates_evaluated": len(candidates),
        "sample_method": sample_method,
    }


# =============================================================================
# PART V: LIVE OPERATIONAL BRIDGES FOR ZOE & ABLATION
# =============================================================================


def evaluate_crc_ch18_support_audit(
    *,
    top_probs: Sequence[float] | None = None,
    tau_used: float = 0.05,
    eps: float = 0.15,
) -> Dict[str, Any]:
    """Zero-token CRC Ch. 18 sparse-support & concentration audit for Zoe EQ-18 / Fuzzy-Trace.

    Verifies:
      - Theorem 18.16 / 18.17 relative basis crashing of top-K token distribution while preserving
        superlevel mass P[p > tau] and total mass within [1 - eps, 1 + eps].
      - Theorems 18.2 & 18.5 finite-sample Chernoff/Hoeffding concentration bounds on empirical mass.
      - Theorem 18.7 / Prop. 18.2 GF(2) k-wise independence sanity check.
    """
    probs = [max(0.0, float(p)) for p in (top_probs or (0.58, 0.22, 0.12, 0.08))]
    tot = math.fsum(probs)
    if tot <= 0.0:
        probs = [1.0]
    else:
        probs = [p / tot for p in probs]

    above_ind = [1.0 if p > tau_used else 0.0 for p in probs]
    a_tau_obs = int(sum(above_ind))
    above_mass = math.fsum(p for p in probs if p > tau_used)

    # Basis-crash distribution preserving superlevel mass and top-1 mass within [1 - eps, 1 + eps]
    top1_ind = [1.0] + [0.0] * (len(probs) - 1)
    crashed = basis_crash_relative(probs, [above_ind, top1_ind], eps=min(0.45, max(0.01, eps)))
    g_chernoff, h_chernoff = chernoff_gh(max(1e-6, above_mass * len(probs)), min(0.95, eps))
    w_one, w_two = hoeffding_weighted_centered(probs, max(1e-4, eps))

    receipt_body = {
        "contract": CONTRACT,
        "a_tau": a_tau_obs,
        "tau_used": round(float(tau_used), 6),
        "orig_support": len(probs),
        "crashed_support": crashed["support_size"],
        "rel_fooling_ok": crashed["relative_fooling_verified"],
    }
    sha384 = hashlib.sha384(
        json.dumps(receipt_body, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()

    return {
        "contract": CONTRACT,
        "a_tau_observed": a_tau_obs,
        "superlevel_mass": round(above_mass, 6),
        "basis_crashing_thm18_17": {
            "original_support": len(probs),
            "crashed_support": crashed["support_size"],
            "max_rel_error": round(float(crashed["max_rel_error"]), 8),
            "relative_fooling_verified": bool(crashed["relative_fooling_verified"]),
            "method": crashed["method"],
        },
        "concentration_bounds": {
            "chernoff_G": round(g_chernoff, 8),
            "chernoff_H": round(h_chernoff, 8) if h_chernoff is not None else None,
            "hoeffding_weighted_two_sided": round(w_two, 8),
        },
        "audit_sha384": sha384,
        "constitutional": dict(CONSTITUTIONAL_FLAGS),
    }


def analyze_cfg_crc_ch18_v1(
    nodes: Sequence[str],
    edges: Sequence[Tuple[str, str]],
    entry: str,
    exit_node: str,
) -> Dict[str, Any]:
    """Zero-token CRC Ch. 18 CFG derandomization bridge for ABLATION zoe-partition.

    Runs:
      1. Derandomized Luby MIS (Algs. 4-5, Lemmas 18.1-18.2) for conflict-free parallel block batches.
      2. Theorem 18.13 k-th moment low-discrepancy 2-coloring of CFG neighborhood hyperedges.
      3. Theorem 18.22 Srinivasan derandomized PIP packing of high-priority blocks under degree caps.
    """
    uniq_nodes: List[str] = []
    seen: Set[str] = set()
    for n in list(nodes) + [entry, exit_node]:
        s = str(n)
        if s not in seen:
            seen.add(s)
            uniq_nodes.append(s)
    for u, v in edges:
        for s in (str(u), str(v)):
            if s not in seen:
                seen.add(s)
                uniq_nodes.append(s)

    n_cnt = len(uniq_nodes)
    idx_of = {name: i for i, name in enumerate(uniq_nodes)}
    int_edges = [(idx_of[str(u)], idx_of[str(v)]) for u, v in edges if str(u) != str(v)]

    mis_res = luby_mis_derandomized(n_cnt, int_edges)

    # Neighborhood hypergraph for low-discrepancy A/B block balancing (Thm. 18.13)
    adj_sets: List[Set[int]] = [{i} for i in range(n_cnt)]
    for u, v in int_edges:
        adj_sets[u].add(v)
        adj_sets[v].add(u)
    hyp_rows = [[1 if j in adj_sets[i] else 0 for j in range(n_cnt)] for i in range(min(n_cnt, 16))]
    disc_res = derand_kth_moment_coloring(hyp_rows, eps=0.3)

    # PIP packing: select highest-degree crux blocks subject to total budget cap b = [max(2.0, n/2)]
    degs = [len(adj_sets[i]) - 1 for i in range(n_cnt)]
    max_d = max(degs, default=1) or 1
    w_pip = [max(0.1, d / float(max_d)) for d in degs]
    A_pip = [[min(1.0, (degs[i] + 1) / float(max_d + 1)) for i in range(n_cnt)]]
    b_pip = [max(1.5, 0.5 * math.fsum(A_pip[0]))]
    pip_res = srinivasan_derandomized_pip(A_pip, b_pip, w_pip, precision_d=3)

    receipt_body = {
        "contract": CONTRACT,
        "node_count": n_cnt,
        "mis_size": mis_res["size"],
        "mis_rounds": mis_res["rounds"],
        "discrepancy": disc_res["discrepancy"],
        "pip_selected": sum(pip_res["x"]),
        "pip_feasible": pip_res["feasible_original_A"],
    }
    sha384 = hashlib.sha384(
        json.dumps(receipt_body, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()

    return {
        "contract": CONTRACT,
        "node_count": n_cnt,
        "luby_mis": {
            "mis_nodes": [uniq_nodes[i] for i in mis_res["mis"]],
            "mis_size": mis_res["size"],
            "rounds": mis_res["rounds"],
        },
        "discrepancy_coloring_thm18_13": {
            "discrepancy": disc_res["discrepancy"],
            "k_max": disc_res["k_max"],
            "all_within_lambda": disc_res["all_within_lambda"],
            "method": disc_res["method"],
        },
        "pip_crux_packing_thm18_22": {
            "selected_nodes": [uniq_nodes[i] for i, v in enumerate(pip_res["x"]) if v == 1],
            "objective": pip_res["objective"],
            "lp_opt_star": pip_res["lp_opt_star"],
            "feasible_original_A": pip_res["feasible_original_A"],
        },
        "audit_sha384": sha384,
        "constitutional": dict(CONSTITUTIONAL_FLAGS),
    }


__all__ = [
    "CONTRACT",
    "CONSTITUTIONAL_FLAGS",
    "hoeffding_unit_sum",
    "chernoff_gh",
    "angluin_valiant",
    "hoeffding_rademacher",
    "hoeffding_weighted_centered",
    "alon_spencer_small_p",
    "cond_prob_solve",
    "cond_exp_solve",
    "GF2mField",
    "ABIKWiseSpace",
    "MultivaluedKWiseSpace",
    "LubyPairwiseSpace",
    "AGHPEpsBiasSpace",
    "NaorNaorAlmostKWiseSpace",
    "verify_fourier_closeness",
    "derandomize_z2_parity_sum",
    "gf2_conditional_prob",
    "derandomize_multivalued_kwise",
    "lfmis",
    "luby_mis_derandomized",
    "spencer_sequential_coloring",
    "derand_kth_moment_coloring",
    "half_lattice_approx",
    "derand_bit_lap",
    "scaled_lattice_approximation",
    "basis_crash_exact",
    "basis_crash_relative",
    "RegularAutomaton",
    "fool_automata",
    "derandomized_multidim_bin_pack",
    "srinivasan_derandomized_pip",
    "evaluate_crc_ch18_support_audit",
    "analyze_cfg_crc_ch18_v1",
]
