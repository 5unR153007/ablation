#!/usr/bin/env python3
"""Paper #41 Galois-Kinded SPDL Protocol Verifier & Theorem 13 Cipher Diffusion Cliff Detector.

Zero-dependency pure-stdlib security verification suite bundling:
  1. Type-and-Effect Galois-kinded KeyTerm SPDL grammar check (`repaired_kinded_accepts_encryption`),
     repairing Peng et al. Eq. (18)'s rejection of valid session-key encryptions (`{Nb}Kab`) while
     rejecting non-key variables (`{Nb}Na` with `Na: Nonce`).
  2. Def-Use SPDL role projection (`project_spdl_roles`) repairing variable erasure and
     canonical `(Sender, Receiver, Message)` send/recv polarity.
  3. Symbolic Dolev-Yao intruder closure (`dolev_yao_closure`) under both free SPDL algebra
     and abelian Diffie-Hellman exponentiation (`equational_dh=True`), paired with the bicameral
     `allow_spdl_lowering` equational primitive gate.
  4. Zuse dual-homomorphism transition-vs.-claim evaluation (`dual_homomorphism_metrics`) and
     oracle-free counterfactual security-goal coverage (`counterfactual_claim_coverage`).
  5. Theorem 13 unbiased collision U-statistic round-diffusion cliff detector
     (`scan_cipher_diffusion_cliff`), pinpointing the exact cipher round where non-uniform
     byte/avalanche structure collapses into the uniform pseudorandom null band.
"""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
import math
import re
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple


PROTOCOL_SPDL_CONTRACT = "ablation-galois-spdl-and-diffusion-cliff/v1"

KEY_TYPE_NAMES: frozenset[str] = frozenset({"SessionKey", "Key", "SymmetricKey", "SharedKey"})
EQUATIONAL_PRIMITIVES: frozenset[str] = frozenset({
    "diffie-hellman",
    "dh",
    "exp",
    "modexp",
    "xor",
    "bilinear-pairing",
    "pairing",
    "zkp",
})


# ---------------------------------------------------------------------------
# 1. Repaired Typed PDL/SPDL Grammar & Def-Use Role Projection
# ---------------------------------------------------------------------------

def _extract_encryption_key_slot(enc_expr: str) -> str:
    """Extract key expression K from an SPDL ciphertext term '{t1, ..., tn}K'."""
    s = enc_expr.strip()
    if not s.startswith("{"):
        raise ValueError(f"Not an SPDL encryption term: {enc_expr}")
    depth = 0
    for idx, ch in enumerate(s):
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                key_expr = s[idx + 1 :].strip()
                if not key_expr:
                    raise ValueError(f"Empty key slot in encryption term: {enc_expr}")
                return key_expr
    raise ValueError(f"Unbalanced braces in encryption term: {enc_expr}")


def strict_peng_eq18_accepts_encryption(enc_expr: str) -> bool:
    """Exact Definition 2 Eq. (18) check: KeyTerm ::= pk(t) | sk(t) | k(t1, t2)."""
    key_slot = _extract_encryption_key_slot(enc_expr)
    if re.fullmatch(r"(pk|sk)\(\s*[A-Za-z0-9_']+\s*\)", key_slot):
        return True
    if re.fullmatch(r"k\(\s*[A-Za-z0-9_']+\s*,\s*[A-Za-z0-9_']+\s*\)", key_slot):
        return True
    return False


def repaired_kinded_accepts_encryption(
    enc_expr: str,
    type_env: Mapping[str, str],
    kdf_symbols: frozenset[str] = frozenset({"kdf", "prf", "hash_key"}),
) -> bool:
    """Galois-kinded KeyTerm check admitting declared key-kinded variables and KDF terms."""
    if strict_peng_eq18_accepts_encryption(enc_expr):
        return True
    key_slot = _extract_encryption_key_slot(enc_expr)
    if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_']*", key_slot):
        return type_env.get(key_slot) in KEY_TYPE_NAMES
    m_fn = re.fullmatch(r"([A-Za-z_][A-Za-z0-9_']*)\((.+)\)", key_slot)
    if m_fn and m_fn.group(1) in kdf_symbols:
        return True
    return False


def _identifiers_in_message(msg: str) -> List[str]:
    tokens = re.findall(r"[A-Za-z_][A-Za-z0-9_']*", msg)
    reserved = {"pk", "sk", "k", "h", "H", "succ", "Fresh"}
    seen: List[str] = []
    for tok in tokens:
        if tok not in reserved and tok not in seen:
            seen.append(tok)
    return seen


def project_spdl_roles(
    protocol_name: str,
    roles: Sequence[str],
    creator_decls: Sequence[Tuple[str, str, str]],
    steps: Sequence[Tuple[int, str, str, str]],
    claims: Sequence[Tuple[str, str, str, Sequence[str]]],
) -> Dict[str, List[str]]:
    """Def-Use SPDL role projection preserving fresh/var bindings and canonical send/recv polarity."""
    _ = protocol_name
    role_set = set(roles)
    var_origin: Dict[str, Tuple[str, str]] = {}
    role_decls: Dict[str, List[str]] = {r: [] for r in roles}
    role_events: Dict[str, List[str]] = {r: [] for r in roles}
    role_claims: Dict[str, List[str]] = {r: [] for r in roles}
    declared_in_role: Dict[str, set[str]] = {r: set() for r in roles}

    for creator_role, var_name, var_type in creator_decls:
        if creator_role not in role_set:
            raise ValueError(f"Unknown creator role {creator_role} for {var_name}")
        var_origin[var_name] = (creator_role, var_type)
        role_decls[creator_role].append(f"fresh {var_name}: {var_type};")
        declared_in_role[creator_role].add(var_name)

    for idx, sender, receiver, msg in steps:
        for ident in _identifiers_in_message(msg):
            if ident in var_origin and ident not in declared_in_role[receiver]:
                _, vtype = var_origin[ident]
                role_decls[receiver].append(f"var {ident}: {vtype};")
                declared_in_role[receiver].add(ident)
        role_events[sender].append(f"send_{idx}({sender}, {receiver}, {msg});")
        role_events[receiver].append(f"recv_{idx}({sender}, {receiver}, {msg});")

    for label, claiming_role, prop, params in claims:
        if params:
            p_str = ", ".join(params)
            role_claims[claiming_role].append(f"claim_{label}({claiming_role}, {prop}, {p_str});")
        else:
            role_claims[claiming_role].append(f"claim_{label}({claiming_role}, {prop});")

    return {
        r: role_decls[r] + role_events[r] + role_claims[r]
        for r in roles
    }


# ---------------------------------------------------------------------------
# 2. Symbolic Dolev-Yao Intruder Closure & Equational Primitive Gate
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class Atom:
    name: str


@dataclass(frozen=True)
class Func:
    op: str
    args: Tuple["Term", ...]


@dataclass(frozen=True)
class Enc:
    plaintext: Tuple["Term", ...]
    key: "Term"


Term = Atom | Func | Enc


def normalize_term(term: Term, equational_dh: bool = False) -> Term:
    """Normalize symbolic terms under free SPDL algebra or abelian Diffie-Hellman exponentiation."""
    if isinstance(term, Atom):
        return term
    if isinstance(term, Enc):
        return Enc(
            tuple(normalize_term(t, equational_dh) for t in term.plaintext),
            normalize_term(term.key, equational_dh),
        )
    norm_args = tuple(normalize_term(a, equational_dh) for a in term.args)
    if equational_dh and term.op == "exp" and len(norm_args) == 2:
        base, exponent = norm_args
        if isinstance(base, Func) and base.op == "exp" and len(base.args) == 2:
            g_base, inner_exp = base.args
            exps = sorted([inner_exp, exponent], key=repr)
            return Func("exp", (Func("exp", (g_base, exps[0])), exps[1]))
    return Func(term.op, norm_args)


def inverse_key(key: Term) -> Term:
    """Return matching decryption key under Dolev-Yao asymmetric or symmetric key pairs."""
    if isinstance(key, Func) and key.op == "pk" and len(key.args) == 1:
        return Func("sk", key.args)
    if isinstance(key, Func) and key.op == "sk" and len(key.args) == 1:
        return Func("pk", key.args)
    return key


def dolev_yao_closure(
    initial_knowledge: Sequence[Term],
    intercepted_messages: Sequence[Term],
    public_constructors: Sequence[Tuple[str, int]] = (("exp", 2), ("h", 1), ("pk", 1)),
    equational_dh: bool = False,
    max_depth: int = 3,
) -> set[Term]:
    """Compute bounded symbolic Dolev-Yao intruder knowledge closure."""
    known: set[Term] = {
        normalize_term(t, equational_dh)
        for t in list(initial_knowledge) + list(intercepted_messages)
    }

    def term_depth(t: Term) -> int:
        if isinstance(t, Atom):
            return 0
        if isinstance(t, Func):
            return 1 + max((term_depth(a) for a in t.args), default=0)
        return 1 + max([term_depth(t.key)] + [term_depth(p) for p in t.plaintext])

    changed = True
    while changed:
        changed = False
        snapshot = list(known)
        for item in snapshot:
            if isinstance(item, Enc):
                dec_key = normalize_term(inverse_key(item.key), equational_dh)
                if dec_key in known:
                    for pt in item.plaintext:
                        n_pt = normalize_term(pt, equational_dh)
                        if n_pt not in known:
                            known.add(n_pt)
                            changed = True
        snapshot = [t for t in known if term_depth(t) < max_depth]
        for op, arity in public_constructors:
            if arity == 1:
                for a in snapshot:
                    cand = normalize_term(Func(op, (a,)), equational_dh)
                    if cand not in known:
                        known.add(cand)
                        changed = True
            elif arity == 2:
                for a in snapshot:
                    for b in snapshot:
                        if op == "exp" and isinstance(b, Func):
                            continue
                        cand = normalize_term(Func(op, (a, b)), equational_dh)
                        if term_depth(cand) <= max_depth and cand not in known:
                            known.add(cand)
                            changed = True
    return known


def allow_spdl_lowering(declared_primitives: Sequence[str]) -> Tuple[bool, str]:
    """Bicameral Allow(S) gate blocking equational primitives from lowering to free SPDL functions."""
    for prim in declared_primitives:
        norm = prim.strip().lower()
        if norm in EQUATIONAL_PRIMITIVES:
            return (
                False,
                f"ROUTE_EQUATIONAL_PROVER: '{prim}' requires equational unification (Tamarin/ProVerif); "
                "lowering to uninterpreted SPDL `const f: Function;` is unsound.",
            )
    return True, "ALLOW_SPDL_REWRITE"


# ---------------------------------------------------------------------------
# 3. Pre-Compilation Distribution Control & Dual-Homomorphism Claim Audit
# ---------------------------------------------------------------------------

def accessible_volume(probs: Sequence[float], tau: float = 0.05) -> int:
    """Strict superlevel Accessible Volume A_tau(p) = sum_i 1[p_i > tau]."""
    return sum(1 for p in probs if p > tau)


def top16_pigeonhole_exact(top16_probs: Sequence[float], tau: float = 0.16) -> Tuple[int, bool]:
    """Exact Top-K Accessible Volume via Pigeonhole Bound p_{K+1} <= min(p_tail, 1 / (K + 1))."""
    k = len(top16_probs)
    max_unobserved = 1.0 - min(1.0, sum(top16_probs))
    pigeonhole_cap = min(max_unobserved, 1.0 / float(k + 1))
    is_exact = tau >= pigeonhole_cap
    return sum(1 for p in top16_probs if p > tau), is_exact


def quartic_sharpness_bounds_top_k(top_k_probs: Sequence[float], vocab_size: int) -> Tuple[float, float]:
    """Exact Schur-convex [lower, upper] bounds on ||p||_4 = (sum_{i=1}^N p_i^4)^(1/4)."""
    k = len(top_k_probs)
    obs_m4 = sum(p ** 4 for p in top_k_probs)
    rem = max(0.0, 1.0 - sum(top_k_probs))
    p_k = min(top_k_probs) if top_k_probs else 1.0
    n_tail = max(1, vocab_size - k)

    m4_lo = obs_m4 + n_tail * ((rem / n_tail) ** 4)
    cap = min(p_k, rem)
    if cap <= 0.0 or rem <= 0.0:
        m4_hi = obs_m4
    else:
        full_slots = min(n_tail, int(rem // cap))
        leftover = max(0.0, rem - full_slots * cap)
        m4_hi = obs_m4 + full_slots * (cap ** 4) + (leftover ** 4 if full_slots < n_tail else 0.0)
    return m4_lo ** 0.25, max(m4_lo ** 0.25, m4_hi ** 0.25)


def psychometric_threshold(clarify_cost: float, correct_reward: float, wrong_commit_penalty: float) -> float:
    """Decision-theoretic watermark tau* = c_o / (R_c + C_m)."""
    if clarify_cost <= 0.0 or (correct_reward + wrong_commit_penalty) <= 0.0:
        raise ValueError("Costs and rewards must be positive.")
    return clarify_cost / (correct_reward + wrong_commit_penalty)


def unjustified_narrowing_flag(
    probs_prev: Sequence[float],
    probs_curr: Sequence[float],
    has_source_provenance: bool,
    tau: float = 0.05,
) -> bool:
    """Detect compliance-cascade option narrowing Delta A_tau <= -2 without source provenance."""
    delta = accessible_volume(probs_curr, tau=tau) - accessible_volume(probs_prev, tau=tau)
    return (delta <= -2) and (not has_source_provenance)


def kloster_jensen_disagreement(forecasts: Sequence[Sequence[float]]) -> float:
    """Cross-family Brier variance decomposition D_K = mean(M_2) - M_2(p_bar)."""
    k_cnt = len(forecasts)
    if k_cnt == 0:
        return 0.0
    n_dim = len(forecasts[0])
    w = 1.0 / k_cnt
    p_bar = [sum(f[i] for f in forecasts) * w for i in range(n_dim)]
    m2_mean = sum(sum(p * p for p in f) for f in forecasts) * w
    m2_bar = sum(p * p for p in p_bar)
    return max(0.0, m2_mean - m2_bar)


def shapiro_divide_and_query_steps(statement_count: int) -> int:
    """Maximum oracle bisection queries ceil(log2(s)) to isolate a faulty PDL step."""
    if statement_count <= 1:
        return 1
    return math.ceil(math.log2(statement_count))


def shapiro_divide_and_query(steps: Sequence[str], oracle_prefix_ok: Callable[[int], bool]) -> Tuple[int, int]:
    """Shapiro Divide-and-Query binary search isolating the first faulty protocol step."""
    lo, hi = 0, len(steps) - 1
    queries = 0
    while lo < hi:
        mid = (lo + hi) // 2
        queries += 1
        if oracle_prefix_ok(mid):
            lo = mid + 1
        else:
            hi = mid
    return lo, queries


def _norm_stmt(s: str) -> str:
    s = re.sub(r"//.*$", "", s).strip()
    return re.sub(r"\s+", " ", s)


def peng_statement_em(generated_stmts: Sequence[str], reference_stmts: Sequence[str]) -> float:
    """Statement-level precision EM = n_correct / N_generated."""
    if not generated_stmts:
        return 0.0
    ref_pool = [_norm_stmt(r) for r in reference_stmts]
    used = [False] * len(ref_pool)
    matched = 0
    for g in generated_stmts:
        gn = _norm_stmt(g)
        for idx, rn in enumerate(ref_pool):
            if not used[idx] and gn == rn:
                used[idx] = True
                matched += 1
                break
    return matched / float(len(generated_stmts))


def dual_homomorphism_metrics(
    generated_events: Sequence[str],
    reference_events: Sequence[str],
    generated_claims: Sequence[str],
    reference_claims: Sequence[str],
) -> Dict[str, float | int | bool]:
    """Orthogonal transition-vs.-claim ratio-scale evaluation (Zuse measurement decomposition)."""
    ev_prec = peng_statement_em(generated_events, reference_events)
    ev_rec = peng_statement_em(reference_events, generated_events)
    ev_f1 = (2 * ev_prec * ev_rec / (ev_prec + ev_rec)) if (ev_prec + ev_rec) > 0 else 0.0

    cl_prec = peng_statement_em(generated_claims, reference_claims)
    cl_rec = peng_statement_em(reference_claims, generated_claims)
    cl_f1 = (2 * cl_prec * cl_rec / (cl_prec + cl_rec)) if (cl_prec + cl_rec) > 0 else 0.0

    omitted_claims = max(0, len(reference_claims) - int(round(cl_rec * len(reference_claims))))
    return {
        "event_precision": round(ev_prec, 4),
        "event_recall": round(ev_rec, 4),
        "event_f1": round(ev_f1, 4),
        "claim_precision": round(cl_prec, 4),
        "claim_recall": round(cl_rec, 4),
        "claim_f1": round(cl_f1, 4),
        "omitted_claim_gap": omitted_claims,
        "incomplete_claims_fault": omitted_claims > 0,
    }


def counterfactual_claim_coverage(security_clause_shifts: Mapping[str, float], min_shift: float = 1e-3) -> List[str]:
    """Oracle-free reverse counterfactual coverage audit over security goal clauses."""
    return [clause for clause, shift in security_clause_shifts.items() if abs(shift) < min_shift]


# ---------------------------------------------------------------------------
# 4. Theorem 13 Unbiased U-Statistic Cipher Round-Diffusion Cliff Detector
# ---------------------------------------------------------------------------

def _unbiased_collision_u_stats(samples: bytes | Sequence[int], n_bins: int = 256) -> Dict[str, float]:
    """Compute exact Theorem 13 unbiased collision U-statistic M_2_hat, excess chi2, and Z_Kloster."""
    if n_bins < 2:
        raise ValueError("n_bins must be >= 2")
    counts = [0] * n_bins
    s_total = 0
    for val in samples:
        b = int(val)
        if 0 <= b < n_bins:
            counts[b] += 1
            s_total += 1
    if s_total < 2:
        return {
            "samples": float(s_total),
            "m2_unbiased": 0.0,
            "excess_chi2": 0.0,
            "z_kloster": 0.0,
        }
    pair_collisions = sum(c * (c - 1) for c in counts if c >= 2)
    denom = float(s_total * (s_total - 1))
    m2_unb = float(pair_collisions) / denom
    unif_m2 = 1.0 / float(n_bins)
    excess_chi2 = float(n_bins) * m2_unb - 1.0
    null_var = (2.0 * float(n_bins - 1)) / (float(n_bins * n_bins) * denom)
    null_sd = math.sqrt(max(null_var, 1e-30))
    z_kloster = (m2_unb - unif_m2) / null_sd
    return {
        "samples": float(s_total),
        "m2_unbiased": round(m2_unb, 8),
        "excess_chi2": round(excess_chi2, 6),
        "z_kloster": round(z_kloster, 6),
    }


def scan_cipher_diffusion_cliff(
    round_outputs: Mapping[int, bytes | Sequence[int]] | Sequence[bytes | Sequence[int]],
    *,
    n_bins: int = 256,
    z_threshold: float = 4.0,
) -> Dict[str, Any]:
    """Detect the exact round-diffusion cliff of a block/stream/ARX cipher via Theorem 13 U-statistics.

    Sub-diffused rounds exhibit structured byte collisions (Z_Kloster >= z_threshold).
    The diffusion cliff is the earliest round r_cliff at which Z_Kloster drops into the
    uniform pseudorandom null band (< z_threshold) and remains diffused for all subsequent rounds.
    """
    if isinstance(round_outputs, Mapping):
        ordered_items = sorted((int(r), data) for r, data in round_outputs.items())
    else:
        ordered_items = [(idx + 1, data) for idx, data in enumerate(round_outputs)]
    if not ordered_items:
        raise ValueError("round_outputs must be non-empty")

    rounds_report: List[Dict[str, Any]] = []
    for r_num, buf in ordered_items:
        st = _unbiased_collision_u_stats(buf, n_bins=n_bins)
        diffused = bool(st["samples"] >= 16 and st["z_kloster"] < z_threshold)
        rounds_report.append(
            {
                "round": r_num,
                "samples": int(st["samples"]),
                "m2_unbiased": st["m2_unbiased"],
                "excess_chi2": st["excess_chi2"],
                "z_kloster": st["z_kloster"],
                "regime": "DIFFUSED_PSEUDORANDOM" if diffused else "STRUCTURED_SUB_DIFFUSION",
                "diffused": diffused,
            }
        )

    cliff_round: Optional[int] = None
    for idx in range(len(rounds_report)):
        if all(item["diffused"] for item in rounds_report[idx:]):
            cliff_round = int(rounds_report[idx]["round"])
            break

    max_z_drop = 0.0
    steepest_transition: Optional[Tuple[int, int]] = None
    for idx in range(1, len(rounds_report)):
        drop = float(rounds_report[idx - 1]["z_kloster"]) - float(rounds_report[idx]["z_kloster"])
        if drop > max_z_drop:
            max_z_drop = drop
            steepest_transition = (int(rounds_report[idx - 1]["round"]), int(rounds_report[idx]["round"]))

    verdict = (
        "DIFFUSION_CLIFF_VERIFIED"
        if cliff_round is not None
        else "WEAK_CIPHER_NO_DIFFUSION_CLIFF"
    )
    body = {
        "contract": PROTOCOL_SPDL_CONTRACT,
        "verdict": verdict,
        "n_bins": n_bins,
        "z_threshold": z_threshold,
        "total_rounds_scanned": len(rounds_report),
        "cliff_round": cliff_round,
        "max_z_drop": round(max_z_drop, 6),
        "steepest_transition": list(steepest_transition) if steepest_transition else None,
        "rounds": rounds_report,
    }
    digest = hashlib.sha384(
        json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    body["receipt_sha384"] = digest
    return body


# ---------------------------------------------------------------------------
# 5. Unified Protocol SPDL + Cipher Diffusion Auditor & Built-In Demo
# ---------------------------------------------------------------------------

_SPDL_VAR_DECL_RE = re.compile(r"\b(?:fresh|var)\s+([A-Za-z_][A-Za-z0-9_']*)\s*:\s*([A-Za-z_][A-Za-z0-9_']*)\s*;")
_SPDL_CONST_FUNC_RE = re.compile(r"\bconst\s+([A-Za-z_][A-Za-z0-9_']*)\s*:\s*Function\s*;")
_SPDL_ENC_RE = re.compile(r"\{[^{}]+\}[A-Za-z_][A-Za-z0-9_'(),\s]*")


def audit_protocol_spdl_and_diffusion(
    *,
    spdl_text: str = "",
    declared_primitives: Sequence[str] = (),
    type_env: Optional[Mapping[str, str]] = None,
    encryption_terms: Sequence[str] = (),
    round_outputs: Optional[Mapping[int, bytes | Sequence[int]] | Sequence[bytes | Sequence[int]]] = None,
    z_threshold: float = 4.0,
) -> Dict[str, Any]:
    """Audit an SPDL protocol specification and optional cipher round outputs for soundness flaws."""
    env: Dict[str, str] = dict(type_env or {})
    prims: List[str] = [str(p) for p in declared_primitives]
    enc_terms: List[str] = [str(e) for e in encryption_terms]

    if spdl_text:
        for v_name, v_type in _SPDL_VAR_DECL_RE.findall(spdl_text):
            env.setdefault(v_name, v_type)
        for fn_name in _SPDL_CONST_FUNC_RE.findall(spdl_text):
            if fn_name not in prims:
                prims.append(fn_name)
        for raw_enc in _SPDL_ENC_RE.findall(spdl_text):
            cleaned = raw_enc.split(";")[0].split(")")[0].strip().rstrip(",")
            if cleaned.startswith("{") and "}" in cleaned and cleaned not in enc_terms:
                enc_terms.append(cleaned)

    allow_ok, allow_msg = allow_spdl_lowering(prims)
    findings: List[Dict[str, str]] = []
    if not allow_ok:
        findings.append(
            {
                "severity": "HIGH",
                "title": "UNSOUND_EQUATIONAL_SPDL_LOWERING",
                "detail": allow_msg,
            }
        )

    encryption_checks: List[Dict[str, Any]] = []
    for term_str in enc_terms:
        try:
            peng_ok = strict_peng_eq18_accepts_encryption(term_str)
            galois_ok = repaired_kinded_accepts_encryption(term_str, env)
            key_slot = _extract_encryption_key_slot(term_str)
        except ValueError as exc:
            encryption_checks.append(
                {"term": term_str, "strict_eq18": False, "galois_kinded": False, "error": str(exc)}
            )
            findings.append(
                {
                    "severity": "MEDIUM",
                    "title": "MALFORMED_SPDL_ENCRYPTION_TERM",
                    "detail": str(exc),
                }
            )
            continue

        encryption_checks.append(
            {
                "term": term_str,
                "key_slot": key_slot,
                "declared_type": env.get(key_slot),
                "strict_eq18": peng_ok,
                "galois_kinded": galois_ok,
            }
        )
        if not galois_ok:
            findings.append(
                {
                    "severity": "HIGH",
                    "title": "NON_KEY_ENCRYPTION_TERM",
                    "detail": (
                        f"Encryption term '{term_str}' uses non-key slot '{key_slot}' "
                        f"(declared type={env.get(key_slot)!r}); rejected by Galois-kinded KeyTerm gate."
                    ),
                }
            )

    diffusion_report: Optional[Dict[str, Any]] = None
    if round_outputs is not None:
        diffusion_report = scan_cipher_diffusion_cliff(round_outputs, z_threshold=z_threshold)
        if diffusion_report["cliff_round"] is None:
            findings.append(
                {
                    "severity": "CRITICAL",
                    "title": "WEAK_CIPHER_NO_DIFFUSION_CLIFF",
                    "detail": (
                        f"Cipher failed Theorem 13 unbiased U-statistic diffusion across all "
                        f"{diffusion_report['total_rounds_scanned']} scanned rounds."
                    ),
                }
            )

    result = {
        "contract": PROTOCOL_SPDL_CONTRACT,
        "allow_spdl_lowering": allow_ok,
        "lowering_directive": allow_msg,
        "type_environment": env,
        "encryption_checks": encryption_checks,
        "diffusion_cliff": diffusion_report,
        "findings": findings,
        "passed": len(findings) == 0,
    }
    result["receipt_sha384"] = hashlib.sha384(
        json.dumps(result, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    return result


def _simulate_toy_arx_rounds(num_rounds: int = 6, n_bytes: int = 512) -> Dict[int, bytes]:
    """Generate deterministic multi-round byte streams transitioning from low-entropy plaintext to full ARX diffusion."""
    state = [0 if (i % 4 != 0) else (i & 0x0F) for i in range(n_bytes)]
    out: Dict[int, bytes] = {}
    # Round 1: sparse local nibble shift (highly structured, non-uniform)
    r1 = [((b << 1) ^ (i & 0x03)) & 0xFF for i, b in enumerate(state)]
    out[1] = bytes(r1)
    # Round 2: 16-value masked mixer (still strongly sub-diffused, Z >> 4)
    r2 = [((r1[i] + r1[(i - 1) % n_bytes]) & 0x1F) for i in range(n_bytes)]
    out[2] = bytes(r2)
    # Rounds 3..num_rounds: full 64-bit SplitMix/ARX avalanche across state indices
    cur = list(r2)
    for rnd in range(3, num_rounds + 1):
        nxt: List[int] = []
        for i in range(n_bytes):
            x = (cur[i] + 0x9E3779B97F4A7C15 + i * 0xBF58476D1CE4E5B9 + rnd * 0x94D049BB133111EB) & 0xFFFFFFFFFFFFFFFF
            x = ((x ^ (x >> 30)) * 0xBF58476D1CE4E5B9) & 0xFFFFFFFFFFFFFFFF
            x = ((x ^ (x >> 27)) * 0x94D049BB133111EB) & 0xFFFFFFFFFFFFFFFF
            x = x ^ (x >> 31)
            nxt.append(int(x & 0xFF))
        cur = nxt
        out[rnd] = bytes(cur)
    return out


def run_protocol_spdl_and_diffusion_demo() -> Dict[str, Any]:
    """Execute deterministic end-to-end verification demo of Paper #41 SPDL + Theorem 13 diffusion cliff."""
    type_env = {"Kab": "SessionKey", "Na": "Nonce", "Nb": "Nonce"}
    yahalom_term = "{Nb}Kab"
    bad_nonce_term = "{Nb}Na"

    # Unauthenticated Diffie-Hellman MitM demonstration: free algebra misses secret recovery, equational_dh catches it
    g = Atom("g")
    a_priv = Atom("a")
    ni_priv = Atom("n_I")
    secret_m = Atom("SecretPayload")
    ga = Func("exp", (g, a_priv))
    # Alice encrypts SecretPayload under (g^n_I)^a thinking she talks to Bob; intruder knows g, n_I, g^a, ciphertext
    alice_shared = Func("exp", (Func("exp", (g, ni_priv)), a_priv))
    ciphertext = Enc((secret_m,), alice_shared)
    free_closure = dolev_yao_closure([g, ni_priv, ga], [ciphertext], equational_dh=False)
    eq_closure = dolev_yao_closure([g, ni_priv, ga], [ciphertext], equational_dh=True)
    allow_dh, dh_msg = allow_spdl_lowering(["diffie-hellman"])

    rounds = _simulate_toy_arx_rounds(6, 512)
    cliff = scan_cipher_diffusion_cliff(rounds, z_threshold=4.0)

    dual = dual_homomorphism_metrics(
        generated_events=["send_1(I, R, {Na}Kab);", "recv_1(I, R, {Na}Kab);"],
        reference_events=["send_1(I, R, {Na}Kab);", "recv_1(I, R, {Na}Kab);"],
        generated_claims=["claim_i1(I, Secret, Na);"],
        reference_claims=["claim_i1(I, Secret, Na);", "claim_i2(I, Nisynch);", "claim_i3(I, Niagree);"],
    )

    return {
        "contract": PROTOCOL_SPDL_CONTRACT,
        "yahalom_session_key": {
            "term": yahalom_term,
            "strict_peng_eq18": strict_peng_eq18_accepts_encryption(yahalom_term),
            "repaired_galois_kinded": repaired_kinded_accepts_encryption(yahalom_term, type_env),
        },
        "nonce_key_rejection": {
            "term": bad_nonce_term,
            "repaired_galois_kinded": repaired_kinded_accepts_encryption(bad_nonce_term, type_env),
        },
        "dolev_yao_dh_soundness": {
            "free_algebra_leaks_secret": secret_m in free_closure,
            "equational_dh_exposes_mitm": secret_m in eq_closure,
            "allow_spdl_lowering": allow_dh,
            "directive": dh_msg,
        },
        "dual_homomorphism_claim_audit": dual,
        "cipher_diffusion_cliff": cliff,
    }


__all__ = [
    "Atom",
    "EQUATIONAL_PRIMITIVES",
    "Enc",
    "Func",
    "KEY_TYPE_NAMES",
    "PROTOCOL_SPDL_CONTRACT",
    "Term",
    "accessible_volume",
    "allow_spdl_lowering",
    "audit_protocol_spdl_and_diffusion",
    "counterfactual_claim_coverage",
    "dolev_yao_closure",
    "dual_homomorphism_metrics",
    "inverse_key",
    "kloster_jensen_disagreement",
    "normalize_term",
    "peng_statement_em",
    "project_spdl_roles",
    "psychometric_threshold",
    "quartic_sharpness_bounds_top_k",
    "repaired_kinded_accepts_encryption",
    "run_protocol_spdl_and_diffusion_demo",
    "scan_cipher_diffusion_cliff",
    "shapiro_divide_and_query",
    "shapiro_divide_and_query_steps",
    "strict_peng_eq18_accepts_encryption",
    "top16_pigeonhole_exact",
    "unjustified_narrowing_flag",
]
