"""Split Conformal Prediction & Accessible Volume Layer for Ablation's BERT + Jaccard Backbone.

Pure Python 3 standard-library module uniting Ablation's BERT semantic similarity +
structural Jaccard corroboration floor with Vovk's finite-sample split conformal
prediction sets:

    C(f) = { c : score(f, c) >= 1 - q_hat_alpha }
    |C(f)| = A_{tau_conf}(score)  with  tau_conf = 1 - q_hat_alpha

Behavior on new functions, CWE vulnerability signatures, or long-text RE findings:
  - |C(f)| == 1 -> SHARP_SINGLETON (easy match; one sharp answer at guaranteed coverage)
  - |C(f)| >= 2 -> AMBIGUOUS_SET   (hard match; keeps all surviving options above cutoff)
  - |C(f)| == 0 -> NOVEL_ABSTAIN   (out-of-library / uncorroborated; triggers abstain)
  - Long-text findings -> strips shaky claims below calibrated cutoff tau_conf.

Constitutional Axiom:
  measurement != evidence != belief update != action
"""
from __future__ import annotations

from dataclasses import dataclass, field
import hashlib
import json
import math
import re
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

_TOKEN_RE = re.compile(r"[a-z0-9_]+")
_STOPWORDS = frozenset({
    "a", "an", "and", "are", "as", "at", "be", "by", "for", "from", "in",
    "into", "is", "it", "of", "on", "or", "that", "the", "to", "with",
})


def _canonical_sha384(obj: Any) -> str:
    raw = json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
    return hashlib.sha384(raw).hexdigest()


def tokenize_structural_terms(text: str) -> frozenset[str]:
    """Extract normalized structural tokens + bigrams for Jaccard corroboration."""
    words = [w for w in _TOKEN_RE.findall((text or "").lower()) if len(w) > 1 and w not in _STOPWORDS]
    bigrams = [f"{words[i]}_{words[i + 1]}" for i in range(len(words) - 1)]
    return frozenset(words + bigrams)


def lexical_jaccard(text_a: str, text_b: str) -> float:
    """Jaccard similarity over structural unigrams + bigrams in [0, 1]."""
    sa = tokenize_structural_terms(text_a)
    sb = tokenize_structural_terms(text_b)
    if not sa or not sb:
        return 0.0
    union = len(sa | sb)
    return (len(sa & sb) / union) if union > 0 else 0.0


def bert_jaccard_fusion_score(
    semantic_score: float,
    jaccard_score: float,
    *,
    jaccard_floor: float = 0.15,
    alpha_sem: float = 0.65,
) -> float:
    """Fuse BERT semantic cosine similarity with Ablation's structural Jaccard floor.

    Suppresses generic-C semantic false positives when structural overlap falls below
    jaccard_floor while preserving smooth monotonicity in [0, 1].
    """
    sem = min(1.0, max(0.0, float(semantic_score)))
    jac = min(1.0, max(0.0, float(jaccard_score)))
    if not (0.0 <= alpha_sem <= 1.0):
        raise ValueError("alpha_sem must lie in [0, 1]")
    blended = alpha_sem * sem + (1.0 - alpha_sem) * jac
    if jaccard_floor > 0.0 and jac < jaccard_floor:
        # Smooth structural penalty below floor (max 50% dampening at jac == 0)
        penalty = 0.50 + 0.50 * (jac / jaccard_floor)
        return round(min(1.0, max(0.0, blended * penalty)), 6)
    return round(min(1.0, max(0.0, blended)), 6)


@dataclass
class ConformalCalibrationReceipt:
    """Immutable finite-sample split-conformal calibration threshold."""
    n_cal: int
    alpha: float
    target_coverage: float
    q_hat_nonconformity: float
    tau_conformal: float
    receipt_sha384: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "contract": "ablation-conformal-bert-jaccard/v1",
            "n_cal": self.n_cal,
            "alpha": self.alpha,
            "target_coverage": self.target_coverage,
            "q_hat_nonconformity": self.q_hat_nonconformity,
            "tau_conformal": self.tau_conformal,
            "receipt_sha384": self.receipt_sha384,
        }


@dataclass
class ConformalMatchSet:
    """Set-valued vulnerability / homolog prediction with Accessible Volume cardinality."""
    verdict: str  # SHARP_SINGLETON | AMBIGUOUS_SET | NOVEL_ABSTAIN
    a_tau: int
    tau_conformal: float
    alpha: float
    target_coverage: float
    candidates: List[Dict[str, Any]] = field(default_factory=list)
    abstain_recommended: bool = False
    receipt_sha384: str = ""

    @property
    def singleton(self) -> Optional[Dict[str, Any]]:
        return self.candidates[0] if len(self.candidates) == 1 else None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "contract": "ablation-conformal-match-set/v1",
            "verdict": self.verdict,
            "a_tau": self.a_tau,
            "tau_conformal": self.tau_conformal,
            "alpha": self.alpha,
            "target_coverage": self.target_coverage,
            "abstain_recommended": self.abstain_recommended,
            "candidates": self.candidates,
            "receipt_sha384": self.receipt_sha384,
        }


class ConformalVulnerabilityCalibrator:
    """Split conformal calibrator turning BERT + Jaccard scores into guaranteed sets."""

    def __init__(self, calibration: Optional[ConformalCalibrationReceipt] = None) -> None:
        self.calibration = calibration

    def calibrate(
        self,
        true_label_scores: Sequence[float],
        *,
        alpha: float = 0.10,
    ) -> ConformalCalibrationReceipt:
        """Calibrate finite-sample cutoff tau_conf = 1 - q_hat on known ground-truth matches.

        Under exchangeability between calibration and new targets, P(y_true in C(x_new)) >= 1 - alpha.
        """
        n = len(true_label_scores)
        if n < 1:
            raise ValueError("Require at least 1 labeled calibration score")
        if not (0.0 < alpha < 1.0):
            raise ValueError("alpha must lie strictly in (0, 1)")

        # Nonconformity score s_i = 1 - score(x_i, y_i)
        nonconf = sorted(min(1.0, max(0.0, 1.0 - float(s))) for s in true_label_scores)
        rank = int(math.ceil((n + 1) * (1.0 - alpha)))
        idx = min(n - 1, max(0, rank - 1))
        q_hat = nonconf[idx]
        tau_conf = max(0.0, min(1.0, 1.0 - q_hat))

        body = {
            "contract": "ablation-conformal-bert-jaccard/v1",
            "n_cal": n,
            "alpha": round(alpha, 6),
            "target_coverage": round(1.0 - alpha, 6),
            "q_hat_nonconformity": round(q_hat, 6),
            "tau_conformal": round(tau_conf, 6),
        }
        receipt = ConformalCalibrationReceipt(
            n_cal=n,
            alpha=body["alpha"],
            target_coverage=body["target_coverage"],
            q_hat_nonconformity=body["q_hat_nonconformity"],
            tau_conformal=body["tau_conformal"],
            receipt_sha384=_canonical_sha384(body),
        )
        self.calibration = receipt
        return receipt

    def predict_set(
        self,
        candidates: Sequence[Mapping[str, Any]],
        *,
        score_key: str = "fused_score",
        eps: float = 1e-12,
    ) -> ConformalMatchSet:
        """Keep all candidates whose score >= tau_conformal (cardinality == A_tau)."""
        if self.calibration is None:
            raise RuntimeError("Call calibrate() before predict_set()")
        tau_c = self.calibration.tau_conformal

        kept = [
            dict(c) for c in candidates
            if float(c.get(score_key, 0.0)) >= tau_c - eps
        ]
        kept.sort(key=lambda c: float(c.get(score_key, 0.0)), reverse=True)
        a_tau = len(kept)

        if a_tau == 1:
            verdict = "SHARP_SINGLETON"
            abstain = False
        elif a_tau >= 2:
            verdict = "AMBIGUOUS_SET"
            abstain = True
        else:
            verdict = "NOVEL_ABSTAIN"
            abstain = True

        body = {
            "verdict": verdict,
            "a_tau": a_tau,
            "tau_conformal": tau_c,
            "alpha": self.calibration.alpha,
            "target_coverage": self.calibration.target_coverage,
            "abstain_recommended": abstain,
            "candidates": kept,
        }
        return ConformalMatchSet(
            verdict=verdict,
            a_tau=a_tau,
            tau_conformal=tau_c,
            alpha=self.calibration.alpha,
            target_coverage=self.calibration.target_coverage,
            candidates=kept,
            abstain_recommended=abstain,
            receipt_sha384=_canonical_sha384(body),
        )

    def strip_shaky_claims(
        self,
        claims: Sequence[Tuple[str, float]],
        *,
        eps: float = 1e-12,
    ) -> Dict[str, Any]:
        """Strip shaky claims below calibrated cutoff tau_conformal from long RE / LLM text."""
        if self.calibration is None:
            raise RuntimeError("Call calibrate() before strip_shaky_claims()")
        tau_c = self.calibration.tau_conformal
        kept: List[Dict[str, Any]] = []
        stripped: List[Dict[str, Any]] = []
        for idx, (text, score) in enumerate(claims):
            sc = float(score)
            rec = {"index": idx, "claim": text, "score": round(sc, 6)}
            if sc >= tau_c - eps:
                kept.append(rec)
            else:
                stripped.append(rec)

        result = {
            "contract": "ablation-conformal-claim-stripper/v1",
            "tau_conformal": tau_c,
            "alpha": self.calibration.alpha,
            "total_claims": len(claims),
            "kept_count": len(kept),
            "stripped_count": len(stripped),
            "retention_rate": round(len(kept) / max(1, len(claims)), 6),
            "kept_claims": kept,
            "stripped_claims": stripped,
            "filtered_text": " ".join(c["claim"] for c in kept),
        }
        result["receipt_sha384"] = _canonical_sha384(result)
        return result


__all__ = [
    "ConformalCalibrationReceipt",
    "ConformalMatchSet",
    "ConformalVulnerabilityCalibrator",
    "bert_jaccard_fusion_score",
    "lexical_jaccard",
    "tokenize_structural_terms",
]
