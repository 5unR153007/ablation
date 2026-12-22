"""Unit & finite-sample coverage tests for Ablation's Conformal BERT + Jaccard matcher."""
from __future__ import annotations

import random

from ablation.analyzers.conformal_matcher import (
    ConformalVulnerabilityCalibrator,
    bert_jaccard_fusion_score,
    lexical_jaccard,
)
from ablation.analyzers.sig_library import SigLibrary
from ablation.analyzers.version_delta import FuncFeatures, FuncMatcher


def test_bert_jaccard_fusion_suppresses_generic_semantic_bluffs() -> None:
    # Generic C pattern: high BERT cosine (0.90) but zero structural Jaccard (0.0)
    bluff = bert_jaccard_fusion_score(0.90, 0.0, jaccard_floor=0.15, alpha_sem=0.65)
    # Corroborated match: same semantic (0.90) with real Jaccard overlap (0.45)
    real = bert_jaccard_fusion_score(0.90, 0.45, jaccard_floor=0.15, alpha_sem=0.65)
    assert bluff < 0.35
    assert real > 0.70
    assert real > bluff * 2.0


def test_split_conformal_finite_sample_coverage_across_200_splits() -> None:
    rng = random.Random(20261222)
    # 120 exchangeable labeled function-match scores drawn from a realistic mixture
    all_scores = [min(0.99, max(0.05, rng.betavariate(7.0, 2.0))) for _ in range(120)]
    hits = 0
    trials = 200
    for _ in range(trials):
        perm = list(all_scores)
        rng.shuffle(perm)
        cal_set = perm[:80]
        test_pt = perm[80]
        cal = ConformalVulnerabilityCalibrator()
        rec = cal.calibrate(cal_set, alpha=0.10)
        pred = cal.predict_set([{"name": "true_sig", "fused_score": test_pt}])
        if pred.a_tau == 1:
            hits += 1
        assert len(rec.receipt_sha384) == 96
    emp_cov = hits / trials
    assert emp_cov >= 0.86, f"Expected empirical coverage near >= 0.90, got {emp_cov:.3f}"


def test_sig_library_conformal_singleton_ambiguous_and_novel_abstain() -> None:
    lib = SigLibrary()
    sigs = lib.known_signatures()
    assert len(sigs) >= 20

    # Calibrate on exact signature self-match + partial paraphrase scores (Jaccard-only offline mode)
    cal_scores = []
    for sig in sigs:
        desc = sig["description"]
        sig_text = " ".join([sig["name"], " ".join(sig.get("aliases", [])), sig["category"], desc])
        jac = lexical_jaccard(desc, sig_text)
        cal_scores.append(bert_jaccard_fusion_score(jac, jac, jaccard_floor=0.10, alpha_sem=0.65))

    cal = ConformalVulnerabilityCalibrator()
    cal.calibrate(cal_scores, alpha=0.10)

    # 1) Easy sharp match -> SHARP_SINGLETON (|C| == 1)
    sharp = lib.match_description_conformal(
        "fills a block of memory with a single repeated byte value; commonly used to zero-initialize buffers before use",
        calibrator=cal,
    )
    assert sharp.verdict == "SHARP_SINGLETON"
    assert sharp.a_tau == 1
    assert sharp.singleton["name"] == "memset"

    # 2) Novel unseen domain description -> NOVEL_ABSTAIN (|C| == 0)
    novel = lib.match_description_conformal(
        "computes celestial orbital ephemeris perturbations for jovian moons",
        calibrator=cal,
    )
    assert novel.verdict == "NOVEL_ABSTAIN"
    assert novel.a_tau == 0
    assert novel.abstain_recommended is True

    # 3) Ambiguous multi-candidate query under looser alpha -> AMBIGUOUS_SET (|C| >= 2)
    cal_loose = ConformalVulnerabilityCalibrator()
    cal_loose.calibrate([0.22, 0.25, 0.28, 0.30, 0.35], alpha=0.10)
    ambig = lib.match_description_conformal(
        "copies null-terminated string bytes to destination buffer with no bounds check",
        calibrator=cal_loose,
    )
    assert ambig.a_tau >= 2
    assert ambig.verdict == "AMBIGUOUS_SET"
    assert ambig.abstain_recommended is True


def test_homolog_finder_conformal_preserves_ties_and_abstains_on_novel() -> None:
    seed = FuncFeatures(
        va=0x1000,
        name="vuln_copy",
        n_blocks=4,
        n_edges=5,
        n_instrs=12,
        mnemonics=["mov", "add", "cmp", "jne", "push", "mov", "sub", "call", "lea", "mov", "call", "ret"],
        ngrams_4=frozenset({"mov add cmp jne", "push mov sub call", "lea mov call ret"}),
        norm_lines=["mov <R>, <R>", "call memcpy"],
        callees=["memcpy", "malloc"],
        string_xrefs=["overflow"],
    )
    exact_clone = FuncFeatures(
        va=0x2000,
        name="sub_2000",
        n_blocks=4,
        n_edges=5,
        n_instrs=12,
        mnemonics=["mov", "add", "cmp", "jne", "push", "mov", "sub", "call", "lea", "mov", "call", "ret"],
        ngrams_4=frozenset({"mov add cmp jne", "push mov sub call", "lea mov call ret"}),
        norm_lines=["mov <R>, <R>", "call memcpy"],
        callees=["memcpy", "malloc"],
        string_xrefs=["overflow"],
    )
    twin_clone = FuncFeatures(
        va=0x3000,
        name="sub_3000",
        n_blocks=4,
        n_edges=5,
        n_instrs=12,
        mnemonics=["mov", "add", "cmp", "jne", "push", "mov", "sub", "call", "lea", "mov", "call", "ret"],
        ngrams_4=frozenset({"mov add cmp jne", "push mov sub call", "lea mov call ret"}),
        norm_lines=["mov <R>, <R>", "call memcpy"],
        callees=["memcpy", "malloc"],
        string_xrefs=["overflow"],
    )
    unrelated = FuncFeatures(
        va=0x4000,
        name="sub_4000",
        n_blocks=4,
        n_edges=5,
        n_instrs=4,
        mnemonics=["xor", "nop", "ret", "int3"],
        ngrams_4=frozenset({"xor nop ret int3"}),
        norm_lines=["xor <R>, <R>"],
        callees=["printf"],
        string_xrefs=["hello"],
    )

    finder = FuncMatcher(semantic_searcher=None)
    cal = ConformalVulnerabilityCalibrator()
    cal.calibrate([0.85, 0.90, 0.92, 0.95, 0.98], alpha=0.10)

    # 1) Unique match -> SHARP_SINGLETON
    res1 = finder.find_homolog_conformal(seed, [exact_clone, unrelated], cal)
    assert res1.verdict == "SHARP_SINGLETON"
    assert res1.a_tau == 1
    assert res1.singleton["name"] == "sub_2000"

    # 2) Two indistinguishable matches -> AMBIGUOUS_SET keeping BOTH
    res2 = finder.find_homolog_conformal(seed, [exact_clone, twin_clone, unrelated], cal)
    assert res2.verdict == "AMBIGUOUS_SET"
    assert res2.a_tau == 2

    # 3) Only unrelated target -> NOVEL_ABSTAIN
    res3 = finder.find_homolog_conformal(seed, [unrelated], cal)
    assert res3.verdict == "NOVEL_ABSTAIN"
    assert res3.a_tau == 0


def test_strip_shaky_claims_drops_below_conformal_cutoff() -> None:
    cal = ConformalVulnerabilityCalibrator()
    cal.calibrate([0.65, 0.72, 0.78, 0.84, 0.91, 0.95], alpha=0.10)
    out = cal.strip_shaky_claims([
        ("Function copies unbounded input into 64-byte stack buffer.", 0.92),
        ("This binary was probably compiled by a fictional team in 1984.", 0.21),
        ("Calls strcpy without length verification.", 0.86),
    ])
    assert out["kept_count"] == 2
    assert out["stripped_count"] == 1
    assert "fictional team" not in out["filtered_text"]
    assert len(out["receipt_sha384"]) == 96
