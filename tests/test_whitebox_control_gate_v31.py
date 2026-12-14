"""Verification suite for the Unified White-Box Output-Distribution Control Gate (v36)."""

from __future__ import annotations

import math
import random

from ablation.zoe_stem.whitebox_control import (
    WhiteBoxGateConfig,
    accessible_volume_bounds,
    brier_divergence_bounds,
    edmonds_karp_crux_slice,
    evaluate_whitebox_gate,
    extract_answer_token_distributions,
    layer_cake_functional,
    quartic_sharpness_bounds,
    reconstruct_topk_simplex,
)


def test_pigeonhole_tail_exactness_at_k16_tau_016() -> None:
    rng = random.Random(20261214)
    for _ in range(25):
        weights = [rng.paretovariate(1.3) for _ in range(256)]
        total = sum(weights)
        full_probs = sorted([w / total for w in weights], reverse=True)
        true_a_tau = sum(1 for p in full_probs if p > 0.16)

        top16_logprobs = [{"token": f"t{i}", "logprob": math.log(full_probs[i])} for i in range(16)]
        simplex = reconstruct_topk_simplex(top16_logprobs, vocab_size=151_936)
        a_min, a_max, exact = accessible_volume_bounds(simplex, tau=0.16)

        assert exact is True
        assert a_min == a_max == true_a_tau


def test_layer_cake_recovers_shannon_entropy_and_quartic_norm() -> None:
    probs = [0.62, 0.14, 0.09, 0.07, 0.05, 0.03]
    expected_h = -sum(p * math.log(p) for p in probs)
    computed_h = layer_cake_functional(probs, lambda t: 0.0 if t <= 0.0 else -t * math.log(t))
    assert abs(computed_h - expected_h) < 1e-12

    expected_q4 = sum(p ** 4 for p in probs)
    computed_q4 = layer_cake_functional(probs, lambda t: t ** 4)
    assert abs(computed_q4 - expected_q4) < 1e-12


def test_schur_convex_phi4_and_1lipschitz_brier_containment() -> None:
    rng = random.Random(314159)
    n_vocab = 2048
    for _ in range(20):
        raw = [rng.expovariate(1.0) for _ in range(n_vocab)]
        raw[0] *= 40.0
        s = sum(raw)
        full_p = sorted([x / s for x in raw], reverse=True)

        true_phi4 = sum(p ** 4 for p in full_p) ** 0.25
        true_dk = 0.5 * ((1.0 - full_p[0]) ** 2 + sum(p * p for p in full_p[1:]))

        top16 = [{"token": f"v{i}", "logprob": math.log(full_p[i])} for i in range(16)]
        simplex = reconstruct_topk_simplex(top16, vocab_size=n_vocab)
        p4_min, p4_max = quartic_sharpness_bounds(simplex)
        dk_min, dk_max, _, _ = brier_divergence_bounds(simplex)

        assert p4_min - 1e-12 <= true_phi4 <= p4_max + 1e-12
        assert dk_min - 1e-12 <= true_dk <= dk_max + 1e-12


def test_gate_commit_vs_edmonds_karp_escalation_and_think_stripping() -> None:
    sharp_steps = [
        {"token": "<think>", "top_logprobs": [{"token": "<think>", "logprob": -0.1}]},
        {"token": "hmm", "top_logprobs": [{"token": "hmm", "logprob": -0.8}]},
        {"token": "</think>", "top_logprobs": [{"token": "</think>", "logprob": -0.05}]},
        {
            "token": "SAFE",
            "top_logprobs": [
                {"token": "SAFE", "logprob": math.log(0.78)},
                {"token": "BOUNDED", "logprob": math.log(0.08)},
                {"token": "OK", "logprob": math.log(0.05)},
            ],
        },
    ]
    cleaned = extract_answer_token_distributions(sharp_steps)
    assert len(cleaned) == 1 and cleaned[0][0] == "SAFE"

    v_commit = evaluate_whitebox_gate(sharp_steps, config=WhiteBoxGateConfig())
    assert v_commit.commit_local_zero_cost is True
    assert v_commit.a_tau_min == v_commit.a_tau_max == 1

    bimodal_top = [
        {"token": "PATH_A", "logprob": math.log(0.46)},
        {"token": "PATH_B", "logprob": math.log(0.44)},
        {"token": "PATH_C", "logprob": math.log(0.05)},
    ]
    filler = "\n".join(f"+{i*4:04x} nop" for i in range(180))
    cfg_ctx = {
        "func_addr": "0x401120",
        "imports": ["recv", "strcpy", "system"],
        "cfg_edges": [("entry", "crt_init"), ("crt_init", "parse"), ("parse", "copy_sink"), ("parse", "exec_sink")],
        "entry_block": "entry",
        "sink_block": "exec_sink",
        "disasm": f"{filler}\ncall recv\ncmp eax, 0\njle .exit\ncall strcpy\ncall system\n.exit:\nret",
    }
    v_esc = evaluate_whitebox_gate(bimodal_top, config=WhiteBoxGateConfig(), context=cfg_ctx)
    assert v_esc.commit_local_zero_cost is False
    assert v_esc.crux_slice is not None
    assert v_esc.crux_slice["compression_ratio"] > 0.65
