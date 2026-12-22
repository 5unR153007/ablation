"""Comprehensive verification suite for bundled 8-Book Inverse Spine, zoe_stem math fixes,
analyzer bug fixes, and Paper #40 / Paper #41 upgrades in ABLATION + GEM v3.12.0.
"""

from __future__ import annotations

import json
import math
import os
from pathlib import Path
import subprocess
import sys
from unittest.mock import patch

import pytest

from ablation.analyzers.cfg_builder import BasicBlock, CFG, find_complete_mediation_gaps
from ablation.analyzers.entropy_mapper import EntropyMapper
from ablation.analyzers.hypothesis_models import HypothesisRecord, ProbeRecord
from ablation.analyzers.probe_ranker import (
    ProbeRanker,
    kloster_jensen_hypothesis_disagreement,
    select_shapiro_bisection_probe,
)
from ablation.analyzers.protocol_spdl_verifier import (
    Atom,
    Enc,
    Func,
    allow_spdl_lowering,
    audit_protocol_spdl_and_diffusion,
    dolev_yao_closure,
    repaired_kinded_accepts_encryption,
    run_protocol_spdl_and_diffusion_demo,
    scan_cipher_diffusion_cliff,
    strict_peng_eq18_accepts_encryption,
)
from ablation.zoe_stem.metacognition import (
    Domain,
    EvidenceSource,
    OperationalMetacognition,
    Provenance,
    arbitrate_consensus,
    kloster_breadth,
    options_from_probabilities,
    theorem4_clone_amplification_delta,
)
from ablation.zoe_stem.partition_wrapper import (
    PartitionAnswerCache,
    PartitionConfig,
    PartitionLedger,
    PartitionedAgentWrapper,
    RuntimePrimeCruxCache,
    extract_affine_steps_from_disasm,
    preprocess_cfg_inverse_spine,
)
from ablation.zoe_stem.re_pipeline import (
    DEFAULT_RE_TAXONOMY,
    ZoeReConfig,
    triage_binary,
    triage_function,
)
from ablation.zoe_stem.spine import (
    SPINE_ENGINE_MODULES,
    accessible_volume_bounds as spine_accessible_volume_bounds,
    run_self_verification,
    semiring_fold_straight_line,
)
from ablation.zoe_stem.whitebox_control import (
    WhiteBoxGateConfig,
    edmonds_karp_crux_slice,
    evaluate_whitebox_gate,
    layer_cake_functional,
    quartic_sharpness_bounds,
    reconstruct_topk_simplex,
)
from modules.crypto_audit import CryptoAudit


REPO_ROOT = Path(__file__).resolve().parents[1]
GEM_LAB_ROOT = REPO_ROOT / "gem-lab"


# ---------------------------------------------------------------------------
# 1. Standalone 7/7 (8/8 Monograph) Inverse Spine & Dynamic ZOE_STATE_DIR
# ---------------------------------------------------------------------------

def test_bundled_8_book_inverse_spine_standalone_zero_hardcoded_paths(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    spine_dir = REPO_ROOT / "ablation" / "zoe_stem" / "spine"
    assert spine_dir.is_dir()
    personal_prefix = "/" + "/".join(["home", "cowboy"])

    for mod_name in SPINE_ENGINE_MODULES:
        mod_file = spine_dir / f"{mod_name}.py"
        assert mod_file.is_file(), f"Missing bundled monograph module {mod_name}"
        src_txt = mod_file.read_text(encoding="utf-8")
        assert "\u2014" not in src_txt, f"Found em dash in {mod_name}"
        assert personal_prefix not in src_txt, f"Hardcoded personal path in {mod_name}"

    pw_txt = (REPO_ROOT / "ablation" / "zoe_stem" / "partition_wrapper.py").read_text(encoding="utf-8")
    assert personal_prefix not in pw_txt
    assert "\u2014" not in pw_txt

    # Block external ZOE_ROOT and isolate ZOE_STATE_DIR dynamically at runtime
    monkeypatch.delenv("ZOE_ROOT", raising=False)
    isolated_state = tmp_path / "isolated_zoe_state"
    monkeypatch.setenv("ZOE_STATE_DIR", str(isolated_state))

    cache = PartitionAnswerCache()
    ledger = PartitionLedger()
    crux_cache = RuntimePrimeCruxCache()
    assert cache.path.parent == isolated_state
    assert Path(ledger.db_path).parent == isolated_state
    assert Path(crux_cache.db_path).parent == isolated_state

    proof = run_self_verification()
    assert proof["ok"] is True
    assert proof["tests_run"] == 8

    # Strict p > tau & Top-K Pigeonhole ceiling in zoe_inverse_spine_v1.accessible_volume_bounds
    assert spine_accessible_volume_bounds([0.16] * 6 + [0.04], tau=0.16)[:2] == (0, 0)
    assert spine_accessible_volume_bounds([0.60] + [0.01] * 15, tau=0.16)[:2] == (1, 1)
    # Single observed token p_1=0.40, eps_k=0.60, tau=0.20 -> strict p > 0.20 allows at most 2 tail tokens (3*0.20 >= 0.60)
    assert spine_accessible_volume_bounds([0.40], tau=0.20)[:2] == (1, 3)

    spine_out = preprocess_cfg_inverse_spine(
        {
            "cfg_edges": [("bb_0", "bb_1"), ("bb_0", "bb_2"), ("bb_1", "bb_3"), ("bb_2", "bb_3")],
            "entry_block": "bb_0",
            "sink_block": "bb_3",
            "disasm": "0x1000: add rax, 4\n0x1004: shl rax, 2\n0x1008: ret",
        }
    )
    assert spine_out["available"] is True
    assert spine_out["active_engines"] == 7
    assert spine_out["can_collapse_structured_locally"] is True


# ---------------------------------------------------------------------------
# 2. Real Assembly Semiring Folding, Pre-Escalation Slicing & Zuse Collapse Gate
# ---------------------------------------------------------------------------

def test_real_assembly_semiring_folding_and_pre_escalation_compact_slice(tmp_path: Path) -> None:
    asm = "\n".join(
        [
            "0x401000: add rax, 4",
            "0x401004: shl rax, 2",
            "0x401008: imul rax, 3",
            "0x40100c: sub rax, 8",
            "0x401010: lea rax, [rax*2 + 6]",
            "0x401015: xor rax, 0x10",
        ]
    )
    steps, real_ops = extract_affine_steps_from_disasm(asm)
    assert real_ops == 6
    a_tot, b_tot, depth = semiring_fold_straight_line(steps)
    assert depth == 3

    x0 = 0x1234
    # (((((x0 + 4) * 4) * 3) - 8) * 2 + 6) + 0x10 = 24*x0 + 102
    expected = (24 * x0 + 102) % (1 << 64)
    assert (a_tot * x0 + b_tot) % (1 << 64) == expected

    # Verify self-zeroing xor reg, reg resets accumulator slope A to 0
    zero_steps, z_ops = extract_affine_steps_from_disasm("xor eax, eax\nadd eax, 7\nshl eax, 3")
    assert z_ops == 3
    za, zb, _ = semiring_fold_straight_line(zero_steps)
    assert (za, zb) == (0, 56)

    # Verify pre-escalation compact slice is sent BEFORE remote_Transport is called
    dispatched_prompts: list[str] = []

    def _remote_spy(slice_prompt: str, _sys: str):
        dispatched_prompts.append(slice_prompt)
        return ('{"role":"CRUX_VERIFIED","confidence":0.93}', max(1, len(slice_prompt) // 4), 18, "agy", "carbon")

    filler = "\n".join(f"+{i*4:04x} nop" for i in range(150))
    cfg = PartitionConfig(
        escalate_to="agy",
        probe_local=False,
        inverse_spine_precompress=True,
        cache_path=tmp_path / "pre_cache.jsonl",
        ledger_path=str(tmp_path / "pre_ledger.db"),
        prime_crux_cache_path=tmp_path / "pre_crux.sqlite3",
    )
    wrapper = PartitionedAgentWrapper(cfg, remote_Transport=_remote_spy)
    _res, dec = wrapper.run(
        "Two possibilities on indirect call vtable arg_propagated recv to strcpy and system unknown_sink",
        context={
            "func_addr": "0x408120",
            "imports": ["recv", "strcpy", "system"],
            "cfg_edges": [("entry", "hdr"), ("hdr", "disp"), ("disp", "copy_s"), ("disp", "cmd_s")],
            "entry_block": "entry",
            "sink_block": "cmd_s",
            "disasm": filler + "\nadd eax, 8\ncall recv\ncall strcpy\ncall system\nret",
        },
    )
    assert dec.action == "ESCALATE_RESIDUAL_SLICE"
    assert len(dispatched_prompts) == 1
    assert dispatched_prompts[0].startswith("[ZOE_INVERSE_SPINE_V1|")

    # Verify zuse_local_collapse_gate commits structured reducible CFG at $0 when a_tau==1 and phi4 >= 0.50
    zuse_ctx = {
        "func_addr": "0x402000",
        "cfg_edges": [("e", "b1"), ("e", "b2"), ("b1", "x"), ("b2", "x")],
        "entry_block": "e",
        "sink_block": "x",
        "disasm": "mov eax, [rdi+0x10]\nadd eax, 1\nret",
    }
    # Without zuse_local_collapse_gate, phi4 (~0.84) < phi4_min (0.90) escalates
    w_no_zuse = PartitionedAgentWrapper(
        PartitionConfig(
            escalate_to="agy",
            phi4_min=0.90,
            zuse_local_collapse_gate=False,
            probe_local=False,
            cache_path=tmp_path / "nz_c.jsonl",
            ledger_path=":memory:",
        ),
        remote_Transport=lambda _sp, _sy: ("{}", 10, 5, "agy", "pro"),
    )
    _r_nz, dec_nz = w_no_zuse.run("Summarize structured helper", context=zuse_ctx)
    assert dec_nz.action == "ESCALATE_RESIDUAL_SLICE"

    # With zuse_local_collapse_gate=True, structured Zuse CFG (0 violations, 0 irreducible cruxes, a_tau==1, phi4>=0.50) commits at $0!
    paid_zuse: list[str] = []
    w_zuse = PartitionedAgentWrapper(
        PartitionConfig(
            escalate_to="agy",
            phi4_min=0.90,
            zuse_local_collapse_gate=True,
            probe_local=False,
            cache_path=tmp_path / "z_c.jsonl",
            ledger_path=":memory:",
        ),
        remote_Transport=lambda sp, _sy: (paid_zuse.append(sp) or ("{}", 10, 5, "agy", "pro")),
    )
    res_z, dec_z = w_zuse.run("Summarize structured helper", context=zuse_ctx)
    assert dec_z.action == "LOCAL_COMMIT"
    assert dec_z.escalated is False
    assert paid_zuse == []
    assert res_z.stem_decision.get("zuse_structured_local_collapse") is True


# ---------------------------------------------------------------------------
# 3. Whitebox Overflow Guard, Calibrated Confidence & Edmonds-Karp bb_<va> Pruning
# ---------------------------------------------------------------------------

def test_whitebox_extreme_logits_calibration_and_bb_pruning() -> None:
    extreme = reconstruct_topk_simplex(
        [("WIN", 1000.0), ("RUNUP", 998.0), ("FLOOR", -1000.0)],
        vocab_size=151_936,
        inputs_are_probs=False,
    )
    assert extreme.k_observed == 3
    assert extreme.probs[0] > 0.85
    assert math.isclose(sum(extreme.probs), 1.0, abs_tol=1e-9)

    verdict = evaluate_whitebox_gate(
        [{"token": "SAFE", "logprob": math.log(0.91)}, {"token": "ALT", "logprob": math.log(0.05)}],
        config=WhiteBoxGateConfig(),
    )
    assert verdict.commit_local_zero_cost is True
    assert 0.50 < verdict.calibrated_confidence <= 1.0

    # Unsorted CFG edges with a dead-end error branch bb_1020 that does not reach sink bb_1040
    disasm_lines = [
        "0x1000: push rbp",
        "0x1004: cmp edi, 0",
        "0x1008: je 0x1020",
        "0x1010: mov rsi, rdx",
        "0x1014: jmp 0x1040",
        "0x1020: lea rdi, [rip + 0x900]",
        "0x1027: mov eax, 1",
        "0x102c: mov ebx, 2",
        "0x1031: mov ecx, 3",
        "0x1036: mov edx, 4",
        "0x103b: ret",
        "0x1040: call memcpy",
        "0x1045: ret",
    ]
    crux = edmonds_karp_crux_slice(
        {
            "func_addr": "0x1000",
            "imports": ["memcpy"],
            "cfg_edges": [("bb_1000", "bb_1040"), ("bb_1000", "bb_1010"), ("bb_1010", "bb_1040"), ("bb_1000", "bb_1020")],
            "entry_block": "bb_1000",
            "sink_block": "bb_1040",
            "disasm": "\n".join(disasm_lines),
        }
    )
    assert "bb_1020" in crux.pruned_blocks
    assert "0x1027:" not in crux.compressed_disasm
    assert crux.crux_slice_tokens < crux.raw_baseline_tokens
    assert crux.compression_ratio > 0.0


# ---------------------------------------------------------------------------
# 4. EntropyMapper Non-Overlapping Sliding-Window U-Statistic
# ---------------------------------------------------------------------------

def test_entropy_mapper_sliding_window_zero_false_collision_inflation(tmp_path: Path) -> None:
    perm256 = bytes(range(256))
    p = tmp_path / "perm256.bin"
    p.write_bytes(perm256)

    res = EntropyMapper(str(p), window_size=128, step_size=64).run()
    assert len(res.windows) == 3  # offsets 0, 64, 128
    fv = res.kloster_stopping_summary["final_verdict"]
    assert fv is not None
    assert fv["samples"] == 256
    assert fv["excess_chi2"] == pytest.approx(-1.0, abs=1e-6)
    assert all(w.m2_unbiased == 0.0 for w in res.windows)
    assert fv["z_kloster"] < 0.0
    assert fv["action"] != "DECIDE_SIGNAL"


# ---------------------------------------------------------------------------
# 5. CFGBuilder.find_complete_mediation_gaps (Zero TypeError)
# ---------------------------------------------------------------------------

def test_cfg_builder_find_complete_mediation_gaps() -> None:
    # Fully mediated: 0x1000 (entry) -> 0x1010 (auth) -> 0x1020 (protected)
    cfg_ok = CFG(
        func_va=0x1000,
        blocks={
            0x1000: BasicBlock(start=0x1000, end=0x1008, succs=[0x1010], insns=[(0x1000, "jmp", "0x1010")]),
            0x1010: BasicBlock(start=0x1010, end=0x1018, succs=[0x1020], insns=[(0x1010, "call", "check_auth")]),
            0x1020: BasicBlock(start=0x1020, end=0x1024, succs=[], insns=[(0x1020, "ret", "")]),
        },
    )
    assert find_complete_mediation_gaps(cfg_ok, {0x1010}) == []

    # Bypassed: 0x1000 -> 0x1010 (auth) -> 0x1030 AND 0x1000 -> 0x1020 (bypass) -> 0x1030
    cfg_gap = CFG(
        func_va=0x1000,
        blocks={
            0x1000: BasicBlock(start=0x1000, end=0x1008, succs=[0x1010, 0x1020], insns=[(0x1000, "jne", "0x1020")]),
            0x1010: BasicBlock(start=0x1010, end=0x1018, succs=[0x1030], insns=[(0x1010, "call", "check_auth")]),
            0x1020: BasicBlock(start=0x1020, end=0x1028, succs=[0x1030], insns=[(0x1020, "nop", "")]),
            0x1030: BasicBlock(start=0x1030, end=0x1034, succs=[], insns=[(0x1030, "ret", "")]),
        },
    )
    gaps = find_complete_mediation_gaps(cfg_gap, {0x1010})
    assert set(gaps) == {0x1020, 0x1030}


# ---------------------------------------------------------------------------
# 6. /bin/true Zero .rodata False Positives + BPE "**" Formatting Quotienting
# ---------------------------------------------------------------------------

def test_bin_true_zero_rodata_false_positives_and_bpe_markdown_quotienting() -> None:
    report = triage_binary("/bin/true", max_functions=1, config=ZoeReConfig(offline=True))
    assert report["analyzed_count"] == 1
    item = report["results"][0]

    res_tokens = {t["primitive"] for t in item["cellgemma_residual"]["signed_residual_tokens"] if t["sign"] == "+"}
    assert "CMD_EXEC_SINK" not in res_tokens
    assert "system()" not in item["gear1_eliza"]["analysis"]["vuln_notes"]
    assert item["va"].lower() in item["gear1_eliza"]["analysis"]["rationale"].lower()
    assert item["crux_slice"]["compression_ratio"] > 0.0
    assert item["inverse_spine"]["active_engines"] == 7

    # Simulate live :8088 93.3% DIAGNOSTIC_LOG split across 'DI' (0.7488) and '**' (0.1963)
    markdown_split_lp = [
        {
            "token": "DI",
            "logprob": math.log(0.74884259),
            "top_logprobs": [
                {"token": "DI", "logprob": math.log(0.74884259)},
                {"token": "**", "logprob": math.log(0.19631691)},
                {"token": "AM", "logprob": math.log(0.04169540)},
                {"token": "FILE", "logprob": math.log(0.00846971)},
                {"token": "`", "logprob": math.log(0.00003656)},
            ],
        }
    ]
    raw_gate = evaluate_whitebox_gate(markdown_split_lp, config=WhiteBoxGateConfig())
    assert raw_gate.commit_local_zero_cost is False  # raw unquotiented sees A_0.16 == 2

    quot_gate = evaluate_whitebox_gate(
        markdown_split_lp,
        config=WhiteBoxGateConfig(),
        quotient_formatting=True,
        taxonomy_labels=DEFAULT_RE_TAXONOMY,
        predicted_label="DIAGNOSTIC_LOG",
    )
    assert quot_gate.commit_local_zero_cost is True
    assert quot_gate.a_tau_min == quot_gate.a_tau_max == 1
    assert quot_gate.formatting_mass_quotiented > 0.19

    # End-to-end triage_function with mocked :8088 + :11434 peer
    def _mock_agree(url: str, _payload: dict, timeout_s: float = 15.0):
        _ = timeout_s
        if "8088" in url:
            return {
                "choices": [
                    {
                        "message": {"content": "**DIAGNOSTIC_LOG**"},
                        "logprobs": {"content": markdown_split_lp},
                    }
                ]
            }
        return {"message": {"content": "DIAGNOSTIC_LOG"}}

    with patch("ablation.zoe_stem.re_pipeline._http_post_json", side_effect=_mock_agree):
        live_sim = triage_function(
            "/bin/true",
            va=int(item["va"], 16),
            config=ZoeReConfig(offline=False, permutation_guard=False),
        )
    assert live_sim["neural_verdict"]["action"] == "LOCAL_COMMIT"
    assert live_sim["neural_verdict"]["clone_amplification_warning"] is False


# ---------------------------------------------------------------------------
# 7. Paper #40 Theorem 4 Clone Guard, Paper #41 SPDL/Diffusion, Shapiro & GEM Lab
# ---------------------------------------------------------------------------

def test_paper40_clone_guard_paper41_spdl_diffusion_shapiro_and_gem_parity() -> None:
    # Strict p > tau in metacognition.py
    assert kloster_breadth([0.50, 0.20, 0.16, 0.14], tau=0.16) == 2
    meta = OperationalMetacognition()
    prov = Provenance((EvidenceSource("tool", "unit", 0.9, 0.9),), ("strict check",))
    breadth = meta.count(options_from_probabilities({"a": 0.68, "b": 0.16, "c": 0.16}, prov), meta.threshold(Domain.INTENT, 0.16))
    assert breadth.accessible_count == 1

    # Paper #40 Theorem 4 algebraic identity & family weight cap <= 1 / K_distinct_families
    for p_val in (0.20, 0.35, 0.50, 0.80):
        assert theorem4_clone_amplification_delta(p_val, 3) == pytest.approx(
            p_val * (1.0 - p_val) * (2.0 * p_val - 1.0), abs=1e-12
        )
    assert theorem4_clone_amplification_delta(0.25, 3) < 0.0

    # Two Qwen clones predicting class 0 vs one independent Gemma predicting class 1 -> capped at 0.50 each, abstains!
    arb = arbitrate_consensus(
        [[0.94, 0.04, 0.02], [0.92, 0.05, 0.03], [0.03, 0.94, 0.03]],
        backbone_families=["qwen4-35b-a3b", "Qwen/Qwen2.5-Coder-7B", "gemma4:e4b"],
    )
    assert arb["clone_amplification_detected"] is True
    assert arb["k_distinct_families"] == 2
    assert arb["family_weight_cap_tau_max"] == 0.5
    assert arb["abstained"] is True

    # Homogeneous single-family clone consensus in triage_function is refused + peer disagreement runs Shapiro bisection
    sharp_lp = [
        {
            "token": "DI",
            "logprob": math.log(0.95),
            "top_logprobs": [{"token": "DI", "logprob": math.log(0.95)}, {"token": "AM", "logprob": math.log(0.05)}],
        }
    ]
    with patch(
        "ablation.zoe_stem.re_pipeline._http_post_json",
        side_effect=lambda url, _pl, timeout_s=15.0: (
            {"choices": [{"message": {"content": "DIAGNOSTIC_LOG"}, "logprobs": {"content": sharp_lp}}]}
            if "8088" in url
            else {"message": {"content": "DIAGNOSTIC_LOG"}}
        ),
    ):
        clone_res = triage_function(
            "/bin/true",
            config=ZoeReConfig(offline=False, qwen_model="qwen4", ollama_model="qwen2.5:7b", permutation_guard=False),
        )
    assert clone_res["neural_verdict"]["clone_amplification_warning"] is True
    assert clone_res["neural_verdict"]["action"] == "ESCALATE_CRUX"

    with patch(
        "ablation.zoe_stem.re_pipeline._http_post_json",
        side_effect=lambda url, _pl, timeout_s=15.0: (
            {"choices": [{"message": {"content": "DIAGNOSTIC_LOG"}, "logprobs": {"content": sharp_lp}}]}
            if "8088" in url
            else {"message": {"content": "FILE_IO"}}
        ),
    ):
        disagree_res = triage_function(
            "/bin/true",
            config=ZoeReConfig(offline=False, qwen_model="qwen4", ollama_model="gemma4:e4b", permutation_guard=False),
        )
    bisect_info = disagree_res["neural_verdict"]["shapiro_crux_bisection"]
    assert bisect_info is not None
    assert bisect_info["queries_used"] <= bisect_info["query_ceiling_log2"] + 1

    # ProbeRanker Theorem 15 D_K + Shapiro weight-balanced bisection selector
    hyps = [
        HypothesisRecord.create("indirect_call_target", {"va": "0x4000"}, {"target_va": "0x5010"}, prior=0.40),
        HypothesisRecord.create("indirect_call_target", {"va": "0x4000"}, {"target_va": "0x5020"}, prior=0.40),
        HypothesisRecord.create("indirect_call_target", {"va": "0x4000"}, {"target_va": "0x5030"}, prior=0.10),
        HypothesisRecord.create("indirect_call_target", {"va": "0x4000"}, {"target_va": "0x5040"}, prior=0.10),
    ]
    assert kloster_jensen_hypothesis_disagreement(hyps[:2], "disassembly") == pytest.approx(0.16, abs=1e-9)
    ranked = ProbeRanker().generate(hyps[:2])
    assert len(ranked) >= 1

    p_skew = ProbeRecord.create("disassembly", [hyps[0].id], "Capstone", {"partition_hypothesis_ids": [hyps[2].id]}, 1.0, 0.9, 0.5)
    p_bal = ProbeRecord.create("disassembly", [hyps[0].id, hyps[2].id], "Capstone", {"partition_hypothesis_ids": [hyps[0].id, hyps[2].id]}, 1.0, 0.9, 0.5)
    chosen = select_shapiro_bisection_probe(hyps, [p_skew, p_bal])
    assert chosen is not None and chosen.id == p_bal.id
    assert chosen.parameters["shapiro_bisection"]["imbalance_abs_2w_minus_W"] == pytest.approx(0.0, abs=1e-6)

    # Paper #41 Galois-kinded SPDL + Dolev-Yao DH gate + Theorem 13 diffusion cliff
    assert strict_peng_eq18_accepts_encryption("{Nb}Kab") is False
    assert repaired_kinded_accepts_encryption("{Nb}Kab", {"Kab": "SessionKey", "Na": "Nonce"}) is True
    assert repaired_kinded_accepts_encryption("{Nb}Na", {"Kab": "SessionKey", "Na": "Nonce"}) is False

    g, a, ni, sec = Atom("g"), Atom("a"), Atom("n_I"), Atom("Secret")
    ct = Enc((sec,), Func("exp", (Func("exp", (g, ni)), a)))
    assert sec not in dolev_yao_closure([g, ni, Func("exp", (g, a))], [ct], equational_dh=False)
    assert sec in dolev_yao_closure([g, ni, Func("exp", (g, a))], [ct], equational_dh=True)
    assert allow_spdl_lowering(["diffie-hellman"])[0] is False

    demo = run_protocol_spdl_and_diffusion_demo()
    assert demo["cipher_diffusion_cliff"]["cliff_round"] == 3
    audit_res = CryptoAudit.audit_protocol_spdl_and_diffusion(
        spdl_text="const exp: Function; fresh Kab: SessionKey; fresh Na: Nonce; send_1(A, B, {Na}Na);",
    )
    assert audit_res["passed"] is False
    assert any(f["title"] == "UNSOUND_EQUATIONAL_SPDL_LOWERING" for f in audit_res["findings"])
    assert any(f["title"] == "NON_KEY_ENCRYPTION_TERM" for f in audit_res["findings"])

    cli_cp = subprocess.run(
        [sys.executable, "-m", "ablation.cli", "verify-protocol", "--demo", "--json"],
        cwd=str(REPO_ROOT),
        env={**os.environ, "PYTHONPATH": str(REPO_ROOT)},
        capture_output=True,
        text=True,
        check=True,
    )
    cli_doc = json.loads(cli_cp.stdout)
    assert cli_doc["cipher_diffusion_cliff"]["cliff_round"] == 3

    # gem-lab mathematical parity with whitebox_control.py
    if str(GEM_LAB_ROOT) not in sys.path:
        sys.path.insert(0, str(GEM_LAB_ROOT))
    from gem.accessible_volume import quartic_sharpness_phi4, sorted_knot_k_phi, topk_schur_bounds

    full_p = [0.62, 0.14, 0.09, 0.07, 0.05, 0.03]
    assert abs(quartic_sharpness_phi4(full_p) - (sum(x ** 4 for x in full_p) ** 0.25)) < 1e-12
    assert abs(sorted_knot_k_phi(full_p, lambda t: t ** 4) - layer_cake_functional(full_p, lambda t: t ** 4)) < 1e-12

    top_head = [0.72, 0.09, 0.04, 0.02] + [0.005] * 12
    gem_b = topk_schur_bounds(top_head, vocab_size=151_936, tau=0.16)
    wb_s = reconstruct_topk_simplex(top_head, vocab_size=151_936, inputs_are_probs=True)
    wb_p4 = quartic_sharpness_bounds(wb_s)
    assert gem_b["a_tau_min"] == gem_b["a_tau_max"] == 1
    assert gem_b["tail_exact_at_tau"] is True
    assert abs(gem_b["phi4_min"] - wb_p4[0]) < 1e-12
    assert abs(gem_b["phi4_max"] - wb_p4[1]) < 1e-12
