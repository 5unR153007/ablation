"""Tests for Zoe Universal $0 Offline Default, Qwen4-35B-A3B Routing, & Equation-Partitioned Wrapper."""

from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import MagicMock

import pytest

from ablation.analyzers.advisor import Advisor
from ablation.analyzers.forge import FORGE
from ablation.analyzers.func_id_db import FuncDB
from ablation.analyzers.llm_analyst.agent_loop import AgentLoop
from ablation.zoe_stem import (
    PARTITION_CONTRACT,
    AgentProvider,
    PartitionAnswerCache,
    PartitionConfig,
    PartitionLedger,
    PartitionedAgentWrapper,
    resolve_provider_config,
)


def _mock_registry(disasm: str = "nop", imports: str = "[]", strings: str = "[]") -> MagicMock:
    reg = MagicMock()
    reg._get_strings.return_value = json.dumps({"strings": json.loads(strings)})
    reg._get_cfg.return_value = ""
    reg._get_disassembly.return_value = disasm
    reg._get_imports.return_value = json.dumps({"imports": json.loads(imports)})
    return reg


class TestZoeUniversalDefaultInAblation:
    def test_agent_loop_defaults_to_zoe_offline_with_zero_api_keys(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
        """Out-of-the-box AgentLoop(reg) with zero API keys and zero claude CLI runs Zoe offline at $0."""
        monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
        monkeypatch.delenv("ABLATION_AGENT_MODE", raising=False)
        monkeypatch.delenv("ABLATION_ESCALATE_TO", raising=False)

        db = FuncDB(str(tmp_path / "zoe_default.db"))
        reg = _mock_registry(
            disasm="+0000 mov eax, [rdi+8]\n+0004 ret",
            imports='[{"name": "strlen", "plt": true}]',
            strings='["config_version"]',
        )
        loop = AgentLoop(reg, func_db=db, probe_local=False)
        use_prov, mode = loop._should_use_provider_router()
        assert use_prov is True
        assert mode == "zoe-auto"

        res = loop.run(0x401000, task="name_function")
        assert res.finished is True
        row = db._con.execute('SELECT input_tokens, output_tokens FROM execution_log').fetchone()
        assert tuple(row) == (0, 0)
        assert loop._last_provider_result is not None
        assert loop._last_provider_result.cloud_tokens_used == 0

    def test_advisor_defaults_to_zoe_offline_static_review(self, monkeypatch: pytest.MonkeyPatch):
        """Advisor().review(...) works offline without claude CLI, ANTHROPIC_API_KEY, or live LLM servers and catches real sinks."""
        monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
        monkeypatch.setenv("ABLATION_LOCAL_URL", "http://127.0.0.1:59998")
        monkeypatch.setenv("ABLATION_OLLAMA_URL", "http://127.0.0.1:59997")
        adv = Advisor()
        bad_code = """
import subprocess, pickle

def run_untrusted(blob, cmd):
    data = pickle.loads(blob)
    subprocess.Popen(cmd, shell=True)
    return data
"""
        res = adv.review(bad_code, context="Audit helper")
        assert res.model == "zoe-offline-static-ast"
        severities = {f.severity for f in res.findings}
        assert "CRIT" in severities or "HIGH" in severities
        assert any("command_injection" in f.description or "deserialization" in f.description for f in res.findings)


class TestEquationPartitionedWrapper:
    def test_repetitive_boilerplate_settles_locally_in_zoe_at_zero_paid_tokens(self, tmp_path: Path):
        """Stage 0/1 repetitive functions (A_tau == 1, high Phi_4) never call the paid AI."""
        paid_calls: list[str] = []

        def _fake_paid(slice_prompt: str, system: str):
            paid_calls.append(slice_prompt)
            return ('{"name":"should_not_run","role":"UNKNOWN","confidence":0.9}', 100, 30, "agy", "agy-pro")

        cfg = PartitionConfig(
            escalate_to="agy",
            probe_local=False,
            cache_path=tmp_path / "cache.jsonl",
            ledger_path=":memory:",
        )
        wrapper = PartitionedAgentWrapper(cfg, remote_Transport=_fake_paid)
        res, dec = wrapper.run(
            "Classify simple getter function",
            context={
                "func_addr": "0x401120",
                "sink_class": "RODATA_CONST",
                "disasm": "+0000 push rbp\n+0001 mov rbp, rsp\n+0004 mov eax, [rdi+0x10]\n+0007 pop rbp\n+0008 ret",
                "imports": ["strlen"],
            },
        )
        assert dec.contract == PARTITION_CONTRACT
        assert dec.action == "LOCAL_COMMIT"
        assert dec.escalated is False
        assert dec.a_tau == 1
        assert res.cloud_tokens_used == 0
        assert paid_calls == []

    def test_ambiguous_multi_sink_crux_escalates_compressed_mincut_slice_and_caches(self, tmp_path: Path):
        """Hard A_tau >= 2 functions send a compressed Min-Cut Residual Slice Packet (<45% raw tokens) to paid AI once, then hit SHA-256 cache at $0."""
        paid_calls: list[str] = []

        def _fake_paid(slice_prompt: str, system: str):
            paid_calls.append(slice_prompt)
            return (
                '{"name":"handle_tainted_packet","role":"RADIUS_ATTR_HANDLER","confidence":0.93,"rationale":"mincut verified","vuln_notes":"stack copy"}',
                120,
                40,
                "codex",
                "codex-5",
            )

        # Build a realistic padded disassembly with 140 NOP/boilerplate lines + 3 real sink lines
        filler = "\n".join(f"+{i*4:04x} nop" for i in range(140))
        real_sinks = (
            "\n+0400 call recvfrom\n"
            "+0408 mov rsi, rax\n"
            "+0410 call strcpy\n"
            "+0418 call system\n"
        )
        big_disasm = filler + real_sinks
        verbose_prompt = "Analyze ARG_PROPAGATED indirect call vtable vuln_hypothesis\n" + big_disasm

        cfg = PartitionConfig(
            escalate_to="codex",
            probe_local=False,
            cache_path=tmp_path / "cache.jsonl",
            ledger_path=":memory:",
        )
        wrapper = PartitionedAgentWrapper(cfg, remote_Transport=_fake_paid)
        ctx = {
            "func_addr": "0x405500",
            "disasm": big_disasm,
            "imports": ["recvfrom", "strcpy", "system"],
            "cfg_edges": [("bb_entry", "bb_hdr"), ("bb_hdr", "bb_copy"), ("bb_copy", "bb_exec")],
            "entry_block": "bb_entry",
            "sink_block": "bb_exec",
        }

        # First call: escalates ONLY the pruned chokepoint slice!
        res1, dec1 = wrapper.run(verbose_prompt, context=ctx)
        assert dec1.action == "ESCALATE_RESIDUAL_SLICE"
        assert dec1.escalated is True
        assert dec1.a_tau >= 2
        assert len(paid_calls) == 1
        assert "Min-Cut Chokepoints" in paid_calls[0]
        assert dec1.escalated_slice_tokens < int(dec1.raw_baseline_tokens * 0.55)
        assert dec1.tokens_saved > 0

        # Second call on same function: hits SHA-256 PartitionAnswerCache at 0 cloud tokens!
        res2, dec2 = wrapper.run(verbose_prompt, context=ctx)
        assert dec2.action == "LOCAL_CACHE_HIT"
        assert dec2.escalated is False
        assert res2.cloud_tokens_used == 0
        assert len(paid_calls) == 1

        summary = wrapper.ledger.summary()
        assert summary["total_calls"] == 2
        assert summary["escalated_calls"] == 1
        assert summary["tokens_saved"] > 0

    def test_resolve_provider_config_promotes_zoe_auto_when_escalate_to_set(self):
        cfg = resolve_provider_config(None, escalate_to="claude")
        assert cfg.mode == "zoe-partition"
        assert cfg.escalate_to == "claude"


def test_gem_partition_presets_and_benchmark_manifest(tmp_path: Path) -> None:
    """Verify GEM Lab partition mode presets, live ledger meter reader, and 30-task SHA-384 benchmark proof."""
    import subprocess
    import sys

    repo_root = Path(__file__).resolve().parents[1]
    gem_root = repo_root / "gem-lab"
    if str(gem_root) not in sys.path:
        sys.path.insert(0, str(gem_root))

    from gem.launcher import AGENT_MODE_PRESETS, command_for_agent_preset, preset_key_for_command
    from gem.safety import evaluate_zoe_safety_net, read_partition_ledger_totals

    cmd = command_for_agent_preset("zoe-partition:agy")
    assert "--mode" in cmd and "zoe-partition" in cmd and "agy" in cmd
    assert preset_key_for_command(cmd) == "zoe-partition:agy"
    assert "zoe-partition:claude" in AGENT_MODE_PRESETS

    snap = evaluate_zoe_safety_net(cmd)
    assert snap["partition_preset"] == "zoe-partition:agy"
    assert "Partition Meter" in snap["partition_meter_text"]
    totals = read_partition_ledger_totals(tmp_path / "nonexistent.db")
    assert totals["benchmark_verified_savings_pct"] == 91.26

    # Verify committed 30-task SHA-384 Merkle benchmark manifest reproduces deterministically
    proc = subprocess.run(
        [sys.executable, str(repo_root / "tools" / "run_partition_benchmark.py"), "--verify"],
        cwd=str(repo_root),
        capture_output=True,
        text=True,
        check=True,
    )
    assert "[VERIFY PASS]" in proc.stdout


def test_whitebox_top_logprobs_and_8088_stem_routing(monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify :8088 priority in route_stem and exact token-level A_tau / Phi_4 extraction from top_logprobs."""
    import math
    from ablation.zoe_stem import extract_whitebox_logprob_metrics, route_stem
    import ablation.zoe_stem.router as zr

    # 1. Exact 3-way bifurcated logprobs -> A_tau(p) == 3, low Phi_4
    lp_3way = math.log(0.34)
    choices_bifurcated = [
        {
            "message": {"content": '{"role":"UNKNOWN","confidence":0.42}'},
            "logprobs": {
                "content": [
                    {
                        "token": "UNKNOWN",
                        "logprob": lp_3way,
                        "top_logprobs": [
                            {"token": "CMD_EXEC", "logprob": lp_3way},
                            {"token": "STACK_COPY", "logprob": lp_3way},
                            {"token": "SAFE_GUARD", "logprob": math.log(0.32)},
                        ],
                    }
                ]
            },
        }
    ]
    wb = extract_whitebox_logprob_metrics(choices_bifurcated, tau=0.16)
    assert wb is not None
    assert wb["max_a_tau"] == 3
    assert wb["mean_phi4"] < 0.60
    assert wb["mean_shannon_entropy_nats"] > 1.0

    # 2. route_stem prioritizes :8088 when :8080 is offline
    def _fake_probe(url: str, timeout_sec: float = 0.6):
        if "8088" in url:
            return {"available": True, "endpoint": url, "models": ["Qwen/Qwen4-35B-A3B"], "loopback_only": True}
        return {"available": False, "endpoint": url, "models": [], "loopback_only": True}

    monkeypatch.setattr(zr, "probe_local_qwen", _fake_probe)
    dec = route_stem(
        "Analyze multi-function cross-procedural indirect vtable dispatch and reconstruct struct layout",
        offline_only=True,
        probe_local=True,
    )
    assert dec.selected_tier == "local_qwen"
    assert dec.fallback_applied is False


def test_partition_decision_ergonomic_properties(tmp_path: Path) -> None:
    """Verify PartitionDecision exposes .reason, .phi4, .slice_tokens, and .token_savings_ratio."""
    from ablation.zoe_stem import PartitionConfig, PartitionedAgentWrapper

    w = PartitionedAgentWrapper(
        PartitionConfig(
            escalate_to="handoff",
            probe_local=False,
            cache_path=tmp_path / "c.jsonl",
            ledger_path=str(tmp_path / "l.db"),
        )
    )
    _res, dec = w.run(
        "Two possibilities on indirect vtable dispatch: unknown_sink across multi-block CFG",
        context={"func_addr": "0x401120", "imports": ["recv", "strcpy", "system"]},
    )
    assert dec.reason.startswith(dec.action)
    assert dec.phi4 == dec.phi4_sharpness
    assert dec.slice_tokens == dec.escalated_slice_tokens
    assert dec.token_savings_ratio == dec.savings_ratio


def test_live_re_qwen4_sweep_privacy_and_sha384(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify run_live_re_qwen4_sweep discovers real ELF targets, leaks zero filenames, and seals SHA-384."""
    import importlib.util

    monkeypatch.setenv("HOME", str(tmp_path))
    fake_re = tmp_path / "secret_nda_customer_dir" / "re"
    fake_re.mkdir(parents=True)
    # Copy /bin/ls or synthesize a >4 KiB minimal ELF64 x86-64 binary with symbol strings
    elf_hdr = (
        b"\x7fELF\x02\x01\x01\x00" + b"\x00" * 8
        + (2).to_bytes(2, "little") + (62).to_bytes(2, "little") + (1).to_bytes(4, "little")
        + (0x401000).to_bytes(8, "little") + b"\x00" * 32
    )
    sym_blob = b"\x00recv\x00strcpy\x00system\x00strlen\x00memcpy\x00" + (b"\x90" * 4500)
    secret_bin = fake_re / "CONFIDENTIAL_VENDOR_ECU_FIRMWARE.elf"
    secret_bin.write_bytes(elf_hdr + sym_blob)

    spec = importlib.util.spec_from_file_location("re_sweep", Path(__file__).resolve().parents[1] / "tools" / "run_live_re_qwen4_sweep.py")
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    out_dir = tmp_path / "out_evidence"
    summary = mod.run_live_sweep(out_dir, re_dir=fake_re, max_targets=1, qwen4_url="http://127.0.0.1:59999")
    assert summary["binaries_swept"] == 1
    assert summary["functions_evaluated"] == 2
    assert mod.verify_sweep_manifest(out_dir) == 0

    # Zero NDA path or filename leakage in public artifacts!
    for pub_f in ("live_re_sweep_results.csv", "live_re_sweep_summary.json", "VERIFICATION_MANIFEST.json"):
        pub_txt = (out_dir / pub_f).read_text(encoding="utf-8")
        assert "CONFIDENTIAL_VENDOR_ECU_FIRMWARE" not in pub_txt
        assert "secret_nda_customer_dir" not in pub_txt


def test_whitebox_logprobs_pigeonhole_exact_a_tau_and_schur_convex_phi4_bounds(tmp_path: Path) -> None:
    """Verify top-K tail bounds: no anti-conservative Phi_4 inflation, strict p > tau, and diffuse escalation."""
    import math
    from ablation.zoe_stem import (
        PartitionConfig,
        PartitionedAgentWrapper,
        ProviderResult,
        extract_whitebox_logprob_metrics,
    )

    # 1. Diffuse tail counterexample: K=16 tokens each at p=0.02 (head_mass=0.32, p_tail=0.68).
    # Single-lump p_tail previously inflated Phi_4 to 0.6800 (>= 0.60) and A_0.16 to 1.
    # Exact math: p_16 = 0.02 <= 0.16 => A_0.16 == 0 exact; Phi_4 in [0.0400, 0.0532].
    lp_002 = math.log(0.02)
    choices_diffuse = [
        {
            "message": {"content": "uncertain"},
            "logprobs": {
                "content": [
                    {
                        "token": "t0",
                        "logprob": lp_002,
                        "top_logprobs": [{"token": f"t{i}", "logprob": lp_002} for i in range(16)],
                    }
                ]
            },
        }
    ]
    wb_diff = extract_whitebox_logprob_metrics(choices_diffuse, tau=0.16)
    assert wb_diff is not None
    assert wb_diff["min_a_tau"] == 0
    assert wb_diff["max_a_tau"] == 0
    assert wb_diff["max_a_tau_upper"] == 0
    assert wb_diff["a_tau_exact_all_steps"] is True
    assert abs(wb_diff["mean_phi4_lower"] - 0.04) < 1e-4
    assert abs(wb_diff["mean_phi4_upper"] - 0.0532) < 2e-4
    assert wb_diff["mean_phi4"] == wb_diff["mean_phi4_lower"]
    assert wb_diff["mean_phi4"] < 0.60
    assert wb_diff["mean_shannon_entropy_nats"] > 3.9

    # Verify PartitionedAgentWrapper escalates on diffuse white-box abstention (A_tau == 0)
    paid_calls = []

    def _local_diffuse(_prompt, _sys, _ctx):
        return ProviderResult(
            text="Likely standard libc strlen wrapper.",
            provider="zoe-local",
            model="Qwen/Qwen4-35B-A3B",
            tier="local_qwen",
            cloud_tokens_used=0,
            stem_decision={"whitebox_logprobs": wb_diff},
        )

    def _fake_paid(slice_prompt: str, _sys: str):
        paid_calls.append(slice_prompt)
        return ("Escalated analysis completed.", 30, 12, "agy", "carbon")

    wrapper = PartitionedAgentWrapper(
        PartitionConfig(
            escalate_to="agy",
            probe_local=False,
            cache_path=tmp_path / "diffuse_cache.jsonl",
            ledger_path=str(tmp_path / "diffuse_ledger.db"),
        ),
        remote_Transport=_fake_paid,
    )
    _res, dec = wrapper.run(
        "Review simple helper wrapper strlen",
        context={"func_name": "strlen_wrap", "imports": ["strlen"]},
        local_runner=_local_diffuse,
    )
    assert dec.action == "ESCALATE_RESIDUAL_SLICE"
    assert dec.escalated is True
    assert dec.a_tau == 0
    assert dec.phi4 < 0.60
    assert len(paid_calls) == 1

    # 2. Strict inequality p > tau: exact p == 0.16 is excluded; 0.1601 is included
    choices_boundary = [
        {
            "message": {"content": "x"},
            "logprobs": {
                "content": [
                    {
                        "token": "a",
                        "logprob": math.log(0.16),
                        "top_logprobs": [
                            {"token": "a", "logprob": math.log(0.16)},
                            {"token": "b", "logprob": math.log(0.16)},
                            {"token": "c", "logprob": math.log(0.16)},
                            {"token": "d", "logprob": math.log(0.16)},
                            {"token": "e", "logprob": math.log(0.16)},
                            {"token": "f", "logprob": math.log(0.16)},
                            {"token": "g", "logprob": math.log(0.04)},
                        ],
                    },
                    {
                        "token": "h",
                        "logprob": math.log(0.1601),
                        "top_logprobs": [
                            {"token": "h", "logprob": math.log(0.1601)},
                            {"token": "i", "logprob": math.log(0.05)},
                        ],
                    },
                ]
            },
        }
    ]
    wb_bnd = extract_whitebox_logprob_metrics(choices_boundary, tau=0.16)
    assert wb_bnd is not None
    assert wb_bnd["min_a_tau"] == 0
    assert wb_bnd["max_a_tau"] == 1
    assert wb_bnd["a_tau_exact_all_steps"] is True

    # 3. Sharp unimodal top-16 token: tight bounds collapse around p_1 = 0.90
    top16_sharp = [{"token": "top", "logprob": math.log(0.90)}] + [
        {"token": f"r{i}", "logprob": math.log(0.005)} for i in range(15)
    ]
    wb_sharp = extract_whitebox_logprob_metrics(
        [{"message": {"content": "ok"}, "logprobs": {"content": [{"token": "top", "logprob": math.log(0.90), "top_logprobs": top16_sharp}]}}],
        tau=0.16,
    )
    assert wb_sharp is not None
    assert wb_sharp["min_a_tau"] == 1
    assert wb_sharp["max_a_tau"] == 1
    assert wb_sharp["a_tau_exact_all_steps"] is True
    assert wb_sharp["mean_phi4_lower"] >= 0.8999
    assert wb_sharp["mean_phi4_upper"] - wb_sharp["mean_phi4_lower"] < 1e-3

    # 4. Single-token fallback without top_logprobs: tail can still cross tau
    wb_single = extract_whitebox_logprob_metrics(
        [{"message": {"content": "ok"}, "logprobs": {"content": [{"token": "only", "logprob": math.log(0.40)}]}}],
        tau=0.16,
    )
    assert wb_single is not None
    assert wb_single["a_tau_exact_all_steps"] is False
    assert wb_single["max_a_tau"] == 1
    assert wb_single["max_a_tau_upper"] == 4  # 1 observed + floor(0.60 / 0.16) = 3
    assert abs(wb_single["mean_phi4_lower"] - 0.40) < 1e-4
    assert wb_single["mean_phi4_upper"] > wb_single["mean_phi4_lower"]

    # 5. Non-finite logprobs skipped cleanly; invalid tau rejected fail-closed
    wb_nan = extract_whitebox_logprob_metrics(
        [
            {
                "message": {"content": "ok"},
                "logprobs": {
                    "content": [
                        {
                            "token": "a",
                            "logprob": math.log(0.9),
                            "top_logprobs": [
                                {"token": "a", "logprob": float("nan")},
                                {"token": "b", "logprob": math.log(0.9)},
                                {"token": "c", "logprob": math.log(0.1)},
                            ],
                        }
                    ]
                },
            }
        ],
        tau=0.16,
    )
    assert wb_nan is not None
    assert wb_nan["max_a_tau"] == 1
    with pytest.raises(ValueError):
        extract_whitebox_logprob_metrics(choices_diffuse, tau=0.0)
    with pytest.raises(ValueError):
        extract_whitebox_logprob_metrics(choices_diffuse, tau=True)  # type: ignore[arg-type]


def test_metacognition_layer_cake_pigeonhole_and_brier_primitives() -> None:
    """Verify exact sorted-knot layer-cake, pigeonhole_top_k_exact, Schur-convex Phi_4, and 1-Lipschitz D_K."""
    from ablation.zoe_stem import (
        normalized_brier_divergence_bounds,
        pigeonhole_top_k_exact,
        sorted_knot_layer_cake,
        top_k_accessible_volume_bounds,
        topk_tail_safe_phi4_bounds,
    )

    assert pigeonhole_top_k_exact(16, 0.16) is True
    assert pigeonhole_top_k_exact(5, 0.16) is False

    head_16 = [0.60] + [0.01] * 15  # sum=0.75, p_tail=0.25 > 0.16
    ab = top_k_accessible_volume_bounds(head_16, tau=0.16)
    assert ab["a_min"] == 1 and ab["a_max"] == 1 and ab["pigeonhole_exact"] is True

    pb = topk_tail_safe_phi4_bounds(head_16, vocab_size=248_320)
    assert pb["phi4_lower"] <= pb["phi4_upper"] < 0.6001

    simplex = [0.55, 0.25, 0.12, 0.08]
    assert abs(sorted_knot_layer_cake(simplex, lambda t: t ** 4) - sum(p ** 4 for p in simplex)) < 1e-12

    ref_16 = [1.0] + [0.0] * 15
    dk_b = normalized_brier_divergence_bounds(head_16, ref_16, vocab_size=248_320)
    assert dk_b["ref_supported_on_topk"] is True
    assert dk_b["lipschitz_l1_constant"] == 1.0
    assert dk_b["dk_lower"] <= dk_b["dk_upper"]


def test_inverse_spine_ledger_view_jsonl_and_prime_crux_cache(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify inverse-spine ledger logging (SQLite + view + JSONL SHA-384) and RuntimePrimeCruxCache 0-token hits."""
    import sqlite3
    from gem.safety import read_partition_ledger_totals

    ledger_db = tmp_path / "ablation_partition_ledger.db"
    cache_jsonl = tmp_path / "ablation_partition_cache.jsonl"
    crux_db = tmp_path / "verified_prime_crux_cache.sqlite3"
    paid_calls: list[str] = []

    def _fake_paid(slice_prompt: str, system: str):
        paid_calls.append(slice_prompt)
        return ('{"role":"RECV_MEMCPY_CRUX","confidence":0.94}', 140, 28, "agy", "agy-pro")

    filler = "\n".join(f"+{i*4:04x} nop" for i in range(130))
    cfg = PartitionConfig(
        escalate_to="agy",
        probe_local=False,
        inverse_spine_precompress=True,
        cache_path=cache_jsonl,
        ledger_path=str(ledger_db),
        prime_crux_cache_path=crux_db,
    )
    wrapper = PartitionedAgentWrapper(cfg, remote_Transport=_fake_paid)

    ctx_base = {
        "func_addr": "0x401000",
        "isa": "x86_64",
        "imports": ["recv", "memcpy"],
        "cfg_edges": [("entry", "if_hdr"), ("if_hdr", "sink"), ("entry", "sink")],
        "entry_block": "entry",
        "sink_block": "sink",
        "disasm": filler + "\ncall recv\ncall memcpy\nret",
    }
    res1, dec1 = wrapper.run(
        "Two possibilities indirect call arg_propagated recv to memcpy unknown_sink",
        context=ctx_base,
    )
    assert dec1.action == "ESCALATE_RESIDUAL_SLICE"
    assert len(paid_calls) == 1
    assert res1.stem_decision.get("receipt_sha384")

    # Different func_addr, ISA, and rephrased prompt -> misses exact PartitionAnswerCache,
    # MUST hit structural RuntimePrimeCruxCache at $0.00 / 0 tokens!
    ctx_cross_isa = dict(ctx_base)
    ctx_cross_isa["func_addr"] = "0x809000"
    ctx_cross_isa["isa"] = "aarch64"
    res2, dec2 = wrapper.run(
        "Cross-ISA ARM64 homolog arg_propagated recv memcpy indirect call unknown_sink",
        context=ctx_cross_isa,
    )
    assert dec2.action == "LOCAL_CACHE_HIT"
    assert res2.provider == "zoe-prime-crux-cache"
    assert res2.cloud_tokens_used == 0
    assert len(paid_calls) == 1
    assert res2.stem_decision.get("prime_crux_cache_hit") is True

    # Verify SQLite table + compatibility partition_runs view + JSONL SHA-384 log + gem reader
    con = sqlite3.connect(str(ledger_db))
    try:
        rows_events = con.execute("SELECT COUNT(*), SUM(prime_crux_cache_hit) FROM partition_events").fetchone()
        rows_view = con.execute("SELECT COUNT(*) FROM partition_runs").fetchone()
        assert int(rows_events[0]) == 2
        assert int(rows_events[1]) == 1
        assert int(rows_view[0]) == 2
    finally:
        con.close()

    jsonl_path = tmp_path / "ablation_inverse_spine_ledger.jsonl"
    assert jsonl_path.is_file()
    jsonl_lines = [json.loads(x) for x in jsonl_path.read_text(encoding="utf-8").splitlines() if x.strip()]
    assert len(jsonl_lines) == 2
    assert all(len(str(row.get("receipt_sha384", ""))) == 96 for row in jsonl_lines)

    monkeypatch.setenv("ZOE_STATE_DIR", str(tmp_path))
    totals = read_partition_ledger_totals(ledger_db)
    assert totals["total_runs"] == 2
    assert totals["prime_crux_cache_hits"] == 1
    assert totals["latest_receipt_sha384"]


