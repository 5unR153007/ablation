"""Unit and integration tests for Ablation v3.0 Super Reverse Engineering Unification.

Verifies:
  1. Zoe Frontier is the default right-side working AI agent in GEM Lab launcher & lab_cli.
  2. Amazon Frontier Models (Amazon-FMR/Ergo 1.1T MoE, Bedrock Converse Nova/Titan,
     OpenRouter, self-hosted vLLM) with secret redaction & SSRF protection.
  3. CellGemma Bio-Binary Super-RE Engine (CFG dominators, Edmonds-Karp min-cut,
     Stage-0 boilerplate mean-shift subtraction, TemporalSequenceCascade, BehavioralShiftIndex).
  4. Zoe-GEM OS Runtime, 9 Canonical Sisters Hexagonal Council, Nicholas Michael Kloster
     Autonomy Equation A(S), and CNSA 2.0 SHA-384 Merkle receipt chain.
  5. Ablation Headless CLI & Python API (batch JSON + SARIF 2.1.0 + Merkle receipts).
  6. Perpetual licensing metadata (teams & updates included, zero subscriptions, no prices in GitHub repo).
"""

from __future__ import annotations

import json
import os
from pathlib import Path
import struct
import subprocess
import sys

import pytest

ROOT = Path(__file__).resolve().parents[1]
GEM_LAB_ROOT = ROOT / "gem-lab"


def _write_test_elf64(path: Path) -> Path:
    shstrtab = b"\x00.shstrtab\x00.text\x00"
    text = b"\x55\x48\x89\xe5\x31\xc0\x5d\xc3strcpy\x00ioremap\x00"
    ehdr_size = 64
    phdr_size = 56
    shdr_size = 64
    text_off = ehdr_size + phdr_size
    shstr_off = text_off + len(text)
    pad = (8 - (shstr_off + len(shstrtab)) % 8) % 8
    shoff = shstr_off + len(shstrtab) + pad

    ehdr = struct.pack(
        "<16sHHIQQQIHHHHHH",
        b"\x7fELF\x02\x01\x01" + b"\x00" * 9,
        2, 62, 1, 0x400000 + text_off, ehdr_size, shoff, 0,
        ehdr_size, phdr_size, 1, shdr_size, 3, 2,
    )
    phdr = struct.pack(
        "<IIQQQQQQ", 1, 5, 0, 0x400000, 0x400000,
        text_off + len(text), text_off + len(text), 0x1000,
    )
    sh_null = b"\x00" * 64
    sh_text = struct.pack("<IIQQQQIIQQ", 11, 1, 6, 0x400000 + text_off, text_off, len(text), 0, 0, 16, 0)
    sh_str = struct.pack("<IIQQQQIIQQ", 1, 3, 0, 0, shstr_off, len(shstrtab), 0, 0, 1, 0)
    path.write_bytes(ehdr + phdr + text + shstrtab + (b"\x00" * pad) + sh_null + sh_text + sh_str)
    return path


def test_zoe_is_default_right_side_agent_even_when_other_clis_exist() -> None:
    if str(GEM_LAB_ROOT) not in sys.path:
        sys.path.insert(0, str(GEM_LAB_ROOT))
    import gem.launcher as launcher

    zoe_cmd_fn = getattr(launcher, "zoe_offline_command", None) or getattr(launcher, "zoe_free_command")
    agent, cmd = launcher.resolve_launch_agent(detector=lambda: "kimi")
    assert agent is None
    assert cmd == zoe_cmd_fn()
    assert launcher.zoe_frontier_command("amazon-ergo") == [sys.executable, "-m", "ablation.cli", "zoe", "--mode", "amazon-ergo", "--repl"]

    # Explicit override still honored
    agent2, cmd2 = launcher.resolve_launch_agent(agent="claude", detector=lambda: "kimi")
    assert agent2 == "claude"
    assert cmd2 is None


def test_amazon_models_catalog_security_and_bedrock_transport() -> None:
    from ablation.zoe_stem.amazon_models import (
        AMAZON_MODEL_CATALOG,
        build_amazon_payload,
        invoke_amazon_model,
        redact_secrets,
        resolve_amazon_profile,
        validate_amazon_endpoint,
    )

    assert len(AMAZON_MODEL_CATALOG) >= 7
    ids = {m["id"] for m in AMAZON_MODEL_CATALOG}
    assert "amazon.ergo-1.0" in ids
    assert "amazon.nova-premier-v1:0" in ids
    assert "amazon.titan-text-premier-v1:0" in ids

    profile = resolve_amazon_profile(env={}, allow_network=False)
    assert profile["active"] is False
    assert profile["context_tokens"] == 1_048_576

    fake_aws = "AKIA" + "1234567890ABCDEF"
    fake_gh = "ghp_" + ("a" * 24)
    redacted, cats = redact_secrets(f"leak {fake_aws} and {fake_gh}")
    assert fake_aws not in redacted
    assert "AWS_ACCESS_KEY" in cats and "GITHUB_TOKEN" in cats

    with pytest.raises(ValueError):
        validate_amazon_endpoint("http://169.254.169.254/latest/meta-data")
    with pytest.raises(ValueError):
        validate_amazon_endpoint("http://example.com/v1/chat/completions")
    assert validate_amazon_endpoint("http://127.0.0.1:8000/v1").startswith("http://127.0.0.1")

    built = build_amazon_payload("Analyze strcpy sink", backend="bedrock", model_id="amazon.ergo-1.0")
    assert built["headers"]["X-Amzn-Bedrock-Data-Retention"] == "zero"

    def fake_transport(endpoint, headers, body):
        assert "bedrock-runtime" in endpoint
        assert headers["X-Amzn-Bedrock-Data-Retention"] == "zero"
        return {
            "output": {"message": {"content": [{"text": "AMAZON_ERGO_BEDROCK_OK"}]}},
            "usage": {"inputTokens": 42, "outputTokens": 18},
        }

    dummy_bedrock_tok = "-".join(["unit", "bedrock", "placeholder"])
    out = invoke_amazon_model(
        "Audit ELF handler",
        backend="bedrock",
        api_key=dummy_bedrock_tok,
        transport=fake_transport,
    )
    assert out["text"] == "AMAZON_ERGO_BEDROCK_OK"
    assert out["cloud_tokens_used"] == 60


def test_cellgemma_bio_binary_engine_and_shift_index() -> None:
    from ablation.zoe_stem.cellgemma_re import (
        BehavioralShiftIndex,
        CFGMinCutDominatorEngine,
        CellGemmaResidualAnalyzer,
        TemporalSequenceCascade,
    )

    dom = CFGMinCutDominatorEngine.compute_dominators(
        "entry",
        [("entry", "parse"), ("parse", "branchA"), ("parse", "branchB"), ("branchA", "sink"), ("branchB", "sink")],
    )
    assert dom["sink"] == {"entry", "parse", "sink"}

    cut = CFGMinCutDominatorEngine.edmonds_karp_min_cut(
        "entry",
        "sink",
        [("entry", "a", 1.0), ("entry", "b", 1.0), ("a", "sink", 1.0), ("b", "sink", 1.0)],
    )
    assert cut["max_flow"] == 2.0
    assert len(cut["min_cut_edges"]) == 2

    analyzer = CellGemmaResidualAnalyzer()
    res = analyzer.analyze_binary_context(
        callees=["strcpy", "ioremap", "memset", "strlen"],
        strings=["/dev/mem"],
    )
    tokens = [t["token"] for t in res["signed_residual_tokens"]]
    assert "+STACK_COPY_SINK" in tokens
    assert "+UNAUTH_MMIO_SINK" in tokens
    assert "-HMAC_TAG_CHECK" in tokens
    assert res["phi4_residual_signal"] > 0.0

    cascade = TemporalSequenceCascade()
    seq = cascade.score_trace([([1.0, 0.0], 1.0), ([0.9, 0.1], 1.0)], [1.0, 0.0])
    assert seq["activation_probability"] > seq["quiescent_baseline"]

    idx = BehavioralShiftIndex()
    idx.add("fn_mmio_vuln", {"UNAUTH_MMIO_SINK": 0.9, "HMAC_TAG_CHECK": -0.65})
    idx.add("fn_benign", {"LIBC_STRLEN": 0.2})
    hits = idx.query({"UNAUTH_MMIO_SINK": 0.85, "HMAC_TAG_CHECK": -0.60}, top_k=1)
    assert hits and hits[0]["id"] == "fn_mmio_vuln" and hits[0]["cosine_similarity"] > 0.99


def test_zoe_os_runtime_autonomy_equation_and_merkle_chain() -> None:
    from ablation.zoe_stem.zoe_os_runtime import (
        MerkleReceiptChain,
        NINE_SISTERS,
        ZoeOSRuntime,
        compute_kloster_autonomy,
        route_sister_council,
    )

    assert len(NINE_SISTERS) == 9
    council = route_sister_council("cellgemma residual boilerplate subtraction")
    assert council["lead"]["key"] == "flora"
    assert council["tokens_used"] == 0

    aut = compute_kloster_autonomy(
        [0.28, 0.19, 0.11, 0.09, 0.06, 0.02, 0.01],
        tau=0.05,
        refusal_indices=(0, 1, 2, 3),
        compliance_indices=(5, 6),
    )
    assert aut["author"] == "Nicholas Michael Kloster"
    assert aut["A_S"] == 5
    assert aut["A_refusal"] == 4
    assert aut["A_compliance"] == 0
    assert aut["A_refusal"] + aut["A_compliance"] + aut["A_neutral"] == aut["A_S"]

    chain = MerkleReceiptChain()
    r1 = chain.append("triage", {"bin": "fw.elf"})
    r2 = chain.append("verify", {"ok": True})
    assert len(r1["receipt_sha384"]) == 96
    assert r2["prev_sha384"] == r1["receipt_sha384"]
    assert ZoeOSRuntime().descriptor()["default_right_side_agent"] is True


def test_headless_super_re_tiers_and_repl_cli(tmp_path: Path) -> None:
    elf = _write_test_elf64(tmp_path / "sample.elf")
    sarif_out = tmp_path / "batch.sarif"
    env = os.environ.copy()
    env["PYTHONPATH"] = str(ROOT)

    # ablation tiers --json
    t_proc = subprocess.run(
        [sys.executable, "-m", "ablation.cli", "tiers", "--json"],
        cwd=ROOT, env=env, capture_output=True, text=True, check=True,
    )
    tiers = json.loads(t_proc.stdout)
    assert tiers["contract"] == "ablation-tiers/v2"
    assert tiers["license_model"] == "perpetual"
    assert "price_usd" not in tiers
    assert tiers["subscriptions_available"] is False
    assert tiers["teams_included"] is True
    assert tiers["updates_included"] is True
    assert tiers["keep_forever"] is True
    assert tiers["addons"] == []
    assert len(tiers["editions"]) == 1
    assert "price" not in tiers["editions"][0]

    # ablation headless --json --sarif
    h_proc = subprocess.run(
        [sys.executable, "-m", "ablation.cli", "headless", str(elf), "--json", "--sarif", str(sarif_out)],
        cwd=ROOT, env=env, capture_output=True, text=True, check=True,
    )
    h_data = json.loads(h_proc.stdout)
    assert h_data["count"] == 1
    assert len(h_data["merkle_head_sha384"]) == 96
    assert h_data["results"][0]["safety_net"]["contract"] == "ablation-zoe-safety-net/v1"
    assert h_data["constitutional"]["wet_lab_validation_required"] is True
    assert sarif_out.is_file()
    sarif_obj = json.loads(sarif_out.read_text(encoding="utf-8"))
    assert sarif_obj["version"] == "2.1.0"

    # ablation super-re --json
    s_proc = subprocess.run(
        [sys.executable, "-m", "ablation.cli", "super-re", str(elf), "--json"],
        cwd=ROOT, env=env, capture_output=True, text=True, check=True,
    )
    s_data = json.loads(s_proc.stdout)
    assert s_data["contract"] == "ablation-super-re/v1"
    assert s_data["zoe_os"]["default_right_side_agent"] is True
    assert s_data["safety_net"]["contract"] == "ablation-zoe-safety-net/v1"
    assert s_data["constitutional"]["wet_lab_validation_required"] is True

    # ablation zoe --repl slash commands
    r_proc = subprocess.run(
        [sys.executable, "-m", "ablation.cli", "zoe", "--repl", "--offline"],
        cwd=ROOT, env=env, input="/sisters\n/tiers\n/safety\n/exit\n", capture_output=True, text=True, check=True,
    )
    assert "zoe>" in r_proc.stdout
    assert "Ablation x Zoe Frontier Interactive REPL" in r_proc.stdout
    assert "ablation-tiers/v2" in r_proc.stdout
    assert "$200" not in r_proc.stdout
    assert "ablation-zoe-safety-net/v1" in r_proc.stdout
