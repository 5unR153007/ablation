from __future__ import annotations

import base64
import json
import threading
import urllib.error
import urllib.request

import pytest

from ablation.pixel_bridge import BRIDGE_CONTRACT, create_pixel_bridge_server


def test_pixel_bridge_refuses_non_loopback_bind() -> None:
    with pytest.raises(ValueError, match="non-loopback"):
        create_pixel_bridge_server(host="0.0.0.0", port=0)


def test_pixel_bridge_health_constitution_and_analyze() -> None:
    server = create_pixel_bridge_server(host="127.0.0.1", port=0, zoe_mode="zoe-eliza", offline_only=True)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    base = f"http://127.0.0.1:{port}"
    try:
        with urllib.request.urlopen(f"{base}/api/ablation/health", timeout=5) as resp:
            assert resp.status == 200
            health = json.loads(resp.read().decode("utf-8"))
            assert health["ok"] is True
            assert health["contract"] == BRIDGE_CONTRACT
            assert health["analyzers"] > 100
            assert health["constitutional"]["advisory_only"] is True
            assert health["constitutional"]["clinical_action_authorized"] is False

        with urllib.request.urlopen(f"{base}/api/ablation/constitution", timeout=5) as resp:
            assert resp.status == 200
            const_data = json.loads(resp.read().decode("utf-8"))
            assert const_data["ok"] is True
            assert len(const_data["safety_background"]) >= 5

        sample = b"\x7fELF\x02\x01\x01" + b"\x00" * 57 + b"strcpy HMAC_Verify\x00"
        req = urllib.request.Request(
            f"{base}/api/ablation/analyze",
            data=json.dumps(
                {
                    "filename": "pixel_test.elf",
                    "content_base64": base64.b64encode(sample).decode("ascii"),
                    "prompt": "Defensive static triage",
                }
            ).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=10) as resp:
            assert resp.status == 200
            res = json.loads(resp.read().decode("utf-8"))
            assert res["bridge_contract"] == BRIDGE_CONTRACT
            assert res["filename"] == "pixel_test.elf"
            assert len(res["sha256"]) == 64
            assert len(res["receipt"]["receipt_sha384"]) == 96
            assert res["constitutional"]["advisory_only"] is True

        bad_req = urllib.request.Request(
            f"{base}/api/ablation/analyze",
            data=json.dumps({"filename": "bad.bin", "content_base64": "!!!not-base64!!!"}).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with pytest.raises(urllib.error.HTTPError) as exc:
            urllib.request.urlopen(bad_req, timeout=5)
        assert exc.value.code == 400
    finally:
        server.shutdown()
        server.server_close()


def test_headless_engine_extracts_elf_plt_imports_and_strings() -> None:
    from pathlib import Path
    from ablation.headless import HeadlessEngine
    from ablation.zoe_stem.cellgemma_re import CellGemmaResidualAnalyzer

    binary = Path("/usr/bin/ls")
    if not binary.exists():
        pytest.skip("/usr/bin/ls unavailable")
    engine = HeadlessEngine(zoe_mode="zoe-eliza", offline_only=True)
    report = engine.analyze_file(binary)
    assert report["imports_count"] > 0
    assert report["arch"] != "unknown"
    assert len(report["receipt"]["receipt_sha384"]) == 96

    # Verify CellGemma recognizes __stack_chk_fail as STACK_CANARY_INIT (no false -STACK_CANARY_INIT)
    res = CellGemmaResidualAnalyzer().analyze_binary_context(imports=["__stack_chk_fail", "strcpy"])
    neg_tokens = [t["token"] for t in res["signed_residual_tokens"] if t["sign"] == "-"]
    pos_tokens = [t["token"] for t in res["signed_residual_tokens"] if t["sign"] == "+"]
    assert "-STACK_CANARY_INIT" not in neg_tokens
    assert "+STACK_COPY_SINK" in pos_tokens
