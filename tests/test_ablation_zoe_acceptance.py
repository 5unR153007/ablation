"""Black-box acceptance tests for Ablation x Zoe commercial distribution.

Validates observable behavior against SPEC.md and ORIGINAL_REQUEST.md without
overlapping M1 (test_zoe_stem_and_byo_agent.py) or M2 (test_packaging_reliability.py,
test_zoe_integration.py).
"""

from __future__ import annotations

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import socket
import struct
import subprocess
import sys
import threading
import time
import tomllib
from unittest.mock import patch
import zipfile

import pytest


REPO_ROOT = Path(__file__).resolve().parents[1]
WEBSITE_ROOT = Path("/media/cowboy/research/nuclide-research.com")

SECRET_ENV_KEYS = (
    "OPENAI_API_KEY",
    "OPENAI_BASE_URL",
    "ANTHROPIC_API_KEY",
    "GEMINI_API_KEY",
    "GOOGLE_API_KEY",
    "ABLATION_AGENT_MODE",
    "ABLATION_LOCAL_URL",
)


def _unused_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _offline_env(unused_local_url: str | None = None) -> dict[str, str]:
    env = os.environ.copy()
    for key in SECRET_ENV_KEYS:
        env.pop(key, None)
    if unused_local_url is None:
        unused_local_url = f"http://127.0.0.1:{_unused_port()}"
    env["ABLATION_LOCAL_URL"] = unused_local_url
    env["PYTHONPATH"] = str(REPO_ROOT)
    return env


def _run_cli(args: list[str], env: dict[str, str] | None = None, timeout: int = 45) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-m", "ablation.cli", *args],
        cwd=REPO_ROOT,
        env=env or _offline_env(),
        capture_output=True,
        text=True,
        timeout=timeout,
    )


def _parse_json_output(proc: subprocess.CompletedProcess[str]) -> dict:
    assert proc.returncode == 0, f"CLI failed ({proc.returncode}):\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
    raw = proc.stdout.strip()
    assert raw, f"Expected JSON stdout, got empty output. STDERR:\n{proc.stderr}"
    try:
        return json.loads(raw)
    except json.JSONDecodeError:
        # Handle leading/trailing diagnostic lines if any precede the JSON payload
        start = raw.find("{")
        end = raw.rfind("}")
        assert start != -1 and end > start, f"Stdout did not contain JSON object:\n{raw}"
        return json.loads(raw[start : end + 1])


def _find_key_values(obj: object, target_key: str) -> list[object]:
    found: list[object] = []
    if isinstance(obj, dict):
        if target_key in obj:
            found.append(obj[target_key])
        for val in obj.values():
            found.extend(_find_key_values(val, target_key))
    elif isinstance(obj, list):
        for item in obj:
            found.extend(_find_key_values(item, target_key))
    return found


def _assert_constitutional_flags(payload: dict) -> None:
    expected = {
        "advisory_only": True,
        "clinical_action_authorized": False,
        "cure_claim": False,
        "sentience_claimed": False,
        "zoe_clone_claimed": False,
        "l5_agi_qualified": False,
        "external_actions": 0,
    }
    for key, val in expected.items():
        matches = _find_key_values(payload, key)
        assert matches, f"Missing constitutional flag {key!r} in payload: {json.dumps(payload)[:500]}"
        assert all(m == val for m in matches), f"Constitutional flag {key!r} expected {val!r}, got {matches!r}"


def _write_minimal_elf64(path: Path) -> Path:
    shstrtab = b"\x00.shstrtab\x00.text\x00"
    text = b"\x55\x48\x89\xe5\x31\xc0\x5d\xc3"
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
        2,
        62,
        1,
        0x400000 + text_off,
        ehdr_size,
        shoff,
        0,
        ehdr_size,
        phdr_size,
        1,
        shdr_size,
        3,
        2,
    )
    phdr = struct.pack(
        "<IIQQQQQQ",
        1,
        5,
        0,
        0x400000,
        0x400000,
        text_off + len(text),
        text_off + len(text),
        0x1000,
    )
    sh_null = b"\x00" * 64
    sh_text = struct.pack(
        "<IIQQQQIIQQ",
        shstrtab.index(b".text"),
        1,
        6,
        0x400000 + text_off,
        text_off,
        len(text),
        0,
        0,
        16,
        0,
    )
    sh_shstr = struct.pack(
        "<IIQQQQIIQQ",
        shstrtab.index(b".shstrtab"),
        3,
        0,
        0,
        shstr_off,
        len(shstrtab),
        0,
        0,
        1,
        0,
    )
    path.write_bytes(ehdr + phdr + text + shstrtab + (b"\x00" * pad) + sh_null + sh_text + sh_shstr)
    return path


def test_cli_zoe_free_mode_without_prompt_or_binary() -> None:
    proc = _run_cli(["zoe", "--offline", "--json"])
    payload = _parse_json_output(proc)
    tokens = _find_key_values(payload, "cloud_tokens_used")
    assert tokens and all(t == 0 for t in tokens), f"Expected cloud_tokens_used==0, got {tokens}"
    _assert_constitutional_flags(payload)


def test_cli_zoe_free_mode_with_prompt_offline_zero_tokens() -> None:
    for mode in ("zoe-eliza", "zoe-auto"):
        proc = _run_cli([
            "zoe",
            "Triage stripped ELF imports and potential command injection taint paths",
            "--offline",
            "--mode",
            mode,
            "--json",
        ])
        payload = _parse_json_output(proc)
        tokens = _find_key_values(payload, "cloud_tokens_used")
        assert tokens and all(t == 0 for t in tokens), f"Mode {mode} used cloud tokens: {tokens}"
        texts = _find_key_values(payload, "text")
        assert any(isinstance(t, str) and len(t.strip()) > 0 for t in texts), f"Empty response text for {mode}: {payload}"
        _assert_constitutional_flags(payload)


def test_cli_zoe_free_mode_with_synthetic_elf_fixture(tmp_path: Path) -> None:
    elf_path = _write_minimal_elf64(tmp_path / "fixture_x86_64.elf")
    proc = _run_cli([
        "zoe",
        "--binary",
        str(elf_path),
        "--offline",
        "--mode",
        "zoe-eliza",
        "--json",
    ])
    payload = _parse_json_output(proc)
    tokens = _find_key_values(payload, "cloud_tokens_used")
    assert tokens and all(t == 0 for t in tokens)
    _assert_constitutional_flags(payload)
    serialized = json.dumps(payload).lower()
    assert "x86_64" in serialized or "elf" in serialized or "fixture_x86_64" in serialized


def test_cli_doctor_json_reports_readiness_without_leaking_secrets() -> None:
    dummy_secrets = {
        "OPENAI_API_KEY": "sk-acceptance-never-leak-openai",
        "ANTHROPIC_API_KEY": "sk-ant-acceptance-never-leak-anthropic",
        "GEMINI_API_KEY": "AIzaAcceptanceNeverLeakGemini",
    }
    env = _offline_env()
    env.update(dummy_secrets)
    proc = _run_cli(["doctor", "--json"], env=env)
    payload = _parse_json_output(proc)

    combined = proc.stdout + "\n" + proc.stderr
    for secret_val in dummy_secrets.values():
        assert secret_val not in combined, "ablation doctor leaked an API key value!"

    serialized = json.dumps(payload).lower()
    assert "python" in serialized
    assert "capstone" in serialized


def test_byo_agent_openai_and_zoe_local_via_mock_http_server() -> None:
    requests_seen: list[tuple[str, dict]] = []

    class _MockOpenAIHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: object) -> None:  # noqa: A002
            return

        def do_GET(self) -> None:  # noqa: N802
            if self.path.endswith("/models"):
                body = json.dumps({"object": "list", "data": [{"id": "qwen2.5-mock"}]}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            self.send_response(404)
            self.end_headers()

        def do_POST(self) -> None:  # noqa: N802
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length).decode("utf-8")
            parsed = json.loads(raw) if raw else {}
            requests_seen.append((self.path, parsed))
            reply = json.dumps({
                "id": "chatcmpl-mock-1",
                "object": "chat.completion",
                "model": parsed.get("model", "mock-model"),
                "choices": [
                    {
                        "index": 0,
                        "message": {
                            "role": "assistant",
                            "content": "MOCK_HTTP_ANALYSIS_OK: defensive triage complete.",
                        },
                        "finish_reason": "stop",
                    }
                ],
                "usage": {"prompt_tokens": 11, "completion_tokens": 7, "total_tokens": 18},
            }).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(reply)))
            self.end_headers()
            self.wfile.write(reply)

    server = ThreadingHTTPServer(("127.0.0.1", 0), _MockOpenAIHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    try:
        # 1) zoe-local against loopback server: 0 cloud tokens
        local_proc = _run_cli(
            [
                "zoe",
                "Summarize function triage safeguards",
                "--mode",
                "zoe-local",
                "--base-url",
                f"http://127.0.0.1:{port}",
                "--model",
                "qwen2.5-mock",
                "--json",
            ],
            env=_offline_env(f"http://127.0.0.1:{port}"),
        )
        local_payload = _parse_json_output(local_proc)
        assert "MOCK_HTTP_ANALYSIS_OK" in json.dumps(local_payload)
        local_tokens = _find_key_values(local_payload, "cloud_tokens_used")
        assert local_tokens and all(t == 0 for t in local_tokens)
        _assert_constitutional_flags(local_payload)

        # 2) BYO OpenAI-compatible mode with dummy key pointing at local mock server
        openai_env = _offline_env()
        openai_env["OPENAI_API_KEY"] = "sk-mock-local-acceptance"
        openai_proc = _run_cli(
            [
                "zoe",
                "Inspect ELF section entropy",
                "--mode",
                "openai",
                "--base-url",
                f"http://127.0.0.1:{port}/v1",
                "--model",
                "gpt-mock",
                "--json",
            ],
            env=openai_env,
        )
        openai_payload = _parse_json_output(openai_proc)
        assert "MOCK_HTTP_ANALYSIS_OK" in json.dumps(openai_payload)
        assert any(path.endswith("/chat/completions") for path, _ in requests_seen)
    finally:
        server.shutdown()
        server.server_close()


def test_byo_agent_cli_and_mcp_via_local_stubs(tmp_path: Path) -> None:
    cli_stub = tmp_path / "byo_cli_stub.py"
    cli_stub.write_text(
        "\n".join([
            "import sys",
            "prompt = ' '.join(sys.argv[1:]) or sys.stdin.read()",
            "print('CLI_STUB_OK: ' + prompt[:80])",
        ]),
        encoding="utf-8",
    )

    mcp_stub = tmp_path / "byo_mcp_stub.py"
    mcp_stub.write_text(
        "\n".join([
            "import json, sys",
            "for line in sys.stdin:",
            "    line = line.strip()",
            "    if not line:",
            "        continue",
            "    req = json.loads(line)",
            "    req_id = req.get('id')",
            "    method = req.get('method', '')",
            "    if req_id is None:",
            "        continue",
            "    if method == 'initialize':",
            "        result = {'protocolVersion': '2024-11-05', 'capabilities': {'tools': {}}, 'serverInfo': {'name': 'mock-mcp', 'version': '0.1'}}",
            "    elif method == 'tools/list':",
            "        result = {'tools': [{'name': 'analyze', 'description': 'mock', 'inputSchema': {'type': 'object'}}]}",
            "    elif method == 'tools/call':",
            "        result = {'content': [{'type': 'text', 'text': 'MCP_STUB_OK: defensive response'}]}",
            "    elif method == 'sampling/createMessage':",
            "        result = {'role': 'assistant', 'content': {'type': 'text', 'text': 'MCP_STUB_OK: defensive response'}, 'model': 'mcp-mock'}",
            "    else:",
            "        result = {'content': [{'type': 'text', 'text': 'MCP_STUB_OK'}]}",
            "    sys.stdout.write(json.dumps({'jsonrpc': '2.0', 'id': req_id, 'result': result}) + '\\n')",
            "    sys.stdout.flush()",
        ]),
        encoding="utf-8",
    )

    cli_proc = _run_cli([
        "zoe",
        "Check defensive ELF symbol posture",
        "--mode",
        "cli",
        "--agent-cmd",
        f"{sys.executable} {cli_stub} {{prompt}}",
        "--json",
    ])
    cli_payload = _parse_json_output(cli_proc)
    assert "CLI_STUB_OK" in json.dumps(cli_payload)

    mcp_proc = _run_cli([
        "zoe",
        "Run MCP advisory analysis",
        "--mode",
        "mcp",
        "--mcp-cmd",
        f"{sys.executable} {mcp_stub}",
        "--json",
    ])
    mcp_payload = _parse_json_output(mcp_proc)
    assert "MCP_STUB_OK" in json.dumps(mcp_payload)


def test_byo_agent_anthropic_and_gemini_resolution_without_real_keys(tmp_path: Path) -> None:
    from types import SimpleNamespace
    from ablation.zoe_stem.agent_provider import ProviderConfig, execute_provider

    # Anthropic SDK path via in-memory mock module (no real API key or network call)
    class _FakeAnthropicClient:
        def __init__(self, **kwargs: object) -> None:
            self.kwargs = kwargs
            self.messages = self

        def create(self, **kwargs: object) -> object:
            return SimpleNamespace(
                content=[SimpleNamespace(text="ANTHROPIC_SDK_STUB_OK")],
                usage=SimpleNamespace(input_tokens=5, output_tokens=3),
            )

    fake_anthropic_mod = SimpleNamespace(Anthropic=_FakeAnthropicClient)
    anth_cfg = ProviderConfig(mode="anthropic", model="claude-mock", api_key="sk-ant-mock")
    with patch.dict(sys.modules, {"anthropic": fake_anthropic_mod}):
        res = execute_provider("Analyze function", config=anth_cfg)
        assert "ANTHROPIC_SDK_STUB_OK" in res.text
        assert res.provider == "anthropic"

    # Anthropic `claude` CLI fallback path when no API key is set
    fake_claude = tmp_path / "claude"
    fake_claude.write_text(
        "#!/usr/bin/env python3\n"
        "import json, sys\n"
        "_ = sys.stdin.read()\n"
        "print(json.dumps({'result': 'ANTHROPIC_CLI_STUB_OK'}))\n",
        encoding="utf-8",
    )
    fake_claude.chmod(0o755)
    anth_cli_cfg = ProviderConfig(mode="anthropic", model="claude-mock")
    clean_env = _offline_env()
    with patch.dict(os.environ, clean_env, clear=True):
        with patch("shutil.which", return_value=str(fake_claude)):
            res_cli = execute_provider("Analyze function", config=anth_cli_cfg)
            assert "ANTHROPIC_CLI_STUB_OK" in res_cli.text

    # Gemini via mocked stdlib HTTP response (no google-genai network call)
    class _FakeHttpResp:
        def __init__(self, payload: dict) -> None:
            self._body = json.dumps(payload).encode("utf-8")

        def read(self) -> bytes:
            return self._body

        def __enter__(self) -> "_FakeHttpResp":
            return self

        def __exit__(self, *args: object) -> bool:
            return False

    gem_cfg = ProviderConfig(mode="gemini", model="gemini-mock", api_key="AIzaMockKey")
    gemini_json = {
        "candidates": [{"content": {"parts": [{"text": "GEMINI_STUB_OK"}]}}],
        "usageMetadata": {"promptTokenCount": 4, "candidatesTokenCount": 6},
    }
    with patch.dict(sys.modules, {"google": None, "google.genai": None}):
        with patch("urllib.request.urlopen", return_value=_FakeHttpResp(gemini_json)):
            res = execute_provider("Analyze function", config=gem_cfg)
            assert "GEMINI_STUB_OK" in res.text


def test_ablation_analyzers_fast_import_star_export_and_wheel_excludes_cerotto(tmp_path: Path) -> None:
    script = (
        "import time, sys; "
        "t0 = time.perf_counter(); "
        "import ablation.analyzers; "
        "dt = time.perf_counter() - t0; "
        "assert 'unicorn' not in sys.modules, 'unicorn imported eagerly'; "
        "ns = {}; "
        "exec('from ablation.analyzers import *', ns); "
        "assert 'CppVtableReconstructorAnalyzer' in ns; "
        "print(f'{dt:.6f}')"
    )
    proc = subprocess.run(
        [sys.executable, "-c", script],
        cwd=REPO_ROOT,
        env=_offline_env(),
        capture_output=True,
        text=True,
        timeout=20,
    )
    assert proc.returncode == 0, f"Fast import check failed:\n{proc.stdout}\n{proc.stderr}"
    elapsed = float(proc.stdout.strip().splitlines()[-1])
    assert elapsed < 0.5, f"ablation.analyzers import took {elapsed:.3f}s (>= 0.5s)"

    # Build wheel into tmp_path and ensure proprietary cerotto is strictly excluded
    dist_dir = tmp_path / "dist"
    dist_dir.mkdir()
    build_proc = subprocess.run(
        [sys.executable, "-m", "build", "--no-isolation", "--wheel", "--outdir", str(dist_dir)],
        cwd=REPO_ROOT,
        env=_offline_env(),
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert build_proc.returncode == 0, f"Wheel build failed:\n{build_proc.stdout}\n{build_proc.stderr}"
    wheels = list(dist_dir.glob("*.whl"))
    assert len(wheels) == 1, f"Expected 1 wheel, got {wheels}"
    with zipfile.ZipFile(wheels[0]) as zf:
        names = zf.namelist()
    assert not any("cerotto" in name.lower() for name in names), "Proprietary cerotto leaked into wheel!"
    assert any("ablation/zoe_stem/" in name for name in names), "ablation/zoe_stem missing from built wheel!"

    pyproject = tomllib.loads((REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    assert pyproject["project"]["version"] != "2.95.0"


def test_zero_em_dashes_in_commercial_docs_and_website() -> None:
    em_dash = "\u2014"
    required_ablation_docs = [
        REPO_ROOT / "LICENSES-AND-ATTRIBUTIONS.md",
        REPO_ROOT / "docs" / "COMMERCIAL-AND-MONETIZATION.md",
    ]
    for doc_path in required_ablation_docs:
        assert doc_path.is_file(), f"Missing required commercial/attribution doc: {doc_path}"
        content = doc_path.read_text(encoding="utf-8")
        assert em_dash not in content, f"Found U+2014 em dash in {doc_path}"

    if WEBSITE_ROOT.is_dir():
        import re

        forbidden_formulas = (
            "A_tau(p)",
            "K_phi(p)",
            "tau = 0.08",
            "tau=0.08",
            "integral_0^1",
            "phi(t) = t^gamma",
            "tauSlider",
        )
        private_repos = (
            "Zoe",
            "ablation",
            "next-token-predictability",
            "research-papers",
            "Zoe-Autonomy",
            "zoe-frontier-os",
            "zoe-voice",
            "zoe-acoustic-bridge",
            "graphics-environment-manager",
            "gem-helen",
            "brain-gem",
            "cerotto",
            "kevlar",
            "zoe-visual-archive",
            "Ablation-Tool",
            "fieldglass",
        )
        private_url_re = re.compile(
            r"https?://(?:github\.com/Nicholas-Michael-Kloster|nicholas-michael-kloster\.github\.io)/("
            + "|".join(re.escape(r) for r in private_repos)
            + r")(?=$|[/?#\"'\s)`>,])",
            re.IGNORECASE,
        )
        for rel in ("index.html", "app.js", "styles.css", "sisters-data.json"):
            site_file = WEBSITE_ROOT / rel
            assert site_file.is_file(), f"Missing website file: {site_file}"
            text = site_file.read_text(encoding="utf-8")
            assert em_dash not in text, f"Found U+2014 em dash in {site_file}"
            if rel != "styles.css":
                for formula in forbidden_formulas:
                    assert formula not in text, f"Found scrubbed formula/token {formula!r} in {site_file}"
                priv_hits = private_url_re.findall(text)
                assert not priv_hits, f"Found private repo URL(s) {priv_hits} in {site_file}"
