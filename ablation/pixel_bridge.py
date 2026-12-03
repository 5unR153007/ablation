"""Ablation Pixel USB Loopback Bridge (127.0.0.1:8778).

Connects the Zoe Android app on Google Pixel over sanctioned USB loopback
(`adb reverse tcp:8778 tcp:8778`) to the full workstation Ablation HeadlessEngine
and Zoe Constitutional Safety Net without exposing any network listener outside
127.0.0.1.
"""

from __future__ import annotations

import argparse
import base64
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import tempfile
import threading
from typing import Any, Dict

from .headless import HEADLESS_CONTRACT, HeadlessEngine
from .zoe_stem.router import constitutional_flags
from .zoe_stem.safety_net import SAFETY_BACKGROUND, SAFETY_NET_CONTRACT

BRIDGE_CONTRACT: str = "ablation-pixel-bridge/v1"
DEFAULT_HOST: str = "127.0.0.1"
DEFAULT_PORT: int = 8778
MAX_REQUEST_BYTES: int = 8 * 1024 * 1024
MAX_SAMPLE_BYTES: int = 4 * 1024 * 1024


def _count_capabilities(repo_root: Path) -> Dict[str, int]:
    analyzers = len(list((repo_root / "ablation" / "analyzers").glob("*.py"))) if (repo_root / "ablation" / "analyzers").is_dir() else 0
    modules = len(list((repo_root / "modules").glob("*.py"))) if (repo_root / "modules").is_dir() else 0
    sweeps = len(list((repo_root / "sweeps").glob("*.py"))) if (repo_root / "sweeps").is_dir() else 0
    return {"analyzers": analyzers, "modules": modules, "sweeps": sweeps}


def create_pixel_bridge_server(
    host: str = DEFAULT_HOST,
    port: int = DEFAULT_PORT,
    *,
    zoe_mode: str = "zoe-auto",
    offline_only: bool = True,
) -> ThreadingHTTPServer:
    if host not in ("127.0.0.1", "localhost", "::1"):
        raise ValueError(f"Refusing non-loopback bind host for Pixel bridge: {host}")

    engine = HeadlessEngine(zoe_mode=zoe_mode, offline_only=offline_only)
    engine_lock = threading.Lock()
    repo_root = Path(__file__).resolve().parent.parent
    counts = _count_capabilities(repo_root)

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            return

        def _send_json(self, status: int, payload: Dict[str, Any]) -> None:
            raw = json.dumps(payload, ensure_ascii=True, default=str).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self) -> None:
            if self.path == "/api/ablation/health":
                with engine_lock:
                    head = engine.receipts.head
                self._send_json(
                    200,
                    {
                        "ok": True,
                        "contract": BRIDGE_CONTRACT,
                        "headless_contract": HEADLESS_CONTRACT,
                        "safety_contract": SAFETY_NET_CONTRACT,
                        "engine": "Ablation Headless + Zoe Safety Net",
                        "analyzers": counts["analyzers"],
                        "modules": counts["modules"],
                        "sweeps": counts["sweeps"],
                        "merkle_head_sha384": head,
                        "constitutional": constitutional_flags(cloud_tokens_used=0),
                    },
                )
                return
            if self.path == "/api/ablation/constitution":
                self._send_json(
                    200,
                    {
                        "ok": True,
                        "contract": SAFETY_NET_CONTRACT,
                        "safety_background": list(SAFETY_BACKGROUND),
                        "constitutional": constitutional_flags(cloud_tokens_used=0),
                    },
                )
                return
            self._send_json(404, {"ok": False, "error": "not_found"})

        def do_POST(self) -> None:
            if self.path != "/api/ablation/analyze":
                self._send_json(404, {"ok": False, "error": "not_found"})
                return
            try:
                length = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                self._send_json(400, {"ok": False, "error": "invalid_content_length"})
                return
            if length <= 0 or length > MAX_REQUEST_BYTES:
                self._send_json(413, {"ok": False, "error": "payload_too_large_or_empty"})
                return
            try:
                body = json.loads(self.rfile.read(length).decode("utf-8"))
            except Exception:
                self._send_json(400, {"ok": False, "error": "invalid_json"})
                return

            b64 = str(body.get("content_base64") or "")
            raw_filename = Path(str(body.get("filename") or "sample.bin")).name
            safe_filename = "".join(ch if (ch.isalnum() or ch in "._-") else "_" for ch in raw_filename)[:96] or "sample.bin"
            prompt = str(body.get("prompt") or "").strip() or None

            try:
                sample_bytes = base64.b64decode(b64, validate=True)
            except Exception:
                self._send_json(400, {"ok": False, "error": "invalid_base64"})
                return
            if not sample_bytes or len(sample_bytes) > MAX_SAMPLE_BYTES:
                self._send_json(413, {"ok": False, "error": "sample_empty_or_too_large"})
                return

            with tempfile.TemporaryDirectory(prefix="ablation_pixel_") as tmpdir:
                sample_path = Path(tmpdir) / safe_filename
                sample_path.write_bytes(sample_bytes)
                with engine_lock:
                    report = engine.analyze_file(sample_path, prompt=prompt)
            report["bridge_contract"] = BRIDGE_CONTRACT
            self._send_json(200, report)

    return ThreadingHTTPServer((host, port), Handler)


def main() -> None:
    parser = argparse.ArgumentParser(description="Ablation Pixel USB Loopback Bridge (127.0.0.1:8778)")
    parser.add_argument("--host", default=DEFAULT_HOST)
    parser.add_argument("--port", type=int, default=DEFAULT_PORT)
    parser.add_argument("--mode", default="zoe-auto")
    args = parser.parse_args()

    server = create_pixel_bridge_server(host=args.host, port=args.port, zoe_mode=args.mode, offline_only=True)
    print(f"Ablation Pixel Bridge listening on http://{args.host}:{args.port} (loopback only)")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
