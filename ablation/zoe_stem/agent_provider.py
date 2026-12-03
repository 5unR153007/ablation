"""Dual-Mode AI Provider Engine: Zoe Free-Token Mode & BYO-Agent Adapters.

Supports:
  - Zoe Free-Token Mode (0 cloud tokens):
      * `zoe-auto`: Kloster A_tau(p) stem routing -> live loopback LLM if available, else Gear 1 ELIZA
      * `zoe-eliza`: Deterministic Gear 1 Zoe-ELIZA (<5 ms, 0 cloud tokens)
      * `zoe-local`: Loopback llama-server (:8080) or Ollama (:11434) with optional fallback
  - Bring-Your-Own-Agent (BYO-Agent) Mode:
      * `anthropic`: Anthropic SDK (ANTHROPIC_API_KEY) or isolated `claude -p -` CLI fallback
      * `openai`: OpenAI SDK or pure-stdlib HTTP client for OpenAI / OpenAI-compatible endpoints
      * `gemini`: Google GenAI SDK or pure-stdlib REST client
      * `cli`: User-configured CLI agent (`kimi`, `claude`, `codex`, custom command)
      * `mcp`: Bounded stdio JSON-RPC 2.0 MCP agent / tool call

Never logs, prints, or persists API keys.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import json
import os
import shlex
import shutil
import subprocess
import tempfile
from typing import Any, Dict, List, Mapping, Optional, Sequence
from urllib import error as urlerror, request as urlrequest
from urllib.parse import urlparse

from .amazon_models import (
    DEFAULT_BEDROCK_MODEL,
    DEFAULT_OPENROUTER_MODEL,
    invoke_amazon_model,
)
from .eliza_gear1 import Gear1ElizaEngine, analyze_function_deterministic
from .router import (
    ALLOWED_LOOPBACK_HOSTS,
    DEFAULT_LOCAL_QWEN_MODEL,
    DEFAULT_LOCAL_QWEN_URL,
    DEFAULT_OLLAMA_URL,
    _assert_loopback_url,
    _probe_json_endpoint,
    constitutional_flags,
    probe_local_qwen,
    route_stem,
)


VALID_MODES = (
    "zoe-auto",
    "zoe-eliza",
    "zoe-local",
    "amazon-ergo",
    "bedrock",
    "anthropic",
    "openai",
    "gemini",
    "cli",
    "mcp",
)

_DISALLOWED_CLAUDE_TOOLS = "Bash,Edit,Write,MultiEdit,WebSearch,WebFetch,Workflow,Agent,Task"


def _is_loopback_url(url: str) -> bool:
    try:
        parsed = urlparse(url.strip())
    except Exception:
        return False
    host = (parsed.hostname or "").lower()
    return parsed.scheme in {"http", "https"} and host in ALLOWED_LOOPBACK_HOSTS and "@" not in (parsed.netloc or "")


def _normalize_cmd(cmd: Sequence[str] | str | None) -> Optional[List[str]]:
    if cmd is None:
        return None
    if isinstance(cmd, str):
        parts = shlex.split(cmd)
        return parts if parts else None
    parts = [str(x) for x in cmd if str(x)]
    return parts if parts else None


@dataclass
class ProviderConfig:
    mode: str = "zoe-auto"
    model: Optional[str] = None
    api_key: Optional[str] = None
    base_url: Optional[str] = None
    cli_command: Optional[List[str]] = None
    mcp_command: Optional[List[str]] = None
    offline_only: bool = False
    probe_local: bool = True
    strict_local: bool = False
    timeout_sec: float = 60.0

    def __post_init__(self) -> None:
        self.mode = str(self.mode or "zoe-auto").strip().lower()
        if self.mode not in VALID_MODES:
            raise ValueError(f"Unsupported mode {self.mode!r}; expected one of {VALID_MODES}")
        self.cli_command = _normalize_cmd(self.cli_command)
        self.mcp_command = _normalize_cmd(self.mcp_command)
        if isinstance(self.timeout_sec, bool) or self.timeout_sec <= 0:
            raise ValueError("timeout_sec must be positive")


@dataclass
class ProviderResult:
    text: str
    provider: str
    model: str
    tier: str
    input_tokens: int = 0
    output_tokens: int = 0
    cloud_tokens_used: int = 0
    fallback_applied: bool = False
    fallback_reason: Optional[str] = None
    stem_decision: Optional[Dict[str, Any]] = None
    constitutional: Dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if not self.constitutional:
            self.constitutional = constitutional_flags(cloud_tokens_used=self.cloud_tokens_used)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "text": self.text,
            "provider": self.provider,
            "model": self.model,
            "tier": self.tier,
            "input_tokens": self.input_tokens,
            "output_tokens": self.output_tokens,
            "cloud_tokens_used": self.cloud_tokens_used,
            "fallback_applied": self.fallback_applied,
            "fallback_reason": self.fallback_reason,
            "stem_decision": dict(self.stem_decision) if self.stem_decision is not None else None,
            "constitutional": dict(self.constitutional),
        }


def resolve_provider_config(
    mode: Optional[str] = None,
    *,
    model: Optional[str] = None,
    api_key: Optional[str] = None,
    base_url: Optional[str] = None,
    cli_command: Sequence[str] | str | None = None,
    mcp_command: Sequence[str] | str | None = None,
    offline_only: bool = False,
    probe_local: bool = True,
    strict_local: bool = False,
    timeout_sec: float = 60.0,
) -> ProviderConfig:
    env_mode = os.environ.get("ABLATION_AGENT_MODE", "").strip().lower() or None
    resolved_mode = (mode or env_mode or "zoe-auto").strip().lower()
    if offline_only and resolved_mode not in {"zoe-auto", "zoe-eliza", "zoe-local"}:
        resolved_mode = "zoe-auto"

    resolved_base = base_url
    if not resolved_base:
        if resolved_mode in {"zoe-auto", "zoe-local"}:
            resolved_base = os.environ.get("ABLATION_LOCAL_URL", "").strip() or DEFAULT_LOCAL_QWEN_URL
        elif resolved_mode == "amazon-ergo":
            resolved_base = os.environ.get("ERGO_BASE_URL", "").strip() or None
        elif resolved_mode == "openai":
            resolved_base = os.environ.get("OPENAI_BASE_URL", "").strip() or None

    resolved_key = api_key
    if not resolved_key:
        if resolved_mode == "openai":
            resolved_key = os.environ.get("OPENAI_API_KEY") or None
        elif resolved_mode == "anthropic":
            resolved_key = os.environ.get("ANTHROPIC_API_KEY") or None
        elif resolved_mode == "gemini":
            resolved_key = os.environ.get("GEMINI_API_KEY") or os.environ.get("GOOGLE_API_KEY") or None
        elif resolved_mode == "bedrock":
            resolved_key = (
                os.environ.get("AWS_BEARER_TOKEN_BEDROCK")
                or os.environ.get("AWS_BEDROCK_API_KEY")
                or None
            )
        elif resolved_mode == "amazon-ergo":
            resolved_key = (
                os.environ.get("AWS_BEARER_TOKEN_BEDROCK")
                or os.environ.get("AWS_BEDROCK_API_KEY")
                or os.environ.get("OPENROUTER_API_KEY")
                or None
            )

    return ProviderConfig(
        mode=resolved_mode,
        model=model,
        api_key=resolved_key,
        base_url=resolved_base,
        cli_command=_normalize_cmd(cli_command),
        mcp_command=_normalize_cmd(mcp_command),
        offline_only=bool(offline_only),
        probe_local=bool(probe_local),
        strict_local=bool(strict_local),
        timeout_sec=float(timeout_sec),
    )


class AgentProvider:
    """Executes prompts against Zoe free-token modes or BYO-Agent providers."""

    def __init__(self, config: ProviderConfig) -> None:
        self.config = config
        self._eliza = Gear1ElizaEngine()

    def run(
        self,
        prompt: str,
        *,
        system: str = "",
        context: Optional[Mapping[str, Any]] = None,
    ) -> ProviderResult:
        cleaned = " ".join(str(prompt or "").split()).strip()
        if not cleaned and not context:
            raise ValueError("prompt must not be empty")

        mode = self.config.mode
        if self.config.offline_only and mode not in {"zoe-auto", "zoe-eliza", "zoe-local"}:
            mode = "zoe-auto"

        if mode == "zoe-eliza":
            return self._run_zoe_eliza(cleaned or "triage", context=context)
        if mode == "zoe-local":
            return self._run_zoe_local(cleaned or "triage", system=system, context=context)
        if mode == "zoe-auto":
            return self._run_zoe_auto(cleaned or "triage", system=system, context=context)
        if mode == "amazon-ergo":
            return self._run_amazon(cleaned or "triage", system=system, context=context, preferred_backend=None)
        if mode == "bedrock":
            return self._run_amazon(cleaned or "triage", system=system, context=context, preferred_backend="bedrock")
        if mode == "openai":
            return self._run_openai(cleaned, system=system)
        if mode == "anthropic":
            return self._run_anthropic(cleaned, system=system)
        if mode == "gemini":
            return self._run_gemini(cleaned, system=system)
        if mode == "cli":
            return self._run_cli(cleaned, system=system)
        if mode == "mcp":
            return self._run_mcp(cleaned, system=system, context=context)
        raise ValueError(f"Unsupported mode: {mode!r}")

    def _run_zoe_eliza(
        self,
        prompt: str,
        *,
        context: Optional[Mapping[str, Any]] = None,
        fallback_applied: bool = False,
        fallback_reason: Optional[str] = None,
        stem_decision: Optional[Dict[str, Any]] = None,
    ) -> ProviderResult:
        if context and any(k in context for k in ("disasm", "imports", "callees", "strings", "func_addr")):
            classified = analyze_function_deterministic(dict(context))
            text = classified["json"]
        else:
            resp = self._eliza.respond(prompt, context=context)
            text = resp["text"]
        return ProviderResult(
            text=text,
            provider="zoe-eliza",
            model=self.config.model or "local-eliza-gear1",
            tier="gear1_eliza",
            input_tokens=0,
            output_tokens=0,
            cloud_tokens_used=0,
            fallback_applied=fallback_applied,
            fallback_reason=fallback_reason,
            stem_decision=stem_decision,
            constitutional=constitutional_flags(cloud_tokens_used=0),
        )

    def _run_zoe_local(
        self,
        prompt: str,
        *,
        system: str = "",
        context: Optional[Mapping[str, Any]] = None,
        stem_decision: Optional[Dict[str, Any]] = None,
    ) -> ProviderResult:
        raw_url = self.config.base_url or os.environ.get("ABLATION_LOCAL_URL") or DEFAULT_LOCAL_QWEN_URL
        clean_url = _assert_loopback_url(raw_url)
        llama_probe = probe_local_qwen(clean_url, timeout_sec=0.6) if self.config.probe_local else {"available": True, "models": []}
        ollama_probe = None

        use_ollama = False
        chosen_url = clean_url
        chosen_model = self.config.model

        if llama_probe.get("available"):
            if not chosen_model:
                models = llama_probe.get("models") or []
                chosen_model = str(models[0]) if models else DEFAULT_LOCAL_QWEN_MODEL
        else:
            ollama_url = _assert_loopback_url(DEFAULT_OLLAMA_URL)
            ollama_probe = _probe_json_endpoint(ollama_url, "/api/tags", timeout_sec=0.6)
            if ollama_probe.get("available"):
                use_ollama = True
                chosen_url = ollama_url
                models = [
                    str(item.get("name"))
                    for item in ((ollama_probe.get("data") or {}).get("models") or [])
                    if isinstance(item, dict) and item.get("name")
                ]
                if not chosen_model:
                    chosen_model = models[0] if models else DEFAULT_LOCAL_QWEN_MODEL
            else:
                reason = f"Local loopback LLM unavailable at {clean_url} and {ollama_url}."
                if self.config.strict_local:
                    raise RuntimeError(reason)
                return self._run_zoe_eliza(
                    prompt,
                    context=context,
                    fallback_applied=True,
                    fallback_reason=f"{reason} Fell back cleanly to Gear 1 ELIZA.",
                    stem_decision=stem_decision,
                )

        messages = []
        if system.strip():
            messages.append({"role": "system", "content": system.strip()})
        messages.append({"role": "user", "content": prompt})

        try:
            if use_ollama or ":11434" in chosen_url and not chosen_url.endswith("/v1"):
                endpoint = f"{chosen_url}/api/chat"
                body = json.dumps(
                    {
                        "model": chosen_model,
                        "messages": messages,
                        "stream": False,
                    }
                ).encode("utf-8")
                req = urlrequest.Request(
                    endpoint,
                    data=body,
                    method="POST",
                    headers={"Content-Type": "application/json", "Accept": "application/json"},
                )
                with urlrequest.urlopen(req, timeout=self.config.timeout_sec) as resp:
                    payload = json.loads(resp.read().decode("utf-8"))
                text = str(((payload.get("message") or {}).get("content")) or "").strip()
            else:
                v1_base = chosen_url if chosen_url.endswith("/v1") else f"{chosen_url}/v1"
                endpoint = f"{v1_base}/chat/completions"
                body = json.dumps(
                    {
                        "model": chosen_model,
                        "messages": messages,
                        "temperature": 0.2,
                    }
                ).encode("utf-8")
                req = urlrequest.Request(
                    endpoint,
                    data=body,
                    method="POST",
                    headers={"Content-Type": "application/json", "Accept": "application/json"},
                )
                with urlrequest.urlopen(req, timeout=self.config.timeout_sec) as resp:
                    payload = json.loads(resp.read().decode("utf-8"))
                choices = payload.get("choices") or []
                text = str((((choices[0] or {}).get("message") or {}).get("content")) if choices else "").strip()

            if not text:
                raise RuntimeError("Local LLM returned empty response")

            return ProviderResult(
                text=text,
                provider="zoe-local",
                model=str(chosen_model or DEFAULT_LOCAL_QWEN_MODEL),
                tier="local_qwen",
                input_tokens=0,
                output_tokens=0,
                cloud_tokens_used=0,
                fallback_applied=False,
                fallback_reason=None,
                stem_decision=stem_decision,
                constitutional=constitutional_flags(cloud_tokens_used=0),
            )
        except (urlerror.URLError, TimeoutError, ValueError, OSError, RuntimeError) as exc:
            if self.config.strict_local:
                raise RuntimeError(f"zoe-local failed: {exc}") from exc
            return self._run_zoe_eliza(
                prompt,
                context=context,
                fallback_applied=True,
                fallback_reason=f"zoe-local transport unavailable ({exc}); fell back cleanly to Gear 1 ELIZA.",
                stem_decision=stem_decision,
            )

    def _run_zoe_auto(
        self,
        prompt: str,
        *,
        system: str = "",
        context: Optional[Mapping[str, Any]] = None,
    ) -> ProviderResult:
        raw_url = self.config.base_url or os.environ.get("ABLATION_LOCAL_URL") or DEFAULT_LOCAL_QWEN_URL
        clean_url = _assert_loopback_url(raw_url)
        decision = route_stem(
            prompt,
            offline_only=True,
            probe_local=self.config.probe_local,
            local_qwen_url=clean_url,
        )
        decision_dict = decision.to_dict()
        if decision.selected_tier == "local_qwen":
            return self._run_zoe_local(prompt, system=system, context=context, stem_decision=decision_dict)
        return self._run_zoe_eliza(
            prompt,
            context=context,
            fallback_applied=decision.fallback_applied,
            fallback_reason=decision.fallback_reason,
            stem_decision=decision_dict,
        )

    def _run_openai(self, prompt: str, *, system: str = "") -> ProviderResult:
        base_url = (self.config.base_url or os.environ.get("OPENAI_BASE_URL") or "https://api.openai.com/v1").rstrip("/")
        loopback = _is_loopback_url(base_url)
        api_key = self.config.api_key or os.environ.get("OPENAI_API_KEY") or ""
        if not loopback and not api_key:
            raise RuntimeError("OPENAI_API_KEY is required for non-loopback OpenAI endpoints")

        model = self.config.model or "gpt-4o-mini"
        messages = []
        if system.strip():
            messages.append({"role": "system", "content": system.strip()})
        messages.append({"role": "user", "content": prompt})

        try:
            import openai  # type: ignore

            client = openai.OpenAI(api_key=api_key or "local-loopback", base_url=base_url)
            resp = client.chat.completions.create(model=model, messages=messages)
            text = str(resp.choices[0].message.content or "").strip()
            usage = getattr(resp, "usage", None)
            in_tok = int(getattr(usage, "prompt_tokens", 0) or 0)
            out_tok = int(getattr(usage, "completion_tokens", 0) or 0)
        except ImportError:
            v1_base = base_url if base_url.endswith("/v1") else f"{base_url}/v1"
            endpoint = f"{v1_base}/chat/completions"
            headers = {"Content-Type": "application/json", "Accept": "application/json"}
            if api_key:
                headers["Authorization"] = f"Bearer {api_key}"
            body = json.dumps({"model": model, "messages": messages}).encode("utf-8")
            req = urlrequest.Request(endpoint, data=body, method="POST", headers=headers)
            try:
                with urlrequest.urlopen(req, timeout=self.config.timeout_sec) as resp:
                    payload = json.loads(resp.read().decode("utf-8"))
            except (urlerror.URLError, TimeoutError, OSError) as exc:
                raise RuntimeError(f"OpenAI HTTP error: {exc}") from exc
            choices = payload.get("choices") or []
            if not choices:
                raise RuntimeError("OpenAI endpoint returned no choices")
            text = str(((choices[0].get("message") or {}).get("content")) or "").strip()
            usage = payload.get("usage") or {}
            in_tok = int(usage.get("prompt_tokens", 0) or 0)
            out_tok = int(usage.get("completion_tokens", 0) or 0)

        if not text:
            raise RuntimeError("OpenAI returned empty content")
        cloud_tokens = 0 if loopback else (in_tok + out_tok)
        return ProviderResult(
            text=text,
            provider="openai",
            model=model,
            tier="byo_openai",
            input_tokens=in_tok,
            output_tokens=out_tok,
            cloud_tokens_used=cloud_tokens,
            constitutional=constitutional_flags(cloud_tokens_used=cloud_tokens),
        )

    def _run_anthropic(self, prompt: str, *, system: str = "") -> ProviderResult:
        api_key = self.config.api_key or os.environ.get("ANTHROPIC_API_KEY") or ""
        model = self.config.model or "claude-sonnet-4-6"
        if api_key:
            try:
                import anthropic  # type: ignore
            except ImportError as exc:
                raise RuntimeError("anthropic package is required when ANTHROPIC_API_KEY is set") from exc
            kwargs: Dict[str, Any] = {"api_key": api_key}
            workspace_id = os.environ.get("ANTHROPIC_WORKSPACE_ID", "")
            if workspace_id:
                kwargs["default_headers"] = {"anthropic-workspace-id": workspace_id}
            client = anthropic.Anthropic(**kwargs)
            msg = client.messages.create(
                model=model,
                max_tokens=1024,
                system=system or "You are an authorized defensive reverse engineering assistant.",
                messages=[{"role": "user", "content": prompt}],
            )
            if not msg.content:
                raise RuntimeError("Anthropic SDK returned empty content")
            text = str(msg.content[0].text).strip()
            in_tok = int(getattr(msg.usage, "input_tokens", 0) or 0)
            out_tok = int(getattr(msg.usage, "output_tokens", 0) or 0)
            return ProviderResult(
                text=text,
                provider="anthropic",
                model=model,
                tier="byo_anthropic",
                input_tokens=in_tok,
                output_tokens=out_tok,
                cloud_tokens_used=in_tok + out_tok,
                constitutional=constitutional_flags(cloud_tokens_used=in_tok + out_tok),
            )

        claude_bin = shutil.which("claude")
        if not claude_bin:
            raise RuntimeError("Anthropic mode requires ANTHROPIC_API_KEY or the `claude` CLI on PATH")
        cmd = [
            claude_bin,
            "-p",
            "-",
            "--output-format",
            "json",
            "--system-prompt",
            system or "You are an authorized defensive reverse engineering assistant.",
            "--disallowedTools",
            _DISALLOWED_CLAUDE_TOOLS,
            "--model",
            model,
        ]
        with tempfile.TemporaryDirectory() as cwd:
            proc = subprocess.run(
                cmd,
                input=prompt,
                capture_output=True,
                text=True,
                timeout=self.config.timeout_sec,
                cwd=cwd,
                shell=False,
            )
        if proc.returncode != 0:
            raise RuntimeError(f"claude CLI exit {proc.returncode}: {(proc.stderr or proc.stdout)[:300]}")
        text = proc.stdout.strip()
        try:
            events = json.loads(proc.stdout)
            if isinstance(events, list):
                res_ev = next((e for e in events if isinstance(e, dict) and e.get("type") == "result"), None)
                if res_ev is not None:
                    if res_ev.get("is_error"):
                        raise RuntimeError(f"claude CLI error: {str(res_ev.get('result', ''))[:300]}")
                    text = str(res_ev.get("result", "")).strip()
        except json.JSONDecodeError:
            pass
        return ProviderResult(
            text=text,
            provider="anthropic-cli",
            model=model,
            tier="byo_anthropic",
            input_tokens=0,
            output_tokens=0,
            cloud_tokens_used=0,
            constitutional=constitutional_flags(cloud_tokens_used=0),
        )

    def _run_gemini(self, prompt: str, *, system: str = "") -> ProviderResult:
        api_key = self.config.api_key or os.environ.get("GEMINI_API_KEY") or os.environ.get("GOOGLE_API_KEY") or ""
        if not api_key:
            raise RuntimeError("GEMINI_API_KEY or GOOGLE_API_KEY is required for gemini mode")
        model = self.config.model or "gemini-2.5-flash"
        combined = f"{system.strip()}\n\n{prompt}" if system.strip() else prompt

        try:
            from google import genai  # type: ignore

            client = genai.Client(api_key=api_key)
            resp = client.models.generate_content(model=model, contents=combined)
            text = str(getattr(resp, "text", "") or "").strip()
            usage = getattr(resp, "usage_metadata", None)
            in_tok = int(getattr(usage, "prompt_token_count", 0) or 0)
            out_tok = int(getattr(usage, "candidates_token_count", 0) or 0)
        except ImportError:
            endpoint = f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent"
            payload_obj: Dict[str, Any] = {
                "contents": [{"role": "user", "parts": [{"text": prompt}]}],
            }
            if system.strip():
                payload_obj["systemInstruction"] = {"parts": [{"text": system.strip()}]}
            req = urlrequest.Request(
                endpoint,
                data=json.dumps(payload_obj).encode("utf-8"),
                method="POST",
                headers={
                    "Content-Type": "application/json",
                    "Accept": "application/json",
                    "x-goog-api-key": api_key,
                },
            )
            try:
                with urlrequest.urlopen(req, timeout=self.config.timeout_sec) as resp:
                    data = json.loads(resp.read().decode("utf-8"))
            except (urlerror.URLError, TimeoutError, OSError) as exc:
                raise RuntimeError(f"Gemini HTTP error: {exc}") from exc
            candidates = data.get("candidates") or []
            parts = (((candidates[0].get("content") or {}).get("parts")) if candidates else []) or []
            text = "".join(str(p.get("text", "")) for p in parts if isinstance(p, dict)).strip()
            usage = data.get("usageMetadata") or {}
            in_tok = int(usage.get("promptTokenCount", 0) or 0)
            out_tok = int(usage.get("candidatesTokenCount", 0) or 0)

        if not text:
            raise RuntimeError("Gemini returned empty content")
        return ProviderResult(
            text=text,
            provider="gemini",
            model=model,
            tier="byo_gemini",
            input_tokens=in_tok,
            output_tokens=out_tok,
            cloud_tokens_used=in_tok + out_tok,
            constitutional=constitutional_flags(cloud_tokens_used=in_tok + out_tok),
        )

    def _run_cli(self, prompt: str, *, system: str = "") -> ProviderResult:
        cmd = list(self.config.cli_command or [])
        if not cmd:
            raise RuntimeError("cli mode requires cli_command (or --agent-cmd)")
        combined = f"{system.strip()}\n\n{prompt}" if system.strip() else prompt
        substituted = False
        final_cmd: List[str] = []
        for token in cmd:
            if "{prompt}" in token:
                final_cmd.append(token.replace("{prompt}", combined))
                substituted = True
            else:
                final_cmd.append(token)
        stdin_text = None if substituted else combined
        with tempfile.TemporaryDirectory() as cwd:
            try:
                proc = subprocess.run(
                    final_cmd,
                    input=stdin_text,
                    capture_output=True,
                    text=True,
                    timeout=self.config.timeout_sec,
                    cwd=cwd,
                    shell=False,
                )
            except (OSError, subprocess.SubprocessError) as exc:
                raise RuntimeError(f"CLI agent failed: {exc}") from exc
        if proc.returncode != 0:
            raise RuntimeError(f"CLI agent exit {proc.returncode}: {(proc.stderr or proc.stdout)[:300]}")
        text = proc.stdout.strip()
        if not text:
            raise RuntimeError("CLI agent returned empty output")
        return ProviderResult(
            text=text,
            provider="cli",
            model=self.config.model or os.path.basename(cmd[0]),
            tier="byo_cli",
            input_tokens=0,
            output_tokens=0,
            cloud_tokens_used=0,
            constitutional=constitutional_flags(cloud_tokens_used=0),
        )

    def _run_mcp(
        self,
        prompt: str,
        *,
        system: str = "",
        context: Optional[Mapping[str, Any]] = None,
    ) -> ProviderResult:
        cmd = list(self.config.mcp_command or [])
        if not cmd:
            raise RuntimeError("mcp mode requires mcp_command (or --mcp-cmd)")

        req_init = {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2024-11-05",
                "capabilities": {},
                "clientInfo": {"name": "ablation-zoe", "version": "1.0.0"},
            },
        }
        notif_init = {"jsonrpc": "2.0", "method": "notifications/initialized", "params": {}}
        req_call = {
            "jsonrpc": "2.0",
            "id": 2,
            "method": "sampling/createMessage",
            "params": {
                "messages": [{"role": "user", "content": {"type": "text", "text": prompt}}],
                "systemPrompt": system or "Authorized defensive reverse engineering assistant.",
                "maxTokens": 1024,
                "metadata": {"task": (context or {}).get("task", "triage")},
            },
        }
        wire = "\n".join(json.dumps(msg, ensure_ascii=True) for msg in (req_init, notif_init, req_call)) + "\n"

        with tempfile.TemporaryDirectory() as cwd:
            try:
                proc = subprocess.run(
                    cmd,
                    input=wire,
                    capture_output=True,
                    text=True,
                    timeout=self.config.timeout_sec,
                    cwd=cwd,
                    shell=False,
                )
            except (OSError, subprocess.SubprocessError) as exc:
                raise RuntimeError(f"MCP server failed: {exc}") from exc

        if proc.returncode != 0:
            raise RuntimeError(f"MCP server exit {proc.returncode}: {(proc.stderr or proc.stdout)[:300]}")

        responses: List[Dict[str, Any]] = []
        for line in proc.stdout.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
                if isinstance(obj, dict):
                    responses.append(obj)
            except json.JSONDecodeError:
                continue

        target_resp = next((r for r in responses if r.get("id") == 2), None)
        if target_resp is None and responses:
            target_resp = responses[-1]
        if target_resp is None:
            raise RuntimeError("MCP server returned no JSON-RPC response")
        if "error" in target_resp and target_resp["error"]:
            raise RuntimeError(f"MCP error: {target_resp['error']}")

        result_obj = target_resp.get("result") or {}
        text = ""
        if isinstance(result_obj, dict):
            content = result_obj.get("content")
            if isinstance(content, dict) and "text" in content:
                text = str(content["text"]).strip()
            elif isinstance(content, list):
                text = "".join(
                    str(item.get("text", ""))
                    for item in content
                    if isinstance(item, dict)
                ).strip()
            elif isinstance(result_obj.get("text"), str):
                text = result_obj["text"].strip()
        if not text:
            text = json.dumps(result_obj, ensure_ascii=True)

        return ProviderResult(
            text=text,
            provider="mcp",
            model=self.config.model or os.path.basename(cmd[0]),
            tier="byo_mcp",
            input_tokens=0,
            output_tokens=0,
            cloud_tokens_used=0,
            constitutional=constitutional_flags(cloud_tokens_used=0),
        )

    def _run_amazon(
        self,
        prompt: str,
        *,
        system: str = "",
        context: Optional[Mapping[str, Any]] = None,
        preferred_backend: Optional[str] = None,
    ) -> ProviderResult:
        ctx_text = json.dumps(dict(context), ensure_ascii=True, default=str) if context else ""
        res = invoke_amazon_model(
            prompt,
            backend=preferred_backend,
            system=system,
            context_text=ctx_text,
            model_id=self.config.model,
            base_url=self.config.base_url,
            api_key=self.config.api_key,
            timeout_sec=self.config.timeout_sec,
        )
        return ProviderResult(
            text=res["text"],
            provider=f"amazon-{res['backend']}",
            model=str(res["model_id"]),
            tier="amazon_frontier",
            input_tokens=int(res["input_tokens"]),
            output_tokens=int(res["output_tokens"]),
            cloud_tokens_used=int(res["cloud_tokens_used"]),
            constitutional=dict(res["constitutional"]),
        )


def execute_provider(
    prompt: str,
    config: Optional[ProviderConfig] = None,
    *,
    system: str = "",
    context: Optional[Mapping[str, Any]] = None,
) -> ProviderResult:
    cfg = config or resolve_provider_config()
    return AgentProvider(cfg).run(prompt, system=system, context=context)


__all__ = [
    "AgentProvider",
    "ProviderConfig",
    "ProviderResult",
    "VALID_MODES",
    "execute_provider",
    "resolve_provider_config",
]
