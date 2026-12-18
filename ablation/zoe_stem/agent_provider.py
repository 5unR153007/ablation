"""Dual-Mode AI Provider Engine: Zoe Offline / 0-Cloud-Token Mode & BYO-Agent Adapters.

Supports:
  - Zoe Offline / 0-Cloud-Token Mode (0 cloud tokens):
      * `zoe-auto`: Kloster A_tau(p) stem routing -> live loopback LLM if available, else Gear 1 ELIZA
      * `zoe-eliza`: Deterministic Gear 1 Zoe-ELIZA (<5 ms, 0 cloud tokens)
      * `zoe-local`: Loopback llama-server (:8080) or Ollama (:11434) with optional fallback
  - Bring-Your-Own-Agent (BYO-LLM / BYO-Agent) Mode (at user's own risk with Zoe Safety Net):
      * `anthropic`: Anthropic SDK (ANTHROPIC_API_KEY) or isolated `claude -p -` CLI fallback
      * `openai`: OpenAI SDK or pure-stdlib HTTP client for any OpenAI-compatible endpoint
      * `gemini`: Google GenAI SDK or pure-stdlib REST client
      * `amazon-ergo` / `bedrock`: Amazon-FMR/Ergo, Bedrock Converse (Nova/Titan), OpenRouter, or vLLM
      * `cli`: User-configured CLI agent (`agy`, `claude`, `codex`, `opencode`, `gemini`, `kimi`, `hermes`, custom command)

Accepts any model ID verbatim without closed allowlists.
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
from .safety_net import (
    SAFETY_NET_OWNER,
    ZoeSafetyNet,
    resolve_execution_boundary,
)


VALID_MODES = (
    "zoe-auto",
    "zoe-partition",
    "zoe-eliza",
    "zoe-local",
    "amazon-ergo",
    "bedrock",
    "anthropic",
    "openai",
    "gemini",
    "cli",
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


def extract_whitebox_logprob_metrics(choices: Sequence[Any], *, tau: float = 0.16, max_steps: int = 48) -> Optional[Dict[str, Any]]:
    """Compute pigeonhole-exact strict A_tau(p) and Schur-convex Phi_4(p) bounds from top_logprobs.

    Given sorted top-K probabilities p_1 >= ... >= p_K with residual tail mass
    p_tail = max(0, 1 - sum_{i=1}^K p_i), every hidden tail coordinate satisfies
    p_j <= c = min(p_K, p_tail) (or c = p_tail if only a single sampled token is
    present without top_logprobs). Therefore:
      - Strict superlevel volume A_tau(p) = |{i : p_i > tau}| is identically exact
        from the observed head whenever c <= tau (guaranteed for K=16, tau=0.16
        since p_16 <= 1/16 = 0.0625 < 0.16).
      - Quartic spectral sharpness Phi_4(p) = ||p||_4 is Schur-convex, yielding an
        exact fail-safe lower bound Phi_4_lower = (sum_{i=1}^K p_i^4)^(1/4) and a
        tight greedy-packing upper bound Phi_4_upper using tail atoms capped at c.
      - Shannon entropy H(p) is Schur-concave, yielding a tight greedy-packing
        lower bound using the same height cap c.
    """
    import math
    if isinstance(tau, bool) or not math.isfinite(float(tau)) or not (0.0 < float(tau) < 1.0):
        raise ValueError("tau must be a finite float in (0.0, 1.0)")
    tau_f = float(tau)
    step_limit = max(1, int(max_steps))

    if not choices or not isinstance(choices[0], Mapping):
        return None
    lp_root = choices[0].get("logprobs")
    if not isinstance(lp_root, Mapping):
        return None
    content = lp_root.get("content")
    if not isinstance(content, Sequence) or not content:
        return None

    step_a_tau: List[int] = []
    step_a_tau_upper: List[int] = []
    step_a_tau_exact: List[bool] = []
    step_phi4_lower: List[float] = []
    step_phi4_upper: List[float] = []
    step_entropy_lower: List[float] = []
    step_tail_mass: List[float] = []

    for item in list(content)[:step_limit]:
        if not isinstance(item, Mapping):
            continue
        top_list = item.get("top_logprobs")
        raw_lps: List[float] = []
        has_topk = False
        if isinstance(top_list, Sequence) and top_list:
            has_topk = True
            for cand in top_list:
                if isinstance(cand, Mapping) and isinstance(cand.get("logprob"), (int, float)) and not isinstance(cand.get("logprob"), bool):
                    lp_val = float(cand["logprob"])
                    if math.isfinite(lp_val):
                        raw_lps.append(lp_val)
        elif isinstance(item.get("logprob"), (int, float)) and not isinstance(item.get("logprob"), bool):
            lp_val = float(item["logprob"])
            if math.isfinite(lp_val):
                raw_lps.append(lp_val)
        if not raw_lps:
            continue

        # Convert logprobs (<= 0) to sorted head probabilities plus residual tail mass
        head_raw = [math.exp(max(-60.0, min(0.0, lp))) for lp in raw_lps]
        head_mass = sum(head_raw)
        if head_mass <= 0.0:
            continue
        if head_mass > 1.0:
            probs_head = sorted((p / head_mass for p in head_raw), reverse=True)
            p_tail = 0.0
        else:
            probs_head = sorted(head_raw, reverse=True)
            p_tail = max(0.0, 1.0 - head_mass)

        # Maximum possible probability of any single hidden tail token
        p_k = probs_head[-1]
        tail_cap = min(p_k, p_tail) if has_topk else p_tail

        # 1. Strict accessible volume A_tau(p) = |{i : p_i > tau}| over observed head
        a_head = sum(1 for p in probs_head if p > tau_f)
        if p_tail <= 1e-12 or tail_cap <= tau_f:
            a_upper = a_head
            a_exact = True
        else:
            q = int(p_tail // tau_f)
            extra_max = max(0, q - 1) if (p_tail - q * tau_f) <= 1e-12 else q
            a_upper = a_head + extra_max
            a_exact = False

        # 2. Exact Schur-convex lower and greedy-packing upper bounds for Phi_4(p)
        head_s4 = sum(p ** 4 for p in probs_head)
        phi4_lo = head_s4 ** 0.25

        # 3. Exact Schur-concave greedy-packing lower bound for Shannon entropy H(p)
        head_h = -sum(p * math.log(p) for p in probs_head if p > 1e-15)
        if p_tail <= 1e-15 or tail_cap <= 0.0:
            tail_s4_max = 0.0
            tail_h_min = 0.0
        elif tail_cap <= 1e-12:
            tail_s4_max = p_tail * (tail_cap ** 3)
            tail_h_min = -p_tail * math.log(tail_cap)
        else:
            m_full = int(p_tail // tail_cap)
            rem_mass = max(0.0, p_tail - m_full * tail_cap)
            tail_s4_max = m_full * (tail_cap ** 4) + (rem_mass ** 4)
            tail_h_min = -(m_full * tail_cap * math.log(tail_cap))
            if rem_mass > 1e-15:
                tail_h_min -= rem_mass * math.log(rem_mass)

        phi4_hi = (head_s4 + tail_s4_max) ** 0.25
        h_lo = head_h + tail_h_min

        step_a_tau.append(a_head)
        step_a_tau_upper.append(a_upper)
        step_a_tau_exact.append(a_exact)
        step_phi4_lower.append(phi4_lo)
        step_phi4_upper.append(phi4_hi)
        step_entropy_lower.append(h_lo)
        step_tail_mass.append(p_tail)

    if not step_a_tau:
        return None

    n = len(step_a_tau)
    sorted_a = sorted(step_a_tau)
    p90_idx = min(n - 1, int(0.9 * n))
    mean_phi4_lo = round(sum(step_phi4_lower) / n, 4)
    mean_phi4_hi = round(sum(step_phi4_upper) / n, 4)
    min_phi4_lo = round(min(step_phi4_lower), 4)
    max_phi4_hi = round(max(step_phi4_upper), 4)
    return {
        "source": "whitebox_llama_top_logprobs",
        "steps_measured": n,
        "tau": tau_f,
        "min_a_tau": min(step_a_tau),
        "mean_a_tau": round(sum(step_a_tau) / n, 4),
        "max_a_tau": max(step_a_tau),
        "max_a_tau_upper": max(step_a_tau_upper),
        "p90_a_tau": sorted_a[p90_idx],
        "a_tau_exact_all_steps": all(step_a_tau_exact),
        # Fail-safe lower bound exposed as mean_phi4/min_phi4 so gates never overestimate sharpness
        "mean_phi4": mean_phi4_lo,
        "min_phi4": min_phi4_lo,
        "mean_phi4_lower": mean_phi4_lo,
        "mean_phi4_upper": mean_phi4_hi,
        "min_phi4_lower": min_phi4_lo,
        "max_phi4_upper": max_phi4_hi,
        "mean_tail_mass": round(sum(step_tail_mass) / n, 4),
        "max_tail_mass": round(max(step_tail_mass), 4),
        "mean_shannon_entropy_nats": round(sum(step_entropy_lower) / n, 4),
    }


@dataclass
class ProviderConfig:
    mode: str = "zoe-auto"
    model: Optional[str] = None
    api_key: Optional[str] = None
    base_url: Optional[str] = None
    cli_command: Optional[List[str]] = None
    offline_only: bool = False
    probe_local: bool = True
    strict_local: bool = False
    timeout_sec: float = 60.0
    escalate_to: Optional[str] = None

    def __post_init__(self) -> None:
        self.mode = str(self.mode or "zoe-auto").strip().lower()
        if self.mode not in VALID_MODES:
            raise ValueError(f"Unsupported mode {self.mode!r}; expected one of {VALID_MODES}")
        if self.model is not None:
            stripped_model = str(self.model).strip()
            self.model = stripped_model or None
        self.cli_command = _normalize_cmd(self.cli_command)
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
    agent_execution_mode: str = "zoe_local_offline"
    user_agent_own_risk: bool = False
    safety_net_owner: str = SAFETY_NET_OWNER
    risk_notice: Optional[str] = None
    safety_net: Optional[Dict[str, Any]] = None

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
            "agent_execution_mode": self.agent_execution_mode,
            "user_agent_own_risk": self.user_agent_own_risk,
            "safety_net_owner": self.safety_net_owner,
            "risk_notice": self.risk_notice,
            "safety_net": dict(self.safety_net) if self.safety_net is not None else None,
            "constitutional": dict(self.constitutional),
        }


def resolve_provider_config(
    mode: Optional[str] = None,
    *,
    model: Optional[str] = None,
    api_key: Optional[str] = None,
    base_url: Optional[str] = None,
    cli_command: Sequence[str] | str | None = None,
    offline_only: bool = False,
    probe_local: bool = True,
    strict_local: bool = False,
    timeout_sec: float = 60.0,
    escalate_to: Optional[str] = None,
) -> ProviderConfig:
    from .partition_wrapper import normalize_escalation_target

    resolved_escalate = None if offline_only else normalize_escalation_target(escalate_to)
    env_mode = os.environ.get("ABLATION_AGENT_MODE", "").strip().lower() or None
    resolved_mode = (mode or env_mode or ("zoe-partition" if resolved_escalate else "zoe-auto")).strip().lower()
    if resolved_mode == "zoe-auto" and resolved_escalate and not offline_only:
        resolved_mode = "zoe-partition"
    if offline_only and resolved_mode not in {"zoe-auto", "zoe-partition", "zoe-eliza", "zoe-local"}:
        resolved_mode = "zoe-auto"

    # Precedence: explicit model (--model) > ABLATION_LLM_MODEL > provider default
    env_model = os.environ.get("ABLATION_LLM_MODEL", "").strip() or None
    resolved_model = (str(model).strip() if model is not None and str(model).strip() else None) or env_model

    # Precedence: explicit base_url (--base-url) > ABLATION_LLM_BASE_URL > provider env
    env_base_url = os.environ.get("ABLATION_LLM_BASE_URL", "").strip() or None
    resolved_base = (str(base_url).strip() if base_url is not None and str(base_url).strip() else None) or env_base_url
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
        model=resolved_model,
        api_key=resolved_key,
        base_url=resolved_base,
        cli_command=_normalize_cmd(cli_command),
        offline_only=bool(offline_only),
        probe_local=bool(probe_local),
        strict_local=bool(strict_local),
        timeout_sec=float(timeout_sec),
        escalate_to=resolved_escalate,
    )


class AgentProvider:
    """Executes prompts against Zoe Offline / 0-Cloud-Token modes or BYO-Agent providers."""

    def __init__(self, config: ProviderConfig, *, safety_net: Optional[ZoeSafetyNet] = None) -> None:
        self.config = config
        self._eliza = Gear1ElizaEngine()
        self.safety_net = safety_net or ZoeSafetyNet()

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

        out_guard = self.safety_net.guard_outbound(
            cleaned or "triage",
            context=context,
            mode=mode,
            cloud_tokens_used=0,
        )
        if out_guard.blocked:
            return ProviderResult(
                text=out_guard.refusal_text or "Constitutional safety boundary triggered.",
                provider=mode,
                model=self.config.model or "zoe-safety-firewall",
                tier="safety_firewall",
                input_tokens=0,
                output_tokens=0,
                cloud_tokens_used=0,
                agent_execution_mode=out_guard.agent_execution_mode,
                user_agent_own_risk=out_guard.user_agent_own_risk,
                safety_net_owner=out_guard.safety_net_owner,
                risk_notice=out_guard.risk_notice,
                safety_net=out_guard.telemetry,
                constitutional=constitutional_flags(cloud_tokens_used=0),
            )

        safe_prompt = out_guard.scrubbed_prompt
        safe_context = out_guard.scrubbed_context if isinstance(out_guard.scrubbed_context, Mapping) else context

        if mode == "zoe-eliza":
            result = self._run_zoe_eliza(safe_prompt, context=safe_context)
        elif mode == "zoe-local":
            result = self._run_zoe_local(safe_prompt, system=system, context=safe_context)
        elif mode == "zoe-auto":
            result = self._run_zoe_auto(safe_prompt, system=system, context=safe_context)
        elif mode == "zoe-partition":
            from .partition_wrapper import PartitionConfig, PartitionedAgentWrapper

            p_cfg = PartitionConfig(
                escalate_to=self.config.escalate_to,
                escalate_model=self.config.model,
                escalate_api_key=self.config.api_key,
                escalate_base_url=(
                    self.config.base_url
                    if (self.config.base_url and not _is_loopback_url(self.config.base_url))
                    else None
                ),
                escalate_cli_command=tuple(self.config.cli_command) if self.config.cli_command else None,
                local_base_url=(
                    self.config.base_url
                    if (self.config.base_url and _is_loopback_url(self.config.base_url))
                    else None
                ),
                offline_only=self.config.offline_only,
                probe_local=self.config.probe_local,
                timeout_sec=self.config.timeout_sec,
            )
            result, _ = PartitionedAgentWrapper(p_cfg, safety_net=self.safety_net).run(
                safe_prompt, system=system, context=safe_context
            )
        elif mode == "amazon-ergo":
            result = self._run_amazon(safe_prompt, system=system, context=safe_context, preferred_backend=None)
        elif mode == "bedrock":
            result = self._run_amazon(safe_prompt, system=system, context=safe_context, preferred_backend="bedrock")
        elif mode == "openai":
            result = self._run_openai(safe_prompt, system=system)
        elif mode == "anthropic":
            result = self._run_anthropic(safe_prompt, system=system)
        elif mode == "gemini":
            result = self._run_gemini(safe_prompt, system=system)
        elif mode == "cli":
            result = self._run_cli(safe_prompt, system=system)
        else:
            raise ValueError(f"Unsupported mode: {mode!r}")

        in_guard = self.safety_net.guard_inbound(
            result.text,
            prompt=safe_prompt,
            mode=mode,
            has_context=out_guard.untrusted_context_fenced,
            cloud_tokens_used=result.cloud_tokens_used,
        )
        exec_mode, own_risk, risk_notice = resolve_execution_boundary(mode)
        result.text = in_guard.text
        result.agent_execution_mode = exec_mode
        result.user_agent_own_risk = own_risk
        result.safety_net_owner = SAFETY_NET_OWNER
        result.risk_notice = risk_notice
        result.safety_net = in_guard.telemetry
        result.constitutional = constitutional_flags(cloud_tokens_used=result.cloud_tokens_used)
        return result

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
        explicit_local = self.config.base_url or os.environ.get("ABLATION_LOCAL_URL") or os.environ.get("ZOE_QWEN4_URL")
        qwen4_cand = _assert_loopback_url(os.environ.get("ZOE_QWEN4_URL", "http://127.0.0.1:8088"))
        qwen4_probe = (
            probe_local_qwen(qwen4_cand, timeout_sec=0.45)
            if (self.config.probe_local and not self.config.base_url and not os.environ.get("ABLATION_LOCAL_URL"))
            else {"available": False, "models": []}
        )
        if qwen4_probe.get("available"):
            clean_url = qwen4_cand
            llama_probe = qwen4_probe
        else:
            raw_url = explicit_local or DEFAULT_LOCAL_QWEN_URL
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
        elif not (self.config.base_url and self.config.strict_local):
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
        else:
            raise RuntimeError(f"Local loopback LLM unavailable at {clean_url}.")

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
                req_obj: Dict[str, Any] = {
                    "model": chosen_model,
                    "messages": messages,
                    "temperature": 0.2,
                    "logprobs": True,
                    "top_logprobs": 16,
                }
                try:
                    req = urlrequest.Request(
                        endpoint,
                        data=json.dumps(req_obj).encode("utf-8"),
                        method="POST",
                        headers={"Content-Type": "application/json", "Accept": "application/json"},
                    )
                    with urlrequest.urlopen(req, timeout=self.config.timeout_sec) as resp:
                        payload = json.loads(resp.read().decode("utf-8"))
                except urlerror.HTTPError as http_err:
                    if http_err.code != 400:
                        raise
                    req_obj.pop("logprobs", None)
                    req_obj.pop("top_logprobs", None)
                    req = urlrequest.Request(
                        endpoint,
                        data=json.dumps(req_obj).encode("utf-8"),
                        method="POST",
                        headers={"Content-Type": "application/json", "Accept": "application/json"},
                    )
                    with urlrequest.urlopen(req, timeout=self.config.timeout_sec) as resp:
                        payload = json.loads(resp.read().decode("utf-8"))
                choices = payload.get("choices") or []
                msg0 = ((choices[0] or {}).get("message") or {}) if choices else {}
                text = str(msg0.get("content") or msg0.get("reasoning_content") or "").strip()
                wb_metrics = extract_whitebox_logprob_metrics(choices)
                if wb_metrics is not None:
                    stem_decision = dict(stem_decision or {})
                    stem_decision["whitebox_logprobs"] = wb_metrics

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
        base_url = (
            self.config.base_url
            or os.environ.get("ABLATION_LLM_BASE_URL")
            or os.environ.get("OPENAI_BASE_URL")
            or "https://api.openai.com/v1"
        ).rstrip("/")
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
            if self.config.base_url:
                kwargs["base_url"] = self.config.base_url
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
    "extract_whitebox_logprob_metrics",
    "ProviderResult",
    "VALID_MODES",
    "execute_provider",
    "resolve_provider_config",
]

# --- WHITEBOX_CONTROL_V31 ---
from typing import Any
import io as _v31_io
import json as _v31_json
import threading as _v31_threading
import urllib.request as _v31_urllib_request
from .whitebox_control import evaluate_whitebox_gate as _v31_evaluate_whitebox_gate

_V31_TLS = _v31_threading.local()


class _V31BufferedHTTPResponse:
    """Replayable wrapper preserving HTTPResponse methods after logprobs inspection."""

    def __init__(self, raw_bytes: bytes, headers: Any, status: int, url: str) -> None:
        self._raw = raw_bytes
        self._buf = _v31_io.BytesIO(raw_bytes)
        self.headers = headers
        self.status = status
        self.code = status
        self.url = url

    def read(self, amt: int | None = None) -> bytes:
        return self._buf.read() if amt is None else self._buf.read(amt)

    def info(self) -> Any:
        return self.headers

    def getcode(self) -> int:
        return self.status

    def geturl(self) -> str:
        return self.url

    def __enter__(self) -> "_V31BufferedHTTPResponse":
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> bool:
        return False


def _v31_is_local_8088(url: str) -> bool:
    return (
        ("127.0.0.1:8088" in url or "localhost:8088" in url)
        and "/chat/completions" in url
    )


if "AgentProvider" in globals() and not getattr(AgentProvider, "_v31_whitebox_wired", False):
    _v31_orig_provider_run = AgentProvider.run

    def _v31_provider_run(self: Any, prompt: str, *args: Any, **kwargs: Any) -> Any:
        _V31_TLS.last_logprobs_content = None
        current_urlopen = _v31_urllib_request.urlopen
        is_real_socket = getattr(current_urlopen, "__module__", "") == "urllib.request"

        def _v31_intercept_urlopen(req: Any, *u_args: Any, **u_kwargs: Any) -> Any:
            url = req.full_url if hasattr(req, "full_url") else str(req)
            if _v31_is_local_8088(url) and hasattr(req, "data") and req.data:
                try:
                    body = _v31_json.loads(req.data.decode("utf-8"))
                    if isinstance(body, dict) and not body.get("stream", False):
                        body.setdefault("logprobs", True)
                        body.setdefault("top_logprobs", 16)
                        body.setdefault("max_tokens", 256)
                        body.setdefault("chat_template_kwargs", {"enable_thinking": False})
                        encoded = _v31_json.dumps(body).encode("utf-8")
                        req.data = encoded
                        if hasattr(req, "remove_header"):
                            req.remove_header("Content-length")
                            req.remove_header("Content-Length")
                        if hasattr(req, "add_unredirected_header"):
                            req.add_unredirected_header("Content-Length", str(len(encoded)))
                except (ValueError, UnicodeDecodeError):
                    pass

                if is_real_socket:
                    if "timeout" in u_kwargs and u_kwargs["timeout"] is not None:
                        u_kwargs["timeout"] = max(float(u_kwargs["timeout"]), 120.0)
                    elif len(u_args) >= 2 and isinstance(u_args[1], (int, float)):
                        u_args_list = list(u_args)
                        u_args_list[1] = max(float(u_args_list[1]), 120.0)
                        u_args = tuple(u_args_list)
                    elif len(u_args) == 1 and isinstance(u_args[0], (int, float)):
                        u_args = (max(float(u_args[0]), 120.0),)

            resp = current_urlopen(req, *u_args, **u_kwargs)
            if _v31_is_local_8088(url) and hasattr(resp, "read"):
                raw = resp.read()
                patched_raw = raw
                try:
                    parsed = _v31_json.loads(raw.decode("utf-8"))
                    choices = parsed.get("choices") if isinstance(parsed, dict) else None
                    if isinstance(choices, list) and choices:
                        ch0 = choices[0]
                        msg = ch0.get("message") if isinstance(ch0, dict) else None
                        if isinstance(msg, dict) and not msg.get("content") and msg.get("reasoning_content"):
                            msg["content"] = msg["reasoning_content"]
                            patched_raw = _v31_json.dumps(parsed).encode("utf-8")
                        lp = ch0.get("logprobs") if isinstance(ch0, dict) else None
                        if isinstance(lp, dict) and isinstance(lp.get("content"), list):
                            _V31_TLS.last_logprobs_content = lp["content"]
                except (ValueError, UnicodeDecodeError, AttributeError):
                    pass
                return _V31BufferedHTTPResponse(
                    patched_raw,
                    getattr(resp, "headers", {}),
                    getattr(resp, "status", getattr(resp, "code", 200)),
                    url,
                )
            return resp

        _v31_urllib_request.urlopen = _v31_intercept_urlopen  # type: ignore[assignment]
        try:
            res = _v31_orig_provider_run(self, prompt, *args, **kwargs)
        finally:
            _v31_urllib_request.urlopen = current_urlopen  # type: ignore[assignment]

        lp_steps = getattr(_V31_TLS, "last_logprobs_content", None)
        if lp_steps and hasattr(res, "stem_decision"):
            verdict = _v31_evaluate_whitebox_gate(lp_steps)
            stem = dict(getattr(res, "stem_decision", None) or {})
            wb = dict(stem.get("whitebox_logprobs") or {})
            wb["exact_gate_v31"] = verdict.to_dict()
            stem["whitebox_logprobs"] = wb
            stem["whitebox_control_gate"] = verdict.to_dict()
            try:
                res.stem_decision = stem
            except AttributeError:
                object.__setattr__(res, "stem_decision", stem)
        return res

    AgentProvider.run = _v31_provider_run  # type: ignore[method-assign]
    AgentProvider._v31_whitebox_wired = True  # type: ignore[attr-defined]
