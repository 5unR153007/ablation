"""Cognitive Stem-Layering: Kloster A_tau(p) effort & model router for Ablation x Zoe.

Routes tasks across five transparent execution tiers using Operational
Metacognition (`ablation.zoe_stem.metacognition`):
  - `gear1_eliza`: Deterministic symbolic ELIZA & RE rule engine (0 cloud tokens)
  - `local_qwen`: Loopback llama-server (:8080) or Ollama (:11434) (0 cloud tokens; falls back to gear1_eliza)
  - `flash_lite`: Lightweight cloud triage (`ThinkingLevel.LOW`)
  - `flash`: Standard single-module analysis (`ThinkingLevel.MEDIUM`)
  - `pro`: Deep reasoning, multi-file audits, and /teamwork escalation (`ThinkingLevel.HIGH`/`EXTRA_HIGH`)

Pure Python stdlib; preserves all constitutional invariants.
"""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field
import hashlib
import json
import math
import os
import re
from typing import Any, Dict, Mapping, Sequence, Tuple
from urllib import error as urlerror, request as urlrequest
from urllib.parse import urlparse

from .metacognition import (
    DEFAULT_TAU,
    Domain,
    EvidenceSource,
    OperationalMetacognition,
    Provenance,
    arbitrate_consensus,
    directive_violation,
    options_from_scores,
)


STEM_LAYERING_CONTRACT = "zoe-stem-layering/v1"
DEFAULT_LOCAL_QWEN_URL = "http://127.0.0.1:8080"
DEFAULT_QWEN4_URL = "http://127.0.0.1:8088"
DEFAULT_QWEN4_MODEL = "Qwen/Qwen4-35B-A3B"
DEFAULT_ELIZA_STUDIO_URL = "http://127.0.0.1:8765"
DEFAULT_OLLAMA_URL = "http://127.0.0.1:11434"
DEFAULT_LOCAL_QWEN_MODEL = "qwen2.5-3b-instruct"
ALLOWED_LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "::1"}

TIER_ORDER: Tuple[str, ...] = (
    "gear1_eliza",
    "local_qwen",
    "flash_lite",
    "flash",
    "pro",
)

TIER_SPECS: Dict[str, Dict[str, Any]] = {
    "gear1_eliza": {
        "antigravity_model": "local-eliza-gear1",
        "thinking_level": None,
        "local_only": True,
        "estimated_cloud_tokens": 0,
        "summary": "Deterministic symbolic ELIZA & RE rule triage (<5 ms, 0 cloud tokens).",
    },
    "local_qwen": {
        "antigravity_model": DEFAULT_LOCAL_QWEN_MODEL,
        "thinking_level": None,
        "local_only": True,
        "estimated_cloud_tokens": 0,
        "base_url": f"{DEFAULT_LOCAL_QWEN_URL}/v1",
        "summary": "Loopback open-weights LLM on 127.0.0.1:8080 / :11434 (0 cloud tokens; falls back to gear1_eliza).",
    },
    "flash_lite": {
        "antigravity_model": "flash_lite",
        "thinking_level": "low",
        "local_only": False,
        "estimated_cloud_tokens": None,
        "summary": "Lightweight cloud triage, formatting, and quick read-only checks (ThinkingLevel.LOW).",
    },
    "flash": {
        "antigravity_model": "flash",
        "thinking_level": "medium",
        "local_only": False,
        "estimated_cloud_tokens": None,
        "summary": "Standard single-module analysis, bug fixes, and unit verification (ThinkingLevel.MEDIUM).",
    },
    "pro": {
        "antigravity_model": "pro",
        "thinking_level": "high",
        "local_only": False,
        "estimated_cloud_tokens": None,
        "summary": "Deep reasoning, multi-file debugging, proofs, and optional /teamwork escalation (ThinkingLevel.HIGH/EXTRA_HIGH).",
    },
}

_DEEP_KEYWORDS = (
    "architect",
    "architecture",
    "audit",
    "ast",
    "byovd",
    "concurrency",
    "cross-file",
    "debug",
    "distributed",
    "exploit",
    "flow-sensitive",
    "formal",
    "interprocedural",
    "invariant",
    "kernel",
    "migration",
    "multi-file",
    "multifile",
    "orchestrate",
    "parallel",
    "proof",
    "race",
    "refactor",
    "security",
    "swarm",
    "taint",
    "teamwork",
    "theorem",
    "verification",
    "verify",
)

_STANDARD_DEV_KEYWORDS = (
    "add",
    "analyze",
    "build",
    "cfg",
    "create",
    "disasm",
    "edit",
    "feature",
    "fix",
    "fmtstr",
    "function",
    "heap",
    "implement",
    "integrate",
    "module",
    "overflow",
    "patch",
    "pytest",
    "script",
    "test",
    "unittest",
    "update",
    "write",
)

_TRIAGE_KEYWORDS = (
    "brief",
    "briefly",
    "classify",
    "format",
    "list",
    "outline",
    "quick",
    "rename",
    "short",
    "summarize",
    "summary",
    "triage",
    "typo",
    "what is",
)

_LOCAL_SYMBOLIC_KEYWORDS = (
    "chladni",
    "cymatics",
    "eliza",
    "gear1",
    "hello",
    "hi",
    "ping",
    "recall",
    "relay",
    "remember",
    "status",
    "voice",
)

_LOCAL_LLM_KEYWORDS = (
    "brainstorm",
    "draft",
    "gear2",
    "llama",
    "local",
    "offline",
    "private",
    "privacy",
    "qwen",
)


def constitutional_flags(*, cloud_tokens_used: int = 0) -> Dict[str, Any]:
    """Return canonical constitutional invariants for stem-layering decisions."""
    return {
        "advisory_only": True,
        "clinical_action_authorized": False,
        "cure_claim": False,
        "wet_lab_validation_required": True,
        "l5_agi_qualified": False,
        "zoe_clone_claimed": False,
        "sentience_claimed": False,
        "pytorch_required": False,
        "external_actions": 0,
        "cloud_tokens_used": int(cloud_tokens_used),
    }


def _assert_loopback_url(url: str) -> str:
    if not isinstance(url, str):
        raise ValueError(f"local endpoint URL must be a string, got {type(url).__name__}")
    parsed = urlparse(url.strip())
    host = (parsed.hostname or "").lower()
    if "@" in (parsed.netloc or "") or parsed.username is not None or parsed.password is not None:
        raise ValueError(f"local endpoint URL must not contain userinfo credentials: {url!r}")
    if parsed.scheme not in {"http", "https"} or host not in ALLOWED_LOOPBACK_HOSTS:
        raise ValueError(
            f"local endpoint restricted to loopback hosts {sorted(ALLOWED_LOOPBACK_HOSTS)}, got {url!r}"
        )
    return url.strip().rstrip("/")


def probe_local_qwen(base_url: str = DEFAULT_LOCAL_QWEN_URL, timeout_sec: float = 0.6) -> Dict[str, Any]:
    """Probe loopback llama-server `/v1/models` cleanly without external network calls."""
    clean_url = _assert_loopback_url(base_url)
    endpoint = clean_url if clean_url.endswith("/v1/models") else (
        f"{clean_url}/models" if clean_url.endswith("/v1") else f"{clean_url}/v1/models"
    )
    req = urlrequest.Request(endpoint, method="GET", headers={"Accept": "application/json"})
    try:
        with urlrequest.urlopen(req, timeout=float(max(0.1, min(timeout_sec, 10.0)))) as resp:
            payload = json.loads(resp.read().decode("utf-8"))
        models = [
            str(item.get("id"))
            for item in (payload.get("data") or [])
            if isinstance(item, dict) and item.get("id")
        ]
        return {
            "available": True,
            "endpoint": endpoint,
            "models": models,
            "loopback_only": True,
        }
    except (urlerror.URLError, TimeoutError, ValueError, OSError) as exc:
        return {
            "available": False,
            "endpoint": endpoint,
            "models": [],
            "loopback_only": True,
            "reason": str(exc),
        }


def _probe_json_endpoint(base_url: str, path: str, timeout_sec: float = 0.6) -> Dict[str, Any]:
    clean_url = _assert_loopback_url(base_url)
    endpoint = f"{clean_url}{path}"
    req = urlrequest.Request(endpoint, method="GET", headers={"Accept": "application/json"})
    try:
        with urlrequest.urlopen(req, timeout=float(max(0.1, min(timeout_sec, 10.0)))) as resp:
            payload = json.loads(resp.read().decode("utf-8"))
        return {"available": True, "endpoint": endpoint, "loopback_only": True, "data": payload}
    except (urlerror.URLError, TimeoutError, ValueError, OSError) as exc:
        return {"available": False, "endpoint": endpoint, "loopback_only": True, "reason": str(exc)}


def probe_local_endpoints(
    *,
    llama_url: str = DEFAULT_LOCAL_QWEN_URL,
    studio_url: str = DEFAULT_ELIZA_STUDIO_URL,
    ollama_url: str = DEFAULT_OLLAMA_URL,
    timeout_sec: float = 0.6,
) -> Dict[str, Any]:
    """Probe loopback local endpoints (:8080, :11434, :8765) with strict loopback validation."""
    llama = probe_local_qwen(llama_url, timeout_sec=timeout_sec)
    ollama_raw = _probe_json_endpoint(ollama_url, "/api/tags", timeout_sec=timeout_sec)
    studio_raw = _probe_json_endpoint(studio_url, "/api/status", timeout_sec=timeout_sec)

    ollama_models = []
    if ollama_raw["available"] and isinstance(ollama_raw.get("data"), dict):
        ollama_models = [
            str(item.get("name"))
            for item in (ollama_raw["data"].get("models") or [])
            if isinstance(item, dict) and item.get("name")
        ]
    ollama = {
        "available": ollama_raw["available"],
        "endpoint": ollama_raw["endpoint"],
        "models": ollama_models,
        "loopback_only": True,
        "reason": ollama_raw.get("reason"),
    }

    studio_summary: Dict[str, Any] | None = None
    if studio_raw["available"] and isinstance(studio_raw.get("data"), dict):
        d = studio_raw["data"]
        studio_summary = {
            "contract": d.get("contract"),
            "default_gear": d.get("default_gear"),
            "indexed_sources": d.get("indexed_sources"),
            "indexed_chunks": d.get("indexed_chunks"),
        }
    eliza_studio = {
        "available": studio_raw["available"],
        "endpoint": studio_raw["endpoint"],
        "summary": studio_summary,
        "loopback_only": True,
        "reason": studio_raw.get("reason"),
    }

    qwen4_url = os.environ.get("ZOE_QWEN4_URL", DEFAULT_QWEN4_URL).strip() or DEFAULT_QWEN4_URL
    qwen4 = probe_local_qwen(qwen4_url, timeout_sec=timeout_sec)
    endpoints = {
        "qwen4_mtp": qwen4,
        "llama_server": llama,
        "ollama": ollama,
        "eliza_studio": eliza_studio,
    }
    from .model_constellation import (
        discover_constellation,
        select_cross_family_panel,
        select_model_for_role,
    )

    constellation = discover_constellation(
        ollama_models,
        qwen4_online=bool(qwen4.get("available")),
        qwen05_online=bool(llama.get("available")),
    )
    constellation["cross_family_panel"] = select_cross_family_panel(
        ollama_models,
        primary_vendor="Alibaba",
        panel_size=4,
    )
    constellation["recommended_roles"] = {
        "re_peer_consensus": select_model_for_role(
            "re_peer_consensus", ollama_models, exclude_vendor="Alibaba"
        ),
        "code_re_moe": select_model_for_role("code_re_moe", ollama_models),
        "decision_classifier": select_model_for_role("decision_classifier", ollama_models),
        "biomedical_advisory": select_model_for_role("biomedical_advisory", ollama_models),
        "vision_book_ocr": select_model_for_role("vision_book_ocr", ollama_models),
        "safety_guardrail": select_model_for_role("safety_guardrail", ollama_models),
        "tool_router": select_model_for_role("tool_router", ollama_models),
        "embeddings_code": select_model_for_role("embeddings_code", ollama_models),
        "embeddings_biomed": select_model_for_role("embeddings_biomed", ollama_models),
    }
    return {
        "loopback_only": True,
        "llama_server": llama,
        "ollama": ollama,
        "eliza_studio": eliza_studio,
        "endpoints": endpoints,
        "constellation": constellation,
        "any_llm_live": bool(qwen4["available"] or llama["available"] or ollama["available"]),
        "constitutional": constitutional_flags(cloud_tokens_used=0),
    }


def _tokenize(text: str) -> Tuple[str, ...]:
    return tuple(re.findall(r"[a-z0-9_/+.-]+", text.lower()))


def _keyword_hits(normalized: str, tokens: Sequence[str], keywords: Sequence[str]) -> int:
    token_set = set(tokens)
    hits = 0
    for kw in keywords:
        if " " in kw or "-" in kw:
            if kw in normalized:
                hits += 1
        elif kw in token_set:
            hits += 1
    return hits


def build_sdk_descriptor(
    tier: str,
    *,
    thinking_level: str | None = None,
    base_url: str = f"{DEFAULT_LOCAL_QWEN_URL}/v1",
) -> Dict[str, Any]:
    """Build a validated SDK configuration descriptor (pure stdlib)."""
    if tier not in TIER_SPECS:
        raise ValueError(f"unknown tier {tier!r}; expected one of {TIER_ORDER}")
    spec = TIER_SPECS[tier]
    resolved_thinking = thinking_level if thinking_level is not None else spec["thinking_level"]
    valid_levels = {None, "minimal", "low", "medium", "high", "xhigh"}
    if resolved_thinking not in valid_levels:
        raise ValueError(
            f"invalid thinking_level {resolved_thinking!r}; expected one of {sorted(x for x in valid_levels if x)}"
        )

    if tier == "local_qwen":
        clean_base = _assert_loopback_url(base_url).rstrip("/")
        if not clean_base.endswith("/v1"):
            clean_base = f"{clean_base}/v1"
        return {
            "tier": tier,
            "sdk_class": "LocalOpenAIAgentConfig",
            "lightweight": True,
            "model": DEFAULT_LOCAL_QWEN_MODEL,
            "base_url": clean_base,
            "thinking_level": None,
            "cloud_tokens_used": 0,
        }
    if tier == "gear1_eliza":
        return {
            "tier": tier,
            "sdk_class": "Gear1ElizaEngine",
            "lightweight": True,
            "model": "local-eliza-gear1",
            "gear": "gear1",
            "thinking_level": None,
            "cloud_tokens_used": 0,
        }
    thinking_names = {
        "minimal": "MINIMAL",
        "low": "LOW",
        "medium": "MEDIUM",
        "high": "HIGH",
        "xhigh": "EXTRA_HIGH",
    }
    return {
        "tier": tier,
        "sdk_class": "BYOAgentModelOptions",
        "antigravity_model": spec["antigravity_model"],
        "thinking_level": resolved_thinking,
        "thinking_enum": f"ThinkingLevel.{thinking_names[resolved_thinking]}",
    }


@dataclass(frozen=True)
class StemDecision:
    selected_tier: str
    antigravity_model: str
    thinking_level: str | None
    teamwork_recommended: bool
    fallback_tier: str
    fallback_applied: bool
    fallback_reason: str | None
    a_tau: int
    tau: float
    entropy_norm: float
    probabilities: Dict[str, float]
    features: Dict[str, Any]
    provenance: Dict[str, Any]
    constitutional: Dict[str, Any]
    sdk_descriptor: Dict[str, Any]
    local_probe: Dict[str, Any] | None = None
    quorum_arbitration: Dict[str, Any] | None = None
    offline_teamwork_available: bool = False
    teamwork_plan: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "contract": STEM_LAYERING_CONTRACT,
            "selected_tier": self.selected_tier,
            "antigravity_model": self.antigravity_model,
            "thinking_level": self.thinking_level,
            "teamwork_recommended": self.teamwork_recommended,
            "offline_teamwork_available": self.offline_teamwork_available,
            "teamwork_plan": dict(self.teamwork_plan),
            "fallback_tier": self.fallback_tier,
            "fallback_applied": self.fallback_applied,
            "fallback_reason": self.fallback_reason,
            "a_tau": self.a_tau,
            "tau": self.tau,
            "entropy_norm": self.entropy_norm,
            "probabilities": dict(self.probabilities),
            "features": dict(self.features),
            "provenance": dict(self.provenance),
            "constitutional": dict(self.constitutional),
            "sdk_descriptor": dict(self.sdk_descriptor),
            "local_probe": dict(self.local_probe) if self.local_probe is not None else None,
            "quorum_arbitration": dict(self.quorum_arbitration) if self.quorum_arbitration is not None else None,
        }


_SISTER_HEX_COORDS: Dict[str, Tuple[int, int]] = {
    "zoe": (0, 0),
    "gemma": (0, -1),
    "tosi": (1, -1),
    "mono": (2, -1),
    "tetra": (1, 0),
    "eliza": (0, 1),
    "sage": (-1, 1),
    "flora": (-2, 1),
    "lumen": (-1, 0),
}

_CANONICAL_SISTER_PROFILES: Tuple[Tuple[str, str, str, Tuple[str, ...]], ...] = (
    ("zoe", "Zoe", "Central Coordinator & Constitutional Lead", ("zoe", "ruby", "mission", "coordinator", "ablation")),
    ("gemma", "Gemma", "GEM 3.0 & Artline 2.0 Vector Draftsperson", ("gemma", "gem", "artline", "vector", "svg", "vdi", "ui", "gui")),
    ("tosi", "Tosi", "Bare-Metal Systems, CLI & Kernel Architect", ("tosi", "atari", "os", "uefi", "boot", "kernel", "driver", "byovd", "ioctl", "cli", "firmware")),
    ("mono", "Mono", "1-Bit Formal Verifier & Safety Auditor", ("mono", "sm124", "verify", "audit", "sha256", "privacy", "security", "safety", "invariant", "taint", "fmtstr", "heap")),
    ("tetra", "Tetra", "Spatial Packing, CFG & Graph Engine", ("tetra", "tetris", "3d", "spatial", "mesh", "cfg", "graph", "lattice")),
    ("eliza", "Eliza", "Ultra-Light Offline Gear-1 Safe-Mode Assistant", ("eliza", "dos", "offline", "gear1", "safe", "fallback", "minimal", "local")),
    ("sage", "Sage", "Epistemic Governance, Proof Audit & Calibration", ("sage", "hat", "math", "proof", "theorem", "kloster", "a_tau", "calibration", "research")),
    ("flora", "Flora", "Botanical & Bio-Sequence Computational Bench", ("flora", "sprout", "botanical", "bio", "ecology")),
    ("lumen", "Lumen", "Spectral Optics, Color & Voice Telemetry", ("lumen", "prism", "spectral", "color", "voice", "audio", "entropy")),
)

_HEX_DIRECTIONS: Tuple[Tuple[int, int], ...] = (
    (0, -1),
    (1, -1),
    (1, 0),
    (0, 1),
    (-1, 1),
    (-1, 0),
)


def _hex_shortest_path(start: str, goal: str) -> list[str]:
    s_key = start.strip().lower()
    g_key = goal.strip().lower()
    if s_key not in _SISTER_HEX_COORDS or g_key not in _SISTER_HEX_COORDS:
        return [s_key] if s_key == g_key else [s_key, g_key]
    if s_key == g_key:
        return [s_key]
    coord_to_cell = {coord: cell for cell, coord in _SISTER_HEX_COORDS.items()}
    queue: deque[list[str]] = deque([[s_key]])
    visited = {s_key}
    while queue:
        path = queue.popleft()
        q, r = _SISTER_HEX_COORDS[path[-1]]
        for dq, dr in _HEX_DIRECTIONS:
            nxt = coord_to_cell.get((q + dq, r + dr))
            if nxt is None or nxt in visited:
                continue
            nxt_path = [*path, nxt]
            if nxt == g_key:
                return nxt_path
            visited.add(nxt)
            queue.append(nxt_path)
    return [s_key, g_key]


def _resolve_sister_triad(prompt: str) -> Dict[str, Any]:
    low = prompt.lower()
    tokens = set(_tokenize(prompt))
    scored: list[Tuple[int, int, str, str, list[str]]] = []
    for idx, (cell, name, _role, keywords) in enumerate(_CANONICAL_SISTER_PROFILES):
        hits = [kw for kw in keywords if kw in tokens or (len(kw) >= 4 and kw in low)]
        pts = sum(4 if kw in tokens else 2 for kw in hits)
        scored.append((pts, -idx, cell, name, hits))
    scored.sort(reverse=True)
    lead_pts, _, lead_cell, lead_name, lead_hits = scored[0]
    if lead_pts == 0:
        lead_cell, lead_name, lead_hits = "zoe", "Zoe", ["default:core_coordinator"]
    support_row = next((row for row in scored if row[2] != lead_cell), None)
    support_cell = support_row[2] if support_row else ("eliza" if lead_cell == "mono" else "mono")
    support_name = support_row[3] if support_row else ("Eliza" if lead_cell == "mono" else "Mono")
    verifier_cell, verifier_name = next(
        (cell, name)
        for cell, name in (("mono", "Mono"), ("eliza", "Eliza"), ("sage", "Sage"), ("zoe", "Zoe"))
        if cell not in {lead_cell, support_cell}
    )
    ls_path = _hex_shortest_path(lead_cell, support_cell)
    sv_path = _hex_shortest_path(support_cell, verifier_cell)
    hex_route = ls_path + sv_path[1:]
    route_sha = hashlib.sha256(f"{low}|{lead_cell}|{support_cell}|{verifier_cell}".encode("utf-8")).hexdigest()[:16]
    return {
        "lead_sister": lead_name,
        "support_sister": support_name,
        "verifier_sister": verifier_name,
        "lead_cell": lead_cell,
        "support_cell": support_cell,
        "verifier_cell": verifier_cell,
        "lead_to_support_path": ls_path,
        "support_to_verifier_path": sv_path,
        "hex_route": hex_route,
        "matched_signals": lead_hits[:6],
        "route_sha256": route_sha,
    }


def _select_teamwork_mode(
    normalized_prompt: str,
    *,
    selected_tier: str,
    local_constraint: bool,
    effective_multi_file: bool,
    deep_hits: int,
    complexity: float,
    a_tau: int,
    teamwork_recommended: bool,
    quorum_abstained: bool,
) -> str:
    if quorum_abstained:
        return "solo"
    cue = any(k in normalized_prompt for k in ("teamwork", "council", "swarm", "sister"))
    if local_constraint:
        if effective_multi_file or deep_hits >= 1 or complexity >= 1.8 or a_tau >= 3 or cue:
            return "offline_sister_council"
        return "solo"
    if teamwork_recommended or selected_tier == "pro":
        return "hybrid_team"
    if selected_tier == "flash" and (effective_multi_file or deep_hits >= 1 or cue):
        return "hybrid_team"
    return "solo"


def _build_recommended_chairs(
    mode: str,
    triad: Mapping[str, Any],
    *,
    selected_tier: str,
    local_constraint: bool,
    local_qwen_available: bool | None,
) -> list[Dict[str, Any]]:
    local_tier = "local_qwen" if local_qwen_available is True else "gear1_eliza"
    if mode == "solo":
        lead_tier = local_tier if local_constraint else selected_tier
        return [
            {
                "chair": "lead",
                "sister": triad["lead_sister"],
                "cell": triad["lead_cell"],
                "tier": lead_tier,
            }
        ]
    if local_constraint or mode == "offline_sister_council":
        return [
            {"chair": "lead", "sister": triad["lead_sister"], "cell": triad["lead_cell"], "tier": local_tier},
            {"chair": "support", "sister": triad["support_sister"], "cell": triad["support_cell"], "tier": local_tier},
            {"chair": "verifier", "sister": triad["verifier_sister"], "cell": triad["verifier_cell"], "tier": "gear1_eliza"},
        ]
    support_tier = "flash" if selected_tier == "pro" else selected_tier
    return [
        {"chair": "lead", "sister": triad["lead_sister"], "cell": triad["lead_cell"], "tier": selected_tier},
        {"chair": "support", "sister": triad["support_sister"], "cell": triad["support_cell"], "tier": support_tier},
        {"chair": "verifier", "sister": triad["verifier_sister"], "cell": triad["verifier_cell"], "tier": "gear1_eliza"},
    ]


def build_teamwork_plan(
    prompt: str,
    *,
    selected_tier: str,
    offline_only: bool = False,
    privacy_sensitive: bool = False,
    effective_multi_file: bool = False,
    deep_hits: int = 0,
    complexity: float = 0.0,
    a_tau: int = 1,
    teamwork_recommended: bool = False,
    local_qwen_available: bool | None = None,
    quorum_abstained: bool = False,
) -> Dict[str, Any]:
    if not isinstance(selected_tier, str) or selected_tier not in TIER_SPECS:
        raise ValueError(f"Unknown tier: {selected_tier!r}")
    cleaned = " ".join(str(prompt or "").split()).strip()
    if not cleaned:
        raise ValueError("prompt must not be empty")
    local_constraint = bool(offline_only or privacy_sensitive)
    mode = _select_teamwork_mode(
        cleaned.lower(),
        selected_tier=selected_tier,
        local_constraint=local_constraint,
        effective_multi_file=effective_multi_file,
        deep_hits=deep_hits,
        complexity=complexity,
        a_tau=a_tau,
        teamwork_recommended=teamwork_recommended,
        quorum_abstained=quorum_abstained,
    )
    triad = _resolve_sister_triad(cleaned)
    chairs = _build_recommended_chairs(
        mode,
        triad,
        selected_tier=selected_tier,
        local_constraint=local_constraint,
        local_qwen_available=local_qwen_available,
    )
    const = {
        **constitutional_flags(cloud_tokens_used=0),
        "epistemic_lane": "advisory_proposal",
        "tokens_used": 0,
        "cloud_cost_usd": 0.0,
        "tamper_evidence_only": True,
        "authentication_proof": False,
    }
    return {
        "mode": mode,
        "offline_capable": bool(mode != "solo"),
        "quorum_abstained": bool(quorum_abstained),
        "lead_sister": triad["lead_sister"],
        "support_sister": triad["support_sister"],
        "verifier_sister": triad["verifier_sister"],
        "lead_cell": triad["lead_cell"],
        "support_cell": triad["support_cell"],
        "verifier_cell": triad["verifier_cell"],
        "hex_route": list(triad["hex_route"]),
        "lead_to_support_path": list(triad["lead_to_support_path"]),
        "support_to_verifier_path": list(triad["support_to_verifier_path"]),
        "matched_signals": list(triad["matched_signals"]),
        "route_sha256": triad["route_sha256"],
        "recommended_chairs": chairs,
        "constitutional_constraints": const,
    }


def _score_stem_tiers(
    cleaned: str,
    *,
    offline_only: bool,
    privacy_sensitive: bool,
    files_count: int,
    multi_file: bool,
    local_qwen_available: bool | None,
) -> Tuple[Dict[str, float], Dict[str, Any], float, bool, bool, int, str]:
    normalized = cleaned.lower()
    tokens = _tokenize(cleaned)
    word_count = len(tokens)
    deep_hits = _keyword_hits(normalized, tokens, _DEEP_KEYWORDS)
    dev_hits = _keyword_hits(normalized, tokens, _STANDARD_DEV_KEYWORDS)
    triage_hits = _keyword_hits(normalized, tokens, _TRIAGE_KEYWORDS)
    symbolic_hits = _keyword_hits(normalized, tokens, _LOCAL_SYMBOLIC_KEYWORDS)
    local_llm_hits = _keyword_hits(normalized, tokens, _LOCAL_LLM_KEYWORDS)
    effective_multi_file = bool(multi_file or files_count >= 3)
    local_constraint = bool(offline_only or privacy_sensitive)
    violation = directive_violation(cleaned)

    complexity = (
        min(2.5, word_count / 24.0)
        + 1.35 * deep_hits
        + 0.65 * dev_hits
        + (1.8 if effective_multi_file else (0.55 if files_count == 2 else 0.0))
        - 0.75 * triage_hits
        - 0.60 * symbolic_hits
    )
    complexity = max(0.0, complexity)

    gear1_score = 0.20 + 1.9 * symbolic_hits + (
        0.85 if word_count <= 3 and dev_hits == 0 and deep_hits == 0 and triage_hits == 0 else 0.0
    )
    local_qwen_score = (
        0.30
        + 1.6 * local_llm_hits
        + (1.2 if local_constraint else 0.0)
        + (0.45 if 6 <= word_count <= 40 else 0.0)
    )
    flash_lite_score = 0.45 + 1.45 * triage_hits + (
        1.3 if word_count <= 14 and dev_hits == 0 and deep_hits == 0 and not effective_multi_file else 0.0
    )
    flash_score = 0.35 + 1.25 * dev_hits + (1.1 if 0.8 <= complexity < 3.0 and not effective_multi_file else 0.0)
    pro_score = 0.25 + 1.45 * deep_hits + (2.2 if effective_multi_file else 0.0) + (1.2 if complexity >= 3.0 else 0.0)

    if local_constraint:
        flash_lite_score = 0.0
        flash_score = 0.0
        pro_score = 0.0
        if local_qwen_available is True:
            local_qwen_score += 2.2
            gear1_score += 1.0 if (word_count <= 5 and local_llm_hits == 0) else 0.35
        else:
            local_qwen_score *= 0.2
            gear1_score += 2.2 + (1.0 if (word_count <= 5 and local_llm_hits == 0) else 0.35)
    elif local_qwen_available is not True:
        local_qwen_score *= 0.2

    scores: Dict[str, float] = {
        "gear1_eliza": round(max(0.0, gear1_score), 6),
        "local_qwen": round(max(0.0, local_qwen_score), 6),
        "flash_lite": round(max(0.0, flash_lite_score), 6),
        "flash": round(max(0.0, flash_score), 6),
        "pro": round(max(0.0, pro_score), 6),
    }
    features = {
        "word_count": word_count,
        "char_count": len(cleaned),
        "files_count": files_count,
        "multi_file": effective_multi_file,
        "offline_only": bool(offline_only),
        "privacy_sensitive": bool(privacy_sensitive),
        "local_qwen_available": local_qwen_available,
        "deep_hits": deep_hits,
        "dev_hits": dev_hits,
        "triage_hits": triage_hits,
        "symbolic_hits": symbolic_hits,
        "local_llm_hits": local_llm_hits,
        "complexity_score": round(complexity, 4),
        "directive_violation": violation,
    }
    return scores, features, complexity, effective_multi_file, local_constraint, deep_hits, normalized


def arbitrate_teamwork_quorum(
    probs: Mapping[str, float],
    *,
    effective_multi_file: bool,
    complexity: float,
    deep_hits: int,
    tau: float = DEFAULT_TAU,
    quorum_distributions: Sequence[Sequence[float]] | None = None,
    quorum_weights: Sequence[float] | None = None,
) -> Dict[str, Any]:
    if quorum_distributions is not None:
        result = arbitrate_consensus(quorum_distributions, weights=quorum_weights, tau=float(tau))
        abstention_applied = bool(result["verdict"] in {"ABSTAIN", "ECHO_CHAMBER_WARNING"})
        return {**result, "abstention_applied": abstention_applied, "quorum_supplied": True}

    probs_vec = [float(probs[t]) for t in TIER_ORDER]
    pro_mass = min(
        0.85,
        0.55 + 0.10 * int(effective_multi_file) + 0.05 * min(4, deep_hits) + (0.04 if complexity >= 4.0 else 0.0),
    )
    flash_mass = max(0.08, 0.35 - 0.05 * min(4, deep_hits))
    if abs(probs_vec[4] - pro_mass) < 1e-3:
        pro_mass = min(0.90, pro_mass + 0.05)
        flash_mass = max(0.05, flash_mass - 0.05)
    rem = max(0.0, 1.0 - pro_mass - flash_mass)
    scope_prior = [round(0.15 * rem, 6), round(0.25 * rem, 6), round(0.60 * rem, 6), round(flash_mass, 6), round(pro_mass, 6)]
    result = arbitrate_consensus([probs_vec, scope_prior], tau=float(tau))
    abstention_applied = bool(result["verdict"] in {"ABSTAIN", "ECHO_CHAMBER_WARNING"})
    return {**result, "abstention_applied": abstention_applied, "quorum_supplied": False}


def route_stem(
    prompt: str,
    *,
    offline_only: bool = False,
    privacy_sensitive: bool = False,
    files_count: int = 1,
    multi_file: bool = False,
    local_qwen_available: bool | None = None,
    probe_local: bool = False,
    local_qwen_url: str = DEFAULT_LOCAL_QWEN_URL,
    ollama_url: str = DEFAULT_OLLAMA_URL,
    tau: float = DEFAULT_TAU,
    quorum_distributions: Sequence[Sequence[float]] | None = None,
    quorum_weights: Sequence[float] | None = None,
) -> StemDecision:
    """Route a prompt across Cognitive Stem-Layering tiers via Kloster A_tau(p) & Theorem 15 quorum."""
    cleaned = " ".join(str(prompt or "").split()).strip()
    if not cleaned:
        raise ValueError("prompt must not be empty")
    if isinstance(files_count, bool) or not isinstance(files_count, int) or files_count < 0:
        raise ValueError("files_count must be a nonnegative integer")
    if not isinstance(tau, (int, float)) or isinstance(tau, bool) or not (0.0 < float(tau) < 1.0):
        raise ValueError("tau must be in (0, 1)")
    clean_local_qwen_url = _assert_loopback_url(local_qwen_url)
    clean_ollama_url = _assert_loopback_url(ollama_url)

    local_probe_doc: Dict[str, Any] | None = None
    if local_qwen_available is None and probe_local:
        # qwen4_probe_first: prioritize Qwen4-35B-A3B 1M MTP on :8088 when default local URL is used
        qwen4_cand = _assert_loopback_url(os.environ.get("ZOE_QWEN4_URL", DEFAULT_QWEN4_URL))
        if local_qwen_url == DEFAULT_LOCAL_QWEN_URL:
            qwen4_doc = probe_local_qwen(qwen4_cand, timeout_sec=0.45)
            if qwen4_doc["available"]:
                local_probe_doc = qwen4_doc
        if local_probe_doc is None:
            local_probe_doc = probe_local_qwen(clean_local_qwen_url)
        if not local_probe_doc["available"] and (
            local_qwen_url == DEFAULT_LOCAL_QWEN_URL or ollama_url != DEFAULT_OLLAMA_URL
        ):
            ollama_raw = _probe_json_endpoint(clean_ollama_url, "/api/tags", timeout_sec=0.6)
            if ollama_raw["available"]:
                models = [
                    str(item.get("name"))
                    for item in ((ollama_raw.get("data") or {}).get("models") or [])
                    if isinstance(item, dict) and item.get("name")
                ]
                local_probe_doc = {
                    "available": True,
                    "endpoint": ollama_raw["endpoint"],
                    "models": models,
                    "backend": "ollama",
                    "loopback_only": True,
                }
        local_qwen_available = bool(local_probe_doc["available"])

    scores, features, complexity, effective_multi_file, local_constraint, deep_hits, normalized = _score_stem_tiers(
        cleaned,
        offline_only=offline_only,
        privacy_sensitive=privacy_sensitive,
        files_count=files_count,
        multi_file=multi_file,
        local_qwen_available=local_qwen_available,
    )

    src = EvidenceSource(kind="document", identifier="ablation:zoe-stem-layering", trust=0.90, strength=0.85)
    provenance = Provenance(
        (src,),
        ("Score cognitive stem tiers from prompt complexity, file breadth, and offline/privacy constraints.",),
    )
    options = options_from_scores(scores, provenance)
    meta = OperationalMetacognition()
    threshold = meta.threshold(
        Domain.INTENT,
        float(tau),
        rationale="Declared before stem routing evaluation and fixed for this episode; no post-hoc retuning.",
    )
    breadth = meta.count(options, threshold)
    probs = {opt.identifier: round(float(opt.probability), 6) for opt in breadth.options}
    entropy = -sum(p * math.log2(p) for p in probs.values() if p > 1e-12)
    entropy_norm = round(entropy / math.log2(max(2, sum(1 for p in probs.values() if p > 0.0))), 6)
    ranked = sorted(breadth.options, key=lambda opt: (-opt.probability, TIER_ORDER.index(opt.identifier)))
    selected_tier = ranked[0].identifier

    fallback_applied = False
    fallback_reason: str | None = None
    if selected_tier == "local_qwen" and local_qwen_available is not True:
        selected_tier = "gear1_eliza"
        fallback_applied = True
        fallback_reason = (
            "local Qwen2.5-3B (127.0.0.1:8080/:11434) unavailable; fell back cleanly to Gear 1 ELIZA."
            if local_qwen_available is False
            else "local Qwen2.5-3B (127.0.0.1:8080/:11434) unverified/unavailable (probe_local=False); fell back cleanly to Gear 1 ELIZA."
        )
    elif local_constraint and selected_tier not in {"gear1_eliza", "local_qwen"}:
        selected_tier = "local_qwen" if local_qwen_available is True else "gear1_eliza"
        fallback_applied = True
        fallback_reason = "Cloud tiers disabled by offline/privacy constraint."
    elif local_constraint and selected_tier == "gear1_eliza" and local_qwen_available is not True:
        fallback_applied = True
        fallback_reason = (
            "Cloud tiers disabled and local LLM (127.0.0.1:8080/:11434) unavailable; fell back cleanly to Gear 1 ELIZA."
            if local_qwen_available is False
            else "Cloud tiers disabled and local LLM (127.0.0.1:8080/:11434) unverified/unavailable (probe_local=False); fell back cleanly to Gear 1 ELIZA."
        )

    spec = TIER_SPECS[selected_tier]
    teamwork_recommended = bool(
        (not local_constraint)
        and selected_tier == "pro"
        and (
            effective_multi_file
            or deep_hits >= 2
            or "teamwork" in normalized
            or "swarm" in normalized
            or (breadth.accessible_count >= 3 and complexity >= 3.2)
        )
    )

    quorum_arbitration: Dict[str, Any] | None = None
    if quorum_distributions is not None or teamwork_recommended:
        quorum_arbitration = arbitrate_teamwork_quorum(
            probs,
            effective_multi_file=effective_multi_file,
            complexity=complexity,
            deep_hits=deep_hits,
            tau=float(tau),
            quorum_distributions=quorum_distributions,
            quorum_weights=quorum_weights,
        )
        if quorum_arbitration["abstention_applied"]:
            teamwork_recommended = False

    thinking_level = spec["thinking_level"]
    if selected_tier == "pro" and (teamwork_recommended or deep_hits >= 2 or complexity >= 4.2):
        thinking_level = "xhigh"

    sdk_descriptor = build_sdk_descriptor(
        selected_tier,
        thinking_level=thinking_level,
        base_url=f"{clean_local_qwen_url}/v1",
    )
    quorum_abstained = bool(quorum_arbitration is not None and quorum_arbitration.get("abstention_applied"))
    teamwork_plan = build_teamwork_plan(
        cleaned,
        selected_tier=selected_tier,
        offline_only=offline_only,
        privacy_sensitive=privacy_sensitive,
        effective_multi_file=effective_multi_file,
        deep_hits=deep_hits,
        complexity=complexity,
        a_tau=int(breadth.accessible_count),
        teamwork_recommended=teamwork_recommended,
        local_qwen_available=local_qwen_available,
        quorum_abstained=quorum_abstained,
    )
    offline_teamwork_available = bool(teamwork_plan["mode"] != "solo" and not quorum_abstained)
    return StemDecision(
        selected_tier=selected_tier,
        antigravity_model=str(spec["antigravity_model"]),
        thinking_level=thinking_level,
        teamwork_recommended=teamwork_recommended,
        offline_teamwork_available=offline_teamwork_available,
        teamwork_plan=teamwork_plan,
        fallback_tier="gear1_eliza",
        fallback_applied=fallback_applied,
        fallback_reason=fallback_reason,
        a_tau=int(breadth.accessible_count),
        tau=float(breadth.tau),
        entropy_norm=entropy_norm,
        probabilities=probs,
        features=features,
        provenance=provenance.document(),
        constitutional=constitutional_flags(cloud_tokens_used=0),
        sdk_descriptor=sdk_descriptor,
        local_probe=local_probe_doc,
        quorum_arbitration=quorum_arbitration,
    )


__all__ = [
    "ALLOWED_LOOPBACK_HOSTS",
    "DEFAULT_ELIZA_STUDIO_URL",
    "DEFAULT_LOCAL_QWEN_MODEL",
    "DEFAULT_LOCAL_QWEN_URL",
    "DEFAULT_OLLAMA_URL",
    "DEFAULT_TAU",
    "STEM_LAYERING_CONTRACT",
    "StemDecision",
    "TIER_ORDER",
    "TIER_SPECS",
    "_assert_loopback_url",
    "arbitrate_teamwork_quorum",
    "build_sdk_descriptor",
    "build_teamwork_plan",
    "constitutional_flags",
    "probe_local_endpoints",
    "probe_local_qwen",
    "route_stem",
]
