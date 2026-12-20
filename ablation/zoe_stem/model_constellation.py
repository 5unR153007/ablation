"""2026 Multi-Family Local Model Constellation Registry for Ablation & Zoe (`zoe-constellation-2026/v1`).

Pure-stdlib catalog and deterministic 0-token router mapping all local open-weight models
across 10 independent vendor families (Google DeepMind, Alibaba Qwen, NVIDIA, OpenAI,
Recursive, Ai2, Mistral, IBM, Perplexity, Semantic Router Labs) onto the 9 canonical
Zoe Sisters and specialized Ablation/Zoe task roles.

Constitutional & Security Guardrails:
  - Loopback-only local inference (0 cloud tokens, $0.00 default).
  - Non-clinical advisory framing only (`advisory_only=True`, `clinical_action_authorized=False`,
    `cure_claim=False`, `wet_lab_validation_required=True`, `sentience_claimed=False`,
    `zoe_clone_claimed=False`, `l5_agi_qualified=False`).
"""
from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

CONSTELLATION_CONTRACT = "zoe-constellation-2026/v1"


@dataclass(frozen=True)
class LocalModelSpec:
    """Metadata and routing profile for one local open-weight model."""

    tag: str
    vendor: str
    family: str
    roles: Tuple[str, ...]
    sister_seat: str
    params_total_b: float
    params_active_b: float
    size_gb_approx: float
    is_moe: bool = False
    supports_vision: bool = False
    supports_decision_probs: bool = False
    supports_embeddings: bool = False
    supports_tool_calling: bool = False
    backend: str = "ollama"
    priority: int = 50
    notes: str = ""


LOCAL_MODEL_CONSTELLATION: Tuple[LocalModelSpec, ...] = (
    # --- Alibaba / Qwen (7 models: native :8088 MTP + :8080 NMK + Ollama specialists) ---
    LocalModelSpec(
        tag="Qwen/Qwen4-35B-A3B",
        vendor="Alibaba",
        family="qwen4",
        roles=("primary_whitebox", "code_re_moe", "reasoning_moe", "re_primary"),
        sister_seat="zoe",
        params_total_b=35.0,
        params_active_b=3.8,
        size_gb_approx=18.5,
        is_moe=True,
        supports_vision=True,
        supports_decision_probs=True,
        supports_tool_calling=True,
        backend="llama_server_8088",
        priority=100,
        notes="Primary 1M-context NVMe lazy-PLE + DFlash2/MTP white-box top_logprobs=16 gate on :8088",
    ),
    LocalModelSpec(
        tag="Qwen/Qwen2.5-0.5B-Instruct",
        vendor="Alibaba",
        family="qwen2.5",
        roles=("xray_logits", "fast_edge"),
        sister_seat="eliza",
        params_total_b=0.5,
        params_active_b=0.5,
        size_gb_approx=1.0,
        backend="pytorch_8080",
        priority=60,
        notes="PyTorch KlosterMetacognitionLogitsProcessor & 7-Eq NMK /xray telemetry on :8080",
    ),
    LocalModelSpec(
        tag="qwen3-coder:30b",
        vendor="Alibaba",
        family="qwen3-coder",
        roles=("code_re_moe", "re_peer_consensus", "reasoning_moe"),
        sister_seat="tosi",
        params_total_b=30.0,
        params_active_b=3.0,
        size_gb_approx=19.0,
        is_moe=True,
        supports_tool_calling=True,
        priority=95,
        notes="Alibaba 30B-A3B MoE agentic code & multi-ISA reverse-engineering specialist (3B active)",
    ),
    LocalModelSpec(
        tag="qwen3.5:latest",
        vendor="Alibaba",
        family="qwen3.5",
        roles=("vision_book_ocr", "reasoning_balanced", "re_peer_consensus"),
        sister_seat="gemma",
        params_total_b=9.0,
        params_active_b=9.0,
        size_gb_approx=6.6,
        supports_vision=True,
        supports_tool_calling=True,
        priority=80,
        notes="Alibaba Qwen3.5 native multimodal (text+image) + thinking balanced model",
    ),
    LocalModelSpec(
        tag="qwen3.5:4b",
        vendor="Alibaba",
        family="qwen3.5",
        roles=("vision_book_ocr", "fast_edge", "re_peer_consensus"),
        sister_seat="eliza",
        params_total_b=4.0,
        params_active_b=4.0,
        size_gb_approx=3.3,
        supports_vision=True,
        supports_tool_calling=True,
        priority=68,
        notes="Compact Qwen3.5 4B multimodal + thinking edge model",
    ),
    LocalModelSpec(
        tag="qwen3-embedding:4b",
        vendor="Alibaba",
        family="qwen3-embedding",
        roles=("embeddings_code", "embeddings_general"),
        sister_seat="sage",
        params_total_b=4.0,
        params_active_b=4.0,
        size_gb_approx=2.5,
        supports_embeddings=True,
        priority=90,
        notes="High-precision Alibaba Qwen3 code and technical corpus embeddings",
    ),
    LocalModelSpec(
        tag="qwen3-embedding:0.6b",
        vendor="Alibaba",
        family="qwen3-embedding",
        roles=("embeddings_code", "embeddings_general", "fast_edge"),
        sister_seat="eliza",
        params_total_b=0.6,
        params_active_b=0.6,
        size_gb_approx=0.64,
        supports_embeddings=True,
        priority=74,
        notes="Ultra-fast 639 MB Alibaba Qwen3 embeddings for rapid Ablation SemanticSearcher indexing",
    ),
    # --- Google DeepMind (10 models: complete Gemma 4 + MedGemma 2 + Function/Embedding/Shield) ---
    LocalModelSpec(
        tag="gemma4:26b",
        vendor="Google",
        family="gemma4",
        roles=("re_peer_consensus", "reasoning_moe", "code_re_moe", "vision_book_ocr"),
        sister_seat="gemma",
        params_total_b=26.0,
        params_active_b=4.0,
        size_gb_approx=16.0,
        is_moe=True,
        supports_vision=True,
        supports_tool_calling=True,
        priority=98,
        notes="Google Gemma 4 26B-A4B MoE (4B active, 256K context); flagship Google cross-family peer",
    ),
    LocalModelSpec(
        tag="gemma4:12b",
        vendor="Google",
        family="gemma4",
        roles=("re_peer_consensus", "vision_book_ocr", "reasoning_balanced"),
        sister_seat="gemma",
        params_total_b=12.0,
        params_active_b=12.0,
        size_gb_approx=7.7,
        supports_vision=True,
        supports_tool_calling=True,
        priority=88,
        notes="Google Gemma 4 12B encoder-free multimodal 256K balanced workstation model",
    ),
    LocalModelSpec(
        tag="gemma4:e4b",
        vendor="Google",
        family="gemma4",
        roles=("re_peer_consensus", "vision_book_ocr", "fast_edge"),
        sister_seat="gemma",
        params_total_b=8.0,
        params_active_b=4.0,
        size_gb_approx=6.6,
        supports_vision=True,
        supports_tool_calling=True,
        priority=82,
        notes="Google Gemma 4 E4B multimodal edge peer (default fast Theorem 15 peer on :11434)",
    ),
    LocalModelSpec(
        tag="gemma4:e2b",
        vendor="Google",
        family="gemma4",
        roles=("fast_edge", "re_peer_consensus", "vision_book_ocr"),
        sister_seat="lumen",
        params_total_b=5.0,
        params_active_b=2.0,
        size_gb_approx=4.6,
        supports_vision=True,
        supports_tool_calling=True,
        priority=72,
        notes="Google Gemma 4 E2B low-latency audio/vision/text edge model (128K context)",
    ),
    LocalModelSpec(
        tag="medgemma2:26b",
        vendor="Google",
        family="medgemma2",
        roles=("biomedical_advisory", "reasoning_moe"),
        sister_seat="flora",
        params_total_b=26.0,
        params_active_b=4.0,
        size_gb_approx=18.0,
        is_moe=True,
        supports_vision=True,
        priority=96,
        notes="Google MedGemma 2 26B-A4B MoE (non-clinical computational biomedical research only)",
    ),
    LocalModelSpec(
        tag="medgemma2:latest",
        vendor="Google",
        family="medgemma2",
        roles=("biomedical_advisory", "fast_edge"),
        sister_seat="zoe",
        params_total_b=8.0,
        params_active_b=4.0,
        size_gb_approx=6.6,
        supports_vision=True,
        priority=88,
        notes="Google MedGemma 2 E4B local advisory research lane (advisory_only=True)",
    ),
    LocalModelSpec(
        tag="embeddinggemma-biomed:latest",
        vendor="Google",
        family="embeddinggemma-biomed",
        roles=("embeddings_biomed", "embeddings_general"),
        sister_seat="flora",
        params_total_b=0.74,
        params_active_b=0.74,
        size_gb_approx=1.3,
        supports_vision=True,
        supports_embeddings=True,
        priority=96,
        notes="Google DeepMind EmbeddingGemma-Biomed 740M multimodal biomedical RAG embeddings",
    ),
    LocalModelSpec(
        tag="embeddinggemma:latest",
        vendor="Google",
        family="embeddinggemma",
        roles=("embeddings_general", "embeddings_code"),
        sister_seat="gemma",
        params_total_b=0.3,
        params_active_b=0.3,
        size_gb_approx=0.62,
        supports_embeddings=True,
        priority=84,
        notes="Google EmbeddingGemma 300M ultra-fast semantic search embeddings",
    ),
    LocalModelSpec(
        tag="functiongemma:latest",
        vendor="Google",
        family="functiongemma",
        roles=("tool_router", "fast_edge"),
        sister_seat="eliza",
        params_total_b=0.27,
        params_active_b=0.27,
        size_gb_approx=0.30,
        supports_tool_calling=True,
        priority=96,
        notes="Google FunctionGemma 270M ultra-fast dedicated tool/API dispatch router",
    ),
    LocalModelSpec(
        tag="shieldgemma:2b",
        vendor="Google",
        family="shieldgemma",
        roles=("safety_guardrail", "decision_classifier"),
        sister_seat="mono",
        params_total_b=2.0,
        params_active_b=2.0,
        size_gb_approx=1.7,
        supports_decision_probs=True,
        priority=95,
        notes="Google ShieldGemma 2B local safety-policy firewall companion for Sister Mono",
    ),
    # --- NVIDIA (3 models: Decision Calibrator + Nemotron-3 Nano MoE/4B) ---
    LocalModelSpec(
        tag="nemotron-3.5-decision:latest",
        vendor="NVIDIA",
        family="nemotron-3.5",
        roles=("decision_classifier", "re_peer_consensus", "safety_guardrail"),
        sister_seat="sage",
        params_total_b=8.0,
        params_active_b=8.0,
        size_gb_approx=7.2,
        supports_decision_probs=True,
        priority=97,
        notes="NVIDIA Nemotron 3.5 8B decision model returning calibrated choices and probabilities",
    ),
    LocalModelSpec(
        tag="nemotron-3-nano:30b-a3b",
        vendor="NVIDIA",
        family="nemotron-3-nano",
        roles=("reasoning_moe", "re_peer_consensus", "code_re_moe"),
        sister_seat="sage",
        params_total_b=30.0,
        params_active_b=3.0,
        size_gb_approx=18.0,
        is_moe=True,
        supports_tool_calling=True,
        priority=92,
        notes="NVIDIA Nemotron 3 Nano 30B-A3B MoE (3B active) independent reasoning family",
    ),
    LocalModelSpec(
        tag="nemotron-3-nano:4b",
        vendor="NVIDIA",
        family="nemotron-3-nano",
        roles=("fast_edge", "re_peer_consensus"),
        sister_seat="sage",
        params_total_b=4.0,
        params_active_b=4.0,
        size_gb_approx=2.8,
        supports_tool_calling=True,
        priority=76,
        notes="Compact NVIDIA Nemotron 3 Nano 4B fast reasoning model",
    ),
    # --- OpenAI (1 model: MXFP4 MoE open-weight reasoning) ---
    LocalModelSpec(
        tag="gpt-oss:20b",
        vendor="OpenAI",
        family="gpt-oss",
        roles=("reasoning_moe", "re_peer_consensus", "code_re_moe"),
        sister_seat="zoe",
        params_total_b=20.0,
        params_active_b=3.6,
        size_gb_approx=14.0,
        is_moe=True,
        supports_tool_calling=True,
        priority=94,
        notes="OpenAI GPT-OSS 20B MXFP4 MoE (~3.6B active) independent cross-family consensus peer",
    ),
    # --- Recursive (1 model: 40B-A2B ultra-sparse coding-agent MoE) ---
    LocalModelSpec(
        tag="flint-1.1:latest",
        vendor="Recursive",
        family="flint-1.1",
        roles=("code_re_moe", "reasoning_moe", "re_peer_consensus"),
        sister_seat="tosi",
        params_total_b=39.8,
        params_active_b=2.5,
        size_gb_approx=24.0,
        is_moe=True,
        supports_tool_calling=True,
        priority=93,
        notes="Recursive Flint 1.1 40B-A2B coding-agent MoE (2.5B active per token)",
    ),
    # --- Ai2 (1 model: open vision-language 3D/spatial + book scans) ---
    LocalModelSpec(
        tag="molmo3:latest",
        vendor="Ai2",
        family="molmo3",
        roles=("vision_book_ocr", "spatial_3d"),
        sister_seat="tetra",
        params_total_b=4.5,
        params_active_b=4.5,
        size_gb_approx=4.5,
        supports_vision=True,
        priority=95,
        notes="Ai2 Molmo3 open vision-language model for multi-image, book scans, and 3D spatial tasks",
    ),
    # --- Mistral (1 model: clean JSON / European independent family) ---
    LocalModelSpec(
        tag="ministral-3:8b",
        vendor="Mistral",
        family="ministral-3",
        roles=("re_peer_consensus", "reasoning_balanced", "tool_router"),
        sister_seat="gemma",
        params_total_b=8.0,
        params_active_b=8.0,
        size_gb_approx=6.0,
        supports_tool_calling=True,
        priority=84,
        notes="Mistral Ministral 3 8B independent consensus and structured tool-calling model",
    ),
    # --- IBM (1 model: compact enterprise / IBM-RE specialist) ---
    LocalModelSpec(
        tag="granite4:3b",
        vendor="IBM",
        family="granite4",
        roles=("fast_edge", "re_peer_consensus", "tool_router"),
        sister_seat="tetra",
        params_total_b=3.0,
        params_active_b=3.0,
        size_gb_approx=2.1,
        supports_tool_calling=True,
        priority=78,
        notes="IBM Granite 4 3B compact enterprise & structured-JSON model",
    ),
    # --- Perplexity (1 model: dedicated 4B decision classifier) ---
    LocalModelSpec(
        tag="pplx-decider-flash:latest",
        vendor="Perplexity",
        family="pplx-decider",
        roles=("decision_classifier", "re_peer_consensus"),
        sister_seat="mono",
        params_total_b=4.0,
        params_active_b=4.0,
        size_gb_approx=5.6,
        supports_decision_probs=True,
        priority=90,
        notes="Perplexity 4B dedicated decision classifier for rapid probability calibration",
    ),
    # --- Semantic Router Labs (1 model: ultra-fast 2.2B decision router) ---
    LocalModelSpec(
        tag="d3.1-nano:latest",
        vendor="SemanticRouter",
        family="d3.1-nano",
        roles=("decision_classifier", "tool_router", "fast_edge"),
        sister_seat="eliza",
        params_total_b=2.2,
        params_active_b=2.2,
        size_gb_approx=2.6,
        supports_decision_probs=True,
        priority=86,
        notes="Semantic Router Labs 2.2B fast multiple-choice / yes-no / rating decision model",
    ),
)

_SPEC_BY_TAG: Dict[str, LocalModelSpec] = {m.tag: m for m in LOCAL_MODEL_CONSTELLATION}


def _normalize_tag(tag: str) -> str:
    s = str(tag or "").strip()
    if ":" not in s and "/" not in s and s:
        return f"{s}:latest"
    return s


def _match_installed_tag(spec_tag: str, installed_set: Dict[str, str]) -> Optional[str]:
    norm = _normalize_tag(spec_tag).lower()
    if norm in installed_set:
        return installed_set[norm]
    base = norm.split(":", 1)[0]
    if spec_tag.endswith(":latest") and f"{base}:latest" in installed_set:
        return installed_set[f"{base}:latest"]
    return None


def discover_constellation(
    available_ollama_models: Iterable[str],
    *,
    qwen4_online: bool = False,
    qwen05_online: bool = False,
) -> Dict[str, Any]:
    """Map installed local models onto vendors, task roles, and the 9 canonical Zoe Sisters."""
    installed_norm: Dict[str, str] = {}
    for raw in available_ollama_models or ():
        s = str(raw or "").strip()
        if not s:
            continue
        installed_norm[_normalize_tag(s).lower()] = s
        installed_norm[s.lower()] = s

    installed_specs: List[Dict[str, Any]] = []
    missing_specs: List[str] = []
    by_vendor: Dict[str, List[str]] = {}
    by_sister: Dict[str, List[str]] = {}
    by_role: Dict[str, List[str]] = {}

    for spec in LOCAL_MODEL_CONSTELLATION:
        live_tag: Optional[str] = None
        if spec.backend == "llama_server_8088":
            live_tag = spec.tag if qwen4_online else None
        elif spec.backend == "pytorch_8080":
            live_tag = spec.tag if qwen05_online else None
        else:
            live_tag = _match_installed_tag(spec.tag, installed_norm)

        if live_tag is not None:
            rec = asdict(spec)
            rec["live_tag"] = live_tag
            installed_specs.append(rec)
            by_vendor.setdefault(spec.vendor, []).append(live_tag)
            by_sister.setdefault(spec.sister_seat, []).append(live_tag)
            for role in spec.roles:
                by_role.setdefault(role, []).append(live_tag)
        else:
            missing_specs.append(spec.tag)

    return {
        "contract": CONSTELLATION_CONTRACT,
        "installed_count": len(installed_specs),
        "catalog_count": len(LOCAL_MODEL_CONSTELLATION),
        "vendor_count": len(by_vendor),
        "by_vendor": by_vendor,
        "by_sister": by_sister,
        "by_role": by_role,
        "installed_models": installed_specs,
        "missing_catalog_models": missing_specs,
    }


def select_model_for_role(
    role: str,
    available_ollama_models: Sequence[str],
    *,
    preferred_vendor: Optional[str] = None,
    exclude_vendor: Optional[str] = None,
    max_active_b: Optional[float] = None,
    max_total_b: Optional[float] = None,
    default_tag: str = "gemma4:e4b",
) -> str:
    """Deterministically select the highest-priority installed Ollama model for a given role."""
    installed_norm: Dict[str, str] = {}
    for raw in available_ollama_models or ():
        s = str(raw or "").strip()
        if s:
            installed_norm[_normalize_tag(s).lower()] = s
            installed_norm[s.lower()] = s

    candidates: List[Tuple[int, int, str]] = []
    for spec in LOCAL_MODEL_CONSTELLATION:
        if spec.backend != "ollama":
            continue
        if role not in spec.roles:
            continue
        if exclude_vendor and spec.vendor.lower() == exclude_vendor.lower():
            continue
        if max_active_b is not None and spec.params_active_b > max_active_b:
            continue
        if max_total_b is not None and spec.params_total_b > max_total_b:
            continue
        live_tag = _match_installed_tag(spec.tag, installed_norm)
        if live_tag is None:
            continue
        vendor_bonus = 100 if (preferred_vendor and spec.vendor.lower() == preferred_vendor.lower()) else 0
        primary_role_bonus = 20 if (spec.roles and spec.roles[0] == role) else 0
        candidates.append((vendor_bonus + primary_role_bonus + spec.priority, int(spec.is_moe), live_tag))

    if not candidates:
        return default_tag
    candidates.sort(key=lambda item: (-item[0], -item[1], item[2]))
    return candidates[0][2]


def select_cross_family_panel(
    available_ollama_models: Sequence[str],
    *,
    primary_vendor: str = "Alibaba",
    panel_size: int = 3,
    role: str = "re_peer_consensus",
) -> List[Dict[str, str]]:
    """Select an independent multi-vendor Ollama consensus panel for Theorem 15 calibration."""
    installed_norm: Dict[str, str] = {}
    for raw in available_ollama_models or ():
        s = str(raw or "").strip()
        if s:
            installed_norm[_normalize_tag(s).lower()] = s
            installed_norm[s.lower()] = s

    best_per_vendor: Dict[str, Tuple[int, LocalModelSpec, str]] = {}
    for spec in LOCAL_MODEL_CONSTELLATION:
        if spec.backend != "ollama":
            continue
        if spec.vendor.lower() == primary_vendor.lower():
            continue
        if role not in spec.roles and "decision_classifier" not in spec.roles:
            continue
        live_tag = _match_installed_tag(spec.tag, installed_norm)
        if live_tag is None:
            continue
        prev = best_per_vendor.get(spec.vendor)
        if prev is None or spec.priority > prev[0]:
            best_per_vendor[spec.vendor] = (spec.priority, spec, live_tag)

    ranked = sorted(best_per_vendor.values(), key=lambda x: (-x[0], x[1].vendor))
    return [
        {
            "vendor": spec.vendor,
            "tag": live_tag,
            "sister_seat": spec.sister_seat,
            "family": spec.family,
            "params_active_b": str(spec.params_active_b),
        }
        for _, spec, live_tag in ranked[: max(1, int(panel_size))]
    ]


__all__ = [
    "CONSTELLATION_CONTRACT",
    "LOCAL_MODEL_CONSTELLATION",
    "LocalModelSpec",
    "discover_constellation",
    "select_cross_family_panel",
    "select_model_for_role",
]
