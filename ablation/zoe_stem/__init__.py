"""Ablation x Zoe Cognitive Stem-Layering, Safety Net & BYO-Agent Engine.

Self-contained zero-cloud-token Zoe stem package (`gear1_eliza`, `local_qwen`,
Kloster A_tau(p) metacognition, Theorem 15 consensus arbitration, and Zoe
Stability & Security Safety Net) paired with unified Bring-Your-Own-LLM/Agent
adapters (`anthropic`, `openai`, `gemini`, `amazon-ergo`, `bedrock`, `cli`).
"""

from __future__ import annotations

from .agent_provider import (
    extract_whitebox_logprob_metrics,
    VALID_MODES,
    AgentProvider,
    ProviderConfig,
    ProviderResult,
    execute_provider,
    resolve_provider_config,
)
from .amazon_models import (
    AMAZON_BACKEND_SPECS,
    AMAZON_MODEL_CATALOG,
    AMAZON_PROVIDER_CONTRACT,
    ERGO_CONTEXT_TOKENS,
    ERGO_MODEL_FAMILY,
    build_amazon_payload,
    detect_amazon_backends,
    invoke_amazon_model,
    redact_secrets,
    resolve_amazon_profile,
    validate_amazon_endpoint,
)
from .cellgemma_re import (
    BehavioralShiftIndex,
    CELLGEMMA_RE_CONTRACT,
    CFGMinCutDominatorEngine,
    CellGemmaResidualAnalyzer,
    ENTERPRISE_TRACE_SYMBOLS,
    TemporalSequenceCascade,
    autonomy_volume,
    filter_enterprise_trace_callees,
    is_enterprise_trace_symbol,
    quartic_spectral_concentration,
)
from .zoe_os_runtime import (
    MerkleReceiptChain,
    NINE_SISTERS,
    ZOE_OS_RUNTIME_CONTRACT,
    ZoeOSRuntime,
    compute_kloster_autonomy,
    route_sister_council,
)
from .eliza_gear1 import (
    ELIZA_CONTRACT,
    EPISTEMIC_BOUNDARIES,
    Gear1ElizaEngine,
    analyze_function_deterministic,
)
from .metacognition import (
    DEFAULT_TAU,
    AccessibleBreadth,
    ConstraintIntegrity,
    ConstraintVector,
    Domain,
    DomainThreshold,
    EvidenceSource,
    OperationalMetacognition,
    OptionBreadth,
    OptionShift,
    Provenance,
    Threshold,
    WeightedOption,
    arbitrate_consensus,
    directive_violation,
    k_phi_integral,
    kloster_breadth,
    normalized_brier_divergence_bounds,
    options_from_probabilities,
    options_from_scores,
    pigeonhole_top_k_exact,
    sorted_knot_layer_cake,
    top_k_accessible_volume_bounds,
    topk_tail_safe_phi4_bounds,
)
from .router import (
    ALLOWED_LOOPBACK_HOSTS,
    DEFAULT_ELIZA_STUDIO_URL,
    DEFAULT_LOCAL_QWEN_MODEL,
    DEFAULT_LOCAL_QWEN_URL,
    DEFAULT_OLLAMA_URL,
    STEM_LAYERING_CONTRACT,
    TIER_ORDER,
    TIER_SPECS,
    StemDecision,
    build_sdk_descriptor,
    build_teamwork_plan,
    constitutional_flags,
    probe_local_endpoints,
    probe_local_qwen,
    route_stem,
)
from .partition_wrapper import (
    PARTITION_CONTRACT,
    PartitionAnswerCache,
    PartitionConfig,
    PartitionDecision,
    PartitionLedger,
    PartitionedAgentWrapper,
    VALID_ESCALATION_TARGETS,
    build_residual_slice_packet,
    normalize_escalation_target,
)
from .safety_net import (
    BYO_RISK_NOTICE,
    SAFETY_BACKGROUND,
    SAFETY_NET_CONTRACT,
    SAFETY_NET_OWNER,
    SAFETY_PERSONA,
    ZoeSafetyNet,
    ZoeSafetyTelemetry,
    describe_safety_net,
)

__all__ = [
    "PARTITION_CONTRACT",
    "PartitionAnswerCache",
    "PartitionConfig",
    "PartitionDecision",
    "PartitionLedger",
    "PartitionedAgentWrapper",
    "extract_whitebox_logprob_metrics",
    "VALID_ESCALATION_TARGETS",
    "build_residual_slice_packet",
    "normalize_escalation_target",
    "ALLOWED_LOOPBACK_HOSTS",
    "AccessibleBreadth",
    "AgentProvider",
    "BYO_RISK_NOTICE",
    "ConstraintIntegrity",
    "ConstraintVector",
    "DEFAULT_ELIZA_STUDIO_URL",
    "DEFAULT_LOCAL_QWEN_MODEL",
    "DEFAULT_LOCAL_QWEN_URL",
    "DEFAULT_OLLAMA_URL",
    "DEFAULT_TAU",
    "Domain",
    "DomainThreshold",
    "ELIZA_CONTRACT",
    "EPISTEMIC_BOUNDARIES",
    "EvidenceSource",
    "Gear1ElizaEngine",
    "OperationalMetacognition",
    "OptionBreadth",
    "OptionShift",
    "Provenance",
    "ProviderConfig",
    "ProviderResult",
    "SAFETY_BACKGROUND",
    "SAFETY_NET_CONTRACT",
    "SAFETY_NET_OWNER",
    "SAFETY_PERSONA",
    "STEM_LAYERING_CONTRACT",
    "StemDecision",
    "TIER_ORDER",
    "TIER_SPECS",
    "Threshold",
    "VALID_MODES",
    "WeightedOption",
    "ZoeSafetyNet",
    "ZoeSafetyTelemetry",
    "analyze_function_deterministic",
    "arbitrate_consensus",
    "build_sdk_descriptor",
    "build_teamwork_plan",
    "constitutional_flags",
    "describe_safety_net",
    "directive_violation",
    "execute_provider",
    "k_phi_integral",
    "kloster_breadth",
    "normalized_brier_divergence_bounds",
    "options_from_probabilities",
    "options_from_scores",
    "pigeonhole_top_k_exact",
    "probe_local_endpoints",
    "probe_local_qwen",
    "resolve_provider_config",
    "route_stem",
    "sorted_knot_layer_cake",
    "top_k_accessible_volume_bounds",
    "topk_tail_safe_phi4_bounds",
]

# --- WHITEBOX_CONTROL_V31 ---
from .whitebox_control import (
    DEFAULT_RE_LABEL_PREFIXES,
    CruxSliceResult,
    SimplexSlice,
    WhiteBoxGateConfig,
    WhiteBoxGateVerdict,
    accessible_volume_bounds,
    aggregate_bpe_label_distribution,
    brier_divergence_bounds,
    cross_family_label_divergence,
    edmonds_karp_crux_slice,
    evaluate_whitebox_gate,
    extract_answer_token_distributions,
    layer_cake_functional,
    quartic_sharpness_bounds,
    reconstruct_topk_simplex,
    shannon_entropy_bounds_nats,
)

if "__all__" in globals() and isinstance(__all__, list):
    for _v31_sym in (
        "DEFAULT_RE_LABEL_PREFIXES",
        "ENTERPRISE_TRACE_SYMBOLS",
        "CruxSliceResult",
        "SimplexSlice",
        "WhiteBoxGateConfig",
        "WhiteBoxGateVerdict",
        "accessible_volume_bounds",
        "aggregate_bpe_label_distribution",
        "brier_divergence_bounds",
        "cross_family_label_divergence",
        "edmonds_karp_crux_slice",
        "evaluate_whitebox_gate",
        "extract_answer_token_distributions",
        "filter_enterprise_trace_callees",
        "is_enterprise_trace_symbol",
        "layer_cake_functional",
        "quartic_sharpness_bounds",
        "reconstruct_topk_simplex",
        "shannon_entropy_bounds_nats",
    ):
        if _v31_sym not in __all__:
            __all__.append(_v31_sym)

from .re_pipeline import (
    DEFAULT_RE_TAXONOMY,
    ZOE_RE_PIPELINE_CONTRACT,
    ZoeReConfig,
    build_intra_function_cfg,
    triage_binary,
    triage_function,
)

for _zoe_re_sym in (
    "DEFAULT_RE_TAXONOMY",
    "ZOE_RE_PIPELINE_CONTRACT",
    "ZoeReConfig",
    "build_intra_function_cfg",
    "triage_binary",
    "triage_function",
):
    if _zoe_re_sym not in __all__:
        __all__.append(_zoe_re_sym)

from .zoe_app_bridge import (
    DEFAULT_ZOE_APP_PORT,
    ZOE_APP_BRIDGE_CONTRACT,
    ensure_zoe_app_server,
    locate_zoe_repo,
    probe_zoe_application_stack,
    read_partition_savings_summary,
    resolve_zoe_app_url,
    run_partitioned_re_with_zoe,
)

for _zoe_app_sym in (
    "DEFAULT_ZOE_APP_PORT",
    "ZOE_APP_BRIDGE_CONTRACT",
    "ensure_zoe_app_server",
    "locate_zoe_repo",
    "probe_zoe_application_stack",
    "read_partition_savings_summary",
    "resolve_zoe_app_url",
    "run_partitioned_re_with_zoe",
):
    if _zoe_app_sym not in __all__:
        __all__.append(_zoe_app_sym)

from .security_os_bridge import (
    ALLOWED_GEM_OS_MODES,
    ALLOWED_KEVLAR_MODES,
    BYO_AGENT_CLIS,
    SECURITY_OS_CONTRACT,
    default_cerotto_db_path,
    kevlar_inspect_payload,
    launch_cerotto_workbench,
    launch_gem_os,
    locate_cerotto,
    locate_kevlar,
    locate_zoe_gem_os,
    probe_security_os_stack,
    read_uma_airlock_state,
    record_cerotto_event,
    verify_cerotto_case,
    wrap_command_with_kevlar,
)

for _sec_os_sym in (
    "ALLOWED_GEM_OS_MODES",
    "ALLOWED_KEVLAR_MODES",
    "BYO_AGENT_CLIS",
    "SECURITY_OS_CONTRACT",
    "default_cerotto_db_path",
    "kevlar_inspect_payload",
    "launch_cerotto_workbench",
    "launch_gem_os",
    "locate_cerotto",
    "locate_kevlar",
    "locate_zoe_gem_os",
    "probe_security_os_stack",
    "read_uma_airlock_state",
    "record_cerotto_event",
    "verify_cerotto_case",
    "wrap_command_with_kevlar",
):
    if _sec_os_sym not in __all__:
        __all__.append(_sec_os_sym)
