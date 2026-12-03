"""Ablation Commercial Tiers & Editions Matrix (Aligned with Hex-Rays IDA Pricing).

Four clear editions for Ablation (Super Reverse Engineering powered by Zoe Frontier):
  1. Ablation Free      ($0)            - Mirrors IDA Free
  2. Ablation Essential ($1,099 / year) - Mid-tier, mirrors IDA Pro Essential
  3. Ablation Headless  (Contact/Custom)- GUI-free CI/CD & fleet engine, mirrors IDA Pro Headless
  4. Ablation Pro       ($8,599 / year) - Full Super-RE suite, mirrors IDA Pro Ultimate
"""

from __future__ import annotations

from typing import Any, Dict, Tuple

TIERS_CONTRACT: str = "ablation-tiers/v1"

ABLATION_TIERS: Tuple[Dict[str, Any], ...] = (
    {
        "id": "free",
        "name": "Ablation Free",
        "badge": "Free",
        "price": "$0",
        "billing": "No cost for individual non-commercial use",
        "hex_rays_parity": "IDA Free",
        "license_type": "Individual / Non-Commercial",
        "summary": "Interactive reverse engineering with Zoe Frontier on the right side.",
        "features": (
            "x86 & x86-64 disassembly and decompilation",
            "Default right-side Zoe Frontier Agent (Gear-1 & local models)",
            "Native GEM Lab desktop workbench with project saving",
            "Nicholas Michael Kloster Autonomy A(S) telemetry",
            "Single-binary CLI triage (`ablation analyze`, `ablation zoe`)",
        ),
        "cta_label": "Download Free",
    },
    {
        "id": "essential",
        "name": "Ablation Essential",
        "badge": "Mid-Tier",
        "price": "$1,099",
        "billing": "per year (Named or Computer-bound)",
        "hex_rays_parity": "IDA Pro Essential",
        "license_type": "Commercial Named / Computer",
        "summary": "Commercial multi-architecture reverse engineering with CellGemma & Amazon models.",
        "features": (
            "37+ CPU, ECU, firmware, and VM disassemblers",
            "Cloud & local decompilers across major families (x86, ARM, MIPS, PPC, RISC-V)",
            "Zoe Frontier Agent + Amazon-FMR/Ergo & Bedrock Nova BYO bridge",
            "CellGemma residual boilerplate subtraction & CFG dominator slicing",
            "38-family Cryptanalysis Observatory & SARIF 2.1.0 export",
        ),
        "cta_label": "Choose Essential",
    },
    {
        "id": "headless",
        "name": "Ablation Headless",
        "badge": "Automation & CI/CD",
        "price": "Custom",
        "billing": "Contact for fleet & server licensing",
        "hex_rays_parity": "IDA Pro Headless",
        "license_type": "Server Fleet / CI/CD Pipeline",
        "summary": "GUI-free Python & CLI engine built for automated pipelines, fleets, and AI agents.",
        "features": (
            "All 37+ local decompilers & taint engines without GUI overhead",
            "`ablation headless` CLI + `ablation.headless.HeadlessEngine` Python API",
            "Automated firmware fleet sweeps, CI/CD gates & batch SARIF/JSON output",
            "Native Zoe Frontier MCP + Amazon-FMR/Ergo 1M-context agent pipelines",
            "Deterministic SHA-384 Merkle evidence receipts for every batch run",
        ),
        "cta_label": "Contact for Headless",
    },
    {
        "id": "pro",
        "name": "Ablation Pro",
        "badge": "Complete Super-RE",
        "price": "$8,599",
        "billing": "per year (Named / Computer; Floating +$3,300/yr)",
        "hex_rays_parity": "IDA Pro Ultimate",
        "license_type": "Commercial Named, Computer, or Floating",
        "summary": "Everything unified: all local decompilers, Zoe-GEM OS, Amazon models & CellGemma.",
        "features": (
            "All 37+ local decompilers included (CPUs, ECUs, DEX, BEAM, mainframe)",
            "Full Zoe Frontier 9-Sister Council + Zoe-GEM OS bare-metal workstation",
            "Amazon-FMR/Ergo 1.1T MoE (1M context) + Bedrock Zero-Data-Retention + self-hosted vLLM",
            "CellGemma Bio-Binary Min-Cut, behavioral shift indexing & MechGemma physics/hardware checks",
            "Private Knowledge Graph sync, Teams collaboration & CNSA 2.0 Merkle Vault included",
        ),
        "cta_label": "Choose Pro",
    },
)

ABLATION_ADDONS: Tuple[Dict[str, str], ...] = (
    {"name": "Floating License Upgrade", "price": "+$3,300 / year", "notes": "Shared seat pool across lab workstations"},
    {"name": "Malware & Firmware Pack", "price": "+$1,999 / year", "notes": "Extended FortiOS/Junos/ECU extractors & sandbox rules"},
    {"name": "Teams Collaboration Add-on", "price": "+$999 / year", "notes": "Multi-analyst diffing & shared session graph"},
    {"name": "Private Knowledge Server", "price": "+$299 / year", "notes": "On-premise behavioral shift & signature server"},
)


def get_tiers_manifest() -> Dict[str, Any]:
    return {
        "contract": TIERS_CONTRACT,
        "product": "Ablation",
        "frontier_model": "Zoe",
        "editions": list(ABLATION_TIERS),
        "addons": list(ABLATION_ADDONS),
    }


__all__ = ["ABLATION_ADDONS", "ABLATION_TIERS", "TIERS_CONTRACT", "get_tiers_manifest"]
