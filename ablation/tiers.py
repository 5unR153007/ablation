"""Ablation Commercial Pricing & Perpetual License Contract.

Single flat $500 one-time purchase for everyone including teams:
  - Keep forever
  - Updates included when released
  - Zero free tier
  - Zero monthly or annual subscriptions
"""

from __future__ import annotations

from typing import Any, Dict, Tuple

TIERS_CONTRACT: str = "ablation-tiers/v2"

ABLATION_TIERS: Tuple[Dict[str, Any], ...] = (
    {
        "id": "perpetual",
        "name": "Ablation",
        "badge": "ONE-TIME PURCHASE",
        "price": "$500",
        "price_usd": 500,
        "billing": "One-time purchase. Keep forever. Teams and updates included.",
        "license_type": "Individual & Teams Perpetual",
        "free_tier": False,
        "subscriptions": False,
        "teams_included": True,
        "updates_included": True,
        "keep_forever": True,
        "summary": (
            "Complete Ablation Super Reverse Engineering platform with Zoe stability and security safety net, "
            "37+ ISA engines, custom module builder, BYO-LLM support, headless CLI, and GEM Lab workbench."
        ),
        "features": (
            "All 37+ ISA disassemblers, decompilers, and static taint engines included",
            "Live custom module builder during reverse engineering (AST-validated, SHA-256 verified)",
            "Bring any LLM model or AI agent at your own risk with Zoe stability & security safety net",
            "GEM Lab accessible desktop workbench (GTK3/VTE + Tkinter, WCAG AA/AAA) and Headless CLI + SARIF 2.1.0",
            "38-family Cryptanalysis Observatory, CellGemma residual analysis, and CNSA 2.0 SHA-384 Merkle receipts",
            "Teams included, keep forever, and updates included when released (no subscriptions)",
        ),
        "cta_label": "Buy Ablation ($500)",
    },
)

ABLATION_ADDONS: Tuple[Dict[str, str], ...] = ()


def get_tiers_manifest() -> Dict[str, Any]:
    return {
        "contract": TIERS_CONTRACT,
        "product": "Ablation",
        "frontier_model": "Zoe",
        "pricing_model": "flat_one_time_500",
        "price_usd": 500,
        "free_tier_available": False,
        "subscriptions_available": False,
        "teams_included": True,
        "updates_included": True,
        "keep_forever": True,
        "editions": list(ABLATION_TIERS),
        "addons": [],
    }


__all__ = ["ABLATION_ADDONS", "ABLATION_TIERS", "TIERS_CONTRACT", "get_tiers_manifest"]
