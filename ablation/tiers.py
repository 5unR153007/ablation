"""Ablation Licensing & Distribution Metadata Contract.

Source code in this repository is licensed under GPL-3.0-or-later (see LICENSE
and LICENSES-AND-ATTRIBUTIONS.md). Commercial licensing and packaged releases
are maintained at https://www.nuclide-research.com/ablation/.
"""

from __future__ import annotations

from typing import Any, Dict, Tuple

TIERS_CONTRACT: str = "ablation-tiers/v2"
DEFAULT_PURCHASE_URL: str = "https://www.nuclide-research.com/ablation/"

ABLATION_TIERS: Tuple[Dict[str, Any], ...] = (
    {
        "id": "perpetual",
        "name": "Ablation",
        "badge": "PERPETUAL LICENSE",
        "license": "GPL-3.0-or-later / Perpetual Commercial",
        "billing": "Perpetual license. Keep forever. Teams and updates included. Zero subscriptions.",
        "license_type": "Individual & Teams Perpetual",
        "subscriptions": False,
        "teams_included": True,
        "updates_included": True,
        "keep_forever": True,
        "summary": (
            "Complete Ablation reverse-engineering, decompilation, and formal verification platform with Zoe "
            "stability and security safety net, 37+ ISA engines, custom module builder, BYO-LLM support, "
            "equation-partitioned slice routing, headless CLI, and GEM Lab workbench."
        ),
        "features": (
            "All 37+ ISA disassemblers, decompilers, and static taint engines included",
            "Live custom module builder during reverse engineering (AST-validated, SHA-256 verified)",
            "Zoe $0 local AI default + equation-partitioned Edmonds-Karp min-cut slice escalation (91.26% token savings)",
            "GEM Lab accessible desktop workbench (GTK3/VTE + Tkinter, WCAG AA/AAA) and Headless CLI + SARIF 2.1.0",
            "38-family Cryptanalysis Observatory, CellGemma residual analysis, and CNSA 2.0 SHA-384 Merkle receipts",
            "Teams included, keep forever, and updates included when released (no subscriptions)",
        ),
        "cta_label": "Licensing & Releases (nuclide-research.com)",
        "cta_url": DEFAULT_PURCHASE_URL,
    },
)

ABLATION_ADDONS: Tuple[Dict[str, str], ...] = ()


def get_tiers_manifest() -> Dict[str, Any]:
    return {
        "contract": TIERS_CONTRACT,
        "product": "Ablation",
        "frontier_model": "Zoe",
        "license_model": "perpetual",
        "licensing_url": DEFAULT_PURCHASE_URL,
        "purchase_url": DEFAULT_PURCHASE_URL,
        "subscriptions_available": False,
        "teams_included": True,
        "updates_included": True,
        "keep_forever": True,
        "editions": list(ABLATION_TIERS),
        "addons": [],
    }


__all__ = ["ABLATION_ADDONS", "ABLATION_TIERS", "DEFAULT_PURCHASE_URL", "TIERS_CONTRACT", "get_tiers_manifest"]
