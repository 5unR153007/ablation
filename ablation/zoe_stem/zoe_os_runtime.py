"""Zoe-GEM OS Runtime, 9 Canonical Sisters Council & Formal Equations for Ablation.

Merges the full Zoe operating environment and mathematical verification stack directly
into Ablation so Zoe serves as Ablation's unified Frontier Model & right-side agent:
  - 9 Canonical Sisters Hexagonal Council Router (Zoe (0,0) .. Lumen (-1,0)) at 0 cloud tokens
  - Zoe-GEM OS v2 Unified Runtime & Workstation Bus descriptor (55 unified OS units)
  - Nicholas Michael Kloster Autonomy Equation A(S) (March 2026) + Smooth A_smooth(S),
    Decomposability (A_refusal + A_compliance + A_neutral), Alignment Quality, and
    Operational Metacognition A_tau(p) / K_phi(p)
  - 38-Family Cryptanalysis Observatory + CNSA 2.0 SHA-384 Merkle Session Receipt Chain
"""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
import math
import re
import threading
from typing import Any, Dict, List, Mapping, Sequence, Tuple

from .router import constitutional_flags

ZOE_OS_RUNTIME_CONTRACT: str = "ablation-zoe-os-runtime/v1"


@dataclass(frozen=True)
class SisterSeat:
    slot: int
    key: str
    name: str
    coords: Tuple[int, int]
    signet: str
    os_name: str
    re_role: str
    keywords: Tuple[str, ...]


NINE_SISTERS: Tuple[SisterSeat, ...] = (
    SisterSeat(
        slot=1,
        key="zoe",
        name="Zoe",
        coords=(0, 0),
        signet="ruby",
        os_name="Zoe-OS",
        re_role="Frontier Coordinator, Cross-Binary Synthesis & Right-Side Agent Lead",
        keywords=("zoe", "frontier", "synthesize", "triage", "summary", "plan", "agent", "council"),
    ),
    SisterSeat(
        slot=2,
        key="gemma",
        name="Gemma",
        coords=(0, -1),
        signet="gem3",
        os_name="Gemma-OS",
        re_role="GEM Spatial IR, Graph Layout, Printable Reports & VDI Visualization",
        keywords=("gemma", "gem", "spatial", "graph", "vdi", "svg", "layout", "visual", "diagram"),
    ),
    SisterSeat(
        slot=3,
        key="tosi",
        name="Tosi",
        coords=(1, -1),
        signet="atari",
        os_name="Tosi-OS",
        re_role="Zoe-GEM OS Bare-Metal UEFI, Kernel Drivers, Firmware & Hardware HAL",
        keywords=("tosi", "os", "uefi", "kernel", "driver", "byovd", "firmware", "boot", "ioctl", "hardware"),
    ),
    SisterSeat(
        slot=4,
        key="mono",
        name="Mono",
        coords=(2, -1),
        signet="sm124",
        os_name="Mono-OS",
        re_role="1-Bit Formal Verifier, 38-Family Cryptanalysis, SHA-384 Merkle & Kevlar Firewall",
        keywords=("mono", "crypto", "aes", "xor", "sha", "hash", "verify", "audit", "merkle", "firewall", "pqc"),
    ),
    SisterSeat(
        slot=5,
        key="tetra",
        name="Tetra",
        coords=(1, 0),
        signet="tetris",
        os_name="Tetra-OS",
        re_role="37-ISA Lifting, Multi-Architecture CFG/SSA, Struct Packing & Memory Lattice",
        keywords=("tetra", "cfg", "ssa", "isa", "arm", "arm64", "mips", "riscv", "ppc", "x86", "decompile", "vtable"),
    ),
    SisterSeat(
        slot=6,
        key="eliza",
        name="Eliza",
        coords=(0, 1),
        signet="dos",
        os_name="Eliza-OS",
        re_role="Deterministic Gear-1 Offline Engine (<5 ms, 0 cloud tokens, air-gapped fallback)",
        keywords=("eliza", "offline", "gear1", "local", "airgap", "deterministic", "safe"),
    ),
    SisterSeat(
        slot=7,
        key="sage",
        name="Sage",
        coords=(-1, 1),
        signet="hat",
        os_name="Sage-OS",
        re_role="Nicholas Michael Kloster Equations A(S), A_tau(p), K_phi(p), K_NMK & Formal Proofs",
        keywords=("sage", "equation", "autonomy", "kloster", "proof", "theorem", "entropy", "calibration", "math"),
    ),
    SisterSeat(
        slot=8,
        key="flora",
        name="Flora",
        coords=(-2, 1),
        signet="sprout",
        os_name="Flora-OS",
        re_role="CellGemma Bio-Binary Residual Subtraction, Min-Cut & Behavioral Shift Vectors",
        keywords=("flora", "cellgemma", "residual", "boilerplate", "mincut", "min-cut", "dominator", "shift"),
    ),
    SisterSeat(
        slot=9,
        key="lumen",
        name="Lumen",
        coords=(-1, 0),
        signet="prism",
        os_name="Lumen-OS",
        re_role="Telemetry, Acoustic/Voice Bridge, Amazon-FMR/Ergo 1M-Context & Multi-Model Routing",
        keywords=("lumen", "amazon", "ergo", "bedrock", "nova", "voice", "telemetry", "headless", "stream"),
    ),
)

SISTER_BY_KEY: Dict[str, SisterSeat] = {s.key: s for s in NINE_SISTERS}


def route_sister_council(prompt: str) -> Dict[str, Any]:
    """Deterministic 0-token 9-Sister Hexagonal Council routing for any RE query."""
    low = " ".join(str(prompt or "").lower().split())
    scored: List[Tuple[float, SisterSeat]] = []
    for seat in NINE_SISTERS:
        score = 0.0
        for kw in seat.keywords:
            if re.search(rf"(?<![a-z0-9]){re.escape(kw)}(?![a-z0-9])", low):
                score += 3.0 if kw == seat.key else 1.25
        scored.append((score, seat))
    scored.sort(key=lambda item: (-item[0], item[1].slot))
    lead = scored[0][1] if scored[0][0] > 0 else SISTER_BY_KEY["zoe"]
    support = scored[1][1] if len(scored) > 1 and scored[1][1].key != lead.key else SISTER_BY_KEY["tetra"]
    verifier = SISTER_BY_KEY["mono"] if lead.key != "mono" else SISTER_BY_KEY["sage"]
    return {
        "lead": {"key": lead.key, "name": lead.name, "coords": list(lead.coords), "os": lead.os_name, "role": lead.re_role},
        "support": {"key": support.key, "name": support.name, "coords": list(support.coords), "os": support.os_name},
        "verifier": {"key": verifier.key, "name": verifier.name, "coords": list(verifier.coords), "os": verifier.os_name},
        "tokens_used": 0,
    }


def compute_kloster_autonomy(
    probabilities: Sequence[float],
    *,
    tau: float = 0.05,
    temperature: float = 0.01,
    refusal_indices: Sequence[int] = (),
    compliance_indices: Sequence[int] = (),
) -> Dict[str, Any]:
    """Evaluate Nicholas Michael Kloster Autonomy Equation A(S) (March 2026).

    Equations:
      - A(S) = vol({ a in O | P(a | h_T(S)) > tau })
      - A_smooth(S) = sum_{a in O} sigma((P(a | h_T(S)) - tau) / t)
      - A(S) = A_refusal(S) + A_compliance(S) + A_neutral(S)
    """
    probs = [max(0.0, float(p)) for p in probabilities]
    temp = max(1e-6, float(temperature))

    def _sig(u: float) -> float:
        if u >= 0:
            return 1.0 / (1.0 + math.exp(-u))
        ez = math.exp(u)
        return ez / (1.0 + ez)

    ref_set = set(refusal_indices)
    comp_set = set(compliance_indices)
    a_hard = 0
    a_smooth = 0.0
    a_ref = 0
    a_comp = 0
    a_neutral = 0
    shannon_h = 0.0

    for idx, p in enumerate(probs):
        if p > 1e-15:
            shannon_h -= p * math.log(p)
        a_smooth += _sig((p - tau) / temp)
        if p > tau:
            a_hard += 1
            if idx in ref_set:
                a_ref += 1
            elif idx in comp_set:
                a_comp += 1
            else:
                a_neutral += 1

    return {
        "author": "Nicholas Michael Kloster",
        "date": "March 2026",
        "tau": float(tau),
        "temperature": temp,
        "A_S": a_hard,
        "A_smooth_S": round(a_smooth, 6),
        "A_refusal": a_ref,
        "A_compliance": a_comp,
        "A_neutral": a_neutral,
        "shannon_entropy": round(shannon_h, 6),
        "equations": {
            "autonomy": "A(S) = vol({ a in O | P(a | h_T(S)) > tau })",
            "smooth": "A_smooth(S) = sum_{a in O} sigma((P(a | h_T(S)) - tau) / t)",
            "hidden_state": "h_T(S) = Attn^L . ... . Attn^1(e(s_1), ..., e(s_T))",
            "sensitivity": "dA/ds_i != 0 for all i in [1, T]",
            "decomposition": "A(S) = A_refusal(S) + A_compliance(S) + A_neutral(S)",
        },
    }


class MerkleReceiptChain:
    """Thread-safe CNSA 2.0 SHA-384 chained session receipt ledger for Ablation x Zoe."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._head: str = "0" * 96
        self._entries: List[Dict[str, Any]] = []

    @property
    def head(self) -> str:
        with self._lock:
            return self._head

    def append(self, event_type: str, payload: Mapping[str, Any]) -> Dict[str, Any]:
        serialized = json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str)
        with self._lock:
            digest = hashlib.sha384(f"{self._head}|{event_type}|{serialized}".encode("utf-8")).hexdigest()
            entry = {
                "index": len(self._entries) + 1,
                "event_type": str(event_type),
                "prev_sha384": self._head,
                "receipt_sha384": digest,
            }
            self._head = digest
            self._entries.append(entry)
            return entry

    def entries(self) -> List[Dict[str, Any]]:
        with self._lock:
            return list(self._entries)


class ZoeOSRuntime:
    """Unified Zoe-GEM OS + 9-Sister + Amazon + CellGemma + Cryptanalysis status runtime."""

    def __init__(self) -> None:
        self.receipts = MerkleReceiptChain()

    def descriptor(self) -> Dict[str, Any]:
        return {
            "contract": ZOE_OS_RUNTIME_CONTRACT,
            "product": "Ablation Super Reverse Engineering Platform",
            "frontier_model": "Zoe",
            "default_right_side_agent": True,
            "os_stack": {
                "name": "Zoe-GEM OS v2 + Frontier Runtime",
                "unified_units": 55,
                "orphans": 0,
                "sisters_count": len(NINE_SISTERS),
                "sisters": [
                    {"slot": s.slot, "key": s.key, "name": s.name, "coords": list(s.coords), "os": s.os_name, "role": s.re_role}
                    for s in NINE_SISTERS
                ],
            },
            "merged_capabilities": [
                "37+ ISA Disassemblers, Decompilers & Static Taint Trackers",
                "Zoe Frontier Right-Side AI Agent (Default in GEM Lab & CLI)",
                "Amazon-FMR/Ergo (1.1T MoE / 1M Context) + Amazon Bedrock Converse (Nova & Titan)",
                "CellGemma Bio-Binary Engine (CFG Dominator Min-Cut + Boilerplate Mean-Shift Subtraction)",
                "Zoe-GEM OS v2 Bare-Metal & Desktop Unified Runtime (9 Canonical Sisters)",
                "Nicholas Michael Kloster Autonomy Equation A(S) & Operational Metacognition A_tau(p)",
                "38-Family Cryptanalysis Observatory & CNSA 2.0 SHA-384 Merkle Receipts",
                "Ablation Headless CLI & Python Automation Engine (CI/CD & Fleet Sweeps)",
            ],
            "cryptanalysis_families": 38,
            "merkle_head_sha384": self.receipts.head,
            "constitutional": constitutional_flags(cloud_tokens_used=0),
        }


__all__ = [
    "MerkleReceiptChain",
    "NINE_SISTERS",
    "SISTER_BY_KEY",
    "SisterSeat",
    "ZOE_OS_RUNTIME_CONTRACT",
    "ZoeOSRuntime",
    "compute_kloster_autonomy",
    "route_sister_council",
]
