"""Ablation Headless Engine: GUI-free CLI & Python API for CI/CD, Fleets & AI Pipelines.

Mirrors Hex-Rays IDA Pro Headless (`idalib`) while uniting Ablation's 37+ ISA static
analyzers with Zoe Frontier triage, CellGemma residual boilerplate subtraction,
Nicholas Michael Kloster Autonomy A(S) calibration, and CNSA 2.0 SHA-384 Merkle receipts.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence

from .zoe_stem.agent_provider import AgentProvider, resolve_provider_config
from .zoe_stem.cellgemma_re import CellGemmaResidualAnalyzer
from .zoe_stem.router import constitutional_flags
from .zoe_stem.zoe_os_runtime import MerkleReceiptChain, route_sister_council

HEADLESS_CONTRACT: str = "ablation-headless/v1"


def _file_sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


class HeadlessEngine:
    """GUI-free batch reverse engineering engine with embedded Zoe Frontier triage."""

    def __init__(
        self,
        *,
        zoe_mode: str = "zoe-auto",
        offline_only: bool = True,
        model: Optional[str] = None,
        base_url: Optional[str] = None,
    ) -> None:
        self.config = resolve_provider_config(
            zoe_mode,
            model=model,
            base_url=base_url,
            offline_only=offline_only,
            probe_local=not offline_only,
        )
        self.provider = AgentProvider(self.config)
        self.cellgemma = CellGemmaResidualAnalyzer()
        self.receipts = MerkleReceiptChain()

    def analyze_file(self, binary_path: str | Path, *, prompt: Optional[str] = None) -> Dict[str, Any]:
        target = Path(binary_path).expanduser().resolve()
        if not target.is_file():
            raise FileNotFoundError(f"Binary not found: {target}")

        sha256 = _file_sha256(target)
        size = target.stat().st_size

        arch = "unknown"
        fmt = "raw"
        imports: List[str] = []
        strings: List[str] = []
        summary_text = f"Target {target.name} ({size} bytes, sha256={sha256[:16]})"

        try:
            from ablation.analyzers.binary_context import BinaryContext

            ctx = BinaryContext.load_or_build(str(target))
            arch = str(getattr(ctx, "arch", "unknown"))
            fmt = str(getattr(ctx, "fmt", getattr(ctx, "format", "elf")))
            raw_imports = getattr(ctx, "imports", None)
            if not raw_imports:
                raw_plt = getattr(ctx, "plt", None)
                raw_imports = list(raw_plt.values()) if isinstance(raw_plt, dict) else (raw_plt or ())
            elif isinstance(raw_imports, dict):
                raw_imports = list(raw_imports.values())
            imports = list(dict.fromkeys(str(x) for x in raw_imports))[:2048]
            raw_strings = getattr(ctx, "strings", None)
            if isinstance(raw_strings, dict):
                raw_strings = list(raw_strings.values())
            strings = [str(x) for x in list(raw_strings or ())[:128]]
            summary_text = ctx.summary()
        except Exception:
            raw = target.read_bytes()[:65536]
            if raw.startswith(b"\x7fELF"):
                fmt = "ELF"
            elif raw.startswith(b"MZ"):
                fmt = "PE"
            elif raw[:4] in (b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf", b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe"):
                fmt = "Mach-O"

        residual = self.cellgemma.analyze_binary_context(imports=imports, strings=strings, disasm=summary_text)
        triage_prompt = prompt or f"Headless reverse engineering triage of {target.name} ({fmt}/{arch})"
        council = route_sister_council(triage_prompt)
        zoe_res = self.provider.run(
            triage_prompt,
            context={
                "binary": str(target),
                "arch": arch,
                "format": fmt,
                "imports": imports,
                "strings": strings,
                "residual_tokens": [t["token"] for t in residual["signed_residual_tokens"][:8]],
            },
        )
        receipt = self.receipts.append(
            "headless_analyze",
            {"file": target.name, "sha256": sha256, "arch": arch, "provider": zoe_res.provider},
        )

        return {
            "contract": HEADLESS_CONTRACT,
            "target": str(target),
            "filename": target.name,
            "size_bytes": size,
            "sha256": sha256,
            "format": fmt,
            "arch": arch,
            "imports_count": len(imports),
            "cellgemma_residual": residual,
            "council": council,
            "zoe_triage": zoe_res.to_dict(),
            "safety_net": zoe_res.safety_net,
            "receipt": receipt,
            "constitutional": constitutional_flags(cloud_tokens_used=zoe_res.cloud_tokens_used),
        }

    def analyze_batch(self, paths: Sequence[str | Path], *, prompt: Optional[str] = None) -> Dict[str, Any]:
        results = [self.analyze_file(p, prompt=prompt) for p in paths]
        return {
            "contract": HEADLESS_CONTRACT,
            "count": len(results),
            "merkle_head_sha384": self.receipts.head,
            "results": results,
            "constitutional": constitutional_flags(
                cloud_tokens_used=sum(r["zoe_triage"]["cloud_tokens_used"] for r in results)
            ),
        }

    @staticmethod
    def to_sarif(batch_report: Dict[str, Any]) -> Dict[str, Any]:
        sarif_results: List[Dict[str, Any]] = []
        for item in batch_report.get("results", []):
            for tok in item.get("cellgemma_residual", {}).get("signed_residual_tokens", []):
                if tok.get("sign") == "+" or "CHECK" in tok.get("primitive", "") or "GUARD" in tok.get("primitive", ""):
                    sarif_results.append(
                        {
                            "ruleId": f"ablation.cellgemma.{tok['primitive'].lower()}",
                            "level": "warning" if tok["sign"] == "+" else "note",
                            "message": {
                                "text": (
                                    f"CellGemma residual token {tok['token']} (delta={tok['delta']}) "
                                    f"in {item['filename']} (receipt {item['receipt']['receipt_sha384'][:16]})"
                                )
                            },
                            "locations": [
                                {"physicalLocation": {"artifactLocation": {"uri": item["filename"]}}}
                            ],
                        }
                    )
        return {
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {
                        "driver": {
                            "name": "Ablation Headless + Zoe Frontier",
                            "informationUri": "https://nuclide-research.com/",
                            "version": "3.0.0",
                        }
                    },
                    "results": sarif_results,
                }
            ],
        }


__all__ = ["HEADLESS_CONTRACT", "HeadlessEngine"]
