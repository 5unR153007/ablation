"""Pure-stdlib IBM POWER microcode catalog (mcode_ecc.outf) parser."""
from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Union

from .stb import PowerFwError


@dataclass(frozen=True)
class McodeEntry:
    """One %-delimited microcode package record from ``mcode_ecc.outf``."""

    line_number: int
    packname: str
    entry_type: str
    state: str
    eversion: str
    seversion: str
    descript: str
    mtm: str
    fields: Dict[str, str] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, object]:
        return {
            "line_number": self.line_number,
            "packname": self.packname,
            "type": self.entry_type,
            "state": self.state,
            "eversion": self.eversion,
            "seversion": self.seversion,
            "descript": self.descript,
            "mtm": self.mtm,
        }


@dataclass(frozen=True)
class McodeCatalog:
    """Parsed IBM POWER microcode catalog."""

    source: str
    entry_count: int
    by_type: Dict[str, int]
    by_state: Dict[str, int]
    entries: List[McodeEntry]

    def to_dict(self, *, include_entries: bool = False, limit: int = 25) -> Dict[str, object]:
        out: Dict[str, object] = {
            "source": self.source,
            "format": "ibm_mcode_ecc_outf",
            "entry_count": self.entry_count,
            "by_type": self.by_type,
            "by_state": self.by_state,
        }
        if include_entries:
            out["entries"] = [e.to_dict() for e in self.entries[:limit]]
        return out


def parse_mcode_catalog(text: str, *, source: str = "<memory>") -> McodeCatalog:
    """Parse ``%``-delimited ``key=value`` IBM microcode catalog lines."""
    entries: List[McodeEntry] = []
    type_counts: Counter[str] = Counter()
    state_counts: Counter[str] = Counter()

    for line_no, raw_line in enumerate(text.splitlines(), 1):
        line = raw_line.strip()
        if not line or line.startswith("#") or "packname=" not in line:
            continue
        kv: Dict[str, str] = {}
        for part in line.split("%"):
            if "=" in part:
                k, v = part.split("=", 1)
                kv[k.strip()] = v.strip()
        entry_type = kv.get("type", "unknown")
        state = kv.get("state", "unknown")
        type_counts[entry_type] += 1
        state_counts[state] += 1
        entries.append(
            McodeEntry(
                line_number=line_no,
                packname=kv.get("packname", ""),
                entry_type=entry_type,
                state=state,
                eversion=kv.get("eversion", ""),
                seversion=kv.get("seversion", ""),
                descript=kv.get("descript", ""),
                mtm=kv.get("mtm", ""),
                fields=kv,
            )
        )

    if not entries:
        raise PowerFwError(f"{source}: no valid mcode_ecc.outf packname= entries found")

    return McodeCatalog(
        source=source,
        entry_count=len(entries),
        by_type=dict(sorted(type_counts.items(), key=lambda kv: (-kv[1], kv[0]))),
        by_state=dict(sorted(state_counts.items(), key=lambda kv: (-kv[1], kv[0]))),
        entries=entries,
    )


def read_mcode_catalog(path: Union[str, Path]) -> McodeCatalog:
    """Read and parse an IBM ``mcode_ecc.outf`` catalog from *path*."""
    p = Path(path)
    if not p.is_file():
        raise PowerFwError(f"Not a regular file: {p}")
    return parse_mcode_catalog(p.read_text(encoding="utf-8", errors="replace"), source=str(p))
