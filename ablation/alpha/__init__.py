"""Pure-stdlib DEC Alpha OSF/1 and Tru64 ECOFF static binary analysis package."""
from __future__ import annotations

from .decoder import AlphaDecoder, AlphaInstruction
from .ecoff import (
    ALPHA_MAGIC,
    HDRR_MAGIC,
    AlphaEcoffError,
    AlphaEcoffImage,
    DynamicEntry,
    DynamicRelocation,
    DynamicSymbol,
    EcoffSection,
    HdrrExternalSymbol,
    LibListEntry,
    ProcedureRange,
    parse_alpha_ecoff,
    read_alpha_ecoff,
)

__all__ = [
    "ALPHA_MAGIC",
    "HDRR_MAGIC",
    "AlphaDecoder",
    "AlphaEcoffError",
    "AlphaEcoffImage",
    "AlphaInstruction",
    "DynamicEntry",
    "DynamicRelocation",
    "DynamicSymbol",
    "EcoffSection",
    "HdrrExternalSymbol",
    "LibListEntry",
    "ProcedureRange",
    "parse_alpha_ecoff",
    "read_alpha_ecoff",
]
