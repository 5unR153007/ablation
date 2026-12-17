"""Pure-stdlib Tandem / Compaq NonStop Kernel (NSK) static format analyzers."""
from __future__ import annotations

from .pak import (
    DEFAULT_MAX_PAK_OUTPUT,
    GUARDIAN_FILE_CODES,
    PAK_MAGIC,
    TandemGuardianMember,
    TandemPakArchive,
    TandemPakError,
    extract_tandem_pak,
    is_tandem_pak,
    parse_tandem_pak,
    read_tandem_pak,
)
from .tns import (
    TnsCode100Summary,
    TnsCodeSpace,
    TnsDefinedProcedure,
    TnsExternalSymbol,
    TnsrElfSection,
    TnsrElfSummary,
    decode_guardian_edit_preview,
    parse_tns_code100,
    parse_tnsr_code700_elf,
)

__all__ = [
    "DEFAULT_MAX_PAK_OUTPUT",
    "GUARDIAN_FILE_CODES",
    "PAK_MAGIC",
    "TandemGuardianMember",
    "TandemPakArchive",
    "TandemPakError",
    "TnsCode100Summary",
    "TnsCodeSpace",
    "TnsDefinedProcedure",
    "TnsExternalSymbol",
    "TnsrElfSection",
    "TnsrElfSummary",
    "decode_guardian_edit_preview",
    "extract_tandem_pak",
    "is_tandem_pak",
    "parse_tandem_pak",
    "parse_tns_code100",
    "parse_tnsr_code700_elf",
    "read_tandem_pak",
]
