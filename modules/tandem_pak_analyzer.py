"""Tandem / Compaq NonStop PAK and TNS/TNS-R binary analyzer wrapper.

Thin ``modules/`` entry point delegating to pure-stdlib :mod:`ablation.tandem`
and :mod:`ablation.core.guardian_pak_extractor` (single source of truth).
"""
from __future__ import annotations

from pathlib import Path
from typing import Dict, Union

from ablation.core.guardian_pak_extractor import (
    GUARDIAN_PAK_MAGIC,
    GuardianFile,
    extract_to,
    iter_chunks,
    iter_files,
)
from ablation.tandem import (
    DEFAULT_MAX_PAK_OUTPUT,
    GUARDIAN_FILE_CODES,
    PAK_MAGIC,
    TandemGuardianMember,
    TandemPakArchive,
    TandemPakError,
    TnsCode100Summary,
    TnsrElfSection,
    TnsrElfSummary,
    decode_guardian_edit_preview,
    extract_tandem_pak,
    is_tandem_pak,
    parse_tandem_pak,
    parse_tns_code100,
    parse_tnsr_code700_elf,
    read_tandem_pak,
)


class TandemPakAnalyzer:
    """Convenience analyzer class for Tandem NonStop PAK archives."""

    def __init__(self, path: Union[str, Path]):
        self.path = Path(path)

    @classmethod
    def from_path(cls, path: Union[str, Path]) -> "TandemPakAnalyzer":
        return cls(path)

    @classmethod
    def from_context(cls, ctx) -> "TandemPakAnalyzer":
        return cls(ctx.path)

    def inspect(self) -> TandemPakArchive:
        return read_tandem_pak(self.path)

    def summary(self) -> Dict[str, object]:
        return self.inspect().to_dict()


__all__ = [
    "DEFAULT_MAX_PAK_OUTPUT",
    "GUARDIAN_FILE_CODES",
    "GUARDIAN_PAK_MAGIC",
    "PAK_MAGIC",
    "GuardianFile",
    "TandemGuardianMember",
    "TandemPakAnalyzer",
    "TandemPakArchive",
    "TandemPakError",
    "TnsCode100Summary",
    "TnsrElfSection",
    "TnsrElfSummary",
    "decode_guardian_edit_preview",
    "extract_tandem_pak",
    "extract_to",
    "is_tandem_pak",
    "iter_chunks",
    "iter_files",
    "parse_tandem_pak",
    "parse_tns_code100",
    "parse_tnsr_code700_elf",
    "read_tandem_pak",
]
