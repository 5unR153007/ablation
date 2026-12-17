"""Apple / macOS XAR (.pkg) archive and nested CPIO Payload analyzer wrapper.

Thin ``modules/`` entry point delegating to pure-stdlib
:mod:`ablation.parsers.xar` (single source of truth).
"""
from __future__ import annotations

from pathlib import Path
from typing import Dict, Union

from ablation.parsers.xar import (
    DEFAULT_MAX_XAR_OUTPUT,
    MAX_XAR_MEMBERS,
    MAX_XAR_TOC_BYTES,
    XAR_MAGIC,
    XarArchive,
    XarError,
    XarMember,
    extract_xar,
    is_xar_archive,
    parse_xar,
    read_xar,
)


class XarPkgAnalyzer:
    """Convenience analyzer class for Apple XAR (.pkg) installer archives."""

    def __init__(self, path: Union[str, Path]):
        self.path = Path(path)

    @classmethod
    def from_path(cls, path: Union[str, Path]) -> "XarPkgAnalyzer":
        return cls(path)

    @classmethod
    def from_context(cls, ctx) -> "XarPkgAnalyzer":
        return cls(ctx.path)

    def inspect(self) -> XarArchive:
        return read_xar(self.path)

    def summary(self) -> Dict[str, object]:
        return self.inspect().to_dict()


__all__ = [
    "DEFAULT_MAX_XAR_OUTPUT",
    "MAX_XAR_MEMBERS",
    "MAX_XAR_TOC_BYTES",
    "XAR_MAGIC",
    "XarArchive",
    "XarError",
    "XarMember",
    "XarPkgAnalyzer",
    "extract_xar",
    "is_xar_archive",
    "parse_xar",
    "read_xar",
]
