"""Dependency-free z/OS reverse-engineering tools."""

from .smpe import GimdtsPayload, decode_gimdts, is_gimdts_stream
from .terse import (
    TerseHeader,
    TerseInspectResult,
    decompress_terse,
    decompress_terse_stream,
    extract_terse,
    inspect_terse,
    is_terse_stream,
    parse_terse_header,
)

__version__ = "0.2.0"

__all__ = [
    "GimdtsPayload",
    "TerseHeader",
    "TerseInspectResult",
    "decode_gimdts",
    "decompress_terse",
    "decompress_terse_stream",
    "extract_terse",
    "inspect_terse",
    "is_gimdts_stream",
    "is_terse_stream",
    "parse_terse_header",
]
