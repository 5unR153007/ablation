"""Pure-stdlib structural AIX BFF package analyzer."""
from __future__ import annotations

from .bff import (
    BFF_MAGIC_PACKED,
    BFF_MAGIC_UNPACKED,
    DEFAULT_MAX_BFF_EXTRACT,
    FS_END,
    FS_NAME,
    FS_NAME_X,
    FS_VOLUME,
    AixBffArchive,
    AixBffError,
    BffMember,
    extract_aix_bff,
    is_aix_bff,
    open_aix_bff,
    parse_aix_bff_stream,
    read_bff_member_bytes,
    unpack_bff_huffman,
)

__all__ = [
    "BFF_MAGIC_PACKED",
    "BFF_MAGIC_UNPACKED",
    "DEFAULT_MAX_BFF_EXTRACT",
    "FS_END",
    "FS_NAME",
    "FS_NAME_X",
    "FS_VOLUME",
    "AixBffArchive",
    "AixBffError",
    "BffMember",
    "extract_aix_bff",
    "is_aix_bff",
    "open_aix_bff",
    "parse_aix_bff_stream",
    "read_bff_member_bytes",
    "unpack_bff_huffman",
]
