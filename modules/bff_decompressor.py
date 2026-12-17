"""BFF archive detector and pure-stdlib decompressor.

Wraps :mod:`ablation.aix.bff`, :mod:`ablation.dynix.lzw`, and
:mod:`ablation.core.bff_extractor` so callers importing from
``modules.bff_decompressor`` automatically handle:

1. Structural AIX ``dumprestor.h`` BFF archives (``FS_VOLUME``, ``FS_NAME``,
   ``FS_NAME_X`` with ACL/PCL trailers, ``FS_END``), covering both
   unpacked (``60011``) and Unix ``pack(1)`` right-leaf canonical Huffman
   compressed (``60012``) members in pure Python stdlib without AIX
   ``restore(8)``.
2. Unix ``compress(1)`` LZW-wrapped (``0x1f 0x9d``) BFF streams via pure
   Python stdlib :func:`ablation.dynix.lzw.decompress_z` without shelling
   out to external ``uncompress(1)``.
3. Legacy plain type-``0x09`` BFF archives via
   :func:`ablation.core.bff_extractor.iter_entries`.

Usage::

    from modules.bff_decompressor import BFFDecompressor, BFFCompressedError, detect

    entries = BFFDecompressor.open('/path/to/package.bff')
    for entry in entries:
        print(entry.rel_path, len(entry.data))
"""
from __future__ import annotations

import io
import os
from pathlib import Path
from typing import List

from ablation.aix.bff import (
    BFF_MAGIC_PACKED,
    BFF_MAGIC_UNPACKED,
    AixBffError,
    is_aix_bff,
    parse_aix_bff_stream,
    unpack_bff_huffman,
)
from ablation.core.bff_extractor import BFF_MAGIC, BffEntry, iter_entries
from ablation.dynix.lzw import LzwError, decompress_z, is_unix_compress

_MAX_BFF_BYTES = 256 * 1024 * 1024

# Legacy volume header low-byte identifiers at offset 0
_BFF_PLAIN = 0x09
_BFF_HUFFMAN = 0x0C
_BFF_LZW = 0x0E


class BFFCompressedError(Exception):
    """Raised when a BFF archive uses an unsupported compression variant."""


def _bff_type(data: bytes) -> int:
    """Return the legacy BFF format type byte, or -1 if unrecognized."""
    if len(data) < 2:
        return -1
    low = data[0]
    if low not in (_BFF_PLAIN, _BFF_HUFFMAN, _BFF_LZW, 0x10, 0x11):
        return -1
    return low


def detect(data: bytes) -> str:
    """Return a format label for raw BFF bytes.

    Returns one of: ``'plain'``, ``'huffman'``, ``'lzw'``, ``'gzip-variant'``,
    ``'not-bff'``, or ``'unknown'``.
    """
    if is_unix_compress(data):
        return "lzw"
    if is_aix_bff(data):
        try:
            arc = parse_aix_bff_stream(
                io.BytesIO(data), file_size=len(data), source="<memory>"
            )
            if any(m.packed for m in arc.members):
                return "huffman"
            return "plain"
        except AixBffError:
            return "plain"
    t = _bff_type(data)
    return {
        _BFF_PLAIN: "plain",
        _BFF_HUFFMAN: "huffman",
        _BFF_LZW: "lzw",
        0x10: "gzip-variant",
        0x11: "gzip-variant",
    }.get(t, "not-bff" if t == -1 else "unknown")


def _entries_from_structural_bff(data: bytes, source: str) -> List[BffEntry]:
    """Decode structural AIX BFF (60011 unpacked and 60012 Huffman) to BffEntry list."""
    stream = io.BytesIO(data)
    arc = parse_aix_bff_stream(stream, file_size=len(data), source=source)
    out: List[BffEntry] = []
    total_out = 0
    for member in arc.members:
        payload = b""
        if member.file_type == "file":
            end = member.data_offset + member.data_length
            if end > len(data):
                raise AixBffError(
                    f"{source}: truncated payload for member {member.path!r}"
                )
            raw = data[member.data_offset:end]
            payload = unpack_bff_huffman(raw, member.size) if member.packed else raw
            total_out += len(payload)
            if total_out > _MAX_BFF_BYTES:
                raise ValueError(
                    f"{source}: total decompressed BFF size exceeds {_MAX_BFF_BYTES} bytes"
                )
        out.append(
            BffEntry(
                name=member.path,
                data=payload,
                mode=member.mode,
                uid=member.uid,
                gid=member.gid,
                mtime=member.mtime,
            )
        )
    return out


class BFFDecompressor:
    """Pure-stdlib BFF archive detector and decompressor returning BffEntry objects.

    Handles structural AIX ``dumprestor.h`` BFF archives (both ``60011`` plain
    and ``60012`` Unix ``pack(1)`` canonical Huffman), Unix ``compress(1)``
    LZW-wrapped BFF streams, and legacy plain type-``0x09`` BFF archives
    without invoking external OS commands.
    """

    def __init__(self, path: str | Path):
        self.path = str(path)

    @classmethod
    def open(cls, path: str | Path) -> List[BffEntry]:
        """Open a BFF archive and return a list of :class:`BffEntry` objects."""
        p = Path(path)
        arc_size = os.path.getsize(str(p))
        if arc_size > _MAX_BFF_BYTES:
            raise ValueError(
                f"{path}: file size {arc_size} exceeds {_MAX_BFF_BYTES} byte limit"
            )
        data = p.read_bytes()

        if is_unix_compress(data):
            try:
                inner = decompress_z(data, max_output=_MAX_BFF_BYTES)
            except LzwError as exc:
                raise BFFCompressedError(
                    f"{path}: LZW stream failed pure-stdlib decompression: {exc}"
                ) from exc
            if is_aix_bff(inner):
                return _entries_from_structural_bff(inner, source=str(p))
            if inner[:2] == BFF_MAGIC:
                return list(iter_entries(inner))
            raise BFFCompressedError(
                f"{path}: decompressed LZW payload is not a recognized BFF stream"
            )

        if is_aix_bff(data):
            try:
                return _entries_from_structural_bff(data, source=str(p))
            except AixBffError as exc:
                raise BFFCompressedError(
                    f"{path}: structural AIX BFF parse error: {exc}"
                ) from exc

        fmt = detect(data)
        if fmt == "plain" and data[:2] == BFF_MAGIC:
            return list(iter_entries(data))

        if fmt == "not-bff":
            raise ValueError(
                f"{path}: not a BFF archive (unrecognized header {data[:2].hex()})"
            )

        raise BFFCompressedError(
            f"{path}: BFF format variant '{fmt}' (header {data[:2].hex()}) "
            "is not a supported structural or plain BFF stream."
        )

    @classmethod
    def from_context(cls, ctx) -> "BFFDecompressor":
        return cls(ctx.path)

    def entries(self) -> List[BffEntry]:
        """Open the archive and return all entries. See BFFDecompressor.open()."""
        return self.open(self.path)


__all__ = [
    "BFF_MAGIC_PACKED",
    "BFF_MAGIC_UNPACKED",
    "BFFCompressedError",
    "BFFDecompressor",
    "BffEntry",
    "detect",
]
