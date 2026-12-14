"""QZRDPACK licensed-program container descriptor and chunk framing inspection.

Models the verified QZRDPACK header layout (0x60 and 0x70 SAVLICPGM markers),
528-byte logical record accounting, and 0x03000080 chunk chain framing without
guessing or implementing an unverified decompression algorithm.
"""

from __future__ import annotations

import re
import struct
from pathlib import Path

from .errors import FormatError

QZRDPACK_MAGIC = "QZRDPACK".encode("cp500")
_SAVLICPGM_EBCDIC = "SAVLICPGM".encode("cp500")
_RELEASE_RE = re.compile(r"V[0-9]R[0-9]M[0-9]")
_KNOWN_CHUNK_FLAG = 0x03000080


def _ebcdic_text(data: bytes) -> str:
    return data.decode("cp500", errors="replace").replace("\x00", " ").strip()


def inspect_qzrdpack(path: str | Path, max_chunks: int = 4096) -> dict[str, object]:
    """Inspect verified QZRDPACK descriptor fields and chunk headers (payload kept opaque)."""
    target = Path(path)
    if max_chunks < 1:
        raise FormatError("max_chunks must be positive")
    file_size = target.stat().st_size
    with target.open("rb") as stream:
        header = stream.read(512)
        if len(header) < 128 or not header.startswith(QZRDPACK_MAGIC):
            raise FormatError("not a QZRDPACK licensed-program image")

        marker_offset = header.find(_SAVLICPGM_EBCDIC)
        release = _ebcdic_text(header[marker_offset + 10:marker_offset + 16]) if marker_offset >= 0 else ""
        valid_marker = (
            marker_offset in (0x60, 0x70)
            and header[marker_offset + 9:marker_offset + 10] == b"\x40"
            and bool(_RELEASE_RE.fullmatch(release))
        )
        if not valid_marker:
            return {
                "file_size": file_size,
                "layout_verified": False,
                "status": "unverified_marker",
                "payload_encoding": "opaque",
                "decompression": "not_implemented_unverified",
                "chunks": [],
            }

        desc_base = marker_offset + 0x10
        if len(header) < desc_base + 16:
            raise FormatError("truncated QZRDPACK descriptor block")
        record_size, declared_record_count, declared_stream_end, first_chunk_offset = struct.unpack(
            ">IIII", header[desc_base:desc_base + 16]
        )
        expected_total_uncompressed = record_size * declared_record_count
        expected_end_offset = (
            first_chunk_offset + (declared_stream_end - 0x70)
            if declared_stream_end >= 0x70
            else None
        )

        chunks: list[dict[str, object]] = []
        total_uncompressed = 0
        truncation_detected = False
        header_mismatch = False
        pos = first_chunk_offset

        if first_chunk_offset < desc_base + 16 or first_chunk_offset >= file_size:
            header_mismatch = True
        else:
            while pos + 16 <= file_size and len(chunks) < max_chunks:
                stream.seek(pos)
                raw_hdr = stream.read(16)
                if len(raw_hdr) < 16:
                    truncation_detected = True
                    break
                c1, flags, c2, uncomp_len = struct.unpack(">IIII", raw_hdr)
                if c1 == 0 and flags == 0 and c2 == 0:
                    break
                if c1 < 16 or c1 != c2:
                    header_mismatch = True
                    break
                next_pos = pos + 4 + c1
                truncated = next_pos > file_size
                avail_payload = max(0, min(next_pos, file_size) - (pos + 16))
                chunks.append({
                    "index": len(chunks),
                    "offset": pos,
                    "offset_hex": f"0x{pos:x}",
                    "chunk_length_field": c1,
                    "chunk_length_repeat": c2,
                    "flags": f"0x{flags:08x}",
                    "known_flags": flags == _KNOWN_CHUNK_FLAG,
                    "uncompressed_bytes": uncomp_len,
                    "uncompressed_records": uncomp_len // record_size if record_size else None,
                    "payload_offset": pos + 16,
                    "declared_payload_bytes": c1 - 12,
                    "available_payload_bytes": avail_payload,
                    "next_offset": next_pos,
                    "payload_encoding": "opaque_compressed_bytes",
                    "truncated": truncated,
                })
                total_uncompressed += uncomp_len
                if truncated:
                    truncation_detected = True
                    pos = file_size
                    break
                pos = next_pos

        if header_mismatch:
            container_status = "header_mismatch"
        elif truncation_detected:
            container_status = "truncated"
        elif (
            chunks
            and expected_end_offset == pos
            and total_uncompressed == expected_total_uncompressed
        ):
            container_status = "complete"
        elif pos + 16 > file_size and pos < (expected_end_offset or 0):
            container_status = "truncated"
            truncation_detected = True
        else:
            container_status = "partial_or_unverified"

        return {
            "file_size": file_size,
            "layout_verified": not header_mismatch,
            "status": container_status,
            "marker_offset": marker_offset,
            "descriptor_offset": desc_base,
            "record_size": record_size,
            "declared_record_count": declared_record_count,
            "expected_uncompressed_bytes": expected_total_uncompressed,
            "observed_uncompressed_bytes": total_uncompressed,
            "declared_stream_end": declared_stream_end,
            "declared_stream_end_hex": f"0x{declared_stream_end:x}",
            "first_chunk_offset": first_chunk_offset,
            "first_chunk_offset_hex": f"0x{first_chunk_offset:x}",
            "expected_end_offset": expected_end_offset,
            "observed_end_offset": pos,
            "trailing_padding_bytes": max(0, file_size - pos),
            "chunk_count": len(chunks),
            "truncation_detected": truncation_detected,
            "payload_encoding": "opaque_compressed_bytes",
            "decompression": "not_implemented_unverified",
            "chunks": chunks,
        }
