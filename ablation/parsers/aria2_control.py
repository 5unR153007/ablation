"""Pure-stdlib aria2 (.aria2) control-file parser and partial-archive stream recovery.

Parses aria2 v1 binary control files (version, extension flags, info-hash, piece length,
total length, upload length, bitfield) to compute exact completion percentages, contiguous
valid prefix lengths, and missing-piece ranges without executing external tools.
"""
from __future__ import annotations

import hashlib
import struct
import tarfile
import zlib
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple, Union


class Aria2ControlError(ValueError):
    """Raised on malformed .aria2 control files."""


def parse_aria2_bytes(data: bytes, source: str = "<memory>") -> Dict[str, Any]:
    if len(data) < 34:
        raise Aria2ControlError(f"aria2 control file truncated ({len(data)} bytes)")
    ver, ext, ih_len = struct.unpack_from(">HII", data, 0)
    if ver != 1:
        raise Aria2ControlError(f"Unsupported aria2 control version: {ver}")
    off = 10 + ih_len
    if off + 24 > len(data):
        raise Aria2ControlError("aria2 control header truncated after info-hash")
    info_hash = data[10:off].hex()
    piece_len, total_len, upload_len, bf_len = struct.unpack_from(">IQQI", data, off)
    if piece_len == 0:
        raise Aria2ControlError("aria2 piece_length is zero")
    bf_start = off + 24
    if bf_start + bf_len > len(data):
        raise Aria2ControlError("aria2 bitfield truncated")
    bf = data[bf_start : bf_start + bf_len]
    total_pieces = (total_len + piece_len - 1) // piece_len if total_len > 0 else 0
    have_pieces = 0
    first_missing: Optional[int] = None
    missing_ranges: List[Tuple[int, int]] = []
    in_gap = False
    gap_start = 0

    for i in range(total_pieces):
        byte_idx = i // 8
        bit_set = bool(byte_idx < len(bf) and (bf[byte_idx] & (0x80 >> (i % 8))))
        if bit_set:
            have_pieces += 1
            if in_gap:
                missing_ranges.append((gap_start, i - 1))
                in_gap = False
        else:
            if first_missing is None:
                first_missing = i
            if not in_gap:
                gap_start = i
                in_gap = True
    if in_gap:
        missing_ranges.append((gap_start, total_pieces - 1))

    contiguous_valid_bytes = total_len if first_missing is None else min(total_len, first_missing * piece_len)
    return {
        "source": source,
        "sha256": hashlib.sha256(data).hexdigest(),
        "version": ver,
        "extension": ext,
        "info_hash_len": ih_len,
        "info_hash": info_hash,
        "piece_length": piece_len,
        "total_length": total_len,
        "upload_length": upload_len,
        "total_pieces": total_pieces,
        "downloaded_pieces": have_pieces,
        "missing_pieces": total_pieces - have_pieces,
        "completion_pct": round(100.0 * have_pieces / max(1, total_pieces), 2) if total_pieces else 100.0,
        "complete": have_pieces == total_pieces,
        "first_missing_piece": first_missing,
        "contiguous_valid_bytes": contiguous_valid_bytes,
        "missing_ranges": missing_ranges[:32],
    }


def parse_aria2_file(path: Union[str, Path]) -> Dict[str, Any]:
    p = Path(path)
    return parse_aria2_bytes(p.read_bytes(), source=str(p))


def stream_partial_targz(path: Union[str, Path], max_members: int = 250_000) -> Dict[str, Any]:
    """Stream-inventory a potentially truncated/partial .tar.gz up to the first stream gap."""
    p = Path(path)
    files = 0
    total_bytes = 0
    stop_reason = ""
    sample: List[Dict[str, Any]] = []
    try:
        with tarfile.open(p, "r|gz") as tf:
            for m in tf:
                if not m.isfile():
                    continue
                files += 1
                total_bytes += m.size
                if len(sample) < 40:
                    sample.append({"name": m.name, "size": m.size})
                if files >= max_members:
                    break
    except (EOFError, tarfile.TarError, OSError, zlib.error) as exc:
        stop_reason = str(exc)
    return {
        "source": str(p),
        "recovered_files": files,
        "recovered_bytes": total_bytes,
        "truncated": bool(stop_reason),
        "stop_reason": stop_reason,
        "sample": sample,
    }


def main_aria2(argv: Optional[Sequence[str]] = None) -> int:
    import argparse
    import json

    ap = argparse.ArgumentParser(prog="ablation aria2", description="Pure-stdlib .aria2 control-file & partial-archive analyzer")
    ap.add_argument("control_file", help="Path to .aria2 control file")
    args = ap.parse_args(list(argv) if argv is not None else None)
    print(json.dumps(parse_aria2_file(args.control_file), indent=2))
    return 0
