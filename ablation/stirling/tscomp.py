"""Pure-stdlib Stirling Technologies TSComp (0x655D138C) parser and unpacker."""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
from pathlib import Path
import re
import struct

from .dcl import DEFAULT_MAX_OUTPUT, StirlingError, dcl_explode

TSCOMP_MAGIC = b"\x65\x5d\x13\x8c"
MAX_TSCOMP_INPUT_BYTES = 256 * 1024 * 1024
_SAFE_NAME_RE = re.compile(r"^[A-Za-z0-9._$#@~+!() -]+$")


@dataclass(frozen=True)
class TsCompArchive:
    source: str
    sha256: str
    version: int
    flags: int
    compressed_size: int
    dos_date: int
    dos_time: int
    original_name: str
    payload_offset: int
    payload: bytes

    def decompress(self, *, max_output: int = DEFAULT_MAX_OUTPUT) -> bytes:
        return dcl_explode(self.payload, max_output=max_output)

    def to_dict(self, *, include_decompressed_hash: bool = False, max_output: int = DEFAULT_MAX_OUTPUT) -> dict:
        result = {
            "source": self.source,
            "sha256": self.sha256,
            "format": "Stirling TSComp (0x655D138C)",
            "version": self.version,
            "flags": self.flags,
            "original_name": self.original_name,
            "compressed_size": self.compressed_size,
            "payload_offset": self.payload_offset,
            "dos_date": self.dos_date,
            "dos_time": self.dos_time,
        }
        if include_decompressed_hash:
            raw = self.decompress(max_output=max_output)
            result["uncompressed_size"] = len(raw)
            result["uncompressed_sha256"] = hashlib.sha256(raw).hexdigest()
        return result


def _safe_filename(name: str) -> str:
    clean = name.replace("\\", "/").split("/")[-1].strip()
    if not clean or clean in (".", "..") or not _SAFE_NAME_RE.fullmatch(clean):
        raise StirlingError(f"unsafe TSComp filename: {name!r}")
    return clean


def parse_tscomp(data: bytes, source: str = "<bytes>") -> TsCompArchive:
    """Parse a Stirling TSComp (0x655D138C) compressed single-file container."""
    if len(data) < 0x20 or data[:4] != TSCOMP_MAGIC:
        raise StirlingError("input is not a Stirling TSComp (0x655D138C) file")
    version, flags = struct.unpack_from("<HH", data, 0x04)
    compressed_size = struct.unpack_from("<I", data, 0x0E)[0]
    dos_date, dos_time = struct.unpack_from("<HH", data, 0x16)
    name_len = data[0x1C]
    name_end = 0x1D + name_len
    if name_len == 0 or name_end + 1 > len(data):
        raise StirlingError(f"invalid TSComp filename length: {name_len}")
    original_name = data[0x1D:name_end].decode("ascii", errors="replace")
    payload_offset = name_end + 1  # NUL terminator follows filename
    if payload_offset + compressed_size > len(data):
        raise StirlingError(
            f"truncated TSComp payload: offset={payload_offset} size={compressed_size} file_len={len(data)}"
        )
    payload = data[payload_offset:payload_offset + compressed_size]
    return TsCompArchive(
        source=source,
        sha256=hashlib.sha256(data).hexdigest(),
        version=version,
        flags=flags,
        compressed_size=compressed_size,
        dos_date=dos_date,
        dos_time=dos_time,
        original_name=original_name,
        payload_offset=payload_offset,
        payload=payload,
    )


def read_tscomp(path: str | Path, *, max_input_bytes: int = MAX_TSCOMP_INPUT_BYTES) -> TsCompArchive:
    p = Path(path)
    size = p.stat().st_size
    if max_input_bytes < 1 or size > max_input_bytes:
        raise StirlingError(f"TSComp input {size} B exceeds max_input_bytes={max_input_bytes}")
    return parse_tscomp(p.read_bytes(), str(p))


def extract_tscomp(
    archive: TsCompArchive,
    output_directory: str | Path,
    *,
    overwrite: bool = False,
    max_output: int = DEFAULT_MAX_OUTPUT,
) -> dict:
    """Decompress and safely write a TSComp member into output_directory."""
    root = Path(output_directory)
    if root.is_symlink():
        raise StirlingError(f"refusing to extract into symlink directory: {root}")
    root.mkdir(parents=True, exist_ok=True)
    resolved_root = root.resolve()
    safe_name = _safe_filename(archive.original_name)
    dest = root / safe_name
    if dest.is_symlink():
        raise StirlingError(f"refusing to follow symlink destination: {dest}")
    resolved_dest = dest.resolve()
    if resolved_root not in resolved_dest.parents:
        raise StirlingError(f"TSComp output escaped root directory: {archive.original_name!r}")
    if dest.exists():
        if dest.is_dir():
            raise StirlingError(f"destination is a directory: {dest}")
        if not overwrite:
            raise StirlingError(f"destination already exists: {dest}")
    raw = archive.decompress(max_output=max_output)
    dest.write_bytes(raw)
    return {
        "source": archive.source,
        "original_name": archive.original_name,
        "output": str(dest),
        "compressed_size": archive.compressed_size,
        "uncompressed_size": len(raw),
        "sha256": hashlib.sha256(raw).hexdigest(),
    }
