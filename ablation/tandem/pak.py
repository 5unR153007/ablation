"""Pure-stdlib Tandem / Compaq NonStop Kernel (NSK) PAK and Guardian BACKUP parser.

Parses Tandem PAK v1 archives (both short 10-byte and extended 54-byte ``0x0036``
headers), inflates all zlib-compressed Guardian BACKUP tape chunks with bounded
output ceilings, strips 10-byte Guardian BACKUP data-record framing, extracts
exact Guardian file codes (100 = TNS Object, 101 = EDIT Text, 700 = TNS/R
MIPS32-BE ELF, 800 = TNS/E IA64 ELF) and exact declared EOF byte lengths, and
provides traversal-, symlink-, overwrite-, and zip-bomb-safe extraction.
"""
from __future__ import annotations

import hashlib
import os
import re
import struct
import zlib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Tuple, Union

PAK_MAGIC = b"PAK "
DEFAULT_MAX_PAK_OUTPUT = 256 * 1024 * 1024
MAX_PAK_CHUNKS = 200_000
_SAFE_PART_RE = re.compile(r"^[A-Za-z0-9_$-]{1,32}$")

GUARDIAN_FILE_CODES: Dict[int, str] = {
    0: "unstructured",
    100: "tns_object",
    101: "guardian_edit",
    180: "oss_unstructured",
    700: "tnsr_mips32_elf",
    800: "tnse_ia64_elf",
}


class TandemPakError(ValueError):
    """Raised when a Tandem NonStop PAK or Guardian object fails validation."""


@dataclass(frozen=True)
class TandemGuardianMember:
    """One Guardian file unpacked from a Tandem PAK archive."""

    index: int
    guardian_path: str
    volume: str
    subvolume: str
    filename: str
    file_code: int
    file_kind: str
    declared_eof: int
    data_size: int
    chunk_count: int
    sha256: str
    head_hex: str
    data: bytes = field(repr=False)

    @property
    def relpath(self) -> str:
        vol = self.volume.lstrip("$") or "UNKNOWN"
        sub = self.subvolume or "ROOT"
        return f"{vol}/{sub}/{self.filename}"

    def to_dict(self) -> Dict[str, object]:
        return {
            "index": self.index,
            "guardian_path": self.guardian_path,
            "relpath": self.relpath,
            "volume": self.volume,
            "subvolume": self.subvolume,
            "filename": self.filename,
            "file_code": self.file_code,
            "file_kind": self.file_kind,
            "declared_eof": self.declared_eof,
            "data_size": self.data_size,
            "chunk_count": self.chunk_count,
            "sha256": self.sha256,
            "head_hex": self.head_hex,
        }


@dataclass
class TandemPakArchive:
    """Parsed Tandem NonStop PAK archive."""

    source: str
    file_size: int
    sha256: str
    version: int
    header_length: int
    decompressed_bytes: int
    zlib_chunk_count: int
    tape_label_count: int
    file_catalog_count: int
    members: List[TandemGuardianMember] = field(default_factory=list)

    def get_member(self, query: str) -> Optional[TandemGuardianMember]:
        q_up = query.strip().upper()
        for m in self.members:
            if (
                m.guardian_path.upper() == q_up
                or m.relpath.upper() == q_up
                or m.filename.upper() == q_up
            ):
                return m
        return None

    def to_dict(self, *, include_members: bool = True) -> Dict[str, object]:
        out: Dict[str, object] = {
            "source": self.source,
            "format": "tandem_nsk_pak",
            "file_size": self.file_size,
            "sha256": self.sha256,
            "version": self.version,
            "header_length": self.header_length,
            "decompressed_bytes": self.decompressed_bytes,
            "zlib_chunk_count": self.zlib_chunk_count,
            "tape_label_count": self.tape_label_count,
            "file_catalog_count": self.file_catalog_count,
            "member_count": len(self.members),
        }
        if include_members:
            out["members"] = [m.to_dict() for m in self.members]
        return out


def is_tandem_pak(data: bytes) -> bool:
    """Return True if *data* begins with the Tandem ``PAK `` header."""
    return len(data) >= 12 and data[:4] == PAK_MAGIC


def _sanitize_component(text: str, fallback: str) -> str:
    cleaned = text.strip().lstrip("$")
    if not cleaned or cleaned in (".", "..") or "/" in cleaned or "\\" in cleaned:
        return fallback
    if not _SAFE_PART_RE.match(cleaned):
        cleaned = re.sub(r"[^A-Za-z0-9_.-]", "_", cleaned)[:32]
    return cleaned or fallback


def _parse_guardian_path(rec: bytes) -> Tuple[str, str, str]:
    pos = 0x2E if (len(rec) >= 0x46 and rec[0x2E:0x2F] == b"$") else rec.find(b"$", 0x20, 0x50)
    if pos < 0 or pos + 24 > len(rec):
        return ("", "", "")
    raw = rec[pos : pos + 24]
    vol = raw[0:8].rstrip(b" \x00").decode("ascii", errors="replace")
    sub = raw[8:16].rstrip(b" \x00").decode("ascii", errors="replace")
    fn = raw[16:24].rstrip(b" \x00").decode("ascii", errors="replace")
    return (vol, sub, fn)


def parse_tandem_pak(
    data: bytes,
    *,
    source: str = "<memory>",
    max_output: int = DEFAULT_MAX_PAK_OUTPUT,
) -> TandemPakArchive:
    """Parse a Tandem NonStop PAK archive from *data* into memory with bounded output."""
    if not is_tandem_pak(data):
        raise TandemPakError(f"{source}: not a Tandem PAK archive (expected magic b'PAK ')")

    version = struct.unpack_from(">H", data, 4)[0]
    hdr_len = struct.unpack_from(">H", data, 8)[0]
    if hdr_len < 10 or hdr_len >= len(data):
        raise TandemPakError(f"{source}: invalid PAK header length {hdr_len}")

    pos = hdr_len
    zlib_chunks = 0
    total_decomp = 0
    tape_labels = 0
    file_catalogs = 0
    records: List[bytes] = []

    while pos + 2 <= len(data) and zlib_chunks < MAX_PAK_CHUNKS:
        clen = struct.unpack_from(">H", data, pos)[0]
        pos += 2
        if clen == 0xFFFF:
            continue
        if clen == 0 or pos + clen > len(data):
            break
        try:
            dobj = zlib.decompressobj()
            chunk = dobj.decompress(data[pos : pos + clen], max_output - total_decomp + 1)
            chunk += dobj.flush()
        except zlib.error as exc:
            raise TandemPakError(
                f"{source}: corrupt zlib chunk #{zlib_chunks} at 0x{pos:x}: {exc}"
            ) from exc
        total_decomp += len(chunk)
        if total_decomp > max_output:
            raise TandemPakError(
                f"{source}: decompressed PAK output exceeds max_output ({max_output} bytes)"
            )
        zlib_chunks += 1
        records.append(chunk)
        pos += clen + (clen & 1)

    members: List[TandemGuardianMember] = []
    cur_meta: Optional[Tuple[str, str, str, int, int]] = None
    cur_parts: List[bytes] = []

    def _flush() -> None:
        nonlocal cur_meta, cur_parts
        if cur_meta is None:
            return
        vol, sub, fn, fcode, decl_eof = cur_meta
        raw = b"".join(cur_parts)
        if decl_eof > 0 and decl_eof <= len(raw) and fcode in (100, 700, 800, 180):
            raw = raw[:decl_eof]
        kind = GUARDIAN_FILE_CODES.get(fcode, f"code_{fcode}")
        gpath = f"{vol}.{sub}.{fn}"
        members.append(
            TandemGuardianMember(
                index=len(members),
                guardian_path=gpath,
                volume=vol,
                subvolume=sub,
                filename=fn,
                file_code=fcode,
                file_kind=kind,
                declared_eof=decl_eof,
                data_size=len(raw),
                chunk_count=len(cur_parts),
                sha256=hashlib.sha256(raw).hexdigest(),
                head_hex=raw[:16].hex(),
                data=raw,
            )
        )
        cur_meta = None
        cur_parts = []

    for rec in records:
        if len(rec) == 200 and b"Tandem Archive Tape" in rec:
            _flush()
            tape_labels += 1
            continue
        if len(rec) == 222 and b"File Backup" in rec:
            _flush()
            file_catalogs += 1
            continue
        if len(rec) == 80:
            _flush()
            continue
        if len(rec) == 358 and b"$" in rec[0x20:0x50]:
            _flush()
            vol, sub, fn = _parse_guardian_path(rec)
            if fn:
                fcode = struct.unpack_from(">H", rec, 0x90)[0]
                eof1 = struct.unpack_from(">I", rec, 0x1E)[0]
                eof2 = struct.unpack_from(">I", rec, 0xEE)[0]
                decl_eof = eof1 if (eof1 > 0 and eof1 == eof2) else 0
                cur_meta = (vol, sub, fn, fcode, decl_eof)
            continue
        if cur_meta is not None:
            if (
                len(rec) > 10
                and struct.unpack_from(">H", rec, 2)[0] == len(rec)
                and struct.unpack_from(">H", rec, 8)[0] == 0x0005
            ):
                cur_parts.append(rec[10:])
            else:
                cur_parts.append(rec)

    _flush()

    return TandemPakArchive(
        source=source,
        file_size=len(data),
        sha256=hashlib.sha256(data).hexdigest(),
        version=version,
        header_length=hdr_len,
        decompressed_bytes=total_decomp,
        zlib_chunk_count=zlib_chunks,
        tape_label_count=tape_labels,
        file_catalog_count=file_catalogs,
        members=members,
    )


def read_tandem_pak(
    path: Union[str, Path],
    *,
    max_output: int = DEFAULT_MAX_PAK_OUTPUT,
) -> TandemPakArchive:
    """Read and parse a Tandem NonStop PAK archive from *path*."""
    p = Path(path)
    if not p.is_file():
        raise TandemPakError(f"Not a regular file: {p}")
    return parse_tandem_pak(p.read_bytes(), source=str(p), max_output=max_output)


def extract_tandem_pak(
    archive: TandemPakArchive,
    output_dir: Union[str, Path],
    *,
    overwrite: bool = False,
    max_total_bytes: int = DEFAULT_MAX_PAK_OUTPUT,
) -> List[Dict[str, object]]:
    """Safely extract all members of *archive* under *output_dir*."""
    out_dir = Path(output_dir)
    if out_dir.is_symlink():
        raise TandemPakError(f"Refusing to extract into symlink directory: {out_dir}")
    out_dir.mkdir(parents=True, exist_ok=True)
    root_real = os.path.realpath(str(out_dir))

    written: List[Dict[str, object]] = []
    total = 0
    for m in archive.members:
        vol = _sanitize_component(m.volume, "UNKNOWN")
        sub = _sanitize_component(m.subvolume, "ROOT")
        fn = _sanitize_component(m.filename, f"member_{m.index}")
        target = out_dir / vol / sub / fn
        # Check every ancestor between out_dir and target for symlinks
        for anc in (out_dir / vol, out_dir / vol / sub, target):
            if anc.is_symlink():
                raise TandemPakError(f"Refusing to traverse symlink: {anc}")
        target.parent.mkdir(parents=True, exist_ok=True)
        target_real = os.path.realpath(str(target))
        if os.path.commonpath([root_real, target_real]) != root_real:
            raise TandemPakError(f"Path traversal blocked for {m.guardian_path!r}")
        if target.exists() and not overwrite:
            raise TandemPakError(f"Refusing to overwrite existing file: {target}")
        total += len(m.data)
        if total > max_total_bytes:
            raise TandemPakError(f"Extraction ceiling exceeded ({total} > {max_total_bytes} bytes)")
        target.write_bytes(m.data)
        written.append(
            {
                "guardian_path": m.guardian_path,
                "path": str(target),
                "file_code": m.file_code,
                "file_kind": m.file_kind,
                "size": len(m.data),
                "sha256": m.sha256,
            }
        )
    return written
