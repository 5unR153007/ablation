"""Pure-stdlib seekable streaming parser and safe extractor for IBM 4690 .DAT containers."""
from __future__ import annotations

from dataclasses import dataclass
import io
import os
from pathlib import Path
import struct
from typing import BinaryIO

DAT_MAGIC_PLAIN = 0x98765432
DAT_MAGIC_PACKED = 0x98765AA5
RRR_PREFIX = b"\xa5\x5aRRR"
VALID_MEMBER_KINDS = frozenset({0x44, 0x4D, 0xE7, 0xF8})

MEMBER_HEADER_STRUCT = struct.Struct("<13sBIII4sH6B")
MEMBER_HEADER_SIZE = MEMBER_HEADER_STRUCT.size  # 38 bytes

DEFAULT_MAX_OUTPUT = 256 * 1024 * 1024
DEFAULT_MAX_FILES = 10000
_COPY_CHUNK = 65536


class FlexOsDatError(ValueError):
    """Raised when an input is not a valid IBM 4690 .DAT container or fails safety checks."""


@dataclass(frozen=True)
class FlexOsDatMember:
    index: int
    name: str
    kind: int
    uncompressed_size: int
    compressed_size: int
    chunk_size: int
    flags: bytes
    timestamp: str
    header_offset: int
    payload_offset: int
    payload_size: int
    storage_kind: str
    has_rrr_prefix: bool
    is_split_head: bool
    is_split_continuation: bool

    def to_dict(self) -> dict[str, object]:
        return {
            "index": self.index,
            "name": self.name,
            "kind": self.kind,
            "uncompressed_size": self.uncompressed_size,
            "compressed_size": self.compressed_size,
            "chunk_size": self.chunk_size,
            "flags_hex": self.flags.hex(),
            "timestamp": self.timestamp,
            "header_offset": self.header_offset,
            "payload_offset": self.payload_offset,
            "payload_size": self.payload_size,
            "storage_kind": self.storage_kind,
            "has_rrr_prefix": self.has_rrr_prefix,
            "is_split_head": self.is_split_head,
            "is_split_continuation": self.is_split_continuation,
        }


@dataclass(frozen=True)
class FlexOsDatArchive:
    source: str
    magic: int
    variant: str
    entry_count: int
    header_ext: bytes
    total_size: int
    members: tuple[FlexOsDatMember, ...]

    def to_dict(self, *, include_members: bool = True) -> dict[str, object]:
        raw_count = sum(1 for m in self.members if m.storage_kind == "raw_bytes")
        compressed_count = sum(1 for m in self.members if m.storage_kind == "opaque_compressed_bytes")
        rrr_count = sum(1 for m in self.members if m.has_rrr_prefix)
        split_count = sum(1 for m in self.members if m.is_split_head or m.is_split_continuation)
        payload: dict[str, object] = {
            "source": self.source,
            "magic": f"0x{self.magic:08x}",
            "variant": self.variant,
            "entry_count": self.entry_count,
            "header_ext_hex": self.header_ext.hex(),
            "total_size": self.total_size,
            "counts": {
                "members": len(self.members),
                "raw_bytes": raw_count,
                "opaque_compressed_bytes": compressed_count,
                "adx_rrr": rrr_count,
                "split_chunks": split_count,
            },
            "total_uncompressed_bytes": sum(m.uncompressed_size for m in self.members),
            "total_payload_bytes": sum(m.payload_size for m in self.members),
        }
        if include_members:
            payload["members"] = [m.to_dict() for m in self.members]
        return payload


class BoundedSubStream:
    """Seekable read-only window over a contiguous slice of an existing BinaryIO stream."""

    def __init__(self, stream: BinaryIO, start: int, size: int) -> None:
        if start < 0 or size < 0:
            raise FlexOsDatError("Invalid stream bounds")
        self._stream = stream
        self._start = start
        self._size = size
        self._pos = 0

    @property
    def size(self) -> int:
        return self._size

    def tell(self) -> int:
        return self._pos

    def seek(self, offset: int, whence: int = io.SEEK_SET) -> int:
        if whence == io.SEEK_SET:
            target = offset
        elif whence == io.SEEK_CUR:
            target = self._pos + offset
        elif whence == io.SEEK_END:
            target = self._size + offset
        else:
            raise ValueError(f"Unsupported whence: {whence}")
        if target < 0:
            raise ValueError("Negative seek position")
        self._pos = min(target, self._size)
        return self._pos

    def read(self, size: int = -1) -> bytes:
        remaining = max(0, self._size - self._pos)
        to_read = remaining if size < 0 else min(size, remaining)
        if to_read == 0:
            return b""
        self._stream.seek(self._start + self._pos, io.SEEK_SET)
        chunk = self._stream.read(to_read)
        self._pos += len(chunk)
        return chunk


def is_4690_dat(data: bytes) -> bool:
    """Return True if *data* starts with a plausible IBM 4690 .DAT header."""
    if not isinstance(data, (bytes, bytearray, memoryview)) or len(data) < 6:
        return False
    magic, entry_count = struct.unpack_from("<IH", data, 0)
    if magic not in (DAT_MAGIC_PLAIN, DAT_MAGIC_PACKED):
        return False
    hdr_size = 6 if magic == DAT_MAGIC_PLAIN else 12
    if len(data) < hdr_size:
        return False
    if entry_count == 0:
        return len(data) == hdr_size
    if len(data) < hdr_size + MEMBER_HEADER_SIZE:
        return False
    raw_name, kind, _u, _c, _c2, _fl, yr, mo, dy, hr, mn, sc, _pad = MEMBER_HEADER_STRUCT.unpack_from(
        data, hdr_size
    )
    if kind not in VALID_MEMBER_KINDS:
        return False
    name_bytes = raw_name.split(b"\x00", 1)[0]
    if not name_bytes or any(b < 0x20 or b >= 0x7F for b in name_bytes):
        return False
    if not (1970 <= yr <= 2100 and 1 <= mo <= 12 and 1 <= dy <= 31 and hr <= 23 and mn <= 59 and sc <= 59):
        return False
    return True


def _stream_total_size(stream: BinaryIO) -> int:
    cur = stream.tell()
    stream.seek(0, io.SEEK_END)
    end = stream.tell()
    stream.seek(cur, io.SEEK_SET)
    return end


def _read_exact(stream: BinaryIO, n: int, what: str) -> bytes:
    buf = stream.read(n)
    if len(buf) != n:
        raise FlexOsDatError(f"Truncated {what}: expected {n} bytes, got {len(buf)}")
    return buf


def parse_4690_dat_stream(
    stream: BinaryIO,
    source: str = "<stream>",
    *,
    total_size: int | None = None,
) -> FlexOsDatArchive:
    """Parse an IBM 4690 .DAT container from a seekable binary stream without buffering payloads."""
    if total_size is None:
        total_size = _stream_total_size(stream)
    if total_size < 6:
        raise FlexOsDatError(f"Input too small ({total_size} bytes) to be an IBM 4690 .DAT archive")

    stream.seek(0, io.SEEK_SET)
    head6 = _read_exact(stream, 6, "DAT file header")
    magic, entry_count = struct.unpack("<IH", head6)
    if magic == DAT_MAGIC_PLAIN:
        variant = "plain_0x98765432"
        header_ext = b""
        pos = 6
    elif magic == DAT_MAGIC_PACKED:
        if total_size < 12:
            raise FlexOsDatError("Truncated 0x98765AA5 DAT header")
        header_ext = _read_exact(stream, 6, "DAT extended header")
        variant = "packed_0x98765aa5"
        pos = 12
    else:
        raise FlexOsDatError(f"Unknown IBM 4690 .DAT magic 0x{magic:08x} in {source}")

    members: list[FlexOsDatMember] = []
    for idx in range(entry_count):
        if pos + MEMBER_HEADER_SIZE > total_size:
            raise FlexOsDatError(
                f"Truncated member header {idx}/{entry_count} at offset {pos} in {source}"
            )
        stream.seek(pos, io.SEEK_SET)
        hdr_bytes = _read_exact(stream, MEMBER_HEADER_SIZE, f"member {idx} header")
        raw_name, kind, uncomp, comp, chunk, flags, yr, mo, dy, hr, mn, sc, _pad = MEMBER_HEADER_STRUCT.unpack(
            hdr_bytes
        )
        if kind not in VALID_MEMBER_KINDS:
            raise FlexOsDatError(f"Unknown member kind 0x{kind:02x} at member {idx} in {source}")
        name_bytes = raw_name.split(b"\x00", 1)[0]
        if not name_bytes or any(b < 0x20 or b >= 0x7F for b in name_bytes):
            raise FlexOsDatError(f"Invalid member name at index {idx} in {source}")
        if not (1970 <= yr <= 2100 and 1 <= mo <= 12 and 1 <= dy <= 31 and hr <= 23 and mn <= 59 and sc <= 59):
            raise FlexOsDatError(
                f"Invalid timestamp ({yr:04d}-{mo:02d}-{dy:02d} {hr:02d}:{mn:02d}:{sc:02d}) "
                f"at member {idx} ({name_bytes.decode('ascii')}) in {source}"
            )

        name = name_bytes.decode("ascii")
        timestamp = f"{yr:04d}-{mo:02d}-{dy:02d}T{hr:02d}:{mn:02d}:{sc:02d}"
        payload_start = pos + MEMBER_HEADER_SIZE

        prefix = stream.read(5)
        has_rrr = prefix == RRR_PREFIX
        payload_size = (5 + chunk) if has_rrr else chunk

        if payload_start + payload_size > total_size:
            raise FlexOsDatError(
                f"Member {idx} ({name}) payload overflows archive "
                f"({payload_start} + {payload_size} > {total_size}) in {source}"
            )

        is_split_continuation = (chunk < comp) and (flags[2] >= 2)
        is_split_head = (chunk < comp) and not is_split_continuation

        if has_rrr or is_split_head or is_split_continuation or (comp != uncomp):
            storage_kind = "opaque_compressed_bytes"
        else:
            storage_kind = "raw_bytes"

        members.append(
            FlexOsDatMember(
                index=idx,
                name=name,
                kind=kind,
                uncompressed_size=uncomp,
                compressed_size=comp,
                chunk_size=chunk,
                flags=flags,
                timestamp=timestamp,
                header_offset=pos,
                payload_offset=payload_start,
                payload_size=payload_size,
                storage_kind=storage_kind,
                has_rrr_prefix=has_rrr,
                is_split_head=is_split_head,
                is_split_continuation=is_split_continuation,
            )
        )
        pos = payload_start + payload_size
        stream.seek(pos, io.SEEK_SET)

    if pos != total_size:
        raise FlexOsDatError(
            f"Trailing unparsed bytes in {source}: parsed to {pos}, archive size is {total_size}"
        )

    return FlexOsDatArchive(
        source=source,
        magic=magic,
        variant=variant,
        entry_count=entry_count,
        header_ext=header_ext,
        total_size=total_size,
        members=tuple(members),
    )


def parse_4690_dat(source_or_bytes: bytes | bytearray | memoryview | str | Path) -> FlexOsDatArchive:
    """Parse an IBM 4690 .DAT container from bytes or a filesystem path using seekable I/O."""
    if isinstance(source_or_bytes, (bytes, bytearray, memoryview)):
        raw = bytes(source_or_bytes)
        return parse_4690_dat_stream(io.BytesIO(raw), source="<bytes>", total_size=len(raw))
    path = Path(source_or_bytes)
    size = path.stat().st_size
    with path.open("rb") as fh:
        return parse_4690_dat_stream(fh, source=str(path), total_size=size)


def _validate_safe_relpath(name: str) -> Path:
    if not name or "\x00" in name:
        raise FlexOsDatError(f"Unsafe member path: {name!r}")
    if name.startswith(("/", "\\")) or (len(name) >= 2 and name[1] == ":"):
        raise FlexOsDatError(f"Absolute member path forbidden: {name!r}")
    norm = name.replace("\\", "/")
    parts = [p for p in norm.split("/") if p]
    if not parts or any(p in (".", "..") for p in parts):
        raise FlexOsDatError(f"Path traversal forbidden in member path: {name!r}")
    return Path(*parts)


def _ensure_safe_output_dir(output_dir: Path) -> Path:
    # Check existing components of output_dir for symlinks before creating anything.
    probe = Path(output_dir.anchor) if output_dir.is_absolute() else Path(".")
    for part in output_dir.parts:
        if part in (output_dir.anchor, ".", ""):
            continue
        probe = probe / part
        if probe.is_symlink():
            raise FlexOsDatError(f"Symlink component not allowed in output path: {probe}")
    output_dir.mkdir(parents=True, exist_ok=True)
    if output_dir.is_symlink():
        raise FlexOsDatError(f"Output directory cannot be a symlink: {output_dir}")
    return output_dir.resolve()


def _extract_from_stream(
    archive: FlexOsDatArchive,
    stream: BinaryIO,
    output_dir: str | Path,
    *,
    overwrite: bool = False,
    skip_compressed: bool = False,
    max_output: int = DEFAULT_MAX_OUTPUT,
    max_files: int = DEFAULT_MAX_FILES,
) -> list[dict[str, object]]:
    if max_output < 0 or max_files < 0:
        raise FlexOsDatError("max_output and max_files must be non-negative")
    out_base = Path(output_dir)
    root = _ensure_safe_output_dir(out_base)

    if len(archive.members) > max_files:
        raise FlexOsDatError(
            f"Archive contains {len(archive.members)} members, exceeding max_files={max_files}"
        )

    extracted: list[dict[str, object]] = []
    planned: list[tuple[FlexOsDatMember, Path, Path]] = []
    planned_bytes = 0

    for member in archive.members:
        rel = _validate_safe_relpath(member.name)
        dest = (root / rel).resolve()
        try:
            dest.relative_to(root)
        except ValueError as err:
            raise FlexOsDatError(f"Resolved member escapes output directory: {member.name!r}") from err

        if member.storage_kind != "raw_bytes":
            if not skip_compressed:
                raise FlexOsDatError(
                    f"Fail-closed: member {member.name!r} uses opaque compression ({member.storage_kind}); "
                    "pass skip_compressed=True to extract raw members only"
                )
            continue

        if planned_bytes + member.payload_size > max_output:
            raise FlexOsDatError(
                f"Extraction exceeds max_output={max_output} bytes at {member.name!r}"
            )
        planned_bytes += member.payload_size
        planned.append((member, rel, dest))

    planned_by_idx = {m.index: (rel, dest) for m, rel, dest in planned}

    for member in archive.members:
        if member.storage_kind != "raw_bytes":
            extracted.append(
                {
                    "index": member.index,
                    "name": member.name,
                    "status": "skipped_compressed",
                    "storage_kind": member.storage_kind,
                    "has_rrr_prefix": member.has_rrr_prefix,
                    "bytes_written": 0,
                }
            )
            continue

        rel, dest = planned_by_idx[member.index]

        # Ensure parent dirs are non-symlink
        cur = root
        for part in rel.parts[:-1]:
            cur = cur / part
            if cur.is_symlink():
                raise FlexOsDatError(f"Symlink parent directory not allowed: {cur}")
            cur.mkdir(exist_ok=True)

        if dest.is_symlink():
            raise FlexOsDatError(f"Refusing to overwrite symlink destination: {dest}")
        if dest.exists() and not overwrite:
            raise FlexOsDatError(f"Destination already exists (use overwrite=True): {dest}")

        tmp_dest = dest.with_name(dest.name + ".tmp")
        if tmp_dest.is_symlink():
            raise FlexOsDatError(f"Refusing to use symlink temp path: {tmp_dest}")

        stream.seek(member.payload_offset, io.SEEK_SET)
        remaining = member.payload_size
        with tmp_dest.open("wb") as out_fh:
            while remaining > 0:
                chunk = stream.read(min(_COPY_CHUNK, remaining))
                if not chunk:
                    raise FlexOsDatError(f"Unexpected EOF reading payload for {member.name!r}")
                out_fh.write(chunk)
                remaining -= len(chunk)
        os.replace(tmp_dest, dest)

        extracted.append(
            {
                "index": member.index,
                "name": member.name,
                "rel_path": rel.as_posix(),
                "status": "extracted",
                "output_path": str(out_base / rel),
                "storage_kind": member.storage_kind,
                "bytes_written": member.payload_size,
            }
        )

    return extracted


def extract_4690_dat(
    source_or_bytes: bytes | bytearray | memoryview | str | Path | BinaryIO,
    output_dir: str | Path,
    *,
    overwrite: bool = False,
    skip_compressed: bool = False,
    max_output: int = DEFAULT_MAX_OUTPUT,
    max_files: int = DEFAULT_MAX_FILES,
    total_size: int | None = None,
    source_name: str = "<stream>",
) -> list[dict[str, object]]:
    """Safely extract raw members from an IBM 4690 .DAT archive, failing closed on compressed data."""
    if isinstance(source_or_bytes, (bytes, bytearray, memoryview)):
        raw = bytes(source_or_bytes)
        bio = io.BytesIO(raw)
        archive = parse_4690_dat_stream(bio, source="<bytes>", total_size=len(raw))
        return _extract_from_stream(
            archive,
            bio,
            output_dir,
            overwrite=overwrite,
            skip_compressed=skip_compressed,
            max_output=max_output,
            max_files=max_files,
        )
    if isinstance(source_or_bytes, (str, Path)):
        path = Path(source_or_bytes)
        size = path.stat().st_size
        with path.open("rb") as fh:
            archive = parse_4690_dat_stream(fh, source=str(path), total_size=size)
            return _extract_from_stream(
                archive,
                fh,
                output_dir,
                overwrite=overwrite,
                skip_compressed=skip_compressed,
                max_output=max_output,
                max_files=max_files,
            )
    # Seekable BinaryIO / BoundedSubStream
    archive = parse_4690_dat_stream(source_or_bytes, source=source_name, total_size=total_size)
    return _extract_from_stream(
        archive,
        source_or_bytes,
        output_dir,
        overwrite=overwrite,
        skip_compressed=skip_compressed,
        max_output=max_output,
        max_files=max_files,
    )
