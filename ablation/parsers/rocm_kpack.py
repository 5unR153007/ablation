"""Pure-stdlib AMD ROCm 7.x KPAK v1 (.kpack) GPU kernel pack parser & bounded inspector.

Decodes the ROCm 7.x KPAK v1 container format (magic ``b'KPAK'``, 64-byte little-endian
header with ``version`` and ``toc_offset``, sequential ``<I`` length-prefixed Zstandard
HSACO code-object frames, and trailing MessagePack TOC mapping offloaded AMDGPU
``gfx*`` targets and ordinals).

Zero external dependencies (uses pure-stdlib MessagePack decoding and
``ablation.parsers.pkg_archives.decompress_zstd`` for bounded frame inspection).
Strict non-clinical computational research tooling; zero binary execution.
"""
from __future__ import annotations

import hashlib
import struct
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

KPAK_MAGIC = b"KPAK"
DEFAULT_MAX_KPACK_FRAME_BYTES = 256 * 1024 * 1024  # 256 MiB safety ceiling
_MAX_MSGPACK_DEPTH = 16


class RocmKpackError(ValueError):
    """Raised when a KPAK v1 container is malformed or violates safety ceilings."""


@dataclass(frozen=True)
class KpackFrame:
    ordinal: int
    offset: int
    compressed_size: int
    is_zstd: bool


@dataclass(frozen=True)
class KpackEntry:
    binary_key: str
    arch: str
    entry_type: str
    ordinal: int
    original_size: int
    target: str
    source_prefix: str
    frame_offset: int
    compressed_size: int


@dataclass(frozen=True)
class RocmKpackArchive:
    source: str
    size: int
    sha256: str
    version: int
    toc_offset: int
    toc_bytes: int
    frame_count: int
    format_version: int
    group_name: str
    gfx_arch_family: str
    gfx_arches: Tuple[str, ...] = field(default_factory=tuple)
    frames: Tuple[KpackFrame, ...] = field(default_factory=tuple)
    entries: Tuple[KpackEntry, ...] = field(default_factory=tuple)

    def to_dict(self, *, limit: int = 200) -> Dict[str, Any]:
        return {
            "source": self.source,
            "format": "rocm_kpack",
            "size": self.size,
            "sha256": self.sha256,
            "header_version": self.version,
            "format_version": self.format_version,
            "group_name": self.group_name,
            "gfx_arch_family": self.gfx_arch_family,
            "gfx_arches": list(self.gfx_arches),
            "toc_offset": f"0x{self.toc_offset:x}",
            "toc_bytes": self.toc_bytes,
            "frame_count": self.frame_count,
            "entry_count": len(self.entries),
            "total_original_bytes": sum(e.original_size for e in self.entries),
            "total_compressed_bytes": sum(f.compressed_size for f in self.frames),
            "entries": [
                {
                    "binary_key": e.binary_key,
                    "arch": e.arch,
                    "type": e.entry_type,
                    "ordinal": e.ordinal,
                    "original_size": e.original_size,
                    "compressed_size": e.compressed_size,
                    "frame_offset": f"0x{e.frame_offset:x}",
                    "target": e.target,
                    "source_prefix": e.source_prefix,
                }
                for e in self.entries[:limit]
            ],
        }


def is_rocm_kpack(data: bytes) -> bool:
    """Return True when ``data`` begins with a valid KPAK v1 header."""
    if len(data) < 68 or data[:4] != KPAK_MAGIC:
        return False
    ver, toc_off = struct.unpack_from("<IQ", data, 4)
    return ver >= 1 and 68 <= toc_off < len(data)


def _decode_msgpack(buf: bytes, pos: int = 0, depth: int = 0) -> Tuple[Any, int]:
    """Pure-stdlib bounded MessagePack decoder for KPAK TOC payloads."""
    if depth > _MAX_MSGPACK_DEPTH:
        raise RocmKpackError("MessagePack nesting depth exceeded")
    if pos >= len(buf):
        raise RocmKpackError(f"Truncated MessagePack at offset {pos}")
    b = buf[pos]
    pos += 1

    # Positive fixint (0x00..0x7f)
    if b <= 0x7F:
        return b, pos
    # Fixmap (0x80..0x8f)
    if 0x80 <= b <= 0x8F:
        n = b & 0x0F
        out: Dict[Any, Any] = {}
        for _ in range(n):
            k, pos = _decode_msgpack(buf, pos, depth + 1)
            v, pos = _decode_msgpack(buf, pos, depth + 1)
            out[k] = v
        return out, pos
    # Fixarray (0x90..0x9f)
    if 0x90 <= b <= 0x9F:
        n = b & 0x0F
        arr: List[Any] = []
        for _ in range(n):
            v, pos = _decode_msgpack(buf, pos, depth + 1)
            arr.append(v)
        return arr, pos
    # Fixstr (0xa0..0xbf)
    if 0xA0 <= b <= 0xBF:
        n = b & 0x1F
        if pos + n > len(buf):
            raise RocmKpackError("Truncated MessagePack fixstr")
        return buf[pos : pos + n].decode("utf-8", errors="replace"), pos + n
    # Negative fixint (0xe0..0xff)
    if b >= 0xE0:
        return b - 256, pos

    if b == 0xC0:
        return None, pos
    if b == 0xC2:
        return False, pos
    if b == 0xC3:
        return True, pos
    if b in (0xC4, 0xC5, 0xC6):  # bin8/16/32
        fmt = {0xC4: ">B", 0xC5: ">H", 0xC6: ">I"}[b]
        sz = struct.calcsize(fmt)
        if pos + sz > len(buf):
            raise RocmKpackError("Truncated MessagePack bin length")
        n = struct.unpack_from(fmt, buf, pos)[0]
        pos += sz
        if pos + n > len(buf):
            raise RocmKpackError("Truncated MessagePack bin data")
        return buf[pos : pos + n], pos + n
    if b in (0xCA, 0xCB):  # float32/64
        fmt = ">f" if b == 0xCA else ">d"
        sz = struct.calcsize(fmt)
        if pos + sz > len(buf):
            raise RocmKpackError("Truncated MessagePack float")
        return struct.unpack_from(fmt, buf, pos)[0], pos + sz
    if b in (0xCC, 0xCD, 0xCE, 0xCF, 0xD0, 0xD1, 0xD2, 0xD3):
        fmt = {
            0xCC: ">B", 0xCD: ">H", 0xCE: ">I", 0xCF: ">Q",
            0xD0: ">b", 0xD1: ">h", 0xD2: ">i", 0xD3: ">q",
        }[b]
        sz = struct.calcsize(fmt)
        if pos + sz > len(buf):
            raise RocmKpackError("Truncated MessagePack integer")
        return struct.unpack_from(fmt, buf, pos)[0], pos + sz
    if b in (0xD9, 0xDA, 0xDB):  # str8/16/32
        fmt = {0xD9: ">B", 0xDA: ">H", 0xDB: ">I"}[b]
        sz = struct.calcsize(fmt)
        if pos + sz > len(buf):
            raise RocmKpackError("Truncated MessagePack str length")
        n = struct.unpack_from(fmt, buf, pos)[0]
        pos += sz
        if pos + n > len(buf):
            raise RocmKpackError("Truncated MessagePack str data")
        return buf[pos : pos + n].decode("utf-8", errors="replace"), pos + n
    if b in (0xDC, 0xDD):  # array16/32
        fmt = ">H" if b == 0xDC else ">I"
        sz = struct.calcsize(fmt)
        if pos + sz > len(buf):
            raise RocmKpackError("Truncated MessagePack array length")
        n = struct.unpack_from(fmt, buf, pos)[0]
        pos += sz
        arr = []
        for _ in range(n):
            v, pos = _decode_msgpack(buf, pos, depth + 1)
            arr.append(v)
        return arr, pos
    if b in (0xDE, 0xDF):  # map16/32
        fmt = ">H" if b == 0xDE else ">I"
        sz = struct.calcsize(fmt)
        if pos + sz > len(buf):
            raise RocmKpackError("Truncated MessagePack map length")
        n = struct.unpack_from(fmt, buf, pos)[0]
        pos += sz
        out = {}
        for _ in range(n):
            k, pos = _decode_msgpack(buf, pos, depth + 1)
            v, pos = _decode_msgpack(buf, pos, depth + 1)
            out[k] = v
        return out, pos

    raise RocmKpackError(f"Unsupported MessagePack type byte 0x{b:02x} at offset {pos - 1}")


def parse_rocm_kpack(data: bytes, *, source: str = "<memory>") -> RocmKpackArchive:
    """Parse an AMD ROCm 7.x KPAK v1 container header, frame index, and MessagePack TOC."""
    if not is_rocm_kpack(data):
        raise RocmKpackError(f"{source}: not a valid ROCm KPAK v1 archive")
    sha = hashlib.sha256(data).hexdigest()
    ver, toc_off = struct.unpack_from("<IQ", data, 4)
    if toc_off < 68 or toc_off >= len(data):
        raise RocmKpackError(f"{source}: invalid toc_offset 0x{toc_off:x}")

    frame_count = struct.unpack_from("<I", data, 64)[0]
    frames: List[KpackFrame] = []
    pos = 68
    for ordinal in range(frame_count):
        if pos + 4 > toc_off:
            raise RocmKpackError(f"{source}: truncated frame table at ordinal {ordinal}")
        comp_sz = struct.unpack_from("<I", data, pos)[0]
        payload_off = pos + 4
        if payload_off + comp_sz > toc_off:
            raise RocmKpackError(
                f"{source}: frame {ordinal} exceeds toc_offset ({payload_off + comp_sz} > {toc_off})"
            )
        is_zstd = comp_sz >= 4 and data[payload_off : payload_off + 4] == b"\x28\xb5\x2f\xfd"
        frames.append(KpackFrame(ordinal=ordinal, offset=payload_off, compressed_size=comp_sz, is_zstd=is_zstd))
        pos = payload_off + comp_sz

    toc_obj, _ = _decode_msgpack(data[toc_off:], 0, 0)
    if not isinstance(toc_obj, dict):
        raise RocmKpackError(f"{source}: KPAK TOC root is not a MessagePack map")

    frame_by_ord = {f.ordinal: f for f in frames}
    entries: List[KpackEntry] = []
    raw_toc = toc_obj.get("toc")
    if isinstance(raw_toc, dict):
        for bin_key, arch_map in raw_toc.items():
            if not isinstance(arch_map, dict):
                continue
            for arch_name, meta in arch_map.items():
                if not isinstance(meta, dict):
                    continue
                ordinal = int(meta.get("ordinal", -1))
                fr = frame_by_ord.get(ordinal)
                inner_meta = meta.get("metadata") if isinstance(meta.get("metadata"), dict) else {}
                entries.append(
                    KpackEntry(
                        binary_key=str(bin_key),
                        arch=str(arch_name),
                        entry_type=str(meta.get("type", "")),
                        ordinal=ordinal,
                        original_size=int(meta.get("original_size", 0) or 0),
                        target=str(inner_meta.get("target", "")),
                        source_prefix=str(inner_meta.get("source_prefix", "")),
                        frame_offset=fr.offset if fr else 0,
                        compressed_size=fr.compressed_size if fr else 0,
                    )
                )
    entries.sort(key=lambda e: (e.ordinal, e.binary_key, e.arch))

    raw_arches = toc_obj.get("gfx_arches")
    arches = tuple(str(a) for a in raw_arches) if isinstance(raw_arches, list) else ()
    return RocmKpackArchive(
        source=source,
        size=len(data),
        sha256=sha,
        version=int(ver),
        toc_offset=int(toc_off),
        toc_bytes=len(data) - int(toc_off),
        frame_count=int(frame_count),
        format_version=int(toc_obj.get("format_version", 0) or 0),
        group_name=str(toc_obj.get("group_name", "")),
        gfx_arch_family=str(toc_obj.get("gfx_arch_family", "")),
        gfx_arches=arches,
        frames=tuple(frames),
        entries=tuple(entries),
    )


def extract_kpack_frame(
    data: bytes,
    ordinal: int,
    *,
    max_bytes: int = DEFAULT_MAX_KPACK_FRAME_BYTES,
) -> bytes:
    """Decompress and return a single HSACO frame by ``ordinal`` under strict byte bounds."""
    arc = parse_rocm_kpack(data)
    if ordinal < 0 or ordinal >= len(arc.frames):
        raise RocmKpackError(f"KPAK frame ordinal {ordinal} out of range (0..{len(arc.frames) - 1})")
    fr = arc.frames[ordinal]
    raw_frame = data[fr.offset : fr.offset + fr.compressed_size]
    if not fr.is_zstd:
        if len(raw_frame) > max_bytes:
            raise RocmKpackError(f"KPAK raw frame exceeds max_bytes ({max_bytes})")
        return raw_frame
    from ablation.parsers.pkg_archives import decompress_zstd

    return decompress_zstd(raw_frame, max_bytes=max_bytes)
