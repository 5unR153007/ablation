"""Pure-stdlib RPM, DEB, Zstandard (.zst), HP-UX shar/SD-UX depot, and safe sparse-tar parsers.

Closes key IBM-RE packaging gaps with zero external subprocess dependencies:
  - RPM v3/v4 lead + signature/main header tags + gzip/bzip2/xz/lzma-alone/zstd CPIO payload
  - Debian ``.deb`` (``!<arch>\\n``) control & data archive unpacking (.gz/.bz2/.xz/.zst/.lzma)
  - Bounded streaming Zstandard (``.zst``) via Python 3.14 stdlib ``compression.zstd``
  - Pure-static UNIX/HP-UX ``shar`` shell archive unpacker (``begin <mode> <file>`` uuencode
    with optional ``compress(1)`` ``.Z`` LZW decompression, plus ``sed``/``cat`` heredocs;
    never executes shell commands) with SD-UX ``.depot`` detection
  - Safe tar / compressed-tar audit & extraction with sparse-file and compression-ratio bomb
    guards (catches templates like IBM SDMC ``dvmdisk2.tar.gz`` 344 KB -> 80.53 GB safely)

Static analysis only; all extractions enforce strict path-traversal and byte-ceiling guards.
"""
from __future__ import annotations

import argparse
import binascii
import bz2
import gzip
import hashlib
import io
import json
import lzma
import os
import re
import struct
import sys
import tarfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Tuple

try:
    from compression import zstd as _stdlib_zstd  # Python 3.14+ stdlib
except ImportError:
    _stdlib_zstd = None  # type: ignore[assignment]

from ablation.dynix.cpio import CpioEntry, parse_cpio
from ablation.dynix.lzw import decompress_z


DEFAULT_MAX_PKG_BYTES = 256 * 1024 * 1024
DEFAULT_MAX_MEMBER_BYTES = 256 * 1024 * 1024
DEFAULT_MAX_EXPANSION_RATIO = 500.0

RPM_MAGIC = b"\xed\xab\xee\xdb"
RPM_HDR_MAGIC = b"\x8e\xad\xe8\x01"
AR_MAGIC = b"!<arch>\n"
ZSTD_MAGIC = b"\x28\xb5\x2f\xfd"
SVR4_DATASTREAM_MAGIC = b"# PaCkAgE DaTaStReAm"

# Canonical RPM Main Header tags (rpmtag.h)
RPM_TAG_NAMES: Dict[int, str] = {
    1000: "name",
    1001: "version",
    1002: "release",
    1003: "epoch",
    1004: "summary",
    1006: "buildtime",
    1007: "buildhost",
    1009: "size",
    1011: "vendor",
    1014: "license",
    1021: "os",
    1022: "arch",
    1124: "payloadformat",
    1125: "payloadcompressor",
    1126: "payloadflags",
}


class PkgArchiveError(ValueError):
    """Raised on malformed, unsafe, or unsupported RPM/DEB/zst/shar/tar archives."""


def _safe_rel_path(name: str) -> str:
    cleaned = name.strip().replace("\\", "/")
    while cleaned.startswith("./"):
        cleaned = cleaned[2:]
    cleaned = cleaned.lstrip("/")
    parts = [p for p in cleaned.split("/") if p not in ("", ".")]
    if not parts or any(p == ".." for p in parts):
        raise PkgArchiveError(f"Unsafe archive member path: {name!r}")
    return "/".join(parts)


def _write_safe_file(out_root: Path, root_real: Path, rel_path: str, payload: bytes, overwrite: bool) -> Path:
    safe_rel = _safe_rel_path(rel_path)
    dest = (out_root / safe_rel).resolve()
    if not str(dest).startswith(str(root_real) + os.sep):
        raise PkgArchiveError(f"Member escapes output root: {rel_path!r}")
    if dest.exists() and not overwrite:
        raise PkgArchiveError(f"Refusing to overwrite without --overwrite: {dest}")
    dest.parent.mkdir(parents=True, exist_ok=True)
    flags = os.O_WRONLY | os.O_CREAT | (os.O_TRUNC if overwrite else os.O_EXCL)
    fd = os.open(str(dest), flags, 0o644)
    with os.fdopen(fd, "wb") as fh:
        fh.write(payload)
    return dest


# ── Bounded streaming decompression (gzip / bz2 / xz / lzma-alone / zstd / LZW) ──


def decompress_zstd(data: bytes, *, max_bytes: int = DEFAULT_MAX_PKG_BYTES) -> bytes:
    """Decompress a Zstandard stream with an explicit output byte ceiling."""
    if not data.startswith(ZSTD_MAGIC):
        raise PkgArchiveError(f"Not a Zstandard stream (magic={data[:4].hex()})")
    if _stdlib_zstd is None:
        raise PkgArchiveError("Zstandard decompression requires Python 3.14+ compression.zstd")
    dec = _stdlib_zstd.ZstdDecompressor()
    out = bytearray()
    view = memoryview(data)
    step = 1024 * 1024
    pos = 0
    while pos < len(view):
        chunk = dec.decompress(view[pos:pos + step], max_length=max_bytes - len(out) + 1)
        out.extend(chunk)
        if len(out) > max_bytes:
            raise PkgArchiveError(f"Zstandard output exceeds max_bytes ({max_bytes})")
        pos += step
        if dec.eof:
            break
    return bytes(out)


def _decompress_bounded(data: bytes, *, max_bytes: int = DEFAULT_MAX_PKG_BYTES) -> Tuple[str, bytes]:
    """Auto-detect and decompress gzip/bzip2/xz/lzma-alone/zstd/LZW with byte ceiling."""
    if not data:
        return "none", b""
    if data[:2] == b"\x1f\x8b":
        out = bytearray()
        with gzip.GzipFile(fileobj=io.BytesIO(data)) as gz:
            while True:
                blk = gz.read(1024 * 1024)
                if not blk:
                    break
                out.extend(blk)
                if len(out) > max_bytes:
                    raise PkgArchiveError(f"gzip payload exceeds max_bytes ({max_bytes})")
        return "gzip", bytes(out)
    if data[:3] == b"BZh":
        dec = bz2.BZ2Decompressor()
        out = bytearray()
        for off in range(0, len(data), 1024 * 1024):
            out.extend(dec.decompress(data[off:off + 1024 * 1024], max_length=max_bytes - len(out) + 1))
            if len(out) > max_bytes:
                raise PkgArchiveError(f"bzip2 payload exceeds max_bytes ({max_bytes})")
            if dec.eof:
                break
        return "bzip2", bytes(out)
    if data[:6] == b"\xfd7zXZ\x00":
        dec = lzma.LZMADecompressor(format=lzma.FORMAT_XZ)
        out = bytearray()
        for off in range(0, len(data), 1024 * 1024):
            out.extend(dec.decompress(data[off:off + 1024 * 1024], max_length=max_bytes - len(out) + 1))
            if len(out) > max_bytes:
                raise PkgArchiveError(f"xz payload exceeds max_bytes ({max_bytes})")
            if dec.eof:
                break
        return "xz", bytes(out)
    if data[:4] == ZSTD_MAGIC:
        return "zstd", decompress_zstd(data, max_bytes=max_bytes)
    if data[:2] == b"\x1f\x9d":
        res = decompress_z(data)
        if len(res) > max_bytes:
            raise PkgArchiveError(f"LZW .Z payload exceeds max_bytes ({max_bytes})")
        return "compress_z", res
    # Raw LZMA-alone (5-byte properties + 8-byte uncompressed size; e.g. IBM XLC s390x RPMs)
    if len(data) >= 13 and data[0] == 0x5D and data[1:5] in (
        b"\x00\x00\x80\x00",
        b"\x00\x00\x40\x00",
        b"\x00\x00\x20\x00",
        b"\x00\x00\x10\x00",
        b"\x00\x00\x08\x00",
        b"\x00\x00\x04\x00",
        b"\x00\x00\x02\x00",
        b"\x00\x00\x01\x00",
        b"\x00\x00\x00\x01",
    ):
        dec = lzma.LZMADecompressor(format=lzma.FORMAT_ALONE)
        out = bytearray()
        for off in range(0, len(data), 1024 * 1024):
            out.extend(dec.decompress(data[off:off + 1024 * 1024], max_length=max_bytes - len(out) + 1))
            if len(out) > max_bytes:
                raise PkgArchiveError(f"lzma payload exceeds max_bytes ({max_bytes})")
            if dec.eof:
                break
        return "lzma", bytes(out)
    return "none", data


# ── RPM v3/v4 pure-stdlib parser ──────────────────────────────────────────────


def is_rpm(data: bytes) -> bool:
    return len(data) >= 112 and data[:4] == RPM_MAGIC and data[96:100] == RPM_HDR_MAGIC


def _parse_rpm_header(data: bytes, offset: int) -> Tuple[Dict[int, object], int]:
    if offset + 16 > len(data) or data[offset:offset + 4] != RPM_HDR_MAGIC:
        raise PkgArchiveError(f"Invalid RPM header magic at 0x{offset:x}")
    nindex, hsize = struct.unpack_from(">II", data, offset + 8)
    idx_start = offset + 16
    store_start = idx_start + nindex * 16
    store_end = store_start + hsize
    if store_end > len(data):
        raise PkgArchiveError("Truncated RPM header store")
    store = data[store_start:store_end]
    tags: Dict[int, object] = {}
    for i in range(nindex):
        tag, ttype, toff, count = struct.unpack_from(">IIII", data, idx_start + i * 16)
        if toff >= len(store):
            continue
        if ttype in (6, 9):  # STRING / I18NSTRING
            end = store.find(b"\x00", toff)
            raw_s = store[toff:] if end < 0 else store[toff:end]
            tags[tag] = raw_s.decode("utf-8", errors="replace")
        elif ttype == 4 and toff + 4 <= len(store):  # INT32
            if count == 1:
                tags[tag] = struct.unpack_from(">I", store, toff)[0]
            else:
                tags[tag] = list(struct.unpack_from(f">{min(count, (len(store) - toff) // 4)}I", store, toff))
        elif ttype == 3 and toff + 2 <= len(store):  # INT16
            tags[tag] = struct.unpack_from(">H", store, toff)[0]
    return tags, store_end


@dataclass(frozen=True)
class RpmPackage:
    source: str
    size: int
    sha256: str
    lead_name: str
    rpm_version: Tuple[int, int]
    tags: Dict[str, object]
    payload_offset: int
    payload_compression: str
    entries: Tuple[CpioEntry, ...] = field(default_factory=tuple)

    def to_dict(self, *, include_entries: bool = True, limit: int = 200) -> Dict[str, object]:
        out: Dict[str, object] = {
            "source": self.source,
            "format": "rpm",
            "size": self.size,
            "sha256": self.sha256,
            "lead_name": self.lead_name,
            "rpm_version": f"{self.rpm_version[0]}.{self.rpm_version[1]}",
            "tags": self.tags,
            "payload_offset": f"0x{self.payload_offset:x}",
            "payload_compression": self.payload_compression,
            "entry_count": len(self.entries),
        }
        if include_entries:
            out["entries"] = [
                {
                    "name": e.name,
                    "size": len(e.data),
                    "mode": oct(e.mode),
                    "magic_hex": e.data[:4].hex(),
                }
                for e in self.entries[:limit]
            ]
        return out


def parse_rpm(
    data: bytes,
    *,
    source: str = "<memory>",
    parse_payload: bool = True,
    max_bytes: int = DEFAULT_MAX_PKG_BYTES,
) -> RpmPackage:
    if not is_rpm(data):
        raise PkgArchiveError(f"{source}: not an RPM package")
    sha = hashlib.sha256(data).hexdigest()
    ver = (data[4], data[5])
    lead_name = data[10:76].split(b"\x00", 1)[0].decode("ascii", errors="replace")
    _, sig_end = _parse_rpm_header(data, 96)
    main_off = (sig_end + 7) & ~7
    raw_tags, payload_off = _parse_rpm_header(data, main_off)
    named_tags = {RPM_TAG_NAMES[k]: v for k, v in raw_tags.items() if k in RPM_TAG_NAMES}

    comp_name = str(named_tags.get("payloadcompressor", "unknown"))
    entries: Tuple[CpioEntry, ...] = ()
    if parse_payload and payload_off < len(data):
        comp_name, cpio_raw = _decompress_bounded(data[payload_off:], max_bytes=max_bytes)
        entries = tuple(parse_cpio(cpio_raw))

    return RpmPackage(
        source=source,
        size=len(data),
        sha256=sha,
        lead_name=lead_name,
        rpm_version=ver,
        tags=named_tags,
        payload_offset=payload_off,
        payload_compression=comp_name,
        entries=entries,
    )


def extract_rpm(
    path: str | Path,
    output_dir: str | Path,
    *,
    overwrite: bool = False,
    max_bytes: int = DEFAULT_MAX_PKG_BYTES,
) -> List[Dict[str, object]]:
    src = Path(path)
    out = Path(output_dir)
    if out.is_symlink():
        raise PkgArchiveError(f"Refusing to extract into symlink: {out}")
    out.mkdir(parents=True, exist_ok=True)
    root_real = out.resolve()

    pkg = parse_rpm(src.read_bytes(), source=str(src), parse_payload=True, max_bytes=max_bytes)
    written = 0
    files: List[Dict[str, object]] = []
    for entry in pkg.entries:
        if (entry.mode & 0o170000) != 0o100000:
            continue
        if written + len(entry.data) > max_bytes:
            raise PkgArchiveError(f"RPM extraction byte ceiling exceeded ({max_bytes})")
        dest = _write_safe_file(out, root_real, entry.name, entry.data, overwrite)
        written += len(entry.data)
        files.append(
            {
                "name": entry.name,
                "path": str(dest),
                "size": len(entry.data),
                "sha256": hashlib.sha256(entry.data).hexdigest(),
            }
        )
    return files


# ── Debian .deb pure-stdlib parser ────────────────────────────────────────────


def is_deb(data: bytes) -> bool:
    return len(data) >= 68 and data[:8] == AR_MAGIC and data[8:21] == b"debian-binary"


def _parse_ar_members(data: bytes) -> List[Tuple[str, bytes]]:
    if not data.startswith(AR_MAGIC):
        raise PkgArchiveError("Not a GNU ar archive")
    members: List[Tuple[str, bytes]] = []
    pos = 8
    while pos + 60 <= len(data):
        hdr = data[pos:pos + 60]
        if hdr[58:60] != b"`\n":
            raise PkgArchiveError(f"Bad ar member trailer at 0x{pos:x}")
        name = hdr[0:16].decode("ascii", errors="replace").strip().rstrip("/")
        size = int(hdr[48:58].decode("ascii", errors="replace").strip() or "0")
        pos += 60
        if pos + size > len(data):
            raise PkgArchiveError(f"Truncated ar member {name!r}")
        members.append((name, data[pos:pos + size]))
        pos += size + (size & 1)
    return members


@dataclass(frozen=True)
class DebMember:
    name: str
    size: int
    is_file: bool
    magic_hex: str


@dataclass(frozen=True)
class DebPackage:
    source: str
    size: int
    sha256: str
    format_version: str
    control_fields: Dict[str, str]
    data_compression: str
    data_members: Tuple[DebMember, ...] = field(default_factory=tuple)

    def to_dict(self, *, include_members: bool = True, limit: int = 200) -> Dict[str, object]:
        out: Dict[str, object] = {
            "source": self.source,
            "format": "deb",
            "size": self.size,
            "sha256": self.sha256,
            "debian_binary_version": self.format_version,
            "control": self.control_fields,
            "data_compression": self.data_compression,
            "member_count": len(self.data_members),
        }
        if include_members:
            out["members"] = [
                {
                    "name": m.name,
                    "size": m.size,
                    "is_file": m.is_file,
                    "magic_hex": m.magic_hex,
                }
                for m in self.data_members[:limit]
            ]
        return out


def _parse_deb_control_text(text: str) -> Dict[str, str]:
    fields: Dict[str, str] = {}
    last_key: Optional[str] = None
    for line in text.splitlines():
        if line.startswith((" ", "\t")) and last_key is not None:
            fields[last_key] = fields[last_key] + "\n" + line.strip()
        elif ":" in line:
            k, v = line.split(":", 1)
            last_key = k.strip()
            fields[last_key] = v.strip()
    return fields


def parse_deb(
    data: bytes,
    *,
    source: str = "<memory>",
    max_bytes: int = DEFAULT_MAX_PKG_BYTES,
) -> DebPackage:
    if not is_deb(data):
        raise PkgArchiveError(f"{source}: not a Debian .deb package")
    sha = hashlib.sha256(data).hexdigest()
    ar_members = dict(_parse_ar_members(data))
    fmt_ver = ar_members.get("debian-binary", b"").decode("ascii", errors="replace").strip()

    control_fields: Dict[str, str] = {}
    for k, raw in ar_members.items():
        if k.startswith("control.tar"):
            _, tar_raw = _decompress_bounded(raw, max_bytes=min(max_bytes, 16 * 1024 * 1024))
            with tarfile.open(fileobj=io.BytesIO(tar_raw), mode="r:") as tf:
                for m in tf.getmembers():
                    if m.isfile() and m.name.lstrip("./") == "control":
                        fobj = tf.extractfile(m)
                        if fobj is not None:
                            control_fields = _parse_deb_control_text(fobj.read().decode("utf-8", errors="replace"))
                        break
            break

    data_comp = "none"
    data_members: List[DebMember] = []
    for k, raw in ar_members.items():
        if k.startswith("data.tar"):
            data_comp, tar_raw = _decompress_bounded(raw, max_bytes=max_bytes)
            with tarfile.open(fileobj=io.BytesIO(tar_raw), mode="r:") as tf:
                for m in tf.getmembers():
                    mhex = ""
                    if m.isfile():
                        fobj = tf.extractfile(m)
                        if fobj is not None:
                            mhex = fobj.read(4).hex()
                    data_members.append(DebMember(m.name, m.size, m.isfile(), mhex))
            break

    return DebPackage(
        source=source,
        size=len(data),
        sha256=sha,
        format_version=fmt_ver,
        control_fields=control_fields,
        data_compression=data_comp,
        data_members=tuple(data_members),
    )


def extract_deb(
    path: str | Path,
    output_dir: str | Path,
    *,
    overwrite: bool = False,
    max_bytes: int = DEFAULT_MAX_PKG_BYTES,
) -> List[Dict[str, object]]:
    src = Path(path)
    out = Path(output_dir)
    if out.is_symlink():
        raise PkgArchiveError(f"Refusing to extract into symlink: {out}")
    out.mkdir(parents=True, exist_ok=True)
    root_real = out.resolve()

    ar_members = dict(_parse_ar_members(src.read_bytes()))
    files: List[Dict[str, object]] = []
    written = 0
    for k, raw in ar_members.items():
        if k.startswith("data.tar"):
            _, tar_raw = _decompress_bounded(raw, max_bytes=max_bytes)
            with tarfile.open(fileobj=io.BytesIO(tar_raw), mode="r:") as tf:
                for m in tf.getmembers():
                    if not m.isfile():
                        continue
                    if written + m.size > max_bytes:
                        raise PkgArchiveError(f"DEB extraction byte ceiling exceeded ({max_bytes})")
                    fobj = tf.extractfile(m)
                    if fobj is None:
                        continue
                    payload = fobj.read()
                    dest = _write_safe_file(out, root_real, m.name, payload, overwrite)
                    written += len(payload)
                    files.append(
                        {
                            "name": m.name,
                            "path": str(dest),
                            "size": len(payload),
                            "sha256": hashlib.sha256(payload).hexdigest(),
                        }
                    )
            break
    return files


# ── Pure-static UNIX / HP-UX shar shell archive unpacker ──────────────────────


_SHAR_UU_BEGIN_RE = re.compile(rb"(?m)^begin\s+([0-7]{3,4})\s+([^\r\n]+)$")
_SHAR_HEREDOC_RE = re.compile(
    rb"(?m)^(?:sed\s+['\"]s/\^(.)//['\"]\s*>\s*['\"]?([^'\"\s<>]+)['\"]?\s*<<\s*['\"]?([A-Za-z0-9_]+)['\"]?"
    rb"|cat\s*<<\s*['\"]?([A-Za-z0-9_]+)['\"]?\s*>\s*['\"]?([^'\"\s<>]+)['\"]?)\s*$"
)


def is_shar(data: bytes) -> bool:
    head = data[:1024]
    return b"shell archive" in head.lower() or b"#!/bin/sh" in head[:64] and _SHAR_UU_BEGIN_RE.search(data[:16384]) is not None


@dataclass(frozen=True)
class SharMember:
    name: str
    encoding: str  # "uuencode" | "uuencode+compress_z" | "heredoc"
    mode: str
    raw_size: int
    decoded_size: int
    sha256: str
    magic_hex: str
    is_sdux_depot: bool
    data: bytes = field(repr=False)

    def to_dict(self) -> Dict[str, object]:
        return {
            "name": self.name,
            "encoding": self.encoding,
            "mode": self.mode,
            "raw_size": self.raw_size,
            "decoded_size": self.decoded_size,
            "sha256": self.sha256,
            "magic_hex": self.magic_hex,
            "is_sdux_depot": self.is_sdux_depot,
        }


@dataclass(frozen=True)
class SharArchive:
    source: str
    size: int
    sha256: str
    members: Tuple[SharMember, ...] = field(default_factory=tuple)

    def to_dict(self) -> Dict[str, object]:
        return {
            "source": self.source,
            "format": "unix_shar",
            "size": self.size,
            "sha256": self.sha256,
            "member_count": len(self.members),
            "members": [m.to_dict() for m in self.members],
        }


def _decode_uu_block(lines: Sequence[bytes]) -> bytes:
    out = bytearray()
    for line in lines:
        s = line.rstrip(b"\r\n")
        if s == b"end":
            break
        if not s:
            continue
        length = (s[0] - 0x20) & 0x3F
        if length == 0:
            continue
        try:
            out.extend(binascii.a2b_uu(s + b"\n")[:length])
        except binascii.Error:
            # Manual 4-to-3 fallback for legacy non-padded shar uuencode lines
            vals = [(b - 0x20) & 0x3F for b in s[1:]]
            rem = length
            i = 0
            while rem > 0 and i + 1 < len(vals):
                a = vals[i]
                b = vals[i + 1]
                c = vals[i + 2] if i + 2 < len(vals) else 0
                d = vals[i + 3] if i + 3 < len(vals) else 0
                out.append(((a << 2) | (b >> 4)) & 0xFF)
                rem -= 1
                if rem > 0:
                    out.append((((b & 0x0F) << 4) | (c >> 2)) & 0xFF)
                    rem -= 1
                if rem > 0:
                    out.append((((c & 0x03) << 6) | d) & 0xFF)
                    rem -= 1
                i += 4
    return bytes(out)


def _looks_like_sdux_depot(payload: bytes) -> bool:
    if len(payload) < 512:
        return False
    # HP-UX SD-UX .depot is a POSIX tar archive containing catalog/INDEX
    if payload[257:262] == b"ustar" or b"catalog/INDEX" in payload[:16384]:
        return True
    return False


def parse_shar(
    data: bytes,
    *,
    source: str = "<memory>",
    decompress_z_members: bool = True,
    max_bytes: int = DEFAULT_MAX_PKG_BYTES,
) -> SharArchive:
    """Statically parse UNIX/HP-UX ``shar`` archives without executing shell code."""
    if not is_shar(data):
        raise PkgArchiveError(f"{source}: not a recognized UNIX/HP-UX shell archive")
    sha = hashlib.sha256(data).hexdigest()
    members: List[SharMember] = []
    total_decoded = 0

    # 1. Extract uuencoded members (HP-UX patch shar format, e.g. Encina A.42.01.10-hpux.bin)
    for m in _SHAR_UU_BEGIN_RE.finditer(data):
        mode = m.group(1).decode("ascii")
        name = m.group(2).decode("latin1").strip()
        # Skip the inline test snippet in the shar preamble (e.g. /tmp/uud$$)
        if name.startswith("/tmp/") or "$$" in name:
            continue
        end_m = re.search(rb"(?m)^end\r?$", data[m.end():])
        if end_m is None:
            continue
        body_lines = data[m.end() + 1:m.end() + end_m.start()].splitlines()
        raw_dec = _decode_uu_block(body_lines)
        enc = "uuencode"
        final_bytes = raw_dec
        if decompress_z_members and raw_dec[:2] == b"\x1f\x9d":
            try:
                final_bytes = decompress_z(raw_dec)
                enc = "uuencode+compress_z"
            except Exception:
                final_bytes = raw_dec
        if total_decoded + len(final_bytes) > max_bytes:
            raise PkgArchiveError(f"shar decoded output exceeds max_bytes ({max_bytes})")
        total_decoded += len(final_bytes)
        members.append(
            SharMember(
                name=name,
                encoding=enc,
                mode=mode,
                raw_size=len(raw_dec),
                decoded_size=len(final_bytes),
                sha256=hashlib.sha256(final_bytes).hexdigest(),
                magic_hex=final_bytes[:4].hex(),
                is_sdux_depot=_looks_like_sdux_depot(final_bytes),
                data=final_bytes,
            )
        )

    # 2. Extract classic sed/cat heredoc members if no uuencode members matched
    if not members:
        for m in _SHAR_HEREDOC_RE.finditer(data):
            if m.group(2):
                prefix = m.group(1)
                name = m.group(2).decode("latin1")
                delim = m.group(3)
            else:
                prefix = b""
                delim = m.group(4)
                name = m.group(5).decode("latin1")
            if "$$" in name or name.startswith("/tmp/"):
                continue
            end_m = re.search(rb"(?m)^" + re.escape(delim) + rb"\r?$", data[m.end():])
            if end_m is None:
                continue
            raw_lines = data[m.end() + 1:m.end() + end_m.start()].splitlines(keepends=True)
            if prefix:
                final_bytes = b"".join(ln[len(prefix):] if ln.startswith(prefix) else ln for ln in raw_lines)
            else:
                final_bytes = b"".join(raw_lines)
            if total_decoded + len(final_bytes) > max_bytes:
                raise PkgArchiveError(f"shar heredoc output exceeds max_bytes ({max_bytes})")
            total_decoded += len(final_bytes)
            members.append(
                SharMember(
                    name=name,
                    encoding="heredoc",
                    mode="0644",
                    raw_size=len(final_bytes),
                    decoded_size=len(final_bytes),
                    sha256=hashlib.sha256(final_bytes).hexdigest(),
                    magic_hex=final_bytes[:4].hex(),
                    is_sdux_depot=_looks_like_sdux_depot(final_bytes),
                    data=final_bytes,
                )
            )

    return SharArchive(source=source, size=len(data), sha256=sha, members=tuple(members))


# ── Safe tar & sparse-file / compression-ratio bomb guard ─────────────────────


@dataclass(frozen=True)
class TarSafetyReport:
    source: str
    compressed_size: int
    compression: str
    member_count: int
    total_declared_bytes: int
    largest_member_name: str
    largest_member_bytes: int
    expansion_ratio: float
    sparse_or_bomb_flagged: bool
    warnings: Tuple[str, ...] = field(default_factory=tuple)
    sample_members: Tuple[Dict[str, object], ...] = field(default_factory=tuple)

    def to_dict(self) -> Dict[str, object]:
        return {
            "source": self.source,
            "format": "tar_safety_audit",
            "compressed_size": self.compressed_size,
            "compression": self.compression,
            "member_count": self.member_count,
            "total_declared_bytes": self.total_declared_bytes,
            "largest_member_name": self.largest_member_name,
            "largest_member_bytes": self.largest_member_bytes,
            "expansion_ratio": round(self.expansion_ratio, 2),
            "sparse_or_bomb_flagged": self.sparse_or_bomb_flagged,
            "warnings": list(self.warnings),
            "sample_members": list(self.sample_members),
        }


def _read_first_tar_header_from_stream(stream: io.BufferedIOBase) -> Optional[Tuple[str, int, str]]:
    """Read only the first 512-byte tar header block without scanning the entire file."""
    blk = stream.read(512)
    if len(blk) < 512 or blk == b"\x00" * 512:
        return None
    name = blk[0:100].split(b"\x00", 1)[0].decode("utf-8", errors="replace")
    typeflag = chr(blk[156]) if blk[156] else "0"
    size_field = blk[124:136]
    if size_field[0] & 0x80:
        # GNU base-256 big-endian integer (used for files >= 8 GiB, e.g. 75 GiB SDMC disks!)
        size = int.from_bytes(bytes([size_field[0] & 0x7F]) + size_field[1:], "big")
    else:
        size_txt = size_field.rstrip(b"\x00 ").decode("ascii", errors="replace").strip()
        size = int(size_txt, 8) if size_txt else 0
    return name, size, typeflag


def audit_tar_safety(
    path: str | Path,
    *,
    max_member_bytes: int = DEFAULT_MAX_MEMBER_BYTES,
    max_total_bytes: int = DEFAULT_MAX_PKG_BYTES,
    max_ratio: float = DEFAULT_MAX_EXPANSION_RATIO,
    member_limit: int = 50,
) -> TarSafetyReport:
    """Safely audit a tar / .tar.gz / .tar.bz2 / .tar.xz / .tar.zst without expanding bombs.

    Inspects the initial 512-byte tar header first (including GNU base-256 sizes >= 8 GiB),
    and immediately halts streaming if declared size or expansion ratio trips the bomb guard.
    """
    p = Path(path)
    comp_size = p.stat().st_size
    with p.open("rb") as fh:
        magic = fh.read(8)

    comp = "none"
    if magic[:2] == b"\x1f\x8b":
        comp = "gzip"
    elif magic[:3] == b"BZh":
        comp = "bzip2"
    elif magic[:6] == b"\xfd7zXZ\x00":
        comp = "xz"
    elif magic[:4] == ZSTD_MAGIC:
        comp = "zstd"

    warnings_list: List[str] = []
    # Fast pre-flight header peek: catches 80 GB sparse disks in < 1 ms without reading payload!
    first_hdr: Optional[Tuple[str, int, str]] = None
    if comp == "gzip":
        with gzip.open(p, "rb") as stream:
            first_hdr = _read_first_tar_header_from_stream(stream)  # type: ignore[arg-type]
    elif comp == "bzip2":
        with bz2.open(p, "rb") as stream:
            first_hdr = _read_first_tar_header_from_stream(stream)  # type: ignore[arg-type]
    elif comp == "xz":
        with lzma.open(p, "rb") as stream:
            first_hdr = _read_first_tar_header_from_stream(stream)  # type: ignore[arg-type]
    elif comp == "zstd" and _stdlib_zstd is not None:
        with _stdlib_zstd.open(p, "rb") as stream:
            first_hdr = _read_first_tar_header_from_stream(stream)  # type: ignore[arg-type]
    else:
        with p.open("rb") as stream:
            first_hdr = _read_first_tar_header_from_stream(stream)

    if first_hdr is not None:
        fname, fsize, ftype = first_hdr
        ratio = (fsize / comp_size) if comp_size > 0 else 0.0
        if fsize > max_member_bytes or (comp != "none" and ratio > max_ratio):
            warnings_list.append(
                f"HALTED_ON_FIRST_HEADER: {fname!r} declares {fsize:,d} B "
                f"(ratio {ratio:.1f}x vs {comp_size:,d} B compressed; sparse/bomb guard tripped)"
            )
            return TarSafetyReport(
                source=str(p),
                compressed_size=comp_size,
                compression=comp,
                member_count=1,
                total_declared_bytes=fsize,
                largest_member_name=fname,
                largest_member_bytes=fsize,
                expansion_ratio=ratio,
                sparse_or_bomb_flagged=True,
                warnings=tuple(warnings_list),
                sample_members=({"name": fname, "size": fsize, "typeflag": ftype},),
            )

    # Full safe streaming tar walk (bounds-checked on every member)
    total_bytes = 0
    largest_name = ""
    largest_size = 0
    member_count = 0
    samples: List[Dict[str, object]] = []
    flagged = False

    def _walk_tar(tf: tarfile.TarFile) -> None:
        nonlocal total_bytes, largest_name, largest_size, member_count, flagged
        for m in tf:
            member_count += 1
            total_bytes += max(0, m.size)
            if m.size > largest_size:
                largest_size = m.size
                largest_name = m.name
            if len(samples) < member_limit:
                samples.append({"name": m.name, "size": m.size, "is_file": m.isfile()})
            ratio_now = (total_bytes / comp_size) if comp_size > 0 else 0.0
            if m.size > max_member_bytes or total_bytes > max_total_bytes or (comp != "none" and ratio_now > max_ratio):
                flagged = True
                warnings_list.append(
                    f"GUARD_TRIPPED at member #{member_count} ({m.name!r}, {m.size:,d} B; total {total_bytes:,d} B)"
                )
                break

    if comp == "zstd" and _stdlib_zstd is not None:
        with _stdlib_zstd.open(p, "rb") as zf, tarfile.open(fileobj=zf, mode="r|") as tf:
            _walk_tar(tf)
    else:
        mode = {"gzip": "r|gz", "bzip2": "r|bz2", "xz": "r|xz", "none": "r|"}[comp]
        with tarfile.open(p, mode=mode) as tf:
            _walk_tar(tf)

    ratio_final = (total_bytes / comp_size) if comp_size > 0 else 0.0
    return TarSafetyReport(
        source=str(p),
        compressed_size=comp_size,
        compression=comp,
        member_count=member_count,
        total_declared_bytes=total_bytes,
        largest_member_name=largest_name,
        largest_member_bytes=largest_size,
        expansion_ratio=ratio_final,
        sparse_or_bomb_flagged=flagged,
        warnings=tuple(warnings_list),
        sample_members=tuple(samples),
    )


# ── SVR4 "# PaCkAgE DaTaStReAm" (pkgadd / pkgtrans) pure-stdlib parser ───────


def _maybe_decompress_svr4(
    data: bytes,
    *,
    max_bytes: int = DEFAULT_MAX_PKG_BYTES,
) -> Tuple[str, bytes]:
    """Accept raw or compressed (gzip/bzip2/xz/zstd/LZW .Z) SVR4 datastream bytes."""
    if data.startswith(SVR4_DATASTREAM_MAGIC):
        return "none", data
    comp, raw = _decompress_bounded(data, max_bytes=max_bytes)
    return comp, raw


def is_svr4_datastream(data: bytes) -> bool:
    """Return True if data begins with an SVR4 '# PaCkAgE DaTaStReAm' header."""
    return len(data) >= len(SVR4_DATASTREAM_MAGIC) and data.startswith(SVR4_DATASTREAM_MAGIC)


def _cpio_stream_end_offset(data: bytes, start: int) -> int:
    """Compute exact end offset (past TRAILER!!!) of a CPIO archive starting at ``start``."""
    pos = start
    n = len(data)
    while pos + 6 <= n:
        magic = data[pos : pos + 6]
        if magic in (b"070701", b"070702"):
            if pos + 110 > n:
                return n
            try:
                filesize = int(data[pos + 54 : pos + 62].decode("ascii"), 16)
                namesize = int(data[pos + 94 : pos + 102].decode("ascii"), 16)
            except ValueError:
                return n
            name_end = pos + 110 + namesize
            if name_end > n:
                return n
            raw_name = data[pos + 110 : name_end].rstrip(b"\x00")
            data_start = (name_end + 3) & ~3
            next_pos = (data_start + filesize + 3) & ~3
            if raw_name == b"TRAILER!!!":
                return min(next_pos, n)
            if next_pos <= pos:
                return n
            pos = next_pos
        elif magic == b"070707":
            if pos + 76 > n:
                return n
            try:
                namesize = int(data[pos + 59 : pos + 65].decode("ascii"), 8)
                filesize = int(data[pos + 65 : pos + 76].decode("ascii"), 8)
            except ValueError:
                return n
            name_end = pos + 76 + namesize
            if name_end > n:
                return n
            raw_name = data[pos + 76 : name_end].rstrip(b"\x00")
            next_pos = name_end + filesize
            if raw_name == b"TRAILER!!!":
                return min(next_pos, n)
            if next_pos <= pos:
                return n
            pos = next_pos
        else:
            break
    return n


def _parse_svr4_pkginfo(raw: bytes) -> Dict[str, str]:
    """Parse KEY=VALUE pairs from an SVR4 pkginfo file."""
    info: Dict[str, str] = {}
    for line in raw.decode("utf-8", errors="replace").splitlines():
        s = line.strip()
        if not s or s.startswith("#") or "=" not in s:
            continue
        k, v = s.split("=", 1)
        k = k.strip()
        if k:
            info[k] = v.strip().strip('"').strip("'")
    return info


@dataclass(frozen=True)
class Svr4PackageSpec:
    """Single package declaration parsed from an SVR4 datastream header."""

    pkg_id: str
    parts: int
    blocks: int
    pkginfo: Dict[str, str] = field(default_factory=dict)
    payload_offset: int = 0
    payload_magic: str = ""
    entries: Tuple[CpioEntry, ...] = field(default_factory=tuple)

    def to_dict(self, *, include_entries: bool = True, limit: int = 200) -> Dict[str, object]:
        out: Dict[str, object] = {
            "pkg_id": self.pkg_id,
            "parts": self.parts,
            "blocks": self.blocks,
            "pkginfo": self.pkginfo,
            "payload_offset": f"0x{self.payload_offset:x}",
            "payload_magic": self.payload_magic,
            "entry_count": len(self.entries),
        }
        if include_entries:
            out["entries"] = [
                {
                    "name": e.name,
                    "size": len(e.data),
                    "mode": oct(e.mode),
                    "magic_hex": e.data[:4].hex(),
                }
                for e in self.entries[:limit]
            ]
        return out


@dataclass(frozen=True)
class Svr4DatastreamArchive:
    """Parsed SVR4 '# PaCkAgE DaTaStReAm' package stream (Solaris, SINIX, NCR, UnixWare)."""

    source: str
    size: int
    sha256: str
    compression: str
    header_magic: str
    header_offset_end: int
    header_entries: Tuple[CpioEntry, ...]
    packages: Tuple[Svr4PackageSpec, ...]

    def to_dict(self, *, include_entries: bool = True, limit: int = 200) -> Dict[str, object]:
        total_entries = sum(len(p.entries) for p in self.packages)
        return {
            "source": self.source,
            "format": "svr4_datastream",
            "size": self.size,
            "sha256": self.sha256,
            "compression": self.compression,
            "header_magic": self.header_magic,
            "header_offset_end": f"0x{self.header_offset_end:x}",
            "header_entry_count": len(self.header_entries),
            "package_count": len(self.packages),
            "total_payload_entries": total_entries,
            "packages": [
                p.to_dict(include_entries=include_entries, limit=limit)
                for p in self.packages
            ],
        }


def parse_svr4_datastream(
    data: bytes,
    *,
    source: str = "<memory>",
    parse_payload: bool = True,
    max_bytes: int = DEFAULT_MAX_PKG_BYTES,
) -> Svr4DatastreamArchive:
    """Parse an SVR4 '# PaCkAgE DaTaStReAm' (optionally compressed) package stream."""
    sha = hashlib.sha256(data).hexdigest()
    comp, raw = _maybe_decompress_svr4(data, max_bytes=max_bytes)
    if not is_svr4_datastream(raw):
        raise PkgArchiveError(f"{source}: not an SVR4 '# PaCkAgE DaTaStReAm' archive")

    eoh = raw.find(b"# end of header")
    if eoh < 0 or eoh > 65536:
        raise PkgArchiveError(f"{source}: missing '# end of header' marker in SVR4 datastream")
    nl = raw.find(b"\n", eoh)
    header_end = nl + 1 if nl >= 0 else eoh + len(b"# end of header")
    first_cpio_off = (header_end + 511) & ~511

    header_lines = [
        ln.strip()
        for ln in raw[:header_end].decode("ascii", errors="replace").splitlines()
        if ln.strip()
    ]
    header_magic = header_lines[0] if header_lines else SVR4_DATASTREAM_MAGIC.decode("ascii")

    declared_pkgs: List[Tuple[str, int, int]] = []
    for ln in header_lines[1:]:
        if ln.startswith("#"):
            break
        parts = ln.split()
        if len(parts) >= 3:
            try:
                declared_pkgs.append((parts[0], int(parts[1]), int(parts[2])))
            except ValueError:
                declared_pkgs.append((parts[0], 1, 0))
        elif parts:
            declared_pkgs.append((parts[0], 1, 0))

    # Locate sequential 512-byte-aligned CPIO streams:
    # stream 0 = header CPIO (<pkg>/pkginfo + <pkg>/pkgmap), streams 1..N = package payload CPIOs.
    streams: List[Tuple[int, str, Tuple[CpioEntry, ...]]] = []
    pos = first_cpio_off
    n = len(raw)
    max_streams = max(16, len(declared_pkgs) + 4)
    while pos + 6 <= n and len(streams) < max_streams:
        magic = raw[pos : pos + 6]
        if magic in (b"070701", b"070702", b"070707"):
            stream_end = _cpio_stream_end_offset(raw, pos)
            if parse_payload or len(streams) == 0:
                parsed_entries = tuple(parse_cpio(raw[pos:stream_end]))
            else:
                parsed_entries = ()
            streams.append((pos, magic.decode("ascii"), parsed_entries))
            nxt = (stream_end + 511) & ~511
            if nxt <= pos:
                break
            pos = nxt
        else:
            pos += 512

    header_entries: Tuple[CpioEntry, ...] = streams[0][2] if streams else ()
    payload_streams = streams[1:] if len(streams) > 1 else []

    pkginfo_by_pkg: Dict[str, Dict[str, str]] = {}
    for he in header_entries:
        norm = he.name.lstrip("./")
        if norm.endswith("/pkginfo") or norm == "pkginfo":
            pkg_key = norm.split("/", 1)[0] if "/" in norm else ""
            pkginfo_by_pkg[pkg_key] = _parse_svr4_pkginfo(he.data)

    packages: List[Svr4PackageSpec] = []
    count = max(len(declared_pkgs), len(payload_streams))
    for idx in range(count):
        if idx < len(declared_pkgs):
            pkg_id, nparts, nblocks = declared_pkgs[idx]
        else:
            pkg_id, nparts, nblocks = f"pkg_{idx}", 1, 0
        if idx < len(payload_streams):
            p_off, p_magic, p_entries = payload_streams[idx]
        else:
            p_off, p_magic, p_entries = 0, "", ()
        pinfo = dict(pkginfo_by_pkg.get(pkg_id, {}))
        if not pinfo:
            for pe in p_entries:
                if pe.name.lstrip("./") == "pkginfo":
                    pinfo = _parse_svr4_pkginfo(pe.data)
                    break
        packages.append(
            Svr4PackageSpec(
                pkg_id=pkg_id,
                parts=nparts,
                blocks=nblocks,
                pkginfo=pinfo,
                payload_offset=p_off,
                payload_magic=p_magic,
                entries=p_entries,
            )
        )

    return Svr4DatastreamArchive(
        source=source,
        size=len(raw),
        sha256=sha,
        compression=comp,
        header_magic=header_magic,
        header_offset_end=first_cpio_off,
        header_entries=header_entries,
        packages=tuple(packages),
    )


def extract_svr4_datastream(
    path: str | Path,
    output_dir: str | Path,
    *,
    overwrite: bool = False,
    max_bytes: int = DEFAULT_MAX_PKG_BYTES,
) -> List[Dict[str, object]]:
    """Safely extract regular payload files from an SVR4 '# PaCkAgE DaTaStReAm' archive."""
    src = Path(path)
    out = Path(output_dir)
    if out.is_symlink():
        raise PkgArchiveError(f"Refusing to extract into symlink: {out}")
    out.mkdir(parents=True, exist_ok=True)
    root_real = out.resolve()

    arc = parse_svr4_datastream(
        src.read_bytes(),
        source=str(src),
        parse_payload=True,
        max_bytes=max_bytes,
    )
    written = 0
    files: List[Dict[str, object]] = []
    multi = len(arc.packages) > 1
    for pkg in arc.packages:
        for entry in pkg.entries:
            if not entry.is_regular:
                continue
            written += len(entry.data)
            if written > max_bytes:
                raise PkgArchiveError(f"SVR4 extraction exceeds max_bytes ({max_bytes})")
            rel = f"{pkg.pkg_id}/{entry.name}" if multi else entry.name
            dest = _write_safe_file(out, root_real, rel, entry.data, overwrite)
            files.append(
                {
                    "pkg_id": pkg.pkg_id,
                    "name": entry.name,
                    "output_path": str(dest),
                    "size": len(entry.data),
                    "sha256": hashlib.sha256(entry.data).hexdigest(),
                }
            )
    return files


# ── CLI (ablation pkg) ────────────────────────────────────────────────────────


def _emit(payload: object) -> int:
    print(json.dumps(payload, indent=2))
    return 0


def build_pkg_parser(prog: str = "ablation pkg") -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog=prog,
        description="Pure-stdlib RPM, DEB, Zstandard (.zst), HP-UX shar, and safe sparse-tar analyzer",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_ri = sub.add_parser("rpm-info", help="inspect an RPM package and its CPIO payload")
    p_ri.add_argument("input")
    p_ri.add_argument("--headers-only", action="store_true")
    p_ri.add_argument("--limit", type=int, default=100)
    p_ri.add_argument("--max-bytes", type=int, default=DEFAULT_MAX_PKG_BYTES)

    p_re = sub.add_parser("rpm-extract", help="safely extract regular files from an RPM package")
    p_re.add_argument("input")
    p_re.add_argument("output")
    p_re.add_argument("--overwrite", action="store_true")
    p_re.add_argument("--max-bytes", type=int, default=DEFAULT_MAX_PKG_BYTES)

    p_di = sub.add_parser("deb-info", help="inspect a Debian .deb package control and data payload")
    p_di.add_argument("input")
    p_di.add_argument("--limit", type=int, default=100)
    p_di.add_argument("--max-bytes", type=int, default=DEFAULT_MAX_PKG_BYTES)

    p_de = sub.add_parser("deb-extract", help="safely extract regular files from a .deb package")
    p_de.add_argument("input")
    p_de.add_argument("output")
    p_de.add_argument("--overwrite", action="store_true")
    p_de.add_argument("--max-bytes", type=int, default=DEFAULT_MAX_PKG_BYTES)

    p_sh = sub.add_parser("shar-info", help="statically inspect a UNIX/HP-UX shar archive (zero shell execution)")
    p_sh.add_argument("input")
    p_sh.add_argument("--max-bytes", type=int, default=DEFAULT_MAX_PKG_BYTES)

    p_ta = sub.add_parser("tar-audit", help="audit a tar/compressed-tar archive with sparse/bomb guard")
    p_ta.add_argument("input")
    p_ta.add_argument("--max-member-bytes", type=int, default=DEFAULT_MAX_MEMBER_BYTES)
    p_ta.add_argument("--max-total-bytes", type=int, default=DEFAULT_MAX_PKG_BYTES)
    p_ta.add_argument("--max-ratio", type=float, default=DEFAULT_MAX_EXPANSION_RATIO)

    p_si = sub.add_parser("svr4-info", help="inspect an SVR4 '# PaCkAgE DaTaStReAm' package stream")
    p_si.add_argument("input")
    p_si.add_argument("--headers-only", action="store_true")
    p_si.add_argument("--limit", type=int, default=100)
    p_si.add_argument("--max-bytes", type=int, default=DEFAULT_MAX_PKG_BYTES)

    p_se = sub.add_parser("svr4-extract", help="safely extract regular files from an SVR4 datastream")
    p_se.add_argument("input")
    p_se.add_argument("output")
    p_se.add_argument("--overwrite", action="store_true")
    p_se.add_argument("--max-bytes", type=int, default=DEFAULT_MAX_PKG_BYTES)
    return parser


def main_pkg(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_pkg_parser()
    args = parser.parse_args(argv)
    try:
        if args.command == "rpm-info":
            p = Path(args.input)
            pkg = parse_rpm(p.read_bytes(), source=str(p), parse_payload=not args.headers_only, max_bytes=args.max_bytes)
            return _emit(pkg.to_dict(include_entries=not args.headers_only, limit=args.limit))
        if args.command == "rpm-extract":
            files = extract_rpm(args.input, args.output, overwrite=args.overwrite, max_bytes=args.max_bytes)
            return _emit({"source": str(args.input), "output_dir": str(args.output), "extracted_count": len(files), "files": files})
        if args.command == "deb-info":
            p = Path(args.input)
            pkg = parse_deb(p.read_bytes(), source=str(p), max_bytes=args.max_bytes)
            return _emit(pkg.to_dict(limit=args.limit))
        if args.command == "deb-extract":
            files = extract_deb(args.input, args.output, overwrite=args.overwrite, max_bytes=args.max_bytes)
            return _emit({"source": str(args.input), "output_dir": str(args.output), "extracted_count": len(files), "files": files})
        if args.command == "shar-info":
            p = Path(args.input)
            arc = parse_shar(p.read_bytes(), source=str(p), max_bytes=args.max_bytes)
            return _emit(arc.to_dict())
        if args.command == "tar-audit":
            rep = audit_tar_safety(
                args.input,
                max_member_bytes=args.max_member_bytes,
                max_total_bytes=args.max_total_bytes,
                max_ratio=args.max_ratio,
            )
            return _emit(rep.to_dict())
        if args.command == "svr4-info":
            p = Path(args.input)
            arc = parse_svr4_datastream(
                p.read_bytes(),
                source=str(p),
                parse_payload=not args.headers_only,
                max_bytes=args.max_bytes,
            )
            return _emit(arc.to_dict(include_entries=not args.headers_only, limit=args.limit))
        if args.command == "svr4-extract":
            files = extract_svr4_datastream(
                args.input,
                args.output,
                overwrite=args.overwrite,
                max_bytes=args.max_bytes,
            )
            return _emit(
                {
                    "source": str(args.input),
                    "output_dir": str(args.output),
                    "extracted_count": len(files),
                    "files": files,
                }
            )
    except (PkgArchiveError, ValueError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    return 0
