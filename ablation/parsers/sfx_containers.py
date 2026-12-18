"""Pure-stdlib IBM ZZ0100, InstallShield ISc(, OS/2 PACK/PACK2, and unified SFX payload carver.

Supports legacy IBM & PC installer containers encountered across IBM-RE:
  - IBM Embedded ViaVoice ``ZZ\\x01\\x00`` binary chunked speech/grammar containers
  - InstallShield 5/6 ``ISc(`` (``0x28635349``) ``.hdr``/``.cab`` structural header parser
  - IBM OS/2 ``PACK`` (``A5 96 00 14``) and ``PACK2`` (``A5 96 FF FF``) archive parser
  - Unified PE/NE/LX/MZ self-extracting (SFX) payload carver locating validated embedded
    ``MSCF`` CAB, ``PKZIP``, ``LHA`` (``-lh0-/-lh5-/-lh6-/-lh7-``), ``SAVE_DSKF``,
    InstallShield 3 ``Z`` (``13 5D 65 8C``), InstallShield 5/6 ``ISc(``, IBM ``ZZ\\x01\\x00``,
    and OS/2 ``PACK``/``PACK2`` payloads.

Pure static analysis only; never executes any installer or wrapper binary.
"""
from __future__ import annotations

import argparse
import hashlib
import io
import json
import re
import struct
import sys
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Tuple

from ablation.os2.savedskf import parse_savedskf
from ablation.parsers.legacy_archives import (
    LegacyArchiveError,
    find_cabs,
    parse_lha,
)


IBM_ZZ_MAGIC = b"ZZ\x01\x00"
ISCAB_MAGIC = b"ISc("
OS2_PACK_MAGIC = b"\xa5\x96\x00\x14"
OS2_PACK2_MAGIC = b"\xa5\x96\xff\xff"
IS3_Z_MAGIC = b"\x13\x5d\x65\x8c"


class SfxContainerError(ValueError):
    """Raised when a container does not match the expected binary format."""


# ── IBM Embedded ViaVoice "ZZ\x01\x00" binary chunked speech container ───────


@dataclass(frozen=True)
class IbmZzChunk:
    index: int
    offset: int
    size: int
    tag: str
    magic_hex: str

    def to_dict(self) -> Dict[str, object]:
        return {
            "index": self.index,
            "offset": f"0x{self.offset:x}",
            "size": self.size,
            "tag": self.tag,
            "magic_hex": self.magic_hex,
        }


@dataclass(frozen=True)
class IbmZzContainer:
    source: str
    size: int
    sha256: str
    chunk_count: int
    flags: int
    chunks: Tuple[IbmZzChunk, ...] = field(default_factory=tuple)
    sample_strings: Tuple[str, ...] = field(default_factory=tuple)

    def to_dict(self) -> Dict[str, object]:
        return {
            "source": self.source,
            "format": "ibm_zz0100",
            "size": self.size,
            "sha256": self.sha256,
            "chunk_count": self.chunk_count,
            "flags": f"0x{self.flags:08x}",
            "parsed_chunks": len(self.chunks),
            "chunks": [c.to_dict() for c in self.chunks],
            "sample_strings": list(self.sample_strings),
        }


def is_ibm_zz(data: bytes) -> bool:
    if len(data) < 12 or data[:4] != IBM_ZZ_MAGIC:
        return False
    count = struct.unpack_from("<I", data, 4)[0]
    return 0 < count <= 65536


def parse_ibm_zz(data: bytes, source: str = "<memory>") -> IbmZzContainer:
    if not is_ibm_zz(data):
        raise SfxContainerError(f"{source}: not an IBM ZZ\\x01\\x00 container")
    sha = hashlib.sha256(data).hexdigest()
    count, flags = struct.unpack_from("<II", data, 4)

    # Offset/size table follows 12-byte header when entries fit monotonically inside data
    chunks: List[IbmZzChunk] = []
    if 12 + count * 8 <= len(data):
        cand_pairs = [struct.unpack_from("<II", data, 12 + i * 8) for i in range(min(count, 256))]
        if all(off < len(data) and off + sz <= len(data) and off >= 12 for off, sz in cand_pairs):
            for idx, (off, sz) in enumerate(cand_pairs):
                chunk_head = data[off:off + min(sz, 16)]
                tag = "".join(chr(b) if 0x20 <= b < 0x7F else "." for b in chunk_head[:8]).strip(".")
                chunks.append(IbmZzChunk(idx, off, sz, tag, chunk_head[:4].hex()))

    strs = tuple(
        m.group(0).decode("ascii")
        for m in re.finditer(rb"[ -~]{6,64}", data[:65536])
    )[:16]
    return IbmZzContainer(
        source=source,
        size=len(data),
        sha256=sha,
        chunk_count=count,
        flags=flags,
        chunks=tuple(chunks),
        sample_strings=strs,
    )


# ── InstallShield 5/6 ISc( (.hdr / .cab) structural parser ───────────────────


@dataclass(frozen=True)
class IsCabHeader:
    source: str
    size: int
    sha256: str
    version_raw: int
    major_version: int
    volume_info: int
    cab_descriptor_offset: int
    cab_descriptor_size: int
    is_header_file: bool
    strings_preview: Tuple[str, ...] = field(default_factory=tuple)

    def to_dict(self) -> Dict[str, object]:
        return {
            "source": self.source,
            "format": "installshield_iscab_hdr" if self.is_header_file else "installshield_iscab_data",
            "size": self.size,
            "sha256": self.sha256,
            "version_raw": f"0x{self.version_raw:08x}",
            "major_version": self.major_version,
            "volume_info": f"0x{self.volume_info:08x}",
            "cab_descriptor_offset": f"0x{self.cab_descriptor_offset:x}",
            "cab_descriptor_size": self.cab_descriptor_size,
            "strings_preview": list(self.strings_preview),
        }


def is_iscab(data: bytes) -> bool:
    return len(data) >= 24 and data[:4] == ISCAB_MAGIC


def parse_iscab_header(data: bytes, source: str = "<memory>") -> IsCabHeader:
    if not is_iscab(data):
        raise SfxContainerError(f"{source}: not an InstallShield ISc( cabinet/header")
    sha = hashlib.sha256(data).hexdigest()
    _sig, ver, vol, cab_off, cab_sz = struct.unpack_from("<4sIIII", data, 0)
    # InstallShield version encoding: bits 12..15 or high word encode major (5/6/7+)
    major = ((ver >> 12) & 0xF) if (ver & 0x0F000000) else ((ver >> 16) & 0xFF)
    is_hdr = cab_sz > 0 and cab_off + cab_sz <= len(data)
    region = data[cab_off:cab_off + min(cab_sz, 65536)] if is_hdr else data[:4096]
    strs = tuple(
        dict.fromkeys(
            m.group(0).decode("ascii")
            for m in re.finditer(rb"[A-Za-z0-9_.\-\\]{4,60}", region)
        )
    )[:32]
    return IsCabHeader(
        source=source,
        size=len(data),
        sha256=sha,
        version_raw=ver,
        major_version=major,
        volume_info=vol,
        cab_descriptor_offset=cab_off,
        cab_descriptor_size=cab_sz,
        is_header_file=is_hdr,
        strings_preview=strs,
    )


# ── IBM OS/2 PACK (A5 96 00 14) & PACK2 (A5 96 FF FF) parser ─────────────────


@dataclass(frozen=True)
class Os2PackMember:
    name: str
    offset: int
    compressed_size: int
    uncompressed_size: int
    date_dos: int
    time_dos: int
    compression_flag: int

    def to_dict(self) -> Dict[str, object]:
        return {
            "name": self.name,
            "offset": f"0x{self.offset:x}",
            "compressed_size": self.compressed_size,
            "uncompressed_size": self.uncompressed_size,
            "date_dos": f"0x{self.date_dos:04x}",
            "time_dos": f"0x{self.time_dos:04x}",
            "compression_flag": self.compression_flag,
        }


@dataclass(frozen=True)
class Os2PackArchive:
    source: str
    variant: str  # "os2_pack1" | "os2_pack2"
    size: int
    sha256: str
    members: Tuple[Os2PackMember, ...] = field(default_factory=tuple)

    def to_dict(self) -> Dict[str, object]:
        return {
            "source": self.source,
            "format": self.variant,
            "size": self.size,
            "sha256": self.sha256,
            "member_count": len(self.members),
            "members": [m.to_dict() for m in self.members],
        }


def is_os2_pack(data: bytes) -> bool:
    if len(data) < 20:
        return False
    return data[:4] in (OS2_PACK_MAGIC, OS2_PACK2_MAGIC)


def parse_os2_pack(data: bytes, source: str = "<memory>") -> Os2PackArchive:
    """Parse an IBM OS/2 PACK (0xA5960014) or PACK2 (0xA596FFFF) archive."""
    if not is_os2_pack(data):
        raise SfxContainerError(f"{source}: not an OS/2 PACK/PACK2 archive")
    sha = hashlib.sha256(data).hexdigest()
    members: List[Os2PackMember] = []

    if data[:4] == OS2_PACK_MAGIC:
        # Classic OS/2 PACK1: 20-byte header + null-terminated path + payload
        # [0:4]=A5960014, [4:6]=ver, [6:8]=date, [8:10]=time, [10:14]=uncomp_size, [14:16]=flags
        d_date, d_time, uncomp_sz, cflag = struct.unpack_from("<HHIH", data, 6)
        name_end = data.find(b"\x00", 20, min(len(data), 280))
        if name_end < 0:
            name = "<unnamed>"
            data_off = 20
        else:
            name = data[20:name_end].decode("ascii", errors="replace")
            data_off = name_end + 1
        members.append(
            Os2PackMember(
                name=name,
                offset=data_off,
                compressed_size=max(0, len(data) - data_off),
                uncompressed_size=uncomp_sz,
                date_dos=d_date,
                time_dos=d_time,
                compression_flag=cflag,
            )
        )
        return Os2PackArchive(source=source, variant="os2_pack1", size=len(data), sha256=sha, members=tuple(members))

    # OS/2 PACK2 (A5 96 FF FF): chained member records starting at offset 8
    pos = 8
    while pos + 24 <= len(data) and len(members) < 4096:
        # Each PACK2 entry: next_off(4), data_off/flags, uncomp_size(4), comp_size(4), date(2), time(2), name_len(2)
        nxt_off, uncomp_sz, comp_sz, d_date, d_time, cflag, name_len = struct.unpack_from("<IIIHHHH", data, pos)
        if name_len == 0 or name_len > 260 or pos + 20 + name_len > len(data):
            break
        name = data[pos + 20:pos + 20 + name_len].decode("ascii", errors="replace").rstrip("\x00")
        data_off = pos + 20 + name_len
        if comp_sz > len(data) - data_off:
            break
        members.append(
            Os2PackMember(
                name=name,
                offset=data_off,
                compressed_size=comp_sz,
                uncompressed_size=uncomp_sz,
                date_dos=d_date,
                time_dos=d_time,
                compression_flag=cflag,
            )
        )
        if nxt_off == 0 or nxt_off <= pos or nxt_off >= len(data):
            break
        pos = nxt_off

    return Os2PackArchive(source=source, variant="os2_pack2", size=len(data), sha256=sha, members=tuple(members))


# ── Unified PE / NE / LX / MZ SFX payload carver ─────────────────────────────


@dataclass(frozen=True)
class CarvedPayload:
    kind: str
    offset: int
    size: int
    summary: Dict[str, object]

    def to_dict(self) -> Dict[str, object]:
        return {
            "kind": self.kind,
            "offset": f"0x{self.offset:x}",
            "size": self.size,
            "summary": self.summary,
        }


def carve_sfx_payloads(data: bytes, source: str = "<memory>") -> Dict[str, object]:
    """Scan a PE/NE/LX/MZ wrapper for validated embedded legacy archive payloads."""
    sha = hashlib.sha256(data).hexdigest()
    wrapper = "raw"
    if len(data) >= 0x40 and data[:2] == b"MZ":
        e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
        if 0x40 <= e_lfanew <= len(data) - 4:
            sig = data[e_lfanew:e_lfanew + 4]
            if sig == b"PE\x00\x00":
                wrapper = "pe_sfx"
            elif sig[:2] == b"NE":
                wrapper = "os2_ne_sfx"
            elif sig[:2] in (b"LX", b"LE"):
                wrapper = "os2_lx_sfx"
            else:
                wrapper = "dos_mz_sfx"
        else:
            wrapper = "dos_mz_sfx"

    found: List[CarvedPayload] = []

    # 1. Validated MSCF cabinets
    for cab in find_cabs(data, source=source):
        found.append(
            CarvedPayload(
                kind="mscf_cab",
                offset=cab.base_offset,
                size=cab.cabinet_size,
                summary={
                    "folders": len(cab.folders),
                    "files": len(cab.files),
                    "compressions": sorted({f.comp_type for f in cab.folders}),
                    "sample_files": [f.name for f in cab.files[:8]],
                },
            )
        )

    # 2. Validated PKZIP archive (EOCD + ZipFile test)
    pk_pos = data.find(b"PK\x03\x04")
    if pk_pos >= 0:
        try:
            with zipfile.ZipFile(io.BytesIO(data[pk_pos:])) as zf:
                infos = zf.infolist()
                if infos:
                    found.append(
                        CarvedPayload(
                            kind="pkzip",
                            offset=pk_pos,
                            size=len(data) - pk_pos,
                            summary={
                                "member_count": len(infos),
                                "total_uncompressed": sum(i.file_size for i in infos),
                                "sample_files": [i.filename for i in infos[:8]],
                            },
                        )
                    )
        except (zipfile.BadZipFile, OSError, ValueError):
            pass

    # 3. Validated LHA/LZH (-lh0-/-lh5-/-lh6-/-lh7-)
    try:
        lha = parse_lha(data, source=source)
        if lha.members:
            found.append(
                CarvedPayload(
                    kind="lha",
                    offset=lha.base_offset,
                    size=len(data) - lha.base_offset,
                    summary={
                        "member_count": len(lha.members),
                        "methods": sorted({m.method for m in lha.members}),
                        "sample_files": [m.name for m in lha.members[:8]],
                    },
                )
            )
    except LegacyArchiveError:
        pass

    # 4. Validated InstallShield 5/6 ISc(
    is_pos = data.find(ISCAB_MAGIC)
    if is_pos >= 0 and is_iscab(data[is_pos:]):
        try:
            hdr = parse_iscab_header(data[is_pos:], source=f"{source}@0x{is_pos:x}")
            found.append(
                CarvedPayload(
                    kind="installshield_iscab",
                    offset=is_pos,
                    size=len(data) - is_pos,
                    summary=hdr.to_dict(),
                )
            )
        except SfxContainerError:
            pass

    # 5. Validated InstallShield 3.x Z (13 5D 65 8C)
    is3_pos = data.find(IS3_Z_MAGIC)
    if is3_pos >= 0 and is3_pos + 32 <= len(data):
        found.append(
            CarvedPayload(
                kind="installshield3_z",
                offset=is3_pos,
                size=len(data) - is3_pos,
                summary={"magic": IS3_Z_MAGIC.hex()},
            )
        )

    # 6. Validated OS/2 SaveDskF
    if len(data) >= 0x40 and data[:2] == b"\xaa\x59":
        try:
            skf = parse_savedskf(data, source=source)
            found.append(
                CarvedPayload(
                    kind="os2_savedskf",
                    offset=0,
                    size=len(data),
                    summary={"magic": data[:2].hex(), "files": len(skf.entries)},
                )
            )
        except Exception:
            pass

    # 7. Validated IBM ZZ\x01\x00
    zz_pos = data.find(IBM_ZZ_MAGIC)
    if zz_pos >= 0 and is_ibm_zz(data[zz_pos:]):
        try:
            zz = parse_ibm_zz(data[zz_pos:], source=f"{source}@0x{zz_pos:x}")
            found.append(
                CarvedPayload(
                    kind="ibm_zz0100",
                    offset=zz_pos,
                    size=len(data) - zz_pos,
                    summary={"chunk_count": zz.chunk_count, "flags": f"0x{zz.flags:08x}"},
                )
            )
        except SfxContainerError:
            pass

    # 8. Validated OS/2 PACK/PACK2
    for magic in (OS2_PACK_MAGIC, OS2_PACK2_MAGIC):
        p_pos = data.find(magic)
        if p_pos >= 0 and is_os2_pack(data[p_pos:]):
            try:
                pk = parse_os2_pack(data[p_pos:], source=f"{source}@0x{p_pos:x}")
                if pk.members:
                    found.append(
                        CarvedPayload(
                            kind=pk.variant,
                            offset=p_pos,
                            size=len(data) - p_pos,
                            summary={"member_count": len(pk.members), "sample_files": [m.name for m in pk.members[:8]]},
                        )
                    )
            except SfxContainerError:
                pass

    return {
        "source": source,
        "format": "sfx_carve_report",
        "wrapper": wrapper,
        "size": len(data),
        "sha256": sha,
        "payload_count": len(found),
        "payloads": [p.to_dict() for p in found],
    }


# ── CLI (ablation sfx) ────────────────────────────────────────────────────────


def _emit(payload: object) -> int:
    print(json.dumps(payload, indent=2))
    return 0


def build_sfx_parser(prog: str = "ablation sfx") -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog=prog,
        description="Pure-stdlib SFX payload carver, InstallShield ISc(, IBM ZZ0100, and OS/2 PACK/PACK2 analyzer",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_c = sub.add_parser("carve", help="scan a PE/NE/LX/MZ wrapper for validated embedded archive payloads")
    p_c.add_argument("input")

    p_is = sub.add_parser("iscab-info", help="inspect an InstallShield 5/6 ISc( .hdr or .cab file")
    p_is.add_argument("input")

    p_zz = sub.add_parser("zz-info", help="inspect an IBM ViaVoice ZZ\\x01\\x00 speech container")
    p_zz.add_argument("input")

    p_pk = sub.add_parser("pack2-info", help="inspect an IBM OS/2 PACK or PACK2 archive")
    p_pk.add_argument("input")
    return parser


def main_sfx(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_sfx_parser()
    args = parser.parse_args(argv)
    try:
        p = Path(args.input)
        data = p.read_bytes()
        if args.command == "carve":
            return _emit(carve_sfx_payloads(data, source=str(p)))
        if args.command == "iscab-info":
            return _emit(parse_iscab_header(data, source=str(p)).to_dict())
        if args.command == "zz-info":
            return _emit(parse_ibm_zz(data, source=str(p)).to_dict())
        if args.command == "pack2-info":
            return _emit(parse_os2_pack(data, source=str(p)).to_dict())
    except (SfxContainerError, ValueError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    return 0
