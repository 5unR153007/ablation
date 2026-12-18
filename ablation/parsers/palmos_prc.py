"""Pure-stdlib PalmOS 68k Resource Database (.prc) parser and M68K code disassembler.

Parses classic PalmOS .prc application and shared-library databases (78-byte
big-endian database header + 10-byte resource entries ``(type:4s, id:u16be,
offset:u32be)``), computes exact resource byte lengths, extracts ``tSTR``/``data``
strings, and disassembles Motorola 68000 ``code`` resources via Capstone
(``CS_ARCH_M68K``, ``CS_MODE_M68K_000 | CS_MODE_BIG_ENDIAN``) when installed.

Pure static analysis only; zero execution.
"""
from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
import hashlib
from pathlib import Path
import struct
from typing import Any, Dict, List, Optional, Tuple


class PalmosPrcError(ValueError):
    """Raised when an input is not a valid PalmOS .prc resource database."""


PRC_HEADER_SIZE = 78
PRC_ENTRY_SIZE = 10
_PALM_EPOCH = datetime(1904, 1, 1, tzinfo=timezone.utc)
_MAX_RECORDS = 65535
_KNOWN_DB_TYPES = frozenset({
    "appl", "libr", "shlb", "panl", "hack", "ovly", "rsrc", "exgl", "sysq", "fep ", "data",
})


def _palm_time_iso(seconds: int) -> str:
    if seconds <= 0:
        return ""
    try:
        dt = _PALM_EPOCH + timedelta(seconds=int(seconds))
        return dt.strftime("%Y-%m-%dT%H:%M:%SZ")
    except (OverflowError, OSError, ValueError):
        return ""


def _is_printable_fourcc(raw: bytes) -> bool:
    return len(raw) == 4 and all(0x20 <= b < 0x7F for b in raw)


@dataclass(frozen=True)
class PrcResource:
    index: int
    res_type: str
    res_id: int
    offset: int
    size: int
    sha256: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "index": self.index,
            "type": self.res_type,
            "id": self.res_id,
            "offset": f"0x{self.offset:x}",
            "size": self.size,
            "sha256": self.sha256,
        }


@dataclass(frozen=True)
class PalmosPrcImage:
    source: str
    file_size: int
    sha256: str
    name: str
    attributes: int
    version: int
    ctime_iso: str
    mtime_iso: str
    btime_iso: str
    db_type: str
    creator_id: str
    num_records: int
    resources: Tuple[PrcResource, ...] = field(default_factory=tuple)
    _raw_data: bytes = field(default=b"", repr=False, compare=False)

    def resource_bytes(self, res_type: str, res_id: int) -> bytes:
        for rec in self.resources:
            if rec.res_type == res_type and rec.res_id == res_id:
                return self._raw_data[rec.offset : rec.offset + rec.size]
        raise KeyError(f"Resource ({res_type!r}, id={res_id}) not found in {self.source}")

    def type_summary(self) -> Dict[str, Dict[str, int]]:
        counts: Counter[str] = Counter()
        byte_totals: Counter[str] = Counter()
        for rec in self.resources:
            counts[rec.res_type] += 1
            byte_totals[rec.res_type] += rec.size
        return {
            rtype: {"count": counts[rtype], "bytes": byte_totals[rtype]}
            for rtype in sorted(counts.keys())
        }

    def code_summary(self) -> Dict[str, Any]:
        code_recs = [r for r in self.resources if r.res_type == "code"]
        return {
            "code_resource_count": len(code_recs),
            "code_total_bytes": sum(r.size for r in code_recs),
            "code_ids": [r.res_id for r in code_recs],
        }

    def extract_strings(self, limit: int = 64) -> List[Dict[str, Any]]:
        out: List[Dict[str, Any]] = []
        for rec in self.resources:
            if rec.res_type not in ("tSTR", "tAIN", "tver"):
                continue
            blob = self._raw_data[rec.offset : rec.offset + rec.size]
            text = blob.split(b"\x00", 1)[0].decode("latin1", errors="replace").strip()
            if text:
                out.append({"type": rec.res_type, "id": rec.res_id, "text": text})
                if len(out) >= limit:
                    break
        return out

    def disassemble_code_resource(self, res_id: int = 1, max_insns: int = 64) -> Dict[str, Any]:
        blob = self.resource_bytes("code", res_id)
        try:
            import capstone

            cs = capstone.Cs(
                capstone.CS_ARCH_M68K,
                capstone.CS_MODE_M68K_000 | capstone.CS_MODE_BIG_ENDIAN,
            )
            cs.detail = False
            insns: List[Dict[str, Any]] = []
            for ins in cs.disasm(blob, 0):
                insns.append(
                    {
                        "offset": f"0x{ins.address:x}",
                        "bytes": ins.bytes.hex(),
                        "mnemonic": ins.mnemonic,
                        "op_str": ins.op_str,
                    }
                )
                if len(insns) >= max_insns:
                    break
            return {
                "resource_type": "code",
                "resource_id": res_id,
                "size": len(blob),
                "arch": "m68k_be",
                "disassembler": "capstone_m68k",
                "instruction_count": len(insns),
                "instructions": insns,
            }
        except Exception:
            words = [
                f"0x{struct.unpack_from('>H', blob, off)[0]:04x}"
                for off in range(0, min(len(blob) - 1, max_insns * 2), 2)
            ]
            return {
                "resource_type": "code",
                "resource_id": res_id,
                "size": len(blob),
                "arch": "m68k_be",
                "disassembler": "raw_be16_fallback",
                "instruction_count": len(words),
                "words": words,
            }

    def to_dict(self, include_resources: bool = True, strings_limit: int = 32) -> Dict[str, Any]:
        payload: Dict[str, Any] = {
            "source": self.source,
            "format": "palmos_prc_68k",
            "arch": "m68k_be",
            "file_size": self.file_size,
            "sha256": self.sha256,
            "name": self.name,
            "attributes": f"0x{self.attributes:04x}",
            "version": self.version,
            "created_utc": self.ctime_iso,
            "modified_utc": self.mtime_iso,
            "backup_utc": self.btime_iso,
            "db_type": self.db_type,
            "creator_id": self.creator_id,
            "num_records": self.num_records,
            "code_summary": self.code_summary(),
            "type_summary": self.type_summary(),
            "strings_sample": self.extract_strings(limit=strings_limit),
        }
        if include_resources:
            payload["resources"] = [r.to_dict() for r in self.resources]
        return payload


def is_palmos_prc(data: bytes) -> bool:
    """Return True if data has a structurally valid PalmOS resource database (.prc) header."""
    if len(data) < PRC_HEADER_SIZE:
        return False
    # Reject ELF/PE/ZIP/tar/a.out quickly
    if data[:4] in (b"\x7fELF", b"PK\x03\x04", b"MSCF"):
        return False
    if data[:2] == b"MZ":
        return False
    raw_name, attrs, _ver, _ct, _mt, _bt, _mod, _app, _sort, db_type, creator, _uid, _next, nrecs = (
        struct.unpack_from(">32sHHIIIIII4s4sIIH", data, 0)
    )
    if (attrs & 0x0001) == 0:  # dmHdrAttrResDB must be set for .prc
        return False
    if not _is_printable_fourcc(db_type) or not _is_printable_fourcc(creator):
        return False
    name_part = raw_name.split(b"\x00", 1)[0]
    if not name_part or not all(0x20 <= b < 0x7F for b in name_part):
        return False
    if nrecs == 0 or nrecs > _MAX_RECORDS:
        return False
    table_end = PRC_HEADER_SIZE + nrecs * PRC_ENTRY_SIZE
    if table_end > len(data):
        return False
    # Validate first entry type and offset
    rtype, _rid, roff = struct.unpack_from(">4sHI", data, PRC_HEADER_SIZE)
    if not _is_printable_fourcc(rtype):
        return False
    if roff < table_end or roff >= len(data):
        return False
    return True


def parse_palmos_prc(data: bytes, source: str = "<memory>") -> PalmosPrcImage:
    if not is_palmos_prc(data):
        raise PalmosPrcError(f"{source}: not a valid PalmOS .prc resource database")

    raw_name, attrs, version, ctime, mtime, btime, _mod, _app, _sort, db_type, creator, _uid, _next, nrecs = (
        struct.unpack_from(">32sHHIIIIII4s4sIIH", data, 0)
    )
    name = raw_name.split(b"\x00", 1)[0].decode("latin1", errors="replace").strip()
    table_end = PRC_HEADER_SIZE + nrecs * PRC_ENTRY_SIZE

    raw_entries: List[Tuple[int, str, int, int]] = []
    for idx in range(nrecs):
        off = PRC_HEADER_SIZE + idx * PRC_ENTRY_SIZE
        rtype_b, rid, roff = struct.unpack_from(">4sHI", data, off)
        if roff < table_end or roff > len(data):
            raise PalmosPrcError(f"{source}: resource[{idx}] offset 0x{roff:x} out of bounds")
        raw_entries.append((idx, rtype_b.decode("ascii", errors="replace"), rid, roff))

    sorted_offs = sorted(set(e[3] for e in raw_entries) | {len(data)})
    next_off_map: Dict[int, int] = {}
    for i in range(len(sorted_offs) - 1):
        next_off_map[sorted_offs[i]] = sorted_offs[i + 1]

    resources: List[PrcResource] = []
    for idx, rtype, rid, roff in raw_entries:
        rend = next_off_map.get(roff, len(data))
        rsize = max(0, rend - roff)
        rsha = hashlib.sha256(data[roff : roff + rsize]).hexdigest()
        resources.append(PrcResource(idx, rtype, rid, roff, rsize, rsha))

    return PalmosPrcImage(
        source=source,
        file_size=len(data),
        sha256=hashlib.sha256(data).hexdigest(),
        name=name,
        attributes=attrs,
        version=version,
        ctime_iso=_palm_time_iso(ctime),
        mtime_iso=_palm_time_iso(mtime),
        btime_iso=_palm_time_iso(btime),
        db_type=db_type.decode("ascii", errors="replace"),
        creator_id=creator.decode("ascii", errors="replace"),
        num_records=nrecs,
        resources=tuple(resources),
        _raw_data=data,
    )


def open_palmos_prc(path: str | Path) -> PalmosPrcImage:
    p = Path(path)
    return parse_palmos_prc(p.read_bytes(), source=str(p))


__all__ = [
    "PRC_ENTRY_SIZE",
    "PRC_HEADER_SIZE",
    "PalmosPrcError",
    "PalmosPrcImage",
    "PrcResource",
    "is_palmos_prc",
    "open_palmos_prc",
    "parse_palmos_prc",
]
