"""Pure-stdlib Siemens SIMATIC STEP 7 v5.x project, dBase DBF/DBT, and MC7 analyzer.

Parses classic STEP 7 project directories and ``.zip`` archives in memory
without temporary disk extraction. Supports dBase III/III+/IV ``.DBF`` tables
and ``.DBT`` memo containers (version bytes ``0x03``, ``0x83``, ``0x8b``),
symbol tables (``SYMLIST.DBF``), offline/online block containers
(``BSTCNTOF.DBF``, ``BSTCNTON.DBF``, ``BAUSTEIN.DBF``, ``SUBBLK.DBF``/``.DBT``),
bounded S7-300/400 MC7 bytecode static analysis, NetPro connection tables
(``VERBTAB.DBF``, ``IPVERB.DBF``, ``sdb/*.PG``), structured SCL source
inventories (``S7CONTAI.DBF``, ``*.SCL``), and WinCC Flexible HMI metadata.
"""

from __future__ import annotations

import hashlib
import os
import posixpath
import re
import struct
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

MAX_DBF_BYTES = 128 * 1024 * 1024
MAX_DBT_BYTES = 256 * 1024 * 1024
MAX_DBF_RECORDS = 500_000
MAX_MEMO_BYTES = 16 * 1024 * 1024
MAX_MC7_INSNS = 50_000

SUPPORTED_DBF_VERSIONS = frozenset({0x03, 0x04, 0x30, 0x83, 0x8B})

# Compiled MC7 / data subblock types in SUBBLK.DBF
EXECUTABLE_SUBBLK_TYPES: dict[int, str] = {
    1: "UDT",
    8: "OB",
    10: "DB",
    12: "FC",
    13: "SFC",
    14: "FB",
    15: "SFB",
}

# Companion interface / declaration / comment subblock types in SUBBLK.DBF
METADATA_SUBBLK_TO_MAIN: dict[int, str] = {
    3: "OB",
    4: "FB",
    5: "FC",
    6: "DB",
    7: "SDB",
    9: "SFB",
    11: "SFC",
    17: "OB",
    18: "FB",
    19: "FC",
    20: "DB",
    21: "SFB",
    22: "SFC",
    24: "OB",
    25: "FB",
    26: "FC",
    39: "UDT",
}

STEP7_LANGUAGES: dict[int, str] = {
    0: "UNKNOWN",
    1: "STL",
    2: "LAD",
    3: "FBD",
    4: "SCL",
    5: "DB",
    6: "GRAPH",
    7: "CFC",
}

_KNOWN_TECH_CREATORS = frozenset({
    "SIMATIC",
    "STEP 7",
    "S7 CPU",
    "CPU S7",
    "SIEMENS",
    "WINCC",
    "WINCC FLEXIBLE",
    "FL",
    "AB-CO",
    "AB-ATB-IF",
    "AB-ABT-IF",
    "AT-ATB-IF",
    "ABATBIF",
    "ABABTIF",
})

_GROUP_CODE_RE = re.compile(r"^[A-Z0-9][A-Z0-9_/-]{0,18}$")
_HUMAN_NAME_RE = re.compile(
    r"^[A-Z\xc0-\xd6\xd8-\xde][a-z\xdf-\xf6\xf8-\xff]+"
    r"(?:\s+[A-Z\xc0-\xd6\xd8-\xde][a-z\xdf-\xf6\xf8-\xff.\-]+)+$"
)
_ATTRIBUTION_LINE_RE = re.compile(
    r"(?i)\b(written\s+by|created\s+by|prepared\s+by|checked\s+by|"
    r"approved\s+by|modified\s+by|authored\s+by|author)\s*(:?)\s*[^\r\n*;)]+"
)
_INLINE_BY_NAME_RE = re.compile(
    r"(?i)\b(provided\s+by|developed\s+(?:[^.\r\n]{0,40}\s+)?by)\s+"
    r"[A-Z\xc0-\xd6\xd8-\xde][a-z\xdf-\xf6\xf8-\xff]+"
    r"(?:\s+[A-Z\xc0-\xd6\xd8-\xde][a-z\xdf-\xf6\xf8-\xff.\-]+)+"
)
_GROUP_COMMA_NAME_RE = re.compile(
    r"\b((?:AB|AT|BE|EN|TE|PH|IT)-[A-Z0-9-]+)\s*,\s*[^\r\n;*)]+"
)
_MKPROFIL_PATH_RE = re.compile(
    r"(?i)(MkProfil/)(?:(ABPC[0-9A-Z_-]+|[A-Z0-9_-]*PC[0-9A-Z_-]+)/)?([^/]+)(/)"
)


class Step7ParseError(ValueError):
    """Raised when a STEP 7 or dBase DBF/DBT structure is malformed or out of bounds."""


def redact_creator(value: str, *, enabled: bool = True) -> str:
    """Redact personal human names or user handles from a STEP 7 creator/author field."""
    cleaned = value.strip()
    if not enabled or not cleaned:
        return cleaned
    if "," in cleaned:
        prefix = cleaned.split(",", 1)[0].strip()
        if prefix.upper() in _KNOWN_TECH_CREATORS or _GROUP_CODE_RE.match(prefix):
            return prefix
        return "[REDACTED]"
    if cleaned.upper() in _KNOWN_TECH_CREATORS or _GROUP_CODE_RE.match(cleaned):
        return cleaned
    if _HUMAN_NAME_RE.match(cleaned):
        return "[REDACTED]"
    # Lowercase or mixed personal login handles
    if re.match(r"^[a-z][a-z0-9._-]{2,20}$", cleaned):
        return "[REDACTED]"
    return redact_personal_names(cleaned, enabled=enabled)


def redact_personal_names(text: str, *, enabled: bool = True) -> str:
    """Structurally redact engineer attributions and personal names from comments/text."""
    if not enabled or not text:
        return text
    out = _GROUP_COMMA_NAME_RE.sub(r"\1", text)
    out = _ATTRIBUTION_LINE_RE.sub(
        lambda m: f"{m.group(1)}{m.group(2)} [REDACTED]",
        out,
    )
    out = _INLINE_BY_NAME_RE.sub(r"\1 [REDACTED]", out)
    return out


def redact_project_path(path: str, *, enabled: bool = True) -> str:
    """Redact workstation username segments under STEP 7 Global/MkProfil paths."""
    norm = path.replace("\\", "/")
    if not enabled or "mkprofil/" not in norm.lower():
        return norm

    def _repl(match: re.Match[str]) -> str:
        prefix, host, user_seg, slash = match.groups()
        if user_seg.lower() in {"makelog", "compile", "load", "setsett"}:
            return match.group(0)
        host_part = f"{host}/" if host else ""
        return f"{prefix}{host_part}[REDACTED]{slash}"

    return _MKPROFIL_PATH_RE.sub(_repl, norm)


@dataclass(frozen=True)
class DbfField:
    """Schema descriptor for one dBase III/IV column."""

    name: str
    field_type: str
    length: int
    decimals: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "field_type": self.field_type,
            "length": self.length,
            "decimals": self.decimals,
        }


@dataclass
class DbfTable:
    """Parsed dBase III/III+/IV table with optional DBT memo payloads."""

    name: str
    version: int
    last_update: str
    record_count: int
    header_len: int
    record_len: int
    fields: list[DbfField]
    records: list[dict[str, Any]]
    memo_blobs: list[dict[str, bytes]] = field(default_factory=list, repr=False)
    deleted_count: int = 0

    @classmethod
    def from_path(
        cls,
        path: str | Path,
        dbt_path: str | Path | None = None,
        *,
        include_deleted: bool = False,
        encoding: str = "cp1252",
    ) -> DbfTable:
        p = Path(path)
        dbf_bytes = p.read_bytes()
        dbt_bytes: bytes | None = None
        if dbt_path is not None:
            dbt_bytes = Path(dbt_path).read_bytes()
        else:
            for ext in (".DBT", ".dbt"):
                cand = p.with_suffix(ext)
                if cand.is_file():
                    dbt_bytes = cand.read_bytes()
                    break
        return cls.from_bytes(
            dbf_bytes,
            dbt_bytes,
            name=p.name,
            include_deleted=include_deleted,
            encoding=encoding,
        )

    @classmethod
    def from_bytes(
        cls,
        dbf_bytes: bytes,
        dbt_bytes: bytes | None = None,
        *,
        name: str = "",
        include_deleted: bool = False,
        encoding: str = "cp1252",
    ) -> DbfTable:
        if len(dbf_bytes) > MAX_DBF_BYTES:
            raise Step7ParseError(f"DBF exceeds maximum size ({len(dbf_bytes)} bytes)")
        if dbt_bytes is not None and len(dbt_bytes) > MAX_DBT_BYTES:
            raise Step7ParseError(f"DBT exceeds maximum size ({len(dbt_bytes)} bytes)")
        if len(dbf_bytes) < 32:
            raise Step7ParseError("DBF header truncated (< 32 bytes)")

        version = dbf_bytes[0]
        if version not in SUPPORTED_DBF_VERSIONS:
            raise Step7ParseError(f"Unsupported DBF version byte: 0x{version:02x}")

        yy, mm, dd = dbf_bytes[1], dbf_bytes[2], dbf_bytes[3]
        year = (1900 + yy) if yy >= 70 else (2000 + yy) if yy < 70 else (1900 + yy)
        if yy >= 100:
            year = 1900 + yy
        last_update = f"{year:04d}-{mm:02d}-{dd:02d}"

        record_count, header_len, record_len = struct.unpack_from("<IHH", dbf_bytes, 4)
        if record_count > MAX_DBF_RECORDS:
            raise Step7ParseError(f"DBF record count {record_count} exceeds limit")
        if header_len < 32 or header_len > len(dbf_bytes):
            raise Step7ParseError(f"Invalid DBF header length {header_len}")
        if record_len < 1:
            raise Step7ParseError(f"Invalid DBF record length {record_len}")

        fields: list[DbfField] = []
        pos = 32
        while pos + 32 <= header_len and dbf_bytes[pos] != 0x0D:
            raw_name = dbf_bytes[pos : pos + 11].split(b"\x00", 1)[0]
            fname = raw_name.decode("latin1", errors="replace").strip()
            ftype = chr(dbf_bytes[pos + 11])
            flen = dbf_bytes[pos + 16]
            fdec = dbf_bytes[pos + 17]
            if not fname or ftype not in {"C", "N", "F", "L", "D", "M", "B", "I"}:
                raise Step7ParseError(f"Invalid DBF field descriptor {fname!r} ({ftype!r})")
            fields.append(DbfField(name=fname, field_type=ftype, length=flen, decimals=fdec))
            pos += 32

        expected_row_bytes = 1 + sum(f.length for f in fields)
        if expected_row_bytes > record_len:
            raise Step7ParseError(
                f"DBF field lengths ({expected_row_bytes}) exceed record_len ({record_len})"
            )

        memo_block_size = _detect_dbt_block_size(version, dbt_bytes)
        records: list[dict[str, Any]] = []
        memo_blobs: list[dict[str, bytes]] = []
        deleted_count = 0

        for idx in range(record_count):
            rec_off = header_len + idx * record_len
            if rec_off + record_len > len(dbf_bytes):
                break
            raw_rec = dbf_bytes[rec_off : rec_off + record_len]
            del_flag = raw_rec[0]
            is_deleted = del_flag == 0x2A
            if is_deleted:
                deleted_count += 1
                if not include_deleted:
                    continue

            off = 1
            row: dict[str, Any] = {}
            if include_deleted:
                row["_deleted"] = is_deleted
            row_memos: dict[str, bytes] = {}

            for fld in fields:
                cell = raw_rec[off : off + fld.length]
                off += fld.length
                if fld.field_type == "M":
                    blk_str = cell.split(b"\x00", 1)[0].decode("latin1", errors="ignore").strip()
                    blk_idx = int(blk_str) if blk_str.isdigit() else 0
                    row[fld.name] = blk_idx
                    if dbt_bytes is not None and blk_idx > 0:
                        row_memos[fld.name] = _extract_dbt_memo(
                            dbt_bytes,
                            version=version,
                            block_index=blk_idx,
                            block_size=memo_block_size,
                        )
                    else:
                        row_memos[fld.name] = b""
                elif fld.field_type in {"N", "F"}:
                    sval = cell.split(b"\x00", 1)[0].decode("latin1", errors="ignore").strip()
                    if not sval:
                        row[fld.name] = None
                    elif fld.decimals == 0 and re.match(r"^[+-]?\d+$", sval):
                        row[fld.name] = int(sval)
                    else:
                        try:
                            row[fld.name] = float(sval)
                        except ValueError:
                            row[fld.name] = sval
                elif fld.field_type == "L":
                    ch = cell[:1].upper()
                    row[fld.name] = True if ch in {b"T", b"Y"} else False if ch in {b"F", b"N"} else None
                else:
                    row[fld.name] = (
                        cell.split(b"\x00", 1)[0].decode(encoding, errors="replace").strip()
                    )
                    row_memos[f"_raw_{fld.name}"] = cell

            records.append(row)
            memo_blobs.append(row_memos)

        return cls(
            name=name,
            version=version,
            last_update=last_update,
            record_count=record_count,
            header_len=header_len,
            record_len=record_len,
            fields=fields,
            records=records,
            memo_blobs=memo_blobs,
            deleted_count=deleted_count,
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "source_type": "dbf",
            "name": self.name,
            "version": f"0x{self.version:02x}",
            "last_update": self.last_update,
            "record_count": self.record_count,
            "active_records": len(self.records),
            "deleted_records": self.deleted_count,
            "header_len": self.header_len,
            "record_len": self.record_len,
            "fields": [f.to_dict() for f in self.fields],
            "records": self.records,
        }


def _detect_dbt_block_size(version: int, dbt_bytes: bytes | None) -> int:
    if dbt_bytes is None or len(dbt_bytes) < 22:
        return 512
    if version == 0x8B:
        bsize = struct.unpack_from("<H", dbt_bytes, 20)[0]
        if 64 <= bsize <= 65535:
            return bsize
    return 512


def _extract_dbt_memo(
    dbt_bytes: bytes,
    *,
    version: int,
    block_index: int,
    block_size: int = 512,
) -> bytes:
    start = block_index * block_size
    if start < 0 or start >= len(dbt_bytes):
        return b""
    if version == 0x8B and start + 8 <= len(dbt_bytes):
        if dbt_bytes[start : start + 4] == b"\xff\xff\x08\x00":
            total_len = struct.unpack_from("<I", dbt_bytes, start + 4)[0]
            if total_len >= 8:
                payload_len = min(total_len - 8, MAX_MEMO_BYTES, len(dbt_bytes) - (start + 8))
                return dbt_bytes[start + 8 : start + 8 + payload_len]
    # dBase III+ (0x83) or headerless memo fallback terminated by 0x1A
    max_end = min(len(dbt_bytes), start + MAX_MEMO_BYTES)
    eof = dbt_bytes.find(b"\x1a", start, max_end)
    if eof >= 0:
        return dbt_bytes[start:eof]
    return dbt_bytes[start:max_end]


@dataclass(frozen=True)
class Mc7Instruction:
    """Single decoded Siemens S7-300/400 MC7 instruction."""

    offset: int
    mnemonic: str
    operand: str
    raw_hex: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "offset": self.offset,
            "mnemonic": self.mnemonic,
            "operand": self.operand,
            "raw_hex": self.raw_hex,
        }


@dataclass
class Mc7Analysis:
    """Bounded static disassembly and reference summary for an MC7 block."""

    byte_length: int
    instruction_count: int
    calls: list[dict[str, Any]] = field(default_factory=list)
    opened_dbs: list[str] = field(default_factory=list)
    io_accesses: list[dict[str, Any]] = field(default_factory=list)
    stl_preview: list[str] = field(default_factory=list)
    truncated: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "byte_length": self.byte_length,
            "instruction_count": self.instruction_count,
            "calls": self.calls,
            "opened_dbs": self.opened_dbs,
            "io_accesses": self.io_accesses,
            "stl_preview": self.stl_preview,
            "truncated": self.truncated,
        }


_MC7_7E_MAP: dict[int, tuple[str, str, str]] = {
    0x01: ("L", "PIB", "PI"),
    0x02: ("L", "PIW", "PI"),
    0x03: ("L", "PID", "PI"),
    0x05: ("T", "PQB", "PQ"),
    0x06: ("T", "PQW", "PQ"),
    0x07: ("T", "PQD", "PQ"),
    0x11: ("L", "IB", "I"),
    0x12: ("L", "IW", "I"),
    0x13: ("L", "ID", "I"),
    0x15: ("T", "IB", "I"),
    0x16: ("T", "IW", "I"),
    0x17: ("T", "ID", "I"),
    0x21: ("L", "QB", "Q"),
    0x22: ("L", "QW", "Q"),
    0x23: ("L", "QD", "Q"),
    0x25: ("T", "QB", "Q"),
    0x26: ("T", "QW", "Q"),
    0x27: ("T", "QD", "Q"),
    0x31: ("L", "MB", "M"),
    0x32: ("L", "MW", "M"),
    0x33: ("L", "MD", "M"),
    0x35: ("T", "MB", "M"),
    0x36: ("T", "MW", "M"),
    0x37: ("T", "MD", "M"),
    0x41: ("L", "DBB", "DB"),
    0x42: ("L", "DBW", "DB"),
    0x43: ("L", "DBD", "DB"),
    0x45: ("T", "DBB", "DB"),
    0x46: ("T", "DBW", "DB"),
    0x47: ("T", "DBD", "DB"),
    0x51: ("L", "DIB", "DI"),
    0x52: ("L", "DIW", "DI"),
    0x53: ("L", "DID", "DI"),
    0x55: ("T", "DIB", "DI"),
    0x56: ("T", "DIW", "DI"),
    0x57: ("T", "DID", "DI"),
    0x61: ("L", "LB", "L"),
    0x62: ("L", "LW", "L"),
    0x63: ("L", "LD", "L"),
    0x65: ("T", "LB", "L"),
    0x66: ("T", "LW", "L"),
    0x67: ("T", "LD", "L"),
}

_MC7_68_OPS: dict[int, str] = {
    0x00: "+I",
    0x01: "-I",
    0x02: "*I",
    0x03: "/I",
    0x1C: "CLR",
    0x1D: "SET",
    0x1E: "NOT",
    0x2C: "SAVE",
}


def analyze_mc7(
    code: bytes,
    *,
    max_insns: int = MAX_MC7_INSNS,
    preview_limit: int = 32,
) -> Mc7Analysis:
    """Perform bounded S7-300/400 MC7 static disassembly and call/IO extraction."""
    calls: list[dict[str, Any]] = []
    opened_dbs: list[str] = []
    opened_seen: set[str] = set()
    io_accesses: list[dict[str, Any]] = []
    preview: list[str] = []

    pos = 0
    count = 0
    n = len(code)
    truncated = False

    def _record_db(tag: str) -> None:
        if tag not in opened_seen:
            opened_seen.add(tag)
            opened_dbs.append(tag)

    while pos + 2 <= n:
        if count >= max_insns:
            truncated = True
            break

        b0 = code[pos]
        b1 = code[pos + 1]
        mnem = "RAW"
        oper = f"0x{b0:02x}{b1:02x}"
        step = 2

        if b0 == 0x65 and b1 == 0x00:
            mnem, oper = "BEU", ""
        elif b0 == 0x65 and b1 == 0x01:
            mnem, oper = "BEC", ""
        elif b0 == 0x05 and b1 == 0x00:
            mnem, oper = "BE", ""
        elif (b0 == 0x00 and b1 == 0x00) or (b0 == 0xFF and b1 == 0xFF):
            mnem, oper = "NOP", "0" if b0 == 0 else "1"
        elif b0 == 0x68:
            mnem = _MC7_68_OPS.get(b1, "ALU_RLO")
            oper = "" if b1 in _MC7_68_OPS else f"0x{b1:02x}"
        elif b0 == 0x10:
            mnem, oper = "BLD", str(b1)
        elif b0 == 0x20:
            mnem, oper = "OPN", f"DB {b1}"
            _record_db(f"DB{b1}")
        elif b0 == 0x3D:
            mnem, oper = "UC", f"FC {b1}"
            calls.append({"offset": pos, "op": "UC", "target_type": "FC", "target_number": b1})
        elif b0 == 0xBD:
            mnem, oper = "CC", f"FC {b1}"
            calls.append({"offset": pos, "op": "CC", "target_type": "FC", "target_number": b1})
        elif b0 == 0x75:
            mnem, oper = "UC", f"FB {b1}"
            calls.append({"offset": pos, "op": "UC", "target_type": "FB", "target_number": b1})
        elif b0 == 0xF5:
            mnem, oper = "CC", f"FB {b1}"
            calls.append({"offset": pos, "op": "CC", "target_type": "FB", "target_number": b1})
        elif b0 == 0x70 and b1 == 0x0B and pos + 4 <= n:
            pwords = struct.unpack_from(">H", code, pos + 2)[0]
            extra_ptrs = max(0, (pwords // 2) - 1)
            total_step = 4 + extra_ptrs * 4
            # Verify parameter area descriptors look like S7 4-byte area pointers
            if pos + total_step <= n and all(
                code[pos + 4 + k * 4] in {0x80, 0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87}
                for k in range(extra_ptrs)
            ):
                step = total_step
                mnem, oper = "CALL_ARGS", f"params={extra_ptrs}"
            else:
                step = 4
                mnem, oper = "BLD_CALL", f"0x{pwords:04x}"
        elif b0 == 0xFB:
            if b1 == 0x7C:
                mnem, oper = "CDB", ""
                step = 2
            elif b1 in {0x70, 0x71, 0x72, 0x73, 0x74, 0x75, 0x76, 0x77, 0x78, 0x79} and pos + 4 <= n:
                num = struct.unpack_from(">H", code, pos + 2)[0]
                step = 4
                if b1 in {0x70, 0x71}:
                    op = "UC" if b1 == 0x70 else "CC"
                    mnem, oper = op, f"FC {num}"
                    calls.append({"offset": pos, "op": op, "target_type": "FC", "target_number": num})
                elif b1 in {0x72, 0x73}:
                    op = "UC" if b1 == 0x72 else "CC"
                    mnem, oper = op, f"FB {num}"
                    calls.append({"offset": pos, "op": op, "target_type": "FB", "target_number": num})
                elif b1 in {0x74, 0x75}:
                    op = "UC" if b1 == 0x74 else "CC"
                    mnem, oper = op, f"SFC {num}"
                    calls.append({"offset": pos, "op": op, "target_type": "SFC", "target_number": num})
                elif b1 in {0x76, 0x77}:
                    op = "UC" if b1 == 0x76 else "CC"
                    mnem, oper = op, f"SFB {num}"
                    calls.append({"offset": pos, "op": op, "target_type": "SFB", "target_number": num})
                elif b1 == 0x78:
                    mnem, oper = "OPN", f"DB {num}"
                    _record_db(f"DB{num}")
                elif b1 == 0x79:
                    mnem, oper = "OPN", f"DI {num}"
                    _record_db(f"DI{num}")
            elif pos + 4 <= n:
                imm = struct.unpack_from(">H", code, pos + 2)[0]
                step = 4
                mnem, oper = f"EXT_FB_{b1:02X}", f"0x{imm:04x}"
        elif b0 == 0x7E and pos + 4 <= n:
            addr = struct.unpack_from(">H", code, pos + 2)[0]
            step = 4
            mapped = _MC7_7E_MAP.get(b1)
            if mapped is not None:
                op, width_tag, area = mapped
                mnem = op
                oper = f"{width_tag} {addr}"
                if area in {"PI", "PQ", "I", "Q", "M", "DB", "DI"}:
                    io_accesses.append({
                        "offset": pos,
                        "op": op,
                        "area": area,
                        "operand": f"{width_tag} {addr}",
                        "address": addr,
                    })
            else:
                mnem, oper = "MEM_7E", f"0x{b1:02x} {addr}"
        elif b0 == 0x30 and pos + 4 <= n:
            imm16 = struct.unpack_from(">H", code, pos + 2)[0]
            step = 4
            mnem, oper = "L", f"W#16#{imm16:04x}"
        elif b0 == 0x38 and pos + 6 <= n:
            imm32 = struct.unpack_from(">I", code, pos + 2)[0]
            step = 6
            mnem, oper = "L", f"DW#16#{imm32:08x}"
        elif b0 in {0x00, 0x01, 0x41} and (b1 & 0xF0) in {0x10, 0x20, 0x30, 0x40, 0x50, 0x60} and pos + 4 <= n:
            addr = struct.unpack_from(">H", code, pos + 2)[0]
            bit = b1 & 0x07
            area_nib = (b1 >> 4) & 0x0F
            area_map = {1: "I", 2: "Q", 3: "M", 4: "DBX", 5: "DIX", 6: "L"}
            area_name = area_map.get(area_nib, "BIT")
            bit_op = {0x00: "A", 0x01: "O", 0x41: "="}[b0]
            step = 4
            mnem, oper = bit_op, f"{area_name} {addr}.{bit}"
            if area_name in {"I", "Q", "M", "DBX", "DIX"}:
                io_accesses.append({
                    "offset": pos,
                    "op": bit_op,
                    "area": area_name.rstrip("X"),
                    "operand": oper,
                    "address": addr,
                })
        elif b0 == 0xFE and pos + 4 <= n:
            if b1 == 0x0B and pos + 6 <= n:
                ptr = struct.unpack_from(">I", code, pos + 2)[0]
                step = 6
                mnem, oper = "LAR1", f"P#0x{ptr:08x}"
            else:
                imm16 = struct.unpack_from(">H", code, pos + 2)[0]
                step = 4
                mnem, oper = f"AR_FE_{b1:02X}", f"0x{imm16:04x}"
        elif b0 == 0xFF and pos + 4 <= n:
            disp = struct.unpack_from(">h", code, pos + 2)[0]
            step = 4
            mnem, oper = f"J_{b1:02X}", f"{disp:+d}"
        elif b0 in {0x79, 0xBE} and pos + 4 <= n:
            imm16 = struct.unpack_from(">H", code, pos + 2)[0]
            step = 4
            mnem, oper = f"LOC_{b0:02X}_{b1:02X}", f"0x{imm16:04x}"

        if len(preview) < preview_limit:
            stmt = f"{mnem} {oper}".strip()
            preview.append(f"0x{pos:04x}: {stmt}")

        pos += step
        count += 1

    return Mc7Analysis(
        byte_length=n,
        instruction_count=count,
        calls=calls,
        opened_dbs=opened_dbs,
        io_accesses=io_accesses,
        stl_preview=preview,
        truncated=truncated,
    )


@dataclass
class Step7Symbol:
    """One row from SYMLIST.DBF."""

    symbol: str
    address: str
    datatype: str
    comment: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "symbol": self.symbol,
            "address": self.address,
            "datatype": self.datatype,
            "comment": self.comment,
        }


@dataclass
class Step7Block:
    """Compiled or data block recovered from SUBBLK.DBF + SUBBLK.DBT + SYMLIST.DBF."""

    block_type: str
    block_number: int
    block_id: str
    symbol: str
    block_name: str
    author: str
    language: str
    mc7_length: int
    total_length: int
    know_how_protected: bool
    password_code: int
    container_path: str
    interface_preview: str = ""
    mc7: Mc7Analysis | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "block_type": self.block_type,
            "block_number": self.block_number,
            "block_id": self.block_id,
            "symbol": self.symbol,
            "block_name": self.block_name,
            "author": self.author,
            "language": self.language,
            "mc7_length": self.mc7_length,
            "total_length": self.total_length,
            "know_how_protected": self.know_how_protected,
            "password_code": self.password_code,
            "container_path": self.container_path,
            "interface_preview": self.interface_preview,
            "mc7": self.mc7.to_dict() if self.mc7 is not None else None,
        }


@dataclass
class Step7Project:
    """Parsed Siemens SIMATIC STEP 7 v5.x project inventory and security audit."""

    source_path: str
    source_type: str
    sha256: str
    project_roots: list[str]
    metadata: dict[str, Any]
    symbols: list[Step7Symbol]
    blocks: list[Step7Block]
    call_graph: list[dict[str, Any]]
    container_comparison: dict[str, Any]
    connections: list[dict[str, Any]]
    network_endpoints: list[dict[str, Any]]
    sources: list[dict[str, Any]]
    hmi: dict[str, Any]
    findings: list[dict[str, Any]]

    @classmethod
    def from_target(cls, path: str | Path, *, redact_names: bool = True) -> Step7Project | DbfTable:
        """Load a STEP 7 directory, .zip archive, or standalone .DBF file."""
        p = Path(path)
        if not p.exists():
            raise FileNotFoundError(f"Target not found: {path}")
        if p.is_dir():
            return cls.from_dir(p, redact_names=redact_names)
        if p.suffix.lower() == ".dbf":
            return DbfTable.from_path(p)
        if zipfile.is_zipfile(p):
            return cls.from_zip(p, redact_names=redact_names)
        # Check DBF version header fallback for extensionless DBF files
        head = p.read_bytes()[:32]
        if len(head) >= 32 and head[0] in SUPPORTED_DBF_VERSIONS:
            return DbfTable.from_path(p)
        raise Step7ParseError(f"Unsupported STEP 7 target: {path}")

    @classmethod
    def from_dir(cls, path: str | Path, *, redact_names: bool = True) -> Step7Project:
        root = Path(path)
        if not root.is_dir():
            raise Step7ParseError(f"Not a directory: {path}")

        files: dict[str, Callable[[], bytes]] = {}
        sizes: dict[str, int] = {}
        h = hashlib.sha256()
        for dirpath, _, filenames in os.walk(root):
            for fn in sorted(filenames):
                full = Path(dirpath) / fn
                if not full.is_file():
                    continue
                rel = full.relative_to(root).as_posix()
                files[rel] = full.read_bytes
                st = full.stat()
                sizes[rel] = st.st_size
                h.update(rel.encode("utf-8"))
                h.update(str(st.st_size).encode("ascii"))

        return cls._build_from_vfs(
            source_path=str(root),
            source_type="dir",
            sha256=h.hexdigest(),
            files=files,
            sizes=sizes,
            redact_names=redact_names,
        )

    @classmethod
    def from_zip(cls, path: str | Path, *, redact_names: bool = True) -> Step7Project:
        zp = Path(path)
        raw_zip = zp.read_bytes()
        sha256 = hashlib.sha256(raw_zip).hexdigest()

        with zipfile.ZipFile(zp, "r") as zf:
            blobs: dict[str, bytes] = {}
            sizes: dict[str, int] = {}
            for info in zf.infolist():
                if info.is_dir():
                    continue
                norm = info.filename.replace("\\", "/").lstrip("/")
                sizes[norm] = info.file_size
                # Stream only STEP 7 / HMI metadata / source files we inspect; skip huge .hmi SQL MDFs
                low = norm.lower()
                if low.endswith((".hmi", ".ldf", ".cmf", ".bmp", ".ico", ".pdf", ".exe")):
                    continue
                if info.file_size <= MAX_DBT_BYTES:
                    blobs[norm] = zf.read(info)

        files: dict[str, Callable[[], bytes]] = {
            k: (lambda b=v: b) for k, v in blobs.items()
        }
        return cls._build_from_vfs(
            source_path=str(zp),
            source_type="zip",
            sha256=sha256,
            files=files,
            sizes=sizes,
            redact_names=redact_names,
        )

    @classmethod
    def _build_from_vfs(
        cls,
        *,
        source_path: str,
        source_type: str,
        sha256: str,
        files: dict[str, Callable[[], bytes]],
        sizes: dict[str, int],
        redact_names: bool,
    ) -> Step7Project:
        ci_map: dict[str, str] = {k.lower(): k for k in sizes}

        def _read_opt(rel_path: str) -> bytes | None:
            actual = ci_map.get(rel_path.lower())
            if actual is None or actual not in files:
                return None
            return files[actual]()

        # Discover .s7p project roots
        s7p_files = sorted(k for k in sizes if k.lower().endswith(".s7p"))
        project_roots = sorted({posixpath.dirname(p) for p in s7p_files})
        if not project_roots and any(k.lower().endswith(".dbf") for k in sizes):
            project_roots = [""]
        if not project_roots:
            raise Step7ParseError(f"No STEP 7 project (.s7p or .DBF) found in {source_path}")

        project_names: list[str] = []
        project_guids: list[str] = []
        for s7p in s7p_files:
            raw = _read_opt(s7p) or b""
            project_names.append(posixpath.splitext(posixpath.basename(s7p))[0])
            for m in re.finditer(rb"\{[0-9A-Fa-f-]{36}\}", raw):
                guid = m.group(0).decode("ascii")
                if guid not in project_guids:
                    project_guids.append(guid)

        # Parse Step7Bas.ver tool versions
        step7_versions: list[str] = []
        for path_key in sorted(sizes):
            if path_key.lower().endswith("apilog/step7bas.ver"):
                vbytes = _read_opt(path_key) or b""
                for m in re.finditer(
                    rb"(STEP 7[^\x00-\x1f]{0,40}|S7-[A-Z]+[^\x00-\x1f]{0,30}|WinCC flexible[^\x00-\x1f]{0,40}|V5\.[0-9][^\x00-\x1f]{0,20})",
                    vbytes,
                ):
                    s = m.group(0).decode("latin1", errors="ignore").strip()
                    if s and s not in step7_versions:
                        step7_versions.append(s)

        # Parse S7RESOFF.DBF program headers
        programs: list[dict[str, Any]] = []
        for path_key in sorted(sizes):
            if path_key.lower().endswith("/s7resoff.dbf") or path_key.lower() == "s7resoff.dbf":
                raw = _read_opt(path_key)
                if not raw:
                    continue
                tbl = DbfTable.from_bytes(raw, name=path_key)
                for row in tbl.records:
                    programs.append({
                        "table": redact_project_path(path_key, enabled=redact_names),
                        "name": str(row.get("NAME") or ""),
                        "hw_type": str(row.get("HWTYPE") or ""),
                        "creator": redact_creator(str(row.get("CREATOR") or ""), enabled=redact_names),
                        "comment": redact_personal_names(str(row.get("COMMENT") or ""), enabled=redact_names),
                    })

        # Parse SYMLIST.DBF symbol tables
        symbols: list[Step7Symbol] = []
        addr_to_symbol: dict[str, str] = {}
        for path_key in sorted(sizes):
            if posixpath.basename(path_key).lower() == "symlist.dbf":
                raw = _read_opt(path_key)
                if not raw:
                    continue
                tbl = DbfTable.from_bytes(raw, name=path_key)
                for row in tbl.records:
                    sym_name = str(row.get("_SKZ") or "").strip()
                    raw_addr = str(row.get("_OPIEC") or "").strip()
                    norm_addr = re.sub(r"\s+", "", raw_addr.upper())
                    dtype = re.sub(r"\s+", " ", str(row.get("_DATATYP") or "").strip())
                    comment = redact_personal_names(
                        str(row.get("_COMMENT") or "").strip(),
                        enabled=redact_names,
                    )
                    if sym_name or raw_addr:
                        symbols.append(
                            Step7Symbol(
                                symbol=sym_name,
                                address=re.sub(r"\s+", " ", raw_addr),
                                datatype=dtype,
                                comment=comment,
                            )
                        )
                        if norm_addr and sym_name:
                            addr_to_symbol[norm_addr] = sym_name

        # Parse offline vs online block containers (BSTCNTOF.DBF vs BSTCNTON.DBF)
        offline_containers: list[dict[str, Any]] = []
        online_containers: list[dict[str, Any]] = []
        for path_key in sorted(sizes):
            base = posixpath.basename(path_key).lower()
            if base in {"bstcntof.dbf", "bstcnton.dbf"}:
                raw = _read_opt(path_key)
                if not raw:
                    continue
                tbl = DbfTable.from_bytes(raw, name=path_key)
                target = offline_containers if base == "bstcntof.dbf" else online_containers
                for row in tbl.records:
                    target.append({
                        "id": row.get("ID"),
                        "name": str(row.get("NAME") or ""),
                        "creator": redact_creator(str(row.get("CREATOR") or ""), enabled=redact_names),
                        "comment": redact_personal_names(str(row.get("COMMENT") or ""), enabled=redact_names),
                        "fb_count": row.get("ANZFB") or 0,
                        "fc_count": row.get("ANZFC") or 0,
                        "db_count": row.get("ANZDB") or 0,
                        "ob_count": row.get("ANZOB") or 0,
                        "sfb_count": row.get("ANZSFB") or 0,
                        "sfc_count": row.get("ANZSFC") or 0,
                        "udt_count": row.get("ANZUDT") or 0,
                        "mc7_bytes": row.get("GESLEN") or 0,
                        "load_bytes": row.get("LOADLEN") or 0,
                    })

        off_ids = sorted(int(c["id"]) for c in offline_containers if c.get("id") is not None)
        on_ids = sorted(int(c["id"]) for c in online_containers if c.get("id") is not None)
        online_unpopulated = any(
            (c.get("ob_count") == 0 and c.get("db_count") == 0 and c.get("load_bytes") == 0)
            for c in online_containers
        )
        has_drift = (off_ids != on_ids) or (bool(online_containers) and online_unpopulated and len(on_ids) != len(off_ids))
        container_comparison = {
            "offline_containers": offline_containers,
            "online_containers": online_containers,
            "offline_ids": off_ids,
            "online_ids": on_ids,
            "online_offline_drift": has_drift,
        }

        # Parse BAUSTEIN.DBF + SUBBLK.DBF + SUBBLK.DBT
        baustein_count = 0
        for path_key in sorted(sizes):
            if posixpath.basename(path_key).lower() == "baustein.dbf":
                raw = _read_opt(path_key)
                if raw:
                    baustein_count += len(DbfTable.from_bytes(raw, name=path_key).records)

        blocks: list[Step7Block] = []
        for path_key in sorted(sizes):
            if posixpath.basename(path_key).lower() != "subblk.dbf":
                continue
            raw_dbf = _read_opt(path_key)
            if not raw_dbf:
                continue
            dbt_key = posixpath.splitext(path_key)[0] + ".DBT"
            raw_dbt = _read_opt(dbt_key)
            tbl = DbfTable.from_bytes(raw_dbf, raw_dbt, name=path_key)
            container_dir = posixpath.dirname(path_key)

            # First pass: collect interface text and metadata names per (block_type, block_number)
            iface_by_blk: dict[tuple[str, int], str] = {}
            meta_name_by_blk: dict[tuple[str, int], str] = {}
            meta_author_by_blk: dict[tuple[str, int], str] = {}

            for row, memos in zip(tbl.records, tbl.memo_blobs):
                styp_str = str(row.get("SUBBLKTYP") or "0").strip()
                bnum_str = str(row.get("BLKNUMBER") or "0").strip()
                if not (styp_str.isdigit() and bnum_str.isdigit()):
                    continue
                styp = int(styp_str)
                bnum = int(bnum_str)
                mapped_parent = METADATA_SUBBLK_TO_MAIN.get(styp)
                if mapped_parent is not None:
                    bname = str(row.get("BLOCKNAME") or "").strip()
                    uname = redact_creator(str(row.get("USERNAME") or ""), enabled=redact_names)
                    if bname and (mapped_parent, bnum) not in meta_name_by_blk:
                        meta_name_by_blk[(mapped_parent, bnum)] = bname
                    if uname and (mapped_parent, bnum) not in meta_author_by_blk:
                        meta_author_by_blk[(mapped_parent, bnum)] = uname
                    if styp in {3, 4, 5, 6}:
                        mbytes = memos.get("MC5CODE", b"")
                        mc5_len = int(row.get("MC5LEN") or 0)
                        if mc5_len > 0:
                            mbytes = mbytes[:mc5_len]
                        if mbytes:
                            itxt = mbytes.decode("cp1252", errors="replace").strip()
                            iface_by_blk[(mapped_parent, bnum)] = redact_personal_names(
                                itxt[:400],
                                enabled=redact_names,
                            )

            # Second pass: executable / data blocks
            for row, memos in zip(tbl.records, tbl.memo_blobs):
                styp_str = str(row.get("SUBBLKTYP") or "0").strip()
                bnum_str = str(row.get("BLKNUMBER") or "0").strip()
                if not (styp_str.isdigit() and bnum_str.isdigit()):
                    continue
                styp = int(styp_str)
                if styp not in EXECUTABLE_SUBBLK_TYPES:
                    continue
                btype = EXECUTABLE_SUBBLK_TYPES[styp]
                bnum = int(bnum_str)
                block_id = f"{btype}{bnum}"
                lang_id = int(str(row.get("BLKLANG") or "0") or 0)
                lang = STEP7_LANGUAGES.get(lang_id, f"LANG_{lang_id}")
                mc7_len = int(row.get("MC5LEN") or 0)
                tot_len = int(row.get("BLKTOTLEN") or 0)
                pw_code = int(row.get("PASSWORD") or 0)
                khp = pw_code != 0

                bname = str(row.get("BLOCKNAME") or "").strip() or meta_name_by_blk.get((btype, bnum), "")
                author = redact_creator(str(row.get("USERNAME") or ""), enabled=redact_names)
                if not author:
                    author = meta_author_by_blk.get((btype, bnum), "")
                sym = addr_to_symbol.get(block_id, "")
                iface_preview = iface_by_blk.get((btype, bnum), "")

                raw_mc7 = memos.get("MC5CODE", b"")
                if mc7_len > 0:
                    raw_mc7 = raw_mc7[:mc7_len]

                mc7_res: Mc7Analysis | None = None
                if btype in {"OB", "FB", "FC", "SFB", "SFC"} and raw_mc7:
                    mc7_res = analyze_mc7(raw_mc7)
                elif btype == "UDT" and raw_mc7 and not iface_preview:
                    iface_preview = redact_personal_names(
                        raw_mc7.decode("cp1252", errors="replace").strip()[:400],
                        enabled=redact_names,
                    )

                blocks.append(
                    Step7Block(
                        block_type=btype,
                        block_number=bnum,
                        block_id=block_id,
                        symbol=sym,
                        block_name=bname,
                        author=author,
                        language=lang,
                        mc7_length=mc7_len,
                        total_length=tot_len,
                        know_how_protected=khp,
                        password_code=pw_code,
                        container_path=redact_project_path(container_dir, enabled=redact_names),
                        interface_preview=iface_preview,
                        mc7=mc7_res,
                    )
                )

        blocks.sort(key=lambda b: (b.container_path, b.block_type, b.block_number))

        # Build inter-block call graph
        call_graph: list[dict[str, Any]] = []
        seen_edges: set[tuple[str, str, str]] = set()
        for blk in blocks:
            if blk.mc7 is None:
                continue
            for c in blk.mc7.calls:
                callee = f"{c['target_type']}{c['target_number']}"
                edge_key = (blk.block_id, callee, c["op"])
                if edge_key not in seen_edges:
                    seen_edges.add(edge_key)
                    call_graph.append({
                        "caller": blk.block_id,
                        "caller_symbol": blk.symbol,
                        "callee": callee,
                        "callee_symbol": addr_to_symbol.get(callee, ""),
                        "op": c["op"],
                    })

        # Parse CONN/VERBTAB.DBF and CONN/S7wnrfc/IPVERB.DBF
        connections: list[dict[str, Any]] = []
        for path_key in sorted(sizes):
            low = path_key.lower()
            if low.endswith("conn/verbtab.dbf"):
                raw = _read_opt(path_key)
                if not raw:
                    continue
                tbl = DbfTable.from_bytes(raw, name=path_key)
                for row in tbl.records:
                    connections.append({
                        "kind": "verbtab",
                        "table": redact_project_path(path_key, enabled=redact_names),
                        "id": row.get("ID"),
                        "name": str(row.get("NAME") or ""),
                        "max_connections": row.get("MAXVERB") or 0,
                        "configured_connections": row.get("ANZVERB") or 0,
                    })
            elif low.endswith("ipverb.dbf"):
                raw = _read_opt(path_key)
                if not raw:
                    continue
                tbl = DbfTable.from_bytes(raw, name=path_key)
                for row, memos in zip(tbl.records, tbl.memo_blobs):
                    loc_len = int(row.get("LOCTSAP_L") or 0)
                    rem_len = int(row.get("REMTSAP_L") or 0)
                    raw_loc = memos.get("_raw_LOCTSAP", b"")[:loc_len] if loc_len > 0 else b""
                    raw_rem = memos.get("_raw_REMTSAP", b"")[:rem_len] if rem_len > 0 else b""
                    connections.append({
                        "kind": "iso_on_tcp",
                        "table": redact_project_path(path_key, enabled=redact_names),
                        "id": row.get("ID"),
                        "name": str(row.get("NAME") or ""),
                        "local_id": row.get("LOCALID"),
                        "unspecified_peer": bool(row.get("UNSPEZ")),
                        "active_establish": bool(row.get("AUFBAU")),
                        "local_tsap_hex": raw_loc.hex(),
                        "local_tsap_ascii": raw_loc.decode("latin1", errors="replace"),
                        "remote_tsap_hex": raw_rem.hex(),
                        "remote_tsap_ascii": raw_rem.decode("latin1", errors="replace"),
                    })

        # Parse sdb/**/*.PG system data blocks for IP endpoints, station names, and subnets
        network_endpoints: list[dict[str, Any]] = []
        for path_key in sorted(sizes):
            if not path_key.lower().endswith(".pg"):
                continue
            raw_pg = _read_opt(path_key) or b""
            strs = [
                s.decode("latin1", errors="ignore").strip()
                for s in re.findall(rb"[\x20-\x7e]{4,}", raw_pg)
            ]
            meaningful_strs = [
                s for s in strs
                if s and s != "STEP 7" and s != "TwP!" and not re.match(r"^[^A-Za-z0-9]+$", s)
            ]
            ips = _extract_pg_ipv4_candidates(raw_pg)
            if ips or any(
                kw in " ".join(meaningful_strs).lower()
                for kw in ("ethernet", "profibus", "iso-on-tcp", "tcp-", "cpu ", "plc", "hmi", "pn-io", "wincc")
            ):
                network_endpoints.append({
                    "sdb_file": redact_project_path(path_key, enabled=redact_names),
                    "size": len(raw_pg),
                    "ipv4_candidates": ips,
                    "labels": meaningful_strs[:16],
                })

        # Parse s7asrcom/*/S7CONTAI.DBF and *.SCL / *.INP sources
        sources: list[dict[str, Any]] = []
        contai_meta: dict[tuple[str, str], dict[str, Any]] = {}
        for path_key in sorted(sizes):
            if posixpath.basename(path_key).lower() == "s7contai.dbf":
                raw = _read_opt(path_key)
                if not raw:
                    continue
                folder = posixpath.dirname(path_key).lower()
                tbl = DbfTable.from_bytes(raw, name=path_key)
                for row in tbl.records:
                    fn = str(row.get("FILENAME") or "").strip().lower()
                    contai_meta[(folder, fn)] = {
                        "logical_name": str(row.get("NAME") or ""),
                        "creator": redact_creator(str(row.get("CREATOR") or ""), enabled=redact_names),
                        "comment": redact_personal_names(str(row.get("COMMENT") or ""), enabled=redact_names),
                    }

        for path_key in sorted(sizes):
            if not path_key.lower().endswith((".scl", ".inp", ".awl")):
                continue
            raw_src = _read_opt(path_key) or b""
            txt = redact_personal_names(
                raw_src.decode("cp1252", errors="replace"),
                enabled=redact_names,
            )
            folder = posixpath.dirname(path_key).lower()
            fn = posixpath.basename(path_key).lower()
            cmeta = contai_meta.get((folder, fn), {})
            declared_units = re.findall(
                r"(?im)^\s*(ORGANIZATION_BLOCK|FUNCTION_BLOCK|FUNCTION|DATA_BLOCK|TYPE)\s+([A-Za-z0-9_\"#]+)",
                txt,
            )
            sources.append({
                "path": redact_project_path(path_key, enabled=redact_names),
                "size": len(raw_src),
                "logical_name": cmeta.get("logical_name", ""),
                "creator": cmeta.get("creator", ""),
                "comment": cmeta.get("comment", ""),
                "declared_units": [f"{kind} {uname}" for kind, uname in declared_units],
                "line_count": len(txt.splitlines()),
            })

        # WinCC Flexible HMI detection
        hmi_files = sorted(k for k in sizes if "/hmies/" in f"/{k.lower()}")
        hmi_hmi_dbs = [redact_project_path(k, enabled=redact_names) for k in hmi_files if k.lower().endswith(".hmi")]
        hmi_devices: list[str] = []
        hmi_transfer_timestamp = ""
        for k in hmi_files:
            if k.lower().endswith(".devices"):
                raw_dev = _read_opt(k) or b""
                if raw_dev.startswith((b"\xff\xfe", b"\xfe\xff")):
                    dev_txt = raw_dev.decode("utf-16", errors="ignore").strip()
                elif b"\x00" in raw_dev[:32]:
                    dev_txt = raw_dev.decode("utf-16le", errors="ignore").strip()
                else:
                    dev_txt = raw_dev.decode("utf-8", errors="ignore").strip()
                dev_txt = dev_txt.lstrip("\ufeff")
                for ln in dev_txt.splitlines():
                    if "=" in ln:
                        val = ln.split("=", 1)[1].strip()
                        if val:
                            hmi_devices.append(val)
                    elif ln.strip():
                        hmi_devices.append(ln.strip())
            elif k.lower().endswith(".transfer"):
                raw_tr = _read_opt(k) or b""
                tr_txt = raw_tr.decode("utf-16", errors="ignore")
                m = re.search(r'Timestamp="([^"]+)"', tr_txt)
                if m:
                    hmi_transfer_timestamp = m.group(1)

        hmi_info = {
            "present": bool(hmi_hmi_dbs or hmi_devices),
            "hmi_databases": hmi_hmi_dbs,
            "devices": hmi_devices,
            "transfer_timestamp": hmi_transfer_timestamp,
            "total_hmi_files": len(hmi_files),
        }

        metadata = {
            "project_names": project_names,
            "project_guids": project_guids,
            "step7_versions": step7_versions[:12],
            "programs": programs,
            "total_files": len(sizes),
            "baustein_records": baustein_count,
            "block_count": len(blocks),
            "symbol_count": len(symbols),
            "source_count": len(sources),
            "know_how_protected_blocks": sum(1 for b in blocks if b.know_how_protected),
            "cleartext_blocks": sum(1 for b in blocks if not b.know_how_protected),
            "personal_names_redacted": redact_names,
        }

        findings = _build_step7_findings(
            blocks=blocks,
            connections=connections,
            network_endpoints=network_endpoints,
            container_comparison=container_comparison,
            hmi=hmi_info,
        )

        return cls(
            source_path=source_path,
            source_type=source_type,
            sha256=sha256,
            project_roots=[redact_project_path(r, enabled=redact_names) for r in project_roots],
            metadata=metadata,
            symbols=symbols,
            blocks=blocks,
            call_graph=call_graph,
            container_comparison=container_comparison,
            connections=connections,
            network_endpoints=network_endpoints,
            sources=sources,
            hmi=hmi_info,
            findings=findings,
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "source_path": self.source_path,
            "source_type": self.source_type,
            "sha256": self.sha256,
            "project_roots": self.project_roots,
            "metadata": self.metadata,
            "symbols": [s.to_dict() for s in self.symbols],
            "blocks": [b.to_dict() for b in self.blocks],
            "call_graph": self.call_graph,
            "container_comparison": self.container_comparison,
            "connections": self.connections,
            "network_endpoints": self.network_endpoints,
            "sources": self.sources,
            "hmi": self.hmi,
            "findings": self.findings,
        }

    def summary(self) -> str:
        lines = [
            f"STEP 7 Project: {self.source_path} ({self.source_type})",
            f"  SHA-256     : {self.sha256}",
            f"  Projects    : {', '.join(self.metadata['project_names']) or 'n/a'}",
            f"  Blocks      : {len(self.blocks)} ({self.metadata['cleartext_blocks']} cleartext, {self.metadata['know_how_protected_blocks']} know-how-protected)",
            f"  Symbols     : {len(self.symbols)}",
            f"  SCL Sources : {len(self.sources)}",
            f"  Call Edges  : {len(self.call_graph)}",
            f"  Connections : {len(self.connections)} ({len(self.network_endpoints)} SDB network records)",
            f"  WinCC HMI   : {'present (' + ', '.join(self.hmi['devices']) + ')' if self.hmi['present'] else 'none'}",
            f"  Findings    : {len(self.findings)}",
        ]
        for f in self.findings:
            lines.append(f"    [{f['severity']}] {f['category']}: {f['title']}")
        return "\n".join(lines)


def _extract_pg_ipv4_candidates(raw_pg: bytes) -> list[str]:
    """Extract plausible non-trivial IPv4 quads from STEP 7 binary .PG SDB records."""
    found: list[str] = []
    # Match CERN public range (137.138.x.y) and RFC1918 industrial ranges (172.16..31.x.y, 192.168.x.y)
    for i in range(len(raw_pg) - 3):
        a, b, c, d = raw_pg[i], raw_pg[i + 1], raw_pg[i + 2], raw_pg[i + 3]
        is_cern = a == 137 and b == 138 and 1 <= d <= 254
        is_172 = a == 172 and 16 <= b <= 31 and 1 <= d <= 254
        is_192 = a == 192 and b == 168 and c <= 32 and 1 <= d <= 254
        if is_cern or is_172 or is_192:
            ip = f"{a}.{b}.{c}.{d}"
            if ip not in found:
                found.append(ip)
    return found


def _build_step7_findings(
    *,
    blocks: list[Step7Block],
    connections: list[dict[str, Any]],
    network_endpoints: list[dict[str, Any]],
    container_comparison: dict[str, Any],
    hmi: dict[str, Any],
) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []

    iso_conns = [c for c in connections if c.get("kind") == "iso_on_tcp"]
    unspec_iso = [c for c in iso_conns if c.get("unspecified_peer")]
    if unspec_iso:
        tsaps = ", ".join(
            f"{c['name']} (TSAP={c['local_tsap_ascii'] or c['local_tsap_hex']})"
            for c in unspec_iso
        )
        findings.append({
            "severity": "HIGH",
            "category": "S7_RFC1006_UNAUTH_TSAP",
            "title": "Passive ISO-on-TCP (RFC 1006) connections accept unspecified remote peers",
            "detail": (
                f"{len(unspec_iso)} passive ISO-on-TCP endpoint(s) configured without remote IP/TSAP "
                f"restriction or session authentication: {tsaps}."
            ),
        })

    eth_ips = [ip for ep in network_endpoints for ip in ep.get("ipv4_candidates", [])]
    has_eth = bool(eth_ips) or any(
        any(tok in " ".join(ep.get("labels", [])).lower() for tok in ("ethernet", "pn-io"))
        for ep in network_endpoints
    )
    if has_eth:
        findings.append({
            "severity": "MEDIUM",
            "category": "S7COMM_LEGACY_CLEARTEXT",
            "title": "Legacy S7-300 Ethernet/PROFINET interface uses unauthenticated S7comm/RFC 1006",
            "detail": (
                f"Recovered SDB Ethernet/PN-IO configuration (IPs: {', '.join(eth_ips) or 'unspecified'}). "
                "Classic S7-300 S7comm over TCP/102 lacks cryptographic peer authentication."
            ),
        })

    if container_comparison.get("online_offline_drift"):
        findings.append({
            "severity": "MEDIUM",
            "category": "S7_ONLINE_OFFLINE_DRIFT",
            "title": "Online and offline STEP 7 block containers diverge",
            "detail": (
                f"Offline container IDs {container_comparison['offline_ids']} differ from "
                f"online container IDs {container_comparison['online_ids']}."
            ),
        })

    empty_fault_obs = [
        b.block_id
        for b in blocks
        if b.block_type == "OB"
        and b.block_number in {82, 86, 121, 122}
        and b.mc7_length <= 24
    ]
    if empty_fault_obs:
        findings.append({
            "severity": "LOW",
            "category": "S7_FAULT_OB_MASKING",
            "title": "Minimal fault-handling organization blocks prevent CPU STOP on hardware/bus errors",
            "detail": (
                f"Fault OBs {', '.join(empty_fault_obs)} contain stub prologues/BEU ({'<= 24'} MC7 bytes) "
                "without diagnostic logging."
            ),
        })

    khp_blocks = [b.block_id for b in blocks if b.know_how_protected]
    clear_blocks = [b.block_id for b in blocks if not b.know_how_protected]
    if clear_blocks:
        findings.append({
            "severity": "LOW" if not khp_blocks else "INFO",
            "category": "S7_BLOCK_PROTECTION_STATUS",
            "title": "PLC block logic and data blocks stored without Know-How Protection",
            "detail": (
                f"{len(clear_blocks)}/{len(blocks)} block(s) have PASSWORD=0 (cleartext MC7/DB), "
                f"{len(khp_blocks)} marked Know-How Protected."
            ),
        })

    if hmi.get("present"):
        findings.append({
            "severity": "INFO",
            "category": "S7_WINCC_HMI_SURFACE",
            "title": "Embedded WinCC Flexible HMI project detected",
            "detail": (
                f"Devices: {', '.join(hmi.get('devices', [])) or 'unspecified'}; "
                f"HMI databases: {len(hmi.get('hmi_databases', []))}; "
                f"transfer timestamp: {hmi.get('transfer_timestamp') or 'n/a'}."
            ),
        })

    return findings
