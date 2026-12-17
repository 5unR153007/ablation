"""Pure-stdlib IBM z/OS DB2 DBRM (Database Request Module) binary record parser.

Parses 80-byte FB80 card-framed IBM DB2 DBRM payloads embedded in SMP/E ``++DATA``
elements or standalone DBRM members:
- 160-byte ``DBRM`` header (user ID, program name, 8-byte consistency token,
  precompiler language/release markers)
- Card-aligned ``DBRM`` SQL statement records (section number, source statement
  number, EBCDIC CP037 SQL text, statement verb classification)
- Variable-length binary host-variable descriptor tables (SQL offset, IN/OUT
  direction, data length, official IBM DB2 SQLTYPE code, EBCDIC host variable name)
"""
from __future__ import annotations

import hashlib
import struct
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Optional, Tuple, Union

from .errors import FormatError

DBRM_MAGIC = b"\xc4\xc2\xd9\xd4"  # EBCDIC CP037 "DBRM"
DBRM_CARD_SIZE = 80
DBRM_MIN_HEADER_LEN = 80
MAX_DBRM_STATEMENTS = 50_000
MAX_HOST_VARS_PER_STMT = 4_096

# Official IBM DB2 SQLTYPE codes (even = NOT NULL, odd = nullable)
DB2_SQLTYPE_BASE_NAMES: Dict[int, str] = {
    384: "DATE",
    388: "TIME",
    392: "TIMESTAMP",
    400: "NUL_TIMESTAMP",
    404: "BLOB",
    408: "CLOB",
    412: "DBCLOB",
    448: "VARCHAR",
    452: "CHAR",
    456: "LONG_VARCHAR",
    460: "C_NUL_STR",
    464: "VARGRAPHIC",
    468: "GRAPHIC",
    472: "LONG_VARGRAPHIC",
    476: "PASCAL_LSTR",
    480: "FLOAT",
    484: "DECIMAL",
    488: "ZONED",
    492: "BIGINT",
    496: "INTEGER",
    500: "SMALLINT",
    504: "DISPLAY_SIGN",
    904: "ROWID",
    908: "VARBINARY",
    912: "BINARY",
    960: "BLOB_LOCATOR",
    964: "CLOB_LOCATOR",
    968: "DBCLOB_LOCATOR",
    988: "XML",
}

DBRM_HOST_LANG_CODES: Dict[int, str] = {
    1: "ASM",
    2: "COBOL",
    3: "PLI",
    4: "FORTRAN",
    5: "COBOL_VS",
    6: "COBOL_II",
    7: "C",
    8: "CPP",
}


def decode_sqltype(sqltype: int) -> Tuple[str, bool]:
    """Return ``(type_name, nullable)`` for an IBM DB2 SQLTYPE code."""
    nullable = bool(sqltype & 1)
    base = sqltype & ~1
    name = DB2_SQLTYPE_BASE_NAMES.get(base, f"SQLTYPE_{sqltype}")
    return name, nullable


def _classify_sql_verb(sql_text: str) -> str:
    tokens = sql_text.strip().split()
    if not tokens:
        return "EMPTY"
    first = tokens[0].upper()
    if first == "DECLARE" and len(tokens) >= 3:
        upper_tokens = [tok.upper() for tok in tokens[:5]]
        if "TABLE" in upper_tokens:
            return "DECLARE_TABLE"
        if "CURSOR" in upper_tokens:
            return "DECLARE_CURSOR"
        return "DECLARE"
    if first in ("SELECT", "INSERT", "UPDATE", "DELETE", "OPEN", "FETCH", "CLOSE", "COMMIT", "ROLLBACK", "SET", "CALL", "WHENEVER", "LOCK"):
        return first
    return first


@dataclass(frozen=True)
class DbrmHostVariable:
    index: int
    sql_offset: int
    direction_flags: int
    direction: str
    data_length: int
    sqltype: int
    sqltype_name: str
    nullable: bool
    name: str

    def to_dict(self) -> Dict[str, object]:
        return {
            "index": self.index,
            "sql_offset": self.sql_offset,
            "direction": self.direction,
            "direction_flags": f"0x{self.direction_flags:04x}",
            "data_length": self.data_length,
            "sqltype": self.sqltype,
            "sqltype_name": self.sqltype_name,
            "nullable": self.nullable,
            "name": self.name,
        }


@dataclass(frozen=True)
class DbrmStatement:
    index: int
    file_offset: int
    record_length: int
    section_number: int
    statement_number: int
    verb: str
    sql_text: str
    host_variables: Tuple[DbrmHostVariable, ...]

    def to_dict(self, *, include_sql: bool = True, include_host_vars: bool = True) -> Dict[str, object]:
        payload: Dict[str, object] = {
            "index": self.index,
            "file_offset": f"0x{self.file_offset:x}",
            "record_length": self.record_length,
            "section_number": self.section_number,
            "statement_number": self.statement_number,
            "verb": self.verb,
            "host_variable_count": len(self.host_variables),
        }
        if include_sql:
            payload["sql_text"] = self.sql_text
        if include_host_vars:
            payload["host_variables"] = [hv.to_dict() for hv in self.host_variables]
        return payload


@dataclass(frozen=True)
class DbrmModule:
    source: str
    file_size: int
    sha256: str
    card_count: int
    header_length: int
    user_id: str
    program_name: str
    consistency_token: str
    host_language_code: int
    host_language: str
    precompiler_marker: str
    statements: Tuple[DbrmStatement, ...]
    bytes_covered: int
    fully_covered: bool

    def verb_counts(self) -> Dict[str, int]:
        counts: Dict[str, int] = {}
        for stmt in self.statements:
            counts[stmt.verb] = counts.get(stmt.verb, 0) + 1
        return dict(sorted(counts.items()))

    def sqltype_counts(self) -> Dict[str, int]:
        counts: Dict[str, int] = {}
        for stmt in self.statements:
            for hv in stmt.host_variables:
                counts[hv.sqltype_name] = counts.get(hv.sqltype_name, 0) + 1
        return dict(sorted(counts.items()))

    def declared_tables(self) -> List[str]:
        tables: List[str] = []
        for stmt in self.statements:
            if stmt.verb == "DECLARE_TABLE":
                parts = stmt.sql_text.strip().split()
                if len(parts) >= 2 and parts[1] not in tables:
                    tables.append(parts[1])
        return tables

    def to_dict(
        self,
        *,
        include_statements: bool = True,
        include_sql: bool = True,
        include_host_vars: bool = True,
        limit: Optional[int] = None,
    ) -> Dict[str, object]:
        total_hvs = sum(len(s.host_variables) for s in self.statements)
        payload: Dict[str, object] = {
            "source": self.source,
            "format": "ibm_zos_db2_dbrm",
            "file_size": self.file_size,
            "sha256": self.sha256,
            "card_count": self.card_count,
            "header_length": self.header_length,
            "user_id": self.user_id,
            "program_name": self.program_name,
            "consistency_token": self.consistency_token,
            "host_language_code": self.host_language_code,
            "host_language": self.host_language,
            "precompiler_marker": self.precompiler_marker,
            "statement_count": len(self.statements),
            "host_variable_count": total_hvs,
            "bytes_covered": self.bytes_covered,
            "fully_covered": self.fully_covered,
            "verb_counts": self.verb_counts(),
            "sqltype_counts": self.sqltype_counts(),
            "declared_tables": self.declared_tables(),
        }
        if include_statements:
            selected = self.statements if limit is None else self.statements[: max(0, limit)]
            payload["statements"] = [
                s.to_dict(include_sql=include_sql, include_host_vars=include_host_vars)
                for s in selected
            ]
        return payload


def is_dbrm_stream(data: bytes) -> bool:
    """Return True if *data* starts with an IBM DB2 DBRM header record."""
    if len(data) < DBRM_MIN_HEADER_LEN or data[:4] != DBRM_MAGIC:
        return False
    hdr_len = struct.unpack_from(">I", data, 4)[0]
    return DBRM_MIN_HEADER_LEN <= hdr_len <= len(data)


def _decode_direction(flags: int) -> str:
    if flags == 0x8000:
        return "IN"
    if flags == 0x4000:
        return "OUT"
    if flags == 0xC000:
        return "INOUT"
    return f"FLAGS_0x{flags:04x}"


def _parse_host_variables(rec: bytes, tail_offset: int, source: str, stmt_index: int) -> Tuple[DbrmHostVariable, ...]:
    if tail_offset + 2 > len(rec):
        return ()
    hv_count = struct.unpack_from(">H", rec, tail_offset)[0]
    if hv_count == 0:
        return ()
    if hv_count > MAX_HOST_VARS_PER_STMT:
        raise FormatError(f"{source}: statement {stmt_index} host variable count {hv_count} exceeds cap")
    if tail_offset + 4 > len(rec):
        raise FormatError(f"{source}: statement {stmt_index} truncated host variable table header")

    pos = tail_offset + 4
    variables: List[DbrmHostVariable] = []
    for hv_idx in range(hv_count):
        if pos + 2 > len(rec):
            raise FormatError(f"{source}: statement {stmt_index} truncated host variable {hv_idx}")
        entry_len = struct.unpack_from(">H", rec, pos)[0]
        if entry_len < 22 or pos + entry_len > len(rec):
            raise FormatError(
                f"{source}: statement {stmt_index} host variable {hv_idx} invalid length {entry_len}"
            )
        entry = rec[pos : pos + entry_len]
        _tag, sql_off, dir_flags = struct.unpack_from(">HHH", entry, 2)
        data_len = struct.unpack_from(">H", entry, 13)[0]
        sqltype = struct.unpack_from(">H", entry, 15)[0]
        name_len = struct.unpack_from(">H", entry, 20)[0]
        if 22 + name_len != entry_len:
            raise FormatError(
                f"{source}: statement {stmt_index} host variable {hv_idx} name_len {name_len} mismatch for entry_len {entry_len}"
            )
        hv_name = entry[22 : 22 + name_len].decode("cp037", errors="replace").strip()
        sqltype_name, nullable = decode_sqltype(sqltype)
        variables.append(
            DbrmHostVariable(
                index=hv_idx,
                sql_offset=sql_off,
                direction_flags=dir_flags,
                direction=_decode_direction(dir_flags),
                data_length=data_len,
                sqltype=sqltype,
                sqltype_name=sqltype_name,
                nullable=nullable,
                name=hv_name,
            )
        )
        pos += entry_len
    return tuple(variables)


def parse_dbrm(data: bytes, *, source_name: str = "<memory>") -> DbrmModule:
    """Parse an IBM DB2 DBRM binary stream into structured header, SQL, and host-variable records."""
    if not is_dbrm_stream(data):
        raise FormatError(f"{source_name}: not a valid IBM DB2 DBRM stream")

    header_length = struct.unpack_from(">I", data, 4)[0]
    user_id = data[8:16].decode("cp037", errors="replace").strip()
    program_name = data[16:24].decode("cp037", errors="replace").strip()
    consistency_token = data[24:32].hex()
    host_lang_code = data[32]
    host_lang = DBRM_HOST_LANG_CODES.get(host_lang_code, f"LANG_{host_lang_code}")
    precompiler_marker = data[34:35].decode("cp037", errors="replace")

    pos = ((header_length + DBRM_CARD_SIZE - 1) // DBRM_CARD_SIZE) * DBRM_CARD_SIZE
    statements: List[DbrmStatement] = []
    stmt_idx = 0

    while pos + 8 <= len(data):
        if data[pos : pos + 4] != DBRM_MAGIC:
            break
        if stmt_idx >= MAX_DBRM_STATEMENTS:
            raise FormatError(f"{source_name}: DBRM statement count exceeds {MAX_DBRM_STATEMENTS}")
        rlen = struct.unpack_from(">I", data, pos + 4)[0]
        if rlen < 24 or pos + rlen > len(data):
            raise FormatError(f"{source_name}: invalid DBRM record length {rlen} at 0x{pos:x}")

        rec = data[pos : pos + rlen]
        section_no, _flags = struct.unpack_from(">HH", rec, 8)
        stmt_no = struct.unpack_from(">I", rec, 12)[0]
        hdr_off = struct.unpack_from(">I", rec, 16)[0]
        sql_len = struct.unpack_from(">I", rec, 20)[0]
        sql_start = 4 + hdr_off
        sql_end = sql_start + sql_len
        if sql_start < 24 or sql_end > len(rec):
            raise FormatError(
                f"{source_name}: statement {stmt_idx} SQL span [{sql_start}:{sql_end}] exceeds record length {len(rec)}"
            )

        sql_text = rec[sql_start:sql_end].decode("cp037", errors="replace").strip()
        host_vars = _parse_host_variables(rec, sql_end, source_name, stmt_idx)
        statements.append(
            DbrmStatement(
                index=stmt_idx,
                file_offset=pos,
                record_length=rlen,
                section_number=section_no,
                statement_number=stmt_no,
                verb=_classify_sql_verb(sql_text),
                sql_text=sql_text,
                host_variables=host_vars,
            )
        )
        nxt = ((pos + rlen + DBRM_CARD_SIZE - 1) // DBRM_CARD_SIZE) * DBRM_CARD_SIZE
        if nxt <= pos:
            break
        pos = nxt
        stmt_idx += 1

    return DbrmModule(
        source=source_name,
        file_size=len(data),
        sha256=hashlib.sha256(data).hexdigest(),
        card_count=len(data) // DBRM_CARD_SIZE,
        header_length=header_length,
        user_id=user_id,
        program_name=program_name,
        consistency_token=consistency_token,
        host_language_code=host_lang_code,
        host_language=host_lang,
        precompiler_marker=precompiler_marker,
        statements=tuple(statements),
        bytes_covered=pos,
        fully_covered=(pos == len(data)),
    )


def read_dbrm(path: Union[str, Path]) -> DbrmModule:
    """Read and parse a standalone IBM DB2 DBRM file from *path*."""
    p = Path(path)
    if not p.is_file():
        raise FormatError(f"Not a regular file: {p}")
    return parse_dbrm(p.read_bytes(), source_name=str(p))
