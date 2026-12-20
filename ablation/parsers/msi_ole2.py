"""Pure-stdlib OLE2 Compound File Binary Format (CFBF) and Windows Installer (.msi) parser.

Closes Windows installer reverse-engineering gaps with zero external subprocesses:
  - Full CFBF v3 (512B sectors) and v4 (4096B sectors) reader: DIFAT, FAT, MiniFAT,
    MiniStream, and Directory tree with cycle-guarded arbitrary-sector reassembly
  - MSI 6-bit compressed Unicode stream-name decoder (0x3800..0x4840 -> !Property,
    !File, !Component, !ServiceInstall, !CustomAction, !Media, etc.)
  - OLE \\x05SummaryInformation property-set decoder (Title, Author, Comments,
    Template/Architecture, Revision GUID, CreatingApp, Create/Save UTC timestamps)
  - Pure-stdlib MSI database reader (_StringPool, _StringData, _Columns column-major
    tables: Property, Media, File, Component, ServiceInstall, CustomAction)
  - \\x05DigitalSignature PKCS#7 / Authenticode presence and X.509 CN/O/OU extraction
  - Fragment-safe embedded MSCF CAB stream inspection and safe extraction via
    ``ablation.parsers.legacy_archives``

Pure static analysis only; zero target execution and zero external tool dependencies.
"""

from __future__ import annotations

import argparse
import datetime
import hashlib
import json
import struct
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Tuple, Union

from ablation.parsers.legacy_archives import (
    DEFAULT_MAX_ARCHIVE_OUTPUT,
    MSCF_MAGIC,
    CabArchive,
    extract_cab,
    parse_cab,
)

CFBF_MAGIC = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
_ENDOFCHAIN = 0xFFFFFFFE
_FREESECT = 0xFFFFFFFF
_FATSECT = 0xFFFFFFFD
_DIFSECT = 0xFFFFFFFC

_MSI_B64 = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz._"

_SUMMARY_PROP_NAMES: Dict[int, str] = {
    1: "codepage",
    2: "title",
    3: "subject",
    4: "author",
    5: "keywords",
    6: "comments",
    7: "template",
    8: "last_author",
    9: "revision_number",
    12: "created_utc",
    13: "last_saved_utc",
    14: "page_count",
    15: "word_count",
    16: "char_count",
    18: "creating_app",
    19: "security",
}


class MsiOleError(ValueError):
    """Raised when an OLE2 / CFBF or Windows Installer (.msi) fails validation."""


@dataclass
class CfbfEntry:
    index: int
    raw_name: str
    decoded_name: str
    obj_type: int
    start_sector: int
    size: int

    @property
    def kind(self) -> str:
        return {1: "storage", 2: "stream", 5: "root"}.get(self.obj_type, f"type_{self.obj_type}")

    def to_dict(self) -> Dict[str, object]:
        return {
            "index": self.index,
            "name": self.decoded_name,
            "kind": self.kind,
            "size": self.size,
            "start_sector": self.start_sector,
        }


def is_cfbf(data: bytes) -> bool:
    """Return True if *data* begins with the 8-byte OLE2 CFBF signature."""
    return len(data) >= 512 and data[:8] == CFBF_MAGIC


def decode_msi_stream_name(raw_name: str) -> str:
    """Decode MSI 6-bit compressed Unicode stream names (0x3800..0x4840)."""
    out: List[str] = []
    for ch in raw_name:
        cp = ord(ch)
        if 0x3800 <= cp < 0x4800:
            v = cp - 0x3800
            out.append(_MSI_B64[v & 0x3F])
            out.append(_MSI_B64[(v >> 6) & 0x3F])
        elif 0x4800 <= cp < 0x4840:
            out.append(_MSI_B64[cp - 0x4800])
        elif cp == 0x4840:
            out.append("!")
        else:
            out.append(ch)
    return "".join(out)


class CfbfDocument:
    """Pure-stdlib OLE2 Compound File Binary Format reader."""

    def __init__(self, data: bytes, *, source: str = "<memory>") -> None:
        if not is_cfbf(data):
            raise MsiOleError(f"{source}: missing OLE2 CFBF signature")
        self.data = data
        self.source = source
        self.sha256 = hashlib.sha256(data).hexdigest()

        minor_ver, major_ver, byte_order, sec_shift, mini_shift = struct.unpack_from("<HHHHH", data, 24)
        if byte_order != 0xFFFE:
            raise MsiOleError(f"{source}: unsupported CFBF byte order 0x{byte_order:04x}")
        if sec_shift not in (9, 12):
            raise MsiOleError(f"{source}: unsupported CFBF sector shift {sec_shift}")
        self.major_version = major_ver
        self.minor_version = minor_ver
        self.sector_size = 1 << sec_shift
        self.mini_sector_size = 1 << mini_shift
        if self.mini_sector_size < 16 or self.mini_sector_size > self.sector_size:
            self.mini_sector_size = 64

        (
            self.dir_sector_count,
            self.fat_sector_count,
            self.first_dir_sector,
            _tx_sig,
            self.mini_cutoff,
            self.first_minifat_sector,
            self.minifat_sector_count,
            self.first_difat_sector,
            self.difat_sector_count,
        ) = struct.unpack_from("<IIIIIIIII", data, 40)

        self._max_sector_id = max(0, (len(data) - self.sector_size) // self.sector_size)
        self._fat: List[int] = self._build_fat()
        self._minifat: List[int] = self._build_minifat()
        self.entries: List[CfbfEntry] = self._read_directory()
        self._ministream: bytes = b""
        for entry in self.entries:
            if entry.obj_type == 5 and entry.size > 0 and entry.start_sector < _DIFSECT:
                self._ministream = self._read_fat_chain(entry.start_sector, entry.size)
                break
        self._by_name: Dict[str, CfbfEntry] = {}
        for entry in self.entries:
            if entry.obj_type == 2 and entry.decoded_name not in self._by_name:
                self._by_name[entry.decoded_name] = entry

    def _sector_bytes(self, sec_id: int) -> bytes:
        off = (sec_id + 1) * self.sector_size
        if off < 0 or off >= len(self.data):
            return b""
        return self.data[off : min(len(self.data), off + self.sector_size)]

    def _build_fat(self) -> List[int]:
        difat: List[int] = list(struct.unpack_from("<109I", self.data, 76))
        sec = self.first_difat_sector
        seen: Set[int] = set()
        entries_per_sec = self.sector_size // 4
        while sec < _DIFSECT and len(seen) < max(self.difat_sector_count + 2, 1024):
            if sec in seen:
                break
            seen.add(sec)
            raw = self._sector_bytes(sec)
            if len(raw) < self.sector_size:
                break
            vals = struct.unpack_from(f"<{entries_per_sec}I", raw, 0)
            difat.extend(vals[:-1])
            sec = vals[-1]

        fat: List[int] = []
        for fat_sec in difat:
            if fat_sec >= _DIFSECT:
                continue
            raw = self._sector_bytes(fat_sec)
            if len(raw) < 4:
                continue
            count = len(raw) // 4
            fat.extend(struct.unpack_from(f"<{count}I", raw, 0))
        return fat

    def _read_fat_chain(self, start_sector: int, max_bytes: Optional[int] = None) -> bytes:
        chunks: List[bytes] = []
        total = 0
        sec = start_sector
        seen: Set[int] = set()
        limit_sectors = max(len(self._fat) + 1, 16)
        while sec < _DIFSECT and sec not in seen and len(seen) < limit_sectors:
            seen.add(sec)
            chunk = self._sector_bytes(sec)
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
            if max_bytes is not None and total >= max_bytes:
                break
            if sec >= len(self._fat):
                break
            sec = self._fat[sec]
        out = b"".join(chunks)
        return out[:max_bytes] if max_bytes is not None else out

    def _build_minifat(self) -> List[int]:
        if self.first_minifat_sector >= _DIFSECT or self.minifat_sector_count == 0:
            return []
        raw = self._read_fat_chain(
            self.first_minifat_sector,
            max_bytes=self.minifat_sector_count * self.sector_size,
        )
        count = len(raw) // 4
        return list(struct.unpack_from(f"<{count}I", raw, 0))

    def _read_minifat_chain(self, start_sector: int, size: int) -> bytes:
        if not self._ministream or size <= 0:
            return b""
        chunks: List[bytes] = []
        total = 0
        sec = start_sector
        seen: Set[int] = set()
        msz = self.mini_sector_size
        limit = max(len(self._minifat) + 1, 16)
        while sec < _DIFSECT and sec not in seen and len(seen) < limit:
            seen.add(sec)
            off = sec * msz
            if off >= len(self._ministream):
                break
            chunk = self._ministream[off : min(len(self._ministream), off + msz)]
            chunks.append(chunk)
            total += len(chunk)
            if total >= size:
                break
            if sec >= len(self._minifat):
                break
            sec = self._minifat[sec]
        return b"".join(chunks)[:size]

    def _read_directory(self) -> List[CfbfEntry]:
        raw = self._read_fat_chain(self.first_dir_sector)
        entries: List[CfbfEntry] = []
        count = len(raw) // 128
        for idx in range(count):
            rec = raw[idx * 128 : (idx + 1) * 128]
            name_len = struct.unpack_from("<H", rec, 64)[0]
            obj_type = rec[66]
            if obj_type == 0:
                continue
            byte_len = max(0, min(64, name_len - 2)) if name_len >= 2 else 0
            raw_name = rec[:byte_len].decode("utf-16-le", errors="replace")
            start_sec = struct.unpack_from("<I", rec, 116)[0]
            if self.major_version >= 4:
                stream_sz = struct.unpack_from("<Q", rec, 120)[0]
            else:
                stream_sz = struct.unpack_from("<I", rec, 120)[0]
            entries.append(
                CfbfEntry(
                    index=idx,
                    raw_name=raw_name,
                    decoded_name=decode_msi_stream_name(raw_name),
                    obj_type=obj_type,
                    start_sector=start_sec,
                    size=stream_sz,
                )
            )
        return entries

    def stream_names(self) -> List[str]:
        return [e.decoded_name for e in self.entries if e.obj_type == 2]

    def has_stream(self, name: str) -> bool:
        return name in self._by_name

    def read_stream(self, name: str) -> bytes:
        entry = self._by_name.get(name)
        if entry is None:
            raise KeyError(f"CFBF stream not found: {name}")
        if entry.size == 0:
            return b""
        if entry.size < self.mini_cutoff and self._ministream:
            return self._read_minifat_chain(entry.start_sector, entry.size)
        return self._read_fat_chain(entry.start_sector, entry.size)


def _filetime_to_iso(ft: int) -> str:
    if ft <= 0:
        return ""
    epoch_us = ft // 10 - 11644473600000000
    try:
        dt = datetime.datetime.fromtimestamp(epoch_us / 1_000_000.0, tz=datetime.timezone.utc)
        return dt.strftime("%Y-%m-%dT%H:%M:%SZ")
    except (OverflowError, OSError, ValueError):
        return ""


def parse_summary_information(blob: bytes) -> Dict[str, object]:
    """Parse an OLE \\x05SummaryInformation property set stream."""
    out: Dict[str, object] = {}
    if len(blob) < 48:
        return out
    byte_order, _ver = struct.unpack_from("<HH", blob, 0)
    if byte_order != 0xFFFE:
        return out
    num_sections = struct.unpack_from("<I", blob, 24)[0]
    if num_sections < 1:
        return out
    sec_off = struct.unpack_from("<I", blob, 44)[0]
    if sec_off + 8 > len(blob):
        return out
    _sec_sz, num_props = struct.unpack_from("<II", blob, sec_off)
    if num_props > 256 or sec_off + 8 + num_props * 8 > len(blob):
        return out

    codepage = "cp1252"
    raw_props: List[Tuple[int, int]] = []
    for i in range(num_props):
        pid, poff = struct.unpack_from("<II", blob, sec_off + 8 + i * 8)
        raw_props.append((pid, sec_off + poff))

    # First pass for codepage
    for pid, abs_off in raw_props:
        if pid == 1 and abs_off + 8 <= len(blob):
            vt = struct.unpack_from("<I", blob, abs_off)[0]
            if vt == 2:
                cp_num = struct.unpack_from("<h", blob, abs_off + 4)[0] & 0xFFFF
                if cp_num == 65001:
                    codepage = "utf-8"
                elif cp_num:
                    codepage = f"cp{cp_num}"

    for pid, abs_off in raw_props:
        if abs_off + 8 > len(blob):
            continue
        vt = struct.unpack_from("<I", blob, abs_off)[0]
        key = _SUMMARY_PROP_NAMES.get(pid, f"pid_{pid}")
        if vt == 2:
            out[key] = struct.unpack_from("<h", blob, abs_off + 4)[0]
        elif vt == 3:
            out[key] = struct.unpack_from("<i", blob, abs_off + 4)[0]
        elif vt == 30:  # VT_LPSTR
            slen = struct.unpack_from("<I", blob, abs_off + 4)[0]
            end = min(len(blob), abs_off + 8 + slen)
            raw_s = blob[abs_off + 8 : end].rstrip(b"\x00")
            try:
                out[key] = raw_s.decode(codepage, errors="replace")
            except LookupError:
                out[key] = raw_s.decode("latin-1", errors="replace")
        elif vt == 31:  # VT_LPWSTR
            wlen = struct.unpack_from("<I", blob, abs_off + 4)[0]
            end = min(len(blob), abs_off + 8 + wlen * 2)
            out[key] = blob[abs_off + 8 : end].decode("utf-16-le", errors="replace").rstrip("\x00")
        elif vt == 64 and abs_off + 12 <= len(blob):  # VT_FILETIME
            ft = struct.unpack_from("<Q", blob, abs_off + 4)[0]
            iso = _filetime_to_iso(ft)
            if iso:
                out[key] = iso
    return out


def _extract_der_x509_rdns(blob: bytes) -> Dict[str, List[str]]:
    """Pure-stdlib ASN.1 DER scan for X.509 CN (2.5.4.3), O (2.5.4.10), and OU (2.5.4.11)."""
    oid_map = {
        b"\x06\x03\x55\x04\x03": "common_names",
        b"\x06\x03\x55\x04\x0a": "organizations",
        b"\x06\x03\x55\x04\x0b": "org_units",
    }
    res: Dict[str, List[str]] = {v: [] for v in oid_map.values()}
    n = len(blob)
    for oid_bytes, field_name in oid_map.items():
        pos = 0
        seen: List[str] = res[field_name]
        while True:
            idx = blob.find(oid_bytes, pos)
            if idx == -1:
                break
            pos = idx + len(oid_bytes)
            if pos + 2 >= n:
                break
            tag = blob[pos]
            if tag not in (0x0C, 0x13, 0x14, 0x16, 0x1E):  # UTF8, Printable, T61, IA5, BMP
                continue
            lb = blob[pos + 1]
            if lb < 0x80:
                slen = lb
                val_off = pos + 2
            elif lb == 0x81 and pos + 3 <= n:
                slen = blob[pos + 2]
                val_off = pos + 3
            else:
                continue
            if slen <= 0 or val_off + slen > n:
                continue
            raw_val = blob[val_off : val_off + slen]
            if tag == 0x1E:
                txt = raw_val.decode("utf-16-be", errors="ignore").strip()
            else:
                txt = raw_val.decode("utf-8", errors="replace").strip()
            if txt and txt not in seen:
                seen.append(txt)
    return res


def _parse_msi_string_pool(pool_bytes: bytes, data_bytes: bytes) -> Tuple[int, Dict[int, str]]:
    """Parse MSI !_StringPool and !_StringData into (str_ref_size, {string_id: text})."""
    if len(pool_bytes) < 4:
        return 2, {}
    cp_lo, hdr_flags = struct.unpack_from("<HH", pool_bytes, 0)
    str_ref_size = 4 if (hdr_flags & 0x8000) else 2
    enc = "utf-8" if cp_lo == 65001 else (f"cp{cp_lo}" if cp_lo else "cp1252")

    strings: Dict[int, str] = {}
    pos = 4
    data_pos = 0
    sid = 1
    n_pool = len(pool_bytes)
    n_data = len(data_bytes)
    while pos + 4 <= n_pool:
        slen, refcnt = struct.unpack_from("<HH", pool_bytes, pos)
        pos += 4
        if slen == 0 and refcnt > 0:
            # Extended 32-bit length in next 4 bytes
            if pos + 4 > n_pool:
                break
            slen = struct.unpack_from("<I", pool_bytes, pos)[0]
            pos += 4
        if slen > 0:
            end = min(n_data, data_pos + slen)
            raw = data_bytes[data_pos:end]
            data_pos = end
            try:
                strings[sid] = raw.decode(enc, errors="replace")
            except LookupError:
                strings[sid] = raw.decode("latin-1", errors="replace")
        elif refcnt > 0:
            strings[sid] = ""
        sid += 1
    return str_ref_size, strings


def _col_byte_width(col_type: int, str_ref_size: int) -> int:
    # MSI column type flags (msiquery.h):
    #   0x0C00 (0x0800|0x0400) = string (str_ref_size = 2 or 4)
    #   0x0900 (0x0800|0x0100, with 0x0400 clear) = binary object stream (2 bytes)
    #   0x0100 / 0x0500 (with 0x0800 clear) = integer (size = col_type & 0xFF: 2 or 4)
    if (col_type & 0x0C00) == 0x0C00:
        return str_ref_size
    if (col_type & 0x0D00) == 0x0900:
        return 2
    sz = col_type & 0xFF
    return 4 if sz == 4 else 2


def _decode_msi_table_rows(
    stream_bytes: bytes,
    columns: Sequence[Tuple[int, str, int]],
    str_ref_size: int,
    strings: Dict[int, str],
) -> List[Dict[str, object]]:
    if not stream_bytes or not columns:
        return []
    widths = [_col_byte_width(ct, str_ref_size) for _, _, ct in columns]
    row_stride = sum(widths)
    if row_stride <= 0 or len(stream_bytes) % row_stride != 0:
        return []
    nrows = len(stream_bytes) // row_stride
    rows: List[Dict[str, object]] = [{} for _ in range(nrows)]
    offset = 0
    for (_cnum, cname, ctype), w in zip(columns, widths):
        is_str = (ctype & 0x0C00) == 0x0C00
        is_binary = (not is_str) and ((ctype & 0x0D00) == 0x0900)
        fmt = "<I" if w == 4 else "<H"
        for r in range(nrows):
            raw_v = struct.unpack_from(fmt, stream_bytes, offset + r * w)[0]
            if is_str:
                rows[r][cname] = strings.get(raw_v, "") if raw_v else ""
            elif is_binary:
                rows[r][cname] = raw_v
            else:
                if raw_v == 0:
                    rows[r][cname] = None
                elif w == 4:
                    val = raw_v ^ 0x80000000
                    if val >= 0x80000000:
                        val -= 0x100000000
                    rows[r][cname] = val
                else:
                    val = raw_v ^ 0x8000
                    if val >= 0x8000:
                        val -= 0x10000
                    rows[r][cname] = val
        offset += nrows * w
    return rows


@dataclass
class MsiPackage:
    source: str
    sha256: str
    file_size: int
    cfbf_version: str
    sector_size: int
    stream_count: int
    streams: List[Dict[str, object]]
    summary: Dict[str, object]
    digital_signature: Dict[str, object]
    properties: Dict[str, str]
    tables: Dict[str, List[Dict[str, object]]]
    embedded_cabs: List[Dict[str, object]]
    doc: CfbfDocument = field(repr=False)

    def to_dict(self, *, include_tables: bool = False) -> Dict[str, object]:
        d: Dict[str, object] = {
            "source": self.source,
            "format": "msi_ole2_cfbf",
            "sha256": self.sha256,
            "file_size": self.file_size,
            "cfbf_version": self.cfbf_version,
            "sector_size": self.sector_size,
            "stream_count": self.stream_count,
            "summary": dict(self.summary),
            "digital_signature": dict(self.digital_signature),
            "properties": dict(self.properties),
            "table_row_counts": {k: len(v) for k, v in self.tables.items()},
            "embedded_cabs": list(self.embedded_cabs),
        }
        if include_tables:
            d["tables"] = self.tables
            d["streams"] = self.streams
        return d


def parse_msi(data: bytes, *, source: str = "<memory>") -> MsiPackage:
    """Parse a Windows Installer (.msi) OLE2 CFBF package from *data*."""
    doc = CfbfDocument(data, source=source)

    summary: Dict[str, object] = {}
    for cand in ("\x05SummaryInformation", "SummaryInformation"):
        if doc.has_stream(cand):
            summary = parse_summary_information(doc.read_stream(cand))
            break

    sig_info: Dict[str, object] = {"present": False}
    for cand in ("\x05DigitalSignature", "DigitalSignature"):
        if doc.has_stream(cand):
            sig_blob = doc.read_stream(cand)
            rdns = _extract_der_x509_rdns(sig_blob)
            sig_info = {
                "present": True,
                "size": len(sig_blob),
                "sha256": hashlib.sha256(sig_blob).hexdigest(),
                "common_names": rdns["common_names"],
                "organizations": rdns["organizations"],
                "org_units": rdns["org_units"],
            }
            break

    # Decode MSI StringPool + _Columns + key structural tables
    tables: Dict[str, List[Dict[str, object]]] = {}
    properties: Dict[str, str] = {}
    if doc.has_stream("!_StringPool") and doc.has_stream("!_StringData"):
        str_ref_size, strings = _parse_msi_string_pool(
            doc.read_stream("!_StringPool"),
            doc.read_stream("!_StringData"),
        )
        schema: Dict[str, List[Tuple[int, str, int]]] = {}
        if doc.has_stream("!_Columns"):
            cols_schema = [
                (1, "Table", 0x0C00),
                (2, "Number", 0x0102),
                (3, "Name", 0x0C00),
                (4, "Type", 0x0102),
            ]
            col_rows = _decode_msi_table_rows(
                doc.read_stream("!_Columns"), cols_schema, str_ref_size, strings
            )
            for row in col_rows:
                tname = str(row.get("Table") or "")
                cnum = row.get("Number")
                cname = str(row.get("Name") or "")
                ctype = row.get("Type")
                if tname and isinstance(cnum, int) and cname and isinstance(ctype, int):
                    schema.setdefault(tname, []).append((cnum, cname, ctype))
            for tname in schema:
                schema[tname].sort(key=lambda t: t[0])

        for tname in ("Property", "Media", "File", "Component", "ServiceInstall", "CustomAction", "Upgrade"):
            sname = f"!{tname}"
            if tname in schema and doc.has_stream(sname):
                rows = _decode_msi_table_rows(
                    doc.read_stream(sname), schema[tname], str_ref_size, strings
                )
                tables[tname] = rows

        for prow in tables.get("Property", []):
            pk = str(prow.get("Property") or "")
            pv = str(prow.get("Value") or "")
            if pk:
                properties[pk] = pv

    # Inspect embedded MSCF CAB streams cleanly via FAT-reassembled streams
    embedded_cabs: List[Dict[str, object]] = []
    for entry in doc.entries:
        if entry.obj_type != 2 or entry.size < 44:
            continue
        if entry.decoded_name.startswith("!") or entry.decoded_name.startswith("\x05"):
            continue
        blob = doc.read_stream(entry.decoded_name)
        if blob[:8] == MSCF_MAGIC:
            try:
                cab: CabArchive = parse_cab(blob, source=f"{source}:{entry.decoded_name}")
                cd = cab.to_dict()
                embedded_cabs.append(
                    {
                        "stream_name": entry.decoded_name,
                        "stream_size": entry.size,
                        "cab_size": cd.get("cab_size"),
                        "file_count": cd.get("file_count"),
                        "folder_count": cd.get("folder_count"),
                        "compression_types": sorted({f.get("comp_type", "") for f in cd.get("folders", [])}),
                        "sample_files": [f.get("name", "") for f in cd.get("files", [])[:15]],
                    }
                )
            except Exception as exc:
                embedded_cabs.append(
                    {
                        "stream_name": entry.decoded_name,
                        "stream_size": entry.size,
                        "error": str(exc),
                    }
                )

    stream_list = [e.to_dict() for e in doc.entries if e.obj_type == 2]
    return MsiPackage(
        source=source,
        sha256=doc.sha256,
        file_size=len(data),
        cfbf_version=f"{doc.major_version}.{doc.minor_version}",
        sector_size=doc.sector_size,
        stream_count=len(stream_list),
        streams=stream_list,
        summary=summary,
        digital_signature=sig_info,
        properties=properties,
        tables=tables,
        embedded_cabs=embedded_cabs,
        doc=doc,
    )


def read_msi(path: Union[str, Path]) -> MsiPackage:
    p = Path(path)
    if not p.is_file():
        raise MsiOleError(f"Not a regular file: {p}")
    return parse_msi(p.read_bytes(), source=str(p))


DEFAULT_MAX_MSI_OUTPUT = 512 * 1024 * 1024


def extract_msi_cabs(
    msi: MsiPackage,
    output_dir: Union[str, Path],
    *,
    overwrite: bool = False,
    max_total_bytes: int = DEFAULT_MAX_MSI_OUTPUT,
) -> List[Dict[str, object]]:
    """Safely extract all embedded MSCF CAB streams from *msi* into *output_dir*."""
    out_root = Path(output_dir)
    out_root.mkdir(parents=True, exist_ok=True)
    # Build optional MSI File-key -> real filename map (handling Short|LongName format)
    file_rename_map: Dict[str, str] = {}
    for frow in msi.tables.get("File", []):
        fkey = str(frow.get("File") or "")
        fname = str(frow.get("FileName") or "")
        if fkey and fname:
            real_name = fname.split("|")[-1].strip()
            if real_name and "/" not in real_name and "\\" not in real_name and ".." not in real_name:
                file_rename_map[fkey] = real_name

    extracted: List[Dict[str, object]] = []
    remaining = int(max_total_bytes)
    for cab_meta in msi.embedded_cabs:
        sname = str(cab_meta.get("stream_name") or "")
        if not sname or cab_meta.get("error"):
            continue
        blob = msi.doc.read_stream(sname)
        cab = parse_cab(blob, source=f"{msi.source}:{sname}")
        sub_dir = out_root / Path(sname).name
        rows = extract_cab(cab, sub_dir, overwrite=overwrite, max_total_bytes=max(1, remaining))
        for row in rows:
            sz = int(row.get("size", 0))
            remaining = max(0, remaining - sz)
            row["cab_stream"] = sname
            orig_key = str(row.get("name") or "")
            if orig_key in file_rename_map:
                row["msi_filename"] = file_rename_map[orig_key]
            extracted.append(row)
    return extracted


def build_parser(prog: str = "ablation msi") -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog=prog,
        description="Pure-stdlib OLE2/CFBF and Windows Installer (.msi) analyzer & safe CAB extractor.",
    )
    sub = p.add_subparsers(dest="msi_cmd", required=True)
    p_ins = sub.add_parser("inspect", help="inspect MSI SummaryInformation, tables, Authenticode, and embedded CABs")
    p_ins.add_argument("msi", help="Path to .msi file")
    p_ins.add_argument("--tables", action="store_true", help="Include full decoded table rows in JSON")
    p_ins.add_argument("--json", action="store_true", dest="as_json", help="Emit JSON report")

    p_ext = sub.add_parser("extract-cab", help="safely extract embedded MSCF CAB streams from an MSI")
    p_ext.add_argument("msi", help="Path to .msi file")
    p_ext.add_argument("-o", "--output", required=True, help="Output directory")
    p_ext.add_argument("--overwrite", action="store_true", help="Overwrite existing files")
    p_ext.add_argument("--max-bytes", type=int, default=DEFAULT_MAX_MSI_OUTPUT, help="Total extraction byte ceiling")
    p_ext.add_argument("--json", action="store_true", dest="as_json", help="Emit JSON extraction manifest")
    return p


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    pkg = read_msi(args.msi)
    if args.msi_cmd == "inspect":
        report = pkg.to_dict(include_tables=args.tables)
        if args.as_json:
            print(json.dumps(report, indent=2))
        else:
            print(f"MSI: {pkg.source} (CFBF v{pkg.cfbf_version}, {pkg.file_size} B, {pkg.stream_count} streams)")
            s = pkg.summary
            print(f"  Summary: title={s.get('title', '-')} author={s.get('author', '-')} template={s.get('template', '-')} rev={s.get('revision_number', '-')}")
            props = pkg.properties
            print(f"  Product: name={props.get('ProductName', '-')} ver={props.get('ProductVersion', '-')} mfg={props.get('Manufacturer', '-')}")
            sig = pkg.digital_signature
            print(f"  Authenticode: present={sig.get('present')} CN={sig.get('common_names', [])[:3]}")
            print(f"  Tables: " + ", ".join(f"{k}={len(v)}" for k, v in pkg.tables.items()))
            print(f"  Embedded CABs ({len(pkg.embedded_cabs)}): " + ", ".join(
                f"{c.get('stream_name')}({c.get('file_count')} files)" for c in pkg.embedded_cabs
            ))
        return 0
    if args.msi_cmd == "extract-cab":
        rows = extract_msi_cabs(pkg, args.output, overwrite=args.overwrite, max_total_bytes=args.max_bytes)
        if args.as_json:
            print(json.dumps({"source": pkg.source, "extracted_count": len(rows), "files": rows}, indent=2))
        else:
            print(f"Extracted {len(rows)} files from {len(pkg.embedded_cabs)} embedded CAB(s) into {args.output}")
        return 0
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
