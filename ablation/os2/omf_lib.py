"""Pure-stdlib Intel / OS/2 x86 OMF .LIB static library and .OBJ module parser.

Supports classic Intel 8086/80286/80386 Object Module Format (OMF):
  - ``0xF0`` LIBHDR / ``0xF1`` LIBEND static import & object libraries (``.lib``)
  - ``0x80`` THEADR / ``0x82`` LHEADR object modules (``.obj``)
  - ``0x88`` COMENT including OS/2 & Win16/Win32 OMF extensions ``0xA0``:
      * ``0x01`` IMPDEF (DLL import-by-name / import-by-ordinal records)
      * ``0x02`` EXPDEF (exported symbols)
  - ``0x8C`` EXTDEF (external references)
  - ``0x90``/``0x91`` PUBDEF (16-bit / 32-bit public symbols)
  - ``0x96`` LNAMES (segment / class names)
  - ``0x98``/``0x99`` SEGDEF (16-bit / 32-bit segments)
  - ``0x8A``/``0x8B`` MODEND (module terminator)

Pure static parsing only; zero external dependencies.
"""
from __future__ import annotations

import hashlib
import struct
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Tuple


class OmfLibError(ValueError):
    """Raised when an input is not a valid Intel/OS/2 OMF .LIB or .OBJ file."""


OMF_RECORD_NAMES: Dict[int, str] = {
    0x80: "THEADR",
    0x82: "LHEADR",
    0x88: "COMENT",
    0x8A: "MODEND16",
    0x8B: "MODEND32",
    0x8C: "EXTDEF",
    0x8E: "TYPDEF",
    0x90: "PUBDEF16",
    0x91: "PUBDEF32",
    0x94: "LINNUM16",
    0x95: "LINNUM32",
    0x96: "LNAMES",
    0x98: "SEGDEF16",
    0x99: "SEGDEF32",
    0x9A: "GRPDEF",
    0x9C: "FIXUPP16",
    0x9D: "FIXUPP32",
    0xA0: "LEDATA16",
    0xA1: "LEDATA32",
    0xA2: "LIDATA16",
    0xA3: "LIDATA32",
    0xB0: "COMDEF",
    0xB4: "LEXTDEF",
    0xB6: "LPUBDEF16",
    0xB7: "LPUBDEF32",
    0xC2: "COMDAT16",
    0xC3: "COMDAT32",
    0xF0: "LIBHDR",
    0xF1: "LIBEND",
}


@dataclass(frozen=True)
class OmfImportDef:
    internal_name: str
    module_name: str
    by_ordinal: bool
    ordinal: Optional[int]
    entry_name: str

    def to_dict(self) -> Dict[str, object]:
        return {
            "internal_name": self.internal_name,
            "module_name": self.module_name,
            "by_ordinal": self.by_ordinal,
            "ordinal": self.ordinal,
            "entry_name": self.entry_name,
        }


@dataclass(frozen=True)
class OmfExportDef:
    exported_name: str
    internal_name: str
    flags: int
    ordinal: Optional[int]

    def to_dict(self) -> Dict[str, object]:
        return {
            "exported_name": self.exported_name,
            "internal_name": self.internal_name,
            "flags": f"0x{self.flags:02x}",
            "ordinal": self.ordinal,
        }


@dataclass(frozen=True)
class OmfModule:
    offset: int
    name: str
    is_32bit: bool
    record_count: int
    publics: Tuple[str, ...] = field(default_factory=tuple)
    externals: Tuple[str, ...] = field(default_factory=tuple)
    lnames: Tuple[str, ...] = field(default_factory=tuple)
    imports: Tuple[OmfImportDef, ...] = field(default_factory=tuple)
    exports: Tuple[OmfExportDef, ...] = field(default_factory=tuple)
    translators: Tuple[str, ...] = field(default_factory=tuple)

    def to_dict(self) -> Dict[str, object]:
        return {
            "offset": f"0x{self.offset:x}",
            "name": self.name,
            "is_32bit": self.is_32bit,
            "record_count": self.record_count,
            "publics": list(self.publics),
            "externals": list(self.externals),
            "lnames": list(self.lnames),
            "imports": [i.to_dict() for i in self.imports],
            "exports": [e.to_dict() for e in self.exports],
            "translators": list(self.translators),
        }


@dataclass(frozen=True)
class OmfArchive:
    source: str
    kind: str  # "omf_lib" | "omf_obj"
    size: int
    sha256: str
    page_size: int
    dict_offset: int
    dict_blocks: int
    flags: int
    modules: Tuple[OmfModule, ...] = field(default_factory=tuple)

    def to_dict(self, *, include_modules: bool = True, limit: int = 200) -> Dict[str, object]:
        all_imps = [imp for m in self.modules for imp in m.imports]
        all_pubs = [p for m in self.modules for p in m.publics]
        dlls = sorted({imp.module_name for imp in all_imps if imp.module_name})
        out: Dict[str, object] = {
            "source": self.source,
            "format": self.kind,
            "size": self.size,
            "sha256": self.sha256,
            "page_size": self.page_size,
            "dict_offset": f"0x{self.dict_offset:x}",
            "dict_blocks": self.dict_blocks,
            "flags": f"0x{self.flags:02x}",
            "module_count": len(self.modules),
            "total_imports": len(all_imps),
            "total_publics": len(all_pubs),
            "referenced_dlls": dlls,
        }
        if include_modules:
            out["modules"] = [m.to_dict() for m in self.modules[:limit]]
        return out


def _read_len_str(buf: bytes, pos: int) -> Tuple[str, int]:
    if pos >= len(buf):
        return "", pos
    n = buf[pos]
    end = min(len(buf), pos + 1 + n)
    return buf[pos + 1:end].decode("ascii", errors="replace"), end


def _read_index(buf: bytes, pos: int) -> Tuple[int, int]:
    if pos >= len(buf):
        return 0, pos
    b0 = buf[pos]
    if b0 & 0x80:
        if pos + 1 >= len(buf):
            return b0 & 0x7F, len(buf)
        return ((b0 & 0x7F) << 8) | buf[pos + 1], pos + 2
    return b0, pos + 1


def is_omf_lib(data: bytes) -> bool:
    """Return True if data starts with an Intel/OS/2 OMF .LIB header (0xF0)."""
    if len(data) < 16 or data[0] != 0xF0:
        return False
    rec_len = struct.unpack_from("<H", data, 1)[0]
    page_size = rec_len + 3
    if page_size < 16 or (page_size & (page_size - 1)) != 0 or page_size > 32768:
        return False
    dict_off = struct.unpack_from("<I", data, 3)[0]
    return dict_off <= len(data) and (len(data) >= page_size)


def is_omf_obj(data: bytes) -> bool:
    """Return True if data starts with an Intel/OS/2 OMF THEADR/LHEADR (0x80/0x82)."""
    if len(data) < 6 or data[0] not in (0x80, 0x82):
        return False
    rec_len = struct.unpack_from("<H", data, 1)[0]
    if rec_len < 2 or 3 + rec_len > len(data):
        return False
    name_len = data[3]
    return name_len + 2 == rec_len


def _parse_omf_module(data: bytes, start: int, end_limit: int) -> Tuple[OmfModule, int]:
    pos = start
    mod_name = ""
    is_32bit = False
    rec_count = 0
    publics: List[str] = []
    externals: List[str] = []
    lnames: List[str] = []
    imports: List[OmfImportDef] = []
    exports: List[OmfExportDef] = []
    translators: List[str] = []

    while pos + 3 <= end_limit:
        rec_type = data[pos]
        rec_len = struct.unpack_from("<H", data, pos + 1)[0]
        if rec_len < 1 or pos + 3 + rec_len > end_limit:
            break
        # Payload excludes trailing 1-byte checksum
        payload = data[pos + 3:pos + 3 + rec_len - 1]
        pos += 3 + rec_len
        rec_count += 1

        if rec_type in (0x8B, 0x91, 0x95, 0x99, 0x9D, 0xA1, 0xA3, 0xB7, 0xC3):
            is_32bit = True

        if rec_type in (0x80, 0x82):
            mod_name, _ = _read_len_str(payload, 0)
        elif rec_type == 0x88 and len(payload) >= 2:
            comment_class = payload[1]
            cbody = payload[2:]
            if comment_class == 0x00 and cbody:
                txt = cbody.decode("ascii", errors="replace").strip("\x00 ")
                if txt:
                    translators.append(txt)
            elif comment_class == 0xA0 and len(cbody) >= 2:
                subtype = cbody[0]
                if subtype == 0x01 and len(cbody) >= 4:
                    # IMPDEF: [0]=0x01, [1]=ord_flag, internal_name, module_name, (ord_u16 | entry_name)
                    by_ord = bool(cbody[1])
                    iname, p2 = _read_len_str(cbody, 2)
                    mname, p2 = _read_len_str(cbody, p2)
                    if by_ord:
                        ord_val = struct.unpack_from("<H", cbody, p2)[0] if p2 + 2 <= len(cbody) else None
                        imports.append(OmfImportDef(iname, mname, True, ord_val, ""))
                    else:
                        ename, _ = _read_len_str(cbody, p2)
                        imports.append(OmfImportDef(iname, mname, False, None, ename or iname))
                elif subtype == 0x02 and len(cbody) >= 4:
                    # EXPDEF: [0]=0x02, [1]=flags, exported_name, internal_name, [ordinal_u16]
                    eflags = cbody[1]
                    exp_nm, p2 = _read_len_str(cbody, 2)
                    int_nm, p2 = _read_len_str(cbody, p2)
                    ord_val = None
                    if (eflags & 0x80) and p2 + 2 <= len(cbody):
                        ord_val = struct.unpack_from("<H", cbody, p2)[0]
                    exports.append(OmfExportDef(exp_nm, int_nm or exp_nm, eflags, ord_val))
        elif rec_type in (0x8C, 0xB4):
            p2 = 0
            while p2 < len(payload):
                nm, p2 = _read_len_str(payload, p2)
                if not nm:
                    break
                externals.append(nm)
                _, p2 = _read_index(payload, p2)
        elif rec_type in (0x90, 0x91, 0xB6, 0xB7):
            p2 = 0
            _, p2 = _read_index(payload, p2)  # base group
            base_seg, p2 = _read_index(payload, p2)
            if base_seg == 0:
                p2 += 2  # base frame
            off_size = 4 if rec_type in (0x91, 0xB7) else 2
            while p2 < len(payload):
                nm, p2 = _read_len_str(payload, p2)
                if not nm:
                    break
                publics.append(nm)
                p2 += off_size
                _, p2 = _read_index(payload, p2)
        elif rec_type == 0x96:
            p2 = 0
            while p2 < len(payload):
                nm, p2 = _read_len_str(payload, p2)
                lnames.append(nm)
        elif rec_type in (0x8A, 0x8B):
            break

    return (
        OmfModule(
            offset=start,
            name=mod_name,
            is_32bit=is_32bit,
            record_count=rec_count,
            publics=tuple(publics),
            externals=tuple(externals),
            lnames=tuple(n for n in lnames if n),
            imports=tuple(imports),
            exports=tuple(exports),
            translators=tuple(translators),
        ),
        pos,
    )


def parse_omf_lib(data: bytes, source: str = "<memory>") -> OmfArchive:
    """Parse an Intel/OS/2 OMF ``.LIB`` archive or standalone ``.OBJ`` module."""
    sha = hashlib.sha256(data).hexdigest()

    if is_omf_lib(data):
        rec_len = struct.unpack_from("<H", data, 1)[0]
        page_size = rec_len + 3
        dict_off = struct.unpack_from("<I", data, 3)[0]
        dict_blocks = struct.unpack_from("<H", data, 7)[0]
        flags = data[9]
        mod_limit = dict_off if 0 < dict_off <= len(data) else len(data)

        modules: List[OmfModule] = []
        pos = page_size
        while pos + 3 <= mod_limit:
            rec_type = data[pos]
            if rec_type == 0xF1:  # LIBEND
                break
            if rec_type not in (0x80, 0x82):
                pos += page_size
                continue
            mod, end_pos = _parse_omf_module(data, pos, mod_limit)
            modules.append(mod)
            if end_pos <= pos:
                break
            # Advance to next page boundary
            rem = end_pos % page_size
            pos = end_pos if rem == 0 else end_pos + (page_size - rem)

        return OmfArchive(
            source=source,
            kind="omf_lib",
            size=len(data),
            sha256=sha,
            page_size=page_size,
            dict_offset=dict_off,
            dict_blocks=dict_blocks,
            flags=flags,
            modules=tuple(modules),
        )

    if is_omf_obj(data):
        mod, _ = _parse_omf_module(data, 0, len(data))
        return OmfArchive(
            source=source,
            kind="omf_obj",
            size=len(data),
            sha256=sha,
            page_size=0,
            dict_offset=0,
            dict_blocks=0,
            flags=0,
            modules=(mod,),
        )

    raise OmfLibError(f"{source}: not an Intel/OS/2 OMF .LIB or .OBJ file")


def open_omf_lib(path: str | Path) -> OmfArchive:
    p = Path(path)
    return parse_omf_lib(p.read_bytes(), source=str(p))
