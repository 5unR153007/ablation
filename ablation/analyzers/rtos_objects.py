"""Pure-stdlib parsers for embedded RTOS object and library formats (Session 119 S118-GAP-5).

Supports read-only static inspection of:
  1. BSD / VxWorks Motorola 680x0 a.out object files (OMAGIC 0x00020107 / 0x00010107,
     NMAGIC 0x00020108, ZMAGIC 0x0002010B): 32-byte exec header, 12-byte nlist symbols,
     8-byte big-endian relocation_info records, and call-graph reconstruction.
  2. Microsoft / Hitachi COFF .OBJ relocatable object files (SH-3 0x01A2, SH-3 DSP 0x01A3,
     SH-4 0x01A6, ARM 0x01C0, MIPS 0x0166): 20-byte COFF header, 40-byte section headers,
     18-byte COFF symbol table + string table, and 10-byte COFF relocations.
  3. Intel / Watcom OMF .lib static libraries (record 0xF0 LIBHDR): page-aligned module
     walking (THEADR 0x80, COMENT 0x88, EXTDEF 0x8C, PUBDEF/PUBDEF32 0x90/0x91,
     LEDATA/LEDATA32 0xA0/0xA1, MODEND 0x8A/0x8B, LIBEND 0xF1).

Zero external dependencies, zero target execution, strict bounds checking.
"""
from __future__ import annotations

import bisect
import hashlib
import struct
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple


# ---------------------------------------------------------------------------
# 1. BSD / VxWorks Motorola 680x0 a.out (.o)
# ---------------------------------------------------------------------------

_M68K_AOUT_MIDS = frozenset({1, 2, 135})  # M_68010 / M_68020 (incl. 68040) / NetBSD M_68K
_AOUT_MAGICS = frozenset({0x0107, 0x0108, 0x010B})  # OMAGIC, NMAGIC, ZMAGIC


def is_bsd_m68k_aout(data: bytes) -> bool:
    """Return True if *data* is a valid big-endian BSD/VxWorks Motorola 68k a.out binary."""
    if len(data) < 32:
        return False
    if data[:4] == b"\x7fELF" or data[:2] == b"MZ":
        return False
    a_midmag, a_text, a_data, _a_bss, a_syms, a_entry, a_trsize, a_drsize = struct.unpack_from(">8I", data, 0)
    magic = a_midmag & 0xFFFF
    mid = (a_midmag >> 16) & 0x3FF
    flags = (a_midmag >> 26) & 0x3F
    if magic not in _AOUT_MAGICS or mid not in _M68K_AOUT_MIDS or flags > 1:
        return False
    if a_text == 0 and a_data == 0:
        return False
    if (a_syms % 12) != 0 or (a_trsize % 8) != 0 or (a_drsize % 8) != 0:
        return False
    needed = 32 + a_text + a_data + a_trsize + a_drsize + a_syms
    if needed > len(data) or a_entry > a_text + a_data + 0x10000:
        return False
    return True


@dataclass
class BsdM68kAoutImage:
    source: str
    mid: int
    magic: int
    text_bytes: bytes
    data_bytes: bytes
    text_va: int
    data_va: int
    entry: int
    exports: Dict[str, int] = field(default_factory=dict)
    plt: Dict[int, str] = field(default_factory=dict)
    func_starts: List[int] = field(default_factory=list)
    call_edges: List[Tuple[int, int, str]] = field(default_factory=list)
    strings: Dict[int, str] = field(default_factory=dict)
    symbol_count: int = 0
    reloc_count: int = 0


def parse_bsd_m68k_aout(data: bytes, source: str = "<memory>") -> BsdM68kAoutImage:
    """Parse a big-endian BSD/VxWorks Motorola 68k a.out object file."""
    if not is_bsd_m68k_aout(data):
        raise ValueError(f"{source}: not a BSD m68k a.out object")
    a_midmag, a_text, a_data, _a_bss, a_syms, a_entry, a_trsize, a_drsize = struct.unpack_from(">8I", data, 0)
    magic = a_midmag & 0xFFFF
    mid = (a_midmag >> 16) & 0x3FF

    text_off = 32
    data_off = text_off + a_text
    trel_off = data_off + a_data
    drel_off = trel_off + a_trsize
    sym_off = drel_off + a_drsize
    str_off = sym_off + a_syms

    text_bytes = data[text_off : text_off + a_text]
    data_bytes = data[data_off : data_off + a_data]
    text_va = 0
    data_va = a_text

    strtab = b""
    if str_off + 4 <= len(data):
        str_len = struct.unpack_from(">I", data, str_off)[0]
        if 4 <= str_len <= len(data) - str_off:
            strtab = data[str_off : str_off + str_len]

    def _get_str(idx: int) -> str:
        if idx <= 0 or idx >= len(strtab):
            return ""
        end = strtab.find(b"\x00", idx)
        if end < 0:
            end = len(strtab)
        return strtab[idx:end].decode("latin1", errors="replace")

    nlist: List[Tuple[str, int, int]] = []
    exports: Dict[str, int] = {}
    va_to_exp: Dict[int, str] = {}
    starts = set()
    n_syms = a_syms // 12
    for i in range(n_syms):
        strx, n_type, _n_other, _n_desc, n_val = struct.unpack_from(">IBBhI", data, sym_off + i * 12)
        nm = _get_str(strx)
        nlist.append((nm, n_type, n_val))
        # Skip STABS debug entries (n_type & 0xE0 != 0)
        if n_type & 0xE0:
            continue
        base_type = n_type & 0x1E
        if base_type == 0x04 and nm and nm not in ("gcc2_compiled.", "___gnu_compiled_cplusplus"):  # N_TEXT
            if 0 <= n_val < a_text:
                exports.setdefault(nm, n_val)
                va_to_exp.setdefault(n_val, nm)
                starts.add(n_val)

    if 0 <= a_entry < a_text and (not starts or a_entry > 0):
        starts.add(a_entry)
    func_starts = sorted(starts)

    # Parse 8-byte BSD big-endian text relocation_info entries:
    #   int32 r_address; uint32 bitfield: symbolnum[31:8], pcrel[7], length[6:5], extern[4], ...
    plt: Dict[int, str] = {}
    ext_va_by_name: Dict[str, int] = {}
    ext_base = 0xFE000000
    call_edges: List[Tuple[int, int, str]] = []
    n_trels = a_trsize // 8
    for i in range(n_trels):
        r_addr, r_info = struct.unpack_from(">II", data, trel_off + i * 8)
        symnum = (r_info >> 8) & 0xFFFFFF
        r_extern = (r_info >> 4) & 1
        if r_addr < 2 or r_addr >= a_text:
            continue
        # Confirm preceding opcode is a 68k call (bsr 0x61xx or jsr 0x4E80..0x4EBF)
        prev_w = struct.unpack_from(">H", text_bytes, r_addr - 2)[0]
        is_call_site = ((prev_w & 0xFF00) == 0x6100) or (0x4E80 <= prev_w <= 0x4EBF)
        if not is_call_site:
            continue

        site_va = r_addr - 2
        idx = bisect.bisect_right(func_starts, site_va) - 1
        owner = func_starts[idx] if idx >= 0 else site_va

        if r_extern and 0 <= symnum < len(nlist):
            snm, stype, sval = nlist[symnum]
            if not snm:
                continue
            if (stype & 0x1E) == 0x04 and 0 <= sval < a_text:
                call_edges.append((owner, sval, snm))
            else:
                tva = ext_va_by_name.get(snm)
                if tva is None:
                    tva = ext_base + len(ext_va_by_name) * 4
                    ext_va_by_name[snm] = tva
                    plt[tva] = snm
                call_edges.append((owner, tva, snm))
        elif not r_extern and symnum == 4 and r_addr + 4 <= a_text:
            # Section-relative N_TEXT target
            disp = struct.unpack_from(">i", text_bytes, r_addr)[0]
            tgt = (r_addr + disp) if ((r_info >> 7) & 1) else disp
            if 0 <= tgt < a_text:
                call_edges.append((owner, tgt, va_to_exp.get(tgt, "")))

    from ablation.analyzers.binary_context import _extract_strings_into

    strings: Dict[int, str] = {}
    if data_bytes:
        _extract_strings_into(data_bytes, data_va, strings)
    if text_bytes:
        _extract_strings_into(text_bytes, text_va, strings)

    return BsdM68kAoutImage(
        source=source,
        mid=mid,
        magic=magic,
        text_bytes=text_bytes,
        data_bytes=data_bytes,
        text_va=text_va,
        data_va=data_va,
        entry=a_entry,
        exports=exports,
        plt=plt,
        func_starts=func_starts,
        call_edges=call_edges,
        strings=strings,
        symbol_count=n_syms,
        reloc_count=n_trels,
    )


# ---------------------------------------------------------------------------
# 2. Microsoft / Hitachi COFF .OBJ (SH-3, SH-4, ARM, MIPS)
# ---------------------------------------------------------------------------

_COFF_OBJ_MACHINES: Dict[int, str] = {
    0x01A2: "sh3",
    0x01A3: "sh3",
    0x01A4: "sh3",
    0x01A6: "sh4",
    0x01A8: "sh4",
    0x01C0: "arm32",
    0x01C2: "arm32",
    0x0166: "mips32",
    0x0168: "mips32",
}


def is_coff_obj(data: bytes) -> bool:
    """Return True if *data* is a valid relocatable Microsoft/Hitachi COFF .OBJ (SH-3/SH-4/ARM/MIPS)."""
    if len(data) < 60:
        return False
    if data[:4] == b"\x7fELF" or data[:2] == b"MZ":
        return False
    mach, nsec, _ts, ptr_sym, nsym, opt_sz, _chars = struct.unpack_from("<HHIIIHH", data, 0)
    if mach not in _COFF_OBJ_MACHINES or opt_sz != 0:
        return False
    if nsec == 0 or nsec > 4096:
        return False
    if 20 + nsec * 40 > len(data):
        return False
    if ptr_sym != 0 and nsym > 0:
        if ptr_sym + nsym * 18 > len(data):
            return False
    return True


@dataclass
class CoffObjImage:
    source: str
    machine: int
    arch: str
    flat_image: bytes
    sections: List[Tuple[int, int, int]] = field(default_factory=list)  # (va, offset_in_flat, size)
    text_start: int = 0
    text_end: int = 0
    exports: Dict[str, int] = field(default_factory=dict)
    plt: Dict[int, str] = field(default_factory=dict)
    func_starts: List[int] = field(default_factory=list)
    call_edges: List[Tuple[int, int, str]] = field(default_factory=list)
    strings: Dict[int, str] = field(default_factory=dict)
    section_count: int = 0
    symbol_count: int = 0
    reloc_count: int = 0


def parse_coff_obj(data: bytes, source: str = "<memory>") -> CoffObjImage:
    """Parse a relocatable Microsoft/Hitachi COFF .OBJ file (SH-3/SH-4/ARM/MIPS)."""
    if not is_coff_obj(data):
        raise ValueError(f"{source}: not a supported COFF .OBJ file")
    mach, nsec, _ts, ptr_sym, nsym, _opt_sz, _chars = struct.unpack_from("<HHIIIHH", data, 0)
    arch = _COFF_OBJ_MACHINES[mach]

    strtab_off = ptr_sym + nsym * 18 if (ptr_sym and nsym) else 0
    strtab = b""
    if 0 < strtab_off <= len(data) - 4:
        st_len = struct.unpack_from("<I", data, strtab_off)[0]
        if 4 <= st_len <= len(data) - strtab_off:
            strtab = data[strtab_off : strtab_off + st_len]

    def _sec_name(raw8: bytes) -> str:
        s = raw8.split(b"\x00", 1)[0].decode("latin1", errors="replace")
        if s.startswith("/") and s[1:].isdigit() and strtab:
            off = int(s[1:])
            if 0 < off < len(strtab):
                end = strtab.find(b"\x00", off)
                return strtab[off : (end if end >= 0 else len(strtab))].decode("latin1", errors="replace")
        return s

    # Assign contiguous synthetic VAs to sections with raw data (16-byte aligned)
    flat = bytearray()
    sec_meta: List[Dict[str, object]] = []
    sec_va_by_idx: Dict[int, int] = {}
    sections: List[Tuple[int, int, int]] = []
    text_ranges: List[Tuple[int, int]] = []
    for idx in range(1, nsec + 1):
        so = 20 + (idx - 1) * 40
        sn = _sec_name(data[so : so + 8])
        _vsz, _va, rsz, rptr, relptr, _lnptr, nrel, _nln, sfl = struct.unpack_from("<IIIIIIHHI", data, so + 8)
        raw_bytes = data[rptr : rptr + rsz] if (rsz > 0 and rptr > 0 and rptr + rsz <= len(data)) else b""
        is_code = bool(sfl & 0x00000020) or sn.startswith(".text")
        is_debug = sn.startswith((".debug", ".drectve", ".pdata"))
        va = len(flat)
        if raw_bytes and not is_debug:
            if len(flat) & 15:
                flat.extend(b"\x00" * (16 - (len(flat) & 15)))
            va = len(flat)
            flat.extend(raw_bytes)
            sections.append((va, va, len(raw_bytes)))
            sec_va_by_idx[idx] = va
            if is_code:
                text_ranges.append((va, va + len(raw_bytes)))
        sec_meta.append({
            "index": idx,
            "name": sn,
            "va": sec_va_by_idx.get(idx),
            "size": len(raw_bytes),
            "is_code": is_code and not is_debug,
            "is_data": (not is_code) and (not is_debug) and bool(raw_bytes),
            "relptr": relptr,
            "nrel": nrel,
            "raw": raw_bytes,
        })

    # Parse 18-byte COFF symbols (tracking aux records)
    sym_info: Dict[int, Tuple[str, int, int, int, int]] = {}  # sym_idx -> (name, val, secnum, type, sclass)
    exports: Dict[str, int] = {}
    va_to_exp: Dict[int, str] = {}
    starts = set()
    si = 0
    while si < nsym and ptr_sym:
        off = ptr_sym + si * 18
        if off + 18 > len(data):
            break
        n_zero, n_off = struct.unpack_from("<II", data, off)
        if n_zero == 0 and strtab and 0 < n_off < len(strtab):
            end = strtab.find(b"\x00", n_off)
            nm = strtab[n_off : (end if end >= 0 else len(strtab))].decode("latin1", errors="replace")
        else:
            nm = data[off : off + 8].split(b"\x00", 1)[0].decode("latin1", errors="replace")
        val, secnum, stype, sclass, naux = struct.unpack_from("<IhHBB", data, off + 8)
        sym_info[si] = (nm, val, secnum, stype, sclass)
        if secnum > 0 and secnum in sec_va_by_idx:
            sm = sec_meta[secnum - 1]
            if sm["is_code"] and sclass in (2, 3) and nm and not nm.startswith((".", "$")):
                fva = int(sec_va_by_idx[secnum]) + val
                if stype == 0x20 or sclass == 2:  # DT_FCN or EXTERNAL in .text
                    exports.setdefault(nm, fva)
                    va_to_exp.setdefault(fva, nm)
                    starts.add(fva)
        si += 1 + naux

    # Seed any code section start that lacks an explicit symbol
    for lo, hi in text_ranges:
        if not any(lo <= s < hi for s in starts):
            starts.add(lo)
    func_starts = sorted(starts)

    # Parse 10-byte COFF relocations in code sections to recover call/reference graph
    plt: Dict[int, str] = {}
    ext_va_by_name: Dict[str, int] = {}
    ext_base = 0xFE000000
    call_edges: List[Tuple[int, int, str]] = []
    total_relocs = 0
    for sm in sec_meta:
        if not sm["is_code"] or sm["va"] is None:
            continue
        relptr = int(sm["relptr"])
        nrel = int(sm["nrel"])
        sec_va = int(sm["va"])
        if relptr <= 0 or nrel <= 0 or relptr + nrel * 10 > len(data):
            continue
        for ri in range(nrel):
            r_va, r_sym, _r_type = struct.unpack_from("<IIH", data, relptr + ri * 10)
            total_relocs += 1
            sym = sym_info.get(r_sym)
            if sym is None:
                continue
            snm, sval, ssec, stype, sclass = sym
            if not snm or snm.startswith("."):
                continue
            site_va = sec_va + r_va
            oi = bisect.bisect_right(func_starts, site_va) - 1
            owner = func_starts[oi] if oi >= 0 else site_va
            if ssec == 0:
                tva = ext_va_by_name.get(snm)
                if tva is None:
                    tva = ext_base + len(ext_va_by_name) * 4
                    ext_va_by_name[snm] = tva
                    plt[tva] = snm
                call_edges.append((owner, tva, snm))
            elif ssec in sec_va_by_idx and sec_meta[ssec - 1]["is_code"]:
                tva = int(sec_va_by_idx[ssec]) + sval
                if tva != owner:
                    call_edges.append((owner, tva, snm or va_to_exp.get(tva, "")))

    from ablation.analyzers.binary_context import _extract_strings_into

    strings: Dict[int, str] = {}
    for sm in sec_meta:
        if sm["va"] is not None and sm["raw"] and (sm["is_data"] or sm["is_code"]):
            _extract_strings_into(bytes(sm["raw"]), int(sm["va"]), strings)

    t_start = min((lo for lo, _ in text_ranges), default=0)
    t_end = max((hi for _, hi in text_ranges), default=len(flat))

    return CoffObjImage(
        source=source,
        machine=mach,
        arch=arch,
        flat_image=bytes(flat),
        sections=sections,
        text_start=t_start,
        text_end=t_end,
        exports=exports,
        plt=plt,
        func_starts=func_starts,
        call_edges=call_edges,
        strings=strings,
        section_count=nsec,
        symbol_count=nsym,
        reloc_count=total_relocs,
    )


# ---------------------------------------------------------------------------
# 3. Intel / Watcom OMF Static Library (.lib, record 0xF0 LIBHDR)
# ---------------------------------------------------------------------------

def is_omf_lib(data: bytes) -> bool:
    """Return True if *data* is an Intel/Watcom OMF static library (0xF0 LIBHDR)."""
    if len(data) < 32 or data[0] != 0xF0:
        return False
    rec_len = struct.unpack_from("<H", data, 1)[0]
    page_size = rec_len + 3
    if page_size < 16 or page_size > 32768 or (page_size & (page_size - 1)) != 0:
        return False
    if page_size + 4 > len(data):
        return False
    # First module on page 1 must open with THEADR (0x80) or LHEADR (0x82)
    return data[page_size] in (0x80, 0x82)


@dataclass
class OmfModuleInfo:
    name: str
    offset: int
    size: int
    publics: Tuple[str, ...]
    externals: Tuple[str, ...]
    code_bytes: int
    comments: Tuple[str, ...]


@dataclass
class OmfLibInfo:
    source: str
    sha256: str
    file_size: int
    page_size: int
    dict_offset: int
    dict_blocks: int
    module_count: int
    total_publics: int
    total_externals: int
    total_code_bytes: int
    modules: Tuple[OmfModuleInfo, ...] = ()

    def to_dict(self) -> Dict[str, object]:
        return {
            "source": self.source,
            "sha256": self.sha256,
            "file_size": self.file_size,
            "page_size": self.page_size,
            "dict_offset": self.dict_offset,
            "dict_blocks": self.dict_blocks,
            "module_count": self.module_count,
            "total_publics": self.total_publics,
            "total_externals": self.total_externals,
            "total_code_bytes": self.total_code_bytes,
            "sample_modules": [
                {
                    "name": m.name,
                    "offset": m.offset,
                    "size": m.size,
                    "public_count": len(m.publics),
                    "external_count": len(m.externals),
                    "code_bytes": m.code_bytes,
                    "sample_publics": list(m.publics[:6]),
                }
                for m in self.modules[:12]
            ],
        }


def _omf_read_index(buf: bytes, pos: int, end: int) -> Tuple[int, int]:
    if pos >= end:
        return 0, end
    b0 = buf[pos]
    if b0 & 0x80:
        if pos + 1 >= end:
            return 0, end
        return ((b0 & 0x7F) << 8) | buf[pos + 1], pos + 2
    return b0, pos + 1


def parse_omf_lib(data: bytes, source: str = "<memory>") -> OmfLibInfo:
    """Parse an Intel/Watcom OMF .lib static library into per-module public/external metadata."""
    if not is_omf_lib(data):
        raise ValueError(f"{source}: not an Intel/Watcom OMF .lib library")
    rec_len = struct.unpack_from("<H", data, 1)[0]
    page_size = rec_len + 3
    dict_offset = struct.unpack_from("<I", data, 3)[0]
    dict_blocks = struct.unpack_from("<H", data, 7)[0]
    end_limit = min(len(data), dict_offset) if (page_size < dict_offset <= len(data)) else len(data)

    modules: List[OmfModuleInfo] = []
    pos = page_size
    while pos + 3 <= end_limit:
        rtype = data[pos]
        if rtype == 0xF1:  # LIBEND
            break
        if rtype not in (0x80, 0x82):
            # Advance to next page boundary
            nxt = ((pos // page_size) + 1) * page_size
            if nxt <= pos:
                break
            pos = nxt
            continue

        mod_start = pos
        mod_name = ""
        publics: List[str] = []
        externals: List[str] = []
        comments: List[str] = []
        code_bytes = 0

        while pos + 3 <= end_limit:
            rt = data[pos]
            rl = struct.unpack_from("<H", data, pos + 1)[0]
            body_start = pos + 3
            body_end = body_start + max(0, rl - 1)  # exclude trailing checksum byte
            next_rec = pos + 3 + rl
            if next_rec > len(data):
                pos = end_limit
                break

            if rt in (0x80, 0x82) and body_start < body_end:  # THEADR / LHEADR
                nlen = data[body_start]
                mod_name = data[body_start + 1 : min(body_end, body_start + 1 + nlen)].decode("latin1", errors="replace")
            elif rt == 0x88 and body_start + 2 <= body_end:  # COMENT
                cbytes = data[body_start + 2 : body_end]
                txt = "".join(chr(b) if 32 <= b < 127 else "" for b in cbytes).strip()
                if txt and len(comments) < 4:
                    comments.append(txt[:48])
            elif rt == 0x8C:  # EXTDEF
                p = body_start
                while p < body_end:
                    slen = data[p]
                    p += 1
                    if p + slen > body_end:
                        break
                    snm = data[p : p + slen].decode("latin1", errors="replace")
                    p += slen
                    _, p = _omf_read_index(data, p, body_end)  # type index
                    if snm:
                        externals.append(snm)
            elif rt in (0x90, 0x91):  # PUBDEF / PUBDEF32
                is_32 = (rt == 0x91)
                p = body_start
                _grp, p = _omf_read_index(data, p, body_end)
                seg, p = _omf_read_index(data, p, body_end)
                if seg == 0:
                    p += 2  # optional base frame
                off_sz = 4 if is_32 else 2
                while p < body_end:
                    slen = data[p]
                    p += 1
                    if p + slen + off_sz > body_end:
                        break
                    snm = data[p : p + slen].decode("latin1", errors="replace")
                    p += slen + off_sz
                    _, p = _omf_read_index(data, p, body_end)  # type index
                    if snm:
                        publics.append(snm)
            elif rt in (0xA0, 0xA1):  # LEDATA / LEDATA32
                hdr_sz = 5 if rt == 0xA1 else 3
                code_bytes += max(0, (body_end - body_start) - hdr_sz)

            pos = next_rec
            if rt in (0x8A, 0x8B):  # MODEND / MODEND32
                break

        modules.append(
            OmfModuleInfo(
                name=mod_name or f"mod_{len(modules)}",
                offset=mod_start,
                size=pos - mod_start,
                publics=tuple(publics),
                externals=tuple(externals),
                code_bytes=code_bytes,
                comments=tuple(comments),
            )
        )
        # Align to next library page boundary
        rem = pos % page_size
        if rem:
            pos += page_size - rem

    return OmfLibInfo(
        source=source,
        sha256=hashlib.sha256(data).hexdigest(),
        file_size=len(data),
        page_size=page_size,
        dict_offset=dict_offset,
        dict_blocks=dict_blocks,
        module_count=len(modules),
        total_publics=sum(len(m.publics) for m in modules),
        total_externals=sum(len(m.externals) for m in modules),
        total_code_bytes=sum(m.code_bytes for m in modules),
        modules=tuple(modules),
    )
