"""Bounded OS/2 2.x 32-bit LX/LE (Linear Executable) parser with exact fixup decoding."""
from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
import hashlib
from pathlib import Path
import struct
from typing import Optional

LX_CPU_TYPES = {
    1: "i286",
    2: "i386",
    3: "i486",
    4: "Pentium",
    0x20: "i860",
    0x40: "MIPS_R2000",
    0x41: "MIPS_R6000",
    0x42: "MIPS_R4000",
}
LX_OS_TYPES = {
    0: "UNKNOWN",
    1: "OS2",
    2: "WINDOWS",
    3: "DOS_4X",
    4: "WIN386",
}
LX_PAGE_FLAGS = {
    0: "LEGAL",
    1: "ITERATED",
    2: "INVALID",
    3: "ZEROED",
    4: "RANGE",
    5: "COMPRESSED",
}
LX_SOURCE_TYPES = {
    0: "BYTE",
    2: "SELECTOR16",
    3: "PTR16_16",
    5: "OFFSET16",
    6: "PTR16_32",
    7: "OFFSET32",
    8: "REL_OFFSET32",
}
LX_TARGET_TYPES = {
    0: "INTERNAL",
    1: "IMPORT_ORDINAL",
    2: "IMPORT_NAME",
    3: "INTERNAL_ENTRY",
}
MAX_LX_OBJECTS = 65535
MAX_LX_PAGES = 1_000_000
MAX_LX_IMPORT_MODULES = 65535
MAX_LX_FIXUPS = 2_000_000


class LxError(ValueError):
    pass


def _bounded(data: bytes, offset: int, size: int, label: str) -> None:
    if offset < 0 or size < 0 or offset + size > len(data):
        raise LxError(f"{label} outside input: offset={offset:#x}, size={size:#x}")


def _decode_object_flags(flags: int) -> list[str]:
    names = []
    for mask, label in (
        (0x0001, "READABLE"),
        (0x0002, "WRITABLE"),
        (0x0004, "EXECUTABLE"),
        (0x0008, "RESOURCE"),
        (0x0010, "DISCARDABLE"),
        (0x0020, "SHARED"),
        (0x0040, "PRELOAD"),
        (0x0080, "INVALID"),
        (0x0100, "ZEROFILL"),
        (0x0200, "RESIDENT"),
        (0x0400, "CONTIGUOUS"),
        (0x0800, "RESIDENT_LONG_LOCKABLE"),
        (0x1000, "ALIAS16"),
        (0x2000, "BIG_DEFAULT"),
        (0x4000, "CONFORMING"),
        (0x8000, "IOPL"),
    ):
        if flags & mask:
            names.append(label)
    return names


def _parse_lx_name_table(data: bytes, start: int, end: int) -> list[tuple[str, int]]:
    _bounded(data, start, end - start, "LX name table")
    pos = start
    rows: list[tuple[str, int]] = []
    while pos < end:
        name_len = data[pos]
        pos += 1
        if name_len == 0:
            break
        if pos + name_len + 2 > end:
            raise LxError(f"truncated LX name table entry at {pos:#x}")
        name = data[pos:pos + name_len].decode("latin1")
        pos += name_len
        ordinal = struct.unpack_from("<H", data, pos)[0]
        pos += 2
        rows.append((name, ordinal))
    return rows


def _read_lx_proc_name(data: bytes, proc_base: int, rel_offset: int) -> str:
    pos = proc_base + rel_offset
    _bounded(data, pos, 1, "LX import proc name length")
    name_len = data[pos]
    _bounded(data, pos + 1, name_len, "LX import proc name string")
    return data[pos + 1:pos + 1 + name_len].decode("latin1")


@dataclass(frozen=True)
class LxObject:
    index: int
    virtual_size: int
    reloc_base_addr: int
    flags: int
    flag_names: tuple[str, ...]
    page_table_index: int
    page_table_entries: int


@dataclass(frozen=True)
class LxPage:
    index: int
    page_data_offset: int
    data_size: int
    flags: int
    flag_name: str


@dataclass(frozen=True)
class LxEntry:
    ordinal: int
    kind: str  # "entry16" | "callgate286" | "entry32" | "forwarder"
    object_index: int
    offset: int
    flags: int
    name: Optional[str] = None
    name_table: Optional[str] = None
    forward_module: Optional[str] = None
    forward_target: Optional[str] = None


@dataclass(frozen=True)
class LxFixup:
    page: int
    source_type: int
    source_type_name: str
    source_flags: int
    target_flags: int
    target_type: int
    target_type_name: str
    site_count: int
    source_offsets: tuple[int, ...]
    object_or_module_index: int
    module_name: Optional[str] = None
    target_offset_or_ordinal: Optional[int] = None
    import_name: Optional[str] = None
    additive: Optional[int] = None


@dataclass
class LxImage:
    data: bytes
    source: str
    lx_offset: int
    signature: str
    header: dict
    module_name: str
    module_description: str
    objects: list[LxObject]
    pages: list[LxPage]
    entries: list[LxEntry]
    import_modules: list[str]
    fixups: list[LxFixup]
    fixup_bytes_parsed: int
    fixup_bytes_declared: int
    fixup_page_mismatches: int

    @property
    def sha256(self) -> str:
        return hashlib.sha256(self.data).hexdigest()

    @property
    def is_library(self) -> bool:
        return bool(self.header["module_flags"] & 0x8000)

    def import_summary(self) -> list[dict]:
        counts: Counter[tuple[str, str, Optional[int], Optional[str]]] = Counter()
        site_counts: Counter[tuple[str, str, Optional[int], Optional[str]]] = Counter()
        for fx in self.fixups:
            if fx.target_type == 1 and fx.module_name is not None:
                key = (fx.module_name, "ordinal", fx.target_offset_or_ordinal, None)
                counts[key] += 1
                site_counts[key] += fx.site_count
            elif fx.target_type == 2 and fx.module_name is not None:
                key = (fx.module_name, "name", None, fx.import_name)
                counts[key] += 1
                site_counts[key] += fx.site_count
        rows = []
        for key in sorted(counts.keys(), key=lambda k: (k[0].upper(), k[1], k[2] or 0, k[3] or "")):
            mod, kind, ordinal, name = key
            rows.append({
                "module": mod,
                "kind": kind,
                "ordinal": ordinal,
                "name": name,
                "record_count": counts[key],
                "site_count": site_counts[key],
            })
        return rows

    def to_dict(self, include_fixups: bool = False) -> dict:
        fx_types = Counter(fx.target_type_name for fx in self.fixups)
        fx_sites_by_type: Counter[str] = Counter()
        for fx in self.fixups:
            fx_sites_by_type[fx.target_type_name] += fx.site_count
        imports = self.import_summary()
        result = {
            "source": self.source,
            "sha256": self.sha256,
            "format": self.signature,
            "lx_offset": self.lx_offset,
            "module_name": self.module_name,
            "module_description": self.module_description,
            "is_library": self.is_library,
            "header": self.header,
            "import_modules": self.import_modules,
            "counts": {
                "objects": len(self.objects),
                "pages": len(self.pages),
                "entries": len(self.entries),
                "named_entries": sum(1 for e in self.entries if e.name is not None),
                "import_modules": len(self.import_modules),
                "unique_imports": len(imports),
                "fixup_records": len(self.fixups),
                "fixup_sites": sum(fx.site_count for fx in self.fixups),
                "fixup_bytes_parsed": self.fixup_bytes_parsed,
                "fixup_bytes_declared": self.fixup_bytes_declared,
                "fixup_page_mismatches": self.fixup_page_mismatches,
                "fixups_by_type": dict(sorted(fx_types.items())),
                "fixup_sites_by_type": dict(sorted(fx_sites_by_type.items())),
            },
            "objects": [{**obj.__dict__, "flag_names": list(obj.flag_names)} for obj in self.objects],
            "entries": [ent.__dict__ for ent in self.entries],
            "imports": imports,
        }
        if include_fixups:
            result["fixups"] = [
                {**fx.__dict__, "source_offsets": list(fx.source_offsets)}
                for fx in self.fixups
            ]
        return result


def parse_lx(data: bytes, source: str = "<bytes>") -> LxImage:
    if len(data) < 0x40 or data[:2] != b"MZ":
        raise LxError("input is not an MZ/LX executable")
    lx_off = struct.unpack_from("<I", data, 0x3C)[0]
    _bounded(data, lx_off, 0xC4, "LX header")
    sig_bytes = data[lx_off:lx_off + 2]
    if sig_bytes not in (b"LX", b"LE"):
        raise LxError(f"extended header at {lx_off:#x} is not LX/LE: {sig_bytes!r}")
    signature = sig_bytes.decode("ascii")

    def u16(rel: int) -> int:
        return struct.unpack_from("<H", data, lx_off + rel)[0]

    def u32(rel: int) -> int:
        return struct.unpack_from("<I", data, lx_off + rel)[0]

    cpu = u16(0x08)
    os_id = u16(0x0A)
    mflags = u32(0x10)
    mpages = u32(0x14)
    eip_obj, eip = u32(0x18), u32(0x1C)
    esp_obj, esp = u32(0x20), u32(0x24)
    page_size = u32(0x28)
    page_shift = u32(0x2C)
    fixup_size = u32(0x30)
    loader_size = u32(0x38)
    obj_tbl_off = u32(0x40)
    obj_cnt = u32(0x44)
    obj_page_tbl_off = u32(0x48)
    res_name_off = u32(0x58)
    entry_tbl_off = u32(0x5C)
    fixup_page_off = u32(0x68)
    fixup_rec_off = u32(0x6C)
    imp_mod_off = u32(0x70)
    imp_mod_cnt = u32(0x74)
    imp_proc_off = u32(0x78)
    data_pages_off = u32(0x80)
    nres_name_off = u32(0x88)
    nres_name_len = u32(0x8C)

    if obj_cnt > MAX_LX_OBJECTS or mpages > MAX_LX_PAGES or imp_mod_cnt > MAX_LX_IMPORT_MODULES:
        raise LxError("LX header table count exceeds safety limit")

    header = {
        "cpu_id": cpu,
        "cpu": LX_CPU_TYPES.get(cpu, f"CPU_{cpu}"),
        "os_id": os_id,
        "os": LX_OS_TYPES.get(os_id, f"OS_{os_id}"),
        "module_flags": mflags,
        "module_pages": mpages,
        "eip_object": eip_obj,
        "eip": eip,
        "esp_object": esp_obj,
        "esp": esp,
        "page_size": page_size,
        "page_offset_shift": page_shift,
        "fixup_section_size": fixup_size,
        "loader_section_size": loader_size,
        "object_table_offset": obj_tbl_off,
        "object_count": obj_cnt,
        "object_page_table_offset": obj_page_tbl_off,
        "resident_name_table_offset": res_name_off,
        "entry_table_offset": entry_tbl_off,
        "fixup_page_table_offset": fixup_page_off,
        "fixup_record_table_offset": fixup_rec_off,
        "import_module_table_offset": imp_mod_off,
        "import_module_count": imp_mod_cnt,
        "import_proc_table_offset": imp_proc_off,
        "data_pages_offset": data_pages_off,
        "nonresident_name_table_offset": nres_name_off,
        "nonresident_name_table_length": nres_name_len,
    }

    # Object Table (24 bytes per entry)
    objects: list[LxObject] = []
    if obj_cnt > 0:
        _bounded(data, lx_off + obj_tbl_off, obj_cnt * 24, "LX object table")
        for idx in range(1, obj_cnt + 1):
            vsize, rbase, oflags, pt_idx, pt_cnt, _res = struct.unpack_from(
                "<6I", data, lx_off + obj_tbl_off + (idx - 1) * 24,
            )
            objects.append(
                LxObject(idx, vsize, rbase, oflags, tuple(_decode_object_flags(oflags)), pt_idx, pt_cnt)
            )

    # Object Page Table (8 bytes per entry in LX)
    pages: list[LxPage] = []
    if mpages > 0 and signature == "LX":
        _bounded(data, lx_off + obj_page_tbl_off, mpages * 8, "LX object page table")
        for idx in range(1, mpages + 1):
            p_off, p_sz, p_fl = struct.unpack_from("<IHH", data, lx_off + obj_page_tbl_off + (idx - 1) * 8)
            pages.append(
                LxPage(idx, p_off << page_shift, p_sz, p_fl, LX_PAGE_FLAGS.get(p_fl, f"FLAG_{p_fl}"))
            )

    # Resident Name Table
    module_name = ""
    res_names: dict[int, str] = {}
    if res_name_off > 0:
        r_start = lx_off + res_name_off
        r_end = lx_off + entry_tbl_off if entry_tbl_off > res_name_off else len(data)
        for idx, (nm, ordinal) in enumerate(_parse_lx_name_table(data, r_start, min(r_end, len(data)))):
            if idx == 0 and ordinal == 0:
                module_name = nm
            else:
                res_names[ordinal] = nm

    # Non-Resident Name Table (file-absolute)
    module_description = ""
    nres_names: dict[int, str] = {}
    if nres_name_off > 0 and nres_name_len > 0:
        for idx, (nm, ordinal) in enumerate(_parse_lx_name_table(data, nres_name_off, nres_name_off + nres_name_len)):
            if idx == 0 and ordinal == 0:
                module_description = nm
            else:
                nres_names[ordinal] = nm

    # Import Module Table
    import_modules: list[str] = []
    if imp_mod_cnt > 0 and imp_mod_off > 0:
        pos = lx_off + imp_mod_off
        for _ in range(imp_mod_cnt):
            _bounded(data, pos, 1, "LX import module length")
            mlen = data[pos]
            pos += 1
            _bounded(data, pos, mlen, "LX import module name")
            import_modules.append(data[pos:pos + mlen].decode("latin1"))
            pos += mlen

    # Entry Table (LX bundles types 0..4)
    entries: list[LxEntry] = []
    if entry_tbl_off > 0:
        pos = lx_off + entry_tbl_off
        end = lx_off + fixup_page_off if fixup_page_off > entry_tbl_off else len(data)
        _bounded(data, pos, end - pos, "LX entry table")
        ordinal = 1
        while pos < end:
            count = data[pos]
            pos += 1
            if count == 0:
                break
            if pos >= end:
                raise LxError(f"truncated LX entry bundle at {pos:#x}")
            btype = data[pos]
            pos += 1
            if btype == 0:
                ordinal += count
            elif btype in (1, 2, 3, 4):
                if pos + 2 > end:
                    raise LxError(f"truncated LX entry object/reserved word at {pos:#x}")
                obj_idx = struct.unpack_from("<H", data, pos)[0]
                pos += 2
                if btype == 4:
                    obj_idx = 0
                for _ in range(count):
                    nm = res_names.get(ordinal) or nres_names.get(ordinal)
                    src_tbl = "resident" if ordinal in res_names else ("nonresident" if ordinal in nres_names else None)
                    if btype == 1:
                        if pos + 3 > end:
                            raise LxError(f"truncated LX entry16 at {pos:#x}")
                        efl, eoff = struct.unpack_from("<BH", data, pos)
                        pos += 3
                        entries.append(LxEntry(ordinal, "entry16", obj_idx, eoff, efl, nm, src_tbl))
                    elif btype == 2:
                        if pos + 5 > end:
                            raise LxError(f"truncated LX callgate286 at {pos:#x}")
                        efl, eoff, _callgate = struct.unpack_from("<BHH", data, pos)
                        pos += 5
                        entries.append(LxEntry(ordinal, "callgate286", obj_idx, eoff, efl, nm, src_tbl))
                    elif btype == 3:
                        if pos + 5 > end:
                            raise LxError(f"truncated LX entry32 at {pos:#x}")
                        efl, eoff = struct.unpack_from("<BI", data, pos)
                        pos += 5
                        entries.append(LxEntry(ordinal, "entry32", obj_idx, eoff, efl, nm, src_tbl))
                    else:  # btype == 4 (forwarder: 1B flags, 2B mod_ord, 4B offset/ord)
                        if pos + 7 > end:
                            raise LxError(f"truncated LX forwarder at {pos:#x}")
                        efl, fwd_mod_idx, fwd_val = struct.unpack_from("<BHI", data, pos)
                        pos += 7
                        fmod = import_modules[fwd_mod_idx - 1] if 1 <= fwd_mod_idx <= len(import_modules) else f"MODULE_{fwd_mod_idx}"
                        if efl & 0x01:
                            ftgt = f"@{fwd_val}"
                        else:
                            ftgt = _read_lx_proc_name(data, lx_off + imp_proc_off, fwd_val)
                        entries.append(LxEntry(ordinal, "forwarder", 0, fwd_val, efl, nm, src_tbl, fmod, ftgt))
                    ordinal += 1
            else:
                raise LxError(f"unsupported LX entry bundle type {btype:#x} at {pos - 1:#x}")

    # Fixup Page Table + Fixup Record Table
    fixups: list[LxFixup] = []
    fixup_bytes_parsed = 0
    fixup_bytes_declared = 0
    fixup_page_mismatches = 0
    if mpages > 0 and fixup_page_off > 0 and fixup_rec_off > 0:
        fpt_base = lx_off + fixup_page_off
        frt_base = lx_off + fixup_rec_off
        _bounded(data, fpt_base, (mpages + 1) * 4, "LX fixup page table")
        fpt = struct.unpack_from(f"<{mpages + 1}I", data, fpt_base)
        fixup_bytes_declared = fpt[-1]
        _bounded(data, frt_base, fixup_bytes_declared, "LX fixup record table")
        proc_base = lx_off + imp_proc_off

        for p_idx in range(mpages):
            rec_start = fpt[p_idx]
            rec_end = fpt[p_idx + 1]
            if rec_end < rec_start or rec_end > fixup_bytes_declared:
                raise LxError(f"invalid LX fixup page range on page {p_idx + 1}: {rec_start}..{rec_end}")
            pos = frt_base + rec_start
            end = frt_base + rec_end
            while pos < end:
                if len(fixups) >= MAX_LX_FIXUPS:
                    raise LxError("LX fixup record count exceeds safety limit")
                if pos + 2 > end:
                    fixup_page_mismatches += 1
                    break
                src = data[pos]
                flg = data[pos + 1]
                pos += 2
                src_type = src & 0x0F
                src_list = bool(src & 0x20)
                if src_list:
                    if pos + 1 > end:
                        fixup_page_mismatches += 1
                        break
                    scnt = data[pos]
                    pos += 1
                    single_off: Optional[int] = None
                else:
                    if pos + 2 > end:
                        fixup_page_mismatches += 1
                        break
                    scnt = 1
                    single_off = struct.unpack_from("<h", data, pos)[0]
                    pos += 2

                ttype = flg & 0x03
                has_add = bool(flg & 0x04)
                off32 = bool(flg & 0x10)
                add32 = bool(flg & 0x20)
                obj16 = bool(flg & 0x40)
                ord8 = bool(flg & 0x80)

                def _read_u(nbytes: int) -> int:
                    nonlocal pos
                    if pos + nbytes > end:
                        raise LxError(f"truncated LX fixup field on page {p_idx + 1} at {pos:#x}")
                    if nbytes == 1:
                        v = data[pos]
                    elif nbytes == 2:
                        v = struct.unpack_from("<H", data, pos)[0]
                    else:
                        v = struct.unpack_from("<I", data, pos)[0]
                    pos += nbytes
                    return v

                obj_or_mod = _read_u(2 if obj16 else 1)
                mod_nm: Optional[str] = None
                tgt_val: Optional[int] = None
                imp_nm: Optional[str] = None
                add_val: Optional[int] = None

                if ttype == 0:  # INTERNAL
                    if src_type != 2:
                        tgt_val = _read_u(4 if off32 else 2)
                elif ttype == 1:  # IMPORT_ORDINAL
                    mod_nm = import_modules[obj_or_mod - 1] if 1 <= obj_or_mod <= len(import_modules) else f"MODULE_{obj_or_mod}"
                    if ord8:
                        tgt_val = _read_u(1)
                    else:
                        tgt_val = _read_u(4 if off32 else 2)
                    if has_add:
                        add_val = _read_u(4 if add32 else 2)
                elif ttype == 2:  # IMPORT_NAME
                    mod_nm = import_modules[obj_or_mod - 1] if 1 <= obj_or_mod <= len(import_modules) else f"MODULE_{obj_or_mod}"
                    name_off = _read_u(4 if off32 else 2)
                    imp_nm = _read_lx_proc_name(data, proc_base, name_off)
                    tgt_val = name_off
                    if has_add:
                        add_val = _read_u(4 if add32 else 2)
                else:  # ttype == 3: INTERNAL_ENTRY
                    tgt_val = obj_or_mod
                    if has_add:
                        add_val = _read_u(4 if add32 else 2)

                if src_list:
                    if pos + scnt * 2 > end:
                        raise LxError(f"truncated LX fixup source list on page {p_idx + 1}")
                    offsets = struct.unpack_from(f"<{scnt}h", data, pos)
                    pos += scnt * 2
                else:
                    offsets = (single_off if single_off is not None else 0,)

                fixups.append(
                    LxFixup(
                        page=p_idx + 1,
                        source_type=src_type,
                        source_type_name=LX_SOURCE_TYPES.get(src_type, f"SRC_{src_type}"),
                        source_flags=src,
                        target_flags=flg,
                        target_type=ttype,
                        target_type_name=LX_TARGET_TYPES.get(ttype, f"TGT_{ttype}"),
                        site_count=len(offsets),
                        source_offsets=offsets,
                        object_or_module_index=obj_or_mod,
                        module_name=mod_nm,
                        target_offset_or_ordinal=tgt_val,
                        import_name=imp_nm,
                        additive=add_val,
                    )
                )
            if pos != end:
                fixup_page_mismatches += 1
            fixup_bytes_parsed += max(0, pos - (frt_base + rec_start))

    return LxImage(
        data=data,
        source=source,
        lx_offset=lx_off,
        signature=signature,
        header=header,
        module_name=module_name,
        module_description=module_description,
        objects=objects,
        pages=pages,
        entries=entries,
        import_modules=import_modules,
        fixups=fixups,
        fixup_bytes_parsed=fixup_bytes_parsed,
        fixup_bytes_declared=fixup_bytes_declared,
        fixup_page_mismatches=fixup_page_mismatches,
    )


def decompress_iterdata1_page(src: bytes, page_size: int = 4096) -> bytes:
    """Decompress an OS/2 LX ITERATED (page_flags == 1) page (EXEPACK1 RLE format)."""
    if len(src) < 2:
        return b""
    out = bytearray()
    pos = 0
    n = len(src)
    while pos + 4 <= n and len(out) < page_size:
        n_iter, n_bytes = struct.unpack_from("<HH", src, pos)
        pos += 4
        if n_iter == 0 or n_bytes == 0 or pos + n_bytes > n:
            break
        unit = src[pos : pos + n_bytes]
        pos += n_bytes
        for _ in range(n_iter):
            if len(out) >= page_size:
                break
            out.extend(unit)
    return bytes(out[:page_size])


def decompress_exepack2_page(src: bytes, page_size: int = 4096) -> bytes:
    """Decompress an OS/2 Warp LX COMPRESSED / ITERDATA2 (page_flags == 5) EXEPACK2 page."""
    out = bytearray()
    i = 0
    n = len(src)
    while i < n and len(out) < page_size:
        b0 = src[i]
        ctl = b0 & 0x03
        if ctl == 0:
            cnt = b0 >> 2
            i += 1
            if cnt == 0:
                if i >= n:
                    break
                rlen = src[i]
                i += 1
                if rlen == 0 or i >= n:
                    break
                val = src[i]
                i += 1
                out.extend(bytes([val]) * min(rlen, page_size - len(out)))
            else:
                chunk = src[i : min(n, i + cnt)]
                out.extend(chunk[: page_size - len(out)])
                i += cnt
        elif ctl == 1:
            if i + 2 > n:
                break
            w = src[i] | (src[i + 1] << 8)
            i += 2
            lits = (w >> 2) & 0x03
            mlen = ((w >> 4) & 0x07) + 3
            dist = w >> 7
            if lits:
                out.extend(src[i : min(n, i + lits)][: page_size - len(out)])
                i += lits
            if dist <= 0 or dist > len(out):
                break
            for _ in range(mlen):
                if len(out) >= page_size:
                    break
                out.append(out[-dist])
        elif ctl == 2:
            if i + 2 > n:
                break
            w = src[i] | (src[i + 1] << 8)
            i += 2
            mlen = ((w >> 2) & 0x03) + 3
            dist = w >> 4
            if dist <= 0 or dist > len(out):
                break
            for _ in range(mlen):
                if len(out) >= page_size:
                    break
                out.append(out[-dist])
        else:  # ctl == 3
            if i + 3 > n:
                break
            v = src[i] | (src[i + 1] << 8) | (src[i + 2] << 16)
            i += 3
            lits = (v >> 2) & 0x0F
            mlen = (v >> 6) & 0x3F
            dist = v >> 12
            if lits:
                out.extend(src[i : min(n, i + lits)][: page_size - len(out)])
                i += lits
            if dist <= 0 or dist > len(out):
                break
            for _ in range(mlen):
                if len(out) >= page_size:
                    break
                out.append(out[-dist])
    return bytes(out[:page_size])


def reconstruct_lx_object_bytes(data: bytes, lx: LxImage, obj: LxObject) -> bytes:
    """Reconstruct contiguous virtual bytes for *obj*, decoding VALID (0), ITERATED (1),
    ZERO_FILL (3), and OS/2 Warp EXEPACK2 COMPRESSED (5) pages."""
    page_size = int(lx.header.get("page_size", 4096) or 4096)
    data_pages_off = int(lx.header.get("data_pages_offset", 0) or 0)
    buf = bytearray()
    start_idx = obj.page_table_index - 1
    for pi in range(start_idx, min(len(lx.pages), start_idx + obj.page_table_entries)):
        pg = lx.pages[pi]
        chunk = b""
        if pg.data_size > 0 and pg.flags in (0, 1, 5):
            foff = data_pages_off + pg.page_data_offset
            raw_pg = data[foff : min(len(data), foff + pg.data_size)]
            if pg.flags == 0:
                chunk = raw_pg[:page_size]
            elif pg.flags == 1:
                chunk = decompress_iterdata1_page(raw_pg, page_size=page_size)
            elif pg.flags == 5:
                chunk = decompress_exepack2_page(raw_pg, page_size=page_size)
        buf.extend(chunk)
        if len(chunk) < page_size:
            buf.extend(b"\x00" * (page_size - len(chunk)))
    return bytes(buf[: max(obj.virtual_size, len(buf))]) if obj.virtual_size else bytes(buf)


def read_lx(path: str | Path) -> LxImage:
    input_path = Path(path)
    return parse_lx(input_path.read_bytes(), str(input_path))
