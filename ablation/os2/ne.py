"""Bounded OS/2 1.x / Win16 NE (New Executable) parser with per-segment relocation resolution."""
from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
import hashlib
from pathlib import Path
import struct
from typing import Optional

NE_TARGET_OS = {
    0: "UNKNOWN",
    1: "OS2_1X",
    2: "WINDOWS_3X",
    3: "DOS_4X",
    4: "WINDOWS_386",
    5: "BOSS",
}
NE_SOURCE_TYPES = {
    0: "LOBYTE",
    2: "SELECTOR",
    3: "FAR_ADDR32",
    5: "OFFSET16",
    11: "FAR_ADDR48",
    13: "OFFSET32",
}
NE_TARGET_TYPES = {
    0: "INTERNALREF",
    1: "IMPORTORDINAL",
    2: "IMPORTNAME",
    3: "OSFIXUP",
}
NE_OSFIXUP_TYPES = {
    1: "FIARQQ_FJARQQ",
    2: "FISRQQ_FJSRQQ",
    3: "FICRQQ_FJCRQQ",
    4: "FIERQQ",
    5: "FIDRQQ",
    6: "FIWRQQ",
}
MAX_NE_SEGMENTS = 65535
MAX_NE_MODULE_REFS = 65535
MAX_NE_RELOCS = 65535


class NeError(ValueError):
    pass


def _bounded(data: bytes, offset: int, size: int, label: str) -> None:
    if offset < 0 or size < 0 or offset + size > len(data):
        raise NeError(f"{label} outside input: offset={offset:#x}, size={size:#x}")


def _decode_segment_flags(flags: int) -> list[str]:
    names = ["DATA" if (flags & 0x0001) else "CODE"]
    for mask, label in (
        (0x0004, "LOADED"),
        (0x0008, "ITERATED"),
        (0x0010, "MOVABLE"),
        (0x0020, "PURE"),
        (0x0040, "PRELOAD"),
        (0x0080, "READONLY_OR_EXEC"),
        (0x0100, "RELOCINFO"),
        (0x0200, "CONFORMING"),
        (0x1000, "DISCARDABLE"),
        (0x2000, "BIT32"),
        (0x4000, "HUGE"),
    ):
        if flags & mask:
            names.append(label)
    return names


def _parse_pascal_name_table(data: bytes, start: int, end: int) -> list[tuple[str, int]]:
    _bounded(data, start, end - start, "NE name table")
    pos = start
    rows: list[tuple[str, int]] = []
    while pos < end:
        name_len = data[pos]
        pos += 1
        if name_len == 0:
            break
        if pos + name_len + 2 > end:
            raise NeError(f"truncated NE name table entry at {pos:#x}")
        name = data[pos:pos + name_len].decode("latin1")
        pos += name_len
        ordinal = struct.unpack_from("<H", data, pos)[0]
        pos += 2
        rows.append((name, ordinal))
    return rows


def _read_imported_name(data: bytes, table_base: int, rel_offset: int) -> str:
    pos = table_base + rel_offset
    _bounded(data, pos, 1, "imported name length")
    name_len = data[pos]
    _bounded(data, pos + 1, name_len, "imported name string")
    return data[pos + 1:pos + 1 + name_len].decode("latin1")


@dataclass(frozen=True)
class NeSegment:
    index: int
    sector_offset: int
    file_offset: int
    file_size: int
    flags: int
    flag_names: tuple[str, ...]
    min_alloc: int
    reloc_count: int


@dataclass(frozen=True)
class NeExport:
    ordinal: int
    kind: str  # "fixed" | "movable"
    segment: int
    offset: int
    flags: int
    name: Optional[str] = None
    name_table: Optional[str] = None  # "resident" | "nonresident" | None


@dataclass(frozen=True)
class NeRelocation:
    segment: int
    index: int
    source_type: int
    source_type_name: str
    flags: int
    additive: bool
    target_type: int
    target_type_name: str
    source_offset: int
    target_word1: int
    target_word2: int
    module_name: Optional[str] = None
    import_ordinal: Optional[int] = None
    import_name: Optional[str] = None
    internal_segment: Optional[int] = None
    internal_offset: Optional[int] = None
    osfixup_name: Optional[str] = None


@dataclass
class NeImage:
    data: bytes
    source: str
    ne_offset: int
    header: dict
    module_name: str
    module_description: str
    segments: list[NeSegment]
    imported_modules: list[str]
    exports: list[NeExport]
    relocations: list[NeRelocation]

    @property
    def sha256(self) -> str:
        return hashlib.sha256(self.data).hexdigest()

    @property
    def is_library(self) -> bool:
        return bool(self.header["flags"] & 0x8000)

    def import_summary(self) -> list[dict]:
        """Group unique imported (module, ordinal/name) targets with reference counts."""
        counts: Counter[tuple[str, str, Optional[int], Optional[str]]] = Counter()
        for rel in self.relocations:
            if rel.target_type == 1 and rel.module_name is not None:
                counts[(rel.module_name, "ordinal", rel.import_ordinal, None)] += 1
            elif rel.target_type == 2 and rel.module_name is not None:
                counts[(rel.module_name, "name", None, rel.import_name)] += 1
        rows = []
        for (mod, kind, ordinal, name), ref_count in sorted(
            counts.items(),
            key=lambda kv: (kv[0][0].upper(), kv[0][1], kv[0][2] or 0, kv[0][3] or ""),
        ):
            rows.append({
                "module": mod,
                "kind": kind,
                "ordinal": ordinal,
                "name": name,
                "ref_count": ref_count,
            })
        return rows

    def to_dict(self, include_relocations: bool = False) -> dict:
        rel_types = Counter(rel.target_type_name for rel in self.relocations)
        imports = self.import_summary()
        result = {
            "source": self.source,
            "sha256": self.sha256,
            "format": "NE",
            "ne_offset": self.ne_offset,
            "module_name": self.module_name,
            "module_description": self.module_description,
            "is_library": self.is_library,
            "header": self.header,
            "imported_modules": self.imported_modules,
            "counts": {
                "segments": len(self.segments),
                "imported_modules": len(self.imported_modules),
                "exports": len(self.exports),
                "named_exports": sum(1 for e in self.exports if e.name is not None),
                "relocations": len(self.relocations),
                "unique_imports": len(imports),
                "relocations_by_type": dict(sorted(rel_types.items())),
            },
            "segments": [
                {**seg.__dict__, "flag_names": list(seg.flag_names)}
                for seg in self.segments
            ],
            "exports": [exp.__dict__ for exp in self.exports],
            "imports": imports,
        }
        if include_relocations:
            result["relocations"] = [rel.__dict__ for rel in self.relocations]
        return result


def parse_ne(data: bytes, source: str = "<bytes>") -> NeImage:
    if len(data) < 0x40 or data[:2] != b"MZ":
        raise NeError("input is not an MZ/NE executable")
    ne_off = struct.unpack_from("<I", data, 0x3C)[0]
    _bounded(data, ne_off, 64, "NE header")
    if data[ne_off:ne_off + 2] != b"NE":
        raise NeError(f"extended header at {ne_off:#x} is not NE: {data[ne_off:ne_off + 2]!r}")

    linker_ver = data[ne_off + 0x02]
    linker_rev = data[ne_off + 0x03]
    ent_off, ent_len = struct.unpack_from("<HH", data, ne_off + 0x04)
    crc = struct.unpack_from("<I", data, ne_off + 0x08)[0]
    flags, auto_ds, heap_size, stack_size = struct.unpack_from("<4H", data, ne_off + 0x0C)
    ip, cs, sp, ss = struct.unpack_from("<4H", data, ne_off + 0x14)
    (
        seg_cnt, mod_cnt, nr_len, seg_off, res_off, rname_off, mod_off, imp_off,
    ) = struct.unpack_from("<8H", data, ne_off + 0x1C)
    nr_foff = struct.unpack_from("<I", data, ne_off + 0x2C)[0]
    movable_entry_cnt, align_shift, res_seg_cnt = struct.unpack_from("<HHH", data, ne_off + 0x30)
    target_os_id = data[ne_off + 0x36]
    other_flags = data[ne_off + 0x37]
    if align_shift == 0:
        align_shift = 9
    if seg_cnt > MAX_NE_SEGMENTS or mod_cnt > MAX_NE_MODULE_REFS:
        raise NeError("NE header segment or module count exceeds limit")

    header = {
        "linker_version": f"{linker_ver}.{linker_rev}",
        "entry_table_offset": ent_off,
        "entry_table_length": ent_len,
        "crc": crc,
        "flags": flags,
        "auto_data_segment": auto_ds,
        "heap_size": heap_size,
        "stack_size": stack_size,
        "entry_cs": cs,
        "entry_ip": ip,
        "init_ss": ss,
        "init_sp": sp,
        "segment_count": seg_cnt,
        "module_ref_count": mod_cnt,
        "nonresident_names_offset": nr_foff,
        "nonresident_names_length": nr_len,
        "movable_entry_count": movable_entry_cnt,
        "align_shift": align_shift,
        "resource_segment_count": res_seg_cnt,
        "target_os_id": target_os_id,
        "target_os": NE_TARGET_OS.get(target_os_id, f"OS_{target_os_id}"),
        "other_flags": other_flags,
    }

    # Resident name table sits between rname_off and mod_off (or imp_off / ent_off)
    rname_start = ne_off + rname_off
    rname_end = ne_off + mod_off if mod_off > rname_off else len(data)
    resident_rows = _parse_pascal_name_table(data, rname_start, min(rname_end, len(data))) if rname_off else []
    module_name = ""
    res_names_by_ord: dict[int, str] = {}
    for idx, (nm, ordinal) in enumerate(resident_rows):
        if idx == 0 and ordinal == 0:
            module_name = nm
        else:
            res_names_by_ord[ordinal] = nm

    # Non-resident name table (absolute file offset)
    module_description = ""
    nr_names_by_ord: dict[int, str] = {}
    if nr_foff > 0 and nr_len > 0:
        nr_rows = _parse_pascal_name_table(data, nr_foff, nr_foff + nr_len)
        for idx, (nm, ordinal) in enumerate(nr_rows):
            if idx == 0 and ordinal == 0:
                module_description = nm
            else:
                nr_names_by_ord[ordinal] = nm

    # Module reference table & imported names table
    imp_base = ne_off + imp_off
    imported_modules: list[str] = []
    if mod_cnt > 0:
        _bounded(data, ne_off + mod_off, mod_cnt * 2, "NE module reference table")
        for idx in range(mod_cnt):
            name_rel = struct.unpack_from("<H", data, ne_off + mod_off + idx * 2)[0]
            imported_modules.append(_read_imported_name(data, imp_base, name_rel))

    # Entry table (bundles)
    exports: list[NeExport] = []
    if ent_len > 0:
        ent_start = ne_off + ent_off
        ent_end = ent_start + ent_len
        _bounded(data, ent_start, ent_len, "NE entry table")
        pos = ent_start
        ordinal = 1
        while pos < ent_end:
            count = data[pos]
            pos += 1
            if count == 0:
                break
            if pos >= ent_end:
                raise NeError(f"truncated NE entry bundle at {pos:#x}")
            indicator = data[pos]
            pos += 1
            if indicator == 0x00:
                ordinal += count
            elif indicator == 0xFF:
                if pos + count * 6 > ent_end:
                    raise NeError(f"truncated movable NE entry bundle at {pos:#x}")
                for _ in range(count):
                    eflags = data[pos]
                    # bytes pos+1..pos+2 are INT 3Fh (0xCD 0x3F)
                    seg_num = data[pos + 3]
                    seg_offset = struct.unpack_from("<H", data, pos + 4)[0]
                    pos += 6
                    nm = res_names_by_ord.get(ordinal) or nr_names_by_ord.get(ordinal)
                    src_tbl = "resident" if ordinal in res_names_by_ord else ("nonresident" if ordinal in nr_names_by_ord else None)
                    exports.append(NeExport(ordinal, "movable", seg_num, seg_offset, eflags, nm, src_tbl))
                    ordinal += 1
            else:
                if pos + count * 3 > ent_end:
                    raise NeError(f"truncated fixed NE entry bundle at {pos:#x}")
                for _ in range(count):
                    eflags = data[pos]
                    seg_offset = struct.unpack_from("<H", data, pos + 1)[0]
                    pos += 3
                    nm = res_names_by_ord.get(ordinal) or nr_names_by_ord.get(ordinal)
                    src_tbl = "resident" if ordinal in res_names_by_ord else ("nonresident" if ordinal in nr_names_by_ord else None)
                    exports.append(NeExport(ordinal, "fixed", indicator, seg_offset, eflags, nm, src_tbl))
                    ordinal += 1

    # Segment table & per-segment relocations
    segments: list[NeSegment] = []
    relocations: list[NeRelocation] = []
    if seg_cnt > 0:
        _bounded(data, ne_off + seg_off, seg_cnt * 8, "NE segment table")
        for seg_idx in range(1, seg_cnt + 1):
            rec_off = ne_off + seg_off + (seg_idx - 1) * 8
            sec, raw_len, sflags, raw_min = struct.unpack_from("<4H", data, rec_off)
            foff = sec << align_shift
            fsize = 0x10000 if (raw_len == 0 and sec != 0) else raw_len
            min_alloc = 0x10000 if raw_min == 0 else raw_min
            if sec != 0:
                _bounded(data, foff, fsize, f"NE segment {seg_idx} data")

            reloc_count = 0
            if (sflags & 0x0100) and sec != 0:
                rpos = foff + fsize
                _bounded(data, rpos, 2, f"NE segment {seg_idx} relocation count")
                reloc_count = struct.unpack_from("<H", data, rpos)[0]
                if reloc_count > MAX_NE_RELOCS:
                    raise NeError(f"NE segment {seg_idx} relocation count exceeds limit: {reloc_count}")
                _bounded(data, rpos + 2, reloc_count * 8, f"NE segment {seg_idx} relocation table")
                for r_idx in range(reloc_count):
                    src_t, rflags, src_off, w1, w2 = struct.unpack_from("<BBHHH", data, rpos + 2 + r_idx * 8)
                    ttype = rflags & 0x03
                    additive = bool(rflags & 0x04)
                    mod_nm: Optional[str] = None
                    imp_ord: Optional[int] = None
                    imp_nm: Optional[str] = None
                    int_seg: Optional[int] = None
                    int_off: Optional[int] = None
                    osfix_nm: Optional[str] = None
                    if ttype == 0:
                        int_seg = w1 & 0xFF
                        int_off = w2
                    elif ttype == 1:
                        mod_nm = imported_modules[w1 - 1] if 1 <= w1 <= len(imported_modules) else f"MODULE_{w1}"
                        imp_ord = w2
                    elif ttype == 2:
                        mod_nm = imported_modules[w1 - 1] if 1 <= w1 <= len(imported_modules) else f"MODULE_{w1}"
                        imp_nm = _read_imported_name(data, imp_base, w2)
                    elif ttype == 3:
                        osfix_nm = NE_OSFIXUP_TYPES.get(w1, f"OSFIXUP_{w1}")
                    relocations.append(
                        NeRelocation(
                            segment=seg_idx,
                            index=r_idx,
                            source_type=src_t,
                            source_type_name=NE_SOURCE_TYPES.get(src_t, f"SRC_{src_t}"),
                            flags=rflags,
                            additive=additive,
                            target_type=ttype,
                            target_type_name=NE_TARGET_TYPES.get(ttype, f"TGT_{ttype}"),
                            source_offset=src_off,
                            target_word1=w1,
                            target_word2=w2,
                            module_name=mod_nm,
                            import_ordinal=imp_ord,
                            import_name=imp_nm,
                            internal_segment=int_seg,
                            internal_offset=int_off,
                            osfixup_name=osfix_nm,
                        )
                    )

            segments.append(
                NeSegment(
                    index=seg_idx,
                    sector_offset=sec,
                    file_offset=foff,
                    file_size=fsize,
                    flags=sflags,
                    flag_names=tuple(_decode_segment_flags(sflags)),
                    min_alloc=min_alloc,
                    reloc_count=reloc_count,
                )
            )

    return NeImage(
        data=data,
        source=source,
        ne_offset=ne_off,
        header=header,
        module_name=module_name,
        module_description=module_description,
        segments=segments,
        imported_modules=imported_modules,
        exports=exports,
        relocations=relocations,
    )


def read_ne(path: str | Path) -> NeImage:
    input_path = Path(path)
    return parse_ne(input_path.read_bytes(), str(input_path))


def resolve_cross_module_imports(images: list[NeImage]) -> dict:
    """Resolve ordinal imports between NE images present in the same corpus.

    Only uses ground-truth exports parsed from sibling NE images; external OS/2
    runtime ordinals remain explicitly unresolved rather than guessed.
    """
    export_index: dict[str, dict[int, dict]] = {}
    for img in images:
        mod_key = img.module_name.upper()
        if not mod_key:
            continue
        mod_map = export_index.setdefault(mod_key, {})
        for exp in img.exports:
            mod_map.setdefault(
                exp.ordinal,
                {
                    "name": exp.name,
                    "provider_source": img.source,
                    "provider_module": img.module_name,
                    "segment": exp.segment,
                    "offset": exp.offset,
                },
            )

    resolved: list[dict] = []
    unresolved_external = 0
    for img in images:
        for imp in img.import_summary():
            if imp["kind"] != "ordinal" or imp["ordinal"] is None:
                continue
            provider_map = export_index.get(imp["module"].upper())
            if provider_map and imp["ordinal"] in provider_map:
                hit = provider_map[imp["ordinal"]]
                resolved.append({
                    "caller_module": img.module_name,
                    "caller_source": img.source,
                    "callee_module": imp["module"],
                    "ordinal": imp["ordinal"],
                    "resolved_name": hit["name"],
                    "provider_source": hit["provider_source"],
                    "ref_count": imp["ref_count"],
                })
            else:
                unresolved_external += 1

    return {
        "indexed_modules": sorted(export_index.keys()),
        "resolved_cross_module_ordinals": sorted(
            resolved,
            key=lambda r: (r["caller_module"], r["callee_module"], r["ordinal"]),
        ),
        "resolved_count": len(resolved),
        "unresolved_external_ordinal_imports": unresolved_external,
    }
