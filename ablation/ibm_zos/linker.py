"""Pure-stdlib IBM z/OS S/390 OMF multi-CSECT static link-editor.

Links one or more 80-byte S/390 Object Module Format (``OMF``) decks (including
composite multi-CSECT ``++MOD`` elements from SMP/E PTFs) into a single
address-resolved ``LinkedObjectImage`` and ``LoadImage`` (`format="OMF_LINKED"`):
- Doubleword/quadword CSECT layout across ``SD``/``SD_QUAD``/``PC``/``CM`` sections
- Global symbol table resolution across ``SD`` and ``LD`` entry definitions
- Cross-CSECT and intra-CSECT ``A``/``V`` RLD fixup application with exact sign
  handling and preservation of unresolved ``ER``/``WX`` external references
"""
from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Tuple, Union

from .errors import FormatError
from .image import LoadImage, Symbol, TextChunk
from .objdeck import MAX_OMF_IMAGE_SIZE, EsdEntry, ObjectModule, parse_object_decks

MAX_LINKED_IMAGE_SIZE = MAX_OMF_IMAGE_SIZE  # 64 MiB


@dataclass(frozen=True)
class LinkedCsect:
    """One placed control section (CSECT / PC / CM) in the linked image."""

    module_index: int
    esdid: int
    name: str
    kind: str
    orig_address: int
    linked_rva: int
    linked_va: int
    length: int

    def to_dict(self) -> Dict[str, object]:
        return {
            "module_index": self.module_index,
            "esdid": self.esdid,
            "name": self.name,
            "kind": self.kind,
            "orig_address": f"0x{self.orig_address:x}",
            "linked_rva": f"0x{self.linked_rva:x}",
            "linked_va": f"0x{self.linked_va:x}",
            "length": self.length,
        }


@dataclass(frozen=True)
class LinkedRelocationRecord:
    """Result of statically resolving and applying one OMF RLD fixup."""

    module_index: int
    r_esdid: int
    p_esdid: int
    kind: str
    length: int
    negative: bool
    linked_rva: int
    target_name: str
    status: str  # "resolved_local" | "resolved_external" | "unresolved_external" | "skipped_ri" | "skipped_oob"
    original_value: int
    relocated_value: int
    target_va: Optional[int]

    def to_dict(self) -> Dict[str, object]:
        return {
            "module_index": self.module_index,
            "r_esdid": self.r_esdid,
            "p_esdid": self.p_esdid,
            "kind": self.kind,
            "length": self.length,
            "negative": self.negative,
            "linked_rva": f"0x{self.linked_rva:x}",
            "target_name": self.target_name,
            "status": self.status,
            "original_value": f"0x{self.original_value:x}",
            "relocated_value": f"0x{self.relocated_value:x}",
            "target_va": f"0x{self.target_va:x}" if self.target_va is not None else None,
        }


@dataclass
class LinkedObjectImage:
    """Statically linked multi-CSECT S/390 OMF image."""

    source_name: str
    base_address: int
    entry_rva: int
    entry_va: int
    entry_symbol: Optional[str]
    module_count: int
    csects: List[LinkedCsect]
    global_symbols: Dict[str, int]
    unresolved_externals: List[str]
    relocation_records: List[LinkedRelocationRecord]
    text: bytes = field(repr=False)

    @property
    def sha256(self) -> str:
        return hashlib.sha256(self.text).hexdigest()

    def summary(self) -> Dict[str, object]:
        by_status: Dict[str, int] = {}
        for rec in self.relocation_records:
            by_status[rec.status] = by_status.get(rec.status, 0) + 1
        return {
            "module_count": self.module_count,
            "csect_count": len(self.csects),
            "global_symbol_count": len(self.global_symbols),
            "total_relocations": len(self.relocation_records),
            "relocations_by_status": dict(sorted(by_status.items())),
            "unresolved_external_count": len(self.unresolved_externals),
            "linked_text_size": len(self.text),
        }

    def to_load_image(self) -> LoadImage:
        symbols: List[Symbol] = []
        seen_names = set()
        for cs in self.csects:
            symbols.append(
                Symbol(
                    name=cs.name,
                    kind=cs.kind,
                    address=cs.linked_rva,
                    length=cs.length,
                    symbol_id=cs.esdid,
                )
            )
            seen_names.add(cs.name)
        for name, va in sorted(self.global_symbols.items()):
            if name in seen_names:
                continue
            symbols.append(
                Symbol(
                    name=name,
                    kind="LD",
                    address=va - self.base_address,
                    length=None,
                    symbol_id=None,
                )
            )
        return LoadImage(
            source_name=self.source_name,
            source_sha256=self.sha256,
            format="OMF_LINKED",
            text=self.text,
            symbols=symbols,
            chunks=[TextChunk(address=0, file_offset=0, length=len(self.text))],
            entry_rva=self.entry_rva,
            records=[],
            metadata={
                "base_address": self.base_address,
                "entry_va": self.entry_va,
                "entry_symbol": self.entry_symbol,
                "csects": [c.to_dict() for c in self.csects],
                "unresolved_externals": list(self.unresolved_externals),
                "linker_summary": self.summary(),
            },
        )

    def to_dict(self, *, include_relocations: bool = False, limit: int = 100) -> Dict[str, object]:
        out: Dict[str, object] = {
            "source_name": self.source_name,
            "format": "OMF_LINKED",
            "sha256": self.sha256,
            "base_address": f"0x{self.base_address:x}",
            "entry_rva": f"0x{self.entry_rva:x}",
            "entry_va": f"0x{self.entry_va:x}",
            "entry_symbol": self.entry_symbol,
            "summary": self.summary(),
            "csects": [c.to_dict() for c in self.csects],
            "global_symbols": {k: f"0x{v:x}" for k, v in sorted(self.global_symbols.items())},
            "unresolved_externals": list(self.unresolved_externals),
        }
        if include_relocations:
            out["relocations"] = [r.to_dict() for r in self.relocation_records[:limit]]
        return out


def _compute_csect_length(mod: ObjectModule, esd: EsdEntry, sd_count: int) -> int:
    length = esd.length or 0
    if length == 0 and sd_count == 1 and mod.end_record and mod.end_record.length_override:
        length = mod.end_record.length_override
    for chunk, chunk_esdid in zip(mod.txt_chunks, mod.txt_esdids):
        if chunk_esdid == esd.esdid:
            end = (chunk.address - esd.address) + chunk.length
            if end > length:
                length = end
    return max(0, length)


def link_object_modules(
    modules: Sequence[ObjectModule],
    *,
    base_address: int = 0,
    source_name: str = "<linked>",
) -> LinkedObjectImage:
    """Statically link one or more parsed S/390 ``ObjectModule`` decks."""
    if not modules:
        raise FormatError("link_object_modules requires at least one ObjectModule")
    if base_address < 0:
        raise ValueError("base_address must be nonnegative")

    csects: List[LinkedCsect] = []
    csect_by_key: Dict[Tuple[int, int], LinkedCsect] = {}
    cm_by_name: Dict[str, LinkedCsect] = {}
    global_symbols: Dict[str, int] = {}
    cursor = 0

    # Pass 1: Place every SD, SD_QUAD, PC, PC_QUAD, CM, CM_QUAD section
    for m_idx, mod in enumerate(modules):
        defining = [
            e for e in mod.esd_entries if e.esdid is not None and e.kind in ("SD", "SD_QUAD", "PC", "PC_QUAD", "CM", "CM_QUAD")
        ]
        sd_count = sum(1 for e in defining if e.kind in ("SD", "SD_QUAD", "PC", "PC_QUAD"))
        for esd in defining:
            esdid = esd.esdid
            assert esdid is not None
            length = _compute_csect_length(mod, esd, sd_count)
            if esd.kind in ("CM", "CM_QUAD") and esd.name and esd.name in cm_by_name:
                existing = cm_by_name[esd.name]
                csect_by_key[(m_idx, esdid)] = existing
                continue
            align = 16 if esd.kind.endswith("_QUAD") else 8
            cursor = (cursor + align - 1) & ~(align - 1)
            if cursor + length > MAX_LINKED_IMAGE_SIZE:
                raise FormatError(
                    f"linked OMF image exceeds {MAX_LINKED_IMAGE_SIZE} byte safety ceiling"
                )
            cname = esd.name or f"$PRIVATE_{m_idx}_{esdid}"
            placed = LinkedCsect(
                module_index=m_idx,
                esdid=esdid,
                name=cname,
                kind=esd.kind,
                orig_address=esd.address,
                linked_rva=cursor,
                linked_va=base_address + cursor,
                length=length,
            )
            csects.append(placed)
            csect_by_key[(m_idx, esdid)] = placed
            if esd.kind in ("CM", "CM_QUAD") and esd.name:
                cm_by_name[esd.name] = placed
            if esd.name and esd.kind in ("SD", "SD_QUAD", "CM", "CM_QUAD"):
                global_symbols.setdefault(esd.name, placed.linked_va)
            cursor += length

    # Pass 2: Register LD (Label Definition) global symbols relative to owner CSECT
    for m_idx, mod in enumerate(modules):
        for esd in mod.esd_entries:
            if esd.kind != "LD" or not esd.name or esd.owner_esdid is None:
                continue
            owner = csect_by_key.get((m_idx, esd.owner_esdid))
            if owner is None:
                continue
            rel_off = esd.address - owner.orig_address
            if rel_off >= 0:
                global_symbols.setdefault(esd.name, owner.linked_va + rel_off)

    # Pass 3: Materialize unified text buffer from each module's TXT cards
    buf = bytearray(cursor)
    for m_idx, mod in enumerate(modules):
        for chunk, esdid in zip(mod.txt_chunks, mod.txt_esdids):
            placed = csect_by_key.get((m_idx, esdid))
            if placed is None:
                continue
            dst = placed.linked_rva + (chunk.address - placed.orig_address)
            if dst < 0 or dst + chunk.length > len(buf):
                continue
            src_start = chunk.address
            src_end = src_start + chunk.length
            # Read exact TXT bytes from mod.raw_bytes at chunk.file_offset (exact card slice!)
            card_slice = mod.raw_bytes[
                chunk.file_offset - mod.start_card * 80 : chunk.file_offset - mod.start_card * 80 + chunk.length
            ]
            if len(card_slice) == chunk.length:
                buf[dst : dst + chunk.length] = card_slice
            elif 0 <= src_start and src_end <= len(mod.text):
                buf[dst : dst + chunk.length] = mod.text[src_start:src_end]

    # Pass 4: Apply intra-CSECT and cross-CSECT RLD relocations
    rel_records: List[LinkedRelocationRecord] = []
    unresolved_set: List[str] = []

    for m_idx, mod in enumerate(modules):
        esd_by_id = {e.esdid: e for e in mod.esd_entries if e.esdid is not None}
        for rel in mod.relocations:
            p_cs = csect_by_key.get((m_idx, rel.p_esdid))
            if p_cs is None:
                continue
            linked_pos = p_cs.linked_rva + (rel.rva - p_cs.orig_address)
            if rel.length not in (1, 2, 3, 4, 8) or linked_pos < 0 or linked_pos + rel.length > len(buf):
                rel_records.append(
                    LinkedRelocationRecord(
                        module_index=m_idx,
                        r_esdid=rel.r_esdid,
                        p_esdid=rel.p_esdid,
                        kind=rel.kind,
                        length=rel.length,
                        negative=rel.negative,
                        linked_rva=linked_pos,
                        target_name=rel.target_name or "",
                        status="skipped_oob",
                        original_value=0,
                        relocated_value=0,
                        target_va=None,
                    )
                )
                continue

            orig_val = int.from_bytes(buf[linked_pos : linked_pos + rel.length], "big")
            if rel.kind == "RI":
                rel_records.append(
                    LinkedRelocationRecord(
                        module_index=m_idx,
                        r_esdid=rel.r_esdid,
                        p_esdid=rel.p_esdid,
                        kind=rel.kind,
                        length=rel.length,
                        negative=rel.negative,
                        linked_rva=linked_pos,
                        target_name=rel.target_name or "",
                        status="skipped_ri",
                        original_value=orig_val,
                        relocated_value=orig_val,
                        target_va=None,
                    )
                )
                continue

            r_esd = esd_by_id.get(rel.r_esdid)
            r_name = (r_esd.name if r_esd is not None else rel.target_name) or ""
            mask = (1 << (rel.length * 8)) - 1

            r_local = csect_by_key.get((m_idx, rel.r_esdid))
            if r_local is not None:
                delta = r_local.linked_va - r_local.orig_address
                new_val = (orig_val - delta if rel.negative else orig_val + delta) & mask
                buf[linked_pos : linked_pos + rel.length] = new_val.to_bytes(rel.length, "big")
                rel_records.append(
                    LinkedRelocationRecord(
                        module_index=m_idx,
                        r_esdid=rel.r_esdid,
                        p_esdid=rel.p_esdid,
                        kind=rel.kind,
                        length=rel.length,
                        negative=rel.negative,
                        linked_rva=linked_pos,
                        target_name=r_local.name,
                        status="resolved_local",
                        original_value=orig_val,
                        relocated_value=new_val,
                        target_va=r_local.linked_va,
                    )
                )
            elif r_name and r_name in global_symbols:
                target_va = global_symbols[r_name]
                # Preserve AMODE-31 bit if set on a 4-byte V-con/A-con
                amode31 = (orig_val & 0x80000000) if rel.length == 4 else 0
                base_addend = orig_val & 0x7FFFFFFF if (rel.length == 4 and amode31) else orig_val
                new_val = (base_addend - target_va if rel.negative else base_addend + target_va) & mask
                if amode31:
                    new_val |= 0x80000000
                buf[linked_pos : linked_pos + rel.length] = new_val.to_bytes(rel.length, "big")
                rel_records.append(
                    LinkedRelocationRecord(
                        module_index=m_idx,
                        r_esdid=rel.r_esdid,
                        p_esdid=rel.p_esdid,
                        kind=rel.kind,
                        length=rel.length,
                        negative=rel.negative,
                        linked_rva=linked_pos,
                        target_name=r_name,
                        status="resolved_external",
                        original_value=orig_val,
                        relocated_value=new_val,
                        target_va=target_va,
                    )
                )
            else:
                if r_name and r_name not in unresolved_set:
                    unresolved_set.append(r_name)
                rel_records.append(
                    LinkedRelocationRecord(
                        module_index=m_idx,
                        r_esdid=rel.r_esdid,
                        p_esdid=rel.p_esdid,
                        kind=rel.kind,
                        length=rel.length,
                        negative=rel.negative,
                        linked_rva=linked_pos,
                        target_name=r_name,
                        status="unresolved_external",
                        original_value=orig_val,
                        relocated_value=orig_val,
                        target_va=None,
                    )
                )

    # Pass 5: Determine entry point
    entry_rva = 0
    entry_sym: Optional[str] = None
    for m_idx, mod in enumerate(modules):
        end = mod.end_record
        if end is None:
            continue
        if end.entry_symbol and end.entry_symbol in global_symbols:
            entry_sym = end.entry_symbol
            entry_rva = global_symbols[entry_sym] - base_address
            break
        if end.entry_esdid is not None and (m_idx, end.entry_esdid) in csect_by_key:
            cs = csect_by_key[(m_idx, end.entry_esdid)]
            entry_sym = cs.name
            entry_rva = cs.linked_rva + ((end.entry_rva or cs.orig_address) - cs.orig_address)
            break
    if entry_sym is None and csects:
        entry_sym = csects[0].name
        entry_rva = csects[0].linked_rva

    return LinkedObjectImage(
        source_name=source_name,
        base_address=base_address,
        entry_rva=entry_rva,
        entry_va=base_address + entry_rva,
        entry_symbol=entry_sym,
        module_count=len(modules),
        csects=csects,
        global_symbols=global_symbols,
        unresolved_externals=sorted(unresolved_set),
        relocation_records=rel_records,
        text=bytes(buf),
    )


def link_object_decks(
    data: bytes,
    *,
    base_address: int = 0,
    source_name: str = "<memory>",
) -> LinkedObjectImage:
    """Parse and statically link all S/390 OMF object modules in *data*."""
    modules = parse_object_decks(data, source_name=source_name)
    return link_object_modules(modules, base_address=base_address, source_name=source_name)


def link_object_file(path: Union[str, Path], *, base_address: int = 0) -> LinkedObjectImage:
    """Read, parse, and statically link an S/390 OMF deck file."""
    p = Path(path)
    return link_object_decks(p.read_bytes(), base_address=base_address, source_name=str(p))
