"""Pure-stdlib OpenVMS Alpha (EIHD) and OpenVMS VAX (IHD) image analyzer.

Parses OpenVMS Alpha Extended Image Headers (``EIHD`` / ``EIHA`` / ``EIHS`` /
``EIHI`` / ``EISD`` / ``EIAF``) and OpenVMS VAX Image Headers (``IHD`` /
``IHA`` / ``IHS`` / ``IHI`` / ``ISD`` / ``IHF``), RMS-framed Global Symbol
Tables (``GST``: ``EOBJ$C_EGSD`` and ``OBJ$C_GSD``), Debug Symbol Tables
(``DST``: 16-bit Alpha and 8-bit VAX ``MODBEG``/``RTNBEG``/``RTNEND``),
shareable-image import fixups, and static Alpha AXP / DEC VAX disassembly.
No original binary is executed.
"""
from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
import struct
from typing import Optional, Union

from ablation.alpha.decoder import AlphaDecoder, AlphaInstruction

from .backup import vms_time_to_iso
from .vax import VaxDecoder, VaxInstruction, decode_entry_mask

# Alpha EISD flag bits
EISD_M_GBL = 0x0001
EISD_M_CRF = 0x0002
EISD_M_DZRO = 0x0004
EISD_M_WRT = 0x0008
EISD_M_FIXUPVEC = 0x0040
EISD_M_BASED = 0x0400
EISD_M_EXE = 0x0800
EISD_M_VECTOR = 0x1000

# VAX ISD flag bits
ISD_M_GBL = 0x0001
ISD_M_CRF = 0x0002
ISD_M_DZRO = 0x0004
ISD_M_WRT = 0x0008
ISD_M_FIXUPVEC = 0x0400

IMGTYPE_NAMES: dict[int, str] = {
    1: "EXECUTABLE",
    2: "SHAREABLE",
}


class VmsImageError(ValueError):
    """Raised when an OpenVMS Alpha EIHD or VAX IHD image is malformed."""


def is_openvms_eihd(data: Union[bytes, bytearray, memoryview]) -> bool:
    """Return True when ``data`` starts with an OpenVMS Alpha EIHD header."""
    if len(data) < 512:
        return False
    if bytes(data[:4]) in (b"\x7fELF", b"\xff\xff\x74\x80") or bytes(data[:2]) == b"MZ":
        return False
    (
        majorid,
        minorid,
        eihd_size,
        isdoff,
        activoff,
        symdbgoff,
        imgidoff,
    ) = struct.unpack_from("<7I", data, 0)
    if majorid != 3 or minorid > 16:
        return False
    if eihd_size < 0x68 or eihd_size > len(data):
        return False
    if isdoff < 0x68 or isdoff >= len(data):
        return False
    imgtype = struct.unpack_from("<I", data, 0x34)[0]
    if imgtype not in (1, 2):
        return False
    if activoff and (activoff < 0x40 or activoff >= len(data)):
        return False
    if symdbgoff and (symdbgoff < 0x40 or symdbgoff >= len(data)):
        return False
    if imgidoff and (imgidoff < 0x40 or imgidoff >= len(data)):
        return False
    return True


def is_openvms_vax_ihd(data: Union[bytes, bytearray, memoryview]) -> bool:
    """Return True when ``data`` starts with an OpenVMS VAX IHD header."""
    if len(data) < 512:
        return False
    ver = bytes(data[12:16])
    if not (len(ver) == 4 and ver[:2] == b"02" and ver.isdigit()):
        return False
    ihd_size, activoff, symdbgoff, imgidoff = struct.unpack_from("<4H", data, 0)
    if ihd_size < 0x30 or ihd_size > 512:
        return False
    imgtype = data[16]
    if imgtype not in (1, 2):
        return False
    if activoff and activoff >= 512:
        return False
    if symdbgoff and symdbgoff >= 512:
        return False
    if imgidoff and imgidoff >= 512:
        return False
    return True


def is_openvms_image(data: Union[bytes, bytearray, memoryview]) -> bool:
    """Return True when ``data`` is an OpenVMS Alpha EIHD or VAX IHD image."""
    return is_openvms_eihd(data) or is_openvms_vax_ihd(data)


def _read_counted_ascii(buf: bytes, offset: int, max_len: int = 64) -> str:
    if offset < 0 or offset >= len(buf):
        return ""
    n = min(buf[offset], max_len, len(buf) - offset - 1)
    if n <= 0:
        return ""
    return buf[offset + 1 : offset + 1 + n].decode("latin-1", errors="replace").strip()


@dataclass(frozen=True)
class VmsSection:
    """Normalized OpenVMS Alpha EISD or VAX ISD image section descriptor."""

    index: int
    name: str
    vaddr: int
    size: int
    file_offset: int
    file_size: int
    vbn: int
    flags: int
    section_type: int
    is_code: bool
    is_writable: bool
    is_demand_zero: bool
    is_fixup: bool
    is_vector: bool
    is_shareable_ref: bool
    shareable_name: str = ""

    @property
    def end_va(self) -> int:
        return self.vaddr + self.size

    @property
    def has_file_data(self) -> bool:
        return self.vbn > 0 and self.file_size > 0 and not self.is_demand_zero and not self.is_shareable_ref

    def to_dict(self) -> dict:
        return {
            "index": self.index,
            "name": self.name,
            "vaddr": self.vaddr,
            "size": self.size,
            "end_va": self.end_va,
            "file_offset": self.file_offset,
            "file_size": self.file_size,
            "vbn": self.vbn,
            "flags": self.flags,
            "section_type": self.section_type,
            "is_code": self.is_code,
            "is_writable": self.is_writable,
            "is_demand_zero": self.is_demand_zero,
            "is_fixup": self.is_fixup,
            "is_vector": self.is_vector,
            "is_shareable_ref": self.is_shareable_ref,
            "shareable_name": self.shareable_name,
        }


@dataclass(frozen=True)
class VmsSymbol:
    """Universal GST export or DST debug routine/module symbol."""

    name: str
    kind: str  # "gst_procedure" | "gst_data" | "dst_routine" | "entry"
    value_va: int
    code_va: Optional[int] = None
    pd_va: Optional[int] = None
    symvec_offset: Optional[int] = None
    size: int = 0
    entry_mask: Optional[int] = None
    module_name: str = ""
    compiler: str = ""

    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "kind": self.kind,
            "value_va": self.value_va,
            "code_va": self.code_va,
            "pd_va": self.pd_va,
            "symvec_offset": self.symvec_offset,
            "size": self.size,
            "entry_mask": self.entry_mask,
            "module_name": self.module_name,
            "compiler": self.compiler,
        }


@dataclass(frozen=True)
class VmsImportFixup:
    """Imported shareable-image fixup slot from Alpha EIAF or VAX IHF."""

    slot_va: int
    library: str
    symvec_offset: int
    fixup_kind: str  # "linkage_pair" | "qrel" | "lrel" | "g_fixup" | "w_fixup"
    resolved_symbol: Optional[str] = None

    @property
    def label(self) -> str:
        if self.resolved_symbol:
            return f"{self.library}!{self.resolved_symbol}"
        return f"{self.library}+0x{self.symvec_offset:x}"

    def to_dict(self) -> dict:
        return {
            "slot_va": self.slot_va,
            "library": self.library,
            "symvec_offset": self.symvec_offset,
            "fixup_kind": self.fixup_kind,
            "resolved_symbol": self.resolved_symbol,
            "label": self.label,
        }


@dataclass(frozen=True)
class VmsProcedure:
    """Recovered OpenVMS Alpha or VAX procedure descriptor."""

    name: str
    code_va: int
    end_va: int
    pd_va: Optional[int] = None
    entry_mask: Optional[int] = None
    entry_mask_text: Optional[str] = None
    source: str = "entry"  # "gst" | "dst" | "pd" | "entry" | "call_target"

    @property
    def size(self) -> int:
        return max(0, self.end_va - self.code_va)

    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "code_va": self.code_va,
            "end_va": self.end_va,
            "size": self.size,
            "pd_va": self.pd_va,
            "entry_mask": self.entry_mask,
            "entry_mask_text": self.entry_mask_text,
            "source": self.source,
        }


@dataclass(frozen=True)
class VmsCallSite:
    """Resolved or indirect call instruction in an OpenVMS Alpha or VAX image."""

    va: int
    mnemonic: str
    operands: str
    owner_va: Optional[int]
    owner_name: Optional[str]
    target_va: Optional[int]
    indirect_va: Optional[int]
    target_name: Optional[str]
    kind: str  # "direct" | "import" | "indirect"

    def to_dict(self) -> dict:
        return {
            "va": self.va,
            "mnemonic": self.mnemonic,
            "operands": self.operands,
            "owner_va": self.owner_va,
            "owner_name": self.owner_name,
            "target_va": self.target_va,
            "indirect_va": self.indirect_va,
            "target_name": self.target_name,
            "kind": self.kind,
        }


@dataclass(frozen=True)
class OpenVmsImage:
    """Unified parsed OpenVMS Alpha (EIHD) or VAX (IHD) image."""

    path: str
    format_name: str  # "EIHD" | "IHD"
    arch: str  # "alpha" | "vax"
    file_size: int
    image_type: int
    image_type_name: str
    image_name: str
    image_ident: str
    linker_ident: str
    link_time_iso: Optional[str]
    header_size: int
    header_blocks: int
    transfer_addresses: tuple[int, ...]
    entry_code_va: Optional[int]
    entry_pd_va: Optional[int]
    iaf_va: int
    symvec_va: int
    symvec_size: int
    gst_vbn: int
    gst_blocks: int
    dst_vbn: int
    dst_bytes: int
    sections: tuple[VmsSection, ...]
    needed_libraries: tuple[str, ...]
    imports: tuple[VmsImportFixup, ...]
    exports: tuple[VmsSymbol, ...]
    symbols: tuple[VmsSymbol, ...]
    procedures: tuple[VmsProcedure, ...]
    _raw: bytes

    def va_to_offset(self, va: int) -> Optional[int]:
        for sec in self.sections:
            if sec.has_file_data and sec.vaddr <= va < sec.vaddr + sec.file_size:
                return sec.file_offset + (va - sec.vaddr)
        return None

    def read_va(self, va: int, length: int) -> Optional[bytes]:
        off = self.va_to_offset(va)
        if off is None or off + length > len(self._raw):
            return None
        return self._raw[off : off + length]

    def code_sections(self) -> list[VmsSection]:
        return [s for s in self.sections if s.is_code and s.has_file_data]

    def procedure_containing(self, va: int) -> Optional[VmsProcedure]:
        lo = 0
        hi = len(self.procedures) - 1
        best: Optional[VmsProcedure] = None
        while lo <= hi:
            mid = (lo + hi) // 2
            p = self.procedures[mid]
            if p.code_va <= va:
                best = p
                lo = mid + 1
            else:
                hi = mid - 1
        if best is not None and (best.end_va == best.code_va or va < best.end_va):
            return best
        return None

    def disassemble(
        self,
        *,
        start_va: Optional[int] = None,
        end_va: Optional[int] = None,
        max_instructions: int = 200_000,
    ) -> list[Union[AlphaInstruction, VaxInstruction]]:
        """Disassemble code sections (Alpha AXP or DEC VAX)."""
        out: list[Union[AlphaInstruction, VaxInstruction]] = []
        if self.arch == "alpha":
            dec = AlphaDecoder()
            for sec in self.code_sections():
                s_va = max(sec.vaddr, start_va) if start_va is not None else sec.vaddr
                e_va = min(sec.vaddr + sec.file_size, end_va) if end_va is not None else sec.vaddr + sec.file_size
                if s_va >= e_va:
                    continue
                s_va &= ~3
                buf = self._raw[sec.file_offset : sec.file_offset + sec.file_size]
                for off in range(s_va - sec.vaddr, e_va - sec.vaddr, 4):
                    if off + 4 > len(buf) or len(out) >= max_instructions:
                        break
                    word = struct.unpack_from("<I", buf, off)[0]
                    out.append(dec.decode(word, sec.vaddr + off))
                if len(out) >= max_instructions:
                    break
            return out

        if self.arch == "vax" and start_va is None and end_va is None and self.procedures:
            vdec = VaxDecoder()
            for proc in self.procedures:
                if len(out) >= max_instructions:
                    break
                sec = next(
                    (
                        s
                        for s in self.sections
                        if s.is_code and s.has_file_data and s.vaddr <= proc.code_va < s.vaddr + s.file_size
                    ),
                    None,
                )
                if sec is None or proc.end_va <= proc.code_va:
                    continue
                buf = self._raw[sec.file_offset : sec.file_offset + sec.file_size]
                s_off = proc.code_va - sec.vaddr
                e_off = min(len(buf), proc.end_va - sec.vaddr)
                masks = {s_off} if proc.entry_mask is not None else set()
                out.extend(
                    vdec.decode_range(
                        buf,
                        sec.vaddr,
                        start_offset=s_off,
                        end_offset=e_off,
                        entry_mask_offsets=masks,
                        max_instructions=max_instructions - len(out),
                    )
                )
            return out

        vdec = VaxDecoder()
        proc_starts = {p.code_va for p in self.procedures if p.entry_mask is not None}
        for sec in self.code_sections():
            s_va = max(sec.vaddr, start_va) if start_va is not None else sec.vaddr
            e_va = min(sec.vaddr + sec.file_size, end_va) if end_va is not None else sec.vaddr + sec.file_size
            if s_va >= e_va:
                continue
            buf = self._raw[sec.file_offset : sec.file_offset + sec.file_size]
            mask_offs = {va - sec.vaddr for va in proc_starts if sec.vaddr <= va < sec.vaddr + sec.file_size}
            rem = max_instructions - len(out)
            if rem <= 0:
                break
            out.extend(
                vdec.decode_range(
                    buf,
                    sec.vaddr,
                    start_offset=s_va - sec.vaddr,
                    end_offset=e_va - sec.vaddr,
                    entry_mask_offsets=mask_offs,
                    max_instructions=rem,
                )
            )
        return out

    def call_sites(self, *, max_instructions: int = 200_000) -> list[VmsCallSite]:
        """Recover direct and shareable-image indirect call sites."""
        proc_by_va = {p.code_va: p.name for p in self.procedures}
        imp_by_slot = {imp.slot_va: imp.label for imp in self.imports}
        # On Alpha, linkage pairs hold [code_entry_at_+0, pd_at_+8]
        for imp in self.imports:
            if imp.fixup_kind == "linkage_pair":
                imp_by_slot.setdefault(imp.slot_va + 8, imp.label)

        # Also index local Alpha Linkage Section Procedure Descriptors
        pd_to_proc: dict[int, tuple[int, str]] = {}
        for p in self.procedures:
            if p.pd_va is not None:
                pd_to_proc[p.pd_va] = (p.code_va, p.name)

        insns = self.disassemble(max_instructions=max_instructions)
        calls: list[VmsCallSite] = []

        if self.arch == "alpha":
            proc_pd_by_va = {p.code_va: p.pd_va for p in self.procedures if p.pd_va is not None}
            # Track linkage pointer r27 (pv = owner.pd_va on OpenVMS Alpha entry) and register copies
            reg_addr: dict[int, int] = {}
            for ins in insns:
                assert isinstance(ins, AlphaInstruction)
                if ins.va in proc_by_va:
                    reg_addr.clear()
                    pd_seed = proc_pd_by_va.get(ins.va)
                    if pd_seed is not None:
                        reg_addr[27] = pd_seed
                if ins.mnemonic == "bis" and ins.rc is not None:
                    if ins.ra == 31 and ins.rb is not None:
                        if ins.rb == 31:
                            reg_addr[ins.rc] = 0
                        elif ins.rb in reg_addr:
                            reg_addr[ins.rc] = reg_addr[ins.rb]
                    elif ins.rb == 31 and ins.ra is not None and ins.ra in reg_addr:
                        reg_addr[ins.rc] = reg_addr[ins.ra]
                    elif ins.ra is not None and ins.rb == ins.ra and ins.ra in reg_addr:
                        reg_addr[ins.rc] = reg_addr[ins.ra]
                elif ins.mnemonic == "mov" and ins.ra is not None and ins.rc is not None:
                    if ins.ra == 31:
                        reg_addr[ins.rc] = 0
                    elif ins.ra in reg_addr:
                        reg_addr[ins.rc] = reg_addr[ins.ra]
                elif ins.mnemonic == "ldah" and ins.ra is not None and ins.rb is not None and ins.imm is not None:
                    base = 0 if ins.rb == 31 else reg_addr.get(ins.rb)
                    if base is not None:
                        reg_addr[ins.ra] = (base + (ins.imm << 16)) & 0xFFFFFFFFFFFFFFFF
                elif ins.mnemonic == "lda" and ins.ra is not None and ins.rb is not None and ins.imm is not None:
                    base = 0 if ins.rb == 31 else reg_addr.get(ins.rb)
                    if base is not None:
                        reg_addr[ins.ra] = (base + ins.imm) & 0xFFFFFFFFFFFFFFFF
                elif ins.mnemonic == "ldq" and ins.ra is not None and ins.rb is not None and ins.imm is not None:
                    base = reg_addr.get(ins.rb)
                    if base is not None:
                        reg_addr[ins.ra] = (base + ins.imm) & 0xFFFFFFFFFFFFFFFF
                elif ins.is_call:
                    owner = self.procedure_containing(ins.va)
                    o_va = owner.code_va if owner else None
                    o_name = owner.name if owner else None
                    if ins.is_direct_call and ins.target_va is not None:
                        tname = proc_by_va.get(ins.target_va) or f"sub_{ins.target_va:08x}"
                        calls.append(
                            VmsCallSite(
                                va=ins.va,
                                mnemonic=ins.mnemonic,
                                operands=ins.operands,
                                owner_va=o_va,
                                owner_name=o_name,
                                target_va=ins.target_va,
                                indirect_va=None,
                                target_name=tname,
                                kind="direct",
                            )
                        )
                    else:
                        slot = reg_addr.get(ins.rb) if ins.rb is not None else None
                        tname = None
                        tva = None
                        ckind = "indirect"
                        if slot is not None:
                            if slot in imp_by_slot:
                                tname = imp_by_slot[slot]
                                ckind = "import"
                            elif slot in pd_to_proc:
                                tva, tname = pd_to_proc[slot]
                                ckind = "direct"
                        calls.append(
                            VmsCallSite(
                                va=ins.va,
                                mnemonic=ins.mnemonic,
                                operands=ins.operands,
                                owner_va=o_va,
                                owner_name=o_name,
                                target_va=tva,
                                indirect_va=slot,
                                target_name=tname,
                                kind=ckind,
                            )
                        )
                    reg_addr.pop(0, None)
            return calls

        reg_import: dict[int, tuple[int, str]] = {}
        for ins in insns:
            assert isinstance(ins, VaxInstruction)
            if ins.va in proc_by_va:
                reg_import.clear()
            if ins.mnemonic in ("movab", "moval", "movl") and len(ins.operand_list) == 2:
                src_op, dst_op = ins.operand_list
                if dst_op.mode == 5 and dst_op.reg is not None:
                    if src_op.indirect_va is not None and src_op.indirect_va in imp_by_slot:
                        reg_import[dst_op.reg] = (src_op.indirect_va, imp_by_slot[src_op.indirect_va])
                    else:
                        reg_import.pop(dst_op.reg, None)
            if not ins.is_call:
                continue
            owner = self.procedure_containing(ins.va)
            o_va = owner.code_va if owner else None
            o_name = owner.name if owner else None
            dest_op = ins.operand_list[-1] if ins.operand_list else None
            if ins.is_direct_call and ins.target_va is not None:
                tname = proc_by_va.get(ins.target_va) or f"sub_{ins.target_va:08x}"
                calls.append(
                    VmsCallSite(
                        va=ins.va,
                        mnemonic=ins.mnemonic,
                        operands=ins.operands,
                        owner_va=o_va,
                        owner_name=o_name,
                        target_va=ins.target_va,
                        indirect_va=None,
                        target_name=tname,
                        kind="direct",
                    )
                )
            elif ins.indirect_va is not None and ins.indirect_va in imp_by_slot:
                calls.append(
                    VmsCallSite(
                        va=ins.va,
                        mnemonic=ins.mnemonic,
                        operands=ins.operands,
                        owner_va=o_va,
                        owner_name=o_name,
                        target_va=None,
                        indirect_va=ins.indirect_va,
                        target_name=imp_by_slot[ins.indirect_va],
                        kind="import",
                    )
                )
            elif dest_op is not None and dest_op.mode == 6 and dest_op.reg in reg_import:
                slot_va, imp_label = reg_import[dest_op.reg]
                calls.append(
                    VmsCallSite(
                        va=ins.va,
                        mnemonic=ins.mnemonic,
                        operands=ins.operands,
                        owner_va=o_va,
                        owner_name=o_name,
                        target_va=None,
                        indirect_va=slot_va,
                        target_name=imp_label,
                        kind="import",
                    )
                )
            else:
                calls.append(
                    VmsCallSite(
                        va=ins.va,
                        mnemonic=ins.mnemonic,
                        operands=ins.operands,
                        owner_va=o_va,
                        owner_name=o_name,
                        target_va=ins.target_va,
                        indirect_va=ins.indirect_va,
                        target_name=None,
                        kind="indirect",
                    )
                )
        return calls

    def to_dict(self) -> dict:
        return {
            "path": self.path,
            "format_name": self.format_name,
            "arch": self.arch,
            "file_size": self.file_size,
            "image_type": self.image_type,
            "image_type_name": self.image_type_name,
            "image_name": self.image_name,
            "image_ident": self.image_ident,
            "linker_ident": self.linker_ident,
            "link_time_iso": self.link_time_iso,
            "header_size": self.header_size,
            "header_blocks": self.header_blocks,
            "transfer_addresses": list(self.transfer_addresses),
            "entry_code_va": self.entry_code_va,
            "entry_pd_va": self.entry_pd_va,
            "iaf_va": self.iaf_va,
            "symvec_va": self.symvec_va,
            "symvec_size": self.symvec_size,
            "gst_vbn": self.gst_vbn,
            "gst_blocks": self.gst_blocks,
            "dst_vbn": self.dst_vbn,
            "dst_bytes": self.dst_bytes,
            "section_count": len(self.sections),
            "needed_libraries": list(self.needed_libraries),
            "import_count": len(self.imports),
            "export_count": len(self.exports),
            "symbol_count": len(self.symbols),
            "procedure_count": len(self.procedures),
        }


def _parse_alpha_gst(buf: bytes, gst_vbn: int, gst_blocks: int) -> list[VmsSymbol]:
    if gst_vbn <= 0 or gst_blocks <= 0:
        return []
    start = (gst_vbn - 1) * 512
    end = min(len(buf), start + gst_blocks * 512)
    if start >= end:
        return []

    out: list[VmsSymbol] = []
    pos = start
    while pos + 4 <= end:
        rms_len = struct.unpack_from("<H", buf, pos)[0]
        if rms_len == 0 or rms_len == 0xFFFF or pos + 2 + rms_len > end:
            break
        rec = buf[pos + 2 : pos + 2 + rms_len]
        if len(rec) >= 8:
            rtype = struct.unpack_from("<H", rec, 0)[0]
            if rtype == 10:  # EOBJ$C_EGSD
                sp = 8
                while sp + 4 <= len(rec):
                    styp, ssiz = struct.unpack_from("<HH", rec, sp)
                    if ssiz < 4 or sp + ssiz > len(rec):
                        break
                    srec = rec[sp : sp + ssiz]
                    # EGSD$C_SYM (1) / EGSD$C_SYMG (8) universal symbol definitions
                    if styp in (1, 8) and len(srec) >= 37:
                        flags = struct.unpack_from("<H", srec, 6)[0]
                        is_def = bool(flags & 0x0002)
                        is_norm_proc = bool(flags & 0x0040)
                        val_q = struct.unpack_from("<Q", srec, 8)[0]
                        code_q = struct.unpack_from("<Q", srec, 16)[0]
                        pd_q = struct.unpack_from("<Q", srec, 24)[0]
                        nlen = srec[36]
                        if is_def and 0 < nlen <= len(srec) - 37:
                            sname = srec[37 : 37 + nlen].decode("latin-1", errors="replace").strip()
                            if sname:
                                out.append(
                                    VmsSymbol(
                                        name=sname,
                                        kind="gst_procedure" if is_norm_proc else "gst_data",
                                        value_va=code_q if is_norm_proc and code_q else val_q,
                                        code_va=code_q if is_norm_proc else None,
                                        pd_va=pd_q if is_norm_proc else None,
                                        symvec_offset=val_q,
                                    )
                                )
                    sp += ssiz
        pos += 2 + rms_len + (rms_len & 1)
    return out


def _parse_alpha_dst(buf: bytes, dst_vbn: int, dst_bytes: int) -> list[VmsSymbol]:
    if dst_vbn <= 0 or dst_bytes <= 0:
        return []
    start = (dst_vbn - 1) * 512
    end = min(len(buf), start + dst_bytes)
    if start >= end:
        return []

    out: list[VmsSymbol] = []
    cur_mod = ""
    cur_comp = ""
    pending_idx: Optional[int] = None
    pos = start
    while pos + 4 <= end:
        len_m1, rtype = struct.unpack_from("<HH", buf, pos)
        rlen = len_m1 + 1
        if len_m1 == 0 or pos + rlen > end:
            break
        rec = buf[pos : pos + rlen]
        if rtype == 0x00BC and len(rec) >= 15:  # DST$K_MODBEG
            mlen = rec[14]
            if 15 + mlen <= len(rec):
                cur_mod = rec[15 : 15 + mlen].decode("latin-1", errors="replace").strip()
                c_off = 15 + mlen
                if c_off < len(rec):
                    clen = rec[c_off]
                    if c_off + 1 + clen <= len(rec):
                        cur_comp = rec[c_off + 1 : c_off + 1 + clen].decode("latin-1", errors="replace").strip()
        elif rtype == 0x00BE and len(rec) >= 15:  # DST$K_RTNBEG
            code_va, pd_va = struct.unpack_from("<II", rec, 5)
            nlen = rec[13]
            if 0 < nlen <= len(rec) - 14:
                rname = rec[14 : 14 + nlen].decode("latin-1", errors="replace").strip()
                if rname:
                    pending_idx = len(out)
                    out.append(
                        VmsSymbol(
                            name=rname,
                            kind="dst_routine",
                            value_va=code_va,
                            code_va=code_va,
                            pd_va=pd_va,
                            module_name=cur_mod,
                            compiler=cur_comp,
                        )
                    )
        elif rtype == 0x00BF and len(rec) >= 9 and pending_idx is not None:  # DST$K_RTNEND
            rsize = struct.unpack_from("<I", rec, 5)[0]
            prev = out[pending_idx]
            out[pending_idx] = VmsSymbol(
                name=prev.name,
                kind=prev.kind,
                value_va=prev.value_va,
                code_va=prev.code_va,
                pd_va=prev.pd_va,
                size=rsize,
                module_name=prev.module_name,
                compiler=prev.compiler,
            )
            pending_idx = None
        pos += rlen
    return out


def _parse_alpha_eiaf(
    buf: bytes,
    eiaf_sec: Optional[VmsSection],
    link_sec: Optional[VmsSection],
    link_base_va: int,
    fallback_libs: tuple[str, ...],
) -> list[VmsImportFixup]:
    if eiaf_sec is None or not eiaf_sec.has_file_data:
        return []
    raw = buf[eiaf_sec.file_offset : eiaf_sec.file_offset + eiaf_sec.file_size]
    if len(raw) < 0x48:
        return []

    fixuplnk = struct.unpack_from("<I", raw, 0x28)[0]
    qrelfixoff, lpfixoff, dotadroff, shlstoff, shrimgcnt = struct.unpack_from("<5I", raw, 0x30)

    shl_names: list[str] = []
    if shlstoff and shrimgcnt and shlstoff + shrimgcnt * 64 <= len(raw):
        for i in range(shrimgcnt):
            e_off = shlstoff + i * 64
            shl_names.append(_read_counted_ascii(raw, e_off + 0x18, 39) or f"SHR_{i}")
    else:
        shl_names = list(fallback_libs)

    def lib_at(idx: int) -> str:
        if 0 <= idx < len(shl_names) and shl_names[idx]:
            return shl_names[idx]
        return f"SHR_{idx}"

    imports: list[VmsImportFixup] = []
    seen_slots: set[int] = set()
    if 0x40 <= fixuplnk < len(raw):
        limit = qrelfixoff if fixuplnk < qrelfixoff <= len(raw) else len(raw)
        pos = fixuplnk
        while pos + 8 <= limit:
            cnt, shl_idx = struct.unpack_from("<II", raw, pos)
            pos += 8
            if cnt == 0:
                break
            if pos + cnt * 8 > limit:
                break
            lname = lib_at(shl_idx)
            for _ in range(cnt):
                link_off, symvec_off = struct.unpack_from("<II", raw, pos)
                pos += 8
                slot_va = link_base_va + link_off
                seen_slots.add(slot_va)
                imports.append(
                    VmsImportFixup(
                        slot_va=slot_va,
                        library=lname,
                        symvec_offset=symvec_off,
                        fixup_kind="linkage_pair",
                    )
                )

    # OpenVMS Alpha Linkage Pair Fixups (eiaf$l_lpfixoff at +0x34): list of 32-bit
    # offsets in $LINK$ whose pre-activation 64-bit word holds symvec_offset.
    if 0x40 <= lpfixoff < len(raw):
        bounds = [x for x in (dotadroff, shlstoff, len(raw)) if x > lpfixoff]
        limit = min(bounds) if bounds else len(raw)
        pos = lpfixoff
        while pos + 8 <= limit:
            cnt, shl_idx = struct.unpack_from("<II", raw, pos)
            pos += 8
            if cnt == 0:
                break
            if pos + cnt * 4 > limit:
                break
            lname = lib_at(shl_idx)
            for _ in range(cnt):
                link_off = struct.unpack_from("<I", raw, pos)[0]
                pos += 4
                slot_va = link_base_va + link_off
                if slot_va in seen_slots:
                    continue
                symvec_off = 0
                if link_sec is not None and link_sec.has_file_data and link_off + 8 <= link_sec.file_size:
                    symvec_off = struct.unpack_from("<Q", buf, link_sec.file_offset + link_off)[0]
                seen_slots.add(slot_va)
                imports.append(
                    VmsImportFixup(
                        slot_va=slot_va,
                        library=lname,
                        symvec_offset=symvec_off,
                        fixup_kind="linkage_pair",
                    )
                )
    return imports


def _scan_alpha_pds(
    buf: bytes,
    sections: tuple[VmsSection, ...],
) -> list[tuple[int, int]]:
    """Scan non-code writable/linkage sections for valid OpenVMS Alpha PDs."""
    code_ranges = [(s.vaddr, s.vaddr + s.file_size) for s in sections if s.is_code and s.has_file_data]
    if not code_ranges:
        return []

    def in_code(va: int) -> bool:
        return (va & 3) == 0 and any(lo <= va < hi for lo, hi in code_ranges)

    found: list[tuple[int, int]] = []
    seen_code: set[int] = set()
    for sec in sections:
        if sec.is_code or sec.is_fixup or not sec.has_file_data:
            continue
        sbuf = buf[sec.file_offset : sec.file_offset + sec.file_size]
        for off in range(0, len(sbuf) - 16, 8):
            flags = struct.unpack_from("<H", sbuf, off)[0]
            kind = flags & 0x0F
            # Valid OpenVMS Alpha PD kinds: 8=stack, 9=register, 10=null
            if kind not in (8, 9, 10):
                continue
            entry_lo, entry_hi = struct.unpack_from("<II", sbuf, off + 8)
            if entry_hi == 0 and in_code(entry_lo) and entry_lo not in seen_code:
                seen_code.add(entry_lo)
                found.append((sec.vaddr + off, entry_lo))
    return found


def _parse_alpha_eihd(data: bytes, path: str) -> OpenVmsImage:
    (
        _,
        _,
        eihd_size,
        isdoff,
        activoff,
        symdbgoff,
        imgidoff,
        _,
    ) = struct.unpack_from("<8I", data, 0)
    iaf_lo, iaf_hi, symv_lo, symv_hi, _, imgtype = struct.unpack_from("<6I", data, 0x20)
    iaf_va = (iaf_hi << 32) | iaf_lo
    symvec_va = (symv_hi << 32) | symv_lo
    hdr_blocks = struct.unpack_from("<I", data, 0x4C)[0]
    if hdr_blocks == 0 or hdr_blocks > 256:
        hdr_blocks = (max(eihd_size, 512) + 511) // 512
    symvec_size = struct.unpack_from("<I", data, 0x58)[0] if eihd_size >= 0x60 else 0

    tfr_addrs: list[int] = []
    if activoff and activoff + 24 <= len(data):
        for off in (8, 16, 24):
            if activoff + off + 8 <= len(data):
                tva = struct.unpack_from("<Q", data, activoff + off)[0]
                if tva:
                    tfr_addrs.append(tva)

    dst_vbn = 0
    dst_bytes = 0
    gst_vbn = 0
    gst_blocks = 0
    if symdbgoff and symdbgoff + 24 <= len(data):
        dst_vbn, dst_bytes, gst_vbn, gst_blocks = struct.unpack_from("<4I", data, symdbgoff + 8)

    img_name = ""
    img_ident = ""
    linker_ident = ""
    link_time_iso: Optional[str] = None
    if imgidoff and imgidoff + 0x50 <= len(data):
        ticks = struct.unpack_from("<Q", data, imgidoff + 8)[0]
        link_time_iso = vms_time_to_iso(ticks)
        img_name = _read_counted_ascii(data, imgidoff + 0x10, 39)
        img_ident = _read_counted_ascii(data, imgidoff + 0x38, 15)
        linker_ident = _read_counted_ascii(data, imgidoff + 0x48, 15)

    sections: list[VmsSection] = []
    libs: list[str] = []
    pos = isdoff
    hdr_limit = min(len(data), max(hdr_blocks * 512, eihd_size))
    code_idx = 0
    data_idx = 0
    while pos + 36 <= hdr_limit:
        m1, _, eisd_size = struct.unpack_from("<3I", data, pos)
        if eisd_size == 0:
            break
        if m1 == 0xFFFFFFFF:
            next_blk = ((pos // 512) + 1) * 512
            if next_blk <= pos:
                break
            pos = next_blk
            continue
        if eisd_size < 36 or pos + eisd_size > hdr_limit:
            break
        sec_size, v_lo, v_hi, flags, vbn = struct.unpack_from("<5I", data, pos + 12)
        vaddr = (v_hi << 32) | v_lo
        sectype = data[pos + 34]
        is_shr = bool(flags & EISD_M_GBL)
        shr_name = ""
        if is_shr and eisd_size > 40:
            shr_name = _read_counted_ascii(data, pos + 40, 39)
            if shr_name and shr_name not in libs:
                libs.append(shr_name)

        is_code = bool(flags & EISD_M_EXE) and not is_shr
        is_wrt = bool(flags & EISD_M_WRT)
        is_dzro = bool(flags & EISD_M_DZRO)
        is_fix = bool(flags & EISD_M_FIXUPVEC) or (iaf_va != 0 and vaddr == iaf_va)
        is_vec = bool(flags & EISD_M_VECTOR)

        if is_shr:
            sname = f"SHR:{shr_name or len(sections)}"
        elif is_fix:
            sname = "$FIXUP$"
        elif is_code:
            sname = "$CODE$" if code_idx == 0 else f"$CODE_{code_idx}$"
            code_idx += 1
        elif is_vec:
            sname = "$LINK$"
        elif is_dzro:
            sname = f"$BSS_{data_idx}$"
            data_idx += 1
        elif is_wrt:
            sname = f"$DATA_{data_idx}$"
            data_idx += 1
        else:
            sname = f"$RODATA_{data_idx}$"
            data_idx += 1

        foff = (vbn - 1) * 512 if vbn > 0 else 0
        avail = max(0, min(sec_size, len(data) - foff)) if vbn > 0 and foff < len(data) else 0
        sections.append(
            VmsSection(
                index=len(sections),
                name=sname,
                vaddr=vaddr,
                size=sec_size,
                file_offset=foff,
                file_size=avail,
                vbn=vbn,
                flags=flags,
                section_type=sectype,
                is_code=is_code,
                is_writable=is_wrt,
                is_demand_zero=is_dzro,
                is_fixup=is_fix,
                is_vector=is_vec,
                is_shareable_ref=is_shr,
                shareable_name=shr_name,
            )
        )
        pos += eisd_size

    sec_tuple = tuple(sections)

    def read_va_local(va: int, n: int) -> Optional[bytes]:
        for s in sec_tuple:
            if s.has_file_data and s.vaddr <= va < s.vaddr + s.file_size:
                off = s.file_offset + (va - s.vaddr)
                if off + n <= len(data):
                    return data[off : off + n]
        return None

    entry_pd_va: Optional[int] = tfr_addrs[0] if tfr_addrs else None
    entry_code_va: Optional[int] = None
    if entry_pd_va is not None:
        pd_bytes = read_va_local(entry_pd_va, 16)
        if pd_bytes is not None:
            cand = struct.unpack_from("<Q", pd_bytes, 8)[0]
            if any(s.is_code and s.vaddr <= cand < s.end_va for s in sec_tuple):
                entry_code_va = cand
        if entry_code_va is None and any(s.is_code and s.vaddr <= entry_pd_va < s.end_va for s in sec_tuple):
            entry_code_va = entry_pd_va

    gst_syms = _parse_alpha_gst(data, gst_vbn, gst_blocks)
    dst_syms = _parse_alpha_dst(data, dst_vbn, dst_bytes)
    all_syms: list[VmsSymbol] = list(gst_syms) + list(dst_syms)
    if entry_code_va is not None and not any(s.code_va == entry_code_va for s in all_syms):
        all_syms.append(
            VmsSymbol(
                name="_start",
                kind="entry",
                value_va=entry_code_va,
                code_va=entry_code_va,
                pd_va=entry_pd_va,
            )
        )

    eiaf_sec = next((s for s in sec_tuple if s.is_fixup and s.has_file_data), None)
    link_sec = next(
        (s for s in sec_tuple if not s.is_code and not s.is_fixup and s.has_file_data and s.is_writable),
        None,
    )
    link_base = link_sec.vaddr if link_sec is not None else 0x10000
    imports = _parse_alpha_eiaf(data, eiaf_sec, link_sec, link_base, tuple(libs))

    # Build deduplicated procedure table sorted by code_va
    proc_map: dict[int, tuple[str, Optional[int], int, str]] = {}
    for sym in gst_syms:
        if sym.code_va:
            proc_map[sym.code_va] = (sym.name, sym.pd_va, sym.size, "gst")
    for sym in dst_syms:
        if sym.code_va and sym.code_va not in proc_map:
            proc_map[sym.code_va] = (sym.name, sym.pd_va, sym.size, "dst")
    if entry_code_va is not None and entry_code_va not in proc_map:
        proc_map[entry_code_va] = ("_start", entry_pd_va, 0, "entry")
    for pd_va, c_va in _scan_alpha_pds(data, sec_tuple):
        if c_va not in proc_map:
            proc_map[c_va] = (f"sub_{c_va:08x}", pd_va, 0, "pd")

    # Also add direct Alpha BSR call targets inside code sections
    dec = AlphaDecoder()
    for csec in sec_tuple:
        if not (csec.is_code and csec.has_file_data):
            continue
        cbuf = data[csec.file_offset : csec.file_offset + csec.file_size]
        for off in range(0, len(cbuf) - 3, 4):
            ins = dec.decode(struct.unpack_from("<I", cbuf, off)[0], csec.vaddr + off)
            if ins.is_direct_call and ins.target_va is not None:
                if csec.vaddr <= ins.target_va < csec.vaddr + csec.file_size and ins.target_va not in proc_map:
                    proc_map[ins.target_va] = (f"sub_{ins.target_va:08x}", None, 0, "call_target")

    sorted_vas = sorted(proc_map)
    procedures: list[VmsProcedure] = []
    for idx, c_va in enumerate(sorted_vas):
        pname, pd_va, explicit_sz, src = proc_map[c_va]
        csec = next((s for s in sec_tuple if s.is_code and s.vaddr <= c_va < s.end_va), None)
        sec_end = (csec.vaddr + csec.file_size) if csec else c_va
        next_va = sorted_vas[idx + 1] if idx + 1 < len(sorted_vas) else sec_end
        if explicit_sz > 0:
            end_va = min(c_va + explicit_sz, next_va, sec_end)
        else:
            end_va = min(next_va, sec_end)
        procedures.append(
            VmsProcedure(
                name=pname,
                code_va=c_va,
                end_va=max(c_va, end_va),
                pd_va=pd_va,
                source=src,
            )
        )

    return OpenVmsImage(
        path=path,
        format_name="EIHD",
        arch="alpha",
        file_size=len(data),
        image_type=imgtype,
        image_type_name=IMGTYPE_NAMES.get(imgtype, f"TYPE_{imgtype}"),
        image_name=img_name,
        image_ident=img_ident,
        linker_ident=linker_ident,
        link_time_iso=link_time_iso,
        header_size=eihd_size,
        header_blocks=hdr_blocks,
        transfer_addresses=tuple(tfr_addrs),
        entry_code_va=entry_code_va,
        entry_pd_va=entry_pd_va,
        iaf_va=iaf_va,
        symvec_va=symvec_va,
        symvec_size=symvec_size,
        gst_vbn=gst_vbn,
        gst_blocks=gst_blocks,
        dst_vbn=dst_vbn,
        dst_bytes=dst_bytes,
        sections=sec_tuple,
        needed_libraries=tuple(libs),
        imports=tuple(imports),
        exports=tuple(gst_syms),
        symbols=tuple(all_syms),
        procedures=tuple(procedures),
        _raw=data,
    )


def _parse_vax_gst(
    buf: bytes,
    gst_vbn: int,
    gst_blocks: int,
    code_base_va: int,
) -> list[VmsSymbol]:
    if gst_vbn <= 0 or gst_blocks <= 0:
        return []
    start = (gst_vbn - 1) * 512
    end = min(len(buf), start + gst_blocks * 512)
    if start >= end:
        return []

    out: list[VmsSymbol] = []
    pos = start
    while pos + 3 <= end:
        rms_len = struct.unpack_from("<H", buf, pos)[0]
        if rms_len == 0 or rms_len == 0xFFFF or pos + 2 + rms_len > end:
            break
        rec = buf[pos + 2 : pos + 2 + rms_len]
        if rec and rec[0] == 1:  # OBJ$C_GSD
            sp = 1
            while sp + 4 <= len(rec):
                gsdtyp = rec[sp]
                if gsdtyp == 0:  # GSD$C_PSC (PSECT definition: 9 bytes + counted name)
                    if sp + 9 >= len(rec):
                        break
                    nlen = rec[sp + 8]
                    sp += 9 + nlen
                elif gsdtyp == 4:  # GSD$C_SPSC
                    if sp + 13 >= len(rec):
                        break
                    nlen = rec[sp + 12]
                    sp += 13 + nlen
                elif gsdtyp in (1, 2):  # GSD$C_SYM (1) / GSD$C_SYMG (2)
                    flags = struct.unpack_from("<H", rec, sp + 2)[0]
                    is_def = bool(flags & 0x0002)
                    is_rel = bool(flags & 0x0008)
                    hdr_len = 4 + (1 if is_rel else 0) + 4 + (2 if gsdtyp == 2 else 0)
                    if sp + hdr_len >= len(rec):
                        break
                    val_off = sp + 4 + (1 if is_rel else 0)
                    raw_val = struct.unpack_from("<I", rec, val_off)[0]
                    emask = struct.unpack_from("<H", rec, val_off + 4)[0] if gsdtyp == 2 else None
                    nlen = rec[sp + hdr_len]
                    if sp + hdr_len + 1 + nlen > len(rec):
                        break
                    sname = rec[sp + hdr_len + 1 : sp + hdr_len + 1 + nlen].decode("latin-1", errors="replace").strip()
                    if is_def and sname:
                        eff_va = (code_base_va + raw_val) if is_rel else raw_val
                        out.append(
                            VmsSymbol(
                                name=sname,
                                kind="gst_procedure" if gsdtyp == 2 else "gst_data",
                                value_va=eff_va,
                                code_va=eff_va if gsdtyp == 2 else None,
                                symvec_offset=raw_val,
                                entry_mask=emask,
                            )
                        )
                    sp += hdr_len + 1 + nlen
                else:
                    break
        pos += 2 + rms_len + (rms_len & 1)
    return out


def _parse_vax_dst(buf: bytes, dst_vbn: int, dst_blocks: int) -> list[VmsSymbol]:
    if dst_vbn <= 0 or dst_blocks <= 0:
        return []
    start = (dst_vbn - 1) * 512
    end = min(len(buf), start + dst_blocks * 512)
    if start >= end:
        return []

    out: list[VmsSymbol] = []
    cur_mod = ""
    pending_idx: Optional[int] = None
    pos = start
    while pos + 2 <= end:
        len_m1 = buf[pos]
        rtype = buf[pos + 1]
        rlen = len_m1 + 1
        if len_m1 == 0 or pos + rlen > end:
            break
        rec = buf[pos : pos + rlen]
        if rtype == 0xBC and len(rec) >= 8:  # DST$K_MODBEG
            mlen = rec[7]
            if 8 + mlen <= len(rec):
                cur_mod = rec[8 : 8 + mlen].decode("latin-1", errors="replace").strip()
        elif rtype == 0xBE and len(rec) >= 8:  # DST$K_RTNBEG
            rva = struct.unpack_from("<I", rec, 3)[0]
            nlen = rec[7]
            if 0 < nlen <= len(rec) - 8:
                rname = rec[8 : 8 + nlen].decode("latin-1", errors="replace").strip()
                if rname:
                    pending_idx = len(out)
                    out.append(
                        VmsSymbol(
                            name=rname,
                            kind="dst_routine",
                            value_va=rva,
                            code_va=rva,
                            module_name=cur_mod,
                        )
                    )
        elif rtype == 0xBF and len(rec) >= 7 and pending_idx is not None:  # DST$K_RTNEND
            rsize = struct.unpack_from("<I", rec, 3)[0]
            prev = out[pending_idx]
            out[pending_idx] = VmsSymbol(
                name=prev.name,
                kind=prev.kind,
                value_va=prev.value_va,
                code_va=prev.code_va,
                size=rsize,
                module_name=prev.module_name,
            )
            pending_idx = None
        pos += rlen
    return out


def _parse_vax_ihf(
    buf: bytes,
    ihf_sec: Optional[VmsSection],
    fallback_libs: tuple[str, ...],
) -> list[VmsImportFixup]:
    if ihf_sec is None or not ihf_sec.has_file_data:
        return []
    raw = buf[ihf_sec.file_offset : ihf_sec.file_offset + ihf_sec.file_size]
    if len(raw) < 0x20:
        return []

    iaf_size_ver, gfixoff_0c, dotadroff, wfixoff, shlstoff, shrimgcnt = struct.unpack_from("<6I", raw, 0x08)
    # In VAX IAFDEF (<iafdef.h>), offset 0x08 holds (IAF$W_SIZE | IAF$W_VERSION<<16)
    # and offset 0x0C holds IAF$L_GFIXOFF. When version == 0 both words equal 0x40;
    # when .address fixups are present 0x08 is 0x00010040 while 0x0C holds 0x40.
    gfixoff = gfixoff_0c if (0x20 <= gfixoff_0c < len(raw)) else (iaf_size_ver & 0xFFFF)

    shl_names: list[str] = []
    if shlstoff and shrimgcnt and shlstoff + shrimgcnt * 64 <= len(raw):
        for i in range(shrimgcnt):
            e_off = shlstoff + i * 64
            name = _read_counted_ascii(raw, e_off + 0x18, 39)
            shl_names.append(name or ("SELF" if i == 0 else f"SHR_{i}"))
    else:
        shl_names = ["SELF"] + list(fallback_libs)

    def lib_at(idx: int) -> str:
        if 0 <= idx < len(shl_names):
            return shl_names[idx]
        return f"SHR_{idx}"

    imports: list[VmsImportFixup] = []
    if 0x20 <= gfixoff < len(raw):
        boundaries = [x for x in (wfixoff, shlstoff, dotadroff, len(raw)) if x > gfixoff]
        limit = min(boundaries) if boundaries else len(raw)
        pos = gfixoff
        while pos + 8 <= limit:
            cnt, shl_idx = struct.unpack_from("<II", raw, pos)
            if cnt == 0:
                break
            if pos + 8 + cnt * 4 > limit:
                break
            lname = lib_at(shl_idx)
            for k in range(cnt):
                slot_off = pos + 8 + k * 4
                symvec_off = struct.unpack_from("<I", raw, slot_off)[0]
                if shl_idx != 0:
                    imports.append(
                        VmsImportFixup(
                            slot_va=ihf_sec.vaddr + slot_off,
                            library=lname,
                            symvec_offset=symvec_off,
                            fixup_kind="g_fixup",
                        )
                    )
            pos += 8 + cnt * 4
    return imports


def _parse_vax_ihd(data: bytes, path: str) -> OpenVmsImage:
    ihd_size, activoff, symdbgoff, imgidoff = struct.unpack_from("<4H", data, 0)
    imgtype = data[16]
    hdr_blocks = data[0x23] if len(data) > 0x23 and data[0x23] > 0 else 1
    iaf_va = struct.unpack_from("<I", data, 0x2C)[0] if ihd_size >= 0x30 else 0

    tfr_addrs: list[int] = []
    if activoff and activoff + 12 <= 512:
        for off in (0, 4, 8):
            tva = struct.unpack_from("<I", data, activoff + off)[0]
            if tva:
                tfr_addrs.append(tva)

    dst_vbn = 0
    gst_vbn = 0
    dst_blocks = 0
    gst_blocks = 0
    if symdbgoff and symdbgoff + 12 <= 512:
        dst_vbn, gst_vbn, dst_blocks, gst_blocks = struct.unpack_from("<IIHH", data, symdbgoff)

    img_name = ""
    img_ident = ""
    linker_ident = ""
    link_time_iso: Optional[str] = None
    if imgidoff and imgidoff + 0x48 <= 512:
        img_name = _read_counted_ascii(data, imgidoff, 39)
        img_ident = _read_counted_ascii(data, imgidoff + 0x28, 15)
        ticks = struct.unpack_from("<Q", data, imgidoff + 0x38)[0]
        link_time_iso = vms_time_to_iso(ticks)
        linker_ident = _read_counted_ascii(data, imgidoff + 0x40, 15)

    sections: list[VmsSection] = []
    libs: list[str] = []
    pos = ihd_size
    hdr_limit = min(len(data), hdr_blocks * 512)
    code_idx = 0
    data_idx = 0
    while pos + 2 <= hdr_limit:
        isd_size = struct.unpack_from("<H", data, pos)[0]
        if isd_size == 0:
            break
        if isd_size == 0xFFFF:
            next_blk = ((pos // 512) + 1) * 512
            if next_blk <= pos:
                break
            pos = next_blk
            continue
        if isd_size < 12 or pos + isd_size > hdr_limit:
            break
        pagcnt = struct.unpack_from("<H", data, pos + 2)[0]
        vpnpfc = struct.unpack_from("<I", data, pos + 4)[0]
        vpn = vpnpfc & 0x1FFFFF
        vaddr = vpn * 512
        sec_size = pagcnt * 512
        flags = struct.unpack_from("<I", data, pos + 8)[0]
        is_shr = bool(flags & ISD_M_GBL)
        vbn = struct.unpack_from("<I", data, pos + 12)[0] if (isd_size >= 16 and not is_shr) else 0
        shr_name = ""
        if is_shr and isd_size > 20:
            shr_name = _read_counted_ascii(data, pos + 20, 39)
            if shr_name and shr_name not in libs:
                libs.append(shr_name)

        is_wrt = bool(flags & ISD_M_WRT)
        is_dzro = bool(flags & ISD_M_DZRO)
        is_fix = bool(flags & ISD_M_FIXUPVEC) or (iaf_va != 0 and vaddr == iaf_va)
        # On VAX, read-only file-backed non-fixup ISDs hold code/literals
        is_code = (vbn > 0) and not is_wrt and not is_dzro and not is_fix and not is_shr

        if is_shr:
            sname = f"SHR:{shr_name or len(sections)}"
        elif is_fix:
            sname = "$FIXUP$"
        elif is_code:
            sname = "$CODE$" if code_idx == 0 else f"$CODE_{code_idx}$"
            code_idx += 1
        elif is_dzro:
            sname = f"$BSS_{data_idx}$"
            data_idx += 1
        else:
            sname = f"$DATA_{data_idx}$"
            data_idx += 1

        foff = (vbn - 1) * 512 if vbn > 0 else 0
        avail = max(0, min(sec_size, len(data) - foff)) if vbn > 0 and foff < len(data) else 0
        sections.append(
            VmsSection(
                index=len(sections),
                name=sname,
                vaddr=vaddr,
                size=sec_size,
                file_offset=foff,
                file_size=avail,
                vbn=vbn,
                flags=flags,
                section_type=(flags >> 24) & 0xFF,
                is_code=is_code,
                is_writable=is_wrt,
                is_demand_zero=is_dzro,
                is_fixup=is_fix,
                is_vector=False,
                is_shareable_ref=is_shr,
                shareable_name=shr_name,
            )
        )
        pos += isd_size

    sec_tuple = tuple(sections)
    first_code = next((s for s in sec_tuple if s.is_code and s.has_file_data), None)
    code_base = first_code.vaddr if first_code is not None else 0x200

    entry_code_va: Optional[int] = tfr_addrs[0] if tfr_addrs else None
    gst_syms = _parse_vax_gst(data, gst_vbn, gst_blocks, code_base)
    dst_syms = _parse_vax_dst(data, dst_vbn, dst_blocks)
    all_syms: list[VmsSymbol] = list(gst_syms) + list(dst_syms)
    if entry_code_va is not None and not any(s.code_va == entry_code_va for s in all_syms):
        all_syms.append(
            VmsSymbol(
                name="_start",
                kind="entry",
                value_va=entry_code_va,
                code_va=entry_code_va,
            )
        )

    ihf_sec = next((s for s in sec_tuple if s.is_fixup and s.has_file_data), None)
    imports = _parse_vax_ihf(data, ihf_sec, tuple(libs))

    # Promote VAX shareable-image code sections (imgtype == 2) that carry ISD_M_WRT
    # alongside section_type == 3 when transfer vectors in $CODE$ JMP directly into them.
    vdec_probe = VaxDecoder()
    tvec_targets: list[tuple[int, int, str]] = []  # (tvec_va, target_va, name)
    if imgtype == 2:
        gst_by_va: dict[int, str] = {}
        for s in gst_syms:
            if s.code_va is not None and s.name:
                gst_by_va.setdefault(s.code_va, s.name)
        promoted_idx: set[int] = set()
        for csec in sec_tuple:
            if not (csec.is_code and csec.has_file_data):
                continue
            cbuf = data[csec.file_offset : csec.file_offset + csec.file_size]
            for off in range(0, max(0, len(cbuf) - 7), 8):
                # Standard VAX shareable transfer vector: 2-byte entry mask + 0x17 0xEF disp32 (JMP L^target)
                if cbuf[off + 2] == 0x17 and cbuf[off + 3] == 0xEF:
                    emask_tv = struct.unpack_from("<H", cbuf, off)[0]
                    if (emask_tv & 0x3003) != 0:
                        continue
                    disp32 = struct.unpack_from("<i", cbuf, off + 4)[0]
                    tvec_va = csec.vaddr + off
                    target_va = (tvec_va + 8 + disp32) & 0xFFFFFFFF
                    for idx_s, cand_s in enumerate(sections):
                        if (
                            cand_s.has_file_data
                            and not cand_s.is_fixup
                            and not cand_s.is_shareable_ref
                            and cand_s.section_type == 3
                            and cand_s.vaddr <= target_va < cand_s.vaddr + cand_s.file_size
                        ):
                            promoted_idx.add(idx_s)
                            tvec_targets.append((tvec_va, target_va, gst_by_va.get(tvec_va, "")))
                            break
        if promoted_idx:
            new_secs: list[VmsSection] = []
            for idx_s, s in enumerate(sections):
                if idx_s in promoted_idx and not s.is_code:
                    new_secs.append(
                        VmsSection(
                            index=s.index,
                            name=f"$CODE_SHR_{s.index}$",
                            vaddr=s.vaddr,
                            size=s.size,
                            file_offset=s.file_offset,
                            file_size=s.file_size,
                            vbn=s.vbn,
                            flags=s.flags,
                            section_type=s.section_type,
                            is_code=True,
                            is_writable=s.is_writable,
                            is_demand_zero=s.is_demand_zero,
                            is_fixup=s.is_fixup,
                            is_vector=s.is_vector,
                            is_shareable_ref=s.is_shareable_ref,
                            shareable_name=s.shareable_name,
                        )
                    )
                else:
                    new_secs.append(s)
            sections = new_secs
            sec_tuple = tuple(sections)

    def read_mask_at(va: int) -> Optional[int]:
        for s in sec_tuple:
            if s.is_code and s.has_file_data and s.vaddr <= va <= s.vaddr + s.file_size - 2:
                off = s.file_offset + (va - s.vaddr)
                m = struct.unpack_from("<H", data, off)[0]
                if (m & 0x3003) == 0:
                    return m
        return None

    proc_map: dict[int, tuple[str, Optional[int], int, str]] = {}
    for sym in dst_syms:
        if sym.code_va is not None and read_mask_at(sym.code_va) is not None:
            proc_map[sym.code_va] = (sym.name, read_mask_at(sym.code_va), sym.size, "dst")
    for sym in gst_syms:
        if sym.code_va is not None and sym.code_va not in proc_map:
            emask = sym.entry_mask if sym.entry_mask is not None else read_mask_at(sym.code_va)
            if emask is not None:
                proc_map[sym.code_va] = (sym.name, emask, sym.size, "gst")
    for _tvec_va, target_va, tv_name in tvec_targets:
        if target_va not in proc_map:
            # Transfer-vector target body starts immediately at the first instruction
            # (the 2-byte VAX entry mask lives at _tvec_va, not at target_va).
            body_name = f"{tv_name}__body" if tv_name else f"sub_{target_va:08x}"
            proc_map[target_va] = (body_name, None, 0, "transfer_vector_target")
    if entry_code_va is not None and entry_code_va not in proc_map:
        emask = read_mask_at(entry_code_va)
        if emask is not None:
            proc_map[entry_code_va] = ("_start", emask, 0, "entry")

    # Iteratively discover direct CALLS/CALLG targets and sequential post-return VAX procedures
    vdec = vdec_probe

    def looks_like_vax_proc(csec: VmsSection, cbuf: bytes, cand_off: int) -> Optional[int]:
        if cand_off < 0 or cand_off + 3 > len(cbuf):
            return None
        m = struct.unpack_from("<H", cbuf, cand_off)[0]
        if (m & 0x3003) != 0:
            return None
        p_off = cand_off + 2
        # Verify at least 2 valid instructions (or immediate ret/rsb/brb/brw) decode cleanly
        for step in range(3):
            if p_off >= len(cbuf):
                return None if step == 0 else m
            ins = vdec.decode_at(cbuf, p_off, csec.vaddr + p_off)
            if ins.is_unknown or ins.size <= 0 or ins.mnemonic == "halt":
                return None
            if ins.mnemonic in ("ret", "rsb", "brb", "brw", "jmp"):
                return m
            p_off += ins.size + ins.inline_table_bytes
        return m

    work_queue = [va for va, (_, m, _, src) in proc_map.items() if m is not None or src == "transfer_vector_target"]
    visited_seeds: set[int] = set()
    while work_queue:
        seed_va = work_queue.pop()
        if seed_va in visited_seeds:
            continue
        visited_seeds.add(seed_va)
        csec = next(
            (s for s in sec_tuple if s.is_code and s.has_file_data and s.vaddr <= seed_va < s.vaddr + s.file_size),
            None,
        )
        if csec is None:
            continue
        cbuf = data[csec.file_offset : csec.file_offset + csec.file_size]
        seed_has_mask = proc_map[seed_va][1] is not None
        skip_bytes = 2 if seed_has_mask else 0
        pos_off = (seed_va - csec.vaddr) + skip_bytes
        max_reach_va = seed_va + skip_bytes
        steps = 0
        while pos_off < len(cbuf) and steps < 16384:
            cur_va = csec.vaddr + pos_off
            if cur_va in proc_map and cur_va != seed_va:
                break
            ins = vdec.decode_at(cbuf, pos_off, cur_va)
            steps += 1
            if ins.is_unknown or ins.size <= 0:
                break
            if ins.mnemonic in ("calls", "callg") and ins.is_direct_call and ins.target_va is not None:
                tva = ins.target_va
                if tva not in proc_map:
                    tmask = read_mask_at(tva)
                    if tmask is not None:
                        proc_map[tva] = (f"sub_{tva:08x}", tmask, 0, "call_target")
                        work_queue.append(tva)
            elif ins.is_branch:
                if ins.target_va is not None and csec.vaddr <= ins.target_va < csec.vaddr + csec.file_size:
                    if ins.target_va > cur_va and (ins.target_va - cur_va) <= 0x8000:
                        max_reach_va = max(max_reach_va, ins.target_va)
                for ct in ins.case_targets:
                    if csec.vaddr <= ct < csec.vaddr + csec.file_size and ct > cur_va:
                        max_reach_va = max(max_reach_va, ct)

            next_off = pos_off + ins.size + ins.inline_table_bytes
            next_va = csec.vaddr + next_off
            is_term = ins.mnemonic in ("ret", "rsb", "halt", "rei") or ins.is_unconditional_branch
            pos_off = next_off
            if is_term and next_va > max_reach_va:
                # Check if an adjacent sequential procedure begins right after optional 0x00/0x01 alignment pad
                scan_off = pos_off
                while scan_off < len(cbuf) and (scan_off - pos_off) < 8 and cbuf[scan_off] in (0x00, 0x01):
                    # Stop skipping 0x00 if 0x0000 itself is a valid ^m<> entry mask followed by a real prolog!
                    if scan_off + 3 <= len(cbuf) and cbuf[scan_off : scan_off + 2] == b"\x00\x00":
                        if cbuf[scan_off + 2] not in (0x00, 0x01) and looks_like_vax_proc(csec, cbuf, scan_off) is not None:
                            break
                    scan_off += 1
                cand_va = csec.vaddr + scan_off
                if cand_va not in proc_map:
                    cmask = looks_like_vax_proc(csec, cbuf, scan_off)
                    if cmask is not None:
                        proc_map[cand_va] = (f"sub_{cand_va:08x}", cmask, 0, "call_target")
                        work_queue.append(cand_va)
                break

    sorted_vas = sorted(proc_map)
    procedures: list[VmsProcedure] = []
    for idx, c_va in enumerate(sorted_vas):
        pname, emask, explicit_sz, src = proc_map[c_va]
        csec = next((s for s in sec_tuple if s.is_code and s.vaddr <= c_va < s.end_va), None)
        sec_end = (csec.vaddr + csec.file_size) if csec else c_va
        next_va = sorted_vas[idx + 1] if idx + 1 < len(sorted_vas) else sec_end
        if explicit_sz > 0:
            end_va = min(c_va + explicit_sz, next_va, sec_end)
        else:
            end_va = min(next_va, sec_end)
        mtext = decode_entry_mask(emask)["text"] if emask is not None else None
        procedures.append(
            VmsProcedure(
                name=pname,
                code_va=c_va,
                end_va=max(c_va, end_va),
                entry_mask=emask,
                entry_mask_text=mtext,
                source=src,
            )
        )

    return OpenVmsImage(
        path=path,
        format_name="IHD",
        arch="vax",
        file_size=len(data),
        image_type=imgtype,
        image_type_name=IMGTYPE_NAMES.get(imgtype, f"TYPE_{imgtype}"),
        image_name=img_name,
        image_ident=img_ident,
        linker_ident=linker_ident,
        link_time_iso=link_time_iso,
        header_size=ihd_size,
        header_blocks=hdr_blocks,
        transfer_addresses=tuple(tfr_addrs),
        entry_code_va=entry_code_va,
        entry_pd_va=None,
        iaf_va=iaf_va,
        symvec_va=0,
        symvec_size=0,
        gst_vbn=gst_vbn,
        gst_blocks=gst_blocks,
        dst_vbn=dst_vbn,
        dst_bytes=dst_blocks * 512,
        sections=sec_tuple,
        needed_libraries=tuple(libs),
        imports=tuple(imports),
        exports=tuple(gst_syms),
        symbols=tuple(all_syms),
        procedures=tuple(procedures),
        _raw=data,
    )


def parse_openvms_image(data: bytes, path: str = "<memory>") -> OpenVmsImage:
    """Parse an OpenVMS Alpha EIHD or OpenVMS VAX IHD binary image."""
    if is_openvms_eihd(data):
        return _parse_alpha_eihd(data, path)
    if is_openvms_vax_ihd(data):
        return _parse_vax_ihd(data, path)
    raise VmsImageError(f"{path}: unrecognized OpenVMS image header (expected Alpha EIHD or VAX IHD)")


def read_openvms_image(path: Union[str, Path]) -> OpenVmsImage:
    """Read and parse an OpenVMS Alpha EIHD or VAX IHD binary from disk."""
    p = Path(path)
    return parse_openvms_image(p.read_bytes(), str(p))
