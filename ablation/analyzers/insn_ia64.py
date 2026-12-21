"""Pure-stdlib Intel Itanium (IA-64 / IPF) 128-bit bundle decoder and ELF parser.

Supports HP-UX 11i ELF32-BE (ILP32) and ELF64-BE/LE (Linux & HP-UX LP64) Itanium
binaries (`e_machine == 50`, `EM_IA_64`) without relying on Capstone, LIEF, or
pyelftools (avoiding HP-UX `SHT_HASH sh_link=0` crashes and custom section warnings):

  - Full 32-template 128-bit little-endian IA-64 bundle decoding (M/I/F/B/L+X slots
    and stop-bit `;;` boundaries)
  - Exact B-unit (`br.call`, `br.cond`, `br.cloop`, `br.wtop`, `br.wexit`,
    `br.ctop`, `br.cexit`, `br.ret`, `br.call.breg`, `br.cond.breg`, `nop.b`,
    `break.b`), X-unit (`brl.call`, `brl.cond`, `movl`), and M/I/F-unit (`alloc`,
    `ld`/`st`, `add`/`adds`/`addl`, `mov`, `cmp`, `nop`, `break`) instruction
    decoding with exact IP-relative `target = bundle_va + (imm21 << 4)` resolution
  - Pure-stdlib `.IA_64.unwind` (12-byte ELF32 / 24-byte ELF64) function boundary
    recovery, `.symtab`/`.dynsym` export resolution, `.rela.plt` + `.plt` -> `.bortext`
    PLT resolution, string extraction (`.rodata`, `.rodata1`, `.data`, `.sdata`),
    and `.text` `br.call` / `brl.call` call-edge extraction.

Pure static analysis only; zero target execution and zero external tool dependencies.
"""
from __future__ import annotations

import bisect
from dataclasses import dataclass, field
import struct
from typing import Dict, List, Optional, Sequence, Tuple

EM_IA_64 = 50

# Template table: template_id (0..31) -> (slot0_unit, slot1_unit, slot2_unit, stop_after_slot)
# stop_after_slot is a tuple of slot indices (0, 1, 2) that carry a `;;` stop bit.
_TEMPLATES: Dict[int, Tuple[str, str, str, Tuple[int, ...]]] = {
    0x00: ("M", "I", "I", ()),
    0x01: ("M", "I", "I", (2,)),
    0x02: ("M", "I", "I", (1,)),
    0x03: ("M", "I", "I", (1, 2)),
    0x04: ("M", "L", "X", ()),
    0x05: ("M", "L", "X", (2,)),
    0x08: ("M", "M", "I", ()),
    0x09: ("M", "M", "I", (2,)),
    0x0A: ("M", "M", "I", (0,)),
    0x0B: ("M", "M", "I", (0, 2)),
    0x0C: ("M", "F", "I", ()),
    0x0D: ("M", "F", "I", (2,)),
    0x0E: ("M", "M", "F", ()),
    0x0F: ("M", "M", "F", (2,)),
    0x10: ("M", "I", "B", ()),
    0x11: ("M", "I", "B", (2,)),
    0x12: ("M", "B", "B", ()),
    0x13: ("M", "B", "B", (2,)),
    0x16: ("B", "B", "B", ()),
    0x17: ("B", "B", "B", (2,)),
    0x18: ("M", "M", "B", ()),
    0x19: ("M", "M", "B", (2,)),
    0x1C: ("M", "F", "B", ()),
    0x1D: ("M", "F", "B", (2,)),
}

_B_SLOTS_BY_TEMPLATE: Dict[int, Tuple[int, ...]] = {
    0x10: (2,),
    0x11: (2,),
    0x12: (1, 2),
    0x13: (1, 2),
    0x16: (0, 1, 2),
    0x17: (0, 1, 2),
    0x18: (2,),
    0x19: (2,),
    0x1C: (2,),
    0x1D: (2,),
}

_BTYPE_IP_REL: Dict[int, str] = {
    0: "br.cond",
    2: "br.wexit",
    3: "br.wtop",
    5: "br.cloop",
    6: "br.cexit",
    7: "br.ctop",
}


def _sign_extend(val: int, bits: int) -> int:
    sign_bit = 1 << (bits - 1)
    if val & sign_bit:
        return val - (1 << bits)
    return val


def is_ia64_elf(data: bytes) -> bool:
    """Return True if *data* is an ELF32 or ELF64 Intel Itanium (EM_IA_64=50) binary."""
    if len(data) < 52 or data[:4] != b"\x7fELF":
        return False
    ei_class = data[4]
    ei_data = data[5]
    if ei_class not in (1, 2) or ei_data not in (1, 2):
        return False
    bo = "<" if ei_data == 1 else ">"
    e_machine = struct.unpack_from(bo + "H", data, 18)[0]
    return e_machine == EM_IA_64


@dataclass(frozen=True)
class Ia64Insn:
    """Single decoded slot instruction inside a 128-bit IA-64 bundle."""

    address: int
    bundle_va: int
    slot: int
    unit: str
    mnemonic: str
    op_str: str
    raw: int
    size: int = 4
    branch_target: Optional[int] = None
    is_call: bool = False
    is_ret: bool = False
    is_branch: bool = False
    is_uncond: bool = False
    qp: int = 0
    stop_bit: bool = False


class Ia64Decoder:
    """Pure-stdlib 128-bit Intel Itanium (IA-64) bundle disassembler."""

    def decode_bundle(self, bundle_bytes: bytes, bundle_va: int) -> List[Ia64Insn]:
        """Decode one 16-byte little-endian IA-64 bundle into up to 3 slot instructions."""
        if len(bundle_bytes) < 16:
            return []
        lo, hi = struct.unpack_from("<QQ", bundle_bytes, 0)
        tmpl = lo & 0x1F
        spec = _TEMPLATES.get(tmpl)
        if spec is None:
            return [
                Ia64Insn(
                    address=bundle_va,
                    bundle_va=bundle_va,
                    slot=0,
                    unit="?",
                    mnemonic="data16",
                    op_str=f"tmpl=0x{tmpl:02x}",
                    raw=lo,
                    size=16,
                )
            ]

        u0, u1, u2, stops = spec
        s0 = (lo >> 5) & ((1 << 41) - 1)
        s1 = ((lo >> 46) | ((hi & ((1 << 23) - 1)) << 18)) & ((1 << 41) - 1)
        s2 = (hi >> 23) & ((1 << 41) - 1)

        out: List[Ia64Insn] = []
        if u1 == "L" and u2 == "X":
            # Slot 0 is M-unit (size 6 bytes), Slot 1+2 is combined L+X (size 10 bytes)
            out.append(self._decode_slot(s0, u0, bundle_va, 0, size=6, stop=(0 in stops)))
            out.append(self._decode_lx(s1, s2, bundle_va, size=10, stop=(2 in stops)))
        else:
            # Give the 3 slots deterministic monotonically increasing addresses inside the 16-byte bundle:
            # +0 (size 5), +5 (size 5), +10 (size 6) -> total 16 bytes, preserving bundle_va = addr & ~0xF
            slot_specs = ((0, s0, u0, 0, 5), (1, s1, u1, 5, 5), (2, s2, u2, 10, 6))
            for idx, bits, unit, off, sz in slot_specs:
                out.append(
                    self._decode_slot(
                        bits,
                        unit,
                        bundle_va + off,
                        idx,
                        bundle_va=bundle_va,
                        size=sz,
                        stop=(idx in stops),
                    )
                )
        return out

    def _decode_lx(
        self,
        l_bits: int,
        x_bits: int,
        bundle_va: int,
        *,
        size: int,
        stop: bool,
    ) -> Ia64Insn:
        op = (x_bits >> 37) & 0xF
        qp = x_bits & 0x3F
        pred = f"(p{qp}) " if qp else ""
        addr = bundle_va + 6
        if op == 0x6:
            # movl r1 = imm64
            r1 = (x_bits >> 6) & 0x7F
            i_bit = (x_bits >> 36) & 1
            ic = (x_bits >> 21) & 1
            imm5c = (x_bits >> 16) & 0x1F
            imm9d = (x_bits >> 27) & 0x1FF
            imm7b = (x_bits >> 13) & 0x7F
            imm64 = (
                (i_bit << 63)
                | (l_bits << 22)
                | (ic << 21)
                | (imm5c << 16)
                | (imm9d << 7)
                | imm7b
            )
            return Ia64Insn(
                address=addr,
                bundle_va=bundle_va,
                slot=1,
                unit="X",
                mnemonic="movl",
                op_str=f"{pred}r{r1} = 0x{imm64:x}",
                raw=x_bits,
                size=size,
                qp=qp,
                stop_bit=stop,
            )
        if op in (0xC, 0xD):
            # brl.cond (0xC) or brl.call (0xD): 60-bit signed target (imm60 << 4)
            i_bit = (x_bits >> 36) & 1
            imm20b = (x_bits >> 13) & 0xFFFFF
            imm39 = (l_bits >> 2) & ((1 << 39) - 1)
            imm60 = (i_bit << 59) | (imm39 << 20) | imm20b
            delta = _sign_extend(imm60, 60) << 4
            target = (bundle_va + delta) & 0xFFFFFFFFFFFFFFFF
            if op == 0xD:
                b1 = (x_bits >> 6) & 0x7
                return Ia64Insn(
                    address=addr,
                    bundle_va=bundle_va,
                    slot=1,
                    unit="X",
                    mnemonic="brl.call",
                    op_str=f"{pred}b{b1} = 0x{target:x}",
                    raw=x_bits,
                    size=size,
                    branch_target=target,
                    is_call=True,
                    qp=qp,
                    stop_bit=stop,
                )
            return Ia64Insn(
                address=addr,
                bundle_va=bundle_va,
                slot=1,
                unit="X",
                mnemonic="brl.cond",
                op_str=f"{pred}0x{target:x}",
                raw=x_bits,
                size=size,
                branch_target=target,
                is_branch=(qp != 0),
                is_uncond=(qp == 0),
                qp=qp,
                stop_bit=stop,
            )
        if op == 0x0:
            x6 = (x_bits >> 27) & 0x3F
            if x6 == 0x01:
                return Ia64Insn(addr, bundle_va, 1, "X", "nop.x", "0x0", x_bits, size=size, qp=qp, stop_bit=stop)
            if x6 == 0x00:
                return Ia64Insn(addr, bundle_va, 1, "X", "break.x", "0x0", x_bits, size=size, qp=qp, stop_bit=stop)
        return Ia64Insn(addr, bundle_va, 1, "X", f"x_op{op:x}", f"{pred}0x{x_bits:x}", x_bits, size=size, qp=qp, stop_bit=stop)

    def _decode_slot(
        self,
        bits: int,
        unit: str,
        addr: int,
        slot: int,
        *,
        bundle_va: Optional[int] = None,
        size: int = 5,
        stop: bool = False,
    ) -> Ia64Insn:
        bva = bundle_va if bundle_va is not None else (addr & ~0xF)
        op = (bits >> 37) & 0xF
        qp = bits & 0x3F
        pred = f"(p{qp}) " if qp else ""

        if unit == "B":
            if op == 0x5:
                # IP-relative br.call b1 = target25
                b1 = (bits >> 6) & 0x7
                imm20b = (bits >> 13) & 0xFFFFF
                sign = (bits >> 36) & 1
                delta = _sign_extend((sign << 20) | imm20b, 21) << 4
                target = (bva + delta) & 0xFFFFFFFFFFFFFFFF
                return Ia64Insn(
                    address=addr,
                    bundle_va=bva,
                    slot=slot,
                    unit="B",
                    mnemonic="br.call",
                    op_str=f"{pred}b{b1} = 0x{target:x}",
                    raw=bits,
                    size=size,
                    branch_target=target,
                    is_call=True,
                    qp=qp,
                    stop_bit=stop,
                )
            if op == 0x4:
                # IP-relative branch: br.cond / br.cloop / br.wtop / br.wexit / br.ctop / br.cexit
                btype = (bits >> 6) & 0x7
                imm20b = (bits >> 13) & 0xFFFFF
                sign = (bits >> 36) & 1
                delta = _sign_extend((sign << 20) | imm20b, 21) << 4
                target = (bva + delta) & 0xFFFFFFFFFFFFFFFF
                mnem = _BTYPE_IP_REL.get(btype, f"br.b{btype}")
                is_uncond = (btype == 0 and qp == 0)
                return Ia64Insn(
                    address=addr,
                    bundle_va=bva,
                    slot=slot,
                    unit="B",
                    mnemonic="br" if is_uncond else mnem,
                    op_str=f"{pred}0x{target:x}",
                    raw=bits,
                    size=size,
                    branch_target=target,
                    is_branch=not is_uncond,
                    is_uncond=is_uncond,
                    qp=qp,
                    stop_bit=stop,
                )
            if op == 0x1:
                # Indirect br.call.breg b1 = b2
                b1 = (bits >> 6) & 0x7
                b2 = (bits >> 13) & 0x7
                return Ia64Insn(
                    address=addr,
                    bundle_va=bva,
                    slot=slot,
                    unit="B",
                    mnemonic="br.call",
                    op_str=f"{pred}b{b1} = b{b2}",
                    raw=bits,
                    size=size,
                    is_call=True,
                    qp=qp,
                    stop_bit=stop,
                )
            if op == 0x0:
                x6 = (bits >> 27) & 0x3F
                b2 = (bits >> 13) & 0x7
                if x6 == 0x21:
                    return Ia64Insn(
                        address=addr,
                        bundle_va=bva,
                        slot=slot,
                        unit="B",
                        mnemonic="br.ret",
                        op_str=f"{pred}b{b2}",
                        raw=bits,
                        size=size,
                        is_ret=(qp == 0),
                        is_branch=(qp != 0),
                        qp=qp,
                        stop_bit=stop,
                    )
                if x6 == 0x20:
                    return Ia64Insn(
                        address=addr,
                        bundle_va=bva,
                        slot=slot,
                        unit="B",
                        mnemonic="br.cond" if qp else "br",
                        op_str=f"{pred}b{b2}",
                        raw=bits,
                        size=size,
                        is_branch=(qp != 0),
                        is_uncond=(qp == 0),
                        qp=qp,
                        stop_bit=stop,
                    )
                if x6 == 0x01:
                    return Ia64Insn(addr, bva, slot, "B", "nop.b", "0x0", bits, size=size, qp=qp, stop_bit=stop)
                if x6 == 0x00:
                    return Ia64Insn(addr, bva, slot, "B", "break.b", "0x0", bits, size=size, qp=qp, stop_bit=stop)
            if op == 0x2:
                return Ia64Insn(addr, bva, slot, "B", "nop.b", "0x0", bits, size=size, qp=qp, stop_bit=stop)
            return Ia64Insn(addr, bva, slot, "B", f"b_op{op:x}", f"{pred}0x{bits:x}", bits, size=size, qp=qp, stop_bit=stop)

        # M / I / F units: decode common prologue/dataflow instructions cleanly
        r1 = (bits >> 6) & 0x7F
        r2 = (bits >> 13) & 0x7F
        r3 = (bits >> 20) & 0x7F
        if op == 0x0:
            x3 = (bits >> 33) & 0x7
            if unit == "M" and x3 == 0x0:
                x6 = (bits >> 27) & 0x3F
                if x6 == 0x01:
                    return Ia64Insn(addr, bva, slot, "M", "nop.m", "0x0", bits, size=size, qp=qp, stop_bit=stop)
                if x6 == 0x00:
                    return Ia64Insn(addr, bva, slot, "M", "break.m", "0x0", bits, size=size, qp=qp, stop_bit=stop)
            elif unit == "I" and x3 == 0x0:
                x6 = (bits >> 27) & 0x3F
                if x6 == 0x01:
                    return Ia64Insn(addr, bva, slot, "I", "nop.i", "0x0", bits, size=size, qp=qp, stop_bit=stop)
                if x6 == 0x00:
                    return Ia64Insn(addr, bva, slot, "I", "break.i", "0x0", bits, size=size, qp=qp, stop_bit=stop)
                if x6 == 0x31:
                    b2 = (bits >> 13) & 0x7
                    return Ia64Insn(addr, bva, slot, "I", "mov", f"{pred}r{r1} = b{b2}", bits, size=size, qp=qp, stop_bit=stop)
                if x6 == 0x32:
                    ar3 = (bits >> 20) & 0x7F
                    return Ia64Insn(addr, bva, slot, "I", "mov", f"{pred}r{r1} = ar{ar3}", bits, size=size, qp=qp, stop_bit=stop)
            elif unit == "F":
                x6 = (bits >> 27) & 0x3F
                if x6 == 0x01:
                    return Ia64Insn(addr, bva, slot, "F", "nop.f", "0x0", bits, size=size, qp=qp, stop_bit=stop)
        if unit == "M" and op == 0x1 and ((bits >> 33) & 0x7) == 0x6:
            # alloc r1 = ar.pfs, i, l, o, r
            sof = (bits >> 13) & 0x7F
            sol = (bits >> 20) & 0x7F
            sor = ((bits >> 27) & 0xF) << 3
            return Ia64Insn(
                addr, bva, slot, "M", "alloc",
                f"r{r1} = ar.pfs, {sol}, {max(0, sof - sol)}, {sor}",
                bits, size=size, qp=qp, stop_bit=stop,
            )
        if unit in ("M", "I") and op == 0x8:
            # adds / add / addp4
            x2a = (bits >> 34) & 0x3
            if x2a == 0x2:
                imm14 = (((bits >> 36) & 1) << 13) | (((bits >> 27) & 0x3F) << 7) | ((bits >> 13) & 0x7F)
                imm_s = _sign_extend(imm14, 14)
                if r3 == 0:
                    return Ia64Insn(addr, bva, slot, unit, "mov", f"{pred}r{r1} = {imm_s}", bits, size=size, qp=qp, stop_bit=stop)
                return Ia64Insn(addr, bva, slot, unit, "adds", f"{pred}r{r1} = {imm_s}, r{r3}", bits, size=size, qp=qp, stop_bit=stop)
            return Ia64Insn(addr, bva, slot, unit, "add", f"{pred}r{r1} = r{r2}, r{r3}", bits, size=size, qp=qp, stop_bit=stop)
        if unit in ("M", "I") and op == 0x9:
            # addl r1 = imm22, r3 (r3 is 2-bit: r0..r3, often r1=gp!)
            r3_2 = (bits >> 20) & 0x3
            imm22 = (
                (((bits >> 36) & 1) << 21)
                | (((bits >> 22) & 0x1F) << 16)
                | (((bits >> 27) & 0x1FF) << 7)
                | ((bits >> 13) & 0x7F)
            )
            imm_s = _sign_extend(imm22, 22)
            reg_src = "gp" if r3_2 == 1 else f"r{r3_2}"
            return Ia64Insn(addr, bva, slot, unit, "addl", f"{pred}r{r1} = {imm_s}, {reg_src}", bits, size=size, qp=qp, stop_bit=stop)
        if unit == "M" and op in (0x4, 0x5):
            # Integer load / store
            x6 = (bits >> 30) & 0x3F
            if x6 < 0x30:
                return Ia64Insn(addr, bva, slot, "M", "ld", f"{pred}r{r1} = [r{r3}]", bits, size=size, qp=qp, stop_bit=stop)
            return Ia64Insn(addr, bva, slot, "M", "st", f"{pred}[r{r3}] = r{r2}", bits, size=size, qp=qp, stop_bit=stop)
        if unit in ("M", "I") and op in (0xC, 0xD, 0xE):
            p1 = (bits >> 6) & 0x3F
            p2 = (bits >> 27) & 0x3F
            return Ia64Insn(addr, bva, slot, unit, "cmp", f"{pred}p{p1}, p{p2} = r{r2}, r{r3}", bits, size=size, qp=qp, stop_bit=stop)
        return Ia64Insn(addr, bva, slot, unit, f"{unit.lower()}_op{op:x}", f"{pred}r{r1}, r{r2}, r{r3}", bits, size=size, qp=qp, stop_bit=stop)


@dataclass
class Ia64Section:
    name: str
    sh_type: int
    flags: int
    vaddr: int
    offset: int
    size: int
    link: int
    entsize: int


@dataclass
class Ia64ElfImage:
    source: str
    is_64: bool
    endian: str
    entry: int
    base_va: int
    text_va: int
    text_off: int
    text_size: int
    sections: List[Ia64Section] = field(default_factory=list)
    func_starts: List[int] = field(default_factory=list)
    unwind_count: int = 0
    exports: Dict[str, int] = field(default_factory=dict)
    plt: Dict[int, str] = field(default_factory=dict)
    strings: Dict[int, str] = field(default_factory=dict)
    call_edges: List[Tuple[int, int, str]] = field(default_factory=list)


def _cstr(blob: bytes, off: int) -> str:
    if off < 0 or off >= len(blob):
        return ""
    end = blob.find(b"\x00", off)
    if end < 0:
        end = len(blob)
    return blob[off:end].decode("ascii", errors="replace")


def parse_ia64_elf(data: bytes, source: str = "<memory>") -> Ia64ElfImage:
    """Pure-stdlib parser for HP-UX ELF32-BE and ELF64-BE/LE Intel Itanium (EM_IA_64) binaries."""
    if not is_ia64_elf(data):
        raise ValueError(f"{source}: not an IA-64 ELF binary")

    is_64 = data[4] == 2
    bo = "<" if data[5] == 1 else ">"
    endian = "little" if bo == "<" else "big"

    if is_64:
        if len(data) < 64:
            raise ValueError(f"{source}: truncated ELF64 header")
        (
            _etype, _emach, _ever, e_entry, e_phoff, e_shoff, _eflags,
            _ehsz, e_phent, e_phnum, e_shent, e_shnum, e_shstrndx,
        ) = struct.unpack_from(bo + "HHIQQQIHHHHHH", data, 16)
    else:
        (
            _etype, _emach, _ever, e_entry, e_phoff, e_shoff, _eflags,
            _ehsz, e_phent, e_phnum, e_shent, e_shnum, e_shstrndx,
        ) = struct.unpack_from(bo + "HHIIIIIHHHHHH", data, 16)

    # Find executable PT_LOAD base_va (needed to resolve segment-relative .IA_64.unwind offsets)
    exec_seg_base: Optional[int] = None
    first_load_va: Optional[int] = None
    for i in range(e_phnum):
        poff = e_phoff + i * e_phent
        if poff + e_phent > len(data):
            break
        if is_64:
            p_type, p_flags, _p_off, p_vaddr = struct.unpack_from(bo + "IIQQ", data, poff)
        else:
            p_type, _p_off, p_vaddr, _p_paddr, _p_fsz, _p_msz, p_flags = struct.unpack_from(bo + "7I", data, poff)
        if p_type == 1:  # PT_LOAD
            if first_load_va is None:
                first_load_va = p_vaddr
            if (p_flags & 1) and exec_seg_base is None:  # PF_X
                exec_seg_base = p_vaddr

    # Parse section headers cleanly without pyelftools (tolerates HP-UX SHT_HASH sh_link=0)
    raw_shdrs: List[Tuple[int, int, int, int, int, int, int, int]] = []
    for i in range(e_shnum):
        soff = e_shoff + i * e_shent
        if soff + e_shent > len(data):
            break
        if is_64:
            sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size, sh_link, _sh_info, _sh_align, sh_entsz = (
                struct.unpack_from(bo + "IIQQQQIIQQ", data, soff)
            )
        else:
            sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size, sh_link, _sh_info, _sh_align, sh_entsz = (
                struct.unpack_from(bo + "10I", data, soff)
            )
        raw_shdrs.append((sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size, sh_link, sh_entsz))

    shstr = b""
    if 0 <= e_shstrndx < len(raw_shdrs):
        s_off, s_sz = raw_shdrs[e_shstrndx][4], raw_shdrs[e_shstrndx][5]
        if s_off + s_sz <= len(data):
            shstr = data[s_off : s_off + s_sz]

    sections: List[Ia64Section] = []
    sec_by_name: Dict[str, Ia64Section] = {}
    for sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size, sh_link, sh_entsz in raw_shdrs:
        nm = _cstr(shstr, sh_name)
        sec = Ia64Section(nm, sh_type, sh_flags, sh_addr, sh_offset, sh_size, sh_link, sh_entsz)
        sections.append(sec)
        if nm and nm not in sec_by_name:
            sec_by_name[nm] = sec

    text_sec = sec_by_name.get(".text")
    text_va = text_sec.vaddr if text_sec else 0
    text_off = text_sec.offset if text_sec else 0
    text_size = text_sec.size if text_sec else 0
    text_end = text_va + text_size
    base_va = exec_seg_base if exec_seg_base is not None else (first_load_va if first_load_va is not None else text_va)

    bortext_sec = sec_by_name.get(".bortext")
    bortext_va = bortext_sec.vaddr if bortext_sec else 0
    bortext_end = (bortext_sec.vaddr + bortext_sec.size) if bortext_sec else 0

    def _sec_bytes(sec: Optional[Ia64Section]) -> bytes:
        if sec is None or sec.sh_type == 8 or sec.size == 0:
            return b""
        if sec.offset < 0 or sec.offset + sec.size > len(data):
            return b""
        return data[sec.offset : sec.offset + sec.size]

    # Parse symbol tables (.symtab and .dynsym)
    def _read_symtab(sym_sec: Optional[Ia64Section]) -> List[Tuple[str, int, int, int, int]]:
        if sym_sec is None or sym_sec.link <= 0 or sym_sec.link >= len(sections):
            return []
        sbytes = _sec_bytes(sym_sec)
        strbytes = _sec_bytes(sections[sym_sec.link])
        entsz = sym_sec.entsize or (24 if is_64 else 16)
        out_syms: List[Tuple[str, int, int, int, int]] = []
        for off in range(0, len(sbytes) - entsz + 1, entsz):
            if is_64:
                st_name, st_info, _st_other, st_shndx, st_val, st_sz = struct.unpack_from(bo + "IBBHQQ", sbytes, off)
            else:
                st_name, st_val, st_sz, st_info, _st_other, st_shndx = struct.unpack_from(bo + "IIIBBH", sbytes, off)
            nm = _cstr(strbytes, st_name)
            out_syms.append((nm, st_val, st_sz, st_info, st_shndx))
        return out_syms

    dynsyms = _read_symtab(sec_by_name.get(".dynsym"))
    symtab_syms = _read_symtab(sec_by_name.get(".symtab"))

    # Parse .opd (if any) to dereference IA-64 function descriptors -> code VA
    opd_sec = sec_by_name.get(".opd")
    opd_bytes = _sec_bytes(opd_sec)
    opd_va = opd_sec.vaddr if opd_sec else 0
    opd_end = opd_va + len(opd_bytes)

    def _deref_opd(va: int) -> int:
        if opd_bytes and opd_va <= va <= opd_end - 8:
            off = va - opd_va
            if is_64:
                code_va = struct.unpack_from(bo + "Q", opd_bytes, off)[0]
            else:
                # HP-UX ELF32 .opd descriptors store 64-bit code pointer in first 8 bytes
                code_va = struct.unpack_from(bo + "Q", opd_bytes, off)[0]
            if text_va <= code_va < text_end:
                return code_va
        return va

    exports: Dict[str, int] = {}
    va_to_sym: Dict[int, str] = {}
    starts_set = set()

    for sym_list in (symtab_syms, dynsyms):
        for nm, st_val, _st_sz, st_info, st_shndx in sym_list:
            if not nm or not st_val or st_shndx == 0:
                continue
            stype = st_info & 0xF
            code_va = _deref_opd(st_val)
            in_code = (text_va <= code_va < text_end) or (bortext_va <= code_va < bortext_end)
            if stype == 2 or (stype == 0 and in_code):  # STT_FUNC or code label
                if in_code:
                    exports.setdefault(nm, code_va)
                    va_to_sym.setdefault(code_va, nm)
                    if text_va <= code_va < text_end:
                        starts_set.add(code_va)

    # Parse .IA_64.unwind (exact function ranges even in stripped IA-64 binaries!)
    unwind_sec = sec_by_name.get(".IA_64.unwind")
    unwind_bytes = _sec_bytes(unwind_sec)
    unwind_count = 0
    if unwind_bytes and text_size > 0:
        u_entsz = 24 if is_64 else 12
        u_fmt = bo + ("QQQ" if is_64 else "III")
        seg_base = exec_seg_base if exec_seg_base is not None else (text_va & ~0xFFFFFF)
        for off in range(0, len(unwind_bytes) - u_entsz + 1, u_entsz):
            u_start, u_end, _u_info = struct.unpack_from(u_fmt, unwind_bytes, off)
            if u_end <= u_start:
                continue
            cand = u_start if (text_va <= u_start < text_end) else (seg_base + u_start)
            if text_va <= cand < text_end:
                starts_set.add(cand)
                unwind_count += 1

    if text_va <= e_entry < text_end:
        starts_set.add(e_entry)

    # Parse .rela.plt + .plt -> map BOTH PLT descriptor VAs and .bortext trampoline VAs to imported names
    plt_map: Dict[int, str] = {}
    rela_plt_sec = sec_by_name.get(".rela.plt")
    plt_sec = sec_by_name.get(".plt")
    plt_bytes = _sec_bytes(plt_sec)
    plt_va = plt_sec.vaddr if plt_sec else 0
    plt_end = plt_va + len(plt_bytes)
    if rela_plt_sec is not None and dynsyms:
        rbytes = _sec_bytes(rela_plt_sec)
        r_entsz = rela_plt_sec.entsize or (24 if is_64 else 12)
        for off in range(0, len(rbytes) - r_entsz + 1, r_entsz):
            if is_64:
                r_off, r_info, _r_add = struct.unpack_from(bo + "QQq", rbytes, off)
                sym_idx = r_info >> 32
            else:
                r_off, r_info, _r_add = struct.unpack_from(bo + "IIi", rbytes, off)
                sym_idx = r_info >> 8
            if 0 <= sym_idx < len(dynsyms):
                sname = dynsyms[sym_idx][0]
                if sname:
                    plt_map[r_off] = sname
                    # Resolve HP-UX .plt descriptor -> .bortext stub VA (first 8 bytes of 16B descriptor)
                    if plt_bytes and plt_va <= r_off <= plt_end - 8:
                        stub_va = struct.unpack_from(bo + "Q", plt_bytes, r_off - plt_va)[0]
                        if stub_va and ((bortext_va <= stub_va < bortext_end) or (text_va <= stub_va < text_end)):
                            plt_map[stub_va] = sname

    # S120-GAP-4B: Resolve HP-UX IA-64 32-byte `.text` import veneers (e.g. ClearCase
    # libatriasquidcore.so) where bundle0 begins with `addl r15 = imm22, gp` (`r1=15, r3=1`)
    # computing `plt_slot = gp + imm22` (`gp` read pure-stdlib from `.dynamic` DT_PLTGOT=3).
    gp_val = 0
    dyn_sec = sec_by_name.get(".dynamic")
    dyn_bytes = _sec_bytes(dyn_sec)
    if dyn_bytes:
        d_entsz = 16 if is_64 else 8
        d_fmt = bo + ("QQ" if is_64 else "II")
        for off in range(0, len(dyn_bytes) - d_entsz + 1, d_entsz):
            d_tag, d_val = struct.unpack_from(d_fmt, dyn_bytes, off)
            if d_tag == 0:
                break
            if d_tag == 3:  # DT_PLTGOT
                gp_val = int(d_val)
                break
    text_bytes = _sec_bytes(text_sec)
    if gp_val and plt_map and text_bytes and len(text_bytes) >= 32:
        addr_mask = 0xFFFFFFFFFFFFFFFF if is_64 else 0xFFFFFFFF
        for off in range(0, len(text_bytes) - 31, 16):
            lo0, hi0 = struct.unpack_from("<QQ", text_bytes, off)
            tmpl0 = lo0 & 0x1F
            # Slot 0 of M-unit-first bundle (MII/MMI/MFI/MIB/MBB/MFB: tmpl in 0x00..0x17 except 0x04..0x07)
            if tmpl0 > 0x17 or tmpl0 in (0x04, 0x05, 0x06, 0x07):
                continue
            s0 = (lo0 >> 5) & ((1 << 41) - 1)
            if ((s0 >> 37) & 0xF) != 0x9:  # addl
                continue
            if ((s0 >> 6) & 0x7F) != 15 or ((s0 >> 20) & 0x3) != 1:  # r15, gp
                continue
            imm22 = (
                (((s0 >> 36) & 1) << 21)
                | (((s0 >> 22) & 0x1F) << 16)
                | (((s0 >> 27) & 0x1FF) << 7)
                | ((s0 >> 13) & 0x7F)
            )
            slot_va = (gp_val + _sign_extend(imm22, 22)) & addr_mask
            sname = plt_map.get(slot_va)
            if not sname:
                continue
            # Confirm second bundle ends with indirect branch `br b6` (B-slot op=0, x6=0x20)
            lo1, hi1 = struct.unpack_from("<QQ", text_bytes, off + 16)
            tmpl1 = lo1 & 0x1F
            bslots1 = _B_SLOTS_BY_TEMPLATE.get(tmpl1)
            if not bslots1:
                continue
            has_br_b6 = False
            for sidx in bslots1:
                if sidx == 0:
                    sb = (lo1 >> 5) & ((1 << 41) - 1)
                elif sidx == 1:
                    sb = ((lo1 >> 46) | ((hi1 & ((1 << 23) - 1)) << 18)) & ((1 << 41) - 1)
                else:
                    sb = (hi1 >> 23) & ((1 << 41) - 1)
                if ((sb >> 37) & 0xF) == 0 and ((sb >> 27) & 0x3F) == 0x20 and ((sb >> 13) & 0x7) == 6:
                    has_br_b6 = True
                    break
            if has_br_b6:
                plt_map[text_va + off] = sname

    # Extract strings from read-only and initialized data sections
    from ablation.analyzers.binary_context import _extract_strings_into

    strings: Dict[int, str] = {}
    for sname in (".rodata", ".rodata1", ".data", ".sdata", ".data1", ".data.rel.ro"):
        sec = sec_by_name.get(sname)
        sb = _sec_bytes(sec)
        if sb and sec is not None:
            _extract_strings_into(sb, sec.vaddr, strings)

    func_starts = sorted(starts_set)

    # S118-GAP-2B: Resolve .rela.text R_IA64_PCREL21B (121) / R_IA64_PCREL60B (126) on
    # relocatable IA-64 ET_REL objects and kernel modules (e.g. HP-UX ibmlb_kmod).
    is_et_rel = (_etype == 1)
    call_edges: List[Tuple[int, int, str]] = []
    reloc_bundles: set[int] = set()
    rela_text_sec = sec_by_name.get(".rela.text")
    if rela_text_sec is not None and (is_et_rel or not plt_map):
        r_sym_list = _read_symtab(sections[rela_text_sec.link]) if (0 < rela_text_sec.link < len(sections)) else (symtab_syms or dynsyms)
        text_shndx = next((idx for idx, s in enumerate(sections) if s is text_sec), -1)
        rbytes = _sec_bytes(rela_text_sec)
        r_entsz = rela_text_sec.entsize or (24 if is_64 else 12)
        ext_base = 0xFFFFFFFE00000000 if is_64 else 0xFE000000
        ext_va_by_name: Dict[str, int] = {}
        for off in range(0, len(rbytes) - r_entsz + 1, r_entsz):
            if is_64:
                r_off, r_info, _r_add = struct.unpack_from(bo + "QQq", rbytes, off)
                sym_idx = r_info >> 32
                r_type = r_info & 0xFFFFFFFF
            else:
                r_off, r_info, _r_add = struct.unpack_from(bo + "IIi", rbytes, off)
                sym_idx = r_info >> 8
                r_type = r_info & 0xFF
            if r_type not in (121, 126):  # R_IA64_PCREL21B (0x79), R_IA64_PCREL60B (0x7E)
                continue
            if not (0 <= sym_idx < len(r_sym_list)):
                continue
            snm, sval, _ssz, _sinfo, sshndx = r_sym_list[sym_idx]
            if not snm:
                continue
            bundle_va = (text_va + (r_off & ~0xF)) if is_et_rel else (r_off & ~0xF)
            owner = func_starts[bisect.bisect_right(func_starts, bundle_va) - 1] if func_starts and func_starts[0] <= bundle_va else bundle_va
            if sshndx == text_shndx and text_shndx > 0:
                tgt = text_va + sval
                reloc_bundles.add(bundle_va)
                call_edges.append((owner, tgt, snm))
            elif sshndx == 0:
                tva = ext_va_by_name.get(snm)
                if tva is None:
                    tva = ext_base + len(ext_va_by_name) * 16
                    ext_va_by_name[snm] = tva
                    plt_map[tva] = snm
                reloc_bundles.add(bundle_va)
                call_edges.append((owner, tva, snm))

    # Scan .text 16-byte bundles for br.call (B-unit op=5) and brl.call (MLX X-unit op=0xD)
    text_bytes = _sec_bytes(text_sec)
    if text_bytes:
        for off in range(0, len(text_bytes) - 15, 16):
            lo, hi = struct.unpack_from("<QQ", text_bytes, off)
            tmpl = lo & 0x1F
            bva = text_va + off
            if bva in reloc_bundles:
                continue

            # MLX template (0x04 / 0x05): check X-slot brl.call (op == 0xD)
            if tmpl in (0x04, 0x05):
                x_bits = (hi >> 23) & ((1 << 41) - 1)
                if ((x_bits >> 37) & 0xF) == 0xD:
                    l_bits = ((lo >> 46) | ((hi & ((1 << 23) - 1)) << 18)) & ((1 << 41) - 1)
                    i_bit = (x_bits >> 36) & 1
                    imm20b = (x_bits >> 13) & 0xFFFFF
                    imm39 = (l_bits >> 2) & ((1 << 39) - 1)
                    delta = _sign_extend((i_bit << 59) | (imm39 << 20) | imm20b, 60) << 4
                    if is_et_rel and delta == 0:
                        continue
                    tgt = (bva + delta) & 0xFFFFFFFFFFFFFFFF
                    owner = func_starts[bisect.bisect_right(func_starts, bva) - 1] if func_starts and func_starts[0] <= bva else bva
                    lbl = plt_map.get(tgt) or va_to_sym.get(tgt) or f"sub_{tgt:08x}"
                    call_edges.append((owner, tgt, lbl))
                continue

            bslots = _B_SLOTS_BY_TEMPLATE.get(tmpl)
            if not bslots:
                continue
            for sidx in bslots:
                if sidx == 0:
                    s = (lo >> 5) & ((1 << 41) - 1)
                elif sidx == 1:
                    s = ((lo >> 46) | ((hi & ((1 << 23) - 1)) << 18)) & ((1 << 41) - 1)
                else:
                    s = (hi >> 23) & ((1 << 41) - 1)
                if ((s >> 37) & 0xF) == 5:  # br.call
                    imm20b = (s >> 13) & 0xFFFFF
                    sign = (s >> 36) & 1
                    delta = _sign_extend((sign << 20) | imm20b, 21) << 4
                    if is_et_rel and delta == 0:
                        continue
                    tgt = (bva + delta) & 0xFFFFFFFFFFFFFFFF
                    owner = func_starts[bisect.bisect_right(func_starts, bva) - 1] if func_starts and func_starts[0] <= bva else bva
                    lbl = plt_map.get(tgt) or va_to_sym.get(tgt) or f"sub_{tgt:08x}"
                    call_edges.append((owner, tgt, lbl))

    return Ia64ElfImage(
        source=source,
        is_64=is_64,
        endian=endian,
        entry=e_entry,
        base_va=base_va,
        text_va=text_va,
        text_off=text_off,
        text_size=text_size,
        sections=sections,
        func_starts=func_starts,
        unwind_count=unwind_count,
        exports=exports,
        plt=plt_map,
        strings=strings,
        call_edges=call_edges,
    )
