"""Pure-stdlib DEC Alpha AXP (EV4/EV5/EV6) 32-bit instruction decoder.

Decodes fixed-width 32-bit little-endian Alpha AXP instructions across memory,
branch, integer arithmetic/logical/shift/multiply, IEEE and VAX floating-point,
jump, PALcode, and byte/word/multimedia extension formats without external
disassembler dependencies. Unsupported words remain explicit ``.long`` entries
with ``is_unknown=True``.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Optional

INT_REG_NAMES: tuple[str, ...] = (
    "v0", "t0", "t1", "t2", "t3", "t4", "t5", "t6",
    "t7", "s0", "s1", "s2", "s3", "s4", "s5", "fp",
    "a0", "a1", "a2", "a3", "a4", "a5", "t8", "t9",
    "t10", "t11", "ra", "pv", "at", "gp", "sp", "zero",
)

FP_REG_NAMES: tuple[str, ...] = tuple(f"f{i}" for i in range(32))

PAL_CODES: dict[int, str] = {
    0x00: "halt",
    0x01: "cflush",
    0x02: "draina",
    0x80: "bpt",
    0x81: "bugchk",
    0x83: "callsys",
    0x86: "imb",
    0x9E: "rduniq",
    0x9F: "wruniq",
    0xAA: "gentrap",
    0xAD: "nphalt",
}

MEM_OPCODES: dict[int, tuple[str, bool]] = {
    0x08: ("lda", False),
    0x09: ("ldah", False),
    0x0A: ("ldbu", False),
    0x0B: ("ldq_u", False),
    0x0C: ("ldwu", False),
    0x0D: ("stw", False),
    0x0E: ("stb", False),
    0x0F: ("stq_u", False),
    0x20: ("ldf", True),
    0x21: ("ldg", True),
    0x22: ("lds", True),
    0x23: ("ldt", True),
    0x24: ("stf", True),
    0x25: ("stg", True),
    0x26: ("sts", True),
    0x27: ("stt", True),
    0x28: ("ldl", False),
    0x29: ("ldq", False),
    0x2A: ("ldl_l", False),
    0x2B: ("ldq_l", False),
    0x2C: ("stl", False),
    0x2D: ("stq", False),
    0x2E: ("stl_c", False),
    0x2F: ("stq_c", False),
}

BRANCH_OPCODES: dict[int, tuple[str, bool]] = {
    0x30: ("br", False),
    0x31: ("fbeq", True),
    0x32: ("fblt", True),
    0x33: ("fble", True),
    0x34: ("bsr", False),
    0x35: ("fbne", True),
    0x36: ("fbge", True),
    0x37: ("fbgt", True),
    0x38: ("blbc", False),
    0x39: ("beq", False),
    0x3A: ("blt", False),
    0x3B: ("ble", False),
    0x3C: ("blbs", False),
    0x3D: ("bne", False),
    0x3E: ("bge", False),
    0x3F: ("bgt", False),
}

# Opcode 0x10: Integer Arithmetic (INTA)
INTA_FUNCS: dict[int, str] = {
    0x00: "addl",
    0x02: "s4addl",
    0x09: "subl",
    0x0B: "s4subl",
    0x0F: "cmpbge",
    0x12: "s8addl",
    0x1B: "s8subl",
    0x1D: "cmpult",
    0x20: "addq",
    0x22: "s4addq",
    0x29: "subq",
    0x2B: "s4subq",
    0x2D: "cmpeq",
    0x32: "s8addq",
    0x3B: "s8subq",
    0x3D: "cmpule",
    0x40: "addl/v",
    0x49: "subl/v",
    0x4D: "cmplt",
    0x60: "addq/v",
    0x69: "subq/v",
    0x6D: "cmple",
}

# Opcode 0x11: Integer Logical & Conditional Move (INTL)
INTL_FUNCS: dict[int, str] = {
    0x00: "and",
    0x08: "bic",
    0x14: "cmovlbs",
    0x16: "cmovlbc",
    0x20: "bis",
    0x24: "cmoveq",
    0x26: "cmovne",
    0x28: "ornot",
    0x40: "xor",
    0x44: "cmovlt",
    0x46: "cmovge",
    0x48: "eqv",
    0x61: "amask",
    0x64: "cmovle",
    0x66: "cmovgt",
    0x6C: "implver",
}

# Opcode 0x12: Integer Shift & Byte Manipulation (INTS)
INTS_FUNCS: dict[int, str] = {
    0x02: "mskbl",
    0x06: "extbl",
    0x0B: "insbl",
    0x12: "mskwl",
    0x16: "extwl",
    0x1B: "inswl",
    0x22: "mskll",
    0x26: "extll",
    0x2B: "insll",
    0x30: "zap",
    0x31: "zapnot",
    0x32: "mskql",
    0x34: "srl",
    0x36: "extql",
    0x39: "sll",
    0x3B: "insql",
    0x3C: "sra",
    0x52: "mskwh",
    0x57: "inswh",
    0x5A: "extwh",
    0x62: "msklh",
    0x67: "inslh",
    0x6A: "extlh",
    0x72: "mskqh",
    0x77: "insqh",
    0x7A: "extqh",
}

# Opcode 0x13: Integer Multiply (INTM)
INTM_FUNCS: dict[int, str] = {
    0x00: "mull",
    0x20: "mulq",
    0x30: "umulh",
    0x40: "mull/v",
    0x60: "mulq/v",
}

# Opcode 0x14: Integer-to-FP and Square Root (ITFP, EV6)
ITFP_BASE_OPS: dict[int, tuple[str, bool]] = {
    0x04: ("itofs", True),
    0x0A: ("sqrtf", False),
    0x0B: ("sqrts", False),
    0x14: ("itoff", True),
    0x24: ("itoft", True),
    0x2A: ("sqrtg", False),
    0x2B: ("sqrtt", False),
}

# Opcode 0x15: VAX Floating-Point (FLTV) base op in bits [10:5] (0x3F)
FLTV_BASE_OPS: dict[int, tuple[str, bool]] = {
    0x00: ("addf", False),
    0x01: ("subf", False),
    0x02: ("mulf", False),
    0x03: ("divf", False),
    0x1E: ("cvtdg", True),
    0x20: ("addg", False),
    0x21: ("subg", False),
    0x22: ("mulg", False),
    0x23: ("divg", False),
    0x25: ("cmpgeq", False),
    0x26: ("cmpglt", False),
    0x27: ("cmpgle", False),
    0x2C: ("cvtgf", True),
    0x2D: ("cvtgd", True),
    0x2F: ("cvtgq", True),
    0x3C: ("cvtqf", True),
    0x3E: ("cvtqg", True),
}

# Opcode 0x16: IEEE Floating-Point (FLTI) base op in bits [10:5] (0x3F)
FLTI_BASE_OPS: dict[int, tuple[str, bool]] = {
    0x00: ("adds", False),
    0x01: ("subs", False),
    0x02: ("muls", False),
    0x03: ("divs", False),
    0x20: ("addt", False),
    0x21: ("subt", False),
    0x22: ("mult", False),
    0x23: ("divt", False),
    0x24: ("cmptun", False),
    0x25: ("cmpteq", False),
    0x26: ("cmptlt", False),
    0x27: ("cmptle", False),
    0x2C: ("cvtts", True),
    0x2F: ("cvttq", True),
    0x3C: ("cvtqs", True),
    0x3E: ("cvtqt", True),
}

# IEEE FP trap/rounding qualifiers in bits [15:11] of 11-bit function field (fn >> 6)
# bits 4..2 = trapping mode, bits 1..0 = rounding mode (0=c, 1=m, 2=normal, 3=d)
IEEE_TRAP_MODES: dict[int, str] = {
    0: "",
    1: "u",
    4: "s",
    5: "su",
    7: "sui",
}

IEEE_CVT_TRAP_MODES: dict[int, str] = {
    0: "",
    1: "v",
    4: "s",
    5: "sv",
    7: "svi",
}

IEEE_ROUND_MODES: dict[int, str] = {
    0: "c",
    1: "m",
    2: "",
    3: "d",
}

VAX_TRAP_MODES: dict[int, str] = {
    0: "",
    1: "u",
    4: "s",
    5: "su",
}

VAX_ROUND_MODES: dict[int, str] = {
    0: "c",
    2: "",
}

# Opcode 0x17: Floating-Point Operate (FLTL)
FLTL_FUNCS: dict[int, tuple[str, bool]] = {
    0x010: ("cvtlq", True),
    0x020: ("cpys", False),
    0x021: ("cpysn", False),
    0x022: ("cpyse", False),
    0x024: ("mt_fpcr", False),
    0x025: ("mf_fpcr", False),
    0x02A: ("fcmoveq", False),
    0x02B: ("fcmovne", False),
    0x02C: ("fcmovlt", False),
    0x02D: ("fcmovge", False),
    0x02E: ("fcmovle", False),
    0x02F: ("fcmovgt", False),
    0x030: ("cvtql", True),
    0x130: ("cvtql/v", True),
    0x530: ("cvtql/sv", True),
}

# Opcode 0x18: Miscellaneous Memory (MISC)
MISC_FUNCS: dict[int, tuple[str, str]] = {
    0x0000: ("trapb", "none"),
    0x0400: ("excb", "none"),
    0x4000: ("mb", "none"),
    0x4400: ("wmb", "none"),
    0x8000: ("fetch", "mem_rb"),
    0xA000: ("fetch_m", "mem_rb"),
    0xC000: ("rpcc", "ra"),
    0xE000: ("rc", "ra"),
    0xE800: ("ecb", "mem_rb"),
    0xF000: ("rs", "ra"),
    0xF800: ("wh64", "mem_rb"),
}

# Opcode 0x1A: Jump (JMP)
JMP_HINTS: dict[int, str] = {
    0: "jmp",
    1: "jsr",
    2: "ret",
    3: "jsr_coroutine",
}

# Opcode 0x1C: Byte/Word/Multimedia/FP-to-Int (FPTI)
FPTI_FUNCS: dict[int, tuple[str, str]] = {
    0x00: ("sextb", "unary_rb_rc"),
    0x01: ("sextw", "unary_rb_rc"),
    0x30: ("ctpop", "unary_rb_rc"),
    0x31: ("perr", "binary_int"),
    0x32: ("ctlz", "unary_rb_rc"),
    0x33: ("cttz", "unary_rb_rc"),
    0x34: ("unpkbw", "unary_rb_rc"),
    0x35: ("unpkbl", "unary_rb_rc"),
    0x36: ("pkwb", "unary_rb_rc"),
    0x37: ("pklb", "unary_rb_rc"),
    0x38: ("minsb8", "binary_int"),
    0x39: ("minsw4", "binary_int"),
    0x3A: ("minub8", "binary_int"),
    0x3B: ("minuw4", "binary_int"),
    0x3C: ("maxub8", "binary_int"),
    0x3D: ("maxuw4", "binary_int"),
    0x3E: ("maxsb8", "binary_int"),
    0x3F: ("maxsw4", "binary_int"),
    0x70: ("ftoit", "fp_to_int"),
    0x78: ("ftois", "fp_to_int"),
}


def _sign16(val: int) -> int:
    return val - 0x10000 if (val & 0x8000) else val


def _sign21(val: int) -> int:
    return val - 0x200000 if (val & 0x100000) else val


@dataclass(frozen=True)
class AlphaInstruction:
    va: int
    raw: int
    opcode: int
    mnemonic: str
    operands: str
    ra: Optional[int] = None
    rb: Optional[int] = None
    rc: Optional[int] = None
    imm: Optional[int] = None
    target_va: Optional[int] = None
    is_call: bool = False
    is_direct_call: bool = False
    is_indirect_call: bool = False
    is_branch: bool = False
    is_return: bool = False
    is_unknown: bool = False

    @property
    def text(self) -> str:
        return f"{self.mnemonic} {self.operands}".strip() if self.operands else self.mnemonic

    def to_dict(self) -> dict:
        return {
            "va": self.va,
            "raw": self.raw,
            "opcode": self.opcode,
            "mnemonic": self.mnemonic,
            "operands": self.operands,
            "text": self.text,
            "ra": self.ra,
            "rb": self.rb,
            "rc": self.rc,
            "imm": self.imm,
            "target_va": self.target_va,
            "is_call": self.is_call,
            "is_direct_call": self.is_direct_call,
            "is_indirect_call": self.is_indirect_call,
            "is_branch": self.is_branch,
            "is_return": self.is_return,
            "is_unknown": self.is_unknown,
        }


class AlphaDecoder:
    """Stateless pure-stdlib decoder for DEC Alpha AXP 32-bit instructions."""

    def decode(self, word: int, va: int = 0) -> AlphaInstruction:
        w = word & 0xFFFFFFFF
        op = (w >> 26) & 0x3F
        ra = (w >> 21) & 0x1F
        rb = (w >> 16) & 0x1F
        rc = w & 0x1F

        # 1. CALL_PAL (0x00)
        if op == 0x00:
            pal_fn = w & 0x03FFFFFF
            pal_name = PAL_CODES.get(pal_fn, f"{pal_fn:#x}")
            return AlphaInstruction(
                va=va, raw=w, opcode=op, mnemonic="call_pal", operands=pal_name, imm=pal_fn
            )

        # 2. Memory format (0x08..0x0F, 0x20..0x2F)
        if op in MEM_OPCODES:
            mnem, is_fp = MEM_OPCODES[op]
            disp = _sign16(w & 0xFFFF)
            ra_name = FP_REG_NAMES[ra] if is_fp else INT_REG_NAMES[ra]
            rb_name = INT_REG_NAMES[rb]
            return AlphaInstruction(
                va=va, raw=w, opcode=op, mnemonic=mnem,
                operands=f"{ra_name}, {disp}({rb_name})",
                ra=ra, rb=rb, imm=disp,
            )

        # 3. Branch format (0x30..0x3F)
        if op in BRANCH_OPCODES:
            mnem, is_fp = BRANCH_OPCODES[op]
            disp = _sign21(w & 0x1FFFFF)
            target = (va + 4) + (disp << 2)
            ra_name = FP_REG_NAMES[ra] if is_fp else INT_REG_NAMES[ra]
            is_bsr = op == 0x34 or (op == 0x30 and ra != 31)
            return AlphaInstruction(
                va=va, raw=w, opcode=op, mnemonic=mnem,
                operands=f"{ra_name}, {target:#x}",
                ra=ra, imm=disp, target_va=target,
                is_call=is_bsr,
                is_direct_call=is_bsr,
                is_branch=not is_bsr,
            )

        # 4. Integer Operate formats (0x10..0x13)
        if op in (0x10, 0x11, 0x12, 0x13):
            fn = (w >> 5) & 0x7F
            is_lit = bool((w >> 12) & 1)
            table = (
                INTA_FUNCS if op == 0x10
                else INTL_FUNCS if op == 0x11
                else INTS_FUNCS if op == 0x12
                else INTM_FUNCS
            )
            mnem = table.get(fn)
            if mnem is not None:
                if is_lit:
                    lit = (w >> 13) & 0xFF
                    return AlphaInstruction(
                        va=va, raw=w, opcode=op, mnemonic=mnem,
                        operands=f"{INT_REG_NAMES[ra]}, {lit:#x}, {INT_REG_NAMES[rc]}",
                        ra=ra, rc=rc, imm=lit,
                    )
                return AlphaInstruction(
                    va=va, raw=w, opcode=op, mnemonic=mnem,
                    operands=f"{INT_REG_NAMES[ra]}, {INT_REG_NAMES[rb]}, {INT_REG_NAMES[rc]}",
                    ra=ra, rb=rb, rc=rc,
                )

        # 5. ITFP (0x14)
        if op == 0x14:
            fn11 = (w >> 5) & 0x7FF
            base = fn11 & 0x3F
            if base in ITFP_BASE_OPS:
                base_mnem, is_int_src = ITFP_BASE_OPS[base]
                if is_int_src:
                    return AlphaInstruction(
                        va=va, raw=w, opcode=op, mnemonic=base_mnem,
                        operands=f"{INT_REG_NAMES[ra]}, {FP_REG_NAMES[rc]}",
                        ra=ra, rc=rc,
                    )
                qual = self._ieee_suffix(fn11 >> 6, is_cvt=False)
                if qual is not None:
                    return AlphaInstruction(
                        va=va, raw=w, opcode=op, mnemonic=f"{base_mnem}{qual}",
                        operands=f"{FP_REG_NAMES[rb]}, {FP_REG_NAMES[rc]}",
                        rb=rb, rc=rc,
                    )

        # 6. VAX Floating-Point (0x15)
        if op == 0x15:
            fn11 = (w >> 5) & 0x7FF
            base = fn11 & 0x3F
            if base in FLTV_BASE_OPS:
                base_mnem, is_unary = FLTV_BASE_OPS[base]
                qual = self._vax_suffix(fn11 >> 6)
                if qual is not None:
                    ops = (
                        f"{FP_REG_NAMES[rb]}, {FP_REG_NAMES[rc]}"
                        if is_unary
                        else f"{FP_REG_NAMES[ra]}, {FP_REG_NAMES[rb]}, {FP_REG_NAMES[rc]}"
                    )
                    return AlphaInstruction(
                        va=va, raw=w, opcode=op, mnemonic=f"{base_mnem}{qual}",
                        operands=ops, ra=None if is_unary else ra, rb=rb, rc=rc,
                    )

        # 7. IEEE Floating-Point (0x16)
        if op == 0x16:
            fn11 = (w >> 5) & 0x7FF
            base = fn11 & 0x3F
            if base in FLTI_BASE_OPS:
                base_mnem, is_unary = FLTI_BASE_OPS[base]
                qual = self._ieee_suffix(fn11 >> 6, is_cvt=(base == 0x2F))
                if qual is not None:
                    ops = (
                        f"{FP_REG_NAMES[rb]}, {FP_REG_NAMES[rc]}"
                        if is_unary
                        else f"{FP_REG_NAMES[ra]}, {FP_REG_NAMES[rb]}, {FP_REG_NAMES[rc]}"
                    )
                    return AlphaInstruction(
                        va=va, raw=w, opcode=op, mnemonic=f"{base_mnem}{qual}",
                        operands=ops, ra=None if is_unary else ra, rb=rb, rc=rc,
                    )

        # 8. Floating-Point Operate (0x17)
        if op == 0x17:
            fn11 = (w >> 5) & 0x7FF
            if fn11 in FLTL_FUNCS:
                mnem, is_unary = FLTL_FUNCS[fn11]
                if mnem in ("mt_fpcr", "mf_fpcr"):
                    return AlphaInstruction(
                        va=va, raw=w, opcode=op, mnemonic=mnem,
                        operands=FP_REG_NAMES[ra], ra=ra,
                    )
                ops = (
                    f"{FP_REG_NAMES[rb]}, {FP_REG_NAMES[rc]}"
                    if is_unary
                    else f"{FP_REG_NAMES[ra]}, {FP_REG_NAMES[rb]}, {FP_REG_NAMES[rc]}"
                )
                return AlphaInstruction(
                    va=va, raw=w, opcode=op, mnemonic=mnem,
                    operands=ops, ra=None if is_unary else ra, rb=rb, rc=rc,
                )

        # 9. Miscellaneous Memory (0x18)
        if op == 0x18:
            fn16 = w & 0xFFFF
            if fn16 in MISC_FUNCS:
                mnem, kind = MISC_FUNCS[fn16]
                if kind == "none":
                    ops = ""
                elif kind == "ra":
                    ops = INT_REG_NAMES[ra]
                else:
                    ops = f"0({INT_REG_NAMES[rb]})"
                return AlphaInstruction(
                    va=va, raw=w, opcode=op, mnemonic=mnem, operands=ops,
                    ra=ra if kind == "ra" else None,
                    rb=rb if kind == "mem_rb" else None,
                    imm=fn16,
                )

        # 10. Jump (0x1A)
        if op == 0x1A:
            hint_kind = (w >> 14) & 3
            hint_disp = w & 0x3FFF
            mnem = JMP_HINTS[hint_kind]
            is_jsr = hint_kind in (1, 3)
            is_ret = hint_kind == 2
            return AlphaInstruction(
                va=va, raw=w, opcode=op, mnemonic=mnem,
                operands=f"{INT_REG_NAMES[ra]}, ({INT_REG_NAMES[rb]}), {hint_disp:#x}",
                ra=ra, rb=rb, imm=hint_disp,
                is_call=is_jsr,
                is_indirect_call=is_jsr,
                is_branch=(hint_kind == 0),
                is_return=is_ret,
            )

        # 11. Extension / FPTI (0x1C)
        if op == 0x1C:
            fn = (w >> 5) & 0x7F
            is_lit = bool((w >> 12) & 1)
            if fn in FPTI_FUNCS:
                mnem, kind = FPTI_FUNCS[fn]
                if kind == "unary_rb_rc":
                    if is_lit:
                        lit = (w >> 13) & 0xFF
                        return AlphaInstruction(
                            va=va, raw=w, opcode=op, mnemonic=mnem,
                            operands=f"{lit:#x}, {INT_REG_NAMES[rc]}",
                            rc=rc, imm=lit,
                        )
                    return AlphaInstruction(
                        va=va, raw=w, opcode=op, mnemonic=mnem,
                        operands=f"{INT_REG_NAMES[rb]}, {INT_REG_NAMES[rc]}",
                        rb=rb, rc=rc,
                    )
                if kind == "fp_to_int":
                    return AlphaInstruction(
                        va=va, raw=w, opcode=op, mnemonic=mnem,
                        operands=f"{FP_REG_NAMES[ra]}, {INT_REG_NAMES[rc]}",
                        ra=ra, rc=rc,
                    )
                if is_lit:
                    lit = (w >> 13) & 0xFF
                    return AlphaInstruction(
                        va=va, raw=w, opcode=op, mnemonic=mnem,
                        operands=f"{INT_REG_NAMES[ra]}, {lit:#x}, {INT_REG_NAMES[rc]}",
                        ra=ra, rc=rc, imm=lit,
                    )
                return AlphaInstruction(
                    va=va, raw=w, opcode=op, mnemonic=mnem,
                    operands=f"{INT_REG_NAMES[ra]}, {INT_REG_NAMES[rb]}, {INT_REG_NAMES[rc]}",
                    ra=ra, rb=rb, rc=rc,
                )

        return AlphaInstruction(
            va=va, raw=w, opcode=op, mnemonic=".long", operands=f"{w:#010x}", is_unknown=True
        )

    @staticmethod
    def _ieee_suffix(mod5: int, is_cvt: bool) -> Optional[str]:
        trap_bits = (mod5 >> 2) & 0x7
        rnd_bits = mod5 & 0x3
        trap_map = IEEE_CVT_TRAP_MODES if is_cvt else IEEE_TRAP_MODES
        t_str = trap_map.get(trap_bits)
        r_str = IEEE_ROUND_MODES.get(rnd_bits)
        if t_str is None or r_str is None:
            return None
        comb = f"{t_str}{r_str}"
        return f"/{comb}" if comb else ""

    @staticmethod
    def _vax_suffix(mod5: int) -> Optional[str]:
        trap_bits = (mod5 >> 2) & 0x7
        rnd_bits = mod5 & 0x3
        t_str = VAX_TRAP_MODES.get(trap_bits)
        r_str = VAX_ROUND_MODES.get(rnd_bits)
        if t_str is None or r_str is None:
            return None
        comb = f"{t_str}{r_str}"
        return f"/{comb}" if comb else ""
