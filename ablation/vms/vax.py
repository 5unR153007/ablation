"""Pure-stdlib DEC VAX CISC instruction and procedure-mask decoder.

Implements variable-length DEC VAX instruction decoding across all 16 VAX
addressing modes, 1-byte (``0x00..0xFC``) and 2-byte (``0xFD``-prefixed)
opcodes, 16-bit OpenVMS VAX procedure entry register masks, and inline
``CASEB``/``CASEW``/``CASEL`` displacement tables without external dependencies.
"""
from __future__ import annotations

from dataclasses import dataclass
import struct
from typing import Optional

VAX_REG_NAMES: tuple[str, ...] = (
    "r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7",
    "r8", "r9", "r10", "r11", "ap", "fp", "sp", "pc",
)

TYPE_SIZES: dict[str, int] = {
    "b": 1,
    "w": 2,
    "l": 4,
    "f": 4,
    "q": 8,
    "d": 8,
    "g": 8,
    "o": 16,
    "h": 16,
}

# 1-byte VAX opcode table: opcode -> (mnemonic, operand_specs, flags)
# operand_specs entries:
#   "bb" / "bw" : signed 8-bit / 16-bit PC-relative branch displacement
#   "<acc><typ>": general specifier (acc in r,m,w,a,v; typ in b,w,l,q,o,f,d,g,h)
# flags: "" | "call" | "jsb" | "jmp" | "br" | "cbr" | "ret" | "case"
OPCODES_1B: dict[int, tuple[str, tuple[str, ...], str]] = {
    0x00: ("halt", (), "ret"),
    0x01: ("nop", (), ""),
    0x02: ("rei", (), "ret"),
    0x03: ("bpt", (), ""),
    0x04: ("ret", (), "ret"),
    0x05: ("rsb", (), "ret"),
    0x06: ("ldpctx", (), ""),
    0x07: ("svpctx", (), ""),
    0x08: ("cvtps", ("rw", "ab", "rw", "ab"), ""),
    0x09: ("cvtsp", ("rw", "ab", "rw", "ab"), ""),
    0x0A: ("index", ("rl", "rl", "rl", "rl", "rl", "wl"), ""),
    0x0B: ("crc", ("ab", "rl", "rw", "ab"), ""),
    0x0C: ("prober", ("rb", "rw", "ab"), ""),
    0x0D: ("probew", ("rb", "rw", "ab"), ""),
    0x0E: ("insque", ("ab", "ab"), ""),
    0x0F: ("remque", ("ab", "wl"), ""),
    0x10: ("bsbb", ("bb",), "jsb"),
    0x11: ("brb", ("bb",), "br"),
    0x12: ("bneq", ("bb",), "cbr"),
    0x13: ("beql", ("bb",), "cbr"),
    0x14: ("bgtr", ("bb",), "cbr"),
    0x15: ("bleq", ("bb",), "cbr"),
    0x16: ("jsb", ("ab",), "jsb"),
    0x17: ("jmp", ("ab",), "jmp"),
    0x18: ("bgeq", ("bb",), "cbr"),
    0x19: ("blss", ("bb",), "cbr"),
    0x1A: ("bgtru", ("bb",), "cbr"),
    0x1B: ("blequ", ("bb",), "cbr"),
    0x1C: ("bvc", ("bb",), "cbr"),
    0x1D: ("bvs", ("bb",), "cbr"),
    0x1E: ("bgequ", ("bb",), "cbr"),
    0x1F: ("blssu", ("bb",), "cbr"),
    0x20: ("addp4", ("rw", "ab", "rw", "ab"), ""),
    0x21: ("addp6", ("rw", "ab", "rw", "ab", "rw", "ab"), ""),
    0x22: ("subp4", ("rw", "ab", "rw", "ab"), ""),
    0x23: ("subp6", ("rw", "ab", "rw", "ab", "rw", "ab"), ""),
    0x24: ("cvtpt", ("rw", "ab", "ab", "rw", "ab"), ""),
    0x25: ("mulp", ("rw", "ab", "rw", "ab", "rw", "ab"), ""),
    0x26: ("cvttp", ("rw", "ab", "ab", "rw", "ab"), ""),
    0x27: ("divp", ("rw", "ab", "rw", "ab", "rw", "ab"), ""),
    0x28: ("movc3", ("rw", "ab", "ab"), ""),
    0x29: ("cmpc3", ("rw", "ab", "ab"), ""),
    0x2A: ("scanc", ("rw", "ab", "ab", "rb"), ""),
    0x2B: ("spanc", ("rw", "ab", "ab", "rb"), ""),
    0x2C: ("movc5", ("rw", "ab", "rb", "rw", "ab"), ""),
    0x2D: ("cmpc5", ("rw", "ab", "rb", "rw", "ab"), ""),
    0x2E: ("movtc", ("rw", "ab", "rb", "ab", "rw", "ab"), ""),
    0x2F: ("movtuc", ("rw", "ab", "rb", "ab", "rw", "ab"), ""),
    0x30: ("bsbw", ("bw",), "jsb"),
    0x31: ("brw", ("bw",), "br"),
    0x32: ("cvtwl", ("rw", "wl"), ""),
    0x33: ("cvtwb", ("rw", "wb"), ""),
    0x34: ("movp", ("rw", "ab", "ab"), ""),
    0x35: ("cmpp3", ("rw", "ab", "ab"), ""),
    0x36: ("cvtpl", ("rw", "ab", "wl"), ""),
    0x37: ("cmpp4", ("rw", "ab", "rw", "ab"), ""),
    0x38: ("editpc", ("rw", "ab", "ab", "ab"), ""),
    0x39: ("matchc", ("rw", "ab", "rw", "ab"), ""),
    0x3A: ("locc", ("rb", "rw", "ab"), ""),
    0x3B: ("skpc", ("rb", "rw", "ab"), ""),
    0x3C: ("movzwl", ("rw", "wl"), ""),
    0x3D: ("acbw", ("rw", "rw", "mw", "bw"), "cbr"),
    0x3E: ("movaw", ("aw", "wl"), ""),
    0x3F: ("pushaw", ("aw",), ""),
    0x40: ("addf2", ("rf", "mf"), ""),
    0x41: ("addf3", ("rf", "rf", "wf"), ""),
    0x42: ("subf2", ("rf", "mf"), ""),
    0x43: ("subf3", ("rf", "rf", "wf"), ""),
    0x44: ("mulf2", ("rf", "mf"), ""),
    0x45: ("mulf3", ("rf", "rf", "wf"), ""),
    0x46: ("divf2", ("rf", "mf"), ""),
    0x47: ("divf3", ("rf", "rf", "wf"), ""),
    0x48: ("cvtfb", ("rf", "wb"), ""),
    0x49: ("cvtfw", ("rf", "ww"), ""),
    0x4A: ("cvtfl", ("rf", "wl"), ""),
    0x4B: ("cvtrfl", ("rf", "wl"), ""),
    0x4C: ("cvtbf", ("rb", "wf"), ""),
    0x4D: ("cvtwf", ("rw", "wf"), ""),
    0x4E: ("cvtlf", ("rl", "wf"), ""),
    0x4F: ("acbf", ("rf", "rf", "mf", "bw"), "cbr"),
    0x50: ("movf", ("rf", "wf"), ""),
    0x51: ("cmpf", ("rf", "rf"), ""),
    0x52: ("mnegf", ("rf", "wf"), ""),
    0x53: ("tstf", ("rf",), ""),
    0x54: ("emodf", ("rf", "rb", "rf", "wl", "wf"), ""),
    0x55: ("polyf", ("rf", "rw", "ab"), ""),
    0x56: ("cvtfd", ("rf", "wd"), ""),
    0x58: ("adawi", ("rw", "mw"), ""),
    0x5C: ("insqhi", ("ab", "aq"), ""),
    0x5D: ("insqti", ("ab", "aq"), ""),
    0x5E: ("remqhi", ("aq", "wl"), ""),
    0x5F: ("remqti", ("aq", "wl"), ""),
    0x60: ("addd2", ("rd", "md"), ""),
    0x61: ("addd3", ("rd", "rd", "wd"), ""),
    0x62: ("subd2", ("rd", "md"), ""),
    0x63: ("subd3", ("rd", "rd", "wd"), ""),
    0x64: ("muld2", ("rd", "md"), ""),
    0x65: ("muld3", ("rd", "rd", "wd"), ""),
    0x66: ("divd2", ("rd", "md"), ""),
    0x67: ("divd3", ("rd", "rd", "wd"), ""),
    0x68: ("cvtdb", ("rd", "wb"), ""),
    0x69: ("cvtdw", ("rd", "ww"), ""),
    0x6A: ("cvtdl", ("rd", "wl"), ""),
    0x6B: ("cvtrdl", ("rd", "wl"), ""),
    0x6C: ("cvtbd", ("rb", "wd"), ""),
    0x6D: ("cvtwd", ("rw", "wd"), ""),
    0x6E: ("cvtld", ("rl", "wd"), ""),
    0x6F: ("acbd", ("rd", "rd", "md", "bw"), "cbr"),
    0x70: ("movd", ("rd", "wd"), ""),
    0x71: ("cmpd", ("rd", "rd"), ""),
    0x72: ("mnegd", ("rd", "wd"), ""),
    0x73: ("tstd", ("rd",), ""),
    0x74: ("emodd", ("rd", "rb", "rd", "wl", "wd"), ""),
    0x75: ("polyd", ("rd", "rw", "ab"), ""),
    0x76: ("cvtdf", ("rd", "wf"), ""),
    0x78: ("ashl", ("rb", "rl", "wl"), ""),
    0x79: ("ashq", ("rb", "rq", "wq"), ""),
    0x7A: ("emul", ("rl", "rl", "rl", "wq"), ""),
    0x7B: ("ediv", ("rl", "rq", "wl", "wl"), ""),
    0x7C: ("clrq", ("wq",), ""),
    0x7D: ("movq", ("rq", "wq"), ""),
    0x7E: ("movaq", ("aq", "wl"), ""),
    0x7F: ("pushaq", ("aq",), ""),
    0x80: ("addb2", ("rb", "mb"), ""),
    0x81: ("addb3", ("rb", "rb", "wb"), ""),
    0x82: ("subb2", ("rb", "mb"), ""),
    0x83: ("subb3", ("rb", "rb", "wb"), ""),
    0x84: ("mulb2", ("rb", "mb"), ""),
    0x85: ("mulb3", ("rb", "rb", "wb"), ""),
    0x86: ("divb2", ("rb", "mb"), ""),
    0x87: ("divb3", ("rb", "rb", "wb"), ""),
    0x88: ("bisb2", ("rb", "mb"), ""),
    0x89: ("bisb3", ("rb", "rb", "wb"), ""),
    0x8A: ("bicb2", ("rb", "mb"), ""),
    0x8B: ("bicb3", ("rb", "rb", "wb"), ""),
    0x8C: ("xorb2", ("rb", "mb"), ""),
    0x8D: ("xorb3", ("rb", "rb", "wb"), ""),
    0x8E: ("mnegb", ("rb", "wb"), ""),
    0x8F: ("caseb", ("rb", "rb", "rb"), "case"),
    0x90: ("movb", ("rb", "wb"), ""),
    0x91: ("cmpb", ("rb", "rb"), ""),
    0x92: ("mcomb", ("rb", "wb"), ""),
    0x93: ("bitb", ("rb", "rb"), ""),
    0x94: ("clrb", ("wb",), ""),
    0x95: ("tstb", ("rb",), ""),
    0x96: ("incb", ("mb",), ""),
    0x97: ("decb", ("mb",), ""),
    0x98: ("cvtbl", ("rb", "wl"), ""),
    0x99: ("cvtbw", ("rb", "ww"), ""),
    0x9A: ("movzbl", ("rb", "wl"), ""),
    0x9B: ("movzbw", ("rb", "ww"), ""),
    0x9C: ("rotl", ("rb", "rl", "wl"), ""),
    0x9D: ("acbb", ("rb", "rb", "mb", "bw"), "cbr"),
    0x9E: ("movab", ("ab", "wl"), ""),
    0x9F: ("pushab", ("ab",), ""),
    0xA0: ("addw2", ("rw", "mw"), ""),
    0xA1: ("addw3", ("rw", "rw", "ww"), ""),
    0xA2: ("subw2", ("rw", "mw"), ""),
    0xA3: ("subw3", ("rw", "rw", "ww"), ""),
    0xA4: ("mulw2", ("rw", "mw"), ""),
    0xA5: ("mulw3", ("rw", "rw", "ww"), ""),
    0xA6: ("divw2", ("rw", "mw"), ""),
    0xA7: ("divw3", ("rw", "rw", "ww"), ""),
    0xA8: ("bisw2", ("rw", "mw"), ""),
    0xA9: ("bisw3", ("rw", "rw", "ww"), ""),
    0xAA: ("bicw2", ("rw", "mw"), ""),
    0xAB: ("bicw3", ("rw", "rw", "ww"), ""),
    0xAC: ("xorw2", ("rw", "mw"), ""),
    0xAD: ("xorw3", ("rw", "rw", "ww"), ""),
    0xAE: ("mnegw", ("rw", "ww"), ""),
    0xAF: ("casew", ("rw", "rw", "rw"), "case"),
    0xB0: ("movw", ("rw", "ww"), ""),
    0xB1: ("cmpw", ("rw", "rw"), ""),
    0xB2: ("mcomw", ("rw", "ww"), ""),
    0xB3: ("bitw", ("rw", "rw"), ""),
    0xB4: ("clrw", ("ww",), ""),
    0xB5: ("tstw", ("rw",), ""),
    0xB6: ("incw", ("mw",), ""),
    0xB7: ("decw", ("mw",), ""),
    0xB8: ("bispsw", ("rw",), ""),
    0xB9: ("bicpsw", ("rw",), ""),
    0xBA: ("popr", ("rw",), ""),
    0xBB: ("pushr", ("rw",), ""),
    0xBC: ("chmk", ("rw",), ""),
    0xBD: ("chme", ("rw",), ""),
    0xBE: ("chms", ("rw",), ""),
    0xBF: ("chmu", ("rw",), ""),
    0xC0: ("addl2", ("rl", "ml"), ""),
    0xC1: ("addl3", ("rl", "rl", "wl"), ""),
    0xC2: ("subl2", ("rl", "ml"), ""),
    0xC3: ("subl3", ("rl", "rl", "wl"), ""),
    0xC4: ("mull2", ("rl", "ml"), ""),
    0xC5: ("mull3", ("rl", "rl", "wl"), ""),
    0xC6: ("divl2", ("rl", "ml"), ""),
    0xC7: ("divl3", ("rl", "rl", "wl"), ""),
    0xC8: ("bisl2", ("rl", "ml"), ""),
    0xC9: ("bisl3", ("rl", "rl", "wl"), ""),
    0xCA: ("bicl2", ("rl", "ml"), ""),
    0xCB: ("bicl3", ("rl", "rl", "wl"), ""),
    0xCC: ("xorl2", ("rl", "ml"), ""),
    0xCD: ("xorl3", ("rl", "rl", "wl"), ""),
    0xCE: ("mnegl", ("rl", "wl"), ""),
    0xCF: ("casel", ("rl", "rl", "rl"), "case"),
    0xD0: ("movl", ("rl", "wl"), ""),
    0xD1: ("cmpl", ("rl", "rl"), ""),
    0xD2: ("mcoml", ("rl", "wl"), ""),
    0xD3: ("bitl", ("rl", "rl"), ""),
    0xD4: ("clrl", ("wl",), ""),
    0xD5: ("tstl", ("rl",), ""),
    0xD6: ("incl", ("ml",), ""),
    0xD7: ("decl", ("ml",), ""),
    0xD8: ("adwc", ("rl", "ml"), ""),
    0xD9: ("sbwc", ("rl", "ml"), ""),
    0xDA: ("mtpr", ("rl", "rl"), ""),
    0xDB: ("mfpr", ("rl", "wl"), ""),
    0xDC: ("movpsl", ("wl",), ""),
    0xDD: ("pushl", ("rl",), ""),
    0xDE: ("moval", ("al", "wl"), ""),
    0xDF: ("pushal", ("al",), ""),
    0xE0: ("bbs", ("rl", "vb", "bb"), "cbr"),
    0xE1: ("bbc", ("rl", "vb", "bb"), "cbr"),
    0xE2: ("bbss", ("rl", "vb", "bb"), "cbr"),
    0xE3: ("bbcs", ("rl", "vb", "bb"), "cbr"),
    0xE4: ("bbsc", ("rl", "vb", "bb"), "cbr"),
    0xE5: ("bbcc", ("rl", "vb", "bb"), "cbr"),
    0xE6: ("bbssi", ("rl", "vb", "bb"), "cbr"),
    0xE7: ("bbcci", ("rl", "vb", "bb"), "cbr"),
    0xE8: ("blbs", ("rl", "bb"), "cbr"),
    0xE9: ("blbc", ("rl", "bb"), "cbr"),
    0xEA: ("ffs", ("rl", "rb", "vb", "wl"), ""),
    0xEB: ("ffc", ("rl", "rb", "vb", "wl"), ""),
    0xEC: ("cmpv", ("rl", "rb", "vb", "rl"), ""),
    0xED: ("cmpzv", ("rl", "rb", "vb", "rl"), ""),
    0xEE: ("extv", ("rl", "rb", "vb", "wl"), ""),
    0xEF: ("extzv", ("rl", "rb", "vb", "wl"), ""),
    0xF0: ("insv", ("rl", "rl", "rb", "vb"), ""),
    0xF1: ("acbl", ("rl", "rl", "ml", "bw"), "cbr"),
    0xF2: ("aoblss", ("rl", "ml", "bb"), "cbr"),
    0xF3: ("aobleq", ("rl", "ml", "bb"), "cbr"),
    0xF4: ("sobgeq", ("ml", "bb"), "cbr"),
    0xF5: ("sobgtr", ("ml", "bb"), "cbr"),
    0xF6: ("cvtlb", ("rl", "wb"), ""),
    0xF7: ("cvtlw", ("rl", "ww"), ""),
    0xF8: ("ashp", ("rb", "rw", "ab", "rb", "rw", "ab"), ""),
    0xF9: ("cvtlp", ("rl", "rw", "ab"), ""),
    0xFA: ("callg", ("ab", "ab"), "call"),
    0xFB: ("calls", ("rl", "ab"), "call"),
    0xFC: ("xfc", (), ""),
}

# 2-byte 0xFD-prefixed extended VAX opcodes (G-float, H-float, octaword, bugcheck)
OPCODES_FD: dict[int, tuple[str, tuple[str, ...], str]] = {
    0x32: ("cvtdh", ("rd", "wh"), ""),
    0x33: ("cvtgf", ("rg", "wf"), ""),
    0x40: ("addg2", ("rg", "mg"), ""),
    0x41: ("addg3", ("rg", "rg", "wg"), ""),
    0x42: ("subg2", ("rg", "mg"), ""),
    0x43: ("subg3", ("rg", "rg", "wg"), ""),
    0x44: ("mulg2", ("rg", "mg"), ""),
    0x45: ("mulg3", ("rg", "rg", "wg"), ""),
    0x46: ("divg2", ("rg", "mg"), ""),
    0x47: ("divg3", ("rg", "rg", "wg"), ""),
    0x48: ("cvtgb", ("rg", "wb"), ""),
    0x49: ("cvtgw", ("rg", "ww"), ""),
    0x4A: ("cvtgl", ("rg", "wl"), ""),
    0x4B: ("cvtrgl", ("rg", "wl"), ""),
    0x4C: ("cvtbg", ("rb", "wg"), ""),
    0x4D: ("cvtwg", ("rw", "wg"), ""),
    0x4E: ("cvtlg", ("rl", "wg"), ""),
    0x4F: ("acbg", ("rg", "rg", "mg", "bw"), "cbr"),
    0x50: ("movg", ("rg", "wg"), ""),
    0x51: ("cmpg", ("rg", "rg"), ""),
    0x52: ("mnegg", ("rg", "wg"), ""),
    0x53: ("tstg", ("rg",), ""),
    0x54: ("emodg", ("rg", "rw", "rg", "wl", "wg"), ""),
    0x55: ("polyg", ("rg", "rw", "ab"), ""),
    0x56: ("cvtgh", ("rg", "wh"), ""),
    0x60: ("addh2", ("rh", "mh"), ""),
    0x61: ("addh3", ("rh", "rh", "wh"), ""),
    0x62: ("subh2", ("rh", "mh"), ""),
    0x63: ("subh3", ("rh", "rh", "wh"), ""),
    0x64: ("mulh2", ("rh", "mh"), ""),
    0x65: ("mulh3", ("rh", "rh", "wh"), ""),
    0x66: ("divh2", ("rh", "mh"), ""),
    0x67: ("divh3", ("rh", "rh", "wh"), ""),
    0x68: ("cvthb", ("rh", "wb"), ""),
    0x69: ("cvthw", ("rh", "ww"), ""),
    0x6A: ("cvthl", ("rh", "wl"), ""),
    0x6B: ("cvtrhl", ("rh", "wl"), ""),
    0x6C: ("cvtbh", ("rb", "wh"), ""),
    0x6D: ("cvtwh", ("rw", "wh"), ""),
    0x6E: ("cvtlh", ("rl", "wh"), ""),
    0x6F: ("acbh", ("rh", "rh", "mh", "bw"), "cbr"),
    0x70: ("movh", ("rh", "wh"), ""),
    0x71: ("cmph", ("rh", "rh"), ""),
    0x72: ("mnegh", ("rh", "wh"), ""),
    0x73: ("tsth", ("rh",), ""),
    0x74: ("emodh", ("rh", "rw", "rh", "wl", "wh"), ""),
    0x75: ("polyh", ("rh", "rw", "ab"), ""),
    0x76: ("cvthg", ("rh", "wg"), ""),
    0x7C: ("clro", ("wo",), ""),
    0x7D: ("movo", ("ro", "wo"), ""),
    0x7E: ("movao", ("ao", "wl"), ""),
    0x7F: ("pushao", ("ao",), ""),
    0x98: ("cvtfh", ("rf", "wh"), ""),
    0x99: ("cvtfg", ("rf", "wg"), ""),
    0xF6: ("cvthf", ("rh", "wf"), ""),
    0xF7: ("cvthd", ("rh", "wd"), ""),
    0xFE: ("bugw", ("rw",), ""),
    0xFF: ("bugl", ("rl",), ""),
}


def decode_entry_mask(mask: int) -> dict:
    """Decode a 16-bit OpenVMS VAX procedure entry register mask."""
    valid = (mask & 0x3003) == 0
    regs = [VAX_REG_NAMES[i] for i in range(2, 12) if (mask & (1 << i))]
    traps: list[str] = []
    if mask & 0x4000:
        traps.append("iv")
    if mask & 0x8000:
        traps.append("dv")
    tokens = regs + traps
    text = f"^m<{','.join(tokens)}>" if tokens else "^m<>"
    return {
        "mask": mask,
        "valid_calling_standard": valid,
        "saved_registers": regs,
        "iv_trap": bool(mask & 0x4000),
        "dv_trap": bool(mask & 0x8000),
        "text": text,
    }


@dataclass(frozen=True)
class VaxOperand:
    """Decoded VAX operand specifier."""

    text: str
    mode: int
    reg: Optional[int] = None
    index_reg: Optional[int] = None
    imm: Optional[int] = None
    disp: Optional[int] = None
    target_va: Optional[int] = None
    indirect_va: Optional[int] = None

    def to_dict(self) -> dict:
        return {
            "text": self.text,
            "mode": self.mode,
            "reg": self.reg,
            "index_reg": self.index_reg,
            "imm": self.imm,
            "disp": self.disp,
            "target_va": self.target_va,
            "indirect_va": self.indirect_va,
        }


@dataclass(frozen=True)
class VaxInstruction:
    """Decoded variable-length DEC VAX instruction."""

    va: int
    size: int
    raw_bytes: bytes
    opcode: int
    mnemonic: str
    operands: str
    operand_list: tuple[VaxOperand, ...] = ()
    target_va: Optional[int] = None
    indirect_va: Optional[int] = None
    inline_table_bytes: int = 0
    case_targets: tuple[int, ...] = ()
    is_call: bool = False
    is_direct_call: bool = False
    is_indirect_call: bool = False
    is_branch: bool = False
    is_unconditional_branch: bool = False
    is_return: bool = False
    is_unknown: bool = False

    @property
    def text(self) -> str:
        return f"{self.mnemonic} {self.operands}".strip() if self.operands else self.mnemonic

    def to_dict(self) -> dict:
        return {
            "va": self.va,
            "size": self.size,
            "raw_hex": self.raw_bytes.hex(),
            "opcode": self.opcode,
            "mnemonic": self.mnemonic,
            "operands": self.operands,
            "text": self.text,
            "target_va": self.target_va,
            "indirect_va": self.indirect_va,
            "inline_table_bytes": self.inline_table_bytes,
            "case_targets": list(self.case_targets),
            "is_call": self.is_call,
            "is_direct_call": self.is_direct_call,
            "is_indirect_call": self.is_indirect_call,
            "is_branch": self.is_branch,
            "is_unconditional_branch": self.is_unconditional_branch,
            "is_return": self.is_return,
            "is_unknown": self.is_unknown,
        }


def _fmt_disp(disp: int) -> str:
    if -9 <= disp <= 9:
        return str(disp)
    if disp < 0:
        return f"-0x{-disp:x}"
    return f"0x{disp:x}"


class VaxDecoder:
    """Stateless pure-stdlib decoder for DEC VAX variable-length instructions."""

    def decode_at(self, buf: bytes, offset: int = 0, va: int = 0) -> VaxInstruction:
        if offset < 0 or offset >= len(buf):
            return VaxInstruction(
                va=va,
                size=0,
                raw_bytes=b"",
                opcode=-1,
                mnemonic=".byte",
                operands="",
                is_unknown=True,
            )

        b0 = buf[offset]
        pos = offset + 1
        if b0 == 0xFD:
            if pos >= len(buf):
                return self._unknown_byte(buf, offset, va)
            b1 = buf[pos]
            pos += 1
            spec = OPCODES_FD.get(b1)
            opcode = 0xFD00 | b1
        else:
            spec = OPCODES_1B.get(b0)
            opcode = b0

        if spec is None:
            return self._unknown_byte(buf, offset, va)

        mnemonic, op_specs, kind = spec
        decoded_ops: list[VaxOperand] = []
        for op_spec in op_specs:
            op, next_pos = self._decode_operand(buf, pos, va + (pos - offset), op_spec)
            if op is None:
                return self._unknown_byte(buf, offset, va)
            decoded_ops.append(op)
            pos = next_pos

        size = pos - offset
        raw = bytes(buf[offset:pos])
        op_str = ", ".join(o.text for o in decoded_ops)

        target_va: Optional[int] = None
        indirect_va: Optional[int] = None
        is_call = kind in ("call", "jsb")
        is_direct_call = False
        is_indirect_call = False
        is_branch = kind in ("br", "cbr", "jmp", "case")
        is_uncond = kind in ("br", "jmp")
        is_ret = kind == "ret"

        if kind in ("call", "jsb") and decoded_ops:
            dest = decoded_ops[-1]
            if dest.target_va is not None:
                target_va = dest.target_va
                is_direct_call = True
            elif dest.indirect_va is not None:
                indirect_va = dest.indirect_va
                is_indirect_call = True
            else:
                is_indirect_call = True
        elif kind in ("br", "cbr", "jmp") and decoded_ops:
            dest = decoded_ops[-1]
            if dest.target_va is not None:
                target_va = dest.target_va
            elif dest.indirect_va is not None:
                indirect_va = dest.indirect_va

        inline_table_bytes = 0
        case_targets: tuple[int, ...] = ()
        if kind == "case" and len(decoded_ops) == 3:
            lim = decoded_ops[2].imm
            if lim is not None and 0 <= lim <= 1024:
                count = lim + 1
                tbl_bytes = count * 2
                if pos + tbl_bytes <= len(buf):
                    inline_table_bytes = tbl_bytes
                    table_va = va + size
                    disps = struct.unpack_from(f"<{count}h", buf, pos)
                    case_targets = tuple((table_va + d) & 0xFFFFFFFF for d in disps)

        return VaxInstruction(
            va=va,
            size=size,
            raw_bytes=raw,
            opcode=opcode,
            mnemonic=mnemonic,
            operands=op_str,
            operand_list=tuple(decoded_ops),
            target_va=target_va,
            indirect_va=indirect_va,
            inline_table_bytes=inline_table_bytes,
            case_targets=case_targets,
            is_call=is_call,
            is_direct_call=is_direct_call,
            is_indirect_call=is_indirect_call,
            is_branch=is_branch,
            is_unconditional_branch=is_uncond,
            is_return=is_ret,
            is_unknown=False,
        )

    def decode_range(
        self,
        buf: bytes,
        base_va: int = 0,
        *,
        start_offset: int = 0,
        end_offset: Optional[int] = None,
        entry_mask_offsets: Optional[set[int]] = None,
        max_instructions: int = 200_000,
    ) -> list[VaxInstruction]:
        """Sequentially decode VAX instructions across ``buf[start_offset:end_offset]``.

        When ``entry_mask_offsets`` contains an offset inside ``buf``, the 2-byte
        OpenVMS VAX procedure entry mask is emitted as a ``.entry_mask ^m<...>``
        pseudo-instruction so instruction alignment never drifts across
        procedure headers.
        """
        stop = len(buf) if end_offset is None else min(len(buf), end_offset)
        masks = entry_mask_offsets or set()
        out: list[VaxInstruction] = []
        pos = max(0, start_offset)
        while pos < stop and len(out) < max_instructions:
            cur_va = base_va + pos
            if pos in masks and pos + 2 <= stop:
                mword = struct.unpack_from("<H", buf, pos)[0]
                info = decode_entry_mask(mword)
                out.append(
                    VaxInstruction(
                        va=cur_va,
                        size=2,
                        raw_bytes=bytes(buf[pos : pos + 2]),
                        opcode=-2,
                        mnemonic=".entry_mask",
                        operands=info["text"],
                    )
                )
                pos += 2
                continue
            insn = self.decode_at(buf, pos, cur_va)
            if insn.size <= 0:
                break
            out.append(insn)
            pos += insn.size + insn.inline_table_bytes
        return out

    @staticmethod
    def _unknown_byte(buf: bytes, offset: int, va: int) -> VaxInstruction:
        b = buf[offset]
        return VaxInstruction(
            va=va,
            size=1,
            raw_bytes=bytes((b,)),
            opcode=b,
            mnemonic=".byte",
            operands=f"0x{b:02x}",
            is_unknown=True,
        )

    def _decode_operand(
        self,
        buf: bytes,
        pos: int,
        cur_pc: int,
        op_spec: str,
    ) -> tuple[Optional[VaxOperand], int]:
        if op_spec == "bb":
            if pos + 1 > len(buf):
                return None, pos
            disp = struct.unpack_from("<b", buf, pos)[0]
            next_pc = (cur_pc + 1 + disp) & 0xFFFFFFFF
            return (
                VaxOperand(
                    text=f"0x{next_pc:08x}",
                    mode=-1,
                    disp=disp,
                    target_va=next_pc,
                ),
                pos + 1,
            )
        if op_spec == "bw":
            if pos + 2 > len(buf):
                return None, pos
            disp = struct.unpack_from("<h", buf, pos)[0]
            next_pc = (cur_pc + 2 + disp) & 0xFFFFFFFF
            return (
                VaxOperand(
                    text=f"0x{next_pc:08x}",
                    mode=-2,
                    disp=disp,
                    target_va=next_pc,
                ),
                pos + 2,
            )

        acc = op_spec[0]
        dtype = op_spec[1]
        dsize = TYPE_SIZES[dtype]

        if pos >= len(buf):
            return None, pos
        spec = buf[pos]
        pos += 1
        cur_pc += 1
        mode = (spec >> 4) & 0x0F
        reg = spec & 0x0F

        index_reg: Optional[int] = None
        if mode == 4:
            # Indexed prefix [Rx]; PC cannot be an index register
            if reg == 15 or pos >= len(buf):
                return None, pos
            index_reg = reg
            spec = buf[pos]
            pos += 1
            cur_pc += 1
            mode = (spec >> 4) & 0x0F
            reg = spec & 0x0F
            # Indexed mode cannot wrap short literal (0..3), another index (4),
            # register (5), or PC-immediate (mode=8, reg=15)
            if mode <= 5 or (mode == 8 and reg == 15):
                return None, pos

        idx_suffix = f"[{VAX_REG_NAMES[index_reg]}]" if index_reg is not None else ""

        if mode in (0, 1, 2, 3):
            # Short literal #0..#63; illegal for write/modify/address destinations
            if acc in ("w", "m", "a"):
                return None, pos
            lit = spec & 0x3F
            return VaxOperand(text=f"#{lit}", mode=mode, imm=lit), pos

        rname = VAX_REG_NAMES[reg]
        if mode == 5:
            # Register mode; illegal for address ('a') operands and PC
            if acc == "a" or reg == 15:
                return None, pos
            return VaxOperand(text=rname, mode=mode, reg=reg), pos

        if mode == 6:
            return VaxOperand(text=f"({rname}){idx_suffix}", mode=mode, reg=reg, index_reg=index_reg), pos

        if mode == 7:
            if reg == 15:
                return None, pos
            return VaxOperand(text=f"-({rname}){idx_suffix}", mode=mode, reg=reg, index_reg=index_reg), pos

        if mode == 8:
            if reg == 15:
                # Immediate #imm
                if pos + dsize > len(buf):
                    return None, pos
                raw_imm = buf[pos : pos + dsize]
                imm_val = int.from_bytes(raw_imm, "little", signed=False)
                txt = f"#0x{imm_val:x}" if imm_val > 9 else f"#{imm_val}"
                return (
                    VaxOperand(
                        text=f"{txt}{idx_suffix}",
                        mode=mode,
                        reg=15,
                        index_reg=index_reg,
                        imm=imm_val,
                    ),
                    pos + dsize,
                )
            return VaxOperand(text=f"({rname})+{idx_suffix}", mode=mode, reg=reg, index_reg=index_reg), pos

        if mode == 9:
            if reg == 15:
                # Absolute @#addr (always 32-bit address)
                if pos + 4 > len(buf):
                    return None, pos
                addr = struct.unpack_from("<I", buf, pos)[0]
                return (
                    VaxOperand(
                        text=f"@#0x{addr:08x}{idx_suffix}",
                        mode=mode,
                        reg=15,
                        index_reg=index_reg,
                        target_va=addr if index_reg is None else None,
                    ),
                    pos + 4,
                )
            return VaxOperand(text=f"@({rname})+{idx_suffix}", mode=mode, reg=reg, index_reg=index_reg), pos

        # Displacement modes 0xA..0xF
        if mode in (0xA, 0xB):
            if pos + 1 > len(buf):
                return None, pos
            disp = struct.unpack_from("<b", buf, pos)[0]
            pos += 1
            cur_pc += 1
        elif mode in (0xC, 0xD):
            if pos + 2 > len(buf):
                return None, pos
            disp = struct.unpack_from("<h", buf, pos)[0]
            pos += 2
            cur_pc += 2
        else:
            if pos + 4 > len(buf):
                return None, pos
            disp = struct.unpack_from("<i", buf, pos)[0]
            pos += 4
            cur_pc += 4

        deferred = mode in (0xB, 0xD, 0xF)
        if reg == 15:
            eff_va = (cur_pc + disp) & 0xFFFFFFFF
            if deferred:
                return (
                    VaxOperand(
                        text=f"@0x{eff_va:08x}{idx_suffix}",
                        mode=mode,
                        reg=15,
                        index_reg=index_reg,
                        disp=disp,
                        indirect_va=eff_va if index_reg is None else None,
                    ),
                    pos,
                )
            return (
                VaxOperand(
                    text=f"0x{eff_va:08x}{idx_suffix}",
                    mode=mode,
                    reg=15,
                    index_reg=index_reg,
                    disp=disp,
                    target_va=eff_va if index_reg is None else None,
                ),
                pos,
            )

        prefix = "@" if deferred else ""
        return (
            VaxOperand(
                text=f"{prefix}{_fmt_disp(disp)}({rname}){idx_suffix}",
                mode=mode,
                reg=reg,
                index_reg=index_reg,
                disp=disp,
            ),
            pos,
        )
