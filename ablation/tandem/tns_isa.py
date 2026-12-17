"""Pure-stdlib Tandem/16 NonStop TNS CISC 16-bit stack-machine instruction decoder.

Decodes 16-bit big-endian Tandem TNS instruction words inside Code 100 TNS object
code spaces using verified Guardian Programming Reference Summary opcodes
calibrated against IBM MQSeries NonStop Code 100 Binder objects:
- ``0o027`` (``0x2E00..0x2FFF``): ``PCAL pep[idx]`` (intra-code-space PEP call)
- ``0o125`` (``0xAA00..0xABFF``): ``EXIT n`` (procedure return / stack unwind)
- ``0o127`` (``0xAE00..0xAFFF``): ``XCAL`` (external / cross-space procedure call)
- ``0x0400..0x04FF``: ``ADDS n`` (stack frame allocation prologue)
- ``0x1100``: ``ENTER`` (TNS C runtime frame setup word)
- Memory-reference, immediate, branch, and stack/extended instruction classes.
"""
from __future__ import annotations

import struct
from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple

_BASE_NAMES = ("G", "L", "S", "G+X")

_EXACT_WORDS: Dict[int, Tuple[str, str, str]] = {
    0x0000: ("NOP", "", "stack"),
    0x0002: ("ADDS_TOS", "", "stack"),
    0x0047: ("SYSTRAP", "0x47", "control"),
    0x0090: ("SYSOP", "0x90", "control"),
    0x1100: ("ENTER", "", "prologue"),
}


@dataclass(frozen=True)
class TnsInstruction:
    word_addr: int
    file_offset: int
    word: int
    mnemonic: str
    operands: str
    category: str
    branch_target_word: Optional[int] = None
    pep_target: Optional[int] = None

    def to_dict(self) -> Dict[str, object]:
        return {
            "word_addr": f"0x{self.word_addr:04x}",
            "file_offset": f"0x{self.file_offset:x}",
            "word": f"0x{self.word:04x}",
            "mnemonic": self.mnemonic,
            "operands": self.operands,
            "category": self.category,
            "branch_target_word": (
                f"0x{self.branch_target_word:04x}" if self.branch_target_word is not None else None
            ),
            "pep_target": self.pep_target,
        }

    def text(self) -> str:
        rhs = f"{self.mnemonic} {self.operands}".strip()
        return f"0x{self.word_addr:04x}: {self.word:04x}  {rhs}"


def _format_signed_disp8(low8: int) -> str:
    val = low8 - 256 if (low8 & 0x80) else low8
    return f"{val:+d}"


def decode_tns_word(word: int, word_addr: int, file_offset: int = 0) -> TnsInstruction:
    """Decode a single 16-bit Tandem/16 TNS instruction word."""
    if word in _EXACT_WORDS:
        mnem, ops, cat = _EXACT_WORDS[word]
        return TnsInstruction(word_addr, file_offset, word, mnem, ops, cat)

    top7 = (word >> 9) & 0x7F
    top8 = (word >> 8) & 0xFF
    top4 = (word >> 12) & 0xF
    low8 = word & 0xFF
    low9 = word & 0x1FF

    # Verified Guardian Programming Reference Summary control-transfer opcodes:
    # 0o027 (0x2E00..0x2FFF) = PCAL (Procedure Call via 9-bit PEP index)
    if top7 == 0o027:
        return TnsInstruction(
            word_addr,
            file_offset,
            word,
            "PCAL",
            f"pep[{low9}]",
            "call",
            pep_target=low9,
        )

    # 0o125 (0xAA00..0xABFF) = EXIT (Procedure Exit / return)
    if top7 == 0o125:
        return TnsInstruction(word_addr, file_offset, word, "EXIT", f"0x{low9:x}", "return")

    # 0o127 (0xAE00..0xAFFF) = XCAL (External Procedure Call; Binder-patched 0xAE00 in Code 100)
    if top7 == 0o127:
        ops = "ext_fixup" if low9 == 0 else f"0x{low9:x}"
        return TnsInstruction(word_addr, file_offset, word, "XCAL", ops, "call")

    # 0x0400..0x04FF: ADDS n (stack frame allocation at procedure entry)
    if top8 == 0x04:
        return TnsInstruction(word_addr, file_offset, word, "ADDS", f"+{low8}", "prologue")

    # 0x0500..0x05FF: SUBS / negative stack adjustment
    if top8 == 0x05:
        disp = low8 - 256 if (low8 & 0x80) else low8
        return TnsInstruction(word_addr, file_offset, word, "ADDS", f"{disp:+d}", "stack")

    # 0xB000..0xBFFF: Relative branch / skip class
    if top4 == 0xB:
        disp = low8 - 256 if (low8 & 0x80) else low8
        target = (word_addr + disp) & 0xFFFF
        cc = (word >> 8) & 0xF
        mnem = "BR_COND" if cc != 0 else "BR_REL"
        return TnsInstruction(
            word_addr,
            file_offset,
            word,
            mnem,
            f"0x{target:04x}",
            "branch",
            branch_target_word=target,
        )

    # 0x6000..0x6FFF: Primary local/stack load class (0x61xx = L-relative, 0x69xx = S-relative)
    if top4 == 0x6:
        mode = (word >> 8) & 0xF
        if mode == 0x1:
            return TnsInstruction(word_addr, file_offset, word, "LOAD", f"L{_format_signed_disp8(low8)}", "memory")
        if mode == 0x9:
            return TnsInstruction(word_addr, file_offset, word, "LOAD", f"S+0x{low8:x}", "memory")
        base = _BASE_NAMES[(word >> 10) & 0x3]
        return TnsInstruction(word_addr, file_offset, word, "LOAD", f"{base}+0x{word & 0x3FF:x}", "memory")

    # 0x4000..0x4FFF: Local/stack store/address class (0x41xx = L-relative, 0x49xx = S-relative)
    if top4 == 0x4:
        mode = (word >> 8) & 0xF
        if mode == 0x1:
            return TnsInstruction(word_addr, file_offset, word, "STOR", f"L{_format_signed_disp8(low8)}", "memory")
        if mode == 0x9:
            return TnsInstruction(word_addr, file_offset, word, "STOR", f"S+0x{low8:x}", "memory")
        base = _BASE_NAMES[(word >> 10) & 0x3]
        return TnsInstruction(word_addr, file_offset, word, "STOR", f"{base}+0x{word & 0x3FF:x}", "memory")

    # 0x2000..0x2DFF: Immediate / global / L-relative load class
    if top4 == 0x2:
        mode = (word >> 8) & 0xF
        if mode == 0x9:
            return TnsInstruction(word_addr, file_offset, word, "LADR", f"L{_format_signed_disp8(low8)}", "memory")
        if mode == 0x0:
            return TnsInstruction(word_addr, file_offset, word, "LDI", f"0x{low8:x}", "immediate")
        return TnsInstruction(word_addr, file_offset, word, "MEM2", f"0x{word & 0xFFF:03x}", "memory")

    # 0x8000..0x8FFF: Extended immediate / memory prefix class
    if top4 == 0x8:
        if word == 0x8000:
            return TnsInstruction(word_addr, file_offset, word, "EXT_IMM", "", "extended")
        return TnsInstruction(word_addr, file_offset, word, "EXT8", f"0x{word & 0xFFF:03x}", "extended")

    # 0xE000..0xEFFF: Local/extended store/register class
    if top4 == 0xE:
        if top8 == 0xEF:
            return TnsInstruction(word_addr, file_offset, word, "STOR_L", f"L+0x{low8:x}", "memory")
        return TnsInstruction(word_addr, file_offset, word, "EXTE", f"0x{word & 0xFFF:03x}", "extended")

    # 0x0000..0x0FFF: Stack, shift, and short-immediate primitives
    if top4 == 0x0:
        return TnsInstruction(word_addr, file_offset, word, "STACK", f"0x{word & 0xFFF:03x}", "stack")

    # 0x1000..0x1FFF: Control / branch / compare class
    if top4 == 0x1:
        return TnsInstruction(word_addr, file_offset, word, "CTL1", f"0x{word & 0xFFF:03x}", "control")

    # Remaining primary TNS word classes (3, 5, 7, 9, A, C, D, F)
    return TnsInstruction(word_addr, file_offset, word, f"TNS_{top4:X}", f"0x{word & 0xFFF:03x}", "op")


def disassemble_tns_procedure(
    data: bytes,
    code_space_file_offset: int,
    entry_word_addr: int,
    word_length: int,
    *,
    max_insns: int = 128,
) -> List[TnsInstruction]:
    """Disassemble up to *max_insns* 16-bit TNS words for a defined Code 100 procedure."""
    count = min(max(0, word_length), max_insns)
    start_off = code_space_file_offset + entry_word_addr * 2
    if start_off < 0 or start_off >= len(data):
        return []
    avail_words = min(count, (len(data) - start_off) // 2)
    out: List[TnsInstruction] = []
    for i in range(avail_words):
        foff = start_off + i * 2
        w = struct.unpack_from(">H", data, foff)[0]
        out.append(decode_tns_word(w, (entry_word_addr + i) & 0xFFFF, foff))
    return out
