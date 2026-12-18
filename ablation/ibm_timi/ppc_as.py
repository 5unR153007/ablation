"""Non-CL IBM i program layout separation and big-endian PowerPC AS decoder.

Separates program header/activation metadata, procedure headers, executable code
intervals, string directories, module descriptors, and observability tables in
non-CL *PGM objects, and decodes 32-bit big-endian PowerPC Book I instructions
over executable intervals while leaving metadata and unmapped opcodes explicit.
"""

from __future__ import annotations

import struct

from .errors import FormatError, UnsupportedFormatError

_SEG_BASE = 0x200
_PROC_TAGS = (0xFF9E00EF, 0xFFBE00EF)

_D_FORM_ALU = {
    7: ("mulli", "rt_ra_si"),
    8: ("subfic", "rt_ra_si"),
    12: ("addic", "rt_ra_si"),
    13: ("addic.", "rt_ra_si"),
    14: ("addi", "rt_ra0_si"),
    15: ("addis", "rt_ra0_si"),
    24: ("ori", "ra_rs_ui"),
    25: ("oris", "ra_rs_ui"),
    26: ("xori", "ra_rs_ui"),
    27: ("xoris", "ra_rs_ui"),
    28: ("andi.", "ra_rs_ui"),
    29: ("andis.", "ra_rs_ui"),
}

_D_FORM_MEM = {
    32: ("lwz", "rt"),
    33: ("lwzu", "rt"),
    34: ("lbz", "rt"),
    35: ("lbzu", "rt"),
    36: ("stw", "rt"),
    37: ("stwu", "rt"),
    38: ("stb", "rt"),
    39: ("stbu", "rt"),
    40: ("lhz", "rt"),
    41: ("lhzu", "rt"),
    42: ("lha", "rt"),
    43: ("lhau", "rt"),
    44: ("sth", "rt"),
    45: ("sthu", "rt"),
    46: ("lmw", "rt"),
    47: ("stmw", "rt"),
    48: ("lfs", "frt"),
    49: ("lfsu", "frt"),
    50: ("lfd", "frt"),
    51: ("lfdu", "frt"),
    52: ("stfs", "frt"),
    53: ("stfsu", "frt"),
    54: ("stfd", "frt"),
    55: ("stfdu", "frt"),
}

_XL_OPS = {
    0: "mcrf",
    16: "bclr",
    18: "rfid",
    33: "crnor",
    50: "rfi",
    129: "crandc",
    150: "isync",
    193: "crxor",
    225: "crnand",
    257: "crand",
    289: "creqv",
    417: "crorc",
    449: "cror",
    528: "bcctr",
}

_FP59_A_OPS = {
    18: ("fdivs", "abc"),
    20: ("fsubs", "ab"),
    21: ("fadds", "ab"),
    22: ("fsqrts", "b"),
    24: ("fres", "b"),
    25: ("fmuls", "ac"),
    28: ("fmsubs", "acb"),
    29: ("fmadds", "acb"),
    30: ("fnmsubs", "acb"),
    31: ("fnmadds", "acb"),
}

_FP63_A_OPS = {
    18: ("fdiv", "ab"),
    20: ("fsub", "ab"),
    21: ("fadd", "ab"),
    22: ("fsqrt", "b"),
    23: ("fsel", "acb"),
    25: ("fmul", "ac"),
    26: ("frsqrte", "b"),
    28: ("fmsub", "acb"),
    29: ("fmadd", "acb"),
    30: ("fnmsub", "acb"),
    31: ("fnmadd", "acb"),
}

_FP63_X_OPS = {
    0: ("fcmpu", "fcmp", False),
    12: ("frsp", "fd_fb", True),
    14: ("fctiw", "fd_fb", True),
    15: ("fctiwz", "fd_fb", True),
    32: ("fcmpo", "fcmp", False),
    38: ("mtfsb1", "bt_only", True),
    40: ("fneg", "fd_fb", True),
    64: ("mcrfs", "bf_bfa", False),
    70: ("mtfsb0", "bt_only", True),
    72: ("fmr", "fd_fb", True),
    134: ("mtfsfi", "bf_u", True),
    136: ("fnabs", "fd_fb", True),
    264: ("fabs", "fd_fb", True),
    583: ("mffs", "fd_only", True),
    711: ("mtfsf", "flm_fb", True),
    814: ("fctid", "fd_fb", True),
    815: ("fctidz", "fd_fb", True),
    846: ("fcfid", "fd_fb", True),
}

# PowerPC Book I v2.01 Appendix J opcode 31 extended opcodes (bits 21..30):
# xo -> (mnemonic, format_kind, supports_rc_or_oe)
_X31_OPS = {
    0: ("cmp", "cmp", False),
    4: ("tw", "tw", False),
    8: ("subfc", "xo_dab", True),
    9: ("mulhdu", "xo_dab", True),
    10: ("addc", "xo_dab", True),
    11: ("mulhwu", "xo_dab", True),
    19: ("mfcr", "rd_only", False),
    20: ("lwarx", "x_dab", False),
    21: ("ldx", "x_dab", False),
    23: ("lwzx", "x_dab", False),
    24: ("slw", "x_sab", True),
    26: ("cntlzw", "x_sa", True),
    27: ("sld", "x_sab", True),
    28: ("and", "x_sab", True),
    32: ("cmpl", "cmp", False),
    40: ("subf", "xo_dab", True),
    53: ("ldux", "x_dab", False),
    54: ("dcbst", "x_ab", False),
    55: ("lwzux", "x_dab", False),
    58: ("cntlzd", "x_sa", True),
    60: ("andc", "x_sab", True),
    68: ("td", "tw", False),
    73: ("mulhd", "xo_dab", True),
    75: ("mulhw", "xo_dab", True),
    83: ("mfmsr", "rd_only", False),
    84: ("ldarx", "x_dab", False),
    86: ("dcbf", "x_ab", False),
    87: ("lbzx", "x_dab", False),
    104: ("neg", "xo_da", True),
    119: ("lbzux", "x_dab", False),
    122: ("popcntb", "x_sa", False),
    124: ("nor", "x_sab", True),
    136: ("subfe", "xo_dab", True),
    138: ("adde", "xo_dab", True),
    144: ("mtcrf", "mtcrf", False),
    146: ("mtmsr", "rd_only", False),
    149: ("stdx", "x_dab_s", False),
    150: ("stwcx.", "x_dab_s", False),
    151: ("stwx", "x_dab_s", False),
    178: ("mtmsrd", "rd_only", False),
    181: ("stdux", "x_dab_s", False),
    183: ("stwux", "x_dab_s", False),
    200: ("subfze", "xo_da", True),
    202: ("addze", "xo_da", True),
    214: ("stdcx.", "x_dab_s", False),
    215: ("stbx", "x_dab_s", False),
    232: ("subfme", "xo_da", True),
    233: ("mulld", "xo_dab", True),
    234: ("addme", "xo_da", True),
    235: ("mullw", "xo_dab", True),
    246: ("dcbtst", "x_ab", False),
    247: ("stbux", "x_dab_s", False),
    266: ("add", "xo_dab", True),
    278: ("dcbt", "x_ab", False),
    279: ("lhzx", "x_dab", False),
    284: ("eqv", "x_sab", True),
    311: ("lhzux", "x_dab", False),
    316: ("xor", "x_sab", True),
    339: ("mfspr", "spr", False),
    341: ("lwax", "x_dab", False),
    343: ("lhax", "x_dab", False),
    371: ("mftb", "spr", False),
    373: ("lwaux", "x_dab", False),
    375: ("lhaux", "x_dab", False),
    407: ("sthx", "x_dab_s", False),
    412: ("orc", "x_sab", True),
    439: ("sthux", "x_dab_s", False),
    444: ("or", "x_sab", True),
    457: ("divdu", "xo_dab", True),
    459: ("divwu", "xo_dab", True),
    467: ("mtspr", "mtspr", False),
    470: ("dcbi", "x_ab", False),
    476: ("nand", "x_sab", True),
    489: ("divd", "xo_dab", True),
    491: ("divw", "xo_dab", True),
    512: ("mcrxr", "bf_only", False),
    532: ("ldbrx", "x_dab", False),
    533: ("lswx", "x_dab", False),
    534: ("lwbrx", "x_dab", False),
    535: ("lfsx", "x_fab", False),
    536: ("srw", "x_sab", True),
    539: ("srd", "x_sab", True),
    567: ("lfsux", "x_fab", False),
    597: ("lswi", "x_nb", False),
    598: ("sync", "sync", False),
    599: ("lfdx", "x_fab", False),
    631: ("lfdux", "x_fab", False),
    660: ("stdbrx", "x_dab_s", False),
    661: ("stswx", "x_dab_s", False),
    662: ("stwbrx", "x_dab_s", False),
    663: ("stfsx", "x_fab", False),
    695: ("stfsux", "x_fab", False),
    725: ("stswi", "x_nb_s", False),
    727: ("stfdx", "x_fab", False),
    759: ("stfdux", "x_fab", False),
    790: ("lhbrx", "x_dab", False),
    792: ("sraw", "x_sab", True),
    794: ("srad", "x_sab", True),
    824: ("srawi", "x_sh", True),
    826: ("sradi", "xs_sh", True),
    827: ("sradi", "xs_sh", True),
    854: ("eieio", "plain", False),
    918: ("sthbrx", "x_dab_s", False),
    922: ("extsh", "x_sa", True),
    954: ("extsb", "x_sa", True),
    982: ("icbi", "x_ab", False),
    983: ("stfiwx", "x_fab", False),
    986: ("extsw", "x_sa", True),
    1014: ("dcbz", "x_ab", False),
}

# OE=1 variants for XO-form arithmetic (xo + 512); mulhd/mulhdu/mulhw/mulhwu have OE reserved 0
_XO_ARITH = {8, 10, 40, 104, 136, 138, 200, 202, 232, 233, 234, 235, 266, 457, 459, 489, 491}


def _s16(val: int) -> int:
    return val - 0x10000 if val & 0x8000 else val


def _sext(val: int, bits: int) -> int:
    sign = 1 << (bits - 1)
    return (val ^ sign) - sign


def _unknown(word: int, offset: int) -> dict[str, object]:
    return {
        "offset": offset,
        "offset_hex": f"0x{offset:x}",
        "word": word,
        "word_hex": f"0x{word:08x}",
        "primary_opcode": (word >> 26) & 0x3F,
        "mnemonic": "unknown",
        "operands": [],
        "operand_text": f".long 0x{word:08x}",
        "known": False,
    }


def _known(word: int, offset: int, mnemonic: str, operands: list[object], operand_text: str) -> dict[str, object]:
    return {
        "offset": offset,
        "offset_hex": f"0x{offset:x}",
        "word": word,
        "word_hex": f"0x{word:08x}",
        "primary_opcode": (word >> 26) & 0x3F,
        "mnemonic": mnemonic,
        "operands": operands,
        "operand_text": operand_text,
        "known": True,
    }


def decode_ppc_instruction(word: int, offset: int = 0) -> dict[str, object]:
    """Decode one 32-bit big-endian PowerPC Book I instruction word."""
    if word in (0x00000000, 0xFFFFFFFF):
        return _unknown(word, offset)
    op = (word >> 26) & 0x3F
    rt = (word >> 21) & 0x1F
    ra = (word >> 16) & 0x1F
    rb = (word >> 11) & 0x1F

    if op in (2, 3):
        si = _s16(word & 0xFFFF)
        mnem = "tdi" if op == 2 else "twi"
        return _known(word, offset, mnem, [rt, f"r{ra}", si], f"{rt}, r{ra}, {si}")

    if op in (10, 11):
        if (word >> 22) & 1:
            return _unknown(word, offset)
        bf = (word >> 23) & 0x7
        lbit = (word >> 21) & 0x1
        imm = (word & 0xFFFF) if op == 10 else _s16(word & 0xFFFF)
        mnem = "cmpli" if op == 10 else "cmpi"
        imm_txt = f"0x{imm:x}" if op == 10 else str(imm)
        return _known(word, offset, mnem, [f"cr{bf}", lbit, f"r{ra}", imm], f"cr{bf}, {lbit}, r{ra}, {imm_txt}")

    if op in _D_FORM_ALU:
        mnem, kind = _D_FORM_ALU[op]
        if kind in ("rt_ra_si", "rt_ra0_si"):
            si = _s16(word & 0xFFFF)
            if kind == "rt_ra0_si" and ra == 0:
                short_mnem = "li" if mnem == "addi" else "lis"
                return _known(word, offset, short_mnem, [f"r{rt}", si], f"r{rt}, {si}")
            return _known(word, offset, mnem, [f"r{rt}", f"r{ra}", si], f"r{rt}, r{ra}, {si}")
        ui = word & 0xFFFF
        if op == 24 and rt == 0 and ra == 0 and ui == 0:
            return _known(word, offset, "nop", [], "")
        return _known(word, offset, mnem, [f"r{ra}", f"r{rt}", ui], f"r{ra}, r{rt}, 0x{ui:x}")

    if op in _D_FORM_MEM:
        mnem, reg_kind = _D_FORM_MEM[op]
        si = _s16(word & 0xFFFF)
        reg = f"f{rt}" if reg_kind == "frt" else f"r{rt}"
        return _known(word, offset, mnem, [reg, f"{si}(r{ra})"], f"{reg}, {si}(r{ra})")

    if op == 16:
        aa = (word >> 1) & 1
        lk = word & 1
        bd = _s16(word & 0xFFFC)
        mnem = "bc" + ("l" if lk else "") + ("a" if aa else "")
        target = bd if aa else offset + bd
        return _known(word, offset, mnem, [rt, ra, f"0x{target:x}"], f"{rt}, {ra}, 0x{target:x}")

    if op == 17:
        if (word & 0x03FFF01F) != 2:
            return _unknown(word, offset)
        lev = (word >> 5) & 0x7F
        return _known(word, offset, "sc", [lev] if lev else [], str(lev) if lev else "")

    if op == 18:
        aa = (word >> 1) & 1
        lk = word & 1
        li = _sext((word >> 2) & 0xFFFFFF, 24) << 2
        mnem = "b" + ("l" if lk else "") + ("a" if aa else "")
        target = li if aa else offset + li
        return _known(word, offset, mnem, [f"0x{target:x}"], f"0x{target:x}")

    if op == 19:
        xo = (word >> 1) & 0x3FF
        lk = word & 1
        base = _XL_OPS.get(xo)
        if base is None:
            return _unknown(word, offset)
        if base in ("bclr", "bcctr"):
            mnem = base + ("l" if lk else "")
            return _known(word, offset, mnem, [rt, ra], f"{rt}, {ra}")
        if lk:
            return _unknown(word, offset)
        if base in ("rfi", "rfid", "isync"):
            return _known(word, offset, base, [], "")
        if base == "mcrf":
            return _known(word, offset, "mcrf", [f"cr{(rt >> 2)}", f"cr{(ra >> 2)}"], f"cr{rt >> 2}, cr{ra >> 2}")
        return _known(word, offset, base, [rt, ra, rb], f"{rt}, {ra}, {rb}")

    if op in (20, 21, 23):
        sh = rb
        mb = (word >> 6) & 0x1F
        me = (word >> 1) & 0x1F
        rc = word & 1
        base = {20: "rlwimi", 21: "rlwinm", 23: "rlwnm"}[op]
        mnem = base + ("." if rc else "")
        third = f"r{sh}" if op == 23 else sh
        return _known(word, offset, mnem, [f"r{ra}", f"r{rt}", third, mb, me], f"r{ra}, r{rt}, {third}, {mb}, {me}")

    if op == 30:
        rc = word & 1
        sub_mds = (word >> 1) & 0xF
        if sub_mds in (8, 9):
            mnem = ("rldcl" if sub_mds == 8 else "rldcr") + ("." if rc else "")
            mbe = ((word >> 6) & 0x1F) | (((word >> 5) & 1) << 5)
            return _known(word, offset, mnem, [f"r{ra}", f"r{rt}", f"r{rb}", mbe], f"r{ra}, r{rt}, r{rb}, {mbe}")
        sub_md = (word >> 2) & 0x7
        md_names = {0: "rldicl", 1: "rldicr", 2: "rldic", 3: "rldimi"}
        if sub_md in md_names:
            mnem = md_names[sub_md] + ("." if rc else "")
            sh = rb | (((word >> 1) & 1) << 5)
            mbe = ((word >> 6) & 0x1F) | (((word >> 5) & 1) << 5)
            return _known(word, offset, mnem, [f"r{ra}", f"r{rt}", sh, mbe], f"r{ra}, r{rt}, {sh}, {mbe}")
        return _unknown(word, offset)

    if op == 31:
        xo = (word >> 1) & 0x3FF
        rc = word & 1
        oe = False
        spec = _X31_OPS.get(xo)
        if spec is None and (xo & 0x200) and (xo & 0x1FF) in _XO_ARITH:
            spec = _X31_OPS.get(xo & 0x1FF)
            oe = True
        if spec is None:
            return _unknown(word, offset)
        base, fmt, has_flags = spec
        suffix = ("o" if oe else "") + ("." if (rc and has_flags) else "")
        if rc and not has_flags:
            return _unknown(word, offset)
        mnem = base + suffix
        if fmt == "cmp":
            bf = (word >> 23) & 0x7
            lbit = (word >> 21) & 0x1
            return _known(word, offset, mnem, [f"cr{bf}", lbit, f"r{ra}", f"r{rb}"], f"cr{bf}, {lbit}, r{ra}, r{rb}")
        if fmt == "tw":
            return _known(word, offset, mnem, [rt, f"r{ra}", f"r{rb}"], f"{rt}, r{ra}, r{rb}")
        if fmt in ("xo_dab", "x_dab"):
            return _known(word, offset, mnem, [f"r{rt}", f"r{ra}", f"r{rb}"], f"r{rt}, r{ra}, r{rb}")
        if fmt == "x_dab_s":
            return _known(word, offset, mnem, [f"r{rt}", f"r{ra}", f"r{rb}"], f"r{rt}, r{ra}, r{rb}")
        if fmt in ("xo_da", "rd_only"):
            ops = [f"r{rt}"] if fmt == "rd_only" else [f"r{rt}", f"r{ra}"]
            return _known(word, offset, mnem, ops, ", ".join(ops))
        if fmt == "x_sab":
            return _known(word, offset, mnem, [f"r{ra}", f"r{rt}", f"r{rb}"], f"r{ra}, r{rt}, r{rb}")
        if fmt == "x_sa":
            return _known(word, offset, mnem, [f"r{ra}", f"r{rt}"], f"r{ra}, r{rt}")
        if fmt == "x_ab":
            return _known(word, offset, mnem, [f"r{ra}", f"r{rb}"], f"r{ra}, r{rb}")
        if fmt == "x_sh":
            return _known(word, offset, mnem, [f"r{ra}", f"r{rt}", rb], f"r{ra}, r{rt}, {rb}")
        if fmt == "xs_sh":
            sh = rb | (((word >> 1) & 1) << 5)
            return _known(word, offset, mnem, [f"r{ra}", f"r{rt}", sh], f"r{ra}, r{rt}, {sh}")
        if fmt == "mtcrf":
            fxm = (word >> 12) & 0xFF
            return _known(word, offset, mnem, [f"0x{fxm:02x}", f"r{rt}"], f"0x{fxm:02x}, r{rt}")
        if fmt == "spr":
            spr = ((word >> 16) & 0x1F) | (((word >> 11) & 0x1F) << 5)
            return _known(word, offset, mnem, [f"r{rt}", spr], f"r{rt}, {spr}")
        if fmt == "mtspr":
            spr = ((word >> 16) & 0x1F) | (((word >> 11) & 0x1F) << 5)
            return _known(word, offset, mnem, [spr, f"r{rt}"], f"{spr}, r{rt}")
        if fmt == "bf_only":
            return _known(word, offset, mnem, [f"cr{rt >> 2}"], f"cr{rt >> 2}")
        if fmt in ("x_nb", "x_nb_s"):
            return _known(word, offset, mnem, [f"r{rt}", f"r{ra}", rb], f"r{rt}, r{ra}, {rb}")
        if fmt == "x_fab":
            return _known(word, offset, mnem, [f"f{rt}", f"r{ra}", f"r{rb}"], f"f{rt}, r{ra}, r{rb}")
        return _known(word, offset, mnem, [], "")

    if op == 56:
        dq = _s16(word & 0xFFF0)
        return _known(word, offset, "lq", [f"r{rt}", f"{dq}(r{ra})"], f"r{rt}, {dq}(r{ra})")

    if op in (58, 62):
        sub = word & 0x3
        ds = _s16(word & 0xFFFC)
        names = {0: "ld", 1: "ldu", 2: "lwa"} if op == 58 else {0: "std", 1: "stdu", 2: "stq"}
        mnem = names.get(sub)
        if mnem is None:
            return _unknown(word, offset)
        return _known(word, offset, mnem, [f"r{rt}", f"{ds}(r{ra})"], f"r{rt}, {ds}(r{ra})")

    if op in (59, 63):
        rc = word & 1
        xo5 = (word >> 1) & 0x1F
        frc = (word >> 6) & 0x1F
        a_tbl = _FP59_A_OPS if op == 59 else _FP63_A_OPS
        if xo5 in a_tbl:
            base, kind = a_tbl[xo5]
            mnem = base + ("." if rc else "")
            if kind == "ab":
                return _known(word, offset, mnem, [f"f{rt}", f"f{ra}", f"f{rb}"], f"f{rt}, f{ra}, f{rb}")
            if kind == "ac":
                return _known(word, offset, mnem, [f"f{rt}", f"f{ra}", f"f{frc}"], f"f{rt}, f{ra}, f{frc}")
            if kind == "b":
                return _known(word, offset, mnem, [f"f{rt}", f"f{rb}"], f"f{rt}, f{rb}")
            return _known(word, offset, mnem, [f"f{rt}", f"f{ra}", f"f{frc}", f"f{rb}"], f"f{rt}, f{ra}, f{frc}, f{rb}")
        if op == 63:
            xo10 = (word >> 1) & 0x3FF
            xspec = _FP63_X_OPS.get(xo10)
            if xspec is not None:
                base, kind, has_rc = xspec
                if rc and not has_rc:
                    return _unknown(word, offset)
                mnem = base + ("." if (rc and has_rc) else "")
                if kind == "fcmp":
                    return _known(word, offset, mnem, [f"cr{rt >> 2}", f"f{ra}", f"f{rb}"], f"cr{rt >> 2}, f{ra}, f{rb}")
                if kind == "fd_fb":
                    return _known(word, offset, mnem, [f"f{rt}", f"f{rb}"], f"f{rt}, f{rb}")
                if kind == "fd_only":
                    return _known(word, offset, mnem, [f"f{rt}"], f"f{rt}")
                if kind == "bt_only":
                    return _known(word, offset, mnem, [rt], str(rt))
                if kind == "bf_bfa":
                    return _known(word, offset, mnem, [f"cr{rt >> 2}", f"cr{ra >> 2}"], f"cr{rt >> 2}, cr{ra >> 2}")
                if kind == "bf_u":
                    u = (word >> 12) & 0xF
                    return _known(word, offset, mnem, [f"cr{rt >> 2}", u], f"cr{rt >> 2}, {u}")
                if kind == "flm_fb":
                    flm = (word >> 17) & 0xFF
                    return _known(word, offset, mnem, [f"0x{flm:02x}", f"f{rb}"], f"0x{flm:02x}, f{rb}")

    return _unknown(word, offset)


def extract_non_cl_layout(data: bytes, recovery) -> dict[str, object]:
    """Separate metadata tables from executable procedure intervals in a non-CL *PGM."""
    if getattr(recovery, "program_model", None) == "OPM":
        raise UnsupportedFormatError(
            "ppc-disasm supports non-CL (ILE/EPM) program objects only; use opm-disasm for OPM CL"
        )
    ptrs = dict(getattr(recovery, "pointers", {}) or {})
    required = ("activation_end", "pep_end", "module_table", "maintenance_header", "observability")
    missing = [name for name in required if name not in ptrs]
    if missing:
        raise UnsupportedFormatError(
            f"non-CL program segment lacks required layout pointers ({', '.join(missing)})"
        )
    if len(data) <= _SEG_BASE:
        raise FormatError("program object is shorter than segment header")

    seg_base = getattr(getattr(recovery, "object_header", None), "segment_offset", _SEG_BASE)
    act_start = ptrs.get("activation_start", seg_base)
    act_end = ptrs["activation_end"]
    mod_off = ptrs["module_table"]
    maint_off = ptrs["maintenance_header"]
    obs_off = ptrs["observability"]
    table_floor = mod_off
    scan_start = max(seg_base, act_start & ~1)
    scan_limit = min(len(data), mod_off)

    procedures: list[dict[str, object]] = []
    pos = scan_start
    while pos + 0x18 <= scan_limit:
        tag = struct.unpack(">I", data[pos:pos + 4])[0]
        if tag in _PROC_TAGS:
            desc_raw = struct.unpack(">Q", data[pos + 0x10:pos + 0x18])[0]
            desc_off = seg_base + (desc_raw & 0xFFFFFF)
            if table_floor <= desc_off and desc_off + 0x10 <= min(len(data), maint_off):
                tot_len, hdr_len = struct.unpack(">II", data[desc_off + 8:desc_off + 16])
                code_start = pos + hdr_len - 0x10
                code_end = pos + tot_len
                if hdr_len >= 0x40 and tot_len > hdr_len and code_end <= scan_limit:
                    procedures.append({
                        "procedure_index": len(procedures),
                        "is_pep": tag == _PROC_TAGS[0],
                        "tag": f"0x{tag:08x}",
                        "header_offset": pos,
                        "header_offset_hex": f"0x{pos:x}",
                        "descriptor_offset": desc_off,
                        "descriptor_offset_hex": f"0x{desc_off:x}",
                        "header_bytes": code_start - pos,
                        "code_start": code_start,
                        "code_start_hex": f"0x{code_start:x}",
                        "code_end": code_end,
                        "code_end_hex": f"0x{code_end:x}",
                        "code_bytes": code_end - code_start,
                        "unaligned_trailing_bytes": (code_end - code_start) % 4,
                    })
                    pos = code_end + (code_end % 2)
                    continue
        pos += 2

    hdr_end = min(len(data), act_end + 1)
    if procedures:
        hdr_end = min(hdr_end, int(procedures[0]["header_offset"]))
    regions: list[dict[str, object]] = [{
        "kind": "header_and_activation_metadata",
        "start": seg_base,
        "end": hdr_end,
    }]
    cursor = hdr_end
    for proc in procedures:
        h_off = int(proc["header_offset"])
        c_start = int(proc["code_start"])
        c_end = int(proc["code_end"])
        if cursor < h_off:
            regions.append({"kind": "interleaved_metadata_or_padding", "start": cursor, "end": h_off})
        regions.append({"kind": "procedure_header_metadata", "start": h_off, "end": c_start})
        regions.append({
            "kind": "procedure_code",
            "procedure_index": proc["procedure_index"],
            "start": c_start,
            "end": c_end,
        })
        cursor = c_end
    if cursor < mod_off:
        regions.append({"kind": "trailing_tables_and_strings", "start": cursor, "end": mod_off})
    if mod_off < maint_off:
        regions.append({"kind": "module_descriptor_table", "start": mod_off, "end": maint_off})
    if maint_off < obs_off:
        regions.append({"kind": "maintenance_header", "start": maint_off, "end": obs_off})
    if obs_off < len(data):
        regions.append({"kind": "observability", "start": obs_off, "end": len(data)})

    return {
        "segment_base": seg_base,
        "pointers_resolved": dict(ptrs),
        "procedure_count": len(procedures),
        "procedures": procedures,
        "regions": regions,
    }


def disassemble_non_cl_program(data: bytes, recovery) -> dict[str, object]:
    """Decode executable intervals of a non-CL *PGM using big-endian PowerPC Book I."""
    layout = extract_non_cl_layout(data, recovery)
    procedures_out: list[dict[str, object]] = []
    mnemonic_counts: dict[str, int] = {}
    total_code_bytes = 0
    total_words = 0
    known_words = 0
    unknown_words = 0
    has_halfword_alignment = False

    for proc in layout["procedures"]:
        c_start = int(proc["code_start"])
        c_end = int(proc["code_end"])
        total_code_bytes += c_end - c_start
        insns: list[dict[str, object]] = []
        limit = c_end - ((c_end - c_start) % 4)
        for off in range(c_start, limit, 4):
            word = struct.unpack(">I", data[off:off + 4])[0]
            decoded = decode_ppc_instruction(word, off)
            mnem = str(decoded["mnemonic"])
            mnemonic_counts[mnem] = mnemonic_counts.get(mnem, 0) + 1
            total_words += 1
            if decoded["known"]:
                known_words += 1
            else:
                unknown_words += 1
            insns.append(decoded)
        remainder = c_end - limit
        trailing_halfword = None
        if remainder:
            has_halfword_alignment = True
            trailing_halfword = {
                "offset": limit,
                "offset_hex": f"0x{limit:x}",
                "bytes_hex": data[limit:c_end].hex(),
                "byte_length": remainder,
                "kind": "unaligned_trailing_halfword",
                "known": False,
            }
        proc_entry = dict(proc)
        proc_entry["decoded_word_count"] = len(insns)
        proc_entry["known_instruction_count"] = sum(1 for item in insns if item["known"])
        proc_entry["unknown_instruction_count"] = sum(1 for item in insns if not item["known"])
        proc_entry["trailing_halfword"] = trailing_halfword
        proc_entry["instructions"] = insns
        procedures_out.append(proc_entry)

    target_rel = getattr(recovery, "target_release", None)
    created_on = getattr(recovery, "created_on_release", getattr(recovery, "created_on", None))
    caveat = None
    if has_halfword_alignment or (target_rel and str(target_rel).startswith(("0x02", "V2"))):
        caveat = (
            "Program object targets V2/early release or contains mod-4==2 code intervals; "
            "fixed-width 32-bit PowerPC Book I decoding is applied only across 4-byte aligned "
            "procedure words while unmapped opcodes and trailing halfwords remain explicit."
        )

    return {
        "source": getattr(recovery, "source_name", getattr(recovery, "source", "<memory>")),
        "sha256": getattr(recovery, "source_sha256", getattr(recovery, "sha256", None)),
        "program_model": getattr(recovery, "program_model", "non_CL"),
        "isa_target": "powerpc_as_big_endian",
        "target_release": target_rel,
        "created_on": created_on,
        "isa_caveat": caveat,
        "layout": {
            "segment_base": layout["segment_base"],
            "procedure_count": layout["procedure_count"],
            "regions": layout["regions"],
        },
        "summary": {
            "procedure_count": len(procedures_out),
            "total_code_bytes": total_code_bytes,
            "decoded_word_count": total_words,
            "known_instruction_count": known_words,
            "unknown_instruction_count": unknown_words,
            "mnemonic_counts": dict(sorted(mnemonic_counts.items())),
        },
        "procedures": procedures_out,
    }
