"""Session 119 unit and field tests for all 5 Session 118 IBM-RE tool-gap closures (ablation v3.5.0).

Covers:
  - S118-GAP-1: Linux 31-bit s390 (ELF32-BE) literal-pool BASR/BAS call graph & WindowAnalyzer PLT parity
  - S118-GAP-2: PowerPC 32-bit ET_REL (.ko/.o R_PPC_REL24) & HP-UX IA-64 ET_REL (R_IA64_PCREL21B) relocations
  - S118-GAP-3: Non-PIC Solaris SPARC ET_DYN DT_TEXTREL (.rela.text R_SPARC_WDISP30/WPLT30) calls
  - S118-GAP-4: OS/2 LX EXEPACK2 (page_flags == 5) & ITERDATA1 (page_flags == 1) decompression + PKZIP Method-1 Unshrink
  - S118-GAP-5: Embedded RTOS object parsers (VxWorks m68040 BSD OMAGIC a.out, WinCE SH-3 COFF .OBJ, QNX4 Watcom OMF .lib)
"""
from __future__ import annotations

import struct
import unittest
from pathlib import Path

from ablation import __version__
from ablation.analyzers.binary_context import BinaryContext
from ablation.analyzers.rtos_objects import (
    is_bsd_m68k_aout,
    is_coff_obj,
    is_omf_lib,
    parse_bsd_m68k_aout,
    parse_coff_obj,
    parse_omf_lib,
)
from ablation.analyzers.window_analyzer import WindowAnalyzer
from ablation.os2.lx import decompress_exepack2_page, decompress_iterdata1_page
from ablation.parsers.pkg_archives import parse_zip_archive, read_zip_member_bytes, unshrink_pkzip
from ablation.zoe_stem.re_pipeline import _classify_cfg_insn

S118_STAGE = Path(
    "/media/cowboy/research/IBM-RE/analysis/session118/"
    "20261221T125500Z-edgelb-os2cm2-rosert-bluegene-pacbase-10isa/staging"
)
OS2_B05_ZIP = Path("/media/cowboy/research/IBM-RE/OS2-CM2/afa6021/b05.zip")


class TestSession119ToolGaps(unittest.TestCase):
    def test_version_at_least_350(self) -> None:
        parts = tuple(int(x) for x in __version__.split(".")[:3])
        self.assertGreaterEqual(parts, (3, 5, 0))

    def test_exepack2_and_iterdata1_synthetic(self) -> None:
        # EXEPACK2: ctl=0 literal(5)="HELLO", ctl=0 rle(0, 4, '!'), ctl=1 backref(lits=0, mlen=3, dist=5), ctl=0 stop(0,0)
        # ctl=0 cnt=5 -> (5<<2)|0 = 0x14 + b"HELLO"
        # ctl=0 rle -> 0x00, 0x04, ord('!')
        # ctl=2 backref(mlen=3 -> (0<<2)|2, dist=9 -> (9<<4) = 0x90) -> w=0x0092 -> copies "HEL"
        # ctl=0 stop -> 0x00, 0x00
        stream = bytes([0x14]) + b"HELLO" + bytes([0x00, 0x04, ord("!"), 0x92, 0x00, 0x00, 0x00])
        dec = decompress_exepack2_page(stream, page_size=64)
        self.assertEqual(dec, b"HELLO!!!!HEL")

        # ITERDATA1: 3 copies of b"AB" + 2 copies of b"Z"
        it_stream = struct.pack("<HH", 3, 2) + b"AB" + struct.pack("<HH", 2, 1) + b"Z"
        self.assertEqual(decompress_iterdata1_page(it_stream, page_size=64), b"ABABABZZ")

    def test_pkzip_unshrink_synthetic(self) -> None:
        # Encode b"ABAB" with 9-bit LZW: 'A'(65), 'B'(66), code 257 ("AB")
        codes = [65, 66, 257]
        bit_buf = 0
        bit_cnt = 0
        raw = bytearray()
        for c in codes:
            bit_buf |= c << bit_cnt
            bit_cnt += 9
            while bit_cnt >= 8:
                raw.append(bit_buf & 0xFF)
                bit_buf >>= 8
                bit_cnt -= 8
        if bit_cnt:
            raw.append(bit_buf & 0xFF)
        self.assertEqual(unshrink_pkzip(bytes(raw), 4), b"ABAB")

    def test_bsd_m68k_aout_synthetic(self) -> None:
        # 16-byte .text: link.w a6,#0 (4e56 0000); bsr.l 0 (61ff 0000 0000); unlk a6 (4e5e); rts (4e75)
        text = bytes.fromhex("4e56000061ff000000004e5e4e750000")
        # 1 text reloc at offset 6 (the 4-byte disp after 61ff) referencing symbol 1 (_ext_fn), extern=1, pcrel=1
        r_info = (1 << 8) | (1 << 7) | (2 << 5) | (1 << 4)
        trel = struct.pack(">II", 6, r_info)
        # String table: \x00_foo\x00_ext_fn\x00
        str_body = b"\x00_foo\x00_ext_fn\x00"
        strtab = struct.pack(">I", len(str_body) + 4) + str_body
        # 2 nlist symbols: _foo (N_TEXT|N_EXT=0x05, val=0), _ext_fn (N_UNDF|N_EXT=0x01, val=0)
        syms = struct.pack(">IBBhI", 5, 0x05, 0, 0, 0) + struct.pack(">IBBhI", 10, 0x01, 0, 0, 0)
        hdr = struct.pack(">8I", 0x00020107, len(text), 0, 0, len(syms), 0, len(trel), 0)
        blob = hdr + text + trel + syms + strtab
        self.assertTrue(is_bsd_m68k_aout(blob))
        img = parse_bsd_m68k_aout(blob, source="synthetic_m68k.o")
        self.assertEqual(img.exports.get("_foo"), 0)
        self.assertEqual(list(img.plt.values()), ["_ext_fn"])
        self.assertEqual(len(img.call_edges), 1)
        self.assertEqual(img.call_edges[0][2], "_ext_fn")

    def test_coff_sh3_obj_synthetic(self) -> None:
        # Minimal SH-3 COFF .OBJ: 1 .text section (8 bytes), 1 reloc to external _puts, 2 symbols
        text = bytes.fromhex("00e00b0009000b00")
        rel_off = 20 + 40 + len(text)
        sym_off = rel_off + 10
        hdr = struct.pack("<HHIIIHH", 0x01A2, 1, 0, sym_off, 2, 0, 0)
        shdr = b".text\x00\x00\x00" + struct.pack("<IIIIIIHHI", 0, 0, len(text), 60, rel_off, 0, 1, 0, 0x60000020)
        rel = struct.pack("<IIH", 2, 1, 1)
        s0 = b"_sh_fn\x00\x00" + struct.pack("<IhHBB", 0, 1, 0x20, 2, 0)
        s1 = b"_puts\x00\x00\x00" + struct.pack("<IhHBB", 0, 0, 0x20, 2, 0)
        strtab = struct.pack("<I", 4)
        blob = hdr + shdr + text + rel + s0 + s1 + strtab
        self.assertTrue(is_coff_obj(blob))
        img = parse_coff_obj(blob, source="synthetic_sh3.OBJ")
        self.assertEqual(img.arch, "sh3")
        self.assertIn("_sh_fn", img.exports)
        self.assertEqual(list(img.plt.values()), ["_puts"])
        self.assertEqual(len(img.call_edges), 1)

    def test_omf_lib_synthetic(self) -> None:
        # 32-byte page OMF library with 1 module "mod1", 1 PUBDEF32 "_pub", 1 EXTDEF "_ext", MODEND, LIBEND
        pg = 32
        libhdr = struct.pack("<BHIH", 0xF0, pg - 3, pg * 4, 1) + b"\x00" * (pg - 9)

        def rec(rt: int, body: bytes) -> bytes:
            return struct.pack("<BH", rt, len(body) + 1) + body + b"\x00"

        mod = (
            rec(0x80, bytes([4]) + b"mod1")
            + rec(0x8C, bytes([4]) + b"_ext" + bytes([0]))
            + rec(0x91, bytes([0, 1, 4]) + b"_pub" + struct.pack("<I", 0) + bytes([0]))
            + rec(0xA1, bytes([1]) + struct.pack("<I", 0) + b"\x90\x90\x90\xc3")
            + rec(0x8A, b"\x00")
        )
        pad = (pg - (len(mod) % pg)) % pg
        blob = libhdr + mod + (b"\x00" * pad) + rec(0xF1, b"")
        self.assertTrue(is_omf_lib(blob))
        info = parse_omf_lib(blob, source="synthetic.lib")
        self.assertEqual(info.module_count, 1)
        self.assertEqual(info.total_publics, 1)
        self.assertEqual(info.total_externals, 1)
        self.assertEqual(info.modules[0].name, "mod1")
        self.assertEqual(info.modules[0].publics, ("_pub",))
        self.assertEqual(info.modules[0].externals, ("_ext",))

    def test_cfg_classifier_m68k_and_sh3(self) -> None:
        self.assertEqual(_classify_cfg_insn("bsr.l", "$0"), (True, False, False, False))
        self.assertEqual(_classify_cfg_insn("bra.w", "0x20"), (False, False, True, True))
        self.assertEqual(_classify_cfg_insn("bt/s", "0x40"), (False, False, False, True))
        self.assertEqual(_classify_cfg_insn("rts", ""), (False, True, False, False))

    def test_field_session118_all_five_closures(self) -> None:
        if not S118_STAGE.exists():
            self.skipTest("Session 118 staging directory not present")

        # S118-GAP-1: 31-bit s390
        p_s390 = S118_STAGE / "elb_s390_libCMNExecutorInterface.so"
        bc_s390 = BinaryContext.build(str(p_s390))
        wa_s390 = WindowAnalyzer(p_s390.read_bytes(), path=str(p_s390))
        self.assertEqual(len(bc_s390.plt), 70)
        self.assertEqual(len(wa_s390.plt), 70)
        self.assertGreaterEqual(len(bc_s390.call_edges), 1000)

        # S118-GAP-2: PPC32 ET_REL & IA-64 ET_REL
        bc_ppc = BinaryContext.build(str(S118_STAGE / "rosert_chorus_ppc603_awz.o"))
        self.assertEqual(len(bc_ppc.call_edges), 138)
        self.assertEqual(len(bc_ppc.plt), 11)
        bc_bg = BinaryContext.build(str(S118_STAGE / "bg_gpfs_mmfs26"))
        self.assertGreaterEqual(len(bc_bg.call_edges), 8000)
        self.assertGreaterEqual(len(bc_bg.plt), 150)
        bc_ia64 = BinaryContext.build(str(S118_STAGE / "elb_ia64_ibmlb_kmod"))
        self.assertGreaterEqual(len(bc_ia64.plt), 30)
        named_ia64 = sum(1 for _, _, lbl in bc_ia64.call_edges if lbl and not lbl.startswith("sub_"))
        self.assertEqual(named_ia64, len(bc_ia64.call_edges))

        # S118-GAP-3: Non-PIC Solaris SPARC DT_TEXTREL
        bc_sp = BinaryContext.build(str(S118_STAGE / "elb_sparc_libCMNExecutorInterface.so"))
        self.assertGreaterEqual(len(bc_sp.plt), 45)
        named_sp = sum(1 for _, _, lbl in bc_sp.call_edges if lbl and not lbl.startswith("sub_"))
        self.assertGreaterEqual(named_sp, 1000)

        # S118-GAP-4: OS/2 LX EXEPACK2 + PKZIP Method-1 Shrink
        p_cm = S118_STAGE / "os2cm2_lx_CMCONFIG.DLL"
        bc_cm = BinaryContext.build(str(p_cm))
        wa_cm = WindowAnalyzer(p_cm.read_bytes(), path=str(p_cm))
        self.assertGreaterEqual(len(bc_cm.strings), 5000)
        self.assertEqual(len(bc_cm.strings), len(wa_cm.strings))
        self.assertEqual(len(bc_cm.plt), len(wa_cm.plt))
        self.assertGreaterEqual(len(bc_cm.func_starts), 500)
        if OS2_B05_ZIP.exists():
            zraw = OS2_B05_ZIP.read_bytes()
            zinfo = parse_zip_archive(zraw)
            self.assertTrue(all(m.supported for m in zinfo.members))
            out = read_zip_member_bytes(zraw, "CMLIB/SYSLEVEL.AFA", verify_crc=True)
            self.assertEqual(len(out), 165)
            self.assertIn(b"AFA6021", out)

        # S118-GAP-5: VxWorks m68040, WinCE SH-3 COFF, QNX4 OMF .lib
        p_m68k = S118_STAGE / "rosert_vxworks_m68040_awz.o"
        bc_m68k = BinaryContext.build(str(p_m68k))
        wa_m68k = WindowAnalyzer(p_m68k.read_bytes(), path=str(p_m68k))
        self.assertEqual(bc_m68k.arch, "m68k")
        self.assertEqual(wa_m68k.arch, "m68k")
        self.assertGreaterEqual(len(bc_m68k.func_starts), 50)
        self.assertEqual(len(bc_m68k.plt), len(wa_m68k.plt))
        self.assertGreaterEqual(len(bc_m68k.call_edges), 80)

        p_sh3 = S118_STAGE / "rosert_wince_sh3_awn.OBJ"
        bc_sh3 = BinaryContext.build(str(p_sh3))
        wa_sh3 = WindowAnalyzer(p_sh3.read_bytes(), path=str(p_sh3))
        self.assertEqual(bc_sh3.arch, "sh3")
        self.assertEqual(wa_sh3.arch, "sh3")
        self.assertGreaterEqual(len(bc_sh3.func_starts), 15)
        self.assertEqual(len(bc_sh3.plt), len(wa_sh3.plt))

        omf = parse_omf_lib((S118_STAGE / "rosert_qnx4_libObjecTime.lib").read_bytes())
        self.assertEqual(omf.module_count, 632)
        self.assertGreaterEqual(omf.total_publics, 750)


if __name__ == "__main__":
    unittest.main()
