"""Unit, integration, and IBM-RE corpus tests for pure-stdlib ablation.alpha."""
from __future__ import annotations

import io
import json
from pathlib import Path
import struct
import subprocess
import sys
import tarfile
import unittest

from ablation.alpha import (
    ALPHA_MAGIC,
    HDRR_MAGIC,
    AlphaDecoder,
    AlphaEcoffError,
    parse_alpha_ecoff,
    read_alpha_ecoff,
)
from ablation.analyzers.binary_context import BinaryContext
from ablation.analyzers.window_analyzer import WindowAnalyzer

IBM_RE_ROOT = Path("/media/cowboy/research/IBM-RE")
DXEXEC_PATH = IBM_RE_ROOT / "dxexec"
TWS_OSF_TAR = IBM_RE_ROOT / "TWS-ExoticPlatforms/8.3.0-FP0008/OSF_8.3.0-TIV-TWS-FP0008.TAR"
MQ_TRU64_TARZ = IBM_RE_ROOT / "MQSeries/tru64/IC41350.Tru64.p510b.CSD09.ifix.tar.Z"


def _enc_mem(op: int, ra: int, rb: int, disp16: int) -> int:
    return ((op & 0x3F) << 26) | ((ra & 0x1F) << 21) | ((rb & 0x1F) << 16) | (disp16 & 0xFFFF)


def _enc_br(op: int, ra: int, disp21: int) -> int:
    return ((op & 0x3F) << 26) | ((ra & 0x1F) << 21) | (disp21 & 0x1FFFFF)


def _enc_opr_reg(op: int, ra: int, rb: int, fn: int, rc: int) -> int:
    return ((op & 0x3F) << 26) | ((ra & 0x1F) << 21) | ((rb & 0x1F) << 16) | ((fn & 0x7F) << 5) | (rc & 0x1F)


def _enc_opr_lit(op: int, ra: int, lit: int, fn: int, rc: int) -> int:
    return (
        ((op & 0x3F) << 26)
        | ((ra & 0x1F) << 21)
        | ((lit & 0xFF) << 13)
        | (1 << 12)
        | ((fn & 0x7F) << 5)
        | (rc & 0x1F)
    )


def _enc_jmp(hint_kind: int, ra: int, rb: int, hint_disp: int = 0) -> int:
    return (0x1A << 26) | ((ra & 0x1F) << 21) | ((rb & 0x1F) << 16) | ((hint_kind & 3) << 14) | (hint_disp & 0x3FFF)


def _build_synthetic_ecoff() -> bytes:
    """Build a minimal valid Alpha ECOFF binary with multi-GOT, .pdata/.xdata, and HDRR."""
    text_va = 0x120001000
    rdata_va = 0x120002000
    pdata_va = 0x120002100
    dynstr_va = 0x120002200
    dynsym_va = 0x120002300
    dyn_va = 0x120002400
    liblist_va = 0x120002500
    xdata_va = 0x140000100
    got_va = 0x140000200
    gp_val = got_va + 0x7FF0

    # .text instructions:
    # +0x00 (main): ldq pv, -0x7fe8(gp) -> GOT[1] (printf)
    # +0x04:        jsr ra, (pv), 0
    # +0x08:        ldq s0, -0x7fe0(gp) -> GOT[2] (helper)
    # +0x0c:        bsr ra, +0x10       -> helper at text_va + 0x20
    # +0x10:        jsr ra, (s0), 0     -> GOT[2] preserved across bsr in callee-saved s0
    # +0x14:        ret zero, (ra), 1
    # +0x18..+0x1c: nop (bis zero, zero, zero)
    # +0x20 (helper): ret zero, (ra), 1
    got_off_1 = (got_va + 8) - gp_val   # -0x7fe8 -> GOT[1] -> dynsym[1] (printf)
    got_off_2 = (got_va + 16) - gp_val  # -0x7fe0 -> GOT[2] -> dynsym[2] (helper)
    nop = _enc_opr_reg(0x11, 31, 31, 0x20, 31)
    text_words = [
        _enc_mem(0x29, 27, 29, got_off_1),
        _enc_jmp(1, 26, 27, 0),
        _enc_mem(0x29, 9, 29, got_off_2),
        _enc_br(0x34, 26, 4),  # (0x100c + 4) + 16 = 0x1020
        _enc_jmp(1, 26, 9, 0),
        _enc_jmp(2, 31, 26, 1),
        nop,
        nop,
        _enc_jmp(2, 31, 26, 1),
    ]
    text_bytes = b"".join(struct.pack("<I", w) for w in text_words)
    rdata_bytes = b"hello_alpha_ecoff\x00"

    # .dynstr: "\0libc.so\0printf\0helper\0main\0"
    dynstr_bytes = b"\x00libc.so\x00printf\x00helper\x00main\x00"
    off_libc = 1
    off_printf = dynstr_bytes.index(b"printf\x00")
    off_helper = dynstr_bytes.index(b"helper\x00")
    off_main = dynstr_bytes.index(b"main\x00")

    # .dynsym (4 entries x 24B: <IIQIBBH>)
    dynsym_bytes = b"".join([
        struct.pack("<IIQIBBH", 0, 0, 0, 0, 0, 0, 0),
        struct.pack("<IIQIBBH", off_printf, 0, 0, 0, 0x12, 0, 0x0000),  # SHN_UNDEF FUNC
        struct.pack("<IIQIBBH", off_helper, 0, text_va + 0x20, 4, 0x12, 0, 0xFF01),
        struct.pack("<IIQIBBH", off_main, 0, text_va, 0x20, 0x12, 0, 0xFF01),
    ])

    # .got: GOT[0]=local(rdata_va), GOT[1]=printf(0x3ff80001000), GOT[2]=helper, GOT[3]=main
    got_bytes = struct.pack("<4Q", rdata_va, 0x3FF80001000, text_va + 0x20, text_va)

    # .dynamic (with Tru64 high-word 0x100000000 on 32-bit tags to test masking!)
    dyn_entries = [
        (0x7000000A, 1),                      # DT_MIPS_LOCAL_GOTNO = 1
        (0x70000013, 1),                      # DT_MIPS_GOTSYM = 1
        (0x70000011, 0x100000004),            # DT_MIPS_SYMTABNO = 4 (with high-word artifact)
        (1, 0x100000000 | off_libc),          # DT_NEEDED = libc.so
        (3, got_va),                          # DT_PLTGOT
        (5, dynstr_va),                       # DT_STRTAB
        (6, dynsym_va),                       # DT_SYMTAB
        (0, 0),
    ]
    dyn_bytes = b"".join(struct.pack("<QQ", t, v) for t, v in dyn_entries)
    liblist_bytes = struct.pack("<IIIII", off_libc, 0x12345678, 0xABCDEF01, 1, 0)

    # .xdata (short RPD: flags=0x0001, entry_len=2, frame_size=2*8=16)
    xdata_bytes = struct.pack("<II", (2 << 24) | 0x0001, 2)
    # .pdata: 2 entries + sentinel
    # entry 0 (main @ text_va): w0 = (text_va - pdata_va), rpd_off = xdata_va - (pdata_va + 4)
    w0_0 = (text_va - pdata_va) & 0xFFFFFFFF
    w1_0 = (xdata_va - (pdata_va + 4)) & 0xFFFFFFFF
    w0_1 = (text_va + 0x20 - pdata_va) & 0xFFFFFFFF
    w1_1 = 0
    w0_2 = (text_va + 0x24 - pdata_va) & 0xFFFFFFFF
    pdata_bytes = struct.pack("<6I", w0_0, w1_0, w0_1, w1_1, w0_2, 0)

    # Lay out file sections after FILHDR(24) + AOUTHDR(80) + 9 * SCNHDR(64) = 680
    sec_specs = [
        (".text", text_va, text_bytes, 0x20),
        (".rdata", rdata_va, rdata_bytes, 0x100),
        (".pdata", pdata_va, pdata_bytes, 0x2800000),
        (".dynstr", dynstr_va, dynstr_bytes, 0x10000),
        (".dynsym", dynsym_va, dynsym_bytes, 0x4000),
        (".dynamic", dyn_va, dyn_bytes, 0x2000),
        (".liblist", liblist_va, liblist_bytes, 0x40000),
        (".xdata", xdata_va, xdata_bytes, 0x2400000),
        (".got", got_va, got_bytes, 0x1000),
    ]
    header_end = 24 + 80 + len(sec_specs) * 64
    cur = (header_end + 15) & ~15
    body = bytearray(cur)
    scnhdrs = bytearray()
    for name, va, content, sflags in sec_specs:
        off = len(body)
        body.extend(content)
        if len(body) % 16:
            body.extend(b"\x00" * (16 - len(body) % 16))
        scnhdrs.extend(name.encode("ascii").ljust(8, b"\x00"))
        scnhdrs.extend(struct.pack("<QQQQQQHHI", va, va, len(content), off, 0, 0, 0, 0, sflags))

    # Append HDRR (144 B) + 2 PDRs (128 B) + ss_ext + 1 EXTR (24 B)
    symptr = len(body)
    cb_pd = symptr + 144
    cb_ss_ext = cb_pd + 128
    ss_ext = b"main\x00helper\x00"
    cb_ext = cb_ss_ext + len(ss_ext)
    hdrr = struct.pack(
        "<HHIIIIIIIIIIIQQQQQQQQQQQQ",
        HDRR_MAGIC, 0x30D, 0, 0, 2, 0, 0, 0, 0, len(ss_ext), 0, 0, 1,
        0, 0, 0, cb_pd, 0, 0, 0, 0, cb_ss_ext, 0, 0, cb_ext,
    )
    pdrs = struct.pack("<Q", text_va) + b"\x00" * 56 + struct.pack("<Q", text_va + 0x20) + b"\x00" * 56
    extr = struct.pack("<QIIIi", text_va, 0, (1 << 6) | 6, 0, 0)  # stProc=6, scText=1
    body.extend(hdrr + pdrs + ss_ext + extr)

    filhdr = struct.pack("<HHIQIHH", ALPHA_MAGIC, len(sec_specs), 0x34200000, symptr, 144, 80, 0x3007)
    aouthdr = struct.pack(
        "<HHIQQQQQQQIIQ",
        0x010B, 0x30D, 4, len(text_bytes), len(got_bytes), 0,
        text_va, text_va, xdata_va, got_va + len(got_bytes), 0, 0, gp_val,
    )
    body[0:24] = filhdr
    body[24:104] = aouthdr
    body[104:104 + len(scnhdrs)] = scnhdrs
    return bytes(body)


class AlphaDecoderUnitTests(unittest.TestCase):
    def setUp(self) -> None:
        self.dec = AlphaDecoder()

    def test_decodes_all_major_alpha_formats_and_marks_unknowns(self) -> None:
        # call_pal bpt
        i_pal = self.dec.decode(0x00000080, 0x1000)
        self.assertEqual(i_pal.text, "call_pal bpt")
        self.assertFalse(i_pal.is_unknown)

        # lda sp, -16(sp)
        i_lda = self.dec.decode(_enc_mem(0x08, 30, 30, -16), 0x1004)
        self.assertEqual(i_lda.mnemonic, "lda")
        self.assertEqual(i_lda.operands, "sp, -16(sp)")
        self.assertEqual(i_lda.imm, -16)

        # addq a0, 0x4, v0 (literal form)
        i_addq = self.dec.decode(_enc_opr_lit(0x10, 16, 4, 0x20, 0), 0x1008)
        self.assertEqual(i_addq.text, "addq a0, 0x4, v0")

        # cmovne t0, t1, v0
        i_cmov = self.dec.decode(_enc_opr_reg(0x11, 1, 2, 0x26, 0), 0x100C)
        self.assertEqual(i_cmov.text, "cmovne t0, t1, v0")

        # sll t0, 0x3, t1
        i_sll = self.dec.decode(_enc_opr_lit(0x12, 1, 3, 0x39, 2), 0x1010)
        self.assertEqual(i_sll.text, "sll t0, 0x3, t1")

        # mulq t0, t1, v0
        i_mul = self.dec.decode(_enc_opr_reg(0x13, 1, 2, 0x20, 0), 0x1014)
        self.assertEqual(i_mul.text, "mulq t0, t1, v0")

        # IEEE FP addt (fn11 = 0x0a0 -> trap=0, rnd=2 normal, base=0x20) and cvttq/c (fn11 = 0x02f)
        i_addt = self.dec.decode((0x16 << 26) | (1 << 21) | (2 << 16) | (0x0A0 << 5) | 3, 0x1018)
        self.assertEqual(i_addt.text, "addt f1, f2, f3")
        i_cvttq = self.dec.decode((0x16 << 26) | (31 << 21) | (2 << 16) | (0x02F << 5) | 3, 0x101C)
        self.assertEqual(i_cvttq.text, "cvttq/c f2, f3")

        # FLTL cpys f0, f1, f2
        i_cpys = self.dec.decode((0x17 << 26) | (0 << 21) | (1 << 16) | (0x020 << 5) | 2, 0x1020)
        self.assertEqual(i_cpys.text, "cpys f0, f1, f2")

        # MISC mb
        i_mb = self.dec.decode((0x18 << 26) | 0x4000, 0x1024)
        self.assertEqual(i_mb.text, "mb")

        # JMP/JSR/RET
        i_jsr = self.dec.decode(_enc_jmp(1, 26, 27, 0x10), 0x1028)
        self.assertTrue(i_jsr.is_call and i_jsr.is_indirect_call)
        self.assertEqual(i_jsr.mnemonic, "jsr")
        i_ret = self.dec.decode(_enc_jmp(2, 31, 26, 1), 0x102C)
        self.assertTrue(i_ret.is_return)

        # FPTI sextb t0, v0
        i_sext = self.dec.decode(_enc_opr_reg(0x1C, 31, 1, 0x00, 0), 0x1030)
        self.assertEqual(i_sext.text, "sextb t0, v0")

        # Direct branch bsr ra, target
        i_bsr = self.dec.decode(_enc_br(0x34, 26, -2), 0x1034)
        self.assertTrue(i_bsr.is_call and i_bsr.is_direct_call)
        self.assertEqual(i_bsr.target_va, 0x1030)

        # Unmapped opcode 0x01 stays explicit .long
        i_unk = self.dec.decode(0x04000000, 0x1038)
        self.assertTrue(i_unk.is_unknown)
        self.assertEqual(i_unk.mnemonic, ".long")


class AlphaEcoffValidationTests(unittest.TestCase):
    def test_fail_closed_validation(self) -> None:
        with self.assertRaises(AlphaEcoffError):
            parse_alpha_ecoff(b"short")
        with self.assertRaises(AlphaEcoffError):
            parse_alpha_ecoff(b"\x84\x01" + b"\x00" * 40)
        # Excessive section count rejected
        bad_nscns = struct.pack("<HHIQIHH", ALPHA_MAGIC, 5000, 0, 0, 0, 0, 0)
        with self.assertRaises(AlphaEcoffError):
            parse_alpha_ecoff(bad_nscns)
        # Out-of-bounds section file offset rejected
        bad_sec = (
            struct.pack("<HHIQIHH", ALPHA_MAGIC, 1, 0, 0, 0, 0, 0)
            + b".text\x00\x00\x00"
            + struct.pack("<QQQQQQHHI", 0x1000, 0x1000, 0x100, 0x9999, 0, 0, 0, 0, 0x20)
        )
        with self.assertRaises(AlphaEcoffError):
            parse_alpha_ecoff(bad_sec)

    def test_synthetic_ecoff_got_pdata_hdrr_and_context(self) -> None:
        blob = _build_synthetic_ecoff()
        img = parse_alpha_ecoff(blob, "synthetic.alpha")
        self.assertEqual(img.file_header["object_type"], "F_CALL_SHARED")
        self.assertEqual(img.needed_libraries, ["libc.so"])
        self.assertEqual(len(img.libraries), 1)
        self.assertEqual(img.libraries[0].name, "libc.so")
        self.assertEqual(img.got_tables, [(1, 1)])
        self.assertIsNotNone(img.hdrr)
        self.assertEqual(img.hdrr_pdr_addrs, [0x120001000, 0x120001020])
        self.assertEqual(len(img.procedures), 2)
        self.assertEqual(img.procedures[0].name, "main")
        self.assertEqual(img.procedures[0].frame_size, 16)
        self.assertEqual(img.procedures[0].entry_length_insns, 2)
        self.assertEqual(img.procedures[1].name, "helper")

        calls = img.call_sites(0x120001000, 0x120001024)
        self.assertEqual(len(calls), 3)
        self.assertEqual(calls[0]["kind"], "jsr")
        self.assertEqual(calls[0]["name"], "printf")
        self.assertEqual(calls[0]["resolution"], "got_dynsym")
        self.assertEqual(calls[1]["kind"], "bsr")
        self.assertEqual(calls[1]["name"], "helper")
        self.assertEqual(calls[2]["kind"], "jsr")
        self.assertEqual(calls[2]["name"], "helper")  # preserved in callee-saved s0 across bsr!

        inv = img.code_inventory()
        self.assertEqual(inv["totals"]["instructions"], 9)
        self.assertEqual(inv["totals"]["unknown_instructions"], 0)
        self.assertEqual(inv["totals"]["indirect_jsr_got_resolved"], 2)

        with self.assertRaises(AlphaEcoffError):
            list(img.instructions(0x120001001, 0x120001010))

        # BinaryContext & WindowAnalyzer work directly from synthetic bytes
        ctx = BinaryContext._build_alpha_ecoff(blob, "synthetic.alpha", img.sha256)
        self.assertEqual(ctx.arch, "alpha")
        self.assertEqual(ctx.func_starts, [0x120001000, 0x120001020])
        self.assertIn("main", ctx.exports)
        self.assertEqual(ctx.plt[0x140000208], "printf")
        self.assertIn("hello_alpha_ecoff", ctx.strings.values())
        self.assertEqual(len(ctx.call_edges), 3)

        wa = WindowAnalyzer(blob, path="synthetic.alpha")
        self.assertEqual(wa.arch, "alpha")
        lines = wa.dump(0x120001000, window=36)
        joined = "\n".join(lines)
        self.assertIn("[FUNC_START main]", joined)
        self.assertIn("GOT -> printf", joined)
        self.assertIn("PLT -> helper", joined)


@unittest.skipUnless(DXEXEC_PATH.exists(), "IBM-RE dxexec corpus not present")
class AlphaIbmReCorpusTests(unittest.TestCase):
    def test_dxexec_full_recovery_and_binary_context(self) -> None:
        img = read_alpha_ecoff(DXEXEC_PATH)
        self.assertEqual(img.file_header["object_type"], "F_CALL_SHARED")
        self.assertTrue(img.file_header["stripped"])
        self.assertEqual(img.needed_libraries, ["libX11.so", "libXext.so", "libm.so", "libc.so"])
        self.assertEqual(len(img.sections), 20)
        self.assertEqual(len(img.dynsym), 3103)
        self.assertEqual(len(img.got_values), 4276)
        self.assertEqual(len(img.procedures), 5476)
        self.assertEqual(img.symbol_at_va(0x120035BD0), "main")
        self.assertEqual(img.symbol_at_va(0x120035C00), "DXmain")

        inv = img.code_inventory()
        totals = inv["totals"]
        self.assertEqual(totals["instructions"], 1263200)
        self.assertEqual(totals["unknown_instructions"], 0)
        self.assertEqual(totals["direct_calls"], 47887)
        self.assertEqual(totals["indirect_jsr_calls"], 11439)
        self.assertGreaterEqual(totals["indirect_jsr_got_resolved"], 10550)

        # WindowAnalyzer inline GOT & direct call annotations on main/DXmain
        wa = WindowAnalyzer.from_path(str(DXEXEC_PATH))
        self.assertEqual(wa.arch, "alpha")
        text = wa.dump_text(0x120035BD0, window=128)
        self.assertIn("[FUNC_START main]", text)
        self.assertIn("PLT -> DXmain", text)
        self.assertIn("GOT -> getrlimit", text)

        # BinaryContext integration
        ctx = BinaryContext.load_or_build(str(DXEXEC_PATH))
        self.assertEqual(ctx.arch, "alpha")
        self.assertEqual(ctx.base_va, 0x120000000)
        self.assertEqual(len(ctx.func_starts), 5476)
        self.assertEqual(ctx.exports.get("main"), 0x120035BD0)
        self.assertGreater(len(ctx.strings), 20000)
        self.assertGreater(len(ctx.call_edges), 58000)

    def test_cli_subcommands_on_dxexec(self) -> None:
        for cmd in (
            [sys.executable, "-m", "ablation.alpha", "info", str(DXEXEC_PATH)],
            [sys.executable, "-m", "ablation.alpha", "libraries", str(DXEXEC_PATH)],
            [sys.executable, "-m", "ablation.alpha", "procedures", str(DXEXEC_PATH), "--limit", "5"],
            [sys.executable, "-m", "ablation.alpha", "disassemble", str(DXEXEC_PATH), "0x120035bd0", "--length", "0x30"],
            [sys.executable, "-m", "ablation.alpha", "calls", str(DXEXEC_PATH), "0x120035bd0", "--length", "0x80"],
        ):
            proc = subprocess.run(cmd, capture_output=True, text=True, check=True)
            self.assertEqual(proc.stderr, "")
            data = json.loads(proc.stdout)
            self.assertIsInstance(data, dict)

    @unittest.skipUnless(TWS_OSF_TAR.exists(), "TWS OSF tar not present")
    def test_tws_unstripped_hdrr_and_multi_got(self) -> None:
        with tarfile.open(TWS_OSF_TAR, "r") as tf:
            member = tf.getmember("ACTIONTOOLS/TWSbackup")
            blob = tf.extractfile(member).read()
        img = parse_alpha_ecoff(blob, "TWSbackup")
        self.assertFalse(img.file_header["stripped"])
        self.assertIsNotNone(img.hdrr)
        self.assertEqual(img.hdrr["magic"], HDRR_MAGIC)
        self.assertEqual(len(img.hdrr_pdr_addrs), 8)
        self.assertEqual(len(img.procedures), 8)
        self.assertEqual(sum(1 for p in img.procedures if p.name), 8)
        self.assertEqual(img.got_tables, [(5, 31), (46, 71)])
        inv = img.code_inventory()
        self.assertEqual(inv["totals"]["instructions"], 1088)
        self.assertEqual(inv["totals"]["unknown_instructions"], 0)
        self.assertGreaterEqual(inv["totals"]["indirect_jsr_got_resolved"], 113)

    @unittest.skipUnless(MQ_TRU64_TARZ.exists(), "MQSeries Tru64 tar.Z not present")
    def test_mqseries_tru64_shared_library(self) -> None:
        raw_tar = subprocess.check_output(["gzip", "-dc", str(MQ_TRU64_TARZ)])
        with tarfile.open(fileobj=io.BytesIO(raw_tar), mode="r:") as tf:
            blob = tf.extractfile(tf.getmember("libmqmr.so")).read()
        img = parse_alpha_ecoff(blob, "libmqmr.so")
        self.assertTrue(img.is_shared_library)
        self.assertEqual(img.file_header["object_type"], "F_SHARABLE")
        self.assertEqual(len(img.needed_libraries), 8)
        inv = img.code_inventory()
        self.assertEqual(inv["totals"]["instructions"], 94928)
        self.assertEqual(inv["totals"]["unknown_instructions"], 0)
        self.assertEqual(inv["totals"]["procedures"], 298)


if __name__ == "__main__":
    unittest.main()
