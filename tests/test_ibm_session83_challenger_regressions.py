"""Gate 2 challenger boundary and regression tests for ibm_zos and ibm_timi."""

from __future__ import annotations

import hashlib
import os
import struct
import tempfile
import unittest
from pathlib import Path

from ablation.ibm_timi.errors import FormatError, UnsupportedFormatError
from ablation.ibm_timi.ppc_as import (
    decode_ppc_instruction,
    disassemble_non_cl_program,
    extract_non_cl_layout,
)
from ablation.ibm_timi.program import recover_program, recover_program_file
from ablation.ibm_timi.qzrdpack import inspect_qzrdpack
from ablation.ibm_timi.savf import (
    RECORD_PAYLOAD,
    global_checksum,
    parse_savf,
    read_qzrdpack_header,
    read_savf,
    record_checksum,
)
from ablation.ibm_zos.decompiler import S390Decompiler
from ablation.ibm_zos.functions import FunctionInfo, detect_adcon_tables, prolog_candidates
from ablation.ibm_zos.image import LoadImage
from ablation.ibm_zos.s390 import S390Decoder
from ablation.ibm_zos.sid import demangle_ibm_cpp

IBM_RE = Path(os.environ.get("IBM_RE", "/media/cowboy/research/IBM-RE"))
TIMI_PGM_INPUT = IBM_RE / "analysis/as400-timi/6aa933fd4379d4b8/20261030T003743Z-pgm-segments/input"
TIMI_SAVF = IBM_RE / "NC-AS400/qzrdu0mm.sav"


def _build_savf(n_records: int = 2, *, with_global: bool = True) -> bytes:
    stream = bytearray(n_records * RECORD_PAYLOAD)
    ts = b"\x11\x22\x33\x44\x55\x66\x77\x88"
    stream[0:8] = ts
    stream[0x08:0x0C] = n_records.to_bytes(4, "big")
    stream[0x34:0x38] = (512).to_bytes(4, "big")
    stream[0x38:0x40] = n_records.to_bytes(8, "big")
    desc = bytearray(512)
    desc[0:4] = b"\xff\xff\xff\xff"
    desc[4:14] = "TESTPGM   ".encode("cp500")
    desc[14:34] = (" " * 20).encode("cp500")
    desc[0x22:0x24] = (0x0201).to_bytes(2, "big")
    stored_blocks = n_records - 1
    desc[0x48:0x4C] = (stored_blocks - 1).to_bytes(4, "big")
    desc[0xCC:0xD0] = stored_blocks.to_bytes(4, "big")
    stream[512:1024] = desc
    if with_global:
        backup = b"\xde\xad\xbe\xef" * 4
        stream[0x40:0x50] = backup
        stream[-16:] = backup
        stream[-16:] = global_checksum(bytes(stream), zero_backup_slot=False)
    out = bytearray()
    for index in range(n_records):
        payload = bytes(stream[index * 512:(index + 1) * 512])
        out += payload + record_checksum(index + 1, payload, ts)
    return bytes(out)


class IbmZosChallengerBoundaryTests(unittest.TestCase):
    def test_sid_backref_and_malformed_edge_cases(self):
        self.assertEqual(
            demangle_ibm_cpp("foo__FiN91T18IArgType"),
            ("foo(int, int, int, int, int, int, int, int, int, int, IArgType)", "demangled"),
        )
        self.assertEqual(
            demangle_ibm_cpp("foo__FiN91T10"),
            ("foo(int, int, int, int, int, int, int, int, int, int)", "demangled"),
        )
        self.assertEqual(
            demangle_ibm_cpp("AtomicSwap__FPVPvPvT2"),
            ("AtomicSwap(volatile void**, void*, void*)", "demangled"),
        )
        for bad in (
            "",
            "___",
            "foo__H",
            "foo__H_",
            "foo__H1A_",
            "foo__H1A_i",
            "foo__H1A_i_",
            "foo__FTQ",
            "foo__FTQ999_1a",
            "foo__999999999999999999999A",
            "foo__H1A_i_v" + "P" * 400,
        ):
            self.assertEqual(demangle_ibm_cpp(bad), (None, "unparsed"), bad)

    def test_s390_mc_reserved_bits_and_bas_truncation(self):
        decoder = S390Decoder()
        valid_mc = decoder.decode(bytes.fromhex("af070547"), 0)
        self.assertTrue(valid_mc.known)
        self.assertEqual(valid_mc.mnemonic, "mc")
        for raw_hex in ("af100547", "af270547", "aff00547"):
            bad_mc = decoder.decode(bytes.fromhex(raw_hex), 0)
            self.assertFalse(bad_mc.known, raw_hex)
            self.assertEqual(bad_mc.mnemonic, "unknown", raw_hex)
        for truncated in (b"\x4d", b"\x4d\xe0\xf0"):
            with self.assertRaises(ValueError):
                decoder.decode(truncated, 0)

    def test_adcon_table_boundaries_and_decompiler_mc_bas(self):
        self.assertEqual(detect_adcon_tables(b""), [])
        self.assertEqual(detect_adcon_tables(b"\x00\x01\x00\x00\x00\x00\x40\x04\x00\x00\x00\x01"), [])
        self.assertEqual(detect_adcon_tables(b"\x00\x01\x00\x00\x00\x00\x40\x04\x00\x00\x00\x00" * 2), [])
        code = bytes.fromhex("90ecd00c4004000007fe0000")
        decoder = S390Decoder()
        self.assertEqual(detect_adcon_tables(code), [])
        self.assertEqual(len(prolog_candidates(code, decoder)), 1)

        sample = bytes.fromhex("af0705474de0f0100def07fe")
        image = LoadImage("syn", "0" * 64, "synthetic", sample, [], [], None, [])
        fn = FunctionInfo(0, 0, "fn", "PPA_CPP", "high", instructions=list(decoder.linear(sample, 0)))
        res = S390Decompiler(image).decompile(fn)
        self.assertIn("monitor_call(MEM32(0x547), 0x7);", res.pseudo_c)
        self.assertEqual(len(res.function_pointers), 2)


class IbmTimiChallengerBoundaryTests(unittest.TestCase):
    def test_savf_global_checksum_bitflips_and_zero_trailer(self):
        for bad in (b"", b"\x00", b"\x00" * 511, b"\x00" * 513):
            with self.assertRaises(FormatError):
                global_checksum(bad)
        zero_savf = _build_savf(2, with_global=False)
        parsed = parse_savf(zero_savf, verify=True, verify_global=False)
        self.assertEqual(parsed.global_checksum["status"], "not_present")
        with self.assertRaises(FormatError):
            parse_savf(zero_savf, verify=True, verify_global=True)

        valid_savf = _build_savf(2, with_global=True)
        self.assertEqual(parse_savf(valid_savf, verify=True, verify_global=True).global_checksum["status"], "verified")

        ts = valid_savf[:8]
        for flip_offset, rec_idx in ((512 + 100, 1), (528 + 511, 1), (0x40, 0)):
            mut = bytearray(valid_savf)
            mut[flip_offset] ^= 0x01
            rec_base = rec_idx * 528
            mut[rec_base + 512:rec_base + 528] = record_checksum(
                rec_idx + 1, bytes(mut[rec_base:rec_base + 512]), ts
            )
            with self.assertRaises(FormatError):
                parse_savf(bytes(mut), verify=True, verify_global=True)

    @unittest.skipUnless(TIMI_SAVF.is_file(), "TIMI SAVF unavailable")
    def test_qzrdu0mm_sav_global_checksum_behavior(self):
        sav = read_savf(TIMI_SAVF, verify=True, verify_global=False)
        self.assertEqual(sav.global_checksum["status"], "not_present")
        with self.assertRaises(FormatError):
            read_savf(TIMI_SAVF, verify=True, verify_global=True)

    def test_qzrdpack_corrupt_chunks_and_truncated_128_byte_header(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            for name, c1, flags, c2, uncomp, expected_status in (
                ("zero_chunk.fil", 0, 0x03000080, 0, 528, "header_mismatch"),
                ("small_c1.fil", 12, 0x03000080, 12, 528, "header_mismatch"),
                ("mismatch.fil", 32, 0x03000080, 64, 528, "header_mismatch"),
                ("huge.fil", 0xFFFFFFFF, 0x03000080, 0xFFFFFFFF, 528, "truncated"),
            ):
                buf = bytearray(512 + 64)
                buf[0:8] = "QZRDPACK".encode("cp500")
                buf[0x70:0x80] = "SAVLICPGM V3R7M0".encode("cp500")
                struct.pack_into(">IIII", buf, 0x80, 528, 1, 0x100, 0x100)
                struct.pack_into(">IIII", buf, 0x100, c1, flags, c2, uncomp)
                p = root / name
                p.write_bytes(bytes(buf))
                self.assertEqual(inspect_qzrdpack(p)["status"], expected_status, name)

            # BUG-3 reproducer: 128-byte truncated file with SAVLICPGM at 0x70
            # places descriptor at 0x80..0x90 past EOF and must raise FormatError
            # (or return truncated), never leak struct.error.
            trunc128 = root / "trunc128.fil"
            hdr = bytearray(128)
            hdr[0:8] = "QZRDPACK".encode("cp500")
            hdr[0x70:0x80] = "SAVLICPGM V3R7M0".encode("cp500")
            trunc128.write_bytes(bytes(hdr))
            with self.assertRaises(FormatError):
                inspect_qzrdpack(trunc128)
            with self.assertRaises(FormatError):
                read_qzrdpack_header(trunc128)

    def test_ppc_decoder_zeros_all_ff_and_opm_rejection(self):
        self.assertFalse(decode_ppc_instruction(0x00000000, 0)["known"])
        self.assertFalse(decode_ppc_instruction(0xFFFFFFFF, 0)["known"])
        if (TIMI_PGM_INPUT / "02-QZRDPDSPCL.bin").is_file():
            data = (TIMI_PGM_INPUT / "02-QZRDPDSPCL.bin").read_bytes()
            rec = recover_program(data, "02-QZRDPDSPCL.bin")
            self.assertFalse(hasattr(rec, "disassemble_ppc"))
            with self.assertRaises(UnsupportedFormatError):
                extract_non_cl_layout(data, rec)

    @unittest.skipUnless((TIMI_PGM_INPUT / "01-QZRDPDSP.bin").is_file(), "TIMI program corpus unavailable")
    def test_ppc_layout_pointers_not_double_shifted_and_source_metadata(self):
        # BUG-1 & BUG-2 reproducer:
        # ProgramRecovery.pointers already include segment_start (0x200), so
        # extract_non_cl_layout must not add _SEG_BASE (0x200) a second time,
        # and disassemble_non_cl_program must preserve source_name / source_sha256.
        dsp_path = TIMI_PGM_INPUT / "01-QZRDPDSP.bin"
        data = dsp_path.read_bytes()
        rec = recover_program_file(dsp_path)
        layout = extract_non_cl_layout(data, rec)
        self.assertEqual(layout["pointers_resolved"]["module_table"], rec.pointers["module_table"])
        self.assertEqual(layout["pointers_resolved"]["maintenance_header"], rec.pointers["maintenance_header"])
        self.assertEqual(layout["pointers_resolved"]["observability"], rec.pointers["observability"])
        mod_regions = [r for r in layout["regions"] if r["kind"] == "module_descriptor_table"]
        self.assertEqual(len(mod_regions), 1)
        self.assertEqual(mod_regions[0]["start"], rec.pointers["module_table"])
        self.assertEqual(mod_regions[0]["end"], rec.pointers["maintenance_header"])

        ppc = disassemble_non_cl_program(data, rec)
        self.assertEqual(ppc["source"], str(dsp_path))
        self.assertEqual(ppc["sha256"], hashlib.sha256(data).hexdigest())


if __name__ == "__main__":
    unittest.main()
