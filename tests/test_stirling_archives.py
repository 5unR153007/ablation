"""Unit and IBM-RE corpus tests for pure-stdlib ablation.stirling (PKWARE DCL, TSComp, InstallShield Z)."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest
import zipfile

from ablation.stirling import (
    ISZ_MAGIC,
    TSCOMP_MAGIC,
    StirlingError,
    dcl_explode,
    extract_installshield_z,
    extract_tscomp,
    parse_installshield_z,
    parse_tscomp,
    read_installshield_z,
    read_tscomp,
)

IBM_RE_ROOT = Path("/media/cowboy/research/IBM-RE")
LOTUS_DATALO_DIR = IBM_RE_ROOT / "analysis/LotusNotes/cd9f50ab0aebb908/20261103T184336Z-initial/extracted/datalo"
LOTUS_DECODED_DIR = IBM_RE_ROOT / "analysis/LotusNotes/cd9f50ab0aebb908/20261103T190552Z-tscomp/decoded"
RBOSVR_ZIP = IBM_RE_ROOT / "Informix-U2/rbosvr-425-tru6451b.zip"


def _encode_dcl_uncoded_literals_plus_rle(payload: bytes, repeat_len: int = 0, repeat_dist: int = 1) -> bytes:
    """Construct a valid PKWARE DCL stream (lit_mode=0, dict_bits=6) for unit testing."""
    bits_out: list[int] = []

    def push_bits(val: int, count: int) -> None:
        for i in range(count):
            bits_out.append((val >> i) & 1)

    def push_huff_inverted(code: int, bit_len: int) -> None:
        # Canonical Huffman codes are emitted MSB-first with each bit inverted
        for i in range(bit_len - 1, -1, -1):
            bits_out.append(((code >> i) & 1) ^ 1)

    for b in payload:
        push_bits(0, 1)  # literal flag
        push_bits(b, 8)

    if repeat_len == 3:
        # Length symbol 0 -> base 3, code length 2, canonical code 0b00
        push_bits(1, 1)
        push_huff_inverted(0, 2)
        # Distance symbol 0 -> code length 2, canonical code 0b00, plus 6 extra bits
        push_huff_inverted(0, 2)
        push_bits(repeat_dist - 1, 6)

    # End-of-stream: length symbol 15 (base 264 + extra 8 bits 0xFF = 519)
    # Length 7 codes are symbols 14 and 15: first=126 (0b1111110), 15 is 0b1111111 (all 1s -> inverted all 0s)
    push_bits(1, 1)
    push_huff_inverted(0x7F, 7)
    push_bits(0xFF, 8)

    # Pack LSB-first bytes
    raw = bytearray([0, 6])
    for i in range(0, len(bits_out), 8):
        byte_val = 0
        for j, bit in enumerate(bits_out[i:i + 8]):
            byte_val |= (bit << j)
        raw.append(byte_val)
    return bytes(raw)


class StirlingUnitTests(unittest.TestCase):
    def test_dcl_explode_literals_overlapping_rle_and_validation(self) -> None:
        # Plain literals
        stream = _encode_dcl_uncoded_literals_plus_rle(b"AB")
        self.assertEqual(dcl_explode(stream), b"AB")

        # Overlapping RLE back-reference (dist=1, length=3 repeats 'A' -> "AAAA")
        rle_stream = _encode_dcl_uncoded_literals_plus_rle(b"A", repeat_len=3, repeat_dist=1)
        self.assertEqual(dcl_explode(rle_stream), b"AAAA")

        # Zip-bomb max_output guard
        with self.assertRaises(StirlingError):
            dcl_explode(rle_stream, max_output=3)

        # Invalid headers and truncated stream rejected fail-closed
        with self.assertRaises(StirlingError):
            dcl_explode(b"\x00")
        with self.assertRaises(StirlingError):
            dcl_explode(b"\x02\x06\x00")
        with self.assertRaises(StirlingError):
            dcl_explode(b"\x00\x07\x00")
        with self.assertRaises(StirlingError):
            dcl_explode(b"\x00\x06\x00")

    def test_tscomp_roundtrip_and_safety_guards(self) -> None:
        dcl = _encode_dcl_uncoded_literals_plus_rle(b"HELLO", repeat_len=3, repeat_dist=1)
        name = b"TEST.BIN"
        hdr = bytearray(0x1D + len(name) + 1)
        hdr[0:4] = TSCOMP_MAGIC
        struct.pack_into("<HH", hdr, 0x04, 0x0108, 0x0003)
        struct.pack_into("<I", hdr, 0x0E, len(dcl))
        hdr[0x1C] = len(name)
        hdr[0x1D:0x1D + len(name)] = name
        blob = bytes(hdr) + dcl

        arc = parse_tscomp(blob, "test.bi$")
        self.assertEqual(arc.original_name, "TEST.BIN")
        self.assertEqual(arc.decompress(), b"HELLOOOO")

        with tempfile.TemporaryDirectory() as tmp:
            res = extract_tscomp(arc, tmp)
            self.assertEqual(res["uncompressed_size"], 8)
            self.assertEqual((Path(tmp) / "TEST.BIN").read_bytes(), b"HELLOOOO")
            # Non-overwrite by default
            with self.assertRaises(StirlingError):
                extract_tscomp(arc, tmp, overwrite=False)
            # Symlink refusal
            sym = Path(tmp) / "SYMLINK.BIN"
            sym.symlink_to(Path(tmp) / "TEST.BIN")
            bad_arc = parse_tscomp(
                bytes(hdr[:0x1C]) + bytes([len(b"SYMLINK.BIN")]) + b"SYMLINK.BIN\x00" + dcl,
                "sym.bi$",
            )
            with self.assertRaises(StirlingError):
                extract_tscomp(bad_arc, tmp, overwrite=True)

        # Bad magic rejected
        with self.assertRaises(StirlingError):
            parse_tscomp(b"NOPE" + b"\x00" * 40)

    def test_isz_validation_rejects_bad_magic_and_truncation(self) -> None:
        with self.assertRaises(StirlingError):
            parse_installshield_z(b"short")
        with self.assertRaises(StirlingError):
            parse_installshield_z(b"NOPE" + b"\x00" * 300)
        bad_toc = bytearray(300)
        bad_toc[0:4] = ISZ_MAGIC
        struct.pack_into("<I", bad_toc, 0x29, 9999)
        with self.assertRaises(StirlingError):
            parse_installshield_z(bytes(bad_toc))


@unittest.skipUnless(LOTUS_DATALO_DIR.exists() and LOTUS_DECODED_DIR.exists(), "LotusNotes TSComp corpus not present")
class StirlingLotusTsCompCorpusTests(unittest.TestCase):
    def test_all_39_lotus_tscomp_members_bit_for_bit_identical(self) -> None:
        matched = 0
        for raw_path in sorted(LOTUS_DATALO_DIR.glob("*")):
            if not raw_path.is_file():
                continue
            head = raw_path.read_bytes()[:4]
            if head != TSCOMP_MAGIC:
                continue
            arc = read_tscomp(raw_path)
            decompressed = arc.decompress()
            ref_files = list((LOTUS_DECODED_DIR / f"{raw_path.name}.out").glob("output.000.*"))
            self.assertEqual(len(ref_files), 1, f"missing reference file for {raw_path.name}")
            ref = ref_files[0].read_bytes()
            self.assertEqual(
                hashlib.sha256(decompressed).hexdigest(),
                hashlib.sha256(ref).hexdigest(),
                f"SHA-256 mismatch for {raw_path.name}",
            )
            matched += 1
        self.assertEqual(matched, 39)

    def test_tscomp_cli_info_and_extract(self) -> None:
        sample = LOTUS_DATALO_DIR / "$DBDLENS.DL$"
        proc = subprocess.run(
            [sys.executable, "-m", "ablation.stirling", "tscomp-info", str(sample), "--hash"],
            capture_output=True, text=True, check=True,
        )
        self.assertEqual(proc.stderr, "")
        info = json.loads(proc.stdout)
        self.assertEqual(info["original_name"], "$DBDLENS.DLL")
        self.assertGreater(info["uncompressed_size"], info["compressed_size"])

        with tempfile.TemporaryDirectory() as tmp:
            proc2 = subprocess.run(
                [sys.executable, "-m", "ablation.stirling", "tscomp-extract", str(sample), tmp],
                capture_output=True, text=True, check=True,
            )
            self.assertEqual(proc2.stderr, "")
            ext = json.loads(proc2.stdout)
            self.assertTrue((Path(tmp) / "$DBDLENS.DLL").is_file())
            self.assertEqual(ext["sha256"], info["uncompressed_sha256"])


@unittest.skipUnless(RBOSVR_ZIP.exists(), "Informix-U2 InstallShield Z corpus not present")
class StirlingInstallShieldZCorpusTests(unittest.TestCase):
    def test_single_and_multivolume_installshield_z_full_unpack(self) -> None:
        with zipfile.ZipFile(RBOSVR_ZIP) as zf:
            # 1. Single-volume _setup.lib (5 files)
            slib_raw = zf.read("gateway/nt/iis/_setup.lib")
            slib = parse_installshield_z(slib_raw, "_setup.lib")
            self.assertFalse(slib.is_multivolume)
            self.assertEqual(len(slib.members), 5)
            self.assertEqual(slib.members[0].name, "setup.ini")
            self.assertTrue(slib.read_member_bytes(slib.members[0]).startswith(b"[Startup]"))
            self.assertTrue(slib.read_member_bytes(slib.members[1]).startswith(b"MZ"))

            # 2. Multi-volume rgwiis.1..7 (519 files, 4 cross-volume splits)
            with tempfile.TemporaryDirectory() as tmp:
                tmp_path = Path(tmp)
                for idx in range(1, 8):
                    (tmp_path / f"rgwiis.{idx}").write_bytes(zf.read(f"gateway/nt/iis/rgwiis.{idx}"))
                arc = read_installshield_z(tmp_path / "rgwiis.1")
                self.assertTrue(arc.is_multivolume)
                self.assertEqual(arc.volume_count, 7)
                self.assertEqual(sorted(arc.volumes.keys()), [1, 2, 3, 4, 5, 6, 7])
                self.assertEqual(len(arc.members), 519)
                self.assertEqual(len(arc.directories), 14)

                # Extract all 519 files safely
                out_dir = tmp_path / "extracted"
                manifest = extract_installshield_z(arc, out_dir)
                self.assertEqual(manifest["extracted_count"], 519)
                war = out_dir / "rboscope" / "JavaRboScope.war"
                self.assertTrue(war.is_file())
                self.assertEqual(war.stat().st_size, 3556405)
                self.assertTrue(war.read_bytes().startswith(b"PK\x03\x04"))

                # Missing volume fails closed on split member
                partial = read_installshield_z(tmp_path / "rgwiis.1", auto_discover_volumes=False)
                split_member = next(m for m in partial.members if m.is_split)
                with self.assertRaises(StirlingError):
                    partial.read_member_bytes(split_member)

                # CLI isz-info
                proc = subprocess.run(
                    [sys.executable, "-m", "ablation.stirling", "isz-info", str(tmp_path / "rgwiis.1"), "--no-members"],
                    capture_output=True, text=True, check=True,
                )
                self.assertEqual(proc.stderr, "")
                info = json.loads(proc.stdout)
                self.assertEqual(info["counts"]["members"], 519)
                self.assertEqual(info["counts"]["split_members"], 4)


if __name__ == "__main__":
    unittest.main()
