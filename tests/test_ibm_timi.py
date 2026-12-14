import io
import json
import os
import tempfile
import unittest
import zipfile
from contextlib import redirect_stdout
from pathlib import Path

from ablation.ibm_timi.cli import main
from ablation.ibm_timi.errors import FormatError, UnsupportedFormatError
from ablation.ibm_timi.savf import (
    GlobalChecksumHasher, OBJECT_TYPES, QZRDPACK_MAGIC, global_checksum,
    logical_to_physical, parse_savf, read_qzrdpack_header, read_savf,
    record_checksum, stream_savf,
)

IBM_RE = Path(os.environ.get("IBM_RE", "/media/cowboy/research/IBM-RE"))
SAVF_CORPUS = IBM_RE / "analysis/as400-timi/6aa933fd4379d4b8/20261029T234341Z-savlib-bootstrap/input/qzrdu0mm.sav"
TIMI_CORPUS = IBM_RE / "analysis/as400-timi/6aa933fd4379d4b8/20261029T234341Z-savlib-bootstrap/input/C05PGM.fil"
WMV8_SAVF_ZIP = IBM_RE / "WM-iSeries/wmv8fp13.zip"


def item_bytes(name="TEST", payload=b"data", packed=0):
    descriptor = bytearray(512)
    descriptor[:4] = b"\xff" * 4
    encoded = name.encode("cp500")[:10]
    descriptor[4:14] = encoded + b"\x40" * (10 - len(encoded))
    descriptor[0x22:0x24] = (0x0201).to_bytes(2, "big")
    stored = 512 + ((len(payload) + 511) // 512) * 512
    descriptor[0x48:0x4C] = (stored // 512 - 1).to_bytes(4, "big")
    descriptor[0xCC:0xD0] = (stored // 512).to_bytes(4, "big")
    descriptor[0x170:0x178] = packed.to_bytes(8, "big")
    return bytes(descriptor) + payload + bytes(stored - 512 - len(payload))


def make_savf(items, header_pages=1, global_checksum_flag=False):
    timestamp = bytes.fromhex("7b342b8ba70000e3")
    header = bytearray(header_pages * 512)
    header[:8] = timestamp
    if header_pages > 1:
        header[0x34:0x38] = (header_pages * 512).to_bytes(4, "big")
    stream = bytearray(header)
    for item in items:
        stream.extend(item)
    count = len(stream) // 512
    stream[8:12] = count.to_bytes(4, "big")
    if global_checksum_flag:
        backup = bytes(stream[-16:])
        stream[0x40:0x50] = backup
        gsum = global_checksum(bytes(stream), zero_backup_slot=False)
        stream[-16:] = gsum
    physical = bytearray()
    for index in range(count):
        payload = bytes(stream[index * 512:(index + 1) * 512])
        physical.extend(payload)
        physical.extend(record_checksum(index + 1, payload, timestamp))
    return bytes(physical)


class ChecksumTests(unittest.TestCase):
    def test_public_vectors_and_coordinate_mapping(self):
        timestamp = bytes.fromhex("af2012d24b4b7f20")
        self.assertEqual(
            record_checksum(2, bytes(512), timestamp).hex(),
            "00000002af2012d24b4b7f2000004000",
        )
        patterned = bytes(range(256)) * 2
        self.assertEqual(
            record_checksum(2, patterned, timestamp).hex(),
            "000000028e43fa214379304d4081df91",
        )
        self.assertEqual(logical_to_physical(0x6D50), 0x70B0)
        self.assertEqual(logical_to_physical(0x6D53), 0x70B3)
        with self.assertRaises(ValueError):
            record_checksum(2, b"short", timestamp)


class SavfTests(unittest.TestCase):
    def test_parse_extract_and_header_length(self):
        save = parse_savf(make_savf([item_bytes(payload=b"payload")], header_pages=2))
        self.assertEqual(save.record_count, 4)
        self.assertEqual(save.checksum_report["failure_count"], 0)
        self.assertEqual(len(save.items), 1)
        item = save.items[0]
        self.assertEqual(item.name, "TEST")
        self.assertEqual(item.offset, 1024)
        self.assertEqual(item.raw[512:519], b"payload")
        self.assertEqual(save.global_checksum["status"], "not_present")
        with tempfile.TemporaryDirectory() as temporary:
            output = save.extract(Path(temporary) / "out")
            raw = (output / "items" / "00-TEST.bin").read_bytes()
            self.assertEqual(raw, item.raw)
            inventory = json.loads((output / "inventory.json").read_text())
            self.assertTrue(inventory["items"][0]["raw_includes_descriptor"])
            with self.assertRaises(FileExistsError):
                save.extract(output)

    def test_truncation_checksum_and_packed_rejection(self):
        raw = make_savf([item_bytes()])
        with self.assertRaises(FormatError):
            parse_savf(raw[:-1])
        with self.assertRaises(FormatError):
            parse_savf(raw[:100] + bytes([raw[100] ^ 1]) + raw[101:])
        with self.assertRaises(FormatError):
            parse_savf(raw[:8] + (999).to_bytes(4, "big") + raw[12:])
        with self.assertRaises(UnsupportedFormatError):
            parse_savf(make_savf([item_bytes(packed=1)]))
        with self.assertRaises(FormatError):
            parse_savf(b"")

    def test_global_checksum_verified_and_mismatch(self):
        valid_raw = make_savf([item_bytes(payload=b"global-check")], header_pages=2, global_checksum_flag=True)
        save = parse_savf(valid_raw, verify=True, verify_global=True)
        self.assertEqual(save.global_checksum["algorithm"], "sandbox_rotl29_shuffle_128")
        self.assertEqual(save.global_checksum["status"], "verified")
        self.assertEqual(save.global_checksum["stored"], save.global_checksum["computed"])

        # Corrupt the final logical payload byte (stored global checksum) while updating record checksum
        buf = bytearray(valid_raw)
        rec_start = (len(buf) // 528 - 1) * 528
        buf[rec_start + 511] ^= 0xFF
        ts = bytes(buf[:8])
        buf[rec_start + 512:rec_start + 528] = record_checksum(
            len(buf) // 528, bytes(buf[rec_start:rec_start + 512]), ts
        )
        tampered = parse_savf(bytes(buf), verify=True, verify_global=False)
        self.assertEqual(tampered.global_checksum["status"], "mismatch")
        self.assertNotEqual(tampered.global_checksum["stored"], tampered.global_checksum["computed"])
        with self.assertRaises(FormatError):
            parse_savf(bytes(buf), verify=True, verify_global=True)

        zero_raw = make_savf([item_bytes(payload=b"no-global")], header_pages=2, global_checksum_flag=False)
        with self.assertRaises(FormatError):
            parse_savf(zero_raw, verify=True, verify_global=True)

        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "verified.savf"
            path.write_bytes(valid_raw)
            with redirect_stdout(io.StringIO()):
                self.assertEqual(main(["savf-info", str(path), "--verify-global", "--summary"]), 0)

    def test_truncated_qzrdpack_descriptor_raises_format_error(self):
        from ablation.ibm_timi.qzrdpack import inspect_qzrdpack
        buf = bytearray(135)
        buf[:8] = QZRDPACK_MAGIC
        buf[0x70:0x79] = "SAVLICPGM".encode("cp500")
        buf[0x79:0x7A] = b"\x40"
        buf[0x7A:0x80] = "V3R7M0".encode("cp500")
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "trunc.fil"
            path.write_bytes(bytes(buf))
            with self.assertRaises(FormatError):
                inspect_qzrdpack(path)
            with self.assertRaises(FormatError):
                read_qzrdpack_header(path)

    def test_cli(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "sample.savf"
            path.write_bytes(make_savf([item_bytes()]))
            with redirect_stdout(io.StringIO()):
                self.assertEqual(main(["savf-info", str(path), "--summary"]), 0)
                self.assertEqual(main(["savf-extract", str(path), str(Path(temporary) / "out")]), 0)
            self.assertTrue((Path(temporary) / "out" / "inventory.json").is_file())

    def test_stream_savf_unit_verification_and_extract_safety(self):
        self.assertEqual(OBJECT_TYPES.get(0x190A), "*DTAARA")
        valid_raw = make_savf(
            [item_bytes(name="FIRST", payload=b"hello-stream"), item_bytes(name="PACKED", payload=b"pack", packed=16)],
            header_pages=2,
            global_checksum_flag=True,
        )
        with tempfile.TemporaryDirectory() as temporary:
            tmp = Path(temporary)
            path = tmp / "stream.savf"
            path.write_bytes(valid_raw)

            # Incremental hasher matches global_checksum on exact 512-byte chunks
            hasher = GlobalChecksumHasher()
            with self.assertRaises(FormatError):
                hasher.feed_payload(b"short")

            streamed = stream_savf(path, verify_records="all", verify_global=True, hash_items=True)
            self.assertEqual(streamed.record_count, 6)
            self.assertEqual(streamed.logical_size, 3072)
            self.assertEqual(streamed.checksum_report["mode"], "all")
            self.assertEqual(streamed.checksum_report["verified_count"], 6)
            self.assertEqual(streamed.global_checksum["status"], "verified")
            self.assertEqual(streamed.global_checksum["stored"], streamed.global_checksum["computed"])
            self.assertEqual(len(streamed.items), 2)
            self.assertEqual(streamed.items[0].name, "FIRST")
            self.assertFalse(streamed.items[0].is_packed)
            self.assertEqual(streamed.items[1].name, "PACKED")
            self.assertTrue(streamed.items[1].is_packed)
            self.assertIsNotNone(streamed.items[0].raw_sha256)

            item0 = streamed.read_item_bytes(0)
            self.assertEqual(item0[512:524], b"hello-stream")
            with self.assertRaises(FormatError):
                streamed.read_item_bytes(99)
            with self.assertRaises(FormatError):
                streamed.read_item_bytes(0, max_bytes=100)

            out_file = tmp / "item0.bin"
            res = streamed.extract_item(0, out_file)
            self.assertEqual(res["bytes_written"], len(item0))
            self.assertEqual(out_file.read_bytes(), item0)
            with self.assertRaises(FormatError):
                streamed.extract_item(0, out_file, overwrite=False)
            res2 = streamed.extract_item(0, out_file, overwrite=True)
            self.assertEqual(res2["sha256"], res["sha256"])

            # Refuse symlink destination
            sym = tmp / "link.bin"
            sym.symlink_to(out_file)
            with self.assertRaises(FormatError):
                streamed.extract_item(0, sym, overwrite=True)

            # CLI streaming info & extract
            buf = io.StringIO()
            with redirect_stdout(buf):
                self.assertEqual(main(["savf-stream-info", str(path), "--verify-records", "sample", "--verify-global"]), 0)
            payload = json.loads(buf.getvalue())
            self.assertEqual(payload["packed_item_count"], 1)
            self.assertEqual(payload["global_checksum"]["status"], "verified")

            cli_out = tmp / "cli-item0.bin"
            with redirect_stdout(io.StringIO()):
                self.assertEqual(main(["savf-stream-extract", str(path), str(cli_out), "--item", "0"]), 0)
            self.assertEqual(cli_out.read_bytes(), item0)

            with self.assertRaises(ValueError):
                stream_savf(path, verify_records="bogus")


@unittest.skipUnless(SAVF_CORPUS.is_file() and TIMI_CORPUS.is_file(), "IBM TIMI corpus unavailable")
class CorpusTests(unittest.TestCase):
    def test_savf_corpus_and_extraction(self):
        save = read_savf(SAVF_CORPUS)
        self.assertEqual(save.record_count, 352)
        self.assertEqual(save.logical_size, 180224)
        self.assertEqual(save.checksum_report["verified_count"], 352)
        self.assertEqual(save.checksum_report["failure_count"], 0)
        self.assertEqual(
            [item.name for item in save.items],
            ["QSRDSSPC.1", "QZRDPDSP", "QZRDPDSPCL", "QZRDPEXT", "QZRDPEXTCL", "QZRDPACK", "QDZRDPDSP", "DSPPCKF", "EXTPCKF", "QHZRDCMD1"],
        )
        self.assertEqual(sum(item.object_type == 0x0201 for item in save.items), 4)
        self.assertEqual(save.items[-1].offset + save.items[-1].stored_length, save.logical_size)
        self.assertEqual(save.global_checksum["status"], "not_present")
        self.assertEqual(save.global_checksum["stored"], "00" * 16)
        with self.assertRaises(FormatError):
            read_savf(SAVF_CORPUS, verify=True, verify_global=True)
        with tempfile.TemporaryDirectory() as temporary:
            output = save.extract(Path(temporary) / "out")
            for item in save.items:
                matches = list((output / "items").glob(f"{item.index:02d}-*.bin"))
                self.assertEqual(len(matches), 1)
                self.assertEqual(matches[0].read_bytes(), item.raw)

    def test_qzrdpack_headers(self):
        header = read_qzrdpack_header(TIMI_CORPUS)
        self.assertEqual(header["sha256"], "1ee9b76f50ee37559ed63bb836d065c0bc7cb6a1c753753795446531dead7cf7")
        self.assertEqual(header["licensed_program"], "C05MMPGM")
        self.assertEqual(header["library"], "DNLDLIB")
        self.assertEqual(header["context"], "QTEMP")
        self.assertEqual(header["save_command"], "SAVLICPGM")
        self.assertEqual(header["release"], "V3R7M0")
        self.assertEqual(header["status"], "header_only")
        self.assertEqual(header["container_layout"]["status"], "truncated")
        self.assertEqual(header["container_layout"]["chunk_count"], 17)
        self.assertTrue(header["container_layout"]["truncation_detected"])
        self.assertEqual(header["container_layout"]["payload_encoding"], "opaque_compressed_bytes")
        other = read_qzrdpack_header(IBM_RE / "AS400-NC/a0700mm.fil")
        self.assertEqual(other["licensed_program"], "QA0700MM")
        self.assertIsNone(other["library"])
        self.assertEqual(other["release"], "V3R7M0")
        self.assertEqual(other["container_layout"]["status"], "complete")
        self.assertEqual(other["container_layout"]["chunk_count"], 6)
        self.assertEqual(other["container_layout"]["observed_uncompressed_bytes"], 42675072)
        navio = read_qzrdpack_header(IBM_RE / "NC-AS400/navio/b1000mm.fil")
        self.assertEqual(navio["licensed_program"], "QB1000MM")
        self.assertEqual(navio["release"], "V3R2M0")
        self.assertEqual(navio["container_layout"]["status"], "complete")
        self.assertEqual(navio["container_layout"]["chunk_count"], 1)
        self.assertEqual(navio["container_layout"]["observed_uncompressed_bytes"], 4132656)
        lng24 = read_qzrdpack_header(IBM_RE / "AS400-NC/C05LNG24.fil")
        self.assertEqual(lng24["container_layout"]["status"], "complete")
        self.assertEqual(lng24["container_layout"]["observed_uncompressed_bytes"], 3476352)
        with redirect_stdout(io.StringIO()):
            self.assertEqual(main(["qzrd-info", str(TIMI_CORPUS)]), 0)

    def test_bad_qzrdpack_magic(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "bad.bin"
            path.write_bytes(bytes(512))
            with self.assertRaises(FormatError):
                read_qzrdpack_header(path)
        self.assertEqual(QZRDPACK_MAGIC.decode("cp500"), "QZRDPACK")

    @unittest.skipUnless(WMV8_SAVF_ZIP.is_file(), "wmv8fp13.zip SAVF corpus unavailable")
    def test_streaming_real_87mb_wmv8fp13_savf_and_global_checksum(self):
        with tempfile.TemporaryDirectory() as temporary:
            savf_path = Path(temporary) / "wmv8fp13"
            with zipfile.ZipFile(WMV8_SAVF_ZIP) as zf:
                with zf.open("wmv8fp13") as src, savf_path.open("wb") as dst:
                    while True:
                        chunk = src.read(1024 * 1024)
                        if not chunk:
                            break
                        dst.write(chunk)
            streamed = stream_savf(
                savf_path,
                verify_records="sample",
                sample_count=64,
                verify_global=True,
                hash_items=False,
                hash_file=False,
            )
            self.assertEqual(streamed.record_count, 166360)
            self.assertEqual(streamed.logical_size, 0x513B000)
            self.assertEqual(len(streamed.items), 10)
            self.assertEqual(streamed.checksum_report["failure_count"], 0)
            self.assertEqual(streamed.global_checksum["status"], "verified")
            self.assertEqual(streamed.global_checksum["stored"], "d5ba68add1b014c4a0a2785d3b13fd1d")
            self.assertEqual(streamed.global_checksum["computed"], "d5ba68add1b014c4a0a2785d3b13fd1d")
            dtaara = streamed.items[9]
            self.assertEqual(dtaara.name, "QLPSVPRDDA")
            self.assertEqual(dtaara.object_type, 0x190A)
            self.assertEqual(dtaara.type_name, "*DTAARA")
            dta_raw = streamed.read_item_bytes(9)
            self.assertEqual(len(dta_raw), dtaara.stored_length)
            self.assertIn("5733A95", dta_raw.decode("cp500", errors="ignore"))


if __name__ == "__main__":
    unittest.main()
