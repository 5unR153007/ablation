import io
import json
import os
import struct
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from ablation.os2 import (
    LxError,
    NeError,
    SaveDskFError,
    parse_lx,
    parse_ne,
    parse_savedskf,
    read_lx,
    read_ne,
    read_savedskf,
    resolve_cross_module_imports,
)
from ablation.os2.cli import main
from ablation.os2.savedskf import _read_cluster_chain, savedskf_sum16_checksum

IBM_RE = Path(os.environ.get("IBM_RE", "/media/cowboy/research/IBM-RE"))
LN_BASE = IBM_RE / "analysis/LotusNotes/cd9f50ab0aebb908"
ATALK_DLL = LN_BASE / "20261103T184336Z-initial/extracted/atalk/ATALK.DLL"
ATALK2 = LN_BASE / "20261103T184336Z-initial/extracted/atalk/ATALK2.OS2"
ATALK2V2 = LN_BASE / "20261103T184336Z-initial/extracted/atalk/ATALK2V2.OS2"
DBDLENS = LN_BASE / "20261103T190552Z-tscomp/decoded/$DBDLENS.DL$.out/output.000.$DBDLENS.DLL"
PDBLIB = LN_BASE / "20261103T190552Z-tscomp/decoded/PDBLIB.DL$.out/output.000.PDBLIB.DLL"
SQLSDL = LN_BASE / "20261103T190552Z-tscomp/decoded/SQLSDL.DL$.out/output.000.SQLSDL.DLL"
IDESK = LN_BASE / "20261103T184336Z-initial/extracted/r4itlos2/IDESK.DLL"
WARP1 = LN_BASE / "20261103T184336Z-initial/extracted/warp_com/wkickr/WARPBDSK.1DK"
WARP2 = LN_BASE / "20261103T184336Z-initial/extracted/warp_com/wkickr/WARPBDSK.2DK"
XRW003 = LN_BASE / "20261103T184336Z-initial/extracted/warp_com/wfp_03/XR_W003.DSK"


class Os2ValidationTests(unittest.TestCase):
    def test_ne_rejects_invalid_inputs(self):
        with self.assertRaises(NeError):
            parse_ne(b"not-mz")
        mz_bad = bytearray(0x80)
        mz_bad[0:2] = b"MZ"
        struct.pack_into("<I", mz_bad, 0x3C, 0x40)
        mz_bad[0x40:0x42] = b"PE"
        with self.assertRaises(NeError):
            parse_ne(bytes(mz_bad))

    def test_lx_rejects_invalid_inputs(self):
        with self.assertRaises(LxError):
            parse_lx(b"short")
        mz_bad = bytearray(0x200)
        mz_bad[0:2] = b"MZ"
        struct.pack_into("<I", mz_bad, 0x3C, 0x40)
        mz_bad[0x40:0x42] = b"NE"
        with self.assertRaises(LxError):
            parse_lx(bytes(mz_bad))

    def test_savedskf_validation_and_checksum(self):
        with self.assertRaises(SaveDskFError):
            parse_savedskf(b"\x00" * 16)
        with self.assertRaises(SaveDskFError):
            parse_savedskf(b"\x00" * 64)

        # Synthetic 1-sector uncompressed SaveDskF image
        sector = bytearray(512)
        sector[0:3] = b"\xEB\x3C\x90"
        sector[3:11] = b"IBM 20.0"
        sector[510:512] = b"\x55\xAA"
        chk = savedskf_sum16_checksum(bytes(sector))
        hdr = bytearray(0x29)
        struct.pack_into("<H", hdr, 0x00, 0x59AA)
        hdr[0x02] = 0xF0
        struct.pack_into("<H", hdr, 0x04, 512)
        struct.pack_into("<H", hdr, 0x08, 1)
        hdr[0x0A] = 2
        struct.pack_into("<H", hdr, 0x0B, 16)
        struct.pack_into("<H", hdr, 0x0D, 33)
        struct.pack_into("<H", hdr, 0x0F, 100)
        hdr[0x11] = 1
        struct.pack_into("<H", hdr, 0x12, 3)
        struct.pack_into("<I", hdr, 0x14, chk)
        struct.pack_into("<HHH", hdr, 0x18, 80, 2, 18)
        struct.pack_into("<HHH", hdr, 0x22, 1, 0x28, 0x29)
        img = parse_savedskf(bytes(hdr) + bytes(sector))
        self.assertEqual(img.checksum_status, "verified")
        self.assertEqual(img.oem_id, "IBM 20.0")
        self.assertTrue(img.boot_signature_valid)

        # Flip one byte in stored checksum to verify mismatch detection
        struct.pack_into("<I", hdr, 0x14, chk ^ 1)
        bad = parse_savedskf(bytes(hdr) + bytes(sector))
        self.assertEqual(bad.checksum_status, "mismatch")

    def test_fat12_cyclic_cluster_chain_terminates(self):
        # Cluster 2 -> 3, Cluster 3 -> 2 cycle in 12-bit FAT
        # 12-bit pairs: (2, 3) -> bytes at offset 3..5: val2=3 (0x003), val3=2 (0x002)
        # low12=0x003, high12=0x002 -> 24-bit LE = 0x002003 -> b"\x03\x20\x00"
        fat = b"\xF0\xFF\xFF\x03\x20\x00" + b"\x00" * 506
        payload = b"A" * (512 * 10)
        out = _read_cluster_chain(payload, fat, 2, 2, 512, 1, 4096)
        self.assertEqual(len(out), 1024)  # exactly 2 unique clusters visited


@unittest.skipUnless(ATALK_DLL.is_file() and IDESK.is_file() and WARP1.is_file(), "LotusNotes OS/2 corpus unavailable")
class Os2CorpusTests(unittest.TestCase):
    def test_ne_appletalk_and_cross_module_datalens(self):
        atalk = read_ne(ATALK_DLL)
        self.assertEqual(atalk.module_name, "ATALK")
        self.assertTrue(atalk.is_library)
        self.assertEqual(len(atalk.segments), 7)
        self.assertEqual(len(atalk.exports), 70)
        self.assertEqual(len(atalk.relocations), 37)
        self.assertEqual(atalk.imported_modules, ["DOSCALLS", "MSG"])

        a2 = read_ne(ATALK2)
        a2v2 = read_ne(ATALK2V2)
        self.assertEqual(len(a2.exports), 107)
        self.assertEqual(len(a2v2.exports), 108)
        self.assertEqual(len(a2.relocations), 275)
        self.assertEqual(len(a2v2.relocations), 276)

        dbdlens = read_ne(DBDLENS)
        exp_names = {e.name for e in dbdlens.exports if e.name}
        self.assertTrue({"DALINIT", "DALOPEN", "DALCLOSE", "DALTERM", "DALSETCONTEXT", "DALPERFORM"}.issubset(exp_names))

        pdblib = read_ne(PDBLIB)
        sqlsdl = read_ne(SQLSDL)
        cross = resolve_cross_module_imports([pdblib, sqlsdl])
        self.assertEqual(cross["resolved_count"], 29)
        resolved_names = {r["resolved_name"] for r in cross["resolved_cross_module_ordinals"]}
        self.assertIn("_dbopen", resolved_names)
        self.assertIn("_dbresults", resolved_names)

    def test_lx_idesk_dll_full_fixup_coverage(self):
        img = read_lx(IDESK)
        self.assertEqual(img.sha256, "79d132d4a01ed8a59189f9082cdd4fcfe8a516e6f4269d306741abfcec4e979a")
        self.assertEqual(img.module_name, "IDESK")
        self.assertTrue(img.is_library)
        self.assertEqual(len(img.objects), 11)
        self.assertEqual(len(img.pages), 322)
        self.assertEqual(len(img.entries), 408)
        self.assertEqual(sum(1 for e in img.entries if e.name is not None), 408)
        self.assertEqual(len(img.import_modules), 17)
        self.assertEqual(len(img.fixups), 14065)
        self.assertEqual(sum(fx.site_count for fx in img.fixups), 36037)
        self.assertEqual(img.fixup_bytes_parsed, 148798)
        self.assertEqual(img.fixup_bytes_declared, 148798)
        self.assertEqual(img.fixup_page_mismatches, 0)

    def test_savedskf_warp_and_compressed_images(self):
        w1 = read_savedskf(WARP1)
        self.assertEqual(w1.checksum_status, "verified")
        self.assertEqual(w1.header["stored_sectors"], 2865)
        self.assertEqual(w1.oem_id, "IBM 20.0")
        self.assertTrue(w1.boot_signature_valid)
        self.assertEqual(len(w1.files), 52)
        krnl = next(f for f in w1.files if f.name == "OS2KRNLI")
        self.assertEqual(krnl.embedded_magic, "LX")

        w2 = read_savedskf(WARP2)
        self.assertEqual(w2.checksum_status, "verified")
        self.assertEqual(w2.header["stored_sectors"], 2683)
        self.assertEqual(len(w2.files), 59)
        self.assertEqual(sum(1 for f in w2.files if f.embedded_magic), 49)

        xr = read_savedskf(XRW003)
        self.assertTrue(xr.compressed)
        self.assertEqual(xr.checksum_status, "not_verified_compressed")
        self.assertEqual(xr.header["stored_sectors"], 78)
        self.assertEqual(xr.header["payload_disposition"], "opaque_compressed_bytes")

    def test_cli_commands(self):
        buf_init = io.StringIO()
        with redirect_stdout(buf_init):
            self.assertEqual(main(["scan-dir", str(LN_BASE / "20261103T184336Z-initial/extracted")]), 0)
        s_init = json.loads(buf_init.getvalue())
        self.assertEqual(s_init["totals"]["ne_files"], 12)
        self.assertEqual(s_init["totals"]["lx_files"], 1)
        self.assertEqual(s_init["totals"]["savedskf_files"], 3)
        self.assertEqual(s_init["totals"]["errors"], 0)

        buf_ts = io.StringIO()
        with redirect_stdout(buf_ts):
            self.assertEqual(main(["scan-dir", str(LN_BASE / "20261103T190552Z-tscomp/decoded")]), 0)
        s_ts = json.loads(buf_ts.getvalue())
        self.assertEqual(s_ts["totals"]["ne_files"], 22)
        self.assertEqual(s_ts["totals"]["errors"], 0)
        self.assertEqual(s_ts["totals"]["cross_module_ordinals_resolved"], 29)

        with redirect_stdout(io.StringIO()):
            self.assertEqual(main(["ne-info", str(ATALK_DLL), "--relocs"]), 0)
            self.assertEqual(main(["lx-info", str(IDESK)]), 0)
            self.assertEqual(main(["dsk-info", str(WARP1)]), 0)


if __name__ == "__main__":
    unittest.main()
