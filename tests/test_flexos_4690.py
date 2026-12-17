"""Unit, safety, CLI, and IBM-RE corpus tests for pure-stdlib ablation.flexos."""
from __future__ import annotations

import io
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest

from ablation.flexos import (
    BoundedSubStream,
    DAT_MAGIC_PACKED,
    DAT_MAGIC_PLAIN,
    FlexOs286Error,
    FlexOsDatError,
    extract_4690_dat,
    is_4690_dat,
    is_flexos_286,
    parse_4690_dat,
    parse_4690_dat_stream,
    parse_flexos_286,
)
from ablation.parsers.iso9660 import ISO9660

ROOT = Path(__file__).resolve().parents[1]
IBM4690_ROOT = Path("/media/cowboy/research/IBM-RE/IBM4690")
ISO_OS = IBM4690_ROOT / "os-v6r4/eng-4690osv6r4.iso"
ISO_GSA_CSD = IBM4690_ROOT / "4690gsa-csd.iso"
ISO_GSA_TOF = IBM4690_ROOT / "gsa/k001-multi-4690gsatof.iso"


def _build_standard_286(
    *,
    code: bytes = b"\x55\x8b\xec\xc3",
    data: bytes = b"FLEXOS_TEST\x00",
    code_type: int = 1,
    stack_paras: int = 16,
    fastload_paras: int = 0,
    fixups: list[tuple[int, int, int, int]] | None = None,
) -> bytes:
    code_padded = code + (b"\x00" * ((-len(code)) % 16))
    data_padded = data + (b"\x00" * ((-len(data)) % 16))
    code_paras = len(code_padded) // 16
    data_paras = len(data_padded) // 16

    hdr = bytearray(128)
    struct.pack_into("<BHHHH", hdr, 0, code_type, code_paras, 0, code_paras, 0)
    struct.pack_into("<BHHHH", hdr, 9, 2, data_paras, 0, data_paras, 0)
    struct.pack_into("<BHHHH", hdr, 18, 4, stack_paras, 0, stack_paras, 0)

    fastload_blob = b""
    if fastload_paras > 0:
        hdr[0x50] = 0x00
        hdr[0x51] = 0xFE
        struct.pack_into("<H", hdr, 0x52, fastload_paras)
        struct.pack_into("<H", hdr, 0x56, fastload_paras)
        fastload_blob = b"\x41\x00\x3f\x00" + b"\x00" * (fastload_paras * 16 - 4)

    body = bytearray(hdr) + fastload_blob + code_padded + data_padded
    if fastload_paras > 0:
        body.extend(b"\x00" * (stack_paras * 16))

    if fixups is not None:
        pad_to = ((len(body) + 127) // 128) * 128
        body.extend(b"\x00" * (pad_to - len(body)))
        struct.pack_into("<H", body, 125, pad_to // 128)
        body[127] = 0x80
        for g_nib, para_lo, para_hi, off in fixups:
            body.extend(bytes((g_nib, para_lo, para_hi, off)))
        body.extend(b"\x00\x00\x00\x00")
    return bytes(body)


def _build_flat32_286(
    *,
    u0: int = 0x00100000,
    code_flags: int = 0x40,
    code: bytes = b"\xe9\x02\x00\x90\x55\x8b\xec\xc3",
    data: bytes = b"FLAT32_DATA\x00",
) -> bytes:
    hdr = bytearray(128)
    u1 = ((code_flags & 0xFF) << 24) | (len(code) & 0x00FFFFFF)
    struct.pack_into("<IIII", hdr, 0, u0, u1, 0x00161000, len(data))
    return bytes(hdr) + code + data


def _build_dat_member(
    name: str,
    payload: bytes,
    *,
    kind: int = 0xE7,
    uncomp_size: int | None = None,
    comp_size: int | None = None,
    chunk_size: int | None = None,
    flags: bytes = b"\x00\x01\x01\x00",
    year: int = 2015,
    month: int = 7,
    day: int = 2,
    hour: int = 12,
    minute: int = 34,
    second: int = 56,
    rrr_prefix: bool = False,
) -> bytes:
    raw_name = name.encode("ascii")[:12].ljust(13, b"\x00")
    u = len(payload) if uncomp_size is None else uncomp_size
    c = len(payload) if comp_size is None else comp_size
    c2 = len(payload) if chunk_size is None else chunk_size
    hdr = struct.pack(
        "<13sBIII4sH6B",
        raw_name,
        kind,
        u,
        c,
        c2,
        flags,
        year,
        month,
        day,
        hour,
        minute,
        second,
        0,
    )
    return hdr + (b"\xa5\x5aRRR" if rrr_prefix else b"") + payload


def _build_dat_archive(
    members: list[bytes],
    *,
    magic: int = DAT_MAGIC_PLAIN,
    header_ext: bytes = b"\x46\x00\x46\x00\x00\x00",
) -> bytes:
    if magic == DAT_MAGIC_PLAIN:
        head = struct.pack("<IH", magic, len(members))
    elif magic == DAT_MAGIC_PACKED:
        head = struct.pack("<IH6s", magic, len(members), header_ext)
    else:
        raise ValueError(magic)
    return head + b"".join(members)


def _build_minimal_pe32(dll_name: str = "oslib.dll", func_name: str = "FlxCanUseFPU") -> bytes:
    buf = bytearray(0x600)
    buf[0:2] = b"MZ"
    struct.pack_into("<I", buf, 0x3C, 0x80)
    pe = 0x80
    buf[pe : pe + 4] = b"PE\x00\x00"
    # Machine=0x014C, nsec=2, opt_sz=0xE0
    struct.pack_into("<HHIIIHH", buf, pe + 4, 0x014C, 2, 1435846135, 0, 0, 0xE0, 0x0102)
    opt = pe + 24
    struct.pack_into("<H", buf, opt, 0x010B)
    struct.pack_into("<IIII", buf, opt + 16, 0x1000, 0x1000, 0x2000, 0x400000)
    struct.pack_into("<H", buf, opt + 68, 3)  # subsystem console
    struct.pack_into("<I", buf, opt + 92, 16)
    struct.pack_into("<II", buf, opt + 104, 0x2000, 40)  # import dir RVA=0x2000

    sec = opt + 0xE0
    # .text: va=0x1000, raw_off=0x400, raw_sz=0x100
    struct.pack_into("<8sIIIIIIHHI", buf, sec, b".text\x00\x00\x00", 0x40, 0x1000, 0x100, 0x400, 0, 0, 0, 0, 0x60000020)
    # .idata: va=0x2000, raw_off=0x500, raw_sz=0x100
    struct.pack_into("<8sIIIIIIHHI", buf, sec + 40, b".idata\x00\x00", 0x100, 0x2000, 0x100, 0x500, 0, 0, 0, 0, 0xC0000040)

    buf[0x400:0x404] = b"\x55\x89\xe5\xc3"
    # .idata at file 0x500 (RVA 0x2000):
    # IDT at 0x2000 (file 0x500), ILT at 0x2030 (file 0x530), DLL name at 0x2040 (file 0x540), hint/name at 0x2050 (file 0x550)
    struct.pack_into("<IIIII", buf, 0x500, 0x2030, 0, 0, 0x2040, 0x2030)
    struct.pack_into("<II", buf, 0x530, 0x2050, 0)
    dll_b = dll_name.encode("ascii") + b"\x00"
    buf[0x540 : 0x540 + len(dll_b)] = dll_b
    fn_b = b"\x00\x00" + func_name.encode("ascii") + b"\x00"
    buf[0x550 : 0x550 + len(fn_b)] = fn_b
    return bytes(buf)


class FlexOsStdlibTests(unittest.TestCase):
    def test_pure_stdlib_imports(self) -> None:
        code = (
            "import sys; "
            "import ablation.flexos.cmd286, ablation.flexos.dat; "
            "bad = [m for m in ('lief', 'capstone', 'unicorn', 'yaml') if m in sys.modules]; "
            "assert not bad, bad"
        )
        proc = subprocess.run([sys.executable, "-c", code], cwd=str(ROOT), capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stderr)

    def test_286_standard_and_relocatable_group9_srl(self) -> None:
        srl_hdr = b"\x01\x00" + b"SHELLSRL" + b"\x02\x00\x03\x00\x00\x00\x01\x11\x01\x00\x00\x00"
        code = srl_hdr + b"\x55\x8b\xec\xc3"
        blob = _build_standard_286(
            code=code,
            data=b"SHELL_MSG\x00",
            code_type=9,
            stack_paras=0,
            fixups=[(0x11, 2, 0, 5), (0x00, 0, 0, 0), (0x10, 4, 0, 7)],
        )
        self.assertTrue(is_flexos_286(blob))
        img = parse_flexos_286(blob, "command.286")
        self.assertEqual(img.variant, "relocatable")
        self.assertEqual(img.groups[0].group_type, 9)
        self.assertEqual(img.groups[0].type_name, "CODE|SHARED")
        self.assertEqual(img.rll_symbols, ("SHELLSRL",))
        self.assertEqual(img.entry_offset, 22)
        self.assertEqual(len(img.fixups), 2)
        self.assertEqual((img.fixups[1].group_src, img.fixups[1].group_dst, img.fixups[1].linear_offset), (1, 0, 71))

    def test_286_driver_rll_and_fastload_and_flat32(self) -> None:
        drv = b"\x07RAMDISK\x07GETCONFIG\x09\xc8\x1a\x00\x00\xc3"
        img_drv = parse_flexos_286(_build_standard_286(code=drv), "adxfsm0l.286")
        self.assertEqual(img_drv.rll_symbols, ("RAMDISK", "GETCONFIG"))
        self.assertEqual(img_drv.entry_offset, 19)

        img_fast = parse_flexos_286(_build_standard_286(fastload_paras=0x65), "adxzfeal.286")
        self.assertEqual(img_fast.variant, "fastload")
        self.assertEqual(img_fast.fastload_bytes, 0x65 * 16)
        self.assertEqual(img_fast.groups[0].file_offset, 128 + 0x65 * 16)

        flat_a = _build_flat32_286(u0=0x00100000, code_flags=0x40)
        img_flat_a = parse_flexos_286(flat_a, "adxct6sl.286")
        self.assertEqual(img_flat_a.variant, "flat32")
        self.assertEqual(img_flat_a.code_flags, 0x40)
        self.assertEqual(img_flat_a.groups[0].length_bytes, 8)
        self.assertEqual(img_flat_a.groups[1].length_bytes, 12)

        flat_b = _build_flat32_286(u0=0x00000000, code_flags=0x00)
        self.assertTrue(is_flexos_286(flat_b))
        self.assertEqual(parse_flexos_286(flat_b, "adxili4l.286").variant, "flat32")

    def test_286_rejects_non_flexos_formats(self) -> None:
        samples = [
            b"",
            b"\x00" * 256,
            b"MZ" + b"\x00" * 254,
            b"\x7fELF" + b"\x00" * 252,
            b"hsqs" + b"\x00" * 252,
            struct.pack("<HH", 0x0154, 4) + b"\x00" * 252,
            b"plain ascii text file content " * 10,
        ]
        for sample in samples:
            self.assertFalse(is_flexos_286(sample))
            with self.assertRaises(FlexOs286Error):
                parse_flexos_286(sample)

    def test_dat_plain_packed_streaming_and_fail_closed(self) -> None:
        m1 = _build_dat_member("HELLO.TXT", b"hello 4690\n", kind=0xE7)
        m2 = _build_dat_member("DATA.BIN", b"\x01\x02\x03\x04", kind=0x4D)
        plain = _build_dat_archive([m1, m2], magic=DAT_MAGIC_PLAIN)
        self.assertTrue(is_4690_dat(plain))
        arc = parse_4690_dat(plain)
        self.assertEqual(arc.entry_count, 2)
        self.assertEqual([m.storage_kind for m in arc.members], ["raw_bytes", "raw_bytes"])

        # Packed 0x98765AA5 with a5 5a RRR prefix
        m3 = _build_dat_member("COMP.286", b"\xaa\xbb\xcc", kind=0x44, uncomp_size=100, comp_size=3, chunk_size=3, rrr_prefix=True)
        packed = _build_dat_archive([m3], magic=DAT_MAGIC_PACKED)
        self.assertTrue(is_4690_dat(packed))
        arc_p = parse_4690_dat(packed)
        self.assertEqual(arc_p.members[0].has_rrr_prefix, True)
        self.assertEqual(arc_p.members[0].storage_kind, "opaque_compressed_bytes")

        # Streaming test: seek skips huge payload without reading all bytes
        big_len = 50_000_000
        hdr_only = _build_dat_member("BIG.DAT", b"", kind=0xF8, uncomp_size=big_len, comp_size=big_len, chunk_size=big_len)

        class _SparseStream:
            def __init__(self) -> None:
                self.head = struct.pack("<IH", DAT_MAGIC_PLAIN, 1) + hdr_only
                self.total = len(self.head) + big_len
                self.pos = 0
                self.reads = 0

            def tell(self) -> int:
                return self.pos

            def seek(self, off: int, whence: int = io.SEEK_SET) -> int:
                if whence == io.SEEK_SET:
                    self.pos = off
                elif whence == io.SEEK_CUR:
                    self.pos += off
                elif whence == io.SEEK_END:
                    self.pos = self.total + off
                return self.pos

            def read(self, n: int = -1) -> bytes:
                self.reads += 1
                if self.pos < len(self.head):
                    take = len(self.head) - self.pos if n < 0 else min(n, len(self.head) - self.pos)
                    out = self.head[self.pos : self.pos + take]
                    self.pos += len(out)
                    return out
                return b""

        sp = _SparseStream()
        arc_big = parse_4690_dat_stream(sp, "sparse.dat", total_size=sp.total)
        self.assertEqual(arc_big.members[0].payload_size, big_len)
        self.assertLess(sp.reads, 10)

        # Unknown kind fails closed
        bad_kind = _build_dat_archive([_build_dat_member("BAD.DAT", b"abc", kind=0x99)])
        with self.assertRaises(FlexOsDatError):
            parse_4690_dat(bad_kind)

        # Trailing unparsed bytes fails closed
        with self.assertRaises(FlexOsDatError):
            parse_4690_dat(plain + b"\x00")

    def test_dat_extract_safety_guards(self) -> None:
        raw_dat = _build_dat_archive([_build_dat_member("ALPHA.TXT", b"abcde", kind=0xE7)])
        comp_dat = _build_dat_archive(
            [
                _build_dat_member("RAW.TXT", b"ok", kind=0xE7),
                _build_dat_member("PACKED.BIN", b"xyz", kind=0x44, uncomp_size=10, rrr_prefix=True),
            ],
            magic=DAT_MAGIC_PACKED,
        )

        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            out1 = base / "out1"
            rows = extract_4690_dat(raw_dat, out1)
            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0]["rel_path"], "ALPHA.TXT")
            self.assertEqual(rows[0]["output_path"], str(out1 / "ALPHA.TXT"))
            self.assertEqual((out1 / "ALPHA.TXT").read_bytes(), b"abcde")

            # Relative output_dir preserves relative output_path for deterministic reruns
            raw_dat_file = base / "RAW.DAT"
            raw_dat_file.write_bytes(raw_dat)
            rel_proc = subprocess.run(
                [sys.executable, "-m", "ablation.flexos", "dat-extract", "RAW.DAT", "rel_out"],
                cwd=str(base),
                env={"PYTHONPATH": str(ROOT)},
                capture_output=True,
                text=True,
            )
            self.assertEqual(rel_proc.returncode, 0, rel_proc.stderr)
            rel_json = json.loads(rel_proc.stdout)
            self.assertEqual(rel_json["files"][0]["rel_path"], "ALPHA.TXT")
            self.assertEqual(rel_json["files"][0]["output_path"], "rel_out/ALPHA.TXT")

            # Overwrite guard
            with self.assertRaises(FlexOsDatError):
                extract_4690_dat(raw_dat, out1, overwrite=False)
            extract_4690_dat(raw_dat, out1, overwrite=True)

            # Fail closed on compressed unless skip_compressed=True
            out2 = base / "out2"
            with self.assertRaises(FlexOsDatError):
                extract_4690_dat(comp_dat, out2)
            rows2 = extract_4690_dat(comp_dat, out2, skip_compressed=True)
            self.assertEqual(rows2[0]["status"], "extracted")
            self.assertEqual(rows2[1]["status"], "skipped_compressed")

            # Path traversal guard
            trav = _build_dat_archive([_build_dat_member("../EVIL.TXT", b"x", kind=0xE7)])
            with self.assertRaises(FlexOsDatError):
                extract_4690_dat(trav, base / "trav")

            # Symlink output_dir guard
            real_dir = base / "real"
            real_dir.mkdir()
            sym_dir = base / "sym"
            sym_dir.symlink_to(real_dir)
            with self.assertRaises(FlexOsDatError):
                extract_4690_dat(raw_dat, sym_dir)

            # max_output & max_files guards
            with self.assertRaises(FlexOsDatError):
                extract_4690_dat(raw_dat, base / "cap1", max_output=4)
            with self.assertRaises(FlexOsDatError):
                extract_4690_dat(raw_dat, base / "cap2", max_files=0)

    def test_cli_subcommands_and_error_exit_codes(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            f286 = base / "SAMPLE.286"
            f286.write_bytes(_build_standard_286(fixups=[(0x11, 0, 0, 2)]))
            fdat = base / "SAMPLE.DAT"
            fdat.write_bytes(_build_dat_archive([_build_dat_member("NOTE.TXT", b"4690", kind=0xE7)]))
            f386 = base / "SAMPLE.386"
            f386.write_bytes(_build_minimal_pe32())
            outdir = base / "extracted"

            for cmd in [
                ["info", str(f286), "--full"],
                ["sections", str(f286)],
                ["fixups", str(f286), "--limit", "1"],
                ["symbols", str(f286)],
                ["dat-info", str(fdat)],
                ["dat-extract", str(fdat), str(outdir)],
                ["pe386-info", str(f386)],
                ["inventory", str(base)],
            ]:
                proc = subprocess.run(
                    [sys.executable, "-m", "ablation.flexos", *cmd],
                    cwd=str(ROOT),
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(proc.returncode, 0, (cmd, proc.stderr))
                self.assertEqual(proc.stderr, "")
                payload = json.loads(proc.stdout)
                self.assertIsInstance(payload, dict)

            self.assertEqual((outdir / "NOTE.TXT").read_bytes(), b"4690")

            # Missing file exits non-zero cleanly
            bad_proc = subprocess.run(
                [sys.executable, "-m", "ablation.flexos", "info", str(base / "MISSING.286")],
                cwd=str(ROOT),
                capture_output=True,
                text=True,
            )
            self.assertEqual(bad_proc.returncode, 2)


@unittest.skipUnless(IBM4690_ROOT.is_dir(), "IBM-RE IBM4690 corpus not present")
class FlexOsCorpusTests(unittest.TestCase):
    def test_all_286_in_three_core_isos(self) -> None:
        expected_counts = {
            ISO_OS: 81,        # 75 .286 + 6 .SRL
            ISO_GSA_CSD: 14,   # 14 .286
            ISO_GSA_TOF: 54,   # 54 .286
        }
        variants_seen: set[str] = set()
        for iso_path, expected in expected_counts.items():
            parsed = 0
            with ISO9660(iso_path) as iso:
                for entry in iso.entries():
                    if entry.directory or not entry.path.lower().endswith((".286", ".srl")):
                        continue
                    blob = iso.read_file(entry)
                    self.assertTrue(is_flexos_286(blob), f"Rejected {iso_path.name}::{entry.path}")
                    img = parse_flexos_286(blob, f"{iso_path.name}::{entry.path}")
                    variants_seen.add(img.variant)
                    parsed += 1
            self.assertEqual(parsed, expected)
        self.assertEqual(variants_seen, {"standard", "relocatable", "fastload", "flat32"})

    def test_specific_286_variants_and_pe386_in_os_iso(self) -> None:
        with ISO9660(ISO_OS) as iso:
            by_path = {e.path.lower(): e for e in iso.entries() if not e.directory}

            cmd_img = parse_flexos_286(iso.read_file(by_path["adx_spgm/command.286"]), "command.286")
            self.assertEqual(cmd_img.groups[0].group_type, 9)
            self.assertEqual(cmd_img.rll_symbols, ("SHELLSRL",))
            self.assertEqual(len(cmd_img.fixups), 7)

            fsm_img = parse_flexos_286(iso.read_file(by_path["adx_spgm/adxfsm0l.286"]), "adxfsm0l.286")
            self.assertEqual(fsm_img.rll_symbols, ("RAMDISK", "GETCONFIG"))

            zfe_img = parse_flexos_286(iso.read_file(by_path["4690feat/adxzfeal.286"]), "adxzfeal.286")
            self.assertEqual(zfe_img.variant, "fastload")
            self.assertEqual(zfe_img.fastload_bytes, 1616)

            for flat_name in (
                "4690supp/adxili4l.286",
                "4690supp/adx_spgm/adxct6sl.286",
                "adx_spgm/vx_ct63l.286",
                "adx_spgm/vx_ct8sl.286",
                "adx_spgm/vx_rt8gl.286",
            ):
                f_img = parse_flexos_286(iso.read_file(by_path[flat_name]), flat_name)
                self.assertEqual(f_img.variant, "flat32")

        proc = subprocess.run(
            [sys.executable, "-m", "ablation.flexos", "pe386-info", f"{ISO_OS}::adx_spgm/adxhsinl.386"],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(proc.stderr, "")
        pe = json.loads(proc.stdout)
        self.assertEqual(pe["arch"], "x86_32")
        self.assertEqual(pe["counts"]["imported_functions"], 115)

    def test_streaming_dat_including_462mib_adxasm_dat(self) -> None:
        proc = subprocess.run(
            [sys.executable, "-m", "ablation.flexos", "dat-info", f"{ISO_OS}::4690ASM/ADXASM.DAT", "--no-members"],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(proc.stderr, "")
        info = json.loads(proc.stdout)
        self.assertEqual(info["magic"], "0x98765432")
        self.assertEqual(info["entry_count"], 1307)
        self.assertEqual(info["total_size"], 484726953)

        # Packed 0x98765AA5 container inside ISO
        proc2 = subprocess.run(
            [sys.executable, "-m", "ablation.flexos", "dat-info", f"{ISO_OS}::4690supp/adxcs6xx.dat"],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
        )
        self.assertEqual(proc2.returncode, 0, proc2.stderr)
        info2 = json.loads(proc2.stdout)
        self.assertEqual(info2["magic"], "0x98765aa5")
        self.assertEqual(info2["counts"]["adx_rrr"], 3)

        # Check all .DAT containers in the 3 core ISOs
        for iso_path in (ISO_OS, ISO_GSA_CSD, ISO_GSA_TOF):
            with ISO9660(iso_path) as iso:
                for entry in iso.entries():
                    if entry.directory or not entry.path.lower().endswith(".dat"):
                        continue
                    ext_off = entry.extents[0][0] * 2048 + entry.extents[0][1]
                    stream = BoundedSubStream(iso._stream, ext_off, entry.size)
                    head = stream.read(min(256, entry.size))
                    if not is_4690_dat(head):
                        continue
                    stream.seek(0)
                    arc = parse_4690_dat_stream(stream, f"{iso_path.name}::{entry.path}", total_size=entry.size)
                    self.assertEqual(len(arc.members), arc.entry_count)

    def test_inventory_os_iso_zero_errors(self) -> None:
        proc = subprocess.run(
            [sys.executable, "-m", "ablation.flexos", "inventory", str(ISO_OS)],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(proc.stderr, "")
        inv = json.loads(proc.stdout)
        self.assertEqual(inv["error_count"], 0)
        self.assertEqual(inv["counts"]["flexos_286"], 81)
        self.assertEqual(inv["counts"]["flexos_dat"], 8)
        self.assertEqual(inv["counts"]["pe386"], 3)
        self.assertEqual(inv["counts"]["squashfs"], 2)
        self.assertEqual(inv["counts"]["fat12"], 1)


if __name__ == "__main__":
    unittest.main()
