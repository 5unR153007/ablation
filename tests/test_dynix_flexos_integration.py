"""Integration tests for Gap 6B (DYNIX/ptx) and Gap 6C (IBM 4690 / FlexOS) in core Ablation."""
from __future__ import annotations

import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tarfile
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock
import warnings

import ablation.analyzers.binary_context as bc_mod
from ablation.analyzers.binary_context import BinaryContext, _detect_arch_pe
from ablation.analyzers.window_analyzer import WindowAnalyzer
from ablation.dynix.cpio import parse_cpio
from ablation.parsers.iso9660 import ISO9660

ROOT = Path(__file__).resolve().parents[1]
IBM_RE_ROOT = Path("/media/cowboy/research/IBM-RE")
SEQUENT_V421_TAR = IBM_RE_ROOT / "Dynix-ptx/sequentlink_v421.tar"
IBM4690_V6R4_ISO = IBM_RE_ROOT / "IBM4690/os-v6r4/eng-4690osv6r4.iso"


def _build_synthetic_i386_coff() -> bytes:
    """Construct a minimal Sequent 0x0154 i386 COFF binary with .text, .data, .comment, and symbols."""
    text_va = 0x1000
    data_va = 0x2000
    str_text = b"hello_coff_xref\x00"
    # .text layout:
    #   0x1000 main:   55 89 e5          (push ebp; mov ebp, esp)
    #                  68 <data_va>      (push 0x2000 -> string xref)
    #                  e8 <rel to 0x1010>(call helper @ 0x1010)
    #                  c9 c3             (leave; ret)
    #                  90 90             (nop; nop)
    #   0x1010 helper: 55 89 e5          (push ebp; mov ebp, esp)
    #                  5d c3             (pop ebp; ret)
    text_bytes = bytearray()
    text_bytes += b"\x55\x89\xe5"
    text_bytes += b"\x68" + struct.pack("<I", data_va)
    # call at 0x1008 (5 bytes -> next ip 0x100d); target = 0x1010 -> disp = +3
    text_bytes += b"\xe8" + struct.pack("<i", 3)
    text_bytes += b"\xc9\xc3\x90"
    assert len(text_bytes) == 0x10
    text_bytes += b"\x55\x89\xe5\x5d\xc3"

    data_bytes = str_text
    comment_bytes = b"@(#)synth_coff.c 1.0\x00"

    filhdr_sz = 20
    opthdr_sz = 28
    scnhdr_sz = 40
    hdr_total = filhdr_sz + opthdr_sz + 3 * scnhdr_sz

    text_off = hdr_total
    data_off = text_off + len(text_bytes)
    comment_off = data_off + len(data_bytes)
    sym_off = comment_off + len(comment_bytes)

    filhdr = struct.pack(
        "<HHIIIHH",
        0x0154,
        3,
        0x2A000000,
        sym_off,
        2,
        opthdr_sz,
        0x0102,
    )
    aouthdr = struct.pack(
        "<HHIIIIII",
        0x010B,
        1,
        len(text_bytes),
        len(data_bytes),
        0,
        text_va,
        text_va,
        data_va,
    )
    scn_text = struct.pack(
        "<8sIIIIIIHHI",
        b".text",
        text_va,
        text_va,
        len(text_bytes),
        text_off,
        0,
        0,
        0,
        0,
        0x0020,
    )
    scn_data = struct.pack(
        "<8sIIIIIIHHI",
        b".data",
        data_va,
        data_va,
        len(data_bytes),
        data_off,
        0,
        0,
        0,
        0,
        0x0040,
    )
    scn_comment = struct.pack(
        "<8sIIIIIIHHI",
        b".comment",
        0,
        0,
        len(comment_bytes),
        comment_off,
        0,
        0,
        0,
        0,
        0x0200,
    )
    sym_main = struct.pack("<8sIhHBB", b"main", text_va, 1, 0x20, 2, 0)
    sym_helper = struct.pack("<8sIhHBB", b"helper", text_va + 0x10, 1, 0x20, 2, 0)
    strtab = struct.pack("<I", 4)
    return (
        filhdr
        + aouthdr
        + scn_text
        + scn_data
        + scn_comment
        + bytes(text_bytes)
        + data_bytes
        + comment_bytes
        + sym_main
        + sym_helper
        + strtab
    )


def _build_synthetic_flexos_286() -> bytes:
    """Construct a synthetic FlexOS .286 binary with RLL header, 16-bit CODE, and DATA."""
    # Driver RLL prefix: [len1=7][name1="SYNTHDR"][len1=7][name2="ENTRYPT"][len2=7] -> entry_offset = 17
    rll = b"\x07SYNTHDR\x07ENTRYPT\x07"
    assert len(rll) == 17
    # Code starting at 17 (0x11):
    #   0x11: 55 8b ec       push bp; mov bp, sp
    #   0x14: e8 03 00       call 0x1a (next ip 0x17 + 3 = 0x1a)
    #   0x17: 5d cb          pop bp; retf
    #   0x19: 90             nop
    #   0x1a: c8 04 00 00    enter 4, 0
    #   0x1e: c9 cb          leave; retf
    code_body = b"\x55\x8b\xec\xe8\x03\x00\x5d\xcb\x90\xc8\x04\x00\x00\xc9\xcb"
    code_raw = rll + code_body
    code_pad = (-len(code_raw)) % 16
    code_grp = code_raw + (b"\x90" * code_pad)
    data_raw = b"flexos_synthetic_string\x00"
    data_pad = (-len(data_raw)) % 16
    data_grp = data_raw + (b"\x00" * data_pad)

    hdr = bytearray(128)
    struct.pack_into("<BHHHH", hdr, 0, 1, len(code_grp) // 16, 0, len(code_grp) // 16, len(code_grp) // 16)
    struct.pack_into("<BHHHH", hdr, 9, 2, len(data_grp) // 16, 0x100, len(data_grp) // 16, len(data_grp) // 16)
    return bytes(hdr) + code_grp + data_grp


class DynixFlexosIntegrationTests(unittest.TestCase):
    def test_detect_arch_pe_fallback_without_lief_pe_machine_types(self):
        class _FakeEnumVal:
            def __init__(self, value: int):
                self.value = value

        for machine_val, expected in (
            (0x014C, "x86_32"),
            (0x8664, "x86_64"),
            (0xAA64, "arm64"),
            (0x01C4, "arm32"),
            (0x6232, "loongarch64"),
            (0x5064, "riscv64"),
        ):
            fake_bin = SimpleNamespace(header=SimpleNamespace(machine=_FakeEnumVal(machine_val)))
            self.assertEqual(_detect_arch_pe(fake_bin), expected)

        # Simulate LIEF build lacking lief.PE.MACHINE_TYPES
        with mock.patch.object(bc_mod.lief, "PE", SimpleNamespace(Header=SimpleNamespace())):
            fake_i386 = SimpleNamespace(header=SimpleNamespace(machine=_FakeEnumVal(0x014C)))
            self.assertEqual(_detect_arch_pe(fake_i386), "x86_32")

    def test_synthetic_i386_coff_binary_context_and_window_analyzer(self):
        coff_raw = _build_synthetic_i386_coff()
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "synth.coff"
            p.write_bytes(coff_raw)

            # Works even when LIEF is disabled
            with mock.patch.object(bc_mod, "_LIEF_OK", False):
                ctx = BinaryContext.build(str(p))

            self.assertEqual(ctx.arch, "x86_32")
            self.assertEqual(ctx.base_va, 0x1000)
            self.assertEqual(ctx.exports.get("main"), 0x1000)
            self.assertEqual(ctx.exports.get("helper"), 0x1010)
            self.assertIn(0x1000, ctx.func_starts)
            self.assertIn(0x1010, ctx.func_starts)
            self.assertEqual(ctx.call_edges, [(0x1000, 0x1010, "helper")])
            self.assertEqual(ctx.strings.get(0x2000), "hello_coff_xref")
            self.assertEqual(ctx.string_xrefs(0x2000), [0x1004])
            self.assertEqual(ctx.funcs_referencing_string(0x2000), [0x1000])
            self.assertEqual(ctx.strings_in_func(0x1000), [(0x2000, "hello_coff_xref")])

            # Verify pure-Python string xref fallback matches numpy path
            with mock.patch.object(bc_mod, "_NUMPY_OK", False):
                ctx_py = BinaryContext.build(str(p))
            self.assertEqual(ctx_py.string_xrefs(0x2000), [0x1004])
            self.assertEqual(ctx_py.strings_in_func(0x1000), [(0x2000, "hello_coff_xref")])

            wa = WindowAnalyzer.from_path(str(p))
            self.assertEqual(wa.arch, "x86_32")
            self.assertEqual(wa.base_va, 0x1000)
            dump_lines = wa.dump(0x1000, window=32)
            dump_txt = "\n".join(dump_lines)
            self.assertIn("[FUNC_START main]", dump_txt)
            self.assertIn("PLT -> helper", dump_txt)
            self.assertIn(0x1000, wa.find_func_starts(0x1000, window=32))
            self.assertIn(0x1010, wa.find_func_starts(0x1000, window=32))
            calls = wa.calls_in_window(0x1000, window=32)
            self.assertEqual(calls, [(0x1008, 0x1010, "helper")])

    def test_window_analyzer_va_below_base_va_does_not_negative_slice(self):
        # Build a COFF image with text_va=0xD0 (< total byte length ~250B) so
        # va=0x0 yields va - base_va = -0xD0; dump(0x0) must return "; no data..."
        # rather than slicing bytes from the tail of the binary.
        raw = bytearray(_build_synthetic_i386_coff())
        # Patch aouthdr entry_va/text_start (at offset 36, 40) and .text paddr/vaddr (at offset 56, 60) to 0xD0
        struct.pack_into("<II", raw, 20 + 16, 0xD0, 0xD0)
        struct.pack_into("<II", raw, 20 + 28 + 8, 0xD0, 0xD0)
        wa = WindowAnalyzer(bytes(raw), path="synth_low_va.coff")
        self.assertEqual(wa.base_va, 0xD0)
        lines = wa.dump(0x0, window=64)
        self.assertEqual(len(lines), 1)
        self.assertTrue(lines[0].startswith("; no data"), f"Unexpected dump at VA 0x0: {lines}")

    def test_synthetic_flexos_286_binary_context_and_window_analyzer(self):
        raw286 = _build_synthetic_flexos_286()
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "synth.286"
            p.write_bytes(raw286)

            with mock.patch.object(bc_mod, "_LIEF_OK", False):
                ctx = BinaryContext.build(str(p))

            self.assertEqual(ctx.arch, "x86_16")
            self.assertEqual(ctx.base_va, 0)
            self.assertIn("SYNTHDR", ctx.exports)
            self.assertIn("ENTRYPT", ctx.exports)
            self.assertIn(0x11, ctx.func_starts)
            self.assertIn(0x1A, ctx.func_starts)
            self.assertEqual(ctx.call_edges, [(0x11, 0x1A, "")])
            self.assertIn("flexos_synthetic_string", ctx.strings.values())

            wa = WindowAnalyzer.from_path(str(p))
            self.assertEqual(wa.arch, "x86_16")
            self.assertEqual(wa.base_va, 0)
            # VA 0x11 must map to CODE offset 0x80 + 0x11 (not header bytes!)
            self.assertEqual(wa._va_to_offset(0x11), 0x80 + 0x11)
            dump_lines = wa.dump(0x11, window=24)
            dump_txt = "\n".join(dump_lines)
            self.assertIn("push", dump_txt)
            self.assertIn("bp", dump_txt)
            self.assertIn("[FUNC_START]", dump_txt)
            self.assertIn("call", dump_txt)
            self.assertEqual(wa.find_func_starts(0x11, window=24), [0x11, 0x1A])
            self.assertEqual(wa.calls_in_window(0x11, window=24), [(0x14, 0x1A, "")])

    def test_ablation_cli_dynix_and_flexos_subcommands_and_exit_code_2(self):
        coff_raw = _build_synthetic_i386_coff()
        raw286 = _build_synthetic_flexos_286()
        with tempfile.TemporaryDirectory() as td:
            p_coff = Path(td) / "synth.coff"
            p_286 = Path(td) / "synth.286"
            p_coff.write_bytes(coff_raw)
            p_286.write_bytes(raw286)

            env = os.environ.copy()
            env["PYTHONPATH"] = str(ROOT)

            r_dynix = subprocess.run(
                [sys.executable, "-m", "ablation.cli", "dynix", "coff-info", str(p_coff)],
                cwd=ROOT,
                env=env,
                capture_output=True,
                text=True,
                check=True,
            )
            self.assertEqual(r_dynix.stderr, "")
            dynix_json = json.loads(r_dynix.stdout)
            self.assertEqual(dynix_json["magic_hex"], "0x0154")
            self.assertEqual(dynix_json["section_count"], 3)

            r_flexos = subprocess.run(
                [sys.executable, "-m", "ablation.cli", "flexos", "info", str(p_286)],
                cwd=ROOT,
                env=env,
                capture_output=True,
                text=True,
                check=True,
            )
            self.assertEqual(r_flexos.stderr, "")
            flexos_json = json.loads(r_flexos.stdout)
            self.assertEqual(flexos_json["variant"], "standard")
            self.assertIn("SYNTHDR", flexos_json["rll_symbols"])

            # Verify exit code 2 propagation via top-level ablation.cli:main on error
            bad_dynix = subprocess.run(
                [sys.executable, "-m", "ablation.cli", "dynix", "coff-info", str(Path(td) / "missing.coff")],
                cwd=ROOT,
                env=env,
                capture_output=True,
                text=True,
            )
            self.assertEqual(bad_dynix.returncode, 2)

            bad_flexos = subprocess.run(
                [sys.executable, "-m", "ablation.cli", "flexos", "info", str(Path(td) / "missing.286")],
                cwd=ROOT,
                env=env,
                capture_output=True,
                text=True,
            )
            self.assertEqual(bad_flexos.returncode, 2)

    @unittest.skipUnless(SEQUENT_V421_TAR.is_file(), "IBM-RE sequentlink_v421.tar not present")
    def test_real_corpus_deltacpio_coff_and_config_upgrade_elf(self):
        with tarfile.open(SEQUENT_V421_TAR, "r:") as tf:
            part0 = tf.extractfile("image/sqntlink/tape/PART.0").read()
            part1 = tf.extractfile("image/sqntlink/tape/PART.1").read()

        deltacpio_bytes = next(e.data for e in parse_cpio(part0) if e.name == "sqntlink/deltacpio")
        config_bytes = next(e.data for e in parse_cpio(part1) if e.name == "admin/config_upgrade")

        with tempfile.TemporaryDirectory() as td:
            p_delta = Path(td) / "deltacpio"
            p_cfg = Path(td) / "config_upgrade"
            p_delta.write_bytes(deltacpio_bytes)
            p_cfg.write_bytes(config_bytes)

            # 1) COFF 0x0154 deltacpio
            ctx_delta = BinaryContext.build(str(p_delta))
            self.assertEqual(ctx_delta.arch, "x86_32")
            self.assertEqual(ctx_delta.base_va, 0xD0)
            self.assertGreater(len(ctx_delta.func_starts), 100)
            self.assertGreater(len(ctx_delta.call_edges), 100)
            self.assertGreater(len(ctx_delta._str_xref_idx), 50)

            referenced_func = next(iter(ctx_delta._func_str_idx))
            self.assertGreater(len(ctx_delta.strings_in_func(referenced_func)), 0)
            referenced_str = ctx_delta.strings_in_func(referenced_func)[0][0]
            self.assertIn(referenced_func, ctx_delta.funcs_referencing_string(referenced_str))

            wa_delta = WindowAnalyzer.from_path(str(p_delta))
            self.assertEqual(wa_delta.arch, "x86_32")
            self.assertEqual(wa_delta.base_va, 0xD0)
            # .comment (vaddr=0) must be excluded from _sections
            self.assertTrue(all(va != 0 for va, _off, _sz in wa_delta._sections))
            dump_txt = "\n".join(wa_delta.dump(0xD0, window=512))
            self.assertIn("[FUNC_START]", dump_txt)
            self.assertGreater(len(wa_delta.calls_in_window(0xD0, window=512)), 0)
            self.assertIn(0xD0, wa_delta.find_func_starts(0xD0, window=512))

            # 2) DYNIX/ptx ELF config_upgrade (PT_SEQUENT 10001) - 0 warnings & 0 stderr
            with warnings.catch_warnings(record=True) as caught:
                warnings.simplefilter("always")
                ctx_cfg = BinaryContext.build(str(p_cfg))
                wa_cfg = WindowAnalyzer.from_path(str(p_cfg))
            self.assertEqual(ctx_cfg.arch, "x86_32")
            self.assertEqual(wa_cfg.arch, "x86_32")
            self.assertIsNone(wa_cfg._coff)
            self.assertEqual([str(w.message) for w in caught], [])

            env = os.environ.copy()
            env["PYTHONPATH"] = str(ROOT)
            proc = subprocess.run(
                [
                    sys.executable,
                    "-c",
                    (
                        "from ablation.analyzers.binary_context import BinaryContext; "
                        "from ablation.analyzers.window_analyzer import WindowAnalyzer; "
                        f"ctx = BinaryContext.build({str(p_cfg)!r}); "
                        f"wa = WindowAnalyzer.from_path({str(p_cfg)!r}); "
                        "assert ctx.arch == 'x86_32' and wa.arch == 'x86_32'"
                    ),
                ],
                cwd=ROOT,
                env=env,
                capture_output=True,
                text=True,
                check=True,
            )
            self.assertEqual(proc.stderr, "")

    @unittest.skipUnless(IBM4690_V6R4_ISO.is_file(), "IBM-RE eng-4690osv6r4.iso not present")
    def test_real_corpus_flexos_286_and_pe32_386(self):
        samples: dict[str, bytes] = {}
        with ISO9660(str(IBM4690_V6R4_ISO)) as iso:
            for entry in iso.entries():
                low = entry.path.lower()
                if low.endswith("command.286"):
                    samples["command.286"] = iso.read_file(entry)
                elif low.endswith("adxnsxal.286"):
                    samples["adxnsxal.286"] = iso.read_file(entry)
                elif low.endswith("adx_spgm/adxhsinl.386"):
                    samples["adxhsinl.386"] = iso.read_file(entry)

        self.assertEqual(set(samples), {"command.286", "adxnsxal.286", "adxhsinl.386"})

        with tempfile.TemporaryDirectory() as td:
            p_cmd = Path(td) / "command.286"
            p_nsx = Path(td) / "adxnsxal.286"
            p_386 = Path(td) / "adxhsinl.386"
            p_cmd.write_bytes(samples["command.286"])
            p_nsx.write_bytes(samples["adxnsxal.286"])
            p_386.write_bytes(samples["adxhsinl.386"])

            # command.286
            ctx_cmd = BinaryContext.build(str(p_cmd))
            self.assertEqual(ctx_cmd.arch, "x86_16")
            self.assertEqual(ctx_cmd.base_va, 0)
            self.assertIn("SHELLSRL", ctx_cmd.exports)
            self.assertGreater(len(ctx_cmd.func_starts), 0)

            wa_cmd = WindowAnalyzer.from_path(str(p_cmd))
            self.assertEqual(wa_cmd.arch, "x86_16")
            self.assertEqual(wa_cmd._va_to_offset(0), 0x80)
            cmd_dump = "\n".join(wa_cmd.dump(0x16, window=64))
            self.assertIn("[FUNC_START]", cmd_dump)
            self.assertIn(0x20, wa_cmd.find_func_starts(0x16, window=64))

            # adxnsxal.286
            ctx_nsx = BinaryContext.build(str(p_nsx))
            self.assertEqual(ctx_nsx.arch, "x86_16")
            self.assertGreater(len(ctx_nsx.func_starts), 50)
            self.assertGreater(len(ctx_nsx.call_edges), 20)

            wa_nsx = WindowAnalyzer.from_path(str(p_nsx))
            self.assertEqual(wa_nsx.arch, "x86_16")
            self.assertGreater(wa_nsx._va_to_offset(0), 0x80)
            call_func_va = ctx_nsx.call_edges[0][0]
            nsx_dump = "\n".join(wa_nsx.dump(call_func_va, window=256))
            self.assertIn("[FUNC_START]", nsx_dump)
            self.assertGreater(len(wa_nsx.calls_in_window(call_func_va, window=256)), 0)

            # adxhsinl.386 (PE32 x86_32)
            ctx_386 = BinaryContext.build(str(p_386))
            self.assertEqual(ctx_386.arch, "x86_32")
            self.assertEqual(ctx_386.base_va, 0x400000)
            self.assertEqual(len(ctx_386.plt), 115)
            self.assertGreater(len(ctx_386.func_starts), 0)
            self.assertGreater(len(ctx_386.call_edges), 0)
            self.assertGreater(len(ctx_386._str_xref_idx), 0)
            fva_386 = next(iter(ctx_386._func_str_idx))
            self.assertGreater(len(ctx_386.strings_in_func(fva_386)), 0)
