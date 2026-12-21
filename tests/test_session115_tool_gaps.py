"""Regression tests for Session 115 (ablation v3.3.0) closures of Session 114 tool gaps.

Covers:
  - S114-GAP-1: ELF ET_REL kernel module / object-file .rel.text call-graph resolution
  - S114-GAP-2: i386 PIC ET_DYN .plt `ff a3 [ebx+disp32]` stubs in WindowAnalyzer
  - S114-GAP-3A: Pure-stdlib IBM z/OS AMATERSE / TRSMAIN (.TRS PACK/SPACK/NATIVE) decoder
  - S114-GAP-3B: Pure-stdlib IBM SMP/E GIMDTS F80 binary payload decoder
  - S114-GAP-4: BinaryContext ELF .data string parity with WindowAnalyzer
"""
from __future__ import annotations

import io
import json
import struct
import zipfile
from pathlib import Path

import pytest

from ablation import __version__
from ablation.analyzers.binary_context import BinaryContext
from ablation.analyzers.window_analyzer import WindowAnalyzer
from ablation.ibm_zos.cli import main as zos_cli_main
from ablation.ibm_zos.errors import FormatError
from ablation.ibm_zos.smpe import (
    GIMDTS_MAGIC,
    decode_gimdts,
    extract_smpe,
    is_gimdts_stream,
    read_smpe,
)
from ablation.ibm_zos.terse import (
    decompress_terse,
    extract_terse,
    inspect_terse,
    is_terse_stream,
    parse_terse_header,
)

S114_STG = Path(
    "/media/cowboy/research/IBM-RE/analysis/session114/"
    "20261221T004500Z-db2hpu-doors-dcv-commserver-encina-cm/staged"
)
IBM_CM = Path("/media/cowboy/research/IBM-RE/ContentManager")


def _pack_codes_12(codes: list[int]) -> bytes:
    out = bytearray()
    i = 0
    while i < len(codes):
        c0 = codes[i] & 0xFFF
        if i + 1 < len(codes):
            c1 = codes[i + 1] & 0xFFF
            out.append((c0 >> 4) & 0xFF)
            out.append(((c0 & 0x0F) << 4) | ((c1 >> 8) & 0x0F))
            out.append(c1 & 0xFF)
            i += 2
        else:
            out.append((c0 >> 4) & 0xFF)
            out.append((c0 & 0x0F) << 4)
            i += 1
    return bytes(out)


def _build_synthetic_gimdts(records: list[bytes], *, recfm: str = "V") -> bytes:
    """Build a spec-compliant IBM GIMDTS F80 byte stream including 78B boundary pad."""
    c0 = GIMDTS_MAGIC + b"\xe3" + b"\x40" * (80 - len(GIMDTS_MAGIC) - 1)  # "$$\\x00GIMDTS  FORMAT"
    raw_recs = []
    max_rec = 0
    for rec in records:
        if recfm.startswith("V"):
            rdw_rec = struct.pack(">HH", len(rec) + 4, 0) + rec
        else:
            rdw_rec = rec
        raw_recs.append(rdw_rec)
        max_rec = max(max_rec, len(rdw_rec))
    total_rdw = sum(len(r) for r in raw_recs)
    recfm_ebcdic = recfm.ljust(3)[:3].encode("cp037")
    c1 = b"\x5b\x5b\x01" + recfm_ebcdic + struct.pack(">III", max_rec, max_rec + 4, total_rdw)
    c1 = c1.ljust(80, b"\x40")

    stream = bytearray()
    for r in raw_recs:
        if len(stream) % 78 == 77:
            stream.append(0x00)
        stream.extend(struct.pack(">H", len(r)))
        stream.extend(r)
    if len(stream) % 78 != 0:
        stream.extend(b"\x00" * (78 - (len(stream) % 78)))

    cards = bytearray(c0 + c1)
    for off in range(0, len(stream), 78):
        cards.extend(b"\x40\x40")
        cards.extend(stream[off : off + 78])
    return bytes(cards)


# ---------------------------------------------------------------------------
# Unit tests (always run, zero external binary fixtures required)
# ---------------------------------------------------------------------------


def test_version_is_at_least_3_3_0():
    parts = tuple(int(x) for x in __version__.split(".")[:3])
    assert parts >= (3, 3, 0)


def test_terse_header_validation_and_fail_closed():
    # Valid PACK_PDS header (like PACKRM41.TRS)
    h = parse_terse_header(bytes.fromhex("070004000c00180000000000"))
    assert h.mode == "PACK_PDS"
    assert h.is_pds is True
    assert h.is_spack is False
    assert h.record_length == 1024
    assert h.block_size == 6144
    assert h.recfm_hint == "FB"

    # Valid NATIVE header
    hn = parse_terse_header(b"\x01\x89\x69\xa5\x00\x50")
    assert hn.mode == "NATIVE"
    assert hn.is_native is True
    assert hn.record_length == 80
    assert hn.header_size == 6

    # Fail-closed invalid headers
    for bad in (
        b"\x01\x00\x00",
        b"\x01\x00\x00\x00\x00\x50",
        b"\xFF" + b"\x00" * 11,
        b"\x02\x02\x00\x50\x00\x00\x00\x00\x00\x00\x00\x00",  # bad variable_flag
        b"\x02\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00",  # zero lrecl
        b"\x02\x00\x00\x50\x00\x00\x00\x00\x00\x00\x00\x60",  # ambiguous lrecl
        b"\x02\x00\x00\x50\x01\x00\x00\x00\x00\x00\x00\x00",  # non-MVS with flags!=0
    ):
        assert is_terse_stream(bad) is False
        with pytest.raises(FormatError):
            parse_terse_header(bad)


def test_terse_synthetic_pack_spack_and_native_decode():
    # PACK sequential (0x02): literal codes for b"ABCD" (codes 66,67,68,69) + EOF(0)
    hdr_pack = struct.pack(">BBHBBHI", 0x02, 0x00, 4, 0x04, 0, 4, 0)
    body_pack = _pack_codes_12([ord("A") + 1, ord("B") + 1, ord("C") + 1, ord("D") + 1, 0])
    h1, out1, trunc1 = decompress_terse(hdr_pack + body_pack)
    assert h1.mode == "PACK_SEQ"
    assert out1 == b"ABCD"
    assert trunc1 is False

    # SPACK sequential (0x05): emits "AB" + node 258 ("AB") -> "ABAB" + EOF(0)
    # In SPACK: H='A'(66), G='B'(67) -> adds node 258=(66,67), next G=258 -> emits "AB"
    hdr_spack = struct.pack(">BBHBBHI", 0x05, 0x00, 4, 0x04, 0, 4, 0)
    body_spack = _pack_codes_12([ord("A") + 1, ord("B") + 1, 258, 0])
    h2, out2, trunc2 = decompress_terse(hdr_spack + body_spack)
    assert h2.mode == "SPACK_SEQ"
    assert h2.is_spack is True
    assert out2 == b"ABAB"
    assert trunc2 is False

    # Variable-record SPACK with RECORDMARK (257) + RDW framing
    hdr_vb = struct.pack(">BBHBBHI", 0x05, 0x01, 16, 0x04, 0, 32, 0)
    body_vb = _pack_codes_12([ord("X") + 1, ord("Y") + 1, 257, ord("Z") + 1, 257, 0])
    h3, out3, _ = decompress_terse(hdr_vb + body_vb, include_rdw=True)
    assert h3.variable_records is True
    assert out3 == b"\x00\x06\x00\x00XY\x00\x05\x00\x00Z"

    # Native binary mode (0x01)
    hdr_nat = b"\x01\x89\x69\xa5\x00\x03"
    body_nat = _pack_codes_12([1, 2, 3, 0])
    h4, out4, _ = decompress_terse(hdr_nat + body_nat)
    assert h4.is_native is True
    assert out4 == b"\x00\x01\x02"

    # Fail-closed SPACK self-referencing node (code 258 emitted before it exists -> invalid)
    bad_spack = hdr_spack + _pack_codes_12([ord("A") + 1, 258, 0])
    with pytest.raises(FormatError):
        decompress_terse(bad_spack)


def test_gimdts_synthetic_boundary_pad_and_fail_closed():
    # Craft lengths so the 3rd record starts at stream offset 77 (pos % 78 == 77)
    # r0: 2 + (4+65) = 71; r1: 2 + (4+0) = 6 -> 71 + 6 = 77! Next length prefix must pad 1 byte!
    r0 = b"A" * 65
    r1 = b""
    r2 = b"BOUNDARY_OK_12345"
    raw_gimdts = _build_synthetic_gimdts([r0, r1, r2], recfm="V")
    assert is_gimdts_stream(raw_gimdts) is True
    decoded = decode_gimdts(raw_gimdts)
    assert decoded.exact_length_match is True
    assert decoded.record_count == 3
    assert decoded.data == r0 + r1 + r2

    assert is_gimdts_stream(b"not gimdts") is False
    with pytest.raises(FormatError):
        decode_gimdts(b"\x00" * 160)


def test_window_analyzer_i386_pic_and_nonpic_plt_synthetic():
    """Verify WindowAnalyzer._build_plt_x86_32 handles ff 25, ff a3, and endbr32."""
    wa = WindowAnalyzer.__new__(WindowAnalyzer)
    wa.arch = "x86_32"
    wa.plt = {}

    class _FakeSec:
        def __init__(self, va: int, content: bytes):
            self.virtual_address = va
            self.content = content

    class _FakeBin:
        def __init__(self, secs):
            self._secs = secs

        def get(self, _tag):
            return None

        def get_section(self, name):
            return self._secs.get(name)

    got_base = 0xD484C
    got_to_sym = {
        got_base + 0x0C: "pic_sym_a",
        got_base + 0x10: "pic_cet_sym_b",
        0x0804A010: "nonpic_sym_c",
    }
    plt0 = b"\x00" * 16
    stub1 = b"\xff\xa3" + struct.pack("<i", 0x0C) + b"\x90" * 10
    stub2 = b"\xf3\x0f\x1e\xfb\xff\xa3" + struct.pack("<i", 0x10) + b"\x90" * 6
    stub3 = b"\xff\x25" + struct.pack("<I", 0x0804A010) + b"\x90" * 10
    fake = _FakeBin({
        ".got": _FakeSec(got_base, b"\x00" * 64),
        ".plt": _FakeSec(0x2C470, plt0 + stub1 + stub2 + stub3),
    })
    wa._build_plt_x86_32(fake, got_to_sym)
    assert wa.plt == {
        0x2C480: "pic_sym_a",
        0x2C490: "pic_cet_sym_b",
        0x2C4A0: "nonpic_sym_c",
    }


# ---------------------------------------------------------------------------
# Real archival IBM integration tests (skipped cleanly if /media drive absent)
# ---------------------------------------------------------------------------


@pytest.mark.skipif(not (S114_STG / "trackC/cs_i386_Driver.o").exists(), reason="IBM-RE staged binary absent")
def test_s114_gap1_et_rel_kernel_module_call_graph():
    p = S114_STG / "trackC/cs_i386_Driver.o"
    ctx = BinaryContext.build(str(p))
    wa = WindowAnalyzer.from_path(str(p))
    assert ctx.arch == "x86_32"
    assert len(ctx.func_starts) == 3425
    assert len(ctx.call_edges) >= 28961
    named = sum(1 for _, _, lbl in ctx.call_edges if lbl)
    assert named == len(ctx.call_edges)
    assert len(ctx.plt) == 48
    assert "snalinux_write_lock" in ctx.plt.values()
    assert "lis_qprocson" in ctx.plt.values()
    assert len(ctx.strings) == len(wa.strings) == 6639


@pytest.mark.skipif(not (S114_STG / "trackB/doors_linux_libcrypto.so").exists(), reason="IBM-RE staged binary absent")
def test_s114_gap2_i386_pic_plt_parity():
    p = S114_STG / "trackB/doors_linux_libcrypto.so"
    ctx = BinaryContext.build(str(p))
    wa = WindowAnalyzer.from_path(str(p))
    assert len(ctx.plt) == 78
    assert len(wa.plt) == 78
    assert set(ctx.plt.keys()) == set(wa.plt.keys())
    assert len(ctx.strings) == len(wa.strings) == 3288


@pytest.mark.skipif(not (IBM_CM / "PACKRM41.TRS").exists(), reason="IBM-RE PACKRM41.TRS absent")
def test_s114_gap3a_amaterse_packrm41_and_cli(tmp_path: Path, capsys):
    trs = IBM_CM / "PACKRM41.TRS"
    res = inspect_terse(trs, preview_bytes=65536)
    assert res.header.mode == "PACK_PDS"
    assert res.header.record_length == 1024
    assert res.header.block_size == 6144
    assert res.preview_decompressed_bytes == 65536
    assert res.preview_truncated is True
    assert any("4.10" in s for s in res.ebcdic_strings_sample)

    out_bin = tmp_path / "packrm41_preview.bin"
    meta = extract_terse(trs, out_bin, overwrite=True, max_output_bytes=32768)
    assert meta["decompressed_bytes"] == 32768
    assert out_bin.stat().st_size == 32768

    rc = zos_cli_main(["terse-info", "--preview-bytes", "8192", str(trs)])
    assert rc == 0
    cli_out = json.loads(capsys.readouterr().out)
    assert cli_out["header"]["mode"] == "PACK_PDS"
    assert cli_out["preview_decompressed_bytes"] == 8192


@pytest.mark.skipif(not (IBM_CM / "H28F832.AK06101").exists(), reason="IBM-RE H28F832.AK06101 absent")
def test_s114_gap3b_smpe_gimdts_h28f832(tmp_path: Path):
    pkg = read_smpe(IBM_CM / "H28F832.AK06101")
    assert len(pkg.sysmods) == 1
    sm = pkg.sysmods[0]
    assert sm.sysmod_id == "AK06101"
    assert sm.fmid == "H28F832"
    gimdts_els = [e for e in sm.elements if e.gimdts is not None]
    assert len(gimdts_els) == 43
    assert all(e.gimdts.exact_length_match for e in gimdts_els)
    jars = [e for e in gimdts_els if e.gimdts.magic_kind == "zip_jar"]
    assert len(jars) == 15
    for e in jars:
        with zipfile.ZipFile(io.BytesIO(e.gimdts.data)) as zf:
            assert zf.testzip() is None
    tars = [e for e in gimdts_els if e.gimdts.magic_kind == "ustar_tar"]
    assert len(tars) == 1 and tars[0].name == "ICMSMPL"

    # Extract with --decode-gimdts into tmp_path
    out_dir = extract_smpe(pkg, tmp_path / "smpe_out", overwrite=True, decode_gimdts_payloads=True)
    assert len(list((out_dir / "AK06101").glob("*.jar"))) == 15
    assert len(list((out_dir / "AK06101").glob("*.tar"))) == 1


@pytest.mark.skipif(not (S114_STG / "trackD/encina_sol_enconsole").exists(), reason="IBM-RE staged binary absent")
def test_s114_gap4_binary_context_elf_data_string_parity():
    p = S114_STG / "trackD/encina_sol_enconsole"
    ctx = BinaryContext.build(str(p))
    wa = WindowAnalyzer.from_path(str(p))
    assert len(ctx.strings) == 13866
    assert len(ctx.strings) == len(wa.strings)
    assert any("Transarc Encina: enconsole" in s for s in ctx.strings.values())
