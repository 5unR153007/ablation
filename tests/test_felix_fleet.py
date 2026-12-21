"""Regression tests for zero-unpack CERN FELIX FPGA release fleet analyzer."""
from __future__ import annotations

import io
import struct
import sys
import tarfile
from pathlib import Path

import pytest

sys.path.insert(0, "/home/cowboy/research/ablation")

from ablation.analyzers.felix_fleet import (
    inspect_felix_tarball,
    parse_bit_header_fast,
    parse_felix_filename,
    parse_generics_timing,
)

CERN_FELIX_SAMPLE = Path(
    "/media/cowboy/research/CERN/Boutique/02-firmware/fw/felix/"
    "FLX712_STRIPS_12CH_TTCCLK_GIT_mwarren-release-5.3_l0a_mask_reversed_rm-5.3_766_260826_1637.tar.gz"
)


def _synth_bit(design: str, part: str, idcode: int) -> bytes:
    buf = bytearray()
    h1 = b"\x0f\xf0\x0f\xf0\x0f\xf0\x0f\xf0\x00"
    buf += struct.pack(">H", len(h1)) + h1 + b"\x00\x01"
    for k, v in (("a", design), ("b", part), ("c", "2026/08/26"), ("d", "16:37:00")):
        vb = v.encode("ascii") + b"\x00"
        buf += k.encode("ascii") + struct.pack(">H", len(vb)) + vb
    payload = b"\xff" * 32 + b"\xaa\x99\x55\x66" + b"\x20\x00\x00\x00" + b"\x30\x01\x80\x01" + struct.pack(">I", idcode)
    buf += b"e" + struct.pack(">I", len(payload)) + payload
    return bytes(buf)


def test_parse_felix_filename_and_bit_header() -> None:
    meta = parse_felix_filename("FLX712_STRIPS_12CH_TTCCLK_GIT_mwarren-release-5.3_l0a_mask_reversed_rm-5.3_766_260826_1637.tar.gz")
    assert meta["board"] == "FLX712"
    assert meta["detector"] == "STRIPS"
    assert meta["channels"] == "12CH"
    assert meta["regmap"] == "5.3"
    assert meta["build_int"] == 766

    hdr = parse_bit_header_fast(_synth_bit("felix_top;COMPRESS=TRUE", "xcku115-flvf1924-2-e", 0x03919093))
    assert hdr["valid"] is True
    assert hdr["part"] == "xcku115-flvf1924-2-e"
    assert hdr["idcode"] == "0x03919093"


def test_parse_generics_timing_and_tarball(tmp_path: Path) -> None:
    gt = (
        "There were uncommitted changes in the GIT repository while starting this build\n"
        "GIT_HASH: 160'h6579477bc9d33f4536e2b8ec44ef744f8231cefa\n"
        "CARD_TYPE: 712\n"
        "ENABLE_XVC: false\n"
        "Timing met: 1\n"
        "WNS: 0.023\n"
    )
    parsed = parse_generics_timing(gt)
    assert parsed["timing_met"] is True
    assert parsed["wns_ns"] == pytest.approx(0.023)
    assert parsed["git_hash"] == "6579477bc9d33f4536e2b8ec44ef744f8231cefa"
    assert parsed["generics"]["ENABLE_XVC"] == "false"

    tp = tmp_path / "FLX712_STRIPS_12CH_TTCCLK_GIT_test_rm-5.4_99_260826_1200.tar.gz"
    with tarfile.open(tp, "w:gz") as tf:
        b = _synth_bit("felix_top", "xcku115-flvf1924-2-e", 0x03919093)
        ti = tarfile.TarInfo("test.bit")
        ti.size = len(b)
        tf.addfile(ti, io.BytesIO(b))
        gb = gt.encode("utf-8")
        ti2 = tarfile.TarInfo("test_generics_timing.txt")
        ti2.size = len(gb)
        tf.addfile(ti2, io.BytesIO(gb))
    res = inspect_felix_tarball(tp)
    assert res["bit_header"]["part"] == "xcku115-flvf1924-2-e"
    assert res["timing"]["wns_ns"] == pytest.approx(0.023)


@pytest.mark.skipif(not CERN_FELIX_SAMPLE.exists(), reason="CERN FELIX sample not mounted")
def test_real_cern_flx712_766_tarball() -> None:
    res = inspect_felix_tarball(CERN_FELIX_SAMPLE)
    assert res["bit_header"]["valid"] is True
    assert "xcku115" in res["bit_header"]["part"]
    assert res["timing"]["timing_met"] is True
    assert res["timing"]["wns_ns"] == pytest.approx(0.023)
    assert res["git_diff"]["files_touched"] >= 1
