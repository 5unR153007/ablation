"""Regression tests for pure-stdlib aria2 (.aria2) control-file parser."""
from __future__ import annotations

import struct
import sys
from pathlib import Path

import pytest

sys.path.insert(0, "/home/cowboy/research/ablation")

from ablation.parsers.aria2_control import Aria2ControlError, parse_aria2_bytes, parse_aria2_file

CERN_TRENZ_ARIA2 = Path(
    "/media/cowboy/research/CERN/Boutique/02-firmware/fw/emp/emp_testprojtrenz_2.0.1.tar.gz.aria2"
)


def test_synthetic_aria2_control_bitfield() -> None:
    # 10 pieces of 1 MiB, first 6 set (0b11111100, 0b00000000)
    bf = bytes([0xFC, 0x00])
    blob = struct.pack(">HII", 1, 0, 0) + struct.pack(">IQQI", 1048576, 10 * 1048576, 0, len(bf)) + bf
    res = parse_aria2_bytes(blob)
    assert res["total_pieces"] == 10
    assert res["downloaded_pieces"] == 6
    assert res["completion_pct"] == 60.0
    assert res["first_missing_piece"] == 6
    assert res["contiguous_valid_bytes"] == 6 * 1048576
    assert res["missing_ranges"] == [(6, 9)]


def test_invalid_aria2_raises() -> None:
    with pytest.raises(Aria2ControlError):
        parse_aria2_bytes(b"\x00" * 10)


@pytest.mark.skipif(not CERN_TRENZ_ARIA2.exists(), reason="CERN Trenz .aria2 not mounted")
def test_real_cern_trenz_aria2_control() -> None:
    res = parse_aria2_file(CERN_TRENZ_ARIA2)
    assert res["version"] == 1
    assert res["total_pieces"] == 5852
    assert res["downloaded_pieces"] == 3753
    assert res["first_missing_piece"] == 3753
    assert res["complete"] is False
