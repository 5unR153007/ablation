"""Regression tests for pure-stdlib CERN ROOT TFile (.root) parser."""
from __future__ import annotations

import struct
import sys
import zlib
from pathlib import Path

import pytest

sys.path.insert(0, "/home/cowboy/research/ablation")

from ablation.parsers.cern_root import CernRootError, parse_root_bytes, parse_root_file

CERN_ROOT_SAMPLE = Path(
    "/media/cowboy/research/CERN/Boutique/08-data-and-captures/data/"
    "SLHC-23-24-dev14_BarrelHistos_p200-100ev.root"
)


def _tstr(s: str) -> bytes:
    b = s.encode("latin-1")
    return bytes([len(b)]) + b


def test_synthetic_root_tfile_with_zl_compression() -> None:
    raw_obj = b"HISTOGRAM_PAYLOAD_1234567890" * 4
    z = zlib.compress(raw_obj)
    csz, usz = len(z), len(raw_obj)
    zl_block = (
        b"ZL\x08"
        + bytes([csz & 0xFF, (csz >> 8) & 0xFF, (csz >> 16) & 0xFF])
        + bytes([usz & 0xFF, (usz >> 8) & 0xFF, (usz >> 16) & 0xFF])
        + z
    )
    key_meta = _tstr("TH1F") + _tstr("h_pt") + _tstr("Track pT")
    keylen = 18 + 8 + len(key_meta)
    nbytes = keylen + len(zl_block)
    tkey = (
        struct.pack(">ihIIHHII", nbytes, 4, usz, 0, keylen, 1, 100, 100)
        + key_meta
        + zl_block
    )
    fbegin = 100
    fend = fbegin + len(tkey)
    hdr = bytearray(fbegin)
    hdr[:4] = b"root"
    struct.pack_into(">IIIIIII", hdr, 4, 53412, fbegin, fend, fend, 0, 0, 0)
    struct.pack_into(">BI", hdr, 32, 4, 1)
    blob = bytes(hdr) + tkey

    res = parse_root_bytes(blob)
    assert res["version_str"] == "5.34/12"
    assert res["key_count"] == 1
    assert res["zlib_verified_ok"] == 1
    assert res["zlib_verified_fail"] == 0
    assert res["keys"][0]["class_name"] == "TH1F"
    assert res["keys"][0]["name"] == "h_pt"


def test_invalid_root_raises() -> None:
    with pytest.raises(CernRootError):
        parse_root_bytes(b"NOTROOT" * 16)


@pytest.mark.skipif(not CERN_ROOT_SAMPLE.exists(), reason="CERN .root sample not mounted")
def test_real_cern_slhc_barrel_histos_root() -> None:
    res = parse_root_file(CERN_ROOT_SAMPLE)
    assert res["version_str"] == "5.34/12"
    assert res["key_count"] >= 5
    assert res["zlib_verified_fail"] == 0
    assert res["zlib_verified_ok"] >= 1
