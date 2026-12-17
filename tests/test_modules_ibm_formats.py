"""Tests for upgraded modules/ wrappers and pure-stdlib BFFDecompressor."""
from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

import pytest

from modules.bff_decompressor import BFFDecompressor, BFFCompressedError, detect
from modules.rom_format_analyzer import RomFormatAnalyzer
from modules.tandem_pak_analyzer import TandemPakAnalyzer
from modules.xar_pkg_analyzer import XarPkgAnalyzer
from modules.zos_omf_linker import ZosOmfLinkerAnalyzer

IBM_RE = Path("/media/cowboy/research/IBM-RE")


def test_bff_decompressor_rejects_non_bff(tmp_path: Path) -> None:
    bad = tmp_path / "not_a_bff.bin"
    bad.write_bytes(b"NOT_BFF_HEADER_BYTES")
    assert detect(bad.read_bytes()) == "not-bff"
    with pytest.raises(ValueError):
        BFFDecompressor.open(bad)


def test_bff_decompressor_detects_lzw_header(tmp_path: Path) -> None:
    # Minimal valid Unix compress(1) 0x1f 0x9d header with invalid inner BFF payload
    sample = b"\x1f\x9d\x90" + b"\x41"
    assert detect(sample) == "lzw"
    f = tmp_path / "sample.bff.Z"
    f.write_bytes(sample)
    with pytest.raises(BFFCompressedError):
        BFFDecompressor.open(f)


def test_bff_decompressor_real_vios_huffman() -> None:
    bff = IBM_RE / "VIOS/sp01/U828079.bff"
    if not bff.is_file():
        pytest.skip("IBM-RE corpus not present")
    assert detect(bff.read_bytes()) == "huffman"
    entries = BFFDecompressor.from_context(SimpleNamespace(path=str(bff))).entries()
    files = [e for e in entries if e.is_reg]
    assert len(files) == 67
    lpp = next(e for e in files if e.rel_path == "lpp_name")
    assert b"bos.net.nfs.client" in lpp.data


def test_modules_session93_wrappers_real_corpus() -> None:
    pak = IBM_RE / "MQSeries-RarePlatforms/cpqnsk51/IC44753"
    rom = IBM_RE / "collections/dhe/network/workspace/tips/multi.rom"
    pkg = IBM_RE / "IBMi-iAccess-macOS/ibm-iaccess-1.1.0.29.pkg"
    ptf = IBM_RE / "z390-PTFs/uq33628"
    if not all(p.is_file() for p in (pak, rom, pkg, ptf)):
        pytest.skip("IBM-RE corpus not present")

    pak_sum = TandemPakAnalyzer.from_path(pak).summary()
    assert pak_sum["member_count"] == 6

    rom_sum = RomFormatAnalyzer.from_path(rom).inspect()
    assert rom_sum["image_count"] == 1
    assert rom_sum["images"][0]["checksum_valid"] is True

    xar_sum = XarPkgAnalyzer.from_path(pkg).summary()
    assert xar_sum["toc_checksum_verified"] is True
    assert xar_sum["member_count"] == 45

    zos_sum = ZosOmfLinkerAnalyzer.from_path(ptf).summary()
    assert zos_sum["summary"]["csect_count"] == 15
    assert zos_sum["summary"]["relocations_by_status"]["resolved_local"] == 1077
