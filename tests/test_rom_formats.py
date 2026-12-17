"""Tests for Gap 2: PCI/PnP Option ROMs and real-mode x86-16 reset-vector ROMs."""
from __future__ import annotations

import json
import struct
import subprocess
import sys
from pathlib import Path

import pytest

from ablation.rom import (
    RomFormatError,
    is_option_rom,
    is_x86_reset_vector_rom,
    parse_option_rom,
    parse_x86_rom,
    read_option_rom,
    read_x86_rom,
)

IBM_RE_MULTI_ROM = Path("/media/cowboy/research/IBM-RE/collections/dhe/network/workspace/tips/multi.rom")
IBM_RE_7526_DIR = Path("/media/cowboy/research/IBM-RE/collections/dhe/dcconnect/hardware/7526")
IBM_RE_7527_DIR = Path("/media/cowboy/research/IBM-RE/collections/dhe/dcconnect/hardware/7527")


def _build_synthetic_option_rom() -> bytes:
    buf = bytearray(512)
    buf[0:2] = b"\x55\xaa"
    buf[2] = 1  # 1 * 512 B
    buf[3:5] = b"\xeb\x3b"  # jmp short +0x3b -> 0x40
    struct.pack_into("<H", buf, 0x18, 0x20)  # PCIR at 0x20
    struct.pack_into("<H", buf, 0x1A, 0x40)  # $PnP at 0x40
    struct.pack_into("<4sHHHHHBBBHBBB", buf, 0x20, b"PCIR", 0x10B6, 0x0002, 0, 24, 0, 0x01, 0x02, 0x80, 1, 1, 0, 0x80)
    # $PnP (32 bytes = 2 paragraphs at 0x40)
    buf[0x70:0x77] = b"AcmeCo\x00"
    buf[0x78:0x81] = b"RingCard\x00"
    struct.pack_into("<4sBBHBB4sHH", buf, 0x40, b"$PnP", 1, 2, 0, 0, 0, b"\x01\x02\x03\x04", 0x70, 0x78)
    pnp_sum = (-sum(buf[0x40:0x60])) & 0xFF
    buf[0x40 + 9] = pnp_sum
    buf[511] = (-sum(buf[:511])) & 0xFF
    return bytes(buf) + b"TAIL"


def _build_synthetic_x86_rom() -> bytes:
    buf = bytearray(b"\xff" * 65536)
    banner = b"7526 B3.99 COPYRIGHT IBM CORP. V25 TEST\x00"
    buf[0 : len(banner)] = banner
    # Reset vector at 0xFFF0: jmp far 0xF000:0x0100 (phys 0xF0100 -> file off 0x100)
    buf[0xFFF0 : 0xFFF5] = struct.pack("<BHH", 0xEA, 0x0100, 0xF000)
    buf[0x100:0x104] = b"\xfa\x31\xc0\xf4"  # cli; xor ax, ax; hlt
    return bytes(buf)


def test_synthetic_option_and_x86_roms() -> None:
    orom = _build_synthetic_option_rom()
    assert is_option_rom(orom)
    bundle = parse_option_rom(orom, source="syn.rom")
    assert len(bundle.images) == 1
    img = bundle.images[0]
    assert img.checksum_valid is True
    assert img.init_jump_target == 0x40
    assert img.pcir is not None and img.pcir.vendor_id == 0x10B6 and img.pcir.is_last_image is True
    assert img.pnp is not None and img.pnp.checksum_valid is True
    assert img.pnp.manufacturer == "AcmeCo" and img.pnp.product == "RingCard"
    assert bundle.trailing_bytes == 4

    xrom = _build_synthetic_x86_rom()
    assert is_x86_reset_vector_rom(xrom)
    parsed = parse_x86_rom(xrom, source="syn_v25.bin")
    assert parsed.rom_base_phys == 0xF0000
    assert parsed.reset_vector.kind == "jmp_far"
    assert parsed.reset_vector.target_phys_addr == 0xF0100
    assert parsed.reset_vector.target_file_offset == 0x100
    assert "NEC V25 (8086/80186)" in parsed.cpu_hints
    assert len(parsed.reset_target_disasm) >= 1

    with pytest.raises(RomFormatError):
        parse_option_rom(b"bad")
    with pytest.raises(RomFormatError):
        parse_x86_rom(b"bad")


def test_real_corpus_roms_if_present() -> None:
    if not (IBM_RE_MULTI_ROM.is_file() and IBM_RE_7526_DIR.is_dir() and IBM_RE_7527_DIR.is_dir()):
        pytest.skip("IBM-RE hardware ROM corpus not present")
    b = read_option_rom(IBM_RE_MULTI_ROM)
    assert len(b.images) == 1
    assert b.images[0].checksum_valid is True
    assert b.images[0].pcir is not None and b.images[0].pcir.vendor_id == 0x10B6
    assert b.images[0].pnp is not None and b.images[0].pnp.manufacturer == "Madge Networks"
    assert b.trailing_bytes == 44979

    r7526 = read_x86_rom(IBM_RE_7526_DIR / "7526b323.bin")
    assert r7526.reset_vector.target_cs == 0xE000 and r7526.reset_vector.target_ip == 0x0032
    assert r7526.reset_vector.target_file_offset == 0x32

    r7527 = read_x86_rom(IBM_RE_7527_DIR / "7527v122.bin")
    assert r7527.reset_vector.target_cs == 0xE000 and r7527.reset_vector.target_ip == 0x0062
    assert r7527.reset_vector.target_file_offset == 0x62

    proc = subprocess.run(
        [sys.executable, "-m", "ablation.rom", "option-info", str(IBM_RE_MULTI_ROM)],
        check=True,
        capture_output=True,
        text=True,
    )
    assert proc.stderr == ""
    assert json.loads(proc.stdout)["images"][0]["checksum_valid"] is True
