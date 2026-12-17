"""Tests for pure-stdlib IBM Z Secure Execution (IBMSecEx) header parser."""
from __future__ import annotations

import json
import struct
import subprocess
import sys
from pathlib import Path

import pytest

from ablation.ibm_zos.errors import IbmZosError
from ablation.ibm_zos.secex import (
    IBMSECEX_MAGIC,
    is_secex_header,
    parse_secex_header,
    read_secex_header,
    verify_p521_point,
)

# Standard NIST P-521 base point G (FIPS 186-4)
_P521_GX = (
    0x00C6858E06B70404E9CD9E3ECB662395B4429C648139053FB521F828AF606B4D3DBAA14B5E77EFE75928FE1DC127A2FFA8DE3348B3C1856A429BF97E7E31C2E5BD66
)
_P521_GY = (
    0x011839296A789A3BC0045C8A5FB42C7D1BD998F54449579B446817AFBD17273E662C97EE72995EF42640C550B9013FAD0761353C7086A272C24088BE94769FD16650
)

IBM_RE_HP = Path("/media/cowboy/research/IBM-RE/collections/firmware/hyper-protect")


def _build_synthetic_secex(x: int = _P521_GX, y: int = _P521_GY, nks: int = 2, sea: int = 128) -> bytes:
    total = 64 + 160 + 192 + nks * 80 + sea + 16
    buf = bytearray(total)
    buf[0:8] = IBMSECEX_MAGIC
    struct.pack_into(">II", buf, 8, 0x00000100, total)
    buf[16:28] = bytes(range(12))
    struct.pack_into(">QQQQ", buf, 32, nks, sea, 0x1000, 0xE1)
    buf[0x40:0x90] = x.to_bytes(80, "big")
    buf[0x90:0xE0] = y.to_bytes(80, "big")
    buf[0x0E0:0x120] = b"\x11" * 64
    buf[0x120:0x160] = b"\x22" * 64
    buf[0x160:0x1A0] = b"\x33" * 64
    for i in range(nks):
        off = 0x1A0 + i * 80
        buf[off : off + 32] = bytes([0xA0 + i]) * 32
    return bytes(buf)


def test_p521_base_point_and_synthetic_secex() -> None:
    assert verify_p521_point(_P521_GX, _P521_GY) is True
    assert verify_p521_point(_P521_GX, _P521_GY ^ 1) is False

    raw = _build_synthetic_secex()
    assert is_secex_header(raw)
    hdr = parse_secex_header(raw, source="synthetic.bin")
    assert hdr.header_size == 720
    assert hdr.version_str == "1.0"
    assert hdr.key_slot_count == 2
    assert hdr.encrypted_area_size == 128
    assert hdr.encrypted_page_count == 0x1000
    assert hdr.encrypted_payload_bytes == 0x1000 * 4096
    assert hdr.cust_pub_key_on_p521 is True
    assert len(hdr.key_slots) == 2

    bad_y = _build_synthetic_secex(y=_P521_GY ^ 1)
    assert parse_secex_header(bad_y).cust_pub_key_on_p521 is False

    with pytest.raises(IbmZosError, match="truncated"):
        parse_secex_header(raw[:-1])
    with pytest.raises(IbmZosError, match="invalid IBMSecEx magic"):
        parse_secex_header(b"NOTSECEX" + raw[8:])


def test_real_corpus_hyper_protect_secex_if_present() -> None:
    hpse = IBM_RE_HP / "hpse-pipeline-prod-vm-25.3.1-se-header.bin"
    hpcr = IBM_RE_HP / "ibm-hyper-protect-container-runtime-25.1.0-se-header.bin"
    if not (hpse.is_file() and hpcr.is_file()):
        pytest.skip("IBM-RE hyper-protect corpus not present")
    h1 = read_secex_header(hpse)
    h2 = read_secex_header(hpcr)
    assert h1.header_size == 720 and h2.header_size == 720
    assert h1.cust_pub_key_on_p521 is True
    assert h2.cust_pub_key_on_p521 is True
    # Both 2025 headers share the same two host-key PHKHs in swapped slot order
    assert {s.phkh_sha256 for s in h1.key_slots} == {s.phkh_sha256 for s in h2.key_slots}

    proc = subprocess.run(
        [sys.executable, "-m", "ablation.ibm_zos", "secex-info", str(hpse)],
        check=True,
        capture_output=True,
        text=True,
    )
    assert proc.stderr == ""
    data = json.loads(proc.stdout)
    assert data["customer_public_key"]["on_curve_verified"] is True
    assert data["encrypted_page_count"] == 0x1C58
