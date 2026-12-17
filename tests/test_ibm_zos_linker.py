"""Tests for Gap 4: IBM z/OS multi-CSECT S/390 OMF static link-editor."""
from __future__ import annotations

import json
import struct
import subprocess
import sys
from pathlib import Path

import pytest

from ablation.ibm_zos.linker import link_object_decks, link_object_modules
from ablation.ibm_zos.objdeck import TAG_END, TAG_ESD, TAG_RLD, TAG_TXT
from ablation.ibm_zos.smpe import read_smpe

IBM_RE_PTF = Path("/media/cowboy/research/IBM-RE/z390-PTFs/uq33628")


def _ebcdic8(name: str) -> bytes:
    return name.ljust(8)[:8].encode("cp037")


def _make_card(tag: bytes, col5_16: bytes, payload: bytes) -> bytes:
    card = bytearray([0x40] * 80)
    card[0:4] = tag
    card[4:16] = col5_16
    card[16 : 16 + len(payload)] = payload
    return bytes(card)


def _make_esd_item(name: str, etype: int, addr: int, flags: int, length_or_owner: int) -> bytes:
    return (
        _ebcdic8(name)
        + bytes([etype])
        + addr.to_bytes(3, "big")
        + bytes([flags])
        + length_or_owner.to_bytes(3, "big")
    )


def _build_two_csect_omf() -> bytes:
    """Build two concatenated OMF decks: MAIN calls HELPER (LD in SUBMOD) and EXTUNDEF (unresolved)."""
    # Module 0: SD MAIN (esdid=1, len=16), ER HELPER (esdid=2), ER EXTUNDEF (esdid=3)
    m0_esd = (
        _make_esd_item("MAIN", 0x00, 0, 0, 16)
        + _make_esd_item("HELPER", 0x02, 0, 0, 0)
        + _make_esd_item("EXTUNDEF", 0x02, 0, 0, 0)
    )
    m0_c_esd = _make_card(TAG_ESD, b"\x40" * 6 + struct.pack(">H", len(m0_esd)) + b"\x40\x40" + struct.pack(">H", 1), m0_esd)
    # TXT at rva=0: 4-byte A(MAIN+4), 4-byte V(HELPER) with AMODE-31 bit, 4-byte V(EXTUNDEF), 4-byte BR 14 + NOP
    m0_txt_data = struct.pack(">IIIHH", 0x00000004, 0x80000000, 0x00000000, 0x07FE, 0x0700)
    m0_c_txt = _make_card(TAG_TXT, b"\x40" + (0).to_bytes(3, "big") + b"\x40\x40" + struct.pack(">H", len(m0_txt_data)) + b"\x40\x40" + struct.pack(">H", 1), m0_txt_data)
    # RLD: (r=1, p=1, A-4, rva=0), (r=2, p=1, V-4, rva=4), (r=3, p=1, V-4, rva=8)
    # flags: length 4 => ((flags>>2)&3)==3 => 0x0C; V-con => 0x10
    m0_rld = (
        struct.pack(">HHB", 1, 1, 0x0C) + (0).to_bytes(3, "big")
        + struct.pack(">HHB", 2, 1, 0x1C) + (4).to_bytes(3, "big")
        + struct.pack(">HHB", 3, 1, 0x1C) + (8).to_bytes(3, "big")
    )
    m0_c_rld = _make_card(TAG_RLD, b"\x40" * 6 + struct.pack(">H", len(m0_rld)) + b"\x40\x40\x40\x40", m0_rld)
    m0_c_end = _make_card(TAG_END, b"\x40" + (0).to_bytes(3, "big") + b"\x40" * 6 + struct.pack(">H", 1), b"")

    # Module 1: SD SUBMOD (esdid=1, len=8), LD HELPER (owner=1, addr=4)
    m1_esd = _make_esd_item("SUBMOD", 0x00, 0, 0, 8) + _make_esd_item("HELPER", 0x01, 4, 0, 1)
    m1_c_esd = _make_card(TAG_ESD, b"\x40" * 6 + struct.pack(">H", len(m1_esd)) + b"\x40\x40" + struct.pack(">H", 1), m1_esd)
    m1_txt_data = struct.pack(">HHHH", 0x0700, 0x0700, 0x18FF, 0x07FE)
    m1_c_txt = _make_card(TAG_TXT, b"\x40" + (0).to_bytes(3, "big") + b"\x40\x40" + struct.pack(">H", len(m1_txt_data)) + b"\x40\x40" + struct.pack(">H", 1), m1_txt_data)
    m1_c_end = _make_card(TAG_END, b"\x40" * 12, b"")

    return m0_c_esd + m0_c_txt + m0_c_rld + m0_c_end + m1_c_esd + m1_c_txt + m1_c_end


def test_synthetic_multi_csect_omf_linking() -> None:
    raw = _build_two_csect_omf()
    linked = link_object_decks(raw, base_address=0x10000, source_name="syn_multi.obj")
    assert linked.module_count == 2
    assert len(linked.csects) == 2
    assert linked.csects[0].name == "MAIN" and linked.csects[0].linked_va == 0x10000
    assert linked.csects[1].name == "SUBMOD" and linked.csects[1].linked_va == 0x10010
    assert linked.global_symbols["HELPER"] == 0x10014
    assert linked.unresolved_externals == ["EXTUNDEF"]

    # Verify relocated words in MAIN text:
    # word 0: A(MAIN+4) -> 0x00010004
    # word 1: V(HELPER) with AMODE-31 preserved -> 0x80010014
    # word 2: V(EXTUNDEF) untouched -> 0x00000000
    w0, w1, w2 = struct.unpack_from(">III", linked.text, 0)
    assert w0 == 0x00010004
    assert w1 == 0x80010014
    assert w2 == 0x00000000

    load_img = linked.to_load_image()
    assert load_img.format == "OMF_LINKED"
    assert len(load_img.text) == 24


def test_real_corpus_uq33628_multi_mod_link_if_present() -> None:
    if not IBM_RE_PTF.is_file():
        pytest.skip("IBM-RE z390-PTFs/uq33628 not present")
    pkg = read_smpe(IBM_RE_PTF)
    mods = [
        mod
        for sm in pkg.sysmods
        for el in sm.elements
        if el.verb == "MOD"
        for mod in el.object_modules
    ]
    assert len(mods) >= 2
    linked = link_object_modules(mods, base_address=0x10000, source_name="uq33628:all_mods")
    assert linked.summary()["csect_count"] >= 2
    assert linked.summary()["total_relocations"] > 0

    proc = subprocess.run(
        [sys.executable, "-m", "ablation.ibm_zos", "obj-link", str(IBM_RE_PTF), "--base", "0x10000"],
        check=True,
        capture_output=True,
        text=True,
    )
    assert proc.stderr == ""
    data = json.loads(proc.stdout)
    assert data["format"] == "OMF_LINKED"
    assert data["summary"]["csect_count"] == linked.summary()["csect_count"]
