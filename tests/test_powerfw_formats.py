"""Tests for pure-stdlib ablation.powerfw (UI3/LID, STB, pSeries, PReP .6xe, mcode)."""
from __future__ import annotations

import hashlib
import io
import json
import struct
import subprocess
import sys
from pathlib import Path

import pytest

from ablation.powerfw import (
    LID_HEADER_MAGIC,
    MARKER_LID_ID,
    MSTCONT_LID_ID,
    STB_HEADER_SIZE,
    STB_MAGIC,
    UI3_MAGIC,
    PowerFwError,
    crc32_mpeg2_bytes,
    extract_ui3_lids,
    open_power_ui3,
    parse_mcode_catalog,
    parse_power_ui3_stream,
    parse_prep_6xe,
    parse_pseries_flash,
    parse_stb_header,
    verify_power_ui3,
)

IBM_RE_FW = Path("/media/cowboy/research/IBM-RE/collections/firmware")


def _build_stb_header(component_id: str, payload: bytes) -> bytes:
    """Build a valid 4096-byte OpenPOWER STB header signing *payload*."""
    buf = bytearray(STB_HEADER_SIZE)
    buf[0:4] = STB_MAGIC
    struct.pack_into(">HQQQ", buf, 4, 1, STB_HEADER_SIZE + len(payload), 0, 0)
    # 3 HW keys (396 bytes at +30..+426)
    hw_keys = bytes((i & 0xFF) for i in range(396))
    buf[30:426] = hw_keys
    # Prefix header at 0x1AA (426)
    p_off = 0x1AA
    sw_key = b"\x5A" * 132
    p_hash = hashlib.sha512(sw_key).digest()
    struct.pack_into(">HBBQQIBQ", buf, p_off, 1, 1, 1, 0, 0, 0, 1, len(sw_key))
    buf[p_off + 33 : p_off + 97] = p_hash
    buf[p_off + 97] = 0  # ecid_count
    # Prefix data: 396 B hw_sigs + 132 B sw_key
    sw_key_off = p_off + 98 + 396
    buf[sw_key_off : sw_key_off + 132] = sw_key
    # SW header right after sw_key
    sw_off = sw_key_off + 132
    sw_hash = hashlib.sha512(payload).digest()
    struct.pack_into(">HBBQQIBQ", buf, sw_off, 1, 1, 1, 0, 0, 0, 0, len(payload))
    comp_bytes = component_id.encode("ascii")[:8].ljust(8, b"\x00")
    buf[sw_off + 12 : sw_off + 20] = comp_bytes
    buf[sw_off + 33 : sw_off + 97] = sw_hash
    buf[sw_off + 97] = 0
    return bytes(buf)


def _wrap_lid(lid_id: int, payload: bytes) -> tuple[bytes, int]:
    crc = crc32_mpeg2_bytes(payload)
    lh = bytearray(0x6C)
    bcd = bytes.fromhex("2021050215431300")
    struct.pack_into(">HHI8sIII", lh, 0, LID_HEADER_MAGIC, 3, lid_id, bcd, crc, len(payload), 0x6C)
    return bytes(lh) + payload, crc


def _build_synthetic_ui3() -> bytes:
    marker_pay = bytearray(64)
    struct.pack_into(">I", marker_pay, 0, 1)
    marker_pay[16:25] = b"VL930_SYN"
    marker_pay[32:36] = b"DEFR"

    opal_payload = b"\x7fELF" + b"\x02\x02\x01\x00" + b"\x00" * 56
    opal_stb_hdr = _build_stb_header("OPAL", opal_payload)

    # MSTCONT directory listing MARKER, OPAL, MSTCONT
    mst = bytearray()
    mst += struct.pack(">IIB7s", 1, 16, 3, b"\x00" * 7)
    for cname, flags, lids in (
        ("MARKER", 0x40000000, [MARKER_LID_ID]),
        ("OPAL", 0x80000000, [0x80D00003, 0x80F00100]),
        ("MSTCONT", 0xC0000000, [MSTCONT_LID_ID]),
    ):
        esz = 32 + ((len(lids) * 4 + 15) // 16) * 16
        ent = bytearray(esz)
        ent[0 : len(cname)] = cname.encode("ascii")
        struct.pack_into(">III", ent, 16, esz, len(lids), flags)
        for j, lid in enumerate(lids):
            struct.pack_into(">I", ent, 32 + j * 4, lid)
        mst += ent
    mst_bytes = bytes(mst)
    mst_inline = _build_stb_header("MSTCONT", mst_bytes) + mst_bytes

    raw_lids = [
        (MARKER_LID_ID, bytes(marker_pay)),
        (0x80D00003, opal_stb_hdr),
        (0x80F00100, opal_payload),
        (MSTCONT_LID_ID, mst_inline),
    ]
    toc_off = 0x80
    cur_off = toc_off + len(raw_lids) * 16
    cur_off = (cur_off + 15) & ~15

    toc = bytearray()
    body = bytearray()
    for lid_id, payload in raw_lids:
        wrapped, crc = _wrap_lid(lid_id, payload)
        pad = (-len(body)) % 16
        body += b"\x00" * pad
        abs_off = cur_off + len(body)
        toc += struct.pack(">IIII", lid_id, len(wrapped), abs_off, crc)
        body += wrapped

    total_size = cur_off + len(body)
    hdr = bytearray(128)
    struct.pack_into(">4sIIHH", hdr, 0, UI3_MAGIC, total_size, 0, toc_off, len(raw_lids))
    hdr[0x14 : 0x14 + 9] = b"VL930_SYN"
    hdr[0x3E : 0x3E + 8] = b"FW930.99"
    hdr[0x6A : 0x6A + 8] = b"20261217"

    prefix_pad = b"\x00" * (cur_off - (toc_off + len(toc)))
    return bytes(hdr) + bytes(toc) + prefix_pad + bytes(body)


def test_crc32_mpeg2_known_vector() -> None:
    # Standard CRC-32/MPEG-2 check value of "123456789" is 0x0376E6E7 with init=0xFFFFFFFF;
    # with init=0 (IBM FSP LID convention), verify against bit-by-bit reference.
    sample = b"123456789"
    crc = 0
    for b in sample:
        crc ^= b << 24
        for _ in range(8):
            crc = ((crc << 1) ^ 0x04C11DB7) & 0xFFFFFFFF if (crc & 0x80000000) else (crc << 1) & 0xFFFFFFFF
    assert crc32_mpeg2_bytes(sample) == crc


def test_synthetic_ui3_parse_verify_and_extract(tmp_path: Path) -> None:
    img_bytes = _build_synthetic_ui3()
    img_path = tmp_path / "synthetic.img"
    img_path.write_bytes(img_bytes)

    parsed = open_power_ui3(img_path)
    assert parsed.image_version == "VL930_SYN"
    assert parsed.fw_level == "FW930.99"
    assert parsed.build_date == "20261217"
    assert len(parsed.lids) == 4
    assert parsed.marker is not None and parsed.marker.image_id == "VL930_SYN"
    assert len(parsed.components) == 3

    ver = verify_power_ui3(img_path)
    assert ver["crc32_verified"] == 4
    assert ver["crc32_failed_count"] == 0
    assert ver["stb_prefix_verified"] == 2
    assert ver["mstcont_stb_signed"] == 2
    assert ver["mstcont_sha512_verified"] == 2

    out_dir = tmp_path / "extracted"
    files = extract_ui3_lids(img_path, out_dir, lid_ids=[0x80F00100, MSTCONT_LID_ID], strip_stb_header=True)
    assert len(files) == 2
    assert (out_dir / "80f00100.lid.bin").read_bytes()[:4] == b"\x7fELF"
    assert (out_dir / "80d00020.payload.bin").exists()

    # Overwrite guard
    with pytest.raises(PowerFwError, match="overwrite"):
        extract_ui3_lids(img_path, out_dir, lid_ids=[0x80F00100], overwrite=False)

    # Zip-bomb / max-bytes guard
    with pytest.raises(PowerFwError, match="limit exceeded"):
        extract_ui3_lids(img_path, tmp_path / "tiny", max_total_bytes=16)

    # Symlink output directory guard
    sym = tmp_path / "sym_out"
    sym.symlink_to(out_dir)
    with pytest.raises(PowerFwError, match="symlink"):
        extract_ui3_lids(img_path, sym, lid_ids=[0x80F00100])


def test_pseries_flash_prep_6xe_and_mcode() -> None:
    # Synthetic pSeries PPS Microcode flash image
    fl = bytearray(b"\xff" * 4096)
    banner = b"12H0656 PPS Microcode (C)Copyright IBM Corp 1996\x00"
    fl[0 : len(banner)] = banner
    # Reset vector at 0x100: b +0x200 (0x48000200), timestamp, blr (0x4e800020)
    struct.pack_into(">I", fl, 0x100, 0x48000200)
    fl[0x104:0x114] = b"03101997 161807\x00"
    struct.pack_into(">II", fl, 0x300, 0x7C0802A6, 0x4E800020)
    parsed_fl = parse_pseries_flash(bytes(fl), source="syn.img")
    assert parsed_fl.part_number == "12H0656"
    assert parsed_fl.build_timestamp == "1997-03-10 16:18:07"
    assert parsed_fl.reset_branch_target == 0x300
    assert parsed_fl.ppc_blr_count == 1
    assert parsed_fl.ppc_mflr_count == 1

    # Synthetic PReP .6xe executable
    exe = bytearray(0x240)
    struct.pack_into(">10I", exe, 0, 0x200, 0x40, 0xC, 0x20, 0x30, 0x40, 0x28, 0x30, 0x1F0B8, 0)
    exe[0x28:0x30] = b"XXXXXXX "
    struct.pack_into(">II", exe, 0x200, 0x7C0802A6, 0x4E800020)
    parsed_6xe = parse_prep_6xe(bytes(exe), source="syn.6xe")
    assert parsed_6xe.code_offset == 0x200
    assert parsed_6xe.code_size == 0x40
    assert parsed_6xe.entry_hint == 0x1F0B8
    assert parsed_6xe.ppc_blr_count == 1

    # Synthetic mcode_ecc.outf
    cat = parse_mcode_catalog(
        "packname=9117-MMA-system%type=system%state=current%eversion=FW930.41%seversion=none%descript=System FW%mtm=9117-MMA\n"
        "packname=FC-Adapter%type=adapter%state=downlevel%eversion=07010C%seversion=none%descript=FC%mtm=none\n",
        source="syn.outf",
    )
    assert cat.entry_count == 2
    assert cat.by_type == {"adapter": 1, "system": 1}


def test_real_corpus_powerfw_if_present() -> None:
    ui3_path = IBM_RE_FW / "system-firmware/01VL930_139_040.img"
    if not ui3_path.is_file():
        pytest.skip("IBM-RE firmware corpus not present")
    img = open_power_ui3(ui3_path)
    assert img.image_version == "VL930_139"
    assert img.fw_level == "FW930.41"
    assert len(img.lids) == 156
    assert img.summary_counts()["stb_containers"] == 32
    assert img.summary_counts()["stb_prefix_verified"] == 32
    assert len(img.components) == 34

    # CLI smoke test on pSeries flash image
    tr_path = IBM_RE_FW / "eserver-pseries/firmware-7025-F40/TR97069.img"
    proc = subprocess.run(
        [sys.executable, "-m", "ablation.powerfw", "pseries-info", str(tr_path)],
        check=True,
        capture_output=True,
        text=True,
    )
    assert proc.stderr == ""
    data = json.loads(proc.stdout)
    assert data["part_number"] == "12H0656"
    assert data["reset_branch_target"] == "0x4054"
