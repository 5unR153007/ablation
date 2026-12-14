"""Tests for ablation.parsers.labview_vi."""

from __future__ import annotations

import json
import struct
import zipfile
import zlib
from pathlib import Path

import pytest

from ablation.parsers.labview_vi import (
    EMPTY_PASSWORD_MD5,
    LabViewAnalyzer,
    LabViewParseError,
    RSRC_MAGIC,
    parse_rsrc_container,
)

CERN_ISCOOL_ZIP = Path(
    "/media/cowboy/research/CERN/Boutique/04-software/software/ISL-RFQ-ES-0001-00-10.zip"
)


def _build_rsrc(
    resources: list[tuple[bytes, int, str, bytes]],
    *,
    file_type: bytes = b"LVIN",
    creator: bytes = b"LBVW",
) -> bytes:
    """Construct a byte-exact big-endian National Instruments RSRC container."""
    grouped: dict[bytes, list[tuple[int, str, bytes]]] = {}
    for rtype, rid, rname, payload in resources:
        grouped.setdefault(rtype, []).append((rid, rname, payload))

    data_sec = bytearray()
    ref_offsets_by_type: dict[bytes, list[tuple[int, int, int]]] = {}
    name_sec = bytearray()

    for rtype, items in grouped.items():
        refs: list[tuple[int, int, int]] = []
        for rid, rname, payload in items:
            drel = len(data_sec)
            data_sec.extend(struct.pack(">I", len(payload)))
            data_sec.extend(payload)
            if rname:
                nb = rname.encode("cp1252")[:255]
                nrel = len(name_sec)
                name_sec.append(len(nb))
                name_sec.extend(nb)
            else:
                nrel = -1
            refs.append((rid, nrel, drel))
        ref_offsets_by_type[rtype] = refs

    data_off = 0x20
    data_size = len(data_sec)
    map_off = data_off + data_size

    type_list_off = 0x34
    num_types = len(grouped)
    type_dir_bytes = 4 + num_types * 12
    total_refs = sum(len(v) for v in grouped.values())
    ref_list_bytes = total_refs * 20
    name_list_off = (type_list_off + type_dir_bytes + ref_list_bytes) if name_sec else 0
    map_size = type_list_off + type_dir_bytes + ref_list_bytes + len(name_sec)

    header = struct.pack(
        ">8s4s4sIIII",
        RSRC_MAGIC,
        file_type,
        creator,
        map_off,
        map_size,
        data_off,
        data_size,
    )

    rmap = bytearray(header)
    rmap.extend(struct.pack(">IIIII", 0, 0, 0x20, type_list_off, name_list_off))
    rmap.extend(struct.pack(">I", num_types - 1))

    cur_ref_rel = type_dir_bytes
    ref_blob = bytearray()
    for rtype, items in grouped.items():
        rmap.extend(struct.pack(">4sII", rtype, len(items) - 1, cur_ref_rel))
        for rid, nrel, drel in ref_offsets_by_type[rtype]:
            ref_blob.extend(struct.pack(">iiIII", rid, nrel, 0, drel, 0))
            cur_ref_rel += 20

    rmap.extend(ref_blob)
    rmap.extend(name_sec)
    return bytes(header) + bytes(data_sec) + bytes(rmap)


def _zlib_lv_block(raw: bytes) -> bytes:
    return struct.pack(">I", len(raw)) + zlib.compress(raw)


def _build_minimal_pe_with_rsrc_section(embedded_rsrc: bytes) -> bytes:
    dos = bytearray(0x80)
    dos[:2] = b"MZ"
    struct.pack_into("<I", dos, 0x3C, 0x80)

    pe = bytearray()
    pe.extend(b"PE\x00\x00")
    pe.extend(struct.pack("<HHIIIHH", 0x014C, 1, 0x47180000, 0, 0, 0xE0, 0x010F))
    pe.extend(b"\x00" * 0xE0)
    raw_off = 0x200
    raw_size = ((len(embedded_rsrc) + 0x1FF) // 0x200) * 0x200
    sec = struct.pack(
        "<8sIIIIIIHHI",
        b".rsrc\x00\x00\x00",
        len(embedded_rsrc),
        0x1000,
        raw_size,
        raw_off,
        0,
        0,
        0,
        0,
        0x40000040,
    )
    pe.extend(sec)
    pad_to_raw = raw_off - (len(dos) + len(pe))
    body = embedded_rsrc.ljust(raw_size, b"\x00")
    return bytes(dos) + bytes(pe) + (b"\x00" * pad_to_raw) + body


def test_rsrc_parser_and_protocol_extraction_and_password_detection():
    cotp_cr = bytes.fromhex("0300001c17e00000443100c0010ac1055443502d31c2055443502d31")
    s5_fetch = bytes.fromhex("0300001702f0805335100103050308010a00000009ff02")
    dfds_raw = b"\x00" * 16 + cotp_cr + b"\x00" * 8 + s5_fetch + b"\x00" * 16
    strg_text = b"Opens RFC1006 on port 102.\nWritten by Jane Doe"

    vi_bytes = _build_rsrc([
        (b"vers", 4, "", b"\x08\x20\x80\x00\x00\x00\x038.2\x00"),
        (b"BDPW", 0, "", EMPTY_PASSWORD_MD5 + b"\x11" * 32),
        (b"STRG", 0, "", struct.pack(">I", len(strg_text)) + strg_text),
        (b"LIvi", 0, "", b"\x00\x01LVIN\x0fOpen_RFC1006.vi\x00\x02LVIN\x09Helper.vi"),
        (b"DFDS", 0, "", _zlib_lv_block(dfds_raw)),
        (b"BDHb", 0, "", _zlib_lv_block(b"diagram heap port 102 RFC1006")),
        (b"FPHb", 0, "", _zlib_lv_block(b"front panel heap")),
        (b"VICD", 0, "", _zlib_lv_block(b"\x55\x89\xe5\xc3")),
    ])

    cont = parse_rsrc_container(vi_bytes)
    assert cont.file_type == "LVIN"
    assert cont.blocks_by_type["DFDS"][0].is_compressed is True

    rep = LabViewAnalyzer.from_bytes(vi_bytes, name="Open_RFC1006.vi")
    assert len(rep.vis) == 1
    vi = rep.vis[0]
    assert vi.labview_version == "8.2"
    assert vi.has_block_diagram is True
    assert vi.password_protected is False
    assert "Helper.vi" in vi.subvi_dependencies
    assert "Jane" not in vi.description
    assert len(rep.protocol_frames) == 2
    assert any(f["protocol"] == "RFC1006_COTP_CR" and f["called_tsap"] == "TCP-1" for f in rep.protocol_frames)
    assert any(
        f["protocol"] == "RFC1006_SIEMENS_FETCH_WRITE"
        and f["operation"] == "FETCH"
        and f["target"] == "DB10"
        and f["length_bytes"] == 18
        for f in rep.protocol_frames
    )

    # Non-empty BDPW hash marks password_protected=True
    locked_vi = _build_rsrc([
        (b"vers", 4, "", b"\x08\x20\x80\x00"),
        (b"BDPW", 0, "", b"\xaa" * 16 + b"\xbb" * 32),
        (b"BDHb", 0, "", _zlib_lv_block(b"locked diagram")),
    ])
    rep_locked = LabViewAnalyzer.from_bytes(locked_vi, name="Locked.vi")
    assert rep_locked.vis[0].password_protected is True


def test_pe_executable_with_embedded_lvar_archive():
    stripped_member = _build_rsrc([
        (b"vers", 4, "", b"\x08\x20\x80\x00"),
        (b"BDPW", 0, "", EMPTY_PASSWORD_MD5 + b"\x00" * 32),
        (b"VICD", 0, "", _zlib_lv_block(b"\x90\x90\xc3")),
    ])
    lvar = _build_rsrc(
        [(b"UCRF", 1, "MainApp.vi", stripped_member)],
        file_type=b"LVAR",
    )
    pe_bytes = _build_minimal_pe_with_rsrc_section(lvar)
    rep = LabViewAnalyzer.from_bytes(pe_bytes, name="MainApp.exe")
    assert len(rep.pe_executables) == 1
    assert rep.pe_executables[0]["embedded_vi_count"] == 1
    assert rep.vis[0].name == "MainApp.vi"
    assert rep.vis[0].block_diagram_stripped is True


def test_rejects_invalid_rsrc_and_pe():
    with pytest.raises(LabViewParseError):
        parse_rsrc_container(b"NOT_RSRC_DATA")

    with pytest.raises(LabViewParseError):
        LabViewAnalyzer.from_bytes(b"MZ" + b"\x00" * 80, name="broken.exe")


@pytest.mark.skipif(not CERN_ISCOOL_ZIP.is_file(), reason="CERN ISCOOL archive not mounted")
def test_cern_iscool_labview_archive_ground_truth():
    rep = LabViewAnalyzer.from_zip(CERN_ISCOOL_ZIP)
    d = rep.to_dict()
    assert d["sha256"] == "065ecdf289c359e9fb5f175741c19462df670cefb04dabd75d9f6ad751f18b51"
    assert d["summary_counts"]["standalone_vis"] == 5
    assert d["summary_counts"]["exe_embedded_vis"] == 13
    assert d["summary_counts"]["pe_executables"] == 1
    assert d["summary_counts"]["projects"] == 1

    # Verify FETCH DB10 (18B) and WRITE DB20 (18B) + TCP-1/TCP-2 TSAPs recovered
    fw = [f for f in rep.protocol_frames if f["protocol"] == "RFC1006_SIEMENS_FETCH_WRITE"]
    ops = {(f["operation"], f["target"], f["length_bytes"]) for f in fw}
    assert ("FETCH", "DB10", 18) in ops
    assert ("WRITE", "DB20", 18) in ops

    crs = [f for f in rep.protocol_frames if f["protocol"] == "RFC1006_COTP_CR"]
    assert {f["called_tsap"] for f in crs} == {"TCP-1", "TCP-2"}

    # Verify Startup.ini IP drift finding (137.138.124.220 vs 172.18.228.205)
    cats = {f["category"] for f in rep.findings}
    assert "LABVIEW_UNAUTH_PLC_RFC1006" in cats
    assert "LABVIEW_CONFIG_IP_DRIFT" in cats
    assert "LABVIEW_VISERVER_OLE_ENABLED" in cats

    serialized = json.dumps(d, ensure_ascii=False)
    assert "\u2014" not in serialized
