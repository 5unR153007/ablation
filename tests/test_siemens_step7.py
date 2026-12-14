"""Tests for ablation.parsers.siemens_step7."""

from __future__ import annotations

import io
import json
import struct
import zipfile
from pathlib import Path

import pytest

from ablation.parsers.siemens_step7 import (
    DbfTable,
    Step7ParseError,
    Step7Project,
    analyze_mc7,
    redact_creator,
    redact_personal_names,
    redact_project_path,
)

CERN_ISCOOL_ZIP = Path(
    "/media/cowboy/research/CERN/Boutique/04-software/software/ISL-RFQ-ES-0001-00-10.zip"
)
CERN_HRS_ZIP = Path(
    "/media/cowboy/research/CERN/Boutique/04-software/software/ISL-HRSSL-ES-0002-00-10.zip"
)


def _build_dbf(
    version: int,
    fields: list[tuple[str, str, int, int]],
    rows: list[tuple[bool, list[bytes]]],
) -> bytes:
    header_len = 32 + 32 * len(fields) + 1
    record_len = 1 + sum(f[2] for f in fields)
    hdr = bytearray(32)
    hdr[0] = version
    hdr[1:4] = bytes([107, 10, 19])  # 2007-10-19
    struct.pack_into("<IHH", hdr, 4, len(rows), header_len, record_len)

    out = bytearray(hdr)
    for name, ftype, flen, fdec in fields:
        fdesc = bytearray(32)
        encoded = name.encode("latin1")[:11]
        fdesc[: len(encoded)] = encoded
        fdesc[11] = ord(ftype)
        fdesc[16] = flen
        fdesc[17] = fdec
        out.extend(fdesc)
    out.append(0x0D)

    for deleted, vals in rows:
        rec = bytearray()
        rec.append(0x2A if deleted else 0x20)
        for (_, _, flen, _), raw in zip(fields, vals):
            padded = raw[:flen].ljust(flen, b" ")
            rec.extend(padded)
        out.extend(rec)
    return bytes(out)


def _build_dbt_v4(blocks: dict[int, bytes], block_size: int = 512) -> bytes:
    max_blk = max(blocks.keys(), default=0) + 1
    buf = bytearray(max_blk * block_size)
    struct.pack_into("<H", buf, 20, block_size)
    for idx, payload in blocks.items():
        off = idx * block_size
        total = len(payload) + 8
        buf[off : off + 8] = b"\xff\xff\x08\x00" + struct.pack("<I", total)
        buf[off + 8 : off + 8 + len(payload)] = payload
    return bytes(buf)


def _build_dbt_v3(blocks: dict[int, bytes], block_size: int = 512) -> bytes:
    max_blk = max(blocks.keys(), default=0) + 1
    buf = bytearray(max_blk * block_size)
    for idx, payload in blocks.items():
        off = idx * block_size
        buf[off : off + len(payload) + 1] = payload + b"\x1a"
    return bytes(buf)


def test_dbf_table_v03_v83_v8b_and_deleted_filtering():
    dbf_v3 = _build_dbf(
        0x03,
        [("NAME", "C", 12, 0), ("COUNT", "N", 5, 0), ("ACTIVE", "L", 1, 0)],
        [
            (False, [b"OB_Main", b"1", b"T"]),
            (True, [b"OLD_ROW", b"99", b"F"]),
        ],
    )
    tbl = DbfTable.from_bytes(dbf_v3, name="TEST.DBF")
    assert len(tbl.records) == 1
    assert tbl.deleted_count == 1
    assert tbl.records[0] == {"NAME": "OB_Main", "COUNT": 1, "ACTIVE": True}

    # dBase III+ (0x83) memo
    dbf_83 = _build_dbf(
        0x83,
        [("ID", "N", 4, 0), ("NOTE", "M", 10, 0)],
        [(False, [b"7", b"1"])],
    )
    dbt_83 = _build_dbt_v3({1: b"STEP7 memo text"})
    tbl_83 = DbfTable.from_bytes(dbf_83, dbt_83)
    assert tbl_83.records[0]["NOTE"] == 1
    assert tbl_83.memo_blobs[0]["NOTE"] == b"STEP7 memo text"

    # dBase IV (0x8b) memo
    mc7_sample = bytes.fromhex("681d682c200a7e0201107e4600026500")
    dbf_8b = _build_dbf(
        0x8B,
        [("BLK", "N", 4, 0), ("MC5CODE", "M", 10, 0)],
        [(False, [b"1", b"2"])],
    )
    dbt_8b = _build_dbt_v4({2: mc7_sample})
    tbl_8b = DbfTable.from_bytes(dbf_8b, dbt_8b)
    assert tbl_8b.memo_blobs[0]["MC5CODE"] == mc7_sample


def test_dbf_rejects_malformed_inputs():
    with pytest.raises(Step7ParseError, match="truncated"):
        DbfTable.from_bytes(b"short")

    bad_ver = bytearray(64)
    bad_ver[0] = 0x7F
    with pytest.raises(Step7ParseError, match="Unsupported DBF version"):
        DbfTable.from_bytes(bytes(bad_ver))


def test_mc7_analyzer_extracts_calls_dbs_and_peripheral_io():
    # SET; SAVE; OPN DB 10; L PIW 272; T DBW 2; OPN DI 20; L DIW 4; T PQW 272;
    # UC FC 1; BLD_CALL 0x0002; UC SFC 20; BLD_CALL 0x0008 + 3 area pointers; BEU
    stream = bytes.fromhex(
        "681d682c"
        "200a"
        "7e020110"
        "7e460002"
        "fb790014"
        "7e520004"
        "7e060110"
        "3d01700b0002"
        "fb740014700b0008870000a887000000870000f8"
        "6500"
    )
    res = analyze_mc7(stream)
    assert res.opened_dbs == ["DB10", "DI20"]
    assert [(c["op"], c["target_type"], c["target_number"]) for c in res.calls] == [
        ("UC", "FC", 1),
        ("UC", "SFC", 20),
    ]
    areas = [(a["op"], a["operand"]) for a in res.io_accesses]
    assert ("L", "PIW 272") in areas
    assert ("T", "DBW 2") in areas
    assert ("L", "DIW 4") in areas
    assert ("T", "PQW 272") in areas
    assert res.stl_preview[-1].endswith("BEU")


def test_personal_name_redaction_preserves_technical_identifiers():
    assert redact_creator("AB-ABT-IF, Jane Doe") == "AB-ABT-IF"
    assert redact_creator("AB-CO") == "AB-CO"
    assert redact_creator("SIMATIC") == "SIMATIC"
    assert redact_creator("jdoeuser") == "[REDACTED]"

    comment = "// Written by: Jane Doe\n// standard block provided by John Roe(AB-CO)."
    cleaned = redact_personal_names(comment)
    assert "Jane" not in cleaned
    assert "John" not in cleaned
    assert "(AB-CO)" in cleaned

    red_path = redact_project_path("PLC/Global/MkProfil/ABPC10988/jdoe/MakeLog/S7amkprj.log")
    assert "jdoe" not in red_path
    assert "ABPC10988/[REDACTED]/MakeLog" in red_path


def test_synthetic_step7_project_from_zip_and_dir(tmp_path: Path):
    symlist = _build_dbf(
        0x03,
        [
            ("_SKZ", "C", 24, 0),
            ("_OPIEC", "C", 12, 0),
            ("_DATATYP", "C", 10, 0),
            ("_COMMENT", "C", 60, 0),
        ],
        [
            (False, [b"OB_MainCycle", b"OB      1", b"OB      1", b"Main cycle"]),
            (False, [b"FC_Update", b"FC      1", b"FC      1", b"Written by: Jane Doe"]),
            (False, [b"DB_In", b"DB     10", b"DB     10", b"Inputs"]),
        ],
    )
    mc7_ob1 = bytes.fromhex("681d682c3d01700b00026500")
    mc7_fc1 = bytes.fromhex("200a7e0201107e4600026500")
    subblk_dbf = _build_dbf(
        0x8B,
        [
            ("OBJECTID", "N", 6, 0),
            ("BLKLANG", "C", 5, 0),
            ("SUBBLKTYP", "C", 5, 0),
            ("BLKNUMBER", "C", 5, 0),
            ("BLKTOTLEN", "N", 6, 0),
            ("MC5LEN", "N", 6, 0),
            ("PASSWORD", "N", 4, 0),
            ("USERNAME", "C", 8, 0),
            ("BLOCKNAME", "C", 8, 0),
            ("MC5CODE", "M", 10, 0),
        ],
        [
            (
                False,
                [
                    b"1",
                    b"00004",
                    b"00008",
                    b"00001",
                    b"64",
                    str(len(mc7_ob1)).encode(),
                    b"0",
                    b"ABATBIF",
                    b"OB_Main",
                    b"1",
                ],
            ),
            (
                False,
                [
                    b"2",
                    b"00001",
                    b"00012",
                    b"00001",
                    b"64",
                    str(len(mc7_fc1)).encode(),
                    b"3",
                    b"ABATBIF",
                    b"FC_Upd",
                    b"2",
                ],
            ),
        ],
    )
    subblk_dbt = _build_dbt_v4({1: mc7_ob1, 2: mc7_fc1})
    ipverb = _build_dbf(
        0x03,
        [
            ("ID", "N", 4, 0),
            ("NAME", "C", 24, 0),
            ("UNSPEZ", "N", 2, 0),
            ("AUFBAU", "N", 2, 0),
            ("LOCTSAP_L", "N", 4, 0),
            ("LOCTSAP", "C", 16, 0),
            ("REMTSAP_L", "N", 4, 0),
            ("REMTSAP", "C", 16, 0),
        ],
        [(False, [b"1", b"ISO-on-TCP 1", b"1", b"0", b"5", b"TCP-1", b"0", b""])],
    )

    proj_dir = tmp_path / "SynthProj"
    (proj_dir / "YDBs" / "1").mkdir(parents=True)
    (proj_dir / "ombstx" / "offline" / "00000001").mkdir(parents=True)
    (proj_dir / "CONN" / "S7wnrfc").mkdir(parents=True)
    (proj_dir / "Synth.s7p").write_bytes(b"\x00Synth{11111111-2222-3333-4444-555555555555}")
    (proj_dir / "YDBs" / "1" / "SYMLIST.DBF").write_bytes(symlist)
    (proj_dir / "ombstx" / "offline" / "00000001" / "SUBBLK.DBF").write_bytes(subblk_dbf)
    (proj_dir / "ombstx" / "offline" / "00000001" / "SUBBLK.DBT").write_bytes(subblk_dbt)
    (proj_dir / "CONN" / "S7wnrfc" / "IPVERB.DBF").write_bytes(ipverb)

    p_dir = Step7Project.from_dir(proj_dir)
    assert p_dir.metadata["project_names"] == ["Synth"]
    assert p_dir.metadata["know_how_protected_blocks"] == 1
    assert p_dir.call_graph[0]["caller"] == "OB1"
    assert p_dir.call_graph[0]["callee"] == "FC1"
    assert any(f["severity"] == "HIGH" for f in p_dir.findings)
    assert "Jane" not in json.dumps(p_dir.to_dict())

    zip_path = tmp_path / "synth.zip"
    with zipfile.ZipFile(zip_path, "w") as zf:
        for f in proj_dir.rglob("*"):
            if f.is_file():
                zf.write(f, f.relative_to(tmp_path).as_posix())

    p_zip = Step7Project.from_zip(zip_path)
    assert p_zip.metadata["block_count"] == 2
    assert p_zip.connections[0]["local_tsap_ascii"] == "TCP-1"


@pytest.mark.skipif(not CERN_ISCOOL_ZIP.is_file(), reason="CERN ISCOOL archive not mounted")
def test_cern_iscool_step7_archive_ground_truth():
    proj = Step7Project.from_zip(CERN_ISCOOL_ZIP)
    assert proj.sha256 == "065ecdf289c359e9fb5f175741c19462df670cefb04dabd75d9f6ad751f18b51"
    assert proj.metadata["block_count"] == 6
    assert proj.metadata["symbol_count"] == 6
    assert {(c["local_tsap_ascii"], c["unspecified_peer"]) for c in proj.connections if c["kind"] == "iso_on_tcp"} == {
        ("TCP-1", True),
        ("TCP-2", True),
    }
    assert any("172.18.228.205" in ep["ipv4_candidates"] for ep in proj.network_endpoints)
    assert proj.call_graph == [
        {
            "caller": "OB1",
            "caller_symbol": "OB_MainCycle",
            "callee": "FC1",
            "callee_symbol": "FC_UpdateDBs",
            "op": "UC",
        }
    ]
    serialized = json.dumps(proj.to_dict(), ensure_ascii=False)
    assert "\u2014" not in serialized


@pytest.mark.skipif(not CERN_HRS_ZIP.is_file(), reason="CERN HRS archive not mounted")
def test_cern_hrs_step7_archive_ground_truth():
    proj = Step7Project.from_zip(CERN_HRS_ZIP)
    assert proj.sha256 == "0095562199005e7954bac72382d4d24428cf5af0d2987860e29b15162fa72f08"
    assert proj.metadata["block_count"] == 19
    assert proj.metadata["symbol_count"] == 30
    assert proj.hmi["present"] is True
    assert "HRS_SL675_HMI" in proj.hmi["devices"]
    assert proj.container_comparison["online_offline_drift"] is True
    edges = {(e["caller"], e["callee"]) for e in proj.call_graph}
    assert ("OB1", "FB10") in edges
    assert ("OB1", "FB2") in edges
    assert ("FC20", "SFC20") in edges
    serialized = json.dumps(proj.to_dict(), ensure_ascii=False)
    assert "\u2014" not in serialized
