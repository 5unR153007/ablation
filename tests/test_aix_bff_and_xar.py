"""Tests for Gap 3: structural AIX BFF (60011/60012 Huffman) and macOS XAR (.pkg)."""
from __future__ import annotations

import hashlib
import json
import struct
import subprocess
import sys
import zlib
from pathlib import Path

import pytest

from ablation.aix import (
    BFF_MAGIC_PACKED,
    BFF_MAGIC_UNPACKED,
    FS_END,
    FS_NAME_X,
    FS_VOLUME,
    AixBffError,
    extract_aix_bff,
    open_aix_bff,
    read_bff_member_bytes,
    unpack_bff_huffman,
)
from ablation.parsers.xar import XarError, extract_xar, is_xar_archive, parse_xar, read_xar

IBM_RE_VIOS = Path("/media/cowboy/research/IBM-RE/VIOS/sp01")
IBM_RE_XAR = Path("/media/cowboy/research/IBM-RE/IBMi-iAccess-macOS/ibm-iaccess-1.1.0.29.pkg")


def _build_synthetic_bff(include_traversal: bool = False) -> bytes:
    buf = bytearray()
    # FS_VOLUME (72 B = 9 * 8)
    vol = bytearray(72)
    vol[0] = 9
    vol[1] = FS_VOLUME
    struct.pack_into("<HHHII", vol, 2, BFF_MAGIC_UNPACKED, 0, 1, 1000, 1000)
    vol[20:27] = b"by name"
    vol[52:57] = b"BUILD"
    buf += vol

    # Regular unpacked file ./lpp_name with FS_NAME_X + ACL/PCL trailer
    payload = b"4 R S bos.test {\nbos.test.rte 1.0.0.0\n}\n"
    fname = b"../evil.txt" if include_traversal else b"./lpp_name"
    name_padded = fname + b"\x00" * (8 - (len(fname) % 8) if len(fname) % 8 else 8)
    hdr_len = 64 + len(name_padded)
    fhdr = bytearray(hdr_len)
    fhdr[0] = hdr_len // 8
    fhdr[1] = FS_NAME_X
    struct.pack_into("<H", fhdr, 2, BFF_MAGIC_UNPACKED)
    struct.pack_into("<IIII", fhdr, 8, 42, 0o100644, 0, 0)
    struct.pack_into("<I", fhdr, 24, len(payload))
    fhdr[64:] = name_padded
    buf += fhdr
    # Security trailer: uid(4) + gid(4) + acl(16) + pcl(16)
    buf += struct.pack("<II", 0, 0)
    buf += struct.pack("<I", 16) + b"\x00" * 12
    buf += struct.pack("<I", 16) + b"\x00" * 12
    buf += payload + b"\x00" * ((-len(payload)) % 8)

    # FS_END (8 B = 1 * 8)
    end = bytearray(8)
    end[0] = 1
    end[1] = FS_END
    struct.pack_into("<H", end, 2, BFF_MAGIC_UNPACKED)
    buf += end
    return bytes(buf)


def _build_synthetic_xar(payload: bytes = b"hello xar", *, inject_dtd: bool = False) -> bytes:
    comp_pay = zlib.compress(payload)
    arc_sha1 = hashlib.sha1(comp_pay).hexdigest()
    ext_sha1 = hashlib.sha1(payload).hexdigest()
    dtd = "<!DOCTYPE xar SYSTEM 'http://example.invalid/x.dtd'>" if inject_dtd else ""
    # Reserve 20 bytes at heap offset 0 for TOC SHA-1
    toc_xml = (
        f'<?xml version="1.0" encoding="UTF-8"?>{dtd}'
        "<xar><toc>"
        '<checksum style="sha1"><offset>0</offset><size>20</size></checksum>'
        '<file id="1"><name>readme.txt</name><type>file</type><data>'
        f"<offset>20</offset><length>{len(comp_pay)}</length><size>{len(payload)}</size>"
        '<encoding style="application/x-gzip"/>'
        f'<archived-checksum style="sha1">{arc_sha1}</archived-checksum>'
        f'<extracted-checksum style="sha1">{ext_sha1}</extracted-checksum>'
        "</data></file></toc></xar>"
    ).encode("utf-8")
    comp_toc = zlib.compress(toc_xml)
    toc_sha1 = hashlib.sha1(comp_toc).digest()
    hdr = struct.pack(">4sHHQQI", b"xar!", 28, 1, len(comp_toc), len(toc_xml), 1)
    return hdr + comp_toc + toc_sha1 + comp_pay


def test_synthetic_bff_huffman_and_guards(tmp_path: Path) -> None:
    bff_path = tmp_path / "syn.bff"
    bff_path.write_bytes(_build_synthetic_bff())
    arc = open_aix_bff(bff_path)
    assert arc.clean_fs_end is True
    assert len(arc.members) == 1
    assert arc.members[0].path == "./lpp_name"
    assert "bos.test.rte" in arc.lpp_name_preview
    assert read_bff_member_bytes(bff_path, arc.members[0]).startswith(b"4 R S bos.test")

    out_dir = tmp_path / "out"
    files = extract_aix_bff(bff_path, out_dir)
    assert len(files) == 1
    assert (out_dir / "lpp_name").exists()

    with pytest.raises(AixBffError, match="overwrite"):
        extract_aix_bff(bff_path, out_dir, overwrite=False)
    with pytest.raises(AixBffError, match="ceiling"):
        extract_aix_bff(bff_path, tmp_path / "tiny", max_total_bytes=4)

    bad_path = tmp_path / "evil.bff"
    bad_path.write_bytes(_build_synthetic_bff(include_traversal=True))
    with pytest.raises(AixBffError, match="traversal"):
        extract_aix_bff(bad_path, tmp_path / "evil_out")

    # Synthetic 1-bit / 2-bit right-leaf Huffman pack(1) stream:
    # max_len=2, counts=[1, 0] -> counts_adj=[1, 2]:
    # lv1: internal=1 (code 0), leaf=1 (code 1 = 'A')
    # lv2: internal=0, leaves=2 (code 00 = 'B', code 01 = EOF)
    # Encodes "ABA" + EOF -> bits: 1 00 1 01 00 = 0b10010100 = 0x94
    huff_stream = bytes([2, 1, 0, ord("A"), ord("B"), 0x94])
    assert unpack_bff_huffman(huff_stream, 3) == b"ABA"


def test_synthetic_xar_and_guards(tmp_path: Path) -> None:
    raw = _build_synthetic_xar(b"IBM i Access synthetic test")
    assert is_xar_archive(raw)
    arc = parse_xar(raw, source="syn.pkg")
    assert arc.toc_checksum_verified is True
    assert len(arc.members) == 1
    assert arc.read_member_bytes(arc.members[0]) == b"IBM i Access synthetic test"

    out = tmp_path / "xar_out"
    files = extract_xar(arc, out)
    assert len(files) == 1
    assert (out / "readme.txt").read_bytes() == b"IBM i Access synthetic test"

    with pytest.raises(XarError, match="overwrite"):
        extract_xar(arc, out, overwrite=False)
    with pytest.raises(XarError, match="DTD/ENTITY"):
        parse_xar(_build_synthetic_xar(inject_dtd=True))


def test_real_corpus_vios_bff_and_macos_xar_if_present() -> None:
    if IBM_RE_VIOS.is_dir():
        u = open_aix_bff(IBM_RE_VIOS / "U828079.bff")
        assert u.clean_fs_end is True
        assert u.summary()["member_count"] == 72
        assert "bos.net.nfs.client" in u.lpp_name_preview
        lpp_bytes = read_bff_member_bytes(IBM_RE_VIOS / "U828079.bff", u.get_member("lpp_name"))
        assert len(lpp_bytes) == 31882

    if IBM_RE_XAR.is_file():
        x = read_xar(IBM_RE_XAR)
        assert x.toc_checksum_verified is True
        assert len(x.members) == 45
        nested = x.inspect_payload_cpio()
        assert "ibm-iaccess.pkg/Payload" in nested
        assert nested["ibm-iaccess.pkg/Payload"]["entry_count"] > 0

        proc = subprocess.run(
            [sys.executable, "-m", "ablation.parsers.xar", "info", str(IBM_RE_XAR), "--summary-only", "--inspect-payloads"],
            check=True,
            capture_output=True,
            text=True,
        )
        assert proc.stderr == ""
        data = json.loads(proc.stdout)
        assert data["toc_checksum_verified"] is True
