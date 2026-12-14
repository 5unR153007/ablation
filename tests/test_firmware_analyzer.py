"""Tests for firmware_analyzer ELF/DWARF JFFS2 filtering (R1c) and SemanticSearcher/WhiteningTransform guards (R1b)."""

from __future__ import annotations

import sqlite3
import struct
import zlib
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import numpy as np
import pytest

from ablation.analyzers.semantic_search import SemanticSearcher, WhiteningTransform
from ablation.core.firmware_analyzer import (
    _elf_section_ranges,
    _elf_segment_ranges,
    scan_firmware_file,
    scan_firmware_signatures,
)


def _jffs2_crc(data: bytes) -> int:
    return (zlib.crc32(data, 0xFFFFFFFF) ^ 0xFFFFFFFF) & 0xFFFFFFFF


def _make_jffs2_cleanmarker_le() -> bytes:
    hdr = struct.pack("<HHI", 0x1985, 0x2003, 12)
    return hdr + struct.pack("<I", _jffs2_crc(hdr))


def _make_jffs2_cleanmarker_be() -> bytes:
    hdr = struct.pack(">HHI", 0x1985, 0x2003, 12)
    return hdr + struct.pack(">I", _jffs2_crc(hdr))


def _build_elf64(
    sections: list[tuple[str, int, int, bytes]],
    *,
    endian: str = "<",
    include_pt_load: bool = True,
) -> bytes:
    """Construct a synthetic ELF64 (LE or BE) with named sections and optional PT_LOAD."""
    shstr_parts = [b"\x00"]
    name_offsets: list[int] = []
    cur = 1
    for sec_name, _, _, _ in sections:
        enc = sec_name.encode("utf-8") + b"\x00"
        name_offsets.append(cur)
        shstr_parts.append(enc)
        cur += len(enc)
    shstr_name_off = cur
    shstr_parts.append(b".shstrtab\x00")
    shstrtab = b"".join(shstr_parts)

    ehdr_size = 64
    phdr_size = 56
    phnum = 1 if include_pt_load else 0
    cursor = ehdr_size + phnum * phdr_size

    sec_offsets: list[int] = []
    payload = bytearray()
    for _, sh_type, _, content in sections:
        if sh_type == 8:  # SHT_NOBITS
            sec_offsets.append(cursor + len(payload))
        else:
            sec_offsets.append(cursor + len(payload))
            payload.extend(content)

    shstr_off = cursor + len(payload)
    payload.extend(shstrtab)
    while (cursor + len(payload)) % 8 != 0:
        payload.append(0)

    shoff = cursor + len(payload)
    total_shnum = len(sections) + 2  # null + user sections + .shstrtab
    buf = bytearray(shoff + total_shnum * 64)

    ei_data = 1 if endian == "<" else 2
    e_ident = b"\x7fELF" + bytes([2, ei_data, 1]) + b"\x00" * 9
    struct.pack_into(
        f"{endian}16sHHIQQQIHHHHHH",
        buf,
        0,
        e_ident,
        2,
        183,
        1,
        0,
        ehdr_size if include_pt_load else 0,
        shoff,
        0,
        ehdr_size,
        phdr_size,
        phnum,
        64,
        total_shnum,
        total_shnum - 1,
    )

    if include_pt_load:
        load_end = cursor + sum(len(c) for _, t, _, c in sections if t != 8)
        struct.pack_into(
            f"{endian}IIQQQQQQ",
            buf,
            ehdr_size,
            1,        # PT_LOAD
            5,        # PF_R | PF_X
            0,        # p_offset
            0x400000, # p_vaddr
            0x400000, # p_paddr
            load_end, # p_filesz
            load_end, # p_memsz
            0x1000,
        )

    buf[cursor : cursor + len(payload)] = payload

    for idx, ((_, sh_type, sh_flags, content), name_off, sec_off) in enumerate(
        zip(sections, name_offsets, sec_offsets), start=1
    ):
        sh_size = len(content)
        struct.pack_into(
            f"{endian}IIQQQQIIQQ",
            buf,
            shoff + idx * 64,
            name_off,
            sh_type,
            sh_flags,
            0x400000 + sec_off if (sh_flags & 2) else 0,
            sec_off,
            sh_size,
            0,
            0,
            1,
            0,
        )

    struct.pack_into(
        f"{endian}IIQQQQIIQQ",
        buf,
        shoff + (total_shnum - 1) * 64,
        shstr_name_off,
        3,
        0,
        0,
        shstr_off,
        len(shstrtab),
        0,
        0,
        1,
        0,
    )
    return bytes(buf)


def _build_elf32_le(sections: list[tuple[str, int, int, bytes]]) -> bytes:
    """Construct a minimal little-endian ELF32 with PT_LOAD and section headers."""
    shstr_parts = [b"\x00"]
    name_offsets: list[int] = []
    cur = 1
    for sec_name, _, _, _ in sections:
        enc = sec_name.encode("utf-8") + b"\x00"
        name_offsets.append(cur)
        shstr_parts.append(enc)
        cur += len(enc)
    shstr_name_off = cur
    shstr_parts.append(b".shstrtab\x00")
    shstrtab = b"".join(shstr_parts)

    ehdr_size = 52
    phdr_size = 32
    cursor = ehdr_size + phdr_size
    sec_offsets: list[int] = []
    payload = bytearray()
    for _, sh_type, _, content in sections:
        sec_offsets.append(cursor + len(payload))
        if sh_type != 8:
            payload.extend(content)
    shstr_off = cursor + len(payload)
    payload.extend(shstrtab)
    while (cursor + len(payload)) % 4 != 0:
        payload.append(0)
    shoff = cursor + len(payload)
    total_shnum = len(sections) + 2
    buf = bytearray(shoff + total_shnum * 40)

    e_ident = b"\x7fELF\x01\x01\x01" + b"\x00" * 9
    struct.pack_into(
        "<16sHHIIIIIHHHHHH",
        buf,
        0,
        e_ident,
        2,
        40,
        1,
        0,
        ehdr_size,
        shoff,
        0,
        ehdr_size,
        phdr_size,
        1,
        40,
        total_shnum,
        total_shnum - 1,
    )
    load_end = cursor + sum(len(c) for _, t, _, c in sections if t != 8)
    struct.pack_into("<8I", buf, ehdr_size, 1, 0, 0x10000, 0x10000, load_end, load_end, 5, 0x1000)
    buf[cursor : cursor + len(payload)] = payload

    for idx, ((_, sh_type, sh_flags, content), name_off, sec_off) in enumerate(
        zip(sections, name_offsets, sec_offsets), start=1
    ):
        struct.pack_into(
            "<10I",
            buf,
            shoff + idx * 40,
            name_off,
            sh_type,
            sh_flags,
            0,
            sec_off,
            len(content),
            0,
            0,
            1,
            0,
        )
    struct.pack_into(
        "<10I",
        buf,
        shoff + (total_shnum - 1) * 40,
        shstr_name_off,
        3,
        0,
        0,
        shstr_off,
        len(shstrtab),
        0,
        0,
        1,
        0,
    )
    return bytes(buf)


# ---------------------------------------------------------------------------
# R1c: ELF section/segment parsing & JFFS2 false-positive suppression
# ---------------------------------------------------------------------------

def test_elf32_and_elf64_section_segment_parsers():
    elf64_be = _build_elf64(
        [
            (".text", 1, 6, b"\x00" * 16),
            (".bss", 8, 3, b"\x00" * 64),
            (".debug_info", 1, 0, b"\x11" * 24),
        ],
        endian=">",
    )
    secs_64 = _elf_section_ranges(elf64_be)
    names_64 = [name for name, _, _ in secs_64]
    assert ".text" in names_64
    assert ".debug_info" in names_64
    assert ".bss" not in names_64  # SHT_NOBITS excluded
    segs_64 = _elf_segment_ranges(elf64_be)
    assert len(segs_64) == 1 and segs_64[0][0] == 0

    elf32_le = _build_elf32_le([(".text", 1, 6, b"\x00" * 16), (".debug_line", 1, 0, b"\x22" * 12)])
    secs_32 = _elf_section_ranges(elf32_le)
    assert [n for n, _, _ in secs_32][:2] == [".text", ".debug_line"]
    assert len(_elf_segment_ranges(elf32_le)) == 1

    # Truncated ELF header fails closed with empty lists
    assert _elf_section_ranges(b"\x7fELF\x02\x01\x01") == []
    assert _elf_segment_ranges(b"\x7fELF\x02\x01\x01") == []


def test_elf_dwarf_jffs2_and_jffs1_false_positives_suppressed():
    # Embed both random 0x1985/0x8519 bytes, valid JFFS2 node bytes inside .debug_info,
    # and legacy 0x1831 markers inside .debug_info and .rodata
    valid_jffs2_le = _make_jffs2_cleanmarker_le()
    elf = _build_elf64(
        [
            (".text", 1, 6, b"\x19\x85\xaa\xbb\x85\x19\xcc\xdd" + b"\x00" * 16),
            (".rodata", 1, 2, b"\x00\x00\x18\x31\x31\x18\x00\x00" + b"\x00" * 8),
            (".debug_info", 1, 0, valid_jffs2_le + b"\x19\x85\x00\x00" + b"\x00\x00\x18\x31" + b"\x31\x18\x00\x00"),
            (".eh_frame", 1, 2, b"\x85\x19\x01\xe0\x00\x00\x00\x00\x00\x00\x00\x00"),
        ],
        endian="<",
    )
    sigs = scan_firmware_signatures(elf)
    assert sigs[0] == {"offset": 0, "type": "ELF", "severity": "LOW"}
    assert [s for s in sigs if s["severity"] == "HIGH"] == []


def test_trailing_overlay_after_elf_still_detected_when_crc_valid():
    elf = _build_elf64([(".text", 1, 6, b"\x00" * 16)], endian="<")
    invalid_jffs2_tail = b"\x85\x19\x01\xe0" + b"\x00" * 36
    valid_jffs2_tail = _make_jffs2_cleanmarker_le()

    sigs_bad = scan_firmware_signatures(elf + invalid_jffs2_tail)
    assert [s for s in sigs_bad if s["severity"] == "HIGH"] == []

    sigs_good = scan_firmware_signatures(elf + valid_jffs2_tail)
    high = [s for s in sigs_good if s["severity"] == "HIGH"]
    assert len(high) == 1
    assert high[0]["offset"] == len(elf)
    assert high[0]["type"] == "JFFS2_LE"


def test_raw_blob_jffs2_requires_valid_header_crc():
    # Random 0x1985 / 0x8519 bytes outside ELF are rejected; valid LE/BE nodes are accepted
    raw = b"\x00" * 8 + b"\x19\x85\xff\xff" * 4 + _make_jffs2_cleanmarker_be() + _make_jffs2_cleanmarker_le()
    sigs = scan_firmware_signatures(raw)
    assert [(s["offset"], s["type"], s["severity"]) for s in sigs] == [
        (24, "JFFS2", "HIGH"),
        (36, "JFFS2_LE", "HIGH"),
    ]


@pytest.mark.parametrize("bin_name", ["pll_cmd_line", "sfp_cmd_line"])
def test_cern_emp_elfs_have_zero_false_positive_jffs2_hits(bin_name):
    p = Path(
        "/media/cowboy/research/CERN/Boutique/07-analysis-and-findings/analysis/"
        f"emp-rootfs/extracted/usr/local/bin/{bin_name}"
    )
    if not p.is_file():
        pytest.skip(f"CERN EMP binary not mounted: {p}")

    res = scan_firmware_file(str(p))
    sigs = res["signatures"]
    assert sigs and sigs[0]["type"] == "ELF"
    assert [s for s in sigs if s["severity"] == "HIGH"] == []
    assert [f for f in res["findings"] if f["category"] == "extractable_filesystem"] == []


# ---------------------------------------------------------------------------
# R1b: WhiteningTransform single-row guard & SemanticSearcher db_path support
# ---------------------------------------------------------------------------

def test_whitening_transform_single_row_and_is_fitted():
    wt = WhiteningTransform()
    assert wt.is_fitted is False

    # Partial state must not report is_fitted=True
    wt._mu = np.zeros(4, dtype=np.float32)
    assert wt.is_fitted is False

    # 1-row matrix must not raise or produce NaNs
    single = np.array([[1.0, 0.0, 0.0, 0.0]], dtype=np.float32)
    out = wt.fit_transform(single)
    assert wt.is_fitted is False
    assert wt._mu is None and wt._W is None
    assert np.allclose(out, single)
    assert not np.isnan(out).any()

    # 1D array guard
    wt.fit(np.array([1.0, 0.0], dtype=np.float32))
    assert wt.is_fitted is False

    # 2-row matrix fits normally
    two = np.array([[1.0, 0.0], [0.0, 1.0]], dtype=np.float32)
    wt.fit(two)
    assert wt.is_fitted is True


def test_semantic_searcher_db_path_and_single_row_cache_restore(tmp_path):
    db_path = tmp_path / "scoped.db"
    con = sqlite3.connect(str(db_path))
    con.executescript("""
        CREATE TABLE binaries (
            id INTEGER PRIMARY KEY,
            sha256 TEXT NOT NULL UNIQUE,
            path_hint TEXT NOT NULL DEFAULT '',
            product TEXT NOT NULL DEFAULT '',
            arch TEXT NOT NULL DEFAULT 'arm64',
            version TEXT NOT NULL DEFAULT ''
        );
        CREATE TABLE functions (
            id INTEGER PRIMARY KEY,
            binary_id INTEGER NOT NULL,
            va INTEGER NOT NULL,
            name TEXT NOT NULL,
            role TEXT NOT NULL DEFAULT 'UNKNOWN',
            confidence TEXT NOT NULL DEFAULT 'CONFIRMED',
            call_targets TEXT NOT NULL DEFAULT '[]',
            string_xrefs TEXT NOT NULL DEFAULT '[]',
            notes TEXT NOT NULL DEFAULT '',
            UNIQUE(binary_id, va)
        );
    """)
    con.commit()
    con.close()

    ctx = SimpleNamespace(
        sha256="12345678" * 8,
        arch="arm64",
        exports={"only_func": 0x401000},
        names_map=lambda: {},
        callees_of=lambda va: [],
    )

    class FakeModel:
        def embed(self, descriptions):
            return iter([np.array([1.0, 0.0, 0.0], dtype=np.float32) for _ in descriptions])

    # Explicit db_path must work without touching _DEFAULT_DB
    with patch.object(SemanticSearcher, "_get_model", return_value=FakeModel()):
        searcher = SemanticSearcher.from_context(ctx, cache_dir=tmp_path, db_path=str(db_path))
        assert len(searcher._meta) == 1
        assert searcher._whitener.is_fitted is False
        hits = searcher.query("only_func", top_k=1)
        assert len(hits) == 1 and hits[0].name == "only_func"

        # Second call hits cached pickle with whitening={'mu': None, 'W': None}
        searcher2 = SemanticSearcher.from_context(ctx, cache_dir=tmp_path, db_path=str(db_path))
        assert len(searcher2._meta) == 1
        assert searcher2._whitener.is_fitted is False
