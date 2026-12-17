"""Tests for Gap 1: Tandem NonStop PAK (0x000A & 0x0036), Guardian BACKUP, and Code 100/700 objects."""
from __future__ import annotations

import json
import struct
import subprocess
import sys
import zlib
from pathlib import Path

import pytest

from ablation.core.guardian_pak_extractor import iter_files
from ablation.tandem import (
    PAK_MAGIC,
    TandemPakError,
    extract_tandem_pak,
    is_tandem_pak,
    parse_tandem_pak,
    parse_tns_code100,
    parse_tnsr_code700_elf,
    read_tandem_pak,
)

IBM_RE_IC44753 = Path("/media/cowboy/research/IBM-RE/MQSeries-RarePlatforms/cpqnsk51/IC44753")


def _pack_chunk(rec: bytes) -> bytes:
    comp = zlib.compress(rec)
    pad = b"\x00" if (len(comp) & 1) else b""
    return struct.pack(">H", len(comp)) + comp + pad


def _build_minimal_mips_elf() -> bytes:
    # Minimal valid ELF32 big-endian EM_MIPS with 2 sections (NULL, .shstrtab)
    ehdr = bytearray(52)
    ehdr[0:4] = b"\x7fELF"
    ehdr[4] = 1  # ELFCLASS32
    ehdr[5] = 2  # ELFDATA2MSB
    ehdr[6] = 1
    shstr = b"\x00.shstrtab\x00"
    shoff = 64
    struct.pack_into(">HHIIIIIHHHHHH", ehdr, 16, 1, 8, 1, 0, 0, shoff, 0, 52, 0, 0, 40, 2, 1)
    pad = b"\x00" * (shoff - 52 - len(shstr))
    sh0 = b"\x00" * 40
    sh1 = struct.pack(">IIIIIIIIII", 1, 3, 0, 0, 52, len(shstr), 0, 0, 1, 0)
    return bytes(ehdr) + shstr + pad + sh0 + sh1


def _build_synthetic_pak(hdr_len: int = 0x36) -> bytes:
    hdr = bytearray(hdr_len)
    hdr[0:4] = PAK_MAGIC
    struct.pack_into(">H", hdr, 4, 1)
    struct.pack_into(">H", hdr, 8, hdr_len)

    tape = bytearray(200)
    tape[10:29] = b"Tandem Archive Tape"

    elf_bytes = _build_minimal_mips_elf()
    fhdr = bytearray(358)
    fhdr[0x2E : 0x2E + 24] = b"$VOL1   SUBVOL  TESTELF "
    struct.pack_into(">H", fhdr, 0x90, 700)
    struct.pack_into(">I", fhdr, 0x1E, len(elf_bytes))
    struct.pack_into(">I", fhdr, 0xEE, len(elf_bytes))

    # 10-byte Guardian BACKUP data record prefix
    rec_len = 10 + len(elf_bytes)
    drec = struct.pack(">HHIH", 0x1234, rec_len, 2, 0x0005) + elf_bytes

    return bytes(hdr) + _pack_chunk(bytes(tape)) + _pack_chunk(bytes(fhdr)) + _pack_chunk(drec) + b"\xff\xff\xff\xff"


def test_synthetic_pak_parse_extract_and_guards(tmp_path: Path) -> None:
    for hlen in (10, 0x36):
        raw = _build_synthetic_pak(hdr_len=hlen)
        assert is_tandem_pak(raw)
        arc = parse_tandem_pak(raw, source=f"syn_{hlen}.pak")
        assert arc.header_length == hlen
        assert len(arc.members) == 1
        m = arc.members[0]
        assert m.guardian_path == "$VOL1.SUBVOL.TESTELF"
        assert m.file_code == 700
        assert m.file_kind == "tnsr_mips32_elf"
        assert m.data[:4] == b"\x7fELF"

        elf = parse_tnsr_code700_elf(m.data, source=m.guardian_path)
        assert elf.machine == "EM_MIPS"
        assert elf.shnum == 2

        # Fixed guardian_pak_extractor backward-compat check
        legacy = list(iter_files(raw))
        assert len(legacy) == 1
        assert legacy[0].data == m.data
        assert legacy[0].file_code == 700

    arc = parse_tandem_pak(_build_synthetic_pak(0x36))
    out = tmp_path / "ext"
    files = extract_tandem_pak(arc, out)
    assert len(files) == 1
    assert (out / "VOL1" / "SUBVOL" / "TESTELF").read_bytes()[:4] == b"\x7fELF"

    with pytest.raises(TandemPakError, match="overwrite"):
        extract_tandem_pak(arc, out, overwrite=False)
    with pytest.raises(TandemPakError, match="ceiling"):
        extract_tandem_pak(arc, tmp_path / "tiny", max_total_bytes=8)
    sym = tmp_path / "sym"
    sym.symlink_to(out)
    with pytest.raises(TandemPakError, match="symlink"):
        extract_tandem_pak(arc, sym)

    # Code 100 helper
    c100 = parse_tns_code100(b"\x00\x12\x48\x00" + b"\x00" * 28 + b"MQM_INIT_ROUTINE\x00", source="syn.c100")
    assert "MQM_INIT_ROUTINE" in c100.sample_identifiers


def test_real_corpus_ic44753_if_present() -> None:
    if not IBM_RE_IC44753.is_file():
        pytest.skip("IBM-RE IC44753 not present")
    arc = read_tandem_pak(IBM_RE_IC44753)
    assert arc.header_length == 0x36
    assert arc.zlib_chunk_count == 1742
    assert len(arc.members) == 6
    by_name = {m.filename: m for m in arc.members}
    assert by_name["MQMLIBN"].file_code == 700
    assert by_name["MQMLIBN"].data[:4] == b"\x7fELF"
    elf = parse_tnsr_code700_elf(by_name["MQMLIBN"].data, source="MQMLIBN")
    assert elf.machine == "EM_MIPS"
    assert elf.shnum == 16
    assert elf.defined_func_count > 0

    proc = subprocess.run(
        [sys.executable, "-m", "ablation.tandem", "pak-info", str(IBM_RE_IC44753), "--summary-only"],
        check=True,
        capture_output=True,
        text=True,
    )
    assert proc.stderr == ""
    data = json.loads(proc.stdout)
    assert data["member_count"] == 6
