"""Tests for Windows NT Digital Alpha PE32 (0x0184) support in ablation.alpha."""
from __future__ import annotations

import json
import struct
import subprocess
import sys
import zipfile
from pathlib import Path

import pytest

from ablation.alpha import (
    IMAGE_FILE_MACHINE_ALPHA,
    AlphaPeError,
    is_alpha_pe,
    parse_alpha_pe,
)
from ablation.analyzers.binary_context import BinaryContext
from ablation.analyzers.window_analyzer import WindowAnalyzer

IBM_RE_ALPHA_ZIP = Path("/media/cowboy/research/IBM-RE/MQSeries-RarePlatforms/alphant2/U200084A.ZIP")


def _encode_alpha_mem(opcode: int, ra: int, rb: int, disp16: int) -> int:
    return ((opcode & 0x3F) << 26) | ((ra & 0x1F) << 21) | ((rb & 0x1F) << 16) | (disp16 & 0xFFFF)


def _encode_alpha_br(opcode: int, ra: int, disp21: int) -> int:
    return ((opcode & 0x3F) << 26) | ((ra & 0x1F) << 21) | (disp21 & 0x1FFFFF)


def _encode_alpha_jsr(ra: int, rb: int, subop: int = 1) -> int:
    return (0x1A << 26) | ((ra & 0x1F) << 21) | ((rb & 0x1F) << 16) | ((subop & 3) << 14)


def _build_synthetic_alpha_pe() -> bytes:
    """Construct a minimal Windows NT Alpha PE32 with .text, .rdata (IAT/exports), and .pdata."""
    img_base = 0x00400000
    buf = bytearray(0x800)
    # DOS header
    buf[0:2] = b"MZ"
    struct.pack_into("<I", buf, 0x3C, 0x80)
    # PE header at 0x80
    pe = 0x80
    buf[pe : pe + 4] = b"PE\x00\x00"
    struct.pack_into("<HHIIIHH", buf, pe + 4, IMAGE_FILE_MACHINE_ALPHA, 3, 0x35000000, 0, 0, 224, 0x0102)
    # Optional header at pe+24 (0x98)
    opt = pe + 24
    struct.pack_into("<H", buf, opt, 0x010B)  # PE32
    struct.pack_into("<I", buf, opt + 16, 0x1000)  # entry RVA
    struct.pack_into("<I", buf, opt + 28, img_base)
    struct.pack_into("<H", buf, opt + 68, 3)  # CUI subsystem
    struct.pack_into("<I", buf, opt + 92, 16)  # 16 data directories
    dd = opt + 96
    # Export dir at RVA 0x2080 (size 0x60), Import dir at RVA 0x2000 (size 0x28), Exception (.pdata) at RVA 0x3000 (size 40)
    struct.pack_into("<II", buf, dd + 0, 0x2080, 0x60)
    struct.pack_into("<II", buf, dd + 8, 0x2000, 0x28)
    struct.pack_into("<II", buf, dd + 24, 0x3000, 40)

    # 3 section headers at opt+224 (0x178)
    sec = opt + 224
    # .text: rva=0x1000 raw=0x200 size=0x200
    buf[sec : sec + 8] = b".text\x00\x00\x00"
    struct.pack_into("<IIIIIIHHI", buf, sec + 8, 0x20, 0x1000, 0x200, 0x200, 0, 0, 0, 0, 0x60000020)
    # .rdata: rva=0x2000 raw=0x400 size=0x200
    sec += 40
    buf[sec : sec + 8] = b".rdata\x00\x00"
    struct.pack_into("<IIIIIIHHI", buf, sec + 8, 0x120, 0x2000, 0x200, 0x400, 0, 0, 0, 0, 0x40000040)
    # .pdata: rva=0x3000 raw=0x600 size=0x200
    sec += 40
    buf[sec : sec + 8] = b".pdata\x00\x00"
    struct.pack_into("<IIIIIIHHI", buf, sec + 8, 40, 0x3000, 0x200, 0x600, 0, 0, 0, 0, 0x40000040)

    # .text at file offset 0x200 (VA 0x00401000):
    #   0x401000: ldah t0, 64(zero)        -> t0 = 0x00400000
    #   0x401004: ldl  t12, 0x2040(t0)     -> loads IAT slot 0x00402040 (KERNEL32.dll!ExitProcess)
    #   0x401008: jsr  ra, (t12)           -> resolved IAT import call
    #   0x40100c: bsr  ra, 0x401014        -> direct call to helper (disp21 = 1)
    #   0x401010: ret  zero, (ra), 1
    #   0x401014: ret  zero, (ra), 1       (helper proc)
    insns = [
        _encode_alpha_mem(0x09, 1, 31, 0x0040),
        _encode_alpha_mem(0x28, 27, 1, 0x2040),
        _encode_alpha_jsr(26, 27, 1),
        _encode_alpha_br(0x34, 26, 1),
        _encode_alpha_jsr(31, 26, 2),
        _encode_alpha_jsr(31, 26, 2),
    ]
    for i, w in enumerate(insns):
        struct.pack_into("<I", buf, 0x200 + i * 4, w)

    # .rdata at file offset 0x400 (RVA 0x2000):
    # Import descriptor at 0x2000 (file 0x400): ILT=0x2030, Name=0x2050, IAT=0x2040
    struct.pack_into("<IIIII", buf, 0x400, 0x2030, 0, 0, 0x2050, 0x2040)
    # ILT at 0x2030 (file 0x430) -> Hint/Name at 0x2060
    struct.pack_into("<II", buf, 0x430, 0x2060, 0)
    # IAT at 0x2040 (file 0x440)
    struct.pack_into("<II", buf, 0x440, 0x2060, 0)
    buf[0x450 : 0x450 + 13] = b"KERNEL32.dll\x00"
    struct.pack_into("<H", buf, 0x460, 1)
    buf[0x462 : 0x462 + 12] = b"ExitProcess\x00"

    # Export directory at 0x2080 (file 0x480): 1 export "HelperFunc" -> RVA 0x1014
    struct.pack_into("<IIHHIIIIIII", buf, 0x480, 0, 0, 0, 0, 0x20B0, 1, 1, 1, 0x20C0, 0x20C8, 0x20D0)
    buf[0x4B0 : 0x4B0 + 9] = b"test.dll\x00"
    struct.pack_into("<I", buf, 0x4C0, 0x1014)  # func RVA
    struct.pack_into("<I", buf, 0x4C8, 0x20D8)  # name RVA
    struct.pack_into("<H", buf, 0x4D0, 0)  # ordinal index
    buf[0x4D8 : 0x4D8 + 11] = b"HelperFunc\x00"

    # .pdata at file offset 0x600 (RVA 0x3000): 2 entries (20 B each)
    struct.pack_into("<IIIII", buf, 0x600, 0x00401000, 0x00401014, 0, 0, 0x00401000)
    struct.pack_into("<IIIII", buf, 0x614, 0x00401014, 0x00401018, 0, 0, 0x00401014)
    return bytes(buf)


def test_synthetic_alpha_pe_parse_and_core_integration(tmp_path: Path) -> None:
    raw = _build_synthetic_alpha_pe()
    assert is_alpha_pe(raw)
    img = parse_alpha_pe(raw, source="syn_alpha.exe")
    assert img.machine == IMAGE_FILE_MACHINE_ALPHA
    assert img.image_base == 0x00400000
    assert len(img.procedures) == 2
    assert img.procedures[1].name == "HelperFunc"
    assert len(img.imports) == 1
    assert img.imports[0].label == "KERNEL32.dll!ExitProcess"
    assert len(img.exports) == 1 and img.exports[0].name == "HelperFunc"

    inv = img.code_inventory()
    assert inv["total_instructions"] == 8
    assert inv["unknown_instructions"] == 0

    calls = img.call_sites()
    assert len(calls) == 2
    assert calls[0]["resolution"] == "iat_import"
    assert calls[0]["name"] == "KERNEL32.dll!ExitProcess"
    assert calls[1]["resolution"] == "direct"
    assert calls[1]["name"] == "HelperFunc"

    # BinaryContext + WindowAnalyzer integration
    bin_path = tmp_path / "syn_alpha.exe"
    bin_path.write_bytes(raw)
    ctx = BinaryContext.load_or_build(str(bin_path))
    assert ctx.arch == "alpha"
    assert ctx.base_va == 0x00400000
    assert ctx.exports.get("HelperFunc") == 0x00401014
    assert ctx.plt.get(0x00402040) == "KERNEL32.dll!ExitProcess"
    assert len(ctx.call_edges) == 2

    wa = WindowAnalyzer.from_path(str(bin_path))
    assert wa.arch == "alpha"
    dump = wa.dump_text(va=0x00401000, window=0x18, align_back=0)
    assert "IAT -> KERNEL32.dll!ExitProcess" in dump
    assert "HelperFunc" in dump

    with pytest.raises(AlphaPeError):
        parse_alpha_pe(b"not a pe")


def test_real_corpus_alphant2_pe32_if_present(tmp_path: Path) -> None:
    if not IBM_RE_ALPHA_ZIP.is_file():
        pytest.skip("IBM-RE alphant2 corpus not present")
    with zipfile.ZipFile(IBM_RE_ALPHA_ZIP) as zf:
        deinst = zf.read("winnt/nt_alpha/csd16/images/csd16_server/image/setupen/deinst.exe")
    out = tmp_path / "deinst.exe"
    out.write_bytes(deinst)

    ctx = BinaryContext.load_or_build(str(out))
    assert ctx.arch == "alpha"
    assert ctx.base_va == 0x00400000
    assert len(ctx.func_starts) >= 1280
    assert len(ctx.plt) == 321

    proc = subprocess.run(
        [sys.executable, "-m", "ablation.alpha", "pe-inventory", str(IBM_RE_ALPHA_ZIP)],
        check=True,
        capture_output=True,
        text=True,
    )
    assert proc.stderr == ""
    data = json.loads(proc.stdout)
    assert data["alpha_pe_count"] == 65
    assert data["total_instructions"] == 816920
    assert data["unknown_instructions"] == 0
    assert data["total_procedures"] == 5101
