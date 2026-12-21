"""Regression tests for Session 117 (ablation v3.4.0) closures of Session 116 tool gaps.

Covers:
  - S116-GAP-1: Solaris SPARC ET_REL .rela.text R_SPARC_WPLT30 / R_SPARC_WDISP30 call graphs & PLTs
  - S116-GAP-2: Stripped MSVC -Oy (FPO) Win32 PE32 validated E8 call-target discovery & FF 15/25 IAT calls
  - S116-GAP-3: OS/2 LX WindowAnalyzer PLT parity (BC == WA) & fixup-driven named OS/2 API call edges
  - S116-GAP-4: Win16 NE x86_16 relocation PLT parity (BC == WA) & named far-call/import edges
"""
from __future__ import annotations

import struct
from pathlib import Path
from types import SimpleNamespace

import pytest

from ablation import __version__
from ablation.analyzers.binary_context import BinaryContext
from ablation.analyzers.window_analyzer import WindowAnalyzer

S116_STG = Path(
    "/media/cowboy/research/IBM-RE/analysis/session116/"
    "20261221T110000Z-informixu2-iplsdk-ondemand-ibmlibs-mq-apex/staged"
)


# ---------------------------------------------------------------------------
# Pure unit tests (always run, zero external binary fixtures required)
# ---------------------------------------------------------------------------


def test_version_is_3_4_0():
    parts = tuple(int(x) for x in __version__.split(".")[:3])
    assert parts >= (3, 4, 0)


def test_sparc_et_rel_synthetic_wplt30_and_wdisp30():
    """Verify SPARC ET_REL R_SPARC_WPLT30 / R_SPARC_WDISP30 recover named internal & external calls."""
    ctx = BinaryContext()
    ctx.arch = "sparc"
    ctx.exports = {"ada_caller": 0x0, "ada_helper": 0x10}
    ctx.func_starts = [0x0, 0x10]

    # 8 big-endian SPARC words:
    # 0x00: save (0x9de3bfa0)
    # 0x04: call 0 (0x40000000) -> relocated via R_SPARC_WPLT30 to external XFree
    # 0x08: nop (0x01000000)
    # 0x0C: call 0 (0x40000000) -> relocated via R_SPARC_WDISP30 to internal .text ada_helper (0x10)
    # 0x10: save (0x9de3bfa0)
    # 0x14: call .+0 (0x40000000) -> unrelocated placeholder, must NOT create bogus self-edge
    # 0x18: nop (0x01000000)
    # 0x1C: ret (0x81c7e008)
    words = [0x9DE3BFA0, 0x40000000, 0x01000000, 0x40000000, 0x9DE3BFA0, 0x40000000, 0x01000000, 0x81C7E008]
    text_bytes = struct.pack(">8I", *words)
    text_sec = SimpleNamespace(name=".text", virtual_address=0, content=text_bytes)
    rel_ext = SimpleNamespace(
        section=text_sec,
        type="TYPE.SPARC_WPLT30",
        address=0x04,
        symbol=SimpleNamespace(name="XFree", value=0, section=None),
    )
    rel_int = SimpleNamespace(
        section=text_sec,
        type="TYPE.SPARC_WDISP30",
        address=0x0C,
        symbol=SimpleNamespace(name="ada_helper", value=0x10, section=text_sec),
    )
    fake_bin = SimpleNamespace(
        header=SimpleNamespace(file_type="FILE_TYPE.REL"),
        get_section=lambda nm: text_sec if nm == ".text" else None,
        relocations=[rel_ext, rel_int],
    )

    ctx._build_call_graph_sparc(b"", fake_bin)
    assert len(ctx.call_edges) == 2
    labels = [lbl for _, _, lbl in ctx.call_edges]
    assert labels == ["XFree", "ada_helper"]
    assert "XFree" in ctx.plt.values()
    assert ctx.func_starts == [0x0, 0x10]


def test_pe32_fpo_call_target_discovery_and_ff15_iat_calls():
    """Verify stripped MSVC -Oy FPO function discovery (no 55 8b ec) and FF 15 IAT call edges."""
    ctx = BinaryContext()
    ctx.arch = "x86_32"
    ctx.base_va = 0x400000
    ctx.exports = {"_pe_entry": 0x401000}
    iat_va = 0x402000
    ctx.plt = {iat_va: "KERNEL32.dll!CreateFileA"}

    # Construct synthetic .text at VA 0x401000 with ZERO `55 8b ec` prologues:
    # 0x00 (VA 0x401000): sub esp, 0x10 (83 ec 10); call 0x401020 (e8 18 00 00 00); call 0x401020 (e8 13 00 00 00); ret (c3); int3 padding (cc * 18)
    # 0x20 (VA 0x401020): push ebx (53); call dword ptr [0x402000] (ff 15 00 20 40 00); pop ebx (5b); ret (c3)
    code = bytearray(b"\xCC" * 0x40)
    code[0x00:0x03] = b"\x83\xEC\x10"
    code[0x03:0x08] = b"\xE8" + struct.pack("<i", 0x20 - 0x08)
    code[0x08:0x0D] = b"\xE8" + struct.pack("<i", 0x20 - 0x0D)
    code[0x0D] = 0xC3
    code[0x20] = 0x53
    code[0x21:0x27] = b"\xFF\x15" + struct.pack("<I", iat_va)
    code[0x27:0x29] = b"\x5B\xC3"

    sec = SimpleNamespace(characteristics=0x60000020, virtual_address=0x1000, content=bytes(code))
    fake_bin = SimpleNamespace(
        optional_header=SimpleNamespace(addressof_entrypoint=0x1000),
        sections=[sec],
        get_section=lambda nm: None,
    )

    ctx._extract_func_starts_pe(fake_bin)
    assert 0x401000 in ctx.func_starts
    assert 0x401020 in ctx.func_starts

    ctx._build_call_graph_pe(b"", fake_bin)
    iat_edges = [(o, t, l) for o, t, l in ctx.call_edges if l == "KERNEL32.dll!CreateFileA"]
    assert iat_edges == [(0x401020, iat_va, "KERNEL32.dll!CreateFileA")]
    direct_edges = [(o, t) for o, t, _ in ctx.call_edges if t == 0x401020]
    assert len(direct_edges) == 2


# ---------------------------------------------------------------------------
# Real IBM-RE Session 116 pinned binary verification tests
# ---------------------------------------------------------------------------


@pytest.mark.skipif(not (S116_STG / "trackD/apex_sparc_ada_etrel.o").is_file(), reason="IBM-RE S116 fixture absent")
def test_s116_gap1_real_sparc_et_rel():
    bp = S116_STG / "trackD/apex_sparc_ada_etrel.o"
    ctx = BinaryContext.build(str(bp))
    assert ctx.arch == "sparc"
    assert len(ctx.call_edges) == 713
    named = sum(1 for _, _, lbl in ctx.call_edges if lbl and not lbl.startswith("sub_"))
    assert named == 713
    assert len(ctx.plt) >= 200
    plt_names = set(ctx.plt.values())
    assert "XRotateWindowProperties" in plt_names
    assert "XFree" in plt_names
    assert "memcpy" in plt_names


@pytest.mark.skipif(not (S116_STG / "trackC/od_pe32_arsadm32.exe").is_file(), reason="IBM-RE S116 fixture absent")
def test_s116_gap2_real_msvc_fpo_pe32():
    for fname, min_funcs, min_edges, min_named in [
        ("trackC/od_pe32_arsadm32.exe", 2000, 20000, 3000),
        ("trackC/od_pe32_arsgui32.exe", 1800, 12000, 3000),
        ("trackC/od_pe32_arspdf.dll", 3000, 15000, 350),
    ]:
        bp = S116_STG / fname
        ctx = BinaryContext.build(str(bp))
        wa = WindowAnalyzer.from_path(str(bp))
        assert len(ctx.func_starts) >= min_funcs
        assert len(ctx.call_edges) >= min_edges
        named = sum(1 for _, _, lbl in ctx.call_edges if lbl and not lbl.startswith("sub_"))
        assert named >= min_named
        assert ctx.plt == wa.plt


@pytest.mark.skipif(not (S116_STG / "trackC/od_lx_arsgui.exe").is_file(), reason="IBM-RE S116 fixture absent")
def test_s116_gap3_real_os2_lx_plt_and_fixup_edges():
    bp = S116_STG / "trackC/od_lx_arsgui.exe"
    ctx = BinaryContext.build(str(bp))
    wa = WindowAnalyzer.from_path(str(bp))
    assert len(ctx.plt) == 234
    assert ctx.plt == wa.plt
    named = sum(1 for _, _, lbl in ctx.call_edges if lbl and not lbl.startswith("sub_"))
    assert named >= 4500
    assert any(lbl.startswith("PMWIN.") for _, _, lbl in ctx.call_edges)
    assert any(lbl.startswith("DOSCALLS.") for _, _, lbl in ctx.call_edges)


@pytest.mark.skipif(not (S116_STG / "trackC/od_ne_arsgui.exe").is_file(), reason="IBM-RE S116 fixture absent")
def test_s116_gap4_real_win16_ne_reloc_plt_and_edges():
    bp = S116_STG / "trackC/od_ne_arsgui.exe"
    ctx = BinaryContext.build(str(bp))
    wa = WindowAnalyzer.from_path(str(bp))
    assert len(ctx.plt) >= 400
    assert ctx.plt == wa.plt
    named = sum(1 for _, _, lbl in ctx.call_edges if lbl and not lbl.startswith("sub_"))
    assert named >= 1000
    assert any(lbl.startswith("USER.") for _, _, lbl in ctx.call_edges)
    assert any(lbl.startswith("GDI.") for _, _, lbl in ctx.call_edges)
    assert any(lbl.startswith("KERNEL.") for _, _, lbl in ctx.call_edges)
