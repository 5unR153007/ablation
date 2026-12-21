"""Regression and field verification tests for Session 113 (all 5 IBM-RE Session 112 tool gaps).

Covers ablation v3.2.0 closures:
  - S112-GAP-1: Pure-stdlib HP-UX/Linux Intel Itanium IA-64 (EM_IA_64=50) bundle decoder,
                .IA_64.unwind, .rela.plt/.bortext PLT, br.call edges, WindowAnalyzer, & CFG
  - S112-GAP-2: Static HP-UX PA-RISC 1.1 SOM parsing ($SHLIB_INFO$ empty/absent)
  - S112-GAP-3: Linux PPC64 BE ELFv1 ET_DYN .opd dereferencing & GNU ld lazy PLT stubs
  - S112-GAP-4: Pure-stdlib PKZIP Method 6 (Implode/Explode) decompressor & CLI
  - S112-GAP-5: AIX 3.2/4.1 low-VA XCOFF32 .debug/.data overwrite guard in WindowAnalyzer
"""
from __future__ import annotations

import json
import struct
from pathlib import Path

import pytest

from ablation import __version__
from ablation.analyzers.binary_context import BinaryContext
from ablation.analyzers.insn_ia64 import Ia64Decoder, is_ia64_elf, parse_ia64_elf
from ablation.analyzers.window_analyzer import WindowAnalyzer
from ablation.hpux.som import SomError, parse_som, read_som
from ablation.parsers.pkg_archives import (
    PkgArchiveError,
    explode_pkzip,
    extract_zip_archive,
    main_pkg,
    parse_zip_archive,
    read_zip_member_bytes,
)
from ablation.zoe_stem.partition_wrapper import preprocess_cfg_inverse_spine
from ablation.zoe_stem.re_pipeline import (
    _classify_cfg_insn,
    build_intra_function_cfg,
    collect_function_disasm,
)

IBM = Path("/media/cowboy/research/IBM-RE")
S112_STG = IBM / "analysis/session112/20261220T191500Z-rational-iaccess-powerfuncsim-xlc-lum-javaos2/staged"


def test_version_is_3_2_0():
    assert tuple(int(p) for p in __version__.split(".")[:3]) >= (3, 2, 0)


# ── S112-GAP-1: Intel Itanium IA-64 (EM_IA_64=50) ─────────────────────────────


def _pack_ia64_bundle(tmpl: int, s0: int, s1: int, s2: int) -> bytes:
    mask41 = (1 << 41) - 1
    s0 &= mask41
    s1 &= mask41
    s2 &= mask41
    lo = (tmpl & 0x1F) | (s0 << 5) | ((s1 & ((1 << 18) - 1)) << 46)
    hi = (s1 >> 18) | (s2 << 23)
    return struct.pack("<QQ", lo, hi)


def test_ia64_synthetic_bundle_decode_and_cfg_classification():
    # Template 0x11 = MIB with stop bit after slot 2
    # Slot 0 (M): nop.m (op=0, x3=0, x6=1 -> 1 << 27)
    # Slot 1 (I): mov r33 = b0 (op=0, x3=0, x6=0x31, r1=33, b2=0)
    # Slot 2 (B): br.call b0 = +0x40 (op=5, imm20b=4 -> target = bundle_va + 0x40)
    s0 = 1 << 27
    s1 = (0x31 << 27) | (33 << 6)
    s2 = (5 << 37) | (4 << 13)
    b0 = _pack_ia64_bundle(0x11, s0, s1, s2)

    # Second bundle: br.ret b0 (op=0, x6=0x21, qp=0) and predicated (p6) br.ret b0
    s2_ret = 0x21 << 27
    s1_pred_ret = (0x21 << 27) | 6
    b1 = _pack_ia64_bundle(0x13, s0, s1_pred_ret, s2_ret)

    dec = Ia64Decoder()
    ins0 = dec.decode_bundle(b0, 0x4040000)
    assert len(ins0) == 3
    assert ins0[0].mnemonic == "nop.m"
    assert ins0[1].mnemonic == "mov" and "b0" in ins0[1].op_str
    assert ins0[2].mnemonic == "br.call"
    assert ins0[2].is_call is True
    assert ins0[2].branch_target == 0x4040040

    ins1 = dec.decode_bundle(b1, 0x4040010)
    assert ins1[1].mnemonic == "br.ret" and ins1[1].is_ret is False and ins1[1].is_branch is True
    assert ins1[2].mnemonic == "br.ret" and ins1[2].is_ret is True

    # CFG classification checks
    assert _classify_cfg_insn("br.call", "b0 = 0x4040040") == (True, False, False, False)
    assert _classify_cfg_insn("brl.call", "b0 = 0x4040040") == (True, False, False, False)
    assert _classify_cfg_insn("br.ret", "b0") == (False, True, False, False)
    assert _classify_cfg_insn("br.ret", "(p6) b0") == (False, False, False, True)
    assert _classify_cfg_insn("br.cond", "(p7) 0x4040080") == (False, False, False, True)
    assert _classify_cfg_insn("br", "0x4040080") == (False, False, True, True)


@pytest.mark.skipif(not (IBM / "RationalTools/perl/hp11_ia64/5.6.1/perl").exists(), reason="IBM-RE corpus unavailable")
def test_ia64_hpux_perl_field_recovery():
    p561 = IBM / "RationalTools/perl/hp11_ia64/5.6.1/perl"
    p5002 = IBM / "RationalTools/perl/hp11_ia64/5.002/perl"
    raw = p561.read_bytes()
    assert is_ia64_elf(raw)

    img = parse_ia64_elf(raw, source=p561.name)
    assert img.unwind_count >= 1300
    assert len(img.plt) >= 400
    assert len(img.call_edges) >= 11000

    ctx = BinaryContext.build(str(p561))
    wa = WindowAnalyzer.from_path(str(p561))
    assert ctx.arch == "ia64" and wa.arch == "ia64"
    assert len(ctx.func_starts) >= 1350
    assert len(ctx.plt) >= 400
    assert len(ctx.call_edges) >= 11000
    assert len(ctx.strings) >= 2500
    assert "Perl_yyparse" in ctx.exports

    va = ctx.exports["Perl_yyparse"]
    lines, extra, _ = collect_function_disasm(wa, va, window=1024, arch="ia64")
    assert len(lines) >= 100
    assert "alloc" in lines[0]
    edges, ebb, sbb = build_intra_function_cfg(lines, extra_edges=extra)
    assert len(edges) >= 4
    callees = [nm for _, nm in ctx.callees_of(va) if nm]
    assert "Perl_safemalloc" in callees
    sp = preprocess_cfg_inverse_spine(
        {"func_addr": f"0x{va:x}", "cfg_edges": edges, "entry_block": ebb, "sink_block": sbb, "imports": callees[:16], "callees": callees[:16]}
    )
    assert sp["active_engines"] == 7

    ctx5002 = BinaryContext.build(str(p5002))
    assert ctx5002.arch == "ia64" and len(ctx5002.call_edges) >= 6500 and len(ctx5002.plt) >= 300


# ── S112-GAP-2: Static HP-UX PA-RISC 1.1 SOM ─────────────────────────────────


@pytest.mark.skipif(not (S112_STG / "trackA/gtar_hp").exists(), reason="Session 112 staged gtar_hp unavailable")
def test_static_hpux_som_gtar_hp_recovery():
    gp = S112_STG / "trackA/gtar_hp"
    som = read_som(gp)
    assert som.dynamic_header.get("static_linked") is True
    assert len(som.unwind) >= 600
    assert len(som.symbols) >= 3000

    ctx = BinaryContext.build(str(gp))
    wa = WindowAnalyzer.from_path(str(gp))
    assert ctx.arch == "pa-risc" and wa.arch == "pa-risc"
    assert len(ctx.func_starts) >= 1500
    assert len(ctx.exports) >= 1400
    # Session 123 (v3.7.0) filters 6,444 intra-function b,l ...,%r0 gotos; 2,923 true+tail calls (100% named).
    assert len(ctx.call_edges) >= 2800
    assert len(ctx.strings) >= 700
    assert "extract_archive" in ctx.exports

    va = ctx.exports["extract_archive"]
    lines, extra, _ = collect_function_disasm(wa, va, window=1024, arch="pa-risc")
    assert len(lines) >= 200
    edges, ebb, sbb = build_intra_function_cfg(lines, extra_edges=extra)
    assert len(edges) >= 10 and ebb != sbb
    callees = [nm for _, nm in ctx.callees_of(va) if nm]
    assert "decode_header" in callees


@pytest.mark.skipif(not (IBM / "RationalTools/perl/hp11_pa/5.6.1/perl").exists(), reason="IBM-RE corpus unavailable")
def test_dynamic_som_corrupted_dl_header_still_rejected():
    # Corrupting hdr_version in a dynamic SOM with non-empty $SHLIB_INFO$ must still raise SomError
    raw = bytearray((IBM / "RationalTools/perl/hp11_pa/5.6.1/perl").read_bytes())
    som = parse_som(bytes(raw), "perl_hp11_pa")
    tfile = som.exec_header["exec_tfile"]
    struct.pack_into(">I", raw, tfile, 0xDEADBEEF)
    with pytest.raises(SomError, match="unsupported dynamic-loader version"):
        parse_som(bytes(raw), "corrupted_dynamic_som")


# ── S112-GAP-3: Linux PPC64 BE ELFv1 .opd + Lazy PLT Stubs ───────────────────


@pytest.mark.skipif(not (S112_STG / "trackB/ppc64_libcwbodbc.so").exists(), reason="Session 112 staged ppc64_libcwbodbc.so unavailable")
def test_ppc64_be_elfv1_opd_and_lazy_plt_recovery():
    bp = S112_STG / "trackB/ppc64_libcwbodbc.so"
    ctx = BinaryContext.build(str(bp))
    wa = WindowAnalyzer.from_path(str(bp))

    assert ctx.arch == "ppc64" and wa.arch == "ppc64"
    assert len(ctx.plt) >= 580
    assert len(ctx.plt) == len(wa.plt)
    assert len(ctx.call_edges) >= 7000
    assert len(ctx.func_starts) >= 1150

    # Exports must be dereferenced from .opd (0xfb188..) to real .text code (0x2d860..0xc1420)
    va = ctx.exports["SQLConnect"]
    assert 0x2D860 <= va < 0xC1420
    lines, extra, _ = collect_function_disasm(wa, va, window=1024, arch="ppc64")
    assert len(lines) >= 150
    edges, ebb, sbb = build_intra_function_cfg(lines, extra_edges=extra)
    assert len(edges) >= 50 and ebb != sbb
    sp = preprocess_cfg_inverse_spine(
        {"func_addr": f"0x{va:x}", "cfg_edges": edges, "entry_block": ebb, "sink_block": sbb, "imports": [], "callees": []}
    )
    assert sp["active_engines"] == 7
    ch6 = sp["nielson_analysis_v1"]["ch6_worklist_telemetry"]
    assert ch6["exact_fixpoint_parity"] is True
    assert ch6["scc_3queue_iters"] < ch6["lifo_naive_iters"]


# ── S112-GAP-4: Pure-Stdlib PKZIP Method 6 (Implode / Explode) ───────────────


def test_explode_pkzip_guard_rejects_oversized_or_truncated():
    with pytest.raises(PkgArchiveError):
        explode_pkzip(b"", 0, 100)
    with pytest.raises(PkgArchiveError):
        explode_pkzip(b"\x00", 0, 10_000_000, max_bytes=1024)
    assert explode_pkzip(b"", 0, 0) == b""


@pytest.mark.skipif(not (IBM / "Java-OS2/javaos2.zip").exists(), reason="IBM-RE Java-OS2/javaos2.zip unavailable")
def test_pkzip_method6_javaos2_full_crc32_and_cli(tmp_path, capsys):
    zp = IBM / "Java-OS2/javaos2.zip"
    raw = zp.read_bytes()
    info = parse_zip_archive(raw, source=zp.name)
    assert info.member_count == 39
    assert info.implode_count == 10
    assert info.method_counts == {"implode": 10, "stored": 29}

    # Verify all 10 Method-6 Implode members (both flag 0x0 4K/2-tree and 0x6 8K/3-tree) CRC-32 cleanly
    for m in info.members:
        if m.compress_type == 6:
            payload = read_zip_member_bytes(raw, m.filename, verify_crc=True)
            assert len(payload) == m.file_size

    out_dir = tmp_path / "javaos2"
    extracted = extract_zip_archive(zp, out_dir, overwrite=True)
    assert len(extracted) == 39
    inst_ctx = BinaryContext.build(str(out_dir / "install.exe"))
    assert inst_ctx.arch == "x86_32"
    assert len(inst_ctx.func_starts) >= 300
    assert len(inst_ctx.call_edges) >= 800

    # CLI zip-info & zip-extract
    assert main_pkg(["zip-info", str(zp), "--limit", "5"]) == 0
    captured = json.loads(capsys.readouterr().out)
    assert captured["implode_count"] == 10 and captured["member_count"] == 39


# ── S112-GAP-5: AIX 3.2/4.1 Low-VA XCOFF32 .debug Overwrite Guard ───────────


@pytest.mark.skipif(not (S112_STG / "trackA/gtar_aix").exists(), reason="Session 112 staged gtar_aix unavailable")
def test_aix_xcoff32_low_va_text_not_clobbered_by_debug():
    bp = S112_STG / "trackA/gtar_aix"
    ctx = BinaryContext.build(str(bp))
    wa = WindowAnalyzer.from_path(str(bp))

    va = ctx.exports["extract_archive"]
    lines, extra, _ = collect_function_disasm(wa, va, window=1024, arch="ppc32")
    assert len(lines) >= 200
    assert "mflr" in lines[0]
    assert "stmw" in lines[1]
    edges, ebb, sbb = build_intra_function_cfg(lines, extra_edges=extra)
    assert len(edges) >= 30 and ebb != sbb

    # Also verify main@0x278 (previously clobbered by .data at vaddr=0!) disassembles real PPC32 prologue
    main_va = ctx.exports["main"]
    mlines, _, _ = collect_function_disasm(wa, main_va, window=256, arch="ppc32")
    assert len(mlines) >= 50
    assert "mflr" in mlines[0]
