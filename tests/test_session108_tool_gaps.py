"""Session 108 regression and real-corpus tests for all 4 Session 107 tool-gap closures.

Covers:
  - GAP-1 & GAP-4A: HP-UX PA-RISC SOM PLT import recovery (type 0/3 without spurious
    external gate), SOM code-symbol propagation into BinaryContext & WindowAnalyzer,
    and 1-hop 24-byte SOM export-stub alias following in BinaryContext.callees_of().
  - GAP-2: AIX XCOFF32 .loader preservation across trailing .debug (flags=0xFFFFFFFF)
    and full-range LDREL 3-based l_symndx -> TOC -> glink stub PLT resolution in
    xcoff_parser.resolve_glink_plt(), BinaryContext._build_xcoff(), and WindowAnalyzer.
  - GAP-3: OpenVMS VAX $FIXUP$ IAF$L_GFIXOFF (offset 0x0C with version bits in 0x08),
    VAX shareable image (imgtype==2) transfer-vector target code-section promotion,
    and VAX call/ret/branch mnemonics in re_pipeline._classify_cfg_insn().
  - GAP-4B & GAP-4C: DEC Alpha Windows NT PE32 (0x0184) ldah+lda string cross-reference
    indexing in BinaryContext._build_alpha_pe(), plus peer_max_active_b / peer_max_total_b
    CPU RAM budget controls in model_constellation, ZoeReConfig, and CLI zoe-re.
"""
from __future__ import annotations

import struct
from pathlib import Path
from types import SimpleNamespace

import pytest

from ablation.analyzers.binary_context import BinaryContext
from ablation.analyzers.window_analyzer import WindowAnalyzer
from ablation.core.xcoff_parser import (
    STYP_DATA,
    STYP_LOADER,
    STYP_TEXT,
    XCOFF32_MAGIC,
    parse as xcoff_parse,
    resolve_glink_plt,
)
from ablation.vms.image import VmsSection, _parse_vax_ihf
from ablation.zoe_stem.model_constellation import select_model_for_role
from ablation.zoe_stem.re_pipeline import (
    ZoeReConfig,
    _classify_cfg_insn,
    build_intra_function_cfg,
)

S107_INP = Path(
    "/media/cowboy/research/IBM-RE/analysis/session107/"
    "20261220T032500Z-ghostscript6isa-mqrare-wince-aix-os2/inputs"
)
HAS_S107 = S107_INP.is_dir()


# ---------------------------------------------------------------------------
# Synthetic Unit Tests (always run on any host, zero external corpus needed)
# ---------------------------------------------------------------------------


def _build_synthetic_xcoff32_with_debug_sentinel() -> bytes:
    """Build a minimal valid XCOFF32 binary with:
      - .text at 0x10000100: caller BL to glink stub + AIX glink stub (lwz r12, +48(r2); stw r2, 20(r1); ...)
      - .data at 0x20000000: TOC at 0x20000100, slot at 0x20000130 (disp +48)
      - .loader: 1 import symbol ('fprintf'), 1 LDREL (l_symndx=3 -> LDSYM[0]) at 0x20000130
      - .debug: flags=0xFFFFFFFF, size=0 (reproduces vintage AIX 3.x .debug sentinel bug)
    """
    text_va = 0x10000100
    data_va = 0x20000000
    toc_va = 0x20000100
    slot_va = toc_va + 48  # 0x20000130

    # .text:
    #   +0x00: bl +0x10 (calls glink at 0x10000110) -> 0x48000011
    #   +0x04: nop (0x60000000)
    #   +0x08: blr (0x4e800020)
    #   +0x0c: nop
    #   +0x10: lwz r12, 48(r2)   -> 0x81820030
    #   +0x14: stw r2, 20(r1)    -> 0x90410014
    #   +0x18: lwz r0, 0(r12)    -> 0x800c0000
    #   +0x1c: lwz r2, 4(r12)    -> 0x804c0004
    #   +0x20: mtctr r0          -> 0x7c0903a6
    #   +0x24: bctr              -> 0x4e800420
    text_bytes = struct.pack(
        ">10I",
        0x48000011,
        0x60000000,
        0x4E800020,
        0x60000000,
        0x81820030,
        0x90410014,
        0x800C0000,
        0x804C0004,
        0x7C0903A6,
        0x4E800420,
    )
    data_bytes = b"\x00" * 0x200

    # Build .loader section (32-byte header + 1x24-byte LDSYM + 1x12-byte LDREL + import table)
    imp_table = b"\x00\x00\x00/usr/lib\x00libc.a\x00shr.o\x00"
    impoff = 32 + 24 + 12
    stoff = impoff + len(imp_table)
    ldhdr = struct.pack(">8I", 1, 1, 1, len(imp_table), 2, impoff, 0, stoff)
    ldsym = b"fprintf\x00" + struct.pack(">IHBBII", 0, 0, 0x40, 10, 1, 0)
    ldrel = struct.pack(">IiHH", slot_va, 3, 0x001F, 2)  # l_symndx=3 -> LDSYM[0] ('fprintf')
    ldr_bytes = ldhdr + ldsym + ldrel + imp_table

    # XCOFF32 header (20B) + aouthdr (72B) + 4 section headers (4*40B = 160B) = 252B -> pad to 0x100
    fhdr_sz = 20
    opthdr_sz = 72
    nscns = 4
    text_off = 0x100
    data_off = text_off + len(text_bytes)
    ldr_off = data_off + len(data_bytes)

    filehdr = struct.pack(">HHIIIHH", XCOFF32_MAGIC, nscns, 0, 0, 0, opthdr_sz, 0x100F)
    # aouthdr: magic(H) vstamp(H) tsize(I) dsize(I) bsize(I) entry(I) text_start(I) data_start(I) toc(I) + pad
    opthdr = struct.pack(
        ">HHIIIIIII",
        0x010B,
        1,
        len(text_bytes),
        len(data_bytes),
        0,
        text_va,
        text_va,
        data_va,
        toc_va,
    ) + b"\x00" * (opthdr_sz - 32)

    def scnhdr(name: bytes, va: int, sz: int, foff: int, flags: int) -> bytes:
        return struct.pack(">8sIIIIIIHHI", name.ljust(8, b"\x00"), va, va, sz, foff, 0, 0, 0, 0, flags)

    scns = b"".join([
        scnhdr(b".text", text_va, len(text_bytes), text_off, STYP_TEXT),
        scnhdr(b".data", data_va, len(data_bytes), data_off, STYP_DATA),
        scnhdr(b".loader", 0, len(ldr_bytes), ldr_off, STYP_LOADER),
        scnhdr(b".debug", 0, 0, 0, 0xFFFFFFFF),  # vintage AIX 3.x sentinel
    ])
    header = filehdr + opthdr + scns
    assert len(header) <= text_off
    return header.ljust(text_off, b"\x00") + text_bytes + data_bytes + ldr_bytes


def test_gap2_synthetic_xcoff32_debug_sentinel_and_glink_plt(tmp_path: Path):
    raw = _build_synthetic_xcoff32_with_debug_sentinel()
    p = tmp_path / "synth_aix.xcoff"
    p.write_bytes(raw)

    xb = xcoff_parse(p, raw)
    assert len(xb.loader_data) > 0, "trailing .debug flags=0xFFFFFFFF must not clobber .loader"
    assert [s.name for s in xb.imports] == ["fprintf"]

    glink = resolve_glink_plt(xb)
    assert glink == {0x10000110: "fprintf"}

    ctx = BinaryContext.build(str(p))
    assert ctx.plt.get(0x10000110) == "fprintf"
    callees = ctx.callees_of(0x10000100)
    assert any(va == 0x10000110 and lbl == "fprintf" for va, lbl in callees)

    wa = WindowAnalyzer.from_path(str(p))
    assert wa.plt.get(0x10000110) == "fprintf"


def test_gap1_stub_alias_callees_and_cycle_safety():
    ctx = BinaryContext()
    ctx.exports = {"foo": 0x1000, "bar": 0x3000}
    ctx.plt = {0x4000: "printf"}
    ctx.func_starts = [0x1000, 0x2000, 0x3000]
    ctx.call_edges = [
        (0x1000, 0x2000, "foo"),
        (0x2000, 0x3000, "bar"),
        (0x2000, 0x4000, "printf"),
    ]
    ctx._stub_aliases = {0x1000: 0x2000, 0x9999: 0x9999}
    ctx._build_indices()

    got = ctx.callees_of(0x1000)
    assert got == [(0x3000, "bar"), (0x4000, "printf")]
    assert ctx.callees_of(0x9999) == []


def test_gap3_synthetic_vax_ihf_version_in_0x08_and_gfixoff_in_0x0c():
    # Build synthetic VAX $FIXUP$ section where 0x08=0x00010040 (version=1, size=0x40)
    # and 0x0C=0x00000040 (gfixoff=0x40), with 2 G-fixups for library index 1.
    raw = bytearray(0x200)
    struct.pack_into("<6I", raw, 0x08, 0x00010040, 0x40, 0x180, 0x100, 0x120, 2)
    # G-fixup block at 0x40: count=2, shl_idx=1, two symvec offsets (0x370, 0x380)
    struct.pack_into("<4I", raw, 0x40, 2, 1, 0x370, 0x380)
    # Shareable image list at 0x120: entry 0 (SELF), entry 1 (MQMCS)
    raw[0x120 + 0x18] = 4
    raw[0x120 + 0x19 : 0x120 + 0x1D] = b"SELF"
    raw[0x120 + 64 + 0x18] = 5
    raw[0x120 + 64 + 0x19 : 0x120 + 64 + 0x1E] = b"MQMCS"

    sec = VmsSection(
        index=0,
        name="$FIXUP$",
        vaddr=0xC2C00,
        size=len(raw),
        file_offset=0,
        file_size=len(raw),
        vbn=1,
        flags=0x0200040A,
        section_type=2,
        is_code=False,
        is_writable=True,
        is_demand_zero=False,
        is_fixup=True,
        is_vector=False,
        is_shareable_ref=False,
        shareable_name="",
    )
    imps = _parse_vax_ihf(bytes(raw), sec, ("MQMCS",))
    assert len(imps) == 2
    assert imps[0].slot_va == 0xC2C48
    assert imps[0].label == "MQMCS+0x370"
    assert imps[1].slot_va == 0xC2C4C
    assert imps[1].label == "MQMCS+0x380"


def test_gap3_vax_cfg_mnemonics():
    for call_m in ("calls", "callg", "jsb", "bsbb", "bsbw"):
        is_call, is_ret, is_uncond, is_br = _classify_cfg_insn(call_m, "#2, 0x1000")
        assert (is_call, is_ret, is_uncond, is_br) == (True, False, False, False), call_m

    for ret_m in ("ret", "rsb", "rei"):
        is_call, is_ret, is_uncond, is_br = _classify_cfg_insn(ret_m, "")
        assert (is_call, is_ret, is_uncond, is_br) == (False, True, False, False), ret_m

    for uncond_m in ("brb", "brw"):
        is_call, is_ret, is_uncond, is_br = _classify_cfg_insn(uncond_m, "0x1020")
        assert (is_call, is_ret, is_uncond, is_br) == (False, False, True, True), uncond_m

    for cond_m in ("beql", "bneq", "blss", "bgeq", "blbc", "blbs", "aobleq", "sobgtr", "casel", "bbc", "bbs"):
        is_call, is_ret, is_uncond, is_br = _classify_cfg_insn(cond_m, "0x1040")
        assert (is_call, is_ret, is_uncond, is_br) == (False, False, False, True), cond_m

    # Verify intra-function CFG splits cleanly on VAX calls/branches/rsb without dropping fallthrough
    vax_lines = [
        "0x1000: .entry_mask ^m<r2,r3>",
        "0x1002: calls    #2, 0x2000",
        "0x1009: tstl     r0",
        "0x100b: beql     0x1018",
        "0x100d: jsb      0x3000",
        "0x1013: brb      0x101a",
        "0x1018: clrl     r0",
        "0x101a: rsb",
    ]
    edges, entry_bb, _ = build_intra_function_cfg(vax_lines)
    assert entry_bb == "bb_1000"
    assert ("bb_1000", "bb_1018", 1.0) in edges
    assert ("bb_1000", "bb_100d", 1.0) in edges
    assert ("bb_100d", "bb_101a", 1.0) in edges


def test_gap4_constellation_peer_max_total_b_and_cli():
    installed = ["gemma4:26b", "gemma4:12b", "gemma4:e4b", "ministral-3:8b", "granite4:3b"]
    # Uncapped selects strongest installed non-Alibaba MoE peer
    assert select_model_for_role("re_peer_consensus", installed, exclude_vendor="Alibaba") == "gemma4:26b"
    # Capped at 10B total parameters excludes 26B/12B and selects compact <=8B CPU-friendly peer
    pick_10 = select_model_for_role(
        "re_peer_consensus", installed, exclude_vendor="Alibaba", max_total_b=10.0
    )
    assert pick_10 in ("ministral-3:8b", "gemma4:e4b")
    # Capped at 10B on Google-only set selects gemma4:e4b over gemma4:26b and gemma4:12b
    assert select_model_for_role(
        "re_peer_consensus", ["gemma4:26b", "gemma4:12b", "gemma4:e4b"], exclude_vendor="Alibaba", max_total_b=10.0
    ) == "gemma4:e4b"
    # Capped at 4B total selects IBM Granite 4 3B
    assert select_model_for_role(
        "re_peer_consensus", installed, exclude_vendor="Alibaba", max_total_b=4.0
    ) == "granite4:3b"

    cfg = ZoeReConfig(auto_select_peer=True, peer_max_active_b=8.0, peer_max_total_b=10.0)
    assert cfg.peer_max_active_b == 8.0
    assert cfg.peer_max_total_b == 10.0


# ---------------------------------------------------------------------------
# Real Pinned IBM-RE Session 107 Integration Tests (auto-skipped if absent)
# ---------------------------------------------------------------------------


@pytest.mark.skipif(not HAS_S107, reason="IBM-RE Session 107 corpus not mounted")
def test_real_gap1_hpux_som_ondemand_and_ghostscript():
    ars = BinaryContext.build(str(S107_INP / "ondemand_hpux_arssockd"))
    assert len(ars.plt) >= 230
    assert len(ars.exports) >= 1800
    assert "ArcCS_ServerUnifiedLogin" in ars.exports
    assert "strcpy" in ars.plt.values()

    arsdb = BinaryContext.build(str(S107_INP / "ondemand_hpux_arsdb"))
    assert len(arsdb.plt) >= 135
    assert len(arsdb.exports) >= 340
    assert "sqle_activate_db_api" in arsdb.plt.values()

    gs = BinaryContext.build(str(S107_INP / "gs_hp_parisc_som"))
    assert len(gs.plt) >= 116
    assert len(gs.exports) >= 1600
    # Session 123 (v3.7.0) filters intra-function b,l ...,%r0 gotos; scan_binary_token has 24 true calls.
    assert len(gs.callees_of(0x5AA88)) >= 20  # scan_binary_token export stub -> body
    zbf_callees = [lbl for _, lbl in gs.callees_of(0x2BC10)]
    assert "dict_int_param" in zbf_callees
    assert "dict_lookup" in zbf_callees


@pytest.mark.skipif(not HAS_S107, reason="IBM-RE Session 107 corpus not mounted")
def test_real_gap2_aix_xcoff32_glink_and_pad_loader():
    stunnel = BinaryContext.build(str(S107_INP / "expedite_stunnel_aix"))
    assert len(stunnel.plt) >= 110
    assert "pthread_init" in stunnel.plt.values()
    assert "syslog" in stunnel.plt.values()

    devscan = BinaryContext.build(str(S107_INP / "devscan_v160_aix"))
    assert len(devscan.plt) >= 60
    named_edges = sum(1 for _, _, lbl in devscan.call_edges if lbl and not lbl.startswith("0x"))
    assert named_edges >= 3500

    gs_aix = BinaryContext.build(str(S107_INP / "gs_aix_xcoff32"))
    assert len(gs_aix.plt) >= 110
    assert "atexit" in gs_aix.plt.values()
    assert "fprintf" in gs_aix.plt.values()


@pytest.mark.skipif(not HAS_S107, reason="IBM-RE Session 107 corpus not mounted")
def test_real_gap3_openvms_vax_fixups_and_shareable_edges():
    mqml = BinaryContext.build(str(S107_INP / "mq_decvax_MQML.EXE"))
    assert len(mqml.plt) >= 175
    kqi_labels = [lbl for _, lbl in mqml.callees_of(0x3FA88)]
    assert "MQMCS+0x370" in kqi_labels
    assert "DECC$SHR+0x6a8" in kqi_labels

    mqmcs = BinaryContext.build(str(S107_INP / "mq_decvax_MQMCS_R.EXE"))
    assert len(mqmcs.func_starts) >= 800
    assert len(mqmcs.plt) >= 170
    assert len(mqmcs.call_edges) >= 5000

    amqsdlq = BinaryContext.build(str(S107_INP / "mq_decvax_AMQSDLQ.EXE"))
    assert len(amqsdlq.plt) == 50
    assert len(amqsdlq.call_edges) >= 680


@pytest.mark.skipif(not HAS_S107, reason="IBM-RE Session 107 corpus not mounted")
def test_real_gap4_alpha_pe32_string_xrefs():
    ctx = BinaryContext.build(str(S107_INP / "mq_alphant_deinst.exe"))
    total_xrefs = sum(len(v) for v in ctx._str_xref_idx.values())
    assert total_xrefs >= 80
    s_4042f0 = [s for _, s in ctx.strings_in_func(0x4042F0)]
    assert any(".lnk" in s for s in s_4042f0)
    s_403220 = [s for _, s in ctx.strings_in_func(0x403220)]
    assert any("csdship.log" in s for s in s_403220)
    assert any("SOFTWARE\\IBM" in s for s in s_403220)
