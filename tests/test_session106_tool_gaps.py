"""Session 106 tool-gap closure regression tests (zero external binary dependencies).

Covers all 4 Ablation tool-gap fixes surfaced by IBM-RE Session 105:
  - GAP-1: Tru64 Alpha ECOFF defined .got symbol resolution in BinaryContext + WindowAnalyzer
  - GAP-2: XCOFF32 .data/.rodata/.text embedded string extraction (filtering opcode noise)
  - GAP-3: x86_16 bare-metal ROM trampoline & inline cs: jump-table CFG following
  - GAP-4: re_pipeline strings_in_func / strings_near(radius) & plausible-text guard
"""
from __future__ import annotations

import struct
from pathlib import Path

from ablation.analyzers.binary_context import (
    BinaryContext,
    _extract_embedded_text_strings_into,
    _is_plausible_text_string,
)
from ablation.analyzers.window_analyzer import WindowAnalyzer
from ablation.zoe_stem.partition_wrapper import preprocess_cfg_inverse_spine
from ablation.zoe_stem.re_pipeline import (
    ZoeReConfig,
    _extract_ctx_strings,
    build_intra_function_cfg,
    collect_function_disasm,
    triage_function,
)


def test_gap1_callees_of_preserves_resolved_edge_label_when_va_is_got_slot():
    ctx = BinaryContext()
    ctx.arch = "alpha"
    ctx.exports["TWS_SSL_connect"] = 0x120120E00
    # Simulate a defined-function .got slot VA whose call_edge already carries the symbol name
    ctx.call_edges = [
        (0x120120E00, 0x14003F850, "SSL_connect"),
        (0x120120E00, 0x14003F930, "SSL_get_current_cipher"),
        (0x120120E00, 0x14003FE20, "ERR_get_error"),
        # Anonymous fallback still resolves to hex
        (0x120120E00, 0x12010DCD0, "sub_00012010dcd0"),
    ]
    ctx._build_indices()
    callees = ctx.callees_of(0x120120E00)
    names = [nm for _, nm in callees]
    assert "SSL_connect" in names
    assert "SSL_get_current_cipher" in names
    assert "ERR_get_error" in names
    assert any(nm == "0x12010dcd0" for nm in names)


def test_gap2_embedded_text_string_extraction_and_opcode_noise_filter():
    # Real AIX/PowerPC XCOFF .text payload with copyright, traceback names, and opcode noise
    buf = (
        b"\x21\x48\x2a\x50\x4e\x00"  # "!H*PN" opcode coincidence (5 chars -> rejected)
        b"\x00\x00"
        b"VER1.2 LVL0.00\x00"
        b"7000 MICROCODE (C) COPYRIGHT IBM CORP. 1988, 1992\x00"
        b"xSvQzO\x00"  # alternating-case gibberish -> rejected
        b"AFG;~\x00"   # punctuation opcode noise -> rejected
        b"platform_decider\x00"
        b"init_tftp_read\x00"
        b"io_write_32\x00"
    )
    out = {}
    _extract_embedded_text_strings_into(buf, 0x1000, out, min_len=6)
    vals = set(out.values())
    assert "VER1.2 LVL0.00" in vals
    assert "7000 MICROCODE (C) COPYRIGHT IBM CORP. 1988, 1992" in vals
    assert "platform_decider" in vals
    assert "init_tftp_read" in vals
    assert "io_write_32" in vals
    assert "!H*PN" not in vals
    assert "xSvQzO" not in vals
    assert "AFG;~" not in vals
    assert _is_plausible_text_string("init_phandle_array")
    assert _is_plausible_text_string("$PnP")
    assert _is_plausible_text_string("PCIR")
    assert not _is_plausible_text_string("AFG;~")
    assert not _is_plausible_text_string("<UuE")


def test_gap3_x86_16_rom_trampoline_following_unlocks_7_of_7_engines():
    # Construct a tiny raw x86_16 Option ROM image:
    # 0x15: jmp 0x60  (followed by invalid data bytes at 0x18..0x5f)
    # 0x60: multi-branch routine with cmp/je/call/ret
    rom = bytearray(b"\xff" * 0x100)
    # Near jump at 0x15 -> 0x60: rel16 = 0x60 - 0x18 = 0x48 -> e9 48 00
    rom[0x15:0x18] = b"\xe9\x48\x00"
    # Body at 0x60:
    # 0x60: 55 (push bp); 89 e5 (mov bp, sp); 3c 05 (cmp al, 5); 74 06 (je 0x6d)
    # 0x67: e8 10 00 (call 0x7a); eb 05 (jmp 0x71)
    # 0x6d: b0 01 (mov al, 1); 5d (pop bp); c3 (ret)
    # 0x71: 31 c0 (xor ax, ax); 5d (pop bp); c3 (ret)
    body = bytes([
        0x55, 0x89, 0xE5, 0x3C, 0x05, 0x74, 0x06,
        0xE8, 0x10, 0x00, 0xEB, 0x04,
        0xB0, 0x01, 0x5D, 0xC3,
        0x31, 0xC0, 0x5D, 0xC3,
    ])
    rom[0x60:0x60 + len(body)] = body
    wa = WindowAnalyzer(bytes(rom), base_va=0)
    wa.arch = "x86_16"

    lines, extra_edges, meta = collect_function_disasm(wa, 0x15, window=64, arch="x86_16")
    assert meta["trampolines_followed"] == [{"from_va": "0x15", "to_va": "0x60"}]
    edges, entry_bb, sink_bb = build_intra_function_cfg(lines, extra_edges=extra_edges)
    assert entry_bb == "bb_15"
    assert any(u == "bb_15" and v == "bb_60" for u, v, _ in edges)
    spine = preprocess_cfg_inverse_spine({
        "func_addr": "0x15",
        "cfg_edges": edges,
        "entry_block": entry_bb,
        "sink_block": sink_bb,
        "imports": [],
        "callees": [],
    })
    assert spine["active_engines"] == 7


def test_gap3_x86_16_inline_cs_jump_table_recovery():
    # Construct a real-mode x86_16 switch function in segment base 0x100:
    # 0x100: push bp (55); mov bp, sp (89 e5); shl bx, 1 (d1 e3)
    # 0x105: jmp word ptr cs:[bx + 0x000a] (2e ff a7 0a 00) -> next insn table_va = 0x10a
    # seg_base = 0x10a - 0x000a = 0x100 (paragraph aligned!)
    # 0x10a..0x10f: 3 uint16 case offsets [0x10, 0x16, 0x1c] -> targets 0x110, 0x116, 0x11c
    rom = bytearray(0x200)
    prologue = bytes([0x55, 0x89, 0xE5, 0xD1, 0xE3, 0x2E, 0xFF, 0xA7, 0x0A, 0x00])
    rom[0x100:0x10A] = prologue
    struct.pack_into("<3H", rom, 0x10A, 0x0010, 0x0016, 0x001C)
    # 3 distinct case handlers ending in ret (c3)
    rom[0x110:0x116] = bytes([0xB0, 0x01, 0x5D, 0xC3, 0x90, 0x90])
    rom[0x116:0x11C] = bytes([0xB0, 0x02, 0x5D, 0xC3, 0x90, 0x90])
    rom[0x11C:0x122] = bytes([0xB0, 0x03, 0x5D, 0xC3, 0x90, 0x90])

    wa = WindowAnalyzer(bytes(rom), base_va=0)
    wa.arch = "x86_16"
    lines, extra_edges, meta = collect_function_disasm(wa, 0x100, window=128, arch="x86_16")
    jt = meta["jump_table"]
    assert jt is not None
    assert jt["dispatch_va"] == "0x105"
    assert jt["table_va"] == "0x10a"
    assert jt["seg_base"] == "0x100"
    assert jt["unique_targets"] == 3
    assert extra_edges == [(0x105, 0x110), (0x105, 0x116), (0x105, 0x11C)]

    edges, entry_bb, sink_bb = build_intra_function_cfg(lines, extra_edges=extra_edges)
    assert entry_bb == "bb_100"
    edge_pairs = {(u, v) for u, v, _ in edges}
    assert ("bb_100", "bb_110") in edge_pairs
    assert ("bb_100", "bb_116") in edge_pairs
    assert ("bb_100", "bb_11c") in edge_pairs


def test_gap4_re_pipeline_strings_in_func_and_filtered_strings_near(tmp_path: Path):
    dummy = tmp_path / "fw.bin"
    dummy.write_bytes(b"\x90" * 64)

    class _RealLikeCtx:
        sha256 = "1" * 64
        arch = "ppc32"
        plt = {}
        func_starts = [0x44E0, 0x5000]
        base_va = 0x0

        def name(self, va):
            return f"0x{va:x}"

        def callees_of(self, va):
            return []

        def strings_in_func(self, va):
            if va == 0x5000:
                return [(0x9000, "bootp_tftp_request")]
            return []

        def strings_near(self, va, radius=128):
            if va == 0x44E0:
                return [(0x44C6, "init_phandle_array"), (0x44D0, "AFG;~")]
            return []

    class _FakeWa:
        arch = "ppc32"
        data = b""

        def dump(self, va, window=512, align_back=0):
            return [f"0x{va:x}: nop", f"0x{va + 4:x}: blr"]

    ctx = _RealLikeCtx()
    wa = _FakeWa()

    # Exact strings_in_func recovery
    s_direct = _extract_ctx_strings(ctx, 0x5000)
    assert s_direct == ["bootp_tftp_request"]

    # Nearby fallback filters out opcode noise "AFG;~" while keeping real "init_phandle_array"
    tr = triage_function(dummy, va=0x44E0, config=ZoeReConfig(offline=True), ctx=ctx, wa=wa)
    assert tr["strings_sample"] == ["init_phandle_array"]
    assert tr["neural_verdict"]["semantic_anchors_count"] == 1
    assert tr["neural_verdict"]["sparse_evidence"] is False


def test_2026_multi_family_local_model_constellation_routing():
    from ablation.zoe_stem.model_constellation import (
        LOCAL_MODEL_CONSTELLATION,
        discover_constellation,
        select_cross_family_panel,
        select_model_for_role,
    )

    assert len(LOCAL_MODEL_CONSTELLATION) == 27
    sample_installed = [
        "gemma4:26b",
        "gemma4:e4b",
        "medgemma2:latest",
        "embeddinggemma-biomed:latest",
        "functiongemma:latest",
        "shieldgemma:2b",
        "qwen3-coder:30b",
        "qwen3-embedding:4b",
        "nemotron-3.5-decision:latest",
        "gpt-oss:20b",
        "molmo3:latest",
        "flint-1.1:latest",
        "granite4:3b",
    ]
    disc = discover_constellation(sample_installed, qwen4_online=True, qwen05_online=True)
    assert disc["installed_count"] == 15
    assert disc["vendor_count"] >= 7
    assert "Google" in disc["by_vendor"]
    assert "Alibaba" in disc["by_vendor"]
    assert "NVIDIA" in disc["by_vendor"]
    assert "OpenAI" in disc["by_vendor"]
    assert select_model_for_role("re_peer_consensus", sample_installed, exclude_vendor="Alibaba") == "gemma4:26b"
    assert select_model_for_role("decision_classifier", sample_installed) == "nemotron-3.5-decision:latest"
    assert select_model_for_role("code_re_moe", sample_installed, preferred_vendor="Alibaba") == "qwen3-coder:30b"
    assert select_model_for_role("biomedical_advisory", sample_installed) == "medgemma2:latest"
    assert select_model_for_role("vision_book_ocr", sample_installed, preferred_vendor="Ai2") == "molmo3:latest"
    assert select_model_for_role("safety_guardrail", sample_installed) == "shieldgemma:2b"
    assert select_model_for_role("tool_router", sample_installed) == "functiongemma:latest"

    panel = select_cross_family_panel(sample_installed, primary_vendor="Alibaba", panel_size=4)
    vendors = [p["vendor"] for p in panel]
    assert "Alibaba" not in vendors
    assert len(set(vendors)) == len(vendors) == 4
    assert "Google" in vendors and "NVIDIA" in vendors and "OpenAI" in vendors

