"""Tests for the AArch64 labeled-taint tracker."""
import pytest

from ablation.analyzers.taint_tracker_arm64 import CLEAN, Finding, Taint, TaintEngine
from ablation.analyzers.isa_arm64 import FLAGS


def run(listing, taints=(("x0", "in"),)):
    eng = TaintEngine()
    for r, lbl in taints:
        eng.taint_register(r, lbl)
    from ablation.analyzers.insn_arm64 import from_listing
    eng.run(list(from_listing(listing)))
    return eng


def T(eng, r):
    return eng.state.get(r)


def kinds(eng):
    return [f.kind for f in eng.findings]


# ---------------------------------------------------------------------------
# Basic register propagation
# ---------------------------------------------------------------------------

def test_mov_propagates():
    e = run("mov x1, x0")
    assert T(e, "x1").labels == {"in"}


def test_mov_imm_clears():
    e = run("mov x0, #42")
    assert not T(e, "x0").tainted


def test_add_propagates():
    e = run("add x2, x0, x1")
    assert T(e, "x2").labels == {"in"}


def test_add_two_tainted_unions_labels():
    e = run("add x2, x0, x1", taints=(("x0", "a"), ("x1", "b")))
    assert T(e, "x2").labels == {"a", "b"}


def test_sub_propagates():
    e = run("sub x2, x0, #4")
    assert T(e, "x2").labels == {"in"}


def test_orr_with_xzr_is_copy():
    e = run("orr x1, xzr, x0")
    assert T(e, "x1").labels == {"in"}


def test_add_zero_is_copy():
    e = run("add x1, x0, #0")
    assert T(e, "x1").labels == {"in"}


# ---------------------------------------------------------------------------
# W-register zero-extension bound
# ---------------------------------------------------------------------------

def test_w_write_bounds_to_0xffffffff():
    e = run("add w1, w0, #0")
    assert T(e, "x1").bound == 0xFFFF_FFFF


def test_x_write_no_forced_bound():
    # x-form write: no implicit bound from zero-extension
    e = run("add x1, x0, x2")
    assert T(e, "x1").bound is None


def test_ldrb_bounds_to_0xff():
    e = run("""
        str x0, [sp, #-8]!
        ldrb w1, [sp]
    """)
    assert T(e, "x1").bound == 0xFF


def test_ldrh_bounds_to_0xffff():
    e = run("""
        str x0, [sp, #-8]!
        ldrh w1, [sp]
    """)
    assert T(e, "x1").bound == 0xFFFF


# ---------------------------------------------------------------------------
# and/tst bound semantics
# ---------------------------------------------------------------------------

def test_and_positive_mask_bounds():
    e = run("and x1, x0, #0xff")
    assert T(e, "x1").bound == 0xFF and T(e, "x1").tainted


def test_and_alignment_mask_no_bound():
    # 0xfffffffffffffff0 = alignment mask, top bit set -> no useful bound
    e = run("and x1, x0, #-16")
    assert T(e, "x1").bound is None


def test_and_zero_mask_bounds_zero():
    e = run("and x1, x0, #0")
    assert T(e, "x1").bound == 0


def test_and_propagates_taint():
    e = run("and x1, x0, #0xff")
    assert T(e, "x1").tainted


# ---------------------------------------------------------------------------
# Extension mnemonic bounds
# ---------------------------------------------------------------------------

def test_uxtb_bounds_to_0xff():
    e = run("uxtb x1, w0")
    assert T(e, "x1").bound == 0xFF


def test_uxth_bounds_to_0xffff():
    e = run("uxth x1, w0")
    assert T(e, "x1").bound == 0xFFFF


def test_uxtw_bounds_to_0xffffffff():
    e = run("uxtw x1, w0")
    assert T(e, "x1").bound == 0xFFFF_FFFF


def test_ubfx_extracts_bound():
    # ubfx x1, x0, #2, #4 -> bits 2-5 extracted, value in [0, 0xF]
    e = run("ubfx x1, x0, #2, #4")
    assert T(e, "x1").bound == 0xF


# ---------------------------------------------------------------------------
# Memory: store then load propagates
# ---------------------------------------------------------------------------

def test_store_load_same_slot_propagates():
    e = run("""
        str x0, [sp, #-8]!
        ldr x1, [sp]
    """)
    assert T(e, "x1").tainted


def test_load_clean_slot_is_clean():
    e = run("ldr x1, [sp]", taints=())
    assert not T(e, "x1").tainted


def test_load_with_pre_index_propagates():
    e = run("""
        str x0, [sp, #-8]!
        ldr x1, [sp, #0]
    """)
    assert T(e, "x1").tainted


# ---------------------------------------------------------------------------
# ldp/stp pair instructions + lr_slot tracking
# ---------------------------------------------------------------------------

def test_stp_lr_then_corrupt_fires_finding():
    e = run("""
        stp x29, x30, [sp, #-16]!
        str x0, [sp, #8]
        ldp x29, x30, [sp], #16
        ret
    """, taints=(("x0", "net"),))
    assert "tainted-overwrite-of-saved-lr" in kinds(e)
    assert "tainted-return-address" in kinds(e)


def test_stp_lr_clean_restore_no_finding():
    e = run("""
        stp x29, x30, [sp, #-16]!
        ldp x29, x30, [sp], #16
        ret
    """, taints=(("x0", "in"),))
    assert "tainted-return-address" not in kinds(e)


def test_ldp_loads_both_regs():
    e = run("""
        str x0, [sp, #-8]!
        str x0, [sp, #-8]!
        ldp x1, x2, [sp]
    """)
    assert T(e, "x1").tainted
    assert T(e, "x2").tainted


# ---------------------------------------------------------------------------
# Control-flow findings
# ---------------------------------------------------------------------------

def test_ret_via_tainted_lr():
    e = run("mov x30, x0\n ret")
    assert "tainted-return-address" in kinds(e)


def test_br_tainted_is_indirect_jump():
    e = run("br x0")
    assert "tainted-indirect-jump" in kinds(e)


def test_blr_tainted_is_indirect_call():
    e = run("blr x0")
    assert "tainted-indirect-call" in kinds(e)


def test_b_uncond_no_finding():
    e = run("b 0x1000")
    assert not kinds(e)


# ---------------------------------------------------------------------------
# Call ABI modeling
# ---------------------------------------------------------------------------

def test_bl_clobbers_caller_saved():
    e = run("mov x5, x0\n bl 0x5000")
    assert not T(e, "x5").tainted


def test_bl_preserves_callee_saved():
    e = run("mov x19, x0\n bl 0x5000")
    assert T(e, "x19").tainted


def test_bl_propagates_tainted_arg_to_return():
    e = run("bl 0x5000")
    assert T(e, "x0").tainted


def test_bl_clean_args_clean_return():
    e = run("mov x0, #0\n bl 0x5000", taints=(("x0", "in"),))
    assert not T(e, "x0").tainted


# ---------------------------------------------------------------------------
# Frame pointer tracking
# ---------------------------------------------------------------------------

def test_frame_pointer_alias_tracks_stores():
    e = run("""
        sub sp, sp, #32
        mov x29, sp
        str x0, [x29, #8]
        ldr x1, [sp, #8]
    """)
    assert T(e, "x1").tainted


def test_sp_writeback_pre_rebase():
    e = run("""
        str x0, [sp, #-8]!
        ldr x1, [sp]
    """)
    assert T(e, "x1").tainted


def test_sp_writeback_post_rebased():
    e = run("""
        str x0, [sp, #-8]!
        ldr x1, [sp]
        ldr x1, [sp], #8
    """)
    assert T(e, "x1").tainted


# ---------------------------------------------------------------------------
# Shift/extend modifier on source operand
# ---------------------------------------------------------------------------

def test_lsl_modifier_scales_bound():
    e = run("and x1, x0, #0xff\n add x2, x1, x1, lsl #2")
    # x1 bound=0xff; lsl #2 -> operand bound=0x3fc; add -> bound=0x3fc+0xff = bounded
    assert T(e, "x2").bound is not None


def test_uxtw_modifier_caps_bound():
    # xzr + uxtw(x0): only the modified operand is tainted, so result bounded to 0xFFFF_FFFF
    e = run("add x1, xzr, x0, uxtw")
    assert T(e, "x1").bound == 0xFFFF_FFFF


# ---------------------------------------------------------------------------
# Csel / cset
# ---------------------------------------------------------------------------

def test_csel_unions_both_branches():
    e = run("csel x2, x0, x1, eq", taints=(("x0", "a"), ("x1", "b")))
    assert T(e, "x2").labels == {"a", "b"}


def test_cset_bounded_to_1():
    e = run("cmp x0, #0\n cset x1, eq")
    # cset writes 0 or 1, always bounded
    assert T(e, "x1").bound == 1


# ---------------------------------------------------------------------------
# Unknown mnemonic: conservative propagation
# ---------------------------------------------------------------------------

def test_unknown_mnemonic_propagates_taint():
    e = run("frobble x1, x0, x2")
    assert T(e, "x1").tainted and "frobble" in e.unknown


# ---------------------------------------------------------------------------
# Multiple labels / label union
# ---------------------------------------------------------------------------

def test_labels_union_through_two_sources():
    e = run("add x2, x0, x1\n add x3, x2, x4",
            taints=(("x0", "net"), ("x1", "user"), ("x4", "disk")))
    assert T(e, "x3").labels == {"net", "user", "disk"}


# ---------------------------------------------------------------------------
# Syscall tracing (svc / x8 nr)
# ---------------------------------------------------------------------------

def test_svc_read_taints_x0():
    e = run("""
        mov x8, #63
        svc #0
    """, taints=())
    assert T(e, "x0").tainted


def test_svc_tainted_nr_fires_finding():
    e = run("""
        mov x8, x0
        svc #0
    """)
    assert "tainted-syscall-number" in kinds(e)


def test_svc_write_clean():
    e = run("""
        mov x8, #64
        svc #0
    """, taints=())
    # write syscall should not taint return
    assert not T(e, "x0").tainted


# ---------------------------------------------------------------------------
# Store-to-tainted-address finding
# ---------------------------------------------------------------------------

def test_str_to_tainted_address_fires():
    e = run("str x1, [x0]")
    assert "tainted-store-address" in kinds(e)


def test_ldr_from_tainted_address_fires():
    e = run("ldr x1, [x0]")
    assert "tainted-load-address" in kinds(e)


# ---------------------------------------------------------------------------
# fmov: FP copy does not track precision bound
# ---------------------------------------------------------------------------

def test_fmov_propagates_labels():
    e = run("fmov d0, x0")
    assert T(e, "v0").tainted


def test_fmov_back_to_gpr():
    e = run("fmov d0, x0\n fmov x1, d0")
    assert T(e, "x1").tainted


# ---------------------------------------------------------------------------
# ARM64TaintTracker.from_context & stripped-binary func_starts (R1a)
# ---------------------------------------------------------------------------

def _make_minimal_elf64_arm64(text_bytes: bytes, text_va: int = 0x401000, base_va: int = 0x400000) -> bytes:
    """Build a minimal valid little-endian AArch64 ELF64 with .text and .shstrtab."""
    import struct
    shstrtab = b"\x00.text\x00.shstrtab\x00"
    text_off = text_va - base_va  # 0x1000
    shstr_off = text_off + len(text_bytes)
    shoff = (shstr_off + len(shstrtab) + 7) & ~7
    buf = bytearray(shoff + 3 * 64)

    # ELF64 header
    e_ident = b"\x7fELF\x02\x01\x01" + b"\x00" * 9
    struct.pack_into(
        "<16sHHIQQQIHHHHHH",
        buf,
        0,
        e_ident,
        2,       # ET_EXEC
        183,     # EM_AARCH64
        1,       # EV_CURRENT
        text_va, # e_entry
        0,       # e_phoff
        shoff,   # e_shoff
        0,       # e_flags
        64,      # e_ehsize
        56,      # e_phentsize
        0,       # e_phnum
        64,      # e_shentsize
        3,       # e_shnum
        2,       # e_shstrndx
    )
    buf[text_off : text_off + len(text_bytes)] = text_bytes
    buf[shstr_off : shstr_off + len(shstrtab)] = shstrtab

    # Section 1: .text (SHT_PROGBITS=1, SHF_ALLOC|SHF_EXECINSTR=6)
    struct.pack_into(
        "<IIQQQQIIQQ",
        buf,
        shoff + 64,
        1,              # sh_name ".text"
        1,              # SHT_PROGBITS
        6,              # SHF_ALLOC | SHF_EXECINSTR
        text_va,        # sh_addr
        text_off,       # sh_offset
        len(text_bytes),# sh_size
        0, 0, 4, 0,
    )
    # Section 2: .shstrtab (SHT_STRTAB=3)
    struct.pack_into(
        "<IIQQQQIIQQ",
        buf,
        shoff + 128,
        7,              # sh_name ".shstrtab"
        3,              # SHT_STRTAB
        0,
        0,
        shstr_off,
        len(shstrtab),
        0, 0, 1, 0,
    )
    return bytes(buf)


def test_from_context_plt_exports_orientation_and_bounds():
    from types import SimpleNamespace
    from ablation.analyzers.taint_tracker_arm64 import ARM64TaintTracker

    ctx = SimpleNamespace(
        path=None,
        base_va=0x400000,
        text_start=0x401000,
        text_end=0x402000,
        plt={0x400800: "system", 0x400810: "recv"},
        exports={"main": 0x401000, "helper": 0x401100},
        func_starts=[0x400800, 0x401000, 0x401200, 0x403000],
    )
    tracker = ARM64TaintTracker.from_context(ctx)
    assert tracker._text_start == 0x401000
    assert tracker._text_end == 0x402000
    assert tracker._syms[0x400800] == "system"
    assert tracker._syms[0x400810] == "recv"
    assert tracker._syms[0x401000] == "main"
    assert tracker._syms[0x401100] == "helper"
    # PLT stubs (< text_start) and out-of-range starts (>= text_end) are excluded
    assert tracker._get_func_starts() == [0x401000, 0x401100, 0x401200]


def test_from_context_stripped_arm64_elf_uses_func_starts(tmp_path):
    import struct
    from types import SimpleNamespace
    from ablation.analyzers.taint_tracker_arm64 import ARM64TaintTracker

    # At 0x401000: bl 0x400800 (recv) ; bl 0x400810 (system) ; ret
    code = struct.pack("<III", 0x97fffe00, 0x97fffe03, 0xd65f03c0)
    elf_path = tmp_path / "stripped_arm64.elf"
    elf_path.write_bytes(_make_minimal_elf64_arm64(code, text_va=0x401000, base_va=0x400000))

    # Context mirrors BinaryContext: no text_start/text_end attributes, empty exports
    ctx = SimpleNamespace(
        path=str(elf_path),
        base_va=0x400000,
        plt={0x400800: "recv", 0x400810: "system"},
        exports={},
        func_starts=[0x400800, 0x401000],
    )
    tracker = ARM64TaintTracker.from_context(ctx)
    assert tracker._text_start == 0x401000
    assert tracker._text_end == 0x40100c
    assert tracker._get_func_starts() == [0x401000]

    findings = tracker.run()
    assert len(findings) == 1
    assert findings[0].func_va == 0x401000
    assert findings[0].sink_name == "system"
    assert findings[0].source_name == "recv"
    assert findings[0].severity == "CRITICAL"
    assert "x0" in findings[0].tainted_args


def test_from_context_synthetic_text_bounds_override(tmp_path):
    import struct
    from types import SimpleNamespace
    from ablation.analyzers.taint_tracker_arm64 import ARM64TaintTracker

    code = struct.pack("<III", 0x97fffe00, 0x97fffe03, 0xd65f03c0)
    elf_path = tmp_path / "override.elf"
    elf_path.write_bytes(_make_minimal_elf64_arm64(code + b"\x00" * 16, text_va=0x401000, base_va=0x400000))

    ctx = SimpleNamespace(
        path=str(elf_path),
        base_va=0x400000,
        text_start=0x401000,
        text_end=0x40100c,
        plt={0x400800: "recv", 0x400810: "system"},
        exports={},
        func_starts=[0x401000, 0x401010],
    )
    tracker = ARM64TaintTracker.from_context(ctx)
    assert tracker._text_start == 0x401000
    assert tracker._text_end == 0x40100c
    assert tracker._get_func_starts() == [0x401000]


@pytest.mark.parametrize("bin_name,exp_start,exp_end", [
    ("pll_cmd_line", 0x4019e0, 0x404dec),
    ("sfp_cmd_line", 0x401950, 0x4090c4),
])
def test_cern_emp_arm64_taint_from_context(bin_name, exp_start, exp_end):
    from pathlib import Path
    from ablation.analyzers.binary_context import BinaryContext
    from ablation.analyzers.taint_tracker_arm64 import ARM64TaintTracker

    p = Path(
        "/media/cowboy/research/CERN/Boutique/07-analysis-and-findings/analysis/"
        f"emp-rootfs/extracted/usr/local/bin/{bin_name}"
    )
    if not p.is_file():
        pytest.skip(f"CERN EMP binary not mounted: {p}")

    ctx = BinaryContext.load_or_build(str(p))
    tracker = ARM64TaintTracker.from_context(ctx)
    assert tracker._text_start == exp_start
    assert tracker._text_end == exp_end
    starts = tracker._get_func_starts()
    assert len(starts) >= 50
    assert all(exp_start <= va < exp_end for va in starts)
    intra = tracker.run()
    inter = tracker.run_interprocedural()
    assert isinstance(intra, list)
    assert isinstance(inter, list)
