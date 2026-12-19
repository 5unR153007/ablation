"""Session 104 regression & proof tests for all 4 IBM-RE tool gap closures:

- Gap #1: WindowAnalyzer SGI IRIX MIPS-IV N32 (`EF_MIPS_ABI2` / `CS_MODE_MIPS64`)
- Gap #2: WindowAnalyzer Motorola m88k dispatch (`M88kDecoder`, ELF32 BE + BCS COFF)
- Gap #3: PA-RISC `b ,l ...,rp` call fallthrough, `cmpb`/`cmpib` branches, SOM export-stub
          traversal, and m88k `.n` delay-slot classification in `build_intra_function_cfg`
- Gap #4: HP-UX SOM `$DEBUG$` & OS/2 NE/LX ordinal symbol enrichment plus Sparse-Evidence
          and Label-Permutation Invariance guards in `triage_function`
"""
from __future__ import annotations

import math
import struct
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from ablation.analyzers.cfg_builder import BasicBlock, CFG
from ablation.analyzers.insn_m88k import M88kDecoder
from ablation.analyzers.window_analyzer import (
    WindowAnalyzer,
    _elf_arch,
    _is_mips64_elf_isa,
)
from ablation.zoe_stem.re_pipeline import (
    ZoeReConfig,
    _classify_cfg_insn,
    build_intra_function_cfg,
    triage_function,
)

IBM_S103_INP = Path(
    "/media/cowboy/research/IBM-RE/analysis/session103/"
    "20261218T221000Z-zoe-ablation-7engine-ibm-re/input"
)


def _make_synthetic_mips_elf(e_flags: int, code_words: list[int]) -> bytes:
    """Build a minimal valid ELF32 MSB EM_MIPS image with .text at 0x10000."""
    ehdr_size = 52
    phdr_size = 32
    text_off = 0x100
    text_va = 0x10000
    code = b"".join(struct.pack(">I", w) for w in code_words)
    ehdr = struct.pack(
        ">16sHHIIIIIHHHHHH",
        b"\x7fELF\x01\x02\x01" + b"\x00" * 9,
        2,          # ET_EXEC
        8,          # EM_MIPS
        1,          # EV_CURRENT
        text_va,    # e_entry
        ehdr_size,  # e_phoff
        0,          # e_shoff
        e_flags,    # e_flags
        ehdr_size,
        phdr_size,
        1,          # e_phnum
        40,
        0,
        0,
    )
    phdr = struct.pack(
        ">IIIIIIII",
        1,          # PT_LOAD
        text_off,
        text_va,
        text_va,
        len(code),
        len(code),
        5,          # PF_R | PF_X
        0x1000,
    )
    pad = b"\x00" * (text_off - len(ehdr) - len(phdr))
    return ehdr + phdr + pad + code


def test_gap1_mips_n32_eflags_detection_and_sd_decode():
    # addiu $sp, $sp, -0x680; sd $gp, 0x5c8($sp); sd $ra, 0x5c0($sp)
    words = [0x27BDFF80, 0xFFBC05C8, 0xFFBF05C0]
    n32_elf = _make_synthetic_mips_elf(0x30000024, words)  # MIPS-IV + EF_MIPS_ABI2
    o32_elf = _make_synthetic_mips_elf(0x00000004, words)  # MIPS-I O32

    assert _is_mips64_elf_isa(n32_elf) is True
    assert _is_mips64_elf_isa(o32_elf) is False

    wa = WindowAnalyzer(n32_elf, base_va=0x10000)
    wa._sections = [(0x10000, 0x100, len(words) * 4)]
    lines = wa.dump(0x10000, window=12, align_back=0)
    assert len(lines) == 3
    assert "addiu" in lines[0]
    assert "sd" in lines[1]
    assert "sd" in lines[2]


def test_gap2_m88k_arch_detection_and_standalone_decoder():
    # Minimal ELF32 MSB EM_88K header
    elf_m88k = b"\x7fELF\x01\x02\x01" + b"\x00" * 9 + struct.pack(">HH", 2, 5) + b"\x00" * 32
    assert _elf_arch(elf_m88k) == "m88k"
    # Minimal M88K BCS COFF header (magic 0x016D)
    coff_m88k = struct.pack(">H", 0x016D) + b"\x00" * 24
    assert _elf_arch(coff_m88k) == "m88k"

    dec = M88kDecoder()
    # Real MC88100 words from dx_m88k_dxencode: subu r31,r31,0x250 (0x67ff0250) and jmp r1 (0xf400c001)
    ins0 = dec.decode_word(0x67FF0250, 0x100F20)
    assert ins0.mnemonic == "subu"
    assert "r31" in ins0.op_str
    ins_ret = dec.decode_word(0xF400C001, 0x100F24)
    assert ins_ret.is_return is True


def test_gap3_parisc_and_m88k_cfg_classification_and_fallthrough():
    # PA-RISC call vs unconditional jump vs compare-and-branch vs return
    assert _classify_cfg_insn("b", ",l 0x10078,rp") == (True, False, False, False)
    assert _classify_cfg_insn("b", ",l,n 0x298f4,r0") == (False, False, True, True)
    assert _classify_cfg_insn("cmpb", ",<>,n r31,r0,0x298e4") == (False, False, False, True)
    assert _classify_cfg_insn("cmpib", ",<>,n 0,r22,0x298c4") == (False, False, False, True)
    assert _classify_cfg_insn("bv", ",n r0(rp)") == (False, True, False, False)
    assert _classify_cfg_insn("be", ",n 0(sr0,rp)") == (False, True, False, False)

    # Motorola m88k delay-slot .n variants
    assert _classify_cfg_insn("bsr.n", "0x100c38") == (True, False, False, False)
    assert _classify_cfg_insn("br.n", "0x100f80") == (False, False, True, True)
    assert _classify_cfg_insn("bcnd.n", "eq0,r2,0x100fa0") == (False, False, False, True)
    assert _classify_cfg_insn("jmp.n", "r1") == (False, True, False, False)

    # End-to-end PA-RISC export stub -> body + call fallthrough + cmpb diamond CFG
    sample = [
        "0x1000: b        ,l 0x1018,rp",
        "0x1004: nop      ",
        "0x1008: be       ,n 0(sr0,rp)",
        "0x1018: stw      rp,-14(sp)",
        "0x101c: b        ,l 0x9000,rp",
        "0x1020: nop      ",
        "0x1024: cmpb     ,=,n r26,r0,0x1030",
        "0x1028: ldi      1,ret0",
        "0x102c: b        ,l,n 0x1034,r0",
        "0x1030: ldi      0,ret0",
        "0x1034: bv       ,n r0(rp)",
    ]
    edges, entry_bb, _sink = build_intra_function_cfg(sample)
    assert ("bb_1000", "bb_1018", 1.0) in edges
    assert ("bb_1018", "bb_1028", 1.0) in edges
    assert ("bb_1018", "bb_1030", 1.0) in edges
    assert ("bb_1028", "bb_1034", 1.0) in edges
    assert ("bb_1030", "bb_1034", 1.0) in edges


def test_gap4_sparse_evidence_and_permutation_guards(tmp_path):
    dummy_bin = tmp_path / "stripped.bin"
    dummy_bin.write_bytes(b"\x90" * 64)

    class _FakeCtx:
        sha256 = "0" * 64
        arch = "sparc"
        plt = {}
        func_starts = [0x1000]
        base_va = 0x1000

        def name(self, va):
            return f"0x{va:x}"

        def callees_of(self, va):
            return []

        def strings_for_func(self, va):
            return []

        def strings_near(self, va, window=256):
            return []

    class _FakeWa:
        def dump(self, va, window=512, align_back=0):
            return ["0x1000: nop", "0x1004: retl"]

    def _sharp_qwen_resp(label: str):
        return {
            "choices": [
                {
                    "message": {"content": label},
                    "logprobs": {
                        "content": [
                            {
                                "token": label[:2],
                                "logprob": math.log(0.99),
                                "top_logprobs": [
                                    {"token": label[:2], "logprob": math.log(0.99)},
                                    {"token": "AM", "logprob": math.log(0.01)},
                                ],
                            }
                        ]
                    },
                }
            ]
        }

    # Case A: 0 semantic anchors -> sparse_evidence_guard refuses blind CRYPTO_AUTH commit
    def _mock_post_sparse(url, payload, timeout_s):
        if "8088" in url:
            return _sharp_qwen_resp("CRYPTO_AUTH")
        return {"message": {"content": "CRYPTO_AUTH"}}

    with patch("ablation.zoe_stem.re_pipeline._http_post_json", side_effect=_mock_post_sparse):
        res_sparse = triage_function(
            dummy_bin,
            va=0x1000,
            config=ZoeReConfig(offline=False, sparse_evidence_guard=True, permutation_guard=True),
            ctx=_FakeCtx(),
            wa=_FakeWa(),
        )
    nv = res_sparse["neural_verdict"]
    assert nv["sparse_evidence"] is True
    assert nv["sparse_evidence_guard_triggered"] is True
    assert nv["action"] == "ESCALATE_CRUX"

    # Case B: Named function with position-biased Qwen4 (flips under rotated taxonomy) -> caught!
    class _NamedCtx(_FakeCtx):
        def name(self, va):
            return "verify_token"

        def callees_of(self, va):
            return [(0x2000, "sha256_update")]

    qwen_calls = {"n": 0}

    def _mock_post_biased(url, payload, timeout_s):
        if "8088" in url:
            qwen_calls["n"] += 1
            return _sharp_qwen_resp("CRYPTO_AUTH" if qwen_calls["n"] == 1 else "MEMORY_MGR")
        return {"message": {"content": "CRYPTO_AUTH"}}

    with patch("ablation.zoe_stem.re_pipeline._http_post_json", side_effect=_mock_post_biased):
        res_biased = triage_function(
            dummy_bin,
            va=0x1000,
            config=ZoeReConfig(offline=False, sparse_evidence_guard=True, permutation_guard=True),
            ctx=_NamedCtx(),
            wa=_FakeWa(),
        )
    nv_b = res_biased["neural_verdict"]
    assert nv_b["sparse_evidence"] is False
    assert nv_b["position_bias_detected"] is True
    assert nv_b["permutation_label"] == "MEMORY_MGR"
    assert nv_b["action"] == "ESCALATE_CRUX"

    # Case C: Named function where Qwen4 is order-invariant -> commits cleanly!
    def _mock_post_invariant(url, payload, timeout_s):
        if "8088" in url:
            return _sharp_qwen_resp("CRYPTO_AUTH")
        return {"message": {"content": "CRYPTO_AUTH"}}

    with patch("ablation.zoe_stem.re_pipeline._http_post_json", side_effect=_mock_post_invariant):
        res_ok = triage_function(
            dummy_bin,
            va=0x1000,
            config=ZoeReConfig(offline=False, sparse_evidence_guard=True, permutation_guard=True),
            ctx=_NamedCtx(),
            wa=_FakeWa(),
        )
    nv_ok = res_ok["neural_verdict"]
    assert nv_ok["position_bias_detected"] is False
    assert nv_ok["permutation_label"] == "CRYPTO_AUTH"
    assert nv_ok["action"] == "LOCAL_COMMIT"


@pytest.mark.skipif(not IBM_S103_INP.is_dir(), reason="IBM-RE Session 103 input corpus not mounted")
def test_session104_real_ibm_re_integration():
    # Gap #1: SGI MIPS-IV N32 LMDPrdAdd
    wa_sg = WindowAnalyzer.from_path(str(IBM_S103_INP / "track_c_lum_cross_isa/sgi_mips_i4lmd"))
    sg_lines = wa_sg.dump(0x10069770, window=1536, align_back=0)
    assert len(sg_lines) == 384
    assert any("sd" in ln for ln in sg_lines[:4])

    # Gap #2: Motorola m88k dx_m88k_dxencode
    wa_m88 = WindowAnalyzer.from_path(str(IBM_S103_INP / "track_d_dx314_rosetta/dx_m88k_dxencode"))
    assert wa_m88.arch == "m88k"
    m88_lines = wa_m88.dump(0x100F20, window=512, align_back=0)
    assert len(m88_lines) == 128
    assert "subu" in m88_lines[0]

    # Gap #3 + #4: HP-UX PA-RISC SOM mod_ibm_ldap.so::ldap_init reachability + $DEBUG$ enrichment
    p_ldap = IBM_S103_INP / "track_a_hpux_som/mod_ibm_ldap.so"
    wa_ldap = WindowAnalyzer.from_path(str(p_ldap))
    edges, entry_bb, _ = build_intra_function_cfg(wa_ldap.dump(0x29884, window=1940, align_back=0))
    nodes = list(dict.fromkeys([entry_bb] + [u for u, _, _ in edges] + [v for _, v, _ in edges]))
    idx_map = {nm: i + 1 for i, nm in enumerate(nodes)}
    cfg = CFG(func_va=idx_map[entry_bb])
    for nm, nid in idx_map.items():
        cfg.blocks[nid] = BasicBlock(start=nid, end=nid + 4)
    for u, v, _ in edges:
        if idx_map[v] not in cfg.blocks[idx_map[u]].succs:
            cfg.blocks[idx_map[u]].succs.append(idx_map[v])
    assert len(cfg.dominator_tree()) >= 100

    res_ldap = triage_function(p_ldap, va=0x29884, config=ZoeReConfig(offline=True, window=1940))
    assert res_ldap["func_name"] == "ldap_init"
    assert res_ldap["format_enrichment"]["source_file"] == "ldap_open.c"

    # Gap #4: OS/2 NE ordinal enrichment on ATALK2V2.OS2
    res_os2 = triage_function(
        IBM_S103_INP / "track_b_lotus_os2/ATALK2V2.OS2",
        va=0x30000,
        config=ZoeReConfig(offline=True, window=768),
    )
    assert "DOSPUTMESSAGE" in res_os2["format_enrichment"]["callees"]
