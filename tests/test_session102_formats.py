"""Unit and integration tests for Session 102 Ablation + Zoe tool-gap closures.

Covers all 8 gaps across Groups A, B, and C:
  A1. Enterprise trace-wrapper filtering in CellGemmaResidualAnalyzer
  A2. BPE multi-subword prefix alignment + cross-family Theorem 15 D_K
  A3. Unified Zoe + Ablation multi-ISA RE pipeline (`re_pipeline.py` & `ablation zoe-re`)
  B1. SunOS 4 SPARC dynamic ZMAGIC (0x8103010b) a.out parsing + BinaryContext + WindowAnalyzer
  B2. WinCE MIPS (0x0166) and SuperH SH3/SH4 (0x01A2) PE BinaryContext + WindowAnalyzer
  B3. LIEF `.note` stderr suppression (`LEVEL.OFF` + `_quiet_lief_scope` across i386 xrefs)
  C1. IBM Tucson 0xA1700Dxx tape firmware (.fmrz/.ro) + IBM 3583 PTIMGHDRFILE_IMG
  C2. PalmOS 68k .prc resource database parser + Capstone M68K disassembler (`ablation prc`)
  C3. IBM z/OS Compiled REXX 4.0 parser + S/390 entry disassembly (`ablation ibm-zos rexx-info`)
"""
from __future__ import annotations

import gzip
import json
import math
from pathlib import Path
import struct
import subprocess
import sys
import tarfile
import zipfile

import pytest

from ablation.analyzers.binary_context import BinaryContext
from ablation.analyzers.sunos_aout import (
    MAGIC_SPARC_DYN_ZMAGIC,
    is_sunos_sparc_aout,
    parse_aout,
)
from ablation.analyzers.window_analyzer import WindowAnalyzer
from ablation.ibm_zos.rexx import is_compiled_rexx, parse_compiled_rexx, read_compiled_rexx
from ablation.parsers.palmos_prc import is_palmos_prc, open_palmos_prc, parse_palmos_prc
from ablation.powerfw.storage_fw import (
    is_ibm_3583_ptimghdr,
    is_ibm_tucson_tape_fw,
    parse_ibm_3583_ptimghdr,
    parse_ibm_tucson_tape_fw,
    parse_storage_firmware,
)
from ablation.zoe_stem.cellgemma_re import (
    CellGemmaResidualAnalyzer,
    filter_enterprise_trace_callees,
    is_enterprise_trace_symbol,
)
from ablation.zoe_stem.re_pipeline import (
    DEFAULT_RE_TAXONOMY,
    ZoeReConfig,
    build_intra_function_cfg,
    triage_binary,
)
from ablation.zoe_stem.whitebox_control import (
    aggregate_bpe_label_distribution,
    cross_family_label_divergence,
)

IBM_RE_ROOT = Path("/media/cowboy/research/IBM-RE")


# ---------------------------------------------------------------------------
# Group A: Zoe + Ablation Neuro-Symbolic Upgrades
# ---------------------------------------------------------------------------


def test_enterprise_trace_wrapper_filtering_and_boilerplate_suppression():
    callees = [
        "CmnLogFunc",
        "trace_preloadFormatWithParentAndType",
        "trace_output_v2",
        "__0fROutputDebugStringPcC",
        "udt_err_printf",
        "shmget",
        "shmat",
        "HMAC_Update",
    ]
    assert is_enterprise_trace_symbol("CmnLogFunc")
    assert is_enterprise_trace_symbol("trace_preloadFormatWithParentAndType")
    assert not is_enterprise_trace_symbol("shmget")

    domain, suppressed = filter_enterprise_trace_callees(callees)
    assert domain == ["shmget", "shmat", "HMAC_Update"]
    assert len(suppressed) == 5

    res = CellGemmaResidualAnalyzer().analyze_binary_context(
        callees=callees,
        strings=["shared memory attach"],
    )
    assert res["domain_callees"] == ["shmget", "shmat", "HMAC_Update"]
    assert len(res["suppressed_trace_callees"]) == 5
    # LOG_PRINT_INFO delta (0.68 - 0.62 = 0.06) is below 0.22 -> suppressed!
    toks = {t["primitive"] for t in res["signed_residual_tokens"]}
    assert "LOG_PRINT_INFO" not in toks
    assert res["constitutional"]["advisory_only"] is True
    assert res["constitutional"]["clinical_action_authorized"] is False


def test_bpe_multi_subword_prefix_alignment_and_cross_family_dk():
    # Real Qwen4 first-token logprob pattern where "DI" carries ~99.2% mass for DIAGNOSTIC_LOG
    top_entries = [
        {"token": "DI", "logprob": math.log(0.992)},
        {"token": "CR", "logprob": math.log(0.004)},
        {"token": "FI", "logprob": math.log(0.002)},
        {"token": "AM", "logprob": math.log(0.002)},
    ]
    aligned = aggregate_bpe_label_distribution(
        top_entries,
        DEFAULT_RE_TAXONOMY,
        predicted_label="DIAGNOSTIC_LOG",
    )
    assert aligned["top_label"] == "DIAGNOSTIC_LOG"
    assert aligned["label_probs"]["DIAGNOSTIC_LOG"] > 0.99
    assert aligned["matched_mass"] > 0.99

    # Peer agrees on DIAGNOSTIC_LOG -> tiny D_K near 0.0
    agree = cross_family_label_divergence(aligned["label_probs"], "DIAGNOSTIC_LOG", DEFAULT_RE_TAXONOMY)
    assert agree["agree"] is True
    assert agree["d_k"] < 0.01

    # Peer disagrees on CRYPTO_AUTH -> large D_K close to 1.0
    disagree = cross_family_label_divergence(aligned["label_probs"], "CRYPTO_AUTH", DEFAULT_RE_TAXONOMY)
    assert disagree["agree"] is False
    assert disagree["d_k"] > 0.95


def test_build_intra_function_cfg_multi_isa():
    lines = [
        "0x11000: addiu    $sp, $sp, -0x30",
        "0x11004: beq      $a0, $zero, 0x11014",
        "0x11008: nop",
        "0x1100c: jal      0x12000",
        "0x11010: nop",
        "0x11014: jr       $ra",
        "0x11018: addiu    $sp, $sp, 0x30",
    ]
    edges, entry_bb, sink_bb = build_intra_function_cfg(lines)
    assert entry_bb == "bb_11000"
    assert len(edges) >= 2
    assert sink_bb in ("bb_11008", "bb_1100c", "bb_11014")


# ---------------------------------------------------------------------------
# Group B: SunOS 4 Dynamic ZMAGIC a.out + WinCE MIPS/SH3 + Zero LIEF Stderr
# ---------------------------------------------------------------------------


def _build_synthetic_sunos4_zmagic() -> bytes:
    """Construct a minimal valid SunOS 4 SPARC dynamic ZMAGIC (0x8103010b) image."""
    text_size = 0x2000
    data_size = 0x2000
    hdr = struct.pack(">8I", MAGIC_SPARC_DYN_ZMAGIC, text_size, data_size, 0x100, 0, 0x2020, 0, 0)
    text = bytearray(text_size)
    text[:32] = hdr
    # At VA 0x2020 (offset 0x20): save %sp, -96, %sp; call 0x2040; nop; ret; restore
    insns_entry = [
        0x9DE3BFA0,  # save %sp, -96, %sp
        0x40000007,  # call 0x2024 + 28 = 0x2040
        0x01000000,  # nop
        0x81C7E008,  # ret
        0x81E80000,  # restore
    ]
    for i, w in enumerate(insns_entry):
        struct.pack_into(">I", text, 0x20 + i * 4, w)
    # At VA 0x2040 (offset 0x40): save %sp, -104, %sp; ret; restore
    insns_callee = [0x9DE3BF98, 0x81C7E008, 0x81E80000]
    for i, w in enumerate(insns_callee):
        struct.pack_into(">I", text, 0x40 + i * 4, w)

    data_seg = bytearray(data_size)
    msg = b"SunOS4_ZMAGIC_TestString\x00"
    data_seg[: len(msg)] = msg
    return bytes(text) + bytes(data_seg)


def test_sunos4_dynamic_zmagic_synthetic(tmp_path: Path):
    raw = _build_synthetic_sunos4_zmagic()
    assert is_sunos_sparc_aout(raw)
    aout = parse_aout(raw, source="synth_sun4")
    assert aout.is_zmagic is True
    assert aout.is_dynamic is True
    assert aout.text_file_offset == 0
    assert aout.data_base == 0x4000
    assert aout.sparc_prologue_vas() == [0x2020, 0x2040]
    calls = aout.calls()
    assert len(calls) == 1
    assert calls[0].address == 0x2024
    assert calls[0].target == 0x2040

    fp = tmp_path / "synth_sun4"
    fp.write_bytes(raw)
    ctx = BinaryContext.build(str(fp))
    assert ctx.arch == "sparc"
    assert 0x2020 in ctx.func_starts and 0x2040 in ctx.func_starts
    assert any(dst == 0x2040 for _, dst, _ in ctx.call_edges)
    assert "SunOS4_ZMAGIC_TestString" in ctx.strings.values()

    wa = WindowAnalyzer.from_path(str(fp))
    assert wa.arch == "sparc"
    lines = wa.dump(0x2020, window=20)
    assert any("save" in ln for ln in lines)
    assert any("call" in ln for ln in lines)


# ---------------------------------------------------------------------------
# Group C: IBM Tucson/3583 Storage FW, PalmOS 68k .prc, z/OS Compiled REXX
# ---------------------------------------------------------------------------


def test_ibm_tucson_tape_fw_and_3583_ptimghdr_synthetic():
    # Synthetic TS3400 .fmrz (0x48001020 + 0xA1700D5C)
    buf = bytearray(512)
    struct.pack_into(">III", buf, 0, 0x48001020, 512, 0xA1700D5C)
    buf[0x0C:0x10] = b"1C91"
    buf[0x18:0x20] = b"AJEFAX5C"
    buf[0x40:0x48] = b"D3I1_C91"
    buf[0x50:0x56] = b"H82672"
    buf[0x70:0x8C] = b"Fri Sep 28 07:57:57 MST 2007"
    ext = b"EXTRACT: /gsa/tucgsa/.projects/p1/tapes1.drvcode/D3I1/TEST\x00"
    buf[0x100 : 0x100 + len(ext)] = ext
    raw = bytes(buf)
    assert is_ibm_tucson_tape_fw(raw)
    img = parse_ibm_tucson_tape_fw(raw, source="synth.fmrz")
    assert img.size_matches is True
    assert img.level_code == "1C91"
    assert img.image_tag == "AJEFAX5C"
    assert img.detected_arch == "ppc32_be"
    assert parse_storage_firmware(raw, source="synth.fmrz")["format"] == "ibm_tucson_a1700d_tape_fw"

    # Synthetic TS2240 .ro (0xFFFFFFFF + 0xA1700D71 + EBCDIC AJEFAX71)
    ro = bytearray(0x280)
    struct.pack_into(">III", ro, 0, 0xFFFFFFFF, 0x280, 0xA1700D71)
    ro[0x0C:0x10] = b"A233"
    ro[0x18:0x20] = "AJEFAX71".encode("cp500")
    ro[0x220:0x226] = b"\xd0\x10\x40\x0b\x00\x09"
    ro_bytes = bytes(ro)
    assert is_ibm_tucson_tape_fw(ro_bytes)
    ro_img = parse_ibm_tucson_tape_fw(ro_bytes, source="synth.ro")
    assert ro_img.image_tag == "AJEFAX71"
    assert ro_img.image_tag_encoding == "ebcdic_cp500"
    assert ro_img.detected_arch == "sh2_be"

    # Synthetic 3583 PTIMGHDRFILE_IMG with embedded ELF32 PPC32-BE payload
    hdr = bytearray(b" " * 256)
    hdr[0:16] = b"PTIMGHDRFILE_IMG"
    hdr[16:32] = b"0035480858126d11"
    hdr[32:42] = b"vxWorks.st"
    hdr[80:96] = b"18Dec2002:174345"
    hdr[96:100] = b"/ffs"
    hdr[248:256] = b"5fcf4605"
    elf_hdr = bytearray(64)
    elf_hdr[:6] = b"\x7fELF\x01\x02"
    struct.pack_into(">H", elf_hdr, 18, 20)  # EM_PPC
    img3583 = bytes(hdr) + bytes(elf_hdr)
    assert is_ibm_3583_ptimghdr(img3583)
    parsed3583 = parse_ibm_3583_ptimghdr(img3583, source="v042006.bin")
    assert parsed3583.payload_name == "vxWorks.st"
    assert parsed3583.build_timestamp == "18Dec2002:174345"
    assert parsed3583.mount_point == "/ffs"
    assert parsed3583.crc_tag_ascii == "5fcf4605"
    assert parsed3583.payload_format == "elf32_ppc_be"


def test_palmos_prc_synthetic():
    # Minimal valid 2-resource PalmOS .prc: code#1 (M68K link/unlk/rts) + tSTR#1000
    code_blob = bytes.fromhex("4e5600004e5e4e75")  # link.w a6,#0; unlk a6; rts
    str_blob = b"DB2 Everyplace PalmOS Test\x00"
    table_end = 78 + 2 * 10
    off_code = table_end
    off_str = off_code + len(code_blob)
    hdr = struct.pack(
        ">32sHHIIIIII4s4sIIH",
        b"TestQBE".ljust(32, b"\x00"),
        0x0001,  # dmHdrAttrResDB
        1,
        3237369766,
        3237369766,
        0,
        0,
        0,
        0,
        b"appl",
        b"DB2p",
        0,
        0,
        2,
    )
    e0 = struct.pack(">4sHI", b"code", 1, off_code)
    e1 = struct.pack(">4sHI", b"tSTR", 1000, off_str)
    raw = hdr + e0 + e1 + code_blob + str_blob

    assert is_palmos_prc(raw)
    prc = parse_palmos_prc(raw, source="TestQBE.prc")
    assert prc.name == "TestQBE"
    assert prc.db_type == "appl"
    assert prc.creator_id == "DB2p"
    assert prc.num_records == 2
    assert prc.code_summary()["code_total_bytes"] == len(code_blob)
    assert prc.extract_strings()[0]["text"] == "DB2 Everyplace PalmOS Test"
    dis = prc.disassemble_code_resource(res_id=1, max_insns=8)
    assert dis["instruction_count"] >= 3


def test_zos_compiled_rexx_synthetic():
    buf = bytearray(256)
    struct.pack_into(">I", buf, 0, 0x47FF00AC)
    banner = (
        "EXECPROCEAGRTPRC Compiled REXX   4.0   11 Nov 2009 14:07:43 "
        "MVS REXXC370 3.48 23 Dec 1999 LVL PK04822 SVT390.COMMON.CLIST(NFILTER7)"
    ).encode("cp500")
    buf[4 : 4 + len(banner)] = banner
    # S/390 STM 0,15,32(13); LR 5,15; SVC 202 at 0xAC
    buf[0xAC:0xB4] = bytes.fromhex("900fd020185f0aca")
    raw = bytes(buf)

    assert is_compiled_rexx(raw)
    rexx = parse_compiled_rexx(raw, source="synth_nfilter")
    assert rexx.entry_offset == 0xAC
    assert rexx.runtime_stub_id == "EXECPROCEAGRTPRC"
    assert rexx.rexx_version == "4.0"
    assert rexx.compile_timestamp == "11 Nov 2009 14:07:43"
    assert rexx.apar_level == "PK04822"
    assert rexx.source_dataset == "SVT390.COMMON.CLIST(NFILTER7)"
    assert rexx.entry_instructions[0]["mnemonic"] == "stm"


# ---------------------------------------------------------------------------
# Real IBM-RE Corpus Integration Tests (auto-skipped if drive unmounted)
# ---------------------------------------------------------------------------


@pytest.mark.skipif(not IBM_RE_ROOT.exists(), reason="IBM-RE corpus not mounted")
def test_real_ibm_re_session102_formats_and_zero_stderr(tmp_path: Path):
    # 1. SunOS 4 SPARC dynamic ZMAGIC (dx_sun4.tar.Z -> dxexec)
    p_sun4 = IBM_RE_ROOT / "DataExplorer/dx314/dx_sun4.tar.Z"
    proc = subprocess.Popen(["gzip", "-dc", str(p_sun4)], stdout=subprocess.PIPE)
    try:
        with tarfile.open(fileobj=proc.stdout, mode="r|") as tf:
            for m in tf:
                if m.isfile() and m.name.endswith("dxexec"):
                    fp = tmp_path / "dxexec"
                    fp.write_bytes(tf.extractfile(m).read())
                    ctx = BinaryContext.build(str(fp))
                    wa = WindowAnalyzer.from_path(str(fp))
                    assert ctx.arch == "sparc"
                    assert len(ctx.func_starts) > 4000
                    assert len(ctx.call_edges) > 50000
                    assert wa.arch == "sparc"
                    assert len(wa.dump(0x2020, window=32)) >= 4
                    break
    finally:
        proc.terminate()
        proc.wait()

    # 2. WinCE MIPS & SH3 (QBE_PPC.zip) + offline ablation zoe-re pipeline
    with zipfile.ZipFile(IBM_RE_ROOT / "DB2-Everyplace/tools/QBE_PPC.zip") as zf:
        for nm, expected_arch in (("Qbe_PPCMIPSRel.exe", "mips32"), ("Qbe_PPCSH3Rel.exe", "sh3")):
            fp = tmp_path / nm
            fp.write_bytes(zf.read(nm))
            ctx = BinaryContext.build(str(fp))
            wa = WindowAnalyzer.from_path(str(fp))
            assert ctx.arch == expected_arch
            assert wa.arch == expected_arch
            assert len(ctx.func_starts) > 150
            assert len(ctx.call_edges) > 1000
            assert len(wa.dump(ctx.func_starts[0], window=32)) >= 4
            zres = triage_binary(str(fp), max_functions=1, config=ZoeReConfig(offline=True))
            assert zres["arch"] == expected_arch
            assert zres["analyzed_count"] == 1
            assert len(zres["merkle_root"]) == 96

    # 3. Zero LIEF stderr on CS-LINUX-6.0.1.1 aftp & anamed (subprocess check)
    with tarfile.open(IBM_RE_ROOT / "CommServer-6.4/downloads/cslinux6011.tar", "r") as tf:
        rpm_raw = tf.extractfile("CS-LINUX-6.0.1.1-1.i386.rpm").read()
    cpio = gzip.decompress(rpm_raw[rpm_raw.find(b"\x1f\x8b\x08") :])
    pos = 0
    extracted_paths = []
    while pos + 110 <= len(cpio) and cpio[pos : pos + 6] == b"070701":
        fsz = int(cpio[pos + 54 : pos + 62], 16)
        nsz = int(cpio[pos + 94 : pos + 102], 16)
        name = cpio[pos + 110 : pos + 110 + nsz - 1].decode("utf-8", "replace")
        dstart = (pos + 110 + nsz + 3) & ~3
        dend = dstart + fsz
        blob = cpio[dstart:dend]
        pos = (dend + 3) & ~3
        if name == "TRAILER!!!":
            break
        if blob[:4] == b"\x7fELF" and name.endswith(("/aftp", "/anamed")):
            fp = tmp_path / Path(name).name
            fp.write_bytes(blob)
            extracted_paths.append(str(fp))
    assert len(extracted_paths) == 2
    sub_code = (
        "import sys; from ablation.analyzers.binary_context import BinaryContext; "
        "from ablation.analyzers.window_analyzer import WindowAnalyzer; "
        "[BinaryContext.build(p) and WindowAnalyzer.from_path(p) for p in sys.argv[1:]]"
    )
    proc_err = subprocess.run(
        [sys.executable, "-c", sub_code, *extracted_paths],
        capture_output=True,
        text=True,
        check=True,
    )
    assert proc_err.stderr == "", f"Expected 0 stderr bytes from LIEF, got: {proc_err.stderr!r}"

    # 4. Storage FW: TS3400 .fmrz + TS2240/TS2350 .ro + 3583 PTIMGHDR
    for fmrz in sorted((IBM_RE_ROOT / "collections/storage/TS3400").glob("*.fmrz")):
        d = parse_storage_firmware(fmrz.read_bytes(), source=str(fmrz))
        assert d["format"] == "ibm_tucson_a1700d_tape_fw"
        assert d["size_matches"] is True
        assert d["detected_arch"] == "ppc32_be"

    for zp_rel, exp_arch in (
        ("collections/storage/TS2240/97F3L4AH.zip", "sh2_be"),
        ("collections/storage/TS2240/A233L4AH.zip", "sh2_be"),
        ("collections/storage/TS2350/A6S2L5A.zip", "ppc32_be"),
    ):
        with zipfile.ZipFile(IBM_RE_ROOT / zp_rel) as zf:
            ro_names = [n for n in zf.namelist() if n.lower().endswith(".ro")]
            assert ro_names
            d = parse_storage_firmware(zf.read(ro_names[0]), source=ro_names[0])
            assert d["format"] == "ibm_tucson_a1700d_tape_fw"
            assert d["size_matches"] is True
            assert d["detected_arch"] == exp_arch

    d3583 = parse_storage_firmware(
        (IBM_RE_ROOT / "collections/storage/358x/3583/v042006.bin").read_bytes(),
        source="v042006.bin",
    )
    assert d3583["format"] == "ibm_3583_ptimghdr"
    assert d3583["payload_name"] == "vxWorks.st"
    assert d3583["payload_format"] == "elf32_ppc_be"

    # 5. PalmOS 68k QBE.prc + z/OS Compiled REXX nfilter
    prc = open_palmos_prc(IBM_RE_ROOT / "DB2-Everyplace/QBE.prc")
    assert prc.num_records == 73
    assert prc.code_summary()["code_total_bytes"] == 117682
    assert prc.disassemble_code_resource(res_id=1, max_insns=8)["instruction_count"] == 8

    rexx = read_compiled_rexx(IBM_RE_ROOT / "CommServer-6.4/downloads/nfilter")
    assert rexx.rexx_version == "4.0"
    assert rexx.apar_level == "PK04822"
    assert rexx.source_dataset == "SVT390.COMMON.CLIST(NFILTER7)"
    assert rexx.ebcdic_strings_total > 500
