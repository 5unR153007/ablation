"""Regression tests for Session 128 CERN Wave 1 Ablation upgrades (S128-GAP-1..7).

Zero execution of target binaries, zero cloud tokens, synthetic + optional CERN corpus tests.
"""
from __future__ import annotations

import gzip
import lzma
import os
import struct
import warnings
from pathlib import Path

import pytest

import ablation
from ablation.analyzers.binary_context import BinaryContext
from ablation.analyzers.taint_tracker_arm64 import ARM64TaintTracker
from ablation.analyzers.window_analyzer import WindowAnalyzer
from ablation.analyzers.zynqmp_boot import ZynqMpBootImage
from ablation.core.firmware_analyzer import scan_firmware_signatures
from ablation.dynix.coff import MAX_COFF_SECTIONS, is_i386_coff
from modules.elf_anomaly_scanner import ELFAnomalyScanner
from modules.uninitialized_var_path_scanner import (
    UninitializedVarPathScanner,
    _parse_stack_slot,
)

CERN_UNPACKED = Path(
    "/media/cowboy/research/CERN/Boutique/07-analysis-and-findings/analysis/"
    "session128/20261221T200500Z-timsoft-caen-empboot-gep-wave1/unpacked"
)
CERN_EMP_BOOT = Path("/media/cowboy/research/CERN/Boutique/02-firmware/fw/emp/BOOT.BIN")


def test_version_is_at_least_3_10_0():
    parts = tuple(int(x) for x in ablation.__version__.split(".")[:3])
    assert parts >= (3, 10, 0)


# ── S128-GAP-1: ZynqMP BOOT.BIN PMUFW + FSBL split ────────────────────────────

def test_s128_gap1_zynqmp_pmufw_fsbl_split():
    if not CERN_EMP_BOOT.is_file():
        pytest.skip("CERN EMP BOOT.BIN not mounted")
    zmp = ZynqMpBootImage.from_path(str(CERN_EMP_BOOT))
    assert zmp.has_combined_pmufw_fsbl is True
    split = zmp.split_pmufw_and_fsbl()
    assert split is not None
    assert split["pmufw_length"] == 129760
    assert split["fsbl_length"] == 102944
    assert split["pmufw_isa"] == "microblaze_le"
    assert split["fsbl_isa"] == "aarch64"
    assert split["pmufw_load_address"] == 0xFFDC0000
    assert split["fsbl_load_address"] == 0xFFFC0000
    assert split["pmufw_bytes"][:4] == b"\xdd\xff\x00\xb0"
    assert split["fsbl_bytes"][:4] == b"\x4e\x02\x00\x14"
    assert b"PMU Firmware" in split["pmufw_bytes"]
    assert b"First Stage Boot Loader" in split["fsbl_bytes"]


def test_s128_gap1_extract_all_split_pmufw(tmp_path: Path):
    if not CERN_EMP_BOOT.is_file():
        pytest.skip("CERN EMP BOOT.BIN not mounted")
    zmp = ZynqMpBootImage.from_path(str(CERN_EMP_BOOT))
    paths = zmp.extract_all(str(tmp_path), split_pmufw=True)
    names = [p.name for p in paths]
    assert "00a-pmufw-microblaze.bin" in names
    assert "00b-fsbl-aarch64.bin" in names
    assert (tmp_path / "00a-pmufw-microblaze.bin").stat().st_size == 129760
    assert (tmp_path / "00b-fsbl-aarch64.bin").stat().st_size == 102944


# ── S128-GAP-2: EM_MICROBLAZE (189) + zero RuntimeWarning + ELF anomaly fix ───

def test_s128_gap2_microblaze_elf_no_warning_and_zero_false_anomalies():
    plm = CERN_UNPACKED / "gep_yuvaraj_xsa/plm.elf"
    psm = CERN_UNPACKED / "gep_yuvaraj_xsa/psm_fw.elf"
    if not plm.is_file() or not psm.is_file():
        pytest.skip("CERN GEP MicroBlaze ELFs not staged")
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        bc_plm = BinaryContext.build(str(plm))
        bc_psm = BinaryContext.build(str(psm))
        wa_plm = WindowAnalyzer.from_path(str(plm))
    arch_warns = [w for w in caught if "189 is not a valid ARCH" in str(w.message)]
    assert arch_warns == []
    assert bc_plm.arch == "microblaze"
    assert bc_psm.arch == "microblaze"
    assert wa_plm.arch == "microblaze"
    assert ELFAnomalyScanner(str(plm)).scan() == []
    assert ELFAnomalyScanner(str(psm)).scan() == []


def test_s128_gap2_gcc32_so_zero_false_section_segment_mismatch():
    cmem = CERN_UNPACKED / "timsoft/software/RCC/i686-rh73-gcc32/lib/libcmem_rcc.so"
    if not cmem.is_file():
        pytest.skip("CERN TIMSOFT libcmem_rcc.so not staged")
    assert ELFAnomalyScanner(str(cmem)).scan() == []


# ── S128-GAP-3: ARM64 Taint: system(x0) FP fix, VLA Stack Clash, optarg->system

def test_s128_gap3_arm64_system_only_checks_x0_not_stale_x1():
    fpga = CERN_UNPACKED / "gep_ramdisk_custom/usr/bin/fpgautil"
    if not fpga.is_file():
        pytest.skip("CERN GEP fpgautil not staged")
    tt = ARM64TaintTracker.from_path_full(str(fpga))
    intra = tt.run()
    # 0x2210 calls system("rm state.txt") with constant x0; stale x1 must NOT trigger!
    assert [f for f in intra if f.func_va == 0x2210] == []
    # Main (0x1000) passes optarg -> __snprintf_chk -> system() -> must be caught!
    real_sys = [f for f in intra if f.func_va == 0x1000 and f.sink_name == "system"]
    assert len(real_sys) >= 1
    assert all(f.source_name == "optarg" and f.tainted_args == ["x0"] for f in real_sys)


def test_s128_gap3_arm64_versal_ipbus_shim_vla_and_memcpy():
    shim = CERN_UNPACKED / "gep_ramdisk_custom/usr/bin/versalTcpIpbusShim"
    if not shim.is_file():
        pytest.skip("CERN GEP versalTcpIpbusShim not staged")
    tt = ARM64TaintTracker.from_path_full(str(shim))
    inter = tt.run_interprocedural()
    vla = [f for f in inter if f.sink_name == "dynamic_stack_vla" and f.sink_va == 0x5FF0]
    mcpy = [f for f in inter if f.sink_name == "memcpy" and f.sink_va == 0x63B0]
    assert len(vla) == 1 and vla[0].severity == "CRITICAL" and vla[0].source_name == "recv"
    assert len(mcpy) == 1 and mcpy[0].source_name == "recv"


# ── S128-GAP-4: ET_REL x86_32 BC.plt == WA.plt parity ─────────────────────────

def test_s128_gap4_et_rel_x86_32_plt_parity():
    for rel, expected in [
        ("timsoft/software/RodDaq/RodCrate/TimModule.o", 45),
        ("timsoft/software/VmeInterface/RCCVmeInterface.o", 72),
    ]:
        fp = CERN_UNPACKED / rel
        if not fp.is_file():
            pytest.skip(f"{rel} not staged")
        bc = BinaryContext.build(str(fp))
        wa = WindowAnalyzer.from_path(str(fp))
        assert len(bc.plt) == expected
        assert len(wa.plt) == len(bc.plt)
        assert set(wa.plt.values()) == set(bc.plt.values())


# ── S128-GAP-5: Validated LZMA / gzip / SquashFS firmware signatures ──────────

def test_s128_gap5_rejects_fake_lzma_gzip_squashfs_keeps_real_streams():
    # Bogus opcode bytes mimicking 5d 00 00, 1f 8b, and sqsh must produce 0 hits
    fake = b"\x5d\x00\x00\x10\x00\x00\x00" + b"\x90" * 32 + b"\x1f\x8b\x01\xff" + b"sqsh" + b"\x00" * 120
    assert scan_firmware_signatures(fake) == []

    # Genuine LZMA_ALONE and gzip payloads must still be detected cleanly
    real_lzma = lzma.compress(b"CERN_ATLAS_FELIX_TEST_PAYLOAD_" * 16, format=lzma.FORMAT_ALONE)
    real_gz = gzip.compress(b"CERN_ATLAS_GEP_PAYLOAD_" * 16)
    hits_lzma = scan_firmware_signatures(b"\x00" * 16 + real_lzma)
    hits_gz = scan_firmware_signatures(b"\x00" * 16 + real_gz)
    assert any(h["type"] == "LZMA" and h["offset"] == 16 for h in hits_lzma)
    assert any(h["type"] == "gzip" and h["offset"] == 16 for h in hits_gz)


# ── S128-GAP-6: UninitializedVarPathScanner ARM64 [sp] & block boundary fix ───

def test_s128_gap6_arm64_sp0_excluded_and_uhal_clean():
    assert _parse_stack_slot("[sp]", arch="arm64") is None
    assert _parse_stack_slot("[sp, #0x18]", arch="arm64") == "sp+0x18"
    uhal = CERN_UNPACKED / "gep_ramdisk_custom/opt/cactus/lib/libcactus_uhal_grammars.so.2.8.16"
    if not uhal.is_file():
        pytest.skip("CERN GEP uHAL grammars .so not staged")
    assert UninitializedVarPathScanner(str(uhal)).scan() == []


# ── S128-GAP-7: MSVC COFF >128 sections + Unix ar_archive + raw AArch64/MB ───

def test_s128_gap7_msvc_coff_ar_and_raw_boot_arch():
    assert MAX_COFF_SECTIONS >= 4096
    ts = CERN_UNPACKED / "timsoft/software/Applications/Common/TimTest/vxi_nt/TimSequin.obj"
    ar = CERN_UNPACKED / "timsoft/software/RodDaq/RodCrate/libTimModule.so"
    pmu = CERN_UNPACKED / "emp_boot/00a-pmufw-microblaze.bin"
    fsbl = CERN_UNPACKED / "emp_boot/00b-fsbl-aarch64.bin"
    if not all(p.is_file() for p in (ts, ar, pmu, fsbl)):
        pytest.skip("CERN Wave 1 COFF/AR/EMP raw blobs not staged")
    assert is_i386_coff(ts.read_bytes()) is True
    bc_ts = BinaryContext.build(str(ts))
    wa_ts = WindowAnalyzer.from_path(str(ts))
    assert bc_ts.arch == "x86_32" and len(bc_ts.func_starts) == 179
    assert len(bc_ts.plt) == len(wa_ts.plt)
    assert BinaryContext.build(str(ar)).arch == "ar_archive"
    assert BinaryContext.build(str(pmu)).arch == "microblaze_raw"
    assert BinaryContext.build(str(fsbl)).arch == "arm64_raw"
