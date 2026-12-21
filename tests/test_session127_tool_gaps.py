"""Regression tests for Session 127 tool-gap closures (ablation v3.9.0, S126-GAP-1..8)."""
from __future__ import annotations

import io
import stat
import struct
import tarfile
import zlib
from pathlib import Path

import pytest

import ablation
from ablation.aix.bff import open_aix_bff
from ablation.analyzers.binary_context import BinaryContext
from ablation.analyzers.taint_tracker_ppc32 import PPC32TaintTracker
from ablation.analyzers.window_analyzer import WindowAnalyzer
from ablation.core.firmware_analyzer import scan_firmware_signatures
from ablation.parsers.sfx_containers import (
    carve_sfx_payloads,
    extract_iscab,
    parse_iscab_header,
)
from modules.elf_anomaly_scanner import ELFAnomalyScanner
from modules.hardcoded_credential_scanner import HardcodedCredentialScanner
from modules.uninitialized_var_path_scanner import (
    UninitializedVarPathScanner,
    _parse_stack_slot,
)

S126_UNPACKED = Path(
    "/media/cowboy/research/IBM-RE/analysis/session126/"
    "20261221T182500Z-txseries-wpar-soliddb-firewall-cryptolope/unpacked"
)
SOLIDDB_BIN = Path("/media/cowboy/research/IBM-RE/SolidDB/solidDB-6.0.1061-vpx6.0.bin")


def test_version_is_3_9_0():
    parts = tuple(int(x) for x in ablation.__version__.split(".")[:2])
    assert parts >= (3, 9)


# ── S126-GAP-2: Architecture-aware _parse_stack_slot ──────────────────────────

def test_parse_stack_slot_ppc64_never_matches_arm64_x30():
    # PowerPC hex offset `0x30(r1)` previously matched ARM64 `x30` via naive substring search.
    assert _parse_stack_slot("0x30(r1)", arch="ppc64") is None
    assert _parse_stack_slot("0x28(r1)", arch="ppc64") is None
    assert _parse_stack_slot("-0x10(r1)", arch="ppc64") is None
    assert _parse_stack_slot("0x78(r1)", arch="ppc64") == "r1+0x78"
    # x86 incoming args (ebp+N / rbp+N) and saved FP/RA ([ebp], [esp+0]) are excluded.
    assert _parse_stack_slot("dword ptr [ebp + 8]", arch="x86_32") is None
    assert _parse_stack_slot("dword ptr [esp]", arch="x86_32") is None
    assert _parse_stack_slot("dword ptr [ebp - 0x10]", arch="x86_32") == "ebp-0x10"


# ── S126-GAP-6: Shell-SFX gzip tar carver + InstallShield 4/5 extractor ───────

def test_carve_shell_sfx_gzip_tar():
    tar_buf = io.BytesIO()
    with tarfile.open(fileobj=tar_buf, mode="w:gz") as tf:
        payload = b"hello solidDB shell sfx\n"
        ti = tarfile.TarInfo(name="pkg/readme.txt")
        ti.size = len(payload)
        tf.addfile(ti, io.BytesIO(payload))
    sfx = b"#!/bin/sh\necho 'extracting...'\nexit 0\n" + tar_buf.getvalue()
    rep = carve_sfx_payloads(sfx, source="synthetic.bin")
    assert rep["wrapper"] == "shell_sfx"
    assert rep["payload_count"] == 1
    assert rep["payloads"][0]["kind"] == "gzip_tar"
    assert rep["payloads"][0]["summary"]["file_count"] == 1


def test_parse_iscab_header_is5_major_version():
    # Minimal synthetic InstallShield 5 header with ver=0x01000004 (low byte = 4)
    hdr = struct.pack("<4sIIII", b"ISc(", 0x01000004, 0, 0x20, 0x10) + b"\x00" * 0x30
    parsed = parse_iscab_header(hdr, source="synth.cab")
    assert parsed.major_version == 4


# ── S126-GAP-7: XCOFF/PE JFFS1 legacy magic suppression ───────────────────────

def test_firmware_analyzer_skips_jffs1_magic_inside_xcoff_and_pe():
    # 0x31180000 is valid PowerPC `addic r9, r24, 0` in XCOFF32/64
    xcoff32 = b"\x01\xdf" + b"\x00" * 62 + b"\x31\x18\x00\x00" + b"\x00\x00\x18\x31" + b"\x00" * 64
    hits = scan_firmware_signatures(xcoff32)
    assert not any("JFFS" in h["type"] for h in hits)

    pe = bytearray(0x100)
    pe[0:2] = b"MZ"
    struct.pack_into("<I", pe, 0x3C, 0x80)
    pe[0x80:0x84] = b"PE\x00\x00"
    pe[0xA0:0xA4] = b"\x31\x18\x00\x00"
    pe_hits = scan_firmware_signatures(bytes(pe))
    assert not any("JFFS" in h["type"] for h in pe_hits)


# ── Live IBM-RE Regression Proofs (S126-GAP-1..8) ─────────────────────────────

@pytest.mark.skipif(not S126_UNPACKED.exists(), reason="IBM-RE session126 corpus not mounted")
def test_gap1_wpar_bff_symlink_full_parse():
    arch = open_aix_bff(S126_UNPACKED / "wpar_bff_stage/mcr.rte")
    assert len(arch.members) == 241
    assert sum(1 for m in arch.members if stat.S_ISLNK(m.mode)) == 6
    paths = {m.path for m in arch.members}
    assert "./opt/mcr/bin/encryptwparstate" in paths


@pytest.mark.skipif(not S126_UNPACKED.exists(), reason="IBM-RE session126 corpus not mounted")
def test_gap2_uninit_scanner_zero_phantom_x30_and_reduced_win32_noise():
    ppc_findings = UninitializedVarPathScanner(
        str(S126_UNPACKED / "fw_libcfix_extracted/shr_64.o")
    ).scan()
    assert all("x30" not in f.slot for f in ppc_findings)
    assert len(ppc_findings) < 200

    win_findings = UninitializedVarPathScanner(
        str(S126_UNPACKED / "fw_aixclient_extracted/cfgcli/jre/bin/symcjit.dll")
    ).scan()
    assert len(win_findings) < 150


@pytest.mark.skipif(not S126_UNPACKED.exists(), reason="IBM-RE session126 corpus not mounted")
def test_gap3_elf_anomaly_zero_bss_false_positives():
    sol_anoms = ELFAnomalyScanner(
        str(S126_UNPACKED / "txseries_solaris/lib/libEncMonServ.so")
    ).scan()
    sacs_anoms = ELFAnomalyScanner(
        str(S126_UNPACKED / "soliddb_odbc/lib32/sacs0x65.so")
    ).scan()
    assert sol_anoms == []
    assert sacs_anoms == []


@pytest.mark.skipif(not S126_UNPACKED.exists(), reason="IBM-RE session126 corpus not mounted")
def test_gap4_som_and_xcoff_bc_wa_plt_exact_parity():
    for rel, min_plt in [
        ("txseries_hpux/lib/libEncina.sl", 2000),
        ("txseries_hpux/lib/libEncMonServ.sl", 1000),
        ("txseries_aix_libencina/Encina_shr.o", 300),
        ("txseries_aix_monserv/EncMonServ_shr.o", 350),
    ]:
        p = str(S126_UNPACKED / rel)
        bc = BinaryContext.build(p)
        wa = WindowAnalyzer.from_path(p)
        assert bc.plt == wa.plt
        assert len(bc.plt) >= min_plt


@pytest.mark.skipif(not S126_UNPACKED.exists(), reason="IBM-RE session126 corpus not mounted")
def test_gap5_vxworks_ppc32_mlongcall_and_rodata_str():
    bc_dbe = BinaryContext.build(str(S126_UNPACKED / "soliddb_vpx_objs/dbe0crypt.o"))
    assert len(bc_dbe.call_edges) >= 4
    callees = {lbl for _, _, lbl in bc_dbe.call_edges}
    assert {"SsQmemAlloc", "SsQmemFree", "su_cipher_done"}.issubset(callees)

    bc_http = BinaryContext.build(str(S126_UNPACKED / "soliddb_vpx_objs/rpc0http.o"))
    wa_http = WindowAnalyzer.from_path(str(S126_UNPACKED / "soliddb_vpx_objs/rpc0http.o"))
    assert len(bc_http.call_edges) >= 7
    assert len(bc_http.strings) >= 6
    assert bc_http.strings == wa_http.strings

    bc_cli = BinaryContext.build(str(S126_UNPACKED / "soliddb_vpx_objs/rpc0cli.o"))
    assert len(bc_cli.call_edges) >= 150


@pytest.mark.skipif(
    not (S126_UNPACKED.exists() and SOLIDDB_BIN.exists()),
    reason="IBM-RE session126 corpus not mounted",
)
def test_gap6_live_soliddb_shell_sfx_and_cryptolope_iscab_extract():
    sfx = carve_sfx_payloads(SOLIDDB_BIN.read_bytes(), source=str(SOLIDDB_BIN))
    assert sfx["wrapper"] == "shell_sfx"
    assert sfx["payload_count"] == 1
    assert sfx["payloads"][0]["kind"] == "gzip_tar"
    assert sfx["payloads"][0]["summary"]["file_count"] == 27

    cab = (S126_UNPACKED / "cryptolope_carved/cab_files/data1.cab").read_bytes()
    ext = extract_iscab(cab, source="data1.cab")
    assert ext["major_version"] == 4
    assert ext["extracted_ok"] == 15
    assert ext["file_count"] == 15
    names = {f["name"] for f in ext["files"]}
    assert {"gocrypt.exe", "jtzhc.dll", "jtznex10.dll", "public.rng", "private.rng"}.issubset(names)


@pytest.mark.skipif(not S126_UNPACKED.exists(), reason="IBM-RE session126 corpus not mounted")
def test_gap7_zero_false_jffs1_and_der_on_aix_xcoff():
    for rel in [
        "txseries_aix_libencina/Encina_shr.o",
        "expedite/internet/stunnel",
        "expedite/internet/openssl",
    ]:
        p = S126_UNPACKED / rel
        assert not any("JFFS" in h["type"] for h in scan_firmware_signatures(p.read_bytes()))
        assert HardcodedCredentialScanner(str(p)).scan() == []


@pytest.mark.skipif(not S126_UNPACKED.exists(), reason="IBM-RE session126 corpus not mounted")
def test_gap8_ppc32_xcoff_taint_catches_cfer_aix_underflow():
    tr = PPC32TaintTracker.from_path(str(S126_UNPACKED / "expedite/internet/cfer_aix"))
    findings = tr.run()
    assert any(
        f.func_name == "main"
        and f.func_va == 0x10000318
        and f.sink_va == 0x10000C60
        and f.sink_name == "recv[len_underflow]"
        for f in findings
    ), f"Expected EXP-CFER-001 finding, got: {findings}"
