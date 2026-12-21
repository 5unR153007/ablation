"""Session 121 regression tests for all 5 Session 120 tool-gap closures (ablation v3.6.0).

Covers:
  - S120-GAP-1: Linux ppc64le ELFv2 medium/large-TOC 5-insn PLT stubs in WindowAnalyzer
  - S120-GAP-2: PPC32 Secure-PLT PIC r30-relative & non-PIC .text stubs + exact BC==WA parity
  - S120-GAP-3: Non-PIC Linux i386 ET_DYN DT_TEXTREL (.rel.text R_386_PC32) call graphs
  - S120-GAP-4: Pure-stdlib AMD ROCm 7.x KPAK v1 parser + HP-UX IA-64 32B .text veneers
  - S120-GAP-5: Pure-stdlib RPM header-only file manifest & streaming selective member extraction
"""
from __future__ import annotations

import struct
from pathlib import Path

import pytest

from ablation import __version__
from ablation.analyzers.binary_context import BinaryContext
from ablation.analyzers.window_analyzer import WindowAnalyzer
from ablation.parsers.pkg_archives import (
    PkgArchiveError,
    extract_rpm_member,
    main_pkg,
    parse_rpm_header_only,
)
from ablation.parsers.rocm_kpack import (
    RocmKpackError,
    extract_kpack_frame,
    is_rocm_kpack,
    parse_rocm_kpack,
)

S120_STG = Path(
    "/media/cowboy/research/IBM-RE/analysis/session120/"
    "20261221T135000Z-clearcase6isa-rmc-xcat-loadl-rocm-viavoice-tau/staging"
)
PPC476_RPM = Path("/media/cowboy/research/IBM-RE/PPC476-Toolchain/ppc476-tools-cross-1.0-1.1.i686.rpm")


def _encode_msgpack_str(s: str) -> bytes:
    b = s.encode("utf-8")
    if len(b) < 32:
        return bytes([0xA0 | len(b)]) + b
    return struct.pack(">BB", 0xD9, len(b)) + b


def _build_synthetic_kpack() -> bytes:
    """Build a minimal valid ROCm KPAK v1 archive with 1 uncompressed raw ELF frame."""
    payload = b"\x7fELF\x02\x01\x01\x00" + b"\x00" * 10 + struct.pack("<H", 224) + b"\x00" * 44
    frame_block = struct.pack("<II", 1, len(payload)) + payload
    toc_off = 64 + len(frame_block)
    hdr = struct.pack("<4sIQ", b"KPAK", 1, toc_off) + b"\x00" * 48
    # Minimal MessagePack TOC:
    # {format_version: 1, group_name: "demo", gfx_arch_family: "gfx90a", gfx_arches: ["gfx90a"],
    #  toc: {"libdemo.so#0": {"gfx90a": {"type": "hsaco", "ordinal": 0, "original_size": 64}}}}
    inner_meta = (
        bytes([0x83])
        + _encode_msgpack_str("type") + _encode_msgpack_str("hsaco")
        + _encode_msgpack_str("ordinal") + bytes([0x00])
        + _encode_msgpack_str("original_size") + bytes([len(payload)])
    )
    toc_map = (
        bytes([0x81])
        + _encode_msgpack_str("libdemo.so#0")
        + bytes([0x81]) + _encode_msgpack_str("gfx90a") + inner_meta
    )
    root = (
        bytes([0x85])
        + _encode_msgpack_str("format_version") + bytes([0x01])
        + _encode_msgpack_str("group_name") + _encode_msgpack_str("demo")
        + _encode_msgpack_str("gfx_arch_family") + _encode_msgpack_str("gfx90a")
        + _encode_msgpack_str("gfx_arches") + bytes([0x91]) + _encode_msgpack_str("gfx90a")
        + _encode_msgpack_str("toc") + toc_map
    )
    return hdr + frame_block + root


def test_version_at_least_360() -> None:
    parts = tuple(int(x) for x in __version__.split(".")[:3])
    assert parts >= (3, 6, 0)


def test_synthetic_rocm_kpack_v1_roundtrip_and_guards() -> None:
    raw = _build_synthetic_kpack()
    assert is_rocm_kpack(raw)
    arc = parse_rocm_kpack(raw, source="synthetic.kpack")
    assert arc.version == 1
    assert arc.group_name == "demo"
    assert arc.gfx_arch_family == "gfx90a"
    assert arc.gfx_arches == ("gfx90a",)
    assert arc.frame_count == 1
    assert len(arc.entries) == 1
    assert arc.entries[0].binary_key == "libdemo.so#0"
    assert arc.entries[0].entry_type == "hsaco"
    extracted = extract_kpack_frame(raw, 0)
    assert extracted[:4] == b"\x7fELF"
    assert struct.unpack_from("<H", extracted, 18)[0] == 224  # EM_AMDGPU
    with pytest.raises(RocmKpackError):
        parse_rocm_kpack(b"NOPE" + b"\x00" * 100)
    with pytest.raises(RocmKpackError):
        extract_kpack_frame(raw, 99)


@pytest.mark.skipif(not (S120_STG / "rocm_ppc64le_all_gather_perf").is_file(), reason="IBM-RE S120 corpus not mounted")
def test_s120_gap1_rocm_ppc64le_elfv2_wa_plt_exact_parity() -> None:
    for nm, expected in [
        ("rocm_ppc64le_all_gather_perf", 158),
        ("rocm_ppc64le_libhiprtc.so", 175),
        ("rocm_ppc64le_libhsa_runtime64.so", 344),
    ]:
        bp = S120_STG / nm
        bc = BinaryContext.build(str(bp))
        wa = WindowAnalyzer(bp.read_bytes(), path=str(bp))
        assert len(bc.plt) == expected
        assert len(wa.plt) == len(bc.plt)
        assert set(wa.plt.keys()) == set(bc.plt.keys())


@pytest.mark.skipif(not (S120_STG / "loadl_ppc32_liblljni.so").is_file(), reason="IBM-RE S120 corpus not mounted")
def test_s120_gap2_ppc32_secure_plt_call_graphs_and_parity() -> None:
    for nm, min_edges in [
        ("loadl_ppc32_liblljni.so", 1400),
        ("xcat_ppc32_libxcatcim.so", 5000),
        ("xcat_ppc32_xCAT_cim_client", 1500),
    ]:
        bp = S120_STG / nm
        bc = BinaryContext.build(str(bp))
        wa = WindowAnalyzer(bp.read_bytes(), path=str(bp))
        assert len(bc.plt) == len(wa.plt)
        assert len(bc.call_edges) >= min_edges
        named = sum(1 for _, _, lbl in bc.call_edges if lbl and not lbl.startswith("sub_"))
        assert named / len(bc.call_edges) >= 0.99


@pytest.mark.skipif(not (S120_STG / "vv_i386_audfile.so").is_file(), reason="IBM-RE S120 corpus not mounted")
def test_s120_gap3_nonpic_i386_et_dyn_dt_textrel() -> None:
    for nm, min_edges in [("vv_i386_audfile.so", 350), ("vv_i386_libvtbnfc31.so", 2000)]:
        bp = S120_STG / nm
        bc = BinaryContext.build(str(bp))
        assert len(bc.call_edges) >= min_edges
        named = sum(1 for _, _, lbl in bc.call_edges if lbl and not lbl.startswith("sub_"))
        assert named == len(bc.call_edges)


@pytest.mark.skipif(not (S120_STG / "rocm_ppc64le_rccl_gfx90a.kpack").is_file(), reason="IBM-RE S120 corpus not mounted")
def test_s120_gap4a_real_rocm_kpack_v1_and_cli(capsys) -> None:
    kp = S120_STG / "rocm_ppc64le_rccl_gfx90a.kpack"
    raw = kp.read_bytes()
    arc = parse_rocm_kpack(raw, source=kp.name)
    assert arc.frame_count == 15
    assert len(arc.entries) == 15
    assert arc.group_name == "rccl_lib"
    assert arc.gfx_arch_family == "gfx90a"
    f2 = extract_kpack_frame(raw, 2)
    assert len(f2) == 5144
    assert f2[:4] == b"\x7fELF"
    assert struct.unpack_from("<H", f2, 18)[0] == 224  # EM_AMDGPU
    rc = main_pkg(["kpack-info", str(kp)])
    assert rc == 0
    assert '"group_name": "rccl_lib"' in capsys.readouterr().out


@pytest.mark.skipif(not (S120_STG / "cc_hp11_ia64_libatriasquidcore.so").is_file(), reason="IBM-RE S120 corpus not mounted")
def test_s120_gap4b_hpux_ia64_32b_text_veneers() -> None:
    for nm, min_edges in [
        ("cc_hp11_ia64_libatriasquidcore.so", 15000),
        ("cc_hp11_ia64_libatriadbrpc.so", 4000),
        ("cc_hp11_ia64_libatriafxds.so", 4000),
    ]:
        bp = S120_STG / nm
        bc = BinaryContext.build(str(bp))
        assert len(bc.call_edges) >= min_edges
        named = sum(1 for _, _, lbl in bc.call_edges if lbl and not lbl.startswith("sub_"))
        assert named == len(bc.call_edges)


@pytest.mark.skipif(not PPC476_RPM.is_file(), reason="IBM-RE PPC476-Toolchain not mounted")
def test_s120_gap5_large_rpm_header_only_and_streaming() -> None:
    hpkg = parse_rpm_header_only(PPC476_RPM)
    assert len(hpkg.header_files) >= 6000
    assert sum(f.size for f in hpkg.header_files) > 400_000_000
    elf = extract_rpm_member(PPC476_RPM, "/opt/ppc476-tools/bin/powerpc-linux-gnuppc476-elfedit")
    assert len(elf) == 62908
    assert elf[:4] == b"\x7fELF"
    with pytest.raises(PkgArchiveError):
        extract_rpm_member(PPC476_RPM, "/nonexistent/member.bin", max_stream_bytes=1024 * 1024)
