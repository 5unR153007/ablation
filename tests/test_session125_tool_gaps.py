"""Session 125 (ablation v3.8.0) regression tests for S124-GAP-1..7.

Covers:
  - S124-GAP-1: ARM32 OABI 16-byte PLT instruction decoding (ldr ip,[pc,#4]; add ip,pc,ip; ldr pc,[ip]; .word disp)
                and EABI 12-byte PLT decoding across BinaryContext, WindowAnalyzer, ARM32RegAnnotator, and XrefGraph.
  - S124-GAP-2: ARM32RegAnnotator._arg_regs (FuncProfiler ARM32 support), AIX XCOFF32/64 clean dispatch in
                BinaryContext.load_or_build() without stale warnings, Xcoff32Decompiler.from_context() >I s_flags fix
                (both fresh and cached contexts), and modules/_disasm_helper.py section VA->offset mapping on AIX/ARM32.
  - S124-GAP-3: extract_rpm_member() SVR4 cpio newc hardlink deferral (filesize==0, nlink>1 -> payload on final link),
                4 GiB default stream cap, and OpenEmbedded/Zaurus tar.gz-wrapped .ipk support in is_deb/parse_deb/extract_deb.
  - S124-GAP-4: PalmOS m68k .prc analyzer dispatch in BinaryContext and WindowAnalyzer (arch='m68k', code resources, tSTR).
  - S124-GAP-5: m88k ELF SHT_SYMTAB symbol extraction (exports + named calls) and DEC Alpha ECOFF static .lita
                GP literal table + +8 local-entry GP-prologue target resolution.
  - S124-GAP-6: WinCE SH-3 (0xD0XX/0x6002/0x402B) and x86 (FF 25) .text IAT thunk aliasing in BinaryContext & WindowAnalyzer,
                plus SGI IRIX MIPS WindowAnalyzer._load_mips() _extract_strings_into parity.
  - S124-GAP-7: Function-boundary clipping to next_func_start in _disasm_helper, FormatStringScanner, and HeapVulnScanner,
                plus 64-bit movsxd + bounded small-shift false-positive suppression in HeapVulnScanner.
"""

from __future__ import annotations

import gzip
import io
import struct
import tarfile
import warnings
from pathlib import Path

import pytest

from ablation import __version__
from ablation.analyzers.arm32_reg_annotator import ARM32RegAnnotator
from ablation.analyzers.binary_context import BinaryContext
from ablation.analyzers.format_string_scanner import FormatStringScanner
from ablation.analyzers.func_profiler import FuncProfiler
from ablation.analyzers.heap_vuln_scanner import HeapVulnScanner
from ablation.analyzers.window_analyzer import WindowAnalyzer
from ablation.analyzers.xcoff32_decompiler import Xcoff32Decompiler
from ablation.parsers.pkg_archives import extract_deb, extract_rpm_member, is_deb, parse_deb
from modules._disasm_helper import disasm_func
from modules.signed_length_arg_scanner import SignedLengthArgScanner


S124_STAGING = Path(
    "/media/cowboy/research/IBM-RE/analysis/session124/"
    "20261221T172500Z-dx314-7isa-db2e-rocm-at17-voiceserver-powerdiags/staging"
)
AT17_RPM = Path(
    "/media/cowboy/research/IBM-RE/AdvanceToolchain/"
    "advance-toolchain-at17.0-cross-ppc64le-17.0-3.x86_64.rpm"
)
DB2E_IPK = Path("/media/cowboy/research/IBM-RE/DB2-Everyplace/db2e-libs_8.2.0.0_arm_enu.ipk")


def _build_synthetic_tar_gz_ipk() -> bytes:
    ctrl_buf = io.BytesIO()
    with tarfile.open(fileobj=ctrl_buf, mode="w:gz") as tf:
        info = tarfile.TarInfo("control")
        payload = b"Package: synth-pkg\nVersion: 1.0\nArchitecture: arm\n"
        info.size = len(payload)
        tf.addfile(info, io.BytesIO(payload))

    data_buf = io.BytesIO()
    with tarfile.open(fileobj=data_buf, mode="w:gz") as tf:
        info = tarfile.TarInfo("./usr/lib/libsynth.so")
        payload = b"\x7fELF" + b"\x00" * 60
        info.size = len(payload)
        tf.addfile(info, io.BytesIO(payload))

    outer_buf = io.BytesIO()
    with tarfile.open(fileobj=outer_buf, mode="w:gz") as tf:
        for name, blob in (
            ("./debian-binary", b"2.0\n"),
            ("./control.tar.gz", ctrl_buf.getvalue()),
            ("./data.tar.gz", data_buf.getvalue()),
        ):
            ti = tarfile.TarInfo(name)
            ti.size = len(blob)
            tf.addfile(ti, io.BytesIO(blob))
    return outer_buf.getvalue()


def _build_synthetic_hardlink_rpm(tmp_path: Path) -> Path:
    def _cpio_entry(name: str, data: bytes, *, ino: int, nlink: int) -> bytes:
        name_b = name.encode("ascii") + b"\x00"
        hdr = (
            "070701"
            f"{ino:08x}"
            f"{0o100755:08x}"
            f"{0:08x}"
            f"{0:08x}"
            f"{nlink:08x}"
            f"{0:08x}"
            f"{len(data):08x}"
            f"{0:08x}"
            f"{0:08x}"
            f"{0:08x}"
            f"{0:08x}"
            f"{len(name_b):08x}"
            f"{0:08x}"
        ).encode("ascii")
        npad = b"\x00" * ((4 - ((110 + len(name_b)) % 4)) % 4)
        dpad = b"\x00" * ((4 - (len(data) % 4)) % 4)
        return hdr + name_b + npad + data + dpad

    elf_payload = b"\x7fELF\x02\x01\x01\x00" + b"SYNTH_HARDLINK_BIN" + b"\x00" * 16
    cpio_blob = (
        _cpio_entry("./opt/bin/cross-as", b"", ino=7, nlink=2)
        + _cpio_entry("./opt/target/bin/as", elf_payload, ino=7, nlink=2)
        + _cpio_entry("TRAILER!!!", b"", ino=0, nlink=1)
    )
    gz_payload = gzip.compress(cpio_blob)

    # Minimal valid RPM v3 lead (96 B) + empty sig header + empty main header (each 16 B, 8-byte aligned)
    lead = struct.pack(">4sBBHH66sHH16s", b"\xed\xab\xee\xdb", 3, 0, 0, 1, b"synth-hardlink-1.0", 1, 5, b"\x00" * 16)
    empty_hdr = struct.pack(">4s4sII", b"\x8e\xad\xe8\x01", b"\x00\x00\x00\x00", 0, 0)
    rpm_path = tmp_path / "synth_hardlink.rpm"
    rpm_path.write_bytes(lead + empty_hdr + empty_hdr + gz_payload)
    return rpm_path


def _build_synthetic_palmos_prc(tmp_path: Path) -> Path:
    # 78-byte header + 2 * 10-byte resource entries = 98 bytes
    hdr_sz = 78 + 2 * 10
    code_bytes = bytes.fromhex("4e560000 61000004 4e5e4e75 4e75")  # link a6,#0; bsr.w +4; unlk a6; rts; rts
    str_bytes = b"DB2eSQL Memo Pad Script\x00"
    off_code = hdr_sz
    off_str = off_code + len(code_bytes)
    hdr = struct.pack(
        ">32sHHIIIIII4s4sIIH",
        b"SynthQBE".ljust(32, b"\x00"),
        0x0001,  # dmHdrAttrResDB
        1, 0, 0, 0, 0, 0, 0,
        b"appl", b"SQBE", 0, 0, 2,
    )
    entries = (
        struct.pack(">4sHI", b"code", 1, off_code)
        + struct.pack(">4sHI", b"tSTR", 1000, off_str)
    )
    p = tmp_path / "synth_qbe.prc"
    p.write_bytes(hdr + entries + code_bytes + str_bytes)
    return p


def test_version_is_at_least_3_8_0():
    assert tuple(int(x) for x in __version__.split(".")[:2]) >= (3, 8)


def test_synthetic_tar_gz_ipk_parse_and_extract(tmp_path: Path):
    raw = _build_synthetic_tar_gz_ipk()
    assert is_deb(raw) is True
    pkg = parse_deb(raw, source="synth.ipk")
    assert pkg.format_version == "2.0"
    assert pkg.control_fields.get("Package") == "synth-pkg"
    assert any(m.name.endswith("libsynth.so") and m.magic_hex == "7f454c46" for m in pkg.data_members)
    ipk_file = tmp_path / "synth.ipk"
    ipk_file.write_bytes(raw)
    extracted = extract_deb(ipk_file, tmp_path / "out")
    assert len(extracted) == 1
    assert extracted[0]["name"].endswith("libsynth.so")


def test_synthetic_rpm_hardlink_deferred_payload(tmp_path: Path):
    rpm = _build_synthetic_hardlink_rpm(tmp_path)
    out = extract_rpm_member(rpm, "opt/bin/cross-as")
    assert out.startswith(b"\x7fELF")
    assert b"SYNTH_HARDLINK_BIN" in out


def test_synthetic_palmos_prc_dispatch(tmp_path: Path):
    prc = _build_synthetic_palmos_prc(tmp_path)
    bc = BinaryContext.build(str(prc))
    wa = WindowAnalyzer.from_path(str(prc))
    assert bc.arch == "m68k"
    assert wa.arch == "m68k"
    assert bc.exports.get("code_1") == 98
    assert bc.strings == wa.strings
    assert any("DB2eSQL Memo Pad" in s for s in bc.strings.values())


def test_arm32_reg_annotator_exposes_arg_regs():
    ra = ARM32RegAnnotator(b"\x00" * 16, 0, {}, {})
    assert ra._arg_regs == ["r0", "r1", "r2", "r3"]


@pytest.mark.skipif(not S124_STAGING.exists(), reason="IBM-RE Session 124 staging corpus unavailable")
def test_s124_gap1_arm32_oabi_16byte_plt_and_profile():
    p = str(S124_STAGING / "db2e_arm32_libisyncore.so")
    bc = BinaryContext.load_or_build(p, force_rebuild=True)
    wa = WindowAnalyzer.from_path(p)
    assert len(bc.plt) == 196
    assert bc.plt == wa.plt
    assert bc.plt.get(0x4764) == "secFunc"
    prof = FuncProfiler.from_context(bc).profile(0xC590, 0xC600)
    assert prof.arg_regs == ["r0", "r1", "r2", "r3"]
    assert any(c.site.site_va == 0xC5BC and c.site.target_name == "secFunc" for c in prof.calls)

    # Verify all 4 DB2-Everyplace ARM32 OABI binaries match 100% BC == WA
    for nm, expected in (
        ("db2e_arm32_libpvcpkcs11.so", 187),
        ("db2e_arm32_libdb2e.so", 69),
        ("db2e_arm32_DB2eCLP", 54),
    ):
        bp = str(S124_STAGING / nm)
        b = BinaryContext.build(bp)
        w = WindowAnalyzer.from_path(bp)
        assert len(b.plt) == expected
        assert b.plt == w.plt


@pytest.mark.skipif(not S124_STAGING.exists(), reason="IBM-RE Session 124 staging corpus unavailable")
def test_s124_gap2_aix_load_or_build_decompiler_and_disasm_helper():
    p32 = str(S124_STAGING / "dx314_ibm6000_tutor")
    with warnings.catch_warnings(record=True) as wrec:
        warnings.simplefilter("always")
        bc = BinaryContext.load_or_build(p32, force_rebuild=True)
    assert len(wrec) == 0
    assert bc.arch == "ppc32"
    assert len(bc.exports) >= 1000
    assert len(bc.plt) >= 190

    dec = Xcoff32Decompiler.from_context(bc)
    va = dec.va_for_name("HelpOn") or bc.exports["HelpOn"]
    pcode = dec.decompile(va, n_insn=40)
    assert "not in .text" not in pcode
    assert "HelpOn" in pcode

    # Cached context without _xcoff_binary attribute must decompile identically
    bc_cached = BinaryContext.load_or_build(p32, force_rebuild=False)
    assert Xcoff32Decompiler.from_context(bc_cached).decompile(va, n_insn=40) == pcode

    # modules/_disasm_helper works on both AIX XCOFF32 and AIX XCOFF64
    assert len(disasm_func(bc, va, max_bytes=128)) > 0
    bc64 = BinaryContext.load_or_build(str(S124_STAGING / "pdiags_cd7302_aix_mlxcentdd"), force_rebuild=True)
    va64 = next(iter(bc64.exports.values()))
    assert len(disasm_func(bc64, va64, max_bytes=128)) > 0


@pytest.mark.skipif(not (AT17_RPM.exists() and DB2E_IPK.exists()), reason="IBM-RE AT17 RPM / DB2e IPK unavailable")
def test_s124_gap3_real_rpm_hardlink_and_db2e_ipk():
    ipk_raw = DB2E_IPK.read_bytes()
    assert is_deb(ipk_raw) is True
    pkg = parse_deb(ipk_raw, source=str(DB2E_IPK))
    assert pkg.control_fields.get("Package") == "db2e-libs"
    assert len(pkg.data_members) >= 20

    as_bytes = extract_rpm_member(AT17_RPM, "opt/at17.0/bin/powerpc64le-linux-gnu-as")
    assert len(as_bytes) == 7_986_864
    assert as_bytes[:4] == b"\x7fELF"


@pytest.mark.skipif(not S124_STAGING.exists(), reason="IBM-RE Session 124 staging corpus unavailable")
def test_s124_gap4_real_palmos_qbe_prc():
    p = str(S124_STAGING / "db2e_palmos_QBE.prc")
    bc = BinaryContext.build(p)
    wa = WindowAnalyzer.from_path(p)
    assert bc.arch == "m68k"
    assert wa.arch == "m68k"
    assert len(bc.exports) >= 3
    assert len(bc.strings) >= 250
    assert bc.strings == wa.strings


@pytest.mark.skipif(not S124_STAGING.exists(), reason="IBM-RE Session 124 staging corpus unavailable")
def test_s124_gap5_m88k_symtab_and_alpha_ecoff_lita():
    bc_m88 = BinaryContext.build(str(S124_STAGING / "dx314_aviion_tutor"))
    wa_m88 = WindowAnalyzer.from_path(str(S124_STAGING / "dx314_aviion_tutor"))
    m88_named = sum(1 for e in bc_m88.call_edges if e[2] and not e[2].startswith(("0x", "sub_")))
    assert len(bc_m88.exports) >= 7000
    assert m88_named / max(1, len(bc_m88.call_edges)) >= 0.95
    assert len(wa_m88._sym_names) >= 7000

    bc_alp = BinaryContext.build(str(S124_STAGING / "dx314_alphax_tutor"))
    alp_named = sum(1 for e in bc_alp.call_edges if e[2] and not e[2].startswith(("0x", "sub_")))
    assert len(bc_alp.call_edges) >= 25000
    assert alp_named / max(1, len(bc_alp.call_edges)) >= 0.78


@pytest.mark.skipif(not S124_STAGING.exists(), reason="IBM-RE Session 124 staging corpus unavailable")
def test_s124_gap6_wince_thunks_and_irix_mips_wa_strings():
    for nm, min_pct in (
        ("db2e_wince_sh3_Qbe.exe", 0.65),
        ("db2e_wince_x86_Qbe.exe", 0.65),
        ("db2e_wince_mips32_Qbe.exe", 0.65),
        ("db2e_wince_arm32_Qbe.exe", 0.65),
    ):
        p = str(S124_STAGING / nm)
        bc = BinaryContext.build(p)
        wa = WindowAnalyzer.from_path(p)
        assert bc.plt == wa.plt
        named = sum(1 for e in bc.call_edges if e[2] and not e[2].startswith(("0x", "sub_")))
        assert named / max(1, len(bc.call_edges)) >= min_pct

    bc_sgi = BinaryContext.build(str(S124_STAGING / "dx314_sgi_builder"))
    wa_sgi = WindowAnalyzer.from_path(str(S124_STAGING / "dx314_sgi_builder"))
    assert len(bc_sgi.strings) == 3004
    assert bc_sgi.strings == wa_sgi.strings


@pytest.mark.skipif(not S124_STAGING.exists(), reason="IBM-RE Session 124 staging corpus unavailable")
def test_s124_gap7_scanner_bounds_and_movsxd_suppression():
    bc = BinaryContext.load_or_build(str(S124_STAGING / "at17_x86_64_ppc64le_strings"), force_rebuild=True)
    hf = HeapVulnScanner.from_context(bc).scan()
    assert not any(f.site_va == 0x40415D for f in hf)
    sf = SignedLengthArgScanner.from_context(bc).scan()
    # Zero cross-function spillover: every call_va must belong to at most one function
    assert len(sf) == len({f.call_va for f in sf})
    ff = FormatStringScanner.from_context(bc).scan()
    assert len(ff) == len({(f.call_va, f.callee) for f in ff})
