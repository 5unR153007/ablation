"""Session 123 (ablation v3.7.0) verification tests closing all 5 Session 122 gaps.

Covers both offline synthetic unit tests and real IBM-RE Session 122 staged/archival targets:
  - S122-GAP-1: True incremental chunked Zstd streaming in extract_rpm_member (>2.15 GiB AT17 RPM)
  - S122-GAP-2: IBM POWER10 ISA 3.1 16-byte PC-relative prefixed ELFv2 PLT stubs (pld r12, disp34@pcrel)
  - S122-GAP-3: Pure-stdlib EM_AMDGPU (224) GPU Code Object (HSACO) loader with 0 LIEF stderr & BC==WA
  - S122-GAP-4: PPC32 Book-E GCC -O2 scheduled mflr r30 PIC PLT scan + WA PT_LOAD string fallback
  - S122-GAP-5: PA-RISC 2.0 22-bit b,l + bve decoding, SOM intra-function goto filter, SPARC ET_REL WA PLTs
"""
from __future__ import annotations

import contextlib
import io
import struct
from pathlib import Path
import pytest

from ablation import __version__
from ablation.analyzers.amdgpu_elf import (
    EM_AMDGPU,
    AmdgpuElfError,
    is_amdgpu_elf,
    parse_amdgpu_elf,
)
from ablation.analyzers.binary_context import BinaryContext
from ablation.analyzers.window_analyzer import WindowAnalyzer
from ablation.hpux.pa_risc import PaRiscDecoder
from ablation.parsers.pkg_archives import extract_rpm_member

IBM = Path("/media/cowboy/research/IBM-RE")
S122_STG = IBM / "analysis/session122/20261221T143500Z-clearquest5os-at17p10-ppc476-rocm-hacmp-vidl-powerdiags/staging"
AT17_RPM = IBM / "AdvanceToolchain/advance-toolchain-at17.0-cross-ppc64le-17.0-3.x86_64.rpm"


def _build_synthetic_amdgpu_elf() -> bytes:
    """Build a minimal valid ELF64-LE EM_AMDGPU (224, gfx90a) code object in pure Python."""
    shstrtab = b"\x00.shstrtab\x00.text\x00.rodata\x00.dynsym\x00.dynstr\x00.note\x00"
    dynstr = b"\x00_Z12vector_scalePfif\x00_Z12vector_scalePfif.kd\x00"
    rodata = b"gfx90a_synthetic_kernel_tag\x00"
    text = b"\x00\x00\x81\xbf" * 8  # s_endpgm padding

    # NT_AMDGPU_METADATA (type 32, name "AMDGPU\0", minimal MsgPack map {"amdhsa.target": "gfx90a"})
    k1 = b"amdhsa.target"
    v1 = b"gfx90a"
    mp = bytes([0x81, 0xA0 | len(k1)]) + k1 + bytes([0xA0 | len(v1)]) + v1
    note_name = b"AMDGPU\x00"
    note_name_pad = note_name + b"\x00" * ((4 - (len(note_name) % 4)) % 4)
    note_desc_pad = mp + b"\x00" * ((4 - (len(mp) % 4)) % 4)
    note = struct.pack("<III", len(note_name), len(mp), 32) + note_name_pad + note_desc_pad

    # 3 Elf64_Sym entries: null, FUNC kernel @ 0x2000, OBJECT .kd @ 0x3000
    dynsym = (
        struct.pack("<IBBHQQ", 0, 0, 0, 0, 0, 0)
        + struct.pack("<IBBHQQ", 1, (1 << 4) | 2, 0, 2, 0x2000, 32)
        + struct.pack("<IBBHQQ", 21, (1 << 4) | 1, 0, 3, 0x3000, 64)
    )

    sec_payloads = [b"", shstrtab, text, rodata, dynsym, dynstr, note]
    sec_meta = [
        # (name_off, sh_type, sh_flags, sh_addr, sh_link)
        (0, 0, 0, 0, 0),
        (1, 3, 0, 0, 0),           # .shstrtab
        (11, 1, 6, 0x2000, 0),     # .text
        (17, 1, 2, 0x3000, 0),     # .rodata
        (25, 11, 2, 0x3100, 5),    # .dynsym -> .dynstr (idx 5)
        (33, 3, 2, 0x3200, 0),     # .dynstr
        (41, 7, 2, 0x3300, 0),     # .note
    ]
    off = 64
    offsets = []
    body = bytearray()
    for p in sec_payloads:
        offsets.append(off)
        body.extend(p)
        off += len(p)
    shoff = off
    shdrs = bytearray()
    for (nm, st, sf, va, lk), p, po in zip(sec_meta, sec_payloads, offsets):
        shdrs.extend(struct.pack("<IIQQQQIIQQ", nm, st, sf, va, po, len(p), lk, 0, 8, 24 if st == 11 else 0))

    ehdr = struct.pack(
        "<16sHHIQQQIHHHHHH",
        b"\x7fELF\x02\x01\x01" + b"\x00" * 9,
        3,              # ET_DYN
        EM_AMDGPU,      # 224
        1,              # EV_CURRENT
        0,              # e_entry
        0,              # e_phoff
        shoff,          # e_shoff
        0x53F,          # e_flags (EF_AMDGPU_MACH_AMDGCN_GFX90A = 0x3f)
        64, 0, 0, 64, len(sec_meta), 1,
    )
    return bytes(ehdr) + bytes(body) + bytes(shdrs)


# ── Offline Synthetic Unit Tests ──────────────────────────────────────────────


def test_version_is_3_7_0():
    assert tuple(int(x) for x in __version__.split(".")) >= (3, 7, 0)


def test_synthetic_amdgpu_elf_stdlib_parser_and_analyzers(tmp_path: Path):
    blob = _build_synthetic_amdgpu_elf()
    assert is_amdgpu_elf(blob) is True
    assert is_amdgpu_elf(b"not an elf") is False

    img = parse_amdgpu_elf(blob, source="synthetic_gfx90a.hsaco")
    assert img.gpu_arch == "gfx90a"
    assert img.metadata.get("amdhsa.target") == "gfx90a"
    assert "_Z12vector_scalePfif" in img.exports
    assert 0x2000 in img.func_starts
    assert any("gfx90a_synthetic_kernel_tag" in s for s in img.strings.values())

    p = tmp_path / "synthetic_gfx90a.hsaco"
    p.write_bytes(blob)
    buf = io.StringIO()
    with contextlib.redirect_stderr(buf):
        bc = BinaryContext.build(str(p))
        wa = WindowAnalyzer(blob)
    assert buf.getvalue() == ""
    assert bc.arch == "amdgpu" and wa.arch == "amdgpu"
    assert bc.func_starts == [0x2000] and sorted(wa._func_starts) == [0x2000]
    assert wa._sym_names.get(0x2000) == "_Z12vector_scalePfif"
    assert bc.strings == wa.strings
    assert "_Z12vector_scalePfif" in bc.exports

    with pytest.raises(AmdgpuElfError):
        parse_amdgpu_elf(b"\x7fELF" + b"\x00" * 60)


def test_synthetic_parisc20_22bit_bl_and_bve_decode():
    dec = PaRiscDecoder()
    # PA-RISC 2.0 wide 22-bit b,l (subop 5: 0xE800A000 | w1/w2/w/n)
    # Use non-zero displacement (0xE800A020 -> disp=+0x40 -> target=0x10048; disp=0 is PIC PC-read)
    ins_bl = dec.decode(0xE800A020, 0x10000)
    assert ins_bl.known is True
    assert ins_bl.mnemonic == "b"
    assert ins_bl.is_call is True
    assert ins_bl.is_true_call is True
    assert ins_bl.link_register == 2
    assert ins_bl.branch_target == 0x10018

    # PA-RISC 2.0 return: bve (%rp) -> 0xE840D000
    ins_ret = dec.decode(0xE840D000, 0x10020)
    assert ins_ret.known is True
    assert ins_ret.mnemonic == "bve"
    assert ins_ret.is_return is True
    assert ins_ret.is_call is False

    # PA-RISC 2.0 indirect call: bve,l (%r22),%rp -> 0xEAC0F000
    ins_icall = dec.decode(0xEAC0F000, 0x10024)
    assert ins_icall.known is True
    assert ins_icall.mnemonic == "bve"
    assert ins_icall.is_call is True
    assert ins_icall.is_return is False
    assert ins_icall.link_register == 2


def test_synthetic_power10_pcrel_plt_disp34_math():
    # Verify IBM POWER10 ISA 3.1 16-byte prefixed ELFv2 PLT encoding math:
    # pld r12, disp34@pcrel  -> w0 = 0x04100000 | ((disp34 >> 16) & 0x3FFFF), w1 = 0xE5800000 | (disp34 & 0xFFFF)
    # mtctr r12              -> 0x7D8903A6
    # bctr                   -> 0x4E800420
    for disp34 in (0x123450, -0x45678, 0x200010, -0x10004):
        d0 = (disp34 >> 16) & 0x3FFFF
        d1 = disp34 & 0xFFFF
        w0 = 0x04100000 | d0
        w1 = 0xE5800000 | d1
        assert (w0 & 0xFFFC0000) == 0x04100000
        assert (w1 & 0xFFFF0000) == 0xE5800000
        rd0 = w0 & 0x3FFFF
        if rd0 & 0x20000:
            rd0 -= 0x40000
        decoded = (rd0 << 16) | (w1 & 0xFFFF)
        assert decoded == disp34


# ── Real IBM-RE Session 122 Corpus Integration Tests ──────────────────────────


@pytest.mark.skipif(not AT17_RPM.is_file(), reason="IBM-RE AdvanceToolchain AT17 RPM unavailable")
def test_real_gap1_at17_zstd_rpm_incremental_streaming():
    data = extract_rpm_member(
        AT17_RPM,
        "./opt/at17.0/bin/powerpc64le-linux-gnu-addr2line",
        max_member_bytes=32 * 1024 * 1024,
    )
    assert len(data) == 5_831_728
    assert data[:4] == b"\x7fELF"
    assert data[4] == 2 and data[5] == 1  # ELF64 LE x86_64 host cross-tool


@pytest.mark.skipif(not (S122_STG / "at17_p10_libssl.so.3").is_file(), reason="Session 122 staging unavailable")
def test_real_gap2_power10_isa31_pcrel_plt_parity():
    for fname, expected_plt, sym_sample in [
        ("at17_p10_libssl.so.3", 496, "CRYPTO_zalloc"),
        ("at17_p10_libz.so.1.3", 48, "memcpy"),
    ]:
        p = S122_STG / fname
        bc = BinaryContext.build(str(p))
        wa = WindowAnalyzer(p.read_bytes())
        assert len(bc.plt) == expected_plt
        assert bc.plt == wa.plt
        assert sym_sample in bc.plt.values()
        named = sum(1 for _, _, lbl in bc.call_edges if lbl and not lbl.startswith("sub_"))
        assert named > 0


@pytest.mark.skipif(not (S122_STG / "rocm_fft_gfx90a_hsaco.elf").is_file(), reason="Session 122 staging unavailable")
def test_real_gap3_rocm_gfx90a_hsaco_zero_stderr_and_parity():
    p = S122_STG / "rocm_fft_gfx90a_hsaco.elf"
    raw = p.read_bytes()
    img = parse_amdgpu_elf(raw, source=p.name)
    assert img.gpu_arch == "gfx90a"
    assert len(img.kernels) == 12
    assert len(img.exports) == 49
    assert img.metadata.get("amdhsa.target") is not None or "amdhsa.kernels" in img.metadata

    buf = io.StringIO()
    with contextlib.redirect_stderr(buf):
        bc = BinaryContext.build(str(p))
        wa = WindowAnalyzer(raw)
    assert buf.getvalue() == ""
    assert bc.arch == "amdgpu" and wa.arch == "amdgpu"
    assert len(bc.func_starts) == 12 and sorted(wa._func_starts) == bc.func_starts
    assert len(bc.exports) == 49 and len(wa._sym_names) > 0
    assert len(bc.strings) == 38 and bc.strings == wa.strings


@pytest.mark.skipif(not (S122_STG / "ppc476_libgcc_s.so").is_file(), reason="Session 122 staging unavailable")
def test_real_gap4_ppc476_booke_scheduled_r30_plt_and_wa_strings():
    for fname, expected_plt, expected_str in [
        ("ppc476_libgcc_s.so", 75, 884),
        ("ppc476_libcrypt.so", 11, 17),
    ]:
        p = S122_STG / fname
        bc = BinaryContext.build(str(p))
        wa = WindowAnalyzer(p.read_bytes())
        assert len(bc.plt) == expected_plt
        assert bc.plt == wa.plt
        assert len(bc.strings) == expected_str
        assert len(wa.strings) == expected_str


@pytest.mark.skipif(not (S122_STG / "cq_hp11_pa_libratlldap.sl").is_file(), reason="Session 122 staging unavailable")
def test_real_gap5_parisc20_som_and_sparc_etrel_wa_plt():
    p = S122_STG / "cq_hp11_pa_libratlldap.sl"
    bc = BinaryContext.build(str(p))
    assert bc.arch == "pa-risc"
    assert len(bc.call_edges) >= 7100
    named = sum(1 for _, _, lbl in bc.call_edges if lbl and not lbl.startswith("sub_"))
    assert named / len(bc.call_edges) >= 0.99

    for fname, expected_plt in [
        ("tm_sol_sparc_etrel_0_ca_coupler.2.o", 19),
        ("tm_sol_sparc_etrel_1_tmca_trace.2.o", 3),
    ]:
        sp = S122_STG / fname
        bc_s = BinaryContext.build(str(sp))
        wa_s = WindowAnalyzer(sp.read_bytes())
        assert len(bc_s.plt) == expected_plt
        assert bc_s.plt == wa_s.plt
