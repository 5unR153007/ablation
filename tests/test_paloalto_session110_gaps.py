"""Unit and real-corpus regression tests for Session 110 PaloAlto multi-platform tool gaps.

Covers:
  P1: Pure-stdlib Mach-O & Universal/Fat Mach-O loader + LC_FUNCTION_STARTS + LC_CODE_SIGNATURE
      wired into BinaryContext, WindowAnalyzer, zoe-re, and ``ablation macho``
  P2: Stripped ARM32/Thumb-2 ELF .ARM.exidx PREL31 + Thumb-2 BL/BLX + PIE LDR+ADD PC string xrefs
      + WindowAnalyzer Thumb-2 auto-mode
  P3: Vectorized non-adjacent AArch64 ADRP+ADD (gap 1..8) string xrefs across ELF, PE, and Mach-O
  P4: Pure-stdlib OLE2/CFBF + Windows Installer (.msi) table, Authenticode, and CAB parser + CLI
  P5: Apple XAR XMLDSig/CMS X.509 cert chain + Apple BOMStore (Bom) + pbzx chunked payload support
  P6: C++ STL/CRT boilerplate filtering, pure-stdlib Itanium basic demangler, full-binary strided
      candidate selection, and O(1) BinaryContext export reverse lookup
"""

from __future__ import annotations

import hashlib
import io
import json
import lzma
import struct
import subprocess
import tempfile
from pathlib import Path
from typing import List

import pytest

from ablation.analyzers.binary_context import BinaryContext
from ablation.analyzers.macho_loader import (
    CSMAGIC_BLOBWRAPPER,
    CSMAGIC_CODEDIRECTORY,
    CSMAGIC_EMBEDDED_ENTITLEMENTS,
    CSMAGIC_EMBEDDED_SIGNATURE,
    FAT_MAGIC,
    LC_CODE_SIGNATURE,
    LC_FUNCTION_STARTS,
    LC_LOAD_DYLIB,
    LC_SEGMENT_64,
    MH_CIGAM_64,
    MachoError,
    extract_macho_call_edges,
    extract_macho_string_xrefs,
    is_macho_or_fat,
    parse_fat_slices,
    parse_macho,
    scan_arm64_adrp_add_string_xrefs,
)
from ablation.analyzers.window_analyzer import WindowAnalyzer
from ablation.parsers.msi_ole2 import (
    MsiOleError,
    decode_msi_stream_name,
    extract_msi_cabs,
    is_cfbf,
    parse_msi,
    read_msi,
)
from ablation.parsers.xar import (
    XarError,
    decompress_pbzx,
    parse_bom,
    read_xar,
)
from ablation.zoe_stem.cellgemma_re import (
    demangle_itanium_basic,
    filter_re_noise_callees,
    is_cpp_boilerplate_symbol,
)
from ablation.zoe_stem.re_pipeline import ZoeReConfig, triage_binary

PALOALTO_ROOT = Path("/media/cowboy/research/PaloAlto")


def _encode_msi_stream_name(text: str) -> str:
    """Inverse helper for testing MSI 6-bit compressed stream-name decoding."""
    alpha = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz._"
    out: List[str] = []
    idx = 0
    if text.startswith("!"):
        out.append(chr(0x4840))
        idx = 1
    while idx < len(text):
        if idx + 1 < len(text) and text[idx] in alpha and text[idx + 1] in alpha:
            c0 = alpha.index(text[idx])
            c1 = alpha.index(text[idx + 1])
            out.append(chr(0x3800 + c0 + (c1 << 6)))
            idx += 2
        elif text[idx] in alpha:
            out.append(chr(0x4800 + alpha.index(text[idx])))
            idx += 1
        else:
            out.append(text[idx])
            idx += 1
    return "".join(out)


def _build_synthetic_arm64_macho() -> bytes:
    """Construct a valid minimal 64-bit little-endian ARM64 Mach-O with LC_FUNCTION_STARTS + LC_CODE_SIGNATURE."""
    text_vmaddr = 0x100000000
    text_fileoff = 0x1000
    cstring_fileoff = 0x1100
    funcstarts_fileoff = 0x1200
    codesig_fileoff = 0x1300

    # Code:
    #   func0 @ 0x100001000: ADRP X0, #0 (page 0x100001000); NOP; NOP; ADD X1, X0, #0x100; BL +0x10; RET
    #   func1 @ 0x100001018: RET
    # Encoding:
    #   ADRP X0, 0 -> 0x90000000
    #   NOP        -> 0xD503201F
    #   ADD X1, X0, #0x100 -> 0x91000000 | (0x100 << 10) | (0 << 5) | 1 = 0x91040001
    #   BL +0x8 (from 0x100001010 to 0x100001018 -> imm26 = +2) -> 0x94000002
    #   RET        -> 0xD65F03C0
    text_code = struct.pack(
        "<IIIIIII",
        0x90000000,  # 0x100001000: adrp x0, page
        0xD503201F,  # 0x100001004: nop
        0xD503201F,  # 0x100001008: nop
        0x91040001,  # 0x10000100c: add x1, x0, #0x100 -> 0x100001100
        0x94000002,  # 0x100001010: bl 0x100001018
        0xD65F03C0,  # 0x100001014: ret
        0xD65F03C0,  # 0x100001018: ret (func1)
    )
    cstring_data = b"SyntheticMachOString\x00"

    # ULEB128 func starts relative to text_vmaddr: +0x1000, +0x18, 0x00
    # 0x1000 in ULEB128: low 7 bits = 0x00 (with cont bit -> 0x80), high = 0x20 -> b"\x80\x20"
    funcstarts_data = bytes([0x80, 0x20, 0x18, 0x00])

    # CodeDirectory (version 0x20200 with identifier + team_id)
    ident = b"com.example.synth\x00"
    team = b"TEAM123456\x00"
    cd_hdr_sz = 52
    ident_off = cd_hdr_sz
    team_off = ident_off + len(ident)
    cd_body = ident + team
    cd_len = cd_hdr_sz + len(cd_body)
    cd_blob = (
        struct.pack(
            ">IIIIIIIII",
            CSMAGIC_CODEDIRECTORY,
            cd_len,
            0x20200,
            0x10000,  # hardened runtime
            cd_len,   # hashOffset
            ident_off,
            0,
            0,
            0x1300,
        )
        + struct.pack(">BBBBIII", 32, 2, 0, 12, 0, 0, team_off)
        + cd_body
    )
    ent_xml = b'<?xml version="1.0"?><plist><dict><key>com.apple.security.network.client</key><true/></dict></plist>'
    ent_blob = struct.pack(">II", CSMAGIC_EMBEDDED_ENTITLEMENTS, 8 + len(ent_xml)) + ent_xml
    cms_blob = struct.pack(">II", CSMAGIC_BLOBWRAPPER, 16) + b"\x30\x06\x00\x00\x00\x00\x00\x00"

    sb_hdr_sz = 12 + 3 * 8
    off_cd = sb_hdr_sz
    off_ent = off_cd + len(cd_blob)
    off_cms = off_ent + len(ent_blob)
    sb_total = off_cms + len(cms_blob)
    superblob = (
        struct.pack(">III", CSMAGIC_EMBEDDED_SIGNATURE, sb_total, 3)
        + struct.pack(">II", 0, off_cd)
        + struct.pack(">II", 5, off_ent)
        + struct.pack(">II", 0x10000, off_cms)
        + cd_blob
        + ent_blob
        + cms_blob
    )

    # Load commands: LC_SEGMENT_64 (2 sections), LC_LOAD_DYLIB, LC_FUNCTION_STARTS, LC_CODE_SIGNATURE
    sec_text = struct.pack(
        "<16s16sQQIIIIIIII",
        b"__text",
        b"__TEXT",
        text_vmaddr + text_fileoff,
        len(text_code),
        text_fileoff,
        2,
        0,
        0,
        0x80000400,
        0,
        0,
        0,
    )
    sec_cstr = struct.pack(
        "<16s16sQQIIIIIIII",
        b"__cstring",
        b"__TEXT",
        text_vmaddr + cstring_fileoff,
        len(cstring_data),
        cstring_fileoff,
        0,
        0,
        0,
        0x02,
        0,
        0,
        0,
    )
    seg_cmd_sz = 72 + 2 * 80
    lc_seg = (
        struct.pack(
            "<II16sQQQQIIII",
            LC_SEGMENT_64,
            seg_cmd_sz,
            b"__TEXT",
            text_vmaddr,
            0x4000,
            0,
            0x2000,
            5,
            5,
            2,
            0,
        )
        + sec_text
        + sec_cstr
    )
    dylib_name = b"/usr/lib/libSystem.B.dylib\x00"
    dylib_pad = (8 - (len(dylib_name) % 8)) % 8
    lc_dylib_sz = 24 + len(dylib_name) + dylib_pad
    lc_dylib = struct.pack("<IIIIII", LC_LOAD_DYLIB, lc_dylib_sz, 24, 0, 0x00010000, 0x00010000) + dylib_name + (b"\x00" * dylib_pad)
    lc_fstarts = struct.pack("<IIII", LC_FUNCTION_STARTS, 16, funcstarts_fileoff, len(funcstarts_data))
    lc_codesig = struct.pack("<IIII", LC_CODE_SIGNATURE, 16, codesig_fileoff, len(superblob))

    cmds = lc_seg + lc_dylib + lc_fstarts + lc_codesig
    hdr = struct.pack("<IIIIIIII", 0xFEEDFACF, 0x0100000C, 0, 2, 4, len(cmds), 0x200085, 0)

    buf = bytearray(codesig_fileoff + len(superblob) + 64)
    buf[0 : len(hdr)] = hdr
    buf[len(hdr) : len(hdr) + len(cmds)] = cmds
    buf[text_fileoff : text_fileoff + len(text_code)] = text_code
    buf[cstring_fileoff : cstring_fileoff + len(cstring_data)] = cstring_data
    buf[funcstarts_fileoff : funcstarts_fileoff + len(funcstarts_data)] = funcstarts_data
    buf[codesig_fileoff : codesig_fileoff + len(superblob)] = superblob
    return bytes(buf)


def test_macho_java_class_guard_and_synthetic_fat_binary(tmp_path: Path) -> None:
    # Java .class files start with 0xCAFEBABE + minor=0, major=52 (0x00000034)
    fake_java = struct.pack(">IHH", 0xCAFEBABE, 0, 52) + b"\x00" * 64
    assert not is_macho_or_fat(fake_java)
    assert parse_fat_slices(fake_java) == []

    thin = _build_synthetic_arm64_macho()
    assert is_macho_or_fat(thin)
    img = parse_macho(thin, source="synth_thin")
    assert img.arch == "arm64"
    assert img.func_starts == [0x100001000, 0x100001018]
    assert 0x100001100 in img.strings
    assert img.strings[0x100001100] == "SyntheticMachOString"
    assert "/usr/lib/libSystem.B.dylib" in img.dylibs
    assert img.code_signature.present is True
    assert img.code_signature.identifier == "com.example.synth"
    assert img.code_signature.team_id == "TEAM123456"
    assert img.code_signature.hardened_runtime is True
    assert "com.apple.security.network.client" in img.code_signature.entitlement_keys
    assert img.code_signature.cms_present is True

    edges = extract_macho_call_edges(img)
    assert (0x100001000, 0x100001018, "") in edges

    sx, fx = extract_macho_string_xrefs(img)
    assert 0x100001100 in sx
    assert 0x100001000 in fx and 0x100001100 in fx[0x100001000]

    # Wrap in a Universal Fat Mach-O container
    slice_off = 0x1000
    fat = bytearray(slice_off + len(thin))
    struct.pack_into(">II", fat, 0, FAT_MAGIC, 1)
    struct.pack_into(">IIIII", fat, 8, 0x0100000C, 0, slice_off, len(thin), 12)
    fat[slice_off : slice_off + len(thin)] = thin
    fat_bytes = bytes(fat)
    assert is_macho_or_fat(fat_bytes)
    assert len(parse_fat_slices(fat_bytes)) == 1

    fat_path = tmp_path / "synth_fat_macho"
    fat_path.write_bytes(fat_bytes)
    bc = BinaryContext.build(str(fat_path))
    assert bc.arch == "arm64"
    assert bc.func_starts == [0x100001000, 0x100001018]
    assert len(bc.call_edges) >= 1
    assert 0x100001100 in bc._str_xref_idx

    wa = WindowAnalyzer.from_path(str(fat_path))
    assert wa.arch == "arm64"
    lines = wa.dump(0x100001000, window=28)
    joined = "\n".join(lines).lower()
    assert "adrp" in joined and "ret" in joined


def test_arm64_adrp_add_non_adjacent_and_clobber_guard() -> None:
    # ADRP X2, page 0x10000; NOP; ADRP X2, page 0x20000 (clobbers X2); ADD X3, X2, #0x40
    # Expect hit at 0x20040, NOT 0x10040!
    # At PC=0x10000: ADRP X2, imm21=0 -> 0x90000002 (page=0x10000)
    # At PC=0x10004: NOP -> 0xD503201F
    # At PC=0x10008: ADRP X2, imm21=+0x10 (page=0x20000): immlo=0, immhi=4 -> (4<<5)|2 = 0x82 -> 0x90000082
    # At PC=0x1000c: ADD X3, X2, #0x40 -> 0x91010043
    code = struct.pack("<IIII", 0x90000002, 0xD503201F, 0x90000082, 0x91010043)
    strings = {0x10040: "ClobberedTarget", 0x20040: "ActiveTarget"}
    sx, _ = scan_arm64_adrp_add_string_xrefs(code, 0x10000, strings, [0x10000], max_gap=8)
    assert 0x20040 in sx
    assert 0x10040 not in sx


def test_msi_stream_name_decoder_and_invalid_input() -> None:
    for expected in ("!Property", "!File", "!_StringPool", "!_Columns", "!ServiceInstall", "Data1.cab"):
        encoded = _encode_msi_stream_name(expected)
        assert decode_msi_stream_name(encoded) == expected

    assert not is_cfbf(b"not-a-cfbf-file")
    with pytest.raises(MsiOleError):
        parse_msi(b"not-a-cfbf-file")


def test_pbzx_decompressor_raw_and_xz_chunks() -> None:
    raw_part = b"070707raw_cpio_chunk"
    xz_plain = b"xz_compressed_cpio_payload_bytes"
    xz_comp = lzma.compress(xz_plain)
    stream = (
        b"pbzx"
        + struct.pack(">Q", 0x01000000)
        + struct.pack(">QQ", len(raw_part), len(raw_part))
        + raw_part
        + struct.pack(">QQ", len(xz_plain), len(xz_comp))
        + xz_comp
    )
    assert decompress_pbzx(stream) == raw_part + xz_plain
    with pytest.raises(XarError):
        decompress_pbzx(stream, max_output=10)
    with pytest.raises(XarError):
        parse_bom(b"NotABomStore")


def test_cpp_boilerplate_filter_and_itanium_demangler() -> None:
    assert is_cpp_boilerplate_symbol("_ZNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE12_M_constructIPcEEvT_")
    assert is_cpp_boilerplate_symbol("_ZNKSt5ctypeIcE9do_narrowEcc")
    assert is_cpp_boilerplate_symbol("__stack_chk_fail")
    assert is_cpp_boilerplate_symbol("??0?$basic_string@DU?$char_traits@D@std@@@std@@QEAA@XZ")
    assert not is_cpp_boilerplate_symbol("CPsvDrvCtrl::OpenDevice")
    assert not is_cpp_boilerplate_symbol("SSL_CTX_new")

    assert demangle_itanium_basic("_ZN11CPsvDrvCtrl10OpenDeviceEv") == "CPsvDrvCtrl::OpenDevice"
    assert demangle_itanium_basic("__ZN3Pan7Service4InitEv") == "Pan::Service::Init"
    assert demangle_itanium_basic("_Z13psv_kext_loadv") == "psv_kext_load"
    assert demangle_itanium_basic("plain_c_func") == "plain_c_func"

    dom, trc, cpp = filter_re_noise_callees(
        ["SSL_connect", "CmnLogFunc", "_ZNSt7__cxx1112basic_string", "__cxa_atexit", "ioctl"]
    )
    assert dom == ["SSL_connect", "ioctl"]
    assert trc == ["CmnLogFunc"]
    assert cpp == ["_ZNSt7__cxx1112basic_string", "__cxa_atexit"]


@pytest.mark.skipif(not PALOALTO_ROOT.is_dir(), reason="PaloAlto research corpus not mounted")
def test_real_paloalto_msi_xar_macho_arm32_aarch64_closures(tmp_path: Path) -> None:
    # 1. Windows MSI pure-stdlib CFBF + tables + Authenticode + CAB extraction
    ua_msi = read_msi(PALOALTO_ROOT / "UaInstall-11.1.1-2.msi")
    assert ua_msi.properties.get("ProductName") == "User-ID Agent"
    assert ua_msi.digital_signature.get("present") is True
    assert any("Palo Alto" in cn for cn in ua_msi.digital_signature.get("common_names", []))
    assert len(ua_msi.embedded_cabs) == 1
    rows = extract_msi_cabs(ua_msi, tmp_path / "ua_cab")
    assert len(rows) == 12
    assert any(r.get("msi_filename") == "UaService.exe" for r in rows)

    arm64_msi = read_msi(PALOALTO_ROOT / "GlobalProtectARM64-6.3.3.1-1121.msi")
    assert arm64_msi.summary.get("template") == "Arm64;1033"
    assert arm64_msi.properties.get("ProductName") == "GlobalProtect"
    assert len(arm64_msi.tables.get("File", [])) == 55

    # 2. macOS XAR X.509 cert chain + Apple BOMStore
    pkg = read_xar(PALOALTO_ROOT / "GlobalProtect-6.3.3-c1121.pkg")
    assert pkg.toc_checksum_verified is True
    assert len(pkg.signatures) >= 2
    assert any("PXPZ95SK77" in cn for s in pkg.signatures for c in s.certificates for cn in c.common_names)
    boms = pkg.inspect_bom()
    assert boms["gp.pkg/Bom"]["entry_count"] == 438

    # 3. Linux ARM32 Thumb-2 .ARM.exidx + Thumb-2 BL + PIE LDR+ADD PC string xrefs
    arm32_dir = tmp_path / "arm32"
    subprocess.run(
        ["dpkg-deb", "-x", str(PALOALTO_ROOT / "diff/c42/GlobalProtect_deb_arm-6.3.3.1-674.deb"), str(arm32_dir)],
        check=True,
    )
    arm32_gps = arm32_dir / "opt/paloaltonetworks/globalprotect/PanGPS"
    bc_arm32 = BinaryContext.build(str(arm32_gps))
    assert bc_arm32.arch == "arm32"
    assert len(bc_arm32.func_starts) >= 4000
    assert len(bc_arm32.thumb_funcs) >= 3500
    assert len(bc_arm32.call_edges) >= 40000
    assert len(bc_arm32._str_xref_idx) >= 8000
    wa_arm32 = WindowAnalyzer.from_path(str(arm32_gps))
    dump_lines = wa_arm32.dump(0x22018, window=32)
    assert any("push" in ln and "lr" in ln for ln in dump_lines)

    # 4. Linux AArch64 non-adjacent ADRP+ADD string xrefs (> 8,000 vs prior 1,875)
    a64_dir = tmp_path / "aarch64"
    subprocess.run(
        ["dpkg-deb", "-x", str(PALOALTO_ROOT / "diff/c42/GlobalProtect_deb_aarch64-6.3.3.1-674.deb"), str(a64_dir)],
        check=True,
    )
    a64_gps = a64_dir / "opt/paloaltonetworks/globalprotect/PanGPS"
    bc_a64 = BinaryContext.build(str(a64_gps))
    assert len(bc_a64._str_xref_idx) >= 8000

    # 5. macOS Fat Mach-O + offline zoe-re
    p_gz = tmp_path / "Payload.gz"
    p_gz.write_bytes(pkg.read_member_bytes(pkg.get_member("gp.pkg/Payload")))
    mac_dir = tmp_path / "mac"
    mac_dir.mkdir()
    subprocess.run(
        [
            "sh",
            "-c",
            f"cd '{mac_dir}' && gzip -dc '{p_gz}' | cpio -id './Contents/Resources/pangpd.kext/Contents/MacOS/pangpd' 2>/dev/null",
        ],
        check=True,
    )
    kext = mac_dir / "Contents/Resources/pangpd.kext/Contents/MacOS/pangpd"
    bc_kext = BinaryContext.build(str(kext))
    assert bc_kext.arch == "x86_64"
    assert len(bc_kext.func_starts) >= 20
    assert len(bc_kext._str_xref_idx) >= 50
    res_kext = triage_binary(str(kext), max_functions=2, config=ZoeReConfig(offline=True))
    assert len(res_kext["results"]) == 2
    assert res_kext["results"][0]["disasm_line_count"] > 10
