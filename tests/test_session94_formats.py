"""Session 94 unit and integration tests:
- IBM z/OS DB2 DBRM binary record parser (ablation.ibm_zos.dbrm)
- Tandem NonStop Code 100 TNS Binder object parser (ablation.tandem.tns)
- IBM POWER CHRP boot image + AIX RAMFS + UI3 multi-LID tarballs (ablation.powerfw.chrp, ui3)
- XCOFF64 aouthdr_64 / ldsym_64 / syment_64 fix (ablation.core.xcoff_parser)
- IBM 7526/7527 ROM checksums + BinaryContext/WindowAnalyzer integration
"""
from __future__ import annotations

import json
import struct
import subprocess
import sys
from pathlib import Path

import pytest

from ablation.analyzers.binary_context import BinaryContext
from ablation.analyzers.window_analyzer import WindowAnalyzer
from ablation.core import xcoff_parser
from ablation.ibm_zos.dbrm import (
    DBRM_MAGIC,
    decode_sqltype,
    is_dbrm_stream,
    parse_dbrm,
)
from ablation.ibm_zos.errors import FormatError
from ablation.powerfw import (
    AIX_RAMFS_MAGIC,
    BOSBOOT_HDR_SIZE,
    BOSBOOT_MAGIC,
    extract_chrp_kernel,
    inspect_ui3_tarballs,
    is_chrp_boot_image,
    parse_chrp_boot_image,
    read_chrp_boot_image,
)
from ablation.powerfw.stb import PowerFwError
from ablation.rom import parse_x86_rom, read_x86_rom
from ablation.tandem import parse_tns_code100, read_tandem_pak

IBM_RE_ROOT = Path("/media/cowboy/research/IBM-RE")
Z390_UQ33628 = IBM_RE_ROOT / "z390-PTFs/uq33628"
IC44753_PAK = IBM_RE_ROOT / "MQSeries-RarePlatforms/cpqnsk51/IC44753"
CD7200_BOOT = IBM_RE_ROOT / "cd7200/cd7200_bootfile.exe"
UI3_IMG = IBM_RE_ROOT / "collections/firmware/system-firmware/01VL930_139_040.img"
SHR64_XCOFF = IBM_RE_ROOT / "AIX-Libs/shr_64.o"
ROM_7526 = IBM_RE_ROOT / "collections/dhe/dcconnect/hardware/7526/7526b323.bin"
ROM_7527 = IBM_RE_ROOT / "collections/dhe/dcconnect/hardware/7527/7527v122.bin"
MULTI_ROM = IBM_RE_ROOT / "collections/dhe/network/workspace/tips/multi.rom"


def _pad80(buf: bytes) -> bytes:
    rem = len(buf) % 80
    return buf if rem == 0 else buf + b"\x40" * (80 - rem)


def _build_synthetic_dbrm() -> bytes:
    hdr = bytearray(160)
    hdr[0:4] = DBRM_MAGIC
    struct.pack_into(">I", hdr, 4, 160)
    hdr[8:16] = "TESTUSR ".encode("cp037")
    hdr[16:24] = "TESTPGM ".encode("cp037")
    hdr[24:32] = bytes.fromhex("0102030405060708")
    hdr[32] = 6  # COBOL_II
    hdr[34:35] = "2".encode("cp037")

    sql = "SELECT COL1 INTO : H FROM TESTTAB WHERE ID = : H ".encode("cp037")
    hv1_name = "HV-COL1".encode("cp037")
    hv1 = bytearray(22 + len(hv1_name))
    struct.pack_into(">HHHH", hv1, 0, len(hv1), 7, 17, 0x4000)
    struct.pack_into(">HH", hv1, 13, 8, 452)  # CHAR(8) NOT NULL
    struct.pack_into(">H", hv1, 20, len(hv1_name))
    hv1[22:] = hv1_name

    hv2_name = "HV-ID".encode("cp037")
    hv2 = bytearray(22 + len(hv2_name))
    struct.pack_into(">HHHH", hv2, 0, len(hv2), 7, 45, 0x8000)
    struct.pack_into(">HH", hv2, 13, 4, 497)  # INTEGER nullable
    struct.pack_into(">H", hv2, 20, len(hv2_name))
    hv2[22:] = hv2_name

    tail = struct.pack(">HH", 2, 0) + bytes(hv1) + bytes(hv2)
    rlen = 24 + len(sql) + len(tail)
    rec = (
        DBRM_MAGIC
        + struct.pack(">IHHIII", rlen, 1, 0, 102, 20, len(sql))
        + sql
        + tail
    )
    return _pad80(bytes(hdr)) + _pad80(rec)


def _build_synthetic_code100() -> bytes:
    code_off = 0x800
    data_off = 0x20800
    ext_off = 0x20900

    ext_name = b"CRE_EXT_FN"
    ext_rec = bytes([len(ext_name)]) + ext_name + b"\x00" + struct.pack(">I", 0x00000019)
    ext_hash_off = ext_off + len(ext_rec)
    def_off = ext_hash_off + 16

    def_name = b"MyProc"
    # Even end: 1 + 6 = 7 -> +1 pad = 8, +12 desc = 20
    def_rec = (
        bytes([len(def_name)])
        + def_name
        + b"\x00"
        + struct.pack(">HHIHH", 0x0040, 0x0200, 0, 0x0002, 0)
    )
    def_hash_off = def_off + len(def_rec)
    bnd_off = def_hash_off + 16
    total = bnd_off + 64

    buf = bytearray(total)
    struct.pack_into(
        ">8I",
        buf,
        0,
        ext_off,
        ext_hash_off,
        def_off,
        def_hash_off,
        bnd_off,
        bnd_off,
        data_off,
        code_off,
    )
    # CodeSpace 0 PEP table: 2 entries [0x0200, 0x0240]
    struct.pack_into(">HHHH", buf, code_off, 2, 2, 0x0200, 0x0240)
    buf[ext_off:ext_hash_off] = ext_rec
    buf[def_off:def_hash_off] = def_rec
    buf[bnd_off : bnd_off + 8] = b"T9255D44"
    return bytes(buf)


def _build_synthetic_xcoff64() -> bytes:
    """Build a minimal valid XCOFF64 binary with aouthdr_64, .text, .loader (ldsym_64), and syment_64."""
    text_bytes = b"\x7c\x08\x02\xa6\x4e\x80\x00\x20"  # mflr r0; blr

    # Loader section: 56-byte ldhdr64 + 2 x 24-byte ldsym64 + import table + string table
    imp_tbl = b"\x00\x00\x00libk.a\x00\x00"
    str_tbl = b"\x00\x00kernel_fn\x00\x00\x00imp_fn\x00"
    symoff = 56
    impoff = symoff + 48
    stoff = impoff + len(imp_tbl)
    ldhdr = struct.pack(
        ">IIIIIIQQQQ",
        1, 2, 0, len(imp_tbl), 2, len(str_tbl), impoff, stoff, symoff, 0,
    )
    ldsym0 = struct.pack(">QIhBBiI", 0x1000, 2, 1, 0x50, 0x04, 0, 0)
    ldsym1 = struct.pack(">QIhBBiI", 0, 14, 0, 0x40, 0x0A, 1, 0)
    ldr = ldhdr + ldsym0 + ldsym1 + imp_tbl + str_tbl

    # Main symtab: 1 syment_64 (18 bytes) + string table
    main_str = b"local_helper\x00"
    main_strtab = struct.pack(">I", 4 + len(main_str)) + main_str
    syment0 = struct.pack(">QIhHBB", 0x1004, 4, 1, 0, 2, 0)  # C_EXT in sec 1

    # Layout: 24B file hdr + 120B aouthdr_64 + 2*72B scnhdrs + text + loader + symtab + strtab
    text_off = 24 + 120 + 2 * 72
    ldr_off = text_off + len(text_bytes)
    sym_off = ldr_off + len(ldr)

    fhdr = struct.pack(">HHIQHHI", 0x01F7, 2, 0, sym_off, 120, 0x1002, 1)
    aout = bytearray(120)
    struct.pack_into(">HHIQQQ", aout, 0, 0x010B, 1, 0, 0x1000, 0x2000, 0x2040)
    struct.pack_into(">Q", aout, 80, 0x1000)

    sh_text = struct.pack(">8sQQQQQQIII", b".text\x00\x00\x00", 0x1000, 0x1000, len(text_bytes), text_off, 0, 0, 0, 0, 0x20) + b"\x00\x00\x00\x00"
    sh_ldr = struct.pack(">8sQQQQQQIII", b".loader\x00", 0, 0, len(ldr), ldr_off, 0, 0, 0, 0, 0x1000) + b"\x00\x00\x00\x00"
    return fhdr + bytes(aout) + sh_text + sh_ldr + text_bytes + ldr + syment0 + main_strtab


def _build_synthetic_chrp_image() -> bytes:
    # Minimal sectionless PPC32 ELF32 with PT_NOTE (PowerPC 0x1275) + bosboot + RAMFS table
    note_name = b"PowerPC\x00"
    note_desc = b"\xff\xff\xff\xff\x02\x00\x00\x00"
    note_blob = struct.pack(">III", len(note_name), len(note_desc), 0x1275) + note_name + note_desc

    phoff = 52
    note_off = phoff + 3 * 32
    bos_off = note_off + len(note_blob)
    stub_off = bos_off + BOSBOOT_HDR_SIZE
    stub_code = (
        struct.pack(">I", 0x7C0802A6)  # mflr r0
        + struct.pack(">I", 0x48000009)  # bl +8
        + struct.pack(">I", 0x4E800020)  # blr
        + struct.pack(">I", 0x7C0802A6)  # mflr r0
        + struct.pack(">I", 0x4E800020)  # blr
        + b"CHRP_SYNTHETIC_BANNER\x00\x00\x00"
    )
    ramfs_off = stub_off + len(stub_code)
    # 2-block synthetic RAMFS: blk0 zero, blk1 4 opaque bytes
    ramfs_tbl_end = 0x18 + 2 * 12
    ramfs_total = ramfs_tbl_end + 4
    ramfs = bytearray(ramfs_total)
    struct.pack_into(">IHHI", ramfs, 0, AIX_RAMFS_MAGIC, 2, 0, 0)
    struct.pack_into(">III", ramfs, 12, ramfs_total, ramfs_total, 1)
    struct.pack_into(">IHHHH", ramfs, 0x18, ramfs_tbl_end, 0xFFFF, 1, 0, 0)
    struct.pack_into(">IHHHH", ramfs, 0x24, ramfs_tbl_end, 0, 2, 4, 0)
    ramfs[ramfs_tbl_end:] = b"\xAA\xBB\xCC\xDD"

    bos = bytearray(BOSBOOT_HDR_SIZE)
    struct.pack_into(">8I", bos, 0, BOSBOOT_HDR_SIZE, BOSBOOT_MAGIC, 0, 0, 0, ramfs_off, len(ramfs), 2)

    total_len = ramfs_off + len(ramfs)
    ehdr = bytearray(52)
    ehdr[0:4] = b"\x7fELF"
    ehdr[4] = 1
    ehdr[5] = 2
    ehdr[6] = 1
    struct.pack_into(">HHIIIIIHHHHHH", ehdr, 16, 2, 20, 1, 0x416C, phoff, 0, 0, 52, 32, 3, 0, 0, 0)

    ph0 = struct.pack(">IIIIIIII", 4, note_off, 0xFFFFFFFF, 0xFFFFFFFF, len(note_blob), 0, 0, 0)
    ph1 = struct.pack(">IIIIIIII", 1, bos_off, 0x412C, 0x412C, BOSBOOT_HDR_SIZE, BOSBOOT_HDR_SIZE, 0, 0)
    ph2 = struct.pack(">IIIIIIII", 1, stub_off, 0x416C, 0x416C, total_len - stub_off, total_len - stub_off, 0, 0)
    return bytes(ehdr) + ph0 + ph1 + ph2 + note_blob + bytes(bos) + stub_code + bytes(ramfs)


def test_synthetic_dbrm_parser_and_guards() -> None:
    raw = _build_synthetic_dbrm()
    assert is_dbrm_stream(raw)
    mod = parse_dbrm(raw, source_name="syn.dbrm")
    assert mod.user_id == "TESTUSR"
    assert mod.program_name == "TESTPGM"
    assert mod.consistency_token == "0102030405060708"
    assert mod.host_language == "COBOL_II"
    assert mod.fully_covered is True
    assert len(mod.statements) == 1
    stmt = mod.statements[0]
    assert stmt.verb == "SELECT"
    assert stmt.section_number == 1
    assert stmt.statement_number == 102
    assert len(stmt.host_variables) == 2
    assert stmt.host_variables[0].name == "HV-COL1"
    assert stmt.host_variables[0].direction == "OUT"
    assert stmt.host_variables[0].sqltype_name == "CHAR"
    assert stmt.host_variables[0].nullable is False
    assert stmt.host_variables[1].name == "HV-ID"
    assert stmt.host_variables[1].direction == "IN"
    assert stmt.host_variables[1].sqltype_name == "INTEGER"
    assert stmt.host_variables[1].nullable is True
    assert decode_sqltype(448) == ("VARCHAR", False)

    with pytest.raises(FormatError):
        parse_dbrm(b"NOT_DBRM" * 20, source_name="bad.dbrm")


def test_synthetic_code100_binder_parser() -> None:
    raw = _build_synthetic_code100()
    info = parse_tns_code100(raw, source="syn.c100")
    assert info.binder_parsed is True
    assert len(info.code_spaces) == 1
    assert info.code_spaces[0].pep_count == 2
    assert len(info.external_symbols) == 1
    assert info.external_symbols[0].name == "CRE_EXT_FN"
    assert len(info.defined_procedures) == 1
    assert info.defined_procedures[0].name == "MyProc"
    assert info.defined_procedures[0].pep_verified is True
    assert info.compiler_stamps == ("T9255D44",)


def test_synthetic_xcoff64_ldsym64_syment64_and_aouthdr64() -> None:
    raw = _build_synthetic_xcoff64()
    xb = xcoff_parser.parse("syn64.o", data=raw)
    assert xb.arch == "ppc64"
    assert xb.entry == 0x1000
    assert xb.text_start == 0x1000
    assert xb.data_start == 0x2000
    assert xb.toc_va == 0x2040
    exp_names = {e.name for e in xb.exports}
    imp_names = {i.name for i in xb.imports}
    assert "kernel_fn" in exp_names
    assert "local_helper" in exp_names
    assert "imp_fn" in imp_names


def test_synthetic_chrp_and_binary_context_integration(tmp_path: Path) -> None:
    raw = _build_synthetic_chrp_image()
    assert is_chrp_boot_image(raw)
    img = parse_chrp_boot_image(raw, source="syn_chrp.exe", decompress_kernel=False)
    assert img.entry_va == 0x416C
    assert len(img.notes) == 1
    assert img.notes[0].name == "PowerPC"
    assert img.bosboot is not None
    assert img.ramfs is not None
    assert img.ramfs.block_count == 2
    assert img.ramfs.zero_block_count == 1
    assert img.ramfs.compressed_block_count == 1
    assert img.ramfs.table_contiguous is True
    assert img.ramfs.payload_status == "opaque_compressed_bytes"

    p = tmp_path / "syn_chrp.exe"
    p.write_bytes(raw)
    ctx = BinaryContext.build(str(p))
    assert ctx.arch == "ppc32"
    assert ctx.base_va == 0x416C
    assert 0x416C in ctx.func_starts
    assert len(ctx.call_edges) >= 1
    assert any("CHRP_SYNTHETIC_BANNER" in s for s in ctx.strings.values())

    wa = WindowAnalyzer.from_path(str(p))
    assert wa.arch == "ppc32"
    assert "mflr" in wa.dump_text(0x416C, window=16, header=False)

    # Guard on extract_chrp_kernel when no kernel payload exists
    with pytest.raises(PowerFwError):
        extract_chrp_kernel(p, tmp_path / "out.bin")


def test_synthetic_rom_checksum_and_binary_context(tmp_path: Path) -> None:
    rom = bytearray(131072)
    rom[0x1FFF0:0x1FFF5] = b"\xEA\x62\x00\x00\xE0"  # jmp far 0xE000:0x0062
    rom[0x62:0x6B] = b"\xFA\x55\x8B\xEC\xE8\x04\x00\xC3\x90"
    rom[0x6D:0x71] = b"\x55\x8B\xEC\xC3"
    rom[0x100:0x114] = b"IBM 7527 TEST ROM\x00\x00\x00"
    rom[0x1FFFF] = 0x26
    # Adjust byte 0x1FFFE so sum(rom[:-1]) & 0xFF == 0
    rom[0x1FFFE] = (-sum(rom[:-2])) & 0xFF

    parsed = parse_x86_rom(bytes(rom), source="syn7527.bin")
    assert parsed.sum8_excluding_last == 0
    assert parsed.ibm_7527_checksum_valid is True

    rp = tmp_path / "syn7527.bin"
    rp.write_bytes(bytes(rom))
    ctx = BinaryContext.build(str(rp))
    assert ctx.arch == "x86_16"
    assert 0x62 in ctx.func_starts
    assert len(ctx.call_edges) >= 1
    wa = WindowAnalyzer.from_path(str(rp))
    assert wa.arch == "x86_16"
    assert "cli" in wa.dump_text(0x62, window=12, header=False)


def test_real_corpus_session94_if_present() -> None:
    if Z390_UQ33628.is_file():
        proc = subprocess.run(
            [sys.executable, "-m", "ablation.ibm_zos", "dbrm-inspect", str(Z390_UQ33628), "--summary-only"],
            check=True,
            capture_output=True,
            text=True,
        )
        assert proc.stderr == ""
        data = json.loads(proc.stdout)
        assert data["dbrm_count"] == 11
        assert data["fully_covered_count"] == 11
        assert data["total_statements"] == 359
        assert data["total_host_variables"] == 1136

    if IC44753_PAK.is_file():
        arc = read_tandem_pak(IC44753_PAK)
        mqmlib = arc.get_member("MQMLIB")
        assert mqmlib is not None
        c100 = parse_tns_code100(mqmlib.data, source="MQMLIB")
        assert c100.binder_parsed is True
        assert len(c100.code_spaces) == 7
        assert len(c100.defined_procedures) == 1211
        assert sum(1 for p in c100.defined_procedures if p.pep_verified) == 1211
        assert len(c100.external_symbols) == 104

    if CD7200_BOOT.is_file():
        chrp = read_chrp_boot_image(CD7200_BOOT, decompress_kernel=True)
        assert chrp.kernel is not None
        assert chrp.kernel.size_matches_header is True
        assert chrp.kernel.decompressed_size == 37548762
        assert chrp.kernel.xcoff_arch == "ppc64"
        assert chrp.kernel.xcoff_export_count == 20524
        assert chrp.ramfs is not None
        assert chrp.ramfs.block_count == 9125
        assert chrp.ramfs.table_contiguous is True

    if UI3_IMG.is_file():
        tb = inspect_ui3_tarballs(UI3_IMG, sample_limit=3)
        assert tb["gzip_lid_count"] == 7
        assert tb["tar_lid_count"] == 7
        assert tb["total_members"] == 1524
        assert tb["total_elf_files"] == 721

    if SHR64_XCOFF.is_file():
        xb = xcoff_parser.parse(SHR64_XCOFF)
        assert xb.arch == "ppc64"
        assert len(xb.exports) == 5594
        assert sum(1 for e in xb.exports if e.name.startswith("_sym_")) == 0

    if ROM_7527.is_file():
        r7 = read_x86_rom(ROM_7527)
        assert r7.ibm_7527_checksum_valid is True
    if MULTI_ROM.is_file():
        ctx = BinaryContext.build(str(MULTI_ROM))
        assert ctx.arch == "x86_16"
        assert len(ctx.func_starts) > 0
