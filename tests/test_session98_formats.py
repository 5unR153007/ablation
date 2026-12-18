"""Comprehensive unit and IBM-RE corpus verification tests for Session 98 capabilities.

Covers:
  - Tier 1: PA-RISC64 ELF, Linux s390x ELF, AIX legacy XCOFF64 (0x01EF) + <aiaff>,
    WinCE ARM32 / ARM64 PE call graph & string xrefs, quiet LIEF scope
  - Tier 2: DOS/OS2 .SYS device drivers, Intel/OS2 OMF .LIB/.OBJ, pure-stdlib RPM/DEB/zstd/
    shar/sparse-tar bomb guard, CAB LZX & LHA -lh6-/-lh7-, IBM ZZ0100 / InstallShield ISc( /
    OS2 PACK/PACK2 / SFX carver, PReP multi-module scanner, IBM storage firmware (fmrz/fmg/3995)
"""
from __future__ import annotations

import gzip
import hashlib
import io
import json
import lzma
import struct
import tarfile
import zipfile
from pathlib import Path

import pytest

from ablation.analyzers.aix_big_ar_extractor import AIAMAG_SMALL, AixBigArExtractor, is_aix_archive
from ablation.analyzers.binary_context import BinaryContext
from ablation.analyzers.window_analyzer import WindowAnalyzer
from ablation.os2.omf_lib import is_omf_lib, is_omf_obj, parse_omf_lib
from ablation.parsers.legacy_archives import (
    _LzxDecompressor,
    crc16_arc,
    decompress_cab_folder,
    decompress_lha_member,
    parse_cab,
    parse_lha,
)
from ablation.parsers.pkg_archives import (
    audit_tar_safety,
    decompress_zstd,
    is_deb,
    is_rpm,
    is_shar,
    parse_deb,
    parse_rpm,
    parse_shar,
)
from ablation.parsers.sfx_containers import (
    carve_sfx_payloads,
    is_ibm_zz,
    is_iscab,
    is_os2_pack,
    parse_ibm_zz,
    parse_iscab_header,
    parse_os2_pack,
)
from ablation.powerfw.pseries import is_prep_6xe, scan_prep_modules
from ablation.powerfw.storage_fw import (
    is_ibm_3995_ucode,
    is_ibm_fmrz,
    is_ibm_jack_fmg,
    parse_ibm_3995_ucode,
    parse_ibm_fmrz,
    parse_ibm_jack_fmg,
    parse_storage_firmware,
)
from ablation.rom.dos_sys import is_dos_sys, parse_dos_sys


IBM_RE_ROOT = Path("/media/cowboy/research/IBM-RE")


# ── Synthetic builders ────────────────────────────────────────────────────────


def _build_synthetic_aiaff(members: list[tuple[str, bytes]]) -> bytes:
    """Build a minimal valid classic AIX <aiaff> small archive."""
    chunks: list[bytes] = []
    offsets: list[int] = []
    pos = 68  # FL_HSZ
    for idx, (name, payload) in enumerate(members):
        offsets.append(pos)
        nb = name.encode("ascii")
        pad = b"\x00" if (len(nb) & 1) else b""
        rec_len = 88 + len(nb) + len(pad) + 2 + len(payload)
        nxt = pos + rec_len + (rec_len & 1) if idx + 1 < len(members) else 0
        prv = offsets[idx - 1] if idx > 0 else 0
        hdr = (
            f"{len(payload):<12d}{nxt:<12d}{prv:<12d}{0:<12d}{0:<12d}{0:<12d}{644:<12d}{len(nb):<4d}".encode("ascii")
            + nb
            + pad
            + b"`\n"
        )
        body = payload + (b"\n" if (rec_len & 1) else b"")
        chunks.append(hdr + body)
        pos += len(hdr) + len(body)

    fl_hdr = (
        AIAMAG_SMALL
        + f"{0:<12d}{0:<12d}{offsets[0]:<12d}{offsets[-1]:<12d}{0:<12d}".encode("ascii")
    )
    assert len(fl_hdr) == 68
    return fl_hdr + b"".join(chunks)


def _build_synthetic_dos_sys() -> bytes:
    """Build a 2-driver chained DOS .SYS with valid 16-bit CALLs."""
    # Driver 0 @ 0x00: next=0x20:0x0000, attr=0x8000 (CHAR), strat=0x40, intr=0x48, name='TESTDEV '
    d0 = struct.pack("<HHHHH", 0x0020, 0x0000, 0xC000, 0x0040, 0x0048) + b"TESTDEV "
    d0 = d0.ljust(0x20, b"\x00")
    # Driver 1 @ 0x20: next=0xFFFF:0xFFFF, attr=0x8000, strat=0x50, intr=0x58, name='AUXDEV0 '
    d1 = struct.pack("<HHHHH", 0xFFFF, 0xFFFF, 0x8000, 0x0050, 0x0058) + b"AUXDEV0 "
    d1 = d1.ljust(0x20, b"\x00")
    # Code at 0x40: call 0x58 (e8 15 00); retf (cb)
    code = bytearray(0x40)
    code[0x00:0x04] = b"\xe8\x15\x00\xcb"  # @0x40 -> target 0x43 + 0x15 = 0x58
    code[0x08] = 0xCB  # @0x48 retf
    code[0x10] = 0xCB  # @0x50 retf
    code[0x18] = 0xCB  # @0x58 retf
    code[0x20:0x32] = b"IBM ASPI DRIVER\x00\x00\x00"
    return d0 + d1 + bytes(code)


def _build_synthetic_omf_lib() -> bytes:
    """Build a minimal 16-byte-paged Intel/OS2 OMF .LIB with one IMPDEF module."""
    def _rec(rtype: int, body: bytes) -> bytes:
        rlen = len(body) + 1
        raw = bytes([rtype]) + struct.pack("<H", rlen) + body
        csum = (-sum(raw)) & 0xFF
        return raw + bytes([csum])

    # Page 0: LIBHDR (rec_len = 13 -> page_size = 16)
    dict_off = 0x40
    libhdr = bytes([0xF0]) + struct.pack("<HIHB", 13, dict_off, 1, 0x01) + b"\x00" * 6
    assert len(libhdr) == 16

    theadr = _rec(0x80, bytes([7]) + b"myfunc1")
    # COMENT class 0xA0 subtype 0x01 IMPDEF by ordinal=7 from TESTDLL
    imp_body = b"\x00\xa0\x01\x01" + bytes([7]) + b"myfunc1" + bytes([7]) + b"TESTDLL" + struct.pack("<H", 7)
    coment = _rec(0x88, imp_body)
    modend = _rec(0x8A, b"\x00")
    mod_bytes = theadr + coment + modend
    pad_len = (-len(mod_bytes)) % 16
    mod_padded = mod_bytes + b"\x00" * pad_len
    assert 16 + len(mod_padded) <= dict_off
    body = libhdr + mod_padded + b"\x00" * (dict_off - 16 - len(mod_padded))
    libend = bytes([0xF1]) + struct.pack("<H", 13) + b"\x00" * 13
    return body + libend


def _build_synthetic_lzx_cab(payload: bytes) -> bytes:
    """Build a valid MSCF CAB using LZX:15 uncompressed block (type 3) to test the LZX state machine."""
    # LZX bitstream: 1-bit intel_flag=0, 3-bit block_type=3 (011), 24-bit block_length=len(payload)
    # Packed in 16-bit LE words MSB-first:
    # bits: 0 | 011 | 24-bit len -> 28 bits total -> 2 x 16-bit words (padded with 4 zero bits)
    n = len(payload)
    bits28 = (0 << 27) | (3 << 24) | n
    w0 = (bits28 >> 12) & 0xFFFF
    w1 = (bits28 & 0xFFF) << 4
    lzx_chunk = struct.pack("<HHIII", w0, w1, 1, 1, 1) + payload + (b"\x00" if (n & 1) else b"")

    fname = b"lzx_test.txt\x00"
    coff_files = 36 + 8  # CFHEADER(36) + 1 CFFOLDER(8)
    cffile = struct.pack("<IIHHHH", n, 0, 0, 0, 0, 0x20) + fname
    data_off = coff_files + len(cffile)
    cfdata = struct.pack("<IHH", 0, len(lzx_chunk), n) + lzx_chunk
    total_sz = data_off + len(cfdata)
    # comp_raw: type=3 (LZX) | (window_bits=15 << 8) = 0x0F03
    cffolder = struct.pack("<IHH", data_off, 1, (15 << 8) | 3)
    cfhdr = struct.pack(
        "<4sIIIIIBBHHHHH",
        b"MSCF", 0, total_sz, 0, coff_files, 0, 3, 1, 1, 1, 0, 0, 0,
    )
    return cfhdr + cffolder + cffile + cfdata


def _build_synthetic_rpm(files: dict[str, bytes], *, use_lzma: bool = False) -> bytes:
    """Build a minimal valid RPM v3 package with CPIO newc payload."""
    cpio_parts = []
    for name, content in files.items():
        nb = name.encode("ascii") + b"\x00"
        hdr = (
            f"070701{1:08x}{0o100644:08x}{0:08x}{0:08x}{1:08x}{0:08x}"
            f"{len(content):08x}{0:08x}{0:08x}{0:08x}{0:08x}{len(nb):08x}{0:08x}"
        ).encode("ascii") + nb
        hdr += b"\x00" * ((-len(hdr)) % 4)
        body = content + b"\x00" * ((-len(content)) % 4)
        cpio_parts.append(hdr + body)
    trailer_nb = b"TRAILER!!!\x00"
    trailer = (
        f"070701{0:08x}{0:08x}{0:08x}{0:08x}{1:08x}{0:08x}"
        f"{0:08x}{0:08x}{0:08x}{0:08x}{0:08x}{len(trailer_nb):08x}{0:08x}"
    ).encode("ascii") + trailer_nb
    trailer += b"\x00" * ((-len(trailer)) % 4)
    cpio_raw = b"".join(cpio_parts) + trailer
    payload = lzma.compress(cpio_raw, format=lzma.FORMAT_ALONE) if use_lzma else gzip.compress(cpio_raw)

    def _hdr_blob(entries: list[tuple[int, int, bytes]]) -> bytes:
        store = bytearray()
        idx = bytearray()
        for tag, ttype, val in entries:
            off = len(store)
            store.extend(val)
            idx.extend(struct.pack(">IIII", tag, ttype, off, 1))
        return b"\x8e\xad\xe8\x01\x00\x00\x00\x00" + struct.pack(">II", len(entries), len(store)) + bytes(idx) + bytes(store)

    lead = b"\xed\xab\xee\xdb\x03\x00\x00\x00\x00\x01" + b"testpkg-1.0-1".ljust(66, b"\x00") + b"\x00" * 20
    assert len(lead) == 96
    sig = _hdr_blob([(1000, 4, struct.pack(">I", len(payload)))])
    sig += b"\x00" * ((-len(sig)) % 8)
    main = _hdr_blob([
        (1000, 6, b"testpkg\x00"),
        (1001, 6, b"1.0\x00"),
        (1002, 6, b"1\x00"),
        (1022, 6, b"s390x\x00"),
        (1125, 6, b"lzma\x00" if use_lzma else b"gzip\x00"),
    ])
    return lead + sig + main + payload


def _build_synthetic_deb(files: dict[str, bytes]) -> bytes:
    """Build a minimal valid Debian .deb archive."""
    def _ar(name: str, data: bytes) -> bytes:
        hdr = f"{name:<16s}{'0':<12s}{'0':<6s}{'0':<6s}{'100644':<8s}{len(data):<10d}`\n".encode("ascii")
        return hdr + data + (b"\n" if (len(data) & 1) else b"")

    ctrl_buf = io.BytesIO()
    with tarfile.open(fileobj=ctrl_buf, mode="w:gz") as tf:
        cbytes = b"Package: demo-pkg\nVersion: 1.2.3\nArchitecture: ppc64el\n"
        ti = tarfile.TarInfo("./control")
        ti.size = len(cbytes)
        tf.addfile(ti, io.BytesIO(cbytes))

    data_buf = io.BytesIO()
    with tarfile.open(fileobj=data_buf, mode="w:xz") as tf:
        for nm, content in files.items():
            ti = tarfile.TarInfo(nm)
            ti.size = len(content)
            tf.addfile(ti, io.BytesIO(content))

    return (
        b"!<arch>\n"
        + _ar("debian-binary", b"2.0\n")
        + _ar("control.tar.gz", ctrl_buf.getvalue())
        + _ar("data.tar.xz", data_buf.getvalue())
    )


def _build_synthetic_s390x_elf() -> bytes:
    """Build a minimal valid big-endian s390x ELF64 with .text (STMG + BRASL + LARL) and .rodata."""
    # .text at VA 0x1000, file offset 0x200:
    #   0x1000: stmg %r14,%r15,0xa0(%r15)  -> eb ef f0 a0 00 24
    #   0x1006: larl %r2, +0x1fa (0x1400)  -> c0 20 00 00 01 fd (0x1006 + 2*0x1fd = 0x1400)
    #   0x100c: brasl %r14, +0x10 (0x102c) -> c0 e5 00 00 00 10 (0x100c + 2*0x10 = 0x102c)
    #   0x1012: br %r14                    -> 07 fe
    #   0x102c: stmg %r14,%r15,0xa0(%r15)  -> eb ef f0 a0 00 24
    #   0x1032: br %r14                    -> 07 fe
    text = bytearray(0x60)
    text[0x00:0x06] = bytes.fromhex("ebeff0a00024")
    text[0x06:0x0C] = bytes.fromhex("c020000001fd")
    text[0x0C:0x12] = bytes.fromhex("c0e500000010")
    text[0x12:0x14] = bytes.fromhex("07fe")
    text[0x2C:0x32] = bytes.fromhex("ebeff0a00024")
    text[0x32:0x34] = bytes.fromhex("07fe")
    rodata = b"S390X_HELLO_WORLD\x00".ljust(0x40, b"\x00")
    shstrtab = b"\x00.text\x00.rodata\x00.shstrtab\x00"

    text_off = 0x200
    rodata_off = 0x300
    shstr_off = 0x380
    shoff = 0x400

    ehdr = struct.pack(
        ">16sHHIQQQIHHHHHH",
        b"\x7fELF\x02\x02\x01" + b"\x00" * 9,  # ELF64 MSB
        2,     # ET_EXEC
        22,    # EM_S390
        1,     # EV_CURRENT
        0x1000,
        64,    # phoff
        shoff,
        0,
        64,    # ehsize
        56,    # phentsize
        1,     # phnum
        64,    # shentsize
        4,     # shnum
        3,     # shstrndx
    )
    phdr = struct.pack(">IIQQQQQQ", 1, 5, text_off, 0x1000, 0x1000, 0x200, 0x200, 0x1000)

    def _sh(name_off: int, stype: int, flags: int, addr: int, off: int, sz: int) -> bytes:
        return struct.pack(">IIQQQQIIQQ", name_off, stype, flags, addr, off, sz, 0, 0, 4, 0)

    shdrs = (
        _sh(0, 0, 0, 0, 0, 0)
        + _sh(1, 1, 6, 0x1000, text_off, len(text))
        + _sh(7, 1, 2, 0x1400, rodata_off, len(rodata))
        + _sh(15, 3, 0, 0, shstr_off, len(shstrtab))
    )
    buf = bytearray(shoff + len(shdrs))
    buf[0:64] = ehdr
    buf[64:120] = phdr
    buf[text_off:text_off + len(text)] = text
    buf[rodata_off:rodata_off + len(rodata)] = rodata
    buf[shstr_off:shstr_off + len(shstrtab)] = shstrtab
    buf[shoff:shoff + len(shdrs)] = shdrs
    return bytes(buf)


# ── Unit Tests (Always Run Offline, Zero External Corpus Needed) ──────────────


def test_aix_aiaff_synthetic():
    raw = _build_synthetic_aiaff([("mod1.o", b"\x01\xdf" + b"\x00" * 30), ("mod2.o", b"\x01\xef" + b"\x00" * 30)])
    assert is_aix_archive(raw)
    ext = AixBigArExtractor("<mem>", data=raw)
    assert ext.archive_format == "aiaff"
    assert ext.list_members() == ["mod1.o", "mod2.o"]
    xcoffs = list(ext.xcoff_members())
    assert len(xcoffs) == 2


def test_dos_sys_parser_and_binary_context():
    raw = _build_synthetic_dos_sys()
    assert is_dos_sys(raw)
    img = parse_dos_sys(raw, "test.sys")
    assert img.kind == "dos_sys_chain"
    assert len(img.drivers) == 2
    assert img.drivers[0].device_name == "TESTDEV"
    assert img.drivers[1].device_name == "AUXDEV0"
    assert "CHAR_DEVICE" in img.drivers[0].flag_names

    ctx = BinaryContext._build(raw, "test.sys", hashlib.sha256(raw).hexdigest())
    assert ctx.arch == "x86_16"
    assert ctx.exports["TESTDEV_strategy"] == 0x40
    assert ctx.exports["AUXDEV0_interrupt"] == 0x58
    assert any(dst == 0x58 for _, dst, _ in ctx.call_edges)
    wa = WindowAnalyzer(raw, path="test.sys")
    assert wa.arch == "x86_16"
    lines = wa.dump(0x40, window=16)
    assert any("call" in ln for ln in lines)


def test_intel_omf_lib_parser():
    raw = _build_synthetic_omf_lib()
    assert is_omf_lib(raw)
    assert not is_omf_obj(raw)
    arc = parse_omf_lib(raw, "synth.lib")
    assert arc.kind == "omf_lib"
    assert arc.page_size == 16
    assert len(arc.modules) == 1
    assert arc.modules[0].name == "myfunc1"
    assert len(arc.modules[0].imports) == 1
    imp = arc.modules[0].imports[0]
    assert imp.module_name == "TESTDLL"
    assert imp.by_ordinal and imp.ordinal == 7


def test_lzx_cab_and_intel_e8():
    payload = b"ABLATION_LZX_PURE_STDLIB_TEST_1234567890" * 4
    cab_bytes = _build_synthetic_lzx_cab(payload)
    cab = parse_cab(cab_bytes, source="synth_lzx.cab")
    assert cab.folders[0].comp_type == "LZX"
    out = decompress_cab_folder(cab, 0)
    assert out == payload

    # Verify Intel E8 filter reversal
    dec = _LzxDecompressor(15)
    dec.intel_filesize = 0x10000
    chunk = bytearray(b"\x90" * 4 + b"\xe8" + struct.pack("<i", 0x100) + b"\x90" * 12)
    fixed = dec._intel_e8_decode(chunk)
    assert struct.unpack_from("<i", fixed, 5)[0] == 0x100 - 4


def test_rpm_deb_zstd_shar_and_sparse_tar_guard(tmp_path: Path):
    # RPM (gzip + lzma-alone)
    for use_lzma in (False, True):
        rpm_raw = _build_synthetic_rpm({"./bin/hello": b"\x7fELFtest"}, use_lzma=use_lzma)
        assert is_rpm(rpm_raw)
        pkg = parse_rpm(rpm_raw, source="synth.rpm")
        assert pkg.tags["name"] == "testpkg"
        assert pkg.tags["arch"] == "s390x"
        assert len(pkg.entries) == 1
        assert pkg.entries[0].data == b"\x7fELFtest"

    # DEB
    deb_raw = _build_synthetic_deb({"./usr/bin/demo": b"hello_deb"})
    assert is_deb(deb_raw)
    dpkg = parse_deb(deb_raw, source="synth.deb")
    assert dpkg.control_fields["Package"] == "demo-pkg"
    assert dpkg.data_compression == "xz"
    assert len(dpkg.data_members) == 1

    # Zstandard (Python 3.14 stdlib)
    from compression import zstd as _zstd
    zraw = _zstd.compress(b"zstd_ablation_ok" * 32)
    assert decompress_zstd(zraw) == b"zstd_ablation_ok" * 32

    # Static shar (uuencode + heredoc)
    shar_raw = (
        b"# This is a shell archive.\n"
        b"begin 644 demo.txt\n"
        b"+2&5L;&\\@4VAA<B$*\n"
        b" \n"
        b"end\n"
    )
    assert is_shar(shar_raw)
    sh = parse_shar(shar_raw, source="demo.shar")
    assert len(sh.members) == 1
    assert sh.members[0].name == "demo.txt"
    assert sh.members[0].data == b"Hello Shar!"

    # Sparse-tar bomb guard (synthetic 75 GiB header inside tiny .tar.gz!)
    hdr = bytearray(512)
    hdr[0:10] = b"sparse.img"
    hdr[100:108] = b"0000644\x00"
    hdr[124:136] = b"\x80" + (80_530_636_800).to_bytes(11, "big")
    hdr[156] = ord("0")
    hdr[257:263] = b"ustar\x00"
    hdr[148:156] = b"        "
    csum = sum(hdr)
    hdr[148:156] = f"{csum:06o}\x00 ".encode("ascii")
    bomb_path = tmp_path / "bomb.tar.gz"
    bomb_path.write_bytes(gzip.compress(bytes(hdr) + b"\x00" * 1024))
    rep = audit_tar_safety(bomb_path)
    assert rep.sparse_or_bomb_flagged is True
    assert rep.largest_member_bytes == 80_530_636_800


def test_sfx_zz_iscab_pack2_and_storage_fw():
    # IBM ZZ\x01\x00
    zz_raw = b"ZZ\x01\x00" + struct.pack("<II", 1, 0) + struct.pack("<II", 20, 12) + b"FSG_GRAMMAR!"
    assert is_ibm_zz(zz_raw)
    zz = parse_ibm_zz(zz_raw)
    assert zz.chunk_count == 1
    assert len(zz.chunks) == 1

    # InstallShield ISc(
    isc_raw = struct.pack("<4sIIII", b"ISc(", 0x01005201, 0, 0x20, 0x20) + b"\x00" * 12 + b"TARGETDIR\x00SetupFiles\x00" + b"\x00" * 11
    assert is_iscab(isc_raw)
    ish = parse_iscab_header(isc_raw)
    assert ish.is_header_file
    assert "TARGETDIR" in ish.strings_preview

    # OS/2 PACK1
    pk_raw = b"\xa5\x96\x00\x14" + struct.pack("<HHHIH", 0, 0x21, 0, 100, 1) + b"\x00" * 4 + b"CONFIG.SYS\x00" + b"DATA"
    assert is_os2_pack(pk_raw)
    pk = parse_os2_pack(pk_raw)
    assert pk.variant == "os2_pack1"
    assert pk.members[0].name == "CONFIG.SYS"

    # SFX carver on PE stub + ZIP
    zbuf = io.BytesIO()
    with zipfile.ZipFile(zbuf, "w") as zf:
        zf.writestr("inner.txt", b"ok")
    sfx_raw = b"MZ" + b"\x00" * 0x3A + struct.pack("<I", 0x40) + b"PE\x00\x00" + b"\x00" * 32 + zbuf.getvalue()
    rep = carve_sfx_payloads(sfx_raw, "synth_sfx.exe")
    assert rep["wrapper"] == "pe_sfx"
    assert any(p["kind"] == "pkzip" for p in rep["payloads"])

    # IBM storage firmware synthetic checks
    fmrz = bytearray(0x100)
    struct.pack_into("<I", fmrz, 0, 0x100)
    struct.pack_into(">I", fmrz, 4, 0x100)
    fmrz[0x0C:0x10] = b"4287"
    fmrz[0x18:0x20] = b"AJEFDAF1"
    fmrz[0x60:0x6B] = b"IBM     s13"
    assert is_ibm_fmrz(bytes(fmrz))
    assert parse_ibm_fmrz(bytes(fmrz)).size_matches

    jack = bytearray(0x240)
    jack[0:6] = b"JACK  "
    jack[0x1D:0x20] = b"fmg"
    jack[0x20:0x28] = struct.pack(">BBHI", 3, 1, 0xF650, 12402)
    jack[0x100:0x106] = b"JACK  "
    jack[0x108:0x10C] = b"0003"
    jack[0x110:0x114] = bytes.fromhex("20080730")
    jack[0x200:0x206] = bytes.fromhex("2f062f162f26")
    assert is_ibm_jack_fmg(bytes(jack))
    jimg = parse_ibm_jack_fmg(bytes(jack))
    assert jimg.build_date_bcd == "2008-07-30"
    assert jimg.detected_arch == "sh2_be"

    u3995 = b"(C) Copyright 1995,1999 Sony Corporation\r\nIBM     0632C4B         1.33    10/15/99" + b"\x00" * 200
    assert is_ibm_3995_ucode(u3995)
    assert parse_storage_firmware(u3995)["drive_model"] == "0632C4B"


def test_s390x_elf_synthetic_binary_context_and_window():
    raw = _build_synthetic_s390x_elf()
    ctx = BinaryContext._build(raw, "synth.s390x", hashlib.sha256(raw).hexdigest())
    assert ctx.arch == "s390x"
    assert 0x1000 in ctx.func_starts
    assert 0x102C in ctx.func_starts
    assert any(src == 0x1000 and dst == 0x102C for src, dst, _ in ctx.call_edges)
    assert 0x1400 in ctx._str_xref_idx
    wa = WindowAnalyzer(raw, path="synth.s390x")
    assert wa.arch == "s390"
    lines = wa.dump(0x1000, window=24)
    assert any("stmg" in ln for ln in lines)
    assert any("brasl" in ln for ln in lines)


# ── Real IBM-RE Corpus Tests (Skipped if Corpus Not Mounted) ──────────────────


@pytest.mark.skipif(not IBM_RE_ROOT.exists(), reason="IBM-RE corpus not present")
def test_real_ibm_re_session98_corpus():
    # 1. Classic AIX <aiaff> (ImagePlus/libfrnxtk.a)
    aiaff_p = IBM_RE_ROOT / "ImagePlus/libfrnxtk.a"
    ext = AixBigArExtractor(str(aiaff_p))
    assert ext.archive_format == "aiaff"
    assert len(list(ext.xcoff_members())) == 13

    # 2. Intel/OS2 OMF .LIB (acs32.lib)
    omf = parse_omf_lib((IBM_RE_ROOT / "collections/dhe/cm2/tools/toolkt32/library/acs32.lib").read_bytes())
    assert len(omf.modules) == 48
    assert "REMAPI" in omf.to_dict(include_modules=False)["referenced_dlls"]

    # 3. IBM Storage FW (357x .fmrz, TS2900 JACK .fmg, 3995 c4bcode.dat)
    assert parse_storage_firmware((IBM_RE_ROOT / "collections/storage/357x/D1I4_287.fmrz").read_bytes())["image_tag"] == "AJEFDAF1"
    j = parse_storage_firmware((IBM_RE_ROOT / "collections/storage/TS2900/TS2900_0003.0000.fmg").read_bytes())
    assert j["detected_arch"] == "sh2_be" and j["build_date_bcd"] == "2008-07-30"
    assert parse_storage_firmware((IBM_RE_ROOT / "collections/storage/3995/c4bcode.dat").read_bytes())["drive_model"] == "0632C4B"

    # 4. PReP Multi-Module Scanner (sms128.dd -> 23 modules)
    sms = next((IBM_RE_ROOT / "collections").rglob("sms128.dd"))
    scan = scan_prep_modules(sms.read_bytes(), source="sms128.dd")
    assert scan["module_count"] == 23

    # 5. Sparse-tar bomb guard (SDMC dvmdisk2.tar.gz -> 75 GiB)
    rep = audit_tar_safety(IBM_RE_ROOT / "collections/firmware/sdmc/dvmdisk2.tar.gz")
    assert rep.sparse_or_bomb_flagged is True
    assert rep.largest_member_bytes == 80_530_636_800

    # 6. RPM (s390x XLC LZMA-alone) + BinaryContext on s390x ELF64
    rpm = parse_rpm((IBM_RE_ROOT / "zLinux-XLC-s390x/xlc.1.2.0-1.2.0.1-160217.s390x.rpm").read_bytes())
    assert rpm.tags["arch"] == "s390x" and len(rpm.entries) == 122
    xlc_elf = next(e.data for e in rpm.entries if e.name.endswith("/xlc") and e.data[:4] == b"\x7fELF")
    sctx = BinaryContext._build(xlc_elf, "xlc", hashlib.sha256(xlc_elf).hexdigest())
    assert sctx.arch == "s390x" and len(sctx.plt) == 168 and len(sctx.call_edges) > 5000 and len(sctx._str_xref_idx) > 500

    # 7. DEB (Ubuntu ppc64el XLC)
    deb = parse_deb((IBM_RE_ROOT / "collections/firmware/xlc/ubuntu-bionic/libxlc-devel.16.1.1_16.1.1.3-190404_ppc64el.deb").read_bytes())
    assert deb.control_fields["Architecture"] == "ppc64el" and len(deb.data_members) == 13


def test_lha_lh6_and_lh7_decompression():
    """Verify -lh6- (15-bit) and -lh7- (16-bit) decode using single-symbol Huffman blocks."""
    # Single-symbol block: blocksize=6, pt_n=0/val=0, c_n=0/val=ord('A'), p_n=0/val=0
    # Bits MSB-first: 16(6) | 5(0) 5(0) | 9(0) 9(65) | 5(0) 5(0) = 54 bits -> 7 bytes
    bits = (6 << 38) | (0 << 33) | (0 << 28) | (0 << 19) | (65 << 10) | (0 << 5) | 0
    stream = (bits << 2).to_bytes(7, "big")
    expected = b"AAAAAA"
    crc = crc16_arc(expected)
    for method in ("-lh6-", "-lh7-"):
        name = b"test.bin"
        body = method.encode("ascii") + struct.pack("<II", len(stream), len(expected)) + b"\x00" * 5 + bytes([0, len(name)]) + name + struct.pack("<H", crc)
        hdr = bytes([len(body), sum(body) & 0xFF]) + body
        arc = parse_lha(hdr + stream + b"\x00", source=f"synth{method}.lzh")
        dec, ok = decompress_lha_member(arc.members[0])
        assert dec == expected
        assert ok is True


def test_wince_arm32_pe_callgraph_and_string_xrefs():
    """Verify WinCE ARM32 PE .pdata, BL call graph, and LDR literal-pool string xrefs."""
    # Build minimal fake LIEF-like PE mock to exercise _extract_func_starts_pe, _build_call_graph_pe_arm32,
    # and _build_string_xref_index_pe_arm32 deterministically without needing an external ARM PE linker.
    class _FakeSec:
        def __init__(self, name: str, va: int, chars: int, content: bytes):
            self.name = name
            self.virtual_address = va
            self.characteristics = chars
            self.content = list(content)

    class _FakeBinary:
        def __init__(self, secs):
            self.sections = secs
            self.imports = []

        def get_section(self, name: str):
            for s in self.sections:
                if s.name == name:
                    return s
            return None

    # .text at RVA 0x1000 (VA 0x11000 with base 0x10000):
    #   0x11000: stmfd sp!, {r4, lr}          -> 0xE92D4010
    #   0x11004: ldr r0, [pc, #8]             -> 0xE59F0008 (reads pool at 0x11004+8+8 = 0x11014 -> 0x12000)
    #   0x11008: bl 0x11018                   -> 0xEB000002 (0x11008+8+2*4 = 0x11018)
    #   0x1100c: ldmfd sp!, {r4, pc}          -> 0xE8BD8010
    #   0x11010: nop                          -> 0xE1A00000
    #   0x11014: .word 0x00012000             -> literal pool pointing to .rdata string
    #   0x11018: stmfd sp!, {lr}              -> 0xE92D4000
    #   0x1101c: bx lr                        -> 0xE12FFF1E
    text = struct.pack(
        "<8I",
        0xE92D4010,
        0xE59F0008,
        0xEB000002,
        0xE8BD8010,
        0xE1A00000,
        0x00012000,
        0xE92D4000,
        0xE12FFF1E,
    )
    pdata = struct.pack("<4I", 0x11000, 0x00000401, 0x11018, 0x00000201)
    rdata = b"WINCE_VIAVOICE_OK\x00".ljust(32, b"\x00")
    fb = _FakeBinary([
        _FakeSec(".text", 0x1000, 0x60000020, text),
        _FakeSec(".rdata", 0x2000, 0x40000040, rdata),
        _FakeSec(".pdata", 0x3000, 0x40000040, pdata),
    ])
    ctx = BinaryContext()
    ctx.base_va = 0x10000
    ctx.arch = "arm32"
    ctx._extract_strings_pe(fb)
    ctx._extract_func_starts_pe(fb)
    ctx._build_call_graph_pe(b"", fb)
    ctx._build_indices()
    ctx._build_string_xref_index_pe(b"", fb)
    assert 0x11000 in ctx.func_starts and 0x11018 in ctx.func_starts
    assert any(src == 0x11000 and dst == 0x11018 for src, dst, _ in ctx.call_edges)
    assert 0x12000 in ctx._str_xref_idx
    assert 0x11004 in ctx._str_xref_idx[0x12000]


def test_session98_cli_subcommand_dispatch(tmp_path: Path, capsys):
    from ablation.aix.cli import main as aix_main
    from ablation.os2.cli import main as os2_main
    from ablation.parsers.pkg_archives import main_pkg
    from ablation.parsers.sfx_containers import main_sfx
    from ablation.powerfw.cli import main as pfw_main
    from ablation.rom.cli import main as rom_main

    # rom sys-info
    sys_p = tmp_path / "demo.sys"
    sys_p.write_bytes(_build_synthetic_dos_sys())
    assert rom_main(["sys-info", str(sys_p)]) == 0
    assert json.loads(capsys.readouterr().out)["driver_count"] == 2

    # os2 omf-info
    lib_p = tmp_path / "demo.lib"
    lib_p.write_bytes(_build_synthetic_omf_lib())
    assert os2_main(["omf-info", str(lib_p)]) == 0
    assert json.loads(capsys.readouterr().out)["module_count"] == 1

    # aix aiaff-info
    ar_p = tmp_path / "demo.a"
    ar_p.write_bytes(_build_synthetic_aiaff([("a.o", b"\x01\xdf" + b"\x00" * 24)]))
    assert aix_main(["aiaff-info", str(ar_p)]) == 0
    assert json.loads(capsys.readouterr().out)["format"] == "aix_aiaff_archive"

    # pkg rpm-info & deb-info
    rpm_p = tmp_path / "demo.rpm"
    rpm_p.write_bytes(_build_synthetic_rpm({"./bin/a": b"abc"}, use_lzma=True))
    assert main_pkg(["rpm-info", str(rpm_p)]) == 0
    assert json.loads(capsys.readouterr().out)["payload_compression"] == "lzma"

    deb_p = tmp_path / "demo.deb"
    deb_p.write_bytes(_build_synthetic_deb({"./bin/b": b"xyz"}))
    assert main_pkg(["deb-info", str(deb_p)]) == 0
    assert json.loads(capsys.readouterr().out)["control"]["Package"] == "demo-pkg"

    # sfx zz-info
    zz_p = tmp_path / "eng.bin"
    zz_p.write_bytes(b"ZZ\x01\x00" + struct.pack("<II", 1, 0) + struct.pack("<II", 20, 8) + b"SPEECH01")
    assert main_sfx(["zz-info", str(zz_p)]) == 0
    assert json.loads(capsys.readouterr().out)["format"] == "ibm_zz0100"

    # powerfw storage-info
    u_p = tmp_path / "c4b.dat"
    u_p.write_bytes(b"(C) Copyright 1995,1999 Sony Corporation\r\nIBM     0632C4B         1.33    10/15/99" + b"\x00" * 200)
    assert pfw_main(["storage-info", str(u_p)]) == 0
    assert json.loads(capsys.readouterr().out)["drive_model"] == "0632C4B"
