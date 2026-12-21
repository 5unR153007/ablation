"""Session 95 unit, safety, CLI, and integration tests for newly added IBM-RE format support."""
from __future__ import annotations

import gzip
import io
import json
import struct
import sys
import uuid
import zipfile
import zlib
from pathlib import Path

import pytest

from ablation.aix.cli import main as aix_main
from ablation.analyzers.binary_context import BinaryContext
from ablation.analyzers.window_analyzer import WindowAnalyzer
from ablation.cli import main as top_cli_main
from ablation.ibm_timi.ppc_as import decode_ppc_instruction
from ablation.parsers.fat_eltorito import (
    FatElToritoError,
    extract_fat_files,
    is_fat12_or_fat16,
    parse_fat_image,
    read_el_torito,
)
from ablation.parsers.legacy_archives import (
    LegacyArchiveError,
    crc16_arc,
    decompress_cab_folder,
    decompress_lha_member,
    extract_cab,
    extract_lha,
    find_cabs,
    parse_cab,
    parse_lha,
)
from ablation.parsers.uefi_fv import (
    UefiFirmwareError,
    parse_uefi_container,
    scan_uefi_volumes,
)
from ablation.rom.dos_mz import is_dos_mz_exe, parse_dos_mz
from ablation.tandem.tns_isa import decode_tns_word, disassemble_tns_procedure


# ---------------------------------------------------------------------------
# Helpers to construct deterministic synthetic fixtures
# ---------------------------------------------------------------------------


def _build_synthetic_fat12(filename_83: bytes, payload: bytes) -> bytes:
    """Create a minimal valid 720 KiB / 1.44 MiB-like FAT12 image with one file."""
    bps = 512
    spc = 1
    reserved = 1
    num_fats = 2
    root_entries = 16
    total_sectors = 64
    spf = 1
    img = bytearray(total_sectors * bps)
    # Boot sector BPB
    img[0:3] = b"\xEB\x3C\x90"
    img[3:11] = b"IBM 20.0"
    struct.pack_into("<HBHBHHBHHH", img, 11, bps, spc, reserved, num_fats, root_entries, total_sectors, 0xF0, spf, 18, 2)
    img[54:62] = b"FAT12   "
    img[510:512] = b"\x55\xAA"
    # FAT1 & FAT2: clusters 0,1 reserved; cluster 2 -> EOF (0xFFF)
    fat_bytes = bytes([0xF0, 0xFF, 0xFF, 0xFF, 0x0F])
    img[bps : bps + len(fat_bytes)] = fat_bytes
    img[2 * bps : 2 * bps + len(fat_bytes)] = fat_bytes
    # Root dir at sector 3 (offset 3*512)
    root_off = (reserved + num_fats * spf) * bps
    assert len(filename_83) == 11
    img[root_off : root_off + 11] = filename_83
    img[root_off + 11] = 0x20  # archive attr
    struct.pack_into("<HI", img, root_off + 26, 2, len(payload))
    # Data area starts at sector 4 (root_sectors = (16*32)//512 = 1)
    data_off = root_off + bps
    img[data_off : data_off + len(payload)] = payload
    return bytes(img)


def _build_synthetic_el_torito_iso(fat_blob: bytes) -> bytes:
    """Create a minimal 64-sector ISO 9660 image with a valid El Torito boot catalog."""
    sec = 2048
    boot_rba = 20
    cat_lba = 18
    total_bytes = max((boot_rba + 4) * sec, boot_rba * sec + len(fat_blob))
    iso = bytearray(total_bytes)
    # Sector 17: El Torito Boot Record Volume Descriptor
    br = 17 * sec
    iso[br] = 0x00
    iso[br + 1 : br + 6] = b"CD001"
    iso[br + 6] = 0x01
    iso[br + 7 : br + 30] = b"EL TORITO SPECIFICATION"
    struct.pack_into("<I", iso, br + 0x47, cat_lba)
    # Sector 18: Validation entry (32B) + Initial/Default boot entry (32B)
    cat = bytearray(64)
    cat[0] = 0x01  # header_id
    cat[1] = 0x00  # 80x86
    cat[4:12] = b"IBM TEST"
    cat[30:32] = b"\x55\xAA"
    # Fix 16-bit checksum at bytes 28..30 so sum of 16 uint16s == 0 (mod 65536)
    s16 = sum(struct.unpack_from("<16H", cat, 0)) & 0xFFFF
    struct.pack_into("<H", cat, 28, (-s16) & 0xFFFF)
    # Default entry: bootable (0x88), no emulation (0x00), sector_count = len(fat_blob)//512
    cat[32] = 0x88
    cat[33] = 0x00
    struct.pack_into("<H", cat, 38, len(fat_blob) // 512)
    struct.pack_into("<I", cat, 40, boot_rba)
    iso[cat_lba * sec : cat_lba * sec + 64] = cat
    iso[boot_rba * sec : boot_rba * sec + len(fat_blob)] = fat_blob
    return bytes(iso)


def _build_synthetic_uefi_fv(ui_name: str = "TestDxe") -> bytes:
    """Create a checksum-valid UEFI PI _FVH Firmware Volume with 1 FFS2 DXE driver + UI section."""
    fv_len = 0x1000
    buf = bytearray(b"\xFF" * fv_len)
    # 72-byte FV header (16B zero vector + 16B FFS2 GUID + 8B length + 4B _FVH + 4B attrs + 2B hdrlen + 2B csum + ...)
    hdr_len = 72
    buf[0:16] = b"\x00" * 16
    buf[16:32] = uuid.UUID("8c8ce578-8a3d-4f1c-9935-896185c32dd3").bytes_le
    struct.pack_into("<Q4sIHH", buf, 32, fv_len, b"_FVH", 0x0004FEFF, hdr_len, 0)
    buf[55] = 2  # revision 2
    # Block map: 1 block of 0x1000 bytes + terminator (0, 0)
    struct.pack_into("<IIII", buf, 56, 1, fv_len, 0, 0)
    # Compute 16-bit header checksum so sum == 0 mod 65536
    csum = (-sum(struct.unpack_from(f"<{hdr_len // 2}H", buf, 0))) & 0xFFFF
    struct.pack_into("<H", buf, 50, csum)

    # FFS2 file at offset 72: 24-byte header + EFI_SECTION_USER_INTERFACE (0x15)
    ui_bytes = (ui_name + "\x00").encode("utf-16le")
    sec_sz = 4 + len(ui_bytes)
    sec_hdr = struct.pack("<I", (sec_sz & 0xFFFFFF) | (0x15 << 24)) + ui_bytes
    file_sz = 24 + len(sec_hdr)
    ffs = bytearray(24)
    ffs[0:16] = bytes.fromhex("00112233445566778899aabbccddeeff")
    ffs[18] = 0x07  # EFI_FV_FILETYPE_DRIVER
    ffs[19] = 0x00  # attributes
    ffs[20:23] = file_sz.to_bytes(3, "little")
    ffs[23] = 0xF8  # state
    buf[hdr_len : hdr_len + 24] = ffs
    buf[hdr_len + 24 : hdr_len + file_sz] = sec_hdr
    return bytes(buf)


def _build_synthetic_cab(filename: str, payload: bytes, *, mszip: bool = True) -> bytes:
    """Build a valid Microsoft Cabinet (MSCF) archive with NONE or MSZIP compression."""
    if mszip:
        comp = zlib.compressobj(level=6, method=zlib.DEFLATED, wbits=-15)
        deflated = comp.compress(payload) + comp.flush()
        block_data = b"CK" + deflated
        comp_type = 1
    else:
        block_data = payload
        comp_type = 0
    # CFHEADER (36) + 1 CFFOLDER (8) + 1 CFFILE (16 + len(name) + 1) + 1 CFDATA (8 + len(block_data))
    name_b = filename.encode("ascii") + b"\x00"
    off_files = 36 + 8
    off_data = off_files + 16 + len(name_b)
    cb_cab = off_data + 8 + len(block_data)

    hdr = struct.pack("<4sIIIII B B H H H H H", b"MSCF", 0, cb_cab, 0, off_files, 0, 3, 1, 1, 1, 0, 0, 0)
    folder = struct.pack("<IHH", off_data, 1, comp_type)
    ffile = struct.pack("<IIHHHH", len(payload), 0, 0, 0, 0, 0x20) + name_b
    cfdata = struct.pack("<IHH", 0, len(block_data), len(payload)) + block_data
    return hdr + folder + ffile + cfdata


def _build_synthetic_lha_lh0(filename: str, payload: bytes) -> bytes:
    """Build a valid Level-0 LHA -lh0- archive with verified header checksum and CRC-16."""
    name_b = filename.encode("ascii")
    crc = crc16_arc(payload)
    body = (
        b"-lh0-"
        + struct.pack("<II", len(payload), len(payload))
        + struct.pack("<I", 0)  # mtime
        + bytes([0x20, 0x00, len(name_b)])
        + name_b
        + struct.pack("<H", crc)
    )
    csum = sum(body) & 0xFF
    return bytes([len(body), csum]) + body + payload + b"\x00"


def _build_synthetic_dos_mz() -> bytes:
    """Build a minimal pure 16-bit DOS MZ executable (no PE/NE/LX header)."""
    hdr_para = 4  # 64-byte header
    hdr_bytes = hdr_para * 16
    # x86-16 code: push bp; mov bp, sp; call +0x0004; pop bp; ret; push bp; mov bp, sp; pop bp; ret
    code = b"\x55\x89\xe5\xe8\x04\x00\x5d\xc3\x90\x90\x55\x89\xe5\x5d\xc3" + b"IBM DOS MZ TEST\x00"
    total = hdr_bytes + len(code)
    pages = (total + 511) // 512
    last_page = total % 512
    hdr = bytearray(hdr_bytes)
    struct.pack_into(
        "<2sHHHHHHHHHHHHH",
        hdr,
        0,
        b"MZ",
        last_page,
        pages,
        1,        # reloc_count
        hdr_para,
        0,
        0xFFFF,
        0,        # ss
        0x0100,   # sp
        0,        # checksum
        0,        # ip
        0,        # cs
        0x1C,     # reloc_table_offset
        0,
    )
    struct.pack_into("<HH", hdr, 0x1C, 0x0004, 0x0000)  # 1 relocation entry
    return bytes(hdr) + code


# ---------------------------------------------------------------------------
# Synthetic unit & safety tests
# ---------------------------------------------------------------------------


def test_fat12_and_el_torito_roundtrip_and_safety(tmp_path: Path) -> None:
    payload = b"IBM PREP FIRMWARE PAYLOAD\n"
    fat_raw = _build_synthetic_fat12(b"DIAGS   6XE", payload)
    assert is_fat12_or_fat16(fat_raw)

    img = parse_fat_image(fat_raw, source="synth.dd")
    assert img.fat_type == "FAT12"
    assert img.oem_name == "IBM 20.0"
    assert len(img.entries) == 1
    assert img.entries[0].path == "DIAGS.6XE"
    assert img.entries[0].data == payload

    out_dir = tmp_path / "fat_out"
    files = extract_fat_files(img, out_dir)
    assert len(files) == 1
    assert (out_dir / "DIAGS.6XE").read_bytes() == payload

    # Overwrite protection and symlink refusal
    with pytest.raises(FatElToritoError):
        extract_fat_files(img, out_dir, overwrite=False)
    sym_dir = tmp_path / "sym_out"
    sym_dir.symlink_to(out_dir)
    with pytest.raises(FatElToritoError):
        extract_fat_files(img, sym_dir, overwrite=True)

    # El Torito ISO with embedded FAT12
    iso_path = tmp_path / "boot.iso"
    iso_path.write_bytes(_build_synthetic_el_torito_iso(fat_raw))
    cat = read_el_torito(iso_path)
    assert cat.validation_checksum_valid is True
    assert cat.platform_name == "80x86"
    assert len(cat.entries) == 1
    assert cat.entries[0].embedded_fat is not None
    assert cat.entries[0].embedded_fat.entries[0].path == "DIAGS.6XE"


def test_uefi_fv_and_bomc_upd_uxz_pipeline() -> None:
    fv_raw = _build_synthetic_uefi_fv("TestDxeDriver")
    vols = scan_uefi_volumes(fv_raw)
    assert len(vols) == 1
    assert vols[0].checksum_valid is True
    assert vols[0].fs_guid_name == "EFI_FIRMWARE_FILE_SYSTEM2_GUID"
    assert len(vols[0].files) == 1
    assert vols[0].files[0].ui_name == "TestDxeDriver"

    # Wrap inside 0xDEADC0DE .upd + gzipped capsule + .uxz ZIP
    gz_fv = gzip.compress(b"CAPSULE_OEM_A.scap\x00" + b"\x00" * 13 + fv_raw)
    upd = struct.pack(">II", 0xDEADC0DE, 3) + b"\x00" * 24 + gz_fv
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("image.upd", upd)
    rep = parse_uefi_container(buf.getvalue(), source="test_uefi.uxz")
    assert rep.format_name == "ibm_lenovo_uxz_uefi_update"
    assert rep.upd_magic == "0xdeadc0de"
    assert rep.upd_version == 3
    assert rep.capsule_banner == "CAPSULE_OEM_A.scap"
    assert len(rep.volumes) == 1
    assert rep.volumes[0].files[0].ui_name == "TestDxeDriver"


def test_cab_mszip_and_lha_lh0_roundtrip_and_safety(tmp_path: Path) -> None:
    payload = b"IBM VIAVOICE CABINET PAYLOAD " * 32
    cab_raw = b"MZ" + b"\x00" * 62 + _build_synthetic_cab("dir/hello.txt", payload, mszip=True)
    cabs = find_cabs(cab_raw, source="sfx.exe")
    assert len(cabs) == 1
    assert cabs[0].base_offset == 64
    assert decompress_cab_folder(cabs[0], 0) == payload

    cab_out = tmp_path / "cab_out"
    written = extract_cab(cabs[0], cab_out)
    assert len(written) == 1
    assert (cab_out / "dir" / "hello.txt").read_bytes() == payload
    with pytest.raises(LegacyArchiveError):
        extract_cab(cabs[0], cab_out, overwrite=False)

    # Path traversal blocked in CAB
    bad_cab = parse_cab(_build_synthetic_cab("../escape.txt", b"x", mszip=False))
    with pytest.raises(LegacyArchiveError):
        extract_cab(bad_cab, tmp_path / "cab_bad")

    # LHA -lh0- roundtrip & CRC-16 check
    lha_raw = b"MZ" + b"\x00" * 30 + _build_synthetic_lha_lh0("NOTE.TXT", payload)
    arc = parse_lha(lha_raw, source="sfx_lha.exe")
    assert len(arc.members) == 1
    dec, crc_ok = decompress_lha_member(arc.members[0])
    assert crc_ok is True
    assert dec == payload
    lha_out = tmp_path / "lha_out"
    lha_files = extract_lha(arc, lha_out)
    assert len(lha_files) == 1
    assert (lha_out / "NOTE.TXT").read_bytes() == payload


def test_dos_mz_parser_and_binary_context_integration(tmp_path: Path) -> None:
    mz_raw = _build_synthetic_dos_mz()
    assert is_dos_mz_exe(mz_raw) is True

    # Ensure PE / NE / LX are NOT misclassified as pure DOS MZ
    for sig in (b"PE\x00\x00", b"NE\x05\x01", b"LX\x00\x00"):
        fake = bytearray(mz_raw + b"\x00" * 64)
        struct.pack_into("<I", fake, 0x3C, 0x40)
        fake[0x40 : 0x44] = sig
        assert is_dos_mz_exe(bytes(fake)) is False

    mz = parse_dos_mz(mz_raw, source="test.exe")
    assert mz.reloc_count == 1
    assert mz.entry_file_offset == 64

    mz_path = tmp_path / "test.exe"
    mz_path.write_bytes(mz_raw)
    ctx = BinaryContext.build(str(mz_path))
    assert ctx.arch == "x86_16"
    assert "_mz_entry" in ctx.exports
    assert len(ctx.call_edges) >= 1
    assert any("IBM DOS MZ TEST" in s for s in ctx.strings.values())

    wa = WindowAnalyzer.from_path(str(mz_path))
    assert wa.arch == "x86_16"
    dump = wa.dump_text(0, window=16)
    assert "push" in dump and "call" in dump


def test_tns_isa_decoder_verified_opcodes() -> None:
    # Verified Guardian opcodes: ADDS +2 (0x0402), ENTER (0x1100), LOAD L-60 (0x61c4),
    # PCAL pep[208] (0x2ed0), XCAL (0xae00), EXIT 0x5 (0xaa05)
    words = [0x0402, 0x1100, 0x61C4, 0x2ED0, 0xAE00, 0xAA05]
    blob = struct.pack(f">{len(words)}H", *words)
    insns = disassemble_tns_procedure(blob, 0, 0, len(words))
    assert [i.mnemonic for i in insns] == ["ADDS", "ENTER", "LOAD", "PCAL", "XCAL", "EXIT"]
    assert insns[3].pep_target == 208
    assert insns[3].category == "call"
    assert insns[4].category == "call"
    assert insns[5].category == "return"


def test_ppc_as_expanded_book_i_ii_opcodes() -> None:
    # tdi (op=2), rfid (op=19, xo=18), lq (op=56), popcntb (op=31, xo=122), fadd (op=63, xo=21)
    assert decode_ppc_instruction((2 << 26) | (4 << 21) | (3 << 16) | 8)["mnemonic"] == "tdi"
    assert decode_ppc_instruction((19 << 26) | (18 << 1))["mnemonic"] == "rfid"
    assert decode_ppc_instruction((56 << 26) | (4 << 21) | (1 << 16) | 0x20)["mnemonic"] == "lq"
    assert decode_ppc_instruction((31 << 26) | (3 << 21) | (4 << 16) | (122 << 1))["mnemonic"] == "popcntb"
    assert decode_ppc_instruction((63 << 26) | (1 << 21) | (2 << 16) | (3 << 11) | (21 << 1))["mnemonic"] == "fadd"


def test_top_level_cli_dispatch_help(monkeypatch, capsys) -> None:
    for subcmd in ("ibm-zos", "ibm-timi", "os2", "uefi", "fat", "cab", "lha", "aix", "tandem", "rom"):
        monkeypatch.setattr(sys, "argv", ["ablation", subcmd, "--help"])
        with pytest.raises(SystemExit) as exc:
            top_cli_main()
        assert exc.value.code == 0
    _ = capsys.readouterr()


# ---------------------------------------------------------------------------
# Real IBM-RE corpus verification tests (auto-skipped if corpus not mounted)
# ---------------------------------------------------------------------------

IBM_RE = Path("/media/cowboy/research/IBM-RE")


@pytest.mark.skipif(not (IBM_RE / "AIX-Libs/libc.a").is_file(), reason="IBM-RE corpus not present")
def test_real_aix_bigaf_and_xcoff_cli(capsys) -> None:
    assert aix_main(["bigaf-info", str(IBM_RE / "AIX-Libs/libc.a")]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["member_count"] == 105

    assert aix_main(["xcoff-info", f"{IBM_RE / 'AIX-Libs/libc.a'}::shr_64.o"]) == 0
    out2 = json.loads(capsys.readouterr().out)
    assert out2["arch"] == "ppc64"
    assert out2["export_count"] == 5594
    assert out2["anonymous_export_count"] == 0


@pytest.mark.skipif(not (IBM_RE / "Informix/hainformix_fmon").is_file(), reason="IBM-RE corpus not present")
def test_real_corpus_core_analyzer_integrations(tmp_path: Path) -> None:
    # 1. SPARC ELF32
    sparc_p = str(IBM_RE / "Informix/hainformix_fmon")
    ctx_sp = BinaryContext.build(sparc_p)
    assert ctx_sp.arch == "sparc"
    assert len(ctx_sp.plt) >= 47
    assert len(ctx_sp.call_edges) > 20_000
    wa_sp = WindowAnalyzer.from_path(sparc_p)
    assert wa_sp.arch == "sparc"
    assert "sethi" in wa_sp.dump_text(0x31398, window=32)

    # 2. OS/2 1.x NE
    ne_p = str(IBM_RE / "collections/dhe/dcconnect/hardware/7524/11ba140c.exe")
    ctx_ne = BinaryContext.build(ne_p)
    assert ctx_ne.arch == "x86_16"
    assert len(ctx_ne.func_starts) > 50
    wa_ne = WindowAnalyzer.from_path(ne_p)
    assert wa_ne.arch == "x86_16"
    assert "push" in wa_ne.dump_text(ctx_ne.func_starts[0], window=24)

    # 3. IBM z/OS S/390
    zos_p = str(IBM_RE / "zOS-IOC/iocchk")
    ctx_zos = BinaryContext.build(zos_p)
    assert ctx_zos.arch == "s390"
    assert len(ctx_zos.func_starts) >= 92
    wa_zos = WindowAnalyzer.from_path(zos_p)
    assert wa_zos.arch == "s390"
    assert "stm" in wa_zos.dump_text(0x8, window=16)

    # 4. LHA -lh5- CRC-16 verification on real Lotus Notes OS/2 SFX
    arc = parse_lha((IBM_RE / "LotusNotes/OS2/atalk.exe").read_bytes(), source="atalk.exe")
    assert len(arc.members) == 15
    assert all(decompress_lha_member(m)[1] for m in arc.members)

    # 5. Embedded MSCF CAB MSZIP on real Embedded ViaVoice SFX
    cabs = find_cabs((IBM_RE / "collections/dhe/embedded_viavoice/IBMEVVMS_DEDE_1.1.3.exe").read_bytes())
    assert len(cabs) >= 1
    assert len(cabs[0].files) == 17
    assert len(decompress_cab_folder(cabs[0], 0)) == 1_904_906

    # 6. Tandem Code 100 TNS in BinaryContext & WindowAnalyzer
    from ablation.tandem.pak import read_tandem_pak

    pak = read_tandem_pak(IBM_RE / "MQSeries-RarePlatforms/cpqnsk51/IC44753")
    mqmlib = tmp_path / "MQMLIB"
    mqmlib.write_bytes(pak.get_member("MQMLIB").data)
    ctx_tns = BinaryContext.build(str(mqmlib))
    assert ctx_tns.arch == "tns16"
    assert len(ctx_tns.exports) == 1211
    assert len(ctx_tns.call_edges) >= 2000
    wa_tns = WindowAnalyzer.from_path(str(mqmlib))
    assert wa_tns.arch == "tns16"
    dump_tns = wa_tns.dump_text(ctx_tns.exports["cma_close"], window=12)
    assert "XCAL" in dump_tns and "EXIT" in dump_tns
