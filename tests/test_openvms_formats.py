"""Unit, security, CLI, and IBM-RE corpus tests for pure-stdlib ablation.vms."""
from __future__ import annotations

import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest
import zipfile

from ablation.analyzers.binary_context import BinaryContext
from ablation.analyzers.window_analyzer import WindowAnalyzer
from ablation.vms import (
    PcsiError,
    VaxDecoder,
    VmsBackupError,
    compute_block_crc32,
    decode_entry_mask,
    extract_pcsi,
    extract_vms_backup,
    is_openvms_eihd,
    is_openvms_vax_ihd,
    parse_openvms_image,
    parse_pcsi,
    parse_vms_backup,
    vms_path_to_relpath,
)

ROOT = Path(__file__).resolve().parents[1]
IBM_RE_ROOT = Path("/media/cowboy/research/IBM-RE")
UNZIP_AXP = IBM_RE_ROOT / "collections/dhe/tivoli_support/patches/CIMSLab/products/cimsvms/install/v809/unzipaxp.exe"
UNZIP_VAX = IBM_RE_ROOT / "collections/dhe/tivoli_support/patches/CIMSLab/products/cimsvms/install/v809/unzipvax.exe"
PCSI_ZIP = IBM_RE_ROOT / "MQSeries-UNIX/OpenVMS/IP22486.ZIP"
VAX_BACKUP_ZIP = IBM_RE_ROOT / "MQSeries-UNIX/DEC-VAX/U463819.ZIP"


def _bsa_tlv(itype: int, payload: bytes) -> bytes:
    return struct.pack("<HH", len(payload), itype) + payload


def _brh_rec(rtype: int, payload: bytes, rflags: int = 0) -> bytes:
    return struct.pack("<HHH10x", len(payload), rtype, rflags) + payload


def _build_synthetic_vms_backup() -> bytes:
    """Build a 2-block OpenVMS VAX BACKUP save set (block 0 data + block 1 XOR parity)."""
    block_size = 1024
    ss_name = b"TEST_SET.BCK"

    sum_body = (
        b"\x01\x01"
        + _bsa_tlv(0x01, ss_name)
        + _bsa_tlv(0x02, b"BACKUP/VERIFY")
        + _bsa_tlv(0x07, struct.pack("<H", 0x0400))
        + _bsa_tlv(0x08, b"V6.2")
        + _bsa_tlv(0x0D, struct.pack("<I", block_size))
        + struct.pack("<HH", 0, 0)
    )
    # FAT record attr: STMLF (5), hiblk=1 (mixed endian: 0, 1), efblk=1 (0, 1), ffbyte=12
    fat = bytearray(32)
    fat[0] = 5
    struct.pack_into("<HHHHH", fat, 4, 0, 1, 0, 1, 12)
    file_body = (
        b"\x01\x01"
        + _bsa_tlv(0x2A, b"[APP.BIN]HELLO.TXT;1")
        + _bsa_tlv(0x2E, struct.pack("<I", 1))
        + _bsa_tlv(0x34, bytes(fat))
        + struct.pack("<HH", 0, 0)
    )
    vbn_payload = b"hello world\n" + (b"\x00" * (512 - 12))

    recs = (
        _brh_rec(1, sum_body)
        + _brh_rec(3, file_body)
        + _brh_rec(4, vbn_payload)
    )
    rem = (block_size - 256) - len(recs) - 16
    recs += _brh_rec(0, b"\x00" * rem)

    blk0 = bytearray(block_size)
    struct.pack_into("<HHHHI", blk0, 0, 256, 0x0400, 1, 1, 1)
    struct.pack_into("<HH", blk0, 0x20, 0x0101, 1)
    struct.pack_into("<II", blk0, 0x28, block_size, 0)
    blk0[0x30] = len(ss_name)
    blk0[0x31 : 0x31 + len(ss_name)] = ss_name
    blk0[256:] = recs
    crc0 = compute_block_crc32(blk0)
    struct.pack_into("<I", blk0, 0x24, crc0)
    struct.pack_into("<H", blk0, 0xFE, 0x1234)

    # Block 1: applic=2 XOR group parity block (non-BRH payload that would fail BRH parsing if not skipped)
    blk1 = bytearray(block_size)
    struct.pack_into("<HHHHI", blk1, 0, 256, 0x0400, 1, 2, 2)
    struct.pack_into("<HH", blk1, 0x20, 0x0101, 1)
    struct.pack_into("<II", blk1, 0x28, block_size, 0)
    blk1[256:272] = b"\xff" * 16
    crc1 = compute_block_crc32(blk1)
    struct.pack_into("<I", blk1, 0x24, crc1)
    return bytes(blk0 + blk1)


def _ber_def(tag: int, body: bytes) -> bytes:
    n = len(body)
    if n < 0x80:
        return bytes((tag, n)) + body
    lb = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes((tag, 0x80 | len(lb))) + lb + body


def _ber_indef(tag: int, body: bytes) -> bytes:
    return bytes((tag, 0x80)) + body + b"\x00\x00"


def _build_synthetic_pcsi(payload: bytes = b"OpenVMS synthetic payload\n") -> bytes:
    hdr = _ber_indef(
        0xA0,
        _ber_def(0x80, b"\x01")
        + _ber_def(0x81, b"\x00")
        + _ber_def(0x82, b"PCSI$")
        + _ber_indef(0xA3, _ber_def(0xC9, b"\x01OpenVMS Alpha PCSI V7.2")),
    )
    ident = _ber_indef(
        0xA6,
        _ber_def(0x80, b"IBM")
        + _ber_def(0x81, b"AXPVMS")
        + _ber_def(0x82, b"TESTKIT")
        + _ber_def(0x83, b"V")
        + _ber_def(0x84, b"\x01")
        + _ber_def(0x85, b"\x02")
        + _ber_def(0x88, b"\x04"),
    )
    pdl = _ber_def(
        0xA6,
        _ber_def(0xD4, b"product IBM AXPVMS TESTKIT V1.2 full ;")
        + _ber_def(0xD4, b"file [SYSEXE]HELLO.TXT size 1 source [KIT]HELLO.TXT ;"),
    )
    attr = bytearray(171)
    # 2002-12-05 approx ticks
    ticks = 0x00A17FE23C690256
    struct.pack_into("<QQ", attr, 47, ticks, ticks)
    mid = len(payload) // 2
    member_seq = _ber_def(
        0x30,
        _ber_def(0x80, b"\x01")
        + _ber_def(0x81, b"[KIT]HELLO.TXT")
        + _ber_def(0xA2, _ber_def(0x04, bytes(attr)))
        + _ber_def(0xA3, _ber_def(0x04, payload[:mid]) + _ber_def(0x04, payload[mid:])),
    )
    files_node = _ber_def(0xA8, member_seq)
    af = _ber_indef(0xAF, pdl + files_node)
    a2 = _ber_indef(0xA2, _ber_indef(0x61, _ber_def(0x80, b"\x0a") + ident + af))
    root = b"\xff\xff" + _ber_indef(0x74, hdr + _ber_indef(0xA1, b"") + a2)
    pad = (-len(root)) % 512
    return root + (b"\x00" * pad)


def _enc_alpha_mem(op: int, ra: int, rb: int, disp16: int) -> int:
    return ((op & 0x3F) << 26) | ((ra & 0x1F) << 21) | ((rb & 0x1F) << 16) | (disp16 & 0xFFFF)


def _enc_alpha_br(op: int, ra: int, disp21: int) -> int:
    return ((op & 0x3F) << 26) | ((ra & 0x1F) << 21) | (disp21 & 0x1FFFFF)


def _enc_alpha_opr(op: int, ra: int, rb: int, fn: int, rc: int) -> int:
    return ((op & 0x3F) << 26) | ((ra & 0x1F) << 21) | ((rb & 0x1F) << 16) | ((fn & 0x7F) << 5) | (rc & 0x1F)


def _enc_alpha_jmp(kind: int, ra: int, rb: int) -> int:
    return (0x1A << 26) | ((ra & 0x1F) << 21) | ((rb & 0x1F) << 16) | ((kind & 3) << 14)


def _build_synthetic_alpha_eihd() -> bytes:
    """Build a 6-block OpenVMS Alpha EIHD shareable image with PD, EIAF, GST, and DST."""
    img = bytearray(6 * 512)
    # Block 0 (VBN 1): EIHD + EIHA + EIHS + EIHI + EISDs
    isdoff = 0x110
    activoff = 0x68
    symdbgoff = 0x98
    imgidoff = 0xB8
    eihd_size = 0x200
    struct.pack_into("<8I", img, 0, 3, 0, eihd_size, isdoff, activoff, symdbgoff, imgidoff, 0)
    struct.pack_into("<6I", img, 0x20, 0x60000, 0, 0x10040, 0, 0, 2)  # iafva=0x60000, SHAREABLE
    struct.pack_into("<I", img, 0x4C, 1)  # hdrblkcnt = 1

    # EIHA: entry PD at 0x10000
    struct.pack_into("<IIQ", img, activoff, 0x30, 0, 0x10000)
    # EIHS: dst_vbn=5 (size=64), gst_vbn=6 (blocks=1)
    struct.pack_into("<6I", img, symdbgoff, 1, 1, 5, 64, 6, 1)
    # EIHI: linktime + "SYNTHAXP" + "V1.0" + "A11-50"
    struct.pack_into("<IIQ", img, imgidoff, 1, 1, 0x00A17FE23C690256)
    img[imgidoff + 0x10 : imgidoff + 0x19] = b"\x08SYNTHAXP"
    img[imgidoff + 0x38 : imgidoff + 0x3D] = b"\x04V1.0"
    img[imgidoff + 0x48 : imgidoff + 0x4F] = b"\x06A11-50"

    def write_eisd(off: int, va: int, size: int, flags: int, vbn: int, shr: bytes = b"") -> int:
        esz = 36 + ((5 + len(shr) + 3) & ~3 if shr else 0)
        struct.pack_into("<8I", img, off, 1, 1, esz, size, va & 0xFFFFFFFF, va >> 32, flags, vbn)
        if shr:
            img[off + 40] = len(shr)
            img[off + 41 : off + 41 + len(shr)] = shr
        return off + esz

    p = isdoff
    p = write_eisd(p, 0x10000, 0x200, 0x140A, 2)       # $LINK$ @ VBN 2 (off 0x200)
    p = write_eisd(p, 0x30000, 0x200, 0x0C00, 3)       # $CODE$ @ VBN 3 (off 0x400)
    p = write_eisd(p, 0x60000, 0x200, 0x004A, 4)       # $FIXUP$ @ VBN 4 (off 0x600)
    p = write_eisd(p, 0, 0x200, 0x0001, 0, b"DECC$SHR_001")

    # VBN 2 (off 0x200): $LINK$: PD @ 0x10000 (kind=9, entry=0x30000), linkage pair @ 0x10020 (symvec=0x520), string @ 0x10080
    struct.pack_into("<HH4xQ", img, 0x200, 0x0009, 0, 0x30000)
    struct.pack_into("<QQ", img, 0x220, 0x520, 0)
    img[0x280 : 0x294] = b"alpha_openvms_hello\x00"

    # VBN 3 (off 0x400): $CODE$:
    # 0x30000 (main): bis zero, pv, t1; ldq ra, 32(t1); ldq pv, 40(t1); jsr ra, (ra); bsr ra, +1; ret
    # 0x30018 (helper): ret
    words = [
        _enc_alpha_opr(0x11, 31, 27, 0x20, 2),
        _enc_alpha_mem(0x29, 26, 2, 0x20),
        _enc_alpha_mem(0x29, 27, 2, 0x28),
        _enc_alpha_jmp(1, 26, 26),
        _enc_alpha_br(0x34, 26, 0),  # next PC = 0x30014 + 0 = 0x30014 -> +1 => 0x30018
        _enc_alpha_jmp(2, 31, 26),
        _enc_alpha_jmp(2, 31, 26),
    ]
    words[4] = _enc_alpha_br(0x34, 26, 1)
    for idx, w in enumerate(words):
        struct.pack_into("<I", img, 0x400 + idx * 4, w)

    # VBN 4 (off 0x600): EIAF with lpfixoff=0x60, shlstoff=0x80, shrimgcnt=1 ("DECC$SHR")
    eiaf = 0x600
    struct.pack_into("<I", img, eiaf + 0x28, 0x50)  # fixuplnk (empty 0-term)
    struct.pack_into("<5I", img, eiaf + 0x30, 0x58, 0x60, 0x80, 0x80, 1)
    struct.pack_into("<III", img, eiaf + 0x60, 1, 0, 0x20)  # 1 linkage pair at +0x20 in DECC$SHR
    struct.pack_into("<I", img, eiaf + 0x80 + 0x10, 0x40)
    img[eiaf + 0x80 + 0x18 : eiaf + 0x80 + 0x21] = b"\x08DECC$SHR"

    # VBN 5 (off 0x800): Alpha 16-bit DST: MODBEG + RTNBEG ("helper" @ 0x30018) + RTNEND (size 4)
    dst = 0x800
    mod_rec = bytearray(27)
    struct.pack_into("<HH", mod_rec, 0, 26, 0x00BC)
    mod_rec[14:26] = b"\x04MOD1\x06DECC62"
    rtn_rec = bytearray(21)
    struct.pack_into("<HHBII", rtn_rec, 0, 20, 0x00BE, 0x80, 0x30018, 0)
    rtn_rec[13:20] = b"\x06helper"
    end_rec = struct.pack("<HHBI", 8, 0x00BF, 0, 4)
    blob_dst = bytes(mod_rec) + bytes(rtn_rec) + end_rec
    img[dst : dst + len(blob_dst)] = blob_dst

    # VBN 6 (off 0xA00): Alpha RMS-framed GST: EOBJ$C_EGSD (10) + EGSD$C_SYMG (8) "SYNTH_MAIN"
    gst = 0xA00
    sym_name = b"\x0aSYNTH_MAIN\x00"
    egsy = struct.pack("<HHHHQQQI", 8, 36 + len(sym_name), 0, 0x004E, 0x10, 0x30000, 0x10000, 0) + sym_name
    egsd = struct.pack("<HHI", 10, 8 + len(egsy), 0) + egsy
    img[gst : gst + 2 + len(egsd)] = struct.pack("<H", len(egsd)) + egsd
    return bytes(img)


def _build_synthetic_vax_ihd() -> bytes:
    """Build a 6-block OpenVMS VAX IHD image with ISD, IHF G^ import, GST, and DST."""
    img = bytearray(6 * 512)
    ihd_size = 0xA8
    activoff = 0x30
    symdbgoff = 0x44
    imgidoff = 0x58
    struct.pack_into("<5H", img, 0, ihd_size, activoff, symdbgoff, imgidoff, 0)
    img[12:16] = b"0205"
    img[16] = 1  # EXECUTABLE
    img[17] = 1
    img[0x23] = 1  # hdrblkcnt = 1
    struct.pack_into("<I", img, 0x2C, 0x2000)  # iafva = 0x2000
    struct.pack_into("<I", img, activoff, 0x1000)  # entry = 0x1000
    # IHS: dst_vbn=5 (1 blk), gst_vbn=6 (1 blk)
    struct.pack_into("<IIHH", img, symdbgoff, 5, 6, 1, 1)
    img[imgidoff : imgidoff + 9] = b"\x08SYNTHVAX"
    img[imgidoff + 0x28 : imgidoff + 0x2D] = b"\x04V1.0"
    struct.pack_into("<Q", img, imgidoff + 0x38, 0x00A17FE23C690256)
    img[imgidoff + 0x40 : imgidoff + 0x46] = b"\x0505-13"

    # ISDs starting at 0xA8:
    # 1) $DATA$ @ 0x0200, 1 page, vbn=2, flags=0x8A
    # 2) $CODE$ @ 0x1000, 1 page, vbn=3, flags=0x80
    # 3) $FIXUP$ @ 0x2000, 1 page, vbn=4, flags=0x40A
    # 4) SHR VAXCRTL_001, flags=0x03000021
    p = ihd_size
    struct.pack_into("<HHIII", img, p, 16, 1, 0x0200 // 512, 0x8A, 2)
    p += 16
    struct.pack_into("<HHIII", img, p, 16, 1, 0x1000 // 512, 0x80, 3)
    p += 16
    struct.pack_into("<HHIII", img, p, 16, 1, 0x2000 // 512, 0x40A, 4)
    p += 16
    shr_isd = bytearray(32)
    struct.pack_into("<HHIIII", shr_isd, 0, 32, 4, 0, 0x03000021, 0, 0x04000002)
    shr_isd[20:32] = b"\x0bVAXCRTL_001"
    img[p : p + 32] = shr_isd

    # VBN 2 (off 0x200): $DATA$ string
    img[0x200 : 0x212] = b"vax_openvms_hello\x00"

    # VBN 3 (off 0x400, VA 0x1000): VAX procedures:
    # 0x1000 (_start):
    #   fc 0f                   .entry_mask ^m<r2..r11>
    #   c2 04 5e                subl2 #4, sp
    #   fb 01 ff 3d 10 00 00    calls #1, @0x2048  (next PC = 0x100c; 0x100c + 0x103c = 0x2048!)
    #   fb 00 ef 02 00 00 00    calls #0, 0x1015   (next PC = 0x1013; 0x1013 + 2 = 0x1015)
    #   04                      ret                (at 0x1013 -> wait: let's place helper at 0x1018!)
    code = bytearray()
    code += b"\xfc\x0f"                              # 0x1000..0x1002
    code += b"\xc2\x04\x5e"                          # 0x1002..0x1005
    # calls #1, @L^disp(pc) -> 7 bytes (0x1005..0x100c); disp = 0x2048 - 0x100c = 0x103c
    code += b"\xfb\x01\xff" + struct.pack("<i", 0x2048 - 0x100C)
    # calls #0, L^disp(pc) -> 7 bytes (0x100c..0x1013); target = 0x1018 -> disp = 0x1018 - 0x1013 = 5
    code += b"\xfb\x00\xef" + struct.pack("<i", 0x1018 - 0x1013)
    code += b"\x04"                                  # 0x1013: ret
    code += b"\x00\x00\x00\x00"                      # 0x1014..0x1018 pad
    # 0x1018 (vax_helper): ^m<r2,r3>, clrl r0, ret
    code += b"\x0c\x00\xd4\x50\x04"
    img[0x400 : 0x400 + len(code)] = code

    # VBN 4 (off 0x600, VA 0x2000): IHF with G^ @ +0x40 -> slot at +0x48 (VA 0x2048, symvec=0x240)
    ihf = 0x600
    struct.pack_into("<6I", img, ihf + 0x08, 0x40, 0x40, 0x120, 0x60, 0x80, 2)
    struct.pack_into("<III", img, ihf + 0x40, 1, 1, 0x240)  # cnt=1, shl=1 (VAXCRTL), symvec=0x240
    # SHLP[0]=SELF @ +0x80, SHLP[1]=VAXCRTL @ +0xC0
    struct.pack_into("<I", img, ihf + 0x80 + 0x10, 0x40)
    struct.pack_into("<I", img, ihf + 0xC0 + 0x10, 0x40)
    img[ihf + 0xC0 + 0x18 : ihf + 0xC0 + 0x20] = b"\x07VAXCRTL"

    # VBN 5 (off 0x800): VAX 8-bit DST: MODBEG + RTNBEG ("vax_helper" @ 0x1018) + RTNEND (size 5)
    dst = 0x800
    dblob = (
        b"\x0b\xbc\x00\x07\x00\x00\x00\x04VMOD"
        + b"\x11\xbe\x00" + struct.pack("<I", 0x1018) + b"\x0avax_helper"
        + b"\x06\xbf\x00" + struct.pack("<I", 5)
    )
    img[dst : dst + len(dblob)] = dblob

    # VBN 6 (off 0xA00): VAX RMS-framed GST: OBJ$C_GSD (1) + GSD$C_SYMG (2) "VAX_EXPORT" @ rel 0x0000
    gst = 0xA00
    gsd = b"\x01\x02\x00\x0e\x00\x00" + struct.pack("<IH", 0, 0x0FFC) + b"\x0aVAX_EXPORT"
    img[gst : gst + 2 + len(gsd)] = struct.pack("<H", len(gsd)) + gsd
    return bytes(img)


class OpenVmsFormatsUnitTests(unittest.TestCase):
    def test_vms_backup_synthetic_parse_crc_and_security_guards(self):
        raw = _build_synthetic_vms_backup()
        ss = parse_vms_backup(raw, "synthetic.bck")
        self.assertEqual(ss.opsys_name, "OpenVMS VAX")
        self.assertEqual(ss.block_count, 2)
        self.assertEqual(ss.crc_verified_blocks, 2)
        self.assertEqual(ss.crc_failed_blocks, 0)
        self.assertIsNotNone(ss.summary)
        assert ss.summary is not None
        self.assertEqual(ss.summary.saveset_name, "TEST_SET.BCK")
        self.assertEqual(len(ss.members), 1)
        self.assertEqual(ss.members[0].rel_path, "APP/BIN/HELLO.TXT")
        self.assertEqual(ss.members[0].logical_size, 12)
        self.assertEqual(ss.read_member(0), b"hello world\n")

        # Tamper byte -> strict CRC-32 must reject
        bad = bytearray(raw)
        bad[300] ^= 0x55
        with self.assertRaises(VmsBackupError):
            parse_vms_backup(bytes(bad), "tampered.bck")

        # Path traversal guard
        with self.assertRaises(VmsBackupError):
            vms_path_to_relpath("[APP..EVIL]BAD.EXE;1")
        with self.assertRaises(VmsBackupError):
            vms_path_to_relpath("[APP]../BAD.EXE;1")

        # Safe extraction + overwrite/budget/symlink guards
        with tempfile.TemporaryDirectory() as td:
            out_dir = Path(td) / "unpacked"
            rows = extract_vms_backup(ss, out_dir)
            self.assertEqual(len(rows), 1)
            self.assertEqual((out_dir / "APP/BIN/HELLO.TXT").read_bytes(), b"hello world\n")
            with self.assertRaises(VmsBackupError):
                extract_vms_backup(ss, out_dir, overwrite=False)
            with self.assertRaises(VmsBackupError):
                extract_vms_backup(ss, Path(td) / "budget", max_output=4)
            sym_dir = Path(td) / "sym_out"
            sym_dir.symlink_to(out_dir)
            with self.assertRaises(VmsBackupError):
                extract_vms_backup(ss, sym_dir)

    def test_pcsi_synthetic_parse_multichunk_and_security_guards(self):
        payload = b"OpenVMS PCSI multi-chunk test payload!\n" * 4
        raw = _build_synthetic_pcsi(payload)
        kit = parse_pcsi(raw, "testkit.pcsi")
        self.assertEqual(kit.producer, "IBM")
        self.assertEqual(kit.base_system, "AXPVMS")
        self.assertEqual(kit.product_name, "TESTKIT")
        self.assertEqual(kit.version, "V1.2")
        self.assertEqual(len(kit.members), 1)
        m = kit.members[0]
        self.assertEqual(m.source_vms_path, "[KIT]HELLO.TXT")
        self.assertEqual(m.install_vms_path, "[SYSEXE]HELLO.TXT")
        self.assertEqual(m.chunk_count, 2)
        self.assertEqual(kit.read_member(0), payload)

        # Non-zero trailing garbage must fail closed
        bad_tail = bytearray(raw)
        bad_tail[-1] = 0xAA
        with self.assertRaises(PcsiError):
            parse_pcsi(bytes(bad_tail), "bad_tail.pcsi")

        with tempfile.TemporaryDirectory() as td:
            out_dir = Path(td) / "kit"
            rows = extract_pcsi(kit, out_dir)
            self.assertEqual(len(rows), 1)
            self.assertEqual((out_dir / "KIT/HELLO.TXT").read_bytes(), payload)
            with self.assertRaises(PcsiError):
                extract_pcsi(kit, out_dir, overwrite=False)
            with self.assertRaises(PcsiError):
                extract_pcsi(kit, Path(td) / "small", max_output=10)

    def test_vax_decoder_addressing_modes_extended_fd_and_casel_table(self):
        dec = VaxDecoder()
        mask_info = decode_entry_mask(0x4FFC)
        self.assertTrue(mask_info["valid_calling_standard"])
        self.assertTrue(mask_info["iv_trap"])
        self.assertEqual(mask_info["text"], "^m<r2,r3,r4,r5,r6,r7,r8,r9,r10,r11,iv>")

        # Decode sequence:
        #   0x1000: .entry_mask ^m<r2,r3> (0c 00)
        #   0x1002: movl #0x12345678, 8(r2)[r3] (d0 8f 78 56 34 12 43 a2 08)
        #   0x100b: casel r0, #1, #2 (cf 50 01 02) + 3 words (+6, +8, +10 -> 0x1015, 0x1017, 0x1019)
        #   0x1015: addg2 r0, r1 (fd 40 50 51)
        #   0x1019: ret (04)
        stream = (
            b"\x0c\x00"
            + b"\xd0\x8f\x78\x56\x34\x12\x43\xa2\x08"
            + b"\xcf\x50\x01\x02" + struct.pack("<3h", 6, 10, 10)
            + b"\xfd\x40\x50\x51"
            + b"\x04"
        )
        insns = dec.decode_range(stream, 0x1000, entry_mask_offsets={0})
        self.assertEqual([i.mnemonic for i in insns], [".entry_mask", "movl", "casel", "addg2", "ret"])
        self.assertTrue(all(not i.is_unknown for i in insns))
        self.assertEqual(insns[1].operands, "#0x12345678, 8(r2)[r3]")
        self.assertEqual(insns[2].inline_table_bytes, 6)
        self.assertEqual(insns[2].case_targets, (0x1015, 0x1019, 0x1019))
        self.assertEqual(insns[3].va, 0x1015)

        # Illegal write into short literal must mark unknown cleanly
        bad = dec.decode_at(b"\xd4\x01", 0, 0x2000)  # clrl #1
        self.assertTrue(bad.is_unknown)

    def test_synthetic_alpha_eihd_and_vax_ihd_integration_and_cli(self):
        axp_raw = _build_synthetic_alpha_eihd()
        self.assertTrue(is_openvms_eihd(axp_raw))
        axp_img = parse_openvms_image(axp_raw, "synth_axp.exe")
        self.assertEqual(axp_img.arch, "alpha")
        self.assertEqual(axp_img.image_name, "SYNTHAXP")
        self.assertEqual([e.name for e in axp_img.exports], ["SYNTH_MAIN"])
        self.assertEqual({p.name for p in axp_img.procedures}, {"SYNTH_MAIN", "helper"})
        axp_calls = axp_img.call_sites()
        self.assertEqual([(c.kind, c.target_name) for c in axp_calls], [("import", "DECC$SHR+0x520"), ("direct", "helper")])

        vax_raw = _build_synthetic_vax_ihd()
        self.assertTrue(is_openvms_vax_ihd(vax_raw))
        vax_img = parse_openvms_image(vax_raw, "synth_vax.exe")
        self.assertEqual(vax_img.arch, "vax")
        self.assertEqual(vax_img.image_name, "SYNTHVAX")
        self.assertEqual([e.name for e in vax_img.exports], ["VAX_EXPORT"])
        self.assertEqual({p.name for p in vax_img.procedures}, {"VAX_EXPORT", "vax_helper"})
        vax_calls = vax_img.call_sites()
        self.assertEqual([(c.kind, c.target_name) for c in vax_calls], [("import", "VAXCRTL+0x240"), ("direct", "vax_helper")])

        with tempfile.TemporaryDirectory() as td:
            axp_p = Path(td) / "synth_axp.exe"
            vax_p = Path(td) / "synth_vax.exe"
            axp_p.write_bytes(axp_raw)
            vax_p.write_bytes(vax_raw)

            ctx_axp = BinaryContext._build(axp_raw, str(axp_p), "sha_axp")
            self.assertEqual(ctx_axp.arch, "alpha")
            self.assertIn("SYNTH_MAIN", ctx_axp.exports)
            self.assertEqual(len(ctx_axp.call_edges), 2)

            ctx_vax = BinaryContext._build(vax_raw, str(vax_p), "sha_vax")
            self.assertEqual(ctx_vax.arch, "vax")
            self.assertIn("VAX_EXPORT", ctx_vax.exports)
            self.assertEqual(len(ctx_vax.call_edges), 2)

            wa_vax = WindowAnalyzer.from_path(str(vax_p))
            dump = "\n".join(wa_vax.dump(0x1000, window=64))
            self.assertIn("[FUNC_START VAX_EXPORT]", dump)
            self.assertIn("VMS -> VAXCRTL+0x240", dump)

            res = subprocess.run(
                [sys.executable, "-m", "ablation.vms", "info", str(vax_p), "--full"],
                cwd=ROOT,
                capture_output=True,
                text=True,
                check=True,
            )
            parsed = json.loads(res.stdout)
            self.assertEqual(parsed["format_name"], "IHD")
            self.assertEqual(parsed["arch"], "vax")
            self.assertEqual(parsed["procedure_count"], 2)

    @unittest.skipUnless(UNZIP_AXP.is_file() and UNZIP_VAX.is_file(), "IBM-RE OpenVMS DHE samples not mounted")
    def test_real_corpus_unzipaxp_and_unzipvax(self):
        axp = parse_openvms_image(UNZIP_AXP.read_bytes(), str(UNZIP_AXP))
        self.assertEqual(axp.format_name, "EIHD")
        self.assertEqual(axp.arch, "alpha")
        self.assertEqual(axp.image_name, "UNZIP")
        axp_insns = axp.disassemble()
        self.assertEqual(len(axp_insns), 14848)
        self.assertEqual(sum(1 for i in axp_insns if i.is_unknown), 0)
        self.assertGreaterEqual(len(axp.imports), 110)

        vax = parse_openvms_image(UNZIP_VAX.read_bytes(), str(UNZIP_VAX))
        self.assertEqual(vax.format_name, "IHD")
        self.assertEqual(vax.arch, "vax")
        self.assertEqual(vax.image_name, "UNZIP")
        self.assertGreaterEqual(len(vax.procedures), 70)
        vax_insns = vax.disassemble()
        unk = sum(1 for i in vax_insns if i.is_unknown)
        self.assertGreater(len(vax_insns), 9000)
        self.assertLess(unk, 15)

    @unittest.skipUnless(PCSI_ZIP.is_file() and VAX_BACKUP_ZIP.is_file(), "IBM-RE MQSeries OpenVMS archives not mounted")
    def test_real_corpus_mqseries_pcsi_and_vax_backup(self):
        with zipfile.ZipFile(PCSI_ZIP) as zf:
            pcsi_raw = zf.read(zf.namelist()[0])
        kit = parse_pcsi(pcsi_raw, "eco01.pcsi")
        self.assertEqual(kit.producer, "IBM")
        self.assertEqual(kit.base_system, "AXPVMS")
        self.assertEqual(len(kit.members), 128)
        amq_lib = parse_openvms_image(kit.read_member("[MQM.LIB]AMQCC62A.EXE"), "AMQCC62A.EXE")
        self.assertEqual(len(amq_lib.exports), 13)
        self.assertEqual(sum(1 for i in amq_lib.disassemble() if i.is_unknown), 0)

        with zipfile.ZipFile(VAX_BACKUP_ZIP) as zf:
            bck_raw = zf.read("mqseries_eco8_022.d")
        ss = parse_vms_backup(bck_raw, "mqseries_eco8_022.d")
        self.assertEqual(ss.block_count, 642)
        self.assertEqual(ss.crc_verified_blocks, 642)
        self.assertEqual(ss.crc_failed_blocks, 0)
        self.assertEqual(len(ss.members), 70)
        amqstat = parse_openvms_image(ss.read_member("[SHIP.MQM.BIN]AMQSTAT.EXE;1"), "AMQSTAT.EXE")
        self.assertEqual([p.name for p in amqstat.procedures], ["_mqsmain", "_main"])
        self.assertEqual(sum(1 for i in amqstat.disassemble() if i.is_unknown), 0)


if __name__ == "__main__":
    unittest.main()
