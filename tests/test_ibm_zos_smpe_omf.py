"""Unit and IBM-RE corpus tests for ablation.ibm_zos SMP/E, OMF object decks, and embedded IEBCOPY."""

from __future__ import annotations

import json
import os
import struct
import tempfile
import unittest
import zipfile
from pathlib import Path

from ablation.ibm_zos.cli import main
from ablation.ibm_zos.errors import FormatError, SafetyError
from ablation.ibm_zos.inventory import instruction_inventory
from ablation.ibm_zos.loadmodule import parse_load_image
from ablation.ibm_zos.netdata import parse_netdata
from ablation.ibm_zos.objdeck import (
    CARD_SIZE,
    EBCDIC_BLANK_U16,
    EBCDIC_BLANK_U24,
    is_object_deck,
    parse_object_deck,
    parse_object_decks,
    safe_deck_filename,
)
from ablation.ibm_zos.smpe import extract_smpe, is_smpe_stream, parse_smpe, read_smpe


IBM_RE = Path(os.environ.get("IBM_RE", "/media/cowboy/research/IBM-RE"))


def _ebcdic_card(text: str) -> bytes:
    raw = text.encode("cp037")[:72]
    return raw + b"\x40" * (CARD_SIZE - len(raw))


def _esd_item(name: str, kind: int, addr: int, flags: int, length_or_owner: int) -> bytes:
    nm = name.encode("cp037")[:8].ljust(8, b"\x40")
    return nm + bytes([kind]) + addr.to_bytes(3, "big") + bytes([flags]) + length_or_owner.to_bytes(3, "big")


def _esd_card(esdid1: int, items: list[bytes]) -> bytes:
    body = b"".join(items)
    buf = bytearray(b"\x40" * CARD_SIZE)
    buf[0:4] = b"\x02\xc5\xe2\xc4"
    struct.pack_into(">H", buf, 10, len(body))
    struct.pack_into(">H", buf, 14, esdid1)
    buf[16:16 + len(body)] = body
    return bytes(buf)


def _txt_card(addr: int, esdid: int, payload: bytes) -> bytes:
    buf = bytearray(b"\x40" * CARD_SIZE)
    buf[0:4] = b"\x02\xe3\xe7\xe3"
    buf[5:8] = addr.to_bytes(3, "big")
    struct.pack_into(">H", buf, 10, len(payload))
    struct.pack_into(">H", buf, 14, esdid)
    buf[16:16 + len(payload)] = payload
    return bytes(buf)


def _rld_card(payload: bytes) -> bytes:
    buf = bytearray(b"\x40" * CARD_SIZE)
    buf[0:4] = b"\x02\xd9\xd3\xc4"
    struct.pack_into(">H", buf, 10, len(payload))
    buf[16:16 + len(payload)] = payload
    return bytes(buf)


def _sym_card(payload: bytes) -> bytes:
    buf = bytearray(b"\x40" * CARD_SIZE)
    buf[0:4] = b"\x02\xe2\xe8\xd4"
    struct.pack_into(">H", buf, 10, len(payload))
    buf[16:16 + len(payload)] = payload
    return bytes(buf)


def _end_card(
    entry_rva: int | None = 0,
    entry_esdid: int | None = 1,
    len_override: int | None = None,
    idr: str = "",
) -> bytes:
    buf = bytearray(b"\x40" * CARD_SIZE)
    buf[0:4] = b"\x02\xc5\xd5\xc4"
    if entry_rva is not None:
        buf[5:8] = entry_rva.to_bytes(3, "big")
    if entry_esdid is not None:
        struct.pack_into(">H", buf, 14, entry_esdid)
    if len_override is not None:
        struct.pack_into(">I", buf, 28, len_override)
    if idr:
        buf[32:33] = "1".encode("cp037")
        enc = idr.encode("cp037")[:19].ljust(19, b"\x40")
        buf[33:52] = enc
    return bytes(buf)


def _sample_deck(name: str = "DEMO1", use_len_override: bool = False) -> bytes:
    # S/390 STM 14,12,12(13); LR 12,15; L 15,8(12); BR 14 + 4-byte A-con at offset 12
    code = b"\x90\xec\xd0\x0c\x18\xcf\x58\xf0\xc0\x08\x07\xfe\x00\x00\x00\x00"
    esd1 = _esd_card(1, [
        _esd_item(name, 0x00, 0, 0, 0 if use_len_override else len(code)),
        _esd_item("SUBENTRY", 0x01, 4, 0, 1),  # LD must not consume ESDID!
        _esd_item("EXTFUNC", 0x02, 0, 0, EBCDIC_BLANK_U24),  # ESDID 2
    ])
    esd2 = _esd_card(EBCDIC_BLANK_U16, [
        _esd_item("ONLYLBL", 0x01, 8, 0, 1),  # LD-only card with 0x4040 ESDID
    ])
    # Multi-card RLD with same_rp continuation bit (0x01)
    rld1 = _rld_card(struct.pack(">HHB", 1, 1, 0x0D) + (12).to_bytes(3, "big"))
    rld2 = _rld_card(struct.pack(">B", 0x0C) + (12).to_bytes(3, "big"))
    sym1 = _sym_card(b"\x01\x02\x03\x04")
    txt1 = _txt_card(0, 1, code)
    end1 = _end_card(
        entry_rva=0,
        entry_esdid=1,
        len_override=len(code) if use_len_override else None,
        idr="566895807 120299168",
    )
    return esd1 + esd2 + txt1 + rld1 + rld2 + sym1 + end1


def _text_unit(key: int, value, numeric: bool = False) -> bytes:
    if numeric:
        raw = value.to_bytes((value.bit_length() + 7) // 8 or 1, "big")
    elif isinstance(value, bytes):
        raw = value
    else:
        raw = value.encode("cp1140")
    return struct.pack(">HHH", key, 1, len(raw)) + raw


def _ctrl_seg(kind: str, units: bytes = b"", number: int | None = None) -> bytes:
    body = kind.encode("cp1140")
    if number is not None:
        body += struct.pack(">I", number)
    body += units
    return bytes([len(body) + 2, 0xE0]) + body


def _data_segments(record: bytes) -> bytes:
    out = bytearray()
    offset = 0
    while offset < len(record):
        chunk = record[offset:offset + 240]
        first = offset == 0
        last = offset + len(chunk) >= len(record)
        flag = (0x80 if first else 0) | (0x40 if last else 0)
        out.append(len(chunk) + 2)
        out.append(flag)
        out.extend(chunk)
        offset += len(chunk)
    return bytes(out)


def _embedded_iebcopy_xmit(member_name: str, member_payload: bytes) -> bytes:
    # Build COPYR1 (56 bytes, 0xCA6D0F at 1..4), COPYR2 (276 bytes), DIR (276 bytes), DATA sub-block
    copyr1 = bytearray(56)
    copyr1[1:4] = b"\xca\x6d\x0f"
    struct.pack_into(">H", copyr1, 4, 0x0200)  # DSORG=PO
    struct.pack_into(">H", copyr1, 6, 3200)    # BLKSIZE
    struct.pack_into(">H", copyr1, 8, 80)      # LRECL
    copyr1[10] = 0x90                          # RECFM=FB
    copyr2 = bytes(276)
    dir_blk = bytearray(276)
    entry = member_name.encode("cp1140").ljust(8, b"\x40") + (1).to_bytes(3, "big") + bytes([0])
    entries = entry + b"\xff" * 8
    struct.pack_into(">H", dir_blk, 20, len(entries) + 2)
    dir_blk[22:22 + len(entries)] = entries
    sub_hdr = b"\x00" * 6 + (1).to_bytes(3, "big") + b"\x00" + struct.pack(">H", len(member_payload))
    sub_eof = b"\x00" * 6 + (1).to_bytes(3, "big") + b"\x00\x00\x00"
    data_rec = sub_hdr + member_payload + sub_eof

    header = _text_unit(0x102F, 1, True)
    desc = (
        _text_unit(0x1028, "INMCOPY")
        + _text_unit(0x003C, 0x4000, True)  # PS
        + _text_unit(0x0042, 3212, True)
        + _text_unit(0x0049, 0x4800, True)  # VS
        + _text_unit(0x0002, "SYNTH.OBJ.IN1")
    )
    trans = _text_unit(0x003C, 0x4000, True) + _text_unit(0x0042, 80, True)
    return (
        _ctrl_seg("INMR01", header)
        + _ctrl_seg("INMR02", desc, 1)
        + _ctrl_seg("INMR03", trans)
        + _data_segments(bytes(copyr1))
        + _data_segments(copyr2)
        + _data_segments(bytes(dir_blk))
        + _data_segments(data_rec)
        + _ctrl_seg("INMR06")
    )


class OmfObjectDeckTests(unittest.TestCase):
    def test_single_deck_esd_ld_rld_continuation_idr_and_load_image(self):
        deck = _sample_deck("DEMO1", use_len_override=True)
        self.assertTrue(is_object_deck(deck))
        mod = parse_object_deck(deck, "demo.obj")
        self.assertEqual(mod.primary_name, "DEMO1")
        self.assertEqual(len(mod.text), 16)
        self.assertEqual(mod.esd_card_count, 2)
        self.assertEqual(mod.txt_card_count, 1)
        self.assertEqual(mod.rld_card_count, 2)
        self.assertEqual(mod.sym_card_count, 1)

        # Verify LD did not consume ESDID: DEMO1=1, SUBENTRY=None(owner=1), EXTFUNC=2, ONLYLBL=None(owner=1)
        by_name = {e.name: e for e in mod.esd_entries}
        self.assertEqual(by_name["DEMO1"].esdid, 1)
        self.assertEqual(by_name["DEMO1"].length, 16)
        self.assertIsNone(by_name["SUBENTRY"].esdid)
        self.assertEqual(by_name["SUBENTRY"].owner_esdid, 1)
        self.assertEqual(by_name["EXTFUNC"].esdid, 2)
        self.assertIsNone(by_name["ONLYLBL"].esdid)
        self.assertEqual(by_name["ONLYLBL"].owner_esdid, 1)

        # Verify RLD same_rp continuation across 2 RLD cards
        self.assertEqual(len(mod.relocations), 2)
        self.assertFalse(mod.relocations[0].repeated)
        self.assertTrue(mod.relocations[1].repeated)
        self.assertEqual(mod.relocations[1].r_esdid, 1)
        self.assertEqual(mod.relocations[1].p_esdid, 1)
        self.assertTrue(mod.relocations[1].resolved)

        # Verify IDR translator stamp
        self.assertIsNotNone(mod.end_record)
        self.assertEqual(len(mod.end_record.idr_stamps), 1)
        self.assertEqual(mod.end_record.idr_stamps[0].translator_id, "566895807")

        # Verify seamless LoadImage + S/390 inventory integration via parse_load_image
        image = parse_load_image(deck, "demo.obj")
        self.assertEqual(image.format, "OMF_OBJ")
        inv = instruction_inventory(image)
        self.assertEqual(inv["function_count"], 1)
        self.assertEqual(inv["known_instruction_count"], 4)
        self.assertEqual(inv["unknown_instruction_count"], 0)

    def test_concatenated_decks_and_binder_control_cards(self):
        stream = (
            _sample_deck("MODA")
            + _sample_deck("MODB")
            + _ebcdic_card(" IDENTIFY MODB('UQ00001')")
            + _ebcdic_card(" SETSSI 01234567")
        )
        modules = parse_object_decks(stream, "multi.obj")
        self.assertEqual([m.primary_name for m in modules], ["MODA", "MODB"])
        self.assertEqual(len(modules[1].control_cards), 2)
        with self.assertRaises(FormatError):
            parse_object_deck(stream)
        with self.assertRaises(FormatError):
            parse_load_image(stream)

    def test_fail_closed_validation(self):
        with self.assertRaises(FormatError):
            parse_object_decks(b"")
        with self.assertRaises(FormatError):
            parse_object_decks(b"\x02\xc5\xe2\xc4" + b"\x00" * 10)
        # Missing END card
        truncated = _sample_deck("NOEND")[:-CARD_SIZE]
        with self.assertRaises(FormatError):
            parse_object_decks(truncated)
        # Invalid TXT byte count > 56
        bad_txt = bytearray(_txt_card(0, 1, b"\x07\xfe"))
        struct.pack_into(">H", bad_txt, 10, 60)
        with self.assertRaises(FormatError):
            parse_object_decks(bytes(bad_txt) + _end_card())
        # Unsafe deck name
        with self.assertRaises(SafetyError):
            safe_deck_filename("../evil", 0)


class SmpeParserTests(unittest.TestCase):
    def test_synthetic_smpe_with_nested_comments_and_extract(self):
        stream = b"".join([
            _ebcdic_card("++ PTF (UQ99999) /* 5655-TEST */ REWORK(2001042)."),
            _ebcdic_card("++ VER (Z038)"),
            _ebcdic_card("   FMID(H07L210) PRE(UQ11111) SUP(UQ00001,AQ00002)"),
            _ebcdic_card(" /* APAR TEXT WITH NESTED COMMENT TABLE:"),
            _ebcdic_card("    /* nested row 1. */"),
            _ebcdic_card("    1. Prose note with period."),
            _ebcdic_card(" */."),
            _ebcdic_card("++ HOLD(UQ99999) SYS FMID(H07L210) REASON(ACTION) DATE(01042)"),
            _ebcdic_card("   COMMENT(RUN REBIND)."),
            _ebcdic_card("++ MOD (DEMO1) DISTLIB(AOBJLIB)"),
            _ebcdic_card("   CSECT(DEMO1,DEMO2)."),
            _sample_deck("DEMO1"),
            _sample_deck("DEMO2"),
            _ebcdic_card("++ DATA (DBRM1) DISTLIB(ADBRM)."),
            b"\x02\x01\xc4" + b"\x00" * 77,
        ])
        self.assertTrue(is_smpe_stream(stream))
        pkg = parse_smpe(stream, "synth.ptf", parse_objects=True)
        self.assertEqual(len(pkg.sysmods), 1)
        sm = pkg.sysmods[0]
        self.assertEqual(sm.sysmod_id, "UQ99999")
        self.assertEqual(sm.fmid, "H07L210")
        self.assertEqual(sm.pre, ["UQ11111"])
        self.assertEqual(sm.sup, ["UQ00001", "AQ00002"])
        self.assertEqual(len(sm.holds), 1)
        self.assertEqual(len(sm.elements), 2)
        mod_el = pkg.find_mod("DEMO1")
        self.assertEqual(len(mod_el.object_modules), 2)
        self.assertIsNone(mod_el.parse_error)

        with tempfile.TemporaryDirectory() as td:
            out_root = extract_smpe(pkg, td)
            self.assertTrue((out_root / "smpe.json").is_file())
            self.assertTrue((out_root / "UQ99999" / "000-MOD-DEMO1.obj").is_file())
            self.assertTrue((out_root / "UQ99999" / "001-DATA-DBRM1.bin").is_file())

    def test_embedded_iebcopy_in_inmcopy_netdata_and_cli(self):
        deck = _sample_deck("XMTMOD")
        xmit_bytes = _embedded_iebcopy_xmit("XMTMOD", deck)
        nf = parse_netdata(xmit_bytes, "synth.xmt")
        ds = nf.datasets["SYNTH.OBJ.IN1"]
        self.assertTrue(ds.metadata.get("embedded_iebcopy"))
        self.assertEqual(ds.container_type, "PDS")
        self.assertIn("XMTMOD", ds.members)
        self.assertEqual(ds.members["XMTMOD"].data, deck)

        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            xmt_path = td_path / "synth.xmt"
            xmt_path.write_bytes(xmit_bytes)
            pipe_out = td_path / "pipe"
            self.assertEqual(main(["pipeline", str(xmt_path), str(pipe_out)]), 0)
            pipe_json = json.loads((pipe_out / "pipeline.json").read_text())
            self.assertEqual(pipe_json["items"][0]["kind"], "load_image")
            self.assertEqual(pipe_json["items"][0]["format"], "OMF_OBJ")

            obj_path = td_path / "demo.obj"
            obj_path.write_bytes(deck)
            insp_out = td_path / "obj.json"
            dis_out = td_path / "dis.json"
            inv_out = td_path / "inv.json"
            self.assertEqual(main(["obj-inspect", str(obj_path), "--output", str(insp_out)]), 0)
            self.assertEqual(main(["obj-disasm", str(obj_path), "--json", "--output", str(dis_out)]), 0)
            self.assertEqual(main(["obj-disasm", str(obj_path), "--inventory", "--output", str(inv_out)]), 0)
            self.assertEqual(json.loads(insp_out.read_text())["module_count"], 1)
            self.assertEqual(json.loads(dis_out.read_text())["known_count"], 4)
            self.assertEqual(json.loads(dis_out.read_text())["truncated_tail_bytes"], 0)
            self.assertEqual(json.loads(inv_out.read_text())["known_instruction_count"], 4)

            # Verify odd-length data CSECT reports truncated_tail_bytes cleanly without crashing
            odd_deck = (
                _esd_card(1, [_esd_item("ODDDATA", 0x00, 0, 0, 3)])
                + _txt_card(0, 1, b"\x07\xfe\x47")
                + _end_card(entry_rva=None, entry_esdid=None)
            )
            odd_path = td_path / "odd.obj"
            odd_path.write_bytes(odd_deck)
            odd_out = td_path / "odd_dis.json"
            self.assertEqual(main(["obj-disasm", str(odd_path), "--json", "--output", str(odd_out)]), 0)
            odd_payload = json.loads(odd_out.read_text())
            self.assertEqual(odd_payload["known_count"], 1)
            self.assertEqual(odd_payload["truncated_tail_bytes"], 1)


@unittest.skipUnless((IBM_RE / "RMDS/AQ30624.ZIP").is_file(), "IBM-RE corpus not present")
class IbmReSmpeOmfCorpusTests(unittest.TestCase):
    def test_rmds_aq30624_embedded_iebcopy_and_omf(self):
        with zipfile.ZipFile(IBM_RE / "RMDS/AQ30624.ZIP") as zf:
            jcl_nf = parse_netdata(zf.read("JCL.XMT"), "JCL.XMT")
            jcl_ds = jcl_nf.datasets["RAICER.DDNAME.IN2"]
            self.assertTrue(jcl_ds.metadata.get("embedded_iebcopy"))
            self.assertEqual(list(jcl_ds.members.keys()), ["LKED"])
            self.assertEqual(len(jcl_ds.members["LKED"].data), 5760)
            self.assertTrue(jcl_ds.members["LKED"].data[:9].decode("cp037").startswith("//RAICER7"))

            obj_nf = parse_netdata(zf.read("OBJ.XMT"), "OBJ.XMT")
            obj_ds = obj_nf.datasets["RAICER.DDNAME.IN1"]
            self.assertTrue(obj_ds.metadata.get("embedded_iebcopy"))
            self.assertEqual(list(obj_ds.members.keys()), ["DBNSRWRE", "DBNVTCL2", "DBNVTDIS"])

            expected = {
                "DBNSRWRE": (824, 1, 0, 0),
                "DBNVTCL2": (2592, 2, 11, 55),
                "DBNVTDIS": (5104, 10, 40, 75),
            }
            for name, (text_len, sym_cnt, rld_cnt, known_cnt) in expected.items():
                img = parse_load_image(obj_ds.members[name].data, f"OBJ.XMT({name})")
                self.assertEqual(img.format, "OMF_OBJ")
                self.assertEqual(len(img.text), text_len)
                self.assertEqual(len(img.symbols), sym_cnt)
                self.assertEqual(len(img.metadata["relocations"]), rld_cnt)
                inv = instruction_inventory(img)
                self.assertEqual(inv["known_instruction_count"], known_cnt)
                self.assertEqual(inv["unknown_instruction_count"], 0)

    def test_z390_ptf_uq33628_and_rmds_bq13731(self):
        uq = read_smpe(IBM_RE / "z390-PTFs/uq33628")
        uq_d = uq.to_dict(include_objects=False)
        self.assertEqual(uq_d["parse_error_count"], 0)
        self.assertEqual(uq_d["mod_count"], 15)
        self.assertEqual(uq_d["object_module_count"], 15)
        iod = uq.find_mod("IODBERF").object_modules[0]
        self.assertEqual(len(iod.text), 0x43A4)
        self.assertEqual(iod.end_record.idr_stamps[0].translator_id, "566895807")

        bq = read_smpe(IBM_RE / "RMDS/bq13731.ptf")
        bq_d = bq.to_dict(include_objects=False)
        self.assertEqual(bq_d["parse_error_count"], 0)
        self.assertEqual(bq.sysmods[0].kind, "APAR")
        self.assertEqual(bq.sysmods[0].sysmod_id, "BQ13731")
        self.assertEqual(bq_d["object_module_count"], 100)

    def test_nfs_os2_composite_ptfs_and_nested_ver_comments(self):
        uw = read_smpe(IBM_RE / "NFS-OS2/R1SE/UW57254.EXE")
        uw_d = uw.to_dict(include_objects=False)
        self.assertEqual(uw_d["parse_error_count"], 0)
        self.assertEqual(uw_d["mod_count"], 3)
        self.assertEqual(uw_d["object_module_count"], 189)
        self.assertEqual(len(uw.find_mod("GFSCMAIX").object_modules), 63)
        self.assertEqual(len(uw.find_mod("GFSCRPCX").object_modules), 106)
        self.assertEqual(len(uw.find_mod("GFSCRPCY").object_modules), 20)

        ua = read_smpe(IBM_RE / "NFS-OS2/R1TS/UA00377.1TS")
        ua_d = ua.to_dict(include_objects=False)
        self.assertEqual(ua_d["parse_error_count"], 0)
        self.assertEqual(ua_d["object_module_count"], 3882)


if __name__ == "__main__":
    unittest.main()
