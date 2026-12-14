"""Tests for ablation.analyzers.xilinx_bitfile (including ZynqMP & from_raw)."""

from __future__ import annotations

import struct
from pathlib import Path

import pytest

import ablation.analyzers.xilinx_bitfile as xb_mod
from ablation.analyzers.xilinx_bitfile import (
    BitfileError,
    XILINX_IDCODES,
    XilinxBitfile,
    _BITREV_TABLE,
    _PREAMBLE,
    _swap32_words,
)
from ablation.analyzers.xilinx_frame_decoder import XilinxFrameDecoder


CERN_BIT0 = Path(
    "/media/cowboy/research/CERN/Boutique/07-analysis-and-findings/analysis/"
    "emp-boot/extracted/01-emp_firmware_TE0807_wrapper.bit.0.bin"
)
CERN_BIT_BIN = Path(
    "/media/cowboy/research/CERN/Boutique/07-analysis-and-findings/analysis/"
    "emp-rootfs/extracted/usr/lib/firmware/emp_firmware_TE0807_wrapper.bit.bin"
)


def _t1_write(reg: int, words: list[int]) -> bytes:
    hdr = (0b001 << 29) | (0b10 << 27) | ((reg & 0x1F) << 13) | (len(words) & 0x7FF)
    return struct.pack(">I", hdr) + b"".join(struct.pack(">I", w) for w in words)


def _build_raw_stream(
    idcode: int = 0x04A47093,
    far: int = 0x00000000,
    frame_words: tuple[int, ...] = (0x11223344, 0x55667788),
    prefix: bytes = b"\xff" * 16,
) -> bytes:
    sync = b"\xaa\x99\x55\x66"
    nop = struct.pack(">I", 0x20000000)
    body = (
        prefix
        + sync
        + nop
        + nop
        + _t1_write(0x0C, [idcode])        # IDCODE
        + _t1_write(0x01, [far])           # FAR
        + _t1_write(0x04, [0x00000001])    # CMD = WCFG
        + _t1_write(0x02, list(frame_words))  # FDRI
        + _t1_write(0x04, [0x0000000D])    # CMD = DESYNC
    )
    return body


def _wrap_bit_header(
    bitstream: bytes,
    design: str = "test_top;UserID=0XFFFFFFFF",
    part: str = "xczu4eg-fbvb900-1-e",
) -> bytes:
    def field(tag: str, val: str) -> bytes:
        raw = val.encode("ascii") + b"\x00"
        return tag.encode("ascii") + struct.pack(">H", len(raw)) + raw

    return (
        _PREAMBLE
        + field("a", design)
        + field("b", part)
        + field("c", "2026/12/14")
        + field("d", "10:00:00")
        + b"e"
        + struct.pack(">I", len(bitstream))
        + bitstream
    )


class TestIdcodeLookup:
    def test_zynqmp_idcodes_present(self):
        expected = {
            0x04A47093: "XCZU4CG/XCZU4EG/XCZU4EV",
            0x04711093: "XCZU2CG/XCZU2EG (ES1)",
            0x14711093: "XCZU2CG/XCZU2EG",
            0x04710093: "XCZU3CG/XCZU3EG (ES1)",
            0x14710093: "XCZU3CG/XCZU3EG",
            0x04721093: "XCZU4CG/XCZU4EG/XCZU4EV (PS)",
            0x04720093: "XCZU5CG/XCZU5EG/XCZU5EV (PS)",
            0x14730093: "XCZU7CG/XCZU7EG/XCZU7EV (PS)",
            0x24738093: "XCZU9CG/XCZU9EG (PS)",
        }
        for code, name in expected.items():
            assert XILINX_IDCODES[code] == name

    def test_revision_nibble_fallback(self):
        # Change silicon revision nibble [31:28] from 0 to 5
        stream = _build_raw_stream(idcode=0x54A47093)
        bf = XilinxBitfile.from_raw(stream, name="rev5.bin")
        assert bf.idcode_candidate() == 0x54A47093
        assert bf.device_name() == "XCZU4CG/XCZU4EG/XCZU4EV"
        assert "XCZU4CG/XCZU4EG/XCZU4EV" in bf.summary()


class TestStandardBitParsing:
    def test_from_path_and_from_raw_bit(self, tmp_path: Path):
        raw_stream = _build_raw_stream(idcode=0x03651093)
        bit_bytes = _wrap_bit_header(raw_stream, part="xc7k325tffg900-2")
        p = tmp_path / "design.bit"
        p.write_bytes(bit_bytes)

        bf1 = XilinxBitfile.from_path(str(p))
        bf2 = XilinxBitfile.from_raw(p)
        assert bf1.part_name() == "xc7k325tffg900-2"
        assert bf1.device_name() == "XC7K325T"
        assert bf2.bitstream_bytes() == raw_stream
        assert bf2._raw_format == "bit"
        assert bf2.idcode_candidate() == 0x03651093

        dec = XilinxFrameDecoder.from_bitfile(bf2)
        assert dec.idcode() == 0x03651093

    def test_bad_preamble_raises(self, tmp_path: Path):
        p = tmp_path / "bad.bit"
        p.write_bytes(b"\x00" * 32)
        with pytest.raises(BitfileError, match="bad preamble"):
            XilinxBitfile.from_path(str(p))


class TestFromRawOrientations:
    def test_native_bytes_and_bytearray(self):
        stream = _build_raw_stream()
        bf = XilinxBitfile.from_raw(bytearray(stream), name="native.bin")
        assert bf._raw_format == "native"
        assert bf._bootgen_wrapped is False
        assert bf.bitstream_bytes() == stream
        assert bf.idcode_candidate() == 0x04A47093
        assert not bf.is_compressed()
        dec = XilinxFrameDecoder.from_bitfile(bf)
        assert dec.idcode() == 0x04A47093
        assert dec.frame_data() == [struct.pack(">2I", 0x11223344, 0x55667788)]

    def test_word_swapped_with_trailing_bytes(self):
        for tail in (b"", b"\xab", b"\xab\xcd", b"\xab\xcd\xef"):
            native = _build_raw_stream() + tail
            swapped = _swap32_words(native)
            bf = XilinxBitfile.from_raw(swapped, name="swapped.bit.bin")
            assert bf._raw_format == "word-swapped"
            assert bf.bitstream_bytes() == native
            assert bf.idcode_candidate() == 0x04A47093
            dec = XilinxFrameDecoder.from_bitfile(bf)
            assert dec.idcode() == 0x04A47093

    def test_bit_reversed(self):
        native = _build_raw_stream()
        bitrev = native.translate(_BITREV_TABLE)
        bf = XilinxBitfile.from_raw(bitrev, name="bitrev.bin")
        assert bf._raw_format == "bit-reversed"
        assert bf.bitstream_bytes() == native
        assert bf.idcode_candidate() == 0x04A47093
        dec = XilinxFrameDecoder.from_bitfile(bf)
        assert dec.idcode() == 0x04A47093

    def test_bit_reversed_and_word_swapped_with_trailing_bytes(self):
        native = _build_raw_stream() + b"\x12\x34"
        transformed = _swap32_words(native.translate(_BITREV_TABLE))
        bf = XilinxBitfile.from_raw(transformed, name="both.bin")
        assert bf._raw_format == "bit-reversed+word-swapped"
        assert bf.bitstream_bytes() == native
        assert bf.idcode_candidate() == 0x04A47093

    def test_bootgen_header_skipped_and_frame_decoder_works(self, tmp_path: Path):
        native_pl = _build_raw_stream(prefix=b"")
        # Construct Bootgen-style header (0x2800 bytes) with 0xAA995566 + 'XLNX' at 0x20
        bootgen_hdr = bytearray(0x2850)
        bootgen_hdr[0x00:0x20] = b"\x14\x00\x00\x00" * 8
        bootgen_hdr[0x20:0x28] = b"\xaa\x99\x55\x66XLNX"
        full_be = bytes(bootgen_hdr) + native_pl
        on_disk = _swap32_words(full_be)

        p = tmp_path / "wrapped.bit.bin"
        p.write_bytes(on_disk)

        bf = XilinxBitfile.from_raw(p)
        assert bf._raw_format == "word-swapped"
        assert bf._bootgen_wrapped is True
        assert bf._config_sync_offset == 0x2850
        assert bf.sync_word_offset() == 0
        assert bf.idcode_candidate() == 0x04A47093
        assert bf.device_name() == "XCZU4CG/XCZU4EG/XCZU4EV"

        dec = XilinxFrameDecoder.from_bitfile(bf)
        assert dec.idcode() == 0x04A47093
        assert len(dec.packets()) >= 5

    def test_rejects_missing_or_xlnx_only_sync(self):
        with pytest.raises(BitfileError, match="sync word"):
            XilinxBitfile.from_raw(b"\x00" * 64)
        xlnx_only = bytearray(64)
        xlnx_only[0x20:0x28] = b"\xaa\x99\x55\x66XLNX"
        with pytest.raises(BitfileError, match="sync word"):
            XilinxBitfile.from_raw(_swap32_words(bytes(xlnx_only)))


class TestDiffPayload:
    def test_identical_across_orientations_and_bootgen(self):
        pl = _build_raw_stream(frame_words=(0xAAAAAAAA, 0xBBBBBBBB, 0xCCCCCCCC))
        bf_native = XilinxBitfile.from_raw(pl, name="native.bin")
        bf_swapped = XilinxBitfile.from_raw(_swap32_words(pl), name="swap.bin")

        hdr = bytearray(0x80)
        hdr[0x20:0x28] = b"\xaa\x99\x55\x66XLNX"
        bf_bootgen = XilinxBitfile.from_raw(
            _swap32_words(bytes(hdr) + pl[16:]), name="bootgen.bin"
        )

        d1 = bf_native.diff_payload(bf_swapped)
        assert d1["identical"] is True
        assert d1["differing_bytes"] == 0
        assert d1["differing_words"] == 0
        assert d1["first_diff_offset"] is None
        assert d1["same_idcode"] is True
        assert d1["diff_regions"] == []

        d2 = bf_native.diff_payload(bf_bootgen)
        assert d2["identical"] is True
        assert d2["self_sha256"] == d2["other_sha256"]

    def test_differing_payloads_and_pure_python_fallback(self, monkeypatch):
        s1 = _build_raw_stream(frame_words=(0x11111111, 0x22222222, 0x33333333))
        s2 = _build_raw_stream(frame_words=(0x11111111, 0x22FF2222, 0x33333344))
        bf1 = XilinxBitfile.from_raw(s1)
        bf2 = XilinxBitfile.from_raw(s2)

        d_np = bf1.diff_payload(bf2, max_regions=1)
        assert d_np["identical"] is False
        assert d_np["differing_bytes"] == 2
        assert d_np["differing_words"] == 2
        assert d_np["same_idcode"] is True
        assert len(d_np["diff_regions"]) == 1

        monkeypatch.setattr(xb_mod, "_NUMPY_OK", False)
        d_py = bf1.diff_payload(bf2, max_regions=8)
        assert d_py["identical"] is False
        assert d_py["differing_bytes"] == 2
        assert d_py["differing_words"] == 2
        assert d_py["first_diff_offset"] == d_np["first_diff_offset"]
        assert len(d_py["diff_regions"]) == 2

    def test_different_lengths_reported(self):
        s1 = _build_raw_stream(prefix=b"")
        s2 = s1 + b"\x00\x01\x02"
        d = XilinxBitfile.from_raw(s1).diff_payload(XilinxBitfile.from_raw(s2))
        assert d["identical"] is False
        assert d["self_len"] == len(s1)
        assert d["other_len"] == len(s2)
        assert d["common_len"] == len(s1)
        assert d["differing_bytes"] == 3
        assert d["first_diff_offset"] == len(s1)


@pytest.mark.skipif(
    not (CERN_BIT0.is_file() and CERN_BIT_BIN.is_file()),
    reason="CERN EMP TE0807 bitstreams not present",
)
def test_cern_emp_te0807_bitstreams():
    bf0 = XilinxBitfile.from_raw(CERN_BIT0)
    bf1 = XilinxBitfile.from_raw(CERN_BIT_BIN)

    assert bf0._raw_format == "word-swapped"
    assert bf0._bootgen_wrapped is False
    assert bf0._config_sync_offset == 0x50
    assert bf0.idcode_candidate() == 0x04A47093
    assert bf0.device_name() == "XCZU4CG/XCZU4EG/XCZU4EV"

    assert bf1._raw_format == "word-swapped"
    assert bf1._bootgen_wrapped is True
    assert bf1._config_sync_offset == 0x2850
    assert bf1.idcode_candidate() == 0x04A47093
    assert bf1.device_name() == "XCZU4CG/XCZU4EG/XCZU4EV"

    dec0 = XilinxFrameDecoder.from_bitfile(bf0)
    dec1 = XilinxFrameDecoder.from_bitfile(bf1)
    assert dec0.idcode() == 0x04A47093
    assert dec1.idcode() == 0x04A47093
    assert len(dec0.packets()) > 10
    assert len(dec1.packets()) > 10

    diff = bf0.diff_payload(bf1)
    assert diff["self_len"] == 7797612
    assert diff["other_len"] == 7797612
    assert diff["common_len"] == 7797612
    assert diff["identical"] is False
    assert diff["differing_bytes"] == 2090907
    assert diff["same_idcode"] is True
    assert len(diff["diff_regions"]) == 32
