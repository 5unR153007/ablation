"""
xilinx_bitfile.py - Xilinx .bit, .bit.bin, and .mcs bitfile parser for FPGA firmware RE.

Supports Spartan-3 (XC3S50AN), Spartan-6 (XC6SLX45), 7-series (Kintex-7),
UltraScale+ (xcku115), Zynq UltraScale+ (ZynqMP XCZU*), and Versal PDI via
extension. Parses both standard .bit headers (13-byte preamble followed by
lettered fields a-e) and raw/Bootgen-wrapped/word-swapped/bit-reversed
bitstreams via XilinxBitfile.from_raw().

IDCODEs recognised:

    0x01C22093  XC3S50AN                (ABC130 driver PCB)
    0x04001093  XC6SLX45                (Atlys board)
    0x03651093  XC7K325T                (Genesys2 ITSDAQ)
    0x0363C093  XC7K160T                (generic 7-series)
    0x38425093  XCKU115                 (FELIX FLX712)
    0x14B37093  XC2VP30                 (Virtex-2 Pro legacy)
    0x04A47093  XCZU4CG/XCZU4EG/XCZU4EV (CERN EMP TE0807)

Compressed bitfiles (COMPRESS=TRUE in field a): Config packets are
bitswapped and scrambled - do not attempt packet decoding. Use part_name()
to identify the device from field b.

Usage:
    bf = XilinxBitfile.from_path('/path/to/design.bit')
    bf_raw = XilinxBitfile.from_raw('/path/to/design.bit.bin')
    print(bf.summary())
    print(bf.design_name())      # e.g. "felix_top;UserID=0XFFFFFFFF"
    print(bf.part_name())        # e.g. "xcku115-flvf1924-2-e"
    print(bf.build_datetime())   # e.g. "2025/10/01 09:28:26"
    for s in bf.extract_strings(min_len=8):
        print(s)
"""

from __future__ import annotations

import hashlib
import re
import struct
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

try:
    import numpy as np
    _NUMPY_OK = True
except ImportError:
    _NUMPY_OK = False

# -- Constants ----------------------------------------------------------------

# First 13 bytes of every Xilinx .bit file
_PREAMBLE = bytes([0x00, 0x09, 0x0F, 0xF0, 0x0F, 0xF0, 0x0F, 0xF0, 0x0F, 0xF0, 0x00, 0x00, 0x01])

# Synchronisation word in uncompressed 7-series / UltraScale(+) bitstreams
_SYNC_WORD = bytes.fromhex("aa995566")

# Bootgen width-detection magic following 0xAA995566 in Zynq/ZynqMP boot headers
_BOOTGEN_XLNX = b"XLNX"

# Type1 Write to IDCODE register (0x0C) with word count 1 - 7-series / UltraScale
_IDCODE_PKT_HDR = 0x30018001

# 256-entry per-byte bit-reversal lookup table (SelectMAP/serial D0<->D7 swap)
_BITREV_TABLE = bytes(int(f"{b:08b}"[::-1], 2) for b in range(256))

# Known Xilinx IDCODEs (lower 28 bits are device ID; bit 0 = 1 always)
XILINX_IDCODES: Dict[int, str] = {
    0x01C22093: "XC3S50AN",
    0x04001093: "XC6SLX45",
    0x03651093: "XC7K325T",
    0x0363C093: "XC7K160T",
    0x03622093: "XC7K70T",
    0x38425093: "XCKU115",
    0x14B37093: "XC2VP30",
    0x04251093: "XC6SLX150T",
    0x3623093:  "XC7A35T",
    0x3631093:  "XC7A100T",
    # Zynq UltraScale+ (ZynqMP) PL & PS IDCODEs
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


# -- Parse errors -------------------------------------------------------------

class BitfileError(ValueError):
    """Raised when the file does not conform to the Xilinx .bit format."""


# -- Helpers ------------------------------------------------------------------

def _lookup_idcode(idcode: int) -> Optional[str]:
    """Return device name for *idcode*, checking exact match then lower 28 bits."""
    if not idcode:
        return None
    exact = XILINX_IDCODES.get(idcode)
    if exact is not None:
        return exact
    low28 = idcode & 0x0FFFFFFF
    for known_id, dev_name in XILINX_IDCODES.items():
        if (known_id & 0x0FFFFFFF) == low28:
            return dev_name
    return None


def _swap32_words(data: bytes) -> bytes:
    """Reverse byte order of every complete 32-bit word, preserving trailing <4 bytes."""
    n4 = (len(data) // 4) * 4
    if n4 == 0:
        return data
    out = bytearray(data)
    out[0:n4:4], out[1:n4:4], out[2:n4:4], out[3:n4:4] = (
        data[3:n4:4],
        data[2:n4:4],
        data[1:n4:4],
        data[0:n4:4],
    )
    return bytes(out)


def _find_config_sync(bs: bytes) -> int:
    """Find first 0xAA995566 sync word that is not a Bootgen 'XLNX' width header."""
    pos = 0
    while True:
        sw = bs.find(_SYNC_WORD, pos)
        if sw < 0:
            return -1
        if bs[sw + 4 : sw + 8] == _BOOTGEN_XLNX:
            pos = sw + 4
            continue
        return sw


def _score_sync_candidate(buf: bytes, sw: int) -> Tuple[int, int]:
    """
    Score a candidate sync word offset *sw* in big-endian buffer *buf*.

    Returns (score, idcode):
      4 - valid IDCODE packet whose IDCODE matches XILINX_IDCODES
      3 - valid IDCODE packet with non-zero odd IDCODE
      2 - valid Type1 config packets immediately following sync word
      1 - bare sync word only
    """
    end = min(len(buf), sw + 4096)
    for i in range(sw + 4, end - 7, 4):
        w = struct.unpack_from(">I", buf, i)[0]
        if w == _IDCODE_PKT_HDR:
            cand = struct.unpack_from(">I", buf, i + 4)[0]
            if cand != 0 and cand != 0xFFFFFFFF and (cand & 1) == 1:
                if _lookup_idcode(cand) is not None:
                    return 4, cand
                return 3, cand

    valid_pkts = 0
    limit = min(len(buf) - 3, sw + 4 + 32)
    for i in range(sw + 4, limit, 4):
        w = struct.unpack_from(">I", buf, i)[0]
        pt = (w >> 29) & 0x7
        op = (w >> 27) & 0x3
        if pt == 0b001 and op in (0, 1, 2):
            valid_pkts += 1
    if valid_pkts >= 2:
        return 2, 0
    return 1, 0


# -- Internal parse result ----------------------------------------------------

@dataclass
class _BitfileHeader:
    design_name: str       # field a (null-stripped)
    part_name: str         # field b
    build_date: str        # field c
    build_time: str        # field d
    bitstream_offset: int  # byte offset of bitstream data within the file
    bitstream_len: int     # byte count of bitstream data


# -- Main class ---------------------------------------------------------------

class XilinxBitfile:
    """
    Parser for Xilinx FPGA .bit and raw/.bit.bin bitfiles.

    File-based parser - no BinaryContext required. For .bit files via
    from_path(), the heavy bitstream bytes are never loaded into memory unless
    extract_strings() or bitstream_bytes() is explicitly called.
    """

    def __init__(self, path: str, header: _BitfileHeader) -> None:
        self._path = path
        self._hdr = header
        self._bs_cache: Optional[bytes] = None
        self._raw_format: str = "bit"
        self._bootgen_wrapped: bool = False
        self._config_sync_offset: int = -1

    # -- Constructors ---------------------------------------------------------

    @classmethod
    def from_path(cls, path: str) -> "XilinxBitfile":
        """Parse a .bit file at *path* and return an XilinxBitfile instance."""
        data = Path(path).read_bytes()
        hdr = _parse_header(data, path)
        return cls(path, hdr)

    @classmethod
    def from_raw(
        cls,
        source: str | Path | bytes | bytearray,
        *,
        name: Optional[str] = None,
    ) -> "XilinxBitfile":
        """
        Parse a standard .bit or raw FPGA bitstream (headerless, bit-reversed,
        32-bit word-swapped, or Bootgen-wrapped .bit.bin / BOOT.BIN PL partition).

        Normalizes the bitstream to big-endian 32-bit configuration word order
        and populates _bs_cache so XilinxFrameDecoder.from_bitfile() works
        directly without reading from disk.
        """
        if isinstance(source, (str, Path)):
            path_str = str(source)
            data = Path(source).read_bytes()
        elif isinstance(source, (bytes, bytearray)):
            data = bytes(source)
            path_str = name if name is not None else "<bytes>"
        else:
            raise BitfileError(
                f"from_raw expects str, Path, bytes, or bytearray; got {type(source).__name__}"
            )

        if len(data) < 4:
            raise BitfileError(f"{path_str}: raw bitstream too short ({len(data)} bytes)")

        if len(data) >= 14 and data[:13] == _PREAMBLE:
            hdr = _parse_header(data, path_str)
            bf = cls(path_str, hdr)
            o = hdr.bitstream_offset
            n = hdr.bitstream_len
            bf._bs_cache = data[o : o + n]
            bf._raw_format = "bit"
            bf._bootgen_wrapped = False
            bf._config_sync_offset = _find_config_sync(bf._bs_cache)
            return bf

        bitrev_data = data.translate(_BITREV_TABLE)
        candidates: List[Tuple[str, bytes]] = [
            ("native", data),
            ("word-swapped", _swap32_words(data)),
            ("bit-reversed", bitrev_data),
            ("bit-reversed+word-swapped", _swap32_words(bitrev_data)),
        ]

        best: Optional[Tuple[int, int, int, str, bytes, int, bool, int]] = None
        for orient_idx, (fmt, buf) in enumerate(candidates):
            pos = 0
            xlnx_seen = False
            while True:
                sw = buf.find(_SYNC_WORD, pos)
                if sw < 0:
                    break
                if buf[sw + 4 : sw + 8] == _BOOTGEN_XLNX:
                    xlnx_seen = True
                    pos = sw + 4
                    continue
                score, idcode = _score_sync_candidate(buf, sw)
                cand_key = (score, -orient_idx, -sw)
                if best is None or cand_key > best[:3]:
                    best = (score, -orient_idx, -sw, fmt, buf, sw, xlnx_seen, idcode)
                pos = sw + 4

        if best is None:
            raise BitfileError(
                f"{path_str}: Xilinx sync word 0xAA995566 not found in any orientation"
            )

        _, _, _, best_fmt, best_buf, sync_off, xlnx_seen, idcode = best
        first_any_sync = best_buf.find(_SYNC_WORD)
        if xlnx_seen or (0 <= first_any_sync < sync_off):
            bs_norm = best_buf[sync_off:]
        else:
            bs_norm = best_buf

        dev_name = _lookup_idcode(idcode) if idcode else None
        if dev_name:
            part_str = dev_name.split("/")[0].split()[0].lower()
        elif idcode:
            part_str = f"0x{idcode:08x}"
        else:
            part_str = "raw"

        label = Path(path_str).name if path_str not in ("<bytes>", "") else "raw"
        hdr = _BitfileHeader(
            design_name=f"{label};raw_format={best_fmt}",
            part_name=part_str,
            build_date="",
            build_time="",
            bitstream_offset=0,
            bitstream_len=len(bs_norm),
        )
        bf = cls(path_str, hdr)
        bf._bs_cache = bs_norm
        bf._raw_format = best_fmt
        bf._bootgen_wrapped = xlnx_seen
        bf._config_sync_offset = sync_off
        return bf

    # -- Public API -----------------------------------------------------------

    def summary(self) -> str:
        lines = [
            f"XilinxBitfile: {Path(self._path).name}",
            f"  design   : {self._hdr.design_name}",
            f"  part     : {self._hdr.part_name}",
            f"  built    : {self._hdr.build_date}  {self._hdr.build_time}",
            f"  bitstream: {self._hdr.bitstream_len:,} bytes "
            f"(file offset {self._hdr.bitstream_offset})",
        ]
        if self._raw_format != "bit":
            lines.append(
                f"  raw_fmt  : {self._raw_format}  "
                f"(sync_offset=0x{max(0, self._config_sync_offset):x}, "
                f"bootgen_wrapped={self._bootgen_wrapped})"
            )
        idcode = self.idcode_candidate()
        if idcode:
            device = _lookup_idcode(idcode) or "unknown"
            lines.append(f"  IDCODE   : 0x{idcode:08X}  ({device})")
        compressed = "COMPRESS=TRUE" in self._hdr.design_name.upper()
        if compressed:
            lines.append("  [compressed - bitstream not decoded]")
        return "\n".join(lines)

    def design_name(self) -> str:
        return self._hdr.design_name

    def part_name(self) -> str:
        return self._hdr.part_name

    def build_date(self) -> str:
        return self._hdr.build_date

    def build_time(self) -> str:
        return self._hdr.build_time

    def build_datetime(self) -> str:
        return f"{self._hdr.build_date} {self._hdr.build_time}"

    def bitstream_bytes(self) -> bytes:
        """Return the raw bitstream bytes (loads full file; may be large)."""
        if self._bs_cache is None:
            data = Path(self._path).read_bytes()
            o = self._hdr.bitstream_offset
            n = self._hdr.bitstream_len
            self._bs_cache = data[o : o + n]
        return self._bs_cache

    def is_compressed(self) -> bool:
        """Return True if the design was bitstreamed with COMPRESS=TRUE."""
        return "COMPRESS=TRUE" in self._hdr.design_name.upper()

    def extract_strings(self, min_len: int = 6) -> List[str]:
        """Return printable ASCII strings of at least *min_len* characters
        found in the bitstream. Useful only for uncompressed bitstreams."""
        bs = self.bitstream_bytes()
        pattern = re.compile(rb"[ -~]{" + str(min_len).encode() + rb",}")
        return [m.group(0).decode("ascii") for m in pattern.finditer(bs)]

    def sync_word_offset(self) -> int:
        """Return the byte offset of 0xAA995566 within the bitstream,
        or -1 if not found. Skips Bootgen 'XLNX' width headers."""
        bs = self.bitstream_bytes()
        return _find_config_sync(bs)

    def idcode_candidate(self) -> int:
        """
        Return the IDCODE value written by the Type1 Write packet in the
        bitstream, or 0 if not found (compressed bitfiles, PDI format, etc.).

        Scans up to 4096 bytes after the sync word to find packet header
        0x30018001, then reads the following 4-byte word as the IDCODE.
        """
        if self.is_compressed():
            return 0
        bs = self.bitstream_bytes()
        sw = _find_config_sync(bs)
        if sw < 0:
            return 0
        post = bs[sw : sw + 4096]
        for i in range(0, len(post) - 7, 4):
            w = struct.unpack_from(">I", post, i)[0]
            if w == _IDCODE_PKT_HDR:
                return struct.unpack_from(">I", post, i + 4)[0]
        return 0

    def device_name(self) -> str:
        """Return the device name from the IDCODE lookup (exact or lower-28-bit
        fallback), or from the part name field b if no IDCODE is found."""
        idcode = self.idcode_candidate()
        if idcode:
            name = _lookup_idcode(idcode)
            return name if name is not None else f"0x{idcode:08X}"
        # Derive from part name: "xcku115-flvf1924-2-e" -> "xcku115"
        return self._hdr.part_name.split("-")[0].lower()

    def diff_payload(
        self,
        other: "XilinxBitfile",
        *,
        max_regions: int = 32,
    ) -> Dict[str, Any]:
        """
        Compare normalized bitstream payloads starting from each image's
        0xAA995566 configuration sync word.
        """
        bs_a = self.bitstream_bytes()
        bs_b = other.bitstream_bytes()
        sw_a = self.sync_word_offset()
        sw_b = other.sync_word_offset()
        pay_a = bs_a[sw_a:] if sw_a >= 0 else bs_a
        pay_b = bs_b[sw_b:] if sw_b >= 0 else bs_b

        self_len = len(pay_a)
        other_len = len(pay_b)
        common_len = min(self_len, other_len)
        self_sha256 = hashlib.sha256(pay_a).hexdigest()
        other_sha256 = hashlib.sha256(pay_b).hexdigest()
        self_idcode = self.idcode_candidate()
        other_idcode = other.idcode_candidate()
        same_idcode = bool(self_idcode and self_idcode == other_idcode)

        if pay_a == pay_b:
            return {
                "self_len": self_len,
                "other_len": other_len,
                "common_len": common_len,
                "self_sha256": self_sha256,
                "other_sha256": other_sha256,
                "identical": True,
                "differing_bytes": 0,
                "differing_words": 0,
                "first_diff_offset": None,
                "self_idcode": self_idcode,
                "other_idcode": other_idcode,
                "same_idcode": same_idcode,
                "diff_regions": [],
            }

        regions: List[Tuple[int, int]] = []
        first_diff: Optional[int] = None
        differing_bytes = abs(self_len - other_len)
        differing_words = 0

        if common_len > 0:
            if _NUMPY_OK:
                va = np.frombuffer(pay_a, dtype=np.uint8, count=common_len)
                vb = np.frombuffer(pay_b, dtype=np.uint8, count=common_len)
                neq = va != vb
                diff_common = int(np.count_nonzero(neq))
                differing_bytes += diff_common
                if diff_common > 0:
                    first_diff = int(np.argmax(neq))
                    if max_regions > 0:
                        padded = np.empty(common_len + 2, dtype=bool)
                        padded[0] = False
                        padded[-1] = False
                        padded[1:-1] = neq
                        edges = np.flatnonzero(padded[1:] != padded[:-1])
                        for k in range(0, min(len(edges), max_regions * 2), 2):
                            regions.append((int(edges[k]), int(edges[k + 1])))
                n_words = common_len // 4
                if n_words > 0:
                    wa = np.frombuffer(pay_a, dtype=np.uint32, count=n_words)
                    wb = np.frombuffer(pay_b, dtype=np.uint32, count=n_words)
                    differing_words = int(np.count_nonzero(wa != wb))
            else:
                in_region = False
                reg_start = 0
                for idx in range(common_len):
                    if pay_a[idx] != pay_b[idx]:
                        differing_bytes += 1
                        if first_diff is None:
                            first_diff = idx
                        if not in_region:
                            in_region = True
                            reg_start = idx
                    elif in_region:
                        in_region = False
                        if len(regions) < max_regions:
                            regions.append((reg_start, idx))
                if in_region and len(regions) < max_regions:
                    regions.append((reg_start, common_len))
                for woff in range(0, (common_len // 4) * 4, 4):
                    if pay_a[woff : woff + 4] != pay_b[woff : woff + 4]:
                        differing_words += 1

        if first_diff is None and self_len != other_len:
            first_diff = common_len
        if self_len != other_len and len(regions) < max_regions:
            tail_start = common_len
            tail_end = max(self_len, other_len)
            if regions and regions[-1][1] == tail_start:
                regions[-1] = (regions[-1][0], tail_end)
            else:
                regions.append((tail_start, tail_end))

        return {
            "self_len": self_len,
            "other_len": other_len,
            "common_len": common_len,
            "self_sha256": self_sha256,
            "other_sha256": other_sha256,
            "identical": False,
            "differing_bytes": differing_bytes,
            "differing_words": differing_words,
            "first_diff_offset": first_diff,
            "self_idcode": self_idcode,
            "other_idcode": other_idcode,
            "same_idcode": same_idcode,
            "diff_regions": regions,
        }


# -- Internal parser ----------------------------------------------------------

def _parse_header(data: bytes, path: str) -> _BitfileHeader:
    """Parse the .bit header out of *data*. Raises BitfileError on malformed input."""
    if len(data) < 14:
        raise BitfileError(f"{path}: file too short ({len(data)} bytes)")

    if data[:13] != _PREAMBLE:
        raise BitfileError(
            f"{path}: bad preamble {data[:13].hex()!r}; expected {_PREAMBLE.hex()!r}"
        )

    i = 13
    fields: Dict[str, str] = {}

    for fid in "abcde":
        if i >= len(data):
            raise BitfileError(f"{path}: truncated at field {fid!r}")

        tag = data[i]
        if tag != ord(fid):
            raise BitfileError(
                f"{path}: expected field tag {fid!r} (0x{ord(fid):02x}) "
                f"at offset {i}, got 0x{tag:02x}"
            )
        i += 1

        if fid == "e":
            # 32-bit big-endian length prefix
            if i + 4 > len(data):
                raise BitfileError(f"{path}: truncated field-e length at offset {i}")
            blen = struct.unpack_from(">I", data, i)[0]
            i += 4
            # Don't validate that blen bytes follow - file may be truncated
            return _BitfileHeader(
                design_name=fields.get("a", ""),
                part_name=fields.get("b", ""),
                build_date=fields.get("c", ""),
                build_time=fields.get("d", ""),
                bitstream_offset=i,
                bitstream_len=blen,
            )
        else:
            # 16-bit big-endian length prefix
            if i + 2 > len(data):
                raise BitfileError(f"{path}: truncated field-{fid!r} length at offset {i}")
            slen = struct.unpack_from(">H", data, i)[0]
            i += 2
            if i + slen > len(data):
                raise BitfileError(
                    f"{path}: field {fid!r} claims {slen} bytes but only "
                    f"{len(data) - i} remain"
                )
            raw = data[i : i + slen]
            fields[fid] = raw.rstrip(b"\x00").decode("ascii", errors="replace")
            i += slen

    # Should never reach here: the 'e' branch always returns
    raise BitfileError(f"{path}: missing field e")


# -- Batch helper -------------------------------------------------------------

def scan_directory(directory: str, pattern: str = "*.bit") -> List[XilinxBitfile]:
    """Parse all .bit files matching *pattern* under *directory*.
    Silently skips files that fail to parse."""
    results: List[XilinxBitfile] = []
    for p in sorted(Path(directory).rglob(pattern)):
        try:
            results.append(XilinxBitfile.from_path(str(p)))
        except (BitfileError, OSError):
            pass
    return results


# -- CLI ----------------------------------------------------------------------

def _main() -> None:
    import sys
    if len(sys.argv) < 2:
        print("Usage: xilinx_bitfile.py <file.bit> [file.bit ...]")
        sys.exit(1)
    for arg in sys.argv[1:]:
        try:
            bf = XilinxBitfile.from_raw(arg)
            print(bf.summary())
        except BitfileError as exc:
            print(f"ERROR: {exc}")
        print()


if __name__ == "__main__":
    _main()
