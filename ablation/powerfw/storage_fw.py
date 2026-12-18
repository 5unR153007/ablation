"""Pure-stdlib IBM Tape & Optical Storage Firmware parsers (357x .fmrz, TS2900 JACK .fmg, 3995 ucode).

Covers IBM storage controller firmware encountered in ``collections/storage/``:
  - IBM 357x Magstar MP / LTO tape drive ``.fmrz`` firmware (mirrored LE+BE total file size
    at offset 0x00/0x04, level code at 0x0C, ``AJEFDAF*`` tag at 0x18, ``IBM     s13``
    product header and checksum at 0x60)
  - IBM TS2900 Tape Autoloader ``JACK`` ``.fmg`` firmware (256-byte outer ``JACK`` + ``fmg``
    header with 5 component descriptors, 256-byte inner ``JACK`` revision + BCD build date
    header at 0x100, and big-endian SuperH SH-2/SH-2A firmware code at 0x200)
  - IBM 3995 Optical Library / 0632 Sony drive microcode (``c4bcode.dat`` / ``c4dcode.dat``:
    Sony copyright banner, IBM 0632 model, revision, and build date)

Pure static parsing only; zero execution.
"""
from __future__ import annotations

import hashlib
import re
import struct
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Tuple


class StorageFwError(ValueError):
    """Raised when a file is not a recognized IBM storage firmware image."""


_FMRZ_TAG_RE = re.compile(rb"^AJEF[A-Z0-9]{4}$")
_IBM_3995_MODEL_RE = re.compile(rb"IBM\s+(0632[A-Z0-9]+)\s+([0-9.]+)\s+(\d{2}/\d{2}/\d{2})")


@dataclass(frozen=True)
class IbmFmrzImage:
    source: str
    file_size: int
    sha256: str
    header_size_le: int
    header_size_be: int
    size_matches: bool
    level_code: str
    image_tag: str
    product_string: str
    ec_serial: str
    header_checksum: int
    section_offset_hint: int

    def to_dict(self) -> Dict[str, object]:
        return {
            "source": self.source,
            "format": "ibm_357x_fmrz",
            "file_size": self.file_size,
            "sha256": self.sha256,
            "header_size_le": self.header_size_le,
            "header_size_be": self.header_size_be,
            "size_matches": self.size_matches,
            "level_code": self.level_code,
            "image_tag": self.image_tag,
            "product_string": self.product_string,
            "ec_serial": self.ec_serial,
            "header_checksum": f"0x{self.header_checksum:08x}",
            "section_offset_hint": f"0x{self.section_offset_hint:x}",
        }


@dataclass(frozen=True)
class JackComponentDesc:
    index: int
    comp_type: int
    version: int
    crc16: int
    value: int

    def to_dict(self) -> Dict[str, object]:
        return {
            "index": self.index,
            "comp_type": f"0x{self.comp_type:02x}",
            "version": self.version,
            "crc16": f"0x{self.crc16:04x}",
            "value": self.value,
        }


@dataclass(frozen=True)
class IbmJackFmgImage:
    source: str
    file_size: int
    sha256: str
    platform_tag: str
    format_tag: str
    revision: str
    build_date_bcd: str
    detected_arch: str
    code_offset: int
    first_insns_hex: Tuple[str, ...]
    jack_marker_offsets: Tuple[int, ...]
    components: Tuple[JackComponentDesc, ...] = field(default_factory=tuple)

    def to_dict(self) -> Dict[str, object]:
        return {
            "source": self.source,
            "format": "ibm_ts2900_jack_fmg",
            "file_size": self.file_size,
            "sha256": self.sha256,
            "platform_tag": self.platform_tag,
            "format_tag": self.format_tag,
            "revision": self.revision,
            "build_date_bcd": self.build_date_bcd,
            "detected_arch": self.detected_arch,
            "code_offset": f"0x{self.code_offset:x}",
            "first_insns_hex": list(self.first_insns_hex),
            "jack_marker_offsets": [f"0x{o:x}" for o in self.jack_marker_offsets],
            "component_count": len(self.components),
            "components": [c.to_dict() for c in self.components],
        }


@dataclass(frozen=True)
class Ibm3995Microcode:
    source: str
    file_size: int
    sha256: str
    vendor_banner: str
    drive_model: str
    firmware_revision: str
    build_date: str

    def to_dict(self) -> Dict[str, object]:
        return {
            "source": self.source,
            "format": "ibm_3995_optical_ucode",
            "file_size": self.file_size,
            "sha256": self.sha256,
            "vendor_banner": self.vendor_banner,
            "drive_model": self.drive_model,
            "firmware_revision": self.firmware_revision,
            "build_date": self.build_date,
        }


def is_ibm_fmrz(data: bytes) -> bool:
    if len(data) < 0xA0:
        return False
    sz_le = struct.unpack_from("<I", data, 0)[0]
    sz_be = struct.unpack_from(">I", data, 4)[0]
    if sz_le == 0 or sz_le != sz_be:
        return False
    return _FMRZ_TAG_RE.match(data[0x18:0x20]) is not None


def parse_ibm_fmrz(data: bytes, source: str = "<memory>") -> IbmFmrzImage:
    if not is_ibm_fmrz(data):
        raise StorageFwError(f"{source}: not an IBM 357x .fmrz firmware image")
    sz_le = struct.unpack_from("<I", data, 0)[0]
    sz_be = struct.unpack_from(">I", data, 4)[0]
    level_code = data[0x0C:0x14].split(b"\x00", 1)[0].decode("ascii", errors="replace").strip()
    image_tag = data[0x18:0x20].decode("ascii", errors="replace").strip()
    prod_str = data[0x60:0x6C].split(b"\x00", 1)[0].decode("ascii", errors="replace").strip()
    ec_serial = data[0x6C:0x7C].split(b"\x00", 1)[0].decode("ascii", errors="replace").strip()
    csum = struct.unpack_from(">I", data, 0x7C)[0]
    sec_off = struct.unpack_from(">I", data, 0x80)[0]
    return IbmFmrzImage(
        source=source,
        file_size=len(data),
        sha256=hashlib.sha256(data).hexdigest(),
        header_size_le=sz_le,
        header_size_be=sz_be,
        size_matches=(sz_le == len(data) and sz_be == len(data)),
        level_code=level_code,
        image_tag=image_tag,
        product_string=prod_str,
        ec_serial=ec_serial,
        header_checksum=csum,
        section_offset_hint=sec_off,
    )


def is_ibm_jack_fmg(data: bytes) -> bool:
    return len(data) >= 0x220 and data[:6] == b"JACK  " and data[0x1D:0x20] == b"fmg"


def parse_ibm_jack_fmg(data: bytes, source: str = "<memory>") -> IbmJackFmgImage:
    if not is_ibm_jack_fmg(data):
        raise StorageFwError(f"{source}: not an IBM TS2900 JACK .fmg firmware image")
    platform_tag = data[:8].split(b"\x00", 1)[0].decode("ascii", errors="replace").strip()
    fmt_tag = data[0x1D:0x20].decode("ascii", errors="replace")

    components: List[JackComponentDesc] = []
    for i in range(16):
        off = 0x20 + i * 8
        ent = data[off:off + 8]
        if ent == b"\x00" * 8:
            break
        ctype, cver, crc16, val = struct.unpack(">BBHI", ent)
        components.append(JackComponentDesc(i, ctype, cver, crc16, val))

    revision = ""
    build_date = ""
    if data[0x100:0x106] == b"JACK  ":
        revision = data[0x108:0x110].split(b"\x00", 1)[0].decode("ascii", errors="replace").strip()
        bcd = data[0x110:0x114].hex()
        if len(bcd) == 8 and bcd.isdigit():
            build_date = f"{bcd[0:4]}-{bcd[4:6]}-{bcd[6:8]}"

    # Find all embedded JACK headers
    markers: List[int] = []
    pos = 0
    while len(markers) < 32:
        idx = data.find(b"JACK  ", pos)
        if idx < 0:
            break
        markers.append(idx)
        pos = idx + 6

    code_off = 0x200
    first_words = tuple(
        f"0x{struct.unpack_from('>H', data, code_off + i * 2)[0]:04x}"
        for i in range(min(12, (len(data) - code_off) // 2))
    )
    # Recognize Hitachi/Renesas SuperH SH-2/SH-2A register-save prologue: mov.l r0..r7, @-r15 (2f 06 2f 16 ...)
    detected_arch = "sh2_be" if data[code_off:code_off + 6] == b"\x2f\x06\x2f\x16\x2f\x26" else "unknown"

    return IbmJackFmgImage(
        source=source,
        file_size=len(data),
        sha256=hashlib.sha256(data).hexdigest(),
        platform_tag=platform_tag,
        format_tag=fmt_tag,
        revision=revision,
        build_date_bcd=build_date,
        detected_arch=detected_arch,
        code_offset=code_off,
        first_insns_hex=first_words,
        jack_marker_offsets=tuple(markers),
        components=tuple(components),
    )


def is_ibm_3995_ucode(data: bytes) -> bool:
    if len(data) < 256:
        return False
    return b"Copyright" in data[:128] and _IBM_3995_MODEL_RE.search(data[:1024]) is not None


def parse_ibm_3995_ucode(data: bytes, source: str = "<memory>") -> Ibm3995Microcode:
    if not is_ibm_3995_ucode(data):
        raise StorageFwError(f"{source}: not an IBM 3995 / 0632 optical microcode image")
    banner = data[:128].split(b"\x00", 1)[0].decode("ascii", errors="replace").splitlines()[0].strip()
    m = _IBM_3995_MODEL_RE.search(data[:1024])
    assert m is not None
    return Ibm3995Microcode(
        source=source,
        file_size=len(data),
        sha256=hashlib.sha256(data).hexdigest(),
        vendor_banner=banner,
        drive_model=m.group(1).decode("ascii"),
        firmware_revision=m.group(2).decode("ascii"),
        build_date=m.group(3).decode("ascii"),
    )


def parse_storage_firmware(data: bytes, source: str = "<memory>") -> Dict[str, object]:
    """Auto-detect and parse IBM 357x .fmrz, TS2900 JACK .fmg, or 3995 optical microcode."""
    if is_ibm_fmrz(data):
        return parse_ibm_fmrz(data, source=source).to_dict()
    if is_ibm_jack_fmg(data):
        return parse_ibm_jack_fmg(data, source=source).to_dict()
    if is_ibm_3995_ucode(data):
        return parse_ibm_3995_ucode(data, source=source).to_dict()
    raise StorageFwError(f"{source}: unrecognized IBM storage firmware image")


def open_storage_firmware(path: str | Path) -> Dict[str, object]:
    p = Path(path)
    return parse_storage_firmware(p.read_bytes(), source=str(p))
