"""Pure-stdlib IBM Tape & Optical Storage Firmware parsers.

Covers IBM storage controller firmware encountered in ``collections/storage/``:
  - IBM 357x Magstar MP / LTO tape drive ``.fmrz`` firmware (mirrored LE+BE total file size
    at offset 0x00/0x04, level code at 0x0C, ``AJEFDAF*`` tag at 0x18, ``IBM     s13``
    product header and checksum at 0x60)
  - IBM Tucson ``0xA1700Dxx`` tape drive firmware: TS3400 ``.fmrz`` (``0x48001020`` PPC32
    branch vector) and TS2240/TS2350 LTO-4/5 ``.ro`` (``0xFFFFFFFF`` NOR flash vector),
    exact BE32 file size at +0x04, ``0xA1700Dxx`` family magic at +0x08, 4-char ASCII level
    at +0x0C, ASCII/EBCDIC ``AJEFAX*`` tag at +0x18, GSA extract paths, and PPC32/SH2 arch tag
  - IBM 3583 Ultrium Library ``PTIMGHDRFILE_IMG`` firmware container (256-byte ASCII header
    with image ID, ``vxWorks.st`` payload name, build timestamp, ``/ffs`` mount point,
    CRC tag, and embedded ELF32 PPC32-BE payload at +0x100)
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
_TUCSON_EXTRACT_RE = re.compile(rb"EXTRACT:\s*([^\x00\r\n]+)")
_TUCSON_SANDBOX_RE = re.compile(rb"SANDBOX:\s*([^\x00\r\n]+)")
_TUCSON_COPYRIGHT_RE = re.compile(rb"####\s*Microcode[^\x00\r\n]+")
_TUCSON_VECTORS = {
    0x48001020: "ppc_branch_0x1020",
    0xFFFFFFFF: "erased_flash_0xffffffff",
}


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


@dataclass(frozen=True)
class IbmTucsonTapeFw:
    source: str
    file_size: int
    sha256: str
    vector_word: int
    vector_kind: str
    header_size_be: int
    size_matches: bool
    family_magic: int
    level_code: str
    image_tag: str
    image_tag_encoding: str
    image_name: str
    ec_level: str
    build_date: str
    extract_path: str
    sandbox_path: str
    copyright_banner: str
    detected_arch: str

    def to_dict(self) -> Dict[str, object]:
        return {
            "source": self.source,
            "format": "ibm_tucson_a1700d_tape_fw",
            "file_size": self.file_size,
            "sha256": self.sha256,
            "vector_word": f"0x{self.vector_word:08x}",
            "vector_kind": self.vector_kind,
            "header_size_be": self.header_size_be,
            "size_matches": self.size_matches,
            "family_magic": f"0x{self.family_magic:08x}",
            "level_code": self.level_code,
            "image_tag": self.image_tag,
            "image_tag_encoding": self.image_tag_encoding,
            "image_name": self.image_name,
            "ec_level": self.ec_level,
            "build_date": self.build_date,
            "extract_path": self.extract_path,
            "sandbox_path": self.sandbox_path,
            "copyright_banner": self.copyright_banner,
            "detected_arch": self.detected_arch,
        }


@dataclass(frozen=True)
class Ibm3583PtimghdrImage:
    source: str
    file_size: int
    sha256: str
    magic: str
    image_id: str
    payload_name: str
    build_timestamp: str
    mount_point: str
    crc_tag_ascii: str
    payload_offset: int
    payload_size: int
    payload_format: str
    payload_sha256: str

    def to_dict(self) -> Dict[str, object]:
        return {
            "source": self.source,
            "format": "ibm_3583_ptimghdr",
            "file_size": self.file_size,
            "sha256": self.sha256,
            "magic": self.magic,
            "image_id": self.image_id,
            "payload_name": self.payload_name,
            "build_timestamp": self.build_timestamp,
            "mount_point": self.mount_point,
            "crc_tag_ascii": self.crc_tag_ascii,
            "payload_offset": f"0x{self.payload_offset:x}",
            "payload_size": self.payload_size,
            "payload_format": self.payload_format,
            "payload_sha256": self.payload_sha256,
        }


def is_ibm_tucson_tape_fw(data: bytes) -> bool:
    if len(data) < 0x100:
        return False
    w0, sz_be, magic = struct.unpack_from(">III", data, 0)
    if w0 not in _TUCSON_VECTORS:
        return False
    if sz_be == 0 or (magic & 0xFFFFFF00) != 0xA1700D00:
        return False
    lvl = data[0x0C:0x10]
    return all(0x20 <= b < 0x7F for b in lvl)


def parse_ibm_tucson_tape_fw(data: bytes, source: str = "<memory>") -> IbmTucsonTapeFw:
    if not is_ibm_tucson_tape_fw(data):
        raise StorageFwError(f"{source}: not an IBM Tucson 0xA1700Dxx tape firmware image")
    w0, sz_be, magic = struct.unpack_from(">III", data, 0)
    vector_kind = _TUCSON_VECTORS[w0]
    level_code = data[0x0C:0x10].decode("ascii", errors="replace").strip()

    tag_raw = data[0x18:0x20]
    if _FMRZ_TAG_RE.match(tag_raw):
        image_tag = tag_raw.decode("ascii")
        tag_enc = "ascii"
    else:
        ebc_tag = tag_raw.decode("cp500", errors="replace").strip()
        if ebc_tag.startswith("AJEF") and ebc_tag.isalnum():
            image_tag = ebc_tag
            tag_enc = "ebcdic_cp500"
        else:
            image_tag = tag_raw.hex()
            tag_enc = "hex"

    image_name = ""
    ec_level = ""
    build_date = ""
    if w0 == 0x48001020:
        cand_name = data[0x40:0x50].split(b"\x00", 1)[0]
        if cand_name and all(0x20 <= b < 0x7F for b in cand_name):
            image_name = cand_name.decode("ascii").strip()
        cand_ec = data[0x50:0x60].split(b"\x00", 1)[0]
        if cand_ec and all(0x20 <= b < 0x7F for b in cand_ec):
            ec_level = cand_ec.decode("ascii").strip()
        cand_date = data[0x70:0x90].split(b"\x00", 1)[0]
        if cand_date and all(0x20 <= b < 0x7F for b in cand_date):
            build_date = cand_date.decode("ascii").strip()

    head_1k = data[: min(len(data), 1024)]
    m_ext = _TUCSON_EXTRACT_RE.search(head_1k)
    m_sbx = _TUCSON_SANDBOX_RE.search(head_1k)
    m_cpy = _TUCSON_COPYRIGHT_RE.search(head_1k)

    detected_arch = "unknown"
    if w0 == 0x48001020:
        detected_arch = "ppc32_be"
    elif len(data) >= 0x250:
        probe = data[0x220:0x250]
        if b"\xd0\x10\x40\x0b\x00\x09" in probe:
            detected_arch = "sh2_be"
        elif b"\x38\x60\x00\x00\x7c\x60\x01\x24" in probe or b"\x7c\x60\x01\x24\x4c\x00\x01\x2c" in probe:
            detected_arch = "ppc32_be"

    return IbmTucsonTapeFw(
        source=source,
        file_size=len(data),
        sha256=hashlib.sha256(data).hexdigest(),
        vector_word=w0,
        vector_kind=vector_kind,
        header_size_be=sz_be,
        size_matches=(sz_be == len(data)),
        family_magic=magic,
        level_code=level_code,
        image_tag=image_tag,
        image_tag_encoding=tag_enc,
        image_name=image_name,
        ec_level=ec_level,
        build_date=build_date,
        extract_path=m_ext.group(1).decode("ascii", errors="replace").strip() if m_ext else "",
        sandbox_path=m_sbx.group(1).decode("ascii", errors="replace").strip() if m_sbx else "",
        copyright_banner=m_cpy.group(0).decode("ascii", errors="replace").strip() if m_cpy else "",
        detected_arch=detected_arch,
    )


def is_ibm_3583_ptimghdr(data: bytes) -> bool:
    return len(data) >= 0x100 and data[:16] == b"PTIMGHDRFILE_IMG"


def parse_ibm_3583_ptimghdr(data: bytes, source: str = "<memory>") -> Ibm3583PtimghdrImage:
    if not is_ibm_3583_ptimghdr(data):
        raise StorageFwError(f"{source}: not an IBM 3583 PTIMGHDRFILE_IMG firmware container")
    image_id = data[16:32].decode("ascii", errors="replace").strip()
    payload_name = data[32:80].split(b"\x00", 1)[0].decode("ascii", errors="replace").strip()
    build_ts = data[80:96].split(b"\x00", 1)[0].decode("ascii", errors="replace").strip()
    mount_pt = data[96:248].split(b"\x00", 1)[0].decode("ascii", errors="replace").strip()
    crc_tag = data[248:256].split(b"\x00", 1)[0].decode("ascii", errors="replace").strip()

    payload = data[0x100:]
    payload_fmt = "raw"
    if len(payload) >= 20 and payload[:4] == b"\x7fELF":
        if payload[4] == 1 and payload[5] == 2 and struct.unpack_from(">H", payload, 18)[0] == 20:
            payload_fmt = "elf32_ppc_be"
        else:
            payload_fmt = "elf"

    return Ibm3583PtimghdrImage(
        source=source,
        file_size=len(data),
        sha256=hashlib.sha256(data).hexdigest(),
        magic="PTIMGHDRFILE_IMG",
        image_id=image_id,
        payload_name=payload_name,
        build_timestamp=build_ts,
        mount_point=mount_pt,
        crc_tag_ascii=crc_tag,
        payload_offset=0x100,
        payload_size=len(payload),
        payload_format=payload_fmt,
        payload_sha256=hashlib.sha256(payload).hexdigest(),
    )


def parse_storage_firmware(data: bytes, source: str = "<memory>") -> Dict[str, object]:
    """Auto-detect and parse IBM 357x/TS3400 .fmrz, TS2240/TS2350 .ro, 3583 PTIMGHDR, TS2900 JACK .fmg, or 3995 ucode."""
    if is_ibm_fmrz(data):
        return parse_ibm_fmrz(data, source=source).to_dict()
    if is_ibm_tucson_tape_fw(data):
        return parse_ibm_tucson_tape_fw(data, source=source).to_dict()
    if is_ibm_3583_ptimghdr(data):
        return parse_ibm_3583_ptimghdr(data, source=source).to_dict()
    if is_ibm_jack_fmg(data):
        return parse_ibm_jack_fmg(data, source=source).to_dict()
    if is_ibm_3995_ucode(data):
        return parse_ibm_3995_ucode(data, source=source).to_dict()
    raise StorageFwError(f"{source}: unrecognized IBM storage firmware image")


def open_storage_firmware(path: str | Path) -> Dict[str, object]:
    p = Path(path)
    return parse_storage_firmware(p.read_bytes(), source=str(p))
