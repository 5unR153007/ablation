"""Pure-stdlib IBM RS/6000 pSeries PPS Microcode and PReP .6xe firmware parsers.

Parses 1994-1997 IBM RS/6000 pSeries / PReP / CHRP PPS Microcode flash ROM
images (``P12H0456.IMG``, ``TR97069.img``, ``tig97161.img``, ``DOR97069.img``,
``beta112.img``) and IBM PReP ``.6xe`` standalone big-endian PowerPC32 flash
executables (``flash.6xe``) strictly statically with zero execution.
"""
from __future__ import annotations

import hashlib
import re
import struct
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Optional, Tuple, Union

from .stb import PowerFwError

_PART_NUMBER_RE = re.compile(rb"^([0-9A-Z]{7})\s+(PPS|RS/6000)\s+")
_TIMESTAMP_RE = re.compile(rb"(\d{8}\s+\d{6})")


@dataclass(frozen=True)
class PSeriesFlashImage:
    """Parsed IBM RS/6000 pSeries PPS Microcode / CHRP flash ROM image."""

    source: str
    file_size: int
    sha256: str
    part_number: str
    banner: str
    build_timestamp: str
    reset_vector_offset: int
    reset_insn_word: int
    reset_branch_target: Optional[int]
    trailing_ff_bytes: int
    used_bytes: int
    ppc_blr_count: int
    ppc_mflr_count: int

    def to_dict(self) -> Dict[str, object]:
        return {
            "source": self.source,
            "format": "ibm_pseries_pps_microcode",
            "arch": "ppc32be",
            "file_size": self.file_size,
            "sha256": self.sha256,
            "part_number": self.part_number,
            "banner": self.banner,
            "build_timestamp": self.build_timestamp,
            "reset_vector_offset": f"0x{self.reset_vector_offset:x}",
            "reset_insn_word": f"0x{self.reset_insn_word:08x}",
            "reset_branch_target": (
                f"0x{self.reset_branch_target:x}"
                if self.reset_branch_target is not None
                else None
            ),
            "used_bytes": self.used_bytes,
            "trailing_ff_bytes": self.trailing_ff_bytes,
            "ppc_blr_count": self.ppc_blr_count,
            "ppc_mflr_count": self.ppc_mflr_count,
        }


@dataclass(frozen=True)
class Prep6xeImage:
    """Parsed IBM PReP / RS/6000 .6xe standalone big-endian PowerPC32 executable."""

    source: str
    file_size: int
    sha256: str
    code_offset: int
    code_size: int
    header_words: Tuple[int, ...]
    marker_tag: str
    entry_hint: int
    first_insns_hex: Tuple[str, ...]
    ppc_blr_count: int
    ppc_mflr_count: int

    def to_dict(self) -> Dict[str, object]:
        return {
            "source": self.source,
            "format": "ibm_prep_6xe",
            "arch": "ppc32be",
            "file_size": self.file_size,
            "sha256": self.sha256,
            "code_offset": f"0x{self.code_offset:x}",
            "code_size": self.code_size,
            "header_words": [f"0x{w:08x}" for w in self.header_words],
            "marker_tag": self.marker_tag,
            "entry_hint": f"0x{self.entry_hint:x}",
            "first_insns_hex": list(self.first_insns_hex),
            "ppc_blr_count": self.ppc_blr_count,
            "ppc_mflr_count": self.ppc_mflr_count,
        }


def _decode_ppc_unconditional_branch(word: int, pc: int) -> Optional[int]:
    """Decode PowerPC I-form unconditional branch (opcode 18, ``b``/``bl``)."""
    if ((word >> 26) & 0x3F) != 18:
        return None
    aa = (word >> 1) & 1
    li = word & 0x03FFFFFC
    if li & 0x02000000:
        li -= 0x04000000
    return li if aa else (pc + li)


def is_pseries_flash(data: bytes) -> bool:
    """Return True if *data* starts with an IBM RS/6000 PPS Microcode banner."""
    return len(data) >= 0x200 and _PART_NUMBER_RE.match(data[:64]) is not None


_PREP_TAG_RE = re.compile(rb"^(?:XXXXXXX|[0-9A-Z]{7})[ \x00]")


def is_prep_6xe(data: bytes, *, file_size: Optional[int] = None) -> bool:
    """Return True if *data* matches the IBM PReP .6xe/.6dg 512-byte big-endian header."""
    if len(data) < 0x220:
        return False
    code_off, code_sz = struct.unpack_from(">II", data, 0)
    effective_len = len(data) if file_size is None else file_size
    if code_off != 0x200 or code_sz < 16 or code_sz > max(effective_len * 2, 0x200000):
        return False
    return _PREP_TAG_RE.match(data[0x28:0x30]) is not None


def parse_pseries_flash(data: bytes, *, source: str = "<memory>") -> PSeriesFlashImage:
    """Parse an IBM RS/6000 pSeries PPS Microcode flash ROM image."""
    if not is_pseries_flash(data):
        raise PowerFwError(f"{source}: not an IBM RS/6000 pSeries PPS Microcode flash image")

    m = _PART_NUMBER_RE.match(data[:64])
    part_number = m.group(1).decode("ascii") if m is not None else ""
    banner_raw = data[:0xF4].split(b"\x00", 1)[0]
    banner = banner_raw.decode("ascii", errors="replace").strip()

    reset_off = 0x100
    reset_word = struct.unpack_from(">I", data, reset_off)[0]
    branch_target = _decode_ppc_unconditional_branch(reset_word, reset_off)
    if branch_target is None and len(data) >= 0x110:
        # Some CHRP/7043 images run 3 setup insns at 0x100 before branching at 0x10C
        for probe in (0x104, 0x108, 0x10C):
            w = struct.unpack_from(">I", data, probe)[0]
            bt = _decode_ppc_unconditional_branch(w, probe)
            if bt is not None:
                branch_target = bt
                break

    ts_match = _TIMESTAMP_RE.search(data[0x100:0x140])
    build_timestamp = ""
    if ts_match is not None:
        raw_ts = ts_match.group(1).decode("ascii")
        parts = raw_ts.split()
        if len(parts) == 2 and len(parts[0]) == 8 and len(parts[1]) == 6:
            d_s, t_s = parts
            build_timestamp = (
                f"{d_s[4:8]}-{d_s[0:2]}-{d_s[2:4]} {t_s[0:2]}:{t_s[2:4]}:{t_s[4:6]}"
            )
        else:
            build_timestamp = raw_ts

    # Measure trailing erased 0xFF flash bytes
    end_idx = len(data)
    while end_idx > 0 and data[end_idx - 1] == 0xFF:
        end_idx -= 1
    trailing_ff = len(data) - end_idx

    # Count 4-byte-aligned PPC32 blr (0x4e800020) and mflr r0 (0x7c0802a6)
    blr_cnt = 0
    mflr_cnt = 0
    usable = (end_idx // 4) * 4
    for off in range(0x100, usable, 4):
        w = struct.unpack_from(">I", data, off)[0]
        if w == 0x4E800020:
            blr_cnt += 1
        elif w == 0x7C0802A6:
            mflr_cnt += 1

    return PSeriesFlashImage(
        source=source,
        file_size=len(data),
        sha256=hashlib.sha256(data).hexdigest(),
        part_number=part_number,
        banner=banner,
        build_timestamp=build_timestamp,
        reset_vector_offset=reset_off,
        reset_insn_word=reset_word,
        reset_branch_target=branch_target,
        trailing_ff_bytes=trailing_ff,
        used_bytes=end_idx,
        ppc_blr_count=blr_cnt,
        ppc_mflr_count=mflr_cnt,
    )


def read_pseries_flash(path: Union[str, Path]) -> PSeriesFlashImage:
    """Read and parse an IBM RS/6000 pSeries flash image from *path*."""
    p = Path(path)
    if not p.is_file():
        raise PowerFwError(f"Not a regular file: {p}")
    return parse_pseries_flash(p.read_bytes(), source=str(p))


def parse_prep_6xe(data: bytes, *, source: str = "<memory>") -> Prep6xeImage:
    """Parse an IBM PReP .6xe standalone big-endian PowerPC32 executable."""
    if not is_prep_6xe(data):
        raise PowerFwError(f"{source}: not an IBM PReP .6xe executable")

    words = struct.unpack_from(">10I", data, 0)
    code_offset = words[0]
    code_size = words[1]
    entry_hint = words[8]
    marker_tag = data[0x28:0x30].decode("ascii", errors="replace").strip()

    avail_code = max(0, min(code_size, len(data) - code_offset))
    first_insns = tuple(
        f"0x{struct.unpack_from('>I', data, code_offset + i * 4)[0]:08x}"
        for i in range(min(8, avail_code // 4))
    )

    blr_cnt = 0
    mflr_cnt = 0
    usable = code_offset + (avail_code // 4) * 4
    for off in range(code_offset, usable, 4):
        w = struct.unpack_from(">I", data, off)[0]
        if w == 0x4E800020:
            blr_cnt += 1
        elif w == 0x7C0802A6:
            mflr_cnt += 1

    return Prep6xeImage(
        source=source,
        file_size=len(data),
        sha256=hashlib.sha256(data).hexdigest(),
        code_offset=code_offset,
        code_size=code_size,
        header_words=words,
        marker_tag=marker_tag,
        entry_hint=entry_hint,
        first_insns_hex=first_insns,
        ppc_blr_count=blr_cnt,
        ppc_mflr_count=mflr_cnt,
    )


def read_prep_6xe(path: Union[str, Path]) -> Prep6xeImage:
    """Read and parse an IBM PReP .6xe executable from *path*."""
    p = Path(path)
    if not p.is_file():
        raise PowerFwError(f"Not a regular file: {p}")
    return parse_prep_6xe(p.read_bytes(), source=str(p))


def scan_prep_modules(data: bytes, *, source: str = "<memory>") -> Dict[str, object]:
    """Scan a raw PReP flash dump or FAT12 SMS disk image for embedded 0x00000200 PPC32 modules.

    If *data* is a FAT12/16 disk image (e.g. RS/6000 7020-40P ``sms128.dd``), inspects every
    FAT member for PReP ``0x00000200`` headers; otherwise scans 512-byte sector boundaries.
    """
    from ablation.parsers.fat_eltorito import is_fat12_or_fat16, parse_fat_image

    modules: List[Dict[str, object]] = []
    mode = "raw_sector_scan"

    if is_fat12_or_fat16(data):
        mode = "fat_disk_scan"
        fat = parse_fat_image(data, source=source)
        for ent in fat.entries:
            if ent.is_dir or ent.size < 0x220:
                continue
            blob = ent.data
            if is_prep_6xe(blob):
                img = parse_prep_6xe(blob, source=f"{source}::{ent.path}")
                rec = img.to_dict()
                rec["member_path"] = ent.path
                modules.append(rec)
    else:
        for off in range(0, len(data) - 0x220, 512):
            if data[off:off + 4] != b"\x00\x00\x02\x00":
                continue
            code_off, code_sz = struct.unpack_from(">II", data, off)
            if code_off != 0x200 or not (0x40 <= code_sz <= len(data) - off - 0x200):
                continue
            slice_len = min(len(data) - off, 0x200 + code_sz)
            blob = data[off:off + slice_len]
            if is_prep_6xe(blob):
                img = parse_prep_6xe(blob, source=f"{source}@0x{off:x}")
                rec = img.to_dict()
                rec["image_offset"] = f"0x{off:x}"
                modules.append(rec)

    return {
        "source": source,
        "format": "ibm_prep_module_scan",
        "scan_mode": mode,
        "image_size": len(data),
        "sha256": hashlib.sha256(data).hexdigest(),
        "module_count": len(modules),
        "total_code_bytes": sum(int(m["code_size"]) for m in modules),
        "total_ppc_blr": sum(int(m["ppc_blr_count"]) for m in modules),
        "total_ppc_mflr": sum(int(m["ppc_mflr_count"]) for m in modules),
        "modules": modules,
    }
