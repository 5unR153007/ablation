"""Pure-stdlib DOS and OS/2 .SYS device driver header analyzer.

Parses classic chained MS-DOS / PC-DOS real-mode ``.SYS`` device drivers
(18-byte ``DEVHEADER`` chain starting at offset 0: next-driver FAR pointer,
16-bit attribute mask, Strategy offset, Interrupt offset, and 8-byte device
name / block unit count) as well as identifying OS/2 NE/LX ``.SYS`` wrappers.

Static format analysis only; never executes driver code.
"""
from __future__ import annotations

import hashlib
import struct
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Tuple


class DosSysError(ValueError):
    """Raised when a file is not a valid DOS .SYS device driver."""


DOS_SYS_CHAR_ATTR_FLAGS: Tuple[Tuple[int, str], ...] = (
    (0x8000, "CHAR_DEVICE"),
    (0x4000, "IOCTL_SUPPORTED"),
    (0x2000, "OUTPUT_UNTIL_BUSY"),
    (0x0800, "OPEN_CLOSE_RM"),
    (0x0080, "GENERIC_IOCTL"),
    (0x0040, "SUPPORTS_GET_SET_LOGICAL"),
    (0x0010, "SPECIAL_FAST_CON"),
    (0x0008, "CLOCK"),
    (0x0004, "NUL"),
    (0x0002, "STDOUT"),
    (0x0001, "STDIN"),
)

DOS_SYS_BLOCK_ATTR_FLAGS: Tuple[Tuple[int, str], ...] = (
    (0x4000, "IOCTL_SUPPORTED"),
    (0x2000, "NON_IBM_FORMAT"),
    (0x0800, "OPEN_CLOSE_RM"),
    (0x0040, "GENERIC_IOCTL"),
    (0x0002, "SUPPORTS_32BIT_SECTOR"),
)


@dataclass(frozen=True)
class DosSysDriverEntry:
    """Single 18-byte DOS device driver header within a .SYS chain."""

    offset: int
    next_offset: int
    next_segment: int
    attributes: int
    strategy_offset: int
    interrupt_offset: int
    raw_name: bytes
    is_char_device: bool
    device_name: str
    block_units: int
    flag_names: Tuple[str, ...]

    def to_dict(self) -> Dict[str, object]:
        return {
            "offset": f"0x{self.offset:x}",
            "next_offset": f"0x{self.next_offset:04x}",
            "next_segment": f"0x{self.next_segment:04x}",
            "attributes": f"0x{self.attributes:04x}",
            "is_char_device": self.is_char_device,
            "device_name": self.device_name,
            "block_units": self.block_units,
            "strategy_offset": f"0x{self.strategy_offset:04x}",
            "interrupt_offset": f"0x{self.interrupt_offset:04x}",
            "flags": list(self.flag_names),
        }


@dataclass(frozen=True)
class DosSysImage:
    """Parsed DOS (or OS/2 MZ/NE/LX-wrapped) .SYS device driver."""

    source: str
    size: int
    sha256: str
    kind: str  # "dos_sys_chain" | "os2_ne_sys" | "os2_lx_sys" | "pe_sys"
    drivers: Tuple[DosSysDriverEntry, ...] = field(default_factory=tuple)
    nested_header_offset: Optional[int] = None

    def to_dict(self) -> Dict[str, object]:
        return {
            "source": self.source,
            "format": self.kind,
            "size": self.size,
            "sha256": self.sha256,
            "driver_count": len(self.drivers),
            "nested_header_offset": (
                f"0x{self.nested_header_offset:x}"
                if self.nested_header_offset is not None
                else None
            ),
            "drivers": [d.to_dict() for d in self.drivers],
        }


def _decode_flags(attributes: int) -> Tuple[bool, Tuple[str, ...]]:
    is_char = bool(attributes & 0x8000)
    table = DOS_SYS_CHAR_ATTR_FLAGS if is_char else DOS_SYS_BLOCK_ATTR_FLAGS
    names = tuple(name for mask, name in table if attributes & mask)
    if not is_char:
        names = ("BLOCK_DEVICE",) + names
    return is_char, names


def _is_valid_dos_dev_name(raw_name: bytes) -> bool:
    if len(raw_name) != 8:
        return False
    # DOS character device names are 8 printable ASCII bytes (space padded, e.g. 'ASPI8DOS', 'EMMXXXX0', '$MMXXXX0')
    printable = sum(1 for b in raw_name if 0x20 <= b <= 0x7E)
    alnum_or_sym = sum(1 for b in raw_name if (0x30 <= b <= 0x39) or (0x41 <= b <= 0x5A) or (0x61 <= b <= 0x7A) or b in b"$#_-@")
    return printable == 8 and alnum_or_sym >= 2


def is_dos_sys(data: bytes) -> bool:
    """Strictly check whether ``data`` starts with a classic 18-byte DOS .SYS header."""
    if len(data) < 22 or len(data) > 1024 * 1024:
        return False
    # Reject ELF, PE/MZ, NE, LX, archives, text
    if data[:4] == b"\x7fELF" or data[:2] == b"MZ" or data[:2] == b"PK":
        return False
    nxt_off, nxt_seg, attr, strat, intr = struct.unpack_from("<HHHHH", data, 0)
    # Chain pointer must be 0xFFFF:0xFFFF (single driver) or valid forward intra-file offset with seg 0/0xFFFF
    if (nxt_off, nxt_seg) != (0xFFFF, 0xFFFF):
        if nxt_seg not in (0x0000, 0xFFFF):
            return False
        if not (18 <= nxt_off <= len(data) - 18):
            return False
    if not (18 <= strat < len(data)) or not (18 <= intr < len(data)):
        return False
    if attr == 0 or attr == 0xFFFF:
        return False
    raw_name = data[10:18]
    if attr & 0x8000:
        return _is_valid_dos_dev_name(raw_name)
    # Block device: byte 0 is unit count (typically 0..26), rest often spaces/zeros/ASCII
    return raw_name[0] <= 32


def parse_dos_sys(data: bytes, source: str = "<memory>") -> DosSysImage:
    """Parse a DOS chained ``.SYS`` driver or identify an MZ/NE/LX/PE-wrapped ``.SYS``."""
    sha = hashlib.sha256(data).hexdigest()

    # Check MZ-wrapped OS/2 NE/LX or Windows PE .SYS drivers first
    if len(data) >= 0x40 and data[:2] == b"MZ":
        e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
        if 0x40 <= e_lfanew <= len(data) - 4:
            sig = data[e_lfanew:e_lfanew + 4]
            if sig[:2] == b"NE":
                return DosSysImage(source=source, size=len(data), sha256=sha, kind="os2_ne_sys", nested_header_offset=e_lfanew)
            if sig[:2] in (b"LX", b"LE"):
                return DosSysImage(source=source, size=len(data), sha256=sha, kind="os2_lx_sys", nested_header_offset=e_lfanew)
            if sig == b"PE\x00\x00":
                return DosSysImage(source=source, size=len(data), sha256=sha, kind="pe_sys", nested_header_offset=e_lfanew)

    if not is_dos_sys(data):
        raise DosSysError(f"{source}: not a recognized DOS or OS/2 .SYS device driver")

    drivers: List[DosSysDriverEntry] = []
    seen: set[int] = set()
    off = 0
    while 0 <= off <= len(data) - 18 and off not in seen and len(drivers) < 64:
        seen.add(off)
        nxt_off, nxt_seg, attr, strat, intr = struct.unpack_from("<HHHHH", data, off)
        raw_name = data[off + 10:off + 18]
        is_char, flag_names = _decode_flags(attr)
        dev_name = raw_name.decode("ascii", errors="replace").rstrip("\x00 ") if is_char else ""
        units = 0 if is_char else raw_name[0]
        drivers.append(
            DosSysDriverEntry(
                offset=off,
                next_offset=nxt_off,
                next_segment=nxt_seg,
                attributes=attr,
                strategy_offset=strat,
                interrupt_offset=intr,
                raw_name=raw_name,
                is_char_device=is_char,
                device_name=dev_name,
                block_units=units,
                flag_names=flag_names,
            )
        )
        if nxt_off == 0xFFFF:
            break
        if nxt_seg not in (0x0000, 0xFFFF) or nxt_off <= off or nxt_off > len(data) - 18:
            break
        off = nxt_off

    return DosSysImage(
        source=source,
        size=len(data),
        sha256=sha,
        kind="dos_sys_chain",
        drivers=tuple(drivers),
    )


def open_dos_sys(path: str | Path) -> DosSysImage:
    p = Path(path)
    return parse_dos_sys(p.read_bytes(), source=str(p))
