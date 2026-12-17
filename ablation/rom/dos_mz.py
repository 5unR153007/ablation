"""Pure-stdlib 16-bit DOS MZ executable parser (excluding PE/NE/LX/LE extended headers)."""
from __future__ import annotations

import hashlib
import struct
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Optional, Tuple, Union

from .option_rom import RomFormatError
from .x86_rom import disassemble_x86_16

_EXTENDED_SIGNATURES = (b"PE\x00\x00", b"NE", b"LX", b"LE")


@dataclass(frozen=True)
class DosMzExecutable:
    source: str
    file_size: int
    sha256: str
    header_paragraphs: int
    header_bytes: int
    pages_512: int
    last_page_bytes: int
    declared_image_bytes: int
    overlay_bytes: int
    reloc_count: int
    reloc_table_offset: int
    min_extra_paragraphs: int
    max_extra_paragraphs: int
    init_cs: int
    init_ip: int
    init_ss: int
    init_sp: int
    checksum: int
    entry_file_offset: int
    relocations: Tuple[Tuple[int, int], ...]
    entry_disasm: Tuple[str, ...]

    def to_dict(self, *, include_relocations: bool = False) -> Dict[str, object]:
        payload: Dict[str, object] = {
            "source": self.source,
            "format": "dos_mz_16bit_exe",
            "arch": "x86_16",
            "file_size": self.file_size,
            "sha256": self.sha256,
            "header_bytes": self.header_bytes,
            "declared_image_bytes": self.declared_image_bytes,
            "overlay_bytes": self.overlay_bytes,
            "reloc_count": self.reloc_count,
            "init_cs_ip": f"{self.init_cs:04x}:{self.init_ip:04x}",
            "init_ss_sp": f"{self.init_ss:04x}:{self.init_sp:04x}",
            "entry_file_offset": f"0x{self.entry_file_offset:x}",
            "checksum": f"0x{self.checksum:04x}",
            "entry_disasm": list(self.entry_disasm),
        }
        if include_relocations:
            payload["relocations"] = [f"{seg:04x}:{off:04x}" for seg, off in self.relocations]
        return payload


def is_dos_mz_exe(data: bytes) -> bool:
    """Return True if *data* is a pure 16-bit DOS MZ executable (not PE, NE, LX, or LE)."""
    if len(data) < 28 or data[:2] not in (b"MZ", b"ZM"):
        return False
    e_cblp, e_cp, _e_crlc, e_cparhdr = struct.unpack_from("<4H", data, 2)
    hdr_bytes = e_cparhdr * 16
    if hdr_bytes < 28 or hdr_bytes >= len(data) or e_cp == 0:
        return False
    if e_cblp >= 512:
        return False
    if len(data) >= 64:
        e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
        if 28 <= e_lfanew <= len(data) - 2:
            if data[e_lfanew : e_lfanew + 4] == b"PE\x00\x00":
                return False
            if data[e_lfanew : e_lfanew + 2] in (b"NE", b"LX", b"LE"):
                return False
    return True


def parse_dos_mz(data: bytes, *, source: str = "<memory>", max_insns: int = 12) -> DosMzExecutable:
    """Parse a 16-bit DOS MZ executable."""
    if not is_dos_mz_exe(data):
        raise RomFormatError(f"{source}: not a pure 16-bit DOS MZ executable")

    (
        e_cblp,
        e_cp,
        e_crlc,
        e_cparhdr,
        e_minalloc,
        e_maxalloc,
        e_ss,
        e_sp,
        e_csum,
        e_ip,
        e_cs,
        e_lfarlc,
        _e_ovno,
    ) = struct.unpack_from("<13H", data, 2)

    hdr_bytes = e_cparhdr * 16
    declared = e_cp * 512 - (0 if e_cblp == 0 else (512 - e_cblp))
    overlay = max(0, len(data) - declared)

    relocs: List[Tuple[int, int]] = []
    if e_crlc > 0 and e_lfarlc >= 28:
        for i in range(min(e_crlc, 65536)):
            roff = e_lfarlc + i * 4
            if roff + 4 > hdr_bytes or roff + 4 > len(data):
                break
            off_val, seg_val = struct.unpack_from("<HH", data, roff)
            relocs.append((seg_val, off_val))

    # Signed 16-bit CS in DOS MZ allows negative segments relative to PSP
    cs_signed = e_cs - 0x10000 if e_cs >= 0x8000 else e_cs
    entry_rel = cs_signed * 16 + e_ip
    entry_file_off = hdr_bytes + entry_rel
    if entry_file_off < hdr_bytes or entry_file_off >= len(data):
        entry_file_off = hdr_bytes

    disasm = tuple(disassemble_x86_16(data, entry_file_off, e_ip, max_insns=max_insns))

    return DosMzExecutable(
        source=source,
        file_size=len(data),
        sha256=hashlib.sha256(data).hexdigest(),
        header_paragraphs=e_cparhdr,
        header_bytes=hdr_bytes,
        pages_512=e_cp,
        last_page_bytes=e_cblp,
        declared_image_bytes=declared,
        overlay_bytes=overlay,
        reloc_count=len(relocs),
        reloc_table_offset=e_lfarlc,
        min_extra_paragraphs=e_minalloc,
        max_extra_paragraphs=e_maxalloc,
        init_cs=e_cs,
        init_ip=e_ip,
        init_ss=e_ss,
        init_sp=e_sp,
        checksum=e_csum,
        entry_file_offset=entry_file_off,
        relocations=tuple(relocs),
        entry_disasm=disasm,
    )


def read_dos_mz(path: Union[str, Path], *, max_insns: int = 12) -> DosMzExecutable:
    p = Path(path)
    if not p.is_file():
        raise RomFormatError(f"Not a regular file: {p}")
    return parse_dos_mz(p.read_bytes(), source=str(p), max_insns=max_insns)
