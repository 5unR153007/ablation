"""Pure-stdlib flat real-mode x86-16 / NEC V25 / 80186 reset-vector ROM analyzer.

Parses top-of-1MiB embedded ROM images (such as IBM 7526 NEC V25 and IBM 7527
128 KB terminal adapter firmware) carrying the x86-16 hardware reset vector at
``len - 16`` (physical ``0xFFFF0``, ``jmp far CS:IP``), extracts banners and
architecture markers, computes checksums, and disassembles entry sequences.
"""
from __future__ import annotations

import hashlib
import re
import struct
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Optional, Tuple, Union

from .option_rom import RomFormatError

_PRINTABLE_RUN_RE = re.compile(rb"[ -~]{12,120}")


@dataclass(frozen=True)
class X86ResetVector:
    file_offset: int
    opcode: int
    kind: str
    target_cs: Optional[int]
    target_ip: Optional[int]
    target_phys_addr: Optional[int]
    target_file_offset: Optional[int]
    raw_hex: str

    def to_dict(self) -> Dict[str, object]:
        return {
            "file_offset": f"0x{self.file_offset:x}",
            "opcode": f"0x{self.opcode:02x}",
            "kind": self.kind,
            "target_cs": f"0x{self.target_cs:04x}" if self.target_cs is not None else None,
            "target_ip": f"0x{self.target_ip:04x}" if self.target_ip is not None else None,
            "target_phys_addr": (
                f"0x{self.target_phys_addr:05x}" if self.target_phys_addr is not None else None
            ),
            "target_file_offset": (
                f"0x{self.target_file_offset:x}" if self.target_file_offset is not None else None
            ),
            "raw_hex": self.raw_hex,
        }


@dataclass(frozen=True)
class X86RealModeRom:
    source: str
    file_size: int
    sha256: str
    rom_base_phys: int
    reset_vector: X86ResetVector
    banner: str
    cpu_hints: Tuple[str, ...]
    sum8: int
    sum8_excluding_last: int
    sum16_le: int
    sum16_be: int
    last_two_bytes_hex: str
    ibm_7527_checksum_valid: bool
    reset_target_disasm: Tuple[str, ...]
    offset0_disasm: Tuple[str, ...]

    def to_dict(self) -> Dict[str, object]:
        return {
            "source": self.source,
            "format": "x86_16_reset_vector_rom",
            "arch": "x86_16",
            "file_size": self.file_size,
            "sha256": self.sha256,
            "rom_base_phys": f"0x{self.rom_base_phys:05x}",
            "reset_vector": self.reset_vector.to_dict(),
            "banner": self.banner,
            "cpu_hints": list(self.cpu_hints),
            "checksums": {
                "sum8": f"0x{self.sum8:02x}",
                "sum8_excluding_last": f"0x{self.sum8_excluding_last:02x}",
                "sum16_le": f"0x{self.sum16_le:04x}",
                "sum16_be": f"0x{self.sum16_be:04x}",
                "last_two_bytes": self.last_two_bytes_hex,
                "ibm_7527_sum8_minus_last_zero": self.ibm_7527_checksum_valid,
            },
            "reset_target_disasm": list(self.reset_target_disasm),
            "offset0_disasm": list(self.offset0_disasm),
        }


def is_x86_reset_vector_rom(data: bytes) -> bool:
    """Return True if *data* is a power-of-2 real-mode ROM (32KB..512KB) with an x86-16 reset jump."""
    n = len(data)
    if n not in (32768, 65536, 131072, 262144, 524288):
        return False
    op = data[n - 16]
    if op == 0xEA:  # jmp far ptr16:16
        ip, cs = struct.unpack_from("<HH", data, n - 15)
        phys = ((cs << 4) + ip) & 0xFFFFF
        base = 0x100000 - n
        return base <= phys < 0x100000
    if op in (0xE9, 0xEB):
        return True
    return False


def disassemble_x86_16(data: bytes, file_offset: int, base_ip: int, *, max_insns: int = 16) -> List[str]:
    """Disassemble up to *max_insns* x86-16 instructions starting at *file_offset*."""
    if file_offset < 0 or file_offset >= len(data):
        return []
    chunk = data[file_offset : min(len(data), file_offset + max_insns * 8)]
    try:
        import capstone

        md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_16)
        out: List[str] = []
        for ins in md.disasm(chunk, base_ip):
            out.append(f"0x{ins.address:04x}: {ins.mnemonic} {ins.op_str}".strip())
            if len(out) >= max_insns:
                break
        return out
    except Exception:
        return [f"0x{base_ip:04x}: .bytes {chunk[:16].hex()}"]


def parse_x86_rom(data: bytes, *, source: str = "<memory>", max_insns: int = 12) -> X86RealModeRom:
    """Parse a flat real-mode x86-16 / NEC V25 ROM image."""
    if not is_x86_reset_vector_rom(data):
        raise RomFormatError(
            f"{source}: not a recognized 32KB..512KB x86-16 reset-vector ROM (size={len(data)})"
        )

    n = len(data)
    rom_base = 0x100000 - n
    vec_off = n - 16
    op = data[vec_off]
    cs: Optional[int] = None
    ip: Optional[int] = None
    phys: Optional[int] = None
    target_off: Optional[int] = None
    kind = "unknown"

    if op == 0xEA:
        ip, cs = struct.unpack_from("<HH", data, vec_off + 1)
        phys = ((cs << 4) + ip) & 0xFFFFF
        if rom_base <= phys < 0x100000:
            target_off = phys - rom_base
        kind = "jmp_far"
    elif op == 0xE9:
        rel = struct.unpack_from("<h", data, vec_off + 1)[0]
        cs = 0xF000
        ip = (0xFFF3 + rel) & 0xFFFF
        phys = ((cs << 4) + ip) & 0xFFFFF
        if rom_base <= phys < 0x100000:
            target_off = phys - rom_base
        kind = "jmp_near"
    elif op == 0xEB:
        rel = struct.unpack_from("<b", data, vec_off + 1)[0]
        cs = 0xF000
        ip = (0xFFF2 + rel) & 0xFFFF
        phys = ((cs << 4) + ip) & 0xFFFFF
        if rom_base <= phys < 0x100000:
            target_off = phys - rom_base
        kind = "jmp_short"

    rv = X86ResetVector(
        file_offset=vec_off,
        opcode=op,
        kind=kind,
        target_cs=cs,
        target_ip=ip,
        target_phys_addr=phys,
        target_file_offset=target_off,
        raw_hex=data[vec_off : vec_off + 16].hex(),
    )

    banner = ""
    head_runs = _PRINTABLE_RUN_RE.findall(data[:256])
    if head_runs:
        banner = head_runs[0].decode("ascii", errors="replace").strip()
    else:
        any_runs = _PRINTABLE_RUN_RE.findall(data[:8192])
        for run in any_runs:
            txt = run.decode("ascii", errors="replace").strip()
            if "IBM" in txt or "COPYRIGHT" in txt.upper():
                banner = txt
                break

    hints: List[str] = []
    low = data.lower()
    for tag, label in (
        (b"v25", "NEC V25 (8086/80186)"),
        (b"80186", "Intel 80186"),
        (b"80188", "Intel 80188"),
        (b"ibm corp", "IBM Firmware"),
        (b"dos", "DOS/Real-Mode Runtime"),
    ):
        if tag in low:
            hints.append(label)

    s8 = sum(data) & 0xFF
    s8_ex_last = sum(data[:-1]) & 0xFF
    s16_le = sum(struct.unpack(f"<{n // 2}H", data)) & 0xFFFF
    s16_be = sum(struct.unpack(f">{n // 2}H", data)) & 0xFFFF
    last2_hex = data[-2:].hex()
    is_7527_ck = (n == 131072) and (s8_ex_last == 0)

    target_dis = (
        tuple(disassemble_x86_16(data, target_off, ip or 0, max_insns=max_insns))
        if target_off is not None
        else ()
    )
    off0_dis = (
        tuple(disassemble_x86_16(data, 0, 0, max_insns=min(max_insns, 8)))
        if not head_runs
        else ()
    )

    return X86RealModeRom(
        source=source,
        file_size=n,
        sha256=hashlib.sha256(data).hexdigest(),
        rom_base_phys=rom_base,
        reset_vector=rv,
        banner=banner,
        cpu_hints=tuple(hints),
        sum8=s8,
        sum8_excluding_last=s8_ex_last,
        sum16_le=s16_le,
        sum16_be=s16_be,
        last_two_bytes_hex=last2_hex,
        ibm_7527_checksum_valid=is_7527_ck,
        reset_target_disasm=target_dis,
        offset0_disasm=off0_dis,
    )


def read_x86_rom(path: Union[str, Path], *, max_insns: int = 12) -> X86RealModeRom:
    """Read and parse a flat real-mode x86-16 ROM from *path*."""
    p = Path(path)
    if not p.is_file():
        raise RomFormatError(f"Not a regular file: {p}")
    return parse_x86_rom(p.read_bytes(), source=str(p), max_insns=max_insns)
