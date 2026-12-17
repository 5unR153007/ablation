"""PCI/PnP Option ROM and real-mode x86-16 reset-vector ROM analyzer wrapper.

Thin ``modules/`` entry point delegating to pure-stdlib :mod:`ablation.rom`
(single source of truth).
"""
from __future__ import annotations

import os
from pathlib import Path
from typing import Dict, Union

_MAX_ROM_BYTES = 64 * 1024 * 1024

from ablation.rom import (
    OPTION_ROM_SIGNATURE,
    PCIR_SIGNATURE,
    PNP_SIGNATURE,
    OptionRomBundle,
    OptionRomImage,
    PcirHeader,
    PnpHeader,
    RomFormatError,
    X86RealModeRom,
    X86ResetVector,
    disassemble_x86_16,
    is_option_rom,
    is_x86_reset_vector_rom,
    parse_option_rom,
    parse_x86_rom,
    read_option_rom,
    read_x86_rom,
)


class RomFormatAnalyzer:
    """Convenience analyzer class for PCI/PnP Option ROMs and x86-16 ROMs."""

    def __init__(self, path: Union[str, Path]):
        self.path = Path(path)

    @classmethod
    def from_path(cls, path: Union[str, Path]) -> "RomFormatAnalyzer":
        return cls(path)

    @classmethod
    def from_context(cls, ctx) -> "RomFormatAnalyzer":
        return cls(ctx.path)

    def inspect(self) -> Dict[str, object]:
        size = os.path.getsize(str(self.path))
        if size > _MAX_ROM_BYTES:
            raise RomFormatError(
                f"{self.path}: file size {size} exceeds {_MAX_ROM_BYTES} byte limit"
            )
        data = self.path.read_bytes()
        if is_option_rom(data):
            return parse_option_rom(data, source=str(self.path)).to_dict()
        if is_x86_reset_vector_rom(data):
            return parse_x86_rom(data, source=str(self.path)).to_dict()
        raise RomFormatError(
            f"{self.path}: unrecognized ROM format (neither Option ROM nor x86-16 reset-vector ROM)"
        )


__all__ = [
    "OPTION_ROM_SIGNATURE",
    "PCIR_SIGNATURE",
    "PNP_SIGNATURE",
    "OptionRomBundle",
    "OptionRomImage",
    "PcirHeader",
    "PnpHeader",
    "RomFormatAnalyzer",
    "RomFormatError",
    "X86RealModeRom",
    "X86ResetVector",
    "disassemble_x86_16",
    "is_option_rom",
    "is_x86_reset_vector_rom",
    "parse_option_rom",
    "parse_x86_rom",
    "read_option_rom",
    "read_x86_rom",
]
