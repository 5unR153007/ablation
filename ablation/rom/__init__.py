"""Pure-stdlib PCI/PnP Option ROM and real-mode x86-16 embedded ROM analyzers."""
from __future__ import annotations

from .dos_mz import DosMzExecutable, is_dos_mz_exe, parse_dos_mz, read_dos_mz
from .dos_sys import DosSysDriverEntry, DosSysError, DosSysImage, is_dos_sys, open_dos_sys, parse_dos_sys
from .option_rom import (
    OPTION_ROM_SIGNATURE,
    PCIR_SIGNATURE,
    PNP_SIGNATURE,
    OptionRomBundle,
    OptionRomImage,
    PcirHeader,
    PnpHeader,
    RomFormatError,
    is_option_rom,
    parse_option_rom,
    read_option_rom,
)
from .x86_rom import (
    X86RealModeRom,
    X86ResetVector,
    disassemble_x86_16,
    is_x86_reset_vector_rom,
    parse_x86_rom,
    read_x86_rom,
)

__all__ = [
    "DosMzExecutable",
    "DosSysDriverEntry",
    "DosSysError",
    "DosSysImage",
    "OPTION_ROM_SIGNATURE",
    "PCIR_SIGNATURE",
    "PNP_SIGNATURE",
    "OptionRomBundle",
    "OptionRomImage",
    "PcirHeader",
    "PnpHeader",
    "RomFormatError",
    "X86RealModeRom",
    "X86ResetVector",
    "disassemble_x86_16",
    "is_dos_mz_exe",
    "is_dos_sys",
    "is_option_rom",
    "is_x86_reset_vector_rom",
    "open_dos_sys",
    "parse_dos_mz",
    "parse_dos_sys",
    "parse_option_rom",
    "parse_x86_rom",
    "read_dos_mz",
    "read_option_rom",
    "read_x86_rom",
]
