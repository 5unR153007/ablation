"""Ablation optional and platform-specific analysis modules.

Import standalone analysis modules directly, for example::

    from modules.go_binary_re import GoBinaryAnalyzer
    from modules.bff_decompressor import BFFDecompressor
    from modules.tandem_pak_analyzer import TandemPakAnalyzer
    from modules.rom_format_analyzer import RomFormatAnalyzer
    from modules.xar_pkg_analyzer import XarPkgAnalyzer
    from modules.zos_omf_linker import ZosOmfLinkerAnalyzer

Canonical pure-stdlib multi-platform format engines also live under the
``ablation`` package (``ablation.aix``, ``ablation.tandem``, ``ablation.rom``,
``ablation.parsers.xar``, ``ablation.ibm_zos``, ``ablation.powerfw``,
``ablation.alpha``, ``ablation.vms``, ``ablation.dynix``, ``ablation.flexos``,
``ablation.stirling``, ``ablation.hpux``, and ``ablation.os2``).
"""
from __future__ import annotations

__all__ = [
    "bff_decompressor",
    "rom_format_analyzer",
    "tandem_pak_analyzer",
    "xar_pkg_analyzer",
    "zos_omf_linker",
]
