"""IBM z/OS multi-CSECT S/390 OMF static link-editor and IBMSecEx wrapper.

Thin ``modules/`` entry point delegating to pure-stdlib
:mod:`ablation.ibm_zos.linker`, :mod:`ablation.ibm_zos.smpe`, and
:mod:`ablation.ibm_zos.secex` (single source of truth).
"""
from __future__ import annotations

import os
from pathlib import Path
from typing import Dict, Optional, Union

from ablation.ibm_zos.errors import IbmZosError
from ablation.ibm_zos.linker import (
    MAX_LINKED_IMAGE_SIZE,
    LinkedCsect,
    LinkedObjectImage,
    LinkedRelocationRecord,
    link_object_decks,
    link_object_file,
    link_object_modules,
)
from ablation.ibm_zos.secex import (
    IBMSECEX_MAGIC,
    SecExHeader,
    SecExKeySlot,
    is_secex_header,
    parse_secex_header,
    read_secex_header,
    verify_p521_point,
)
from ablation.ibm_zos.smpe import is_smpe_stream, parse_smpe


class ZosOmfLinkerAnalyzer:
    """Convenience analyzer class for linking z/OS S/390 OMF decks and SMP/E PTFs."""

    def __init__(
        self,
        path: Union[str, Path],
        base_address: int = 0x10000,
        mod: Optional[str] = None,
    ):
        self.path = Path(path)
        self.base_address = base_address
        self.mod = mod

    @classmethod
    def from_path(
        cls,
        path: Union[str, Path],
        base_address: int = 0x10000,
        mod: Optional[str] = None,
    ) -> "ZosOmfLinkerAnalyzer":
        return cls(path, base_address=base_address, mod=mod)

    @classmethod
    def from_context(
        cls,
        ctx,
        base_address: int = 0x10000,
        mod: Optional[str] = None,
    ) -> "ZosOmfLinkerAnalyzer":
        return cls(ctx.path, base_address=base_address, mod=mod)

    def link(self) -> LinkedObjectImage:
        size = os.path.getsize(str(self.path))
        if size > MAX_LINKED_IMAGE_SIZE:
            raise IbmZosError(
                f"{self.path}: file size {size} exceeds {MAX_LINKED_IMAGE_SIZE} byte limit"
            )
        raw = self.path.read_bytes()
        if is_smpe_stream(raw):
            pkg = parse_smpe(raw, source_name=str(self.path))
            mods = []
            if self.mod:
                elem = pkg.find_mod(self.mod)
                if elem is None:
                    raise IbmZosError(f"++MOD {self.mod!r} not found in {self.path}")
                mods.extend(elem.object_modules)
                label = f"{self.path}:{elem.name}"
            else:
                for sm in pkg.sysmods:
                    for elem in sm.elements:
                        if elem.verb == "MOD" and elem.object_modules:
                            mods.extend(elem.object_modules)
                label = f"{self.path}:all_mods"
            return link_object_modules(
                mods, base_address=self.base_address, source_name=label
            )
        return link_object_decks(
            raw, base_address=self.base_address, source_name=str(self.path)
        )

    def summary(self) -> Dict[str, object]:
        return self.link().to_dict()


__all__ = [
    "IBMSECEX_MAGIC",
    "MAX_LINKED_IMAGE_SIZE",
    "LinkedCsect",
    "LinkedObjectImage",
    "LinkedRelocationRecord",
    "SecExHeader",
    "SecExKeySlot",
    "ZosOmfLinkerAnalyzer",
    "is_secex_header",
    "link_object_decks",
    "link_object_file",
    "link_object_modules",
    "parse_secex_header",
    "read_secex_header",
    "verify_p521_point",
]
