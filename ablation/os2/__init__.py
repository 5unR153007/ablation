"""Dependency-free OS/2 1.x NE, OS/2 2.x LX, and IBM SaveDskF static format parsers."""

from .lx import (
    LxEntry,
    LxError,
    LxFixup,
    LxImage,
    LxObject,
    LxPage,
    parse_lx,
    read_lx,
)
from .ne import (
    NeError,
    NeExport,
    NeImage,
    NeRelocation,
    NeSegment,
    parse_ne,
    read_ne,
    resolve_cross_module_imports,
)
from .ordinals import (
    OS2_SYSTEM_ORDINALS,
    OrdinalResolution,
    Os2ExportIndex,
    resolve_lx_imports,
)
from .savedskf import (
    Fat12Entry,
    SaveDskFError,
    SaveDskFImage,
    extract_savedskf_files,
    inspect_embedded_binaries,
    parse_savedskf,
    read_file_bytes,
    read_savedskf,
)

__all__ = [
    "Fat12Entry",
    "LxEntry",
    "LxError",
    "LxFixup",
    "LxImage",
    "LxObject",
    "LxPage",
    "NeError",
    "NeExport",
    "NeImage",
    "NeRelocation",
    "NeSegment",
    "OS2_SYSTEM_ORDINALS",
    "OrdinalResolution",
    "Os2ExportIndex",
    "SaveDskFError",
    "SaveDskFImage",
    "extract_savedskf_files",
    "inspect_embedded_binaries",
    "parse_lx",
    "parse_ne",
    "parse_savedskf",
    "read_file_bytes",
    "read_lx",
    "read_ne",
    "read_savedskf",
    "resolve_cross_module_imports",
    "resolve_lx_imports",
]
