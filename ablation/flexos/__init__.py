"""Pure-stdlib IBM 4690 / FlexOS POS static format package."""
from __future__ import annotations

from .cmd286 import (
    GROUP_TYPE_NAMES,
    FlexOs286Error,
    FlexOs286Image,
    FlexOsFixup,
    FlexOsGroup,
    FlexOsRllSymbol,
    is_flexos_286,
    parse_flexos_286,
    read_flexos_286,
)
from .dat import (
    DAT_MAGIC_PACKED,
    DAT_MAGIC_PLAIN,
    DEFAULT_MAX_FILES,
    DEFAULT_MAX_OUTPUT,
    BoundedSubStream,
    FlexOsDatArchive,
    FlexOsDatError,
    FlexOsDatMember,
    extract_4690_dat,
    is_4690_dat,
    parse_4690_dat,
    parse_4690_dat_stream,
)

__all__ = [
    "BoundedSubStream",
    "DAT_MAGIC_PACKED",
    "DAT_MAGIC_PLAIN",
    "DEFAULT_MAX_FILES",
    "DEFAULT_MAX_OUTPUT",
    "FlexOs286Error",
    "FlexOs286Image",
    "FlexOsDatArchive",
    "FlexOsDatError",
    "FlexOsDatMember",
    "FlexOsFixup",
    "FlexOsGroup",
    "FlexOsRllSymbol",
    "GROUP_TYPE_NAMES",
    "extract_4690_dat",
    "is_4690_dat",
    "is_flexos_286",
    "parse_4690_dat",
    "parse_4690_dat_stream",
    "parse_flexos_286",
    "read_flexos_286",
]
