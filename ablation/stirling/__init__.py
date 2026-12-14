"""Pure-stdlib Stirling TSComp, InstallShield 3.x Z, and PKWARE DCL unpackers."""
from __future__ import annotations

from .dcl import DEFAULT_MAX_OUTPUT, StirlingError, dcl_explode
from .installshield_z import (
    ISZ_MAGIC,
    InstallShieldZArchive,
    IszDirectory,
    IszMember,
    IszVolume,
    extract_installshield_z,
    parse_installshield_z,
    read_installshield_z,
)
from .tscomp import (
    TSCOMP_MAGIC,
    TsCompArchive,
    extract_tscomp,
    parse_tscomp,
    read_tscomp,
)

__all__ = [
    "DEFAULT_MAX_OUTPUT",
    "ISZ_MAGIC",
    "TSCOMP_MAGIC",
    "InstallShieldZArchive",
    "IszDirectory",
    "IszMember",
    "IszVolume",
    "StirlingError",
    "TsCompArchive",
    "dcl_explode",
    "extract_installshield_z",
    "extract_tscomp",
    "parse_installshield_z",
    "parse_tscomp",
    "read_installshield_z",
    "read_tscomp",
]
