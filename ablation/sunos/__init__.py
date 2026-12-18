"""SunOS SPARC a.out analysis."""

from ablation.analyzers.sunos_aout import (
    AoutError,
    AoutHeader,
    AoutSymbol,
    AoutRelocation,
    AoutCall,
    AoutCallArgument,
    MAGIC_SPARC_DYN_NMAGIC,
    MAGIC_SPARC_DYN_OMAGIC,
    MAGIC_SPARC_DYN_ZMAGIC,
    MAGIC_SPARC_NMAGIC,
    MAGIC_SPARC_OMAGIC,
    MAGIC_SPARC_ZMAGIC,
    SUPPORTED_SPARC_MAGICS,
    SunosAout,
    is_sunos_sparc_aout,
    parse_aout,
    read_aout,
    render_calls,
    render_dispatch,
)

__all__ = [
    "AoutError", "AoutHeader", "AoutSymbol", "AoutRelocation", "AoutCall",
    "AoutCallArgument", "MAGIC_SPARC_DYN_NMAGIC", "MAGIC_SPARC_DYN_OMAGIC",
    "MAGIC_SPARC_DYN_ZMAGIC", "MAGIC_SPARC_NMAGIC", "MAGIC_SPARC_OMAGIC",
    "MAGIC_SPARC_ZMAGIC", "SUPPORTED_SPARC_MAGICS", "SunosAout",
    "is_sunos_sparc_aout", "parse_aout", "read_aout", "render_calls",
    "render_dispatch",
]
