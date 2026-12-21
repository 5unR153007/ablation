"""Pure-stdlib Sequent DYNIX/ptx and SVR3 i386 COFF (``0x0154`` / ``0x014C``) parser.

Parses 20-byte ``FILHDR``, 28-byte ``AOUTHDR`` (``OMAGIC``, ``NMAGIC``,
``ZMAGIC``, ``SHMAGIC``), 40-byte ``SCNHDR`` (including ``/N`` long section
names via the COFF string table), 18-byte ``SYMENT`` with ``AUXENT`` skipping,
10-byte ``RELOC`` records, ``.comment`` RCS/SCCS version strings, and
``.lib`` shared-library path lists.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
from pathlib import Path
import struct
from typing import Optional, Union

I386_SEQUENT_MAGIC = 0x0154
I386_SYSV_MAGIC = 0x014C
COFF_MAGICS = {
    I386_SEQUENT_MAGIC: "I386_SEQUENT_MAGIC",
    I386_SYSV_MAGIC: "I386_SYSV_MAGIC",
}

OMAGIC = 0x0107
NMAGIC = 0x0108
ZMAGIC = 0x010B
SHMAGIC = 0x0123  # octal 0443 SVR3 shared library

AOUT_MAGIC_NAMES = {
    OMAGIC: "OMAGIC",
    NMAGIC: "NMAGIC",
    ZMAGIC: "ZMAGIC",
    SHMAGIC: "SHMAGIC",
}

STYP_REG = 0x0000
STYP_DSECT = 0x0001
STYP_NOLOAD = 0x0002
STYP_GROUP = 0x0004
STYP_PAD = 0x0008
STYP_COPY = 0x0010
STYP_TEXT = 0x0020
STYP_DATA = 0x0040
STYP_BSS = 0x0080
STYP_INFO = 0x0200
STYP_OVER = 0x0400
STYP_LIB = 0x0800

F_RELFLG = 0x0001
F_EXEC = 0x0002
F_LNNO = 0x0004
F_LSYMS = 0x0008
F_AR32WR = 0x0100

C_NULL = 0
C_AUTO = 1
C_EXT = 2
C_STAT = 3
C_REG = 4
C_EXTDEF = 5
C_LABEL = 6
C_ULABEL = 7
C_MOS = 8
C_ARG = 9
C_STRTAG = 10
C_MOU = 11
C_UNTAG = 12
C_TPDEF = 13
C_USTATIC = 14
C_ENTAG = 15
C_MOE = 16
C_REGPARM = 17
C_FIELD = 18
C_BLOCK = 100
C_FCN = 101
C_EOS = 102
C_FILE = 103

MAX_COFF_SECTIONS = 4096
MAX_COFF_SYMBOLS = 500_000
MAX_COFF_RELOCS = 500_000


class DynixCoffError(ValueError):
    """Raised when an i386 COFF binary is malformed or truncated."""


@dataclass(frozen=True)
class CoffSection:
    """Single parsed 40-byte COFF ``SCNHDR`` and its section bytes."""

    name: str
    paddr: int
    vaddr: int
    size: int
    scnptr: int
    relptr: int
    lnnoptr: int
    nreloc: int
    nlnno: int
    flags: int
    data: bytes

    @property
    def is_text(self) -> bool:
        return bool(self.flags & STYP_TEXT)

    @property
    def is_data(self) -> bool:
        return bool(self.flags & STYP_DATA)

    @property
    def is_bss(self) -> bool:
        return bool(self.flags & STYP_BSS)

    @property
    def is_info(self) -> bool:
        return bool(self.flags & STYP_INFO) or self.name == ".comment"

    @property
    def is_lib(self) -> bool:
        return bool(self.flags & STYP_LIB) or self.name == ".lib"

    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "paddr": self.paddr,
            "vaddr": self.vaddr,
            "size": self.size,
            "scnptr": self.scnptr,
            "relptr": self.relptr,
            "lnnoptr": self.lnnoptr,
            "nreloc": self.nreloc,
            "nlnno": self.nlnno,
            "flags": self.flags,
            "flags_hex": f"0x{self.flags:04x}",
            "data_bytes": len(self.data),
        }


@dataclass(frozen=True)
class CoffSymbol:
    """Single parsed 18-byte COFF ``SYMENT`` symbol record."""

    index: int
    name: str
    value: int
    scnum: int
    sym_type: int
    sclass: int
    numaux: int

    @property
    def is_external(self) -> bool:
        return self.sclass in (C_EXT, C_EXTDEF)

    @property
    def is_function(self) -> bool:
        # COFF derived type DT_FCN == 2 in bits [5:4] -> (sym_type & 0x30) == 0x20
        return (self.sym_type & 0x30) == 0x20

    @property
    def is_undefined(self) -> bool:
        return self.scnum == 0

    def to_dict(self) -> dict:
        return {
            "index": self.index,
            "name": self.name,
            "value": self.value,
            "value_hex": f"0x{self.value:08x}",
            "scnum": self.scnum,
            "sym_type": self.sym_type,
            "sclass": self.sclass,
            "numaux": self.numaux,
            "is_external": self.is_external,
            "is_function": self.is_function,
            "is_undefined": self.is_undefined,
        }


@dataclass(frozen=True)
class CoffReloc:
    """Single parsed 10-byte COFF ``RELOC`` entry."""

    vaddr: int
    symndx: int
    rtype: int

    def to_dict(self) -> dict:
        return {
            "vaddr": self.vaddr,
            "vaddr_hex": f"0x{self.vaddr:08x}",
            "symndx": self.symndx,
            "rtype": self.rtype,
        }


@dataclass(frozen=True)
class DynixCoffImage:
    """Parsed Sequent DYNIX/ptx or SVR3 i386 COFF binary image."""

    source: str
    sha256: str
    machine: str
    magic: int
    aout_magic: Optional[int]
    entry_va: int
    text_start: int
    data_start: int
    bss_start: int
    flags: int
    timestamp: int
    sections: tuple[CoffSection, ...]
    symbols: tuple[CoffSymbol, ...]
    relocations: tuple[CoffReloc, ...]
    comment_strings: tuple[str, ...]
    lib_paths: tuple[str, ...]
    size_bytes: int = 0

    @property
    def magic_name(self) -> str:
        return COFF_MAGICS.get(self.magic, f"0x{self.magic:04x}")

    @property
    def aout_magic_name(self) -> Optional[str]:
        if self.aout_magic is None:
            return None
        return AOUT_MAGIC_NAMES.get(self.aout_magic, f"0x{self.aout_magic:04x}")

    @property
    def stripped(self) -> bool:
        return len(self.symbols) == 0

    @property
    def timestamp_iso(self) -> Optional[str]:
        if self.timestamp <= 0:
            return None
        return datetime.fromtimestamp(self.timestamp, tz=timezone.utc).isoformat()

    def get_section(self, name: str) -> Optional[CoffSection]:
        for sec in self.sections:
            if sec.name == name:
                return sec
        return None

    def to_dict(self, *, full: bool = False) -> dict:
        payload: dict = {
            "source": self.source,
            "sha256": self.sha256,
            "format": "coff_i386",
            "machine": self.machine,
            "magic": self.magic,
            "magic_hex": f"0x{self.magic:04x}",
            "magic_name": self.magic_name,
            "aout_magic": self.aout_magic,
            "aout_magic_hex": f"0x{self.aout_magic:04x}" if self.aout_magic is not None else None,
            "aout_magic_name": self.aout_magic_name,
            "entry_va": self.entry_va,
            "entry_va_hex": f"0x{self.entry_va:08x}",
            "text_start": self.text_start,
            "data_start": self.data_start,
            "bss_start": self.bss_start,
            "flags": self.flags,
            "flags_hex": f"0x{self.flags:04x}",
            "timestamp": self.timestamp,
            "timestamp_iso": self.timestamp_iso,
            "stripped": self.stripped,
            "size_bytes": self.size_bytes,
            "section_count": len(self.sections),
            "symbol_count": len(self.symbols),
            "relocation_count": len(self.relocations),
            "comment_count": len(self.comment_strings),
            "lib_paths": list(self.lib_paths),
            "section_names": [s.name for s in self.sections],
        }
        if full:
            payload["sections"] = [s.to_dict() for s in self.sections]
            payload["symbols"] = [s.to_dict() for s in self.symbols]
            payload["relocations"] = [r.to_dict() for r in self.relocations]
            payload["comment_strings"] = list(self.comment_strings)
        return payload


def is_i386_coff(data: Union[bytes, bytearray, memoryview]) -> bool:
    """Return True when ``data`` looks like a valid Sequent/SVR3 i386 COFF binary."""
    if len(data) < 20:
        return False
    f_magic, f_nscns, _tim, _symptr, _nsyms, f_opthdr, _flags = struct.unpack_from("<HHIIIHH", data, 0)
    if f_magic not in COFF_MAGICS:
        return False
    if f_nscns < 1 or f_nscns > MAX_COFF_SECTIONS:
        return False
    if f_opthdr != 0 and f_opthdr < 28:
        return False
    return 20 + f_opthdr + f_nscns * 40 <= len(data)


def _read_strtab_entry(strtab: bytes, offset: int) -> Optional[str]:
    if offset < 4 or offset >= len(strtab):
        return None
    end = strtab.find(b"\x00", offset)
    if end == -1:
        end = len(strtab)
    return strtab[offset:end].decode("utf-8", errors="replace")


def _decode_section_name(raw_name: bytes, strtab: bytes) -> str:
    stripped = raw_name.split(b"\x00", 1)[0]
    if stripped.startswith(b"/") and len(stripped) > 1 and stripped[1:].isdigit() and strtab:
        off = int(stripped[1:].decode("ascii"))
        resolved = _read_strtab_entry(strtab, off)
        if resolved is not None:
            return resolved
    return stripped.decode("utf-8", errors="replace")


def _decode_symbol_name(raw_name: bytes, strtab: bytes) -> str:
    n_zeroes, n_offset = struct.unpack_from("<II", raw_name, 0)
    if n_zeroes == 0:
        resolved = _read_strtab_entry(strtab, n_offset)
        if resolved is not None:
            return resolved
        return f"<strtab+{n_offset}>"
    return raw_name.split(b"\x00", 1)[0].decode("utf-8", errors="replace")


def _parse_comment_strings(payload: bytes) -> list[str]:
    out: list[str] = []
    for chunk in payload.split(b"\x00"):
        if not chunk:
            continue
        text = chunk.decode("utf-8", errors="replace")
        if text:
            out.append(text)
    return out


def _parse_lib_paths(payload: bytes) -> list[str]:
    """Parse SVR3 COFF ``.lib`` shared library path table."""
    paths: list[str] = []
    pos = 0
    n = len(payload)
    # Standard SVR3 .lib entry: <II (total_words, path_offset_words) + NUL-terminated path
    while pos + 8 <= n:
        total_words, path_off_words = struct.unpack_from("<II", payload, pos)
        if (
            total_words >= 3
            and path_off_words >= 2
            and path_off_words < total_words
            and pos + total_words * 4 <= n
        ):
            rec = payload[pos : pos + total_words * 4]
            raw_path = rec[path_off_words * 4 :]
            path_str = raw_path.split(b"\x00", 1)[0].decode("utf-8", errors="replace")
            if path_str:
                paths.append(path_str)
            pos += total_words * 4
        else:
            break
    if pos == n or paths:
        return paths

    # Fallback: NUL-delimited path strings
    for chunk in payload.split(b"\x00"):
        text = chunk.decode("utf-8", errors="replace").strip()
        if text:
            paths.append(text)
    return paths


def parse_i386_coff(
    data: Union[bytes, bytearray, memoryview],
    source: str = "<bytes>",
) -> DynixCoffImage:
    """Parse a Sequent DYNIX/ptx (``0x0154``) or SVR3 (``0x014C``) i386 COFF binary."""
    buf = bytes(data) if not isinstance(data, bytes) else data
    n = len(buf)
    if n < 20:
        raise DynixCoffError(f"{source}: input too short ({n} bytes) for COFF FILHDR")

    f_magic, f_nscns, f_timdat, f_symptr, f_nsyms, f_opthdr, f_flags = struct.unpack_from(
        "<HHIIIHH", buf, 0
    )
    if f_magic not in COFF_MAGICS:
        raise DynixCoffError(
            f"{source}: unsupported COFF magic 0x{f_magic:04x} (expected 0x0154 or 0x014C)"
        )
    if f_nscns < 1 or f_nscns > MAX_COFF_SECTIONS:
        raise DynixCoffError(f"{source}: invalid COFF section count {f_nscns}")
    if f_opthdr != 0 and f_opthdr < 28:
        raise DynixCoffError(f"{source}: invalid COFF optional header size {f_opthdr}")

    scn_table_off = 20 + f_opthdr
    scn_table_end = scn_table_off + f_nscns * 40
    if scn_table_end > n:
        raise DynixCoffError(
            f"{source}: COFF section table ({scn_table_end} B) exceeds input size ({n} B)"
        )

    aout_magic: Optional[int] = None
    entry_va = 0
    text_start = 0
    data_start = 0
    dsize = 0
    if f_opthdr >= 28:
        aout_magic, _vstamp, _tsize, dsize, _bsize, entry_va, text_start, data_start = (
            struct.unpack_from("<HHIIIIII", buf, 20)
        )

    # Locate optional symbol table and string table first so /N section names resolve
    strtab = b""
    if f_symptr != 0 or f_nsyms != 0:
        if f_nsyms > MAX_COFF_SYMBOLS:
            raise DynixCoffError(f"{source}: COFF symbol count {f_nsyms} exceeds limit")
        sym_end = f_symptr + f_nsyms * 18
        if f_symptr < 20 or sym_end > n:
            raise DynixCoffError(
                f"{source}: COFF symbol table [0x{f_symptr:x}..0x{sym_end:x}] out of bounds ({n})"
            )
        if sym_end + 4 <= n:
            strtab_sz = struct.unpack_from("<I", buf, sym_end)[0]
            if strtab_sz >= 4:
                strtab_end = min(n, sym_end + strtab_sz)
                strtab = buf[sym_end:strtab_end]

    sections: list[CoffSection] = []
    relocations: list[CoffReloc] = []
    comment_strings: list[str] = []
    lib_paths: list[str] = []
    bss_va: Optional[int] = None

    for idx in range(f_nscns):
        off = scn_table_off + idx * 40
        (
            raw_name,
            paddr,
            vaddr,
            size,
            scnptr,
            relptr,
            lnnoptr,
            nreloc,
            nlnno,
            sflags,
        ) = struct.unpack_from("<8sIIIIIIHHI", buf, off)
        sec_name = _decode_section_name(raw_name, strtab)

        sec_data = b""
        is_bss = bool(sflags & STYP_BSS)
        if not is_bss and scnptr != 0 and size > 0:
            if scnptr + size > n:
                raise DynixCoffError(
                    f"{source}: section {sec_name!r} extent [0x{scnptr:x}..0x{scnptr + size:x}] exceeds input ({n})"
                )
            sec_data = buf[scnptr : scnptr + size]

        if is_bss and bss_va is None:
            bss_va = vaddr

        if relptr != 0 and nreloc > 0:
            if len(relocations) + nreloc > MAX_COFF_RELOCS:
                raise DynixCoffError(f"{source}: COFF relocation count exceeds limit")
            rel_end = relptr + nreloc * 10
            if rel_end > n:
                raise DynixCoffError(
                    f"{source}: section {sec_name!r} relocations [0x{relptr:x}..0x{rel_end:x}] out of bounds ({n})"
                )
            for r_i in range(nreloc):
                rv, rsym, rtype = struct.unpack_from("<IIH", buf, relptr + r_i * 10)
                relocations.append(CoffReloc(vaddr=rv, symndx=rsym, rtype=rtype))

        sec = CoffSection(
            name=sec_name,
            paddr=paddr,
            vaddr=vaddr,
            size=size,
            scnptr=scnptr,
            relptr=relptr,
            lnnoptr=lnnoptr,
            nreloc=nreloc,
            nlnno=nlnno,
            flags=sflags,
            data=sec_data,
        )
        sections.append(sec)

        if sec.is_info and sec_data:
            comment_strings.extend(_parse_comment_strings(sec_data))
        if sec.is_lib and sec_data:
            lib_paths.extend(_parse_lib_paths(sec_data))

    symbols: list[CoffSymbol] = []
    if f_symptr != 0 and f_nsyms > 0:
        sym_idx = 0
        while sym_idx < f_nsyms:
            soff = f_symptr + sym_idx * 18
            raw_sym_name, s_val, s_scnum, s_type, s_sclass, s_numaux = struct.unpack_from(
                "<8sIhHBB", buf, soff
            )
            if sym_idx + 1 + s_numaux > f_nsyms:
                raise DynixCoffError(
                    f"{source}: COFF symbol {sym_idx} numaux={s_numaux} overflows symbol table ({f_nsyms})"
                )
            sym_name = _decode_symbol_name(raw_sym_name, strtab)
            symbols.append(
                CoffSymbol(
                    index=sym_idx,
                    name=sym_name,
                    value=s_val,
                    scnum=s_scnum,
                    sym_type=s_type,
                    sclass=s_sclass,
                    numaux=s_numaux,
                )
            )
            sym_idx += 1 + s_numaux

    if bss_va is not None:
        bss_start = bss_va
    elif f_opthdr >= 28:
        bss_start = data_start + dsize
    else:
        bss_start = 0

    if text_start == 0:
        for sec in sections:
            if sec.is_text and sec.vaddr != 0:
                text_start = sec.vaddr
                break

    machine = "i386-sequent" if f_magic == I386_SEQUENT_MAGIC else "i386-sysv"
    sha = hashlib.sha256(buf).hexdigest()

    return DynixCoffImage(
        source=source,
        sha256=sha,
        machine=machine,
        magic=f_magic,
        aout_magic=aout_magic,
        entry_va=entry_va,
        text_start=text_start,
        data_start=data_start,
        bss_start=bss_start,
        flags=f_flags,
        timestamp=f_timdat,
        sections=tuple(sections),
        symbols=tuple(symbols),
        relocations=tuple(relocations),
        comment_strings=tuple(comment_strings),
        lib_paths=tuple(lib_paths),
        size_bytes=n,
    )


def read_i386_coff(path: Union[str, Path]) -> DynixCoffImage:
    """Read and parse an i386 COFF binary file from disk."""
    p = Path(path)
    if not p.is_file():
        raise DynixCoffError(f"Not a regular file: {p}")
    return parse_i386_coff(p.read_bytes(), source=str(p))
