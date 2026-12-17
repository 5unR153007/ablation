"""Pure-stdlib Tandem NonStop Code 700 (TNS/R MIPS32-BE ELF), Code 100 (TNS Binder), and Code 101 (EDIT) analyzers."""
from __future__ import annotations

import hashlib
import re
import struct
from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple

from .pak import TandemPakError

_ASCII_RUN_RE = re.compile(rb"[A-Za-z0-9_.$:/-]{5,80}")
_TANDEM_STAMP_RE = re.compile(rb"T[0-9]{4}[A-Z][0-9]{2}")

_TNS_CODE_SPACE_STRIDE = 0x20000  # 128 KiB (64K 16-bit instruction words per TNS code space)
_TNS_MAX_CODE_SPACES = 64
_TNS_MAX_PEPS_PER_SPACE = 512
_TNS_MAX_SYMBOLS = 100_000

_ELF_TYPES = {
    0: "ET_NONE",
    1: "ET_REL",
    2: "ET_EXEC",
    3: "ET_DYN",
    4: "ET_CORE",
}

_ELF_MACHINES = {
    8: "EM_MIPS",
    50: "EM_IA_64",
    62: "EM_X86_64",
}

_SHT_NAMES = {
    0: "SHT_NULL",
    1: "SHT_PROGBITS",
    2: "SHT_SYMTAB",
    3: "SHT_STRTAB",
    4: "SHT_RELA",
    6: "SHT_DYNAMIC",
    8: "SHT_NOBITS",
    9: "SHT_REL",
    11: "SHT_DYNSYM",
}


@dataclass(frozen=True)
class TnsrElfSection:
    index: int
    name: str
    sh_type: int
    sh_type_name: str
    flags: int
    addr: int
    offset: int
    size: int

    def to_dict(self) -> Dict[str, object]:
        return {
            "index": self.index,
            "name": self.name,
            "type": self.sh_type_name,
            "flags": f"0x{self.flags:x}",
            "addr": f"0x{self.addr:x}",
            "offset": f"0x{self.offset:x}",
            "size": self.size,
        }


@dataclass(frozen=True)
class TnsrElfSummary:
    """Static summary of a Tandem NonStop Code 700 TNS/R MIPS32-BE ELF object."""

    source: str
    file_size: int
    sha256: str
    elf_class: str
    endian: str
    elf_type: str
    machine: str
    entry: int
    phnum: int
    shnum: int
    sections: Tuple[TnsrElfSection, ...]
    symtab_count: int
    dynsym_count: int
    defined_func_count: int
    sample_functions: Tuple[str, ...]
    text_bytes: int
    mips_instruction_words: int

    def to_dict(self) -> Dict[str, object]:
        return {
            "source": self.source,
            "format": "tandem_tnsr_code700_elf",
            "file_size": self.file_size,
            "sha256": self.sha256,
            "elf_class": self.elf_class,
            "endian": self.endian,
            "elf_type": self.elf_type,
            "machine": self.machine,
            "entry": f"0x{self.entry:x}",
            "phnum": self.phnum,
            "shnum": self.shnum,
            "text_bytes": self.text_bytes,
            "mips_instruction_words": self.mips_instruction_words,
            "symtab_count": self.symtab_count,
            "dynsym_count": self.dynsym_count,
            "defined_func_count": self.defined_func_count,
            "sample_functions": list(self.sample_functions),
            "sections": [s.to_dict() for s in self.sections],
        }


@dataclass(frozen=True)
class TnsCodeSpace:
    index: int
    file_offset: int
    pep_count: int
    sample_peps: Tuple[int, ...]

    def to_dict(self) -> Dict[str, object]:
        return {
            "index": self.index,
            "file_offset": f"0x{self.file_offset:x}",
            "pep_count": self.pep_count,
            "sample_peps": [f"0x{w:04x}" for w in self.sample_peps],
        }


@dataclass(frozen=True)
class TnsDefinedProcedure:
    name: str
    code_space: int
    pep_index: int
    entry_word_addr: int
    word_length: int
    ref_count: int
    pep_verified: bool

    def to_dict(self) -> Dict[str, object]:
        return {
            "name": self.name,
            "code_space": self.code_space,
            "pep_index": self.pep_index,
            "entry_word_addr": f"0x{self.entry_word_addr:04x}",
            "word_length": self.word_length,
            "ref_count": self.ref_count,
            "pep_verified": self.pep_verified,
        }


@dataclass(frozen=True)
class TnsExternalSymbol:
    name: str
    descriptor_u32: int

    def to_dict(self) -> Dict[str, object]:
        return {
            "name": self.name,
            "descriptor": f"0x{self.descriptor_u32:08x}",
        }


@dataclass(frozen=True)
class TnsCode100Summary:
    """Static summary of a Tandem NonStop Code 100 native TNS Binder object library."""

    source: str
    file_size: int
    sha256: str
    header_words: Tuple[int, ...]
    ascii_string_count: int
    sample_identifiers: Tuple[str, ...]
    binder_parsed: bool = False
    region_offsets: Dict[str, int] = None  # type: ignore[assignment]
    code_spaces: Tuple[TnsCodeSpace, ...] = ()
    defined_procedures: Tuple[TnsDefinedProcedure, ...] = ()
    external_symbols: Tuple[TnsExternalSymbol, ...] = ()
    compiler_stamps: Tuple[str, ...] = ()

    def to_dict(self, *, include_tables: bool = False, limit: int = 40) -> Dict[str, object]:
        offsets = self.region_offsets or {}
        total_peps = sum(cs.pep_count for cs in self.code_spaces)
        pep_verified = sum(1 for proc in self.defined_procedures if proc.pep_verified)
        payload: Dict[str, object] = {
            "source": self.source,
            "format": "tandem_tns_code100_object",
            "file_size": self.file_size,
            "sha256": self.sha256,
            "header_words": [f"0x{w:04x}" for w in self.header_words],
            "ascii_string_count": self.ascii_string_count,
            "sample_identifiers": list(self.sample_identifiers),
            "binder_parsed": self.binder_parsed,
            "region_offsets": {k: f"0x{v:x}" for k, v in offsets.items()},
            "code_space_count": len(self.code_spaces),
            "total_pep_entries": total_peps,
            "defined_procedure_count": len(self.defined_procedures),
            "pep_verified_procedure_count": pep_verified,
            "external_symbol_count": len(self.external_symbols),
            "compiler_stamps": list(self.compiler_stamps),
            "code_spaces": [cs.to_dict() for cs in self.code_spaces],
            "sample_defined_procedures": [p.to_dict() for p in self.defined_procedures[:limit]],
            "sample_external_symbols": [s.to_dict() for s in self.external_symbols[:limit]],
        }
        if include_tables:
            payload["defined_procedures"] = [p.to_dict() for p in self.defined_procedures]
            payload["external_symbols"] = [s.to_dict() for s in self.external_symbols]
        return payload


def parse_tnsr_code700_elf(data: bytes, *, source: str = "<memory>") -> TnsrElfSummary:
    """Parse a Tandem NonStop Code 700 ELF32 big-endian MIPS object or SRL."""
    if len(data) < 52 or data[:4] != b"\x7fELF":
        raise TandemPakError(f"{source}: not an ELF binary")
    e_class = data[4]
    e_data = data[5]
    if e_class != 1 or e_data != 2:
        raise TandemPakError(
            f"{source}: expected ELF32 big-endian (class=1, data=2), got ({e_class}, {e_data})"
        )
    e_type, e_mach, _e_ver, e_entry, _e_phoff, e_shoff, _e_flags, _e_ehsize, _e_phent, e_phnum, e_shent, e_shnum, e_shstrndx = struct.unpack_from(
        ">HHIIIIIHHHHHH", data, 16
    )
    if e_shent < 40 or e_shnum > 4096 or e_shoff + e_shent * e_shnum > len(data):
        raise TandemPakError(f"{source}: invalid ELF section header table bounds")

    raw_secs = []
    for i in range(e_shnum):
        so = e_shoff + i * e_shent
        raw_secs.append(struct.unpack_from(">IIIIIIIIII", data, so))

    shstr = b""
    if e_shstrndx < len(raw_secs):
        _, _, _, _, str_off, str_sz, _, _, _, _ = raw_secs[e_shstrndx]
        if str_off + str_sz <= len(data):
            shstr = data[str_off : str_off + str_sz]

    def _cstr(tbl: bytes, idx: int) -> str:
        if idx >= len(tbl):
            return ""
        end = tbl.find(b"\x00", idx)
        return tbl[idx : end if end >= 0 else len(tbl)].decode("ascii", errors="replace")

    sections: List[TnsrElfSection] = []
    text_bytes = 0
    symtab_count = 0
    dynsym_count = 0
    defined_funcs: List[str] = []

    for i, (sh_name, sh_type, sh_flags, sh_addr, sh_off, sh_size, sh_link, _info, _align, sh_entsize) in enumerate(raw_secs):
        name = _cstr(shstr, sh_name)
        sections.append(
            TnsrElfSection(
                index=i,
                name=name,
                sh_type=sh_type,
                sh_type_name=_SHT_NAMES.get(sh_type, f"0x{sh_type:x}"),
                flags=sh_flags,
                addr=sh_addr,
                offset=sh_off,
                size=sh_size,
            )
        )
        if (sh_flags & 0x4) and sh_type == 1:  # SHF_EXECINSTR + SHT_PROGBITS
            text_bytes += sh_size
        if sh_type in (2, 11) and sh_entsize >= 16 and sh_off + sh_size <= len(data):
            cnt = sh_size // sh_entsize
            if sh_type == 2:
                symtab_count += cnt
            else:
                dynsym_count += cnt
            str_tbl = b""
            if sh_link < len(raw_secs):
                _, _, _, _, loff, lsz, _, _, _, _ = raw_secs[sh_link]
                if loff + lsz <= len(data):
                    str_tbl = data[loff : loff + lsz]
            for j in range(min(cnt, 200_000)):
                st_name, st_val, _st_sz, st_info, _st_other, st_shndx = struct.unpack_from(
                    ">IIIBBH", data, sh_off + j * sh_entsize
                )
                if (st_info & 0x0F) == 2 and st_shndx != 0:  # STT_FUNC defined
                    sname = _cstr(str_tbl, st_name)
                    if sname and sname not in defined_funcs:
                        defined_funcs.append(sname)

    return TnsrElfSummary(
        source=source,
        file_size=len(data),
        sha256=hashlib.sha256(data).hexdigest(),
        elf_class="ELF32",
        endian="big",
        elf_type=_ELF_TYPES.get(e_type, f"0x{e_type:x}"),
        machine=_ELF_MACHINES.get(e_mach, f"0x{e_mach:x}"),
        entry=e_entry,
        phnum=e_phnum,
        shnum=e_shnum,
        sections=tuple(sections),
        symtab_count=symtab_count,
        dynsym_count=dynsym_count,
        defined_func_count=len(defined_funcs),
        sample_functions=tuple(defined_funcs[:25]),
        text_bytes=text_bytes,
        mips_instruction_words=text_bytes // 4,
    )


def _parse_tns_code100_binder_tables(
    data: bytes,
) -> Tuple[bool, Dict[str, int], Tuple[TnsCodeSpace, ...], Tuple[TnsDefinedProcedure, ...], Tuple[TnsExternalSymbol, ...]]:
    """Parse Tandem Guardian Code 100 TNS Binder header, code spaces, PEP tables, and symbol directories."""
    if len(data) < 64:
        return False, {}, (), (), ()
    ext_off, ext_hash_off, def_off, def_hash_off, bnd_off, _bnd_off2, data_off, code_off = struct.unpack_from(
        ">8I", data, 0
    )
    n = len(data)
    if not (
        0 < code_off < data_off <= ext_off <= ext_hash_off <= def_off <= def_hash_off <= bnd_off <= n
    ):
        return False, {}, (), (), ()

    region_offsets = {
        "code_space_0": code_off,
        "data_block": data_off,
        "external_symbols": ext_off,
        "external_hash": ext_hash_off,
        "defined_procedures": def_off,
        "defined_hash": def_hash_off,
        "binder_region_map": bnd_off,
    }

    # Walk TNS 128 KiB code spaces starting at code_off up to data_off
    code_spaces: List[TnsCodeSpace] = []
    pep_sets: List[set[int]] = []
    for cs_idx in range(_TNS_MAX_CODE_SPACES):
        off = code_off + cs_idx * _TNS_CODE_SPACE_STRIDE
        if off + 4 > data_off:
            break
        npep0, npep1 = struct.unpack_from(">HH", data, off)
        if npep0 == 0 or npep0 != npep1 or npep0 > _TNS_MAX_PEPS_PER_SPACE:
            break
        if off + 4 + npep0 * 2 > n:
            break
        peps = struct.unpack_from(f">{npep0}H", data, off + 4)
        code_spaces.append(
            TnsCodeSpace(
                index=cs_idx,
                file_offset=off,
                pep_count=npep0,
                sample_peps=tuple(peps[:8]),
            )
        )
        pep_sets.append(set(peps))

    # Parse External Symbol Directory [ext_off .. ext_hash_off)
    externals: List[TnsExternalSymbol] = []
    pos = ext_off
    while pos < ext_hash_off and len(externals) < _TNS_MAX_SYMBOLS:
        nlen = data[pos]
        if nlen == 0 or pos + 1 + nlen > ext_hash_off:
            break
        name = data[pos + 1 : pos + 1 + nlen].decode("ascii", errors="replace")
        end = pos + 1 + nlen
        if end & 1:
            end += 1
        if end + 4 > ext_hash_off:
            break
        desc_u32 = struct.unpack_from(">I", data, end)[0]
        externals.append(TnsExternalSymbol(name=name, descriptor_u32=desc_u32))
        pos = end + 4
    ext_exact = (pos == ext_hash_off)

    # Parse Defined Procedure Directory [def_off .. def_hash_off)
    procedures: List[TnsDefinedProcedure] = []
    pos = def_off
    while pos < def_hash_off and len(procedures) < _TNS_MAX_SYMBOLS:
        nlen = data[pos]
        if nlen == 0 or pos + 1 + nlen > def_hash_off:
            break
        name = data[pos + 1 : pos + 1 + nlen].decode("ascii", errors="replace")
        end = pos + 1 + nlen
        if end & 1:
            end += 1
        if end + 12 > def_hash_off:
            break
        word_len, entry_word_addr, pep_idx, h4, _h5 = struct.unpack_from(">HHIHH", data, end)
        cs_idx = (h4 >> 11) & 0x1F
        ref_count = h4 & 0xFF
        pep_ok = cs_idx < len(pep_sets) and (entry_word_addr in pep_sets[cs_idx])
        procedures.append(
            TnsDefinedProcedure(
                name=name,
                code_space=cs_idx,
                pep_index=pep_idx,
                entry_word_addr=entry_word_addr,
                word_length=word_len,
                ref_count=ref_count,
                pep_verified=pep_ok,
            )
        )
        pos = end + 12
    def_exact = (pos == def_hash_off)

    binder_ok = bool(code_spaces) and ext_exact and def_exact
    return binder_ok, region_offsets, tuple(code_spaces), tuple(procedures), tuple(externals)


def parse_tns_code100(data: bytes, *, source: str = "<memory>") -> TnsCode100Summary:
    """Parse and summarize a Tandem NonStop Code 100 native TNS Binder object library."""
    if len(data) < 32:
        raise TandemPakError(f"{source}: too short for Tandem Code 100 object")
    words = struct.unpack_from(">16H", data, 0)
    matches = _ASCII_RUN_RE.findall(data)
    uniq: List[str] = []
    seen = set()
    for m in matches:
        s = m.decode("ascii", errors="replace")
        if s not in seen and any(c.isalpha() for c in s):
            seen.add(s)
            if len(uniq) < 30:
                uniq.append(s)

    binder_ok, region_offsets, code_spaces, procedures, externals = _parse_tns_code100_binder_tables(data)
    stamps = tuple(sorted({m.decode("ascii") for m in _TANDEM_STAMP_RE.findall(data)}))
    return TnsCode100Summary(
        source=source,
        file_size=len(data),
        sha256=hashlib.sha256(data).hexdigest(),
        header_words=words,
        ascii_string_count=len(seen),
        sample_identifiers=tuple(uniq),
        binder_parsed=binder_ok,
        region_offsets=region_offsets,
        code_spaces=code_spaces,
        defined_procedures=procedures,
        external_symbols=externals,
        compiler_stamps=stamps,
    )


def decode_guardian_edit_preview(data: bytes, *, max_lines: int = 80) -> List[str]:
    """Decode readable text runs from a Tandem Guardian Code 101 EDIT file."""
    lines: List[str] = []
    cur: List[str] = []
    for b in data:
        if 32 <= b < 127:
            cur.append(chr(b))
        elif 0x80 <= b < 0xC0:
            cur.append(" " * min(b - 0x80, 16))
        else:
            if cur:
                text = "".join(cur).strip()
                if len(text) >= 4:
                    lines.append(text)
                    if len(lines) >= max_lines:
                        break
                cur = []
    if cur and len(lines) < max_lines:
        text = "".join(cur).strip()
        if len(text) >= 4:
            lines.append(text)
    return lines
