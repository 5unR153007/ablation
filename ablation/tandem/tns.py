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
    0x700000C8: "SHT_TANDEM_INFO",
    0x700000C9: "SHT_TANDEM_GINFO",
    0x700000CC: "SHT_TANDEM_ENTRY_VECTOR",
}

SHT_TANDEM_INFO = 0x700000C8
SHT_TANDEM_GINFO = 0x700000C9
SHT_TANDEM_ENTRY_VECTOR = 0x700000CC


@dataclass(frozen=True)
class TnsrGinfoExport:
    """Exported Tandem NonStop Code 700 procedure from .tandem_ginfo + .entry.vector."""

    name: str
    text_va: int
    entry_vec_va: int
    size: int
    flags: int = 0

    def to_dict(self) -> Dict[str, object]:
        return {
            "name": self.name,
            "text_va": f"0x{self.text_va:x}",
            "entry_vec_va": f"0x{self.entry_vec_va:x}",
            "size": self.size,
            "flags": f"0x{self.flags:x}",
        }


@dataclass(frozen=True)
class TnsrGinfoImport:
    """Imported external Tandem NonStop Code 700 routine from .tandem_ginfo."""

    name: str
    target_va: int

    def to_dict(self) -> Dict[str, object]:
        return {
            "name": self.name,
            "target_va": f"0x{self.target_va:x}",
        }


@dataclass(frozen=True)
class TnsrCode700Tables:
    """Decoded Tandem NonStop Code 700 SRL .entry.vector and .tandem_ginfo tables."""

    exports: Tuple[TnsrGinfoExport, ...]
    imports: Tuple[TnsrGinfoImport, ...]
    entry_vector_targets: Tuple[Tuple[int, int], ...]
    ginfo_version: int = 0
    has_ginfo: bool = False
    has_entry_vector: bool = False
    text_va: int = 0
    text_size: int = 0


def parse_tnsr_code700_tables(data: bytes) -> Optional[TnsrCode700Tables]:
    """Pure-stdlib parser for Tandem NonStop Code 700 MIPS32-BE .entry.vector and .tandem_ginfo.

    Returns None when the input is not an ELF32 big-endian EM_MIPS binary containing
    Tandem Code 700 SRL sections (.entry.vector or .tandem_ginfo).
    """
    if len(data) < 52 or data[:4] != b"\x7fELF":
        return None
    if data[4] != 1 or data[5] != 2:  # ELF32 big-endian
        return None
    (
        _e_type,
        e_mach,
        _e_ver,
        _e_entry,
        _e_phoff,
        e_shoff,
        _e_flags,
        _e_ehsize,
        _e_phent,
        _e_phnum,
        e_shent,
        e_shnum,
        e_shstrndx,
    ) = struct.unpack_from(">HHIIIIIHHHHHH", data, 16)
    if e_mach != 8 or e_shent < 40 or e_shnum == 0 or e_shnum > 4096:
        return None
    if e_shoff + e_shent * e_shnum > len(data):
        return None

    raw_secs = [
        struct.unpack_from(">IIIIIIIIII", data, e_shoff + i * e_shent)
        for i in range(e_shnum)
    ]
    shstr = b""
    if e_shstrndx < len(raw_secs):
        _, _, _, _, soff, ssz, _, _, _, _ = raw_secs[e_shstrndx]
        if soff + ssz <= len(data):
            shstr = data[soff : soff + ssz]

    def _cstr(tbl: bytes, idx: int) -> str:
        if idx >= len(tbl):
            return ""
        end = tbl.find(b"\x00", idx)
        return tbl[idx : end if end >= 0 else len(tbl)].decode("ascii", errors="replace")

    ev_sec = None
    ginfo_sec = None
    text_va = 0
    text_size = 0
    for rec in raw_secs:
        sh_name, sh_type, _sh_flags, sh_addr, sh_off, sh_size, *_rest = rec
        sname = _cstr(shstr, sh_name)
        if sname == ".text" and sh_size > 0:
            text_va = sh_addr
            text_size = sh_size
        if sh_type == SHT_TANDEM_ENTRY_VECTOR or sname == ".entry.vector":
            if sh_off + sh_size <= len(data) and sh_size >= 16:
                ev_sec = (sh_addr, sh_off, sh_size)
        elif sh_type == SHT_TANDEM_GINFO or sname == ".tandem_ginfo":
            if sh_off + sh_size <= len(data) and sh_size >= 128:
                ginfo_sec = (sh_addr, sh_off, sh_size)

    if ev_sec is None and ginfo_sec is None:
        return None

    # 1. Decode 16-byte MIPS32-BE jump trampoline slots in .entry.vector
    ev_targets: List[Tuple[int, int]] = []
    ev_slot_by_idx: Dict[int, Tuple[int, int]] = {}
    if ev_sec is not None:
        ev_addr, ev_off, ev_sz = ev_sec
        slot_count = min(ev_sz // 16, _TNS_MAX_SYMBOLS)
        for idx in range(slot_count):
            w0 = struct.unpack_from(">I", data, ev_off + idx * 16)[0]
            if (w0 >> 26) == 2:  # MIPS J (opcode 2)
                slot_va = ev_addr + idx * 16
                target_va = ((slot_va + 4) & 0xF0000000) | ((w0 & 0x03FFFFFF) << 2)
                ev_targets.append((slot_va, target_va))
                ev_slot_by_idx[idx] = (slot_va, target_va)

    exports: List[TnsrGinfoExport] = []
    imports: List[TnsrGinfoImport] = []
    ginfo_ver = 0

    # 2. Decode .tandem_ginfo exported procedures and external imports
    if ginfo_sec is not None:
        _gi_addr, gi_off, gi_sz = ginfo_sec
        gi = data[gi_off : gi_off + gi_sz]
        hdr = struct.unpack_from(">32I", gi, 0)
        ginfo_ver = int(hdr[0])

        # Exported procedure descriptors: hdr[13]=count, hdr[14]=tbl_off, hdr[15]=entsz, hdr[16]=str_off, hdr[17]=str_sz
        fn_cnt, fn_tbl_off, fn_entsz = hdr[13], hdr[14], hdr[15]
        fn_str_off, fn_str_sz = hdr[16], hdr[17]
        if (
            0 < fn_cnt <= _TNS_MAX_SYMBOLS
            and fn_entsz >= 28
            and fn_tbl_off + fn_cnt * fn_entsz <= gi_sz
            and fn_str_off + fn_str_sz <= gi_sz
        ):
            for idx in range(fn_cnt):
                rec_off = fn_tbl_off + idx * fn_entsz
                name_off, va1, _u2, _u3, va2, fsize, flags = struct.unpack_from(">7I", gi, rec_off)
                ppos = fn_str_off + name_off
                if ppos >= fn_str_off + fn_str_sz:
                    continue
                slen = gi[ppos]
                if slen == 0 or ppos + 1 + slen > fn_str_off + fn_str_sz:
                    continue
                name = gi[ppos + 1 : ppos + 1 + slen].decode("ascii", errors="replace").strip()
                if not name:
                    continue
                target_va = va1 or va2
                ev_va = 0
                if idx in ev_slot_by_idx:
                    cand_ev_va, cand_tgt = ev_slot_by_idx[idx]
                    if cand_tgt == target_va or target_va == 0:
                        ev_va = cand_ev_va
                        if target_va == 0:
                            target_va = cand_tgt
                if target_va:
                    exports.append(
                        TnsrGinfoExport(
                            name=name,
                            text_va=target_va,
                            entry_vec_va=ev_va,
                            size=fsize,
                            flags=flags,
                        )
                    )

        # Imported external routines: hdr[5]=count, hdr[6]=va_table_off, hdr[8]=names_off, hdr[9]=names_sz
        imp_cnt, imp_vas_off = hdr[5], hdr[6]
        imp_names_off, imp_names_sz = hdr[8], hdr[9]
        if (
            0 < imp_cnt <= _TNS_MAX_SYMBOLS
            and imp_vas_off + imp_cnt * 4 <= gi_sz
            and imp_names_off + imp_names_sz <= gi_sz
        ):
            imp_vas = struct.unpack_from(f">{imp_cnt}I", gi, imp_vas_off)
            imp_names: List[str] = []
            pos = imp_names_off
            end = imp_names_off + imp_names_sz
            while pos < end and len(imp_names) < imp_cnt:
                nlen = gi[pos]
                if nlen == 0:
                    pos += 1
                    continue
                if pos + 1 + nlen > end:
                    break
                nm = gi[pos + 1 : pos + 1 + nlen].decode("ascii", errors="replace").strip()
                imp_names.append(nm)
                pos += 1 + nlen
                if pos < end and gi[pos] == 0:
                    pos += 1
            for iva, inm in zip(imp_vas, imp_names):
                if iva and inm:
                    imports.append(TnsrGinfoImport(name=inm, target_va=int(iva)))

    # Fallback: stripped .entry.vector without .tandem_ginfo names
    if not exports and ev_targets:
        for idx, (slot_va, target_va) in enumerate(ev_targets):
            exports.append(
                TnsrGinfoExport(
                    name=f"entry_vec_{idx}",
                    text_va=target_va,
                    entry_vec_va=slot_va,
                    size=0,
                    flags=0,
                )
            )

    return TnsrCode700Tables(
        exports=tuple(exports),
        imports=tuple(imports),
        entry_vector_targets=tuple(ev_targets),
        ginfo_version=ginfo_ver,
        has_ginfo=ginfo_sec is not None,
        has_entry_vector=ev_sec is not None,
        text_va=text_va,
        text_size=text_size,
    )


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
    entry_vector_count: int = 0
    ginfo_export_count: int = 0
    ginfo_import_count: int = 0
    sample_imports: Tuple[str, ...] = ()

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
            "entry_vector_count": self.entry_vector_count,
            "ginfo_export_count": self.ginfo_export_count,
            "ginfo_import_count": self.ginfo_import_count,
            "sample_functions": list(self.sample_functions),
            "sample_imports": list(self.sample_imports),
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

    tables = parse_tnsr_code700_tables(data)
    ev_count = len(tables.entry_vector_targets) if tables else 0
    ginfo_exp_count = len(tables.exports) if tables else 0
    ginfo_imp_count = len(tables.imports) if tables else 0
    sample_imps: Tuple[str, ...] = tuple(imp.name for imp in tables.imports[:25]) if tables else ()
    if not defined_funcs and tables and tables.exports:
        defined_funcs = [exp.name for exp in tables.exports]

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
        entry_vector_count=ev_count,
        ginfo_export_count=ginfo_exp_count,
        ginfo_import_count=ginfo_imp_count,
        sample_imports=sample_imps,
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
