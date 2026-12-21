"""Pure-stdlib DEC Alpha OSF/1 and Tru64 Unix ECOFF (0x0183 ALPHAMAGIC) parser.

Parses 64-bit little-endian Alpha ECOFF executables and shared libraries:
  - 24-byte FILHDR and 80-byte AOUTHDR (OMAGIC/NMAGIC/ZMAGIC)
  - 64-byte SCNHDR section headers and VA-to-file mapping
  - .dynamic entries (handling Tru64 ld's 32-bit d_val high-word padding cleanly)
  - .liblist 20-byte shared-library dependency records
  - .dynsym 24-byte Tru64 Elf64_Sym (<IIQIBBH>) and .dynstr
  - Multi-GOT (.got) slot-to-symbol mapping via (DT_MIPS_LOCAL_GOTNO, DT_MIPS_GOTSYM)
  - .rel.dyn 16-byte dynamic relocations
  - .pdata 8-byte Code Range Descriptors and .xdata Runtime Procedure Descriptors
  - Optional 144-byte HDRR (0x1992) symbolic header (64-byte PDR and 24-byte EXTR)
  - Full Alpha AXP disassembly plus direct BSR and GP-relative GOT JSR call attribution

No target binary is executed and no third-party RE library is required.
"""
from __future__ import annotations

import bisect
from collections import Counter
from dataclasses import dataclass, field
import hashlib
from pathlib import Path
import struct
from typing import Iterator, Optional

from .decoder import AlphaDecoder, AlphaInstruction

ALPHA_MAGIC = 0x0183
AOUT_OMAGIC = 0x0107
AOUT_NMAGIC = 0x0108
AOUT_ZMAGIC = 0x010B
HDRR_MAGIC = 0x1992

FILHDR_SIZE = 24
AOUTHDR_SIZE = 80
SCNHDR_SIZE = 64
DYNSYM_SIZE = 24
DYN_ENTRY_SIZE = 16
LIBLIST_SIZE = 20
REL_DYN_SIZE = 16
PDATA_SIZE = 8
HDRR_SIZE = 144
PDR_SIZE = 64
EXTR_SIZE = 24

MAX_SECTIONS = 4096
MAX_TABLE_ENTRIES = 1_000_000

OBJECT_TYPE_NAMES: dict[int, str] = {
    0x0000: "F_RELOBJ",
    0x1000: "F_NO_SHARED",
    0x2000: "F_SHARABLE",
    0x3000: "F_CALL_SHARED",
}

AOUT_MAGIC_NAMES: dict[int, str] = {
    AOUT_OMAGIC: "OMAGIC",
    AOUT_NMAGIC: "NMAGIC",
    AOUT_ZMAGIC: "ZMAGIC",
}

DYNAMIC_TAG_NAMES: dict[int, str] = {
    0: "DT_NULL",
    1: "DT_NEEDED",
    2: "DT_PLTRELSZ",
    3: "DT_PLTGOT",
    4: "DT_HASH",
    5: "DT_STRTAB",
    6: "DT_SYMTAB",
    7: "DT_RELA",
    8: "DT_RELASZ",
    9: "DT_RELAENT",
    10: "DT_STRSZ",
    11: "DT_SYMENT",
    12: "DT_INIT",
    13: "DT_FINI",
    14: "DT_SONAME",
    15: "DT_RPATH",
    16: "DT_SYMBOLIC",
    17: "DT_REL",
    18: "DT_RELSZ",
    19: "DT_RELENT",
    20: "DT_PLTREL",
    21: "DT_DEBUG",
    22: "DT_TEXTREL",
    23: "DT_JMPREL",
    0x70000001: "DT_MIPS_RLD_VERSION",
    0x70000002: "DT_MIPS_TIME_STAMP",
    0x70000003: "DT_MIPS_ICHECKSUM",
    0x70000004: "DT_MIPS_IVERSION",
    0x70000005: "DT_MIPS_FLAGS",
    0x70000006: "DT_MIPS_BASE_ADDRESS",
    0x70000008: "DT_MIPS_CONFLICT",
    0x70000009: "DT_MIPS_LIBLIST",
    0x7000000A: "DT_MIPS_LOCAL_GOTNO",
    0x7000000B: "DT_MIPS_CONFLICTNO",
    0x70000010: "DT_MIPS_LIBLISTNO",
    0x70000011: "DT_MIPS_SYMTABNO",
    0x70000012: "DT_MIPS_UNREFEXTNO",
    0x70000013: "DT_MIPS_GOTSYM",
    0x70000014: "DT_MIPS_HIPAGEMAP",
    0x70000016: "DT_MIPS_RLD_MAP",
    0x70000017: "DT_MIPS_PACKAGING",
    0x70000018: "DT_MIPS_SO_SUFFIX",
    0x70000019: "DT_MIPS_LOCAL_GOTIDX",
    0x7000001A: "DT_MIPS_EXTERN_GOTIDX",
}

POINTER_DYNAMIC_TAGS: frozenset[int] = frozenset({
    3, 4, 5, 6, 7, 12, 13, 17, 21, 23,
    0x70000006, 0x70000008, 0x70000009, 0x70000016,
})

SYM_BIND_NAMES: dict[int, str] = {
    0: "LOCAL",
    1: "GLOBAL",
    2: "WEAK",
}

SYM_TYPE_NAMES: dict[int, str] = {
    0: "NOTYPE",
    1: "OBJECT",
    2: "FUNC",
    3: "SECTION",
    4: "FILE",
}

SPECIAL_SHNDX_NAMES: dict[int, str] = {
    0x0000: "SHN_UNDEF",
    0xFF00: "SHN_ACOMMON",
    0xFF01: "SHN_TEXT",
    0xFF02: "SHN_DATA",
    0xFF03: "SHN_SCOMMON",
    0xFF04: "SHN_SUNDEFINED",
    0xFFF1: "SHN_ABS",
    0xFFF2: "SHN_COMMON",
}

HDRR_ST_NAMES: dict[int, str] = {
    0: "stNil",
    1: "stGlobal",
    2: "stStatic",
    3: "stParam",
    4: "stLocal",
    5: "stLabel",
    6: "stProc",
    7: "stBlock",
    8: "stEnd",
    9: "stMember",
    10: "stTypedef",
    11: "stFile",
    14: "stStaticProc",
    15: "stConstant",
}


class AlphaEcoffError(ValueError):
    """Raised when an input fails DEC Alpha ECOFF structural validation."""


def _bounded(data: bytes, offset: int, size: int, label: str) -> bytes:
    if offset < 0 or size < 0 or offset + size > len(data):
        raise AlphaEcoffError(
            f"{label} out of bounds: offset={offset:#x} size={size:#x} file_len={len(data):#x}"
        )
    return data[offset:offset + size]


def _read_cstr(table: bytes, offset: int) -> str:
    if offset < 0 or offset >= len(table):
        return ""
    end = table.find(b"\x00", offset)
    if end < 0:
        end = len(table)
    return table[offset:end].decode("ascii", errors="replace")


def _sign32(val: int) -> int:
    return val - 0x100000000 if (val & 0x80000000) else val


@dataclass(frozen=True)
class EcoffSection:
    index: int
    name: str
    paddr: int
    vaddr: int
    size: int
    file_offset: int
    reloc_offset: int
    lineno_offset: int
    reloc_count: int
    lineno_count: int
    flags: int

    @property
    def end_va(self) -> int:
        return self.vaddr + self.size

    @property
    def has_file_data(self) -> bool:
        return self.file_offset > 0 and self.size > 0

    def to_dict(self) -> dict:
        return {
            "index": self.index,
            "name": self.name,
            "paddr": self.paddr,
            "vaddr": self.vaddr,
            "end_va": self.end_va,
            "size": self.size,
            "file_offset": self.file_offset,
            "reloc_count": self.reloc_count,
            "flags": self.flags,
        }


@dataclass(frozen=True)
class DynamicEntry:
    index: int
    tag: int
    tag_name: str
    value: int

    def to_dict(self) -> dict:
        return self.__dict__.copy()


@dataclass(frozen=True)
class LibListEntry:
    index: int
    name: str
    time_stamp: int
    checksum: int
    interface_version: int
    flags: int

    def to_dict(self) -> dict:
        return self.__dict__.copy()


@dataclass(frozen=True)
class DynamicSymbol:
    index: int
    name: str
    value: int
    size: int
    info: int
    other: int
    shndx: int
    bind: str
    sym_type: str
    shndx_name: str
    got_index: Optional[int] = None
    got_va: Optional[int] = None
    got_value: Optional[int] = None

    @property
    def is_undefined(self) -> bool:
        return self.shndx in (0x0000, 0xFF04)

    @property
    def is_function(self) -> bool:
        return (self.info & 0xF) == 2

    def to_dict(self) -> dict:
        return {
            "index": self.index,
            "name": self.name,
            "value": self.value,
            "size": self.size,
            "info": self.info,
            "shndx": self.shndx,
            "shndx_name": self.shndx_name,
            "bind": self.bind,
            "type": self.sym_type,
            "is_undefined": self.is_undefined,
            "got_index": self.got_index,
            "got_va": self.got_va,
            "got_value": self.got_value,
        }


@dataclass(frozen=True)
class DynamicRelocation:
    index: int
    offset: int
    sym_index: int
    rel_type: int
    symbol_name: Optional[str]

    def to_dict(self) -> dict:
        return self.__dict__.copy()


@dataclass(frozen=True)
class ProcedureRange:
    index: int
    begin_va: int
    end_va: int
    rpd_va: Optional[int]
    no_prolog: bool
    rpd_flags: Optional[int] = None
    entry_length_insns: Optional[int] = None
    frame_size: Optional[int] = None
    name: Optional[str] = None

    @property
    def size(self) -> int:
        return max(0, self.end_va - self.begin_va)

    def to_dict(self) -> dict:
        return {
            "index": self.index,
            "begin_va": self.begin_va,
            "end_va": self.end_va,
            "size": self.size,
            "rpd_va": self.rpd_va,
            "no_prolog": self.no_prolog,
            "rpd_flags": self.rpd_flags,
            "entry_length_insns": self.entry_length_insns,
            "frame_size": self.frame_size,
            "name": self.name,
        }


@dataclass(frozen=True)
class HdrrExternalSymbol:
    index: int
    name: str
    value: int
    st: int
    st_name: str
    sc: int
    ifd: int

    def to_dict(self) -> dict:
        return self.__dict__.copy()


@dataclass
class AlphaEcoffImage:
    data: bytes
    source: str
    file_header: dict
    aout_header: Optional[dict]
    sections: list[EcoffSection]
    dynamic_entries: list[DynamicEntry] = field(default_factory=list)
    libraries: list[LibListEntry] = field(default_factory=list)
    needed_libraries: list[str] = field(default_factory=list)
    soname: Optional[str] = None
    rpath: Optional[str] = None
    dynsym: list[DynamicSymbol] = field(default_factory=list)
    got_tables: list[tuple[int, int]] = field(default_factory=list)
    got_values: list[int] = field(default_factory=list)
    got_va: int = 0
    got_index_to_dynsym: dict[int, int] = field(default_factory=dict)
    relocations: list[DynamicRelocation] = field(default_factory=list)
    procedures: list[ProcedureRange] = field(default_factory=list)
    hdrr: Optional[dict] = None
    hdrr_pdr_addrs: list[int] = field(default_factory=list)
    hdrr_externals: list[HdrrExternalSymbol] = field(default_factory=list)
    decoder: AlphaDecoder = field(default_factory=AlphaDecoder, repr=False)

    def __post_init__(self) -> None:
        self._sec_by_name = {sec.name: sec for sec in self.sections}
        self._file_sections = [s for s in self.sections if s.has_file_data]
        self._sym_by_va: dict[int, str] = {}
        # Prefer HDRR external symbols, then defined .dynsym symbols (preferring FUNC over NOTYPE)
        for ext in self.hdrr_externals:
            if ext.name and ext.value and ext.st in (1, 2, 5, 6, 14):
                self._sym_by_va.setdefault(ext.value, ext.name)
        for sym in self.dynsym:
            if sym.name and sym.value and not sym.is_undefined and sym.sym_type == "FUNC":
                self._sym_by_va.setdefault(sym.value, sym.name)
        for sym in self.dynsym:
            if sym.name and sym.value and not sym.is_undefined and sym.sym_type != "SECTION":
                self._sym_by_va.setdefault(sym.value, sym.name)

        # Backfill procedure names from unified symbol table
        named_procs: list[ProcedureRange] = []
        for proc in self.procedures:
            nm = proc.name or self._sym_by_va.get(proc.begin_va)
            named_procs.append(
                ProcedureRange(
                    index=proc.index,
                    begin_va=proc.begin_va,
                    end_va=proc.end_va,
                    rpd_va=proc.rpd_va,
                    no_prolog=proc.no_prolog,
                    rpd_flags=proc.rpd_flags,
                    entry_length_insns=proc.entry_length_insns,
                    frame_size=proc.frame_size,
                    name=nm,
                )
            )
        self.procedures = named_procs
        self._proc_starts = [p.begin_va for p in self.procedures]
        self._proc_by_start = {p.begin_va: p for p in self.procedures}
        # S125 (S124-GAP-5): Also index named ECOFF procedures into _sym_by_va so static
        # executables with local PDR names (e.g. DataExplorer OSF/1 Alpha) resolve BSR/JSR targets.
        for proc in self.procedures:
            if proc.name and proc.begin_va:
                self._sym_by_va.setdefault(proc.begin_va, proc.name)

    @property
    def sha256(self) -> str:
        return hashlib.sha256(self.data).hexdigest()

    @property
    def entry(self) -> int:
        return int(self.aout_header["entry"]) if self.aout_header else 0

    @property
    def gp_value(self) -> int:
        return int(self.aout_header["gp_value"]) if self.aout_header else 0

    @property
    def is_shared_library(self) -> bool:
        return self.file_header.get("object_type") == "F_SHARABLE"

    def section(self, name: str) -> Optional[EcoffSection]:
        return self._sec_by_name.get(name)

    def va_to_offset(self, va: int) -> Optional[int]:
        for sec in self._file_sections:
            if sec.vaddr <= va < sec.end_va:
                return sec.file_offset + (va - sec.vaddr)
        return None

    def read_va(self, va: int, size: int) -> Optional[bytes]:
        if size <= 0:
            return b""
        for sec in self._file_sections:
            if sec.vaddr <= va and va + size <= sec.end_va:
                off = sec.file_offset + (va - sec.vaddr)
                if off + size <= len(self.data):
                    return self.data[off:off + size]
        return None

    def symbol_at_va(self, va: int) -> Optional[str]:
        nm = self._sym_by_va.get(va)
        if nm:
            return nm
        proc = self._proc_by_start.get(va)
        return proc.name if proc and proc.name else None

    def resolve_target_va(self, va: int) -> tuple[int, Optional[str]]:
        """Resolve an Alpha call target VA, handling the +8 local-entry GP-prologue skip."""
        nm = self.symbol_at_va(va)
        if nm:
            return va, nm
        # Alpha ABI: intra-GP calls frequently skip the 2-instruction `ldah gp, hi(pv); lda gp, lo(gp)`
        # prologue by branching directly to `func_start + 8`.
        if va >= 8:
            nm_m8 = self.symbol_at_va(va - 8)
            if nm_m8:
                return va - 8, nm_m8
            if (va - 8) in self._proc_by_start:
                proc = self._proc_by_start[va - 8]
                return proc.begin_va, proc.name
        return va, None

    def procedure_for_va(self, va: int) -> Optional[ProcedureRange]:
        if not self._proc_starts:
            return None
        pos = bisect.bisect_right(self._proc_starts, va) - 1
        if pos < 0:
            return None
        proc = self.procedures[pos]
        if proc.begin_va <= va < proc.end_va:
            return proc
        return None

    def resolve_got_va(self, slot_va: int) -> Optional[dict]:
        """Resolve a virtual address inside .got to its dynamic symbol or local target VA."""
        if not self.got_values or slot_va < self.got_va:
            return None
        delta = slot_va - self.got_va
        if delta % 8 != 0:
            return None
        gidx = delta // 8
        if gidx < 0 or gidx >= len(self.got_values):
            return None
        gval = self.got_values[gidx]
        sym_idx = self.got_index_to_dynsym.get(gidx)
        if sym_idx is not None and 0 <= sym_idx < len(self.dynsym):
            sym = self.dynsym[sym_idx]
            return {
                "got_index": gidx,
                "got_va": slot_va,
                "got_value": gval,
                "dynsym_index": sym_idx,
                "name": sym.name,
                "target_va": sym.value if (sym.value and not sym.is_undefined) else gval,
                "is_external": sym.is_undefined,
                "resolution": "got_dynsym",
            }
        local_target, local_name = self.resolve_target_va(gval) if gval else (None, None)
        return {
            "got_index": gidx,
            "got_va": slot_va,
            "got_value": gval,
            "dynsym_index": None,
            "name": local_name,
            "target_va": local_target if local_target else None,
            "is_external": False,
            "resolution": "got_local",
        }

    def instructions(self, start_va: int, end_va: int, limit: Optional[int] = None) -> Iterator[AlphaInstruction]:
        if start_va % 4 != 0:
            raise AlphaEcoffError(f"Alpha instruction VA must be 4-byte aligned: {start_va:#x}")
        count = 0
        va = start_va
        while va + 4 <= end_va:
            if limit is not None and count >= limit:
                break
            raw = self.read_va(va, 4)
            if raw is None:
                break
            word = struct.unpack_from("<I", raw, 0)[0]
            yield self.decoder.decode(word, va)
            va += 4
            count += 1

    def call_sites(
        self,
        start_va: int,
        end_va: int,
        limit: Optional[int] = None,
    ) -> list[dict]:
        """Recover direct BSR and GP-relative GOT JSR calls within [start_va, end_va)."""
        if start_va % 4 != 0:
            raise AlphaEcoffError(f"Alpha code range start must be 4-byte aligned: {start_va:#x}")
        blob = self.read_va(start_va, max(0, end_va - start_va))
        if not blob or len(blob) < 4:
            return []

        results: list[dict] = []
        default_gp = self.gp_value
        cur_gp = default_gp
        # Intra-block register->GOT slot VA tracker: {reg_num: (insn_va, got_slot_va)}
        reg_got: dict[int, tuple[int, int]] = {}
        # Track ldah reg, hi(gp) for two-instruction GOT loads
        gp_hi: dict[int, tuple[int, int]] = {}
        # Track ldah gp, hi(pv) for multi-GOT function prologues
        prolog_gp_hi: Optional[tuple[int, int]] = None
        got_end = self.got_va + len(self.got_values) * 8

        n_words = len(blob) // 4
        for idx in range(n_words):
            va = start_va + idx * 4
            w = struct.unpack_from("<I", blob, idx * 4)[0]
            op = (w >> 26) & 0x3F
            ra = (w >> 21) & 0x1F
            rb = (w >> 16) & 0x1F
            rc = w & 0x1F

            # Reset local GP and register state at known procedure boundaries
            if va in self._proc_by_start:
                cur_gp = default_gp
                reg_got.clear()
                gp_hi.clear()
                prolog_gp_hi = None

            # Track prologue GP materialization: ldah gp, hi(pv); lda gp, lo(gp)
            if op == 0x09 and ra == 29 and rb == 27:  # ldah gp, hi(pv)
                disp = w & 0xFFFF
                if disp & 0x8000:
                    disp -= 0x10000
                proc = self.procedure_for_va(va)
                pv_base = proc.begin_va if proc is not None else va
                prolog_gp_hi = (va, pv_base + (disp << 16))
            elif op == 0x08 and ra == 29 and rb == 29 and prolog_gp_hi is not None and (va - prolog_gp_hi[0]) <= 16:
                disp = w & 0xFFFF
                if disp & 0x8000:
                    disp -= 0x10000
                cur_gp = prolog_gp_hi[1] + disp
                prolog_gp_hi = None
            elif op == 0x09 and rb == 29:  # ldah reg, hi(gp)
                disp = w & 0xFFFF
                if disp & 0x8000:
                    disp -= 0x10000
                gp_hi[ra] = (va, cur_gp + (disp << 16))
                reg_got.pop(ra, None)
            elif op == 0x29:  # ldq ra, disp(rb)
                disp = w & 0xFFFF
                if disp & 0x8000:
                    disp -= 0x10000
                slot_va: Optional[int] = None
                if rb == 29:
                    slot_va = cur_gp + disp
                elif rb in gp_hi and (va - gp_hi[rb][0]) <= 24:
                    slot_va = gp_hi[rb][1] + disp
                if slot_va is not None and self.got_va <= slot_va < got_end and (slot_va - self.got_va) % 8 == 0:
                    reg_got[ra] = (va, slot_va)
                else:
                    reg_got.pop(ra, None)
            elif op == 0x11 and ((w >> 5) & 0x7F) == 0x20 and not ((w >> 12) & 1):  # bis ra, rb, rc
                if ra == 31 and rb in reg_got:
                    reg_got[rc] = reg_got[rb]
                elif (rb == 31 or ra == rb) and ra in reg_got:
                    reg_got[rc] = reg_got[ra]
                else:
                    reg_got.pop(rc, None)
            elif op == 0x34 or (op == 0x30 and ra != 31):  # bsr / br with link
                disp21 = w & 0x1FFFFF
                if disp21 & 0x100000:
                    disp21 -= 0x200000
                target = (va + 4) + (disp21 << 2)
                proc = self.procedure_for_va(va)
                resolved_target, target_name = self.resolve_target_va(target)
                results.append({
                    "va": va,
                    "kind": "bsr" if op == 0x34 else "br_link",
                    "target_va": resolved_target,
                    "name": target_name,
                    "resolution": "symbol" if target_name else "direct",
                    "got_va": None,
                    "owner_start": proc.begin_va if proc else None,
                    "owner_name": proc.name if proc else None,
                })
                # Preserve only Alpha ABI callee-saved registers (s0..s5/fp: r9..r15) across calls
                reg_got = {r: v for r, v in reg_got.items() if 9 <= r <= 15}
                gp_hi.clear()
                if limit is not None and len(results) >= limit:
                    break
            elif op == 0x1A:
                hint_kind = (w >> 14) & 3
                if hint_kind in (1, 3):  # jsr / jsr_coroutine
                    proc = self.procedure_for_va(va)
                    resolved = None
                    slot_info = reg_got.get(rb)
                    if slot_info is not None:
                        max_dist = 256 if (9 <= rb <= 15) else 64
                        if (va - slot_info[0]) <= max_dist:
                            resolved = self.resolve_got_va(slot_info[1])
                    results.append({
                        "va": va,
                        "kind": "jsr" if hint_kind == 1 else "jsr_coroutine",
                        "target_va": resolved["target_va"] if resolved else None,
                        "name": resolved["name"] if resolved else None,
                        "resolution": resolved["resolution"] if resolved else "indirect_unresolved",
                        "got_va": resolved["got_va"] if resolved else None,
                        "owner_start": proc.begin_va if proc else None,
                        "owner_name": proc.name if proc else None,
                    })
                    reg_got = {r: v for r, v in reg_got.items() if 9 <= r <= 15}
                    gp_hi.clear()
                    if limit is not None and len(results) >= limit:
                        break
                else:
                    reg_got.clear()
                    gp_hi.clear()
            elif op == 0x30:  # unconditional br: fall-through is a new control-flow target
                reg_got.clear()
                gp_hi.clear()
            elif op in (0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x28, 0x2A, 0x2B):
                reg_got.pop(ra, None)
                gp_hi.pop(ra, None)
            elif op in (0x10, 0x11, 0x12, 0x13, 0x1C):
                reg_got.pop(rc, None)
                gp_hi.pop(rc, None)

        return results

    def code_inventory(self) -> dict:
        """Sweep executable sections (.text, .init, .fini) with full Alpha AXP decoding and call resolution."""
        section_reports = []
        total_insns = 0
        total_unknown = 0
        total_bsr = 0
        total_jsr = 0
        total_got_resolved = 0
        total_direct_named = 0
        top_mnemonics: Counter[str] = Counter()

        for sec_name in (".text", ".init", ".fini"):
            sec = self.section(sec_name)
            if sec is None or not sec.has_file_data:
                continue
            blob = self.read_va(sec.vaddr, sec.size)
            if not blob:
                continue
            n_words = len(blob) // 4
            sec_unknown = 0
            for i in range(n_words):
                w = struct.unpack_from("<I", blob, i * 4)[0]
                insn = self.decoder.decode(w, sec.vaddr + i * 4)
                top_mnemonics[insn.mnemonic] += 1
                if insn.is_unknown:
                    sec_unknown += 1
            calls = self.call_sites(sec.vaddr, sec.end_va)
            bsr_cnt = sum(1 for c in calls if c["kind"] in ("bsr", "br_link"))
            jsr_cnt = sum(1 for c in calls if c["kind"] in ("jsr", "jsr_coroutine"))
            got_cnt = sum(1 for c in calls if c["resolution"] in ("got_dynsym", "got_local"))
            dir_named = sum(1 for c in calls if c["resolution"] == "symbol")
            total_insns += n_words
            total_unknown += sec_unknown
            total_bsr += bsr_cnt
            total_jsr += jsr_cnt
            total_got_resolved += got_cnt
            total_direct_named += dir_named
            section_reports.append({
                "name": sec_name,
                "vaddr": sec.vaddr,
                "size": sec.size,
                "instructions": n_words,
                "unknown_instructions": sec_unknown,
                "direct_calls": bsr_cnt,
                "direct_calls_named": dir_named,
                "indirect_jsr_calls": jsr_cnt,
                "indirect_jsr_got_resolved": got_cnt,
            })

        return {
            "source": self.source,
            "sha256": self.sha256,
            "object_type": self.file_header["object_type"],
            "entry": self.entry,
            "gp_value": self.gp_value,
            "totals": {
                "instructions": total_insns,
                "unknown_instructions": total_unknown,
                "direct_calls": total_bsr,
                "direct_calls_named": total_direct_named,
                "indirect_jsr_calls": total_jsr,
                "indirect_jsr_got_resolved": total_got_resolved,
                "procedures": len(self.procedures),
                "named_procedures": sum(1 for p in self.procedures if p.name),
            },
            "top_mnemonics": top_mnemonics.most_common(20),
            "sections": section_reports,
        }

    def to_dict(self, full: bool = False) -> dict:
        imports = [s for s in self.dynsym if s.is_undefined and s.name]
        exports = [s for s in self.dynsym if not s.is_undefined and s.name and s.sym_type != "SECTION"]
        result = {
            "source": self.source,
            "sha256": self.sha256,
            "size_bytes": len(self.data),
            "file_header": self.file_header,
            "aout_header": self.aout_header,
            "soname": self.soname,
            "rpath": self.rpath,
            "needed_libraries": self.needed_libraries,
            "libraries": [lib.to_dict() for lib in self.libraries],
            "got_tables": [{"local_gotno": loc, "gotsym": gs} for loc, gs in self.got_tables],
            "hdrr": self.hdrr,
            "counts": {
                "sections": len(self.sections),
                "dynamic_entries": len(self.dynamic_entries),
                "libraries": len(self.libraries),
                "needed_libraries": len(self.needed_libraries),
                "dynsym": len(self.dynsym),
                "imports": len(imports),
                "import_functions": sum(1 for s in imports if s.is_function),
                "exports": len(exports),
                "export_functions": sum(1 for s in exports if s.is_function),
                "got_entries": len(self.got_values),
                "got_mapped_dynsym": len(self.got_index_to_dynsym),
                "relocations": len(self.relocations),
                "procedures": len(self.procedures),
                "named_procedures": sum(1 for p in self.procedures if p.name),
                "hdrr_pdrs": len(self.hdrr_pdr_addrs),
                "hdrr_externals": len(self.hdrr_externals),
            },
            "sections": [sec.to_dict() for sec in self.sections],
        }
        if full:
            result["dynamic_entries"] = [d.to_dict() for d in self.dynamic_entries]
            result["relocations"] = [r.to_dict() for r in self.relocations]
        return result


def parse_alpha_ecoff(data: bytes, source: str = "<bytes>") -> AlphaEcoffImage:
    """Parse a DEC Alpha OSF/1 / Tru64 ECOFF binary from raw bytes."""
    if len(data) < FILHDR_SIZE:
        raise AlphaEcoffError(f"input too short for Alpha ECOFF file header: {len(data)} bytes")

    magic, nscns, timdat, symptr, nsyms, opthdr, flags = struct.unpack_from("<HHIQIHH", data, 0)
    if magic != ALPHA_MAGIC:
        raise AlphaEcoffError(f"not DEC Alpha ECOFF (magic={magic:#06x}, expected 0x0183)")
    if nscns > MAX_SECTIONS:
        raise AlphaEcoffError(f"excessive ECOFF section count: {nscns}")

    obj_type_bits = flags & 0x3000
    file_header = {
        "magic": magic,
        "nscns": nscns,
        "timdat": timdat,
        "symptr": symptr,
        "nsyms": nsyms,
        "opthdr": opthdr,
        "flags": flags,
        "object_type": OBJECT_TYPE_NAMES.get(obj_type_bits, f"0x{obj_type_bits:04x}"),
        "stripped": symptr == 0,
    }

    aout_header: Optional[dict] = None
    if opthdr > 0:
        _bounded(data, FILHDR_SIZE, opthdr, "AOUTHDR")
        if opthdr >= AOUTHDR_SIZE:
            (
                amagic, vstamp, bldrev, tsize, dsize, bsize,
                entry, tstart, dstart, bstart, gprmask, fprmask, gp_val,
            ) = struct.unpack_from("<HHIQQQQQQQIIQ", data, FILHDR_SIZE)
            aout_header = {
                "magic": amagic,
                "magic_name": AOUT_MAGIC_NAMES.get(amagic, f"{amagic:#x}"),
                "vstamp": vstamp,
                "bldrev": bldrev,
                "tsize": tsize,
                "dsize": dsize,
                "bsize": bsize,
                "entry": entry,
                "text_start": tstart,
                "data_start": dstart,
                "bss_start": bstart,
                "gprmask": gprmask,
                "fprmask": fprmask,
                "gp_value": gp_val,
            }

    sec_base = FILHDR_SIZE + opthdr
    _bounded(data, sec_base, nscns * SCNHDR_SIZE, "section headers")
    sections: list[EcoffSection] = []
    sec_by_name: dict[str, EcoffSection] = {}
    for i in range(nscns):
        off = sec_base + i * SCNHDR_SIZE
        name = data[off:off + 8].split(b"\x00", 1)[0].decode("ascii", errors="replace")
        paddr, vaddr, size, scnptr, relptr, lnnoptr, nreloc, nlnno, sflags = struct.unpack_from(
            "<QQQQQQHHI", data, off + 8
        )
        if scnptr > 0 and size > 0:
            _bounded(data, scnptr, size, f"section {name!r}")
        sec = EcoffSection(
            index=i, name=name, paddr=paddr, vaddr=vaddr, size=size,
            file_offset=scnptr, reloc_offset=relptr, lineno_offset=lnnoptr,
            reloc_count=nreloc, lineno_count=nlnno, flags=sflags,
        )
        sections.append(sec)
        if name:
            sec_by_name[name] = sec

    # 1. Read .dynstr
    dynstr = b""
    dynstr_sec = sec_by_name.get(".dynstr")
    if dynstr_sec and dynstr_sec.has_file_data:
        dynstr = _bounded(data, dynstr_sec.file_offset, dynstr_sec.size, ".dynstr")

    # 2. Parse .dynamic
    dynamic_entries: list[DynamicEntry] = []
    needed_libraries: list[str] = []
    soname: Optional[str] = None
    rpath: Optional[str] = None
    got_tables: list[tuple[int, int]] = []
    symtabno: Optional[int] = None
    pending_local_gotno: Optional[int] = None

    dyn_sec = sec_by_name.get(".dynamic")
    if dyn_sec and dyn_sec.has_file_data:
        dyn_raw = _bounded(data, dyn_sec.file_offset, dyn_sec.size, ".dynamic")
        n_dyn = min(len(dyn_raw) // DYN_ENTRY_SIZE, MAX_TABLE_ENTRIES)
        for j in range(n_dyn):
            raw_tag, raw_qval = struct.unpack_from("<QQ", dyn_raw, j * DYN_ENTRY_SIZE)
            tag = raw_tag & 0xFFFFFFFF
            val = raw_qval if tag in POINTER_DYNAMIC_TAGS else (raw_qval & 0xFFFFFFFF)
            dynamic_entries.append(
                DynamicEntry(index=j, tag=tag, tag_name=DYNAMIC_TAG_NAMES.get(tag, f"DT_{tag:#x}"), value=val)
            )
            if tag == 0:
                break
            if tag == 1:  # DT_NEEDED
                nm = _read_cstr(dynstr, val)
                if nm:
                    needed_libraries.append(nm)
            elif tag == 14:  # DT_SONAME
                soname = _read_cstr(dynstr, val) or None
            elif tag == 15:  # DT_RPATH
                rpath = _read_cstr(dynstr, val) or None
            elif tag == 0x70000011:  # DT_MIPS_SYMTABNO
                symtabno = val
            elif tag == 0x7000000A:  # DT_MIPS_LOCAL_GOTNO
                pending_local_gotno = val
            elif tag == 0x70000013 and pending_local_gotno is not None:  # DT_MIPS_GOTSYM
                got_tables.append((pending_local_gotno, val))
                pending_local_gotno = None

    # 3. Parse .liblist (20-byte entries)
    libraries: list[LibListEntry] = []
    lib_sec = sec_by_name.get(".liblist")
    if lib_sec and lib_sec.has_file_data:
        lib_raw = _bounded(data, lib_sec.file_offset, lib_sec.size, ".liblist")
        n_lib = min(len(lib_raw) // LIBLIST_SIZE, MAX_TABLE_ENTRIES)
        for j in range(n_lib):
            nm_off, ts, csum, iv, lflags = struct.unpack_from("<IIIII", lib_raw, j * LIBLIST_SIZE)
            nm = _read_cstr(dynstr, nm_off)
            if not nm and ts == 0 and csum == 0:
                continue
            libraries.append(
                LibListEntry(index=j, name=nm, time_stamp=ts, checksum=csum, interface_version=iv, flags=lflags)
            )

    # 4. Parse .got (8-byte entries) or static ECOFF .lita GP literal table
    got_values: list[int] = []
    got_va = 0
    got_sec = sec_by_name.get(".got") or sec_by_name.get(".lita")
    if got_sec and got_sec.has_file_data:
        got_va = got_sec.vaddr
        got_raw = _bounded(data, got_sec.file_offset, got_sec.size, got_sec.name)
        n_got = min(len(got_raw) // 8, MAX_TABLE_ENTRIES)
        got_values = list(struct.unpack_from(f"<{n_got}Q", got_raw, 0))

    # 5. Parse .dynsym (24-byte Tru64 Elf64_Sym: <IIQIBBH>)
    dynsym_sec = sec_by_name.get(".dynsym")
    n_dynsym = 0
    if dynsym_sec and dynsym_sec.has_file_data:
        n_dynsym = min(dynsym_sec.size // DYNSYM_SIZE, MAX_TABLE_ENTRIES)
    effective_symtabno = symtabno if symtabno is not None else n_dynsym

    got_index_to_dynsym: dict[int, int] = {}
    dynsym_to_got_index: dict[int, int] = {}
    for tidx, (loc_gotno, gotsym) in enumerate(got_tables):
        sym_end = got_tables[tidx + 1][1] if (tidx + 1) < len(got_tables) else effective_symtabno
        span = max(0, sym_end - gotsym)
        for k in range(span):
            gidx = loc_gotno + k
            sidx = gotsym + k
            if 0 <= gidx < len(got_values) and 0 <= sidx < n_dynsym:
                got_index_to_dynsym[gidx] = sidx
                dynsym_to_got_index.setdefault(sidx, gidx)

    dynsym: list[DynamicSymbol] = []
    if dynsym_sec and dynsym_sec.has_file_data:
        ds_raw = _bounded(data, dynsym_sec.file_offset, dynsym_sec.size, ".dynsym")
        for i in range(n_dynsym):
            st_name, _st_pad, st_val, st_size, st_info, st_other, st_shndx = struct.unpack_from(
                "<IIQIBBH", ds_raw, i * DYNSYM_SIZE
            )
            nm = _read_cstr(dynstr, st_name)
            bind = SYM_BIND_NAMES.get(st_info >> 4, f"BIND_{st_info >> 4}")
            stype = SYM_TYPE_NAMES.get(st_info & 0xF, f"TYPE_{st_info & 0xF}")
            sh_name = SPECIAL_SHNDX_NAMES.get(st_shndx, f"SEC_{st_shndx}")
            gidx = dynsym_to_got_index.get(i)
            gva_entry = (got_va + gidx * 8) if (gidx is not None and got_va) else None
            gval_entry = got_values[gidx] if (gidx is not None and gidx < len(got_values)) else None
            dynsym.append(
                DynamicSymbol(
                    index=i, name=nm, value=st_val, size=st_size, info=st_info,
                    other=st_other, shndx=st_shndx, bind=bind, sym_type=stype,
                    shndx_name=sh_name, got_index=gidx, got_va=gva_entry, got_value=gval_entry,
                )
            )

    # 6. Parse .rel.dyn (16-byte Elf64_Rel)
    relocations: list[DynamicRelocation] = []
    rel_sec = sec_by_name.get(".rel.dyn")
    if rel_sec and rel_sec.has_file_data:
        rel_raw = _bounded(data, rel_sec.file_offset, rel_sec.size, ".rel.dyn")
        n_rel = min(len(rel_raw) // REL_DYN_SIZE, MAX_TABLE_ENTRIES)
        for i in range(n_rel):
            r_off, r_info = struct.unpack_from("<QQ", rel_raw, i * REL_DYN_SIZE)
            if r_off == 0 and r_info == 0:
                continue
            r_sym = r_info >> 32
            r_type = r_info & 0xFFFFFFFF
            sym_name = dynsym[r_sym].name if 0 <= r_sym < len(dynsym) else None
            relocations.append(
                DynamicRelocation(index=i, offset=r_off, sym_index=r_sym, rel_type=r_type, symbol_name=sym_name)
            )

    # 7. Parse .pdata (8-byte Code Range Descriptors) and .xdata (Runtime Procedure Descriptors)
    procedures: list[ProcedureRange] = []
    pdata_sec = sec_by_name.get(".pdata")
    xdata_sec = sec_by_name.get(".xdata")
    xdata_raw = _bounded(data, xdata_sec.file_offset, xdata_sec.size, ".xdata") if (xdata_sec and xdata_sec.has_file_data) else b""
    text_sec = sec_by_name.get(".text")
    text_end = text_sec.end_va if text_sec else 0

    if pdata_sec and pdata_sec.has_file_data:
        pd_raw = _bounded(data, pdata_sec.file_offset, pdata_sec.size, ".pdata")
        n_pd = min(len(pd_raw) // PDATA_SIZE, MAX_TABLE_ENTRIES)
        raw_crds: list[tuple[int, int, int]] = []
        for i in range(n_pd):
            w0, w1 = struct.unpack_from("<II", pd_raw, i * PDATA_SIZE)
            if w0 == 0 and w1 == 0:
                continue
            begin_va = pdata_sec.vaddr + _sign32(w0 & ~3)
            raw_crds.append((i, begin_va, w1))

        for k, (raw_idx, begin_va, w1) in enumerate(raw_crds):
            if k + 1 < len(raw_crds) and raw_crds[k + 1][1] > begin_va:
                end_va = raw_crds[k + 1][1]
            elif text_end > begin_va:
                end_va = text_end
            else:
                end_va = begin_va

            # Trailing end-marker sentinel at end of .text/.init has no RPD and zero/sentinel size
            if w1 == 0 and end_va == begin_va:
                continue

            no_prolog = bool(w1 & 1)
            rpd_va: Optional[int] = None
            rpd_flags: Optional[int] = None
            entry_len: Optional[int] = None
            frame_sz: Optional[int] = None
            if w1 != 0:
                entry_va = pdata_sec.vaddr + raw_idx * PDATA_SIZE
                rpd_va = entry_va + 4 + _sign32(w1 & ~3)
                if xdata_sec and xdata_sec.vaddr <= rpd_va and rpd_va + 8 <= xdata_sec.end_va:
                    xoff = rpd_va - xdata_sec.vaddr
                    r0, r1 = struct.unpack_from("<II", xdata_raw, xoff)
                    rpd_flags = r0 & 0xFFFF
                    is_short = bool(rpd_flags & 0x0001)
                    if is_short:
                        entry_len = (r0 >> 24) & 0xFF
                        frame_sz = (r1 & 0xFFFF) * 8
                    elif rpd_va + 16 <= xdata_sec.end_va:
                        _r2, r3 = struct.unpack_from("<II", xdata_raw, xoff + 8)
                        entry_len = (r0 >> 16) & 0xFFFF
                        frame_sz = r3

            procedures.append(
                ProcedureRange(
                    index=len(procedures),
                    begin_va=begin_va,
                    end_va=end_va,
                    rpd_va=rpd_va,
                    no_prolog=no_prolog,
                    rpd_flags=rpd_flags,
                    entry_length_insns=entry_len,
                    frame_size=frame_sz,
                )
            )

    # 8. Parse optional 144-byte HDRR (0x1992) symbolic header (PDR + EXTR)
    hdrr: Optional[dict] = None
    hdrr_pdr_addrs: list[int] = []
    hdrr_externals: list[HdrrExternalSymbol] = []

    if symptr > 0 and symptr + HDRR_SIZE <= len(data):
        hvals = struct.unpack_from("<HHIIIIIIIIIIIQQQQQQQQQQQQ", data, symptr)
        if hvals[0] == HDRR_MAGIC:
            (
                h_magic, h_vstamp, iline_max, idn_max, ipd_max, isym_max, iopt_max, iaux_max,
                iss_max, iss_ext_max, ifd_max, crfd, iext_max,
                cb_line, cb_line_off, cb_dn_off, cb_pd_off, cb_sym_off, cb_opt_off,
                cb_aux_off, cb_ss_off, cb_ss_ext_off, cb_fd_off, cb_rfd_off, cb_ext_off,
            ) = hvals
            hdrr = {
                "magic": h_magic,
                "vstamp": h_vstamp,
                "iline_max": iline_max,
                "ipd_max": ipd_max,
                "isym_max": isym_max,
                "iss_max": iss_max,
                "iss_ext_max": iss_ext_max,
                "ifd_max": ifd_max,
                "iext_max": iext_max,
                "cb_pd_offset": cb_pd_off,
                "cb_ss_ext_offset": cb_ss_ext_off,
                "cb_fd_offset": cb_fd_off,
                "cb_ext_offset": cb_ext_off,
            }
            if ipd_max > 0 and cb_pd_off > 0 and cb_pd_off + ipd_max * PDR_SIZE <= len(data):
                for i in range(min(ipd_max, MAX_TABLE_ENTRIES)):
                    adr = struct.unpack_from("<Q", data, cb_pd_off + i * PDR_SIZE)[0]
                    hdrr_pdr_addrs.append(adr)
            ss_ext = (
                data[cb_ss_ext_off:cb_ss_ext_off + iss_ext_max]
                if (iss_ext_max > 0 and cb_ss_ext_off > 0 and cb_ss_ext_off + iss_ext_max <= len(data))
                else b""
            )
            if iext_max > 0 and cb_ext_off > 0 and cb_ext_off + iext_max * EXTR_SIZE <= len(data):
                for i in range(min(iext_max, MAX_TABLE_ENTRIES)):
                    val, iss, bitfield, _eflags, ifd = struct.unpack_from("<QIIIi", data, cb_ext_off + i * EXTR_SIZE)
                    st = bitfield & 0x3F
                    sc = (bitfield >> 6) & 0x1F
                    nm = _read_cstr(ss_ext, iss)
                    hdrr_externals.append(
                        HdrrExternalSymbol(
                            index=i, name=nm, value=val, st=st,
                            st_name=HDRR_ST_NAMES.get(st, f"st_{st}"), sc=sc, ifd=ifd,
                        )
                    )

    return AlphaEcoffImage(
        data=data,
        source=source,
        file_header=file_header,
        aout_header=aout_header,
        sections=sections,
        dynamic_entries=dynamic_entries,
        libraries=libraries,
        needed_libraries=needed_libraries,
        soname=soname,
        rpath=rpath,
        dynsym=dynsym,
        got_tables=got_tables,
        got_values=got_values,
        got_va=got_va,
        got_index_to_dynsym=got_index_to_dynsym,
        relocations=relocations,
        procedures=procedures,
        hdrr=hdrr,
        hdrr_pdr_addrs=hdrr_pdr_addrs,
        hdrr_externals=hdrr_externals,
    )


def read_alpha_ecoff(path: str | Path) -> AlphaEcoffImage:
    input_path = Path(path)
    return parse_alpha_ecoff(input_path.read_bytes(), str(input_path))
