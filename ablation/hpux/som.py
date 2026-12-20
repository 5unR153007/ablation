"""Bounded HP-UX SOM container, symbol, compilation-unit, and dynamic-linkage parser."""
from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field
import hashlib
from pathlib import Path
import struct
from typing import Iterator, Optional

from .pa_risc import Instruction, PaRiscDecoder, extract_17, extract_21, low_sign_extend

HEADER_WORDS = (
    "version_id", "file_time_secs", "file_time_nanosecs", "entry_space",
    "entry_subspace", "entry_offset", "aux_header_location", "aux_header_size",
    "som_length", "presumed_dp", "space_location", "space_total",
    "subspace_location", "subspace_total", "loader_fixup_location",
    "loader_fixup_total", "space_strings_location", "space_strings_size",
    "init_array_location", "init_array_total", "compiler_location",
    "compiler_total", "symbol_location", "symbol_total",
    "fixup_request_location", "fixup_request_total", "symbol_strings_location",
    "symbol_strings_size", "unloadable_sp_location", "unloadable_sp_size",
    "checksum",
)
DL_WORDS = (
    "hdr_version", "ltptr_value", "shlib_list_loc", "shlib_list_count",
    "import_list_loc", "import_list_count", "hash_table_loc", "hash_table_size",
    "export_list_loc", "export_list_count", "string_table_loc", "string_table_size",
    "dreloc_loc", "dreloc_count", "dlt_loc", "plt_loc", "dlt_count", "plt_count",
    "highwater_flags", "export_ext_loc", "module_loc", "module_count", "elaborator",
    "initializer", "embedded_path", "initializer_count", "tdsize", "fastbind_list_loc",
)
EXEC_WORDS = (
    "exec_tsize", "exec_tmem", "exec_tfile", "exec_dsize", "exec_dmem",
    "exec_dfile", "exec_bsize", "exec_entry", "exec_flags", "exec_bfill",
)
SUPPORTED_DL_HDR_VERSIONS = frozenset({
    0x054EF630,  # 89060912: HP-UX 8.x/9.x OLD_HDR_VERSION
    0x058C7910,  # 93092112: HP-UX 10.x/11.x official HDR_VERSION (<dl.h>)
    0x058C9C70,  # Alternate HP-UX 10.x/11.x DL header stamp
})
SOM_MAGIC_NAMES = {
    0x0104: "RELOC_MAGIC",
    0x0107: "EXEC_MAGIC",
    0x0108: "SHARE_MAGIC",
    0x010B: "DEMAND_MAGIC",
    0x010D: "DL_MAGIC",
    0x010E: "SHL_MAGIC",
}
AUX_HEADER_TYPES = {
    1: "VERSION_AUX_ID",
    4: "SOM_EXEC_AUX_ID",
    6: "COPYRIGHT_AUX_ID",
    7: "SHLIB_VERSION_OLD_AUX_ID",
    9: "USER_VERSION_AUX_ID",
    11: "SHLIB_VERSION_AUX_ID",
}
SYMBOL_TYPES = {
    0: "NULL", 1: "ABSOLUTE", 2: "DATA", 3: "CODE", 4: "PRI_PROG",
    5: "SEC_PROG", 6: "ENTRY", 7: "STORAGE", 8: "STUB", 9: "MODULE",
    10: "SYM_EXT", 11: "ARG_EXT", 12: "MILLICODE", 13: "PLABEL",
    14: "OCT_DIS", 15: "MILLI_EXT", 16: "TSTORAGE", 17: "COMDAT",
}
SYMBOL_SCOPES = {
    0: "UNSAT",
    1: "EXTERNAL",
    2: "LOCAL",
    3: "UNIVERSAL",
}
CODE_SYMBOL_TYPES = frozenset({3, 4, 5, 6, 12})
PRIVILEGE_MASKED_TYPES = frozenset({3, 4, 5, 6, 8, 12})
DRELOC_TYPES = {
    1: "DR_PLABEL_EXT", 2: "DR_PLABEL_INT", 3: "DR_DATA_EXT",
    4: "DR_DATA_INT", 5: "DR_PROPAGATE", 6: "DR_INVOKE", 7: "DR_TEXT_INT",
}
EXECUTABLE_SUBSPACE_NAMES = frozenset({"$CODE$", "$MILLICODE$", "$STUBS$"})
MAX_TABLE_ENTRIES = 1_000_000


class SomError(ValueError):
    pass


def _bounded(data: bytes, offset: int, size: int, label: str) -> None:
    if offset < 0 or size < 0 or offset + size > len(data):
        raise SomError(f"{label} outside input: offset={offset:#x}, size={size:#x}")


def _u32(data: bytes, offset: int) -> int:
    _bounded(data, offset, 4, "32-bit word")
    return struct.unpack_from(">I", data, offset)[0]


def _cstring(data: bytes, offset: int) -> str:
    _bounded(data, offset, 1, "string")
    end = data.find(b"\0", offset)
    if end < 0:
        raise SomError(f"unterminated string at {offset:#x}")
    return data[offset:end].decode("latin1")


def _optional_cstring(table: bytes, offset: int) -> str:
    if offset == 0 or offset >= len(table):
        return ""
    end = table.find(b"\0", offset)
    if end < 0:
        raise SomError(f"unterminated string at {offset:#x}")
    return table[offset:end].decode("latin1")


def _length_prefixed(data: bytes, offset: int) -> str:
    size = _u32(data, offset)
    _bounded(data, offset + 4, size, "length-prefixed string")
    return data[offset + 4:offset + 4 + size].decode("latin1")


def _som_header_checksum(data: bytes) -> int:
    words = struct.unpack_from(">31I", data, 0)
    acc = 0
    for word in words:
        acc ^= word
    return acc


@dataclass(frozen=True)
class AuxHeader:
    index: int
    aux_id: int
    type_id: int
    type_name: str
    length: int
    file_offset: int
    details: dict = field(default_factory=dict)


@dataclass(frozen=True)
class Space:
    index: int
    name: str
    flags: int
    space_number: int
    subspace_index: int
    subspace_quantity: int
    loader_fix_index: int
    loader_fix_quantity: int
    init_pointer_index: int
    init_pointer_quantity: int


@dataclass(frozen=True)
class Subspace:
    index: int
    name: str
    space_index: int
    flags: int
    file_offset: int
    initialized_size: int
    va: int
    size: int
    alignment: int
    fixup_index: int
    fixup_count: int

    @property
    def end(self) -> int:
        return self.va + self.size

    def contains(self, va: int) -> bool:
        return self.va <= va < self.end


@dataclass(frozen=True)
class SomSymbol:
    index: int
    name: str
    qualifier_name: str
    symbol_type: int
    symbol_scope: int
    raw_value: int
    va: int
    symbol_info: int
    flags_word: int
    file_offset: int

    @property
    def type_name(self) -> str:
        return SYMBOL_TYPES.get(self.symbol_type, "UNKNOWN")

    @property
    def scope_name(self) -> str:
        return SYMBOL_SCOPES.get(self.symbol_scope, f"SCOPE_{self.symbol_scope}")


@dataclass(frozen=True)
class CompilationUnit:
    index: int
    name: str
    options: str
    language_name: str
    product_id: str
    version_id: str
    compile_time_secs: int
    source_time_secs: int
    file_offset: int


@dataclass(frozen=True)
class ImportEntry:
    index: int
    name: Optional[str]
    reserved2: int
    type: int
    reserved1: int
    file_offset: int

    @property
    def type_name(self) -> str:
        return SYMBOL_TYPES.get(self.type, "UNKNOWN")

    @property
    def bypassable(self) -> bool:
        return bool(self.reserved1 & 0x80)

    @property
    def external(self) -> bool:
        return self.reserved2 != 0xFFFF

    @property
    def is_code_import(self) -> bool:
        return self.type == 3


@dataclass(frozen=True)
class ExportEntry:
    index: int
    next_index: int
    name: Optional[str]
    value: int
    info: int
    type: int
    flags: int
    module_index: int
    file_offset: int

    @property
    def type_name(self) -> str:
        return SYMBOL_TYPES.get(self.type, "UNKNOWN")


@dataclass(frozen=True)
class DltEntry:
    index: int
    import_index: int
    value: int
    file_offset: int


@dataclass(frozen=True)
class PltEntry:
    index: int
    import_index: int
    va: int
    proc_addr: int
    ltptr_value: int
    file_offset: int


@dataclass(frozen=True)
class DynamicRelocation:
    index: int
    shlib: int
    symbol: int
    location: int
    value: int
    type: int
    module_index: int
    file_offset: int

    @property
    def type_name(self) -> str:
        return DRELOC_TYPES.get(self.type, "UNKNOWN")


@dataclass(frozen=True)
class UnwindEntry:
    start: int
    end: int
    frame_info: int
    reserved: int

    def contains(self, va: int) -> bool:
        return self.start <= va < self.end


@dataclass
class SomImage:
    data: bytes
    source: str
    header: dict
    exec_header: dict
    dynamic_header: dict
    subspaces: list[Subspace]
    shared_libraries: list[dict]
    imports: list[ImportEntry]
    exports: list[ExportEntry]
    dynamic_relocations: list[DynamicRelocation]
    dlt: list[DltEntry]
    plt: list[PltEntry]
    unwind: list[UnwindEntry]
    decoder: PaRiscDecoder = field(default_factory=PaRiscDecoder)
    aux_headers: list[AuxHeader] = field(default_factory=list)
    spaces: list[Space] = field(default_factory=list)
    symbols: list[SomSymbol] = field(default_factory=list)
    compilation_units: list[CompilationUnit] = field(default_factory=list)
    initializers: list[dict] = field(default_factory=list)
    embedded_path: Optional[str] = None
    _plt_by_proc: dict[int, ImportEntry] = field(default_factory=dict, init=False, repr=False)
    _stub_by_va: dict[int, SomSymbol] = field(default_factory=dict, init=False, repr=False)
    _code_syms_by_va: dict[int, list[SomSymbol]] = field(default_factory=dict, init=False, repr=False)
    _code_exp_by_va: dict[int, ExportEntry] = field(default_factory=dict, init=False, repr=False)

    def __post_init__(self) -> None:
        self._plt_by_proc = {}
        for item in self.plt:
            if item.proc_addr:
                self._plt_by_proc.setdefault(item.proc_addr & ~3, self.imports[item.import_index])
        self._stub_by_va = {}
        self._code_syms_by_va = {}
        for sym in self.symbols:
            if not sym.name:
                continue
            if sym.symbol_type == 8:
                self._stub_by_va.setdefault(sym.va, sym)
            elif sym.symbol_type in CODE_SYMBOL_TYPES:
                self._code_syms_by_va.setdefault(sym.va, []).append(sym)
        self._code_exp_by_va = {}
        for exp in self.exports:
            if exp.name and exp.type == 3:
                self._code_exp_by_va.setdefault(exp.value & ~3, exp)

    @property
    def sha256(self) -> str:
        return hashlib.sha256(self.data).hexdigest()

    @property
    def is_shared_library(self) -> bool:
        return self.header.get("a_magic") == 0x010E

    @property
    def entry(self) -> int:
        return self.exec_header["exec_entry"]

    @property
    def text_range(self) -> tuple[int, int]:
        return self.exec_header["exec_tmem"], self.exec_header["exec_tmem"] + self.exec_header["exec_tsize"]

    @property
    def data_range(self) -> tuple[int, int]:
        return self.exec_header["exec_dmem"], self.exec_header["exec_dmem"] + self.exec_header["exec_dsize"]

    def subspace_for_va(self, va: int) -> Optional[Subspace]:
        return next((section for section in self.subspaces if section.contains(va)), None)

    def bytes_at(self, va: int, size: int) -> bytes:
        section = self.subspace_for_va(va)
        if section is None or va + size > section.end:
            raise SomError(f"VA range {va:#x}+{size:#x} is not mapped")
        offset = section.file_offset + va - section.va
        if offset < section.file_offset or offset + size > section.file_offset + section.initialized_size:
            raise SomError(f"VA range {va:#x}+{size:#x} is uninitialized")
        _bounded(self.data, offset, size, "mapped bytes")
        return self.data[offset:offset + size]

    def _try_bytes_at(self, va: int, size: int) -> Optional[bytes]:
        try:
            return self.bytes_at(va, size)
        except SomError:
            return None

    def instructions(self, start: int, end: int, maximum: int = 100000) -> Iterator[Instruction]:
        if start < 0 or end <= start:
            raise SomError("invalid instruction range")
        if end - start > maximum * 4:
            raise SomError("instruction range exceeds configured maximum")
        if self.subspace_for_va(start) is None or self.subspace_for_va(end - 1) is None:
            raise SomError("instruction range includes an unmapped address")
        count = 0
        for va in range(start, end, 4):
            yield self.decoder.decode(struct.unpack_from(">I", self.bytes_at(va, 4))[0], va)
            count += 1
            if count >= maximum:
                break

    def function_at(self, va: int) -> Optional[UnwindEntry]:
        return next((entry for entry in self.unwind if entry.contains(va)), None)

    def import_for_plt(self, entry: PltEntry) -> ImportEntry:
        return self.imports[entry.import_index]

    def _preferred_code_symbol(self, va: int) -> Optional[SomSymbol]:
        candidates = self._code_syms_by_va.get(va & ~3)
        if not candidates:
            return None
        # Prefer named non-internal symbols, then millicode ($$...), then any symbol.
        for sym in candidates:
            if not sym.name.startswith("$"):
                return sym
        for sym in candidates:
            if sym.name.startswith("$$"):
                return sym
        return candidates[0]

    def function_name(self, entry: UnwindEntry) -> Optional[str]:
        sym = self._preferred_code_symbol(entry.start)
        if sym is not None:
            return sym.name
        exp = self._code_exp_by_va.get(entry.start & ~3)
        return exp.name if exp is not None else None

    def resolve_pic_long_branch(self, va: int) -> Optional[int]:
        """Decode HP-UX SOM 16-byte PIC long-branch trampoline.

        Canonical sequence:
            b,l .+8, r1            (0xe8200000)
            addil L%disp, r1, r1   (opcode 0x0a, r=1)
            ldo R%disp(r1), r1     (opcode 0x0d, b=1, t=1)
            bv[,n] r0(r1)          (0xe820c000 or 0xe820c002)
        """
        raw = self._try_bytes_at(va, 16)
        if raw is None or len(raw) < 16:
            return None
        w0, w1, w2, w3 = struct.unpack_from(">4I", raw, 0)
        if (
            w0 == 0xE8200000
            and (w1 >> 21) == ((0x0A << 5) | 1)
            and (w2 >> 16) == 0x3421
            and (w3 & 0xFFFFFFFD) == 0xE820C000
        ):
            return (va + 8 + extract_21(w1) + low_sign_extend(w2 & 0x3FFF, 14)) & 0xFFFFFFFF
        return None

    def resolve_export_stub(self, va: int) -> Optional[int]:
        """Decode HP-UX SOM 24-byte export stub branching to procedure body.

        Canonical sequence:
            b,l target, rp         (0xe8400000 mask 0xffe0e000)
            nop                    (0x08000240)
            ldw -18(sp), rp        (0x4bc23fd1)
            ldsid (rp), r1         (0x004010a1)
            mtsp r1, sr0           (0x00011820)
            be,n 0(sr0, rp)        (0xe0400002)
        """
        raw = self._try_bytes_at(va, 24)
        if raw is None or len(raw) < 24:
            return None
        w0, w1, w2, w3, w4, w5 = struct.unpack_from(">6I", raw, 0)
        if (
            (w0 & 0xFFE0E000) == 0xE8400000
            and w1 == 0x08000240
            and w2 == 0x4BC23FD1
            and w3 == 0x004010A1
            and w4 == 0x00011820
            and w5 == 0xE0400002
        ):
            return (va + 8 + extract_17(w0)) & 0xFFFFFFFF
        return None

    def resolve_target(self, va: Optional[int], _depth: int = 0) -> dict:
        if va is None:
            return {"name": None, "kind": "indirect", "resolved_va": None}
        aligned = va & ~3
        plt_imp = self._plt_by_proc.get(aligned)
        if plt_imp is not None:
            return {"name": plt_imp.name, "kind": "plt", "resolved_va": aligned}
        stub = self._stub_by_va.get(aligned)
        if stub is not None:
            return {"name": stub.name, "kind": "stub", "resolved_va": aligned}
        sym = self._preferred_code_symbol(aligned)
        if sym is not None:
            return {"name": sym.name, "kind": "symbol", "resolved_va": aligned}
        exp = self._code_exp_by_va.get(aligned)
        if exp is not None:
            return {"name": exp.name, "kind": "export", "resolved_va": aligned}
        if _depth < 1:
            tramp = self.resolve_pic_long_branch(aligned)
            if tramp is not None and tramp != aligned:
                inner = self.resolve_target(tramp, _depth=_depth + 1)
                if inner["name"] is not None:
                    return {
                        "name": inner["name"],
                        "kind": "pic_trampoline",
                        "resolved_va": tramp,
                        "via_kind": inner["kind"],
                    }
        return {"name": None, "kind": "unresolved", "resolved_va": aligned}

    def name_for_stub(self, va: int) -> Optional[str]:
        entry = self._plt_by_proc.get(va & ~3)
        if entry is not None:
            return entry.name
        resolved = self.resolve_target(va)
        return resolved["name"]

    def call_sites(
        self,
        start: int,
        end: int,
        maximum: int = 100000,
        true_calls_only: bool = False,
    ) -> Iterator[dict]:
        for instruction in self.instructions(start, end, maximum):
            if true_calls_only:
                if not instruction.is_true_call:
                    continue
            elif not instruction.is_call:
                continue
            target = instruction.branch_target
            function = self.function_at(instruction.address)
            resolved = self.resolve_target(target)
            yield {
                "call_va": instruction.address,
                "target_va": target,
                "name": resolved["name"],
                "resolution_kind": resolved["kind"],
                "resolved_va": resolved["resolved_va"],
                "is_true_call": instruction.is_true_call,
                "owner_start": function.start if function else None,
                "owner_end": function.end if function else None,
                "owner_name": self.function_name(function) if function else None,
                "instruction": instruction.text(),
            }

    def code_inventory(self) -> dict:
        subspace_stats = []
        total_words = known_words = unknown_words = 0
        total_is_call = true_calls = uncond_branches = pic_pc_reads = 0
        resolved_true_calls = unresolved_true_calls = 0
        resolution_kinds: Counter[str] = Counter()
        trampolines: dict[int, dict] = {}

        for section in self.subspaces:
            if section.name not in EXECUTABLE_SUBSPACE_NAMES or section.initialized_size == 0:
                continue
            usable = section.initialized_size - (section.initialized_size % 4)
            sec_words = sec_known = sec_unknown = 0
            for off in range(0, usable, 4):
                va = section.va + off
                word = struct.unpack_from(">I", self.data, section.file_offset + off)[0]
                ins = self.decoder.decode(word, va)
                sec_words += 1
                if ins.known:
                    sec_known += 1
                else:
                    sec_unknown += 1
                if not ins.is_call:
                    continue
                total_is_call += 1
                if ins.is_unconditional_branch:
                    uncond_branches += 1
                    continue
                if ins.is_pic_pc_read:
                    pic_pc_reads += 1
                    continue
                true_calls += 1
                res = self.resolve_target(ins.branch_target)
                resolution_kinds[res["kind"]] += 1
                if res["name"] is not None:
                    resolved_true_calls += 1
                    if res["kind"] == "pic_trampoline" and ins.branch_target is not None:
                        trampolines.setdefault(
                            ins.branch_target,
                            {
                                "stub_va": ins.branch_target,
                                "target_va": res["resolved_va"],
                                "name": res["name"],
                                "via_kind": res.get("via_kind"),
                                "call_count": 0,
                            },
                        )
                        trampolines[ins.branch_target]["call_count"] += 1
                else:
                    unresolved_true_calls += 1

            total_words += sec_words
            known_words += sec_known
            unknown_words += sec_unknown
            subspace_stats.append({
                "index": section.index,
                "name": section.name,
                "va": section.va,
                "size": section.size,
                "initialized_size": section.initialized_size,
                "words": sec_words,
                "known": sec_known,
                "unknown": sec_unknown,
            })

        unwind_named = sum(1 for item in self.unwind if self.function_name(item) is not None)
        export_stub_count = sum(
            1 for exp in self.exports
            if exp.type == 3 and self.resolve_export_stub(exp.value & ~3) is not None
        )
        symbol_type_counts = Counter(sym.type_name for sym in self.symbols)

        return {
            "source": self.source,
            "sha256": self.sha256,
            "magic_name": SOM_MAGIC_NAMES.get(self.header.get("a_magic"), "UNKNOWN"),
            "checksum_valid": self.header.get("checksum_valid"),
            "executable_subspaces": subspace_stats,
            "instructions": {
                "total": total_words,
                "known": known_words,
                "unknown": unknown_words,
            },
            "unwind": {
                "total": len(self.unwind),
                "named": unwind_named,
                "unnamed": len(self.unwind) - unwind_named,
            },
            "calls": {
                "decoder_is_call_total": total_is_call,
                "unconditional_r0_branches_filtered": uncond_branches,
                "pic_pc_reads_filtered": pic_pc_reads,
                "true_calls": true_calls,
                "resolved": resolved_true_calls,
                "unresolved": unresolved_true_calls,
                "by_resolution_kind": dict(sorted(resolution_kinds.items())),
                "unique_pic_trampolines": len(trampolines),
            },
            "export_stubs_detected": export_stub_count,
            "symbols_by_type": dict(sorted(symbol_type_counts.items())),
            "compilation_units_count": len(self.compilation_units),
            "initializers": self.initializers,
            "embedded_path": self.embedded_path,
            "pic_trampolines": sorted(trampolines.values(), key=lambda x: x["stub_va"]),
        }

    def to_dict(self, full: bool = False) -> dict:
        result = {
            "source": self.source,
            "sha256": self.sha256,
            "header": self.header,
            "exec_header": self.exec_header,
            "dynamic_header": self.dynamic_header,
            "aux_headers": [item.__dict__ for item in self.aux_headers],
            "spaces": [item.__dict__ for item in self.spaces],
            "subspaces": [item.__dict__ for item in self.subspaces],
            "shared_libraries": self.shared_libraries,
            "embedded_path": self.embedded_path,
            "initializers": self.initializers,
            "counts": {
                "aux_headers": len(self.aux_headers),
                "spaces": len(self.spaces),
                "subspaces": len(self.subspaces),
                "symbols": len(self.symbols),
                "compilation_units": len(self.compilation_units),
                "imports": len(self.imports),
                "exports": len(self.exports),
                "dynamic_relocations": len(self.dynamic_relocations),
                "dlt": len(self.dlt),
                "plt": len(self.plt),
                "unwind": len(self.unwind),
                "external_code_imports": sum(item.type == 3 and item.external for item in self.imports),
                "code_imports": sum(item.type == 3 for item in self.imports),
                "bypassable_code_imports": sum(item.type == 3 and item.bypassable for item in self.imports),
            },
        }
        if full:
            result.update({
                "imports": [{**item.__dict__, "type_name": item.type_name} for item in self.imports],
                "exports": [
                    {
                        **item.__dict__,
                        "type_name": item.type_name,
                        "export_stub_target": self.resolve_export_stub(item.value & ~3) if item.type == 3 else None,
                    }
                    for item in self.exports
                ],
                "dynamic_relocations": [{**item.__dict__, "type_name": item.type_name} for item in self.dynamic_relocations],
                "dlt": [item.__dict__ for item in self.dlt],
                "plt": [item.__dict__ for item in self.plt],
                "unwind": [{**item.__dict__, "name": self.function_name(item)} for item in self.unwind],
                "symbols": [{**item.__dict__, "type_name": item.type_name, "scope_name": item.scope_name} for item in self.symbols],
                "compilation_units": [item.__dict__ for item in self.compilation_units],
            })
        return result


def _parse_aux_headers(data: bytes, aux_loc: int, aux_size: int) -> tuple[list[AuxHeader], dict]:
    _bounded(data, aux_loc, aux_size, "auxiliary headers")
    pos = aux_loc
    end = aux_loc + aux_size
    aux_headers: list[AuxHeader] = []
    exec_header: Optional[dict] = None
    index = 0
    while pos + 8 <= end:
        aux_id, aux_length = struct.unpack_from(">II", data, pos)
        if aux_length > end - (pos + 8):
            raise SomError(f"auxiliary header length {aux_length:#x} exceeds auxiliary header region at {pos:#x}")
        type_id = aux_id & 0xFFFF
        type_name = AUX_HEADER_TYPES.get(type_id, f"AUX_TYPE_{type_id}")
        body_off = pos + 8
        details: dict = {}
        if type_id == 4 and aux_length >= 0x28:
            exec_header = dict(zip(EXEC_WORDS, struct.unpack_from(">10I", data, body_off)))
            details = dict(exec_header)
        elif type_id == 1 and aux_length >= 24:
            # SOM version_aux_header: user_version[12], version_string[12], timestamp (optional)
            part_a = data[body_off:body_off + 12].split(b"\0", 1)[0].decode("latin1")
            part_b = data[body_off + 12:body_off + 24].split(b"\0", 1)[0].decode("latin1")
            details = {"product": part_a, "version": part_b}
            if aux_length >= 32:
                secs, nsecs = struct.unpack_from(">II", data, body_off + 24)
                details["time_secs"] = secs
                details["time_nanosecs"] = nsecs
        elif type_id == 11 and aux_length >= 4:
            details = {"shlib_version": struct.unpack_from(">I", data, body_off)[0]}
        elif type_id == 6 and aux_length > 0:
            details = {"text": data[body_off:body_off + aux_length].split(b"\0", 1)[0].decode("latin1")}
        aux_headers.append(AuxHeader(index, aux_id, type_id, type_name, aux_length, pos, details))
        pos += 8 + aux_length
        index += 1
    if exec_header is None:
        raise SomError("missing executable auxiliary header")
    return aux_headers, exec_header


def _parse_symbols(data: bytes, header: dict) -> list[SomSymbol]:
    sym_loc = header["symbol_location"]
    sym_total = header["symbol_total"]
    str_loc = header["symbol_strings_location"]
    str_size = header["symbol_strings_size"]
    if sym_loc == 0 or sym_total == 0:
        return []
    if sym_total > MAX_TABLE_ENTRIES:
        raise SomError(f"symbol_total exceeds safety limit: {sym_total}")
    _bounded(data, sym_loc, sym_total * 20, "symbol dictionary")
    _bounded(data, str_loc, str_size, "symbol strings")
    sym_strings = data[str_loc:str_loc + str_size]
    symbols: list[SomSymbol] = []
    for index in range(sym_total):
        offset = sym_loc + index * 20
        flags_word, name_idx, qual_idx, sym_info, raw_value = struct.unpack_from(">5I", data, offset)
        sym_type = (flags_word >> 24) & 0x3F
        sym_scope = (flags_word >> 20) & 0x0F
        va = (raw_value & ~3) if sym_type in PRIVILEGE_MASKED_TYPES else raw_value
        symbols.append(
            SomSymbol(
                index=index,
                name=_optional_cstring(sym_strings, name_idx),
                qualifier_name=_optional_cstring(sym_strings, qual_idx),
                symbol_type=sym_type,
                symbol_scope=sym_scope,
                raw_value=raw_value,
                va=va,
                symbol_info=sym_info,
                flags_word=flags_word,
                file_offset=offset,
            )
        )
    return symbols


def _parse_compilation_units(data: bytes, header: dict) -> list[CompilationUnit]:
    comp_loc = header["compiler_location"]
    comp_total = header["compiler_total"]
    str_loc = header["symbol_strings_location"]
    str_size = header["symbol_strings_size"]
    if comp_loc == 0 or comp_total == 0 or str_size == 0:
        return []
    if comp_total > MAX_TABLE_ENTRIES:
        raise SomError(f"compiler_total exceeds safety limit: {comp_total}")
    _bounded(data, comp_loc, comp_total * 36, "compilation unit dictionary")
    _bounded(data, str_loc, str_size, "compilation unit strings")
    sym_strings = data[str_loc:str_loc + str_size]
    units: list[CompilationUnit] = []
    for index in range(comp_total):
        offset = comp_loc + index * 36
        words = struct.unpack_from(">9I", data, offset)
        raw_name = _optional_cstring(sym_strings, words[0])
        if "\n" in raw_name:
            unit_name, unit_opts = raw_name.split("\n", 1)
        else:
            unit_name, unit_opts = raw_name, ""
        units.append(
            CompilationUnit(
                index=index,
                name=unit_name.strip(),
                options=unit_opts.strip(),
                language_name=_optional_cstring(sym_strings, words[1]).strip(),
                product_id=_optional_cstring(sym_strings, words[2]).strip(),
                version_id=_optional_cstring(sym_strings, words[3]).strip(),
                compile_time_secs=words[5],
                source_time_secs=words[7],
                file_offset=offset,
            )
        )
    return units


def parse_som(data: bytes, source: str = "<bytes>") -> SomImage:
    if len(data) < 128:
        raise SomError("input is too short for a SOM header")
    system_id, magic = struct.unpack_from(">HH", data, 0)
    if magic not in SOM_MAGIC_NAMES:
        raise SomError(f"unsupported SOM magic {magic:#06x}")
    header = dict(zip(HEADER_WORDS, struct.unpack_from(">31I", data, 4)))
    computed_checksum = _som_header_checksum(data)
    header.update({
        "system_id": system_id,
        "a_magic": magic,
        "magic_name": SOM_MAGIC_NAMES[magic],
        "checksum_computed": computed_checksum,
        "checksum_valid": computed_checksum == header["checksum"],
    })
    aux_headers, exec_header = _parse_aux_headers(
        data,
        header["aux_header_location"],
        header["aux_header_size"],
    )
    text_file, data_file = exec_header["exec_tfile"], exec_header["exec_dfile"]
    if header["space_total"] > MAX_TABLE_ENTRIES or header["subspace_total"] > MAX_TABLE_ENTRIES:
        raise SomError("space or subspace table count exceeds safety limit")
    for label, offset, size in (
        ("space strings", header["space_strings_location"], header["space_strings_size"]),
        ("space dictionary", header["space_location"], header["space_total"] * 36),
        ("subspace dictionary", header["subspace_location"], header["subspace_total"] * 40),
    ):
        _bounded(data, offset, size, label)
    space_strings = data[header["space_strings_location"]:header["space_strings_location"] + header["space_strings_size"]]

    spaces: list[Space] = []
    for index in range(header["space_total"]):
        offset = header["space_location"] + index * 36
        (
            name_index, flags, space_number, subspace_index, subspace_quantity,
            loader_fix_index, loader_fix_quantity, init_pointer_index, init_pointer_quantity,
        ) = struct.unpack_from(">9I", data, offset)
        spaces.append(
            Space(
                index, _cstring(space_strings, name_index), flags, space_number,
                subspace_index, subspace_quantity, loader_fix_index,
                loader_fix_quantity, init_pointer_index, init_pointer_quantity,
            )
        )

    subspaces: list[Subspace] = []
    for index in range(header["subspace_total"]):
        offset = header["subspace_location"] + index * 40
        space_index, flags, file_offset, initialized_size, va, size, alignment, name_index, fixup_index, fixup_count = struct.unpack_from(">10I", data, offset)
        subspaces.append(Subspace(index, _cstring(space_strings, name_index), space_index, flags, file_offset, initialized_size, va, size, alignment, fixup_index, fixup_count))

    shlib_info_sub = next((item for item in subspaces if item.name == "$SHLIB_INFO$"), None)
    has_nonempty_shlib_info = shlib_info_sub is not None and shlib_info_sub.initialized_size >= 0x70
    cand_dl_header: Optional[dict] = None
    if text_file + 0x70 <= len(data):
        cand_dl_header = dict(zip(DL_WORDS, struct.unpack_from(">28I", data, text_file)))

    is_static_som = (
        not has_nonempty_shlib_info
        and (cand_dl_header is None or cand_dl_header["hdr_version"] not in SUPPORTED_DL_HDR_VERSIONS)
    )

    shared_libraries = []
    imports: list[ImportEntry] = []
    exports: list[ExportEntry] = []
    dynamic_relocations: list[DynamicRelocation] = []
    dlt: list[DltEntry] = []
    plt: list[PltEntry] = []
    initializers: list[dict] = []
    embedded_path: Optional[str] = None

    if is_static_som:
        dynamic_header = {k: 0 for k in DL_WORDS}
        dynamic_header["static_linked"] = True
    else:
        _bounded(data, text_file, 0x70, "dynamic loader header")
        dynamic_header = dict(zip(DL_WORDS, struct.unpack_from(">28I", data, text_file)))
        if dynamic_header["hdr_version"] not in SUPPORTED_DL_HDR_VERSIONS:
            raise SomError(f"unsupported dynamic-loader version {dynamic_header['hdr_version']:#x}")
        if dynamic_header["dlt_count"] + dynamic_header["plt_count"] != dynamic_header["import_list_count"]:
            raise SomError("DLT and PLT counts do not cover the import list")
        for count_key in ("shlib_list_count", "import_list_count", "export_list_count", "dreloc_count", "dlt_count", "plt_count"):
            if dynamic_header[count_key] > MAX_TABLE_ENTRIES:
                raise SomError(f"{count_key} exceeds safety limit: {dynamic_header[count_key]}")
        strings_offset = text_file + dynamic_header["string_table_loc"]
        strings_size = dynamic_header["string_table_size"]
        _bounded(data, strings_offset, strings_size, "dynamic strings")
        strings = data[strings_offset:strings_offset + strings_size]

        def name_at(index: int) -> Optional[str]:
            return None if index == 0xFFFFFFFF else _cstring(strings, index)

        if dynamic_header["hdr_version"] != 0x054EF630 and dynamic_header["embedded_path"] != 0xFFFFFFFF:
            if dynamic_header["embedded_path"] < strings_size:
                candidate = _cstring(strings, dynamic_header["embedded_path"])
                if candidate:
                    embedded_path = candidate

        for index in range(dynamic_header["shlib_list_count"]):
            offset = text_file + dynamic_header["shlib_list_loc"] + index * 8
            _bounded(data, offset, 8, "shared-library entry")
            name_index, flags, bind, highwater = struct.unpack_from(">IBBH", data, offset)
            shared_libraries.append({"index": index, "name": name_at(name_index), "flags": flags, "bind": bind, "highwater_mark": highwater})

        for index in range(dynamic_header["import_list_count"]):
            offset = text_file + dynamic_header["import_list_loc"] + index * 8
            _bounded(data, offset, 8, "import entry")
            name_index, reserved2, symbol_type, reserved1 = struct.unpack_from(">IHBB", data, offset)
            imports.append(ImportEntry(index, name_at(name_index), reserved2, symbol_type, reserved1, offset))

        for index in range(dynamic_header["export_list_count"]):
            offset = text_file + dynamic_header["export_list_loc"] + index * 20
            _bounded(data, offset, 20, "export entry")
            next_index, name_index, value, info, symbol_type, flags, module_index = struct.unpack_from(">iiiIBBH", data, offset)
            exports.append(ExportEntry(index, next_index, name_at(name_index), value, info, symbol_type, flags, module_index, offset))

        for index in range(dynamic_header["dreloc_count"]):
            offset = text_file + dynamic_header["dreloc_loc"] + index * 20
            _bounded(data, offset, 20, "dynamic relocation")
            shlib, symbol, location, value, dtype, _reserved, module_index = struct.unpack_from(">IIIIBBH", data, offset)
            dynamic_relocations.append(DynamicRelocation(index, shlib, symbol, location, value, dtype, module_index, offset))

        for index in range(dynamic_header["dlt_count"]):
            offset = data_file + dynamic_header["dlt_loc"] + index * 4
            dlt.append(DltEntry(index, index, _u32(data, offset), offset))

        plt_va = exec_header["exec_dmem"] + dynamic_header["plt_loc"]
        for index in range(dynamic_header["plt_count"]):
            offset = data_file + dynamic_header["plt_loc"] + index * 8
            _bounded(data, offset, 8, "PLT entry")
            proc_addr, ltptr_value = struct.unpack_from(">II", data, offset)
            plt.append(PltEntry(index, dynamic_header["dlt_count"] + index, plt_va + index * 8, proc_addr, ltptr_value, offset))

        init_count = dynamic_header["initializer_count"]
        init_loc = dynamic_header["initializer"]
        if dynamic_header["hdr_version"] != 0x054EF630 and init_count > 0 and init_loc != 0xFFFFFFFF:
            if init_count > MAX_TABLE_ENTRIES:
                raise SomError(f"initializer_count exceeds safety limit: {init_count}")
            init_base = text_file + init_loc
            _bounded(data, init_base, init_count * 4, "initializer table")
            for index in range(init_count):
                imp_idx = _u32(data, init_base + index * 4)
                imp_name = imports[imp_idx].name if 0 <= imp_idx < len(imports) else None
                initializers.append({"index": index, "import_index": imp_idx, "name": imp_name})

    unwind: list[UnwindEntry] = []
    unwind_start = next((item for item in subspaces if item.name == "$UNWIND_START$"), None)
    if unwind_start:
        if unwind_start.initialized_size % 16:
            raise SomError("unwind table is not a sequence of 16-byte entries")
        _bounded(data, unwind_start.file_offset, unwind_start.initialized_size, "unwind table")
        for offset in range(unwind_start.file_offset, unwind_start.file_offset + unwind_start.initialized_size, 16):
            start, end, frame_info, reserved = struct.unpack_from(">4I", data, offset)
            if start <= end:
                unwind.append(UnwindEntry(start, end, frame_info, reserved))
    unwind.sort(key=lambda item: (item.start, item.end))

    symbols = _parse_symbols(data, header)
    compilation_units = _parse_compilation_units(data, header)

    return SomImage(
        data=data,
        source=source,
        header=header,
        exec_header=exec_header,
        dynamic_header=dynamic_header,
        subspaces=subspaces,
        shared_libraries=shared_libraries,
        imports=imports,
        exports=exports,
        dynamic_relocations=dynamic_relocations,
        dlt=dlt,
        plt=plt,
        unwind=unwind,
        aux_headers=aux_headers,
        spaces=spaces,
        symbols=symbols,
        compilation_units=compilation_units,
        initializers=initializers,
        embedded_path=embedded_path,
    )


def read_som(path: str | Path) -> SomImage:
    input_path = Path(path)
    return parse_som(input_path.read_bytes(), str(input_path))
