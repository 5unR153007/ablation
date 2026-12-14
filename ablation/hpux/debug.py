"""Pure-stdlib HP-UX SOM $DEBUG$ (PXDB / DNTT / SLT / VT) static parser.

Parses the five HP-UX SOM debug subspaces ($HEADER$, $GNTT$, $LNTT$, $SLT$,
and $VT$) to recover source filenames, source-line-to-address mappings,
function parameter signatures, local/static variables, enums, and C/C++
struct/class field layouts without executing any target binary.
"""
from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field
import struct
from typing import Optional

from .som import SomError, SomImage

PXDB_HEADER_SIZE = 48
PXDB_PD_SIZE = 40
PXDB_FD_SIZE = 28
PXDB_MD_SIZE = 28
PXDB_CD_SIZE = 20
DNTT_SLOT_SIZE = 12
SLT_ENTRY_SIZE = 8
DNTT_NIL = 0xFFFFFFFF
MAX_TYPE_DEPTH = 16
MAX_CHAIN_STEPS = 4096

DNTT_KINDS = {
    0: "SRCFILE",
    1: "MODULE",
    2: "FUNCTION",
    3: "ENTRY",
    4: "BEGIN",
    5: "END",
    6: "IMPORT",
    7: "LABEL",
    8: "FPARAM",
    9: "SVAR",
    10: "DVAR",
    11: "CONST",
    12: "TYPEDEF",
    13: "TAGDEF_OLD",
    14: "TAGDEF",
    15: "POINTER",
    16: "ENUM",
    17: "MEMENUM",
    18: "SET",
    19: "SUBRANGE",
    20: "ARRAY",
    21: "STRUCT",
    22: "UNION",
    23: "FIELD",
    24: "VARIANT",
    25: "FILE",
    26: "FUNCTYPE",
    27: "WITH",
    28: "COMMON",
    29: "COBSTRUCT",
    30: "XREF",
    31: "SA",
    32: "MACRO",
    33: "BLOCKDATA",
    34: "CLASS_SCOPE",
    35: "REFERENCE",
    36: "PTRMEM",
    37: "INHERITANCE",
    38: "CLASS_STRUCT",
    39: "FRIEND_CLASS",
    40: "FRIEND_FUNC",
    41: "OBJECT_ID",
    42: "TEMPLATE",
    43: "TEMPLATE_ARG",
    44: "FUNC_TEMPLATE",
    45: "MODIFIER",
}

SLT_KINDS = {
    0: "SLT_NORMAL",
    1: "SLT_SRCFILE",
    2: "SLT_MODULE",
    3: "SLT_FUNCTION",
    4: "SLT_ENTRY",
    5: "SLT_BEGIN",
    6: "SLT_END",
    7: "SLT_ASSIST",
    8: "SLT_EXIT",
}

IMMEDIATE_BASE_TYPES = {
    0: "undefined",
    1: "bool",
    2: "char",
    3: "int",
    4: "unsigned",
    5: "float",
    6: "complex",
    7: "string",
    8: "packed_decimal",
    9: "text",
    10: "flabel",
    11: "ftn_string",
    12: "char_signed",
    13: "char_unsigned",
    25: "long",
    26: "unsigned long",
    29: "void",
}


@dataclass(frozen=True)
class PxdbHeader:
    pd_entries: int
    fd_entries: int
    md_entries: int
    cd_entries: int
    pxdbed: bool
    bighdr: bool
    sa_header: bool
    inlined: bool
    version: int
    globals_index: int
    timestamp: int
    pg_to_px_encode: int
    gntt_bytes_accounted: int
    gntt_bytes_total: int

    def to_dict(self) -> dict:
        return self.__dict__.copy()


@dataclass(frozen=True)
class PxdbProcedure:
    index: int
    isym: int
    adr_start: int
    adr_end: int
    alias: str
    name: str
    body_start: int
    body_end: int
    flags: int

    def to_dict(self) -> dict:
        return self.__dict__.copy()


@dataclass(frozen=True)
class PxdbFile:
    index: int
    isym: int
    adr_start: int
    adr_end: int
    filename: str
    flags: int
    first_pd_index: int

    def to_dict(self) -> dict:
        return self.__dict__.copy()


@dataclass(frozen=True)
class PxdbModule:
    index: int
    isym: int
    adr_start: int
    adr_end: int
    alias: str
    name: str
    flags: int

    def to_dict(self) -> dict:
        return self.__dict__.copy()


@dataclass(frozen=True)
class PxdbClass:
    index: int
    name: str
    isym: int
    flags: int

    def to_dict(self) -> dict:
        return self.__dict__.copy()


@dataclass(frozen=True)
class DebugParam:
    name: str
    type_name: str
    stack_offset: int

    def to_dict(self) -> dict:
        return self.__dict__.copy()


@dataclass(frozen=True)
class DebugFunction:
    isym: int
    name: str
    alias: str
    is_global: bool
    return_type: str
    params: tuple[DebugParam, ...]
    adr_start: int
    adr_end: int
    source_file: Optional[str] = None
    first_line: Optional[int] = None
    last_line: Optional[int] = None

    @property
    def signature(self) -> str:
        args = ", ".join(f"{p.type_name} {p.name}".strip() for p in self.params)
        return f"{self.return_type} {self.name}({args or 'void'})"

    def to_dict(self) -> dict:
        return {
            "isym": self.isym,
            "name": self.name,
            "alias": self.alias,
            "is_global": self.is_global,
            "return_type": self.return_type,
            "signature": self.signature,
            "params": [p.to_dict() for p in self.params],
            "adr_start": self.adr_start,
            "adr_end": self.adr_end,
            "source_file": self.source_file,
            "first_line": self.first_line,
            "last_line": self.last_line,
        }


@dataclass(frozen=True)
class DebugStructField:
    name: str
    type_name: str
    bit_offset: int
    bit_length: int

    def to_dict(self) -> dict:
        return self.__dict__.copy()


@dataclass(frozen=True)
class DebugStruct:
    name: str
    isym: int
    bit_length: int
    fields: tuple[DebugStructField, ...]

    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "isym": self.isym,
            "byte_length": self.bit_length // 8,
            "bit_length": self.bit_length,
            "field_count": len(self.fields),
            "fields": [f.to_dict() for f in self.fields],
        }


@dataclass(frozen=True)
class SltLineEntry:
    slt_index: int
    line: int
    address: int
    source_file: Optional[str]
    function_name: Optional[str]

    def to_dict(self) -> dict:
        return self.__dict__.copy()


@dataclass
class SomDebugInfo:
    source: str
    has_debug: bool
    subspace_sizes: dict[str, int]
    total_debug_bytes: int
    debug_pct_of_file: float
    header: Optional[PxdbHeader] = None
    procedures: list[PxdbProcedure] = field(default_factory=list)
    files: list[PxdbFile] = field(default_factory=list)
    modules: list[PxdbModule] = field(default_factory=list)
    classes: list[PxdbClass] = field(default_factory=list)
    lntt_slot_count: int = 0
    lntt_kind_counts: dict[str, int] = field(default_factory=dict)
    slt_entry_count: int = 0
    slt_kind_counts: dict[str, int] = field(default_factory=dict)
    vt_string_count: int = 0
    functions: list[DebugFunction] = field(default_factory=list)
    structs: list[DebugStruct] = field(default_factory=list)
    line_entries: list[SltLineEntry] = field(default_factory=list)

    def lookup_address(self, address: int) -> Optional[SltLineEntry]:
        """Return the closest SLT line entry at or before the given PA-RISC code address."""
        best: Optional[SltLineEntry] = None
        for entry in self.line_entries:
            if entry.address <= address:
                if best is None or entry.address >= best.address:
                    best = entry
        return best

    def to_dict(
        self,
        include_functions: bool = False,
        include_structs: bool = False,
        include_lines: bool = False,
    ) -> dict:
        unique_source_files = sorted({
            f.filename for f in self.files if f.filename
        } | {
            ln.source_file for ln in self.line_entries if ln.source_file
        })
        result = {
            "source": self.source,
            "has_debug": self.has_debug,
            "subspace_sizes": self.subspace_sizes,
            "total_debug_bytes": self.total_debug_bytes,
            "debug_pct_of_file": self.debug_pct_of_file,
            "header": self.header.to_dict() if self.header is not None else None,
            "counts": {
                "pxdb_procedures": len(self.procedures),
                "pxdb_files": len(self.files),
                "pxdb_modules": len(self.modules),
                "pxdb_classes": len(self.classes),
                "lntt_slots": self.lntt_slot_count,
                "slt_entries": self.slt_entry_count,
                "slt_normal_lines": len(self.line_entries),
                "vt_strings": self.vt_string_count,
                "recovered_functions": len(self.functions),
                "recovered_structs": len(self.structs),
                "unique_source_files": len(unique_source_files),
            },
            "lntt_kind_counts": self.lntt_kind_counts,
            "slt_kind_counts": self.slt_kind_counts,
            "source_files": unique_source_files,
        }
        if include_functions:
            result["functions"] = [fn.to_dict() for fn in self.functions]
        if include_structs:
            result["structs"] = [st.to_dict() for st in self.structs]
        if include_lines:
            result["line_entries"] = [ln.to_dict() for ln in self.line_entries]
        return result


def _vt_read(vt: bytes, offset: int) -> str:
    if offset <= 0 or offset >= len(vt):
        return ""
    end = vt.find(b"\x00", offset)
    if end < 0:
        end = len(vt)
    return vt[offset:end].decode("latin1", errors="replace")


def _dntt_slot(lntt: bytes, index: int) -> Optional[tuple[int, int, int]]:
    off = index * DNTT_SLOT_SIZE
    if index < 0 or off + DNTT_SLOT_SIZE > len(lntt):
        return None
    return struct.unpack_from(">3I", lntt, off)


def _dntt_ptr_index(raw_ptr: int) -> Optional[int]:
    if raw_ptr == DNTT_NIL or raw_ptr == 0:
        return None
    # Bit 31 set, bit 30 clear => DNTT table index in low 29 bits
    if (raw_ptr & 0xC0000000) == 0x80000000:
        return raw_ptr & 0x1FFFFFFF
    return None


def _decode_immediate_type(raw_val: int) -> str:
    base_code = (raw_val >> 24) & 0x3F
    bit_len = raw_val & 0x000FFFFF
    base_name = IMMEDIATE_BASE_TYPES.get(base_code, f"prim_{base_code}")
    if base_name == "void":
        return "void"
    if base_name == "int":
        if bit_len == 8:
            return "signed char"
        if bit_len == 16:
            return "short"
        if bit_len == 64:
            return "long long"
        return "int"
    if base_name == "unsigned":
        if bit_len == 8:
            return "unsigned char"
        if bit_len == 16:
            return "unsigned short"
        if bit_len == 64:
            return "unsigned long long"
        return "unsigned int"
    if base_name == "float":
        if bit_len == 64:
            return "double"
        if bit_len == 128:
            return "long double"
        return "float"
    return base_name


def _resolve_type(
    lntt: bytes,
    vt: bytes,
    raw_type: int,
    tag_names_by_type: dict[int, str],
    depth: int = 0,
) -> str:
    if depth >= MAX_TYPE_DEPTH:
        return "..."
    if raw_type == DNTT_NIL or raw_type == 0:
        return "void"
    if (raw_type & 0xC0000000) == 0xC0000000:
        return _decode_immediate_type(raw_type)
    idx = _dntt_ptr_index(raw_type)
    if idx is None:
        return f"type_{raw_type:#x}"
    slot = _dntt_slot(lntt, idx)
    if slot is None:
        return f"dntt_{idx}"
    w0, w1, w2 = slot
    if w0 >> 31:
        return f"dntt_ext_{idx}"
    kind = (w0 >> 21) & 0x3FF
    if kind == 12:  # TYPEDEF
        nm = _vt_read(vt, w1)
        return nm or _resolve_type(lntt, vt, w2, tag_names_by_type, depth + 1)
    if kind == 14:  # TAGDEF
        nm = _vt_read(vt, w1)
        return f"struct {nm}" if nm else _resolve_type(lntt, vt, w2, tag_names_by_type, depth + 1)
    if kind == 15:  # POINTER
        inner = _resolve_type(lntt, vt, w1, tag_names_by_type, depth + 1)
        return f"{inner} *"
    if kind == 16:  # ENUM
        tag = tag_names_by_type.get(idx)
        return f"enum {tag}" if tag else "enum"
    if kind == 19:  # SUBRANGE
        return "subrange"
    if kind == 20:  # ARRAY
        ext = _dntt_slot(lntt, idx + 1)
        elem = _resolve_type(lntt, vt, ext[0], tag_names_by_type, depth + 1) if ext else "unknown"
        return f"{elem}[]"
    if kind in (21, 22, 38):  # STRUCT / UNION / CLASS_STRUCT
        tag = tag_names_by_type.get(idx)
        prefix = "union" if kind == 22 else "struct"
        return f"{prefix} {tag}" if tag else prefix
    if kind == 26:  # FUNCTYPE
        ext = _dntt_slot(lntt, idx + 1)
        ret = _resolve_type(lntt, vt, ext[0], tag_names_by_type, depth + 1) if ext else "void"
        return f"{ret} (*)(...)"
    if kind == 45:  # MODIFIER (const/volatile)
        inner = _resolve_type(lntt, vt, w1, tag_names_by_type, depth + 1)
        is_const = bool(w0 & 0x00100000)
        is_vol = bool(w0 & 0x00080000)
        quals = []
        if is_const:
            quals.append("const")
        if is_vol:
            quals.append("volatile")
        prefix = " ".join(quals)
        return f"{prefix} {inner}".strip() if prefix else inner
    return DNTT_KINDS.get(kind, f"kind_{kind}")


def parse_som_debug(image: SomImage) -> SomDebugInfo:
    """Parse HP-UX SOM $DEBUG$ subspaces ($HEADER$, $GNTT$, $LNTT$, $SLT$, $VT$)."""
    debug_subs: dict[str, bytes] = {}
    sub_sizes: dict[str, int] = {}
    for sub in image.subspaces:
        sp_name = image.spaces[sub.space_index].name if sub.space_index < len(image.spaces) else ""
        if sp_name == "$DEBUG$" or sub.name in ("$HEADER$", "$GNTT$", "$LNTT$", "$SLT$", "$VT$"):
            end = sub.file_offset + sub.initialized_size
            if sub.file_offset < 0 or end > len(image.data):
                raise SomError(f"SOM $DEBUG$ subspace {sub.name} outside file bounds")
            debug_subs[sub.name] = image.data[sub.file_offset:end]
            sub_sizes[sub.name] = sub.initialized_size

    total_debug_bytes = sum(sub_sizes.values())
    pct = round(100.0 * total_debug_bytes / len(image.data), 2) if image.data else 0.0
    if not debug_subs or "$LNTT$" not in debug_subs:
        return SomDebugInfo(
            source=image.source,
            has_debug=False,
            subspace_sizes=sub_sizes,
            total_debug_bytes=total_debug_bytes,
            debug_pct_of_file=pct,
        )

    hdr_raw = debug_subs.get("$HEADER$", b"")
    gntt = debug_subs.get("$GNTT$", b"")
    lntt = debug_subs.get("$LNTT$", b"")
    slt = debug_subs.get("$SLT$", b"")
    vt = debug_subs.get("$VT$", b"")

    if len(lntt) % DNTT_SLOT_SIZE != 0:
        raise SomError(f"$LNTT$ size {len(lntt)} is not a multiple of {DNTT_SLOT_SIZE}")
    if len(slt) % SLT_ENTRY_SIZE != 0:
        raise SomError(f"$SLT$ size {len(slt)} is not a multiple of {SLT_ENTRY_SIZE}")

    vt_string_count = sum(1 for item in vt.split(b"\x00") if item)

    # 1. Parse $HEADER$ (48-byte PXDB_header_t)
    header: Optional[PxdbHeader] = None
    procedures: list[PxdbProcedure] = []
    files: list[PxdbFile] = []
    modules: list[PxdbModule] = []
    classes: list[PxdbClass] = []

    if len(hdr_raw) >= PXDB_HEADER_SIZE:
        w = struct.unpack_from(">12I", hdr_raw, 0)
        pd_cnt, fd_cnt, md_cnt, flag_word, globals_idx, ts, pg_enc = w[0:7]
        cd_cnt = w[9]
        pxdbed = bool(flag_word & 0x80000000)
        bighdr = bool(flag_word & 0x40000000)
        sa_header = bool(flag_word & 0x20000000)
        inlined = bool(flag_word & 0x10000000)
        version = flag_word & 0x0FFFFFFF

        accounted = 0
        if pxdbed:
            pd_bytes = pd_cnt * PXDB_PD_SIZE
            fd_bytes = fd_cnt * PXDB_FD_SIZE
            md_bytes = md_cnt * PXDB_MD_SIZE
            cd_bytes = cd_cnt * PXDB_CD_SIZE
            if pd_bytes + fd_bytes + md_bytes + cd_bytes <= len(gntt):
                off = 0
                for i in range(pd_cnt):
                    pw = struct.unpack_from(">10I", gntt, off + i * PXDB_PD_SIZE)
                    procedures.append(PxdbProcedure(
                        index=i,
                        isym=pw[0],
                        adr_start=pw[1],
                        adr_end=pw[2],
                        alias=_vt_read(vt, pw[3]),
                        name=_vt_read(vt, pw[4]),
                        body_start=pw[5],
                        body_end=pw[6],
                        flags=pw[9],
                    ))
                off += pd_bytes
                for i in range(fd_cnt):
                    fw = struct.unpack_from(">7I", gntt, off + i * PXDB_FD_SIZE)
                    files.append(PxdbFile(
                        index=i,
                        isym=fw[0],
                        adr_start=fw[1],
                        adr_end=fw[2],
                        filename=_vt_read(vt, fw[3]),
                        flags=fw[4],
                        first_pd_index=fw[5],
                    ))
                off += fd_bytes
                for i in range(md_cnt):
                    mw = struct.unpack_from(">7I", gntt, off + i * PXDB_MD_SIZE)
                    modules.append(PxdbModule(
                        index=i,
                        isym=mw[0],
                        adr_start=mw[1],
                        adr_end=mw[2],
                        alias=_vt_read(vt, mw[3]),
                        name=_vt_read(vt, mw[4]),
                        flags=mw[5],
                    ))
                off += md_bytes
                for i in range(cd_cnt):
                    cw = struct.unpack_from(">5I", gntt, off + i * PXDB_CD_SIZE)
                    classes.append(PxdbClass(
                        index=i,
                        name=_vt_read(vt, cw[0]),
                        isym=cw[1],
                        flags=cw[2],
                    ))
                off += cd_bytes
                accounted = off

        header = PxdbHeader(
            pd_entries=pd_cnt,
            fd_entries=fd_cnt,
            md_entries=md_cnt,
            cd_entries=cd_cnt,
            pxdbed=pxdbed,
            bighdr=bighdr,
            sa_header=sa_header,
            inlined=inlined,
            version=version,
            globals_index=globals_idx,
            timestamp=ts,
            pg_to_px_encode=pg_enc,
            gntt_bytes_accounted=accounted,
            gntt_bytes_total=len(gntt),
        )

    # 2. Scan $LNTT$ slots: kind histogram, TAGDEF reverse map, SRCFILE names, FUNCTIONs, STRUCTs
    slot_count = len(lntt) // DNTT_SLOT_SIZE
    lntt_kinds: Counter[str] = Counter()
    tag_names_by_type: dict[int, str] = {}
    srcfile_by_isym: dict[int, str] = {}
    func_name_by_isym: dict[int, str] = {}

    for idx in range(slot_count):
        w0, w1, w2 = struct.unpack_from(">3I", lntt, idx * DNTT_SLOT_SIZE)
        if w0 >> 31:
            continue
        kind = (w0 >> 21) & 0x3FF
        lntt_kinds[DNTT_KINDS.get(kind, f"KIND_{kind}")] += 1
        if kind == 0:  # SRCFILE
            srcfile_by_isym[idx] = _vt_read(vt, w1)
        elif kind == 2:  # FUNCTION
            func_name_by_isym[idx] = _vt_read(vt, w2) or _vt_read(vt, w1)
        elif kind == 14:  # TAGDEF
            tag_name = _vt_read(vt, w1)
            target_idx = _dntt_ptr_index(w2)
            if tag_name and target_idx is not None:
                tag_names_by_type[target_idx] = tag_name

    # 3. Parse $SLT$ (8-byte records) to recover line->address table and per-function line bounds
    slt_count = len(slt) // SLT_ENTRY_SIZE
    slt_kinds: Counter[str] = Counter()
    line_entries: list[SltLineEntry] = []
    cur_srcfile: Optional[str] = None
    cur_func_isym: Optional[int] = None
    cur_func_name: Optional[str] = None
    func_line_span: dict[int, tuple[Optional[str], int, int]] = {}

    for sidx in range(slt_count):
        w0, w1 = struct.unpack_from(">2I", slt, sidx * SLT_ENTRY_SIZE)
        desc = (w0 >> 28) & 0xF
        line_no = w0 & 0x0FFFFFFF
        slt_kinds[SLT_KINDS.get(desc, f"SLT_{desc}")] += 1
        if desc == 1:  # SLT_SRCFILE
            ref = _dntt_ptr_index(w1)
            if ref is not None and ref in srcfile_by_isym:
                cur_srcfile = srcfile_by_isym[ref]
        elif desc == 3:  # SLT_FUNCTION
            ref = _dntt_ptr_index(w1)
            cur_func_isym = ref
            cur_func_name = func_name_by_isym.get(ref) if ref is not None else None
            if ref is not None and line_no > 0:
                func_line_span[ref] = (cur_srcfile, line_no, line_no)
        elif desc == 8:  # SLT_EXIT
            cur_func_isym = None
            cur_func_name = None
        elif desc == 0:  # SLT_NORMAL
            line_entries.append(SltLineEntry(
                slt_index=sidx,
                line=line_no,
                address=w1,
                source_file=cur_srcfile,
                function_name=cur_func_name,
            ))
            if cur_func_isym is not None and line_no > 0:
                prev = func_line_span.get(cur_func_isym)
                if prev is None:
                    func_line_span[cur_func_isym] = (cur_srcfile, line_no, line_no)
                else:
                    sf, lo, hi = prev
                    func_line_span[cur_func_isym] = (sf or cur_srcfile, min(lo, line_no), max(hi, line_no))

    # 4. Recover detailed function signatures from $LNTT$ FUNCTION + FPARAM chains
    pd_by_isym = {p.isym: p for p in procedures}
    functions: list[DebugFunction] = []
    for idx in range(slot_count):
        w0, w1, w2 = struct.unpack_from(">3I", lntt, idx * DNTT_SLOT_SIZE)
        if w0 >> 31:
            continue
        kind = (w0 >> 21) & 0x3FF
        if kind != 2:  # FUNCTION
            continue
        is_global = bool(w0 & 0x00100000)
        alias = _vt_read(vt, w1)
        name = _vt_read(vt, w2) or alias
        ext1 = _dntt_slot(lntt, idx + 1)
        ext2 = _dntt_slot(lntt, idx + 2)
        first_param_ptr = ext1[0] if (ext1 and (ext1[0] >> 31)) else DNTT_NIL
        ret_type_raw = ext2[0] if (ext2 and (ext2[0] >> 31)) else 0
        adr_start = ext2[1] if ext2 else 0
        adr_end = ext2[2] if ext2 else 0
        if idx in pd_by_isym:
            adr_start = pd_by_isym[idx].adr_start
            adr_end = pd_by_isym[idx].adr_end

        params: list[DebugParam] = []
        p_idx = _dntt_ptr_index(first_param_ptr)
        visited_p: set[int] = set()
        steps = 0
        while p_idx is not None and p_idx not in visited_p and steps < MAX_CHAIN_STEPS:
            visited_p.add(p_idx)
            steps += 1
            pslot = _dntt_slot(lntt, p_idx)
            if pslot is None or (pslot[0] >> 31):
                break
            if ((pslot[0] >> 21) & 0x3FF) != 8:  # FPARAM
                break
            pname = _vt_read(vt, pslot[1])
            soff = struct.unpack(">i", struct.pack(">I", pslot[2]))[0]
            pext = _dntt_slot(lntt, p_idx + 1)
            ptype = _resolve_type(lntt, vt, pext[0], tag_names_by_type) if pext else "unknown"
            params.append(DebugParam(name=pname, type_name=ptype, stack_offset=soff))
            p_idx = _dntt_ptr_index(pext[1]) if pext else None

        ret_name = _resolve_type(lntt, vt, ret_type_raw, tag_names_by_type)
        span = func_line_span.get(idx)
        functions.append(DebugFunction(
            isym=idx,
            name=name,
            alias=alias,
            is_global=is_global,
            return_type=ret_name,
            params=tuple(params),
            adr_start=adr_start,
            adr_end=adr_end,
            source_file=span[0] if span else None,
            first_line=span[1] if span else None,
            last_line=span[2] if span else None,
        ))

    # 5. Recover C/C++ struct/class layouts from TAGDEF + STRUCT/CLASS_STRUCT + FIELD chains
    structs: list[DebugStruct] = []
    seen_struct_isym: set[int] = set()
    for target_idx, tag_name in sorted(tag_names_by_type.items(), key=lambda kv: kv[0]):
        if target_idx in seen_struct_isym:
            continue
        slot = _dntt_slot(lntt, target_idx)
        if slot is None or (slot[0] >> 31):
            continue
        kind = (slot[0] >> 21) & 0x3FF
        if kind not in (21, 22, 38):  # STRUCT / UNION / CLASS_STRUCT
            continue
        seen_struct_isym.add(target_idx)
        ext1 = _dntt_slot(lntt, target_idx + 1)
        first_field_ptr = slot[1]
        bit_len = ext1[1] if (ext1 and kind == 38) else (ext1[0] if ext1 else 0)
        if bit_len == DNTT_NIL:
            bit_len = 0

        fields: list[DebugStructField] = []
        f_idx = _dntt_ptr_index(first_field_ptr)
        visited_f: set[int] = set()
        steps = 0
        while f_idx is not None and f_idx not in visited_f and steps < MAX_CHAIN_STEPS:
            visited_f.add(f_idx)
            steps += 1
            fslot = _dntt_slot(lntt, f_idx)
            if fslot is None or (fslot[0] >> 31):
                break
            if ((fslot[0] >> 21) & 0x3FF) != 23:  # FIELD
                break
            fname = _vt_read(vt, fslot[1])
            boff = fslot[2]
            fext = _dntt_slot(lntt, f_idx + 1)
            ftype = _resolve_type(lntt, vt, fext[0], tag_names_by_type) if fext else "unknown"
            blen = fext[1] if fext else 0
            fields.append(DebugStructField(name=fname, type_name=ftype, bit_offset=boff, bit_length=blen))
            f_idx = _dntt_ptr_index(fext[2]) if fext else None

        structs.append(DebugStruct(
            name=tag_name,
            isym=target_idx,
            bit_length=bit_len,
            fields=tuple(fields),
        ))

    return SomDebugInfo(
        source=image.source,
        has_debug=True,
        subspace_sizes=sub_sizes,
        total_debug_bytes=total_debug_bytes,
        debug_pct_of_file=pct,
        header=header,
        procedures=procedures,
        files=files,
        modules=modules,
        classes=classes,
        lntt_slot_count=slot_count,
        lntt_kind_counts=dict(sorted(lntt_kinds.items())),
        slt_entry_count=slt_count,
        slt_kind_counts=dict(sorted(slt_kinds.items())),
        vt_string_count=vt_string_count,
        functions=functions,
        structs=structs,
        line_entries=line_entries,
    )
