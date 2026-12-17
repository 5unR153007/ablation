"""Pure-stdlib Windows NT on Digital Alpha (PE32 0x0184 / ALPHA64 0x0284) parser.

Parses Windows NT Alpha PE executables and DLLs strictly statically using only
the Python standard library and ``ablation.alpha.AlphaDecoder``:
- DOS/COFF/Optional PE headers and section table
- PE Export Directory (symbols, ordinals, RVAs, forwarder strings)
- PE Import Directory (DLLs, hint/name or ordinal entries, IAT slot VAs)
- ``.pdata`` 20-byte ``IMAGE_ALPHA_RUNTIME_FUNCTION_ENTRY`` procedure records
- Full Alpha AXP instruction decoding across executable sections
- Direct ``bsr`` and MSVC Alpha ``ldah`` + ``ldl``/``ldq`` IAT ``jsr``/``jmp``
  call-site resolution
"""
from __future__ import annotations

import bisect
import hashlib
import struct
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, Iterator, List, Optional, Tuple, Union

from .decoder import AlphaDecoder, AlphaInstruction
from .ecoff import AlphaEcoffError

IMAGE_FILE_MACHINE_ALPHA = 0x0184
IMAGE_FILE_MACHINE_ALPHA64 = 0x0284
PE32_MAGIC = 0x010B
PE32PLUS_MAGIC = 0x020B
IMAGE_SCN_MEM_EXECUTE = 0x20000000
IMAGE_SCN_CNT_CODE = 0x00000020
MAX_PE_SECTIONS = 128
MAX_PE_IMPORTS = 65536
MAX_PE_EXPORTS = 65536
MAX_PDATA_ENTRIES = 262144


class AlphaPeError(AlphaEcoffError):
    """Raised when a Windows NT Alpha PE binary fails static validation."""


@dataclass(frozen=True)
class AlphaPeSection:
    """One PE section header."""

    index: int
    name: str
    virtual_size: int
    rva: int
    vaddr: int
    raw_size: int
    raw_offset: int
    characteristics: int

    @property
    def is_executable(self) -> bool:
        return bool(self.characteristics & (IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_CNT_CODE))

    @property
    def mapped_size(self) -> int:
        return max(self.virtual_size, self.raw_size)

    @property
    def end_va(self) -> int:
        return self.vaddr + self.mapped_size

    def to_dict(self) -> Dict[str, object]:
        return {
            "index": self.index,
            "name": self.name,
            "rva": f"0x{self.rva:x}",
            "vaddr": f"0x{self.vaddr:x}",
            "virtual_size": self.virtual_size,
            "raw_offset": f"0x{self.raw_offset:x}",
            "raw_size": self.raw_size,
            "characteristics": f"0x{self.characteristics:08x}",
            "executable": self.is_executable,
        }


@dataclass(frozen=True)
class AlphaPeImport:
    """One imported function or ordinal slot in the PE IAT."""

    dll: str
    name: str
    ordinal: Optional[int]
    hint: Optional[int]
    iat_rva: int
    iat_va: int

    @property
    def label(self) -> str:
        if self.name:
            return f"{self.dll}!{self.name}"
        return f"{self.dll}!Ordinal_{self.ordinal}"

    def to_dict(self) -> Dict[str, object]:
        return {
            "dll": self.dll,
            "name": self.name,
            "ordinal": self.ordinal,
            "hint": self.hint,
            "iat_rva": f"0x{self.iat_rva:x}",
            "iat_va": f"0x{self.iat_va:x}",
            "label": self.label,
        }


@dataclass(frozen=True)
class AlphaPeExport:
    """One exported symbol from the PE Export Directory."""

    name: str
    ordinal: int
    rva: int
    vaddr: int
    forwarder: str = ""

    def to_dict(self) -> Dict[str, object]:
        return {
            "name": self.name,
            "ordinal": self.ordinal,
            "rva": f"0x{self.rva:x}",
            "vaddr": f"0x{self.vaddr:x}",
            "forwarder": self.forwarder,
        }


@dataclass(frozen=True)
class AlphaPeProcedure:
    """One 20-byte ``IMAGE_ALPHA_RUNTIME_FUNCTION_ENTRY`` from ``.pdata``."""

    begin_va: int
    end_va: int
    exception_handler_va: int
    handler_data_va: int
    prolog_end_va: int
    name: str = ""

    @property
    def size(self) -> int:
        return max(0, self.end_va - self.begin_va)

    def to_dict(self) -> Dict[str, object]:
        return {
            "name": self.name or f"sub_{self.begin_va:08x}",
            "begin_va": f"0x{self.begin_va:x}",
            "end_va": f"0x{self.end_va:x}",
            "size": self.size,
            "prolog_end_va": f"0x{self.prolog_end_va:x}",
            "exception_handler_va": f"0x{self.exception_handler_va:x}",
            "handler_data_va": f"0x{self.handler_data_va:x}",
        }


@dataclass
class AlphaPeImage:
    """Parsed Windows NT Digital Alpha PE32/PE32+ image."""

    source: str
    file_size: int
    sha256: str
    machine: int
    is_pe32plus: bool
    timestamp: int
    characteristics: int
    image_base: int
    entry_rva: int
    entry_va: int
    subsystem: int
    sections: List[AlphaPeSection]
    imports: List[AlphaPeImport]
    exports: List[AlphaPeExport]
    procedures: List[AlphaPeProcedure]
    data: bytes = field(repr=False)

    def __post_init__(self) -> None:
        self._decoder = AlphaDecoder()
        self._iat_by_va: Dict[int, AlphaPeImport] = {imp.iat_va: imp for imp in self.imports}
        self._export_by_va: Dict[int, str] = {}
        for exp in self.exports:
            if exp.name and not exp.forwarder:
                self._export_by_va.setdefault(exp.vaddr, exp.name)
        self._proc_starts: List[int] = [p.begin_va for p in self.procedures]
        self._proc_by_start: Dict[int, AlphaPeProcedure] = {p.begin_va: p for p in self.procedures}

    @property
    def decoder(self) -> AlphaDecoder:
        return self._decoder

    def symbol_at_va(self, va: int) -> Optional[str]:
        if va in self._export_by_va:
            return self._export_by_va[va]
        proc = self._proc_by_start.get(va)
        if proc is not None and proc.name:
            return proc.name
        return None

    @property
    def is_dll(self) -> bool:
        return bool(self.characteristics & 0x2000)

    @property
    def needed_dlls(self) -> List[str]:
        seen: List[str] = []
        for imp in self.imports:
            if imp.dll not in seen:
                seen.append(imp.dll)
        return seen

    def section(self, name: str) -> Optional[AlphaPeSection]:
        for sec in self.sections:
            if sec.name == name:
                return sec
        return None

    def executable_sections(self) -> List[AlphaPeSection]:
        return [sec for sec in self.sections if sec.is_executable and sec.raw_size > 0]

    def va_to_offset(self, va: int) -> Optional[int]:
        rva = va - self.image_base
        if rva < 0:
            return None
        for sec in self.sections:
            if sec.rva <= rva < sec.rva + sec.raw_size:
                off = sec.raw_offset + (rva - sec.rva)
                if 0 <= off < len(self.data):
                    return off
        return None

    def read_va(self, va: int, size: int) -> Optional[bytes]:
        off = self.va_to_offset(va)
        if off is None or off + size > len(self.data):
            return None
        return self.data[off : off + size]

    def owner_procedure(self, va: int) -> Optional[AlphaPeProcedure]:
        if not self._proc_starts:
            return None
        idx = bisect.bisect_right(self._proc_starts, va) - 1
        if idx < 0:
            return None
        proc = self.procedures[idx]
        if proc.begin_va <= va < proc.end_va:
            return proc
        return None

    def instructions(self, start_va: int, end_va: int) -> Iterator[AlphaInstruction]:
        va = start_va & ~3
        while va + 4 <= end_va:
            raw = self.read_va(va, 4)
            if raw is None:
                break
            word = struct.unpack_from("<I", raw, 0)[0]
            yield self._decoder.decode(word, va)
            va += 4

    def code_inventory(self) -> Dict[str, object]:
        total = 0
        unknown = 0
        mnemonics: Dict[str, int] = {}
        for sec in self.executable_sections():
            length = min(sec.virtual_size or sec.raw_size, sec.raw_size)
            for ins in self.instructions(sec.vaddr, sec.vaddr + length):
                total += 1
                mnemonics[ins.mnemonic] = mnemonics.get(ins.mnemonic, 0) + 1
                if ins.is_unknown:
                    unknown += 1
        return {
            "source": self.source,
            "sha256": self.sha256,
            "machine": f"0x{self.machine:04x}",
            "total_instructions": total,
            "known_instructions": total - unknown,
            "unknown_instructions": unknown,
            "procedures": len(self.procedures),
            "exports": len(self.exports),
            "imports": len(self.imports),
            "top_mnemonics": dict(sorted(mnemonics.items(), key=lambda kv: (-kv[1], kv[0]))[:20]),
        }

    def call_sites(
        self,
        start_va: Optional[int] = None,
        end_va: Optional[int] = None,
        *,
        limit: Optional[int] = None,
    ) -> List[Dict[str, object]]:
        """Recover direct ``bsr`` and IAT-resolved ``jsr``/``jmp`` call sites."""
        ranges: List[Tuple[int, int]] = []
        if start_va is not None and end_va is not None:
            ranges.append((start_va, end_va))
        else:
            for sec in self.executable_sections():
                length = min(sec.virtual_size or sec.raw_size, sec.raw_size)
                ranges.append((sec.vaddr, sec.vaddr + length))

        results: List[Dict[str, object]] = []
        proc_start_set = set(self._proc_starts)

        for r_start, r_end in ranges:
            reg_const: Dict[int, int] = {31: 0}
            reg_iat: Dict[int, AlphaPeImport] = {}
            for ins in self.instructions(r_start, r_end):
                if ins.va in proc_start_set:
                    reg_const = {31: 0}
                    reg_iat = {}

                op = ins.opcode
                ra = ins.ra if ins.ra is not None else 31
                rb = ins.rb if ins.rb is not None else 31
                rc = ins.rc if ins.rc is not None else 31
                disp = ins.imm if ins.imm is not None else 0

                if op == 0x09:  # ldah ra, disp(rb)
                    base = reg_const.get(rb)
                    if base is not None and ra != 31:
                        reg_const[ra] = (base + (disp << 16)) & 0xFFFFFFFF
                    elif ra != 31:
                        reg_const.pop(ra, None)
                    reg_iat.pop(ra, None)
                elif op == 0x08:  # lda ra, disp(rb)
                    base = reg_const.get(rb)
                    if base is not None and ra != 31:
                        reg_const[ra] = (base + disp) & 0xFFFFFFFF
                    elif ra != 31:
                        reg_const.pop(ra, None)
                    reg_iat.pop(ra, None)
                elif ins.mnemonic == "bis" and ins.imm is None:
                    # bis ra, rb, rc (mov when ra == 31 or rb == 31)
                    src = rb if ra == 31 else (ra if rb == 31 else None)
                    if src is not None and rc != 31:
                        if src in reg_const:
                            reg_const[rc] = reg_const[src]
                        else:
                            reg_const.pop(rc, None)
                        if src in reg_iat:
                            reg_iat[rc] = reg_iat[src]
                        else:
                            reg_iat.pop(rc, None)
                    elif rc != 31:
                        reg_const.pop(rc, None)
                        reg_iat.pop(rc, None)
                elif op in (0x28, 0x29):  # ldl / ldq ra, disp(rb)
                    base = reg_const.get(rb)
                    if base is not None and ra != 31:
                        ea = (base + disp) & 0xFFFFFFFF
                        imp = self._iat_by_va.get(ea)
                        if imp is not None:
                            reg_iat[ra] = imp
                            reg_const.pop(ra, None)
                        else:
                            reg_iat.pop(ra, None)
                            reg_const.pop(ra, None)
                    elif ra != 31:
                        reg_iat.pop(ra, None)
                        reg_const.pop(ra, None)
                elif op == 0x34:  # bsr
                    target = ins.target_va
                    owner = self.owner_procedure(ins.va)
                    t_name = self._export_by_va.get(target or -1, "")
                    if not t_name and target in self._proc_by_start:
                        t_name = self._proc_by_start[target].name
                    results.append(
                        {
                            "va": ins.va,
                            "mnemonic": "bsr",
                            "target_va": target,
                            "iat_va": None,
                            "name": t_name or (f"sub_{target:08x}" if target is not None else ""),
                            "resolution": "direct",
                            "owner_start": owner.begin_va if owner is not None else None,
                        }
                    )
                    if limit is not None and len(results) >= limit:
                        return results
                    # Volatile registers invalidated after call (keep callee-saved s0..s6 = r9..r15)
                    for r in list(reg_const):
                        if r not in (31, 9, 10, 11, 12, 13, 14, 15, 30):
                            reg_const.pop(r, None)
                    for r in list(reg_iat):
                        if r not in (9, 10, 11, 12, 13, 14, 15):
                            reg_iat.pop(r, None)
                elif op == 0x1A and ins.mnemonic in ("jsr", "jmp"):
                    imp = reg_iat.get(rb)
                    owner = self.owner_procedure(ins.va)
                    if ins.mnemonic == "jsr" or imp is not None:
                        results.append(
                            {
                                "va": ins.va,
                                "mnemonic": ins.mnemonic,
                                "target_va": None,
                                "iat_va": imp.iat_va if imp is not None else None,
                                "name": imp.label if imp is not None else "",
                                "resolution": "iat_import" if imp is not None else "indirect_unresolved",
                                "owner_start": owner.begin_va if owner is not None else None,
                            }
                        )
                        if limit is not None and len(results) >= limit:
                            return results
                    for r in list(reg_const):
                        if r not in (31, 9, 10, 11, 12, 13, 14, 15, 30):
                            reg_const.pop(r, None)
                    for r in list(reg_iat):
                        if r not in (9, 10, 11, 12, 13, 14, 15):
                            reg_iat.pop(r, None)
                else:
                    # Any other instruction writing ra or rc clears tracked state for that dest
                    if op in (0x10, 0x11, 0x12, 0x13) and rc != 31:
                        reg_const.pop(rc, None)
                        reg_iat.pop(rc, None)
                    elif op in (0x0A, 0x0B, 0x0C, 0x0F, 0x20, 0x21, 0x22, 0x23, 0x2A, 0x2B) and ra != 31:
                        reg_const.pop(ra, None)
                        reg_iat.pop(ra, None)
        return results

    def to_dict(self, *, full: bool = False) -> Dict[str, object]:
        out: Dict[str, object] = {
            "source": self.source,
            "format": "windows_nt_alpha_pe",
            "arch": "alpha",
            "file_size": self.file_size,
            "sha256": self.sha256,
            "machine": f"0x{self.machine:04x}",
            "is_pe32plus": self.is_pe32plus,
            "is_dll": self.is_dll,
            "timestamp": self.timestamp,
            "characteristics": f"0x{self.characteristics:04x}",
            "image_base": f"0x{self.image_base:x}",
            "entry_rva": f"0x{self.entry_rva:x}",
            "entry_va": f"0x{self.entry_va:x}",
            "subsystem": self.subsystem,
            "section_count": len(self.sections),
            "needed_dlls": self.needed_dlls,
            "import_count": len(self.imports),
            "export_count": len(self.exports),
            "procedure_count": len(self.procedures),
            "sections": [s.to_dict() for s in self.sections],
        }
        if full:
            out["imports"] = [i.to_dict() for i in self.imports]
            out["exports"] = [e.to_dict() for e in self.exports]
            out["procedures"] = [p.to_dict() for p in self.procedures]
        return out


def is_alpha_pe(data: bytes) -> bool:
    """Return True if *data* is a Windows NT Digital Alpha PE (0x0184 or 0x0284)."""
    if len(data) < 0x40 or data[:2] != b"MZ":
        return False
    pe_off = struct.unpack_from("<I", data, 0x3C)[0]
    if pe_off + 24 > len(data) or data[pe_off : pe_off + 4] != b"PE\x00\x00":
        return False
    mach = struct.unpack_from("<H", data, pe_off + 4)[0]
    return mach in (IMAGE_FILE_MACHINE_ALPHA, IMAGE_FILE_MACHINE_ALPHA64)


def _rva_to_off(sections: List[AlphaPeSection], rva: int, total_len: int) -> Optional[int]:
    for sec in sections:
        if sec.rva <= rva < sec.rva + sec.raw_size:
            off = sec.raw_offset + (rva - sec.rva)
            if 0 <= off < total_len:
                return off
    return None


def _read_cstr(data: bytes, sections: List[AlphaPeSection], rva: int, max_len: int = 256) -> str:
    off = _rva_to_off(sections, rva, len(data))
    if off is None:
        return ""
    end = data.find(b"\x00", off, min(len(data), off + max_len))
    if end < 0:
        end = min(len(data), off + max_len)
    return data[off:end].decode("ascii", errors="replace")


def parse_alpha_pe(data: bytes, source: str = "<memory>") -> AlphaPeImage:
    """Parse a Windows NT Digital Alpha PE32/PE32+ binary from *data*."""
    if not is_alpha_pe(data):
        raise AlphaPeError(f"{source}: not a Windows NT Alpha PE (0x0184/0x0284) image")

    pe_off = struct.unpack_from("<I", data, 0x3C)[0]
    machine, nsec, timestamp, _psym, _nsym, opt_sz, chars = struct.unpack_from(
        "<HHIIIHH", data, pe_off + 4
    )
    if nsec > MAX_PE_SECTIONS:
        raise AlphaPeError(f"{source}: PE section count {nsec} exceeds limit")
    opt_off = pe_off + 24
    if opt_off + opt_sz > len(data) or opt_sz < 96:
        raise AlphaPeError(f"{source}: truncated PE optional header")

    opt_magic = struct.unpack_from("<H", data, opt_off)[0]
    is_pe32plus = opt_magic == PE32PLUS_MAGIC
    if opt_magic == PE32_MAGIC:
        entry_rva = struct.unpack_from("<I", data, opt_off + 16)[0]
        image_base = struct.unpack_from("<I", data, opt_off + 28)[0]
        subsystem = struct.unpack_from("<H", data, opt_off + 68)[0]
        num_rvas = struct.unpack_from("<I", data, opt_off + 92)[0]
        dd_off = opt_off + 96
    elif opt_magic == PE32PLUS_MAGIC:
        if opt_sz < 112:
            raise AlphaPeError(f"{source}: truncated PE32+ optional header")
        entry_rva = struct.unpack_from("<I", data, opt_off + 16)[0]
        image_base = struct.unpack_from("<Q", data, opt_off + 24)[0]
        subsystem = struct.unpack_from("<H", data, opt_off + 68)[0]
        num_rvas = struct.unpack_from("<I", data, opt_off + 108)[0]
        dd_off = opt_off + 112
    else:
        raise AlphaPeError(f"{source}: unsupported PE optional magic 0x{opt_magic:04x}")

    def _data_dir(index: int) -> Tuple[int, int]:
        if index >= num_rvas or dd_off + (index + 1) * 8 > opt_off + opt_sz:
            return (0, 0)
        return struct.unpack_from("<II", data, dd_off + index * 8)

    exp_rva, exp_sz = _data_dir(0)
    imp_rva, _imp_sz = _data_dir(1)
    exc_rva, exc_sz = _data_dir(3)

    sec_off = opt_off + opt_sz
    if sec_off + nsec * 40 > len(data):
        raise AlphaPeError(f"{source}: truncated PE section table")

    sections: List[AlphaPeSection] = []
    for idx in range(nsec):
        so = sec_off + idx * 40
        sname = data[so : so + 8].split(b"\x00", 1)[0].decode("ascii", errors="replace")
        vsz, rva, rsz, rptr, _, _, _, _, sflags = struct.unpack_from("<IIIIIIHHI", data, so + 8)
        sections.append(
            AlphaPeSection(
                index=idx,
                name=sname,
                virtual_size=vsz,
                rva=rva,
                vaddr=image_base + rva,
                raw_size=rsz,
                raw_offset=rptr,
                characteristics=sflags,
            )
        )

    # Parse exports
    exports: List[AlphaPeExport] = []
    export_names_by_va: Dict[int, str] = {}
    if exp_rva and exp_sz:
        eoff = _rva_to_off(sections, exp_rva, len(data))
        if eoff is not None and eoff + 40 <= len(data):
            (
                _eflags,
                _ets,
                _emaj,
                _emin,
                _ename_rva,
                ord_base,
                num_funcs,
                num_names,
                addr_funcs_rva,
                addr_names_rva,
                addr_ords_rva,
            ) = struct.unpack_from("<IIHHIIIIIII", data, eoff)
            num_funcs = min(num_funcs, MAX_PE_EXPORTS)
            num_names = min(num_names, MAX_PE_EXPORTS)
            foff = _rva_to_off(sections, addr_funcs_rva, len(data))
            noff = _rva_to_off(sections, addr_names_rva, len(data))
            ooff = _rva_to_off(sections, addr_ords_rva, len(data))
            idx_to_name: Dict[int, str] = {}
            if noff is not None and ooff is not None:
                for i in range(num_names):
                    if noff + (i + 1) * 4 > len(data) or ooff + (i + 1) * 2 > len(data):
                        break
                    nrva = struct.unpack_from("<I", data, noff + i * 4)[0]
                    oidx = struct.unpack_from("<H", data, ooff + i * 2)[0]
                    idx_to_name[oidx] = _read_cstr(data, sections, nrva)
            if foff is not None:
                for i in range(num_funcs):
                    if foff + (i + 1) * 4 > len(data):
                        break
                    frva = struct.unpack_from("<I", data, foff + i * 4)[0]
                    if frva == 0:
                        continue
                    name = idx_to_name.get(i, "")
                    fwd = ""
                    if exp_rva <= frva < exp_rva + exp_sz:
                        fwd = _read_cstr(data, sections, frva)
                    va = image_base + frva
                    exports.append(
                        AlphaPeExport(
                            name=name,
                            ordinal=ord_base + i,
                            rva=frva,
                            vaddr=va,
                            forwarder=fwd,
                        )
                    )
                    if name and not fwd:
                        export_names_by_va.setdefault(va, name)

    # Parse imports
    imports: List[AlphaPeImport] = []
    if imp_rva:
        ioff = _rva_to_off(sections, imp_rva, len(data))
        slot_step = 8 if is_pe32plus else 4
        ord_flag = (1 << 63) if is_pe32plus else 0x80000000
        thunk_fmt = "<Q" if is_pe32plus else "<I"
        while ioff is not None and ioff + 20 <= len(data) and len(imports) < MAX_PE_IMPORTS:
            ilt, _its, _ifwd, name_rva, ft = struct.unpack_from("<IIIII", data, ioff)
            if not (ilt or name_rva or ft):
                break
            dll = _read_cstr(data, sections, name_rva)
            thunk_rva = ilt or ft
            toff = _rva_to_off(sections, thunk_rva, len(data))
            idx = 0
            while toff is not None and toff + slot_step <= len(data) and len(imports) < MAX_PE_IMPORTS:
                val = struct.unpack_from(thunk_fmt, data, toff)[0]
                if val == 0:
                    break
                iat_rva = ft + idx * slot_step
                iat_va = image_base + iat_rva
                if val & ord_flag:
                    imports.append(
                        AlphaPeImport(
                            dll=dll,
                            name="",
                            ordinal=int(val & 0xFFFF),
                            hint=None,
                            iat_rva=iat_rva,
                            iat_va=iat_va,
                        )
                    )
                else:
                    hoff = _rva_to_off(sections, int(val), len(data))
                    hint = struct.unpack_from("<H", data, hoff)[0] if (hoff is not None and hoff + 2 <= len(data)) else None
                    sym_name = _read_cstr(data, sections, int(val) + 2)
                    imports.append(
                        AlphaPeImport(
                            dll=dll,
                            name=sym_name,
                            ordinal=None,
                            hint=hint,
                            iat_rva=iat_rva,
                            iat_va=iat_va,
                        )
                    )
                toff += slot_step
                idx += 1
            ioff += 20

    # Parse .pdata 20-byte IMAGE_ALPHA_RUNTIME_FUNCTION_ENTRY records
    procedures: List[AlphaPeProcedure] = []
    pdata_off: Optional[int] = None
    pdata_len = 0
    if exc_rva and exc_sz:
        pdata_off = _rva_to_off(sections, exc_rva, len(data))
        pdata_len = exc_sz
    else:
        for sec in sections:
            if sec.name == ".pdata" and sec.raw_size >= 20:
                pdata_off = sec.raw_offset
                pdata_len = min(sec.virtual_size or sec.raw_size, sec.raw_size)
                break
    if pdata_off is not None and pdata_len >= 20:
        count = min(pdata_len // 20, (len(data) - pdata_off) // 20, MAX_PDATA_ENTRIES)
        for i in range(count):
            bva, eva, ehva, hdva, peva = struct.unpack_from("<IIIII", data, pdata_off + i * 20)
            if bva == 0 or eva < bva:
                continue
            procedures.append(
                AlphaPeProcedure(
                    begin_va=bva,
                    end_va=eva,
                    exception_handler_va=ehva,
                    handler_data_va=hdva,
                    prolog_end_va=peva,
                    name=export_names_by_va.get(bva, ""),
                )
            )
    procedures.sort(key=lambda proc: proc.begin_va)

    return AlphaPeImage(
        source=source,
        file_size=len(data),
        sha256=hashlib.sha256(data).hexdigest(),
        machine=machine,
        is_pe32plus=is_pe32plus,
        timestamp=timestamp,
        characteristics=chars,
        image_base=image_base,
        entry_rva=entry_rva,
        entry_va=image_base + entry_rva if entry_rva else 0,
        subsystem=subsystem,
        sections=sections,
        imports=imports,
        exports=exports,
        procedures=procedures,
        data=data,
    )


def read_alpha_pe(path: Union[str, Path]) -> AlphaPeImage:
    """Read and parse a Windows NT Digital Alpha PE binary from *path*."""
    p = Path(path)
    if not p.is_file():
        raise AlphaPeError(f"Not a regular file: {p}")
    return parse_alpha_pe(p.read_bytes(), source=str(p))
