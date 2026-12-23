"""Byte-backed ELF symbols and Capstone disassembly for native Android libraries."""

from __future__ import annotations

import io
import lzma
import struct
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, Iterator, List, Optional, Tuple

import capstone
from elftools.elf.elffile import ELFFile
from elftools.elf.relocation import RelocationSection
from elftools.elf.sections import SymbolTableSection

_SHT_RELR = 19
_SHT_ANDROID_REL = 0x60000001
_SHT_ANDROID_RELA = 0x60000002
_SHT_ANDROID_RELR = 0x6FFFFF00
_MAX_DEBUGDATA_BYTES = 64 * 1024 * 1024


def _iter_relr_offsets(data: bytes, bits: int, endian: str) -> Iterator[int]:
    """Decode ELF SHT_RELR / Android SHT_ANDROID_RELR packed relative relocation offsets."""
    word_size = 8 if bits == 64 else 4
    if len(data) < word_size:
        return
    fmt = f"{endian}{'Q' if bits == 64 else 'I'}"
    nbits = word_size * 8 - 1
    aligned = len(data) - (len(data) % word_size)
    where = 0
    for (entry,) in struct.iter_unpack(fmt, data[:aligned]):
        if (entry & 1) == 0:
            where = entry
            yield where
            where += word_size
        else:
            bitmap = entry >> 1
            bit_idx = 0
            while bitmap:
                if bitmap & 1:
                    yield where + bit_idx * word_size
                bitmap >>= 1
                bit_idx += 1
            where += nbits * word_size


def _read_sleb128(data: bytes, offset: int) -> Tuple[int, int]:
    result = 0
    shift = 0
    n = len(data)
    while offset < n:
        byte = data[offset]
        offset += 1
        result |= (byte & 0x7F) << shift
        shift += 7
        if not (byte & 0x80):
            if shift < 128 and (byte & 0x40):
                result -= 1 << shift
            return result, offset
        if shift > 70:
            raise ValueError("Malformed SLEB128 in APS2 relocation stream")
    raise ValueError("Truncated SLEB128 in APS2 relocation stream")


def _iter_aps2_relocations(data: bytes) -> Iterator[Tuple[int, int, int]]:
    """Decode Android APS2 packed SLEB128 relocations (SHT_ANDROID_REL / SHT_ANDROID_RELA)."""
    if len(data) < 6 or data[:4] != b"APS2":
        return
    off = 4
    try:
        num_relocs, off = _read_sleb128(data, off)
        r_offset, off = _read_sleb128(data, off)
    except ValueError:
        return
    if num_relocs <= 0 or num_relocs > 5_000_000:
        return
    emitted = 0
    r_addend = 0
    while emitted < num_relocs and off < len(data):
        try:
            group_size, off = _read_sleb128(data, off)
            group_flags, off = _read_sleb128(data, off)
            if group_size <= 0:
                break
            grouped_by_info = bool(group_flags & 1)
            grouped_by_offset_delta = bool(group_flags & 2)
            grouped_by_addend = bool(group_flags & 4)
            group_has_addend = bool(group_flags & 8)
            group_offset_delta = 0
            group_info = 0
            if grouped_by_offset_delta:
                group_offset_delta, off = _read_sleb128(data, off)
            if grouped_by_info:
                group_info, off = _read_sleb128(data, off)
            if group_has_addend and grouped_by_addend:
                delta_addend, off = _read_sleb128(data, off)
                r_addend += delta_addend
            elif not group_has_addend:
                r_addend = 0
            for _ in range(group_size):
                if emitted >= num_relocs:
                    break
                if grouped_by_offset_delta:
                    r_offset += group_offset_delta
                else:
                    delta_off, off = _read_sleb128(data, off)
                    r_offset += delta_off
                if grouped_by_info:
                    r_info = group_info
                else:
                    r_info, off = _read_sleb128(data, off)
                if group_has_addend and not grouped_by_addend:
                    delta_addend, off = _read_sleb128(data, off)
                    r_addend += delta_addend
                yield r_offset, r_info, r_addend
                emitted += 1
        except ValueError:
            break


@dataclass(frozen=True)
class ELFSymbol:
    name: str
    address: int
    size: int
    kind: str
    binding: str
    defined: bool
    thumb: bool = False
    from_debugdata: bool = False


@dataclass(frozen=True)
class ELFInstruction:
    address: int
    size: int
    mnemonic: str
    operands: str
    data: bytes
    thumb: bool = False

    def text(self) -> str:
        return f"0x{self.address:08x}:  {self.mnemonic:<10} {self.operands}".rstrip()


@dataclass(frozen=True)
class NativeCall:
    site: int
    target: int
    target_name: str
    indirect: bool = False


class ELFDisassembler:
    """Disassemble ELF32/64 files without requiring a filesystem-backed input."""

    def __init__(self, data: bytes, name: str = "memory.so") -> None:
        if not data.startswith(b"\x7fELF"):
            raise ValueError(f"{name}: not an ELF file")
        self.data = data
        self.name = name
        self._stream = io.BytesIO(data)
        self.elf = ELFFile(self._stream)
        self.endian = "<" if self.elf.little_endian else ">"
        self.bits = self.elf.elfclass
        self.machine = self.elf.header["e_machine"]
        self._symbols: Optional[List[ELFSymbol]] = None
        self._function_symbols_cache: Optional[List[ELFSymbol]] = None
        self._func_by_addr_cache: Optional[Dict[int, ELFSymbol]] = None
        self._func_starts_cache: Optional[List[int]] = None
        self._plt: Optional[Dict[int, str]] = None
        self._plt_ranges: List[Tuple[int, int, str]] = []
        self._disasm_fn_cache: Dict[Tuple[int, int, Optional[bool]], List[ELFInstruction]] = {}
        self._direct_calls_cache: Dict[Tuple[int, int, Optional[bool]], List[NativeCall]] = {}
        self._cs_arm_thumb: Optional[capstone.Cs] = None
        self._load_segments: List[Tuple[int, int, int]] = [
            (seg["p_vaddr"], seg["p_vaddr"] + seg["p_filesz"], seg["p_offset"])
            for seg in self.elf.iter_segments()
            if seg["p_type"] == "PT_LOAD" and seg["p_filesz"]
        ]
        self._exec_ranges: List[Tuple[int, int]] = [
            (seg["p_vaddr"], seg["p_vaddr"] + seg["p_memsz"])
            for seg in self.elf.iter_segments()
            if seg["p_type"] == "PT_LOAD" and (seg["p_flags"] & 1)
        ]
        self._cs = self._make_capstone()

    @classmethod
    def from_path(cls, path: str | Path) -> "ELFDisassembler":
        binary_path = Path(path)
        return cls(binary_path.read_bytes(), name=binary_path.name)

    @classmethod
    def from_bytes(cls, data: bytes, name: str = "memory.so") -> "ELFDisassembler":
        return cls(data, name=name)

    def _make_capstone(self) -> capstone.Cs:
        mode = capstone.CS_MODE_LITTLE_ENDIAN if self.elf.little_endian else capstone.CS_MODE_BIG_ENDIAN
        machine_modes = {
            "EM_ARM": (capstone.CS_ARCH_ARM, mode | capstone.CS_MODE_ARM),
            "EM_AARCH64": (capstone.CS_ARCH_ARM64, mode),
            "EM_386": (capstone.CS_ARCH_X86, mode | capstone.CS_MODE_32),
            "EM_X86_64": (capstone.CS_ARCH_X86, mode | capstone.CS_MODE_64),
            "EM_MIPS": (capstone.CS_ARCH_MIPS, mode | capstone.CS_MODE_MIPS32),
            "EM_RISCV": (capstone.CS_ARCH_RISCV, mode | capstone.CS_MODE_RISCV64 if self.bits == 64 else mode | capstone.CS_MODE_RISCV32),
        }
        if self.machine not in machine_modes:
            raise ValueError(f"Unsupported ELF architecture: {self.machine}")
        arch, selected_mode = machine_modes[self.machine]
        if self.machine == "EM_MIPS" and self.bits == 64:
            selected_mode = (selected_mode & ~capstone.CS_MODE_MIPS32) | capstone.CS_MODE_MIPS64
        engine = capstone.Cs(arch, selected_mode)
        engine.detail = True
        return engine

    @property
    def architecture(self) -> str:
        return {
            "EM_ARM": "arm32",
            "EM_AARCH64": "arm64",
            "EM_386": "x86_32",
            "EM_X86_64": "x86_64",
            "EM_MIPS": "mips64" if self.bits == 64 else "mips32",
            "EM_RISCV": "riscv64" if self.bits == 64 else "riscv32",
        }.get(self.machine, self.machine)

    def sections(self) -> List[dict]:
        return [
            {
                "name": section.name,
                "address": section["sh_addr"],
                "offset": section["sh_offset"],
                "size": section["sh_size"],
                "flags": section["sh_flags"],
            }
            for section in self.elf.iter_sections()
        ]

    def va_to_offset(self, address: int) -> Optional[int]:
        for start, end, p_offset in self._load_segments:
            if start <= address < end:
                return p_offset + address - start
        return None

    def read_va(self, address: int, size: int) -> bytes:
        offset = self.va_to_offset(address)
        if offset is None or offset + size > len(self.data):
            raise ValueError(f"Unmapped virtual address range: {address:#x}+{size:#x}")
        return self.data[offset:offset + size]

    def read_pointer(self, address: int) -> int:
        width = self.bits // 8
        return int.from_bytes(self.read_va(address, width), "little" if self.endian == "<" else "big")

    def cstring_at_va(self, address: int, max_size: int = 4096) -> str:
        offset = self.va_to_offset(address)
        if offset is None:
            raise ValueError(f"Unmapped string address: {address:#x}")
        end = self.data.find(b"\x00", offset, min(len(self.data), offset + max_size))
        if end < 0:
            raise ValueError(f"Unterminated string at {address:#x}")
        return self.data[offset:end].decode("utf-8", errors="strict")

    def symbols(self) -> List[ELFSymbol]:
        if self._symbols is not None:
            return self._symbols
        symbols: Dict[Tuple[str, int, str], ELFSymbol] = {}
        seen_defined_addrs: set = set()
        for section in self.elf.iter_sections():
            if not isinstance(section, SymbolTableSection):
                continue
            for symbol in section.iter_symbols():
                address = symbol["st_value"]
                norm_addr = address & ~1 if self.machine == "EM_ARM" else address
                defined = symbol["st_shndx"] != "SHN_UNDEF"
                symbols[(symbol.name, norm_addr, section.name)] = ELFSymbol(
                    name=symbol.name,
                    address=norm_addr,
                    size=symbol["st_size"],
                    kind=symbol["st_info"]["type"],
                    binding=symbol["st_info"]["bind"],
                    defined=defined,
                    thumb=self.machine == "EM_ARM" and bool(address & 1),
                )
                if defined and symbol.name and norm_addr:
                    seen_defined_addrs.add(norm_addr)
        # Recover stripped internal function symbols from XZ-compressed .gnu_debugdata (MiniDebugInfo).
        dbg = self.elf.get_section_by_name(".gnu_debugdata")
        if dbg is not None and 0 < dbg["sh_size"] <= 16 * 1024 * 1024:
            try:
                decomp = lzma.LZMADecompressor()
                raw_dbg = decomp.decompress(dbg.data(), max_length=_MAX_DEBUGDATA_BYTES)
                if raw_dbg.startswith(b"\x7fELF"):
                    dbg_elf = ELFFile(io.BytesIO(raw_dbg))
                    for section in dbg_elf.iter_sections():
                        if not isinstance(section, SymbolTableSection):
                            continue
                        for symbol in section.iter_symbols():
                            if not symbol.name or symbol["st_shndx"] == "SHN_UNDEF":
                                continue
                            address = symbol["st_value"]
                            norm_addr = address & ~1 if self.machine == "EM_ARM" else address
                            if not norm_addr or norm_addr in seen_defined_addrs:
                                continue
                            symbols[(symbol.name, norm_addr, ".gnu_debugdata")] = ELFSymbol(
                                name=symbol.name,
                                address=norm_addr,
                                size=symbol["st_size"],
                                kind=symbol["st_info"]["type"],
                                binding=symbol["st_info"]["bind"],
                                defined=True,
                                thumb=self.machine == "EM_ARM" and bool(address & 1),
                                from_debugdata=True,
                            )
                            seen_defined_addrs.add(norm_addr)
            except Exception:
                pass
        self._symbols = list(symbols.values())
        return self._symbols

    def exports(self) -> Dict[str, int]:
        return {
            symbol.name: symbol.address
            for symbol in self.symbols()
            if symbol.defined and not symbol.from_debugdata and symbol.name and symbol.binding in ("STB_GLOBAL", "STB_WEAK")
        }

    def function_symbols(self) -> List[ELFSymbol]:
        if self._function_symbols_cache is None:
            self._function_symbols_cache = sorted(
                (symbol for symbol in self.symbols()
                 if symbol.defined and symbol.kind == "STT_FUNC" and symbol.address),
                key=lambda symbol: symbol.address,
            )
            self._func_by_addr_cache = {}
            for sym in self._function_symbols_cache:
                self._func_by_addr_cache.setdefault(sym.address, sym)
            self._func_starts_cache = [sym.address for sym in self._function_symbols_cache]
        return self._function_symbols_cache

    def symbol_for(self, address: int) -> Optional[ELFSymbol]:
        key = address & ~1 if self.machine == "EM_ARM" else address
        self.function_symbols()
        assert self._func_by_addr_cache is not None
        exact = self._func_by_addr_cache.get(key)
        if exact is not None:
            return exact
        assert self._function_symbols_cache is not None
        for symbol in self._function_symbols_cache:
            if symbol.size and symbol.address <= key < symbol.address + symbol.size:
                return symbol
        return None

    def is_thumb(self, address: int) -> bool:
        symbol = self.symbol_for(address)
        return bool(symbol and symbol.thumb)

    def _engine_for(self, thumb: bool) -> capstone.Cs:
        if self.machine != "EM_ARM" or not thumb:
            return self._cs
        if self._cs_arm_thumb is None:
            engine = capstone.Cs(
                capstone.CS_ARCH_ARM,
                (capstone.CS_MODE_LITTLE_ENDIAN if self.elf.little_endian else capstone.CS_MODE_BIG_ENDIAN)
                | capstone.CS_MODE_THUMB,
            )
            engine.detail = True
            self._cs_arm_thumb = engine
        return self._cs_arm_thumb

    def disassemble(self, address: int, size: int, thumb: Optional[bool] = None) -> List[ELFInstruction]:
        if self.machine == "EM_ARM" and thumb is None:
            thumb = self.is_thumb(address)
        code = self.read_va(address & ~1 if self.machine == "EM_ARM" else address, size)
        address &= ~1 if self.machine == "EM_ARM" else address
        engine = self._engine_for(bool(thumb))
        return [
            ELFInstruction(insn.address, insn.size, insn.mnemonic, insn.op_str, bytes(insn.bytes), bool(thumb))
            for insn in engine.disasm(code, address)
        ]

    def disassemble_function(self, address: int, max_size: int = 0x10000, thumb: Optional[bool] = None) -> List[ELFInstruction]:
        cache_key = (address, max_size, thumb)
        cached = self._disasm_fn_cache.get(cache_key)
        if cached is not None:
            return cached
        symbol = self.symbol_for(address)
        if symbol is not None and symbol.address == (address & ~1 if self.machine == "EM_ARM" else address):
            address = symbol.address
            size = symbol.size
            thumb = symbol.thumb
        else:
            size = 0
        if not size:
            import bisect
            self.function_symbols()
            assert self._func_starts_cache is not None
            idx = bisect.bisect_right(self._func_starts_cache, address)
            following_delta = (self._func_starts_cache[idx] - address) if idx < len(self._func_starts_cache) else max_size
            section_end = None
            for section in self.elf.iter_sections():
                if section["sh_flags"] & 0x4 and section["sh_addr"] <= address < section["sh_addr"] + section["sh_size"]:
                    section_end = section["sh_addr"] + section["sh_size"]
                    break
            sec_delta = (section_end - address) if section_end else max_size
            cap = min(max_size, 0x1000) if symbol is None else max_size
            size = min(following_delta, sec_delta, cap)
            result = self.disassemble(address, size, thumb=thumb)
            if symbol is None and self.machine == "EM_AARCH64":
                # Trim stripped AArch64 function cleanly at first epilogue return once past prologue
                trimmed: List[ELFInstruction] = []
                for insn in result:
                    trimmed.append(insn)
                    if insn.mnemonic in ("ret", "retaa", "retab"):
                        break
                result = trimmed
        else:
            size = min(size, max_size)
            result = self.disassemble(address, size, thumb=thumb)
        self._disasm_fn_cache[cache_key] = result
        return result

    def _relocation_symbols(self) -> Dict[int, str]:
        got_symbols: Dict[int, str] = {}
        for section in self.elf.iter_sections():
            if isinstance(section, RelocationSection):
                symtab = section.elffile.get_section(section["sh_link"])
                for relocation in section.iter_relocations():
                    if not relocation["r_info_sym"]:
                        continue
                    symbol = symtab.get_symbol(relocation["r_info_sym"])
                    if symbol.name:
                        got_symbols[relocation["r_offset"]] = symbol.name
            elif section["sh_type"] in (_SHT_ANDROID_REL, _SHT_ANDROID_RELA):
                symtab = self.elf.get_section(section["sh_link"]) if section["sh_link"] else None
                if not isinstance(symtab, SymbolTableSection):
                    continue
                for r_offset, r_info, _ in _iter_aps2_relocations(section.data()):
                    r_sym = (r_info >> 32) if self.bits == 64 else (r_info >> 8)
                    if r_sym <= 0:
                        continue
                    try:
                        symbol = symtab.get_symbol(r_sym)
                        if symbol.name:
                            got_symbols[r_offset] = symbol.name
                    except Exception:
                        continue
        return got_symbols

    def relr_offsets(self) -> List[int]:
        """Return decoded virtual addresses from SHT_RELR / SHT_ANDROID_RELR sections."""
        offsets: List[int] = []
        for section in self.elf.iter_sections():
            sh_type = section["sh_type"]
            if sh_type in (_SHT_RELR, _SHT_ANDROID_RELR, "SHT_RELR") or (
                section.name == ".relr.dyn" and section["sh_size"] > 0
            ):
                offsets.extend(_iter_relr_offsets(section.data(), self.bits, self.endian))
        return offsets

    def relative_relocations(self) -> Dict[int, int]:
        """Return {r_offset: r_addend} for RELA, Android APS2, and RELR relative relocations."""
        rel_type_by_machine = {
            "EM_AARCH64": 1027,  # R_AARCH64_RELATIVE
            "EM_X86_64": 8,      # R_X86_64_RELATIVE
            "EM_RISCV": 3,       # R_RISCV_RELATIVE
            "EM_ARM": 23,        # R_ARM_RELATIVE
        }
        target_type = rel_type_by_machine.get(self.machine)
        if target_type is None:
            return {}
        relas: Dict[int, int] = {}
        type_mask = 0xFFFFFFFF if self.bits == 64 else 0xFF
        word_size = self.bits // 8
        ptr_fmt = f"{self.endian}{'Q' if word_size == 8 else 'I'}"
        raw = self.data
        raw_len = len(raw)
        for section in self.elf.iter_sections():
            sh_type = section["sh_type"]
            if isinstance(section, RelocationSection) and section.is_RELA():
                for relocation in section.iter_relocations():
                    if relocation["r_info_type"] == target_type:
                        relas[relocation["r_offset"]] = relocation["r_addend"]
            elif sh_type == _SHT_ANDROID_RELA:
                for r_offset, r_info, r_addend in _iter_aps2_relocations(section.data()):
                    if (r_info & type_mask) == target_type:
                        relas[r_offset] = r_addend
            elif sh_type in (_SHT_RELR, _SHT_ANDROID_RELR, "SHT_RELR") or (
                section.name == ".relr.dyn" and section["sh_size"] > 0
            ):
                for r_offset in _iter_relr_offsets(section.data(), self.bits, self.endian):
                    if r_offset in relas:
                        continue
                    file_off = self.va_to_offset(r_offset)
                    if file_off is not None and file_off + word_size <= raw_len:
                        relas[r_offset] = struct.unpack_from(ptr_fmt, raw, file_off)[0]
        return relas

    def plt_symbols(self) -> Dict[int, str]:
        if self._plt is not None:
            return self._plt
        self._plt = {}
        self._plt_ranges = []
        relocations = self._relocation_symbols()
        sections = [
            sec for sec in (
                self.elf.get_section_by_name(".plt"),
                self.elf.get_section_by_name(".plt.sec"),
            )
            if sec is not None
        ]
        if not sections or not relocations:
            return self._plt
        for section in sections:
            address = section["sh_addr"]
            code = section.data()
            if self.machine == "EM_ARM":
                engine = self._engine_for(False)
                instructions = list(engine.disasm(code, address))
                constants: Dict[str, int] = {}
                stub_start = address
                for insn in instructions:
                    if insn.mnemonic == "add" and insn.operands and insn.operands[0].type == capstone.arm.ARM_OP_REG:
                        operands = insn.operands
                        if len(operands) >= 3 and operands[1].type == capstone.arm.ARM_OP_REG and operands[2].type == capstone.arm.ARM_OP_IMM:
                            source = insn.reg_name(operands[1].reg)
                            base = insn.address + 8 if source == "pc" else constants.get(source)
                            if base is not None:
                                immediate = operands[2].imm
                                if len(operands) >= 4 and operands[3].type == capstone.arm.ARM_OP_IMM:
                                    rotation = operands[3].imm % 32
                                    immediate = ((immediate >> rotation) | (immediate << (32 - rotation))) & 0xFFFFFFFF if rotation else immediate
                                constants[insn.reg_name(operands[0].reg)] = base + immediate
                    if insn.mnemonic == "ldr" and len(insn.operands) >= 2:
                        dst, src = insn.operands[:2]
                        if dst.type == capstone.arm.ARM_OP_REG and insn.reg_name(dst.reg) == "pc" and src.type == capstone.arm.ARM_OP_MEM:
                            base = insn.reg_name(src.mem.base)
                            got = (insn.address + 8 if base == "pc" else constants.get(base))
                            if got is not None:
                                got += src.mem.disp
                                name = relocations.get(got)
                                if name:
                                    self._plt[stub_start] = name
                                    self._plt_ranges.append((stub_start, insn.address + insn.size, name))
                                    stub_start = insn.address + insn.size
                                    constants.clear()
            elif self.machine == "EM_AARCH64":
                pages: Dict[str, int] = {}
                stub_start: Optional[int] = None
                pending_name: Optional[str] = None
                for insn in self._cs.disasm(code, address):
                    mnem = insn.mnemonic
                    if mnem == "stp":
                        stub_start = None
                        pending_name = None
                        pages.clear()
                        continue
                    if mnem == "nop":
                        if pending_name is None:
                            stub_start = None
                            pages.clear()
                        continue
                    if mnem == "bti":
                        if stub_start is None:
                            stub_start = insn.address
                        continue
                    if mnem == "adrp" and len(insn.operands) >= 2:
                        dst, src = insn.operands[:2]
                        if dst.type == capstone.arm64.ARM64_OP_REG and src.type == capstone.arm64.ARM64_OP_IMM:
                            if stub_start is None:
                                stub_start = insn.address
                            pages[insn.reg_name(dst.reg)] = src.imm
                        continue
                    if mnem == "ldr" and len(insn.operands) >= 2:
                        dst, src = insn.operands[:2]
                        if src.type == capstone.arm64.ARM64_OP_MEM:
                            base = insn.reg_name(src.mem.base)
                            if base in pages:
                                got = pages[base] + src.mem.disp
                                name = relocations.get(got)
                                if name:
                                    pending_name = name
                        continue
                    if mnem in ("br", "braa", "brab", "braaz", "brabz"):
                        if pending_name is not None and stub_start is not None:
                            self._plt[stub_start] = pending_name
                            self._plt_ranges.append((stub_start, insn.address + insn.size, pending_name))
                        stub_start = None
                        pending_name = None
                        pages.clear()
            elif self.machine in ("EM_386", "EM_X86_64"):
                stub_start = address
                for insn in self._cs.disasm(code, address):
                    if insn.mnemonic.startswith("jmp") and insn.operands and insn.operands[0].type == capstone.x86.X86_OP_MEM:
                        mem = insn.operands[0].mem
                        got = None
                        if self.machine == "EM_X86_64" and insn.reg_name(mem.base) == "rip":
                            got = insn.address + insn.size + mem.disp
                        elif self.machine == "EM_386" and not mem.base:
                            got = mem.disp
                        name = relocations.get(got)
                        if name:
                            self._plt[stub_start] = name
                            self._plt_ranges.append((stub_start, insn.address + insn.size, name))
                    stub_start = insn.address + insn.size
        return self._plt

    def is_plt_address(self, address: int) -> bool:
        address &= ~1 if self.machine == "EM_ARM" else address
        self.plt_symbols()
        return any(start <= address < end for start, end, _ in self._plt_ranges)

    def symbol_name(self, address: int) -> str:
        address &= ~1 if self.machine == "EM_ARM" else address
        self.plt_symbols()
        for start, end, name in self._plt_ranges:
            if start <= address < end:
                return name
        symbol = self.symbol_for(address)
        return symbol.name if symbol and symbol.name else f"sub_{address:x}"

    def direct_calls(self, instructions: List[ELFInstruction]) -> Iterator[NativeCall]:
        fn_start = instructions[0].address if instructions else 0
        fn_end = (instructions[-1].address + instructions[-1].size) if instructions else 0
        if self.machine == "EM_AARCH64":
            candidate_mnems = {"bl", "b"}
        elif self.machine == "EM_ARM":
            candidate_mnems = {"bl", "blx", "b", "b.w", "bl.w", "blx.w"}
        elif self.machine in ("EM_386", "EM_X86_64"):
            candidate_mnems = {"call", "callq", "calll"}
        else:
            candidate_mnems = None
        for wrapped in instructions:
            if candidate_mnems is not None and wrapped.mnemonic not in candidate_mnems:
                continue
            raw = next(self._engine_for(wrapped.thumb).disasm(wrapped.data, wrapped.address), None)
            if raw is None:
                continue
            is_call = capstone.CS_GRP_CALL in raw.groups
            is_tail_branch = (
                not is_call
                and self.machine in ("EM_ARM", "EM_AARCH64")
                and raw.mnemonic in ("b", "b.w")
            )
            if not is_call and not is_tail_branch:
                continue
            target = None
            if self.machine in ("EM_ARM", "EM_AARCH64") and raw.operands:
                operand = raw.operands[0]
                if operand.type == capstone.arm.ARM_OP_IMM if self.machine == "EM_ARM" else operand.type == capstone.arm64.ARM64_OP_IMM:
                    target = operand.imm
            elif self.machine in ("EM_386", "EM_X86_64") and raw.operands:
                operand = raw.operands[0]
                if operand.type == capstone.x86.X86_OP_IMM:
                    target = operand.imm
            if target is None or self.va_to_offset(target) is None:
                continue
            if is_tail_branch:
                in_plt = self.is_plt_address(target)
                sym = self.symbol_for(target)
                is_external_func = (
                    sym is not None
                    and sym.address == (target & ~1 if self.machine == "EM_ARM" else target)
                    and not (fn_start <= target < fn_end)
                )
                if not in_plt and not is_external_func:
                    continue
            yield NativeCall(wrapped.address, target, self.symbol_name(target))

    def function_call_graph(self) -> List[Tuple[int, int, str]]:
        edges: List[Tuple[int, int, str]] = []
        for symbol in self.function_symbols():
            for call in self.direct_calls(self.disassemble_function(symbol.address)):
                edges.append((symbol.address, call.target, call.target_name))
        return edges
