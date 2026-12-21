"""
_disasm_helper.py: Shared capstone disassembly utility for modules/.

Provides disasm_func() that disassembles a function from a BinaryContext
using capstone, matching the API the modules expect from ctx.disasm_func().

S125 (S124-GAP-2 / S124-GAP-7):
  - Supports arm32, ppc32 (AIX XCOFF32), ppc64/ppc64le (AIX XCOFF64 / Linux),
    mips32/mips32el, x86/x86_32/x86_64, and arm64/aarch64.
  - Maps func_va -> file_offset via section headers (ELF PT_LOAD, XCOFF32,
    XCOFF64, PE sections) instead of assuming flat `va - base_va`.
  - Clips disassembly at next_func_start from ctx.func_starts to eliminate
    cross-function spillover alerts in all modules/*scanner.py scanners.

Not an analysis module — internal infrastructure only.
"""

from __future__ import annotations

import bisect
import struct
from typing import Dict, List, Optional, Tuple

# Per-path cache: path -> (raw_bytes, [(va_start, va_end, file_off), ...])
_FILE_CACHE: Dict[str, Tuple[bytes, List[Tuple[int, int, int]]]] = {}


def _build_va_map(data: bytes) -> List[Tuple[int, int, int]]:
    """Extract (va_start, va_end, file_offset) segments from ELF, XCOFF, or PE headers."""
    segs: List[Tuple[int, int, int]] = []
    n = len(data)
    if n < 24:
        return segs

    # ELF32 / ELF64 PT_LOAD segments
    if data[:4] == b'\x7fELF' and n >= 52:
        ei_class = data[4]
        bo = '>' if data[5] == 2 else '<'
        if ei_class == 1:
            phoff = struct.unpack_from(bo + 'I', data, 28)[0]
            phent, phnum = struct.unpack_from(bo + 'HH', data, 42)
            for i in range(phnum):
                off = phoff + i * phent
                if off + 32 > n:
                    break
                p_type, p_offset, p_vaddr, _paddr, p_filesz = struct.unpack_from(bo + '5I', data, off)
                if p_type == 1 and p_filesz > 0:
                    segs.append((p_vaddr, p_vaddr + p_filesz, p_offset))
        elif ei_class == 2 and n >= 64:
            phoff = struct.unpack_from(bo + 'Q', data, 32)[0]
            phent, phnum = struct.unpack_from(bo + 'HH', data, 54)
            for i in range(phnum):
                off = phoff + i * phent
                if off + 56 > n:
                    break
                p_type, _flags, p_offset, p_vaddr, _paddr, p_filesz = struct.unpack_from(bo + 'IIQQQQ', data, off)
                if p_type == 1 and p_filesz > 0:
                    segs.append((p_vaddr, p_vaddr + p_filesz, p_offset))
        return segs

    # XCOFF32 (0x01df)
    if data[:2] == b'\x01\xdf':
        _, nscns = struct.unpack_from('>HH', data, 0)
        opthdr = struct.unpack_from('>H', data, 16)[0]
        hdr_sz = 20 + opthdr
        for i in range(nscns):
            off = hdr_sz + i * 40
            if off + 40 > n:
                break
            s_vaddr, s_size, s_scnptr = struct.unpack_from('>III', data, off + 12)
            if s_scnptr > 0 and s_size > 0:
                segs.append((s_vaddr, s_vaddr + s_size, s_scnptr))
        return segs

    # XCOFF64 (0x01f7 / legacy 0x01ef)
    if data[:2] in (b'\x01\xf7', b'\x01\xef'):
        _, nscns = struct.unpack_from('>HH', data, 0)
        opthdr = struct.unpack_from('>H', data, 16)[0]
        hdr_sz = 24 + opthdr
        for i in range(nscns):
            off = hdr_sz + i * 72
            if off + 72 > n:
                break
            s_vaddr, s_size, s_scnptr = struct.unpack_from('>QQQ', data, off + 16)
            if s_scnptr > 0 and s_size > 0:
                segs.append((s_vaddr, s_vaddr + s_size, s_scnptr))
        return segs

    # PE32 / PE32+
    if data[:2] == b'MZ' and n >= 0x40:
        pe_off = struct.unpack_from('<I', data, 0x3C)[0]
        if 0x40 <= pe_off <= n - 24 and data[pe_off:pe_off + 4] == b'PE\x00\x00':
            nscns = struct.unpack_from('<H', data, pe_off + 6)[0]
            opthdr = struct.unpack_from('<H', data, pe_off + 20)[0]
            opt_off = pe_off + 24
            if opt_off + opthdr <= n and opthdr >= 56:
                opt_magic = struct.unpack_from('<H', data, opt_off)[0]
                if opt_magic == 0x20B:
                    image_base = struct.unpack_from('<Q', data, opt_off + 24)[0]
                else:
                    image_base = struct.unpack_from('<I', data, opt_off + 28)[0]
                sec_off = opt_off + opthdr
                for i in range(nscns):
                    off = sec_off + i * 40
                    if off + 40 > n:
                        break
                    _vsize, rva, raw_sz, raw_ptr = struct.unpack_from('<IIII', data, off + 8)
                    if raw_ptr > 0 and raw_sz > 0:
                        va = image_base + rva
                        segs.append((va, va + raw_sz, raw_ptr))
        return segs

    return segs


def _load_binary_cached(path: str) -> Tuple[bytes, List[Tuple[int, int, int]]]:
    cached = _FILE_CACHE.get(path)
    if cached is not None:
        return cached
    try:
        with open(path, 'rb') as f:
            data = f.read()
    except OSError:
        return b'', []
    segs = _build_va_map(data)
    if len(_FILE_CACHE) >= 32:
        _FILE_CACHE.clear()
    _FILE_CACHE[path] = (data, segs)
    return data, segs


def _va_to_file_slice(
    data: bytes,
    segs: List[Tuple[int, int, int]],
    base_va: int,
    func_va: int,
    size: int,
) -> bytes:
    for va_start, va_end, file_off in segs:
        if va_start <= func_va < va_end:
            off = file_off + (func_va - va_start)
            avail = min(size, va_end - func_va)
            if 0 <= off < len(data) and avail > 0:
                return data[off:off + avail]
            return b''
    off = func_va - base_va
    if off < 0 or off >= len(data) or size <= 0:
        return b''
    return data[off:off + size]


def _bound_func_size(ctx, func_va: int, max_bytes: int) -> int:
    """Clip max_bytes to the distance to the next known function start."""
    starts = getattr(ctx, 'func_starts', None)
    if not starts:
        return max_bytes
    idx = bisect.bisect_right(starts, func_va)
    if idx < len(starts):
        gap = starts[idx] - func_va
        if 0 < gap < max_bytes:
            return gap
    return max_bytes


def disasm_func(ctx, func_va: int, max_bytes: int = 4096) -> List:
    """Disassemble function at func_va using ctx's arch, sections, and function bounds."""
    try:
        import capstone
    except ImportError:
        return []

    arch = (getattr(ctx, 'arch', '') or '').lower()
    if arch in ('x86_64', 'amd64'):
        cs_arch, cs_mode = capstone.CS_ARCH_X86, capstone.CS_MODE_64
    elif arch in ('x86', 'x86_32', 'i386', 'i686'):
        cs_arch, cs_mode = capstone.CS_ARCH_X86, capstone.CS_MODE_32
    elif arch in ('arm64', 'aarch64'):
        cs_arch = getattr(capstone, 'CS_ARCH_AARCH64', None) or getattr(capstone, 'CS_ARCH_ARM64', None)
        cs_mode = capstone.CS_MODE_ARM
    elif arch in ('arm', 'arm32', 'armv7', 'armv7l'):
        cs_arch = capstone.CS_ARCH_ARM
        thumb_funcs = getattr(ctx, 'thumb_funcs', None) or ()
        cs_mode = capstone.CS_MODE_THUMB if func_va in thumb_funcs else capstone.CS_MODE_ARM
    elif arch in ('mips', 'mips32', 'mipsel', 'mips32el'):
        cs_arch = capstone.CS_ARCH_MIPS
        cs_mode = capstone.CS_MODE_MIPS32
        if 'el' in arch or 'le' in arch:
            cs_mode |= capstone.CS_MODE_LITTLE_ENDIAN
        else:
            cs_mode |= capstone.CS_MODE_BIG_ENDIAN
    elif arch in ('ppc32', 'ppc32_be', 'ppc32be'):
        cs_arch = capstone.CS_ARCH_PPC
        cs_mode = capstone.CS_MODE_32 | capstone.CS_MODE_BIG_ENDIAN
    elif arch in ('ppc32le', 'ppc32_le'):
        cs_arch = capstone.CS_ARCH_PPC
        cs_mode = capstone.CS_MODE_32 | capstone.CS_MODE_LITTLE_ENDIAN
    elif arch in ('ppc64', 'ppc64le', 'powerpc'):
        cs_arch = capstone.CS_ARCH_PPC
        cs_mode = capstone.CS_MODE_64
        if 'le' in arch:
            cs_mode |= capstone.CS_MODE_LITTLE_ENDIAN
        else:
            cs_mode |= capstone.CS_MODE_BIG_ENDIAN
    else:
        return []

    path = getattr(ctx, 'path', '')
    if not path:
        return []
    data, segs = _load_binary_cached(path)
    if not data:
        return []

    bounded_size = _bound_func_size(ctx, func_va, max_bytes)
    chunk = _va_to_file_slice(data, segs, getattr(ctx, 'base_va', 0), func_va, bounded_size)
    if not chunk:
        return []

    md = capstone.Cs(cs_arch, cs_mode)
    md.detail = True
    return list(md.disasm(chunk, func_va))
