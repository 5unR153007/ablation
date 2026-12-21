"""
binary_context.py: Pre-computed binary context cache for LLM-assisted RE.

Eliminates per-session ELF parsing overhead. Build once (~2-5s), serialize to
~/.ablation/cache/, reload in <100ms on subsequent sessions.

Captures:
  plt         : {va: symbol_name} for all PLT stubs
  exports     : {symbol_name: va} for all globally exported functions
  strings     : {va: content} for .rodata printable sequences >= 4 chars
  func_starts : sorted list of function entry VAs (eh_frame + callee augmentation)
  call_edges  : [(from_va, to_va, label)] flat call graph

Usage:
    ctx = BinaryContext.load_or_build('/path/to/binary')

    ctx.plt[0x3000]                    # -> 'target_func'
    ctx.exports['init_handler'] # -> 0x4000
    ctx.callers_of('target_func')  # -> [(from_va, from_fn_name_or_hex), ...]
    ctx.callees_of(0x4000)             # -> [(to_va, label), ...]
    ctx.strings_near(0x4137f, radius=64)# -> [(va, content), ...]

    print(ctx.summary())                # compact session-start context block

Cache location: ~/.ablation/cache/<sha256[:16]>_<basename>.json
Invalidation: SHA256 mismatch triggers rebuild.
"""

from __future__ import annotations

import bisect
import contextlib
import ctypes
import hashlib
import json
import os
import re
import struct
import warnings
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple

from ablation.analyzers.name_registry import get_registry

try:
    import lief
    _LIEF_OK = True
except ImportError:
    _LIEF_OK = False

try:
    import numpy as np
    _NUMPY_OK = True
except ImportError:
    _NUMPY_OK = False

_CACHE_DIR = Path.home() / ".ablation" / "cache"
_MIN_STR_LEN = 4


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _va_to_i64(va: int) -> "np.int64":
    """Reinterpret an unsigned VA as a signed int64 without OverflowError.

    np.int64() raises OverflowError for kernel-space addresses (VA > 2^63-1).
    ctypes.c_int64 bit-casts the value the same way C's (int64_t) does.
    """
    return np.int64(ctypes.c_int64(va).value)


def _va_arr_to_i64(vas) -> "np.ndarray":
    """Create an int64 ndarray from a VA sequence without OverflowError.

    np.array([...], dtype=np.int64) also raises OverflowError on kernel-space
    addresses. Route through uint64 first, then view-cast the bits to int64.
    """
    return np.array(list(vas), dtype=np.uint64).view(np.int64)


def _cache_path(binary_sha256: str, binary_name: str) -> Path:
    _CACHE_DIR.mkdir(parents=True, exist_ok=True)
    slug = f"{binary_sha256[:16]}_{Path(binary_name).name}"
    return _CACHE_DIR / f"{slug}.json"


def _extract_strings_into(data: bytes, base_va: int, out: dict,
                          min_len: int = _MIN_STR_LEN) -> None:
    """Extract printable ASCII strings from data, writing {va: content} into out.

    Uses a numpy run-detection pass (O(N) with low constant) when available;
    falls back to a byte-by-byte Python loop otherwise.
    """
    if not data:
        return
    if _NUMPY_OK:
        buf     = np.frombuffer(data, dtype=np.uint8)
        printable = (buf >= 0x20) & (buf < 0x7F)
        padded  = np.empty(len(buf) + 2, dtype=bool)
        padded[0] = padded[-1] = False
        padded[1:-1] = printable
        starts = np.where(~padded[:-1] &  padded[1:])[0]
        ends   = np.where( padded[:-1] & ~padded[1:])[0]
        mask   = (ends - starts) >= min_len
        for s, e in zip(starts[mask].tolist(), ends[mask].tolist()):
            out[base_va + s] = data[s:e].decode("ascii", errors="replace")
    else:
        i    = 0
        dlen = len(data)
        while i < dlen:
            start = i
            while i < dlen and 0x20 <= data[i] < 0x7F:
                i += 1
            if i - start >= min_len:
                out[base_va + start] = data[start:i].decode("ascii", errors="replace")
            else:
                i = start + 1


_EMBEDDED_NUL_STR_RE = re.compile(rb"([\x20-\x7e]{6,})\x00")
_PLAUSIBLE_TEXT_WORD_RE = re.compile(r"[A-Za-z]{3,}")
_NOISE_PUNCT_CHARS = frozenset("~`^|{}")
_SHORT_NOISE_CHARS = frozenset(";<>=\\[]")
_KNOWN_FIRMWARE_TAGS = frozenset(
    {"$PnP", "PCIR", "MDGROM", "BOOTP", "TFTP", "DHCP", "IPLCB", "NVRAM", "BIOS", "CHRP"}
)


def _is_plausible_text_string(text: str, *, min_len: int = 6) -> bool:
    """Filter high-signal ASCII text/symbol strings from opcode-coincidence noise."""
    s = str(text or "").strip()
    if not s:
        return False
    if s in _KNOWN_FIRMWARE_TAGS:
        return True
    if len(s) < min_len:
        return False
    if any(ord(ch) < 0x20 or ord(ch) >= 0x7F for ch in s):
        return False
    if any(ch in _NOISE_PUNCT_CHARS for ch in s):
        return False
    if len(s) < 12 and any(ch in _SHORT_NOISE_CHARS for ch in s):
        return False
    good = sum(1 for ch in s if ch.isalnum() or ch in " _-./:(),$#@+%!'\"[]")
    if good / len(s) < 0.85:
        return False
    if _PLAUSIBLE_TEXT_WORD_RE.search(s) is None:
        return False
    if len(s) < 12 and not any(sep in s for sep in (" ", "_", ".", "/", "-")):
        flips = 0
        prev_upper = None
        for ch in s:
            if ch.isalpha():
                cur_upper = ch.isupper()
                if prev_upper is not None and cur_upper != prev_upper:
                    flips += 1
                prev_upper = cur_upper
        if flips >= 3:
            return False
    return True


def _extract_embedded_text_strings_into(
    data: bytes,
    base_va: int,
    out: dict,
    min_len: int = 6,
) -> None:
    """Extract high-confidence NUL-terminated ASCII strings embedded inside .text sections.

    AIX/PowerPC XCOFF compilers (XLC) place read-only string pools and PowerPC
    traceback function names inside .text. Requiring NUL termination and text-quality
    filtering recovers genuine firmware/application strings without 4-byte opcode noise.
    """
    if not data:
        return
    for match in _EMBEDDED_NUL_STR_RE.finditer(data):
        raw = match.group(1)
        if len(raw) < min_len:
            continue
        text = raw.decode("ascii", errors="ignore")
        if _is_plausible_text_string(text, min_len=min_len):
            out.setdefault(base_va + match.start(), text)


def _detect_arch(binary, raw_data: Optional[bytes] = None) -> str:
    # Check raw ELF header e_machine first for ISAs LIEF warns on (e.g. EM_MICROBLAZE=189)
    if raw_data is not None and len(raw_data) >= 20 and raw_data[:4] == b'\x7fELF':
        bo = '>' if raw_data[5] == 2 else '<'
        e_mach = struct.unpack_from(bo + 'H', raw_data, 18)[0]
        if e_mach in (189, 0xBAAB):
            return 'microblaze'
    try:
        with _quiet_lief_scope():
            m = str(binary.header.machine_type)
        if 'X86_64' in m or 'AMD64' in m:
            return 'x86_64'
        if 'AARCH64' in m or 'ARM64' in m:
            return 'arm64'
        if 'RISCV' in m or 'RISC_V' in m:
            cls = str(binary.header.identity_class)
            return 'riscv64' if '64' in cls else 'riscv32'
        if 'ARM' in m:
            return 'arm32'
        if 'MIPS' in m:
            cls = str(binary.header.identity_class)
            return 'mips64' if '64' in cls else 'mips32'
        if 'LOONGARCH' in m or 'LARCH' in m:
            return 'loongarch64'
        if 'PPC' in m or 'POWERPC' in m:
            cls = str(binary.header.identity_class)
            return 'ppc64' if '64' in cls else 'ppc32'
        if 'SPARC' in m:
            cls = str(binary.header.identity_class)
            return 'sparc64' if '64' in cls else 'sparc'
        if 'PARISC' in m or 'HPPA' in m:
            cls = str(binary.header.identity_class)
            return 'parisc64' if '64' in cls else 'parisc'
        if 'S390' in m or 'SYSZ' in m:
            cls = str(binary.header.identity_class)
            return 's390x' if '64' in cls else 's390'
        # EM_386 (i386/x86 32-bit): lief reports '386' or 'I386'
        if '386' in m or 'I386' in m:
            return 'x86_32'
        # EM_IA_64 (Intel Itanium / IPF): lief reports 'IA_64'
        if 'IA_64' in m or 'IA64' in m:
            return 'ia64'
        if 'MICROBLAZE' in m or '189' in m:
            return 'microblaze'
    except Exception:
        return 'unknown'
    return 'unknown'


@contextlib.contextmanager
def _quiet_lief_scope():
    """Silence noisy LIEF C++ logs and Python enum warnings (e.g. PT_SEQUENT, Tandem SHT_LOPROC, EM_MICROBLAZE)."""
    with warnings.catch_warnings():
        warnings.filterwarnings(
            "ignore",
            message=r".*is not a valid (?:TYPE|SHT|SECTION_TYPES|TYPES|ARCH).*",
            category=RuntimeWarning,
        )
        if _LIEF_OK and hasattr(lief, "logging") and hasattr(lief.logging, "level_scope"):
            _off_lvl = getattr(lief.logging.LEVEL, "OFF", lief.logging.LEVEL.CRITICAL)
            with lief.logging.level_scope(_off_lvl):
                yield
        else:
            yield


def _detect_arch_pe(binary) -> str:
    """Detect arch from PE MACHINE_TYPES header field with numeric fallback."""
    try:
        m = binary.header.machine
        _NUMERIC_MAP = {
            0x014C: 'x86_32',
            0x0162: 'mips32',
            0x0166: 'mips32',
            0x0168: 'mips32',
            0x0266: 'mips32',
            0x0366: 'mips32',
            0x0466: 'mips32',
            0x0184: 'alpha',
            0x0284: 'alpha',
            0x01A2: 'sh3',
            0x01A3: 'sh3',
            0x01A4: 'sh3',
            0x01A6: 'sh4',
            0x01A8: 'sh4',
            0x8664: 'x86_64',
            0xAA64: 'arm64',
            0x01C4: 'arm32',
            0x01C0: 'arm32',
            0x01C2: 'arm32',
            0x6232: 'loongarch64',
            0x5064: 'riscv64',
        }
        try:
            _v = int(m.value) if hasattr(m, 'value') else int(m)
        except (TypeError, ValueError):
            _v = None
        if _v is not None and _v in _NUMERIC_MAP:
            return _NUMERIC_MAP[_v]
        machine_types = (
            getattr(lief.PE, "MACHINE_TYPES", None)
            or getattr(getattr(lief.PE, "Header", None), "MACHINE_TYPES", None)
        )
        if machine_types is not None:
            for attr, arch_name in (
                ("AMD64", "x86_64"),
                ("I386", "x86_32"),
                ("ARM64", "arm64"),
                ("ARMNT", "arm32"),
            ):
                enum_val = getattr(machine_types, attr, None)
                if enum_val is not None and m == enum_val:
                    return arch_name
    except Exception:
        return 'unknown'
    return 'unknown'


def _ror32(val: int, shift: int) -> int:
    shift &= 31
    if shift == 0:
        return val & 0xFFFFFFFF
    return ((val >> shift) | ((val << (32 - shift)) & 0xFFFFFFFF)) & 0xFFFFFFFF


def extract_arm32_plt(binary) -> Dict[int, str]:
    """Extract ARM32 ELF PLT {stub_va: symbol_name} via instruction-level GOT resolution.

    S125 (S124-GAP-1): Supports BOTH:
      1. ARM32 OABI 16-byte stubs (16-byte PLT[0] + 16-byte stubs):
           ldr ip, [pc, #4]   (0xE59FC004)
           add ip, pc, ip     (0xE08FC00C)
           ldr pc, [ip]       (0xE59CF000)
           .word disp         -> got_va = stub_va + 12 + disp
      2. ARM32 EABI 12-byte stubs (20-byte PLT[0] + 12-byte stubs):
           add ip, pc, #hi    ((w0 & 0xFFFFF000) == 0xE28FC000)
           add ip, ip, #mid   ((w1 & 0xFFFFF000) == 0xE28CC000)
           ldr pc, [ip, #lo]! ((w2 & 0xFFFFF000) in (0xE5BCF000, 0xE59CF000))
           -> got_va = stub_va + 8 + ror32(imm0) + ror32(imm1) + imm2
      3. Stride fallback (plt_va + 20 + i*12) and JUMP_SLOT GOT fallback if
         stub bytes do not match either canonical ARM32 pattern.
    """
    plt: Dict[int, str] = {}
    got_to_sym: Dict[int, str] = {}
    sym_names: List[str] = []

    # 1. Collect GOT VA -> symbol name + ordered .rel.plt symbol names
    try:
        rel_plt = binary.get_section(".rel.plt")
        if rel_plt:
            rel_data = bytes(rel_plt.content)
            for off in range(0, len(rel_data) - 7, 8):
                r_offset, r_info = struct.unpack_from("<II", rel_data, off)
                sym_idx = r_info >> 8
                nm = ""
                try:
                    sym = binary.dynamic_symbols[sym_idx]
                    nm = sym.name if sym.name else ""
                except Exception:
                    pass
                sym_names.append(nm)
                if nm and r_offset:
                    got_to_sym[r_offset] = nm
    except Exception:
        pass

    if not got_to_sym:
        try:
            for rel in binary.pltgot_relocations:
                if rel.has_symbol and rel.symbol.name and rel.address:
                    got_to_sym[int(rel.address)] = rel.symbol.name
        except Exception:
            pass
    if not got_to_sym:
        try:
            for rel in binary.relocations:
                if not rel.has_symbol:
                    continue
                if "JUMP_SLOT" in str(getattr(rel, "type", "")) and rel.symbol.name and rel.address:
                    got_to_sym[int(rel.address)] = rel.symbol.name
        except Exception:
            pass

    # 2. Decode .plt stubs directly to match each stub VA to its exact GOT slot
    plt_sec = None
    try:
        plt_sec = binary.get_section(".plt")
    except Exception:
        plt_sec = None

    if plt_sec is not None and got_to_sym:
        plt_va = int(plt_sec.virtual_address)
        plt_data = bytes(plt_sec.content)
        n = len(plt_data)

        # Pass A: ARM32 OABI 16-byte stubs (`ldr ip,[pc,#4]; add ip,pc,ip; ldr pc,[ip]; .word disp`)
        off = 0
        while off <= n - 16:
            w0, w1, w2, disp = struct.unpack_from("<IIII", plt_data, off)
            if w0 == 0xE59FC004 and w1 == 0xE08FC00C and w2 == 0xE59CF000:
                stub_va = plt_va + off
                got_va = (stub_va + 12 + disp) & 0xFFFFFFFF
                nm = got_to_sym.get(got_va)
                if nm:
                    plt[stub_va] = nm
                off += 16
                continue
            off += 4

        # Pass B: ARM32 EABI 12-byte stubs (`add ip,pc,#hi; add ip,ip,#mid; ldr pc,[ip,#lo]!`)
        if not plt:
            off = 0
            while off <= n - 12:
                w0, w1, w2 = struct.unpack_from("<III", plt_data, off)
                if (
                    (w0 & 0xFFFFF000) == 0xE28FC000
                    and (w1 & 0xFFFFF000) == 0xE28CC000
                    and (w2 & 0xFFFFF000) in (0xE5BCF000, 0xE59CF000)
                ):
                    imm0 = _ror32(w0 & 0xFF, ((w0 >> 8) & 0xF) * 2)
                    imm1 = _ror32(w1 & 0xFF, ((w1 >> 8) & 0xF) * 2)
                    imm2 = w2 & 0xFFF
                    stub_va = plt_va + off
                    got_va = (stub_va + 8 + imm0 + imm1 + imm2) & 0xFFFFFFFF
                    nm = got_to_sym.get(got_va)
                    if nm:
                        plt[stub_va] = nm
                    off += 12
                    continue
                off += 4

        if plt:
            return plt

    # 3. Fallback: classic EABI 20 + i*12 stride if .plt bytes did not match above
    if sym_names and plt_sec is not None:
        plt_va = int(plt_sec.virtual_address)
        for i, name in enumerate(sym_names):
            if name:
                plt[plt_va + 20 + i * 12] = name
        if plt:
            return plt

    # 4. Last fallback: GOT slot VAs directly
    if got_to_sym:
        plt.update(got_to_sym)
    return plt


def _alias_pe_iat_thunks(arch: str, base: int, binary, plt: Dict[int, str]) -> None:
    """Alias PE .text IAT jump thunks into `plt` for ARM32, SH-3/SH-4, x86, x86_64, and MIPS32."""
    if not plt:
        return
    try:
        code_secs = [s for s in binary.sections if s.characteristics & 0x20000000]
    except Exception:
        return

    for sec in code_secs:
        sec_data = bytes(sec.content)
        sec_va = base + int(sec.virtual_address)
        n = len(sec_data)

        if arch == 'arm32':
            for off in range(0, n - 11, 4):
                w0, w1, w2 = struct.unpack_from("<III", sec_data, off)
                if w0 == 0xE59FC000 and w1 == 0xE59CF000 and w2 in plt:
                    plt[sec_va + off] = plt[w2]
                elif w0 == 0xE59FF000 and w1 in plt:
                    plt[sec_va + off] = plt[w1]

        elif arch in ('sh3', 'sh4'):
            # WinCE SH3/SH4 IAT thunk:
            #   mov.l @(disp, pc), r0   (0xD0XX)
            #   mov.l @r0, r0           (0x6002)
            #   jmp   @r0               (0x402B)
            #   nop                     (0x0009)
            for off in range(0, n - 5, 2):
                w0, w1, w2 = struct.unpack_from("<HHH", sec_data, off)
                if (w0 & 0xFF00) == 0xD000 and w1 == 0x6002 and w2 == 0x402B:
                    stub_va = sec_va + off
                    lit_va = ((stub_va + 4) & ~3) + ((w0 & 0xFF) << 2)
                    lit_off = lit_va - sec_va
                    if 0 <= lit_off <= n - 4:
                        iat_va = struct.unpack_from("<I", sec_data, lit_off)[0]
                        if iat_va in plt:
                            plt[stub_va] = plt[iat_va]

        elif arch == 'x86_32':
            # Win32/WinCE x86 IAT thunk: FF 25 <abs32>  (jmp dword ptr [iat_va])
            pos = 0
            while pos <= n - 6:
                idx = sec_data.find(b"\xff\x25", pos)
                if idx < 0 or idx > n - 6:
                    break
                iat_va = struct.unpack_from("<I", sec_data, idx + 2)[0]
                if iat_va in plt:
                    plt[sec_va + idx] = plt[iat_va]
                pos = idx + 2

        elif arch == 'x86_64':
            # Win64 IAT thunk: FF 25 <rel32>  (jmp qword ptr [rip + rel32])
            pos = 0
            while pos <= n - 6:
                idx = sec_data.find(b"\xff\x25", pos)
                if idx < 0 or idx > n - 6:
                    break
                rel32 = struct.unpack_from("<i", sec_data, idx + 2)[0]
                stub_va = sec_va + idx
                iat_va = stub_va + 6 + rel32
                if iat_va in plt:
                    plt[stub_va] = plt[iat_va]
                pos = idx + 2

        elif arch == 'mips32':
            # WinCE MIPS32 IAT thunk: lui $t0, hi; lw $t0, lo($t0); jr $t0
            for off in range(0, n - 11, 4):
                w0, w1, w2 = struct.unpack_from("<III", sec_data, off)
                if (w0 >> 26) == 0x0F and (w1 >> 26) == 0x23 and (w2 & 0xFC1FFFFF) == 0x00000008:
                    rt0 = (w0 >> 16) & 0x1F
                    rs1 = (w1 >> 21) & 0x1F
                    rt1 = (w1 >> 16) & 0x1F
                    rs2 = (w2 >> 21) & 0x1F
                    if rt0 == rs1 and rt1 == rs2:
                        hi = (w0 & 0xFFFF) << 16
                        lo = w1 & 0xFFFF
                        if lo & 0x8000:
                            lo -= 0x10000
                        iat_va = (hi + lo) & 0xFFFFFFFF
                        if iat_va in plt:
                            plt[sec_va + off] = plt[iat_va]


class BinaryContext:
    """
    Pre-computed binary context. One object = complete working context for a
    stripped binary: symbols, strings, function starts, call graph.
    Supports ELF (x86_64, x86_32, arm64, arm32, loongarch64, mips32, mips64, ppc32, ppc64, riscv32, riscv64),
    Windows PE / .sys (x86_64, x86_32), HP-UX SOM (PA-RISC), and MC88100 COFF/ELF.
    """

    def __init__(self):
        self.path: str = ""
        self.sha256: str = ""
        self.base_va: int = 0
        self.arch: str = "x86_64"
        self.plt: Dict[int, str] = {}
        self.exports: Dict[str, int] = {}
        self.strings: Dict[int, str] = {}
        self.func_starts: List[int] = []
        self.thumb_funcs: Set[int] = set()
        self.call_edges: List[Tuple[int, int, str]] = []
        self._callers_idx: Dict[str, List[Tuple[int, str]]] = {}
        self._callees_idx: Dict[int, List[Tuple[int, str]]] = {}
        self._str_xref_idx: Dict[int, List[int]] = {}
        self._func_str_idx: Dict[int, List[int]] = {}
        self._stub_aliases: Dict[int, int] = {}
        self._va_to_export: Dict[int, str] = {}

    # ── public factory ────────────────────────────────────────────────────────

    @classmethod
    def load_or_build(cls, path: str, force_rebuild: bool = False) -> "BinaryContext":
        """
        Load from cache if valid, otherwise build from scratch and cache.

        Args:
            path         : path to ELF binary
            force_rebuild: ignore cache and rebuild
        """
        data = Path(path).read_bytes()

        # Detect unsupported container formats early so callers aren't silently
        # misled by an empty context. (XCOFF32/64 and Mach-O are natively supported.)
        _NON_ELF = {
            b'FOR1': 'Erlang BEAM bytecode',
            b'PK\x03\x04': 'ZIP/JAR/APK archive',
            b'\x09\x00\x6b\xea': 'AIX BFF (installp) package — extract members with ablation bff',
        }
        for magic, label in _NON_ELF.items():
            if data[:len(magic)] == magic:
                import warnings
                warnings.warn(
                    f"BinaryContext: {Path(path).name!r} appears to be {label}, "
                    f"not an ELF binary -- context will be empty. "
                    f"Use the appropriate format-specific analyzer instead.",
                    stacklevel=2,
                )
                break

        sha = _sha256(data)
        cache_file = _cache_path(sha, path)

        if not force_rebuild and cache_file.exists():
            try:
                ctx = cls._load_json(cache_file, path)
                if ctx.sha256 == sha:
                    return ctx
            except Exception:
                pass

        ctx = cls._build(data, path, sha)
        try:
            ctx._save_json(cache_file)
        except Exception:
            pass
        return ctx

    @classmethod
    def load_from_cache_file(cls, cache_file: str, orig_path: str = "") -> "BinaryContext":
        """
        Load directly from a cache JSON file without requiring the original binary.

        Use when the binary is unavailable (e.g., /tmp cleared) but the cache is intact.
        The SHA256 integrity check is skipped: caller guarantees the binary hasn't changed.
        """
        return cls._load_json(Path(cache_file), orig_path)

    @classmethod
    def build(cls, path: str) -> "BinaryContext":
        """Build without cache (always rebuilds)."""
        data = Path(path).read_bytes()
        sha = _sha256(data)
        return cls._build(data, path, sha)

    # ── query API ─────────────────────────────────────────────────────────────

    def callers_of(self, symbol_or_va) -> List[Tuple[int, str]]:
        """
        Return [(caller_va, caller_name_or_hex), ...] for all callers of a
        symbol name (string) or VA (int).

        If symbol: looks up by PLT name.
        If int: looks up by target VA directly.
        Caller names use the overlay when available.
        """
        if isinstance(symbol_or_va, str):
            raw = self._callers_idx.get(symbol_or_va, [])
        else:
            va = symbol_or_va
            sym = self.plt.get(va) or self._va_name(va)
            raw = self._callers_idx.get(sym, [])
        return [(cva, self.name(cva)) for cva, _ in raw]

    def reachable_from(self, source_vas, depth: int = 3) -> Set[int]:
        """Return the set of function VAs reachable from *source_vas* within *depth* call steps.

        Uses BFS over ``callees_of``, so depth is exact (not a hop-count bound that
        DFS can exceed via backtracking).  PLT stubs are included in traversal so
        cross-library hops count toward the depth limit.

        Example::

            net_srcs = {va for va, _ in ctx.callers_of('recv')}
            reachable = ctx.reachable_from(net_srcs, depth=3)
            dangerous = ap_func_vas & reachable
        """
        frontier: Set[int] = set(source_vas)
        visited:  Set[int] = set(frontier)
        for _ in range(depth):
            next_frontier: Set[int] = set()
            for va in frontier:
                for callee_va, _ in self.callees_of(va):
                    if callee_va not in visited:
                        visited.add(callee_va)
                        next_frontier.add(callee_va)
            frontier = next_frontier
            if not frontier:
                break
        return visited

    def callees_of(self, func_va: int) -> List[Tuple[int, str]]:
        """Return [(target_va, label), ...] for all calls from func_va.

        Labels use overlay names when available (hex fallback replaced by
        discovered name if one has been registered), while preserving
        format-resolved call edge labels (such as Tru64 Alpha ECOFF .got
        symbols) when self.name(target_va) falls back to a raw hex address.
        Follows 1-hop format stub aliases (such as 24-byte HP-UX SOM export
        stubs targeting an $UNWIND$ body VA) transparently.
        """
        raw = self._callees_idx.get(func_va, [])
        stub_aliases = getattr(self, "_stub_aliases", None)
        if stub_aliases and func_va in stub_aliases:
            body_va = stub_aliases[func_va]
            if body_va != func_va and (
                not raw or (len(raw) == 1 and raw[0][0] == body_va)
            ):
                body_raw = self._callees_idx.get(body_va, [])
                if body_raw:
                    raw = body_raw
        out: List[Tuple[int, str]] = []
        for tva, edge_lbl in raw:
            resolved = self.name(tva)
            if (
                resolved.startswith("0x")
                and edge_lbl
                and not edge_lbl.startswith("0x")
                and not edge_lbl.startswith("sub_")
            ):
                resolved = edge_lbl
            out.append((tva, resolved))
        return out

    def strings_near(self, va: int, radius: int = 128) -> List[Tuple[int, str]]:
        """Return (string_va, content) pairs within radius bytes of va."""
        lo, hi = va - radius, va + radius
        return [(sva, s) for sva, s in self.strings.items() if lo <= sva <= hi]

    def string_xrefs(self, string_va: int) -> List[int]:
        """Return code VAs (instruction-level) that RIP-relatively reference string_va.

        Uses the numpy displacement scan built during _build(). Empty if the index was
        not populated (old cache format): call build_xref_index(path) to populate.
        """
        return list(self._str_xref_idx.get(string_va, []))

    def funcs_referencing_string(self, string_va: int) -> List[int]:
        """Return function start VAs that contain a RIP-relative reference to string_va."""
        code_vas = self._str_xref_idx.get(string_va, [])
        funcs: Set[int] = set()
        for cva in code_vas:
            fva = self.func_containing(cva)
            if fva is not None:
                funcs.add(fva)
        return sorted(funcs)

    def strings_in_func(self, func_va: int) -> List[Tuple[int, str]]:
        """Return (string_va, content) for all strings RIP-relatively referenced by func_va."""
        svas = self._func_str_idx.get(func_va, [])
        return [(sva, self.strings[sva]) for sva in svas if sva in self.strings]

    def build_xref_index(self, binary_path: str) -> int:
        """Populate RIP-relative xref index from binary on disk.

        Call this after loading from an older cache that predates xref indexing.
        Returns number of (string_va, code_va) pairs indexed.
        """
        if self._str_xref_idx:
            return sum(len(v) for v in self._str_xref_idx.values())
        if not _LIEF_OK or not _NUMPY_OK:
            return 0
        data = Path(binary_path).read_bytes()
        try:
            with _quiet_lief_scope():
                binary = lief.parse(data)
        except Exception:
            return 0
        if binary is None:
            return 0
        self._build_string_xref_index(data, binary)
        return sum(len(v) for v in self._str_xref_idx.values())

    def func_containing(self, va: int) -> Optional[int]:
        """
        Return the function start VA that most likely contains va.
        Uses largest start <= va heuristic.
        """
        starts = self.func_starts
        lo, hi = 0, len(starts) - 1
        result = None
        while lo <= hi:
            mid = (lo + hi) // 2
            if starts[mid] <= va:
                result = starts[mid]
                lo = mid + 1
            else:
                hi = mid - 1
        return result

    def export_va(self, name: str) -> Optional[int]:
        """Return VA for an exported function by name, or None."""
        return self.exports.get(name)

    def plt_name(self, va: int) -> Optional[str]:
        return self.plt.get(va)

    # ── discovered-name overlay ───────────────────────────────────────────────

    def name(self, va) -> str:
        """Best available name for va: overlay > export > PLT > hex.

        This is the single call for "what is this function?": use it everywhere
        a hex address would otherwise appear.

        *va* may be a ``(va, name)`` tuple as returned by :meth:`callers_of` and
        :meth:`callees_of`; in that case the integer element is extracted
        automatically so callers do not need to unpack.
        """
        if isinstance(va, tuple):
            va = va[0]
        reg = get_registry()
        discovered = reg.get_name(self.sha256, va)
        if discovered:
            return discovered
        if self._va_to_export:
            sym = self._va_to_export.get(va)
            if sym:
                return sym
        elif self.exports:
            self._va_to_export = {eva: s for s, eva in self.exports.items()}
            sym = self._va_to_export.get(va)
            if sym:
                return sym
        plt_sym = self.plt.get(va)
        if plt_sym:
            return plt_sym
        return f"0x{va:x}"

    def save_cache(self) -> None:
        """Persist the current in-memory state (including func_starts) to the cache file.

        Call this after any in-memory update to func_starts or call_edges that
        should survive across sessions — for example, after patch_context() adds
        pclntab-recovered function starts to the binary context.
        """
        if not self.sha256 or not self.path:
            return
        cache_file = _cache_path(self.sha256, self.path)
        self._save_json(cache_file)

    def rebuild_call_graph(self) -> int:
        """Rebuild the call graph using the current func_starts and persist the result.

        Call after patch_context() has expanded func_starts with pclntab boundaries.
        The cached call graph was built from a smaller func_starts set; BL edges to
        pclntab-recovered functions are absent until this method runs.

        Returns the new call_edges count.
        """
        if not _LIEF_OK or not self.path:
            return len(self.call_edges)
        data = open(self.path, "rb").read()
        try:
            with _quiet_lief_scope():
                binary = lief.parse(data)
        except Exception:
            return len(self.call_edges)
        if not isinstance(binary, (lief.ELF.Binary, lief.PE.Binary)):
            return len(self.call_edges)
        self._build_call_graph(data, binary)
        self._build_indices()
        self.save_cache()
        return len(self.call_edges)

    def set_name(self, va: int, name: str, source: str = "manual") -> None:
        """Register a discovered name for va. Persists across sessions immediately."""
        get_registry().set_name(self.sha256, va, name, source=source)

    def set_names_bulk(self, names: Dict[int, Tuple[str, str]]) -> int:
        """Register many (va → name, source) pairs in one disk write.

        names: {va: (name, source)}
        Returns the number of new VAs added (existing VAs are updated silently).
        Use this instead of repeated set_name() when registering more than ~10 names
        at once — set_name() saves to disk on every call, making bulk use O(N²).
        """
        return get_registry().set_names_bulk(self.sha256, names)

    def delete_name(self, va: int) -> bool:
        """Remove a previously set name. Returns True if it existed."""
        return get_registry().delete_name(self.sha256, va)

    def names_map(self) -> Dict[int, str]:
        """Return {va: name} for all overlay-registered names for this binary."""
        return get_registry().names_map(self.sha256)

    def names_count(self) -> int:
        """Number of discovered names registered for this binary."""
        return get_registry().count(self.sha256)

    def names_table(self, limit: int = 0) -> str:
        """Formatted table of all discovered names sorted by VA.

        limit=0 means all. Pass limit=N to cap at N rows.
        """
        entries = get_registry().all_names(self.sha256)
        if limit:
            entries = entries[:limit]
        if not entries:
            return "(no discovered names registered for this binary)"
        lines = [f"  {'VA':<14}  {'Source':<10}  Name"]
        lines.append("  " + "-" * 60)
        for va, nm, src in entries:
            lines.append(f"  0x{va:<12x}  {src:<10}  {nm}")
        return "\n".join(lines)

    # ── summary ───────────────────────────────────────────────────────────────

    def summary(self, top_n: int = 20) -> str:
        """
        Compact session-start context block.

        Shows: binary metadata, export count, PLT count, selected exports,
        and import relationships (who is called from this binary).
        """
        lines = [
            f"BinaryContext: {Path(self.path).name}",
            f"  sha256     : {self.sha256[:16]}...",
            f"  arch       : {self.arch}",
            f"  base_va    : 0x{self.base_va:x}",
            f"  func_starts: {len(self.func_starts)}",
            f"  exports    : {len(self.exports)}",
            f"  plt entries: {len(self.plt)}",
            f"  strings    : {len(self.strings)}",
            f"  call_edges : {len(self.call_edges)}",
            f"  str_xrefs  : {sum(len(v) for v in self._str_xref_idx.values())} pairs indexed",
            f"  named funcs: {self.names_count()} (overlay)",
            "",
        ]

        if self.exports:
            lines.append(f"  exports (first {min(top_n, len(self.exports))}):")
            for name, va in sorted(self.exports.items())[:top_n]:
                lines.append(f"    0x{va:x}  {name}")
            lines.append("")

        if self.plt:
            lines.append(f"  imports via PLT (first {min(top_n, len(self.plt))}):")
            for va, name in sorted(self.plt.items())[:top_n]:
                lines.append(f"    0x{va:x}  {name}")

        return "\n".join(lines)

    # ── analysis helpers ─────────────────────────────────────────────────────

    def plt_sparsity_warning(self, threshold: int = 6) -> str | None:
        """Return a warning string when PLT import count is below threshold.

        Canonical packer footprint: only VirtualAlloc / LoadLibrary /
        GetProcAddress (3-5 imports). Pairs with EntropyAnalyzer to gate
        pre-analysis packing detection. Returns None when not sparse.
        """
        n = len(self.plt)
        if n == 0:
            return None
        if n >= threshold:
            return None
        names = ', '.join(sorted(self.plt.values())[:threshold])
        return (f"[PLT_SPARSE] {n} import(s) below threshold {threshold} "
                f"— possible packer stub: {names}")

    def pushad_at_entry(self) -> bool:
        """Return True when PUSHAD/PUSHA appears within the first 32 bytes of the entry point.

        On x86 firmware, PUSHAD at entry is a strong packer signature: the
        packer saves all registers, unpacks to a new memory region, then POPAD
        and JMP to the original entry point. Requires lief for EP location.
        """
        if self.arch not in ('x86', 'i386', 'i686'):
            return False
        try:
            import lief
            import capstone
            data = open(self.path, 'rb').read()
            with _quiet_lief_scope():
                elf = lief.parse(self.path)
            if elf is None:
                return False
            ep = elf.header.entrypoint
            if ep == 0:
                return False
            off = ep - self.base_va
            if off < 0 or off + 32 > len(data):
                return False
            md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
            for insn in md.disasm(data[off:off + 32], ep):
                if insn.mnemonic in ('pushad', 'pusha'):
                    return True
                # Stop at the first non-push instruction (packer must start with PUSHAD)
                if not insn.mnemonic.startswith('push'):
                    break
            return False
        except Exception:
            return False

    def ads_reference_vas(self) -> list[int]:
        """Return VAs of CreateFileA/NtCreateFile call sites whose filename includes ':'.

        Alternate Data Streams (ADS) are referenced by paths like 'file.txt:hidden'.
        NtCreateFile with such a path hides data from most directory listings.
        Only meaningful for PE binaries; returns [] for ELF.
        """
        ads_funcs = frozenset({'CreateFileA', 'CreateFileW', 'NtCreateFile',
                                'ZwCreateFile', 'CreateFile'})
        ads_call_vas: list[int] = []
        for va, name in self.plt.items():
            if name.split('@')[0].lstrip('_') not in ads_funcs:
                continue
            for xref_va in self.callers_of(va):
                # Check for a nearby string containing ':' in the strings table
                nearby = self.strings_near(xref_va, window=64)
                if any(':' in s for s in nearby):
                    ads_call_vas.append(xref_va)
        return ads_call_vas

    def cpuid_locations(self) -> list[int]:
        """Return VAs of CPUID instructions followed by a conditional branch.

        Used for VM-detection heuristic: CPUID + conditional branch is a
        classic anti-VM check pattern (e.g. checking hypervisor bit in ECX).
        Only meaningful on x86/x86_64 binaries.
        """
        if self.arch not in ('x86_64', 'x86', 'i386', 'i686'):
            return []
        try:
            import capstone
            data = open(self.path, 'rb').read()
            base = self.base_va
            md = capstone.Cs(capstone.CS_ARCH_X86,
                             capstone.CS_MODE_64 if self.arch == 'x86_64' else capstone.CS_MODE_32)
            md.detail = False
            results: list[int] = []
            insns = list(md.disasm(data, base))
            for i, insn in enumerate(insns):
                if insn.mnemonic != 'cpuid':
                    continue
                # Check if the next 5 instructions contain a conditional branch
                window = insns[i + 1:i + 6]
                for nxt in window:
                    if nxt.mnemonic.startswith('j') and nxt.mnemonic != 'jmp':
                        results.append(insn.address)
                        break
            return results
        except Exception:
            return []

    # ── build internals ───────────────────────────────────────────────────────

    @classmethod
    def _build(cls, data: bytes, path: str, sha: str) -> "BinaryContext":
        ctx = cls()
        ctx.path = path
        ctx.sha256 = sha

        if len(data) >= 128 and data[:2] in (b'\x02\x0b', b'\x02\x10', b'\x02\x11', b'\x02\x14') and data[2:4] in (b'\x01\x04', b'\x01\x07', b'\x01\x08', b'\x01\x0b', b'\x01\x0d', b'\x01\x0e'):
            return cls._build_som(data, path, sha)
        if len(data) >= 24 and data[:2] == b'\x83\x01':
            return cls._build_alpha_ecoff(data, path, sha)
        if len(data) >= 0x40 and data[:2] == b'MZ':
            from ablation.alpha.pe import is_alpha_pe

            if is_alpha_pe(data):
                return cls._build_alpha_pe(data, path, sha)
            e_lfanew = struct.unpack_from('<I', data, 0x3C)[0]
            if 0x40 <= e_lfanew <= len(data) - 64 and data[e_lfanew:e_lfanew + 2] == b'NE':
                return cls._build_os2_ne(data, path, sha)
            if 0x40 <= e_lfanew <= len(data) - 0xC4 and data[e_lfanew:e_lfanew + 2] in (b'LX', b'LE'):
                return cls._build_os2_lx(data, path, sha)
            from ablation.rom.dos_mz import is_dos_mz_exe

            if is_dos_mz_exe(data):
                return cls._build_dos_mz(data, path, sha)
        if len(data) >= 32:
            from ablation.sunos import is_sunos_sparc_aout

            if is_sunos_sparc_aout(data):
                return cls._build_sunos_aout(data, path, sha)
            from ablation.analyzers.rtos_objects import is_bsd_m68k_aout

            if is_bsd_m68k_aout(data):
                return cls._build_bsd_m68k_aout(data, path, sha)
        if len(data) >= 32 and data[0] == 0xF0:
            from ablation.analyzers.rtos_objects import is_omf_lib

            if is_omf_lib(data):
                return cls._build_omf_lib(data, path, sha)
        if len(data) >= 60 and data[:4] != b'\x7fELF' and data[:2] != b'MZ':
            from ablation.analyzers.rtos_objects import is_coff_obj

            if is_coff_obj(data):
                return cls._build_coff_obj(data, path, sha)
        if len(data) >= 0x78 and data[:8] == b'\xc9\xc5\xe6\xd7\xd3\xd4\xc8\x40':
            return cls._build_zos_s390(data, path, sha)
        if len(data) >= 0x400 and data[0x222:0x224] == b'\x02\x01':
            timi_ctx = cls._try_build_ibm_timi(data, path, sha)
            if timi_ctx is not None:
                return timi_ctx
        if len(data) >= 512 and (
            (data[:4] == b'\x03\x00\x00\x00' and data[0x34:0x38] in (b'\x01\x00\x00\x00', b'\x02\x00\x00\x00'))
            or (data[12:14] == b'02' and data[12:16].isdigit() and data[16] in (1, 2))
        ):
            from ablation.vms.image import is_openvms_image

            if is_openvms_image(data):
                return cls._build_openvms_image(data, path, sha)
        if len(data) >= 52 and data[:7] == b'\x7fELF\x01\x02\x01' and int.from_bytes(data[18:20], 'big') == 5:
            return cls._build_m88k_elf(data, path, sha)
        if len(data) >= 52 and data[:4] == b'\x7fELF':
            from ablation.analyzers.amdgpu_elf import is_amdgpu_elf

            if is_amdgpu_elf(data):
                return cls._build_amdgpu_elf(data, path, sha)
            from ablation.analyzers.insn_ia64 import is_ia64_elf

            if is_ia64_elf(data):
                return cls._build_ia64_elf(data, path, sha)
        if len(data) >= 52 and data[:6] == b'\x7fELF\x01\x02' and int.from_bytes(data[18:20], 'big') == 20 and int.from_bytes(data[48:50], 'big') == 0:
            from ablation.powerfw.chrp import is_chrp_boot_image

            if is_chrp_boot_image(data):
                return cls._build_chrp_ppc32_boot(data, path, sha)
        if len(data) >= 20:
            from ablation.dynix.coff import is_i386_coff
            if is_i386_coff(data):
                return cls._build_i386_coff(data, path, sha)
        if len(data) >= 128 and data[:4] != b'\x7fELF' and data[:2] != b'MZ':
            from ablation.flexos.cmd286 import is_flexos_286
            if is_flexos_286(data):
                return cls._build_flexos_286(data, path, sha)
            from ablation.rom.option_rom import is_option_rom
            from ablation.rom.x86_rom import is_x86_reset_vector_rom
            if is_option_rom(data) or is_x86_reset_vector_rom(data):
                return cls._build_x86_rom(data, path, sha)
            from ablation.rom.dos_sys import is_dos_sys
            if is_dos_sys(data):
                return cls._build_dos_sys(data, path, sha)

        if len(data) >= 20 and data[:2] in (b'\x01\xdf', b'\x01\xf7', b'\x01\xef'):
            return cls._build_xcoff(data, path, sha)
        if len(data) >= 78 and data[:4] != b'\x7fELF' and data[:2] != b'MZ':
            from ablation.parsers.palmos_prc import is_palmos_prc

            if is_palmos_prc(data):
                return cls._build_palmos_prc(data, path, sha)
        if len(data) >= 28:
            from ablation.analyzers.macho_loader import is_macho_or_fat

            if is_macho_or_fat(data):
                return cls._build_macho(data, path, sha)
        if len(data) >= 8 and data[:8] == b'!<arch>\n':
            ctx.arch = 'ar_archive'
            return ctx
        if not _LIEF_OK:
            return ctx

        try:
            with _quiet_lief_scope():
                binary = lief.parse(data)
        except Exception:
            return ctx
        if isinstance(binary, lief.PE.Binary):
            return cls._build_pe(data, path, sha, binary)
        if not isinstance(binary, lief.ELF.Binary):
            # Attempt XCOFF / m88k / Tandem Code 100 TNS detection before giving up
            if data[:2] in (b'\x01\xdf', b'\x01\xf7', b'\x01\xef'):
                return cls._build_xcoff(data, path, sha)
            if data[:2] == b'\x01\x6d':
                return cls._build_m88k(data, path, sha)
            if len(data) >= 0x2000:
                tns_ctx = cls._try_build_tandem_code100(data, path, sha)
                if tns_ctx is not None:
                    return tns_ctx
            # Detect raw bare-metal AArch64 / MicroBlaze LE boot blobs instead of defaulting to x86_64
            if len(data) >= 32:
                w0, w1 = struct.unpack_from('<II', data, 0)
                if (w0 & 0xFFFF0000) == 0xB0000000 and (w1 & 0xFC1F0000) == 0xB8080000:
                    ctx.arch = 'microblaze_raw'
                    return ctx
                if (w0 & 0xFC000000) == 0x14000000 or w0 == 0xAA0003F4 or (b'\x1f\x20\x03\xd5' in data[:0x4000] and (w0 & 0x1F) < 32):
                    # Verify via AArch64 instruction validity on first 16 bytes
                    if (w0 & 0xFC000000) == 0x14000000 or (w0 & 0xFFE0FFE0) == 0xAA0003E0:
                        ctx.arch = 'arm64_raw'
                        return ctx
            return ctx

        ctx.base_va = binary.imagebase
        ctx.arch = _detect_arch(binary, data)

        with _quiet_lief_scope():
            ctx._extract_plt(binary)
            ctx._extract_exports(binary)
            tandem_loaded = ctx._extract_tandem_code700(data, binary)
            ctx._extract_strings(binary)
            ctx._extract_func_starts(path, binary)
            if tandem_loaded:
                ctx._augment_tandem_code700_func_starts(data, binary)
            ctx._build_call_graph(data, binary)
            ctx._build_indices()
            ctx._build_string_xref_index(data, binary)

        return ctx

    def _extract_plt(self, binary) -> None:
        # ARM32: .rel.plt (8-byte entries, no addend), stubs at PLT+20+(n*12)
        if self.arch == 'arm32':
            self._extract_plt_arm32(binary)
            return

        # i386: .rel.plt (8-byte REL, no addend), stubs in .plt with FF 25 [abs32]
        if self.arch == 'x86_32':
            self._extract_plt_x86_32(binary)
            return

        # PPC32 BE: .rela.plt (12-byte RELA, big-endian), glink stubs in .text (4 bytes each)
        if self.arch == 'ppc32':
            self._extract_plt_ppc32be(binary)
            return

        # PPC64: dispatch on endianness.
        # ELFv2 LE (ELFDATA2LSB=1): stubs inside .text — std r2,24(r1); ld r12,N(r2); mtctr r12; bctr
        # ELFv1 BE (ELFDATA2MSB=2): glink stubs inside .text — same instruction words, BE byte order
        if self.arch == 'ppc64':
            try:
                ei_data = binary.header.identity[5]
                if ei_data == 1:  # ELFDATA2LSB — ppc64le ELFv2
                    self._extract_plt_ppc64le(binary)
                    return
                elif ei_data == 2:  # ELFDATA2MSB — ppc64 BE ELFv1
                    self._extract_plt_ppc64be(binary)
                    return
            except Exception:
                pass

        # SPARC / SPARC64: .rela.plt JMP_SLOT entries directly target PLT stub VAs
        if self.arch in ('sparc', 'sparc64'):
            self._extract_plt_sparc(binary)
            return

        # PA-RISC ELF32/64 (HP-UX): .rela.plt entries map PLT descriptors -> symbols
        if self.arch in ('parisc', 'parisc64'):
            self._extract_plt_parisc(binary)
            return

        # IBM z/Architecture Linux ELF (s390/s390x): .rela.plt + .plt LARL stubs
        if self.arch in ('s390', 's390x'):
            self._extract_plt_s390(binary)
            return

        # Build GOT -> symbol name from .rela.plt (x86_64 / arm64)
        got_to_sym: Dict[int, str] = {}
        try:
            rela_plt = binary.get_section(".rela.plt")
            if rela_plt:
                rela_data = bytes(rela_plt.content)
                for off in range(0, len(rela_data) - 23, 24):
                    r_offset, r_info = struct.unpack_from("<QQ", rela_data, off)
                    sym_idx = r_info >> 32
                    try:
                        sym = binary.dynamic_symbols[sym_idx]
                        if sym.name:
                            got_to_sym[r_offset] = sym.name
                    except Exception:
                        pass
        except Exception:
            pass

        if self.arch == 'arm64':
            self._extract_plt_arm64(binary, got_to_sym)
            return

        if not got_to_sym:
            # Fallback: LIEF imported_functions
            try:
                for sym in binary.imported_functions:
                    if hasattr(sym, 'value') and sym.value and sym.name:
                        # Strip ELF versioning suffix (system@GLIBC_2.0 → system).
                        # Downstream consumers use exact-match lookups; versioned names
                        # cause silent misses — or, if callers use `in` substring, false positives.
                        self.plt[sym.value] = sym.name.split('@')[0]
            except Exception:
                pass
            try:
                for rel in binary.relocations:
                    if not rel.has_symbol:
                        continue
                    rtype = str(getattr(rel, 'type', ''))
                    if 'JUMP_SLOT' in rtype and rel.symbol.name:
                        self.plt[rel.address] = rel.symbol.name.split('@')[0]
            except Exception:
                pass
            return

        import capstone
        cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
        _ENDBR64 = bytes([0xf3, 0x0f, 0x1e, 0xfa])

        for sec_name in (".plt.sec", ".plt", ".plt.got"):
            try:
                sec = binary.get_section(sec_name)
            except Exception:
                sec = None
            if not sec:
                continue
            sec_data = bytes(sec.content)
            sec_va = sec.virtual_address
            entry_size = 16

            for off in range(0, len(sec_data), entry_size):
                stub_va = sec_va + off
                chunk = sec_data[off:off + entry_size]
                if len(chunk) < 6:
                    break
                start = 4 if chunk[:4] == _ENDBR64 else 0
                # IBT .plt.sec stubs: endbr64 + bnd jmp *[rip+disp32] — skip the f2 BND prefix
                if start < len(chunk) and chunk[start] == 0xf2:
                    start += 1
                if len(chunk) < start + 6:
                    continue
                if chunk[start:start + 2] == b'\xff\x25':
                    disp = struct.unpack_from("<i", chunk, start + 2)[0]
                    got_va = stub_va + start + 6 + disp
                    if got_va in got_to_sym:
                        self.plt[stub_va] = got_to_sym[got_va]

    def _extract_plt_arm64(self, binary, got_to_sym: Dict[int, str]) -> None:
        """Resolve AArch64 ADRP-based PLT stubs to their dynamic symbols."""
        import capstone
        from capstone import arm64 as C_ARM64

        arm64_arch = (
            getattr(capstone, 'CS_ARCH_AARCH64', None)
            or getattr(capstone, 'CS_ARCH_ARM64', None)
        )
        if arm64_arch is None or not got_to_sym:
            return
        md = capstone.Cs(arm64_arch, capstone.CS_MODE_ARM)
        md.detail = True

        for section_name in ('.plt', '.plt.sec', '.plt.got'):
            try:
                plt_sec = binary.get_section(section_name)
            except Exception:
                plt_sec = None
            if not plt_sec:
                continue
            plt_data = bytes(plt_sec.content)
            plt_base = int(plt_sec.virtual_address)
            for offset in range(0, len(plt_data) - 15, 16):
                stub_va = plt_base + offset
                chunk = plt_data[offset:offset + 16]
                page = None
                page_reg = None
                got_off = None
                for insn in md.disasm(chunk, stub_va):
                    mnemonic = insn.mnemonic.lower()
                    operands = insn.operands
                    if (
                        mnemonic == 'adrp'
                        and len(operands) == 2
                        and operands[0].type == C_ARM64.ARM64_OP_REG
                        and operands[1].type == C_ARM64.ARM64_OP_IMM
                    ):
                        page = operands[1].imm
                        page_reg = operands[0].reg
                    elif (
                        mnemonic == 'add'
                        and len(operands) >= 3
                        and operands[0].type == C_ARM64.ARM64_OP_REG
                        and operands[1].type == C_ARM64.ARM64_OP_REG
                        and operands[2].type == C_ARM64.ARM64_OP_IMM
                        and operands[0].reg == page_reg
                        and operands[1].reg == page_reg
                    ):
                        got_off = operands[2].imm
                    elif (
                        mnemonic == 'ldr'
                        and len(operands) >= 2
                        and operands[1].type == C_ARM64.ARM64_OP_MEM
                        and operands[1].mem.base == page_reg
                        and got_off is None
                    ):
                        got_off = operands[1].mem.disp
                if page is None or got_off is None:
                    continue
                name = got_to_sym.get(page + got_off)
                if name:
                    self.plt[stub_va] = name.split('@')[0]

    def _extract_plt_x86_32(self, binary) -> None:
        """i386 ELF PLT extraction.

        ET_EXEC stubs (non-PIC):
          ff 25 XX XX XX XX  jmp dword ptr [abs_GOT_va]
          68 YY YY YY YY     push reloc_offset
          e9 ZZ ZZ ZZ ZZ     jmp PLT_resolver

        ET_DYN PIC stubs (EBX = GOT base at runtime):
          ff a3 XX XX XX XX  jmp dword ptr [ebx+disp32]
          68 YY YY YY YY     push reloc_offset
          e9 ZZ ZZ ZZ ZZ     jmp PLT_resolver
          got_va = got_base + disp32  (got_base = .got section VA)

        PLT[0] is the resolver stub — not a real call target.
        .rel.plt: 8-byte REL entries, r_offset=GOT_entry_va, r_info=(sym_idx<<8)|7
        """
        got_to_sym: Dict[int, str] = {}
        try:
            rel_plt = binary.get_section('.rel.plt')
            if rel_plt:
                rel_data = bytes(rel_plt.content)
                for off in range(0, len(rel_data) - 7, 8):
                    r_offset, r_info = struct.unpack_from('<II', rel_data, off)
                    sym_idx = r_info >> 8
                    try:
                        sym = binary.dynamic_symbols[sym_idx]
                        if sym.name:
                            got_to_sym[r_offset] = sym.name
                    except Exception:
                        pass
        except Exception:
            pass

        if not got_to_sym:
            return

        # For PIC SOs (ET_DYN), stubs use [ebx+disp32]. Resolve GOT base from .got section.
        got_base: int = 0
        for got_sec_name in ('.got', '.got.plt'):
            try:
                gs = binary.get_section(got_sec_name)
                if gs:
                    got_base = int(gs.virtual_address)
                    break
            except Exception:
                pass

        for sec_name in ('.plt', '.plt.got'):
            try:
                sec = binary.get_section(sec_name)
            except Exception:
                sec = None
            if not sec:
                continue
            sec_data = bytes(sec.content)
            sec_va = int(sec.virtual_address)
            for off in range(0, len(sec_data) - 5, 16):
                chunk = sec_data[off:off + 6]
                if len(chunk) < 6:
                    break
                if chunk[0:2] == b'\xff\x25':
                    # ET_EXEC: absolute GOT address
                    got_va = struct.unpack_from('<I', chunk, 2)[0]
                    if got_va in got_to_sym:
                        self.plt[sec_va + off] = got_to_sym[got_va]
                elif chunk[0:2] == b'\xff\xa3' and got_base:
                    # ET_DYN PIC: jmp [ebx+disp32], EBX=got_base at runtime
                    disp32 = struct.unpack_from('<I', chunk, 2)[0]
                    got_va = got_base + disp32
                    if got_va in got_to_sym:
                        self.plt[sec_va + off] = got_to_sym[got_va]

    def _extract_plt_ppc32be(self, binary) -> None:
        """PPC32 BE ELF PLT extraction.

        PPC32 uses .rela.plt (12-byte RELA entries, big-endian):
          r_offset:u32  — GOT slot VA that ld.so will patch
          r_info:u32    — (sym_idx << 8) | R_PPC_JMP_SLOT(21)
          r_addend:u32  — addend (unused)

        Callers use linker-inserted call stubs in .text with the pattern:
          lis  r11, HI        ; 0x3D60xxxx
          lwz  r11, LO(r11)   ; 0x816Bxxxx
          mtctr r11            ; 0x7D6903A6
          bctr                 ; 0x4E800420
        where HI:LO form the absolute GOT slot address.  Each 4-instruction
        stub corresponds to one external symbol.
        """
        got_to_sym: Dict[int, str] = {}
        jmp_slot_vas: Dict[int, str] = {}
        try:
            rela_plt = binary.get_section('.rela.plt')
            if rela_plt:
                rela_data = bytes(rela_plt.content)
                for off in range(0, len(rela_data) - 11, 12):
                    r_offset, r_info, _r_addend = struct.unpack_from('>III', rela_data, off)
                    sym_idx = r_info >> 8  # ELF32: sym in upper 24 bits
                    r_type = r_info & 0xFF
                    try:
                        sym = binary.dynamic_symbols[sym_idx]
                        if sym.name:
                            got_to_sym[r_offset] = sym.name
                            if r_type == 21:  # R_PPC_JMP_SLOT
                                jmp_slot_vas[r_offset] = sym.name
                    except Exception:
                        pass
        except Exception:
            pass

        if not got_to_sym:
            return

        # Scan .text for PPC32 Secure-PLT call stubs FIRST (both non-PIC `lis r11; lwz r11`
        # and PIC `-fPIC` `lwz r11, disp(r30); mtctr r11; bctr` resolved via caller `mflr r30;
        # addis r30, r30, HI; addi r30, r30, LO`). Fall back to classic BSS-PLT direct `.plt`
        # slot VAs only when no `.text` Secure-PLT stubs exist (prevents double-counting PLTs).
        _MTCTR_R11 = 0x7D6903A6
        _BCTR      = 0x4E800420
        _LIS_R11   = 0x3D600000
        _LIS_MASK  = 0xFFFF0000
        _LWZ_R11   = 0x816B0000
        _LWZ_MASK  = 0xFFFF0000
        secure_hits = 0
        try:
            text_sec = binary.get_section('.text')
            if text_sec:
                text_data = bytes(text_sec.content)
                text_va   = int(text_sec.virtual_address)
                n_bytes   = len(text_data)
                r30_stubs: Dict[int, int] = {}
                r30_inits: List[Tuple[int, int]] = []
                for i in range(0, n_bytes - 11, 4):
                    w0, w1, w2 = struct.unpack_from('>III', text_data, i)
                    if (
                        i + 16 <= n_bytes
                        and (w0 & _LIS_MASK) == _LIS_R11
                        and (w1 & _LWZ_MASK) == _LWZ_R11
                        and w2 == _MTCTR_R11
                    ):
                        w3 = struct.unpack_from('>I', text_data, i + 12)[0]
                        if w3 == _BCTR:
                            hi = w0 & 0xFFFF
                            lo = w1 & 0xFFFF
                            if hi >= 0x8000:
                                hi -= 0x10000
                            if lo >= 0x8000:
                                lo -= 0x10000
                            got_va = ((hi << 16) + lo) & 0xFFFFFFFF
                            if got_va in got_to_sym:
                                self.plt[text_va + i] = got_to_sym[got_va]
                                secure_hits += 1
                    elif (w0 & 0xFFFF0000) == 0x817E0000 and w1 == _MTCTR_R11 and w2 == _BCTR:
                        disp = w0 & 0xFFFF
                        if disp >= 0x8000:
                            disp -= 0x10000
                        r30_stubs[text_va + i] = disp
                    elif w0 == 0x7FC802A6:
                        # S122-GAP-4: GCC -O2 may schedule 1..12 instructions between `mflr r30`,
                        # `addis r30, r30, HI` (0x3FDE....), and `addi r30, r30, LO` (0x3BDE....).
                        hi_val = None
                        lo_val = None
                        lim = min(n_bytes - 3, i + 52)
                        for j in range(i + 4, lim, 4):
                            wj = struct.unpack_from('>I', text_data, j)[0]
                            if wj == 0x7FC802A6:
                                break
                            if hi_val is None and (wj & 0xFFFF0000) == 0x3FDE0000:
                                hi_val = wj & 0xFFFF
                                if hi_val >= 0x8000:
                                    hi_val -= 0x10000
                            elif lo_val is None and (wj & 0xFFFF0000) == 0x3BDE0000:
                                lo_val = wj & 0xFFFF
                                if lo_val >= 0x8000:
                                    lo_val -= 0x10000
                            if hi_val is not None and lo_val is not None:
                                r30_val = (text_va + i + (hi_val << 16) + lo_val) & 0xFFFFFFFF
                                r30_inits.append((text_va + i, r30_val))
                                break

                if r30_stubs and r30_inits:
                    r30_vas = [p[0] for p in r30_inits]
                    for i in range(0, n_bytes - 3, 4):
                        w = struct.unpack_from('>I', text_data, i)[0]
                        if (w & 0xFC000003) != 0x48000001:  # BL
                            continue
                        li = (w >> 2) & 0xFFFFFF
                        if li >= 0x800000:
                            li -= 0x1000000
                        site_va = text_va + i
                        tgt_va = (site_va + li * 4) & 0xFFFFFFFF
                        disp = r30_stubs.get(tgt_va)
                        if disp is None or tgt_va in self.plt:
                            continue
                        idx_r = bisect.bisect_right(r30_vas, site_va) - 1
                        if idx_r >= 0:
                            slot_va = (r30_inits[idx_r][1] + disp) & 0xFFFFFFFF
                            sname = got_to_sym.get(slot_va)
                            if sname:
                                self.plt[tgt_va] = sname
                                secure_hits += 1
        except Exception:
            pass

        # Classic Linux PPC32 BSS-PLT fallback: .plt is SHT_NOBITS (stubs written by ld.so),
        # and R_PPC_JMP_SLOT r_offset points directly to the PLT stub VA targeted by .text BL insns.
        if not secure_hits:
            try:
                plt_sec = binary.get_section('.plt')
                if plt_sec is not None and int(plt_sec.size) > 0:
                    plt_va = int(plt_sec.virtual_address)
                    plt_end = plt_va + int(plt_sec.size)
                    for slot_va, sym_name in jmp_slot_vas.items():
                        if plt_va <= slot_va < plt_end:
                            self.plt[slot_va] = sym_name
            except Exception:
                pass

    def _extract_plt_arm32(self, binary) -> None:
        self.plt.update(extract_arm32_plt(binary))

    def _extract_plt_ppc64le(self, binary) -> None:
        # PPC64le ELF V2: PLT stubs live in .text (not a separate .plt section).
        # Each stub is 16 bytes:
        #   std  r2, 24(r1)   0xF8410018  -- saves caller TOC
        #   ld   r12, N(r2)   0xE9820000|(N&0xFFFF)  -- loads GOT slot
        #   mtctr r12          0x7D8903A6
        #   bctr               0x4E800420
        # where GOT slot VA = r2 + sign_extend_16(N), and r2 is the ELF-wide TOC pointer.
        #
        # r2 is found from any function prologue: addis r2,r12,HI; addi r2,r2,LO
        # => r2 = prologue_VA + sign_extend_16(HI)*0x10000 + sign_extend_16(LO)

        got_to_sym: Dict[int, str] = {}
        rela_plt_ordered: List[Optional[str]] = []  # file-order names for .glink stub mapping
        try:
            rela_plt = binary.get_section('.rela.plt')
            if rela_plt:
                rela_data = bytes(rela_plt.content)
                for off in range(0, len(rela_data) - 23, 24):
                    r_offset, r_info = struct.unpack_from('<QQ', rela_data, off)
                    sym_idx = r_info >> 32
                    try:
                        sym = binary.dynamic_symbols[sym_idx]
                        if sym.name:
                            got_to_sym[r_offset] = sym.name
                            rela_plt_ordered.append(sym.name)
                        else:
                            rela_plt_ordered.append(None)
                    except Exception:
                        rela_plt_ordered.append(None)
        except Exception:
            pass

        if not got_to_sym:
            return

        # S122-GAP-2: IBM POWER10 ISA 3.1 PC-relative prefixed ELFv2 PLT stubs (`-mpcrel`,
        # no r2 TOC register required):
        #   pld   r12, disp34@pcrel  ; w0 = 0x04100000 | d0[17:0], w1 = 0xE5800000 | d1[15:0]
        #   mtctr r12                ; 0x7D8903A6
        #   bctr                     ; 0x4E800420
        _MTCTR_P10 = 0x7D8903A6
        _BCTR_P10 = 0x4E800420
        for sec_name in ('.text', '.init'):
            try:
                sec = binary.get_section(sec_name)
            except Exception:
                sec = None
            if not sec:
                continue
            sec_bytes = bytes(sec.content)
            sec_va = int(sec.virtual_address)
            for off in range(0, len(sec_bytes) - 15, 4):
                w0, w1, w2, w3 = struct.unpack_from('<IIII', sec_bytes, off)
                if (
                    (w0 & 0xFFFC0000) == 0x04100000
                    and (w1 & 0xFFFF0000) == 0xE5800000
                    and w2 == _MTCTR_P10
                    and w3 == _BCTR_P10
                ):
                    d0 = w0 & 0x3FFFF
                    if d0 & 0x20000:
                        d0 -= 0x40000
                    disp34 = (d0 << 16) | (w1 & 0xFFFF)
                    stub_va = sec_va + off
                    sym = got_to_sym.get(stub_va + disp34)
                    if sym:
                        self.plt[stub_va] = sym

        # Find r2 from a function prologue.
        r2: Optional[int] = None
        for sec_name in ('.text', '.init'):
            try:
                sec = binary.get_section(sec_name)
            except Exception:
                sec = None
            if not sec:
                continue
            sec_bytes = bytes(sec.content)
            sec_va = int(sec.virtual_address)
            for off in range(0, len(sec_bytes) - 7, 4):
                w0 = struct.unpack_from('<I', sec_bytes, off)[0]
                w1 = struct.unpack_from('<I', sec_bytes, off + 4)[0]
                # addis r2, r12, HI  (opcode=15, rD=2, rA=12) — PIC/PIE form; TOC relative to entry VA
                # addi  r2, r2,  LO  (opcode=14, rD=2, rA=2)
                if (w0 & 0xFFFF0000) == 0x3C4C0000 and (w1 & 0xFFFF0000) == 0x38420000:
                    hi = w0 & 0xFFFF
                    lo = w1 & 0xFFFF
                    if hi & 0x8000:
                        hi -= 0x10000
                    if lo & 0x8000:
                        lo -= 0x10000
                    cand = (sec_va + off) + (hi << 16) + lo
                    # PIE DSO form: addis r2,r12,HI is encoding-unambiguous (rA=r12
                    # only in TOC prologues). When all PLT stubs use 5-word addis+ld
                    # the GOT may be >32KB from r2; widen the acceptance window to
                    # ±2GB so large DSOs with HI!=0 addis stubs are not rejected.
                    if any(-(1 << 31) <= (gva - cand) < (1 << 31) for gva in got_to_sym):
                        r2 = cand
                        break
                # lis r2, HI (= addis r2, r0, HI, rA=0) — absolute-address form used by position-dependent
                # IBM XLC-compiled binaries (non-PIE with fixed load address, e.g. base_va != 0).
                # addi r2, r2, LO  (opcode=14, rD=2, rA=2)
                # No proximity check needed: lis+addi into r2 is unambiguous (rA=0 makes it a
                # constant load, not a relative adjustment), so any match is the real TOC setup.
                # A tight ±32KB GOT check would falsely reject large binaries where PLT GOT slots
                # are >32KB from the TOC (addis+ld stubs used instead of plain ld).
                elif (w0 & 0xFFFF0000) == 0x3C400000 and (w1 & 0xFFFF0000) == 0x38420000:
                    hi = w0 & 0xFFFF
                    lo = w1 & 0xFFFF
                    if hi & 0x8000:
                        hi -= 0x10000
                    if lo & 0x8000:
                        lo -= 0x10000
                    r2 = (hi << 16) + lo
                    break
            if r2 is not None:
                break

        if r2 is None:
            # .glink lazy PLT fallback (ELFv2-GLINK-001): when r2 cannot be determined
            # (e.g. PIE DSOs where TOC is set dynamically at load time), the 4-word stub
            # scan cannot run, but .glink lazy stubs can still be mapped directly from
            # .rela.plt file order — no r2 needed.
            if not self.plt and rela_plt_ordered:
                try:
                    glink = binary.get_section('.glink')
                    if glink:
                        glink_va = int(glink.virtual_address)
                        glink_size = int(glink.size)
                        PLT0_SIZE = 0x40  # ELFv2: PLT0 resolver padded to 64-byte alignment
                        for i, sym_name in enumerate(rela_plt_ordered):
                            if not sym_name:
                                continue
                            stub_va = glink_va + PLT0_SIZE + i * 4
                            if stub_va + 4 > glink_va + glink_size:
                                break
                            self.plt[stub_va] = sym_name
                except Exception:
                    pass
            return

        # Decode stubs: scan .text and .init for 4-word and 5-word PLT stub patterns.
        #
        # 4-word form (small binary, GOT offset fits in signed 16 bits):
        #   std  r2, 0x18(r1)        0xF8410018
        #   ld   r12, N(r2)          0xE9820000|(N&0xFFFF)   direct TOC-relative
        #   mtctr r12                0x7D8903A6
        #   bctr                     0x4E800420
        #
        # 5-word form (large binary, GOT offset needs addis+ld pair, >32KB from TOC):
        #   std  r2, 0x18(r1)        0xF8410018
        #   addis r12, r2, HI        0x3D820000|(HI&0xFFFF)
        #   ld   r12, LO(r12)        0xE98C0000|(LO&0xFFFF)
        #   mtctr r12                0x7D8903A6
        #   bctr                     0x4E800420
        #   GOT slot VA = r2 + sign_extend_16(HI)<<16 + sign_extend_16(LO)
        _STD   = 0xF8410018
        _MTCTR = 0x7D8903A6
        _BCTR  = 0x4E800420

        for sec_name in ('.text', '.init'):
            try:
                sec = binary.get_section(sec_name)
            except Exception:
                sec = None
            if not sec:
                continue
            sec_bytes = bytes(sec.content)
            sec_va = int(sec.virtual_address)
            for off in range(0, len(sec_bytes) - 15, 4):
                w0 = struct.unpack_from('<I', sec_bytes, off)[0]
                if w0 != _STD:
                    continue
                w1 = struct.unpack_from('<I', sec_bytes, off + 4)[0]
                w2 = struct.unpack_from('<I', sec_bytes, off + 8)[0]
                w3 = struct.unpack_from('<I', sec_bytes, off + 12)[0]
                # 4-word: std; ld r12,N(r2); mtctr; bctr
                if (w1 & 0xFFFF0000) == 0xE9820000 and w2 == _MTCTR and w3 == _BCTR:
                    n = w1 & 0xFFFF
                    if n & 0x8000:
                        n -= 0x10000
                    sym = got_to_sym.get(r2 + n)
                    if sym:
                        self.plt[sec_va + off] = sym
                # 5-word: std; addis r12,r2,HI; ld r12,LO(r12); mtctr; bctr
                elif (off + 19 < len(sec_bytes) and
                      (w1 & 0xFFFF0000) == 0x3D820000 and
                      (w2 & 0xFFFF0000) == 0xE98C0000 and
                      w3 == _MTCTR):
                    w4 = struct.unpack_from('<I', sec_bytes, off + 16)[0]
                    if w4 == _BCTR:
                        hi = w1 & 0xFFFF
                        lo = w2 & 0xFFFF
                        if hi & 0x8000:
                            hi -= 0x10000
                        if lo & 0x8000:
                            lo -= 0x10000
                        sym = got_to_sym.get(r2 + (hi << 16) + lo)
                        if sym:
                            self.plt[sec_va + off] = sym

        # .glink lazy PLT fallback (ELFv2-GLINK-001): for binaries using lazy binding
        # (not -z now / BIND_NOW), stubs are 4-byte 'b glink_resolver' branches inside
        # .glink rather than the 4-word std r2/ld r12/mtctr/bctr pattern in .text.
        # PLT0 (the lazy resolver) occupies the first 64 bytes of .glink (ELFv2 fixed);
        # stubs follow in .rela.plt file order, 4 bytes each.
        if not self.plt and rela_plt_ordered:
            try:
                glink = binary.get_section('.glink')
                if glink:
                    glink_va = int(glink.virtual_address)
                    glink_size = int(glink.size)
                    PLT0_SIZE = 0x40  # ELFv2: PLT0 resolver padded to 64-byte alignment
                    for i, sym_name in enumerate(rela_plt_ordered):
                        if not sym_name:
                            continue
                        stub_va = glink_va + PLT0_SIZE + i * 4
                        if stub_va + 4 > glink_va + glink_size:
                            break
                        self.plt[stub_va] = sym_name
            except Exception:
                pass

    def _extract_plt_ppc64be(self, binary) -> None:
        # PPC64 BE ELFv1: PLT calls use inline 7-instruction call stubs in .text.
        # Each stub loads the PLT function descriptor via TOC-relative addressing:
        #
        #   addis r12, r2, HI    3D 82 xx xx  (opcode=15, RT=12, RA=2)
        #   std   r2, N(r1)      F8 41 xx xx  (save caller TOC)
        #   ld    r11, LO(r12)   E9 6C xx xx  (load entry_point from PLT descriptor)
        #   ld    r2, LO+8(r12)  E8 4C xx xx  (load callee TOC from PLT descriptor)
        #   mtctr r11             7D 69 03 A6
        #   ld    r11, LO+16(r12) E9 6C xx xx  (load env ptr; same upper-16 as w2)
        #   bctr                  4E 80 04 20
        #
        # PLT descriptor VA = r2 + (sign_extend(HI) << 16) + sign_extend(LO)
        # .rela.plt entries give us: descriptor_VA -> symbol_name

        got_to_sym: Dict[int, str] = {}
        try:
            rela_plt = binary.get_section('.rela.plt')
            if rela_plt:
                rela_data = bytes(rela_plt.content)
                for off in range(0, len(rela_data) - 23, 24):
                    r_offset, r_info = struct.unpack_from('>QQ', rela_data, off)
                    sym_idx = r_info >> 32
                    try:
                        sym = binary.dynamic_symbols[sym_idx]
                        if sym.name:
                            got_to_sym[r_offset] = sym.name
                    except Exception:
                        pass
        except Exception:
            pass

        if not got_to_sym:
            return

        # Read TOC (r2) from .opd[0] (second 8-byte word of first function descriptor)
        # or fall back to .got + 0x8000 per PPC64 ELFv1 ABI convention.
        r2: Optional[int] = None
        try:
            opd = binary.get_section('.opd')
            if opd and len(bytes(opd.content)) >= 16:
                r2 = struct.unpack_from('>Q', bytes(opd.content), 8)[0]
        except Exception:
            pass
        if r2 is None:
            try:
                got = binary.get_section('.got')
                if got:
                    r2 = int(got.virtual_address) + 0x8000
            except Exception:
                pass

        if r2 is None:
            return

        # Scan .text for PPC64 BE ELFv1 PLT call stubs (both eager `bctr` and
        # GNU ld lazy-binding `cmpldi r2, 0; bnectr+; b glink` forms).
        try:
            text = binary.get_section('.text')
            if not text:
                return
            text_data = bytes(text.content)
            text_va = int(text.virtual_address)
        except Exception:
            return

        def _is_bctr_or_lazy_glink(buf: bytes, pos: int) -> bool:
            if pos + 4 > len(buf):
                return False
            w = struct.unpack_from('>I', buf, pos)[0]
            if w == 0x4E800420:  # bctr (eager stub)
                return True
            # GNU ld ELFv1 lazy-binding tail: cmpldi r2, 0 (0x28220000); bnectr+ (bcctr); b <glink>
            if w == 0x28220000 and pos + 12 <= len(buf):
                w_bc = struct.unpack_from('>I', buf, pos + 4)[0]
                w_b = struct.unpack_from('>I', buf, pos + 8)[0]
                if (w_bc & 0xFC0007FE) == 0x4C000420 and (w_b & 0xFC000003) == 0x48000000:
                    return True
            return False

        for off in range(0, len(text_data) - 19, 4):
            w0 = struct.unpack_from('>I', text_data, off)[0]

            # 7 / 9-instruction big-TOC stub: addis r12,r2,HI + std r2,N(r1) + ld r11/r12,LO(r12) + ...
            if (w0 & 0xFFFF0000) == 0x3D820000 and len(text_data) - off >= 28:
                w1 = struct.unpack_from('>I', text_data, off + 4)[0]
                if (w1 & 0xFFFF0000) == 0xF8410000:   # std r2, N(r1)
                    w2 = struct.unpack_from('>I', text_data, off + 8)[0]
                    w2_hi = w2 & 0xFFFF0000
                    if w2_hi in (0xE96C0000, 0xE98C0000):  # ld r11/r12, LO(r12)
                        w3 = struct.unpack_from('>I', text_data, off + 12)[0]
                        w4 = struct.unpack_from('>I', text_data, off + 16)[0]
                        matched_big = False
                        # Variant A: ld r2,LO+8(r12); mtctr r11; ld r11,LO+16(r12); (bctr | lazy)
                        if (w3 & 0xFFFF0000) == 0xE84C0000 and w4 in (0x7D6903A6, 0x7D8903A6):
                            w5 = struct.unpack_from('>I', text_data, off + 20)[0]
                            if (w5 & 0xFFFF0000) == 0xE96C0000 and _is_bctr_or_lazy_glink(text_data, off + 24):
                                matched_big = True
                            elif _is_bctr_or_lazy_glink(text_data, off + 20):
                                matched_big = True
                        # Variant B: mtctr r12; ld r2,LO+8(r12); (bctr | lazy)
                        elif w3 in (0x7D6903A6, 0x7D8903A6) and (w4 & 0xFFFF0000) == 0xE84C0000:
                            if _is_bctr_or_lazy_glink(text_data, off + 20):
                                matched_big = True
                        if matched_big:
                            hi = w0 & 0xFFFF
                            lo = w2 & 0xFFFF
                            if hi & 0x8000:
                                hi -= 0x10000
                            if lo & 0x8000:
                                lo -= 0x10000
                            desc_va = (r2 + (hi << 16) + lo) & 0xFFFFFFFFFFFFFFFF
                            sym = got_to_sym.get(desc_va)
                            if sym:
                                self.plt[text_va + off] = sym
                            continue

            # 5 / 6 / 7-instruction small-TOC stubs: std r2,N(r1) prefix
            if (w0 & 0xFFFF0000) != 0xF8410000:   # std r2, N(r1)
                continue
            w1 = struct.unpack_from('>I', text_data, off + 4)[0]
            w1_upper = w1 & 0xFFFF0000

            if w1_upper == 0xE9620000:             # ld r11, LO(r2)
                if len(text_data) - off < 24:
                    continue
                w2 = struct.unpack_from('>I', text_data, off + 8)[0]
                if w2 != 0x7D6903A6:               # mtctr r11
                    continue
                w3 = struct.unpack_from('>I', text_data, off + 12)[0]
                w4 = struct.unpack_from('>I', text_data, off + 16)[0]
                # 6-insn: ld r11,LO+16(r2); ld r2,LO+8(r2); bctr/lazy
                if (w3 & 0xFFFF0000) == 0xE9620000 and (w4 & 0xFFFF0000) == 0xE8420000:
                    if not _is_bctr_or_lazy_glink(text_data, off + 20):
                        continue
                # 5/7-insn: ld r2,LO+8(r2); bctr/lazy
                elif (w3 & 0xFFFF0000) == 0xE8420000:
                    if not _is_bctr_or_lazy_glink(text_data, off + 16):
                        continue
                else:
                    continue
            elif w1_upper == 0xE9820000:           # ld r12, LO(r2) (5-insn eager or 7-insn lazy)
                w2 = struct.unpack_from('>I', text_data, off + 8)[0]
                if w2 != 0x7D8903A6:               # mtctr r12
                    continue
                w3 = struct.unpack_from('>I', text_data, off + 12)[0]
                if (w3 & 0xFFFF0000) != 0xE8420000:  # ld r2, LO+8(r2)
                    continue
                if not _is_bctr_or_lazy_glink(text_data, off + 16):
                    continue
            else:
                continue

            # GOT/PLT descriptor VA: r2 + sign_extend16(LO from first ld instruction)
            lo_s = w1 & 0xFFFF
            if lo_s & 0x8000:
                lo_s -= 0x10000
            desc_va = (r2 + lo_s) & 0xFFFFFFFFFFFFFFFF
            sym = got_to_sym.get(desc_va)
            if sym:
                self.plt[text_va + off] = sym

    def _ppc64_opd_info(self, binary) -> Tuple[int, int, bytes, int, int]:
        """Return (opd_va, opd_end, opd_bytes, text_va, text_end) for PPC64 BE ELFv1, else zeros."""
        if self.arch != 'ppc64':
            return 0, 0, b"", 0, 0
        try:
            if binary.header.identity[5] != 2:  # ELFDATA2MSB only (ELFv1)
                return 0, 0, b"", 0, 0
            opd = binary.get_section('.opd')
            text = binary.get_section('.text')
            if not opd or not text:
                return 0, 0, b"", 0, 0
            opd_bytes = bytes(opd.content)
            opd_va = int(opd.virtual_address)
            text_va = int(text.virtual_address)
            text_end = text_va + int(text.size)
            return opd_va, opd_va + len(opd_bytes), opd_bytes, text_va, text_end
        except Exception:
            return 0, 0, b"", 0, 0

    def _extract_exports(self, binary) -> None:
        opd_va, opd_end, opd_bytes, text_va, text_end = self._ppc64_opd_info(binary)

        def _norm_va(va: int) -> int:
            if self.arch == 'arm32' and (va & 1):
                va &= ~1
            if opd_bytes and opd_va <= va <= opd_end - 8:
                code_va = struct.unpack_from('>Q', opd_bytes, va - opd_va)[0]
                if text_va <= code_va < text_end:
                    return code_va
            return va

        try:
            for sym in binary.exported_functions:
                if sym.name and sym.value:
                    self.exports[sym.name] = _norm_va(int(sym.value))
        except Exception:
            pass
        if not self.exports:
            try:
                for sym in binary.dynamic_symbols:
                    if (sym.name and sym.value and
                            str(getattr(sym, 'binding', '')).endswith('GLOBAL') and
                            str(getattr(sym, 'type', '')).endswith('FUNC')):
                        self.exports[sym.name] = _norm_va(int(sym.value))
            except Exception:
                pass

    def _extract_tandem_code700(self, data: bytes, binary) -> bool:
        """Populate exports, PLT imports, and entry-vector trampolines for Tandem Code 700 SRLs."""
        if self.arch not in ("mips32", "mips64") or len(data) < 52 or data[4] != 1 or data[5] != 2:
            return False
        try:
            from ablation.tandem.tns import parse_tnsr_code700_tables

            tables = parse_tnsr_code700_tables(data)
        except Exception:
            return False
        if tables is None:
            return False

        for imp in tables.imports:
            if imp.target_va and imp.name:
                self.plt.setdefault(imp.target_va, imp.name)
        for exp in tables.exports:
            if exp.text_va and exp.name:
                self.exports.setdefault(exp.name, exp.text_va)
            if exp.entry_vec_va and exp.name:
                self.plt.setdefault(exp.entry_vec_va, exp.name)
        self._tandem_code700_tables = tables
        return True

    def _augment_tandem_code700_func_starts(self, data: bytes, binary) -> None:
        """Merge .tandem_ginfo exports, .entry.vector targets, and internal .text JAL targets."""
        tables = getattr(self, "_tandem_code700_tables", None)
        if tables is None:
            return
        starts: Set[int] = set(self.func_starts)
        for exp in tables.exports:
            if exp.text_va:
                starts.add(exp.text_va)
        for _slot_va, tgt_va in tables.entry_vector_targets:
            if tgt_va:
                starts.add(tgt_va)

        # Recover internal (non-exported) .text procedures called via MIPS32-BE JAL
        try:
            text_sec = binary.get_section(".text")
            if text_sec is not None:
                td = bytes(text_sec.content)
                tva = int(text_sec.virtual_address)
                tend = tva + len(td)
                if len(td) >= 4:
                    if _NUMPY_OK:
                        words = np.frombuffer(td[: (len(td) // 4) * 4], dtype=np.dtype(">u4")).astype(np.uint32)
                        jal_idx = np.where((words >> 26) == np.uint32(3))[0]
                        if len(jal_idx):
                            ds_addr = _va_to_i64(tva) + jal_idx.astype(np.int64) * 4 + np.int64(4)
                            tgts = (ds_addr & np.int64(0xF0000000)) | (
                                (words[jal_idx] & np.uint32(0x03FFFFFF)).astype(np.int64) << 2
                            )
                            in_text = tgts[(tgts >= tva) & (tgts < tend)]
                            for va in np.unique(in_text).tolist():
                                starts.add(int(va))
                    else:
                        for i in range(0, len(td) - 3, 4):
                            w = struct.unpack_from(">I", td, i)[0]
                            if (w >> 26) == 3:
                                tgt = ((tva + i + 4) & 0xF0000000) | ((w & 0x03FFFFFF) << 2)
                                if tva <= tgt < tend:
                                    starts.add(tgt)
        except Exception:
            pass
        self.func_starts = sorted(starts)

    def _extract_strings(self, binary) -> None:
        seen_names: Set[str] = set()
        for sec_name in (".rodata", ".rodata1", ".rdata", ".data.rel.ro", ".data1", ".data"):
            try:
                sec = binary.get_section(sec_name)
            except Exception:
                sec = None
            if not sec:
                continue
            seen_names.add(sec_name)
            if sec_name == ".data":
                # Keep .rodata/.rdata entries intact on ET_REL objects where both
                # sections report virtual_address == 0, while matching WindowAnalyzer
                # coverage on linked executables and shared libraries.
                tmp: Dict[int, str] = {}
                _extract_strings_into(bytes(sec.content), sec.virtual_address, tmp)
                for va, text in tmp.items():
                    self.strings.setdefault(va, text)
            else:
                _extract_strings_into(bytes(sec.content), sec.virtual_address, self.strings)
        # S127: Also scan mergeable string sections (.rodata.str1.4, .rodata.str1.1, .sdata*)
        # commonly emitted by GCC/Wind River VxWorks in ET_REL objects.
        try:
            for sec in binary.sections:
                sname = getattr(sec, "name", "") or ""
                if sname not in seen_names and (sname.startswith(".rodata.") or sname.startswith(".sdata")):
                    seen_names.add(sname)
                    tmp_s: Dict[int, str] = {}
                    _extract_strings_into(bytes(sec.content), sec.virtual_address, tmp_s)
                    for va, text in tmp_s.items():
                        self.strings.setdefault(va, text)
        except Exception:
            pass
        # Fallback: scan readable LOAD segments when section names are unavailable
        # (e.g. PS3 SELF→ELF where shstrtab is zeroed by scetool).
        if not self.strings and _LIEF_OK:
            try:
                with warnings.catch_warnings():
                    warnings.filterwarnings(
                        "ignore",
                        message=r".*is not a valid (?:TYPE|SHT|SECTION_TYPES|TYPES).*",
                        category=RuntimeWarning,
                    )
                    for seg in binary.segments:
                        seg_type  = str(getattr(seg, 'type', ''))
                        seg_flags = str(getattr(seg, 'flags', ''))
                        if 'LOAD' not in seg_type:
                            continue
                        # On PPC64 Cell, rodata is combined with code in the X|R segment.
                        # Always scan all readable LOAD segments (including X|R) for strings.
                        if 'R' not in seg_flags:
                            continue
                        _extract_strings_into(
                            bytes(seg.content), int(seg.virtual_address), self.strings
                        )
            except Exception:
                pass

    def _extract_func_starts(self, path: str, binary) -> None:
        starts: Set[int] = set()
        thumb: Set[int] = set()
        if path:
            try:
                from elftools.elf.elffile import ELFFile
                from elftools.dwarf.callframe import FDE
                with open(path, "rb") as fh:
                    elf = ELFFile(fh)
                    if elf.has_dwarf_info():
                        di = elf.get_dwarf_info()
                        if di.has_EH_CFI():
                            for e in di.EH_CFI_entries():
                                if isinstance(e, FDE) and e["initial_location"] > 0:
                                    # pyelftools can return Python ints > 2^64 for PPC64
                                    # ELF V1 eh_frame pcrel entries; mask to 64 bits.
                                    va = int(e["initial_location"]) & 0xFFFFFFFFFFFFFFFF
                                    # ELF32 (ppc32, x86_32): pyelftools computes pcrel
                                    # in full Python int arithmetic and can produce values
                                    # like 0x1000497c0 (correct 32-bit VA + 0x100000000)
                                    # for ppc32 BE binaries. Clamp to 32-bit address space.
                                    if self.arch in ('ppc32', 'x86_32'):
                                        va &= 0xFFFFFFFF
                                    if self.arch == 'arm32' and (va & 1):
                                        va &= ~1
                                        thumb.add(va)
                                    starts.add(va)
            except Exception:
                pass
        # Augment from exports (already LSB-stripped and PPC64 ELFv1 .opd-dereferenced)
        for va in self.exports.values():
            if va:
                starts.add(va)
        # PPC64 BE ELFv1: harvest all .opd function-descriptor code pointers into func_starts
        # and ensure no raw .opd descriptor VAs remain in starts (which break bisect in .text).
        if self.arch == 'ppc64' and _LIEF_OK and binary:
            opd_va, opd_end, opd_bytes, text_va, text_end = self._ppc64_opd_info(binary)
            if opd_bytes and len(opd_bytes) >= 16:
                toc_va = struct.unpack_from('>Q', opd_bytes, 8)[0]
                cleaned: Set[int] = set()
                for va in starts:
                    if opd_va <= va <= opd_end - 8:
                        code_va = struct.unpack_from('>Q', opd_bytes, va - opd_va)[0]
                        if text_va <= code_va < text_end:
                            cleaned.add(code_va)
                    else:
                        cleaned.add(va)
                # Scan 8-byte aligned slots in .opd for (code_va in .text, toc_va) pairs
                # (handles both 16-byte overlapping and 24-byte GNU ld ELFv1 descriptors).
                for off in range(0, len(opd_bytes) - 15, 8):
                    cva, tva = struct.unpack_from('>QQ', opd_bytes, off)
                    if tva == toc_va and text_va <= cva < text_end and (cva & 3) == 0:
                        cleaned.add(cva)
                starts = cleaned
        # ARM32: also scan dynamic_symbols for FUNC type to catch non-exported funcs
        if self.arch == 'arm32' and _LIEF_OK:
            try:
                for sym in binary.dynamic_symbols:
                    if sym.name and sym.value and str(getattr(sym, 'type', '')).endswith('FUNC'):
                        va = sym.value
                        if va & 1:
                            va &= ~1
                            thumb.add(va)
                        starts.add(va)
            except Exception:
                pass
            # ARM32 .ARM.exidx (SHT_ARM_EXIDX) PREL31 exact unwind function starts +
            # Thumb-2 BL-verified target recovery for merged EXIDX_CANTUNWIND runs.
            try:
                text_sec = binary.get_section(".text")
                text_data = bytes(text_sec.content) if text_sec else b""
                text_va = int(text_sec.virtual_address) if text_sec else 0
                text_hi = text_va + len(text_data)

                def _looks_thumb_entry(fva: int) -> bool:
                    off = fva - text_va
                    if not text_data or off < 0 or off + 4 > len(text_data):
                        return False
                    hw0, hw1 = struct.unpack_from("<HH", text_data, off)
                    # Classic ARM32 push/stmdb-sp! has bytes[2:4] == 0xE92D in LE -> hw1 == 0xE92D
                    if hw1 == 0xE92D:
                        return False
                    # Thumb-16 push {..., lr} (0xB5xx), push (0xB4xx), sub sp (0xB0xx),
                    # Thumb-32 stmdb sp! (hw0 == 0xE92D), Thumb ldr rN, [pc,#] (0x4800..0x4FFF),
                    # Thumb-32 ldr.w (0xF8DF), or Thumb mov/bx
                    if (hw0 & 0xFE00) == 0xB400 or hw0 == 0xE92D or (hw0 & 0xF800) == 0x4800:
                        return True
                    if hw0 == 0xF8DF or (hw0 & 0xFF00) == 0xB000 or (hw0 & 0xFF00) == 0x4600:
                        return True
                    return False

                exidx_sec = binary.get_section(".ARM.exidx")
                exidx_starts: List[int] = []
                if exidx_sec and exidx_sec.size >= 8:
                    ex_data = bytes(exidx_sec.content)
                    ex_va = int(exidx_sec.virtual_address)
                    for ei in range(0, len(ex_data) - 7, 8):
                        w0 = struct.unpack_from("<I", ex_data, ei)[0]
                        prel31 = w0 & 0x7FFFFFFF
                        if prel31 & 0x40000000:
                            prel31 -= 0x80000000
                        fva = (ex_va + ei + prel31) & 0xFFFFFFFF
                        if text_va <= fva < text_hi:
                            exidx_starts.append(fva)
                            starts.add(fva)
                            if _looks_thumb_entry(fva):
                                thumb.add(fva)

                # If predominantly Thumb-2 code, recover additional internal Thumb-2 functions
                # targeted by 32-bit Thumb-2 BL instructions (catches EXIDX_CANTUNWIND runs).
                if text_data and len(text_data) >= 8 and (len(thumb) >= max(4, len(exidx_starts) // 3)):
                    hw = np.frombuffer(text_data[: (len(text_data) // 2) * 2], dtype="<u2")
                    if len(hw) >= 2:
                        hw1_a = hw[:-1]
                        hw2_a = hw[1:]
                        is_bl = ((hw1_a & np.uint16(0xF800)) == np.uint16(0xF000)) & (
                            (hw2_a & np.uint16(0xD000)) == np.uint16(0xD000)
                        )
                        bl_pos = np.nonzero(is_bl)[0]
                        if len(bl_pos) > 0:
                            h1 = hw1_a[bl_pos].astype(np.int64)
                            h2 = hw2_a[bl_pos].astype(np.int64)
                            S = (h1 >> 10) & 1
                            J1 = (h2 >> 13) & 1
                            J2 = (h2 >> 11) & 1
                            I1 = (~(J1 ^ S)) & 1
                            I2 = (~(J2 ^ S)) & 1
                            imm = (S << 24) | (I1 << 23) | (I2 << 22) | ((h1 & 0x3FF) << 12) | ((h2 & 0x7FF) << 1)
                            imm = np.where(imm >= 0x01000000, imm - 0x02000000, imm)
                            pc_vas = np.int64(text_va) + (bl_pos.astype(np.int64) << 1)
                            tvas = pc_vas + np.int64(4) + imm
                            in_text = (tvas >= text_va) & (tvas < text_hi) & ((tvas & 1) == 0)
                            for cand in np.unique(tvas[in_text]).tolist():
                                c_int = int(cand)
                                if c_int in starts:
                                    continue
                                if _looks_thumb_entry(c_int):
                                    starts.add(c_int)
                                    thumb.add(c_int)
            except Exception:
                pass
        # PPC64/PPC32: scan code segment for MFLR r0 function prologues.
        # Every non-leaf function opens with MFLR r0 to save the link register before calling out.
        # Runs as primary fallback (no starts) OR supplementary when starts<100 for ppc64le
        # binaries that use IBM .except instead of standard DWARF EH (IPA, large XLC binaries).
        if self.arch in ('ppc64', 'ppc32') and path and (not starts or len(starts) < 100):
            try:
                with open(path, 'rb') as fh:
                    raw = fh.read()
                # EI_DATA at offset 5: 1=ELFDATA2LSB (LE), 2=ELFDATA2MSB (BE)
                _elf_le = len(raw) > 5 and raw[5] == 1
                _fmt = '<' if _elf_le else '>'
                # mflr r0 = 0x7C0802A6; stored LE as a6 02 08 7c, BE as 7c 08 02 a6
                MFLR_R0 = b'\xa6\x02\x08\x7c' if _elf_le else b'\x7c\x08\x02\xa6'
                # EI_CLASS at offset 4: 1=ELF32, 2=ELF64 — struct layouts differ completely
                _elf32 = len(raw) > 4 and raw[4] == 1
                if _elf32:
                    # ELF32 Ehdr: e_phoff(4B)@0x1C, e_phentsize(2B)@0x2A, e_phnum(2B)@0x2C
                    e_phoff = struct.unpack_from(_fmt + 'I', raw, 0x1C)[0]
                    e_phentsize = struct.unpack_from(_fmt + 'H', raw, 0x2A)[0]
                    e_phnum = struct.unpack_from(_fmt + 'H', raw, 0x2C)[0]
                else:
                    # ELF64 Ehdr: e_phoff(8B)@0x20, e_phentsize(2B)@0x36, e_phnum(2B)@0x38
                    e_phoff = struct.unpack_from(_fmt + 'Q', raw, 0x20)[0]
                    e_phentsize = struct.unpack_from(_fmt + 'H', raw, 0x36)[0]
                    e_phnum = struct.unpack_from(_fmt + 'H', raw, 0x38)[0]
                for i in range(e_phnum):
                    ph_off = e_phoff + i * e_phentsize
                    p_type = struct.unpack_from(_fmt + 'I', raw, ph_off)[0]
                    if _elf32:
                        # ELF32 Phdr layout: type(4) offset(4) vaddr(4) paddr(4)
                        #                    filesz(4) memsz(4) flags(4) align(4)
                        p_offset = struct.unpack_from(_fmt + 'I', raw, ph_off + 0x04)[0]
                        p_vaddr  = struct.unpack_from(_fmt + 'I', raw, ph_off + 0x08)[0]
                        p_filesz = struct.unpack_from(_fmt + 'I', raw, ph_off + 0x10)[0]
                        p_flags  = struct.unpack_from(_fmt + 'I', raw, ph_off + 0x18)[0]
                    else:
                        # ELF64 Phdr layout: type(4) flags(4) offset(8) vaddr(8)
                        #                    paddr(8) filesz(8) memsz(8) align(8)
                        p_flags  = struct.unpack_from(_fmt + 'I', raw, ph_off + 0x04)[0]
                        p_offset = struct.unpack_from(_fmt + 'Q', raw, ph_off + 0x08)[0]
                        p_vaddr  = struct.unpack_from(_fmt + 'Q', raw, ph_off + 0x10)[0]
                        p_filesz = struct.unpack_from(_fmt + 'Q', raw, ph_off + 0x20)[0]
                    PT_LOAD = 1
                    PF_X = 0x1
                    if p_type == PT_LOAD and (p_flags & PF_X) and p_filesz > 0:
                        seg = raw[p_offset: p_offset + p_filesz]
                        pos = 0
                        while True:
                            idx = seg.find(MFLR_R0, pos)
                            if idx < 0:
                                break
                            if idx % 4 == 0:
                                starts.add(p_vaddr + idx)
                            pos = idx + 4
            except Exception:
                pass
        # x86_32: strip PLT stub VAs from func_starts before the threshold check.
        # On i386 binaries built with -fasynchronous-unwind-tables, EH frame entries
        # include PLT stubs, which causes all .text call sites to be attributed to
        # the last PLT stub (the highest VA below any .text address). Removing PLT
        # VAs lets StaticELF32FuncStartScanner trigger normally. (X86-32-PLT-FUNCSTART)
        if self.arch == 'x86_32' and _LIEF_OK and binary:
            try:
                plt_sec = binary.get_section('.plt')
                if plt_sec:
                    plt_va  = int(plt_sec.virtual_address)
                    plt_end = plt_va + int(plt_sec.size)
                    starts  = {va for va in starts if not (plt_va <= va < plt_end)}
            except Exception:
                pass
        # x86_32: scan for i386 function prologues (push ebp; mov ebp, esp) and,
        # as a fallback for -fomit-frame-pointer binaries, call-target analysis.
        # Runs when eh_frame+exports produce fewer than 50 starts, matching the
        # ppc32/ppc64 threshold above (where < 100 triggers the MFLR scan).
        if self.arch == 'x86_32' and path and (not starts or len(starts) < 50):
            try:
                from ablation.analyzers.static_elf32_func_start_scanner import StaticELF32FuncStartScanner
                scanner = StaticELF32FuncStartScanner.from_path(path)
                for va in scanner.scan():
                    starts.add(va)
            except Exception:
                pass
        self.func_starts = sorted(starts)
        self.thumb_funcs = thumb

    def _build_call_graph(self, data: bytes, binary) -> None:
        """Build call graph via vectorized opcode scan (arch-aware).

        x86_64: scan .text for 0xe8 (CALL rel32); target = site+5+disp32.
        arm32:  scan .text for BL words (byte[3]==0xEB); target = site+8+imm24*4.
        arm64:  scan .text for BL words (byte[3]∈{0x94..0x97}); target = site+sign_ext26*4.
        ppc32/ppc64: scan .text for BL words (opcode=18,AA=0,LK=1); target = site+sign_ext26.
        mips32/mips64: scan .text for JAL words (opcode==3); target=(DS_addr&0xF0000000)|imm26<<2.
        Falls back to sequential capstone if NumPy is unavailable.
        """
        if self.arch in ('ppc32', 'ppc64'):
            if _NUMPY_OK:
                self._build_call_graph_ppc(data, binary)
            return

        if self.arch in ('mips32', 'mips64'):
            if _NUMPY_OK:
                self._build_call_graph_mips(data, binary)
            return

        if self.arch in ('sparc', 'sparc64'):
            self._build_call_graph_sparc(data, binary)
            return

        if self.arch in ('parisc', 'parisc64'):
            self._build_call_graph_parisc(data, binary)
            return

        if self.arch in ('s390', 's390x'):
            self._build_call_graph_s390(data, binary)
            return

        if self.arch == 'arm32':
            if _NUMPY_OK:
                self._build_call_graph_arm32(data, binary)
            else:
                self._build_call_graph_sequential(data, binary)
            return

        if self.arch == 'arm64':
            if _NUMPY_OK:
                self._build_call_graph_arm64(data, binary)
            else:
                self._build_call_graph_sequential(data, binary)
            return

        if not _NUMPY_OK:
            self._build_call_graph_sequential(data, binary)
            return

        # Unlinked ELF ET_REL objects/kernel modules AND non-PIC x86_32 ET_DYN DT_TEXTREL
        # shared libraries (e.g. ViaVoice-SDK audfile.so / libvtbnfc31.so) carry placeholder
        # 0xE8/0xE9 disp32 operands (-4) resolved by .rel.text / .rela.text PC32/PLT32
        # relocations. Recover those call edges directly from relocations + symtab/dynsym.
        try:
            ft_str = str(getattr(binary.header, "file_type", ""))
        except Exception:
            ft_str = ""
        is_et_rel = ft_str.endswith(".REL") or ft_str == "REL"
        has_rel_text = False
        if not is_et_rel and self.arch == "x86_32":
            try:
                rt = binary.get_section(".rel.text")
                has_rel_text = rt is not None and int(rt.size) >= 8
            except Exception:
                has_rel_text = False
        if is_et_rel or has_rel_text:
            if self._build_call_graph_et_rel(binary, is_et_rel=is_et_rel):
                return

        text_sec = binary.get_section(".text")
        if not text_sec:
            return

        sec_data = bytes(text_sec.content)
        sec_va = int(text_sec.virtual_address)
        N = len(sec_data)
        if N < 5:
            return

        buf = np.frombuffer(sec_data, dtype=np.uint8)

        # All positions where 0xe8 appears with at least 4 bytes following
        cand_pos = np.where(buf[:-4] == 0xe8)[0]
        if len(cand_pos) == 0:
            self.call_edges = []
            return

        # Extract 4-byte LE displacements at cand_pos + [1,2,3,4]
        idx = cand_pos[:, None] + np.array([1, 2, 3, 4], dtype=np.intp)
        disp_bytes = buf[idx]                                              # (M, 4)
        disp_u32 = (disp_bytes[:, 0].astype(np.uint32)
                    | (disp_bytes[:, 1].astype(np.uint32) << 8)
                    | (disp_bytes[:, 2].astype(np.uint32) << 16)
                    | (disp_bytes[:, 3].astype(np.uint32) << 24))
        disp_i32 = disp_u32.view(np.int32)

        # target_va[i] = sec_va + cand_pos[i] + 5 + disp32[i]
        site_vas    = _va_to_i64(sec_va) + cand_pos.astype(np.int64)
        target_vas  = site_vas + np.int64(5) + disp_i32.astype(np.int64)

        # Filter: target must be a known PLT stub or function entry
        plt_arr  = _va_arr_to_i64(sorted(self.plt.keys())) if self.plt         else np.empty(0, np.int64)
        func_arr = _va_arr_to_i64(self.func_starts)         if self.func_starts else np.empty(0, np.int64)

        valid = np.zeros(len(target_vas), dtype=bool)
        if len(plt_arr):
            hi = np.searchsorted(plt_arr, target_vas)
            hi = np.minimum(hi, len(plt_arr) - 1)
            valid |= plt_arr[hi] == target_vas
        if len(func_arr):
            hi = np.searchsorted(func_arr, target_vas)
            hi = np.minimum(hi, len(func_arr) - 1)
            valid |= func_arr[hi] == target_vas

        site_vas   = site_vas[valid]
        target_vas = target_vas[valid]

        # Owning-function: largest func_start <= site_va (one searchsorted call)
        if len(func_arr) and len(site_vas):
            owner_idx = np.searchsorted(func_arr, site_vas, side='right') - 1
            owner_idx = np.maximum(owner_idx, 0)
            owner_vas = func_arr[owner_idx]
        else:
            owner_vas = site_vas

        # Label targets with PLT name or export name
        va_to_export: Dict[int, str] = {va: nm for nm, va in self.exports.items()}

        edges: List[Tuple[int, int, str]] = []
        for owner_va, target_va in zip(owner_vas.tolist(), target_vas.tolist()):
            label = self.plt.get(target_va, "") or va_to_export.get(target_va, "")
            edges.append((int(owner_va), int(target_va), label))

        self.call_edges = edges

    def _build_call_graph_et_rel(self, binary, *, is_et_rel: bool = True) -> bool:
        """Resolve call edges on ELF ET_REL objects AND non-PIC x86_32 ET_DYN DT_TEXTREL libs.

        Scans .rel.text / .rela.text PC32/PLT32 relocations whose preceding .text
        opcode is 0xE8 (call rel32) or 0xE9 (tail-call jmp rel32), mapping internal
        .text targets to their symbol VAs and external undefined symbols to existing
        PLT stubs or deterministic synthetic PLT entries in ``self.plt``.
        """
        try:
            text_sec = binary.get_section(".text")
        except Exception:
            text_sec = None
        if not text_sec:
            return False

        sec_data = bytes(text_sec.content)
        sec_va = int(text_sec.virtual_address)
        if len(sec_data) < 5:
            return False

        func_starts = self.func_starts
        va_to_export: Dict[int, str] = {va: nm for nm, va in self.exports.items()}
        plt_by_name: Dict[str, int] = {nm: va for va, nm in self.plt.items() if nm}
        is_64 = self.arch in ("x86_64", "arm64", "ppc64", "ppc64le", "s390x", "sparc64", "mips64")
        ext_base = 0xFFFFFFFE00000000 if is_64 else 0xFE000000
        ext_va_by_name: Dict[str, int] = {}

        edges: List[Tuple[int, int, str]] = []
        reloc_sites: Set[int] = set()

        try:
            rels = list(binary.relocations)
        except Exception:
            rels = []

        # On non-PIC ET_DYN DT_TEXTREL (e.g. ViaVoice-SDK i386 .so), LIEF's
        # `binary.relocations` may not tag `.rel.text` entries with `rel.section`,
        # so parse `.rel.text` raw 8-byte Elf32_Rel records directly if needed.
        raw_rel_pairs: List[Tuple[int, str, Optional[int], bool]] = []
        for rel in rels:
            rsec = getattr(rel, "section", None)
            if rsec is not None and getattr(rsec, "name", "") != ".text":
                continue
            rtype = str(getattr(rel, "type", ""))
            if "PC32" not in rtype and "PLT32" not in rtype:
                continue
            rel_addr = int(rel.address)
            if not (sec_va < rel_addr <= sec_va + len(sec_data) - 4):
                continue
            sym = getattr(rel, "symbol", None)
            if sym is None:
                continue
            snm = getattr(sym, "name", "") or ""
            ssec = getattr(sym, "section", None)
            sval = int(getattr(sym, "value", 0))
            in_txt = (ssec is not None and getattr(ssec, "name", "") == ".text") or (
                not is_et_rel and sec_va <= sval < sec_va + len(sec_data)
            )
            raw_rel_pairs.append((rel_addr, snm, sval if in_txt else None, in_txt))

        if not raw_rel_pairs and not is_et_rel and self.arch == "x86_32":
            try:
                rt = binary.get_section(".rel.text")
                dyns = list(binary.dynamic_symbols)
                if rt is not None and dyns:
                    rb = bytes(rt.content)
                    for off in range(0, len(rb) - 7, 8):
                        r_off, r_info = struct.unpack_from("<II", rb, off)
                        r_type = r_info & 0xFF
                        r_sym = r_info >> 8
                        if r_type not in (2, 4):  # R_386_PC32, R_386_PLT32
                            continue
                        if not (sec_va < r_off <= sec_va + len(sec_data) - 4):
                            continue
                        if not (0 <= r_sym < len(dyns)):
                            continue
                        sym = dyns[r_sym]
                        snm = sym.name or ""
                        sval = int(sym.value)
                        in_txt = sec_va <= sval < sec_va + len(sec_data)
                        raw_rel_pairs.append((r_off, snm, sval if in_txt else None, in_txt))
            except Exception:
                pass

        for rel_addr, sym_name, sval, in_txt in raw_rel_pairs:
            rel_off = rel_addr - sec_va
            if rel_off < 1 or rel_off + 4 > len(sec_data):
                continue
            if sec_data[rel_off - 1] not in (0xE8, 0xE9):
                continue

            site_va = sec_va + rel_off - 1
            if func_starts:
                idx = bisect.bisect_right(func_starts, site_va) - 1
                owner_va = func_starts[idx] if idx >= 0 else site_va
            else:
                owner_va = site_va

            if in_txt and sval is not None:
                target_va = (sec_va + sval) if is_et_rel else sval
                label = sym_name or va_to_export.get(target_va, "")
            elif sym_name:
                target_va = plt_by_name.get(sym_name) or self.exports.get(sym_name) or ext_va_by_name.get(sym_name)
                if target_va is None:
                    target_va = ext_base + len(ext_va_by_name) * 4
                    ext_va_by_name[sym_name] = target_va
                    self.plt[target_va] = sym_name
                label = sym_name
            else:
                continue

            reloc_sites.add(site_va)
            edges.append((int(owner_va), int(target_va), label))

        if not edges:
            return False

        # Preserve any non-relocated direct 0xE8 calls (to func_starts or PLT stubs).
        if _NUMPY_OK and (func_starts or self.plt):
            buf = np.frombuffer(sec_data, dtype=np.uint8)
            cand_pos = np.where(buf[:-4] == 0xE8)[0]
            if len(cand_pos):
                idx = cand_pos[:, None] + np.array([1, 2, 3, 4], dtype=np.intp)
                disp_bytes = buf[idx]
                disp_u32 = (
                    disp_bytes[:, 0].astype(np.uint32)
                    | (disp_bytes[:, 1].astype(np.uint32) << 8)
                    | (disp_bytes[:, 2].astype(np.uint32) << 16)
                    | (disp_bytes[:, 3].astype(np.uint32) << 24)
                )
                disp_i32 = disp_u32.view(np.int32)
                site_vas = _va_to_i64(sec_va) + cand_pos.astype(np.int64)
                target_vas = site_vas + np.int64(5) + disp_i32.astype(np.int64)
                valid = np.zeros(len(target_vas), dtype=bool)
                if func_starts:
                    func_arr = _va_arr_to_i64(func_starts)
                    hi = np.minimum(np.searchsorted(func_arr, target_vas), len(func_arr) - 1)
                    valid |= func_arr[hi] == target_vas
                if self.plt:
                    plt_arr = _va_arr_to_i64(sorted(self.plt.keys()))
                    hi = np.minimum(np.searchsorted(plt_arr, target_vas), len(plt_arr) - 1)
                    valid |= plt_arr[hi] == target_vas
                for sv, tv in zip(site_vas[valid].tolist(), target_vas[valid].tolist()):
                    if sv in reloc_sites:
                        continue
                    oi = bisect.bisect_right(func_starts, sv) - 1 if func_starts else -1
                    owner_va = func_starts[oi] if oi >= 0 else sv
                    label = self.plt.get(tv, "") or va_to_export.get(tv, "")
                    edges.append((int(owner_va), int(tv), label))

        self.call_edges = edges
        return True

    def _build_call_graph_ppc(self, data: bytes, binary) -> None:
        """PPC32 BE / PPC64le call graph via numpy BL scan.

        BL encoding (both BE and LE): bits[31:26]=18, AA=0 (bit1), LK=1 (bit0).
        For ppc32 BE: words stored big-endian; use byteswap to decode.
        For ppc64le: words stored little-endian; '<u4' decodes directly.
        Target: insn_va + sign_extend_26(word & 0x03FFFFFC)
        """
        text_sec = binary.get_section(".text")
        if not text_sec:
            return
        sec_data = bytes(text_sec.content)
        sec_va = int(text_sec.virtual_address)
        N = len(sec_data)
        if N < 4:
            return

        # S118-GAP-2A: Unlinked PowerPC ELF ET_REL kernel modules (.ko) and RTOS objects (.o)
        # store call targets in .rela.text R_PPC_REL24 (10) / R_PPC_PLTREL24 (18) /
        # R_PPC_LOCAL24PC (23) relocations on placeholder `bl .+0` / `b .+0` instructions.
        try:
            ft_str = str(getattr(binary.header, "file_type", ""))
        except Exception:
            ft_str = ""
        is_et_rel = ft_str.endswith(".REL") or ft_str == "REL"
        reloc_edges: List[Tuple[int, int, str]] = []
        reloc_sites: Set[int] = set()
        if is_et_rel:
            va_to_exp_rel: Dict[int, str] = {va: nm for nm, va in self.exports.items()}
            ext_base = 0xFFFFFFFE00000000 if self.arch == "ppc64" else 0xFE000000
            ext_va_by_name: Dict[str, int] = {}
            is_be = (self.arch == "ppc32") or (
                hasattr(binary, "header")
                and getattr(binary.header, "identity", None) is not None
                and len(binary.header.identity) > 5
                and binary.header.identity[5] == 2
            )
            w_fmt = ">I" if is_be else "<I"
            try:
                rels = list(binary.relocations)
            except Exception:
                rels = []
            for rel in rels:
                rsec = getattr(rel, "section", None)
                if rsec is None or getattr(rsec, "name", "") != ".text":
                    continue
                rtype = str(getattr(rel, "type", ""))
                if not any(tok in rtype for tok in ("REL24", "PLTREL24", "LOCAL24PC")):
                    continue
                rel_off = int(rel.address) - sec_va
                if rel_off < 0 or rel_off + 4 > N or (rel_off & 3) != 0:
                    continue
                word = struct.unpack_from(w_fmt, sec_data, rel_off)[0]
                if (word >> 26) != 18:  # PowerPC I-form B / BL
                    continue
                sym = getattr(rel, "symbol", None)
                if sym is None:
                    continue
                sym_name = getattr(sym, "name", "") or ""
                sym_sec = getattr(sym, "section", None)
                if sym_sec is not None and getattr(sym_sec, "name", "") == ".text":
                    target_va = sec_va + int(getattr(sym, "value", 0))
                    label = sym_name or va_to_exp_rel.get(target_va, "")
                elif sym_name:
                    target_va = ext_va_by_name.get(sym_name)
                    if target_va is None:
                        target_va = ext_base + len(ext_va_by_name) * 4
                        ext_va_by_name[sym_name] = target_va
                        self.plt[target_va] = sym_name
                    label = sym_name
                else:
                    continue
                site_va = sec_va + rel_off
                reloc_sites.add(site_va)
                reloc_edges.append((site_va, int(target_va), label))

            # S127 (S126-GAP-5): Wind River VxWorks / GCC -mlongcall PPC32/PPC64 ET_REL
            # call edges: `lis rD, sym@ha` (PPC_ADDR16_HA) + `addi/ori rD, rD, sym@l`
            # (PPC_ADDR16_LO) followed within <=16 insns by `mtctr rD` + `bctrl`
            # (or `mtlr rD` + `blrl`).
            ha_relocs: List[Tuple[int, str, object]] = []
            for rel in rels:
                rsec = getattr(rel, "section", None)
                if rsec is None or getattr(rsec, "name", "") != ".text":
                    continue
                rtype = str(getattr(rel, "type", ""))
                if "ADDR16_HA" not in rtype and "ADDR16_HI" not in rtype:
                    continue
                sym = getattr(rel, "symbol", None)
                if sym is None:
                    continue
                sym_name = getattr(sym, "name", "") or ""
                if not sym_name:
                    continue
                sym_sec = getattr(sym, "section", None)
                if sym_sec is not None and getattr(sym_sec, "name", "") != ".text":
                    continue
                insn_off = (int(rel.address) - sec_va) & ~3
                if 0 <= insn_off <= N - 4:
                    ha_relocs.append((insn_off, sym_name, sym))

            seen_longcalls: Set[Tuple[int, str]] = set()
            for insn_off, sym_name, sym in ha_relocs:
                w0 = struct.unpack_from(w_fmt, sec_data, insn_off)[0]
                # lis rD, imm  == addis rD, 0, imm: opcode=15, rA=0
                if (w0 >> 26) != 15 or ((w0 >> 16) & 0x1F) != 0:
                    continue
                reg = (w0 >> 21) & 0x1F
                call_off: Optional[int] = None
                loaded_ctr = False
                loaded_lr = False
                max_scan = min(N - 4, insn_off + 16 * 4)
                for scan_off in range(insn_off + 4, max_scan + 1, 4):
                    sw = struct.unpack_from(w_fmt, sec_data, scan_off)[0]
                    if sw == 0x4E800020:  # blr
                        break
                    # mtctr rS: 0x7C0903A6 with rS in bits 25:21
                    if (sw & 0xFC1FFFFF) == 0x7C0903A6 and ((sw >> 21) & 0x1F) == reg:
                        loaded_ctr = True
                        continue
                    # mtlr rS: 0x7C0803A6 with rS in bits 25:21
                    if (sw & 0xFC1FFFFF) == 0x7C0803A6 and ((sw >> 21) & 0x1F) == reg:
                        loaded_lr = True
                        continue
                    # bctrl (0x4E800421) or tail-call bctr (0x4E800420)
                    if loaded_ctr and sw in (0x4E800421, 0x4E800420):
                        call_off = scan_off
                        break
                    # blrl (0x4E800021)
                    if loaded_lr and sw == 0x4E800021:
                        call_off = scan_off
                        break
                    # Stop if another lis overwrites reg before mtctr/mtlr
                    if not (loaded_ctr or loaded_lr) and (sw >> 26) == 15 and ((sw >> 21) & 0x1F) == reg:
                        break
                if call_off is None:
                    continue
                key = (sec_va + call_off, sym_name)
                if key in seen_longcalls:
                    continue
                seen_longcalls.add(key)
                sym_sec = getattr(sym, "section", None)
                if sym_sec is not None and getattr(sym_sec, "name", "") == ".text":
                    target_va = sec_va + int(getattr(sym, "value", 0))
                    label = sym_name or va_to_exp_rel.get(target_va, "")
                else:
                    target_va = ext_va_by_name.get(sym_name)
                    if target_va is None:
                        target_va = ext_base + len(ext_va_by_name) * 4
                        ext_va_by_name[sym_name] = target_va
                        self.plt[target_va] = sym_name
                    label = sym_name
                site_va = sec_va + call_off
                reloc_sites.add(site_va)
                reloc_edges.append((site_va, int(target_va), label))

        word_count = N // 4
        if self.arch == 'ppc32':
            # Big-endian: each 4-byte chunk read as big-endian uint32
            words = np.frombuffer(sec_data[:word_count * 4], dtype=np.dtype('>u4')).astype(np.uint32)
        elif self.arch == 'ppc64':
            # ppc64 BE (ELFv1) stores words big-endian; ppc64le (ELFv2) stores little-endian.
            # Detect from the ELF header (byte 5: 1=LE, 2=BE).
            _ppc64_be = (hasattr(binary, 'header') and
                         getattr(binary.header, 'identity', None) is not None and
                         len(binary.header.identity) > 5 and
                         binary.header.identity[5] == 2)
            if _ppc64_be:
                words = np.frombuffer(sec_data[:word_count * 4], dtype=np.dtype('>u4')).astype(np.uint32)
            else:
                words = np.frombuffer(sec_data[:word_count * 4], dtype=np.dtype('<u4'))
        else:
            words = np.frombuffer(sec_data[:word_count * 4], dtype=np.dtype('<u4'))

        # ppc64le far-call stub detection (XLC-GAP-007).
        # The linker emits far-call stubs for calls whose TOC offset exceeds 16-bit range.
        # These stubs don't start with mflr so they're absent from func_starts, but BL
        # instructions target them. Two patterns — detect both, add their VAs to the
        # valid-target set so those BL edges aren't silently dropped.
        stub_vas: List[int] = []
        if self.arch == 'ppc64' and word_count >= 4:
            MTCTR_R12 = np.uint32(0x7D8903A6)
            BCTR      = np.uint32(0x4E800420)
            mtctr_pos = np.where(words == MTCTR_R12)[0]
            # Keep only mtctr positions where bctr follows immediately
            valid_bctr = (mtctr_pos + 1 < word_count) & (words[mtctr_pos + 1] == BCTR)
            bp = mtctr_pos[valid_bctr]  # bctr_pairs: indices where mtctr,bctr appear

            # Pattern A: addis r12,r2,HI | ld r12,LO(r12) | mtctr r12 | bctr
            #   addis r12,r2: opcode=15, RT=r12, RA=r2 → upper16=0x3D82
            #   ld r12,X(r12): opcode=58, RT=r12, RA=r12 → upper16=0xE98C
            a_sel = (bp >= 2) & \
                    ((words[bp - 2] & np.uint32(0xFFFF0000)) == np.uint32(0x3D820000)) & \
                    ((words[bp - 1] & np.uint32(0xFFFF0000)) == np.uint32(0xE98C0000))
            stub_a = bp[a_sel] - 2  # stub starts at addis instruction

            # Pattern B: addi r2,r2,X | addis r2,r2,X | ld r12,Y(r2) | addi/addic r3,r3,X | mtctr | bctr
            # C++ vtable thunks that also restore the caller's TOC and adjust `this` (r3).
            #   addi r2,r2: opcode=14, RT=r2, RA=r2 → upper16=0x3842
            #   addis r2,r2: opcode=15, RT=r2, RA=r2 → upper16=0x3C42
            #   ld r12,X(r2): opcode=58, RT=r12, RA=r2 → upper16=0xE982
            #   addi/addic r3,r3: upper16 in {0x3863, 0x3063}
            b_mask_addi_r3 = (
                ((words[np.maximum(bp - 1, 0)] & np.uint32(0xFFFF0000)) == np.uint32(0x38630000)) |
                ((words[np.maximum(bp - 1, 0)] & np.uint32(0xFFFF0000)) == np.uint32(0x30630000))
            )
            b_sel = (bp >= 4) & \
                    ((words[bp - 4] & np.uint32(0xFFFF0000)) == np.uint32(0x38420000)) & \
                    ((words[bp - 3] & np.uint32(0xFFFF0000)) == np.uint32(0x3C420000)) & \
                    ((words[bp - 2] & np.uint32(0xFFFF0000)) == np.uint32(0xE9820000)) & \
                    b_mask_addi_r3
            stub_b = bp[b_sel] - 4  # stub starts at addi r2 instruction

            # Collect all stub start VAs (deduplicated, sorted)
            if len(stub_a) or len(stub_b):
                all_stubs = np.unique(np.concatenate([stub_a, stub_b]) if len(stub_a) and len(stub_b)
                                      else (stub_a if len(stub_a) else stub_b))
                stub_vas = (_va_to_i64(sec_va) + all_stubs.astype(np.int64)).tolist()

        # BL: opcode=18 (bits 31:26), AA=0 (bit 1), LK=1 (bit 0)
        bl_idx = np.where(((words >> 26) == 18) & ((words & 3) == 1))[0]
        if len(bl_idx) == 0 and not reloc_edges:
            self.call_edges = []
            return

        insn_vas = _va_to_i64(sec_va) + bl_idx.astype(np.int64) * 4

        # Extract 26-bit signed branch offset: bits [25:2] of instruction word
        # Sign-extend from bit 25: shift to bit 31 then arithmetic-right-shift back
        raw26 = (words[bl_idx] & np.uint32(0x03FFFFFC)).astype(np.int32)
        signed_offset = (raw26 << 6) >> 6

        target_vas = insn_vas + signed_offset.astype(np.int64)

        plt_arr  = _va_arr_to_i64(sorted(self.plt.keys())) if self.plt         else np.empty(0, np.int64)
        func_arr = _va_arr_to_i64(self.func_starts)         if self.func_starts else np.empty(0, np.int64)
        stub_arr = np.array(sorted(stub_vas), dtype=np.int64) if stub_vas else np.empty(0, np.int64)

        valid = np.zeros(len(target_vas), dtype=bool)
        if len(plt_arr):
            hi = np.searchsorted(plt_arr, target_vas)
            hi = np.minimum(hi, len(plt_arr) - 1)
            valid |= plt_arr[hi] == target_vas
        if len(func_arr):
            hi = np.searchsorted(func_arr, target_vas)
            hi = np.minimum(hi, len(func_arr) - 1)
            valid |= func_arr[hi] == target_vas
        if len(stub_arr):
            hi = np.searchsorted(stub_arr, target_vas)
            hi = np.minimum(hi, len(stub_arr) - 1)
            valid |= stub_arr[hi] == target_vas

        insn_vas   = insn_vas[valid]
        target_vas = target_vas[valid]

        if len(func_arr) and len(insn_vas):
            owner_idx = np.searchsorted(func_arr, insn_vas, side='right') - 1
            owner_idx = np.maximum(owner_idx, 0)
            owner_vas = func_arr[owner_idx]
        else:
            owner_vas = insn_vas

        va_to_export: Dict[int, str] = {va: nm for nm, va in self.exports.items()}
        edges: List[Tuple[int, int, str]] = []
        if reloc_edges:
            for site_va, target_va, label in reloc_edges:
                if self.func_starts:
                    oi = bisect.bisect_right(self.func_starts, site_va) - 1
                    owner_va = self.func_starts[oi] if oi >= 0 else site_va
                else:
                    owner_va = site_va
                edges.append((int(owner_va), int(target_va), label))
        for site_va, owner_va, target_va in zip(insn_vas.tolist(), owner_vas.tolist(), target_vas.tolist()):
            if site_va in reloc_sites:
                continue
            if is_et_rel and target_va == site_va:
                continue
            label = self.plt.get(target_va, "") or va_to_export.get(target_va, "")
            edges.append((int(owner_va), int(target_va), label))

        self.call_edges = edges

    def _build_call_graph_arm32(self, data: bytes, binary) -> None:
        """ARM32 and Thumb-2 call graph via vectorized ARM BL/BLX + Thumb-2 BL/BLX scan."""
        text_sec = binary.get_section(".text")
        if not text_sec:
            return
        sec_data = bytes(text_sec.content)
        sec_va = int(text_sec.virtual_address)
        N = len(sec_data)
        if N < 4:
            return

        plt_arr = _va_arr_to_i64(sorted(self.plt.keys())) if self.plt else np.empty(0, np.int64)
        func_arr = _va_arr_to_i64(self.func_starts) if self.func_starts else np.empty(0, np.int64)
        va_to_export: Dict[int, str] = {va: nm for nm, va in self.exports.items()}
        edges: List[Tuple[int, int, str]] = []

        def _append_valid(insn_vas_arr, target_vas_arr) -> None:
            if len(target_vas_arr) == 0:
                return
            valid = np.zeros(len(target_vas_arr), dtype=bool)
            if len(plt_arr):
                hi = np.minimum(np.searchsorted(plt_arr, target_vas_arr), len(plt_arr) - 1)
                valid |= plt_arr[hi] == target_vas_arr
            if len(func_arr):
                hi = np.minimum(np.searchsorted(func_arr, target_vas_arr), len(func_arr) - 1)
                valid |= func_arr[hi] == target_vas_arr
            if not np.any(valid):
                return
            iv = insn_vas_arr[valid]
            tv = target_vas_arr[valid]
            if len(func_arr):
                owner_idx = np.maximum(np.searchsorted(func_arr, iv, side='right') - 1, 0)
                ov = func_arr[owner_idx]
            else:
                ov = iv
            for owner_va, target_va in zip(ov.tolist(), tv.tolist()):
                label = self.plt.get(target_va, "") or va_to_export.get(target_va, "")
                edges.append((int(owner_va), int(target_va), label))

        # Pass 1: 32-bit ARM BL (0xEB) / BLX (0xFA) when binary contains ARM-mode functions
        mostly_thumb = bool(self.thumb_funcs) and len(self.thumb_funcs) * 2 >= max(1, len(self.func_starts))
        if not mostly_thumb:
            buf = np.frombuffer(sec_data, dtype=np.uint8)
            word_count = N // 4
            msb = buf[3 : word_count * 4 : 4]
            bl_word_idx = np.where((msb == 0xEB) | (msb == 0xFA))[0]
            if len(bl_word_idx) > 0:
                byte_off = bl_word_idx * 4
                b0 = buf[byte_off].astype(np.uint32)
                b1 = buf[byte_off + 1].astype(np.uint32)
                b2 = buf[byte_off + 2].astype(np.uint32)
                words = b0 | (b1 << 8) | (b2 << 16) | (msb[bl_word_idx].astype(np.uint32) << 24)
                imm24 = words & np.uint32(0xFFFFFF)
                sign_bit = np.uint32(0x800000)
                fill = np.uint32(0xFF000000)
                imm_i32 = np.where(imm24 & sign_bit, (imm24 | fill).view(np.int32), imm24.astype(np.int32))
                insn_vas = _va_to_i64(sec_va) + byte_off.astype(np.int64)
                target_vas = insn_vas + np.int64(8) + imm_i32.astype(np.int64) * 4
                _append_valid(insn_vas, target_vas)

        # Pass 2: Vectorized Thumb-2 32-bit BL (T1) and BLX (T2) scan
        if self.thumb_funcs:
            hw = np.frombuffer(sec_data[: (N // 2) * 2], dtype="<u2")
            if len(hw) >= 2:
                hw1_a = hw[:-1]
                hw2_a = hw[1:]
                pref_ok = (hw1_a & np.uint16(0xF800)) == np.uint16(0xF000)
                is_bl = pref_ok & ((hw2_a & np.uint16(0xD000)) == np.uint16(0xD000))
                is_blx = pref_ok & ((hw2_a & np.uint16(0xD001)) == np.uint16(0xC000))
                for mask_arr, is_x in ((is_bl, False), (is_blx, True)):
                    pos = np.nonzero(mask_arr)[0]
                    if len(pos) == 0:
                        continue
                    h1 = hw1_a[pos].astype(np.int64)
                    h2 = hw2_a[pos].astype(np.int64)
                    S = (h1 >> 10) & 1
                    J1 = (h2 >> 13) & 1
                    J2 = (h2 >> 11) & 1
                    I1 = (~(J1 ^ S)) & 1
                    I2 = (~(J2 ^ S)) & 1
                    if is_x:
                        imm = (S << 24) | (I1 << 23) | (I2 << 22) | ((h1 & 0x3FF) << 12) | ((h2 & 0x7FE) << 1)
                    else:
                        imm = (S << 24) | (I1 << 23) | (I2 << 22) | ((h1 & 0x3FF) << 12) | ((h2 & 0x7FF) << 1)
                    imm = np.where(imm >= 0x01000000, imm - 0x02000000, imm)
                    iv = _va_to_i64(sec_va) + (pos.astype(np.int64) << 1)
                    if is_x:
                        tv = ((iv + np.int64(4)) & np.int64(~3)) + imm
                    else:
                        tv = iv + np.int64(4) + imm
                    _append_valid(iv, tv)

        self.call_edges = edges

    def _build_call_graph_arm64(self, data: bytes, binary) -> None:
        """AArch64 call graph via vectorized BL scan.

        BL encoding (AArch64, little-endian):
          bits 31:26 = 100101; byte[3] of 4-byte LE word ∈ {0x94, 0x95, 0x96, 0x97}.
          imm26 = word[25:0]; target = insn_va + sign_extend(imm26, 26) * 4.
          No pipeline PC adjustment (ARM32 uses +8; ARM64 does not).
        All instructions are 4-byte aligned — word boundaries only.
        """
        text_sec = binary.get_section(".text")
        if not text_sec:
            return
        sec_data = bytes(text_sec.content)
        sec_va = int(text_sec.virtual_address)
        N = len(sec_data)
        if N < 4:
            return

        buf = np.frombuffer(sec_data, dtype=np.uint8)
        word_count = N // 4
        # MSByte of each 4-byte-aligned word (index 3, 7, 11, ...)
        msb = buf[3: word_count * 4: 4]
        # BL top 6 bits = 100101 → byte[3] ∈ {0x94, 0x95, 0x96, 0x97}
        bl_word_idx = np.where(
            (msb == 0x94) | (msb == 0x95) | (msb == 0x96) | (msb == 0x97)
        )[0]
        if len(bl_word_idx) == 0:
            self.call_edges = []
            return

        byte_off = bl_word_idx * 4
        b0 = buf[byte_off    ].astype(np.uint32)
        b1 = buf[byte_off + 1].astype(np.uint32)
        b2 = buf[byte_off + 2].astype(np.uint32)
        words = b0 | (b1 << 8) | (b2 << 16) | (msb[bl_word_idx].astype(np.uint32) << 24)

        imm26 = words & np.uint32(0x3FFFFFF)
        # Sign-extend 26-bit to 32-bit signed
        sign_bit = np.uint32(0x2000000)
        fill = np.uint32(0xFC000000)
        imm_i32 = np.where(
            imm26 & sign_bit,
            (imm26 | fill).view(np.int32),
            imm26.astype(np.int32),
        )

        insn_vas = _va_to_i64(sec_va) + byte_off.astype(np.int64)
        # ARM64: target = insn_va + imm26_signed * 4 (no +8 pipeline adjustment)
        target_vas = insn_vas + imm_i32.astype(np.int64) * 4

        plt_arr  = _va_arr_to_i64(sorted(self.plt.keys())) if self.plt         else np.empty(0, np.int64)
        func_arr = _va_arr_to_i64(self.func_starts)         if self.func_starts else np.empty(0, np.int64)

        valid = np.zeros(len(target_vas), dtype=bool)
        if len(plt_arr):
            hi = np.searchsorted(plt_arr, target_vas)
            hi = np.minimum(hi, len(plt_arr) - 1)
            valid |= plt_arr[hi] == target_vas
        if len(func_arr):
            hi = np.searchsorted(func_arr, target_vas)
            hi = np.minimum(hi, len(func_arr) - 1)
            valid |= func_arr[hi] == target_vas

        insn_vas   = insn_vas[valid]
        target_vas = target_vas[valid]

        if len(func_arr) and len(insn_vas):
            owner_idx = np.searchsorted(func_arr, insn_vas, side='right') - 1
            owner_idx = np.maximum(owner_idx, 0)
            owner_vas = func_arr[owner_idx]
        else:
            owner_vas = insn_vas

        va_to_export: Dict[int, str] = {va: nm for nm, va in self.exports.items()}
        edges: List[Tuple[int, int, str]] = []
        for owner_va, target_va in zip(owner_vas.tolist(), target_vas.tolist()):
            label = self.plt.get(target_va, "") or va_to_export.get(target_va, "")
            edges.append((int(owner_va), int(target_va), label))

        self.call_edges = edges

    def _build_call_graph_mips(self, data: bytes, binary) -> None:
        """MIPS32/64 call graph via JAL and LW-$t9/$gp + JALR-$t9 vectorized scan.

        Two calling conventions:

        1. JAL (opcode=3, bits 31:26): non-PIC direct call.
           target = (DS_PC & 0xF0000000) | (imm26 << 2).

        2. LW $t9, N($gp) + JALR $t9 (O32 ABI PIC, standard for ET_EXEC firmware):
           Encoding: bits 31:16 = 0x8F99 (BE) — opcode=LW, rs=$gp(28), rt=$t9(25).
           imm16 = signed offset from $gp; GOT entry at ($gp + imm16) holds callee VA.
           $gp fixed for ET_EXEC binaries; read from .reginfo offset 20.

        ELF identity byte 5 == 2 → big-endian (standard for MIPS32 firmware).

        Gap: MIPS-GAP-001. Prior implementation was JAL-only; ET_EXEC O32 PIC binaries
        use exclusively LW+JALR (0 JAL instructions), yielding 0 call edges.
        """
        text_sec = binary.get_section(".text")
        if not text_sec:
            return
        sec_data = bytes(text_sec.content)
        sec_va   = int(text_sec.virtual_address)
        N = len(sec_data)
        if N < 4:
            return

        big_endian = data[5] == 2 if len(data) > 5 else True
        buf        = np.frombuffer(sec_data, dtype=np.uint8)
        word_count = N // 4
        idx4       = np.arange(word_count, dtype=np.int64) * 4

        if big_endian:
            words = (buf[idx4    ].astype(np.uint32) << 24
                   | buf[idx4 + 1].astype(np.uint32) << 16
                   | buf[idx4 + 2].astype(np.uint32) << 8
                   | buf[idx4 + 3].astype(np.uint32))
        else:
            words = (buf[idx4    ].astype(np.uint32)
                   | buf[idx4 + 1].astype(np.uint32) << 8
                   | buf[idx4 + 2].astype(np.uint32) << 16
                   | buf[idx4 + 3].astype(np.uint32) << 24)

        plt_arr      = _va_arr_to_i64(sorted(self.plt.keys())) if self.plt         else np.empty(0, np.int64)
        func_arr     = _va_arr_to_i64(self.func_starts)         if self.func_starts else np.empty(0, np.int64)
        va_to_export: Dict[int, str] = {va: nm for nm, va in self.exports.items()}
        edges: List[Tuple[int, int, str]] = []

        def _valid_targets(tgt: np.ndarray) -> np.ndarray:
            mask = np.zeros(len(tgt), dtype=bool)
            if len(plt_arr):
                hi = np.minimum(np.searchsorted(plt_arr, tgt), len(plt_arr) - 1)
                mask |= plt_arr[hi] == tgt
            if len(func_arr):
                hi = np.minimum(np.searchsorted(func_arr, tgt), len(func_arr) - 1)
                mask |= func_arr[hi] == tgt
            return mask

        def _attr_edges(insn_v: np.ndarray, tgt_v: np.ndarray) -> None:
            if not len(insn_v):
                return
            if len(func_arr):
                oi = np.maximum(np.searchsorted(func_arr, insn_v, side='right') - 1, 0)
                owners = func_arr[oi]
            else:
                owners = insn_v
            for owner_va, target_va in zip(owners.tolist(), tgt_v.tolist()):
                label = self.plt.get(target_va, "") or va_to_export.get(target_va, "")
                edges.append((int(owner_va), int(target_va), label))

        # --- JAL scan ---
        jal_idx = np.where((words >> 26) == np.uint32(3))[0]
        if len(jal_idx):
            instr_index = words[jal_idx] & np.uint32(0x03FFFFFF)
            insn_v      = _va_to_i64(sec_va) + jal_idx.astype(np.int64) * 4
            ds_addr     = insn_v + np.int64(4)
            tgt_v       = (ds_addr & np.int64(0xF0000000)) | (instr_index.astype(np.int64) << 2)
            valid       = _valid_targets(tgt_v)
            _attr_edges(insn_v[valid], tgt_v[valid])

        # --- LW $t9, N($gp) scan (O32 ABI PIC and MIPS N32 IRIX) ---
        # LW $t9, N($gp): upper halfword bits 31:16 = (opcode=LW<<10)|(rs=$gp<<5)|(rt=$t9)
        # = (0x23<<10)|(0x1C<<5)|0x19 = 0x8C00|0x0380|0x0019 = 0x8F99
        got_sec  = binary.get_section(".got")
        reginfo  = binary.get_section(".reginfo")
        if got_sec and reginfo:
            ri_data = bytes(reginfo.content)
            if len(ri_data) >= 24:
                gp_val = int(struct.unpack_from('>I' if big_endian else '<I', ri_data, 20)[0])
            else:
                gp_val = 0
            if gp_val:
                got_data  = bytes(got_sec.content)
                got_va    = int(got_sec.virtual_address)
                got_count = len(got_data) // 4
                endian_ch = '>' if big_endian else '<'
                got_entries = np.array(
                    struct.unpack(endian_ch + 'I' * got_count, got_data[:got_count * 4]),
                    dtype=np.int64,
                )

                if big_endian:
                    # bytes 0,1 of each 4-byte word hold bits 31:16
                    hi16 = (buf[idx4].astype(np.uint16) << 8
                           | buf[idx4 + 1].astype(np.uint16))
                    raw_imm_u = (buf[idx4 + 2].astype(np.uint16) << 8
                                | buf[idx4 + 3].astype(np.uint16))
                else:
                    # bytes 3,2 hold bits 31:16; bytes 1,0 hold bits 15:0
                    hi16 = (buf[idx4 + 3].astype(np.uint16) << 8
                           | buf[idx4 + 2].astype(np.uint16))
                    raw_imm_u = (buf[idx4 + 1].astype(np.uint16) << 8
                                | buf[idx4    ].astype(np.uint16))

                lw_t9_idx = np.where(hi16 == np.uint16(0x8F99))[0]
                if len(lw_t9_idx):
                    imm_u     = raw_imm_u[lw_t9_idx]
                    # sign-extend uint16 → int64 via int16 view
                    imm16     = imm_u.view(np.int16).astype(np.int64)
                    got_e_vas = np.int64(gp_val) + imm16
                    got_idx_a = (got_e_vas - np.int64(got_va)) // 4
                    in_got    = (got_idx_a >= 0) & (got_idx_a < got_count)

                    if np.any(in_got):
                        sel       = np.where(in_got)[0]
                        tgt_v_lw  = got_entries[got_idx_a[sel]]
                        insn_v_lw = _va_to_i64(sec_va) + lw_t9_idx[sel].astype(np.int64) * 4
                        valid_lw  = _valid_targets(tgt_v_lw)
                        _attr_edges(insn_v_lw[valid_lw], tgt_v_lw[valid_lw])

                        # IRIX MIPS N32 fallback: static GOT holds RLD resolver stubs,
                        # not PLT VAs, so the GOT-value path above misses external calls.
                        # Run this for any LW instruction not matched by GOT value to
                        # cover both IRIX (all external calls missed) and Linux MIPS
                        # (internal-ptr calls found by GOT, external PLT calls missed).
                        if hasattr(binary, 'dynamic_entries'):
                            local_gotno_v = None
                            gotsym_v = None
                            for tag in binary.dynamic_entries:
                                ts = str(tag.tag)
                                if 'LOCAL_GOTNO' in ts:
                                    local_gotno_v = int(tag.value)
                                elif 'GOTSYM' in ts:
                                    gotsym_v = int(tag.value)
                            if local_gotno_v is not None and gotsym_v is not None:
                                plt_name_to_va: Dict[str, int] = {n: va for va, n in self.plt.items()}
                                gp_off_to_plt: Dict[int, int] = {}
                                if hasattr(binary, 'dynamic_symbols'):
                                    for sym_idx, sym in enumerate(binary.dynamic_symbols):
                                        if sym_idx < gotsym_v:
                                            continue
                                        nm = str(sym.name)
                                        plt_va = plt_name_to_va.get(nm)
                                        if plt_va is None:
                                            continue
                                        got_idx_d = local_gotno_v + (sym_idx - gotsym_v)
                                        entry_va = got_va + got_idx_d * 4
                                        gp_off = entry_va - gp_val
                                        if -0x8000 <= gp_off <= 0x7FFF:
                                            gp_off_to_plt[gp_off] = plt_va
                                if gp_off_to_plt:
                                    # Only emit edges for LW instructions not already
                                    # resolved via GOT value (avoid duplicates).
                                    already_resolved = set(zip(
                                        (insn_v_lw[valid_lw]).tolist(),
                                        (tgt_v_lw[valid_lw]).tolist(),
                                    ))
                                    imm16_list = imm16.tolist()
                                    insn_v_arr = _va_to_i64(sec_va) + lw_t9_idx.astype(np.int64) * 4
                                    insn_list  = insn_v_arr.tolist()
                                    for off, insn_va in zip(imm16_list, insn_list):
                                        plt_va = gp_off_to_plt.get(int(off))
                                        if plt_va is None:
                                            continue
                                        if (int(insn_va), plt_va) in already_resolved:
                                            continue
                                        label = self.plt.get(plt_va, "")
                                        if len(func_arr):
                                            oi = max(0, int(np.searchsorted(func_arr, insn_va, side='right')) - 1)
                                            owner = int(func_arr[oi])
                                        else:
                                            owner = int(insn_va)
                                        edges.append((owner, plt_va, label))

        self.call_edges = edges

    def _build_call_graph_sequential(self, data: bytes, binary) -> None:
        """Sequential capstone fallback for _build_call_graph (NumPy unavailable)."""
        import capstone

        text_sec = binary.get_section(".text")
        if not text_sec:
            return

        sec_data = bytes(text_sec.content)
        sec_va   = text_sec.virtual_address

        if self.arch == 'arm32':
            cs = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM)
            call_mnems = {'bl', 'blx'}
        elif self.arch == 'arm64':
            cs = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM)
            call_mnems = {'bl'}
        else:
            cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
            call_mnems = {'call'}
        cs.detail = False

        edges: List[Tuple[int, int, str]] = []
        va_to_export: Dict[int, str] = {va: nm for nm, va in self.exports.items()}

        for insn in cs.disasm(sec_data, sec_va):
            if insn.mnemonic.lower().split('.')[0] not in call_mnems:
                continue
            try:
                target = int(insn.op_str.strip().lstrip('#'), 16)
            except ValueError:
                continue
            label = self.plt.get(target, "") or va_to_export.get(target, "")
            owner = self.func_containing(insn.address) or insn.address
            edges.append((owner, target, label))

        self.call_edges = edges

    def _build_string_xref_index(self, data: bytes, binary) -> None:
        """Build string xref index.

        x86_64: vectorized RIP-relative 32-bit displacement scan.
        arm64:  vectorized ADRP+ADD instruction-pair scan.
        x86_32 (i386): vectorized absolute 4-byte LE immediate scan.
        arm32: capstone LDR [PC, #off] literal pool scan per function.
        """
        if self.arch == 'arm32':
            self._build_string_xref_index_arm32(data, binary)
            return
        if self.arch == 'x86_32':
            self._build_string_xref_index_x86_32()
            return
        if self.arch == 'arm64':
            if _NUMPY_OK:
                self._build_string_xref_index_arm64(data, binary)
            return
        if self.arch in ('sparc', 'sparc64', 'parisc', 'parisc64'):
            return
        if self.arch in ('s390', 's390x'):
            self._build_string_xref_index_s390(data, binary)
            return
        if not _NUMPY_OK:
            return

        text_sec = binary.get_section(".text")
        if not text_sec and self.arch in ('ppc64', 'ppc32'):
            self._build_string_xref_index_ppc64(data, binary)
            return
        if not text_sec:
            return

        text_data = bytes(text_sec.content)
        text_va = int(text_sec.virtual_address)
        N = len(text_data)
        if N < 4 or not self.strings:
            return

        str_va_arr = _va_arr_to_i64(sorted(self.strings.keys()))

        # Build 4-byte LE windows at every byte offset using stride tricks
        from numpy.lib.stride_tricks import as_strided
        buf_u8 = np.frombuffer(text_data, dtype=np.uint8)
        end = N - 3
        windows = as_strided(buf_u8, shape=(end, 4), strides=(1, 1))

        # Combine bytes into uint32 LE, then reinterpret as signed int32
        disp_u32 = (windows[:, 0].astype(np.uint32)
                    | (windows[:, 1].astype(np.uint32) << 8)
                    | (windows[:, 2].astype(np.uint32) << 16)
                    | (windows[:, 3].astype(np.uint32) << 24))
        disp_i32 = disp_u32.view(np.int32)

        # target_va[p] = text_va + p + 4 + disp32[p]
        positions = np.arange(end, dtype=np.int64)
        target_vas = _va_to_i64(text_va) + positions + np.int64(4) + disp_i32.astype(np.int64)

        # Binary-search for string VA matches
        hits = np.searchsorted(str_va_arr, target_vas)
        clipped = np.minimum(hits, len(str_va_arr) - 1)
        valid = str_va_arr[clipped] == target_vas

        hit_pos = positions[valid].tolist()
        hit_svas = target_vas[valid].tolist()

        str_xref: Dict[int, List[int]] = {}
        func_str: Dict[int, List[int]] = {}

        for pos, sva in zip(hit_pos, hit_svas):
            code_va = text_va + int(pos)
            sva = int(sva)
            fva = self.func_containing(code_va)
            if fva is None:
                continue
            str_xref.setdefault(sva, []).append(code_va)
            func_str.setdefault(fva, []).append(sva)

        # Deduplicate per-func string lists
        self._str_xref_idx = str_xref
        self._func_str_idx = {k: list(dict.fromkeys(v)) for k, v in func_str.items()}

    def _build_string_xref_index_arm64(self, data: bytes, binary) -> None:
        """AArch64 string xref index via vectorized non-adjacent ADRP+ADD scan (gap 1..8)."""
        from ablation.analyzers.macho_loader import scan_arm64_adrp_add_string_xrefs

        text_sec = binary.get_section(".text")
        if not text_sec or not self.strings:
            return
        sec_data = bytes(text_sec.content)
        sec_va = int(text_sec.virtual_address)
        str_xref, func_str = scan_arm64_adrp_add_string_xrefs(
            sec_data, sec_va, self.strings, self.func_starts, max_gap=8
        )
        self._str_xref_idx = str_xref
        self._func_str_idx = func_str

    def _build_string_xref_index_x86_32(self) -> None:
        """i386 absolute-address string xref via I386AbsoluteXrefScanner."""
        from ablation.analyzers.i386_absolute_xref_scanner import I386AbsoluteXrefScanner
        scanner = I386AbsoluteXrefScanner(self.path, ctx=self)
        scanner.inject(self)

    def _build_string_xref_index_arm32(self, data: bytes, binary) -> None:
        """ARM32 / Thumb-2 string xref via direct literal-pool LDR and PIE (LDR + ADD rN, pc).

        Handles:
          1. Absolute literal-pool loads: ``ldr rN, [pc, #disp]`` where ``*pool_va`` is a string VA.
          2. Thumb-2 / ARM32 PIE PIC loads: ``ldr rN, [pc, #disp]`` followed within 1..8 insns by
             ``add rN, pc`` -> ``target_va = (add_va + (4 if thumb else 8) + signed32(*pool_va)) & 0xFFFFFFFF``.
        """
        import bisect

        text_sec = binary.get_section('.text')
        if not text_sec or not self.strings:
            return

        text_data = bytes(text_sec.content)
        text_va = int(text_sec.virtual_address)
        n_text = len(text_data)
        str_va_set = set(self.strings.keys())

        sec_map: List[Tuple[int, int, bytes]] = []
        for sn in ('.text', '.rodata', '.data', '.data.rel.ro'):
            try:
                sec = binary.get_section(sn)
                if sec and sec.size > 0:
                    sc = bytes(sec.content)
                    sv = int(sec.virtual_address)
                    sec_map.append((sv, sv + len(sc), sc))
            except Exception:
                pass

        def _read_word(va: int) -> Optional[int]:
            for sv, ev, sc in sec_map:
                off = va - sv
                if 0 <= off <= len(sc) - 4:
                    return struct.unpack_from('<I', sc, off)[0]
            return None

        str_xref: Dict[int, List[int]] = {}
        func_str: Dict[int, List[int]] = {}
        sorted_starts = self.func_starts or [text_va]

        def _record(code_va: int, sva: int) -> None:
            fi = bisect.bisect_right(sorted_starts, code_va) - 1
            if fi < 0:
                return
            fva = sorted_starts[fi]
            str_xref.setdefault(sva, []).append(code_va)
            func_str.setdefault(fva, []).append(sva)

        # Fast vectorized Thumb-16 LDR rT, [PC, #imm8*4] (0x4800..0x4FFF) + ADD rT, PC (0x4478..0x447F)
        mostly_thumb = bool(self.thumb_funcs) and len(self.thumb_funcs) * 2 >= max(1, len(sorted_starts))
        if mostly_thumb and n_text >= 8:
            hw = np.frombuffer(text_data[: (n_text // 2) * 2], dtype="<u2")
            n_hw = len(hw)
            ldr16_pos = np.nonzero((hw & np.uint16(0xF800)) == np.uint16(0x4800))[0]
            for pi in ldr16_pos.tolist():
                w = int(hw[pi])
                rt = (w >> 8) & 0x7
                imm = (w & 0xFF) << 2
                insn_va = text_va + pi * 2
                pool_va = ((insn_va + 4) & ~3) + imm
                val = _read_word(pool_va)
                if val is None:
                    continue
                if val in str_va_set:
                    _record(insn_va, val)
                    continue
                # Check next 1..10 halfwords for Thumb-16 ``add rT, pc`` (encoding: 0x4478 | rt)
                sval = val - 0x100000000 if (val & 0x80000000) else val
                add_pc_enc = 0x4478 | rt
                limit = min(n_hw, pi + 12)
                for j in range(pi + 1, limit):
                    hj = int(hw[j])
                    if hj == add_pc_enc:
                        add_va = text_va + j * 2
                        target = (add_va + 4 + sval) & 0xFFFFFFFF
                        if target in str_va_set:
                            _record(add_va, target)
                        break
                    # Stop if another Thumb-16 LDR overwrites rt
                    if (hj & 0xF800) == 0x4800 and ((hj >> 8) & 0x7) == rt:
                        break
            # Also check Thumb-32 LDR.W rT, [PC, +/-imm12] (hw0: 0xF8DF / 0xF85F) + ADD rT, PC
            ldr32_pos = np.nonzero((hw[:-1] == np.uint16(0xF8DF)) | (hw[:-1] == np.uint16(0xF85F)))[0]
            for pi in ldr32_pos.tolist():
                h0 = int(hw[pi])
                h1 = int(hw[pi + 1])
                rt = (h1 >> 12) & 0xF
                imm12 = h1 & 0xFFF
                insn_va = text_va + pi * 2
                base_pc = (insn_va + 4) & ~3
                pool_va = base_pc + imm12 if h0 == 0xF8DF else base_pc - imm12
                val = _read_word(pool_va)
                if val is None:
                    continue
                if val in str_va_set:
                    _record(insn_va, val)
                    continue
                sval = val - 0x100000000 if (val & 0x80000000) else val
                # Thumb-16 add rT, pc: bit 7 = rt[3], bits 2:0 = rt[2:0] -> 0x4478 | ((rt & 8) << 4) | (rt & 7)
                add_pc_enc = 0x4478 | ((rt & 8) << 4) | (rt & 7)
                limit = min(n_hw, pi + 14)
                for j in range(pi + 2, limit):
                    if int(hw[j]) == add_pc_enc:
                        add_va = text_va + j * 2
                        target = (add_va + 4 + sval) & 0xFFFFFFFF
                        if target in str_va_set:
                            _record(add_va, target)
                        break
        else:
            import capstone
            from capstone import arm as C_ARM

            cs_arm = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM)
            cs_arm.detail = True
            cs_arm.skipdata = True
            cs_thumb = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_THUMB)
            cs_thumb.detail = True
            cs_thumb.skipdata = True

            for i, fva in enumerate(sorted_starts):
                end_va = sorted_starts[i + 1] if i + 1 < len(sorted_starts) else text_va + n_text
                is_thumb = fva in self.thumb_funcs
                func_size = min(end_va - fva, 4096)
                if func_size <= 0:
                    continue
                off = fva - text_va
                if off < 0 or off + func_size > n_text:
                    continue
                chunk = text_data[off : off + func_size]
                cs = cs_thumb if is_thumb else cs_arm
                lit_regs: Dict[str, int] = {}
                for insn in cs.disasm(chunk, fva):
                    mn = insn.mnemonic.lower()
                    if mn == 'ldr':
                        try:
                            ops = insn.operands
                            if len(ops) >= 2 and ops[1].type == C_ARM.ARM_OP_MEM:
                                if insn.reg_name(ops[1].mem.base).lower() == 'pc':
                                    disp = ops[1].mem.disp
                                    if is_thumb and insn.size == 2:
                                        pool_va = ((insn.address + 4) & ~3) + disp
                                    elif is_thumb:
                                        pool_va = insn.address + 4 + disp
                                    else:
                                        pool_va = insn.address + 8 + disp
                                    ptr = _read_word(pool_va)
                                    if ptr is not None:
                                        if ptr in str_va_set:
                                            str_xref.setdefault(ptr, []).append(insn.address)
                                            func_str.setdefault(fva, []).append(ptr)
                                        elif ops[0].type == C_ARM.ARM_OP_REG:
                                            lit_regs[insn.reg_name(ops[0].reg).lower()] = ptr
                        except Exception:
                            continue
                    elif mn == 'add' and lit_regs:
                        try:
                            ops = insn.operands
                            if len(ops) >= 2 and ops[0].type == C_ARM.ARM_OP_REG and ops[1].type == C_ARM.ARM_OP_REG:
                                r0 = insn.reg_name(ops[0].reg).lower()
                                r1 = insn.reg_name(ops[1].reg).lower()
                                r2 = insn.reg_name(ops[2].reg).lower() if (len(ops) >= 3 and ops[2].type == C_ARM.ARM_OP_REG) else ""
                                if r0 in lit_regs and (r1 == 'pc' or r2 == 'pc'):
                                    val = lit_regs.pop(r0)
                                    sval = val - 0x100000000 if (val & 0x80000000) else val
                                    target = (insn.address + (4 if is_thumb else 8) + sval) & 0xFFFFFFFF
                                    if target in str_va_set:
                                        str_xref.setdefault(target, []).append(insn.address)
                                        func_str.setdefault(fva, []).append(target)
                        except Exception:
                            continue

        self._str_xref_idx = str_xref
        self._func_str_idx = {k: list(dict.fromkeys(v)) for k, v in func_str.items()}

    def _build_string_xref_index_ppc64(self, data: bytes, binary) -> None:
        """PPC64 Cell PS3 string xref via TOC (r2-relative) addressing.

        Cell GCC stores string pointers in the TOC (Table of Contents).
        The code accesses them via:
          Far:  ADDIS rD, r2, ha16(N)  +  LWZ rD, lo16(N)(rD)
          Near: LWZ rD, N(r2)                [|N| < 32768]
        where N = toc_entry_va - r2 and mem[r2 + N] = string_va.

        r2 is read from the entry-point .opd descriptor (ELF e_entry in data seg).
        Statically-linked binaries embed multiple modules (e.g. game engine + Demonware
        BD SDK), each with its own TOC.  All distinct TOC values are discovered by
        counting toc_ptr frequency across every OPD entry in the data segment; the top
        candidates (min 10 OPD entries, max 4 values) are used so all modules' string
        xrefs are found — not just the entry-point module's.
        """
        if not _NUMPY_OK or not self.strings or not self.func_starts:
            return
        import struct
        from collections import defaultdict, Counter

        # Parse LOAD segments: find executable (X|R) code seg and writable (W) data seg.
        try:
            e_phoff     = struct.unpack_from('>Q', data, 0x20)[0]
            e_phentsize = struct.unpack_from('>H', data, 0x36)[0]
            e_phnum     = struct.unpack_from('>H', data, 0x38)[0]
        except Exception:
            return

        code_seg = None  # (file_off, vaddr, filesz)
        data_seg = None
        for i in range(e_phnum):
            ph = e_phoff + i * e_phentsize
            try:
                p_type  = struct.unpack_from('>I', data, ph)[0]
                p_flags = struct.unpack_from('>I', data, ph + 0x04)[0]
                p_off   = struct.unpack_from('>Q', data, ph + 0x08)[0]
                p_vaddr = struct.unpack_from('>Q', data, ph + 0x10)[0]
                p_fsz   = struct.unpack_from('>Q', data, ph + 0x20)[0]
            except Exception:
                continue
            if p_type != 1 or p_fsz == 0:
                continue
            if (p_flags & 0x1) and p_fsz > 0x100000 and code_seg is None:
                code_seg = (int(p_off), int(p_vaddr), int(p_fsz))
            elif not (p_flags & 0x1) and (p_flags & 0x2) and p_fsz > 0x1000 and data_seg is None:
                data_seg = (int(p_off), int(p_vaddr), int(p_fsz))

        if not code_seg or not data_seg:
            return

        code_off, code_va, code_fsz = code_seg
        ds_off,   ds_va,  ds_fsz   = data_seg
        code_data = data[code_off : code_off + code_fsz]
        ds_data   = data[ds_off   : ds_off  + ds_fsz]

        # Discover primary r2 (TOC pointer) from entry-point .opd descriptor.
        # PS3 Cell uses 32-bit EA mode: each descriptor = [4B code_ptr][4B toc_ptr].
        e_entry = struct.unpack_from('>Q', data, 0x18)[0]
        r2 = 0
        if ds_va <= e_entry < ds_va + ds_fsz:
            opd_foff = ds_off + (e_entry - ds_va)
            try:
                cptr     = struct.unpack_from('>I', data, opd_foff)[0]
                toc_cand = struct.unpack_from('>I', data, opd_foff + 4)[0]
                if code_va <= cptr < code_va + code_fsz and ds_va <= toc_cand < ds_va + ds_fsz:
                    r2 = toc_cand
            except Exception:
                pass

        if not r2:
            return
        self._r2 = r2  # primary r2; backward compat for callers

        # Discover all distinct TOC values by counting toc_ptr frequency across
        # every 8-byte OPD entry in the data segment.  Statically-linked binaries
        # embed multiple modules (e.g. game engine + Demonware BD SDK) each with
        # its own r2; the entry-point r2 alone misses all other modules' xrefs.
        _toc_freq: Counter = Counter()
        for _i in range(0, ds_fsz - 7, 8):
            try:
                _cp = struct.unpack_from('>I', ds_data, _i)[0]
                _tc = struct.unpack_from('>I', ds_data, _i + 4)[0]
            except Exception:
                break
            if code_va <= _cp < code_va + code_fsz and ds_va <= _tc < ds_va + ds_fsz:
                _toc_freq[_tc] += 1

        _MIN_OPD = 10   # ignore TOC values with fewer OPD entries (noise threshold)
        _MAX_R2  = 4    # cap to avoid pathological binaries
        all_r2: List[int] = [r2]
        for _tv, _cnt in _toc_freq.most_common(_MAX_R2 + 1):
            if _tv == r2 or _cnt < _MIN_OPD:
                continue
            if len(all_r2) >= _MAX_R2:
                break
            all_r2.append(_tv)
        self._r2_all = all_r2  # all discovered TOC values; used by augment passes

        # Scan data segment for 4-byte values that are known string VAs.
        # Accumulate ha16/near maps across ALL r2 values so every module's
        # TOC-relative string references are captured in a single code scan.
        #   ha16_map[ha16] -> [(lo16, string_va)]   for ADDIS rD, r2, ha16 + LWZ rD, lo16(rD)
        #   near_map[lo16] -> [string_va]            for direct LWZ rD, N(r2) when |N|<32768
        str_vas = set(self.strings.keys())
        ha16_map: Dict[int, list] = defaultdict(list)
        near_map: Dict[int, list] = defaultdict(list)

        for r2_i in all_r2:
            for i in range(0, len(ds_data) - 3, 4):
                val = struct.unpack_from('>I', ds_data, i)[0]
                if val not in str_vas:
                    continue
                toc_va_i   = ds_va + i
                toc_offset = toc_va_i - r2_i        # signed Python int
                lo16 = toc_offset & 0xFFFF          # 16-bit displacement for LWZ
                ha16 = ((toc_offset + 0x8000) >> 16) & 0xFFFF  # high-adjusted for ADDIS
                ha16_map[ha16].append((lo16, val))
                if -32768 <= toc_offset <= 32767:
                    near_map[lo16].append(val)

        if not ha16_map and not near_map:
            return

        buf = np.frombuffer(code_data, dtype=np.uint8)
        M   = len(buf)
        str_xref: Dict[int, List[int]] = {}
        func_str: Dict[int, List[int]] = {}
        func_arr = np.array(self.func_starts, dtype=np.int64)
        SCAN_AHEAD = 128

        def _record(str_va: int, site_off: int) -> None:
            idx = int(np.searchsorted(func_arr, code_va + site_off, side='right')) - 1
            if idx >= 0:
                fva = int(func_arr[idx])
                str_xref.setdefault(str_va, []).append(fva)
                func_str.setdefault(fva, []).append(str_va)

        # PPC64 instruction encoding:
        #   ADDIS rD, rA, SIMM16:  opcode=15; byte[0]=0x3C|(rD>>3); byte[1]=(rD&7)<<5|rA
        #   LWZ   rD, SIMM16(rA):  opcode=32; byte[0]=0x80|(rD>>3); byte[1]=(rD&7)<<5|rA
        # For ADDIS rD, r2, ha16: byte[1] & 0x1F == 2
        # For LWZ   rD, lo16(rD): byte[1] low5 == rD

        aligned = np.arange(0, M - 3, 4, dtype=np.int64)
        b0_arr = buf[aligned]
        b1_arr = buf[aligned + 1]

        # --- Pass 1: ADDIS rD, r2, ha16 + LWZ rD, lo16(rD) ---
        addis_mask = (b0_arr >= 0x3C) & (b0_arr <= 0x3F) & ((b1_arr & 0x1F) == 2)
        addis_pos  = aligned[addis_mask]

        if len(addis_pos) > 0:
            addis_rd   = ((buf[addis_pos].astype(np.uint32) & 0x03) << 3) | (buf[addis_pos + 1].astype(np.uint32) >> 5)
            addis_ha16 = (buf[addis_pos + 2].astype(np.uint32) << 8) | buf[addis_pos + 3].astype(np.uint32)

            for k in range(len(addis_pos)):
                ha16    = int(addis_ha16[k])
                entries = ha16_map.get(ha16)
                if not entries:
                    continue
                rD   = int(addis_rd[k])
                apos = int(addis_pos[k])
                end  = min(apos + SCAN_AHEAD, M - 4)
                for fwd in range(apos + 4, end, 4):
                    lb0 = int(buf[fwd])
                    if lb0 < 0x80 or lb0 > 0x83:
                        continue
                    lrD  = ((lb0 & 0x03) << 3) | (int(buf[fwd + 1]) >> 5)
                    lrA  = int(buf[fwd + 1]) & 0x1F
                    if lrD != rD or lrA != rD:
                        continue
                    l_lo16 = (int(buf[fwd + 2]) << 8) | int(buf[fwd + 3])
                    for (elo16, str_va) in entries:
                        if l_lo16 == elo16:
                            _record(str_va, apos)
                            break

        # --- Pass 2: direct LWZ rD, N(r2) for near TOC entries ---
        if near_map:
            lwz_mask = (b0_arr >= 0x80) & (b0_arr <= 0x83) & ((b1_arr & 0x1F) == 2)
            lwz_pos  = aligned[lwz_mask]
            if len(lwz_pos) > 0:
                lwz_lo16 = (buf[lwz_pos + 2].astype(np.uint32) << 8) | buf[lwz_pos + 3].astype(np.uint32)
                for k in range(len(lwz_pos)):
                    lo16    = int(lwz_lo16[k])
                    entries = near_map.get(lo16)
                    if not entries:
                        continue
                    lpos = int(lwz_pos[k])
                    for str_va in entries:
                        _record(str_va, lpos)

        # Pass 3: pre-call argument register trace (BL → backward LIS+ADDI/ORI scan)
        self._augment_xrefs_ppc64_precall(code_data, code_va, str_xref, func_str, func_arr)

        # Pass 4: string-pointer array detection (dense ptr blocks in data seg)
        self._augment_xrefs_ppc64_arrays(
            ds_data, ds_va, code_data, code_va, str_xref, func_str, func_arr
        )

        # Pass 5: near-TOC 2-hop string array xref detection (arrays in data seg)
        self._augment_xrefs_ppc64_twohop(
            ds_data, ds_va, code_data, code_va, str_xref, func_str, func_arr
        )

        # Pass 6: 2-hop detection for string arrays in the code/rodata segment.
        # Covers arrays like NanoSuit display strings that live in the X|R LOAD
        # segment rather than the writable data segment.
        self._augment_xrefs_ppc64_twohop(
            ds_data, ds_va, code_data, code_va, str_xref, func_str, func_arr,
            target_data=code_data, target_va=code_va,
        )

        self._str_xref_idx = {k: list(dict.fromkeys(v)) for k, v in str_xref.items()}
        self._func_str_idx = {k: list(dict.fromkeys(v)) for k, v in func_str.items()}

    def _augment_xrefs_ppc64_precall(
        self,
        code_data: bytes,
        code_va: int,
        str_xref: Dict,
        func_str: Dict,
        func_arr,
    ) -> None:
        """Pass 3 — pre-call argument register trace.

        For each BL (call) instruction, walk backward up to 32 instructions and
        simulate register state for argument registers r3-r6.  If a LIS+ADDI or
        LIS+ORI sequence reconstructs a known string VA, record that call site's
        containing function as a string reference.

        This catches the common Cell GCC pattern where absolute string addresses
        are loaded directly into argument registers before log/error calls, bypassing
        the TOC entirely.
        """
        buf = code_data
        M   = len(buf)
        str_vas   = set(self.strings.keys())
        ARG_REGS  = {3, 4, 5, 6}
        SCAN_BACK = 128  # bytes = 32 instructions

        for i in range(0, M - 3, 4):
            b0 = buf[i]; b3 = buf[i + 3]
            # BL: opcode 18, b0 in 0x48-0x4B, LK=1 AA=0 → b3 & 3 == 1
            if b0 < 0x48 or b0 > 0x4B or (b3 & 0x3) != 0x1:
                continue

            reg_hi: Dict[int, int]   = {}  # rD -> upper 16 bits from LIS
            reg_val: Dict[int, int]  = {}  # rD -> fully reconstructed 32-bit VA

            start = max(0, i - SCAN_BACK)
            for j in range(start, i, 4):
                jb0 = buf[j]; jb1 = buf[j + 1]; jb2 = buf[j + 2]; jb3 = buf[j + 3]
                rD  = ((jb0 & 0x03) << 3) | (jb1 >> 5)
                imm = (jb2 << 8) | jb3

                if 0x3C <= jb0 <= 0x3F and (jb1 & 0x1F) == 0:
                    # LIS rD, imm16  (ADDIS rD, r0, imm16)
                    if rD in ARG_REGS:
                        reg_hi[rD]  = imm
                        reg_val.pop(rD, None)
                elif 0x38 <= jb0 <= 0x3B:
                    # ADDI rD, rA, imm16
                    rA = jb1 & 0x1F
                    if rD in ARG_REGS and rA == rD and rD in reg_hi:
                        simm = imm if imm < 0x8000 else imm - 0x10000
                        reg_val[rD] = ((reg_hi[rD] << 16) + simm) & 0xFFFFFFFF
                    elif rD in ARG_REGS and rA != rD:
                        # Different source reg → clobbers our tracked state
                        reg_hi.pop(rD, None); reg_val.pop(rD, None)
                elif 0x60 <= jb0 <= 0x63:
                    # ORI rA, rS, imm16  (rS == rD in symmetric encoding)
                    rA = jb1 & 0x1F
                    if rA in ARG_REGS and rA == rD and rA in reg_hi:
                        reg_val[rA] = (reg_hi[rA] << 16) | imm

            site_va = code_va + i
            idx = int(np.searchsorted(func_arr, site_va, side='right')) - 1
            if idx < 0:
                continue
            fva = int(func_arr[idx])
            for val in reg_val.values():
                if val in str_vas:
                    str_xref.setdefault(val, []).append(fva)
                    func_str.setdefault(fva, []).append(val)

    def _augment_xrefs_ppc64_arrays(
        self,
        ds_data: bytes,
        ds_va: int,
        code_data: bytes,
        code_va: int,
        str_xref: Dict,
        func_str: Dict,
        func_arr,
    ) -> None:
        """Pass 4 — string-pointer array detection.

        Cell GCC sometimes groups all string pointers for a class into a contiguous
        array in the data segment, then accesses the array via a single base-pointer
        load.  This pass:
          1. Finds runs of ≥5 consecutive 4-byte values in the data segment that all
             point to known string VAs ('string-pointer arrays').
          2. Batch-indexes all arrays by their TOC key (near and far).
          3. Single O(M) scan for near-TOC arrays   — LWZ rX, lo16(r2).
          4. Single O(M×16) scan for far-TOC arrays — ADDIS rD, r2, ha16 + LWZ.

        Batched approach (step 2-4) replaces O(arrays × M) with O(M × 16).
        Critical for CryEngine PS3 which has ~1900 far-TOC string-pointer arrays.
        """
        import struct as _st

        str_vas  = set(self.strings.keys())
        all_r2   = getattr(self, '_r2_all', None) or ([getattr(self, '_r2', 0)] if getattr(self, '_r2', 0) else [])
        if not all_r2:
            return

        # Step 1 — detect string-pointer arrays (r2-independent)
        n_slots = len(ds_data) // 4
        arrays: List[Tuple[int, List[int]]] = []  # [(array_base_va, [str_va, ...])]
        i = 0
        while i < n_slots - 5:
            va = _st.unpack_from('>I', ds_data, i * 4)[0]
            if va not in str_vas:
                i += 1
                continue
            j = i
            run: List[int] = []
            while j < n_slots:
                vj = _st.unpack_from('>I', ds_data, j * 4)[0]
                if vj not in str_vas:
                    break
                run.append(vj)
                j += 1
            if len(run) >= 5:
                arrays.append((ds_va + i * 4, run))
                i = j
            else:
                i += 1

        if not arrays:
            return

        buf = code_data
        M   = len(buf)

        # Steps 2-4 run once per r2 value so arrays near each module's TOC are found.
        for r2 in all_r2:
            near_lo = r2 - 0x8000
            near_hi = r2 + 0x7FFF

            # Step 2 — batch-index all arrays by TOC key
            # near: {(lo_b2, lo_b3): [str_list, ...]}  — LWZ rX, lo16(r2)
            # far:  {(ha_b2, ha_b3, lo_b2, lo_b3): merged_str_list}  — ADDIS+LWZ
            near_idx: Dict[Tuple[int, int], List[List[int]]] = {}
            far_lo_idx: Dict[Tuple[int, int, int, int], List[int]] = {}

            for arr_va, str_list in arrays:
                if near_lo <= arr_va <= near_hi:
                    toc_off = arr_va - r2
                    lo16    = toc_off & 0xFFFF
                    key     = ((lo16 >> 8) & 0xFF, lo16 & 0xFF)
                    near_idx.setdefault(key, []).append(str_list)
                else:
                    toc_off = (arr_va - r2) & 0xFFFFFFFF
                    if toc_off > 0x7FFFFFFF:
                        toc_off -= 0x100000000
                    ha16   = ((toc_off + 0x8000) >> 16) & 0xFFFF
                    lo16   = toc_off & 0xFFFF
                    full_k = (
                        (ha16 >> 8) & 0xFF, ha16 & 0xFF,
                        (lo16 >> 8) & 0xFF, lo16 & 0xFF,
                    )
                    far_lo_idx.setdefault(full_k, []).extend(str_list)

            # Step 3 — near-TOC: single O(M) scan for all near arrays
            if near_idx:
                for k in range(0, M - 3, 4):
                    kb0 = buf[k]; kb1 = buf[k + 1]; kb2 = buf[k + 2]; kb3 = buf[k + 3]
                    if kb0 < 0x80 or kb0 > 0x83:
                        continue
                    if (kb1 & 0x1F) != 2:
                        continue
                    entries = near_idx.get((kb2, kb3))
                    if not entries:
                        continue
                    site_va = code_va + k
                    idx     = int(np.searchsorted(func_arr, site_va, side='right')) - 1
                    if idx < 0:
                        continue
                    fva = int(func_arr[idx])
                    for sl in entries:
                        for sv in sl:
                            str_xref.setdefault(sv, []).append(fva)
                            func_str.setdefault(fva, []).append(sv)

            # Step 4 — far-TOC: single O(M×16) batched scan for all far arrays
            if far_lo_idx:
                ha_set = {(k[0], k[1]) for k in far_lo_idx}
                for k in range(0, M - 7, 4):
                    kb0 = buf[k]; kb1 = buf[k + 1]; kb2 = buf[k + 2]; kb3 = buf[k + 3]
                    if kb0 < 0x3C or kb0 > 0x3F:
                        continue
                    if (kb1 & 0x1F) != 2:
                        continue
                    if (kb2, kb3) not in ha_set:
                        continue
                    rD    = ((kb0 & 0x03) << 3) | (kb1 >> 5)
                    ha_b2 = kb2; ha_b3 = kb3
                    for fwd in range(k + 4, min(k + 64, M - 4), 4):
                        fb0 = buf[fwd]; fb1 = buf[fwd + 1]; fb2 = buf[fwd + 2]; fb3 = buf[fwd + 3]
                        if fb0 < 0x80 or fb0 > 0x83:
                            continue
                        if (fb1 & 0x1F) != rD:
                            continue
                        sl = far_lo_idx.get((ha_b2, ha_b3, fb2, fb3))
                        if sl:
                            site_va = code_va + k
                            idx     = int(np.searchsorted(func_arr, site_va, side='right')) - 1
                            if idx >= 0:
                                fva = int(func_arr[idx])
                                for sv in sl:
                                    str_xref.setdefault(sv, []).append(fva)
                                    func_str.setdefault(fva, []).append(sv)

    def _augment_xrefs_ppc64_twohop(
        self,
        ds_data: bytes,
        ds_va: int,
        code_data: bytes,
        code_va: int,
        str_xref: Dict,
        func_str: Dict,
        func_arr,
        target_data: Optional[bytes] = None,
        target_va: Optional[int] = None,
    ) -> None:
        """Pass 5/6 — near-TOC 2-hop string array xref detection.

        CryEngine PS3 stores string pointer arrays far from r2 (beyond ±32KB), so
        direct near-TOC LWZ can't reach individual string VAs.  The actual pattern is:
            LWZ rX, near_off(r2)   # load array BASE ptr from near-TOC slot
            LWZ rY, N*4(rX)        # load individual string VA from the array

        This pass:
        1. Scans the near-TOC window (r2±32KB) in ds_data for 4-byte entries whose
           target is the start of a run of ≥3 consecutive string-pointer values in
           target_data (defaults to ds_data — Pass 5; set to code_data for Pass 6
           to cover string arrays that live in the code/rodata segment).
        2. Does a single linear pass over code looking for LWZ rX, off(r2) whose
           (b2,b3) displacement bytes match any discovered array-base TOC offset.
           Each hit attributes ALL strings in the pointed-to array to the
           enclosing function.

        Covers ~12K function xrefs for CryEngine PS3 in a ~60s scan.
        """
        import struct as _st

        all_r2 = getattr(self, '_r2_all', None) or ([getattr(self, '_r2', 0)] if getattr(self, '_r2', 0) else [])
        if not all_r2:
            return

        # Target segment: where the string arrays live (default: data seg).
        tgt_data = target_data if target_data is not None else ds_data
        tgt_va   = target_va   if target_va   is not None else ds_va
        tgt_end  = tgt_va + len(tgt_data)

        str_vas = set(self.strings.keys())
        buf = code_data
        M   = len(buf)

        for r2 in all_r2:
            near_lo = r2 - 0x8000
            near_hi = r2 + 0x7FFF

            # Step 1: scan near-TOC window (always in ds_data — TOC is in data seg)
            # for entries pointing to dense string arrays in tgt_data.
            lo_off        = max(0, near_lo - ds_va)
            hi_off        = min(len(ds_data), near_hi - ds_va + 4)
            near_toc_data = ds_data[lo_off:hi_off]
            n             = len(near_toc_data) // 4

            imm_to_strs: Dict[Tuple[int, int], List[int]] = {}
            for i in range(n):
                v = _st.unpack_from('>I', near_toc_data, i * 4)[0]
                if not (tgt_va <= v < tgt_end):
                    continue
                t_off    = v - tgt_va
                str_list: List[int] = []
                for j in range(200):
                    if t_off + j * 4 + 3 >= len(tgt_data):
                        break
                    kv = _st.unpack_from('>I', tgt_data, t_off + j * 4)[0]
                    if kv in str_vas:
                        str_list.append(kv)
                    elif j > 0:
                        break
                if len(str_list) >= 3:
                    toc_va  = near_lo + i * 4
                    toc_off = (toc_va - r2) & 0xFFFF
                    key     = (toc_off >> 8, toc_off & 0xFF)
                    if key in imm_to_strs:
                        imm_to_strs[key].extend(str_list)
                    else:
                        imm_to_strs[key] = list(str_list)

            if not imm_to_strs:
                continue

            # Step 2: single linear pass — LWZ rX, off(r2) matching array-base TOC keys
            for k in range(0, M - 3, 4):
                kb0 = buf[k]; kb1 = buf[k + 1]; kb2 = buf[k + 2]; kb3 = buf[k + 3]
                if not (0x80 <= kb0 <= 0x83):
                    continue
                if (kb1 & 0x1F) != 2:
                    continue
                key = (kb2, kb3)
                if key not in imm_to_strs:
                    continue
                site_va = code_va + k
                idx     = int(np.searchsorted(func_arr, site_va, side='right')) - 1
                if idx < 0:
                    continue
                fva = int(func_arr[idx])
                for sv in imm_to_strs[key]:
                    str_xref.setdefault(sv, []).append(fva)
                    func_str.setdefault(fva, []).append(sv)

    # ── XCOFF support ─────────────────────────────────────────────────────────

    @classmethod
    def _build_xcoff(cls, data: bytes, path: str, sha: str) -> "BinaryContext":
        """Build BinaryContext from an XCOFF32 or XCOFF64 binary (IBM AIX PowerPC).

        Uses xcoff_parser to extract sections, loader-section symbols, and
        glink-stub PLT entries (mapped via .loader LDREL -> TOC slots -> .text
        glink stubs), then runs a BL scan on .text to discover function starts
        and labeled call edges.
        """
        import bisect
        from ablation.core.xcoff_parser import (
            parse as xcoff_parse,
            resolve_glink_plt,
        )

        ctx = cls()
        ctx.path = path
        ctx.sha256 = sha
        try:
            xb = xcoff_parse(path, data)
        except Exception:
            return ctx

        ctx.arch = xb.arch
        ctx.base_va = 0
        ctx._xcoff_binary = xb

        # Exports: code_va (descriptor-resolved) preferred; fall back to descriptor VA.
        # Kernel extension exports that are zero-filled (patched by kload at runtime)
        # end up with code_va=0 and va>0; we use the descriptor VA as the best proxy.
        # Symbol-table exports (.o files) use va=code_va=0 for the first function - accept
        # va=0 for non-imports (imports have lib set; exports have lib='').
        for sym in xb.exports:
            if not sym.name:
                continue
            va = sym.code_va if sym.code_va else sym.va
            # Accept VA=0 only for non-imports (symbol-table exports in .o files)
            if va or not sym.lib:
                ctx.exports[sym.name] = va

        # Resolve AIX glink stubs in .text via .loader LDREL -> TOC -> import symbol
        for glink_va, imp_name in resolve_glink_plt(xb).items():
            ctx.plt[glink_va] = imp_name

        # Strings from .data, .rodata/.rdata, and embedded XCOFF .text pools
        # (IBM AIX/XLC places constant string literals and PowerPC traceback names in .text).
        for sec in xb.sections:
            if not sec.data:
                continue
            sname = (sec.name or "").strip().lower()
            if sname in (".data", ".rodata", ".rdata", ".sdata", ".const"):
                _extract_strings_into(sec.data, sec.vaddr, ctx.strings)
            elif sname == ".text":
                _extract_embedded_text_strings_into(sec.data, sec.vaddr, ctx.strings, min_len=6)

        # func_starts: export VAs + glink stubs + BL-target scan on .text
        starts: Set[int] = set(ctx.exports.values()) | set(ctx.plt.keys())
        tsec = xb.text
        if tsec is not None and tsec.data:
            text_data = tsec.data
            text_va   = tsec.vaddr
            n_words   = len(text_data) // 4
            for i in range(n_words):
                word = struct.unpack_from('>I', text_data, i * 4)[0]
                if (word & 0xFC000003) != 0x48000001:   # BL AA=0 LK=1
                    continue
                pc     = text_va + i * 4
                li24   = (word >> 2) & 0xFFFFFF
                disp26 = li24 << 2
                if disp26 & 0x2000000:
                    disp26 -= 0x4000000
                target = pc + disp26
                if tsec.contains_va(target):
                    starts.add(target)

        ctx.func_starts = sorted(starts)
        func_arr = ctx.func_starts

        # Call graph: second BL pass, now that func_arr is sorted for owner lookup
        va_to_export: Dict[int, str] = {va: nm for nm, va in ctx.exports.items()}
        edges: List[Tuple[int, int, str]] = []
        if tsec is not None and tsec.data:
            text_data = tsec.data
            text_va   = tsec.vaddr
            n_words   = len(text_data) // 4
            for i in range(n_words):
                word = struct.unpack_from('>I', text_data, i * 4)[0]
                if (word & 0xFC000003) != 0x48000001:
                    continue
                pc     = text_va + i * 4
                li24   = (word >> 2) & 0xFFFFFF
                disp26 = li24 << 2
                if disp26 & 0x2000000:
                    disp26 -= 0x4000000
                target = pc + disp26
                label  = va_to_export.get(target, "") or ctx.plt.get(target, "")
                owner  = pc
                if func_arr:
                    idx = bisect.bisect_right(func_arr, pc) - 1
                    if idx >= 0:
                        owner = func_arr[idx]
                edges.append((owner, target, label))

        ctx.call_edges = edges
        ctx._build_indices()
        return ctx

    # ── HP-UX SOM support ─────────────────────────────────────────────────────

    @classmethod
    def _build_som(cls, data: bytes, path: str, sha: str) -> "BinaryContext":
        from ablation.hpux import parse_som

        ctx = cls()
        ctx.path = path
        ctx.sha256 = sha
        try:
            image = parse_som(data, path)
        except Exception:
            return ctx

        ctx.arch = 'pa-risc'
        ctx.base_va = image.exec_header['exec_tmem']
        for item in image.exports:
            if item.name and item.type == 3:
                ctx.exports.setdefault(item.name, item.value)
        export_names: Set[str] = {e.name for e in image.exports if e.name}
        # Propagate SOM symbol-table code entries (CODE/ENTRY/PRI_PROG/SEC_PROG)
        # so PA-RISC 1.0/1.1 executables (including static SOM) retain their full procedure table.
        sym_code_starts: Set[int] = set()
        sym_va_to_name: Dict[int, str] = {}
        for sym in image.symbols:
            if not (sym.name and sym.va):
                continue
            if sym.type_name in ('STUB', 'MILLICODE'):
                # S127 (S126-GAP-4): HP-UX SOM STUB/MILLICODE entries are the 24-byte
                # import/export call trampolines in $CODE$; register them in ctx.plt so
                # BinaryContext and WindowAnalyzer share exact PLT parity.
                ctx.plt.setdefault(sym.va, sym.name)
                sym_va_to_name.setdefault(sym.va, sym.name)
            elif not sym.name.startswith('$') and sym.type_name in ('CODE', 'ENTRY', 'PRI_PROG', 'SEC_PROG'):
                ctx.exports.setdefault(sym.name, sym.va)
                sym_va_to_name.setdefault(sym.va, sym.name)
                sym_code_starts.add(sym.va)
        # Primary PLT pass: standard HP-UX SOM external shlib imports (reserved2 != 0xFFFF).
        for item in image.plt:
            symbol = image.import_for_plt(item)
            if (
                item.proc_addr
                and item.proc_addr < 0xFFFFFF00
                and symbol is not None
                and symbol.type == 3
                and symbol.external
                and symbol.name
            ):
                ctx.plt[item.proc_addr] = symbol.name
        # Fallback for unpinned-shlib HP-UX PA-RISC 1.1 executables (e.g. ld -B / archive_shared)
        # where all external shlib imports carry reserved2 == 0xFFFF (external == False):
        # type==3 entries not present in the binary's own export list are genuine external imports.
        unpinned_mode = not ctx.plt
        for item in image.plt:
            symbol = image.import_for_plt(item)
            if not (item.proc_addr and item.proc_addr < 0xFFFFFF00 and symbol is not None and symbol.name):
                continue
            if item.proc_addr in ctx.plt:
                continue
            if unpinned_mode and symbol.type == 3 and symbol.name not in export_names:
                ctx.plt[item.proc_addr] = symbol.name
            elif symbol.type == 3 and ctx.exports.get(symbol.name) != item.proc_addr:
                ctx.plt[item.proc_addr] = symbol.name
            elif symbol.type in (0, 3, 10, 12, 13):
                # Internal function PLABEL (address-taken internal/exported procedure)
                ctx.exports.setdefault(symbol.name, item.proc_addr)
        for section in image.subspaces:
            if section.name in ('$LIT$', '$DATA$', '$STATICDATA$', '$SHORTDATA$', '$SHORTSTATICDATA$') and section.initialized_size:
                _extract_strings_into(data[section.file_offset:section.file_offset + section.initialized_size], section.va, ctx.strings)
        unwind_starts = {item.start for item in image.unwind}
        ctx.func_starts = sorted(unwind_starts | {image.entry} | sym_code_starts)
        edges: List[Tuple[int, int, str]] = []
        for section in image.subspaces:
            if section.name != '$CODE$' or not section.initialized_size:
                continue
            for call in image.call_sites(section.va, section.end, 400000):
                target = call['target_va']
                if target is None:
                    continue
                owner = call['owner_start']
                owner_end = call.get('owner_end')
                if not call.get('is_true_call'):
                    # Drop intra-function b,l ...,%r0 gotos and PIC PC reads;
                    # preserve only named cross-function tail-call branches.
                    in_owner = (
                        owner is not None
                        and owner_end is not None
                        and owner <= target <= owner_end
                    )
                    if in_owner or not call.get('name'):
                        continue
                if owner is None:
                    call_va = call.get('call_va')
                    if call_va is not None and target in unwind_starts:
                        # 24-byte HP-UX SOM export stub (b,l <body_va>,rp) outside $UNWIND$
                        ctx._stub_aliases[call_va] = target
                        owner = call_va
                    else:
                        owner = section.va
                label = call['name'] or ctx.plt.get(target, '') or sym_va_to_name.get(target, '') or f'sub_{target:08x}'
                edges.append((owner, target, label))
        ctx.call_edges = edges
        ctx._build_indices()
        return ctx

    # ── DEC Alpha OSF/1 / Tru64 ECOFF support ─────────────────────────────────

    @classmethod
    def _build_alpha_ecoff(cls, data: bytes, path: str, sha: str) -> "BinaryContext":
        from ablation.alpha import parse_alpha_ecoff

        ctx = cls()
        ctx.path = path
        ctx.sha256 = sha
        try:
            image = parse_alpha_ecoff(data, path)
        except Exception:
            return ctx

        ctx.arch = 'alpha'
        if image.aout_header:
            ctx.base_va = image.aout_header['text_start']
        elif image.sections:
            ctx.base_va = min((s.vaddr for s in image.sections if s.vaddr), default=0)

        for ext in image.hdrr_externals:
            if ext.name and ext.value and ext.st in (6, 14):
                ctx.exports.setdefault(ext.name, ext.value)
        for proc in image.procedures:
            if proc.name and proc.begin_va:
                ctx.exports.setdefault(proc.name, proc.begin_va)
        for sym in image.dynsym:
            if not sym.name:
                continue
            if sym.got_va:
                ctx.plt[sym.got_va] = sym.name
            if sym.is_undefined:
                if sym.value:
                    ctx.plt[sym.value] = sym.name
            elif sym.is_function and sym.value:
                ctx.exports.setdefault(sym.name, sym.value)

        for sec in image.sections:
            if sec.name in ('.rdata', '.rconst', '.data', '.sdata') and sec.has_file_data:
                _extract_strings_into(data[sec.file_offset:sec.file_offset + sec.size], sec.vaddr, ctx.strings)

        starts = {p.begin_va for p in image.procedures} | set(image.hdrr_pdr_addrs)
        if image.entry:
            starts.add(image.entry)
        ctx.func_starts = sorted(starts)

        edges: List[Tuple[int, int, str]] = []
        text = image.section('.text')
        if text is not None and text.has_file_data:
            for call in image.call_sites(text.vaddr, text.end_va):
                got_va = call['got_va']
                call_name = call['name']
                if got_va and call_name:
                    ctx.plt.setdefault(got_va, call_name)
                target = got_va if (got_va and call['resolution'] == 'got_dynsym') else call['target_va']
                if target is None:
                    continue
                if call_name and call['target_va'] and not call.get('is_external'):
                    ctx.exports.setdefault(call_name, call['target_va'])
                owner = call['owner_start'] if call['owner_start'] is not None else text.vaddr
                label = call_name or f'sub_{target:012x}'
                edges.append((owner, target, label))

        ctx.call_edges = edges
        ctx._build_indices()
        return ctx

    @classmethod
    def _build_alpha_pe(cls, data: bytes, path: str, sha: str) -> "BinaryContext":
        from ablation.alpha.pe import parse_alpha_pe

        ctx = cls()
        ctx.path = path
        ctx.sha256 = sha
        try:
            image = parse_alpha_pe(data, path)
        except Exception:
            return ctx

        ctx.arch = 'alpha'
        ctx.base_va = image.image_base

        for exp in image.exports:
            if exp.name and not exp.forwarder:
                ctx.exports.setdefault(exp.name, exp.vaddr)
        for imp in image.imports:
            ctx.plt.setdefault(imp.iat_va, imp.label)

        for sec in image.sections:
            if not sec.is_executable and sec.raw_size > 0 and sec.raw_offset + sec.raw_size <= len(data):
                _extract_strings_into(
                    data[sec.raw_offset : sec.raw_offset + sec.raw_size],
                    sec.vaddr,
                    ctx.strings,
                )

        starts = {p.begin_va for p in image.procedures}
        if image.entry_va:
            starts.add(image.entry_va)
        for exp in image.exports:
            if exp.vaddr and not exp.forwarder:
                starts.add(exp.vaddr)
        ctx.func_starts = sorted(starts)

        edges: List[Tuple[int, int, str]] = []
        for call in image.call_sites():
            target = call['iat_va'] if call['resolution'] == 'iat_import' else call['target_va']
            if target is None:
                continue
            owner = call['owner_start'] if call['owner_start'] is not None else image.image_base
            label = call['name'] or f'sub_{target:08x}'
            edges.append((owner, target, label))

        ctx.call_edges = edges
        ctx._build_indices()

        # Build DEC Alpha PE32/PE32+ string cross-references via ldah + lda
        # register tracking over executable sections.
        if ctx.strings:
            addr_mask = 0xFFFFFFFFFFFFFFFF if image.is_pe32plus else 0xFFFFFFFF
            str_set = set(ctx.strings.keys())
            str_xref: Dict[int, List[int]] = {}
            func_str: Dict[int, List[int]] = {}
            _NON_CLOBBER = frozenset({
                "stq", "stl", "stw", "stb", "stq_u",
                "beq", "bne", "blt", "ble", "bgt", "bge", "blbc", "blbs",
                "fbeq", "fbne", "fblt", "fble", "fbgt", "fbge",
            })
            for sec in image.executable_sections():
                regs: Dict[int, int] = {}
                sec_end = sec.vaddr + min(sec.virtual_size or sec.raw_size, sec.raw_size)
                for ins in image.instructions(sec.vaddr, sec_end):
                    mnem = ins.mnemonic
                    if mnem == "ldah":
                        base = 0 if ins.rb == 31 else regs.get(ins.rb)
                        if base is not None and ins.ra is not None and ins.imm is not None:
                            regs[ins.ra] = (base + (ins.imm << 16)) & addr_mask
                    elif mnem == "lda":
                        base = 0 if ins.rb == 31 else regs.get(ins.rb)
                        if base is not None and ins.ra is not None and ins.imm is not None:
                            val = (base + ins.imm) & addr_mask
                            regs[ins.ra] = val
                            if val in str_set:
                                str_xref.setdefault(val, []).append(ins.va)
                                fva = ctx.func_containing(ins.va)
                                if fva is not None:
                                    flist = func_str.setdefault(fva, [])
                                    if val not in flist:
                                        flist.append(val)
                    elif mnem in ("bis", "mov") and ins.rc is not None:
                        if ins.rb == 31 and ins.ra in regs:
                            regs[ins.rc] = regs[ins.ra]
                        elif ins.ra == 31 and ins.rb in regs:
                            regs[ins.rc] = regs[ins.rb]
                        else:
                            regs.pop(ins.rc, None)
                    elif ins.ra is not None and mnem not in _NON_CLOBBER:
                        regs.pop(ins.ra, None)
                    if mnem in ("ret", "jsr", "bsr"):
                        regs.clear()
            ctx._str_xref_idx = str_xref
            ctx._func_str_idx = func_str

        return ctx

    # ── OpenVMS Alpha EIHD & VAX IHD support ──────────────────────────────────

    @classmethod
    def _build_openvms_image(cls, data: bytes, path: str, sha: str) -> "BinaryContext":
        from ablation.vms.image import parse_openvms_image

        ctx = cls()
        ctx.path = path
        ctx.sha256 = sha
        try:
            image = parse_openvms_image(data, path)
        except Exception:
            return ctx

        ctx.arch = image.arch
        code_secs = image.code_sections()
        if code_secs:
            ctx.base_va = code_secs[0].vaddr
        elif image.sections:
            ctx.base_va = min((s.vaddr for s in image.sections if s.vaddr), default=0)

        for exp in image.exports:
            if exp.name and exp.value_va:
                ctx.exports.setdefault(exp.name, exp.value_va)
        for proc in image.procedures:
            if proc.name and not proc.name.startswith("sub_"):
                ctx.exports.setdefault(proc.name, proc.code_va)
        for imp in image.imports:
            ctx.plt.setdefault(imp.slot_va, imp.label)

        for sec in image.sections:
            if not sec.has_file_data or sec.is_fixup:
                continue
            if not sec.is_code or image.arch == "vax":
                _extract_strings_into(
                    data[sec.file_offset : sec.file_offset + sec.file_size],
                    sec.vaddr,
                    ctx.strings,
                )

        starts = {p.code_va for p in image.procedures}
        if image.entry_code_va is not None:
            starts.add(image.entry_code_va)
        ctx.func_starts = sorted(starts)

        edges: List[Tuple[int, int, str]] = []
        for call in image.call_sites():
            target = call.target_va if call.target_va is not None else call.indirect_va
            if target is None:
                continue
            owner = call.owner_va if call.owner_va is not None else ctx.base_va
            label = call.target_name or f"sub_{target:08x}"
            edges.append((owner, target, label))

        ctx.call_edges = edges
        ctx._build_indices()
        return ctx

    # ── Sequent DYNIX/ptx & SVR3 i386 COFF (0x0154 / 0x014C) support ──────────

    @classmethod
    def _build_i386_coff(cls, data: bytes, path: str, sha: str) -> "BinaryContext":
        import bisect
        from ablation.dynix.coff import parse_i386_coff

        ctx = cls()
        ctx.path = path
        ctx.sha256 = sha
        try:
            coff = parse_i386_coff(data, path or "<memory>")
        except Exception:
            return ctx

        ctx.arch = 'x86_32'
        ctx.base_va = coff.text_start or min((s.vaddr for s in coff.sections if s.vaddr), default=0)

        for sec in coff.sections:
            if sec.name in ('.data', '.rdata', '.rodata', '.sdata') and sec.data:
                _extract_strings_into(sec.data, sec.vaddr, ctx.strings)
        if not ctx.strings:
            for sec in coff.sections:
                if sec.is_text and sec.data:
                    _extract_strings_into(sec.data, sec.vaddr, ctx.strings)

        text_ranges: List[Tuple[int, int, bytes]] = []
        for sec in coff.sections:
            if sec.is_text and sec.data:
                text_ranges.append((sec.vaddr, sec.vaddr + len(sec.data), sec.data))

        def _in_text(va: int) -> Optional[int]:
            for tv0, tv1, sec_bytes in text_ranges:
                if tv0 <= va < tv1:
                    return sec_bytes[va - tv0]
            return None

        starts: Set[int] = set()
        if coff.entry_va and _in_text(coff.entry_va) is not None:
            starts.add(coff.entry_va)

        for sym in coff.symbols:
            if not sym.name or not sym.value:
                continue
            if sym.is_undefined:
                ctx.plt.setdefault(sym.value, sym.name)
            elif sym.is_function or (sym.is_external and _in_text(sym.value) is not None):
                ctx.exports.setdefault(sym.name, sym.value)
                starts.add(sym.value)

        for tv0, _tv1, sec_bytes in text_ranges:
            for pat in (b'\x55\x8b\xec', b'\x55\x89\xe5'):
                pos = 0
                while True:
                    idx = sec_bytes.find(pat, pos)
                    if idx < 0:
                        break
                    starts.add(tv0 + idx)
                    pos = idx + 1

        _VALID_LEAF_OPCODES = (
            0x55, 0x53, 0x56, 0x57, 0x50, 0x51, 0x52,
            0x83, 0x81, 0x8B, 0x8D, 0xB8, 0x31, 0x33, 0xC3, 0xE9, 0xEB,
        )
        for tv0, _tv1, sec_bytes in text_ranges:
            n_sec = len(sec_bytes)
            for pos in range(max(0, n_sec - 4)):
                if sec_bytes[pos] != 0xE8:
                    continue
                disp = struct.unpack_from('<i', sec_bytes, pos + 1)[0]
                target = (tv0 + pos + 5 + disp) & 0xFFFFFFFF
                first_byte = _in_text(target)
                if first_byte is not None and (target in starts or first_byte in _VALID_LEAF_OPCODES):
                    starts.add(target)

        ctx.func_starts = sorted(starts)
        func_set = set(ctx.func_starts)
        va_to_export: Dict[int, str] = {va: nm for nm, va in ctx.exports.items()}

        edges: List[Tuple[int, int, str]] = []
        for tv0, _tv1, sec_bytes in text_ranges:
            n_sec = len(sec_bytes)
            for pos in range(max(0, n_sec - 4)):
                if sec_bytes[pos] != 0xE8:
                    continue
                disp = struct.unpack_from('<i', sec_bytes, pos + 1)[0]
                site_va = tv0 + pos
                target = (site_va + 5 + disp) & 0xFFFFFFFF
                if target not in func_set and target not in ctx.plt:
                    continue
                idx = bisect.bisect_right(ctx.func_starts, site_va) - 1
                owner = ctx.func_starts[idx] if idx >= 0 else site_va
                label = ctx.plt.get(target, "") or va_to_export.get(target, "")
                edges.append((owner, target, label))

        ctx.call_edges = edges
        ctx._build_indices()
        ctx._build_string_xref_index_i386_coff(text_ranges)
        return ctx

    def _build_string_xref_index_i386_coff(
        self, text_ranges: List[Tuple[int, int, bytes]]
    ) -> None:
        """Scan COFF .text for 4-byte LE absolute string VAs (numpy or pure-Python)."""
        if not self.strings or not text_ranges:
            return
        str_xref: Dict[int, List[int]] = {}
        func_str: Dict[int, List[int]] = {}

        if _NUMPY_OK:
            from numpy.lib.stride_tricks import as_strided

            str_va_arr = _va_arr_to_i64(sorted(self.strings.keys()))
            for tv0, _tv1, sec_bytes in text_ranges:
                n_sec = len(sec_bytes)
                if n_sec < 4:
                    continue
                buf_u8 = np.frombuffer(sec_bytes, dtype=np.uint8)
                end = n_sec - 3
                windows = as_strided(buf_u8, shape=(end, 4), strides=(1, 1))
                abs_u32 = (
                    windows[:, 0].astype(np.uint32)
                    | (windows[:, 1].astype(np.uint32) << 8)
                    | (windows[:, 2].astype(np.uint32) << 16)
                    | (windows[:, 3].astype(np.uint32) << 24)
                )
                positions = np.arange(end, dtype=np.int64)
                candidate_vas = abs_u32.astype(np.int64)
                hits = np.searchsorted(str_va_arr, candidate_vas)
                clipped = np.minimum(hits, len(str_va_arr) - 1)
                valid = str_va_arr[clipped] == candidate_vas
                for pos, sva in zip(positions[valid].tolist(), candidate_vas[valid].tolist()):
                    code_va = tv0 + int(pos)
                    sva = int(sva)
                    fva = self.func_containing(code_va)
                    if fva is None:
                        continue
                    str_xref.setdefault(sva, []).append(code_va)
                    func_str.setdefault(fva, []).append(sva)
        else:
            str_vas = set(self.strings.keys())
            for tv0, _tv1, sec_bytes in text_ranges:
                n_sec = len(sec_bytes)
                for pos in range(max(0, n_sec - 3)):
                    sva = struct.unpack_from('<I', sec_bytes, pos)[0]
                    if sva not in str_vas:
                        continue
                    code_va = tv0 + pos
                    fva = self.func_containing(code_va)
                    if fva is None:
                        continue
                    str_xref.setdefault(sva, []).append(code_va)
                    func_str.setdefault(fva, []).append(sva)

        self._str_xref_idx = str_xref
        self._func_str_idx = {k: list(dict.fromkeys(v)) for k, v in func_str.items()}

    # ── IBM 4690 / FlexOS .286 (x86_16) support ───────────────────────────────

    @classmethod
    def _build_flexos_286(cls, data: bytes, path: str, sha: str) -> "BinaryContext":
        import bisect
        from ablation.flexos.cmd286 import parse_flexos_286

        ctx = cls()
        ctx.path = path
        ctx.sha256 = sha
        try:
            flex = parse_flexos_286(data, path or "<memory>")
        except Exception:
            return ctx

        ctx.arch = 'x86_16'
        ctx.base_va = 0

        for grp in flex.groups:
            if grp.group_type in (2, 3, 8) and grp.data:
                seg_va = (grp.base_paragraph * 16) if grp.base_paragraph else (0x10000 + grp.file_offset)
                _extract_strings_into(grp.data, seg_va, ctx.strings)
        if not ctx.strings and flex.code_bytes:
            _extract_strings_into(flex.code_bytes, 0, ctx.strings)

        for rec in flex.rll_records:
            if rec.name:
                ctx.exports.setdefault(rec.name, rec.offset)

        code = flex.code_bytes
        n_code = len(code)
        entry = flex.entry_offset if 0 <= flex.entry_offset < n_code else 0

        starts: Set[int] = set()
        if n_code > 0:
            starts.add(entry)
        for rec in flex.rll_records:
            if rec.kind == 'entry' and 0 <= rec.offset < n_code:
                starts.add(rec.offset)

        for pat in (b'\x55\x8b\xec', b'\x55\x89\xe5'):
            pos = entry
            while True:
                idx = code.find(pat, pos)
                if idx < 0:
                    break
                starts.add(idx)
                pos = idx + 1
        for pos in range(entry, max(entry, n_code - 3)):
            if code[pos] == 0xC8 and code[pos + 3] == 0x00:
                starts.add(pos)

        _VALID_16_OPCODES = (
            0x55, 0xC8, 0x53, 0x56, 0x57, 0x50, 0x51, 0x52,
            0x83, 0x81, 0x8B, 0xB8, 0x31, 0x33, 0xC3, 0xCB, 0xE9, 0xEB,
        )
        for pos in range(entry, max(entry, n_code - 2)):
            if code[pos] != 0xE8:
                continue
            disp16 = struct.unpack_from('<h', code, pos + 1)[0]
            target = (pos + 3 + disp16) & 0xFFFF
            if entry <= target < n_code and (target in starts or code[target] in _VALID_16_OPCODES):
                starts.add(target)

        ctx.func_starts = sorted(starts)
        func_set = set(ctx.func_starts)
        va_to_export: Dict[int, str] = {va: nm for nm, va in ctx.exports.items()}

        edges: List[Tuple[int, int, str]] = []
        for pos in range(entry, max(entry, n_code - 2)):
            if code[pos] != 0xE8:
                continue
            disp16 = struct.unpack_from('<h', code, pos + 1)[0]
            target = (pos + 3 + disp16) & 0xFFFF
            if target not in func_set:
                continue
            idx = bisect.bisect_right(ctx.func_starts, pos) - 1
            owner = ctx.func_starts[idx] if idx >= 0 else pos
            label = va_to_export.get(target, "")
            edges.append((owner, target, label))

        ctx.call_edges = edges
        ctx._build_indices()
        return ctx

    # ── x86-16 PCI/PnP Option ROM & Flat Reset-Vector ROM support ─────────────

    @classmethod
    def _build_x86_rom(cls, data: bytes, path: str, sha: str) -> "BinaryContext":
        import bisect
        from ablation.rom.option_rom import is_option_rom, parse_option_rom
        from ablation.rom.x86_rom import parse_x86_rom

        ctx = cls()
        ctx.path = path
        ctx.sha256 = sha
        ctx.arch = 'x86_16'
        starts: Set[int] = set()

        if is_option_rom(data):
            try:
                bundle = parse_option_rom(data, source=path or "<memory>")
            except Exception:
                return ctx
            ctx.base_va = 0
            code_len = bundle.images[0].declared_size if bundle.images else len(data)
            code = data[:code_len]
            _extract_strings_into(code, 0, ctx.strings)
            for img in bundle.images:
                base = img.file_offset
                starts.add(base + img.init_entry_offset)
                ctx.exports[f"_rom{img.index}_init"] = base + img.init_entry_offset
                if img.init_jump_target is not None:
                    starts.add(base + img.init_jump_target)
                    ctx.exports[f"_rom{img.index}_init_target"] = base + img.init_jump_target
        else:
            try:
                rom = parse_x86_rom(data, source=path or "<memory>", max_insns=8)
            except Exception:
                return ctx
            ctx.base_va = 0
            code = data
            _extract_strings_into(code, 0, ctx.strings)
            starts.add(rom.reset_vector.file_offset)
            ctx.exports["_rom_reset_vector"] = rom.reset_vector.file_offset
            if rom.reset_vector.target_file_offset is not None:
                starts.add(rom.reset_vector.target_file_offset)
                ctx.exports["_rom_reset_entry"] = rom.reset_vector.target_file_offset
            if rom.offset0_disasm:
                starts.add(0)
                ctx.exports["_rom_offset0_entry"] = 0

        n_code = len(code)
        for pat in (b'\x55\x8b\xec', b'\x55\x89\xe5'):
            pos = 0
            while True:
                idx = code.find(pat, pos)
                if idx < 0:
                    break
                starts.add(idx)
                pos = idx + 1
        for pos in range(max(0, n_code - 3)):
            if code[pos] == 0xC8 and code[pos + 3] == 0x00:
                starts.add(pos)

        _VALID_16_OPCODES = (
            0x55, 0xC8, 0x53, 0x56, 0x57, 0x50, 0x51, 0x52,
            0x83, 0x81, 0x8B, 0xB8, 0x31, 0x33, 0xC3, 0xCB, 0xE9, 0xEB, 0xFA,
        )
        for pos in range(max(0, n_code - 2)):
            if code[pos] != 0xE8:
                continue
            disp16 = struct.unpack_from('<h', code, pos + 1)[0]
            seg_base = pos & ~0xFFFF
            target = seg_base + ((pos + 3 + disp16) & 0xFFFF)
            if 0 <= target < n_code and (target in starts or code[target] in _VALID_16_OPCODES):
                starts.add(target)

        ctx.func_starts = sorted(starts)
        func_set = set(ctx.func_starts)
        va_to_export: Dict[int, str] = {va: nm for nm, va in ctx.exports.items()}

        edges: List[Tuple[int, int, str]] = []
        for pos in range(max(0, n_code - 2)):
            if code[pos] != 0xE8:
                continue
            disp16 = struct.unpack_from('<h', code, pos + 1)[0]
            seg_base = pos & ~0xFFFF
            target = seg_base + ((pos + 3 + disp16) & 0xFFFF)
            if target not in func_set:
                continue
            idx = bisect.bisect_right(ctx.func_starts, pos) - 1
            owner = ctx.func_starts[idx] if idx >= 0 else pos
            edges.append((owner, target, va_to_export.get(target, "")))

        ctx.call_edges = edges
        ctx._build_indices()
        return ctx

    # ── IBM CHRP PPC32 sectionless boot image support ─────────────────────────

    @classmethod
    def _build_chrp_ppc32_boot(cls, data: bytes, path: str, sha: str) -> "BinaryContext":
        import bisect
        from ablation.powerfw.chrp import parse_chrp_boot_image

        ctx = cls()
        ctx.path = path
        ctx.sha256 = sha
        try:
            chrp = parse_chrp_boot_image(data, source=path or "<memory>", decompress_kernel=False)
        except Exception:
            return ctx

        ctx.arch = 'ppc32'
        ctx.base_va = chrp.entry_va
        ctx.exports["_chrp_entry"] = chrp.entry_va

        # Identify the bootstrap stub span inside the primary PT_LOAD segment
        # (stop before compressed kernel payload when a bosboot descriptor is present).
        stub_ph = None
        for ph in chrp.program_headers:
            if ph.p_type == 1 and ph.p_vaddr <= chrp.entry_va < ph.p_vaddr + ph.p_filesz:
                stub_ph = ph
                break
        if stub_ph is None:
            ctx.func_starts = [chrp.entry_va]
            ctx._build_indices()
            return ctx

        stub_file_start = stub_ph.p_offset
        stub_file_end = min(len(data), stub_ph.p_offset + stub_ph.p_filesz)
        if chrp.bosboot is not None and stub_file_start < chrp.bosboot.kernel_offset < stub_file_end:
            stub_file_end = chrp.bosboot.kernel_offset
        stub_bytes = data[stub_file_start:stub_file_end]
        stub_va = stub_ph.p_vaddr
        stub_end_va = stub_va + len(stub_bytes)

        _extract_strings_into(stub_bytes, stub_va, ctx.strings)

        starts: Set[int] = {chrp.entry_va}
        # PPC32 prologues (mflr r0 = 0x7c0802a6) and direct bl call targets
        raw_calls: List[Tuple[int, int]] = []
        n_words = len(stub_bytes) // 4
        for wi in range(n_words):
            w = struct.unpack_from(">I", stub_bytes, wi * 4)[0]
            va = stub_va + wi * 4
            if w == 0x7C0802A6:
                starts.add(va)
            elif (w & 0xFC000003) == 0x48000001:  # bl rel26 (AA=0, LK=1)
                li = w & 0x03FFFFFC
                if li & 0x02000000:
                    li -= 0x04000000
                target = va + li
                if stub_va <= target < stub_end_va and li != 4:
                    starts.add(target)
                    raw_calls.append((va, target))

        ctx.func_starts = sorted(starts)
        edges: List[Tuple[int, int, str]] = []
        for call_va, target in raw_calls:
            idx = bisect.bisect_right(ctx.func_starts, call_va) - 1
            owner = ctx.func_starts[idx] if idx >= 0 else call_va
            edges.append((owner, target, ""))

        ctx.call_edges = edges
        ctx._build_indices()
        return ctx

    # -- SPARC ELF PLT and call-graph support ---------------------------------

    def _extract_plt_sparc(self, binary) -> None:
        try:
            rela_plt = binary.get_section(".rela.plt")
            if rela_plt is not None:
                raw = bytes(rela_plt.content)
                is_64 = (self.arch == 'sparc64')
                step = 24 if is_64 else 12
                for off in range(0, len(raw) - step + 1, step):
                    if is_64:
                        r_offset, r_info = struct.unpack_from(">QQ", raw, off)
                        sym_idx = r_info >> 32
                    else:
                        r_offset, r_info = struct.unpack_from(">II", raw, off)
                        sym_idx = r_info >> 8
                    try:
                        sym = binary.dynamic_symbols[sym_idx]
                        if sym.name:
                            self.plt[r_offset] = sym.name.split('@')[0]
                    except Exception:
                        pass
        except Exception:
            pass
        if not self.plt:
            try:
                for rel in binary.relocations:
                    if rel.has_symbol and rel.symbol.name and 'JMP_SLOT' in str(getattr(rel, 'type', '')):
                        self.plt[int(rel.address)] = rel.symbol.name.split('@')[0]
            except Exception:
                pass

    def _build_call_graph_sparc(self, data: bytes, binary) -> None:
        """SPARC/SPARC64 direct CALL scan (op == 1, disp30 << 2, big-endian) + ET_REL .rela.text."""
        import bisect

        text_sec = binary.get_section(".text")
        if not text_sec:
            return
        sec_data = bytes(text_sec.content)
        sec_va = int(text_sec.virtual_address)
        n_words = len(sec_data) // 4
        if n_words == 0:
            return

        # S116-GAP-1 + S118-GAP-3: Resolve .rela.text R_SPARC_WPLT30 (18) / R_SPARC_WDISP30 (7)
        # on BOTH unlinked SPARC/SPARC64 ELF ET_REL objects AND non-PIC ET_DYN DT_TEXTREL libs.
        try:
            ft_str = str(getattr(binary.header, "file_type", ""))
        except Exception:
            ft_str = ""
        is_et_rel = ft_str.endswith(".REL") or ft_str == "REL"
        has_rela_text = binary.get_section(".rela.text") is not None

        starts: Set[int] = set(self.func_starts)
        va_to_export: Dict[int, str] = {va: nm for nm, va in self.exports.items()}
        edges: List[Tuple[int, int, str]] = []
        reloc_sites: Set[int] = set()

        if is_et_rel or has_rela_text:
            ext_base = 0xFFFFFFFE00000000 if self.arch == "sparc64" else 0xFE000000
            ext_va_by_name: Dict[str, int] = {}
            try:
                rels = list(binary.relocations)
            except Exception:
                rels = []
            for rel in rels:
                rsec = getattr(rel, "section", None)
                if is_et_rel:
                    if rsec is None or getattr(rsec, "name", "") != ".text":
                        continue
                else:
                    if not (sec_va <= int(rel.address) < sec_va + len(sec_data)):
                        continue
                rtype = str(getattr(rel, "type", ""))
                if "WPLT30" not in rtype and "WDISP30" not in rtype:
                    continue
                rel_off = int(rel.address) - sec_va
                if rel_off < 0 or rel_off + 4 > len(sec_data) or (rel_off & 3) != 0:
                    continue
                word = struct.unpack_from(">I", sec_data, rel_off)[0]
                if (word >> 30) != 1:
                    continue
                sym = getattr(rel, "symbol", None)
                if sym is None:
                    continue
                sym_name = (getattr(sym, "name", "") or "").split("@")[0]
                sym_sec = getattr(sym, "section", None)
                sym_val = int(getattr(sym, "value", 0) or 0)
                if sym_sec is not None and getattr(sym_sec, "name", "") == ".text":
                    target_va = (sec_va + sym_val) if is_et_rel else sym_val
                    starts.add(target_va)
                    label = sym_name or va_to_export.get(target_va, "")
                elif (not is_et_rel) and sym_val and sec_va <= sym_val < sec_va + len(sec_data):
                    target_va = sym_val
                    starts.add(target_va)
                    label = sym_name or va_to_export.get(target_va, "")
                elif sym_name:
                    target_va = ext_va_by_name.get(sym_name)
                    if target_va is None:
                        target_va = ext_base + len(ext_va_by_name) * 4
                        ext_va_by_name[sym_name] = target_va
                        self.plt[target_va] = sym_name
                    label = sym_name
                else:
                    continue
                site_va = sec_va + rel_off
                reloc_sites.add(site_va)
                edges.append((site_va, int(target_va), label))

        raw_calls: List[Tuple[int, int]] = []
        sec_end = sec_va + len(sec_data)
        for wi in range(n_words):
            va = sec_va + wi * 4
            if va in reloc_sites:
                continue
            word = struct.unpack_from(">I", sec_data, wi * 4)[0]
            if (word >> 30) != 1:
                continue
            disp30 = word & 0x3FFFFFFF
            if disp30 & 0x20000000:
                disp30 -= 0x40000000
            target = (va + (disp30 << 2)) & 0xFFFFFFFFFFFFFFFF
            if target == va + 8:
                continue  # PIC get-PC idiom: call .+8
            if is_et_rel and target == va:
                continue  # Unrelocated placeholder `call .+0`
            if target in self.plt or (sec_va <= target < sec_end):
                if sec_va <= target < sec_end:
                    starts.add(target)
                raw_calls.append((va, target))
        self.func_starts = sorted(starts)

        final_edges: List[Tuple[int, int, str]] = []
        for site_va, target_va, label in edges:
            idx = bisect.bisect_right(self.func_starts, site_va) - 1
            owner = self.func_starts[idx] if idx >= 0 else site_va
            final_edges.append((owner, target_va, label))
        for call_va, target in raw_calls:
            idx = bisect.bisect_right(self.func_starts, call_va) - 1
            owner = self.func_starts[idx] if idx >= 0 else call_va
            label = self.plt.get(target, "") or va_to_export.get(target, "")
            final_edges.append((owner, target, label))
        self.call_edges = final_edges

    # -- PA-RISC ELF32/64 (HP-UX) and Linux s390/s390x ELF support -----------

    def _extract_plt_parisc(self, binary) -> None:
        """Extract PLT function-descriptor symbols from PA-RISC ELF (.rela.plt)."""
        try:
            rela_plt = binary.get_section(".rela.plt")
            if rela_plt is not None:
                raw = bytes(rela_plt.content)
                is_64 = (self.arch == 'parisc64')
                step = 24 if is_64 else 12
                for off in range(0, len(raw) - step + 1, step):
                    if is_64:
                        r_offset, r_info = struct.unpack_from(">QQ", raw, off)
                        sym_idx = r_info >> 32
                    else:
                        r_offset, r_info = struct.unpack_from(">II", raw, off)
                        sym_idx = r_info >> 8
                    try:
                        sym = binary.dynamic_symbols[sym_idx]
                        if sym.name:
                            self.plt[r_offset] = sym.name.split('@')[0]
                    except Exception:
                        pass
        except Exception:
            pass
        if not self.plt:
            try:
                for rel in binary.pltgot_relocations:
                    if rel.has_symbol and rel.symbol.name:
                        self.plt[int(rel.address)] = rel.symbol.name.split('@')[0]
            except Exception:
                pass

    def _build_call_graph_parisc(self, data: bytes, binary) -> None:
        """PA-RISC ELF32/64 call graph via .opd, .PARISC.unwind, and BL/B,L scan."""
        import bisect
        from ablation.hpux.pa_risc import extract_17, extract_22

        text_sec = binary.get_section(".text")
        if not text_sec:
            return
        sec_data = bytes(text_sec.content)
        sec_va = int(text_sec.virtual_address)
        sec_end = sec_va + len(sec_data)
        n_words = len(sec_data) // 4
        if n_words == 0:
            return

        starts: Set[int] = set(self.func_starts)
        # 1. Official Procedure Descriptors (.opd, 32 B each on PA-RISC64: [16:24] = code_va)
        try:
            opd_sec = binary.get_section(".opd")
            if opd_sec is not None and self.arch == 'parisc64':
                opd_raw = bytes(opd_sec.content)
                for off in range(0, len(opd_raw) - 31, 32):
                    code_va = struct.unpack_from(">Q", opd_raw, off + 16)[0]
                    if sec_va <= code_va < sec_end and (code_va & 3) == 0:
                        starts.add(code_va)
        except Exception:
            pass

        # 2. Unwind table (.PARISC.unwind): PA-RISC64 entries are 24 B (start, end, info) or 16 B on 32-bit
        try:
            uw_sec = binary.get_section(".PARISC.unwind")
            if uw_sec is not None:
                uw_raw = bytes(uw_sec.content)
                if self.arch == 'parisc64' and len(uw_raw) % 24 == 0:
                    for off in range(0, len(uw_raw) - 23, 24):
                        u_start = struct.unpack_from(">Q", uw_raw, off)[0]
                        if sec_va <= u_start < sec_end and (u_start & 3) == 0:
                            starts.add(u_start)
                elif len(uw_raw) % 16 == 0:
                    for off in range(0, len(uw_raw) - 15, 16):
                        u_start = struct.unpack_from(">I", uw_raw, off)[0]
                        if sec_va <= u_start < sec_end and (u_start & 3) == 0:
                            starts.add(u_start)
        except Exception:
            pass

        # 3. Scan .text for PA-RISC BL / B,L (opcode 0x3A, subop 0 -> 17-bit disp, subop 5 -> 22-bit disp)
        raw_calls: List[Tuple[int, int]] = []
        for wi in range(n_words):
            word = struct.unpack_from(">I", sec_data, wi * 4)[0]
            if (word >> 26) != 0x3A:
                continue
            subop = (word >> 13) & 0x7
            va = sec_va + wi * 4
            if subop == 0:
                link_reg = (word >> 21) & 0x1F
                if link_reg == 0:
                    continue
                disp = extract_17(word)
            elif subop == 5:
                disp = extract_22(word)
            else:
                continue
            target = va + 8 + disp
            if target == va + 8:
                continue
            if target in self.plt or (sec_va <= target < sec_end and (target & 3) == 0):
                if sec_va <= target < sec_end:
                    starts.add(target)
                raw_calls.append((va, target))

        self.func_starts = sorted(starts)
        va_to_export: Dict[int, str] = {va: nm for nm, va in self.exports.items()}
        edges: List[Tuple[int, int, str]] = []
        for call_va, target in raw_calls:
            idx = bisect.bisect_right(self.func_starts, call_va) - 1
            owner = self.func_starts[idx] if idx >= 0 else call_va
            label = self.plt.get(target, "") or va_to_export.get(target, "")
            edges.append((owner, target, label))
        self.call_edges = edges

    def _extract_plt_s390(self, binary) -> None:
        """Extract PLT stub VAs for Linux s390/s390x ELF via .rela.plt + .plt LARL stubs."""
        got_to_sym: Dict[int, str] = {}
        ordered_syms: List[str] = []
        try:
            rela_plt = binary.get_section(".rela.plt")
            if rela_plt is not None:
                raw = bytes(rela_plt.content)
                is_64 = (self.arch == 's390x')
                step = 24 if is_64 else 12
                for off in range(0, len(raw) - step + 1, step):
                    if is_64:
                        r_offset, r_info = struct.unpack_from(">QQ", raw, off)
                        sym_idx = r_info >> 32
                    else:
                        r_offset, r_info = struct.unpack_from(">II", raw, off)
                        sym_idx = r_info >> 8
                    try:
                        sym = binary.dynamic_symbols[sym_idx]
                        if sym.name:
                            clean = sym.name.split('@')[0]
                            got_to_sym[r_offset] = clean
                            ordered_syms.append(clean)
                    except Exception:
                        pass
        except Exception:
            pass
        if not got_to_sym:
            try:
                for rel in binary.pltgot_relocations:
                    if rel.has_symbol and rel.symbol.name:
                        clean = rel.symbol.name.split('@')[0]
                        got_to_sym[int(rel.address)] = clean
                        ordered_syms.append(clean)
            except Exception:
                pass
        if not got_to_sym:
            return

        try:
            plt_sec = binary.get_section(".plt")
            if plt_sec is None:
                return
            plt_data = bytes(plt_sec.content)
            plt_va = int(plt_sec.virtual_address)
            # Standard s390x PLT stub opens with: c0 10 <i32 rel_halfwords> (LARL %r1, got_entry)
            for off in range(32, len(plt_data) - 5, 2):
                if plt_data[off] == 0xC0 and plt_data[off + 1] == 0x10:
                    disp = struct.unpack_from(">i", plt_data, off + 2)[0]
                    stub_va = plt_va + off
                    got_va = stub_va + disp * 2
                    sym_name = got_to_sym.get(got_va)
                    if sym_name:
                        self.plt[stub_va] = sym_name
            if not self.plt and ordered_syms and len(plt_data) >= 32 + len(ordered_syms) * 32:
                for idx, sym_name in enumerate(ordered_syms):
                    self.plt[plt_va + 32 + idx * 32] = sym_name
        except Exception:
            pass

    def _build_call_graph_s390(self, data: bytes, binary) -> None:
        """Linux s390/s390x ELF call graph via BRASL/BRAS plus 31-bit literal-pool BASR/BAS calls."""
        import bisect

        text_sec = binary.get_section(".text")
        if not text_sec:
            return
        sec_data = bytes(text_sec.content)
        sec_va = int(text_sec.virtual_address)
        sec_end = sec_va + len(sec_data)
        n_bytes = len(sec_data)
        if n_bytes < 4:
            return

        starts: Set[int] = set(self.func_starts)
        # Standard s390x prologue: STMG r6..r15, disp(r15)
        # Standard 31-bit s390 prologue: STM rX..r15, disp(r15) (90 _F F___)
        for off in range(0, n_bytes - 5, 2):
            if sec_data[off] == 0xEB and (sec_data[off + 1] & 0x0F) == 0x0F and (sec_data[off + 2] >> 4) == 0x0F and sec_data[off + 5] == 0x24:
                starts.add(sec_va + off)
            elif self.arch == "s390" and sec_data[off] == 0x90 and (sec_data[off + 1] & 0x0F) == 0x0F and (sec_data[off + 2] >> 4) == 0x0F:
                starts.add(sec_va + off)

        raw_calls: List[Tuple[int, int]] = []
        # S118-GAP-1: Track 31-bit s390 inline literal pools anchored by `bras %r13, <after_pool>`
        # (a7 d5 <imm16>) followed by `l %rN, disp(%r13)` + `la %rN, 0(%r13, %rN)` / `ar %rN, %r13`
        # + optional `lr %rM, %rN` + `basr %r14, %rM` (or `bas %r14, 0(%rN, %r13)`).
        pool_base_va: Optional[int] = None
        pool_end_va: int = 0
        reg_rel_off: Dict[int, int] = {}
        reg_abs_va: Dict[int, int] = {}
        is_s390_31 = (self.arch == "s390")

        off = 0
        while off <= n_bytes - 2:
            va = sec_va + off
            if is_s390_31 and pool_base_va is not None and pool_base_va <= va < pool_end_va:
                off = max(off + 2, pool_end_va - sec_va)
                continue
            b0 = sec_data[off]
            b1 = sec_data[off + 1]

            # 6-byte BRASL %r14, target (c0 e5 <i32>)
            if b0 == 0xC0 and (b1 & 0x0F) == 0x05 and off + 6 <= n_bytes:
                if (b1 >> 4) == 14:
                    disp = struct.unpack_from(">i", sec_data, off + 2)[0]
                    target = va + disp * 2
                    if target != va and (target & 1) == 0 and (target in self.plt or (sec_va <= target < sec_end)):
                        if sec_va <= target < sec_end:
                            starts.add(target)
                        raw_calls.append((va, target))
                off += 6 if is_s390_31 else 2
                continue

            # 4-byte BRAS %rR, target (a7 r5 <i16>)
            if b0 == 0xA7 and (b1 & 0x0F) == 0x05 and off + 4 <= n_bytes:
                r_link = b1 >> 4
                disp = struct.unpack_from(">h", sec_data, off + 2)[0]
                target = va + disp * 2
                if is_s390_31 and r_link == 13 and disp > 0 and target <= sec_end:
                    pool_base_va = va + 4
                    pool_end_va = target
                    reg_rel_off.clear()
                    reg_abs_va.clear()
                    off = target - sec_va
                    continue
                if r_link == 14 and target != va and (target & 1) == 0:
                    if target in self.plt or (sec_va <= target < sec_end):
                        if sec_va <= target < sec_end:
                            starts.add(target)
                        raw_calls.append((va, target))
                off += 4 if is_s390_31 else 2
                continue

            if is_s390_31 and pool_base_va is not None:
                # L %rR, disp(%r13): 58 R0 D<disp12>
                if b0 == 0x58 and (b1 & 0x0F) == 0 and off + 4 <= n_bytes:
                    r_dst = b1 >> 4
                    b2 = sec_data[off + 2]
                    if (b2 >> 4) == 13:
                        d12 = ((b2 & 0x0F) << 8) | sec_data[off + 3]
                        p_off = (pool_base_va - sec_va) + d12
                        if 0 <= p_off <= n_bytes - 4:
                            w = struct.unpack_from(">i", sec_data, p_off)[0]
                            reg_rel_off[r_dst] = w
                            reg_abs_va.pop(r_dst, None)
                    else:
                        reg_rel_off.pop(r_dst, None)
                        reg_abs_va.pop(r_dst, None)
                    off += 4
                    continue
                # LA %rR, disp(%rX, %rB): 41 RX B<disp12>
                if b0 == 0x41 and off + 4 <= n_bytes:
                    r_dst = b1 >> 4
                    r_idx = b1 & 0x0F
                    b2 = sec_data[off + 2]
                    r_base = b2 >> 4
                    d12 = ((b2 & 0x0F) << 8) | sec_data[off + 3]
                    if r_base == 13 and r_idx in reg_rel_off:
                        reg_abs_va[r_dst] = (pool_base_va + reg_rel_off[r_idx] + d12) & 0x7FFFFFFF
                    elif r_idx == 13 and r_base in reg_rel_off:
                        reg_abs_va[r_dst] = (pool_base_va + reg_rel_off[r_base] + d12) & 0x7FFFFFFF
                    else:
                        reg_abs_va.pop(r_dst, None)
                    off += 4
                    continue
                # AR %rDst, %rSrc (1A DS) where src == 13
                if b0 == 0x1A:
                    r_dst, r_src = b1 >> 4, b1 & 0x0F
                    if r_src == 13 and r_dst in reg_rel_off:
                        reg_abs_va[r_dst] = (pool_base_va + reg_rel_off[r_dst]) & 0x7FFFFFFF
                    else:
                        reg_abs_va.pop(r_dst, None)
                    off += 2
                    continue
                # LR %rDst, %rSrc (18 DS)
                if b0 == 0x18:
                    r_dst, r_src = b1 >> 4, b1 & 0x0F
                    if r_src in reg_abs_va:
                        reg_abs_va[r_dst] = reg_abs_va[r_src]
                    else:
                        reg_abs_va.pop(r_dst, None)
                    if r_src in reg_rel_off:
                        reg_rel_off[r_dst] = reg_rel_off[r_src]
                    else:
                        reg_rel_off.pop(r_dst, None)
                    off += 2
                    continue
                # BASR %r14, %rTgt (0D E<tgt>)
                if b0 == 0x0D and (b1 >> 4) == 14:
                    r_tgt = b1 & 0x0F
                    target = reg_abs_va.get(r_tgt)
                    if target is not None and target != va and (target & 1) == 0:
                        if target in self.plt or (sec_va <= target < sec_end):
                            if sec_va <= target < sec_end:
                                starts.add(target)
                            raw_calls.append((va, target))
                    off += 2
                    continue
                # BAS %r14, disp(%rX, %rB) (4D EX B<disp12>)
                if b0 == 0x4D and (b1 >> 4) == 14 and off + 4 <= n_bytes:
                    r_idx = b1 & 0x0F
                    b2 = sec_data[off + 2]
                    r_base = b2 >> 4
                    d12 = ((b2 & 0x0F) << 8) | sec_data[off + 3]
                    target = None
                    if r_base == 13 and r_idx in reg_rel_off:
                        target = (pool_base_va + reg_rel_off[r_idx] + d12) & 0x7FFFFFFF
                    elif r_idx == 13 and r_base in reg_rel_off:
                        target = (pool_base_va + reg_rel_off[r_base] + d12) & 0x7FFFFFFF
                    if target is not None and target != va and (target & 1) == 0:
                        if target in self.plt or (sec_va <= target < sec_end):
                            if sec_va <= target < sec_end:
                                starts.add(target)
                            raw_calls.append((va, target))
                    off += 4
                    continue

            # Advance by exact S/390 instruction length (top 2 bits of opcode: 00->2, 01/10->4, 11->6)
            if is_s390_31:
                top2 = b0 >> 6
                step = 2 if top2 == 0 else (6 if top2 == 3 else 4)
                off += step
            else:
                off += 2

        self.func_starts = sorted(starts)
        va_to_export: Dict[int, str] = {va: nm for nm, va in self.exports.items()}
        edges: List[Tuple[int, int, str]] = []
        for call_va, target in raw_calls:
            idx = bisect.bisect_right(self.func_starts, call_va) - 1
            owner = self.func_starts[idx] if idx >= 0 else call_va
            label = self.plt.get(target, "") or va_to_export.get(target, "")
            edges.append((owner, target, label))
        self.call_edges = edges

    def _build_string_xref_index_s390(self, data: bytes, binary) -> None:
        """Linux s390/s390x string xrefs via LARL (0xC0 _0) PC-relative halfword offsets."""
        if not self.strings:
            return
        text_sec = binary.get_section(".text")
        if not text_sec:
            return
        sec_data = bytes(text_sec.content)
        sec_va = int(text_sec.virtual_address)
        str_set = self.strings
        str_xref: Dict[int, List[int]] = {}
        func_str: Dict[int, List[int]] = {}
        for off in range(0, len(sec_data) - 5, 2):
            if sec_data[off] == 0xC0 and (sec_data[off + 1] & 0x0F) == 0x00:
                disp = struct.unpack_from(">i", sec_data, off + 2)[0]
                code_va = sec_va + off
                target = code_va + disp * 2
                if target in str_set:
                    fva = self.func_containing(code_va)
                    if fva is not None:
                        str_xref.setdefault(target, []).append(code_va)
                        func_str.setdefault(fva, []).append(target)
        self._str_xref_idx = str_xref
        self._func_str_idx = {k: list(dict.fromkeys(v)) for k, v in func_str.items()}

    @classmethod
    def _build_dos_sys(cls, data: bytes, path: str, sha: str) -> "BinaryContext":
        """Build BinaryContext for a classic 16-bit DOS .SYS device driver."""
        import bisect
        from ablation.rom.dos_sys import parse_dos_sys

        ctx = cls()
        ctx.path = path
        ctx.sha256 = sha
        ctx.arch = 'x86_16'
        ctx.base_va = 0
        try:
            img = parse_dos_sys(data, source=path or "<memory>")
        except Exception:
            return ctx

        starts: Set[int] = set()
        for idx, drv in enumerate(img.drivers):
            tag = drv.device_name or f"drv{idx}"
            if 0 < drv.strategy_offset < len(data):
                starts.add(drv.strategy_offset)
                ctx.exports[f"{tag}_strategy"] = drv.strategy_offset
            if 0 < drv.interrupt_offset < len(data):
                starts.add(drv.interrupt_offset)
                ctx.exports[f"{tag}_interrupt"] = drv.interrupt_offset

        _extract_strings_into(data, 0, ctx.strings)
        raw_calls: List[Tuple[int, int]] = []
        for pos in range(18, len(data) - 3):
            if data[pos] == 0xE8:
                disp = struct.unpack_from("<h", data, pos + 1)[0]
                target = (pos + 3 + disp) & 0xFFFF
                if 18 <= target < len(data):
                    starts.add(target)
                    raw_calls.append((pos, target))

        ctx.func_starts = sorted(starts)
        va_to_exp = {va: nm for nm, va in ctx.exports.items()}
        edges: List[Tuple[int, int, str]] = []
        for cva, target in raw_calls:
            i = bisect.bisect_right(ctx.func_starts, cva) - 1
            owner = ctx.func_starts[i] if i >= 0 else cva
            edges.append((owner, target, va_to_exp.get(target, "")))
        ctx.call_edges = edges
        ctx._build_indices()
        return ctx

    # -- OS/2 1.x NE, OS/2 2.x LX/LE, and 16-bit DOS MZ support ---------------

    @classmethod
    def _build_os2_ne(cls, data: bytes, path: str, sha: str) -> "BinaryContext":
        import bisect
        from ablation.os2.ne import parse_ne

        ctx = cls()
        ctx.path = path
        ctx.sha256 = sha
        ctx.arch = 'x86_16'
        ctx.base_va = 0
        try:
            ne = parse_ne(data, source=path or "<memory>")
        except Exception:
            return ctx

        starts: Set[int] = set()
        entry_cs = int(ne.header.get("entry_cs", 0) or 0)
        entry_ip = int(ne.header.get("entry_ip", 0) or 0)
        if entry_cs > 0:
            entry_va = (entry_cs << 16) | entry_ip
            starts.add(entry_va)
            ctx.exports["_ne_entry"] = entry_va

        for exp in ne.exports:
            if exp.segment > 0:
                eva = (exp.segment << 16) | (exp.offset & 0xFFFF)
                starts.add(eva)
                nm = exp.name or f"ord_{exp.ordinal}"
                ctx.exports[nm] = eva

        code_segs: List[Tuple[int, bytes]] = []
        for seg in ne.segments:
            if seg.file_offset <= 0 or seg.file_size <= 0 or seg.file_offset >= len(data):
                continue
            seg_bytes = data[seg.file_offset : min(len(data), seg.file_offset + seg.file_size)]
            seg_va = seg.index << 16
            _extract_strings_into(seg_bytes, seg_va, ctx.strings)
            if "CODE" in seg.flag_names:
                code_segs.append((seg_va, seg_bytes))
                for pat in (b'\x55\x8b\xec', b'\x55\x89\xe5'):
                    pos = 0
                    while True:
                        idx = seg_bytes.find(pat, pos)
                        if idx < 0:
                            break
                        starts.add(seg_va + idx)
                        pos = idx + 1
                for pos in range(max(0, len(seg_bytes) - 3)):
                    if seg_bytes[pos] == 0xC8 and seg_bytes[pos + 3] == 0x00:
                        starts.add(seg_va + pos)

        ctx.func_starts = sorted(starts)
        func_set = set(ctx.func_starts)
        va_to_export: Dict[int, str] = {va: nm for nm, va in ctx.exports.items()}
        edges: List[Tuple[int, int, str]] = []
        for seg_va, seg_bytes in code_segs:
            n_code = len(seg_bytes)
            for pos in range(max(0, n_code - 2)):
                if seg_bytes[pos] != 0xE8:
                    continue
                disp16 = struct.unpack_from('<h', seg_bytes, pos + 1)[0]
                target = seg_va + ((pos + 3 + disp16) & 0xFFFF)
                if target not in func_set and 0 <= (target - seg_va) < n_code:
                    if seg_bytes[target - seg_va] in (0x55, 0xC8, 0x53, 0x56, 0x57, 0x8B, 0xB8):
                        starts.add(target)
                        func_set.add(target)
                if target in func_set:
                    call_va = seg_va + pos
                    idx = bisect.bisect_right(ctx.func_starts, call_va) - 1
                    owner = ctx.func_starts[idx] if idx >= 0 else call_va
                    edges.append((owner, target, va_to_export.get(target, "")))

        # Attribute NE import relocations (S116-GAP-4: target_type is int 1=IMPORTORDINAL, 2=IMPORTNAME)
        # to deterministic synthetic PLT slots (0x7F000000+) and resolve OS/2 1.x system ordinals.
        ord_idx = None
        if ne.header.get("target_os_name") == "OS2_1X":
            try:
                from ablation.os2.ordinals import Os2ExportIndex
                ord_idx = Os2ExportIndex(include_system_tables=True)
            except Exception:
                ord_idx = None
        code_seg_ids = {s.index for s in ne.segments if "CODE" in s.flag_names}
        imp_slot: Dict[str, int] = {}
        next_plt = 0x7F000000
        for rel in ne.relocations:
            if rel.target_type in (1, 2) or rel.target_type_name in ("IMPORTORDINAL", "IMPORTNAME"):
                mod = rel.module_name or f"mod{rel.target_word1}"
                resolved_sym = None
                if rel.import_name:
                    resolved_sym = rel.import_name
                elif ord_idx is not None and rel.import_ordinal is not None:
                    res = ord_idx.resolve(mod, rel.import_ordinal)
                    resolved_sym = res.name
                sym = resolved_sym or (f"@{rel.import_ordinal}" if rel.import_ordinal is not None else f"@{rel.target_word2}")
                label = f"{mod}.{sym}"
                slot = imp_slot.get(label)
                if slot is None:
                    slot = next_plt
                    next_plt += 4
                    imp_slot[label] = slot
                    ctx.plt[slot] = label
                if rel.segment in code_seg_ids:
                    site_va = (rel.segment << 16) | (rel.source_offset & 0xFFFF)
                    idx = bisect.bisect_right(ctx.func_starts, site_va) - 1
                    owner = ctx.func_starts[idx] if idx >= 0 else site_va
                    edges.append((owner, slot, label))
            elif (
                rel.target_type == 0
                and rel.source_type_name == "FAR_ADDR32"
                and rel.segment in code_seg_ids
                and rel.internal_segment
                and rel.internal_segment in code_seg_ids
                and rel.internal_offset is not None
            ):
                target = (rel.internal_segment << 16) | (rel.internal_offset & 0xFFFF)
                starts.add(target)
                site_va = (rel.segment << 16) | (rel.source_offset & 0xFFFF)
                idx = bisect.bisect_right(ctx.func_starts, site_va) - 1
                owner = ctx.func_starts[idx] if idx >= 0 else site_va
                edges.append((owner, target, va_to_export.get(target, "")))

        ctx.func_starts = sorted(starts)
        ctx.call_edges = edges
        ctx._build_indices()
        return ctx

    @classmethod
    def _build_os2_lx(cls, data: bytes, path: str, sha: str) -> "BinaryContext":
        import bisect
        from ablation.os2.lx import parse_lx, reconstruct_lx_object_bytes
        from ablation.os2.ordinals import Os2ExportIndex, resolve_lx_imports

        ctx = cls()
        ctx.path = path
        ctx.sha256 = sha
        ctx.arch = 'x86_32'
        try:
            lx = parse_lx(data, source=path or "<memory>")
        except Exception:
            return ctx

        # S118-GAP-4A: Detect 16-bit OBJALIAS16-only LX modules (BIG_DEFAULT absent on all exec objects)
        exec_objs = [o for o in lx.objects if "EXECUTABLE" in o.flag_names]
        is_16bit_lx = bool(exec_objs) and not any((o.flags & 0x2000) for o in exec_objs)
        if is_16bit_lx:
            ctx.arch = 'x86_16'

        obj_by_idx = {o.index: o for o in lx.objects}
        ctx.base_va = min((o.reloc_base_addr for o in lx.objects if o.reloc_base_addr), default=0x10000)
        page_size = int(lx.header.get("page_size", 4096) or 4096)

        starts: Set[int] = set()
        eip_obj = int(lx.header.get("eip_object", 0) or 0)
        eip_off = int(lx.header.get("eip", 0) or 0)
        if eip_obj in obj_by_idx:
            eva = obj_by_idx[eip_obj].reloc_base_addr + eip_off
            starts.add(eva)
            ctx.exports["_lx_entry"] = eva

        for ent in lx.entries:
            if ent.object_index in obj_by_idx and ent.kind in ("entry16", "entry32", "callgate286"):
                eva = obj_by_idx[ent.object_index].reloc_base_addr + ent.offset
                starts.add(eva)
                nm = ent.name or f"ord_{ent.ordinal}"
                ctx.exports[nm] = eva

        code_objs: List[Tuple[int, bytes, bool]] = []
        total_reconstructed = 0
        for obj in lx.objects:
            if obj.page_table_entries <= 0 or total_reconstructed > 64 * 1024 * 1024:
                continue
            raw_obj = reconstruct_lx_object_bytes(data, lx, obj)
            total_reconstructed += len(raw_obj)
            _extract_strings_into(raw_obj, obj.reloc_base_addr, ctx.strings)
            if "EXECUTABLE" in obj.flag_names:
                obj_is_32 = bool(obj.flags & 0x2000)
                code_objs.append((obj.reloc_base_addr, raw_obj, obj_is_32))
                for pat in (b'\x55\x8b\xec', b'\x55\x89\xe5'):
                    pos = 0
                    while True:
                        idx = raw_obj.find(pat, pos)
                        if idx < 0:
                            break
                        starts.add(obj.reloc_base_addr + idx)
                        pos = idx + 1
                if not obj_is_32:
                    # 16-bit OS/2 C Set/2 & MSC prologue: ENTER imm16, 0 (c8 lo hi 00) after ret/nop/00
                    n_r = len(raw_obj)
                    for pos in range(0, n_r - 4):
                        if raw_obj[pos] == 0xC8 and raw_obj[pos + 3] == 0x00:
                            if pos == 0 or raw_obj[pos - 1] in (0xC3, 0xCB, 0xC9, 0x90, 0xCC, 0x00):
                                frame = struct.unpack_from("<H", raw_obj, pos + 1)[0]
                                if frame <= 0x2000:
                                    starts.add(obj.reloc_base_addr + pos)

        ctx.func_starts = sorted(starts)
        va_to_export: Dict[int, str] = {va: nm for nm, va in ctx.exports.items()}
        edges: List[Tuple[int, int, str]] = []
        for obj_va, raw_obj, obj_is_32 in code_objs:
            n_code = len(raw_obj)
            obj_end = obj_va + n_code
            if obj_is_32:
                for pos in range(max(0, n_code - 4)):
                    if raw_obj[pos] != 0xE8:
                        continue
                    disp32 = struct.unpack_from('<i', raw_obj, pos + 1)[0]
                    target = obj_va + pos + 5 + disp32
                    if obj_va <= target < obj_end and raw_obj[target - obj_va] in (0x55, 0x53, 0x56, 0x57, 0x83, 0x81, 0x8B, 0xE9):
                        starts.add(target)
                        call_va = obj_va + pos
                        idx = bisect.bisect_right(ctx.func_starts, call_va) - 1
                        owner = ctx.func_starts[idx] if idx >= 0 else call_va
                        edges.append((owner, target, va_to_export.get(target, "")))
            else:
                for pos in range(max(0, n_code - 2)):
                    if raw_obj[pos] != 0xE8:
                        continue
                    disp16 = struct.unpack_from('<h', raw_obj, pos + 1)[0]
                    target = obj_va + ((pos + 3 + disp16) & 0xFFFF)
                    if obj_va <= target < obj_end and raw_obj[target - obj_va] in (0x55, 0xC8, 0x53, 0x56, 0x57):
                        starts.add(target)
                        call_va = obj_va + pos
                        idx = bisect.bisect_right(ctx.func_starts, call_va) - 1
                        owner = ctx.func_starts[idx] if idx >= 0 else call_va
                        edges.append((owner, target, va_to_export.get(target, "")))

        # S116-GAP-3: Resolve OS/2 LX import PLT slots deterministically (matching
        # WindowAnalyzer._load_os2_lx) AND attribute every executable-page import fixup
        # site to its owning function in call_edges.
        page_to_va: Dict[int, Tuple[int, bool]] = {}
        for obj in lx.objects:
            if obj.page_table_entries <= 0:
                continue
            is_exec = "EXECUTABLE" in obj.flag_names
            for local_pi in range(obj.page_table_entries):
                page_to_va[obj.page_table_index + local_pi] = (
                    obj.reloc_base_addr + local_pi * page_size,
                    is_exec,
                )

        try:
            ord_idx = Os2ExportIndex(include_system_tables=True)
            resolved = resolve_lx_imports(lx, ord_idx)
            imp_slot: Dict[str, int] = {}
            next_plt = 0x7F000000
            for item in resolved.get("imports", []):
                mod = item.get("module", "")
                sym = (
                    item.get("resolved_name")
                    or item.get("name")
                    or (f"@{item.get('ordinal')}" if item.get("ordinal") is not None else "")
                )
                if mod and sym:
                    label = f"{mod}.{sym}"
                    if label not in imp_slot:
                        imp_slot[label] = next_plt
                        ctx.plt[next_plt] = label
                        next_plt += 4

            sorted_starts = sorted(starts)
            for fix in lx.fixups:
                if fix.target_type not in (1, 2):
                    continue
                mod = fix.module_name or f"mod{fix.object_or_module_index}"
                if fix.target_type == 2 and fix.import_name:
                    sym = fix.import_name
                else:
                    ord_num = fix.target_offset_or_ordinal
                    res_name = ord_idx.resolve(mod, ord_num).name if ord_num is not None else None
                    sym = res_name or (f"@{ord_num}" if ord_num is not None else "")
                if not sym:
                    continue
                label = f"{mod}.{sym}"
                slot = imp_slot.get(label)
                if slot is None:
                    slot = next_plt
                    next_plt += 4
                    imp_slot[label] = slot
                    ctx.plt[slot] = label
                pinfo = page_to_va.get(fix.page)
                if pinfo is None or not pinfo[1]:
                    continue
                page_va = pinfo[0]
                for src_off in fix.source_offsets:
                    if src_off < 0:
                        continue
                    site_va = page_va + src_off
                    idx = bisect.bisect_right(sorted_starts, site_va) - 1
                    owner = sorted_starts[idx] if idx >= 0 else site_va
                    edges.append((owner, slot, label))
        except Exception:
            pass

        ctx.func_starts = sorted(starts)
        ctx.call_edges = edges
        ctx._build_indices()
        return ctx

    @classmethod
    def _build_dos_mz(cls, data: bytes, path: str, sha: str) -> "BinaryContext":
        import bisect
        from ablation.rom.dos_mz import parse_dos_mz

        ctx = cls()
        ctx.path = path
        ctx.sha256 = sha
        ctx.arch = 'x86_16'
        ctx.base_va = 0
        try:
            mz = parse_dos_mz(data, source=path or "<memory>")
        except Exception:
            return ctx

        img_end = min(len(data), mz.declared_image_bytes) if mz.declared_image_bytes > mz.header_bytes else len(data)
        code = data[mz.header_bytes : img_end]
        _extract_strings_into(code, 0, ctx.strings)
        starts: Set[int] = set()
        entry = ((mz.init_cs & 0xFFFF) * 16 + mz.init_ip) & 0xFFFFF
        if 0 <= entry < len(code):
            starts.add(entry)
            ctx.exports["_mz_entry"] = entry

        n_code = len(code)
        for pat in (b'\x55\x8b\xec', b'\x55\x89\xe5'):
            pos = 0
            while True:
                idx = code.find(pat, pos)
                if idx < 0:
                    break
                starts.add(idx)
                pos = idx + 1
        for pos in range(max(0, n_code - 3)):
            if code[pos] == 0xC8 and code[pos + 3] == 0x00:
                starts.add(pos)

        _VALID_16 = (0x55, 0xC8, 0x53, 0x56, 0x57, 0x50, 0x51, 0x52, 0x83, 0x8B, 0xB8, 0x31, 0x33, 0xC3, 0xCB)
        for pos in range(max(0, n_code - 2)):
            if code[pos] != 0xE8:
                continue
            disp16 = struct.unpack_from('<h', code, pos + 1)[0]
            seg_base = pos & ~0xFFFF
            target = seg_base + ((pos + 3 + disp16) & 0xFFFF)
            if 0 <= target < n_code and (target in starts or code[target] in _VALID_16):
                starts.add(target)

        ctx.func_starts = sorted(starts)
        func_set = set(ctx.func_starts)
        va_to_export: Dict[int, str] = {va: nm for nm, va in ctx.exports.items()}
        edges: List[Tuple[int, int, str]] = []
        for pos in range(max(0, n_code - 2)):
            if code[pos] != 0xE8:
                continue
            disp16 = struct.unpack_from('<h', code, pos + 1)[0]
            seg_base = pos & ~0xFFFF
            target = seg_base + ((pos + 3 + disp16) & 0xFFFF)
            if target not in func_set:
                continue
            idx = bisect.bisect_right(ctx.func_starts, pos) - 1
            owner = ctx.func_starts[idx] if idx >= 0 else pos
            edges.append((owner, target, va_to_export.get(target, "")))

        ctx.call_edges = edges
        ctx._build_indices()
        return ctx

    # -- SunOS SPARC a.out, IBM z/OS S/390, IBM i TIMI, Tandem Code 100 TNS ---

    @classmethod
    def _build_sunos_aout(cls, data: bytes, path: str, sha: str) -> "BinaryContext":
        import bisect
        from ablation.sunos import parse_aout

        ctx = cls()
        ctx.path = path
        ctx.sha256 = sha
        ctx.arch = 'sparc'
        try:
            aout = parse_aout(data, path or "<memory>")
        except Exception:
            return ctx

        ctx.base_va = aout.text_base
        text_lo = aout.code_start_va
        text_hi = aout.text_base + aout.header.text_size
        starts: Set[int] = {aout.header.entry} if aout.header.entry else set()
        for sym in aout.symbols:
            if (sym.type & 0x1E) == 0x04 and sym.name:  # N_TEXT
                starts.add(sym.value)
                ctx.exports[sym.name] = sym.value
        if aout.data_bytes:
            _extract_strings_into(aout.data_bytes, aout.data_base, ctx.strings)
        if aout.text_bytes and len(ctx.strings) < 64:
            _extract_strings_into(aout.text_bytes, aout.text_base, ctx.strings)
        if not aout.symbols:
            for pva in aout.sparc_prologue_vas():
                starts.add(pva)
        raw_calls = aout.calls()
        if not aout.symbols:
            for call in raw_calls:
                if call.target is not None and text_lo <= call.target < text_hi and (call.target & 3) == 0:
                    starts.add(call.target)
        ctx.func_starts = sorted(starts)
        va_to_export: Dict[int, str] = {va: nm for nm, va in ctx.exports.items()}
        edges: List[Tuple[int, int, str]] = []
        ext_slot: Dict[str, int] = {}
        next_plt = 0x7F000000
        for call in raw_calls:
            idx = bisect.bisect_right(ctx.func_starts, call.address) - 1
            owner = ctx.func_starts[idx] if idx >= 0 else call.address
            if call.target is not None:
                edges.append((owner, call.target, va_to_export.get(call.target, "")))
            elif call.external_symbol:
                slot = ext_slot.get(call.external_symbol)
                if slot is None:
                    slot = next_plt
                    next_plt += 4
                    ext_slot[call.external_symbol] = slot
                    ctx.plt[slot] = call.external_symbol
                edges.append((owner, slot, call.external_symbol))
        ctx.call_edges = edges
        ctx._build_indices()
        return ctx

    @classmethod
    def _build_zos_s390(cls, data: bytes, path: str, sha: str) -> "BinaryContext":
        from ablation.ibm_zos.callgraph import build_call_graph
        from ablation.ibm_zos.functions import recover_functions
        from ablation.ibm_zos.loadmodule import parse_load_image

        ctx = cls()
        ctx.path = path
        ctx.sha256 = sha
        ctx.arch = 's390'
        ctx.base_va = 0
        try:
            img = parse_load_image(data, Path(path).name if path else "<memory>")
            rec = recover_functions(img, include_cfg=True)
            cg = build_call_graph(img, rec)
        except Exception:
            return ctx

        starts: Set[int] = {img.entry_rva} if 0 <= img.entry_rva < len(img.text) else set()
        if 0 <= img.entry_rva < len(img.text):
            ctx.exports["_zos_entry"] = img.entry_rva
        for fn in rec.functions:
            starts.add(fn.entry_rva)
            if fn.name:
                ctx.exports[fn.name] = fn.entry_rva
        for sym in img.symbols:
            if sym.name and sym.address is not None and sym.address >= 0:
                ctx.exports.setdefault(sym.name, int(sym.address))
                starts.add(int(sym.address))
        _extract_strings_into(img.text, 0, ctx.strings)
        ebcdic_txt = img.text.decode("cp500", errors="replace")
        run_start = -1
        for i, ch in enumerate(ebcdic_txt):
            if 0x20 <= ord(ch) < 0x7F and (ch.isalnum() or ch in " _.:/-()$,"):
                if run_start < 0:
                    run_start = i
            else:
                if run_start >= 0 and i - run_start >= 6:
                    s = ebcdic_txt[run_start:i].strip()
                    if len(s) >= 6 and any(c.isalpha() for c in s):
                        ctx.strings.setdefault(run_start, s)
                run_start = -1

        ctx.func_starts = sorted(starts)
        edges: List[Tuple[int, int, str]] = []
        for edge in cg.edges:
            if edge.target_rva is not None:
                edges.append((int(edge.caller_rva), int(edge.target_rva), edge.target_name or ""))
        ctx.call_edges = edges
        ctx._build_indices()
        return ctx

    @classmethod
    def _try_build_ibm_timi(cls, data: bytes, path: str, sha: str) -> Optional["BinaryContext"]:
        import bisect
        from ablation.ibm_timi.program import recover_program

        try:
            rec = recover_program(data, Path(path).name if path else "<memory>")
        except Exception:
            return None

        ctx = cls()
        ctx.path = path
        ctx.sha256 = sha
        is_opm = hasattr(rec, "disassemble")
        ctx.arch = 'timi_opm' if is_opm else 'ppc_as'
        ctx.base_va = rec.code_start
        starts: Set[int] = {rec.code_start}
        ctx.exports[rec.object_header.name] = rec.code_start
        _extract_strings_into(data, 0, ctx.strings)

        edges: List[Tuple[int, int, str]] = []
        if not is_opm:
            try:
                ppc_res = rec.disassemble_ppc(data)
                for proc in ppc_res.get("procedures", []):
                    pstart = int(proc["code_start"])
                    starts.add(pstart)
                    pname = f"{rec.object_header.name}_pep" if proc.get("is_pep") else f"{rec.object_header.name}_proc_{proc['procedure_index']}"
                    ctx.exports[pname] = pstart
            except Exception:
                pass
            code = data[rec.code_start : rec.code_end + 1]
            raw_calls: List[Tuple[int, int]] = []
            for wi in range(len(code) // 4):
                w = struct.unpack_from(">I", code, wi * 4)[0]
                va = rec.code_start + wi * 4
                if w == 0x7C0802A6:
                    starts.add(va)
                elif (w & 0xFC000003) == 0x48000001:
                    li = w & 0x03FFFFFC
                    if li & 0x02000000:
                        li -= 0x04000000
                    target = va + li
                    if rec.code_start <= target <= rec.code_end and li != 4:
                        starts.add(target)
                        raw_calls.append((va, target))
            ctx.func_starts = sorted(starts)
            for call_va, target in raw_calls:
                idx = bisect.bisect_right(ctx.func_starts, call_va) - 1
                owner = ctx.func_starts[idx] if idx >= 0 else call_va
                edges.append((owner, target, ""))
        else:
            ctx.func_starts = sorted(starts)

        ctx.call_edges = edges
        ctx._build_indices()
        return ctx

    @classmethod
    def _try_build_tandem_code100(cls, data: bytes, path: str, sha: str) -> Optional["BinaryContext"]:
        from ablation.tandem.tns import parse_tns_code100

        try:
            summary = parse_tns_code100(data, source=path or "<memory>")
        except Exception:
            return None
        if not summary.binder_parsed or not summary.code_spaces:
            return None

        ctx = cls()
        ctx.path = path
        ctx.sha256 = sha
        ctx.arch = 'tns16'
        ctx.base_va = 0
        cs_map = {cs.index: cs for cs in summary.code_spaces}
        pep_map: Dict[Tuple[int, int], Tuple[int, str]] = {}
        starts: Set[int] = set()

        for proc in summary.defined_procedures:
            cs = cs_map.get(proc.code_space)
            if cs is None:
                continue
            va = cs.file_offset + proc.entry_word_addr * 2
            starts.add(va)
            ctx.exports[proc.name] = va
            pep_map[(proc.code_space, proc.pep_index)] = (va, proc.name)

        edges: List[Tuple[int, int, str]] = []
        for proc in summary.defined_procedures:
            cs = cs_map.get(proc.code_space)
            if cs is None or proc.word_length <= 0:
                continue
            owner_va = cs.file_offset + proc.entry_word_addr * 2
            max_words = min(proc.word_length, max(0, (len(data) - owner_va) // 2))
            for i in range(max_words):
                foff = owner_va + i * 2
                w = struct.unpack_from(">H", data, foff)[0]
                if (w >> 9) == 0o027:  # PCAL pep[idx]
                    target = pep_map.get((proc.code_space, w & 0x1FF))
                    if target is not None:
                        edges.append((owner_va, target[0], target[1]))

        _extract_strings_into(data, 0, ctx.strings)
        ctx.func_starts = sorted(starts)
        ctx.call_edges = edges
        ctx._build_indices()
        return ctx

    # ── m88k ELF support ──────────────────────────────────────────────────────

    @classmethod
    def _build_m88k_elf(cls, data: bytes, path: str, sha: str) -> "BinaryContext":
        import bisect
        import os
        import tempfile
        from ablation.analyzers.insn_m88k import M88kDecoder
        from ablation.core.elf_m88k_parser import parse as m88k_parse

        ctx = cls()
        ctx.path = path
        ctx.sha256 = sha
        try:
            with tempfile.NamedTemporaryFile(delete=False, suffix='.elf') as stream:
                stream.write(data)
                temporary = stream.name
            try:
                binary = m88k_parse(temporary)
            finally:
                os.unlink(temporary)
        except Exception:
            return ctx

        ctx.arch = 'm88k'
        ctx.base_va = binary.text_start
        ctx.plt = dict(binary.plt)
        ctx.exports = dict(getattr(binary, 'exports', {}) or {})
        va_to_export: Dict[int, str] = {va: nm for nm, va in ctx.exports.items()}
        for section in binary.sections:
            if section.name in ('.rodata', '.data') and section.data:
                _extract_strings_into(section.data, section.vaddr, ctx.strings)
        decoder = M88kDecoder(binary)
        starts_set = set(decoder.function_starts())
        text = binary.text
        if text is not None:
            for eva in ctx.exports.values():
                if text.contains_va(eva) and (eva & 3) == 0:
                    starts_set.add(eva)
        ctx.func_starts = sorted(starts_set)
        edges: List[Tuple[int, int, str]] = []
        if text is not None:
            va = text.vaddr
            while text.contains_va(va):
                instruction = decoder.decode_word(text.read_word(va), va)
                if instruction.is_call and instruction.branch_target is not None:
                    owner = ctx.func_starts[bisect.bisect_right(ctx.func_starts, va) - 1] if ctx.func_starts and ctx.func_starts[0] <= va else va
                    tgt = instruction.branch_target
                    label = ctx.plt.get(tgt) or va_to_export.get(tgt) or f'sub_{tgt:08x}'
                    edges.append((owner, tgt, label))
                va += 4
        ctx.call_edges = edges
        ctx._build_indices()
        return ctx

    @classmethod
    def _build_palmos_prc(cls, data: bytes, path: str, sha: str) -> "BinaryContext":
        """Build BinaryContext from a PalmOS m68k .prc resource database (S125 / S124-GAP-4)."""
        import bisect
        from ablation.parsers.palmos_prc import parse_palmos_prc

        ctx = cls()
        ctx.path = path
        ctx.sha256 = sha
        try:
            prc = parse_palmos_prc(data, source=path or "<memory>")
        except Exception:
            return ctx

        ctx.arch = "m68k"
        ctx.base_va = 0

        code_ranges: List[Tuple[int, int]] = []
        starts: Set[int] = set()
        for res in prc.resources:
            if res.size <= 0 or res.offset + res.size > len(data):
                continue
            rbytes = data[res.offset : res.offset + res.size]
            if res.res_type == "code" and res.res_id >= 1:
                ctx.exports[f"code_{res.res_id}"] = res.offset
                starts.add(res.offset)
                code_ranges.append((res.offset, res.offset + res.size))
            elif res.res_type in ("tSTR", "tSTL", "tAIN", "tver", "tFRM", "Talt", "data"):
                _extract_strings_into(rbytes, res.offset, ctx.strings)

        raw_calls: List[Tuple[int, int]] = []
        try:
            import capstone
            cs = capstone.Cs(capstone.CS_ARCH_M68K, capstone.CS_MODE_M68K_000)
            cs.skipdata = True
            for lo, hi in code_ranges:
                for ins in cs.disasm(data[lo:hi], lo):
                    mn = ins.mnemonic.lower()
                    if mn in ("bsr", "bsr.s", "bsr.w", "bsr.l", "jsr"):
                        op = ins.op_str.strip()
                        if op.startswith("$"):
                            try:
                                tgt = int(op[1:], 16)
                                if lo <= tgt < hi:
                                    starts.add(tgt)
                                    raw_calls.append((ins.address, tgt))
                            except ValueError:
                                pass
                        elif op.startswith("0x"):
                            try:
                                tgt = int(op, 16)
                                if lo <= tgt < hi:
                                    starts.add(tgt)
                                    raw_calls.append((ins.address, tgt))
                            except ValueError:
                                pass
        except Exception:
            pass

        ctx.func_starts = sorted(starts)
        va_to_export: Dict[int, str] = {va: nm for nm, va in ctx.exports.items()}
        edges: List[Tuple[int, int, str]] = []
        for call_va, tgt in raw_calls:
            idx = bisect.bisect_right(ctx.func_starts, call_va) - 1
            owner = ctx.func_starts[idx] if idx >= 0 else call_va
            label = va_to_export.get(tgt, f"sub_{tgt:08x}")
            edges.append((owner, tgt, label))
        ctx.call_edges = edges
        ctx._build_indices()
        return ctx

    # ── Intel Itanium (IA-64 / IPF) ELF32/ELF64 support ──────────────────────

    @classmethod
    def _build_amdgpu_elf(cls, data: bytes, path: str, sha: str) -> "BinaryContext":
        from ablation.analyzers.amdgpu_elf import parse_amdgpu_elf

        ctx = cls()
        ctx.path = path
        ctx.sha256 = sha
        try:
            img = parse_amdgpu_elf(data, source=path or "<memory>")
        except Exception:
            return ctx
        ctx.arch = "amdgpu"
        ctx.base_va = img.base_va
        ctx.exports = dict(img.exports)
        ctx.func_starts = list(img.func_starts)
        ctx.strings = dict(img.strings)
        ctx.plt = {}
        ctx.call_edges = []
        ctx._build_indices()
        return ctx

    @classmethod
    def _build_ia64_elf(cls, data: bytes, path: str, sha: str) -> "BinaryContext":
        """Build BinaryContext from a pure-stdlib HP-UX/Linux Intel Itanium ELF image."""
        from ablation.analyzers.insn_ia64 import parse_ia64_elf

        ctx = cls()
        ctx.path = path
        ctx.sha256 = sha
        try:
            img = parse_ia64_elf(data, source=path or "<memory>")
        except Exception:
            return ctx

        ctx.arch = 'ia64'
        ctx.base_va = img.base_va
        ctx.exports = dict(img.exports)
        ctx.plt = dict(img.plt)
        ctx.strings = dict(img.strings)
        ctx.func_starts = list(img.func_starts)
        ctx.call_edges = list(img.call_edges)
        ctx._build_indices()
        return ctx

    @classmethod
    def _build_bsd_m68k_aout(cls, data: bytes, path: str, sha: str) -> "BinaryContext":
        """Build BinaryContext from a BSD/VxWorks Motorola 680x0 a.out object (S118-GAP-5)."""
        from ablation.analyzers.rtos_objects import parse_bsd_m68k_aout

        ctx = cls()
        ctx.path = path
        ctx.sha256 = sha
        try:
            img = parse_bsd_m68k_aout(data, source=path or "<memory>")
        except Exception:
            return ctx
        ctx.arch = "m68k"
        ctx.base_va = img.text_va
        ctx.exports = dict(img.exports)
        ctx.plt = dict(img.plt)
        ctx.strings = dict(img.strings)
        ctx.func_starts = list(img.func_starts)
        ctx.call_edges = list(img.call_edges)
        ctx._build_indices()
        return ctx

    @classmethod
    def _build_coff_obj(cls, data: bytes, path: str, sha: str) -> "BinaryContext":
        """Build BinaryContext from a Microsoft/Hitachi COFF .OBJ (SH-3/SH-4/ARM/MIPS, S118-GAP-5)."""
        from ablation.analyzers.rtos_objects import parse_coff_obj

        ctx = cls()
        ctx.path = path
        ctx.sha256 = sha
        try:
            img = parse_coff_obj(data, source=path or "<memory>")
        except Exception:
            return ctx
        ctx.arch = img.arch
        ctx.base_va = img.text_start
        ctx.exports = dict(img.exports)
        ctx.plt = dict(img.plt)
        ctx.strings = dict(img.strings)
        ctx.func_starts = list(img.func_starts)
        ctx.call_edges = list(img.call_edges)
        ctx._build_indices()
        return ctx

    @classmethod
    def _build_omf_lib(cls, data: bytes, path: str, sha: str) -> "BinaryContext":
        """Build BinaryContext summary from an Intel/Watcom OMF .lib static library (S118-GAP-5)."""
        from ablation.analyzers.rtos_objects import parse_omf_lib

        ctx = cls()
        ctx.path = path
        ctx.sha256 = sha
        try:
            lib = parse_omf_lib(data, source=path or "<memory>")
        except Exception:
            return ctx
        ctx.arch = "omf_lib"
        ctx.base_va = 0
        for mod in lib.modules:
            ctx.func_starts.append(mod.offset)
            for idx, pub in enumerate(mod.publics):
                ctx.exports.setdefault(pub, mod.offset + idx)
        next_ext = 0xFE000000
        seen_ext: Dict[str, int] = {}
        for mod in lib.modules:
            for ext in mod.externals:
                if ext not in seen_ext:
                    seen_ext[ext] = next_ext
                    ctx.plt[next_ext] = ext
                    next_ext += 4
        ctx.func_starts = sorted(set(ctx.func_starts))
        ctx._build_indices()
        return ctx

    # ── m88k BCS COFF support ─────────────────────────────────────────────────

    @classmethod
    def _build_m88k(cls, data: bytes, path: str, sha: str) -> "BinaryContext":
        """Build BinaryContext from an m88k BCS COFF binary (Motorola 88000).

        Uses coff_m88k_parser + M88kDecoder to extract sections, function
        starts (BSR/BSR.N scan → 126 unique entries on moto_gen), and call
        edges.  No symbol table in stripped binaries; exports left empty.
        Capstone has no m88k backend; M88kDecoder is the only Python decoder.
        """
        import bisect
        import tempfile, os
        from ablation.core.coff_m88k_parser import parse as m88k_parse
        from ablation.analyzers.insn_m88k import M88kDecoder

        ctx = cls()
        ctx.path = path
        ctx.sha256 = sha
        try:
            # coff_m88k_parser.parse() takes a path, not raw bytes; write to tmp
            tmp = None
            try:
                with tempfile.NamedTemporaryFile(delete=False, suffix='.coff') as f:
                    f.write(data)
                    tmp = f.name
                mb = m88k_parse(tmp)
            finally:
                if tmp and os.path.exists(tmp):
                    os.unlink(tmp)
        except Exception:
            return ctx

        ctx.arch = 'm88k'
        ctx.base_va = mb.text_start

        # Strings from .data section
        dsec = mb.data
        if dsec is not None and dsec.data:
            _extract_strings_into(dsec.data, dsec.vaddr, ctx.strings)

        # Function starts: BSR + BSR.N scan via M88kDecoder
        try:
            dec = M88kDecoder(mb)
            func_set = dec.function_starts()
        except Exception:
            func_set = set()
        ctx.func_starts = sorted(func_set)

        # Call graph: re-scan BSR/BSR.N, resolve owner and label
        tsec = mb.text
        if tsec is not None and tsec.data and ctx.func_starts:
            import bisect as _bisect
            func_arr = ctx.func_starts
            va_to_export: Dict[int, str] = {va: nm for nm, va in ctx.exports.items()}
            edges: List[Tuple[int, int, str]] = []
            text_data = tsec.data
            text_va = tsec.vaddr
            n_words = len(text_data) // 4
            for i in range(n_words):
                word = struct.unpack_from('>I', text_data, i * 4)[0]
                op = word >> 26
                if op not in (0x32, 0x33):   # BSR, BSR.N
                    continue
                pc = text_va + i * 4
                off26 = word & 0x3FFFFFF
                if off26 & (1 << 25):
                    off26 -= (1 << 26)
                target = pc + 4 + off26 * 4
                if not tsec.contains_va(target) or (target & 3) != 0:
                    continue
                label = va_to_export.get(target, "")
                owner = pc
                idx = _bisect.bisect_right(func_arr, pc) - 1
                if idx >= 0:
                    owner = func_arr[idx]
                edges.append((owner, target, label))
            ctx.call_edges = edges

        ctx._build_indices()
        return ctx

    # ── PE support ────────────────────────────────────────────────────────────

    @classmethod
    def _build_pe(cls, data: bytes, path: str, sha: str, binary) -> "BinaryContext":
        ctx = cls()
        ctx.path = path
        ctx.sha256 = sha
        ctx.base_va = binary.optional_header.imagebase
        ctx.arch = _detect_arch_pe(binary)
        ctx._extract_plt_pe(binary)
        ctx._extract_exports_pe(binary)
        ctx._extract_strings_pe(binary)
        ctx._extract_func_starts_pe(binary)
        ctx._build_call_graph_pe(data, binary)
        ctx._build_indices()
        ctx._build_string_xref_index_pe(data, binary)
        return ctx

    def _extract_plt_pe(self, binary) -> None:
        """IAT map: {absolute_va: import_name} (including ordinal imports and arch IAT thunks)."""
        base = self.base_va
        try:
            for imp in binary.imports:
                dll = getattr(imp, "name", "") or "dll"
                for entry in imp.entries:
                    if not entry.iat_address:
                        continue
                    nm = entry.name or (f"{dll}!ord_{entry.ordinal}" if getattr(entry, "is_ordinal", False) else "")
                    if nm:
                        self.plt[base + entry.iat_address] = nm
        except Exception:
            pass
        _alias_pe_iat_thunks(self.arch, base, binary, self.plt)

    def _extract_exports_pe(self, binary) -> None:
        """Export map: {name: absolute_va}."""
        base = self.base_va
        try:
            exp = binary.get_export()
            if exp is None:
                return
            for entry in exp.entries:
                if entry.name and entry.address:
                    self.exports[entry.name] = base + entry.address
        except Exception:
            pass

    def _extract_strings_pe(self, binary) -> None:
        """Printable strings from .rdata and .data PE sections."""
        base = self.base_va
        for sec_name in (".rdata", ".data"):
            try:
                sec = binary.get_section(sec_name)
            except Exception:
                sec = None
            if not sec:
                continue
            _extract_strings_into(bytes(sec.content), base + sec.virtual_address, self.strings)

    def _extract_func_starts_pe(self, binary) -> None:
        """Function starts: exported VAs + prologue scan on executable sections."""
        starts: Set[int] = set()
        base = self.base_va

        for va in self.exports.values():
            if va:
                starts.add(va)

        _PROLOGUES: Dict[str, List[bytes]] = {
            'x86_64': [
                b'\x48\x83\xec',       # sub rsp, N  (MSVC x64 stack reserve)
                b'\x48\x89\x5c\x24',   # mov [rsp+N], rbx  (callee-save opener)
                b'\x40\x53',           # push rbx
                b'\x55\x48\x89\xec',   # push rbp; mov rbp, rsp  (gcc -O0)
                b'\xf3\x0f\x1e\xfa',   # endbr64
            ],
            'x86_32': [
                b'\x55\x8b\xec',       # push ebp; mov ebp, esp  (MSVC)
                b'\x55\x89\xe5',       # push ebp; mov ebp, esp  (GCC)
            ],
            # LoongArch64 UEFI (EDK2/GCC): function prologues open with
            #   addi.d $sp, $sp, -N  (encoding: 0x02C00063 | (((-N & 0xFFF) << 10)))
            # Patterns for N = 16..128 in 16-byte steps (most common UEFI frame sizes).
            # Extend this list with additional frame sizes as needed.
            'loongarch64': [
                b'\x63\xc0\xff\x02',   # addi.d $sp, $sp, -16
                b'\x63\x80\xff\x02',   # addi.d $sp, $sp, -32
                b'\x63\x40\xff\x02',   # addi.d $sp, $sp, -48
                b'\x63\x00\xff\x02',   # addi.d $sp, $sp, -64
                b'\x63\xc0\xfe\x02',   # addi.d $sp, $sp, -80
                b'\x63\x80\xfe\x02',   # addi.d $sp, $sp, -96
                b'\x63\x40\xfe\x02',   # addi.d $sp, $sp, -112
                b'\x63\x00\xfe\x02',   # addi.d $sp, $sp, -128
            ],
        }

        patterns = _PROLOGUES.get(self.arch, [])
        if patterns:
            try:
                for sec in binary.sections:
                    if not (sec.characteristics & 0x20000000):  # IMAGE_SCN_MEM_EXECUTE
                        continue
                    sec_data = bytes(sec.content)
                    sec_va = base + sec.virtual_address
                    for pat in patterns:
                        pos = 0
                        while True:
                            idx = sec_data.find(pat, pos)
                            if idx < 0:
                                break
                            starts.add(sec_va + idx)
                            pos = idx + 1
            except Exception:
                pass

        # Parse .pdata runtime function table for WinCE ARM32 (8 B), ARM64 (8 B),
        # WinCE MIPS (20 B: Begin, End, Handler, HandlerData, PrologEnd), and WinCE SH3/SH4 (8 B).
        if self.arch in ('arm32', 'arm64', 'mips32', 'sh3', 'sh4'):
            try:
                pdata = binary.get_section(".pdata")
                if pdata is not None:
                    praw = bytes(pdata.content)
                    if self.arch == 'mips32':
                        for off in range(0, len(praw) - 19, 20):
                            begin_va, end_va = struct.unpack_from("<II", praw, off)
                            if begin_va >= base and end_va >= begin_va:
                                starts.add(begin_va & ~3)
                            elif begin_va > 0 and end_va >= begin_va:
                                starts.add((base + begin_va) & ~3)
                    elif self.arch in ('arm32', 'sh3', 'sh4'):
                        align_mask = ~1
                        for off in range(0, len(praw) - 7, 8):
                            begin_va = struct.unpack_from("<I", praw, off)[0]
                            if begin_va >= base:
                                starts.add(begin_va & align_mask)
                            elif begin_va > 0:
                                starts.add((base + begin_va) & align_mask)
                    else:
                        for off in range(0, len(praw) - 7, 8):
                            begin_rva = struct.unpack_from("<I", praw, off)[0]
                            if begin_rva > 0:
                                starts.add(base + begin_rva)
            except Exception:
                pass
            if self.arch == 'arm32':
                try:
                    for sec in binary.sections:
                        if not (sec.characteristics & 0x20000000):
                            continue
                        sec_data = bytes(sec.content)
                        sec_va = base + int(sec.virtual_address)
                        for off in range(0, len(sec_data) - 3, 4):
                            w = struct.unpack_from("<I", sec_data, off)[0]
                            if (w & 0xFFFF4000) == 0xE92D4000:
                                starts.add(sec_va + off)
                except Exception:
                    pass
            elif self.arch == 'arm64':
                try:
                    for sec in binary.sections:
                        if not (sec.characteristics & 0x20000000):
                            continue
                        sec_data = bytes(sec.content)
                        sec_va = base + int(sec.virtual_address)
                        for off in range(0, len(sec_data) - 3, 4):
                            w = struct.unpack_from("<I", sec_data, off)[0]
                            if (w & 0xFFC07FFF) == 0xA9807BFD:
                                starts.add(sec_va + off)
                except Exception:
                    pass
            elif self.arch == 'mips32':
                try:
                    for sec in binary.sections:
                        if not (sec.characteristics & 0x20000000):
                            continue
                        sec_data = bytes(sec.content)
                        sec_va = base + int(sec.virtual_address)
                        for off in range(0, len(sec_data) - 3, 4):
                            w = struct.unpack_from("<I", sec_data, off)[0]
                            # addiu $sp, $sp, -N (0x27BD8000..0x27BDFFFF)
                            if (w & 0xFFFF8000) == 0x27BD8000:
                                starts.add(sec_va + off)
                except Exception:
                    pass
            elif self.arch in ('sh3', 'sh4') and not starts:
                try:
                    for sec in binary.sections:
                        if not (sec.characteristics & 0x20000000):
                            continue
                        sec_data = bytes(sec.content)
                        sec_va = base + int(sec.virtual_address)
                        for off in range(0, len(sec_data) - 1, 2):
                            w = struct.unpack_from("<H", sec_data, off)[0]
                            # sts.l pr, @-r15 (0x4F22)
                            if w == 0x4F22:
                                starts.add(sec_va + off)
                except Exception:
                    pass

        # S116-GAP-2: Validated 0xE8 rel32 direct call-target discovery for stripped
        # MSVC -Oy (frame-pointer omitted) x86_32 / x86_64 PE binaries that omit
        # classic `55 8b ec` prologues.
        if self.arch in ('x86_32', 'x86_64'):
            _VALID_X86_ENTRY = frozenset((
                0x50, 0x51, 0x52, 0x53, 0x55, 0x56, 0x57,  # push eax..edi / ebp
                0x64, 0x68, 0x6A,                          # fs: SEH / push imm32 / push imm8
                0x81, 0x83, 0x89, 0x8B, 0x8D,              # sub esp,imm / mov / lea
                0xA1, 0xB8, 0x31, 0x33,                    # mov eax,[m] / mov eax,imm / xor
                0x40, 0x41, 0x48, 0x4C,                    # x64 REX prefixes
                0xE9, 0xFF,                                # thunk jmp / indirect jmp/push
            ))
            _BOUNDARY_PREV = frozenset((0xCC, 0x90, 0xC3, 0x00))
            try:
                exec_secs: List[Tuple[int, int, bytes]] = []
                for sec in binary.sections:
                    if not (sec.characteristics & 0x20000000):
                        continue
                    sdata = bytes(sec.content)
                    if len(sdata) >= 5:
                        sva = base + int(sec.virtual_address)
                        exec_secs.append((sva, sva + len(sdata), sdata))

                target_counts: Dict[int, int] = {}
                for sva, send, sdata in exec_secs:
                    if _NUMPY_OK:
                        buf = np.frombuffer(sdata, dtype=np.uint8)
                        cpos = np.where(buf[:-4] == 0xE8)[0]
                        if len(cpos):
                            idx = cpos[:, None] + np.array([1, 2, 3, 4], dtype=np.intp)
                            db = buf[idx]
                            du = (
                                db[:, 0].astype(np.uint32)
                                | (db[:, 1].astype(np.uint32) << 8)
                                | (db[:, 2].astype(np.uint32) << 16)
                                | (db[:, 3].astype(np.uint32) << 24)
                            )
                            di = du.view(np.int32)
                            tvas = np.int64(sva) + cpos.astype(np.int64) + np.int64(5) + di.astype(np.int64)
                            for tva_i in tvas.tolist():
                                if sva <= tva_i < send:
                                    target_counts[tva_i] = target_counts.get(tva_i, 0) + 1
                    else:
                        n_s = len(sdata)
                        for p_i in range(n_s - 4):
                            if sdata[p_i] == 0xE8:
                                rel32 = struct.unpack_from("<i", sdata, p_i + 1)[0]
                                tva_i = sva + p_i + 5 + rel32
                                if sva <= tva_i < send:
                                    target_counts[tva_i] = target_counts.get(tva_i, 0) + 1

                for sva, send, sdata in exec_secs:
                    for tva_i, cnt in target_counts.items():
                        if not (sva <= tva_i < send):
                            continue
                        off = tva_i - sva
                        if sdata[off] not in _VALID_X86_ENTRY:
                            continue
                        if cnt >= 2:
                            starts.add(tva_i)
                        elif off == 0 or (tva_i & 0xF) == 0 or sdata[off - 1] in _BOUNDARY_PREV:
                            starts.add(tva_i)
                        elif off >= 3 and sdata[off - 3] == 0xC2:
                            starts.add(tva_i)
            except Exception:
                pass

        self.func_starts = sorted(starts)

    def _build_call_graph_pe(self, data: bytes, binary) -> None:
        """Call graph for PE x86_64/x86_32/arm32/arm64/mips32/sh3/sh4 executable sections."""
        if self.arch == 'arm32':
            self._build_call_graph_pe_arm32(binary)
            return
        if self.arch == 'arm64':
            self._build_call_graph_pe_arm64(binary)
            return
        if self.arch == 'mips32':
            self._build_call_graph_pe_mips32(binary)
            return
        if self.arch in ('sh3', 'sh4'):
            self._build_call_graph_pe_sh(binary)
            return
        if self.arch not in ('x86_64', 'x86_32'):
            return
        if not _NUMPY_OK:
            self._build_call_graph_pe_sequential(data, binary)
            return

        base = self.base_va
        plt_arr  = _va_arr_to_i64(sorted(self.plt.keys())) if self.plt else np.empty(0, np.int64)
        func_arr = _va_arr_to_i64(self.func_starts) if self.func_starts else np.empty(0, np.int64)
        va_to_export: Dict[int, str] = {va: nm for nm, va in self.exports.items()}
        edges: List[Tuple[int, int, str]] = []

        try:
            code_secs = [s for s in binary.sections if s.characteristics & 0x20000000]
        except Exception:
            code_secs = []

        for sec in code_secs:
            sec_data = bytes(sec.content)
            sec_va = base + int(sec.virtual_address)
            N = len(sec_data)
            if N < 5:
                continue

            buf = np.frombuffer(sec_data, dtype=np.uint8)
            cand_pos = np.where(buf[:-4] == 0xe8)[0]
            if len(cand_pos):
                idx = cand_pos[:, None] + np.array([1, 2, 3, 4], dtype=np.intp)
                disp_bytes = buf[idx]
                disp_u32 = (disp_bytes[:, 0].astype(np.uint32)
                            | (disp_bytes[:, 1].astype(np.uint32) << 8)
                            | (disp_bytes[:, 2].astype(np.uint32) << 16)
                            | (disp_bytes[:, 3].astype(np.uint32) << 24))
                disp_i32 = disp_u32.view(np.int32)

                site_vas   = _va_to_i64(sec_va) + cand_pos.astype(np.int64)
                target_vas = site_vas + np.int64(5) + disp_i32.astype(np.int64)

                valid = np.zeros(len(target_vas), dtype=bool)
                if len(plt_arr):
                    hi = np.searchsorted(plt_arr, target_vas)
                    hi = np.minimum(hi, len(plt_arr) - 1)
                    valid |= plt_arr[hi] == target_vas
                if len(func_arr):
                    hi = np.searchsorted(func_arr, target_vas)
                    hi = np.minimum(hi, len(func_arr) - 1)
                    valid |= func_arr[hi] == target_vas

                site_vas   = site_vas[valid]
                target_vas = target_vas[valid]

                if len(func_arr) and len(site_vas):
                    owner_idx = np.searchsorted(func_arr, site_vas, side='right') - 1
                    owner_idx = np.maximum(owner_idx, 0)
                    owner_vas = func_arr[owner_idx]
                else:
                    owner_vas = site_vas

                for owner_va, target_va in zip(owner_vas.tolist(), target_vas.tolist()):
                    label = self.plt.get(target_va, "") or va_to_export.get(target_va, "")
                    edges.append((int(owner_va), int(target_va), label))

            # S116-GAP-2: Indirect IAT calls (`FF 15 <imm32>`) and import thunks/tail-calls
            # (`FF 25 <imm32>`) targeting `self.plt` (abs32 on x86_32, RIP-relative on x86_64).
            if len(plt_arr) and N >= 6:
                ff_pos = np.where((buf[:-5] == 0xFF) & ((buf[1:-4] == 0x15) | (buf[1:-4] == 0x25)))[0]
                if len(ff_pos):
                    idx_ff = ff_pos[:, None] + np.array([2, 3, 4, 5], dtype=np.intp)
                    fb = buf[idx_ff]
                    fu32 = (
                        fb[:, 0].astype(np.uint32)
                        | (fb[:, 1].astype(np.uint32) << 8)
                        | (fb[:, 2].astype(np.uint32) << 16)
                        | (fb[:, 3].astype(np.uint32) << 24)
                    )
                    ff_sites = _va_to_i64(sec_va) + ff_pos.astype(np.int64)
                    if self.arch == 'x86_64':
                        ff_targets = ff_sites + np.int64(6) + fu32.view(np.int32).astype(np.int64)
                    else:
                        ff_targets = fu32.astype(np.int64)
                    hi_ff = np.minimum(np.searchsorted(plt_arr, ff_targets), len(plt_arr) - 1)
                    valid_ff = plt_arr[hi_ff] == ff_targets
                    ff_sites = ff_sites[valid_ff]
                    ff_targets = ff_targets[valid_ff]
                    if len(func_arr) and len(ff_sites):
                        owner_idx_ff = np.maximum(np.searchsorted(func_arr, ff_sites, side='right') - 1, 0)
                        owner_vas_ff = func_arr[owner_idx_ff]
                    else:
                        owner_vas_ff = ff_sites
                    for owner_va, target_va in zip(owner_vas_ff.tolist(), ff_targets.tolist()):
                        label = self.plt.get(target_va, "")
                        if label:
                            edges.append((int(owner_va), int(target_va), label))

        self.call_edges = edges

    def _build_call_graph_pe_arm32(self, binary) -> None:
        """WinCE/Windows ARM32 PE call graph via BL and BLX(imm) scan."""
        import bisect

        base = self.base_va
        try:
            code_secs = [s for s in binary.sections if s.characteristics & 0x20000000]
        except Exception:
            code_secs = []
        if not code_secs:
            return
        code_ranges = [(base + int(s.virtual_address), base + int(s.virtual_address) + len(bytes(s.content))) for s in code_secs]
        starts: Set[int] = set(self.func_starts)
        raw_calls: List[Tuple[int, int]] = []

        for sec in code_secs:
            sec_data = bytes(sec.content)
            sec_va = base + int(sec.virtual_address)
            n_words = len(sec_data) // 4
            for wi in range(n_words):
                w = struct.unpack_from("<I", sec_data, wi * 4)[0]
                cond = (w >> 28) & 0xF
                if cond < 0xF and ((w >> 24) & 0xF) == 0xB:
                    imm24 = w & 0xFFFFFF
                    if imm24 & 0x800000:
                        imm24 -= 0x1000000
                    va = sec_va + wi * 4
                    target = va + 8 + (imm24 << 2)
                elif (w & 0xFE000000) == 0xFA000000:
                    imm24 = w & 0xFFFFFF
                    if imm24 & 0x800000:
                        imm24 -= 0x1000000
                    h = (w >> 24) & 1
                    va = sec_va + wi * 4
                    target = va + 8 + (imm24 << 2) + (h << 1)
                else:
                    continue
                in_code = any(lo <= target < hi for lo, hi in code_ranges)
                if target in self.plt or in_code:
                    if in_code and target not in self.plt:
                        starts.add(target & ~1)
                    raw_calls.append((va, target))

        self.func_starts = sorted(starts)
        va_to_export: Dict[int, str] = {va: nm for nm, va in self.exports.items()}
        edges: List[Tuple[int, int, str]] = []
        for call_va, target in raw_calls:
            idx = bisect.bisect_right(self.func_starts, call_va) - 1
            owner = self.func_starts[idx] if idx >= 0 else call_va
            label = self.plt.get(target, "") or va_to_export.get(target, "")
            edges.append((owner, target, label))
        self.call_edges = edges

    def _build_call_graph_pe_arm64(self, binary) -> None:
        """Windows ARM64 PE call graph via BL (0x94000000) scan."""
        import bisect

        base = self.base_va
        try:
            code_secs = [s for s in binary.sections if s.characteristics & 0x20000000]
        except Exception:
            code_secs = []
        if not code_secs:
            return
        code_ranges = [(base + int(s.virtual_address), base + int(s.virtual_address) + len(bytes(s.content))) for s in code_secs]
        starts: Set[int] = set(self.func_starts)
        raw_calls: List[Tuple[int, int]] = []

        for sec in code_secs:
            sec_data = bytes(sec.content)
            sec_va = base + int(sec.virtual_address)
            n_words = len(sec_data) // 4
            for wi in range(n_words):
                w = struct.unpack_from("<I", sec_data, wi * 4)[0]
                if (w & 0xFC000000) != 0x94000000:
                    continue
                imm26 = w & 0x3FFFFFF
                if imm26 & 0x2000000:
                    imm26 -= 0x4000000
                va = sec_va + wi * 4
                target = va + (imm26 << 2)
                in_code = any(lo <= target < hi for lo, hi in code_ranges)
                if target in self.plt or in_code:
                    if in_code and target not in self.plt:
                        starts.add(target)
                    raw_calls.append((va, target))

        self.func_starts = sorted(starts)
        va_to_export: Dict[int, str] = {va: nm for nm, va in self.exports.items()}
        edges: List[Tuple[int, int, str]] = []
        for call_va, target in raw_calls:
            idx = bisect.bisect_right(self.func_starts, call_va) - 1
            owner = self.func_starts[idx] if idx >= 0 else call_va
            label = self.plt.get(target, "") or va_to_export.get(target, "")
            edges.append((owner, target, label))
        self.call_edges = edges

    def _build_call_graph_pe_mips32(self, binary) -> None:
        """WinCE MIPS32 little-endian PE call graph via JAL/BAL and IAT thunks."""
        import bisect

        base = self.base_va
        try:
            code_secs = [s for s in binary.sections if s.characteristics & 0x20000000]
        except Exception:
            code_secs = []
        if not code_secs:
            return
        code_ranges = [
            (base + int(s.virtual_address), base + int(s.virtual_address) + len(bytes(s.content)))
            for s in code_secs
        ]
        # Map MIPS IAT thunks: lui $t0, hi; lw $t0, lo($t0); jr $t0
        for sec in code_secs:
            sec_data = bytes(sec.content)
            sec_va = base + int(sec.virtual_address)
            n_words = len(sec_data) // 4
            for wi in range(n_words - 2):
                w0, w1, w2 = struct.unpack_from("<III", sec_data, wi * 4)
                if (w0 >> 26) == 0x0F and (w1 >> 26) == 0x23 and (w2 & 0xFC1FFFFF) == 0x00000008:
                    rt0 = (w0 >> 16) & 0x1F
                    rs1 = (w1 >> 21) & 0x1F
                    rt1 = (w1 >> 16) & 0x1F
                    rs2 = (w2 >> 21) & 0x1F
                    if rt0 == rs1 and rt1 == rs2:
                        hi = (w0 & 0xFFFF) << 16
                        lo = w1 & 0xFFFF
                        if lo & 0x8000:
                            lo -= 0x10000
                        iat_va = (hi + lo) & 0xFFFFFFFF
                        if iat_va in self.plt:
                            self.plt[sec_va + wi * 4] = self.plt[iat_va]

        starts: Set[int] = set(self.func_starts)
        raw_calls: List[Tuple[int, int]] = []
        for sec in code_secs:
            sec_data = bytes(sec.content)
            sec_va = base + int(sec.virtual_address)
            n_words = len(sec_data) // 4
            for wi in range(n_words):
                w = struct.unpack_from("<I", sec_data, wi * 4)[0]
                op = (w >> 26) & 0x3F
                va = sec_va + wi * 4
                target: Optional[int] = None
                if op == 0x03:  # JAL
                    target = ((va + 4) & 0xF0000000) | ((w & 0x03FFFFFF) << 2)
                elif op == 0x01 and ((w >> 16) & 0x1F) in (0x10, 0x11):  # BLTZAL / BGEZAL (BAL)
                    imm16 = w & 0xFFFF
                    if imm16 & 0x8000:
                        imm16 -= 0x10000
                    target = (va + 4 + (imm16 << 2)) & 0xFFFFFFFF
                if target is None:
                    continue
                in_code = any(lo <= target < hi for lo, hi in code_ranges)
                if target in self.plt or in_code:
                    if in_code and target not in self.plt:
                        starts.add(target)
                    raw_calls.append((va, target))

        self.func_starts = sorted(starts)
        va_to_export: Dict[int, str] = {va: nm for nm, va in self.exports.items()}
        edges: List[Tuple[int, int, str]] = []
        for call_va, target in raw_calls:
            idx = bisect.bisect_right(self.func_starts, call_va) - 1
            owner = self.func_starts[idx] if idx >= 0 else call_va
            label = self.plt.get(target, "") or va_to_export.get(target, "")
            edges.append((owner, target, label))
        self.call_edges = edges

    def _build_call_graph_pe_sh(self, binary) -> None:
        """WinCE SuperH SH3/SH4 little-endian PE call graph via BSR and literal-pool JSR."""
        import bisect

        base = self.base_va
        try:
            code_secs = [s for s in binary.sections if s.characteristics & 0x20000000]
        except Exception:
            code_secs = []
        if not code_secs:
            return
        code_ranges = [
            (base + int(s.virtual_address), base + int(s.virtual_address) + len(bytes(s.content)))
            for s in code_secs
        ]
        starts: Set[int] = set(self.func_starts)
        raw_calls: List[Tuple[int, int]] = []

        for sec in code_secs:
            sec_data = bytes(sec.content)
            sec_va = base + int(sec.virtual_address)
            n_hw = len(sec_data) // 2
            last_lit: Dict[int, Tuple[int, int]] = {}
            for hi_idx in range(n_hw):
                w = struct.unpack_from("<H", sec_data, hi_idx * 2)[0]
                va = sec_va + hi_idx * 2
                # BSR disp12: 1011 dddd dddd dddd
                if (w & 0xF000) == 0xB000:
                    disp = w & 0x0FFF
                    if disp & 0x800:
                        disp -= 0x1000
                    target = (va + 4 + (disp << 1)) & 0xFFFFFFFF
                    in_code = any(lo <= target < hi for lo, hi in code_ranges)
                    if target in self.plt or in_code:
                        if in_code and target not in self.plt:
                            starts.add(target)
                        raw_calls.append((va, target))
                    continue
                # mov.l @(disp*4, pc), rN: 1101 nnnn dddd dddd
                if (w & 0xF000) == 0xD000:
                    rn = (w >> 8) & 0xF
                    disp = w & 0xFF
                    lit_va = ((va + 4) & ~3) + (disp << 2)
                    lit_off = lit_va - sec_va
                    if 0 <= lit_off <= len(sec_data) - 4:
                        lit_val = struct.unpack_from("<I", sec_data, lit_off)[0]
                        last_lit[rn] = (va, lit_val)
                    continue
                # mov.l @rM, rN: 0110 nnnn mmmm 0010 (indirect IAT load)
                if (w & 0xF00F) == 0x6002:
                    rn = (w >> 8) & 0xF
                    rm = (w >> 4) & 0xF
                    if rm in last_lit and va - last_lit[rm][0] <= 12:
                        last_lit[rn] = (va, last_lit[rm][1])
                    continue
                # jsr @rN: 0100 nnnn 0000 1011
                if (w & 0xF0FF) == 0x400B:
                    rn = (w >> 8) & 0xF
                    if rn in last_lit and va - last_lit[rn][0] <= 16:
                        target = last_lit[rn][1]
                        in_code = any(lo <= target < hi for lo, hi in code_ranges)
                        if target in self.plt or in_code:
                            if in_code and target not in self.plt:
                                starts.add(target)
                            raw_calls.append((va, target))

        self.func_starts = sorted(starts)
        va_to_export: Dict[int, str] = {va: nm for nm, va in self.exports.items()}
        edges: List[Tuple[int, int, str]] = []
        for call_va, target in raw_calls:
            idx = bisect.bisect_right(self.func_starts, call_va) - 1
            owner = self.func_starts[idx] if idx >= 0 else call_va
            label = self.plt.get(target, "") or va_to_export.get(target, "")
            edges.append((owner, target, label))
        self.call_edges = edges

    def _build_call_graph_pe_sequential(self, data: bytes, binary) -> None:
        """Sequential Capstone fallback for PE call graph (NumPy unavailable)."""
        import capstone

        base = self.base_va
        cs_mode = capstone.CS_MODE_64 if self.arch == 'x86_64' else capstone.CS_MODE_32
        cs = capstone.Cs(capstone.CS_ARCH_X86, cs_mode)
        cs.detail = False

        va_to_export: Dict[int, str] = {va: nm for nm, va in self.exports.items()}
        edges: List[Tuple[int, int, str]] = []

        try:
            for sec in binary.sections:
                if not (sec.characteristics & 0x20000000):
                    continue
                sec_data = bytes(sec.content)
                sec_va = base + int(sec.virtual_address)
                for insn in cs.disasm(sec_data, sec_va):
                    if insn.mnemonic.lower() != 'call':
                        continue
                    try:
                        target = int(insn.op_str.strip(), 16)
                    except ValueError:
                        continue
                    label = self.plt.get(target, "") or va_to_export.get(target, "")
                    owner = self.func_containing(insn.address) or insn.address
                    edges.append((owner, target, label))
        except Exception:
            pass

        self.call_edges = edges

    def _build_string_xref_index_pe(self, data: bytes, binary) -> None:
        """String xref for PE: RIP-relative (x86_64), abs32 (x86_32), literal-pool (arm32), ADRP+ADD (arm64)."""
        if not self.strings:
            return
        if self.arch == 'x86_32':
            self._build_string_xref_index_pe_x86_32(data, binary)
            return
        if self.arch == 'arm32':
            self._build_string_xref_index_pe_arm32(binary)
            return
        if self.arch == 'arm64':
            self._build_string_xref_index_pe_arm64(binary)
            return
        if not _NUMPY_OK or self.arch != 'x86_64':
            return

        from numpy.lib.stride_tricks import as_strided

        base = self.base_va
        str_va_arr = _va_arr_to_i64(sorted(self.strings.keys()))
        str_xref: Dict[int, List[int]] = {}
        func_str: Dict[int, List[int]] = {}

        try:
            for sec in binary.sections:
                if not (sec.characteristics & 0x20000000):
                    continue
                sec_data = bytes(sec.content)
                sec_va = base + int(sec.virtual_address)
                N = len(sec_data)
                if N < 4:
                    continue

                buf_u8 = np.frombuffer(sec_data, dtype=np.uint8)
                end = N - 3
                windows = as_strided(buf_u8, shape=(end, 4), strides=(1, 1))
                disp_u32 = (windows[:, 0].astype(np.uint32)
                            | (windows[:, 1].astype(np.uint32) << 8)
                            | (windows[:, 2].astype(np.uint32) << 16)
                            | (windows[:, 3].astype(np.uint32) << 24))
                disp_i32 = disp_u32.view(np.int32)

                positions = np.arange(end, dtype=np.int64)
                target_vas = _va_to_i64(sec_va) + positions + np.int64(4) + disp_i32.astype(np.int64)

                hits = np.searchsorted(str_va_arr, target_vas)
                clipped = np.minimum(hits, len(str_va_arr) - 1)
                valid = str_va_arr[clipped] == target_vas

                for pos, sva in zip(positions[valid].tolist(), target_vas[valid].tolist()):
                    code_va = sec_va + int(pos)
                    sva = int(sva)
                    fva = self.func_containing(code_va)
                    if fva is None:
                        continue
                    str_xref.setdefault(sva, []).append(code_va)
                    func_str.setdefault(fva, []).append(sva)
        except Exception:
            pass

        self._str_xref_idx = str_xref
        self._func_str_idx = {k: list(dict.fromkeys(v)) for k, v in func_str.items()}

    def _build_string_xref_index_pe_x86_32(self, data: bytes, binary) -> None:
        """x86_32 PE string xref: scan code sections for 4-byte LE absolute addresses."""
        if not _NUMPY_OK:
            return
        from numpy.lib.stride_tricks import as_strided

        base = self.base_va
        str_va_arr = _va_arr_to_i64(sorted(self.strings.keys()))
        str_xref: Dict[int, List[int]] = {}
        func_str: Dict[int, List[int]] = {}

        try:
            for sec in binary.sections:
                if not (sec.characteristics & 0x20000000):
                    continue
                sec_data = bytes(sec.content)
                sec_va = base + int(sec.virtual_address)
                N = len(sec_data)
                if N < 4:
                    continue

                buf_u8 = np.frombuffer(sec_data, dtype=np.uint8)
                end = N - 3
                windows = as_strided(buf_u8, shape=(end, 4), strides=(1, 1))
                abs_u32 = (windows[:, 0].astype(np.uint32)
                           | (windows[:, 1].astype(np.uint32) << 8)
                           | (windows[:, 2].astype(np.uint32) << 16)
                           | (windows[:, 3].astype(np.uint32) << 24))

                positions = np.arange(end, dtype=np.int64)
                candidate_vas = abs_u32.astype(np.int64)

                hits = np.searchsorted(str_va_arr, candidate_vas)
                clipped = np.minimum(hits, len(str_va_arr) - 1)
                valid = str_va_arr[clipped] == candidate_vas

                for pos, sva in zip(positions[valid].tolist(), candidate_vas[valid].tolist()):
                    code_va = sec_va + int(pos)
                    sva = int(sva)
                    fva = self.func_containing(code_va)
                    if fva is None:
                        continue
                    str_xref.setdefault(sva, []).append(code_va)
                    func_str.setdefault(fva, []).append(sva)
        except Exception:
            pass

        self._str_xref_idx = str_xref
        self._func_str_idx = {k: list(dict.fromkeys(v)) for k, v in func_str.items()}

    def _build_string_xref_index_pe_arm32(self, binary) -> None:
        """WinCE/Windows ARM32 PE string xrefs via PC-relative LDR literal pools."""
        base = self.base_va
        str_set = self.strings
        str_xref: Dict[int, List[int]] = {}
        func_str: Dict[int, List[int]] = {}
        try:
            for sec in binary.sections:
                if not (sec.characteristics & 0x20000000):
                    continue
                sec_data = bytes(sec.content)
                sec_va = base + int(sec.virtual_address)
                n_bytes = len(sec_data)
                for off in range(0, n_bytes - 3, 4):
                    w = struct.unpack_from("<I", sec_data, off)[0]
                    if (w & 0x0F7F0000) != 0x051F0000:
                        continue
                    imm12 = w & 0xFFF
                    u_bit = (w >> 23) & 1
                    pool_off = off + 8 + (imm12 if u_bit else -imm12)
                    if 0 <= pool_off <= n_bytes - 4:
                        lit_va = struct.unpack_from("<I", sec_data, pool_off)[0]
                        if lit_va in str_set:
                            code_va = sec_va + off
                            fva = self.func_containing(code_va)
                            if fva is not None:
                                str_xref.setdefault(lit_va, []).append(code_va)
                                func_str.setdefault(fva, []).append(lit_va)
        except Exception:
            pass
        self._str_xref_idx = str_xref
        self._func_str_idx = {k: list(dict.fromkeys(v)) for k, v in func_str.items()}

    def _build_string_xref_index_pe_arm64(self, binary) -> None:
        """Windows ARM64 PE string xrefs via vectorized non-adjacent ADRP + ADD (gap 1..8)."""
        from ablation.analyzers.macho_loader import scan_arm64_adrp_add_string_xrefs

        base = self.base_va
        str_xref: Dict[int, List[int]] = {}
        func_str: Dict[int, List[int]] = {}
        try:
            for sec in binary.sections:
                if not (sec.characteristics & 0x20000000):
                    continue
                sec_data = bytes(sec.content)
                sec_va = base + int(sec.virtual_address)
                sx, fx = scan_arm64_adrp_add_string_xrefs(
                    sec_data, sec_va, self.strings, self.func_starts, max_gap=8
                )
                for k, vs in sx.items():
                    str_xref.setdefault(k, []).extend(vs)
                for k, vs in fx.items():
                    func_str.setdefault(k, []).extend(vs)
        except Exception:
            pass
        self._str_xref_idx = str_xref
        self._func_str_idx = {k: list(dict.fromkeys(v)) for k, v in func_str.items()}

    @classmethod
    def _build_macho(cls, data: bytes, path: str, sha: str) -> "BinaryContext":
        from ablation.analyzers.macho_loader import (
            extract_macho_call_edges,
            extract_macho_string_xrefs,
            parse_macho,
        )

        ctx = cls()
        ctx.path = path
        ctx.sha256 = sha
        try:
            img = parse_macho(data, source=path or "<memory>")
        except Exception:
            return ctx
        ctx.arch = img.arch
        ctx.base_va = img.text_vmaddr
        ctx.plt = dict(img.plt)
        ctx.exports = dict(img.exports)
        ctx.strings = dict(img.strings)
        ctx.func_starts = list(img.func_starts)
        ctx.call_edges = extract_macho_call_edges(img)
        sx, fx = extract_macho_string_xrefs(img)
        ctx._str_xref_idx = sx
        ctx._func_str_idx = fx
        ctx._build_indices()
        return ctx

    # ── indices ────────────────────────────────────────────────────────────────

    def _build_indices(self) -> None:
        # Build O(1) reverse export index before scanning call_edges
        self._va_to_export = {eva: nm for nm, eva in self.exports.items()}
        # Rebuild callers_idx: sym_name -> [(caller_va, label)]
        callers_idx: Dict[str, List[Tuple[int, str]]] = {}
        callees_idx: Dict[int, List[Tuple[int, str]]] = {}

        for from_va, to_va, label in self.call_edges:
            # Callers by symbol name
            sym = label or self.plt.get(to_va) or f"0x{to_va:x}"
            callers_idx.setdefault(sym, []).append((from_va, self._va_name(from_va)))
            # Callees by function VA
            callees_idx.setdefault(from_va, []).append((to_va, sym))

        self._callers_idx = callers_idx
        self._callees_idx = callees_idx

    def _va_name(self, va: int) -> str:
        # Overlay takes priority over exports in all display contexts.
        reg = get_registry()
        discovered = reg.get_name(self.sha256, va)
        if discovered:
            return discovered
        if self._va_to_export:
            hit = self._va_to_export.get(va)
            if hit:
                return hit
        elif self.exports:
            self._va_to_export = {eva: nm for nm, eva in self.exports.items()}
            hit = self._va_to_export.get(va)
            if hit:
                return hit
        return f"0x{va:x}"

    # ── serialization ─────────────────────────────────────────────────────────

    def _save_json(self, path: Path) -> None:
        payload = {
            "cache_version": 3,
            "path": self.path,
            "sha256": self.sha256,
            "base_va": self.base_va,
            "arch": self.arch,
            "plt": {str(va): name for va, name in self.plt.items()},
            "exports": {name: va for name, va in self.exports.items()},
            "strings": {str(va): s for va, s in self.strings.items()},
            "func_starts": self.func_starts,
            "call_edges": [[f, t, l] for f, t, l in self.call_edges],
            "thumb_funcs": sorted(self.thumb_funcs),
            "str_xref_idx": {str(k): v for k, v in self._str_xref_idx.items()},
            "func_str_idx": {str(k): v for k, v in self._func_str_idx.items()},
        }
        path.write_text(json.dumps(payload, separators=(",", ":")))

    @classmethod
    def _load_json(cls, path: Path, orig_path: str) -> "BinaryContext":
        payload = json.loads(path.read_text())
        if payload.get("cache_version", 1) < 3:
            raise ValueError("stale cache: cache_version < 3; rebuild required")
        ctx = cls()
        ctx.path = orig_path or payload.get("path", "")
        ctx.sha256 = payload["sha256"]
        ctx.base_va = int(payload.get("base_va", 0))
        ctx.arch = payload.get("arch", "x86_64")
        ctx.plt = {int(k): v for k, v in payload.get("plt", {}).items()}
        ctx.exports = {k: int(v) for k, v in payload.get("exports", {}).items()}
        ctx.strings = {int(k): v for k, v in payload.get("strings", {}).items()}
        ctx.func_starts = [int(x) for x in payload.get("func_starts", [])]
        ctx.thumb_funcs = set(int(x) for x in payload.get("thumb_funcs", []))
        ctx.call_edges = [(int(f), int(t), l) for f, t, l in payload.get("call_edges", [])]
        ctx._build_indices()
        ctx._str_xref_idx = {int(k): v for k, v in payload.get("str_xref_idx", {}).items()}
        ctx._func_str_idx = {int(k): v for k, v in payload.get("func_str_idx", {}).items()}
        # Rebuild string xref index if absent (e.g. cache predates arm64 support)
        if not ctx._str_xref_idx and ctx.strings and ctx.func_starts:
            orig = orig_path or ctx.path
            if orig and Path(orig).exists():
                try:
                    import lief as _lief
                    _data = Path(orig).read_bytes()
                    with _quiet_lief_scope():
                        _bin = _lief.parse(orig)
                    ctx._build_string_xref_index(_data, _bin)
                except Exception:
                    pass
        return ctx
