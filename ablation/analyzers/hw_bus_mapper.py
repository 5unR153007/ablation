"""
hw_bus_mapper.py - Hardware peripheral bus, ioctl, and MMIO mmap mapper.

Recovers Linux userspace hardware interfaces from ELF binaries (ARM64, ARM32,
x86-64) with graceful degradation when Capstone is unavailable, the target
architecture is unsupported, or PLT/call-graph edges are absent (e.g. statically
linked binaries):

  - Device paths: /dev/i2c-*, /dev/spidev*, /dev/uio*, /dev/mem, /dev/xdevcfg,
    /dev/fpga*, /dev/gpiochip*
  - ioctl(fd, req, arg) call sites with Linux I2C/SPI/UIO/VFIO/GPIO request
    decoding and argument hints
  - mmap(addr, length, prot, flags, fd, offset) call sites with recovered
    length, protection, flags, and physical offset
  - IC and peripheral hints (e.g., Si5345, SFP+, LMK04828, INA226) linked to
    nearby string xrefs
"""

from __future__ import annotations

import re
import struct
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Set, Tuple

_CS_OK = False
try:
    import capstone
    _CS_OK = True
except ImportError:
    capstone = None  # type: ignore[assignment]

_LIEF_OK = False
try:
    import lief
    _LIEF_OK = True
except ImportError:
    lief = None  # type: ignore[assignment]


# -- Device & IC patterns -----------------------------------------------------

_DEVICE_PATTERNS: List[Tuple[str, re.Pattern[str]]] = [
    ("i2c", re.compile(r"/dev/i2c(?:-\d+)?")),
    ("spi", re.compile(r"/dev/spidev[\d.]+")),
    ("uio", re.compile(r"/dev/uio\d*")),
    ("devmem", re.compile(r"/dev/mem\b")),
    ("fpga", re.compile(r"/dev/(?:xdevcfg|fpga\d*)")),
    ("gpio", re.compile(r"/dev/gpiochip\d*")),
]

_IC_PATTERNS: List[Tuple[str, re.Pattern[str]]] = [
    ("Si5345", re.compile(r"\bSi5345\b", re.IGNORECASE)),
    ("Si534x", re.compile(r"\bSi534[0-46-9]\b", re.IGNORECASE)),
    ("Si53xx", re.compile(r"\bSi53[0-9]{2}\b", re.IGNORECASE)),
    ("Si570", re.compile(r"\bSi57[0-9]\b", re.IGNORECASE)),
    ("LMK", re.compile(r"\bLMK0[0-9]{4}\b", re.IGNORECASE)),
    ("AD95xx", re.compile(r"\bAD95[0-9]{2}\b", re.IGNORECASE)),
    ("CDCE", re.compile(r"\bCDCE[0-9]{4}\b", re.IGNORECASE)),
    ("SFP+", re.compile(r"\bQSFP28\b|\bQSFP\+|\bSFP\+|\bSFP\b")),
    ("FireFly", re.compile(r"\bFireFly\b", re.IGNORECASE)),
    ("INA", re.compile(r"\bINA[0-9]{3}\b")),
    ("TMP", re.compile(r"\bTMP[0-9]{3}\b")),
    ("PCA95xx", re.compile(r"\bPCA95[0-9]{2}\b")),
    ("TCA95xx", re.compile(r"\bTCA95[0-9]{2}\b")),
    ("UCD90xx", re.compile(r"\bUCD90[0-9]{2,3}\b")),
    ("LTC", re.compile(r"\bLTC[0-9]{4}\b")),
    ("MAX", re.compile(r"\bMAX[0-9]{4,5}\b")),
    ("AT24C", re.compile(r"\bAT24C[0-9]+\b")),
    ("TE0807", re.compile(r"\bTE08[0-9]{2}\b", re.IGNORECASE)),
    ("ZynqMP", re.compile(r"\bZynqMP\b|\bXCZU[0-9]+[A-Z]*\b", re.IGNORECASE)),
]

# -- Known Linux bus ioctl constants ------------------------------------------

_IOCTL_NAMES: Dict[int, str] = {
    # I2C (<linux/i2c-dev.h>)
    0x0701: "I2C_RETRIES",
    0x0702: "I2C_TIMEOUT",
    0x0703: "I2C_SLAVE",
    0x0704: "I2C_TENBIT",
    0x0705: "I2C_FUNCS",
    0x0706: "I2C_SLAVE_FORCE",
    0x0707: "I2C_RDWR",
    0x0708: "I2C_PEC",
    0x0720: "I2C_SMBUS",
    # SPI (<linux/spi/spidev.h>)
    0x80016B01: "SPI_IOC_RD_MODE",
    0x40016B01: "SPI_IOC_WR_MODE",
    0x80016B02: "SPI_IOC_RD_LSB_FIRST",
    0x40016B02: "SPI_IOC_WR_LSB_FIRST",
    0x80016B03: "SPI_IOC_RD_BITS_PER_WORD",
    0x40016B03: "SPI_IOC_WR_BITS_PER_WORD",
    0x80046B04: "SPI_IOC_RD_MAX_SPEED_HZ",
    0x40046B04: "SPI_IOC_WR_MAX_SPEED_HZ",
    0x80046B05: "SPI_IOC_RD_MODE32",
    0x40046B05: "SPI_IOC_WR_MODE32",
    # VFIO (<linux/vfio.h>)
    0x3B64: "VFIO_GET_API_VERSION",
    0x3B65: "VFIO_CHECK_EXTENSION",
    0x3B66: "VFIO_SET_IOMMU",
    0x3B67: "VFIO_GROUP_GET_STATUS",
    0x3B68: "VFIO_GROUP_SET_CONTAINER",
    0x3B69: "VFIO_GROUP_UNSET_CONTAINER",
    0x3B6A: "VFIO_GROUP_GET_DEVICE_FD",
    0x3B6B: "VFIO_DEVICE_GET_INFO",
    0x3B6C: "VFIO_DEVICE_GET_REGION_INFO",
    0x3B6D: "VFIO_DEVICE_GET_IRQ_INFO",
    0x3B6E: "VFIO_DEVICE_SET_IRQS",
    0x3B6F: "VFIO_DEVICE_RESET",
    # GPIO (<linux/gpio.h>)
    0x8104B401: "GPIO_GET_CHIPINFO_IOCTL",
    0xC048B402: "GPIO_GET_LINEINFO_IOCTL",
    0xC16CB403: "GPIO_GET_LINEHANDLE_IOCTL",
    0xC030B404: "GPIO_GET_LINEEVENT_IOCTL",
    0xC040B408: "GPIOHANDLE_GET_LINE_VALUES_IOCTL",
    0xC040B409: "GPIOHANDLE_SET_LINE_VALUES_IOCTL",
    0xC100B407: "GPIO_V2_GET_LINE_IOCTL",
}

_IOCTL_SYMS = {"ioctl", "__ioctl_time64"}
_MMAP_SYMS = {"mmap", "mmap64"}
_OPEN_SYMS = {"open", "open64", "openat", "openat64"}
_SUPPORTED_ARCHES = {"arm64", "arm32", "x86_64"}


# -- Dataclasses --------------------------------------------------------------

@dataclass
class BusDeviceRef:
    device_path: str
    bus_type: str
    string_va: Optional[int] = None
    xref_funcs: List[str] = field(default_factory=list)


@dataclass
class IoctlCallSite:
    func_va: int
    func_name: str
    call_va: int
    request_code: Optional[int]
    request_name: str
    arg_hint: str
    device_hints: List[str] = field(default_factory=list)


@dataclass
class MmapRange:
    func_va: int
    func_name: str
    call_va: int
    length: Optional[int]
    prot: Optional[int]
    flags: Optional[int]
    phys_offset: Optional[int]
    device_hints: List[str] = field(default_factory=list)


@dataclass
class HwBusMapReport:
    binary: str
    arch: str
    devices: List[BusDeviceRef] = field(default_factory=list)
    ioctls: List[IoctlCallSite] = field(default_factory=list)
    mmaps: List[MmapRange] = field(default_factory=list)
    ic_hints: List[str] = field(default_factory=list)
    findings: List[Dict[str, str]] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "binary": self.binary,
            "arch": self.arch,
            "devices": [asdict(d) for d in self.devices],
            "ioctls": [asdict(i) for i in self.ioctls],
            "mmaps": [asdict(m) for m in self.mmaps],
            "ic_hints": list(self.ic_hints),
            "findings": [dict(f) for f in self.findings],
        }

    def summary(self) -> str:
        lines = [
            f"HwBusMapReport: {Path(self.binary).name if self.binary else '<unknown>'} "
            f"(arch={self.arch})",
            f"  devices : {len(self.devices)}",
        ]
        for dev in self.devices:
            xrefs = ", ".join(dev.xref_funcs) if dev.xref_funcs else "-"
            va_s = f"0x{dev.string_va:x}" if dev.string_va is not None else "n/a"
            lines.append(
                f"    [{dev.bus_type}] {dev.device_path} (va={va_s}, xrefs={xrefs})"
            )
        lines.append(f"  ioctls  : {len(self.ioctls)}")
        for io in self.ioctls:
            req_s = (
                f"0x{io.request_code:x}" if io.request_code is not None else "unknown"
            )
            hints = ", ".join(io.device_hints) if io.device_hints else "-"
            lines.append(
                f"    0x{io.call_va:x} in {io.func_name}: "
                f"{io.request_name} ({req_s}), arg={io.arg_hint}, hints=[{hints}]"
            )
        lines.append(f"  mmaps   : {len(self.mmaps)}")
        for mm in self.mmaps:
            len_s = f"0x{mm.length:x}" if mm.length is not None else "?"
            off_s = f"0x{mm.phys_offset:x}" if mm.phys_offset is not None else "?"
            prot_s = f"0x{mm.prot:x}" if mm.prot is not None else "?"
            flags_s = f"0x{mm.flags:x}" if mm.flags is not None else "?"
            hints = ", ".join(mm.device_hints) if mm.device_hints else "-"
            lines.append(
                f"    0x{mm.call_va:x} in {mm.func_name}: "
                f"len={len_s} prot={prot_s} flags={flags_s} off={off_s} hints=[{hints}]"
            )
        if self.ic_hints:
            lines.append(f"  ic_hints: {', '.join(self.ic_hints)}")
        if self.findings:
            lines.append(f"  findings: {len(self.findings)}")
            for f in self.findings:
                lines.append(
                    f"    [{f.get('severity', 'INFO')}] {f.get('title', '')}: "
                    f"{f.get('detail', '')}"
                )
        return "\n".join(lines)


# -- Helpers ------------------------------------------------------------------

def decode_ioctl_request(code: Optional[int]) -> str:
    """Decode a Linux ioctl request integer to a symbolic name."""
    if code is None:
        return "UNKNOWN"
    u32 = code & 0xFFFFFFFF
    if u32 in _IOCTL_NAMES:
        return _IOCTL_NAMES[u32]
    ioc_type = (u32 >> 8) & 0xFF
    ioc_nr = u32 & 0xFF
    ioc_size = (u32 >> 16) & 0x3FFF
    if ioc_type == 0x6B:  # 'k' = SPI
        if ioc_nr == 0:
            return f"SPI_IOC_MESSAGE({ioc_size})"
        return f"SPI_IOC_0x{u32:08X}"
    if ioc_type == 0x3B:  # ';' = VFIO
        return f"VFIO_IOC_0x{u32:08X}"
    if ioc_type == 0xB4:  # GPIO
        return f"GPIO_IOC_0x{u32:08X}"
    return f"0x{u32:X}"


def _strip_sym_ver(name: str) -> str:
    return name.split("@", 1)[0] if "@" in name else name


def _norm_arm64_reg(name: str) -> str:
    n = name.lower()
    if n in ("wzr", "xzr"):
        return "xzr"
    if n == "wsp":
        return "sp"
    if len(n) >= 2 and n[0] == "w" and n[1:].isdigit():
        return f"x{n[1:]}"
    return n


def _arm64_mask(name: str) -> int:
    return 0xFFFFFFFF if name.lower().startswith("w") else 0xFFFFFFFFFFFFFFFF


def _norm_arm32_reg(name: str) -> str:
    n = name.lower()
    aliases = {"sb": "r9", "sl": "r10", "fp": "r11", "ip": "r12", "lr": "r14", "pc": "r15"}
    return aliases.get(n, n)


def _norm_x64_reg(name: str) -> str:
    n = name.lower()
    map64 = {
        "eax": "rax", "ax": "rax", "al": "rax",
        "ebx": "rbx", "bx": "rbx", "bl": "rbx",
        "ecx": "rcx", "cx": "rcx", "cl": "rcx",
        "edx": "rdx", "dx": "rdx", "dl": "rdx",
        "esi": "rsi", "si": "rsi", "sil": "rsi",
        "edi": "rdi", "di": "rdi", "dil": "rdi",
        "ebp": "rbp", "bp": "rbp",
        "esp": "rsp", "sp": "rsp",
        "r8d": "r8", "r8w": "r8", "r8b": "r8",
        "r9d": "r9", "r9w": "r9", "r9b": "r9",
        "r10d": "r10", "r11d": "r11", "r12d": "r12",
        "r13d": "r13", "r14d": "r14", "r15d": "r15",
    }
    return map64.get(n, n)


def _x64_mask(name: str) -> int:
    n = name.lower()
    if n in ("eax", "ebx", "ecx", "edx", "esi", "edi", "ebp", "esp") or n.endswith("d"):
        return 0xFFFFFFFF
    if n in ("ax", "bx", "cx", "dx", "si", "di", "bp", "sp") or n.endswith("w"):
        return 0xFFFF
    if n in ("al", "bl", "cl", "dl", "sil", "dil") or n.endswith("b"):
        return 0xFF
    return 0xFFFFFFFFFFFFFFFF


@dataclass
class _RegExpr:
    const: Optional[int] = None
    hint: str = "unknown"


# -- Main analyzer ------------------------------------------------------------

class HwBusMapper:
    """
    Recover Linux hardware bus devices, ioctls, mmap ranges, and IC hints
    from ELF binaries using BinaryContext and optional Capstone disassembly.
    """

    def __init__(self, ctx: Any) -> None:
        self._ctx = ctx
        self._binary_path: str = str(getattr(ctx, "path", "") or "")
        self._arch: str = str(getattr(ctx, "arch", "unknown") or "unknown").lower()
        self._data: bytes = b""
        self._sections: List[Tuple[int, int, str, bytes]] = []
        self._text_bounds: Tuple[int, int] = (0, 0)
        self._load_binary_bytes()

    @classmethod
    def from_path(cls, path: str) -> "HwBusMapper":
        from ablation.analyzers.binary_context import BinaryContext

        ctx = BinaryContext.load_or_build(str(path))
        return cls(ctx)

    @classmethod
    def from_context(cls, ctx: Any) -> "HwBusMapper":
        return cls(ctx)

    def _load_binary_bytes(self) -> None:
        p = self._binary_path
        if not p:
            return
        path_obj = Path(p)
        if not path_obj.is_file():
            return
        try:
            self._data = path_obj.read_bytes()
        except OSError:
            return

        if _LIEF_OK:
            try:
                parsed = lief.parse(self._data)
                if parsed is not None and hasattr(parsed, "sections"):
                    for sec in parsed.sections:
                        va = int(getattr(sec, "virtual_address", 0) or 0)
                        content = bytes(getattr(sec, "content", b"") or b"")
                        name = str(getattr(sec, "name", "") or "")
                        if va and content:
                            self._sections.append((va, va + len(content), name, content))
                            if name == ".text":
                                self._text_bounds = (va, va + len(content))
            except Exception:
                pass

    def _read_va(self, va: int, size: int) -> bytes:
        if size <= 0:
            return b""
        for s_va, e_va, _, content in self._sections:
            if s_va <= va < e_va:
                off = va - s_va
                return content[off : off + size]
        base_va = int(getattr(self._ctx, "base_va", 0) or 0)
        if self._data and va >= base_va:
            off = va - base_va
            if 0 <= off < len(self._data):
                return self._data[off : off + size]
        return b""

    def _read_ptr_or_word(self, va: int, width: int) -> Optional[int]:
        raw = self._read_va(va, width)
        if len(raw) < width:
            return None
        if width == 4:
            return struct.unpack("<I", raw)[0]
        if width == 8:
            return struct.unpack("<Q", raw)[0]
        return None

    def _collect_strings(self) -> Dict[int, str]:
        strings: Dict[int, str] = {}
        ctx_strs = getattr(self._ctx, "strings", None)
        if isinstance(ctx_strs, dict):
            for va, text in ctx_strs.items():
                if isinstance(va, int) and isinstance(text, str):
                    strings[va] = text
        return strings

    def _extract_devices_and_ics(
        self, strings: Dict[int, str]
    ) -> Tuple[List[BusDeviceRef], Dict[int, str], List[str]]:
        """Scan strings for /dev/* bus paths and IC hints."""
        dev_map: Dict[Tuple[str, str], BusDeviceRef] = {}
        str_va_to_dev: Dict[int, str] = {}
        ic_seen: Set[str] = set()
        ic_hints: List[str] = []

        for sva, text in sorted(strings.items()):
            for bus_type, pat in _DEVICE_PATTERNS:
                for m in pat.finditer(text):
                    dev_path = m.group(0)
                    str_va_to_dev[sva] = dev_path
                    key = (dev_path, bus_type)
                    if key not in dev_map:
                        dev_map[key] = BusDeviceRef(
                            device_path=dev_path,
                            bus_type=bus_type,
                            string_va=sva,
                            xref_funcs=[],
                        )
            for label, pat in _IC_PATTERNS:
                m = pat.search(text)
                if m:
                    hint = label if label in ("Si5345", "SFP+", "FireFly", "TE0807", "ZynqMP") else m.group(0)
                    if hint not in ic_seen:
                        ic_seen.add(hint)
                        ic_hints.append(hint)

        # Fallback: scan raw bytes if ctx.strings was empty
        if not dev_map and self._data:
            for bus_type, pat in _DEVICE_PATTERNS:
                bpat = re.compile(pat.pattern.encode("ascii"), pat.flags & ~re.UNICODE)
                for m in bpat.finditer(self._data):
                    dev_path = m.group(0).decode("ascii", errors="replace")
                    key = (dev_path, bus_type)
                    if key not in dev_map:
                        dev_map[key] = BusDeviceRef(
                            device_path=dev_path,
                            bus_type=bus_type,
                            string_va=None,
                            xref_funcs=[],
                        )
            for label, pat in _IC_PATTERNS:
                bpat = re.compile(pat.pattern.encode("ascii"), pat.flags & ~re.UNICODE)
                m = bpat.search(self._data)
                if m:
                    hint = label if label in ("Si5345", "SFP+", "FireFly", "TE0807", "ZynqMP") else m.group(0).decode("ascii", errors="replace")
                    if hint not in ic_seen:
                        ic_seen.add(hint)
                        ic_hints.append(hint)

        return list(dev_map.values()), str_va_to_dev, ic_hints

    def _func_name(self, va: int) -> str:
        name_fn = getattr(self._ctx, "name", None)
        if callable(name_fn):
            try:
                return str(name_fn(va))
            except Exception:
                pass
        exports = getattr(self._ctx, "exports", None) or {}
        for sym, eva in exports.items():
            if eva == va:
                return str(sym)
        return f"0x{va:x}"

    def _func_containing(self, va: int) -> Optional[int]:
        fn = getattr(self._ctx, "func_containing", None)
        if callable(fn):
            try:
                res = fn(va)
                if isinstance(res, int):
                    return res
            except Exception:
                pass
        starts = sorted(getattr(self._ctx, "func_starts", None) or [])
        best = None
        for s in starts:
            if s <= va:
                best = s
            else:
                break
        return best

    def _func_bounds(self, func_va: int) -> Tuple[int, int]:
        starts = sorted(set(getattr(self._ctx, "func_starts", None) or []))
        next_va: Optional[int] = None
        for s in starts:
            if s > func_va:
                next_va = s
                break
        text_end = self._text_bounds[1]
        if next_va is not None:
            end_va = min(next_va, func_va + 8192)
        elif text_end > func_va:
            end_va = min(text_end, func_va + 4096)
        else:
            end_va = func_va + 2048
        if text_end > func_va:
            end_va = min(end_va, text_end)
        return func_va, max(func_va, end_va)

    def _make_capstone(self) -> Optional[Any]:
        if not _CS_OK or self._arch not in _SUPPORTED_ARCHES:
            return None
        try:
            if self._arch == "arm64":
                arch = getattr(capstone, "CS_ARCH_AARCH64", None) or capstone.CS_ARCH_ARM64
                cs = capstone.Cs(arch, capstone.CS_MODE_ARM)
            elif self._arch == "arm32":
                cs = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM)
            elif self._arch == "x86_64":
                cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
            else:
                return None
            cs.detail = True
            cs.skipdata = True
            return cs
        except Exception:
            return None

    def _resolve_target_vas(self, target_syms: Set[str]) -> Dict[int, str]:
        targets: Dict[int, str] = {}
        plt = getattr(self._ctx, "plt", None) or {}
        for va, sym in plt.items():
            if isinstance(va, int) and isinstance(sym, str):
                base = _strip_sym_ver(sym)
                if base in target_syms:
                    targets[va] = base
        exports = getattr(self._ctx, "exports", None) or {}
        for sym, va in exports.items():
            if isinstance(va, int) and isinstance(sym, str):
                base = _strip_sym_ver(sym)
                if base in target_syms and va not in targets:
                    targets[va] = base
        return targets

    def _callers_for_syms(self, target_syms: Set[str]) -> Dict[int, str]:
        callers: Dict[int, str] = {}
        callers_of = getattr(self._ctx, "callers_of", None)
        if callable(callers_of):
            for sym in sorted(target_syms):
                try:
                    hits = callers_of(sym) or []
                except Exception:
                    hits = []
                for item in hits:
                    if isinstance(item, (tuple, list)) and len(item) >= 2:
                        cva, cname = item[0], item[1]
                        if isinstance(cva, int):
                            callers[cva] = str(cname)
        return callers

    def _scan_text_string_xrefs(
        self, cs: Any, strings: Dict[int, str]
    ) -> Tuple[Dict[int, Set[int]], Dict[int, Set[int]]]:
        """
        Scan .text (or func_starts) to map:
          - str_va -> {func_va, ...}
          - func_va -> {str_va, ...}
        """
        str_to_funcs: Dict[int, Set[int]] = {}
        func_to_strs: Dict[int, Set[int]] = {}

        if cs is None or not strings:
            return str_to_funcs, func_to_strs

        code_ranges: List[Tuple[int, bytes]] = []
        if self._text_bounds[1] > self._text_bounds[0]:
            t_start, t_end = self._text_bounds
            chunk = self._read_va(t_start, t_end - t_start)
            if chunk:
                code_ranges.append((t_start, chunk))
        else:
            for fva in getattr(self._ctx, "func_starts", None) or []:
                s_va, e_va = self._func_bounds(fva)
                chunk = self._read_va(s_va, e_va - s_va)
                if chunk:
                    code_ranges.append((s_va, chunk))

        for start_va, chunk in code_ranges:
            if self._arch == "arm64":
                pages: Dict[str, int] = {}
                for insn in cs.disasm(chunk, start_va):
                    mn = insn.mnemonic.lower()
                    try:
                        ops = insn.operands
                    except Exception:
                        ops = []
                    target_addr: Optional[int] = None
                    if mn == "adrp" and len(ops) == 2 and hasattr(capstone, "arm64"):
                        if ops[0].type == capstone.arm64.ARM64_OP_REG and ops[1].type == capstone.arm64.ARM64_OP_IMM:
                            pages[_norm_arm64_reg(insn.reg_name(ops[0].reg))] = int(ops[1].imm)
                    elif mn == "adr" and len(ops) == 2 and hasattr(capstone, "arm64"):
                        if ops[1].type == capstone.arm64.ARM64_OP_IMM:
                            target_addr = int(ops[1].imm)
                    elif mn == "add" and len(ops) >= 3 and hasattr(capstone, "arm64"):
                        if (
                            ops[0].type == capstone.arm64.ARM64_OP_REG
                            and ops[1].type == capstone.arm64.ARM64_OP_REG
                            and ops[2].type == capstone.arm64.ARM64_OP_IMM
                        ):
                            src = _norm_arm64_reg(insn.reg_name(ops[1].reg))
                            dst = _norm_arm64_reg(insn.reg_name(ops[0].reg))
                            if src in pages:
                                target_addr = pages[src] + int(ops[2].imm)
                            if dst != src:
                                pages.pop(dst, None)
                    else:
                        try:
                            for rid in insn.regs_write:
                                pages.pop(_norm_arm64_reg(insn.reg_name(rid)), None)
                        except Exception:
                            pass
                    if target_addr is not None and target_addr in strings:
                        fva = self._func_containing(insn.address)
                        if fva is not None:
                            str_to_funcs.setdefault(target_addr, set()).add(fva)
                            func_to_strs.setdefault(fva, set()).add(target_addr)

            elif self._arch == "x86_64":
                for insn in cs.disasm(chunk, start_va):
                    mn = insn.mnemonic.lower()
                    if mn != "lea":
                        continue
                    try:
                        ops = insn.operands
                    except Exception:
                        ops = []
                    if len(ops) == 2 and hasattr(capstone, "x86"):
                        if ops[1].type == capstone.x86.X86_OP_MEM:
                            base = insn.reg_name(ops[1].mem.base).lower()
                            if base == "rip":
                                target_addr = insn.address + insn.size + int(ops[1].mem.disp)
                                if target_addr in strings:
                                    fva = self._func_containing(insn.address)
                                    if fva is not None:
                                        str_to_funcs.setdefault(target_addr, set()).add(fva)
                                        func_to_strs.setdefault(fva, set()).add(target_addr)

            elif self._arch == "arm32":
                for insn in cs.disasm(chunk, start_va):
                    mn = insn.mnemonic.lower()
                    if not mn.startswith("ldr"):
                        continue
                    try:
                        ops = insn.operands
                    except Exception:
                        ops = []
                    if len(ops) == 2 and hasattr(capstone, "arm"):
                        if ops[1].type == capstone.arm.ARM_OP_MEM:
                            base = insn.reg_name(ops[1].mem.base).lower()
                            if base == "pc":
                                lit_va = ((insn.address + 8) & ~3) + int(ops[1].mem.disp)
                                val = self._read_ptr_or_word(lit_va, 4)
                                if val is not None and val in strings:
                                    fva = self._func_containing(insn.address)
                                    if fva is not None:
                                        str_to_funcs.setdefault(val, set()).add(fva)
                                        func_to_strs.setdefault(fva, set()).add(val)

        return str_to_funcs, func_to_strs

    def _analyze_function_arm64(
        self,
        cs: Any,
        func_va: int,
        func_name: str,
        ioctl_vas: Dict[int, str],
        mmap_vas: Dict[int, str],
    ) -> Tuple[List[IoctlCallSite], List[MmapRange], Set[int]]:
        from capstone import arm64 as C_ARM64

        s_va, e_va = self._func_bounds(func_va)
        chunk = self._read_va(s_va, e_va - s_va)
        if not chunk:
            return [], [], set()

        regs: Dict[str, _RegExpr] = {"xzr": _RegExpr(const=0, hint="0")}
        stack: Dict[int, _RegExpr] = {}
        ref_vas: Set[int] = set()
        ioctls: List[IoctlCallSite] = []
        mmaps: List[MmapRange] = []

        for insn in cs.disasm(chunk, s_va):
            if insn.address >= e_va:
                break
            mn = insn.mnemonic.lower()
            try:
                ops = insn.operands
            except Exception:
                ops = []

            if mn in ("bl", "blr") and ops:
                target = int(ops[0].imm) if (mn == "bl" and ops[0].type == C_ARM64.ARM64_OP_IMM) else None
                if target is None and mn == "blr" and ops[0].type == C_ARM64.ARM64_OP_REG:
                    r_val = regs.get(_norm_arm64_reg(insn.reg_name(ops[0].reg)))
                    if r_val and r_val.const is not None:
                        target = r_val.const

                if target is not None and target in ioctl_vas:
                    x1 = regs.get("x1", _RegExpr())
                    x2 = regs.get("x2", _RegExpr())
                    req_code = x1.const
                    req_name = decode_ioctl_request(req_code)
                    arg_hint = f"0x{x2.const:x}" if x2.const is not None else x2.hint
                    ioctls.append(
                        IoctlCallSite(
                            func_va=func_va,
                            func_name=func_name,
                            call_va=insn.address,
                            request_code=req_code,
                            request_name=req_name,
                            arg_hint=arg_hint,
                        )
                    )
                elif target is not None and target in mmap_vas:
                    mmaps.append(
                        MmapRange(
                            func_va=func_va,
                            func_name=func_name,
                            call_va=insn.address,
                            length=regs.get("x1", _RegExpr()).const,
                            prot=regs.get("x2", _RegExpr()).const,
                            flags=regs.get("x3", _RegExpr()).const,
                            phys_offset=regs.get("x5", _RegExpr()).const,
                        )
                    )

                for i in range(19):
                    regs.pop(f"x{i}", None)
                continue

            if mn in ("mov", "movz", "movn", "movk") and len(ops) >= 2 and ops[0].type == C_ARM64.ARM64_OP_REG:
                dst_raw = insn.reg_name(ops[0].reg)
                dst = _norm_arm64_reg(dst_raw)
                mask = _arm64_mask(dst_raw)
                shift = int(getattr(getattr(ops[1], "shift", None), "value", 0) or 0)
                if mn == "mov" and ops[1].type == C_ARM64.ARM64_OP_IMM:
                    regs[dst] = _RegExpr(const=int(ops[1].imm) & mask, hint=f"0x{int(ops[1].imm) & mask:x}")
                elif mn == "mov" and ops[1].type == C_ARM64.ARM64_OP_REG:
                    src = _norm_arm64_reg(insn.reg_name(ops[1].reg))
                    if src == "xzr":
                        regs[dst] = _RegExpr(const=0, hint="0")
                    else:
                        prev = regs.get(src)
                        if prev is not None:
                            if prev.const is not None:
                                v = prev.const & mask
                                regs[dst] = _RegExpr(const=v, hint=f"0x{v:x}")
                            else:
                                regs[dst] = _RegExpr(const=None, hint=prev.hint)
                        else:
                            regs[dst] = _RegExpr(const=None, hint=f"reg({src})")
                elif mn == "movz" and ops[1].type == C_ARM64.ARM64_OP_IMM:
                    v = (int(ops[1].imm) << shift) & mask
                    regs[dst] = _RegExpr(const=v, hint=f"0x{v:x}")
                elif mn == "movn" and ops[1].type == C_ARM64.ARM64_OP_IMM:
                    v = (~(int(ops[1].imm) << shift)) & mask
                    regs[dst] = _RegExpr(const=v, hint=f"0x{v:x}")
                elif mn == "movk" and ops[1].type == C_ARM64.ARM64_OP_IMM:
                    prev = regs.get(dst)
                    if prev is not None and prev.const is not None:
                        v = ((prev.const & ~(0xFFFF << shift)) | (int(ops[1].imm) << shift)) & mask
                        regs[dst] = _RegExpr(const=v, hint=f"0x{v:x}")
                    else:
                        regs[dst] = _RegExpr()
                continue

            if mn in ("adrp", "adr") and len(ops) == 2 and ops[0].type == C_ARM64.ARM64_OP_REG and ops[1].type == C_ARM64.ARM64_OP_IMM:
                dst = _norm_arm64_reg(insn.reg_name(ops[0].reg))
                imm = int(ops[1].imm)
                regs[dst] = _RegExpr(const=imm, hint=f"0x{imm:x}")
                if mn == "adr":
                    ref_vas.add(imm)
                continue

            if mn in ("add", "sub", "orr") and len(ops) >= 3 and ops[0].type == C_ARM64.ARM64_OP_REG:
                dst_raw = insn.reg_name(ops[0].reg)
                dst = _norm_arm64_reg(dst_raw)
                mask = _arm64_mask(dst_raw)
                src1 = _norm_arm64_reg(insn.reg_name(ops[1].reg)) if ops[1].type == C_ARM64.ARM64_OP_REG else ""
                p1 = regs.get(src1)
                if ops[2].type == C_ARM64.ARM64_OP_IMM:
                    imm = int(ops[2].imm)
                    if p1 is not None and p1.const is not None:
                        if mn == "add":
                            v = (p1.const + imm) & mask
                            ref_vas.add(v)
                        elif mn == "sub":
                            v = (p1.const - imm) & mask
                        else:
                            v = (p1.const | imm) & mask
                        regs[dst] = _RegExpr(const=v, hint=f"0x{v:x}")
                    else:
                        sign = "+" if mn == "add" else ("-" if mn == "sub" else "|")
                        regs[dst] = _RegExpr(const=None, hint=f"{src1}{sign}0x{imm:x}")
                elif ops[2].type == C_ARM64.ARM64_OP_REG:
                    src2 = _norm_arm64_reg(insn.reg_name(ops[2].reg))
                    p2 = regs.get(src2)
                    if p1 and p2 and p1.const is not None and p2.const is not None:
                        if mn == "add":
                            v = (p1.const + p2.const) & mask
                        elif mn == "sub":
                            v = (p1.const - p2.const) & mask
                        else:
                            v = (p1.const | p2.const) & mask
                        regs[dst] = _RegExpr(const=v, hint=f"0x{v:x}")
                    else:
                        regs[dst] = _RegExpr()
                continue

            if mn.startswith(("ldr", "ldur")) and len(ops) >= 2 and ops[0].type == C_ARM64.ARM64_OP_REG:
                dst_raw = insn.reg_name(ops[0].reg)
                dst = _norm_arm64_reg(dst_raw)
                if ops[1].type == C_ARM64.ARM64_OP_IMM:
                    lit_va = int(ops[1].imm)
                    width = 4 if dst_raw.lower().startswith("w") else 8
                    val = self._read_ptr_or_word(lit_va, width)
                    if val is not None:
                        regs[dst] = _RegExpr(const=val, hint=f"0x{val:x}")
                    else:
                        regs[dst] = _RegExpr(const=None, hint=f"mem[0x{lit_va:x}]")
                elif ops[1].type == C_ARM64.ARM64_OP_MEM:
                    base = _norm_arm64_reg(insn.reg_name(ops[1].mem.base))
                    disp = int(ops[1].mem.disp)
                    if base == "sp" and disp in stack and not ops[1].mem.index:
                        regs[dst] = stack[disp]
                    elif base == "sp":
                        regs[dst] = _RegExpr(const=None, hint=f"stack[sp+0x{disp:x}]")
                    else:
                        regs[dst] = _RegExpr(const=None, hint=f"struct_field(+0x{disp:x})")
                continue

            if mn.startswith(("str", "stur")) and len(ops) >= 2 and ops[0].type == C_ARM64.ARM64_OP_REG:
                src = _norm_arm64_reg(insn.reg_name(ops[0].reg))
                if ops[1].type == C_ARM64.ARM64_OP_MEM and not ops[1].mem.index:
                    base = _norm_arm64_reg(insn.reg_name(ops[1].mem.base))
                    disp = int(ops[1].mem.disp)
                    if base == "sp":
                        stack[disp] = regs.get(src, _RegExpr(const=None, hint=f"reg({src})"))
                continue

            # Unknown instruction clobbering written registers
            try:
                for rid in insn.regs_write:
                    rname = _norm_arm64_reg(insn.reg_name(rid))
                    if rname != "xzr":
                        regs.pop(rname, None)
            except Exception:
                pass

        return ioctls, mmaps, ref_vas

    def _analyze_function_arm32(
        self,
        cs: Any,
        func_va: int,
        func_name: str,
        ioctl_vas: Dict[int, str],
        mmap_vas: Dict[int, str],
    ) -> Tuple[List[IoctlCallSite], List[MmapRange], Set[int]]:
        from capstone import arm as C_ARM

        s_va, e_va = self._func_bounds(func_va)
        chunk = self._read_va(s_va, e_va - s_va)
        if not chunk:
            return [], [], set()

        regs: Dict[str, _RegExpr] = {}
        ref_vas: Set[int] = set()
        ioctls: List[IoctlCallSite] = []
        mmaps: List[MmapRange] = []

        for insn in cs.disasm(chunk, s_va):
            if insn.address >= e_va:
                break
            mn = insn.mnemonic.lower()
            try:
                ops = insn.operands
            except Exception:
                ops = []

            if mn in ("bl", "blx") and ops:
                target = int(ops[0].imm) if ops[0].type == C_ARM.ARM_OP_IMM else None
                if target is None and ops[0].type == C_ARM.ARM_OP_REG:
                    rv = regs.get(_norm_arm32_reg(insn.reg_name(ops[0].reg)))
                    if rv and rv.const is not None:
                        target = rv.const
                if target is not None and target in ioctl_vas:
                    r1 = regs.get("r1", _RegExpr())
                    r2 = regs.get("r2", _RegExpr())
                    ioctls.append(
                        IoctlCallSite(
                            func_va=func_va,
                            func_name=func_name,
                            call_va=insn.address,
                            request_code=r1.const,
                            request_name=decode_ioctl_request(r1.const),
                            arg_hint=f"0x{r2.const:x}" if r2.const is not None else r2.hint,
                        )
                    )
                elif target is not None and target in mmap_vas:
                    mmaps.append(
                        MmapRange(
                            func_va=func_va,
                            func_name=func_name,
                            call_va=insn.address,
                            length=regs.get("r1", _RegExpr()).const,
                            prot=regs.get("r2", _RegExpr()).const,
                            flags=regs.get("r3", _RegExpr()).const,
                            phys_offset=None,
                        )
                    )
                for r in ("r0", "r1", "r2", "r3", "r12"):
                    regs.pop(r, None)
                continue

            if mn in ("mov", "movw", "movt") and len(ops) >= 2 and ops[0].type == C_ARM.ARM_OP_REG:
                dst = _norm_arm32_reg(insn.reg_name(ops[0].reg))
                if ops[1].type == C_ARM.ARM_OP_IMM:
                    imm = int(ops[1].imm) & 0xFFFFFFFF
                    if mn == "movt":
                        prev = regs.get(dst)
                        lo = (prev.const & 0xFFFF) if (prev and prev.const is not None) else 0
                        v = ((imm & 0xFFFF) << 16) | lo
                        regs[dst] = _RegExpr(const=v, hint=f"0x{v:x}")
                    else:
                        regs[dst] = _RegExpr(const=imm, hint=f"0x{imm:x}")
                elif ops[1].type == C_ARM.ARM_OP_REG:
                    src = _norm_arm32_reg(insn.reg_name(ops[1].reg))
                    regs[dst] = regs.get(src, _RegExpr(const=None, hint=f"reg({src})"))
                continue

            if mn == "orr" and len(ops) >= 3 and ops[0].type == C_ARM.ARM_OP_REG:
                dst = _norm_arm32_reg(insn.reg_name(ops[0].reg))
                src = _norm_arm32_reg(insn.reg_name(ops[1].reg))
                p1 = regs.get(src)
                if ops[2].type == C_ARM.ARM_OP_IMM and p1 and p1.const is not None:
                    v = (p1.const | int(ops[2].imm)) & 0xFFFFFFFF
                    regs[dst] = _RegExpr(const=v, hint=f"0x{v:x}")
                else:
                    regs[dst] = _RegExpr()
                continue

            if mn.startswith("ldr") and len(ops) >= 2 and ops[0].type == C_ARM.ARM_OP_REG:
                dst = _norm_arm32_reg(insn.reg_name(ops[0].reg))
                if ops[1].type == C_ARM.ARM_OP_MEM:
                    base = _norm_arm32_reg(insn.reg_name(ops[1].mem.base))
                    disp = int(ops[1].mem.disp)
                    if base == "r15":
                        lit_va = ((insn.address + 8) & ~3) + disp
                        val = self._read_ptr_or_word(lit_va, 4)
                        if val is not None:
                            ref_vas.add(val)
                            regs[dst] = _RegExpr(const=val, hint=f"0x{val:x}")
                            continue
                    regs[dst] = _RegExpr(const=None, hint=f"mem[{base}+0x{disp:x}]")
                continue

            try:
                for rid in insn.regs_write:
                    regs.pop(_norm_arm32_reg(insn.reg_name(rid)), None)
            except Exception:
                pass

        return ioctls, mmaps, ref_vas

    def _analyze_function_x64(
        self,
        cs: Any,
        func_va: int,
        func_name: str,
        ioctl_vas: Dict[int, str],
        mmap_vas: Dict[int, str],
    ) -> Tuple[List[IoctlCallSite], List[MmapRange], Set[int]]:
        from capstone import x86 as C_X86

        s_va, e_va = self._func_bounds(func_va)
        chunk = self._read_va(s_va, e_va - s_va)
        if not chunk:
            return [], [], set()

        regs: Dict[str, _RegExpr] = {}
        ref_vas: Set[int] = set()
        ioctls: List[IoctlCallSite] = []
        mmaps: List[MmapRange] = []

        for insn in cs.disasm(chunk, s_va):
            if insn.address >= e_va:
                break
            mn = insn.mnemonic.lower()
            try:
                ops = insn.operands
            except Exception:
                ops = []

            if mn == "call" and ops:
                target = int(ops[0].imm) if ops[0].type == C_X86.X86_OP_IMM else None
                if target is not None and target in ioctl_vas:
                    rsi = regs.get("rsi", _RegExpr())
                    rdx = regs.get("rdx", _RegExpr())
                    ioctls.append(
                        IoctlCallSite(
                            func_va=func_va,
                            func_name=func_name,
                            call_va=insn.address,
                            request_code=rsi.const,
                            request_name=decode_ioctl_request(rsi.const),
                            arg_hint=f"0x{rdx.const:x}" if rdx.const is not None else rdx.hint,
                        )
                    )
                elif target is not None and target in mmap_vas:
                    mmaps.append(
                        MmapRange(
                            func_va=func_va,
                            func_name=func_name,
                            call_va=insn.address,
                            length=regs.get("rsi", _RegExpr()).const,
                            prot=regs.get("rdx", _RegExpr()).const,
                            flags=regs.get("rcx", _RegExpr()).const,
                            phys_offset=regs.get("r9", _RegExpr()).const,
                        )
                    )
                for r in ("rax", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11"):
                    regs.pop(r, None)
                continue

            if mn in ("mov", "movabs") and len(ops) == 2 and ops[0].type == C_X86.X86_OP_REG:
                dst_raw = insn.reg_name(ops[0].reg)
                dst = _norm_x64_reg(dst_raw)
                mask = _x64_mask(dst_raw)
                if ops[1].type == C_X86.X86_OP_IMM:
                    v = int(ops[1].imm) & mask
                    regs[dst] = _RegExpr(const=v, hint=f"0x{v:x}")
                elif ops[1].type == C_X86.X86_OP_REG:
                    src = _norm_x64_reg(insn.reg_name(ops[1].reg))
                    prev = regs.get(src)
                    if prev and prev.const is not None:
                        v = prev.const & mask
                        regs[dst] = _RegExpr(const=v, hint=f"0x{v:x}")
                    elif prev:
                        regs[dst] = _RegExpr(const=None, hint=prev.hint)
                    else:
                        regs[dst] = _RegExpr(const=None, hint=f"reg({src})")
                elif ops[1].type == C_X86.X86_OP_MEM:
                    disp = int(ops[1].mem.disp)
                    base = insn.reg_name(ops[1].mem.base).lower()
                    regs[dst] = _RegExpr(const=None, hint=f"mem[{base}+0x{disp:x}]")
                continue

            if mn == "xor" and len(ops) == 2 and ops[0].type == C_X86.X86_OP_REG and ops[1].type == C_X86.X86_OP_REG:
                d = _norm_x64_reg(insn.reg_name(ops[0].reg))
                s = _norm_x64_reg(insn.reg_name(ops[1].reg))
                if d == s:
                    regs[d] = _RegExpr(const=0, hint="0")
                else:
                    regs.pop(d, None)
                continue

            if mn == "lea" and len(ops) == 2 and ops[0].type == C_X86.X86_OP_REG and ops[1].type == C_X86.X86_OP_MEM:
                dst = _norm_x64_reg(insn.reg_name(ops[0].reg))
                base = insn.reg_name(ops[1].mem.base).lower()
                disp = int(ops[1].mem.disp)
                if base == "rip":
                    target_addr = insn.address + insn.size + disp
                    ref_vas.add(target_addr)
                    regs[dst] = _RegExpr(const=target_addr, hint=f"0x{target_addr:x}")
                else:
                    regs[dst] = _RegExpr(const=None, hint=f"lea[{base}+0x{disp:x}]")
                continue

            try:
                for rid in insn.regs_write:
                    regs.pop(_norm_x64_reg(insn.reg_name(rid)), None)
            except Exception:
                pass

        return ioctls, mmaps, ref_vas

    def _associate_hints(
        self,
        func_va: int,
        local_ref_vas: Set[int],
        func_to_strs: Dict[int, Set[int]],
        str_va_to_dev: Dict[int, str],
        devices: List[BusDeviceRef],
        ic_hints: List[str],
        request_name: str = "",
    ) -> List[str]:
        hints: List[str] = []
        seen: Set[str] = set()

        def add_hint(val: str) -> None:
            if val and val not in seen:
                seen.add(val)
                hints.append(val)

        # 1. Direct string refs in this function
        cand_svas: Set[int] = set(local_ref_vas) | set(func_to_strs.get(func_va, set()))
        strs_in_func = getattr(self._ctx, "strings_in_func", None)
        if callable(strs_in_func):
            try:
                for sva, _ in strs_in_func(func_va) or []:
                    cand_svas.add(sva)
            except Exception:
                pass

        for sva in sorted(cand_svas):
            if sva in str_va_to_dev:
                add_hint(str_va_to_dev[sva])

        # 2. One-hop callers in call_edges (e.g. main -> i2c_start)
        if not hints:
            call_edges = getattr(self._ctx, "call_edges", None) or []
            for src_va, dst_va, _ in call_edges:
                if dst_va == func_va:
                    for sva in sorted(func_to_strs.get(src_va, set())):
                        if sva in str_va_to_dev:
                            add_hint(str_va_to_dev[sva])

        # 3. Bus-type match across discovered devices
        if not hints:
            if request_name.startswith("I2C"):
                for d in devices:
                    if d.bus_type == "i2c":
                        add_hint(d.device_path)
            elif request_name.startswith("SPI"):
                for d in devices:
                    if d.bus_type == "spi":
                        add_hint(d.device_path)
            elif len(devices) == 1:
                add_hint(devices[0].device_path)

        for ic in ic_hints:
            add_hint(ic)
        return hints

    def analyze(self) -> HwBusMapReport:
        strings = self._collect_strings()
        devices, str_va_to_dev, ic_hints = self._extract_devices_and_ics(strings)

        cs = self._make_capstone()
        str_to_funcs, func_to_strs = self._scan_text_string_xrefs(cs, strings)

        # Also fold in BinaryContext's own string xref index when available
        funcs_ref_fn = getattr(self._ctx, "funcs_referencing_string", None)
        for dev in devices:
            xref_vas: Set[int] = set()
            if dev.string_va is not None:
                xref_vas.update(str_to_funcs.get(dev.string_va, set()))
                if callable(funcs_ref_fn):
                    try:
                        xref_vas.update(funcs_ref_fn(dev.string_va) or [])
                    except Exception:
                        pass
            for sva, dpath in str_va_to_dev.items():
                if dpath == dev.device_path:
                    xref_vas.update(str_to_funcs.get(sva, set()))
            dev.xref_funcs = [self._func_name(fva) for fva in sorted(xref_vas)]

        ioctls: List[IoctlCallSite] = []
        mmaps: List[MmapRange] = []

        if cs is not None:
            ioctl_vas = self._resolve_target_vas(_IOCTL_SYMS)
            mmap_vas = self._resolve_target_vas(_MMAP_SYMS)

            candidate_funcs: Dict[int, str] = {}
            candidate_funcs.update(self._callers_for_syms(_IOCTL_SYMS | _MMAP_SYMS))

            # Fallback/augmentation: if callers_of was empty or partial, scan all func_starts
            if not candidate_funcs and (ioctl_vas or mmap_vas):
                for fva in getattr(self._ctx, "func_starts", None) or []:
                    candidate_funcs[fva] = self._func_name(fva)

            for fva, fname in sorted(candidate_funcs.items()):
                if self._arch == "arm64":
                    f_io, f_mm, ref_vas = self._analyze_function_arm64(
                        cs, fva, fname, ioctl_vas, mmap_vas
                    )
                elif self._arch == "arm32":
                    f_io, f_mm, ref_vas = self._analyze_function_arm32(
                        cs, fva, fname, ioctl_vas, mmap_vas
                    )
                elif self._arch == "x86_64":
                    f_io, f_mm, ref_vas = self._analyze_function_x64(
                        cs, fva, fname, ioctl_vas, mmap_vas
                    )
                else:
                    f_io, f_mm, ref_vas = [], [], set()

                for io in f_io:
                    io.device_hints = self._associate_hints(
                        fva,
                        ref_vas,
                        func_to_strs,
                        str_va_to_dev,
                        devices,
                        ic_hints,
                        request_name=io.request_name,
                    )
                    ioctls.append(io)

                for mm in f_mm:
                    mm.device_hints = self._associate_hints(
                        fva,
                        ref_vas,
                        func_to_strs,
                        str_va_to_dev,
                        devices,
                        ic_hints,
                    )
                    mmaps.append(mm)

        findings = self._build_findings(devices, ioctls, mmaps, ic_hints)
        return HwBusMapReport(
            binary=self._binary_path,
            arch=self._arch,
            devices=devices,
            ioctls=ioctls,
            mmaps=mmaps,
            ic_hints=ic_hints,
            findings=findings,
        )

    scan = analyze

    def _build_findings(
        self,
        devices: List[BusDeviceRef],
        ioctls: List[IoctlCallSite],
        mmaps: List[MmapRange],
        ic_hints: List[str],
    ) -> List[Dict[str, str]]:
        findings: List[Dict[str, str]] = []
        for dev in devices:
            if dev.bus_type == "devmem":
                sev = "HIGH"
                title = "Raw physical memory device (/dev/mem)"
            elif dev.bus_type in ("fpga", "uio"):
                sev = "MEDIUM"
                title = f"Direct hardware/FPGA interface ({dev.device_path})"
            else:
                sev = "INFO"
                title = f"Peripheral bus device ({dev.device_path})"
            xrefs = ", ".join(dev.xref_funcs) if dev.xref_funcs else "unlinked"
            findings.append(
                {
                    "severity": sev,
                    "category": "HW_BUS",
                    "title": title,
                    "detail": f"bus_type={dev.bus_type} xrefs={xrefs}",
                }
            )
        for io in ioctls:
            req_s = f"0x{io.request_code:x}" if io.request_code is not None else "unknown"
            findings.append(
                {
                    "severity": "INFO",
                    "category": "HW_IOCTL",
                    "title": f"ioctl {io.request_name} ({req_s}) in {io.func_name}",
                    "detail": (
                        f"call_va=0x{io.call_va:x} arg={io.arg_hint} "
                        f"hints={','.join(io.device_hints) or 'none'}"
                    ),
                }
            )
        has_devmem = any(d.bus_type == "devmem" for d in devices)
        has_uio = any(d.bus_type == "uio" for d in devices)
        for mm in mmaps:
            sev = "MEDIUM" if (has_devmem or has_uio or mm.phys_offset is not None) else "INFO"
            len_s = f"0x{mm.length:x}" if mm.length is not None else "unknown"
            off_s = f"0x{mm.phys_offset:x}" if mm.phys_offset is not None else "unknown"
            findings.append(
                {
                    "severity": sev,
                    "category": "HW_MMAP",
                    "title": f"MMIO mmap in {mm.func_name}",
                    "detail": (
                        f"call_va=0x{mm.call_va:x} length={len_s} "
                        f"phys_offset={off_s} hints={','.join(mm.device_hints) or 'none'}"
                    ),
                }
            )
        if ic_hints:
            findings.append(
                {
                    "severity": "INFO",
                    "category": "HW_IC",
                    "title": "Identified hardware IC/transceiver hints",
                    "detail": ", ".join(ic_hints),
                }
            )
        return findings

    def report(self, res: Optional[HwBusMapReport] = None) -> str:
        rpt = res if res is not None else self.analyze()
        return rpt.summary()
