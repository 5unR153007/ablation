"""Pure-stdlib AMD AMDGPU (EM_AMDGPU=224) GPU Code Object (HSACO) ELF64 parser.

Decodes ROCm / HIP / LLVM AMDGPU ELF64 code objects without invoking LIEF (avoiding
unmuted LIEF stderr 'Unsupported relocation architecture AMDGPU'), extracting:
  - GPU target architecture from ELF e_flags (EF_AMDGPU_MACH_*: gfx900..gfx1201)
  - ELF64 sections (.text, .rodata, .dynsym, .symtab, .note, .AMDGPU.gpr_maximums)
  - NT_AMDGPU_METADATA (type 32, 'AMDGPU\\0') MessagePack metadata via rocm_kpack._decode_msgpack
  - GPU kernel entry points, .kd kernel descriptors, and device symbols (exports & func_starts)
  - Exact deterministic string table extraction (.rodata, .dynstr, .comment, .data)

Constitutional invariants: advisory_only=True, zero target execution, zero external deps.
"""
from __future__ import annotations

from dataclasses import dataclass, field
import hashlib
import struct
from typing import Any, Dict, List, Optional, Tuple


EM_AMDGPU = 224
NT_AMDGPU_METADATA = 32

# LLVM ELF.h EF_AMDGPU_MACH_* table (e_flags & 0xFF)
EF_AMDGPU_MACH_NAMES: Dict[int, str] = {
    0x20: "gfx600",
    0x21: "gfx601",
    0x22: "gfx700",
    0x23: "gfx701",
    0x24: "gfx702",
    0x25: "gfx703",
    0x26: "gfx704",
    0x27: "gfx801",
    0x28: "gfx802",
    0x29: "gfx803",
    0x2A: "gfx810",
    0x2B: "gfx900",
    0x2C: "gfx902",
    0x2D: "gfx904",
    0x2E: "gfx906",
    0x2F: "gfx908",
    0x30: "gfx909",
    0x31: "gfx90c",
    0x33: "gfx1010",
    0x34: "gfx1011",
    0x35: "gfx1012",
    0x36: "gfx1030",
    0x37: "gfx1031",
    0x38: "gfx1032",
    0x39: "gfx1033",
    0x3C: "gfx1013",
    0x3D: "gfx1034",
    0x3E: "gfx1035",
    0x3F: "gfx90a",
    0x40: "gfx940",
    0x41: "gfx1100",
    0x42: "gfx1101",
    0x43: "gfx1102",
    0x44: "gfx1103",
    0x45: "gfx1036",
    0x46: "gfx1150",
    0x47: "gfx1151",
    0x48: "gfx1200",
    0x49: "gfx1201",
    0x4B: "gfx941",
    0x4C: "gfx942",
    0x4F: "gfx950",
}


class AmdgpuElfError(ValueError):
    """Raised when an EM_AMDGPU ELF64 code object is malformed or truncated."""


@dataclass(frozen=True)
class AmdgpuSection:
    name: str
    sh_type: int
    sh_flags: int
    vaddr: int
    offset: int
    size: int


@dataclass(frozen=True)
class AmdgpuKernel:
    name: str
    va: int
    size: int
    sym_type: str
    is_descriptor: bool = False


@dataclass
class AmdgpuElfImage:
    source: str
    size: int
    sha256: str
    e_type: int
    e_flags: int
    gpu_arch: str
    base_va: int
    text_va: int
    text_size: int
    sections: List[AmdgpuSection] = field(default_factory=list)
    kernels: List[AmdgpuKernel] = field(default_factory=list)
    exports: Dict[str, int] = field(default_factory=dict)
    func_starts: List[int] = field(default_factory=list)
    strings: Dict[int, str] = field(default_factory=dict)
    metadata: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "format": "amdgpu_hsaco_elf",
            "source": self.source,
            "size": self.size,
            "sha256": self.sha256,
            "e_machine": EM_AMDGPU,
            "e_flags": hex(self.e_flags),
            "gpu_arch": self.gpu_arch,
            "section_count": len(self.sections),
            "kernel_count": len(self.kernels),
            "export_count": len(self.exports),
            "func_starts_count": len(self.func_starts),
            "string_count": len(self.strings),
            "has_amdgpu_metadata": bool(self.metadata),
            "kernels": [
                {"name": k.name, "va": hex(k.va), "size": k.size, "type": k.sym_type, "is_descriptor": k.is_descriptor}
                for k in self.kernels[:32]
            ],
        }


def is_amdgpu_elf(data: bytes) -> bool:
    """Return True if data begins with a 64-bit little-endian EM_AMDGPU (224) ELF header."""
    if len(data) < 64 or data[:4] != b"\x7fELF":
        return False
    if data[4] != 2 or data[5] != 1:  # ELFCLASS64, ELFDATA2LSB
        return False
    e_machine = struct.unpack_from("<H", data, 18)[0]
    return e_machine == EM_AMDGPU


def _read_cstr(blob: bytes, off: int) -> str:
    if off < 0 or off >= len(blob):
        return ""
    end = blob.find(b"\x00", off)
    if end < 0:
        end = len(blob)
    return blob[off:end].decode("utf-8", errors="replace")


def _extract_ascii_strings(sec_bytes: bytes, base_va: int, dest: Dict[int, str]) -> None:
    i = 0
    n = len(sec_bytes)
    while i < n:
        start = i
        while i < n and 0x20 <= sec_bytes[i] < 0x7F:
            i += 1
        if i - start >= 4:
            dest.setdefault(base_va + start, sec_bytes[start:i].decode("ascii", errors="replace"))
        else:
            i = start + 1


def _parse_amdgpu_notes(note_bytes: bytes) -> Dict[str, Any]:
    """Parse ELF64 PT_NOTE / SHT_NOTE section for NT_AMDGPU_METADATA (type 32) MessagePack."""
    from ablation.parsers.rocm_kpack import _decode_msgpack

    off = 0
    n = len(note_bytes)
    while off + 12 <= n:
        namesz, descsz, ntype = struct.unpack_from("<III", note_bytes, off)
        off += 12
        name_end = off + namesz
        if name_end > n:
            break
        name = note_bytes[off:name_end].rstrip(b"\x00")
        desc_off = (name_end + 3) & ~3
        desc_end = desc_off + descsz
        if desc_end > n:
            break
        if name == b"AMDGPU" and ntype == NT_AMDGPU_METADATA and descsz > 0:
            try:
                val, _ = _decode_msgpack(note_bytes[desc_off:desc_end], 0)
                if isinstance(val, dict):
                    return val
            except Exception:
                pass
        off = (desc_end + 3) & ~3
    return {}


def parse_amdgpu_elf(data: bytes, source: str = "<memory>") -> AmdgpuElfImage:
    """Parse an AMD AMDGPU ELF64 code object (HSACO) purely in Python stdlib."""
    if not is_amdgpu_elf(data):
        raise AmdgpuElfError(f"{source}: not an ELF64-LE EM_AMDGPU (224) binary")

    e_type = struct.unpack_from("<H", data, 16)[0]
    e_shoff = struct.unpack_from("<Q", data, 40)[0]
    e_flags = struct.unpack_from("<I", data, 48)[0]
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", data, 58)
    gpu_arch = EF_AMDGPU_MACH_NAMES.get(e_flags & 0xFF, f"amdgpu_mach_0x{e_flags & 0xFF:02x}")

    if e_shoff == 0 or e_shnum == 0 or e_shentsize < 64:
        raise AmdgpuElfError(f"{source}: missing ELF64 section headers")
    if e_shoff + e_shnum * e_shentsize > len(data):
        raise AmdgpuElfError(f"{source}: truncated ELF64 section header table")

    raw_secs: List[Tuple[int, int, int, int, int, int, int]] = []
    for idx in range(e_shnum):
        off = e_shoff + idx * e_shentsize
        sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size, sh_link = struct.unpack_from(
            "<IIQQQQI", data, off
        )
        raw_secs.append((sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size, sh_link))

    shstr = b""
    if 0 <= e_shstrndx < len(raw_secs):
        _, _, _, _, so, ss, _ = raw_secs[e_shstrndx]
        if so + ss <= len(data):
            shstr = data[so : so + ss]

    sections: List[AmdgpuSection] = []
    sec_by_idx: Dict[int, Tuple[AmdgpuSection, int]] = {}
    text_va = 0
    text_size = 0
    base_va = 0
    metadata: Dict[str, Any] = {}
    strings: Dict[int, str] = {}

    for idx, (sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size, sh_link) in enumerate(raw_secs):
        nm = _read_cstr(shstr, sh_name)
        sec = AmdgpuSection(nm, sh_type, sh_flags, sh_addr, sh_offset, sh_size)
        sections.append(sec)
        sec_by_idx[idx] = (sec, sh_link)
        if sh_addr and (base_va == 0 or sh_addr < base_va):
            base_va = sh_addr
        if nm == ".text":
            text_va = sh_addr
            text_size = sh_size
        if sh_type == 7 and sh_size > 0 and sh_offset + sh_size <= len(data):  # SHT_NOTE
            note_meta = _parse_amdgpu_notes(data[sh_offset : sh_offset + sh_size])
            if note_meta:
                metadata.update(note_meta)
        if nm in (".rodata", ".dynstr", ".comment", ".data") and sh_type != 8 and sh_size > 0 and sh_offset + sh_size <= len(data):
            _extract_ascii_strings(data[sh_offset : sh_offset + sh_size], sh_addr or sh_offset, strings)

    exports: Dict[str, int] = {}
    starts_set = set()
    kernels: List[AmdgpuKernel] = []
    seen_k = set()
    _SYM_TYPES = {0: "NOTYPE", 1: "OBJECT", 2: "FUNC", 3: "SECTION", 4: "FILE", 10: "AMDGPU_HSA_KERNEL"}

    for idx, (sec, sh_link) in sec_by_idx.items():
        if sec.sh_type not in (2, 11) or sec.size < 24:  # SHT_SYMTAB, SHT_DYNSYM
            continue
        if sec.offset + sec.size > len(data) or sh_link not in sec_by_idx:
            continue
        str_sec = sec_by_idx[sh_link][0]
        if str_sec.offset + str_sec.size > len(data):
            continue
        strtab = data[str_sec.offset : str_sec.offset + str_sec.size]
        for off in range(sec.offset, sec.offset + sec.size - 23, 24):
            st_name, st_info, _st_other, st_shndx, st_value, st_size = struct.unpack_from("<IBBHQQ", data, off)
            nm = _read_cstr(strtab, st_name)
            if not nm or st_shndx == 0:
                continue
            stype = st_info & 0x0F
            st_name_str = _SYM_TYPES.get(stype, f"TYPE_{stype}")
            is_kd = nm.endswith(".kd")
            if st_value:
                exports.setdefault(nm, int(st_value))
            if stype in (2, 10) or is_kd or (text_va and text_va <= st_value < text_va + text_size):
                if st_value:
                    starts_set.add(int(st_value))
                key = (nm, int(st_value))
                if key not in seen_k:
                    seen_k.add(key)
                    kernels.append(AmdgpuKernel(nm, int(st_value), int(st_size), st_name_str, is_descriptor=is_kd))

    # Also harvest any kernel symbol names declared in NT_AMDGPU_METADATA
    for kmeta in metadata.get("amdhsa.kernels", []) if isinstance(metadata.get("amdhsa.kernels"), list) else []:
        if isinstance(kmeta, dict):
            knm = str(kmeta.get(".name") or kmeta.get(".symbol") or "")
            if knm and knm in exports:
                starts_set.add(exports[knm])

    if not starts_set and text_va and text_size:
        starts_set.add(text_va)

    return AmdgpuElfImage(
        source=source,
        size=len(data),
        sha256=hashlib.sha256(data).hexdigest(),
        e_type=e_type,
        e_flags=e_flags,
        gpu_arch=gpu_arch,
        base_va=base_va,
        text_va=text_va,
        text_size=text_size,
        sections=sections,
        kernels=kernels,
        exports=exports,
        func_starts=sorted(starts_set),
        strings=strings,
        metadata=metadata,
    )
