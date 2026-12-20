"""Pure-stdlib Mach-O and Universal (Fat) Mach-O binary loader and signature inspector.

Supports:
  - Universal / Fat Mach-O containers (FAT_MAGIC 0xCAFEBABE, FAT_CIGAM 0xBEBAFECA,
    FAT_MAGIC_64 0xCAFEBABF, FAT_CIGAM_64 0xBFBAFECA) with Java classfile guard
  - 64-bit and 32-bit Mach-O headers (x86_64, arm64, x86_32, arm32, ppc32, ppc64)
  - LC_SEGMENT_64 / LC_SEGMENT section mapping (__TEXT,__text, __stubs, __cstring, etc.)
  - LC_FUNCTION_STARTS (ULEB128 exact stripped function boundaries)
  - LC_SYMTAB + LC_DYSYMTAB (exports + S_SYMBOL_STUBS indirect stub-to-symbol map)
  - LC_LOAD_DYLIB / LC_LOAD_WEAK_DYLIB / LC_REEXPORT_DYLIB / LC_RPATH / LC_UUID /
    LC_MAIN / LC_BUILD_VERSION
  - LC_CODE_SIGNATURE Apple SuperBlob (0xFADE0CC0): CodeDirectory (identifier, Team ID,
    hardened runtime flag, CDHash SHA-256), embedded XML entitlements (0xFADE7171),
    and CMS blob wrapper metadata (0xFADE0B01)
  - Fast vectorized call-edge and string-xref recovery for arm64 (BL, ADRP+ADD window 1..8)
    and x86_64 (E8 rel32 CALL, RIP-relative LEA)

Pure static analysis only; zero target execution and zero external tool dependencies.
"""

from __future__ import annotations

import argparse
import bisect
import hashlib
import json
import struct
import sys
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Set, Tuple, Union

try:
    import numpy as np
    _NP_OK = True
except ImportError:
    _NP_OK = False

# Magic constants (big-endian interpreted u32 from bytes 0..4)
FAT_MAGIC = 0xCAFEBABE
FAT_CIGAM = 0xBEBAFECA
FAT_MAGIC_64 = 0xCAFEBABF
FAT_CIGAM_64 = 0xBFBAFECA

MH_MAGIC = 0xFEEDFACE
MH_CIGAM = 0xCEFAEDFE
MH_MAGIC_64 = 0xFEEDFACF
MH_CIGAM_64 = 0xCFFAEDFE

# Load commands
LC_SEGMENT = 0x00000001
LC_SYMTAB = 0x00000002
LC_DYSYMTAB = 0x0000000B
LC_LOAD_DYLIB = 0x0000000C
LC_ID_DYLIB = 0x0000000D
LC_LOAD_WEAK_DYLIB = 0x80000018
LC_UUID = 0x0000001B
LC_RPATH = 0x8000001C
LC_CODE_SIGNATURE = 0x0000001D
LC_SEGMENT_64 = 0x00000019
LC_REEXPORT_DYLIB = 0x8000001F
LC_FUNCTION_STARTS = 0x00000026
LC_MAIN = 0x80000028
LC_BUILD_VERSION = 0x00000032

# Code signature magic constants
CSMAGIC_EMBEDDED_SIGNATURE = 0xFADE0CC0
CSMAGIC_CODEDIRECTORY = 0xFADE0C02
CSMAGIC_EMBEDDED_ENTITLEMENTS = 0xFADE7171
CSMAGIC_EMBEDDED_DER_ENTITLEMENTS = 0xFADE7172
CSMAGIC_BLOBWRAPPER = 0xFADE0B01

S_SYMBOL_STUBS = 0x08
INDIRECT_SYMBOL_LOCAL = 0x80000000
INDIRECT_SYMBOL_ABS = 0x40000000

_CPU_TYPE_TO_ARCH: Dict[int, str] = {
    0x01000007: "x86_64",
    0x0100000C: "arm64",
    0x0200000C: "arm64",
    0x00000007: "x86_32",
    0x0000000C: "arm32",
    0x00000012: "ppc32",
    0x01000012: "ppc64",
}

_FILETYPE_NAMES: Dict[int, str] = {
    1: "MH_OBJECT",
    2: "MH_EXECUTE",
    3: "MH_FVMLIB",
    4: "MH_CORE",
    5: "MH_PRELOAD",
    6: "MH_DYLIB",
    7: "MH_DYLINKER",
    8: "MH_BUNDLE",
    9: "MH_DYLIB_STUB",
    10: "MH_DSYM",
    11: "MH_KEXT_BUNDLE",
    12: "MH_FILESET",
}

_PLATFORM_NAMES: Dict[int, str] = {
    1: "macOS",
    2: "iOS",
    3: "tvOS",
    4: "watchOS",
    5: "bridgeOS",
    6: "macCatalyst",
    7: "iOSSimulator",
    8: "tvOSSimulator",
    9: "watchOSSimulator",
    10: "driverKit",
    11: "visionOS",
}

_HASH_TYPE_NAMES: Dict[int, str] = {
    1: "sha1",
    2: "sha256",
    3: "sha256_truncated",
    4: "sha384",
}

_PREFERRED_SLICE_ORDER: Tuple[str, ...] = ("arm64", "x86_64", "arm32", "x86_32", "ppc64", "ppc32")


class MachoError(ValueError):
    """Raised when a Mach-O or Fat Mach-O binary fails static validation."""


@dataclass
class MachoSliceInfo:
    index: int
    cputype: int
    cpusubtype: int
    arch: str
    offset: int
    size: int
    align: int

    def to_dict(self) -> Dict[str, object]:
        return {
            "index": self.index,
            "cputype": f"0x{self.cputype:x}",
            "cpusubtype": f"0x{self.cpusubtype:x}",
            "arch": self.arch,
            "offset": self.offset,
            "size": self.size,
            "align": self.align,
        }


@dataclass
class MachoSection:
    segname: str
    sectname: str
    addr: int
    size: int
    offset: int
    flags: int
    reserved1: int = 0
    reserved2: int = 0

    @property
    def full_name(self) -> str:
        return f"{self.segname},{self.sectname}"

    def to_dict(self) -> Dict[str, object]:
        return {
            "segment": self.segname,
            "section": self.sectname,
            "addr": f"0x{self.addr:x}",
            "size": self.size,
            "offset": self.offset,
            "flags": f"0x{self.flags:x}",
        }


@dataclass
class MachoCodeSignature:
    present: bool = False
    offset: int = 0
    size: int = 0
    blob_count: int = 0
    identifier: str = ""
    team_id: str = ""
    cd_version: int = 0
    flags: int = 0
    hardened_runtime: bool = False
    adhoc: bool = False
    hash_type: str = ""
    cdhash_sha256: str = ""
    cdhash_short: str = ""
    entitlement_keys: List[str] = field(default_factory=list)
    entitlements_xml: str = ""
    cms_present: bool = False
    cms_size: int = 0

    def to_dict(self) -> Dict[str, object]:
        return {
            "present": self.present,
            "offset": self.offset,
            "size": self.size,
            "blob_count": self.blob_count,
            "identifier": self.identifier,
            "team_id": self.team_id,
            "cd_version": f"0x{self.cd_version:x}" if self.cd_version else "",
            "flags": f"0x{self.flags:x}",
            "hardened_runtime": self.hardened_runtime,
            "adhoc": self.adhoc,
            "hash_type": self.hash_type,
            "cdhash_sha256": self.cdhash_sha256,
            "cdhash_short": self.cdhash_short,
            "entitlement_keys": list(self.entitlement_keys),
            "cms_present": self.cms_present,
            "cms_size": self.cms_size,
        }


@dataclass
class MachoImage:
    source: str
    sha256: str
    is_fat: bool
    fat_slices: List[MachoSliceInfo]
    selected_slice_index: int
    slice_offset: int
    slice_size: int
    arch: str
    is_64: bool
    endian: str
    cputype: int
    cpusubtype: int
    filetype: int
    filetype_name: str
    flags: int
    uuid: str
    text_vmaddr: int
    entry_va: int
    build_platform: str
    min_os: str
    sdk_version: str
    sections: List[MachoSection]
    dylibs: List[str]
    rpaths: List[str]
    func_starts: List[int]
    exports: Dict[str, int]
    plt: Dict[int, str]
    strings: Dict[int, str]
    code_signature: MachoCodeSignature
    slice_bytes: bytes = field(repr=False, default=b"")

    def va_to_offset(self, va: int) -> Optional[int]:
        for sec in self.sections:
            if sec.size > 0 and sec.addr <= va < sec.addr + sec.size:
                return sec.offset + (va - sec.addr)
        return None

    def get_section(self, segname: str, sectname: str) -> Optional[MachoSection]:
        for sec in self.sections:
            if sec.segname == segname and sec.sectname == sectname:
                return sec
        return None

    def section_bytes(self, sec: MachoSection) -> bytes:
        if sec.offset <= 0 or sec.size <= 0:
            return b""
        end = min(len(self.slice_bytes), sec.offset + sec.size)
        if sec.offset >= end:
            return b""
        return self.slice_bytes[sec.offset:end]

    def to_dict(self) -> Dict[str, object]:
        return {
            "source": self.source,
            "sha256": self.sha256,
            "format": "macho_fat" if self.is_fat else "macho",
            "is_fat": self.is_fat,
            "fat_slices": [s.to_dict() for s in self.fat_slices],
            "selected_slice_index": self.selected_slice_index,
            "arch": self.arch,
            "is_64": self.is_64,
            "cputype": f"0x{self.cputype:x}",
            "cpusubtype": f"0x{self.cpusubtype:x}",
            "filetype": self.filetype_name,
            "flags": f"0x{self.flags:x}",
            "uuid": self.uuid,
            "text_vmaddr": f"0x{self.text_vmaddr:x}",
            "entry_va": f"0x{self.entry_va:x}" if self.entry_va else "",
            "build_platform": self.build_platform,
            "min_os": self.min_os,
            "sdk_version": self.sdk_version,
            "section_count": len(self.sections),
            "sections": [s.to_dict() for s in self.sections],
            "dylib_count": len(self.dylibs),
            "dylibs": list(self.dylibs),
            "rpaths": list(self.rpaths),
            "func_starts_count": len(self.func_starts),
            "export_count": len(self.exports),
            "stub_count": len(self.plt),
            "string_count": len(self.strings),
            "code_signature": self.code_signature.to_dict(),
        }


def _is_thin_macho_magic(magic_be: int) -> bool:
    return magic_be in (MH_MAGIC, MH_CIGAM, MH_MAGIC_64, MH_CIGAM_64)


def parse_fat_slices(data: bytes) -> List[MachoSliceInfo]:
    """Return Fat Mach-O slice descriptors or empty list if not a valid Fat Mach-O."""
    if len(data) < 28:
        return []
    magic_be = struct.unpack_from(">I", data, 0)[0]
    if magic_be in (FAT_MAGIC, FAT_MAGIC_64):
        endian = ">"
        is_64 = (magic_be == FAT_MAGIC_64)
    elif magic_be in (FAT_CIGAM, FAT_CIGAM_64):
        endian = "<"
        is_64 = (magic_be == FAT_CIGAM_64)
    else:
        return []

    nfat = struct.unpack_from(endian + "I", data, 4)[0]
    if nfat < 1 or nfat > 32:
        return []
    entry_sz = 32 if is_64 else 20
    if 8 + nfat * entry_sz > len(data):
        return []

    slices: List[MachoSliceInfo] = []
    for idx in range(nfat):
        pos = 8 + idx * entry_sz
        if is_64:
            cputype, cpusub, off, sz, align, _res = struct.unpack_from(endian + "IIQQII", data, pos)
        else:
            cputype, cpusub, off, sz, align = struct.unpack_from(endian + "IIIII", data, pos)
        if off < 8 or sz < 28 or off + sz > len(data):
            return []
        inner_magic = struct.unpack_from(">I", data, off)[0]
        if not _is_thin_macho_magic(inner_magic):
            return []
        arch = _CPU_TYPE_TO_ARCH.get(cputype, f"cpu_0x{cputype:x}")
        slices.append(
            MachoSliceInfo(
                index=idx,
                cputype=cputype,
                cpusubtype=cpusub,
                arch=arch,
                offset=off,
                size=sz,
                align=align,
            )
        )
    return slices


def is_macho_or_fat(data: bytes) -> bool:
    """Return True if *data* is a thin Mach-O or validated Universal/Fat Mach-O binary."""
    if len(data) < 28:
        return False
    magic_be = struct.unpack_from(">I", data, 0)[0]
    if _is_thin_macho_magic(magic_be):
        return True
    if magic_be in (FAT_MAGIC, FAT_CIGAM, FAT_MAGIC_64, FAT_CIGAM_64):
        return len(parse_fat_slices(data)) > 0
    return False


def _clean_cstr(raw: bytes) -> str:
    nul = raw.find(b"\x00")
    if nul != -1:
        raw = raw[:nul]
    return raw.decode("utf-8", errors="replace")


def _normalize_macho_symbol(sym: str) -> str:
    """Strip the single Mach-O ABI underscore prefix so C/Itanium symbols align with ELF."""
    if len(sym) >= 2 and sym[0] == "_":
        return sym[1:]
    return sym


def _format_packed_ver(v: int) -> str:
    return f"{(v >> 16) & 0xFFFF}.{(v >> 8) & 0xFF}.{v & 0xFF}"


def _decode_uleb128_stream(buf: bytes, base_addr: int) -> List[int]:
    starts: List[int] = []
    pos = 0
    n = len(buf)
    addr = base_addr
    while pos < n:
        val = 0
        shift = 0
        while pos < n:
            b = buf[pos]
            pos += 1
            val |= (b & 0x7F) << shift
            if not (b & 0x80):
                break
            shift += 7
            if shift > 63:
                return starts
        if val == 0:
            break
        addr += val
        starts.append(addr)
    return starts


def _parse_code_signature(slice_bytes: bytes, dataoff: int, datasize: int) -> MachoCodeSignature:
    sig = MachoCodeSignature(present=True, offset=dataoff, size=datasize)
    if dataoff <= 0 or datasize < 12 or dataoff + datasize > len(slice_bytes):
        return sig
    blob = slice_bytes[dataoff : dataoff + datasize]
    magic, _total_len, count = struct.unpack_from(">III", blob, 0)
    if magic != CSMAGIC_EMBEDDED_SIGNATURE or count > 128:
        return sig
    sig.blob_count = count

    best_cd: Optional[bytes] = None
    best_cd_hash_rank = -1
    for i in range(count):
        idx_off = 12 + i * 8
        if idx_off + 8 > len(blob):
            break
        _slot_type, sub_off = struct.unpack_from(">II", blob, idx_off)
        if sub_off + 8 > len(blob):
            continue
        sub_magic, sub_len = struct.unpack_from(">II", blob, sub_off)
        if sub_len < 8 or sub_off + sub_len > len(blob):
            continue
        sub_data = blob[sub_off : sub_off + sub_len]
        if sub_magic == CSMAGIC_CODEDIRECTORY and sub_len >= 44:
            hash_type = sub_data[37]
            rank = 2 if hash_type == 2 else (3 if hash_type == 4 else 1)
            if rank > best_cd_hash_rank:
                best_cd_hash_rank = rank
                best_cd = sub_data
        elif sub_magic == CSMAGIC_EMBEDDED_ENTITLEMENTS and sub_len > 8:
            xml_text = sub_data[8:].decode("utf-8", errors="replace").strip("\x00 \r\n\t")
            sig.entitlements_xml = xml_text
            try:
                if "<!ENTITY" not in xml_text:
                    # Strip DOCTYPE if present to keep ElementTree safe and stdlib-only
                    cleaned = xml_text
                    if "<!DOCTYPE" in cleaned:
                        dt_start = cleaned.find("<!DOCTYPE")
                        dt_end = cleaned.find(">", dt_start)
                        if dt_end != -1:
                            cleaned = cleaned[:dt_start] + cleaned[dt_end + 1 :]
                    root = ET.fromstring(cleaned)
                    keys = [el.text.strip() for el in root.findall(".//dict/key") if el.text]
                    sig.entitlement_keys = keys
            except Exception:
                pass
        elif sub_magic == CSMAGIC_BLOBWRAPPER:
            sig.cms_present = True
            sig.cms_size = sub_len - 8

    if best_cd is not None and len(best_cd) >= 44:
        _, _, cd_ver, cd_flags, _hash_off, ident_off, _nspec, _ncode, _limit = struct.unpack_from(
            ">IIIIIIIII", best_cd, 0
        )
        _hash_sz, hash_type, _plat, _page_sz = struct.unpack_from(">BBBB", best_cd, 36)
        sig.cd_version = cd_ver
        sig.flags = cd_flags
        sig.hardened_runtime = bool(cd_flags & 0x00010000)
        sig.adhoc = bool(cd_flags & 0x00000002)
        sig.hash_type = _HASH_TYPE_NAMES.get(hash_type, f"type_{hash_type}")
        if 0 < ident_off < len(best_cd):
            sig.identifier = _clean_cstr(best_cd[ident_off:])
        if cd_ver >= 0x20200 and len(best_cd) >= 52:
            team_off = struct.unpack_from(">I", best_cd, 48)[0]
            if 0 < team_off < len(best_cd):
                sig.team_id = _clean_cstr(best_cd[team_off:])
        digest = hashlib.sha256(best_cd).hexdigest()
        sig.cdhash_sha256 = digest
        sig.cdhash_short = digest[:40]

    return sig


def _extract_macho_strings(
    slice_bytes: bytes,
    sections: Sequence[MachoSection],
    min_len: int = 4,
    max_len: int = 512,
) -> Dict[int, str]:
    out: Dict[int, str] = {}
    target_sects = {
        ("__TEXT", "__cstring"),
        ("__TEXT", "__const"),
        ("__DATA_CONST", "__const"),
        ("__DATA", "__const"),
        ("__TEXT", "__oslogstring"),
    }
    for sec in sections:
        if (sec.segname, sec.sectname) not in target_sects:
            continue
        if sec.offset <= 0 or sec.size <= 0 or sec.offset >= len(slice_bytes):
            continue
        blob = slice_bytes[sec.offset : min(len(slice_bytes), sec.offset + sec.size)]
        pos = 0
        n = len(blob)
        while pos < n:
            # Skip non-printable bytes
            while pos < n and not (0x20 <= blob[pos] <= 0x7E):
                pos += 1
            start = pos
            while pos < n and (0x20 <= blob[pos] <= 0x7E or blob[pos] in (9, 10, 13)):
                pos += 1
            if pos < n and blob[pos] == 0:
                slen = pos - start
                if min_len <= slen <= max_len:
                    s = blob[start:pos].decode("ascii", errors="ignore").strip()
                    if len(s) >= min_len:
                        out[sec.addr + start] = s
            pos += 1
    return out


def parse_macho(
    data: bytes,
    *,
    slice_arch: Optional[str] = None,
    source: str = "<memory>",
) -> MachoImage:
    """Parse a thin or Universal/Fat Mach-O binary from *data*."""
    if not is_macho_or_fat(data):
        raise MachoError(f"{source}: not a Mach-O or Fat Mach-O binary")

    sha = hashlib.sha256(data).hexdigest()
    fat_slices = parse_fat_slices(data)
    is_fat = len(fat_slices) > 0

    if is_fat:
        chosen: Optional[MachoSliceInfo] = None
        if slice_arch:
            want = slice_arch.lower().strip()
            for sl in fat_slices:
                if sl.arch.lower() == want:
                    chosen = sl
                    break
            if chosen is None:
                avail = ", ".join(s.arch for s in fat_slices)
                raise MachoError(f"{source}: requested slice '{slice_arch}' not found (available: {avail})")
        else:
            for pref in _PREFERRED_SLICE_ORDER:
                for sl in fat_slices:
                    if sl.arch == pref:
                        chosen = sl
                        break
                if chosen is not None:
                    break
            if chosen is None:
                chosen = fat_slices[0]
        sel_idx = chosen.index
        sl_off = chosen.offset
        sl_sz = chosen.size
        slice_bytes = data[sl_off : sl_off + sl_sz]
    else:
        sel_idx = 0
        sl_off = 0
        sl_sz = len(data)
        slice_bytes = data

    magic_be = struct.unpack_from(">I", slice_bytes, 0)[0]
    if magic_be == MH_CIGAM_64:
        endian, is_64 = "<", True
    elif magic_be == MH_MAGIC_64:
        endian, is_64 = ">", True
    elif magic_be == MH_CIGAM:
        endian, is_64 = "<", False
    elif magic_be == MH_MAGIC:
        endian, is_64 = ">", False
    else:
        raise MachoError(f"{source}: unsupported Mach-O slice magic 0x{magic_be:08x}")

    hdr_sz = 32 if is_64 else 28
    if len(slice_bytes) < hdr_sz:
        raise MachoError(f"{source}: truncated Mach-O header")
    if is_64:
        _, cputype, cpusub, filetype, ncmds, sizeofcmds, flags, _res = struct.unpack_from(
            endian + "IIIIIIII", slice_bytes, 0
        )
    else:
        _, cputype, cpusub, filetype, ncmds, sizeofcmds, flags = struct.unpack_from(
            endian + "IIIIIII", slice_bytes, 0
        )

    arch = _CPU_TYPE_TO_ARCH.get(cputype, f"cpu_0x{cputype:x}")
    filetype_name = _FILETYPE_NAMES.get(filetype, f"TYPE_{filetype}")

    sections: List[MachoSection] = []
    dylibs: List[str] = []
    rpaths: List[str] = []
    uuid_str = ""
    text_vmaddr = 0
    entry_off = 0
    build_platform = ""
    min_os = ""
    sdk_version = ""
    symtab_info: Optional[Tuple[int, int, int, int]] = None
    indirect_info: Optional[Tuple[int, int]] = None
    func_starts_info: Optional[Tuple[int, int]] = None
    code_sig = MachoCodeSignature()

    pos = hdr_sz
    cmds_end = min(len(slice_bytes), hdr_sz + sizeofcmds)
    for _ in range(ncmds):
        if pos + 8 > cmds_end:
            break
        cmd, cmdsize = struct.unpack_from(endian + "II", slice_bytes, pos)
        if cmdsize < 8 or pos + cmdsize > len(slice_bytes):
            break

        if cmd == LC_SEGMENT_64 and cmdsize >= 72:
            segname_b, vmaddr, _vmsz, _foff, _fsz, _mp, _ip, nsects, _sflags = struct.unpack_from(
                endian + "16sQQQQIIII", slice_bytes, pos + 8
            )
            segname = _clean_cstr(segname_b)
            if segname == "__TEXT" and text_vmaddr == 0:
                text_vmaddr = vmaddr
            spos = pos + 72
            for _s in range(nsects):
                if spos + 80 > pos + cmdsize:
                    break
                sn_b, sgn_b, s_addr, s_sz, s_off, _al, _roff, _nrel, s_fl, r1, r2, _r3 = struct.unpack_from(
                    endian + "16s16sQQIIIIIIII", slice_bytes, spos
                )
                sections.append(
                    MachoSection(
                        segname=_clean_cstr(sgn_b) or segname,
                        sectname=_clean_cstr(sn_b),
                        addr=s_addr,
                        size=s_sz,
                        offset=s_off,
                        flags=s_fl,
                        reserved1=r1,
                        reserved2=r2,
                    )
                )
                spos += 80
        elif cmd == LC_SEGMENT and cmdsize >= 56:
            segname_b, vmaddr, _vmsz, _foff, _fsz, _mp, _ip, nsects, _sflags = struct.unpack_from(
                endian + "16sIIIIIIII", slice_bytes, pos + 8
            )
            segname = _clean_cstr(segname_b)
            if segname == "__TEXT" and text_vmaddr == 0:
                text_vmaddr = vmaddr
            spos = pos + 56
            for _s in range(nsects):
                if spos + 68 > pos + cmdsize:
                    break
                sn_b, sgn_b, s_addr, s_sz, s_off, _al, _roff, _nrel, s_fl, r1, r2 = struct.unpack_from(
                    endian + "16s16sIIIIIIIII", slice_bytes, spos
                )
                sections.append(
                    MachoSection(
                        segname=_clean_cstr(sgn_b) or segname,
                        sectname=_clean_cstr(sn_b),
                        addr=s_addr,
                        size=s_sz,
                        offset=s_off,
                        flags=s_fl,
                        reserved1=r1,
                        reserved2=r2,
                    )
                )
                spos += 68
        elif cmd == LC_SYMTAB and cmdsize >= 24:
            symtab_info = struct.unpack_from(endian + "IIII", slice_bytes, pos + 8)
        elif cmd == LC_DYSYMTAB and cmdsize >= 64:
            ind_off, ind_n = struct.unpack_from(endian + "II", slice_bytes, pos + 56)
            indirect_info = (ind_off, ind_n)
        elif cmd in (LC_LOAD_DYLIB, LC_LOAD_WEAK_DYLIB, LC_REEXPORT_DYLIB) and cmdsize >= 24:
            str_off = struct.unpack_from(endian + "I", slice_bytes, pos + 8)[0]
            if 8 <= str_off < cmdsize:
                dl = _clean_cstr(slice_bytes[pos + str_off : pos + cmdsize])
                if dl and dl not in dylibs:
                    dylibs.append(dl)
        elif cmd == LC_RPATH and cmdsize >= 12:
            str_off = struct.unpack_from(endian + "I", slice_bytes, pos + 8)[0]
            if 8 <= str_off < cmdsize:
                rp = _clean_cstr(slice_bytes[pos + str_off : pos + cmdsize])
                if rp:
                    rpaths.append(rp)
        elif cmd == LC_UUID and cmdsize >= 24:
            u = slice_bytes[pos + 8 : pos + 24]
            uuid_str = f"{u[0:4].hex()}-{u[4:6].hex()}-{u[6:8].hex()}-{u[8:10].hex()}-{u[10:16].hex()}".upper()
        elif cmd == LC_FUNCTION_STARTS and cmdsize >= 16:
            func_starts_info = struct.unpack_from(endian + "II", slice_bytes, pos + 8)
        elif cmd == LC_MAIN and cmdsize >= 16:
            entry_off = struct.unpack_from(endian + "Q", slice_bytes, pos + 8)[0]
        elif cmd == LC_BUILD_VERSION and cmdsize >= 24:
            plat_id, minos_v, sdk_v = struct.unpack_from(endian + "III", slice_bytes, pos + 8)
            build_platform = _PLATFORM_NAMES.get(plat_id, f"platform_{plat_id}")
            min_os = _format_packed_ver(minos_v)
            sdk_version = _format_packed_ver(sdk_v)
        elif cmd == LC_CODE_SIGNATURE and cmdsize >= 16:
            cs_off, cs_sz = struct.unpack_from(endian + "II", slice_bytes, pos + 8)
            code_sig = _parse_code_signature(slice_bytes, cs_off, cs_sz)

        pos += cmdsize

    entry_va = (text_vmaddr + entry_off) if entry_off else 0

    # Parse symbols & exports + indirect stub map
    exports: Dict[str, int] = {}
    plt: Dict[int, str] = {}
    sym_names_by_idx: List[str] = []
    text_sec = None
    for s in sections:
        if s.segname == "__TEXT" and s.sectname == "__text":
            text_sec = s
            break
    text_lo = text_sec.addr if text_sec else 0
    text_hi = (text_sec.addr + text_sec.size) if text_sec else 0

    if symtab_info is not None:
        symoff, nsyms, stroff, strsize = symtab_info
        nlist_sz = 16 if is_64 else 12
        nlist_fmt = endian + ("IBBHQ" if is_64 else "IBBHI")
        if (
            symoff > 0
            and stroff > 0
            and symoff + nsyms * nlist_sz <= len(slice_bytes)
            and stroff < len(slice_bytes)
        ):
            strtab = slice_bytes[stroff : min(len(slice_bytes), stroff + strsize)]
            sym_names_by_idx = [""] * nsyms
            for idx in range(nsyms):
                n_strx, n_type, n_sect, _n_desc, n_value = struct.unpack_from(
                    nlist_fmt, slice_bytes, symoff + idx * nlist_sz
                )
                if 0 < n_strx < len(strtab):
                    nm = _clean_cstr(strtab[n_strx:])
                else:
                    nm = ""
                sym_names_by_idx[idx] = nm
                # Non-STAB defined section symbol inside __TEXT,__text
                if (
                    nm
                    and (n_type & 0xE0) == 0
                    and (n_type & 0x0E) == 0x0E
                    and n_sect > 0
                    and text_lo <= n_value < text_hi
                ):
                    norm = _normalize_macho_symbol(nm)
                    if norm and norm not in exports:
                        exports[norm] = n_value

    # Map S_SYMBOL_STUBS sections (__TEXT,__stubs, __TEXT,__auth_stubs) via indirect symtab
    if indirect_info is not None and sym_names_by_idx:
        ind_off, ind_n = indirect_info
        if ind_off > 0 and ind_off + ind_n * 4 <= len(slice_bytes):
            ind_syms = struct.unpack_from(endian + f"{ind_n}I", slice_bytes, ind_off)
            for sec in sections:
                if (sec.flags & 0xFF) != S_SYMBOL_STUBS or sec.size == 0:
                    continue
                stride = sec.reserved2
                if stride <= 0:
                    stride = 12 if arch == "arm64" else (6 if arch == "x86_64" else 4)
                count = sec.size // stride
                idx0 = sec.reserved1
                for i in range(count):
                    if idx0 + i >= len(ind_syms):
                        break
                    sidx = ind_syms[idx0 + i]
                    if sidx & (INDIRECT_SYMBOL_LOCAL | INDIRECT_SYMBOL_ABS):
                        continue
                    if sidx < len(sym_names_by_idx) and sym_names_by_idx[sidx]:
                        plt[sec.addr + i * stride] = _normalize_macho_symbol(sym_names_by_idx[sidx])

    # Function starts: LC_FUNCTION_STARTS + exports + entry_va
    starts_set: Set[int] = set()
    if func_starts_info is not None:
        fs_off, fs_sz = func_starts_info
        if fs_off > 0 and fs_sz > 0 and fs_off + fs_sz <= len(slice_bytes):
            for va in _decode_uleb128_stream(slice_bytes[fs_off : fs_off + fs_sz], text_vmaddr):
                if text_lo == 0 or (text_lo <= va < text_hi):
                    starts_set.add(va)
    for eva in exports.values():
        starts_set.add(eva)
    if entry_va and (text_lo == 0 or text_lo <= entry_va < text_hi):
        starts_set.add(entry_va)
    func_starts = sorted(starts_set)

    strings = _extract_macho_strings(slice_bytes, sections)

    return MachoImage(
        source=source,
        sha256=sha,
        is_fat=is_fat,
        fat_slices=fat_slices,
        selected_slice_index=sel_idx,
        slice_offset=sl_off,
        slice_size=sl_sz,
        arch=arch,
        is_64=is_64,
        endian=endian,
        cputype=cputype,
        cpusubtype=cpusub,
        filetype=filetype,
        filetype_name=filetype_name,
        flags=flags,
        uuid=uuid_str,
        text_vmaddr=text_vmaddr,
        entry_va=entry_va,
        build_platform=build_platform,
        min_os=min_os,
        sdk_version=sdk_version,
        sections=sections,
        dylibs=dylibs,
        rpaths=rpaths,
        func_starts=func_starts,
        exports=exports,
        plt=plt,
        strings=strings,
        code_signature=code_sig,
        slice_bytes=slice_bytes,
    )


def read_macho(path: Union[str, Path], *, slice_arch: Optional[str] = None) -> MachoImage:
    p = Path(path)
    if not p.is_file():
        raise MachoError(f"Not a regular file: {p}")
    return parse_macho(p.read_bytes(), slice_arch=slice_arch, source=str(p))


def scan_arm64_adrp_add_string_xrefs(
    sec_data: bytes,
    sec_va: int,
    strings: Dict[int, str],
    func_starts: Sequence[int],
    *,
    max_gap: int = 8,
) -> Tuple[Dict[int, List[int]], Dict[int, List[int]]]:
    """Vectorized AArch64 ADRP+ADD string xref scan across non-adjacent pairs (gap 1..max_gap).

    Shared across ELF AArch64, Windows ARM64 PE, and macOS ARM64 Mach-O.
    Handles compiler scheduling where 1..max_gap instructions sit between
    ``ADRP Xd, page`` and ``ADD Xm, Xd, #imm12`` (stopping if Xd is clobbered).
    """
    str_xref: Dict[int, List[int]] = {}
    func_str: Dict[int, List[int]] = {}
    n = len(sec_data)
    if n < 8 or not strings or not func_starts:
        return str_xref, func_str

    word_count = n // 4
    if _NP_OK:
        words = np.frombuffer(sec_data[: word_count * 4], dtype="<u4")
        adrp_idx = np.nonzero((words & np.uint32(0x9F000000)) == np.uint32(0x90000000))[0]
        if len(adrp_idx) == 0:
            return str_xref, func_str

        adrp_words = words[adrp_idx]
        rd_adrp = adrp_words & np.uint32(0x1F)
        immlo = (adrp_words >> np.uint32(29)) & np.uint32(0x3)
        immhi = (adrp_words >> np.uint32(5)) & np.uint32(0x7FFFF)
        imm21 = (immhi << np.uint32(2)) | immlo
        imm21_i64 = np.where(
            (imm21 & np.uint32(0x100000)) != 0,
            imm21.astype(np.int64) - np.int64(0x200000),
            imm21.astype(np.int64),
        )
        insn_vas = np.int64(sec_va) + (adrp_idx.astype(np.int64) << np.int64(2))
        page_bases = ((insn_vas >> np.int64(12)) + imm21_i64) << np.int64(12)

        str_va_arr = np.array(sorted(strings.keys()), dtype=np.int64)
        str_len = len(str_va_arr)
        active = np.ones(len(adrp_idx), dtype=bool)
        hit_code_vas: List[int] = []
        hit_str_vas: List[int] = []

        for delta in range(1, max(1, int(max_gap)) + 1):
            in_bounds = active & ((adrp_idx + delta) < word_count)
            if not np.any(in_bounds):
                break
            sub_pos = np.nonzero(in_bounds)[0]
            nxt_words = words[adrp_idx[sub_pos] + delta]
            rds = rd_adrp[sub_pos]

            # ADD (immediate, 64-bit, shift=0 or shift=12): bits 31:23 == 0x122 -> (w & 0xFF800000) == 0x91000000
            is_add = (nxt_words & np.uint32(0xFF800000)) == np.uint32(0x91000000)
            add_rn = (nxt_words >> np.uint32(5)) & np.uint32(0x1F)
            matched = is_add & (add_rn == rds)

            if np.any(matched):
                m_sub = sub_pos[matched]
                m_words = nxt_words[matched]
                imm12 = ((m_words >> np.uint32(10)) & np.uint32(0xFFF)).astype(np.int64)
                shift12 = ((m_words >> np.uint32(22)) & np.uint32(1)) != 0
                imm_off = np.where(shift12, imm12 << np.int64(12), imm12)
                targets = page_bases[m_sub] + imm_off
                idx_s = np.searchsorted(str_va_arr, targets)
                clipped = np.minimum(idx_s, str_len - 1)
                is_str = str_va_arr[clipped] == targets
                if np.any(is_str):
                    hit_code_vas.extend(insn_vas[m_sub[is_str]].tolist())
                    hit_str_vas.extend(targets[is_str].tolist())
                # Stop tracking any ADRP whose Rd was consumed by ADD Rd, Rd, #imm12
                m_rd = m_words & np.uint32(0x1F)
                consumed_self = m_rd == rd_adrp[m_sub]
                if np.any(consumed_self):
                    active[m_sub[consumed_self]] = False

            # Stop tracking if another ADRP overwrites the same Rd
            is_new_adrp = (nxt_words & np.uint32(0x9F000000)) == np.uint32(0x90000000)
            clobbered = is_new_adrp & ((nxt_words & np.uint32(0x1F)) == rds)
            if np.any(clobbered):
                active[sub_pos[clobbered]] = False

        fs = list(func_starts)
        for cva, sva in zip(hit_code_vas, hit_str_vas):
            fi = bisect.bisect_right(fs, cva) - 1
            if fi < 0:
                continue
            fva = fs[fi]
            str_xref.setdefault(sva, []).append(cva)
            func_str.setdefault(fva, []).append(sva)
    else:
        fs = list(func_starts)
        str_set = set(strings.keys())
        for wi in range(word_count - 1):
            w0 = struct.unpack_from("<I", sec_data, wi * 4)[0]
            if (w0 & 0x9F000000) != 0x90000000:
                continue
            rd = w0 & 0x1F
            imm21 = (((w0 >> 5) & 0x7FFFF) << 2) | ((w0 >> 29) & 0x3)
            if imm21 & 0x100000:
                imm21 -= 0x200000
            pc = sec_va + wi * 4
            page = (pc & ~0xFFF) + (imm21 << 12)
            for d in range(1, max_gap + 1):
                if wi + d >= word_count:
                    break
                w1 = struct.unpack_from("<I", sec_data, (wi + d) * 4)[0]
                if (w1 & 0xFF800000) == 0x91000000 and ((w1 >> 5) & 0x1F) == rd:
                    imm12 = (w1 >> 10) & 0xFFF
                    if (w1 >> 22) & 1:
                        imm12 <<= 12
                    target = page + imm12
                    if target in str_set:
                        fi = bisect.bisect_right(fs, pc) - 1
                        if fi >= 0:
                            fva = fs[fi]
                            str_xref.setdefault(target, []).append(pc)
                            func_str.setdefault(fva, []).append(target)
                    if (w1 & 0x1F) == rd:
                        break
                elif (w1 & 0x9F000000) == 0x90000000 and (w1 & 0x1F) == rd:
                    break

    return str_xref, {k: list(dict.fromkeys(v)) for k, v in func_str.items()}


def extract_macho_call_edges(img: MachoImage) -> List[Tuple[int, int, str]]:
    """Recover direct call edges (arm64 BL, x86_64 E8 rel32 CALL) from __TEXT,__text."""
    text_sec = img.get_section("__TEXT", "__text")
    if text_sec is None or not img.func_starts:
        return []
    sec_data = img.section_bytes(text_sec)
    if len(sec_data) < 5:
        return []
    sec_va = text_sec.addr
    va_to_export: Dict[int, str] = {va: nm for nm, va in img.exports.items()}
    known_targets: Set[int] = set(img.func_starts) | set(img.plt.keys())
    fs = img.func_starts
    edges: List[Tuple[int, int, str]] = []

    if img.arch == "arm64":
        wc = len(sec_data) // 4
        if _NP_OK and wc > 0:
            words = np.frombuffer(sec_data[: wc * 4], dtype="<u4")
            bl_idx = np.nonzero((words >> np.uint32(26)) == np.uint32(0x25))[0]
            if len(bl_idx) > 0:
                bl_words = words[bl_idx]
                imm26 = (bl_words & np.uint32(0x03FFFFFF)).astype(np.int64)
                imm26 = np.where(imm26 >= 0x02000000, imm26 - 0x04000000, imm26)
                call_vas = np.int64(sec_va) + (bl_idx.astype(np.int64) << np.int64(2))
                targets = call_vas + (imm26 << np.int64(2))
                for cva, tva in zip(call_vas.tolist(), targets.tolist()):
                    if tva in known_targets:
                        fi = bisect.bisect_right(fs, cva) - 1
                        if fi >= 0:
                            owner = fs[fi]
                            label = img.plt.get(tva, "") or va_to_export.get(tva, "")
                            edges.append((owner, tva, label))
        else:
            for wi in range(wc):
                w = struct.unpack_from("<I", sec_data, wi * 4)[0]
                if (w >> 26) != 0x25:
                    continue
                imm26 = w & 0x03FFFFFF
                if imm26 & 0x02000000:
                    imm26 -= 0x04000000
                cva = sec_va + wi * 4
                tva = cva + (imm26 << 2)
                if tva in known_targets:
                    fi = bisect.bisect_right(fs, cva) - 1
                    if fi >= 0:
                        edges.append((fs[fi], tva, img.plt.get(tva, "") or va_to_export.get(tva, "")))
    elif img.arch == "x86_64":
        n = len(sec_data)
        if _NP_OK:
            buf = np.frombuffer(sec_data, dtype=np.uint8)
            e8_pos = np.nonzero(buf[:-4] == np.uint8(0xE8))[0]
            if len(e8_pos) > 0:
                disp = (
                    buf[e8_pos + 1].astype(np.int64)
                    | (buf[e8_pos + 2].astype(np.int64) << 8)
                    | (buf[e8_pos + 3].astype(np.int64) << 16)
                    | (buf[e8_pos + 4].astype(np.int64) << 24)
                )
                disp = np.where(disp >= 0x80000000, disp - 0x100000000, disp)
                call_vas = np.int64(sec_va) + e8_pos.astype(np.int64)
                targets = call_vas + np.int64(5) + disp
                for cva, tva in zip(call_vas.tolist(), targets.tolist()):
                    if tva in known_targets:
                        fi = bisect.bisect_right(fs, cva) - 1
                        if fi >= 0:
                            owner = fs[fi]
                            label = img.plt.get(tva, "") or va_to_export.get(tva, "")
                            edges.append((owner, tva, label))
        else:
            pos = 0
            while True:
                pos = sec_data.find(b"\xe8", pos)
                if pos == -1 or pos + 5 > n:
                    break
                disp = struct.unpack_from("<i", sec_data, pos + 1)[0]
                cva = sec_va + pos
                tva = cva + 5 + disp
                if tva in known_targets:
                    fi = bisect.bisect_right(fs, cva) - 1
                    if fi >= 0:
                        edges.append((fs[fi], tva, img.plt.get(tva, "") or va_to_export.get(tva, "")))
                pos += 1
    return edges


def extract_macho_string_xrefs(img: MachoImage) -> Tuple[Dict[int, List[int]], Dict[int, List[int]]]:
    """Recover string xrefs from __TEXT,__text for Mach-O arm64 and x86_64."""
    text_sec = img.get_section("__TEXT", "__text")
    if text_sec is None or not img.strings or not img.func_starts:
        return {}, {}
    sec_data = img.section_bytes(text_sec)
    if len(sec_data) < 8:
        return {}, {}
    sec_va = text_sec.addr

    if img.arch == "arm64":
        return scan_arm64_adrp_add_string_xrefs(sec_data, sec_va, img.strings, img.func_starts, max_gap=8)

    str_xref: Dict[int, List[int]] = {}
    func_str: Dict[int, List[int]] = {}
    if img.arch == "x86_64" and _NP_OK:
        buf = np.frombuffer(sec_data, dtype=np.uint8)
        n = len(buf)
        if n >= 7:
            # REX.W (0x48 or 0x4C) + 0x8D (LEA) + ModRM (mod=00, rm=101 -> (b & 0xC7) == 0x05) + disp32
            rex_ok = (buf[:-6] == np.uint8(0x48)) | (buf[:-6] == np.uint8(0x4C))
            lea_ok = buf[1:-5] == np.uint8(0x8D)
            rip_ok = (buf[2:-4] & np.uint8(0xC7)) == np.uint8(0x05)
            pos_arr = np.nonzero(rex_ok & lea_ok & rip_ok)[0]
            if len(pos_arr) > 0:
                disp = (
                    buf[pos_arr + 3].astype(np.int64)
                    | (buf[pos_arr + 4].astype(np.int64) << 8)
                    | (buf[pos_arr + 5].astype(np.int64) << 16)
                    | (buf[pos_arr + 6].astype(np.int64) << 24)
                )
                disp = np.where(disp >= 0x80000000, disp - 0x100000000, disp)
                insn_vas = np.int64(sec_va) + pos_arr.astype(np.int64)
                targets = insn_vas + np.int64(7) + disp
                str_va_arr = np.array(sorted(img.strings.keys()), dtype=np.int64)
                hits = np.searchsorted(str_va_arr, targets)
                clipped = np.minimum(hits, len(str_va_arr) - 1)
                valid = str_va_arr[clipped] == targets
                fs = img.func_starts
                for cva, sva in zip(insn_vas[valid].tolist(), targets[valid].tolist()):
                    fi = bisect.bisect_right(fs, cva) - 1
                    if fi >= 0:
                        fva = fs[fi]
                        str_xref.setdefault(sva, []).append(cva)
                        func_str.setdefault(fva, []).append(sva)
    return str_xref, {k: list(dict.fromkeys(v)) for k, v in func_str.items()}


def build_parser(prog: str = "ablation macho") -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog=prog,
        description="Pure-stdlib Mach-O and Universal/Fat Mach-O binary & code-signature inspector.",
    )
    sub = p.add_subparsers(dest="macho_cmd", required=True)
    p_info = sub.add_parser("info", help="inspect Mach-O / Fat Mach-O slices, sections, stubs, and code signature")
    p_info.add_argument("binary", help="Path to Mach-O or Fat Mach-O binary")
    p_info.add_argument("--arch", default=None, help="Select Fat slice architecture (e.g. arm64, x86_64)")
    p_info.add_argument("--json", action="store_true", dest="as_json", help="Emit JSON report")
    return p


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.macho_cmd == "info":
        img = read_macho(args.binary, slice_arch=args.arch)
        edges = extract_macho_call_edges(img)
        sx, _ = extract_macho_string_xrefs(img)
        report = img.to_dict()
        report["call_edges_count"] = len(edges)
        report["string_xrefs_count"] = len(sx)
        if args.as_json:
            print(json.dumps(report, indent=2))
        else:
            print(f"Mach-O: {img.source} ({'Fat' if img.is_fat else 'Thin'}, arch={img.arch}, {img.filetype_name})")
            if img.is_fat:
                print(f"  Slices ({len(img.fat_slices)}): " + ", ".join(f"{s.arch}@{s.offset:#x}" for s in img.fat_slices))
            print(
                f"  Functions: {len(img.func_starts)}  Edges: {len(edges)}  "
                f"Stubs: {len(img.plt)}  Exports: {len(img.exports)}  "
                f"Strings: {len(img.strings)}  StrXrefs: {len(sx)}"
            )
            if img.code_signature.present:
                cs = img.code_signature
                print(
                    f"  CodeSign: id={cs.identifier or '-'} team={cs.team_id or '-'} "
                    f"hardened={cs.hardened_runtime} cdhash={cs.cdhash_short or '-'} "
                    f"entitlements={len(cs.entitlement_keys)}"
                )
        return 0
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
