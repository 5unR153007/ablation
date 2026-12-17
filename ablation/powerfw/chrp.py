"""Pure-stdlib IBM POWER / AIX CHRP boot-image (`cd7200_bootfile.exe`) static analyzer.

Parses sectionless big-endian PowerPC ELF32 CHRP boot images carrying:
- OpenFirmware / RPA ``PT_NOTE`` descriptors (``PowerPC`` ``0x1275``,
  ``IBM,RPA-Client-Config`` ``0x12759999``)
- 64-byte AIX ``bosboot`` descriptor (magic ``0x11112015``)
- Unix ``compress(1)`` (16-bit LZW ``0x1f 0x9d``) compressed AIX XCOFF64/32 kernel
  (decompressed purely in-memory via ``ablation.dynix.lzw.decompress_z``)
- AIX ``0x01020304`` 4 KiB per-block compressed RAMFS block directory
  (keeping compressed block payloads explicitly ``opaque_compressed_bytes`` fail-closed)
"""
from __future__ import annotations

import hashlib
import os
import struct
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Optional, Tuple, Union

from ablation.core import xcoff_parser
from ablation.dynix.lzw import LzwError, decompress_z

from .stb import PowerFwError

BOSBOOT_HDR_SIZE = 0x40
BOSBOOT_MAGIC = 0x11112015
AIX_RAMFS_MAGIC = 0x01020304
AIX_RAMFS_BLOCK_SIZE = 4096
DEFAULT_MAX_KERNEL_BYTES = 128 * 1024 * 1024


@dataclass(frozen=True)
class ChrpNote:
    index: int
    file_offset: int
    note_type: int
    name: str
    desc_size: int
    desc_hex: str

    def to_dict(self) -> Dict[str, object]:
        return {
            "index": self.index,
            "file_offset": f"0x{self.file_offset:x}",
            "type": f"0x{self.note_type:x}",
            "name": self.name,
            "desc_size": self.desc_size,
            "desc_hex": self.desc_hex,
        }


@dataclass(frozen=True)
class ChrpProgramHeader:
    index: int
    p_type: int
    p_offset: int
    p_vaddr: int
    p_paddr: int
    p_filesz: int
    p_memsz: int
    p_flags: int

    def to_dict(self) -> Dict[str, object]:
        return {
            "index": self.index,
            "type": self.p_type,
            "offset": f"0x{self.p_offset:x}",
            "vaddr": f"0x{self.p_vaddr:x}",
            "paddr": f"0x{self.p_paddr:x}",
            "filesz": self.p_filesz,
            "memsz": self.p_memsz,
            "flags": f"0x{self.p_flags:x}",
        }


@dataclass(frozen=True)
class BosbootHeader:
    file_offset: int
    header_size: int
    magic: int
    kernel_offset: int
    kernel_compressed_size: int
    kernel_uncompressed_size: int
    ramfs_offset: int
    ramfs_size: int
    flags_word: int

    def to_dict(self) -> Dict[str, object]:
        return {
            "file_offset": f"0x{self.file_offset:x}",
            "header_size": self.header_size,
            "magic": f"0x{self.magic:08x}",
            "kernel_offset": f"0x{self.kernel_offset:x}",
            "kernel_compressed_size": self.kernel_compressed_size,
            "kernel_uncompressed_size": self.kernel_uncompressed_size,
            "ramfs_offset": f"0x{self.ramfs_offset:x}",
            "ramfs_size": self.ramfs_size,
            "flags_word": f"0x{self.flags_word:08x}",
        }


@dataclass(frozen=True)
class AixRamfsSummary:
    file_offset: int
    magic: int
    block_count: int
    total_size: int
    last_block_index: int
    table_end_offset: int
    logical_size: int
    zero_block_count: int
    compressed_block_count: int
    compressed_payload_bytes: int
    table_contiguous: bool
    payload_status: str = "opaque_compressed_bytes"

    def to_dict(self) -> Dict[str, object]:
        return {
            "file_offset": f"0x{self.file_offset:x}",
            "magic": f"0x{self.magic:08x}",
            "block_size": AIX_RAMFS_BLOCK_SIZE,
            "block_count": self.block_count,
            "total_size": self.total_size,
            "last_block_index": self.last_block_index,
            "table_end_offset": f"0x{self.table_end_offset:x}",
            "logical_size": self.logical_size,
            "zero_block_count": self.zero_block_count,
            "compressed_block_count": self.compressed_block_count,
            "compressed_payload_bytes": self.compressed_payload_bytes,
            "table_contiguous": self.table_contiguous,
            "payload_status": self.payload_status,
        }


@dataclass(frozen=True)
class ChrpKernelSummary:
    compressed_size: int
    decompressed_size: int
    expected_uncompressed_size: int
    size_matches_header: bool
    sha256: str
    magic_hex: str
    xcoff_arch: Optional[str]
    xcoff_entry: Optional[int]
    xcoff_toc_va: Optional[int]
    xcoff_sections: Tuple[Dict[str, object], ...]
    xcoff_export_count: int
    xcoff_import_count: int
    sample_exports: Tuple[str, ...]

    def to_dict(self) -> Dict[str, object]:
        return {
            "compressed_size": self.compressed_size,
            "decompressed_size": self.decompressed_size,
            "expected_uncompressed_size": self.expected_uncompressed_size,
            "size_matches_header": self.size_matches_header,
            "sha256": self.sha256,
            "magic_hex": self.magic_hex,
            "xcoff_arch": self.xcoff_arch,
            "xcoff_entry": f"0x{self.xcoff_entry:x}" if self.xcoff_entry is not None else None,
            "xcoff_toc_va": f"0x{self.xcoff_toc_va:x}" if self.xcoff_toc_va is not None else None,
            "xcoff_sections": list(self.xcoff_sections),
            "xcoff_export_count": self.xcoff_export_count,
            "xcoff_import_count": self.xcoff_import_count,
            "sample_exports": list(self.sample_exports),
        }


@dataclass(frozen=True)
class ChrpBootImage:
    source: str
    file_size: int
    sha256: str
    entry_va: int
    phnum: int
    shnum: int
    program_headers: Tuple[ChrpProgramHeader, ...]
    notes: Tuple[ChrpNote, ...]
    bosboot: Optional[BosbootHeader]
    kernel: Optional[ChrpKernelSummary]
    ramfs: Optional[AixRamfsSummary]

    def to_dict(self) -> Dict[str, object]:
        return {
            "source": self.source,
            "format": "ibm_chrp_ppc32_boot_image",
            "arch": "ppc32",
            "file_size": self.file_size,
            "sha256": self.sha256,
            "entry_va": f"0x{self.entry_va:x}",
            "phnum": self.phnum,
            "shnum": self.shnum,
            "program_headers": [ph.to_dict() for ph in self.program_headers],
            "notes": [n.to_dict() for n in self.notes],
            "bosboot": self.bosboot.to_dict() if self.bosboot else None,
            "kernel": self.kernel.to_dict() if self.kernel else None,
            "ramfs": self.ramfs.to_dict() if self.ramfs else None,
        }


def is_chrp_boot_image(data: bytes) -> bool:
    """Return True if *data* is a sectionless big-endian PPC32 ELF32 carrying CHRP/RPA notes or bosboot."""
    if len(data) < 52 or data[:4] != b"\x7fELF":
        return False
    if data[4] != 1 or data[5] != 2:  # ELFCLASS32, ELFDATA2MSB
        return False
    e_type, e_mach, _ver, _entry, e_phoff, _shoff, _fl, _eh, e_phent, e_phnum, _shent, e_shnum = struct.unpack_from(
        ">HHIIIIIHHHHH", data, 16
    )
    if e_type != 2 or e_mach != 20 or e_shnum != 0 or e_phnum == 0 or e_phent < 32:
        return False
    if e_phoff + e_phnum * e_phent > len(data):
        return False
    for i in range(e_phnum):
        p_type, p_off, _va, _pa, p_fsz = struct.unpack_from(">IIIII", data, e_phoff + i * e_phent)
        if p_type == 4 and p_off + min(p_fsz, 12) <= len(data):  # PT_NOTE
            namesz, _descsz, ntype = struct.unpack_from(">III", data, p_off)
            if ntype in (0x1275, 0x12759999) and namesz <= 64:
                return True
        if p_type == 1 and p_fsz == BOSBOOT_HDR_SIZE and p_off + 8 <= len(data):
            hsz, magic = struct.unpack_from(">II", data, p_off)
            if hsz == BOSBOOT_HDR_SIZE and magic == BOSBOOT_MAGIC:
                return True
    return False


def _parse_ramfs_table(data: bytes, offset: int, size: int) -> Optional[AixRamfsSummary]:
    if offset < 0 or size < 24 or offset + size > len(data):
        return None
    buf = data[offset : offset + size]
    magic = struct.unpack_from(">I", buf, 0)[0]
    if magic != AIX_RAMFS_MAGIC:
        return None
    block_count = struct.unpack_from(">H", buf, 4)[0]
    total_size = struct.unpack_from(">I", buf, 12)[0]
    last_idx = struct.unpack_from(">I", buf, 20)[0]
    table_end = 0x18 + block_count * 12
    if block_count == 0 or table_end > len(buf):
        return None

    zero_blocks = 0
    comp_blocks = 0
    comp_bytes = 0
    contiguous = True
    prev_end = table_end

    for i in range(block_count):
        rec_off = 0x18 + i * 12
        start_off, _prev_b, _next_b, clen, _flags = struct.unpack_from(">IHHHH", buf, rec_off)
        if clen == 0:
            zero_blocks += 1
        else:
            comp_blocks += 1
            comp_bytes += clen
            if start_off != prev_end or start_off + clen > len(buf):
                contiguous = False
            prev_end = start_off + clen

    return AixRamfsSummary(
        file_offset=offset,
        magic=magic,
        block_count=block_count,
        total_size=total_size,
        last_block_index=last_idx,
        table_end_offset=table_end,
        logical_size=block_count * AIX_RAMFS_BLOCK_SIZE,
        zero_block_count=zero_blocks,
        compressed_block_count=comp_blocks,
        compressed_payload_bytes=comp_bytes,
        table_contiguous=contiguous,
    )


def parse_chrp_boot_image(
    data: bytes,
    *,
    source: str = "<memory>",
    decompress_kernel: bool = True,
    max_kernel_bytes: int = DEFAULT_MAX_KERNEL_BYTES,
) -> ChrpBootImage:
    """Parse an IBM CHRP PPC32 boot image, optionally decompressing and parsing its AIX kernel."""
    if not is_chrp_boot_image(data):
        raise PowerFwError(f"{source}: not an IBM CHRP PPC32 boot image")

    _et, _em, _ev, e_entry, e_phoff, _shoff, _fl, _eh, e_phent, e_phnum, _shent, e_shnum = struct.unpack_from(
        ">HHIIIIIHHHHH", data, 16
    )

    pheaders: List[ChrpProgramHeader] = []
    notes: List[ChrpNote] = []
    bosboot: Optional[BosbootHeader] = None

    for i in range(e_phnum):
        po = e_phoff + i * e_phent
        p_type, p_off, p_va, p_pa, p_fsz, p_msz, p_flg, _p_al = struct.unpack_from(">IIIIIIII", data, po)
        pheaders.append(
            ChrpProgramHeader(
                index=i,
                p_type=p_type,
                p_offset=p_off,
                p_vaddr=p_va,
                p_paddr=p_pa,
                p_filesz=p_fsz,
                p_memsz=p_msz,
                p_flags=p_flg,
            )
        )
        if p_type == 4 and p_off + 12 <= len(data) and p_off + p_fsz <= len(data):
            namesz, descsz, ntype = struct.unpack_from(">III", data, p_off)
            name_end = p_off + 12 + namesz
            desc_off = p_off + 12 + ((namesz + 3) & ~3)
            if name_end <= len(data) and desc_off + descsz <= len(data):
                nname = data[p_off + 12 : name_end].rstrip(b"\x00").decode("ascii", errors="replace")
                desc = data[desc_off : desc_off + descsz]
                notes.append(
                    ChrpNote(
                        index=len(notes),
                        file_offset=p_off,
                        note_type=ntype,
                        name=nname,
                        desc_size=descsz,
                        desc_hex=desc.hex(),
                    )
                )
        elif p_type == 1 and p_fsz == BOSBOOT_HDR_SIZE and p_off + BOSBOOT_HDR_SIZE <= len(data):
            hsz, magic, koff, kcsz, kusz, roff, rsz, flg = struct.unpack_from(">8I", data, p_off)
            if hsz == BOSBOOT_HDR_SIZE and magic == BOSBOOT_MAGIC:
                bosboot = BosbootHeader(
                    file_offset=p_off,
                    header_size=hsz,
                    magic=magic,
                    kernel_offset=koff,
                    kernel_compressed_size=kcsz,
                    kernel_uncompressed_size=kusz,
                    ramfs_offset=roff,
                    ramfs_size=rsz,
                    flags_word=flg,
                )

    kernel_summary: Optional[ChrpKernelSummary] = None
    ramfs_summary: Optional[AixRamfsSummary] = None

    if bosboot is not None:
        if bosboot.ramfs_offset > 0 and bosboot.ramfs_size > 0:
            ramfs_summary = _parse_ramfs_table(data, bosboot.ramfs_offset, bosboot.ramfs_size)

        if (
            decompress_kernel
            and bosboot.kernel_offset > 0
            and bosboot.kernel_compressed_size > 0
            and bosboot.kernel_offset + bosboot.kernel_compressed_size <= len(data)
        ):
            comp = data[bosboot.kernel_offset : bosboot.kernel_offset + bosboot.kernel_compressed_size]
            if comp[:2] == b"\x1f\x9d":
                try:
                    decomp = decompress_z(comp, max_output=max_kernel_bytes)
                except LzwError as exc:
                    raise PowerFwError(f"{source}: CHRP LZW kernel decompression failed: {exc}") from exc
                xcoff_arch: Optional[str] = None
                xcoff_entry: Optional[int] = None
                xcoff_toc: Optional[int] = None
                xcoff_secs: List[Dict[str, object]] = []
                exp_cnt = 0
                imp_cnt = 0
                sample_exps: Tuple[str, ...] = ()
                if len(decomp) >= 24 and decomp[:2] in (b"\x01\xdf", b"\x01\xf7", b"\x01\xef"):
                    xb = xcoff_parser.parse(f"{source}::kernel", data=decomp)
                    xcoff_arch = xb.arch
                    xcoff_entry = xb.entry
                    xcoff_toc = xb.toc_va
                    xcoff_secs = [
                        {
                            "name": s.name,
                            "vaddr": f"0x{s.vaddr:x}",
                            "size": s.size,
                            "offset": f"0x{s.offset:x}",
                            "flags": f"0x{s.flags:x}",
                        }
                        for s in xb.sections
                    ]
                    exp_cnt = len(xb.exports)
                    imp_cnt = len(xb.imports)
                    sample_exps = tuple(e.name for e in xb.exports[:25])
                kernel_summary = ChrpKernelSummary(
                    compressed_size=len(comp),
                    decompressed_size=len(decomp),
                    expected_uncompressed_size=bosboot.kernel_uncompressed_size,
                    size_matches_header=(len(decomp) == bosboot.kernel_uncompressed_size),
                    sha256=hashlib.sha256(decomp).hexdigest(),
                    magic_hex=decomp[:8].hex(),
                    xcoff_arch=xcoff_arch,
                    xcoff_entry=xcoff_entry,
                    xcoff_toc_va=xcoff_toc,
                    xcoff_sections=tuple(xcoff_secs),
                    xcoff_export_count=exp_cnt,
                    xcoff_import_count=imp_cnt,
                    sample_exports=sample_exps,
                )

    return ChrpBootImage(
        source=source,
        file_size=len(data),
        sha256=hashlib.sha256(data).hexdigest(),
        entry_va=e_entry,
        phnum=e_phnum,
        shnum=e_shnum,
        program_headers=tuple(pheaders),
        notes=tuple(notes),
        bosboot=bosboot,
        kernel=kernel_summary,
        ramfs=ramfs_summary,
    )


def read_chrp_boot_image(
    path: Union[str, Path],
    *,
    decompress_kernel: bool = True,
    max_kernel_bytes: int = DEFAULT_MAX_KERNEL_BYTES,
) -> ChrpBootImage:
    """Read and parse an IBM CHRP PPC32 boot image from *path*."""
    p = Path(path)
    if not p.is_file():
        raise PowerFwError(f"Not a regular file: {p}")
    return parse_chrp_boot_image(
        p.read_bytes(),
        source=str(p),
        decompress_kernel=decompress_kernel,
        max_kernel_bytes=max_kernel_bytes,
    )


def extract_chrp_kernel(
    path: Union[str, Path],
    output_path: Union[str, Path],
    *,
    overwrite: bool = False,
    max_kernel_bytes: int = DEFAULT_MAX_KERNEL_BYTES,
) -> Dict[str, object]:
    """Safely decompress and write the embedded LZW AIX kernel from a CHRP boot image."""
    src = Path(path)
    dst = Path(output_path)
    if not src.is_file():
        raise PowerFwError(f"Not a regular file: {src}")
    if dst.is_symlink() or dst.parent.is_symlink():
        raise PowerFwError(f"Refusing to write through symlink: {dst}")
    if dst.exists() and not overwrite:
        raise PowerFwError(f"Refusing to overwrite existing file without overwrite=True: {dst}")

    data = src.read_bytes()
    info = parse_chrp_boot_image(data, source=str(src), decompress_kernel=False)
    if info.bosboot is None:
        raise PowerFwError(f"{src}: no AIX bosboot header present")
    koff = info.bosboot.kernel_offset
    kcsz = info.bosboot.kernel_compressed_size
    if koff <= 0 or kcsz <= 0 or koff + kcsz > len(data):
        raise PowerFwError(f"{src}: invalid kernel span in bosboot header")
    comp = data[koff : koff + kcsz]
    if comp[:2] != b"\x1f\x9d":
        raise PowerFwError(f"{src}: kernel payload is not Unix compress(1) LZW")
    try:
        decomp = decompress_z(comp, max_output=max_kernel_bytes)
    except LzwError as exc:
        raise PowerFwError(f"{src}: kernel LZW decompression failed: {exc}") from exc

    dst.parent.mkdir(parents=True, exist_ok=True)
    flags = os.O_WRONLY | os.O_CREAT | (os.O_TRUNC if overwrite else os.O_EXCL)
    fd = os.open(str(dst), flags, 0o644)
    with os.fdopen(fd, "wb") as out_fh:
        out_fh.write(decomp)

    return {
        "source": str(src),
        "output": str(dst),
        "compressed_size": len(comp),
        "decompressed_size": len(decomp),
        "expected_uncompressed_size": info.bosboot.kernel_uncompressed_size,
        "size_matches_header": len(decomp) == info.bosboot.kernel_uncompressed_size,
        "sha256": hashlib.sha256(decomp).hexdigest(),
    }
