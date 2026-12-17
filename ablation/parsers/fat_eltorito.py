"""Pure-stdlib raw FAT12/FAT16 disk image and ISO 9660 El Torito boot-catalog parser.

Provides non-mounting static parsing and traversal-safe extraction for:
- Raw FAT12 and FAT16 floppy/disk images (e.g. IBM RS/6000 SMS floppy ``sms128.dd``)
- ISO 9660 El Torito boot records (sector 17), validation entries, section entries,
  and embedded boot images (e.g. IBM xSeries BIOS flash ISO ``26k3218.iso`` and
  BoMC UEFI bootable ISOs)
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import struct
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Tuple, Union

DEFAULT_MAX_FAT_EXTRACT = 64 * 1024 * 1024
MAX_FAT_ENTRIES = 16_384
MAX_FAT_CHAIN_LEN = 65_536
ISO_SECTOR_SIZE = 2048
EL_TORITO_SIG = b"EL TORITO SPECIFICATION"

EL_TORITO_PLATFORMS: Dict[int, str] = {
    0x00: "80x86",
    0x01: "PowerPC",
    0x02: "Mac",
    0xEF: "UEFI",
}

EL_TORITO_MEDIA_TYPES: Dict[int, Tuple[str, int]] = {
    0x00: ("no_emulation", 0),
    0x01: ("floppy_1_2m", 1228800),
    0x02: ("floppy_1_44m", 1474560),
    0x03: ("floppy_2_88m", 2949120),
    0x04: ("hard_disk", 0),
}


class FatElToritoError(ValueError):
    """Raised on malformed FAT12/FAT16 or El Torito structures."""


@dataclass(frozen=True)
class FatEntry:
    path: str
    is_dir: bool
    attributes: int
    first_cluster: int
    size: int
    sha256: Optional[str] = None
    data: bytes = b""

    def to_dict(self) -> Dict[str, object]:
        return {
            "path": self.path,
            "is_dir": self.is_dir,
            "attributes": f"0x{self.attributes:02x}",
            "first_cluster": self.first_cluster,
            "size": self.size,
            "sha256": self.sha256,
        }


@dataclass(frozen=True)
class FatImage:
    source: str
    file_size: int
    sha256: str
    fat_type: str
    oem_name: str
    volume_label: str
    bytes_per_sector: int
    sectors_per_cluster: int
    reserved_sectors: int
    num_fats: int
    root_entry_count: int
    total_sectors: int
    media_descriptor: int
    sectors_per_fat: int
    entries: Tuple[FatEntry, ...]

    def to_dict(self, *, include_entries: bool = True) -> Dict[str, object]:
        files = [e for e in self.entries if not e.is_dir]
        dirs = [e for e in self.entries if e.is_dir]
        payload: Dict[str, object] = {
            "source": self.source,
            "format": f"raw_{self.fat_type.lower()}_image",
            "fat_type": self.fat_type,
            "file_size": self.file_size,
            "sha256": self.sha256,
            "oem_name": self.oem_name,
            "volume_label": self.volume_label,
            "bytes_per_sector": self.bytes_per_sector,
            "sectors_per_cluster": self.sectors_per_cluster,
            "reserved_sectors": self.reserved_sectors,
            "num_fats": self.num_fats,
            "root_entry_count": self.root_entry_count,
            "total_sectors": self.total_sectors,
            "media_descriptor": f"0x{self.media_descriptor:02x}",
            "sectors_per_fat": self.sectors_per_fat,
            "file_count": len(files),
            "directory_count": len(dirs),
            "total_file_bytes": sum(e.size for e in files),
        }
        if include_entries:
            payload["entries"] = [e.to_dict() for e in self.entries]
        return payload


@dataclass(frozen=True)
class ElToritoBootEntry:
    index: int
    boot_indicator: int
    bootable: bool
    media_type_code: int
    media_type: str
    load_segment: int
    system_type: int
    sector_count: int
    load_rba: int
    embedded_image_bytes: int
    embedded_fat: Optional[FatImage] = None

    def to_dict(self) -> Dict[str, object]:
        return {
            "index": self.index,
            "boot_indicator": f"0x{self.boot_indicator:02x}",
            "bootable": self.bootable,
            "media_type_code": self.media_type_code,
            "media_type": self.media_type,
            "load_segment": f"0x{self.load_segment:04x}",
            "system_type": f"0x{self.system_type:02x}",
            "sector_count": self.sector_count,
            "load_rba": self.load_rba,
            "load_byte_offset": f"0x{self.load_rba * ISO_SECTOR_SIZE:x}",
            "embedded_image_bytes": self.embedded_image_bytes,
            "embedded_fat": self.embedded_fat.to_dict(include_entries=True) if self.embedded_fat else None,
        }


@dataclass(frozen=True)
class ElToritoCatalog:
    source: str
    file_size: int
    catalog_lba: int
    platform_id: int
    platform_name: str
    developer_id: str
    validation_checksum_valid: bool
    entries: Tuple[ElToritoBootEntry, ...]

    def to_dict(self) -> Dict[str, object]:
        return {
            "source": self.source,
            "format": "iso9660_el_torito_catalog",
            "file_size": self.file_size,
            "catalog_lba": self.catalog_lba,
            "catalog_byte_offset": f"0x{self.catalog_lba * ISO_SECTOR_SIZE:x}",
            "platform_id": f"0x{self.platform_id:02x}",
            "platform_name": self.platform_name,
            "developer_id": self.developer_id,
            "validation_checksum_valid": self.validation_checksum_valid,
            "entry_count": len(self.entries),
            "entries": [e.to_dict() for e in self.entries],
        }


def is_fat12_or_fat16(data: bytes) -> bool:
    """Return True if *data* starts with a plausible FAT12 or FAT16 BPB."""
    if len(data) < 512:
        return False
    if data[0] not in (0xEB, 0xE9):
        return False
    bps, spc, rsv, nfats, nroot, tot16, media, spf = struct.unpack_from("<HBHBHHBH", data, 11)
    if bps not in (512, 1024, 2048, 4096):
        return False
    if spc == 0 or (spc & (spc - 1)) != 0:
        return False
    if rsv == 0 or nfats not in (1, 2) or spf == 0 or nroot == 0:
        return False
    if media < 0xF0:
        return False
    tot32 = struct.unpack_from("<I", data, 32)[0]
    tot = tot16 if tot16 != 0 else tot32
    return tot >= rsv + nfats * spf + ((nroot * 32 + bps - 1) // bps)


def _format_83_name(raw_name: bytes, raw_ext: bytes) -> str:
    stem = raw_name.decode("ascii", errors="replace").rstrip(" ")
    ext = raw_ext.decode("ascii", errors="replace").rstrip(" ")
    return f"{stem}.{ext}" if ext else stem


def _read_fat_chain(
    data: bytes,
    fat_offset: int,
    fat_size: int,
    data_offset: int,
    cluster_size: int,
    start_cluster: int,
    fat_bits: int,
    max_bytes: int,
) -> bytes:
    if start_cluster < 2:
        return b""
    eof_mark = 0xFF8 if fat_bits == 12 else 0xFFF8
    bad_mark = 0xFF7 if fat_bits == 12 else 0xFFF7
    out = bytearray()
    visited: set[int] = set()
    cur = start_cluster
    while 2 <= cur < eof_mark and cur != bad_mark and len(visited) < MAX_FAT_CHAIN_LEN:
        if cur in visited:
            break
        visited.add(cur)
        coff = data_offset + (cur - 2) * cluster_size
        if coff < 0 or coff + cluster_size > len(data):
            break
        out.extend(data[coff : coff + cluster_size])
        if len(out) >= max_bytes:
            break
        if fat_bits == 12:
            foff = fat_offset + (cur * 3) // 2
            if foff + 2 > fat_offset + fat_size or foff + 2 > len(data):
                break
            word = struct.unpack_from("<H", data, foff)[0]
            cur = (word >> 4) if (cur & 1) else (word & 0x0FFF)
        else:
            foff = fat_offset + cur * 2
            if foff + 2 > fat_offset + fat_size or foff + 2 > len(data):
                break
            cur = struct.unpack_from("<H", data, foff)[0]
    return bytes(out[:max_bytes])


def parse_fat_image(data: bytes, *, source: str = "<memory>") -> FatImage:
    """Parse a raw FAT12 or FAT16 disk/floppy image without mounting."""
    if not is_fat12_or_fat16(data):
        raise FatElToritoError(f"{source}: not a recognized FAT12/FAT16 image")

    oem_name = data[3:11].decode("ascii", errors="replace").strip()
    bps, spc, rsv, nfats, nroot, tot16, media, spf = struct.unpack_from("<HBHBHHBH", data, 11)
    tot32 = struct.unpack_from("<I", data, 32)[0]
    total_sectors = tot16 if tot16 != 0 else tot32

    root_dir_sectors = (nroot * 32 + bps - 1) // bps
    data_sectors = total_sectors - (rsv + nfats * spf + root_dir_sectors)
    cluster_count = data_sectors // spc
    fat_bits = 12 if cluster_count < 4085 else 16
    fat_type = f"FAT{fat_bits}"

    fat_offset = rsv * bps
    fat_size = spf * bps
    root_offset = (rsv + nfats * spf) * bps
    root_size = root_dir_sectors * bps
    data_offset = root_offset + root_size
    cluster_size = bps * spc

    volume_label = ""
    entries: List[FatEntry] = []
    visited_dirs: set[int] = set()

    def _walk_dir(dir_bytes: bytes, prefix: str, depth: int) -> None:
        nonlocal volume_label
        if depth > 16 or len(entries) >= MAX_FAT_ENTRIES:
            return
        for off in range(0, len(dir_bytes) - 31, 32):
            rec = dir_bytes[off : off + 32]
            first_byte = rec[0]
            if first_byte == 0x00:
                break
            if first_byte == 0xE5:
                continue
            attr = rec[11]
            if attr == 0x0F:  # VFAT LFN entry
                continue
            if attr & 0x08:  # volume label
                if not prefix and not volume_label:
                    volume_label = rec[0:11].decode("ascii", errors="replace").strip()
                continue
            name = _format_83_name(rec[0:8], rec[8:11])
            if name in (".", "..", ""):
                continue
            first_cluster = struct.unpack_from("<H", rec, 26)[0]
            size = struct.unpack_from("<I", rec, 28)[0]
            rel_path = f"{prefix}/{name}" if prefix else name
            is_dir = bool(attr & 0x10)
            if is_dir:
                entries.append(
                    FatEntry(
                        path=rel_path,
                        is_dir=True,
                        attributes=attr,
                        first_cluster=first_cluster,
                        size=0,
                    )
                )
                if first_cluster >= 2 and first_cluster not in visited_dirs:
                    visited_dirs.add(first_cluster)
                    sub_bytes = _read_fat_chain(
                        data,
                        fat_offset,
                        fat_size,
                        data_offset,
                        cluster_size,
                        first_cluster,
                        fat_bits,
                        max_bytes=1024 * 1024,
                    )
                    _walk_dir(sub_bytes, rel_path, depth + 1)
            else:
                cap = min(size, len(data))
                payload = _read_fat_chain(
                    data,
                    fat_offset,
                    fat_size,
                    data_offset,
                    cluster_size,
                    first_cluster,
                    fat_bits,
                    max_bytes=cap,
                )
                entries.append(
                    FatEntry(
                        path=rel_path,
                        is_dir=False,
                        attributes=attr,
                        first_cluster=first_cluster,
                        size=size,
                        sha256=hashlib.sha256(payload).hexdigest(),
                        data=payload,
                    )
                )
            if len(entries) >= MAX_FAT_ENTRIES:
                break

    if root_offset + root_size <= len(data):
        _walk_dir(data[root_offset : root_offset + root_size], "", 0)

    return FatImage(
        source=source,
        file_size=len(data),
        sha256=hashlib.sha256(data).hexdigest(),
        fat_type=fat_type,
        oem_name=oem_name,
        volume_label=volume_label,
        bytes_per_sector=bps,
        sectors_per_cluster=spc,
        reserved_sectors=rsv,
        num_fats=nfats,
        root_entry_count=nroot,
        total_sectors=total_sectors,
        media_descriptor=media,
        sectors_per_fat=spf,
        entries=tuple(entries),
    )


def read_fat_image(path: Union[str, Path]) -> FatImage:
    p = Path(path)
    if not p.is_file():
        raise FatElToritoError(f"Not a regular file: {p}")
    return parse_fat_image(p.read_bytes(), source=str(p))


def extract_fat_files(
    image: FatImage,
    output_dir: Union[str, Path],
    *,
    overwrite: bool = False,
    max_total_bytes: int = DEFAULT_MAX_FAT_EXTRACT,
) -> List[Dict[str, object]]:
    """Safely extract regular files from a parsed FAT12/FAT16 image."""
    out = Path(output_dir)
    if out.is_symlink():
        raise FatElToritoError(f"Refusing to extract into symlink directory: {out}")
    out.mkdir(parents=True, exist_ok=True)
    root_real = out.resolve()
    written: List[Dict[str, object]] = []
    total = 0

    for entry in image.entries:
        if entry.is_dir:
            continue
        parts = [seg for seg in entry.path.replace("\\", "/").split("/") if seg not in ("", ".")]
        if not parts or any(seg == ".." for seg in parts):
            raise FatElToritoError(f"Unsafe FAT path: {entry.path!r}")
        dest = (out / Path(*parts)).resolve()
        if not str(dest).startswith(str(root_real) + os.sep):
            raise FatElToritoError(f"FAT entry escapes output directory: {entry.path!r}")
        if total + len(entry.data) > max_total_bytes:
            raise FatElToritoError(f"FAT extraction ceiling exceeded ({max_total_bytes} bytes)")
        if dest.exists() and not overwrite:
            raise FatElToritoError(f"Refusing to overwrite existing file without overwrite=True: {dest}")
        dest.parent.mkdir(parents=True, exist_ok=True)
        flags = os.O_WRONLY | os.O_CREAT | (os.O_TRUNC if overwrite else os.O_EXCL)
        fd = os.open(str(dest), flags, 0o644)
        with os.fdopen(fd, "wb") as fh:
            fh.write(entry.data)
        total += len(entry.data)
        written.append(
            {
                "path": entry.path,
                "output": str(dest),
                "size": len(entry.data),
                "sha256": entry.sha256,
            }
        )
    return written


def read_el_torito(path: Union[str, Path], *, parse_embedded_fat: bool = True) -> ElToritoCatalog:
    """Parse the ISO 9660 El Torito boot record and boot catalog without mounting."""
    p = Path(path)
    if not p.is_file():
        raise FatElToritoError(f"Not a regular file: {p}")
    fsize = p.stat().st_size
    if fsize < 18 * ISO_SECTOR_SIZE:
        raise FatElToritoError(f"{p}: too small for ISO 9660 El Torito boot record")

    with p.open("rb") as fh:
        fh.seek(17 * ISO_SECTOR_SIZE)
        br = fh.read(ISO_SECTOR_SIZE)
        if br[0] != 0x00 or br[1:6] != b"CD001" or EL_TORITO_SIG not in br[7:39]:
            raise FatElToritoError(f"{p}: no El Torito boot record at sector 17")
        cat_lba = struct.unpack_from("<I", br, 0x47)[0]
        cat_off = cat_lba * ISO_SECTOR_SIZE
        if cat_off + 64 > fsize:
            raise FatElToritoError(f"{p}: El Torito catalog LBA {cat_lba} out of bounds")
        fh.seek(cat_off)
        cat = fh.read(ISO_SECTOR_SIZE)

        header_id = cat[0]
        platform_id = cat[1]
        if header_id != 0x01 or cat[30:32] != b"\x55\xAA":
            raise FatElToritoError(f"{p}: invalid El Torito validation entry")
        dev_id = cat[4:28].rstrip(b"\x00").decode("ascii", errors="replace").strip()
        val_sum = sum(struct.unpack_from("<16H", cat, 0)) & 0xFFFF

        entries: List[ElToritoBootEntry] = []
        idx = 0
        pos = 32
        while pos + 32 <= len(cat) and len(entries) < 32:
            rec = cat[pos : pos + 32]
            ind = rec[0]
            if ind == 0x00:
                break
            if ind in (0x90, 0x91):  # section header
                pos += 32
                continue
            if ind not in (0x88, 0x00):
                pos += 32
                continue
            media_code = rec[1] & 0x0F
            media_name, fixed_len = EL_TORITO_MEDIA_TYPES.get(media_code, (f"media_0x{media_code:02x}", 0))
            load_seg = struct.unpack_from("<H", rec, 2)[0]
            sys_type = rec[4]
            sec_cnt = struct.unpack_from("<H", rec, 6)[0]
            load_rba = struct.unpack_from("<I", rec, 8)[0]
            img_off = load_rba * ISO_SECTOR_SIZE
            img_len = fixed_len if fixed_len > 0 else sec_cnt * 512
            emb_fat: Optional[FatImage] = None
            if parse_embedded_fat and img_len > 0 and img_off + min(img_len, 512) <= fsize:
                read_len = min(img_len, fsize - img_off, 16 * 1024 * 1024)
                fh.seek(img_off)
                img_blob = fh.read(read_len)
                if is_fat12_or_fat16(img_blob):
                    emb_fat = parse_fat_image(img_blob, source=f"{p}::el_torito_lba_{load_rba}")
            entries.append(
                ElToritoBootEntry(
                    index=idx,
                    boot_indicator=ind,
                    bootable=(ind == 0x88),
                    media_type_code=media_code,
                    media_type=media_name,
                    load_segment=load_seg,
                    system_type=sys_type,
                    sector_count=sec_cnt,
                    load_rba=load_rba,
                    embedded_image_bytes=img_len,
                    embedded_fat=emb_fat,
                )
            )
            idx += 1
            pos += 32

    return ElToritoCatalog(
        source=str(p),
        file_size=fsize,
        catalog_lba=cat_lba,
        platform_id=platform_id,
        platform_name=EL_TORITO_PLATFORMS.get(platform_id, f"0x{platform_id:02x}"),
        developer_id=dev_id,
        validation_checksum_valid=(val_sum == 0),
        entries=tuple(entries),
    )


def build_parser(prog: str = "ablation fat") -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog=prog,
        description="Pure-stdlib raw FAT12/FAT16 disk image and ISO 9660 El Torito boot-catalog analyzer",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_fi = sub.add_parser("info", help="inspect a raw FAT12/FAT16 disk or floppy image")
    p_fi.add_argument("input")
    p_fi.add_argument("--summary-only", action="store_true")

    p_fe = sub.add_parser("extract", help="safely extract files from a raw FAT12/FAT16 image")
    p_fe.add_argument("input")
    p_fe.add_argument("output")
    p_fe.add_argument("--overwrite", action="store_true")
    p_fe.add_argument("--max-bytes", type=int, default=DEFAULT_MAX_FAT_EXTRACT)

    p_et = sub.add_parser("el-torito", help="inspect ISO 9660 El Torito boot catalog and embedded boot FAT image")
    p_et.add_argument("input")
    p_et.add_argument("--skip-fat", action="store_true")
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        if args.command == "info":
            img = read_fat_image(args.input)
            print(json.dumps(img.to_dict(include_entries=not args.summary_only), indent=2))
            return 0
        if args.command == "extract":
            img = read_fat_image(args.input)
            files = extract_fat_files(img, args.output, overwrite=args.overwrite, max_total_bytes=args.max_bytes)
            print(json.dumps({"source": img.source, "output_dir": str(args.output), "extracted_count": len(files), "files": files}, indent=2))
            return 0
        if args.command == "el-torito":
            cat = read_el_torito(args.input, parse_embedded_fat=not args.skip_fat)
            print(json.dumps(cat.to_dict(), indent=2))
            return 0
        return 2
    except (FatElToritoError, OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
