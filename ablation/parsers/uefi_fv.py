"""Pure-stdlib UEFI PI Firmware Volume (_FVH), FFS2/FFS3, and IBM/Lenovo BoMC .uxz/.upd parser.

Statically inspects:
- UEFI PI ``EFI_FIRMWARE_VOLUME_HEADER`` (``_FVH`` signature, FileSystem GUID,
  16-bit header checksum verification, block map, and ``EFI_FFS_FILE_HEADER`` entries)
- IBM / Lenovo XClarity / IMM2 ``0xDEADC0DE`` ``.upd`` firmware containers and
  outer ``.uxz`` ZIP wrappers (bounded in-memory gzip decompression of embedded
  ``CAPSULE_OEM_*.scap`` images -> ``_FVH`` volumes)
- Non-mounting ISO 9660 BoMC bundle scanning via ``ablation.parsers.iso9660``
"""
from __future__ import annotations

import argparse
import gzip
import hashlib
import io
import json
import struct
import sys
import uuid
import xml.etree.ElementTree as ET
import zipfile
import zlib
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Tuple, Union

FVH_SIGNATURE = b"_FVH"
IBM_UPD_MAGIC = b"\xde\xad\xc0\xde"
DEFAULT_MAX_CAPSULE_BYTES = 128 * 1024 * 1024
MAX_FV_VOLUMES = 256
MAX_FFS_FILES_PER_FV = 4096

KNOWN_FV_GUIDS: Dict[str, str] = {
    "8c8ce578-8a3d-4f1c-9935-896185c32dd3": "EFI_FIRMWARE_FILE_SYSTEM2_GUID",
    "5473c07a-3dcb-4dca-bd6f-1e9689e7349a": "EFI_FIRMWARE_FILE_SYSTEM3_GUID",
    "7a9354d9-0468-444a-81ce-0bf617d890df": "EFI_FIRMWARE_FILE_SYSTEM1_GUID",
    "fff12b8d-7696-4c8b-a985-2747075b4f50": "EFI_SYSTEM_NV_DATA_FV_GUID",
}

FFS_FILE_TYPES: Dict[int, str] = {
    0x01: "RAW",
    0x02: "FREEFORM",
    0x03: "SECURITY_CORE",
    0x04: "PEI_CORE",
    0x05: "DXE_CORE",
    0x06: "PEIM",
    0x07: "DRIVER",
    0x08: "COMBINED_PEIM_DRIVER",
    0x09: "APPLICATION",
    0x0A: "MM",
    0x0B: "FIRMWARE_VOLUME_IMAGE",
    0x0C: "COMBINED_MM_DXE",
    0x0D: "MM_CORE",
    0x0E: "MM_STANDALONE",
    0x0F: "MM_CORE_STANDALONE",
    0xF0: "FFS_PAD",
}


class UefiFirmwareError(ValueError):
    """Raised on malformed UEFI firmware volumes or IBM/Lenovo update containers."""


def _format_efi_guid(raw16: bytes) -> str:
    return str(uuid.UUID(bytes_le=raw16))


def _bounded_gzip(raw: bytes, max_bytes: int, label: str) -> bytes:
    out = bytearray()
    with gzip.GzipFile(fileobj=io.BytesIO(raw), mode="rb") as gzf:
        while True:
            chunk = gzf.read(1 << 20)
            if not chunk:
                break
            if len(out) + len(chunk) > max_bytes:
                raise UefiFirmwareError(f"{label}: decompressed payload exceeds {max_bytes} bytes")
            out.extend(chunk)
    return bytes(out)


@dataclass(frozen=True)
class FfsFileEntry:
    offset: int
    guid: str
    file_type_code: int
    file_type: str
    attributes: int
    size: int
    state: int
    ui_name: str = ""

    def to_dict(self) -> Dict[str, object]:
        return {
            "offset": f"0x{self.offset:x}",
            "guid": self.guid,
            "type_code": f"0x{self.file_type_code:02x}",
            "type": self.file_type,
            "attributes": f"0x{self.attributes:02x}",
            "size": self.size,
            "state": f"0x{self.state:02x}",
            "ui_name": self.ui_name,
        }


@dataclass(frozen=True)
class UefiFirmwareVolume:
    index: int
    offset: int
    fs_guid: str
    fs_guid_name: str
    fv_length: int
    attributes: int
    header_length: int
    checksum: int
    checksum_valid: bool
    revision: int
    files: Tuple[FfsFileEntry, ...]

    def type_counts(self) -> Dict[str, int]:
        counts: Dict[str, int] = {}
        for f in self.files:
            counts[f.file_type] = counts.get(f.file_type, 0) + 1
        return dict(sorted(counts.items()))

    def to_dict(self, *, include_files: bool = False, limit: int = 25) -> Dict[str, object]:
        payload: Dict[str, object] = {
            "index": self.index,
            "offset": f"0x{self.offset:x}",
            "fs_guid": self.fs_guid,
            "fs_guid_name": self.fs_guid_name,
            "fv_length": self.fv_length,
            "attributes": f"0x{self.attributes:08x}",
            "header_length": self.header_length,
            "checksum": f"0x{self.checksum:04x}",
            "checksum_valid": self.checksum_valid,
            "revision": self.revision,
            "ffs_file_count": len(self.files),
            "ffs_type_counts": self.type_counts(),
            "sample_ui_names": [f.ui_name for f in self.files if f.ui_name][:limit],
        }
        if include_files:
            payload["files"] = [f.to_dict() for f in self.files[:limit]]
        return payload


@dataclass(frozen=True)
class UefiImageReport:
    source: str
    format_name: str
    file_size: int
    sha256: str
    upd_magic: Optional[str]
    upd_version: Optional[int]
    capsule_banner: str
    decompressed_size: Optional[int]
    volumes: Tuple[UefiFirmwareVolume, ...]

    def to_dict(self, *, include_files: bool = False, limit: int = 25) -> Dict[str, object]:
        return {
            "source": self.source,
            "format": self.format_name,
            "file_size": self.file_size,
            "sha256": self.sha256,
            "upd_magic": self.upd_magic,
            "upd_version": self.upd_version,
            "capsule_banner": self.capsule_banner,
            "decompressed_size": self.decompressed_size,
            "volume_count": len(self.volumes),
            "checksum_valid_volumes": sum(1 for v in self.volumes if v.checksum_valid),
            "total_ffs_files": sum(len(v.files) for v in self.volumes),
            "volumes": [v.to_dict(include_files=include_files, limit=limit) for v in self.volumes],
        }


def _extract_ffs_ui_name(body: bytes) -> str:
    """Scan common UEFI FFS sections for an EFI_SECTION_USER_INTERFACE (0x15) UTF-16LE label."""
    pos = 0
    steps = 0
    while pos + 4 <= len(body) and steps < 32:
        sz = body[pos] | (body[pos + 1] << 8) | (body[pos + 2] << 16)
        stype = body[pos + 3]
        if sz < 4 or pos + sz > len(body):
            break
        if stype == 0x15 and sz > 4:
            raw = body[pos + 4 : pos + sz]
            txt = raw.decode("utf-16-le", errors="ignore").rstrip("\x00").strip()
            if txt:
                return txt
        pos = (pos + sz + 3) & ~3
        steps += 1
    return ""


def _parse_ffs_files(data: bytes, fv_start: int, fv_end: int, hdr_len: int) -> Tuple[FfsFileEntry, ...]:
    pos = fv_start + hdr_len
    pos = (pos + 7) & ~7
    entries: List[FfsFileEntry] = []
    while pos + 24 <= fv_end and len(entries) < MAX_FFS_FILES_PER_FV:
        hdr = data[pos : pos + 24]
        if hdr == b"\xff" * 24 or hdr == b"\x00" * 24:
            break
        guid = _format_efi_guid(hdr[0:16])
        ftype = hdr[18]
        attrs = hdr[19]
        size24 = hdr[20] | (hdr[21] << 8) | (hdr[22] << 16)
        state = hdr[23]
        header_sz = 24
        if (attrs & 0x01) and pos + 32 <= fv_end and size24 == 0:
            size24 = struct.unpack_from("<Q", data, pos + 24)[0]
            header_sz = 32
        if size24 < header_sz or pos + size24 > fv_end:
            break
        ui_name = ""
        if ftype in (0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B):
            ui_name = _extract_ffs_ui_name(data[pos + header_sz : pos + size24])
        entries.append(
            FfsFileEntry(
                offset=pos,
                guid=guid,
                file_type_code=ftype,
                file_type=FFS_FILE_TYPES.get(ftype, f"0x{ftype:02x}"),
                attributes=attrs,
                size=size24,
                state=state,
                ui_name=ui_name,
            )
        )
        pos = (pos + size24 + 7) & ~7
    return tuple(entries)


def scan_uefi_volumes(data: bytes) -> Tuple[UefiFirmwareVolume, ...]:
    """Locate and parse all valid UEFI PI ``_FVH`` Firmware Volumes inside *data*."""
    volumes: List[UefiFirmwareVolume] = []
    pos = 0
    n = len(data)
    while pos < n and len(volumes) < MAX_FV_VOLUMES:
        sig_off = data.find(FVH_SIGNATURE, pos)
        if sig_off < 0:
            break
        pos = sig_off + 4
        fv_start = sig_off - 40
        if fv_start < 0 or fv_start + 56 > n:
            continue
        fv_len = struct.unpack_from("<Q", data, fv_start + 32)[0]
        attrs, hdr_len, csum, _ext_off, _rsv, rev = struct.unpack_from("<IHHHBB", data, fv_start + 44)
        if hdr_len < 56 or (hdr_len & 1) != 0 or fv_start + hdr_len > n:
            continue
        if fv_len < hdr_len or fv_len > 256 * 1024 * 1024:
            continue
        hsum = sum(struct.unpack_from(f"<{hdr_len // 2}H", data, fv_start)) & 0xFFFF
        guid = _format_efi_guid(data[fv_start + 16 : fv_start + 32])
        guid_name = KNOWN_FV_GUIDS.get(guid, "UNKNOWN_FV_GUID")
        fv_end = min(n, fv_start + fv_len)
        ffs_files = (
            _parse_ffs_files(data, fv_start, fv_end, hdr_len)
            if guid_name in ("EFI_FIRMWARE_FILE_SYSTEM2_GUID", "EFI_FIRMWARE_FILE_SYSTEM3_GUID", "EFI_FIRMWARE_FILE_SYSTEM1_GUID")
            else ()
        )
        volumes.append(
            UefiFirmwareVolume(
                index=len(volumes),
                offset=fv_start,
                fs_guid=guid,
                fs_guid_name=guid_name,
                fv_length=fv_len,
                attributes=attrs,
                header_length=hdr_len,
                checksum=csum,
                checksum_valid=(hsum == 0),
                revision=rev,
                files=ffs_files,
            )
        )
    return tuple(volumes)


def parse_uefi_container(
    data: bytes,
    *,
    source: str = "<memory>",
    max_capsule_bytes: int = DEFAULT_MAX_CAPSULE_BYTES,
) -> UefiImageReport:
    """Parse raw UEFI ``_FVH`` images, IBM/Lenovo ``0xDEADC0DE`` ``.upd`` payloads, or ``.uxz`` ZIPs."""
    sha = hashlib.sha256(data).hexdigest()
    upd_magic: Optional[str] = None
    upd_version: Optional[int] = None
    capsule_banner = ""
    decomp_size: Optional[int] = None
    fmt_name = "uefi_firmware_image"
    scan_blob = data

    # Unwrap outer IBM/Lenovo .uxz ZIP when present
    if len(data) >= 4 and data[:4] == b"PK\x03\x04":
        try:
            with zipfile.ZipFile(io.BytesIO(data)) as zf:
                upd_members = [zi for zi in zf.infolist() if zi.filename.lower().endswith(".upd")]
                if upd_members:
                    fmt_name = "ibm_lenovo_uxz_uefi_update"
                    scan_blob = zf.read(upd_members[0].filename)
        except zipfile.BadZipFile as exc:
            raise UefiFirmwareError(f"{source}: malformed ZIP/.uxz container: {exc}") from exc

    # Unwrap IBM/Lenovo 0xDEADC0DE .upd header + embedded gzipped capsule
    if len(scan_blob) >= 16 and scan_blob[:4] == IBM_UPD_MAGIC:
        upd_magic = "0xdeadc0de"
        upd_version = struct.unpack_from(">I", scan_blob, 4)[0]
        if fmt_name == "uefi_firmware_image":
            fmt_name = "ibm_lenovo_upd_firmware"
        gz_off = scan_blob.find(b"\x1f\x8b\x08")
        if gz_off >= 0:
            try:
                decompressed = _bounded_gzip(scan_blob[gz_off:], max_capsule_bytes, source)
                decomp_size = len(decompressed)
                head_ascii = decompressed[:64].split(b"\x00", 1)[0]
                if head_ascii and all(32 <= b < 127 for b in head_ascii):
                    capsule_banner = head_ascii.decode("ascii")
                scan_blob = decompressed
            except (OSError, EOFError, zlib.error) as exc:
                raise UefiFirmwareError(f"{source}: embedded gzip capsule decode failed: {exc}") from exc

    volumes = scan_uefi_volumes(scan_blob)
    if not volumes and upd_magic is None:
        raise UefiFirmwareError(f"{source}: no UEFI _FVH firmware volumes or 0xDEADC0DE .upd header found")

    return UefiImageReport(
        source=source,
        format_name=fmt_name,
        file_size=len(data),
        sha256=sha,
        upd_magic=upd_magic,
        upd_version=upd_version,
        capsule_banner=capsule_banner,
        decompressed_size=decomp_size,
        volumes=volumes,
    )


def inspect_bomc_iso(iso_path: Union[str, Path], *, limit: int = 8) -> Dict[str, object]:
    """Non-mounting static scan of UEFI/IMM `.uxz` firmware packages inside an IBM/Lenovo BoMC ISO."""
    from ablation.parsers.iso9660 import ISO9660

    p = Path(iso_path)
    if not p.is_file():
        raise UefiFirmwareError(f"Not a regular file: {p}")
    iso = ISO9660(str(p))
    reports: List[Dict[str, object]] = []
    try:
        uxz_entries = [
            e for e in iso.entries()
            if not e.directory and e.path.lower().endswith(".uxz") and "uefi" in e.path.lower()
        ]
        for entry in uxz_entries[:limit]:
            raw = iso.read_file(entry)
            rep = parse_uefi_container(raw, source=f"{p}::{entry.path}")
            reports.append(rep.to_dict(include_files=False))
    finally:
        iso.close()
    return {
        "source": str(p),
        "format": "ibm_bomc_iso_uefi_inventory",
        "uefi_uxz_scanned": len(reports),
        "total_fv_volumes": sum(int(r["volume_count"]) for r in reports),
        "total_ffs_files": sum(int(r["total_ffs_files"]) for r in reports),
        "packages": reports,
    }


def build_parser(prog: str = "ablation uefi") -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog=prog,
        description="Pure-stdlib UEFI PI _FVH Firmware Volume and IBM/Lenovo BoMC .uxz/.upd analyzer",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_info = sub.add_parser("info", help="inspect a UEFI image, .upd container, or .uxz update package")
    p_info.add_argument("input")
    p_info.add_argument("--include-files", action="store_true")
    p_info.add_argument("--limit", type=int, default=25)

    p_iso = sub.add_parser("bomc-iso", help="non-mounting scan of UEFI .uxz packages inside an IBM/Lenovo BoMC ISO")
    p_iso.add_argument("input")
    p_iso.add_argument("--limit", type=int, default=8)
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        if args.command == "info":
            p = Path(args.input)
            if not p.is_file():
                raise UefiFirmwareError(f"Not a regular file: {p}")
            rep = parse_uefi_container(p.read_bytes(), source=str(p))
            print(json.dumps(rep.to_dict(include_files=args.include_files, limit=args.limit), indent=2))
            return 0
        if args.command == "bomc-iso":
            print(json.dumps(inspect_bomc_iso(args.input, limit=args.limit), indent=2))
            return 0
        return 2
    except (UefiFirmwareError, OSError, ValueError, ET.ParseError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
