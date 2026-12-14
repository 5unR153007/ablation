"""Bounded IBM SaveDskF floppy container and FAT12 directory parser."""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
from pathlib import Path
import struct
from typing import Optional

SAVEDSKF_SIGNATURES = {
    0x59AA: ("savedskf_uncompressed", False),
    0x5AAA: ("savedskf_compressed_old", True),
    0x5BAA: ("savedskf_compressed_v3", True),
}
MAX_FAT_CHAIN = 65536
MAX_DIR_DEPTH = 16
MAX_FAT_ENTRIES = 16384


class SaveDskFError(ValueError):
    pass


def _bounded(data: bytes, offset: int, size: int, label: str) -> None:
    if offset < 0 or size < 0 or offset + size > len(data):
        raise SaveDskFError(f"{label} outside input: offset={offset:#x}, size={size:#x}")


def savedskf_sum16_checksum(payload: bytes) -> int:
    """Compute IBM SaveDskF 32-bit additive checksum over little-endian 16-bit words."""
    nwords = len(payload) // 2
    total = sum(struct.unpack_from(f"<{nwords}H", payload, 0))
    if len(payload) & 1:
        total += payload[-1]
    return total & 0xFFFFFFFF


@dataclass(frozen=True)
class Fat12Entry:
    path: str
    name: str
    attributes: int
    is_directory: bool
    is_volume_label: bool
    first_cluster: int
    size: int
    embedded_magic: Optional[str] = None


@dataclass
class SaveDskFImage:
    data: bytes
    source: str
    header: dict
    comment: str
    checksum_computed: Optional[int]
    checksum_status: str  # "verified" | "mismatch" | "not_verified_compressed"
    oem_id: Optional[str]
    boot_signature_valid: Optional[bool]
    files: list[Fat12Entry]

    @property
    def sha256(self) -> str:
        return hashlib.sha256(self.data).hexdigest()

    @property
    def compressed(self) -> bool:
        return bool(self.header["compressed"])

    def to_dict(self, include_files: bool = True) -> dict:
        result = {
            "source": self.source,
            "sha256": self.sha256,
            "format": "SaveDskF",
            "header": self.header,
            "comment": self.comment,
            "checksum_computed": self.checksum_computed,
            "checksum_status": self.checksum_status,
            "oem_id": self.oem_id,
            "boot_signature_valid": self.boot_signature_valid,
            "counts": {
                "files": sum(1 for f in self.files if not f.is_directory and not f.is_volume_label),
                "directories": sum(1 for f in self.files if f.is_directory),
                "volume_labels": sum(1 for f in self.files if f.is_volume_label),
                "total_entries": len(self.files),
            },
        }
        if include_files:
            result["files"] = [item.__dict__ for item in self.files]
        return result


def _fat12_next(fat: bytes, cluster: int) -> int:
    byte_off = (cluster * 3) // 2
    if byte_off + 2 > len(fat):
        return 0xFFF
    val = struct.unpack_from("<H", fat, byte_off)[0]
    return (val >> 4) if (cluster & 1) else (val & 0x0FFF)


def _read_cluster_chain(
    payload: bytes,
    fat: bytes,
    start_cluster: int,
    first_data_sector: int,
    sector_size: int,
    sectors_per_cluster: int,
    max_bytes: int,
) -> bytes:
    if start_cluster < 2 or max_bytes <= 0:
        return b""
    out = bytearray()
    visited: set[int] = set()
    cluster = start_cluster
    cluster_bytes = sector_size * sectors_per_cluster
    while 2 <= cluster < 0xFF8 and len(out) < max_bytes:
        if cluster in visited or len(visited) >= MAX_FAT_CHAIN:
            break
        visited.add(cluster)
        sec = first_data_sector + (cluster - 2) * sectors_per_cluster
        off = sec * sector_size
        if off < 0 or off >= len(payload):
            break
        chunk = payload[off:min(off + cluster_bytes, len(payload))]
        out.extend(chunk)
        cluster = _fat12_next(fat, cluster)
    return bytes(out[:max_bytes])


def _sniff_magic(head: bytes) -> Optional[str]:
    if len(head) >= 0x40 and head[:2] == b"MZ":
        ext = struct.unpack_from("<I", head, 0x3C)[0]
        if ext + 2 <= len(head):
            sig = head[ext:ext + 2]
            if sig in (b"NE", b"LX", b"LE", b"PE"):
                return sig.decode("ascii")
        return "MZ"
    return None


def _parse_fat12_entries(
    payload: bytes,
    sector_size: int,
    sectors_per_cluster: int,
    reserved_sectors: int,
    sectors_per_fat: int,
    root_dir_sector: int,
    root_dir_entries: int,
    first_data_sector: int,
) -> list[Fat12Entry]:
    fat_off = reserved_sectors * sector_size
    fat_len = sectors_per_fat * sector_size
    if fat_off + fat_len > len(payload):
        return []
    fat = payload[fat_off:fat_off + fat_len]
    root_off = root_dir_sector * sector_size
    root_len = root_dir_entries * 32
    if root_off + root_len > len(payload):
        return []

    results: list[Fat12Entry] = []

    def walk_dir(dir_bytes: bytes, prefix: str, depth: int) -> None:
        if depth > MAX_DIR_DEPTH or len(results) >= MAX_FAT_ENTRIES:
            return
        for pos in range(0, len(dir_bytes) - (len(dir_bytes) % 32), 32):
            if len(results) >= MAX_FAT_ENTRIES:
                break
            ent = dir_bytes[pos:pos + 32]
            first_byte = ent[0]
            if first_byte == 0x00:
                break
            if first_byte == 0xE5:
                continue
            attr = ent[11]
            if (attr & 0x0F) == 0x0F:
                continue  # VFAT LFN entry
            raw_name = ent[0:8].decode("latin1").rstrip(" ")
            raw_ext = ent[8:11].decode("latin1").rstrip(" ")
            if raw_name in (".", ".."):
                continue
            name = f"{raw_name}.{raw_ext}" if raw_ext else raw_name
            full_path = f"{prefix}/{name}" if prefix else name
            is_vol = bool(attr & 0x08)
            is_dir = bool(attr & 0x10) and not is_vol
            first_cluster = struct.unpack_from("<H", ent, 26)[0]
            size = struct.unpack_from("<I", ent, 28)[0]
            magic = None
            if not is_dir and not is_vol and first_cluster >= 2 and size >= 2:
                head = _read_cluster_chain(
                    payload, fat, first_cluster, first_data_sector,
                    sector_size, sectors_per_cluster, min(size, 4096),
                )
                magic = _sniff_magic(head)
            results.append(
                Fat12Entry(
                    path=full_path,
                    name=name,
                    attributes=attr,
                    is_directory=is_dir,
                    is_volume_label=is_vol,
                    first_cluster=first_cluster,
                    size=size,
                    embedded_magic=magic,
                )
            )
            if is_dir and first_cluster >= 2:
                sub_bytes = _read_cluster_chain(
                    payload, fat, first_cluster, first_data_sector,
                    sector_size, sectors_per_cluster, 65536,
                )
                walk_dir(sub_bytes, full_path, depth + 1)

    walk_dir(payload[root_off:root_off + root_len], "", 0)
    return results


def parse_savedskf(data: bytes, source: str = "<bytes>") -> SaveDskFImage:
    if len(data) < 0x28:
        raise SaveDskFError("input is too short for a SaveDskF header")
    sig = struct.unpack_from("<H", data, 0x00)[0]
    if sig not in SAVEDSKF_SIGNATURES:
        raise SaveDskFError(f"unsupported SaveDskF signature {sig:#06x}")
    variant, compressed = SAVEDSKF_SIGNATURES[sig]

    media_type = data[0x02]
    bytes_per_sector = struct.unpack_from("<H", data, 0x04)[0]
    cluster_mask = data[0x06]
    cluster_shift = data[0x07]
    reserved_sectors = struct.unpack_from("<H", data, 0x08)[0]
    fat_count = data[0x0A]
    root_dir_entries = struct.unpack_from("<H", data, 0x0B)[0]
    first_data_sector = struct.unpack_from("<H", data, 0x0D)[0]
    max_cluster = struct.unpack_from("<H", data, 0x0F)[0]
    sectors_per_fat = data[0x11]
    root_dir_sector = struct.unpack_from("<H", data, 0x12)[0]
    stored_checksum = struct.unpack_from("<I", data, 0x14)[0]
    cylinders = struct.unpack_from("<H", data, 0x18)[0]
    heads = struct.unpack_from("<H", data, 0x1A)[0]
    sectors_per_track = struct.unpack_from("<H", data, 0x1C)[0]
    stored_sectors = struct.unpack_from("<H", data, 0x22)[0]
    comment_offset = struct.unpack_from("<H", data, 0x24)[0]
    data_offset = struct.unpack_from("<H", data, 0x26)[0]

    if bytes_per_sector == 0 or bytes_per_sector > 4096:
        raise SaveDskFError(f"invalid SaveDskF sector size: {bytes_per_sector}")
    if data_offset < 0x28 or data_offset > len(data):
        raise SaveDskFError(f"invalid SaveDskF data_offset: {data_offset:#x}")

    comment = ""
    if 0x28 <= comment_offset < data_offset:
        raw_cmt = data[comment_offset:data_offset]
        nul = raw_cmt.find(b"\x00")
        comment = (raw_cmt[:nul] if nul >= 0 else raw_cmt).decode("latin1")

    payload = data[data_offset:]
    expected_uncompressed_bytes = stored_sectors * bytes_per_sector
    sectors_per_cluster = cluster_mask + 1
    total_disk_sectors = cylinders * heads * sectors_per_track

    header = {
        "signature": sig,
        "variant": variant,
        "compressed": compressed,
        "media_type": media_type,
        "bytes_per_sector": bytes_per_sector,
        "sectors_per_cluster": sectors_per_cluster,
        "cluster_shift": cluster_shift,
        "reserved_sectors": reserved_sectors,
        "fat_count": fat_count,
        "root_dir_entries": root_dir_entries,
        "first_data_sector": first_data_sector,
        "max_cluster": max_cluster,
        "sectors_per_fat": sectors_per_fat,
        "root_dir_sector": root_dir_sector,
        "stored_checksum": stored_checksum,
        "cylinders": cylinders,
        "heads": heads,
        "sectors_per_track": sectors_per_track,
        "total_disk_sectors": total_disk_sectors,
        "stored_sectors": stored_sectors,
        "expected_uncompressed_bytes": expected_uncompressed_bytes,
        "payload_bytes": len(payload),
        "comment_offset": comment_offset,
        "data_offset": data_offset,
    }

    checksum_computed: Optional[int] = None
    oem_id: Optional[str] = None
    boot_sig_valid: Optional[bool] = None
    files: list[Fat12Entry] = []

    if compressed:
        checksum_status = "not_verified_compressed"
        header["payload_disposition"] = "opaque_compressed_bytes"
    else:
        if len(payload) < expected_uncompressed_bytes:
            raise SaveDskFError(
                f"truncated uncompressed SaveDskF payload: got {len(payload)}, expected {expected_uncompressed_bytes}"
            )
        active = payload[:expected_uncompressed_bytes]
        checksum_computed = savedskf_sum16_checksum(active)
        checksum_status = "verified" if checksum_computed == stored_checksum else "mismatch"
        if len(active) >= bytes_per_sector and bytes_per_sector >= 512:
            oem_id = active[3:11].decode("latin1").rstrip("\x00 ")
            boot_sig_valid = active[510:512] == b"\x55\xAA"
        files = _parse_fat12_entries(
            active,
            bytes_per_sector,
            sectors_per_cluster,
            reserved_sectors,
            sectors_per_fat,
            root_dir_sector,
            root_dir_entries,
            first_data_sector,
        )

    return SaveDskFImage(
        data=data,
        source=source,
        header=header,
        comment=comment,
        checksum_computed=checksum_computed,
        checksum_status=checksum_status,
        oem_id=oem_id,
        boot_signature_valid=boot_sig_valid,
        files=files,
    )


def read_savedskf(path: str | Path) -> SaveDskFImage:
    input_path = Path(path)
    return parse_savedskf(input_path.read_bytes(), str(input_path))
