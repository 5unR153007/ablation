"""Pure-stdlib Stirling InstallShield 3.x Z (0x135D658C) archive parser and unpacker.

Supports both single-volume (.Z / _setup.lib) and multi-volume split (.1, .2, ..., .N)
InstallShield 3.x archives using PKWARE DCL Implode decompression.
"""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
from pathlib import Path
import re
import struct
from typing import Optional, Sequence

from .dcl import DEFAULT_MAX_OUTPUT, StirlingError, dcl_explode

ISZ_MAGIC = b"\x13\x5d\x65\x8c"
ISZ_HEADER_SIZE = 255
MAX_ISZ_ENTRIES = 100_000
MAX_ISZ_VOLUME_BYTES = 256 * 1024 * 1024
DEFAULT_MAX_TOTAL_OUTPUT = 512 * 1024 * 1024
_SAFE_SEG_RE = re.compile(r"^[A-Za-z0-9._$#@~+!() -]+$")


@dataclass(frozen=True)
class IszDirectory:
    index: int
    file_count: int
    path: str

    def to_dict(self) -> dict:
        return self.__dict__.copy()


@dataclass(frozen=True)
class IszMember:
    index: int
    dir_index: int
    directory: str
    name: str
    uncompressed_size: int
    compressed_size: int
    data_offset: int
    dos_date: int
    dos_time: int
    attributes: int
    start_volume: int
    end_volume: int
    is_split: bool

    @property
    def relpath(self) -> str:
        if self.directory:
            return f"{self.directory}/{self.name}"
        return self.name

    def to_dict(self) -> dict:
        return {
            "index": self.index,
            "dir_index": self.dir_index,
            "relpath": self.relpath,
            "name": self.name,
            "directory": self.directory,
            "uncompressed_size": self.uncompressed_size,
            "compressed_size": self.compressed_size,
            "data_offset": self.data_offset,
            "dos_date": self.dos_date,
            "dos_time": self.dos_time,
            "attributes": self.attributes,
            "start_volume": self.start_volume,
            "end_volume": self.end_volume,
            "is_split": self.is_split,
        }


@dataclass(frozen=True)
class IszVolume:
    volume_number: int
    source: str
    data: bytes
    toc_offset: int
    data_start: int

    @property
    def sha256(self) -> str:
        return hashlib.sha256(self.data).hexdigest()


@dataclass
class InstallShieldZArchive:
    source: str
    version: int
    flags: int
    volume_count: int
    is_multivolume: bool
    dos_date: int
    dos_time: int
    archive_size: int
    directories: list[IszDirectory]
    members: list[IszMember]
    volumes: dict[int, IszVolume]

    @property
    def sha256(self) -> str:
        first = self.volumes.get(1) or self.volumes.get(0) or next(iter(self.volumes.values()))
        return first.sha256

    def read_compressed_bytes(self, member: IszMember) -> bytes:
        if member.compressed_size == 0:
            return b""
        if not self.is_multivolume:
            vol = self.volumes.get(0) or self.volumes.get(1)
            if vol is None:
                raise StirlingError("missing archive volume data")
            end = member.data_offset + member.compressed_size
            if member.data_offset < 0 or end > len(vol.data):
                raise StirlingError(f"member {member.relpath!r} compressed span out of bounds")
            return vol.data[member.data_offset:end]

        start_vol = member.start_volume or 1
        end_vol = member.end_volume or start_vol
        remaining = member.compressed_size
        chunks: list[bytes] = []
        for vnum in range(start_vol, end_vol + 1):
            vol = self.volumes.get(vnum)
            if vol is None:
                raise StirlingError(
                    f"member {member.relpath!r} requires missing volume {vnum} (loaded: {sorted(self.volumes)})"
                )
            off = member.data_offset if vnum == start_vol else ISZ_HEADER_SIZE
            avail_end = vol.toc_offset
            if off < ISZ_HEADER_SIZE or off > avail_end:
                raise StirlingError(f"invalid volume {vnum} offset {off:#x} for {member.relpath!r}")
            take = min(remaining, avail_end - off)
            chunks.append(vol.data[off:off + take])
            remaining -= take
            if remaining == 0:
                break
        if remaining != 0:
            raise StirlingError(
                f"incomplete multi-volume stream for {member.relpath!r}: {remaining} bytes short"
            )
        return b"".join(chunks)

    def read_member_bytes(self, member: IszMember, *, max_output: int = DEFAULT_MAX_OUTPUT) -> bytes:
        if member.uncompressed_size == 0 and member.compressed_size == 0:
            return b""
        comp = self.read_compressed_bytes(member)
        raw = dcl_explode(comp, max_output=max_output)
        if member.uncompressed_size and len(raw) != member.uncompressed_size:
            raise StirlingError(
                f"member {member.relpath!r} decompressed size {len(raw)} != declared {member.uncompressed_size}"
            )
        return raw

    def to_dict(self, *, include_members: bool = True) -> dict:
        result = {
            "source": self.source,
            "sha256": self.sha256,
            "format": "Stirling InstallShield 3.x Z (0x135D658C)",
            "version": self.version,
            "flags": self.flags,
            "is_multivolume": self.is_multivolume,
            "volume_count": self.volume_count,
            "loaded_volumes": sorted(self.volumes.keys()),
            "dos_date": self.dos_date,
            "dos_time": self.dos_time,
            "archive_size": self.archive_size,
            "counts": {
                "directories": len(self.directories),
                "members": len(self.members),
                "split_members": sum(1 for m in self.members if m.is_split),
                "total_compressed_bytes": sum(m.compressed_size for m in self.members),
                "total_uncompressed_bytes": sum(m.uncompressed_size for m in self.members),
            },
            "directories": [d.to_dict() for d in self.directories],
        }
        if include_members:
            result["members"] = [m.to_dict() for m in self.members]
        return result


def _parse_volume_header(data: bytes, source: str) -> tuple[dict, IszVolume]:
    if len(data) < ISZ_HEADER_SIZE or data[:4] != ISZ_MAGIC:
        raise StirlingError(f"{source}: not an InstallShield 3.x Z (0x135D658C) archive")
    version, flags = struct.unpack_from("<HH", data, 0x04)
    split_word = struct.unpack_from("<I", data, 0x08)[0]
    file_count = struct.unpack_from("<H", data, 0x0C)[0]
    dos_date, dos_time = struct.unpack_from("<HH", data, 0x0E)
    archive_size = struct.unpack_from("<I", data, 0x12)[0]
    data_start = struct.unpack_from("<I", data, 0x1A)[0]
    vol_count_byte = data[0x1E]
    vol_num_byte = data[0x1F]
    toc_offset = struct.unpack_from("<I", data, 0x29)[0]
    dir_table_size = struct.unpack_from("<I", data, 0x2D)[0]
    dir_count = struct.unpack_from("<H", data, 0x31)[0]
    file_table_offset = struct.unpack_from("<I", data, 0x33)[0]
    file_table_size = struct.unpack_from("<I", data, 0x37)[0]

    if toc_offset < ISZ_HEADER_SIZE or toc_offset > len(data):
        raise StirlingError(f"{source}: invalid TOC offset {toc_offset:#x}")
    if file_table_offset < toc_offset or file_table_offset + file_table_size > len(data):
        raise StirlingError(f"{source}: file table out of bounds")
    if file_count > MAX_ISZ_ENTRIES or dir_count > MAX_ISZ_ENTRIES:
        raise StirlingError(f"{source}: excessive TOC entry count")

    is_multi = bool(split_word & 0x00010000) or vol_count_byte > 1 or vol_num_byte > 0
    vnum = vol_num_byte if is_multi else 0
    vcount = vol_count_byte if vol_count_byte > 0 else 1
    meta = {
        "version": version,
        "flags": flags,
        "file_count": file_count,
        "dos_date": dos_date,
        "dos_time": dos_time,
        "archive_size": archive_size,
        "is_multivolume": is_multi,
        "volume_count": vcount,
        "volume_number": vnum,
        "toc_offset": toc_offset,
        "dir_table_size": dir_table_size,
        "dir_count": dir_count,
        "file_table_offset": file_table_offset,
        "file_table_size": file_table_size,
    }
    return meta, IszVolume(vnum, source, data, toc_offset, data_start)


def parse_installshield_z(
    data: bytes,
    source: str = "<bytes>",
    *,
    extra_volumes: Sequence[tuple[str, bytes]] = (),
) -> InstallShieldZArchive:
    """Parse an InstallShield 3.x Z archive (plus optional sibling volumes)."""
    meta, vol0 = _parse_volume_header(data, source)
    volumes: dict[int, IszVolume] = {vol0.volume_number: vol0}
    vol_count = meta["volume_count"]

    for vsrc, vdata in extra_volumes:
        vmeta, vol = _parse_volume_header(vdata, vsrc)
        volumes[vol.volume_number] = vol
        vol_count = max(vol_count, vmeta["volume_count"], vol.volume_number)

    # Parse directory table from primary data
    directories: list[IszDirectory] = []
    dpos = meta["toc_offset"]
    dend = meta["toc_offset"] + meta["dir_table_size"]
    if dend > len(data):
        raise StirlingError("InstallShield Z directory table truncated")
    for idx in range(meta["dir_count"]):
        if dpos + 6 > dend:
            raise StirlingError(f"truncated directory entry {idx}")
        fc, elen, nlen = struct.unpack_from("<HHH", data, dpos)
        if elen < 6 + nlen or dpos + elen > dend:
            raise StirlingError(f"invalid directory entry length {elen} at index {idx}")
        dpath = data[dpos + 6:dpos + 6 + nlen].decode("ascii", errors="replace").replace("\\", "/").strip("/")
        directories.append(IszDirectory(index=idx, file_count=fc, path=dpath))
        dpos += elen

    # Parse file table
    members: list[IszMember] = []
    fpos = meta["file_table_offset"]
    fend = meta["file_table_offset"] + meta["file_table_size"]
    for idx in range(meta["file_count"]):
        if fpos + 0x1E > fend:
            raise StirlingError(f"truncated file entry {idx}")
        end_vol_or_flag, didx, usz, csz, doff, dd, dt, attr, rlen = struct.unpack_from("<BHIIIHHIH", data, fpos)
        split_flag = data[fpos + 0x1A]
        start_vol_byte = data[fpos + 0x1C]
        nlen = data[fpos + 0x1D]
        if rlen < 0x1E + nlen or fpos + rlen > fend:
            raise StirlingError(f"invalid file entry record length {rlen} at index {idx}")
        fname = data[fpos + 0x1E:fpos + 0x1E + nlen].decode("ascii", errors="replace")
        dpath = directories[didx].path if 0 <= didx < len(directories) else ""
        if meta["is_multivolume"]:
            start_vol = start_vol_byte or end_vol_or_flag or 1
            end_vol = end_vol_or_flag or start_vol
            is_split = bool(split_flag) or (end_vol > start_vol)
        else:
            start_vol = 0
            end_vol = 0
            is_split = False
        members.append(
            IszMember(
                index=idx,
                dir_index=didx,
                directory=dpath,
                name=fname,
                uncompressed_size=usz,
                compressed_size=csz,
                data_offset=doff,
                dos_date=dd,
                dos_time=dt,
                attributes=attr,
                start_volume=start_vol,
                end_volume=end_vol,
                is_split=is_split,
            )
        )
        fpos += rlen

    return InstallShieldZArchive(
        source=source,
        version=meta["version"],
        flags=meta["flags"],
        volume_count=vol_count,
        is_multivolume=meta["is_multivolume"],
        dos_date=meta["dos_date"],
        dos_time=meta["dos_time"],
        archive_size=meta["archive_size"],
        directories=directories,
        members=members,
        volumes=volumes,
    )


def read_installshield_z(
    path: str | Path,
    *,
    volume_paths: Optional[Sequence[str | Path]] = None,
    auto_discover_volumes: bool = True,
    max_volume_bytes: int = MAX_ISZ_VOLUME_BYTES,
) -> InstallShieldZArchive:
    """Read an InstallShield 3.x Z file and optional sibling .2..N split volumes."""
    if max_volume_bytes < 1:
        raise StirlingError("max_volume_bytes must be positive")
    first = Path(path)
    if first.stat().st_size > max_volume_bytes:
        raise StirlingError(f"InstallShield Z volume exceeds max_volume_bytes={max_volume_bytes}: {first}")
    primary = first.read_bytes()
    extra: list[tuple[str, bytes]] = []

    if volume_paths:
        for vp in volume_paths:
            p = Path(vp)
            if p.resolve() != first.resolve():
                if p.stat().st_size > max_volume_bytes:
                    raise StirlingError(f"InstallShield Z volume exceeds max_volume_bytes={max_volume_bytes}: {p}")
                extra.append((str(p), p.read_bytes()))
    elif auto_discover_volumes and first.suffix.lstrip(".").isdigit():
        stem = first.stem
        idx = 2
        while idx <= 999:
            cand = first.with_name(f"{stem}.{idx}")
            if not cand.is_file():
                break
            if cand.stat().st_size > max_volume_bytes:
                raise StirlingError(f"InstallShield Z volume exceeds max_volume_bytes={max_volume_bytes}: {cand}")
            extra.append((str(cand), cand.read_bytes()))
            idx += 1

    return parse_installshield_z(primary, str(first), extra_volumes=extra)


def _safe_relpath(relpath: str) -> Path:
    parts = [p for p in relpath.replace("\\", "/").split("/") if p]
    if not parts:
        raise StirlingError(f"empty InstallShield Z member path: {relpath!r}")
    for part in parts:
        if not part.strip() or part in (".", "..") or not _SAFE_SEG_RE.fullmatch(part):
            raise StirlingError(f"unsafe InstallShield Z path segment {part!r} in {relpath!r}")
    return Path(*parts)


def extract_installshield_z(
    archive: InstallShieldZArchive,
    output_directory: str | Path,
    *,
    overwrite: bool = False,
    max_output_per_file: int = DEFAULT_MAX_OUTPUT,
    max_total_output: int = DEFAULT_MAX_TOTAL_OUTPUT,
) -> dict:
    """Decompress and safely extract all members from an InstallShield Z archive."""
    if max_total_output < 1:
        raise StirlingError("max_total_output must be positive")
    root = Path(output_directory)
    if root.is_symlink():
        raise StirlingError(f"refusing to extract into symlink directory: {root}")
    root.mkdir(parents=True, exist_ok=True)
    resolved_root = root.resolve()
    extracted: list[dict] = []
    total_written = 0

    for member in archive.members:
        rel = _safe_relpath(member.relpath)
        dest = root / rel
        # Validate no ancestor segment under root is a symlink before creating directories
        cur = root
        for seg in rel.parts[:-1]:
            cur = cur / seg
            if cur.is_symlink():
                raise StirlingError(f"refusing to traverse symlink directory: {cur}")
        if dest.is_symlink():
            raise StirlingError(f"refusing to follow symlink destination: {dest}")
        resolved_dest = dest.resolve()
        if resolved_root not in resolved_dest.parents:
            raise StirlingError(f"InstallShield Z output escaped root: {member.relpath!r}")
        if dest.exists():
            if dest.is_dir():
                raise StirlingError(f"destination is a directory: {dest}")
            if not overwrite:
                raise StirlingError(f"destination already exists: {dest}")
        raw = archive.read_member_bytes(member, max_output=max_output_per_file)
        if total_written + len(raw) > max_total_output:
            raise StirlingError(f"InstallShield Z total output exceeds max_total_output={max_total_output}")
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(raw)
        total_written += len(raw)
        extracted.append({
            "index": member.index,
            "relpath": member.relpath,
            "output_relpath": str(rel),
            "compressed_size": member.compressed_size,
            "uncompressed_size": len(raw),
            "sha256": hashlib.sha256(raw).hexdigest(),
        })

    manifest = {
        "source": archive.source,
        "sha256": archive.sha256,
        "is_multivolume": archive.is_multivolume,
        "loaded_volumes": sorted(archive.volumes.keys()),
        "extracted_count": len(extracted),
        "files": extracted,
    }
    manifest_path = root / "installshield-z-extract.json"
    if manifest_path.is_symlink():
        raise StirlingError(f"refusing to follow symlink destination: {manifest_path}")
    if manifest_path.exists() and not overwrite:
        raise StirlingError(f"destination already exists: {manifest_path}")
    manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    return manifest
