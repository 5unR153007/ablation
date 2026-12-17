"""Pure-stdlib OpenVMS BACKUP save-set parser, CRC-32 verifier, and unpacker.

Parses OpenVMS BACKUP save-set block streams (VAX ``0x0400``, Alpha ``0x0800``,
and IA64 ``0x1000``) including 256-byte ``BBH`` block headers, 32-bit IEEE /
AUTODIN-II block CRCs (``bbh$l_crc``), 16-byte ``BRH`` record headers, ``BSA``
attribute TLVs, and 32-byte OpenVMS ``FAT`` record-attribute descriptors.
No original binary is executed and no disk image is mounted.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import os
from pathlib import Path
import struct
from typing import BinaryIO, Iterator, Optional, Union
import zlib

BBH_HEADER_SIZE = 256
BRH_HEADER_SIZE = 16
MIN_BLOCK_SIZE = 512
MAX_BLOCK_SIZE = 65536
DEFAULT_MAX_OUTPUT = 512 * 1024 * 1024  # 512 MiB
DEFAULT_MAX_FILES = 20_000

OPSYS_NAMES: dict[int, str] = {
    0x0400: "OpenVMS VAX",
    0x0800: "OpenVMS Alpha",
    0x1000: "OpenVMS IA64",
}

BRH_RTYPE_NULL = 0
BRH_RTYPE_SUMMARY = 1
BRH_RTYPE_VOLUME = 2
BRH_RTYPE_FILE = 3
BRH_RTYPE_VBN = 4
BRH_RTYPE_PHYSVOL = 5
BRH_RTYPE_LBN = 6
BRH_RTYPE_FID = 7

# Summary BSA attribute types
BSA_SSNAME = 0x01
BSA_COMMAND = 0x02
BSA_COMMENT = 0x03
BSA_USERNAME = 0x04
BSA_USERUIC = 0x05
BSA_DATE = 0x06
BSA_OPSYS = 0x07
BSA_SYSVER = 0x08
BSA_NODENAME = 0x09
BSA_SIR = 0x0A
BSA_DRIVEID = 0x0B
BSA_BACKVER = 0x0C
BSA_BLOCKSIZE = 0x0D

# File BSA attribute types
BSA_FILENAME = 0x2A
BSA_STRUCLEV = 0x2B
BSA_FID = 0x2C
BSA_BACKLINK = 0x2D
BSA_FILESIZE = 0x2E
BSA_UIC = 0x2F
BSA_FILEPROT = 0x30
BSA_RECATTR = 0x34
BSA_REVISION = 0x35
BSA_CREDATE = 0x36
BSA_REVDATE = 0x37
BSA_EXPDATE = 0x38
BSA_BAKDATE = 0x39

FAT_RTYPES: dict[int, str] = {
    0: "UDF",
    1: "FIX",
    2: "VAR",
    3: "VFC",
    4: "STM",
    5: "STMLF",
    6: "STMCR",
}

# OpenVMS 64-bit time epoch: 1858-11-17 00:00:00 UTC in 100-nanosecond ticks
_VMS_EPOCH = datetime(1858, 11, 17, 0, 0, 0, tzinfo=timezone.utc)


class VmsBackupError(ValueError):
    """Raised when an OpenVMS BACKUP save set is malformed or unsafe."""


def vms_time_to_iso(ticks: int) -> Optional[str]:
    """Convert an OpenVMS 64-bit 100ns Smithsonian timestamp to ISO-8601 UTC."""
    if ticks <= 0:
        return None
    micros = ticks // 10
    try:
        dt = _VMS_EPOCH + timedelta(microseconds=micros)
    except OverflowError:
        return None
    if dt.year < 1950 or dt.year > 2100:
        return None
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def is_vms_backup(data: Union[bytes, bytearray, memoryview]) -> bool:
    """Return True when ``data`` begins with a valid OpenVMS BACKUP BBH header."""
    if len(data) < MIN_BLOCK_SIZE:
        return False
    bbh_size, opsys, subsys, applic, seq_num = struct.unpack_from("<HHHHI", data, 0)
    if bbh_size != BBH_HEADER_SIZE:
        return False
    if opsys not in OPSYS_NAMES:
        return False
    if subsys != 1 or applic != 1 or seq_num < 1:
        return False
    block_size = struct.unpack_from("<I", data, 0x28)[0]
    if block_size < MIN_BLOCK_SIZE or block_size > MAX_BLOCK_SIZE or (block_size % 512) != 0:
        return False
    return True


def compute_block_crc32(block: Union[bytes, bytearray, memoryview]) -> int:
    """Compute the OpenVMS BACKUP 32-bit block CRC (``bbh$l_crc``).

    OpenVMS BACKUP computes IEEE 802.3 / AUTODIN-II CRC-32 across the full
    save-set block with ``bbh$l_crc`` (``+0x24..0x27``) and ``bbh$w_checksum``
    (``+0xfe..0xff``) zeroed.
    """
    if len(block) < BBH_HEADER_SIZE:
        raise VmsBackupError("Block shorter than 256-byte BBH header")
    mv = memoryview(block)
    crc = zlib.crc32(mv[:0x24])
    crc = zlib.crc32(b"\x00\x00\x00\x00", crc)
    crc = zlib.crc32(mv[0x28:0xFE], crc)
    crc = zlib.crc32(b"\x00\x00", crc)
    crc = zlib.crc32(mv[0x100:], crc)
    return crc & 0xFFFFFFFF


@dataclass(frozen=True)
class VmsFatRecordAttr:
    """Decoded 32-byte OpenVMS ``FAT`` record-attribute descriptor."""

    rtype: int
    fileorg: int
    rattrib: int
    rsize: int
    hiblk: int
    efblk: int
    ffbyte: int
    maxrec: int

    @property
    def rtype_name(self) -> str:
        return FAT_RTYPES.get(self.rtype, f"TYPE_{self.rtype}")

    def logical_byte_size(self, raw_vbn_size: int) -> int:
        """Compute exact logical EOF byte length from ``(efblk, ffbyte)``."""
        if self.efblk > 0:
            computed = (self.efblk - 1) * 512 + self.ffbyte
            if 0 <= computed <= raw_vbn_size:
                return computed
        return raw_vbn_size

    def to_dict(self) -> dict:
        return {
            "rtype": self.rtype,
            "rtype_name": self.rtype_name,
            "fileorg": self.fileorg,
            "rattrib": self.rattrib,
            "rsize": self.rsize,
            "hiblk": self.hiblk,
            "efblk": self.efblk,
            "ffbyte": self.ffbyte,
            "maxrec": self.maxrec,
        }


def parse_fat_record_attr(raw: bytes) -> Optional[VmsFatRecordAttr]:
    """Parse a 32-byte OpenVMS ``FAT`` descriptor (PDP-11 mixed-endian longwords)."""
    if len(raw) < 16:
        return None
    b0, rattrib, rsize = struct.unpack_from("<BBH", raw, 0)
    rtype = b0 & 0x0F
    fileorg = (b0 >> 4) & 0x0F
    hi_hi, hi_lo, ef_hi, ef_lo, ffbyte = struct.unpack_from("<HHHHH", raw, 4)
    hiblk = (hi_hi << 16) | hi_lo
    efblk = (ef_hi << 16) | ef_lo
    maxrec = struct.unpack_from("<H", raw, 16)[0] if len(raw) >= 18 else 0
    return VmsFatRecordAttr(
        rtype=rtype,
        fileorg=fileorg,
        rattrib=rattrib,
        rsize=rsize,
        hiblk=hiblk,
        efblk=efblk,
        ffbyte=ffbyte,
        maxrec=maxrec,
    )


def vms_path_to_relpath(vms_name: str) -> str:
    """Convert an OpenVMS specification ``DEV:[DIR.SUB]FILE.EXT;1`` to safe POSIX path."""
    cleaned = vms_name.strip().rstrip("\x00")
    if ":" in cleaned:
        _, cleaned = cleaned.split(":", 1)
    dir_part = ""
    file_part = cleaned
    if "[" in cleaned and "]" in cleaned:
        d0 = cleaned.index("[")
        d1 = cleaned.index("]", d0)
        dir_part = cleaned[d0 + 1 : d1]
        file_part = cleaned[d1 + 1 :]
    elif "<" in cleaned and ">" in cleaned:
        d0 = cleaned.index("<")
        d1 = cleaned.index(">", d0)
        dir_part = cleaned[d0 + 1 : d1]
        file_part = cleaned[d1 + 1 :]

    if ";" in file_part:
        file_part = file_part.split(";", 1)[0]
    file_part = file_part.strip()
    if file_part.endswith(".") and file_part != ".":
        file_part = file_part[:-1]

    parts: list[str] = []
    if dir_part:
        raw_segs = dir_part.split(".")
        for seg in raw_segs:
            seg = seg.strip()
            if not seg or seg in (".", "..") or set(seg) == {"-"}:
                raise VmsBackupError(f"Unsafe directory segment in VMS path: {vms_name!r}")
            if seg == "000000":
                continue
            if "/" in seg or "\\" in seg:
                raise VmsBackupError(f"Invalid separator in VMS directory: {vms_name!r}")
            parts.append(seg)
    if not file_part or file_part in (".", "..") or "/" in file_part or "\\" in file_part:
        raise VmsBackupError(f"Invalid filename in VMS path: {vms_name!r}")
    parts.append(file_part)
    return "/".join(parts)


@dataclass(frozen=True)
class VmsBackupSummary:
    """Save-set summary metadata decoded from ``BRH_RTYPE_SUMMARY``."""

    saveset_name: str
    command: str
    username: str
    date_iso: Optional[str]
    opsys_code: int
    opsys_name: str
    sysver: str
    nodename: str
    device: str
    backup_version: str
    block_size: int

    def to_dict(self) -> dict:
        return {
            "saveset_name": self.saveset_name,
            "command": self.command,
            "username": self.username,
            "date_iso": self.date_iso,
            "opsys_code": self.opsys_code,
            "opsys_name": self.opsys_name,
            "sysver": self.sysver,
            "nodename": self.nodename,
            "device": self.device,
            "backup_version": self.backup_version,
            "block_size": self.block_size,
        }


@dataclass(frozen=True)
class VmsBackupMember:
    """Metadata and byte location for one file inside an OpenVMS BACKUP save set."""

    index: int
    vms_path: str
    rel_path: str
    allocated_blocks: int
    raw_vbn_size: int
    logical_size: int
    created_iso: Optional[str]
    revised_iso: Optional[str]
    revision: int
    uic: Optional[tuple[int, int]]
    record_attr: Optional[VmsFatRecordAttr]
    data_chunks: tuple[tuple[int, int], ...]

    @property
    def is_directory(self) -> bool:
        base = self.rel_path.rsplit("/", 1)[-1].upper()
        return base.endswith(".DIR")

    def to_dict(self) -> dict:
        return {
            "index": self.index,
            "vms_path": self.vms_path,
            "rel_path": self.rel_path,
            "is_directory": self.is_directory,
            "allocated_blocks": self.allocated_blocks,
            "raw_vbn_size": self.raw_vbn_size,
            "logical_size": self.logical_size,
            "created_iso": self.created_iso,
            "revised_iso": self.revised_iso,
            "revision": self.revision,
            "uic": list(self.uic) if self.uic else None,
            "record_attr": self.record_attr.to_dict() if self.record_attr else None,
            "chunk_count": len(self.data_chunks),
        }


@dataclass(frozen=True)
class VmsBackupSaveSet:
    """Parsed OpenVMS BACKUP save set."""

    path: str
    file_size: int
    block_size: int
    block_count: int
    opsys_code: int
    opsys_name: str
    header_saveset_name: str
    crc_enabled_blocks: int
    crc_verified_blocks: int
    crc_failed_blocks: int
    summary: Optional[VmsBackupSummary]
    members: tuple[VmsBackupMember, ...]
    _raw: bytes

    def read_member(self, member: Union[int, str, VmsBackupMember], *, trim_eof: bool = True) -> bytes:
        """Reconstruct a member's byte stream without modifying the save set."""
        target = self._resolve_member(member)
        out = bytearray()
        for off, length in target.data_chunks:
            out.extend(self._raw[off : off + length])
        if trim_eof and target.logical_size < len(out):
            return bytes(out[: target.logical_size])
        return bytes(out)

    def _resolve_member(self, key: Union[int, str, VmsBackupMember]) -> VmsBackupMember:
        if isinstance(key, VmsBackupMember):
            return key
        if isinstance(key, int):
            if 0 <= key < len(self.members):
                return self.members[key]
            raise KeyError(f"Member index out of range: {key}")
        norm = key.strip()
        for item in self.members:
            if item.vms_path == norm or item.rel_path == norm or item.rel_path.upper() == norm.upper():
                return item
        raise KeyError(f"Member not found: {key!r}")

    def to_dict(self) -> dict:
        return {
            "path": self.path,
            "file_size": self.file_size,
            "block_size": self.block_size,
            "block_count": self.block_count,
            "opsys_code": self.opsys_code,
            "opsys_name": self.opsys_name,
            "header_saveset_name": self.header_saveset_name,
            "crc_enabled_blocks": self.crc_enabled_blocks,
            "crc_verified_blocks": self.crc_verified_blocks,
            "crc_failed_blocks": self.crc_failed_blocks,
            "crc_all_valid": self.crc_failed_blocks == 0,
            "summary": self.summary.to_dict() if self.summary else None,
            "member_count": len(self.members),
            "members": [m.to_dict() for m in self.members],
        }


def _iter_bsa_items(buf: bytes, start: int, end: int) -> Iterator[tuple[int, bytes]]:
    if start + 2 > end:
        return
    # Skip 2-byte BSA record format header (0x01, 0x01)
    pos = start + 2
    while pos + 4 <= end:
        isize, itype = struct.unpack_from("<HH", buf, pos)
        pos += 4
        if isize == 0 and itype == 0:
            break
        if pos + isize > end:
            break
        yield itype, buf[pos : pos + isize]
        pos += isize


def _decode_ascii(raw: bytes) -> str:
    return raw.rstrip(b"\x00").decode("latin-1", errors="replace").strip()


def parse_vms_backup(
    data: bytes,
    path: str = "<memory>",
    *,
    verify_crc: bool = True,
    strict_crc: bool = True,
    max_files: int = DEFAULT_MAX_FILES,
) -> VmsBackupSaveSet:
    """Parse an OpenVMS BACKUP save set from bytes."""
    if not is_vms_backup(data):
        raise VmsBackupError(f"{path}: invalid OpenVMS BACKUP BBH signature")

    _, opsys, _, _, _ = struct.unpack_from("<HHHHI", data, 0)
    block_size = struct.unpack_from("<I", data, 0x28)[0]
    if len(data) < block_size:
        raise VmsBackupError(f"{path}: truncated first block ({len(data)} < {block_size})")

    ssname_len = data[0x30]
    hdr_ssname = ""
    if 0 < ssname_len <= 31:
        hdr_ssname = _decode_ascii(data[0x31 : 0x31 + ssname_len])

    block_count = len(data) // block_size
    crc_enabled = 0
    crc_verified = 0
    crc_failed = 0
    summary: Optional[VmsBackupSummary] = None
    members: list[VmsBackupMember] = []

    cur_meta: Optional[dict] = None
    cur_chunks: list[tuple[int, int]] = []
    cur_raw_size = 0

    def flush_current() -> None:
        nonlocal cur_meta, cur_chunks, cur_raw_size
        if cur_meta is None:
            return
        if len(members) >= max_files:
            raise VmsBackupError(f"{path}: member count exceeds limit ({max_files})")
        fat: Optional[VmsFatRecordAttr] = cur_meta["record_attr"]
        logical = fat.logical_byte_size(cur_raw_size) if fat is not None else cur_raw_size
        members.append(
            VmsBackupMember(
                index=len(members),
                vms_path=cur_meta["vms_path"],
                rel_path=cur_meta["rel_path"],
                allocated_blocks=cur_meta["allocated_blocks"],
                raw_vbn_size=cur_raw_size,
                logical_size=logical,
                created_iso=cur_meta["created_iso"],
                revised_iso=cur_meta["revised_iso"],
                revision=cur_meta["revision"],
                uic=cur_meta["uic"],
                record_attr=fat,
                data_chunks=tuple(cur_chunks),
            )
        )
        cur_meta = None
        cur_chunks = []
        cur_raw_size = 0

    for bi in range(block_count):
        boff = bi * block_size
        bend = boff + block_size
        bbh_size = struct.unpack_from("<H", data, boff)[0]
        if bbh_size == 0:
            # Zero-padded trailing tape block
            continue
        if bbh_size != BBH_HEADER_SIZE:
            raise VmsBackupError(f"{path}: block {bi} invalid BBH size {bbh_size}")

        b_applic = struct.unpack_from("<H", data, boff + 0x06)[0]
        b_blocksize = struct.unpack_from("<I", data, boff + 0x28)[0]
        if b_applic == 1 and b_blocksize != block_size:
            raise VmsBackupError(
                f"{path}: block {bi} blocksize mismatch ({b_blocksize} != {block_size})"
            )
        if b_applic != 1 and b_blocksize not in (block_size, 0):
            raise VmsBackupError(
                f"{path}: block {bi} parity blocksize mismatch ({b_blocksize} != {block_size})"
            )

        b_flags = struct.unpack_from("<I", data, boff + 0x2C)[0]
        nocrc = bool(b_flags & 1)
        if verify_crc and not nocrc:
            crc_enabled += 1
            want_crc = struct.unpack_from("<I", data, boff + 0x24)[0]
            got_crc = compute_block_crc32(memoryview(data)[boff:bend])
            if got_crc == want_crc:
                crc_verified += 1
            else:
                crc_failed += 1
                if strict_crc:
                    raise VmsBackupError(
                        f"{path}: block {bi} CRC-32 mismatch (got 0x{got_crc:08x}, expected 0x{want_crc:08x})"
                    )

        # OpenVMS BACKUP /GROUP_SIZE writes XOR redundancy parity blocks with bbh$w_applic == 2
        if b_applic != 1:
            continue

        pos = boff + BBH_HEADER_SIZE
        while pos + BRH_HEADER_SIZE <= bend:
            rsize, rtype, rflags = struct.unpack_from("<HHH", data, pos)
            rec_start = pos + BRH_HEADER_SIZE
            rec_end = rec_start + rsize
            if rec_end > bend:
                raise VmsBackupError(
                    f"{path}: block {bi} BRH record overflows block ({rec_end} > {bend})"
                )
            if rtype == BRH_RTYPE_NULL:
                if rsize == 0:
                    break
                pos = rec_end
                continue

            # Ignore bad/duplicate tape blocks flagged with BRH$M_BADDATA
            if rflags & 0x0001:
                pos = rec_end
                continue

            if rtype == BRH_RTYPE_SUMMARY and summary is None:
                s_map: dict[int, bytes] = {}
                for itype, ival in _iter_bsa_items(data, rec_start, rec_end):
                    s_map[itype] = ival
                s_opsys = (
                    struct.unpack_from("<H", s_map[BSA_OPSYS], 0)[0]
                    if len(s_map.get(BSA_OPSYS, b"")) >= 2
                    else opsys
                )
                s_bsize = (
                    struct.unpack_from("<I", s_map[BSA_BLOCKSIZE], 0)[0]
                    if len(s_map.get(BSA_BLOCKSIZE, b"")) >= 4
                    else block_size
                )
                s_ticks = (
                    struct.unpack_from("<Q", s_map[BSA_DATE], 0)[0]
                    if len(s_map.get(BSA_DATE, b"")) >= 8
                    else 0
                )
                summary = VmsBackupSummary(
                    saveset_name=_decode_ascii(s_map.get(BSA_SSNAME, b"")) or hdr_ssname,
                    command=_decode_ascii(s_map.get(BSA_COMMAND, b"")),
                    username=_decode_ascii(s_map.get(BSA_USERNAME, b"")),
                    date_iso=vms_time_to_iso(s_ticks),
                    opsys_code=s_opsys,
                    opsys_name=OPSYS_NAMES.get(s_opsys, f"0x{s_opsys:04x}"),
                    sysver=_decode_ascii(s_map.get(BSA_SYSVER, b"")),
                    nodename=_decode_ascii(s_map.get(BSA_NODENAME, b"")),
                    device=_decode_ascii(s_map.get(BSA_DRIVEID, b"")),
                    backup_version=_decode_ascii(s_map.get(BSA_BACKVER, b"")),
                    block_size=s_bsize,
                )
            elif rtype == BRH_RTYPE_FILE:
                flush_current()
                f_map: dict[int, bytes] = {}
                for itype, ival in _iter_bsa_items(data, rec_start, rec_end):
                    f_map[itype] = ival
                vms_name = _decode_ascii(f_map.get(BSA_FILENAME, b""))
                if vms_name:
                    rel_path = vms_path_to_relpath(vms_name)
                    alloc_blocks = (
                        struct.unpack_from("<I", f_map[BSA_FILESIZE], 0)[0]
                        if len(f_map.get(BSA_FILESIZE, b"")) >= 4
                        else 0
                    )
                    uic_raw = f_map.get(BSA_UIC, b"")
                    uic = (
                        struct.unpack_from("<HH", uic_raw, 0)
                        if len(uic_raw) >= 4
                        else None
                    )
                    rev = (
                        struct.unpack_from("<H", f_map[BSA_REVISION], 0)[0]
                        if len(f_map.get(BSA_REVISION, b"")) >= 2
                        else 0
                    )
                    cre_ticks = (
                        struct.unpack_from("<Q", f_map[BSA_CREDATE], 0)[0]
                        if len(f_map.get(BSA_CREDATE, b"")) >= 8
                        else 0
                    )
                    rev_ticks = (
                        struct.unpack_from("<Q", f_map[BSA_REVDATE], 0)[0]
                        if len(f_map.get(BSA_REVDATE, b"")) >= 8
                        else 0
                    )
                    fat = parse_fat_record_attr(f_map.get(BSA_RECATTR, b""))
                    cur_meta = {
                        "vms_path": vms_name,
                        "rel_path": rel_path,
                        "allocated_blocks": alloc_blocks,
                        "created_iso": vms_time_to_iso(cre_ticks),
                        "revised_iso": vms_time_to_iso(rev_ticks),
                        "revision": rev,
                        "uic": uic,
                        "record_attr": fat,
                    }
            elif rtype == BRH_RTYPE_VBN and cur_meta is not None and rsize > 0:
                cur_chunks.append((rec_start, rsize))
                cur_raw_size += rsize

            pos = rec_end

    flush_current()
    return VmsBackupSaveSet(
        path=path,
        file_size=len(data),
        block_size=block_size,
        block_count=block_count,
        opsys_code=opsys,
        opsys_name=OPSYS_NAMES.get(opsys, f"0x{opsys:04x}"),
        header_saveset_name=hdr_ssname,
        crc_enabled_blocks=crc_enabled,
        crc_verified_blocks=crc_verified,
        crc_failed_blocks=crc_failed,
        summary=summary,
        members=tuple(members),
        _raw=data,
    )


def read_vms_backup(
    path: Union[str, Path],
    *,
    verify_crc: bool = True,
    strict_crc: bool = True,
    max_files: int = DEFAULT_MAX_FILES,
) -> VmsBackupSaveSet:
    """Read and parse an OpenVMS BACKUP save set from disk."""
    p = Path(path)
    return parse_vms_backup(
        p.read_bytes(),
        str(p),
        verify_crc=verify_crc,
        strict_crc=strict_crc,
        max_files=max_files,
    )


def _ensure_no_symlink_ancestors(root: Path, target: Path) -> None:
    if root.is_symlink():
        raise VmsBackupError(f"Refusing to extract into symlink root: {root}")
    rel = target.relative_to(root)
    cur = root
    for part in rel.parts:
        cur = cur / part
        if cur.is_symlink():
            raise VmsBackupError(f"Refusing to traverse symlink during extraction: {cur}")


def extract_vms_backup(
    saveset: Union[str, Path, VmsBackupSaveSet],
    output_dir: Union[str, Path],
    *,
    overwrite: bool = False,
    skip_directories: bool = True,
    trim_eof: bool = True,
    max_output: int = DEFAULT_MAX_OUTPUT,
    max_files: int = DEFAULT_MAX_FILES,
) -> list[dict]:
    """Safely extract members from an OpenVMS BACKUP save set."""
    ss = saveset if isinstance(saveset, VmsBackupSaveSet) else read_vms_backup(saveset, max_files=max_files)
    out_root = Path(output_dir)
    if out_root.exists() and out_root.is_symlink():
        raise VmsBackupError(f"Output directory is a symlink: {out_root}")
    out_root.mkdir(parents=True, exist_ok=True)
    resolved_root = out_root.resolve()

    extracted: list[dict] = []
    seen_dests: set[Path] = set()
    total_written = 0
    for member in ss.members:
        if len(extracted) >= max_files:
            raise VmsBackupError(f"Extraction file count exceeds limit ({max_files})")
        if skip_directories and member.is_directory:
            continue

        rel_out = member.rel_path
        dest = out_root / rel_out
        if dest in seen_dests:
            rel_out = f"{member.rel_path}.__gen{member.index}"
            dest = out_root / rel_out
        _ensure_no_symlink_ancestors(out_root, dest)
        resolved_dest = dest.parent.resolve() / dest.name
        if not str(resolved_dest).startswith(str(resolved_root) + os.sep):
            raise VmsBackupError(f"Path traversal blocked for member: {member.vms_path!r}")
        if dest.exists() and not overwrite:
            raise VmsBackupError(f"Refusing to overwrite existing file: {dest}")
        seen_dests.add(dest)

        payload = ss.read_member(member, trim_eof=trim_eof)
        total_written += len(payload)
        if total_written > max_output:
            raise VmsBackupError(
                f"Extracted byte budget exceeded ({total_written} > {max_output})"
            )

        dest.parent.mkdir(parents=True, exist_ok=True)
        _ensure_no_symlink_ancestors(out_root, dest)
        dest.write_bytes(payload)
        extracted.append(
            {
                "index": member.index,
                "vms_path": member.vms_path,
                "rel_path": rel_out,
                "output_path": str(dest),
                "size_bytes": len(payload),
            }
        )
    return extracted
