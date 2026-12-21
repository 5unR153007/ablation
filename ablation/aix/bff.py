"""Pure-stdlib structural AIX BFF (backup-by-name / installp) parser and extractor.

Parses AIX ``dumprestor.h`` by-name backup streams (``FS_VOLUME = 0``,
``FS_NAME = 3``, ``FS_NAME_X = 11``, ``FS_END = 7``; ``MAGIC = 60011``
uncompressed and ``PACKED_MAGIC = 60012`` Unix ``pack(1)`` right-leaf canonical
Huffman compressed), including extended ``FS_NAME_X`` ACL/PCL security trailers,
exact member paths, POSIX modes, timestamps, ``lpp_name`` package headers, and
traversal-, symlink-, overwrite-, and zip-bomb-safe member extraction.
"""
from __future__ import annotations

import hashlib
import os
import stat
import struct
from dataclasses import dataclass, field
from pathlib import Path
from typing import BinaryIO, Dict, List, Optional, Tuple, Union

BFF_MAGIC_UNPACKED = 60011  # 0xEA6B little-endian on tape
BFF_MAGIC_PACKED = 60012    # 0xEA6C little-endian on tape
FS_VOLUME = 0
FS_NAME = 3
FS_END = 7
FS_NAME_X = 11
DEFAULT_MAX_BFF_EXTRACT = 512 * 1024 * 1024
MAX_BFF_MEMBERS = 200_000


class AixBffError(ValueError):
    """Raised when an AIX BFF archive fails static structural validation."""


@dataclass(frozen=True)
class BffMember:
    """One filesystem member record parsed from an AIX BFF archive."""

    index: int
    path: str
    record_type: int
    packed: bool
    inode: int
    mode: int
    uid: int
    gid: int
    size: int
    disk_size: int
    atime: int
    mtime: int
    ctime: int
    header_offset: int
    data_offset: int
    data_length: int

    @property
    def file_type(self) -> str:
        ft = self.mode & 0xF000
        if ft == stat.S_IFREG:
            return "file"
        if ft == stat.S_IFDIR:
            return "dir"
        if ft == stat.S_IFLNK:
            return "symlink"
        if ft == stat.S_IFCHR:
            return "char"
        if ft == stat.S_IFBLK:
            return "block"
        if ft == stat.S_IFIFO:
            return "fifo"
        return f"mode_0x{ft:04x}"

    def to_dict(self) -> Dict[str, object]:
        return {
            "index": self.index,
            "path": self.path,
            "file_type": self.file_type,
            "mode": oct(self.mode),
            "uid": self.uid,
            "gid": self.gid,
            "inode": self.inode,
            "size": self.size,
            "disk_size": self.disk_size,
            "packed": self.packed,
            "mtime": self.mtime,
            "header_offset": f"0x{self.header_offset:x}",
            "data_offset": f"0x{self.data_offset:x}",
            "data_length": self.data_length,
        }


@dataclass
class AixBffArchive:
    """Parsed structural index of an AIX BFF installp archive."""

    source: str
    file_size: int
    volume_num: int
    volume_date: int
    fsname: str
    label: str
    host: str
    clean_fs_end: bool
    end_offset: int
    members: List[BffMember] = field(default_factory=list)
    lpp_name_preview: str = ""

    def get_member(self, path: str) -> Optional[BffMember]:
        norm = path.lstrip("./")
        for m in self.members:
            if m.path == path or m.path.lstrip("./") == norm:
                return m
        return None

    def summary(self) -> Dict[str, object]:
        reg = sum(1 for m in self.members if m.file_type == "file")
        dirs = sum(1 for m in self.members if m.file_type == "dir")
        packed = sum(1 for m in self.members if m.packed and m.file_type == "file")
        total_uncomp = sum(m.size for m in self.members if m.file_type == "file")
        total_comp = sum(m.data_length for m in self.members if m.file_type == "file")
        return {
            "member_count": len(self.members),
            "regular_files": reg,
            "directories": dirs,
            "packed_files": packed,
            "unpacked_files": reg - packed,
            "total_uncompressed_bytes": total_uncomp,
            "total_on_tape_bytes": total_comp,
        }

    def to_dict(self, *, include_members: bool = True) -> Dict[str, object]:
        out: Dict[str, object] = {
            "source": self.source,
            "format": "aix_bff_byname",
            "file_size": self.file_size,
            "volume_num": self.volume_num,
            "volume_date": self.volume_date,
            "fsname": self.fsname,
            "label": self.label,
            "host": self.host,
            "clean_fs_end": self.clean_fs_end,
            "end_offset": f"0x{self.end_offset:x}",
            "summary": self.summary(),
        }
        if self.lpp_name_preview:
            out["lpp_name_preview"] = self.lpp_name_preview
        if include_members:
            out["members"] = [m.to_dict() for m in self.members]
        return out


def is_aix_bff(data: bytes) -> bool:
    """Return True if *data* begins with an AIX backup-by-name volume/file header."""
    if len(data) < 16:
        return False
    rlen = data[0]
    rtype = data[1]
    rmagic = struct.unpack_from("<H", data, 2)[0]
    return rlen >= 1 and rtype in (FS_VOLUME, FS_NAME, FS_NAME_X) and rmagic in (
        BFF_MAGIC_UNPACKED,
        BFF_MAGIC_PACKED,
    )


def unpack_bff_huffman(
    data: bytes,
    expected_size: int,
    *,
    max_output: int = DEFAULT_MAX_BFF_EXTRACT,
) -> bytes:
    """Decompress an AIX BFF ``PACKED_MAGIC`` (60012) Unix ``pack(1)`` Huffman stream."""
    if expected_size == 0:
        return b""
    if expected_size > max_output:
        raise AixBffError(
            f"Huffman expected_size {expected_size} exceeds max_output {max_output}"
        )
    if not data:
        raise AixBffError("Empty packed Huffman payload")

    max_len = data[0]
    if max_len < 1 or max_len > 25 or 1 + max_len > len(data):
        raise AixBffError(f"Invalid pack(1) Huffman tree depth {max_len}")

    counts = list(data[1 : 1 + max_len])
    counts[-1] += 2  # Unix pack(1) encodes count[max_len] - 2 to account for EOF leaf
    total_leaves = sum(counts)
    pos = 1 + max_len
    if total_leaves < 2 or total_leaves > 257 or pos + total_leaves - 1 > len(data):
        raise AixBffError(f"Truncated or invalid pack(1) Huffman leaf table (leaves={total_leaves})")

    leaf_bytes = list(data[pos : pos + total_leaves - 1])
    pos += total_leaves - 1

    # Compute node count per level bottom-up; pack(1) places leaves on the right (higher codes)
    n_nodes = [0] * (max_len + 2)
    for lv in range(max_len, 0, -1):
        n_nodes[lv] = counts[lv - 1] + (n_nodes[lv + 1] // 2)
    if n_nodes[1] != 2:
        raise AixBffError(f"Invalid Huffman tree root branching factor {n_nodes[1]}")

    table: Dict[Tuple[int, int], int] = {}
    li = 0
    for lv in range(1, max_len + 1):
        cnt = counts[lv - 1]
        internal = n_nodes[lv] - cnt
        if internal < 0:
            raise AixBffError(f"Invalid Huffman internal node count at level {lv}")
        for k in range(cnt):
            sym = -1 if (lv == max_len and li == total_leaves - 1) else leaf_bytes[li]
            table[(lv, internal + k)] = sym
            li += 1

    out = bytearray()
    cur_code = 0
    cur_bits = 0
    hit_eof = False
    for b in data[pos:]:
        for shift in range(7, -1, -1):
            cur_code = (cur_code << 1) | ((b >> shift) & 1)
            cur_bits += 1
            sym = table.get((cur_bits, cur_code))
            if sym is not None:
                if sym == -1:
                    hit_eof = True
                    break
                out.append(sym)
                if len(out) > expected_size:
                    raise AixBffError(
                        f"Huffman stream overflowed expected_size ({expected_size} bytes)"
                    )
                cur_code = 0
                cur_bits = 0
            elif cur_bits > max_len:
                raise AixBffError("Invalid Huffman codeword encountered while unpacking")
        if hit_eof:
            break

    if not hit_eof or len(out) != expected_size:
        raise AixBffError(
            f"Huffman stream length mismatch (got {len(out)}, expected {expected_size}, eof={hit_eof})"
        )
    return bytes(out)


def parse_aix_bff_stream(
    fh: BinaryIO,
    file_size: int,
    *,
    source: str = "<stream>",
) -> AixBffArchive:
    """Parse an AIX BFF archive structurally from a seekable binary stream."""
    if file_size < 16:
        raise AixBffError(f"{source}: input too short ({file_size} bytes) for AIX BFF")

    pos = 0
    vol_num = 1
    vol_date = 0
    fsname = ""
    label = ""
    host = ""
    clean_end = False
    members: List[BffMember] = []
    lpp_preview = ""

    while pos + 8 <= file_size and len(members) < MAX_BFF_MEMBERS:
        fh.seek(pos)
        prefix = fh.read(8)
        if len(prefix) < 8:
            break
        rlen = prefix[0]
        rtype = prefix[1]
        rmagic = struct.unpack_from("<H", prefix, 2)[0]
        if rlen == 0 or rmagic not in (BFF_MAGIC_UNPACKED, BFF_MAGIC_PACKED):
            if pos == 0:
                raise AixBffError(
                    f"{source}: invalid AIX BFF magic 0x{rmagic:04x} (expected 60011 or 60012)"
                )
            break

        hdr_bytes = rlen * 8
        if pos + hdr_bytes > file_size:
            break
        fh.seek(pos)
        hdr = fh.read(hdr_bytes)

        if rtype == FS_VOLUME and hdr_bytes >= 68:
            vol_num = struct.unpack_from("<H", hdr, 6)[0]
            vol_date = struct.unpack_from("<I", hdr, 8)[0]
            fsname = hdr[20:36].split(b"\x00", 1)[0].decode("ascii", errors="replace")
            label = hdr[36:52].split(b"\x00", 1)[0].decode("ascii", errors="replace")
            host = hdr[52:68].split(b"\x00", 1)[0].decode("ascii", errors="replace")
            pos += hdr_bytes
            continue

        if rtype == FS_END:
            clean_end = True
            pos += hdr_bytes
            break

        if rtype in (FS_NAME, FS_NAME_X) and hdr_bytes >= 64:
            ino = struct.unpack_from("<I", hdr, 8)[0]
            mode = struct.unpack_from("<I", hdr, 12)[0]
            uid = struct.unpack_from("<I", hdr, 16)[0]
            gid = struct.unpack_from("<I", hdr, 20)[0]
            size = struct.unpack_from("<I", hdr, 24)[0]
            atime = struct.unpack_from("<I", hdr, 28)[0]
            mtime = struct.unpack_from("<I", hdr, 32)[0]
            ctime = struct.unpack_from("<I", hdr, 36)[0]
            dsize = struct.unpack_from("<I", hdr, 56)[0]
            name = hdr[64:].split(b"\x00", 1)[0].decode("ascii", errors="replace")

            ftype = mode & 0xF000
            data_off = pos + hdr_bytes
            if rtype == FS_NAME_X and ftype != stat.S_IFLNK:
                if data_off + 12 > file_size:
                    break
                fh.seek(data_off)
                sec_ug = fh.read(8)
                uid, gid = struct.unpack_from("<II", sec_ug, 0)
                data_off += 8
                # Skip ACL block then PCL block (each length-prefixed, 8-byte aligned)
                for _ in range(2):
                    if data_off + 4 > file_size:
                        break
                    fh.seek(data_off)
                    blk_len = struct.unpack_from("<I", fh.read(4), 0)[0]
                    if blk_len < 4 or data_off + ((blk_len + 7) & ~7) > file_size:
                        raise AixBffError(
                            f"{source}: invalid FS_NAME_X ACL/PCL length {blk_len} at 0x{data_off:x}"
                        )
                    data_off += (blk_len + 7) & ~7

            packed = rmagic == BFF_MAGIC_PACKED
            if ftype in (stat.S_IFREG, stat.S_IFLNK):
                data_len = dsize if packed else size
            else:
                data_len = 0

            if data_off + data_len > file_size:
                raise AixBffError(
                    f"{source}: member {name!r} data bounds exceed file size ({data_off}+{data_len} > {file_size})"
                )

            member = BffMember(
                index=len(members),
                path=name,
                record_type=rtype,
                packed=packed,
                inode=ino,
                mode=mode,
                uid=uid,
                gid=gid,
                size=size,
                disk_size=dsize,
                atime=atime,
                mtime=mtime,
                ctime=ctime,
                header_offset=pos,
                data_offset=data_off,
                data_length=data_len,
            )
            members.append(member)

            if not lpp_preview and name.lstrip("./") == "lpp_name" and ftype == stat.S_IFREG and size <= 1 << 20:
                fh.seek(data_off)
                raw = fh.read(data_len)
                try:
                    decoded = unpack_bff_huffman(raw, size) if packed else raw
                    lpp_preview = "\n".join(
                        decoded.decode("ascii", errors="replace").splitlines()[:6]
                    )
                except AixBffError:
                    pass

            pos = data_off + ((data_len + 7) & ~7)
            continue

        pos += hdr_bytes

    return AixBffArchive(
        source=source,
        file_size=file_size,
        volume_num=vol_num,
        volume_date=vol_date,
        fsname=fsname,
        label=label,
        host=host,
        clean_fs_end=clean_end,
        end_offset=pos,
        members=members,
        lpp_name_preview=lpp_preview,
    )


def open_aix_bff(path: Union[str, Path]) -> AixBffArchive:
    """Open and structurally parse an AIX BFF archive from *path*."""
    p = Path(path)
    if not p.is_file():
        raise AixBffError(f"Not a regular file: {p}")
    sz = p.stat().st_size
    with p.open("rb") as fh:
        return parse_aix_bff_stream(fh, sz, source=str(p))


def read_bff_member_bytes(path: Union[str, Path], member: BffMember) -> bytes:
    """Read and decompress (if packed) a single regular-file member from *path*."""
    if member.file_type != "file":
        return b""
    p = Path(path)
    with p.open("rb") as fh:
        fh.seek(member.data_offset)
        raw = fh.read(member.data_length)
    if len(raw) != member.data_length:
        raise AixBffError(f"{path}: truncated read for member {member.path!r}")
    return unpack_bff_huffman(raw, member.size) if member.packed else raw


def _safe_member_relpath(raw_path: str) -> Optional[Path]:
    text = raw_path.replace("\\", "/")
    while text.startswith("./"):
        text = text[2:]
    text = text.lstrip("/")
    if not text or text == ".":
        return None
    parts = [seg for seg in text.split("/") if seg and seg != "."]
    if not parts or any(seg == ".." for seg in parts):
        raise AixBffError(f"Unsafe traversal path in BFF archive: {raw_path!r}")
    return Path(*parts)


def extract_aix_bff(
    path: Union[str, Path],
    output_dir: Union[str, Path],
    *,
    overwrite: bool = False,
    max_total_bytes: int = DEFAULT_MAX_BFF_EXTRACT,
) -> List[Dict[str, object]]:
    """Safely extract regular files from an AIX BFF archive under *output_dir*."""
    p = Path(path)
    out_dir = Path(output_dir)
    if out_dir.is_symlink():
        raise AixBffError(f"Refusing to extract into symlink directory: {out_dir}")
    out_dir.mkdir(parents=True, exist_ok=True)
    root_real = os.path.realpath(str(out_dir))

    arc = open_aix_bff(p)
    extracted: List[Dict[str, object]] = []
    total_written = 0

    with p.open("rb") as fh:
        for m in arc.members:
            if m.file_type != "file":
                continue
            rel = _safe_member_relpath(m.path)
            if rel is None:
                continue
            dest = out_dir / rel
            # Guard every ancestor between out_dir and dest against symlink escapes
            cur = out_dir
            for part in rel.parts:
                cur = cur / part
                if cur.is_symlink():
                    raise AixBffError(f"Refusing to traverse symlink: {cur}")
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest_real = os.path.realpath(str(dest))
            if os.path.commonpath([root_real, dest_real]) != root_real:
                raise AixBffError(f"Path traversal blocked for {m.path!r}")
            if dest.exists() and not overwrite:
                raise AixBffError(f"Refusing to overwrite existing file: {dest}")
            if total_written + m.size > max_total_bytes:
                raise AixBffError(
                    f"Extraction ceiling exceeded ({total_written + m.size} > {max_total_bytes} bytes)"
                )

            fh.seek(m.data_offset)
            raw = fh.read(m.data_length)
            payload = unpack_bff_huffman(raw, m.size) if m.packed else raw
            dest.write_bytes(payload)
            total_written += len(payload)
            extracted.append(
                {
                    "archive_path": m.path,
                    "path": str(dest),
                    "size": len(payload),
                    "packed": m.packed,
                    "sha256": hashlib.sha256(payload).hexdigest(),
                }
            )
    return extracted
