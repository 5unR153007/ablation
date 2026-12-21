"""Pure-stdlib zero-mount static analyzer for .wic / .wic.gz MBR/GPT + FAT32 + ext2/ext3/ext4 disk images.

Designed for embedded Linux, PetaLinux, Yocto, and FPGA SoC SD-card images
(such as Xilinx Versal / ZynqMP ``petalinux-sdimage_*.wic.gz``).

Guarantees:
- Zero disk mounting (``disk_images_mounted=0``), zero root privileges, zero target execution.
- Streams gzipped ``.wic.gz`` images into an auto-cleaned sparse temporary file (skipping
  all-zero chunks via ``seek``), keeping real disk usage proportional to actual data (~2-4%
  of raw image size) while enabling O(1) random-access FAT32 and ext2/ext3/ext4 parsing.
- Full FAT32 BPB + cluster-chain + LFN (UTF-16LE long filename) directory traversal.
- Full ext2/ext3/ext4 superblock, 32/64-bit block group descriptor table, extent trees
  (depth 0..5, unwritten extents, sparse holes), legacy indirect blocks, fast & slow
  symlinks, and defensive rootfs posture auditing (zero raw password hashes emitted).
"""
from __future__ import annotations

import gzip
import hashlib
import io
import os
import stat
import struct
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import BinaryIO, Dict, Iterator, List, Optional, Sequence, Tuple, Union

MBR_SIG = 0xAA55
EXT_SUPER_MAGIC = 0xEF53
EXT4_EXT_MAGIC = 0xF30A
EXT4_EXTENTS_FL = 0x00080000
EXT4_INCOMPAT_FILETYPE = 0x0002
EXT4_INCOMPAT_EXTENTS = 0x0040
EXT4_INCOMPAT_64BIT = 0x0080

PART_TYPE_NAMES: Dict[int, str] = {
    0x01: "FAT12",
    0x04: "FAT16_SMALL",
    0x06: "FAT16",
    0x07: "NTFS_EXFAT",
    0x0B: "FAT32_CHS",
    0x0C: "FAT32_LBA",
    0x0E: "FAT16_LBA",
    0x82: "LINUX_SWAP",
    0x83: "LINUX_EXT",
    0xEE: "GPT_PROTECTIVE",
    0xEF: "EFI_SYSTEM",
}


class WicExt4Error(ValueError):
    """Raised on malformed MBR/GPT, FAT32, or ext2/ext3/ext4 image structures."""


@dataclass(frozen=True)
class PartitionEntry:
    index: int
    scheme: str  # "mbr" or "gpt"
    bootable: bool
    type_code: int
    type_name: str
    lba_start: int
    lba_count: int
    byte_offset: int
    byte_length: int
    name: str = ""

    def to_dict(self) -> Dict[str, object]:
        return {
            "index": self.index,
            "scheme": self.scheme,
            "bootable": self.bootable,
            "type_code": f"0x{self.type_code:02x}",
            "type_name": self.type_name,
            "lba_start": self.lba_start,
            "lba_count": self.lba_count,
            "byte_offset": self.byte_offset,
            "byte_length": self.byte_length,
            "name": self.name,
        }


@dataclass(frozen=True)
class FsNode:
    path: str
    name: str
    inode: int
    mode: int
    size: int
    uid: int = 0
    gid: int = 0
    mtime: int = 0
    is_dir: bool = False
    is_symlink: bool = False
    symlink_target: str = ""
    first_cluster: int = 0

    @property
    def is_reg(self) -> bool:
        return not self.is_dir and not self.is_symlink

    def to_dict(self) -> Dict[str, object]:
        d: Dict[str, object] = {
            "path": self.path,
            "inode": self.inode,
            "mode": oct(self.mode),
            "size": self.size,
            "uid": self.uid,
            "gid": self.gid,
            "is_dir": self.is_dir,
            "is_symlink": self.is_symlink,
        }
        if self.symlink_target:
            d["symlink_target"] = self.symlink_target
        return d


def _safe_rel(path: str) -> str:
    stack: List[str] = []
    for p in path.replace("\\", "/").split("/"):
        if not p or p == ".":
            continue
        if p == "..":
            if stack:
                stack.pop()
            continue
        stack.append(p)
    return "/" + "/".join(stack)


class Fat32Reader:
    """Pure-stdlib read-only FAT32 filesystem reader with LFN support."""

    def __init__(self, fh: BinaryIO, part_offset: int, part_length: int) -> None:
        self._fh = fh
        self.part_offset = part_offset
        self.part_length = part_length

        fh.seek(part_offset)
        bpb = fh.read(512)
        if len(bpb) < 512:
            raise WicExt4Error("FAT32 BPB truncated")
        self.bytes_per_sector, self.sectors_per_cluster, self.reserved_sectors, self.num_fats = struct.unpack_from(
            "<HBHB", bpb, 11
        )
        if self.bytes_per_sector not in (512, 1024, 2048, 4096) or self.sectors_per_cluster == 0:
            raise WicExt4Error(f"Invalid FAT32 BPB geometry: bps={self.bytes_per_sector}, spc={self.sectors_per_cluster}")
        self.root_entry_count = struct.unpack_from("<H", bpb, 17)[0]
        self.fat_size_16 = struct.unpack_from("<H", bpb, 22)[0]
        self.fat_size_32 = struct.unpack_from("<I", bpb, 36)[0]
        self.root_cluster = struct.unpack_from("<I", bpb, 44)[0]
        self.volume_label = bpb[71:82].decode("ascii", "replace").strip()
        self.fs_type = bpb[82:90].decode("ascii", "replace").strip()
        if self.fat_size_32 == 0 or self.root_cluster < 2:
            raise WicExt4Error(f"Not a valid FAT32 volume (fatsz32={self.fat_size_32}, root_clus={self.root_cluster})")

        self.cluster_size = self.bytes_per_sector * self.sectors_per_cluster
        self.fat_offset = self.part_offset + self.reserved_sectors * self.bytes_per_sector
        self.data_offset = self.fat_offset + self.num_fats * self.fat_size_32 * self.bytes_per_sector
        self._fat_cache: Dict[int, int] = {}

    def summary(self) -> Dict[str, object]:
        return {
            "fs_type": self.fs_type or "FAT32",
            "volume_label": self.volume_label,
            "bytes_per_sector": self.bytes_per_sector,
            "sectors_per_cluster": self.sectors_per_cluster,
            "cluster_size": self.cluster_size,
            "reserved_sectors": self.reserved_sectors,
            "num_fats": self.num_fats,
            "fat_size_32": self.fat_size_32,
            "root_cluster": self.root_cluster,
        }

    def _next_cluster(self, clus: int) -> int:
        if clus in self._fat_cache:
            return self._fat_cache[clus]
        off = self.fat_offset + clus * 4
        self._fh.seek(off)
        raw = self._fh.read(4)
        if len(raw) < 4:
            return 0x0FFFFFFF
        nxt = struct.unpack("<I", raw)[0] & 0x0FFFFFFF
        self._fat_cache[clus] = nxt
        return nxt

    def _cluster_chain(self, start_clus: int, max_clusters: int = 262_144) -> List[int]:
        if start_clus < 2:
            return []
        chain: List[int] = []
        seen = set()
        cur = start_clus
        while 2 <= cur < 0x0FFFFFF8 and len(chain) < max_clusters:
            if cur in seen:
                break
            seen.add(cur)
            chain.append(cur)
            cur = self._next_cluster(cur)
        return chain

    def read_cluster_chain(self, start_clus: int, max_bytes: Optional[int] = None) -> bytes:
        chain = self._cluster_chain(start_clus)
        out = bytearray()
        rem = max_bytes
        for c in chain:
            off = self.data_offset + (c - 2) * self.cluster_size
            self._fh.seek(off)
            want = self.cluster_size if rem is None else min(self.cluster_size, rem)
            if want <= 0:
                break
            out.extend(self._fh.read(want))
            if rem is not None:
                rem -= want
                if rem <= 0:
                    break
        return bytes(out)

    @staticmethod
    def _decode_lfn_part(entry: bytes) -> str:
        raw = entry[1:11] + entry[14:26] + entry[28:32]
        chars = raw.decode("utf-16-le", "replace")
        # Terminate at NUL or 0xFFFF padding
        out = []
        for ch in chars:
            if ch in ("\x00", "\uffff"):
                break
            out.append(ch)
        return "".join(out)

    @staticmethod
    def _decode_short_name(entry: bytes) -> str:
        base = entry[0:8].decode("ascii", "replace").rstrip(" ")
        ext = entry[8:11].decode("ascii", "replace").rstrip(" ")
        nt_flags = entry[12]
        if nt_flags & 0x08:
            base = base.lower()
        if nt_flags & 0x10:
            ext = ext.lower()
        return f"{base}.{ext}" if ext else base

    def list_dir(self, dir_cluster: Optional[int] = None, prefix: str = "") -> List[FsNode]:
        clus = self.root_cluster if dir_cluster is None else dir_cluster
        data = self.read_cluster_chain(clus, max_bytes=16 * 1024 * 1024)
        nodes: List[FsNode] = []
        lfn_parts: List[str] = []
        for off in range(0, len(data) - 31, 32):
            ent = data[off : off + 32]
            first = ent[0]
            if first == 0x00:
                break
            if first == 0xE5:
                lfn_parts.clear()
                continue
            attr = ent[11]
            if attr == 0x0F:
                lfn_parts.append(self._decode_lfn_part(ent))
                continue
            if attr & 0x08:  # volume label
                lfn_parts.clear()
                continue
            if lfn_parts:
                name = "".join(reversed(lfn_parts))
                lfn_parts.clear()
            else:
                name = self._decode_short_name(ent)
            if name in (".", "..", ""):
                continue
            clus_hi = struct.unpack_from("<H", ent, 20)[0]
            clus_lo = struct.unpack_from("<H", ent, 26)[0]
            first_clus = (clus_hi << 16) | clus_lo
            fsize = struct.unpack_from("<I", ent, 28)[0]
            is_dir = bool(attr & 0x10)
            full_path = _safe_rel(f"{prefix}/{name}")
            nodes.append(
                FsNode(
                    path=full_path,
                    name=name,
                    inode=first_clus,
                    mode=stat.S_IFDIR | 0o755 if is_dir else stat.S_IFREG | 0o644,
                    size=0 if is_dir else fsize,
                    is_dir=is_dir,
                    first_cluster=first_clus,
                )
            )
        return nodes

    def walk(self, max_entries: int = 10_000) -> List[FsNode]:
        all_nodes: List[FsNode] = []
        queue: List[Tuple[int, str]] = [(self.root_cluster, "")]
        seen_clus = {self.root_cluster}
        while queue and len(all_nodes) < max_entries:
            clus, prefix = queue.pop(0)
            for node in self.list_dir(clus, prefix=prefix):
                all_nodes.append(node)
                if node.is_dir and node.first_cluster >= 2 and node.first_cluster not in seen_clus:
                    seen_clus.add(node.first_cluster)
                    queue.append((node.first_cluster, node.path))
                if len(all_nodes) >= max_entries:
                    break
        return all_nodes

    def read_node(self, node: FsNode, max_bytes: int = 128 * 1024 * 1024) -> bytes:
        if node.is_dir:
            return b""
        want = min(node.size, max_bytes)
        if want == 0:
            return b""
        return self.read_cluster_chain(node.first_cluster, max_bytes=want)

    def read_file(self, path: str, max_bytes: int = 128 * 1024 * 1024) -> Optional[bytes]:
        target = _safe_rel(path).lower()
        for n in self.walk():
            if not n.is_dir and n.path.lower() == target:
                return self.read_node(n, max_bytes=max_bytes)
        return None


class Ext4Reader:
    """Pure-stdlib read-only ext2/ext3/ext4 filesystem reader (extents + 64-bit GDT + indirect blocks)."""

    def __init__(self, fh: BinaryIO, part_offset: int, part_length: int) -> None:
        self._fh = fh
        self.part_offset = part_offset
        self.part_length = part_length

        fh.seek(part_offset + 1024)
        sb = fh.read(1024)
        if len(sb) < 1024:
            raise WicExt4Error("ext4 superblock truncated")
        magic = struct.unpack_from("<H", sb, 56)[0]
        if magic != EXT_SUPER_MAGIC:
            raise WicExt4Error(f"Invalid ext magic: 0x{magic:04x}")

        (
            self.inodes_count,
            self.blocks_count_lo,
            self.r_blocks_count_lo,
            self.free_blocks_count_lo,
            self.free_inodes_count,
            self.first_data_block,
            self.log_block_size,
        ) = struct.unpack_from("<7I", sb, 0)
        self.block_size = 1024 << self.log_block_size
        self.blocks_per_group, self.frags_per_group, self.inodes_per_group = struct.unpack_from("<3I", sb, 32)
        self.rev_level = struct.unpack_from("<I", sb, 76)[0]
        self.inode_size = struct.unpack_from("<H", sb, 88)[0] if self.rev_level >= 1 else 128
        if self.inode_size < 128:
            self.inode_size = 128
        self.feature_compat, self.feature_incompat, self.feature_ro_compat = struct.unpack_from("<3I", sb, 92)
        self.volume_name = sb[120:136].split(b"\x00", 1)[0].decode("utf-8", "replace")
        self.is_64bit = bool(self.feature_incompat & EXT4_INCOMPAT_64BIT)
        raw_desc = struct.unpack_from("<H", sb, 254)[0] if self.is_64bit else 32
        self.desc_size = raw_desc if raw_desc >= 32 else 32
        blocks_hi = struct.unpack_from("<I", sb, 336)[0] if self.is_64bit else 0
        self.blocks_count = (blocks_hi << 32) | self.blocks_count_lo
        self.num_groups = (self.inodes_count + self.inodes_per_group - 1) // max(1, self.inodes_per_group)
        self.gdt_offset = self.part_offset + (2 if self.block_size == 1024 else 1) * self.block_size
        self._inode_table_blocks: Dict[int, int] = {}

    def summary(self) -> Dict[str, object]:
        return {
            "fs_type": "ext4" if (self.feature_incompat & EXT4_INCOMPAT_EXTENTS) else "ext2/3",
            "volume_name": self.volume_name,
            "block_size": self.block_size,
            "inodes_count": self.inodes_count,
            "blocks_count": self.blocks_count,
            "blocks_per_group": self.blocks_per_group,
            "inodes_per_group": self.inodes_per_group,
            "inode_size": self.inode_size,
            "desc_size": self.desc_size,
            "feature_incompat": f"0x{self.feature_incompat:x}",
        }

    def _inode_table_block(self, group: int) -> int:
        if group in self._inode_table_blocks:
            return self._inode_table_blocks[group]
        off = self.gdt_offset + group * self.desc_size
        self._fh.seek(off)
        desc = self._fh.read(self.desc_size)
        if len(desc) < 32:
            raise WicExt4Error(f"Group descriptor {group} truncated")
        lo = struct.unpack_from("<I", desc, 8)[0]
        hi = struct.unpack_from("<I", desc, 40)[0] if (self.is_64bit and self.desc_size >= 64) else 0
        blk = (hi << 32) | lo
        self._inode_table_blocks[group] = blk
        return blk

    def read_inode_raw(self, ino: int) -> Dict[str, object]:
        if ino < 1 or ino > self.inodes_count:
            raise WicExt4Error(f"Inode out of range: {ino}")
        group = (ino - 1) // self.inodes_per_group
        idx = (ino - 1) % self.inodes_per_group
        tbl_blk = self._inode_table_block(group)
        off = self.part_offset + tbl_blk * self.block_size + idx * self.inode_size
        self._fh.seek(off)
        raw = self._fh.read(min(self.inode_size, 256))
        if len(raw) < 128:
            raise WicExt4Error(f"Inode {ino} truncated")
        mode, uid_lo, size_lo = struct.unpack_from("<HHI", raw, 0)
        mtime = struct.unpack_from("<I", raw, 16)[0]
        gid_lo, links = struct.unpack_from("<HH", raw, 24)
        blocks_lo, flags = struct.unpack_from("<II", raw, 28)
        iblock = raw[40:100]
        size_hi = struct.unpack_from("<I", raw, 108)[0] if stat.S_ISREG(mode) else 0
        uid_hi, gid_hi = struct.unpack_from("<HH", raw, 120)
        return {
            "inode": ino,
            "mode": mode,
            "uid": (uid_hi << 16) | uid_lo,
            "gid": (gid_hi << 16) | gid_lo,
            "size": (size_hi << 32) | size_lo,
            "mtime": mtime,
            "links": links,
            "blocks": blocks_lo,
            "flags": flags,
            "iblock": iblock,
        }

    def _read_block(self, blk: int) -> bytes:
        self._fh.seek(self.part_offset + blk * self.block_size)
        return self._fh.read(self.block_size)

    def _collect_extents(self, node_bytes: bytes, out: List[Tuple[int, int, int, bool]], depth_guard: int = 0) -> None:
        if depth_guard > 8 or len(node_bytes) < 12:
            return
        magic, entries, _max_e, depth = struct.unpack_from("<HHHH", node_bytes, 0)
        if magic != EXT4_EXT_MAGIC:
            return
        if depth == 0:
            for i in range(entries):
                off = 12 + i * 12
                if off + 12 > len(node_bytes):
                    break
                ee_block, ee_len, ee_start_hi, ee_start_lo = struct.unpack_from("<IHHI", node_bytes, off)
                unwritten = ee_len > 32768
                real_len = ee_len - 32768 if unwritten else ee_len
                phys = (ee_start_hi << 32) | ee_start_lo
                out.append((ee_block, real_len, phys, unwritten))
        else:
            for i in range(entries):
                off = 12 + i * 12
                if off + 12 > len(node_bytes):
                    break
                _ei_block, ei_leaf_lo, ei_leaf_hi, _unused = struct.unpack_from("<IIHH", node_bytes, off)
                child_blk = (ei_leaf_hi << 32) | ei_leaf_lo
                self._collect_extents(self._read_block(child_blk), out, depth_guard + 1)

    def _read_inode_data(self, info: Dict[str, object], max_bytes: int = 64 * 1024 * 1024) -> bytes:
        size = min(int(info["size"]), max_bytes)
        if size <= 0:
            return b""
        mode = int(info["mode"])
        flags = int(info["flags"])
        iblock: bytes = info["iblock"]  # type: ignore[assignment]
        blocks_field = int(info["blocks"])

        # Fast inline symlink
        if stat.S_ISLNK(mode) and size <= 60 and blocks_field == 0:
            return iblock[:size]

        bs = self.block_size
        n_blocks_needed = (size + bs - 1) // bs

        if flags & EXT4_EXTENTS_FL:
            extents: List[Tuple[int, int, int, bool]] = []
            self._collect_extents(iblock, extents)
            extents.sort(key=lambda x: x[0])
            buf = bytearray(size)
            for lblock, length, phys, unwritten in extents:
                if lblock >= n_blocks_needed:
                    break
                take_blks = min(length, n_blocks_needed - lblock)
                dst_start = lblock * bs
                dst_end = min(size, (lblock + take_blks) * bs)
                want = dst_end - dst_start
                if want <= 0 or unwritten:
                    continue
                self._fh.seek(self.part_offset + phys * bs)
                chunk = self._fh.read(want)
                buf[dst_start : dst_start + len(chunk)] = chunk
            return bytes(buf)

        # Legacy ext2/ext3 direct + single/double indirect blocks
        ptrs = list(struct.unpack_from("<15I", iblock, 0))
        block_list: List[int] = list(ptrs[:12])
        ptrs_per_blk = bs // 4
        if len(block_list) < n_blocks_needed and ptrs[12]:
            ind = self._read_block(ptrs[12])
            block_list.extend(struct.unpack_from(f"<{ptrs_per_blk}I", ind, 0))
        if len(block_list) < n_blocks_needed and ptrs[13]:
            dind = self._read_block(ptrs[13])
            for blk1 in struct.unpack_from(f"<{ptrs_per_blk}I", dind, 0):
                if len(block_list) >= n_blocks_needed:
                    break
                if blk1 == 0:
                    block_list.extend([0] * ptrs_per_blk)
                else:
                    ind = self._read_block(blk1)
                    block_list.extend(struct.unpack_from(f"<{ptrs_per_blk}I", ind, 0))
        buf = bytearray(size)
        for i in range(min(n_blocks_needed, len(block_list))):
            bnum = block_list[i]
            dst = i * bs
            want = min(bs, size - dst)
            if bnum != 0 and want > 0:
                self._fh.seek(self.part_offset + bnum * bs)
                chunk = self._fh.read(want)
                buf[dst : dst + len(chunk)] = chunk
        return bytes(buf)

    def _parse_dir_entries(self, raw: bytes) -> List[Tuple[int, str, int]]:
        out: List[Tuple[int, str, int]] = []
        off = 0
        n = len(raw)
        while off + 8 <= n:
            ino, rec_len, name_len, ftype = struct.unpack_from("<IHBB", raw, off)
            if rec_len < 8 or off + rec_len > n:
                break
            if ino != 0 and name_len > 0 and off + 8 + name_len <= n:
                name = raw[off + 8 : off + 8 + name_len].decode("utf-8", "replace")
                if name not in (".", ".."):
                    out.append((ino, name, ftype))
            off += rec_len
        return out

    def resolve_path(self, path: str, follow_last: bool = True, _depth: int = 0) -> Optional[Dict[str, object]]:
        if _depth > 16:
            return None
        parts = [p for p in _safe_rel(path).split("/") if p]
        cur_ino = 2  # EXT2_ROOT_INO
        traversed: List[str] = []
        for idx, part in enumerate(parts):
            info = self.read_inode_raw(cur_ino)
            if not stat.S_ISDIR(int(info["mode"])):
                return None
            raw = self._read_inode_data(info, max_bytes=16 * 1024 * 1024)
            found = None
            for child_ino, nm, _ft in self._parse_dir_entries(raw):
                if nm == part:
                    found = child_ino
                    break
            if found is None:
                return None
            cinfo = self.read_inode_raw(found)
            is_last = idx == len(parts) - 1
            if stat.S_ISLNK(int(cinfo["mode"])) and (not is_last or follow_last):
                target = self._read_inode_data(cinfo, max_bytes=4096).decode("utf-8", "replace")
                rest = parts[idx + 1 :]
                if target.startswith("/"):
                    new_path = _safe_rel(target + ("/" + "/".join(rest) if rest else ""))
                else:
                    base = "/" + "/".join(traversed) if traversed else ""
                    new_path = _safe_rel(f"{base}/{target}" + ("/" + "/".join(rest) if rest else ""))
                return self.resolve_path(new_path, follow_last=follow_last, _depth=_depth + 1)
            traversed.append(part)
            cur_ino = found
        return self.read_inode_raw(cur_ino)

    def list_dir(self, path: str = "/") -> List[FsNode]:
        info = self.resolve_path(path)
        if info is None or not stat.S_ISDIR(int(info["mode"])):
            return []
        prefix = "" if _safe_rel(path) == "/" else _safe_rel(path)
        raw = self._read_inode_data(info, max_bytes=16 * 1024 * 1024)
        nodes: List[FsNode] = []
        for child_ino, nm, _ft in self._parse_dir_entries(raw):
            cinfo = self.read_inode_raw(child_ino)
            mode = int(cinfo["mode"])
            is_dir = stat.S_ISDIR(mode)
            is_lnk = stat.S_ISLNK(mode)
            target = ""
            if is_lnk:
                target = self._read_inode_data(cinfo, max_bytes=4096).decode("utf-8", "replace")
            nodes.append(
                FsNode(
                    path=_safe_rel(f"{prefix}/{nm}"),
                    name=nm,
                    inode=child_ino,
                    mode=mode,
                    size=int(cinfo["size"]),
                    uid=int(cinfo["uid"]),
                    gid=int(cinfo["gid"]),
                    mtime=int(cinfo["mtime"]),
                    is_dir=is_dir,
                    is_symlink=is_lnk,
                    symlink_target=target,
                )
            )
        return nodes

    def read_file(self, path: str, max_bytes: int = 64 * 1024 * 1024, follow_symlinks: bool = True) -> Optional[bytes]:
        cur_path = _safe_rel(path)
        for _ in range(8):
            info = self.resolve_path(cur_path)
            if info is None:
                return None
            mode = int(info["mode"])
            if stat.S_ISLNK(mode) and follow_symlinks:
                target = self._read_inode_data(info, max_bytes=4096).decode("utf-8", "replace")
                if target.startswith("/"):
                    cur_path = _safe_rel(target)
                else:
                    parent = str(Path(cur_path).parent)
                    cur_path = _safe_rel(f"{parent}/{target}")
                continue
            if not stat.S_ISREG(mode):
                return None
            return self._read_inode_data(info, max_bytes=max_bytes)
        return None

    def walk(self, start_path: str = "/", max_entries: int = 50_000) -> List[FsNode]:
        start_info = self.resolve_path(start_path)
        if start_info is None or not stat.S_ISDIR(int(start_info["mode"])):
            return []
        root_norm = _safe_rel(start_path)
        all_nodes: List[FsNode] = []
        queue: List[Tuple[int, str]] = [(int(start_info["inode"]), "" if root_norm == "/" else root_norm)]
        seen_dirs = {int(start_info["inode"])}
        while queue and len(all_nodes) < max_entries:
            dir_ino, prefix = queue.pop(0)
            dinfo = self.read_inode_raw(dir_ino)
            raw = self._read_inode_data(dinfo, max_bytes=16 * 1024 * 1024)
            for child_ino, nm, _ft in self._parse_dir_entries(raw):
                cinfo = self.read_inode_raw(child_ino)
                mode = int(cinfo["mode"])
                is_dir = stat.S_ISDIR(mode)
                is_lnk = stat.S_ISLNK(mode)
                target = ""
                if is_lnk:
                    target = self._read_inode_data(cinfo, max_bytes=4096).decode("utf-8", "replace")
                node = FsNode(
                    path=_safe_rel(f"{prefix}/{nm}"),
                    name=nm,
                    inode=child_ino,
                    mode=mode,
                    size=int(cinfo["size"]),
                    uid=int(cinfo["uid"]),
                    gid=int(cinfo["gid"]),
                    mtime=int(cinfo["mtime"]),
                    is_dir=is_dir,
                    is_symlink=is_lnk,
                    symlink_target=target,
                )
                all_nodes.append(node)
                if is_dir and child_ino not in seen_dirs:
                    seen_dirs.add(child_ino)
                    queue.append((child_ino, node.path))
                if len(all_nodes) >= max_entries:
                    break
        return all_nodes


class WicImage:
    """Zero-mount static reader for raw .wic/.img and gzipped .wic.gz disk images."""

    def __init__(self, source: Union[str, Path], sparse_tmp_dir: Optional[Union[str, Path]] = None) -> None:
        self.source = Path(source)
        self._sparse_tmp_dir = str(sparse_tmp_dir) if sparse_tmp_dir else None
        self._tmp_path: Optional[Path] = None
        self._fh: Optional[BinaryIO] = None
        self.raw_size: int = 0
        self.allocated_nonzero_bytes: int = 0
        self.truncated_gzip: bool = False
        self.truncated_error: str = ""
        self.partitions: List[PartitionEntry] = []

    def __enter__(self) -> "WicImage":
        self.open()
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.close()

    def open(self) -> None:
        with self.source.open("rb") as probe:
            magic2 = probe.read(2)
        if magic2 == b"\x1f\x8b":
            fd, tmp_name = tempfile.mkstemp(prefix="ablation_wic_", suffix=".sparse", dir=self._sparse_tmp_dir)
            self._tmp_path = Path(tmp_name)
            total = 0
            nonzero = 0
            chunk_sz = 1 << 20
            zero_full = b"\x00" * chunk_sz
            with os.fdopen(fd, "wb") as dst, gzip.open(self.source, "rb") as src:
                while True:
                    try:
                        chunk = src.read(chunk_sz)
                    except (EOFError, OSError) as exc:
                        self.truncated_gzip = True
                        self.truncated_error = str(exc)
                        break
                    if not chunk:
                        break
                    clen = len(chunk)
                    if (clen == chunk_sz and chunk == zero_full) or not any(chunk):
                        dst.seek(clen, os.SEEK_CUR)
                    else:
                        dst.write(chunk)
                        nonzero += clen
                    total += clen
                dst.truncate(total)
            self.raw_size = total
            self.allocated_nonzero_bytes = nonzero
            self._fh = self._tmp_path.open("rb")
        else:
            self.raw_size = self.source.stat().st_size
            self.allocated_nonzero_bytes = self.raw_size
            self._fh = self.source.open("rb")
        self.partitions = self._parse_partitions()

    def close(self) -> None:
        if self._fh is not None:
            try:
                self._fh.close()
            finally:
                self._fh = None
        if self._tmp_path is not None:
            try:
                self._tmp_path.unlink(missing_ok=True)
            finally:
                self._tmp_path = None

    def _parse_partitions(self) -> List[PartitionEntry]:
        assert self._fh is not None
        self._fh.seek(0)
        mbr = self._fh.read(512)
        if len(mbr) < 512 or struct.unpack_from("<H", mbr, 510)[0] != MBR_SIG:
            raise WicExt4Error(f"Missing MBR 0xAA55 signature in {self.source.name}")

        mbr_parts: List[PartitionEntry] = []
        has_gpt = False
        for i in range(4):
            off = 446 + i * 16
            boot, ptype, lba_start, lba_count = struct.unpack_from("<BxxxBxxxII", mbr, off)
            if ptype == 0 or lba_count == 0:
                continue
            if ptype == 0xEE:
                has_gpt = True
            mbr_parts.append(
                PartitionEntry(
                    index=i + 1,
                    scheme="mbr",
                    bootable=(boot == 0x80),
                    type_code=ptype,
                    type_name=PART_TYPE_NAMES.get(ptype, f"TYPE_0x{ptype:02x}"),
                    lba_start=lba_start,
                    lba_count=lba_count,
                    byte_offset=lba_start * 512,
                    byte_length=lba_count * 512,
                )
            )
        if has_gpt:
            gpt_parts = self._try_parse_gpt()
            if gpt_parts:
                return gpt_parts
        return mbr_parts

    def _try_parse_gpt(self) -> List[PartitionEntry]:
        assert self._fh is not None
        self._fh.seek(512)
        hdr = self._fh.read(92)
        if len(hdr) < 92 or hdr[:8] != b"EFI PART":
            return []
        part_lba, num_entries, entry_sz = struct.unpack_from("<QII", hdr, 72)
        if entry_sz < 128 or num_entries > 1024:
            return []
        self._fh.seek(part_lba * 512)
        tbl = self._fh.read(num_entries * entry_sz)
        parts: List[PartitionEntry] = []
        for idx in range(num_entries):
            ent = tbl[idx * entry_sz : (idx + 1) * entry_sz]
            if len(ent) < 128 or ent[:16] == b"\x00" * 16:
                continue
            first_lba, last_lba = struct.unpack_from("<QQ", ent, 32)
            name = ent[56:128].decode("utf-16-le", "replace").split("\x00", 1)[0]
            lba_cnt = (last_lba - first_lba + 1) if last_lba >= first_lba else 0
            parts.append(
                PartitionEntry(
                    index=idx + 1,
                    scheme="gpt",
                    bootable=False,
                    type_code=0xEE,
                    type_name="GPT_PARTITION",
                    lba_start=first_lba,
                    lba_count=lba_cnt,
                    byte_offset=first_lba * 512,
                    byte_length=lba_cnt * 512,
                    name=name,
                )
            )
        return parts

    def open_fat32(self, partition: Optional[PartitionEntry] = None) -> Optional[Fat32Reader]:
        assert self._fh is not None
        p = partition or next((x for x in self.partitions if x.type_code in (0x0B, 0x0C, 0xEF)), None)
        if p is None:
            return None
        try:
            return Fat32Reader(self._fh, p.byte_offset, p.byte_length)
        except WicExt4Error:
            return None

    def open_ext4(self, partition: Optional[PartitionEntry] = None) -> Optional[Ext4Reader]:
        assert self._fh is not None
        candidates = [partition] if partition is not None else [x for x in self.partitions if x.type_code in (0x83, 0xEE)]
        for p in candidates:
            try:
                return Ext4Reader(self._fh, p.byte_offset, p.byte_length)
            except WicExt4Error:
                continue
        return None

    def audit_summary(
        self,
        custom_dirs: Sequence[str] = ("/usr/bin", "/usr/local/bin", "/opt", "/root", "/home", "/lib/firmware"),
    ) -> Dict[str, object]:
        """Produce a deterministic, read-only defensive summary of boot & rootfs partitions."""
        boot_files: List[Dict[str, object]] = []
        fat_info: Optional[Dict[str, object]] = None
        fat = self.open_fat32()
        if fat is not None:
            fat_info = fat.summary()
            for n in sorted(fat.walk(max_entries=2000), key=lambda x: x.path):
                rec = n.to_dict()
                if n.is_reg and n.size <= 160 * 1024 * 1024:
                    blob = fat.read_node(n, max_bytes=160 * 1024 * 1024)
                    rec["sha256"] = hashlib.sha256(blob).hexdigest()
                boot_files.append(rec)

        ext_info: Optional[Dict[str, object]] = None
        rootfs_posture: Dict[str, object] = {}
        ext = self.open_ext4()
        if ext is not None:
            ext_info = ext.summary()
            os_rel = (ext.read_file("/etc/os-release", max_bytes=16384) or b"").decode("utf-8", "replace")
            hostname = (ext.read_file("/etc/hostname", max_bytes=1024) or b"").decode("utf-8", "replace").strip()

            # Check empty-password accounts in /etc/shadow without ever emitting password hashes
            shadow_raw = ext.read_file("/etc/shadow", max_bytes=65536)
            empty_pw_accounts: List[str] = []
            if shadow_raw is not None:
                for line in shadow_raw.decode("utf-8", "replace").splitlines():
                    parts = line.split(":")
                    if len(parts) >= 2 and parts[0] and parts[1] == "":
                        empty_pw_accounts.append(parts[0])

            inetd_raw = ext.read_file("/etc/inetd.conf", max_bytes=65536)
            inetd_services: List[str] = []
            if inetd_raw is not None:
                for line in inetd_raw.decode("utf-8", "replace").splitlines():
                    s = line.strip()
                    if s and not s.startswith("#"):
                        inetd_services.append(s)

            systemd_wants = [
                n.name for n in ext.list_dir("/etc/systemd/system/multi-user.target.wants")
            ]

            key_bins: Dict[str, Dict[str, object]] = {}
            for kpath in (
                "/usr/bin/versalTcpIpbusShim",
                "/usr/bin/fpgautil",
                "/usr/sbin/tcf-agent",
                "/usr/bin/runGepIpbusShim.sh",
                "/etc/systemd/system/ipbusshim.service",
            ):
                blob = ext.read_file(kpath, max_bytes=16 * 1024 * 1024)
                if blob is not None:
                    key_bins[kpath] = {"size": len(blob), "sha256": hashlib.sha256(blob).hexdigest()}

            dir_counts: Dict[str, int] = {}
            opt_entries: List[str] = []
            home_entries: List[str] = []
            for d in custom_dirs:
                nodes = ext.list_dir(d)
                dir_counts[d] = len(nodes)
                if d == "/opt":
                    opt_entries = sorted(n.path for n in nodes)
                elif d == "/home":
                    home_entries = sorted(n.path for n in nodes)

            # Inspect /lib/modules kernel version
            kmods = sorted(n.name for n in ext.list_dir("/lib/modules"))
            rootfs_posture = {
                "hostname": hostname,
                "os_release_pretty": next(
                    (ln.split("=", 1)[1].strip().strip('"') for ln in os_rel.splitlines() if ln.startswith("PRETTY_NAME=")),
                    "",
                ),
                "kernel_modules_dirs": kmods,
                "empty_password_accounts": sorted(empty_pw_accounts),
                "inetd_active_services": sorted(inetd_services),
                "systemd_multi_user_wants": sorted(systemd_wants),
                "key_binaries": key_bins,
                "custom_dir_counts": dir_counts,
                "opt_top_entries": opt_entries,
                "home_top_entries": home_entries,
            }

        return {
            "source": str(self.source),
            "compressed_size": self.source.stat().st_size,
            "raw_size": self.raw_size,
            "allocated_nonzero_bytes": self.allocated_nonzero_bytes,
            "truncated_gzip": self.truncated_gzip,
            "truncated_error": self.truncated_error,
            "disk_images_mounted": 0,
            "binaries_executed": 0,
            "partitions": [p.to_dict() for p in self.partitions],
            "fat32": fat_info,
            "boot_files": boot_files,
            "ext4": ext_info,
            "rootfs_posture": rootfs_posture,
        }


def inspect_wic_image(path: Union[str, Path]) -> Dict[str, object]:
    """One-shot zero-mount static audit of a .wic or .wic.gz disk image."""
    with WicImage(path) as img:
        return img.audit_summary()


def main_wic(argv: Optional[Sequence[str]] = None) -> int:
    """CLI entry point for ``ablation wic``."""
    import argparse
    import json
    import sys

    ap = argparse.ArgumentParser(prog="ablation wic", description="Zero-mount static MBR/GPT + FAT32 + ext2/3/4 .wic/.wic.gz analyzer")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_audit = sub.add_parser("audit", help="Full read-only partition, boot, and rootfs posture summary")
    p_audit.add_argument("image", help="Path to .wic, .wic.gz, or raw disk image")

    p_ls = sub.add_parser("ls", help="List directory inside FAT32 boot or ext4 rootfs partition")
    p_ls.add_argument("image", help="Path to .wic or .wic.gz image")
    p_ls.add_argument("--part", choices=("boot", "root"), default="root")
    p_ls.add_argument("--path", default="/", help="Directory path inside partition")

    p_cat = sub.add_parser("cat", help="Extract a single file from boot or root partition to stdout or --out")
    p_cat.add_argument("image", help="Path to .wic or .wic.gz image")
    p_cat.add_argument("path", help="File path inside partition")
    p_cat.add_argument("--part", choices=("boot", "root"), default="root")
    p_cat.add_argument("--out", default="", help="Optional output file path")

    args = ap.parse_args(list(argv) if argv is not None else None)
    with WicImage(args.image) as img:
        if args.cmd == "audit":
            print(json.dumps(img.audit_summary(), indent=2))
            return 0
        if args.cmd == "ls":
            if args.part == "boot":
                fat = img.open_fat32()
                nodes = fat.walk() if fat else []
            else:
                ext = img.open_ext4()
                nodes = ext.list_dir(args.path) if ext else []
            print(json.dumps([n.to_dict() for n in nodes], indent=2))
            return 0
        if args.cmd == "cat":
            data = (img.open_fat32().read_file(args.path) if img.open_fat32() else None) if args.part == "boot" else (img.open_ext4().read_file(args.path) if img.open_ext4() else None)
            if data is None:
                print(f"Not found: {args.path}", file=sys.stderr)
                return 2
            if args.out:
                Path(args.out).write_bytes(data)
            else:
                sys.stdout.buffer.write(data)
            return 0
    return 1
