"""Regression tests for pure-stdlib zero-mount .wic/.wic.gz MBR/GPT + FAT32 + ext2/3/4 analyzer."""
from __future__ import annotations

import gzip
import os
import stat
import struct
import subprocess
import sys
from pathlib import Path

import pytest

sys.path.insert(0, "/home/cowboy/research/ablation")

from ablation.parsers.wic_ext4 import (
    EXT4_EXTENTS_FL,
    EXT4_EXT_MAGIC,
    EXT_SUPER_MAGIC,
    WicExt4Error,
    WicImage,
    _safe_rel,
    inspect_wic_image,
)

CERN_GCM4AI_WIC = Path(
    "/media/cowboy/research/CERN/Boutique/02-firmware/fw/gep/"
    "petalinux-sdimage_GCM4AI-v0.159.66-EEE8318.wic.gz"
)


def _build_synthetic_wic(tmp_path: Path, compress: bool = True) -> Path:
    """Construct a minimal synthetic MBR + FAT32 + ext4 disk image in pure Python."""
    raw = bytearray(4 * 1024 * 1024)  # 4 MiB synthetic image
    # MBR partition 1: FAT32 at LBA 8 (size 2048 sectors = 1 MiB)
    # MBR partition 2: ext4  at LBA 2056 (size 4096 sectors = 2 MiB)
    struct.pack_into("<BxxxBxxxII", raw, 446, 0x80, 0x0C, 8, 2048)
    struct.pack_into("<BxxxBxxxII", raw, 462, 0x00, 0x83, 2056, 4096)
    struct.pack_into("<H", raw, 510, 0xAA55)

    # --- Partition 1: FAT32 at offset 4096 ---
    p1 = 8 * 512
    bps, spc, rsvd, nfats, fatsz = 512, 1, 32, 2, 16
    struct.pack_into("<HBHB", raw, p1 + 11, bps, spc, rsvd, nfats)
    struct.pack_into("<I", raw, p1 + 36, fatsz)
    struct.pack_into("<I", raw, p1 + 44, 2)  # root_cluster = 2
    raw[p1 + 71 : p1 + 82] = b"BOOT       "
    raw[p1 + 82 : p1 + 90] = b"FAT32   "
    fat_off = p1 + rsvd * bps
    data_off = fat_off + nfats * fatsz * bps
    # FAT entries: cluster 2 (root) = EOC, cluster 3 (hello.txt) = EOC
    struct.pack_into("<IIII", raw, fat_off, 0x0FFFFFF8, 0x0FFFFFFF, 0x0FFFFFFF, 0x0FFFFFFF)
    # Root dir at cluster 2: LFN + 8.3 entry for "hello_world.txt" -> cluster 3, 12 bytes
    root_dir = data_off
    # LFN entry for "hello_world.txt" (15 chars -> 2 LFN slots, let's use "boot.scr" 8.3 + 1-slot LFN "longname.bin")
    lfn = bytearray(32)
    lfn[0] = 0x41  # last & seq 1
    lfn[11] = 0x0F
    nm_u16 = ("longname.bin\x00" + "\uffff").encode("utf-16-le")
    lfn[1:11] = nm_u16[0:10]
    lfn[14:26] = nm_u16[10:22]
    lfn[28:32] = nm_u16[22:26]
    raw[root_dir : root_dir + 32] = lfn
    sfn = bytearray(32)
    sfn[0:11] = b"LONGNA~1BIN"
    sfn[11] = 0x20
    struct.pack_into("<H", sfn, 26, 3)  # cluster 3
    struct.pack_into("<I", sfn, 28, 12)  # size 12
    raw[root_dir + 32 : root_dir + 64] = sfn
    raw[data_off + 512 : data_off + 524] = b"CERN_FAT32!!"

    # --- Partition 2: ext4 at offset 2056 * 512 = 1,052,672 ---
    p2 = 2056 * 512
    bs = 4096
    # Superblock at p2 + 1024
    sb = p2 + 1024
    struct.pack_into("<7I", raw, sb, 64, 512, 0, 400, 50, 0, 2)  # log_blk=2 -> 4096B
    struct.pack_into("<3I", raw, sb + 32, 512, 512, 64)
    struct.pack_into("<H", raw, sb + 56, EXT_SUPER_MAGIC)
    struct.pack_into("<I", raw, sb + 76, 1)  # rev 1
    struct.pack_into("<H", raw, sb + 88, 256)  # inode_size 256
    struct.pack_into("<3I", raw, sb + 92, 0, 0x00C2, 0)  # FILETYPE|EXTENTS|64BIT
    raw[sb + 120 : sb + 124] = b"root"
    struct.pack_into("<H", raw, sb + 254, 64)  # desc_size 64

    # Block 1: Group descriptor 0 -> inode_table at block 5
    gdt = p2 + bs
    struct.pack_into("<I", raw, gdt + 8, 5)
    struct.pack_into("<I", raw, gdt + 40, 0)

    def write_inode(ino: int, mode: int, size: int, flags: int, iblock: bytes) -> None:
        off = p2 + 5 * bs + (ino - 1) * 256
        struct.pack_into("<HHI", raw, off, mode, 0, size)
        struct.pack_into("<II", raw, off + 28, 8 if (flags & EXT4_EXTENTS_FL) else 0, flags)
        raw[off + 40 : off + 40 + len(iblock)] = iblock

    def ext_leaf(phys_blk: int) -> bytes:
        hdr = struct.pack("<HHHH4x", EXT4_EXT_MAGIC, 1, 4, 0)
        leaf = struct.pack("<IHHI", 0, 1, 0, phys_blk)
        return hdr + leaf

    # Inode 2 (root dir -> block 10): contains "etc" (ino 11), "usr" (ino 12), "lib" symlink -> "usr/lib" (ino 13)
    write_inode(2, stat.S_IFDIR | 0o755, bs, EXT4_EXTENTS_FL, ext_leaf(10))
    # Inode 11 (/etc -> block 11): contains "hostname" (ino 14), "shadow" (ino 15), "os-release" symlink -> "../usr/lib/os-release" (ino 16)
    write_inode(11, stat.S_IFDIR | 0o755, bs, EXT4_EXTENTS_FL, ext_leaf(11))
    # Inode 12 (/usr -> block 12): contains "lib" (ino 17)
    write_inode(12, stat.S_IFDIR | 0o755, bs, EXT4_EXTENTS_FL, ext_leaf(12))
    # Inode 13 (/lib fast symlink -> "usr/lib")
    write_inode(13, stat.S_IFLNK | 0o777, 7, 0, b"usr/lib")
    # Inode 14 (/etc/hostname -> block 14)
    write_inode(14, stat.S_IFREG | 0o644, 10, EXT4_EXTENTS_FL, ext_leaf(14))
    raw[p2 + 14 * bs : p2 + 14 * bs + 10] = b"CERN-TEST\n"
    # Inode 15 (/etc/shadow -> block 15)
    sh = b"root::19000:0:99999:7:::\ndaemon:*:19000:0:99999:7:::\n"
    write_inode(15, stat.S_IFREG | 0o640, len(sh), EXT4_EXTENTS_FL, ext_leaf(15))
    raw[p2 + 15 * bs : p2 + 15 * bs + len(sh)] = sh
    # Inode 16 (/etc/os-release fast symlink -> "../usr/lib/os-release")
    sl = b"../usr/lib/os-release"
    write_inode(16, stat.S_IFLNK | 0o777, len(sl), 0, sl)
    # Inode 17 (/usr/lib -> block 17): contains "os-release" (ino 18)
    write_inode(17, stat.S_IFDIR | 0o755, bs, EXT4_EXTENTS_FL, ext_leaf(17))
    # Inode 18 (/usr/lib/os-release -> block 18)
    osr = b'PRETTY_NAME="PetaLinux 2025.2"\n'
    write_inode(18, stat.S_IFREG | 0o644, len(osr), EXT4_EXTENTS_FL, ext_leaf(18))
    raw[p2 + 18 * bs : p2 + 18 * bs + len(osr)] = osr

    def write_dir(blk: int, entries: list[tuple[int, str, int]]) -> None:
        off = p2 + blk * bs
        pos = 0
        for idx, (ino, name, ft) in enumerate(entries):
            nb = name.encode("utf-8")
            rec_len = (bs - pos) if idx == len(entries) - 1 else ((8 + len(nb) + 3) & ~3)
            struct.pack_into("<IHBB", raw, off + pos, ino, rec_len, len(nb), ft)
            raw[off + pos + 8 : off + pos + 8 + len(nb)] = nb
            pos += rec_len

    write_dir(10, [(11, "etc", 2), (12, "usr", 2), (13, "lib", 7)])
    write_dir(11, [(14, "hostname", 1), (15, "shadow", 1), (16, "os-release", 7)])
    write_dir(12, [(17, "lib", 2)])
    write_dir(17, [(18, "os-release", 1)])

    out = tmp_path / ("synth.wic.gz" if compress else "synth.wic")
    if compress:
        with gzip.open(out, "wb") as gz:
            gz.write(raw)
    else:
        out.write_bytes(raw)
    return out


def test_safe_rel_resolves_parent_without_escaping_root() -> None:
    assert _safe_rel("/etc/../usr/lib/os-release") == "/usr/lib/os-release"
    assert _safe_rel("/../../../../etc/passwd") == "/etc/passwd"


def test_synthetic_wic_gz_fat32_lfn_and_ext4_symlinks(tmp_path: Path) -> None:
    wic = _build_synthetic_wic(tmp_path, compress=True)
    with WicImage(wic) as img:
        assert len(img.partitions) == 2
        fat = img.open_fat32()
        assert fat is not None
        assert fat.read_file("/longname.bin") == b"CERN_FAT32!!"

        ext = img.open_ext4()
        assert ext is not None
        assert ext.read_file("/etc/hostname") == b"CERN-TEST\n"
        # Follow ../ relative symlink
        assert ext.read_file("/etc/os-release") == b'PRETTY_NAME="PetaLinux 2025.2"\n'
        # Follow intermediate usrmerge directory symlink /lib -> usr/lib
        assert ext.read_file("/lib/os-release") == b'PRETTY_NAME="PetaLinux 2025.2"\n'

        summ = img.audit_summary()
        assert summ["disk_images_mounted"] == 0
        assert summ["binaries_executed"] == 0
        rp = summ["rootfs_posture"]
        assert rp["hostname"] == "CERN-TEST"
        assert rp["os_release_pretty"] == "PetaLinux 2025.2"
        assert rp["empty_password_accounts"] == ["root"]


def test_truncated_wic_gz_recovers_readable_partitions(tmp_path: Path) -> None:
    wic = _build_synthetic_wic(tmp_path, compress=True)
    raw_gz = wic.read_bytes()
    trunc = tmp_path / "trunc.wic.gz"
    trunc.write_bytes(raw_gz[:-24])  # strip gzip trailer + final compressed bytes
    with WicImage(trunc) as img:
        assert img.truncated_gzip is True
        assert len(img.partitions) == 2
        fat = img.open_fat32()
        assert fat is not None
        assert fat.read_file("/longname.bin") == b"CERN_FAT32!!"


def test_invalid_image_raises(tmp_path: Path) -> None:
    bad = tmp_path / "bad.wic"
    bad.write_bytes(b"\x00" * 1024)
    with pytest.raises(WicExt4Error):
        inspect_wic_image(bad)


def test_cli_wic_audit_on_synthetic(tmp_path: Path) -> None:
    wic = _build_synthetic_wic(tmp_path, compress=False)
    proc = subprocess.run(
        [sys.executable, "-m", "ablation.cli", "wic", "audit", str(wic)],
        cwd="/home/cowboy/research/ablation",
        capture_output=True,
        text=True,
        check=True,
    )
    assert '"hostname": "CERN-TEST"' in proc.stdout
    assert '"os_release_pretty": "PetaLinux 2025.2"' in proc.stdout


@pytest.mark.skipif(not CERN_GCM4AI_WIC.exists(), reason="CERN GCM4AI wic.gz not mounted")
def test_real_cern_gcm4ai_wic_gz_zero_mount() -> None:
    res = inspect_wic_image(CERN_GCM4AI_WIC)
    assert res["disk_images_mounted"] == 0
    assert len(res["partitions"]) == 2
    assert len(res["boot_files"]) == 5
    rp = res["rootfs_posture"]
    assert rp["hostname"] == "ATLAS-L0Global"
    assert "root" in rp["empty_password_accounts"]
    assert "/usr/bin/versalTcpIpbusShim" in rp["key_binaries"]
    assert rp["os_release_pretty"] != ""
    assert len(rp["kernel_modules_dirs"]) >= 1
