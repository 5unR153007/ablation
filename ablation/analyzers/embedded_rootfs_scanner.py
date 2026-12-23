"""
embedded_rootfs_scanner.py: security scanner for embedded Linux rootfs images.

Gap this fills:
  1. Every PetaLinux/OpenWRT/Yocto rootfs image requires the same manual
     enumeration: credentials, inetd services, systemd autostart units, SUID
     binaries, SSH config, sudoers/wheel privileges, and custom ELF/firmware
     inventories. This is repetitive across targets.
  2. Reading an ext4 partition inside a WIC image or streaming multi-GB tar/cpio
     archives without root access or extracting gigabytes to disk requires
     purpose-built abstractions.

Inputs accepted:
  a) Extracted rootfs directory path (`from_dir`)
  b) Raw WIC/img disk image path (`from_image`, via DiskImageExtractor)
  c) Tar archive path (`from_tar`, uncompressed or .gz/.bz2/.xz, single-pass)
  d) CPIO archive path (`from_cpio`, 070701/070702/070707 + .gz/.bz2/.xz)

Findings emitted (RootfsFinding dataclass):
  severity  HIGH | MEDIUM | LOW | INFO
  category  CREDENTIAL | SERVICE | SSH | SUID | INETD | NFS | DEBUG | INVENTORY
  title     short description
  detail    evidence string (file path, key content)

Usage:
    # From extracted directory:
    scanner = EmbeddedRootfsScanner.from_dir('/tmp/rootfs_extract/')
    findings = scanner.scan()
    print(scanner.report(findings))

    # From tar archive (auto-strips mount prefixes):
    scanner = EmbeddedRootfsScanner.from_tar('/path/to/rootfs.tar')
    findings = scanner.scan()
    inv = scanner.inventory()
    meta = scanner.metadata()
"""

from __future__ import annotations

import bz2
import gzip
import hashlib
import lzma
import os
import posixpath
import re
import stat
import struct
import subprocess
import tarfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any, BinaryIO, Dict, Iterable, List, Optional, Set, Tuple

_HIGH   = 'HIGH'
_MEDIUM = 'MEDIUM'
_LOW    = 'LOW'
_INFO   = 'INFO'

_DEFAULT_MAX_FILE_BYTES = 2 * 1024 * 1024
_INVENTORY_HASH_MAX_BYTES = 32 * 1024 * 1024
_READ_CHUNK_BYTES = 256 * 1024
_MAX_SYMLINK_HOPS = 8

_ROOTFS_ROOT_DIRS = frozenset({
    'etc', 'usr', 'bin', 'sbin', 'lib', 'lib64',
    'opt', 'var', 'boot', 'root', 'home',
})

_WANTS_DIRS = (
    'etc/systemd/system/multi-user.target.wants',
    'usr/lib/systemd/system/multi-user.target.wants',
    'lib/systemd/system/multi-user.target.wants',
)

_SHIM_PATHS = frozenset({
    'usr/bin/runGepIpbusShim.sh',
    'usr/bin/runIpbusShim.sh',
})

_EXTRA_TEXT_PATHS = frozenset({
    'usr/lib/os-release',
    'lib/os-release',
    'usr/lib/redhat-release',
    'usr/lib/centos-release',
})

_INVENTORY_PREFIXES = (
    ('usr_local_bin', 'usr/local/bin/', True),
    ('opt', 'opt/', False),
    ('usr_lib_firmware', 'usr/lib/firmware/', True),
)

_FPGA_PAYLOAD_EXTS = ('.bit.bin', '.bit', '.dtbo', '.xclbin')
_NON_LOGIN_SHELLS = frozenset({'', 'nologin', 'false', 'sync', 'shutdown', 'halt'})
_PRIVILEGED_GROUPS = ('wheel', 'sudo', 'admin', 'adm', 'docker')
_LOCKED_SHADOW_MARKERS = frozenset({'!', '*', '!!', '!*', '*!', 'x', 'NP', '*LK*'})

_ELF_MACHINE_MAP = {
    3:   'x86',
    8:   'mips',
    20:  'ppc',
    21:  'ppc64',
    40:  'arm',
    62:  'x86_64',
    183: 'aarch64',
    243: 'riscv',
}


@dataclass
class RootfsFinding:
    severity: str
    category: str
    title:    str
    detail:   str

    def fmt(self) -> str:
        return f'  {self.severity:6s}  [{self.category}]  {self.title}\n          {self.detail}'


# ── ELF & path helpers ────────────────────────────────────────────────────────

def _elf_header_info(prefix: bytes) -> Tuple[bool, Optional[str]]:
    """Inspect at least 20 bytes to determine whether payload is ELF and its arch."""
    if len(prefix) < 20 or prefix[:4] != b'\x7fELF':
        return (False, None)
    ei_data = prefix[5]
    if ei_data == 1:
        endian = '<'
    elif ei_data == 2:
        endian = '>'
    else:
        return (True, None)
    e_machine = struct.unpack_from(f'{endian}H', prefix, 18)[0]
    arch = _ELF_MACHINE_MAP.get(e_machine, f'em_{e_machine}')
    return (True, arch)


def _inspect_elf_bytes(data: bytes) -> Tuple[bool, Optional[str], Optional[bool]]:
    """Return (is_elf, elf_arch, stripped) from full ELF bytes."""
    is_elf, arch = _elf_header_info(data)
    if not is_elf:
        return (False, None, None)

    ei_class = data[4]
    ei_data = data[5]
    if ei_data not in (1, 2):
        return (True, arch, None)
    endian = '<' if ei_data == 1 else '>'

    if ei_class == 1:
        if len(data) < 52:
            return (True, arch, None)
        e_shoff = struct.unpack_from(f'{endian}I', data, 32)[0]
        e_shentsize, e_shnum, e_shstrndx = struct.unpack_from(f'{endian}HHH', data, 46)
        min_shent = 40
    elif ei_class == 2:
        if len(data) < 64:
            return (True, arch, None)
        e_shoff = struct.unpack_from(f'{endian}Q', data, 40)[0]
        e_shentsize, e_shnum, e_shstrndx = struct.unpack_from(f'{endian}HHH', data, 58)
        min_shent = 64
    else:
        return (True, arch, None)

    if e_shoff == 0 or e_shnum == 0:
        return (True, arch, True)
    if e_shentsize < min_shent or e_shoff + e_shnum * e_shentsize > len(data):
        return (True, arch, None)

    has_symtab = False
    has_debug_info = False

    shstr_bytes = b''
    if e_shstrndx < e_shnum:
        str_hdr_off = e_shoff + e_shstrndx * e_shentsize
        if ei_class == 1:
            shstr_off, shstr_size = struct.unpack_from(f'{endian}II', data, str_hdr_off + 16)
        else:
            shstr_off, shstr_size = struct.unpack_from(f'{endian}QQ', data, str_hdr_off + 24)
        if shstr_off + shstr_size <= len(data):
            shstr_bytes = data[shstr_off:shstr_off + shstr_size]

    for idx in range(min(e_shnum, 4096)):
        hdr_off = e_shoff + idx * e_shentsize
        sh_name, sh_type = struct.unpack_from(f'{endian}II', data, hdr_off)
        if sh_type == 2:  # SHT_SYMTAB
            has_symtab = True
        if shstr_bytes and sh_name < len(shstr_bytes):
            end = shstr_bytes.find(b'\x00', sh_name)
            sec_name = shstr_bytes[sh_name:end] if end != -1 else shstr_bytes[sh_name:]
            if sec_name == b'.symtab':
                has_symtab = True
            elif sec_name == b'.debug_info':
                has_debug_info = True

    return (True, arch, not (has_symtab or has_debug_info))


def _normalize_archive_path(raw_name: str) -> Optional[str]:
    """Normalize an archive path safely; return None on null bytes or '..' traversal."""
    if not raw_name or '\x00' in raw_name:
        if '\x00' in raw_name:
            return None
        return ''
    cleaned = raw_name.strip('/')
    while cleaned.startswith('./'):
        cleaned = cleaned[2:].lstrip('/')
    if cleaned in ('', '.'):
        return ''
    parts = [p for p in cleaned.split('/') if p and p != '.']
    if any(p == '..' for p in parts):
        return None
    return '/'.join(parts)


def _normalize_prefix(prefix: str) -> str:
    cleaned = prefix.strip('/')
    while cleaned.startswith('./'):
        cleaned = cleaned[2:].lstrip('/')
    parts = [p for p in cleaned.split('/') if p and p != '.']
    if any(p == '..' for p in parts):
        raise ValueError(f'Unsafe strip_prefix containing traversal: {prefix!r}')
    return '/'.join(parts)


def _resolve_safe_link_target(base_rel: str, target: str) -> Optional[str]:
    """Resolve an intra-archive symlink target without escaping '/'."""
    if not target or '\x00' in target:
        return None
    if target.startswith('/'):
        stack: List[str] = []
    else:
        parent = posixpath.dirname(base_rel)
        stack = [p for p in parent.split('/') if p]

    for comp in target.split('/'):
        if not comp or comp == '.':
            continue
        if comp == '..':
            if not stack:
                return None
            stack.pop()
        else:
            stack.append(comp)
    return '/'.join(stack)


# ── streaming archive VFS ─────────────────────────────────────────────────────

class _ArchiveVFS:
    """In-memory bounded index of relevant files, symlinks, SUID paths, and inventory."""

    def __init__(
        self,
        source_type: str,
        strip_prefix: Optional[str] = None,
        max_file_bytes: int = _DEFAULT_MAX_FILE_BYTES,
    ):
        self.source_type = source_type
        self._explicit_prefix: Optional[str] = (
            _normalize_prefix(strip_prefix) if strip_prefix is not None else None
        )
        self.detected_prefix: Optional[str] = self._explicit_prefix
        self.max_file_bytes = max(0, int(max_file_bytes))
        self.entry_count = 0
        self.rejected_paths: List[str] = []

        self.files: Dict[str, bytes] = {}
        self.symlinks: Dict[str, str] = {}
        self.hardlinks: Dict[str, str] = {}
        self.dirs: Set[str] = set()
        self.dir_children: Dict[str, List[str]] = {}
        self._dir_child_sets: Dict[str, Set[str]] = {}
        self.suid_paths: List[str] = []
        self._inventory_map: Dict[str, Dict[str, Dict[str, Any]]] = {
            'usr_local_bin': {},
            'opt': {},
            'usr_lib_firmware': {},
        }

    @property
    def strip_prefix(self) -> str:
        return self.detected_prefix or ''

    def _strip_member_path(self, raw_name: str) -> Optional[str]:
        norm = _normalize_archive_path(raw_name)
        if norm is None:
            if len(self.rejected_paths) < 100:
                self.rejected_paths.append(raw_name)
            return None
        if not norm:
            return ''

        if self.detected_prefix is None:
            parts = norm.split('/')
            if parts[0] in _ROOTFS_ROOT_DIRS:
                self.detected_prefix = ''
            elif parts[-1] in _ROOTFS_ROOT_DIRS:
                self.detected_prefix = '/'.join(parts[:-1])
            else:
                for idx, comp in enumerate(parts):
                    if comp in _ROOTFS_ROOT_DIRS:
                        self.detected_prefix = '/'.join(parts[:idx])
                        break

        prefix = self.detected_prefix or ''
        if prefix:
            if norm == prefix:
                return ''
            if norm.startswith(prefix + '/'):
                return norm[len(prefix) + 1:]
            return None
        return norm

    def _record_dir_child(self, rel_path: str) -> None:
        parent = posixpath.dirname(rel_path)
        name = posixpath.basename(rel_path)
        if not name:
            return
        if (
            parent in _WANTS_DIRS
            or parent == 'etc/sudoers.d'
            or parent == 'etc'
            or parent == 'etc/ssh'
            or parent.startswith(('usr/local/bin', 'opt', 'usr/lib/firmware'))
        ):
            seen = self._dir_child_sets.setdefault(parent, set())
            if name not in seen:
                seen.add(name)
                self.dir_children.setdefault(parent, []).append(name)

    @staticmethod
    def _needs_text_capture(rel_path: str) -> bool:
        return (
            rel_path.startswith('etc/')
            or rel_path in _SHIM_PATHS
            or rel_path in _EXTRA_TEXT_PATHS
        )

    @staticmethod
    def _inventory_bucket(rel_path: str) -> Optional[Tuple[str, bool]]:
        for bucket, pfx, compute_hash in _INVENTORY_PREFIXES:
            if rel_path.startswith(pfx) and len(rel_path) > len(pfx):
                return (bucket, compute_hash)
        return None

    def _process_entry_with_rel(
        self,
        *,
        raw_name: str,
        rel: Optional[str],
        kind: str,  # 'dir' | 'file' | 'symlink' | 'hardlink' | 'other'
        mode: int,
        size: int,
        link_target: str,
        read_stream: Optional[BinaryIO],
    ) -> None:
        self.entry_count += 1
        if rel is None or rel == '':
            return

        if kind == 'dir':
            if (
                rel.startswith('etc/')
                or rel == 'etc'
                or rel in _WANTS_DIRS
                or rel.startswith(('usr/local/bin', 'opt', 'usr/lib/firmware'))
            ):
                self.dirs.add(rel)
                self._record_dir_child(rel)
            return

        self._record_dir_child(rel)

        if kind == 'symlink':
            if (
                rel.startswith('etc/')
                or any(rel.startswith(w + '/') for w in _WANTS_DIRS)
                or rel in _SHIM_PATHS
                or rel in _EXTRA_TEXT_PATHS
            ):
                self.symlinks[rel] = link_target
            inv = self._inventory_bucket(rel)
            if inv is not None:
                bucket, _ = inv
                self._inventory_map[bucket][rel] = {
                    'path': '/' + rel,
                    'size': 0,
                    'type': 'symlink',
                    'link_target': link_target,
                    'is_elf': False,
                    'elf_arch': None,
                    'stripped': None,
                    'sha256': None,
                }
            return

        if kind == 'hardlink':
            norm_link = self._strip_member_path(link_target) if link_target else None
            if norm_link:
                if self._needs_text_capture(rel):
                    self.hardlinks[rel] = norm_link
                if norm_link in self.files and self._needs_text_capture(rel):
                    self.files[rel] = self.files[norm_link]
                inv = self._inventory_bucket(rel)
                if inv is not None:
                    bucket, _ = inv
                    existing = self._inventory_map[bucket].get(norm_link)
                    if existing is not None:
                        copied = dict(existing)
                        copied['path'] = '/' + rel
                        self._inventory_map[bucket][rel] = copied
            return

        if kind != 'file':
            return

        if mode & 0o4000:
            self.suid_paths.append('/' + rel)

        want_text = self._needs_text_capture(rel) and size <= self.max_file_bytes
        inv = self._inventory_bucket(rel)

        if not want_text and inv is None:
            return

        data_bytes: Optional[bytes] = None
        prefix_bytes = b''
        sha256_hex: Optional[str] = None
        hash_allowed = inv is not None and inv[1] and size <= _INVENTORY_HASH_MAX_BYTES

        if read_stream is not None:
            if want_text or (inv is not None and hash_allowed and size <= self.max_file_bytes):
                data_bytes = _read_bounded(read_stream, min(size, self.max_file_bytes))
                prefix_bytes = data_bytes[:64]
                if hash_allowed:
                    sha256_hex = hashlib.sha256(data_bytes).hexdigest()
            elif inv is not None and not hash_allowed and size <= self.max_file_bytes:
                # Peek 64-byte header first; only read full file if it is an ELF
                prefix_bytes = _read_bounded(read_stream, min(size, 64))
                if prefix_bytes[:4] == b'\x7fELF':
                    rest = _read_bounded(read_stream, max(0, size - len(prefix_bytes)))
                    data_bytes = prefix_bytes + rest
            elif inv is not None:
                # Large inventory file (> max_file_bytes): stream-hash without buffering
                h = hashlib.sha256() if hash_allowed else None
                remaining = size
                first = True
                while remaining > 0:
                    chunk = read_stream.read(min(_READ_CHUNK_BYTES, remaining))
                    if not chunk:
                        break
                    if first:
                        prefix_bytes = chunk[:64]
                        first = False
                    if h is not None:
                        h.update(chunk)
                    remaining -= len(chunk)
                if h is not None:
                    sha256_hex = h.hexdigest()

        if want_text and data_bytes is not None:
            self.files[rel] = data_bytes

        if inv is not None:
            bucket, _ = inv
            if data_bytes is not None:
                is_elf, elf_arch, stripped = _inspect_elf_bytes(data_bytes)
            else:
                is_elf, elf_arch = _elf_header_info(prefix_bytes)
                stripped = None
            self._inventory_map[bucket][rel] = {
                'path': '/' + rel,
                'size': size,
                'type': 'file',
                'link_target': None,
                'is_elf': is_elf,
                'elf_arch': elf_arch,
                'stripped': stripped,
                'sha256': sha256_hex,
            }

    def resolve_path(self, rel_path: str) -> Optional[str]:
        """Resolve symlinks and hardlinks safely within the archive."""
        norm = _normalize_archive_path(rel_path)
        if norm is None:
            return None
        cur = norm
        seen: Set[str] = set()
        for _ in range(_MAX_SYMLINK_HOPS):
            if cur in seen:
                return None
            seen.add(cur)
            if cur in self.files or cur in self.dirs or cur in self.dir_children:
                return cur
            if cur in self.symlinks:
                resolved = _resolve_safe_link_target(cur, self.symlinks[cur])
                if resolved is None:
                    return None
                cur = resolved
                continue
            if cur in self.hardlinks:
                cur = self.hardlinks[cur]
                continue
            return None
        return None

    def read_bytes(self, rel_path: str) -> Optional[bytes]:
        resolved = self.resolve_path(rel_path)
        if resolved is None:
            return None
        return self.files.get(resolved)

    def read_text(self, rel_path: str) -> Optional[str]:
        raw = self.read_bytes(rel_path)
        if raw is None:
            return None
        return raw.decode('utf-8', errors='replace')

    def exists(self, rel_path: str) -> bool:
        norm = _normalize_archive_path(rel_path)
        if norm is None:
            return False
        if norm == '':
            return True
        return (
            self.resolve_path(norm) is not None
            or any(norm in bucket for bucket in self._inventory_map.values())
        )

    def list_dir(self, rel_path: str) -> List[str]:
        resolved = self.resolve_path(rel_path)
        if resolved is None:
            return []
        return list(self.dir_children.get(resolved, []))

    def inventory(self) -> Dict[str, Any]:
        bins = sorted(self._inventory_map['usr_local_bin'].values(), key=lambda e: e['path'])
        opts = sorted(self._inventory_map['opt'].values(), key=lambda e: e['path'])
        fws = sorted(self._inventory_map['usr_lib_firmware'].values(), key=lambda e: e['path'])
        return _build_inventory_summary(bins, opts, fws)


def _build_inventory_summary(
    bins: List[Dict[str, Any]],
    opts: List[Dict[str, Any]],
    fws: List[Dict[str, Any]],
) -> Dict[str, Any]:
    all_items = bins + opts + fws
    elf_count = sum(1 for item in all_items if item.get('is_elf'))
    fpga_count = sum(
        1 for item in fws
        if item.get('type') == 'file' and item['path'].endswith(_FPGA_PAYLOAD_EXTS)
    )
    return {
        'usr_local_bin': bins,
        'opt': opts,
        'usr_lib_firmware': fws,
        'counts': {
            'usr_local_bin': len(bins),
            'opt': len(opts),
            'usr_lib_firmware': len(fws),
            'elf_binaries': elf_count,
            'fpga_payloads': fpga_count,
            'total': len(all_items),
        },
    }


def _read_bounded(stream: BinaryIO, n: int) -> bytes:
    """Read up to n bytes from stream safely."""
    if n <= 0:
        return b''
    chunks: List[bytes] = []
    remaining = n
    while remaining > 0:
        chunk = stream.read(min(_READ_CHUNK_BYTES, remaining))
        if not chunk:
            break
        chunks.append(chunk)
        remaining -= len(chunk)
    return b''.join(chunks)


def _read_exact(stream: BinaryIO, n: int) -> bytes:
    """Read exactly n bytes or raise ValueError on unexpected EOF."""
    if n == 0:
        return b''
    buf = bytearray()
    while len(buf) < n:
        chunk = stream.read(n - len(buf))
        if not chunk:
            raise ValueError(f'Unexpected EOF in CPIO archive (expected {n} bytes, got {len(buf)})')
        buf.extend(chunk)
    return bytes(buf)


def _skip_exact(stream: BinaryIO, n: int) -> None:
    """Skip exactly n bytes on a potentially non-seekable stream."""
    remaining = n
    while remaining > 0:
        chunk = stream.read(min(_READ_CHUNK_BYTES, remaining))
        if not chunk:
            raise ValueError('Unexpected EOF while skipping CPIO payload')
        remaining -= len(chunk)


def _open_cpio_stream(cpio_path: Path) -> BinaryIO:
    """Open CPIO stream transparently handling gzip, xz/lzma, and bz2 wrappers."""
    with cpio_path.open('rb') as probe:
        magic = probe.read(6)
    if not magic:
        raise ValueError(f'Empty CPIO archive: {cpio_path}')

    lower = cpio_path.name.lower()
    if magic[:2] == b'\x1f\x8b' or lower.endswith('.gz'):
        return gzip.open(cpio_path, 'rb')
    if magic[:6] == b'\xfd7zXZ\x00' or lower.endswith('.xz'):
        return lzma.open(cpio_path, 'rb')
    if magic[:3] == b'BZh' or lower.endswith('.bz2'):
        return bz2.BZ2File(cpio_path, 'rb')
    return cpio_path.open('rb')


# ── main scanner class ────────────────────────────────────────────────────────

class EmbeddedRootfsScanner:
    """
    Security scanner for embedded Linux rootfs images.

    Accepts an extracted directory tree, a raw disk image (WIC/img),
    a tar archive (`from_tar`), or a CPIO archive (`from_cpio`).
    """

    def __init__(
        self,
        rootfs_dir: Optional[str] = None,
        disk_extractor=None,
        archive_vfs: Optional[_ArchiveVFS] = None,
        max_file_bytes: int = _DEFAULT_MAX_FILE_BYTES,
    ):
        self._dir = Path(rootfs_dir).resolve() if rootfs_dir else None
        self._ext = disk_extractor  # DiskImageExtractor or None
        self._vfs = archive_vfs
        self._max_file_bytes = max(0, int(max_file_bytes))

    @classmethod
    def from_dir(
        cls,
        rootfs_dir: str,
        *,
        max_file_bytes: int = _DEFAULT_MAX_FILE_BYTES,
    ) -> 'EmbeddedRootfsScanner':
        """Build scanner from an already-extracted rootfs directory tree."""
        return cls(rootfs_dir=rootfs_dir, max_file_bytes=max_file_bytes)

    @classmethod
    def from_image(cls, image_path: str, partition_index: int = 1) -> 'EmbeddedRootfsScanner':
        """Build scanner from a raw WIC/img disk image.

        partition_index: 0-based index of the rootfs partition (default 1 = second partition).
        Requires DiskImageExtractor and Sleuth Kit (fls/icat) to be available.
        """
        from ablation.analyzers.disk_image_extractor import DiskImageExtractor
        ext = DiskImageExtractor.from_path(image_path, partition_index=partition_index)
        return cls(disk_extractor=ext)

    @classmethod
    def from_tar(
        cls,
        tar_path: str,
        *,
        strip_prefix: Optional[str] = None,
        max_file_bytes: int = _DEFAULT_MAX_FILE_BYTES,
    ) -> 'EmbeddedRootfsScanner':
        """Build scanner by single-pass streaming a tar archive (.tar, .tar.gz, .tar.bz2, .tar.xz)."""
        path_obj = Path(tar_path)
        if not path_obj.is_file():
            raise ValueError(f'Tar archive not found: {tar_path}')
        if path_obj.stat().st_size == 0:
            raise ValueError(f'Empty tar archive: {tar_path}')

        vfs = _ArchiveVFS('tar', strip_prefix=strip_prefix, max_file_bytes=max_file_bytes)
        try:
            with tarfile.open(path_obj, 'r:*') as tf:
                while True:
                    member = tf.next()
                    if member is None:
                        break
                    if member.isdir():
                        kind = 'dir'
                    elif member.issym():
                        kind = 'symlink'
                    elif member.islnk():
                        kind = 'hardlink'
                    elif member.isreg():
                        kind = 'file'
                    else:
                        kind = 'other'

                    rel_preview = vfs._strip_member_path(member.name)
                    stream = None
                    if kind == 'file' and rel_preview:
                        need_read = (
                            (vfs._needs_text_capture(rel_preview) and member.size <= vfs.max_file_bytes)
                            or vfs._inventory_bucket(rel_preview) is not None
                        )
                        if need_read:
                            stream = tf.extractfile(member)

                    vfs._process_entry_with_rel(
                        raw_name=member.name,
                        rel=rel_preview,
                        kind=kind,
                        mode=member.mode,
                        size=max(0, int(member.size)),
                        link_target=member.linkname or '',
                        read_stream=stream,
                    )
                    if stream is not None:
                        stream.close()
                    tf.members.clear()
        except (tarfile.TarError, EOFError, OSError, lzma.LZMAError) as exc:
            raise ValueError(f'Invalid or corrupt tar archive {tar_path}: {exc}') from exc

        if vfs.entry_count == 0:
            raise ValueError(f'Empty tar archive (0 entries): {tar_path}')

        return cls(archive_vfs=vfs, max_file_bytes=max_file_bytes)

    @classmethod
    def from_cpio(
        cls,
        cpio_path: str,
        *,
        strip_prefix: Optional[str] = None,
        max_file_bytes: int = _DEFAULT_MAX_FILE_BYTES,
    ) -> 'EmbeddedRootfsScanner':
        """Build scanner by single-pass streaming a CPIO archive (070701/070702/070707 + gz/xz/bz2)."""
        path_obj = Path(cpio_path)
        if not path_obj.is_file():
            raise ValueError(f'CPIO archive not found: {cpio_path}')
        if path_obj.stat().st_size == 0:
            raise ValueError(f'Empty CPIO archive: {cpio_path}')

        vfs = _ArchiveVFS('cpio', strip_prefix=strip_prefix, max_file_bytes=max_file_bytes)
        try:
            with _open_cpio_stream(path_obj) as stream:
                saw_trailer = False
                while True:
                    magic = stream.read(6)
                    if not magic:
                        break
                    if len(magic) < 6:
                        raise ValueError('Truncated CPIO header magic')

                    if magic in (b'070701', b'070702'):
                        hdr_rest = _read_exact(stream, 104)
                        fields = [int(hdr_rest[i:i + 8], 16) for i in range(0, 104, 8)]
                        _ino, mode, _uid, _gid, _nlink, _mtime, filesize, _dmaj, _dmin, _rmaj, _rmin, namesize, _chk = fields
                        hdr_len = 110
                        align4 = True
                    elif magic == b'070707':
                        hdr_rest = _read_exact(stream, 70)
                        mode = int(hdr_rest[12:18], 8)
                        namesize = int(hdr_rest[53:59], 8)
                        filesize = int(hdr_rest[59:70], 8)
                        hdr_len = 76
                        align4 = False
                    else:
                        raise ValueError(f'Unsupported or corrupt CPIO magic: {magic!r}')

                    if namesize < 1 or namesize > 1024 * 1024:
                        raise ValueError(f'Invalid CPIO namesize: {namesize}')

                    name_raw = _read_exact(stream, namesize)
                    if align4:
                        name_pad = (4 - ((hdr_len + namesize) % 4)) % 4
                        if name_pad:
                            _read_exact(stream, name_pad)

                    if name_raw.endswith(b'\x00'):
                        name_body = name_raw[:-1]
                    else:
                        name_body = name_raw
                    raw_name = name_body.decode('utf-8', errors='surrogateescape')

                    if raw_name == 'TRAILER!!!':
                        saw_trailer = True
                        break

                    if stat.S_ISDIR(mode):
                        kind = 'dir'
                    elif stat.S_ISLNK(mode):
                        kind = 'symlink'
                    elif stat.S_ISREG(mode):
                        kind = 'file'
                    else:
                        kind = 'other'

                    rel_preview = vfs._strip_member_path(raw_name)
                    link_target = ''

                    if kind == 'symlink':
                        target_bytes = _read_exact(stream, filesize)
                        link_target = target_bytes.decode('utf-8', errors='surrogateescape')
                        vfs._process_entry_with_rel(
                            raw_name=raw_name,
                            rel=rel_preview,
                            kind=kind,
                            mode=mode,
                            size=0,
                            link_target=link_target,
                            read_stream=None,
                        )
                    elif kind == 'file':
                        need_read = bool(
                            rel_preview and (
                                (vfs._needs_text_capture(rel_preview) and filesize <= vfs.max_file_bytes)
                                or vfs._inventory_bucket(rel_preview) is not None
                            )
                        )
                        if need_read:
                            # Wrap stream so _process_entry reads exact filesize bytes
                            bounded = _LimitedReader(stream, filesize)
                            vfs._process_entry_with_rel(
                                raw_name=raw_name,
                                rel=rel_preview,
                                kind=kind,
                                mode=mode,
                                size=filesize,
                                link_target='',
                                read_stream=bounded,  # type: ignore[arg-type]
                            )
                            if bounded.remaining > 0:
                                _skip_exact(stream, bounded.remaining)
                        else:
                            _skip_exact(stream, filesize)
                            vfs._process_entry_with_rel(
                                raw_name=raw_name,
                                rel=rel_preview,
                                kind=kind,
                                mode=mode,
                                size=filesize,
                                link_target='',
                                read_stream=None,
                            )
                    else:
                        if filesize:
                            _skip_exact(stream, filesize)
                        vfs._process_entry_with_rel(
                            raw_name=raw_name,
                            rel=rel_preview,
                            kind=kind,
                            mode=mode,
                            size=filesize,
                            link_target='',
                            read_stream=None,
                        )

                    if align4:
                        data_pad = (4 - (filesize % 4)) % 4
                        if data_pad:
                            _read_exact(stream, data_pad)

                if vfs.entry_count == 0 and not saw_trailer:
                    raise ValueError(f'Empty CPIO archive: {cpio_path}')
        except (OSError, EOFError, ValueError, lzma.LZMAError) as exc:
            if isinstance(exc, ValueError):
                raise
            raise ValueError(f'Invalid or corrupt CPIO archive {cpio_path}: {exc}') from exc

        return cls(archive_vfs=vfs, max_file_bytes=max_file_bytes)

    # ── file access abstraction ───────────────────────────────────────────────

    def _read_file(self, rel_path: str) -> Optional[str]:
        """Read a file from the rootfs as text across directory, image, or archive sources."""
        if self._vfs is not None:
            return self._vfs.read_text(rel_path)
        if self._dir is not None:
            p = self._dir / rel_path.lstrip('/')
            try:
                if p.is_symlink():
                    resolved = p.resolve()
                    if not resolved.is_relative_to(self._dir):
                        return None
                if p.stat().st_size > self._max_file_bytes:
                    return None
                return p.read_text(errors='replace')
            except (OSError, IsADirectoryError):
                return None
        if self._ext is not None:
            try:
                raw = self._ext.read_path(rel_path)
                return raw.decode('utf-8', errors='replace') if raw else None
            except Exception:
                return None
        return None

    def _file_exists(self, rel_path: str) -> bool:
        if self._vfs is not None:
            return self._vfs.exists(rel_path)
        if self._dir is not None:
            return (self._dir / rel_path.lstrip('/')).exists()
        if self._ext is not None:
            return self._ext.path_exists(rel_path)
        return False

    def _list_dir(self, rel_path: str) -> List[str]:
        """Return entry names in a directory (not recursive)."""
        if self._vfs is not None:
            return self._vfs.list_dir(rel_path)
        if self._dir is not None:
            p = self._dir / rel_path.lstrip('/')
            try:
                return sorted(e.name for e in p.iterdir())
            except (OSError, NotADirectoryError):
                return []
        if self._ext is not None:
            try:
                return self._ext.list_path(rel_path)
            except Exception:
                return []
        return []

    def _find_suid(self) -> List[str]:
        """Return list of SUID binary paths."""
        if self._vfs is not None:
            return list(self._vfs.suid_paths)
        if self._dir is not None:
            results: List[str] = []
            try:
                out = subprocess.check_output(
                    ['find', str(self._dir), '-perm', '-4000', '-type', 'f'],
                    stderr=subprocess.DEVNULL,
                    timeout=30,
                )
                for line in out.decode(errors='replace').splitlines():
                    rel = line[len(str(self._dir)):]
                    results.append(rel or line)
            except (subprocess.SubprocessError, FileNotFoundError):
                pass
            return results
        if self._ext is not None:
            try:
                return self._ext.find_suid()
            except Exception:
                return []
        return []

    # ── inventory & metadata ──────────────────────────────────────────────────

    def inventory(self) -> Dict[str, Any]:
        """Return structured inventory under /usr/local/bin/, /opt/, and /usr/lib/firmware/."""
        if self._vfs is not None:
            return self._vfs.inventory()
        if self._dir is not None:
            buckets: Dict[str, List[Dict[str, Any]]] = {
                'usr_local_bin': [],
                'opt': [],
                'usr_lib_firmware': [],
            }
            for bucket, pfx, compute_hash in _INVENTORY_PREFIXES:
                base = self._dir / pfx.rstrip('/')
                if not base.is_dir():
                    continue
                items: List[Dict[str, Any]] = []
                for root, _dirs, files in os.walk(base, followlinks=False):
                    root_path = Path(root)
                    # Also include symlinked directories or files under base
                    for name in sorted(files):
                        fp = root_path / name
                        rel = '/' + fp.relative_to(self._dir).as_posix()
                        items.append(self._inspect_dir_inventory_item(fp, rel, compute_hash))
                    for dname in sorted(_dirs):
                        dp = root_path / dname
                        if dp.is_symlink():
                            rel = '/' + dp.relative_to(self._dir).as_posix()
                            items.append(self._inspect_dir_inventory_item(dp, rel, compute_hash))
                items.sort(key=lambda e: e['path'])
                buckets[bucket] = items
            return _build_inventory_summary(
                buckets['usr_local_bin'],
                buckets['opt'],
                buckets['usr_lib_firmware'],
            )
        return _build_inventory_summary([], [], [])

    def _inspect_dir_inventory_item(
        self,
        fp: Path,
        rel: str,
        compute_hash: bool,
    ) -> Dict[str, Any]:
        if fp.is_symlink():
            try:
                target = os.readlink(fp)
            except OSError:
                target = ''
            return {
                'path': rel,
                'size': 0,
                'type': 'symlink',
                'link_target': target,
                'is_elf': False,
                'elf_arch': None,
                'stripped': None,
                'sha256': None,
            }
        try:
            size = fp.stat().st_size
        except OSError:
            size = 0

        is_elf = False
        elf_arch: Optional[str] = None
        stripped: Optional[bool] = None
        sha256_hex: Optional[str] = None
        hash_allowed = compute_hash and size <= _INVENTORY_HASH_MAX_BYTES

        try:
            if size <= self._max_file_bytes:
                data = fp.read_bytes()
                is_elf, elf_arch, stripped = _inspect_elf_bytes(data)
                if hash_allowed:
                    sha256_hex = hashlib.sha256(data).hexdigest()
            else:
                with fp.open('rb') as f:
                    prefix = f.read(64)
                    is_elf, elf_arch = _elf_header_info(prefix)
                    if hash_allowed:
                        h = hashlib.sha256()
                        h.update(prefix)
                        while True:
                            chunk = f.read(_READ_CHUNK_BYTES)
                            if not chunk:
                                break
                            h.update(chunk)
                        sha256_hex = h.hexdigest()
        except OSError:
            pass

        return {
            'path': rel,
            'size': size,
            'type': 'file',
            'link_target': None,
            'is_elf': is_elf,
            'elf_arch': elf_arch,
            'stripped': stripped,
            'sha256': sha256_hex,
        }

    def _parse_passwd_accounts(self) -> List[Tuple[str, str, str, str]]:
        """Return list of (user, pw_inline, uid, shell) from /etc/passwd."""
        passwd = self._read_file('/etc/passwd')
        if passwd is None:
            return []
        accounts: List[Tuple[str, str, str, str]] = []
        for line in passwd.splitlines():
            parts = line.split(':')
            if len(parts) < 7:
                continue
            accounts.append((parts[0], parts[1], parts[2].strip(), parts[6].strip()))
        return accounts

    def _parse_privileged_groups(self) -> Dict[str, List[str]]:
        """Return mapping of privileged group -> member list from /etc/group."""
        group_txt = self._read_file('/etc/group')
        groups: Dict[str, List[str]] = {g: [] for g in _PRIVILEGED_GROUPS}
        if group_txt is None:
            return groups
        for line in group_txt.splitlines():
            parts = line.split(':')
            if len(parts) < 4:
                continue
            gname = parts[0].strip()
            if gname in groups:
                members = [m.strip() for m in parts[3].split(',') if m.strip()]
                groups[gname] = members
        return groups

    def metadata(self) -> Dict[str, Any]:
        """Return structured rootfs metadata summary."""
        if self._vfs is not None:
            source_type = self._vfs.source_type
            strip_prefix = self._vfs.strip_prefix
            entry_count = self._vfs.entry_count
        elif self._dir is not None:
            source_type = 'dir'
            strip_prefix = ''
            entry_count = 0
        elif self._ext is not None:
            source_type = 'image'
            strip_prefix = ''
            entry_count = 0
        else:
            source_type = 'unknown'
            strip_prefix = ''
            entry_count = 0

        hostname_raw = self._read_file('/etc/hostname')
        hostname = hostname_raw.strip() if hostname_raw and hostname_raw.strip() else None

        login_users: List[str] = []
        for user, _pw, _uid, shell in self._parse_passwd_accounts():
            shell_base = shell.rsplit('/', 1)[-1] if shell else ''
            if shell_base not in _NON_LOGIN_SHELLS:
                login_users.append(user)

        priv_groups = self._parse_privileged_groups()
        os_release = self._read_file('/etc/os-release')

        return {
            'source_type': source_type,
            'strip_prefix': strip_prefix,
            'entry_count': entry_count,
            'hostname': hostname,
            'login_users': login_users,
            'wheel_members': list(priv_groups.get('wheel', [])),
            'privileged_groups': priv_groups,
            'os_release': os_release.strip() if os_release else None,
        }

    # ── individual checks ─────────────────────────────────────────────────────

    def _check_shadow(self) -> List[RootfsFinding]:
        findings: List[RootfsFinding] = []
        shadow = self._read_file('/etc/shadow')
        if shadow is None:
            return findings
        for line in shadow.splitlines():
            parts = line.split(':')
            if len(parts) < 2:
                continue
            user, pw_hash = parts[0], parts[1]
            if pw_hash == '' or pw_hash == '0':
                findings.append(RootfsFinding(
                    severity=_HIGH, category='CREDENTIAL',
                    title=f'Empty password for user "{user}"',
                    detail=f'/etc/shadow: {line[:80]}',
                ))
            elif pw_hash in _LOCKED_SHADOW_MARKERS:
                pass  # standard locked / disabled account marker - not a finding
            elif pw_hash.startswith('!'):
                # Locked account preserving a valid crypt hash (e.g. !$6$..., !$y$...)
                unlocked = pw_hash.lstrip('!')
                if len(unlocked) < 13 or not unlocked.startswith('$'):
                    findings.append(RootfsFinding(
                        severity=_MEDIUM, category='CREDENTIAL',
                        title=f'Unusual shadow hash for user "{user}"',
                        detail=f'/etc/shadow hash field: {pw_hash[:40]}',
                    ))
            elif len(pw_hash) < 13 or not pw_hash.startswith('$'):
                findings.append(RootfsFinding(
                    severity=_MEDIUM, category='CREDENTIAL',
                    title=f'Unusual shadow hash for user "{user}"',
                    detail=f'/etc/shadow hash field: {pw_hash[:40]}',
                ))
        return findings

    def _check_passwd(self) -> List[RootfsFinding]:
        findings: List[RootfsFinding] = []
        for user, pw_inline, uid, shell in self._parse_passwd_accounts():
            if pw_inline not in ('x', '*', ''):
                findings.append(RootfsFinding(
                    severity=_HIGH, category='CREDENTIAL',
                    title=f'Inline password in /etc/passwd for "{user}"',
                    detail=f'uid={uid} shell={shell}',
                ))
            if uid == '0' and user != 'root':
                findings.append(RootfsFinding(
                    severity=_HIGH, category='CREDENTIAL',
                    title=f'Non-root UID 0 account "{user}" in /etc/passwd',
                    detail=f'uid={uid} shell={shell}',
                ))
            shell_base = shell.rsplit('/', 1)[-1] if shell else ''
            if user != 'root' and shell_base not in _NON_LOGIN_SHELLS:
                findings.append(RootfsFinding(
                    severity=_INFO, category='CREDENTIAL',
                    title=f'Non-root login account "{user}"',
                    detail=f'uid={uid} shell={shell}',
                ))
        return findings

    def _check_group_and_sudoers(self) -> List[RootfsFinding]:
        findings: List[RootfsFinding] = []
        priv_groups = self._parse_privileged_groups()
        for grp in _PRIVILEGED_GROUPS:
            members = priv_groups.get(grp, [])
            if members:
                findings.append(RootfsFinding(
                    severity=_INFO, category='CREDENTIAL',
                    title=f'Privileged group "{grp}" members: {", ".join(members)}',
                    detail=f'/etc/group: {grp} ({len(members)} member(s))',
                ))

        sudoers_files: List[Tuple[str, str]] = []
        main_sudoers = self._read_file('/etc/sudoers')
        if main_sudoers is not None:
            sudoers_files.append(('/etc/sudoers', main_sudoers))

        for entry in sorted(self._list_dir('/etc/sudoers.d')):
            if entry in ('README', '.', '..') or entry.startswith('.') or entry.endswith('~'):
                continue
            drop_path = f'/etc/sudoers.d/{entry}'
            content = self._read_file(drop_path)
            if content is not None:
                sudoers_files.append((drop_path, content))

        for src_path, content in sudoers_files:
            for raw_line in content.splitlines():
                line = raw_line.strip()
                if not line or line.startswith('#'):
                    continue
                if line.startswith(('Defaults', 'User_Alias', 'Host_Alias', 'Cmnd_Alias', 'Runas_Alias')):
                    continue
                if '=' not in line:
                    continue

                who = line.split(None, 1)[0]
                rhs = line.split('=', 1)[1]
                if re.search(r'\bNOPASSWD\s*:\s*ALL\b', rhs):
                    findings.append(RootfsFinding(
                        severity=_HIGH, category='CREDENTIAL',
                        title=f'Passwordless sudo (NOPASSWD: ALL) for {who}',
                        detail=f'{src_path}: {line[:120]}',
                    ))
                    continue

                if who == 'root' and re.match(r'^\(ALL(?::ALL)?\)\s+ALL$', rhs.strip()):
                    continue

                if who.startswith('%'):
                    grp_name = who[1:]
                    members = priv_groups.get(grp_name, [])
                    if members:
                        findings.append(RootfsFinding(
                            severity=_LOW, category='CREDENTIAL',
                            title=f'Sudo rule for {who} (members: {", ".join(members)})',
                            detail=f'{src_path}: {line[:120]}',
                        ))
                    else:
                        findings.append(RootfsFinding(
                            severity=_INFO, category='CREDENTIAL',
                            title=f'Sudo rule for {who} (no members in /etc/group)',
                            detail=f'{src_path}: {line[:120]}',
                        ))
                else:
                    findings.append(RootfsFinding(
                        severity=_LOW, category='CREDENTIAL',
                        title=f'Sudo rule for user "{who}"',
                        detail=f'{src_path}: {line[:120]}',
                    ))
        return findings

    def _check_inetd(self) -> List[RootfsFinding]:
        findings: List[RootfsFinding] = []
        inetd = self._read_file('/etc/inetd.conf')
        if inetd is None:
            return findings
        dangerous = {'telnet', 'ftp', 'rsh', 'rlogin', 'rexec', 'tftp'}
        for line in inetd.splitlines():
            line = line.strip()
            if not line or line.startswith('#'):
                continue
            service = line.split()[0].lower() if line.split() else ''
            if service in dangerous:
                fields = line.split()
                svc_user = fields[4] if len(fields) > 4 else ''
                sev = _HIGH if svc_user == 'root' else _MEDIUM
                findings.append(RootfsFinding(
                    severity=sev, category='INETD',
                    title=f'inetd: {service} enabled (user={svc_user or "?"})',
                    detail=f'/etc/inetd.conf: {line[:120]}',
                ))
            elif service and not line.startswith('#'):
                findings.append(RootfsFinding(
                    severity=_INFO, category='INETD',
                    title=f'inetd: {service} configured',
                    detail=f'/etc/inetd.conf: {line[:120]}',
                ))
        return findings

    def _check_ssh_config(self) -> List[RootfsFinding]:
        findings: List[RootfsFinding] = []
        sshd = self._read_file('/etc/ssh/sshd_config')
        if sshd is None:
            return findings

        settings: Dict[str, str] = {}
        for line in sshd.splitlines():
            line = line.strip()
            if not line or line.startswith('#'):
                continue
            parts = line.split(None, 1)
            if len(parts) == 2:
                val = parts[1].split('#', 1)[0].strip().lower()
                settings[parts[0].lower()] = val

        permit_root = settings.get('permitrootlogin', 'prohibit-password')
        permit_empty = settings.get('permitemptypasswords', 'no')
        password_auth = settings.get('passwordauthentication', 'yes')
        kbd_auth = settings.get('kbdinteractiveauthentication', 'no')
        use_pam = settings.get('usepam', 'no')
        x11_fwd = settings.get('x11forwarding', 'no')

        if 'yes' in permit_root:
            findings.append(RootfsFinding(
                severity=_HIGH, category='SSH',
                title='SSH: PermitRootLogin yes',
                detail=f'sshd_config: PermitRootLogin {permit_root}',
            ))
        if 'yes' in permit_empty:
            findings.append(RootfsFinding(
                severity=_HIGH, category='SSH',
                title='SSH: PermitEmptyPasswords yes',
                detail=f'sshd_config: PermitEmptyPasswords {permit_empty}',
            ))
        if 'yes' in password_auth and 'yes' not in kbd_auth and 'yes' in use_pam:
            findings.append(RootfsFinding(
                severity=_MEDIUM, category='SSH',
                title='SSH: PasswordAuthentication yes with UsePAM yes (PAM-based auth active)',
                detail=f'sshd_config: PasswordAuthentication={password_auth} UsePAM={use_pam}',
            ))
        if 'yes' in x11_fwd:
            findings.append(RootfsFinding(
                severity=_LOW, category='SSH',
                title='SSH: X11Forwarding yes',
                detail=f'sshd_config: X11Forwarding {x11_fwd}',
            ))
        return findings

    def _resolve_wants_entry_target(self, wants_dir: str, entry: str) -> str:
        """Return a canonical rootfs-relative target path for a systemd wants entry."""
        rel_entry = posixpath.join(wants_dir.lstrip('/'), entry)
        if self._dir is not None:
            entry_path = self._dir / rel_entry
            if entry_path.is_symlink():
                try:
                    raw_target = os.readlink(entry_path)
                except OSError:
                    return f'{wants_dir}/{entry}'
                if self._dir != Path('/') and raw_target.startswith('/'):
                    try:
                        abs_resolved = Path(raw_target).resolve()
                        if abs_resolved.is_relative_to(self._dir):
                            return '/' + abs_resolved.relative_to(self._dir).as_posix()
                    except OSError:
                        pass
                safe_rel = _resolve_safe_link_target(rel_entry, raw_target)
                if safe_rel is None:
                    return f'{wants_dir}/{entry}'
                try:
                    cand = (self._dir / safe_rel).resolve()
                    if cand.is_relative_to(self._dir):
                        return '/' + cand.relative_to(self._dir).as_posix()
                except OSError:
                    pass
                return '/' + safe_rel
            try:
                cand = entry_path.resolve()
                if cand.is_relative_to(self._dir):
                    return '/' + cand.relative_to(self._dir).as_posix()
            except OSError:
                pass
            return f'{wants_dir}/{entry}'

        if self._vfs is not None:
            link_target = self._vfs.symlinks.get(rel_entry)
            if link_target:
                safe_rel = _resolve_safe_link_target(rel_entry, link_target)
                if safe_rel is not None:
                    return '/' + safe_rel
            return f'{wants_dir}/{entry}'

        return f'{wants_dir}/{entry}'

    def _check_systemd_autostart(self) -> List[RootfsFinding]:
        findings: List[RootfsFinding] = []
        wants_dirs = ['/' + d for d in _WANTS_DIRS]
        risky = {
            'tcf-agent.service':  (_HIGH,   'DEBUG',   'TCF agent (Xilinx remote debugger, no auth)'),
            'telnet.service':     (_HIGH,   'SERVICE', 'Telnet service (cleartext, no auth)'),
            'inetd.service':      (_MEDIUM, 'SERVICE', 'inetd (check /etc/inetd.conf for dangerous services)'),
            'dropbear.service':   (_INFO,   'SERVICE', 'Dropbear SSH server'),
            'sshd.service':       (_INFO,   'SERVICE', 'OpenSSH server'),
            'rpcbind.service':    (_INFO,   'NFS',     'rpcbind (NFS portmapper)'),
            'nfs-server.service': (_INFO,   'NFS',     'NFS server'),
            'nfs-mountd.service': (_INFO,   'NFS',     'NFS mountd'),
            'nfs-statd.service':  (_INFO,   'NFS',     'NFS statd'),
        }
        seen_dir_realpaths: Set[Path] = set()
        seen_vfs_dirs: Set[str] = set()
        seen_units: Set[Tuple[str, str]] = set()
        for wants_dir in wants_dirs:
            if self._dir is not None:
                dir_path = self._dir / wants_dir.lstrip('/')
                try:
                    resolved_dir = dir_path.resolve()
                except OSError:
                    continue
                if not resolved_dir.is_dir():
                    continue
                if not resolved_dir.is_relative_to(self._dir):
                    continue
                if resolved_dir in seen_dir_realpaths:
                    continue
                seen_dir_realpaths.add(resolved_dir)
            elif self._vfs is not None:
                resolved_vfs_dir = self._vfs.resolve_path(wants_dir)
                if resolved_vfs_dir is None:
                    continue
                if resolved_vfs_dir in seen_vfs_dirs:
                    continue
                seen_vfs_dirs.add(resolved_vfs_dir)

            entries = self._list_dir(wants_dir)
            for entry in entries:
                resolved_target = self._resolve_wants_entry_target(wants_dir, entry)
                dedup_key = (entry, resolved_target)
                if dedup_key in seen_units:
                    continue
                seen_units.add(dedup_key)
                if entry in risky:
                    sev, cat, desc = risky[entry]
                    findings.append(RootfsFinding(
                        severity=sev, category=cat,
                        title=f'Autostart: {entry} - {desc}',
                        detail=f'{wants_dir}/{entry}',
                    ))
                else:
                    findings.append(RootfsFinding(
                        severity=_INFO, category='SERVICE',
                        title=f'Autostart: {entry}',
                        detail=f'{wants_dir}/{entry}',
                    ))
        return findings

    def _check_ipbus_shim(self) -> List[RootfsFinding]:
        """Check for versalTcpIpbusShim / any TCP-to-devmem shim pattern."""
        findings: List[RootfsFinding] = []
        for script_path in ['/usr/bin/runGepIpbusShim.sh', '/usr/bin/runIpbusShim.sh']:
            script = self._read_file(script_path)
            if script is None:
                continue
            ports = re.findall(r'-p\s+(\d+)', script)
            addrs = re.findall(r'-m\s+(0x[0-9a-fA-F]+)', script)
            if ports:
                findings.append(RootfsFinding(
                    severity=_HIGH, category='SERVICE',
                    title=f'IPBus TCP shim: ports {", ".join(ports)} -> /dev/mem (no auth)',
                    detail=f'{script_path}: {len(ports)} instance(s), '
                           f'base addrs: {", ".join(addrs[:4])}',
                ))
        return findings

    def _check_suid(self) -> List[RootfsFinding]:
        findings: List[RootfsFinding] = []
        suid_paths = self._find_suid()
        for path in suid_paths[:50]:
            findings.append(RootfsFinding(
                severity=_INFO, category='SUID',
                title=f'SUID binary: {path}',
                detail=path,
            ))
        if len(suid_paths) > 50:
            findings.append(RootfsFinding(
                severity=_INFO, category='SUID',
                title=f'SUID binary: ... ({len(suid_paths) - 50} more not shown)',
                detail=f'total SUID count: {len(suid_paths)}',
            ))
        return findings

    def _check_custom_inventory(self) -> List[RootfsFinding]:
        findings: List[RootfsFinding] = []
        inv = self.inventory()
        for entry in inv['usr_local_bin']:
            if entry.get('is_elf'):
                findings.append(RootfsFinding(
                    severity=_INFO, category='INVENTORY',
                    title=f'Custom ELF in /usr/local/bin: {entry["path"]}',
                    detail=(
                        f'arch={entry.get("elf_arch") or "unknown"} '
                        f'size={entry.get("size", 0)} '
                        f'stripped={entry.get("stripped")} '
                        f'sha256={entry.get("sha256") or "n/a"}'
                    ),
                ))
        for entry in inv['usr_lib_firmware']:
            if entry.get('type') == 'file' and entry['path'].endswith(_FPGA_PAYLOAD_EXTS):
                findings.append(RootfsFinding(
                    severity=_INFO, category='INVENTORY',
                    title=f'Runtime FPGA payload: {entry["path"]}',
                    detail=(
                        f'size={entry.get("size", 0)} '
                        f'sha256={entry.get("sha256") or "n/a"}'
                    ),
                ))
        opt_items = inv['opt']
        if opt_items:
            opt_elves = sum(1 for item in opt_items if item.get('is_elf'))
            findings.append(RootfsFinding(
                severity=_INFO, category='INVENTORY',
                title=f'/opt inventory: {len(opt_items)} entry(ies), {opt_elves} ELF(s)',
                detail=f'sample: {", ".join(e["path"] for e in opt_items[:5])}',
            ))
        return findings

    # ── public interface ──────────────────────────────────────────────────────

    def scan(self) -> List[RootfsFinding]:
        """Run all checks and return findings sorted by severity."""
        findings: List[RootfsFinding] = []
        findings.extend(self._check_shadow())
        findings.extend(self._check_passwd())
        findings.extend(self._check_group_and_sudoers())
        findings.extend(self._check_inetd())
        findings.extend(self._check_ssh_config())
        findings.extend(self._check_systemd_autostart())
        findings.extend(self._check_ipbus_shim())
        findings.extend(self._check_suid())
        findings.extend(self._check_custom_inventory())

        _order = {_HIGH: 0, _MEDIUM: 1, _LOW: 2, _INFO: 3}
        findings.sort(key=lambda f: _order.get(f.severity, 4))
        return findings

    def report(self, findings: Optional[List[RootfsFinding]] = None) -> str:
        if findings is None:
            findings = self.scan()
        if not findings:
            return '[embedded_rootfs_scanner] no findings\n'
        by_sev: Dict[str, int] = {}
        for f in findings:
            by_sev[f.severity] = by_sev.get(f.severity, 0) + 1
        hdr = (
            f'[embedded_rootfs_scanner] {len(findings)} finding(s)  '
            + '  '.join(f'{k}={v}' for k, v in sorted(by_sev.items()))
            + '\n'
        )
        lines = [hdr]
        for f in findings:
            lines.append(f.fmt())
        return '\n'.join(lines) + '\n'


class _LimitedReader:
    """Wrap a binary stream so reads stop at a fixed byte limit."""

    def __init__(self, stream: BinaryIO, limit: int):
        self._stream = stream
        self.remaining = max(0, int(limit))

    def read(self, n: int = -1) -> bytes:
        if self.remaining <= 0:
            return b''
        to_read = self.remaining if n < 0 else min(n, self.remaining)
        data = self._stream.read(to_read)
        self.remaining -= len(data)
        return data
