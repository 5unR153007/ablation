"""Pure-stdlib CPIO archive parser and safe extractor.

Supports the four classic Unix / SVR4 CPIO container formats encountered in
Sequent DYNIX/ptx distributions and installation tapes:

- ``bin_le``: 26-byte old binary little-endian ``0o70707`` (``0xc7 0x71``)
- ``bin_be``: 26-byte old binary big-endian ``0o70707`` (``0x71 0xc7``)
- ``odc``: 76-byte POSIX.1 / SUSv2 portable ASCII octal ``070707``
- ``newc`` / ``crc``: 110-byte SVR4 ASCII hex ``070701`` / ``070702``
"""
from __future__ import annotations

from dataclasses import dataclass
import os
from pathlib import Path
import stat
import struct
from typing import Optional, Sequence, Union

CPIO_BIN_LE_MAGIC = b"\xc7\x71"
CPIO_BIN_BE_MAGIC = b"\x71\xc7"
CPIO_BIN_OCTAL = 0o70707
CPIO_ODC_MAGIC = b"070707"
CPIO_NEWC_MAGIC = b"070701"
CPIO_CRC_MAGIC = b"070702"
CPIO_TRAILER = "TRAILER!!!"

DEFAULT_MAX_ENTRIES = 50_000
DEFAULT_MAX_TOTAL_BYTES = 256 * 1024 * 1024
DEFAULT_MAX_OUTPUT = 256 * 1024 * 1024
DEFAULT_MAX_FILES = 20_000


class CpioError(ValueError):
    """Raised when a CPIO archive is malformed, truncated, or unsafe to extract."""


@dataclass(frozen=True)
class CpioEntry:
    """Single parsed member from a CPIO archive."""

    name: str
    mode: int
    uid: int
    gid: int
    nlink: int
    size: int
    mtime: int
    format_variant: str
    data_offset: int
    data: bytes
    symlink_target: Optional[str] = None
    is_dir: bool = False
    is_symlink: bool = False
    is_regular: bool = False
    dev: int = 0
    ino: int = 0
    rdev: int = 0

    @property
    def is_special(self) -> bool:
        return not self.is_dir and not self.is_symlink and not self.is_regular

    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "mode": oct(self.mode),
            "uid": self.uid,
            "gid": self.gid,
            "nlink": self.nlink,
            "size": self.size,
            "mtime": self.mtime,
            "format_variant": self.format_variant,
            "data_offset": self.data_offset,
            "is_dir": self.is_dir,
            "is_symlink": self.is_symlink,
            "is_regular": self.is_regular,
            "is_special": self.is_special,
            "symlink_target": self.symlink_target,
        }


def is_cpio(data: Union[bytes, bytearray, memoryview]) -> bool:
    """Return True when ``data`` starts with a recognized CPIO magic header."""
    if len(data) < 26:
        return False
    head2 = bytes(data[:2])
    if head2 == CPIO_BIN_LE_MAGIC:
        nsz = struct.unpack_from("<H", data, 20)[0]
        return nsz >= 1 and 26 + nsz <= len(data)
    if head2 == CPIO_BIN_BE_MAGIC:
        nsz = struct.unpack_from(">H", data, 20)[0]
        return nsz >= 1 and 26 + nsz <= len(data)
    head6 = bytes(data[:6])
    if head6 == CPIO_ODC_MAGIC:
        return len(data) >= 76
    if head6 in (CPIO_NEWC_MAGIC, CPIO_CRC_MAGIC):
        return len(data) >= 110
    return False


def _decode_name(raw_name: bytes, offset: int) -> str:
    if not raw_name:
        raise CpioError(f"Empty CPIO filename byte slice at offset {offset:#x}")
    trimmed = raw_name[:-1] if raw_name.endswith(b"\x00") else raw_name
    if b"\x00" in trimmed:
        raise CpioError(f"Embedded NUL byte in CPIO entry name at offset {offset:#x}")
    return trimmed.decode("utf-8", errors="replace")


def _parse_int_field(raw: bytes, base: int, label: str, offset: int) -> int:
    try:
        return int(raw.decode("ascii"), base)
    except (UnicodeDecodeError, ValueError) as exc:
        raise CpioError(f"Invalid CPIO {label} field {raw!r} at offset {offset:#x}") from exc


def parse_cpio(
    data: Union[bytes, bytearray, memoryview],
    *,
    max_entries: int = DEFAULT_MAX_ENTRIES,
    max_total_bytes: int = DEFAULT_MAX_TOTAL_BYTES,
) -> list[CpioEntry]:
    """Parse all entries in a CPIO stream up to ``TRAILER!!!``.

    Supports ``bin_le``, ``bin_be``, ``odc``, ``newc``, and ``crc`` formats.
    Enforces ``max_entries`` and cumulative ``max_total_bytes``.
    """
    buf = bytes(data) if not isinstance(data, bytes) else data
    n = len(buf)
    if n < 26:
        raise CpioError(f"Input too short ({n} bytes) for CPIO header")

    entries: list[CpioEntry] = []
    pos = 0
    total_payload = 0
    saw_trailer = False

    while pos < n:
        start = pos
        if pos + 6 <= n and buf[pos : pos + 6] in (CPIO_NEWC_MAGIC, CPIO_CRC_MAGIC):
            if pos + 110 > n:
                raise CpioError(f"Truncated SVR4 CPIO header at offset {start:#x}")
            magic = buf[pos : pos + 6]
            variant = "newc" if magic == CPIO_NEWC_MAGIC else "crc"
            ino = _parse_int_field(buf[pos + 6 : pos + 14], 16, "ino", start)
            mode = _parse_int_field(buf[pos + 14 : pos + 22], 16, "mode", start)
            uid = _parse_int_field(buf[pos + 22 : pos + 30], 16, "uid", start)
            gid = _parse_int_field(buf[pos + 30 : pos + 38], 16, "gid", start)
            nlink = _parse_int_field(buf[pos + 38 : pos + 46], 16, "nlink", start)
            mtime = _parse_int_field(buf[pos + 46 : pos + 54], 16, "mtime", start)
            filesize = _parse_int_field(buf[pos + 54 : pos + 62], 16, "filesize", start)
            dev_maj = _parse_int_field(buf[pos + 62 : pos + 70], 16, "devmajor", start)
            dev_min = _parse_int_field(buf[pos + 70 : pos + 78], 16, "devminor", start)
            rdev_maj = _parse_int_field(buf[pos + 78 : pos + 86], 16, "rdevmajor", start)
            rdev_min = _parse_int_field(buf[pos + 86 : pos + 94], 16, "rdevminor", start)
            namesize = _parse_int_field(buf[pos + 94 : pos + 102], 16, "namesize", start)
            _check = _parse_int_field(buf[pos + 102 : pos + 110], 16, "check", start)
            dev = (dev_maj << 16) | dev_min
            rdev = (rdev_maj << 16) | rdev_min
            pos += 110
            if namesize == 0 or pos + namesize > n:
                raise CpioError(f"Invalid/truncated CPIO name (namesize={namesize}) at {start:#x}")
            name = _decode_name(buf[pos : pos + namesize], start)
            pos = (start + 110 + namesize + 3) & ~3
            if pos > n:
                raise CpioError(f"Truncated CPIO name padding at {start:#x}")
            data_offset = pos
            if pos + filesize > n:
                raise CpioError(f"Truncated CPIO payload for {name!r} at {start:#x}")
            payload = buf[pos : pos + filesize]
            pos = (pos + filesize + 3) & ~3
        elif pos + 6 <= n and buf[pos : pos + 6] == CPIO_ODC_MAGIC:
            if pos + 76 > n:
                raise CpioError(f"Truncated ODC CPIO header at offset {start:#x}")
            variant = "odc"
            dev = _parse_int_field(buf[pos + 6 : pos + 12], 8, "dev", start)
            ino = _parse_int_field(buf[pos + 12 : pos + 18], 8, "ino", start)
            mode = _parse_int_field(buf[pos + 18 : pos + 24], 8, "mode", start)
            uid = _parse_int_field(buf[pos + 24 : pos + 30], 8, "uid", start)
            gid = _parse_int_field(buf[pos + 30 : pos + 36], 8, "gid", start)
            nlink = _parse_int_field(buf[pos + 36 : pos + 42], 8, "nlink", start)
            rdev = _parse_int_field(buf[pos + 42 : pos + 48], 8, "rdev", start)
            mtime = _parse_int_field(buf[pos + 48 : pos + 59], 8, "mtime", start)
            namesize = _parse_int_field(buf[pos + 59 : pos + 65], 8, "namesize", start)
            filesize = _parse_int_field(buf[pos + 65 : pos + 76], 8, "filesize", start)
            pos += 76
            if namesize == 0 or pos + namesize > n:
                raise CpioError(f"Invalid/truncated ODC CPIO name (namesize={namesize}) at {start:#x}")
            name = _decode_name(buf[pos : pos + namesize], start)
            pos += namesize
            data_offset = pos
            if pos + filesize > n:
                raise CpioError(f"Truncated ODC CPIO payload for {name!r} at {start:#x}")
            payload = buf[pos : pos + filesize]
            pos += filesize
        elif pos + 2 <= n and buf[pos : pos + 2] in (CPIO_BIN_LE_MAGIC, CPIO_BIN_BE_MAGIC):
            if pos + 26 > n:
                raise CpioError(f"Truncated binary CPIO header at offset {start:#x}")
            if buf[pos : pos + 2] == CPIO_BIN_LE_MAGIC:
                variant = "bin_le"
                endian = "<"
            else:
                variant = "bin_be"
                endian = ">"
            (
                magic_val,
                dev,
                ino,
                mode,
                uid,
                gid,
                nlink,
                rdev,
                mtime_hi,
                mtime_lo,
                namesize,
                filesize_hi,
                filesize_lo,
            ) = struct.unpack_from(f"{endian}13H", buf, pos)
            if magic_val != CPIO_BIN_OCTAL:
                raise CpioError(f"Unexpected binary CPIO magic 0{magic_val:o} at {start:#x}")
            mtime = (mtime_hi << 16) | mtime_lo
            filesize = (filesize_hi << 16) | filesize_lo
            pos += 26
            if namesize == 0 or pos + namesize > n:
                raise CpioError(f"Invalid/truncated binary CPIO name (namesize={namesize}) at {start:#x}")
            name = _decode_name(buf[pos : pos + namesize], start)
            pos += namesize + (namesize & 1)
            if pos > n:
                raise CpioError(f"Truncated binary CPIO name padding at {start:#x}")
            data_offset = pos
            if pos + filesize > n:
                raise CpioError(f"Truncated binary CPIO payload for {name!r} at {start:#x}")
            payload = buf[pos : pos + filesize]
            pos += filesize + (filesize & 1)
        else:
            raise CpioError(f"Unrecognized CPIO header magic at offset {start:#x}: {buf[pos : pos + 6]!r}")

        if name == CPIO_TRAILER:
            saw_trailer = True
            break

        if len(entries) >= max_entries:
            raise CpioError(f"CPIO entry count exceeds max_entries ({max_entries})")
        total_payload += filesize
        if total_payload > max_total_bytes:
            raise CpioError(
                f"CPIO cumulative payload exceeds max_total_bytes ({total_payload} > {max_total_bytes})"
            )

        if pos > n:
            raise CpioError(f"Truncated CPIO data padding for {name!r} at {start:#x}")

        fmt = stat.S_IFMT(mode)
        is_dir = fmt == stat.S_IFDIR
        is_symlink = fmt == stat.S_IFLNK
        is_regular = fmt == stat.S_IFREG
        sym_target = payload.decode("utf-8", errors="replace").rstrip("\x00") if is_symlink else None

        entries.append(
            CpioEntry(
                name=name,
                mode=mode,
                uid=uid,
                gid=gid,
                nlink=nlink,
                size=filesize,
                mtime=mtime,
                format_variant=variant,
                data_offset=data_offset,
                data=payload,
                symlink_target=sym_target,
                is_dir=is_dir,
                is_symlink=is_symlink,
                is_regular=is_regular,
                dev=dev,
                ino=ino,
                rdev=rdev,
            )
        )

    if not saw_trailer:
        raise CpioError("Unterminated CPIO stream: missing TRAILER!!! record")
    return entries


def _validate_rel_parts(name: str, *, is_dir: bool) -> Optional[tuple[str, ...]]:
    """Validate and split a CPIO relative path; return None for root '.' dir entries."""
    if "\x00" in name:
        raise CpioError(f"NUL byte in CPIO path: {name!r}")
    if name.startswith("/") or name.startswith("\\"):
        raise CpioError(f"Absolute CPIO path rejected: {name!r}")
    if "\\" in name:
        raise CpioError(f"Backslash in CPIO path rejected: {name!r}")
    if len(name) >= 2 and name[1] == ":" and name[0].isalpha():
        raise CpioError(f"Drive-prefixed CPIO path rejected: {name!r}")

    stripped = name
    while stripped.startswith("./"):
        stripped = stripped[2:]
    stripped = stripped.rstrip("/")

    if stripped in ("", "."):
        if is_dir:
            return None
        raise CpioError(f"Invalid empty/dot path for non-directory CPIO entry: {name!r}")

    parts: list[str] = []
    for part in stripped.split("/"):
        if part in ("", "."):
            continue
        if part == "..":
            raise CpioError(f"Parent traversal ('..') rejected in CPIO path: {name!r}")
        parts.append(part)

    if not parts:
        if is_dir:
            return None
        raise CpioError(f"Empty path components in CPIO entry: {name!r}")
    return tuple(parts)


def _check_no_symlinks(root: Path, dest: Path) -> None:
    if root.is_symlink():
        raise CpioError(f"Refusing to extract into symlink directory: {root}")
    cur = root
    for part in dest.relative_to(root).parts:
        cur = cur / part
        if cur.is_symlink():
            raise CpioError(f"Refusing to traverse symlink path during extraction: {cur}")


def _validate_symlink_target(out_root: Path, resolved_root: Path, dest: Path, target: str) -> None:
    if not target:
        raise CpioError(f"Empty symlink target rejected for {dest}")
    if "\x00" in target:
        raise CpioError(f"NUL byte in symlink target rejected: {target!r}")
    if target.startswith("/") or target.startswith("\\"):
        raise CpioError(f"Absolute symlink target rejected: {target!r}")
    if "\\" in target:
        raise CpioError(f"Backslash in symlink target rejected: {target!r}")

    # Lexical containment check against resolved_root
    parent_resolved = dest.parent.resolve()
    lexical = Path(os.path.normpath(str(parent_resolved / target)))
    try:
        lexical.relative_to(resolved_root)
    except ValueError as exc:
        raise CpioError(
            f"Symlink target escapes extraction root: {dest.relative_to(out_root)} -> {target!r}"
        ) from exc

    # Disk-resolved containment check against resolved_root
    disk_resolved = (parent_resolved / target).resolve()
    try:
        disk_resolved.relative_to(resolved_root)
    except ValueError as exc:
        raise CpioError(
            f"Resolved symlink target escapes extraction root: {dest.relative_to(out_root)} -> {target!r}"
        ) from exc


def _ensure_safe_output_dir(out_root: Path) -> Path:
    probe = Path(out_root.anchor) if out_root.is_absolute() else Path(".")
    for part in out_root.parts:
        if part in (out_root.anchor, ".", ""):
            continue
        probe = probe / part
        if probe.is_symlink():
            raise CpioError(f"Symlink component not allowed in output directory path: {probe}")
        if probe.exists() and not probe.is_dir():
            raise CpioError(f"Output path component exists and is not a directory: {probe}")
    out_root.mkdir(parents=True, exist_ok=True)
    if out_root.is_symlink():
        raise CpioError(f"Output directory is a symlink: {out_root}")
    return out_root.resolve()


def extract_cpio(
    data: Union[bytes, bytearray, memoryview, Sequence[CpioEntry]],
    output_dir: Union[str, Path],
    *,
    overwrite: bool = False,
    max_output: int = DEFAULT_MAX_OUTPUT,
    max_files: int = DEFAULT_MAX_FILES,
) -> list[str]:
    """Safely extract regular files, directories, and contained symlinks from CPIO.

    Special device/FIFO/socket nodes are safely skipped without creating kernel
    nodes. Enforces path-traversal, symlink-parent, symlink-target containment,
    overwrite, ``max_output``, and ``max_files`` limits.
    """
    entries = (
        list(data)
        if isinstance(data, (list, tuple))
        else parse_cpio(data, max_total_bytes=max_output)
    )
    out_root = Path(output_dir)
    resolved_root = _ensure_safe_output_dir(out_root)

    extracted_relpaths: list[str] = []
    total_written = 0
    file_count = 0

    for entry in entries:
        parts = _validate_rel_parts(entry.name, is_dir=entry.is_dir)
        if parts is None:
            continue
        rel_str = "/".join(parts)
        dest = out_root.joinpath(*parts)

        # Verify parent directories inside out_root are not symlinks
        cur = out_root
        for part in parts[:-1]:
            cur = cur / part
            if cur.is_symlink():
                raise CpioError(f"Refusing to traverse symlink parent: {cur}")
            if cur.exists() and not cur.is_dir():
                raise CpioError(f"Parent path exists as non-directory: {cur}")

        dest_parent_resolved = dest.parent.resolve() if dest.parent.exists() else Path(
            os.path.normpath(str(resolved_root.joinpath(*parts[:-1])))
        )
        candidate_resolved = dest_parent_resolved / parts[-1]
        try:
            candidate_resolved.relative_to(resolved_root)
        except ValueError as exc:
            raise CpioError(f"Path traversal blocked for CPIO entry: {entry.name!r}") from exc

        if entry.is_dir:
            if dest.is_symlink():
                raise CpioError(f"Refusing to traverse symlink directory: {dest}")
            if dest.exists() and not dest.is_dir():
                if not overwrite:
                    raise CpioError(f"Non-directory exists at directory path: {dest}")
                dest.unlink()
            dest.mkdir(parents=True, exist_ok=True)
            continue

        if entry.is_special:
            continue

        file_count += 1
        if file_count > max_files:
            raise CpioError(f"Extracted file count exceeds max_files ({max_files})")

        dest.parent.mkdir(parents=True, exist_ok=True)
        _check_no_symlinks(out_root, dest.parent)

        if entry.is_symlink:
            target = entry.symlink_target or ""
            _validate_symlink_target(out_root, resolved_root, dest, target)
            if dest.exists() or dest.is_symlink():
                if not overwrite:
                    raise CpioError(f"Refusing to overwrite existing symlink/file: {dest}")
                if dest.is_dir() and not dest.is_symlink():
                    raise CpioError(f"Refusing to overwrite directory with symlink: {dest}")
                dest.unlink()
            os.symlink(target, dest)
            extracted_relpaths.append(rel_str)
            continue

        if entry.is_regular:
            total_written += len(entry.data)
            if total_written > max_output:
                raise CpioError(
                    f"Extracted byte budget exceeded ({total_written} > {max_output})"
                )
            if dest.exists() or dest.is_symlink():
                if not overwrite:
                    raise CpioError(f"Refusing to overwrite existing file: {dest}")
                if dest.is_dir() and not dest.is_symlink():
                    raise CpioError(f"Refusing to overwrite directory with file: {dest}")
                if dest.is_symlink():
                    dest.unlink()
            dest.write_bytes(entry.data)
            extracted_relpaths.append(rel_str)

    return extracted_relpaths
