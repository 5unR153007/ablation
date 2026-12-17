"""CLI for pure-stdlib IBM 4690 / FlexOS .286, .DAT, .386 PE32, and ISO inventory analysis."""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import io
import json
from pathlib import Path
import struct
import sys
from typing import BinaryIO

from ..parsers.iso9660 import ISO9660, ISOEntry, SECTOR_SIZE
from .cmd286 import (
    FlexOs286Error,
    is_flexos_286,
    parse_flexos_286,
)
from .dat import (
    DEFAULT_MAX_FILES,
    DEFAULT_MAX_OUTPUT,
    BoundedSubStream,
    FlexOsDatError,
    extract_4690_dat,
    is_4690_dat,
    parse_4690_dat_stream,
)


def _emit(payload: dict[str, object]) -> None:
    print(json.dumps(payload, indent=2))


def _parse_int(value: str) -> int:
    return int(value, 0)


class _IsoMultiExtentStream:
    """Seekable read-only stream across multiple ISO9660 extents."""

    def __init__(self, stream: BinaryIO, extents: tuple[tuple[int, int, int], ...]) -> None:
        self._stream = stream
        self._segments: list[tuple[int, int, int]] = []
        cursor = 0
        for extent, offset, size in extents:
            disk_off = extent * SECTOR_SIZE + offset
            self._segments.append((cursor, disk_off, size))
            cursor += size
        self._size = cursor
        self._pos = 0

    @property
    def size(self) -> int:
        return self._size

    def tell(self) -> int:
        return self._pos

    def seek(self, offset: int, whence: int = io.SEEK_SET) -> int:
        if whence == io.SEEK_SET:
            target = offset
        elif whence == io.SEEK_CUR:
            target = self._pos + offset
        elif whence == io.SEEK_END:
            target = self._size + offset
        else:
            raise ValueError(f"Unsupported whence: {whence}")
        if target < 0:
            raise ValueError("Negative seek position")
        self._pos = min(target, self._size)
        return self._pos

    def read(self, size: int = -1) -> bytes:
        remaining = max(0, self._size - self._pos)
        to_read = remaining if size < 0 else min(size, remaining)
        if to_read == 0:
            return b""
        out = bytearray()
        while to_read > 0 and self._pos < self._size:
            for log_start, disk_off, seg_len in self._segments:
                if log_start <= self._pos < log_start + seg_len:
                    in_seg = self._pos - log_start
                    take = min(to_read, seg_len - in_seg)
                    self._stream.seek(disk_off + in_seg, io.SEEK_SET)
                    chunk = self._stream.read(take)
                    if not chunk:
                        return bytes(out)
                    out.extend(chunk)
                    self._pos += len(chunk)
                    to_read -= len(chunk)
                    break
            else:
                break
        return bytes(out)


def _resolve_iso_entry(iso: ISO9660, inner_path: str) -> ISOEntry:
    norm = inner_path.replace("\\", "/").lstrip("/")
    entries = [e for e in iso.entries() if not e.directory and e.symlink_target is None]
    for entry in entries:
        if entry.path == norm:
            return entry
    low = norm.lower()
    for entry in entries:
        if entry.path.lower() == low:
            return entry
    raise FileNotFoundError(f"Member {inner_path!r} not found inside {iso.path}")


def _read_input_bytes(spec: str) -> tuple[bytes, str]:
    if "::" in spec:
        iso_spec, inner_path = spec.split("::", 1)
        iso_path = Path(iso_spec)
        if not iso_path.is_file():
            raise FileNotFoundError(f"ISO image not found: {iso_path}")
        with ISO9660(iso_path) as iso:
            entry = _resolve_iso_entry(iso, inner_path)
            return iso.read_file(entry), f"{iso_path}::{entry.path}"
    p = Path(spec)
    if not p.is_file():
        raise FileNotFoundError(f"Input file not found: {p}")
    return p.read_bytes(), str(p)


def _open_iso_entry_stream(iso: ISO9660, entry: ISOEntry) -> tuple[BinaryIO, int]:
    if len(entry.extents) == 1:
        ext, off, sz = entry.extents[0]
        return BoundedSubStream(iso._stream, ext * SECTOR_SIZE + off, sz), sz
    stream = _IsoMultiExtentStream(iso._stream, entry.extents)
    return stream, stream.size


def _parse_pe32(data: bytes, source: str) -> dict[str, object]:
    if len(data) < 0x40 or data[:2] != b"MZ":
        raise ValueError(f"Not an MZ/PE binary: {source}")
    pe_off = struct.unpack_from("<I", data, 0x3C)[0]
    if pe_off + 24 > len(data) or data[pe_off : pe_off + 4] != b"PE\x00\x00":
        raise ValueError(f"Missing PE signature in {source}")

    machine, nsec, ts_epoch, _ptr_sym, _nsym, opt_sz, chars = struct.unpack_from(
        "<HHIIIHH", data, pe_off + 4
    )
    opt_off = pe_off + 24
    if opt_off + opt_sz > len(data) or opt_sz < 96:
        raise ValueError(f"Truncated PE optional header in {source}")

    opt_magic = struct.unpack_from("<H", data, opt_off)[0]
    if opt_magic != 0x010B:
        raise ValueError(f"Expected PE32 (0x010b), got 0x{opt_magic:04x} in {source}")

    entry_rva, base_code, base_data, image_base = struct.unpack_from("<IIII", data, opt_off + 16)
    subsystem = struct.unpack_from("<H", data, opt_off + 68)[0]
    num_rva = struct.unpack_from("<I", data, opt_off + 92)[0]

    imp_rva = 0
    imp_size = 0
    if num_rva >= 2 and opt_sz >= 112:
        imp_rva, imp_size = struct.unpack_from("<II", data, opt_off + 104)

    sec_off = opt_off + opt_sz
    if sec_off + nsec * 40 > len(data):
        raise ValueError(f"Truncated PE section table in {source}")

    sections: list[dict[str, object]] = []
    for idx in range(nsec):
        off = sec_off + idx * 40
        raw_name, vsize, va, rsz, roff, _rp, _lp, _nr, _nl, sflags = struct.unpack_from(
            "<8sIIIIIIHHI", data, off
        )
        name = raw_name.split(b"\x00", 1)[0].decode("ascii", errors="replace")
        sections.append(
            {
                "index": idx,
                "name": name,
                "va": va,
                "va_hex": f"0x{va:08x}",
                "virtual_size": vsize,
                "raw_offset": roff,
                "raw_size": rsz,
                "characteristics": f"0x{sflags:08x}",
            }
        )

    def rva_to_off(rva: int) -> int | None:
        if rva == 0:
            return None
        for sec in sections:
            s_va = int(sec["va"])
            s_span = max(int(sec["virtual_size"]), int(sec["raw_size"]))
            if s_va <= rva < s_va + s_span:
                rel = rva - s_va
                if rel < int(sec["raw_size"]):
                    return int(sec["raw_offset"]) + rel
                return None
        return None

    def read_cstr(file_off: int | None) -> str:
        if file_off is None or file_off < 0 or file_off >= len(data):
            return ""
        end = data.find(b"\x00", file_off, min(len(data), file_off + 512))
        if end == -1:
            end = min(len(data), file_off + 512)
        return data[file_off:end].decode("ascii", errors="replace")

    imports: list[dict[str, object]] = []
    if imp_rva:
        dir_off = rva_to_off(imp_rva)
        if dir_off is not None:
            pos = dir_off
            while pos + 20 <= len(data):
                ilt_rva, _ts, _fwd, name_rva, iat_rva = struct.unpack_from("<IIIII", data, pos)
                if (ilt_rva | name_rva | iat_rva) == 0:
                    break
                dll_name = read_cstr(rva_to_off(name_rva))
                funcs: list[str] = []
                lookup_rva = ilt_rva or iat_rva
                lookup_off = rva_to_off(lookup_rva)
                if lookup_off is not None:
                    lpos = lookup_off
                    while lpos + 4 <= len(data):
                        thunk = struct.unpack_from("<I", data, lpos)[0]
                        if thunk == 0:
                            break
                        if thunk & 0x80000000:
                            funcs.append(f"ORDINAL#{thunk & 0xFFFF}")
                        else:
                            hint_off = rva_to_off(thunk)
                            if hint_off is not None and hint_off + 2 < len(data):
                                funcs.append(read_cstr(hint_off + 2))
                        lpos += 4
                imports.append({"dll": dll_name, "function_count": len(funcs), "functions": funcs})
                pos += 20

    mach_name = {0x014C: "x86_32", 0x8664: "x86_64", 0xAA64: "arm64"}.get(machine, f"0x{machine:04x}")
    ts_iso = datetime.fromtimestamp(ts_epoch, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    return {
        "source": source,
        "sha256": hashlib.sha256(data).hexdigest(),
        "size_bytes": len(data),
        "format": "PE32",
        "machine": f"0x{machine:04x}",
        "arch": mach_name,
        "characteristics": f"0x{chars:04x}",
        "subsystem": subsystem,
        "timestamp_epoch": ts_epoch,
        "timestamp_iso": ts_iso,
        "image_base": f"0x{image_base:08x}",
        "entry_rva": f"0x{entry_rva:08x}",
        "entry_va": f"0x{(image_base + entry_rva):08x}",
        "base_of_code": f"0x{base_code:08x}",
        "base_of_data": f"0x{base_data:08x}",
        "counts": {
            "sections": len(sections),
            "import_dlls": len(imports),
            "imported_functions": sum(int(d["function_count"]) for d in imports),
        },
        "sections": sections,
        "imports": imports,
    }


def _cmd_info(args: argparse.Namespace) -> int:
    data, label = _read_input_bytes(args.input)
    img = parse_flexos_286(data, source=label)
    payload = img.to_dict(include_fixups=args.full, include_strings=args.full)
    _emit(payload)
    return 0


def _cmd_sections(args: argparse.Namespace) -> int:
    data, label = _read_input_bytes(args.input)
    img = parse_flexos_286(data, source=label)
    _emit(
        {
            "source": img.source,
            "sha256": img.sha256,
            "variant": img.variant,
            "fastload_bytes": img.fastload_bytes,
            "groups": [g.to_dict() for g in img.groups],
        }
    )
    return 0


def _cmd_fixups(args: argparse.Namespace) -> int:
    data, label = _read_input_bytes(args.input)
    img = parse_flexos_286(data, source=label)
    rows = img.fixups[: args.limit] if args.limit is not None else img.fixups
    _emit(
        {
            "source": img.source,
            "sha256": img.sha256,
            "variant": img.variant,
            "header_flags": img.header_flags,
            "fixup_count_hint": img.fixup_count_hint,
            "total_fixups": len(img.fixups),
            "returned": len(rows),
            "fixups": [f.to_dict() for f in rows],
        }
    )
    return 0


def _cmd_symbols(args: argparse.Namespace) -> int:
    data, label = _read_input_bytes(args.input)
    img = parse_flexos_286(data, source=label)
    _emit(
        {
            "source": img.source,
            "sha256": img.sha256,
            "variant": img.variant,
            "entry_offset": img.entry_offset,
            "rll_symbols": list(img.rll_symbols),
            "rll_records": [r.to_dict() for r in img.rll_records],
            "string_count": len(img.strings),
            "strings": list(img.strings),
        }
    )
    return 0


def _cmd_disassemble(args: argparse.Namespace) -> int:
    try:
        import capstone  # type: ignore
    except ImportError as err:
        raise ValueError("capstone is required for 'disassemble' (install capstone)") from err

    data, label = _read_input_bytes(args.input)
    img = parse_flexos_286(data, source=label)
    code = img.code_bytes
    start = _parse_int(args.start) if args.start is not None else img.entry_offset
    if start < 0 or start > len(code):
        raise ValueError(f"Start offset 0x{start:x} outside code size 0x{len(code):x}")
    if args.length is not None:
        length = _parse_int(args.length)
        if length < 0:
            raise ValueError("Length must be non-negative")
        slice_bytes = code[start : min(len(code), start + length)]
    else:
        slice_bytes = code[start:]

    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_16)
    insns = []
    for insn in md.disasm(slice_bytes, start):
        insns.append(
            {
                "offset": f"0x{insn.address:04x}",
                "bytes": insn.bytes.hex(),
                "mnemonic": insn.mnemonic,
                "op_str": insn.op_str,
            }
        )
        if args.limit is not None and len(insns) >= args.limit:
            break

    _emit(
        {
            "source": img.source,
            "sha256": img.sha256,
            "variant": img.variant,
            "arch": "x86_16",
            "start": f"0x{start:04x}",
            "code_size": len(code),
            "count": len(insns),
            "instructions": insns,
        }
    )
    return 0


def _cmd_dat_info(args: argparse.Namespace) -> int:
    spec = args.input
    if "::" in spec:
        iso_spec, inner_path = spec.split("::", 1)
        iso_path = Path(iso_spec)
        if not iso_path.is_file():
            raise FileNotFoundError(f"ISO image not found: {iso_path}")
        with ISO9660(iso_path) as iso:
            entry = _resolve_iso_entry(iso, inner_path)
            stream, size = _open_iso_entry_stream(iso, entry)
            archive = parse_4690_dat_stream(
                stream, source=f"{iso_path}::{entry.path}", total_size=size
            )
    else:
        p = Path(spec)
        if not p.is_file():
            raise FileNotFoundError(f"DAT file not found: {p}")
        with p.open("rb") as fh:
            archive = parse_4690_dat_stream(fh, source=str(p), total_size=p.stat().st_size)

    _emit(archive.to_dict(include_members=not args.no_members))
    return 0


def _cmd_dat_extract(args: argparse.Namespace) -> int:
    spec = args.input
    if "::" in spec:
        iso_spec, inner_path = spec.split("::", 1)
        iso_path = Path(iso_spec)
        if not iso_path.is_file():
            raise FileNotFoundError(f"ISO image not found: {iso_path}")
        with ISO9660(iso_path) as iso:
            entry = _resolve_iso_entry(iso, inner_path)
            stream, size = _open_iso_entry_stream(iso, entry)
            source_label = f"{iso_path}::{entry.path}"
            rows = extract_4690_dat(
                stream,
                args.output,
                overwrite=args.overwrite,
                skip_compressed=args.skip_compressed,
                max_output=args.max_output,
                max_files=args.max_files,
                total_size=size,
                source_name=source_label,
            )
    else:
        p = Path(spec)
        if not p.is_file():
            raise FileNotFoundError(f"DAT file not found: {p}")
        source_label = str(p)
        rows = extract_4690_dat(
            p,
            args.output,
            overwrite=args.overwrite,
            skip_compressed=args.skip_compressed,
            max_output=args.max_output,
            max_files=args.max_files,
        )

    _emit(
        {
            "source": source_label,
            "output_dir": str(args.output),
            "extracted_count": sum(1 for r in rows if r["status"] == "extracted"),
            "skipped_count": sum(1 for r in rows if r["status"] != "extracted"),
            "total_bytes": sum(int(r["bytes_written"]) for r in rows),
            "files": rows,
        }
    )
    return 0


def _cmd_pe386_info(args: argparse.Namespace) -> int:
    data, label = _read_input_bytes(args.input)
    _emit(_parse_pe32(data, label))
    return 0


def _sniff_mz_subformat(head: bytes, total_size: int) -> str:
    if len(head) >= 0x40 and head[:2] == b"MZ":
        ext_off = struct.unpack_from("<I", head, 0x3C)[0]
        if ext_off + 4 <= len(head):
            sig = head[ext_off : ext_off + 4]
            if sig == b"PE\x00\x00":
                return "pe32"
            if sig[:2] == b"NE":
                return "os2_ne"
            if sig[:2] in (b"LX", b"LE"):
                return "os2_lx"
        if ext_off + 4 <= total_size:
            return "mz_or_ext"
        return "dos_mz"
    return "other"


def _is_fat12_boot(head: bytes) -> bool:
    if len(head) < 64:
        return False
    if head[0] in (0xEB, 0xE9) and (
        b"IBM 4690" in head[3:16] or b"FAT12" in head[52:64] or b"FAT16" in head[52:64]
    ):
        return True
    return False


def _classify_stream_item(
    label: str,
    stream: BinaryIO,
    size: int,
    *,
    include_other: bool,
) -> dict[str, object] | None:
    stream.seek(0, io.SEEK_SET)
    head = stream.read(min(4096, size))
    low = label.lower()

    if size >= 6 and is_4690_dat(head):
        archive = parse_4690_dat_stream(stream, source=label, total_size=size)
        return {
            "path": label,
            "kind": "flexos_dat",
            "size_bytes": size,
            "variant": archive.variant,
            "entry_count": archive.entry_count,
            "raw_members": sum(1 for m in archive.members if m.storage_kind == "raw_bytes"),
            "compressed_members": sum(
                1 for m in archive.members if m.storage_kind == "opaque_compressed_bytes"
            ),
        }

    if head[:4] in (b"hsqs", b"sqsh"):
        return {"path": label, "kind": "squashfs", "size_bytes": size}

    if _is_fat12_boot(head):
        oem = head[3:11].decode("ascii", errors="replace").rstrip()
        return {"path": label, "kind": "fat12", "size_bytes": size, "oem": oem}

    if head[:2] == b"MZ" and size <= 16 * 1024 * 1024:
        stream.seek(0, io.SEEK_SET)
        full = stream.read(size)
        if len(full) >= 0x40:
            ext_off = struct.unpack_from("<I", full, 0x3C)[0]
            if ext_off + 4 <= len(full):
                sig4 = full[ext_off : ext_off + 4]
                if sig4 == b"PE\x00\x00":
                    if low.endswith(".386"):
                        pe = _parse_pe32(full, label)
                        return {
                            "path": label,
                            "kind": "pe386",
                            "size_bytes": size,
                            "arch": pe["arch"],
                            "entry_va": pe["entry_va"],
                            "counts": pe["counts"],
                        }
                    return {"path": label, "kind": "pe32", "size_bytes": size}
                if sig4[:2] == b"NE":
                    return {"path": label, "kind": "os2_ne", "size_bytes": size}
                if sig4[:2] in (b"LX", b"LE"):
                    return {"path": label, "kind": "os2_lx", "size_bytes": size}
        return {"path": label, "kind": "dos_mz", "size_bytes": size}

    if size >= 128 and size <= 16 * 1024 * 1024 and is_flexos_286(head, total_size=size):
        stream.seek(0, io.SEEK_SET)
        full = stream.read(size)
        if is_flexos_286(full):
            img = parse_flexos_286(full, source=label)
            return {
                "path": label,
                "kind": "flexos_286",
                "size_bytes": size,
                "variant": img.variant,
                "code_size": len(img.code_bytes),
                "data_size": len(img.data_bytes),
                "fixups": len(img.fixups),
                "rll_symbols": list(img.rll_symbols),
            }

    if include_other:
        return {"path": label, "kind": "other", "size_bytes": size}
    return None


def _cmd_inventory(args: argparse.Namespace) -> int:
    target = Path(args.target)
    if not target.exists():
        raise FileNotFoundError(f"Target not found: {target}")

    files: list[Path] = []
    if target.is_file():
        files.append(target)
    elif target.is_dir():
        for p in sorted(target.rglob("*")):
            if p.is_file() and not p.is_symlink():
                files.append(p)
    else:
        raise FileNotFoundError(f"Unsupported target: {target}")

    items: list[dict[str, object]] = []
    errors: list[dict[str, str]] = []
    iso_count = 0

    for path in files:
        if path.suffix.lower() == ".iso":
            iso_count += 1
            try:
                with ISO9660(path) as iso:
                    for entry in iso.entries():
                        if entry.directory or entry.symlink_target is not None:
                            continue
                        label = f"{path}::{entry.path}"
                        try:
                            stream, sz = _open_iso_entry_stream(iso, entry)
                            row = _classify_stream_item(
                                label, stream, sz, include_other=args.include_other
                            )
                            if row is not None:
                                items.append(row)
                        except (FlexOs286Error, FlexOsDatError, ValueError, OSError) as err:
                            errors.append({"path": label, "error": str(err)})
            except (ValueError, OSError) as err:
                errors.append({"path": str(path), "error": str(err)})
            continue

        try:
            sz = path.stat().st_size
            with path.open("rb") as fh:
                row = _classify_stream_item(
                    str(path), fh, sz, include_other=args.include_other
                )
            if row is not None:
                items.append(row)
        except (FlexOs286Error, FlexOsDatError, ValueError, OSError) as err:
            errors.append({"path": str(path), "error": str(err)})

    counts: dict[str, int] = {}
    for item in items:
        k = str(item["kind"])
        counts[k] = counts.get(k, 0) + 1

    _emit(
        {
            "target": str(target),
            "iso_count": iso_count,
            "item_count": len(items),
            "counts": dict(sorted(counts.items())),
            "error_count": len(errors),
            "items": items,
            "errors": errors,
        }
    )
    return 0


def register_flexos_subparser(subparsers: argparse._SubParsersAction) -> argparse.ArgumentParser:
    parser = subparsers.add_parser(
        "flexos",
        help="IBM 4690 / FlexOS .286, .DAT, .386 PE32, and ISO inventory analysis",
    )
    parser.add_argument(
        "arguments",
        nargs=argparse.REMAINDER,
        help="info, sections, fixups, symbols, disassemble, dat-info, dat-extract, pe386-info, or inventory arguments",
    )
    parser.set_defaults(func=cmd_flexos)
    return parser


def cmd_flexos(args: argparse.Namespace) -> int:
    return main(args.arguments)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python3 -m ablation.flexos",
        description="Pure-stdlib IBM 4690 / FlexOS .286, .DAT, .386 PE32, and ISO analysis",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_info = sub.add_parser("info", help="inspect a FlexOS .286 binary (supports iso::member)")
    p_info.add_argument("input")
    p_info.add_argument("--full", action="store_true")
    p_info.set_defaults(handler=_cmd_info)

    p_sec = sub.add_parser("sections", help="list FlexOS .286 group descriptors")
    p_sec.add_argument("input")
    p_sec.set_defaults(handler=_cmd_sections)

    p_fix = sub.add_parser("fixups", help="list FlexOS .286 fixup records")
    p_fix.add_argument("input")
    p_fix.add_argument("--limit", type=int)
    p_fix.set_defaults(handler=_cmd_fixups)

    p_sym = sub.add_parser("symbols", help="list RLL/SRL symbols and ASCII strings")
    p_sym.add_argument("input")
    p_sym.set_defaults(handler=_cmd_symbols)

    p_dis = sub.add_parser("disassemble", help="disassemble 16-bit x86 code from a .286 binary")
    p_dis.add_argument("input")
    p_dis.add_argument("--start")
    p_dis.add_argument("--length")
    p_dis.add_argument("--limit", type=int, default=200)
    p_dis.set_defaults(handler=_cmd_disassemble)

    p_dat_info = sub.add_parser("dat-info", help="inspect an IBM 4690 .DAT container (streamed)")
    p_dat_info.add_argument("input")
    p_dat_info.add_argument("--no-members", action="store_true")
    p_dat_info.set_defaults(handler=_cmd_dat_info)

    p_dat_ex = sub.add_parser("dat-extract", help="safely extract raw members from a .DAT container")
    p_dat_ex.add_argument("input")
    p_dat_ex.add_argument("output")
    p_dat_ex.add_argument("--overwrite", action="store_true")
    p_dat_ex.add_argument("--skip-compressed", action="store_true")
    p_dat_ex.add_argument("--max-output", type=int, default=DEFAULT_MAX_OUTPUT)
    p_dat_ex.add_argument("--max-files", type=int, default=DEFAULT_MAX_FILES)
    p_dat_ex.set_defaults(handler=_cmd_dat_extract)

    p_pe = sub.add_parser("pe386-info", help="inspect an IBM 4690 .386 PE32 binary")
    p_pe.add_argument("input")
    p_pe.set_defaults(handler=_cmd_pe386_info)

    p_inv = sub.add_parser("inventory", help="non-mounting census of an IBM 4690 directory or ISO")
    p_inv.add_argument("target")
    p_inv.add_argument("--include-other", action="store_true")
    p_inv.set_defaults(handler=_cmd_inventory)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.handler(args)
    except (FlexOs286Error, FlexOsDatError, OSError, ValueError) as error:
        parser.exit(2, f"error: {error}\n")


if __name__ == "__main__":
    raise SystemExit(main())
