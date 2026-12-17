"""CLI for pure-stdlib Sequent DYNIX/ptx ``.Z``, ``cpio``, and i386 COFF analysis."""
from __future__ import annotations

import argparse
import hashlib
import io
import json
from pathlib import Path
import struct
import sys
import tarfile
from typing import Optional

from .coff import (
    DynixCoffError,
    I386_SEQUENT_MAGIC,
    is_i386_coff,
    parse_i386_coff,
)
from .cpio import (
    CpioError,
    DEFAULT_MAX_FILES,
    DEFAULT_MAX_OUTPUT as CPIO_DEFAULT_MAX_OUTPUT,
    extract_cpio,
    is_cpio,
    parse_cpio,
)
from .lzw import (
    DEFAULT_MAX_INPUT,
    DEFAULT_MAX_OUTPUT as LZW_DEFAULT_MAX_OUTPUT,
    LzwError,
    decompress_z,
    is_unix_compress,
    parse_z_header,
)

PT_SEQUENT = 10001  # 0x2711 Sequent DYNIX/ptx ELF program header type


def _emit(payload: dict) -> None:
    print(json.dumps(payload, indent=2))


def _sha256(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def _is_tar_bytes(raw: bytes) -> bool:
    if len(raw) < 512:
        return False
    try:
        with tarfile.open(fileobj=io.BytesIO(raw), mode="r:") as tf:
            tf.next()
        return True
    except (tarfile.TarError, EOFError, OSError):
        return False


def _find_tar_member(tf: tarfile.TarFile, target: str) -> bytes:
    norm = target.lstrip("./")
    for m in tf.getmembers():
        if not m.isfile():
            continue
        if m.name == target or m.name.lstrip("./") == norm:
            f = tf.extractfile(m)
            if f is None:
                raise KeyError(f"Unreadable tar member: {target!r}")
            return f.read()
    raise KeyError(f"Tar member not found: {target!r}")


def _resolve_input_bytes(
    spec: str,
    *,
    max_input: int = DEFAULT_MAX_INPUT,
    max_output: int = LZW_DEFAULT_MAX_OUTPUT,
    decompress_final_z: bool = False,
) -> tuple[str, bytes]:
    """Load bytes from a file path or ``archive::member[::inner]`` chain."""
    p = Path(spec)
    if p.exists():
        if not p.is_file():
            raise OSError(f"Not a regular file: {p}")
        if p.stat().st_size > max(max_input, max_output):
            raise ValueError(f"Input file exceeds size limit: {p}")
        raw = p.read_bytes()
        if decompress_final_z and is_unix_compress(raw):
            raw = decompress_z(raw, max_output=max_output)
        return str(p), raw

    if "::" not in spec:
        raise FileNotFoundError(f"Input file not found: {spec}")

    parts = spec.split("::")
    root = Path(parts[0])
    if not root.is_file():
        raise FileNotFoundError(f"Archive file not found: {root}")
    if root.stat().st_size > max(max_input, max_output):
        raise ValueError(f"Archive exceeds size limit: {root}")

    cur = root.read_bytes()
    cur_label = str(root)
    for member_name in parts[1:]:
        if is_unix_compress(cur):
            cur = decompress_z(cur, max_output=max_output)
        if _is_tar_bytes(cur):
            with tarfile.open(fileobj=io.BytesIO(cur), mode="r:") as tf:
                cur = _find_tar_member(tf, member_name)
        elif is_cpio(cur):
            entries = parse_cpio(cur, max_total_bytes=max_output)
            norm = member_name.lstrip("./")
            match = None
            for e in entries:
                if e.name == member_name or e.name.lstrip("./") == norm:
                    match = e
                    break
            if match is None:
                raise KeyError(f"CPIO member not found in {cur_label}: {member_name!r}")
            cur = match.data
        else:
            raise ValueError(f"Cannot descend into {member_name!r}: {cur_label} is not a tar, .Z, or cpio container")
        cur_label = f"{cur_label}::{member_name}"

    if decompress_final_z and is_unix_compress(cur):
        cur = decompress_z(cur, max_output=max_output)
    return cur_label, cur


def _sniff_elf(raw: bytes) -> Optional[dict]:
    """Pure-stdlib ELF32/ELF64 header and ``PT_SEQUENT`` (10001) detector."""
    if len(raw) < 52 or raw[:4] != b"\x7fELF":
        return None
    ei_class = raw[4]
    ei_data = raw[5]
    if ei_class not in (1, 2) or ei_data not in (1, 2):
        return None
    endian = "<" if ei_data == 1 else ">"

    if ei_class == 1:
        e_type, e_machine, _ver, e_entry, e_phoff, _shoff, _flags, _ehsz, e_phentsz, e_phnum = (
            struct.unpack_from(f"{endian}HHIIIIIHHH", raw, 16)
        )
    else:
        if len(raw) < 64:
            return None
        e_type, e_machine, _ver, e_entry, e_phoff, _shoff, _flags, _ehsz, e_phentsz, e_phnum = (
            struct.unpack_from(f"{endian}HHIQQQIHHH", raw, 16)
        )

    has_pt_sequent = False
    if e_phoff > 0 and e_phentsz >= 4 and e_phnum > 0:
        limit = min(e_phnum, 128)
        for idx in range(limit):
            off = e_phoff + idx * e_phentsz
            if off + 4 > len(raw):
                break
            p_type = struct.unpack_from(f"{endian}I", raw, off)[0]
            if p_type == PT_SEQUENT:
                has_pt_sequent = True
                break

    return {
        "elf_class": 32 if ei_class == 1 else 64,
        "endian": "little" if ei_data == 1 else "big",
        "e_type": e_type,
        "e_machine": e_machine,
        "e_entry": e_entry,
        "phnum": e_phnum,
        "has_pt_sequent": has_pt_sequent,
    }


def _cmd_z_info(args) -> int:
    label, raw = _resolve_input_bytes(
        args.input,
        max_input=args.max_input,
        max_output=args.max_output,
        decompress_final_z=False,
    )
    max_bits, block_mode = parse_z_header(raw)
    dec = decompress_z(raw, max_output=args.max_output)

    inner_format = "unknown"
    member_count: Optional[int] = None
    cpio_variants: Optional[list[str]] = None

    if _is_tar_bytes(dec):
        inner_format = "tar"
        with tarfile.open(fileobj=io.BytesIO(dec), mode="r:") as tf:
            member_count = len(tf.getmembers())
    elif is_cpio(dec):
        inner_format = "cpio"
        entries = parse_cpio(dec, max_total_bytes=args.max_output)
        member_count = len(entries)
        cpio_variants = sorted({e.format_variant for e in entries})

    payload: dict = {
        "source": label,
        "compressed_size": len(raw),
        "decompressed_size": len(dec),
        "sha256": _sha256(dec),
        "compressed_sha256": _sha256(raw),
        "max_bits": max_bits,
        "block_mode": block_mode,
        "inner_format": inner_format,
        "member_count": member_count,
    }
    if cpio_variants is not None:
        payload["cpio_variants"] = cpio_variants
    _emit(payload)
    return 0


def _ensure_safe_parent_dir(parent: Path) -> None:
    probe = Path(parent.anchor) if parent.is_absolute() else Path(".")
    for part in parent.parts:
        if part in (parent.anchor, ".", ""):
            continue
        probe = probe / part
        if probe.is_symlink():
            raise LzwError(f"Refusing to write inside symlink ancestor directory: {probe}")
        if probe.exists() and not probe.is_dir():
            raise LzwError(f"Output parent component is not a directory: {probe}")
    parent.mkdir(parents=True, exist_ok=True)
    if parent.is_symlink():
        raise LzwError(f"Refusing to write inside symlink parent directory: {parent}")


def _cmd_z_extract(args) -> int:
    label, raw = _resolve_input_bytes(
        args.input,
        max_input=args.max_input,
        max_output=args.max_output,
        decompress_final_z=False,
    )
    dec = decompress_z(raw, max_output=args.max_output)

    out_path = Path(args.output)
    _ensure_safe_parent_dir(out_path.parent)
    if out_path.is_symlink():
        raise LzwError(f"Refusing to write to symlink destination: {out_path}")
    if out_path.exists() and out_path.is_dir():
        raise LzwError(f"Output path is a directory: {out_path}")
    if out_path.exists() and not args.overwrite:
        raise LzwError(f"Output file already exists (pass --overwrite): {out_path}")

    out_path.write_bytes(dec)

    _emit(
        {
            "source": label,
            "output_file": str(out_path),
            "compressed_size": len(raw),
            "decompressed_size": len(dec),
            "sha256": _sha256(dec),
        }
    )
    return 0


def _cmd_cpio_info(args) -> int:
    label, raw = _resolve_input_bytes(
        args.input,
        max_output=args.max_output,
        decompress_final_z=True,
    )
    entries = parse_cpio(raw, max_total_bytes=args.max_output)
    payload: dict = {
        "source": label,
        "sha256": _sha256(raw),
        "size_bytes": len(raw),
        "format_variants": sorted({e.format_variant for e in entries}),
        "entry_count": len(entries),
        "regular_count": sum(1 for e in entries if e.is_regular),
        "dir_count": sum(1 for e in entries if e.is_dir),
        "symlink_count": sum(1 for e in entries if e.is_symlink),
        "special_count": sum(1 for e in entries if e.is_special),
        "total_payload_bytes": sum(e.size for e in entries),
    }
    if not args.no_members:
        payload["members"] = [e.to_dict() for e in entries]
    _emit(payload)
    return 0


def _cmd_cpio_extract(args) -> int:
    label, raw = _resolve_input_bytes(
        args.input,
        max_output=args.max_output,
        decompress_final_z=True,
    )
    entries = parse_cpio(raw, max_total_bytes=args.max_output)
    extracted = extract_cpio(
        entries,
        args.output,
        overwrite=args.overwrite,
        max_output=args.max_output,
        max_files=args.max_files,
    )
    _emit(
        {
            "source": label,
            "sha256": _sha256(raw),
            "output_dir": str(args.output),
            "extracted_count": len(extracted),
            "files": extracted,
        }
    )
    return 0


def _cmd_coff_info(args) -> int:
    label, raw = _resolve_input_bytes(args.input, decompress_final_z=True)
    img = parse_i386_coff(raw, source=label)
    _emit(img.to_dict(full=args.full))
    return 0


def _cmd_coff_sections(args) -> int:
    label, raw = _resolve_input_bytes(args.input, decompress_final_z=True)
    img = parse_i386_coff(raw, source=label)
    _emit(
        {
            "source": img.source,
            "sha256": img.sha256,
            "machine": img.machine,
            "magic": img.magic_name,
            "section_count": len(img.sections),
            "sections": [s.to_dict() for s in img.sections],
        }
    )
    return 0


def _cmd_coff_symbols(args) -> int:
    label, raw = _resolve_input_bytes(args.input, decompress_final_z=True)
    img = parse_i386_coff(raw, source=label)
    if args.limit is not None and args.limit < 0:
        raise ValueError("--limit must be non-negative")
    syms = img.symbols[: args.limit] if args.limit is not None else img.symbols
    _emit(
        {
            "source": img.source,
            "sha256": img.sha256,
            "machine": img.machine,
            "stripped": img.stripped,
            "total_symbols": len(img.symbols),
            "returned": len(syms),
            "symbols": [s.to_dict() for s in syms],
        }
    )
    return 0


def _cmd_coff_comments(args) -> int:
    label, raw = _resolve_input_bytes(args.input, decompress_final_z=True)
    img = parse_i386_coff(raw, source=label)
    _emit(
        {
            "source": img.source,
            "sha256": img.sha256,
            "machine": img.machine,
            "comment_count": len(img.comment_strings),
            "comments": list(img.comment_strings),
            "lib_paths": list(img.lib_paths),
        }
    )
    return 0


def _inspect_leaf_bytes(
    label: str,
    raw: bytes,
    items: list[dict],
    *,
    include_other: bool,
) -> None:
    if is_i386_coff(raw):
        img = parse_i386_coff(raw, source=label)
        items.append(
            {
                "path": label,
                "kind": "coff_i386",
                "sha256": img.sha256,
                "size_bytes": len(raw),
                "machine": img.machine,
                "magic_hex": f"0x{img.magic:04x}",
                "aout_magic_name": img.aout_magic_name,
                "entry_va": img.entry_va,
                "section_count": len(img.sections),
                "symbol_count": len(img.symbols),
                "comment_count": len(img.comment_strings),
                "lib_paths": list(img.lib_paths),
            }
        )
        return

    elf_info = _sniff_elf(raw)
    if elf_info is not None:
        items.append(
            {
                "path": label,
                "kind": "elf",
                "sha256": _sha256(raw),
                "size_bytes": len(raw),
                **elf_info,
            }
        )
        return

    if include_other:
        items.append(
            {
                "path": label,
                "kind": "other",
                "sha256": _sha256(raw),
                "size_bytes": len(raw),
            }
        )


def _inspect_blob_recursive(
    label: str,
    raw: bytes,
    items: list[dict],
    *,
    max_output: int,
    include_other: bool,
    depth: int = 0,
) -> None:
    if depth > 4:
        return

    if is_unix_compress(raw):
        max_bits, block_mode = parse_z_header(raw)
        dec = decompress_z(raw, max_output=max_output)
        inner = "unknown"
        if _is_tar_bytes(dec):
            inner = "tar"
        elif is_cpio(dec):
            inner = "cpio"
        items.append(
            {
                "path": label,
                "kind": "unix_compress",
                "sha256": _sha256(raw),
                "compressed_size": len(raw),
                "decompressed_size": len(dec),
                "decompressed_sha256": _sha256(dec),
                "max_bits": max_bits,
                "block_mode": block_mode,
                "inner_format": inner,
            }
        )
        if inner in ("tar", "cpio") or is_i386_coff(dec) or _sniff_elf(dec) is not None:
            _inspect_blob_recursive(
                f"{label}::decompressed",
                dec,
                items,
                max_output=max_output,
                include_other=False,
                depth=depth + 1,
            )
        return

    if _is_tar_bytes(raw):
        with tarfile.open(fileobj=io.BytesIO(raw), mode="r:") as tf:
            members = sorted((m for m in tf.getmembers() if m.isfile()), key=lambda x: x.name)
            items.append(
                {
                    "path": label,
                    "kind": "tar",
                    "sha256": _sha256(raw),
                    "size_bytes": len(raw),
                    "file_member_count": len(members),
                }
            )
            for m in members:
                if m.size > max_output:
                    continue
                f = tf.extractfile(m)
                if f is None:
                    continue
                mbytes = f.read()
                _inspect_blob_recursive(
                    f"{label}::{m.name}",
                    mbytes,
                    items,
                    max_output=max_output,
                    include_other=include_other,
                    depth=depth + 1,
                )
        return

    if is_cpio(raw):
        entries = parse_cpio(raw, max_total_bytes=max_output)
        items.append(
            {
                "path": label,
                "kind": "cpio",
                "sha256": _sha256(raw),
                "size_bytes": len(raw),
                "format_variants": sorted({e.format_variant for e in entries}),
                "entry_count": len(entries),
                "regular_count": sum(1 for e in entries if e.is_regular),
            }
        )
        for e in entries:
            if not e.is_regular or e.size == 0:
                continue
            _inspect_leaf_bytes(
                f"{label}::{e.name}",
                e.data,
                items,
                include_other=False,
            )
        return

    _inspect_leaf_bytes(label, raw, items, include_other=include_other)


def _cmd_inventory(args) -> int:
    target = Path(args.target)
    candidates: list[Path] = []
    if target.is_file():
        candidates.append(target)
    elif target.is_dir():
        for p in sorted(target.rglob("*")):
            if p.is_file() and not p.is_symlink():
                candidates.append(p)
    else:
        raise FileNotFoundError(f"Target not found: {target}")

    items: list[dict] = []
    for p in candidates:
        if p.is_symlink():
            continue
        fsize = p.stat().st_size
        if fsize > args.max_output:
            items.append(
                {
                    "path": str(p),
                    "kind": "oversized_skipped",
                    "size_bytes": fsize,
                }
            )
            continue
        raw = p.read_bytes()
        _inspect_blob_recursive(
            str(p),
            raw,
            items,
            max_output=args.max_output,
            include_other=args.include_other,
        )

    coff_items = [r for r in items if r["kind"] == "coff_i386"]
    elf_items = [r for r in items if r["kind"] == "elf"]
    _emit(
        {
            "target": str(target),
            "item_count": len(items),
            "counts": {
                "tar_archives": sum(1 for r in items if r["kind"] == "tar"),
                "unix_compress_streams": sum(1 for r in items if r["kind"] == "unix_compress"),
                "cpio_archives": sum(1 for r in items if r["kind"] == "cpio"),
                "coff_i386_binaries": len(coff_items),
                "coff_sequent_0x0154": sum(
                    1 for r in coff_items if r.get("magic_hex") == f"0x{I386_SEQUENT_MAGIC:04x}"
                ),
                "elf_binaries": len(elf_items),
                "elf_pt_sequent": sum(1 for r in elf_items if r.get("has_pt_sequent")),
                "other": sum(1 for r in items if r["kind"] == "other"),
            },
            "items": items,
        }
    )
    return 0


def _configure_subcommands(parser: argparse.ArgumentParser) -> None:
    sub = parser.add_subparsers(dest="dynix_command", required=True)

    p_zi = sub.add_parser("z-info", help="inspect a Unix compress(1) .Z stream")
    p_zi.add_argument("input")
    p_zi.add_argument("--max-input", type=int, default=DEFAULT_MAX_INPUT)
    p_zi.add_argument("--max-output", type=int, default=LZW_DEFAULT_MAX_OUTPUT)
    p_zi.set_defaults(dynix_handler=_cmd_z_info)

    p_ze = sub.add_parser("z-extract", help="safely decompress a Unix compress(1) .Z file")
    p_ze.add_argument("input")
    p_ze.add_argument("output")
    p_ze.add_argument("--overwrite", action="store_true")
    p_ze.add_argument("--max-input", type=int, default=DEFAULT_MAX_INPUT)
    p_ze.add_argument("--max-output", type=int, default=LZW_DEFAULT_MAX_OUTPUT)
    p_ze.set_defaults(dynix_handler=_cmd_z_extract)

    p_ci = sub.add_parser("cpio-info", help="inspect a binary, ODC, or SVR4 newc/crc CPIO archive")
    p_ci.add_argument("input")
    p_ci.add_argument("--no-members", action="store_true")
    p_ci.add_argument("--max-output", type=int, default=CPIO_DEFAULT_MAX_OUTPUT)
    p_ci.set_defaults(dynix_handler=_cmd_cpio_info)

    p_ce = sub.add_parser("cpio-extract", help="safely extract a CPIO archive")
    p_ce.add_argument("input")
    p_ce.add_argument("output")
    p_ce.add_argument("--overwrite", action="store_true")
    p_ce.add_argument("--max-output", type=int, default=CPIO_DEFAULT_MAX_OUTPUT)
    p_ce.add_argument("--max-files", type=int, default=DEFAULT_MAX_FILES)
    p_ce.set_defaults(dynix_handler=_cmd_cpio_extract)

    p_cfi = sub.add_parser("coff-info", help="inspect a Sequent/SVR3 i386 COFF (0x0154/0x014C) binary")
    p_cfi.add_argument("input")
    p_cfi.add_argument("--full", action="store_true")
    p_cfi.set_defaults(dynix_handler=_cmd_coff_info)

    p_cfs = sub.add_parser("coff-sections", help="list COFF sections")
    p_cfs.add_argument("input")
    p_cfs.set_defaults(dynix_handler=_cmd_coff_sections)

    p_cfy = sub.add_parser("coff-symbols", help="list COFF symbols")
    p_cfy.add_argument("input")
    p_cfy.add_argument("--limit", type=int)
    p_cfy.set_defaults(dynix_handler=_cmd_coff_symbols)

    p_cfc = sub.add_parser("coff-comments", help="list COFF .comment strings and .lib paths")
    p_cfc.add_argument("input")
    p_cfc.set_defaults(dynix_handler=_cmd_coff_comments)

    p_inv = sub.add_parser(
        "inventory",
        help="inventory .tar, .tar.Z, .Z, cpio, COFF 0x0154, and DYNIX ELF binaries",
    )
    p_inv.add_argument("target")
    p_inv.add_argument("--include-other", action="store_true")
    p_inv.add_argument("--max-output", type=int, default=LZW_DEFAULT_MAX_OUTPUT)
    p_inv.set_defaults(dynix_handler=_cmd_inventory)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python3 -m ablation.dynix",
        description="Pure-stdlib Sequent DYNIX/ptx (.Z, cpio, i386 COFF 0x0154) static analysis",
    )
    _configure_subcommands(parser)
    return parser


def register_dynix_subparser(subparsers) -> argparse.ArgumentParser:
    """Register ``ablation dynix`` onto the top-level CLI subparser group."""
    parser = subparsers.add_parser(
        "dynix",
        help="Sequent DYNIX/ptx (.Z, cpio, i386 COFF 0x0154) analysis",
    )
    parser.add_argument(
        "arguments",
        nargs=argparse.REMAINDER,
        help="z-info, z-extract, cpio-info, cpio-extract, coff-info, coff-sections, coff-symbols, coff-comments, or inventory arguments",
    )
    parser.set_defaults(func=cmd_dynix)
    return parser


def cmd_dynix(args) -> int:
    """Entrypoint adapter for ``ablation dynix ...``."""
    return main(getattr(args, "arguments", None))


def main(argv: Optional[list[str]] = None) -> int:
    args_list = sys.argv[1:] if argv is None else argv
    parser = build_parser()
    args = parser.parse_args(args_list)
    try:
        return args.dynix_handler(args)
    except (
        LzwError,
        CpioError,
        DynixCoffError,
        tarfile.TarError,
        KeyError,
        OSError,
        ValueError,
    ) as err:
        parser.exit(2, f"error: {err}\n")
