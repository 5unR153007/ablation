"""Command-line interface for pure-stdlib structural AIX BFF analysis."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
from pathlib import Path
from typing import Dict, List, Optional, Sequence

from ablation.analyzers.aix_big_ar_extractor import (
    AIAMAG,
    AIAMAG_SMALL,
    AixBigArExtractor,
    is_aix_archive,
)
from ablation.core import xcoff_parser

from .bff import (
    DEFAULT_MAX_BFF_EXTRACT,
    AixBffError,
    extract_aix_bff,
    is_aix_bff,
    open_aix_bff,
)


def _emit(payload: object) -> int:
    print(json.dumps(payload, indent=2))
    return 0


def _cmd_bff_info(args: argparse.Namespace) -> int:
    arc = open_aix_bff(args.input)
    return _emit(arc.to_dict(include_members=not args.summary_only))


def _cmd_bff_extract(args: argparse.Namespace) -> int:
    files = extract_aix_bff(
        args.input,
        args.output,
        overwrite=args.overwrite,
        max_total_bytes=args.max_bytes,
    )
    return _emit(
        {
            "source": str(args.input),
            "output_dir": str(args.output),
            "extracted_count": len(files),
            "total_bytes": sum(int(f["size"]) for f in files),
            "files": files,
        }
    )


def _cmd_bff_inventory(args: argparse.Namespace) -> int:
    root = Path(args.input)
    if not root.exists():
        raise AixBffError(f"Path does not exist: {root}")
    paths = [root] if root.is_file() else sorted(p for p in root.rglob("*") if p.is_file())
    archives: List[Dict[str, object]] = []
    tot_members = 0
    tot_files = 0
    tot_packed = 0
    clean_ends = 0
    for p in paths:
        try:
            with p.open("rb") as fh:
                head = fh.read(16)
        except OSError:
            continue
        if not is_aix_bff(head):
            continue
        arc = open_aix_bff(p)
        s = arc.summary()
        tot_members += int(s["member_count"])
        tot_files += int(s["regular_files"])
        tot_packed += int(s["packed_files"])
        if arc.clean_fs_end:
            clean_ends += 1
        rel = p.name if root.is_file() else str(p.relative_to(root))
        archives.append(
            {
                "path": rel,
                "file_size": arc.file_size,
                "clean_fs_end": arc.clean_fs_end,
                "member_count": s["member_count"],
                "regular_files": s["regular_files"],
                "packed_files": s["packed_files"],
                "total_uncompressed_bytes": s["total_uncompressed_bytes"],
                "lpp_head": arc.lpp_name_preview.splitlines()[0] if arc.lpp_name_preview else "",
            }
        )
    return _emit(
        {
            "root": str(root),
            "bff_count": len(archives),
            "clean_fs_end_count": clean_ends,
            "total_members": tot_members,
            "total_regular_files": tot_files,
            "total_packed_files": tot_packed,
            "archives": archives,
        }
    )


def _safe_member_name(name: str) -> str:
    cleaned = name.strip().replace("\\", "/")
    parts = [p for p in cleaned.split("/") if p not in ("", ".")]
    if not parts or any(p == ".." for p in parts):
        raise AixBffError(f"Unsafe archive member name: {name!r}")
    return "/".join(parts)


def _cmd_bigaf_info(args: argparse.Namespace) -> int:
    p = Path(args.input)
    if not p.is_file():
        raise AixBffError(f"Not a regular file: {p}")
    ext = AixBigArExtractor(str(p))
    members: List[Dict[str, object]] = []
    for name, raw in ext.extract():
        rec: Dict[str, object] = {
            "name": name,
            "size": len(raw),
            "sha256": hashlib.sha256(raw).hexdigest(),
            "magic_hex": raw[:4].hex(),
        }
        if len(raw) >= 24 and raw[:2] in (b"\x01\xdf", b"\x01\xf7", b"\x01\xef"):
            try:
                xb = xcoff_parser.parse(f"{p}::{name}", data=raw)
                rec["xcoff"] = {
                    "arch": xb.arch,
                    "entry": f"0x{xb.entry:x}",
                    "toc_va": f"0x{xb.toc_va:x}",
                    "sections": len(xb.sections),
                    "exports": len(xb.exports),
                    "imports": len(xb.imports),
                }
            except (ValueError, KeyError, IndexError):
                rec["xcoff"] = None
        members.append(rec)
    return _emit(
        {
            "source": str(p),
            "format": f"aix_{ext.archive_format}_archive",
            "file_size": p.stat().st_size,
            "sha256": hashlib.sha256(p.read_bytes()).hexdigest(),
            "member_count": len(members),
            "members": members,
        }
    )


def _cmd_bigaf_extract(args: argparse.Namespace) -> int:
    src = Path(args.input)
    out_dir = Path(args.output)
    if not src.is_file():
        raise AixBffError(f"Not a regular file: {src}")
    if out_dir.is_symlink():
        raise AixBffError(f"Refusing to extract into symlink directory: {out_dir}")
    out_dir.mkdir(parents=True, exist_ok=True)
    root_real = out_dir.resolve()

    ext = AixBigArExtractor(str(src))
    extracted: List[Dict[str, object]] = []
    total_written = 0
    for name, raw in ext.extract():
        safe_rel = _safe_member_name(name)
        dest = (out_dir / safe_rel).resolve()
        if not str(dest).startswith(str(root_real) + os.sep):
            raise AixBffError(f"Member escapes output root: {name!r}")
        if total_written + len(raw) > args.max_bytes:
            raise AixBffError(f"Extraction byte ceiling exceeded ({args.max_bytes})")
        if dest.exists() and not args.overwrite:
            raise AixBffError(f"Refusing to overwrite existing file without --overwrite: {dest}")
        dest.parent.mkdir(parents=True, exist_ok=True)
        flags = os.O_WRONLY | os.O_CREAT | (os.O_TRUNC if args.overwrite else os.O_EXCL)
        fd = os.open(str(dest), flags, 0o644)
        with os.fdopen(fd, "wb") as out_fh:
            out_fh.write(raw)
        total_written += len(raw)
        extracted.append(
            {
                "name": name,
                "path": str(dest),
                "size": len(raw),
                "sha256": hashlib.sha256(raw).hexdigest(),
            }
        )
    return _emit(
        {
            "source": str(src),
            "output_dir": str(out_dir),
            "extracted_count": len(extracted),
            "total_bytes": total_written,
            "files": extracted,
        }
    )


def _cmd_xcoff_info(args: argparse.Namespace) -> int:
    spec = args.input
    if "::" in spec:
        arc_path, member_name = spec.split("::", 1)
        p = Path(arc_path)
        if not p.is_file():
            raise AixBffError(f"Not a regular file: {p}")
        with p.open("rb") as fh:
            head = fh.read(8)
        if not is_aix_archive(head):
            raise AixBffError(f"{p}: not an AIX <bigaf> or <aiaff> archive")
        members = AixBigArExtractor.from_path(str(p))
        if member_name not in members:
            raise AixBffError(f"{p}: member {member_name!r} not found")
        raw = members[member_name]
        label = f"{p}::{member_name}"
    else:
        p = Path(spec)
        if not p.is_file():
            raise AixBffError(f"Not a regular file: {p}")
        raw = p.read_bytes()
        label = str(p)

    xb = xcoff_parser.parse(label, data=raw)
    anon = sum(1 for e in xb.exports if e.name.startswith("_sym_"))
    return _emit(
        {
            "source": label,
            "format": "aix_xcoff64" if xb.arch == "ppc64" else "aix_xcoff32",
            "arch": xb.arch,
            "file_size": len(raw),
            "sha256": hashlib.sha256(raw).hexdigest(),
            "entry": f"0x{xb.entry:x}",
            "text_start": f"0x{xb.text_start:x}",
            "data_start": f"0x{xb.data_start:x}",
            "toc_va": f"0x{xb.toc_va:x}",
            "sections": [
                {
                    "name": s.name,
                    "vaddr": f"0x{s.vaddr:x}",
                    "size": s.size,
                    "offset": f"0x{s.offset:x}",
                    "flags": f"0x{s.flags:x}",
                }
                for s in xb.sections
            ],
            "export_count": len(xb.exports),
            "anonymous_export_count": anon,
            "import_count": len(xb.imports),
            "sample_exports": [
                {"name": e.name, "va": f"0x{e.va:x}", "code_va": f"0x{e.code_va:x}"}
                for e in xb.exports[: args.limit]
            ],
            "sample_imports": [
                {"name": i.name, "lib": i.lib} for i in xb.imports[: args.limit]
            ],
        }
    )


def build_parser(prog: str = "ablation aix") -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog=prog,
        description="Pure-stdlib structural AIX BFF (dumprestor.h 60011/60012 Huffman) analyzer",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_info = sub.add_parser("bff-info", help="inspect an AIX BFF archive structurally")
    p_info.add_argument("input")
    p_info.add_argument("--summary-only", action="store_true")
    p_info.set_defaults(handler=_cmd_bff_info)

    p_ext = sub.add_parser("bff-extract", help="safely extract regular files (including 60012 Huffman packed) from an AIX BFF")
    p_ext.add_argument("input")
    p_ext.add_argument("output")
    p_ext.add_argument("--overwrite", action="store_true")
    p_ext.add_argument("--max-bytes", type=int, default=DEFAULT_MAX_BFF_EXTRACT)
    p_ext.set_defaults(handler=_cmd_bff_extract)

    p_inv = sub.add_parser("bff-inventory", help="census all AIX BFF archives in a directory")
    p_inv.add_argument("input")
    p_inv.set_defaults(handler=_cmd_bff_inventory)

    p_bi = sub.add_parser("bigaf-info", help="inspect an AIX <bigaf>/<aiaff> library archive and embedded XCOFF members")
    p_bi.add_argument("input")
    p_bi.set_defaults(handler=_cmd_bigaf_info)

    p_be = sub.add_parser("bigaf-extract", help="safely extract members from an AIX <bigaf>/<aiaff> archive")
    p_be.add_argument("input")
    p_be.add_argument("output")
    p_be.add_argument("--overwrite", action="store_true")
    p_be.add_argument("--max-bytes", type=int, default=DEFAULT_MAX_BFF_EXTRACT)
    p_be.set_defaults(handler=_cmd_bigaf_extract)

    p_ai = sub.add_parser("aiaff-info", help="inspect a classic AIX <aiaff> small archive and embedded XCOFF members")
    p_ai.add_argument("input")
    p_ai.set_defaults(handler=_cmd_bigaf_info)

    p_ae = sub.add_parser("aiaff-extract", help="safely extract members from a classic AIX <aiaff> archive")
    p_ae.add_argument("input")
    p_ae.add_argument("output")
    p_ae.add_argument("--overwrite", action="store_true")
    p_ae.add_argument("--max-bytes", type=int, default=DEFAULT_MAX_BFF_EXTRACT)
    p_ae.set_defaults(handler=_cmd_bigaf_extract)

    p_xc = sub.add_parser("xcoff-info", help="inspect an AIX XCOFF32/64 binary (supports archive.a::member)")
    p_xc.add_argument("input")
    p_xc.add_argument("--limit", type=int, default=25)
    p_xc.set_defaults(handler=_cmd_xcoff_info)
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.handler(args))
    except (AixBffError, ValueError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
