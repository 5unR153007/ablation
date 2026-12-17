"""Command-line interface for pure-stdlib structural AIX BFF analysis."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Dict, List, Optional, Sequence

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
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.handler(args))
    except (AixBffError, ValueError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
