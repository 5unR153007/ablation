"""CLI for pure-stdlib Stirling TSComp, InstallShield 3.x Z, and PKWARE DCL unpacking."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path

from .dcl import DEFAULT_MAX_OUTPUT, StirlingError, dcl_explode
from .installshield_z import extract_installshield_z, read_installshield_z
from .tscomp import extract_tscomp, read_tscomp


def _print(payload) -> None:
    print(json.dumps(payload, indent=2))


def _tscomp_info(args) -> int:
    arc = read_tscomp(args.input)
    _print(arc.to_dict(include_decompressed_hash=args.hash, max_output=args.max_output))
    return 0


def _tscomp_extract(args) -> int:
    arc = read_tscomp(args.input)
    _print(extract_tscomp(arc, args.output, overwrite=args.overwrite, max_output=args.max_output))
    return 0


def _isz_info(args) -> int:
    arc = read_installshield_z(
        args.input,
        volume_paths=args.volumes or None,
        auto_discover_volumes=not args.no_auto_volumes,
    )
    _print(arc.to_dict(include_members=not args.no_members))
    return 0


def _isz_extract(args) -> int:
    arc = read_installshield_z(
        args.input,
        volume_paths=args.volumes or None,
        auto_discover_volumes=not args.no_auto_volumes,
    )
    _print(
        extract_installshield_z(
            arc,
            args.output,
            overwrite=args.overwrite,
            max_output_per_file=args.max_output,
        )
    )
    return 0


def _explode(args) -> int:
    src = Path(args.input)
    dest = Path(args.output)
    if dest.is_symlink():
        raise StirlingError(f"refusing to follow symlink destination: {dest}")
    if dest.exists():
        if dest.is_dir():
            raise StirlingError(f"destination is a directory: {dest}")
        if not args.overwrite:
            raise StirlingError(f"destination already exists: {dest}")
    if src.stat().st_size > max(args.max_output * 2, DEFAULT_MAX_OUTPUT):
        raise StirlingError(f"compressed input too large: {src.stat().st_size} B")
    raw = dcl_explode(src.read_bytes(), max_output=args.max_output)
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_bytes(raw)
    _print({
        "source": str(src),
        "output": str(dest),
        "uncompressed_size": len(raw),
        "sha256": hashlib.sha256(raw).hexdigest(),
    })
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python3 -m ablation.stirling",
        description="Pure-stdlib Stirling TSComp (0x655D138C), InstallShield Z (0x135D658C), and PKWARE DCL unpacking",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_ti = sub.add_parser("tscomp-info")
    p_ti.add_argument("input")
    p_ti.add_argument("--hash", action="store_true")
    p_ti.add_argument("--max-output", type=int, default=DEFAULT_MAX_OUTPUT)
    p_ti.set_defaults(handler=_tscomp_info)

    p_te = sub.add_parser("tscomp-extract")
    p_te.add_argument("input")
    p_te.add_argument("output")
    p_te.add_argument("--overwrite", action="store_true")
    p_te.add_argument("--max-output", type=int, default=DEFAULT_MAX_OUTPUT)
    p_te.set_defaults(handler=_tscomp_extract)

    p_ii = sub.add_parser("isz-info")
    p_ii.add_argument("input")
    p_ii.add_argument("--volumes", nargs="*", default=[])
    p_ii.add_argument("--no-auto-volumes", action="store_true")
    p_ii.add_argument("--no-members", action="store_true")
    p_ii.set_defaults(handler=_isz_info)

    p_ie = sub.add_parser("isz-extract")
    p_ie.add_argument("input")
    p_ie.add_argument("output")
    p_ie.add_argument("--volumes", nargs="*", default=[])
    p_ie.add_argument("--no-auto-volumes", action="store_true")
    p_ie.add_argument("--overwrite", action="store_true")
    p_ie.add_argument("--max-output", type=int, default=DEFAULT_MAX_OUTPUT)
    p_ie.set_defaults(handler=_isz_extract)

    p_ex = sub.add_parser("explode")
    p_ex.add_argument("input")
    p_ex.add_argument("output")
    p_ex.add_argument("--overwrite", action="store_true")
    p_ex.add_argument("--max-output", type=int, default=DEFAULT_MAX_OUTPUT)
    p_ex.set_defaults(handler=_explode)

    return parser


def main(argv=None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.handler(args)
    except (StirlingError, OSError, ValueError) as error:
        parser.exit(2, f"error: {error}\n")


if __name__ == "__main__":
    raise SystemExit(main())
