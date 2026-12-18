"""CLI for dependency-free OS/2 NE, LX, and SaveDskF static format analysis."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import struct

from .lx import LxError, parse_lx, read_lx
from .ne import NeError, parse_ne, read_ne, resolve_cross_module_imports
from .omf_lib import OmfLibError, open_omf_lib
from .ordinals import Os2ExportIndex, resolve_lx_imports
from .savedskf import (
    SaveDskFError,
    extract_savedskf_files,
    inspect_embedded_binaries,
    read_file_bytes,
    read_savedskf,
)


def _print(value) -> None:
    print(json.dumps(value, indent=2))


def _ne_info(args) -> int:
    img = read_ne(args.input)
    _print(img.to_dict(include_relocations=args.relocs))
    return 0


def _lx_info(args) -> int:
    img = read_lx(args.input)
    payload = img.to_dict(include_fixups=args.fixups)
    if args.resolve_ordinals:
        index = Os2ExportIndex(include_system_tables=True)
        for dsk_path in args.savedskf:
            dsk = read_savedskf(dsk_path)
            if not dsk.compressed:
                for entry in dsk.files:
                    if entry.embedded_magic in ("LX", "LE"):
                        try:
                            index.add_lx(parse_lx(read_file_bytes(dsk, entry), f"{dsk_path}:{entry.path}"))
                        except LxError:
                            pass
                    elif entry.embedded_magic == "NE":
                        try:
                            index.add_ne(parse_ne(read_file_bytes(dsk, entry), f"{dsk_path}:{entry.path}"))
                        except NeError:
                            pass
        payload["ordinal_resolution"] = resolve_lx_imports(img, index)
    _print(payload)
    return 0


def _dsk_info(args) -> int:
    img = read_savedskf(args.input)
    _print(img.to_dict(include_files=not args.no_files))
    return 0


def _dsk_extract(args) -> int:
    img = read_savedskf(args.input)
    manifest = extract_savedskf_files(img, args.output, overwrite=args.overwrite)
    _print(manifest)
    return 0


def _dsk_binaries(args) -> int:
    img = read_savedskf(args.input)
    _print(inspect_embedded_binaries(img, resolve_system=not args.no_system_ordinals))
    return 0


def _scan_dir(args) -> int:
    root = Path(args.directory)
    if not root.is_dir():
        raise OSError(f"not a directory: {root}")
    ne_images = []
    lx_summaries = []
    dsk_summaries = []
    errors = []

    for path in sorted(root.rglob("*")):
        if not path.is_file():
            continue
        raw = path.read_bytes()
        if len(raw) < 4:
            continue
        if raw[:2] in (b"\xaa\x59", b"\xaa\x5a", b"\xaa\x5b"):
            try:
                img = read_savedskf(path)
                dsk_summaries.append({
                    "path": str(path.relative_to(root)),
                    "sha256": img.sha256,
                    "variant": img.header["variant"],
                    "checksum_status": img.checksum_status,
                    "stored_sectors": img.header["stored_sectors"],
                    "counts": img.to_dict(include_files=False)["counts"],
                })
            except SaveDskFError as err:
                errors.append({"path": str(path.relative_to(root)), "error": str(err)})
            continue
        if raw[:2] == b"MZ" and len(raw) >= 0x40:
            ext_off = struct.unpack_from("<I", raw, 0x3C)[0]
            if ext_off + 2 <= len(raw):
                sig = raw[ext_off:ext_off + 2]
                if sig == b"NE":
                    try:
                        ne_images.append(read_ne(path))
                    except NeError as err:
                        errors.append({"path": str(path.relative_to(root)), "error": str(err)})
                elif sig in (b"LX", b"LE"):
                    try:
                        img = read_lx(path)
                        d = img.to_dict(include_fixups=False)
                        lx_summaries.append({
                            "path": str(path.relative_to(root)),
                            "sha256": img.sha256,
                            "module_name": img.module_name,
                            "is_library": img.is_library,
                            "import_modules": img.import_modules,
                            "counts": d["counts"],
                        })
                    except LxError as err:
                        errors.append({"path": str(path.relative_to(root)), "error": str(err)})

    cross_module = resolve_cross_module_imports(ne_images)
    ne_summaries = []
    for img in ne_images:
        d = img.to_dict(include_relocations=False)
        ne_summaries.append({
            "path": str(Path(img.source).relative_to(root)),
            "sha256": img.sha256,
            "module_name": img.module_name,
            "is_library": img.is_library,
            "target_os": img.header["target_os"],
            "imported_modules": img.imported_modules,
            "counts": d["counts"],
        })

    _print({
        "directory": str(root),
        "totals": {
            "ne_files": len(ne_summaries),
            "lx_files": len(lx_summaries),
            "savedskf_files": len(dsk_summaries),
            "errors": len(errors),
            "ne_segments": sum(x["counts"]["segments"] for x in ne_summaries),
            "ne_exports": sum(x["counts"]["exports"] for x in ne_summaries),
            "ne_relocations": sum(x["counts"]["relocations"] for x in ne_summaries),
            "lx_entries": sum(x["counts"]["entries"] for x in lx_summaries),
            "lx_fixup_records": sum(x["counts"]["fixup_records"] for x in lx_summaries),
            "lx_fixup_sites": sum(x["counts"]["fixup_sites"] for x in lx_summaries),
            "cross_module_ordinals_resolved": cross_module["resolved_count"],
        },
        "ne": ne_summaries,
        "lx": lx_summaries,
        "savedskf": dsk_summaries,
        "cross_module_ne_resolution": cross_module,
        "errors": errors,
    })
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python3 -m ablation.os2",
        description="Dependency-free OS/2 NE, LX, and SaveDskF static format analysis",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_ne = sub.add_parser("ne-info")
    p_ne.add_argument("input")
    p_ne.add_argument("--relocs", action="store_true")
    p_ne.set_defaults(handler=_ne_info)

    p_lx = sub.add_parser("lx-info")
    p_lx.add_argument("input")
    p_lx.add_argument("--fixups", action="store_true")
    p_lx.add_argument("--resolve-ordinals", action="store_true")
    p_lx.add_argument("--savedskf", nargs="*", default=[])
    p_lx.set_defaults(handler=_lx_info)

    p_dsk = sub.add_parser("dsk-info")
    p_dsk.add_argument("input")
    p_dsk.add_argument("--no-files", action="store_true")
    p_dsk.set_defaults(handler=_dsk_info)

    p_dsk_ex = sub.add_parser("dsk-extract")
    p_dsk_ex.add_argument("input")
    p_dsk_ex.add_argument("output")
    p_dsk_ex.add_argument("--overwrite", action="store_true")
    p_dsk_ex.set_defaults(handler=_dsk_extract)

    p_dsk_bin = sub.add_parser("dsk-binaries")
    p_dsk_bin.add_argument("input")
    p_dsk_bin.add_argument("--no-system-ordinals", action="store_true")
    p_dsk_bin.set_defaults(handler=_dsk_binaries)

    p_scan = sub.add_parser("scan-dir")
    p_scan.add_argument("directory")
    p_scan.set_defaults(handler=_scan_dir)

    def _omf_info(args) -> int:
        arc = open_omf_lib(args.input)
        _print(arc.to_dict(include_modules=not args.summary_only, limit=args.limit))
        return 0

    p_omf = sub.add_parser("omf-info", help="parse an Intel/OS2 x86 OMF .LIB static library or .OBJ module")
    p_omf.add_argument("input")
    p_omf.add_argument("--summary-only", action="store_true")
    p_omf.add_argument("--limit", type=int, default=200)
    p_omf.set_defaults(handler=_omf_info)
    return parser


def main(argv=None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.handler(args)
    except (NeError, LxError, SaveDskFError, OmfLibError, OSError, ValueError) as error:
        parser.exit(2, f"error: {error}\n")


if __name__ == "__main__":
    raise SystemExit(main())
