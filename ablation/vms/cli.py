"""CLI for pure-stdlib OpenVMS BACKUP, PCSI, EIHD/IHD, and DEC VAX analysis."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import sys
import zipfile

from .backup import (
    DEFAULT_MAX_FILES,
    DEFAULT_MAX_OUTPUT,
    extract_vms_backup,
    is_vms_backup,
    parse_vms_backup,
    read_vms_backup,
)
from .image import (
    is_openvms_image,
    parse_openvms_image,
    read_openvms_image,
)
from .pcsi import (
    extract_pcsi,
    is_pcsi_container,
    parse_pcsi,
    read_pcsi,
)


def _parse_int(value: str) -> int:
    return int(value, 0)


def _emit(payload: dict) -> None:
    print(json.dumps(payload, indent=2))


def _sha256_bytes(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def _backup_info(args) -> int:
    raw = Path(args.input).read_bytes()
    ss = parse_vms_backup(
        raw,
        args.input,
        verify_crc=not args.no_crc,
        strict_crc=not args.non_strict_crc,
        max_files=args.max_files,
    )
    payload = ss.to_dict()
    payload["sha256"] = _sha256_bytes(raw)
    if args.no_members:
        payload.pop("members", None)
    _emit(payload)
    return 0


def _backup_extract(args) -> int:
    ss = read_vms_backup(
        args.input,
        verify_crc=not args.no_crc,
        strict_crc=not args.non_strict_crc,
        max_files=args.max_files,
    )
    rows = extract_vms_backup(
        ss,
        args.output,
        overwrite=args.overwrite,
        trim_eof=not args.raw_vbn,
        max_output=args.max_output,
        max_files=args.max_files,
    )
    _emit(
        {
            "source": args.input,
            "output_dir": str(args.output),
            "extracted_count": len(rows),
            "total_bytes": sum(r["size_bytes"] for r in rows),
            "files": rows,
        }
    )
    return 0


def _pcsi_info(args) -> int:
    raw = Path(args.input).read_bytes()
    kit = parse_pcsi(raw, args.input, max_files=args.max_files)
    payload = kit.to_dict()
    payload["sha256"] = _sha256_bytes(raw)
    if args.no_members:
        payload.pop("members", None)
    if args.include_pdl:
        payload["pdl_lines"] = list(kit.pdl_lines)
    _emit(payload)
    return 0


def _pcsi_extract(args) -> int:
    kit = read_pcsi(args.input, max_files=args.max_files)
    rows = extract_pcsi(
        kit,
        args.output,
        overwrite=args.overwrite,
        max_output=args.max_output,
        max_files=args.max_files,
    )
    _emit(
        {
            "source": args.input,
            "output_dir": str(args.output),
            "product_name": kit.product_name,
            "version": kit.version,
            "extracted_count": len(rows),
            "total_bytes": sum(r["size_bytes"] for r in rows),
            "files": rows,
        }
    )
    return 0


def _info(args) -> int:
    raw = Path(args.input).read_bytes()
    img = parse_openvms_image(raw, args.input)
    payload = img.to_dict()
    payload["sha256"] = _sha256_bytes(raw)
    if args.full:
        payload["sections"] = [s.to_dict() for s in img.sections]
        payload["imports"] = [i.to_dict() for i in img.imports]
        payload["exports"] = [e.to_dict() for e in img.exports]
        payload["procedures"] = [p.to_dict() for p in img.procedures]
    _emit(payload)
    return 0


def _sections(args) -> int:
    raw = Path(args.input).read_bytes()
    img = parse_openvms_image(raw, args.input)
    _emit(
        {
            "source": img.path,
            "sha256": _sha256_bytes(raw),
            "format_name": img.format_name,
            "arch": img.arch,
            "sections": [s.to_dict() for s in img.sections],
        }
    )
    return 0


def _libraries(args) -> int:
    raw = Path(args.input).read_bytes()
    img = parse_openvms_image(raw, args.input)
    _emit(
        {
            "source": img.path,
            "sha256": _sha256_bytes(raw),
            "format_name": img.format_name,
            "arch": img.arch,
            "needed_libraries": list(img.needed_libraries),
        }
    )
    return 0


def _imports(args) -> int:
    raw = Path(args.input).read_bytes()
    img = parse_openvms_image(raw, args.input)
    rows = [i.to_dict() for i in img.imports]
    _emit(
        {
            "source": img.path,
            "sha256": _sha256_bytes(raw),
            "count": len(rows),
            "imports": rows,
        }
    )
    return 0


def _exports(args) -> int:
    raw = Path(args.input).read_bytes()
    img = parse_openvms_image(raw, args.input)
    rows = [e.to_dict() for e in img.exports]
    _emit(
        {
            "source": img.path,
            "sha256": _sha256_bytes(raw),
            "count": len(rows),
            "exports": rows,
        }
    )
    return 0


def _symbols(args) -> int:
    raw = Path(args.input).read_bytes()
    img = parse_openvms_image(raw, args.input)
    rows = [s.to_dict() for s in img.symbols]
    _emit(
        {
            "source": img.path,
            "sha256": _sha256_bytes(raw),
            "count": len(rows),
            "symbols": rows,
        }
    )
    return 0


def _procedures(args) -> int:
    raw = Path(args.input).read_bytes()
    img = parse_openvms_image(raw, args.input)
    procs = img.procedures[: args.limit] if args.limit is not None else img.procedures
    _emit(
        {
            "source": img.path,
            "sha256": _sha256_bytes(raw),
            "format_name": img.format_name,
            "arch": img.arch,
            "total_procedures": len(img.procedures),
            "returned": len(procs),
            "procedures": [p.to_dict() for p in procs],
        }
    )
    return 0


def _disassemble(args) -> int:
    raw = Path(args.input).read_bytes()
    img = parse_openvms_image(raw, args.input)
    start = _parse_int(args.start) if args.start is not None else None
    end = (start + _parse_int(args.length)) if (start is not None and args.length is not None) else None
    insns = img.disassemble(
        start_va=start,
        end_va=end,
        max_instructions=args.limit,
    )
    unk = sum(1 for i in insns if i.is_unknown)
    _emit(
        {
            "source": img.path,
            "sha256": _sha256_bytes(raw),
            "format_name": img.format_name,
            "arch": img.arch,
            "start_va": start,
            "end_va": end,
            "count": len(insns),
            "known_count": len(insns) - unk,
            "unknown_count": unk,
            "instructions": [i.to_dict() for i in insns],
        }
    )
    return 0


def _calls(args) -> int:
    raw = Path(args.input).read_bytes()
    img = parse_openvms_image(raw, args.input)
    calls = img.call_sites(max_instructions=args.max_instructions)
    if args.limit is not None:
        returned = calls[: args.limit]
    else:
        returned = calls
    _emit(
        {
            "source": img.path,
            "sha256": _sha256_bytes(raw),
            "format_name": img.format_name,
            "arch": img.arch,
            "total_calls": len(calls),
            "direct_calls": sum(1 for c in calls if c.kind == "direct"),
            "import_calls": sum(1 for c in calls if c.kind == "import"),
            "indirect_calls": sum(1 for c in calls if c.kind == "indirect"),
            "returned": len(returned),
            "calls": [c.to_dict() for c in returned],
        }
    )
    return 0


def _inspect_blob(label: str, raw: bytes) -> dict:
    sha = _sha256_bytes(raw)
    if is_pcsi_container(raw):
        kit = parse_pcsi(raw, label)
        eihd_cnt = 0
        ihd_cnt = 0
        for m in kit.members:
            mbytes = kit.read_member(m)
            if is_openvms_image(mbytes):
                im = parse_openvms_image(mbytes, f"{label}:{m.source_vms_path}")
                if im.arch == "alpha":
                    eihd_cnt += 1
                else:
                    ihd_cnt += 1
        return {
            "path": label,
            "sha256": sha,
            "kind": "pcsi",
            "size_bytes": len(raw),
            "product_name": kit.product_name,
            "version": kit.version,
            "member_count": len(kit.members),
            "embedded_eihd_images": eihd_cnt,
            "embedded_vax_ihd_images": ihd_cnt,
        }
    if is_vms_backup(raw):
        ss = parse_vms_backup(raw, label, strict_crc=False)
        eihd_cnt = 0
        ihd_cnt = 0
        for m in ss.members:
            if m.is_directory or m.logical_size < 512:
                continue
            mbytes = ss.read_member(m)
            if is_openvms_image(mbytes):
                im = parse_openvms_image(mbytes, f"{label}:{m.vms_path}")
                if im.arch == "alpha":
                    eihd_cnt += 1
                else:
                    ihd_cnt += 1
        return {
            "path": label,
            "sha256": sha,
            "kind": "vms_backup",
            "opsys_name": ss.opsys_name,
            "size_bytes": len(raw),
            "block_size": ss.block_size,
            "block_count": ss.block_count,
            "crc_verified_blocks": ss.crc_verified_blocks,
            "crc_failed_blocks": ss.crc_failed_blocks,
            "member_count": len(ss.members),
            "embedded_eihd_images": eihd_cnt,
            "embedded_vax_ihd_images": ihd_cnt,
        }
    if is_openvms_image(raw):
        im = parse_openvms_image(raw, label)
        insns = im.disassemble()
        unk = sum(1 for i in insns if i.is_unknown)
        return {
            "path": label,
            "sha256": sha,
            "kind": "openvms_image",
            "format_name": im.format_name,
            "arch": im.arch,
            "image_type_name": im.image_type_name,
            "image_name": im.image_name,
            "size_bytes": len(raw),
            "procedures": len(im.procedures),
            "imports": len(im.imports),
            "exports": len(im.exports),
            "instructions": len(insns),
            "unknown_instructions": unk,
        }
    return {
        "path": label,
        "sha256": sha,
        "kind": "other",
        "size_bytes": len(raw),
    }


def _inventory(args) -> int:
    target = Path(args.target)
    candidates: list[Path] = []
    if target.is_file():
        candidates.append(target)
    elif target.is_dir():
        for p in sorted(target.rglob("*")):
            if p.is_file():
                candidates.append(p)
    else:
        raise FileNotFoundError(f"Target not found: {target}")

    items: list[dict] = []
    for p in candidates:
        if p.is_symlink():
            continue
        if p.suffix.lower() == ".zip" and zipfile.is_zipfile(p):
            with zipfile.ZipFile(p) as zf:
                for zi in sorted(zf.infolist(), key=lambda x: x.filename):
                    if zi.is_dir():
                        continue
                    if zi.file_size > DEFAULT_MAX_OUTPUT:
                        items.append(
                            {
                                "path": f"{p}:{zi.filename}",
                                "sha256": None,
                                "kind": "oversized_skipped",
                                "size_bytes": zi.file_size,
                            }
                        )
                        continue
                    data = zf.read(zi)
                    row = _inspect_blob(f"{p}:{zi.filename}", data)
                    if row["kind"] != "other" or args.include_other:
                        items.append(row)
        else:
            fsize = p.stat().st_size
            if fsize > DEFAULT_MAX_OUTPUT:
                items.append(
                    {
                        "path": str(p),
                        "sha256": None,
                        "kind": "oversized_skipped",
                        "size_bytes": fsize,
                    }
                )
                continue
            raw = p.read_bytes()
            row = _inspect_blob(str(p), raw)
            if row["kind"] != "other" or args.include_other:
                items.append(row)

    _emit(
        {
            "target": str(target),
            "item_count": len(items),
            "pcsi_count": sum(1 for r in items if r["kind"] == "pcsi"),
            "vms_backup_count": sum(1 for r in items if r["kind"] == "vms_backup"),
            "openvms_image_count": sum(1 for r in items if r["kind"] == "openvms_image"),
            "items": items,
        }
    )
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python3 -m ablation.vms",
        description="Pure-stdlib OpenVMS BACKUP, PCSI, Alpha EIHD, VAX IHD, and DEC VAX analysis",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_bi = sub.add_parser("backup-info", help="inspect an OpenVMS BACKUP save set")
    p_bi.add_argument("input")
    p_bi.add_argument("--no-crc", action="store_true")
    p_bi.add_argument("--non-strict-crc", action="store_true")
    p_bi.add_argument("--no-members", action="store_true")
    p_bi.add_argument("--max-files", type=int, default=DEFAULT_MAX_FILES)
    p_bi.set_defaults(handler=_backup_info)

    p_be = sub.add_parser("backup-extract", help="safely unpack an OpenVMS BACKUP save set")
    p_be.add_argument("input")
    p_be.add_argument("output")
    p_be.add_argument("--overwrite", action="store_true")
    p_be.add_argument("--raw-vbn", action="store_true")
    p_be.add_argument("--no-crc", action="store_true")
    p_be.add_argument("--non-strict-crc", action="store_true")
    p_be.add_argument("--max-output", type=int, default=DEFAULT_MAX_OUTPUT)
    p_be.add_argument("--max-files", type=int, default=DEFAULT_MAX_FILES)
    p_be.set_defaults(handler=_backup_extract)

    p_pi = sub.add_parser("pcsi-info", help="inspect an OpenVMS .pcsi sequential kit")
    p_pi.add_argument("input")
    p_pi.add_argument("--no-members", action="store_true")
    p_pi.add_argument("--include-pdl", action="store_true")
    p_pi.add_argument("--max-files", type=int, default=DEFAULT_MAX_FILES)
    p_pi.set_defaults(handler=_pcsi_info)

    p_pe = sub.add_parser("pcsi-extract", help="safely unpack an OpenVMS .pcsi sequential kit")
    p_pe.add_argument("input")
    p_pe.add_argument("output")
    p_pe.add_argument("--overwrite", action="store_true")
    p_pe.add_argument("--max-output", type=int, default=DEFAULT_MAX_OUTPUT)
    p_pe.add_argument("--max-files", type=int, default=DEFAULT_MAX_FILES)
    p_pe.set_defaults(handler=_pcsi_extract)

    p_inf = sub.add_parser("info", help="inspect an OpenVMS Alpha EIHD or VAX IHD binary")
    p_inf.add_argument("input")
    p_inf.add_argument("--full", action="store_true")
    p_inf.set_defaults(handler=_info)

    p_sec = sub.add_parser("sections", help="list EISD/ISD sections")
    p_sec.add_argument("input")
    p_sec.set_defaults(handler=_sections)

    p_lib = sub.add_parser("libraries", help="list needed OpenVMS shareable images")
    p_lib.add_argument("input")
    p_lib.set_defaults(handler=_libraries)

    p_imp = sub.add_parser("imports", help="list EIAF/IHF shareable-image import fixups")
    p_imp.add_argument("input")
    p_imp.set_defaults(handler=_imports)

    p_exp = sub.add_parser("exports", help="list universal GST exported symbols")
    p_exp.add_argument("input")
    p_exp.set_defaults(handler=_exports)

    p_sym = sub.add_parser("symbols", help="list GST and DST symbols")
    p_sym.add_argument("input")
    p_sym.set_defaults(handler=_symbols)

    p_prc = sub.add_parser("procedures", help="list recovered Alpha/VAX procedures")
    p_prc.add_argument("input")
    p_prc.add_argument("--limit", type=int)
    p_prc.set_defaults(handler=_procedures)

    p_dis = sub.add_parser("disassemble", help="disassemble OpenVMS Alpha or VAX code")
    p_dis.add_argument("input")
    p_dis.add_argument("--start")
    p_dis.add_argument("--length")
    p_dis.add_argument("--limit", type=int, default=200_000)
    p_dis.set_defaults(handler=_disassemble)

    p_cal = sub.add_parser("calls", help="resolve direct and shareable-image call sites")
    p_cal.add_argument("input")
    p_cal.add_argument("--limit", type=int)
    p_cal.add_argument("--max-instructions", type=int, default=200_000)
    p_cal.set_defaults(handler=_calls)

    p_inv = sub.add_parser("inventory", help="inventory OpenVMS kits, save sets, and images")
    p_inv.add_argument("target")
    p_inv.add_argument("--include-other", action="store_true")
    p_inv.set_defaults(handler=_inventory)

    return parser


def main(argv: list[str] | None = None) -> int:
    args_list = sys.argv[1:] if argv is None else argv
    parser = build_parser()
    args = parser.parse_args(args_list)
    return args.handler(args)
