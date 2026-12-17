"""CLI for pure-stdlib DEC Alpha OSF/1 and Tru64 ECOFF static binary analysis."""
from __future__ import annotations

import argparse
import json
import zipfile
from pathlib import Path

from .ecoff import AlphaEcoffError, read_alpha_ecoff
from .pe import AlphaPeError, is_alpha_pe, parse_alpha_pe, read_alpha_pe


def _parse_int(value: str) -> int:
    return int(value, 0)


def _print(payload) -> None:
    print(json.dumps(payload, indent=2))


def _info(args) -> int:
    img = read_alpha_ecoff(args.input)
    _print(img.to_dict(full=args.full))
    return 0


def _sections(args) -> int:
    img = read_alpha_ecoff(args.input)
    _print({"source": img.source, "sha256": img.sha256, "sections": [s.to_dict() for s in img.sections]})
    return 0


def _libraries(args) -> int:
    img = read_alpha_ecoff(args.input)
    _print({
        "source": img.source,
        "sha256": img.sha256,
        "soname": img.soname,
        "rpath": img.rpath,
        "needed_libraries": img.needed_libraries,
        "libraries": [lib.to_dict() for lib in img.libraries],
    })
    return 0


def _imports(args) -> int:
    img = read_alpha_ecoff(args.input)
    rows = [
        s.to_dict() for s in img.dynsym
        if s.is_undefined and s.name and (not args.functions or s.is_function)
    ]
    _print({"source": img.source, "sha256": img.sha256, "count": len(rows), "imports": rows})
    return 0


def _exports(args) -> int:
    img = read_alpha_ecoff(args.input)
    rows = [
        s.to_dict() for s in img.dynsym
        if not s.is_undefined and s.name and s.sym_type != "SECTION"
        and (not args.functions or s.is_function)
    ]
    _print({"source": img.source, "sha256": img.sha256, "count": len(rows), "exports": rows})
    return 0


def _symbols(args) -> int:
    img = read_alpha_ecoff(args.input)
    payload: dict = {"source": img.source, "sha256": img.sha256}
    if args.source in ("dynsym", "all"):
        payload["dynsym"] = [s.to_dict() for s in img.dynsym if s.name]
    if args.source in ("hdrr", "all"):
        payload["hdrr_externals"] = [e.to_dict() for e in img.hdrr_externals if e.name]
    _print(payload)
    return 0


def _procedures(args) -> int:
    img = read_alpha_ecoff(args.input)
    procs = img.procedures[:args.limit] if args.limit is not None else img.procedures
    _print({
        "source": img.source,
        "sha256": img.sha256,
        "total_procedures": len(img.procedures),
        "named_procedures": sum(1 for p in img.procedures if p.name),
        "returned": len(procs),
        "procedures": [p.to_dict() for p in procs],
    })
    return 0


def _disassemble(args) -> int:
    img = read_alpha_ecoff(args.input)
    start = _parse_int(args.start)
    length = _parse_int(args.length)
    insns = [i.to_dict() for i in img.instructions(start, start + length)]
    _print({
        "source": img.source,
        "sha256": img.sha256,
        "start_va": start,
        "length": length,
        "count": len(insns),
        "instructions": insns,
    })
    return 0


def _calls(args) -> int:
    img = read_alpha_ecoff(args.input)
    if args.start is not None:
        start = _parse_int(args.start)
        length = _parse_int(args.length)
        end = start + length
    else:
        text = img.section(".text")
        if text is None:
            raise AlphaEcoffError("binary has no .text section")
        start, end = text.vaddr, text.end_va
    calls = img.call_sites(start, end, limit=args.limit)
    _print({
        "source": img.source,
        "sha256": img.sha256,
        "start_va": start,
        "end_va": end,
        "count": len(calls),
        "calls": calls,
    })
    return 0


def _inventory(args) -> int:
    img = read_alpha_ecoff(args.input)
    _print(img.code_inventory())
    return 0


def _pe_info(args) -> int:
    img = read_alpha_pe(args.input)
    _print(img.to_dict(full=args.full))
    return 0


def _pe_imports(args) -> int:
    img = read_alpha_pe(args.input)
    _print(
        {
            "source": img.source,
            "sha256": img.sha256,
            "needed_dlls": img.needed_dlls,
            "count": len(img.imports),
            "imports": [i.to_dict() for i in img.imports],
        }
    )
    return 0


def _pe_exports(args) -> int:
    img = read_alpha_pe(args.input)
    _print(
        {
            "source": img.source,
            "sha256": img.sha256,
            "count": len(img.exports),
            "exports": [e.to_dict() for e in img.exports],
        }
    )
    return 0


def _pe_procedures(args) -> int:
    img = read_alpha_pe(args.input)
    procs = img.procedures[: args.limit] if args.limit is not None else img.procedures
    _print(
        {
            "source": img.source,
            "sha256": img.sha256,
            "total_procedures": len(img.procedures),
            "named_procedures": sum(1 for p in img.procedures if p.name),
            "returned": len(procs),
            "procedures": [p.to_dict() for p in procs],
        }
    )
    return 0


def _pe_disasm(args) -> int:
    img = read_alpha_pe(args.input)
    start = _parse_int(args.start)
    length = _parse_int(args.length)
    insns = [i.to_dict() for i in img.instructions(start, start + length)]
    _print(
        {
            "source": img.source,
            "sha256": img.sha256,
            "start_va": f"0x{start:x}",
            "length": length,
            "count": len(insns),
            "instructions": insns,
        }
    )
    return 0


def _pe_calls(args) -> int:
    img = read_alpha_pe(args.input)
    if args.start is not None:
        start = _parse_int(args.start)
        length = _parse_int(args.length)
        calls = img.call_sites(start, start + length, limit=args.limit)
    else:
        calls = img.call_sites(limit=args.limit)
    direct = sum(1 for c in calls if c["resolution"] == "direct")
    iat = sum(1 for c in calls if c["resolution"] == "iat_import")
    unres = sum(1 for c in calls if c["resolution"] == "indirect_unresolved")
    _print(
        {
            "source": img.source,
            "sha256": img.sha256,
            "count": len(calls),
            "direct_count": direct,
            "iat_import_count": iat,
            "indirect_unresolved_count": unres,
            "calls": calls,
        }
    )
    return 0


def _summarize_alpha_pe_blob(label: str, blob: bytes) -> dict:
    img = parse_alpha_pe(blob, source=label)
    inv = img.code_inventory()
    calls = img.call_sites()
    return {
        "source": label,
        "sha256": img.sha256,
        "file_size": img.file_size,
        "machine": f"0x{img.machine:04x}",
        "is_dll": img.is_dll,
        "image_base": f"0x{img.image_base:x}",
        "entry_va": f"0x{img.entry_va:x}",
        "procedures": len(img.procedures),
        "imports": len(img.imports),
        "exports": len(img.exports),
        "total_instructions": inv["total_instructions"],
        "unknown_instructions": inv["unknown_instructions"],
        "direct_calls": sum(1 for c in calls if c["resolution"] == "direct"),
        "iat_calls": sum(1 for c in calls if c["resolution"] == "iat_import"),
        "unresolved_indirect_calls": sum(1 for c in calls if c["resolution"] == "indirect_unresolved"),
    }


def _pe_inventory(args) -> int:
    root = Path(args.input)
    if not root.exists():
        raise AlphaPeError(f"Path does not exist: {root}")
    records = []

    def _scan_blob(label: str, blob: bytes) -> None:
        if is_alpha_pe(blob):
            records.append(_summarize_alpha_pe_blob(label, blob))
        elif blob[:4] == b"\x13\x5d\x65\x8c":
            from ablation.stirling import parse_installshield_z

            isz = parse_installshield_z(blob, source=label)
            for member in isz.members:
                mbytes = isz.read_member_bytes(member)
                if is_alpha_pe(mbytes):
                    records.append(_summarize_alpha_pe_blob(f"{label}::{member.relpath}", mbytes))

    max_member_bytes = 128 * 1024 * 1024
    paths = [root] if root.is_file() else sorted(p for p in root.rglob("*") if p.is_file())
    for p in paths:
        rel = p.name if root.is_file() else str(p.relative_to(root))
        if zipfile.is_zipfile(p):
            with zipfile.ZipFile(p) as zf:
                for nm in sorted(zf.namelist()):
                    if nm.endswith("/"):
                        continue
                    info = zf.getinfo(nm)
                    if info.file_size > max_member_bytes:
                        continue
                    _scan_blob(f"{rel}::{nm}", zf.read(nm))
        elif p.stat().st_size <= max_member_bytes:
            _scan_blob(rel, p.read_bytes())

    _print(
        {
            "root": str(root),
            "alpha_pe_count": len(records),
            "total_procedures": sum(r["procedures"] for r in records),
            "total_imports": sum(r["imports"] for r in records),
            "total_exports": sum(r["exports"] for r in records),
            "total_instructions": sum(r["total_instructions"] for r in records),
            "unknown_instructions": sum(r["unknown_instructions"] for r in records),
            "total_direct_calls": sum(r["direct_calls"] for r in records),
            "total_iat_calls": sum(r["iat_calls"] for r in records),
            "binaries": records,
        }
    )
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python3 -m ablation.alpha",
        description="Pure-stdlib DEC Alpha OSF/1 and Tru64 ECOFF static binary analysis",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_info = sub.add_parser("info")
    p_info.add_argument("input")
    p_info.add_argument("--full", action="store_true")
    p_info.set_defaults(handler=_info)

    p_sec = sub.add_parser("sections")
    p_sec.add_argument("input")
    p_sec.set_defaults(handler=_sections)

    p_lib = sub.add_parser("libraries")
    p_lib.add_argument("input")
    p_lib.set_defaults(handler=_libraries)

    p_imp = sub.add_parser("imports")
    p_imp.add_argument("input")
    p_imp.add_argument("--functions", action="store_true")
    p_imp.set_defaults(handler=_imports)

    p_exp = sub.add_parser("exports")
    p_exp.add_argument("input")
    p_exp.add_argument("--functions", action="store_true")
    p_exp.set_defaults(handler=_exports)

    p_sym = sub.add_parser("symbols")
    p_sym.add_argument("input")
    p_sym.add_argument("--source", choices=("dynsym", "hdrr", "all"), default="all")
    p_sym.set_defaults(handler=_symbols)

    p_proc = sub.add_parser("procedures")
    p_proc.add_argument("input")
    p_proc.add_argument("--limit", type=int, default=None)
    p_proc.set_defaults(handler=_procedures)

    p_dis = sub.add_parser("disassemble")
    p_dis.add_argument("input")
    p_dis.add_argument("start")
    p_dis.add_argument("--length", default="0x80")
    p_dis.set_defaults(handler=_disassemble)

    p_calls = sub.add_parser("calls")
    p_calls.add_argument("input")
    p_calls.add_argument("start", nargs="?", default=None)
    p_calls.add_argument("--length", default="0x400")
    p_calls.add_argument("--limit", type=int, default=None)
    p_calls.set_defaults(handler=_calls)

    p_inv = sub.add_parser("inventory")
    p_inv.add_argument("input")
    p_inv.set_defaults(handler=_inventory)

    p_pe_info = sub.add_parser("pe-info")
    p_pe_info.add_argument("input")
    p_pe_info.add_argument("--full", action="store_true")
    p_pe_info.set_defaults(handler=_pe_info)

    p_pe_imp = sub.add_parser("pe-imports")
    p_pe_imp.add_argument("input")
    p_pe_imp.set_defaults(handler=_pe_imports)

    p_pe_exp = sub.add_parser("pe-exports")
    p_pe_exp.add_argument("input")
    p_pe_exp.set_defaults(handler=_pe_exports)

    p_pe_proc = sub.add_parser("pe-procedures")
    p_pe_proc.add_argument("input")
    p_pe_proc.add_argument("--limit", type=int, default=None)
    p_pe_proc.set_defaults(handler=_pe_procedures)

    p_pe_dis = sub.add_parser("pe-disasm")
    p_pe_dis.add_argument("input")
    p_pe_dis.add_argument("start")
    p_pe_dis.add_argument("--length", default="0x80")
    p_pe_dis.set_defaults(handler=_pe_disasm)

    p_pe_calls = sub.add_parser("pe-calls")
    p_pe_calls.add_argument("input")
    p_pe_calls.add_argument("start", nargs="?", default=None)
    p_pe_calls.add_argument("--length", default="0x400")
    p_pe_calls.add_argument("--limit", type=int, default=None)
    p_pe_calls.set_defaults(handler=_pe_calls)

    p_pe_inv = sub.add_parser("pe-inventory")
    p_pe_inv.add_argument("input")
    p_pe_inv.set_defaults(handler=_pe_inventory)

    return parser


def main(argv=None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.handler(args)
    except (AlphaEcoffError, OSError, ValueError) as error:
        parser.exit(2, f"error: {error}\n")


if __name__ == "__main__":
    raise SystemExit(main())
