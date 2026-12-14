"""CLI for pure-stdlib DEC Alpha OSF/1 and Tru64 ECOFF static binary analysis."""
from __future__ import annotations

import argparse
import json

from .ecoff import AlphaEcoffError, read_alpha_ecoff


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
