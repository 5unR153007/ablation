import argparse
import json

from .debug import parse_som_debug
from .som import SomError, read_som


def _print(value):
    print(json.dumps(value, indent=2))


def _info(args):
    image = read_som(args.input)
    _print(image.to_dict(full=args.full))
    return 0


def _imports(args):
    image = read_som(args.input)
    dlt_count = len(image.dlt)
    rows = []
    for item in image.imports:
        if args.external_code and not (item.type == 3 and item.external):
            continue
        if args.code and item.type != 3:
            continue
        row = dict(item.__dict__)
        row["type_name"] = item.type_name
        row["bypassable"] = item.bypassable
        row["external"] = item.external
        if item.index < dlt_count:
            row["linkage"] = {"kind": "DLT", "index": item.index, "value": image.dlt[item.index].value}
        else:
            entry = image.plt[item.index - dlt_count]
            row["linkage"] = {"kind": "PLT", "index": entry.index, "va": entry.va, "proc_addr": entry.proc_addr}
        rows.append(row)
    if args.json:
        _print(rows)
    else:
        for row in rows:
            link = row["linkage"]
            detail = f"DLT {link['index']}={link['value']:#x}" if link["kind"] == "DLT" else f"PLT {link['index']} {link['va']:#x} -> {link['proc_addr']:#x}"
            print(f"{row['index']:5d} {row['name'] or '<null>':40s} {row['type_name']:10s} {detail}")
    return 0


def _disassemble(args):
    image = read_som(args.input)
    start = int(args.start, 0)
    end = start + int(args.length, 0)
    instructions = list(image.instructions(start, end, args.maximum))
    if args.json:
        _print([{
            "address": item.address, "word": item.word, "mnemonic": item.mnemonic,
            "operands": item.operands, "arch": item.arch, "known": item.known,
            "branch_target": item.branch_target, "is_call": item.is_call,
            "is_true_call": item.is_true_call,
            "is_unconditional_branch": item.is_unconditional_branch,
            "is_pic_pc_read": item.is_pic_pc_read,
            "link_register": item.link_register,
            "is_return": item.is_return,
        } for item in instructions])
    else:
        for item in instructions:
            print(item.text())
    return 0


def _calls(args):
    image = read_som(args.input)
    start = int(args.start, 0)
    end = start + int(args.length, 0)
    calls = list(image.call_sites(start, end, args.maximum, true_calls_only=args.true_calls))
    if args.json:
        _print(calls)
    else:
        for call in calls:
            target = f"{call['target_va']:#x}" if call["target_va"] is not None else "indirect"
            name = call["name"] or "<unresolved>"
            owner = call["owner_name"] or (f"{call['owner_start']:#x}" if call["owner_start"] is not None else "unknown")
            print(f"{call['call_va']:#010x} -> {target:10s} {name:40s} [{call['resolution_kind']}] owner={owner}")
    return 0


def _functions(args):
    image = read_som(args.input)
    rows = [{**item.__dict__, "name": image.function_name(item)} for item in image.unwind]
    if args.json:
        _print(rows)
    else:
        for row in rows:
            suffix = f" {row['name']}" if row["name"] else ""
            print(f"{row['start']:#010x}..{row['end']:#010x} frame={row['frame_info']:#x}{suffix}")
    return 0


def _symbols(args):
    image = read_som(args.input)
    filter_type = args.type.upper() if args.type else None
    rows = []
    for sym in image.symbols:
        if filter_type and sym.type_name != filter_type:
            continue
        rows.append({
            **sym.__dict__,
            "type_name": sym.type_name,
            "scope_name": sym.scope_name,
        })
    if args.json:
        _print(rows)
    else:
        for row in rows:
            print(f"{row['index']:5d} {row['va']:#010x} {row['type_name']:10s} {row['scope_name']:9s} {row['name']}")
    return 0


def _compilers(args):
    image = read_som(args.input)
    rows = [item.__dict__ for item in image.compilation_units]
    if args.json:
        _print(rows)
    else:
        for row in rows:
            print(f"{row['index']:3d} {row['name']:24s} {row['language_name']:22s} {row['product_id']:14s} {row['version_id']}")
    return 0


def _inventory(args):
    image = read_som(args.input)
    _print(image.code_inventory())
    return 0


def _debug(args):
    image = read_som(args.input)
    info = parse_som_debug(image)
    if args.addr is not None:
        va = int(args.addr, 0)
        hit = info.lookup_address(va)
        _print({
            "source": image.source,
            "address": va,
            "match": hit.to_dict() if hit is not None else None,
        })
        return 0
    _print(info.to_dict(
        include_functions=args.functions,
        include_structs=args.structs,
        include_lines=args.lines,
    ))
    return 0


def build_parser():
    parser = argparse.ArgumentParser(prog="python3 -m ablation.hpux", description="Dependency-free HP-UX SOM and PA-RISC analysis")
    subparsers = parser.add_subparsers(dest="command", required=True)
    info = subparsers.add_parser("info")
    info.add_argument("input")
    info.add_argument("--full", action="store_true")
    info.set_defaults(handler=_info)
    imports = subparsers.add_parser("imports")
    imports.add_argument("input")
    imports.add_argument("--external-code", action="store_true")
    imports.add_argument("--code", action="store_true")
    imports.add_argument("--json", action="store_true")
    imports.set_defaults(handler=_imports)
    disassemble = subparsers.add_parser("disassemble")
    disassemble.add_argument("input")
    disassemble.add_argument("start")
    disassemble.add_argument("--length", default="0x80")
    disassemble.add_argument("--maximum", type=int, default=100000)
    disassemble.add_argument("--json", action="store_true")
    disassemble.set_defaults(handler=_disassemble)
    calls = subparsers.add_parser("calls")
    calls.add_argument("input")
    calls.add_argument("start")
    calls.add_argument("--length", default="0x80")
    calls.add_argument("--maximum", type=int, default=100000)
    calls.add_argument("--true-calls", action="store_true")
    calls.add_argument("--json", action="store_true")
    calls.set_defaults(handler=_calls)
    functions = subparsers.add_parser("functions")
    functions.add_argument("input")
    functions.add_argument("--json", action="store_true")
    functions.set_defaults(handler=_functions)
    symbols = subparsers.add_parser("symbols")
    symbols.add_argument("input")
    symbols.add_argument("--type", default=None)
    symbols.add_argument("--json", action="store_true")
    symbols.set_defaults(handler=_symbols)
    compilers = subparsers.add_parser("compilers")
    compilers.add_argument("input")
    compilers.add_argument("--json", action="store_true")
    compilers.set_defaults(handler=_compilers)
    inventory = subparsers.add_parser("inventory")
    inventory.add_argument("input")
    inventory.set_defaults(handler=_inventory)
    debug = subparsers.add_parser("debug")
    debug.add_argument("input")
    debug.add_argument("--functions", action="store_true")
    debug.add_argument("--structs", action="store_true")
    debug.add_argument("--lines", action="store_true")
    debug.add_argument("--addr", default=None)
    debug.set_defaults(handler=_debug)
    return parser


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.handler(args)
    except (SomError, OSError, ValueError) as error:
        parser.exit(2, f"error: {error}\n")


if __name__ == "__main__":
    raise SystemExit(main())
