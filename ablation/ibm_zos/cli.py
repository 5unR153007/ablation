import argparse
import json
from pathlib import Path

from .callgraph import build_call_graph
from .compare import compare_images, compare_side_decks
from .dbrm import is_dbrm_stream, parse_dbrm
from .decompiler import S390Decompiler
from .errors import IbmZosError
from .functions import recover_functions
from .inventory import instruction_inventory
from .io_utils import ensure_directory, write_bytes, write_text
from .linker import link_object_decks, link_object_modules
from .loadmodule import parse_load_image, read_load_image
from .netdata import extract_dataset, read_netdata
from .objdeck import read_object_decks
from .relocation import relocate_image
from .rexx import read_compiled_rexx
from .s390 import S390Decoder
from .secex import read_secex_header
from .sid import correlate_functions, read_side_deck
from .smpe import extract_smpe, is_smpe_stream, parse_smpe, read_smpe
from .terse import extract_terse, inspect_terse


def _print(value):
    print(json.dumps(value, indent=2))


def _netdata_list(args):
    netdata = read_netdata(args.input)
    _print(netdata.to_dict())
    return 0


def _netdata_extract(args):
    netdata = read_netdata(args.input)
    output = ensure_directory(args.output)
    names = [args.dataset] if args.dataset else list(netdata.datasets)
    roots = [str(extract_dataset(netdata, name, output, args.overwrite)) for name in names]
    for index, message in enumerate(netdata.messages, 1):
        path = output / f"message-{index}.bin"
        write_bytes(path, message, args.overwrite)
    write_text(output / "netdata.json", json.dumps(netdata.to_dict(), indent=2) + "\n", args.overwrite)
    _print({"datasets": roots, "message_count": len(netdata.messages)})
    return 0


def _image_info(args):
    image = read_load_image(args.input)
    if args.output:
        image.write(args.output)
    _print(image.to_dict())
    return 0


def _disassemble(args):
    image = read_load_image(args.input)
    start = int(args.start, 0)
    end = start + int(args.length, 0)
    if start < 0 or end > len(image.text) or start >= end:
        raise ValueError("disassembly range outside load image")
    instructions = list(S390Decoder().linear(image.text, start, end, args.maximum))
    if args.json:
        _print([item.to_dict() for item in instructions])
    else:
        for instruction in instructions:
            print(instruction.text())
    return 0


def _functions(args):
    image = read_load_image(args.input)
    recovery = recover_functions(image, args.cfg, args.maximum)
    recovery.write(args.output, args.cfg)
    _print({key: value for key, value in recovery.to_dict().items() if key not in ("anchors", "functions")})
    return 0


def _sid(args):
    deck = read_side_deck(args.input)
    deck.write(args.output)
    _print(deck.to_dict(include_statements=False))
    return 0


def _correlate(args):
    image = read_load_image(args.input)
    recovery = recover_functions(image)
    decks = [read_side_deck(path) for path in args.sid]
    result = correlate_functions(recovery, decks)
    write_text(args.output, json.dumps(result, indent=2) + "\n")
    _print({"match_count": result["match_count"], "output": args.output})
    return 0


def _pipeline(args):
    netdata = read_netdata(args.input)
    output = ensure_directory(args.output)
    results = []
    for dataset in netdata.datasets.values():
        root = extract_dataset(netdata, dataset.name, output, args.overwrite)
        for member in dataset.members.values():
            if member.is_alias:
                continue
            raw_path = root / f"{member.name}{member.suffix}"
            item = {"dataset": dataset.name, "member": member.name, "raw": str(raw_path)}
            try:
                image = parse_load_image(member.data, f"{dataset.name}({member.name})")
            except IbmZosError:
                item.update({"kind": "uninterpreted"})
                if dataset.record_format.startswith("F") and dataset.logical_record_length == 80:
                    try:
                        deck = read_side_deck(raw_path)
                    except IbmZosError:
                        pass
                    else:
                        deck.write(root / member.name)
                        item.update({"kind": "side_deck", "imports": len(deck.statements)})
            else:
                item.update({"kind": "load_image", "format": image.format, "text_size": len(image.text)})
                if args.deep:
                    image.write(root / member.name)
                    recovery = recover_functions(image, args.cfg, args.maximum)
                    recovery.write(root / f"{member.name}-functions", args.cfg)
                    item["function_count"] = len(recovery.functions)
                    if args.cfg:
                        graph = build_call_graph(image, recovery)
                        graph.write(root / f"{member.name}-callgraph")
                        item["callgraph_edges"] = len(graph.edges)
            results.append(item)
    summary = {"source": args.input, "items": results}
    write_text(output / "pipeline.json", json.dumps(summary, indent=2) + "\n", args.overwrite)
    _print(summary)
    return 0


def _relocate(args):
    image = read_load_image(args.input)
    relocated, report = relocate_image(image, int(args.base, 0))
    output = ensure_directory(args.output)
    write_bytes(output / "relocated-text.bin", relocated)
    write_text(output / "relocations.json", json.dumps(report, indent=2) + "\n")
    _print({key: value for key, value in report.items() if key != "entries"})
    return 0


def _callgraph(args):
    image = read_load_image(args.input)
    recovery = recover_functions(image, True, args.maximum)
    decks = [read_side_deck(path) for path in args.sid]
    graph = build_call_graph(image, recovery, decks)
    graph.write(args.output)
    result = graph.to_dict()
    _print({key: value for key, value in result.items() if key not in ("nodes", "edges", "unresolved_calls")})
    return 0


def _decompile(args):
    image = read_load_image(args.input)
    recovery = recover_functions(image, True, args.maximum)
    decks = [read_side_deck(path) for path in getattr(args, "sid", [])]
    graph = build_call_graph(image, recovery, decks)
    decompiler = S390Decompiler(image, recovery, graph, decks)
    output = ensure_directory(args.output)
    functions = recovery.functions
    if args.function is not None:
        address = int(args.function, 0)
        functions = [function for function in functions if address in (function.entry_rva, function.code_rva)]
        if not functions:
            raise ValueError(f"no function at {address:#x}")
    results = [decompiler.write(function, output) for function in functions]
    summary = {
        "function_count": len(results),
        "structured_loop_count": sum(result.structured_loop_count for result in results),
        "unknown_statement_count": sum(result.unknown_statement_count for result in results),
        "functions": [{key: value for key, value in result.to_dict().items() if key != "pseudo_c"} for result in results],
    }
    write_text(output / "decompilation.json", json.dumps(summary, indent=2) + "\n")
    _print({key: value for key, value in summary.items() if key != "functions"})
    return 0


def _compare(args):
    result = compare_images(read_load_image(args.left), read_load_image(args.right), args.maximum)
    write_text(args.output, json.dumps(result, indent=2) + "\n")
    _print({key: value for key, value in result.items() if not isinstance(value, list)})
    return 0


def _sid_compare(args):
    result = compare_side_decks(read_side_deck(args.left), read_side_deck(args.right))
    write_text(args.output, json.dumps(result, indent=2) + "\n")
    _print(result)
    return 0


def _opcode_inventory(args):
    result = instruction_inventory(read_load_image(args.input), args.maximum)
    write_text(args.output, json.dumps(result, indent=2) + "\n")
    _print({key: value for key, value in result.items() if key not in ("mnemonic_counts", "format_counts", "unknown_opcodes")})
    return 0


def _smpe_inspect(args):
    package = read_smpe(args.input, parse_objects=not args.no_objects)
    payload = package.to_dict(include_objects=not args.summary_only)
    if args.output:
        write_text(args.output, json.dumps(payload, indent=2) + "\n", overwrite=True)
    if args.summary_only:
        summary = {key: value for key, value in payload.items() if key != "sysmods"}
        summary["sysmod_ids"] = [sm["sysmod_id"] for sm in payload["sysmods"]]
        _print(summary)
    else:
        _print(payload)
    return 0


def _smpe_extract(args):
    package = read_smpe(args.input, parse_objects=True)
    root = extract_smpe(
        package,
        args.output,
        overwrite=args.overwrite,
        decode_gimdts_payloads=getattr(args, "decode_gimdts", False),
    )
    payload = package.to_dict(include_objects=False)
    _print({
        "output": str(root),
        "sysmod_count": payload["sysmod_count"],
        "element_count": payload["element_count"],
        "mod_count": payload["mod_count"],
        "gimdts_count": payload["gimdts_count"],
        "object_module_count": payload["object_module_count"],
        "parse_error_count": payload["parse_error_count"],
    })
    return 0


def _terse_info(args):
    res = inspect_terse(args.input, preview_bytes=args.preview_bytes)
    payload = res.to_dict()
    if args.output:
        write_text(args.output, json.dumps(payload, indent=2) + "\n", overwrite=True)
    _print(payload)
    return 0


def _terse_extract(args):
    meta = extract_terse(
        args.input,
        args.output,
        overwrite=args.overwrite,
        include_rdw=not args.no_rdw,
        max_output_bytes=args.max_bytes if args.max_bytes > 0 else None,
    )
    _print(meta)
    return 0


def _load_omf_modules(input_path, mod_name=None):
    raw = Path(input_path).read_bytes()
    if mod_name is not None or is_smpe_stream(raw):
        package = parse_smpe(raw, str(input_path), parse_objects=True)
        if mod_name is None:
            modules = []
            for sysmod in package.sysmods:
                for element in sysmod.elements:
                    modules.extend(element.object_modules)
            if not modules:
                raise ValueError("no OMF object modules found in SMP/E stream")
            return modules
        element = package.find_mod(mod_name)
        if not element.object_modules:
            raise ValueError(f"++MOD {mod_name!r} contains no parsed OMF object modules")
        return element.object_modules
    return read_object_decks(input_path)


def _obj_inspect(args):
    modules = _load_omf_modules(args.input, args.mod)
    payload = {
        "source": args.input,
        "mod_filter": args.mod,
        "module_count": len(modules),
        "total_text_bytes": sum(len(mod.text) for mod in modules),
        "total_esd_count": sum(len(mod.esd_entries) for mod in modules),
        "total_txt_cards": sum(mod.txt_card_count for mod in modules),
        "total_rld_count": sum(len(mod.relocations) for mod in modules),
        "total_sym_cards": sum(mod.sym_card_count for mod in modules),
        "modules": [mod.to_dict(include_entries=not args.summary_only) for mod in modules],
    }
    if args.output:
        write_text(args.output, json.dumps(payload, indent=2) + "\n", overwrite=True)
    _print(payload)
    return 0


def _obj_disasm(args):
    modules = _load_omf_modules(args.input, args.mod)
    if args.module < 0 or args.module >= len(modules):
        raise ValueError(f"module index {args.module} out of range (0..{len(modules) - 1})")
    module = modules[args.module]
    image = module.to_load_image()
    if args.inventory:
        result = instruction_inventory(image, args.maximum)
        result["primary_name"] = module.primary_name
        result["module_index"] = module.module_index
        if args.output:
            write_text(args.output, json.dumps(result, indent=2) + "\n", overwrite=True)
        _print(result)
        return 0
    if not image.text:
        raise ValueError(f"OMF module {module.primary_name} has zero reconstructed text bytes")
    start = int(args.start, 0)
    length = len(image.text) - start if args.length is None else int(args.length, 0)
    end = min(len(image.text), start + length)
    if start < 0 or start >= len(image.text) or end <= start:
        raise ValueError("disassembly range outside OMF module text")
    decoder = S390Decoder()
    instructions = []
    cursor = start
    truncated_tail_bytes = 0
    while cursor < end and len(instructions) < args.maximum:
        try:
            insn = decoder.decode(image.text, cursor)
        except (IbmZosError, ValueError):
            truncated_tail_bytes = end - cursor
            break
        instructions.append(insn)
        cursor = insn.end
    if args.json:
        payload = {
            "primary_name": module.primary_name,
            "module_index": module.module_index,
            "text_size": len(image.text),
            "entry_rva": image.entry_rva,
            "start": start,
            "end": end,
            "instruction_count": len(instructions),
            "known_count": sum(1 for item in instructions if item.known),
            "unknown_count": sum(1 for item in instructions if not item.known),
            "truncated_tail_bytes": truncated_tail_bytes,
            "instructions": [item.to_dict() for item in instructions],
        }
        if args.output:
            write_text(args.output, json.dumps(payload, indent=2) + "\n", overwrite=True)
        _print(payload)
    else:
        for instruction in instructions:
            print(instruction.text())
    return 0


def _secex_info(args):
    hdr = read_secex_header(args.input)
    payload = hdr.to_dict()
    if args.output:
        write_text(args.output, json.dumps(payload, indent=2) + "\n", overwrite=True)
    _print(payload)
    return 0


def _rexx_info(args):
    img = read_compiled_rexx(
        args.input,
        insns_limit=args.insns_limit,
        strings_limit=args.strings_limit,
    )
    payload = img.to_dict()
    if args.output:
        write_text(args.output, json.dumps(payload, indent=2) + "\n", overwrite=True)
    _print(payload)
    return 0


def _obj_link(args):
    raw = Path(args.input).read_bytes()
    base = int(args.base, 0)
    if is_smpe_stream(raw):
        pkg = parse_smpe(raw, source_name=str(args.input))
        mods = []
        if args.mod:
            elem = pkg.find_mod(args.mod)
            if elem is None:
                raise IbmZosError(f"++MOD {args.mod!r} not found in {args.input}")
            mods.extend(elem.object_modules)
            label = f"{args.input}:{elem.name}"
        else:
            for sm in pkg.sysmods:
                for elem in sm.elements:
                    if elem.verb == "MOD" and elem.object_modules:
                        mods.extend(elem.object_modules)
            label = f"{args.input}:all_mods"
        linked = link_object_modules(mods, base_address=base, source_name=label)
    else:
        linked = link_object_decks(raw, base_address=base, source_name=str(args.input))
    payload = linked.to_dict(include_relocations=args.relocations, limit=args.limit)
    if args.output:
        write_text(args.output, json.dumps(payload, indent=2) + "\n", overwrite=True)
    _print(payload)
    return 0


def _dbrm_inspect(args):
    raw = Path(args.input).read_bytes()
    include_stmts = not args.summary_only
    include_sql = not args.no_sql
    include_hvs = not args.no_host_vars
    if is_dbrm_stream(raw):
        mod = parse_dbrm(raw, source_name=str(args.input))
        payload = mod.to_dict(
            include_statements=include_stmts,
            include_sql=include_sql,
            include_host_vars=include_hvs,
            limit=args.limit,
        )
    elif is_smpe_stream(raw):
        pkg = parse_smpe(raw, source_name=str(args.input), parse_objects=False)
        dbrms = []
        for sm in pkg.sysmods:
            for elem in sm.elements:
                if elem.verb != "DATA" or not is_dbrm_stream(elem.payload_bytes):
                    continue
                if args.data and elem.name.upper() != args.data.upper():
                    continue
                mod = parse_dbrm(elem.payload_bytes, source_name=f"{args.input}::{elem.name}")
                dbrms.append(mod)
        if args.data:
            if not dbrms:
                raise IbmZosError(f"++DATA DBRM {args.data!r} not found in {args.input}")
            payload = dbrms[0].to_dict(
                include_statements=include_stmts,
                include_sql=include_sql,
                include_host_vars=include_hvs,
                limit=args.limit,
            )
        else:
            total_stmts = sum(len(m.statements) for m in dbrms)
            total_hvs = sum(sum(len(s.host_variables) for s in m.statements) for m in dbrms)
            all_verbs = {}
            all_sqltypes = {}
            for m in dbrms:
                for k, v in m.verb_counts().items():
                    all_verbs[k] = all_verbs.get(k, 0) + v
                for k, v in m.sqltype_counts().items():
                    all_sqltypes[k] = all_sqltypes.get(k, 0) + v
            payload = {
                "source": str(args.input),
                "format": "ibm_zos_smpe_dbrm_collection",
                "dbrm_count": len(dbrms),
                "fully_covered_count": sum(1 for m in dbrms if m.fully_covered),
                "total_statements": total_stmts,
                "total_host_variables": total_hvs,
                "verb_counts": dict(sorted(all_verbs.items())),
                "sqltype_counts": dict(sorted(all_sqltypes.items())),
                "dbrms": [
                    m.to_dict(
                        include_statements=include_stmts,
                        include_sql=include_sql,
                        include_host_vars=include_hvs,
                        limit=args.limit,
                    )
                    for m in dbrms
                ],
            }
    else:
        raise IbmZosError(f"{args.input}: neither a standalone DB2 DBRM nor an SMP/E stream")
    if args.output:
        write_text(args.output, json.dumps(payload, indent=2) + "\n", overwrite=True)
    _print(payload)
    return 0


def build_parser():
    parser = argparse.ArgumentParser(prog="python3 -m ablation.ibm_zos", description="Dependency-free z/OS artifact analysis")
    subparsers = parser.add_subparsers(dest="command", required=True)
    commands = (
        ("netdata-list", _netdata_list, "input"),
        ("netdata-extract", _netdata_extract, "input output"),
        ("image-info", _image_info, "input"),
        ("disasm", _disassemble, "input"),
        ("functions", _functions, "input output"),
        ("sid", _sid, "input output"),
        ("correlate", _correlate, "input output sid"),
        ("pipeline", _pipeline, "input output"),
        ("relocate", _relocate, "input output"),
        ("callgraph", _callgraph, "input output"),
        ("decompile", _decompile, "input output"),
        ("compare", _compare, "left right output"),
        ("sid-compare", _sid_compare, "left right output"),
        ("opcode-inventory", _opcode_inventory, "input output"),
        ("smpe-inspect", _smpe_inspect, "input"),
        ("smpe-extract", _smpe_extract, "input output"),
        ("obj-inspect", _obj_inspect, "input"),
        ("obj-disasm", _obj_disasm, "input"),
        ("obj-link", _obj_link, "input"),
        ("dbrm-inspect", _dbrm_inspect, "input"),
        ("secex-info", _secex_info, "input"),
        ("rexx-info", _rexx_info, "input"),
        ("terse-info", _terse_info, "input"),
        ("terse-extract", _terse_extract, "input output"),
    )
    for name, handler, arguments in commands:
        sub = subparsers.add_parser(name)
        for argument in arguments.split():
            if argument == "sid":
                sub.add_argument("sid", nargs="+")
            else:
                sub.add_argument(argument)
        sub.set_defaults(handler=handler)
    for name in ("netdata-extract", "pipeline", "smpe-extract", "terse-extract"):
        sub = subparsers.choices[name]
        sub.add_argument("--overwrite", action="store_true")
    subparsers.choices["smpe-extract"].add_argument(
        "--decode-gimdts",
        action="store_true",
        help="also decode $$GIMDTS F80 element payloads into raw .jar/.tar/.bin files",
    )
    terse_inf = subparsers.choices["terse-info"]
    terse_inf.add_argument("--preview-bytes", type=int, default=262144)
    terse_inf.add_argument("--output")
    terse_ext = subparsers.choices["terse-extract"]
    terse_ext.add_argument("--no-rdw", action="store_true")
    terse_ext.add_argument("--max-bytes", type=int, default=0)
    subparsers.choices["netdata-extract"].add_argument("--dataset")
    subparsers.choices["image-info"].add_argument("--output")
    disasm = subparsers.choices["disasm"]
    disasm.add_argument("--start", default="0")
    disasm.add_argument("--length", default="256")
    disasm.add_argument("--maximum", type=int, default=1000)
    disasm.add_argument("--json", action="store_true")
    for name in ("functions", "pipeline"):
        sub = subparsers.choices[name]
        sub.add_argument("--cfg", action="store_true")
        sub.add_argument("--maximum", type=int, default=20000)
    for name in ("callgraph", "decompile", "compare", "opcode-inventory"):
        subparsers.choices[name].add_argument("--maximum", type=int, default=20000)
    subparsers.choices["relocate"].add_argument("--base", default="0")
    subparsers.choices["callgraph"].add_argument("--sid", nargs="*", default=[])
    subparsers.choices["decompile"].add_argument("--sid", nargs="*", default=[])
    subparsers.choices["decompile"].add_argument("--function")
    subparsers.choices["pipeline"].add_argument("--deep", action="store_true")
    smpe_insp = subparsers.choices["smpe-inspect"]
    smpe_insp.add_argument("--summary-only", action="store_true")
    smpe_insp.add_argument("--no-objects", action="store_true")
    smpe_insp.add_argument("--output")
    obj_insp = subparsers.choices["obj-inspect"]
    obj_insp.add_argument("--mod")
    obj_insp.add_argument("--summary-only", action="store_true")
    obj_insp.add_argument("--output")
    obj_dis = subparsers.choices["obj-disasm"]
    obj_dis.add_argument("--mod")
    obj_dis.add_argument("--module", type=int, default=0)
    obj_dis.add_argument("--start", default="0")
    obj_dis.add_argument("--length")
    obj_dis.add_argument("--maximum", type=int, default=1000)
    obj_dis.add_argument("--json", action="store_true")
    obj_dis.add_argument("--inventory", action="store_true")
    obj_dis.add_argument("--output")
    subparsers.choices["secex-info"].add_argument("--output")
    rexx_inf = subparsers.choices["rexx-info"]
    rexx_inf.add_argument("--insns-limit", type=int, default=16)
    rexx_inf.add_argument("--strings-limit", type=int, default=40)
    rexx_inf.add_argument("--output")
    obj_lnk = subparsers.choices["obj-link"]
    obj_lnk.add_argument("--mod")
    obj_lnk.add_argument("--base", default="0x10000")
    obj_lnk.add_argument("--relocations", action="store_true")
    obj_lnk.add_argument("--limit", type=int, default=100)
    obj_lnk.add_argument("--output")
    dbrm_insp = subparsers.choices["dbrm-inspect"]
    dbrm_insp.add_argument("--data", help="select one ++DATA DBRM member inside an SMP/E PTF")
    dbrm_insp.add_argument("--summary-only", action="store_true")
    dbrm_insp.add_argument("--no-sql", action="store_true")
    dbrm_insp.add_argument("--no-host-vars", action="store_true")
    dbrm_insp.add_argument("--limit", type=int, default=None)
    dbrm_insp.add_argument("--output")
    return parser


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.handler(args)
    except (IbmZosError, OSError, ValueError, KeyError) as error:
        parser.exit(2, f"error: {error}\n")


if __name__ == "__main__":
    raise SystemExit(main())
