"""Command-line interface for pure-stdlib Tandem NonStop PAK and TNS/TNS-R analyzers."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Dict, List, Optional, Sequence

from .pak import (
    DEFAULT_MAX_PAK_OUTPUT,
    TandemPakError,
    extract_tandem_pak,
    is_tandem_pak,
    read_tandem_pak,
)
from .tns import decode_guardian_edit_preview, parse_tns_code100, parse_tnsr_code700_elf
from .tns_isa import disassemble_tns_procedure


def _emit(payload: object) -> int:
    print(json.dumps(payload, indent=2))
    return 0


def _cmd_pak_info(args: argparse.Namespace) -> int:
    arc = read_tandem_pak(args.input)
    return _emit(arc.to_dict(include_members=not args.summary_only))


def _cmd_pak_extract(args: argparse.Namespace) -> int:
    arc = read_tandem_pak(args.input)
    files = extract_tandem_pak(
        arc,
        args.output,
        overwrite=args.overwrite,
        max_total_bytes=args.max_bytes,
    )
    return _emit(
        {
            "source": arc.source,
            "output_dir": str(args.output),
            "extracted_count": len(files),
            "total_bytes": sum(int(item["size"]) for item in files),
            "files": files,
        }
    )


def _load_member_or_file(spec: str) -> tuple[str, bytes, int]:
    if "::" in spec:
        pak_path, mem_name = spec.split("::", 1)
        arc = read_tandem_pak(pak_path)
        mem = arc.get_member(mem_name)
        if mem is None:
            raise TandemPakError(f"{pak_path}: member {mem_name!r} not found")
        return f"{pak_path}::{mem.guardian_path}", mem.data, mem.file_code
    p = Path(spec)
    if not p.is_file():
        raise TandemPakError(f"Not a regular file: {p}")
    raw = p.read_bytes()
    code = 700 if raw[:4] == b"\x7fELF" else 100
    return str(p), raw, code


def _cmd_obj_info(args: argparse.Namespace) -> int:
    label, raw, fcode = _load_member_or_file(args.input)
    if raw[:4] == b"\x7fELF":
        return _emit(parse_tnsr_code700_elf(raw, source=label).to_dict())
    if fcode == 101:
        lines = decode_guardian_edit_preview(raw, max_lines=args.max_lines)
        return _emit({"source": label, "format": "guardian_edit_code101", "size": len(raw), "preview_lines": lines})
    return _emit(parse_tns_code100(raw, source=label).to_dict(include_tables=args.include_tables, limit=args.limit))


def _cmd_tns_disasm(args: argparse.Namespace) -> int:
    label, raw, _fcode = _load_member_or_file(args.input)
    if raw[:4] == b"\x7fELF":
        raise TandemPakError(f"{label}: Code 700 ELF is TNS/R MIPS32-BE, not Code 100 TNS")
    summary = parse_tns_code100(raw, source=label)
    if not summary.code_spaces:
        raise TandemPakError(f"{label}: no TNS Code 100 code spaces recovered")

    cs_by_idx = {cs.index: cs for cs in summary.code_spaces}
    pep_names: Dict[tuple[int, int], str] = {
        (proc.code_space, proc.pep_index): proc.name for proc in summary.defined_procedures
    }

    target_proc = None
    if args.proc:
        want = args.proc.upper()
        for proc in summary.defined_procedures:
            if proc.name.upper() == want:
                target_proc = proc
                break
        if target_proc is None:
            raise TandemPakError(f"{label}: procedure {args.proc!r} not found in Code 100 symbol table")
        cs = cs_by_idx.get(target_proc.code_space)
        if cs is None:
            raise TandemPakError(f"{label}: code space {target_proc.code_space} not mapped")
        entry_word = target_proc.entry_word_addr
        word_len = max(1, target_proc.word_length)
    else:
        cs_idx = args.code_space
        if cs_idx is None:
            if summary.defined_procedures:
                target_proc = summary.defined_procedures[0]
                cs_idx = target_proc.code_space
                entry_word = target_proc.entry_word_addr
                word_len = max(1, target_proc.word_length)
            else:
                cs_idx = summary.code_spaces[0].index
                entry_word = int(args.word_addr, 0) if args.word_addr is not None else 0
                word_len = args.limit
        else:
            entry_word = int(args.word_addr, 0) if args.word_addr is not None else 0
            word_len = args.limit
        cs = cs_by_idx.get(cs_idx)
        if cs is None:
            raise TandemPakError(f"{label}: code space {cs_idx} not found (available: {sorted(cs_by_idx)})")

    insns = disassemble_tns_procedure(
        raw,
        cs.file_offset,
        entry_word,
        word_len,
        max_insns=args.limit,
    )
    rows = []
    for insn in insns:
        rec = insn.to_dict()
        if insn.pep_target is not None:
            callee = pep_names.get((cs.index, insn.pep_target))
            if callee:
                rec["pep_callee"] = callee
        rows.append(rec)
    return _emit(
        {
            "source": label,
            "format": "tandem_tns_code100_disasm",
            "procedure": target_proc.to_dict() if target_proc is not None else None,
            "code_space": cs.index,
            "code_space_file_offset": f"0x{cs.file_offset:x}",
            "entry_word_addr": f"0x{entry_word:04x}",
            "instruction_count": len(rows),
            "instructions": rows,
        }
    )


def _cmd_inventory(args: argparse.Namespace) -> int:
    root = Path(args.input)
    if not root.exists():
        raise TandemPakError(f"Path does not exist: {root}")
    paths = [root] if root.is_file() else sorted(p for p in root.rglob("*") if p.is_file())
    pak_summaries: List[Dict[str, object]] = []
    for p in paths:
        try:
            with p.open("rb") as fh:
                head = fh.read(16)
        except OSError:
            continue
        if not is_tandem_pak(head):
            continue
        arc = read_tandem_pak(p)
        member_details = []
        for m in arc.members:
            rec = m.to_dict()
            if m.data[:4] == b"\x7fELF":
                elf = parse_tnsr_code700_elf(m.data, source=m.guardian_path)
                rec["elf_summary"] = {
                    "elf_type": elf.elf_type,
                    "machine": elf.machine,
                    "shnum": elf.shnum,
                    "symtab_count": elf.symtab_count,
                    "defined_func_count": elf.defined_func_count,
                    "mips_instruction_words": elf.mips_instruction_words,
                }
            elif m.file_code == 100:
                c100 = parse_tns_code100(m.data, source=m.guardian_path)
                rec["code100_summary"] = {
                    "binder_parsed": c100.binder_parsed,
                    "code_space_count": len(c100.code_spaces),
                    "total_pep_entries": sum(cs.pep_count for cs in c100.code_spaces),
                    "defined_procedure_count": len(c100.defined_procedures),
                    "pep_verified_procedure_count": sum(1 for proc in c100.defined_procedures if proc.pep_verified),
                    "external_symbol_count": len(c100.external_symbols),
                    "compiler_stamps": list(c100.compiler_stamps),
                    "ascii_string_count": c100.ascii_string_count,
                    "sample_identifiers": list(c100.sample_identifiers[:8]),
                }
            member_details.append(rec)
        pak_summaries.append(
            {
                "path": str(p),
                "file_size": arc.file_size,
                "header_length": arc.header_length,
                "zlib_chunk_count": arc.zlib_chunk_count,
                "decompressed_bytes": arc.decompressed_bytes,
                "member_count": len(arc.members),
                "members": member_details,
            }
        )
    return _emit({"root": str(root), "pak_count": len(pak_summaries), "archives": pak_summaries})


def build_parser(prog: str = "ablation tandem") -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog=prog,
        description="Pure-stdlib Tandem / Compaq NonStop PAK, Guardian BACKUP, TNS Code 100, and TNS/R Code 700 ELF analyzer",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_info = sub.add_parser("pak-info", help="inspect a Tandem PAK archive")
    p_info.add_argument("input")
    p_info.add_argument("--summary-only", action="store_true")
    p_info.set_defaults(handler=_cmd_pak_info)

    p_ext = sub.add_parser("pak-extract", help="safely extract all Guardian files from a Tandem PAK archive")
    p_ext.add_argument("input")
    p_ext.add_argument("output")
    p_ext.add_argument("--overwrite", action="store_true")
    p_ext.add_argument("--max-bytes", type=int, default=DEFAULT_MAX_PAK_OUTPUT)
    p_ext.set_defaults(handler=_cmd_pak_extract)

    p_obj = sub.add_parser("obj-info", help="analyze a Tandem Code 700 ELF, Code 100 TNS object, or Code 101 EDIT file (supports pak::member)")
    p_obj.add_argument("input")
    p_obj.add_argument("--max-lines", type=int, default=40)
    p_obj.add_argument("--include-tables", action="store_true", help="include full Code 100 procedure and external symbol tables")
    p_obj.add_argument("--limit", type=int, default=40, help="max sample entries in Code 100 summary")
    p_obj.set_defaults(handler=_cmd_obj_info)

    p_inv = sub.add_parser("inventory", help="census Tandem PAK archives and embedded Code 100/700 objects")
    p_inv.add_argument("input")
    p_inv.set_defaults(handler=_cmd_inventory)

    p_dis = sub.add_parser("tns-disasm", help="disassemble a Tandem/16 Code 100 TNS procedure (supports pak::member)")
    p_dis.add_argument("input")
    p_dis.add_argument("--proc", default=None, help="named procedure from Binder symbol table")
    p_dis.add_argument("--code-space", type=int, default=None, help="explicit code-space index")
    p_dis.add_argument("--word-addr", default=None, help="explicit 16-bit word address (hex or decimal)")
    p_dis.add_argument("--limit", type=int, default=64, help="maximum 16-bit instruction words to decode")
    p_dis.set_defaults(handler=_cmd_tns_disasm)
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.handler(args))
    except (TandemPakError, ValueError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
