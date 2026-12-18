"""CLI for pure-stdlib PCI/PnP Option ROM and x86-16 reset-vector ROM analyzers."""
from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from pathlib import Path
from typing import Dict, List, Optional, Sequence

from .dos_mz import is_dos_mz_exe, read_dos_mz
from .dos_sys import DosSysError, open_dos_sys
from .option_rom import RomFormatError, is_option_rom, parse_option_rom, read_option_rom
from .x86_rom import disassemble_x86_16, is_x86_reset_vector_rom, parse_x86_rom, read_x86_rom


def _emit(payload: object) -> int:
    print(json.dumps(payload, indent=2))
    return 0


def _cmd_option_info(args: argparse.Namespace) -> int:
    return _emit(read_option_rom(args.input).to_dict())


def _cmd_x86_info(args: argparse.Namespace) -> int:
    return _emit(read_x86_rom(args.input, max_insns=args.max_insns).to_dict())


def _cmd_mz_info(args: argparse.Namespace) -> int:
    return _emit(
        read_dos_mz(args.input, max_insns=args.max_insns).to_dict(
            include_relocations=args.relocations
        )
    )


def _cmd_sys_info(args: argparse.Namespace) -> int:
    return _emit(open_dos_sys(args.input).to_dict())


def _cmd_disasm(args: argparse.Namespace) -> int:
    p = Path(args.input)
    if not p.is_file():
        raise RomFormatError(f"Not a regular file: {p}")
    data = p.read_bytes()
    off = int(args.offset, 0)
    ip = int(args.ip, 0) if args.ip is not None else (off & 0xFFFF)
    lines = disassemble_x86_16(data, off, ip, max_insns=args.limit)
    return _emit(
        {
            "source": str(p),
            "file_offset": f"0x{off:x}",
            "base_ip": f"0x{ip:04x}",
            "count": len(lines),
            "instructions": lines,
        }
    )


def _cmd_inventory(args: argparse.Namespace) -> int:
    root = Path(args.input)
    if not root.exists():
        raise RomFormatError(f"Path does not exist: {root}")
    paths = [root] if root.is_file() else sorted(p for p in root.rglob("*") if p.is_file())
    counts: Counter[str] = Counter()
    records: List[Dict[str, object]] = []
    for p in paths:
        if p.stat().st_size > 2 * 1024 * 1024:
            counts["skipped_large"] += 1
            continue
        rel = p.name if root.is_file() else str(p.relative_to(root))
        data = p.read_bytes()
        if is_option_rom(data):
            counts["pci_pnp_option_rom"] += 1
            records.append(parse_option_rom(data, source=rel).to_dict())
        elif is_x86_reset_vector_rom(data):
            counts["x86_16_reset_vector_rom"] += 1
            records.append(parse_x86_rom(data, source=rel, max_insns=8).to_dict())
        elif data[:2] == b"MZ":
            counts["dos_mz_exe"] += 1
        else:
            counts["other"] += 1
    return _emit(
        {
            "root": str(root),
            "files_scanned": len(paths),
            "format_counts": dict(sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))),
            "roms": records,
        }
    )


def build_parser(prog: str = "ablation rom") -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog=prog,
        description="Pure-stdlib PCI/PnP Option ROM (0x55AA/PCIR/$PnP) and real-mode x86-16 reset-vector ROM analyzer",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_opt = sub.add_parser("option-info", help="parse a PCI/ISA/PnP Option ROM (0x55AA / PCIR / $PnP)")
    p_opt.add_argument("input")
    p_opt.set_defaults(handler=_cmd_option_info)

    p_x86 = sub.add_parser("x86-info", help="parse a real-mode x86-16 / NEC V25 reset-vector ROM image")
    p_x86.add_argument("input")
    p_x86.add_argument("--max-insns", type=int, default=12)
    p_x86.set_defaults(handler=_cmd_x86_info)

    p_mz = sub.add_parser("mz-info", help="parse a pure 16-bit DOS MZ executable (excluding PE/NE/LX/LE)")
    p_mz.add_argument("input")
    p_mz.add_argument("--max-insns", type=int, default=12)
    p_mz.add_argument("--relocations", action="store_true")
    p_mz.set_defaults(handler=_cmd_mz_info)

    p_sys = sub.add_parser("sys-info", help="parse a DOS chained .SYS device driver or identify an OS/2/PE .SYS wrapper")
    p_sys.add_argument("input")
    p_sys.set_defaults(handler=_cmd_sys_info)

    p_dis = sub.add_parser("disasm", help="disassemble x86-16 bytes at a file offset in a ROM")
    p_dis.add_argument("input")
    p_dis.add_argument("offset")
    p_dis.add_argument("--ip", default=None)
    p_dis.add_argument("--limit", type=int, default=24)
    p_dis.set_defaults(handler=_cmd_disasm)

    p_inv = sub.add_parser("inventory", help="census Option ROMs and x86-16 embedded ROMs in a directory")
    p_inv.add_argument("input")
    p_inv.set_defaults(handler=_cmd_inventory)
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.handler(args))
    except (RomFormatError, ValueError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
