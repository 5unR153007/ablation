"""Command-line interface for pure-stdlib IBM POWER firmware analyzers."""
from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from pathlib import Path
from typing import Dict, List, Optional, Sequence

from .chrp import (
    DEFAULT_MAX_KERNEL_BYTES,
    extract_chrp_kernel,
    is_chrp_boot_image,
    read_chrp_boot_image,
)
from .mcode import read_mcode_catalog
from .pseries import is_prep_6xe, is_pseries_flash, read_prep_6xe, read_pseries_flash, scan_prep_modules
from .stb import PowerFwError, is_stb_container, parse_stb_header
from .storage_fw import (
    StorageFwError,
    is_ibm_3583_ptimghdr,
    is_ibm_tucson_tape_fw,
    open_storage_firmware,
)
from .ui3 import (
    DEFAULT_MAX_EXTRACT_BYTES,
    extract_ui3_lids,
    inspect_ui3_tarballs,
    is_power_ui3,
    open_power_ui3,
    verify_power_ui3,
)


def _emit(payload: object) -> int:
    print(json.dumps(payload, indent=2))
    return 0


def _cmd_ui3_info(args: argparse.Namespace) -> int:
    img = open_power_ui3(args.input)
    return _emit(img.to_dict(include_lids=not args.summary_only))


def _cmd_ui3_verify(args: argparse.Namespace) -> int:
    result = verify_power_ui3(
        args.input,
        verify_crc32=not args.skip_crc32,
        verify_mstcont_sha512=not args.skip_sha512,
    )
    return _emit(result)


def _cmd_ui3_extract(args: argparse.Namespace) -> int:
    lids: Optional[List[int]] = None
    if args.lid:
        lids = [int(tok, 0) for tok in args.lid]
    extracted = extract_ui3_lids(
        args.input,
        args.output,
        lid_ids=lids,
        strip_stb_header=args.strip_stb,
        overwrite=args.overwrite,
        max_total_bytes=args.max_bytes,
    )
    return _emit(
        {
            "source": str(args.input),
            "output_dir": str(args.output),
            "extracted_count": len(extracted),
            "total_bytes": sum(int(item["size"]) for item in extracted),
            "files": extracted,
        }
    )


def _cmd_stb_info(args: argparse.Namespace) -> int:
    p = Path(args.input)
    if not p.is_file():
        raise PowerFwError(f"Not a regular file: {p}")
    data = p.read_bytes()
    stb = parse_stb_header(data, source=str(p), verify_inline=True)
    return _emit(stb.to_dict())


def _cmd_pseries_info(args: argparse.Namespace) -> int:
    p = Path(args.input)
    if not p.is_file():
        raise PowerFwError(f"Not a regular file: {p}")
    head = p.read_bytes()[:0x240]
    if is_prep_6xe(head, file_size=p.stat().st_size) or p.suffix.lower() == ".6xe":
        return _emit(read_prep_6xe(p).to_dict())
    return _emit(read_pseries_flash(p).to_dict())


def _cmd_prep_scan(args: argparse.Namespace) -> int:
    p = Path(args.input)
    if not p.is_file():
        raise PowerFwError(f"Not a regular file: {p}")
    return _emit(scan_prep_modules(p.read_bytes(), source=str(p)))


def _cmd_storage_info(args: argparse.Namespace) -> int:
    return _emit(open_storage_firmware(args.input))


def _cmd_mcode_info(args: argparse.Namespace) -> int:
    cat = read_mcode_catalog(args.input)
    return _emit(cat.to_dict(include_entries=args.include_entries, limit=args.limit))


def _cmd_ui3_tarballs(args: argparse.Namespace) -> int:
    result = inspect_ui3_tarballs(
        args.input,
        components=args.component or None,
        sample_limit=args.sample_limit,
    )
    return _emit(result)


def _cmd_chrp_info(args: argparse.Namespace) -> int:
    img = read_chrp_boot_image(
        args.input,
        decompress_kernel=not args.skip_kernel,
        max_kernel_bytes=args.max_kernel_bytes,
    )
    return _emit(img.to_dict())


def _cmd_chrp_extract_kernel(args: argparse.Namespace) -> int:
    result = extract_chrp_kernel(
        args.input,
        args.output,
        overwrite=args.overwrite,
        max_kernel_bytes=args.max_kernel_bytes,
    )
    return _emit(result)


def _inspect_iso_summary(iso_path: Path) -> Dict[str, object]:
    from ablation.parsers.iso9660 import ISO9660

    iso = ISO9660(str(iso_path))
    try:
        exts: Counter[str] = Counter()
        file_count = 0
        total_bytes = 0
        bff_count = 0
        rpm_count = 0
        for entry in iso.entries():
            if entry.directory:
                continue
            file_count += 1
            total_bytes += sum(sz for _, _, sz in entry.extents)
            ext = Path(entry.path).suffix.lower() or "<noext>"
            exts[ext] += 1
            if ext == ".bff":
                bff_count += 1
            elif ext == ".rpm":
                rpm_count += 1
        return {
            "path": str(iso_path),
            "format": "iso9660_firmware_bundle",
            "file_size": iso_path.stat().st_size,
            "file_count": file_count,
            "members_total_bytes": total_bytes,
            "rpm_count": rpm_count,
            "bff_count": bff_count,
            "top_extensions": dict(exts.most_common(12)),
        }
    finally:
        iso.close()


def _cmd_inventory(args: argparse.Namespace) -> int:
    root = Path(args.input)
    if not root.exists():
        raise PowerFwError(f"Path does not exist: {root}")
    paths = [root] if root.is_file() else sorted(p for p in root.rglob("*") if p.is_file())
    records: List[Dict[str, object]] = []
    counts: Counter[str] = Counter()

    for p in paths:
        rel = p.name if root.is_file() else str(p.relative_to(root))
        try:
            with p.open("rb") as fh:
                head = fh.read(0x240)
        except OSError:
            counts["unreadable"] += 1
            continue

        if is_power_ui3(head):
            img = open_power_ui3(p)
            counts["ibm_power_ui3"] += 1
            records.append(
                {
                    "path": rel,
                    "format": "ibm_power_ui3",
                    "file_size": img.file_size,
                    "image_version": img.image_version,
                    "fw_level": img.fw_level,
                    "build_date": img.build_date,
                    "lid_count": len(img.lids),
                    "stb_containers": img.summary_counts()["stb_containers"],
                    "mstcont_components": len(img.components),
                }
            )
        elif is_stb_container(head) and p.stat().st_size >= 4096:
            stb = parse_stb_header(p.read_bytes()[:4112], source=rel, total_stream_size=p.stat().st_size, verify_inline=False)
            counts["openpower_stb"] += 1
            records.append(
                {
                    "path": rel,
                    "format": "openpower_stb",
                    "file_size": p.stat().st_size,
                    "component_id": stb.component_id,
                    "prefix_hash_verified": stb.prefix_hash_verified,
                }
            )
        elif is_prep_6xe(head, file_size=p.stat().st_size):
            img6 = read_prep_6xe(p)
            counts["ibm_prep_6xe"] += 1
            records.append(img6.to_dict())
        elif is_pseries_flash(head):
            fl = read_pseries_flash(p)
            counts["ibm_pseries_pps_microcode"] += 1
            records.append(fl.to_dict())
        elif p.suffix.lower() == ".outf" and b"packname=" in head:
            cat = read_mcode_catalog(p)
            counts["ibm_mcode_ecc_outf"] += 1
            records.append(cat.to_dict(include_entries=False))
        elif p.suffix.lower() == ".iso" and args.scan_iso:
            counts["iso9660_firmware_bundle"] += 1
            rec = _inspect_iso_summary(p)
            rec["path"] = rel
            records.append(rec)
        elif is_ibm_tucson_tape_fw(head):
            st = open_storage_firmware(p)
            counts["ibm_tucson_a1700d_tape_fw"] += 1
            records.append(st)
        elif is_ibm_3583_ptimghdr(head):
            st = open_storage_firmware(p)
            counts["ibm_3583_ptimghdr"] += 1
            records.append(st)
        elif head[:2] == b"\x01\xdf":
            counts["aix_xcoff32"] += 1
            records.append(
                {
                    "path": rel,
                    "format": "aix_xcoff32",
                    "file_size": p.stat().st_size,
                }
            )
        else:
            counts["other"] += 1

    return _emit(
        {
            "root": str(root),
            "files_scanned": len(paths),
            "format_counts": dict(sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))),
            "artifacts": records,
        }
    )


def build_parser(prog: str = "ablation powerfw") -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog=prog,
        description="Pure-stdlib IBM POWER UI3/LID, OpenPOWER STB, pSeries PPS Microcode, PReP .6xe, and mcode_ecc.outf analyzer",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_info = sub.add_parser("ui3-info", help="inspect an IBM POWER UI\\x00\\x03 Update Image")
    p_info.add_argument("input", help="path to .img UI3 firmware image")
    p_info.add_argument("--summary-only", action="store_true", help="omit full per-LID array")
    p_info.set_defaults(handler=_cmd_ui3_info)

    p_ver = sub.add_parser("ui3-verify", help="stream-verify all LID MPEG-2 CRC-32s and MSTCONT STB SHA-512 digests")
    p_ver.add_argument("input", help="path to .img UI3 firmware image")
    p_ver.add_argument("--skip-crc32", action="store_true", help="skip per-LID CRC-32 check")
    p_ver.add_argument("--skip-sha512", action="store_true", help="skip MSTCONT STB SHA-512 check")
    p_ver.set_defaults(handler=_cmd_ui3_verify)

    p_ext = sub.add_parser("ui3-extract", help="safely extract selected LID payloads from a UI3 image")
    p_ext.add_argument("input", help="path to .img UI3 firmware image")
    p_ext.add_argument("output", help="output directory")
    p_ext.add_argument("--lid", action="append", default=[], help="LID ID to extract (hex, e.g. 0x80d00020; repeatable)")
    p_ext.add_argument("--strip-stb", action="store_true", help="strip 4096-byte inline STB header when present")
    p_ext.add_argument("--overwrite", action="store_true", help="allow overwriting existing output files")
    p_ext.add_argument("--max-bytes", type=int, default=DEFAULT_MAX_EXTRACT_BYTES, help="maximum extraction byte ceiling")
    p_ext.set_defaults(handler=_cmd_ui3_extract)

    p_stb = sub.add_parser("stb-info", help="parse a standalone OpenPOWER STB (0x17082011) container")
    p_stb.add_argument("input", help="path to STB container binary")
    p_stb.set_defaults(handler=_cmd_stb_info)

    p_ps = sub.add_parser("pseries-info", help="parse an IBM RS/6000 pSeries PPS Microcode flash ROM or PReP .6xe executable")
    p_ps.add_argument("input", help="path to PPS Microcode .img or flash.6xe")
    p_ps.set_defaults(handler=_cmd_pseries_info)

    p_psc = sub.add_parser("prep-scan", help="scan a raw PReP flash image or FAT12 SMS disk (e.g. sms128.dd) for 0x00000200 PPC32 modules")
    p_psc.add_argument("input", help="path to PReP flash dump or FAT12 SMS image")
    p_psc.set_defaults(handler=_cmd_prep_scan)

    p_st = sub.add_parser("storage-info", help="parse IBM storage controller firmware (357x/TS3400 .fmrz, TS2240/TS2350 .ro, 3583 PTIMGHDR, TS2900 JACK .fmg, 3995 ucode)")
    p_st.add_argument("input", help="path to IBM storage firmware image")
    p_st.set_defaults(handler=_cmd_storage_info)

    p_mc = sub.add_parser("mcode-info", help="parse an IBM mcode_ecc.outf microcode catalog")
    p_mc.add_argument("input", help="path to mcode_ecc.outf")
    p_mc.add_argument("--include-entries", action="store_true", help="include parsed sample entries")
    p_mc.add_argument("--limit", type=int, default=25, help="max entries when --include-entries is set")
    p_mc.set_defaults(handler=_cmd_mcode_info)

    p_tb = sub.add_parser("ui3-tarballs", help="non-mounting inventory of gzipped POSIX tarball LIDs (FIPSFS/ROOTFS)")
    p_tb.add_argument("input", help="path to .img UI3 firmware image")
    p_tb.add_argument("--component", action="append", default=[], help="filter by MSTCONT component name (repeatable)")
    p_tb.add_argument("--sample-limit", type=int, default=12, help="sample member paths per LID")
    p_tb.set_defaults(handler=_cmd_ui3_tarballs)

    p_ch = sub.add_parser("chrp-info", help="parse an IBM CHRP PPC32 boot image (bosboot LZW kernel + AIX RAMFS table)")
    p_ch.add_argument("input", help="path to CHRP boot image (e.g. cd7200_bootfile.exe)")
    p_ch.add_argument("--skip-kernel", action="store_true", help="skip in-memory LZW kernel decompression")
    p_ch.add_argument("--max-kernel-bytes", type=int, default=DEFAULT_MAX_KERNEL_BYTES)
    p_ch.set_defaults(handler=_cmd_chrp_info)

    p_ck = sub.add_parser("chrp-extract-kernel", help="safely decompress the LZW AIX kernel from a CHRP boot image")
    p_ck.add_argument("input", help="path to CHRP boot image")
    p_ck.add_argument("output", help="output kernel file path")
    p_ck.add_argument("--overwrite", action="store_true")
    p_ck.add_argument("--max-kernel-bytes", type=int, default=DEFAULT_MAX_KERNEL_BYTES)
    p_ck.set_defaults(handler=_cmd_chrp_extract_kernel)

    p_inv = sub.add_parser("inventory", help="non-mounting static inventory of IBM POWER firmware directories")
    p_inv.add_argument("input", help="directory or file to inventory")
    p_inv.add_argument("--scan-iso", action="store_true", help="also summarize ISO9660 firmware bundles without mounting")
    p_inv.set_defaults(handler=_cmd_inventory)

    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.handler(args))
    except (PowerFwError, StorageFwError, ValueError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
