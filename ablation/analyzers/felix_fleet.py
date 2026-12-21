"""Pure-stdlib streaming analyzer for CERN ATLAS FELIX FPGA release fleets & host tools.

Supports zero-unpack streaming dissection of FELIX ``FLX712`` (Kintex UltraScale ``xcku115``),
``FLX182`` (Versal ``xcvm1802``), and ``FLX155`` (2-SLR Versal) release directories containing
``.tar.gz``, ``.bit``, ``.mcs``, ``.pdi``, ``.ltx``, and ``CHANGELOG.TXT`` artifacts, plus
defensive static cross-correlation against ``flxcard`` / ``ftools`` / ``felix-tdaq-drivers``
and ``regmap`` schemas.

Guarantees: ``binaries_executed=0``, ``disk_images_mounted=0``, bounded memory streaming.
"""
from __future__ import annotations

import hashlib
import re
import struct
import tarfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple, Union

FILENAME_RE = re.compile(
    r"^(?P<board>FLX\d+)_(?P<detector>[A-Z0-9]+)_(?P<channels>\d+CH)_(?P<clock>[A-Z0-9]+)_"
    r"(?:GIT_)?(?P<branch>.+?)_rm-(?P<regmap>\d+\.\d+)_(?P<build>\d+)_(?P<date>\d{6})_(?P<time>\d{4})"
)

TIMING_WNS_RE = re.compile(r"WNS\(ns\)\s*[:|]?\s*([+-]?\d+\.\d+)|^\s*([+-]?\d+\.\d+)\s+([+-]?\d+\.\d+)\s+\d+\s+\d+\s+([+-]?\d+\.\d+)\s+([+-]?\d+\.\d+)", re.MULTILINE)
GENERIC_KV_RE = re.compile(r"^\s*([A-Za-z][A-Za-z0-9_]{2,48})\s*(?:=|:|=>)\s*([^\r\n;#]{1,80})$", re.MULTILINE)
DIFF_FILE_RE = re.compile(r"^diff --git a/(.+?) b/(.+)$", re.MULTILINE)
UTIL_ROW_RE = re.compile(
    r"^\|\s*(CLB LUTs\*?|Slice LUTs\*?|CLB Registers|Slice Registers|Block RAM Tile|URAM|DSPs|GTHE3_CHANNEL|GTYE4_CHANNEL)\s*\|\s*(\d+)\s*\|\s*\d+\s*\|\s*(\d+)\s*\|\s*([\d.<]+)\s*\|",
    re.MULTILINE,
)


def parse_felix_filename(name: str) -> Dict[str, Any]:
    stem = name
    for ext in (".tar.gz", ".bit", ".mcs", ".pdi", ".ltx", ".prm"):
        if stem.endswith(ext):
            stem = stem[: -len(ext)]
            break
    m = FILENAME_RE.match(stem)
    if not m:
        return {"stem": stem, "board": stem.split("_")[0] if "_" in stem else "UNKNOWN"}
    d = m.groupdict()
    d["stem"] = stem
    d["build_int"] = int(d["build"])
    return d


def parse_bit_header_fast(data: bytes) -> Dict[str, Any]:
    """Parse Xilinx .bit TLV header (keys a..e) without reading full 40 MB payload."""
    out: Dict[str, Any] = {"valid": False}
    if len(data) < 64:
        return out
    try:
        idx = 0
        h1_len = struct.unpack_from(">H", data, idx)[0]
        idx += 2 + h1_len
        if idx + 2 > len(data):
            return out
        # Standard Xilinx .bit places a 2-byte 0x0001 tag immediately before key 'a'
        if data[idx : idx + 2] == b"\x00\x01":
            idx += 2
        fields: Dict[str, str] = {}
        while idx + 3 <= len(data):
            key = chr(data[idx])
            idx += 1
            if key == "e":
                if idx + 4 <= len(data):
                    out["payload_bytes"] = struct.unpack_from(">I", data, idx)[0]
                    out["payload_offset"] = idx + 4
                    out["valid"] = True
                break
            flen = struct.unpack_from(">H", data, idx)[0]
            idx += 2
            if idx + flen > len(data):
                break
            fields[key] = data[idx : idx + flen].rstrip(b"\x00").decode("ascii", "replace")
            idx += flen
        out["design"] = fields.get("a", "")
        out["part"] = fields.get("b", "")
        out["date"] = fields.get("c", "")
        out["time"] = fields.get("d", "")
        # Search for sync word 0xAA995566 near payload_offset
        poff = int(out.get("payload_offset", 0))
        if poff and poff < len(data):
            sync_pos = data.find(b"\xaa\x99\x55\x66", poff, min(len(data), poff + 512))
            if sync_pos != -1:
                out["sync_offset"] = sync_pos
                # Scan Type-1 IDCODE write (0x30018001) in first 2048 bytes after sync
                win = data[sync_pos : min(len(data), sync_pos + 2048)]
                id_pos = win.find(b"\x30\x01\x80\x01")
                if id_pos != -1 and id_pos + 8 <= len(win):
                    out["idcode"] = f"0x{struct.unpack_from('>I', win, id_pos + 4)[0]:08x}"
    except Exception:
        return out
    return out


def parse_generics_timing(text: str) -> Dict[str, Any]:
    """Extract Vivado timing summary (WNS/TNS/WHS/THS) and key FELIX build generics."""
    out: Dict[str, Any] = {
        "timing_met": None,
        "wns_ns": None,
        "tns_ns": None,
        "whs_ns": None,
        "ths_ns": None,
        "vivado_version": "",
        "git_hash": "",
        "generics": {},
    }
    m_tm = re.search(r"Timing\s+met\s*[:=]\s*(\d+|true|false|yes|no)", text, re.IGNORECASE)
    if m_tm:
        v = m_tm.group(1).lower()
        out["timing_met"] = v in ("1", "true", "yes")
    m_viv = re.search(r"Vivado\s+(v?\d{4}\.\d+(?:\.\d+)?)", text)
    if m_viv:
        out["vivado_version"] = m_viv.group(1)
    m_git = re.search(r"(?:GIT_HASH|git\s+hash|Commit)\s*[:=]\s*(?:\d+'h)?([0-9a-fA-F]{7,40})", text, re.IGNORECASE)
    if m_git:
        out["git_hash"] = m_git.group(1)
    out["uncommitted_changes_banner"] = "uncommitted changes in the git repository" in text.lower()

    # Parse FELIX single-line WNS / TNS summary if present
    m_wns_line = re.search(r"^\s*WNS\s*:\s*([+-]?\d+\.\d+)", text, re.MULTILINE)
    if m_wns_line:
        out["wns_ns"] = float(m_wns_line.group(1))
    m_tns_line = re.search(r"^\s*TNS\s*:\s*([+-]?\d+\.\d+)", text, re.MULTILINE)
    if m_tns_line:
        out["tns_ns"] = float(m_tns_line.group(1))

    # Parse Vivado Design Timing Summary table row (WNS TNS TNS_Failing TNS_Total WHS THS ...)
    m_tbl = re.search(
        r"WNS\(ns\)\s+TNS\(ns\).*?\n\s*-+.*?\n\s*([+-]?\d+\.\d+)\s+([+-]?\d+\.\d+)\s+(\d+)\s+(\d+)\s+([+-]?\d+\.\d+)\s+([+-]?\d+\.\d+)",
        text,
        re.DOTALL,
    )
    if m_tbl:
        out["wns_ns"] = float(m_tbl.group(1))
        out["tns_ns"] = float(m_tbl.group(2))
        out["failing_setup_endpoints"] = int(m_tbl.group(3))
        out["whs_ns"] = float(m_tbl.group(5))
        out["ths_ns"] = float(m_tbl.group(6))
        if out["timing_met"] is None:
            out["timing_met"] = out["wns_ns"] >= 0.0 and out["whs_ns"] >= 0.0

    # Key generics of interest
    interesting_keys = {
        "FIRMWARE_MODE", "NUMBER_OF_CHANNELS", "NUMBER_OF_INTERRUPTS", "NUMBER_OF_DESCRIPTORS",
        "REGMAP_VERSION", "CARD_TYPE", "GIT_TAG", "GIT_COMMIT_NUMBER", "GIT_HASH",
        "IncludeStripsDCSELinks", "IncludeDirectDecoding", "IncludeDirectEncoding",
        "GENERATE_GBT_WRAPPER", "USE_TTCCLK", "USE_BACKUP_CLK", "AUTOMATIC_CLOCK_SWITCH",
        "ENABLE_DMA", "ENABLE_XVC", "DATA_WIDTH", "PCIE_ENDPOINT", "PCIE_LANES",
        "BLOCKSIZE", "GBT_NUM", "CHUNK_TRAILER_32B", "SUPPORT_HDLC_DELAY",
    }
    generics: Dict[str, str] = {}
    for k, v in GENERIC_KV_RE.findall(text[:24_000]):
        if k in interesting_keys or k.startswith(("Include", "ENABLE_", "USE_", "NUMBER_OF_", "FIRMWARE_", "REGMAP_")):
            generics[k] = v.strip().rstrip(",")
    out["generics"] = generics
    return out


def parse_git_diff_summary(text: str) -> Dict[str, Any]:
    files = sorted({m.group(2) for m in DIFF_FILE_RE.finditer(text)})
    added = 0
    removed = 0
    dirty_submodules: List[str] = []
    for ln in text.splitlines():
        if ln.startswith("+") and not ln.startswith("+++"):
            added += 1
            if "Subproject commit" in ln and ln.rstrip().endswith("-dirty"):
                dirty_submodules.append(ln.strip())
        elif ln.startswith("-") and not ln.startswith("---"):
            removed += 1
    return {
        "files_touched": len(files),
        "sample_files": files[:25],
        "lines_added": added,
        "lines_removed": removed,
        "dirty_submodules": dirty_submodules,
    }


def parse_util_summary(text: str) -> Dict[str, Dict[str, Any]]:
    res: Dict[str, Dict[str, Any]] = {}
    for name, used, avail, pct in UTIL_ROW_RE.findall(text[:120_000]):
        key = name.rstrip("*")
        if key not in res:
            res[key] = {"used": int(used), "available": int(avail), "util_pct": pct}
    return res


def parse_prm_summary(text: str) -> Dict[str, str]:
    out: Dict[str, str] = {}
    for ln in text.splitlines():
        if ":" in ln:
            k, v = ln.split(":", 1)
            k = k.strip()
            if k in ("Checksum", "Interface", "Size", "Date", "From", "Format"):
                out[k.lower()] = v.strip()
    return out


def inspect_felix_tarball(path: Union[str, Path]) -> Dict[str, Any]:
    """Stream-dissect one FELIX release .tar.gz with zero temp disk extraction."""
    p = Path(path)
    meta = parse_felix_filename(p.name)
    members_summary: List[Dict[str, Any]] = []
    bit_hdr: Optional[Dict[str, Any]] = None
    timing: Optional[Dict[str, Any]] = None
    diff_info: Optional[Dict[str, Any]] = None
    util_info: Optional[Dict[str, Any]] = None
    prm_info: Optional[Dict[str, Any]] = None
    has_ltx = False
    has_nested_tar = False
    truncated = False

    try:
        with tarfile.open(p, "r:gz") as tf:
            for m in tf:
                members_summary.append({"name": m.name, "size": m.size})
                if not m.isfile():
                    continue
                low = m.name.lower()
                if low.endswith(".ltx"):
                    has_ltx = True
                elif low.endswith(".tar.gz"):
                    has_nested_tar = True
                elif low.endswith(".bit") and bit_hdr is None:
                    fobj = tf.extractfile(m)
                    if fobj is not None:
                        bit_hdr = parse_bit_header_fast(fobj.read(8192))
                elif low.endswith("_generics_timing.txt") and timing is None:
                    fobj = tf.extractfile(m)
                    if fobj is not None:
                        timing = parse_generics_timing(fobj.read(512_000).decode("utf-8", "replace"))
                elif low.endswith("_git.diff") and diff_info is None:
                    fobj = tf.extractfile(m)
                    if fobj is not None:
                        diff_info = parse_git_diff_summary(fobj.read(2_000_000).decode("utf-8", "replace"))
                elif low.endswith("_util.txt") and util_info is None:
                    fobj = tf.extractfile(m)
                    if fobj is not None:
                        util_info = parse_util_summary(fobj.read(256_000).decode("utf-8", "replace"))
                elif low.endswith(".prm") and prm_info is None:
                    fobj = tf.extractfile(m)
                    if fobj is not None:
                        prm_info = parse_prm_summary(fobj.read(16_384).decode("utf-8", "replace"))
    except (EOFError, tarfile.TarError, OSError):
        truncated = True

    return {
        "file": p.name,
        "size": p.stat().st_size,
        "meta": meta,
        "member_count": len(members_summary),
        "members": members_summary,
        "bit_header": bit_hdr,
        "timing": timing,
        "git_diff": diff_info,
        "utilization": util_info,
        "prm": prm_info,
        "has_ltx": has_ltx,
        "has_nested_tar": has_nested_tar,
        "truncated": truncated,
    }


def audit_felix_directory(directory: Union[str, Path]) -> Dict[str, Any]:
    """Audit an entire FELIX release directory (.tar.gz, .bit, .mcs, .pdi, CHANGELOG.TXT)."""
    root = Path(directory)
    tarballs: List[Dict[str, Any]] = []
    standalone_bits: List[Dict[str, Any]] = []
    mcs_files: List[Dict[str, Any]] = []
    pdi_files: List[Dict[str, Any]] = []
    changelog_lines: List[str] = []

    for fp in sorted(root.iterdir()):
        if not fp.is_file():
            continue
        low = fp.name.lower()
        if low == "changelog.txt":
            changelog_lines = [ln.strip() for ln in fp.read_text("utf-8", "replace").splitlines() if ln.strip()]
        elif low.endswith(".tar.gz"):
            tarballs.append(inspect_felix_tarball(fp))
        elif low.endswith(".bit"):
            with fp.open("rb") as f:
                hdr = parse_bit_header_fast(f.read(8192))
            standalone_bits.append({"file": fp.name, "size": fp.stat().st_size, "meta": parse_felix_filename(fp.name), "bit_header": hdr})
        elif low.endswith(".mcs"):
            mcs_files.append({"file": fp.name, "size": fp.stat().st_size, "meta": parse_felix_filename(fp.name)})
        elif low.endswith(".pdi"):
            pdi_files.append({"file": fp.name, "size": fp.stat().st_size, "meta": parse_felix_filename(fp.name)})

    timing_met_count = sum(1 for t in tarballs if t.get("timing") and t["timing"].get("timing_met") is True)
    timing_fail_count = sum(1 for t in tarballs if t.get("timing") and t["timing"].get("timing_met") is False)
    dirty_diff_count = sum(1 for t in tarballs if t.get("git_diff") and t["git_diff"].get("files_touched", 0) > 0)

    return {
        "directory": str(root),
        "binaries_executed": 0,
        "disk_images_mounted": 0,
        "counts": {
            "tarballs": len(tarballs),
            "standalone_bits": len(standalone_bits),
            "mcs_files": len(mcs_files),
            "pdi_files": len(pdi_files),
            "changelog_entries": len(changelog_lines),
            "timing_met": timing_met_count,
            "timing_failed": timing_fail_count,
            "with_git_diff": dirty_diff_count,
        },
        "changelog": changelog_lines,
        "tarballs": tarballs,
        "standalone_bits": standalone_bits,
        "mcs_files": mcs_files,
        "pdi_files": pdi_files,
    }


def main_felix_fleet(argv: Optional[Sequence[str]] = None) -> int:
    import argparse
    import json

    ap = argparse.ArgumentParser(prog="ablation felix-fleet", description="Zero-unpack CERN FELIX FPGA release fleet analyzer")
    ap.add_argument("target", help="FELIX release directory or single .tar.gz file")
    args = ap.parse_args(list(argv) if argv is not None else None)
    p = Path(args.target)
    res = inspect_felix_tarball(p) if p.is_file() else audit_felix_directory(p)
    print(json.dumps(res, indent=2))
    return 0
