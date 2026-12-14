"""Pure-stdlib analyzer for U-Boot legacy uImage/boot.scr, FIT, FDT, and DTBO binaries."""

from __future__ import annotations

import hashlib
import re
import struct
import zlib
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple, Union

LEGACY_MAGIC = 0x27051956
FDT_MAGIC = 0xD00DFEED
FDT_VERSION = 17

FDT_BEGIN_NODE = 1
FDT_END_NODE = 2
FDT_PROP = 3
FDT_NOP = 4
FDT_END = 9

IH_TYPE_SCRIPT = 6
MAX_IMAGE_BYTES = 256 * 1024 * 1024
_MAX_FDT_DEPTH = 64

_IH_OS_NAMES: Dict[int, str] = {
    0: "invalid",
    1: "openbsd",
    2: "netbsd",
    3: "freebsd",
    4: "4_4bsd",
    5: "linux",
    6: "svr4",
    7: "esix",
    8: "solaris",
    9: "irix",
    10: "sco",
    11: "dell",
    12: "ncr",
    13: "lynxos",
    14: "vxworks",
    15: "psos",
    16: "qnx",
    17: "u-boot",
    18: "rtems",
    19: "artos",
    20: "unity",
    21: "integrity",
    22: "ose",
    23: "plan9",
    24: "openrtos",
    25: "arm_trusted_firmware",
    26: "tee",
    27: "opensbi",
    28: "efi",
}

_IH_ARCH_NAMES: Dict[int, str] = {
    0: "invalid",
    1: "alpha",
    2: "arm",
    3: "i386",
    4: "ia64",
    5: "mips",
    6: "mips64",
    7: "ppc",
    8: "s390",
    9: "sh",
    10: "sparc",
    11: "sparc64",
    12: "m68k",
    13: "nios",
    14: "microblaze",
    15: "nios2",
    16: "blackfin",
    17: "avr32",
    18: "st200",
    19: "sandbox",
    20: "nds32",
    21: "openrisc",
    22: "arm64",
    23: "arc",
    24: "x86_64",
    25: "xtensa",
    26: "riscv",
}

_IH_TYPE_NAMES: Dict[int, str] = {
    0: "invalid",
    1: "standalone",
    2: "kernel",
    3: "ramdisk",
    4: "multi",
    5: "firmware",
    6: "script",
    7: "filesystem",
    8: "flat_dt",
    9: "kwbimage",
    10: "imximage",
    11: "ublimage",
    12: "omapimage",
    13: "aisimage",
    14: "kernel_noload",
    15: "pblimage",
    16: "mxsimage",
    17: "gpimage",
    18: "atmelimage",
    19: "socfpgaimage",
    20: "x86_setup",
    21: "lpc32xximage",
    22: "loadable",
    23: "rkimage",
    24: "rksd",
    25: "rkspi",
    26: "zynqimage",
    27: "zynqmpimage",
    28: "zynqmpbif",
    29: "fpga",
    30: "vybridimage",
    31: "tee",
    32: "firmware_ivt",
    33: "pmmc",
    34: "stm32image",
    35: "socfpgaimage_v1",
    36: "mtkimage",
    37: "imx8mimage",
    38: "imx8image",
    39: "copro",
    40: "sunxi_egon",
}

_IH_COMP_NAMES: Dict[int, str] = {
    0: "none",
    1: "gzip",
    2: "bzip2",
    3: "lzma",
    4: "lzo",
    5: "lz4",
    6: "zstd",
}

_HASHLIB_ALGOS = {"sha1", "sha256", "sha384", "sha512", "md5"}


class UBootFitError(ValueError):
    """Raised when a U-Boot legacy uImage, FIT, or FDT/DTBO container is malformed."""


@dataclass
class LegacyUImage:
    magic: int
    header_crc: int
    header_crc_valid: bool
    timestamp: int
    timestamp_utc: str
    data_size: int
    load_address: int
    entry_point: int
    data_crc: int
    data_crc_valid: bool
    os_id: int
    os_name: str
    arch_id: int
    arch_name: str
    image_type_id: int
    image_type: str
    compression_id: int
    compression: str
    name: str
    payload: bytes
    script_text: Optional[str]
    script_commands: List[str]
    boot_targets: List[str]


@dataclass
class FitHashNode:
    path: str
    algo: str
    expected_hex: Optional[str]
    actual_hex: Optional[str]
    valid: Optional[bool]
    note: str = ""


@dataclass
class FitSignatureNode:
    path: str
    algo: Optional[str]
    key_name_hint: Optional[str]
    value_len: int
    signer_name: Optional[str]
    signer_version: Optional[str]


@dataclass
class FitImageEntry:
    name: str
    path: str
    description: str
    image_type: str
    arch: str
    os: str
    compression: str
    load_address: Optional[int]
    entry_point: Optional[int]
    data_size: int
    data_sha256: Optional[str]
    hashes: List[FitHashNode]
    signatures: List[FitSignatureNode]


@dataclass
class FitConfiguration:
    name: str
    path: str
    description: str
    kernel: Optional[str]
    fdt: Optional[str]
    ramdisk: Optional[str]
    loadables: List[str]
    hashes: List[FitHashNode]
    signatures: List[FitSignatureNode]


@dataclass
class DtboOverlayFragment:
    name: str
    target_path: Optional[str]
    target_phandle: Optional[int]
    target_symbol: Optional[str]
    firmware_name: Optional[str]
    overlay_nodes: List[Dict[str, Any]]


@dataclass
class UBootFitReport:
    kind: str
    path: str
    size: int
    sha256: str
    legacy: Optional[LegacyUImage]
    fdt_version: Optional[int]
    description: str
    timestamp_utc: Optional[str]
    chosen_bootargs: Optional[str]
    images: List[FitImageEntry] = field(default_factory=list)
    configurations: List[FitConfiguration] = field(default_factory=list)
    hash_nodes: List[FitHashNode] = field(default_factory=list)
    signature_nodes: List[FitSignatureNode] = field(default_factory=list)
    verified_boot_enforced: bool = False
    dtbo_fragments: List[DtboOverlayFragment] = field(default_factory=list)
    symbols: Dict[str, str] = field(default_factory=dict)
    fixups: Dict[str, List[str]] = field(default_factory=dict)
    findings: List[Dict[str, str]] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        legacy_dict: Optional[Dict[str, Any]] = None
        if self.legacy is not None:
            legacy_dict = {
                "magic": self.legacy.magic,
                "header_crc": self.legacy.header_crc,
                "header_crc_valid": self.legacy.header_crc_valid,
                "timestamp": self.legacy.timestamp,
                "timestamp_utc": self.legacy.timestamp_utc,
                "data_size": self.legacy.data_size,
                "load_address": self.legacy.load_address,
                "entry_point": self.legacy.entry_point,
                "data_crc": self.legacy.data_crc,
                "data_crc_valid": self.legacy.data_crc_valid,
                "os_id": self.legacy.os_id,
                "os_name": self.legacy.os_name,
                "arch_id": self.legacy.arch_id,
                "arch_name": self.legacy.arch_name,
                "image_type_id": self.legacy.image_type_id,
                "image_type": self.legacy.image_type,
                "compression_id": self.legacy.compression_id,
                "compression": self.legacy.compression,
                "name": self.legacy.name,
                "payload_size": len(self.legacy.payload),
                "payload_sha256": hashlib.sha256(self.legacy.payload).hexdigest(),
                "script_text": self.legacy.script_text,
                "script_commands": list(self.legacy.script_commands),
                "boot_targets": list(self.legacy.boot_targets),
            }
        return {
            "kind": self.kind,
            "path": self.path,
            "size": self.size,
            "sha256": self.sha256,
            "legacy": legacy_dict,
            "fdt_version": self.fdt_version,
            "description": self.description,
            "timestamp_utc": self.timestamp_utc,
            "chosen_bootargs": self.chosen_bootargs,
            "images": [asdict(img) for img in self.images],
            "configurations": [asdict(cfg) for cfg in self.configurations],
            "hash_nodes": [asdict(h) for h in self.hash_nodes],
            "signature_nodes": [asdict(s) for s in self.signature_nodes],
            "verified_boot_enforced": self.verified_boot_enforced,
            "dtbo_fragments": [asdict(frag) for frag in self.dtbo_fragments],
            "symbols": dict(self.symbols),
            "fixups": {k: list(v) for k, v in self.fixups.items()},
            "findings": [dict(f) for f in self.findings],
        }

    def summary(self) -> str:
        lines = [
            f"UBootFitReport ({self.kind}): {self.path}",
            f"  size={self.size} bytes  sha256={self.sha256[:16]}...",
        ]
        if self.legacy is not None:
            leg = self.legacy
            lines.append(
                f"  name={leg.name!r}  type={leg.image_type}  arch={leg.arch_name}  "
                f"os={leg.os_name}  comp={leg.compression}"
            )
            lines.append(
                f"  hcrc_valid={leg.header_crc_valid}  dcrc_valid={leg.data_crc_valid}  "
                f"timestamp={leg.timestamp_utc}"
            )
            if leg.boot_targets:
                lines.append(f"  boot_targets={', '.join(leg.boot_targets)}")
            if leg.script_commands:
                lines.append(f"  script_commands={len(leg.script_commands)}")
        if self.fdt_version is not None:
            lines.append(
                f"  fdt_version={self.fdt_version}  description={self.description!r}"
            )
            if self.timestamp_utc:
                lines.append(f"  timestamp={self.timestamp_utc}")
            if self.chosen_bootargs:
                lines.append(f"  chosen_bootargs={self.chosen_bootargs}")
        if self.images:
            lines.append(f"  images ({len(self.images)}):")
            for img in self.images:
                os_part = f"/{img.os}" if img.os else ""
                lines.append(
                    f"    - {img.name} [{img.image_type}/{img.arch}{os_part}] "
                    f"size={img.data_size} hashes={len(img.hashes)} sigs={len(img.signatures)}"
                )
        if self.configurations:
            lines.append(f"  configurations ({len(self.configurations)}):")
            for cfg in self.configurations:
                lines.append(
                    f"    - {cfg.name}: kernel={cfg.kernel} fdt={cfg.fdt} "
                    f"ramdisk={cfg.ramdisk} sigs={len(cfg.signatures)}"
                )
        if self.kind == "fit":
            lines.append(
                f"  verified_boot_enforced={self.verified_boot_enforced}  "
                f"signatures={len(self.signature_nodes)}  hashes={len(self.hash_nodes)}"
            )
        if self.dtbo_fragments:
            lines.append(f"  dtbo_fragments ({len(self.dtbo_fragments)}):")
            for frag in self.dtbo_fragments:
                target = frag.target_symbol or frag.target_path or (
                    hex(frag.target_phandle) if frag.target_phandle is not None else "unknown"
                )
                lines.append(
                    f"    - {frag.name} -> {target}  "
                    f"firmware={frag.firmware_name}  nodes={len(frag.overlay_nodes)}"
                )
        if self.findings:
            lines.append(f"  findings ({len(self.findings)}):")
            for item in self.findings:
                lines.append(
                    f"    [{item['severity']}] {item['category']}: {item['title']} - {item['detail']}"
                )
        return "\n".join(lines)


@dataclass
class _FdtNode:
    name: str
    path: str
    props: Dict[str, bytes] = field(default_factory=dict)
    children: List["_FdtNode"] = field(default_factory=list)

    def child(self, name: str) -> Optional["_FdtNode"]:
        for item in self.children:
            if item.name == name:
                return item
        return None


def _utc_iso(ts: int) -> str:
    return datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _prop_str(node: _FdtNode, key: str) -> Optional[str]:
    raw = node.props.get(key)
    if raw is None:
        return None
    return raw.split(b"\x00", 1)[0].decode("utf-8", errors="replace")


def _prop_str_list(node: _FdtNode, key: str) -> List[str]:
    raw = node.props.get(key)
    if raw is None or not raw:
        return []
    parts = raw.split(b"\x00")
    out: List[str] = []
    for part in parts:
        text = part.decode("utf-8", errors="replace")
        if text:
            out.append(text)
    return out


def _prop_uint(node: _FdtNode, key: str) -> Optional[int]:
    raw = node.props.get(key)
    if raw is None:
        return None
    if len(raw) == 4:
        return struct.unpack(">I", raw)[0]
    if len(raw) == 8:
        return struct.unpack(">Q", raw)[0]
    return None


def _prop_u32_list(node: _FdtNode, key: str) -> List[int]:
    raw = node.props.get(key)
    if raw is None or len(raw) < 4:
        return []
    count = len(raw) // 4
    return list(struct.unpack_from(f">{count}I", raw, 0))


def _decode_reg(raw: Optional[bytes], addr_cells: int, size_cells: int) -> List[Dict[str, str]]:
    if not raw or addr_cells <= 0 or size_cells < 0:
        return []
    entry_cells = addr_cells + size_cells
    entry_bytes = entry_cells * 4
    if entry_bytes <= 0 or len(raw) < entry_bytes:
        return []
    out: List[Dict[str, str]] = []
    addr_bytes = addr_cells * 4
    for offset in range(0, len(raw) - (len(raw) % entry_bytes), entry_bytes):
        addr = int.from_bytes(raw[offset : offset + addr_bytes], "big")
        size = (
            int.from_bytes(raw[offset + addr_bytes : offset + entry_bytes], "big")
            if size_cells > 0
            else 0
        )
        out.append({"addr": hex(addr), "size": hex(size)})
    return out


def _parse_fdt_tree(data: bytes) -> Tuple[int, _FdtNode]:
    if len(data) < 40:
        raise UBootFitError("truncated FDT header (< 40 bytes)")
    (
        magic,
        totalsize,
        off_dt_struct,
        off_dt_strings,
        _off_mem_rsvmap,
        version,
        last_comp_version,
        _boot_cpuid_phys,
        size_dt_strings,
        size_dt_struct,
    ) = struct.unpack_from(">10I", data, 0)

    if magic != FDT_MAGIC:
        raise UBootFitError(f"bad FDT magic 0x{magic:08x}")
    if version != FDT_VERSION or last_comp_version > FDT_VERSION:
        raise UBootFitError(
            f"unsupported FDT version {version} (last_comp={last_comp_version})"
        )
    if totalsize < 40 or totalsize > len(data):
        raise UBootFitError(
            f"FDT totalsize {totalsize} out of bounds for buffer length {len(data)}"
        )
    if off_dt_struct < 40 or off_dt_struct % 4 != 0 or off_dt_struct + size_dt_struct > totalsize:
        raise UBootFitError("FDT structure block out of bounds or unaligned")
    if off_dt_strings < 40 or off_dt_strings + size_dt_strings > totalsize:
        raise UBootFitError("FDT strings block out of bounds")

    pos = off_dt_struct
    end_struct = off_dt_struct + size_dt_struct
    str_end = off_dt_strings + size_dt_strings
    stack: List[_FdtNode] = []
    root: Optional[_FdtNode] = None
    saw_end = False

    while pos < end_struct:
        if pos + 4 > end_struct:
            raise UBootFitError("truncated FDT token in structure block")
        tok = struct.unpack_from(">I", data, pos)[0]
        pos += 4

        if tok == FDT_BEGIN_NODE:
            if len(stack) >= _MAX_FDT_DEPTH:
                raise UBootFitError("FDT nesting depth exceeds maximum")
            nul = data.find(b"\x00", pos, end_struct)
            if nul == -1:
                raise UBootFitError("unterminated FDT node name")
            name = data[pos:nul].decode("utf-8", errors="replace")
            pos = (nul + 1 + 3) & ~3
            if not stack:
                path = "/"
            elif stack[-1].path == "/":
                path = f"/{name}"
            else:
                path = f"{stack[-1].path}/{name}"
            node = _FdtNode(name=name, path=path)
            if stack:
                stack[-1].children.append(node)
            else:
                if root is not None:
                    raise UBootFitError("multiple root nodes in FDT structure block")
                root = node
            stack.append(node)
        elif tok == FDT_END_NODE:
            if not stack:
                raise UBootFitError("unmatched FDT_END_NODE token")
            stack.pop()
        elif tok == FDT_PROP:
            if not stack:
                raise UBootFitError("FDT_PROP encountered outside any node")
            if pos + 8 > end_struct:
                raise UBootFitError("truncated FDT_PROP header")
            plen, nameoff = struct.unpack_from(">II", data, pos)
            pos += 8
            if pos + plen > end_struct:
                raise UBootFitError("FDT_PROP value exceeds structure block bounds")
            pval = data[pos : pos + plen]
            pos = (pos + plen + 3) & ~3
            str_off = off_dt_strings + nameoff
            if nameoff >= size_dt_strings or str_off >= str_end:
                raise UBootFitError("FDT_PROP nameoff exceeds strings block bounds")
            snul = data.find(b"\x00", str_off, str_end)
            if snul == -1:
                raise UBootFitError("unterminated FDT_PROP name in strings block")
            pname = data[str_off:snul].decode("utf-8", errors="replace")
            stack[-1].props[pname] = pval
        elif tok == FDT_NOP:
            continue
        elif tok == FDT_END:
            if stack:
                raise UBootFitError("unclosed FDT node before FDT_END")
            saw_end = True
            break
        else:
            raise UBootFitError(f"unknown FDT token 0x{tok:08x} at offset {pos - 4}")

    if not saw_end or root is None:
        raise UBootFitError("missing FDT_END token or root node")

    return version, root


def _extract_boot_targets(commands: List[str]) -> List[str]:
    targets: List[str] = []
    seen = set()

    def _add(item: str) -> None:
        clean = item.strip().strip(";").strip("'\"")
        if clean and clean not in seen and not clean.startswith("${"):
            seen.add(clean)
            targets.append(clean)

    load_cmds = {"fatload", "ext4load", "ext2load", "load", "tftpboot", "tftp", "pxe"}
    boot_cmds = {"bootm", "booti", "bootz"}
    for line in commands:
        # Match test -e ... /path/to/artifact
        for m in re.finditer(r"test\s+-[ef]\s+\S+\s+\S+\s+(/\S+)", line):
            _add(m.group(1).rstrip(";"))
        # Match "${boot_target}" = "..."
        for m in re.finditer(r'"?\$\{?boot_target\}?"?\s*=\s*"([^"]+)"', line):
            _add(m.group(1))
        # Match boot_targets=...
        m_bt = re.search(r'\bboot_targets\s*=\s*"?([^";]+)"?', line)
        if m_bt:
            for tok in m_bt.group(1).split():
                _add(tok)
        tokens = line.replace(";", " ; ").split()
        if not tokens:
            continue
        cmd = tokens[0]
        if cmd in load_cmds and len(tokens) >= 2:
            for tok in tokens[1:]:
                if tok == ";":
                    break
            # last non-semicolon arg before ';' on that statement is usually filename
            stmt = line.split(";", 1)[0].strip().split()
            if len(stmt) >= 2 and not stmt[-1].startswith("0x") and not stmt[-1].startswith("${"):
                _add(stmt[-1])
        elif cmd in boot_cmds:
            _add(cmd)
    return targets


def _parse_legacy_script(payload: bytes) -> Tuple[str, List[str], List[str]]:
    if len(payload) < 8:
        raise UBootFitError("truncated legacy script length table")
    pos = 0
    lengths: List[int] = []
    found_terminator = False
    while pos + 4 <= len(payload):
        seg_len = struct.unpack_from(">I", payload, pos)[0]
        pos += 4
        if seg_len == 0:
            found_terminator = True
            break
        lengths.append(seg_len)
    if not found_terminator:
        raise UBootFitError("unterminated legacy script length table")
    total_script_bytes = sum(lengths)
    if pos + total_script_bytes > len(payload):
        raise UBootFitError("legacy script payload exceeds uImage data bounds")
    parts: List[str] = []
    cur = pos
    for seg_len in lengths:
        parts.append(payload[cur : cur + seg_len].decode("utf-8", errors="replace"))
        cur += seg_len
    script_text = "\n".join(parts)
    commands = [
        ln.strip()
        for ln in script_text.splitlines()
        if ln.strip() and not ln.strip().startswith("#")
    ]
    boot_targets = _extract_boot_targets(commands)
    return script_text, commands, boot_targets


def _sanitize_node_filename(name: str, fallback: str) -> str:
    cleaned = name.replace("\\", "_").replace("/", "_").replace("..", "_")
    cleaned = re.sub(r"[^A-Za-z0-9._@-]+", "_", cleaned)
    cleaned = cleaned.lstrip("._")
    if not cleaned or cleaned in {".", ".."}:
        return fallback
    return cleaned


def _compute_digest(algo: str, data: bytes) -> Optional[bytes]:
    norm = algo.lower().strip()
    if norm in _HASHLIB_ALGOS:
        return getattr(hashlib, norm)(data).digest()
    if norm == "crc32":
        return struct.pack(">I", zlib.crc32(data) & 0xFFFFFFFF)
    return None


def _find_chosen_bootargs(root: _FdtNode) -> Optional[str]:
    chosen = root.child("chosen")
    if chosen is not None:
        bootargs = _prop_str(chosen, "bootargs")
        if bootargs:
            return bootargs
    return None


class UBootFitAnalyzer:
    """Analyzer for U-Boot legacy uImage/boot.scr, FIT, FDT, and DTBO binaries."""

    def __init__(self, data: bytes, path: str = "<bytes>") -> None:
        self._data = bytes(data)
        self._path = path
        self._report: Optional[UBootFitReport] = None
        self._image_blobs: List[Tuple[str, bytes]] = []

    @classmethod
    def from_path(cls, path: Union[str, Path]) -> "UBootFitAnalyzer":
        src = Path(path)
        size = src.stat().st_size
        if size > MAX_IMAGE_BYTES:
            raise UBootFitError(f"image size {size} exceeds {MAX_IMAGE_BYTES} byte limit")
        obj = cls(src.read_bytes(), path=str(src))
        obj._parse()
        return obj

    @classmethod
    def from_bytes(cls, data: bytes, name: str = "<bytes>") -> "UBootFitAnalyzer":
        if len(data) > MAX_IMAGE_BYTES:
            raise UBootFitError(f"image size {len(data)} exceeds {MAX_IMAGE_BYTES} byte limit")
        obj = cls(data, path=name)
        obj._parse()
        return obj

    def analyze(self) -> UBootFitReport:
        if self._report is None:
            self._parse()
        assert self._report is not None
        return self._report

    def extract_script(self) -> Optional[str]:
        report = self.analyze()
        if report.legacy is not None:
            return report.legacy.script_text
        return None

    def extract_images(self, out_dir: Union[str, Path]) -> List[Path]:
        report = self.analyze()
        out_root = Path(out_dir).resolve()
        out_root.mkdir(parents=True, exist_ok=True)
        written: List[Path] = []
        used_names = set()

        blobs = list(self._image_blobs)
        if not blobs and report.legacy is not None:
            blobs = [(report.legacy.name or "uimage.bin", report.legacy.payload)]

        for idx, (raw_name, payload) in enumerate(blobs):
            safe = _sanitize_node_filename(raw_name, fallback=f"image_{idx}.bin")
            candidate = safe
            suffix_idx = 1
            while candidate in used_names:
                candidate = f"{safe}_{suffix_idx}"
                suffix_idx += 1
            used_names.add(candidate)

            dest = (out_root / candidate).resolve()
            if not dest.is_relative_to(out_root) or dest == out_root:
                raise UBootFitError(f"unsafe extraction path for {raw_name!r}")
            dest.write_bytes(payload)
            written.append(dest)
        return written

    def _parse(self) -> None:
        data = self._data
        if len(data) < 4:
            raise UBootFitError("input too short to detect U-Boot/FDT magic (< 4 bytes)")
        magic = struct.unpack_from(">I", data, 0)[0]
        sha256 = hashlib.sha256(data).hexdigest()

        if magic == LEGACY_MAGIC:
            self._report = self._parse_legacy(data, sha256)
        elif magic == FDT_MAGIC:
            self._report = self._parse_fdt(data, sha256)
        else:
            raise UBootFitError(f"unrecognized U-Boot/FDT magic 0x{magic:08x}")

    def _parse_legacy(self, data: bytes, sha256: str) -> UBootFitReport:
        if len(data) < 64:
            raise UBootFitError("truncated legacy uImage header (< 64 bytes)")
        (
            magic,
            ih_hcrc,
            ih_time,
            ih_size,
            ih_load,
            ih_ep,
            ih_dcrc,
            ih_os,
            ih_arch,
            ih_type,
            ih_comp,
            ih_name_raw,
        ) = struct.unpack_from(">7I4B32s", data, 0)

        if 64 + ih_size > len(data):
            raise UBootFitError(
                f"legacy uImage data size ({ih_size}) exceeds buffer ({len(data) - 64} remaining)"
            )

        hdr_copy = bytearray(data[:64])
        hdr_copy[4:8] = b"\x00\x00\x00\x00"
        actual_hcrc = zlib.crc32(hdr_copy) & 0xFFFFFFFF
        header_crc_valid = actual_hcrc == ih_hcrc

        payload = data[64 : 64 + ih_size]
        actual_dcrc = zlib.crc32(payload) & 0xFFFFFFFF
        data_crc_valid = actual_dcrc == ih_dcrc

        name = ih_name_raw.split(b"\x00", 1)[0].decode("utf-8", errors="replace")
        os_name = _IH_OS_NAMES.get(ih_os, f"unknown({ih_os})")
        arch_name = _IH_ARCH_NAMES.get(ih_arch, f"unknown({ih_arch})")
        image_type = _IH_TYPE_NAMES.get(ih_type, f"unknown({ih_type})")
        compression = _IH_COMP_NAMES.get(ih_comp, f"unknown({ih_comp})")
        ts_utc = _utc_iso(ih_time)

        script_text: Optional[str] = None
        script_commands: List[str] = []
        boot_targets: List[str] = []
        kind = "legacy_uimage"
        if ih_type == IH_TYPE_SCRIPT:
            kind = "legacy_script"
            script_text, script_commands, boot_targets = _parse_legacy_script(payload)

        findings: List[Dict[str, str]] = []
        if not header_crc_valid:
            findings.append(
                {
                    "severity": "HIGH",
                    "category": "INTEGRITY",
                    "title": "Legacy uImage header CRC32 mismatch",
                    "detail": f"expected 0x{ih_hcrc:08x}, computed 0x{actual_hcrc:08x}",
                }
            )
        if not data_crc_valid:
            findings.append(
                {
                    "severity": "HIGH",
                    "category": "INTEGRITY",
                    "title": "Legacy uImage data CRC32 mismatch",
                    "detail": f"expected 0x{ih_dcrc:08x}, computed 0x{actual_dcrc:08x}",
                }
            )
        findings.append(
            {
                "severity": "INFO",
                "category": "VERIFIED_BOOT",
                "title": "Legacy uImage uses CRC32 without cryptographic signature",
                "detail": f"type={image_type}, name={name!r}",
            }
        )

        legacy = LegacyUImage(
            magic=magic,
            header_crc=ih_hcrc,
            header_crc_valid=header_crc_valid,
            timestamp=ih_time,
            timestamp_utc=ts_utc,
            data_size=ih_size,
            load_address=ih_load,
            entry_point=ih_ep,
            data_crc=ih_dcrc,
            data_crc_valid=data_crc_valid,
            os_id=ih_os,
            os_name=os_name,
            arch_id=ih_arch,
            arch_name=arch_name,
            image_type_id=ih_type,
            image_type=image_type,
            compression_id=ih_comp,
            compression=compression,
            name=name,
            payload=payload,
            script_text=script_text,
            script_commands=script_commands,
            boot_targets=boot_targets,
        )
        self._image_blobs = [(name or "uimage.bin", payload)]
        return UBootFitReport(
            kind=kind,
            path=self._path,
            size=len(data),
            sha256=sha256,
            legacy=legacy,
            fdt_version=None,
            description=name,
            timestamp_utc=ts_utc,
            chosen_bootargs=None,
            findings=findings,
        )

    def _parse_fdt(self, data: bytes, sha256: str) -> UBootFitReport:
        version, root = _parse_fdt_tree(data)
        description = _prop_str(root, "description") or ""
        ts_val = _prop_uint(root, "timestamp")
        timestamp_utc = _utc_iso(ts_val) if ts_val is not None else None
        chosen_bootargs = _find_chosen_bootargs(root)

        symbols: Dict[str, str] = {}
        sym_node = root.child("__symbols__")
        if sym_node is not None:
            for k in sym_node.props:
                val = _prop_str(sym_node, k)
                if val is not None:
                    symbols[k] = val

        fixups: Dict[str, List[str]] = {}
        fix_node = root.child("__fixups__")
        if fix_node is not None:
            for k in fix_node.props:
                fixups[k] = _prop_str_list(fix_node, k)

        images_node = root.child("images")
        confs_node = root.child("configurations")
        has_fragments = any(c.name.startswith("fragment@") or c.child("__overlay__") is not None for c in root.children)

        if images_node is not None or confs_node is not None:
            kind = "fit"
        elif fix_node is not None or root.child("__local_fixups__") is not None or has_fragments:
            kind = "dtbo"
        else:
            kind = "fdt"

        images: List[FitImageEntry] = []
        configurations: List[FitConfiguration] = []
        all_hashes: List[FitHashNode] = []
        all_sigs: List[FitSignatureNode] = []
        findings: List[Dict[str, str]] = []
        self._image_blobs = []

        if images_node is not None:
            for img_node in images_node.children:
                img_data = img_node.props.get("data", b"")
                data_size = len(img_data) if "data" in img_node.props else (_prop_uint(img_node, "data-size") or 0)
                data_sha256 = hashlib.sha256(img_data).hexdigest() if img_data else None
                self._image_blobs.append((img_node.name, img_data))

                if chosen_bootargs is None and img_data[:4] == b"\xd0\x0d\xfe\xed":
                    try:
                        _, sub_root = _parse_fdt_tree(img_data)
                        chosen_bootargs = _find_chosen_bootargs(sub_root)
                    except UBootFitError:
                        pass

                img_hashes: List[FitHashNode] = []
                img_sigs: List[FitSignatureNode] = []

                for child in img_node.children:
                    if child.name.startswith("hash"):
                        algo = (_prop_str(child, "algo") or "").strip()
                        val_bytes = child.props.get("value")
                        expected_hex = val_bytes.hex() if val_bytes is not None else None
                        actual_bytes = _compute_digest(algo, img_data) if algo else None
                        actual_hex = actual_bytes.hex() if actual_bytes is not None else None
                        note = ""
                        valid: Optional[bool]
                        if not algo:
                            valid = False
                            note = "missing hash algorithm property"
                            findings.append(
                                {
                                    "severity": "HIGH",
                                    "category": "INTEGRITY",
                                    "title": f"FIT hash node missing algo ({child.path})",
                                    "detail": "hash node lacks algo property",
                                }
                            )
                        elif expected_hex is None:
                            valid = False
                            note = "missing hash value property"
                            findings.append(
                                {
                                    "severity": "HIGH",
                                    "category": "INTEGRITY",
                                    "title": f"FIT hash node missing value ({child.path})",
                                    "detail": f"algo={algo} has no expected digest value",
                                }
                            )
                        elif actual_hex is None:
                            valid = None
                            note = f"unsupported hash algorithm: {algo}"
                        else:
                            valid = actual_hex == expected_hex
                            if not valid:
                                findings.append(
                                    {
                                        "severity": "HIGH",
                                        "category": "INTEGRITY",
                                        "title": f"FIT {algo} digest mismatch on {img_node.name}",
                                        "detail": (
                                            f"{child.path}: expected {expected_hex}, "
                                            f"computed {actual_hex}"
                                        ),
                                    }
                                )
                        hnode = FitHashNode(
                            path=child.path,
                            algo=algo,
                            expected_hex=expected_hex,
                            actual_hex=actual_hex,
                            valid=valid,
                            note=note,
                        )
                        img_hashes.append(hnode)
                        all_hashes.append(hnode)
                    elif child.name.startswith("signature"):
                        snode = self._parse_signature_node(child)
                        img_sigs.append(snode)
                        all_sigs.append(snode)

                if not img_hashes:
                    findings.append(
                        {
                            "severity": "MEDIUM",
                            "category": "INTEGRITY",
                            "title": f"FIT image lacks hash node ({img_node.path})",
                            "detail": "image entry has no hash@* integrity digest",
                        }
                    )

                images.append(
                    FitImageEntry(
                        name=img_node.name,
                        path=img_node.path,
                        description=_prop_str(img_node, "description") or "",
                        image_type=_prop_str(img_node, "type") or "",
                        arch=_prop_str(img_node, "arch") or "",
                        os=_prop_str(img_node, "os") or "",
                        compression=_prop_str(img_node, "compression") or "",
                        load_address=_prop_uint(img_node, "load"),
                        entry_point=_prop_uint(img_node, "entry"),
                        data_size=data_size,
                        data_sha256=data_sha256,
                        hashes=img_hashes,
                        signatures=img_sigs,
                    )
                )

        if confs_node is not None:
            for cfg_node in confs_node.children:
                cfg_hashes: List[FitHashNode] = []
                cfg_sigs: List[FitSignatureNode] = []
                for child in cfg_node.children:
                    if child.name.startswith("hash"):
                        algo = (_prop_str(child, "algo") or "").strip()
                        val_bytes = child.props.get("value")
                        expected_hex = val_bytes.hex() if val_bytes is not None else None
                        note = (
                            "configuration hash node metadata (no stored value)"
                            if expected_hex is None
                            else "configuration hash value recorded (requires FIT region hash)"
                        )
                        hnode = FitHashNode(
                            path=child.path,
                            algo=algo,
                            expected_hex=expected_hex,
                            actual_hex=None,
                            valid=None,
                            note=note,
                        )
                        cfg_hashes.append(hnode)
                        all_hashes.append(hnode)
                    elif child.name.startswith("signature"):
                        snode = self._parse_signature_node(child)
                        cfg_sigs.append(snode)
                        all_sigs.append(snode)
                configurations.append(
                    FitConfiguration(
                        name=cfg_node.name,
                        path=cfg_node.path,
                        description=_prop_str(cfg_node, "description") or "",
                        kernel=_prop_str(cfg_node, "kernel"),
                        fdt=_prop_str(cfg_node, "fdt"),
                        ramdisk=_prop_str(cfg_node, "ramdisk"),
                        loadables=_prop_str_list(cfg_node, "loadables"),
                        hashes=cfg_hashes,
                        signatures=cfg_sigs,
                    )
                )

        verified_boot_enforced = False
        if kind == "fit":
            if not all_sigs:
                findings.append(
                    {
                        "severity": "MEDIUM",
                        "category": "VERIFIED_BOOT",
                        "title": "FIT image has no signature nodes",
                        "detail": "verified boot is not enforced (0 signature@* nodes found)",
                    }
                )
            else:
                empty_sigs = [s for s in all_sigs if s.value_len == 0]
                if empty_sigs:
                    findings.append(
                        {
                            "severity": "HIGH",
                            "category": "VERIFIED_BOOT",
                            "title": "FIT signature node lacks signature bytes",
                            "detail": f"{empty_sigs[0].path} has empty value property",
                        }
                    )
                verified_boot_enforced = any(s.value_len > 0 for s in all_sigs)
                findings.append(
                    {
                        "severity": "INFO",
                        "category": "VERIFIED_BOOT",
                        "title": "FIT signature nodes present (public key required for crypto verify)",
                        "detail": f"signature_count={len(all_sigs)}, verified_boot_enforced={verified_boot_enforced}",
                    }
                )

        dtbo_fragments: List[DtboOverlayFragment] = []
        if kind == "dtbo":
            dtbo_fragments = self._parse_dtbo_fragments(root, fixups)
            fw_names = [f.firmware_name for f in dtbo_fragments if f.firmware_name]
            if fw_names:
                findings.append(
                    {
                        "severity": "INFO",
                        "category": "FPGA_OVERLAY",
                        "title": "DTBO specifies FPGA bitstream firmware-name",
                        "detail": ", ".join(fw_names),
                    }
                )
            uio_nodes = [
                n
                for f in dtbo_fragments
                for n in f.overlay_nodes
                if "generic-uio" in (n.get("compatible") or [])
            ]
            if uio_nodes:
                findings.append(
                    {
                        "severity": "INFO",
                        "category": "HARDWARE_MMIO",
                        "title": "DTBO exposes generic-uio MMIO peripherals",
                        "detail": f"count={len(uio_nodes)}",
                    }
                )

        return UBootFitReport(
            kind=kind,
            path=self._path,
            size=len(data),
            sha256=sha256,
            legacy=None,
            fdt_version=version,
            description=description,
            timestamp_utc=timestamp_utc,
            chosen_bootargs=chosen_bootargs,
            images=images,
            configurations=configurations,
            hash_nodes=all_hashes,
            signature_nodes=all_sigs,
            verified_boot_enforced=verified_boot_enforced,
            dtbo_fragments=dtbo_fragments,
            symbols=symbols,
            fixups=fixups,
            findings=findings,
        )

    @staticmethod
    def _parse_signature_node(node: _FdtNode) -> FitSignatureNode:
        val = node.props.get("value")
        return FitSignatureNode(
            path=node.path,
            algo=_prop_str(node, "algo"),
            key_name_hint=_prop_str(node, "key-name-hint"),
            value_len=len(val) if val is not None else 0,
            signer_name=_prop_str(node, "signer-name"),
            signer_version=_prop_str(node, "signer-version"),
        )

    @staticmethod
    def _parse_dtbo_fragments(
        root: _FdtNode,
        fixups: Dict[str, List[str]],
    ) -> List[DtboOverlayFragment]:
        fragments: List[DtboOverlayFragment] = []
        root_addr_cells = _prop_uint(root, "#address-cells") or 2
        root_size_cells = _prop_uint(root, "#size-cells") or 2

        for child in root.children:
            if not (child.name.startswith("fragment@") or child.child("__overlay__") is not None):
                continue
            target_path = _prop_str(child, "target-path")
            target_phandle = _prop_uint(child, "target")
            target_symbol: Optional[str] = None
            target_prefix = f"{child.path}:target:"
            for sym, refs in fixups.items():
                if any(ref == f"{child.path}:target" or ref.startswith(target_prefix) for ref in refs):
                    target_symbol = sym
                    break

            overlay = child.child("__overlay__")
            firmware_name: Optional[str] = None
            overlay_nodes: List[Dict[str, Any]] = []

            if overlay is not None:
                firmware_name = _prop_str(overlay, "firmware-name")
                ov_addr = _prop_uint(overlay, "#address-cells")
                ov_size = _prop_uint(overlay, "#size-cells")
                parent_addr = ov_addr if ov_addr is not None else root_addr_cells
                parent_size = ov_size if ov_size is not None else root_size_cells

                def _walk_overlay(
                    node: _FdtNode,
                    p_addr_cells: int,
                    p_size_cells: int,
                    include_self: bool = True,
                ) -> None:
                    nonlocal firmware_name
                    if firmware_name is None:
                        fw = _prop_str(node, "firmware-name")
                        if fw is not None:
                            firmware_name = fw
                    if include_self:
                        overlay_nodes.append(
                            {
                                "path": node.path,
                                "compatible": _prop_str_list(node, "compatible"),
                                "reg": _decode_reg(
                                    node.props.get("reg"),
                                    p_addr_cells,
                                    p_size_cells,
                                ),
                                "interrupts": _prop_u32_list(node, "interrupts"),
                                "resets": _prop_u32_list(node, "resets"),
                                "clocks": _prop_u32_list(node, "clocks"),
                            }
                        )
                    next_addr = _prop_uint(node, "#address-cells")
                    next_size = _prop_uint(node, "#size-cells")
                    c_addr = next_addr if next_addr is not None else p_addr_cells
                    c_size = next_size if next_size is not None else p_size_cells
                    for sub in node.children:
                        _walk_overlay(sub, c_addr, c_size, include_self=True)

                include_overlay_self = any(
                    k in overlay.props for k in ("compatible", "reg", "interrupts", "resets", "clocks")
                )
                _walk_overlay(overlay, parent_addr, parent_size, include_self=include_overlay_self)

            fragments.append(
                DtboOverlayFragment(
                    name=child.name,
                    target_path=target_path,
                    target_phandle=target_phandle,
                    target_symbol=target_symbol,
                    firmware_name=firmware_name,
                    overlay_nodes=overlay_nodes,
                )
            )
        return fragments
