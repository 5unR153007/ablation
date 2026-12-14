"""Pure-stdlib parser and security/RE analyzer for Xilinx/AMD FPGA debug-probe manifests.

Supports three debug-probe manifest dialects shipped alongside Xilinx/AMD
7-Series, UltraScale(+), and Versal ACAP bitstreams (.bit) and programmable
device images (.pdi):

  1. Vivado JSON .ltx (ltx_root v4.x): XSDB_V3, AXI_DEBUG_HUB_V1, ILA_V3,
     AXIS_ILA_V1, VIO_V3, AXIS_VIO_V1, IBERT*, MIG*, PCIE*, JTAG_AXI*.
  2. Vivado Legacy XML .ltx (<probeData> -> <probeset> -> <probe> -> <nets>).
  3. ISE ChipScope .cdc signal lists (Core Inserter Project.unit<U>.* and
     ChipScope Pro Analyzer SignalExport.* key-value/INI manifests).

Provides sibling .bit (XilinxBitfile) and .pdi (VersalPdi) correlation to flag
runtime-writable VIO control injection probes, memory-mapped Versal NoC debug
apertures, JTAG BSCAN debug chains, clock domains, and internal RTL protocols.
"""

from __future__ import annotations

import hashlib
import json
import re
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple, Union

MAX_LTX_BYTES = 128 * 1024 * 1024

_BIT_INDEX_RE = re.compile(r"^(?P<base>.+?)(?:\[(?P<b1>\d+)\]|<(?P<b2>\d+)>)$")
_CDC_UNIT_DATA_RE = re.compile(r"^Project\.unit<(?P<unit>\d+)>\.dataChannel<(?P<ch>\d+)>$")
_CDC_UNIT_TRIG_RE = re.compile(
    r"^Project\.unit<(?P<unit>\d+)>\.triggerChannel<(?P<port>\d+)><(?P<ch>\d+)>$"
)
_CDC_UNIT_SYNC_IN_RE = re.compile(r"^Project\.unit<(?P<unit>\d+)>\.syncInput<(?P<ch>\d+)>$")
_CDC_UNIT_SYNC_OUT_RE = re.compile(r"^Project\.unit<(?P<unit>\d+)>\.syncOutput<(?P<ch>\d+)>$")
_CDC_UNIT_ASYNC_IN_RE = re.compile(r"^Project\.unit<(?P<unit>\d+)>\.asyncInput<(?P<ch>\d+)>$")
_CDC_UNIT_ASYNC_OUT_RE = re.compile(r"^Project\.unit<(?P<unit>\d+)>\.asyncOutput<(?P<ch>\d+)>$")
_CDC_UNIT_PROP_RE = re.compile(r"^Project\.unit<(?P<unit>\d+)>\.(?P<prop>[A-Za-z0-9_]+)$")

_CDC_SIGEXP_CH_RE = re.compile(
    r"^(?:SignalExport\.)?(?P<kind>data|trigger|syncInput|syncOutput|asyncInput|asyncOutput|"
    r"dataChannel|triggerChannel)(?:Port)?(?:<(?P<p1>\d+)>)?(?:<(?P<c1>\d+)>|\[(?P<c2>\d+)\]|\.(?P<c3>\d+))$"
)

_HUB_CORE_TYPES = {
    "XSDB_V3",
    "XSDB_V2",
    "AXI_DEBUG_HUB_V1",
    "AXI_DEBUG_HUB",
    "ICON",
    "CHIP_SCOPE_ICON",
}

_PROTOCOL_RULES: Tuple[Tuple[str, re.Pattern[str]], ...] = (
    ("lpGBT", re.compile(r"(?i)(?:lpgbt|uplinkframe|downlinkframe|egroup)")),
    ("GBT-SC", re.compile(r"(?i)(?:gbtsc|ugbtsctop|g_gbts_build|g_gbt_links|hdlc_state)")),
    ("8b10b", re.compile(r"(?i)(?:8b10b|disperr|codeerr|bitslip)")),
    (
        "Interlaken",
        re.compile(r"(?i)(?:interlaken|intf\d+_link_status|intf\d+_rst_tx_done)"),
    ),
    (
        "GT-Transceiver",
        re.compile(r"(?i)(?:gtwiz|gt_powergood|mst_tx_resetdone|mst_rx_resetdone|gtx_reset)"),
    ),
    ("PCIe-DMA", re.compile(r"(?i)(?:cfg_ltssm_state|pcie\d*/ep|wupper|g_endpoints)")),
    (
        "ITSDAQ",
        re.compile(
            r"(?i)(?:itsdaq|fsc_star|fbb_crate|fib_star|fdp_star|av1emu|st13s|abc130|hcc)"
        ),
    ),
    ("Ethernet-GMII", re.compile(r"(?i)(?:g_gmii|rgmii_|uethloop|rx_axis_fifo|tx_axis_fifo)")),
    ("TTC", re.compile(r"(?i)(?:^|[/._])(?:ttc|bcr|ecr|l1a)(?:[/._\d]|$)")),
    ("DDR-MIG", re.compile(r"(?i)(?:calib_complete|ddr[34]_|mig_7series)")),
)


class XilinxLtxError(ValueError):
    """Raised when an LTX or CDC debug-probe manifest is malformed or unsupported."""


def _parse_int_opt(val: Any) -> Optional[int]:
    if val is None or isinstance(val, bool):
        return None
    if isinstance(val, int):
        return val
    s = str(val).strip()
    if not s:
        return None
    try:
        if s.lower().startswith("0x"):
            return int(s, 16)
        return int(s, 10)
    except ValueError:
        return None


def _classify_core_category(core_type: str, spec: str = "", ip_name: str = "") -> str:
    tok = f"{core_type} {spec} {ip_name}".upper()
    if any(h in tok for h in ("AXI_DEBUG_HUB", "XSDB", "ICON")):
        return "HUB"
    if "VIO" in tok:
        return "VIO"
    if "ILA" in tok:
        return "ILA"
    if "IBERT" in tok:
        return "IBERT"
    if "MIG" in tok or "DDR" in tok:
        return "MIG"
    if "PCIE" in tok:
        return "PCIE"
    if "JTAG_AXI" in tok or "AXI_MASTER" in tok:
        return "JTAG_AXI"
    return "OTHER"


def _classify_clock_domain(freq_hz: Optional[int], clock_name: str = "") -> Optional[str]:
    if freq_hz is not None and freq_hz > 0:
        mhz = freq_hz / 1_000_000.0
        if 40.070 <= mhz <= 40.090:
            return "LHC_BC_40M08"
        if 80.140 <= mhz <= 80.180:
            return "LHC_2X_BC_80M16"
        if 160.280 <= mhz <= 160.360:
            return "LHC_4X_BC_160M32"
        if 320.560 <= mhz <= 320.720:
            return "LHC_8X_BC_320M64"
        if 79.950 <= mhz <= 80.050:
            return "SYS_GBT_80M00"
        if 124.900 <= mhz <= 125.100:
            return "GBE_125M00"
        if 156.150 <= mhz <= 156.350:
            return "10GBE_156M25"
        if 249.800 <= mhz <= 250.200:
            return "PCIE_250M00"
        return f"CLK_{mhz:.3f}MHZ"
    cname = clock_name.strip().lower()
    if cname:
        if "125" in cname:
            return "GBE_125M00"
        if "40" in cname or "bco" in cname or "ttc" in cname:
            return "LHC_BC_40M"
        return f"NAMED_{clock_name.strip()}"
    return None


def normalize_rtl_signal(raw: str) -> str:
    """Normalize ChipScope or Vivado net names to slash-separated hierarchy with [bit] indices."""
    s = raw.strip()
    if not s:
        return ""
    if " " in s:
        parts = [tok for tok in s.split() if tok]
        s = "/".join(parts)
    m = re.match(r"^(?P<prefix>.+?)<(?P<idx>\d+)>$", s)
    if m:
        s = f"{m.group('prefix')}[{m.group('idx')}]"
    return s


@dataclass
class LtxAddressWindow:
    offset: int
    range_bytes: int
    offset_hex: str
    range_hex: str
    master: str = ""
    vlnv: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "offset": self.offset,
            "range_bytes": self.range_bytes,
            "offset_hex": self.offset_hex,
            "range_hex": self.range_hex,
            "master": self.master,
            "vlnv": self.vlnv,
        }


@dataclass
class LtxCoreLocation:
    user_chain: Optional[int] = None
    slave_index: Optional[int] = None
    bscan_switch_index: Optional[int] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "user_chain": self.user_chain,
            "slave_index": self.slave_index,
            "bscan_switch_index": self.bscan_switch_index,
        }


@dataclass
class LtxNetSlice:
    base_name: str
    formatted: str
    msb: Optional[int]
    lsb: Optional[int]
    width: int
    is_bus: bool
    is_const: bool = False

    def to_dict(self) -> Dict[str, Any]:
        return {
            "base_name": self.base_name,
            "formatted": self.formatted,
            "msb": self.msb,
            "lsb": self.lsb,
            "width": self.width,
            "is_bus": self.is_bus,
            "is_const": self.is_const,
        }


def coalesce_bit_nets(bit_names: Sequence[str]) -> List[LtxNetSlice]:
    """Coalesce contiguous bit-level net names into [msb:lsb] RTL bus slices."""
    normalized = [normalize_rtl_signal(n) for n in bit_names if n and n.strip()]
    if not normalized:
        return []

    parsed: List[Tuple[str, Optional[int], str]] = []
    for item in normalized:
        m = _BIT_INDEX_RE.match(item)
        if m:
            idx_str = m.group("b1") if m.group("b1") is not None else m.group("b2")
            parsed.append((m.group("base"), int(idx_str), item))
        else:
            parsed.append((item, None, item))

    slices: List[LtxNetSlice] = []
    i = 0
    n = len(parsed)
    while i < n:
        base, idx, raw = parsed[i]
        is_const = base in ("<const0>", "<const1>") or raw in ("<const0>", "<const1>")
        if idx is None:
            run_len = 1
            while is_const and (i + run_len) < n and parsed[i + run_len][0] == base and parsed[i + run_len][1] is None:
                run_len += 1
            fmt = f"{base}*{run_len}" if (is_const and run_len > 1) else raw
            slices.append(
                LtxNetSlice(
                    base_name=base,
                    formatted=fmt,
                    msb=None,
                    lsb=None,
                    width=run_len,
                    is_bus=False,
                    is_const=is_const,
                )
            )
            i += run_len
            continue

        j = i + 1
        step: Optional[int] = None
        prev_idx = idx
        while j < n:
            next_base, next_idx, _ = parsed[j]
            if next_base != base or next_idx is None:
                break
            diff = next_idx - prev_idx
            if step is None:
                if diff in (1, -1):
                    step = diff
                    prev_idx = next_idx
                    j += 1
                else:
                    break
            elif diff == step:
                prev_idx = next_idx
                j += 1
            else:
                break

        hi = max(idx, prev_idx)
        lo = min(idx, prev_idx)
        width = hi - lo + 1
        if width > 1:
            fmt = f"{base}[{hi}:{lo}]"
        else:
            fmt = f"{base}[{idx}]"
        slices.append(
            LtxNetSlice(
                base_name=base,
                formatted=fmt,
                msb=hi,
                lsb=lo,
                width=width,
                is_bus=True,
                is_const=is_const,
            )
        )
        i = j

    return slices


@dataclass
class LtxProbe:
    name: str
    core_name: str
    core_type: str
    probe_id: Optional[int]
    probe_type: str
    direction: str
    port_index: Optional[int]
    is_bus: bool
    msb: int
    lsb: int
    width: int
    is_writable: bool
    nets: List[str] = field(default_factory=list)
    net_slices: List[LtxNetSlice] = field(default_factory=list)
    raw_bit_count: int = 0

    def to_dict(self) -> Dict[str, Any]:
        return {
            "name": self.name,
            "core_name": self.core_name,
            "core_type": self.core_type,
            "probe_id": self.probe_id,
            "probe_type": self.probe_type,
            "direction": self.direction,
            "port_index": self.port_index,
            "is_bus": self.is_bus,
            "msb": self.msb,
            "lsb": self.lsb,
            "width": self.width,
            "is_writable": self.is_writable,
            "nets": list(self.nets),
            "net_slices": [s.to_dict() for s in self.net_slices],
            "raw_bit_count": self.raw_bit_count,
        }


@dataclass
class LtxDebugHub:
    name: str
    hub_type: str
    spec: str = ""
    ip_name: str = ""
    uuid: str = ""
    clk_input_freq_hz: Optional[int] = None
    core_location: Optional[LtxCoreLocation] = None
    address_info: Optional[LtxAddressWindow] = None
    available_addresses: List[LtxAddressWindow] = field(default_factory=list)

    @property
    def clk_input_freq_mhz(self) -> Optional[float]:
        if self.clk_input_freq_hz is None or self.clk_input_freq_hz <= 0:
            return None
        return round(self.clk_input_freq_hz / 1_000_000.0, 6)

    @property
    def is_memory_mapped_noc(self) -> bool:
        return self.address_info is not None or bool(self.available_addresses) or (
            "AXI_DEBUG_HUB" in self.hub_type.upper()
        )

    def to_dict(self) -> Dict[str, Any]:
        return {
            "name": self.name,
            "hub_type": self.hub_type,
            "spec": self.spec,
            "ip_name": self.ip_name,
            "uuid": self.uuid,
            "clk_input_freq_hz": self.clk_input_freq_hz,
            "clk_input_freq_mhz": self.clk_input_freq_mhz,
            "is_memory_mapped_noc": self.is_memory_mapped_noc,
            "core_location": self.core_location.to_dict() if self.core_location else None,
            "address_info": self.address_info.to_dict() if self.address_info else None,
            "available_addresses": [a.to_dict() for a in self.available_addresses],
        }


@dataclass
class LtxDebugCore:
    name: str
    core_type: str
    category: str
    spec: str = ""
    ip_name: str = ""
    master_hub: str = ""
    uuid: str = ""
    clk_input_freq_hz: Optional[int] = None
    clock_channel: str = ""
    data_depth: Optional[int] = None
    core_location: Optional[LtxCoreLocation] = None
    probes: List[LtxProbe] = field(default_factory=list)

    @property
    def probe_count(self) -> int:
        return len(self.probes)

    @property
    def total_probe_bits(self) -> int:
        return sum(p.width for p in self.probes)

    @property
    def writable_probes(self) -> List[LtxProbe]:
        return [p for p in self.probes if p.is_writable]

    @property
    def writable_probe_count(self) -> int:
        return sum(1 for p in self.probes if p.is_writable)

    @property
    def writable_nets(self) -> List[str]:
        out: List[str] = []
        for p in self.probes:
            if p.is_writable:
                for net in p.nets:
                    if net not in out:
                        out.append(net)
        return out

    def to_dict(self) -> Dict[str, Any]:
        return {
            "name": self.name,
            "core_type": self.core_type,
            "category": self.category,
            "spec": self.spec,
            "ip_name": self.ip_name,
            "master_hub": self.master_hub,
            "uuid": self.uuid,
            "clk_input_freq_hz": self.clk_input_freq_hz,
            "clock_channel": self.clock_channel,
            "data_depth": self.data_depth,
            "core_location": self.core_location.to_dict() if self.core_location else None,
            "probe_count": self.probe_count,
            "total_probe_bits": self.total_probe_bits,
            "writable_probe_count": self.writable_probe_count,
            "writable_nets": self.writable_nets,
            "probes": [p.to_dict() for p in self.probes],
        }


@dataclass
class LtxPairedImage:
    image_path: str
    image_kind: str
    file_size: int
    sha256: str
    design_name: str = ""
    part_name: str = ""
    device_name: str = ""
    architecture: str = ""
    build_datetime: str = ""
    vivado_version: str = ""
    is_compressed: Optional[bool] = None
    is_encrypted: bool = False
    idcode_hex: str = ""
    cdo_section_count: Optional[int] = None
    cdo_checksums_valid: Optional[bool] = None
    correlation_notes: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "image_path": self.image_path,
            "image_kind": self.image_kind,
            "file_size": self.file_size,
            "sha256": self.sha256,
            "design_name": self.design_name,
            "part_name": self.part_name,
            "device_name": self.device_name,
            "architecture": self.architecture,
            "build_datetime": self.build_datetime,
            "vivado_version": self.vivado_version,
            "is_compressed": self.is_compressed,
            "is_encrypted": self.is_encrypted,
            "idcode_hex": self.idcode_hex,
            "cdo_section_count": self.cdo_section_count,
            "cdo_checksums_valid": self.cdo_checksums_valid,
            "correlation_notes": list(self.correlation_notes),
        }


@dataclass
class LtxFinding:
    severity: str
    category: str
    title: str
    detail: str
    evidence: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "severity": self.severity,
            "category": self.category,
            "title": self.title,
            "detail": self.detail,
            "evidence": dict(self.evidence),
        }


class XilinxLtx:
    """Parser and security/reverse-engineering analyzer for Vivado .ltx and ChipScope .cdc files."""

    def __init__(
        self,
        *,
        path: str,
        size: int,
        sha256: str,
        format_kind: str,
        version: Optional[int],
        minor: Optional[int],
        probeset_names: List[str],
        debug_hubs: List[LtxDebugHub],
        debug_cores: List[LtxDebugCore],
        metadata: Optional[Dict[str, Any]] = None,
    ) -> None:
        self.path = path
        self.size = size
        self.sha256 = sha256
        self.format_kind = format_kind
        self.version = version
        self.minor = minor
        self.probeset_names = probeset_names
        self.debug_hubs = debug_hubs
        self.debug_cores = debug_cores
        self.metadata: Dict[str, Any] = metadata or {}
        self.paired_image: Optional[LtxPairedImage] = None
        self.findings: List[LtxFinding] = []
        self._rebuild_findings()

    # -- Constructors ---------------------------------------------------------

    @classmethod
    def from_file(
        cls,
        path: Union[str, Path],
        *,
        auto_pair: bool = False,
    ) -> "XilinxLtx":
        p = Path(path)
        if not p.is_file():
            raise XilinxLtxError(f"{p}: file does not exist")
        fsize = p.stat().st_size
        if fsize > MAX_LTX_BYTES:
            raise XilinxLtxError(f"{p}: file size {fsize} exceeds limit {MAX_LTX_BYTES}")
        data = p.read_bytes()
        inst = cls.from_bytes(data, name=str(p))
        if auto_pair:
            inst.pair_with_image()
        return inst

    @classmethod
    def from_path(
        cls,
        path: Union[str, Path],
        *,
        auto_pair: bool = False,
    ) -> "XilinxLtx":
        return cls.from_file(path, auto_pair=auto_pair)

    @classmethod
    def from_bytes(cls, data: Union[bytes, bytearray], *, name: str = "<bytes>") -> "XilinxLtx":
        if not isinstance(data, (bytes, bytearray)):
            raise XilinxLtxError(f"{name}: expected bytes or bytearray, got {type(data).__name__}")
        raw_bytes = bytes(data)
        if not raw_bytes:
            raise XilinxLtxError(f"{name}: empty debug-probe manifest")
        if len(raw_bytes) > MAX_LTX_BYTES:
            raise XilinxLtxError(f"{name}: size {len(raw_bytes)} exceeds limit {MAX_LTX_BYTES}")
        if b"\x00" in raw_bytes[:512]:
            raise XilinxLtxError(f"{name}: binary NUL bytes detected in text manifest header")

        sha256 = hashlib.sha256(raw_bytes).hexdigest()
        try:
            text = raw_bytes.decode("utf-8-sig")
        except UnicodeDecodeError:
            text = raw_bytes.decode("latin-1")

        stripped = text.lstrip()
        if not stripped:
            raise XilinxLtxError(f"{name}: whitespace-only debug-probe manifest")

        if stripped.startswith("{"):
            return _parse_vivado_json_ltx(stripped, path=name, size=len(raw_bytes), sha256=sha256)
        if stripped.startswith("<"):
            return _parse_vivado_xml_ltx(stripped, path=name, size=len(raw_bytes), sha256=sha256)
        if (
            "#ChipScope" in stripped[:256]
            or "Project.unit" in stripped
            or "SignalExport" in stripped
            or re.search(r"(?m)^(?:data|trigger)Channel<\d+>=", stripped)
        ):
            return _parse_chipscope_cdc(stripped, path=name, size=len(raw_bytes), sha256=sha256)

        raise XilinxLtxError(
            f"{name}: unrecognized debug-probe format (expected Vivado JSON/XML .ltx or ChipScope .cdc)"
        )

    @classmethod
    def from_target(
        cls,
        target: Union[str, Path],
        *,
        auto_pair: bool = True,
    ) -> Union["XilinxLtx", "LtxDirectoryReport"]:
        p = Path(target)
        if p.is_dir():
            return cls.scan_directory(p, auto_pair=auto_pair)
        if p.is_file():
            return cls.from_file(p, auto_pair=auto_pair)
        raise XilinxLtxError(f"{p}: target does not exist")

    @classmethod
    def scan_directory(
        cls,
        directory: Union[str, Path],
        *,
        auto_pair: bool = True,
    ) -> "LtxDirectoryReport":
        d = Path(directory)
        if not d.is_dir():
            raise XilinxLtxError(f"{d}: directory does not exist")
        candidates: List[Path] = []
        for ext in ("*.ltx", "*.LTX", "*.cdc", "*.CDC"):
            candidates.extend(d.rglob(ext))
        unique_paths = sorted(set(candidates))
        items: List[XilinxLtx] = []
        errors: List[Dict[str, str]] = []
        for fp in unique_paths:
            try:
                items.append(cls.from_file(fp, auto_pair=auto_pair))
            except XilinxLtxError as exc:
                errors.append({"path": str(fp), "error": str(exc)})
        return LtxDirectoryReport(directory=str(d), items=items, parse_errors=errors)

    # -- Derived properties ---------------------------------------------------

    @property
    def probes(self) -> List[LtxProbe]:
        out: List[LtxProbe] = []
        for core in self.debug_cores:
            out.extend(core.probes)
        return out

    @property
    def writable_probes(self) -> List[LtxProbe]:
        return [p for p in self.probes if p.is_writable]

    @property
    def writable_nets(self) -> List[str]:
        out: List[str] = []
        for core in self.debug_cores:
            for net in core.writable_nets:
                if net not in out:
                    out.append(net)
        return out

    @property
    def total_probe_bits(self) -> int:
        return sum(c.total_probe_bits for c in self.debug_cores)

    def clock_frequencies_hz(self) -> List[int]:
        freqs = set()
        for h in self.debug_hubs:
            if h.clk_input_freq_hz:
                freqs.add(h.clk_input_freq_hz)
        for c in self.debug_cores:
            if c.clk_input_freq_hz:
                freqs.add(c.clk_input_freq_hz)
        return sorted(freqs)

    def clock_domains(self) -> List[str]:
        domains: List[str] = []
        for hz in self.clock_frequencies_hz():
            dom = _classify_clock_domain(hz)
            if dom and dom not in domains:
                domains.append(dom)
        for c in self.debug_cores:
            if c.clock_channel:
                dom = _classify_clock_domain(None, c.clock_channel)
                if dom and dom not in domains:
                    domains.append(dom)
        return domains

    def inferred_protocols(self) -> List[str]:
        corpus_parts: List[str] = []
        for core in self.debug_cores:
            corpus_parts.append(core.name)
            for pr in core.probes:
                corpus_parts.extend(pr.nets)
        haystack = "\n".join(corpus_parts)
        matched: List[str] = []
        for proto_name, pattern in _PROTOCOL_RULES:
            if pattern.search(haystack):
                matched.append(proto_name)
        return matched

    def top_rtl_hierarchies(self, max_depth: int = 2, limit: int = 20) -> List[Dict[str, Any]]:
        counts: Dict[str, int] = {}
        for pr in self.probes:
            for s in pr.net_slices:
                if s.is_const:
                    continue
                segs = [seg for seg in s.base_name.split("/") if seg]
                if len(segs) <= 1:
                    prefix = segs[0] if segs else s.base_name
                else:
                    prefix = "/".join(segs[: min(max_depth, len(segs) - 1)])
                counts[prefix] = counts.get(prefix, 0) + s.width
        ranked = sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))[:limit]
        return [{"hierarchy": k, "probed_bits": v} for k, v in ranked]

    # -- Bitstream / PDI Pairing ----------------------------------------------

    def pair_with_image(
        self,
        image: Optional[Union[str, Path, Any]] = None,
    ) -> Optional[LtxPairedImage]:
        """Correlate this debug-probe manifest with a sibling .bit or .pdi image."""
        target_path: Optional[Path] = None
        if image is None:
            if self.path and self.path != "<bytes>":
                p = Path(self.path)
                if p.parent.is_dir():
                    for ext in (".bit", ".pdi", ".BIT", ".PDI"):
                        cand = p.with_suffix(ext)
                        if cand.is_file():
                            target_path = cand
                            break
                    if target_path is None and p.stem.endswith("_debug_nets"):
                        base_stem = p.stem[: -len("_debug_nets")]
                        for ext in (".bit", ".pdi"):
                            cand = p.with_name(base_stem + ext)
                            if cand.is_file():
                                target_path = cand
                                break
            if target_path is None:
                return None
        elif isinstance(image, (str, Path)):
            target_path = Path(image)
            if not target_path.is_file():
                raise XilinxLtxError(f"{target_path}: paired image does not exist")
        else:
            # Accept pre-parsed XilinxBitfile or VersalPdi instances
            paired = self._pair_from_object(image)
            self.paired_image = paired
            self._rebuild_findings()
            return paired

        suffix = target_path.suffix.lower()
        raw_bytes = target_path.read_bytes()
        img_sha256 = hashlib.sha256(raw_bytes).hexdigest()
        fsize = len(raw_bytes)

        if suffix == ".pdi" or raw_bytes[:4] == b"\xdd\x00\x00\x00":
            from ablation.analyzers.versal_pdi import VersalPdi

            vp = VersalPdi.from_bytes(raw_bytes, str(target_path))
            paired = self._build_versal_pairing(vp, str(target_path), fsize, img_sha256)
        else:
            from ablation.analyzers.xilinx_bitfile import XilinxBitfile

            bf = XilinxBitfile.from_raw(raw_bytes, name=str(target_path))
            paired = self._build_bitfile_pairing(bf, str(target_path), fsize, img_sha256)

        self.paired_image = paired
        self._rebuild_findings()
        return paired

    def correlate_bitstream(
        self,
        image: Optional[Union[str, Path, Any]] = None,
    ) -> Optional[LtxPairedImage]:
        """Alias for pair_with_image()."""
        return self.pair_with_image(image)

    def _pair_from_object(self, obj: Any) -> LtxPairedImage:
        cls_name = type(obj).__name__
        if cls_name == "VersalPdi":
            p_str = getattr(obj.result, "path", "<pdi>")
            raw = getattr(obj, "_data", b"")
            sha = hashlib.sha256(raw).hexdigest() if raw else ""
            return self._build_versal_pairing(obj, p_str, len(raw), sha)
        if cls_name == "XilinxBitfile":
            p_str = getattr(obj, "_path", "<bit>")
            p_obj = Path(p_str)
            raw = p_obj.read_bytes() if p_obj.is_file() else obj.bitstream_bytes()
            sha = hashlib.sha256(raw).hexdigest()
            return self._build_bitfile_pairing(obj, p_str, len(raw), sha)
        raise XilinxLtxError(f"Unsupported paired image object type: {cls_name}")

    def _build_bitfile_pairing(
        self,
        bf: Any,
        image_path: str,
        file_size: int,
        sha256: str,
    ) -> LtxPairedImage:
        design_raw = bf.design_name()
        design_tokens = [t.strip() for t in design_raw.split(";") if t.strip()]
        top_design = design_tokens[0] if design_tokens else design_raw
        vivado_ver = ""
        for tok in design_tokens[1:]:
            if tok.upper().startswith("VERSION="):
                vivado_ver = tok.split("=", 1)[1].strip()
                break
        idcode = bf.idcode_candidate()
        idcode_hex = f"0x{idcode:08X}" if idcode else ""
        notes: List[str] = []
        bscan_chains = sorted(
            {
                c.core_location.user_chain
                for c in self.debug_cores
                if c.core_location and c.core_location.user_chain is not None
            }
        )
        if bscan_chains:
            notes.append(
                f"Correlated JTAG BSCAN USER chain(s) {bscan_chains} with {bf.part_name()} bitstream ({top_design})."
            )
        if self.clock_frequencies_hz():
            mhz_list = [f"{hz / 1e6:.6f} MHz" for hz in self.clock_frequencies_hz()]
            notes.append(f"Debug hub clock domain(s): {', '.join(mhz_list)}.")
        if self.writable_probes:
            notes.append(
                f"Bitstream ships with {len(self.writable_probes)} active VIO output probe(s) driving internal nets."
            )

        return LtxPairedImage(
            image_path=image_path,
            image_kind="bit",
            file_size=file_size,
            sha256=sha256,
            design_name=top_design,
            part_name=bf.part_name(),
            device_name=bf.device_name(),
            architecture=_infer_xilinx_family_from_part(bf.part_name()),
            build_datetime=bf.build_datetime().strip(),
            vivado_version=vivado_ver,
            is_compressed=bf.is_compressed(),
            is_encrypted=False,
            idcode_hex=idcode_hex,
            correlation_notes=notes,
        )

    def _build_versal_pairing(
        self,
        vp: Any,
        image_path: str,
        file_size: int,
        sha256: str,
    ) -> LtxPairedImage:
        from ablation.analyzers.versal_pdi import CDO_CMD_MARKER, CDO_MOD_GENERIC

        res = vp.result
        cdo_secs = vp.cdo_sections()
        all_valid = bool(cdo_secs) and all(bool(s.header_checksum_valid) for s in cdo_secs)
        any_enc = any(bool(p.is_encrypted) for p in res.partitions)

        markers: List[str] = []
        for cdo in cdo_secs:
            for cmd in cdo.commands:
                if cmd.module_id == CDO_MOD_GENERIC and cmd.cmd_id == CDO_CMD_MARKER:
                    pay = vp.command_payload(cmd)
                    if len(pay) > 4:
                        txt = pay[4:].rstrip(b"\x00").decode("ascii", errors="replace").strip()
                        if txt:
                            markers.append(txt)

        design_name = ""
        arch = "versal"
        part_name = ""
        if "PMC_METADATA" in markers:
            idx = markers.index("PMC_METADATA")
            meta_tail = markers[idx + 1 : idx + 6]
            if len(meta_tail) >= 4 and "NPI" in meta_tail[0]:
                design_name = meta_tail[1]
                arch = meta_tail[2]
                part_name = meta_tail[3]
        if not part_name:
            for m in markers:
                if re.match(r"^xcv[A-Za-z0-9-]+$", m):
                    part_name = m
                    break

        notes: List[str] = []
        for hub in self.debug_hubs:
            if hub.is_memory_mapped_noc and hub.address_info:
                notes.append(
                    f"Versal AXI Debug Hub {hub.name} mapped at NoC physical address "
                    f"{hub.address_info.offset_hex} (range {hub.address_info.range_hex}) "
                    f"in {res.pdi_type} PDI ({part_name or arch})."
                )
        if not any_enc:
            notes.append(
                f"Paired Versal PDI has {len(cdo_secs)} plaintext CDO stream(s) (encrypted_partitions=0)."
            )
        if self.writable_probes:
            notes.append(
                f"Paired Versal PDI exposes {len(self.writable_probes)} runtime-writable AXIS_VIO output probe(s)."
            )

        return LtxPairedImage(
            image_path=image_path,
            image_kind="pdi",
            file_size=file_size,
            sha256=sha256,
            design_name=design_name,
            part_name=part_name,
            device_name=part_name.split("-")[0] if part_name else arch,
            architecture=arch,
            is_compressed=None,
            is_encrypted=any_enc,
            cdo_section_count=len(cdo_secs),
            cdo_checksums_valid=all_valid,
            correlation_notes=notes,
        )

    # -- Security & RE Findings -----------------------------------------------

    def _rebuild_findings(self) -> None:
        findings: List[LtxFinding] = []

        # 1. Runtime-writable VIO injection probes
        writable = self.writable_probes
        if writable:
            w_nets = self.writable_nets
            vio_cores = sorted({p.core_name for p in writable})
            total_w_bits = sum(p.width for p in writable)
            findings.append(
                LtxFinding(
                    severity="HIGH",
                    category="VIO_RUNTIME_INJECTION",
                    title=(
                        f"{len(writable)} runtime-writable VIO output probe(s) "
                        f"({total_w_bits} control bit(s)) across {len(vio_cores)} VIO core(s)"
                    ),
                    detail=(
                        "Virtual Input/Output (VIO) output probes drive internal FPGA control, reset, "
                        "or datapath signals directly over JTAG or the memory-mapped AXI Debug Hub, "
                        "allowing runtime override without reflashing the bitstream."
                    ),
                    evidence={
                        "vio_cores": vio_cores,
                        "writable_probe_count": len(writable),
                        "writable_bit_count": total_w_bits,
                        "writable_nets": w_nets[:32],
                    },
                )
            )

        # 2. Memory-mapped Versal / AXI NoC Debug Hub apertures
        for hub in self.debug_hubs:
            if hub.is_memory_mapped_noc:
                off_hex = hub.address_info.offset_hex if hub.address_info else "unknown"
                rng_hex = hub.address_info.range_hex if hub.address_info else "unknown"
                masters = [a.master for a in hub.available_addresses if a.master]
                vlnvs = [a.vlnv for a in hub.available_addresses if a.vlnv]
                findings.append(
                    LtxFinding(
                        severity="MEDIUM" if not writable else "HIGH",
                        category="NOC_DEBUG_HUB_APERTURE",
                        title=f"Memory-mapped {hub.hub_type} ({hub.name}) at NoC offset {off_hex}",
                        detail=(
                            f"AXI Debug Hub exposes a {rng_hex} physical MMIO aperture at {off_hex} "
                            f"reachable from {', '.join(masters) or 'PS/PMC NoC master'}. Software with "
                            "MMIO/UIO or /dev/mem access can enumerate and drive attached ILA/VIO cores."
                        ),
                        evidence={
                            "hub_name": hub.name,
                            "hub_type": hub.hub_type,
                            "uuid": hub.uuid,
                            "offset_hex": off_hex,
                            "range_hex": rng_hex,
                            "masters": masters,
                            "vlnvs": vlnvs,
                        },
                    )
                )

        # 3. JTAG BSCAN ILA / debug cores
        ila_cores = [c for c in self.debug_cores if c.category == "ILA"]
        if ila_cores:
            total_ila_bits = sum(c.total_probe_bits for c in ila_cores)
            bscan_chains = sorted(
                {
                    c.core_location.user_chain
                    for c in ila_cores
                    if c.core_location and c.core_location.user_chain is not None
                }
            )
            findings.append(
                LtxFinding(
                    severity="LOW",
                    category="JTAG_BSCAN_DEBUG_CORE",
                    title=(
                        f"{len(ila_cores)} embedded ILA capture core(s) tapping "
                        f"{total_ila_bits} internal signal bit(s)"
                    ),
                    detail=(
                        "Embedded Integrated Logic Analyzer (ILA) cores remain compiled into the FPGA "
                        "fabric, exposing internal state machines, link frames, and protocol buses to "
                        "JTAG BSCAN or AXI Debug Hub readout."
                    ),
                    evidence={
                        "ila_core_count": len(ila_cores),
                        "ila_core_names": [c.name for c in ila_cores[:16]],
                        "total_ila_bits": total_ila_bits,
                        "bscan_user_chains": bscan_chains,
                    },
                )
            )

        # 4. Paired unencrypted bitstream / PDI correlation
        if self.paired_image is not None:
            pi = self.paired_image
            sev = "HIGH" if (writable and not pi.is_encrypted) else "MEDIUM" if not pi.is_encrypted else "INFO"
            findings.append(
                LtxFinding(
                    severity=sev,
                    category="PAIRED_UNENCRYPTED_IMAGE",
                    title=(
                        f"Paired {pi.image_kind.upper()} image ({Path(pi.image_path).name}) "
                        f"confirmed on {pi.part_name or pi.device_name or 'target FPGA'}"
                    ),
                    detail=(
                        f"Debug-probe manifest correlates with {pi.image_kind.upper()} image "
                        f"(encrypted={pi.is_encrypted}, design={pi.design_name or 'n/a'}). "
                        + " ".join(pi.correlation_notes)
                    ).strip(),
                    evidence=pi.to_dict(),
                )
            )

        # 5. Clock domain inference
        freqs = self.clock_frequencies_hz()
        domains = self.clock_domains()
        if freqs or domains:
            findings.append(
                LtxFinding(
                    severity="INFO",
                    category="CLOCK_DOMAIN",
                    title=f"Recovered debug clock domain(s): {', '.join(domains) or str(freqs)}",
                    detail=(
                        "Debug hub frequency parameters and clock channels identify hardware "
                        "reference clocks (such as the 40.0797 MHz LHC bunch-crossing clock or "
                        "125 MHz Ethernet reference)."
                    ),
                    evidence={
                        "frequencies_hz": freqs,
                        "frequencies_mhz": [round(f / 1e6, 6) for f in freqs],
                        "domains": domains,
                    },
                )
            )

        # 6. Protocol & RTL hierarchy inference
        protos = self.inferred_protocols()
        if protos:
            findings.append(
                LtxFinding(
                    severity="INFO",
                    category="PROTOCOL_INFERENCE",
                    title=f"Inferred internal hardware protocol(s): {', '.join(protos)}",
                    detail=(
                        "Hierarchical RTL net names preserved inside the debug-probe manifest "
                        "identify internal transceiver, detector-readout, and bus subsystems."
                    ),
                    evidence={
                        "protocols": protos,
                        "top_hierarchies": self.top_rtl_hierarchies(max_depth=2, limit=8),
                    },
                )
            )

        self.findings = findings

    # -- Serialization & Summary ----------------------------------------------

    def to_dict(self) -> Dict[str, Any]:
        return {
            "path": self.path,
            "size": self.size,
            "sha256": self.sha256,
            "format_kind": self.format_kind,
            "version": self.version,
            "minor": self.minor,
            "probeset_names": list(self.probeset_names),
            "summary_counts": {
                "hub_count": len(self.debug_hubs),
                "core_count": len(self.debug_cores),
                "ila_core_count": sum(1 for c in self.debug_cores if c.category == "ILA"),
                "vio_core_count": sum(1 for c in self.debug_cores if c.category == "VIO"),
                "probe_count": len(self.probes),
                "total_probe_bits": self.total_probe_bits,
                "writable_probe_count": len(self.writable_probes),
                "writable_net_count": len(self.writable_nets),
                "finding_count": len(self.findings),
            },
            "clock_frequencies_hz": self.clock_frequencies_hz(),
            "clock_domains": self.clock_domains(),
            "inferred_protocols": self.inferred_protocols(),
            "top_rtl_hierarchies": self.top_rtl_hierarchies(max_depth=2, limit=15),
            "writable_nets": self.writable_nets,
            "debug_hubs": [h.to_dict() for h in self.debug_hubs],
            "debug_cores": [c.to_dict() for c in self.debug_cores],
            "paired_image": self.paired_image.to_dict() if self.paired_image else None,
            "metadata": dict(self.metadata),
            "findings": [f.to_dict() for f in self.findings],
        }

    def summary(self) -> str:
        ver_str = (
            f"v{self.version}.{self.minor}"
            if self.version is not None and self.minor is not None
            else (f"v{self.version}" if self.version is not None else "n/a")
        )
        lines = [
            f"XilinxLtx: {Path(self.path).name} ({self.format_kind} {ver_str}, {self.size:,} bytes)",
            f"  Hubs / Cores : {len(self.debug_hubs)} hub(s), {len(self.debug_cores)} core(s) "
            f"({len(self.probes)} probes, {self.total_probe_bits} total bits)",
        ]
        if self.writable_probes:
            lines.append(
                f"  VIO Writable : {len(self.writable_probes)} output probe(s) -> "
                f"{', '.join(self.writable_nets[:6])}"
                + (" ..." if len(self.writable_nets) > 6 else "")
            )
        freqs = self.clock_frequencies_hz()
        if freqs or self.clock_domains():
            mhz = ", ".join(f"{hz / 1e6:.6f} MHz" for hz in freqs)
            doms = ", ".join(self.clock_domains())
            lines.append(f"  Clocks       : {mhz or 'n/a'} ({doms})")
        protos = self.inferred_protocols()
        if protos:
            lines.append(f"  Protocols    : {', '.join(protos)}")
        if self.paired_image:
            pi = self.paired_image
            lines.append(
                f"  Paired Image : {Path(pi.image_path).name} [{pi.image_kind.upper()}] "
                f"part={pi.part_name or pi.device_name or 'n/a'} design={pi.design_name or 'n/a'}"
            )
        for f in self.findings:
            lines.append(f"  [{f.severity}] {f.category}: {f.title}")
        return "\n".join(lines)


@dataclass
class LtxDirectoryReport:
    """Aggregated report across a directory of .ltx and .cdc debug-probe manifests."""

    directory: str
    items: List[XilinxLtx]
    parse_errors: List[Dict[str, str]] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        fmt_counts: Dict[str, int] = {}
        protos = set()
        clocks = set()
        for item in self.items:
            fmt_counts[item.format_kind] = fmt_counts.get(item.format_kind, 0) + 1
            protos.update(item.inferred_protocols())
            clocks.update(item.clock_frequencies_hz())

        return {
            "source_type": "directory",
            "directory": self.directory,
            "summary_counts": {
                "manifest_count": len(self.items),
                "parse_error_count": len(self.parse_errors),
                "paired_image_count": sum(1 for x in self.items if x.paired_image is not None),
                "format_counts": fmt_counts,
                "total_hubs": sum(len(x.debug_hubs) for x in self.items),
                "total_cores": sum(len(x.debug_cores) for x in self.items),
                "total_probes": sum(len(x.probes) for x in self.items),
                "total_probe_bits": sum(x.total_probe_bits for x in self.items),
                "total_writable_probes": sum(len(x.writable_probes) for x in self.items),
            },
            "clock_frequencies_hz": sorted(clocks),
            "inferred_protocols": sorted(protos),
            "manifests": [x.to_dict() for x in self.items],
            "parse_errors": list(self.parse_errors),
        }

    def summary(self) -> str:
        d = self.to_dict()
        sc = d["summary_counts"]
        lines = [
            f"XilinxLtx Directory Scan: {self.directory}",
            f"  Manifests    : {sc['manifest_count']} parsed ({sc['format_counts']}), "
            f"{sc['paired_image_count']} paired with .bit/.pdi, {sc['parse_error_count']} errors",
            f"  Debug Fabric : {sc['total_hubs']} hubs, {sc['total_cores']} cores, "
            f"{sc['total_probes']} probes ({sc['total_probe_bits']} bits), "
            f"{sc['total_writable_probes']} writable VIO probes",
        ]
        if d["inferred_protocols"]:
            lines.append(f"  Protocols    : {', '.join(d['inferred_protocols'])}")
        for item in self.items[:25]:
            w_tag = f", writable={len(item.writable_probes)}" if item.writable_probes else ""
            p_tag = f", paired={Path(item.paired_image.image_path).name}" if item.paired_image else ""
            lines.append(
                f"    - {Path(item.path).name}: {item.format_kind}, "
                f"cores={len(item.debug_cores)}, probes={len(item.probes)} ({item.total_probe_bits}b){w_tag}{p_tag}"
            )
        if len(self.items) > 25:
            lines.append(f"    ... and {len(self.items) - 25} more manifest(s)")
        return "\n".join(lines)


# ---------------------------------------------------------------------------
# Format 1: Vivado JSON .ltx parser
# ---------------------------------------------------------------------------

def _parse_addr_window(obj: Dict[str, Any]) -> Optional[LtxAddressWindow]:
    if not isinstance(obj, dict):
        return None
    off = _parse_int_opt(obj.get("offset"))
    rng = _parse_int_opt(obj.get("range"))
    if off is None and rng is None:
        return None
    off_val = off if off is not None else 0
    rng_val = rng if rng is not None else 0
    off_hex = str(obj.get("offset") or f"0x{off_val:016X}")
    rng_hex = str(obj.get("range") or f"0x{rng_val:08X}")
    return LtxAddressWindow(
        offset=off_val,
        range_bytes=rng_val,
        offset_hex=off_hex,
        range_hex=rng_hex,
        master=str(obj.get("master") or ""),
        vlnv=str(obj.get("vlnv") or ""),
    )


def _parse_core_location(obj: Any) -> Optional[LtxCoreLocation]:
    if isinstance(obj, dict):
        return LtxCoreLocation(
            user_chain=_parse_int_opt(obj.get("user_chain")),
            slave_index=_parse_int_opt(obj.get("slave_index")),
            bscan_switch_index=_parse_int_opt(obj.get("bscan_switch_index")),
        )
    if isinstance(obj, str) and ":" in obj:
        parts = obj.split(":", 1)
        return LtxCoreLocation(
            user_chain=_parse_int_opt(parts[0]),
            slave_index=_parse_int_opt(parts[1]),
        )
    return None


def _extract_json_pin_nets(pin: Dict[str, Any]) -> Tuple[List[LtxNetSlice], int]:
    raw_nets = pin.get("nets")
    if not isinstance(raw_nets, list):
        return [], 0
    bit_names: List[str] = []
    slices: List[LtxNetSlice] = []
    raw_bits = 0
    for net_obj in raw_nets:
        if not isinstance(net_obj, dict):
            continue
        n_name = str(net_obj.get("name") or "").strip()
        is_bus = bool(net_obj.get("isBus"))
        subnets = net_obj.get("subnets")
        if isinstance(subnets, list) and subnets:
            sub_names = [
                str(sn.get("name") or "").strip()
                for sn in subnets
                if isinstance(sn, dict) and str(sn.get("name") or "").strip()
            ]
            raw_bits += len(sub_names)
            bit_names.extend(sub_names)
        elif n_name:
            if bit_names:
                slices.extend(coalesce_bit_nets(bit_names))
                bit_names = []
            raw_bits += 1
            norm = normalize_rtl_signal(n_name)
            m = _BIT_INDEX_RE.match(norm)
            if m:
                idx = int(m.group("b1") if m.group("b1") is not None else m.group("b2"))
                slices.append(
                    LtxNetSlice(
                        base_name=m.group("base"),
                        formatted=f"{m.group('base')}[{idx}]",
                        msb=idx,
                        lsb=idx,
                        width=1,
                        is_bus=True,
                        is_const=m.group("base") in ("<const0>", "<const1>"),
                    )
                )
            else:
                slices.append(
                    LtxNetSlice(
                        base_name=norm,
                        formatted=norm,
                        msb=None,
                        lsb=None,
                        width=1,
                        is_bus=is_bus,
                        is_const=norm in ("<const0>", "<const1>"),
                    )
                )
    if bit_names:
        slices.extend(coalesce_bit_nets(bit_names))
    return slices, raw_bits


def _parse_vivado_json_ltx(
    text: str,
    *,
    path: str,
    size: int,
    sha256: str,
) -> XilinxLtx:
    try:
        doc = json.loads(text)
    except json.JSONDecodeError as exc:
        raise XilinxLtxError(f"{path}: invalid JSON in .ltx manifest: {exc}") from exc

    if not isinstance(doc, dict) or "ltx_root" not in doc:
        raise XilinxLtxError(f"{path}: JSON object missing 'ltx_root' key")

    root = doc["ltx_root"]
    if not isinstance(root, dict):
        raise XilinxLtxError(f"{path}: 'ltx_root' must be a JSON object")

    version = _parse_int_opt(root.get("version"))
    minor = _parse_int_opt(root.get("minor"))
    ltx_data = root.get("ltx_data")
    if not isinstance(ltx_data, list):
        raise XilinxLtxError(f"{path}: 'ltx_root.ltx_data' must be a list")

    probesets: List[str] = []
    hubs: List[LtxDebugHub] = []
    cores: List[LtxDebugCore] = []

    for ps in ltx_data:
        if not isinstance(ps, dict):
            continue
        ps_name = str(ps.get("name") or "")
        if ps_name:
            probesets.append(ps_name)
        raw_cores = ps.get("debug_cores")
        if not isinstance(raw_cores, list):
            continue

        last_hub_name = ""
        last_hub_clk: Optional[int] = None
        for dc in raw_cores:
            if not isinstance(dc, dict):
                continue
            c_type = str(dc.get("type") or "").strip()
            c_name = str(dc.get("name") or "").strip()
            c_spec = str(dc.get("spec") or "").strip()
            c_ip = str(dc.get("ipName") or "").strip()
            c_uuid = str(dc.get("uuid") or "").strip()
            clk_hz = _parse_int_opt(dc.get("clk_input_freq_hz"))
            loc = _parse_core_location(dc.get("core_location"))
            cat = _classify_core_category(c_type, c_spec, c_ip)

            if c_type.upper() in _HUB_CORE_TYPES or (cat == "HUB" and not dc.get("pins")):
                addr_info = _parse_addr_window(dc.get("address_info"))
                avail_raw = dc.get("available_addresses")
                avail_list: List[LtxAddressWindow] = []
                if isinstance(avail_raw, list):
                    for av in avail_raw:
                        parsed_av = _parse_addr_window(av)
                        if parsed_av is not None:
                            avail_list.append(parsed_av)
                hubs.append(
                    LtxDebugHub(
                        name=c_name or "dbg_hub",
                        hub_type=c_type or "DEBUG_HUB",
                        spec=c_spec,
                        ip_name=c_ip,
                        uuid=c_uuid,
                        clk_input_freq_hz=clk_hz,
                        core_location=loc,
                        address_info=addr_info,
                        available_addresses=avail_list,
                    )
                )
                last_hub_name = c_name or "dbg_hub"
                if clk_hz:
                    last_hub_clk = clk_hz
                continue

            master_hub = str(dc.get("master") or last_hub_name)
            pins_raw = dc.get("pins")
            probes: List[LtxProbe] = []
            if isinstance(pins_raw, list):
                for pin in pins_raw:
                    if not isinstance(pin, dict):
                        continue
                    p_name = str(pin.get("name") or "")
                    p_id = _parse_int_opt(pin.get("id"))
                    p_type = str(pin.get("type") or "DATA").upper()
                    p_dir = str(pin.get("direction") or "IN").upper()
                    port_idx = _parse_int_opt(pin.get("portIndex"))
                    is_vec = bool(pin.get("isVector"))
                    left_idx = _parse_int_opt(pin.get("leftIndex"))
                    right_idx = _parse_int_opt(pin.get("rightIndex"))
                    slices, raw_bits = _extract_json_pin_nets(pin)

                    if left_idx is not None and right_idx is not None:
                        msb = max(left_idx, right_idx)
                        lsb = min(left_idx, right_idx)
                        width = msb - lsb + 1
                    elif raw_bits > 0:
                        msb = raw_bits - 1
                        lsb = 0
                        width = raw_bits
                    else:
                        msb = 0
                        lsb = 0
                        width = 1

                    is_bus = is_vec or width > 1 or any(s.is_bus for s in slices)
                    is_writable = (p_dir == "OUT") or ("VIO_OUTPUT" in p_type) or (
                        cat == "VIO" and p_name.lower().startswith("probe_out")
                    )
                    probes.append(
                        LtxProbe(
                            name=p_name,
                            core_name=c_name,
                            core_type=c_type,
                            probe_id=p_id,
                            probe_type=p_type,
                            direction=p_dir,
                            port_index=port_idx,
                            is_bus=is_bus,
                            msb=msb,
                            lsb=lsb,
                            width=width,
                            is_writable=is_writable,
                            nets=[s.formatted for s in slices],
                            net_slices=slices,
                            raw_bit_count=raw_bits if raw_bits > 0 else width,
                        )
                    )

            cores.append(
                LtxDebugCore(
                    name=c_name or f"core_{len(cores)}",
                    core_type=c_type or "UNKNOWN",
                    category=cat,
                    spec=c_spec,
                    ip_name=c_ip,
                    master_hub=master_hub,
                    uuid=c_uuid,
                    clk_input_freq_hz=clk_hz or last_hub_clk,
                    core_location=loc,
                    probes=probes,
                )
            )

    return XilinxLtx(
        path=path,
        size=size,
        sha256=sha256,
        format_kind="vivado_json",
        version=version,
        minor=minor,
        probeset_names=probesets,
        debug_hubs=hubs,
        debug_cores=cores,
    )


# ---------------------------------------------------------------------------
# Format 2: Vivado Legacy XML .ltx parser
# ---------------------------------------------------------------------------

def _strip_xml_ns(tag: str) -> str:
    if "}" in tag:
        return tag.split("}", 1)[1]
    return tag


def _parse_vivado_xml_ltx(
    text: str,
    *,
    path: str,
    size: int,
    sha256: str,
) -> XilinxLtx:
    upper_head = text[:4096].upper()
    if "<!DOCTYPE" in upper_head or "<!ENTITY" in upper_head:
        raise XilinxLtxError(f"{path}: XML DTD/ENTITY declarations are rejected for safety")

    try:
        root = ET.fromstring(text)
    except ET.ParseError as exc:
        raise XilinxLtxError(f"{path}: malformed XML in .ltx manifest: {exc}") from exc

    if _strip_xml_ns(root.tag) != "probeData":
        raise XilinxLtxError(f"{path}: expected <probeData> root element, got <{root.tag}>")

    version = _parse_int_opt(root.attrib.get("version"))
    minor = _parse_int_opt(root.attrib.get("minor"))
    probesets: List[str] = []
    hub_map: Dict[Tuple[Optional[int], Optional[int]], LtxDebugHub] = {}
    core_map: Dict[str, LtxDebugCore] = {}
    core_order: List[str] = []

    probe_seq = 0
    for ps_elem in root:
        if _strip_xml_ns(ps_elem.tag) != "probeset":
            continue
        ps_name = ps_elem.attrib.get("name", "")
        if ps_name:
            probesets.append(ps_name)

        for pr_elem in ps_elem:
            if _strip_xml_ns(pr_elem.tag) != "probe":
                continue
            pr_type_raw = pr_elem.attrib.get("type", "ila").strip()
            pr_bus_type = pr_elem.attrib.get("busType", "").strip()
            pr_spec = pr_elem.attrib.get("spec", "").strip()

            opts: Dict[str, str] = {}
            bit_names: List[str] = []
            for child in pr_elem:
                ctag = _strip_xml_ns(child.tag)
                if ctag == "probeOptions":
                    for opt in child:
                        if _strip_xml_ns(opt.tag) == "Option":
                            oid = opt.attrib.get("Id", "")
                            oval = opt.attrib.get("value", "")
                            if oid:
                                opts[oid] = oval
                elif ctag == "nets":
                    for net_el in child:
                        if _strip_xml_ns(net_el.tag) == "net":
                            n_val = net_el.attrib.get("name", "").strip()
                            if n_val:
                                bit_names.append(n_val)

            bscan_idx = _parse_int_opt(opts.get("BSCAN_SWITCH_INDEX"))
            loc = _parse_core_location(opts.get("CORE_LOCATION"))
            if loc is not None and bscan_idx is not None:
                loc.bscan_switch_index = bscan_idx
            clk_hz = _parse_int_opt(opts.get("HUB_CLK_INPUT_FREQ_HZ"))
            uuid = opts.get("CORE_UUID", "").strip()

            core_name = (
                opts.get("HW_ILA")
                or opts.get("HW_VIO")
                or opts.get("HW_CORE")
                or f"{pr_type_raw}_{loc.slave_index if loc and loc.slave_index is not None else 0}"
            )
            hub_key = (loc.user_chain if loc else 1, clk_hz)
            if hub_key not in hub_map:
                hub_name = f"dbg_hub_chain{hub_key[0]}" if len(hub_map) > 0 else "dbg_hub"
                hub_map[hub_key] = LtxDebugHub(
                    name=hub_name,
                    hub_type="XSDB_V2",
                    spec="labtools_xsdbm",
                    clk_input_freq_hz=clk_hz,
                    core_location=LtxCoreLocation(
                        user_chain=hub_key[0],
                        slave_index=None,
                        bscan_switch_index=bscan_idx,
                    ),
                )
            hub_obj = hub_map[hub_key]

            cat = _classify_core_category(pr_type_raw, pr_spec)
            if core_name not in core_map:
                core_type_label = pr_spec or pr_type_raw.upper()
                core_map[core_name] = LtxDebugCore(
                    name=core_name,
                    core_type=core_type_label,
                    category=cat,
                    spec=pr_spec,
                    master_hub=hub_obj.name,
                    uuid=uuid,
                    clk_input_freq_hz=clk_hz,
                    core_location=loc,
                )
                core_order.append(core_name)

            port_idx = _parse_int_opt(opts.get("PROBE_PORT"))
            bit_count = _parse_int_opt(opts.get("PROBE_PORT_BIT_COUNT"))
            port_bits_start = _parse_int_opt(opts.get("PROBE_PORT_BITS")) or 0
            slices = coalesce_bit_nets(bit_names)
            width = bit_count if (bit_count is not None and bit_count > 0) else max(1, len(bit_names))
            lsb = port_bits_start
            msb = port_bits_start + width - 1

            pr_upper = pr_type_raw.upper()
            is_writable = ("VIO_OUTPUT" in pr_upper) or (pr_upper == "OUT")
            direction = "OUT" if is_writable else "IN"
            probe_name = (
                f"probe_out{port_idx}"
                if (is_writable and port_idx is not None)
                else f"probe{port_idx}"
                if port_idx is not None
                else f"probe_{probe_seq}"
            )
            probe_seq += 1

            core_map[core_name].probes.append(
                LtxProbe(
                    name=probe_name,
                    core_name=core_name,
                    core_type=core_map[core_name].core_type,
                    probe_id=probe_seq - 1,
                    probe_type=pr_upper,
                    direction=direction,
                    port_index=port_idx,
                    is_bus=(pr_bus_type.lower() == "bus") or width > 1 or any(s.is_bus for s in slices),
                    msb=msb,
                    lsb=lsb,
                    width=width,
                    is_writable=is_writable,
                    nets=[s.formatted for s in slices],
                    net_slices=slices,
                    raw_bit_count=len(bit_names) if bit_names else width,
                )
            )

    return XilinxLtx(
        path=path,
        size=size,
        sha256=sha256,
        format_kind="vivado_xml",
        version=version,
        minor=minor,
        probeset_names=probesets,
        debug_hubs=list(hub_map.values()),
        debug_cores=[core_map[k] for k in core_order],
    )


# ---------------------------------------------------------------------------
# Format 3: ISE ChipScope .cdc parser
# ---------------------------------------------------------------------------

def _parse_chipscope_cdc(
    text: str,
    *,
    path: str,
    size: int,
    sha256: str,
) -> XilinxLtx:
    lines = text.splitlines()
    version: Optional[int] = None
    minor: Optional[int] = None
    header_comment = ""

    kv_pairs: List[Tuple[str, str]] = []
    current_section = ""

    for raw_ln in lines:
        ln = raw_ln.strip()
        if not ln:
            continue
        if ln.startswith("#"):
            if not header_comment:
                header_comment = ln.lstrip("#").strip()
                m_ver = re.search(r"Version\s+(\d+)(?:\.(\d+))?", header_comment, re.IGNORECASE)
                if m_ver:
                    version = int(m_ver.group(1))
                    minor = int(m_ver.group(2)) if m_ver.group(2) is not None else 0
            continue
        if ln.startswith("[") and ln.endswith("]"):
            current_section = ln[1:-1].strip()
            continue
        if "=" in ln:
            k, v = ln.split("=", 1)
            k = k.strip()
            v = v.strip()
            if current_section and not k.startswith(("Project.", "SignalExport.")):
                k = f"{current_section}.{k}"
            kv_pairs.append((k, v))

    if not kv_pairs:
        raise XilinxLtxError(f"{path}: ChipScope .cdc contains no key=value entries")

    bscan_chain = 1
    device_family = ""
    unit_props: Dict[int, Dict[str, str]] = {}
    unit_data: Dict[int, List[Tuple[int, str]]] = {}
    unit_trig: Dict[int, Dict[int, List[Tuple[int, str]]]] = {}
    unit_vio_in: Dict[int, List[Tuple[int, str]]] = {}
    unit_vio_out: Dict[int, List[Tuple[int, str]]] = {}

    for k, v in kv_pairs:
        if k == "Project.icon.boundaryScanChain":
            bscan_chain = _parse_int_opt(v) or 1
            continue
        if k == "Project.device.deviceFamily":
            device_family = v
            continue

        m_data = _CDC_UNIT_DATA_RE.match(k)
        if m_data:
            u = int(m_data.group("unit"))
            ch = int(m_data.group("ch"))
            if v:
                unit_data.setdefault(u, []).append((ch, v))
            continue

        m_trig = _CDC_UNIT_TRIG_RE.match(k)
        if m_trig:
            u = int(m_trig.group("unit"))
            port = int(m_trig.group("port"))
            ch = int(m_trig.group("ch"))
            if v:
                unit_trig.setdefault(u, {}).setdefault(port, []).append((ch, v))
            continue

        m_sin = _CDC_UNIT_SYNC_IN_RE.match(k) or _CDC_UNIT_ASYNC_IN_RE.match(k)
        if m_sin:
            u = int(m_sin.group("unit"))
            ch = int(m_sin.group("ch"))
            if v:
                unit_vio_in.setdefault(u, []).append((ch, v))
            continue

        m_sout = _CDC_UNIT_SYNC_OUT_RE.match(k) or _CDC_UNIT_ASYNC_OUT_RE.match(k)
        if m_sout:
            u = int(m_sout.group("unit"))
            ch = int(m_sout.group("ch"))
            if v:
                unit_vio_out.setdefault(u, []).append((ch, v))
            continue

        m_prop = _CDC_UNIT_PROP_RE.match(k)
        if m_prop:
            u = int(m_prop.group("unit"))
            unit_props.setdefault(u, {})[m_prop.group("prop")] = v
            continue

        if k in ("SignalExport.type", "SignalExport.coreType"):
            unit_props.setdefault(0, {})["type"] = v
            continue
        if k in ("SignalExport.clockChannel", "SignalExport.clock"):
            unit_props.setdefault(0, {})["clockChannel"] = v
            continue

        m_se = _CDC_SIGEXP_CH_RE.match(k)
        if m_se and v:
            kind = m_se.group("kind").lower()
            port = int(m_se.group("p1")) if m_se.group("p1") is not None else 0
            ch_str = m_se.group("c1") or m_se.group("c2") or m_se.group("c3") or "0"
            ch = int(ch_str)
            if "output" in kind:
                unit_vio_out.setdefault(0, []).append((ch, v))
            elif "input" in kind:
                unit_vio_in.setdefault(0, []).append((ch, v))
            elif "trig" in kind:
                unit_trig.setdefault(0, {}).setdefault(port, []).append((ch, v))
            else:
                unit_data.setdefault(0, []).append((ch, v))

    all_units = sorted(
        set(unit_props) | set(unit_data) | set(unit_trig) | set(unit_vio_in) | set(unit_vio_out)
    )
    if not all_units:
        raise XilinxLtxError(f"{path}: no ChipScope unit or SignalExport probe channels found")

    hub = LtxDebugHub(
        name="chipscope_icon",
        hub_type="ICON",
        spec="chipscope_icon_v1",
        core_location=LtxCoreLocation(user_chain=bscan_chain, slave_index=0),
    )

    cores: List[LtxDebugCore] = []
    for u in all_units:
        props = unit_props.get(u, {})
        u_type = props.get("type", "viopro" if (u in unit_vio_out or u in unit_vio_in) else "ilapro")
        cat = _classify_core_category(u_type)
        clk_ch = props.get("clockChannel", "")
        depth = _parse_int_opt(props.get("dataDepth"))
        data_eq_trig = props.get("dataEqualsTrigger", "").lower() == "true"
        core_name = f"unit_{u}_{u_type.lower()}"
        probes: List[LtxProbe] = []
        p_id = 0

        if u in unit_data:
            ordered = [sig for _, sig in sorted(unit_data[u], key=lambda x: x[0])]
            slices = coalesce_bit_nets(ordered)
            p_type = "DATA_TRIGGER" if data_eq_trig else "DATA"
            for idx_s, sl in enumerate(slices):
                probes.append(
                    LtxProbe(
                        name=f"data_probe{idx_s}",
                        core_name=core_name,
                        core_type=u_type.upper(),
                        probe_id=p_id,
                        probe_type=p_type,
                        direction="IN",
                        port_index=idx_s,
                        is_bus=sl.is_bus or sl.width > 1,
                        msb=sl.msb if sl.msb is not None else (sl.width - 1),
                        lsb=sl.lsb if sl.lsb is not None else 0,
                        width=sl.width,
                        is_writable=False,
                        nets=[sl.formatted],
                        net_slices=[sl],
                        raw_bit_count=sl.width,
                    )
                )
                p_id += 1

        if u in unit_trig and (not data_eq_trig or u not in unit_data):
            for t_port in sorted(unit_trig[u]):
                t_ordered = [sig for _, sig in sorted(unit_trig[u][t_port], key=lambda x: x[0])]
                t_slices = coalesce_bit_nets(t_ordered)
                for idx_s, sl in enumerate(t_slices):
                    probes.append(
                        LtxProbe(
                            name=f"trig{t_port}_probe{idx_s}",
                            core_name=core_name,
                            core_type=u_type.upper(),
                            probe_id=p_id,
                            probe_type="TRIGGER",
                            direction="IN",
                            port_index=t_port,
                            is_bus=sl.is_bus or sl.width > 1,
                            msb=sl.msb if sl.msb is not None else (sl.width - 1),
                            lsb=sl.lsb if sl.lsb is not None else 0,
                            width=sl.width,
                            is_writable=False,
                            nets=[sl.formatted],
                            net_slices=[sl],
                            raw_bit_count=sl.width,
                        )
                    )
                    p_id += 1

        if u in unit_vio_in:
            vin_ordered = [sig for _, sig in sorted(unit_vio_in[u], key=lambda x: x[0])]
            for idx_s, sl in enumerate(coalesce_bit_nets(vin_ordered)):
                probes.append(
                    LtxProbe(
                        name=f"vio_in{idx_s}",
                        core_name=core_name,
                        core_type=u_type.upper(),
                        probe_id=p_id,
                        probe_type="VIO_INPUT",
                        direction="IN",
                        port_index=idx_s,
                        is_bus=sl.is_bus or sl.width > 1,
                        msb=sl.msb if sl.msb is not None else (sl.width - 1),
                        lsb=sl.lsb if sl.lsb is not None else 0,
                        width=sl.width,
                        is_writable=False,
                        nets=[sl.formatted],
                        net_slices=[sl],
                        raw_bit_count=sl.width,
                    )
                )
                p_id += 1

        if u in unit_vio_out:
            vout_ordered = [sig for _, sig in sorted(unit_vio_out[u], key=lambda x: x[0])]
            for idx_s, sl in enumerate(coalesce_bit_nets(vout_ordered)):
                probes.append(
                    LtxProbe(
                        name=f"vio_out{idx_s}",
                        core_name=core_name,
                        core_type=u_type.upper(),
                        probe_id=p_id,
                        probe_type="VIO_OUTPUT",
                        direction="OUT",
                        port_index=idx_s,
                        is_bus=sl.is_bus or sl.width > 1,
                        msb=sl.msb if sl.msb is not None else (sl.width - 1),
                        lsb=sl.lsb if sl.lsb is not None else 0,
                        width=sl.width,
                        is_writable=True,
                        nets=[sl.formatted],
                        net_slices=[sl],
                        raw_bit_count=sl.width,
                    )
                )
                p_id += 1

        cores.append(
            LtxDebugCore(
                name=core_name,
                core_type=u_type.upper(),
                category=cat,
                spec="chipscope_pro",
                master_hub=hub.name,
                clock_channel=clk_ch,
                data_depth=depth,
                core_location=LtxCoreLocation(user_chain=bscan_chain, slave_index=u),
                probes=probes,
            )
        )

    meta: Dict[str, Any] = {"boundary_scan_chain": bscan_chain}
    if header_comment:
        meta["header_comment"] = header_comment
    if device_family:
        meta["device_family_code"] = device_family

    return XilinxLtx(
        path=path,
        size=size,
        sha256=sha256,
        format_kind="chipscope_cdc",
        version=version,
        minor=minor,
        probeset_names=["CHIPSCOPE_CDC"],
        debug_hubs=[hub],
        debug_cores=cores,
        metadata=meta,
    )


def _infer_xilinx_family_from_part(part: str) -> str:
    p = part.lower().strip()
    if p.startswith("xc"):
        p = p[2:]
    if p.startswith(("7k", "k7")):
        return "kintex7"
    if p.startswith(("7a", "a7")):
        return "artix7"
    if p.startswith(("7v", "v7")):
        return "virtex7"
    if p.startswith("7z"):
        return "zynq7000"
    if p.startswith("ku"):
        return "kintex_ultrascale"
    if p.startswith("vu"):
        return "virtex_ultrascale"
    if p.startswith("zu"):
        return "zynq_ultrascale_plus"
    if p.startswith(("vp", "vm", "vc", "ve")):
        return "versal"
    if p.startswith("6s"):
        return "spartan6"
    if p.startswith("3s"):
        return "spartan3"
    if p.startswith("2s"):
        return "spartan2"
    if p.startswith("4v"):
        return "virtex4"
    if p.startswith("5v"):
        return "virtex5"
    if p.startswith("2vp"):
        return "virtex2pro"
    return "xilinx_fpga"
