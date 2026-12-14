"""Pure-stdlib 4-layer Xilinx/AMD Zynq, ZynqMP, and Versal AXI memory-map and UIO correlator.

Fuses four hardware/firmware specification layers without external dependencies:
  1. Vivado Block Design (.bd) manifests in JSON and legacy XML dialects
  2. Vivado IPI Block-Design Tcl scripts (.tcl: create_bd_cell, assign_bd_address, create_bd_addr_seg)
  3. IEEE 1685 IP-XACT (component.xml) memory maps and VHDL/Verilog AXI-Lite register packages
  4. Linux Device-Tree (.dtb / .dtbo) generic-uio and amba_pl MMIO overlays + userland ELF consumers
"""

from __future__ import annotations

import hashlib
import io
import json
import os
import posixpath
import re
import tarfile
import xml.etree.ElementTree as ET
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, BinaryIO, Dict, Iterable, List, Optional, Sequence, Set, Tuple, Union

from ablation.analyzers.hw_bus_mapper import HwBusMapper
from ablation.analyzers.uboot_fit import UBootFitError, _FdtNode, _parse_fdt_tree

MAX_AXI_FILE_BYTES = 128 * 1024 * 1024
MAX_TAR_MEMBER_BYTES = 64 * 1024 * 1024

_FORBIDDEN_ARCHIVE_SUBSTRS = (
    "etc/shadow",
    ".ssh/",
    ".bash_history",
    ".esmtp_queue/",
    "private_keys/",
)

_ROOTFS_TOP_DIRS = frozenset(
    {"etc", "usr", "bin", "sbin", "lib", "lib64", "opt", "var", "boot", "root", "home"}
)

_SIZE_UNITS: Dict[str, int] = {
    "": 1,
    "B": 1,
    "K": 1024,
    "KB": 1024,
    "KIB": 1024,
    "M": 1024 ** 2,
    "MB": 1024 ** 2,
    "MIB": 1024 ** 2,
    "G": 1024 ** 3,
    "GB": 1024 ** 3,
    "GIB": 1024 ** 3,
    "T": 1024 ** 4,
    "TB": 1024 ** 4,
    "TIB": 1024 ** 4,
}

_LIBUIO_API_SYMS = frozenset(
    {
        "uio_find_by_uio_name",
        "uio_find_by_uio_num",
        "uio_find_devices",
        "uio_open",
        "uio_close",
        "uio_read32",
        "uio_write32",
        "uio_read16",
        "uio_write16",
        "uio_read8",
        "uio_write8",
        "uio_enable_irq",
        "uio_disable_irq",
        "uio_irqwait_timeout",
        "uio_get_mem_addr",
        "uio_get_mem_size",
        "uio_get_name",
        "uio_get_devname",
    }
)


class XilinxAxiError(ValueError):
    """Raised when a Xilinx AXI block design, Tcl, IP-XACT, HDL, or DTBO input is malformed."""


# -- Helpers ------------------------------------------------------------------


def parse_axi_int(raw: Union[str, int, None]) -> Optional[int]:
    """Parse hex, binary, decimal, or unit-suffixed integers (e.g. '0x00A00C0000', '64K', '1T')."""
    if raw is None:
        return None
    if isinstance(raw, int):
        return raw
    s_raw = str(raw).strip()
    m_vhdl_hex = re.match(r'^([xXbB])"([0-9a-fA-F_]+)"$', s_raw)
    if m_vhdl_hex:
        base = 16 if m_vhdl_hex.group(1).lower() == "x" else 2
        try:
            return int(m_vhdl_hex.group(2).replace("_", ""), base)
        except ValueError:
            return None
    s = s_raw.strip('"').strip("'").replace("_", "")
    if not s:
        return None
    low = s.lower()
    if low.startswith("0x"):
        try:
            return int(low, 16)
        except ValueError:
            return None
    if low.startswith("0b"):
        try:
            return int(low, 2)
        except ValueError:
            return None
    # Verilog literal: 32'hA0000000, 8'd16, 4'b1010
    m_vlog = re.match(r"^(?:\d+)?'([hdbHDB])([0-9a-fA-F]+)$", s)
    if m_vlog:
        base_ch = m_vlog.group(1).lower()
        base = 16 if base_ch == "h" else (2 if base_ch == "b" else 10)
        try:
            return int(m_vlog.group(2), base)
        except ValueError:
            return None
    # VHDL hex/bin literal: x"A0000000" or 16#12345#
    m_vhdl_hex = re.match(r'^[xX]"([0-9a-fA-F]+)"$', s)
    if m_vhdl_hex:
        return int(m_vhdl_hex.group(1), 16)
    m_vhdl_based = re.match(r"^(\d+)#([0-9a-fA-F]+)#$", s)
    if m_vhdl_based:
        base = int(m_vhdl_based.group(1))
        if 2 <= base <= 16:
            try:
                return int(m_vhdl_based.group(2), base)
            except ValueError:
                return None
    # Unit suffix: 16K, 64KB, 2M, 1G, 1T
    m_unit = re.match(r"^(\d+)\s*([a-zA-Z]{0,3})$", s)
    if m_unit:
        num = int(m_unit.group(1))
        unit = m_unit.group(2).upper()
        if unit in _SIZE_UNITS:
            return num * _SIZE_UNITS[unit]
    try:
        return int(s, 0)
    except ValueError:
        return None


def split_vlnv(vlnv: Optional[str]) -> Tuple[str, str, str, str]:
    """Split 'vendor:library:name:version' into a 4-tuple."""
    if not vlnv:
        return ("", "", "", "")
    parts = vlnv.strip().split(":")
    while len(parts) < 4:
        parts.append("")
    return (parts[0], parts[1], parts[2], parts[3])


def classify_zynq_aperture(addr: int) -> str:
    """Classify a physical AXI base address into Zynq-7000, ZynqMP, or Versal regions."""
    if 0x4000_0000 <= addr < 0x8000_0000:
        return "Zynq7000_M_AXI_GP0"
    if 0x8000_0000 <= addr < 0x9000_0000:
        return "ZynqMP_M_AXI_HPM0_LPD"
    if 0xA000_0000 <= addr < 0xB000_0000:
        return "ZynqMP_M_AXI_HPM0_FPD"
    if 0xB000_0000 <= addr < 0xC000_0000:
        return "ZynqMP_M_AXI_HPM1_FPD"
    if 0x0004_0000_0000 <= addr < 0x0005_0000_0000:
        return "ZynqMP_M_AXI_HPM0_FPD_HIGH"
    if 0x0005_0000_0000 <= addr < 0x0006_0000_0000:
        return "ZynqMP_M_AXI_HPM1_FPD_HIGH"
    if addr >= 0x0200_0000_0000:
        return "Versal_NoC_MMIO"
    return "AXI_MMIO"


def _check_text_payload(raw: bytes, label: str, max_bytes: int = MAX_AXI_FILE_BYTES) -> str:
    if len(raw) > max_bytes:
        raise XilinxAxiError(f"{label} exceeds maximum size ({len(raw)} > {max_bytes} bytes)")
    if b"\x00" in raw[:4096]:
        raise XilinxAxiError(f"{label} contains binary NUL bytes where text was expected")
    return raw.decode("utf-8", errors="replace")


def _safe_parse_xml(xml_text: str, label: str) -> ET.Element:
    head_upper = xml_text[:8192].upper()
    if "<!DOCTYPE" in head_upper or "<!ENTITY" in head_upper:
        raise XilinxAxiError(f"{label} rejected: XML DOCTYPE/ENTITY declarations are forbidden")
    try:
        return ET.fromstring(xml_text)
    except ET.ParseError as exc:
        raise XilinxAxiError(f"{label} malformed XML: {exc}") from exc


def _local_tag(tag: str) -> str:
    return tag.rsplit("}", 1)[-1] if "}" in tag else tag


def _norm_stem(name: str) -> str:
    """Normalize an IP or instance stem by stripping trailing _<digits> instance indices."""
    base = name.split("@", 1)[0].strip("/")
    return re.sub(r"_\d+$", "", base).lower()


# -- Dataclasses --------------------------------------------------------------


@dataclass
class AxiBitField:
    name: str
    bit_offset: int
    bit_width: int
    access: str = "rw"
    reset_value: Optional[int] = None
    description: str = ""


@dataclass
class AxiRegister:
    name: str
    offset: int
    width: int = 32
    access: str = "rw"
    reset_value: Optional[int] = None
    description: str = ""
    fields: List[AxiBitField] = field(default_factory=list)


@dataclass
class AxiRegisterMap:
    name: str
    source_path: str
    source_kind: str  # ipxact | vhdl | verilog
    vlnv: Optional[str] = None
    revision: Optional[int] = None
    default_baseaddr: Optional[int] = None
    range_bytes: Optional[int] = None
    data_width: int = 32
    registers: List[AxiRegister] = field(default_factory=list)


@dataclass
class AxiIpCell:
    name: str
    vlnv: str
    vendor: str
    library: str
    ip_name: str
    version: str
    parameters: Dict[str, str] = field(default_factory=dict)
    baseaddr_const: Optional[int] = None
    irq_port: Optional[str] = None
    gic_spi: Optional[int] = None


@dataclass
class AxiInterconnect:
    name: str
    vlnv: str
    num_si: int
    num_mi: int
    slave_ports: Dict[str, str] = field(default_factory=dict)
    master_ports: Dict[str, str] = field(default_factory=dict)


@dataclass
class AxiAddressSegment:
    name: str
    master: str
    address_space: str
    slave_instance: str
    slave_interface: str
    address_block: str
    base_address: int
    size: int
    high_address: int
    aperture_region: str
    source_file: str = ""
    slave_vlnv: Optional[str] = None
    interconnect_port: Optional[str] = None
    gic_spi: Optional[int] = None
    register_map_name: Optional[str] = None


@dataclass
class DtboUioNode:
    node_name: str
    uio_name: str
    symbol_label: Optional[str]
    fdt_path: str
    fragment_name: str
    target_symbol: Optional[str]
    compatible: List[str]
    base_address: int
    size: int
    high_address: int
    irq_type: Optional[int] = None
    irq_spi: Optional[int] = None
    irq_flags: Optional[int] = None
    interrupt_names: List[str] = field(default_factory=list)
    clock_names: List[str] = field(default_factory=list)
    phandle: Optional[int] = None


@dataclass
class UioBinaryConsumer:
    binary: str
    arch: str
    uses_libuio: bool
    libuio_apis: List[str] = field(default_factory=list)
    uio_devices: List[str] = field(default_factory=list)
    matched_uio_names: List[str] = field(default_factory=list)
    mmap_count: int = 0
    ioctl_count: int = 0
    ic_hints: List[str] = field(default_factory=list)


@dataclass
class AxiDtboMatch:
    status: str  # EXACT_MATCH | RENAMED_INSTANCE_MATCH | SIZE_MISMATCH
    base_address: int
    dtbo_size: int
    axi_size: int
    dtbo_uio_name: str
    axi_slave_instance: str
    slave_vlnv: Optional[str]
    interconnect_port: Optional[str]
    dtbo_irq_spi: Optional[int]
    bd_gic_spi: Optional[int]
    irq_matches: Optional[bool]
    register_map_name: Optional[str]
    register_count: int
    consumer_binaries: List[str] = field(default_factory=list)


@dataclass
class DtboAxiCorrelation:
    dtbo_path: str
    dtbo_size: int
    dtbo_sha256: str
    firmware_name: Optional[str]
    fabric_clk_hz: Optional[int]
    fragment_count: int
    symbol_count: int
    fixup_targets: List[str]
    uio_nodes: List[DtboUioNode] = field(default_factory=list)
    matches: List[AxiDtboMatch] = field(default_factory=list)
    unmapped_axi_segments: List[str] = field(default_factory=list)
    unmapped_dtbo_nodes: List[str] = field(default_factory=list)
    overlapping_apertures: List[Dict[str, Any]] = field(default_factory=list)
    binary_consumers: List[UioBinaryConsumer] = field(default_factory=list)


# -- FDT helpers for Layer 4 --------------------------------------------------


def _fdt_str(node: _FdtNode, key: str) -> Optional[str]:
    raw = node.props.get(key)
    if not raw:
        return None
    part = raw.split(b"\x00", 1)[0]
    return part.decode("utf-8", errors="replace")


def _fdt_str_list(node: _FdtNode, key: str) -> List[str]:
    raw = node.props.get(key)
    if not raw:
        return []
    parts = raw.rstrip(b"\x00").split(b"\x00")
    return [p.decode("utf-8", errors="replace") for p in parts if p]


def _fdt_u32_list(node: _FdtNode, key: str) -> List[int]:
    raw = node.props.get(key)
    if not raw or len(raw) < 4:
        return []
    n = len(raw) // 4
    return [int.from_bytes(raw[i * 4 : (i + 1) * 4], "big") for i in range(n)]


def _fdt_uint(node: _FdtNode, key: str) -> Optional[int]:
    vals = _fdt_u32_list(node, key)
    return vals[0] if vals else None


def _decode_fdt_regs(raw: Optional[bytes], addr_cells: int, size_cells: int) -> List[Tuple[int, int]]:
    if not raw or addr_cells <= 0 or size_cells <= 0:
        return []
    stride = (addr_cells + size_cells) * 4
    if stride <= 0 or len(raw) < stride:
        return []
    out: List[Tuple[int, int]] = []
    for off in range(0, len(raw) - stride + 1, stride):
        addr = 0
        for i in range(addr_cells):
            cell = int.from_bytes(raw[off + i * 4 : off + (i + 1) * 4], "big")
            addr = (addr << 32) | cell
        size = 0
        s_off = off + addr_cells * 4
        for i in range(size_cells):
            cell = int.from_bytes(raw[s_off + i * 4 : s_off + (i + 1) * 4], "big")
            size = (size << 32) | cell
        out.append((addr, size))
    return out


# -- Main Analyzer ------------------------------------------------------------


@dataclass
class XilinxAxiDesign:
    """Unified 4-layer Xilinx AXI memory-map, IP-XACT/HDL register, and DTBO UIO analyzer."""

    source_path: str
    source_format: str  # bd_json | bd_xml | bd_tcl | ipxact | hdl_regs | directory | tar
    design_name: str = ""
    device: str = ""
    board_part: str = ""
    tool_version: str = ""
    boundary_crc: str = ""
    pl_clock_mhz: Optional[float] = None
    cells: List[AxiIpCell] = field(default_factory=list)
    interconnects: List[AxiInterconnect] = field(default_factory=list)
    segments: List[AxiAddressSegment] = field(default_factory=list)
    register_maps: List[AxiRegisterMap] = field(default_factory=list)
    clock_nets: Dict[str, List[str]] = field(default_factory=dict)
    reset_nets: Dict[str, List[str]] = field(default_factory=dict)
    irq_nets: Dict[str, List[str]] = field(default_factory=dict)
    dtbo_correlation: Optional[DtboAxiCorrelation] = None
    sub_designs: List[Dict[str, Any]] = field(default_factory=list)
    findings: List[Dict[str, str]] = field(default_factory=list)

    # -- Constructors ---------------------------------------------------------

    @classmethod
    def from_file(
        cls,
        path: Union[str, Path],
        dtbo: Optional[Union[str, Path, bytes]] = None,
        binaries: Optional[Sequence[Union[str, Path]]] = None,
    ) -> "XilinxAxiDesign":
        p = Path(path)
        if p.is_dir():
            return cls.from_dir(p, dtbo=dtbo, binaries=binaries)
        if not p.exists():
            raise XilinxAxiError(f"File not found: {p}")
        low_name = p.name.lower()
        if low_name.endswith((".tar", ".tar.gz", ".tgz", ".tar.bz2", ".tar.xz")):
            return cls.from_tar(p, dtbo=dtbo, binaries=binaries)
        raw = p.read_bytes()
        if len(raw) > MAX_AXI_FILE_BYTES:
            raise XilinxAxiError(f"{p} exceeds maximum size ({len(raw)} > {MAX_AXI_FILE_BYTES} bytes)")

        if raw[:4] == b"\xd0\x0d\xfe\xed" or low_name.endswith((".dtbo", ".dtb")):
            design = cls(
                source_path=str(p),
                source_format="dtbo",
                design_name=p.stem,
            )
            design.correlate_dtbo(raw, dtbo_name=str(p), binaries=binaries)
            return design

        if low_name.endswith(".bd"):
            stripped = raw.lstrip()
            if stripped.startswith(b"{"):
                design = cls.from_bd_json(raw, name=str(p))
            elif stripped.startswith(b"<"):
                design = cls.from_bd_xml(raw, name=str(p))
            else:
                raise XilinxAxiError(f"Unsupported .bd format in {p} (expected JSON or XML)")
        elif low_name.endswith(".tcl"):
            design = cls.from_bd_tcl(raw, name=str(p))
        elif low_name.endswith(".xml"):
            design = cls.from_ipxact(raw, name=str(p))
        elif low_name.endswith((".vhd", ".vhdl", ".v", ".sv", ".vh", ".svh")):
            design = cls.from_hdl_regs(raw, name=str(p))
        else:
            stripped = raw.lstrip()
            if stripped.startswith(b"{"):
                design = cls.from_bd_json(raw, name=str(p))
            elif stripped.startswith(b"<"):
                txt_head = raw[:4096].decode("utf-8", errors="replace")
                if "memoryMaps" in txt_head or "component" in txt_head:
                    design = cls.from_ipxact(raw, name=str(p))
                else:
                    design = cls.from_bd_xml(raw, name=str(p))
            else:
                raise XilinxAxiError(f"Unrecognized Xilinx AXI file format: {p}")

        if dtbo is not None:
            design.correlate_dtbo(dtbo, binaries=binaries)
        elif binaries:
            design.correlate_binaries(binaries)
        return design

    @classmethod
    def from_bd_json(
        cls,
        source: Union[str, Path, bytes, Dict[str, Any]],
        name: str = "<bd_json>",
    ) -> "XilinxAxiDesign":
        if isinstance(source, Path) or (isinstance(source, str) and not source.lstrip().startswith("{") and os.path.exists(source)):
            p = Path(source)
            name = str(p)
            text = _check_text_payload(p.read_bytes(), name)
            doc = cls._parse_json_obj(text, name)
        elif isinstance(source, bytes):
            text = _check_text_payload(source, name)
            doc = cls._parse_json_obj(text, name)
        elif isinstance(source, str):
            doc = cls._parse_json_obj(source, name)
        elif isinstance(source, dict):
            doc = source
        else:
            raise XilinxAxiError(f"Unsupported BD JSON input type: {type(source).__name__}")

        if "design" not in doc or not isinstance(doc["design"], dict):
            raise XilinxAxiError(f"{name}: missing top-level 'design' object in Vivado .bd JSON")

        d = doc["design"]
        info = d.get("design_info") if isinstance(d.get("design_info"), dict) else {}
        design_name = str(info.get("name") or Path(name).stem)
        device = str(info.get("device") or "")
        tool_version = str(info.get("tool_version") or "")
        boundary_crc = str(info.get("boundary_crc") or "")

        comps_raw = d.get("components") if isinstance(d.get("components"), dict) else {}
        cells_by_name: Dict[str, AxiIpCell] = {}
        pl_clock_mhz: Optional[float] = None

        for cname, cobj in sorted(comps_raw.items()):
            if not isinstance(cobj, dict):
                continue
            vlnv = str(cobj.get("vlnv") or "")
            vendor, lib, ip_name, ver = split_vlnv(vlnv)
            params: Dict[str, str] = {}
            raw_params = cobj.get("parameters")
            if isinstance(raw_params, dict):
                for pk, pv in raw_params.items():
                    if isinstance(pv, dict):
                        val = pv.get("value")
                    else:
                        val = pv
                    if val is not None:
                        params[str(pk)] = str(val)
            if ip_name in ("zynq_ultra_ps_e", "processing_system7", "versal_cips") and pl_clock_mhz is None:
                for freq_key in (
                    "PSU__CRL_APB__PL0_REF_CTRL__ACT_FREQMHZ",
                    "PSU__CRL_APB__PL0_REF_CTRL__FREQMHZ",
                    "PCW_FPGA0_PERIPHERAL_FREQMHZ",
                ):
                    if freq_key in params:
                        try:
                            pl_clock_mhz = float(params[freq_key])
                            break
                        except ValueError:
                            pass
            bconst: Optional[int] = None
            if "BASEADDR" in params:
                bconst = parse_axi_int(params["BASEADDR"])
            elif "C_BASEADDR" in params:
                bconst = parse_axi_int(params["C_BASEADDR"])
            cells_by_name[cname] = AxiIpCell(
                name=cname,
                vlnv=vlnv,
                vendor=vendor,
                library=lib,
                ip_name=ip_name,
                version=ver,
                parameters=params,
                baseaddr_const=bconst,
            )

        # Interface nets (AXI interconnect master/slave topology)
        intf_raw = d.get("interface_nets") if isinstance(d.get("interface_nets"), dict) else {}
        interconnects = cls._extract_interconnects(cells_by_name, intf_raw)
        slave_to_ic_port: Dict[str, str] = {}
        for ic in interconnects:
            for mport, target in ic.master_ports.items():
                slave_inst = target.split("/", 1)[0]
                slave_to_ic_port[slave_inst] = f"{ic.name}/{mport}"

        # Scalar nets: clocks, resets, xlconstant->BASEADDR, xlconcat->pl_ps_irq
        nets_raw = d.get("nets") if isinstance(d.get("nets"), dict) else {}
        net_ports_map: Dict[str, List[str]] = {}
        for nname, nobj in sorted(nets_raw.items()):
            if isinstance(nobj, dict) and isinstance(nobj.get("ports"), list):
                net_ports_map[nname] = [str(p) for p in nobj["ports"]]

        clock_nets, reset_nets, irq_nets = cls._wire_scalar_nets(cells_by_name, net_ports_map)

        # Addressing segments
        segments: List[AxiAddressSegment] = []
        addr_raw = d.get("addressing") if isinstance(d.get("addressing"), dict) else {}
        for master_path, mobj in sorted(addr_raw.items()):
            if not isinstance(mobj, dict):
                continue
            master_name = master_path.strip("/")
            aspaces = mobj.get("address_spaces") if isinstance(mobj.get("address_spaces"), dict) else {}
            for aspace_name, asobj in sorted(aspaces.items()):
                if not isinstance(asobj, dict):
                    continue
                segs_raw = asobj.get("segments") if isinstance(asobj.get("segments"), dict) else {}
                for seg_name, sobj in sorted(segs_raw.items()):
                    if not isinstance(sobj, dict):
                        continue
                    ablock_path = str(sobj.get("address_block") or "").strip("/")
                    aparts = ablock_path.split("/")
                    slave_inst = aparts[0] if len(aparts) >= 1 else ""
                    slave_iface = aparts[1] if len(aparts) >= 2 else ""
                    ablock = aparts[2] if len(aparts) >= 3 else ""
                    base_val = parse_axi_int(sobj.get("offset"))
                    size_val = parse_axi_int(sobj.get("range"))
                    if base_val is None or size_val is None or size_val <= 0:
                        continue
                    cell = cells_by_name.get(slave_inst)
                    segments.append(
                        AxiAddressSegment(
                            name=seg_name,
                            master=master_name,
                            address_space=aspace_name,
                            slave_instance=slave_inst,
                            slave_interface=slave_iface,
                            address_block=ablock,
                            base_address=base_val,
                            size=size_val,
                            high_address=base_val + size_val - 1,
                            aperture_region=classify_zynq_aperture(base_val),
                            source_file=name,
                            slave_vlnv=cell.vlnv if cell else None,
                            interconnect_port=slave_to_ic_port.get(slave_inst),
                            gic_spi=cell.gic_spi if cell else None,
                        )
                    )

        segments.sort(key=lambda s: (s.base_address, s.slave_instance))
        design = cls(
            source_path=name,
            source_format="bd_json",
            design_name=design_name,
            device=device,
            tool_version=tool_version,
            boundary_crc=boundary_crc,
            pl_clock_mhz=pl_clock_mhz,
            cells=list(cells_by_name.values()),
            interconnects=interconnects,
            segments=segments,
            clock_nets=clock_nets,
            reset_nets=reset_nets,
            irq_nets=irq_nets,
        )
        design._finalize_design_findings()
        return design

    @classmethod
    def from_bd_xml(
        cls,
        source: Union[str, Path, bytes],
        name: str = "<bd_xml>",
    ) -> "XilinxAxiDesign":
        if isinstance(source, Path) or (isinstance(source, str) and not source.lstrip().startswith("<") and os.path.exists(source)):
            p = Path(source)
            name = str(p)
            xml_text = _check_text_payload(p.read_bytes(), name)
        elif isinstance(source, bytes):
            xml_text = _check_text_payload(source, name)
        elif isinstance(source, str):
            xml_text = source
        else:
            raise XilinxAxiError(f"Unsupported BD XML input type: {type(source).__name__}")

        root = _safe_parse_xml(xml_text, name)
        design_name = Path(name).stem
        device = ""
        tool_version = ""
        boundary_crc = ""
        cells_by_name: Dict[str, AxiIpCell] = {}
        segments: List[AxiAddressSegment] = []

        for el in root.iter():
            tag = _local_tag(el.tag)
            if tag == "design_info":
                design_name = el.attrib.get("name") or design_name
                device = el.attrib.get("device") or device
                tool_version = el.attrib.get("tool_version") or tool_version
                boundary_crc = el.attrib.get("boundary_crc") or boundary_crc
                for ch in el:
                    ctag = _local_tag(ch.tag)
                    txt = (ch.text or "").strip()
                    if ctag == "name" and txt:
                        design_name = txt
                    elif ctag == "device" and txt:
                        device = txt
                    elif ctag == "tool_version" and txt:
                        tool_version = txt
                    elif ctag == "boundary_crc" and txt:
                        boundary_crc = txt
            elif tag in ("componentInstance", "component"):
                cname = el.attrib.get("instanceName") or el.attrib.get("name") or ""
                vlnv = el.attrib.get("vlnv") or ""
                params: Dict[str, str] = {}
                for ch in el.iter():
                    ctag = _local_tag(ch.tag)
                    if ctag == "instanceName" and ch.text and not cname:
                        cname = ch.text.strip()
                    elif ctag == "componentRef" and not vlnv:
                        ven = ch.attrib.get("vendor") or ""
                        lib = ch.attrib.get("library") or ""
                        nm = ch.attrib.get("name") or ""
                        ver = ch.attrib.get("version") or ""
                        if nm:
                            vlnv = f"{ven}:{lib}:{nm}:{ver}"
                    elif ctag in ("configurableElementValue", "parameter"):
                        pk = next(
                            (v for k, v in ch.attrib.items() if k.endswith(("referenceId", "name"))),
                            "",
                        )
                        pv = ch.attrib.get("value") or (ch.text or "").strip()
                        if pk and pv:
                            params[pk] = pv
                if cname and vlnv:
                    ven, lib, ipn, ver = split_vlnv(vlnv)
                    cells_by_name[cname] = AxiIpCell(
                        name=cname,
                        vlnv=vlnv,
                        vendor=ven,
                        library=lib,
                        ip_name=ipn,
                        version=ver,
                        parameters=params,
                    )
            elif tag == "segment":
                seg_name = el.attrib.get("name") or ""
                ablock_path = (el.attrib.get("address_block") or el.attrib.get("addressBlock") or "").strip("/")
                offset_s = el.attrib.get("offset")
                range_s = el.attrib.get("range")
                master = el.attrib.get("master") or "ps"
                aspace = el.attrib.get("address_space") or "Data"
                for ch in el:
                    ctag = _local_tag(ch.tag)
                    txt = (ch.text or "").strip()
                    if ctag == "name" and txt and not seg_name:
                        seg_name = txt
                    elif ctag in ("address_block", "addressBlock") and txt and not ablock_path:
                        ablock_path = txt.strip("/")
                    elif ctag == "offset" and txt and not offset_s:
                        offset_s = txt
                    elif ctag == "range" and txt and not range_s:
                        range_s = txt
                base_val = parse_axi_int(offset_s)
                size_val = parse_axi_int(range_s)
                if base_val is not None and size_val is not None and size_val > 0:
                    aparts = ablock_path.split("/")
                    slave_inst = aparts[0] if len(aparts) >= 1 else seg_name
                    slave_iface = aparts[1] if len(aparts) >= 2 else "s_axi"
                    ablock = aparts[2] if len(aparts) >= 3 else "reg0"
                    cell = cells_by_name.get(slave_inst)
                    segments.append(
                        AxiAddressSegment(
                            name=seg_name or f"SEG_{slave_inst}",
                            master=master.strip("/"),
                            address_space=aspace,
                            slave_instance=slave_inst,
                            slave_interface=slave_iface,
                            address_block=ablock,
                            base_address=base_val,
                            size=size_val,
                            high_address=base_val + size_val - 1,
                            aperture_region=classify_zynq_aperture(base_val),
                            source_file=name,
                            slave_vlnv=cell.vlnv if cell else None,
                        )
                    )

        segments.sort(key=lambda s: (s.base_address, s.slave_instance))
        design = cls(
            source_path=name,
            source_format="bd_xml",
            design_name=design_name,
            device=device,
            tool_version=tool_version,
            boundary_crc=boundary_crc,
            cells=list(cells_by_name.values()),
            segments=segments,
        )
        design._finalize_design_findings()
        return design

    @classmethod
    def from_bd_tcl(
        cls,
        source: Union[str, Path, bytes],
        name: str = "<bd_tcl>",
    ) -> "XilinxAxiDesign":
        if isinstance(source, Path) or (isinstance(source, str) and "\n" not in source and os.path.exists(source)):
            p = Path(source)
            name = str(p)
            text = _check_text_payload(p.read_bytes(), name)
        elif isinstance(source, bytes):
            text = _check_text_payload(source, name)
        elif isinstance(source, str):
            text = source
        else:
            raise XilinxAxiError(f"Unsupported BD Tcl input type: {type(source).__name__}")

        # Join backslash-continued Tcl lines
        logical_lines: List[str] = []
        buf: List[str] = []
        for raw_ln in text.splitlines():
            stripped_r = raw_ln.rstrip()
            if stripped_r.endswith("\\") and not stripped_r.lstrip().startswith("#"):
                buf.append(stripped_r[:-1] + " ")
            else:
                buf.append(raw_ln)
                logical_lines.append("".join(buf))
                buf = []
        if buf:
            logical_lines.append("".join(buf))

        design_name = Path(name).stem
        device = ""
        board_part = ""
        tool_version = ""
        pl_clock_mhz: Optional[float] = None
        cells_by_name: Dict[str, AxiIpCell] = {}
        var_to_cell: Dict[str, str] = {}
        intf_raw: Dict[str, Dict[str, Any]] = {}
        net_ports_map: Dict[str, List[str]] = {}
        raw_segments: List[Tuple[str, str, str, str, int, int]] = []

        re_part = re.compile(r"-part\s+([A-Za-z0-9_.-]+)")
        re_board = re.compile(r"\bBOARD_PART\s+\{?([A-Za-z0-9_:.-]+)\}?")
        re_vivado_ver = re.compile(r"Vivado\s+v?(\d{4}\.\d+(?:\.\d+)?)", re.IGNORECASE)
        re_design_name = re.compile(r"^\s*set\s+design_name\s+\{?([A-Za-z0-9_.-]+)\}?\s*$")
        re_create_cell = re.compile(
            r"(?:set\s+([A-Za-z0-9_]+)\s+\[\s*)?create_bd_cell\s+.*?-vlnv\s+\{?([^\s\]\}]+)\}?\s+\{?([A-Za-z0-9_]+)\}?"
        )
        re_set_prop = re.compile(r"set_property\s+-dict\s*\[\s*list\s+(.*?)\]\s*\$([A-Za-z0-9_]+)")
        re_cfg_pair = re.compile(r"CONFIG\.([A-Za-z0-9_]+)\s+\{([^}]*)\}")
        re_intf_net = re.compile(
            r"connect_bd_intf_net\s+(?:-intf_net\s+([A-Za-z0-9_]+)\s+)?(.*)"
        )
        re_get_intf_pins = re.compile(r"get_bd_intf_pins\s+\{?([A-Za-z0-9_/]+)\}?")
        re_scalar_net = re.compile(r"connect_bd_net\s+(?:-net\s+([A-Za-z0-9_]+)\s+)?(.*)")
        re_get_pins = re.compile(r"get_bd_(?:pins|ports)\s+\{?([A-Za-z0-9_/]+)\}?")
        re_assign_addr = re.compile(
            r"assign_bd_address\b(.*)"
        )
        re_create_seg = re.compile(
            r"create_bd_addr_seg\b(.*)"
        )
        re_offset = re.compile(r"-offset\s+\{?([0-9a-fA-FxX_]+)\}?")
        re_range = re.compile(r"-range\s+\{?([0-9a-fA-FxX_KkMmGgTtBb]+)\}?")
        re_aspace = re.compile(r"get_bd_addr_spaces\s+\{?([A-Za-z0-9_/]+)\}?")
        re_aseg = re.compile(r"get_bd_addr_segs\s+\{?([A-Za-z0-9_/]+)\}?")

        for idx, ln in enumerate(logical_lines):
            s = ln.strip()
            if not s:
                continue
            if s.startswith("#"):
                if not tool_version:
                    mv = re_vivado_ver.search(s)
                    if mv:
                        tool_version = mv.group(1)
                continue

            if not device:
                mp = re_part.search(s)
                if mp:
                    device = mp.group(1)
            if not board_part and "BOARD_PART" in s:
                mb = re_board.search(s)
                if mb:
                    board_part = mb.group(1)
            mdn = re_design_name.match(s)
            if mdn:
                design_name = mdn.group(1)
                continue

            mc = re_create_cell.search(s)
            if mc:
                var_nm, vlnv, cell_nm = mc.group(1), mc.group(2), mc.group(3)
                ven, lib, ipn, ver = split_vlnv(vlnv)
                cells_by_name[cell_nm] = AxiIpCell(
                    name=cell_nm,
                    vlnv=vlnv,
                    vendor=ven,
                    library=lib,
                    ip_name=ipn,
                    version=ver,
                )
                if var_nm:
                    var_to_cell[var_nm] = cell_nm
                continue

            msp = re_set_prop.search(s)
            if msp:
                body, var_nm = msp.group(1), msp.group(2)
                cell_nm = var_to_cell.get(var_nm, var_nm)
                cell = cells_by_name.get(cell_nm)
                if cell is not None:
                    for pk, pv in re_cfg_pair.findall(body):
                        cell.parameters[pk] = pv
                    if "BASEADDR" in cell.parameters and cell.baseaddr_const is None:
                        cell.baseaddr_const = parse_axi_int(cell.parameters["BASEADDR"])
                    elif "C_BASEADDR" in cell.parameters and cell.baseaddr_const is None:
                        cell.baseaddr_const = parse_axi_int(cell.parameters["C_BASEADDR"])
                    if cell.ip_name in ("zynq_ultra_ps_e", "processing_system7", "versal_cips") and pl_clock_mhz is None:
                        for fk in (
                            "PSU__CRL_APB__PL0_REF_CTRL__ACT_FREQMHZ",
                            "PSU__CRL_APB__PL0_REF_CTRL__FREQMHZ",
                            "PCW_FPGA0_PERIPHERAL_FREQMHZ",
                        ):
                            if fk in cell.parameters:
                                try:
                                    pl_clock_mhz = float(cell.parameters[fk])
                                    break
                                except ValueError:
                                    pass
                continue

            mintf = re_intf_net.search(s)
            if mintf:
                net_nm = mintf.group(1) or f"intf_net_{idx}"
                pins = [p.strip("/") for p in re_get_intf_pins.findall(mintf.group(2))]
                if pins:
                    intf_raw[net_nm] = {"interface_ports": pins}
                continue

            mnet = re_scalar_net.search(s)
            if mnet:
                net_nm = mnet.group(1) or f"net_{idx}"
                pins = [p.strip("/") for p in re_get_pins.findall(mnet.group(2))]
                if pins:
                    net_ports_map.setdefault(net_nm, []).extend(pins)
                continue

            for seg_re, is_create in ((re_assign_addr, False), (re_create_seg, True)):
                mseg = seg_re.search(s)
                if mseg:
                    tail = mseg.group(1)
                    mo = re_offset.search(tail)
                    mr = re_range.search(tail)
                    mas = re_aspace.search(tail)
                    msg = re_aseg.search(tail)
                    if mo and mr and msg:
                        off_v = parse_axi_int(mo.group(1))
                        rng_v = parse_axi_int(mr.group(1))
                        aspace_full = (mas.group(1).strip("/") if mas else "ps/Data")
                        aseg_full = msg.group(1).strip("/")
                        seg_nm = ""
                        if is_create:
                            tokens = tail.split()
                            if tokens and not tokens[-1].startswith(("-", "[")):
                                seg_nm = tokens[-1].strip("{}")
                        if off_v is not None and rng_v is not None and rng_v > 0:
                            raw_segments.append((seg_nm, aspace_full, aseg_full, name, off_v, rng_v))
                    break

        interconnects = cls._extract_interconnects(cells_by_name, intf_raw)
        slave_to_ic_port: Dict[str, str] = {}
        for ic in interconnects:
            for mport, target in ic.master_ports.items():
                slave_to_ic_port[target.split("/", 1)[0]] = f"{ic.name}/{mport}"

        clock_nets, reset_nets, irq_nets = cls._wire_scalar_nets(cells_by_name, net_ports_map)

        segments: List[AxiAddressSegment] = []
        for seg_nm, aspace_full, aseg_full, src_file, off_v, rng_v in raw_segments:
            as_parts = aspace_full.split("/")
            master_name = as_parts[0] if as_parts else "ps"
            aspace_name = as_parts[1] if len(as_parts) >= 2 else "Data"
            sg_parts = aseg_full.split("/")
            slave_inst = sg_parts[0] if len(sg_parts) >= 1 else ""
            slave_iface = sg_parts[1] if len(sg_parts) >= 2 else ""
            ablock = sg_parts[2] if len(sg_parts) >= 3 else ""
            cell = cells_by_name.get(slave_inst)
            segments.append(
                AxiAddressSegment(
                    name=seg_nm or f"SEG_{slave_inst}_{ablock or 'reg0'}",
                    master=master_name,
                    address_space=aspace_name,
                    slave_instance=slave_inst,
                    slave_interface=slave_iface,
                    address_block=ablock,
                    base_address=off_v,
                    size=rng_v,
                    high_address=off_v + rng_v - 1,
                    aperture_region=classify_zynq_aperture(off_v),
                    source_file=src_file,
                    slave_vlnv=cell.vlnv if cell else None,
                    interconnect_port=slave_to_ic_port.get(slave_inst),
                    gic_spi=cell.gic_spi if cell else None,
                )
            )

        segments.sort(key=lambda s: (s.base_address, s.slave_instance))
        design = cls(
            source_path=name,
            source_format="bd_tcl",
            design_name=design_name,
            device=device,
            board_part=board_part,
            tool_version=tool_version,
            pl_clock_mhz=pl_clock_mhz,
            cells=list(cells_by_name.values()),
            interconnects=interconnects,
            segments=segments,
            clock_nets=clock_nets,
            reset_nets=reset_nets,
            irq_nets=irq_nets,
        )
        design._finalize_design_findings()
        return design

    @classmethod
    def from_ipxact(
        cls,
        source: Union[str, Path, bytes],
        name: str = "<component.xml>",
    ) -> "XilinxAxiDesign":
        if isinstance(source, Path) or (isinstance(source, str) and not source.lstrip().startswith("<") and os.path.exists(source)):
            p = Path(source)
            name = str(p)
            xml_text = _check_text_payload(p.read_bytes(), name)
        elif isinstance(source, bytes):
            xml_text = _check_text_payload(source, name)
        elif isinstance(source, str):
            xml_text = source
        else:
            raise XilinxAxiError(f"Unsupported IP-XACT input type: {type(source).__name__}")

        reg_maps, cell = cls._parse_ipxact_maps(xml_text, name)
        design = cls(
            source_path=name,
            source_format="ipxact",
            design_name=cell.ip_name if cell else Path(name).stem,
            cells=[cell] if cell else [],
            register_maps=reg_maps,
        )
        return design

    @classmethod
    def from_hdl_regs(
        cls,
        source: Union[str, Path, bytes],
        name: str = "<regs_pkg.vhd>",
    ) -> "XilinxAxiDesign":
        if isinstance(source, Path) or (isinstance(source, str) and "\n" not in source and os.path.exists(source)):
            p = Path(source)
            name = str(p)
            text = _check_text_payload(p.read_bytes(), name)
        elif isinstance(source, bytes):
            text = _check_text_payload(source, name)
        elif isinstance(source, str):
            text = source
        else:
            raise XilinxAxiError(f"Unsupported HDL input type: {type(source).__name__}")

        reg_map = cls._parse_hdl_register_map(text, name)
        design = cls(
            source_path=name,
            source_format="hdl_regs",
            design_name=reg_map.name if reg_map else Path(name).stem,
            register_maps=[reg_map] if reg_map else [],
        )
        return design

    @classmethod
    def from_dir(
        cls,
        dir_path: Union[str, Path],
        dtbo: Optional[Union[str, Path, bytes]] = None,
        binaries: Optional[Sequence[Union[str, Path]]] = None,
    ) -> "XilinxAxiDesign":
        root_dir = Path(dir_path)
        if not root_dir.is_dir():
            raise XilinxAxiError(f"Directory not found: {root_dir}")

        entries: List[Tuple[str, bytes]] = []
        discovered_dtbos: List[Tuple[str, bytes]] = []
        discovered_elfs: List[Path] = []

        for p in sorted(root_dir.rglob("*")):
            if not p.is_file():
                continue
            rel = p.relative_to(root_dir).as_posix()
            if "/.git/" in f"/{rel}" or any(f in rel for f in _FORBIDDEN_ARCHIVE_SUBSTRS):
                continue
            low = p.name.lower()
            try:
                sz = p.stat().st_size
            except OSError:
                continue
            if sz > MAX_TAR_MEMBER_BYTES:
                continue
            if low.endswith((".bd", ".tcl", "component.xml")) or (
                low.endswith((".vhd", ".vhdl", ".v", ".sv")) and ("reg" in low or "pkg" in low)
            ):
                entries.append((rel, p.read_bytes()))
            elif low.endswith((".dtbo", ".dtb")) and dtbo is None:
                discovered_dtbos.append((str(p), p.read_bytes()))
            elif binaries is None and sz >= 64:
                try:
                    with p.open("rb") as fh:
                        if fh.read(4) == b"\x7fELF":
                            discovered_elfs.append(p)
                except OSError:
                    pass

        design = cls._fuse_collected_entries(str(root_dir), "directory", entries)
        if dtbo is not None:
            design.correlate_dtbo(dtbo, binaries=binaries or discovered_elfs)
        elif discovered_dtbos:
            dtbo_p, dtbo_b = discovered_dtbos[0]
            design.correlate_dtbo(dtbo_b, dtbo_name=dtbo_p, binaries=binaries or discovered_elfs)
        elif binaries or discovered_elfs:
            design.correlate_binaries(binaries or discovered_elfs)
        return design

    @classmethod
    def from_tar(
        cls,
        tar_path: Union[str, Path],
        prefix_filter: Optional[str] = None,
        dtbo: Optional[Union[str, Path, bytes]] = None,
        binaries: Optional[Sequence[Union[str, Path]]] = None,
    ) -> "XilinxAxiDesign":
        tp = Path(tar_path)
        if not tp.is_file():
            raise XilinxAxiError(f"Tar archive not found: {tp}")

        entries: List[Tuple[str, bytes]] = []
        discovered_dtbos: List[Tuple[str, bytes]] = []
        norm_filter = prefix_filter.strip("/") if prefix_filter else None
        detected_mount_prefix: Optional[str] = None

        try:
            with tarfile.open(tp, "r:*") as tf:
                for member in tf:
                    if not member.isfile() or member.size <= 0 or member.size > MAX_TAR_MEMBER_BYTES:
                        continue
                    raw_name = posixpath.normpath(member.name).lstrip("./")
                    if not raw_name or raw_name == ".":
                        continue
                    rel = cls._strip_tar_mount_prefix(raw_name, detected_mount_prefix)
                    if detected_mount_prefix is None and rel != raw_name:
                        detected_mount_prefix = raw_name[: len(raw_name) - len(rel)]
                    if "/.git/" in f"/{rel}" or any(f in rel for f in _FORBIDDEN_ARCHIVE_SUBSTRS):
                        continue

                    base_low = posixpath.basename(rel).lower()
                    if base_low.endswith(".dtbo") and dtbo is None:
                        fobj = tf.extractfile(member)
                        if fobj is not None:
                            discovered_dtbos.append((rel, fobj.read()))
                        continue

                    if norm_filter and not rel.startswith(norm_filter):
                        continue

                    is_design_cand = (
                        base_low.endswith(".bd")
                        or base_low == "component.xml"
                        or (base_low.endswith(".tcl") and ("bd" in base_low or "axi" in base_low or "emp_" in base_low))
                        or (base_low.endswith((".vhd", ".vhdl", ".v", ".sv")) and ("reg" in base_low or "pkg" in base_low))
                    )
                    if not is_design_cand:
                        continue
                    fobj = tf.extractfile(member)
                    if fobj is not None:
                        entries.append((rel, fobj.read()))
        except (tarfile.TarError, OSError) as exc:
            raise XilinxAxiError(f"Failed to stream tar archive {tp}: {exc}") from exc

        design = cls._fuse_collected_entries(str(tp), "tar", entries)
        if dtbo is not None:
            design.correlate_dtbo(dtbo, binaries=binaries)
        elif discovered_dtbos:
            # Prefer /usr/lib/firmware/*.dtbo when present
            discovered_dtbos.sort(key=lambda item: (0 if "usr/lib/firmware/" in item[0] else 1, item[0]))
            dtbo_p, dtbo_b = discovered_dtbos[0]
            design.correlate_dtbo(dtbo_b, dtbo_name=dtbo_p, binaries=binaries)
        elif binaries:
            design.correlate_binaries(binaries)
        return design

    # -- Layer 4: DTBO & Userland Binary Correlation --------------------------

    def correlate_dtbo(
        self,
        dtbo_source: Union[str, Path, bytes],
        dtbo_name: Optional[str] = None,
        binaries: Optional[Sequence[Union[str, Path]]] = None,
    ) -> DtboAxiCorrelation:
        if isinstance(dtbo_source, (str, Path)):
            p = Path(dtbo_source)
            if not p.is_file():
                raise XilinxAxiError(f"DTBO/DTB file not found: {p}")
            raw = p.read_bytes()
            label = dtbo_name or str(p)
        elif isinstance(dtbo_source, bytes):
            raw = dtbo_source
            label = dtbo_name or "<dtbo_bytes>"
        else:
            raise XilinxAxiError(f"Unsupported DTBO input type: {type(dtbo_source).__name__}")

        try:
            _, root = _parse_fdt_tree(raw)
        except UBootFitError as exc:
            raise XilinxAxiError(f"{label}: invalid FDT/DTBO binary: {exc}") from exc

        sha256 = hashlib.sha256(raw).hexdigest()

        symbols: Dict[str, str] = {}
        path_to_symbol: Dict[str, str] = {}
        sym_node = root.child("__symbols__")
        if sym_node is not None:
            for k in sym_node.props:
                val = _fdt_str(sym_node, k)
                if val:
                    symbols[k] = val
                    path_to_symbol[val] = k

        fixups: Dict[str, List[str]] = {}
        fix_node = root.child("__fixups__")
        if fix_node is not None:
            for k in fix_node.props:
                fixups[k] = _fdt_str_list(fix_node, k)

        firmware_name: Optional[str] = None
        fabric_clk_hz: Optional[int] = None
        uio_nodes: List[DtboUioNode] = []
        fragment_count = 0

        root_addr_cells = _fdt_uint(root, "#address-cells") or 2
        root_size_cells = _fdt_uint(root, "#size-cells") or 2

        has_fragments = any(
            c.name.startswith("fragment@") or c.child("__overlay__") is not None for c in root.children
        )

        def _inspect_overlay_tree(
            node: _FdtNode,
            frag_name: str,
            target_sym: Optional[str],
            p_addr_cells: int,
            p_size_cells: int,
        ) -> None:
            nonlocal firmware_name, fabric_clk_hz
            fw = _fdt_str(node, "firmware-name")
            if fw and firmware_name is None:
                firmware_name = fw
            compat = _fdt_str_list(node, "compatible")
            if "xlnx,fclk" in compat and fabric_clk_hz is None:
                rates = _fdt_u32_list(node, "assigned-clock-rates")
                if rates:
                    fabric_clk_hz = rates[0]

            regs = _decode_fdt_regs(node.props.get("reg"), p_addr_cells, p_size_cells)
            is_uio_or_mmio = "generic-uio" in compat or (
                bool(regs) and any(tag in ",".join(compat) for tag in ("uio", "xlnx,", "emp"))
            )
            if is_uio_or_mmio and regs:
                base_addr, size_val = regs[0]
                uio_nm = (
                    _fdt_str(node, "linux,uio-name")
                    or path_to_symbol.get(node.path)
                    or node.name.split("@", 1)[0]
                )
                irqs = _fdt_u32_list(node, "interrupts")
                irq_type = irqs[0] if len(irqs) >= 3 else None
                irq_spi = irqs[1] if len(irqs) >= 3 else (irqs[0] if len(irqs) == 1 else None)
                irq_flags = irqs[2] if len(irqs) >= 3 else None
                uio_nodes.append(
                    DtboUioNode(
                        node_name=node.name,
                        uio_name=uio_nm,
                        symbol_label=path_to_symbol.get(node.path),
                        fdt_path=node.path,
                        fragment_name=frag_name,
                        target_symbol=target_sym,
                        compatible=compat,
                        base_address=base_addr,
                        size=size_val,
                        high_address=base_addr + max(size_val, 1) - 1,
                        irq_type=irq_type,
                        irq_spi=irq_spi,
                        irq_flags=irq_flags,
                        interrupt_names=_fdt_str_list(node, "interrupt-names"),
                        clock_names=_fdt_str_list(node, "clock-names"),
                        phandle=_fdt_uint(node, "phandle"),
                    )
                )

            next_addr = _fdt_uint(node, "#address-cells")
            next_size = _fdt_uint(node, "#size-cells")
            c_addr = next_addr if next_addr is not None else p_addr_cells
            c_size = next_size if next_size is not None else p_size_cells
            for sub in node.children:
                if not sub.name.startswith("__"):
                    _inspect_overlay_tree(sub, frag_name, target_sym, c_addr, c_size)

        if has_fragments:
            for child in root.children:
                if not (child.name.startswith("fragment@") or child.child("__overlay__") is not None):
                    continue
                fragment_count += 1
                target_sym: Optional[str] = None
                t_prefix = f"{child.path}:target:"
                for sym, refs in fixups.items():
                    if any(r == f"{child.path}:target" or r.startswith(t_prefix) for r in refs):
                        target_sym = sym
                        break
                overlay = child.child("__overlay__")
                if overlay is not None:
                    ov_addr = _fdt_uint(overlay, "#address-cells") or root_addr_cells
                    ov_size = _fdt_uint(overlay, "#size-cells") or root_size_cells
                    _inspect_overlay_tree(overlay, child.name, target_sym, ov_addr, ov_size)
        else:
            _inspect_overlay_tree(root, "root", None, root_addr_cells, root_size_cells)

        uio_nodes.sort(key=lambda n: (n.base_address, n.uio_name))

        consumers: List[UioBinaryConsumer] = []
        if binaries:
            consumers = self.correlate_binaries(binaries, uio_names=[n.uio_name for n in uio_nodes])

        # Reconcile DTBO UIO nodes <-> AXI segments <-> Register Maps
        seg_by_addr: Dict[int, AxiAddressSegment] = {s.base_address: s for s in self.segments}
        regmap_by_name: Dict[str, AxiRegisterMap] = {rm.name: rm for rm in self.register_maps}

        matches: List[AxiDtboMatch] = []
        matched_seg_addrs: Set[int] = set()
        unmapped_dtbo: List[str] = []

        for unode in uio_nodes:
            seg = seg_by_addr.get(unode.base_address)
            if seg is None:
                unmapped_dtbo.append(f"{unode.uio_name}@0x{unode.base_address:x}")
                continue
            matched_seg_addrs.add(seg.base_address)
            if seg.size != unode.size:
                status = "SIZE_MISMATCH"
            elif seg.slave_instance == unode.uio_name:
                status = "EXACT_MATCH"
            else:
                status = "RENAMED_INSTANCE_MATCH"

            irq_ok: Optional[bool] = None
            if unode.irq_spi is not None and seg.gic_spi is not None:
                irq_ok = unode.irq_spi == seg.gic_spi

            rm = regmap_by_name.get(seg.register_map_name or "")
            reg_cnt = len(rm.registers) if rm else 0

            matched_bins = [
                Path(c.binary).name
                for c in consumers
                if unode.uio_name in c.matched_uio_names or (c.uses_libuio and not c.matched_uio_names)
            ]

            matches.append(
                AxiDtboMatch(
                    status=status,
                    base_address=unode.base_address,
                    dtbo_size=unode.size,
                    axi_size=seg.size,
                    dtbo_uio_name=unode.uio_name,
                    axi_slave_instance=seg.slave_instance,
                    slave_vlnv=seg.slave_vlnv,
                    interconnect_port=seg.interconnect_port,
                    dtbo_irq_spi=unode.irq_spi,
                    bd_gic_spi=seg.gic_spi,
                    irq_matches=irq_ok,
                    register_map_name=seg.register_map_name,
                    register_count=reg_cnt,
                    consumer_binaries=matched_bins,
                )
            )

        unmapped_axi = [
            f"{s.slave_instance}@0x{s.base_address:x}"
            for s in self.segments
            if s.base_address not in matched_seg_addrs
        ]

        overlaps = self._detect_aperture_overlaps(
            [(f"dtbo:{n.uio_name}", n.base_address, n.size) for n in uio_nodes],
            "dtbo",
        ) + self._detect_aperture_overlaps(
            [(f"axi:{s.slave_instance}", s.base_address, s.size) for s in self.segments],
            "axi",
        )

        corr = DtboAxiCorrelation(
            dtbo_path=label,
            dtbo_size=len(raw),
            dtbo_sha256=sha256,
            firmware_name=firmware_name,
            fabric_clk_hz=fabric_clk_hz,
            fragment_count=fragment_count,
            symbol_count=len(symbols),
            fixup_targets=sorted(fixups.keys()),
            uio_nodes=uio_nodes,
            matches=matches,
            unmapped_axi_segments=unmapped_axi,
            unmapped_dtbo_nodes=unmapped_dtbo,
            overlapping_apertures=overlaps,
            binary_consumers=consumers,
        )
        self.dtbo_correlation = corr
        self._emit_correlation_findings(corr)
        return corr

    def correlate_binaries(
        self,
        binary_paths: Sequence[Union[str, Path]],
        uio_names: Optional[Sequence[str]] = None,
    ) -> List[UioBinaryConsumer]:
        known_uio = list(uio_names or [])
        if not known_uio and self.dtbo_correlation is not None:
            known_uio = [n.uio_name for n in self.dtbo_correlation.uio_nodes]
        if not known_uio:
            known_uio = [s.slave_instance for s in self.segments]

        consumers: List[UioBinaryConsumer] = []
        for bp in binary_paths:
            p = Path(bp)
            if not p.is_file():
                continue
            try:
                raw = p.read_bytes()
            except OSError:
                continue
            if raw[:4] != b"\x7fELF":
                continue

            hw_rep = HwBusMapper.from_path(str(p)).analyze()
            ascii_strs = {
                m.group(0).decode("ascii", "replace")
                for m in re.finditer(rb"[\x20-\x7e]{4,128}", raw)
            }
            found_apis = sorted(
                api for api in _LIBUIO_API_SYMS if any(api in s for s in ascii_strs)
            )
            has_libuio_soname = any("libuio.so" in s or "/sys/class/uio" in s for s in ascii_strs)
            uio_devs = sorted(
                {d.device_path for d in hw_rep.devices if d.bus_type in ("uio", "devmem", "fpga")}
            )
            uses_uio = bool(found_apis or has_libuio_soname or uio_devs)

            matched_names: Set[str] = set()
            for unm in known_uio:
                stem = _norm_stem(unm)
                for s in ascii_strs:
                    if unm in s or (len(stem) >= 6 and stem in s.lower()):
                        matched_names.add(unm)
                        break

            if uses_uio or matched_names or hw_rep.mmaps:
                consumers.append(
                    UioBinaryConsumer(
                        binary=str(p),
                        arch=hw_rep.arch,
                        uses_libuio=uses_uio,
                        libuio_apis=found_apis,
                        uio_devices=uio_devs,
                        matched_uio_names=sorted(matched_names),
                        mmap_count=len(hw_rep.mmaps),
                        ioctl_count=len(hw_rep.ioctls),
                        ic_hints=list(hw_rep.ic_hints),
                    )
                )

        return consumers

    # -- Serialization & Summary ---------------------------------------------

    def to_dict(self) -> Dict[str, Any]:
        return {
            "source_path": self.source_path,
            "source_format": self.source_format,
            "design_name": self.design_name,
            "device": self.device,
            "board_part": self.board_part,
            "tool_version": self.tool_version,
            "boundary_crc": self.boundary_crc,
            "pl_clock_mhz": self.pl_clock_mhz,
            "cell_count": len(self.cells),
            "interconnect_count": len(self.interconnects),
            "segment_count": len(self.segments),
            "register_map_count": len(self.register_maps),
            "cells": [asdict(c) for c in self.cells],
            "interconnects": [asdict(ic) for ic in self.interconnects],
            "segments": [asdict(s) for s in self.segments],
            "register_maps": [asdict(rm) for rm in self.register_maps],
            "clock_nets": dict(self.clock_nets),
            "reset_nets": dict(self.reset_nets),
            "irq_nets": dict(self.irq_nets),
            "dtbo_correlation": asdict(self.dtbo_correlation) if self.dtbo_correlation else None,
            "sub_designs": list(self.sub_designs),
            "findings": [dict(f) for f in self.findings],
        }

    def summary(self) -> str:
        lines = [
            f"XilinxAxiDesign: {self.design_name or '<unnamed>'} "
            f"(format={self.source_format}, device={self.device or 'n/a'}, tool={self.tool_version or 'n/a'})",
            f"  cells         : {len(self.cells)} | interconnects: {len(self.interconnects)} | "
            f"segments: {len(self.segments)} | regmaps: {len(self.register_maps)}",
        ]
        if self.pl_clock_mhz is not None:
            lines.append(f"  pl_clock_mhz  : {self.pl_clock_mhz:.6f} MHz")
        for seg in self.segments:
            irq_s = f"SPI {seg.gic_spi}" if seg.gic_spi is not None else "no-irq"
            ic_s = seg.interconnect_port or "-"
            rm_s = seg.register_map_name or "-"
            lines.append(
                f"    0x{seg.base_address:010x}..0x{seg.high_address:010x} "
                f"(size=0x{seg.size:x}) {seg.slave_instance:<28s} "
                f"[{ic_s}] [{irq_s}] regmap={rm_s}"
            )
        for rm in self.register_maps:
            base_s = f"0x{rm.default_baseaddr:x}" if rm.default_baseaddr is not None else "n/a"
            lines.append(
                f"  regmap {rm.name} ({rm.source_kind}, rev={rm.revision}, "
                f"default_base={base_s}, regs={len(rm.registers)})"
            )
        if self.dtbo_correlation is not None:
            c = self.dtbo_correlation
            lines.append(
                f"  dtbo          : {Path(c.dtbo_path).name} ({c.dtbo_size} B, "
                f"uio_nodes={len(c.uio_nodes)}, matches={len(c.matches)}, "
                f"unmapped_axi={len(c.unmapped_axi_segments)}, unmapped_dtbo={len(c.unmapped_dtbo_nodes)})"
            )
            for m in c.matches:
                lines.append(
                    f"    [{m.status}] 0x{m.base_address:010x} dtbo={m.dtbo_uio_name}(0x{m.dtbo_size:x}) "
                    f"<-> axi={m.axi_slave_instance}(0x{m.axi_size:x}) irq_match={m.irq_matches}"
                )
        if self.findings:
            lines.append(f"  findings      : {len(self.findings)}")
            for f in self.findings:
                lines.append(
                    f"    [{f.get('severity', 'INFO')}] {f.get('category', '')}: "
                    f"{f.get('title', '')} ({f.get('detail', '')})"
                )
        return "\n".join(lines)

    # -- Internal Parsers & Correlation Logic ---------------------------------

    @staticmethod
    def _parse_json_obj(text: str, label: str) -> Dict[str, Any]:
        try:
            obj = json.loads(text)
        except json.JSONDecodeError as exc:
            raise XilinxAxiError(f"{label} invalid JSON: {exc}") from exc
        if not isinstance(obj, dict):
            raise XilinxAxiError(f"{label} root JSON element must be an object")
        return obj

    @staticmethod
    def _strip_tar_mount_prefix(path_str: str, cached_prefix: Optional[str]) -> str:
        if cached_prefix and path_str.startswith(cached_prefix):
            return path_str[len(cached_prefix) :]
        parts = path_str.split("/")
        for idx, seg in enumerate(parts):
            if seg in _ROOTFS_TOP_DIRS and idx > 0:
                return "/".join(parts[idx:])
        return path_str

    @staticmethod
    def _extract_interconnects(
        cells_by_name: Dict[str, AxiIpCell],
        intf_raw: Dict[str, Dict[str, Any]],
    ) -> List[AxiInterconnect]:
        ic_map: Dict[str, AxiInterconnect] = {}
        for cname, cell in sorted(cells_by_name.items()):
            if cell.ip_name in ("axi_interconnect", "smartconnect"):
                num_si = parse_axi_int(cell.parameters.get("NUM_SI")) or 1
                num_mi = parse_axi_int(cell.parameters.get("NUM_MI")) or 1
                ic_map[cname] = AxiInterconnect(
                    name=cname,
                    vlnv=cell.vlnv,
                    num_si=num_si,
                    num_mi=num_mi,
                )

        for _, nobj in sorted(intf_raw.items()):
            ports = nobj.get("interface_ports") if isinstance(nobj, dict) else None
            if not isinstance(ports, list) or len(ports) < 2:
                continue
            p_strs = [str(p).strip("/") for p in ports]
            ic_side: Optional[Tuple[AxiInterconnect, str]] = None
            peers: List[str] = []
            for ps in p_strs:
                inst = ps.split("/", 1)[0]
                pin = ps.split("/", 1)[1] if "/" in ps else ""
                if inst in ic_map and ic_side is None:
                    ic_side = (ic_map[inst], pin)
                else:
                    peers.append(ps)
            if ic_side and peers:
                ic_obj, pin = ic_side
                if re.match(r"^M\d+_AXI$", pin, re.IGNORECASE):
                    ic_obj.master_ports[pin] = peers[0]
                elif re.match(r"^S\d+_AXI$", pin, re.IGNORECASE):
                    ic_obj.slave_ports[pin] = peers[0]
        return list(ic_map.values())

    @staticmethod
    def _wire_scalar_nets(
        cells_by_name: Dict[str, AxiIpCell],
        net_ports_map: Dict[str, List[str]],
    ) -> Tuple[Dict[str, List[str]], Dict[str, List[str]], Dict[str, List[str]]]:
        clock_nets: Dict[str, List[str]] = {}
        reset_nets: Dict[str, List[str]] = {}
        irq_nets: Dict[str, List[str]] = {}

        # Map xlconcat output -> ZynqMP pl_ps_irq0 (GIC SPI 89..96) / pl_ps_irq1 (GIC SPI 104..111)
        # or Zynq-7000 IRQ_F2P (GIC SPI 29..36 / 52..59)
        concat_base_spi: Dict[str, int] = {}
        for nname, ports in net_ports_map.items():
            norm_p = [p.strip("/") for p in ports]
            concat_inst: Optional[str] = None
            spi_base: Optional[int] = None
            for ps in norm_p:
                if "/" not in ps:
                    continue
                inst, pin = ps.split("/", 1)
                c = cells_by_name.get(inst)
                if c and c.ip_name == "xlconcat" and pin.lower().startswith("dout"):
                    concat_inst = inst
                elif pin.lower() == "pl_ps_irq0":
                    spi_base = 89
                elif pin.lower() == "pl_ps_irq1":
                    spi_base = 104
                elif pin.lower() == "irq_f2p":
                    spi_base = 61
            if concat_inst is not None and spi_base is not None:
                concat_base_spi[concat_inst] = spi_base
                irq_nets[nname] = norm_p

        for nname, ports in sorted(net_ports_map.items()):
            norm_p = [p.strip("/") for p in ports]
            low_nm = nname.lower()

            # Check xlconstant -> BASEADDR wiring
            const_val: Optional[int] = None
            baseaddr_targets: List[AxiIpCell] = []
            concat_slot: Optional[Tuple[str, int]] = None
            irq_sources: List[Tuple[AxiIpCell, str]] = []

            for ps in norm_p:
                if "/" not in ps:
                    continue
                inst, pin = ps.split("/", 1)
                c = cells_by_name.get(inst)
                if c is None:
                    continue
                if c.ip_name == "xlconstant" and pin.lower() == "dout":
                    const_val = parse_axi_int(c.parameters.get("CONST_VAL"))
                elif pin.upper() == "BASEADDR":
                    baseaddr_targets.append(c)

                m_in = re.match(r"^In(\d+)$", pin, re.IGNORECASE)
                if c.ip_name == "xlconcat" and m_in:
                    concat_slot = (inst, int(m_in.group(1)))
                elif any(k in pin.lower() for k in ("int", "irq", "intr")):
                    irq_sources.append((c, pin))

            if const_val is not None and baseaddr_targets:
                for tgt in baseaddr_targets:
                    tgt.baseaddr_const = const_val

            if concat_slot is not None and irq_sources:
                c_inst, in_idx = concat_slot
                irq_nets[nname] = norm_p
                base_spi = concat_base_spi.get(c_inst)
                for src_cell, src_pin in irq_sources:
                    src_cell.irq_port = f"{c_inst}/In{in_idx} ({src_pin})"
                    if base_spi is not None:
                        src_cell.gic_spi = base_spi + in_idx
            elif any(k in low_nm for k in ("irq", "intr")) and nname not in irq_nets:
                irq_nets[nname] = norm_p

            if any(k in low_nm for k in ("clk", "clock")) or any(
                p.lower().endswith(("clk", "aclk", "clk40")) for p in norm_p
            ):
                clock_nets[nname] = norm_p
            elif any(k in low_nm for k in ("rst", "reset", "aresetn")):
                reset_nets[nname] = norm_p

        return clock_nets, reset_nets, irq_nets

    @classmethod
    def _parse_ipxact_maps(
        cls,
        xml_text: str,
        source_path: str,
    ) -> Tuple[List[AxiRegisterMap], Optional[AxiIpCell]]:
        root = _safe_parse_xml(xml_text, source_path)
        vendor = ""
        library = ""
        ip_name = ""
        version = ""
        for ch in root:
            ctag = _local_tag(ch.tag)
            txt = (ch.text or "").strip()
            if ctag == "vendor":
                vendor = txt
            elif ctag == "library":
                library = txt
            elif ctag == "name":
                ip_name = txt
            elif ctag == "version":
                version = txt

        vlnv = f"{vendor}:{library}:{ip_name}:{version}" if ip_name else ""
        cell = (
            AxiIpCell(
                name=ip_name,
                vlnv=vlnv,
                vendor=vendor,
                library=library,
                ip_name=ip_name,
                version=version,
            )
            if ip_name
            else None
        )

        maps: List[AxiRegisterMap] = []
        for mm_el in root.iter():
            if _local_tag(mm_el.tag) != "memoryMap":
                continue
            mm_name = ""
            for ch in mm_el:
                ctag = _local_tag(ch.tag)
                if ctag == "name" and ch.text:
                    mm_name = ch.text.strip()
                elif ctag == "addressBlock":
                    ab_name = ""
                    base_addr = 0
                    rng_bytes: Optional[int] = None
                    width = 32
                    regs: List[AxiRegister] = []
                    for ab_ch in ch:
                        ab_tag = _local_tag(ab_ch.tag)
                        ab_txt = (ab_ch.text or "").strip()
                        if ab_tag == "name":
                            ab_name = ab_txt
                        elif ab_tag == "baseAddress":
                            base_addr = parse_axi_int(ab_txt) or 0
                        elif ab_tag == "range":
                            rng_bytes = parse_axi_int(ab_txt)
                        elif ab_tag == "width":
                            width = parse_axi_int(ab_txt) or 32
                        elif ab_tag == "register":
                            reg = cls._parse_ipxact_register(ab_ch, width)
                            if reg is not None:
                                regs.append(reg)
                    regs.sort(key=lambda r: (r.offset, r.name))
                    maps.append(
                        AxiRegisterMap(
                            name=ip_name or f"{mm_name}_{ab_name}".strip("_") or Path(source_path).stem,
                            source_path=source_path,
                            source_kind="ipxact",
                            vlnv=vlnv or None,
                            default_baseaddr=base_addr,
                            range_bytes=rng_bytes,
                            data_width=width,
                            registers=regs,
                        )
                    )
        return maps, cell

    @staticmethod
    def _parse_ipxact_register(reg_el: ET.Element, default_width: int) -> Optional[AxiRegister]:
        r_name = ""
        r_off: Optional[int] = None
        r_size = default_width
        r_access = "rw"
        r_reset: Optional[int] = None
        r_desc = ""
        fields: List[AxiBitField] = []

        for ch in reg_el:
            ctag = _local_tag(ch.tag)
            txt = (ch.text or "").strip()
            if ctag == "name":
                r_name = txt
            elif ctag == "addressOffset":
                r_off = parse_axi_int(txt)
            elif ctag == "size":
                r_size = parse_axi_int(txt) or default_width
            elif ctag == "access":
                r_access = txt
            elif ctag == "description":
                r_desc = txt
            elif ctag == "reset":
                for rch in ch:
                    if _local_tag(rch.tag) == "value" and rch.text:
                        r_reset = parse_axi_int(rch.text.strip())
            elif ctag == "field":
                f_name = ""
                f_off = 0
                f_wid = 1
                f_acc = r_access
                f_desc = ""
                for fch in ch:
                    ftag = _local_tag(fch.tag)
                    ftxt = (fch.text or "").strip()
                    if ftag == "name":
                        f_name = ftxt
                    elif ftag == "bitOffset":
                        f_off = parse_axi_int(ftxt) or 0
                    elif ftag == "bitWidth":
                        f_wid = parse_axi_int(ftxt) or 1
                    elif ftag == "access":
                        f_acc = ftxt
                    elif ftag == "description":
                        f_desc = ftxt
                if f_name:
                    fields.append(
                        AxiBitField(
                            name=f_name,
                            bit_offset=f_off,
                            bit_width=f_wid,
                            access=f_acc,
                            description=f_desc,
                        )
                    )
        if not r_name or r_off is None:
            return None
        fields.sort(key=lambda f: f.bit_offset)
        return AxiRegister(
            name=r_name,
            offset=r_off,
            width=r_size,
            access=r_access,
            reset_value=r_reset,
            description=r_desc,
            fields=fields,
        )

    @staticmethod
    def _parse_hdl_register_map(text: str, source_path: str) -> Optional[AxiRegisterMap]:
        low_path = source_path.lower()
        is_vhdl = low_path.endswith((".vhd", ".vhdl")) or "package " in text.lower()
        kind = "vhdl" if is_vhdl else "verilog"

        pkg_name = Path(source_path).stem
        m_pkg = re.search(r"\bpackage\s+([A-Za-z0-9_]+)\s+is\b", text, re.IGNORECASE)
        if m_pkg:
            pkg_name = re.sub(r"_regs(?:_pkg)?$", "", m_pkg.group(1), flags=re.IGNORECASE)
        else:
            m_mod = re.search(r"\bmodule\s+([A-Za-z0-9_]+)\b", text)
            if m_mod:
                pkg_name = m_mod.group(1)

        revision: Optional[int] = None
        default_base: Optional[int] = None
        range_bytes: Optional[int] = None

        regs_by_key: Dict[str, AxiRegister] = {}
        reg_order: List[str] = []
        current_reg_comment: Optional[str] = None
        current_field_comment: Optional[Tuple[str, str]] = None

        re_reg_comment = re.compile(r"--\s*Register\s+'([^']+)'", re.IGNORECASE)
        re_fld_comment = re.compile(r"--\s*Field\s+'([^'.]+)\.([^']+)'", re.IGNORECASE)
        re_vhdl_const = re.compile(
            r"^\s*constant\s+([A-Za-z0-9_]+)\s*:\s*([^:=]+):=\s*([^;]+);",
            re.IGNORECASE,
        )
        re_vlog_param = re.compile(
            r"^\s*(?:localparam|parameter)\s+(?:[A-Za-z0-9_\[\]:\s]+?\s+)?([A-Za-z0-9_]+)\s*=\s*([^;,)]+)",
        )

        field_accum: Dict[Tuple[str, str], Dict[str, Any]] = {}

        for raw_ln in text.splitlines():
            mrc = re_reg_comment.search(raw_ln)
            if mrc:
                current_reg_comment = mrc.group(1)
                current_field_comment = None
                continue
            mfc = re_fld_comment.search(raw_ln)
            if mfc:
                current_field_comment = (mfc.group(1), mfc.group(2))
                continue

            if is_vhdl:
                mc = re_vhdl_const.match(raw_ln)
                if not mc:
                    continue
                cname, _, cexpr = mc.group(1), mc.group(2).strip(), mc.group(3).strip()
                # Strip unsigned'(x"...") or std_logic_vector'("...")
                m_inner_hex = re.search(r'[xX]"([0-9a-fA-F_]+)"', cexpr)
                m_inner_bin = re.search(r'"([01_]+)"', cexpr)
                if m_inner_hex:
                    val = int(m_inner_hex.group(1).replace("_", ""), 16)
                elif m_inner_bin:
                    val = int(m_inner_bin.group(1).replace("_", ""), 2)
                else:
                    val = parse_axi_int(cexpr)
                if val is None:
                    continue

                up = cname.upper()
                if up.endswith("_REVISION"):
                    revision = val
                    continue
                if up.endswith("_DEFAULT_BASEADDR") or up == "DEFAULT_BASEADDR":
                    default_base = val
                    continue
                if up.endswith("_RANGE_BYTES") or up == "RANGE_BYTES":
                    range_bytes = val
                    continue

                if up.endswith("_BIT_OFFSET"):
                    stem_u = up[: -len("_BIT_OFFSET")]
                    rkey, fname = XilinxAxiDesign._resolve_field_owner(
                        stem_u, current_field_comment, regs_by_key
                    )
                    field_accum.setdefault((rkey, fname), {})["bit_offset"] = val
                    continue
                if up.endswith("_BIT_WIDTH"):
                    stem_u = up[: -len("_BIT_WIDTH")]
                    rkey, fname = XilinxAxiDesign._resolve_field_owner(
                        stem_u, current_field_comment, regs_by_key
                    )
                    field_accum.setdefault((rkey, fname), {})["bit_width"] = val
                    continue
                if up.endswith("_RESET"):
                    stem_u = up[: -len("_RESET")]
                    rkey, fname = XilinxAxiDesign._resolve_field_owner(
                        stem_u, current_field_comment, regs_by_key
                    )
                    field_accum.setdefault((rkey, fname), {})["reset_value"] = val
                    continue

                if up.endswith(("_OFFSET", "_ADDR")):
                    suffix = "_OFFSET" if up.endswith("_OFFSET") else "_ADDR"
                    raw_rname = cname[: -len(suffix)]
                    disp_name = current_reg_comment or raw_rname.lower()
                    rkey = raw_rname.upper()
                    if rkey not in regs_by_key:
                        regs_by_key[rkey] = AxiRegister(name=disp_name, offset=val)
                        reg_order.append(rkey)
                    current_reg_comment = None
            else:
                mv = re_vlog_param.match(raw_ln)
                if not mv:
                    continue
                pname, pexpr = mv.group(1), mv.group(2).strip()
                up = pname.upper()
                if not (up.startswith(("REG_", "ADDR_")) or up.endswith(("_OFFSET", "_ADDR"))):
                    continue
                if up in ("REG_ADDR", "ADDR_WIDTH", "AXI_ADDR_WIDTH"):
                    continue
                val = parse_axi_int(pexpr)
                if val is None:
                    continue
                rkey = up
                if rkey not in regs_by_key:
                    regs_by_key[rkey] = AxiRegister(name=pname, offset=val)
                    reg_order.append(rkey)

        for (rkey, fname), fdict in field_accum.items():
            reg_obj = regs_by_key.get(rkey)
            if reg_obj is None:
                continue
            reg_obj.fields.append(
                AxiBitField(
                    name=fname,
                    bit_offset=int(fdict.get("bit_offset", 0)),
                    bit_width=int(fdict.get("bit_width", 32)),
                    reset_value=fdict.get("reset_value"),
                )
            )
            if reg_obj.reset_value is None and fname.lower() == "value" and "reset_value" in fdict:
                reg_obj.reset_value = fdict["reset_value"]

        registers = [regs_by_key[k] for k in reg_order]
        for r in registers:
            r.fields.sort(key=lambda f: f.bit_offset)
        registers.sort(key=lambda r: (r.offset, r.name))

        if not registers and default_base is None and revision is None:
            return None

        return AxiRegisterMap(
            name=pkg_name,
            source_path=source_path,
            source_kind=kind,
            revision=revision,
            default_baseaddr=default_base,
            range_bytes=range_bytes,
            registers=registers,
        )

    @staticmethod
    def _resolve_field_owner(
        stem_upper: str,
        comment_hint: Optional[Tuple[str, str]],
        regs_by_key: Dict[str, AxiRegister],
    ) -> Tuple[str, str]:
        if comment_hint is not None:
            reg_c, fld_c = comment_hint
            if reg_c.upper() in regs_by_key:
                return (reg_c.upper(), fld_c)
        # Match longest known register key prefix
        for rkey in sorted(regs_by_key.keys(), key=len, reverse=True):
            if stem_upper.startswith(rkey + "_"):
                return (rkey, stem_upper[len(rkey) + 1 :].lower())
        return (stem_upper, "value")

    @classmethod
    def _fuse_collected_entries(
        cls,
        source_path: str,
        source_format: str,
        entries: List[Tuple[str, bytes]],
    ) -> "XilinxAxiDesign":
        bd_designs: List[XilinxAxiDesign] = []
        tcl_designs: List[XilinxAxiDesign] = []
        reg_maps: List[AxiRegisterMap] = []
        ipxact_cells: Dict[str, AxiIpCell] = {}

        for rel, raw in entries:
            low = posixpath.basename(rel).lower()
            try:
                if low.endswith(".bd"):
                    s = raw.lstrip()
                    if s.startswith(b"{"):
                        bd_designs.append(cls.from_bd_json(raw, name=rel))
                    elif s.startswith(b"<"):
                        bd_designs.append(cls.from_bd_xml(raw, name=rel))
                elif low.endswith(".tcl"):
                    td = cls.from_bd_tcl(raw, name=rel)
                    if td.cells or td.segments:
                        tcl_designs.append(td)
                elif low == "component.xml":
                    ipd = cls.from_ipxact(raw, name=rel)
                    reg_maps.extend(ipd.register_maps)
                    for c in ipd.cells:
                        ipxact_cells[c.vlnv] = c
                elif low.endswith((".vhd", ".vhdl", ".v", ".sv")):
                    hd = cls.from_hdl_regs(raw, name=rel)
                    reg_maps.extend(hd.register_maps)
            except XilinxAxiError:
                continue

        # Prefer populated .bd with segments, else populated .tcl with most segments
        populated_bds = [d for d in bd_designs if d.segments or d.cells]
        populated_bds.sort(key=lambda d: (len(d.segments), len(d.cells)), reverse=True)
        tcl_designs.sort(key=lambda d: (len(d.segments), len(d.cells)), reverse=True)

        if populated_bds:
            primary = populated_bds[0]
        elif tcl_designs:
            primary = tcl_designs[0]
        elif bd_designs:
            primary = bd_designs[0]
        else:
            primary = cls(
                source_path=source_path,
                source_format=source_format,
                design_name=Path(source_path).stem,
            )

        sub_summaries: List[Dict[str, Any]] = []
        for sub in bd_designs + tcl_designs:
            sub_summaries.append(
                {
                    "path": sub.source_path,
                    "format": sub.source_format,
                    "design_name": sub.design_name,
                    "device": sub.device,
                    "board_part": sub.board_part,
                    "cell_count": len(sub.cells),
                    "segment_count": len(sub.segments),
                    "segments": [
                        {
                            "slave_instance": s.slave_instance,
                            "slave_vlnv": s.slave_vlnv,
                            "base_address": f"0x{s.base_address:010x}",
                            "size": f"0x{s.size:x}",
                        }
                        for s in sub.segments
                    ],
                }
            )

        # Propagate IP-XACT VLNV to sibling HDL register maps in the same IP directory
        for sm in reg_maps:
            if sm.source_kind != "ipxact" or not sm.vlnv:
                continue
            ip_root = sm.source_path.split(".srcs/", 1)[0] if ".srcs/" in sm.source_path else posixpath.dirname(sm.source_path)
            for hm in reg_maps:
                if hm.source_kind != "ipxact" and hm.registers and not hm.vlnv:
                    if ip_root and hm.source_path.startswith(ip_root):
                        hm.vlnv = sm.vlnv

        # Deduplicate register maps (prefer HDL maps with concrete registers over empty IP-XACT stubs)
        hdl_maps = [rm for rm in reg_maps if rm.registers]
        stub_maps = [rm for rm in reg_maps if not rm.registers]
        covered_names = {_norm_stem(rm.name) for rm in hdl_maps}
        covered_vlnvs = {rm.vlnv for rm in hdl_maps if rm.vlnv}
        merged_maps = list(hdl_maps)
        for sm in stub_maps:
            if _norm_stem(sm.name) not in covered_names and (not sm.vlnv or sm.vlnv not in covered_vlnvs):
                merged_maps.append(sm)

        primary.source_path = source_path
        primary.source_format = source_format
        primary.register_maps = merged_maps
        primary.sub_designs = sub_summaries
        primary._link_register_maps_to_segments()
        primary._finalize_design_findings()
        return primary

    def _link_register_maps_to_segments(self) -> None:
        if not self.register_maps or not self.segments:
            return
        for seg in self.segments:
            if seg.register_map_name:
                continue
            _, _, vlnv_ip, _ = split_vlnv(seg.slave_vlnv)
            cand_tokens = {
                _norm_stem(seg.slave_instance),
                _norm_stem(vlnv_ip),
            } - {""}
            best: Optional[AxiRegisterMap] = None
            best_score = -1
            for rm in self.register_maps:
                rm_norm = _norm_stem(rm.name)
                _, _, rm_vlnv_ip, _ = split_vlnv(rm.vlnv)
                score = 0
                if seg.slave_vlnv and rm.vlnv and seg.slave_vlnv == rm.vlnv:
                    score += 10
                for tok in cand_tokens:
                    if tok == rm_norm or (rm_vlnv_ip and tok == _norm_stem(rm_vlnv_ip)):
                        score += 8
                    elif len(tok) >= 5 and (tok in rm_norm or rm_norm in tok):
                        score += 5
                if rm.default_baseaddr == seg.base_address:
                    score += 4
                if rm.registers:
                    score += 12
                if score > best_score and score >= 5:
                    best_score = score
                    best = rm
            if best is not None:
                seg.register_map_name = best.name

    @staticmethod
    def _detect_aperture_overlaps(
        ranges: List[Tuple[str, int, int]],
        layer: str,
    ) -> List[Dict[str, Any]]:
        valid = sorted(
            ((nm, b, s) for nm, b, s in ranges if s > 0),
            key=lambda item: (item[1], item[2], item[0]),
        )
        overlaps: List[Dict[str, Any]] = []
        for i in range(len(valid)):
            nm_a, base_a, size_a = valid[i]
            end_a = base_a + size_a
            for j in range(i + 1, len(valid)):
                nm_b, base_b, size_b = valid[j]
                if base_b >= end_a:
                    break
                overlaps.append(
                    {
                        "layer": layer,
                        "first": nm_a,
                        "first_range": f"0x{base_a:x}..0x{end_a - 1:x}",
                        "second": nm_b,
                        "second_range": f"0x{base_b:x}..0x{base_b + size_b - 1:x}",
                    }
                )
        return overlaps

    def _finalize_design_findings(self) -> None:
        self._link_register_maps_to_segments()
        findings: List[Dict[str, str]] = []

        # 1. Embedded ILA / VIO debug IP inside Block Design
        for cell in self.cells:
            if cell.ip_name in ("ila", "system_ila", "axis_ila"):
                nprobes = cell.parameters.get("C_NUM_OF_PROBES", "?")
                findings.append(
                    {
                        "severity": "LOW",
                        "category": "DEBUG_CORE",
                        "title": f"Embedded Vivado ILA core in block design ({cell.name})",
                        "detail": f"vlnv={cell.vlnv} probes={nprobes}",
                    }
                )
            elif cell.ip_name in ("vio", "axis_vio"):
                findings.append(
                    {
                        "severity": "HIGH",
                        "category": "VIO_RUNTIME_INJECTION",
                        "title": f"Embedded Vivado VIO runtime injection core ({cell.name})",
                        "detail": f"vlnv={cell.vlnv}",
                    }
                )

        # 2. Overlapping AXI segments
        axi_overlaps = self._detect_aperture_overlaps(
            [(s.slave_instance, s.base_address, s.size) for s in self.segments],
            "axi",
        )
        for ov in axi_overlaps:
            findings.append(
                {
                    "severity": "HIGH",
                    "category": "AXI_OVERLAP",
                    "title": f"Overlapping AXI address segments ({ov['first']} vs {ov['second']})",
                    "detail": f"{ov['first']}={ov['first_range']} overlaps {ov['second']}={ov['second_range']}",
                }
            )

        # 3. Register map range vs AXI segment aperture check
        rm_by_name = {rm.name: rm for rm in self.register_maps}
        for seg in self.segments:
            rm = rm_by_name.get(seg.register_map_name or "")
            if rm is None:
                continue
            max_reg_end = max((r.offset + max(r.width // 8, 4) for r in rm.registers), default=0)
            declared_span = max(rm.range_bytes or 0, max_reg_end)
            if rm.source_kind != "ipxact" and declared_span > seg.size:
                findings.append(
                    {
                        "severity": "HIGH",
                        "category": "APERTURE_TRUNCATION",
                        "title": f"Register map {rm.name} exceeds AXI segment {seg.slave_instance}",
                        "detail": f"required_bytes=0x{declared_span:x} > segment_size=0x{seg.size:x} @ 0x{seg.base_address:x}",
                    }
                )

        # 4. Connected AXI slave IP cells lacking an address segment
        mapped_slaves = {s.slave_instance for s in self.segments}
        for ic in self.interconnects:
            for mport, target in sorted(ic.master_ports.items()):
                slave_inst = target.split("/", 1)[0]
                if slave_inst and slave_inst not in mapped_slaves:
                    findings.append(
                        {
                            "severity": "MEDIUM",
                            "category": "UNMAPPED_AXI_SLAVE",
                            "title": f"AXI interconnect slave {slave_inst} has no assigned address segment",
                            "detail": f"port={ic.name}/{mport} target={target}",
                        }
                    )

        self.findings = findings

    def _emit_correlation_findings(self, corr: DtboAxiCorrelation) -> None:
        if corr.uio_nodes:
            self.findings.append(
                {
                    "severity": "MEDIUM",
                    "category": "UIO_MMIO_SURFACE",
                    "title": f"DTBO exposes {len(corr.uio_nodes)} userspace generic-uio MMIO peripherals",
                    "detail": (
                        f"firmware={corr.firmware_name or 'n/a'} "
                        f"exact_or_renamed_matches={sum(1 for m in corr.matches if m.status != 'SIZE_MISMATCH')}"
                    ),
                }
            )
        for m in corr.matches:
            if m.status == "SIZE_MISMATCH":
                self.findings.append(
                    {
                        "severity": "HIGH",
                        "category": "DTBO_SIZE_MISMATCH",
                        "title": f"DTBO vs AXI aperture size mismatch at 0x{m.base_address:x}",
                        "detail": (
                            f"dtbo={m.dtbo_uio_name}(0x{m.dtbo_size:x}) vs "
                            f"axi={m.axi_slave_instance}(0x{m.axi_size:x})"
                        ),
                    }
                )
            elif m.status == "RENAMED_INSTANCE_MATCH":
                self.findings.append(
                    {
                        "severity": "INFO",
                        "category": "DTBO_INSTANCE_DRIFT",
                        "title": f"Renamed IP instance at 0x{m.base_address:x}",
                        "detail": f"axi={m.axi_slave_instance} -> dtbo={m.dtbo_uio_name} (size=0x{m.dtbo_size:x})",
                    }
                )
            if m.irq_matches is False:
                self.findings.append(
                    {
                        "severity": "MEDIUM",
                        "category": "DTBO_IRQ_MISMATCH",
                        "title": f"DTBO vs Block Design GIC SPI mismatch on {m.dtbo_uio_name}",
                        "detail": f"dtbo_spi={m.dtbo_irq_spi} vs bd_spi={m.bd_gic_spi}",
                    }
                )
        for un_dtbo in corr.unmapped_dtbo_nodes:
            self.findings.append(
                {
                    "severity": "MEDIUM",
                    "category": "UNMAPPED_DTBO_NODE",
                    "title": f"DTBO UIO node missing from AXI block design ({un_dtbo})",
                    "detail": f"dtbo={Path(corr.dtbo_path).name}",
                }
            )
        for un_axi in corr.unmapped_axi_segments:
            self.findings.append(
                {
                    "severity": "LOW",
                    "category": "UNMAPPED_AXI_SEGMENT",
                    "title": f"AXI block-design segment not exposed in DTBO ({un_axi})",
                    "detail": f"dtbo={Path(corr.dtbo_path).name}",
                }
            )
        for ov in corr.overlapping_apertures:
            if ov["layer"] == "dtbo":
                self.findings.append(
                    {
                        "severity": "HIGH",
                        "category": "DTBO_OVERLAP",
                        "title": f"Overlapping DTBO MMIO apertures ({ov['first']} vs {ov['second']})",
                        "detail": f"{ov['first']}={ov['first_range']} overlaps {ov['second']}={ov['second_range']}",
                    }
                )
