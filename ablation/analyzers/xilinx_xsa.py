"""Pure-stdlib Xilinx/AMD Hardware-Handoff (.xsa/.hwh/.bda/.mmi), MicroBlaze PLM/PSM ELF, and PetaLinux Multi-SLR Auditor.

Supports:
  1. Xilinx Support Archive (.xsa) ZIP containers (on disk, in-memory bytes, or nested inside PetaLinux project-spec tarballs):
     - xsa.xml, xsa.json, and sysdef.xml platform metadata, Vivado build release, IDCODE, SSIT multi-SLR count, and embedded files inventory.
     - Hardware Handoff (.hwh) XML modules, VLNV IP inventory, clock frequencies, interrupt wiring, external ports, and 64-bit NoC/AXI memory maps (with DTD/XXE-safe XML parsing).
     - Block Design Address (.bda) GraphJS JSON and XML address segment graphs.
  2. BRAM Memory Map Info (.mmi) XML (MmiMemoryMap):
     - Both classic MicroBlaze/Zynq <Processor><AddressSpace><BusBlock><BitLane> and Vivado Versal/XPM <MemoryArray><MemoryLayout><BRAM> schemas, computing capacity and SLR distribution.
  3. MicroBlaze Firmware ELF Analyzer (MicroBlazeElfSummary):
     - EM_MICROBLAZE (189 and legacy 0xBAAD) little-endian and big-endian ELF32 headers, PT_LOAD memory maps (Versal PMC PPU RAM 0xF0200000, Versal FPD PSM RAM 0xFFC00000, ZynqMP PMU RAM 0xFFDC0000, soft-core LMB BRAM 0x00000000), symbol tables (XPlmi_*, XPlm_*, XLoader_*, XSecure_*, XPm_*, XPsmFw_*, SSIT multi-SLR handlers), and MicroBlazeDecoder / MicroBlazeCFGBuilder instruction and control-flow recovery.
  4. PetaLinux project-spec/ and Multi-SLR .bif/.pdi/.cdo/.rnpi/.rcdo Handoff & Security Auditor:
     - Reconciles .xsa payloads against external project-spec/hw-description/ extractions across SLR0..SLR3 via VersalPdi and XilinxNpiHex, parses ASCII CDO scripts and Bootgen .bif specifications, and audits PetaLinux configs/ and meta-user/ Yocto recipes for unauthenticated boot partitions, default root credentials, debug-tweaks, tcf-agent, peekpoke, cleartext inetd services, and U-Boot script handling.
"""

from __future__ import annotations

import difflib
import hashlib
import io
import json
import os
import re
import struct
import tarfile
import xml.etree.ElementTree as ET
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, BinaryIO, Dict, Iterable, List, Optional, Sequence, Tuple, Union

from .microblaze_cfg import MicroBlazeCFGBuilder
from .microblaze_decoder import MicroBlazeDecoder
from .versal_pdi import VersalPdi
from .xilinx_npi import XilinxNpiHex


# ---------------------------------------------------------------------------
# Limits & Constants
# ---------------------------------------------------------------------------

MAX_XSA_ARCHIVE_BYTES = 512 * 1024 * 1024
MAX_ARCHIVE_ENTRIES = 4096
MAX_MEMBER_BYTES = 256 * 1024 * 1024
MAX_XML_BYTES = 64 * 1024 * 1024
MAX_XML_ELEMENTS = 600_000
DEFAULT_MAX_FULL_NPI_BYTES = 16 * 1024 * 1024

ELF_MAGIC = b"\x7fELF"
ELFCLASS32 = 1
ELFDATA2LSB = 1
ELFDATA2MSB = 2
EM_MICROBLAZE = 189
EM_MICROBLAZE_OLD = 0xBAAD  # 47789

PT_LOAD = 1
SHT_SYMTAB = 2
SHT_DYNSYM = 11
STT_OBJECT = 1
STT_FUNC = 2


class XilinxXsaError(ValueError):
    """Raised on malformed, oversized, or unsafe XSA/HWH/MMI/ELF/PetaLinux inputs."""


# ---------------------------------------------------------------------------
# Privacy Redaction & Safe XML / Path Helpers
# ---------------------------------------------------------------------------

_HOME_PATH_RE = re.compile(
    r"/(?:home|users|Users|scratch)/[A-Za-z0-9._-]+",
)
_UNIX_USER_PATH_RE = re.compile(
    r"/(unix/(?:atlas|pdp|hep)|afs/[A-Za-z0-9._-]+/user/[A-Za-z0-9]|cern\.ch/user/[A-Za-z0-9])/([A-Za-z0-9._-]+)",
)
_LAB_TFTP_USER_RE = re.compile(
    r"(/(?:lab|export)/[A-Za-z0-9._-]+/(?:tftpboot|temp|users|work|scratch))/[A-Za-z0-9._-]+",
)
_PROJ_BUILD_USER_RE = re.compile(
    r"(/proj/(?:xhd|xbuilds)/[A-Za-z0-9._-]+)/[A-Za-z0-9._-]+",
)
_TMP_USER_DIR_RE = re.compile(
    r"(/tmp)/[A-Za-z0-9._-]+",
)
_GIT_HEADER_RE = re.compile(
    r"(?im)^(\s*(?:Author|From|Signed-off-by|Reviewed-by|Acked-by|Tested-by|Cc):\s*)([^\r\n]+)$",
)
_EMAIL_RE = re.compile(
    r"\b[A-Za-z0-9._%+-]+@([A-Za-z0-9.-]+\.[A-Za-z]{2,})\b",
)
_DOCTYPE_OR_ENTITY_RE = re.compile(
    rb"<!\s*(?:DOCTYPE|ENTITY)\b",
    re.IGNORECASE,
)


def redact_personal_identifiers(text: str) -> str:
    """Redact personal usernames, human author headers, and user build directories."""
    if not text:
        return text
    out = _GIT_HEADER_RE.sub(r"\1<redacted>", text)
    out = _HOME_PATH_RE.sub("/home/<redacted>", out)
    out = _UNIX_USER_PATH_RE.sub(r"/\1/<redacted>", out)
    out = _LAB_TFTP_USER_RE.sub(r"\1/<redacted>", out)
    out = _PROJ_BUILD_USER_RE.sub(r"\1/<redacted>", out)
    out = _TMP_USER_DIR_RE.sub(r"\1/<redacted>", out)
    out = _EMAIL_RE.sub(r"<redacted>@\1", out)
    return out


def _validate_archive_member_name(name: str) -> str:
    norm = name.replace("\\", "/")
    if norm.startswith("/") or norm.startswith("../") or "/../" in norm or norm == "..":
        raise XilinxXsaError(f"unsafe archive member path: {name!r}")
    return norm.lstrip("./")


def _parse_int(value: Optional[str], default: int = 0) -> int:
    if value is None:
        return default
    raw = value.strip()
    if not raw:
        return default
    try:
        if raw.lower().startswith("0x"):
            return int(raw, 16)
        return int(raw, 10)
    except ValueError:
        try:
            return int(raw, 16)
        except ValueError:
            return default


def safe_xml_fromstring(
    xml_input: Union[str, bytes],
    *,
    label: str = "<xml>",
    max_bytes: int = MAX_XML_BYTES,
    max_elements: int = MAX_XML_ELEMENTS,
) -> ET.Element:
    """Parse XML safely after rejecting DTD/DOCTYPE/ENTITY declarations and oversized payloads."""
    raw = xml_input.encode("utf-8") if isinstance(xml_input, str) else bytes(xml_input)
    if len(raw) > max_bytes:
        raise XilinxXsaError(f"XML input {label} exceeds {max_bytes} bytes ({len(raw)} bytes)")
    if raw.startswith(b"\xef\xbb\xbf"):
        raw = raw[3:]
    if _DOCTYPE_OR_ENTITY_RE.search(raw):
        raise XilinxXsaError(f"DTD/XXE declaration rejected in XML input {label}")
    try:
        text = raw.decode("utf-8", errors="replace").lstrip("\ufeff")
        root = ET.fromstring(text)
    except ET.ParseError as exc:
        raise XilinxXsaError(f"malformed XML in {label}: {exc}") from exc

    elem_count = 0
    for _ in root.iter():
        elem_count += 1
        if elem_count > max_elements:
            raise XilinxXsaError(f"XML element count in {label} exceeds {max_elements}")
    return root


def _strip_ns(tag: str) -> str:
    if "}" in tag:
        return tag.split("}", 1)[1]
    return tag


# ---------------------------------------------------------------------------
# 1. BRAM Memory Map Info (.mmi) XML Analyzer
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class MmiBramLane:
    mem_type: str
    placement: str
    slr_index: Optional[int]
    msb: int
    lsb: int
    addr_begin: int
    addr_end: int
    parity_on: bool = False
    parity_bits: int = 0
    read_width_a: Optional[int] = None
    read_width_b: Optional[int] = None
    bit_layout: str = ""

    @property
    def data_width_bits(self) -> int:
        return abs(self.msb - self.lsb) + 1

    @property
    def depth_words(self) -> int:
        return max(0, self.addr_end - self.addr_begin + 1)

    @property
    def capacity_bits(self) -> int:
        return self.depth_words * (self.data_width_bits + self.parity_bits)

    @property
    def capacity_bytes(self) -> int:
        return (self.depth_words * self.data_width_bits) // 8

    def to_dict(self) -> Dict[str, Any]:
        return {
            "mem_type": self.mem_type,
            "placement": self.placement,
            "slr_index": self.slr_index,
            "msb": self.msb,
            "lsb": self.lsb,
            "data_width_bits": self.data_width_bits,
            "addr_begin": self.addr_begin,
            "addr_end": self.addr_end,
            "depth_words": self.depth_words,
            "parity_on": self.parity_on,
            "parity_bits": self.parity_bits,
            "read_width_a": self.read_width_a,
            "read_width_b": self.read_width_b,
            "bit_layout": self.bit_layout,
            "capacity_bits": self.capacity_bits,
            "capacity_bytes": self.capacity_bytes,
        }


@dataclass(frozen=True)
class MmiAddressBlock:
    schema_kind: str  # "processor" or "memory_array"
    inst_path: str
    name: str
    endianness: str
    memory_type: str
    core_data_width: int
    begin_addr: int
    end_addr: int
    lanes: Tuple[MmiBramLane, ...]

    @property
    def capacity_bytes(self) -> int:
        return sum(lane.capacity_bytes for lane in self.lanes)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "schema_kind": self.schema_kind,
            "inst_path": self.inst_path,
            "name": self.name,
            "endianness": self.endianness,
            "memory_type": self.memory_type,
            "core_data_width": self.core_data_width,
            "begin_addr": self.begin_addr,
            "begin_addr_hex": f"{self.begin_addr:#x}",
            "end_addr": self.end_addr,
            "end_addr_hex": f"{self.end_addr:#x}",
            "lane_count": len(self.lanes),
            "capacity_bytes": self.capacity_bytes,
            "lanes": [lane.to_dict() for lane in self.lanes],
        }


@dataclass(frozen=True)
class MmiMemoryMap:
    label: str
    version: str
    part: str
    drc_rules: Dict[str, str]
    blocks: Tuple[MmiAddressBlock, ...]

    @property
    def report_type(self) -> str:
        return "xilinx_mmi"

    @property
    def lanes(self) -> List[MmiBramLane]:
        return [lane for blk in self.blocks for lane in blk.lanes]

    @property
    def total_bram_primitives(self) -> int:
        return sum(len(blk.lanes) for blk in self.blocks)

    @property
    def total_capacity_bits(self) -> int:
        return sum(lane.capacity_bits for blk in self.blocks for lane in blk.lanes)

    @property
    def total_capacity_bytes(self) -> int:
        return sum(lane.capacity_bytes for blk in self.blocks for lane in blk.lanes)

    @property
    def total_parity_bits(self) -> int:
        return sum(lane.depth_words * lane.parity_bits for blk in self.blocks for lane in blk.lanes)

    @property
    def primitive_counts(self) -> Dict[str, int]:
        counts: Dict[str, int] = {}
        for lane in self.lanes:
            counts[lane.mem_type] = counts.get(lane.mem_type, 0) + 1
        return dict(sorted(counts.items()))

    @property
    def slr_distribution(self) -> Dict[str, Dict[str, int]]:
        dist: Dict[str, Dict[str, int]] = {}
        for lane in self.lanes:
            key = f"SLR{lane.slr_index}" if lane.slr_index is not None else "SLR_UNSPECIFIED"
            bucket = dist.setdefault(key, {"primitives": 0, "capacity_bytes": 0, "capacity_bits": 0})
            bucket["primitives"] += 1
            bucket["capacity_bytes"] += lane.capacity_bytes
            bucket["capacity_bits"] += lane.capacity_bits
        return dict(sorted(dist.items()))

    @classmethod
    def from_file(cls, path: Union[str, Path]) -> "MmiMemoryMap":
        p = Path(path)
        if p.stat().st_size > MAX_XML_BYTES:
            raise XilinxXsaError(f"MMI file exceeds {MAX_XML_BYTES} bytes: {p}")
        return cls.from_xml(p.read_bytes(), label=p.name)

    @classmethod
    def from_xml(cls, xml_input: Union[str, bytes], label: str = "<mmi>") -> "MmiMemoryMap":
        root = safe_xml_fromstring(xml_input, label=label)
        if _strip_ns(root.tag) != "MemInfo":
            raise XilinxXsaError(f"expected <MemInfo> root in {label}, found <{root.tag}>")

        ver_major = root.attrib.get("Version", "")
        ver_minor = root.attrib.get("Minor", "")
        version = f"{ver_major}.{ver_minor}".strip(".")

        part = ""
        for opt in root.findall("./Config/Option"):
            if opt.attrib.get("Name", "").lower() == "part":
                part = opt.attrib.get("Val", "")
                break

        drc_rules: Dict[str, str] = {}
        for rule in root.findall("./DRC/Rule"):
            rname = rule.attrib.get("Name", "")
            if rname:
                drc_rules[rname] = rule.attrib.get("Val", "")

        blocks: List[MmiAddressBlock] = []

        # Dialect 1: <Processor Endianness=... InstPath=...><AddressSpace><BusBlock><BitLane>
        for proc in root.findall("./Processor"):
            endian = proc.attrib.get("Endianness", "")
            inst_path = proc.attrib.get("InstPath", "")
            for aspace in proc.findall("./AddressSpace"):
                as_name = aspace.attrib.get("Name", "")
                as_begin = _parse_int(aspace.attrib.get("Begin"), 0)
                as_end = _parse_int(aspace.attrib.get("End"), 0)
                lanes: List[MmiBramLane] = []
                for bblk in aspace.findall("./BusBlock"):
                    for bl in bblk.findall("./BitLane"):
                        lanes.append(cls._parse_lane_elem(bl))
                max_msb = max((ln.msb for ln in lanes), default=-1)
                min_lsb = min((ln.lsb for ln in lanes), default=0)
                width = (max_msb - min_lsb + 1) if max_msb >= min_lsb else 0
                blocks.append(
                    MmiAddressBlock(
                        schema_kind="processor",
                        inst_path=inst_path,
                        name=as_name,
                        endianness=endian,
                        memory_type=aspace.attrib.get("MemType", "BRAM"),
                        core_data_width=width,
                        begin_addr=as_begin,
                        end_addr=as_end,
                        lanes=tuple(lanes),
                    )
                )

        # Dialect 2: <MemoryArray InstPath=...><MemoryLayout CoreMemory_Width=...><BRAM>
        for marray in root.findall("./MemoryArray"):
            inst_path = marray.attrib.get("InstPath", "")
            mem_prim = marray.attrib.get("MemoryPrimitive", "")
            for mlayout in marray.findall("./MemoryLayout"):
                ml_name = mlayout.attrib.get("Name", inst_path)
                core_width = _parse_int(mlayout.attrib.get("CoreMemory_Width"), 0)
                mem_type = mlayout.attrib.get("MemoryType", mem_prim or "RAM")
                lanes = [cls._parse_lane_elem(br) for br in mlayout.findall("./BRAM")]
                max_depth = max((ln.addr_end for ln in lanes), default=0)
                byte_span = ((max_depth + 1) * max(core_width, 8) // 8) - 1 if lanes else 0
                blocks.append(
                    MmiAddressBlock(
                        schema_kind="memory_array",
                        inst_path=inst_path,
                        name=ml_name,
                        endianness="Little",
                        memory_type=mem_type,
                        core_data_width=core_width,
                        begin_addr=0,
                        end_addr=max(0, byte_span),
                        lanes=tuple(lanes),
                    )
                )

        return cls(
            label=label,
            version=version,
            part=part,
            drc_rules=drc_rules,
            blocks=tuple(blocks),
        )

    @staticmethod
    def _parse_lane_elem(elem: ET.Element) -> MmiBramLane:
        mem_type = elem.attrib.get("MemType", "RAMB36")
        placement = elem.attrib.get("Placement", "")
        slr_raw = elem.attrib.get("SLRIndex")
        if slr_raw is None:
            slr_raw = elem.attrib.get("SLR_INDEX")
        slr_idx: Optional[int] = None
        if slr_raw is not None and slr_raw.strip() != "" and slr_raw.strip() != "-1":
            slr_idx = _parse_int(slr_raw, 0)

        dw = elem.find("DataWidth")
        if dw is None:
            dw = elem.find("DataWidth_PortA")
        msb = _parse_int(dw.attrib.get("MSB") if dw is not None else None, 0)
        lsb = _parse_int(dw.attrib.get("LSB") if dw is not None else None, 0)

        ar = elem.find("AddressRange")
        if ar is None:
            ar = elem.find("AddressRange_PortA")
        addr_begin = _parse_int(ar.attrib.get("Begin") if ar is not None else None, 0)
        addr_end = _parse_int(ar.attrib.get("End") if ar is not None else None, 0)

        bl = elem.find("BitLayout")
        if bl is None:
            bl = elem.find("BitLayout_PortA")
        bit_layout = bl.attrib.get("pattern", "") if bl is not None else ""

        par = elem.find("Parity")
        parity_on = False
        parity_bits = 0
        if par is not None:
            parity_on = par.attrib.get("ON", "false").lower() == "true"
            parity_bits = _parse_int(par.attrib.get("NumBits"), 0)

        rw_a = _parse_int(elem.attrib["Read_Width_A"]) if "Read_Width_A" in elem.attrib else None
        rw_b = _parse_int(elem.attrib["Read_Width_B"]) if "Read_Width_B" in elem.attrib else None

        return MmiBramLane(
            mem_type=mem_type,
            placement=placement,
            slr_index=slr_idx,
            msb=msb,
            lsb=lsb,
            addr_begin=addr_begin,
            addr_end=addr_end,
            parity_on=parity_on,
            parity_bits=parity_bits,
            read_width_a=rw_a,
            read_width_b=rw_b,
            bit_layout=bit_layout,
        )

    def to_dict(self) -> Dict[str, Any]:
        return {
            "report_type": self.report_type,
            "label": self.label,
            "version": self.version,
            "part": self.part,
            "block_count": len(self.blocks),
            "total_bram_primitives": self.total_bram_primitives,
            "primitive_counts": self.primitive_counts,
            "total_capacity_bits": self.total_capacity_bits,
            "total_capacity_bytes": self.total_capacity_bytes,
            "total_parity_bits": self.total_parity_bits,
            "slr_distribution": self.slr_distribution,
            "drc_rules": self.drc_rules,
            "blocks": [blk.to_dict() for blk in self.blocks],
        }

    def summary(self) -> str:
        lines = [
            f"MmiMemoryMap: {self.label}",
            f"  version={self.version or 'n/a'}  part={self.part or 'n/a'}  "
            f"blocks={len(self.blocks)}  primitives={self.total_bram_primitives}  "
            f"capacity={self.total_capacity_bytes} B ({self.total_capacity_bits} bits)",
        ]
        if self.primitive_counts:
            pstr = ", ".join(f"{k}={v}" for k, v in self.primitive_counts.items())
            lines.append(f"  primitive_types: {pstr}")
        if self.slr_distribution:
            sstr = ", ".join(
                f"{k}: {v['primitives']} BRAMs ({v['capacity_bytes']} B)"
                for k, v in self.slr_distribution.items()
            )
            lines.append(f"  slr_distribution: {sstr}")
        for blk in self.blocks[:8]:
            placements = ", ".join(
                f"{ln.mem_type}@{ln.placement}(SLR{ln.slr_index})[{ln.msb}:{ln.lsb}]"
                for ln in blk.lanes[:4]
            )
            if len(blk.lanes) > 4:
                placements += f", +{len(blk.lanes) - 4} more"
            lines.append(
                f"  [{blk.schema_kind}] {blk.inst_path}  width={blk.core_data_width}b  "
                f"lanes={len(blk.lanes)}  bytes={blk.capacity_bytes}  ({placements})"
            )
        if len(self.blocks) > 8:
            lines.append(f"  ... +{len(self.blocks) - 8} additional memory blocks")
        return "\n".join(lines)


# ---------------------------------------------------------------------------
# 2. Hardware Handoff (.hwh) XML & Block Design Address (.bda) Analyzers
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class HwhModule:
    instance: str
    vlnv: str
    modtype: str
    bd_name: str
    parameters: Dict[str, str] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "instance": self.instance,
            "vlnv": self.vlnv,
            "modtype": self.modtype,
            "bd_name": self.bd_name,
            "parameters": self.parameters,
        }


@dataclass(frozen=True)
class HwhMemoryRange:
    master_instance: str
    master_interface: str
    slave_instance: str
    slave_interface: str
    address_block: str
    base_addr: int
    high_addr: int
    memtype: str
    is_data: bool = True
    is_instruction: bool = True

    @property
    def size_bytes(self) -> int:
        return max(0, self.high_addr - self.base_addr + 1)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "master_instance": self.master_instance,
            "master_interface": self.master_interface,
            "slave_instance": self.slave_instance,
            "slave_interface": self.slave_interface,
            "address_block": self.address_block,
            "base_addr": self.base_addr,
            "base_addr_hex": f"{self.base_addr:#010x}",
            "high_addr": self.high_addr,
            "high_addr_hex": f"{self.high_addr:#010x}",
            "size_bytes": self.size_bytes,
            "memtype": self.memtype,
            "is_data": self.is_data,
            "is_instruction": self.is_instruction,
        }


@dataclass(frozen=True)
class HwhClockPort:
    scope: str
    port_name: str
    freq_hz: int
    signal_name: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "scope": self.scope,
            "port_name": self.port_name,
            "freq_hz": self.freq_hz,
            "freq_mhz": round(self.freq_hz / 1_000_000.0, 4) if self.freq_hz else 0.0,
            "signal_name": self.signal_name,
        }


@dataclass(frozen=True)
class HwhInterruptLink:
    source_instance: str
    source_port: str
    signal_name: str
    sensitivity: str
    targets: Tuple[str, ...]

    def to_dict(self) -> Dict[str, Any]:
        return {
            "source_instance": self.source_instance,
            "source_port": self.source_port,
            "signal_name": self.signal_name,
            "sensitivity": self.sensitivity,
            "targets": list(self.targets),
        }


@dataclass(frozen=True)
class HwhExternalPort:
    name: str
    direction: str
    left: Optional[int]
    right: Optional[int]
    sigis: str
    clk_freq_hz: Optional[int]
    signal_name: str
    connections: Tuple[str, ...]

    @property
    def width(self) -> int:
        if self.left is not None and self.right is not None:
            return abs(self.left - self.right) + 1
        return 1

    def to_dict(self) -> Dict[str, Any]:
        return {
            "name": self.name,
            "direction": self.direction,
            "width": self.width,
            "sigis": self.sigis,
            "clk_freq_hz": self.clk_freq_hz,
            "signal_name": self.signal_name,
            "connections": list(self.connections),
        }


@dataclass(frozen=True)
class HwhDesignSummary:
    label: str
    bd_type: str
    design_hierarchy: str
    vivado_version: str
    timestamp: str
    arch: str
    board: str
    device: str
    bd_name: str
    package: str
    speed_grade: str
    modules: Tuple[HwhModule, ...]
    memory_ranges: Tuple[HwhMemoryRange, ...]
    clocks: Tuple[HwhClockPort, ...]
    interrupts: Tuple[HwhInterruptLink, ...]
    external_ports: Tuple[HwhExternalPort, ...]

    @property
    def report_type(self) -> str:
        return "xilinx_hwh"

    @property
    def vlnv_counts(self) -> Dict[str, int]:
        counts: Dict[str, int] = {}
        for mod in self.modules:
            key = mod.vlnv or mod.modtype or "unknown"
            counts[key] = counts.get(key, 0) + 1
        return dict(sorted(counts.items(), key=lambda kv: (-kv[1], kv[0])))

    @property
    def unique_apertures(self) -> List[Dict[str, Any]]:
        grouped: Dict[Tuple[str, str, int, int, str], List[str]] = {}
        for mr in self.memory_ranges:
            key = (mr.slave_instance, mr.address_block, mr.base_addr, mr.high_addr, mr.memtype)
            master_ref = f"{mr.master_instance}.{mr.master_interface}"
            lst = grouped.setdefault(key, [])
            if master_ref not in lst:
                lst.append(master_ref)
        apertures: List[Dict[str, Any]] = []
        for (s_inst, ablk, base, high, mtype), masters in sorted(grouped.items(), key=lambda kv: (kv[0][2], kv[0][0])):
            apertures.append({
                "slave_instance": s_inst,
                "address_block": ablk,
                "base_addr": base,
                "base_addr_hex": f"{base:#010x}",
                "high_addr": high,
                "high_addr_hex": f"{high:#010x}",
                "size_bytes": max(0, high - base + 1),
                "memtype": mtype,
                "masters": sorted(masters),
            })
        return apertures

    @classmethod
    def from_file(cls, path: Union[str, Path], bd_type: str = "", design_hierarchy: str = "") -> "HwhDesignSummary":
        p = Path(path)
        if p.stat().st_size > MAX_XML_BYTES:
            raise XilinxXsaError(f"HWH file exceeds {MAX_XML_BYTES} bytes: {p}")
        return cls.from_xml(p.read_bytes(), label=p.name, bd_type=bd_type, design_hierarchy=design_hierarchy)

    @classmethod
    def from_xml(
        cls,
        xml_input: Union[str, bytes],
        *,
        label: str = "<hwh>",
        bd_type: str = "",
        design_hierarchy: str = "",
    ) -> "HwhDesignSummary":
        root = safe_xml_fromstring(xml_input, label=label)
        if _strip_ns(root.tag) != "EDKSYSTEM":
            raise XilinxXsaError(f"expected <EDKSYSTEM> root in {label}, found <{root.tag}>")

        vivado_version = root.attrib.get("VIVADOVERSION", "")
        timestamp = root.attrib.get("TIMESTAMP", "")
        sysinfo = root.find("SYSTEMINFO")
        si = sysinfo.attrib if sysinfo is not None else {}

        ext_ports: List[HwhExternalPort] = []
        clocks: List[HwhClockPort] = []
        seen_clocks = set()
        interrupts: List[HwhInterruptLink] = []

        for pt in root.findall("./EXTERNALPORTS/PORT"):
            pname = pt.attrib.get("NAME", "")
            pdir = pt.attrib.get("DIR", "")
            pleft = _parse_int(pt.attrib["LEFT"]) if "LEFT" in pt.attrib else None
            pright = _parse_int(pt.attrib["RIGHT"]) if "RIGHT" in pt.attrib else None
            sigis = pt.attrib.get("SIGIS", "")
            signame = pt.attrib.get("SIGNAME", "")
            cfreq = _parse_int(pt.attrib["CLKFREQUENCY"]) if "CLKFREQUENCY" in pt.attrib else None
            conns = tuple(
                f"{c.attrib.get('INSTANCE', '')}.{c.attrib.get('PORT', '')}".strip(".")
                for c in pt.findall("./CONNECTIONS/CONNECTION")
            )
            ext_ports.append(
                HwhExternalPort(
                    name=pname,
                    direction=pdir,
                    left=pleft,
                    right=pright,
                    sigis=sigis,
                    clk_freq_hz=cfreq,
                    signal_name=signame,
                    connections=conns,
                )
            )
            if (sigis == "clk" or cfreq) and cfreq:
                ck = ("EXTERNAL", pname, cfreq)
                if ck not in seen_clocks:
                    seen_clocks.add(ck)
                    clocks.append(HwhClockPort("EXTERNAL", pname, cfreq, signame))
            if sigis == "intr":
                interrupts.append(
                    HwhInterruptLink(
                        source_instance="EXTERNAL",
                        source_port=pname,
                        signal_name=signame,
                        sensitivity=pt.attrib.get("SENSITIVITY", ""),
                        targets=conns,
                    )
                )

        modules: List[HwhModule] = []
        mem_ranges: List[HwhMemoryRange] = []
        interesting_param_tokens = (
            "C_BASEADDR", "C_HIGHADDR", "C_S_AXI", "PROTOCOL", "ADDR_WIDTH",
            "DATA_WIDTH", "NUM_PROBES", "DATA_DEPTH", "MEM_SIZE", "SLR",
        )

        for mod in root.findall("./MODULES/MODULE"):
            inst = mod.attrib.get("INSTANCE", "")
            vlnv = mod.attrib.get("VLNV", "")
            modtype = mod.attrib.get("MODTYPE", "")
            kept_params: Dict[str, str] = {}
            for pm in mod.findall("./PARAMETERS/PARAMETER"):
                p_name = pm.attrib.get("NAME", "")
                p_val = pm.attrib.get("VALUE", "")
                if p_name and len(p_val) <= 128 and any(tok in p_name for tok in interesting_param_tokens):
                    if len(kept_params) < 24:
                        kept_params[p_name] = redact_personal_identifiers(p_val)

            modules.append(
                HwhModule(
                    instance=inst,
                    vlnv=vlnv,
                    modtype=modtype,
                    bd_name=si.get("NAME", ""),
                    parameters=kept_params,
                )
            )

            for mr in mod.findall("./MEMORYMAP/MEMRANGE"):
                mem_ranges.append(
                    HwhMemoryRange(
                        master_instance=inst,
                        master_interface=mr.attrib.get("MASTERBUSINTERFACE", ""),
                        slave_instance=mr.attrib.get("INSTANCE", ""),
                        slave_interface=mr.attrib.get("SLAVEBUSINTERFACE", ""),
                        address_block=mr.attrib.get("ADDRESSBLOCK", ""),
                        base_addr=_parse_int(mr.attrib.get("BASEVALUE"), 0),
                        high_addr=_parse_int(mr.attrib.get("HIGHVALUE"), 0),
                        memtype=mr.attrib.get("MEMTYPE", ""),
                        is_data=mr.attrib.get("IS_DATA", "TRUE").upper() == "TRUE",
                        is_instruction=mr.attrib.get("IS_INSTRUCTION", "TRUE").upper() == "TRUE",
                    )
                )

            for pt in mod.findall("./PORTS/PORT"):
                sigis = pt.attrib.get("SIGIS", "")
                pname = pt.attrib.get("NAME", "")
                signame = pt.attrib.get("SIGNAME", "")
                if "CLKFREQUENCY" in pt.attrib and sigis == "clk":
                    cfreq = _parse_int(pt.attrib.get("CLKFREQUENCY"), 0)
                    if cfreq > 0 and len(clocks) < 256:
                        ck = (inst, pname, cfreq)
                        if ck not in seen_clocks:
                            seen_clocks.add(ck)
                            clocks.append(HwhClockPort(inst, pname, cfreq, signame))
                if sigis == "intr" and pt.attrib.get("DIR") in ("O", "I"):
                    conns = tuple(
                        f"{c.attrib.get('INSTANCE', '')}.{c.attrib.get('PORT', '')}".strip(".")
                        for c in pt.findall("./CONNECTIONS/CONNECTION")
                    )
                    if conns and len(interrupts) < 256:
                        interrupts.append(
                            HwhInterruptLink(
                                source_instance=inst,
                                source_port=pname,
                                signal_name=signame,
                                sensitivity=pt.attrib.get("SENSITIVITY", ""),
                                targets=conns,
                            )
                        )

        return cls(
            label=label,
            bd_type=bd_type,
            design_hierarchy=design_hierarchy,
            vivado_version=vivado_version,
            timestamp=timestamp,
            arch=si.get("ARCH", ""),
            board=si.get("BOARD", ""),
            device=si.get("DEVICE", ""),
            bd_name=si.get("NAME", ""),
            package=si.get("PACKAGE", ""),
            speed_grade=si.get("SPEEDGRADE", ""),
            modules=tuple(modules),
            memory_ranges=tuple(mem_ranges),
            clocks=tuple(clocks),
            interrupts=tuple(interrupts),
            external_ports=tuple(ext_ports),
        )

    def to_dict(self) -> Dict[str, Any]:
        return {
            "report_type": self.report_type,
            "label": self.label,
            "bd_type": self.bd_type,
            "design_hierarchy": self.design_hierarchy,
            "vivado_version": self.vivado_version,
            "timestamp": self.timestamp,
            "arch": self.arch,
            "board": self.board,
            "device": self.device,
            "bd_name": self.bd_name,
            "package": self.package,
            "speed_grade": self.speed_grade,
            "module_count": len(self.modules),
            "vlnv_counts": self.vlnv_counts,
            "memory_range_count": len(self.memory_ranges),
            "unique_apertures": self.unique_apertures,
            "clock_count": len(self.clocks),
            "clocks": [c.to_dict() for c in self.clocks[:64]],
            "interrupt_count": len(self.interrupts),
            "interrupts": [intr.to_dict() for intr in self.interrupts[:64]],
            "external_port_count": len(self.external_ports),
            "external_ports": [ep.to_dict() for ep in self.external_ports[:128]],
            "modules": [m.to_dict() for m in self.modules],
        }

    def summary(self) -> str:
        lines = [
            f"HwhDesignSummary: {self.label} ({self.bd_name or 'unnamed'})",
            f"  device={self.device}{self.package}{self.speed_grade}  arch={self.arch}  "
            f"board={self.board or 'n/a'}  vivado={self.vivado_version or 'n/a'}",
            f"  modules={len(self.modules)}  mem_ranges={len(self.memory_ranges)} "
            f"(unique_apertures={len(self.unique_apertures)})  clocks={len(self.clocks)}  "
            f"interrupts={len(self.interrupts)}  ext_ports={len(self.external_ports)}",
        ]
        for ap in self.unique_apertures[:12]:
            lines.append(
                f"  aperture {ap['base_addr_hex']}..{ap['high_addr_hex']} "
                f"({ap['size_bytes']} B, {ap['memtype']}) -> {ap['slave_instance']}[{ap['address_block']}] "
                f"via {len(ap['masters'])} master(s)"
            )
        return "\n".join(lines)


@dataclass(frozen=True)
class BdaAddressEntry:
    vertex_id: str
    vert_name: str
    vert_type: str
    master_instance: str
    master_interface: str
    master_addrspace: str
    slave_instance: str
    slave_interface: str
    slave_segment: str
    slave_vlnv: str
    base_addr: int
    high_addr: int
    usage_type: str

    @property
    def size_bytes(self) -> int:
        return max(0, self.high_addr - self.base_addr + 1)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "vertex_id": self.vertex_id,
            "vert_name": self.vert_name,
            "vert_type": self.vert_type,
            "master_instance": self.master_instance,
            "master_interface": self.master_interface,
            "master_addrspace": self.master_addrspace,
            "slave_instance": self.slave_instance,
            "slave_interface": self.slave_interface,
            "slave_segment": self.slave_segment,
            "slave_vlnv": self.slave_vlnv,
            "base_addr": self.base_addr,
            "base_addr_hex": f"{self.base_addr:#010x}",
            "high_addr": self.high_addr,
            "high_addr_hex": f"{self.high_addr:#010x}",
            "size_bytes": self.size_bytes,
            "usage_type": self.usage_type,
        }


@dataclass(frozen=True)
class BdaGraphSummary:
    label: str
    format_kind: str  # "graphjs_json" or "xml"
    version: str
    vertex_count: int
    edge_count: int
    vertex_type_counts: Dict[str, int]
    address_entries: Tuple[BdaAddressEntry, ...]

    @classmethod
    def from_file(cls, path: Union[str, Path]) -> "BdaGraphSummary":
        p = Path(path)
        if p.stat().st_size > MAX_XML_BYTES:
            raise XilinxXsaError(f"BDA file exceeds {MAX_XML_BYTES} bytes: {p}")
        return cls.from_bytes(p.read_bytes(), label=p.name)

    @classmethod
    def from_bytes(cls, data: bytes, label: str = "<bda>") -> "BdaGraphSummary":
        if len(data) > MAX_XML_BYTES:
            raise XilinxXsaError(f"BDA payload {label} exceeds {MAX_XML_BYTES} bytes")
        stripped = data.lstrip()
        if stripped.startswith(b"\xef\xbb\xbf"):
            stripped = stripped[3:].lstrip()

        if stripped.startswith(b"{"):
            try:
                obj = json.loads(stripped.decode("utf-8", errors="replace"))
            except json.JSONDecodeError as exc:
                raise XilinxXsaError(f"malformed JSON BDA {label}: {exc}") from exc
            g = obj.get("graphjs", obj)
            version = str(g.get("version", "1.0"))
            raw_verts = g.get("vertices")
            vert_items: List[Tuple[str, Dict[str, Any]]] = []
            if isinstance(raw_verts, dict):
                for vid, vdata in raw_verts.items():
                    if isinstance(vdata, dict):
                        vert_items.append((str(vid), vdata))
            elif isinstance(g.get("nodes"), list):
                for idx, n in enumerate(g["nodes"]):
                    if isinstance(n, dict):
                        vid = str(n.get("id", f"N{idx}"))
                        vdata = n.get("data", n)
                        if isinstance(vdata, dict):
                            vert_items.append((vid, vdata))
            edges = g.get("edges", [])
            edge_count = len(edges) if isinstance(edges, list) else 0
            return cls._build_from_vertices(label, "graphjs_json", version, vert_items, edge_count)

        # XML / GraphML BDA fallback
        root = safe_xml_fromstring(stripped, label=label)
        key_map: Dict[str, str] = {}
        for k in root.iter():
            if _strip_ns(k.tag) == "key":
                kid = k.attrib.get("id", "")
                kname = k.attrib.get("attr.name", "") or k.attrib.get("abrv", "")
                if kid and kname:
                    key_map[kid] = kname
        vert_items = []
        edge_count = 0
        for el in root.iter():
            t = _strip_ns(el.tag)
            if t == "node":
                vid = el.attrib.get("id", f"V{len(vert_items)}")
                dmap: Dict[str, Any] = {}
                for ch in el:
                    if _strip_ns(ch.tag) == "data":
                        dk = ch.attrib.get("key", "")
                        abrv = key_map.get(dk, dk)
                        dmap[abrv] = (ch.text or "").strip()
                vert_items.append((vid, dmap))
            elif t == "edge":
                edge_count += 1
        return cls._build_from_vertices(label, "xml", root.attrib.get("version", "1.0"), vert_items, edge_count)

    @classmethod
    def _build_from_vertices(
        cls,
        label: str,
        fmt: str,
        version: str,
        vert_items: List[Tuple[str, Dict[str, Any]]],
        edge_count: int,
    ) -> "BdaGraphSummary":
        vt_counts: Dict[str, int] = {}
        entries: List[BdaAddressEntry] = []
        name_to_abrv = {
            "vert_name": "VM",
            "vert_type": "VT",
            "base_addr": "BA",
            "high_addr": "HA",
            "master_addrspace": "MA",
            "master_instance": "MX",
            "master_interface": "MI",
            "slave_instance": "SI",
            "slave_interface": "SF",
            "slave_segment": "SS",
            "slave_vlnv": "SV",
            "usage_type": "TU",
        }
        for vid, raw_d in vert_items:
            d = dict(raw_d)
            for full_k, abrv_k in name_to_abrv.items():
                if full_k in d and abrv_k not in d:
                    d[abrv_k] = d[full_k]
            vt = str(d.get("VT", "UNKNOWN"))
            vt_counts[vt] = vt_counts.get(vt, 0) + 1
            if "BA" in d and "HA" in d and str(d["BA"]).strip():
                ba_str = str(d.get("BA", "")).strip()
                ha_str = str(d.get("HA", "")).strip()
                if ba_str.lower().startswith("0x") or ba_str.isdigit():
                    entries.append(
                        BdaAddressEntry(
                            vertex_id=vid,
                            vert_name=str(d.get("VM", "")),
                            vert_type=vt,
                            master_instance=str(d.get("MX", "")).lstrip("/"),
                            master_interface=str(d.get("MI", "")),
                            master_addrspace=str(d.get("MA", "")).lstrip("/"),
                            slave_instance=str(d.get("SI", "")).lstrip("/"),
                            slave_interface=str(d.get("SF", "")),
                            slave_segment=str(d.get("SS", "")),
                            slave_vlnv=str(d.get("SV", "")),
                            base_addr=_parse_int(ba_str, 0),
                            high_addr=_parse_int(ha_str, 0),
                            usage_type=str(d.get("TU", "")),
                        )
                    )
        entries.sort(key=lambda e: (e.base_addr, e.slave_instance, e.master_interface))
        return cls(
            label=label,
            format_kind=fmt,
            version=version,
            vertex_count=len(vert_items),
            edge_count=edge_count,
            vertex_type_counts=dict(sorted(vt_counts.items())),
            address_entries=tuple(entries),
        )

    def to_dict(self) -> Dict[str, Any]:
        return {
            "label": self.label,
            "format_kind": self.format_kind,
            "version": self.version,
            "vertex_count": self.vertex_count,
            "edge_count": self.edge_count,
            "vertex_type_counts": self.vertex_type_counts,
            "address_entry_count": len(self.address_entries),
            "address_entries": [e.to_dict() for e in self.address_entries],
        }


# ---------------------------------------------------------------------------
# 3. Versal / ZynqMP / Soft-Core MicroBlaze Firmware ELF Analyzer
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class ElfProgramSegment:
    index: int
    p_type: int
    offset: int
    vaddr: int
    paddr: int
    filesz: int
    memsz: int
    flags: int

    def to_dict(self) -> Dict[str, Any]:
        return {
            "index": self.index,
            "p_type": self.p_type,
            "offset": self.offset,
            "vaddr": self.vaddr,
            "vaddr_hex": f"{self.vaddr:#010x}",
            "paddr": self.paddr,
            "paddr_hex": f"{self.paddr:#010x}",
            "filesz": self.filesz,
            "memsz": self.memsz,
            "flags": self.flags,
        }


@dataclass(frozen=True)
class ElfSectionInfo:
    name: str
    sh_type: int
    addr: int
    offset: int
    size: int
    flags: int

    def to_dict(self) -> Dict[str, Any]:
        return {
            "name": self.name,
            "sh_type": self.sh_type,
            "addr": self.addr,
            "addr_hex": f"{self.addr:#010x}",
            "offset": self.offset,
            "size": self.size,
            "flags": self.flags,
        }


@dataclass(frozen=True)
class MicroBlazeElfSummary:
    label: str
    file_size: int
    sha256: str
    endianness: str  # "little" or "big"
    e_machine: int
    entry_va: int
    role: str
    segments: Tuple[ElfProgramSegment, ...]
    sections: Tuple[ElfSectionInfo, ...]
    debug_sections: Tuple[str, ...]
    func_symbol_count: int
    object_symbol_count: int
    module_prefix_counts: Dict[str, int]
    crypto_symbols: Tuple[str, ...]
    ssit_slr_symbols: Tuple[str, ...]
    ipi_symbols: Tuple[str, ...]
    command_handler_symbols: Tuple[str, ...]
    vector_instructions: Tuple[str, ...]
    entry_instructions: Tuple[str, ...]
    text_va: int
    text_size: int
    text_total_words: int
    text_valid_words: int
    cfg_seed_count: int
    cfg_function_count: int
    cfg_block_count: int
    cfg_reachable_insns: int
    cfg_call_edges: int
    cfg_issue_count: int
    banner_strings: Tuple[str, ...]

    @property
    def report_type(self) -> str:
        return "microblaze_elf"

    @property
    def text_valid_ratio(self) -> float:
        if self.text_total_words <= 0:
            return 0.0
        return round(self.text_valid_words / self.text_total_words, 6)

    @classmethod
    def from_file(cls, path: Union[str, Path], *, max_cfg_seeds: int = 96) -> "MicroBlazeElfSummary":
        p = Path(path)
        if p.stat().st_size > MAX_MEMBER_BYTES:
            raise XilinxXsaError(f"ELF file exceeds {MAX_MEMBER_BYTES} bytes: {p}")
        return cls.from_bytes(p.read_bytes(), label=p.name, max_cfg_seeds=max_cfg_seeds)

    @classmethod
    def from_bytes(
        cls,
        data: bytes,
        label: str = "<elf>",
        *,
        max_cfg_seeds: int = 96,
    ) -> "MicroBlazeElfSummary":
        if len(data) < 52 or data[:4] != ELF_MAGIC:
            raise XilinxXsaError(f"{label} is not a valid ELF binary")
        if len(data) > MAX_MEMBER_BYTES:
            raise XilinxXsaError(f"{label} exceeds {MAX_MEMBER_BYTES} bytes")

        ei_class = data[4]
        ei_data = data[5]
        if ei_class != ELFCLASS32:
            raise XilinxXsaError(f"{label} is not ELF32 (ei_class={ei_class})")
        if ei_data == ELFDATA2LSB:
            endian_fmt = "<"
            byte_order = "little"
        elif ei_data == ELFDATA2MSB:
            endian_fmt = ">"
            byte_order = "big"
        else:
            raise XilinxXsaError(f"unsupported ELF data encoding {ei_data} in {label}")

        (
            _e_type,
            e_machine,
            _e_version,
            e_entry,
            e_phoff,
            e_shoff,
            _e_flags,
            _e_ehsize,
            e_phentsize,
            e_phnum,
            e_shentsize,
            e_shnum,
            e_shstrndx,
        ) = struct.unpack_from(endian_fmt + "HHIIIIIHHHHHH", data, 16)

        if e_machine not in (EM_MICROBLAZE, EM_MICROBLAZE_OLD):
            raise XilinxXsaError(
                f"{label} e_machine={e_machine} is not EM_MICROBLAZE ({EM_MICROBLAZE} or {EM_MICROBLAZE_OLD:#x})"
            )

        sha256_hex = hashlib.sha256(data).hexdigest()

        segments: List[ElfProgramSegment] = []
        if e_phoff and e_phnum and e_phentsize >= 32:
            if e_phnum > 1024 or e_phoff + e_phnum * e_phentsize > len(data):
                raise XilinxXsaError(f"out-of-bounds ELF program header table in {label}")
            for idx in range(e_phnum):
                p_type, p_off, p_va, p_pa, p_fsz, p_msz, p_flg, _p_aln = struct.unpack_from(
                    endian_fmt + "8I", data, e_phoff + idx * e_phentsize
                )
                segments.append(
                    ElfProgramSegment(
                        index=idx,
                        p_type=p_type,
                        offset=p_off,
                        vaddr=p_va,
                        paddr=p_pa,
                        filesz=p_fsz,
                        memsz=p_msz,
                        flags=p_flg,
                    )
                )

        raw_secs: List[Tuple[str, int, int, int, int, int, int, int]] = []
        sections: List[ElfSectionInfo] = []
        debug_sections: List[str] = []
        if e_shoff and e_shnum and e_shentsize >= 40:
            if e_shnum > 4096 or e_shoff + e_shnum * e_shentsize > len(data):
                raise XilinxXsaError(f"out-of-bounds ELF section header table in {label}")
            shstr = b""
            if 0 <= e_shstrndx < e_shnum:
                s_off, s_sz = struct.unpack_from(
                    endian_fmt + "II", data, e_shoff + e_shstrndx * e_shentsize + 16
                )
                if s_off + s_sz <= len(data):
                    shstr = data[s_off : s_off + s_sz]

            for idx in range(e_shnum):
                (
                    sh_name,
                    sh_type,
                    sh_flags,
                    sh_addr,
                    sh_offset,
                    sh_size,
                    sh_link,
                    _sh_info,
                    _sh_align,
                    sh_entsize,
                ) = struct.unpack_from(endian_fmt + "10I", data, e_shoff + idx * e_shentsize)
                sname = ""
                if sh_name < len(shstr):
                    sname = shstr[sh_name:].split(b"\x00", 1)[0].decode("ascii", errors="replace")
                raw_secs.append((sname, sh_type, sh_flags, sh_addr, sh_offset, sh_size, sh_link, sh_entsize))
                if sname.startswith(".debug"):
                    debug_sections.append(sname)
                elif sname:
                    sections.append(
                        ElfSectionInfo(
                            name=sname,
                            sh_type=sh_type,
                            addr=sh_addr,
                            offset=sh_offset,
                            size=sh_size,
                            flags=sh_flags,
                        )
                    )

        # Symbol extraction
        func_syms: List[Tuple[str, int, int]] = []
        obj_syms: List[Tuple[str, int, int]] = []
        for sname, sh_type, _sh_flags, _sh_addr, sh_offset, sh_size, sh_link, sh_entsize in raw_secs:
            if sh_type not in (SHT_SYMTAB, SHT_DYNSYM):
                continue
            if sh_offset + sh_size > len(data) or not (0 <= sh_link < len(raw_secs)):
                continue
            str_off = raw_secs[sh_link][4]
            str_sz = raw_secs[sh_link][5]
            if str_off + str_sz > len(data):
                continue
            strtab = data[str_off : str_off + str_sz]
            step = sh_entsize if sh_entsize >= 16 else 16
            for off in range(sh_offset, sh_offset + sh_size - step + 1, step):
                st_name, st_val, st_sz, st_info, _st_other, _st_shndx = struct.unpack_from(
                    endian_fmt + "IIIBBH", data, off
                )
                nm = ""
                if st_name < len(strtab):
                    nm = strtab[st_name:].split(b"\x00", 1)[0].decode("ascii", errors="replace")
                if not nm:
                    continue
                stype = st_info & 0xF
                if stype == STT_FUNC:
                    func_syms.append((nm, st_val, st_sz))
                elif stype == STT_OBJECT:
                    obj_syms.append((nm, st_val, st_sz))

        prefix_counts: Dict[str, int] = {}
        crypto_syms: List[str] = []
        ssit_syms: List[str] = []
        ipi_syms: List[str] = []
        cmd_syms: List[str] = []

        for nm, _va, _sz in func_syms:
            pfx = nm.split("_", 1)[0] if "_" in nm else "(unprefixed)"
            prefix_counts[pfx] = prefix_counts.get(pfx, 0) + 1
            low = nm.lower()
            if nm.startswith(("XSecure_", "XPuf_", "XNvm_")) or any(
                k in low for k in ("aes", "sha3", "rsa", "ecdsa", "trng", "puf")
            ):
                crypto_syms.append(nm)
            if "ssit" in low or "slr" in low:
                ssit_syms.append(nm)
            if "ipi" in low:
                ipi_syms.append(nm)
            if any(k in low for k in ("dispatch", "cmd", "handler", "loadpdi", "module")):
                cmd_syms.append(nm)

        top_prefixes = dict(sorted(prefix_counts.items(), key=lambda kv: (-kv[1], kv[0]))[:20])

        # Classify firmware role from load base & symbol prefixes
        load_addrs = [seg.vaddr for seg in segments if seg.p_type == PT_LOAD]
        primary_base = load_addrs[0] if load_addrs else e_entry
        if 0xF0200000 <= primary_base <= 0xF02FFFFF or "XPlmi" in prefix_counts:
            role = "versal_pmc_ppu_plm"
        elif 0xFFC00000 <= primary_base <= 0xFFCFFFFF or "XPsmFw" in prefix_counts:
            role = "versal_fpd_psm"
        elif 0xFFDC0000 <= primary_base <= 0xFFDFFFFF:
            role = "zynqmp_pmufw"
        else:
            role = "softcore_lmb_bram"

        # Decode MicroBlaze vectors, entry instructions, linear .text coverage, and CFG
        vector_insns: List[str] = []
        for sname, _st, _sf, s_addr, s_off, s_sz, _sl, _se in raw_secs:
            if sname.startswith(".vectors") and s_sz >= 4 and s_off + s_sz <= len(data):
                vdec = MicroBlazeDecoder(data[s_off : s_off + s_sz], base_va=s_addr, byte_order=byte_order)
                for off in range(0, min(s_sz, 16) - 3, 4):
                    ins = vdec.decode_one(off)
                    if ins is not None:
                        vector_insns.append(f"{sname} {ins}")

        text_tuple = next(
            (s for s in raw_secs if s[0] == ".text" and s[5] >= 4 and s[4] + s[5] <= len(data)),
            None,
        )
        entry_insns: List[str] = []
        text_va = 0
        text_sz = 0
        total_words = 0
        valid_words = 0
        cfg_seeds: List[int] = []
        cfg_funcs = 0
        cfg_blocks = 0
        cfg_insns = 0
        cfg_calls = 0
        cfg_issues = 0

        if text_tuple is None:
            # Fallback to first executable PT_LOAD segment for stripped ELFs
            exec_seg = next(
                (seg for seg in segments if seg.p_type == PT_LOAD and seg.filesz >= 4 and seg.offset + seg.filesz <= len(data)),
                None,
            )
            if exec_seg is not None:
                text_va = exec_seg.vaddr
                text_sz = exec_seg.filesz
                text_bytes = data[exec_seg.offset : exec_seg.offset + exec_seg.filesz]
            else:
                text_bytes = b""
        else:
            text_va = text_tuple[3]
            text_sz = text_tuple[5]
            text_bytes = data[text_tuple[4] : text_tuple[4] + text_tuple[5]]

        if text_bytes:
            dec = MicroBlazeDecoder(text_bytes, base_va=text_va, byte_order=byte_order)
            entry_off = (e_entry - text_va) if (text_va <= e_entry < text_va + text_sz and (e_entry - text_va) % 4 == 0) else 0
            imm_hi: Optional[int] = None
            for idx in range(8):
                ins = dec.decode_one(entry_off + idx * 4, imm_hi)
                if ins is None:
                    break
                entry_insns.append(str(ins))
                imm_hi = ins.imm & 0xFFFF if ins.mnemonic == "imm" and ins.imm is not None else None

            total_words = len(text_bytes) // 4
            for off in range(0, len(text_bytes) - 3, 4):
                ins = dec.decode_one(off)
                if ins is not None and ins.valid:
                    valid_words += 1

            # Seed CFG builder with entry + priority dispatch symbols inside .text
            priority_names = (
                "main", "_start", "XPlm_Init", "XPlm_ModuleInit", "XPlmi_Init",
                "XPlmi_CmdExecute", "XLoader_LoadPdi", "XPlmi_SsitSyncSlaves",
                "XPlmi_SsitSyncMaster", "XPsmFw_Init", "XPsmFw_DispatchIpiHandler",
            )
            sym_by_name = {nm: va for nm, va, _sz in func_syms}
            if text_va <= e_entry < text_va + text_sz and (e_entry - text_va) % 4 == 0:
                cfg_seeds.append(e_entry)
            for pnm in priority_names:
                va = sym_by_name.get(pnm)
                if va is not None and text_va <= va < text_va + text_sz and (va - text_va) % 4 == 0:
                    if va not in cfg_seeds:
                        cfg_seeds.append(va)
            for _nm, va, _sz in func_syms:
                if len(cfg_seeds) >= max_cfg_seeds:
                    break
                if text_va <= va < text_va + text_sz and (va - text_va) % 4 == 0 and va not in cfg_seeds:
                    cfg_seeds.append(va)
            if not cfg_seeds and len(text_bytes) >= 4:
                cfg_seeds.append(text_va)

            recovery = MicroBlazeCFGBuilder(dec).recover(cfg_seeds)
            cfg_funcs = len(recovery.functions)
            cfg_blocks = sum(len(fn.blocks) for fn in recovery.functions.values())
            cfg_insns = len(recovery.code)
            cfg_calls = sum(len(fn.calls) for fn in recovery.functions.values())
            cfg_issues = len(recovery.issues)

        # Extract redacted banner / diagnostic strings from .rodata
        banners: List[str] = []
        ro_sec = next(
            (s for s in raw_secs if s[0] == ".rodata" and s[4] + s[5] <= len(data)),
            None,
        )
        if ro_sec is not None:
            ro_bytes = data[ro_sec[4] : ro_sec[4] + ro_sec[5]]
            keywords = (
                "platform loader and manager", "release ", "plm ", "psm", "ssit",
                "slr", "oct ", "nov ", "aug ", "vivado", "xplmi", "xpsmfw",
            )
            for match in re.finditer(rb"[ -~]{8,120}", ro_bytes):
                s_val = redact_personal_identifiers(match.group(0).decode("ascii", errors="replace").strip())
                low_s = s_val.lower()
                if any(k in low_s for k in keywords) and s_val not in banners:
                    banners.append(s_val)
                    if len(banners) >= 24:
                        break

        return cls(
            label=label,
            file_size=len(data),
            sha256=sha256_hex,
            endianness=byte_order,
            e_machine=e_machine,
            entry_va=e_entry,
            role=role,
            segments=tuple(segments),
            sections=tuple(sections),
            debug_sections=tuple(debug_sections),
            func_symbol_count=len(func_syms),
            object_symbol_count=len(obj_syms),
            module_prefix_counts=top_prefixes,
            crypto_symbols=tuple(sorted(set(crypto_syms))),
            ssit_slr_symbols=tuple(sorted(set(ssit_syms))),
            ipi_symbols=tuple(sorted(set(ipi_syms))),
            command_handler_symbols=tuple(sorted(set(cmd_syms))[:64]),
            vector_instructions=tuple(vector_insns),
            entry_instructions=tuple(entry_insns),
            text_va=text_va,
            text_size=text_sz,
            text_total_words=total_words,
            text_valid_words=valid_words,
            cfg_seed_count=len(cfg_seeds),
            cfg_function_count=cfg_funcs,
            cfg_block_count=cfg_blocks,
            cfg_reachable_insns=cfg_insns,
            cfg_call_edges=cfg_calls,
            cfg_issue_count=cfg_issues,
            banner_strings=tuple(banners),
        )

    def to_dict(self) -> Dict[str, Any]:
        return {
            "report_type": self.report_type,
            "label": self.label,
            "file_size": self.file_size,
            "sha256": self.sha256,
            "endianness": self.endianness,
            "e_machine": self.e_machine,
            "entry_va": self.entry_va,
            "entry_va_hex": f"{self.entry_va:#010x}",
            "role": self.role,
            "segments": [s.to_dict() for s in self.segments],
            "sections": [s.to_dict() for s in self.sections],
            "debug_section_count": len(self.debug_sections),
            "debug_sections": list(self.debug_sections),
            "func_symbol_count": self.func_symbol_count,
            "object_symbol_count": self.object_symbol_count,
            "module_prefix_counts": self.module_prefix_counts,
            "crypto_symbol_count": len(self.crypto_symbols),
            "crypto_symbols": list(self.crypto_symbols),
            "ssit_slr_symbol_count": len(self.ssit_slr_symbols),
            "ssit_slr_symbols": list(self.ssit_slr_symbols),
            "ipi_symbol_count": len(self.ipi_symbols),
            "ipi_symbols": list(self.ipi_symbols),
            "command_handler_symbols": list(self.command_handler_symbols),
            "vector_instructions": list(self.vector_instructions),
            "entry_instructions": list(self.entry_instructions),
            "text_va": self.text_va,
            "text_va_hex": f"{self.text_va:#010x}",
            "text_size": self.text_size,
            "text_total_words": self.text_total_words,
            "text_valid_words": self.text_valid_words,
            "text_valid_ratio": self.text_valid_ratio,
            "cfg_seed_count": self.cfg_seed_count,
            "cfg_function_count": self.cfg_function_count,
            "cfg_block_count": self.cfg_block_count,
            "cfg_reachable_insns": self.cfg_reachable_insns,
            "cfg_call_edges": self.cfg_call_edges,
            "cfg_issue_count": self.cfg_issue_count,
            "banner_strings": list(self.banner_strings),
        }

    def summary(self) -> str:
        top_pfx = ", ".join(f"{k}={v}" for k, v in list(self.module_prefix_counts.items())[:8])
        lines = [
            f"MicroBlazeElfSummary: {self.label} ({self.role})",
            f"  size={self.file_size} B  endian={self.endianness}  machine={self.e_machine}  "
            f"entry={self.entry_va:#010x}  sha256={self.sha256[:16]}...",
            f"  funcs={self.func_symbol_count}  objects={self.object_symbol_count}  "
            f"crypto_syms={len(self.crypto_symbols)}  ssit_slr_syms={len(self.ssit_slr_symbols)}  "
            f"ipi_syms={len(self.ipi_symbols)}",
            f"  .text={self.text_va:#010x} ({self.text_size} B): "
            f"decoded={self.text_valid_words}/{self.text_total_words} ({self.text_valid_ratio * 100:.2f}%)  "
            f"CFG funcs={self.cfg_function_count} blocks={self.cfg_block_count} insns={self.cfg_reachable_insns}",
        ]
        if top_pfx:
            lines.append(f"  top_modules: {top_pfx}")
        return "\n".join(lines)


# ---------------------------------------------------------------------------
# 4. Multi-SLR Bootgen .bif, ASCII/Binary CDO, NPI (.rnpi/.rcdo), & PetaLinux
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class BifPartition:
    group_name: str
    image_name: str
    partition_id: str
    partition_type: str
    core: str
    slr: Optional[int]
    load_addr: Optional[int]
    file_path: str
    section_ref: str
    authentication: str
    encryption: str
    checksum: str

    @property
    def is_authenticated(self) -> bool:
        return bool(self.authentication and self.authentication.lower() not in ("none", "false", "0"))

    @property
    def is_encrypted(self) -> bool:
        return bool(self.encryption and self.encryption.lower() not in ("none", "false", "0"))

    def to_dict(self) -> Dict[str, Any]:
        return {
            "group_name": self.group_name,
            "image_name": self.image_name,
            "partition_id": self.partition_id,
            "partition_type": self.partition_type,
            "core": self.core,
            "slr": self.slr,
            "load_addr": f"{self.load_addr:#x}" if self.load_addr is not None else None,
            "file_path": self.file_path,
            "section_ref": self.section_ref,
            "authentication": self.authentication,
            "encryption": self.encryption,
            "checksum": self.checksum,
            "is_authenticated": self.is_authenticated,
            "is_encrypted": self.is_encrypted,
        }


@dataclass(frozen=True)
class BifImageSpec:
    label: str
    group_names: Tuple[str, ...]
    id_codes: Tuple[str, ...]
    partitions: Tuple[BifPartition, ...]

    @property
    def slr_partition_counts(self) -> Dict[str, int]:
        counts: Dict[str, int] = {}
        for prtn in self.partitions:
            key = f"SLR{prtn.slr}" if prtn.slr is not None else "SLR_IMPLICIT"
            counts[key] = counts.get(key, 0) + 1
        return dict(sorted(counts.items()))

    @property
    def unauthenticated_count(self) -> int:
        return sum(1 for p in self.partitions if not p.is_authenticated)

    @property
    def unencrypted_count(self) -> int:
        return sum(1 for p in self.partitions if not p.is_encrypted)

    @classmethod
    def from_file(cls, path: Union[str, Path]) -> "BifImageSpec":
        p = Path(path)
        return cls.from_text(p.read_text(encoding="utf-8", errors="replace"), label=p.name)

    @classmethod
    def from_text(cls, text: str, label: str = "<bif>") -> "BifImageSpec":
        cleaned_lines = []
        for raw_line in text.splitlines():
            line = re.sub(r"//.*$", "", raw_line)
            line = re.sub(r"/\*.*?\*/", "", line)
            cleaned_lines.append(line)
        src = "\n".join(cleaned_lines)

        groups: List[str] = []
        id_codes: List[str] = []
        partitions: List[BifPartition] = []

        pos = 0
        n = len(src)
        while pos < n:
            m = re.search(r"([A-Za-z0-9_]+)\s*:\s*\{", src[pos:])
            if not m:
                break
            gname = m.group(1)
            brace_start = pos + m.end() - 1
            body, next_pos = cls._extract_braced(src, brace_start)
            pos = next_pos
            groups.append(gname)

            for id_m in re.finditer(r"\bid_code\s*=\s*(0x[0-9A-Fa-f]+|\d+)", body):
                val = id_m.group(1).lower()
                if val not in id_codes:
                    id_codes.append(val)

            # Find image { ... } blocks or direct partition { ... } blocks inside group
            img_pos = 0
            found_image = False
            while img_pos < len(body):
                im = re.search(r"\b(image|partition)\b\s*\{", body[img_pos:])
                if not im:
                    break
                kw = im.group(1)
                b_start = img_pos + im.end() - 1
                sub_body, img_pos = cls._extract_braced(body, b_start)
                if kw == "image":
                    found_image = True
                    img_kv = cls._parse_kv_Outside_subblocks(sub_body)
                    iname = img_kv.get("name", "")
                    p_pos = 0
                    while p_pos < len(sub_body):
                        pm = re.search(r"\bpartition\b\s*\{", sub_body[p_pos:])
                        if not pm:
                            break
                        pb_start = p_pos + pm.end() - 1
                        p_body, p_pos = cls._extract_braced(sub_body, pb_start)
                        partitions.append(cls._build_partition(gname, iname, p_body))
                elif kw == "partition" and not found_image:
                    partitions.append(cls._build_partition(gname, "", sub_body))

        return cls(
            label=label,
            group_names=tuple(groups),
            id_codes=tuple(id_codes),
            partitions=tuple(partitions),
        )

    @staticmethod
    def _extract_braced(text: str, open_idx: int) -> Tuple[str, int]:
        depth = 0
        i = open_idx
        n = len(text)
        while i < n:
            ch = text[i]
            if ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
                if depth == 0:
                    return text[open_idx + 1 : i], i + 1
            i += 1
        return text[open_idx + 1 :], n

    @staticmethod
    def _parse_kv_Outside_subblocks(block: str) -> Dict[str, str]:
        # Strip nested {...} before reading key = value pairs
        out_chars: List[str] = []
        depth = 0
        for ch in block:
            if ch == "{":
                depth += 1
            elif ch == "}":
                depth = max(0, depth - 1)
            elif depth == 0:
                out_chars.append(ch)
        flat = "".join(out_chars)
        kvs: Dict[str, str] = {}
        for part in re.split(r"[\r\n,]+", flat):
            item = part.strip()
            if "=" in item:
                k, v = item.split("=", 1)
                kvs[k.strip().lower()] = redact_personal_identifiers(v.strip().strip('"'))
        return kvs

    @classmethod
    def _build_partition(cls, gname: str, iname: str, p_body: str) -> BifPartition:
        kv = cls._parse_kv_Outside_subblocks(p_body)
        slr_val: Optional[int] = None
        if "slr" in kv:
            slr_val = _parse_int(kv["slr"], 0)
        elif gname.startswith(("bitstream_boot_", "bitstream_")) and gname[-1].isdigit():
            slr_val = int(gname[-1], 10)
        load_val = _parse_int(kv["load"]) if "load" in kv else None
        return BifPartition(
            group_name=gname,
            image_name=iname,
            partition_id=kv.get("id", ""),
            partition_type=kv.get("type", ""),
            core=kv.get("core", ""),
            slr=slr_val,
            load_addr=load_val,
            file_path=kv.get("file", ""),
            section_ref=kv.get("section", ""),
            authentication=kv.get("authentication", ""),
            encryption=kv.get("encryption", ""),
            checksum=kv.get("checksum", ""),
        )

    def to_dict(self) -> Dict[str, Any]:
        return {
            "label": self.label,
            "group_names": list(self.group_names),
            "id_codes": list(self.id_codes),
            "partition_count": len(self.partitions),
            "slr_partition_counts": self.slr_partition_counts,
            "unauthenticated_count": self.unauthenticated_count,
            "unencrypted_count": self.unencrypted_count,
            "partitions": [p.to_dict() for p in self.partitions],
        }


@dataclass(frozen=True)
class SlrStreamSummary:
    name: str
    stream_kind: str  # "pdi", "binary_cdo", "ascii_cdo", "rnpi", "rcdo"
    raw_size: int
    decoded_size: int
    sha256: str
    slr_index: Optional[int]
    part: str
    design_name: str
    cdo_section_count: int
    command_count: int
    ssit_markers: Tuple[str, ...] = ()
    full_decoded: bool = True

    def to_dict(self) -> Dict[str, Any]:
        return {
            "name": self.name,
            "stream_kind": self.stream_kind,
            "raw_size": self.raw_size,
            "decoded_size": self.decoded_size,
            "sha256": self.sha256,
            "slr_index": self.slr_index,
            "part": self.part,
            "design_name": self.design_name,
            "cdo_section_count": self.cdo_section_count,
            "command_count": self.command_count,
            "ssit_markers": list(self.ssit_markers),
            "full_decoded": self.full_decoded,
        }


def _infer_slr_from_name_or_design(name: str, design: str = "") -> Optional[int]:
    m = re.search(r"SLR=(\d+)", design, re.IGNORECASE)
    if m:
        return int(m.group(1), 10)
    base = Path(name).stem.lower()
    m2 = re.search(r"(?:slr_|_boot_|_ssit_|_pld_(?:mask|unmask|clear|shutdown|combined)_|_pld_|_)([0-3])$", base)
    if m2:
        return int(m2.group(1), 10)
    if "master" in base or base in ("pmc_data", "lpd_data", "fpd_data", "noc_pll"):
        return 0
    return None


def analyze_cdo_or_npi_stream(
    data: bytes,
    name: str,
    *,
    max_full_npi_bytes: int = DEFAULT_MAX_FULL_NPI_BYTES,
) -> SlrStreamSummary:
    """Analyze a .pdi, binary/ASCII .cdo, .rnpi, or .rcdo payload."""
    sha = hashlib.sha256(data).hexdigest()
    low_name = name.lower()

    if low_name.endswith(".pdi"):
        vp = VersalPdi.from_bytes(data, name)
        cmds = sum(len(c.commands) for c in vp.result.cdo_sections)
        markers: List[str] = []
        for sec in vp.result.cdo_sections:
            for cmd in sec.commands:
                if cmd.string_payload and ("ssit" in cmd.string_payload.lower() or "slr" in cmd.string_payload.lower()):
                    if cmd.string_payload not in markers and len(markers) < 16:
                        markers.append(cmd.string_payload)
                elif cmd.cmd_name in ("SsitSyncMaster", "SsitSyncSlaves"):
                    if cmd.cmd_name not in markers:
                        markers.append(cmd.cmd_name)
        return SlrStreamSummary(
            name=name,
            stream_kind="pdi",
            raw_size=len(data),
            decoded_size=len(data),
            sha256=sha,
            slr_index=None,
            part="",
            design_name=vp.result.pdi_type,
            cdo_section_count=len(vp.result.cdo_sections),
            command_count=cmds,
            ssit_markers=tuple(markers),
            full_decoded=True,
        )

    if low_name.endswith((".rnpi", ".rcdo")):
        skind = "rnpi" if low_name.endswith(".rnpi") else "rcdo"
        if len(data) <= max_full_npi_bytes:
            npi = XilinxNpiHex.from_bytes(data, name)
            vp = npi.to_versal_pdi()
            cmds = sum(len(c.commands) for c in vp.result.cdo_sections)
            slr_idx = _infer_slr_from_name_or_design(name, npi.metadata.design_name)
            return SlrStreamSummary(
                name=name,
                stream_kind=skind,
                raw_size=len(data),
                decoded_size=len(npi.decode()),
                sha256=sha,
                slr_index=slr_idx,
                part=npi.metadata.part,
                design_name=npi.metadata.design_name,
                cdo_section_count=len(vp.result.cdo_sections),
                command_count=cmds,
                full_decoded=True,
            )
        # Fast 7-line header parse for > max_full_npi_bytes ASCII hex streams
        head_lines = data[:2048].splitlines()[:7]
        design = ""
        part = ""
        bits = 0
        for raw_ln in head_lines:
            ln = raw_ln.decode("ascii", errors="replace").strip()
            if ln.startswith("Design name:"):
                design = ln.split(":", 1)[1].strip()
            elif ln.startswith("Part:"):
                part = ln.split(":", 1)[1].strip()
            elif ln.startswith("Bits:"):
                bits = _parse_int(ln.split(":", 1)[1].strip(), 0)
        return SlrStreamSummary(
            name=name,
            stream_kind=skind,
            raw_size=len(data),
            decoded_size=bits // 8,
            sha256=sha,
            slr_index=_infer_slr_from_name_or_design(name, design),
            part=part,
            design_name=design,
            cdo_section_count=1 if bits > 0 else 0,
            command_count=0,
            full_decoded=False,
        )

    # .cdo: check binary CDO\x00 magic vs ASCII text CDO script
    if b"CDO\x00" in data[:32]:
        vp = VersalPdi.from_bytes(data, name)
        cmds = sum(len(c.commands) for c in vp.result.cdo_sections)
        return SlrStreamSummary(
            name=name,
            stream_kind="binary_cdo",
            raw_size=len(data),
            decoded_size=len(data),
            sha256=sha,
            slr_index=_infer_slr_from_name_or_design(name),
            part="",
            design_name="",
            cdo_section_count=len(vp.result.cdo_sections),
            command_count=cmds,
            full_decoded=True,
        )

    # ASCII CDO script (e.g. gen_files/pmc_data*.cdo, lpd_data.cdo, fpd_data.cdo)
    txt = data.decode("utf-8", errors="replace")
    cmd_cnt = 0
    design = ""
    part = ""
    slr_idx = _infer_slr_from_name_or_design(name)
    ssit_markers: List[str] = []
    for raw_ln in txt.splitlines():
        ln = raw_ln.strip()
        if not ln or ln.startswith("#") or ln.startswith("version "):
            continue
        cmd_cnt += 1
        m_mark = re.match(r'^marker\s+(0x[0-9A-Fa-f]+|\d+)\s+"([^"]*)"', ln)
        if m_mark:
            mid = _parse_int(m_mark.group(1), -1)
            mval = m_mark.group(2)
            if mid == 2 and not design:
                design = mval
            elif mid == 4 and not part:
                part = mval
            elif mid == 5 and mval.isdigit():
                slr_idx = int(mval, 10)
            if ("ssit" in mval.lower() or "slr" in mval.lower()) and mval not in ssit_markers and len(ssit_markers) < 16:
                ssit_markers.append(mval)
        elif "ssit" in ln.lower() and len(ssit_markers) < 16:
            tok = ln.split()[0]
            if tok not in ssit_markers:
                ssit_markers.append(tok)

    return SlrStreamSummary(
        name=name,
        stream_kind="ascii_cdo",
        raw_size=len(data),
        decoded_size=len(data),
        sha256=sha,
        slr_index=slr_idx,
        part=part,
        design_name=design,
        cdo_section_count=1,
        command_count=cmd_cnt,
        ssit_markers=tuple(ssit_markers),
        full_decoded=True,
    )


@dataclass(frozen=True)
class XsaSecurityFinding:
    finding_id: str
    severity: str  # CRITICAL, HIGH, MEDIUM, LOW
    category: str
    file: str
    title: str
    evidence: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "finding_id": self.finding_id,
            "severity": self.severity,
            "category": self.category,
            "file": self.file,
            "title": self.title,
            "evidence": self.evidence,
        }


@dataclass(frozen=True)
class PetaLinuxProjectAudit:
    machine_name: str
    yocto_machine: str
    hostname: str
    product: str
    fw_version: str
    processor_ip: str
    memory_ip: str
    memory_size_hex: str
    ethernet_mac: str
    static_ip: str
    netmask: str
    gateway: str
    nfs_server_ip: str
    nfs_root_dir: str
    bootargs: str
    flash_partitions: Tuple[Dict[str, str], ...]
    enabled_rootfs_packages: Tuple[str, ...]
    user_rootfs_packages: Tuple[str, ...]
    inetd_services: Tuple[str, ...]
    yocto_bbappends: Tuple[str, ...]
    uboot_patches: Tuple[str, ...]
    config_diff_lines: Tuple[str, ...]
    rootfs_config_diff_lines: Tuple[str, ...]
    statistics_hashes: Dict[str, str]
    gen_machineconf_errors: Tuple[str, ...]
    xsct_bda_runs: Tuple[str, ...]
    extracted_snapshots: Tuple[str, ...]
    reconciliation: Dict[str, Any]

    def to_dict(self) -> Dict[str, Any]:
        return {
            "machine_name": self.machine_name,
            "yocto_machine": self.yocto_machine,
            "hostname": self.hostname,
            "product": self.product,
            "fw_version": self.fw_version,
            "processor_ip": self.processor_ip,
            "memory_ip": self.memory_ip,
            "memory_size_hex": self.memory_size_hex,
            "ethernet_mac": self.ethernet_mac,
            "static_ip": self.static_ip,
            "netmask": self.netmask,
            "gateway": self.gateway,
            "nfs_server_ip": self.nfs_server_ip,
            "nfs_root_dir": self.nfs_root_dir,
            "bootargs": self.bootargs,
            "flash_partitions": list(self.flash_partitions),
            "enabled_rootfs_packages": list(self.enabled_rootfs_packages),
            "user_rootfs_packages": list(self.user_rootfs_packages),
            "inetd_services": list(self.inetd_services),
            "yocto_bbappends": list(self.yocto_bbappends),
            "uboot_patches": list(self.uboot_patches),
            "config_diff_line_count": len(self.config_diff_lines),
            "config_diff_lines": list(self.config_diff_lines[:64]),
            "rootfs_config_diff_line_count": len(self.rootfs_config_diff_lines),
            "rootfs_config_diff_lines": list(self.rootfs_config_diff_lines[:64]),
            "statistics_hashes": self.statistics_hashes,
            "gen_machineconf_errors": list(self.gen_machineconf_errors),
            "xsct_bda_run_count": len(self.xsct_bda_runs),
            "xsct_bda_runs": list(self.xsct_bda_runs),
            "extracted_snapshot_count": len(self.extracted_snapshots),
            "extracted_snapshots": list(self.extracted_snapshots),
            "reconciliation": self.reconciliation,
        }


# ---------------------------------------------------------------------------
# 5. Top-Level Xilinx Support Archive (.xsa) & Project-Spec Report
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class XsaEmbeddedFile:
    name: str
    file_type: str
    size: int
    compressed_size: int
    sha256: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "name": self.name,
            "file_type": self.file_type,
            "size": self.size,
            "compressed_size": self.compressed_size,
            "sha256": self.sha256,
        }


@dataclass(frozen=True)
class XsaMetadata:
    tool_name: str
    tool_version: str
    changelist: str
    timestamp: str
    vendor: str
    board_id: str
    board_name: str
    board_part: str
    part: str
    architecture: str
    device: str
    package: str
    speed_grade: str
    top_module: str
    platform_state: str
    id_code: str
    extended_id_code: str
    is_ssit: bool
    slr_count: int
    dcp_encrypt: bool
    memories: Tuple[Dict[str, str], ...]
    wdi_attrs: Dict[str, str]

    def to_dict(self) -> Dict[str, Any]:
        return {
            "tool_name": self.tool_name,
            "tool_version": self.tool_version,
            "changelist": self.changelist,
            "timestamp": self.timestamp,
            "vendor": self.vendor,
            "board_id": self.board_id,
            "board_name": self.board_name,
            "board_part": self.board_part,
            "part": self.part,
            "architecture": self.architecture,
            "device": self.device,
            "package": self.package,
            "speed_grade": self.speed_grade,
            "top_module": self.top_module,
            "platform_state": self.platform_state,
            "id_code": self.id_code,
            "extended_id_code": self.extended_id_code,
            "is_ssit": self.is_ssit,
            "slr_count": self.slr_count,
            "dcp_encrypt": self.dcp_encrypt,
            "memories": list(self.memories),
            "wdi_attrs": self.wdi_attrs,
        }


@dataclass(frozen=True)
class XilinxXsaReport:
    label: str
    source_kind: str  # "xsa", "project_spec_tar", "project_spec_dir"
    archive_size: int
    archive_sha256: str
    metadata: XsaMetadata
    embedded_files: Tuple[XsaEmbeddedFile, ...]
    hwh_designs: Tuple[HwhDesignSummary, ...]
    bda_maps: Tuple[BdaGraphSummary, ...]
    mmi_maps: Tuple[MmiMemoryMap, ...]
    microblaze_firmwares: Tuple[MicroBlazeElfSummary, ...]
    bif_specs: Tuple[BifImageSpec, ...]
    slr_streams: Tuple[SlrStreamSummary, ...]
    petalinux_audit: Optional[PetaLinuxProjectAudit]
    findings: Tuple[XsaSecurityFinding, ...]

    @property
    def report_type(self) -> str:
        return "xilinx_xsa_report"

    @property
    def primary_hwh(self) -> Optional[HwhDesignSummary]:
        for h in self.hwh_designs:
            if h.bd_type == "DEFAULT_BD" and h.memory_ranges:
                return h
        for h in self.hwh_designs:
            if h.memory_ranges:
                return h
        return self.hwh_designs[0] if self.hwh_designs else None

    @property
    def slr_stream_distribution(self) -> Dict[str, Dict[str, int]]:
        dist: Dict[str, Dict[str, int]] = {}
        for st in self.slr_streams:
            key = f"SLR{st.slr_index}" if st.slr_index is not None else "CONTAINER_PDI"
            b = dist.setdefault(key, {"streams": 0, "raw_bytes": 0, "decoded_bytes": 0, "commands": 0})
            b["streams"] += 1
            b["raw_bytes"] += st.raw_size
            b["decoded_bytes"] += st.decoded_size
            b["commands"] += st.command_count
        return dict(sorted(dist.items()))

    @classmethod
    def from_file(
        cls,
        path: Union[str, Path],
        *,
        max_full_npi_bytes: int = DEFAULT_MAX_FULL_NPI_BYTES,
    ) -> "XilinxXsaReport":
        p = Path(path)
        if p.is_dir():
            return cls.from_project_spec(p, max_full_npi_bytes=max_full_npi_bytes)
        size = p.stat().st_size
        if size > MAX_XSA_ARCHIVE_BYTES:
            raise XilinxXsaError(f"archive {p} exceeds {MAX_XSA_ARCHIVE_BYTES} bytes ({size} bytes)")
        low = p.name.lower()
        if low.endswith((".tar.gz", ".tgz", ".tar")):
            return cls.from_project_spec_tar(p, max_full_npi_bytes=max_full_npi_bytes)
        raw = p.read_bytes()
        return cls.from_bytes(raw, label=p.name, max_full_npi_bytes=max_full_npi_bytes)

    @classmethod
    def from_bytes(
        cls,
        data: bytes,
        label: str = "<xsa>",
        *,
        max_full_npi_bytes: int = DEFAULT_MAX_FULL_NPI_BYTES,
        source_kind: str = "xsa",
        petalinux_audit: Optional[PetaLinuxProjectAudit] = None,
        extra_findings: Sequence[XsaSecurityFinding] = (),
    ) -> "XilinxXsaReport":
        if len(data) > MAX_XSA_ARCHIVE_BYTES:
            raise XilinxXsaError(f"XSA payload {label} exceeds {MAX_XSA_ARCHIVE_BYTES} bytes")
        sha = hashlib.sha256(data).hexdigest()
        try:
            zf = zipfile.ZipFile(io.BytesIO(data))
        except zipfile.BadZipFile as exc:
            raise XilinxXsaError(f"{label} is not a valid XSA ZIP container: {exc}") from exc

        with zf:
            infos = zf.infolist()
            if len(infos) > MAX_ARCHIVE_ENTRIES:
                raise XilinxXsaError(f"{label} contains too many ZIP entries ({len(infos)})")

            names_set = set()
            for zi in infos:
                clean_name = _validate_archive_member_name(zi.filename)
                if not zi.is_dir():
                    if zi.file_size > MAX_MEMBER_BYTES:
                        raise XilinxXsaError(f"member {clean_name} exceeds {MAX_MEMBER_BYTES} bytes")
                    names_set.add(clean_name)

            # Parse xsa.xml, xsa.json, sysdef.xml
            xsa_xml_root = (
                safe_xml_fromstring(zf.read("xsa.xml"), label=f"{label}:xsa.xml")
                if "xsa.xml" in names_set
                else None
            )
            xsa_json_obj = (
                json.loads(zf.read("xsa.json").decode("utf-8", errors="replace"))
                if "xsa.json" in names_set
                else {}
            )
            sysdef_root = (
                safe_xml_fromstring(zf.read("sysdef.xml"), label=f"{label}:sysdef.xml")
                if "sysdef.xml" in names_set
                else None
            )

            meta, sysdef_file_meta = cls._extract_metadata(xsa_xml_root, xsa_json_obj, sysdef_root)

            embedded_files: List[XsaEmbeddedFile] = []
            hwh_designs: List[HwhDesignSummary] = []
            bda_maps: List[BdaGraphSummary] = []
            mmi_maps: List[MmiMemoryMap] = []
            mb_firmwares: List[MicroBlazeElfSummary] = []
            bif_specs: List[BifImageSpec] = []
            slr_streams: List[SlrStreamSummary] = []

            for zi in sorted(infos, key=lambda z: z.filename):
                if zi.is_dir():
                    continue
                mname = _validate_archive_member_name(zi.filename)
                mbytes = zf.read(zi.filename)
                msha = hashlib.sha256(mbytes).hexdigest()
                fmeta = sysdef_file_meta.get(mname, {})
                ftype = fmeta.get("type") or Path(mname).suffix.lstrip(".").upper() or "BLOB"
                embedded_files.append(
                    XsaEmbeddedFile(
                        name=mname,
                        file_type=ftype,
                        size=zi.file_size,
                        compressed_size=zi.compress_size,
                        sha256=msha,
                    )
                )

                low = mname.lower()
                if low.endswith(".hwh"):
                    hwh_designs.append(
                        HwhDesignSummary.from_xml(
                            mbytes,
                            label=mname,
                            bd_type=fmeta.get("bd_type", ""),
                            design_hierarchy=fmeta.get("design_hierarchy", ""),
                        )
                    )
                elif low.endswith(".bda"):
                    bda_maps.append(BdaGraphSummary.from_bytes(mbytes, label=mname))
                elif low.endswith(".mmi"):
                    mmi_maps.append(MmiMemoryMap.from_xml(mbytes, label=mname))
                elif low.endswith(".elf") and mbytes[:4] == ELF_MAGIC:
                    try:
                        mb_firmwares.append(MicroBlazeElfSummary.from_bytes(mbytes, label=mname))
                    except XilinxXsaError:
                        pass
                elif low.endswith(".bif"):
                    bif_specs.append(
                        BifImageSpec.from_text(mbytes.decode("utf-8", errors="replace"), label=mname)
                    )
                elif low.endswith((".pdi", ".cdo", ".rnpi", ".rcdo")):
                    slr_streams.append(
                        analyze_cdo_or_npi_stream(
                            mbytes,
                            mname,
                            max_full_npi_bytes=max_full_npi_bytes,
                        )
                    )

        findings = list(cls._audit_xsa_security(meta, bif_specs))
        findings.extend(extra_findings)

        return cls(
            label=label,
            source_kind=source_kind,
            archive_size=len(data),
            archive_sha256=sha,
            metadata=meta,
            embedded_files=tuple(embedded_files),
            hwh_designs=tuple(hwh_designs),
            bda_maps=tuple(bda_maps),
            mmi_maps=tuple(mmi_maps),
            microblaze_firmwares=tuple(mb_firmwares),
            bif_specs=tuple(bif_specs),
            slr_streams=tuple(slr_streams),
            petalinux_audit=petalinux_audit,
            findings=tuple(findings),
        )

    @classmethod
    def from_project_spec_tar(
        cls,
        tar_source: Union[str, Path, bytes],
        *,
        label: Optional[str] = None,
        max_full_npi_bytes: int = DEFAULT_MAX_FULL_NPI_BYTES,
    ) -> "XilinxXsaReport":
        if isinstance(tar_source, (str, Path)):
            p = Path(tar_source)
            if p.stat().st_size > MAX_XSA_ARCHIVE_BYTES:
                raise XilinxXsaError(f"tar archive {p} exceeds {MAX_XSA_ARCHIVE_BYTES} bytes")
            raw_tar = p.read_bytes()
            src_label = label or p.name
        else:
            raw_tar = bytes(tar_source)
            if len(raw_tar) > MAX_XSA_ARCHIVE_BYTES:
                raise XilinxXsaError(f"tar payload exceeds {MAX_XSA_ARCHIVE_BYTES} bytes")
            src_label = label or "<project-spec.tar>"

        tar_sha = hashlib.sha256(raw_tar).hexdigest()
        file_map: Dict[str, bytes] = {}
        total_uncompressed = 0
        try:
            with tarfile.open(fileobj=io.BytesIO(raw_tar), mode="r:*") as tf:
                members = tf.getmembers()
                if len(members) > MAX_ARCHIVE_ENTRIES:
                    raise XilinxXsaError(f"{src_label} exceeds {MAX_ARCHIVE_ENTRIES} tar members")
                for m in members:
                    clean_name = _validate_archive_member_name(m.name)
                    if m.issym() or m.islnk() or m.isdev() or m.isfifo():
                        raise XilinxXsaError(f"unsupported special tar member in {src_label}: {m.name}")
                    if not m.isfile():
                        continue
                    if m.size > MAX_MEMBER_BYTES:
                        raise XilinxXsaError(f"tar member {clean_name} exceeds {MAX_MEMBER_BYTES} bytes")
                    total_uncompressed += m.size
                    if total_uncompressed > MAX_XSA_ARCHIVE_BYTES:
                        raise XilinxXsaError(f"uncompressed tar total exceeds {MAX_XSA_ARCHIVE_BYTES} bytes")
                    ef = tf.extractfile(m)
                    if ef is not None:
                        file_map[clean_name] = ef.read()
        except tarfile.TarError as exc:
            raise XilinxXsaError(f"invalid tar archive {src_label}: {exc}") from exc

        return cls._build_from_project_spec_files(
            file_map,
            label=src_label,
            source_kind="project_spec_tar",
            outer_size=len(raw_tar),
            outer_sha256=tar_sha,
            max_full_npi_bytes=max_full_npi_bytes,
        )

    @classmethod
    def from_project_spec(
        cls,
        directory: Union[str, Path],
        *,
        max_full_npi_bytes: int = DEFAULT_MAX_FULL_NPI_BYTES,
    ) -> "XilinxXsaReport":
        root_dir = Path(directory)
        if not root_dir.is_dir():
            raise XilinxXsaError(f"project-spec directory not found: {root_dir}")
        file_map: Dict[str, bytes] = {}
        total_bytes = 0
        count = 0
        for p in sorted(root_dir.rglob("*")):
            if p.is_symlink():
                continue
            if p.is_file():
                count += 1
                if count > MAX_ARCHIVE_ENTRIES:
                    raise XilinxXsaError(f"directory {root_dir} exceeds {MAX_ARCHIVE_ENTRIES} files")
                sz = p.stat().st_size
                if sz > MAX_MEMBER_BYTES:
                    raise XilinxXsaError(f"file {p} exceeds {MAX_MEMBER_BYTES} bytes")
                total_bytes += sz
                if total_bytes > MAX_XSA_ARCHIVE_BYTES:
                    raise XilinxXsaError(f"directory {root_dir} exceeds {MAX_XSA_ARCHIVE_BYTES} bytes")
                rel = f"project-spec/{p.relative_to(root_dir).as_posix()}" if root_dir.name == "project-spec" else p.relative_to(root_dir).as_posix()
                file_map[rel] = p.read_bytes()

        digest = hashlib.sha256(
            "\n".join(f"{k}:{hashlib.sha256(v).hexdigest()}" for k, v in sorted(file_map.items())).encode("utf-8")
        ).hexdigest()
        return cls._build_from_project_spec_files(
            file_map,
            label=root_dir.name,
            source_kind="project_spec_dir",
            outer_size=total_bytes,
            outer_sha256=digest,
            max_full_npi_bytes=max_full_npi_bytes,
        )

    @classmethod
    def _build_from_project_spec_files(
        cls,
        file_map: Dict[str, bytes],
        *,
        label: str,
        source_kind: str,
        outer_size: int,
        outer_sha256: str,
        max_full_npi_bytes: int,
    ) -> "XilinxXsaReport":
        # Strip common prefix up to project-spec/ if nested
        norm_map: Dict[str, bytes] = {}
        for k, v in file_map.items():
            idx = k.find("project-spec/")
            if idx >= 0:
                norm_map[k[idx + len("project-spec/") :]] = v
            else:
                norm_map[k] = v

        xsa_candidates = sorted(k for k in norm_map if k.lower().endswith(".xsa"))
        if not xsa_candidates:
            raise XilinxXsaError(f"no .xsa hardware handoff archive found in {label}")
        primary_xsa_key = next((k for k in xsa_candidates if k.endswith("hw-description/system.xsa")), xsa_candidates[0])
        xsa_bytes = norm_map[primary_xsa_key]

        plnx_audit, plnx_findings = cls._audit_petalinux_files(norm_map, xsa_bytes)
        base_report = cls.from_bytes(
            xsa_bytes,
            label=f"{label}::{primary_xsa_key}",
            max_full_npi_bytes=max_full_npi_bytes,
            source_kind=source_kind,
            petalinux_audit=plnx_audit,
            extra_findings=plnx_findings,
        )
        return cls(
            label=label,
            source_kind=source_kind,
            archive_size=outer_size,
            archive_sha256=outer_sha256,
            metadata=base_report.metadata,
            embedded_files=base_report.embedded_files,
            hwh_designs=base_report.hwh_designs,
            bda_maps=base_report.bda_maps,
            mmi_maps=base_report.mmi_maps,
            microblaze_firmwares=base_report.microblaze_firmwares,
            bif_specs=base_report.bif_specs,
            slr_streams=base_report.slr_streams,
            petalinux_audit=plnx_audit,
            findings=base_report.findings,
        )

    @staticmethod
    def _extract_metadata(
        xsa_xml: Optional[ET.Element],
        xsa_json: Dict[str, Any],
        sysdef_xml: Optional[ET.Element],
    ) -> Tuple[XsaMetadata, Dict[str, Dict[str, str]]]:
        tool_name = str(xsa_json.get("generatedName", ""))
        tool_version = str(xsa_json.get("generatedVersion", ""))
        changelist = str(xsa_json.get("generatedChangeList", ""))
        timestamp = str(xsa_json.get("generatedTimestamp", ""))
        vendor = str(xsa_json.get("vendor", ""))
        board_id = str(xsa_json.get("boardId", ""))
        board_obj = xsa_json.get("board") if isinstance(xsa_json.get("board"), dict) else {}
        board_name = str(board_obj.get("name", ""))
        board_part = str(board_obj.get("boardPart", ""))
        part = str(board_obj.get("part", ""))
        top_module = str(xsa_json.get("topModuleName", ""))
        platform_state = str(xsa_json.get("platformState", ""))
        id_code = str(xsa_json.get("idCode", ""))
        ext_id_code = str(xsa_json.get("extendedIdCode", ""))
        dcp_encrypt = str(xsa_json.get("dcpEncrypted", "false")).lower() == "true"

        arch = ""
        device = str(xsa_json.get("fpgaDevice", ""))
        package = ""
        speed_grade = ""
        devs = xsa_json.get("devices")
        if isinstance(devs, list) and devs and isinstance(devs[0], dict):
            pobj = devs[0].get("part") if isinstance(devs[0].get("part"), dict) else {}
            part = part or str(pobj.get("name", ""))
            arch = str(pobj.get("architecture", ""))
            device = str(pobj.get("device", device))
            package = str(pobj.get("package", ""))
            speed_grade = str(pobj.get("speedGrade", ""))

        if xsa_xml is not None:
            gen = xsa_xml.find("GenAppInfo")
            if gen is not None:
                tool_name = tool_name or gen.attrib.get("Name", "")
                tool_version = tool_version or gen.attrib.get("Version", "")
                changelist = changelist or gen.attrib.get("CL", "")
                timestamp = timestamp or gen.attrib.get("TimeStamp", "")
            dsa = xsa_xml.find("DSA")
            if dsa is not None:
                vendor = vendor or dsa.attrib.get("Vendor", "")
                board_id = board_id or dsa.attrib.get("BoardId", "")
                if dsa.attrib.get("DcpEncrypt", "").lower() == "true":
                    dcp_encrypt = True
                bld = dsa.find("Build")
                if bld is not None:
                    top_module = top_module or bld.attrib.get("TopModuleName", "")
                    platform_state = platform_state or bld.attrib.get("PlatformState", "")
                brd = dsa.find("Board")
                if brd is not None:
                    board_name = board_name or brd.attrib.get("Name", "")
                    board_part = board_part or brd.attrib.get("BoardPart", "")
                    part = part or brd.attrib.get("Part", "")
                dev_el = dsa.find("./Devices/Device")
                if dev_el is not None and not part:
                    fp = dev_el.attrib.get("FpgaDevice", "")
                    toks = fp.split(":")
                    if len(toks) >= 4:
                        arch = arch or toks[0]
                        device = device or toks[1]
                        package = package or toks[2]
                        speed_grade = speed_grade or toks[3]

        is_ssit = False
        slr_count = 1
        wdi_attrs: Dict[str, str] = {}
        file_meta: Dict[str, Dict[str, str]] = {}

        if sysdef_xml is not None:
            tv = sysdef_xml.find("TOOL_VERSION")
            if tv is not None:
                tool_version = tool_version or tv.attrib.get("Version", "")
            si = sysdef_xml.find("SYSTEMINFO")
            if si is not None:
                board_name = board_name or si.attrib.get("BOARD", "")
                part = part or si.attrib.get("PART", "")
                arch = arch or si.attrib.get("ARCH", "")
                package = package or si.attrib.get("PACKAGE", "")
                device = device or si.attrib.get("DEVICE", "")
                speed_grade = speed_grade or si.attrib.get("SPEED", "")
            hier = sysdef_xml.find("HIERARCHY")
            if hier is not None:
                top_module = top_module or hier.attrib.get("Name", "")
            ssit_el = sysdef_xml.find("./PART/SSIT")
            if ssit_el is not None:
                is_ssit = ssit_el.attrib.get("IS_SSIT", "0") == "1"
            slr_el = sysdef_xml.find("./PART/NUM_OF_SLRS")
            if slr_el is not None:
                slr_count = max(1, _parse_int(slr_el.attrib.get("Value"), 1))
            for wdi in sysdef_xml.findall("./WDIATTRS/WDIATTR"):
                aname = wdi.attrib.get("ATTRNAME", "")
                if aname:
                    wdi_attrs[aname] = wdi.attrib.get("ATTRVAL", "")
            for fel in sysdef_xml.findall("./File"):
                fname = fel.attrib.get("Name", "")
                if fname:
                    file_meta[fname] = {
                        "type": fel.attrib.get("Type", ""),
                        "bd_type": fel.attrib.get("BD_TYPE", ""),
                        "design_hierarchy": fel.attrib.get("DESIGN_HIERARCHY", ""),
                    }

        memories: List[Dict[str, str]] = []
        raw_mems = xsa_json.get("memories")
        if isinstance(raw_mems, list):
            for rm in raw_mems:
                if isinstance(rm, dict):
                    memories.append({
                        "name": str(rm.get("name", "")),
                        "type": str(rm.get("type", "")),
                        "size": str(rm.get("size", "")),
                        "low_address": str(rm.get("lowAddress", "")),
                        "high_address": str(rm.get("highAddress", "")),
                    })
        elif xsa_xml is not None:
            for mel in xsa_xml.findall("./DSA/Board/Memories/Memory"):
                memories.append({
                    "name": mel.attrib.get("Name", ""),
                    "type": mel.attrib.get("Type", ""),
                    "size": mel.attrib.get("Size", ""),
                    "low_address": mel.attrib.get("LowestAddress", ""),
                    "high_address": mel.attrib.get("HighestAddress", ""),
                })

        return (
            XsaMetadata(
                tool_name=tool_name or "Vivado",
                tool_version=tool_version,
                changelist=changelist,
                timestamp=timestamp,
                vendor=vendor,
                board_id=board_id,
                board_name=board_name,
                board_part=board_part,
                part=part,
                architecture=arch,
                device=device,
                package=package,
                speed_grade=speed_grade,
                top_module=top_module,
                platform_state=platform_state,
                id_code=id_code,
                extended_id_code=ext_id_code,
                is_ssit=is_ssit,
                slr_count=slr_count,
                dcp_encrypt=dcp_encrypt,
                memories=tuple(memories),
                wdi_attrs=wdi_attrs,
            ),
            file_meta,
        )

    @staticmethod
    def _audit_xsa_security(
        meta: XsaMetadata,
        bif_specs: Sequence[BifImageSpec],
    ) -> List[XsaSecurityFinding]:
        findings: List[XsaSecurityFinding] = []
        for bif in bif_specs:
            if bif.partitions and (bif.unauthenticated_count == len(bif.partitions) or bif.unencrypted_count == len(bif.partitions)):
                findings.append(
                    XsaSecurityFinding(
                        finding_id="XSA-BIF-UNAUTH-UNENC",
                        severity="HIGH",
                        category="boot_integrity",
                        file=bif.label,
                        title="Unauthenticated and unencrypted Versal Bootgen BIF partitions",
                        evidence=(
                            f"{bif.unauthenticated_count}/{len(bif.partitions)} partitions lack RSA/ECDSA authentication "
                            f"and {bif.unencrypted_count}/{len(bif.partitions)} lack AES-GCM encryption "
                            f"(dcp_encrypt={meta.dcp_encrypt})."
                        ),
                    )
                )
        return findings

    @staticmethod
    def _parse_kconfig(text: str) -> Dict[str, str]:
        kv: Dict[str, str] = {}
        for raw_ln in text.splitlines():
            ln = raw_ln.strip()
            if not ln or ln.startswith("#"):
                continue
            if "=" in ln:
                k, v = ln.split("=", 1)
                kv[k.strip()] = redact_personal_identifiers(v.strip().strip('"'))
        return kv

    @classmethod
    def _audit_petalinux_files(
        cls,
        norm_map: Dict[str, bytes],
        xsa_bytes: bytes,
    ) -> Tuple[PetaLinuxProjectAudit, List[XsaSecurityFinding]]:
        findings: List[XsaSecurityFinding] = []

        cfg_txt = norm_map.get("configs/config", b"").decode("utf-8", errors="replace")
        cfg_old_txt = norm_map.get("configs/config.old", b"").decode("utf-8", errors="replace")
        rcfg_txt = norm_map.get("configs/rootfs_config", b"").decode("utf-8", errors="replace")
        rcfg_old_txt = norm_map.get("configs/rootfs_config.old", b"").decode("utf-8", errors="replace")

        cfg = cls._parse_kconfig(cfg_txt)
        rcfg = cls._parse_kconfig(rcfg_txt)

        cfg_diff: List[str] = []
        if "configs/config" in norm_map and "configs/config.old" in norm_map:
            cfg_diff = [
                redact_personal_identifiers(ln)
                for ln in difflib.unified_diff(
                    cfg_old_txt.splitlines(),
                    cfg_txt.splitlines(),
                    fromfile="config.old",
                    tofile="config",
                    lineterm="",
                )
            ]

        rcfg_diff: List[str] = []
        if "configs/rootfs_config" in norm_map and "configs/rootfs_config.old" in norm_map:
            rcfg_diff = [
                redact_personal_identifiers(ln)
                for ln in difflib.unified_diff(
                    rcfg_old_txt.splitlines(),
                    rcfg_txt.splitlines(),
                    fromfile="rootfs_config.old",
                    tofile="rootfs_config",
                    lineterm="",
                )
            ]

        eth_mac = ""
        static_ip = ""
        netmask = ""
        gateway = ""
        mem_size = ""
        flash_parts: List[Dict[str, str]] = []
        for k, v in cfg.items():
            if k.endswith("_MAC") and "ETHERNET" in k:
                eth_mac = v
            elif k.endswith("_IP_ADDRESS") and "ETHERNET" in k:
                static_ip = v
            elif k.endswith("_IP_NETMASK") and "ETHERNET" in k:
                netmask = v
            elif k.endswith("_IP_GATEWAY") and "ETHERNET" in k:
                gateway = v
            elif k.endswith("_BANKLESS_SIZE") and "MEMORY_" in k:
                mem_size = v
            m_fp = re.match(r"CONFIG_SUBSYSTEM_FLASH_.*_PART(\d+)_NAME$", k)
            if m_fp and v:
                idx = m_fp.group(1)
                sz_key = k[:-5] + "_SIZE"
                flash_parts.append({"index": idx, "name": v, "size": cfg.get(sz_key, "")})

        if not static_ip and "configs/systemd-conf/wired.network" in norm_map:
            wn = norm_map["configs/systemd-conf/wired.network"].decode("utf-8", errors="replace")
            m_ip = re.search(r"(?m)^Address\s*=\s*([^\s/]+)", wn)
            if m_ip:
                static_ip = m_ip.group(1)

        enabled_rootfs = sorted(
            k[len("CONFIG_") :] for k, v in rcfg.items() if k.startswith("CONFIG_") and v == "y"
        )

        user_rfs: List[str] = []
        if "meta-user/conf/user-rootfsconfig" in norm_map:
            for ln in norm_map["meta-user/conf/user-rootfsconfig"].decode("utf-8", errors="replace").splitlines():
                s = ln.strip()
                if s and not s.startswith("#"):
                    user_rfs.append(s)

        inetd_svcs: List[str] = []
        if "configs/busybox/inetd.conf" in norm_map:
            for ln in norm_map["configs/busybox/inetd.conf"].decode("utf-8", errors="replace").splitlines():
                s = ln.strip()
                if s and not s.startswith("#"):
                    inetd_svcs.append(" ".join(s.split()))

        bbappends = sorted(k for k in norm_map if k.endswith((".bbappend", ".inc")))
        uboot_patches = sorted(k for k in norm_map if k.endswith(".patch"))

        stats_hashes: Dict[str, str] = {}
        if "configs/.statistics" in norm_map:
            for ln in norm_map["configs/.statistics"].decode("utf-8", errors="replace").splitlines():
                if "=" in ln:
                    sk, sv = ln.split("=", 1)
                    stats_hashes[sk.strip()] = sv.strip()

        gmc_errors: List[str] = []
        for glog in ("configs/gen-machineconf.log", "configs/gen-machineconf.log.old"):
            if glog in norm_map:
                for ln in norm_map[glog].decode("utf-8", errors="replace").splitlines():
                    if "[ERROR]" in ln or "ERROR:" in ln:
                        red = redact_personal_identifiers(ln.strip())
                        if red not in gmc_errors and len(gmc_errors) < 16:
                            gmc_errors.append(red)

        # Reconcile XSA internal files against hw-description/* and XSCT/*.bda
        with zipfile.ZipFile(io.BytesIO(xsa_bytes)) as zf:
            xsa_hashes = {
                _validate_archive_member_name(zi.filename): hashlib.sha256(zf.read(zi.filename)).hexdigest()
                for zi in zf.infolist()
                if not zi.is_dir()
            }
            xsa_bif_names = [n for n in xsa_hashes if n.endswith(".bif")]
            xsa_bda_names = [n for n in xsa_hashes if n.endswith(".bda")]
            xsa_pdi_names = [n for n in xsa_hashes if n.endswith(".pdi") and "/" not in n]
            xsa_mmi_names = [n for n in xsa_hashes if n.endswith(".mmi") and "/" not in n]

        xsct_bda_keys = sorted(k for k in norm_map if "configs/.Xil/" in k and k.endswith(".bda"))
        xsct_runs = [k.split("/")[2] for k in xsct_bda_keys if len(k.split("/")) >= 3]
        xsa_bda_sha = xsa_hashes.get(xsa_bda_names[0], "") if xsa_bda_names else ""
        xsct_bda_identical = sum(
            1 for k in xsct_bda_keys if hashlib.sha256(norm_map[k]).hexdigest() == xsa_bda_sha
        )

        snap_dirs = sorted({
            k.split("/")[2]
            for k in norm_map
            if k.startswith("hw-description/extracted/") and len(k.split("/")) >= 4
        })
        snap_results: Dict[str, Any] = {}
        for sd in snap_dirs:
            pfx = f"hw-description/extracted/{sd}/"
            sfiles = [k for k in norm_map if k.startswith(pfx)]
            matched = 0
            bif_path_normalized = False
            mismatched: List[str] = []
            for sk in sfiles:
                rel = sk[len(pfx) :]
                sh = hashlib.sha256(norm_map[sk]).hexdigest()
                if rel in xsa_hashes:
                    if sh == xsa_hashes[rel]:
                        matched += 1
                    else:
                        mismatched.append(rel)
                elif rel.endswith(".bif") and xsa_bif_names:
                    # Extracted BIF sits inside pdi_files/ and strips gen_files/ and static_files/ prefixes
                    bif_path_normalized = sh != xsa_hashes[xsa_bif_names[0]]
            snap_results[sd] = {
                "file_count": len(sfiles),
                "identical_to_xsa_pdi_files": matched,
                "payload_mismatches": mismatched,
                "bif_relative_path_normalized": bif_path_normalized,
            }

        ext_pdi_match = False
        if xsa_pdi_names:
            ext_pdi_key = f"hw-description/{xsa_pdi_names[0]}"
            if ext_pdi_key in norm_map:
                ext_pdi_match = hashlib.sha256(norm_map[ext_pdi_key]).hexdigest() == xsa_hashes[xsa_pdi_names[0]]

        ext_mmi_match = False
        if xsa_mmi_names:
            ext_mmi_key = f"hw-description/{xsa_mmi_names[0]}"
            if ext_mmi_key in norm_map:
                ext_mmi_match = hashlib.sha256(norm_map[ext_mmi_key]).hexdigest() == xsa_hashes[xsa_mmi_names[0]]

        reconciliation = {
            "external_pdi_matches_xsa": ext_pdi_match,
            "external_mmi_matches_xsa": ext_mmi_match,
            "xsct_bda_count": len(xsct_bda_keys),
            "xsct_bda_matching_xsa": xsct_bda_identical,
            "extracted_snapshot_count": len(snap_dirs),
            "snapshots": snap_results,
        }

        # Security posture checks across PetaLinux configs & meta-user
        extra_users = rcfg.get("CONFIG_ADD_EXTRA_USERS", "")
        sudo_users = rcfg.get("CONFIG_ADD_USERS_TO_SUDOERS", "")
        if "root:root" in extra_users or "::" in extra_users:
            findings.append(
                XsaSecurityFinding(
                    finding_id="XSA-ROOTFS-DEFAULT-CREDENTIALS",
                    severity="CRITICAL",
                    category="authentication",
                    file="configs/rootfs_config",
                    title="Default cleartext root credentials and passwordless account provisioning",
                    evidence=(
                        f"CONFIG_ADD_EXTRA_USERS={extra_users!r}, "
                        f"CONFIG_ADD_USERS_TO_SUDOERS={sudo_users!r}."
                    ),
                )
            )

        debug_flags = [
            pkg for pkg in ("imagefeature-debug-tweaks", "tcf-agent")
            if pkg in enabled_rootfs
        ]
        if "CONFIG_peekpoke" in user_rfs:
            debug_flags.append("CONFIG_peekpoke")
        if debug_flags:
            findings.append(
                XsaSecurityFinding(
                    finding_id="XSA-ROOTFS-DEBUG-SURFACE",
                    severity="HIGH",
                    category="debug_exposure",
                    file="configs/rootfs_config",
                    title="Debug tweaks, unauthenticated TCF debug agent, or /dev/mem peekpoke enabled",
                    evidence=f"Enabled debug packages/features: {', '.join(debug_flags)}.",
                )
            )

        if inetd_svcs:
            findings.append(
                XsaSecurityFinding(
                    finding_id="XSA-INETD-CLEARTEXT-ROOT-DAEMONS",
                    severity="HIGH",
                    category="network_services",
                    file="configs/busybox/inetd.conf",
                    title="Cleartext root telnetd or writable ftpd enabled in BusyBox inetd.conf",
                    evidence="; ".join(inetd_svcs),
                )
            )

        bootargs = cfg.get("CONFIG_SUBSYSTEM_BOOTARGS_GENERATED", "")
        if cfg.get("CONFIG_SUBSYSTEM_ROOTFS_NFS") == "y" or "root=/dev/nfs" in bootargs:
            findings.append(
                XsaSecurityFinding(
                    finding_id="XSA-NET-UNAUTH-NFSROOT-TFTP",
                    severity="MEDIUM",
                    category="boot_network",
                    file="configs/config",
                    title="Read-write unauthenticated TCP NFS root filesystem and TFTP boot export",
                    evidence=(
                        f"nfsroot={cfg.get('CONFIG_SUBSYSTEM_NFSSERVER_IP', '')}:"
                        f"{cfg.get('CONFIG_SUBSYSTEM_NFSROOT_DIR', '')}, "
                        f"copy_to_tftpboot={cfg.get('CONFIG_SUBSYSTEM_COPY_TO_TFTPBOOT', '')}."
                    ),
                )
            )

        bcmd_key = "meta-user/recipes-bsp/u-boot/u-boot-xlnx-scr/boot.cmd.generic"
        if bcmd_key in norm_map:
            bcmd = norm_map[bcmd_key].decode("utf-8", errors="replace")
            if "versal_sysmon.secure_mode=0" in bcmd or "env import -t" in bcmd:
                findings.append(
                    XsaSecurityFinding(
                        finding_id="XSA-UBOOT-UNSIGNED-ENV-AND-SYSMON",
                        severity="MEDIUM",
                        category="bootloader",
                        file=bcmd_key,
                        title="Unsigned U-Boot uEnv.txt import and conditional sysmon secure_mode=0 downgrade",
                        evidence=(
                            "boot.cmd.generic imports unverified plaintext uEnv.txt (env import -t; run uenvcmd) "
                            "and sets versal_sysmon.secure_mode=0 when *f11a0004 equals 0x3000000."
                        ),
                    )
                )

        audit = PetaLinuxProjectAudit(
            machine_name=cfg.get("CONFIG_SUBSYSTEM_MACHINE_NAME", ""),
            yocto_machine=cfg.get("CONFIG_YOCTO_MACHINE_NAME", ""),
            hostname=cfg.get("CONFIG_SUBSYSTEM_HOSTNAME", ""),
            product=cfg.get("CONFIG_SUBSYSTEM_PRODUCT", ""),
            fw_version=cfg.get("CONFIG_SUBSYSTEM_FW_VERSION", ""),
            processor_ip=cfg.get("CONFIG_SUBSYSTEM_PROCESSOR0_IP_NAME", ""),
            memory_ip=cfg.get("CONFIG_SUBSYSTEM_MEMORY_IP_NAME", ""),
            memory_size_hex=mem_size,
            ethernet_mac=eth_mac,
            static_ip=static_ip,
            netmask=netmask,
            gateway=gateway,
            nfs_server_ip=cfg.get("CONFIG_SUBSYSTEM_NFSSERVER_IP", ""),
            nfs_root_dir=cfg.get("CONFIG_SUBSYSTEM_NFSROOT_DIR", ""),
            bootargs=bootargs,
            flash_partitions=tuple(flash_parts),
            enabled_rootfs_packages=tuple(enabled_rootfs),
            user_rootfs_packages=tuple(user_rfs),
            inetd_services=tuple(inetd_svcs),
            yocto_bbappends=tuple(bbappends),
            uboot_patches=tuple(uboot_patches),
            config_diff_lines=tuple(cfg_diff),
            rootfs_config_diff_lines=tuple(rcfg_diff),
            statistics_hashes=stats_hashes,
            gen_machineconf_errors=tuple(gmc_errors),
            xsct_bda_runs=tuple(xsct_runs),
            extracted_snapshots=tuple(snap_dirs),
            reconciliation=reconciliation,
        )
        return audit, findings

    def to_dict(self) -> Dict[str, Any]:
        phwh = self.primary_hwh
        return {
            "report_type": self.report_type,
            "label": self.label,
            "source_kind": self.source_kind,
            "archive_size": self.archive_size,
            "archive_sha256": self.archive_sha256,
            "metadata": self.metadata.to_dict(),
            "embedded_file_count": len(self.embedded_files),
            "embedded_files": [ef.to_dict() for ef in self.embedded_files],
            "primary_hwh": phwh.to_dict() if phwh is not None else None,
            "hwh_design_count": len(self.hwh_designs),
            "hwh_designs": [h.to_dict() for h in self.hwh_designs],
            "bda_maps": [b.to_dict() for b in self.bda_maps],
            "mmi_maps": [m.to_dict() for m in self.mmi_maps],
            "microblaze_firmwares": [fw.to_dict() for fw in self.microblaze_firmwares],
            "bif_specs": [bf.to_dict() for bf in self.bif_specs],
            "slr_stream_count": len(self.slr_streams),
            "slr_stream_distribution": self.slr_stream_distribution,
            "slr_streams": [st.to_dict() for st in self.slr_streams],
            "petalinux_audit": self.petalinux_audit.to_dict() if self.petalinux_audit is not None else None,
            "finding_count": len(self.findings),
            "findings": [f.to_dict() for f in self.findings],
        }

    def summary(self) -> str:
        m = self.metadata
        lines = [
            f"XilinxXsaReport: {self.label} ({self.source_kind})",
            f"  part={m.part or m.device}  arch={m.architecture}  board={m.board_name or m.board_id or 'custom'}  "
            f"ssit={m.is_ssit} (SLRs={m.slr_count})  idcode={m.id_code or 'n/a'}",
            f"  vivado={m.tool_version} (CL={m.changelist or 'n/a'})  top={m.top_module or 'n/a'}  "
            f"files={len(self.embedded_files)}  hwh={len(self.hwh_designs)}  bda={len(self.bda_maps)}  "
            f"mmi={len(self.mmi_maps)}  mb_elfs={len(self.microblaze_firmwares)}",
        ]
        phwh = self.primary_hwh
        if phwh is not None:
            lines.append(
                f"  primary_hwh={phwh.label} ({phwh.bd_name}): modules={len(phwh.modules)}, "
                f"unique_apertures={len(phwh.unique_apertures)}, ext_ports={len(phwh.external_ports)}"
            )
            for ap in phwh.unique_apertures[:12]:
                lines.append(
                    f"    {ap['base_addr_hex']}..{ap['high_addr_hex']} -> "
                    f"{ap['slave_instance']}[{ap['address_block']}] ({ap['memtype']})"
                )
        for mmi in self.mmi_maps:
            lines.append(
                f"  mmi={mmi.label}: blocks={len(mmi.blocks)}, brams={mmi.total_bram_primitives}, "
                f"capacity={mmi.total_capacity_bytes} B, slrs={list(mmi.slr_distribution.keys())}"
            )
        for fw in self.microblaze_firmwares:
            lines.append(
                f"  firmware={fw.label} ({fw.role}): entry={fw.entry_va:#010x}, "
                f"funcs={fw.func_symbol_count}, ssit_syms={len(fw.ssit_slr_symbols)}, "
                f"cfg_funcs={fw.cfg_function_count}"
            )
        if self.petalinux_audit is not None:
            pa = self.petalinux_audit
            lines.append(
                f"  petalinux={pa.hostname} ({pa.machine_name}): mac={pa.ethernet_mac or 'n/a'}, "
                f"ip={pa.static_ip or 'n/a'}, snapshots={len(pa.extracted_snapshots)}, "
                f"xsct_runs={len(pa.xsct_bda_runs)}"
            )
        if self.findings:
            lines.append(f"  findings ({len(self.findings)}):")
            for f in self.findings:
                lines.append(f"    [{f.severity}] {f.finding_id} ({f.file}): {f.title}")
        return "\n".join(lines)


# ---------------------------------------------------------------------------
# Unified CLI / Programmatic Auto-Dispatcher
# ---------------------------------------------------------------------------

AnyXsaReport = Union[XilinxXsaReport, MmiMemoryMap, HwhDesignSummary, MicroBlazeElfSummary]


def analyze_xsa_target(
    target: Union[str, Path],
    *,
    max_full_npi_bytes: int = DEFAULT_MAX_FULL_NPI_BYTES,
) -> AnyXsaReport:
    """Auto-dispatch an .xsa, .mmi, .hwh, MicroBlaze .elf, or PetaLinux project-spec dir/.tar.gz."""
    p = Path(target)
    if not p.exists():
        raise XilinxXsaError(f"target does not exist: {p}")
    if p.is_dir():
        return XilinxXsaReport.from_project_spec(p, max_full_npi_bytes=max_full_npi_bytes)

    low = p.name.lower()
    if low.endswith(".mmi"):
        return MmiMemoryMap.from_file(p)
    if low.endswith(".hwh"):
        return HwhDesignSummary.from_file(p)
    if low.endswith((".tar.gz", ".tgz", ".tar")):
        return XilinxXsaReport.from_project_spec_tar(p, max_full_npi_bytes=max_full_npi_bytes)
    if low.endswith(".xsa"):
        return XilinxXsaReport.from_file(p, max_full_npi_bytes=max_full_npi_bytes)

    # Sniff magic bytes for extensionless or .elf inputs
    with p.open("rb") as fh:
        head = fh.read(64)
    if head.startswith(ELF_MAGIC):
        return MicroBlazeElfSummary.from_file(p)
    if head.startswith(b"PK\x03\x04"):
        return XilinxXsaReport.from_file(p, max_full_npi_bytes=max_full_npi_bytes)
    if head.startswith(b"\x1f\x8b"):
        return XilinxXsaReport.from_project_spec_tar(p, max_full_npi_bytes=max_full_npi_bytes)
    stripped = head.lstrip(b"\xef\xbb\xbf \t\r\n")
    if stripped.startswith(b"<"):
        if b"<MemInfo" in head or b"MemInfo" in p.read_bytes()[:512]:
            return MmiMemoryMap.from_file(p)
        return HwhDesignSummary.from_file(p)

    raise XilinxXsaError(f"unsupported XSA/HWH/MMI/MicroBlaze/PetaLinux target format: {p}")
