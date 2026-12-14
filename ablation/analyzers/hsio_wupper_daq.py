"""
hsio_wupper_daq.py - CERN ATLAS HSIO 0x8765 raw Ethernet DAQ protocol dissector
and FELIX / Wupper PCIe DMA regmap + Linux kernel driver security auditor.

Capabilities:
  1. HSIO EtherType 0x8765 wire-capture dissector and anomaly detector:
     - Builds on ablation.parsers.pcap_reader.PCAPReader for binary libpcap (.pcap)
       and streams Wireshark ASCII packet exports (.txt and .txt.gz) in bounded memory.
     - Supports both HSIO v2 byte-framed multi-opcode frames (with CCITT 0x1021 CRC-16
       seeded by 0x8765) and HSIO v1 16-bit word-framed / raw serialized ABCN+BCC
       command bitstream frames, plus UDP-encapsulated HSIO (ports 60001 and 60005).
     - Detects GMII TX FIFO byte-slip MAC/EtherType corruption (0x6501 / 0x87ee),
       per-endpoint 16-bit sequence discontinuities, duplicates, reordering,
       header-length vs captured-length mismatches, truncated/malformed sub-records,
       CRC-16 mismatches, unsolicited pre-ACK event emissions during 0x0050 stream
       reconfiguration, cross-stream capture op_seq desynchronization, and strobe-delay
       register / ABCN calibration command progressions.
     - Recovers live Wireshark slice offsets when host + FPGA sequence counters reveal
       an exported window from a larger capture.

  2. FELIX / Wupper PCIe Gen3/Gen4/Gen5 DMA regmap YAML and Linux kernel driver auditor:
     - Pure-stdlib indentation parser for FELIX regmap YAML schemas (registers-2.0
       through registers-5.5), computing BAR0, BAR1, and BAR2 register offsets,
       bitfield ranges, R/W/T/W1C permissions, endpoints, firmware modes, DMA
       descriptor rings, and MSI-X interrupt vector tables without PyYAML.
     - Static capability and security auditor for FELIX/Wupper Linux kernel drivers
       (wupper, flx, cmem_rcc, xil_xvc), init scripts, userland card libraries, and
       Wupper VHDL PCIe/DMA cores (pcie_ep_wrap, dma_control, dma_read_write).
     - Flags unchecked remap_pfn_range() physical memory mmap (/dev/mem bypass),
       world-accessible 0666 DMA/BAR/JTAG device nodes, missing capable() checks,
       cross-process contiguous DMA pool mapping without PID ownership validation,
       kernel pointer / physical address leaks via ioctl and /proc, and unisolated
       ring-buffer bus-master PCIe DMA without IOMMU/VFIO enforcement.
"""

from __future__ import annotations

import gzip
import io
import os
import re
import struct
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple, Union

from ablation.parsers.pcap_reader import EthernetFrame, PCAPError, PCAPPacket, PCAPReader


MAX_DAQ_FILE_BYTES = 256 * 1024 * 1024

HSIO_ETHERTYPE = 0x8765
HSIO_DEFAULT_FPGA_MAC = "e0:dd:cc:bb:aa:00"
HSIO_UDP_PORTS = (60001, 60005)

# Ground-truth HSIO opcodes derived from sctdaq hsioPacket.lua and stlib_hsio.c
HSIO_OPCODES: Dict[int, str] = {
    0x0003: "Echo",
    0x0010: "Write register",
    0x0014: "Write register block",
    0x0015: "Read register block",
    0x0019: "Read status block",
    0x0030: "Global Command",
    0x0041: "Read monitor (I2C) buffer",
    0x0042: "Read monitor (I2C) buffer (bottom)",
    0x0050: "Write input stream configuration",
    0x0051: "Read input stream configuration",
    0x005C: "Send input stream command",
    0x0072: "Load com pattern",
    0x0074: "Send raw sigs",
    0x0076: "Load sigs pattern",
    0x0078: "Send raw sequence",
    0x007A: "Load sequencer",
    0x0080: "Two wire protocol",
    0x00F0: "RESET OCB",
    0x0101: "Command stream",
    0x0105: "Send command to SPI",
    0xD000: "Raw event data",
    0xD001: "Histogram data",
    0xD002: "Sim data",
    0xD004: "Capture data",
    0xD006: "Capture sim data",
    0xD008: "ABC130 packet data",
    0xD011: "Histogram data (with counts)",
    0xD041: "ADC data (obsolete)",
    0xD042: "ADC data bottom (obsolete)",
    0xD051: "Input stream data",
    0xAACC: "Ack packet",
    0xAAEE: "Packet timeout",
    0xF080: "Internal timeout",
}

_STREAM_DATA_OPCODES = frozenset({0xD000, 0xD001, 0xD002, 0xD004, 0xD006, 0xD008, 0xD011, 0xD051})

# ABCN 6-bit slow command register map (from sctdaq hsioDecode.py)
_ABCN_REG_NAMES: Dict[str, str] = {
    "000000": "Config1",
    "001000": "Mask",
    "001100": "Config2",
    "010000": "Calib_StrobeDelay",
    "010100": "Latency",
    "011000": "Threshold",
    "100000": "PulseInput",
    "101000": "EnableDataTaking",
    "110000": "Calstrobe",
    "111000": "Bias1",
    "111010": "Bias2",
    "111100": "Bias3",
}

_ABCN_READ_CMDS = frozenset({
    "000001", "001001", "011101", "011001", "111001",
    "000101", "111011", "111101", "001101", "010101",
    "010011", "101101", "110101",
})

# CCITT 0x1021 byte lookup table from sctdaq rawPacket.cc / hsioPacket.lua
_HSIO_CRC16_TABLE: Tuple[int, ...] = (
    0x0000, 0x1021, 0x2042, 0x3063, 0x4084, 0x50a5, 0x60c6, 0x70e7,
    0x8108, 0x9129, 0xa14a, 0xb16b, 0xc18c, 0xd1ad, 0xe1ce, 0xf1ef,
    0x1231, 0x0210, 0x3273, 0x2252, 0x52b5, 0x4294, 0x72f7, 0x62d6,
    0x9339, 0x8318, 0xb37b, 0xa35a, 0xd3bd, 0xc39c, 0xf3ff, 0xe3de,
    0x2462, 0x3443, 0x0420, 0x1401, 0x64e6, 0x74c7, 0x44a4, 0x5485,
    0xa56a, 0xb54b, 0x8528, 0x9509, 0xe5ee, 0xf5cf, 0xc5ac, 0xd58d,
    0x3653, 0x2672, 0x1611, 0x0630, 0x76d7, 0x66f6, 0x5695, 0x46b4,
    0xb75b, 0xa77a, 0x9719, 0x8738, 0xf7df, 0xe7fe, 0xd79d, 0xc7bc,
    0x48c4, 0x58e5, 0x6886, 0x78a7, 0x0840, 0x1861, 0x2802, 0x3823,
    0xc9cc, 0xd9ed, 0xe98e, 0xf9af, 0x8948, 0x9969, 0xa90a, 0xb92b,
    0x5af5, 0x4ad4, 0x7ab7, 0x6a96, 0x1a71, 0x0a50, 0x3a33, 0x2a12,
    0xdbfd, 0xcbdc, 0xfbbf, 0xeb9e, 0x9b79, 0x8b58, 0xbb3b, 0xab1a,
    0x6ca6, 0x7c87, 0x4ce4, 0x5cc5, 0x2c22, 0x3c03, 0x0c60, 0x1c41,
    0xedae, 0xfd8f, 0xcdec, 0xddcd, 0xad2a, 0xbd0b, 0x8d68, 0x9d49,
    0x7e97, 0x6eb6, 0x5ed5, 0x4ef4, 0x3e13, 0x2e32, 0x1e51, 0x0e70,
    0xff9f, 0xefbe, 0xdfdd, 0xcffc, 0xbf1b, 0xaf3a, 0x9f59, 0x8f78,
    0x9188, 0x81a9, 0xb1ca, 0xa1eb, 0xd10c, 0xc12d, 0xf14e, 0xe16f,
    0x1080, 0x00a1, 0x30c2, 0x20e3, 0x5004, 0x4025, 0x7046, 0x6067,
    0x83b9, 0x9398, 0xa3fb, 0xb3da, 0xc33d, 0xd31c, 0xe37f, 0xf35e,
    0x02b1, 0x1290, 0x22f3, 0x32d2, 0x4235, 0x5214, 0x6277, 0x7256,
    0xb5ea, 0xa5cb, 0x95a8, 0x8589, 0xf56e, 0xe54f, 0xd52c, 0xc50d,
    0x34e2, 0x24c3, 0x14a0, 0x0481, 0x7466, 0x6447, 0x5424, 0x4405,
    0xa7db, 0xb7fa, 0x8799, 0x97b8, 0xe75f, 0xf77e, 0xc71d, 0xd73c,
    0x26d3, 0x36f2, 0x0691, 0x16b0, 0x6657, 0x7676, 0x4615, 0x5634,
    0xd94c, 0xc96d, 0xf90e, 0xe92f, 0x99c8, 0x89e9, 0xb98a, 0xa9ab,
    0x5844, 0x4865, 0x7806, 0x6827, 0x18c0, 0x08e1, 0x3882, 0x28a3,
    0xcb7d, 0xdb5c, 0xeb3f, 0xfb1e, 0x8bf9, 0x9bd8, 0xabbb, 0xbb9a,
    0x4a75, 0x5a54, 0x6a37, 0x7a16, 0x0af1, 0x1ad0, 0x2ab3, 0x3a92,
    0xfd2e, 0xed0f, 0xdd6c, 0xcd4d, 0xbdaa, 0xad8b, 0x9de8, 0x8dc9,
    0x7c26, 0x6c07, 0x5c64, 0x4c45, 0x3ca2, 0x2c83, 0x1ce0, 0x0cc1,
    0xef1f, 0xff3e, 0xcf5d, 0xdf7c, 0xaf9b, 0xbfba, 0x8fd9, 0x9ff8,
    0x6e17, 0x7e36, 0x4e55, 0x5e74, 0x2e93, 0x3eb2, 0x0ed1, 0x1ef0,
)


class HsioWupperDaqError(Exception):
    """Raised when an HSIO capture or FELIX/Wupper DAQ target cannot be parsed."""


def _next_hsio_crc16(curr: int, word16: int) -> int:
    reg = ((curr << 16) | (word16 & 0xFFFF)) & 0xFFFFFFFF
    val_h = (reg >> 24) & 0xFF
    reg ^= (_HSIO_CRC16_TABLE[val_h] << 8)
    val_l = (reg >> 16) & 0xFF
    reg ^= _HSIO_CRC16_TABLE[val_l]
    return reg & 0xFFFF


def hsio_crc16(payload_up_to_trailer: bytes, seed: int = HSIO_ETHERTYPE) -> int:
    """Compute the HSIO CCITT-0x1021 16-bit CRC over payload words prior to trailer."""
    crc = _next_hsio_crc16(0, seed & 0xFFFF)
    even_len = len(payload_up_to_trailer) & ~1
    for off in range(0, even_len, 2):
        word = (payload_up_to_trailer[off] << 8) | payload_up_to_trailer[off + 1]
        crc = _next_hsio_crc16(crc, word)
    if len(payload_up_to_trailer) & 1:
        word = payload_up_to_trailer[-1] << 8
        crc = _next_hsio_crc16(crc, word)
    return _next_hsio_crc16(crc, 0)


def hsio_additive_checksum(payload_up_to_trailer: bytes, seed: int = HSIO_ETHERTYPE) -> int:
    """Compute the legacy HSIO 16-bit additive word checksum seeded with 0x8765."""
    csum = seed & 0xFFFF
    even_len = len(payload_up_to_trailer) & ~1
    for off in range(0, even_len, 2):
        word = (payload_up_to_trailer[off] << 8) | payload_up_to_trailer[off + 1]
        csum = (csum + word) & 0xFFFF
    if len(payload_up_to_trailer) & 1:
        csum = (csum + (payload_up_to_trailer[-1] << 8)) & 0xFFFF
    return csum


def decode_abcn_bcc_bitstream(words: Sequence[int]) -> Dict[str, Any]:
    """Decode serialized 16-bit ABCN and BCC command bitstream words (0x0101 / 0x0074 / v1)."""
    triggers = 0
    bcr_count = 0
    soft_resets = 0
    bcc_writes: List[Dict[str, Any]] = []
    abcn_writes: List[Dict[str, Any]] = []

    def _bits() -> Iterable[int]:
        for w in words:
            for shift in range(15, -1, -1):
                yield (w >> shift) & 1

    state = "start"
    rem = 0
    acc: List[str] = []
    bcc_chip = ""

    for bit in _bits():
        if state == "start":
            if bit == 1:
                state = "prefix"
                rem = 2
                acc = ["1"]
            continue

        acc.append("1" if bit else "0")
        rem -= 1
        if rem > 0:
            continue

        token = "".join(acc)
        if state == "prefix":
            if token == "110":
                triggers += 1
                state = "start"
            elif token == "101":
                state = "cmd4"
                rem = 4
                acc = []
            elif token == "111":
                state = "bcc9"
                rem = 9
                acc = []
            else:
                state = "start"
        elif state == "cmd4":
            if token == "0100":
                soft_resets += 1
                state = "start"
            elif token == "0010":
                bcr_count += 1
                state = "start"
            elif token == "0111":
                state = "slow_len"
                rem = 8
                acc = []
            else:
                break
        elif state == "slow_len":
            length = int(token, 2)
            if 13 <= length <= 512:
                state = "slow_body"
                rem = length
                acc = []
            else:
                state = "start"
        elif state == "slow_body":
            chip_bits = token[:7]
            reg_bits = token[7:13]
            val_bits = token[13:]
            chip_label = "broadcast" if chip_bits == "1111111" else f"0x{int(chip_bits, 2):02x}"
            if reg_bits not in _ABCN_READ_CMDS:
                reg_name = _ABCN_REG_NAMES.get(reg_bits, f"reg_{reg_bits}")
                val_int = int(val_bits[:32], 2) if val_bits else 0
                abcn_writes.append({
                    "chip": chip_label,
                    "reg_bits": reg_bits,
                    "reg_name": reg_name,
                    "value": val_int,
                    "bit_len": len(val_bits),
                })
            state = "start"
        elif state == "bcc9":
            bcc_chip = f"0x{int(token[:6], 2):02x}"
            op_bits = token[6:]
            if op_bits in ("000", "001", "010"):
                state = "bcc_passthrough_len"
                rem = 16
                acc = []
            elif op_bits == "101":
                state = "bcc_write"
                rem = 16
                acc = []
            else:
                state = "start"
        elif state == "bcc_passthrough_len":
            state = "start"
        elif state == "bcc_write":
            reg_val = int(token, 2)
            bcc_writes.append({
                "bcc": bcc_chip,
                "value": reg_val,
            })
            state = "start"

    return {
        "l1a_triggers": triggers,
        "bc_resets": bcr_count,
        "soft_resets": soft_resets,
        "abcn_writes": abcn_writes,
        "bcc_writes": bcc_writes,
    }


# ── HSIO Dataclasses ──────────────────────────────────────────────────────────

@dataclass
class HsioSubRecord:
    opcode: int
    opcode_name: str
    op_seq: int
    op_len: int
    length_unit: str = "bytes"
    payload_len_bytes: int = 0
    stream_id: Optional[int] = None
    fragment_id: Optional[int] = None
    reg_addr: Optional[int] = None
    reg_value: Optional[int] = None
    acked_seq: Optional[int] = None
    command_summary: Optional[Dict[str, Any]] = None
    payload_preview_hex: str = ""
    truncated: bool = False

    def to_dict(self) -> Dict[str, Any]:
        out: Dict[str, Any] = {
            "opcode": f"0x{self.opcode:04x}",
            "opcode_int": self.opcode,
            "opcode_name": self.opcode_name,
            "op_seq": self.op_seq,
            "op_len": self.op_len,
            "length_unit": self.length_unit,
            "payload_len_bytes": self.payload_len_bytes,
            "payload_preview_hex": self.payload_preview_hex,
            "truncated": self.truncated,
        }
        if self.stream_id is not None:
            out["stream_id"] = self.stream_id
        if self.fragment_id is not None:
            out["fragment_id"] = self.fragment_id
        if self.reg_addr is not None:
            out["reg_addr"] = self.reg_addr
            out["reg_value"] = self.reg_value
        if self.acked_seq is not None:
            out["acked_seq"] = self.acked_seq
        if self.command_summary is not None:
            out["command_summary"] = self.command_summary
        return out


@dataclass
class HsioAnomaly:
    packet_index: int
    estimated_original_frame: Optional[int]
    severity: str
    kind: str
    src_mac: str
    seq_num: Optional[int]
    detail: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "packet_index": self.packet_index,
            "estimated_original_frame": self.estimated_original_frame,
            "severity": self.severity,
            "kind": self.kind,
            "src_mac": self.src_mac,
            "seq_num": self.seq_num,
            "detail": self.detail,
        }


@dataclass
class HsioStrobeStep:
    packet_index: int
    timestamp: float
    source: str
    target: str
    value: int
    detail: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "packet_index": self.packet_index,
            "timestamp": round(self.timestamp, 6),
            "source": self.source,
            "target": self.target,
            "value": self.value,
            "detail": self.detail,
        }


@dataclass
class HsioPacketDissection:
    index: int
    timestamp: float
    incl_len: int
    orig_len: int
    src_mac: str
    dst_mac: str
    ethertype: int
    framing_mode: str
    seq_num: Optional[int] = None
    pack_len: Optional[int] = None
    expected_eth_len: Optional[int] = None
    op_count: int = 0
    subrecords: List[HsioSubRecord] = field(default_factory=list)
    trailer: Optional[int] = None
    calc_crc16: Optional[int] = None
    calc_checksum: Optional[int] = None
    crc_valid: Optional[bool] = None
    zero_padded_min_frame: bool = False
    estimated_original_frame: Optional[int] = None
    anomalies: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "index": self.index,
            "estimated_original_frame": self.estimated_original_frame,
            "timestamp": round(self.timestamp, 6),
            "incl_len": self.incl_len,
            "orig_len": self.orig_len,
            "src_mac": self.src_mac,
            "dst_mac": self.dst_mac,
            "ethertype": f"0x{self.ethertype:04x}",
            "framing_mode": self.framing_mode,
            "seq_num": self.seq_num,
            "pack_len": self.pack_len,
            "expected_eth_len": self.expected_eth_len,
            "op_count": self.op_count,
            "subrecords": [sr.to_dict() for sr in self.subrecords],
            "trailer": f"0x{self.trailer:04x}" if self.trailer is not None else None,
            "calc_crc16": f"0x{self.calc_crc16:04x}" if self.calc_crc16 is not None else None,
            "calc_checksum": f"0x{self.calc_checksum:04x}" if self.calc_checksum is not None else None,
            "crc_valid": self.crc_valid,
            "zero_padded_min_frame": self.zero_padded_min_frame,
            "anomalies": list(self.anomalies),
        }


@dataclass
class HsioCaptureReport:
    source_path: str
    source_format: str
    total_packets: int
    hsio_packets: int
    non_hsio_packets: int
    duration_sec: float
    mac_endpoints: Dict[str, int]
    ethertype_counts: Dict[str, int]
    framing_mode_counts: Dict[str, int]
    opcode_counts: Dict[str, int]
    packet_length_counts: Dict[int, int]
    sequence_ranges: Dict[str, Dict[str, int]]
    estimated_original_frame_offset: int
    crc_valid_count: int
    crc_zero_host_count: int
    crc_mismatch_count: int
    strobe_progression: List[HsioStrobeStep]
    anomalies: List[HsioAnomaly]
    packets: List[HsioPacketDissection]
    packets_truncated: bool = False

    def to_dict(self) -> Dict[str, Any]:
        anomaly_counts = Counter(a.kind for a in self.anomalies)
        return {
            "report_type": "hsio_capture",
            "source_path": self.source_path,
            "source_format": self.source_format,
            "total_packets": self.total_packets,
            "hsio_packets": self.hsio_packets,
            "non_hsio_packets": self.non_hsio_packets,
            "duration_sec": round(self.duration_sec, 6),
            "mac_endpoints": dict(self.mac_endpoints),
            "ethertype_counts": dict(self.ethertype_counts),
            "framing_mode_counts": dict(self.framing_mode_counts),
            "opcode_counts": dict(self.opcode_counts),
            "packet_length_counts": {str(k): v for k, v in sorted(self.packet_length_counts.items())},
            "sequence_ranges": dict(self.sequence_ranges),
            "estimated_original_frame_offset": self.estimated_original_frame_offset,
            "crc_summary": {
                "crc_valid_count": self.crc_valid_count,
                "crc_zero_host_count": self.crc_zero_host_count,
                "crc_mismatch_count": self.crc_mismatch_count,
            },
            "strobe_step_count": len(self.strobe_progression),
            "strobe_progression": [s.to_dict() for s in self.strobe_progression[:256]],
            "anomaly_count": len(self.anomalies),
            "anomaly_counts_by_kind": dict(anomaly_counts),
            "anomalies": [a.to_dict() for a in self.anomalies],
            "stored_packet_count": len(self.packets),
            "packets_truncated": self.packets_truncated,
            "packets": [p.to_dict() for p in self.packets],
        }

    def summary(self) -> str:
        lines = [
            f"HsioCaptureReport: {Path(self.source_path).name} ({self.source_format})",
            f"  packets      : {self.total_packets} total ({self.hsio_packets} HSIO 0x8765, {self.non_hsio_packets} other)",
            f"  duration     : {self.duration_sec * 1000.0:.3f} ms",
            f"  ethertypes   : {dict(self.ethertype_counts)}",
            f"  framing      : {dict(self.framing_mode_counts)}",
            f"  opcodes      : {dict(self.opcode_counts)}",
            f"  crc16        : valid={self.crc_valid_count}, host_zero_trailer={self.crc_zero_host_count}, mismatch={self.crc_mismatch_count}",
            f"  strobe steps : {len(self.strobe_progression)}",
            f"  anomalies    : {len(self.anomalies)}",
        ]
        if self.estimated_original_frame_offset > 0:
            lines.append(
                f"  slice offset : +{self.estimated_original_frame_offset} "
                f"(frame #1 -> original Wireshark frame #{1 + self.estimated_original_frame_offset})"
            )
        for mac, rng in sorted(self.sequence_ranges.items()):
            lines.append(
                f"  seq[{mac}] : 0x{rng['first_seq']:04x} ({rng['first_seq']}) .. "
                f"0x{rng['last_seq']:04x} ({rng['last_seq']}) [{rng['count']} frames]"
            )
        for anom in self.anomalies[:12]:
            orig = f" (orig #{anom.estimated_original_frame})" if anom.estimated_original_frame else ""
            lines.append(
                f"  [{anom.severity}] pkt #{anom.packet_index}{orig} {anom.kind}: {anom.detail}"
            )
        return "\n".join(lines)

    @classmethod
    def from_pcap(
        cls,
        path: Union[str, Path],
        *,
        max_stored_packets: int = 4096,
    ) -> "HsioCaptureReport":
        p = Path(path)
        if not p.is_file():
            raise HsioWupperDaqError(f"PCAP file not found: {p}")
        if p.stat().st_size > MAX_DAQ_FILE_BYTES:
            raise HsioWupperDaqError(f"PCAP exceeds {MAX_DAQ_FILE_BYTES} bytes: {p}")
        try:
            _, pcap_pkts = PCAPReader.read_with_header(p)
        except PCAPError as exc:
            raise HsioWupperDaqError(str(exc)) from exc

        raw_iter = (
            (pkt.index + 1, pkt.ts, pkt.incl_len, pkt.orig_len, pkt.data)
            for pkt in pcap_pkts
        )
        return cls._dissect_stream(
            source_path=str(p),
            source_format="pcap",
            raw_packets=raw_iter,
            max_stored_packets=max_stored_packets,
        )

    @classmethod
    def from_wireshark_text(
        cls,
        path: Union[str, Path],
        *,
        max_stored_packets: int = 4096,
    ) -> "HsioCaptureReport":
        p = Path(path)
        if not p.is_file():
            raise HsioWupperDaqError(f"Wireshark text export not found: {p}")
        if p.stat().st_size > MAX_DAQ_FILE_BYTES:
            raise HsioWupperDaqError(f"Wireshark text export exceeds {MAX_DAQ_FILE_BYTES} bytes: {p}")

        return cls._dissect_stream(
            source_path=str(p),
            source_format="wireshark_text",
            raw_packets=_iter_wireshark_text_packets(p),
            max_stored_packets=max_stored_packets,
        )

    @classmethod
    def _dissect_stream(
        cls,
        *,
        source_path: str,
        source_format: str,
        raw_packets: Iterable[Tuple[int, float, int, int, bytes]],
        max_stored_packets: int,
    ) -> "HsioCaptureReport":
        total_packets = 0
        hsio_packets = 0
        non_hsio_packets = 0
        first_ts: Optional[float] = None
        last_ts: float = 0.0

        mac_endpoints: Counter[str] = Counter()
        ethertype_counts: Counter[str] = Counter()
        framing_mode_counts: Counter[str] = Counter()
        opcode_counts: Counter[str] = Counter()
        packet_length_counts: Counter[int] = Counter()

        seq_first: Dict[str, int] = {}
        seq_last: Dict[str, int] = {}
        seq_count: Counter[str] = Counter()
        seq_first_pkt_idx: Dict[str, int] = {}

        crc_valid_count = 0
        crc_zero_host_count = 0
        crc_mismatch_count = 0

        strobe_progression: List[HsioStrobeStep] = []
        anomalies: List[HsioAnomaly] = []
        stored_packets: List[HsioPacketDissection] = []
        packets_truncated = False

        # Track pending host command awaiting 0xaacc ACK (to detect unsolicited pre-ACK emissions)
        pending_host_cmd: Optional[Tuple[int, int, int]] = None  # (pkt_index, host_seq, opcode)
        # Track multi-stream 0xd004 capture burst op_seq consistency
        capture_burst_seqs: Dict[int, int] = {}
        capture_burst_start_pkt: int = 0

        for pkt_idx, ts, incl_len, orig_len, raw_bytes in raw_packets:
            total_packets += 1
            if first_ts is None:
                first_ts = ts
            last_ts = ts
            packet_length_counts[incl_len] += 1

            if len(raw_bytes) < 14:
                non_hsio_packets += 1
                anom = HsioAnomaly(
                    packet_index=pkt_idx,
                    estimated_original_frame=None,
                    severity="HIGH",
                    kind="TRUNCATED_ETHERNET_HEADER",
                    src_mac="unknown",
                    seq_num=None,
                    detail=f"Frame shorter than 14-byte Ethernet II header ({len(raw_bytes)} bytes)",
                )
                anomalies.append(anom)
                continue

            eth = EthernetFrame.from_bytes(raw_bytes)
            mac_endpoints[f"{eth.src_mac} -> {eth.dst_mac}"] += 1
            ethertype_counts[f"0x{eth.ethertype:04x}"] += 1

            # Check for UDP-encapsulated HSIO (ports 60001 / 60005 with leading 0x8765 word)
            hsio_payload: Optional[bytes] = None
            is_udp_hsio = False
            if eth.ethertype == HSIO_ETHERTYPE:
                hsio_payload = eth.payload
            elif eth.ethertype == 0x0800 and len(eth.payload) >= 30 and eth.payload[9] == 17:
                ihl = (eth.payload[0] & 0x0F) * 4
                if len(eth.payload) >= ihl + 10:
                    src_port, dst_port, _udp_len, _udp_csum, magic_word = struct.unpack_from(
                        ">HHHHH", eth.payload, ihl
                    )
                    if (src_port in HSIO_UDP_PORTS or dst_port in HSIO_UDP_PORTS) and magic_word == HSIO_ETHERTYPE:
                        hsio_payload = eth.payload[ihl + 10:]
                        is_udp_hsio = True

            if hsio_payload is None:
                non_hsio_packets += 1
                # Detect GMII TX FIFO byte-slip corruption where 0x8765 shifted into MAC or mutated
                is_gmii_slip = (
                    eth.src_mac.startswith("e0:")
                    and (
                        eth.ethertype in (0x6501, 0x87EE)
                        or eth.src_mac.endswith((":87", ":65"))
                        or eth.src_mac != HSIO_DEFAULT_FPGA_MAC
                    )
                )
                mode = "corrupted_gmii_slip" if is_gmii_slip else "non_hsio"
                framing_mode_counts[mode] += 1
                pkt_dis = HsioPacketDissection(
                    index=pkt_idx,
                    timestamp=ts,
                    incl_len=incl_len,
                    orig_len=orig_len,
                    src_mac=eth.src_mac,
                    dst_mac=eth.dst_mac,
                    ethertype=eth.ethertype,
                    framing_mode=mode,
                )
                if is_gmii_slip:
                    detail = (
                        f"FPGA GMII TX byte-slip corrupted source MAC ({eth.src_mac}) "
                        f"and shifted EtherType to 0x{eth.ethertype:04x}"
                    )
                    pkt_dis.anomalies.append("GMII_MAC_ETHERTYPE_SLIP")
                    anomalies.append(HsioAnomaly(
                        packet_index=pkt_idx,
                        estimated_original_frame=None,
                        severity="HIGH",
                        kind="GMII_MAC_ETHERTYPE_SLIP",
                        src_mac=eth.src_mac,
                        seq_num=None,
                        detail=detail,
                    ))
                if len(stored_packets) < max_stored_packets or pkt_dis.anomalies:
                    stored_packets.append(pkt_dis)
                else:
                    packets_truncated = True
                continue

            hsio_packets += 1
            pkt_dis = _dissect_hsio_payload(
                pkt_idx=pkt_idx,
                ts=ts,
                incl_len=incl_len,
                orig_len=orig_len,
                src_mac=eth.src_mac,
                dst_mac=eth.dst_mac,
                ethertype=eth.ethertype,
                payload=hsio_payload,
                is_udp=is_udp_hsio,
            )
            framing_mode_counts[pkt_dis.framing_mode] += 1

            # Sequence tracking (skip raw unsequenced v1 host bitstream frames)
            if pkt_dis.seq_num is not None and pkt_dis.framing_mode != "v1_raw_command":
                s = pkt_dis.seq_num
                is_v1_seq8 = (pkt_dis.framing_mode == "v1_word_framed" and (s >> 8) == 0x01)
                if eth.src_mac not in seq_first:
                    seq_first[eth.src_mac] = s
                    seq_first_pkt_idx[eth.src_mac] = pkt_idx
                else:
                    prev_s = seq_last[eth.src_mac]
                    if is_v1_seq8 and (prev_s >> 8) == 0x01:
                        delta = ((s & 0xFF) - (prev_s & 0xFF)) & 0xFF
                        wrap_half = 0x80
                        mod_base = 0x100
                    else:
                        delta = (s - prev_s) & 0xFFFF
                        wrap_half = 0x8000
                        mod_base = 0x10000
                    if delta == 0:
                        pkt_dis.anomalies.append("DUPLICATE_FRAME")
                        anomalies.append(HsioAnomaly(
                            packet_index=pkt_idx,
                            estimated_original_frame=None,
                            severity="MEDIUM",
                            kind="DUPLICATE_FRAME",
                            src_mac=eth.src_mac,
                            seq_num=s,
                            detail=f"Duplicate HSIO sequence number 0x{s:04x} ({s}) from {eth.src_mac}",
                        ))
                    elif delta > wrap_half:
                        back = mod_base - delta
                        pkt_dis.anomalies.append("REORDERED_FRAME")
                        anomalies.append(HsioAnomaly(
                            packet_index=pkt_idx,
                            estimated_original_frame=None,
                            severity="HIGH",
                            kind="REORDERED_FRAME",
                            src_mac=eth.src_mac,
                            seq_num=s,
                            detail=(
                                f"Backward sequence jump -{back} frames on {eth.src_mac}: "
                                f"prev=0x{prev_s:04x} ({prev_s}) -> got=0x{s:04x} ({s})"
                            ),
                        ))
                    elif delta > 1:
                        pkt_dis.anomalies.append("SEQ_DISCONTINUITY")
                        anomalies.append(HsioAnomaly(
                            packet_index=pkt_idx,
                            estimated_original_frame=None,
                            severity="MEDIUM",
                            kind="SEQ_DISCONTINUITY",
                            src_mac=eth.src_mac,
                            seq_num=s,
                            detail=(
                                f"Missing {delta - 1} frame(s) on {eth.src_mac}: "
                                f"prev=0x{prev_s:04x} ({prev_s}) -> got=0x{s:04x} ({s})"
                            ),
                        ))
                seq_last[eth.src_mac] = s
                seq_count[eth.src_mac] += 1

            # CRC statistics for v2 byte-framed packets
            if pkt_dis.framing_mode in ("v2_byte_framed", "udp_encapsulated") and pkt_dis.trailer is not None:
                if pkt_dis.crc_valid:
                    crc_valid_count += 1
                elif pkt_dis.trailer == 0 and eth.src_mac != HSIO_DEFAULT_FPGA_MAC:
                    crc_zero_host_count += 1
                else:
                    crc_mismatch_count += 1
                    pkt_dis.anomalies.append("CRC_MISMATCH")
                    anomalies.append(HsioAnomaly(
                        packet_index=pkt_idx,
                        estimated_original_frame=None,
                        severity="HIGH",
                        kind="CRC_MISMATCH",
                        src_mac=eth.src_mac,
                        seq_num=pkt_dis.seq_num,
                        detail=(
                            f"Trailer 0x{pkt_dis.trailer:04x} mismatches calculated "
                            f"CRC-16 0x{pkt_dis.calc_crc16 or 0:04x} and sum 0x{pkt_dis.calc_checksum or 0:04x}"
                        ),
                    ))

            # Record structural anomalies discovered inside _dissect_hsio_payload
            for akind in list(pkt_dis.anomalies):
                if akind == "LENGTH_MISMATCH":
                    anomalies.append(HsioAnomaly(
                        packet_index=pkt_idx,
                        estimated_original_frame=None,
                        severity="HIGH",
                        kind="LENGTH_MISMATCH",
                        src_mac=eth.src_mac,
                        seq_num=pkt_dis.seq_num,
                        detail=(
                            f"HSIO header pack_len={pkt_dis.pack_len} mismatches "
                            f"captured eth_len={pkt_dis.expected_eth_len} (incl_len={incl_len})"
                        ),
                    ))
                elif akind == "MALFORMED_SUBRECORD":
                    anomalies.append(HsioAnomaly(
                        packet_index=pkt_idx,
                        estimated_original_frame=None,
                        severity="HIGH",
                        kind="MALFORMED_SUBRECORD",
                        src_mac=eth.src_mac,
                        seq_num=pkt_dis.seq_num,
                        detail=f"Truncated or overrunning opcode sub-record in frame (op_count={pkt_dis.op_count})",
                    ))
                elif akind == "UNKNOWN_OPCODE":
                    unk = [f"0x{sr.opcode:04x}" for sr in pkt_dis.subrecords if sr.opcode not in HSIO_OPCODES]
                    anomalies.append(HsioAnomaly(
                        packet_index=pkt_idx,
                        estimated_original_frame=None,
                        severity="MEDIUM",
                        kind="UNKNOWN_OPCODE",
                        src_mac=eth.src_mac,
                        seq_num=pkt_dis.seq_num,
                        detail=f"Unrecognized HSIO opcode(s): {', '.join(unk)}",
                    ))

            # Opcode accounting, strobe-delay extraction, pre-ACK race & multi-stream burst desync detection
            is_fpga_src = (eth.src_mac == HSIO_DEFAULT_FPGA_MAC or eth.src_mac.startswith("e0:dd:cc"))
            for sr in pkt_dis.subrecords:
                opcode_counts[f"0x{sr.opcode:04x} ({sr.opcode_name})"] += 1

                if not is_fpga_src and sr.opcode in (0x0010, 0x0050, 0x005C) and pkt_dis.seq_num is not None:
                    pending_host_cmd = (pkt_idx, pkt_dis.seq_num, sr.opcode)

                if is_fpga_src and pending_host_cmd is not None:
                    cmd_pkt_idx, cmd_host_seq, cmd_opcode = pending_host_cmd
                    if sr.opcode == 0xAACC and sr.acked_seq == cmd_host_seq:
                        pending_host_cmd = None
                    elif sr.opcode in _STREAM_DATA_OPCODES and cmd_opcode == 0x0050:
                        pkt_dis.anomalies.append("UNSOLICITED_PRE_ACK_DATA")
                        anomalies.append(HsioAnomaly(
                            packet_index=pkt_idx,
                            estimated_original_frame=None,
                            severity="HIGH",
                            kind="UNSOLICITED_PRE_ACK_DATA",
                            src_mac=eth.src_mac,
                            seq_num=pkt_dis.seq_num,
                            detail=(
                                f"Unsolicited 0x{sr.opcode:04x} ({sr.opcode_name}) emitted on "
                                f"stream {sr.stream_id} (op_seq={sr.op_seq}, op_len={sr.op_len}B, "
                                f"payload={sr.payload_preview_hex}) prior to 0xaacc ACK for "
                                f"host 0x0050 stream-config packet #{cmd_pkt_idx} (host seq=0x{cmd_host_seq:04x})"
                            ),
                        ))

                if is_fpga_src and sr.opcode == 0xD004 and sr.stream_id is not None:
                    if sr.stream_id == 0 and capture_burst_seqs:
                        uniq_seqs = set(capture_burst_seqs.values())
                        if len(uniq_seqs) > 1 and len(capture_burst_seqs) >= 2:
                            mode_seq = Counter(capture_burst_seqs.values()).most_common(1)[0][0]
                            outliers = {
                                st: sq for st, sq in sorted(capture_burst_seqs.items()) if sq != mode_seq
                            }
                            anomalies.append(HsioAnomaly(
                                packet_index=capture_burst_start_pkt,
                                estimated_original_frame=None,
                                severity="MEDIUM",
                                kind="STREAM_SEQ_DESYNC",
                                src_mac=eth.src_mac,
                                seq_num=pkt_dis.seq_num,
                                detail=(
                                    f"Multi-stream 0xd004 capture burst op_seq desynchronized: "
                                    f"baseline op_seq={mode_seq}, outlier stream(s)={outliers}"
                                ),
                            ))
                        capture_burst_seqs = {}
                    if not capture_burst_seqs:
                        capture_burst_start_pkt = pkt_idx
                    capture_burst_seqs[sr.stream_id] = sr.op_seq

                # Strobe-delay / register / calibration progression tracking
                if not is_fpga_src and sr.opcode == 0x0010 and sr.reg_addr is not None and sr.reg_value is not None:
                    strobe_progression.append(HsioStrobeStep(
                        packet_index=pkt_idx,
                        timestamp=ts,
                        source="hsio_reg_write",
                        target=f"reg_0x{sr.reg_addr:04x}",
                        value=sr.reg_value,
                        detail=f"HSIO register 0x{sr.reg_addr:04x} <- 0x{sr.reg_value:04x}",
                    ))
                if sr.command_summary:
                    for aw in sr.command_summary.get("abcn_writes", []):
                        if aw["reg_name"] in ("Calib_StrobeDelay", "Threshold", "Latency"):
                            if len(strobe_progression) < 512:
                                strobe_progression.append(HsioStrobeStep(
                                    packet_index=pkt_idx,
                                    timestamp=ts,
                                    source="abcn_slow_cmd",
                                    target=f"{aw['chip']}:{aw['reg_name']}",
                                    value=aw["value"],
                                    detail=f"ABCN {aw['chip']} {aw['reg_name']} <- 0x{aw['value']:x}",
                                ))
                    for bw in sr.command_summary.get("bcc_writes", []):
                        if len(strobe_progression) < 512:
                            strobe_progression.append(HsioStrobeStep(
                                packet_index=pkt_idx,
                                timestamp=ts,
                                source="bcc_cmd",
                                target=f"bcc_{bw['bcc']}",
                                value=bw["value"],
                                detail=f"BCC {bw['bcc']} config <- 0x{bw['value']:04x}",
                            ))

            if len(stored_packets) < max_stored_packets or pkt_dis.anomalies:
                stored_packets.append(pkt_dis)
            else:
                packets_truncated = True

        # Flush trailing 0xd004 capture burst check
        if len(capture_burst_seqs) >= 2 and len(set(capture_burst_seqs.values())) > 1:
            mode_seq = Counter(capture_burst_seqs.values()).most_common(1)[0][0]
            outliers = {st: sq for st, sq in sorted(capture_burst_seqs.items()) if sq != mode_seq}
            anomalies.append(HsioAnomaly(
                packet_index=capture_burst_start_pkt,
                estimated_original_frame=None,
                severity="MEDIUM",
                kind="STREAM_SEQ_DESYNC",
                src_mac=HSIO_DEFAULT_FPGA_MAC,
                seq_num=None,
                detail=(
                    f"Trailing 0xd004 capture burst op_seq desynchronized: "
                    f"baseline op_seq={mode_seq}, outlier stream(s)={outliers}"
                ),
            ))

        # Estimate original live Wireshark frame offset when a 2-endpoint capture starts mid-session
        estimated_offset = 0
        if len(seq_first) == 2 and all(v > 0 for v in seq_first.values()):
            prior_sum = 0
            for mac, first_s in seq_first.items():
                first_idx = seq_first_pkt_idx[mac]
                # Count how many frames from this MAC appeared at pkt_idx == 1
                prior_for_mac = first_s if first_idx == 1 else (first_s - 1)
                prior_sum += max(0, prior_for_mac)
            if prior_sum > 0:
                estimated_offset = prior_sum

        if estimated_offset > 0:
            for pkt_d in stored_packets:
                pkt_d.estimated_original_frame = pkt_d.index + estimated_offset
            for anom in anomalies:
                anom.estimated_original_frame = anom.packet_index + estimated_offset

        sequence_ranges = {
            mac: {
                "first_seq": seq_first[mac],
                "last_seq": seq_last[mac],
                "count": seq_count[mac],
            }
            for mac in sorted(seq_first)
        }

        duration = (last_ts - first_ts) if (first_ts is not None and last_ts >= first_ts) else 0.0
        return cls(
            source_path=source_path,
            source_format=source_format,
            total_packets=total_packets,
            hsio_packets=hsio_packets,
            non_hsio_packets=non_hsio_packets,
            duration_sec=duration,
            mac_endpoints=dict(mac_endpoints),
            ethertype_counts=dict(ethertype_counts),
            framing_mode_counts=dict(framing_mode_counts),
            opcode_counts=dict(opcode_counts),
            packet_length_counts=dict(packet_length_counts),
            sequence_ranges=sequence_ranges,
            estimated_original_frame_offset=estimated_offset,
            crc_valid_count=crc_valid_count,
            crc_zero_host_count=crc_zero_host_count,
            crc_mismatch_count=crc_mismatch_count,
            strobe_progression=strobe_progression,
            anomalies=anomalies,
            packets=stored_packets,
            packets_truncated=packets_truncated,
        )


def _dissect_hsio_payload(
    *,
    pkt_idx: int,
    ts: float,
    incl_len: int,
    orig_len: int,
    src_mac: str,
    dst_mac: str,
    ethertype: int,
    payload: bytes,
    is_udp: bool,
) -> HsioPacketDissection:
    buff_len = len(payload)
    eth_len = buff_len + 2

    if buff_len < 6:
        return HsioPacketDissection(
            index=pkt_idx,
            timestamp=ts,
            incl_len=incl_len,
            orig_len=orig_len,
            src_mac=src_mac,
            dst_mac=dst_mac,
            ethertype=ethertype,
            framing_mode="malformed_short",
            expected_eth_len=eth_len,
            anomalies=["MALFORMED_SUBRECORD"],
        )

    seq_num, pack_len, op_count = struct.unpack_from(">HHH", payload, 0)

    # Detect HSIO v1 unframed raw host command bitstream (leading 6 zero bytes)
    if seq_num == 0 and pack_len == 0 and op_count == 0:
        words = [
            (payload[i] << 8) | payload[i + 1]
            for i in range(0, len(payload) & ~1, 2)
        ]
        cmd_info = decode_abcn_bcc_bitstream(words)
        sr = HsioSubRecord(
            opcode=0x0101,
            opcode_name="Raw v1 command bitstream",
            op_seq=0,
            op_len=len(payload),
            length_unit="bytes",
            payload_len_bytes=len(payload),
            command_summary=cmd_info,
            payload_preview_hex=payload[:16].hex(),
        )
        return HsioPacketDissection(
            index=pkt_idx,
            timestamp=ts,
            incl_len=incl_len,
            orig_len=orig_len,
            src_mac=src_mac,
            dst_mac=dst_mac,
            ethertype=ethertype,
            framing_mode="v1_raw_command",
            seq_num=0,
            pack_len=0,
            expected_eth_len=eth_len,
            op_count=1,
            subrecords=[sr],
        )

    # Distinguish HSIO v1 16-bit word-framed packets (pack_len in 16-bit words,
    # including 64/66-byte minimum-Ethernet zero-padded short v1 packets)
    # from HSIO v2 byte-framed packets (pack_len == buff_len + 2 or min-frame padded).
    is_v1_word_framed = False
    if not is_udp and pack_len != eth_len and 1 <= op_count <= 32 and buff_len >= 12:
        cand_op, _cand_seq, cand_oplen = struct.unpack_from(">HHH", payload, 6)
        v1_exact = (pack_len * 2 == buff_len)
        v1_min_padded = (buff_len in (46, 50, 51, 52) and 10 <= pack_len <= 26 and pack_len * 2 <= buff_len)
        if cand_op in HSIO_OPCODES and (v1_exact or (v1_min_padded and pack_len == cand_oplen + 10)):
            is_v1_word_framed = True
        elif (seq_num >> 8) == 0x01 and buff_len in (51, 52) and pack_len != 18:
            # Corrupted or non-standard HSIO v1 0x01xx word-framed short packet
            is_v1_word_framed = True

    if is_v1_word_framed:
        subrecords: List[HsioSubRecord] = []
        anoms: List[str] = []
        v1_min_pad = (buff_len in (46, 50, 51, 52) and pack_len * 2 <= buff_len)
        if pack_len * 2 != buff_len and not v1_min_pad:
            anoms.append("LENGTH_MISMATCH")
        eff_v1_len = min(buff_len, pack_len * 2) if v1_min_pad else buff_len
        off = 6
        for _ in range(op_count):
            if off + 6 > eff_v1_len:
                if "MALFORMED_SUBRECORD" not in anoms:
                    anoms.append("MALFORMED_SUBRECORD")
                break
            opcode, op_seq, op_len_words = struct.unpack_from(">HHH", payload, off)
            # In HSIO v1 word-framed 0xd001 packets, op_len_words counts 16-bit words after opcode/seq/len
            byte_count = op_len_words * 2
            avail = max(0, eff_v1_len - (off + 6))
            actual = min(byte_count, avail)
            op_bytes = payload[off + 6: off + 6 + actual]
            trunc = actual < byte_count
            if trunc and "MALFORMED_SUBRECORD" not in anoms:
                anoms.append("MALFORMED_SUBRECORD")
            if opcode not in HSIO_OPCODES and "UNKNOWN_OPCODE" not in anoms:
                anoms.append("UNKNOWN_OPCODE")
            sr = _build_subrecord(
                opcode=opcode,
                op_seq=op_seq,
                op_len=op_len_words,
                length_unit="words",
                op_bytes=op_bytes,
                truncated=trunc,
            )
            subrecords.append(sr)
            off += 6 + actual
        trailer = struct.unpack_from(">H", payload, max(0, eff_v1_len - 2))[0] if eff_v1_len >= 2 else None
        return HsioPacketDissection(
            index=pkt_idx,
            timestamp=ts,
            incl_len=incl_len,
            orig_len=orig_len,
            src_mac=src_mac,
            dst_mac=dst_mac,
            ethertype=ethertype,
            framing_mode="v1_word_framed",
            seq_num=seq_num,
            pack_len=pack_len,
            expected_eth_len=eth_len,
            op_count=op_count,
            subrecords=subrecords,
            trailer=trailer,
            zero_padded_min_frame=v1_min_pad and (pack_len * 2 < buff_len),
            anomalies=anoms,
        )

    # HSIO v2 byte-framed multi-opcode dissection (matching sctdaq hsioPacket.lua)
    anoms = []
    zero_padded_min = (eth_len in (48, 52) and eth_len > pack_len and pack_len >= 10)
    if pack_len != eth_len and not zero_padded_min:
        anoms.append("LENGTH_MISMATCH")

    effective_buff_len = min(buff_len, max(6, pack_len - 2)) if zero_padded_min else buff_len
    subrecords = []
    off = 6
    for _ in range(op_count):
        if off + 6 > effective_buff_len:
            if "MALFORMED_SUBRECORD" not in anoms:
                anoms.append("MALFORMED_SUBRECORD")
            break
        opcode, op_seq, op_len_bytes = struct.unpack_from(">HHH", payload, off)
        if opcode not in HSIO_OPCODES and "UNKNOWN_OPCODE" not in anoms:
            anoms.append("UNKNOWN_OPCODE")
        # Leave 2 bytes for trailer when checking truncation
        max_payload_end = effective_buff_len - 2 if effective_buff_len >= off + 8 else effective_buff_len
        if off + 6 + op_len_bytes > effective_buff_len:
            op_bytes = payload[off + 6: effective_buff_len]
            trunc = True
            if "MALFORMED_SUBRECORD" not in anoms:
                anoms.append("MALFORMED_SUBRECORD")
        else:
            op_bytes = payload[off + 6: off + 6 + op_len_bytes]
            trunc = (off + 6 + op_len_bytes > max_payload_end and effective_buff_len < off + 6 + op_len_bytes + 2)
            if trunc and "MALFORMED_SUBRECORD" not in anoms:
                anoms.append("MALFORMED_SUBRECORD")
        sr = _build_subrecord(
            opcode=opcode,
            op_seq=op_seq,
            op_len=op_len_bytes,
            length_unit="bytes",
            op_bytes=op_bytes,
            truncated=trunc,
        )
        subrecords.append(sr)
        off += 6 + len(op_bytes)
        if trunc:
            break

    trailer: Optional[int] = None
    calc_crc: Optional[int] = None
    calc_sum: Optional[int] = None
    crc_ok: Optional[bool] = None
    if off + 2 <= buff_len:
        trailer = struct.unpack_from(">H", payload, off)[0]
        body = payload[:off]
        calc_crc = hsio_crc16(body)
        calc_sum = hsio_additive_checksum(body)
        crc_ok = (trailer == calc_crc or trailer == calc_sum)
        if not zero_padded_min and off + 2 != buff_len and "LENGTH_MISMATCH" not in anoms:
            anoms.append("LENGTH_MISMATCH")
    else:
        if "MALFORMED_SUBRECORD" not in anoms:
            anoms.append("MALFORMED_SUBRECORD")

    return HsioPacketDissection(
        index=pkt_idx,
        timestamp=ts,
        incl_len=incl_len,
        orig_len=orig_len,
        src_mac=src_mac,
        dst_mac=dst_mac,
        ethertype=ethertype,
        framing_mode="udp_encapsulated" if is_udp else "v2_byte_framed",
        seq_num=seq_num,
        pack_len=pack_len,
        expected_eth_len=eth_len,
        op_count=op_count,
        subrecords=subrecords,
        trailer=trailer,
        calc_crc16=calc_crc,
        calc_checksum=calc_sum,
        crc_valid=crc_ok,
        zero_padded_min_frame=zero_padded_min,
        anomalies=anoms,
    )


def _build_subrecord(
    *,
    opcode: int,
    op_seq: int,
    op_len: int,
    length_unit: str,
    op_bytes: bytes,
    truncated: bool,
) -> HsioSubRecord:
    op_name = HSIO_OPCODES.get(opcode, "Unknown")
    stream_id: Optional[int] = None
    fragment_id: Optional[int] = None
    reg_addr: Optional[int] = None
    reg_value: Optional[int] = None
    acked_seq: Optional[int] = None
    cmd_summary: Optional[Dict[str, Any]] = None

    if opcode in _STREAM_DATA_OPCODES and len(op_bytes) >= 2:
        stream_id = op_bytes[0]
        fragment_id = op_bytes[1]
    elif opcode == 0x0010 and len(op_bytes) >= 4:
        reg_addr, reg_value = struct.unpack_from(">HH", op_bytes, 0)
    elif opcode == 0xAACC and len(op_bytes) >= 2:
        acked_seq = struct.unpack_from(">H", op_bytes, 0)[0]
    elif opcode in (0x0101, 0x0074) and len(op_bytes) >= 4:
        start_off = 2 if opcode == 0x0074 else 0
        words = [
            (op_bytes[i] << 8) | op_bytes[i + 1]
            for i in range(start_off, len(op_bytes) & ~1, 2)
        ]
        if words:
            decoded = decode_abcn_bcc_bitstream(words)
            if (
                decoded["l1a_triggers"]
                or decoded["bc_resets"]
                or decoded["soft_resets"]
                or decoded["abcn_writes"]
                or decoded["bcc_writes"]
            ):
                cmd_summary = decoded

    return HsioSubRecord(
        opcode=opcode,
        opcode_name=op_name,
        op_seq=op_seq,
        op_len=op_len,
        length_unit=length_unit,
        payload_len_bytes=len(op_bytes),
        stream_id=stream_id,
        fragment_id=fragment_id,
        reg_addr=reg_addr,
        reg_value=reg_value,
        acked_seq=acked_seq,
        command_summary=cmd_summary,
        payload_preview_hex=op_bytes[:16].hex(),
        truncated=truncated,
    )


_WS_HEX_LINE_RE = re.compile(r"^([0-9a-fA-F]{4,8})\s\s([0-9a-fA-F ]{2,50})")


def _iter_wireshark_text_packets(path: Path) -> Iterable[Tuple[int, float, int, int, bytes]]:
    """Stream packets from a Wireshark plain-text or .txt.gz packet hex export."""
    opener = gzip.open if path.name.lower().endswith(".gz") else open
    cur_no: Optional[int] = None
    cur_ts: float = 0.0
    cur_buf = bytearray()
    expect_summary_line = False
    auto_idx = 0

    with opener(path, "rt", encoding="utf-8", errors="replace") as fh:
        for raw_line in fh:
            line = raw_line.rstrip("\r\n")
            stripped = line.strip()
            if stripped.startswith("No.") and "Time" in stripped and "Source" in stripped:
                if cur_buf:
                    auto_idx += 1
                    data = bytes(cur_buf)
                    yield (cur_no or auto_idx, cur_ts, len(data), len(data), data)
                    cur_buf = bytearray()
                expect_summary_line = True
                continue

            if expect_summary_line:
                expect_summary_line = False
                parts = stripped.split()
                if len(parts) >= 2:
                    try:
                        cur_no = int(parts[0])
                    except ValueError:
                        cur_no = None
                    try:
                        cur_ts = float(parts[1])
                    except ValueError:
                        cur_ts = 0.0
                continue

            m = _WS_HEX_LINE_RE.match(line)
            if m:
                off = int(m.group(1), 16)
                if off == 0 and cur_buf and cur_no is None:
                    auto_idx += 1
                    data = bytes(cur_buf)
                    yield (auto_idx, cur_ts, len(data), len(data), data)
                    cur_buf = bytearray()
                for tok in m.group(2).split():
                    if len(tok) == 2:
                        try:
                            cur_buf.append(int(tok, 16))
                        except ValueError:
                            break

    if cur_buf:
        auto_idx += 1
        data = bytes(cur_buf)
        yield (cur_no or auto_idx, cur_ts, len(data), len(data), data)


# ── Pure-Stdlib FELIX Regmap YAML Parser ──────────────────────────────────────

def _parse_yaml_scalar(val: str) -> Any:
    s = val.strip()
    if not s:
        return None
    if (s.startswith("'") and s.endswith("'")) or (s.startswith('"') and s.endswith('"')):
        return s[1:-1]
    # Strip trailing inline comment outside quotes
    in_s = False
    in_d = False
    for idx, ch in enumerate(s):
        if ch == "'" and not in_d:
            in_s = not in_s
        elif ch == '"' and not in_s:
            in_d = not in_d
        elif ch == "#" and not in_s and not in_d and (idx == 0 or s[idx - 1].isspace()):
            s = s[:idx].strip()
            break
    if not s:
        return None
    low = s.lower()
    if low == "true":
        return True
    if low == "false":
        return False
    if low in ("null", "none", "~"):
        return None
    if low.startswith("0x"):
        try:
            return int(low, 16)
        except ValueError:
            return s
    if re.fullmatch(r"-?\d+", s):
        try:
            return int(s, 10)
        except ValueError:
            return s
    return s


def _split_yaml_key_val(text: str) -> Optional[Tuple[str, str]]:
    in_s = False
    in_d = False
    for idx, ch in enumerate(text):
        if ch == "'" and not in_d:
            in_s = not in_s
        elif ch == '"' and not in_s:
            in_d = not in_d
        elif ch == ":" and not in_s and not in_d:
            if idx + 1 == len(text) or text[idx + 1].isspace():
                return text[:idx].strip(), text[idx + 1:].strip()
    return None


def parse_simple_yaml(text: str) -> Dict[str, Any]:
    """Pure-stdlib indentation parser for FELIX regmap YAML schemas."""
    raw_lines = text.splitlines()
    n = len(raw_lines)

    # Precompute (indent, stripped_line) skipping blank and comment-only lines,
    # while keeping raw_lines intact for '|' / '>' literal block scalars.
    def _next_meaningful(pos: int) -> int:
        while pos < n:
            s = raw_lines[pos].strip()
            if s and not s.startswith("#"):
                return pos
            pos += 1
        return n

    def _read_block_scalar(start_pos: int, parent_indent: int) -> Tuple[str, int]:
        out_lines: List[str] = []
        block_indent: Optional[int] = None
        pos = start_pos
        while pos < n:
            raw = raw_lines[pos]
            if not raw.strip():
                out_lines.append("")
                pos += 1
                continue
            ind = len(raw) - len(raw.lstrip(" "))
            if ind <= parent_indent:
                break
            if block_indent is None:
                block_indent = ind
            out_lines.append(raw[min(len(raw), block_indent):])
            pos += 1
        return "\n".join(out_lines).rstrip("\n"), pos

    def _parse_block(pos: int, min_indent: int) -> Tuple[Any, int]:
        pos = _next_meaningful(pos)
        if pos >= n:
            return {}, pos
        line = raw_lines[pos]
        ind = len(line) - len(line.lstrip(" "))
        if ind < min_indent:
            return {}, pos
        stripped = line.strip()
        if stripped.startswith("- ") or stripped == "-":
            return _parse_list(pos, ind)
        return _parse_dict(pos, ind)

    def _parse_list(pos: int, list_indent: int) -> Tuple[List[Any], int]:
        items: List[Any] = []
        while True:
            pos = _next_meaningful(pos)
            if pos >= n:
                break
            line = raw_lines[pos]
            ind = len(line) - len(line.lstrip(" "))
            if ind != list_indent:
                break
            stripped = line.strip()
            if not (stripped.startswith("- ") or stripped == "-"):
                break
            after = stripped[1:].strip()
            pos += 1
            if not after:
                sub, pos = _parse_block(pos, list_indent + 1)
                items.append(sub)
                continue
            kv = _split_yaml_key_val(after)
            if kv is None:
                items.append(_parse_yaml_scalar(after))
                continue
            k, v = kv
            item_dict: Dict[str, Any] = {}
            content_indent = ind + 2
            if v in ("|", ">", "|-", ">-"):
                bval, pos = _read_block_scalar(pos, ind)
                item_dict[k] = bval
            elif v == "":
                nxt = _next_meaningful(pos)
                if nxt < n and (len(raw_lines[nxt]) - len(raw_lines[nxt].lstrip(" "))) > content_indent:
                    sub, pos = _parse_block(nxt, content_indent + 1)
                    item_dict[k] = sub
                elif nxt < n and (len(raw_lines[nxt]) - len(raw_lines[nxt].lstrip(" "))) == content_indent and raw_lines[nxt].strip().startswith("-"):
                    sub, pos = _parse_list(nxt, content_indent)
                    item_dict[k] = sub
                else:
                    item_dict[k] = None
            else:
                item_dict[k] = _parse_yaml_scalar(v)

            # Parse remaining keys of this dict item aligned >= ind + 1
            while True:
                nxt = _next_meaningful(pos)
                if nxt >= n:
                    pos = nxt
                    break
                nline = raw_lines[nxt]
                nind = len(nline) - len(nline.lstrip(" "))
                if nind <= list_indent:
                    pos = nxt
                    break
                nstrip = nline.strip()
                if nstrip.startswith("-"):
                    pos = nxt
                    break
                nkv = _split_yaml_key_val(nstrip)
                if nkv is None:
                    pos = nxt + 1
                    continue
                nk, nv = nkv
                pos = nxt + 1
                if nv in ("|", ">", "|-", ">-"):
                    bval, pos = _read_block_scalar(pos, nind)
                    item_dict[nk] = bval
                elif nv == "":
                    nnxt = _next_meaningful(pos)
                    if nnxt < n and (len(raw_lines[nnxt]) - len(raw_lines[nnxt].lstrip(" "))) >= nind:
                        sub_ind = len(raw_lines[nnxt]) - len(raw_lines[nnxt].lstrip(" "))
                        if sub_ind > nind or raw_lines[nnxt].strip().startswith("-"):
                            sub, pos = _parse_block(nnxt, sub_ind)
                            item_dict[nk] = sub
                        else:
                            item_dict[nk] = None
                    else:
                        item_dict[nk] = None
                else:
                    item_dict[nk] = _parse_yaml_scalar(nv)
            items.append(item_dict)
        return items, pos

    def _parse_dict(pos: int, dict_indent: int) -> Tuple[Dict[str, Any], int]:
        mapping: Dict[str, Any] = {}
        while True:
            pos = _next_meaningful(pos)
            if pos >= n:
                break
            line = raw_lines[pos]
            ind = len(line) - len(line.lstrip(" "))
            if ind < dict_indent:
                break
            if ind > dict_indent:
                # Tolerate minor over-indented sibling lines
                pass
            stripped = line.strip()
            if stripped.startswith("-"):
                break
            kv = _split_yaml_key_val(stripped)
            if kv is None:
                pos += 1
                continue
            k, v = kv
            pos += 1
            if v in ("|", ">", "|-", ">-"):
                bval, pos = _read_block_scalar(pos, ind)
                mapping[k] = bval
            elif v == "":
                nxt = _next_meaningful(pos)
                if nxt < n:
                    nind = len(raw_lines[nxt]) - len(raw_lines[nxt].lstrip(" "))
                    if nind > ind or (nind == ind and raw_lines[nxt].strip().startswith("-")):
                        sub, pos = _parse_block(nxt, nind)
                        mapping[k] = sub
                    else:
                        mapping[k] = None
                else:
                    mapping[k] = None
            else:
                mapping[k] = _parse_yaml_scalar(v)
        return mapping, pos

    parsed, _ = _parse_dict(0, 0)
    return parsed if isinstance(parsed, dict) else {}


# ── FELIX / Wupper Regmap & Driver Security Audit Dataclasses ─────────────────

@dataclass
class WupperBitField:
    name: str
    hi: int
    lo: int
    width: int
    access: str
    default: Optional[Any] = None
    description: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "name": self.name,
            "hi": self.hi,
            "lo": self.lo,
            "width": self.width,
            "access": self.access,
            "default": self.default,
            "description": self.description,
        }


@dataclass
class WupperRegister:
    name: str
    bar: str
    group: str
    address: int
    step: int
    access: str
    endpoints: str
    fw_modes: Optional[str] = None
    bitfields: List[WupperBitField] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "name": self.name,
            "bar": self.bar,
            "group": self.group,
            "address": f"0x{self.address:04x}",
            "address_int": self.address,
            "step": self.step,
            "access": self.access,
            "endpoints": self.endpoints,
            "fw_modes": self.fw_modes,
            "bitfields": [bf.to_dict() for bf in self.bitfields],
        }


@dataclass
class WupperRegmapReport:
    source_path: str
    version: str
    register_count: int
    bitfield_count: int
    bar_counts: Dict[str, int]
    bar_aperture_high: Dict[str, int]
    access_counts: Dict[str, int]
    dma_descriptor_count: int
    interrupt_vector_count: int
    registers: List[WupperRegister]

    def to_dict(self) -> Dict[str, Any]:
        return {
            "source_path": self.source_path,
            "version": self.version,
            "register_count": self.register_count,
            "bitfield_count": self.bitfield_count,
            "bar_counts": dict(self.bar_counts),
            "bar_aperture_high": {k: f"0x{v:04x}" for k, v in self.bar_aperture_high.items()},
            "access_counts": dict(self.access_counts),
            "dma_descriptor_count": self.dma_descriptor_count,
            "interrupt_vector_count": self.interrupt_vector_count,
            "registers": [r.to_dict() for r in self.registers],
        }

    def summary(self) -> str:
        ap = ", ".join(f"{k}=0x{v:04x}" for k, v in sorted(self.bar_aperture_high.items()))
        return (
            f"WupperRegmap v{self.version} ({Path(self.source_path).name}): "
            f"{self.register_count} registers, {self.bitfield_count} bitfields, "
            f"BARs={dict(self.bar_counts)} ({ap}), "
            f"DMA descriptors={self.dma_descriptor_count}, INT vectors={self.interrupt_vector_count}"
        )

    @classmethod
    def from_yaml(cls, path: Union[str, Path]) -> "WupperRegmapReport":
        p = Path(path)
        if not p.is_file():
            raise HsioWupperDaqError(f"Regmap YAML not found: {p}")
        text = p.read_text(encoding="utf-8", errors="replace")
        return cls.from_yaml_text(text, source_path=str(p))

    @classmethod
    def from_yaml_text(cls, text: str, *, source_path: str = "<memory>") -> "WupperRegmapReport":
        cfg = parse_simple_yaml(text)
        if "Registers" not in cfg or not isinstance(cfg["Registers"], dict):
            raise HsioWupperDaqError(f"Missing top-level 'Registers' mapping in {source_path}")

        root = cfg["Registers"]
        version = str(root.get("version", "unknown"))
        root_step = int(root.get("step", 0x10) or 0x10)
        root_type = str(root.get("type", "R") or "R")
        root_endpoints = str(root.get("endpoints", "0") if root.get("endpoints") is not None else "0")

        registers: List[WupperRegister] = []

        def _walk_group(
            group_name: str,
            bar_label: str,
            base_addr: int,
            inh_step: int,
            inh_type: str,
            inh_endpoints: str,
            inh_fw_modes: Optional[str],
            seq_idx: Optional[int],
        ) -> int:
            gdict = cfg.get(group_name)
            if not isinstance(gdict, dict):
                return base_addr
            g_step = int(gdict.get("step", inh_step) or inh_step)
            g_type = str(gdict.get("type", inh_type) or inh_type)
            g_endp = str(gdict.get("endpoints", inh_endpoints) if gdict.get("endpoints") is not None else inh_endpoints)
            g_fw = str(gdict.get("fw_modes")) if gdict.get("fw_modes") is not None else inh_fw_modes
            number = int(gdict.get("number", 1) or 1)
            is_seq = ("number" in gdict and number > 1)

            node_base = base_addr + int(gdict.get("offset", 0) or 0)
            addr = node_base
            entries = gdict.get("entries") or []
            if not isinstance(entries, list):
                return addr

            for idx in range(number):
                eff_idx = idx if is_seq else seq_idx
                for entry in entries:
                    if not isinstance(entry, dict):
                        continue
                    if "offset" in entry and entry["offset"] is not None:
                        addr = node_base + int(entry["offset"])
                    if "ref" in entry and entry["ref"]:
                        ref_name = str(entry["ref"])
                        sub_bar = bar_label
                        if group_name == "Registers":
                            if ref_name.lower().startswith("bar0"):
                                sub_bar = "BAR0"
                            elif ref_name.lower().startswith("bar1"):
                                sub_bar = "BAR1"
                            elif ref_name.lower().startswith("bar2"):
                                sub_bar = "BAR2"
                            else:
                                sub_bar = "MONITOR"
                        addr = _walk_group(
                            ref_name, sub_bar, addr, g_step, g_type, g_endp, g_fw, eff_idx
                        )
                    elif "name" in entry and entry["name"]:
                        raw_name = str(entry["name"])
                        fmt_idx = 0 if eff_idx is None else eff_idx
                        reg_name = (
                            raw_name.replace("{index}", str(fmt_idx))
                            .replace("{index:02d}", f"{fmt_idx:02d}")
                            .replace("{bitfield}", "")
                        )
                        r_step = int(entry.get("step", g_step) or g_step)
                        r_type = str(entry.get("type", g_type) or g_type)
                        r_endp = str(entry.get("endpoints", g_endp) if entry.get("endpoints") is not None else g_endp)
                        r_fw = str(entry.get("fw_modes")) if entry.get("fw_modes") is not None else g_fw
                        r_def = entry.get("default")
                        if isinstance(r_def, list) and eff_idx is not None and eff_idx < len(r_def):
                            r_def = r_def[eff_idx]

                        bfs: List[WupperBitField] = []
                        raw_bfs = entry.get("bitfield") or []
                        if isinstance(raw_bfs, list):
                            for bfd in raw_bfs:
                                if not isinstance(bfd, dict):
                                    continue
                                bf_name = str(bfd.get("name") or "")
                                bf_type = str(bfd.get("type", r_type) or r_type)
                                bf_def = bfd.get("default", r_def)
                                bf_desc = " ".join(str(bfd.get("desc") or "").split())
                                rng = bfd.get("range", "0")
                                if isinstance(rng, str) and rng.strip().lower() == "any":
                                    hi, lo, width = 31, 0, 32
                                elif isinstance(rng, str) and ".." in rng:
                                    parts = rng.split("..", 1)
                                    hi, lo = int(parts[0]), int(parts[1])
                                    if lo > hi:
                                        hi, lo = lo, hi
                                    width = hi - lo + 1
                                else:
                                    bit = int(rng)
                                    hi = lo = bit
                                    width = 1
                                bfs.append(WupperBitField(
                                    name=bf_name,
                                    hi=hi,
                                    lo=lo,
                                    width=width,
                                    access=bf_type,
                                    default=bf_def,
                                    description=bf_desc[:160],
                                ))

                        access_set = {bf.access for bf in bfs} if bfs else {r_type}
                        if "R" in access_set and "W" in access_set:
                            eff_access = "RW"
                        else:
                            eff_access = r_type

                        registers.append(WupperRegister(
                            name=reg_name,
                            bar=bar_label,
                            group=group_name,
                            address=addr,
                            step=r_step,
                            access=eff_access,
                            endpoints=r_endp,
                            fw_modes=r_fw,
                            bitfields=bfs,
                        ))
                        addr += r_step
            return addr

        _walk_group("Registers", "ROOT", 0, root_step, root_type, root_endpoints, None, None)

        # Exclude synthetic Monitorsections pseudo-registers from hardware BAR totals
        bar_regs = [r for r in registers if r.bar in ("BAR0", "BAR1", "BAR2")]
        active_regs = bar_regs if bar_regs else registers

        bar_counts: Counter[str] = Counter(r.bar for r in active_regs)
        bar_high: Dict[str, int] = {}
        for r in active_regs:
            end_addr = r.address + r.step
            if end_addr > bar_high.get(r.bar, 0):
                bar_high[r.bar] = end_addr

        access_counts: Counter[str] = Counter(r.access for r in active_regs)
        bf_count = sum(len(r.bitfields) for r in active_regs)

        dma_desc_cfg = cfg.get("DMA_DESC")
        dma_desc_cnt = int(dma_desc_cfg.get("number", 0)) if isinstance(dma_desc_cfg, dict) else 0
        int_vec_cfg = cfg.get("INT_VEC")
        int_vec_cnt = int(int_vec_cfg.get("number", 0)) if isinstance(int_vec_cfg, dict) else 0

        return cls(
            source_path=source_path,
            version=version,
            register_count=len(active_regs),
            bitfield_count=bf_count,
            bar_counts=dict(bar_counts),
            bar_aperture_high=bar_high,
            access_counts=dict(access_counts),
            dma_descriptor_count=dma_desc_cnt,
            interrupt_vector_count=int_vec_cnt,
            registers=active_regs,
        )


@dataclass
class DriverIoctlDef:
    name: str
    magic_expr: str
    magic_val: Optional[int]
    nr: int
    direction: str
    arg_type: str
    cmd_code: Optional[int]
    file: str
    line: int

    def to_dict(self) -> Dict[str, Any]:
        return {
            "name": self.name,
            "magic_expr": self.magic_expr,
            "magic_val": f"0x{self.magic_val:02x}" if self.magic_val is not None else None,
            "nr": self.nr,
            "direction": self.direction,
            "arg_type": self.arg_type,
            "cmd_code": f"0x{self.cmd_code:08x}" if self.cmd_code is not None else None,
            "file": self.file,
            "line": self.line,
        }


@dataclass
class DriverMmapHandler:
    function: str
    file: str
    line: int
    mechanism: str
    validates_bar_bounds: bool
    checks_capability: bool
    checks_pid_ownership: bool
    pgoff_32bit_truncation: bool

    def to_dict(self) -> Dict[str, Any]:
        return {
            "function": self.function,
            "file": self.file,
            "line": self.line,
            "mechanism": self.mechanism,
            "validates_bar_bounds": self.validates_bar_bounds,
            "checks_capability": self.checks_capability,
            "checks_pid_ownership": self.checks_pid_ownership,
            "pgoff_32bit_truncation": self.pgoff_32bit_truncation,
        }


@dataclass
class DaqSecurityFinding:
    finding_id: str
    severity: str
    category: str
    title: str
    file: str
    line: int
    evidence: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "finding_id": self.finding_id,
            "severity": self.severity,
            "category": self.category,
            "title": self.title,
            "file": self.file,
            "line": self.line,
            "evidence": self.evidence,
        }


@dataclass
class WupperHdlSummary:
    hdl_file_count: int = 0
    vhdl_file_count: int = 0
    verilog_file_count: int = 0
    sv_file_count: int = 0
    xdc_file_count: int = 0
    tcl_file_count: int = 0
    target_boards: List[str] = field(default_factory=list)
    pcie_generations: List[str] = field(default_factory=list)
    core_modules: List[str] = field(default_factory=list)
    dma_descriptors_generic: List[int] = field(default_factory=list)
    data_widths_bits: List[int] = field(default_factory=list)
    has_versal_cpm: bool = False
    has_xvc_jtag: bool = False

    def to_dict(self) -> Dict[str, Any]:
        return {
            "hdl_file_count": self.hdl_file_count,
            "vhdl_file_count": self.vhdl_file_count,
            "verilog_file_count": self.verilog_file_count,
            "sv_file_count": self.sv_file_count,
            "xdc_file_count": self.xdc_file_count,
            "tcl_file_count": self.tcl_file_count,
            "target_boards": list(self.target_boards),
            "pcie_generations": list(self.pcie_generations),
            "core_modules": list(self.core_modules),
            "dma_descriptors_generic": list(self.dma_descriptors_generic),
            "data_widths_bits": list(self.data_widths_bits),
            "has_versal_cpm": self.has_versal_cpm,
            "has_xvc_jtag": self.has_xvc_jtag,
        }


@dataclass
class WupperDmaAudit:
    source_path: str
    regmap_count: int
    regmap_versions: List[str]
    primary_regmap: Optional[WupperRegmapReport]
    pci_ids: List[str]
    device_nodes: List[Dict[str, Any]]
    proc_entries: List[Dict[str, Any]]
    ioctls: List[DriverIoctlDef]
    mmap_handlers: List[DriverMmapHandler]
    hdl_summary: WupperHdlSummary
    findings: List[DaqSecurityFinding]

    def to_dict(self) -> Dict[str, Any]:
        sev_counts = Counter(f.severity for f in self.findings)
        return {
            "report_type": "wupper_dma_audit",
            "source_path": self.source_path,
            "regmap_count": self.regmap_count,
            "regmap_versions": list(self.regmap_versions),
            "primary_regmap": self.primary_regmap.to_dict() if self.primary_regmap else None,
            "pci_ids": list(self.pci_ids),
            "device_nodes": list(self.device_nodes),
            "proc_entries": list(self.proc_entries),
            "ioctl_count": len(self.ioctls),
            "ioctls": [i.to_dict() for i in self.ioctls],
            "mmap_handlers": [m.to_dict() for m in self.mmap_handlers],
            "hdl_summary": self.hdl_summary.to_dict(),
            "finding_count": len(self.findings),
            "finding_counts_by_severity": dict(sev_counts),
            "findings": [f.to_dict() for f in self.findings],
        }

    def summary(self) -> str:
        lines = [
            f"WupperDmaAudit: {Path(self.source_path).name}",
            f"  regmaps      : {self.regmap_count} schema(s) {self.regmap_versions[:6]}"
            + (f" .. {self.regmap_versions[-1]}" if len(self.regmap_versions) > 6 else ""),
        ]
        if self.primary_regmap:
            lines.append(f"  primary map  : {self.primary_regmap.summary()}")
        lines.extend([
            f"  PCI IDs      : {self.pci_ids}",
            f"  device nodes : {len(self.device_nodes)} ({[d['path'] + ':' + d['mode'] for d in self.device_nodes]})",
            f"  ioctls       : {len(self.ioctls)} command(s)",
            f"  mmap handlers: {len(self.mmap_handlers)} handler(s)",
            f"  HDL tree     : {self.hdl_summary.hdl_file_count} HDL files "
            f"(VHDL={self.hdl_summary.vhdl_file_count}, V={self.hdl_summary.verilog_file_count}, "
            f"SV={self.hdl_summary.sv_file_count}), boards={self.hdl_summary.target_boards}",
            f"  findings     : {len(self.findings)}",
        ])
        for f in self.findings:
            lines.append(f"  [{f.severity}] {f.finding_id} ({f.file}:{f.line}): {f.title}")
        return "\n".join(lines)

    @classmethod
    def from_regmap_yaml(cls, path: Union[str, Path]) -> "WupperDmaAudit":
        regmap = WupperRegmapReport.from_yaml(path)
        findings: List[DaqSecurityFinding] = []
        if regmap.dma_descriptor_count > 0:
            findings.append(DaqSecurityFinding(
                finding_id="DAQ-REGMAP-RAW-PHYS-DMA",
                severity="MEDIUM",
                category="dma_architecture",
                title="BAR0 DMA_DESC ring exposes raw 64-bit host physical START/END pointers without IOMMU registers",
                file=Path(path).name,
                line=1,
                evidence=(
                    f"BAR0 defines {regmap.dma_descriptor_count} hardware DMA descriptors "
                    f"programming 64-bit START_ADDRESS, END_ADDRESS, and SW_POINTER fields directly"
                ),
            ))
        return cls(
            source_path=str(path),
            regmap_count=1,
            regmap_versions=[regmap.version],
            primary_regmap=regmap,
            pci_ids=[],
            device_nodes=[],
            proc_entries=[],
            ioctls=[],
            mmap_handlers=[],
            hdl_summary=WupperHdlSummary(),
            findings=findings,
        )

    @classmethod
    def from_source_tree(cls, path: Union[str, Path]) -> "WupperDmaAudit":
        root = Path(path)
        if root.is_file():
            if root.suffix.lower() in (".yaml", ".yml"):
                return cls.from_regmap_yaml(root)
            raise HsioWupperDaqError(f"Expected directory or regmap .yaml file, got: {root}")
        if not root.is_dir():
            raise HsioWupperDaqError(f"Source directory not found: {root}")

        yaml_files: List[Path] = []
        c_h_files: List[Path] = []
        script_files: List[Path] = []

        vhdl_cnt = 0
        v_cnt = 0
        sv_cnt = 0
        xdc_cnt = 0
        tcl_cnt = 0
        boards: set[str] = set()
        pcie_gens: set[str] = set()
        core_mods: set[str] = set()
        desc_counts: set[int] = set()
        data_widths: set[int] = set()
        has_versal_cpm = False
        has_xvc_jtag = False

        _KNOWN_CORE_STEMS = {
            "wupper", "wupper_core", "wupper_regmap", "wupper_regmap_axi4lite",
            "pcie_ep_wrap", "dma_control", "dma_read_write", "intr_ctrl",
            "versal_cpm_pcie_endpoints", "WupperFifos",
        }
        _BOARD_RE = re.compile(
            r"(FLX155|FLX182|FLX128|FLX180|FLX181|FLX709|FLX711|FLX712|"
            r"BNL711|BNL712|BNL181|BNL182|VC709|VCU128|VMK180|VPK120|HTG710|KCU105|VU9P|ZCU208)"
        )

        for dirpath, dirnames, filenames in os.walk(root):
            dirnames[:] = [d for d in sorted(dirnames) if d != ".git"]
            dp = Path(dirpath)
            for fn in sorted(filenames):
                fp = dp / fn
                low = fn.lower()
                suf = fp.suffix.lower()

                bm = _BOARD_RE.search(fn)
                if bm:
                    boards.add(bm.group(1))

                if suf in (".yaml", ".yml") and "registers-" in low:
                    yaml_files.append(fp)
                elif suf in (".c", ".h", ".cpp", ".hpp"):
                    # Focus on driver, card, and regmap headers/sources
                    c_h_files.append(fp)
                elif suf in (".sh", ".spec", ".service") or fn in (
                    "flx-drivers", "drivers_wupper", "drivers_wupper_local"
                ):
                    script_files.append(fp)
                elif suf in (".vhd", ".vhdl"):
                    vhdl_cnt += 1
                    stem = fp.stem
                    if stem in _KNOWN_CORE_STEMS:
                        core_mods.add(stem)
                    if "versal_cpm" in low:
                        has_versal_cpm = True
                    if "gen4" in low:
                        pcie_gens.add("Gen4")
                    if "gen5" in low:
                        pcie_gens.add("Gen5")
                    if stem in ("wupper", "wupper_core", "dma_control", "dma_read_write", "pcie_ep_wrap"):
                        txt = _safe_read_text(fp, max_bytes=512 * 1024)
                        if "Gen3" in txt or "pcie3" in txt.lower():
                            pcie_gens.add("Gen3")
                        if "Gen4" in txt or "pcie4" in txt.lower():
                            pcie_gens.add("Gen4")
                        if "Gen5" in txt or "pcie5" in txt.lower():
                            pcie_gens.add("Gen5")
                        if "ENABLE_XVC" in txt:
                            has_xvc_jtag = True
                        for m_d in re.finditer(r"NUMBER_OF_DESCRIPTORS\s*:\s*integer\s*:=\s*(\d+)", txt):
                            desc_counts.add(int(m_d.group(1)))
                        for m_w in re.finditer(r"DATA_WIDTH\s*:\s*integer\s*:=\s*(\d+)", txt):
                            data_widths.add(int(m_w.group(1)))
                elif suf == ".v":
                    v_cnt += 1
                elif suf == ".sv":
                    sv_cnt += 1
                elif suf == ".xdc":
                    xdc_cnt += 1
                elif suf == ".tcl":
                    tcl_cnt += 1

        # Parse all regmap YAML versions (pick highest version as primary_regmap)
        parsed_regmaps: List[WupperRegmapReport] = []
        for yf in yaml_files:
            try:
                parsed_regmaps.append(WupperRegmapReport.from_yaml(yf))
            except HsioWupperDaqError:
                continue

        def _ver_key(rm: WupperRegmapReport) -> Tuple[int, ...]:
            nums = [int(x) for x in re.findall(r"\d+", rm.version)]
            return tuple(nums) if nums else (0,)

        parsed_regmaps.sort(key=_ver_key)
        regmap_versions = [rm.version for rm in parsed_regmaps]
        primary_regmap = parsed_regmaps[-1] if parsed_regmaps else None

        # Audit C/H kernel drivers and init scripts
        magic_macros: Dict[str, int] = {}
        pci_macros: Dict[str, int] = {}
        struct_sizes_x64: Dict[str, int] = {
            "int": 4,
            "u_int": 4,
            "unsigned int": 4,
            "card_params_t*": 8,
            "card_params_t": 96,
            "cmem_rcc_t": 112,
            "struct xil_xvc_ioc": 32,
            "struct xil_xvc_properties": 20,
        }

        # Pass 1 over headers to collect IOCTL magic numbers and PCI vendor/device macros
        _MAGIC_CHAR_RE = re.compile(r"#define\s+([A-Z0-9_]+_MAGIC)\s+'(.)'")
        _MAGIC_HEX_RE = re.compile(r"#define\s+([A-Z0-9_]+_MAGIC)\s+(0x[0-9a-fA-F]+)")
        _PCI_DEF_RE = re.compile(r"#define\s+(PCI_(?:VENDOR|DEVICE)_ID_[A-Z0-9_]+)\s+(0x[0-9a-fA-F]+)")

        for fp in c_h_files:
            if fp.suffix.lower() not in (".h", ".c"):
                continue
            txt = _safe_read_text(fp, max_bytes=256 * 1024)
            for m in _MAGIC_CHAR_RE.finditer(txt):
                magic_macros[m.group(1)] = ord(m.group(2))
            for m in _MAGIC_HEX_RE.finditer(txt):
                magic_macros[m.group(1)] = int(m.group(2), 16)
            for m in _PCI_DEF_RE.finditer(txt):
                pci_macros[m.group(1)] = int(m.group(2), 16)

        ioctls: List[DriverIoctlDef] = []
        mmap_handlers: List[DriverMmapHandler] = []
        pci_ids: set[str] = set()
        device_nodes: List[Dict[str, Any]] = []
        proc_entries: List[Dict[str, Any]] = []
        findings: List[DaqSecurityFinding] = []

        _IOCTL_DEF_RE = re.compile(
            r"#define\s+([A-Z0-9_]+)\s+(_IO(?:WR|R|W)?)\s*\(\s*([^,]+?)\s*,\s*(\d+)\s*(?:,\s*([^)]+?))?\s*\)"
        )
        _PCI_PAIR_RE = re.compile(
            r"PCI_DEVICE\s*\(\s*([A-Z0-9_x]+)\s*,\s*([A-Z0-9_x]+)\s*\)"
        )
        _PROC_CREATE_RE = re.compile(
            r'proc_create\s*\(\s*("[^"]+"|[A-Za-z0-9_]+)\s*,\s*(0[0-7]{3})\s*,'
        )

        # Pass 2: extract ioctls, PCI IDs, mmap handlers, proc entries, and security findings
        for fp in c_h_files:
            rel = str(fp.relative_to(root))
            low_rel = rel.lower()
            if "drivers" not in low_rel and "flxcard" not in low_rel and "wupper_tools" not in low_rel:
                continue
            txt = _safe_read_text(fp, max_bytes=512 * 1024)
            lines = txt.splitlines()

            for lineno, line in enumerate(lines, 1):
                stripped = line.strip()
                if stripped.startswith("//") or stripped.startswith("/*"):
                    continue

                im = _IOCTL_DEF_RE.search(line)
                if im:
                    name, direc, m_expr, nr_str, arg_t = (
                        im.group(1),
                        im.group(2),
                        im.group(3).strip(),
                        im.group(4),
                        (im.group(5) or "").strip(),
                    )
                    nr = int(nr_str)
                    m_val = magic_macros.get(m_expr)
                    if m_val is None and m_expr.startswith("'") and m_expr.endswith("'") and len(m_expr) == 3:
                        m_val = ord(m_expr[1])
                    elif m_val is None and m_expr.lower().startswith("0x"):
                        try:
                            m_val = int(m_expr, 16)
                        except ValueError:
                            m_val = None
                    cmd_code = _compute_linux_ioctl_code(direc, m_val, nr, struct_sizes_x64.get(arg_t))
                    ioctls.append(DriverIoctlDef(
                        name=name,
                        magic_expr=m_expr,
                        magic_val=m_val,
                        nr=nr,
                        direction=direc,
                        arg_type=arg_t,
                        cmd_code=cmd_code,
                        file=rel,
                        line=lineno,
                    ))

                for pm in _PCI_PAIR_RE.finditer(line):
                    v_tok, d_tok = pm.group(1), pm.group(2)
                    v_id = pci_macros.get(v_tok) or (int(v_tok, 16) if v_tok.startswith("0x") else None)
                    d_id = pci_macros.get(d_tok) or (int(d_tok, 16) if d_tok.startswith("0x") else None)
                    if v_id is not None and d_id is not None:
                        pci_ids.add(f"{v_id:04x}:{d_id:04x}")

                prm = _PROC_CREATE_RE.search(line)
                if prm:
                    pname = prm.group(1).strip('"')
                    if pname == "devName":
                        pname = "wupper"
                    pmode = prm.group(2)
                    proc_entries.append({
                        "path": f"/proc/{pname}",
                        "mode": pmode,
                        "file": rel,
                        "line": lineno,
                    })

            # Kernel pointer leak check in card_params_t / cmem_rcc_t user-facing structs
            if fp.name == "wupper_common.h" and "struct pci_dev *pciDevice;" in txt:
                lno = _find_line_number(lines, "struct pci_dev *pciDevice;")
                findings.append(DaqSecurityFinding(
                    finding_id="DAQ-DRV-KASLR-PCIDEV-LEAK",
                    severity="HIGH",
                    category="kaslr_info_leak",
                    title="SETCARD ioctl struct card_params_t leaks live kernel struct pci_dev* pointer and physical BAR bases",
                    file=rel,
                    line=lno,
                    evidence="card_params_t embeds struct pci_dev *pciDevice and physical baseAddressBAR0..3 copied via copy_to_user()",
                ))

            if fp.name == "cmem_rcc_common.h" and re.search(r"\b(?:u_long|unsigned\s+long)\s+kaddr\s*;", txt) and re.search(r"\b(?:u_long|unsigned\s+long)\s+paddr\s*;", txt):
                lno = _find_line_number(lines, "kaddr")
                findings.append(DaqSecurityFinding(
                    finding_id="DAQ-CMEM-KASLR-KADDR-LEAK",
                    severity="HIGH",
                    category="kaslr_info_leak",
                    title="cmem_rcc ioctl ABI and /proc/cmem_rcc expose kernel direct-map virtual kaddr and physical paddr",
                    file=rel,
                    line=lno,
                    evidence="cmem_rcc_t exports paddr and kaddr to unprivileged callers in CMEM_RCC_GET/GETNAME/GETPARAMS",
                ))

            # Audit mmap implementations in kernel C sources
            if fp.suffix.lower() == ".c" and "struct vm_area_struct" in txt:
                for m_fn in re.finditer(
                    r"(?:static\s+)?int\s+([A-Za-z0-9_]*mmap[A-Za-z0-9_]*)\s*\(\s*struct\s+file\s*\*\s*\w+\s*,\s*struct\s+vm_area_struct\s*\*\s*(\w+)\s*\)",
                    txt,
                ):
                    fn_name = m_fn.group(1)
                    # Skip forward declarations ending with ';'
                    after_sig = txt[m_fn.end(): m_fn.end() + 20].lstrip()
                    if after_sig.startswith(";"):
                        continue
                    body = _extract_c_brace_body(txt, m_fn.end())
                    fn_line = txt[:m_fn.start()].count("\n") + 1
                    uses_remap = "remap_pfn_range" in body
                    mech = "remap_pfn_range" if uses_remap else "vm_fault_nopage"
                    checks_bar = any(
                        tok in body for tok in ("baseAddressBAR", "pci_resource_start", "gfpbpa_base")
                    )
                    checks_cap = "capable(" in body
                    checks_pid = ("current->pid" in body and "buffer_table" in body and ".pid" in body)
                    trunc32 = bool(re.search(r"\bu32\b[^;]*\bmoff\b", body) and "vm_pgoff" in body)

                    mmap_handlers.append(DriverMmapHandler(
                        function=fn_name,
                        file=rel,
                        line=fn_line,
                        mechanism=mech,
                        validates_bar_bounds=checks_bar,
                        checks_capability=checks_cap,
                        checks_pid_ownership=checks_pid,
                        pgoff_32bit_truncation=trunc32,
                    ))

                    if uses_remap and not checks_bar:
                        findings.append(DaqSecurityFinding(
                            finding_id="DAQ-DRV-ARBITRARY-PHYS-MMAP",
                            severity="CRITICAL",
                            category="arbitrary_physical_memory_mmap",
                            title=f"{fn_name}() passes unvalidated user vm_pgoff directly to remap_pfn_range() (/dev/mem bypass)",
                            file=rel,
                            line=fn_line,
                            evidence=(
                                f"{fn_name} maps arbitrary physical PFN vma->vm_pgoff of length msize without "
                                f"checking PCI BAR bounds or CAP_SYS_RAWIO"
                                + ("; u32 moffshift truncates >4 GiB alignment check" if trunc32 else "")
                            ),
                        ))
                    elif "gfpbpa_base" in body and not checks_pid:
                        findings.append(DaqSecurityFinding(
                            finding_id="DAQ-CMEM-CROSS-PID-POOL-MMAP",
                            severity="HIGH",
                            category="cross_process_dma_pool_access",
                            title=f"{fn_name}() permits any local user to mmap the entire shared gfpbpa DMA RAM pool across PIDs",
                            file=rel,
                            line=fn_line,
                            evidence=(
                                f"{fn_name} checks only global [gfpbpa_base, gfpbpa_base + gfpbpa_size] bounds "
                                f"without verifying buffer_table handle or PID ownership"
                            ),
                        ))

            # Check cmem_rcc ioctl cross-PID unlock/free without PID verification
            if fp.name == "cmem_rcc.c" and "case CMEM_RCC_FREE:" in txt:
                free_pos = txt.find("case CMEM_RCC_FREE:")
                free_chunk = txt[free_pos: free_pos + 1800]
                if "buffer_table[" in free_chunk and "!= cpid" not in free_chunk and ".pid ==" not in free_chunk:
                    lno = txt[:free_pos].count("\n") + 1
                    findings.append(DaqSecurityFinding(
                        finding_id="DAQ-CMEM-UNOWNED-HANDLE-FREE",
                        severity="HIGH",
                        category="dma_use_after_free",
                        title="CMEM_RCC_FREE frees DMA physical pages by integer handle without verifying caller PID ownership",
                        file=rel,
                        line=lno,
                        evidence="Any caller can free an active DMA handle, returning pages to the kernel allocator while FPGA DMA continues writing",
                    ))

            # Check XVC PCIe JTAG inclusion
            if fp.name == "wupper.c" and "#define ADD_XVC" in txt:
                has_xvc_jtag = True

        # Inspect init/service scripts for chmod 666 device nodes and insecure yum/dnf gpgcheck=0
        _CHMOD_DEV_RE = re.compile(r"chmod\s+(0?[0-7]{3})\s+(/dev/\S+|\$filename)")
        for sfp in script_files:
            rel = str(sfp.relative_to(root))
            txt = _safe_read_text(sfp, max_bytes=128 * 1024)
            lines = txt.splitlines()
            last_dev_glob = ""
            for lineno, line in enumerate(lines, 1):
                if "for filename in /dev/" in line:
                    m_glob = re.search(r"(/dev/[^\s;]+)", line)
                    if m_glob:
                        last_dev_glob = m_glob.group(1)
                cm = _CHMOD_DEV_RE.search(line)
                if cm:
                    mode, dev_path = cm.group(1), cm.group(2)
                    if dev_path == "$filename" and last_dev_glob:
                        dev_path = last_dev_glob
                    device_nodes.append({
                        "path": dev_path,
                        "mode": mode,
                        "file": rel,
                        "line": lineno,
                    })
                    if mode in ("666", "0666"):
                        is_xvc = "xil_xvc" in dev_path
                        findings.append(DaqSecurityFinding(
                            finding_id="DAQ-DEV-WORLD-WRITABLE-XVC" if is_xvc else "DAQ-DEV-WORLD-WRITABLE-DMA",
                            severity="CRITICAL",
                            category="world_writable_device_node",
                            title=(
                                f"Init script sets world-accessible mode {mode} on PCIe JTAG node {dev_path}"
                                if is_xvc
                                else f"Init script sets world-accessible mode {mode} on PCIe BAR/DMA node {dev_path}"
                            ),
                            file=rel,
                            line=lineno,
                            evidence=line.strip(),
                        ))
                if "gpgcheck=0" in line:
                    findings.append(DaqSecurityFinding(
                        finding_id="DAQ-PKG-GPGCHECK-DISABLED",
                        severity="MEDIUM",
                        category="supply_chain_hygiene",
                        title="Kernel driver build script configures HTTP package repository with gpgcheck=0",
                        file=rel,
                        line=lineno,
                        evidence=line.strip(),
                    ))

        # Check unisolated Bus-Master DMA architecture across Wupper BAR0 + userland library
        if primary_regmap and primary_regmap.dma_descriptor_count > 0:
            findings.append(DaqSecurityFinding(
                finding_id="DAQ-DMA-NO-IOMMU-RING",
                severity="CRITICAL",
                category="unisolated_bus_master_dma",
                title="Wupper BAR0 DMA engine executes PCIe bus-master transfers to user-supplied physical addresses without VFIO/IOMMU",
                file=Path(primary_regmap.source_path).name,
                line=1,
                evidence=(
                    f"BAR0 exposes {primary_regmap.dma_descriptor_count} DMA descriptors (0x0000..0x00ff) and "
                    f"DMA_DESC_ENABLE (0x0400) programmed directly from userland without IOMMU domain binding"
                ),
            ))

        hdl_summary = WupperHdlSummary(
            hdl_file_count=vhdl_cnt + v_cnt + sv_cnt,
            vhdl_file_count=vhdl_cnt,
            verilog_file_count=v_cnt,
            sv_file_count=sv_cnt,
            xdc_file_count=xdc_cnt,
            tcl_file_count=tcl_cnt,
            target_boards=sorted(boards),
            pcie_generations=sorted(pcie_gens),
            core_modules=sorted(core_mods),
            dma_descriptors_generic=sorted(desc_counts),
            data_widths_bits=sorted(data_widths),
            has_versal_cpm=has_versal_cpm,
            has_xvc_jtag=has_xvc_jtag,
        )

        return cls(
            source_path=str(root),
            regmap_count=len(parsed_regmaps),
            regmap_versions=regmap_versions,
            primary_regmap=primary_regmap,
            pci_ids=sorted(pci_ids),
            device_nodes=device_nodes,
            proc_entries=proc_entries,
            ioctls=ioctls,
            mmap_handlers=mmap_handlers,
            hdl_summary=hdl_summary,
            findings=findings,
        )


def _safe_read_text(path: Path, *, max_bytes: int = 512 * 1024) -> str:
    try:
        with open(path, "rb") as fh:
            raw = fh.read(max_bytes)
        return raw.decode("utf-8", errors="replace")
    except OSError:
        return ""


def _find_line_number(lines: Sequence[str], needle: str) -> int:
    for idx, line in enumerate(lines, 1):
        if needle in line:
            return idx
    return 1


def _extract_c_brace_body(text: str, start_idx: int) -> str:
    brace_start = text.find("{", start_idx)
    if brace_start == -1:
        return ""
    depth = 0
    end = min(len(text), brace_start + 16384)
    for pos in range(brace_start, end):
        ch = text[pos]
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return text[brace_start: pos + 1]
    return text[brace_start:end]


def _compute_linux_ioctl_code(
    direction: str,
    magic_val: Optional[int],
    nr: int,
    size: Optional[int],
) -> Optional[int]:
    if magic_val is None:
        return None
    dir_bits = {"_IO": 0, "_IOW": 1, "_IOR": 2, "_IOWR": 3}.get(direction)
    if dir_bits is None:
        return None
    if direction == "_IO":
        sz = 0
    elif size is not None:
        sz = size & 0x3FFF
    else:
        return None
    return ((dir_bits & 0x3) << 30) | (sz << 16) | ((magic_val & 0xFF) << 8) | (nr & 0xFF)


# ── Unified Dispatcher ────────────────────────────────────────────────────────

def analyze_daq_target(
    target: Union[str, Path],
    *,
    max_stored_packets: int = 4096,
) -> Union[HsioCaptureReport, WupperDmaAudit]:
    """Dispatch a PCAP, Wireshark text export, regmap YAML, or FELIX/Wupper directory."""
    p = Path(target)
    if not p.exists():
        raise HsioWupperDaqError(f"DAQ target does not exist: {p}")

    if p.is_dir():
        return WupperDmaAudit.from_source_tree(p)

    low = p.name.lower()
    if low.endswith((".pcap", ".cap")):
        return HsioCaptureReport.from_pcap(p, max_stored_packets=max_stored_packets)
    if low.endswith((".yaml", ".yml")):
        return WupperDmaAudit.from_regmap_yaml(p)
    if low.endswith((".txt", ".txt.gz")):
        return HsioCaptureReport.from_wireshark_text(p, max_stored_packets=max_stored_packets)

    # Probe magic bytes as fallback
    with open(p, "rb") as fh:
        head = fh.read(64)
    if len(head) >= 4 and struct.unpack_from("<I", head, 0)[0] in (0xA1B2C3D4, 0xD4C3B2A1):
        return HsioCaptureReport.from_pcap(p, max_stored_packets=max_stored_packets)
    if head[:2] == b"\x1f\x8b" or b"No." in head or b"0000  " in head:
        return HsioCaptureReport.from_wireshark_text(p, max_stored_packets=max_stored_packets)
    if b"Registers:" in head:
        return WupperDmaAudit.from_regmap_yaml(p)

    raise HsioWupperDaqError(
        f"Unsupported DAQ target format for {p}; expected .pcap, Wireshark .txt/.txt.gz, regmap .yaml, or FELIX/Wupper directory"
    )
