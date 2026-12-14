"""Tests for ablation.analyzers.hsio_wupper_daq (HSIO 0x8765 dissector and FELIX/Wupper DMA auditor)."""

from __future__ import annotations

import gzip
import struct
from pathlib import Path

import pytest

from ablation.analyzers.hsio_wupper_daq import (
    HSIO_DEFAULT_FPGA_MAC,
    HSIO_ETHERTYPE,
    HsioCaptureReport,
    HsioWupperDaqError,
    WupperDmaAudit,
    WupperRegmapReport,
    analyze_daq_target,
    decode_abcn_bcc_bitstream,
    hsio_additive_checksum,
    hsio_crc16,
    parse_simple_yaml,
)


HOST_MAC_BYTES = bytes.fromhex("001b214f3dbc")
FPGA_MAC_BYTES = bytes.fromhex("e0ddccbbaa00")


def _eth_frame(src: bytes, dst: bytes, ethertype: int, payload: bytes) -> bytes:
    return dst + src + struct.pack(">H", ethertype) + payload


def _build_hsio_v2_frame(
    *,
    src: bytes,
    dst: bytes,
    seq: int,
    ops: list[tuple[int, int, bytes]],
    use_crc: bool = True,
    pack_len_override: int | None = None,
    trailer_override: int | None = None,
    pad_to_eth64: bool = False,
) -> bytes:
    body = bytearray()
    op_bytes = bytearray()
    for opcode, op_seq, data in ops:
        op_bytes += struct.pack(">HHH", opcode, op_seq, len(data)) + data
    pack_len = (2 + 6 + len(op_bytes) + 2) if pack_len_override is None else pack_len_override
    body += struct.pack(">HHH", seq & 0xFFFF, pack_len & 0xFFFF, len(ops))
    body += op_bytes
    if trailer_override is not None:
        tr = trailer_override
    elif use_crc:
        tr = hsio_crc16(bytes(body))
    else:
        tr = 0x0000
    full_payload = bytes(body) + struct.pack(">H", tr & 0xFFFF)
    frame = _eth_frame(src, dst, HSIO_ETHERTYPE, full_payload)
    if pad_to_eth64 and len(frame) < 64:
        frame = frame + b"\x00" * (64 - len(frame))
    return frame


def _build_pcap_bytes(frames: list[tuple[int, int, bytes]], swapped: bool = False) -> bytes:
    endian = ">" if swapped else "<"
    out = bytearray(struct.pack(f"{endian}IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
    for ts_sec, ts_usec, raw in frames:
        out += struct.pack(f"{endian}IIII", ts_sec, ts_usec, len(raw), len(raw))
        out += raw
    return bytes(out)


def _pack_bits_to_words(bitstr: str) -> list[int]:
    clean = "".join(ch for ch in bitstr if ch in "01")
    if len(clean) % 16:
        clean += "0" * (16 - (len(clean) % 16))
    return [int(clean[i: i + 16], 2) for i in range(0, len(clean), 16)]


SAMPLE_REGMAP_YAML = """\
Registers:
  version: '5.5'
  warning: |
    Generated test schema
    Do not edit manually
  type: R
  step: 0x010
  default: 0
  endpoints: 0,1
  entries:
    - ref: Bar0
      offset: 0x0000
    - ref: Bar1
      offset: 0x0000
    - ref: Bar2
      offset: 0x0000
    - ref: Monitorsections
      offset: 0x0000

Monitorsections:
  entries:
    - name: GenericBoardInformation
      bitfield:
        - range: 0..0
          type: R

Bar0:
  endpoints: 0,1
  entries:
    - ref: DMA_DESC
    - ref: DMA_DESC_STATUS
      offset: 0x0200
    - name: DMA_DESC_ENABLE
      offset: 0x0400
      bitfield:
        - range: 7..0
          type: W
          desc: Enable descriptors 7:0
    - name: DMA_RESET
      offset: 0x0420
      type: T
      bitfield:
        - range: any
          desc: Reset Wupper DMA FSMs

DMA_DESC:
  number: 8
  type: W
  entries:
    - name: DMA_DESC_{index}
      bitfield:
        - range: 127..64
          name: END_ADDRESS
          desc: End physical address
        - range: 63..0
          name: START_ADDRESS
          desc: Start physical address
    - name: DMA_DESC_{index}a
      bitfield:
        - range: 127..64
          name: SW_POINTER
          desc: Software read pointer
        - range: 12
          name: WRAP_AROUND
        - range: 11
          type: R
          name: FROMHOST
          desc: "1: fromHost / 0: toHost"
        - range: 10..0
          name: NUM_WORDS

DMA_DESC_STATUS:
  number: 8
  entries:
    - name: DMA_DESC_STATUS_{index}
      bitfield:
        - range: 64
          name: DESC_DONE
        - range: 63..0
          name: FW_POINTER

Bar1:
  type: W
  entries:
    - ref: INT_VEC
    - name: INT_TAB_ENABLE
      offset: 0x0100
      bitfield:
        - range: 7..0
          desc: Enable MSI-X vectors

INT_VEC:
  number: 16
  type: W
  entries:
    - name: INT_VEC_{index}
      bitfield:
        - range: 127..96
          name: INT_CTRL
        - range: 95..64
          name: INT_DATA
        - range: 63..0
          name: INT_ADDRESS

Bar2:
  entries:
    - name: REG_MAP_VERSION
      offset: 0x0000
      bitfield:
        - range: 15..0
          default: 0x0505
    - name: CARD_TYPE
      offset: 0x00a0
      bitfield:
        - range: 31..0
          default: 712
"""


SAMPLE_WUPPER_COMMON_H = """\
#ifndef _WUPPER_COMMON_H
#define _WUPPER_COMMON_H
#define WUPPER_MAGIC 'y'
#define GETCARDS   _IOW(WUPPER_MAGIC, 1, int)
#define SETCARD    _IOR(WUPPER_MAGIC, 2, card_params_t*)
#define WAIT_IRQ   _IOW(WUPPER_MAGIC, 4, u_int)

typedef struct {
    struct pci_dev *pciDevice;
    unsigned int slot;
    unsigned long int baseAddressBAR0;
    unsigned long int sizeBAR0;
} card_params_t;
#endif
"""

SAMPLE_CMEM_COMMON_H = """\
#ifndef _CMEM_RCC_COMMON_H
#define _CMEM_RCC_COMMON_H
#define CMEM_RCC_MAGIC 'x'
#define CMEM_RCC_GET    _IOR(CMEM_RCC_MAGIC, 1, cmem_rcc_t)
#define CMEM_RCC_FREE   _IOW(CMEM_RCC_MAGIC, 2, int)
#define CMEM_RCC_DUMP   _IO(CMEM_RCC_MAGIC, 7)

typedef struct {
    unsigned long paddr;
    unsigned long uaddr;
    unsigned long kaddr;
    unsigned long size;
} cmem_rcc_t;
#endif
"""

SAMPLE_XVC_H = """\
#define XIL_XVC_MAGIC 0x58564344
#define XDMA_IOCXVC _IOWR(XIL_XVC_MAGIC, 1, struct xil_xvc_ioc)
"""

SAMPLE_WUPPER_C = """\
#define PCI_VENDOR_ID_WUPPER_FW  0x10ee
#define PCI_DEVICE_ID_WUPPER_FW1 0x7038
#define PCI_VENDOR_ID_CERN_FW    0x10dc
#define PCI_DEVICE_ID_CERN_FW1   0x0427
#define ADD_XVC

static struct pci_device_id WUPPER_IDs[] = {
  { PCI_DEVICE(PCI_VENDOR_ID_WUPPER_FW, PCI_DEVICE_ID_WUPPER_FW1) },
  { PCI_DEVICE(PCI_VENDOR_ID_CERN_FW, PCI_DEVICE_ID_CERN_FW1) },
  { 0, },
};

int wupper_init(void) {
  procDir = proc_create(devName, 0644, NULL, &wupper_proc_file_ops);
  return 0;
}

int wupper_mmap(struct file *file, struct vm_area_struct *vma)
{
  u32 moff, msize;
  msize = vma->vm_end - vma->vm_start;
  moff = vma->vm_pgoff;
  moff = moff << PAGE_SHIFT;
  if (remap_pfn_range(vma, vma->vm_start, vma->vm_pgoff, msize, vma->vm_page_prot) != 0)
    return -EAGAIN;
  return 0;
}
"""

SAMPLE_CMEM_C = """\
static int cmem_rcc_mmap_remap_pfn_range(struct file *file, struct vm_area_struct *vma)
{
  unsigned long startaddress = vma->vm_pgoff << PAGE_SHIFT;
  unsigned long size = vma->vm_end - vma->vm_start;
  if (startaddress < gfpbpa_base[0])
    return -1;
  if (remap_pfn_range(vma, vma->vm_start, vma->vm_pgoff, size, vma->vm_page_prot))
    return -1;
  return 0;
}

static long cmem_rcc_ioctl(struct file *file, unsigned int cmd, unsigned long arg)
{
  int cpid = current->pid;
  switch (cmd) {
    case CMEM_RCC_FREE:
      buffer_table[0].used = 0;
      break;
  }
  return 0;
}
"""

SAMPLE_INIT_SCRIPT = """\
#!/bin/bash
mknod /dev/cmem_rcc c 240 0
chmod 666 /dev/cmem_rcc
mknod /dev/flx0 c 241 0
chmod 666 /dev/flx0
for filename in /dev/xil_xvc/cfg_ioc*; do
  chmod 666 $filename
done
gpgcheck=0
"""

SAMPLE_WUPPER_VHD = """\
entity wupper is
  generic(
    NUMBER_OF_INTERRUPTS  : integer := 8;
    NUMBER_OF_DESCRIPTORS : integer := 8;
    DATA_WIDTH            : integer := 512;
    ENABLE_XVC            : boolean := true
  );
end entity wupper;
-- PCIe Gen3 and Gen4 DMA Core
"""


def test_hsio_crc16_and_additive_checksum_ground_truth():
    # Ground-truth body from wireshark_funny_packet_5740.pcap frame #1741 (orig #5740):
    # seq=0x131c, pack_len=26 (0x001a), op_count=1, opcode=0xd000, op_seq=201 (0x00c9),
    # op_len=10 (0x000a), data=01001dc5501004000000 -> trailer CRC16 = 0x676e.
    body = bytes.fromhex("131c001a0001d00000c9000a01001dc5501004000000")
    assert hsio_crc16(body) == 0x676E
    expected_sum = (0x8765 + sum(struct.unpack(">11H", body))) & 0xFFFF
    assert hsio_additive_checksum(body) == expected_sum


def test_decode_abcn_bcc_bitstream_triggers_slow_calib_and_bcc():
    # 110 (L1A trigger) + 101 0010 (BCR) + 101 0100 (SoftReset)
    # + 101 0111 + 8-bit len (21 = 00010101) + 7-bit chip (1111111 broadcast) + 6-bit Calib (010000) + 8-bit val (0x2a = 00101010)
    # + 111 + 6-bit BCC (000101 = 0x05) + 101 (BCC write) + 16-bit val (0x1234)
    bits = (
        "0000"
        "110"
        "00"
        "101" "0010"
        "101" "0100"
        "101" "0111" "00010101" "1111111" "010000" "00101010"
        "111" "000101" "101" "0001001000110100"
        "00000000"
    )
    words = _pack_bits_to_words(bits)
    res = decode_abcn_bcc_bitstream(words)
    assert res["l1a_triggers"] == 1
    assert res["bc_resets"] == 1
    assert res["soft_resets"] == 1
    assert len(res["abcn_writes"]) == 1
    assert res["abcn_writes"][0]["chip"] == "broadcast"
    assert res["abcn_writes"][0]["reg_name"] == "Calib_StrobeDelay"
    assert res["abcn_writes"][0]["value"] == 0x2A
    assert len(res["bcc_writes"]) == 1
    assert res["bcc_writes"][0]["bcc"] == "0x05"
    assert res["bcc_writes"][0]["value"] == 0x1234


def test_hsio_pcap_dissector_pre_ack_race_slice_offset_and_stream_desync(tmp_path):
    # Model the exact protocol mechanics of wireshark_funny_packet_5740.pcap:
    # Slice starts at FPGA seq=3288 (0x0cd8) and host seq=712 (0x02c8) -> offset = 3288 + 711 = 3999!
    frames: list[tuple[int, int, bytes]] = []

    # Packet #1 (orig #4000): FPGA 0xd004 capture stream 0, op_seq=200
    frames.append((
        100, 1000,
        _build_hsio_v2_frame(
            src=FPGA_MAC_BYTES,
            dst=HOST_MAC_BYTES,
            seq=3288,
            ops=[(0xD004, 200, b"\x00\x00" + b"\xff" * 16)],
        ),
    ))
    # Packet #2 (orig #4001): FPGA 0xd004 capture stream 1, op_seq=200
    frames.append((
        100, 1010,
        _build_hsio_v2_frame(
            src=FPGA_MAC_BYTES,
            dst=HOST_MAC_BYTES,
            seq=3289,
            ops=[(0xD004, 200, b"\x01\x00" + b"\xff" * 16)],
        ),
    ))
    # Packet #3 (orig #4002): Host 0x0010 Write register 0x0009 <- 0x0701 (strobe/delay step)
    frames.append((
        100, 1200,
        _build_hsio_v2_frame(
            src=HOST_MAC_BYTES,
            dst=FPGA_MAC_BYTES,
            seq=712,
            ops=[(0x0010, 26, struct.pack(">HH", 0x0009, 0x0701))],
            use_crc=False,
        ),
    ))
    # Packet #4: FPGA echo + 0xaacc ACK for host seq 712 (min-Ethernet 64B zero-padded)
    frames.append((
        100, 1250,
        _build_hsio_v2_frame(
            src=FPGA_MAC_BYTES,
            dst=HOST_MAC_BYTES,
            seq=3290,
            ops=[(0xAACC, 26, struct.pack(">H", 712))],
            pad_to_eth64=True,
        ),
    ))
    # Packet #5: Host 0x0050 Write input stream configuration (host seq 713)
    frames.append((
        100, 1400,
        _build_hsio_v2_frame(
            src=HOST_MAC_BYTES,
            dst=FPGA_MAC_BYTES,
            seq=713,
            ops=[(0x0050, 0, b"\x00\x01\x00\x00\x00\x01\x00\x01")],
            use_crc=False,
        ),
    ))
    # Packet #6: Spurious unsolicited FPGA 0xd000 Raw event data on stream 1 BEFORE 0xaacc ACK!
    frames.append((
        100, 1477,
        _build_hsio_v2_frame(
            src=FPGA_MAC_BYTES,
            dst=HOST_MAC_BYTES,
            seq=3291,
            ops=[(0xD000, 201, bytes.fromhex("01001dc5501004000000"))],
            pad_to_eth64=True,
        ),
    ))
    # Packet #7: FPGA 0xaacc ACK for host seq 713
    frames.append((
        100, 1490,
        _build_hsio_v2_frame(
            src=FPGA_MAC_BYTES,
            dst=HOST_MAC_BYTES,
            seq=3292,
            ops=[(0xAACC, 0, struct.pack(">H", 713))],
            pad_to_eth64=True,
        ),
    ))
    # Packets #8, #9, #10: 3-stream 0xd004 capture burst where stream 1 op_seq jumped to 202 vs 201!
    for s_idx, (st_id, op_sq) in enumerate(((0, 201), (1, 202), (2, 201))):
        frames.append((
            100, 1600 + s_idx * 10,
            _build_hsio_v2_frame(
                src=FPGA_MAC_BYTES,
                dst=HOST_MAC_BYTES,
                seq=3293 + s_idx,
                ops=[(0xD004, op_sq, bytes([st_id, 0]) + b"\xaa" * 16)],
            ),
        ))

    pcap_path = tmp_path / "synthetic_hsio.pcap"
    pcap_path.write_bytes(_build_pcap_bytes(frames))

    rep = HsioCaptureReport.from_pcap(pcap_path)
    assert rep.total_packets == 10
    assert rep.hsio_packets == 10
    assert rep.estimated_original_frame_offset == 3999
    assert rep.packets[0].estimated_original_frame == 4000
    assert rep.crc_valid_count == 8
    assert rep.crc_zero_host_count == 2
    assert rep.crc_mismatch_count == 0
    assert len(rep.strobe_progression) == 1
    assert rep.strobe_progression[0].target == "reg_0x0009"
    assert rep.strobe_progression[0].value == 0x0701

    kinds = {a.kind for a in rep.anomalies}
    assert "UNSOLICITED_PRE_ACK_DATA" in kinds
    assert "STREAM_SEQ_DESYNC" in kinds

    d = rep.to_dict()
    assert d["report_type"] == "hsio_capture"
    assert "HsioCaptureReport" in rep.summary()


def test_hsio_wireshark_text_gz_v1_wrap_gmii_slip_and_seq_anomalies(tmp_path):
    # Build a Wireshark .txt.gz export containing:
    # 1. Raw v1 host command frame with Calib_StrobeDelay slow write
    # 2. v1 word-framed 0xd001 frame at seq 0x01ff (min-Ethernet zero-padded: plen=18 words, oplen=8 words)
    # 3. v1 word-framed 0xd001 frame wrapping cleanly to seq 0x0100 (NO false REORDERED_FRAME!)
    # 4. v1 word-framed 0xd001 frame jumping to seq 0x0103 (SEQ_DISCONTINUITY: missing 2 frames)
    # 5. GMII TX byte-slip corrupted frame with src MAC e0:dd:cc:00:00:87 and EtherType 0x6501
    bits = "0000" "110" "101" "0111" "00010101" "1111111" "010000" "00010100"
    cmd_words = _pack_bits_to_words(bits)
    raw_cmd_payload = b"\x00" * 6 + b"".join(struct.pack(">H", w) for w in cmd_words)
    f1 = _eth_frame(HOST_MAC_BYTES, FPGA_MAC_BYTES, HSIO_ETHERTYPE, raw_cmd_payload)

    def _v1_hist_padded(seq8: int) -> bytes:
        # 3 hdr words + 3 op hdr words + 8 op data words + 4 trailer words = 18 words (36B), padded to 52B payload (66B frame)
        pay = (
            struct.pack(">HHH", 0x0100 | seq8, 18, 1)
            + struct.pack(">HHH", 0xD001, 0x0F00 | seq8, 8)
            + (b"\xf5\x00" + b"\x11" * 14)
            + b"\x00" * 8
            + b"\x00" * 16
        )
        return _eth_frame(FPGA_MAC_BYTES, HOST_MAC_BYTES, HSIO_ETHERTYPE, pay)

    f2 = _v1_hist_padded(0xFF)
    f3 = _v1_hist_padded(0x00)  # Clean 8-bit modulo wrap 0x01ff -> 0x0100
    f4 = _v1_hist_padded(0x03)  # Missing 0x0101 and 0x0102 -> SEQ_DISCONTINUITY
    f5 = _eth_frame(bytes.fromhex("e0ddcc000087"), HOST_MAC_BYTES, 0x6501, b"\xe3\x00\x10\x00" + b"\x00" * 47)

    lines: list[str] = []
    for idx, (ts, raw) in enumerate([(0.0, f1), (0.001, f2), (0.002, f3), (0.003, f4), (0.004, f5)], 1):
        lines.append("No.     Time        Source                Destination           Protocol Info")
        lines.append(f"  {idx:5d} {ts:0.6f}    src                   dst                   0x8765   Ethernet II")
        lines.append("")
        for off in range(0, len(raw), 16):
            chunk = raw[off: off + 16]
            hex_str = " ".join(f"{b:02x}" for b in chunk)
            lines.append(f"{off:04x}  {hex_str:<48}  ................")
        lines.append("")

    ws_gz = tmp_path / "strobe_export.txt.gz"
    with gzip.open(ws_gz, "wt", encoding="utf-8") as fh:
        fh.write("\n".join(lines))

    rep = analyze_daq_target(ws_gz)
    assert isinstance(rep, HsioCaptureReport)
    assert rep.total_packets == 5
    assert rep.hsio_packets == 4
    assert rep.non_hsio_packets == 1
    assert rep.framing_mode_counts["v1_raw_command"] == 1
    assert rep.framing_mode_counts["v1_word_framed"] == 3
    assert rep.framing_mode_counts["corrupted_gmii_slip"] == 1
    assert len(rep.strobe_progression) == 1
    assert rep.strobe_progression[0].value == 20

    anom_kinds = [a.kind for a in rep.anomalies]
    assert "REORDERED_FRAME" not in anom_kinds
    assert "SEQ_DISCONTINUITY" in anom_kinds
    assert "GMII_MAC_ETHERTYPE_SLIP" in anom_kinds


def test_hsio_udp_encapsulation_and_error_detections(tmp_path):
    # Test UDP-encapsulated HSIO on port 60001 plus duplicate, reorder, CRC mismatch, length mismatch, unknown opcode
    hsio_body = struct.pack(">HHHHHH", 10, 18, 1, 0x0003, 1, 2) + b"\x12\x34"
    hsio_crc = hsio_crc16(hsio_body)
    udp_payload = struct.pack(">H", HSIO_ETHERTYPE) + hsio_body + struct.pack(">H", hsio_crc)
    ip_hdr = bytearray(20)
    ip_hdr[0] = 0x45
    ip_hdr[9] = 17  # UDP
    udp_hdr = struct.pack(">HHHH", 54321, 60001, 8 + len(udp_payload), 0)
    udp_frame = _eth_frame(FPGA_MAC_BYTES, HOST_MAC_BYTES, 0x0800, bytes(ip_hdr) + udp_hdr + udp_payload)

    # Duplicate seq=10 with bad CRC and unknown opcode 0x9999
    bad_frame = _build_hsio_v2_frame(
        src=FPGA_MAC_BYTES,
        dst=HOST_MAC_BYTES,
        seq=10,
        ops=[(0x9999, 2, b"\xde\xad")],
        pack_len_override=40,
        trailer_override=0xBEEF,
    )
    # Reordered seq=9
    reord_frame = _build_hsio_v2_frame(
        src=FPGA_MAC_BYTES,
        dst=HOST_MAC_BYTES,
        seq=9,
        ops=[(0x0003, 3, b"\xca\xfe")],
    )

    p = tmp_path / "errors.pcap"
    p.write_bytes(_build_pcap_bytes([(1, 0, udp_frame), (1, 100, bad_frame), (1, 200, reord_frame)], swapped=True))

    rep = HsioCaptureReport.from_pcap(p)
    assert rep.framing_mode_counts["udp_encapsulated"] == 1
    kinds = {a.kind for a in rep.anomalies}
    assert {"DUPLICATE_FRAME", "REORDERED_FRAME", "CRC_MISMATCH", "LENGTH_MISMATCH", "UNKNOWN_OPCODE"} <= kinds


def test_pure_stdlib_felix_regmap_yaml_and_wupper_driver_audit(tmp_path):
    src_root = tmp_path / "felix-src"
    (src_root / "regmap" / "yaml").mkdir(parents=True)
    (src_root / "drivers" / "wupper").mkdir(parents=True)
    (src_root / "drivers" / "cmem_rcc").mkdir(parents=True)
    (src_root / "drivers" / "src").mkdir(parents=True)
    (src_root / "drivers" / "scripts").mkdir(parents=True)
    (src_root / "wupper" / "pcie").mkdir(parents=True)

    yaml_path = src_root / "regmap" / "yaml" / "registers-5.5.yaml"
    yaml_path.write_text(SAMPLE_REGMAP_YAML, encoding="utf-8")
    (src_root / "drivers" / "wupper" / "wupper_common.h").write_text(SAMPLE_WUPPER_COMMON_H, encoding="utf-8")
    (src_root / "drivers" / "wupper" / "xvc_pcie_ioctl.h").write_text(SAMPLE_XVC_H, encoding="utf-8")
    (src_root / "drivers" / "cmem_rcc" / "cmem_rcc_common.h").write_text(SAMPLE_CMEM_COMMON_H, encoding="utf-8")
    (src_root / "drivers" / "src" / "wupper.c").write_text(SAMPLE_WUPPER_C, encoding="utf-8")
    (src_root / "drivers" / "src" / "cmem_rcc.c").write_text(SAMPLE_CMEM_C, encoding="utf-8")
    (src_root / "drivers" / "scripts" / "flx-drivers").write_text(SAMPLE_INIT_SCRIPT, encoding="utf-8")
    (src_root / "wupper" / "pcie" / "wupper.vhd").write_text(SAMPLE_WUPPER_VHD, encoding="utf-8")

    # 1. Pure-stdlib YAML regmap parsing
    rm = WupperRegmapReport.from_yaml(yaml_path)
    assert rm.version == "5.5"
    assert rm.dma_descriptor_count == 8
    assert rm.interrupt_vector_count == 16
    assert rm.bar_counts == {"BAR0": 26, "BAR1": 17, "BAR2": 2}
    reg_by_name = {r.name: r for r in rm.registers}
    assert reg_by_name["DMA_DESC_0"].address == 0x0000
    assert reg_by_name["DMA_DESC_7a"].address == 0x00F0
    assert reg_by_name["DMA_DESC_STATUS_0"].address == 0x0200
    assert reg_by_name["DMA_DESC_ENABLE"].address == 0x0400
    assert reg_by_name["DMA_RESET"].address == 0x0420
    assert reg_by_name["INT_VEC_0"].bar == "BAR1"
    assert reg_by_name["INT_TAB_ENABLE"].address == 0x0100
    assert reg_by_name["CARD_TYPE"].bar == "BAR2"
    assert reg_by_name["CARD_TYPE"].address == 0x00A0

    # 2. Full source tree audit
    audit = analyze_daq_target(src_root)
    assert isinstance(audit, WupperDmaAudit)
    assert audit.regmap_count == 1
    assert audit.pci_ids == ["10dc:0427", "10ee:7038"]
    assert len(audit.ioctls) == 7
    ioctl_by_name = {i.name: i for i in audit.ioctls}
    # GETCARDS = _IOW('y', 1, int) -> (1<<30) | (4<<16) | (0x79<<8) | 1 = 0x40047901
    assert ioctl_by_name["GETCARDS"].cmd_code == 0x40047901
    assert ioctl_by_name["CMEM_RCC_DUMP"].cmd_code == 0x00007807
    assert audit.hdl_summary.vhdl_file_count == 1
    assert audit.hdl_summary.has_xvc_jtag is True

    finding_ids = {f.finding_id for f in audit.findings}
    assert {
        "DAQ-DRV-ARBITRARY-PHYS-MMAP",
        "DAQ-CMEM-CROSS-PID-POOL-MMAP",
        "DAQ-CMEM-UNOWNED-HANDLE-FREE",
        "DAQ-DRV-KASLR-PCIDEV-LEAK",
        "DAQ-CMEM-KASLR-KADDR-LEAK",
        "DAQ-DEV-WORLD-WRITABLE-DMA",
        "DAQ-DEV-WORLD-WRITABLE-XVC",
        "DAQ-PKG-GPGCHECK-DISABLED",
        "DAQ-DMA-NO-IOMMU-RING",
    } <= finding_ids

    payload = audit.to_dict()
    assert payload["report_type"] == "wupper_dma_audit"
    assert "WupperDmaAudit" in audit.summary()

    with pytest.raises(HsioWupperDaqError):
        analyze_daq_target(tmp_path / "does_not_exist.pcap")


def test_parse_simple_yaml_scalar_lists_and_magic_fallback(tmp_path):
    doc = parse_simple_yaml(
        "Registers:\n"
        "  version: '3.0'\n"
        "  entries:\n"
        "    - name: INIT_SEQ\n"
        "      default:\n"
        "        - 0x00000124aaaa8006\n"
        "        - 0x00000124aaaa8078\n"
        "      bitfield:\n"
        "        - range: 63..0\n"
    )
    assert doc["Registers"]["version"] == "3.0"
    assert doc["Registers"]["entries"][0]["default"] == [0x00000124AAAA8006, 0x00000124AAAA8078]

    # Extensionless PCAP probe via magic bytes
    f1 = _build_hsio_v2_frame(
        src=FPGA_MAC_BYTES,
        dst=HOST_MAC_BYTES,
        seq=1,
        ops=[(0x0003, 1, b"\xab\xcd")],
    )
    # Also include a truncated 4-byte HSIO payload frame (< 6 bytes) to verify MALFORMED_SUBRECORD
    f_short = _eth_frame(FPGA_MAC_BYTES, HOST_MAC_BYTES, HSIO_ETHERTYPE, b"\x00\x02\x00\x06")
    raw_file = tmp_path / "capture_blob_no_ext"
    raw_file.write_bytes(_build_pcap_bytes([(1, 0, f1), (1, 10, f_short)]))

    rep = analyze_daq_target(raw_file)
    assert isinstance(rep, HsioCaptureReport)
    assert rep.total_packets == 2
    assert any(a.kind == "MALFORMED_SUBRECORD" for a in rep.anomalies)

