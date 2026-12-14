# HsioWupperDaq

**Module:** `ablation/analyzers/hsio_wupper_daq.py` · **CLI:** `ablation daq`

Pure-stdlib CERN ATLAS HSIO EtherType `0x8765` raw Ethernet protocol dissector and FELIX/Wupper PCIe Gen3/Gen4/Gen5 DMA register-map and Linux kernel driver security auditor.

---

## Why this exists

High-energy physics detector readout benches and trigger-DAQ nodes rely on custom layer-2 Ethernet protocols and ring-0 PCIe DMA kernel modules that standard network dissectors and userland ELF scanners miss:

1. Custom HSIO FPGA readout boards communicate over raw Ethernet II frames using EtherType `0x8765` or UDP ports `60001` and `60005` without TCP/IP framing. Across firmware revisions, HSIO frames carry either 16-bit word-counted `0xd001` histogram records paired with raw serialized ABCN and BCC command bitstreams or byte-counted multi-opcode sub-records protected by a CCITT `0x1021` CRC-16 seeded with `0x8765`.
2. Next-generation FELIX and Wupper PCIe readout cards define thousands of `BAR0`, `BAR1`, and `BAR2` registers in `wuppercodegen` YAML schemas while mapping physical PCI BAR apertures and multi-gigabyte contiguous host DRAM pools into userland through `/dev/wupper`, `/dev/flx*`, `/dev/cmem_rcc`, and `/dev/xil_xvc/cfg_ioc*`.

`HsioCaptureReport` and `WupperDmaAudit` dissect both generations of HSIO wire captures and audit FELIX/Wupper register schemas, VHDL PCIe DMA cores, and Linux kernel driver `ioctl` and `mmap` handlers without Wireshark, PyYAML, or kernel headers.

---

## Usage

### Python API

```python
from ablation.analyzers.hsio_wupper_daq import (
    HsioCaptureReport,
    HsioWupperDaqError,
    WupperDmaAudit,
    WupperRegmapReport,
    analyze_daq_target,
)

# Dissect a binary libpcap capture (.pcap)
pcap_report = HsioCaptureReport.from_pcap('/path/to/capture.pcap')
print(pcap_report.summary())

# Stream a multi-hundred-thousand-packet Wireshark text export (.txt or .txt.gz)
ws_report = HsioCaptureReport.from_wireshark_text(
    '/path/to/strobe_delay.txt.gz',
    max_stored_packets=256,
)

# Parse a single FELIX regmap YAML schema without PyYAML
regmap = WupperRegmapReport.from_yaml('/path/to/registers-5.5.yaml')

# Audit an entire FELIX / Wupper HDL + Linux kernel driver source tree
audit = WupperDmaAudit.from_source_tree('/path/to/felix-source')
print(audit.summary())
payload = audit.to_dict()

# Auto-dispatch any .pcap, .txt/.txt.gz, .yaml, or source directory
report = analyze_daq_target('/path/to/target')
```

All file loaders enforce `MAX_DAQ_FILE_BYTES = 256 * 1024 * 1024` and stream gzipped Wireshark hex dumps line by line in bounded memory.

### CLI

```bash
ablation daq /path/to/capture.pcap
ablation daq /path/to/strobe_delay.txt.gz --max-packets 128 --json
ablation daq /path/to/registers-5.5.yaml --json regmap.json
ablation daq /path/to/felix-source-tree --json
```

CLI options:

| Flag | Default | Description |
|---|---|---|
| `<target>` | required | Path to a `.pcap`, Wireshark `.txt`/`.txt.gz` export, FELIX `regmap` `.yaml`, or FELIX/Wupper directory |
| `--max-packets N` | `4096` | Maximum dissected packet records retained in report output while preserving all anomalous frames |
| `--json [FILE]` | `None` | Emit JSON to stdout when `--json` is passed alone or write JSON to `FILE` |

---

## Dissection and audit layers

### 1. HSIO `0x8765` Wire Protocol Dissector (`HsioCaptureReport`)

- Decodes MAC endpoints such as HSIO FPGA `e0:dd:cc:bb:aa:00` and host NICs, 16-bit sequence numbers, byte-counted HSIO v2 multi-opcode frames, word-counted HSIO v1 `0xd001` histogram frames with modulo-256 `0x01xx` sequence wrapping, raw serialized ABCN/BCC command bitstreams, and UDP-encapsulated HSIO frames on ports `60001` and `60005`.
- Verifies FPGA-to-host 16-bit trailers against both the CCITT `0x1021` CRC-16 seeded with `0x8765` and the legacy additive word checksum.
- Decodes serialized 16-bit ABCN and BCC command streams covering `110` L1A triggers, `101 0010` bunch-counter resets, `101 0100` soft resets, `101 0111` 7-bit chip and 6-bit register slow writes such as `Calib_StrobeDelay` and `Threshold`, and `111` BCC multiplexor configuration commands.
- Flags `GMII_MAC_ETHERTYPE_SLIP`, `SEQ_DISCONTINUITY`, `DUPLICATE_FRAME`, `REORDERED_FRAME`, `LENGTH_MISMATCH`, `MALFORMED_SUBRECORD`, `UNKNOWN_OPCODE`, `CRC_MISMATCH`, `UNSOLICITED_PRE_ACK_DATA`, and `STREAM_SEQ_DESYNC`, and recovers live Wireshark slice frame offsets from dual-endpoint initial sequence counters.

### 2. Pure-Stdlib FELIX `regmap` YAML Parser (`WupperRegmapReport`)

- Parses FELIX `registers-2.0.yaml` through `registers-5.5.yaml` hierarchies without PyYAML, resolving `Registers`, `Bar0`, `Bar1`, and `Bar2` groups, `number` sequence expansions such as `DMA_DESC` and `INT_VEC`, `offset` overrides, `step` strides defaulting to `0x10`, bitfield ranges, `R`/`W`/`T`/`W1C` access modes, dual PCIe `endpoints`, and `fw_modes`.

### 3. FELIX / Wupper Kernel Driver and VHDL DMA Auditor (`WupperDmaAudit`)

- Extracts Linux `ioctl` definitions across `cmem_rcc` magic `'x'`, `wupper`/`flx` magic `'y'`, and `xil_xvc` magic `0x58564344`, computing 32-bit x86-64 `ioctl` command codes and recovering PCI vendor and device IDs `10ee:7038`, `10ee:7039`, `10dc:0427`, and `10dc:0428`.
- Audits kernel `mmap` handlers for unvalidated `remap_pfn_range()` physical PFN mapping (`DAQ-DRV-ARBITRARY-PHYS-MMAP`), cross-process contiguous DMA pool mapping without PID ownership checks (`DAQ-CMEM-CROSS-PID-POOL-MMAP`), unowned DMA handle deallocation (`DAQ-CMEM-UNOWNED-HANDLE-FREE`), kernel pointer and direct-map `kaddr` KASLR leaks (`DAQ-DRV-KASLR-PCIDEV-LEAK` and `DAQ-CMEM-KASLR-KADDR-LEAK`), world-writable `0666` `/dev/wupper`, `/dev/flx*`, `/dev/cmem_rcc*`, and `/dev/xil_xvc/cfg_ioc*` device nodes, and unisolated bus-master PCIe DMA rings (`DAQ-DMA-NO-IOMMU-RING`).
- Inventories Wupper VHDL, Verilog, SystemVerilog, XDC, and Tcl trees across UltraScale, UltraScale+, and Versal CPM targets.

---

## Report dataclasses

| Class | Purpose |
|---|---|
| `HsioCaptureReport` | Top-level HSIO capture dissection report with endpoint histograms, CRC-16 totals, strobe progressions, anomalies, `to_dict()`, and `summary()` |
| `HsioPacketDissection` | Per-frame Ethernet and HSIO header, sub-record list, CRC-16 verification state, slice-adjusted frame number, and anomaly tags |
| `HsioSubRecord` | Parsed HSIO opcode sub-record with stream/fragment IDs, register address/value pairs, ACK sequence numbers, and decoded ABCN/BCC commands |
| `WupperRegmapReport` | Pure-stdlib FELIX `regmap` YAML model containing `WupperRegister` and `WupperBitField` definitions across `BAR0`, `BAR1`, and `BAR2` |
| `WupperDmaAudit` | Combined FELIX/Wupper `regmap`, Linux kernel driver `ioctl`/`mmap`, device-permission, and VHDL PCIe DMA security audit report |
| `DaqSecurityFinding` | Structured security finding with `finding_id`, `severity`, `category`, `file`, `line`, `title`, and `evidence` |

---

## See also

- [HwBusMapper](hw-bus-mapper.md)
- [XilinxAxiDesign](xilinx-axi-bd.md)
- [XilinxLtx](xilinx-ltx.md)
