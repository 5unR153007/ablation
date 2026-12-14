# XilinxLtx

**Module:** `ablation/analyzers/xilinx_ltx.py` · **CLI:** `ablation ltx`

Pure-stdlib parser and security/reverse-engineering analyzer for Xilinx and AMD FPGA debug-probe manifests across Vivado JSON `.ltx`, Vivado legacy XML `.ltx`, and ISE ChipScope `.cdc` formats, with automatic correlation against sibling `.bit` (`XilinxBitfile`) and `.pdi` (`VersalPdi`) firmware images.

---

## Why this exists

FPGA firmware trees frequently ship debug-probe definition files (`.ltx` and `.cdc`) alongside production bitstreams and Versal Programmable Device Images. Even when synthesis strips top-level HDL source, a debug-probe manifest preserves hierarchical RTL module paths, bus widths, reference clock frequencies, JTAG `BSCAN` chain indices, Versal Network-on-Chip physical debug hub apertures, and Virtual Input/Output (`VIO`) runtime control signals. `XilinxLtx` recovers this structural metadata in pure Python and flags runtime-writable `VIO` output probes and unencrypted debug-enabled images.

---

## Usage

### Python API

```python
from ablation.analyzers.xilinx_ltx import XilinxLtx, XilinxLtxError

# Parse a single .ltx or .cdc manifest and auto-correlate any sibling .bit or .pdi
ltx = XilinxLtx.from_file('/path/to/design.ltx', auto_pair=True)
print(ltx.summary())
payload = ltx.to_dict()

# Parse from an in-memory buffer
ltx_mem = XilinxLtx.from_bytes(raw_bytes, name='sample.ltx')

# Explicitly correlate with a specific .bit or .pdi file
paired = ltx_mem.pair_with_image('/path/to/design.pdi')

# Scan an entire firmware directory recursively
dir_report = XilinxLtx.scan_directory('/path/to/fw_dir', auto_pair=True)
print(dir_report.summary())
```

`XilinxLtx.from_file()` and `XilinxLtx.from_bytes()` enforce `MAX_LTX_BYTES = 128 * 1024 * 1024` (128 MiB) and reject binary NUL headers or XML `DOCTYPE`/`ENTITY` declarations.

### CLI

```bash
ablation ltx /path/to/design.ltx
ablation ltx /path/to/design.cdc --json
ablation ltx /path/to/design.ltx --image /path/to/design.pdi --json report.json
ablation ltx /path/to/firmware_dir --json
```

CLI options:

| Flag | Default | Description |
|---|---|---|
| `<target>` | required | Path to a Vivado `.ltx`, ChipScope `.cdc`, or directory containing debug-probe manifests |
| `--image FILE` | `None` | Explicit sibling `.bit` or `.pdi` image to correlate with a single manifest |
| `--no-pair` | `False` | Disable automatic sibling `.bit` and `.pdi` discovery and correlation |
| `--json [FILE]` | `None` | Emit JSON to stdout when `--json` is passed alone, or write JSON to `FILE` |

---

## Supported formats and extraction

### 1. Vivado JSON `.ltx` (`ltx_root` v4.x)

- Extracts `version`, `minor`, and `ltx_data` probesets such as `EDA_PROBESET`.
- Parses JTAG debug hubs (`XSDB_V3`) including `clk_input_freq_hz`, and Versal ACAP memory-mapped debug hubs (`AXI_DEBUG_HUB_V1`) including 64-bit `address_info` `offset` and `range` fields plus `available_addresses` CIPS NoC master and `vlnv` descriptors.
- Parses attached debug cores covering `ILA_V3`, `AXIS_ILA_V1`, `VIO_V3`, `AXIS_VIO_V1`, `IBERT*`, `MIG*`, `PCIE*`, and `JTAG_AXI*`, along with `uuid`, `spec`, `ipName`, `master`, and `core_location` fields `user_chain`, `slave_index`, and `bscan_switch_index`.
- Reconstructs hierarchical RTL net slices (`[msb:lsb]`) from per-pin `nets` and `subnets` lists, preserving bus polarity, scalar bit taps, and `<const0>` / `<const1>` padding runs.

### 2. Vivado Legacy XML `.ltx` (`<probeData>` v2.x)

- Parses `<probeData>` -> `<probeset>` -> `<probe type="ila|vio_input|vio_output">` entries without external XML libraries while rejecting XML DTD and entity expansion.
- Groups probes into synthesized debug hubs and `HW_ILA` / `HW_VIO` cores using `CORE_LOCATION`, `BSCAN_SWITCH_INDEX`, `CORE_UUID`, and `HUB_CLK_INPUT_FREQ_HZ`.
- Coalesces ordered `<nets><net name="..."/></nets>` bit lists into `[msb:lsb]` RTL vector ranges.

### 3. ISE ChipScope `.cdc` (`Project.unit<U>.*` and `SignalExport.*`)

- Parses both ChipScope Core Inserter Project files covering `Project.icon.boundaryScanChain`, `Project.unit<U>.type`, `clockChannel`, `dataDepth`, `dataChannel<N>`, `triggerChannel<P><B>`, `syncInput<N>`, and `syncOutput<N>`, and ChipScope Pro Analyzer `SignalExport.*` channel lists.
- Normalizes space-delimited ChipScope hierarchy paths (`Utop g_sub sig<0>`) to canonical slash-delimited RTL net notation (`Utop/g_sub/sig[0]`) and coalesces adjacent channels into `[msb:lsb]` buses.

---

## Bitstream and PDI correlation and findings

`pair_with_image()` (alias `correlate_bitstream()`) correlates `.ltx` and `.cdc` manifests against sibling `.bit` (`XilinxBitfile`) and `.pdi` (`VersalPdi`) images, including `<stem>_debug_nets.ltx` naming conventions, and recovers Versal `PMC_METADATA` CDO markers for `design_name`, `architecture`, and `part_name`.

Structured `findings` cover:

- `VIO_RUNTIME_INJECTION` (`HIGH`): `VIO` output probes (`direction == "OUT"` or `VIO_OUTPUT`) capable of overriding internal resets, transceiver controls, or datapath selectors at runtime.
- `NOC_DEBUG_HUB_APERTURE` (`MEDIUM` / `HIGH`): Versal `AXI_DEBUG_HUB_V1` physical NoC MMIO windows exposed to CIPS/APU masters.
- `JTAG_BSCAN_DEBUG_CORE` (`LOW`): Embedded `ILA` capture cores tapping internal state machines and link frames.
- `PAIRED_UNENCRYPTED_IMAGE` (`MEDIUM` / `HIGH`): Confirmed correlation with an unencrypted `.bit` or plaintext-CDO `.pdi` firmware image.
- `CLOCK_DOMAIN` and `PROTOCOL_INFERENCE` (`INFO`): Hardware clock classification including the `40.08 MHz` LHC bunch-crossing clock, `80 MHz` GBT-SC clock, and `125 MHz` GbE reference, plus protocol detection across `lpGBT`, `GBT-SC`, `8b10b`, `Interlaken`, `GT-Transceiver`, `PCIe-DMA`, `ITSDAQ`, `Ethernet-GMII`, `TTC`, and `DDR-MIG`.

---

## Report dataclasses

| Class | Purpose |
|---|---|
| `XilinxLtx` | Single-manifest analyzer with `debug_hubs`, `debug_cores`, `probes`, `writable_probes`, `writable_nets`, `paired_image`, `findings`, `to_dict()`, and `summary()` |
| `LtxDirectoryReport` | Recursive directory scan report aggregating format counts, hub/core/probe totals, paired image counts, protocols, clocks, and per-manifest dictionaries |
| `LtxDebugHub` | JTAG `XSDB` / `ICON` or Versal `AXI_DEBUG_HUB_V1` metadata, `clk_input_freq_hz`, and 64-bit `LtxAddressWindow` entries |
| `LtxDebugCore` | `ILA`, `VIO`, `IBERT`, `MIG`, or `PCIE` core descriptor with `LtxCoreLocation` and `LtxProbe` list |
| `LtxProbe` | Probe direction, width, `[msb:lsb]` bounds, `is_writable` flag, and reconstructed `LtxNetSlice` entries |
| `LtxPairedImage` | Correlated `.bit` or `.pdi` metadata, SHA-256, target FPGA part/architecture, encryption flag, and correlation notes |

---

## See also

- [XilinxBitfile](xilinx-bitfile.md)
- [VersalPdi](versal-pdi.md)
- [UBootFitAnalyzer](uboot-fit.md)
- [↑ Back to INDEX](../INDEX.md)
