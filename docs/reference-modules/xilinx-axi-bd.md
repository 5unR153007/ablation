# XilinxAxiDesign

**Module:** `ablation/analyzers/xilinx_axi_bd.py` · **CLI:** `ablation aximap`

Pure-stdlib four-layer AXI memory-map, register-bank, and Linux Device-Tree Userspace I/O (`generic-uio`) correlator for Xilinx and AMD Zynq-7000, Zynq UltraScale+ MPSoC, and Versal ACAP embedded systems.

---

## Why this exists

Embedded FPGA platforms expose custom Programmable Logic (`PL`) peripherals to Linux userland by chaining four artifacts that frequently drift across synthesis revisions:

1. Vivado IP Integrator Block Designs (`.bd` JSON or legacy XML) defining AXI interconnect ports, `xlconstant` base-address ties, `xlconcat` interrupt lines, and processor address segments.
2. Exported Vivado Block-Design Tcl scripts (`.tcl`) assigning slave offsets and ranges through `assign_bd_address` or `create_bd_addr_seg`.
3. IEEE 1685 IP-XACT (`component.xml`) manifests and `airhdl` or hand-written VHDL and Verilog AXI-Lite register packages defining register offsets, bitfields, and reset constants.
4. Runtime Linux Device-Tree Overlays (`.dtbo`) and flattened device trees (`.dtb`) binding `generic-uio` MMIO apertures and GIC SPI numbers consumed by userland binaries via `libuio` or `mmap()`.

`XilinxAxiDesign` parses and cross-checks all four layers without Vivado, `dtc`, or third-party XML packages, and links discovered UIO nodes to compiled ELF consumers through `HwBusMapper`.

---

## Usage

### Python API

```python
from ablation.analyzers.xilinx_axi_bd import XilinxAxiDesign, XilinxAxiError

# Fuse an entire FPGA project directory (.bd, .tcl, component.xml, *_regs_pkg.vhd)
design = XilinxAxiDesign.from_dir(
    '/path/to/emp-firmware',
    dtbo='/path/to/emp_firmware_TE0807_wrapper.dtbo',
    binaries=['/path/to/AMAC_Test', '/path/to/PeekPokeUio'],
)
print(design.summary())
payload = design.to_dict()

# Parse individual layers directly
bd = XilinxAxiDesign.from_bd_json('/path/to/design.bd')
tcl = XilinxAxiDesign.from_bd_tcl('/path/to/bd_TE0807.tcl')
ipx = XilinxAxiDesign.from_ipxact('/path/to/component.xml')
hdl = XilinxAxiDesign.from_hdl_regs('/path/to/emp_lpgbt_ic_clerk_regs_pkg.vhd')

# Correlate a Linux .dtbo overlay against a single .bd or .tcl design
corr = bd.correlate_dtbo('/path/to/overlay.dtbo')

# Stream directly from a multi-gigabyte rootfs .tar without disk extraction
tar_design = XilinxAxiDesign.from_tar(
    '/path/to/rootfs.tar',
    prefix_filter='home/dummyuser/emp-firmware',
)
```

All text and XML loaders enforce `MAX_AXI_FILE_BYTES = 128 * 1024 * 1024` (128 MiB) and reject binary NUL headers and XML `DOCTYPE` or `ENTITY` declarations.

### CLI

```bash
ablation aximap /path/to/design.bd --dtbo /path/to/overlay.dtbo
ablation aximap /path/to/emp-firmware --dtbo /path/to/overlay.dtbo --json
ablation aximap /path/to/bd_ZCU102.tcl --json aximap.json
ablation aximap /path/to/rootfs.tar --prefix home/dummyuser/emp-firmware --json
```

CLI options:

| Flag | Default | Description |
|---|---|---|
| `<target>` | required | Path to a `.bd`, `.tcl`, `component.xml`, HDL register package, directory, or `.tar`/`.tar.gz` archive |
| `--dtbo FILE` | `None` | Explicit Linux `.dtbo` or `.dtb` overlay to correlate against AXI segments |
| `--binary FILE` | `None` | Repeatable userland ELF binary or shared library to correlate UIO consumers |
| `--prefix SUBPATH` | `None` | Archive subpath filter when streaming a large rootfs `.tar` |
| `--json [FILE]` | `None` | Emit JSON to stdout when `--json` is passed alone, or write JSON to `FILE` |

---

## Four-layer extraction and correlation

### 1. Vivado Block Design `.bd` (`from_bd_json` and `from_bd_xml`)

- Extracts `design_info` metadata covering `name`, `device`, `tool_version`, and `boundary_crc`, plus ZynqMP and Zynq-7000 PL reference clock frequencies such as `PSU__CRL_APB__PL0_REF_CTRL__ACT_FREQMHZ`.
- Recovers all IP cell VLNV tuples, configuration parameters, `axi_interconnect` and `smartconnect` master-to-slave port mappings, `xlconstant` `BASEADDR` pin ties, and `xlconcat` PL-to-PS interrupt lines mapped to ZynqMP GIC SPI `89..96` (`pl_ps_irq0`) and `104..111` (`pl_ps_irq1`).
- Parses `addressing` segments into 64-bit physical apertures classified across Zynq-7000 `M_AXI_GP0`, ZynqMP `M_AXI_HPM0_LPD`, `M_AXI_HPM0_FPD`, `M_AXI_HPM1_FPD`, high 36/40-bit FPD regions, and Versal NoC MMIO windows.

### 2. Vivado Block-Design Tcl `.tcl` (`from_bd_tcl`)

- Joins backslash-continued Tcl commands and parses `-part`, `BOARD_PART`, `create_bd_cell -vlnv`, `set_property -dict [list CONFIG.* ...]`, `connect_bd_intf_net`, and `connect_bd_net`.
- Extracts physical segments from both `assign_bd_address` and `create_bd_addr_seg` statements.

### 3. IEEE 1685 IP-XACT and VHDL/Verilog Register Packages (`from_ipxact` and `from_hdl_regs`)

- Parses `spirit:component` (`1685-2009`) and `ipxact:component` (`1685-2014`) `memoryMaps`, `addressBlock`, `register`, `reset`, and `field` trees.
- Extracts `airhdl` and custom VHDL `*_regs_pkg.vhd` constants covering `*_REVISION`, `*_DEFAULT_BASEADDR`, `*_RANGE_BYTES`, `*_OFFSET` / `*_ADDR`, `*_BIT_OFFSET`, `*_BIT_WIDTH`, and `*_RESET`, plus Verilog `parameter` and `localparam` register offsets.
- Links register maps automatically onto matching AXI segments and flags `APERTURE_TRUNCATION` (`HIGH`) when a register bank spans more bytes than its assigned AXI segment.

### 4. Linux `.dtbo` / `.dtb` UIO Overlay and Userland ELF Correlation (`correlate_dtbo` and `correlate_binaries`)

- Uses `uboot_fit` FDT parsing to extract `fragment@*` targets, `firmware-name`, `xlnx,fclk` `assigned-clock-rates`, `__symbols__`, `__fixups__`, and every `generic-uio` peripheral node with its 64-bit `reg` aperture and GIC SPI number.
- Reconciles each DTBO UIO node against the AXI segment table as `EXACT_MATCH`, `RENAMED_INSTANCE_MATCH`, or `SIZE_MISMATCH`, while reporting `UNMAPPED_AXI_SEGMENT`, `UNMAPPED_DTBO_NODE`, `DTBO_IRQ_MISMATCH`, and `AXI_OVERLAP` / `DTBO_OVERLAP`.
- Combines `HwBusMapper` device/mmap/ioctl recovery with `libuio` API symbol and UIO device-name string matching to map userland ARM64/ARM32/x86-64 binaries directly to the FPGA peripherals they drive.

---

## Report dataclasses

| Class | Purpose |
|---|---|
| `XilinxAxiDesign` | Top-level four-layer design model with `cells`, `interconnects`, `segments`, `register_maps`, `dtbo_correlation`, `findings`, `to_dict()`, and `summary()` |
| `AxiIpCell` | Vivado IP cell instance with VLNV components, parameters, `baseaddr_const`, and resolved `gic_spi` |
| `AxiInterconnect` | `axi_interconnect` or `smartconnect` router with `num_si`, `num_mi`, `slave_ports`, and `master_ports` |
| `AxiAddressSegment` | Master-to-slave physical AXI aperture with base, size, high address, region class, GIC SPI, and linked register map |
| `AxiRegisterMap` | IP-XACT, VHDL, or Verilog register bank containing `AxiRegister` and `AxiBitField` definitions |
| `DtboAxiCorrelation` | DTBO overlay reconciliation report containing `DtboUioNode`, `AxiDtboMatch`, unmapped lists, overlaps, and `UioBinaryConsumer` entries |

---

## See also

- [UBootFitAnalyzer](uboot-fit.md)
- [HwBusMapper](hw-bus-mapper.md)
- [XilinxBitfile](xilinx-bitfile.md)
- [XilinxLtx](xilinx-ltx.md)
- [↑ Back to INDEX](../INDEX.md)
