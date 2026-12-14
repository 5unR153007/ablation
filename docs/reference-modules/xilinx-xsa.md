# XilinxXsaReport

**Module:** `ablation/analyzers/xilinx_xsa.py` · **CLI:** `ablation xsa`

Pure-stdlib Xilinx and AMD `.xsa` hardware-handoff container, `.hwh` and `.bda` NoC/AXI memory-map extractor, `.mmi` BRAM placement parser, `EM_MICROBLAZE` PLM/PSM firmware analyzer, and PetaLinux `project-spec` security auditor.

---

## Why this exists

Versal ACAP and Zynq UltraScale+ hardware-to-software handoffs bundle five distinct artifact layers inside `.xsa` ZIP archives and PetaLinux `project-spec` trees that generic ELF or bitstream scanners inspect separately:

1. Vivado exports `xsa.xml`, `xsa.json`, `sysdef.xml`, `.hwh` Hardware Handoff XMLs, and GraphJS `.bda` address graphs describing multi-SLR Stacked Silicon Interconnect topologies, NoC DDRMC apertures, and 64-bit AXI-Lite slave endpoints above `0x200_0000_0000`.
2. Block RAM placement maps in `.mmi` XML use either classic MicroBlaze `<Processor><AddressSpace><BusBlock><BitLane>` hierarchies or Versal XPM `<MemoryArray><MemoryLayout><BRAM>` layouts pinned to `RAMB36` coordinates across `SLR0` through `SLR3`.
3. Embedded platform firmware runs on little-endian or big-endian `EM_MICROBLAZE` cores inside PMC PPU RAM at `0xF0200000` for `plm.elf` and FPD PSM RAM at `0xFFC00000` for `psm_fw.elf`, which Capstone 5 cannot disassemble.
4. PetaLinux `project-spec/` trees pair Bootgen `.bif` specifications, `.pdi` containers, ASCII `.cdo` scripts, and `.rnpi`/`.rcdo` NPI streams with `configs/rootfs_config`, `busybox/inetd.conf`, and `meta-user/` U-Boot scripts that govern boot integrity and root access.

`XilinxXsaReport`, `MmiMemoryMap`, and `MicroBlazeElfSummary` parse and cross-check all four layers in memory without Vivado, XSCT, Bootgen, or external XML/YAML packages.

---

## Usage

### Python API

```python
from ablation.analyzers.xilinx_xsa import (
    BdaGraphSummary,
    BifImageSpec,
    HwhDesignSummary,
    MicroBlazeElfSummary,
    MmiMemoryMap,
    XilinxXsaError,
    XilinxXsaReport,
    analyze_xsa_target,
)

# Parse a standalone Vivado .xsa hardware-handoff ZIP archive
xsa = XilinxXsaReport.from_file('/path/to/system.xsa')
print(xsa.summary())

# Stream a PetaLinux project-spec.tar.gz archive in memory without disk extraction
plnx = XilinxXsaReport.from_project_spec_tar('/path/to/project-spec.tar.gz')
payload = plnx.to_dict()

# Parse either Processor/BitLane or MemoryArray/BRAM .mmi placement XML
mmi = MmiMemoryMap.from_file('/path/to/design.mmi')
print(mmi.slr_distribution)

# Inspect a Versal PLM, PSM, or soft-core MicroBlaze ELF binary
plm = MicroBlazeElfSummary.from_file('/path/to/plm.elf')
print(plm.summary())

# Auto-dispatch any .xsa, .mmi, .hwh, MicroBlaze .elf, or project-spec directory/.tar.gz
report = analyze_xsa_target('/path/to/target')
```

All XML loaders pass through `safe_xml_fromstring()`, rejecting `<!DOCTYPE` and `<!ENTITY` declarations before `ElementTree` parsing and enforcing `MAX_XML_BYTES = 64 * 1024 * 1024` alongside `MAX_XSA_ARCHIVE_BYTES = 512 * 1024 * 1024`.

### CLI

```bash
ablation xsa /path/to/system.xsa
ablation xsa /path/to/project-spec.tar.gz --json
ablation xsa /path/to/top_template.mmi --json mmi.json
ablation xsa /path/to/plm.elf
```

CLI options:

| Flag | Default | Description |
|---|---|---|
| `<target>` | required | Path to an `.xsa`, `.mmi`, `.hwh`, MicroBlaze `.elf`, or PetaLinux `project-spec` directory or `.tar.gz` |
| `--json [FILE]` | `None` | Emit JSON to stdout when `--json` is passed alone or write JSON to `FILE` |

---

## Dissection and audit layers

### 1. XSA, HWH, and BDA Hardware Handoff Parser (`XilinxXsaReport` / `HwhDesignSummary` / `BdaGraphSummary`)

- Extracts Vivado tool release, changelist, build timestamp, target board, device, package, speed grade, JTAG `idCode`, `IS_SSIT` flag, `NUM_OF_SLRS` count, `WDIATTR` stage attributes, and SHA-256 digests for every embedded member.
- Parses `<EDKSYSTEM>` `.hwh` files to recover `MODULES` VLNV inventories, `CLKFREQUENCY` clock domains, `SIGIS="intr"` interrupt routes, externalized RTL bus ports, and 64-bit `MEMORYMAP`/`MEMRANGE` NoC and AXI apertures deduplicated across `FPD_CCI_NOC`, `LPD_AXI_NOC`, and `PMC_NOC_AXI` masters.
- Decodes GraphJS JSON `.bda` vertex dictionaries, node arrays, and XML/GraphML `.bda` address graphs.

### 2. Dual-Schema BRAM `.mmi` Placement Analyzer (`MmiMemoryMap`)

- Supports both MicroBlaze `<Processor>`/`<AddressSpace>`/`<BusBlock>`/`<BitLane>` maps and Vivado XPM `<MemoryArray>`/`<MemoryLayout>`/`<BRAM>` maps.
- Computes per-lane bit widths, word depths, parity bit totals, `RAMB36`/`RAMB18`/`URAM` primitive counts, and `SLR0`..`SLR3` capacity distributions from `Placement="X...Y..."` and `SLRIndex`/`SLR_INDEX` attributes.

### 3. MicroBlaze PLM/PSM Firmware ELF and CFG Analyzer (`MicroBlazeElfSummary`)

- Parses little-endian and big-endian ELF32 binaries with `EM_MICROBLAZE` (`189`) or legacy `0xBAAD` machine codes, classifying `versal_pmc_ppu_plm` at `0xF0200000`, `versal_fpd_psm` at `0xFFC00000`, `zynqmp_pmufw` at `0xFFDC0000`, and `softcore_lmb_bram` targets.
- Inventories `XPlmi_*`, `XPlm_*`, `XLoader_*`, `XSecure_*`, `XPm_*`, and `XPsmFw_*` symbol tables, hardware AES/SHA3/RSA/PUF crypto routines, IPI handlers, and multi-SLR `XPlmi_Ssit*` master-slave synchronization routines while redacting personal user build paths.
- Integrates `MicroBlazeDecoder` and `MicroBlazeCFGBuilder` to decode `.vectors.*` and entry instructions, measure `.text` valid-word coverage, and recover bounded recursive-descent control-flow graphs.

### 4. Multi-SLR PDI/CDO/NPI and PetaLinux Security Auditor (`BifImageSpec` / `PetaLinuxProjectAudit`)

- Parses multi-SLR Bootgen `.bif` specifications and reconciles `system.xsa` payloads against `project-spec/hw-description/` extractions and `.Xil/XSCT-*` `.bda` caches across `SLR0` through `SLR3` using `VersalPdi`, `XilinxNpiHex`, and ASCII `.cdo` script inspection.
- Audits PetaLinux `configs/config`, `rootfs_config`, `busybox/inetd.conf`, `meta-user/conf/user-rootfsconfig`, U-Boot `.patch` files, and `boot.cmd.generic`, flagging unauthenticated `.bif` partitions (`XSA-BIF-UNAUTH-UNENC`), default cleartext credentials (`XSA-ROOTFS-DEFAULT-CREDENTIALS`), enabled `debug-tweaks`/`tcf-agent`/`peekpoke` (`XSA-ROOTFS-DEBUG-SURFACE`), cleartext root `telnetd`/`ftpd -w` daemons (`XSA-INETD-CLEARTEXT-ROOT-DAEMONS`), unauthenticated read-write NFS root mounts (`XSA-NET-UNAUTH-NFSROOT-TFTP`), and unsigned U-Boot `uEnv.txt` / `versal_sysmon.secure_mode=0` overrides (`XSA-UBOOT-UNSIGNED-ENV-AND-SYSMON`).

---

## Report dataclasses

| Class | Purpose |
|---|---|
| `XilinxXsaReport` | Top-level `.xsa` or PetaLinux `project-spec` report aggregating metadata, `.hwh`, `.bda`, `.mmi`, MicroBlaze ELFs, `.bif`, SLR streams, PetaLinux audit, and security findings |
| `HwhDesignSummary` | Parsed `<EDKSYSTEM>` `.hwh` block design with VLNV histogram, deduplicated 64-bit NoC/AXI apertures, clocks, interrupts, and external ports |
| `BdaGraphSummary` | Parsed GraphJS JSON or XML `.bda` address graph with vertex-type breakdown and `BdaAddressEntry` segments |
| `MmiMemoryMap` | Dual-schema `.mmi` BRAM placement model with `MmiAddressBlock`, `MmiBramLane`, primitive counts, and SLR byte distribution |
| `MicroBlazeElfSummary` | `EM_MICROBLAZE` ELF32 header, segment/section layout, categorized firmware symbols, `.text` decode coverage, and `MicroBlazeCFGBuilder` metrics |
| `BifImageSpec` | Parsed Bootgen `.bif` boot-group and `BifPartition` hierarchy with SLR counts and authentication/encryption status |
| `PetaLinuxProjectAudit` | PetaLinux `configs/` and `meta-user/` configuration, diff, network, rootfs package, and `.xsa` snapshot reconciliation summary |
| `XsaSecurityFinding` | Structured finding record with `finding_id`, `severity`, `category`, `file`, `title`, and `evidence` |

---

## See also

- [XilinxAxiDesign](xilinx-axi-bd.md)
- [XilinxBitfile](xilinx-bitfile.md)
- [XilinxLtx](xilinx-ltx.md)
