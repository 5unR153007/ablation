# 30-Second Cyber-Physical Mini-Lab

Reproduce six cross-layer hardware, PLC, FPGA, wire-protocol, and kernel-driver analyses in under one second using clean-room synthetic artifacts generated from the Python standard library.

---

## Quick Start

Run the complete six-layer verification suite from the repository root:

```bash
python3 examples/cyber-physical-mini-lab/run_mini_lab.py
```

Emit the full machine-readable verification report as JSON:

```bash
python3 examples/cyber-physical-mini-lab/run_mini_lab.py --json
```

`run_mini_lab.py` synthesizes 18 deterministic target files totaling 30.9 KiB inside an isolated temporary directory, runs every analyzer end to end, prints a six-layer correlation table with elapsed milliseconds, and exits `0` only when every cross-layer invariant passes.

---

## Individual CLI Walkthrough

Generate a persistent copy of the five target directories in `/tmp/ablation-mini-lab` to inspect each artifact interactively with the `ablation` CLI:

```bash
python3 examples/cyber-physical-mini-lab/build_synthetic_targets.py --out-dir /tmp/ablation-mini-lab
```

### 1. Closed-Loop Industrial Control: `ablation step7` and `ablation labview`

`01_ics_loop/` pairs a Siemens SIMATIC STEP 7 dBase III/IV `.zip` project archive with a National Instruments LabVIEW big-endian `RSRC` `.vi` supervisory client.

- `simatic_closed_loop.zip` contains `SYMLIST.DBF`, `SUBBLK.DBF`, `SUBBLK.DBT`, and `CONN/S7wnrfc/IPVERB.DBF` where `OB1` calls `UC FC 1` to sample `PIW 272` into `DB10` and transfer `DB20` to `PQW 10` while listening on passive ISO-on-TCP TSAP `TCP-1`.
- `ics_supervisory_loop.vi` contains zlib-compressed `DFDS` and `BDHb` heaps carrying TCP/102 RFC 1006 `COTP_CR` frames to `TCP-1` paired with Siemens S5 `FETCH` on `DB10` and `WRITE` on `DB20`.

```bash
ablation step7 /tmp/ablation-mini-lab/01_ics_loop/simatic_closed_loop.zip
ablation labview /tmp/ablation-mini-lab/01_ics_loop/ics_supervisory_loop.vi
```

![Siemens STEP 7 and NI LabVIEW closed-loop terminal cast](../../docs/assets/demos/demo-step7-labview.svg)

### 2. FPGA Silicon Debug Hub and VIO Injection: `ablation ltx`

`02_fpga_ltx/` pairs a Vivado JSON v4.0 debug-probe manifest with a minimal valid 7-series `.bit` header for `xc7k325tffg900-2`.

- Maps `AXI_DEBUG_HUB_V1` onto Versal NoC aperture `0x000003FFC0000000` running on a `40,079,679 Hz` bunch-crossing clock.
- Recovers `ILA_V3` PCIe LTSSM bus slices alongside two runtime-writable `AXIS_VIO_V1` output nets capable of asserting transceiver resets from memory-mapped userland.

```bash
ablation ltx /tmp/ablation-mini-lab/02_fpga_ltx/daq_link_top.ltx
```

![Vivado LTX debug hub and VIO signal-injection terminal cast](../../docs/assets/demos/demo-ltx-debug-hub.svg)

### 3. Four-Layer ZynqMP AXI, IP-XACT, DTBO UIO, and ARM64 Bus Mapping: `ablation aximap` and `ablation hwmap`

`03_zynqmp_aximap/` joins four distinct hardware-to-userland artifacts across a Zynq UltraScale+ design:

- `vivado_ip/zynqmp_emp_daq.bd` maps `ps8_0_axi_periph` slaves at `0xA0000000` with a 16 KiB window and `0xA00C0000` with a 64 KiB window.
- `vivado_ip/component.xml` defines IEEE 1685 IP-XACT register offsets and reset signatures including `0x656D7049`.
- `zynqmp_emp_daq.dtbo` compiles a Flattened Device Tree overlay with `0xd00dfeed` header signature and `generic-uio` nodes wired to GIC SPI 89 and SPI 108.
- `zynqmp_uio_ctrl.elf` is a 64-bit ARM64 ELF binary opening `/dev/i2c-13` with `ioctl` `I2C_SLAVE` `0x0703` for an `Si5345` synthesizer and mapping `/dev/uio0` at `0xA0000000`.

```bash
ablation aximap /tmp/ablation-mini-lab/03_zynqmp_aximap/vivado_ip \
  --dtbo /tmp/ablation-mini-lab/03_zynqmp_aximap/zynqmp_emp_daq.dtbo \
  --binary /tmp/ablation-mini-lab/03_zynqmp_aximap/zynqmp_uio_ctrl.elf
ablation hwmap /tmp/ablation-mini-lab/03_zynqmp_aximap/zynqmp_uio_ctrl.elf
```

![ZynqMP AXI, IP-XACT, DTBO UIO, and ARM64 ELF correlation terminal cast](../../docs/assets/demos/demo-aximap-uio.svg)

### 4. High-Speed DAQ Wire Race and Wupper PCIe DMA Driver Audit: `ablation daq`

`04_daq_pcap_wupper/` combines raw Ethernet packet forensics with PCIe DMA register and kernel-driver auditing:

- `hsio_fifo_race_24pkt.pcap` contains 24 EtherType `0x8765` frames from FPGA MAC `e0:dd:cc:bb:aa:00` with valid CCITT `0x1021` CRCs and an injected `77 us` pre-ACK `0xd000` FIFO flush race that shifts Stream `0x01` `op_seq` `+1` ahead of Stream `0x02`.
- `wupper_driver/` defines BAR0 64-bit physical DMA descriptor rings in `registers.yaml` alongside a Linux kernel driver exhibiting unvalidated `remap_pfn_range()` in `wupper_mmap()` and `chmod 666` permissions on `/dev/flx0`.

```bash
ablation daq /tmp/ablation-mini-lab/04_daq_pcap_wupper/hsio_fifo_race_24pkt.pcap
ablation daq /tmp/ablation-mini-lab/04_daq_pcap_wupper/wupper_driver
```

![HSIO 0x8765 77 us FIFO race and Wupper PCIe DMA driver terminal cast](../../docs/assets/demos/demo-daq-pcap-race.svg)

### 5. Four-SLR Versal XSA, MicroBlaze PLM Firmware, and PetaLinux Handoff: `ablation xsa`

`05_versal_4slr_xsa/` models a four-SLR Stacked Silicon Interconnect `xcvp1802` hardware handoff and PetaLinux `project-spec` directory:

- `project-spec/hw-description/system.xsa` packages `xsa.xml`, `sysdef.xml`, `.hwh` 64-bit NoC apertures at `0x201_0000_0000` for IPbus and `0x201_8000_0000` for AXI BRAM, `.mmi` placement pinning `RAMB36` tiles `X2Y48` and `X2Y49` in `SLR0`, a little-endian `EM_MICROBLAZE` `plm.elf` image at `0xF0200000`, and 4-SLR CDO v2.0 boot streams with `SsitSyncSlaves` synchronization barriers.
- `project-spec/configs/busybox/inetd.conf` exposes a root `telnetd -i` service flagged by `XSA-INETD-CLEARTEXT-ROOT-DAEMONS`.

```bash
ablation xsa /tmp/ablation-mini-lab/05_versal_4slr_xsa
ablation xsa /tmp/ablation-mini-lab/05_versal_4slr_xsa/project-spec/hw-description/system.xsa
```

![Versal 4-SLR XSA, MicroBlaze PLM, CDO v2.0, and PetaLinux audit terminal cast](../../docs/assets/demos/demo-xsa-versal-4slr.svg)

---

## Licensing, Clean-Room Provenance, and Non-Affiliation Notice

- All files generated by `build_synthetic_targets.py` are clean-room synthetic test vectors constructed deterministically from public format specifications using the Python 3 standard library and distributed under `GPL-3.0-or-later`.
- No proprietary vendor binaries, customer archives, or third-party experimental captures are bundled or redistributed.
- Open hardware and protocol benchmarks in this mini-lab are independent computational security research tools and are not affiliated with or endorsed by Siemens, National Instruments, AMD, Xilinx, or CERN. All findings are advisory static assessments for authorized security and reliability verification only.
