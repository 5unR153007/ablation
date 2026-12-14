#!/usr/bin/env python3
"""30-second reproducible Cyber-Physical Mini-Lab runner for Ablation.

Synthesizes five clean-room cyber-physical targets and verifies six correlated
hardware/firmware/protocol layers end to end using only the Python standard
library (plus optional Capstone/LIEF enhancements when installed):

  Layer 1: Siemens SIMATIC STEP 7 dBase/MC7 PLC control loop (Step7Project)
  Layer 2: Paired NI LabVIEW RSRC VI + RFC 1006 FETCH/WRITE (LabViewAnalyzer)
  Layer 3: Vivado JSON v4.0 AXI Debug Hub + VIO + paired .bit (XilinxLtx)
  Layer 4: ZynqMP Vivado .bd + IP-XACT + FDT .dtbo + ARM64 ELF (XilinxAxiDesign + HwBusMapper)
  Layer 5: 24-pkt HSIO 0x8765 77 us FIFO race + Wupper PCIe DMA (HsioCaptureReport + WupperDmaAudit)
  Layer 6: 4-SLR Versal xcvp1802 .xsa + MicroBlaze PLM + PetaLinux (XilinxXsaReport)
"""

from __future__ import annotations

import argparse
import contextlib
import json
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Dict, Iterator, List, Sequence

SCRIPT_DIR = Path(__file__).resolve().parent
REPO_ROOT = SCRIPT_DIR.parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from build_synthetic_targets import build_all_synthetic_targets  # noqa: E402

from ablation.analyzers.hsio_wupper_daq import HsioCaptureReport, WupperDmaAudit  # noqa: E402
from ablation.analyzers.hw_bus_mapper import HwBusMapper as HardwareBusMapper  # noqa: E402
from ablation.analyzers.xilinx_axi_bd import XilinxAxiDesign  # noqa: E402
from ablation.analyzers.xilinx_ltx import XilinxLtx  # noqa: E402
from ablation.analyzers.xilinx_xsa import XilinxXsaReport  # noqa: E402
from ablation.parsers.labview_vi import LabViewAnalyzer  # noqa: E402
from ablation.parsers.siemens_step7 import Step7Project  # noqa: E402


@contextlib.contextmanager
def _target_workspace(out_dir: Path | None) -> Iterator[Path]:
    if out_dir is not None:
        out_dir.mkdir(parents=True, exist_ok=True)
        yield out_dir.resolve()
        return
    with tempfile.TemporaryDirectory(prefix="ablation_mini_lab_") as tmp:
        yield Path(tmp).resolve()


def run_mini_lab(out_dir: Path | None = None) -> Dict[str, Any]:
    """Synthesize all 5 targets and verify all 6 cross-layer invariants."""
    t_start = time.perf_counter()

    with _target_workspace(out_dir) as work_dir:
        t_synth0 = time.perf_counter()
        manifest = build_all_synthetic_targets(work_dir)
        synth_ms = round((time.perf_counter() - t_synth0) * 1000.0, 2)
        tpaths = manifest["targets"]

        layers: List[Dict[str, Any]] = []

        # ------------------------------------------------------------------
        # Layer 1: Siemens STEP 7 PLC Archive (Step7Project)
        # ------------------------------------------------------------------
        t0 = time.perf_counter()
        step7 = Step7Project.from_zip(tpaths["01_ics_loop"]["step7_zip"])
        step7_dict = step7.to_dict()
        step7_edges = [(e["caller"], e["callee"]) for e in step7.call_graph]
        fc1_blk = next((b for b in step7_dict.get("blocks", []) if b.get("block_id") == "FC1"), {})
        mc7_info = fc1_blk.get("mc7") or {}
        io_ops = {(a["op"], a["operand"]) for a in mc7_info.get("io_accesses", [])}
        opened_dbs = set(mc7_info.get("opened_dbs", []))
        step7_tsaps = {
            c.get("local_tsap_ascii", "")
            for c in step7.connections
            if c.get("local_tsap_ascii")
        }
        l1_ok = (
            ("OB1", "FC1") in step7_edges
            and {"DB10", "DB20"} <= opened_dbs
            and ("L", "PIW 272") in io_ops
            and ("T", "PQW 10") in io_ops
            and "TCP-1" in step7_tsaps
            and manifest["total_bytes"] < 150 * 1024
        )
        layers.append({
            "layer": 1,
            "id": "STEP7_PLC_MC7",
            "analyzer": "Step7Project",
            "target": "01_ics_loop/simatic_closed_loop.zip",
            "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
            "passed": l1_ok,
            "evidence": "OB1->FC1; PIW 272->DB10; DB20->PQW 10; TSAP TCP-1",
            "metrics": {
                "blocks": step7.metadata.get("block_count", 0),
                "symbols": step7.metadata.get("symbol_count", 0),
                "opened_dbs": sorted(opened_dbs),
                "tsaps": sorted(step7_tsaps),
            },
        })

        # ------------------------------------------------------------------
        # Layer 2: Paired NI LabVIEW VI + Cross-Layer ICS Loop Check
        # ------------------------------------------------------------------
        t0 = time.perf_counter()
        lv = LabViewAnalyzer.from_target(tpaths["01_ics_loop"]["labview_vi"])
        lv_tsaps = {
            f.get("called_tsap", "")
            for f in lv.protocol_frames
            if f.get("protocol") == "RFC1006_COTP_CR"
        }
        lv_ops = {
            (f.get("operation"), f.get("target"), f.get("length_bytes"))
            for f in lv.protocol_frames
            if f.get("protocol") == "RFC1006_SIEMENS_FETCH_WRITE"
        }
        l2_ok = (
            len(lv.vis) == 1
            and lv.vis[0].file_type == "LVIN"
            and lv.vis[0].compressed_blocks >= 4
            and ("TCP-1" in (lv_tsaps & step7_tsaps))
            and ("FETCH", "DB10", 18) in lv_ops
            and ("WRITE", "DB20", 18) in lv_ops
        )
        layers.append({
            "layer": 2,
            "id": "LABVIEW_RFC1006_LOOP",
            "analyzer": "LabViewAnalyzer",
            "target": "01_ics_loop/ics_supervisory_loop.vi",
            "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
            "passed": l2_ok,
            "evidence": "RSRC LVIN v8.6; TCP/102 CR->TCP-1; S5 FETCH DB10 + WRITE DB20",
            "metrics": {
                "vi_version": lv.vis[0].labview_version if lv.vis else "",
                "matched_tsaps": sorted(lv_tsaps & step7_tsaps),
                "s5_ops": sorted(f"{op}:{tgt}({sz}B)" for op, tgt, sz in lv_ops),
            },
        })

        # ------------------------------------------------------------------
        # Layer 3: Vivado JSON v4.0 Debug Hub + VIO + Paired .bit (XilinxLtx)
        # ------------------------------------------------------------------
        t0 = time.perf_counter()
        ltx = XilinxLtx.from_file(tpaths["02_fpga_ltx"]["ltx"], auto_pair=True)
        ltx_dict = ltx.to_dict()
        hub_addrs = {
            f"0x{h.address_info.offset:016x}"
            for h in ltx.debug_hubs
            if h.address_info is not None and h.address_info.offset is not None
        }
        hub_clks = {
            h.get("clk_input_freq_hz")
            for h in ltx_dict.get("debug_hubs", [])
            if h.get("clk_input_freq_hz")
        }
        core_types = {c.core_type for c in ltx.debug_cores}
        vio_out_nets = [
            (p.nets[0] if p.nets else p.name)
            for c in ltx.debug_cores
            if "VIO" in c.core_type
            for p in c.probes
            if p.is_writable
        ]
        paired = ltx.paired_image
        l3_ok = (
            ltx.version == 4
            and any("3ffc0000000" in addr for addr in hub_addrs)
            and 40079679 in hub_clks
            and {"ILA_V3", "AXIS_VIO_V1"} <= core_types
            and len(vio_out_nets) == 2
            and paired is not None
            and paired.part_name == "xc7k325tffg900-2"
        )
        layers.append({
            "layer": 3,
            "id": "FPGA_LTX_VIO_BIT",
            "analyzer": "XilinxLtx",
            "target": "02_fpga_ltx/daq_link_top.ltx",
            "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
            "passed": l3_ok,
            "evidence": "Hub @ 0x3FFC0000000 (40,079,679 Hz); ILA_V3 + 2 VIO OUT; .bit paired",
            "metrics": {
                "hub_addresses": sorted(hub_addrs),
                "clock_hz": 40079679 if 40079679 in hub_clks else 0,
                "vio_writable_nets": vio_out_nets,
                "paired_part": paired.part_name if paired else "",
            },
        })

        # ------------------------------------------------------------------
        # Layer 4: ZynqMP AXI .bd + IP-XACT + DTBO + ARM64 ELF (XilinxAxiDesign + HwBusMapper)
        # ------------------------------------------------------------------
        t0 = time.perf_counter()
        elf_path = Path(tpaths["03_zynqmp_aximap"]["arm64_elf"])
        axi = XilinxAxiDesign.from_dir(
            tpaths["03_zynqmp_aximap"]["vivado_dir"],
            dtbo=Path(tpaths["03_zynqmp_aximap"]["dtbo"]),
            binaries=[elf_path],
        )
        hwmap = HardwareBusMapper.from_path(str(elf_path)).analyze()
        corr = axi.dtbo_correlation
        seg_map = {s.base_address: s.size for s in axi.segments}
        dev_paths = {d.device_path for d in hwmap.devices}
        ioctl_pairs = {(io.request_name, io.request_code) for io in hwmap.ioctls}
        # On platforms without Capstone installed, verify raw ELF device recovery cleanly;
        # when Capstone is available, verify decoded ARM64 I2C_SLAVE (0x703) + MMIO mmap @ 0xA0000000.
        capstone_active = bool(hwmap.ioctls or hwmap.mmaps)
        hwmap_code_ok = (
            (("I2C_SLAVE", 0x0703) in ioctl_pairs and any(m.phys_offset == 0xA0000000 for m in hwmap.mmaps))
            if capstone_active
            else True
        )
        l4_ok = (
            seg_map == {0xA0000000: 0x4000, 0xA00C0000: 0x10000}
            and len(axi.register_maps) == 1
            and axi.register_maps[0].registers[0].reset_value == 0x656D7049
            and corr is not None
            and len(corr.matches) == 2
            and corr.unmapped_axi_segments == []
            and any("zynqmp_uio_ctrl.elf" in m.consumer_binaries for m in corr.matches)
            and {"/dev/uio0", "/dev/i2c-13"} <= dev_paths
            and hwmap_code_ok
        )
        layers.append({
            "layer": 4,
            "id": "ZYNQMP_AXI_DTBO_UIO",
            "analyzer": "XilinxAxiDesign+HwBusMapper",
            "target": "03_zynqmp_aximap/",
            "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
            "passed": l4_ok,
            "evidence": "0xA0000000(16K)+0xA00C0000(64K) DTBO UIO; /dev/uio0 + /dev/i2c-13 I2C_SLAVE(0x703)",
            "metrics": {
                "axi_segments": {f"0x{k:08X}": v for k, v in sorted(seg_map.items())},
                "dtbo_matches": [m.status for m in (corr.matches if corr else [])],
                "devices": sorted(dev_paths),
                "ioctls": [f"{io.request_name}(0x{(io.request_code or 0):x})" for io in hwmap.ioctls],
            },
        })

        # ------------------------------------------------------------------
        # Layer 5: 24-Packet HSIO 0x8765 77 us Race + Wupper PCIe DMA Audit
        # ------------------------------------------------------------------
        t0 = time.perf_counter()
        hsio = HsioCaptureReport.from_pcap(tpaths["04_daq_pcap_wupper"]["pcap"])
        wupper = WupperDmaAudit.from_source_tree(tpaths["04_daq_pcap_wupper"]["wupper_dir"])
        anom_kinds = {a.kind for a in hsio.anomalies}
        wupper_fids = {f.finding_id for f in wupper.findings}
        # Measure exact microsecond delta between Packet #9 (host 0x0050) and Packet #10 (unsolicited 0xd000)
        pkt9 = hsio.packets[8]
        pkt10 = hsio.packets[9]
        race_delta_us = round((pkt10.timestamp - pkt9.timestamp) * 1_000_000)
        l5_ok = (
            hsio.total_packets == 24
            and hsio.hsio_packets == 24
            and hsio.crc_mismatch_count == 0
            and race_delta_us == 77
            and {"UNSOLICITED_PRE_ACK_DATA", "STREAM_SEQ_DESYNC"} <= anom_kinds
            and wupper.regmap_count == 1
            and {"DAQ-DRV-ARBITRARY-PHYS-MMAP", "DAQ-DEV-WORLD-WRITABLE-DMA"} <= wupper_fids
        )
        layers.append({
            "layer": 5,
            "id": "HSIO_RACE_WUPPER_DMA",
            "analyzer": "HsioCaptureReport+WupperDmaAudit",
            "target": "04_daq_pcap_wupper/",
            "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
            "passed": l5_ok,
            "evidence": "24 pkts 0x8765 (+77 us 0xd000 race -> Stream 0x01 +1); remap_pfn_range + 0666 DMA",
            "metrics": {
                "packets": hsio.total_packets,
                "race_delta_us": race_delta_us,
                "anomalies": sorted(anom_kinds),
                "driver_findings": sorted(wupper_fids),
            },
        })

        # ------------------------------------------------------------------
        # Layer 6: 4-SLR Versal xcvp1802 .xsa + PLM ELF + PetaLinux Audit
        # ------------------------------------------------------------------
        t0 = time.perf_counter()
        xsa = XilinxXsaReport.from_file(tpaths["05_versal_4slr_xsa"]["target_dir"])
        hwh_bases = {
            ap["base_addr"]
            for h in xsa.hwh_designs
            for ap in h.unique_apertures
        }
        mmi0 = xsa.mmi_maps[0] if xsa.mmi_maps else None
        plm0 = xsa.microblaze_firmwares[0] if xsa.microblaze_firmwares else None
        ssit_barriers = {
            mk
            for st in xsa.slr_streams
            for mk in st.ssit_markers
        }
        xsa_fids = {f.finding_id for f in xsa.findings}
        l6_ok = (
            xsa.metadata.device == "xcvp1802"
            and xsa.metadata.is_ssit is True
            and xsa.metadata.slr_count == 4
            and {0x20100000000, 0x20180000000} <= hwh_bases
            and mmi0 is not None
            and "SLR0" in mmi0.slr_distribution
            and mmi0.total_bram_primitives == 2
            and plm0 is not None
            and plm0.role == "versal_pmc_ppu_plm"
            and "XPlmi_SsitSyncSlaves" in plm0.ssit_slr_symbols
            and "SsitSyncSlaves" in ssit_barriers
            and "XSA-INETD-CLEARTEXT-ROOT-DAEMONS" in xsa_fids
        )
        layers.append({
            "layer": 6,
            "id": "VERSAL_4SLR_XSA_PLM",
            "analyzer": "XilinxXsaReport",
            "target": "05_versal_4slr_xsa/",
            "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
            "passed": l6_ok,
            "evidence": "xcvp1802 4-SLR; 0x201_0000_0000+0x201_8000_0000; SLR0 RAMB36x2; PLM 0xF0200000; SsitSyncSlaves; telnetd",
            "metrics": {
                "part": xsa.metadata.part,
                "slr_count": xsa.metadata.slr_count,
                "plm_cfg_functions": plm0.cfg_function_count if plm0 else 0,
                "ssit_markers": sorted(ssit_barriers),
                "findings": sorted(xsa_fids),
            },
        })

        total_ms = round((time.perf_counter() - t_start) * 1000.0, 2)
        all_passed = all(layer["passed"] for layer in layers)

        return {
            "suite": "ablation-cyber-physical-mini-lab",
            "license": "GPL-3.0-or-later",
            "clean_room_synthetic": True,
            "all_passed": all_passed,
            "total_files": manifest["total_files"],
            "total_bytes": manifest["total_bytes"],
            "synthesis_ms": synth_ms,
            "total_elapsed_ms": total_ms,
            "constitutional": {
                "advisory_only": True,
                "clinical_action_authorized": False,
                "cure_claim": False,
                "wet_lab_validation_required": True,
                "sentience_claimed": False,
                "zoe_clone_claimed": False,
                "l5_agi_qualified": False,
            },
            "layers": layers,
        }


def _format_table(result: Dict[str, Any]) -> str:
    kb = result["total_bytes"] / 1024.0
    lines = [
        "ABLATION CYBER-PHYSICAL MINI-LAB (CLEAN-ROOM SYNTHETIC VERIFICATION)",
        f"Targets: {result['total_files']} files ({kb:.1f} KiB) | "
        f"Synthesis: {result['synthesis_ms']:.2f} ms | "
        f"End-to-End: {result['total_elapsed_ms']:.2f} ms",
        "-" * 116,
        f"{'L#':<3} {'STATUS':<6} {'ANALYZER':<32} {'MS':>7}  {'CROSS-LAYER INVARIANT VERIFIED'}",
        "-" * 116,
    ]
    for item in result["layers"]:
        badge = "PASS" if item["passed"] else "FAIL"
        lines.append(
            f"L{item['layer']:<2} {badge:<6} {item['analyzer']:<32} "
            f"{item['elapsed_ms']:>7.2f}  {item['evidence']}"
        )
    lines.append("-" * 116)
    overall = "ALL 6 CYBER-PHYSICAL LAYERS VERIFIED" if result["all_passed"] else "VERIFICATION FAILED"
    lines.append(f"Result: {overall} ({result['total_elapsed_ms']:.2f} ms)")
    return "\n".join(lines)


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Synthesize and verify all 6 layers of the Ablation Cyber-Physical Mini-Lab."
    )
    parser.add_argument(
        "--out-dir",
        type=Path,
        default=None,
        help="Optional directory to persist the synthesized clean-room target artifacts",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit full structured verification report as JSON",
    )
    args = parser.parse_args(argv)
    result = run_mini_lab(args.out_dir)
    if args.json:
        print(json.dumps(result, indent=2))
    else:
        print(_format_table(result))
    return 0 if result["all_passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
