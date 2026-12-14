"""End-to-end tests for examples/cyber-physical-mini-lab and docs/assets/demos/*.svg."""

from __future__ import annotations

import importlib.util
import json
import sys
import xml.etree.ElementTree as ET
from pathlib import Path
from unittest.mock import patch

import ablation.cli as cli
from ablation.core import prose

REPO_ROOT = Path(__file__).resolve().parent.parent
MINI_LAB_DIR = REPO_ROOT / "examples" / "cyber-physical-mini-lab"
DEMOS_DIR = REPO_ROOT / "docs" / "assets" / "demos"

EXPECTED_DEMO_SVGS = (
    "demo-step7-labview.svg",
    "demo-ltx-debug-hub.svg",
    "demo-aximap-uio.svg",
    "demo-daq-pcap-race.svg",
    "demo-xsa-versal-4slr.svg",
)


def _load_mini_lab_module(module_filename: str):
    script_path = MINI_LAB_DIR / module_filename
    spec = importlib.util.spec_from_file_location(script_path.stem, script_path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    if str(MINI_LAB_DIR) not in sys.path:
        sys.path.insert(0, str(MINI_LAB_DIR))
    spec.loader.exec_module(mod)
    return mod


def test_build_synthetic_targets_deterministic_and_compact(tmp_path: Path, capsys):
    builder = _load_mini_lab_module("build_synthetic_targets.py")

    dir_a = tmp_path / "run_a"
    dir_b = tmp_path / "run_b"
    man_a = builder.build_all_synthetic_targets(dir_a)
    man_b = builder.build_all_synthetic_targets(dir_b)

    assert man_a["total_files"] == 18
    assert 0 < man_a["total_bytes"] < 150 * 1024
    assert man_a["files"] == man_b["files"]

    rc = builder.main(["--out-dir", str(tmp_path / "cli_out"), "--json"])
    assert rc == 0
    cli_manifest = json.loads(capsys.readouterr().out)
    assert cli_manifest["files"] == man_a["files"]


def test_run_mini_lab_table_and_json_modes(tmp_path: Path, capsys):
    runner = _load_mini_lab_module("run_mini_lab.py")

    rc_table = runner.main([])
    assert rc_table == 0
    table_out = capsys.readouterr().out
    assert "ALL 6 CYBER-PHYSICAL LAYERS VERIFIED" in table_out
    assert "\u2014" not in table_out

    rc_json = runner.main(["--out-dir", str(tmp_path / "persisted"), "--json"])
    assert rc_json == 0
    report = json.loads(capsys.readouterr().out)
    assert report["all_passed"] is True
    assert report["clean_room_synthetic"] is True
    assert report["total_bytes"] < 150 * 1024
    assert report["total_elapsed_ms"] < 3000.0
    assert len(report["layers"]) == 6
    assert all(layer["passed"] is True for layer in report["layers"])
    assert report["constitutional"] == {
        "advisory_only": True,
        "clinical_action_authorized": False,
        "cure_claim": False,
        "wet_lab_validation_required": True,
        "sentience_claimed": False,
        "zoe_clone_claimed": False,
        "l5_agi_qualified": False,
    }


def test_all_six_cli_subcommands_on_mini_lab_targets(tmp_path: Path, capsys):
    builder = _load_mini_lab_module("build_synthetic_targets.py")
    manifest = builder.build_all_synthetic_targets(tmp_path / "targets")
    targets = manifest["targets"]

    # 1. ablation step7
    with patch.object(sys, "argv", ["ablation", "step7", targets["01_ics_loop"]["step7_zip"], "--json"]):
        cli.main()
    step7_data = json.loads(capsys.readouterr().out)
    assert step7_data["metadata"]["block_count"] == 2
    assert any(c["local_tsap_ascii"] == "TCP-1" for c in step7_data["connections"])

    # 2. ablation labview
    with patch.object(sys, "argv", ["ablation", "labview", targets["01_ics_loop"]["labview_vi"], "--json"]):
        cli.main()
    lv_data = json.loads(capsys.readouterr().out)
    assert lv_data["summary_counts"]["standalone_vis"] == 1
    ops = {
        (f["operation"], f["target"])
        for f in lv_data["protocol_frames"]
        if f["protocol"] == "RFC1006_SIEMENS_FETCH_WRITE"
    }
    assert {("FETCH", "DB10"), ("WRITE", "DB20")} <= ops

    # 3. ablation ltx
    with patch.object(sys, "argv", ["ablation", "ltx", targets["02_fpga_ltx"]["ltx"], "--json"]):
        cli.main()
    ltx_data = json.loads(capsys.readouterr().out)
    assert ltx_data["version"] == 4
    assert ltx_data["paired_image"]["part_name"] == "xc7k325tffg900-2"

    # 4. ablation aximap (+ ablation hwmap)
    with patch.object(
        sys,
        "argv",
        [
            "ablation",
            "aximap",
            targets["03_zynqmp_aximap"]["vivado_dir"],
            "--dtbo",
            targets["03_zynqmp_aximap"]["dtbo"],
            "--binary",
            targets["03_zynqmp_aximap"]["arm64_elf"],
            "--json",
        ],
    ):
        cli.main()
    axi_data = json.loads(capsys.readouterr().out)
    assert axi_data["segment_count"] == 2
    assert len(axi_data["dtbo_correlation"]["matches"]) == 2

    with patch.object(sys, "argv", ["ablation", "hwmap", targets["03_zynqmp_aximap"]["arm64_elf"], "--json"]):
        cli.main()
    hw_data = json.loads(capsys.readouterr().out)
    assert {"/dev/uio0", "/dev/i2c-13"} <= {d["device_path"] for d in hw_data["devices"]}

    # 5. ablation daq (both PCAP and Wupper driver tree)
    with patch.object(sys, "argv", ["ablation", "daq", targets["04_daq_pcap_wupper"]["pcap"], "--json"]):
        cli.main()
    pcap_data = json.loads(capsys.readouterr().out)
    assert pcap_data["total_packets"] == 24
    assert {"UNSOLICITED_PRE_ACK_DATA", "STREAM_SEQ_DESYNC"} <= {a["kind"] for a in pcap_data["anomalies"]}

    with patch.object(sys, "argv", ["ablation", "daq", targets["04_daq_pcap_wupper"]["wupper_dir"], "--json"]):
        cli.main()
    wupper_data = json.loads(capsys.readouterr().out)
    assert {"DAQ-DRV-ARBITRARY-PHYS-MMAP", "DAQ-DEV-WORLD-WRITABLE-DMA"} <= {
        f["finding_id"] for f in wupper_data["findings"]
    }

    # 6. ablation xsa
    with patch.object(sys, "argv", ["ablation", "xsa", targets["05_versal_4slr_xsa"]["target_dir"], "--json"]):
        cli.main()
    xsa_data = json.loads(capsys.readouterr().out)
    assert xsa_data["metadata"]["slr_count"] == 4
    assert "XSA-INETD-CLEARTEXT-ROOT-DAEMONS" in {f["finding_id"] for f in xsa_data["findings"]}


def test_pure_svg_terminal_demos_and_prose_hygiene():
    for name in EXPECTED_DEMO_SVGS:
        svg_path = DEMOS_DIR / name
        assert svg_path.is_file(), f"Missing SVG demo: {svg_path}"
        raw = svg_path.read_text(encoding="utf-8")
        assert "\u2014" not in raw
        assert "&mdash;" not in raw.lower()
        assert "&#8212;" not in raw
        root = ET.fromstring(raw)
        assert root.tag == "{http://www.w3.org/2000/svg}svg"
        has_animate = False
        for elem in root.iter():
            local_tag = elem.tag.split("}", 1)[-1].lower()
            assert local_tag not in {"style", "script", "foreignobject"}, f"Forbidden tag <{local_tag}> in {name}"
            if local_tag == "animate":
                has_animate = True
            for attr_k, attr_v in elem.attrib.items():
                ak = attr_k.split("}", 1)[-1].lower()
                assert ak != "style", f"Inline style attribute in {name}"
                assert not ak.startswith("on"), f"Event handler {ak} in {name}"
                assert "http://" not in attr_v and "https://" not in attr_v, f"External ref {attr_v} in {name}"
        assert has_animate is True

    mini_readme = MINI_LAB_DIR / "README.md"
    assert prose.check_file(str(mini_readme)) == []
