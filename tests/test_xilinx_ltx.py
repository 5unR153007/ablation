"""Tests for XilinxLtx (Vivado JSON/XML .ltx and ISE ChipScope .cdc analyzer)."""

from __future__ import annotations

import json
import struct
import pytest

from ablation.analyzers.versal_pdi import (
    CDO_CMD_MARKER,
    CDO_MAGIC,
    CDO_MOD_GENERIC,
    PDI_IHT_IDENT,
    PDI_SYNC_WORD_0,
    PDI_SYNC_WORD_1,
    PDI_SYNC_WORD_2,
    PDI_SYNC_WORD_3,
    PDI_SYNC_WORD_4,
    VersalPdi,
)
from ablation.analyzers.xilinx_bitfile import XilinxBitfile
from ablation.analyzers.xilinx_ltx import (
    LtxDirectoryReport,
    XilinxLtx,
    XilinxLtxError,
    coalesce_bit_nets,
    normalize_rtl_signal,
)


def _u32le(val: int) -> bytes:
    return struct.pack("<I", val)


def _build_synthetic_bit(
    design: str = "felix_top;COMPRESS=FALSE;UserID=0XFFFFFFFF;Version=2023.2",
    part: str = "xc7k325tffg900-2",
    date_s: str = "2024/03/21",
    time_s: str = "14:00:21",
    idcode: int = 0x03651093,
) -> bytes:
    preamble = bytes([0x00, 0x09, 0x0F, 0xF0, 0x0F, 0xF0, 0x0F, 0xF0, 0x0F, 0xF0, 0x00, 0x00, 0x01])
    out = bytearray(preamble)
    for tag, text in (("a", design), ("b", part), ("c", date_s), ("d", time_s)):
        raw = text.encode("ascii") + b"\x00"
        out.append(ord(tag))
        out.extend(struct.pack(">H", len(raw)))
        out.extend(raw)
    payload = (
        b"\xff\xff\xff\xff"
        + bytes.fromhex("aa995566")
        + struct.pack(">II", 0x20000000, 0x20000000)
        + struct.pack(">II", 0x30018001, idcode)
        + struct.pack(">II", 0x20000000, 0x20000000)
    )
    out.append(ord("e"))
    out.extend(struct.pack(">I", len(payload)))
    out.extend(payload)
    return bytes(out)


def _make_marker_cmd(marker_id: int, text: str) -> list[int]:
    raw = text.encode("ascii") + b"\x00"
    pad_len = (4 - (len(raw) % 4)) % 4
    raw += b"\x00" * pad_len
    words = [marker_id] + [
        struct.unpack_from("<I", raw, off)[0] for off in range(0, len(raw), 4)
    ]
    hdr = (len(words) << 16) | (CDO_MOD_GENERIC << 8) | CDO_CMD_MARKER
    return [hdr] + words


def _build_synthetic_versal_pdi() -> bytes:
    boot_sync = b"".join(
        _u32le(w)
        for w in (
            PDI_SYNC_WORD_0,
            PDI_SYNC_WORD_1,
            PDI_SYNC_WORD_2,
            PDI_SYNC_WORD_3,
            PDI_SYNC_WORD_4,
            PDI_IHT_IDENT,
        )
    )
    payload_words: list[int] = []
    for txt in (
        "PMC_METADATA",
        "Xilinx ASCII NPI Deviceimage",
        "transceiver_versal_interlaken_exdes_vio",
        "versalpremium",
        "xcvp1552-vsva3340-2MP-e-S",
    ):
        payload_words.extend(_make_marker_cmd(1, txt))

    prefix = 0
    length_w = len(payload_words)
    magic_u32 = struct.unpack("<I", CDO_MAGIC)[0]
    checksum = (~(prefix + magic_u32 + 0x00000200 + length_w)) & 0xFFFFFFFF
    cdo = (
        _u32le(prefix)
        + CDO_MAGIC
        + _u32le(0x00000200)
        + _u32le(length_w)
        + _u32le(checksum)
        + b"".join(_u32le(w) for w in payload_words)
    )
    return boot_sync + (b"\x00" * 64) + cdo


SAMPLE_JSON_JTAG_LTX = {
    "ltx_root": {
        "version": 4,
        "minor": 0,
        "ltx_data": [
            {
                "name": "EDA_PROBESET",
                "active": True,
                "debug_cores": [
                    {
                        "type": "XSDB_V3",
                        "name": "dbg_hub",
                        "spec": "labtools_xsdbm_v3",
                        "clk_input_freq_hz": "40079679",
                    },
                    {
                        "type": "ILA_V3",
                        "name": "u_ila_lpgbt",
                        "spec": "labtools_ila_v6",
                        "core_location": {
                            "user_chain": 1,
                            "slave_index": 0,
                            "bscan_switch_index": 0,
                        },
                        "uuid": "23e7d65a79bc59f7bc47406c1714dfae",
                        "pins": [
                            {
                                "name": "probe0",
                                "id": 0,
                                "type": "DATA_TRIGGER",
                                "direction": "IN",
                                "isVector": True,
                                "leftIndex": 0,
                                "rightIndex": 5,
                                "portIndex": 0,
                                "nets": [
                                    {
                                        "name": "g_endpoints[0].pcie0/ep0/cfg_ltssm_state_reg0",
                                        "isBus": True,
                                        "subnets": [
                                            {"name": f"g_endpoints[0].pcie0/ep0/cfg_ltssm_state_reg0[{b}]"}
                                            for b in range(5, -1, -1)
                                        ],
                                    }
                                ],
                            },
                            {
                                "name": "probe1",
                                "id": 1,
                                "type": "DATA_TRIGGER",
                                "direction": "IN",
                                "isVector": True,
                                "leftIndex": 0,
                                "rightIndex": 3,
                                "portIndex": 1,
                                "nets": [
                                    {
                                        "name": "g_lpgbt/decoder8b10b0/err_cnt",
                                        "isBus": True,
                                        "subnets": [
                                            {"name": "<const0>"},
                                            {"name": "<const0>"},
                                            {"name": "g_lpgbt/decoder8b10b0/disperr_cnt[1]"},
                                            {"name": "g_lpgbt/decoder8b10b0/disperr_cnt[0]"},
                                        ],
                                    }
                                ],
                            },
                        ],
                    },
                ],
            }
        ],
    }
}


SAMPLE_JSON_VERSAL_LTX = {
    "ltx_root": {
        "version": 4,
        "minor": 0,
        "ltx_data": [
            {
                "name": "EDA_PROBESET",
                "active": True,
                "debug_cores": [
                    {
                        "type": "AXI_DEBUG_HUB_V1",
                        "name": "axi_dbg_hub",
                        "spec": "axi_dbg_hub_v2_0",
                        "ipName": "axi_dbg_hub",
                        "address_info": {
                            "offset": "0x000003FFC0000000",
                            "range": "0x0000000000200000",
                        },
                        "available_addresses": [
                            {
                                "master": "design_0_i/cips_0/PMC_NOC_AXI_0",
                                "vlnv": "xilinx.com:ip:versal_cips:3.4",
                                "offset": "0x000003FFC0000000",
                                "range": "0x0000000000200000",
                            }
                        ],
                        "uuid": "B9D1F8486D8A558EB272313CA4912C24",
                    },
                    {
                        "type": "AXIS_VIO_V1",
                        "name": "axis_vio_intf_0_inst",
                        "spec": "axis_vio_v1_0",
                        "ipName": "axis_vio",
                        "master": "axi_dbg_hub",
                        "uuid": "C5EC73C5B8F95E16A5959EB889B439D3",
                        "pins": [
                            {
                                "name": "probe_in0",
                                "id": 0,
                                "type": "DATA",
                                "direction": "IN",
                                "isVector": False,
                                "leftIndex": 0,
                                "rightIndex": 0,
                                "portIndex": 0,
                                "nets": [{"name": "INTF0_link_status_out", "isBus": False}],
                            },
                            {
                                "name": "probe_out0",
                                "id": 1,
                                "type": "DATA",
                                "direction": "OUT",
                                "isVector": False,
                                "leftIndex": 0,
                                "rightIndex": 0,
                                "portIndex": 0,
                                "nets": [{"name": "gtwiz_INTF0_rst_all_in", "isBus": False}],
                            },
                        ],
                    },
                    {
                        "type": "AXIS_ILA_V1",
                        "name": "exdes_inst/link_tx_inst/Uila",
                        "spec": "axis_ila_v1_3",
                        "ipName": "axis_ila",
                        "master": "axi_dbg_hub",
                        "uuid": "11223344556677889900AABBCCDDEEFF",
                        "pins": [
                            {
                                "name": "probe0",
                                "id": 2,
                                "type": "DATA_TRIGGER",
                                "direction": "IN",
                                "isVector": True,
                                "leftIndex": 0,
                                "rightIndex": 7,
                                "portIndex": 0,
                                "nets": [
                                    {
                                        "name": "exdes_inst/interlaken_tx/d_o",
                                        "isBus": True,
                                        "subnets": [
                                            {"name": f"exdes_inst/interlaken_tx/d_o[{b}]"}
                                            for b in range(7, -1, -1)
                                        ],
                                    }
                                ],
                            }
                        ],
                    },
                ],
            }
        ],
    }
}


SAMPLE_XML_LTX = """<?xml version="1.0" encoding="UTF-8"?>
<probeData version="2" minor="2">
  <probeset name="EDA_PROBESET" active="true">
    <probe type="ila" busType="bus" source="netlist" spec="ILA_V2_RT">
      <probeOptions Id="DebugProbeParams">
        <Option Id="BSCAN_SWITCH_INDEX" value="0"/>
        <Option Id="CORE_LOCATION" value="1:0"/>
        <Option Id="CORE_UUID" value="00000000000000000000000000000000"/>
        <Option Id="HUB_CLK_INPUT_FREQ_HZ" value="80003199"/>
        <Option Id="HW_ILA" value="u_ila_0"/>
        <Option Id="PROBE_PORT" value="0"/>
        <Option Id="PROBE_PORT_BITS" value="0"/>
        <Option Id="PROBE_PORT_BIT_COUNT" value="4"/>
      </probeOptions>
      <nets>
        <net name="g_gbts_build.Udiogrpgbt/Ugbtsctop/tx_inst/hdlc_state[3]"/>
        <net name="g_gbts_build.Udiogrpgbt/Ugbtsctop/tx_inst/hdlc_state[2]"/>
        <net name="g_gbts_build.Udiogrpgbt/Ugbtsctop/tx_inst/hdlc_state[1]"/>
        <net name="g_gbts_build.Udiogrpgbt/Ugbtsctop/tx_inst/hdlc_state[0]"/>
      </nets>
    </probe>
    <probe type="vio_output" busType="net" source="netlist" spec="VIO_V1_RT">
      <probeOptions Id="DebugProbeParams">
        <Option Id="CORE_LOCATION" value="1:1"/>
        <Option Id="HUB_CLK_INPUT_FREQ_HZ" value="80003199"/>
        <Option Id="HW_VIO" value="u_vio_ctrl"/>
        <Option Id="PROBE_PORT" value="0"/>
        <Option Id="PROBE_PORT_BITS" value="0"/>
        <Option Id="PROBE_PORT_BIT_COUNT" value="1"/>
      </probeOptions>
      <nets>
        <net name="g_itsdaq_ctrl/force_soft_rst"/>
      </nets>
    </probe>
  </probeset>
</probeData>
"""


SAMPLE_CDC_INSERTER = """#ChipScope Core Inserter Project File Version 3.0
Project.icon.boundaryScanChain=1
Project.device.deviceFamily=21
Project.unit.dimension=2
Project.unit<0>.type=ilapro
Project.unit<0>.clockChannel=clk125
Project.unit<0>.dataDepth=1024
Project.unit<0>.dataEqualsTrigger=true
Project.unit<0>.dataChannel<0>=Unettop g_gmii.g2.Uethloop rx_axis_fifo_tdata<0>
Project.unit<0>.dataChannel<1>=Unettop g_gmii.g2.Uethloop rx_axis_fifo_tdata<1>
Project.unit<0>.dataChannel<2>=Unettop g_gmii.g2.Uethloop rx_axis_fifo_tdata<2>
Project.unit<0>.dataChannel<3>=Unettop g_gmii.g2.Uethloop rx_axis_fifo_tdata<3>
Project.unit<0>.dataChannel<4>=Unettop g_gmii.g2.Uethloop rgmii_rxc
Project.unit<1>.type=viopro
Project.unit<1>.syncOutput<0>=Unettop g_gmii.g2.Uethloop force_link_rst
"""


SAMPLE_CDC_SIGEXPORT = """#ChipScope Pro Analyzer Signal Export File Version 1.0
SignalExport.type=ila
SignalExport.clockChannel=ttc_clk40
SignalExport.data<0>=top/ttc_dec/bcr_pulse
SignalExport.data<1>=top/ttc_dec/l1a_cnt<0>
SignalExport.data<2>=top/ttc_dec/l1a_cnt<1>
SignalExport.syncOutput<0>=top/ttc_dec/inject_err
"""


def test_signal_normalization_and_coalescing():
    assert (
        normalize_rtl_signal("Unettop g_gmii.g2.Uethloop rx_axis_fifo_tdata<7>")
        == "Unettop/g_gmii.g2.Uethloop/rx_axis_fifo_tdata[7]"
    )
    slices = coalesce_bit_nets(
        [
            "mod/bus[7]",
            "mod/bus[6]",
            "mod/bus[5]",
            "mod/bus[4]",
            "<const0>",
            "<const0>",
            "mod/flag[0]",
            "mod/scalar",
        ]
    )
    assert [s.formatted for s in slices] == [
        "mod/bus[7:4]",
        "<const0>*2",
        "mod/flag[0]",
        "mod/scalar",
    ]
    assert slices[0].width == 4
    assert slices[1].is_const is True
    assert slices[1].width == 2


def test_vivado_json_jtag_ltx_parsing_and_bit_pairing(tmp_path):
    ltx_path = tmp_path / "felix_top_debug_nets.ltx"
    bit_path = tmp_path / "felix_top.bit"
    ltx_path.write_text(json.dumps(SAMPLE_JSON_JTAG_LTX), encoding="utf-8")
    bit_path.write_bytes(_build_synthetic_bit())

    ltx = XilinxLtx.from_file(ltx_path, auto_pair=True)
    assert ltx.format_kind == "vivado_json"
    assert ltx.version == 4
    assert ltx.minor == 0
    assert len(ltx.debug_hubs) == 1
    assert ltx.debug_hubs[0].clk_input_freq_hz == 40079679
    assert "LHC_BC_40M08" in ltx.clock_domains()

    assert len(ltx.debug_cores) == 1
    ila = ltx.debug_cores[0]
    assert ila.category == "ILA"
    assert ila.core_location is not None
    assert ila.core_location.user_chain == 1
    assert ila.probes[0].nets == ["g_endpoints[0].pcie0/ep0/cfg_ltssm_state_reg0[5:0]"]
    assert ila.probes[1].nets == ["<const0>*2", "g_lpgbt/decoder8b10b0/disperr_cnt[1:0]"]

    protos = ltx.inferred_protocols()
    assert "lpGBT" in protos
    assert "8b10b" in protos
    assert "PCIe-DMA" in protos

    assert ltx.paired_image is not None
    assert ltx.paired_image.image_kind == "bit"
    assert ltx.paired_image.part_name == "xc7k325tffg900-2"
    assert ltx.paired_image.vivado_version == "2023.2"
    assert ltx.paired_image.idcode_hex == "0x03651093"


def test_vivado_json_versal_noc_vio_and_pdi_pairing(tmp_path):
    ltx_path = tmp_path / "transceiver_versal_interlaken_exdes_vio.ltx"
    pdi_path = tmp_path / "transceiver_versal_interlaken_exdes_vio.pdi"
    ltx_path.write_text(json.dumps(SAMPLE_JSON_VERSAL_LTX), encoding="utf-8")
    pdi_path.write_bytes(_build_synthetic_versal_pdi())

    ltx = XilinxLtx.from_path(ltx_path, auto_pair=True)
    assert len(ltx.debug_hubs) == 1
    hub = ltx.debug_hubs[0]
    assert hub.is_memory_mapped_noc is True
    assert hub.address_info is not None
    assert hub.address_info.offset == 0x000003FFC0000000
    assert hub.address_info.range_bytes == 0x200000
    assert hub.available_addresses[0].vlnv == "xilinx.com:ip:versal_cips:3.4"

    assert len(ltx.writable_probes) == 1
    assert ltx.writable_nets == ["gtwiz_INTF0_rst_all_in"]
    assert "Interlaken" in ltx.inferred_protocols()
    assert "GT-Transceiver" in ltx.inferred_protocols()

    assert ltx.paired_image is not None
    assert ltx.paired_image.image_kind == "pdi"
    assert ltx.paired_image.part_name == "xcvp1552-vsva3340-2MP-e-S"
    assert ltx.paired_image.architecture == "versalpremium"
    assert ltx.paired_image.cdo_checksums_valid is True

    categories = {f.category for f in ltx.findings}
    assert "VIO_RUNTIME_INJECTION" in categories
    assert "NOC_DEBUG_HUB_APERTURE" in categories
    assert "PAIRED_UNENCRYPTED_IMAGE" in categories

    # Also test pairing directly against pre-parsed VersalPdi and XilinxBitfile objects
    vp = VersalPdi.from_path(str(pdi_path))
    ltx_mem = XilinxLtx.from_bytes(json.dumps(SAMPLE_JSON_VERSAL_LTX).encode("utf-8"))
    paired_obj = ltx_mem.correlate_bitstream(vp)
    assert paired_obj is not None
    assert paired_obj.part_name == "xcvp1552-vsva3340-2MP-e-S"

    bit_path = tmp_path / "standalone.bit"
    bit_path.write_bytes(_build_synthetic_bit())
    bf_obj = XilinxBitfile.from_path(str(bit_path))
    paired_bf = ltx_mem.pair_with_image(bf_obj)
    assert paired_bf is not None
    assert paired_bf.image_kind == "bit"


def test_vivado_legacy_xml_ltx_parsing():
    ltx = XilinxLtx.from_bytes(SAMPLE_XML_LTX.encode("utf-8"), name="legacy.ltx")
    assert ltx.format_kind == "vivado_xml"
    assert ltx.version == 2
    assert ltx.minor == 2
    assert len(ltx.debug_hubs) == 1
    assert ltx.debug_hubs[0].clk_input_freq_hz == 80003199
    assert "SYS_GBT_80M00" in ltx.clock_domains()

    assert len(ltx.debug_cores) == 2
    ila, vio = ltx.debug_cores
    assert ila.category == "ILA"
    assert ila.probes[0].nets == ["g_gbts_build.Udiogrpgbt/Ugbtsctop/tx_inst/hdlc_state[3:0]"]
    assert vio.category == "VIO"
    assert vio.writable_nets == ["g_itsdaq_ctrl/force_soft_rst"]
    assert "GBT-SC" in ltx.inferred_protocols()
    assert "ITSDAQ" in ltx.inferred_protocols()


def test_chipscope_cdc_both_dialects():
    cdc = XilinxLtx.from_bytes(SAMPLE_CDC_INSERTER.encode("utf-8"), name="cs_netloop.cdc")
    assert cdc.format_kind == "chipscope_cdc"
    assert cdc.version == 3
    assert len(cdc.debug_cores) == 2
    assert cdc.debug_cores[0].clock_channel == "clk125"
    assert "GBE_125M00" in cdc.clock_domains()
    assert cdc.debug_cores[0].probes[0].nets == [
        "Unettop/g_gmii.g2.Uethloop/rx_axis_fifo_tdata[3:0]"
    ]
    assert cdc.writable_nets == ["Unettop/g_gmii.g2.Uethloop/force_link_rst"]
    assert "Ethernet-GMII" in cdc.inferred_protocols()

    cdc2 = XilinxLtx.from_bytes(SAMPLE_CDC_SIGEXPORT.encode("utf-8"), name="sigexp.cdc")
    assert cdc2.format_kind == "chipscope_cdc"
    assert "LHC_BC_40M" in cdc2.clock_domains()
    assert "TTC" in cdc2.inferred_protocols()
    assert cdc2.writable_nets == ["top/ttc_dec/inject_err"]


def test_directory_scan_with_malformed_file_isolated(tmp_path):
    (tmp_path / "a.ltx").write_text(json.dumps(SAMPLE_JSON_VERSAL_LTX), encoding="utf-8")
    (tmp_path / "b.cdc").write_text(SAMPLE_CDC_INSERTER, encoding="utf-8")
    (tmp_path / "broken.ltx").write_text("{not valid json", encoding="utf-8")

    rep = XilinxLtx.from_target(tmp_path, auto_pair=True)
    assert isinstance(rep, LtxDirectoryReport)
    d = rep.to_dict()
    assert d["summary_counts"]["manifest_count"] == 2
    assert d["summary_counts"]["parse_error_count"] == 1
    assert d["summary_counts"]["total_writable_probes"] == 2
    assert "XilinxLtx Directory Scan:" in rep.summary()


@pytest.mark.parametrize(
    "bad_payload",
    [
        b"",
        b"   \n\t  ",
        b"\x00\x09\x0f\xf0binary_header",
        b'{"not_ltx_root": {}}',
        b'{"ltx_root": {"ltx_data": "not_a_list"}}',
        b"<?xml version='1.0'?><wrongRoot/>",
        b"<?xml version='1.0'?><!DOCTYPE foo [<!ENTITY xxe 'bar'>]><probeData/>",
        b"random plain text without chipscope keys",
    ],
)
def test_negative_inputs_raise_xilinx_ltx_error(bad_payload):
    with pytest.raises(XilinxLtxError):
        XilinxLtx.from_bytes(bad_payload, name="invalid.ltx")


def test_missing_paths_raise_xilinx_ltx_error(tmp_path):
    with pytest.raises(XilinxLtxError):
        XilinxLtx.from_file(tmp_path / "missing.ltx")
    with pytest.raises(XilinxLtxError):
        XilinxLtx.from_target(tmp_path / "missing_dir")
    ltx = XilinxLtx.from_bytes(SAMPLE_XML_LTX.encode("utf-8"))
    with pytest.raises(XilinxLtxError):
        ltx.pair_with_image(tmp_path / "missing.bit")
