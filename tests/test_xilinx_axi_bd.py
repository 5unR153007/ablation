"""Tests for XilinxAxiDesign (4-layer Vivado .bd/.tcl, IP-XACT/VHDL, and DTBO UIO correlator)."""

from __future__ import annotations

import io
import json
import struct
import tarfile
from pathlib import Path
from typing import Any, Dict, List, Tuple

import pytest

from ablation.analyzers.uboot_fit import FDT_BEGIN_NODE, FDT_END, FDT_END_NODE, FDT_MAGIC, FDT_PROP
from ablation.analyzers.xilinx_axi_bd import (
    XilinxAxiDesign,
    XilinxAxiError,
    classify_zynq_aperture,
    parse_axi_int,
    split_vlnv,
)


# -- Synthetic FDT / DTBO & ELF builders --------------------------------------


def _align4(b: bytes) -> bytes:
    rem = len(b) % 4
    return b if rem == 0 else b + (b"\x00" * (4 - rem))


def _build_fdt(root_spec: Tuple[str, Dict[str, bytes], List[Any]]) -> bytes:
    strings_buf = bytearray()
    str_offsets: Dict[str, int] = {}

    def _intern(s: str) -> int:
        if s not in str_offsets:
            str_offsets[s] = len(strings_buf)
            strings_buf.extend(s.encode("ascii") + b"\x00")
        return str_offsets[s]

    struct_buf = bytearray()

    def _emit_node(node: Tuple[str, Dict[str, bytes], List[Any]]) -> None:
        name, props, children = node
        struct_buf.extend(struct.pack(">I", FDT_BEGIN_NODE))
        struct_buf.extend(_align4(name.encode("ascii") + b"\x00"))
        for pk, pv in props.items():
            noff = _intern(pk)
            struct_buf.extend(struct.pack(">III", FDT_PROP, len(pv), noff))
            struct_buf.extend(_align4(pv))
        for ch in children:
            _emit_node(ch)
        struct_buf.extend(struct.pack(">I", FDT_END_NODE))

    _emit_node(root_spec)
    struct_buf.extend(struct.pack(">I", FDT_END))

    mem_rsvmap = struct.pack(">QQ", 0, 0)
    off_mem_rsvmap = 40
    off_dt_struct = off_mem_rsvmap + len(mem_rsvmap)
    off_dt_strings = off_dt_struct + len(struct_buf)
    totalsize = off_dt_strings + len(strings_buf)

    hdr = struct.pack(
        ">IIIIIIIIII",
        FDT_MAGIC,
        totalsize,
        off_dt_struct,
        off_dt_strings,
        off_mem_rsvmap,
        17,
        16,
        0,
        len(strings_buf),
        len(struct_buf),
    )
    return hdr + mem_rsvmap + bytes(struct_buf) + bytes(strings_buf)


def _fdt_u32(*vals: int) -> bytes:
    return b"".join(struct.pack(">I", v & 0xFFFFFFFF) for v in vals)


def _fdt_strs(*vals: str) -> bytes:
    return b"".join(v.encode("ascii") + b"\x00" for v in vals)


def _build_sample_dtbo(
    itk_node_name: str = "emp_itkspp2_interface_10",
    itk_size: int = 0x10000,
    lpgbt0_irq: int = 89,
    extra_unmapped: bool = False,
    overlap_node: bool = False,
) -> bytes:
    uio_children: List[Any] = [
        (
            "emp_lpgbt_0@a0000000",
            {
                "compatible": _fdt_strs("generic-uio"),
                "reg": _fdt_u32(0, 0xA0000000, 0, 0x4000),
                "interrupts": _fdt_u32(0, lpgbt0_irq, 4),
                "interrupt-names": _fdt_strs("int_lpgbt_resp"),
                "clock-names": _fdt_strs("axi_aclk"),
            },
            [],
        ),
        (
            f"{itk_node_name}@a00c0000",
            {
                "compatible": _fdt_strs("generic-uio"),
                "reg": _fdt_u32(0, 0xA00C0000, 0, itk_size),
                "interrupts": _fdt_u32(0, 108, 4),
                "interrupt-names": _fdt_strs("intr_done"),
                "clock-names": _fdt_strs("axi_aclk"),
            },
            [],
        ),
    ]
    if extra_unmapped:
        uio_children.append(
            (
                "mystery_uio_0@a00f0000",
                {
                    "compatible": _fdt_strs("generic-uio"),
                    "reg": _fdt_u32(0, 0xA00F0000, 0, 0x1000),
                    "interrupts": _fdt_u32(0, 110, 4),
                },
                [],
            )
        )
    if overlap_node:
        uio_children.append(
            (
                "alias_uio@a0002000",
                {
                    "compatible": _fdt_strs("generic-uio"),
                    "reg": _fdt_u32(0, 0xA0002000, 0, 0x4000),
                },
                [],
            )
        )

    symbols = {
        "emp_lpgbt_0": _fdt_strs("/fragment@2/__overlay__/emp_lpgbt_0@a0000000"),
        itk_node_name: _fdt_strs(f"/fragment@2/__overlay__/{itk_node_name}@a00c0000"),
    }
    fixups = {
        "fpga_full": _fdt_strs("/fragment@0:target:0"),
        "amba": _fdt_strs("/fragment@1:target:0", "/fragment@2:target:0"),
        "gic": _fdt_strs("/fragment@2/__overlay__/emp_lpgbt_0@a0000000:interrupt-parent:0"),
    }
    tree = (
        "",
        {"#address-cells": _fdt_u32(2), "#size-cells": _fdt_u32(2)},
        [
            (
                "fragment@0",
                {"target": _fdt_u32(0xFFFFFFFF)},
                [
                    (
                        "__overlay__",
                        {"firmware-name": _fdt_strs("emp_firmware_TE0807_wrapper.bit.bin")},
                        [],
                    )
                ],
            ),
            (
                "fragment@1",
                {"target": _fdt_u32(0xFFFFFFFF)},
                [
                    (
                        "__overlay__",
                        {},
                        [
                            (
                                "clocking0",
                                {
                                    "compatible": _fdt_strs("xlnx,fclk"),
                                    "assigned-clock-rates": _fdt_u32(99999001),
                                },
                                [],
                            )
                        ],
                    )
                ],
            ),
            (
                "fragment@2",
                {"target": _fdt_u32(0xFFFFFFFF)},
                [
                    (
                        "__overlay__",
                        {"#address-cells": _fdt_u32(2), "#size-cells": _fdt_u32(2)},
                        uio_children,
                    )
                ],
            ),
            ("__symbols__", symbols, []),
            ("__fixups__", fixups, []),
        ],
    )
    return _build_fdt(tree)


def _build_minimal_arm64_uio_elf(extra_strings: Sequence[str]) -> bytes:
    payload = b"\x00".join(s.encode("ascii") for s in extra_strings) + b"\x00"
    ehdr = struct.pack(
        "<16sHHIQQQIHHHHHH",
        b"\x7fELF\x02\x01\x01\x00" + (b"\x00" * 8),
        2,          # ET_EXEC
        183,        # EM_AARCH64
        1,
        0x400000,
        64,
        0,
        0,
        64,
        56,
        1,
        64,
        0,
        0,
    )
    total_sz = 64 + 56 + len(payload)
    phdr = struct.pack(
        "<IIQQQQQQ",
        1,          # PT_LOAD
        5,          # PF_R | PF_X
        0,
        0x400000,
        0x400000,
        total_sz,
        total_sz,
        0x1000,
    )
    return ehdr + phdr + payload


# -- Sample Fixtures ----------------------------------------------------------


SAMPLE_BD_JSON: Dict[str, Any] = {
    "design": {
        "design_info": {
            "boundary_crc": "0x4B94B93D4B94B93D",
            "device": "xczu4eg-fbvb900-1-e",
            "name": "emp_firmware_TE0807",
            "tool_version": "2020.1",
        },
        "components": {
            "zynq_ultra_ps_e_0": {
                "vlnv": "xilinx.com:ip:zynq_ultra_ps_e:3.3",
                "parameters": {
                    "PSU__CRL_APB__PL0_REF_CTRL__ACT_FREQMHZ": {"value": "99.999001"},
                },
            },
            "ps8_0_axi_periph": {
                "vlnv": "xilinx.com:ip:axi_interconnect:2.1",
                "parameters": {"NUM_MI": {"value": "2"}},
            },
            "ila_0": {
                "vlnv": "xilinx.com:ip:ila:6.2",
                "parameters": {"C_NUM_OF_PROBES": {"value": "5"}},
            },
            "xlconcat_0": {
                "vlnv": "xilinx.com:ip:xlconcat:2.1",
                "parameters": {"NUM_PORTS": {"value": "8"}},
            },
            "xlconcat_1": {
                "vlnv": "xilinx.com:ip:xlconcat:2.1",
                "parameters": {"NUM_PORTS": {"value": "5"}},
            },
            "xlconstant_0": {
                "vlnv": "xilinx.com:ip:xlconstant:1.1",
                "parameters": {"CONST_VAL": {"value": "0xA0000000"}},
            },
            "xlconstant_12": {
                "vlnv": "xilinx.com:ip:xlconstant:1.1",
                "parameters": {"CONST_VAL": {"value": "0xA00C0000"}},
            },
            "emp_lpgbt_0": {"vlnv": "user.org:user:emp_lpgbt:1.0", "parameters": {}},
            "emp_itkspp2_interface_0": {
                "vlnv": "user.org:user:emp_itkspp2_interface:1.0",
                "parameters": {},
            },
        },
        "interface_nets": {
            "zynq_ultra_ps_e_0_M_AXI_HPM0_FPD": {
                "interface_ports": ["ps8_0_axi_periph/S00_AXI", "zynq_ultra_ps_e_0/M_AXI_HPM0_FPD"]
            },
            "ps8_0_axi_periph_M00_AXI": {
                "interface_ports": ["ps8_0_axi_periph/M00_AXI", "emp_lpgbt_0/s_axi"]
            },
            "ps8_0_axi_periph_M01_AXI": {
                "interface_ports": ["ps8_0_axi_periph/M01_AXI", "emp_itkspp2_interface_0/s_axi"]
            },
        },
        "nets": {
            "zynq_ultra_ps_e_0_pl_clk0": {
                "ports": [
                    "zynq_ultra_ps_e_0/pl_clk0",
                    "ps8_0_axi_periph/ACLK",
                    "emp_lpgbt_0/axi_aclk",
                    "emp_itkspp2_interface_0/axi_aclk",
                ]
            },
            "rst_ps8_0_99M_peripheral_aresetn": {
                "ports": ["emp_lpgbt_0/axi_aresetn", "emp_itkspp2_interface_0/axi_aresetn"]
            },
            "xlconcat_0_dout": {"ports": ["xlconcat_0/dout", "zynq_ultra_ps_e_0/pl_ps_irq0"]},
            "xlconcat_1_dout": {"ports": ["xlconcat_1/dout", "zynq_ultra_ps_e_0/pl_ps_irq1"]},
            "emp_lpgbt_0_int": {"ports": ["emp_lpgbt_0/int_lpgbt_resp", "xlconcat_0/In0"]},
            "emp_itk_int": {"ports": ["emp_itkspp2_interface_0/intr_done", "xlconcat_1/In4"]},
            "xlconstant_0_dout": {"ports": ["xlconstant_0/dout", "emp_lpgbt_0/BASEADDR"]},
            "xlconstant_12_dout": {"ports": ["xlconstant_12/dout", "emp_itkspp2_interface_0/BASEADDR"]},
        },
        "addressing": {
            "/zynq_ultra_ps_e_0": {
                "address_spaces": {
                    "Data": {
                        "range": "1T",
                        "width": "40",
                        "segments": {
                            "SEG_emp_lpgbt_0_reg0": {
                                "address_block": "/emp_lpgbt_0/s_axi/reg0",
                                "offset": "0x00A0000000",
                                "range": "16K",
                            },
                            "SEG_emp_itkspp2_interface_0_reg0": {
                                "address_block": "/emp_itkspp2_interface_0/s_axi/reg0",
                                "offset": "0x00A00C0000",
                                "range": "64K",
                            },
                        },
                    }
                }
            }
        },
    }
}

SAMPLE_BD_XML = """<?xml version="1.0" encoding="UTF-8"?>
<bd:repository xmlns:bd="http://www.xilinx.com/bd" xmlns:spirit="http://www.spiritconsortium.org/XMLSchema/SPIRIT/1685-2009">
  <bd:design_info name="legacy_zynq_bd" device="xc7z020clg484-1" tool_version="2018.3" boundary_crc="0x1234ABCD"/>
  <spirit:design>
    <spirit:componentInstances>
      <spirit:componentInstance>
        <spirit:instanceName>axi_gpio_0</spirit:instanceName>
        <spirit:componentRef vendor="xilinx.com" library="ip" name="axi_gpio" version="2.0"/>
      </spirit:componentInstance>
    </spirit:componentInstances>
    <addressSpaces>
      <segment name="SEG_axi_gpio_0_Reg" address_block="/axi_gpio_0/S_AXI/Reg" offset="0x41200000" range="64K" master="processing_system7_0" address_space="Data"/>
    </addressSpaces>
  </spirit:design>
</bd:repository>
"""

SAMPLE_BD_TCL = """# Vivado v2020.1 (64-bit)
create_project project_1 myproj -part xczu9eg-ffvb1156-2-e
set_property BOARD_PART xilinx.com:zcu102:part0:3.3 [current_project]
set design_name emp_firmware_ZCU102

set emp_lpgbt_0 [ create_bd_cell -type ip -vlnv user.org:user:emp_lpgbt:1.0 emp_lpgbt_0 ]
set elink_memory_interfa_0 [ create_bd_cell -type ip -vlnv user.org:user:elink_memory_interface:1.0 elink_memory_interfa_0 ]
set ps8_0_axi_periph [ create_bd_cell -type ip -vlnv xilinx.com:ip:axi_interconnect:2.1 ps8_0_axi_periph ]
set_property -dict [ list \\
   CONFIG.NUM_MI {2} \\
 ] $ps8_0_axi_periph
set zynq_ultra_ps_e_0 [ create_bd_cell -type ip -vlnv xilinx.com:ip:zynq_ultra_ps_e:3.3 zynq_ultra_ps_e_0 ]
set_property -dict [ list \\
   CONFIG.PSU__CRL_APB__PL0_REF_CTRL__ACT_FREQMHZ {99.990005} \\
 ] $zynq_ultra_ps_e_0

connect_bd_intf_net -intf_net ps8_0_axi_periph_M00_AXI [get_bd_intf_pins emp_lpgbt_0/s_axi] [get_bd_intf_pins ps8_0_axi_periph/M00_AXI]
connect_bd_intf_net -intf_net ps8_0_axi_periph_M01_AXI [get_bd_intf_pins elink_memory_interfa_0/s_axi] [get_bd_intf_pins ps8_0_axi_periph/M01_AXI]

assign_bd_address -offset 0xA0000000 -range 0x00004000 -target_address_space [get_bd_addr_spaces zynq_ultra_ps_e_0/Data] [get_bd_addr_segs emp_lpgbt_0/s_axi/reg0] -force
create_bd_addr_seg -range 0x00004000 -offset 0xA2000000 [get_bd_addr_spaces zynq_ultra_ps_e_0/Data] [get_bd_addr_segs elink_memory_interfa_0/s_axi/reg0] SEG_elink_mem_reg0
"""

SAMPLE_IPXACT_XML = """<?xml version="1.0" encoding="UTF-8"?>
<spirit:component xmlns:spirit="http://www.spiritconsortium.org/XMLSchema/SPIRIT/1685-2009">
  <spirit:vendor>user.org</spirit:vendor>
  <spirit:library>user</spirit:library>
  <spirit:name>emp_lpgbt</spirit:name>
  <spirit:version>1.0</spirit:version>
  <spirit:memoryMaps>
    <spirit:memoryMap>
      <spirit:name>s_axi</spirit:name>
      <spirit:addressBlock>
        <spirit:name>reg0</spirit:name>
        <spirit:baseAddress>0x0</spirit:baseAddress>
        <spirit:range>16384</spirit:range>
        <spirit:width>32</spirit:width>
        <spirit:register>
          <spirit:name>magic</spirit:name>
          <spirit:addressOffset>0x0</spirit:addressOffset>
          <spirit:size>32</spirit:size>
          <spirit:access>read-only</spirit:access>
          <spirit:reset><spirit:value>0x656D7049</spirit:value></spirit:reset>
          <spirit:field>
            <spirit:name>value</spirit:name>
            <spirit:bitOffset>0</spirit:bitOffset>
            <spirit:bitWidth>32</spirit:bitWidth>
          </spirit:field>
        </spirit:register>
        <spirit:register>
          <spirit:name>control</spirit:name>
          <spirit:addressOffset>0x4</spirit:addressOffset>
          <spirit:size>32</spirit:size>
          <spirit:access>read-write</spirit:access>
          <spirit:field>
            <spirit:name>FIFOCtrl</spirit:name>
            <spirit:bitOffset>0</spirit:bitOffset>
            <spirit:bitWidth>2</spirit:bitWidth>
          </spirit:field>
          <spirit:field>
            <spirit:name>NB_read</spirit:name>
            <spirit:bitOffset>16</spirit:bitOffset>
            <spirit:bitWidth>16</spirit:bitWidth>
          </spirit:field>
        </spirit:register>
      </spirit:addressBlock>
    </spirit:memoryMap>
  </spirit:memoryMaps>
</spirit:component>
"""

SAMPLE_AIRHDL_VHDL = """library ieee;
use ieee.std_logic_1164.all;
use ieee.numeric_std.all;

package emp_itkspp2_interface_regs_pkg is
    constant EMP_ITKSPP2_INTERFACE_REVISION : natural := 49;
    constant EMP_ITKSPP2_INTERFACE_DEFAULT_BASEADDR : unsigned(31 downto 0) := unsigned'(x"A00C0000");
    constant EMP_ITKSPP2_INTERFACE_RANGE_BYTES : natural := 61504;

    -- Register 'Magic0'
    constant MAGIC0_OFFSET : unsigned(31 downto 0) := unsigned'(x"00000000");
    -- Field 'Magic0.value'
    constant MAGIC0_VALUE_BIT_OFFSET : natural := 0;
    constant MAGIC0_VALUE_BIT_WIDTH : natural := 32;
    constant MAGIC0_VALUE_RESET : std_logic_vector(31 downto 0) := std_logic_vector'("01100101011011010111000001001001");

    -- Register 'Control0'
    constant CONTROL0_OFFSET : unsigned(31 downto 0) := unsigned'(x"00000004");
    -- Field 'Control0.loopback'
    constant CONTROL0_LOOPBACK_BIT_OFFSET : natural := 22;
    constant CONTROL0_LOOPBACK_BIT_WIDTH : natural := 1;

    -- Register 'GenCommand'
    constant GENCOMMAND_OFFSET : unsigned(31 downto 0) := unsigned'(x"0000F03C");
end package;
"""

SAMPLE_VERILOG_REGS = """module custom_axi_slave (input wire aclk);
  localparam [15:0] REG_ID_OFFSET = 16'h0000;
  localparam [15:0] REG_CTRL_OFFSET = 16'h0004;
  parameter ADDR_STATUS = 32'h0000_0008;
endmodule
"""


# -- Unit Tests ---------------------------------------------------------------


def test_parse_axi_int_and_helpers():
    assert parse_axi_int("0x00A00C0000") == 0xA00C0000
    assert parse_axi_int("16K") == 16384
    assert parse_axi_int("64KB") == 65536
    assert parse_axi_int("2M") == 2 * 1024 * 1024
    assert parse_axi_int("1T") == 1024 ** 4
    assert parse_axi_int('x"A2000000"') == 0xA2000000
    assert parse_axi_int("16#12345#") == 0x12345
    assert parse_axi_int("32'hDEADBEEF") == 0xDEADBEEF
    assert parse_axi_int("") is None
    assert split_vlnv("user.org:user:emp_lpgbt:1.0") == ("user.org", "user", "emp_lpgbt", "1.0")
    assert classify_zynq_aperture(0x41200000) == "Zynq7000_M_AXI_GP0"
    assert classify_zynq_aperture(0x80000000) == "ZynqMP_M_AXI_HPM0_LPD"
    assert classify_zynq_aperture(0xA00C0000) == "ZynqMP_M_AXI_HPM0_FPD"
    assert classify_zynq_aperture(0xB0000000) == "ZynqMP_M_AXI_HPM1_FPD"
    assert classify_zynq_aperture(0x03FFC0000000) == "Versal_NoC_MMIO"


def test_from_bd_json_extracts_segments_interconnects_irqs_and_ila():
    design = XilinxAxiDesign.from_bd_json(SAMPLE_BD_JSON, name="emp_firmware_TE0807.bd")
    assert design.design_name == "emp_firmware_TE0807"
    assert design.device == "xczu4eg-fbvb900-1-e"
    assert design.tool_version == "2020.1"
    assert design.pl_clock_mhz == pytest.approx(99.999001)
    assert len(design.segments) == 2

    seg0, seg1 = design.segments
    assert seg0.slave_instance == "emp_lpgbt_0"
    assert seg0.base_address == 0xA0000000
    assert seg0.size == 0x4000
    assert seg0.interconnect_port == "ps8_0_axi_periph/M00_AXI"
    assert seg0.gic_spi == 89

    assert seg1.slave_instance == "emp_itkspp2_interface_0"
    assert seg1.base_address == 0xA00C0000
    assert seg1.size == 0x10000
    assert seg1.interconnect_port == "ps8_0_axi_periph/M01_AXI"
    assert seg1.gic_spi == 108

    cells_by_nm = {c.name: c for c in design.cells}
    assert cells_by_nm["emp_lpgbt_0"].baseaddr_const == 0xA0000000
    assert cells_by_nm["emp_itkspp2_interface_0"].baseaddr_const == 0xA00C0000
    assert any(f["category"] == "DEBUG_CORE" for f in design.findings)


def test_from_bd_xml_legacy_format():
    design = XilinxAxiDesign.from_bd_xml(SAMPLE_BD_XML.encode("utf-8"), name="legacy.bd")
    assert design.design_name == "legacy_zynq_bd"
    assert design.device == "xc7z020clg484-1"
    assert len(design.cells) == 1
    assert len(design.segments) == 1
    assert design.segments[0].base_address == 0x41200000
    assert design.segments[0].size == 0x10000
    assert design.segments[0].aperture_region == "Zynq7000_M_AXI_GP0"


def test_from_bd_tcl_assign_and_create_addr_seg():
    design = XilinxAxiDesign.from_bd_tcl(SAMPLE_BD_TCL, name="bd_ZCU102.tcl")
    assert design.design_name == "emp_firmware_ZCU102"
    assert design.device == "xczu9eg-ffvb1156-2-e"
    assert design.board_part == "xilinx.com:zcu102:part0:3.3"
    assert design.tool_version == "2020.1"
    assert design.pl_clock_mhz == pytest.approx(99.990005)
    assert len(design.segments) == 2
    assert design.segments[0].base_address == 0xA0000000
    assert design.segments[0].slave_instance == "emp_lpgbt_0"
    assert design.segments[1].base_address == 0xA2000000
    assert design.segments[1].slave_instance == "elink_memory_interfa_0"
    assert design.segments[1].name == "SEG_elink_mem_reg0"


def test_from_ipxact_and_hdl_register_extraction():
    ipx = XilinxAxiDesign.from_ipxact(SAMPLE_IPXACT_XML, name="component.xml")
    assert len(ipx.register_maps) == 1
    rm = ipx.register_maps[0]
    assert rm.name == "emp_lpgbt"
    assert rm.range_bytes == 16384
    assert len(rm.registers) == 2
    assert rm.registers[0].name == "magic"
    assert rm.registers[0].reset_value == 0x656D7049
    assert len(rm.registers[1].fields) == 2
    assert rm.registers[1].fields[1].name == "NB_read"
    assert rm.registers[1].fields[1].bit_offset == 16

    vhdl = XilinxAxiDesign.from_hdl_regs(SAMPLE_AIRHDL_VHDL, name="emp_itkspp2_interface_regs_pkg.vhd")
    assert len(vhdl.register_maps) == 1
    vrm = vhdl.register_maps[0]
    assert vrm.revision == 49
    assert vrm.default_baseaddr == 0xA00C0000
    assert vrm.range_bytes == 61504
    assert [r.name for r in vrm.registers] == ["Magic0", "Control0", "GenCommand"]
    assert vrm.registers[0].reset_value == 0x656D7049
    assert vrm.registers[1].fields[0].bit_offset == 22

    vlog = XilinxAxiDesign.from_hdl_regs(SAMPLE_VERILOG_REGS, name="custom_axi_regs.v")
    assert len(vlog.register_maps) == 1
    assert [r.offset for r in vlog.register_maps[0].registers] == [0x0, 0x4, 0x8]


def test_correlate_dtbo_exact_renamed_mismatch_unmapped_overlap_and_binaries(tmp_path: Path):
    fw_dir = tmp_path / "emp_fw"
    fw_dir.mkdir()
    (fw_dir / "emp_firmware_TE0807.bd").write_text(json.dumps(SAMPLE_BD_JSON), encoding="utf-8")
    (fw_dir / "component.xml").write_text(SAMPLE_IPXACT_XML, encoding="utf-8")
    (fw_dir / "emp_itkspp2_interface_regs_pkg.vhd").write_text(SAMPLE_AIRHDL_VHDL, encoding="utf-8")

    dtbo_bytes = _build_sample_dtbo(itk_node_name="emp_itkspp2_interface_10", itk_size=0x10000)
    dtbo_path = tmp_path / "emp_firmware_TE0807_wrapper.dtbo"
    dtbo_path.write_bytes(dtbo_bytes)

    elf_path = tmp_path / "AMAC_Test"
    elf_path.write_bytes(
        _build_minimal_arm64_uio_elf(
            ["libuio.so", "uio_find_by_uio_name", "uio_read32", "uio_write32", "emp_itkspp2_interface_10"]
        )
    )

    design = XilinxAxiDesign.from_dir(fw_dir, dtbo=dtbo_path, binaries=[elf_path])
    corr = design.dtbo_correlation
    assert corr is not None
    assert corr.firmware_name == "emp_firmware_TE0807_wrapper.bit.bin"
    assert corr.fabric_clk_hz == 99999001
    assert len(corr.uio_nodes) == 2
    assert len(corr.matches) == 2
    assert corr.unmapped_axi_segments == []
    assert corr.unmapped_dtbo_nodes == []

    m0, m1 = corr.matches
    assert m0.status == "EXACT_MATCH"
    assert m0.irq_matches is True
    assert m0.register_count == 2
    assert m1.status == "RENAMED_INSTANCE_MATCH"
    assert m1.axi_slave_instance == "emp_itkspp2_interface_0"
    assert m1.dtbo_uio_name == "emp_itkspp2_interface_10"
    assert m1.irq_matches is True
    assert m1.register_count == 3
    assert "AMAC_Test" in m1.consumer_binaries

    # Now test size mismatch, IRQ mismatch, unmapped DTBO node, and overlapping DTBO aperture
    bad_dtbo = _build_sample_dtbo(
        itk_node_name="emp_itkspp2_interface_10",
        itk_size=0x4000,
        lpgbt0_irq=99,
        extra_unmapped=True,
        overlap_node=True,
    )
    design_bad = XilinxAxiDesign.from_bd_json(SAMPLE_BD_JSON)
    corr_bad = design_bad.correlate_dtbo(bad_dtbo, dtbo_name="bad.dtbo")
    statuses = {m.base_address: m.status for m in corr_bad.matches}
    assert statuses[0xA00C0000] == "SIZE_MISMATCH"
    assert len(corr_bad.unmapped_dtbo_nodes) == 2
    assert any(ov["layer"] == "dtbo" for ov in corr_bad.overlapping_apertures)
    cats = {f["category"] for f in design_bad.findings}
    assert {"DTBO_SIZE_MISMATCH", "DTBO_IRQ_MISMATCH", "UNMAPPED_DTBO_NODE", "DTBO_OVERLAP"} <= cats


def test_aperture_truncation_and_axi_overlap_detection():
    shrunk_bd = json.loads(json.dumps(SAMPLE_BD_JSON))
    segs = shrunk_bd["design"]["addressing"]["/zynq_ultra_ps_e_0"]["address_spaces"]["Data"]["segments"]
    # Shrink 0xA00C0000 segment to 16K so the 61,504-byte VHDL regmap overflows it
    segs["SEG_emp_itkspp2_interface_0_reg0"]["range"] = "16K"
    # Add overlapping segment at 0xA0002000
    segs["SEG_overlap"] = {
        "address_block": "/emp_lpgbt_0/s_axi/reg_alias",
        "offset": "0x00A0002000",
        "range": "16K",
    }
    design = XilinxAxiDesign._fuse_collected_entries(
        "test_dir",
        "directory",
        [
            ("design.bd", json.dumps(shrunk_bd).encode("utf-8")),
            ("emp_itkspp2_interface_regs_pkg.vhd", SAMPLE_AIRHDL_VHDL.encode("utf-8")),
        ],
    )
    cats = {f["category"] for f in design.findings}
    assert "APERTURE_TRUNCATION" in cats
    assert "AXI_OVERLAP" in cats


def test_from_tar_streams_with_mount_prefix_stripping(tmp_path: Path):
    tar_p = tmp_path / "rootfs_sample.tar.gz"
    dtbo_bytes = _build_sample_dtbo()
    with tarfile.open(tar_p, "w:gz") as tf:
        def _add(arcname: str, payload: bytes) -> None:
            ti = tarfile.TarInfo(arcname)
            ti.size = len(payload)
            tf.addfile(ti, io.BytesIO(payload))

        _add(
            "run/media/mnt/ROOTFSPART/home/dummyuser/emp-firmware/emp_firmware_TE0807.bd",
            json.dumps(SAMPLE_BD_JSON).encode("utf-8"),
        )
        _add(
            "run/media/mnt/ROOTFSPART/home/dummyuser/emp-firmware/emp_itkspp2_interface_regs_pkg.vhd",
            SAMPLE_AIRHDL_VHDL.encode("utf-8"),
        )
        _add(
            "run/media/mnt/ROOTFSPART/usr/lib/firmware/emp_firmware_TE0807_wrapper.dtbo",
            dtbo_bytes,
        )
        # Forbidden secret path must be ignored automatically
        _add("run/media/mnt/ROOTFSPART/etc/shadow", b"root:*:19000:0:99999:7:::\n")

    design = XilinxAxiDesign.from_tar(tar_p, prefix_filter="home/dummyuser/emp-firmware")
    assert design.design_name == "emp_firmware_TE0807"
    assert len(design.segments) == 2
    assert len(design.register_maps) == 1
    assert design.dtbo_correlation is not None
    assert len(design.dtbo_correlation.matches) == 2
    assert "XilinxAxiDesign: emp_firmware_TE0807" in design.summary()
    as_json = design.to_dict()
    assert as_json["segment_count"] == 2


def test_negative_xxe_nul_and_malformed_inputs(tmp_path: Path):
    xxe_xml = '<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><component/>'
    with pytest.raises(XilinxAxiError, match="DOCTYPE/ENTITY"):
        XilinxAxiDesign.from_ipxact(xxe_xml)

    with pytest.raises(XilinxAxiError, match="NUL"):
        XilinxAxiDesign.from_bd_json(b"\x00\x01\x02{\"design\":{}}")

    with pytest.raises(XilinxAxiError, match="missing top-level 'design'"):
        XilinxAxiDesign.from_bd_json('{"not_design": 1}')

    with pytest.raises(XilinxAxiError, match="invalid FDT/DTBO"):
        XilinxAxiDesign.from_bd_json(SAMPLE_BD_JSON).correlate_dtbo(b"not-an-fdt")

    with pytest.raises(XilinxAxiError, match="not found"):
        XilinxAxiDesign.from_file(tmp_path / "nonexistent.bd")


def test_from_file_autodispatch_all_formats(tmp_path: Path):
    bd_json_p = tmp_path / "d1.bd"
    bd_xml_p = tmp_path / "d2.bd"
    tcl_p = tmp_path / "d3.tcl"
    ipx_p = tmp_path / "component.xml"
    vhd_p = tmp_path / "regs_pkg.vhd"
    dtbo_p = tmp_path / "overlay.dtbo"

    bd_json_p.write_text(json.dumps(SAMPLE_BD_JSON), encoding="utf-8")
    bd_xml_p.write_text(SAMPLE_BD_XML, encoding="utf-8")
    tcl_p.write_text(SAMPLE_BD_TCL, encoding="utf-8")
    ipx_p.write_text(SAMPLE_IPXACT_XML, encoding="utf-8")
    vhd_p.write_text(SAMPLE_AIRHDL_VHDL, encoding="utf-8")
    dtbo_p.write_bytes(_build_sample_dtbo())

    assert XilinxAxiDesign.from_file(bd_json_p).source_format == "bd_json"
    assert XilinxAxiDesign.from_file(bd_xml_p).source_format == "bd_xml"
    assert XilinxAxiDesign.from_file(tcl_p).source_format == "bd_tcl"
    assert XilinxAxiDesign.from_file(ipx_p).source_format == "ipxact"
    assert XilinxAxiDesign.from_file(vhd_p).source_format == "hdl_regs"
    dtbo_only = XilinxAxiDesign.from_file(dtbo_p)
    assert dtbo_only.source_format == "dtbo"
    assert dtbo_only.dtbo_correlation is not None
    assert len(dtbo_only.dtbo_correlation.uio_nodes) == 2


def test_vio_injection_and_unmapped_axi_slave_findings():
    bd_doc = json.loads(json.dumps(SAMPLE_BD_JSON))
    bd_doc["design"]["components"]["vio_0"] = {
        "vlnv": "xilinx.com:ip:vio:3.0",
        "parameters": {},
    }
    bd_doc["design"]["components"]["orphan_axi_ip_0"] = {
        "vlnv": "user.org:user:orphan_axi_ip:1.0",
        "parameters": {},
    }
    bd_doc["design"]["interface_nets"]["ps8_0_axi_periph_M02_AXI"] = {
        "interface_ports": ["ps8_0_axi_periph/M02_AXI", "orphan_axi_ip_0/s_axi"]
    }
    design = XilinxAxiDesign.from_bd_json(bd_doc)
    cats = {f["category"] for f in design.findings}
    assert "VIO_RUNTIME_INJECTION" in cats
    assert "UNMAPPED_AXI_SLAVE" in cats


def test_unmapped_axi_segment_in_dtbo_correlation():
    design = XilinxAxiDesign.from_bd_json(SAMPLE_BD_JSON)
    # Build a minimal DTBO with only emp_lpgbt_0 (omitting 0xA00C0000)
    one_node_tree = (
        "",
        {"#address-cells": _fdt_u32(2), "#size-cells": _fdt_u32(2)},
        [
            (
                "fragment@0",
                {"target": _fdt_u32(0xFFFFFFFF)},
                [
                    (
                        "__overlay__",
                        {"#address-cells": _fdt_u32(2), "#size-cells": _fdt_u32(2)},
                        [
                            (
                                "emp_lpgbt_0@a0000000",
                                {
                                    "compatible": _fdt_strs("generic-uio"),
                                    "reg": _fdt_u32(0, 0xA0000000, 0, 0x4000),
                                },
                                [],
                            )
                        ],
                    )
                ],
            )
        ],
    )
    corr = design.correlate_dtbo(_build_fdt(one_node_tree), dtbo_name="partial.dtbo")
    assert corr.unmapped_axi_segments == ["emp_itkspp2_interface_0@0xa00c0000"]
    assert any(f["category"] == "UNMAPPED_AXI_SEGMENT" for f in design.findings)


def test_high_zynqmp_fpd_and_zynq7000_irq_f2p():
    assert classify_zynq_aperture(0x0004_0000_0000) == "ZynqMP_M_AXI_HPM0_FPD_HIGH"
    assert classify_zynq_aperture(0x0005_0000_0000) == "ZynqMP_M_AXI_HPM1_FPD_HIGH"
    assert classify_zynq_aperture(0x1000_0000) == "AXI_MMIO"

    zynq7_bd = {
        "design": {
            "design_info": {"name": "zynq7_irq_test", "device": "xc7z020"},
            "components": {
                "ps7_0": {
                    "vlnv": "xilinx.com:ip:processing_system7:5.5",
                    "parameters": {"PCW_FPGA0_PERIPHERAL_FREQMHZ": {"value": "100.0"}},
                },
                "xlconcat_0": {"vlnv": "xilinx.com:ip:xlconcat:2.1", "parameters": {}},
                "timer_0": {"vlnv": "xilinx.com:ip:axi_timer:2.0", "parameters": {}},
            },
            "nets": {
                "irq_out": {"ports": ["xlconcat_0/dout", "ps7_0/IRQ_F2P"]},
                "t0_irq": {"ports": ["timer_0/interrupt", "xlconcat_0/In2"]},
            },
            "addressing": {
                "/ps7_0": {
                    "address_spaces": {
                        "Data": {
                            "segments": {
                                "SEG_timer_0": {
                                    "address_block": "/timer_0/S_AXI/Reg",
                                    "offset": "0x42800000",
                                    "range": "64K",
                                }
                            }
                        }
                    }
                }
            },
        }
    }
    d = XilinxAxiDesign.from_bd_json(zynq7_bd)
    assert d.pl_clock_mhz == pytest.approx(100.0)
    assert d.segments[0].gic_spi == 63

