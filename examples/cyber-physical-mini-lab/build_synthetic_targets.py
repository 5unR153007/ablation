#!/usr/bin/env python3
"""Deterministic clean-room synthetic target generator for the Ablation Cyber-Physical Mini-Lab.

Synthesizes five compact, redistributable (GPL-3.0-or-later) cyber-physical test
targets using only the Python 3 standard library:

  1. 01_ics_loop/        - Siemens STEP 7 dBase/MC7 .zip (OB1 -> UC FC 1, PIW 272 -> DB10,
                           DB20 -> PQW 10, TSAP TCP-1) + National Instruments LabVIEW RSRC
                           .vi with zlib-compressed DFDS TCP/102 RFC 1006 CR + S5 FETCH/WRITE.
  2. 02_fpga_ltx/        - Vivado JSON v4.0 .ltx with AXI_DEBUG_HUB_V1 @ 0x000003FFC0000000,
                           40,079,679 Hz clock, ILA_V3, and runtime-writable AXIS_VIO_V1
                           output probes paired with a minimal valid .bit header.
  3. 03_zynqmp_aximap/   - Vivado .bd JSON mapping axi_periph slaves @ 0xA0000000 (16 KiB) &
                           0xA00C0000 (64 KiB) + IEEE 1685 IP-XACT component.xml + compiled
                           FDT .dtbo (0xd00dfeed) generic-uio overlay + minimal ARM64 ELF
                           referencing /dev/uio0 and /dev/i2c-13 (I2C_SLAVE 0x703).
  4. 04_daq_pcap_wupper/ - 24-packet EtherType 0x8765 .pcap (e0:dd:cc:bb:aa:00) containing an
                           injected 77 us unsolicited 0xd000 FIFO flush race packet shifting
                           Stream 0x01 op_seq +1 ahead of Stream 0x02, paired with a minimal
                           Wupper registers.yaml and kernel driver C snippet exhibiting
                           unvalidated remap_pfn_range() on a 0666 character device.
  5. 05_versal_4slr_xsa/ - Minimal 4-SLR xcvp1802 .xsa ZIP (xsa.xml, sysdef.xml, .hwh mapping
                           0x201_0000_0000 IPbus + 0x201_8000_0000 BRAM, .mmi placing RAMB36
                           X2Y48/X2Y49 in SLR0, EM_MICROBLAZE plm.elf stub at 0xF0200000,
                           4-SLR CDO v2.0 with SsitSyncSlaves barriers) + project-spec config
                           with inetd.conf telnetd audit finding.
"""

from __future__ import annotations

import argparse
import hashlib
import io
import json
import struct
import zipfile
import zlib
from pathlib import Path
from typing import Any, Dict, List, Sequence, Tuple

FIXED_ZIP_DT = (2026, 1, 1, 0, 0, 0)
RSRC_MAGIC = b"RSRC\r\n\x00\x03"
EMPTY_PASSWORD_MD5 = bytes.fromhex("d41d8cd98f00b204e9800998ecf8427e")

FDT_MAGIC = 0xD00DFEED
FDT_BEGIN_NODE = 0x00000001
FDT_END_NODE = 0x00000002
FDT_PROP = 0x00000003
FDT_END = 0x00000009

HSIO_ETHERTYPE = 0x8765
HOST_MAC_BYTES = bytes.fromhex("001b214f3dbc")
FPGA_MAC_BYTES = bytes.fromhex("e0ddccbbaa00")

EM_AARCH64 = 183
EM_MICROBLAZE = 189

PDI_SYNC_WORDS = (
    0xDD000000,
    0x44332211,
    0x88776655,
    0xCCBBAA99,
    0x00000000,
    0x584C4E58,
)
CDO_MAGIC = b"CDO\x00"
CDO_MOD_GENERIC = 0x01
CDO_CMD_SSIT_SYNC_MASTER = 0x0E
CDO_CMD_SSIT_SYNC_SLAVES = 0x0F
CDO_CMD_MARKER = 0x19


def _write_deterministic_zip(entries: Sequence[Tuple[str, bytes]]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for arcname, payload in entries:
            zi = zipfile.ZipInfo(filename=arcname, date_time=FIXED_ZIP_DT)
            zi.compress_type = zipfile.ZIP_DEFLATED
            zi.external_attr = 0o644 << 16
            zf.writestr(zi, payload)
    return buf.getvalue()


# ---------------------------------------------------------------------------
# 1. 01_ics_loop: Siemens STEP 7 (.zip) + NI LabVIEW (.vi)
# ---------------------------------------------------------------------------


def _build_dbf(
    version: int,
    fields: Sequence[Tuple[str, str, int, int]],
    rows: Sequence[Tuple[bool, Sequence[bytes]]],
) -> bytes:
    header_len = 32 + 32 * len(fields) + 1
    record_len = 1 + sum(f[2] for f in fields)
    hdr = bytearray(32)
    hdr[0] = version
    hdr[1:4] = bytes([126, 1, 1])  # 2026-01-01
    struct.pack_into("<IHH", hdr, 4, len(rows), header_len, record_len)

    out = bytearray(hdr)
    for name, ftype, flen, fdec in fields:
        fdesc = bytearray(32)
        encoded = name.encode("latin1")[:11]
        fdesc[: len(encoded)] = encoded
        fdesc[11] = ord(ftype)
        fdesc[16] = flen
        fdesc[17] = fdec
        out.extend(fdesc)
    out.append(0x0D)

    for deleted, vals in rows:
        rec = bytearray([0x2A if deleted else 0x20])
        for (_, _, flen, _), raw in zip(fields, vals):
            rec.extend(raw[:flen].ljust(flen, b" "))
        out.extend(rec)
    return bytes(out)


def _build_dbt_v4(blocks: Dict[int, bytes], block_size: int = 512) -> bytes:
    max_blk = max(blocks.keys(), default=0) + 1
    buf = bytearray(max_blk * block_size)
    struct.pack_into("<H", buf, 20, block_size)
    for idx, payload in blocks.items():
        off = idx * block_size
        total = len(payload) + 8
        buf[off : off + 8] = b"\xff\xff\x08\x00" + struct.pack("<I", total)
        buf[off + 8 : off + 8 + len(payload)] = payload
    return bytes(buf)


def _build_rsrc(
    resources: Sequence[Tuple[bytes, int, str, bytes]],
    *,
    file_type: bytes = b"LVIN",
    creator: bytes = b"LBVW",
) -> bytes:
    grouped: Dict[bytes, List[Tuple[int, str, bytes]]] = {}
    for rtype, rid, rname, payload in resources:
        grouped.setdefault(rtype, []).append((rid, rname, payload))

    data_sec = bytearray()
    ref_offsets_by_type: Dict[bytes, List[Tuple[int, int, int]]] = {}
    name_sec = bytearray()

    for rtype, items in grouped.items():
        refs: List[Tuple[int, int, int]] = []
        for rid, rname, payload in items:
            drel = len(data_sec)
            data_sec.extend(struct.pack(">I", len(payload)))
            data_sec.extend(payload)
            if rname:
                nb = rname.encode("cp1252")[:255]
                nrel = len(name_sec)
                name_sec.append(len(nb))
                name_sec.extend(nb)
            else:
                nrel = -1
            refs.append((rid, nrel, drel))
        ref_offsets_by_type[rtype] = refs

    data_off = 0x20
    data_size = len(data_sec)
    map_off = data_off + data_size
    type_list_off = 0x34
    num_types = len(grouped)
    type_dir_bytes = 4 + num_types * 12
    total_refs = sum(len(v) for v in grouped.values())
    ref_list_bytes = total_refs * 20
    name_list_off = (type_list_off + type_dir_bytes + ref_list_bytes) if name_sec else 0
    map_size = type_list_off + type_dir_bytes + ref_list_bytes + len(name_sec)

    header = struct.pack(
        ">8s4s4sIIII",
        RSRC_MAGIC,
        file_type,
        creator,
        map_off,
        map_size,
        data_off,
        data_size,
    )
    rmap = bytearray(header)
    rmap.extend(struct.pack(">IIIII", 0, 0, 0x20, type_list_off, name_list_off))
    rmap.extend(struct.pack(">I", num_types - 1))

    cur_ref_rel = type_dir_bytes
    ref_blob = bytearray()
    for rtype, items in grouped.items():
        rmap.extend(struct.pack(">4sII", rtype, len(items) - 1, cur_ref_rel))
        for rid, nrel, drel in ref_offsets_by_type[rtype]:
            ref_blob.extend(struct.pack(">iiIII", rid, nrel, 0, drel, 0))
            cur_ref_rel += 20

    rmap.extend(ref_blob)
    rmap.extend(name_sec)
    return bytes(header) + bytes(data_sec) + bytes(rmap)


def _zlib_lv_block(raw: bytes) -> bytes:
    return struct.pack(">I", len(raw)) + zlib.compress(raw, level=6)


def _build_01_ics_loop(out_dir: Path) -> Dict[str, str]:
    out_dir.mkdir(parents=True, exist_ok=True)

    symlist = _build_dbf(
        0x03,
        [
            ("_SKZ", "C", 24, 0),
            ("_OPIEC", "C", 12, 0),
            ("_DATATYP", "C", 10, 0),
            ("_COMMENT", "C", 60, 0),
        ],
        [
            (False, [b"OB_MainCycle", b"OB      1", b"OB      1", b"Cyclic PLC scan entry"]),
            (False, [b"FC_ClosedLoop", b"FC      1", b"FC      1", b"Telemetry and setpoint bridge"]),
            (False, [b"DB_TelemetryIn", b"DB     10", b"DB     10", b"Analog telemetry frame"]),
            (False, [b"DB_SetpointOut", b"DB     20", b"DB     20", b"Actuator setpoint frame"]),
        ],
    )

    # OB1: SET; SAVE; UC FC 1; BLD_CALL 0x0002; BEU
    mc7_ob1 = bytes.fromhex("681d682c3d01700b00026500")
    # FC1: OPN DB 10; L PIW 272; T DBW 0; OPN DB 20; L DBW 0; T PQW 10; BEU
    mc7_fc1 = bytes.fromhex("200a7e0201107e46000020147e4200007e06000a6500")

    subblk_dbf = _build_dbf(
        0x8B,
        [
            ("OBJECTID", "N", 6, 0),
            ("BLKLANG", "C", 5, 0),
            ("SUBBLKTYP", "C", 5, 0),
            ("BLKNUMBER", "C", 5, 0),
            ("BLKTOTLEN", "N", 6, 0),
            ("MC5LEN", "N", 6, 0),
            ("PASSWORD", "N", 4, 0),
            ("USERNAME", "C", 8, 0),
            ("BLOCKNAME", "C", 8, 0),
            ("MC5CODE", "M", 10, 0),
        ],
        [
            (
                False,
                [
                    b"1",
                    b"00004",
                    b"00008",
                    b"00001",
                    b"64",
                    str(len(mc7_ob1)).encode("ascii"),
                    b"0",
                    b"LABCTRL",
                    b"OB_Main",
                    b"1",
                ],
            ),
            (
                False,
                [
                    b"2",
                    b"00001",
                    b"00012",
                    b"00001",
                    b"64",
                    str(len(mc7_fc1)).encode("ascii"),
                    b"3",
                    b"LABCTRL",
                    b"FC_Loop",
                    b"2",
                ],
            ),
        ],
    )
    subblk_dbt = _build_dbt_v4({1: mc7_ob1, 2: mc7_fc1})

    ipverb = _build_dbf(
        0x03,
        [
            ("ID", "N", 4, 0),
            ("NAME", "C", 24, 0),
            ("UNSPEZ", "N", 2, 0),
            ("AUFBAU", "N", 2, 0),
            ("LOCTSAP_L", "N", 4, 0),
            ("LOCTSAP", "C", 16, 0),
            ("REMTSAP_L", "N", 4, 0),
            ("REMTSAP", "C", 16, 0),
        ],
        [(False, [b"1", b"ISO-on-TCP 1", b"1", b"0", b"5", b"TCP-1", b"0", b""])],
    )

    step7_zip_bytes = _write_deterministic_zip([
        ("MiniLabPlc/MiniLabPlc.s7p", b"\x00MiniLabPlc{11111111-2222-3333-4444-555555555555}"),
        ("MiniLabPlc/YDBs/1/SYMLIST.DBF", symlist),
        ("MiniLabPlc/ombstx/offline/00000001/SUBBLK.DBF", subblk_dbf),
        ("MiniLabPlc/ombstx/offline/00000001/SUBBLK.DBT", subblk_dbt),
        ("MiniLabPlc/CONN/S7wnrfc/IPVERB.DBF", ipverb),
    ])
    step7_path = out_dir / "simatic_closed_loop.zip"
    step7_path.write_bytes(step7_zip_bytes)

    # RFC 1006 COTP CR targeting TSAP "TCP-1" + S5 FETCH DB10 (18B) + S5 WRITE DB20 (18B)
    cotp_cr = bytes.fromhex("0300001c17e00000443100c0010ac1055443502d31c2055443502d31")
    s5_fetch_db10 = bytes.fromhex("0300001702f0805335100103050308010a00000009ff02")
    s5_write_db20 = (
        bytes.fromhex("0300002902f0805335100103030308011400000009ff02")
        + (b"\x01\xf4" * 9)
    )
    dfds_raw = (
        b"\x00" * 16
        + cotp_cr
        + b"\x00" * 8
        + s5_fetch_db10
        + b"\x00" * 8
        + s5_write_db20
        + b"\x00" * 16
    )
    strg_desc = b"RFC1006 TCP/102 supervisory bridge to 192.168.100.10 TSAP TCP-1"
    vi_bytes = _build_rsrc([
        (b"vers", 4, "", b"\x08\x20\x80\x00\x00\x00\x038.6\x00"),
        (b"BDPW", 0, "", EMPTY_PASSWORD_MD5 + b"\x00" * 32),
        (b"STRG", 0, "", struct.pack(">I", len(strg_desc)) + strg_desc),
        (b"LIvi", 0, "", b"\x00\x01LVIN\x10RFC1006_Read.vi\x00\x02LVIN\x11RFC1006_Write.vi"),
        (b"DFDS", 0, "", _zlib_lv_block(dfds_raw)),
        (b"BDHb", 0, "", _zlib_lv_block(b"TCP Open Connection 192.168.100.10:102 TSAP TCP-1")),
        (b"FPHb", 0, "", _zlib_lv_block(b"Telemetry DB10 / Setpoint DB20 Front Panel")),
        (b"VICD", 0, "", _zlib_lv_block(b"\x55\x89\xe5\xc3")),
    ])
    vi_path = out_dir / "ics_supervisory_loop.vi"
    vi_path.write_bytes(vi_bytes)

    return {
        "step7_zip": str(step7_path),
        "labview_vi": str(vi_path),
    }


# ---------------------------------------------------------------------------
# 2. 02_fpga_ltx: Vivado JSON v4.0 .ltx + paired .bit header
# ---------------------------------------------------------------------------


def _build_synthetic_bit(
    design: str = "daq_link_top;COMPRESS=FALSE;UserID=0XFFFFFFFF;Version=2023.2",
    part: str = "xc7k325tffg900-2",
    date_s: str = "2026/01/01",
    time_s: str = "00:00:00",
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


def _build_02_fpga_ltx(out_dir: Path) -> Dict[str, str]:
    out_dir.mkdir(parents=True, exist_ok=True)

    ltx_obj = {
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
                            "clk_input_freq_hz": "40079679",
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
                            "type": "ILA_V3",
                            "name": "u_ila_lpgbt",
                            "spec": "labtools_ila_v6",
                            "master": "axi_dbg_hub",
                            "clk_input_freq_hz": "40079679",
                            "uuid": "23E7D65A79BC59F7BC47406C1714DFAE",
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
                                            "name": "g_endpoints[0].pcie0/ep0/cfg_ltssm_state",
                                            "isBus": True,
                                            "subnets": [
                                                {"name": f"g_endpoints[0].pcie0/ep0/cfg_ltssm_state[{b}]"}
                                                for b in range(5, -1, -1)
                                            ],
                                        }
                                    ],
                                }
                            ],
                        },
                        {
                            "type": "AXIS_VIO_V1",
                            "name": "axis_vio_ctrl_0",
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
                                    "nets": [{"name": "lpgbt_align_done_in", "isBus": False}],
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
                                    "nets": [{"name": "gtwiz_reset_all_out", "isBus": False}],
                                },
                                {
                                    "name": "probe_out1",
                                    "id": 2,
                                    "type": "DATA",
                                    "direction": "OUT",
                                    "isVector": False,
                                    "leftIndex": 0,
                                    "rightIndex": 0,
                                    "portIndex": 1,
                                    "nets": [{"name": "daq_force_cal_pulse_out", "isBus": False}],
                                },
                            ],
                        },
                    ],
                }
            ],
        }
    }

    ltx_path = out_dir / "daq_link_top.ltx"
    bit_path = out_dir / "daq_link_top.bit"
    ltx_path.write_text(json.dumps(ltx_obj, indent=2) + "\n", encoding="utf-8")
    bit_path.write_bytes(_build_synthetic_bit())
    return {
        "ltx": str(ltx_path),
        "bit": str(bit_path),
    }


# ---------------------------------------------------------------------------
# 3. 03_zynqmp_aximap: Vivado .bd + IP-XACT + FDT .dtbo + ARM64 UIO/I2C ELF
# ---------------------------------------------------------------------------


def _align4(b: bytes) -> bytes:
    rem = len(b) % 4
    return b if rem == 0 else b + (b"\x00" * (4 - rem))


def _fdt_u32(*vals: int) -> bytes:
    return b"".join(struct.pack(">I", v & 0xFFFFFFFF) for v in vals)


def _fdt_strs(*vals: str) -> bytes:
    return b"".join(v.encode("ascii") + b"\x00" for v in vals)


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


def _a64_adrp(rd: int, pc: int, target: int) -> bytes:
    imm21 = ((target & ~0xFFF) - (pc & ~0xFFF)) >> 12
    immlo = imm21 & 0x3
    immhi = (imm21 >> 2) & 0x7FFFF
    insn = 0x90000000 | (immlo << 29) | (immhi << 5) | (rd & 0x1F)
    return struct.pack("<I", insn)


def _a64_add_imm(rd: int, rn: int, imm12: int) -> bytes:
    insn = 0x91000000 | ((imm12 & 0xFFF) << 10) | ((rn & 0x1F) << 5) | (rd & 0x1F)
    return struct.pack("<I", insn)


def _a64_movz_x(rd: int, imm16: int, hw: int = 0) -> bytes:
    insn = 0xD2800000 | ((hw & 3) << 21) | ((imm16 & 0xFFFF) << 5) | (rd & 0x1F)
    return struct.pack("<I", insn)


def _a64_movz_w(rd: int, imm16: int) -> bytes:
    insn = 0x52800000 | ((imm16 & 0xFFFF) << 5) | (rd & 0x1F)
    return struct.pack("<I", insn)


def _a64_bl(pc: int, target: int) -> bytes:
    off = ((target - pc) >> 2) & 0x03FFFFFF
    return struct.pack("<I", 0x94000000 | off)


def _a64_ret() -> bytes:
    return struct.pack("<I", 0xD65F03C0)


def _build_minimal_arm64_uio_i2c_elf() -> bytes:
    """Build a valid ELF64 EM_AARCH64 binary referencing /dev/uio0 and /dev/i2c-13 (I2C_SLAVE 0x703)."""
    base_va = 0x400000
    text_off = 0x1000
    rodata_off = 0x2000
    text_va = base_va + text_off
    rodata_va = base_va + rodata_off

    ro_items = [
        "/dev/i2c-13",
        "/dev/uio0",
        "Si5345",
        "libuio.so",
        "uio_find_by_uio_name",
        "emp_lpgbt_0",
        "emp_itkspp2_interface_10",
    ]
    rodata = bytearray()
    str_vas: Dict[str, int] = {}
    for item in ro_items:
        str_vas[item] = rodata_va + len(rodata)
        rodata.extend(item.encode("ascii") + b"\x00")
    while len(rodata) % 8:
        rodata.append(0)

    ioctl_va = text_va
    mmap_va = text_va + 4
    func_va = text_va + 8

    insns = [
        _a64_ret(),  # ioctl stub @ 0x401000
        _a64_ret(),  # mmap stub  @ 0x401004
        # daq_bus_init @ 0x401008: ioctl(fd, I2C_SLAVE=0x0703, 0x68) on /dev/i2c-13 (Si5345)
        _a64_adrp(0, func_va + 0, str_vas["/dev/i2c-13"]),
        _a64_add_imm(0, 0, str_vas["/dev/i2c-13"] & 0xFFF),
        _a64_adrp(3, func_va + 8, str_vas["Si5345"]),
        _a64_add_imm(3, 3, str_vas["Si5345"] & 0xFFF),
        _a64_movz_x(1, 0x0703),
        _a64_movz_w(2, 0x68),
        _a64_bl(func_va + 24, ioctl_va),
        # mmap(0, 0x4000, PROT_READ|PROT_WRITE, MAP_SHARED, fd, 0xA0000000) on /dev/uio0
        _a64_adrp(0, func_va + 28, str_vas["/dev/uio0"]),
        _a64_add_imm(0, 0, str_vas["/dev/uio0"] & 0xFFF),
        _a64_movz_x(1, 0x4000),
        _a64_movz_x(2, 3),
        _a64_movz_x(3, 1),
        _a64_movz_x(5, 0xA000, hw=1),
        _a64_bl(func_va + 52, mmap_va),
        _a64_ret(),
    ]
    text_bytes = b"".join(insns)

    # Symbol table (.symtab + .strtab)
    strtab = bytearray(b"\x00")
    syms = [
        ("ioctl", ioctl_va, 4),
        ("mmap", mmap_va, 4),
        ("daq_bus_init", func_va, len(text_bytes) - 8),
    ]
    sym_entries = [struct.pack("<IBBHQQ", 0, 0, 0, 0, 0, 0)]
    for sname, sva, ssz in syms:
        noff = len(strtab)
        strtab.extend(sname.encode("ascii") + b"\x00")
        st_info = (1 << 4) | 2  # STB_GLOBAL | STT_FUNC
        sym_entries.append(struct.pack("<IBBHQQ", noff, st_info, 0, 1, sva, ssz))
    symtab_bytes = b"".join(sym_entries)

    sh_names = ["", ".text", ".rodata", ".symtab", ".strtab", ".shstrtab"]
    shstr = bytearray()
    sh_offs: Dict[str, int] = {}
    for nm in sh_names:
        sh_offs[nm] = len(shstr)
        shstr.extend(nm.encode("ascii") + b"\x00")

    image = bytearray(rodata_off + len(rodata))
    image[text_off : text_off + len(text_bytes)] = text_bytes
    image[rodata_off : rodata_off + len(rodata)] = rodata
    load_filesz = len(image)

    sym_off = len(image)
    image.extend(symtab_bytes)
    str_off = len(image)
    image.extend(strtab)
    shstr_off = len(image)
    image.extend(shstr)
    while len(image) % 8:
        image.append(0)
    shoff = len(image)

    ehdr = struct.pack(
        "<16sHHIQQQIHHHHHH",
        b"\x7fELF\x02\x01\x01\x00" + (b"\x00" * 8),
        2,              # ET_EXEC
        EM_AARCH64,
        1,
        func_va,        # e_entry
        64,             # e_phoff
        shoff,          # e_shoff
        0,
        64,             # e_ehsize
        56,             # e_phentsize
        1,              # e_phnum
        64,             # e_shentsize
        6,              # e_shnum
        5,              # e_shstrndx
    )
    phdr = struct.pack(
        "<IIQQQQQQ",
        1,              # PT_LOAD
        5,              # PF_R | PF_X
        0,
        base_va,
        base_va,
        load_filesz,
        load_filesz,
        0x1000,
    )
    image[0:64] = ehdr
    image[64:120] = phdr

    def _shdr(
        name: str,
        sh_type: int,
        flags: int,
        addr: int,
        offset: int,
        size: int,
        link: int = 0,
        info: int = 0,
        align: int = 8,
        entsize: int = 0,
    ) -> bytes:
        return struct.pack(
            "<IIQQQQIIQQ",
            sh_offs[name],
            sh_type,
            flags,
            addr,
            offset,
            size,
            link,
            info,
            align,
            entsize,
        )

    shdrs = b"".join([
        _shdr("", 0, 0, 0, 0, 0, align=0),
        _shdr(".text", 1, 6, text_va, text_off, len(text_bytes), align=4),
        _shdr(".rodata", 1, 2, rodata_va, rodata_off, len(rodata), align=8),
        _shdr(".symtab", 2, 0, 0, sym_off, len(symtab_bytes), link=4, info=1, align=8, entsize=24),
        _shdr(".strtab", 3, 0, 0, str_off, len(strtab), align=1),
        _shdr(".shstrtab", 3, 0, 0, shstr_off, len(shstr), align=1),
    ])
    image.extend(shdrs)
    return bytes(image)


def _build_03_zynqmp_aximap(out_dir: Path) -> Dict[str, str]:
    out_dir.mkdir(parents=True, exist_ok=True)
    fw_dir = out_dir / "vivado_ip"
    fw_dir.mkdir(parents=True, exist_ok=True)

    bd_obj = {
        "design": {
            "design_info": {
                "boundary_crc": "0x4B94B93D4B94B93D",
                "device": "xczu4eg-fbvb900-1-e",
                "name": "zynqmp_emp_daq",
                "tool_version": "2023.2",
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
                "xlconcat_0": {
                    "vlnv": "xilinx.com:ip:xlconcat:2.1",
                    "parameters": {"NUM_PORTS": {"value": "8"}},
                },
                "xlconcat_1": {
                    "vlnv": "xilinx.com:ip:xlconcat:2.1",
                    "parameters": {"NUM_PORTS": {"value": "5"}},
                },
                "emp_lpgbt_0": {"vlnv": "user.org:user:emp_lpgbt:1.0", "parameters": {}},
                "emp_itkspp2_interface_0": {
                    "vlnv": "user.org:user:emp_itkspp2_interface:1.0",
                    "parameters": {},
                },
            },
            "interface_nets": {
                "zynq_ultra_ps_e_0_M_AXI_HPM0_FPD": {
                    "interface_ports": [
                        "ps8_0_axi_periph/S00_AXI",
                        "zynq_ultra_ps_e_0/M_AXI_HPM0_FPD",
                    ]
                },
                "ps8_0_axi_periph_M00_AXI": {
                    "interface_ports": ["ps8_0_axi_periph/M00_AXI", "emp_lpgbt_0/s_axi"]
                },
                "ps8_0_axi_periph_M01_AXI": {
                    "interface_ports": [
                        "ps8_0_axi_periph/M01_AXI",
                        "emp_itkspp2_interface_0/s_axi",
                    ]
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
                "xlconcat_0_dout": {"ports": ["xlconcat_0/dout", "zynq_ultra_ps_e_0/pl_ps_irq0"]},
                "xlconcat_1_dout": {"ports": ["xlconcat_1/dout", "zynq_ultra_ps_e_0/pl_ps_irq1"]},
                "emp_lpgbt_0_int": {"ports": ["emp_lpgbt_0/int_lpgbt_resp", "xlconcat_0/In0"]},
                "emp_itk_int": {"ports": ["emp_itkspp2_interface_0/intr_done", "xlconcat_1/In4"]},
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

    ipxact_xml = """<?xml version="1.0" encoding="UTF-8"?>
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
            <spirit:name>signature</spirit:name>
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
            <spirit:name>fifo_reset</spirit:name>
            <spirit:bitOffset>0</spirit:bitOffset>
            <spirit:bitWidth>2</spirit:bitWidth>
          </spirit:field>
          <spirit:field>
            <spirit:name>read_words</spirit:name>
            <spirit:bitOffset>16</spirit:bitOffset>
            <spirit:bitWidth>16</spirit:bitWidth>
          </spirit:field>
        </spirit:register>
      </spirit:addressBlock>
    </spirit:memoryMap>
  </spirit:memoryMaps>
</spirit:component>
"""

    dtbo_tree = (
        "",
        {"#address-cells": _fdt_u32(2), "#size-cells": _fdt_u32(2)},
        [
            (
                "fragment@0",
                {"target": _fdt_u32(0xFFFFFFFF)},
                [
                    (
                        "__overlay__",
                        {"firmware-name": _fdt_strs("zynqmp_emp_daq_wrapper.bit.bin")},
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
                        [
                            (
                                "emp_lpgbt_0@a0000000",
                                {
                                    "compatible": _fdt_strs("generic-uio"),
                                    "reg": _fdt_u32(0, 0xA0000000, 0, 0x4000),
                                    "interrupts": _fdt_u32(0, 89, 4),
                                    "interrupt-names": _fdt_strs("int_lpgbt_resp"),
                                },
                                [],
                            ),
                            (
                                "emp_itkspp2_interface_10@a00c0000",
                                {
                                    "compatible": _fdt_strs("generic-uio"),
                                    "reg": _fdt_u32(0, 0xA00C0000, 0, 0x10000),
                                    "interrupts": _fdt_u32(0, 108, 4),
                                    "interrupt-names": _fdt_strs("intr_done"),
                                },
                                [],
                            ),
                        ],
                    )
                ],
            ),
            (
                "__symbols__",
                {
                    "emp_lpgbt_0": _fdt_strs("/fragment@2/__overlay__/emp_lpgbt_0@a0000000"),
                    "emp_itkspp2_interface_10": _fdt_strs(
                        "/fragment@2/__overlay__/emp_itkspp2_interface_10@a00c0000"
                    ),
                },
                [],
            ),
            (
                "__fixups__",
                {
                    "fpga_full": _fdt_strs("/fragment@0:target:0"),
                    "amba": _fdt_strs("/fragment@1:target:0", "/fragment@2:target:0"),
                },
                [],
            ),
        ],
    )

    bd_path = fw_dir / "zynqmp_emp_daq.bd"
    ipxact_path = fw_dir / "component.xml"
    dtbo_path = out_dir / "zynqmp_emp_daq.dtbo"
    elf_path = out_dir / "zynqmp_uio_ctrl.elf"

    bd_path.write_text(json.dumps(bd_obj, indent=2) + "\n", encoding="utf-8")
    ipxact_path.write_text(ipxact_xml, encoding="utf-8")
    dtbo_path.write_bytes(_build_fdt(dtbo_tree))
    elf_path.write_bytes(_build_minimal_arm64_uio_i2c_elf())

    return {
        "vivado_dir": str(fw_dir),
        "bd": str(bd_path),
        "ipxact": str(ipxact_path),
        "dtbo": str(dtbo_path),
        "arm64_elf": str(elf_path),
    }


# ---------------------------------------------------------------------------
# 4. 04_daq_pcap_wupper: 24-packet 0x8765 PCAP (77 us race) + Wupper DMA audit
# ---------------------------------------------------------------------------


def _hsio_crc16_step_word(curr: int, word16: int) -> int:
    reg = ((curr & 0xFFFF) << 16) | (word16 & 0xFFFF)
    for _ in range(16):
        if reg & 0x80000000:
            reg = ((reg << 1) ^ (0x1021 << 16)) & 0xFFFFFFFF
        else:
            reg = (reg << 1) & 0xFFFFFFFF
    return (reg >> 16) & 0xFFFF


def _hsio_crc16(data: bytes, seed: int = HSIO_ETHERTYPE) -> int:
    crc = _hsio_crc16_step_word(0, seed & 0xFFFF)
    even_len = len(data) & ~1
    for off in range(0, even_len, 2):
        crc = _hsio_crc16_step_word(crc, (data[off] << 8) | data[off + 1])
    if len(data) & 1:
        crc = _hsio_crc16_step_word(crc, data[-1] << 8)
    return _hsio_crc16_step_word(crc, 0)


def _build_hsio_v2_frame(
    *,
    src: bytes,
    dst: bytes,
    seq: int,
    ops: Sequence[Tuple[int, int, bytes]],
    use_crc: bool = True,
    pad_to_eth64: bool = False,
) -> bytes:
    op_bytes = bytearray()
    for opcode, op_seq, payload in ops:
        op_bytes.extend(struct.pack(">HHH", opcode, op_seq, len(payload)) + payload)
    pack_len = 2 + 6 + len(op_bytes) + 2
    body = struct.pack(">HHH", seq & 0xFFFF, pack_len & 0xFFFF, len(ops)) + bytes(op_bytes)
    trailer = _hsio_crc16(body) if use_crc else 0x0000
    eth = dst + src + struct.pack(">H", HSIO_ETHERTYPE) + body + struct.pack(">H", trailer)
    if pad_to_eth64 and len(eth) < 64:
        eth += b"\x00" * (64 - len(eth))
    return eth


def _build_pcap_bytes(frames: Sequence[Tuple[int, int, bytes]]) -> bytes:
    out = bytearray(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
    for ts_sec, ts_usec, raw in frames:
        out.extend(struct.pack("<IIII", ts_sec, ts_usec, len(raw), len(raw)))
        out.extend(raw)
    return bytes(out)


def _build_04_daq_pcap_wupper(out_dir: Path) -> Dict[str, str]:
    out_dir.mkdir(parents=True, exist_ok=True)
    drv_dir = out_dir / "wupper_driver"
    (drv_dir / "regmap").mkdir(parents=True, exist_ok=True)
    (drv_dir / "drivers").mkdir(parents=True, exist_ok=True)

    frames: List[Tuple[int, int, bytes]] = []
    fpga_seq = 3288
    host_seq = 712

    # Packets 1..6: Two synchronized 3-stream 0xd004 capture bursts (op_seq = 200, 201)
    usec = 1000
    for burst_sq in (200, 201):
        for stream_id in (0x00, 0x01, 0x02):
            frames.append((
                100,
                usec,
                _build_hsio_v2_frame(
                    src=FPGA_MAC_BYTES,
                    dst=HOST_MAC_BYTES,
                    seq=fpga_seq,
                    ops=[(0xD004, burst_sq, bytes([stream_id, 0x00]) + (b"\x55" * 16))],
                ),
            ))
            fpga_seq += 1
            usec += 10

    # Packet 7 & 8: Host strobe delay step 0x0010 (reg 0x0009 <- 0x0701) + FPGA 0xaacc ACK
    frames.append((
        100,
        1200,
        _build_hsio_v2_frame(
            src=HOST_MAC_BYTES,
            dst=FPGA_MAC_BYTES,
            seq=host_seq,
            ops=[(0x0010, 26, struct.pack(">HH", 0x0009, 0x0701))],
            use_crc=False,
        ),
    ))
    frames.append((
        100,
        1250,
        _build_hsio_v2_frame(
            src=FPGA_MAC_BYTES,
            dst=HOST_MAC_BYTES,
            seq=fpga_seq,
            ops=[(0xAACC, 26, struct.pack(">H", host_seq))],
            pad_to_eth64=True,
        ),
    ))
    host_seq += 1
    fpga_seq += 1

    # Packet 9 (t = 1400 us): Host 0x0050 stream configuration command
    frames.append((
        100,
        1400,
        _build_hsio_v2_frame(
            src=HOST_MAC_BYTES,
            dst=FPGA_MAC_BYTES,
            seq=host_seq,
            ops=[(0x0050, 0, b"\x00\x01\x00\x00\x00\x01\x00\x01")],
            use_crc=False,
        ),
    ))
    # Packet 10 (t = 1477 us, +77 us race before ACK): Unsolicited FPGA 0xd000 FIFO flush on Stream 0x01
    frames.append((
        100,
        1477,
        _build_hsio_v2_frame(
            src=FPGA_MAC_BYTES,
            dst=HOST_MAC_BYTES,
            seq=fpga_seq,
            ops=[(0xD000, 202, bytes.fromhex("01001dc5501004000000"))],
            pad_to_eth64=True,
        ),
    ))
    fpga_seq += 1
    # Packet 11 (t = 1490 us): FPGA 0xaacc ACK for host seq 713
    frames.append((
        100,
        1490,
        _build_hsio_v2_frame(
            src=FPGA_MAC_BYTES,
            dst=HOST_MAC_BYTES,
            seq=fpga_seq,
            ops=[(0xAACC, 0, struct.pack(">H", host_seq))],
            pad_to_eth64=True,
        ),
    ))
    host_seq += 1
    fpga_seq += 1

    # Packets 12..20: Three 3-stream 0xd004 bursts where Stream 0x01 is shifted +1 ahead of Stream 0x02
    usec = 1600
    for base_sq in (202, 203, 204):
        for stream_id, op_sq in ((0x00, base_sq), (0x01, base_sq + 1), (0x02, base_sq)):
            frames.append((
                100,
                usec,
                _build_hsio_v2_frame(
                    src=FPGA_MAC_BYTES,
                    dst=HOST_MAC_BYTES,
                    seq=fpga_seq,
                    ops=[(0xD004, op_sq, bytes([stream_id, 0x00]) + (b"\xaa" * 16))],
                ),
            ))
            fpga_seq += 1
            usec += 10

    # Packets 21 & 22: Host strobe delay step (reg 0x0009 <- 0x0702) + FPGA 0xaacc ACK
    frames.append((
        100,
        1800,
        _build_hsio_v2_frame(
            src=HOST_MAC_BYTES,
            dst=FPGA_MAC_BYTES,
            seq=host_seq,
            ops=[(0x0010, 27, struct.pack(">HH", 0x0009, 0x0702))],
            use_crc=False,
        ),
    ))
    frames.append((
        100,
        1840,
        _build_hsio_v2_frame(
            src=FPGA_MAC_BYTES,
            dst=HOST_MAC_BYTES,
            seq=fpga_seq,
            ops=[(0xAACC, 27, struct.pack(">H", host_seq))],
            pad_to_eth64=True,
        ),
    ))
    fpga_seq += 1

    # Packets 23 & 24: Stream 0x01 (op_seq=206) vs Stream 0x02 (op_seq=205) confirming +1 shift
    frames.append((
        100,
        1900,
        _build_hsio_v2_frame(
            src=FPGA_MAC_BYTES,
            dst=HOST_MAC_BYTES,
            seq=fpga_seq,
            ops=[(0xD004, 206, b"\x01\x00" + (b"\xcc" * 16))],
        ),
    ))
    fpga_seq += 1
    frames.append((
        100,
        1910,
        _build_hsio_v2_frame(
            src=FPGA_MAC_BYTES,
            dst=HOST_MAC_BYTES,
            seq=fpga_seq,
            ops=[(0xD004, 205, b"\x02\x00" + (b"\xcc" * 16))],
        ),
    ))
    assert len(frames) == 24

    pcap_path = out_dir / "hsio_fifo_race_24pkt.pcap"
    pcap_path.write_bytes(_build_pcap_bytes(frames))

    regmap_yaml = """\
Registers:
  version: '5.5'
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

DMA_DESC:
  number: 8
  type: W
  entries:
    - name: DMA_DESC_{index}
      bitfield:
        - range: 127..64
          name: END_ADDRESS
        - range: 63..0
          name: START_ADDRESS
    - name: DMA_DESC_{index}a
      bitfield:
        - range: 127..64
          name: SW_POINTER
        - range: 11
          type: R
          name: FROMHOST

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

INT_VEC:
  number: 8
  type: W
  entries:
    - name: INT_VEC_{index}
      bitfield:
        - range: 63..0
          name: INT_ADDRESS

Bar2:
  entries:
    - name: CARD_TYPE
      offset: 0x00a0
      bitfield:
        - range: 31..0
          default: 712
"""

    wupper_h = """\
#ifndef _WUPPER_COMMON_H
#define _WUPPER_COMMON_H
#define WUPPER_MAGIC 'y'
#define GETCARDS _IOW(WUPPER_MAGIC, 1, int)
#define SETCARD  _IOR(WUPPER_MAGIC, 2, card_params_t*)
typedef struct {
    struct pci_dev *pciDevice;
    unsigned int slot;
    unsigned long int baseAddressBAR0;
    unsigned long int sizeBAR0;
} card_params_t;
#endif
"""

    wupper_c = """\
#define PCI_VENDOR_ID_WUPPER_FW  0x10ee
#define PCI_DEVICE_ID_WUPPER_FW1 0x7038
#define PCI_VENDOR_ID_CERN_FW    0x10dc
#define PCI_DEVICE_ID_CERN_FW1   0x0427

static struct pci_device_id WUPPER_IDs[] = {
  { PCI_DEVICE(PCI_VENDOR_ID_WUPPER_FW, PCI_DEVICE_ID_WUPPER_FW1) },
  { PCI_DEVICE(PCI_VENDOR_ID_CERN_FW, PCI_DEVICE_ID_CERN_FW1) },
  { 0, },
};

int wupper_mmap(struct file *file, struct vm_area_struct *vma)
{
  u32 msize = vma->vm_end - vma->vm_start;
  if (remap_pfn_range(vma, vma->vm_start, vma->vm_pgoff, msize, vma->vm_page_prot) != 0)
    return -EAGAIN;
  return 0;
}
"""

    init_sh = """\
#!/bin/sh
mknod /dev/cmem_rcc c 240 0
chmod 666 /dev/cmem_rcc
mknod /dev/flx0 c 241 0
chmod 666 /dev/flx0
"""

    yaml_path = drv_dir / "regmap" / "registers.yaml"
    yaml_versioned_path = drv_dir / "regmap" / "registers-5.5.yaml"
    yaml_path.write_text(regmap_yaml, encoding="utf-8")
    yaml_versioned_path.write_text(regmap_yaml, encoding="utf-8")
    (drv_dir / "drivers" / "wupper_common.h").write_text(wupper_h, encoding="utf-8")
    (drv_dir / "drivers" / "wupper.c").write_text(wupper_c, encoding="utf-8")
    (drv_dir / "drivers" / "flx-drivers").write_text(init_sh, encoding="utf-8")

    return {
        "pcap": str(pcap_path),
        "wupper_dir": str(drv_dir),
        "registers_yaml": str(yaml_path),
    }


# ---------------------------------------------------------------------------
# 5. 05_versal_4slr_xsa: 4-SLR xcvp1802 .xsa + plm.elf + CDO v2.0 + inetd.conf
# ---------------------------------------------------------------------------


def _build_microblaze_plm_elf(base_va: int = 0xF0200000) -> bytes:
    vec_words = [0xB000F020, 0xB8080050]
    text_words = [
        0xB000F020,
        0xB9F40010,
        0x10000000,
        0xB60F0008,
        0x10000000,
        0x30600001,
        0xB60F0008,
        0x10000000,
    ]
    vec_bytes = b"".join(struct.pack("<I", w) for w in vec_words)
    text_bytes = b"".join(struct.pack("<I", w) for w in text_words)
    text_va = base_va + 0x50
    banner = b"Versal Platform Loader and Manager Release 2023.2 (4-SLR SSIT)\x00"

    symbols = (
        ("XPlm_Init", text_va, 20, 2),
        ("XPlmi_SsitSyncSlaves", text_va + 0x14, 12, 2),
        ("XPlmi_SsitSyncMaster", text_va + 0x14, 12, 2),
        ("XLoader_LoadPdi", text_va + 0x14, 12, 2),
        ("XSecure_AesDecryptData", text_va + 0x14, 12, 2),
    )

    strtab = bytearray(b"\x00")
    sym_entries = [struct.pack("<IIIBBH", 0, 0, 0, 0, 0, 0)]
    for sname, sva, ssz, stype in symbols:
        noff = len(strtab)
        strtab.extend(sname.encode("ascii") + b"\x00")
        st_info = (1 << 4) | (stype & 0xF)
        sym_entries.append(struct.pack("<IIIBBH", noff, sva, ssz, st_info, 0, 2))
    symtab_bytes = b"".join(sym_entries)

    sh_names = ["", ".vectors.reset", ".text", ".rodata", ".symtab", ".strtab", ".shstrtab"]
    shstr = bytearray()
    name_offs: Dict[str, int] = {}
    for nm in sh_names:
        name_offs[nm] = len(shstr)
        shstr.extend(nm.encode("ascii") + b"\x00")

    load_off = 0x60
    pad_to_text = b"\x00" * (0x50 - len(vec_bytes))
    ro_va = text_va + len(text_bytes)
    load_blob = vec_bytes + pad_to_text + text_bytes + banner
    if (load_off + len(load_blob)) % 4:
        load_blob += b"\x00" * (4 - ((load_off + len(load_blob)) % 4))

    sym_off = load_off + len(load_blob)
    str_off = sym_off + len(symtab_bytes)
    shstr_off = str_off + len(strtab)
    after_strs = shstr_off + len(shstr)
    pad_sh = (4 - (after_strs % 4)) % 4
    shoff = after_strs + pad_sh

    e_ident = b"\x7fELF\x01\x01\x01" + (b"\x00" * 9)
    ehdr = e_ident + struct.pack(
        "<HHIIIIIHHHHHH",
        2,
        EM_MICROBLAZE,
        1,
        text_va,
        52,
        shoff,
        0,
        52,
        32,
        1,
        40,
        7,
        6,
    )
    phdr = struct.pack(
        "<8I",
        1,
        load_off,
        base_va,
        base_va,
        len(load_blob),
        len(load_blob) + 0x1000,
        7,
        0x10,
    )
    pre_pad = b"\x00" * (load_off - len(ehdr) - len(phdr))
    shdrs = b"".join([
        struct.pack("<10I", name_offs[""], 0, 0, 0, 0, 0, 0, 0, 0, 0),
        struct.pack("<10I", name_offs[".vectors.reset"], 1, 6, base_va, load_off, len(vec_bytes), 0, 0, 4, 0),
        struct.pack("<10I", name_offs[".text"], 1, 6, text_va, load_off + 0x50, len(text_bytes), 0, 0, 4, 0),
        struct.pack("<10I", name_offs[".rodata"], 1, 2, ro_va, load_off + 0x50 + len(text_bytes), len(banner), 0, 0, 4, 0),
        struct.pack("<10I", name_offs[".symtab"], 2, 0, 0, sym_off, len(symtab_bytes), 5, 1, 4, 16),
        struct.pack("<10I", name_offs[".strtab"], 3, 0, 0, str_off, len(strtab), 0, 0, 1, 0),
        struct.pack("<10I", name_offs[".shstrtab"], 3, 0, 0, shstr_off, len(shstr), 0, 0, 1, 0),
    ])
    return ehdr + phdr + pre_pad + load_blob + symtab_bytes + bytes(strtab) + bytes(shstr) + (b"\x00" * pad_sh) + shdrs


def _cdo_marker_words(marker_id: int, text: str) -> List[int]:
    raw = text.encode("ascii") + b"\x00"
    if len(raw) % 4:
        raw += b"\x00" * (4 - (len(raw) % 4))
    payload = [marker_id] + [struct.unpack_from("<I", raw, i)[0] for i in range(0, len(raw), 4)]
    hdr = (len(payload) << 16) | (CDO_MOD_GENERIC << 8) | CDO_CMD_MARKER
    return [hdr] + payload


def _build_4slr_pdi_with_ssit_barriers() -> bytes:
    sync_hdr = b"".join(struct.pack("<I", w) for w in PDI_SYNC_WORDS)
    words: List[int] = []
    words.extend(_cdo_marker_words(0x64, "PMC_METADATA"))
    words.extend(_cdo_marker_words(0x02, "top_template_vpk180"))
    words.extend(_cdo_marker_words(0x04, "xcvp1802-lsvc4072-2MP-e-S"))
    # SsitSyncSlaves command (mask=0x7 for SLR1..SLR3, timeout_ms=1000)
    ssit_slaves_hdr = (2 << 16) | (CDO_MOD_GENERIC << 8) | CDO_CMD_SSIT_SYNC_SLAVES
    words.extend([ssit_slaves_hdr, 0x00000007, 0x000003E8])
    ssit_master_hdr = (0 << 16) | (CDO_MOD_GENERIC << 8) | CDO_CMD_SSIT_SYNC_MASTER
    words.append(ssit_master_hdr)

    prefix = 4
    magic_u32 = struct.unpack("<I", CDO_MAGIC)[0]
    version = 0x00000200  # CDO v2.0
    length_w = len(words)
    checksum = (~(prefix + magic_u32 + version + length_w)) & 0xFFFFFFFF
    cdo_blob = (
        struct.pack("<I", prefix)
        + CDO_MAGIC
        + struct.pack("<III", version, length_w, checksum)
        + b"".join(struct.pack("<I", w) for w in words)
    )
    return sync_hdr + (b"\x00" * 64) + cdo_blob


def _build_05_versal_4slr_xsa(out_dir: Path) -> Dict[str, str]:
    ps_dir = out_dir / "project-spec"
    (ps_dir / "hw-description").mkdir(parents=True, exist_ok=True)
    (ps_dir / "configs" / "busybox").mkdir(parents=True, exist_ok=True)

    xsa_xml = """<?xml version="1.0" encoding="UTF-8"?>
<Root VersionMajor="1" VersionMinor="15">
  <GenAppInfo Name="Vivado" Version="2023.2" CL="4029153" TimeStamp="2026-01-01T00:00:00Z"/>
  <DSA Vendor="xilinx" BoardId="vpk180" DcpEncrypt="false" Unified="true" Fixed="true">
    <Build UsesPR="false" PlatformState="post_route" AcceleratorBinaryContent="pdi" TopModuleName="top_template_vpk180"/>
    <Board Name="xilinx.com:vpk180:1.1" Vendor="xilinx.com" Part="xcvp1802-lsvc4072-2MP-e-S" BoardPart="xilinx.com:vpk180:part0:1.1"/>
    <Devices>
      <Device Name="fpga0" Type="8" FpgaDevice="versal:xcvp1802:lsvc4072:-2MP:e:S"/>
    </Devices>
  </DSA>
</Root>
"""

    sysdef_xml = """<?xml version="1.0" encoding="UTF-8"?>
<Project Version="1" Minor="7">
  <TOOL_VERSION Version="2023.2"/>
  <SYSTEMINFO BOARD="xilinx.com:vpk180:1.1" PART="xcvp1802-lsvc4072-2MP-e-S" ARCH="versal" PACKAGE="lsvc4072" DEVICE="xcvp1802" SPEED="-2MP"/>
  <PART Name="xcvp1802-lsvc4072-2MP-e-S">
    <SSIT IS_SSIT="1"/>
    <NUM_OF_SLRS Value="4"/>
  </PART>
  <HIERARCHY Name="top_template_vpk180"/>
  <File Type="HW_HANDOFF" Name="vpk180_ipb.hwh" BD_TYPE="DEFAULT_BD" DESIGN_HIERARCHY="vpk180_bd/vpk180_ipb_i"/>
  <File Type="BDA" Name="vpk180_ipb.bda"/>
  <File Type="MMI" Name="top_template_vpk180.mmi"/>
</Project>
"""

    hwh_xml = """<?xml version="1.0" encoding="UTF-8"?>
<EDKSYSTEM EDWVERSION="1.2" TIMESTAMP="2026-01-01T00:00:00Z" VIVADOVERSION="2023.2">
  <SYSTEMINFO ARCH="versal" BOARD="xilinx.com:vpk180:part0:1.1" DEVICE="xcvp1802" NAME="vpk180_ipb" PACKAGE="lsvc4072" SPEEDGRADE="-2MP"/>
  <MODULES>
    <MODULE INSTANCE="versal_cips_0" MODTYPE="versal_cips" VLNV="xilinx.com:ip:versal_cips:3.4">
      <MEMORYMAP>
        <MEMRANGE ADDRESSBLOCK="C0_DDR_LOW0" BASEVALUE="0x00000000" HIGHVALUE="0x7FFFFFFF" INSTANCE="axi_noc_0" IS_DATA="TRUE" IS_INSTRUCTION="TRUE" MASTERBUSINTERFACE="FPD_CCI_NOC_0" MEMTYPE="MEMORY" SLAVEBUSINTERFACE="S00_AXI"/>
        <MEMRANGE ADDRESSBLOCK="Reg" BASEVALUE="0x20100000000" HIGHVALUE="0x2010000FFFF" INSTANCE="ipb_axi" IS_DATA="TRUE" IS_INSTRUCTION="FALSE" MASTERBUSINTERFACE="FPD_CCI_NOC_0" MEMTYPE="REGISTER" SLAVEBUSINTERFACE="ipb_axi"/>
        <MEMRANGE ADDRESSBLOCK="Mem0" BASEVALUE="0x20180000000" HIGHVALUE="0x20180001FFF" INSTANCE="axi_bram_ctrl_1" IS_DATA="TRUE" IS_INSTRUCTION="TRUE" MASTERBUSINTERFACE="LPD_AXI_NOC_0" MEMTYPE="MEMORY" SLAVEBUSINTERFACE="S_AXI"/>
      </MEMORYMAP>
      <PORTS>
        <PORT CLKFREQUENCY="99999901" DIR="O" NAME="pl0_ref_clk" SIGIS="clk" SIGNAME="cips_pl0_clk"/>
      </PORTS>
    </MODULE>
    <MODULE INSTANCE="axi_bram_ctrl_1" MODTYPE="axi_bram_ctrl" VLNV="xilinx.com:ip:axi_bram_ctrl:4.1"/>
  </MODULES>
</EDKSYSTEM>
"""

    bda_json = json.dumps({
        "graphjs": {
            "version": "1.0",
            "vertices": {
                "V0": {"VM": "vpk180_ipb", "VT": "BC"},
                "V1": {
                    "VM": "ipb_reg_seg",
                    "VT": "AC",
                    "MX": "/versal_cips_0",
                    "MI": "FPD_CCI_NOC_0",
                    "SI": "ipb_axi",
                    "SF": "ipb_axi",
                    "SS": "Reg",
                    "SV": "user.org:ipbus:ipb_axi:1.0",
                    "BA": "0x20100000000",
                    "HA": "0x2010000FFFF",
                    "TU": "register",
                },
            },
            "edges": [{"src": "V0", "trg": "V1"}],
        }
    })

    mmi_xml = """<?xml version="1.0" encoding="UTF-8"?>
<MemInfo Version="1" Minor="9">
  <MemoryArray InstPath="vpk180_bd/vpk180_ipb_i/axi_bram_ctrl_1_bram" MemoryPrimitive="block" MemoryConfiguration="enabled_configuration">
    <MemoryLayout Name="axi_bram_ctrl_1_bram" CoreMemory_Width="32" MemoryType="RAM_TDP">
      <BRAM MemType="RAMB36" Placement="X2Y49" Read_Width_A="18" Read_Width_B="18" SLR_INDEX="0">
        <DataWidth_PortA MSB="15" LSB="0"/>
        <AddressRange_PortA Begin="0" End="2047"/>
        <BitLayout_PortA pattern="p0_d8_p0_d8"/>
        <Parity ON="false" NumBits="0"/>
      </BRAM>
      <BRAM MemType="RAMB36" Placement="X2Y48" Read_Width_A="18" Read_Width_B="18" SLR_INDEX="0">
        <DataWidth_PortA MSB="31" LSB="16"/>
        <AddressRange_PortA Begin="0" End="2047"/>
        <BitLayout_PortA pattern="p0_d8_p0_d8"/>
        <Parity ON="false" NumBits="0"/>
      </BRAM>
    </MemoryLayout>
  </MemoryArray>
  <Config>
    <Option Name="Part" Val="xcvp1802-lsvc4072-2MP-e-S"/>
  </Config>
</MemInfo>
"""

    bif_text = """bitstream_master:
{
 id_code = 0x14d14093
 image
 {
  name = pmc_subsys
  id = 0x1c000001
  partition
  {
   id = 0x01
   type = bootloader
   slr = 0
   file = gen_files/plm.elf
  }
 }
}
"""

    plm_elf = _build_microblaze_plm_elf(0xF0200000)
    pdi_4slr = _build_4slr_pdi_with_ssit_barriers()
    xsa_entries: List[Tuple[str, bytes]] = [
        ("xsa.xml", xsa_xml.encode("utf-8")),
        ("sysdef.xml", sysdef_xml.encode("utf-8")),
        ("vpk180_ipb.hwh", hwh_xml.encode("utf-8")),
        ("vpk180_ipb.bda", bda_json.encode("utf-8")),
        ("top_template_vpk180.mmi", mmi_xml.encode("utf-8")),
        ("top_template_vpk180.bif", bif_text.encode("utf-8")),
        ("pdi_files/gen_files/plm.elf", plm_elf),
        ("pdi_files/versal_4slr_master.pdi", pdi_4slr),
    ]
    for slr_idx in range(4):
        ascii_cdo = (
            "version 2.0\n"
            f'marker 0x64 "PMC_DATA_SLR{slr_idx}"\n'
            'marker 0x2 "top_template_vpk180"\n'
            'marker 0x4 "xcvp1802-lsvc4072-2MP-e-S"\n'
            f'marker 0x5 "{slr_idx}"\n'
            "ssit_sync_slaves 0x7 1000\n"
        )
        xsa_entries.append((f"pdi_files/gen_files/pmc_data_slr_{slr_idx}.cdo", ascii_cdo.encode("utf-8")))

    xsa_bytes = _write_deterministic_zip(xsa_entries)
    xsa_path = ps_dir / "hw-description" / "system.xsa"
    xsa_path.write_bytes(xsa_bytes)

    (ps_dir / "configs" / "config").write_text(
        'CONFIG_SUBSYSTEM_MACHINE_NAME="versal-vpk180-reva"\n'
        'CONFIG_SUBSYSTEM_HOSTNAME="versal-4slr-lab"\n'
        'CONFIG_SUBSYSTEM_ETHERNET_VERSAL_CIPS_0_PSPMC_0_PSV_ETHERNET_0_MAC="e0:dd:cc:bb:aa:b5"\n'
        'CONFIG_SUBSYSTEM_ETHERNET_VERSAL_CIPS_0_PSPMC_0_PSV_ETHERNET_0_IP_ADDRESS="192.168.200.181"\n',
        encoding="utf-8",
    )
    (ps_dir / "configs" / "rootfs_config").write_text(
        "CONFIG_system-versal=y\n"
        "CONFIG_tcf-agent=y\n"
        "CONFIG_imagefeature-debug-tweaks=y\n",
        encoding="utf-8",
    )
    inetd_path = ps_dir / "configs" / "busybox" / "inetd.conf"
    inetd_path.write_text(
        "# Lab BusyBox inetd configuration\n"
        "telnet\tstream\ttcp\tnowait\troot\ttelnetd\ttelnetd -i\n",
        encoding="utf-8",
    )

    return {
        "target_dir": str(out_dir),
        "project_spec_dir": str(ps_dir),
        "xsa": str(xsa_path),
        "inetd_conf": str(inetd_path),
    }


def build_all_synthetic_targets(base_dir: Path) -> Dict[str, Any]:
    """Synthesize all five clean-room cyber-physical targets under base_dir."""
    base_dir = Path(base_dir).resolve()
    base_dir.mkdir(parents=True, exist_ok=True)

    targets = {
        "01_ics_loop": _build_01_ics_loop(base_dir / "01_ics_loop"),
        "02_fpga_ltx": _build_02_fpga_ltx(base_dir / "02_fpga_ltx"),
        "03_zynqmp_aximap": _build_03_zynqmp_aximap(base_dir / "03_zynqmp_aximap"),
        "04_daq_pcap_wupper": _build_04_daq_pcap_wupper(base_dir / "04_daq_pcap_wupper"),
        "05_versal_4slr_xsa": _build_05_versal_4slr_xsa(base_dir / "05_versal_4slr_xsa"),
    }

    total_bytes = 0
    file_digests: Dict[str, Dict[str, Any]] = {}
    for fpath in sorted(base_dir.rglob("*")):
        if fpath.is_file():
            raw = fpath.read_bytes()
            total_bytes += len(raw)
            rel = fpath.relative_to(base_dir).as_posix()
            file_digests[rel] = {
                "size_bytes": len(raw),
                "sha256": hashlib.sha256(raw).hexdigest(),
            }

    return {
        "base_dir": str(base_dir),
        "total_files": len(file_digests),
        "total_bytes": total_bytes,
        "targets": targets,
        "files": file_digests,
    }


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Synthesize deterministic clean-room targets for the Ablation Cyber-Physical Mini-Lab."
    )
    parser.add_argument(
        "--out-dir",
        type=Path,
        default=Path(__file__).resolve().parent / "_targets",
        help="Destination directory for synthesized cyber-physical targets",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit JSON manifest of synthesized files and SHA-256 digests",
    )
    args = parser.parse_args(argv)
    manifest = build_all_synthetic_targets(args.out_dir)
    if args.json:
        print(json.dumps(manifest, indent=2))
    else:
        print(
            f"Synthesized {manifest['total_files']} clean-room files "
            f"({manifest['total_bytes']} bytes) in {manifest['base_dir']}"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
