"""Tests for ablation.analyzers.hw_bus_mapper."""

from __future__ import annotations

import struct
from pathlib import Path

import pytest

import ablation.analyzers.hw_bus_mapper as hbm_mod
from ablation.analyzers.hw_bus_mapper import (
    BusDeviceRef,
    HwBusMapReport,
    HwBusMapper,
    IoctlCallSite,
    MmapRange,
    decode_ioctl_request,
)


CERN_PLL = Path(
    "/media/cowboy/research/CERN/Boutique/07-analysis-and-findings/analysis/"
    "emp-rootfs/extracted/usr/local/bin/pll_cmd_line"
)
CERN_SFP = Path(
    "/media/cowboy/research/CERN/Boutique/07-analysis-and-findings/analysis/"
    "emp-rootfs/extracted/usr/local/bin/sfp_cmd_line"
)


class _DummyContext:
    def __init__(
        self,
        *,
        path: str = "",
        arch: str = "arm64",
        base_va: int = 0x400000,
        plt: dict[int, str] | None = None,
        exports: dict[str, int] | None = None,
        strings: dict[int, str] | None = None,
        func_starts: list[int] | None = None,
        call_edges: list[tuple[int, int, str]] | None = None,
        callers: dict[str, list[tuple[int, str]]] | None = None,
    ) -> None:
        self.path = path
        self.arch = arch
        self.base_va = base_va
        self.plt = plt or {}
        self.exports = exports or {}
        self.strings = strings or {}
        self.func_starts = func_starts or []
        self.call_edges = call_edges or []
        self._callers = callers or {}

    def callers_of(self, sym):
        if isinstance(sym, str):
            return list(self._callers.get(sym, []))
        return []

    def name(self, va: int) -> str:
        for sym, eva in self.exports.items():
            if eva == va:
                return sym
        return self.plt.get(va, f"0x{va:x}")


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


class TestDeviceAndIoctlDecoding:
    def test_decode_ioctl_requests(self):
        assert decode_ioctl_request(0x0703) == "I2C_SLAVE"
        assert decode_ioctl_request(0x0706) == "I2C_SLAVE_FORCE"
        assert decode_ioctl_request(0x0707) == "I2C_RDWR"
        assert decode_ioctl_request(0x0720) == "I2C_SMBUS"
        assert decode_ioctl_request(0x0705) == "I2C_FUNCS"
        assert decode_ioctl_request(0x40016B01) == "SPI_IOC_WR_MODE"
        assert decode_ioctl_request(0x80046B04) == "SPI_IOC_RD_MAX_SPEED_HZ"
        assert decode_ioctl_request(0x40206B00) == "SPI_IOC_MESSAGE(32)"
        assert decode_ioctl_request(None) == "UNKNOWN"

    def test_extracts_all_bus_device_types(self):
        ctx = _DummyContext(
            arch="mips32",  # unsupported arch -> tests device recovery without disasm
            strings={
                0x1000: "Opening /dev/i2c-13",
                0x1020: "/dev/spidev0.1",
                0x1040: "/dev/uio0",
                0x1060: "/dev/mem",
                0x1080: "/dev/xdevcfg",
                0x10A0: "/dev/fpga0",
                0x10C0: "/dev/gpiochip0",
                0x10E0: "Si5345-RevD and SFP+ link",
            },
        )
        rpt = HwBusMapper.from_context(ctx).analyze()
        by_path = {d.device_path: d.bus_type for d in rpt.devices}
        assert by_path == {
            "/dev/i2c-13": "i2c",
            "/dev/spidev0.1": "spi",
            "/dev/uio0": "uio",
            "/dev/mem": "devmem",
            "/dev/xdevcfg": "fpga",
            "/dev/fpga0": "fpga",
            "/dev/gpiochip0": "gpio",
        }
        assert "Si5345" in rpt.ic_hints
        assert "SFP+" in rpt.ic_hints
        assert rpt.ioctls == []
        assert rpt.mmaps == []
        severities = {f["severity"] for f in rpt.findings}
        assert "HIGH" in severities
        assert "MEDIUM" in severities


class TestSyntheticCodeRecovery:
    def test_arm64_ioctl_and_mmap_recovery(self, tmp_path: Path):
        base = 0x400000
        buf = bytearray(0x4000)
        # Put strings at 0x402100 and 0x402200
        str_dev_va = base + 0x2100
        str_ic_va = base + 0x2200
        buf[0x2100 : 0x2100 + 12] = b"/dev/i2c-1\x00\x00"
        buf[0x2200 : 0x2200 + 8] = b"Si5345\x00\x00"

        plt_ioctl = base + 0x0800
        plt_mmap = base + 0x0820

        # Function 1 at 0x401000: references /dev/i2c-1 + Si5345, calls ioctl(fd, I2C_SLAVE, 0x68)
        f1_va = base + 0x1000
        code1 = b"".join(
            [
                _a64_adrp(0, f1_va + 0, str_dev_va),
                _a64_add_imm(0, 0, str_dev_va & 0xFFF),
                _a64_adrp(3, f1_va + 8, str_ic_va),
                _a64_add_imm(3, 3, str_ic_va & 0xFFF),
                _a64_movz_x(1, 0x0703),
                _a64_movz_w(2, 0x68),
                _a64_bl(f1_va + 24, plt_ioctl),
                _a64_ret(),
            ]
        )
        buf[0x1000 : 0x1000 + len(code1)] = code1

        # Function 2 at 0x401100: calls mmap(0, 0x1000, 3, 1, fd, 0x43c00000)
        f2_va = base + 0x1100
        code2 = b"".join(
            [
                _a64_movz_x(1, 0x1000),
                _a64_movz_x(2, 3),
                _a64_movz_x(3, 1),
                _a64_movz_x(5, 0x43C0, hw=1),
                _a64_bl(f2_va + 16, plt_mmap),
                _a64_ret(),
            ]
        )
        buf[0x1100 : 0x1100 + len(code2)] = code2

        bin_path = tmp_path / "synth_arm64.bin"
        bin_path.write_bytes(bytes(buf))

        ctx = _DummyContext(
            path=str(bin_path),
            arch="arm64",
            base_va=base,
            plt={plt_ioctl: "ioctl", plt_mmap: "mmap"},
            exports={"cfg_pll": f1_va, "map_axi": f2_va},
            strings={str_dev_va: "/dev/i2c-1", str_ic_va: "Si5345"},
            func_starts=[f1_va, f2_va, base + 0x1200],
            callers={
                "ioctl": [(f1_va, "cfg_pll")],
                "mmap": [(f2_va, "map_axi")],
            },
        )
        mapper = HwBusMapper.from_context(ctx)
        rpt = mapper.scan()

        assert len(rpt.devices) == 1
        assert rpt.devices[0].device_path == "/dev/i2c-1"
        assert "cfg_pll" in rpt.devices[0].xref_funcs

        assert len(rpt.ioctls) == 1
        io = rpt.ioctls[0]
        assert io.func_name == "cfg_pll"
        assert io.request_code == 0x0703
        assert io.request_name == "I2C_SLAVE"
        assert io.arg_hint == "0x68"
        assert "/dev/i2c-1" in io.device_hints
        assert "Si5345" in io.device_hints

        assert len(rpt.mmaps) == 1
        mm = rpt.mmaps[0]
        assert mm.func_name == "map_axi"
        assert mm.length == 0x1000
        assert mm.prot == 3
        assert mm.flags == 1
        assert mm.phys_offset == 0x43C00000

        d = rpt.to_dict()
        assert d["arch"] == "arm64"
        assert d["ioctls"][0]["request_name"] == "I2C_SLAVE"
        assert "cfg_pll" in mapper.report(rpt)

    def test_x86_64_ioctl_and_mmap_recovery(self, tmp_path: Path):
        base = 0x400000
        buf = bytearray(0x4000)
        str_va = base + 0x2000
        buf[0x2000 : 0x2000 + 10] = b"/dev/mem\x00\x00"

        plt_ioctl = base + 0x0500
        plt_mmap = base + 0x0520
        f_va = base + 0x1000
        pc = f_va

        chunks = []
        # lea rdi, [rip + disp] -> str_va (7 bytes)
        chunks.append(b"\x48\x8d\x3d" + struct.pack("<i", str_va - (pc + 7)))
        pc += 7
        # mov esi, 0x707 (5 bytes)
        chunks.append(b"\xbe" + struct.pack("<I", 0x0707))
        pc += 5
        # xor edx, edx (2 bytes)
        chunks.append(b"\x31\xd2")
        pc += 2
        # call plt_ioctl (5 bytes)
        chunks.append(b"\xe8" + struct.pack("<i", plt_ioctl - (pc + 5)))
        pc += 5
        # mov esi, 0x2000 (length)
        chunks.append(b"\xbe" + struct.pack("<I", 0x2000))
        pc += 5
        # mov edx, 3 (prot)
        chunks.append(b"\xba" + struct.pack("<I", 3))
        pc += 5
        # mov ecx, 1 (flags)
        chunks.append(b"\xb9" + struct.pack("<I", 1))
        pc += 5
        # mov r9d, 0x80000000 (phys_offset)
        chunks.append(b"\x41\xb9" + struct.pack("<I", 0x80000000))
        pc += 6
        # call plt_mmap (5 bytes)
        chunks.append(b"\xe8" + struct.pack("<i", plt_mmap - (pc + 5)))
        pc += 5
        chunks.append(b"\xc3")

        code = b"".join(chunks)
        buf[0x1000 : 0x1000 + len(code)] = code
        bin_path = tmp_path / "synth_x64.bin"
        bin_path.write_bytes(bytes(buf))

        ctx = _DummyContext(
            path=str(bin_path),
            arch="x86_64",
            base_va=base,
            plt={plt_ioctl: "ioctl", plt_mmap: "mmap"},
            exports={"main": f_va},
            strings={str_va: "/dev/mem"},
            func_starts=[f_va, base + 0x1200],
            callers={"ioctl": [(f_va, "main")], "mmap": [(f_va, "main")]},
        )
        rpt = HwBusMapper.from_context(ctx).analyze()
        assert len(rpt.devices) == 1
        assert rpt.devices[0].bus_type == "devmem"
        assert "main" in rpt.devices[0].xref_funcs
        assert len(rpt.ioctls) == 1
        assert rpt.ioctls[0].request_code == 0x0707
        assert rpt.ioctls[0].request_name == "I2C_RDWR"
        assert rpt.ioctls[0].arg_hint == "0x0"
        assert len(rpt.mmaps) == 1
        assert rpt.mmaps[0].length == 0x2000
        assert rpt.mmaps[0].prot == 3
        assert rpt.mmaps[0].flags == 1
        assert rpt.mmaps[0].phys_offset == 0x80000000


class TestGracefulFallbacks:
    def test_missing_capstone_degrades_gracefully(self, monkeypatch):
        monkeypatch.setattr(hbm_mod, "_CS_OK", False)
        ctx = _DummyContext(
            arch="arm64",
            strings={0x2000: "/dev/spidev1.0", 0x2020: "LMK04828"},
            callers={"ioctl": [(0x401000, "spi_xfer")]},
        )
        rpt = HwBusMapper.from_context(ctx).analyze()
        assert [d.device_path for d in rpt.devices] == ["/dev/spidev1.0"]
        assert "LMK04828" in rpt.ic_hints
        assert rpt.ioctls == []
        assert rpt.mmaps == []

    def test_empty_callers_static_binary_degrades_gracefully(self):
        ctx = _DummyContext(
            arch="arm64",
            plt={},
            strings={0x2000: "/dev/uio2"},
            callers={},
        )
        rpt = HwBusMapper.from_context(ctx).analyze()
        assert [d.device_path for d in rpt.devices] == ["/dev/uio2"]
        assert rpt.ioctls == []
        assert rpt.mmaps == []

    def test_non_matching_binary_raw_fallback_does_not_crash(self, tmp_path: Path):
        plain_bin = tmp_path / "plain.bin"
        plain_bin.write_bytes(b"\x7fELF\x02\x01\x01" + b"\x00" * 57 + b"hello world si5345\x00")
        ctx = _DummyContext(
            path=str(plain_bin),
            arch="arm64",
            plt={},
            strings={},
            callers={},
        )
        rpt = HwBusMapper.from_context(ctx).analyze()
        assert rpt.devices == []
        assert rpt.ioctls == []
        assert rpt.mmaps == []
        assert "Si5345" in rpt.ic_hints


@pytest.mark.skipif(
    not (CERN_PLL.is_file() and CERN_SFP.is_file()),
    reason="CERN EMP binaries not present",
)
def test_cern_emp_pll_and_sfp_cmd_line():
    pll_rpt = HwBusMapper.from_path(str(CERN_PLL)).analyze()
    assert pll_rpt.arch == "arm64"
    assert any(d.device_path == "/dev/i2c-13" and d.bus_type == "i2c" for d in pll_rpt.devices)
    i2c13 = next(d for d in pll_rpt.devices if d.device_path == "/dev/i2c-13")
    assert len(i2c13.xref_funcs) >= 1
    assert "Si5345" in pll_rpt.ic_hints
    assert any(
        io.request_code == 0x0703
        and io.request_name == "I2C_SLAVE"
        and "/dev/i2c-13" in io.device_hints
        and "Si5345" in io.device_hints
        for io in pll_rpt.ioctls
    )

    sfp_rpt = HwBusMapper.from_path(str(CERN_SFP)).analyze()
    assert sfp_rpt.arch == "arm64"
    assert any(d.device_path == "/dev/i2c-5" and d.bus_type == "i2c" for d in sfp_rpt.devices)
    i2c5 = next(d for d in sfp_rpt.devices if d.device_path == "/dev/i2c-5")
    assert len(i2c5.xref_funcs) >= 1
    assert "SFP+" in sfp_rpt.ic_hints
    assert any(
        io.request_code == 0x0703
        and io.request_name == "I2C_SLAVE"
        and "/dev/i2c-5" in io.device_hints
        and "SFP+" in io.device_hints
        for io in sfp_rpt.ioctls
    )
