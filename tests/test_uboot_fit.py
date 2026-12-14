"""Unit and live read-only tests for ablation.analyzers.uboot_fit."""

from __future__ import annotations

import hashlib
import json
import struct
import zlib
from pathlib import Path
from typing import Dict, List, Optional, Tuple

import pytest

from ablation.analyzers.uboot_fit import (
    FDT_BEGIN_NODE,
    FDT_END,
    FDT_END_NODE,
    FDT_MAGIC,
    FDT_PROP,
    IH_TYPE_SCRIPT,
    LEGACY_MAGIC,
    UBootFitAnalyzer,
    UBootFitError,
)

CERN_BOOT_SCR = Path(
    "/media/cowboy/research/CERN/Boutique/02-firmware/fw/emp/sdcard.bak/bootpart/boot.scr"
)
CERN_IMAGE_UB = Path(
    "/media/cowboy/research/CERN/Boutique/02-firmware/fw/emp/sdcard.bak/bootpart/image.ub"
)
CERN_DTBO = Path(
    "/media/cowboy/research/CERN/Boutique/07-analysis-and-findings/analysis/emp-rootfs/extracted/usr/lib/firmware/emp_firmware_TE0807_wrapper.dtbo"
)


def _align4(buf: bytearray) -> None:
    while len(buf) % 4 != 0:
        buf.append(0)


def _build_legacy_uimage(
    payload: bytes,
    *,
    name: str = "test-image",
    ih_os: int = 5,
    ih_arch: int = 22,
    ih_type: int = 2,
    ih_comp: int = 0,
    timestamp: int = 1700000000,
    load: int = 0x10000000,
    entry: int = 0x10000000,
    corrupt_hcrc: bool = False,
    corrupt_dcrc: bool = False,
) -> bytes:
    dcrc = zlib.crc32(payload) & 0xFFFFFFFF
    if corrupt_dcrc:
        dcrc ^= 0xDEADBEEF
    name_bytes = name.encode("utf-8")[:31]
    name_padded = name_bytes + b"\x00" * (32 - len(name_bytes))
    hdr = bytearray(
        struct.pack(
            ">7I4B32s",
            LEGACY_MAGIC,
            0,
            timestamp,
            len(payload),
            load,
            entry,
            dcrc,
            ih_os,
            ih_arch,
            ih_type,
            ih_comp,
            name_padded,
        )
    )
    hcrc = zlib.crc32(hdr) & 0xFFFFFFFF
    if corrupt_hcrc:
        hcrc ^= 0xCAFEBABE
    struct.pack_into(">I", hdr, 4, hcrc)
    return bytes(hdr) + payload


def _build_legacy_script(script_text: str, **kwargs) -> bytes:
    raw = script_text.encode("utf-8")
    payload = struct.pack(">II", len(raw), 0) + raw
    return _build_legacy_uimage(
        payload,
        name=kwargs.pop("name", "Boot script"),
        ih_type=IH_TYPE_SCRIPT,
        ih_arch=kwargs.pop("ih_arch", 2),
        load=0,
        entry=0,
        **kwargs,
    )


def _build_fdt(tree: Tuple[str, Dict[str, bytes], List[tuple]], version: int = 17) -> bytes:
    strings = bytearray()
    string_offsets: Dict[str, int] = {}

    def _str_off(prop_name: str) -> int:
        if prop_name not in string_offsets:
            string_offsets[prop_name] = len(strings)
            strings.extend(prop_name.encode("utf-8") + b"\x00")
        return string_offsets[prop_name]

    struct_blk = bytearray()

    def _emit_node(node: Tuple[str, Dict[str, bytes], List[tuple]]) -> None:
        node_name, props, children = node
        struct_blk.extend(struct.pack(">I", FDT_BEGIN_NODE))
        struct_blk.extend(node_name.encode("utf-8") + b"\x00")
        _align4(struct_blk)
        for k, v in props.items():
            struct_blk.extend(struct.pack(">III", FDT_PROP, len(v), _str_off(k)))
            struct_blk.extend(v)
            _align4(struct_blk)
        for child in children:
            _emit_node(child)
        struct_blk.extend(struct.pack(">I", FDT_END_NODE))

    _emit_node(tree)
    struct_blk.extend(struct.pack(">I", FDT_END))

    off_mem_rsvmap = 40
    mem_rsv = struct.pack(">QQ", 0, 0)
    off_dt_struct = off_mem_rsvmap + len(mem_rsv)
    off_dt_strings = off_dt_struct + len(struct_blk)
    totalsize = off_dt_strings + len(strings)

    header = struct.pack(
        ">10I",
        FDT_MAGIC,
        totalsize,
        off_dt_struct,
        off_dt_strings,
        off_mem_rsvmap,
        version,
        16,
        0,
        len(strings),
        len(struct_blk),
    )
    return header + mem_rsv + bytes(struct_blk) + bytes(strings)


def test_legacy_uimage_valid_and_crc_failures(tmp_path):
    payload = b"\x1f\x8b\x08\x00kernel-payload-bytes"
    raw_ok = _build_legacy_uimage(payload, name="Linux-5.4", ih_comp=1)
    rep = UBootFitAnalyzer.from_bytes(raw_ok, name="uImage").analyze()
    assert rep.kind == "legacy_uimage"
    assert rep.legacy is not None
    assert rep.legacy.header_crc_valid is True
    assert rep.legacy.data_crc_valid is True
    assert rep.legacy.os_name == "linux"
    assert rep.legacy.arch_name == "arm64"
    assert rep.legacy.image_type == "kernel"
    assert rep.legacy.compression == "gzip"
    assert UBootFitAnalyzer.from_bytes(raw_ok).extract_script() is None
    extracted = UBootFitAnalyzer.from_bytes(raw_ok).extract_images(tmp_path)
    assert len(extracted) == 1
    assert extracted[0].read_bytes() == payload
    json.dumps(rep.to_dict())

    raw_bad_hcrc = _build_legacy_uimage(payload, corrupt_hcrc=True)
    rep_hcrc = UBootFitAnalyzer.from_bytes(raw_bad_hcrc).analyze()
    assert rep_hcrc.legacy is not None
    assert rep_hcrc.legacy.header_crc_valid is False
    assert rep_hcrc.legacy.data_crc_valid is True
    assert any(
        f["severity"] == "HIGH" and "header CRC32" in f["title"]
        for f in rep_hcrc.findings
    )

    raw_bad_dcrc = _build_legacy_uimage(payload, corrupt_dcrc=True)
    rep_dcrc = UBootFitAnalyzer.from_bytes(raw_bad_dcrc).analyze()
    assert rep_dcrc.legacy is not None
    assert rep_dcrc.legacy.header_crc_valid is True
    assert rep_dcrc.legacy.data_crc_valid is False
    assert any(
        f["severity"] == "HIGH" and "data CRC32" in f["title"]
        for f in rep_dcrc.findings
    )


def test_legacy_boot_script_extraction_and_targets():
    script = (
        "# U-Boot boot script\n"
        "if test \"${boot_target}\" = \"mmc0\" ; then\n"
        "  fatload mmc 0:1 0x10000000 image.ub;\n"
        "  bootm 0x10000000;\n"
        "fi\n"
    )
    blob = _build_legacy_script(script)
    az = UBootFitAnalyzer.from_bytes(blob, name="boot.scr")
    rep = az.analyze()
    assert rep.kind == "legacy_script"
    assert rep.legacy is not None
    assert rep.legacy.image_type_id == IH_TYPE_SCRIPT
    assert rep.legacy.header_crc_valid is True
    assert rep.legacy.data_crc_valid is True
    assert az.extract_script() == script
    assert len(rep.legacy.script_commands) == 4
    assert "mmc0" in rep.legacy.boot_targets
    assert "image.ub" in rep.legacy.boot_targets
    assert "bootm" in rep.legacy.boot_targets
    assert "\u2014" not in rep.summary()


def test_legacy_structural_errors():
    with pytest.raises(UBootFitError):
        UBootFitAnalyzer.from_bytes(b"\x27\x05\x19\x56" + b"\x00" * 10)
    with pytest.raises(UBootFitError):
        UBootFitAnalyzer.from_bytes(b"\x00\x11\x22\x33" + b"\x00" * 64)
    truncated_payload = bytearray(_build_legacy_uimage(b"abcdef"))
    # Corrupt ih_size to exceed buffer
    struct.pack_into(">I", truncated_payload, 12, 9999)
    with pytest.raises(UBootFitError):
        UBootFitAnalyzer.from_bytes(bytes(truncated_payload))


def test_fit_hash_verification_and_signature_audit():
    kernel_bytes = b"ARM64-KERNEL-BINARY-DATA"
    fdt_bytes = b"FDT-BLOB-DATA"
    fit_tree = (
        "",
        {
            "description": b"Synthetic FIT image\x00",
            "timestamp": struct.pack(">I", 1700000100),
        },
        [
            (
                "chosen",
                {"bootargs": b"console=ttyPS0,115200 root=/dev/mmcblk0p2\x00"},
                [],
            ),
            (
                "images",
                {},
                [
                    (
                        "kernel@1",
                        {
                            "description": b"Kernel\x00",
                            "data": kernel_bytes,
                            "type": b"kernel\x00",
                            "arch": b"arm64\x00",
                            "os": b"linux\x00",
                            "compression": b"none\x00",
                            "load": struct.pack(">I", 0x00200000),
                            "entry": struct.pack(">I", 0x00200000),
                        },
                        [
                            (
                                "hash@1",
                                {
                                    "algo": b"sha256\x00",
                                    "value": hashlib.sha256(kernel_bytes).digest(),
                                },
                                [],
                            ),
                            (
                                "hash@2",
                                {
                                    "algo": b"crc32\x00",
                                    "value": struct.pack(
                                        ">I", zlib.crc32(kernel_bytes) & 0xFFFFFFFF
                                    ),
                                },
                                [],
                            ),
                        ],
                    ),
                    (
                        "fdt@1",
                        {
                            "description": b"DTB\x00",
                            "data": fdt_bytes,
                            "type": b"flat_dt\x00",
                            "arch": b"arm64\x00",
                            "compression": b"none\x00",
                        },
                        [
                            (
                                "hash@1",
                                {
                                    "algo": b"sha1\x00",
                                    "value": hashlib.sha1(fdt_bytes).digest(),
                                },
                                [],
                            ),
                        ],
                    ),
                ],
            ),
            (
                "configurations",
                {"default": b"conf@1\x00"},
                [
                    (
                        "conf@1",
                        {
                            "description": b"Default config\x00",
                            "kernel": b"kernel@1\x00",
                            "fdt": b"fdt@1\x00",
                            "loadables": b"fpga@1\x00tee@1\x00",
                        },
                        [
                            ("hash@1", {"algo": b"sha256\x00"}, []),
                        ],
                    ),
                ],
            ),
        ],
    )
    fit_blob = _build_fdt(fit_tree)
    rep = UBootFitAnalyzer.from_bytes(fit_blob, name="image.ub").analyze()
    assert rep.kind == "fit"
    assert rep.fdt_version == 17
    assert rep.chosen_bootargs == "console=ttyPS0,115200 root=/dev/mmcblk0p2"
    assert len(rep.images) == 2
    assert rep.images[0].load_address == 0x00200000
    assert all(h.valid is True for img in rep.images for h in img.hashes)
    assert rep.configurations[0].loadables == ["fpga@1", "tee@1"]
    assert rep.verified_boot_enforced is False
    assert len(rep.signature_nodes) == 0
    assert any(
        f["category"] == "VERIFIED_BOOT" and f["severity"] == "MEDIUM"
        for f in rep.findings
    )
    serialized = json.dumps(rep.to_dict())
    assert "\u2014" not in serialized
    assert "\u2014" not in rep.summary()


def test_fit_tampered_hash_and_present_signature():
    kernel_bytes = b"SIGNED-KERNEL-PAYLOAD"
    fit_tree = (
        "",
        {"description": b"Signed FIT\x00"},
        [
            (
                "images",
                {},
                [
                    (
                        "kernel@1",
                        {
                            "data": kernel_bytes,
                            "type": b"kernel\x00",
                            "arch": b"arm64\x00",
                            "os": b"linux\x00",
                            "compression": b"none\x00",
                        },
                        [
                            (
                                "hash@1",
                                {
                                    "algo": b"sha256\x00",
                                    "value": b"\x00" * 32,  # tampered digest
                                },
                                [],
                            ),
                        ],
                    ),
                ],
            ),
            (
                "configurations",
                {},
                [
                    (
                        "conf@1",
                        {"kernel": b"kernel@1\x00"},
                        [
                            (
                                "signature@1",
                                {
                                    "algo": b"sha256,rsa2048\x00",
                                    "key-name-hint": b"dev-key\x00",
                                    "value": b"\xaa" * 256,
                                    "signer-name": b"mkimage\x00",
                                    "signer-version": b"2023.01\x00",
                                },
                                [],
                            ),
                        ],
                    ),
                ],
            ),
        ],
    )
    rep = UBootFitAnalyzer.from_bytes(_build_fdt(fit_tree)).analyze()
    assert rep.images[0].hashes[0].valid is False
    assert any(
        f["severity"] == "HIGH" and "digest mismatch" in f["title"]
        for f in rep.findings
    )
    assert rep.verified_boot_enforced is True
    assert len(rep.signature_nodes) == 1
    assert rep.signature_nodes[0].algo == "sha256,rsa2048"
    assert rep.signature_nodes[0].key_name_hint == "dev-key"
    assert rep.signature_nodes[0].value_len == 256
    assert rep.signature_nodes[0].signer_name == "mkimage"


def test_fit_extract_images_prevents_path_traversal(tmp_path):
    fit_tree = (
        "",
        {"description": b"Traversal test FIT\x00"},
        [
            (
                "images",
                {},
                [
                    (
                        "../../etc/passwd",
                        {"data": b"payload-1", "type": b"firmware\x00"},
                        [("hash@1", {"algo": b"sha256\x00", "value": hashlib.sha256(b"payload-1").digest()}, [])],
                    ),
                    (
                        "..",
                        {"data": b"payload-2", "type": b"firmware\x00"},
                        [("hash@1", {"algo": b"sha256\x00", "value": hashlib.sha256(b"payload-2").digest()}, [])],
                    ),
                    (
                        "sub/../../escape.bin",
                        {"data": b"payload-3", "type": b"firmware\x00"},
                        [("hash@1", {"algo": b"sha256\x00", "value": hashlib.sha256(b"payload-3").digest()}, [])],
                    ),
                ],
            ),
        ],
    )
    out_dir = tmp_path / "extract_here"
    az = UBootFitAnalyzer.from_bytes(_build_fdt(fit_tree))
    paths = az.extract_images(out_dir)
    assert len(paths) == 3
    resolved_root = out_dir.resolve()
    for p in paths:
        assert p.resolve().is_relative_to(resolved_root)
        assert p.is_file()
    assert {p.read_bytes() for p in paths} == {b"payload-1", b"payload-2", b"payload-3"}


def test_dtbo_overlay_decoding():
    reg_bytes = struct.pack(">4I", 0, 0xA0000000, 0, 0x4000)
    dtbo_tree = (
        "",
        {},
        [
            (
                "fragment@0",
                {"target": struct.pack(">I", 0xFFFFFFFF)},
                [
                    (
                        "__overlay__",
                        {"firmware-name": b"emp_wrapper.bit.bin\x00"},
                        [],
                    ),
                ],
            ),
            (
                "fragment@1",
                {"target": struct.pack(">I", 0xFFFFFFFF)},
                [
                    (
                        "__overlay__",
                        {
                            "#address-cells": struct.pack(">I", 2),
                            "#size-cells": struct.pack(">I", 2),
                        },
                        [
                            (
                                "emp_lpgbt_0@a0000000",
                                {
                                    "compatible": b"generic-uio\x00",
                                    "reg": reg_bytes,
                                    "interrupts": struct.pack(">3I", 0, 89, 4),
                                    "clocks": struct.pack(">2I", 0xFFFFFFFF, 71),
                                },
                                [],
                            ),
                        ],
                    ),
                ],
            ),
            (
                "__symbols__",
                {"emp_lpgbt_0": b"/fragment@1/__overlay__/emp_lpgbt_0@a0000000\x00"},
                [],
            ),
            (
                "__fixups__",
                {
                    "fpga_full": b"/fragment@0:target:0\x00",
                    "amba": b"/fragment@1:target:0\x00",
                },
                [],
            ),
        ],
    )
    rep = UBootFitAnalyzer.from_bytes(_build_fdt(dtbo_tree), name="test.dtbo").analyze()
    assert rep.kind == "dtbo"
    assert len(rep.dtbo_fragments) == 2
    assert rep.dtbo_fragments[0].target_symbol == "fpga_full"
    assert rep.dtbo_fragments[0].firmware_name == "emp_wrapper.bit.bin"
    assert rep.dtbo_fragments[1].target_symbol == "amba"
    node = rep.dtbo_fragments[1].overlay_nodes[0]
    assert node["compatible"] == ["generic-uio"]
    assert node["reg"] == [{"addr": "0xa0000000", "size": "0x4000"}]
    assert node["interrupts"] == [0, 89, 4]
    assert rep.symbols["emp_lpgbt_0"] == "/fragment@1/__overlay__/emp_lpgbt_0@a0000000"


def test_fdt_malformed_inputs_raise_uboot_fit_error():
    valid = bytearray(_build_fdt(("", {}, [])))
    # Wrong version
    bad_ver = bytearray(valid)
    struct.pack_into(">I", bad_ver, 20, 16)
    with pytest.raises(UBootFitError):
        UBootFitAnalyzer.from_bytes(bytes(bad_ver))

    # Truncated buffer
    with pytest.raises(UBootFitError):
        UBootFitAnalyzer.from_bytes(bytes(valid[:30]))

    # Out-of-bounds totalsize
    bad_size = bytearray(valid)
    struct.pack_into(">I", bad_size, 4, len(valid) + 100)
    with pytest.raises(UBootFitError):
        UBootFitAnalyzer.from_bytes(bytes(bad_size))

    # Corrupt FDT token
    bad_tok = bytearray(valid)
    off_struct = struct.unpack_from(">I", bad_tok, 8)[0]
    struct.pack_into(">I", bad_tok, off_struct, 0x12345678)
    with pytest.raises(UBootFitError):
        UBootFitAnalyzer.from_bytes(bytes(bad_tok))


@pytest.mark.skipif(not CERN_BOOT_SCR.is_file(), reason="CERN boot.scr not mounted")
def test_live_cern_boot_scr():
    az = UBootFitAnalyzer.from_path(CERN_BOOT_SCR)
    rep = az.analyze()
    assert rep.kind == "legacy_script"
    assert rep.legacy is not None
    assert rep.legacy.header_crc_valid is True
    assert rep.legacy.data_crc_valid is True
    assert rep.legacy.image_type_id == IH_TYPE_SCRIPT
    script = az.extract_script()
    assert script is not None
    assert "image.ub" in script
    assert "bootm" in script
    assert "image.ub" in rep.legacy.boot_targets


@pytest.mark.skipif(not CERN_IMAGE_UB.is_file(), reason="CERN image.ub not mounted")
def test_live_cern_image_ub():
    rep = UBootFitAnalyzer.from_path(CERN_IMAGE_UB).analyze()
    assert rep.kind == "fit"
    assert rep.fdt_version == 17
    names = [img.name for img in rep.images]
    assert "kernel@1" in names
    assert "fdt@system-top.dtb" in names
    for img in rep.images:
        assert img.hashes
        assert all(h.valid is True for h in img.hashes)
    assert rep.signature_nodes == []
    assert rep.verified_boot_enforced is False
    assert rep.chosen_bootargs is not None
    assert "console=ttyPS0,115200" in rep.chosen_bootargs


@pytest.mark.skipif(not CERN_DTBO.is_file(), reason="CERN dtbo not mounted")
def test_live_cern_emp_dtbo():
    rep = UBootFitAnalyzer.from_path(CERN_DTBO).analyze()
    assert rep.kind == "dtbo"
    assert len(rep.dtbo_fragments) == 3
    f0, f1, f2 = rep.dtbo_fragments
    assert f0.target_symbol == "fpga_full"
    assert f0.firmware_name == "emp_firmware_TE0807_wrapper.bit.bin"
    assert f1.target_symbol == "amba"
    assert f2.target_symbol == "amba"
    assert len(f2.overlay_nodes) == 13
    uio_paths = [n["path"] for n in f2.overlay_nodes if "generic-uio" in n["compatible"]]
    assert len(uio_paths) == 13
    assert any(n["reg"] == [{"addr": "0xa00c0000", "size": "0x10000"}] for n in f2.overlay_nodes)
