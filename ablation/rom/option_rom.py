"""Pure-stdlib PCI / ISA / Plug-and-Play Option ROM (0x55AA / PCIR / $PnP) parser."""
from __future__ import annotations

import hashlib
import struct
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Optional, Tuple, Union

OPTION_ROM_SIGNATURE = b"\x55\xaa"
PCIR_SIGNATURE = b"PCIR"
PNP_SIGNATURE = b"$PnP"
MAX_ROM_IMAGES = 64

PCI_CODE_TYPES: Dict[int, str] = {
    0x00: "x86_pc_at",
    0x01: "open_firmware",
    0x02: "hp_pa_risc",
    0x03: "efi",
}


class RomFormatError(ValueError):
    """Raised when an Option ROM or embedded x86-16 ROM fails static validation."""


@dataclass(frozen=True)
class PcirHeader:
    offset: int
    vendor_id: int
    device_id: int
    vpd_offset: int
    structure_length: int
    revision: int
    class_code: int
    image_length_bytes: int
    code_revision: int
    code_type: int
    code_type_name: str
    indicator: int
    is_last_image: bool

    def to_dict(self) -> Dict[str, object]:
        return {
            "offset": f"0x{self.offset:x}",
            "vendor_id": f"0x{self.vendor_id:04x}",
            "device_id": f"0x{self.device_id:04x}",
            "vpd_offset": f"0x{self.vpd_offset:x}",
            "structure_length": self.structure_length,
            "revision": self.revision,
            "class_code": f"0x{self.class_code:06x}",
            "image_length_bytes": self.image_length_bytes,
            "code_revision": f"0x{self.code_revision:04x}",
            "code_type": self.code_type,
            "code_type_name": self.code_type_name,
            "indicator": f"0x{self.indicator:02x}",
            "is_last_image": self.is_last_image,
        }


@dataclass(frozen=True)
class PnpHeader:
    offset: int
    revision: int
    structure_length: int
    next_header_offset: int
    checksum: int
    checksum_valid: bool
    device_id_hex: str
    manufacturer: str
    product: str
    bcv_offset: int
    bev_offset: int

    def to_dict(self) -> Dict[str, object]:
        return {
            "offset": f"0x{self.offset:x}",
            "revision": f"0x{self.revision:02x}",
            "structure_length": self.structure_length,
            "next_header_offset": f"0x{self.next_header_offset:x}",
            "checksum": f"0x{self.checksum:02x}",
            "checksum_valid": self.checksum_valid,
            "device_id_hex": self.device_id_hex,
            "manufacturer": self.manufacturer,
            "product": self.product,
            "bcv_offset": f"0x{self.bcv_offset:x}",
            "bev_offset": f"0x{self.bev_offset:x}",
        }


@dataclass(frozen=True)
class OptionRomImage:
    index: int
    file_offset: int
    declared_size: int
    checksum_sum8: int
    checksum_valid: bool
    init_entry_offset: int
    init_jump_target: Optional[int]
    pcir: Optional[PcirHeader]
    pnp: Optional[PnpHeader]

    def to_dict(self) -> Dict[str, object]:
        return {
            "index": self.index,
            "file_offset": f"0x{self.file_offset:x}",
            "declared_size": self.declared_size,
            "checksum_sum8": f"0x{self.checksum_sum8:02x}",
            "checksum_valid": self.checksum_valid,
            "init_entry_offset": f"0x{self.init_entry_offset:x}",
            "init_jump_target": (
                f"0x{self.init_jump_target:x}" if self.init_jump_target is not None else None
            ),
            "pcir": self.pcir.to_dict() if self.pcir is not None else None,
            "pnp": self.pnp.to_dict() if self.pnp is not None else None,
        }


@dataclass(frozen=True)
class OptionRomBundle:
    source: str
    file_size: int
    sha256: str
    images: Tuple[OptionRomImage, ...]
    trailing_offset: int
    trailing_bytes: int
    trailing_sha256: str

    def to_dict(self) -> Dict[str, object]:
        return {
            "source": self.source,
            "format": "pci_pnp_option_rom",
            "file_size": self.file_size,
            "sha256": self.sha256,
            "image_count": len(self.images),
            "images": [img.to_dict() for img in self.images],
            "trailing_payload": {
                "offset": f"0x{self.trailing_offset:x}",
                "size": self.trailing_bytes,
                "sha256": self.trailing_sha256,
            },
        }


def is_option_rom(data: bytes) -> bool:
    """Return True if *data* starts with a valid 0x55AA BIOS Option ROM header."""
    if len(data) < 512 or data[:2] != OPTION_ROM_SIGNATURE:
        return False
    blocks = data[2]
    return blocks > 0 and blocks * 512 <= len(data)


def _read_cstr(buf: bytes, offset: int, max_len: int = 128) -> str:
    if offset <= 0 or offset >= len(buf):
        return ""
    end = buf.find(b"\x00", offset, min(len(buf), offset + max_len))
    if end < 0:
        end = min(len(buf), offset + max_len)
    return buf[offset:end].decode("ascii", errors="replace")


def _decode_init_jmp(img: bytes) -> Optional[int]:
    if len(img) < 6:
        return None
    op = img[3]
    if op == 0xEB:  # short jmp rel8
        rel = struct.unpack_from("<b", img, 4)[0]
        return (5 + rel) & 0xFFFF
    if op == 0xE9:  # near jmp rel16
        rel = struct.unpack_from("<h", img, 4)[0]
        return (6 + rel) & 0xFFFF
    return None


def parse_option_rom(data: bytes, *, source: str = "<memory>") -> OptionRomBundle:
    """Parse one or more chained PCI / ISA / PnP Option ROM images."""
    if not is_option_rom(data):
        raise RomFormatError(f"{source}: not a valid 0x55AA Option ROM")

    images: List[OptionRomImage] = []
    off = 0
    while off + 512 <= len(data) and len(images) < MAX_ROM_IMAGES:
        if data[off : off + 2] != OPTION_ROM_SIGNATURE:
            break
        blocks = data[off + 2]
        if blocks == 0:
            break
        declared_size = blocks * 512
        if off + declared_size > len(data):
            break

        img_slice = data[off : off + declared_size]
        csum = sum(img_slice) & 0xFF
        init_target = _decode_init_jmp(img_slice)

        pcir_obj: Optional[PcirHeader] = None
        pcir_off = struct.unpack_from("<H", img_slice, 0x18)[0]
        if (
            pcir_off
            and pcir_off + 24 <= len(img_slice)
            and img_slice[pcir_off : pcir_off + 4] == PCIR_SIGNATURE
        ):
            (
                _sig,
                vid,
                did,
                vpd,
                slen,
                rev,
                cls0,
                cls1,
                cls2,
                ilen,
                crev,
                ctype,
                ind,
            ) = struct.unpack_from("<4sHHHHHBBBHBBB", img_slice, pcir_off)
            pcir_obj = PcirHeader(
                offset=pcir_off,
                vendor_id=vid,
                device_id=did,
                vpd_offset=vpd,
                structure_length=slen,
                revision=rev,
                class_code=(cls2 << 16) | (cls1 << 8) | cls0,
                image_length_bytes=ilen * 512,
                code_revision=crev,
                code_type=ctype,
                code_type_name=PCI_CODE_TYPES.get(ctype, f"type_{ctype}"),
                indicator=ind,
                is_last_image=bool(ind & 0x80),
            )

        pnp_obj: Optional[PnpHeader] = None
        pnp_off = struct.unpack_from("<H", img_slice, 0x1A)[0]
        if (
            pnp_off
            and pnp_off + 32 <= len(img_slice)
            and img_slice[pnp_off : pnp_off + 4] == PNP_SIGNATURE
        ):
            _psig, pver, plen_para, pnext, _pres, pcsum, dvid, moff, poff = struct.unpack_from(
                "<4sBBHBB4sHH", img_slice, pnp_off
            )
            plen = plen_para * 16
            pnp_slice = img_slice[pnp_off : min(len(img_slice), pnp_off + plen)]
            bcv = struct.unpack_from("<H", img_slice, pnp_off + 0x16)[0] if pnp_off + 0x18 <= len(img_slice) else 0
            bev = struct.unpack_from("<H", img_slice, pnp_off + 0x1A)[0] if pnp_off + 0x1C <= len(img_slice) else 0
            pnp_obj = PnpHeader(
                offset=pnp_off,
                revision=pver,
                structure_length=plen,
                next_header_offset=pnext,
                checksum=pcsum,
                checksum_valid=(len(pnp_slice) == plen and (sum(pnp_slice) & 0xFF) == 0),
                device_id_hex=dvid.hex(),
                manufacturer=_read_cstr(img_slice, moff),
                product=_read_cstr(img_slice, poff),
                bcv_offset=bcv,
                bev_offset=bev,
            )

        images.append(
            OptionRomImage(
                index=len(images),
                file_offset=off,
                declared_size=declared_size,
                checksum_sum8=csum,
                checksum_valid=(csum == 0),
                init_entry_offset=3,
                init_jump_target=init_target,
                pcir=pcir_obj,
                pnp=pnp_obj,
            )
        )
        off += declared_size
        if pcir_obj is not None and pcir_obj.is_last_image:
            break

    trailing = data[off:]
    return OptionRomBundle(
        source=source,
        file_size=len(data),
        sha256=hashlib.sha256(data).hexdigest(),
        images=tuple(images),
        trailing_offset=off,
        trailing_bytes=len(trailing),
        trailing_sha256=hashlib.sha256(trailing).hexdigest() if trailing else "",
    )


def read_option_rom(path: Union[str, Path]) -> OptionRomBundle:
    """Read and parse a PCI/ISA/PnP Option ROM from *path*."""
    p = Path(path)
    if not p.is_file():
        raise RomFormatError(f"Not a regular file: {p}")
    return parse_option_rom(p.read_bytes(), source=str(p))
