"""Pure-stdlib IBM Z Secure Execution (IBMSecEx / Ultravisor PV) header parser.

Parses s390x Protected Virtualization (``IBMSecEx``) attestation and launch
headers (``pv_hdr`` v1.0, 720 bytes for 2 host-key slots and 128-byte
encrypted area), verifies exact structural sizing and NIST P-521
(``secp521r1``) elliptic-curve membership of the customer communication public
key using pure-Python modular arithmetic, and extracts host-key PHKH digests
and SHA-512 PLD/ALD/TLD integrity digests strictly statically.
"""
from __future__ import annotations

import hashlib
import struct
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Tuple, Union

from .errors import IbmZosError

IBMSECEX_MAGIC = b"IBMSecEx"
IBMSECEX_MIN_SIZE = 64 + 160 + 192 + 16  # 432 B (0 key slots, 0 encrypted area)
IBMSECEX_KEY_SLOT_SIZE = 80  # 32B PHKH + 32B wrapped key + 16B GCM tag
IBMSECEX_MAX_KEY_SLOTS = 256
IBMSECEX_GCM_TAG_SIZE = 16

# NIST P-521 (secp521r1) domain parameters: y^2 = x^3 - 3x + b (mod p)
_P521_P = (1 << 521) - 1
_P521_B = int(
    "0051953EB9618E1C9A1F929A21A0B68540EEA2DA725B99B315F3B8B489918EF1"
    "09E156193951EC7E937B1652C0BD3BB1BF073573DF883D2C34F1EF451FD46B503F00",
    16,
)


@dataclass(frozen=True)
class SecExKeySlot:
    """One 80-byte IBM Z Secure Execution host-key slot."""

    index: int
    offset: int
    phkh_sha256: str
    wrapped_key_hex: str
    gcm_tag_hex: str

    def to_dict(self) -> Dict[str, object]:
        return {
            "index": self.index,
            "offset": f"0x{self.offset:x}",
            "phkh_sha256": self.phkh_sha256,
            "wrapped_key_hex": self.wrapped_key_hex,
            "gcm_tag_hex": self.gcm_tag_hex,
        }


@dataclass(frozen=True)
class SecExHeader:
    """Parsed IBM Z Secure Execution (IBMSecEx) Ultravisor header."""

    source: str
    file_size: int
    sha256: str
    version: int
    header_size: int
    iv_hex: str
    reserved_1c: int
    key_slot_count: int
    encrypted_area_size: int
    encrypted_page_count: int
    plaintext_control_flags: int
    cust_pub_key_x_hex: str
    cust_pub_key_y_hex: str
    cust_pub_key_on_p521: bool
    pld_sha512: str
    ald_sha512: str
    tld_sha512: str
    key_slots: Tuple[SecExKeySlot, ...]
    encrypted_area_offset: int
    encrypted_area_sha256: str
    header_gcm_tag_hex: str

    @property
    def encrypted_payload_bytes(self) -> int:
        return self.encrypted_page_count * 4096

    @property
    def version_str(self) -> str:
        major = (self.version >> 8) & 0xFF
        minor = self.version & 0xFF
        return f"{major}.{minor}"

    def to_dict(self) -> Dict[str, object]:
        lsb_bits = [b for b in range(64) if (self.plaintext_control_flags >> b) & 1]
        s390_msb0_bits = [63 - b for b in reversed(lsb_bits)]
        return {
            "source": self.source,
            "format": "ibm_z_secex_pv_header",
            "arch": "s390x",
            "magic": "IBMSecEx",
            "file_size": self.file_size,
            "sha256": self.sha256,
            "version": f"0x{self.version:08x}",
            "version_str": self.version_str,
            "header_size": self.header_size,
            "size_matches_file": self.header_size == self.file_size,
            "iv_hex": self.iv_hex,
            "reserved_1c": self.reserved_1c,
            "key_slot_count": self.key_slot_count,
            "encrypted_area_size": self.encrypted_area_size,
            "encrypted_page_count": self.encrypted_page_count,
            "encrypted_payload_bytes": self.encrypted_payload_bytes,
            "plaintext_control_flags": {
                "hex": f"0x{self.plaintext_control_flags:016x}",
                "lsb_bits": lsb_bits,
                "s390_msb0_bits": s390_msb0_bits,
            },
            "customer_public_key": {
                "curve": "secp521r1",
                "x_hex": self.cust_pub_key_x_hex,
                "y_hex": self.cust_pub_key_y_hex,
                "on_curve_verified": self.cust_pub_key_on_p521,
            },
            "digests_sha512": {
                "pld": self.pld_sha512,
                "ald": self.ald_sha512,
                "tld": self.tld_sha512,
            },
            "key_slots": [slot.to_dict() for slot in self.key_slots],
            "encrypted_area": {
                "offset": f"0x{self.encrypted_area_offset:x}",
                "size": self.encrypted_area_size,
                "sha256": self.encrypted_area_sha256,
            },
            "header_gcm_tag_hex": self.header_gcm_tag_hex,
        }


def is_secex_header(data: bytes) -> bool:
    """Return True if *data* begins with the ``IBMSecEx`` Ultravisor header magic."""
    return len(data) >= 16 and data[:8] == IBMSECEX_MAGIC


def verify_p521_point(x: int, y: int) -> bool:
    """Return True iff ``(x, y)`` is a valid affine point on NIST P-521."""
    if not (0 < x < _P521_P and 0 < y < _P521_P):
        return False
    lhs = (y * y) % _P521_P
    rhs = (pow(x, 3, _P521_P) - 3 * x + _P521_B) % _P521_P
    return lhs == rhs


def parse_secex_header(data: bytes, *, source: str = "<memory>") -> SecExHeader:
    """Parse and validate an IBM Z Secure Execution (``IBMSecEx``) header."""
    if len(data) < IBMSECEX_MIN_SIZE:
        raise IbmZosError(
            f"{source}: IBMSecEx header too short ({len(data)} < {IBMSECEX_MIN_SIZE} bytes)"
        )
    if data[:8] != IBMSECEX_MAGIC:
        raise IbmZosError(
            f"{source}: invalid IBMSecEx magic {data[:8]!r} (expected {IBMSECEX_MAGIC!r})"
        )

    version, header_size = struct.unpack_from(">II", data, 8)
    iv = data[16:28]
    reserved_1c = struct.unpack_from(">I", data, 28)[0]
    nks, sea, nep, pcf = struct.unpack_from(">QQQQ", data, 32)

    if nks > IBMSECEX_MAX_KEY_SLOTS:
        raise IbmZosError(f"{source}: IBMSecEx key_slot_count {nks} exceeds limit")
    expected_size = 64 + 160 + 192 + nks * IBMSECEX_KEY_SLOT_SIZE + sea + IBMSECEX_GCM_TAG_SIZE
    if header_size != expected_size:
        raise IbmZosError(
            f"{source}: IBMSecEx declared header_size {header_size} != computed {expected_size}"
        )
    if len(data) < header_size:
        raise IbmZosError(
            f"{source}: IBMSecEx input truncated ({len(data)} < {header_size} bytes)"
        )

    x_raw = data[0x40:0x90]
    y_raw = data[0x90:0xE0]
    x_int = int.from_bytes(x_raw, "big")
    y_int = int.from_bytes(y_raw, "big")
    on_curve = verify_p521_point(x_int, y_int)

    pld = data[0x0E0:0x120].hex()
    ald = data[0x120:0x160].hex()
    tld = data[0x160:0x1A0].hex()

    slots: List[SecExKeySlot] = []
    pos = 0x1A0
    for idx in range(nks):
        slot_bytes = data[pos : pos + IBMSECEX_KEY_SLOT_SIZE]
        slots.append(
            SecExKeySlot(
                index=idx,
                offset=pos,
                phkh_sha256=slot_bytes[0:32].hex(),
                wrapped_key_hex=slot_bytes[32:64].hex(),
                gcm_tag_hex=slot_bytes[64:80].hex(),
            )
        )
        pos += IBMSECEX_KEY_SLOT_SIZE

    enc_off = pos
    enc_bytes = data[enc_off : enc_off + sea]
    tag_off = enc_off + sea
    gcm_tag = data[tag_off : tag_off + IBMSECEX_GCM_TAG_SIZE]

    return SecExHeader(
        source=source,
        file_size=len(data),
        sha256=hashlib.sha256(data[:header_size]).hexdigest(),
        version=version,
        header_size=header_size,
        iv_hex=iv.hex(),
        reserved_1c=reserved_1c,
        key_slot_count=nks,
        encrypted_area_size=sea,
        encrypted_page_count=nep,
        plaintext_control_flags=pcf,
        cust_pub_key_x_hex=x_raw.hex(),
        cust_pub_key_y_hex=y_raw.hex(),
        cust_pub_key_on_p521=on_curve,
        pld_sha512=pld,
        ald_sha512=ald,
        tld_sha512=tld,
        key_slots=tuple(slots),
        encrypted_area_offset=enc_off,
        encrypted_area_sha256=hashlib.sha256(enc_bytes).hexdigest(),
        header_gcm_tag_hex=gcm_tag.hex(),
    )


def read_secex_header(path: Union[str, Path]) -> SecExHeader:
    """Read and parse an ``IBMSecEx`` Ultravisor header from *path*."""
    p = Path(path)
    if not p.is_file():
        raise IbmZosError(f"Not a regular file: {p}")
    if p.stat().st_size > (1 << 20):
        raise IbmZosError(f"{p}: IBMSecEx header exceeds 1 MiB safety limit")
    return parse_secex_header(p.read_bytes(), source=str(p))
