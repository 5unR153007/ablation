"""Pure-stdlib OpenPOWER / IBM POWER Secure Boot (STB) container parser.

Parses 4096-byte OpenPOWER Secure Boot headers (magic ``0x17082011``,
``ROM_container_raw`` / ``ROM_prefix_header_raw`` / ``ROM_sw_header_raw``)
and verifies SHA-512 prefix key hashes and software payload digests without
executing any target code or importing external cryptographic packages.
"""
from __future__ import annotations

import hashlib
import struct
from dataclasses import dataclass
from typing import BinaryIO, Dict, Optional

STB_MAGIC = b"\x17\x08\x20\x11"
STB_MAGIC_INT = 0x17082011
STB_HEADER_SIZE = 4096
STB_ECDSA_P521_KEY_SIZE = 132
STB_HW_KEY_COUNT = 3
STB_PREFIX_HDR_OFFSET = 0x1AA  # 30 (container hdr) + 3 * 132 (hw_pkey a/b/c)
STB_PREFIX_HDR_FIXED_SIZE = 98  # up to and including ecid_count
STB_ECID_SIZE = 16
STB_SW_HDR_FIXED_SIZE = 98

HASH_ALGORITHMS = {
    1: "SHA-512",
}

SIG_ALGORITHMS = {
    1: "ECDSA-P521",
}


class PowerFwError(ValueError):
    """Raised when an IBM POWER firmware container fails static validation."""


@dataclass(frozen=True)
class StbContainer:
    """Parsed 4096-byte OpenPOWER Secure Boot (STB) container header."""

    source: str
    version: int
    container_size: int
    target_hrmor: int
    stack_pointer: int
    hw_keys_sha512: str
    prefix_version: int
    prefix_hash_alg: str
    prefix_sig_alg: str
    prefix_flags: int
    sw_key_count: int
    prefix_payload_size: int
    prefix_payload_hash: str
    prefix_hash_verified: bool
    prefix_ecid_count: int
    sw_header_offset: int
    sw_version: int
    sw_hash_alg: str
    sw_sig_alg: str
    sw_code_start_offset: int
    component_id: str
    sw_flags: int
    sw_payload_size: int
    sw_payload_hash: str
    sw_ecid_count: int
    is_detached_header: bool
    inline_payload_size: int
    inline_payload_verified: Optional[bool] = None
    inner_magic_hex: str = ""

    def to_dict(self) -> Dict[str, object]:
        return {
            "source": self.source,
            "magic": f"0x{STB_MAGIC_INT:08x}",
            "version": self.version,
            "container_size": self.container_size,
            "target_hrmor": f"0x{self.target_hrmor:x}",
            "stack_pointer": f"0x{self.stack_pointer:x}",
            "hw_keys_sha512": self.hw_keys_sha512,
            "prefix": {
                "version": self.prefix_version,
                "hash_alg": self.prefix_hash_alg,
                "sig_alg": self.prefix_sig_alg,
                "flags": f"0x{self.prefix_flags:08x}",
                "sw_key_count": self.sw_key_count,
                "payload_size": self.prefix_payload_size,
                "payload_hash_sha512": self.prefix_payload_hash,
                "hash_verified": self.prefix_hash_verified,
                "ecid_count": self.prefix_ecid_count,
            },
            "software": {
                "header_offset": self.sw_header_offset,
                "version": self.sw_version,
                "hash_alg": self.sw_hash_alg,
                "sig_alg": self.sw_sig_alg,
                "code_start_offset": f"0x{self.sw_code_start_offset:x}",
                "component_id": self.component_id,
                "flags": f"0x{self.sw_flags:08x}",
                "payload_size": self.sw_payload_size,
                "payload_hash_sha512": self.sw_payload_hash,
                "ecid_count": self.sw_ecid_count,
            },
            "is_detached_header": self.is_detached_header,
            "inline_payload_size": self.inline_payload_size,
            "inline_payload_verified": self.inline_payload_verified,
            "inner_magic_hex": self.inner_magic_hex,
        }


def is_stb_container(data: bytes) -> bool:
    """Return True if *data* starts with the OpenPOWER STB magic."""
    return len(data) >= 4 and data[:4] == STB_MAGIC


def parse_stb_header(
    data: bytes,
    *,
    source: str = "<memory>",
    total_stream_size: Optional[int] = None,
    verify_inline: bool = True,
) -> StbContainer:
    """Parse a 4096-byte OpenPOWER STB container header from *data*."""
    if len(data) < STB_HEADER_SIZE:
        raise PowerFwError(
            f"{source}: STB container too short ({len(data)} < {STB_HEADER_SIZE} bytes)"
        )
    if data[:4] != STB_MAGIC:
        raise PowerFwError(
            f"{source}: invalid STB magic {data[:4].hex()} (expected {STB_MAGIC.hex()})"
        )

    version, container_size, target_hrmor, stack_pointer = struct.unpack_from(
        ">HQQQ", data, 4
    )
    hw_keys = data[30 : 30 + STB_HW_KEY_COUNT * STB_ECDSA_P521_KEY_SIZE]
    hw_keys_sha512 = hashlib.sha512(hw_keys).hexdigest()

    p_off = STB_PREFIX_HDR_OFFSET
    if p_off + STB_PREFIX_HDR_FIXED_SIZE > STB_HEADER_SIZE:
        raise PowerFwError(f"{source}: STB prefix header exceeds 4096-byte header")

    (
        p_ver,
        p_halg,
        p_salg,
        _p_code_start,
        _p_reserved,
        p_flags,
        p_sw_key_count,
        p_payload_size,
    ) = struct.unpack_from(">HBBQQIBQ", data, p_off)
    p_payload_hash = data[p_off + 33 : p_off + 97]
    p_ecid_count = data[p_off + 97]

    if p_sw_key_count > 3 or p_ecid_count > 32:
        raise PowerFwError(
            f"{source}: invalid STB prefix counts (sw_keys={p_sw_key_count}, ecids={p_ecid_count})"
        )

    prefix_data_off = p_off + STB_PREFIX_HDR_FIXED_SIZE + p_ecid_count * STB_ECID_SIZE
    hw_sigs_size = STB_HW_KEY_COUNT * STB_ECDSA_P521_KEY_SIZE
    sw_keys_off = prefix_data_off + hw_sigs_size
    sw_keys_size = p_sw_key_count * STB_ECDSA_P521_KEY_SIZE
    sw_hdr_off = sw_keys_off + sw_keys_size

    if sw_hdr_off + STB_SW_HDR_FIXED_SIZE > STB_HEADER_SIZE:
        raise PowerFwError(
            f"{source}: STB software header offset {sw_hdr_off} exceeds 4096-byte header"
        )

    sw_keys_blob = data[sw_keys_off:sw_hdr_off]
    prefix_hash_verified = (
        p_halg == 1 and hashlib.sha512(sw_keys_blob).digest() == p_payload_hash
    )

    (
        sw_ver,
        sw_halg,
        sw_salg,
        sw_code_start,
        _sw_res_comp,
        sw_flags,
        _sw_res0,
        sw_payload_size,
    ) = struct.unpack_from(">HBBQQIBQ", data, sw_hdr_off)
    comp_raw = data[sw_hdr_off + 12 : sw_hdr_off + 20]
    component_id = comp_raw.split(b"\x00", 1)[0].decode("ascii", errors="replace")
    sw_payload_hash = data[sw_hdr_off + 33 : sw_hdr_off + 97]
    sw_ecid_count = data[sw_hdr_off + 97]

    effective_total = len(data) if total_stream_size is None else total_stream_size
    inline_size = max(0, effective_total - STB_HEADER_SIZE)
    is_detached = inline_size == 0

    inline_verified: Optional[bool] = None
    inner_magic_hex = ""
    if inline_size > 0 and len(data) > STB_HEADER_SIZE:
        inner_magic_hex = data[STB_HEADER_SIZE : STB_HEADER_SIZE + 8].hex()
        if verify_inline and sw_halg == 1 and len(data) >= STB_HEADER_SIZE + sw_payload_size:
            calc = hashlib.sha512(
                data[STB_HEADER_SIZE : STB_HEADER_SIZE + sw_payload_size]
            ).digest()
            inline_verified = calc == sw_payload_hash

    return StbContainer(
        source=source,
        version=version,
        container_size=container_size,
        target_hrmor=target_hrmor,
        stack_pointer=stack_pointer,
        hw_keys_sha512=hw_keys_sha512,
        prefix_version=p_ver,
        prefix_hash_alg=HASH_ALGORITHMS.get(p_halg, f"alg_{p_halg}"),
        prefix_sig_alg=SIG_ALGORITHMS.get(p_salg, f"alg_{p_salg}"),
        prefix_flags=p_flags,
        sw_key_count=p_sw_key_count,
        prefix_payload_size=p_payload_size,
        prefix_payload_hash=p_payload_hash.hex(),
        prefix_hash_verified=prefix_hash_verified,
        prefix_ecid_count=p_ecid_count,
        sw_header_offset=sw_hdr_off,
        sw_version=sw_ver,
        sw_hash_alg=HASH_ALGORITHMS.get(sw_halg, f"alg_{sw_halg}"),
        sw_sig_alg=SIG_ALGORITHMS.get(sw_salg, f"alg_{sw_salg}"),
        sw_code_start_offset=sw_code_start,
        component_id=component_id,
        sw_flags=sw_flags,
        sw_payload_size=sw_payload_size,
        sw_payload_hash=sw_payload_hash.hex(),
        sw_ecid_count=sw_ecid_count,
        is_detached_header=is_detached,
        inline_payload_size=inline_size,
        inline_payload_verified=inline_verified,
        inner_magic_hex=inner_magic_hex,
    )


def verify_stb_payload_stream(
    fh: BinaryIO,
    stb: StbContainer,
    payload_offset: int,
    *,
    chunk_size: int = 1 << 20,
) -> bool:
    """Verify an STB software SHA-512 payload digest by streaming from *fh*."""
    if stb.sw_hash_alg != "SHA-512":
        return False
    fh.seek(payload_offset)
    hasher = hashlib.sha512()
    remaining = stb.sw_payload_size
    while remaining > 0:
        chunk = fh.read(min(remaining, chunk_size))
        if not chunk:
            return False
        hasher.update(chunk)
        remaining -= len(chunk)
    return hasher.hexdigest() == stb.sw_payload_hash
