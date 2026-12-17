"""Pure-stdlib IBM POWER UI\\x00\\x03 Update Image and 0x0222 LID container parser.

Streams IBM POWER7/POWER8/POWER9/POWER10 FSP system firmware images
(``UI\\x00\\x03``), verifies every LID payload against its MPEG-2 MSB-first
CRC-32 (``poly=0x04C11DB7, init=0, xorout=0``) in constant memory using
byte bit-reversal + ``zlib.crc32``, parses the Marker LID (``0x80a00001``),
OpenPOWER Secure Boot (``STB``) containers, and the Master Container
Directory (``MSTCONT``, ``0x80d00020``), and verifies multi-LID component
SHA-512 digests without executing or mounting any target artifact.
"""
from __future__ import annotations

import gzip
import hashlib
import io
import os
import struct
import tarfile
import zlib
from dataclasses import dataclass, field
from pathlib import Path
from typing import BinaryIO, Dict, Iterable, List, Optional, Tuple, Union

from .stb import (
    STB_HEADER_SIZE,
    STB_MAGIC,
    PowerFwError,
    StbContainer,
    is_stb_container,
    parse_stb_header,
)

UI3_MAGIC = b"UI\x00\x03"
LID_HEADER_MAGIC = 0x0222
MARKER_LID_ID = 0x80A00001
MSTCONT_LID_ID = 0x80D00020
DEFAULT_MAX_EXTRACT_BYTES = 512 * 1024 * 1024
MAX_LIDS = 8192

_BITREV_TABLE = bytes(int(f"{i:08b}"[::-1], 2) for i in range(256))


def _bitrev32(value: int) -> int:
    raw = (value & 0xFFFFFFFF).to_bytes(4, "big").translate(_BITREV_TABLE)
    return int.from_bytes(raw, "little")


def crc32_mpeg2_bytes(data: bytes) -> int:
    """Compute MSB-first CRC-32 (poly 0x04C11DB7, init=0, xorout=0) at C speed."""
    state = (zlib.crc32(data.translate(_BITREV_TABLE), 0xFFFFFFFF) ^ 0xFFFFFFFF) & 0xFFFFFFFF
    return _bitrev32(state)


def crc32_mpeg2_stream(
    fh: BinaryIO,
    offset: int,
    length: int,
    *,
    chunk_size: int = 1 << 20,
) -> Tuple[int, str]:
    """Stream *length* bytes from *fh* at *offset*, returning ``(crc32, sha512_hex)``."""
    fh.seek(offset)
    state = 0xFFFFFFFF
    hasher = hashlib.sha512()
    remaining = length
    while remaining > 0:
        chunk = fh.read(min(remaining, chunk_size))
        if not chunk:
            raise PowerFwError(
                f"Unexpected EOF while streaming LID payload at offset 0x{offset:x} "
                f"({remaining} bytes remaining)"
            )
        state = zlib.crc32(chunk.translate(_BITREV_TABLE), state)
        hasher.update(chunk)
        remaining -= len(chunk)
    crc = _bitrev32((state ^ 0xFFFFFFFF) & 0xFFFFFFFF)
    return crc, hasher.hexdigest()


def _decode_bcd_timestamp(raw: bytes) -> str:
    if len(raw) < 7:
        return ""
    hx = raw.hex()
    if len(hx) >= 14 and hx[:14].isdigit():
        return (
            f"{hx[0:4]}-{hx[4:6]}-{hx[6:8]} "
            f"{hx[8:10]}:{hx[10:12]}:{hx[12:14]}"
        )
    return hx


def _classify_payload(head: bytes) -> str:
    if not head:
        return "EMPTY"
    if head[:4] == STB_MAGIC:
        return "STB_CONTAINER"
    if head[:4] == b"\x7fELF":
        return "ELF"
    if head[:3] == b"\x1f\x8b\x08":
        return "GZIP"
    if head[:6] == b"\xfd7zXZ\x00":
        return "XZ"
    if head[:4] == b"ADAP":
        return "ADAP_UCODE"
    if head[:4] == b"AdjC":
        return "ADJC"
    if head[:4] == b"CxFw":
        return "CXFW_NIC"
    if head[:4] == b"DSLD":
        return "DSLD"
    if head[:4] == b"DIFF":
        return "DIFF"
    if head[:4] == b"hsqs" or head[:4] == b"sqsh":
        return "SQUASHFS"
    if len(head) >= 4 and head[:4] == b"\x00\x00\x00\x00":
        return "ZERO_LEADING"
    if len(head) >= 4 and head[:4] in (b"\x7c\x68\x02\xa6", b"\x7c\x08\x02\xa6"):
        return "PPC_CODE"
    return f"RAW_{head[:4].hex()}"


@dataclass(frozen=True)
class Ui3LidEntry:
    """One LID entry from a POWER UI\\x00\\x03 Table of Contents and 0x0222 header."""

    index: int
    lid_id: int
    toc_offset: int
    toc_size: int
    toc_crc32: int
    header_magic: int
    header_version: int
    header_size: int
    payload_offset: int
    payload_size: int
    header_crc32: int
    bcd_timestamp: str
    payload_kind: str
    payload_head_hex: str
    stb: Optional[StbContainer] = None
    gzip_inner_head: str = ""

    @property
    def lid_hex(self) -> str:
        return f"0x{self.lid_id:08x}"

    def to_dict(self) -> Dict[str, object]:
        out: Dict[str, object] = {
            "index": self.index,
            "lid_id": self.lid_hex,
            "toc_offset": f"0x{self.toc_offset:08x}",
            "toc_size": self.toc_size,
            "toc_crc32": f"0x{self.toc_crc32:08x}",
            "header_magic": f"0x{self.header_magic:04x}",
            "header_version": self.header_version,
            "header_size": self.header_size,
            "payload_offset": f"0x{self.payload_offset:08x}",
            "payload_size": self.payload_size,
            "header_crc32": f"0x{self.header_crc32:08x}",
            "bcd_timestamp": self.bcd_timestamp,
            "payload_kind": self.payload_kind,
            "payload_head_hex": self.payload_head_hex,
        }
        if self.gzip_inner_head:
            out["gzip_inner_head"] = self.gzip_inner_head
        if self.stb is not None:
            out["stb"] = self.stb.to_dict()
        return out


@dataclass(frozen=True)
class MasterContainerComponent:
    """One firmware component from the MSTCONT (0x80d00020) Master Container Directory."""

    index: int
    name: str
    entry_size: int
    flags: int
    lid_ids: Tuple[int, ...]
    stb_lid_id: Optional[int]
    expected_payload_size: Optional[int]
    payload_lids_total_size: int
    sha512_verified: Optional[bool] = None
    notes: str = ""

    def to_dict(self) -> Dict[str, object]:
        return {
            "index": self.index,
            "name": self.name,
            "entry_size": self.entry_size,
            "flags": f"0x{self.flags:08x}",
            "lid_count": len(self.lid_ids),
            "lid_ids": [f"0x{lid:08x}" for lid in self.lid_ids],
            "stb_lid_id": f"0x{self.stb_lid_id:08x}" if self.stb_lid_id is not None else None,
            "expected_payload_size": self.expected_payload_size,
            "payload_lids_total_size": self.payload_lids_total_size,
            "sha512_verified": self.sha512_verified,
            "notes": self.notes,
        }


@dataclass(frozen=True)
class MarkerLidInfo:
    """Decoded Marker LID (0x80a00001) release identity metadata."""

    lid_id: int
    version: int
    image_id: str
    section_tags: Tuple[str, ...]
    ascii_tokens: Tuple[str, ...]

    def to_dict(self) -> Dict[str, object]:
        return {
            "lid_id": f"0x{self.lid_id:08x}",
            "version": self.version,
            "image_id": self.image_id,
            "section_tags": list(self.section_tags),
            "ascii_tokens": list(self.ascii_tokens),
        }


@dataclass
class PowerUi3Image:
    """Parsed IBM POWER UI\\x00\\x03 Update Image."""

    source: str
    file_size: int
    declared_size: int
    toc_offset: int
    lid_count: int
    image_version: str
    fw_level: str
    build_date: str
    lids: List[Ui3LidEntry] = field(default_factory=list)
    marker: Optional[MarkerLidInfo] = None
    components: List[MasterContainerComponent] = field(default_factory=list)

    def get_lid(self, lid_id: int) -> Optional[Ui3LidEntry]:
        for entry in self.lids:
            if entry.lid_id == lid_id:
                return entry
        return None

    def summary_counts(self) -> Dict[str, object]:
        kinds: Dict[str, int] = {}
        stb_total = 0
        stb_prefix_ok = 0
        for entry in self.lids:
            kinds[entry.payload_kind] = kinds.get(entry.payload_kind, 0) + 1
            if entry.stb is not None:
                stb_total += 1
                if entry.stb.prefix_hash_verified:
                    stb_prefix_ok += 1
        return {
            "lid_count": len(self.lids),
            "payload_kinds": dict(sorted(kinds.items(), key=lambda kv: (-kv[1], kv[0]))),
            "stb_containers": stb_total,
            "stb_prefix_verified": stb_prefix_ok,
            "mstcont_components": len(self.components),
        }

    def to_dict(self, *, include_lids: bool = True) -> Dict[str, object]:
        out: Dict[str, object] = {
            "source": self.source,
            "format": "ibm_power_ui3",
            "file_size": self.file_size,
            "declared_size": self.declared_size,
            "size_matches_file": self.file_size == self.declared_size,
            "toc_offset": f"0x{self.toc_offset:x}",
            "image_version": self.image_version,
            "fw_level": self.fw_level,
            "build_date": self.build_date,
            "summary": self.summary_counts(),
            "marker": self.marker.to_dict() if self.marker is not None else None,
            "mstcont_components": [c.to_dict() for c in self.components],
        }
        if include_lids:
            out["lids"] = [entry.to_dict() for entry in self.lids]
        return out


def is_power_ui3(data: bytes) -> bool:
    """Return True if *data* begins with the IBM POWER UI\\x00\\x03 magic."""
    return len(data) >= 16 and data[:4] == UI3_MAGIC


def _peek_gzip_inner(fh: BinaryIO, offset: int, length: int) -> str:
    fh.seek(offset)
    sample = fh.read(min(length, 4096))
    try:
        dec = zlib.decompressobj(16 + zlib.MAX_WBITS)
        raw = dec.decompress(sample, 64)
        text = raw.split(b"\x00", 1)[0].decode("ascii", errors="replace")
        return "".join(ch if 32 <= ord(ch) < 127 else "." for ch in text[:48])
    except zlib.error:
        return ""


def _parse_marker_lid(payload: bytes) -> MarkerLidInfo:
    version = struct.unpack_from(">I", payload, 0)[0] if len(payload) >= 4 else 0
    image_id = ""
    if len(payload) >= 25:
        image_id = payload[16:25].split(b"\x00", 1)[0].decode("ascii", errors="replace")
    tags: List[str] = []
    for tag in ("DEFR", "I5FX", "FIPP", "SPNM", "SLIC", "HMC "):
        if tag.encode("ascii") in payload:
            tags.append(tag.strip())
    # Collect printable ASCII runs (>= 6 chars)
    tokens: List[str] = []
    cur: List[str] = []
    for b in payload[:512]:
        if 32 <= b < 127:
            cur.append(chr(b))
        else:
            if len(cur) >= 6:
                tok = "".join(cur).strip()
                if tok and tok not in tokens:
                    tokens.append(tok)
            cur = []
    if len(cur) >= 6:
        tok = "".join(cur).strip()
        if tok and tok not in tokens:
            tokens.append(tok)
    return MarkerLidInfo(
        lid_id=MARKER_LID_ID,
        version=version,
        image_id=image_id,
        section_tags=tuple(tags),
        ascii_tokens=tuple(tokens[:16]),
    )


def _parse_mstcont_entries(
    mdata: bytes,
    lid_by_id: Dict[int, Ui3LidEntry],
) -> List[MasterContainerComponent]:
    if len(mdata) < 16:
        return []
    _ver, hdr_sz, count = struct.unpack_from(">IIB", mdata, 0)
    if hdr_sz < 16 or hdr_sz > len(mdata) or count > 256:
        return []
    pos = hdr_sz
    out: List[MasterContainerComponent] = []
    for idx in range(count):
        if pos + 32 > len(mdata):
            break
        name = mdata[pos : pos + 16].split(b"\x00", 1)[0].decode("ascii", errors="replace")
        esz, nlids, flags = struct.unpack_from(">III", mdata, pos + 16)
        if esz < 32 or pos + esz > len(mdata) or nlids > 256 or 32 + nlids * 4 > esz:
            break
        c_lids = tuple(struct.unpack_from(f">{nlids}I", mdata, pos + 32))
        pos += esz

        stb_lid: Optional[int] = None
        expected_sz: Optional[int] = None
        payload_total = 0
        notes = ""
        if c_lids and c_lids[0] in lid_by_id:
            first = lid_by_id[c_lids[0]]
            if first.stb is not None:
                stb_lid = first.lid_id
                expected_sz = first.stb.sw_payload_size
                if nlids == 1 and first.payload_size > STB_HEADER_SIZE:
                    payload_total = first.payload_size - STB_HEADER_SIZE
                else:
                    payload_total = sum(
                        lid_by_id[x].payload_size for x in c_lids[1:] if x in lid_by_id
                    )
                    if expected_sz is not None and payload_total != expected_sz:
                        kinds = {
                            lid_by_id[x].payload_kind for x in c_lids[1:] if x in lid_by_id
                        }
                        if kinds == {"GZIP"}:
                            notes = (
                                f"multi_lid_gzip_split (sum={payload_total}, "
                                f"stb_sw_size={expected_sz})"
                            )
                        else:
                            notes = (
                                f"size_delta (sum={payload_total}, stb_sw_size={expected_sz})"
                            )
            else:
                payload_total = sum(
                    lid_by_id[x].payload_size for x in c_lids if x in lid_by_id
                )
        out.append(
            MasterContainerComponent(
                index=idx,
                name=name,
                entry_size=esz,
                flags=flags,
                lid_ids=c_lids,
                stb_lid_id=stb_lid,
                expected_payload_size=expected_sz,
                payload_lids_total_size=payload_total,
                sha512_verified=None,
                notes=notes,
            )
        )
    return out


def parse_power_ui3_stream(
    fh: BinaryIO,
    file_size: int,
    *,
    source: str = "<stream>",
) -> PowerUi3Image:
    """Parse an IBM POWER UI\\x00\\x03 Update Image from a seekable binary stream."""
    if file_size < 128:
        raise PowerFwError(f"{source}: input too short ({file_size} < 128 bytes) for UI3 header")
    fh.seek(0)
    hdr = fh.read(128)
    if len(hdr) < 128 or hdr[:4] != UI3_MAGIC:
        raise PowerFwError(
            f"{source}: invalid UI3 magic {hdr[:4].hex()} (expected {UI3_MAGIC.hex()})"
        )

    declared_size, _unk8, toc_offset, lid_count = struct.unpack_from(">IIHH", hdr, 4)
    if lid_count == 0 or lid_count > MAX_LIDS:
        raise PowerFwError(f"{source}: invalid UI3 LID count {lid_count}")
    if toc_offset < 128 or toc_offset + lid_count * 16 > file_size:
        raise PowerFwError(
            f"{source}: UI3 TOC (offset=0x{toc_offset:x}, count={lid_count}) exceeds file size {file_size}"
        )

    image_version = hdr[0x14:0x34].split(b"\x00", 1)[0].decode("ascii", errors="replace")
    fw_level = hdr[0x3E:0x5E].split(b"\x00", 1)[0].decode("ascii", errors="replace")
    build_date = hdr[0x6A:0x7A].split(b"\x00", 1)[0].decode("ascii", errors="replace")

    fh.seek(toc_offset)
    toc_raw = fh.read(lid_count * 16)
    if len(toc_raw) < lid_count * 16:
        raise PowerFwError(f"{source}: truncated UI3 TOC")

    lids: List[Ui3LidEntry] = []
    lid_by_id: Dict[int, Ui3LidEntry] = {}
    marker: Optional[MarkerLidInfo] = None

    for idx in range(lid_count):
        lid_id, lid_sz, lid_off, toc_crc = struct.unpack_from(">IIII", toc_raw, idx * 16)
        if lid_off + lid_sz > file_size or lid_sz < 0x1C:
            raise PowerFwError(
                f"{source}: LID[{idx}] 0x{lid_id:08x} bounds (0x{lid_off:x}+{lid_sz}) exceed {file_size}"
            )
        fh.seek(lid_off)
        lh = fh.read(min(lid_sz, 0x6C))
        if len(lh) < 0x1C:
            raise PowerFwError(f"{source}: truncated LID[{idx}] header")
        lmagic, lver, llid, lbcd, lcrc, lpsz, lhsz = struct.unpack_from(">HHI8sIII", lh, 0)
        if lmagic != LID_HEADER_MAGIC:
            raise PowerFwError(
                f"{source}: LID[{idx}] bad header magic 0x{lmagic:04x} (expected 0x{LID_HEADER_MAGIC:04x})"
            )
        if llid != lid_id:
            raise PowerFwError(
                f"{source}: LID[{idx}] ID mismatch (TOC 0x{lid_id:08x} != header 0x{llid:08x})"
            )
        if lhsz < 0x1C or lhsz + lpsz > lid_sz:
            raise PowerFwError(
                f"{source}: LID[{idx}] 0x{lid_id:08x} payload size ({lhsz}+{lpsz}) exceeds TOC size {lid_sz}"
            )

        payload_off = lid_off + lhsz
        fh.seek(payload_off)
        head = fh.read(min(lpsz, 64))
        kind = _classify_payload(head)
        stb_obj: Optional[StbContainer] = None
        gzip_inner = ""

        if is_stb_container(head) and lpsz >= STB_HEADER_SIZE:
            fh.seek(payload_off)
            stb_buf = fh.read(min(lpsz, STB_HEADER_SIZE + 16))
            stb_obj = parse_stb_header(
                stb_buf,
                source=f"{source}:lid=0x{lid_id:08x}",
                total_stream_size=lpsz,
                verify_inline=False,
            )
        elif kind == "GZIP":
            gzip_inner = _peek_gzip_inner(fh, payload_off, lpsz)

        if lid_id == MARKER_LID_ID and lpsz <= 65536:
            fh.seek(payload_off)
            marker = _parse_marker_lid(fh.read(lpsz))

        entry = Ui3LidEntry(
            index=idx,
            lid_id=lid_id,
            toc_offset=lid_off,
            toc_size=lid_sz,
            toc_crc32=toc_crc,
            header_magic=lmagic,
            header_version=lver,
            header_size=lhsz,
            payload_offset=payload_off,
            payload_size=lpsz,
            header_crc32=lcrc,
            bcd_timestamp=_decode_bcd_timestamp(lbcd),
            payload_kind=kind,
            payload_head_hex=head[:16].hex(),
            stb=stb_obj,
            gzip_inner_head=gzip_inner,
        )
        lids.append(entry)
        lid_by_id[lid_id] = entry

    components: List[MasterContainerComponent] = []
    mst_entry = lid_by_id.get(MSTCONT_LID_ID)
    if mst_entry is not None and mst_entry.payload_size > STB_HEADER_SIZE and mst_entry.payload_size <= 1 << 20:
        fh.seek(mst_entry.payload_offset + STB_HEADER_SIZE)
        mdata = fh.read(mst_entry.payload_size - STB_HEADER_SIZE)
        components = _parse_mstcont_entries(mdata, lid_by_id)

    return PowerUi3Image(
        source=source,
        file_size=file_size,
        declared_size=declared_size,
        toc_offset=toc_offset,
        lid_count=lid_count,
        image_version=image_version,
        fw_level=fw_level,
        build_date=build_date,
        lids=lids,
        marker=marker,
        components=components,
    )


def open_power_ui3(path: Union[str, Path]) -> PowerUi3Image:
    """Open and parse an IBM POWER UI\\x00\\x03 Update Image from *path*."""
    p = Path(path)
    if not p.is_file():
        raise PowerFwError(f"Not a regular file: {p}")
    sz = p.stat().st_size
    with p.open("rb") as fh:
        return parse_power_ui3_stream(fh, sz, source=str(p))


def verify_power_ui3(
    path: Union[str, Path],
    *,
    verify_crc32: bool = True,
    verify_mstcont_sha512: bool = True,
    chunk_size: int = 1 << 20,
) -> Dict[str, object]:
    """Stream-verify every LID CRC-32 and MSTCONT STB SHA-512 digest on *path*."""
    p = Path(path)
    if not p.is_file():
        raise PowerFwError(f"Not a regular file: {p}")
    sz = p.stat().st_size
    with p.open("rb") as fh:
        img = parse_power_ui3_stream(fh, sz, source=str(p))
        lid_by_id = {entry.lid_id: entry for entry in img.lids}

        crc_passed = 0
        crc_failed: List[Dict[str, str]] = []
        if verify_crc32:
            for entry in img.lids:
                calc_crc, _ = crc32_mpeg2_stream(
                    fh, entry.payload_offset, entry.payload_size, chunk_size=chunk_size
                )
                if calc_crc == entry.toc_crc32 == entry.header_crc32:
                    crc_passed += 1
                else:
                    crc_failed.append(
                        {
                            "lid_id": entry.lid_hex,
                            "computed": f"0x{calc_crc:08x}",
                            "toc_crc32": f"0x{entry.toc_crc32:08x}",
                            "header_crc32": f"0x{entry.header_crc32:08x}",
                        }
                    )

        verified_components: List[Dict[str, object]] = []
        stb_signed_count = 0
        stb_sha512_matched = 0
        if verify_mstcont_sha512:
            for comp in img.components:
                sha_ok: Optional[bool] = None
                if comp.stb_lid_id is not None and comp.stb_lid_id in lid_by_id:
                    stb_entry = lid_by_id[comp.stb_lid_id]
                    stb = stb_entry.stb
                    if stb is not None:
                        stb_signed_count += 1
                        hasher = hashlib.sha512()
                        rem = stb.sw_payload_size
                        if len(comp.lid_ids) == 1 and stb_entry.payload_size > STB_HEADER_SIZE:
                            fh.seek(stb_entry.payload_offset + STB_HEADER_SIZE)
                            while rem > 0:
                                ch = fh.read(min(rem, chunk_size))
                                if not ch:
                                    break
                                hasher.update(ch)
                                rem -= len(ch)
                        else:
                            for dlid in comp.lid_ids[1:]:
                                if dlid not in lid_by_id or rem <= 0:
                                    break
                                de = lid_by_id[dlid]
                                fh.seek(de.payload_offset)
                                take = min(de.payload_size, rem)
                                while take > 0:
                                    ch = fh.read(min(take, chunk_size))
                                    if not ch:
                                        break
                                    hasher.update(ch)
                                    take -= len(ch)
                                    rem -= len(ch)
                        sha_ok = (rem == 0) and (hasher.hexdigest() == stb.sw_payload_hash)
                        if sha_ok:
                            stb_sha512_matched += 1
                rec = comp.to_dict()
                rec["sha512_verified"] = sha_ok
                verified_components.append(rec)

        return {
            "source": img.source,
            "image_version": img.image_version,
            "fw_level": img.fw_level,
            "build_date": img.build_date,
            "file_size": img.file_size,
            "size_matches_file": img.file_size == img.declared_size,
            "lid_count": len(img.lids),
            "crc32_verified": crc_passed,
            "crc32_failed_count": len(crc_failed),
            "crc32_failed": crc_failed,
            "stb_containers": img.summary_counts()["stb_containers"],
            "stb_prefix_verified": img.summary_counts()["stb_prefix_verified"],
            "mstcont_components": len(img.components),
            "mstcont_stb_signed": stb_signed_count,
            "mstcont_sha512_verified": stb_sha512_matched,
            "components": verified_components,
        }


def _safe_extract_path(out_dir: Path, filename: str) -> Path:
    if "/" in filename or "\\" in filename or filename in ("", ".", ".."):
        raise PowerFwError(f"Unsafe extraction filename: {filename!r}")
    root_real = os.path.realpath(str(out_dir))
    target = out_dir / filename
    if target.is_symlink():
        raise PowerFwError(f"Refusing to write through symlink: {target}")
    target_real = os.path.realpath(str(target))
    if os.path.commonpath([root_real, target_real]) != root_real:
        raise PowerFwError(f"Path traversal blocked for {filename!r}")
    return target


def extract_ui3_lids(
    path: Union[str, Path],
    output_dir: Union[str, Path],
    *,
    lid_ids: Optional[Iterable[int]] = None,
    strip_stb_header: bool = False,
    overwrite: bool = False,
    max_total_bytes: int = DEFAULT_MAX_EXTRACT_BYTES,
) -> List[Dict[str, object]]:
    """Safely stream-extract selected LID payloads from a UI\\x00\\x03 image."""
    p = Path(path)
    out_dir = Path(output_dir)
    if out_dir.is_symlink():
        raise PowerFwError(f"Refusing to extract into symlink directory: {out_dir}")
    out_dir.mkdir(parents=True, exist_ok=True)

    wanted = set(lid_ids) if lid_ids is not None else None
    extracted: List[Dict[str, object]] = []
    total_written = 0

    with p.open("rb") as fh:
        img = parse_power_ui3_stream(fh, p.stat().st_size, source=str(p))
        for entry in img.lids:
            if wanted is not None and entry.lid_id not in wanted:
                continue
            read_off = entry.payload_offset
            read_sz = entry.payload_size
            suffix = ".lid.bin"
            if strip_stb_header and entry.stb is not None and read_sz > STB_HEADER_SIZE:
                read_off += STB_HEADER_SIZE
                read_sz -= STB_HEADER_SIZE
                suffix = ".payload.bin"

            if total_written + read_sz > max_total_bytes:
                raise PowerFwError(
                    f"Extraction limit exceeded ({total_written + read_sz} > {max_total_bytes} bytes)"
                )

            fname = f"{entry.lid_id:08x}{suffix}"
            dest = _safe_extract_path(out_dir, fname)
            if dest.exists() and not overwrite:
                raise PowerFwError(f"Refusing to overwrite existing file: {dest}")

            fh.seek(read_off)
            hasher = hashlib.sha256()
            rem = read_sz
            with dest.open("wb") as out_fh:
                while rem > 0:
                    ch = fh.read(min(rem, 1 << 20))
                    if not ch:
                        raise PowerFwError(f"Truncated read on LID {entry.lid_hex}")
                    out_fh.write(ch)
                    hasher.update(ch)
                    rem -= len(ch)
            total_written += read_sz
            extracted.append(
                {
                    "lid_id": entry.lid_hex,
                    "path": str(dest),
                    "size": read_sz,
                    "sha256": hasher.hexdigest(),
                    "payload_kind": entry.payload_kind,
                }
            )
    return extracted


def _bounded_gzip_decompress(raw: bytes, max_bytes: int, label: str) -> bytes:
    """Decompress a gzip payload with a hard upper byte bound to prevent zip-bomb OOM."""
    out = bytearray()
    with gzip.GzipFile(fileobj=io.BytesIO(raw), mode="rb") as gzf:
        while True:
            chunk = gzf.read(1 << 20)
            if not chunk:
                break
            if len(out) + len(chunk) > max_bytes:
                raise PowerFwError(
                    f"{label}: decompressed gzip payload exceeds ceiling ({max_bytes} bytes)"
                )
            out.extend(chunk)
    return bytes(out)


def inspect_ui3_tarballs(
    path: Union[str, Path],
    *,
    components: Optional[Iterable[str]] = None,
    max_tar_bytes_per_lid: int = 256 * 1024 * 1024,
    sample_limit: int = 12,
) -> Dict[str, object]:
    """Non-mounting static inventory of gzipped POSIX tarballs inside UI\\x00\\x03 LIDs (e.g. FIPSFS, ROOTFS)."""
    p = Path(path)
    if not p.is_file():
        raise PowerFwError(f"Not a regular file: {p}")

    wanted = {c.upper() for c in components} if components else None
    lid_to_comp: Dict[int, str] = {}
    records: List[Dict[str, object]] = []
    comp_totals: Dict[str, Dict[str, int]] = {}

    with p.open("rb") as fh:
        img = parse_power_ui3_stream(fh, p.stat().st_size, source=str(p))
        for comp in img.components:
            for lid_id in comp.lid_ids:
                lid_to_comp.setdefault(lid_id, comp.name)

        for entry in img.lids:
            if entry.payload_kind != "GZIP":
                continue
            comp_name = lid_to_comp.get(entry.lid_id, "UNASSIGNED")
            if wanted is not None and comp_name.upper() not in wanted:
                continue
            fh.seek(entry.payload_offset)
            raw = fh.read(entry.payload_size)
            try:
                decompressed = _bounded_gzip_decompress(raw, max_tar_bytes_per_lid, entry.lid_hex)
            except (OSError, EOFError, zlib.error) as exc:
                records.append(
                    {
                        "lid_id": entry.lid_hex,
                        "component": comp_name,
                        "compressed_bytes": len(raw),
                        "is_tar": False,
                        "error": str(exc),
                    }
                )
                continue

            try:
                with tarfile.open(fileobj=io.BytesIO(decompressed), mode="r:") as tf:
                    members = tf.getmembers()
            except (tarfile.TarError, OSError) as exc:
                records.append(
                    {
                        "lid_id": entry.lid_hex,
                        "component": comp_name,
                        "compressed_bytes": len(raw),
                        "decompressed_bytes": len(decompressed),
                        "is_tar": False,
                        "error": str(exc),
                    }
                )
                continue

            regular = [m for m in members if m.isfile()]
            dirs = [m for m in members if m.isdir()]
            symlinks = [m for m in members if m.issym() or m.islnk()]
            elf_members = 0
            with tarfile.open(fileobj=io.BytesIO(decompressed), mode="r:") as tf:
                for m in regular:
                    if m.size >= 4:
                        mf = tf.extractfile(m)
                        if mf is not None and mf.read(4) == b"\x7fELF":
                            elf_members += 1

            bucket = comp_totals.setdefault(
                comp_name,
                {"lid_count": 0, "compressed_bytes": 0, "decompressed_bytes": 0, "member_count": 0, "regular_files": 0, "elf_files": 0},
            )
            bucket["lid_count"] += 1
            bucket["compressed_bytes"] += len(raw)
            bucket["decompressed_bytes"] += len(decompressed)
            bucket["member_count"] += len(members)
            bucket["regular_files"] += len(regular)
            bucket["elf_files"] += elf_members

            records.append(
                {
                    "lid_id": entry.lid_hex,
                    "component": comp_name,
                    "compressed_bytes": len(raw),
                    "decompressed_bytes": len(decompressed),
                    "tar_sha256": hashlib.sha256(decompressed).hexdigest(),
                    "is_tar": True,
                    "member_count": len(members),
                    "regular_file_count": len(regular),
                    "directory_count": len(dirs),
                    "link_count": len(symlinks),
                    "elf_file_count": elf_members,
                    "sample_members": [m.name for m in members[:sample_limit]],
                }
            )

    return {
        "source": str(p),
        "format": "ibm_power_ui3_gzip_tarballs",
        "image_version": img.image_version,
        "fw_level": img.fw_level,
        "gzip_lid_count": len(records),
        "tar_lid_count": sum(1 for r in records if r.get("is_tar")),
        "total_members": sum(int(r.get("member_count", 0)) for r in records if r.get("is_tar")),
        "total_regular_files": sum(int(r.get("regular_file_count", 0)) for r in records if r.get("is_tar")),
        "total_elf_files": sum(int(r.get("elf_file_count", 0)) for r in records if r.get("is_tar")),
        "total_decompressed_bytes": sum(int(r.get("decompressed_bytes", 0)) for r in records if r.get("is_tar")),
        "by_component": comp_totals,
        "lids": records,
    }
