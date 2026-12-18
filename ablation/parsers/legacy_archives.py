"""Pure-stdlib Microsoft Cabinet (MSCF) and LHA/LZH (-lh0-/-lh5-) archive parsers and extractors.

Supports standalone archives and self-extracting executables (e.g. IBM Embedded
ViaVoice Pocket PC ``MSCF`` installers and Lotus Notes OS/2 ``-lh5-`` archives)
with strict traversal, symlink, overwrite, and output-size guards.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import struct
import sys
import zlib
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Tuple, Union

DEFAULT_MAX_ARCHIVE_OUTPUT = 128 * 1024 * 1024
MSCF_MAGIC = b"MSCF\x00\x00\x00\x00"
_LHA_METHOD_RE = re.compile(rb"-(lh[0-7d]|lz[45s])-")

CAB_COMP_NAMES: Dict[int, str] = {
    0: "NONE",
    1: "MSZIP",
    2: "QUANTUM",
    3: "LZX",
}


class LegacyArchiveError(ValueError):
    """Raised on malformed MSCF CAB or LHA/LZH archives."""


# ── CRC-16 (IBM/ARC poly 0xA001, used by LHA) ────────────────────────────────

def _make_crc16_table() -> Tuple[int, ...]:
    tbl: List[int] = []
    for i in range(256):
        c = i
        for _ in range(8):
            c = ((c >> 1) ^ 0xA001) if (c & 1) else (c >> 1)
        tbl.append(c)
    return tuple(tbl)


_CRC16_TABLE = _make_crc16_table()


def crc16_arc(data: bytes) -> int:
    crc = 0
    for b in data:
        crc = (crc >> 8) ^ _CRC16_TABLE[(crc ^ b) & 0xFF]
    return crc & 0xFFFF


# ── Microsoft Cabinet (MSCF) ─────────────────────────────────────────────────

@dataclass(frozen=True)
class CabFolder:
    index: int
    data_offset: int
    data_block_count: int
    comp_type_raw: int
    comp_type: str

    def to_dict(self) -> Dict[str, object]:
        return {
            "index": self.index,
            "data_offset": f"0x{self.data_offset:x}",
            "data_block_count": self.data_block_count,
            "comp_type": self.comp_type,
        }


@dataclass(frozen=True)
class CabFileEntry:
    name: str
    uncompressed_size: int
    folder_offset: int
    folder_index: int
    dos_date: int
    dos_time: int
    attributes: int

    def to_dict(self) -> Dict[str, object]:
        return {
            "name": self.name,
            "uncompressed_size": self.uncompressed_size,
            "folder_offset": self.folder_offset,
            "folder_index": self.folder_index,
            "attributes": f"0x{self.attributes:04x}",
        }


@dataclass(frozen=True)
class CabArchive:
    source: str
    base_offset: int
    cabinet_size: int
    version_major: int
    version_minor: int
    flags: int
    folders: Tuple[CabFolder, ...]
    files: Tuple[CabFileEntry, ...]
    raw_bytes: bytes

    def to_dict(self, *, include_files: bool = True) -> Dict[str, object]:
        payload: Dict[str, object] = {
            "source": self.source,
            "format": "microsoft_cabinet_mscf",
            "base_offset": f"0x{self.base_offset:x}",
            "cabinet_size": self.cabinet_size,
            "version": f"{self.version_major}.{self.version_minor}",
            "flags": f"0x{self.flags:04x}",
            "folder_count": len(self.folders),
            "file_count": len(self.files),
            "total_uncompressed_bytes": sum(f.uncompressed_size for f in self.files),
            "folders": [fld.to_dict() for fld in self.folders],
        }
        if include_files:
            payload["files"] = [f.to_dict() for f in self.files]
        return payload


def parse_cab(data: bytes, *, base_offset: int = 0, source: str = "<memory>") -> CabArchive:
    """Parse a Microsoft Cabinet (``MSCF``) stream starting at *base_offset*."""
    if base_offset < 0 or base_offset + 36 > len(data):
        raise LegacyArchiveError(f"{source}: truncated MSCF header")
    if data[base_offset : base_offset + 8] != MSCF_MAGIC:
        raise LegacyArchiveError(f"{source}: missing MSCF signature at 0x{base_offset:x}")

    cb_cab = struct.unpack_from("<I", data, base_offset + 8)[0]
    coff_files = struct.unpack_from("<I", data, base_offset + 16)[0]
    ver_minor, ver_major, c_folders, c_files, flags, _set_id, _i_cab = struct.unpack_from(
        "<BBHHHHH", data, base_offset + 24
    )
    if cb_cab < 36 or base_offset + cb_cab > len(data):
        raise LegacyArchiveError(f"{source}: invalid cabinet size {cb_cab}")

    pos = base_offset + 36
    cb_cf_folder = 0
    if flags & 0x0004:  # RESERVE_PRESENT
        if pos + 4 > base_offset + cb_cab:
            raise LegacyArchiveError(f"{source}: truncated CAB reserve header")
        cb_cf_hdr, cb_cf_folder, _cb_cf_data = struct.unpack_from("<HBB", data, pos)
        pos += 4 + cb_cf_hdr

    def _skip_cstr(cur: int) -> int:
        end = data.find(b"\x00", cur, base_offset + cb_cab)
        if end < 0:
            raise LegacyArchiveError(f"{source}: unterminated CAB header string")
        return end + 1

    if flags & 0x0001:  # PREV_CABINET
        pos = _skip_cstr(_skip_cstr(pos))
    if flags & 0x0002:  # NEXT_CABINET
        pos = _skip_cstr(_skip_cstr(pos))

    folders: List[CabFolder] = []
    for idx in range(c_folders):
        if pos + 8 + cb_cf_folder > base_offset + cb_cab:
            raise LegacyArchiveError(f"{source}: truncated CFFOLDER {idx}")
        coff_start, c_data, comp_raw = struct.unpack_from("<IHH", data, pos)
        comp_id = comp_raw & 0x000F
        folders.append(
            CabFolder(
                index=idx,
                data_offset=coff_start,
                data_block_count=c_data,
                comp_type_raw=comp_raw,
                comp_type=CAB_COMP_NAMES.get(comp_id, f"UNKNOWN_{comp_id}"),
            )
        )
        pos += 8 + cb_cf_folder

    files: List[CabFileEntry] = []
    fpos = base_offset + coff_files
    for idx in range(c_files):
        if fpos + 16 > base_offset + cb_cab:
            raise LegacyArchiveError(f"{source}: truncated CFFILE {idx}")
        cb_file, uoff, i_folder, dos_date, dos_time, attribs = struct.unpack_from("<IIHHHH", data, fpos)
        fpos += 16
        end = data.find(b"\x00", fpos, base_offset + cb_cab)
        if end < 0:
            raise LegacyArchiveError(f"{source}: unterminated CFFILE name {idx}")
        name = data[fpos:end].decode("utf-8" if (attribs & 0x0080) else "cp1252", errors="replace")
        fpos = end + 1
        files.append(
            CabFileEntry(
                name=name,
                uncompressed_size=cb_file,
                folder_offset=uoff,
                folder_index=i_folder,
                dos_date=dos_date,
                dos_time=dos_time,
                attributes=attribs,
            )
        )

    return CabArchive(
        source=source,
        base_offset=base_offset,
        cabinet_size=cb_cab,
        version_major=ver_major,
        version_minor=ver_minor,
        flags=flags,
        folders=tuple(folders),
        files=tuple(files),
        raw_bytes=data[base_offset : base_offset + cb_cab],
    )


def find_cabs(data: bytes, *, source: str = "<memory>") -> List[CabArchive]:
    """Scan *data* (standalone ``.cab`` or SFX ``.exe``) for embedded ``MSCF`` cabinets."""
    cabs: List[CabArchive] = []
    pos = 0
    while pos < len(data) and len(cabs) < 16:
        idx = data.find(MSCF_MAGIC, pos)
        if idx < 0:
            break
        try:
            cab = parse_cab(data, base_offset=idx, source=source)
            cabs.append(cab)
            pos = idx + cab.cabinet_size
        except LegacyArchiveError:
            pos = idx + 8
    return cabs


# ── Microsoft LZX (CAB LZX:15..21) pure-stdlib decoder ───────────────────────

_LZX_NUM_POS_SLOTS: Dict[int, int] = {
    15: 30, 16: 32, 17: 34, 18: 36, 19: 38, 20: 42, 21: 50,
}
_LZX_EXTRA_BITS: Tuple[int, ...] = (
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6,
    7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13, 14, 14,
    15, 15, 16, 16, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17,
    17, 17, 17,
)


def _make_lzx_pos_base() -> Tuple[int, ...]:
    base = [0]
    for i in range(len(_LZX_EXTRA_BITS) - 1):
        base.append(base[-1] + (1 << _LZX_EXTRA_BITS[i]))
    return tuple(base)


_LZX_POS_BASE: Tuple[int, ...] = _make_lzx_pos_base()


class _LzxBitReader:
    """Microsoft LZX 16-bit little-endian word-stream MSB-first bit reader."""

    def __init__(self, data: bytes) -> None:
        self._data = data
        self._pos = 0
        self._buf = 0
        self._bits = 0

    def _ensure(self, n: int) -> None:
        while self._bits < n:
            if self._pos + 1 < len(self._data):
                w = self._data[self._pos] | (self._data[self._pos + 1] << 8)
                self._pos += 2
            elif self._pos < len(self._data):
                w = self._data[self._pos]
                self._pos += 1
            else:
                w = 0
            self._buf = (self._buf << 16) | w
            self._bits += 16

    def peek(self, n: int) -> int:
        if n == 0:
            return 0
        self._ensure(n)
        return (self._buf >> (self._bits - n)) & ((1 << n) - 1)

    def skip(self, n: int) -> None:
        self._ensure(n)
        self._bits -= n
        self._buf &= (1 << self._bits) - 1 if self._bits else 0

    def read(self, n: int) -> int:
        val = self.peek(n)
        self.skip(n)
        return val

    def align_to_16bit_for_uncompressed(self) -> int:
        """Return exact byte offset for an LZX uncompressed block payload."""
        # Discard unused bits in current 16-bit word, rewinding any fully buffered unread words.
        unread_words = self._bits // 16
        rem_bits = self._bits % 16
        # LZX spec: if bit buffer happens to be exactly 16-bit aligned, one 16-bit zero pad word is skipped.
        byte_pos = self._pos - unread_words * 2
        if rem_bits == 0 and self._bits >= 16:
            byte_pos += 2
        self._buf = 0
        self._bits = 0
        self._pos = byte_pos
        return byte_pos

    def set_byte_pos(self, pos: int) -> None:
        self._pos = pos
        self._buf = 0
        self._bits = 0


def _build_lzx_huff(lengths: Sequence[int], table_bits: int) -> Tuple[List[int], List[int], Dict[Tuple[int, int], int]]:
    return _build_lha_huff(lengths, table_bits)


def _decode_lzx_sym(
    br: _LzxBitReader,
    fast_sym: List[int],
    fast_len: List[int],
    slow: Dict[Tuple[int, int], int],
    table_bits: int,
) -> int:
    idx = br.peek(table_bits)
    ln = fast_len[idx]
    if ln:
        br.skip(ln)
        return fast_sym[idx]
    code = 0
    for bits in range(1, 17):
        code = (code << 1) | br.read(1)
        sym = slow.get((bits, code))
        if sym is not None:
            return sym
    raise LegacyArchiveError("Invalid LZX canonical Huffman code")


class _LzxDecompressor:
    """Stateful Microsoft CAB LZX (window_bits 15..21) folder decompressor."""

    def __init__(self, window_bits: int) -> None:
        if window_bits not in _LZX_NUM_POS_SLOTS:
            raise LegacyArchiveError(f"Unsupported LZX window_bits={window_bits} (expected 15..21)")
        self.window_bits = window_bits
        self.window_size = 1 << window_bits
        self.window_mask = self.window_size - 1
        self.num_pos_slots = _LZX_NUM_POS_SLOTS[window_bits]
        self.main_elements = 256 + 8 * self.num_pos_slots
        self.window = bytearray(self.window_size)
        self.win_pos = 0
        self.r0 = 1
        self.r1 = 1
        self.r2 = 1
        self.main_lens = [0] * self.main_elements
        self.len_lens = [0] * 249
        self.header_read = False
        self.intel_filesize = 0
        self.intel_curpos = 0
        self.block_type = 0
        self.block_remaining = 0
        self.main_tbl: Optional[Tuple[List[int], List[int], Dict[Tuple[int, int], int]]] = None
        self.len_tbl: Optional[Tuple[List[int], List[int], Dict[Tuple[int, int], int]]] = None
        self.aligned_tbl: Optional[Tuple[List[int], List[int], Dict[Tuple[int, int], int]]] = None

    def _read_lengths(self, br: _LzxBitReader, lens: List[int], first: int, last: int) -> None:
        pre_lens = [br.read(4) for _ in range(20)]
        pfs, pfl, psl = _build_lzx_huff(pre_lens, 6)
        i = first
        while i < last:
            sym = _decode_lzx_sym(br, pfs, pfl, psl, 6)
            if sym == 17:
                run = br.read(4) + 4
                for _ in range(run):
                    if i < last:
                        lens[i] = 0
                        i += 1
            elif sym == 18:
                run = br.read(5) + 20
                for _ in range(run):
                    if i < last:
                        lens[i] = 0
                        i += 1
            elif sym == 19:
                run = br.read(1) + 4
                sym2 = _decode_lzx_sym(br, pfs, pfl, psl, 6)
                val = (lens[i] - sym2) % 17
                for _ in range(run):
                    if i < last:
                        lens[i] = val
                        i += 1
            else:
                lens[i] = (lens[i] - sym) % 17
                i += 1

    def _intel_e8_decode(self, chunk: bytearray) -> bytes:
        fsz = self.intel_filesize
        cur = self.intel_curpos
        self.intel_curpos += len(chunk)
        if fsz <= 0 or cur >= 0x40000000 or len(chunk) <= 10:
            return bytes(chunk)
        limit = len(chunk) - 10
        i = 0
        while i <= limit:
            if chunk[i] == 0xE8:
                abs_off = struct.unpack_from("<i", chunk, i + 1)[0]
                if -cur <= abs_off < fsz:
                    rel_off = (abs_off - cur) if abs_off >= 0 else (abs_off + fsz)
                    struct.pack_into("<i", chunk, i + 1, rel_off)
                i += 5
                cur += 5
            else:
                i += 1
                cur += 1
        return bytes(chunk)

    def decompress_chunk(self, payload: bytes, expected_size: int) -> bytes:
        br = _LzxBitReader(payload)
        if not self.header_read:
            self.header_read = True
            if br.read(1) == 1:
                hi = br.read(16)
                lo = br.read(16)
                self.intel_filesize = (hi << 16) | lo

        out = bytearray()
        while len(out) < expected_size:
            if self.block_remaining == 0:
                self.block_type = br.read(3)
                self.block_remaining = (br.read(8) << 16) | (br.read(8) << 8) | br.read(8)
                if self.block_type == 2:
                    alens = [br.read(3) for _ in range(8)]
                    self.aligned_tbl = _build_lzx_huff(alens, 7)
                if self.block_type in (1, 2):
                    self._read_lengths(br, self.main_lens, 0, 256)
                    self._read_lengths(br, self.main_lens, 256, self.main_elements)
                    self.main_tbl = _build_lzx_huff(self.main_lens, 12)
                    self._read_lengths(br, self.len_lens, 0, 249)
                    self.len_tbl = _build_lzx_huff(self.len_lens, 10)
                elif self.block_type == 3:
                    bpos = br.align_to_16bit_for_uncompressed()
                    if bpos + 12 > len(payload):
                        raise LegacyArchiveError("Truncated LZX uncompressed block R0/R1/R2 header")
                    self.r0, self.r1, self.r2 = struct.unpack_from("<III", payload, bpos)
                    br.set_byte_pos(bpos + 12)
                else:
                    raise LegacyArchiveError(f"Invalid LZX block type {self.block_type}")

            to_run = min(self.block_remaining, expected_size - len(out))
            if self.block_type == 3:
                bpos = br._pos
                chunk_raw = payload[bpos:bpos + to_run]
                if len(chunk_raw) < to_run:
                    raise LegacyArchiveError("Truncated LZX uncompressed block data")
                for b in chunk_raw:
                    self.window[self.win_pos] = b
                    self.win_pos = (self.win_pos + 1) & self.window_mask
                out.extend(chunk_raw)
                self.block_remaining -= to_run
                bpos += to_run
                if self.block_remaining == 0 and (to_run & 1):
                    bpos += 1
                br.set_byte_pos(bpos)
            else:
                assert self.main_tbl is not None and self.len_tbl is not None
                mfs, mfl, msl = self.main_tbl
                lfs, lfl, lsl = self.len_tbl
                produced = 0
                while produced < to_run:
                    sym = _decode_lzx_sym(br, mfs, mfl, msl, 12)
                    if sym < 256:
                        self.window[self.win_pos] = sym
                        self.win_pos = (self.win_pos + 1) & self.window_mask
                        out.append(sym)
                        produced += 1
                    else:
                        msym = sym - 256
                        lhdr = msym & 7
                        pslot = msym >> 3
                        mlen = (lhdr + 2) if lhdr < 7 else (_decode_lzx_sym(br, lfs, lfl, lsl, 10) + 9)
                        if pslot == 0:
                            moff = self.r0
                        elif pslot == 1:
                            moff = self.r1
                            self.r1 = self.r0
                            self.r0 = moff
                        elif pslot == 2:
                            moff = self.r2
                            self.r2 = self.r0
                            self.r0 = moff
                        else:
                            extra = _LZX_EXTRA_BITS[pslot]
                            if self.block_type == 2 and extra >= 3:
                                assert self.aligned_tbl is not None
                                afs, afl, asl = self.aligned_tbl
                                vbits = br.read(extra - 3) << 3
                                abits = _decode_lzx_sym(br, afs, afl, asl, 7)
                                foff = _LZX_POS_BASE[pslot] + vbits + abits
                            else:
                                foff = _LZX_POS_BASE[pslot] + br.read(extra)
                            moff = foff - 2
                            self.r2, self.r1, self.r0 = self.r1, self.r0, moff
                        src = (self.win_pos - moff) & self.window_mask
                        for _ in range(mlen):
                            b = self.window[src]
                            src = (src + 1) & self.window_mask
                            self.window[self.win_pos] = b
                            self.win_pos = (self.win_pos + 1) & self.window_mask
                            out.append(b)
                        produced += mlen
                self.block_remaining -= produced

        return self._intel_e8_decode(out[:expected_size])


def decompress_cab_folder(cab: CabArchive, folder_index: int, *, max_bytes: int = DEFAULT_MAX_ARCHIVE_OUTPUT) -> bytes:
    """Decompress a ``NONE``, ``MSZIP``, or ``LZX`` CAB folder purely in Python stdlib."""
    if folder_index < 0 or folder_index >= len(cab.folders):
        raise LegacyArchiveError(f"{cab.source}: invalid folder index {folder_index}")
    folder = cab.folders[folder_index]
    if folder.comp_type not in ("NONE", "MSZIP", "LZX"):
        raise LegacyArchiveError(
            f"{cab.source}: folder {folder_index} uses {folder.comp_type} (opaque_compressed_bytes)"
        )
    buf = cab.raw_bytes
    cb_cf_data = 0
    if cab.flags & 0x0004:
        cb_cf_data = buf[39]
    pos = folder.data_offset
    out = bytearray()
    prev_dict = b""
    lzx_dec: Optional[_LzxDecompressor] = None
    if folder.comp_type == "LZX":
        win_bits = (folder.comp_type_raw >> 8) & 0x1F
        lzx_dec = _LzxDecompressor(win_bits)
    for blk_idx in range(folder.data_block_count):
        if pos + 8 + cb_cf_data > len(buf):
            raise LegacyArchiveError(f"{cab.source}: truncated CFDATA block {blk_idx}")
        _csum, cb_data, cb_uncomp = struct.unpack_from("<IHH", buf, pos)
        pos += 8 + cb_cf_data
        if pos + cb_data > len(buf):
            raise LegacyArchiveError(f"{cab.source}: CFDATA block {blk_idx} payload out of bounds")
        payload = buf[pos : pos + cb_data]
        pos += cb_data
        if folder.comp_type == "NONE":
            dec = payload
        elif folder.comp_type == "LZX":
            assert lzx_dec is not None
            dec = lzx_dec.decompress_chunk(payload, cb_uncomp)
        else:
            if len(payload) < 2 or payload[:2] != b"CK":
                raise LegacyArchiveError(f"{cab.source}: MSZIP block {blk_idx} missing 'CK' marker")
            try:
                dobj = zlib.decompressobj(-15, zdict=prev_dict) if prev_dict else zlib.decompressobj(-15)
                dec = dobj.decompress(payload[2:], cb_uncomp + 16) + dobj.flush()
            except zlib.error as exc:
                raise LegacyArchiveError(f"{cab.source}: MSZIP block {blk_idx} deflate error: {exc}") from exc
            prev_dict = (prev_dict + dec)[-32768:]
        if len(out) + len(dec) > max_bytes:
            raise LegacyArchiveError(f"{cab.source}: CAB output exceeds ceiling ({max_bytes} bytes)")
        out.extend(dec)
    return bytes(out)


def extract_cab(
    cab: CabArchive,
    output_dir: Union[str, Path],
    *,
    overwrite: bool = False,
    max_total_bytes: int = DEFAULT_MAX_ARCHIVE_OUTPUT,
) -> List[Dict[str, object]]:
    """Safely extract ``NONE``/``MSZIP`` files from a parsed ``CabArchive``."""
    out = Path(output_dir)
    if out.is_symlink():
        raise LegacyArchiveError(f"Refusing to extract into symlink directory: {out}")
    out.mkdir(parents=True, exist_ok=True)
    root_real = out.resolve()

    folder_cache: Dict[int, bytes] = {}
    extracted: List[Dict[str, object]] = []
    total = 0

    for entry in cab.files:
        if entry.folder_index not in folder_cache:
            folder_cache[entry.folder_index] = decompress_cab_folder(
                cab, entry.folder_index, max_bytes=max_total_bytes
            )
        fbytes = folder_cache[entry.folder_index]
        if entry.folder_offset + entry.uncompressed_size > len(fbytes):
            raise LegacyArchiveError(f"{cab.source}: file {entry.name!r} exceeds folder stream")
        payload = fbytes[entry.folder_offset : entry.folder_offset + entry.uncompressed_size]

        parts = [seg for seg in entry.name.replace("\\", "/").split("/") if seg not in ("", ".")]
        if not parts or any(seg == ".." for seg in parts):
            raise LegacyArchiveError(f"Unsafe CAB path: {entry.name!r}")
        dest = (out / Path(*parts)).resolve()
        if not str(dest).startswith(str(root_real) + os.sep):
            raise LegacyArchiveError(f"CAB entry escapes output root: {entry.name!r}")
        if total + len(payload) > max_total_bytes:
            raise LegacyArchiveError(f"CAB extraction ceiling exceeded ({max_total_bytes})")
        if dest.exists() and not overwrite:
            raise LegacyArchiveError(f"Refusing to overwrite existing file without overwrite=True: {dest}")
        dest.parent.mkdir(parents=True, exist_ok=True)
        flags = os.O_WRONLY | os.O_CREAT | (os.O_TRUNC if overwrite else os.O_EXCL)
        fd = os.open(str(dest), flags, 0o644)
        with os.fdopen(fd, "wb") as fh:
            fh.write(payload)
        total += len(payload)
        extracted.append(
            {
                "name": entry.name,
                "output": str(dest),
                "size": len(payload),
                "sha256": hashlib.sha256(payload).hexdigest(),
            }
        )
    return extracted


# ── LHA / LZH (-lh0- / -lh5-) ────────────────────────────────────────────────

class _MsbBitReader:
    __slots__ = ("_data", "_pos", "_bitbuf", "_bitcnt")

    def __init__(self, data: bytes) -> None:
        self._data = data
        self._pos = 0
        self._bitbuf = 0
        self._bitcnt = 0

    def fill(self, n: int) -> None:
        while self._bitcnt < n and self._pos < len(self._data):
            self._bitbuf = (self._bitbuf << 8) | self._data[self._pos]
            self._pos += 1
            self._bitcnt += 8

    def peek(self, n: int) -> int:
        if n == 0:
            return 0
        self.fill(n)
        if self._bitcnt >= n:
            return (self._bitbuf >> (self._bitcnt - n)) & ((1 << n) - 1)
        return (self._bitbuf << (n - self._bitcnt)) & ((1 << n) - 1)

    def read(self, n: int) -> int:
        if n == 0:
            return 0
        val = self.peek(n)
        drop = min(n, self._bitcnt)
        self._bitcnt -= drop
        self._bitbuf &= (1 << self._bitcnt) - 1
        return val


def _build_lha_huff(lengths: Sequence[int], table_bits: int) -> Tuple[List[int], List[int], Dict[Tuple[int, int], int]]:
    max_len = max(lengths) if lengths else 0
    if max_len == 0:
        return [0] * (1 << table_bits), [0] * (1 << table_bits), {}
    count = [0] * (max_len + 1)
    for ln in lengths:
        if ln > 0:
            count[ln] += 1
    next_code = [0] * (max_len + 1)
    code = 0
    for bits in range(1, max_len + 1):
        code = (code + count[bits - 1]) << 1
        next_code[bits] = code

    fast_sym = [-1] * (1 << table_bits)
    fast_len = [0] * (1 << table_bits)
    slow: Dict[Tuple[int, int], int] = {}

    for sym, ln in enumerate(lengths):
        if ln == 0:
            continue
        c = next_code[ln]
        next_code[ln] += 1
        if ln <= table_bits:
            shift = table_bits - ln
            base = c << shift
            span = 1 << shift
            for i in range(base, base + span):
                fast_sym[i] = sym
                fast_len[i] = ln
        else:
            slow[(ln, c)] = sym
    return fast_sym, fast_len, slow


def _decode_lha_sym(
    br: _MsbBitReader,
    fast_sym: List[int],
    fast_len: List[int],
    slow: Dict[Tuple[int, int], int],
    table_bits: int,
) -> int:
    idx = br.peek(table_bits)
    sym = fast_sym[idx]
    if sym >= 0:
        br.read(fast_len[idx])
        return sym
    code = br.read(table_bits)
    bits = table_bits
    while bits < 16:
        code = (code << 1) | br.read(1)
        bits += 1
        if (bits, code) in slow:
            return slow[(bits, code)]
    raise LegacyArchiveError("Invalid LHA Huffman code")


def decompress_lha_lh5(data: bytes, expected_size: int, *, dict_bits: int = 13) -> bytes:
    """Pure-stdlib LHA ``-lh5-`` (13-bit / 8 KiB sliding window) canonical Huffman + LZSS decoder."""
    br = _MsbBitReader(data)
    out = bytearray()
    np_bits = 4 if dict_bits <= 13 else 5
    np_max = dict_bits + 1

    def _read_pt_len(nn: int, nbit: int, i_special: int) -> Tuple[List[int], List[int], Dict[Tuple[int, int], int], Optional[int]]:
        n = br.read(nbit)
        if n == 0:
            c = br.read(nbit)
            return [], [], {}, c
        lens = [0] * nn
        i = 0
        while i < n and i < nn:
            c = br.read(3)
            if c == 7:
                while br.read(1) == 1:
                    c += 1
                    if c > 16:
                        raise LegacyArchiveError("LHA pt_len overflow")
            lens[i] = c
            i += 1
            if i == i_special:
                skip = br.read(2)
                for _ in range(skip):
                    if i < nn:
                        lens[i] = 0
                        i += 1
        fs, fl, sl = _build_lha_huff(lens, 8)
        return fs, fl, sl, None

    def _read_c_len(pt_tbl: Tuple[List[int], List[int], Dict[Tuple[int, int], int], Optional[int]]) -> Tuple[List[int], List[int], Dict[Tuple[int, int], int], Optional[int]]:
        n = br.read(9)
        if n == 0:
            c = br.read(9)
            return [], [], {}, c
        lens = [0] * 510
        pfs, pfl, psl, psingle = pt_tbl
        i = 0
        while i < n and i < 510:
            c = psingle if psingle is not None else _decode_lha_sym(br, pfs, pfl, psl, 8)
            if c <= 2:
                if c == 0:
                    run = 1
                elif c == 1:
                    run = br.read(4) + 3
                else:
                    run = br.read(9) + 20
                for _ in range(run):
                    if i < 510:
                        lens[i] = 0
                        i += 1
            else:
                lens[i] = c - 2
                i += 1
        fs, fl, sl = _build_lha_huff(lens, 12)
        return fs, fl, sl, None

    while len(out) < expected_size:
        blocksize = br.read(16)
        if blocksize == 0:
            break
        pt_tbl = _read_pt_len(19, 5, 3)
        c_tbl = _read_c_len(pt_tbl)
        p_tbl = _read_pt_len(np_max, np_bits, -1)
        cfs, cfl, csl, csingle = c_tbl
        pfs, pfl, psl, psingle = p_tbl

        for _ in range(blocksize):
            if len(out) >= expected_size:
                break
            c = csingle if csingle is not None else _decode_lha_sym(br, cfs, cfl, csl, 12)
            if c < 256:
                out.append(c)
            else:
                length = c - 256 + 3
                p_code = psingle if psingle is not None else _decode_lha_sym(br, pfs, pfl, psl, 8)
                if p_code == 0:
                    dist = 0
                elif p_code == 1:
                    dist = 1
                else:
                    dist = (1 << (p_code - 1)) + br.read(p_code - 1)
                src = len(out) - dist - 1
                if src < 0:
                    raise LegacyArchiveError("LHA LZSS back-reference underflow")
                for _ in range(length):
                    if len(out) >= expected_size:
                        break
                    out.append(out[src])
                    src += 1
    return bytes(out)


@dataclass(frozen=True)
class LhaMember:
    name: str
    method: str
    level: int
    header_offset: int
    data_offset: int
    compressed_size: int
    uncompressed_size: int
    crc16: int
    header_checksum_valid: Optional[bool]
    raw_compressed: bytes

    def to_dict(self) -> Dict[str, object]:
        return {
            "name": self.name,
            "method": self.method,
            "level": self.level,
            "header_offset": f"0x{self.header_offset:x}",
            "data_offset": f"0x{self.data_offset:x}",
            "compressed_size": self.compressed_size,
            "uncompressed_size": self.uncompressed_size,
            "crc16": f"0x{self.crc16:04x}",
            "header_checksum_valid": self.header_checksum_valid,
        }


@dataclass(frozen=True)
class LhaArchive:
    source: str
    file_size: int
    base_offset: int
    members: Tuple[LhaMember, ...]

    def to_dict(self, *, include_members: bool = True) -> Dict[str, object]:
        methods: Dict[str, int] = {}
        for m in self.members:
            methods[m.method] = methods.get(m.method, 0) + 1
        payload: Dict[str, object] = {
            "source": self.source,
            "format": "lha_lzh_archive",
            "file_size": self.file_size,
            "base_offset": f"0x{self.base_offset:x}",
            "member_count": len(self.members),
            "method_counts": dict(sorted(methods.items())),
            "total_compressed_bytes": sum(m.compressed_size for m in self.members),
            "total_uncompressed_bytes": sum(m.uncompressed_size for m in self.members),
        }
        if include_members:
            payload["members"] = [m.to_dict() for m in self.members]
        return payload


def _try_parse_lha_member(data: bytes, pos: int) -> Optional[Tuple[LhaMember, int]]:
    if pos + 24 > len(data):
        return None
    method_bytes = data[pos + 2 : pos + 7]
    if not _LHA_METHOD_RE.fullmatch(method_bytes):
        return None
    method = method_bytes.decode("ascii")
    level = data[pos + 20]
    if level not in (0, 1):
        return None
    hdr_sz = data[pos]
    hdr_csum = data[pos + 1]
    if hdr_sz < 21 or pos + 2 + hdr_sz > len(data):
        return None
    calc_csum = sum(data[pos + 2 : pos + 2 + hdr_sz]) & 0xFF
    csum_ok = (calc_csum == hdr_csum)
    if not csum_ok:
        return None
    comp_sz, orig_sz = struct.unpack_from("<II", data, pos + 7)
    name_len = data[pos + 21]
    if 22 + name_len + 2 > hdr_sz + 2:
        return None
    name = data[pos + 22 : pos + 22 + name_len].decode("ascii", errors="replace").replace("\\", "/")
    crc = struct.unpack_from("<H", data, pos + 22 + name_len)[0]
    data_off = pos + 2 + hdr_sz
    if level == 1:
        # Walk extended headers chained by 2-byte next_size
        ext_pos = data_off - 2
        if ext_pos + 2 > len(data):
            return None
        next_sz = struct.unpack_from("<H", data, ext_pos)[0]
        ext_pos = data_off
        ext_total = 0
        while next_sz > 0:
            if ext_pos + next_sz > len(data):
                return None
            ext_type = data[ext_pos]
            ext_body = data[ext_pos + 1 : ext_pos + next_sz - 2]
            if ext_type == 0x01:
                name = ext_body.decode("ascii", errors="replace")
            elif ext_type == 0x02:
                dprefix = ext_body.decode("ascii", errors="replace").replace("\xff", "/")
                name = f"{dprefix.rstrip('/')}/{name}" if name else dprefix
            ext_total += next_sz
            next_sz = struct.unpack_from("<H", data, ext_pos + next_sz - 2)[0]
            ext_pos = data_off + ext_total
        data_off += ext_total
        comp_sz = max(0, comp_sz - ext_total)
    if data_off + comp_sz > len(data):
        return None
    member = LhaMember(
        name=name,
        method=method,
        level=level,
        header_offset=pos,
        data_offset=data_off,
        compressed_size=comp_sz,
        uncompressed_size=orig_sz,
        crc16=crc,
        header_checksum_valid=csum_ok,
        raw_compressed=data[data_off : data_off + comp_sz],
    )
    return member, data_off + comp_sz


def parse_lha(data: bytes, *, source: str = "<memory>") -> LhaArchive:
    """Parse an LHA/LZH archive (standalone ``.lzh`` or embedded inside an SFX ``.exe``)."""
    # Find the first valid LHA header
    start = -1
    for m in _LHA_METHOD_RE.finditer(data):
        cand = m.start() - 2
        if cand >= 0 and _try_parse_lha_member(data, cand) is not None:
            start = cand
            break
    if start < 0:
        raise LegacyArchiveError(f"{source}: no valid LHA/LZH header found")

    members: List[LhaMember] = []
    pos = start
    while pos < len(data) and len(members) < 10_000:
        if data[pos] == 0x00:
            break
        parsed = _try_parse_lha_member(data, pos)
        if parsed is None:
            break
        member, nxt = parsed
        members.append(member)
        pos = nxt

    return LhaArchive(
        source=source,
        file_size=len(data),
        base_offset=start,
        members=tuple(members),
    )


_LHA_DICT_BITS: Dict[str, int] = {
    "-lh5-": 13,
    "-lh6-": 15,
    "-lh7-": 16,
}


def decompress_lha_member(member: LhaMember) -> Tuple[bytes, bool]:
    """Decompress an LHA ``-lh0-``/``-lh5-``/``-lh6-``/``-lh7-`` member and verify its CRC-16."""
    if member.method in ("-lh0-", "-lhd-"):
        dec = member.raw_compressed[: member.uncompressed_size]
    elif member.method in _LHA_DICT_BITS:
        dec = decompress_lha_lh5(
            member.raw_compressed,
            member.uncompressed_size,
            dict_bits=_LHA_DICT_BITS[member.method],
        )
    else:
        raise LegacyArchiveError(f"Unsupported LHA method {member.method!r} for {member.name!r}")
    return dec, (crc16_arc(dec) == member.crc16)


def extract_lha(
    arc: LhaArchive,
    output_dir: Union[str, Path],
    *,
    overwrite: bool = False,
    max_total_bytes: int = DEFAULT_MAX_ARCHIVE_OUTPUT,
) -> List[Dict[str, object]]:
    """Safely extract ``-lh0-`` / ``-lh5-`` members from an ``LhaArchive``."""
    out = Path(output_dir)
    if out.is_symlink():
        raise LegacyArchiveError(f"Refusing to extract into symlink directory: {out}")
    out.mkdir(parents=True, exist_ok=True)
    root_real = out.resolve()
    written: List[Dict[str, object]] = []
    total = 0

    for member in arc.members:
        if member.method == "-lhd-" or member.name.endswith("/"):
            continue
        dec, crc_ok = decompress_lha_member(member)
        parts = [seg for seg in member.name.replace("\\", "/").split("/") if seg not in ("", ".")]
        if not parts or any(seg == ".." for seg in parts):
            raise LegacyArchiveError(f"Unsafe LHA member name: {member.name!r}")
        dest = (out / Path(*parts)).resolve()
        if not str(dest).startswith(str(root_real) + os.sep):
            raise LegacyArchiveError(f"LHA member escapes output root: {member.name!r}")
        if total + len(dec) > max_total_bytes:
            raise LegacyArchiveError(f"LHA extraction ceiling exceeded ({max_total_bytes})")
        if dest.exists() and not overwrite:
            raise LegacyArchiveError(f"Refusing to overwrite existing file without overwrite=True: {dest}")
        dest.parent.mkdir(parents=True, exist_ok=True)
        flags = os.O_WRONLY | os.O_CREAT | (os.O_TRUNC if overwrite else os.O_EXCL)
        fd = os.open(str(dest), flags, 0o644)
        with os.fdopen(fd, "wb") as fh:
            fh.write(dec)
        total += len(dec)
        written.append(
            {
                "name": member.name,
                "method": member.method,
                "output": str(dest),
                "size": len(dec),
                "crc16_verified": crc_ok,
                "sha256": hashlib.sha256(dec).hexdigest(),
            }
        )
    return written


def build_cab_parser(prog: str = "ablation cab") -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog=prog, description="Pure-stdlib Microsoft Cabinet (MSCF) analyzer and extractor")
    sub = parser.add_subparsers(dest="command", required=True)
    p_info = sub.add_parser("info", help="inspect a .cab or embedded MSCF SFX executable")
    p_info.add_argument("input")
    p_info.add_argument("--summary-only", action="store_true")
    p_ext = sub.add_parser("extract", help="safely extract NONE/MSZIP files from a CAB or SFX")
    p_ext.add_argument("input")
    p_ext.add_argument("output")
    p_ext.add_argument("--overwrite", action="store_true")
    p_ext.add_argument("--max-bytes", type=int, default=DEFAULT_MAX_ARCHIVE_OUTPUT)
    return parser


def main_cab(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_cab_parser()
    args = parser.parse_args(argv)
    try:
        p = Path(args.input)
        if not p.is_file():
            raise LegacyArchiveError(f"Not a regular file: {p}")
        cabs = find_cabs(p.read_bytes(), source=str(p))
        if not cabs:
            raise LegacyArchiveError(f"{p}: no MSCF cabinet found")
        if args.command == "info":
            out = cabs[0].to_dict(include_files=not args.summary_only) if len(cabs) == 1 else {
                "source": str(p),
                "cabinet_count": len(cabs),
                "cabinets": [c.to_dict(include_files=not args.summary_only) for c in cabs],
            }
            print(json.dumps(out, indent=2))
            return 0
        files = extract_cab(cabs[0], args.output, overwrite=args.overwrite, max_total_bytes=args.max_bytes)
        print(json.dumps({"source": str(p), "output_dir": str(args.output), "extracted_count": len(files), "files": files}, indent=2))
        return 0
    except (LegacyArchiveError, OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


def build_lha_parser(prog: str = "ablation lha") -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog=prog, description="Pure-stdlib LHA/LZH (-lh0-/-lh5-) analyzer and extractor")
    sub = parser.add_subparsers(dest="command", required=True)
    p_info = sub.add_parser("info", help="inspect an LHA/LZH archive or SFX executable")
    p_info.add_argument("input")
    p_info.add_argument("--summary-only", action="store_true")
    p_verify = sub.add_parser("verify", help="decompress in-memory and CRC-16 verify all -lh0-/-lh5- members")
    p_verify.add_argument("input")
    p_ext = sub.add_parser("extract", help="safely extract -lh0-/-lh5- members")
    p_ext.add_argument("input")
    p_ext.add_argument("output")
    p_ext.add_argument("--overwrite", action="store_true")
    p_ext.add_argument("--max-bytes", type=int, default=DEFAULT_MAX_ARCHIVE_OUTPUT)
    return parser


def main_lha(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_lha_parser()
    args = parser.parse_args(argv)
    try:
        p = Path(args.input)
        if not p.is_file():
            raise LegacyArchiveError(f"Not a regular file: {p}")
        arc = parse_lha(p.read_bytes(), source=str(p))
        if args.command == "info":
            print(json.dumps(arc.to_dict(include_members=not args.summary_only), indent=2))
            return 0
        if args.command == "verify":
            rows = []
            ok_cnt = 0
            for m in arc.members:
                if m.method == "-lhd-":
                    continue
                dec, crc_ok = decompress_lha_member(m)
                if crc_ok:
                    ok_cnt += 1
                rows.append({"name": m.name, "method": m.method, "size": len(dec), "crc16_verified": crc_ok, "sha256": hashlib.sha256(dec).hexdigest()})
            print(json.dumps({"source": str(p), "verified_count": ok_cnt, "file_count": len(rows), "files": rows}, indent=2))
            return 0
        files = extract_lha(arc, args.output, overwrite=args.overwrite, max_total_bytes=args.max_bytes)
        print(json.dumps({"source": str(p), "output_dir": str(args.output), "extracted_count": len(files), "files": files}, indent=2))
        return 0
    except (LegacyArchiveError, OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
