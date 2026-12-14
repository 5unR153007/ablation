import base64
import hashlib
import json
import re
from dataclasses import dataclass
from pathlib import Path

from .errors import FormatError, UnsupportedFormatError
from .io_utils import ensure_directory, write_bytes, write_text
from .qzrdpack import inspect_qzrdpack

RECORD_PAYLOAD = 512
RECORD_SIZE = 528
DEFAULT_MAXIMUM = 512 * 1024 * 1024
OBJECT_TYPES = {0x0201: "*PGM", 0x0401: "*LIB", 0x1901: "*FILE", 0x190A: "*DTAARA", 0x19DB: "*SRDS"}
QZRDPACK_MAGIC = "QZRDPACK".encode("cp500")


def _u16(data, offset):
    return int.from_bytes(data[offset:offset + 2], "big")


def _u32(data, offset):
    return int.from_bytes(data[offset:offset + 4], "big")


def _u64(data, offset):
    return int.from_bytes(data[offset:offset + 8], "big")


def _text(data):
    return data.decode("cp500").rstrip("\x00\x40 ")


def logical_to_physical(offset):
    if offset < 0:
        raise ValueError("negative logical offset")
    return (offset // RECORD_PAYLOAD) * RECORD_SIZE + offset % RECORD_PAYLOAD


def _chk_add(source, destination):
    shift_carry = 0
    add_carry = 0
    for index in range(len(source) - 1, -1, -1):
        value = source[index]
        shifted = ((value << 1) | shift_carry) & 0xFF
        shift_carry = value >> 7
        total = shifted + destination[index + 1] + add_carry
        add_carry = total >> 8
        destination[index + 1] = total & 0xFF
    destination[0] = (destination[0] + add_carry + shift_carry) & 0xFF


def _reduce(data, sizes):
    parts = []
    offset = 0
    for size in sizes:
        parts.append(bytearray(data[offset:offset + size]))
        offset += size
    if offset != len(data):
        raise ValueError("checksum input has the wrong size")
    accumulators = parts[:6] + [parts[7], parts[6]]
    for index in range(7):
        _chk_add(accumulators[index], accumulators[index + 1])
    return bytes(accumulators[7])


def record_checksum(sequence, payload, timestamp):
    if len(payload) != RECORD_PAYLOAD:
        raise ValueError("record payload must be 512 bytes")
    if len(timestamp) != 8:
        raise ValueError("checksum timestamp must be eight bytes")
    if not 0 <= sequence <= 0xFFFFFFFF:
        raise ValueError("record sequence outside uint32")
    first = _reduce(sequence.to_bytes(4, "big") + payload, [61, 62, 63, 64, 65, 66, 68, 67])
    result = bytearray(_reduce(first, [5, 6, 7, 8, 9, 10, 12, 11]))
    for index in range(8):
        result[index] ^= timestamp[index]
    return sequence.to_bytes(4, "big") + bytes(result)


@dataclass
class SaveItem:
    index: int
    offset: int
    name: str
    member: str
    object_type: int
    flags: int
    catalogue_reference: str
    release_created_for: str
    metadata_field: str
    section_count: int
    stored_length: int
    total_length: int
    packed_length: int
    raw: bytes

    @property
    def type_name(self):
        return OBJECT_TYPES.get(self.object_type)

    @property
    def metadata_length(self):
        return int(self.metadata_field, 16)

    @property
    def sha256(self):
        return hashlib.sha256(self.raw).hexdigest()

    def to_dict(self):
        return {
            "index": self.index,
            "logical_offset": self.offset,
            "physical_offset": logical_to_physical(self.offset),
            "name": self.name,
            "member": self.member,
            "object_type": f"0x{self.object_type:04x}",
            "object_type_name": self.type_name,
            "flags": f"0x{self.flags:02x}",
            "catalogue_reference": self.catalogue_reference,
            "release_created_for_raw": self.release_created_for,
            "metadata_field_raw": self.metadata_field,
            "section_count": self.section_count,
            "stored_length": self.stored_length,
            "total_length": self.total_length,
            "packed_length": self.packed_length,
            "compression": "uncompressed",
            "raw_sha256": self.sha256,
            "raw_includes_descriptor": True,
        }


@dataclass
class SaveFile:
    source_name: str
    source_sha256: str
    record_count: int
    logical_size: int
    checksum_report: dict
    global_checksum: dict
    items: list[SaveItem]

    def to_dict(self):
        return {
            "source": self.source_name,
            "sha256": self.source_sha256,
            "format": "QSYS SAVF: 512-byte payload plus 16-byte record trailer",
            "record_count": self.record_count,
            "logical_size": self.logical_size,
            "record_checksums": self.checksum_report,
            "global_checksum": self.global_checksum,
            "item_count": len(self.items),
            "catalogue_status": "catalogue-info supports the verified legacy layout; trailing metadata is undecoded",
            "items": [item.to_dict() for item in self.items],
        }

    def extract(self, output_directory):
        output = ensure_directory(output_directory)
        items_output = ensure_directory(output / "items")
        for item in self.items:
            component = re.sub(r"[^A-Za-z0-9_.-]+", "_", item.name).strip(".") or "unnamed"
            component = component[:80]
            write_bytes(items_output / f"{item.index:02d}-{component}.bin", item.raw)
        write_text(output / "inventory.json", json.dumps(self.to_dict(), indent=2) + "\n")
        return output


def _parse_items(stream, first_item_offset):
    items = []
    offset = first_item_offset
    while offset < len(stream):
        if offset + RECORD_PAYLOAD > len(stream):
            raise FormatError(f"truncated item descriptor at logical {offset:#x}")
        descriptor = stream[offset:offset + RECORD_PAYLOAD]
        if descriptor[:4] != b"\xff\xff\xff\xff":
            raise FormatError(f"item marker missing at logical {offset:#x}")
        stored = (_u32(descriptor, 0x48) + 1) * RECORD_PAYLOAD
        total = _u32(descriptor, 0xCC) * RECORD_PAYLOAD
        packed = _u64(descriptor, 0x170) + RECORD_PAYLOAD
        if stored < RECORD_PAYLOAD or stored % RECORD_PAYLOAD:
            raise FormatError(f"invalid stored item length at logical {offset:#x}")
        if offset + stored > len(stream):
            raise FormatError(f"item extends beyond logical stream at {offset:#x}")
        if packed != RECORD_PAYLOAD:
            raise UnsupportedFormatError(f"packed item at logical {offset:#x} requires a verified decompressor")
        item = SaveItem(
            len(items), offset, _text(descriptor[4:14]), _text(descriptor[14:34]),
            _u16(descriptor, 0x22), descriptor[0x24], descriptor[0x25:0x28].hex(),
            descriptor[0x54:0x56].hex(), descriptor[0x56:0x5A].hex(),
            _u32(descriptor, 0x64), stored, total, packed, stream[offset:offset + stored],
        )
        items.append(item)
        offset += stored
    if offset != len(stream):
        raise FormatError("item chain does not end at logical EOF")
    if not items:
        raise FormatError("SAVF contains no items")
    return items


_SANDBOX_B64 = (
    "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"
)
_SANDBOX_TABLE = base64.b64decode(_SANDBOX_B64)


def _build_shufflepods():
    pod1 = []
    for idx in range(256):
        val = 0
        for bit in range(7, -1, -1):
            val = ((val << 2) | ((idx >> bit) & 1)) & 0xFFFF
        pod1.append(val)
    return tuple(pod1), tuple((v << 1) & 0xFFFF for v in pod1)


_SHUFFLEPOD1, _SHUFFLEPOD2 = _build_shufflepods()


def _global_shuffle(target):
    w0 = _SHUFFLEPOD2[target[0]] | _SHUFFLEPOD1[target[4]]
    w1 = _SHUFFLEPOD2[target[1]] | _SHUFFLEPOD1[target[5]]
    w2 = _SHUFFLEPOD2[target[2]] | _SHUFFLEPOD1[target[6]]
    w3 = _SHUFFLEPOD2[target[3]] | _SHUFFLEPOD1[target[7]]
    target[0:8] = ((w0 << 48) | (w1 << 32) | (w2 << 16) | w3).to_bytes(8, "big")


def _rotl29(target):
    val = int.from_bytes(target, "big")
    target[0:8] = (((val << 29) | (val >> 35)) & 0xFFFFFFFFFFFFFFFF).to_bytes(8, "big")


class GlobalChecksumHasher:
    """Constant-memory incremental IBM i 128-bit sandbox_rotl29_shuffle_128 hasher."""

    def __init__(self):
        self._s0 = bytearray([0x55] * 8)
        self._s8 = bytearray([0xAA] * 8)
        self._c0 = 1
        self._c8 = 121

    def feed_payload(self, chunk):
        if len(chunk) != RECORD_PAYLOAD:
            raise FormatError("SAVF payload chunk must be exactly 512 bytes")
        sandbox = _SANDBOX_TABLE
        pod1 = _SHUFFLEPOD1
        pod2 = _SHUFFLEPOD2
        s0 = self._s0
        s8 = self._s8
        c0 = self._c0
        c8 = self._c8
        for blk_off in range(0, RECORD_PAYLOAD, 16):
            b0, b1, b2, b3, b4, b5, b6, b7 = (
                chunk[blk_off], chunk[blk_off + 1], chunk[blk_off + 2], chunk[blk_off + 3],
                chunk[blk_off + 4], chunk[blk_off + 5], chunk[blk_off + 6], chunk[blk_off + 7],
            )
            s0[0] ^= sandbox[((b7 << 8) | b0) & 2047]
            s0[1] ^= sandbox[((b0 << 8) | b1) & 2047]
            s0[2] ^= sandbox[((b1 << 8) | b2) & 2047]
            s0[3] ^= sandbox[((b2 << 8) | b3) & 2047]
            s0[4] ^= sandbox[((b3 << 8) | b4) & 2047]
            s0[5] ^= sandbox[((b4 << 8) | b5) & 2047]
            s0[6] ^= sandbox[((b5 << 8) | b6) & 2047]
            s0[7] ^= sandbox[((b6 << 8) | b7) & 2047]
            val = int.from_bytes(s0, "big")
            s0[0:8] = (((val << 29) | (val >> 35)) & 0xFFFFFFFFFFFFFFFF).to_bytes(8, "big")
            if c0 == 251:
                c0 = 0
                w0 = pod2[s0[0]] | pod1[s0[4]]
                w1 = pod2[s0[1]] | pod1[s0[5]]
                w2 = pod2[s0[2]] | pod1[s0[6]]
                w3 = pod2[s0[3]] | pod1[s0[7]]
                s0[0:8] = ((w0 << 48) | (w1 << 32) | (w2 << 16) | w3).to_bytes(8, "big")
            c0 += 1

            r8 = blk_off + 8
            c0_b, c1_b, c2_b, c3_b, c4_b, c5_b, c6_b, c7_b = (
                chunk[r8], chunk[r8 + 1], chunk[r8 + 2], chunk[r8 + 3],
                chunk[r8 + 4], chunk[r8 + 5], chunk[r8 + 6], chunk[r8 + 7],
            )
            s8[0] ^= sandbox[((c7_b << 8) | c0_b) & 2047]
            s8[1] ^= sandbox[((c0_b << 8) | c1_b) & 2047]
            s8[2] ^= sandbox[((c1_b << 8) | c2_b) & 2047]
            s8[3] ^= sandbox[((c2_b << 8) | c3_b) & 2047]
            s8[4] ^= sandbox[((c3_b << 8) | c4_b) & 2047]
            s8[5] ^= sandbox[((c4_b << 8) | c5_b) & 2047]
            s8[6] ^= sandbox[((c5_b << 8) | c6_b) & 2047]
            s8[7] ^= sandbox[((c6_b << 8) | c7_b) & 2047]
            val = int.from_bytes(s8, "big")
            s8[0:8] = (((val << 29) | (val >> 35)) & 0xFFFFFFFFFFFFFFFF).to_bytes(8, "big")
            if c8 == 257:
                c8 = 0
                w0 = pod2[s8[0]] | pod1[s8[4]]
                w1 = pod2[s8[1]] | pod1[s8[5]]
                w2 = pod2[s8[2]] | pod1[s8[6]]
                w3 = pod2[s8[3]] | pod1[s8[7]]
                s8[0:8] = ((w0 << 48) | (w1 << 32) | (w2 << 16) | w3).to_bytes(8, "big")
                s0[4:8], s8[4:8] = s8[4:8], s0[4:8]
            c8 += 1
        self._c0 = c0
        self._c8 = c8

    def digest(self):
        return bytes(self._s0) + bytes(self._s8)


def global_checksum(stream, *, zero_backup_slot=False):
    """Compute the 16-byte IBM i SAVF global checksum over a logical 512-byte stream.

    On real IBM i 9406 SAVF files (verified bit-for-bit on V5R2/V5R3 images),
    rec0[0x40:0x50] holds the backup copy of stream[-16:] and is hashed in place
    (``zero_backup_slot=False``) after restoring stream[-16:] from rec0[0x40:0x50].
    """
    if not stream or len(stream) % RECORD_PAYLOAD:
        raise FormatError("logical SAVF stream must be a nonzero multiple of 512 bytes")
    hasher = GlobalChecksumHasher()
    chunk_count = len(stream) // RECORD_PAYLOAD
    for chunk_idx in range(chunk_count):
        base = chunk_idx * RECORD_PAYLOAD
        if chunk_idx == 0 and zero_backup_slot:
            chunk = bytearray(stream[base:base + RECORD_PAYLOAD])
            chunk[0x40:0x50] = b"\x00" * 16
            hasher.feed_payload(chunk)
        else:
            hasher.feed_payload(stream[base:base + RECORD_PAYLOAD])
    return hasher.digest()


def parse_savf(data, source_name="<memory>", verify=True, verify_global=False):
    if not data or len(data) % RECORD_SIZE:
        raise FormatError("SAVF size must be a nonzero multiple of 528 bytes")
    count = len(data) // RECORD_SIZE
    count32 = _u32(data, 0x08)
    count64 = _u64(data, 0x38)
    if count32 and count32 != count or count64 and count64 != count:
        raise FormatError("SAVF record count does not match file size")
    if not count32 and not count64:
        raise FormatError("SAVF has no declared record count")
    first_item_offset = _u32(data, 0x34) or RECORD_PAYLOAD
    if first_item_offset < RECORD_PAYLOAD or first_item_offset % RECORD_PAYLOAD or first_item_offset >= len(data) // RECORD_SIZE * RECORD_PAYLOAD:
        raise FormatError("invalid first-item offset in SAVF header")
    timestamp = data[:8]
    failures = []
    chunks = []
    for index in range(count):
        chunk = data[index * RECORD_SIZE:(index + 1) * RECORD_SIZE]
        chunks.append(chunk[:RECORD_PAYLOAD])
        expected = chunk[RECORD_PAYLOAD:]
        actual = record_checksum(index + 1, chunk[:RECORD_PAYLOAD], timestamp)
        if actual != expected:
            failures.append({"record": index + 1, "expected": expected.hex(), "actual": actual.hex()})
    if verify and failures:
        first = failures[0]
        raise FormatError(f"record {first['record']} checksum mismatch")
    stream = bytearray().join(chunks)
    backup = bytes(stream[0x40:0x50])
    stored_global = bytes(stream[-16:])
    stream[-16:] = backup
    computed_hex = None
    if stored_global == b"\x00" * 16:
        if verify_global:
            raise FormatError("SAVF global checksum is absent (all zeros)")
        global_status = "not_present"
    elif not verify and not verify_global:
        global_status = "not_verified"
    else:
        computed = global_checksum(stream, zero_backup_slot=False)
        computed_hex = computed.hex()
        if computed == stored_global:
            global_status = "verified"
        else:
            global_status = "mismatch"
            if verify_global:
                raise FormatError(
                    f"SAVF global checksum mismatch (stored={stored_global.hex()}, computed={computed_hex})"
                )
    report = {
        "algorithm": "two-stage shifted folding with timestamp XOR",
        "verified_count": count - len(failures),
        "failure_count": len(failures),
        "failures": failures,
    }
    global_report = {
        "algorithm": "sandbox_rotl29_shuffle_128",
        "status": global_status,
        "stored": stored_global.hex(),
        "computed": computed_hex,
        "backup_restored": backup.hex(),
    }
    return SaveFile(
        source_name, hashlib.sha256(data).hexdigest(), count, len(stream), report,
        global_report, _parse_items(bytes(stream), first_item_offset),
    )


def read_savf(path, maximum=DEFAULT_MAXIMUM, verify=True, verify_global=False):
    path = Path(path)
    size = path.stat().st_size
    if maximum < 1 or size > maximum:
        raise FormatError(f"SAVF size {size} exceeds configured maximum {maximum}")
    return parse_savf(path.read_bytes(), str(path), verify, verify_global=verify_global)


@dataclass
class StreamingSaveItem:
    index: int
    offset: int
    name: str
    member: str
    object_type: int
    flags: int
    catalogue_reference: str
    release_created_for: str
    metadata_field: str
    section_count: int
    stored_length: int
    total_length: int
    packed_length: int
    raw_sha256: str | None = None

    @property
    def type_name(self):
        return OBJECT_TYPES.get(self.object_type)

    @property
    def is_packed(self):
        return self.packed_length != RECORD_PAYLOAD

    def to_dict(self):
        return {
            "index": self.index,
            "logical_offset": self.offset,
            "physical_offset": logical_to_physical(self.offset),
            "name": self.name,
            "member": self.member,
            "object_type": f"0x{self.object_type:04x}",
            "object_type_name": self.type_name,
            "flags": f"0x{self.flags:02x}",
            "catalogue_reference": self.catalogue_reference,
            "release_created_for_raw": self.release_created_for,
            "metadata_field_raw": self.metadata_field,
            "section_count": self.section_count,
            "stored_length": self.stored_length,
            "total_length": self.total_length,
            "packed_length": self.packed_length,
            "compression": "packed" if self.is_packed else "uncompressed",
            "raw_sha256": self.raw_sha256,
            "raw_includes_descriptor": True,
        }


@dataclass
class StreamingSaveFile:
    source_path: Path
    source_sha256: str | None
    file_size: int
    record_count: int
    logical_size: int
    system_id: str
    first_item_offset: int
    backup_slot: bytes
    checksum_report: dict
    global_checksum: dict
    items: list[StreamingSaveItem]

    def to_dict(self):
        return {
            "source": str(self.source_path),
            "sha256": self.source_sha256,
            "file_size": self.file_size,
            "format": "QSYS SAVF (streaming): 512-byte payload plus 16-byte record trailer",
            "system_id": self.system_id,
            "first_item_offset": self.first_item_offset,
            "record_count": self.record_count,
            "logical_size": self.logical_size,
            "record_checksums": self.checksum_report,
            "global_checksum": self.global_checksum,
            "item_count": len(self.items),
            "packed_item_count": sum(1 for item in self.items if item.is_packed),
            "items": [item.to_dict() for item in self.items],
        }

    def read_item_bytes(self, item_index, *, max_bytes=64 * 1024 * 1024):
        if isinstance(item_index, bool) or not isinstance(item_index, int) or item_index < 0 or item_index >= len(self.items):
            raise FormatError(f"SAVF item index out of range: {item_index}")
        if max_bytes < 1:
            raise ValueError("max_bytes must be positive")
        item = self.items[item_index]
        if item.stored_length > max_bytes:
            raise FormatError(f"SAVF item {item_index} ({item.stored_length} B) exceeds max_bytes={max_bytes}")
        out = bytearray()
        rec_start = item.offset // RECORD_PAYLOAD
        rec_count = item.stored_length // RECORD_PAYLOAD
        with self.source_path.open("rb") as fh:
            fh.seek(rec_start * RECORD_SIZE)
            for idx in range(rec_count):
                rec = fh.read(RECORD_SIZE)
                if len(rec) != RECORD_SIZE:
                    raise FormatError(f"truncated physical record while reading item {item_index}")
                pl = rec[:RECORD_PAYLOAD]
                if rec_start + idx == self.record_count - 1:
                    pl = pl[:-16] + self.backup_slot
                out.extend(pl)
        return bytes(out)

    def extract_item(self, item_index, output_path, *, overwrite=False):
        if isinstance(item_index, bool) or not isinstance(item_index, int) or item_index < 0 or item_index >= len(self.items):
            raise FormatError(f"SAVF item index out of range: {item_index}")
        item = self.items[item_index]
        dest = Path(output_path)
        if dest.is_symlink():
            raise FormatError(f"refusing to follow symlink destination: {dest}")
        if dest.exists():
            if dest.is_dir():
                raise FormatError(f"destination is a directory: {dest}")
            if not overwrite:
                raise FormatError(f"destination already exists: {dest}")
        dest.parent.mkdir(parents=True, exist_ok=True)
        rec_start = item.offset // RECORD_PAYLOAD
        rec_count = item.stored_length // RECORD_PAYLOAD
        digest = hashlib.sha256()
        written = 0
        with self.source_path.open("rb") as src, dest.open("wb") as dst:
            src.seek(rec_start * RECORD_SIZE)
            for idx in range(rec_count):
                rec = src.read(RECORD_SIZE)
                if len(rec) != RECORD_SIZE:
                    raise FormatError(f"truncated physical record while extracting item {item_index}")
                pl = rec[:RECORD_PAYLOAD]
                if rec_start + idx == self.record_count - 1:
                    pl = pl[:-16] + self.backup_slot
                dst.write(pl)
                digest.update(pl)
                written += len(pl)
        return {
            "item_index": item.index,
            "name": item.name,
            "output": str(dest),
            "bytes_written": written,
            "sha256": digest.hexdigest(),
            "compression": "packed" if item.is_packed else "uncompressed",
        }


def _stream_item_sha256(fh, offset, stored_length, total_records, backup_slot):
    rec_start = offset // RECORD_PAYLOAD
    rec_count = stored_length // RECORD_PAYLOAD
    digest = hashlib.sha256()
    fh.seek(rec_start * RECORD_SIZE)
    for idx in range(rec_count):
        rec = fh.read(RECORD_SIZE)
        if len(rec) != RECORD_SIZE:
            raise FormatError(f"truncated physical record at {rec_start + idx}")
        pl = rec[:RECORD_PAYLOAD]
        if rec_start + idx == total_records - 1:
            pl = pl[:-16] + backup_slot
        digest.update(pl)
    return digest.hexdigest()


def stream_savf(
    path,
    *,
    verify_records="sample",
    sample_count=64,
    verify_global=False,
    hash_items=False,
    hash_file=True,
):
    """Inspect arbitrarily large IBM i 9406 SAVF files in constant O(1) memory."""
    if verify_records not in ("none", "sample", "all"):
        raise ValueError("verify_records must be 'none', 'sample', or 'all'")
    savf_path = Path(path)
    file_size = savf_path.stat().st_size
    if file_size == 0 or file_size % RECORD_SIZE:
        raise FormatError("SAVF size must be a nonzero multiple of 528 bytes")
    count = file_size // RECORD_SIZE
    logical_size = count * RECORD_PAYLOAD

    with savf_path.open("rb") as fh:
        rec0 = fh.read(RECORD_SIZE)
        if len(rec0) != RECORD_SIZE:
            raise FormatError("truncated SAVF header record")
        count32 = _u32(rec0, 0x08)
        count64 = _u64(rec0, 0x38)
        if count32 and count32 != count or count64 and count64 != count:
            raise FormatError("SAVF record count does not match file size")
        if not count32 and not count64:
            raise FormatError("SAVF has no declared record count")
        first_item_offset = _u32(rec0, 0x34) or RECORD_PAYLOAD
        if first_item_offset < RECORD_PAYLOAD or first_item_offset % RECORD_PAYLOAD or first_item_offset >= logical_size:
            raise FormatError("invalid first-item offset in SAVF header")
        timestamp = rec0[:8]
        system_id = _text(rec0[0x10:0x20])
        backup = bytes(rec0[0x40:0x50])

        fh.seek((count - 1) * RECORD_SIZE)
        rec_last = fh.read(RECORD_SIZE)
        if len(rec_last) != RECORD_SIZE:
            raise FormatError("truncated final SAVF record")
        stored_global = bytes(rec_last[RECORD_PAYLOAD - 16:RECORD_PAYLOAD])

        # 1. Walk item descriptors via O(item_count) seeks
        items = []
        offset = first_item_offset
        while offset < logical_size:
            fh.seek(logical_to_physical(offset))
            rec = fh.read(RECORD_SIZE)
            if len(rec) != RECORD_SIZE:
                raise FormatError(f"truncated item descriptor at logical {offset:#x}")
            descriptor = rec[:RECORD_PAYLOAD]
            if descriptor[:4] != b"\xff\xff\xff\xff":
                raise FormatError(f"item marker missing at logical {offset:#x}")
            stored = (_u32(descriptor, 0x48) + 1) * RECORD_PAYLOAD
            total = _u32(descriptor, 0xCC) * RECORD_PAYLOAD
            packed = _u64(descriptor, 0x170) + RECORD_PAYLOAD
            if stored < RECORD_PAYLOAD or stored % RECORD_PAYLOAD:
                raise FormatError(f"invalid stored item length at logical {offset:#x}")
            if offset + stored > logical_size:
                raise FormatError(f"item extends beyond logical stream at {offset:#x}")
            item_sha = (
                _stream_item_sha256(fh, offset, stored, count, backup)
                if hash_items
                else None
            )
            items.append(
                StreamingSaveItem(
                    len(items), offset, _text(descriptor[4:14]), _text(descriptor[14:34]),
                    _u16(descriptor, 0x22), descriptor[0x24], descriptor[0x25:0x28].hex(),
                    descriptor[0x54:0x56].hex(), descriptor[0x56:0x5A].hex(),
                    _u32(descriptor, 0x64), stored, total, packed, item_sha,
                )
            )
            offset += stored
        if offset != logical_size:
            raise FormatError("item chain does not end at logical EOF")
        if not items:
            raise FormatError("SAVF contains no items")

        # 2. Record checksum verification (none / sample / all)
        failures = []
        checked = 0
        if verify_records == "sample":
            if sample_count < 1:
                raise ValueError("sample_count must be positive")
            n_samp = max(2, min(count, int(sample_count)))
            if n_samp >= count:
                indices = range(count)
            else:
                step = (count - 1) / (n_samp - 1)
                indices = sorted({int(round(i * step)) for i in range(n_samp)} | {0, count - 1})
            for idx in indices:
                fh.seek(idx * RECORD_SIZE)
                rec = fh.read(RECORD_SIZE)
                if len(rec) != RECORD_SIZE:
                    raise FormatError(f"truncated physical record during sample verification at record {idx + 1}")
                checked += 1
                actual = record_checksum(idx + 1, rec[:RECORD_PAYLOAD], timestamp)
                if actual != rec[RECORD_PAYLOAD:]:
                    failures.append({"record": idx + 1, "expected": rec[RECORD_PAYLOAD:].hex(), "actual": actual.hex()})
        elif verify_records == "all":
            fh.seek(0)
            for idx in range(count):
                rec = fh.read(RECORD_SIZE)
                if len(rec) != RECORD_SIZE:
                    raise FormatError(f"truncated physical record during full verification at record {idx + 1}")
                checked += 1
                actual = record_checksum(idx + 1, rec[:RECORD_PAYLOAD], timestamp)
                if actual != rec[RECORD_PAYLOAD:]:
                    failures.append({"record": idx + 1, "expected": rec[RECORD_PAYLOAD:].hex(), "actual": actual.hex()})
        if failures:
            first = failures[0]
            raise FormatError(f"record {first['record']} checksum mismatch")

        # 3. Streaming 128-bit global checksum (only computed when verify_global=True)
        computed_hex = None
        if stored_global == b"\x00" * 16:
            if verify_global:
                raise FormatError("SAVF global checksum is absent (all zeros)")
            global_status = "not_present"
        elif not verify_global:
            global_status = "present_not_verified"
        else:
            hasher = GlobalChecksumHasher()
            fh.seek(0)
            for idx in range(count):
                rec = fh.read(RECORD_SIZE)
                if len(rec) != RECORD_SIZE:
                    raise FormatError(f"truncated physical record during global checksum at record {idx + 1}")
                pl = rec[:RECORD_PAYLOAD]
                if idx == count - 1:
                    pl = pl[:-16] + backup
                hasher.feed_payload(pl)
            computed = hasher.digest()
            computed_hex = computed.hex()
            if computed == stored_global:
                global_status = "verified"
            else:
                raise FormatError(
                    f"SAVF global checksum mismatch (stored={stored_global.hex()}, computed={computed_hex})"
                )

    source_sha = _file_sha256(savf_path) if hash_file else None
    report = {
        "algorithm": "two-stage shifted folding with timestamp XOR",
        "mode": verify_records,
        "checked_count": checked,
        "verified_count": checked - len(failures),
        "failure_count": len(failures),
        "failures": failures,
    }
    global_report = {
        "algorithm": "sandbox_rotl29_shuffle_128",
        "status": global_status,
        "stored": stored_global.hex(),
        "computed": computed_hex,
        "backup_restored": backup.hex(),
    }
    return StreamingSaveFile(
        savf_path, source_sha, file_size, count, logical_size, system_id,
        first_item_offset, backup, report, global_report, items,
    )


def _file_sha256(path):
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _optional_header_text(data):
    text = _text(data)
    return text if text and re.fullmatch(r"[A-Z0-9 _]+", text) else None


def read_qzrdpack_header(path):
    path = Path(path)
    with path.open("rb") as stream:
        header = stream.read(512)
    if len(header) < 128 or not header.startswith(QZRDPACK_MAGIC):
        raise FormatError("not a QZRDPACK licensed-program image")
    marker = "SAVLICPGM".encode("cp500")
    marker_offset = header.find(marker)
    valid_marker = (
        marker_offset in (0x60, 0x70) and header[marker_offset + 9:marker_offset + 10] == b"\x40"
        and re.fullmatch(r"V[0-9]R[0-9]M[0-9]", _text(header[marker_offset + 10:marker_offset + 16]))
    )
    if valid_marker:
        desc_base = marker_offset + 0x10
        if len(header) < desc_base + 16:
            raise FormatError("truncated QZRDPACK descriptor block")
    if valid_marker and marker_offset == 0x70:
        licensed_program = _optional_header_text(header[0x20:0x28])
        library = _optional_header_text(header[0x2A:0x34])
        context = _optional_header_text(header[0x34:0x39])
    elif valid_marker:
        licensed_program = _optional_header_text(header[0x10:0x18])
        library = None
        context = None
    else:
        licensed_program = library = context = None
    container_layout = inspect_qzrdpack(path)
    return {
        "source": str(path),
        "sha256": _file_sha256(path),
        "format": "QZRDPACK licensed-program header",
        "licensed_program": licensed_program,
        "library": library,
        "context": context,
        "save_command": "SAVLICPGM" if valid_marker else None,
        "release": _text(header[marker_offset + 10:marker_offset + 16]) if valid_marker else None,
        "metadata_status": "verified_offsets" if valid_marker else "unverified_layout",
        "status": "header_only",
        "payload_status": "unmapped; no TIMI code or object boundaries inferred",
        "container_layout": container_layout,
    }
