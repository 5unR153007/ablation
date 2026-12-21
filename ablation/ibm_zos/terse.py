"""Pure-stdlib IBM z/OS AMATERSE / TRSMAIN (.TRS) parser and decompressor.

Supports all five standard IBM TERSE / AMATERSE / TRSMAIN header formats:
  - 0x01: Native binary stream (6-byte header with 0x89 0x69 0xA5 validation magic)
  - 0x02: PACK sequential dataset (12-byte MVS/VM header, 12-bit Miller-Wegman LZW)
  - 0x05: SPACK sequential dataset (12-byte header, 4096-node LRU tree decoder)
  - 0x07: PACK PDS/PDSE unloaded archive (12-byte header)
  - 0x09: SPACK PDS/PDSE unloaded archive (12-byte header)

Clean-room pure-stdlib implementation following the published IBM AMATERSE /
TRSMAIN binary header and 12-bit code-stream format specifications (zero
external binaries, zero subprocesses, zero execution of unpacked payloads).
"""

from __future__ import annotations

import hashlib
import io
import json
import re
import struct
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO, Iterator

from .errors import FormatError
from .io_utils import ensure_directory, write_bytes, write_text

TERSE_HEADER_SIZE_12 = 12
TERSE_HEADER_SIZE_NATIVE = 6
TERSE_NATIVE_MAGIC = b"\x89\x69\xa5"
TERSE_TREESIZE = 4096
TERSE_CODESIZE = 257
TERSE_RECORDMARK = 257
TERSE_MAX_RECORD = 32767
TERSE_SPACK_STACK_LIMIT = 4096

TERSE_MODE_NAMES = {
    0x01: "NATIVE",
    0x02: "PACK_SEQ",
    0x05: "SPACK_SEQ",
    0x07: "PACK_PDS",
    0x09: "SPACK_PDS",
}

_EBCDIC_PRINT_RE = re.compile(r"[A-Za-z0-9_./:\-+*#@=() ]{8,}")


@dataclass(frozen=True)
class TerseHeader:
    version_flag: int
    mode: str
    is_spack: bool
    is_pds: bool
    is_native: bool
    variable_records: bool
    record_length: int
    record_len1: int
    record_len2: int
    flags: int
    ratio: int
    block_size: int
    header_size: int

    @property
    def recfm_hint(self) -> str:
        if self.is_native:
            return "NATIVE"
        base = "V" if self.variable_records else "F"
        if self.block_size > self.record_length and self.block_size > 0:
            return base + "B"
        return base

    def to_dict(self) -> dict:
        return {
            "version_flag": f"0x{self.version_flag:02x}",
            "mode": self.mode,
            "is_spack": self.is_spack,
            "is_pds": self.is_pds,
            "is_native": self.is_native,
            "variable_records": self.variable_records,
            "recfm_hint": self.recfm_hint,
            "record_length": self.record_length,
            "record_len1": self.record_len1,
            "record_len2": self.record_len2,
            "flags": f"0x{self.flags:02x}",
            "ratio": self.ratio,
            "block_size": self.block_size,
            "header_size": self.header_size,
        }


@dataclass(frozen=True)
class TerseInspectResult:
    source_name: str
    compressed_size: int
    compressed_sha256: str
    header: TerseHeader
    preview_decompressed_bytes: int
    preview_truncated: bool
    preview_sha256: str
    preview_magic_hex: str
    ebcdic_strings_sample: tuple[str, ...]

    def to_dict(self) -> dict:
        return {
            "source": self.source_name,
            "format": "ibm_zos_amaterse",
            "compressed_size": self.compressed_size,
            "compressed_sha256": self.compressed_sha256,
            "header": self.header.to_dict(),
            "preview_decompressed_bytes": self.preview_decompressed_bytes,
            "preview_truncated": self.preview_truncated,
            "preview_sha256": self.preview_sha256,
            "preview_magic_hex": self.preview_magic_hex,
            "ebcdic_strings_sample": list(self.ebcdic_strings_sample),
        }


def parse_terse_header(data: bytes) -> TerseHeader:
    """Parse and strictly validate a 6-byte or 12-byte AMATERSE/TRSMAIN header."""
    if len(data) < TERSE_HEADER_SIZE_NATIVE:
        raise FormatError("input too short for IBM AMATERSE/TRSMAIN header")

    ver = data[0]
    if ver == 0x01:
        if data[1:4] != TERSE_NATIVE_MAGIC:
            raise FormatError(
                f"invalid native AMATERSE magic bytes: {data[1:4].hex()} (expected 8969a5)"
            )
        rec_len1 = struct.unpack_from(">H", data, 4)[0]
        return TerseHeader(
            version_flag=ver,
            mode=TERSE_MODE_NAMES[ver],
            is_spack=False,
            is_pds=False,
            is_native=True,
            variable_records=False,
            record_length=rec_len1 or TERSE_MAX_RECORD,
            record_len1=rec_len1,
            record_len2=0,
            flags=0,
            ratio=0,
            block_size=0,
            header_size=TERSE_HEADER_SIZE_NATIVE,
        )

    if ver not in (0x02, 0x05, 0x07, 0x09):
        raise FormatError(f"unrecognized AMATERSE/TRSMAIN header version: 0x{ver:02x}")
    if len(data) < TERSE_HEADER_SIZE_12:
        raise FormatError("input truncated before 12-byte AMATERSE/TRSMAIN header")

    vflag = data[1]
    if vflag not in (0x00, 0x01):
        raise FormatError(f"invalid AMATERSE variable-record flag: 0x{vflag:02x}")

    rec_len1, flags, ratio, blksize, rec_len2 = struct.unpack_from(">HBBHI", data, 2)
    if rec_len1 == 0 and rec_len2 == 0:
        raise FormatError("AMATERSE header specifies zero record length")
    if rec_len1 != 0 and rec_len2 != 0 and rec_len1 != rec_len2:
        raise FormatError(
            f"AMATERSE ambiguous record lengths: record_len1={rec_len1} != record_len2={rec_len2}"
        )
    if (flags & 0x04) == 0 and (flags != 0 or ratio != 0 or blksize != 0):
        raise FormatError(
            f"AMATERSE non-MVS header has non-zero flags/ratio/blksize ({flags:#x}/{ratio}/{blksize})"
        )

    rec_len = rec_len1 if rec_len1 != 0 else rec_len2
    return TerseHeader(
        version_flag=ver,
        mode=TERSE_MODE_NAMES[ver],
        is_spack=(ver in (0x05, 0x09)),
        is_pds=(ver in (0x07, 0x09)),
        is_native=False,
        variable_records=(vflag == 0x01),
        record_length=rec_len,
        record_len1=rec_len1,
        record_len2=rec_len2,
        flags=flags,
        ratio=ratio,
        block_size=blksize,
        header_size=TERSE_HEADER_SIZE_12,
    )


def is_terse_stream(data: bytes) -> bool:
    """Return True if data starts with a strictly valid AMATERSE/TRSMAIN header."""
    try:
        parse_terse_header(data)
        return True
    except FormatError:
        return False


def _iter_codes_12(stream: BinaryIO, chunk_bytes: int = 65536) -> Iterator[int]:
    """Yield 12-bit big-endian packed codes from a binary stream until EOF."""
    # Ensure chunk_bytes is a multiple of 3 so 24-bit pairs align cleanly across reads.
    chunk_bytes = max(3, (chunk_bytes // 3) * 3)
    carry = b""
    while True:
        raw = stream.read(chunk_bytes)
        if not raw:
            break
        buf = carry + raw if carry else raw
        n = len(buf)
        full = (n // 3) * 3
        mv = memoryview(buf)
        for i in range(0, full, 3):
            b0 = mv[i]
            b1 = mv[i + 1]
            b2 = mv[i + 2]
            yield (b0 << 4) | (b1 >> 4)
            yield ((b1 & 0x0F) << 8) | b2
        carry = buf[full:]
    if len(carry) == 2:
        yield (carry[0] << 4) | (carry[1] >> 4)
    elif len(carry) == 1:
        raise FormatError("AMATERSE bitstream ended with a truncated 8-bit partial 12-bit code")


class _RecordSink:
    """Assemble decompressed literals/record marks into binary or RDW-framed output."""

    def __init__(
        self,
        header: TerseHeader,
        output: BinaryIO,
        *,
        include_rdw: bool = True,
        max_output_bytes: int | None = None,
    ) -> None:
        self.header = header
        self.output = output
        self.include_rdw = include_rdw
        self.max_output_bytes = max_output_bytes
        self.record_limit = (
            TERSE_MAX_RECORD
            if (header.variable_records or header.is_native)
            else max(1, header.record_length)
        )
        self.record = bytearray()
        self.bytes_written = 0
        self.records_written = 0
        self.truncated = False

    def _emit_chunk(self, payload: bytes | bytearray) -> bool:
        if not payload:
            return True
        if self.max_output_bytes is not None:
            rem = self.max_output_bytes - self.bytes_written
            if rem <= 0:
                self.truncated = True
                return False
            if len(payload) > rem:
                self.output.write(payload[:rem])
                self.bytes_written += rem
                self.truncated = True
                return False
        self.output.write(payload)
        self.bytes_written += len(payload)
        return True

    def end_record(self) -> bool:
        if self.header.variable_records and self.include_rdw:
            rdw_len = len(self.record) + 4
            if not self._emit_chunk(struct.pack(">HH", rdw_len, 0)):
                self.record.clear()
                return False
        ok = self._emit_chunk(self.record)
        self.record.clear()
        self.records_written += 1
        return ok

    def put_symbol(self, sym: int) -> bool:
        if sym == TERSE_RECORDMARK:
            if self.header.variable_records:
                return self.end_record()
            return True
        if sym < 1 or sym > 256:
            raise FormatError(f"AMATERSE decoded invalid literal symbol: {sym}")
        if len(self.record) >= self.record_limit:
            raise FormatError(
                f"AMATERSE decoded record exceeds limit {self.record_limit} bytes"
            )
        self.record.append(sym - 1)
        if not self.header.variable_records and len(self.record) == self.record_limit:
            return self.end_record()
        return True

    def finish(self) -> None:
        if self.record and not self.truncated:
            self.end_record()


def _decode_pack_stream(stream: BinaryIO, sink: _RecordSink) -> None:
    """Decode PACK (0x01, 0x02, 0x07) 12-bit dynamic-LRU dictionary stream."""
    father = [0] * TERSE_TREESIZE
    charext = [0] * TERSE_TREESIZE
    forward = [0] * TERSE_TREESIZE
    backward = [0] * TERSE_TREESIZE

    prev = 65
    for idx in range(258, TERSE_TREESIZE):
        father[idx] = prev
        charext[idx] = 65
        prev = idx
    for idx in range(258, TERSE_TREESIZE - 1):
        backward[idx + 1] = idx
        forward[idx] = idx + 1
    backward[0] = TERSE_TREESIZE - 1
    forward[0] = 258
    backward[258] = 0
    forward[TERSE_TREESIZE - 1] = 0

    x = 0
    for d in _iter_codes_12(stream):
        if d == 0:
            break
        y = backward[0]
        q = backward[y]
        backward[0] = q
        forward[q] = 0
        h = y
        p = 0

        steps = 0
        while d > TERSE_CODESIZE:
            steps += 1
            if steps > TERSE_TREESIZE:
                raise FormatError("AMATERSE PACK dictionary cycle detected")
            q = forward[d]
            r = backward[d]
            forward[r] = q
            backward[q] = r
            forward[d] = h
            backward[h] = d
            h = d
            e = father[d]
            father[d] = p
            p = d
            d = e

        q = forward[0]
        forward[y] = q
        backward[q] = y
        forward[0] = h
        backward[h] = 0

        charext[x] = d
        if not sink.put_symbol(d):
            return
        x = y

        while p != 0:
            e = father[p]
            if not sink.put_symbol(charext[p]):
                return
            father[p] = d
            d = p
            p = e

        father[y] = d
    sink.finish()


def _decode_spack_stream(stream: BinaryIO, sink: _RecordSink) -> None:
    """Decode SPACK (0x05, 0x09) 12-bit binary-tree LRU dictionary stream."""
    none_val = -99999
    n_nodes = TERSE_TREESIZE + 1
    left = [none_val] * n_nodes
    right = [none_val] * n_nodes
    back = [0] * n_nodes
    next_count = [0] * n_nodes

    for i in range(0, TERSE_CODESIZE + 1):
        left[i] = none_val
        right[i] = i
    for i in range(TERSE_CODESIZE + 1, TERSE_TREESIZE):
        next_count[i] = i + 1
    next_count[TERSE_TREESIZE - 1] = none_val
    next_count[TERSE_TREESIZE] = none_val
    next_count[0] = 0
    back[0] = 0
    for i in range(1, TERSE_CODESIZE + 1):
        next_count[i] = none_val
    tree_avail = TERSE_CODESIZE + 1

    def lru_add(node_idx: int) -> None:
        lru_back = back[0]
        next_count[node_idx] = 0
        back[0] = node_idx
        back[node_idx] = lru_back
        next_count[lru_back] = node_idx

    def bump_ref(ref: int) -> None:
        if next_count[ref] < 0:
            next_count[ref] -= 1
        else:
            fwd = next_count[ref]
            prv = back[ref]
            next_count[prv] = fwd
            back[fwd] = prv
            next_count[ref] = -1

    def delete_ref(ref: int) -> None:
        if ref == none_val:
            return
        if ref < 0 or ref >= n_nodes:
            raise FormatError(f"AMATERSE SPACK invalid tree reference: {ref}")
        if next_count[ref] == -1:
            lru_add(ref)
        else:
            next_count[ref] += 1

    def lru_kill() -> None:
        nonlocal tree_avail
        p = next_count[0]
        if p <= TERSE_CODESIZE or p >= TERSE_TREESIZE:
            raise FormatError("AMATERSE SPACK LRU list underflow")
        q = next_count[p]
        r = back[p]
        back[q] = r
        next_count[r] = q
        delete_ref(left[p])
        delete_ref(right[p])
        next_count[p] = tree_avail
        tree_avail = p

    def add_node(h_code: int, g_code: int) -> None:
        nonlocal tree_avail
        n_idx = tree_avail
        if n_idx == none_val or n_idx < 0 or n_idx >= TERSE_TREESIZE:
            raise FormatError("AMATERSE SPACK free-node list exhausted")
        tree_avail = next_count[n_idx]
        if n_idx == h_code or n_idx == g_code:
            raise FormatError("AMATERSE SPACK self-referencing tree node detected")
        left[n_idx] = h_code
        right[n_idx] = g_code
        bump_ref(h_code)
        bump_ref(g_code)
        lru_add(n_idx)

    stack: list[int] = []

    def emit_tree(code: int) -> bool:
        stack.clear()
        cur = code
        while True:
            while cur > TERSE_CODESIZE:
                if len(stack) >= TERSE_SPACK_STACK_LIMIT:
                    raise FormatError("AMATERSE SPACK tree depth limit exceeded")
                stack.append(right[cur])
                cur = left[cur]
            if cur < 0:
                raise FormatError(f"AMATERSE SPACK encountered negative code: {cur}")
            if not sink.put_symbol(cur):
                return False
            if stack:
                cur = stack.pop()
            else:
                return True

    codes = _iter_codes_12(stream)
    try:
        h_code = next(codes)
    except StopIteration:
        sink.finish()
        return
    if h_code == 0:
        sink.finish()
        return
    if not emit_tree(h_code):
        return
    for g_code in codes:
        if g_code == 0:
            break
        if tree_avail == none_val:
            lru_kill()
        if not emit_tree(g_code):
            return
        add_node(h_code, g_code)
        h_code = g_code
    sink.finish()


def decompress_terse_stream(
    stream: BinaryIO,
    output: BinaryIO,
    *,
    include_rdw: bool = True,
    max_output_bytes: int | None = None,
) -> tuple[TerseHeader, int, int, bool]:
    """Decompress an AMATERSE/TRSMAIN stream into output.

    Returns ``(header, bytes_written, records_written, truncated)``.
    """
    head_probe = stream.read(TERSE_HEADER_SIZE_12)
    header = parse_terse_header(head_probe)
    # Rewind any extra bytes read beyond the 6-byte native header.
    if header.header_size < len(head_probe):
        extra = head_probe[header.header_size:]
        tail = stream.read()
        body_stream: BinaryIO = io.BytesIO(extra + tail)
    else:
        body_stream = stream

    sink = _RecordSink(
        header,
        output,
        include_rdw=include_rdw,
        max_output_bytes=max_output_bytes,
    )
    if header.is_spack:
        _decode_spack_stream(body_stream, sink)
    else:
        _decode_pack_stream(body_stream, sink)
    return header, sink.bytes_written, sink.records_written, sink.truncated


def decompress_terse(
    data: bytes,
    *,
    include_rdw: bool = True,
    max_output_bytes: int | None = None,
) -> tuple[TerseHeader, bytes, bool]:
    """Decompress an in-memory AMATERSE/TRSMAIN bytes object."""
    out = io.BytesIO()
    header, _nbytes, _nrecs, truncated = decompress_terse_stream(
        io.BytesIO(data),
        out,
        include_rdw=include_rdw,
        max_output_bytes=max_output_bytes,
    )
    return header, out.getvalue(), truncated


def _sample_ebcdic_strings(data: bytes, limit: int = 20) -> tuple[str, ...]:
    if not data:
        return ()
    text = data.decode("cp037", errors="replace")
    found: list[str] = []
    seen: set[str] = set()
    for match in _EBCDIC_PRINT_RE.finditer(text):
        cleaned = match.group(0).strip()
        if len(cleaned) < 8 or not any(ch.isalpha() or ch.isdigit() for ch in cleaned):
            continue
        if cleaned in seen:
            continue
        seen.add(cleaned)
        found.append(cleaned[:96])
        if len(found) >= limit:
            break
    return tuple(found)


def inspect_terse(
    path: str | Path,
    *,
    preview_bytes: int = 262144,
) -> TerseInspectResult:
    """Inspect an AMATERSE/TRSMAIN .TRS archive without executing anything."""
    file_path = Path(path)
    compressed_size = file_path.stat().st_size
    h_comp = hashlib.sha256()
    with file_path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1048576), b""):
            h_comp.update(chunk)

    preview_buf = io.BytesIO()
    with file_path.open("rb") as fh:
        header, written, _recs, truncated = decompress_terse_stream(
            fh,
            preview_buf,
            include_rdw=True,
            max_output_bytes=preview_bytes if preview_bytes > 0 else None,
        )
    preview_data = preview_buf.getvalue()
    return TerseInspectResult(
        source_name=str(file_path),
        compressed_size=compressed_size,
        compressed_sha256=h_comp.hexdigest(),
        header=header,
        preview_decompressed_bytes=written,
        preview_truncated=truncated,
        preview_sha256=hashlib.sha256(preview_data).hexdigest(),
        preview_magic_hex=preview_data[:32].hex(),
        ebcdic_strings_sample=_sample_ebcdic_strings(preview_data),
    )


def extract_terse(
    input_path: str | Path,
    output_path: str | Path,
    *,
    overwrite: bool = False,
    include_rdw: bool = True,
    max_output_bytes: int | None = None,
) -> dict:
    """Stream-decompress an AMATERSE/TRSMAIN archive to a target file."""
    src = Path(input_path)
    dst = Path(output_path)
    if dst.exists() and not overwrite:
        raise FileExistsError(f"refusing to overwrite existing output: {dst}")
    ensure_directory(dst.parent)

    h_out = hashlib.sha256()

    class _HashingWriter:
        def __init__(self, inner: BinaryIO) -> None:
            self._inner = inner

        def write(self, b: bytes | bytearray) -> int:
            h_out.update(b)
            return self._inner.write(b)

    with src.open("rb") as fin, dst.open("wb") as fout:
        header, written, recs, truncated = decompress_terse_stream(
            fin,
            _HashingWriter(fout),  # type: ignore[arg-type]
            include_rdw=include_rdw,
            max_output_bytes=max_output_bytes,
        )

    meta = {
        "source": str(src),
        "output": str(dst),
        "header": header.to_dict(),
        "decompressed_bytes": written,
        "records_written": recs,
        "truncated": truncated,
        "output_sha256": h_out.hexdigest(),
    }
    write_text(dst.with_suffix(dst.suffix + ".terse.json"), json.dumps(meta, indent=2) + "\n", overwrite=True)
    return meta
