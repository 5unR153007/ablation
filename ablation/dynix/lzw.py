"""Pure-stdlib Unix ``compress(1)`` (``.Z``) 9..16-bit LZW decompressor.

Supports standard Unix ``compress`` / ``ncompress`` bitstreams with 2-byte
magic ``0x1f 0x9d``, flag byte ``(block_mode << 7) | max_bits`` where
``max_bits`` is in ``[9, 16]``, ``CLEAR`` code ``256`` when ``block_mode`` is
enabled, and group-aligned ``n_bits``-byte refills on bit-width increases and
clear resets.

All decoding is strictly bounded by ``max_input`` and ``max_output`` to
prevent memory exhaustion on malformed or adversarial inputs.
"""
from __future__ import annotations

from pathlib import Path
from typing import Union

UNIX_COMPRESS_MAGIC = b"\x1f\x9d"
MIN_BITS = 9
MAX_BITS = 16
CLEAR_CODE = 256
DEFAULT_MAX_INPUT = 64 * 1024 * 1024
DEFAULT_MAX_OUTPUT = 128 * 1024 * 1024


class LzwError(ValueError):
    """Raised when a Unix ``.Z`` LZW stream is invalid, corrupt, or exceeds bounds."""


def is_unix_compress(data: Union[bytes, bytearray, memoryview]) -> bool:
    """Return True when ``data`` starts with the 2-byte Unix ``.Z`` magic header."""
    if len(data) < 3:
        return False
    return bytes(data[:2]) == UNIX_COMPRESS_MAGIC


def parse_z_header(data: Union[bytes, bytearray, memoryview]) -> tuple[int, bool]:
    """Validate and return ``(max_bits, block_mode)`` from a ``.Z`` header."""
    if len(data) < 3 or bytes(data[:2]) != UNIX_COMPRESS_MAGIC:
        raise LzwError("Not a Unix compress (.Z) stream: missing 0x1f 0x9d magic")
    flags = data[2]
    if flags & 0x60:
        raise LzwError(f"Invalid Unix compress flags byte 0x{flags:02x}: reserved bits set")
    max_bits = flags & 0x1F
    if max_bits < MIN_BITS or max_bits > MAX_BITS:
        raise LzwError(f"Unsupported Unix compress max_bits={max_bits}; expected [{MIN_BITS}, {MAX_BITS}]")
    block_mode = bool(flags & 0x80)
    return max_bits, block_mode


def decompress_z(
    data: Union[bytes, bytearray, memoryview],
    *,
    max_output: int = DEFAULT_MAX_OUTPUT,
) -> bytes:
    """Decompress a Unix ``compress(1)`` (``.Z``) LZW byte stream.

    Args:
        data: Raw ``.Z`` stream bytes.
        max_output: Maximum allowed decompressed byte count.

    Raises:
        LzwError: On invalid header, corrupt LZW code, or output limit overflow.
    """
    if max_output < 0:
        raise LzwError(f"max_output must be non-negative, got {max_output}")
    raw = bytes(data) if not isinstance(data, bytes) else data
    max_bits, block_mode = parse_z_header(raw)
    if len(raw) == 3:
        return b""

    first_code = 257 if block_mode else 256
    n_bits = MIN_BITS
    maxcode = (1 << n_bits) - 1
    maxmaxcode = 1 << max_bits
    free_ent = first_code

    prefix = [0] * maxmaxcode
    suffix = [0] * maxmaxcode
    for i in range(256):
        suffix[i] = i

    out = bytearray()
    pos = 3
    size = len(raw)
    bit_buf = 0
    bit_cnt = 0
    clear_flg = False

    # Initial 9-bit group read
    end = min(pos + n_bits, size)
    chunk = raw[pos:end]
    if not chunk or len(chunk) * 8 < n_bits:
        return b""
    pos = end
    bit_buf = int.from_bytes(chunk, "little")
    bit_cnt = len(chunk) * 8

    oldcode = bit_buf & maxcode
    bit_buf >>= n_bits
    bit_cnt -= n_bits

    if oldcode >= 256:
        raise LzwError(f"Invalid initial LZW code {oldcode} (expected literal < 256)")
    finchar = oldcode
    if 1 > max_output:
        raise LzwError(f"Decompressed output exceeds max_output ({max_output} bytes)")
    out.append(finchar)

    stack = bytearray()
    stack_append = stack.append
    stack_clear = stack.clear
    out_append = out.append
    out_extend = out.extend

    while True:
        if clear_flg or bit_cnt < n_bits or free_ent > maxcode:
            if free_ent > maxcode:
                n_bits += 1
                if n_bits == max_bits:
                    maxcode = maxmaxcode
                else:
                    maxcode = (1 << n_bits) - 1
            if clear_flg:
                n_bits = MIN_BITS
                maxcode = (1 << n_bits) - 1
                clear_flg = False
            if pos >= size:
                break
            end = min(pos + n_bits, size)
            chunk = raw[pos:end]
            pos = end
            bit_cnt = len(chunk) * 8
            if bit_cnt < n_bits:
                break
            bit_buf = int.from_bytes(chunk, "little")

        mask = (1 << n_bits) - 1
        code = bit_buf & mask
        bit_buf >>= n_bits
        bit_cnt -= n_bits

        if code == CLEAR_CODE and block_mode:
            free_ent = first_code
            clear_flg = True
            # Read post-clear literal code immediately with reset n_bits=9
            if pos >= size:
                break
            n_bits = MIN_BITS
            maxcode = (1 << n_bits) - 1
            clear_flg = False
            end = min(pos + n_bits, size)
            chunk = raw[pos:end]
            pos = end
            bit_cnt = len(chunk) * 8
            if bit_cnt < n_bits:
                break
            bit_buf = int.from_bytes(chunk, "little")
            code = bit_buf & maxcode
            bit_buf >>= n_bits
            bit_cnt -= n_bits
            if code >= 256:
                raise LzwError(f"Invalid post-clear LZW code {code} (expected literal < 256)")
            oldcode = finchar = code
            if len(out) + 1 > max_output:
                raise LzwError(f"Decompressed output exceeds max_output ({max_output} bytes)")
            out_append(finchar)
            continue

        incode = code
        if code >= maxmaxcode:
            raise LzwError(f"Corrupt LZW code {code} >= max table limit {maxmaxcode}")
        if code >= free_ent:
            if code > free_ent:
                raise LzwError(f"Corrupt LZW code {code} > table limit {free_ent}")
            stack_append(finchar)
            code = oldcode

        while code >= 256:
            stack_append(suffix[code])
            code = prefix[code]
        finchar = suffix[code]
        stack_append(finchar)

        new_len = len(out) + len(stack)
        if new_len > max_output:
            raise LzwError(f"Decompressed output exceeds max_output ({max_output} bytes)")
        stack.reverse()
        out_extend(stack)
        stack_clear()

        if free_ent < maxmaxcode:
            prefix[free_ent] = oldcode
            suffix[free_ent] = finchar
            free_ent += 1
        oldcode = incode

    return bytes(out)


def decompress_z_file(
    path: Union[str, Path],
    *,
    max_input: int = DEFAULT_MAX_INPUT,
    max_output: int = DEFAULT_MAX_OUTPUT,
) -> bytes:
    """Read and decompress a ``.Z`` file on disk with bounded input/output sizes."""
    p = Path(path)
    if not p.is_file():
        raise LzwError(f"Not a regular file: {p}")
    size = p.stat().st_size
    if size > max_input:
        raise LzwError(f"Compressed file exceeds max_input ({size} > {max_input} bytes): {p}")
    return decompress_z(p.read_bytes(), max_output=max_output)
