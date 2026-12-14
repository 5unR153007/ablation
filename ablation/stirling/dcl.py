"""Pure-stdlib PKWARE Data Compression Library (DCL) Implode decompressor.

Implements the canonical PKWARE DCL ``explode`` algorithm (bit-inverted
canonical Huffman tables for 256 literals, 16 lengths, and 64 distances plus
4/5/6-bit sliding-window dictionary) used by Stirling Technologies TSComp
(0x655D138C) and InstallShield 3.x Z (0x135D658C) archives.
"""
from __future__ import annotations

DEFAULT_MAX_OUTPUT = 64 * 1024 * 1024

_LITLEN_RLE: tuple[int, ...] = (
    11, 124, 8, 7, 28, 7, 188, 13, 76, 4, 10, 8, 12, 10, 12, 10, 8, 23, 8,
    9, 7, 6, 7, 8, 7, 6, 55, 8, 23, 24, 12, 11, 7, 9, 11, 12, 6, 7, 22, 5,
    7, 24, 6, 11, 9, 6, 7, 22, 7, 11, 38, 7, 9, 8, 25, 11, 8, 11, 9, 12,
    8, 12, 5, 38, 5, 38, 5, 11, 7, 5, 6, 21, 6, 10, 53, 8, 7, 24, 10, 27,
    44, 253, 253, 253, 252, 252, 252, 13, 12, 45, 12, 45, 12, 61, 12, 45,
    44, 173,
)
_LENLEN_RLE: tuple[int, ...] = (2, 35, 36, 53, 38, 23)
_DISTLEN_RLE: tuple[int, ...] = (2, 20, 53, 230, 247, 151, 248)
_LEN_BASE: tuple[int, ...] = (3, 2, 4, 5, 6, 7, 8, 9, 10, 12, 16, 24, 40, 72, 136, 264)
_LEN_EXTRA: tuple[int, ...] = (0, 0, 0, 0, 0, 0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8)
_END_OF_STREAM_LEN = 519


class StirlingError(ValueError):
    """Raised when PKWARE DCL, TSComp, or InstallShield Z parsing fails validation."""


def _build_huffman(rle: tuple[int, ...], expected_symbols: int) -> tuple[tuple[int, ...], tuple[int, ...], int]:
    lengths: list[int] = []
    for packed in rle:
        lengths.extend([packed & 0x0F] * ((packed >> 4) + 1))
    if len(lengths) != expected_symbols:
        raise StirlingError(f"internal Huffman table length mismatch: {len(lengths)} != {expected_symbols}")
    max_bits = max(lengths)
    counts = [0] * (max_bits + 1)
    for length in lengths:
        counts[length] += 1
    left = 1
    for bits_len in range(1, max_bits + 1):
        left = (left << 1) - counts[bits_len]
    if left != 0:
        raise StirlingError(f"internal Huffman Kraft sum invalid: {left}")
    offsets = [0] * (max_bits + 1)
    for bits_len in range(1, max_bits):
        offsets[bits_len + 1] = offsets[bits_len] + counts[bits_len]
    symbols = [0] * expected_symbols
    for sym, length in enumerate(lengths):
        symbols[offsets[length]] = sym
        offsets[length] += 1
    return tuple(counts), tuple(symbols), max_bits


_LIT_HUFF = _build_huffman(_LITLEN_RLE, 256)
_LEN_HUFF = _build_huffman(_LENLEN_RLE, 16)
_DIST_HUFF = _build_huffman(_DISTLEN_RLE, 64)


def dcl_explode(data: bytes, *, max_output: int = DEFAULT_MAX_OUTPUT) -> bytes:
    """Decompress a raw PKWARE DCL Implode stream into bytes."""
    if max_output < 1:
        raise StirlingError("max_output must be positive")
    if len(data) < 2:
        raise StirlingError("truncated PKWARE DCL stream")
    lit_mode = data[0]
    dict_bits = data[1]
    if lit_mode not in (0, 1):
        raise StirlingError(f"invalid PKWARE DCL literal mode: {lit_mode}")
    if dict_bits not in (4, 5, 6):
        raise StirlingError(f"invalid PKWARE DCL dictionary bits: {dict_bits}")

    pos = 2
    n_in = len(data)
    bitbuf = 0
    bitcnt = 0

    lit_counts, lit_syms, lit_max = _LIT_HUFF
    len_counts, len_syms, len_max = _LEN_HUFF
    dist_counts, dist_syms, dist_max = _DIST_HUFF
    len_base = _LEN_BASE
    len_extra = _LEN_EXTRA

    out = bytearray()

    while True:
        # Read 1 mode bit
        if bitcnt == 0:
            if pos >= n_in:
                raise StirlingError("unexpected EOF in PKWARE DCL stream")
            bitbuf = data[pos]
            pos += 1
            bitcnt = 8
        is_copy = bitbuf & 1
        bitbuf >>= 1
        bitcnt -= 1

        if is_copy == 0:
            if lit_mode == 0:
                while bitcnt < 8:
                    if pos >= n_in:
                        raise StirlingError("unexpected EOF reading uncoded literal")
                    bitbuf |= data[pos] << bitcnt
                    pos += 1
                    bitcnt += 8
                sym = bitbuf & 0xFF
                bitbuf >>= 8
                bitcnt -= 8
            else:
                code = 0
                first = 0
                index = 0
                sym = -1
                for length in range(1, lit_max + 1):
                    if bitcnt == 0:
                        if pos >= n_in:
                            raise StirlingError("unexpected EOF decoding literal Huffman code")
                        bitbuf = data[pos]
                        pos += 1
                        bitcnt = 8
                    code |= (bitbuf & 1) ^ 1
                    bitbuf >>= 1
                    bitcnt -= 1
                    cnt = lit_counts[length]
                    if code - cnt < first:
                        sym = lit_syms[index + (code - first)]
                        break
                    index += cnt
                    first = (first + cnt) << 1
                    code <<= 1
                if sym < 0:
                    raise StirlingError("invalid literal Huffman code in PKWARE DCL stream")
            if len(out) >= max_output:
                raise StirlingError(f"PKWARE DCL output exceeds max_output={max_output}")
            out.append(sym)
        else:
            # Decode length symbol (0..15)
            code = 0
            first = 0
            index = 0
            lsym = -1
            for length in range(1, len_max + 1):
                if bitcnt == 0:
                    if pos >= n_in:
                        raise StirlingError("unexpected EOF decoding length Huffman code")
                    bitbuf = data[pos]
                    pos += 1
                    bitcnt = 8
                code |= (bitbuf & 1) ^ 1
                bitbuf >>= 1
                bitcnt -= 1
                cnt = len_counts[length]
                if code - cnt < first:
                    lsym = len_syms[index + (code - first)]
                    break
                index += cnt
                first = (first + cnt) << 1
                code <<= 1
            if lsym < 0:
                raise StirlingError("invalid length Huffman code in PKWARE DCL stream")

            extra_bits = len_extra[lsym]
            if extra_bits:
                while bitcnt < extra_bits:
                    if pos >= n_in:
                        raise StirlingError("unexpected EOF reading length extra bits")
                    bitbuf |= data[pos] << bitcnt
                    pos += 1
                    bitcnt += 8
                extra_val = bitbuf & ((1 << extra_bits) - 1)
                bitbuf >>= extra_bits
                bitcnt -= extra_bits
            else:
                extra_val = 0

            copy_len = len_base[lsym] + extra_val
            if copy_len == _END_OF_STREAM_LEN:
                break

            # Decode distance symbol (0..63)
            code = 0
            first = 0
            index = 0
            dsym = -1
            for length in range(1, dist_max + 1):
                if bitcnt == 0:
                    if pos >= n_in:
                        raise StirlingError("unexpected EOF decoding distance Huffman code")
                    bitbuf = data[pos]
                    pos += 1
                    bitcnt = 8
                code |= (bitbuf & 1) ^ 1
                bitbuf >>= 1
                bitcnt -= 1
                cnt = dist_counts[length]
                if code - cnt < first:
                    dsym = dist_syms[index + (code - first)]
                    break
                index += cnt
                first = (first + cnt) << 1
                code <<= 1
            if dsym < 0:
                raise StirlingError("invalid distance Huffman code in PKWARE DCL stream")

            dbits = 2 if copy_len == 2 else dict_bits
            while bitcnt < dbits:
                if pos >= n_in:
                    raise StirlingError("unexpected EOF reading distance extra bits")
                bitbuf |= data[pos] << bitcnt
                pos += 1
                bitcnt += 8
            dist_lo = bitbuf & ((1 << dbits) - 1)
            bitbuf >>= dbits
            bitcnt -= dbits

            dist = (dsym << dbits) + dist_lo + 1
            out_len = len(out)
            if dist > out_len:
                raise StirlingError(f"PKWARE DCL back-reference distance {dist} exceeds output {out_len}")
            if out_len + copy_len > max_output:
                raise StirlingError(f"PKWARE DCL output exceeds max_output={max_output}")
            start = out_len - dist
            if dist >= copy_len:
                out.extend(out[start:start + copy_len])
            else:
                for i in range(copy_len):
                    out.append(out[start + i])

    return bytes(out)
