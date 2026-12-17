"""Pure-stdlib parser for Digital Research / IBM 4690 FlexOS .286 binaries."""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
from pathlib import Path
import struct

HEADER_SIZE = 128
GROUP_ENTRY_SIZE = 9
GROUP_COUNT = 8

GROUP_TYPE_NAMES: dict[int, str] = {
    0: "EMPTY",
    1: "CODE",
    2: "DATA",
    3: "EXTRA",
    4: "STACK",
    8: "SHARED",
    9: "CODE|SHARED",
    16: "OVERLAY",
}

VALID_GROUP_TYPES = frozenset(GROUP_TYPE_NAMES)
CODE_GROUP_TYPES = frozenset({1, 9})
FILE_BACKED_BASE_TYPES = frozenset({1, 2, 3, 9})
FLAT32_PREFIX_U0 = frozenset({0x00000000, 0x00100000, 0x00101000})

_REJECT_PREFIXES = (
    b"MZ",
    b"\x7fELF",
    b"\xca\xfe\xba\xbe",
    b"\xfe\xed\xfa\xce",
    b"\xfe\xed\xfa\xcf",
    b"hsqs",
    b"CD001",
    b"\x1f\x9d",
    b"\x1f\x8b",
    b"PK\x03\x04",
)


class FlexOs286Error(ValueError):
    """Raised when an input buffer is not a valid FlexOS .286 binary."""


@dataclass(frozen=True)
class FlexOsGroup:
    index: int
    group_type: int
    type_name: str
    length_paragraphs: int
    length_bytes: int
    base_paragraph: int
    min_paragraphs: int
    max_paragraphs: int
    file_offset: int
    data: bytes

    def to_dict(self, *, include_data: bool = False) -> dict[str, object]:
        payload: dict[str, object] = {
            "index": self.index,
            "group_type": self.group_type,
            "type_name": self.type_name,
            "length_paragraphs": self.length_paragraphs,
            "length_bytes": self.length_bytes,
            "base_paragraph": self.base_paragraph,
            "min_paragraphs": self.min_paragraphs,
            "max_paragraphs": self.max_paragraphs,
            "file_offset": self.file_offset,
            "file_backed": len(self.data) > 0,
            "stored_bytes": len(self.data),
        }
        if include_data:
            payload["data_hex"] = self.data[:256].hex()
        return payload


@dataclass(frozen=True)
class FlexOsFixup:
    group_src: int
    group_dst: int
    paragraph: int
    byte_offset: int
    linear_offset: int

    def to_dict(self) -> dict[str, object]:
        return {
            "group_src": self.group_src,
            "group_dst": self.group_dst,
            "paragraph": self.paragraph,
            "byte_offset": self.byte_offset,
            "linear_offset": self.linear_offset,
        }


@dataclass(frozen=True)
class FlexOsRllSymbol:
    name: str
    kind: str
    offset: int
    metadata_hex: str = ""

    def to_dict(self) -> dict[str, object]:
        return {
            "name": self.name,
            "kind": self.kind,
            "offset": self.offset,
            "metadata_hex": self.metadata_hex,
        }


@dataclass(frozen=True)
class FlexOs286Image:
    source: str
    sha256: str
    variant: str
    header_flags: int
    fixup_count_hint: int
    groups: tuple[FlexOsGroup, ...]
    fixups: tuple[FlexOsFixup, ...]
    rll_symbols: tuple[str, ...]
    rll_records: tuple[FlexOsRllSymbol, ...]
    entry_offset: int
    code_bytes: bytes
    data_bytes: bytes
    strings: tuple[str, ...]
    fastload_marker: str | None = None
    fastload_bytes: int = 0
    code_flags: int = 0

    def to_dict(
        self,
        *,
        include_fixups: bool = False,
        include_strings: bool = True,
    ) -> dict[str, object]:
        payload: dict[str, object] = {
            "source": self.source,
            "sha256": self.sha256,
            "variant": self.variant,
            "header_flags": self.header_flags,
            "fixup_count_hint": self.fixup_count_hint,
            "fastload_marker": self.fastload_marker,
            "fastload_bytes": self.fastload_bytes,
            "code_flags": self.code_flags,
            "entry_offset": self.entry_offset,
            "code_size": len(self.code_bytes),
            "data_size": len(self.data_bytes),
            "counts": {
                "groups": len(self.groups),
                "fixups": len(self.fixups),
                "rll_symbols": len(self.rll_symbols),
                "strings": len(self.strings),
            },
            "groups": [g.to_dict() for g in self.groups],
            "rll_symbols": list(self.rll_symbols),
            "rll_records": [r.to_dict() for r in self.rll_records],
        }
        if include_fixups:
            payload["fixups"] = [f.to_dict() for f in self.fixups]
        if include_strings:
            payload["strings"] = list(self.strings)
        return payload


def _is_flat32_header(data: bytes, *, total_size: int | None = None) -> bool:
    actual_len = len(data) if total_size is None else total_size
    if len(data) <= HEADER_SIZE or actual_len <= HEADER_SIZE:
        return False
    u0, u1, _u2, u3 = struct.unpack_from("<IIII", data, 0)
    if u0 not in FLAT32_PREFIX_U0:
        return False
    code_size = u1 & 0x00FFFFFF
    if code_size == 0:
        return False
    if HEADER_SIZE + code_size + u3 > actual_len:
        return False
    # In real flat-32bit .286 binaries bytes 16..128 are zero-filled and code begins at 0x80.
    if data[16:HEADER_SIZE] != b"\x00" * (HEADER_SIZE - 16):
        return False
    if data[HEADER_SIZE] in (0xE9, 0xEB, 0x55, 0xC8, 0xEA, 0xFA, 0xFC, 0x90, 0xB8, 0x1E):
        return True
    return False


def _fastload_info(data: bytes) -> tuple[str | None, int]:
    if len(data) < HEADER_SIZE:
        return None, 0
    if data[0x50:0x52] == b"\x00\xfe":
        para = struct.unpack_from("<H", data, 0x52)[0]
        marker = data[0x50:0x58].hex()
        return marker, para * 16
    return None, 0


def _decode_standard_groups(
    data: bytes,
    *,
    total_size: int | None = None,
) -> tuple[list[tuple[int, int, int, int, int]], int] | None:
    actual_len = len(data) if total_size is None else total_size
    if len(data) < HEADER_SIZE or actual_len < HEADER_SIZE:
        return None
    if data[127] not in (0x00, 0x80):
        return None
    raw_groups = [struct.unpack_from("<BHHHH", data, i * GROUP_ENTRY_SIZE) for i in range(GROUP_COUNT)]
    g0_type, g0_len, _g0_base, _g0_min, _g0_max = raw_groups[0]
    if g0_type not in (1, 2, 3, 4, 8, 9) or g0_len == 0:
        return None
    seen_zero = False
    has_code_or_data = False
    for g_type, g_len, _base, _gmin, _gmax in raw_groups:
        if g_type not in VALID_GROUP_TYPES:
            return None
        if g_type == 0:
            if g_len != 0:
                return None
            seen_zero = True
            continue
        if seen_zero:
            return None
        if g_type in (1, 2, 9):
            if g_len == 0:
                return None
            has_code_or_data = True
        elif g_type == 8 and g_len > 0:
            has_code_or_data = True
    if not has_code_or_data:
        return None

    _marker, fastload_bytes = _fastload_info(data)
    min_backed = sum(g[1] * 16 for g in raw_groups if g[0] in FILE_BACKED_BASE_TYPES)
    if HEADER_SIZE + fastload_bytes + min_backed > actual_len:
        return None
    return raw_groups, fastload_bytes


def is_flexos_286(data: bytes, *, total_size: int | None = None) -> bool:
    """Return True if *data* matches a valid Digital Research / FlexOS .286 header."""
    if not isinstance(data, (bytes, bytearray, memoryview)):
        return False
    actual_len = len(data) if total_size is None else total_size
    buf = bytes(data[:256]) if len(data) > 256 else bytes(data)
    if len(buf) < HEADER_SIZE or actual_len < HEADER_SIZE:
        return False
    for prefix in _REJECT_PREFIXES:
        if buf.startswith(prefix):
            return False
    if _is_flat32_header(buf, total_size=actual_len):
        return True
    return _decode_standard_groups(buf, total_size=actual_len) is not None


def _is_ascii_ident(chunk: bytes) -> bool:
    if not chunk:
        return False
    return all(0x20 <= b < 0x7F for b in chunk)


def _extract_rll_symbols(code_bytes: bytes) -> tuple[tuple[FlexOsRllSymbol, ...], int]:
    """Extract FlexOS driver / SRL header symbols at the start of CODE if present."""
    if len(code_bytes) < 6:
        return (), 0
    records: list[FlexOsRllSymbol] = []

    # Pattern 1: Driver double-length header:
    # [len1][name1 (len1 bytes)][len1][name2 (len2 bytes)][len2] followed by code.
    len1 = code_bytes[0]
    if 3 <= len1 <= 16 and 2 + len1 < len(code_bytes):
        name1_raw = code_bytes[1 : 1 + len1]
        if code_bytes[1 + len1] == len1 and _is_ascii_ident(name1_raw):
            name1 = name1_raw.rstrip(b" \x00").decode("ascii", errors="replace")
            if name1 and not any(ch.isspace() for ch in name1):
                records.append(FlexOsRllSymbol(name=name1, kind="driver", offset=0))
                pos2 = 2 + len1
                # Scan up to 32 bytes for name2 terminated by post-length byte matching its length.
                entry_off = pos2
                for end2 in range(pos2 + 3, min(pos2 + 32, len(code_bytes))):
                    candidate_len = code_bytes[end2]
                    if candidate_len == (end2 - pos2):
                        name2_raw = code_bytes[pos2:end2]
                        if _is_ascii_ident(name2_raw):
                            name2 = name2_raw.rstrip(b" \x00").decode("ascii", errors="replace")
                            if name2 and not any(ch.isspace() for ch in name2):
                                records.append(FlexOsRllSymbol(name=name2, kind="entry", offset=pos2))
                                entry_off = end2 + 1
                        break
                return tuple(records), entry_off

    # Pattern 2: SRL import table (e.g. command.286, copy.286):
    # [u16 count] followed by `count` * 20-byte records (8-byte padded name + 12-byte metadata).
    count = struct.unpack_from("<H", code_bytes, 0)[0]
    if 1 <= count <= 32 and 2 + count * 20 <= len(code_bytes):
        ok = True
        temp: list[FlexOsRllSymbol] = []
        for idx in range(count):
            rec_off = 2 + idx * 20
            raw_name = code_bytes[rec_off : rec_off + 8]
            meta = code_bytes[rec_off + 8 : rec_off + 20]
            if not _is_ascii_ident(raw_name):
                ok = False
                break
            name = raw_name.rstrip(b" \x00").decode("ascii", errors="replace")
            if not name or not any(ch.isalnum() for ch in name):
                ok = False
                break
            temp.append(
                FlexOsRllSymbol(
                    name=name,
                    kind="srl_import",
                    offset=rec_off,
                    metadata_hex=meta.hex(),
                )
            )
        if ok and temp:
            return tuple(temp), 2 + count * 20

    return (), 0


def _extract_ascii_strings(
    blobs: list[bytes],
    *,
    min_len: int = 4,
    max_strings: int = 4096,
) -> tuple[str, ...]:
    seen: set[str] = set()
    out: list[str] = []
    for blob in blobs:
        cur = bytearray()
        for b in blob:
            if 0x20 <= b <= 0x7E:
                cur.append(b)
            else:
                if len(cur) >= min_len:
                    s = cur.decode("ascii", errors="replace")
                    if s not in seen:
                        seen.add(s)
                        out.append(s)
                        if len(out) >= max_strings:
                            return tuple(out)
                cur.clear()
        if len(cur) >= min_len:
            s = cur.decode("ascii", errors="replace")
            if s not in seen:
                seen.add(s)
                out.append(s)
                if len(out) >= max_strings:
                    return tuple(out)
    return tuple(out)


def _decode_fixups(data: bytes, fixup_start: int) -> tuple[FlexOsFixup, ...]:
    fixups: list[FlexOsFixup] = []
    pos = fixup_start
    limit = len(data) - 3
    while pos <= limit:
        b0, b1, b2, b3 = data[pos : pos + 4]
        if (b0 | b1 | b2 | b3) == 0:
            pos += 4
            continue
        group_src = (b0 >> 4) & 0x0F
        group_dst = b0 & 0x0F
        paragraph = b1 | (b2 << 8)
        byte_offset = b3
        linear_offset = (paragraph * 16) + byte_offset
        fixups.append(
            FlexOsFixup(
                group_src=group_src,
                group_dst=group_dst,
                paragraph=paragraph,
                byte_offset=byte_offset,
                linear_offset=linear_offset,
            )
        )
        pos += 4
    return tuple(fixups)


def parse_flexos_286(data: bytes, source: str = "<bytes>") -> FlexOs286Image:
    """Parse a Digital Research / IBM 4690 FlexOS .286 binary."""
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise FlexOs286Error("Input must be bytes-like")
    buf = bytes(data)
    if len(buf) < HEADER_SIZE:
        raise FlexOs286Error(f"Truncated .286 header ({len(buf)} < {HEADER_SIZE} bytes)")
    for prefix in _REJECT_PREFIXES:
        if buf.startswith(prefix):
            raise FlexOs286Error(f"Input is not a FlexOS .286 binary (matched {prefix!r})")

    sha = hashlib.sha256(buf).hexdigest()

    if _is_flat32_header(buf):
        _u0, u1, _u2, u3 = struct.unpack_from("<IIII", buf, 0)
        code_size = u1 & 0x00FFFFFF
        code_flags = (u1 >> 24) & 0xFF
        data_size = u3
        code_off = HEADER_SIZE
        data_off = HEADER_SIZE + code_size
        code_bytes = buf[code_off : code_off + code_size]
        data_bytes = buf[data_off : data_off + data_size] if data_size > 0 else b""
        groups: list[FlexOsGroup] = [
            FlexOsGroup(
                index=0,
                group_type=1,
                type_name="CODE",
                length_paragraphs=(code_size + 15) // 16,
                length_bytes=code_size,
                base_paragraph=0,
                min_paragraphs=(code_size + 15) // 16,
                max_paragraphs=(code_size + 15) // 16,
                file_offset=code_off,
                data=code_bytes,
            )
        ]
        if data_size > 0:
            groups.append(
                FlexOsGroup(
                    index=1,
                    group_type=2,
                    type_name="DATA",
                    length_paragraphs=(data_size + 15) // 16,
                    length_bytes=data_size,
                    base_paragraph=0,
                    min_paragraphs=(data_size + 15) // 16,
                    max_paragraphs=(data_size + 15) // 16,
                    file_offset=data_off,
                    data=data_bytes,
                )
            )
        strings = _extract_ascii_strings([data_bytes, code_bytes])
        return FlexOs286Image(
            source=source,
            sha256=sha,
            variant="flat32",
            header_flags=buf[127],
            fixup_count_hint=0,
            groups=tuple(groups),
            fixups=(),
            rll_symbols=(),
            rll_records=(),
            entry_offset=0,
            code_bytes=code_bytes,
            data_bytes=data_bytes,
            strings=strings,
            fastload_marker=None,
            fastload_bytes=0,
            code_flags=code_flags,
        )

    decoded = _decode_standard_groups(buf)
    if decoded is None:
        raise FlexOs286Error(f"Invalid FlexOS .286 header in {source}")
    raw_groups, fastload_bytes = decoded
    fastload_marker, _ = _fastload_info(buf)
    header_flags = buf[127]
    fixup_count_hint = struct.unpack_from("<H", buf, 125)[0]

    # Determine whether SHARED (type 8) is file-backed in this image.
    with_shared_total = HEADER_SIZE + fastload_bytes + sum(
        g[1] * 16 for g in raw_groups if g[0] in FILE_BACKED_BASE_TYPES or g[0] == 8
    )
    shared_is_file_backed = (fastload_marker is None) and (with_shared_total <= len(buf))

    cursor = HEADER_SIZE + fastload_bytes
    groups_out: list[FlexOsGroup] = []
    code_chunks: list[bytes] = []
    data_chunks: list[bytes] = []

    for idx, (g_type, g_len_para, base_para, min_para, max_para) in enumerate(raw_groups):
        if g_type == 0:
            continue
        length_bytes = g_len_para * 16
        is_file_backed = (g_type in FILE_BACKED_BASE_TYPES) or (g_type == 8 and shared_is_file_backed)
        if is_file_backed and length_bytes > 0:
            if cursor + length_bytes > len(buf):
                raise FlexOs286Error(
                    f"Group {idx} ({GROUP_TYPE_NAMES.get(g_type, g_type)}) overflows image in {source}"
                )
            g_data = buf[cursor : cursor + length_bytes]
            g_off = cursor
            cursor += length_bytes
            if g_type in CODE_GROUP_TYPES:
                code_chunks.append(g_data)
            elif g_type in (2, 3, 8):
                data_chunks.append(g_data)
        else:
            g_data = b""
            g_off = 0

        groups_out.append(
            FlexOsGroup(
                index=idx,
                group_type=g_type,
                type_name=GROUP_TYPE_NAMES.get(g_type, f"TYPE_{g_type}"),
                length_paragraphs=g_len_para,
                length_bytes=length_bytes,
                base_paragraph=base_para,
                min_paragraphs=min_para,
                max_paragraphs=max_para,
                file_offset=g_off,
                data=g_data,
            )
        )

    code_bytes = b"".join(code_chunks)
    data_bytes = b"".join(data_chunks)

    fixups: tuple[FlexOsFixup, ...] = ()
    if header_flags == 0x80:
        hint_offset = fixup_count_hint * 128
        if 0 < hint_offset < len(buf) and hint_offset >= cursor:
            fixup_start = hint_offset
        else:
            fixup_start = cursor
        fixups = _decode_fixups(buf, fixup_start)

    rll_records, entry_offset = _extract_rll_symbols(code_bytes)
    rll_symbols = tuple(r.name for r in rll_records)

    if fastload_marker is not None:
        variant = "fastload"
    elif header_flags == 0x80:
        variant = "relocatable"
    else:
        variant = "standard"

    strings = _extract_ascii_strings([data_bytes, code_bytes])

    return FlexOs286Image(
        source=source,
        sha256=sha,
        variant=variant,
        header_flags=header_flags,
        fixup_count_hint=fixup_count_hint,
        groups=tuple(groups_out),
        fixups=fixups,
        rll_symbols=rll_symbols,
        rll_records=rll_records,
        entry_offset=entry_offset,
        code_bytes=code_bytes,
        data_bytes=data_bytes,
        strings=strings,
        fastload_marker=fastload_marker,
        fastload_bytes=fastload_bytes,
        code_flags=0,
    )


def read_flexos_286(path: str | Path) -> FlexOs286Image:
    """Read and parse a FlexOS .286 binary from disk."""
    p = Path(path)
    return parse_flexos_286(p.read_bytes(), source=str(p))
