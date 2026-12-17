"""Pure-stdlib OpenVMS POLYCENTER Software Installation (.pcsi) unpacker.

Parses OpenVMS ``.pcsi`` sequential containers (``0xFFFF`` stream header +
ASN.1 BER ``[APPLICATION 20]`` ``0x74`` indefinite-length constructed tree),
recovering kit generator headers, product identity, Product Description
Language (PDL) manifests, 171-byte member attribute descriptors, and
multi-chunk member payloads without external tools or target execution.
"""
from __future__ import annotations

from dataclasses import dataclass
import os
from pathlib import Path
import re
import struct
from typing import Optional, Union

from .backup import (
    DEFAULT_MAX_FILES,
    DEFAULT_MAX_OUTPUT,
    vms_path_to_relpath,
    vms_time_to_iso,
)

PCSI_MAGIC_PREFIX = b"\xff\xff\x74"
MAX_BER_DEPTH = 24
MAX_BER_NODES = 500_000

_PDL_FILE_RE = re.compile(
    r"\bfile\s+(\S+).*?\bsize\s+(\d+)(?:.*?\bsource\s+(\S+))?",
    re.IGNORECASE | re.DOTALL,
)


class PcsiError(ValueError):
    """Raised when an OpenVMS PCSI container is malformed or unsafe."""


def is_pcsi_container(data: Union[bytes, bytearray, memoryview]) -> bool:
    """Return True when ``data`` starts with the OpenVMS ``.pcsi`` BER header."""
    if len(data) < 32:
        return False
    if bytes(data[:3]) != PCSI_MAGIC_PREFIX:
        return False
    return b"PCSI$" in bytes(data[:64])


@dataclass(frozen=True)
class _BerNode:
    tag_byte: int
    tag_class: int
    tag_num: int
    constructed: bool
    offset: int
    span: int
    children: tuple["_BerNode", ...] = ()
    value_range: Optional[tuple[int, int]] = None


def _parse_ber_stream(
    buf: bytes,
    pos: int,
    end: int,
    *,
    depth: int = 0,
    indefinite: bool = False,
    counter: Optional[list[int]] = None,
) -> tuple[tuple[_BerNode, ...], int]:
    if depth > MAX_BER_DEPTH:
        raise PcsiError(f"ASN.1 BER nesting depth exceeds {MAX_BER_DEPTH} at offset {pos}")
    if counter is None:
        counter = [0]

    nodes: list[_BerNode] = []
    while pos < end:
        if indefinite:
            if pos + 2 <= end and buf[pos] == 0x00 and buf[pos + 1] == 0x00:
                return tuple(nodes), pos + 2
        elif depth == 0 and buf[pos] == 0x00:
            # Trailing block padding at top level
            break

        counter[0] += 1
        if counter[0] > MAX_BER_NODES:
            raise PcsiError(f"ASN.1 BER node count exceeds {MAX_BER_NODES}")

        start = pos
        b0 = buf[pos]
        pos += 1
        tag_class = (b0 >> 6) & 0x03
        constructed = bool(b0 & 0x20)
        tag_num = b0 & 0x1F
        if tag_num == 0x1F:
            tag_num = 0
            steps = 0
            while True:
                if pos >= end or steps > 5:
                    raise PcsiError(f"Truncated or oversized high-tag BER number at {start}")
                nb = buf[pos]
                pos += 1
                steps += 1
                tag_num = (tag_num << 7) | (nb & 0x7F)
                if not (nb & 0x80):
                    break

        if pos >= end:
            raise PcsiError(f"Truncated BER length byte at {start}")
        lb = buf[pos]
        pos += 1

        if lb == 0x80:
            if not constructed:
                raise PcsiError(f"Primitive BER tag 0x{b0:02x} cannot use indefinite length at {start}")
            children, pos = _parse_ber_stream(
                buf, pos, end, depth=depth + 1, indefinite=True, counter=counter
            )
            nodes.append(
                _BerNode(
                    tag_byte=b0,
                    tag_class=tag_class,
                    tag_num=tag_num,
                    constructed=True,
                    offset=start,
                    span=pos - start,
                    children=children,
                )
            )
        else:
            if lb & 0x80:
                nbytes = lb & 0x7F
                if nbytes == 0 or nbytes > 4 or pos + nbytes > end:
                    raise PcsiError(f"Invalid BER definite length width {nbytes} at {start}")
                length = int.from_bytes(buf[pos : pos + nbytes], "big")
                pos += nbytes
            else:
                length = lb
            val_end = pos + length
            if val_end > end:
                raise PcsiError(f"Truncated BER value at {start} ({val_end} > {end})")
            if constructed:
                children, _ = _parse_ber_stream(
                    buf, pos, val_end, depth=depth + 1, indefinite=False, counter=counter
                )
                nodes.append(
                    _BerNode(
                        tag_byte=b0,
                        tag_class=tag_class,
                        tag_num=tag_num,
                        constructed=True,
                        offset=start,
                        span=val_end - start,
                        children=children,
                    )
                )
            else:
                nodes.append(
                    _BerNode(
                        tag_byte=b0,
                        tag_class=tag_class,
                        tag_num=tag_num,
                        constructed=False,
                        offset=start,
                        span=val_end - start,
                        value_range=(pos, val_end),
                    )
                )
            pos = val_end

    if indefinite:
        raise PcsiError("Unterminated indefinite-length BER container (missing 0x0000 EOC)")
    return tuple(nodes), pos


def _node_bytes(buf: bytes, node: _BerNode) -> bytes:
    if node.value_range is None:
        return b""
    s, e = node.value_range
    return buf[s:e]


@dataclass(frozen=True)
class PcsiMember:
    """Metadata and payload slices for one file inside an OpenVMS PCSI kit."""

    index: int
    source_vms_path: str
    install_vms_path: Optional[str]
    rel_path: str
    size_bytes: int
    size_blocks: int
    pdl_blocks: Optional[int]
    created_iso: Optional[str]
    revised_iso: Optional[str]
    chunk_count: int
    data_chunks: tuple[tuple[int, int], ...]

    def to_dict(self) -> dict:
        return {
            "index": self.index,
            "source_vms_path": self.source_vms_path,
            "install_vms_path": self.install_vms_path,
            "rel_path": self.rel_path,
            "size_bytes": self.size_bytes,
            "size_blocks": self.size_blocks,
            "pdl_blocks": self.pdl_blocks,
            "created_iso": self.created_iso,
            "revised_iso": self.revised_iso,
            "chunk_count": self.chunk_count,
        }


@dataclass(frozen=True)
class PcsiArchive:
    """Parsed OpenVMS PCSI sequential kit."""

    path: str
    file_size: int
    ber_end_offset: int
    trailing_zero_pad: int
    format_major: int
    format_minor: int
    magic_ident: str
    generator: str
    producer: str
    base_system: str
    product_name: str
    version_prefix: str
    version_major: int
    version_minor: int
    kit_type_code: int
    pdl_lines: tuple[str, ...]
    members: tuple[PcsiMember, ...]
    _raw: bytes

    @property
    def version(self) -> str:
        return f"{self.version_prefix}{self.version_major}.{self.version_minor}"

    def read_member(self, key: Union[int, str, PcsiMember]) -> bytes:
        target = self._resolve_member(key)
        out = bytearray()
        for s, e in target.data_chunks:
            out.extend(self._raw[s:e])
        return bytes(out)

    def _resolve_member(self, key: Union[int, str, PcsiMember]) -> PcsiMember:
        if isinstance(key, PcsiMember):
            return key
        if isinstance(key, int):
            if 0 <= key < len(self.members):
                return self.members[key]
            raise KeyError(f"PCSI member index out of range: {key}")
        norm = key.strip()
        for m in self.members:
            if (
                m.source_vms_path == norm
                or m.install_vms_path == norm
                or m.rel_path == norm
                or m.rel_path.upper() == norm.upper()
            ):
                return m
        raise KeyError(f"PCSI member not found: {key!r}")

    def to_dict(self) -> dict:
        return {
            "path": self.path,
            "file_size": self.file_size,
            "ber_end_offset": self.ber_end_offset,
            "trailing_zero_pad": self.trailing_zero_pad,
            "format_major": self.format_major,
            "format_minor": self.format_minor,
            "magic_ident": self.magic_ident,
            "generator": self.generator,
            "producer": self.producer,
            "base_system": self.base_system,
            "product_name": self.product_name,
            "version": self.version,
            "kit_type_code": self.kit_type_code,
            "pdl_line_count": len(self.pdl_lines),
            "member_count": len(self.members),
            "members": [m.to_dict() for m in self.members],
        }


def _parse_pdl_file_map(pdl_lines: tuple[str, ...]) -> dict[str, tuple[str, int]]:
    """Map ``source_vms_path`` (upper-cased) to ``(install_vms_path, size_blocks)``."""
    joined = "\n".join(pdl_lines)
    mapping: dict[str, tuple[str, int]] = {}
    for stmt in joined.split(";"):
        m = _PDL_FILE_RE.search(stmt)
        if not m:
            continue
        install_path = m.group(1).strip()
        blocks = int(m.group(2))
        source_path = (m.group(3) or install_path).strip()
        mapping[source_path.upper()] = (install_path, blocks)
    return mapping


def parse_pcsi(
    data: bytes,
    path: str = "<memory>",
    *,
    max_files: int = DEFAULT_MAX_FILES,
) -> PcsiArchive:
    """Parse an OpenVMS ``.pcsi`` sequential container from bytes."""
    if not is_pcsi_container(data):
        raise PcsiError(f"{path}: invalid OpenVMS PCSI header")

    roots, end_pos = _parse_ber_stream(data, 2, len(data))
    if not roots or roots[0].tag_byte != 0x74:
        raise PcsiError(f"{path}: missing 0x74 PCSI root BER node")

    trailing = data[end_pos:]
    if any(b != 0 for b in trailing):
        raise PcsiError(f"{path}: non-zero trailing data after PCSI BER root at {end_pos}")

    root = roots[0]
    fmt_major = 0
    fmt_minor = 0
    magic_ident = ""
    generator = ""
    producer = ""
    base_system = ""
    product_name = ""
    ver_prefix = ""
    ver_major = 0
    ver_minor = 0
    kit_type = 0
    pdl_lines: list[str] = []
    members: list[PcsiMember] = []

    for child in root.children:
        if child.tag_byte == 0xA0:
            for sub in child.children:
                raw = _node_bytes(data, sub)
                if sub.tag_byte == 0x80 and raw:
                    fmt_major = int.from_bytes(raw, "big")
                elif sub.tag_byte == 0x81 and raw:
                    fmt_minor = int.from_bytes(raw, "big")
                elif sub.tag_byte == 0x82:
                    magic_ident = raw.decode("latin-1", errors="replace")
                elif sub.tag_byte == 0xA3 and sub.children:
                    gen_raw = _node_bytes(data, sub.children[0])
                    if len(gen_raw) > 1 and gen_raw[0] < 32:
                        gen_raw = gen_raw[1:]
                    generator = gen_raw.decode("latin-1", errors="replace").strip()
        elif child.tag_byte == 0xA2:
            for app_node in child.children:
                if app_node.tag_byte != 0x61:
                    continue
                for g in app_node.children:
                    if g.tag_byte == 0xA6:
                        for id_item in g.children:
                            val = _node_bytes(data, id_item)
                            if id_item.tag_byte == 0x80:
                                producer = val.decode("latin-1", errors="replace").strip()
                            elif id_item.tag_byte == 0x81:
                                base_system = val.decode("latin-1", errors="replace").strip()
                            elif id_item.tag_byte == 0x82:
                                product_name = val.decode("latin-1", errors="replace").strip()
                            elif id_item.tag_byte == 0x83:
                                ver_prefix = val.decode("latin-1", errors="replace").strip()
                            elif id_item.tag_byte == 0x84 and val:
                                ver_major = int.from_bytes(val, "big")
                            elif id_item.tag_byte == 0x85 and val:
                                ver_minor = int.from_bytes(val, "big")
                            elif id_item.tag_byte == 0x88 and val:
                                kit_type = int.from_bytes(val, "big")
                    elif g.tag_byte == 0xAF:
                        for sec in g.children:
                            if sec.tag_byte == 0xA6:
                                for line_node in sec.children:
                                    if line_node.tag_byte == 0xD4:
                                        pdl_lines.append(
                                            _node_bytes(data, line_node).decode("latin-1", errors="replace")
                                        )
                        pdl_map = _parse_pdl_file_map(tuple(pdl_lines))
                        for sec in g.children:
                            if sec.tag_byte != 0xA8:
                                continue
                            for seq in sec.children:
                                if seq.tag_byte != 0x30:
                                    continue
                                if len(members) >= max_files:
                                    raise PcsiError(f"{path}: member count exceeds limit ({max_files})")
                                src_name = ""
                                attr_bytes = b""
                                chunks: list[tuple[int, int]] = []
                                total_bytes = 0
                                for fnode in seq.children:
                                    if fnode.tag_byte == 0x81:
                                        src_name = _node_bytes(data, fnode).decode("latin-1", errors="replace").strip()
                                    elif fnode.tag_byte == 0xA2 and fnode.children:
                                        attr_bytes = _node_bytes(data, fnode.children[0])
                                    elif fnode.tag_byte == 0xA3:
                                        for cnode in fnode.children:
                                            if cnode.value_range is not None:
                                                s, e = cnode.value_range
                                                chunks.append((s, e))
                                                total_bytes += e - s
                                if not src_name:
                                    continue
                                rel_path = vms_path_to_relpath(src_name)
                                cre_iso: Optional[str] = None
                                rev_iso: Optional[str] = None
                                if len(attr_bytes) >= 63:
                                    cre_ticks, rev_ticks = struct.unpack_from("<QQ", attr_bytes, 47)
                                    cre_iso = vms_time_to_iso(cre_ticks)
                                    rev_iso = vms_time_to_iso(rev_ticks)
                                pdl_info = pdl_map.get(src_name.upper())
                                members.append(
                                    PcsiMember(
                                        index=len(members),
                                        source_vms_path=src_name,
                                        install_vms_path=pdl_info[0] if pdl_info else None,
                                        rel_path=rel_path,
                                        size_bytes=total_bytes,
                                        size_blocks=(total_bytes + 511) // 512,
                                        pdl_blocks=pdl_info[1] if pdl_info else None,
                                        created_iso=cre_iso,
                                        revised_iso=rev_iso,
                                        chunk_count=len(chunks),
                                        data_chunks=tuple(chunks),
                                    )
                                )

    return PcsiArchive(
        path=path,
        file_size=len(data),
        ber_end_offset=end_pos,
        trailing_zero_pad=len(data) - end_pos,
        format_major=fmt_major,
        format_minor=fmt_minor,
        magic_ident=magic_ident,
        generator=generator,
        producer=producer,
        base_system=base_system,
        product_name=product_name,
        version_prefix=ver_prefix,
        version_major=ver_major,
        version_minor=ver_minor,
        kit_type_code=kit_type,
        pdl_lines=tuple(pdl_lines),
        members=tuple(members),
        _raw=data,
    )


def read_pcsi(
    path: Union[str, Path],
    *,
    max_files: int = DEFAULT_MAX_FILES,
) -> PcsiArchive:
    """Read and parse an OpenVMS ``.pcsi`` container from disk."""
    p = Path(path)
    return parse_pcsi(p.read_bytes(), str(p), max_files=max_files)


def _check_no_symlinks(root: Path, dest: Path) -> None:
    if root.is_symlink():
        raise PcsiError(f"Refusing to extract into symlink root: {root}")
    cur = root
    for part in dest.relative_to(root).parts:
        cur = cur / part
        if cur.is_symlink():
            raise PcsiError(f"Refusing to traverse symlink during PCSI extraction: {cur}")


def extract_pcsi(
    archive: Union[str, Path, PcsiArchive],
    output_dir: Union[str, Path],
    *,
    overwrite: bool = False,
    max_output: int = DEFAULT_MAX_OUTPUT,
    max_files: int = DEFAULT_MAX_FILES,
) -> list[dict]:
    """Safely extract all file members from an OpenVMS ``.pcsi`` archive."""
    kit = archive if isinstance(archive, PcsiArchive) else read_pcsi(archive, max_files=max_files)
    out_root = Path(output_dir)
    if out_root.exists() and out_root.is_symlink():
        raise PcsiError(f"Output directory is a symlink: {out_root}")
    out_root.mkdir(parents=True, exist_ok=True)
    resolved_root = out_root.resolve()

    extracted: list[dict] = []
    seen_dests: set[Path] = set()
    total_written = 0
    for member in kit.members:
        if len(extracted) >= max_files:
            raise PcsiError(f"Extraction file count exceeds limit ({max_files})")
        rel_out = member.rel_path
        dest = out_root / rel_out
        if dest in seen_dests:
            rel_out = f"{member.rel_path}.__gen{member.index}"
            dest = out_root / rel_out
        _check_no_symlinks(out_root, dest)
        resolved_dest = dest.parent.resolve() / dest.name
        if not str(resolved_dest).startswith(str(resolved_root) + os.sep):
            raise PcsiError(f"Path traversal blocked for PCSI member: {member.source_vms_path!r}")
        if dest.exists() and not overwrite:
            raise PcsiError(f"Refusing to overwrite existing file: {dest}")
        seen_dests.add(dest)

        payload = kit.read_member(member)
        total_written += len(payload)
        if total_written > max_output:
            raise PcsiError(f"Extracted byte budget exceeded ({total_written} > {max_output})")

        dest.parent.mkdir(parents=True, exist_ok=True)
        _check_no_symlinks(out_root, dest)
        dest.write_bytes(payload)
        extracted.append(
            {
                "index": member.index,
                "source_vms_path": member.source_vms_path,
                "install_vms_path": member.install_vms_path,
                "rel_path": rel_out,
                "output_path": str(dest),
                "size_bytes": len(payload),
            }
        )
    return extracted
