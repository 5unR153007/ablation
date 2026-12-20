"""Pure-stdlib Apple / macOS XAR (``xar!``) archive and ``.pkg`` installer parser.

Parses 28-byte big-endian ``xar!`` headers, inflates the XML Table of Contents
with bounded limits, verifies SHA-1 / SHA-256 archived and extracted heap
digests, inspects nested gzip-compressed CPIO ``Payload`` / ``Scripts`` via
``ablation.dynix.cpio``, and provides traversal-, symlink-, overwrite-, and
zip-bomb-safe member extraction.
"""
from __future__ import annotations

import argparse
import base64
import bz2
import hashlib
import json
import lzma
import os
import struct
import sys
import xml.etree.ElementTree as ET
import zlib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Set, Tuple, Union

XAR_MAGIC = b"xar!"
PBZX_MAGIC = b"pbzx"
BOM_MAGIC = b"BOMStore"
DEFAULT_MAX_XAR_OUTPUT = 256 * 1024 * 1024
MAX_XAR_TOC_BYTES = 16 * 1024 * 1024
MAX_XAR_MEMBERS = 100_000

_XAR_CKSUM_NAMES = {
    0: "none",
    1: "sha1",
    2: "md5",
    3: "sha256",
    4: "sha512",
}


class XarError(ValueError):
    """Raised when a macOS XAR archive fails static validation."""


@dataclass(frozen=True)
class XarMember:
    """One file or directory entry from a XAR XML Table of Contents."""

    path: str
    kind: str
    offset: int
    length: int
    size: int
    encoding: str
    archived_checksum_alg: str
    archived_checksum: str
    extracted_checksum_alg: str
    extracted_checksum: str

    def to_dict(self) -> Dict[str, object]:
        return {
            "path": self.path,
            "kind": self.kind,
            "offset": self.offset,
            "length": self.length,
            "size": self.size,
            "encoding": self.encoding,
            "archived_checksum": (
                f"{self.archived_checksum_alg}:{self.archived_checksum}"
                if self.archived_checksum
                else ""
            ),
            "extracted_checksum": (
                f"{self.extracted_checksum_alg}:{self.extracted_checksum}"
                if self.extracted_checksum
                else ""
            ),
        }


@dataclass
class XarCertificate:
    """Minimal DER-parsed X.509 certificate metadata from XAR XMLDSig/CMS."""

    sha256: str
    der_size: int
    common_names: List[str] = field(default_factory=list)
    organizations: List[str] = field(default_factory=list)
    org_units: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, object]:
        return {
            "sha256": self.sha256,
            "der_size": self.der_size,
            "common_names": list(self.common_names),
            "organizations": list(self.organizations),
            "org_units": list(self.org_units),
        }


@dataclass
class XarSignature:
    """Parsed <signature> or <x-signature> block from XAR TOC."""

    tag: str
    style: str
    offset: int
    size: int
    certificates: List[XarCertificate] = field(default_factory=list)

    def to_dict(self) -> Dict[str, object]:
        return {
            "tag": self.tag,
            "style": self.style,
            "offset": self.offset,
            "size": self.size,
            "certificate_count": len(self.certificates),
            "certificates": [c.to_dict() for c in self.certificates],
        }


@dataclass
class BomEntry:
    """Single entry decoded from an Apple BOMStore Paths B-tree."""

    path: str
    entry_type: int
    mode: int
    size: int
    crc32: int

    def to_dict(self) -> Dict[str, object]:
        return {
            "path": self.path,
            "type": {1: "file", 2: "dir", 3: "symlink", 4: "device"}.get(self.entry_type, f"type_{self.entry_type}"),
            "mode": oct(self.mode),
            "size": self.size,
            "crc32": f"0x{self.crc32:08x}" if self.crc32 else "",
        }


@dataclass
class BomArchive:
    """Parsed Apple BOMStore bill-of-materials archive."""

    version: int
    block_count: int
    vars: List[str]
    entries: List[BomEntry] = field(default_factory=list)

    def to_dict(self, *, include_entries: bool = False) -> Dict[str, object]:
        file_entries = [e for e in self.entries if e.entry_type == 1]
        dir_entries = [e for e in self.entries if e.entry_type == 2]
        out: Dict[str, object] = {
            "format": "apple_bomstore",
            "version": self.version,
            "block_count": self.block_count,
            "vars": list(self.vars),
            "entry_count": len(self.entries),
            "file_count": len(file_entries),
            "dir_count": len(dir_entries),
            "total_declared_bytes": sum(e.size for e in file_entries),
            "sample_paths": [e.path for e in self.entries[:25]],
        }
        if include_entries:
            out["entries"] = [e.to_dict() for e in self.entries]
        return out


@dataclass
class XarArchive:
    """Parsed macOS XAR archive."""

    source: str
    file_size: int
    sha256: str
    header_size: int
    version: int
    toc_compressed_size: int
    toc_uncompressed_size: int
    checksum_alg: str
    heap_offset: int
    toc_checksum_verified: Optional[bool]
    members: List[XarMember] = field(default_factory=list)
    signatures: List[XarSignature] = field(default_factory=list)
    data: bytes = field(repr=False, default=b"")

    def get_member(self, path: str) -> Optional[XarMember]:
        norm = path.lstrip("/")
        for m in self.members:
            if m.path == norm or m.path.endswith("/" + norm):
                return m
        return None

    def read_member_bytes(
        self,
        member: XarMember,
        *,
        verify_checksum: bool = True,
        max_output: int = DEFAULT_MAX_XAR_OUTPUT,
    ) -> bytes:
        if member.kind != "file":
            return b""
        start = self.heap_offset + member.offset
        end = start + member.length
        if start < self.heap_offset or end > len(self.data):
            raise XarError(f"{self.source}: member {member.path!r} heap slice out of bounds")
        raw = self.data[start:end]

        if verify_checksum and member.archived_checksum and member.archived_checksum_alg:
            if not _verify_digest(raw, member.archived_checksum_alg, member.archived_checksum):
                raise XarError(
                    f"{self.source}: archived checksum mismatch on {member.path!r}"
                )

        if member.size > max_output:
            raise XarError(
                f"{self.source}: member {member.path!r} size {member.size} exceeds max_output"
            )

        enc = member.encoding.lower()
        if "gzip" in enc or "zlib" in enc:
            # XAR uses zlib stream (or gzip stream) for application/x-gzip
            try:
                dobj = zlib.decompressobj(zlib.MAX_WBITS | 32)
                out = dobj.decompress(raw, max_output + 1) + dobj.flush()
            except zlib.error:
                dobj = zlib.decompressobj()
                out = dobj.decompress(raw, max_output + 1) + dobj.flush()
        elif "bzip2" in enc:
            out = bz2.decompress(raw)
        elif "lzma" in enc or "xz" in enc:
            out = lzma.decompress(raw)
        else:
            out = raw

        if len(out) > max_output:
            raise XarError(f"{self.source}: decoded member {member.path!r} exceeds max_output")
        if verify_checksum and member.extracted_checksum and member.extracted_checksum_alg:
            if not _verify_digest(out, member.extracted_checksum_alg, member.extracted_checksum):
                raise XarError(
                    f"{self.source}: extracted checksum mismatch on {member.path!r}"
                )
        return out

    def inspect_payload_cpio(self) -> Dict[str, object]:
        """Inspect nested gzip+cpio or pbzx+cpio Payload / Scripts archives if present."""
        from ablation.dynix.cpio import parse_cpio

        out: Dict[str, object] = {}
        for m in self.members:
            base = Path(m.path).name
            if m.kind != "file" or base not in ("Payload", "Scripts"):
                continue
            blob = self.read_member_bytes(m, verify_checksum=True)
            cpio_raw: Optional[bytes] = None
            container_kind = ""
            if blob[:2] == b"\x1f\x8b":
                dobj = zlib.decompressobj(16 + zlib.MAX_WBITS)
                cpio_raw = dobj.decompress(blob, DEFAULT_MAX_XAR_OUTPUT + 1) + dobj.flush()
                container_kind = "gzip"
            elif blob[:4] == PBZX_MAGIC:
                cpio_raw = decompress_pbzx(blob, max_output=DEFAULT_MAX_XAR_OUTPUT)
                container_kind = "pbzx"
            if cpio_raw is not None:
                if len(cpio_raw) > DEFAULT_MAX_XAR_OUTPUT:
                    raise XarError(f"{self.source}: nested {m.path} exceeds output limit")
                entries = parse_cpio(cpio_raw)
                out[m.path] = {
                    "compression": container_kind,
                    "cpio_format": entries[0].format_variant if entries else "empty",
                    "uncompressed_bytes": len(cpio_raw),
                    "entry_count": len(entries),
                    "sample_paths": [e.name for e in entries[:15]],
                }
        return out

    def inspect_bom(self, *, include_entries: bool = False) -> Dict[str, object]:
        """Inspect embedded Apple BOMStore (Bom) files without decompressing Payloads."""
        out: Dict[str, object] = {}
        for m in self.members:
            if m.kind != "file" or Path(m.path).name != "Bom":
                continue
            blob = self.read_member_bytes(m, verify_checksum=True)
            if blob[:8] == BOM_MAGIC:
                bom = parse_bom(blob)
                out[m.path] = bom.to_dict(include_entries=include_entries)
        return out

    def to_dict(
        self,
        *,
        include_members: bool = True,
        inspect_payloads: bool = False,
        inspect_bom: bool = False,
    ) -> Dict[str, object]:
        out: Dict[str, object] = {
            "source": self.source,
            "format": "apple_xar",
            "file_size": self.file_size,
            "sha256": self.sha256,
            "header_size": self.header_size,
            "version": self.version,
            "toc_compressed_size": self.toc_compressed_size,
            "toc_uncompressed_size": self.toc_uncompressed_size,
            "checksum_alg": self.checksum_alg,
            "heap_offset": f"0x{self.heap_offset:x}",
            "toc_checksum_verified": self.toc_checksum_verified,
            "member_count": len(self.members),
            "file_count": sum(1 for m in self.members if m.kind == "file"),
            "dir_count": sum(1 for m in self.members if m.kind == "directory"),
            "signatures": [s.to_dict() for s in self.signatures],
        }
        if inspect_bom:
            out["bom_archives"] = self.inspect_bom()
        if inspect_payloads:
            out["nested_payloads"] = self.inspect_payload_cpio()
        if include_members:
            out["members"] = [m.to_dict() for m in self.members]
        return out


def _verify_digest(data: bytes, alg: str, expected_hex: str) -> bool:
    name = alg.lower().replace("-", "")
    if name not in ("sha1", "sha256", "sha512", "md5"):
        return True
    calc = hashlib.new(name, data).hexdigest()
    return calc.lower() == expected_hex.strip().lower()


def _extract_der_rdns(der: bytes) -> Dict[str, List[str]]:
    oid_map = {
        b"\x06\x03\x55\x04\x03": "common_names",
        b"\x06\x03\x55\x04\x0a": "organizations",
        b"\x06\x03\x55\x04\x0b": "org_units",
    }
    res: Dict[str, List[str]] = {v: [] for v in oid_map.values()}
    n = len(der)
    for oid, key in oid_map.items():
        pos = 0
        seen = res[key]
        while True:
            idx = der.find(oid, pos)
            if idx == -1:
                break
            pos = idx + len(oid)
            if pos + 2 >= n:
                break
            tag = der[pos]
            if tag not in (0x0C, 0x13, 0x14, 0x16, 0x1E):
                continue
            lb = der[pos + 1]
            if lb < 0x80:
                slen, voff = lb, pos + 2
            elif lb == 0x81 and pos + 3 <= n:
                slen, voff = der[pos + 2], pos + 3
            else:
                continue
            if slen <= 0 or voff + slen > n:
                continue
            raw_v = der[voff : voff + slen]
            txt = (
                raw_v.decode("utf-16-be", errors="ignore").strip()
                if tag == 0x1E
                else raw_v.decode("utf-8", errors="replace").strip()
            )
            if txt and txt not in seen:
                seen.append(txt)
    return res


def _parse_toc_signatures(toc_el: ET.Element) -> List[XarSignature]:
    sigs: List[XarSignature] = []
    for child in toc_el:
        local = child.tag.rsplit("}", 1)[-1]
        if local not in ("signature", "x-signature"):
            continue
        style = child.attrib.get("style", "")
        off = int(child.findtext("offset") or "0")
        sz = int(child.findtext("size") or "0")
        certs: List[XarCertificate] = []
        for elem in child.iter():
            if elem.tag.rsplit("}", 1)[-1] == "X509Certificate" and elem.text:
                b64 = "".join(elem.text.split())
                try:
                    der = base64.b64decode(b64, validate=False)
                except Exception:
                    continue
                rdns = _extract_der_rdns(der)
                certs.append(
                    XarCertificate(
                        sha256=hashlib.sha256(der).hexdigest(),
                        der_size=len(der),
                        common_names=rdns["common_names"],
                        organizations=rdns["organizations"],
                        org_units=rdns["org_units"],
                    )
                )
        sigs.append(XarSignature(tag=local, style=style, offset=off, size=sz, certificates=certs))
    return sigs


def decompress_pbzx(data: bytes, *, max_output: int = DEFAULT_MAX_XAR_OUTPUT) -> bytes:
    """Decompress an Apple ``pbzx`` chunked XZ/raw stream with strict byte-ceiling enforcement."""
    if len(data) < 12 or data[:4] != PBZX_MAGIC:
        raise XarError("Not a valid pbzx stream")
    _flags = struct.unpack_from(">Q", data, 4)[0]
    pos = 12
    n = len(data)
    out_chunks: List[bytes] = []
    total = 0
    while pos + 16 <= n:
        uncomp_sz, comp_sz = struct.unpack_from(">QQ", data, pos)
        pos += 16
        if comp_sz == 0 or pos + comp_sz > n:
            raise XarError(f"Truncated pbzx chunk at offset 0x{pos:x}")
        chunk = data[pos : pos + comp_sz]
        pos += comp_sz
        if comp_sz == uncomp_sz and chunk[:6] != b"\xfd7zXZ\x00":
            dec = chunk
        else:
            dec = lzma.decompress(chunk)
        total += len(dec)
        if total > max_output:
            raise XarError(f"pbzx output exceeds safety limit ({total} > {max_output})")
        out_chunks.append(dec)
    return b"".join(out_chunks)


def parse_bom(data: bytes) -> BomArchive:
    """Pure-stdlib Apple BOMStore bill-of-materials parser (decodes Paths B-tree)."""
    if len(data) < 32 or data[:8] != BOM_MAGIC:
        raise XarError("Not an Apple BOMStore archive")
    _magic, ver, nblocks, idx_off, idx_len, vars_off, _vars_len = struct.unpack_from(">8sIIIIII", data, 0)
    if idx_off + 4 > len(data) or vars_off + 4 > len(data):
        raise XarError("Invalid BOMStore table offsets")

    n_entries = struct.unpack_from(">I", data, idx_off)[0]
    if idx_off + 4 + n_entries * 8 > len(data):
        raise XarError("Truncated BOMStore block table")
    blocks: List[Tuple[int, int]] = []
    for i in range(n_entries):
        addr, length = struct.unpack_from(">II", data, idx_off + 4 + i * 8)
        blocks.append((addr, length))

    n_vars = struct.unpack_from(">I", data, vars_off)[0]
    pos = vars_off + 4
    vars_map: Dict[str, int] = {}
    for _ in range(n_vars):
        if pos + 5 > len(data):
            break
        blk_idx, name_len = struct.unpack_from(">IB", data, pos)
        pos += 5
        if pos + name_len > len(data):
            break
        vname = data[pos : pos + name_len].decode("ascii", errors="replace")
        pos += name_len
        vars_map[vname] = blk_idx

    entries: List[BomEntry] = []
    if "Paths" in vars_map and vars_map["Paths"] < len(blocks):
        p_addr, p_len = blocks[vars_map["Paths"]]
        if p_len >= 21 and p_addr + 21 <= len(data) and data[p_addr : p_addr + 4] == b"tree":
            _tm, _tv, root_blk, _nodesz, _pcnt, _unk = struct.unpack_from(">4sIIIIB", data, p_addr)
            # Walk down to leftmost leaf
            blk = root_blk
            visited: Set[int] = set()
            while 0 < blk < len(blocks) and blk not in visited:
                visited.add(blk)
                na, nl = blocks[blk]
                if nl < 12 or na + nl > len(data):
                    break
                is_leaf, count, fwd, _bwd = struct.unpack_from(">HHII", data, na)
                if is_leaf:
                    break
                if count == 0 or na + 16 > len(data):
                    break
                blk = struct.unpack_from(">I", data, na + 12)[0]

            # Iterate leaf chain via forward pointers
            raw_nodes: List[Tuple[int, int, str, int, int, int, int]] = []
            leaf_visited: Set[int] = set()
            while 0 < blk < len(blocks) and blk not in leaf_visited:
                leaf_visited.add(blk)
                na, nl = blocks[blk]
                if nl < 12 or na + nl > len(data):
                    break
                is_leaf, count, fwd, _bwd = struct.unpack_from(">HHII", data, na)
                if not is_leaf:
                    break
                for j in range(count):
                    eoff = na + 12 + j * 8
                    if eoff + 8 > na + nl:
                        break
                    val_idx, key_idx = struct.unpack_from(">II", data, eoff)
                    if key_idx >= len(blocks) or val_idx >= len(blocks):
                        continue
                    ka, kl = blocks[key_idx]
                    va, vl = blocks[val_idx]
                    if kl < 5 or ka + kl > len(data) or vl < 8 or va + vl > len(data):
                        continue
                    parent_id = struct.unpack_from(">I", data, ka)[0]
                    fname = data[ka + 4 : ka + kl].rstrip(b"\x00").decode("utf-8", errors="replace")
                    file_id, info_idx = struct.unpack_from(">II", data, va)
                    etype = mode = fsize = crc32 = 0
                    if info_idx < len(blocks):
                        ia, il = blocks[info_idx]
                        if il >= 23 and ia + il <= len(data):
                            etype = data[ia]
                            mode = struct.unpack_from(">H", data, ia + 4)[0]
                            fsize = struct.unpack_from(">I", data, ia + 18)[0]
                            if il >= 27:
                                crc32 = struct.unpack_from(">I", data, ia + 23)[0]
                    raw_nodes.append((file_id, parent_id, fname, etype, mode, fsize, crc32))
                blk = fwd

            # Reconstruct full paths from parent_id chain
            by_id: Dict[int, Tuple[int, str]] = {fid: (pid, fn) for fid, pid, fn, *_ in raw_nodes}
            for fid, pid, fn, etype, mode, fsize, crc32 in raw_nodes:
                parts = [fn]
                cur = pid
                guard = 0
                while cur in by_id and guard < 64:
                    p_parent, p_name = by_id[cur]
                    parts.append(p_name)
                    if p_parent == 0 or p_parent == cur:
                        break
                    cur = p_parent
                    guard += 1
                parts.reverse()
                full_path = "/".join(parts)
                if full_path.startswith("./") and len(full_path) > 2:
                    pass
                entries.append(BomEntry(path=full_path, entry_type=etype, mode=mode, size=fsize, crc32=crc32))

    return BomArchive(version=ver, block_count=nblocks, vars=list(vars_map.keys()), entries=entries)


def is_xar_archive(data: bytes) -> bool:
    """Return True if *data* begins with the Apple ``xar!`` signature."""
    return len(data) >= 28 and data[:4] == XAR_MAGIC


def _walk_toc_files(node: ET.Element, prefix: str, out: List[XarMember]) -> None:
    for child in node.findall("file"):
        if len(out) >= MAX_XAR_MEMBERS:
            break
        name = (child.findtext("name") or "").strip()
        if not name or name in (".", "..") or "/" in name or "\\" in name:
            continue
        rel = f"{prefix}/{name}" if prefix else name
        kind = (child.findtext("type") or "file").strip()
        data_el = child.find("data")
        offset = length = size = 0
        encoding = ""
        arc_alg = arc_hex = ext_alg = ext_hex = ""
        if data_el is not None:
            offset = int(data_el.findtext("offset") or "0")
            length = int(data_el.findtext("length") or "0")
            size = int(data_el.findtext("size") or "0")
            enc_el = data_el.find("encoding")
            if enc_el is not None:
                encoding = enc_el.attrib.get("style", "")
            ac = data_el.find("archived-checksum")
            if ac is not None and ac.text:
                arc_alg = ac.attrib.get("style", "")
                arc_hex = ac.text.strip()
            ec = data_el.find("extracted-checksum")
            if ec is not None and ec.text:
                ext_alg = ec.attrib.get("style", "")
                ext_hex = ec.text.strip()
        out.append(
            XarMember(
                path=rel,
                kind=kind,
                offset=offset,
                length=length,
                size=size,
                encoding=encoding,
                archived_checksum_alg=arc_alg,
                archived_checksum=arc_hex,
                extracted_checksum_alg=ext_alg,
                extracted_checksum=ext_hex,
            )
        )
        _walk_toc_files(child, rel, out)


def parse_xar(data: bytes, *, source: str = "<memory>") -> XarArchive:
    """Parse an Apple XAR (``xar!``) archive from *data*."""
    if not is_xar_archive(data):
        raise XarError(f"{source}: not an Apple XAR archive (expected b'xar!')")

    _magic, hdr_sz, ver, toc_comp, toc_uncomp, cksum_id = struct.unpack_from(">4sHHQQI", data, 0)
    if hdr_sz < 28 or hdr_sz + toc_comp > len(data):
        raise XarError(f"{source}: invalid XAR header/TOC bounds")
    if toc_uncomp > MAX_XAR_TOC_BYTES:
        raise XarError(f"{source}: XAR TOC uncompressed size {toc_uncomp} exceeds safety limit")

    toc_compressed = data[hdr_sz : hdr_sz + toc_comp]
    try:
        dobj = zlib.decompressobj()
        toc_xml_bytes = dobj.decompress(toc_compressed, MAX_XAR_TOC_BYTES + 1) + dobj.flush()
    except zlib.error as exc:
        raise XarError(f"{source}: failed to decompress XAR TOC: {exc}") from exc
    if len(toc_xml_bytes) > MAX_XAR_TOC_BYTES:
        raise XarError(f"{source}: inflated XAR TOC exceeds {MAX_XAR_TOC_BYTES} bytes")

    # Reject XML DOCTYPE/ENTITY declarations before parsing
    if b"<!DOCTYPE" in toc_xml_bytes[:4096] or b"<!ENTITY" in toc_xml_bytes[:4096]:
        raise XarError(f"{source}: DTD/ENTITY declarations are not permitted in XAR TOC")

    try:
        root = ET.fromstring(toc_xml_bytes)
    except ET.ParseError as exc:
        raise XarError(f"{source}: invalid XAR TOC XML: {exc}") from exc

    heap_offset = hdr_sz + toc_comp
    cksum_alg = _XAR_CKSUM_NAMES.get(cksum_id, f"alg_{cksum_id}")
    toc_verified: Optional[bool] = None
    toc_el = root.find("toc")
    if toc_el is None:
        raise XarError(f"{source}: XAR XML missing <toc> element")

    ck_el = toc_el.find("checksum")
    if ck_el is not None and cksum_alg in ("sha1", "sha256", "sha512", "md5"):
        ck_off = int(ck_el.findtext("offset") or "0")
        ck_sz = int(ck_el.findtext("size") or "0")
        if heap_offset + ck_off + ck_sz <= len(data) and ck_sz > 0:
            stored = data[heap_offset + ck_off : heap_offset + ck_off + ck_sz].hex()
            toc_verified = _verify_digest(toc_compressed, cksum_alg, stored)

    members: List[XarMember] = []
    _walk_toc_files(toc_el, "", members)
    signatures = _parse_toc_signatures(toc_el)

    return XarArchive(
        source=source,
        file_size=len(data),
        sha256=hashlib.sha256(data).hexdigest(),
        header_size=hdr_sz,
        version=ver,
        toc_compressed_size=toc_comp,
        toc_uncompressed_size=toc_uncomp,
        checksum_alg=cksum_alg,
        heap_offset=heap_offset,
        toc_checksum_verified=toc_verified,
        members=members,
        signatures=signatures,
        data=data,
    )


def read_xar(path: Union[str, Path]) -> XarArchive:
    """Read and parse an Apple XAR archive from *path*."""
    p = Path(path)
    if not p.is_file():
        raise XarError(f"Not a regular file: {p}")
    return parse_xar(p.read_bytes(), source=str(p))


def extract_xar(
    archive: XarArchive,
    output_dir: Union[str, Path],
    *,
    verify_checksums: bool = True,
    overwrite: bool = False,
    max_total_bytes: int = DEFAULT_MAX_XAR_OUTPUT,
) -> List[Dict[str, object]]:
    """Safely extract all files from *archive* into *output_dir*."""
    out_dir = Path(output_dir)
    if out_dir.is_symlink():
        raise XarError(f"Refusing to extract into symlink directory: {out_dir}")
    out_dir.mkdir(parents=True, exist_ok=True)
    root_real = os.path.realpath(str(out_dir))

    written: List[Dict[str, object]] = []
    total = 0
    for m in archive.members:
        if m.kind != "file":
            continue
        rel = Path(*[seg for seg in m.path.split("/") if seg and seg != "."])
        if not rel.parts or any(seg == ".." for seg in rel.parts):
            raise XarError(f"Unsafe path in XAR archive: {m.path!r}")
        cur = out_dir
        for part in rel.parts:
            cur = cur / part
            if cur.is_symlink():
                raise XarError(f"Refusing to traverse symlink: {cur}")
        dest = out_dir / rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest_real = os.path.realpath(str(dest))
        if os.path.commonpath([root_real, dest_real]) != root_real:
            raise XarError(f"Path traversal blocked for {m.path!r}")
        if dest.exists() and not overwrite:
            raise XarError(f"Refusing to overwrite existing file: {dest}")
        payload = archive.read_member_bytes(
            m, verify_checksum=verify_checksums, max_output=max_total_bytes - total
        )
        total += len(payload)
        if total > max_total_bytes:
            raise XarError(f"XAR extraction ceiling exceeded ({total} > {max_total_bytes})")
        dest.write_bytes(payload)
        written.append(
            {
                "archive_path": m.path,
                "path": str(dest),
                "size": len(payload),
                "sha256": hashlib.sha256(payload).hexdigest(),
            }
        )
    return written


def build_parser(prog: str = "ablation xar") -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog=prog,
        description="Pure-stdlib Apple / macOS XAR (xar!) .pkg archive analyzer and safe extractor",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_info = sub.add_parser("info", help="inspect a XAR / macOS .pkg archive")
    p_info.add_argument("input")
    p_info.add_argument("--summary-only", action="store_true")
    p_info.add_argument("--inspect-payloads", action="store_true", help="also summarize nested gzip/pbzx+cpio Payload/Scripts")
    p_info.add_argument("--inspect-bom", action="store_true", help="also parse embedded Apple BOMStore (Bom) file inventories")
    p_info.set_defaults(handler=lambda a: (print(json.dumps(read_xar(a.input).to_dict(include_members=not a.summary_only, inspect_payloads=a.inspect_payloads, inspect_bom=a.inspect_bom), indent=2)), 0)[1])

    p_ext = sub.add_parser("extract", help="safely extract files from a XAR / macOS .pkg archive")
    p_ext.add_argument("input")
    p_ext.add_argument("output")
    p_ext.add_argument("--overwrite", action="store_true")
    p_ext.add_argument("--skip-checksums", action="store_true")
    p_ext.add_argument("--max-bytes", type=int, default=DEFAULT_MAX_XAR_OUTPUT)
    p_ext.set_defaults(
        handler=lambda a: (
            print(
                json.dumps(
                    {
                        "source": str(a.input),
                        "output_dir": str(a.output),
                        "files": extract_xar(
                            read_xar(a.input),
                            a.output,
                            verify_checksums=not a.skip_checksums,
                            overwrite=a.overwrite,
                            max_total_bytes=a.max_bytes,
                        ),
                    },
                    indent=2,
                )
            ),
            0,
        )[1]
    )
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.handler(args))
    except (XarError, ValueError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
