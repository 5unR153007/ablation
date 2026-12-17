"""Pure-stdlib Apple / macOS XAR (``xar!``) archive and ``.pkg`` installer parser.

Parses 28-byte big-endian ``xar!`` headers, inflates the XML Table of Contents
with bounded limits, verifies SHA-1 / SHA-256 archived and extracted heap
digests, inspects nested gzip-compressed CPIO ``Payload`` / ``Scripts`` via
``ablation.dynix.cpio``, and provides traversal-, symlink-, overwrite-, and
zip-bomb-safe member extraction.
"""
from __future__ import annotations

import argparse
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
from typing import Dict, List, Optional, Sequence, Union

XAR_MAGIC = b"xar!"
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
        """Inspect nested gzip+cpio Payload / Scripts archives if present."""
        from ablation.dynix.cpio import parse_cpio

        out: Dict[str, object] = {}
        for m in self.members:
            base = Path(m.path).name
            if m.kind != "file" or base not in ("Payload", "Scripts"):
                continue
            blob = self.read_member_bytes(m, verify_checksum=True)
            if blob[:2] == b"\x1f\x8b":
                dobj = zlib.decompressobj(16 + zlib.MAX_WBITS)
                cpio_raw = dobj.decompress(blob, DEFAULT_MAX_XAR_OUTPUT + 1) + dobj.flush()
                if len(cpio_raw) > DEFAULT_MAX_XAR_OUTPUT:
                    raise XarError(f"{self.source}: nested {m.path} exceeds output limit")
                entries = parse_cpio(cpio_raw)
                out[m.path] = {
                    "cpio_format": entries[0].format_variant if entries else "empty",
                    "uncompressed_bytes": len(cpio_raw),
                    "entry_count": len(entries),
                    "sample_paths": [e.name for e in entries[:15]],
                }
        return out

    def to_dict(self, *, include_members: bool = True, inspect_payloads: bool = False) -> Dict[str, object]:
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
        }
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
    p_info.add_argument("--inspect-payloads", action="store_true", help="also summarize nested gzip+cpio Payload/Scripts")
    p_info.set_defaults(handler=lambda a: (print(json.dumps(read_xar(a.input).to_dict(include_members=not a.summary_only, inspect_payloads=a.inspect_payloads), indent=2)), 0)[1])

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
