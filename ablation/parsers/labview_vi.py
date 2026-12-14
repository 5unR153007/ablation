"""Pure-stdlib National Instruments LabVIEW RSRC (.vi/.ctl/.llb), project, and PE analyzer.

Parses big-endian LabVIEW ``RSRC\\r\\n\\x00\\x03`` containers (``LVIN``, ``LVAR``,
``LVSR``, ``LVCC``), bounded zlib-compressed block-diagram/front-panel/data/code
heaps (``BDHb``/``BDHP``/``BDHc``, ``FPHb``/``FPHP``/``FPHc``, ``DFDS``, ``DTHP``,
``VICD``), ``BDPW`` password status, subVI and DLL links (``LIvi``, ``DLLP``),
standalone LabVIEW Windows PE executables (scanning PE sections such as ``.rsrc``
and post-section overlays for embedded ``LVAR``/``RSRC``/``ZIP`` payloads),
``.lvproj`` XML files, and ``.aliases``/``.ini`` configuration files.
"""

from __future__ import annotations

import hashlib
import os
import posixpath
import re
import struct
import xml.etree.ElementTree as ET
import zipfile
import zlib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from ablation.parsers.siemens_step7 import redact_personal_names

RSRC_MAGIC = b"RSRC\r\n\x00\x03"
EMPTY_PASSWORD_MD5 = bytes.fromhex("d41d8cd98f00b204e9800998ecf8427e")

MAX_RSRC_BYTES = 256 * 1024 * 1024
MAX_ZLIB_EXPANDED_BYTES = 64 * 1024 * 1024
MAX_RESOURCE_TYPES = 4096
MAX_RESOURCES_PER_TYPE = 65536

BD_HEAP_TAGS = frozenset({"BDHb", "BDHP", "BDHc", "BDSE"})
FP_HEAP_TAGS = frozenset({"FPHb", "FPHP", "FPHc", "FPSE"})
ZLIB_CANDIDATE_TAGS = frozenset({
    "BDHb", "BDHP", "BDHc",
    "FPHb", "FPHP", "FPHc",
    "VICD", "DFDS", "DTHP", "CPMp", "FPTD",
})

_IPV4_TEXT_RE = re.compile(
    r"\b((?:137\.138|172\.(?:1[6-9]|2\d|3[01])|192\.168|10\.\d{1,3})"
    r"\.(?:25[0-5]|2[0-4]\d|1?\d?\d)\.(?:25[0-5]|2[0-4]\d|1?\d?\d))\b"
)
_VISA_RE = re.compile(r"\b((?:GPIB|ASRL|TCPIP|USB)\d*::[^\s\"'<>]{2,64})\b")


class LabViewParseError(ValueError):
    """Raised when a LabVIEW RSRC or PE container is malformed or exceeds bounds."""


@dataclass
class RsrcBlock:
    """Single resource entry inside a LabVIEW RSRC container."""

    res_type: str
    res_id: int
    name: str
    attributes: int
    data_offset: int
    compressed_size: int
    decompressed_size: int
    is_compressed: bool
    payload: bytes = field(repr=False)

    def to_dict(self) -> dict[str, Any]:
        return {
            "res_type": self.res_type,
            "res_id": self.res_id,
            "name": self.name,
            "attributes": self.attributes,
            "data_offset": self.data_offset,
            "compressed_size": self.compressed_size,
            "decompressed_size": self.decompressed_size,
            "is_compressed": self.is_compressed,
        }


@dataclass
class RsrcContainer:
    """Decoded big-endian LabVIEW RSRC directory and blocks."""

    file_type: str
    creator: str
    map_offset: int
    map_size: int
    data_offset: int
    data_size: int
    blocks_by_type: dict[str, list[RsrcBlock]]

    @property
    def resource_types(self) -> list[str]:
        return list(self.blocks_by_type.keys())

    @property
    def total_blocks(self) -> int:
        return sum(len(v) for v in self.blocks_by_type.values())


def _try_decompress_lv_block(res_type: str, raw: bytes) -> tuple[bytes, bool]:
    """Decompress a LabVIEW zlib-packed resource block with strict output bounds."""
    if res_type not in ZLIB_CANDIDATE_TAGS or len(raw) < 6:
        return raw, False

    # Standard LabVIEW 4-byte uncompressed length prefix + zlib stream (0x78 ..)
    if len(raw) >= 6 and raw[4] == 0x78 and raw[5] in {0x01, 0x5E, 0x9C, 0xDA}:
        declared_len = struct.unpack_from(">I", raw, 0)[0]
        if 0 < declared_len <= MAX_ZLIB_EXPANDED_BYTES:
            try:
                dobj = zlib.decompressobj()
                out = dobj.decompress(raw[4:], MAX_ZLIB_EXPANDED_BYTES)
                out += dobj.flush(MAX_ZLIB_EXPANDED_BYTES - len(out))
                if not dobj.unconsumed_tail:
                    return out, True
            except zlib.error:
                pass

    if raw[0] == 0x78 and raw[1] in {0x01, 0x5E, 0x9C, 0xDA}:
        try:
            dobj = zlib.decompressobj()
            out = dobj.decompress(raw, MAX_ZLIB_EXPANDED_BYTES)
            out += dobj.flush(MAX_ZLIB_EXPANDED_BYTES - len(out))
            if not dobj.unconsumed_tail:
                return out, True
        except zlib.error:
            pass

    return raw, False


def parse_rsrc_container(data: bytes) -> RsrcContainer:
    """Parse a big-endian National Instruments RSRC\\r\\n\\x00\\x03 container."""
    if len(data) > MAX_RSRC_BYTES:
        raise LabViewParseError(f"RSRC container exceeds size limit ({len(data)} bytes)")
    if len(data) < 32 or data[:8] != RSRC_MAGIC:
        raise LabViewParseError("Missing LabVIEW RSRC\\r\\n\\x00\\x03 magic header")

    ftype_b, creator_b, map_off, map_size, data_off, data_size = struct.unpack_from(
        ">4s4sIIII", data, 8
    )
    if map_off < 32 or map_size < 0x38 or map_off + map_size > len(data):
        raise LabViewParseError(
            f"Invalid RSRC map bounds (offset=0x{map_off:x}, size=0x{map_size:x}, len=0x{len(data):x})"
        )
    if data_off < 32 or data_off + data_size > len(data):
        raise LabViewParseError(
            f"Invalid RSRC data bounds (offset=0x{data_off:x}, size=0x{data_size:x}, len=0x{len(data):x})"
        )

    rmap = data[map_off : map_off + map_size]
    type_list_off, name_list_off = struct.unpack_from(">II", rmap, 0x2C)
    if type_list_off + 4 > len(rmap):
        raise LabViewParseError(f"Invalid RSRC type_list_offset 0x{type_list_off:x}")

    num_types = struct.unpack_from(">I", rmap, type_list_off)[0] + 1
    if num_types <= 0 or num_types > MAX_RESOURCE_TYPES:
        raise LabViewParseError(f"Unreasonable RSRC type count: {num_types}")
    if type_list_off + 4 + num_types * 12 > len(rmap):
        raise LabViewParseError("Truncated RSRC type directory")

    blocks_by_type: dict[str, list[RsrcBlock]] = {}
    tpos = type_list_off + 4

    for _ in range(num_types):
        rtag_b, count_m1, ref_rel = struct.unpack_from(">4sII", rmap, tpos)
        tpos += 12
        rtag = rtag_b.decode("latin1", errors="replace")
        count = count_m1 + 1
        if count <= 0 or count > MAX_RESOURCES_PER_TYPE:
            raise LabViewParseError(f"Unreasonable resource count {count} for {rtag!r}")
        ref_pos = type_list_off + ref_rel
        if ref_pos + count * 20 > len(rmap):
            raise LabViewParseError(f"Truncated RSRC reference list for {rtag!r}")

        entries: list[RsrcBlock] = []
        for idx in range(count):
            res_id, name_rel, attrs, drel, _ = struct.unpack_from(
                ">iiIII", rmap, ref_pos + idx * 20
            )
            abs_doff = data_off + drel
            if abs_doff + 4 > len(data):
                raise LabViewParseError(f"Out-of-range resource data offset 0x{abs_doff:x}")
            dlen = struct.unpack_from(">I", data, abs_doff)[0]
            if abs_doff + 4 + dlen > len(data):
                raise LabViewParseError(
                    f"Truncated resource payload for {rtag!r} (len={dlen} at 0x{abs_doff:x})"
                )
            raw_payload = data[abs_doff + 4 : abs_doff + 4 + dlen]

            rname = ""
            if name_rel >= 0 and name_list_off > 0 and name_list_off + name_rel < len(rmap):
                nlen = rmap[name_list_off + name_rel]
                nstart = name_list_off + name_rel + 1
                rname = rmap[nstart : nstart + nlen].decode("cp1252", errors="replace")

            expanded, was_comp = _try_decompress_lv_block(rtag, raw_payload)
            entries.append(
                RsrcBlock(
                    res_type=rtag,
                    res_id=res_id,
                    name=rname,
                    attributes=attrs,
                    data_offset=abs_doff,
                    compressed_size=dlen,
                    decompressed_size=len(expanded),
                    is_compressed=was_comp,
                    payload=expanded,
                )
            )
        blocks_by_type.setdefault(rtag, []).extend(entries)

    return RsrcContainer(
        file_type=ftype_b.decode("latin1", errors="replace"),
        creator=creator_b.decode("latin1", errors="replace"),
        map_offset=map_off,
        map_size=map_size,
        data_offset=data_off,
        data_size=data_size,
        blocks_by_type=blocks_by_type,
    )


def _decode_lv_version_word(word: int) -> str:
    major = (word >> 24) & 0xFF
    minor = (word >> 20) & 0x0F
    bugfix = (word >> 16) & 0x0F
    # BCD nibble decode when valid
    if (major >> 4) <= 9 and (major & 0x0F) <= 9:
        major_dec = (major >> 4) * 10 + (major & 0x0F)
    else:
        major_dec = major
    if bugfix:
        return f"{major_dec}.{minor}.{bugfix}"
    return f"{major_dec}.{minor}"


def _extract_protocol_frames(heaps: dict[str, bytes]) -> list[dict[str, Any]]:
    """Scan decompressed VI heaps for RFC 1006 / COTP / Siemens FETCH-WRITE / S7comm frames."""
    frames: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()

    for heap_name, buf in heaps.items():
        n = len(buf)
        pos = 0
        while pos < n - 7:
            idx = buf.find(b"\x03\x00\x00", pos)
            if idx < 0 or idx + 7 > n:
                break
            tpkt_len = struct.unpack_from(">H", buf, idx + 2)[0]
            cotp_len = buf[idx + 4]
            pdu_type = buf[idx + 5]

            # 1) RFC 1006 + COTP Connection Request (0xE0)
            if (
                (pdu_type & 0xF0) == 0xE0
                and 11 <= tpkt_len <= 128
                and cotp_len + 5 == tpkt_len
                and idx + tpkt_len <= n
            ):
                pkt = buf[idx : idx + tpkt_len]
                dst_ref, src_ref, cls_opt = struct.unpack_from(">HHB", pkt, 6)
                p_off = 11
                calling_tsap = ""
                called_tsap = ""
                tpdu_size_exp: int | None = None
                valid_params = True
                while p_off + 2 <= len(pkt):
                    pcode = pkt[p_off]
                    plen = pkt[p_off + 1]
                    if p_off + 2 + plen > len(pkt):
                        valid_params = False
                        break
                    pval = pkt[p_off + 2 : p_off + 2 + plen]
                    p_off += 2 + plen
                    if pcode == 0xC0 and plen == 1:
                        tpdu_size_exp = pval[0]
                    elif pcode == 0xC1:
                        calling_tsap = pval.decode("latin1", errors="replace")
                    elif pcode == 0xC2:
                        called_tsap = pval.decode("latin1", errors="replace")
                if valid_params and (calling_tsap or called_tsap or tpdu_size_exp is not None):
                    key = ("COTP_CR", pkt.hex())
                    if key not in seen:
                        seen.add(key)
                        frames.append({
                            "protocol": "RFC1006_COTP_CR",
                            "resource": heap_name,
                            "offset": idx,
                            "tpkt_length": tpkt_len,
                            "port": 102,
                            "src_ref": f"0x{src_ref:04x}",
                            "dst_ref": f"0x{dst_ref:04x}",
                            "class_option": cls_opt,
                            "tpdu_size_bytes": (1 << tpdu_size_exp) if tpdu_size_exp else None,
                            "calling_tsap": calling_tsap,
                            "called_tsap": called_tsap,
                            "raw_hex": pkt.hex(),
                        })

            # 2) RFC 1006 + COTP Data (02 F0 80) + Siemens S5/S7 FETCH/WRITE ("S5")
            elif (
                cotp_len == 0x02
                and pdu_type == 0xF0
                and idx + 23 <= n
                and buf[idx + 6] == 0x80
                and buf[idx + 7 : idx + 9] == b"S5"
            ):
                hdr = buf[idx : idx + 23]
                s5_hlen = hdr[9]
                opcode = hdr[12]
                org_id = hdr[15]
                db_num = hdr[16]
                start_addr = struct.unpack_from(">H", hdr, 17)[0]
                word_len = struct.unpack_from(">H", hdr, 19)[0]
                op_name = {0x03: "WRITE", 0x05: "FETCH"}.get(opcode, f"OP_0x{opcode:02x}")
                org_name = {
                    0x01: "DB",
                    0x02: "M",
                    0x03: "I",
                    0x04: "Q",
                    0x05: "PI/PQ",
                }.get(org_id, f"ORG_0x{org_id:02x}")
                key = ("S5_FETCH_WRITE", hdr.hex())
                if key not in seen:
                    seen.add(key)
                    frames.append({
                        "protocol": "RFC1006_SIEMENS_FETCH_WRITE",
                        "resource": heap_name,
                        "offset": idx,
                        "tpkt_length": tpkt_len,
                        "port": 102,
                        "s5_header_length": s5_hlen,
                        "operation": op_name,
                        "memory_area": org_name,
                        "db_number": db_num,
                        "target": f"{org_name}{db_num}" if org_name == "DB" else org_name,
                        "start_address": start_addr,
                        "length_words": word_len,
                        "length_bytes": word_len * 2 if org_name == "DB" else word_len,
                        "raw_hex": hdr.hex(),
                    })

            # 3) RFC 1006 + COTP Data (02 F0 80) + Siemens S7comm (0x32)
            elif (
                cotp_len == 0x02
                and pdu_type == 0xF0
                and idx + 18 <= n
                and buf[idx + 6] == 0x80
                and buf[idx + 7] == 0x32
                and buf[idx + 8] in {0x01, 0x02, 0x03, 0x07}
            ):
                rosctr = buf[idx + 8]
                plen, dlen = struct.unpack_from(">HH", buf, idx + 13)
                if 17 <= tpkt_len <= 1024 and idx + min(tpkt_len, 24) <= n:
                    func_code = buf[idx + 17] if plen >= 1 else None
                    func_name = {
                        0xF0: "Setup_Communication",
                        0x04: "Read_Var",
                        0x05: "Write_Var",
                    }.get(func_code, f"0x{func_code:02x}" if func_code is not None else "none")
                    raw_s7 = buf[idx : idx + min(tpkt_len, 32)]
                    key = ("S7COMM", raw_s7.hex())
                    if key not in seen:
                        seen.add(key)
                        frames.append({
                            "protocol": "RFC1006_S7COMM",
                            "resource": heap_name,
                            "offset": idx,
                            "tpkt_length": tpkt_len,
                            "port": 102,
                            "rosctr": rosctr,
                            "function": func_name,
                            "param_length": plen,
                            "data_length": dlen,
                            "raw_hex": raw_s7.hex(),
                        })

            pos = idx + 1

    return frames


@dataclass
class ViRecord:
    """Recovered metadata and static indicators for one LabVIEW .vi or .ctl."""

    name: str
    container_source: str
    size_bytes: int
    file_type: str
    creator: str
    labview_version: str
    resource_types: list[str]
    resource_count: int
    compressed_blocks: int
    has_block_diagram: bool
    has_front_panel: bool
    has_compiled_code: bool
    has_bdpw: bool
    password_protected: bool
    block_diagram_stripped: bool
    description: str
    subvi_dependencies: list[str]
    dll_dependencies: list[str]
    protocol_frames: list[dict[str, Any]]
    network_indicators: list[str]

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "container_source": self.container_source,
            "size_bytes": self.size_bytes,
            "file_type": self.file_type,
            "creator": self.creator,
            "labview_version": self.labview_version,
            "resource_types": self.resource_types,
            "resource_count": self.resource_count,
            "compressed_blocks": self.compressed_blocks,
            "has_block_diagram": self.has_block_diagram,
            "has_front_panel": self.has_front_panel,
            "has_compiled_code": self.has_compiled_code,
            "has_bdpw": self.has_bdpw,
            "password_protected": self.password_protected,
            "block_diagram_stripped": self.block_diagram_stripped,
            "description": self.description,
            "subvi_dependencies": self.subvi_dependencies,
            "dll_dependencies": self.dll_dependencies,
            "protocol_frames": self.protocol_frames,
            "network_indicators": self.network_indicators,
        }


def _analyze_vi_rsrc(
    data: bytes,
    *,
    name: str,
    container_source: str,
    redact_names: bool,
) -> tuple[ViRecord, list[ViRecord]]:
    """Analyze a parsed RSRC container (either standalone VI/CTL or LVAR archive)."""
    cont = parse_rsrc_container(data)

    # If this is an LVAR (.llb or embedded .exe archive), unpack UCRF members recursively
    embedded_vis: list[ViRecord] = []
    if cont.file_type == "LVAR":
        for blk in cont.blocks_by_type.get("UCRF", []):
            member_name = blk.name or f"UCRF_{blk.res_id}"
            if blk.payload.startswith(RSRC_MAGIC):
                sub_vi, deeper = _analyze_vi_rsrc(
                    blk.payload,
                    name=member_name,
                    container_source=name,
                    redact_names=redact_names,
                )
                embedded_vis.append(sub_vi)
                embedded_vis.extend(deeper)

    lv_version = ""
    if "vers" in cont.blocks_by_type:
        vpay = cont.blocks_by_type["vers"][0].payload
        if len(vpay) >= 4:
            vword = struct.unpack_from(">I", vpay, 0)[0]
            lv_version = _decode_lv_version_word(vword)
        m = re.search(rb"([0-9]+\.[0-9]+(?:\.[0-9]+)?[a-z0-9]*)", vpay[4:])
        if m:
            lv_version = m.group(1).decode("ascii")
    elif "LVSR" in cont.blocks_by_type:
        lpay = cont.blocks_by_type["LVSR"][0].payload
        if len(lpay) >= 4:
            lv_version = _decode_lv_version_word(struct.unpack_from(">I", lpay, 0)[0])

    rtypes = cont.resource_types
    rtype_set = set(rtypes)
    has_bd = bool(rtype_set & BD_HEAP_TAGS)
    has_fp = bool(rtype_set & FP_HEAP_TAGS)
    has_vicd = "VICD" in rtype_set
    has_bdpw = "BDPW" in rtype_set

    pw_protected = False
    if has_bdpw:
        bdpw_pay = cont.blocks_by_type["BDPW"][0].payload
        if len(bdpw_pay) >= 16 and bdpw_pay[:16] != EMPTY_PASSWORD_MD5:
            pw_protected = True

    bd_stripped = (cont.file_type == "LVIN") and (not has_bd) and has_vicd

    description = ""
    if "STRG" in cont.blocks_by_type:
        spay = cont.blocks_by_type["STRG"][0].payload
        if len(spay) > 4:
            slen = struct.unpack_from(">I", spay, 0)[0]
            sbody = spay[4 : 4 + slen] if 4 + slen <= len(spay) else spay[4:]
            description = redact_personal_names(
                sbody.decode("cp1252", errors="replace").strip(),
                enabled=redact_names,
            )

    subvis: list[str] = []
    self_base = posixpath.basename(name).lower()
    if "LIvi" in cont.blocks_by_type:
        livi_pay = cont.blocks_by_type["LIvi"][0].payload
        for m in re.finditer(rb"([A-Za-z0-9_ .!/-]{2,80}\.(?:vi|ctl|llb))", livi_pay, re.I):
            cand = m.group(1).decode("cp1252", errors="ignore").lstrip("!").strip()
            if "!" in cand:
                cand = cand.split("!", 1)[1].strip()
            if cand and cand.lower() != self_base and cand not in subvis:
                subvis.append(cand)

    dlls: list[str] = []
    for dll_tag in ("DLLP", "DLDR"):
        if dll_tag in cont.blocks_by_type:
            dpay = cont.blocks_by_type[dll_tag][0].payload
            for m in re.finditer(rb"([A-Za-z0-9_.-]{2,64}\.(?:dll|so|dylib|framework))", dpay, re.I):
                dn = m.group(1).decode("latin1")
                if dn not in dlls:
                    dlls.append(dn)

    heaps_to_scan: dict[str, bytes] = {}
    for htag in ("DFDS", "DTHP", "BDHb", "BDHP", "BDHc", "FPHb", "FPHP", "STRG"):
        if htag in cont.blocks_by_type:
            heaps_to_scan[htag] = cont.blocks_by_type[htag][0].payload

    protocol_frames = _extract_protocol_frames(heaps_to_scan)

    net_indicators: list[str] = []
    for htag, hbuf in heaps_to_scan.items():
        htxt = hbuf.decode("latin1", errors="ignore")
        for ip in _IPV4_TEXT_RE.findall(htxt):
            if ip not in net_indicators:
                net_indicators.append(ip)
        for visa in _VISA_RE.findall(htxt):
            if visa not in net_indicators:
                net_indicators.append(visa)
        if re.search(r"(?i)\bport\s+102\b", htxt) and "TCP/102" not in net_indicators:
            net_indicators.append("TCP/102")
        if re.search(r"(?i)\brfc\s*1006\b", htxt) and "RFC1006" not in net_indicators:
            net_indicators.append("RFC1006")

    comp_blocks = sum(
        1 for blist in cont.blocks_by_type.values() for b in blist if b.is_compressed
    )

    rec = ViRecord(
        name=name,
        container_source=container_source,
        size_bytes=len(data),
        file_type=cont.file_type,
        creator=cont.creator,
        labview_version=lv_version,
        resource_types=rtypes,
        resource_count=cont.total_blocks,
        compressed_blocks=comp_blocks,
        has_block_diagram=has_bd,
        has_front_panel=has_fp,
        has_compiled_code=has_vicd,
        has_bdpw=has_bdpw,
        password_protected=pw_protected,
        block_diagram_stripped=bd_stripped,
        description=description,
        subvi_dependencies=subvis,
        dll_dependencies=dlls,
        protocol_frames=protocol_frames,
        network_indicators=net_indicators,
    )
    return rec, embedded_vis


def _analyze_pe_executable(
    data: bytes,
    *,
    name: str,
    redact_names: bool,
) -> tuple[dict[str, Any], list[ViRecord]]:
    """Inspect a Windows PE LabVIEW standalone executable for sections and embedded RSRC/LVAR/ZIP."""
    if len(data) < 0x40 or data[:2] != b"MZ":
        raise LabViewParseError(f"{name}: missing DOS MZ header")
    pe_off = struct.unpack_from("<I", data, 0x3C)[0]
    if pe_off + 24 > len(data) or data[pe_off : pe_off + 4] != b"PE\x00\x00":
        raise LabViewParseError(f"{name}: missing PE\\0\\0 header")

    machine, num_sections, timestamp, _, _, opt_hdr_size, _ = struct.unpack_from(
        "<HHIIIHH", data, pe_off + 4
    )
    sec_table_off = pe_off + 24 + opt_hdr_size
    if sec_table_off + num_sections * 40 > len(data):
        raise LabViewParseError(f"{name}: truncated PE section table")

    sections: list[dict[str, Any]] = []
    max_raw_end = 0
    for idx in range(num_sections):
        sname_b, vsize, vaddr, rsize, roff = struct.unpack_from(
            "<8sIIII", data, sec_table_off + idx * 40
        )
        sname = sname_b.split(b"\x00", 1)[0].decode("latin1", errors="replace")
        sections.append({
            "name": sname,
            "virtual_address": vaddr,
            "virtual_size": vsize,
            "raw_offset": roff,
            "raw_size": rsize,
        })
        if rsize > 0:
            max_raw_end = max(max_raw_end, roff + rsize)

    overlay_size = max(0, len(data) - max_raw_end)

    # Locate top-level embedded RSRC containers (e.g., LVAR inside .rsrc or appended overlay)
    embedded_containers: list[dict[str, Any]] = []
    recovered_vis: list[ViRecord] = []
    search_pos = 0
    covered_until = 0

    while search_pos < len(data) - 32:
        hit = data.find(RSRC_MAGIC, search_pos)
        if hit < 0:
            break
        if hit < covered_until:
            search_pos = hit + 8
            continue
        if hit + 32 <= len(data):
            _, _, map_off, map_size, data_off, data_size = struct.unpack_from(
                ">4s4sIIII", data, hit + 8
            )
            total_span = max(map_off + map_size, data_off + data_size)
            if 32 < total_span <= len(data) - hit:
                slice_bytes = data[hit : hit + total_span]
                try:
                    top_rec, sub_vis = _analyze_vi_rsrc(
                        slice_bytes,
                        name=f"{name}@0x{hit:x}",
                        container_source=name,
                        redact_names=redact_names,
                    )
                    sec_owner = "overlay"
                    for s in sections:
                        if s["raw_offset"] <= hit < s["raw_offset"] + s["raw_size"]:
                            sec_owner = s["name"]
                            break
                    embedded_containers.append({
                        "kind": f"RSRC_{top_rec.file_type}",
                        "offset": hit,
                        "size": total_span,
                        "pe_region": sec_owner,
                        "member_count": len(sub_vis) if top_rec.file_type == "LVAR" else 1,
                    })
                    if top_rec.file_type == "LVAR":
                        recovered_vis.extend(sub_vis)
                    else:
                        recovered_vis.append(top_rec)
                    covered_until = hit + total_span
                    search_pos = covered_until
                    continue
                except LabViewParseError:
                    pass
        search_pos = hit + 8

    # Also detect appended ZIP archive signature in LabVIEW 2009+ fast-file EXEs
    zip_overlays: list[int] = []
    if overlay_size > 22:
        zpos = data.find(b"PK\x03\x04", max_raw_end)
        if zpos >= 0:
            zip_overlays.append(zpos)

    pe_info = {
        "name": name,
        "size_bytes": len(data),
        "machine": f"0x{machine:04x}",
        "timestamp": timestamp,
        "sections": sections,
        "max_section_end": max_raw_end,
        "post_section_overlay_size": overlay_size,
        "embedded_containers": embedded_containers,
        "zip_overlay_offsets": zip_overlays,
        "embedded_vi_count": len(recovered_vis),
    }
    return pe_info, recovered_vis


def _parse_lvproj_xml(raw: bytes, *, name: str) -> dict[str, Any]:
    txt = raw.decode("utf-8", errors="replace")
    root = ET.fromstring(txt)
    lv_ver_raw = root.attrib.get("LVVersion", "")
    vis: list[str] = []
    documents: list[str] = []
    build_specs: list[dict[str, str]] = []
    properties: dict[str, str] = {}

    for elem in root.iter():
        if elem.tag == "Property":
            pname = elem.attrib.get("Name", "")
            if pname and elem.text is not None and pname.startswith("server."):
                properties[pname] = elem.text.strip()
        elif elem.tag == "Item":
            itype = elem.attrib.get("Type", "")
            iname = elem.attrib.get("Name", "")
            iurl = elem.attrib.get("URL", "")
            if itype == "VI":
                vis.append(iurl or iname)
            elif itype == "Document":
                documents.append(iurl or iname)
            elif itype in {"EXE", "DLL", "Installer", "Zip"}:
                build_specs.append({"name": iname, "type": itype})

    return {
        "path": name,
        "lv_version_raw": lv_ver_raw,
        "vis": vis,
        "documents": documents,
        "build_specifications": build_specs,
        "server_properties": properties,
    }


def _parse_lv_config_file(raw: bytes, *, name: str) -> dict[str, Any]:
    txt = raw.decode("cp1252", errors="replace")
    ips = []
    for ip in _IPV4_TEXT_RE.findall(txt):
        if ip not in ips:
            ips.append(ip)

    kv: dict[str, str] = {}
    for ln in txt.splitlines():
        s = ln.strip()
        if not s or s.startswith((";", "#", "[")):
            continue
        if "=" in s and len(s) < 240:
            k, v = s.split("=", 1)
            k_clean = k.strip()
            if re.match(r"^[A-Za-z0-9_.\- ]+$", k_clean):
                kv[k_clean] = v.strip().strip('"')

    plc_ip = ""
    m_plc = re.search(
        r"IP of the PLC[\x00-\xff]{0,40}?((?:\d{1,3}\.){3}\d{1,3})",
        txt,
    )
    if m_plc:
        plc_ip = m_plc.group(1)

    controls: list[str] = []
    for label in (
        "Nom.  pressure",
        "Flow control",
        "RF Amplitude",
        "Radio Frequency",
        "Ion mass",
        "IP of the PLC",
        "Main Controls at High Voltage",
        "Digital Outputs at Ground",
        "Flow Calibration Info",
        "PLC Channels Info",
    ):
        if label in txt:
            controls.append(re.sub(r"\s+", " ", label))

    return {
        "path": name,
        "size_bytes": len(raw),
        "ipv4_addresses": ips,
        "plc_ip": plc_ip,
        "settings": kv,
        "front_panel_controls": controls,
    }


@dataclass
class LabViewReport:
    """Complete static analysis report for a LabVIEW VI, EXE, project, or archive."""

    source_path: str
    source_type: str
    sha256: str
    vis: list[ViRecord]
    pe_executables: list[dict[str, Any]]
    projects: list[dict[str, Any]]
    configs: list[dict[str, Any]]
    protocol_frames: list[dict[str, Any]]
    findings: list[dict[str, Any]]

    def to_dict(self) -> dict[str, Any]:
        source_vis = [v for v in self.vis if ".exe" not in v.container_source.lower()]
        exe_vis = [v for v in self.vis if ".exe" in v.container_source.lower()]
        return {
            "source_path": self.source_path,
            "source_type": self.source_type,
            "sha256": self.sha256,
            "summary_counts": {
                "total_vis": len(self.vis),
                "standalone_vis": len(source_vis),
                "exe_embedded_vis": len(exe_vis),
                "password_protected_vis": sum(1 for v in self.vis if v.password_protected),
                "diagram_stripped_vis": sum(1 for v in self.vis if v.block_diagram_stripped),
                "pe_executables": len(self.pe_executables),
                "projects": len(self.projects),
                "configs": len(self.configs),
                "protocol_frames": len(self.protocol_frames),
                "findings": len(self.findings),
            },
            "vis": [v.to_dict() for v in self.vis],
            "pe_executables": self.pe_executables,
            "projects": self.projects,
            "configs": self.configs,
            "protocol_frames": self.protocol_frames,
            "findings": self.findings,
        }

    def summary(self) -> str:
        counts = self.to_dict()["summary_counts"]
        lines = [
            f"LabVIEW Analysis: {self.source_path} ({self.source_type})",
            f"  SHA-256          : {self.sha256}",
            f"  VIs Recovered    : {counts['total_vis']} ({counts['standalone_vis']} standalone, {counts['exe_embedded_vis']} embedded in PE)",
            f"  Password Locked  : {counts['password_protected_vis']} (diagram-stripped in EXE: {counts['diagram_stripped_vis']})",
            f"  PE Executables   : {counts['pe_executables']}",
            f"  Projects/Configs : {counts['projects']} .lvproj, {counts['configs']} .ini/.aliases",
            f"  Protocol Frames  : {counts['protocol_frames']}",
            f"  Findings         : {counts['findings']}",
        ]
        for f in self.findings:
            lines.append(f"    [{f['severity']}] {f['category']}: {f['title']}")
        return "\n".join(lines)


class LabViewAnalyzer:
    """Entry-point dispatcher for LabVIEW .vi/.ctl/.llb, PE .exe, .lvproj, directories, and .zip archives."""

    @classmethod
    def from_target(cls, path: str | Path, *, redact_names: bool = True) -> LabViewReport:
        p = Path(path)
        if not p.exists():
            raise FileNotFoundError(f"Target not found: {path}")
        if p.is_dir():
            return cls.from_dir(p, redact_names=redact_names)
        if zipfile.is_zipfile(p):
            return cls.from_zip(p, redact_names=redact_names)
        return cls.from_file(p, redact_names=redact_names)

    @classmethod
    def from_file(cls, path: str | Path, *, redact_names: bool = True) -> LabViewReport:
        p = Path(path)
        return cls.from_bytes(p.read_bytes(), name=str(p), redact_names=redact_names)

    @classmethod
    def from_bytes(
        cls,
        data: bytes,
        *,
        name: str = "memory.vi",
        redact_names: bool = True,
    ) -> LabViewReport:
        sha256 = hashlib.sha256(data).hexdigest()
        vis: list[ViRecord] = []
        pes: list[dict[str, Any]] = []
        projects: list[dict[str, Any]] = []
        configs: list[dict[str, Any]] = []

        low = name.lower()
        if data.startswith(RSRC_MAGIC):
            top, embedded = _analyze_vi_rsrc(
                data,
                name=name,
                container_source="file",
                redact_names=redact_names,
            )
            if top.file_type == "LVAR":
                vis.extend(embedded)
            else:
                vis.append(top)
                vis.extend(embedded)
            stype = "rsrc"
        elif data[:2] == b"MZ":
            pe_info, embedded = _analyze_pe_executable(data, name=name, redact_names=redact_names)
            pes.append(pe_info)
            vis.extend(embedded)
            stype = "pe_exe"
        elif low.endswith(".lvproj") or data.lstrip().startswith(b"<?xml") and b"<Project" in data[:512]:
            projects.append(_parse_lvproj_xml(data, name=name))
            stype = "lvproj"
        elif low.endswith((".ini", ".aliases")):
            configs.append(_parse_lv_config_file(data, name=name))
            stype = "config"
        else:
            raise LabViewParseError(f"Unrecognized LabVIEW artifact format: {name}")

        return cls._finalize_report(
            source_path=name,
            source_type=stype,
            sha256=sha256,
            vis=vis,
            pes=pes,
            projects=projects,
            configs=configs,
        )

    @classmethod
    def from_dir(cls, path: str | Path, *, redact_names: bool = True) -> LabViewReport:
        root = Path(path)
        if not root.is_dir():
            raise LabViewParseError(f"Not a directory: {path}")
        entries: list[tuple[str, bytes]] = []
        h = hashlib.sha256()
        for dirpath, _, filenames in os.walk(root):
            for fn in sorted(filenames):
                full = Path(dirpath) / fn
                if not full.is_file():
                    continue
                rel = full.relative_to(root).as_posix()
                low = rel.lower()
                if low.endswith((".vi", ".ctl", ".llb", ".lvproj", ".aliases", ".ini", ".exe")):
                    raw = full.read_bytes()
                    entries.append((rel, raw))
                    h.update(rel.encode("utf-8"))
                    h.update(hashlib.sha256(raw).digest())
        return cls._analyze_collection(
            source_path=str(root),
            source_type="dir",
            sha256=h.hexdigest(),
            entries=entries,
            redact_names=redact_names,
        )

    @classmethod
    def from_zip(cls, path: str | Path, *, redact_names: bool = True) -> LabViewReport:
        zp = Path(path)
        raw_zip = zp.read_bytes()
        sha256 = hashlib.sha256(raw_zip).hexdigest()
        entries: list[tuple[str, bytes]] = []
        with zipfile.ZipFile(zp, "r") as zf:
            for info in zf.infolist():
                if info.is_dir():
                    continue
                norm = info.filename.replace("\\", "/").lstrip("/")
                low = norm.lower()
                if low.endswith((".vi", ".ctl", ".llb", ".lvproj", ".aliases", ".ini", ".exe")):
                    if info.file_size <= MAX_RSRC_BYTES:
                        entries.append((norm, zf.read(info)))
        return cls._analyze_collection(
            source_path=str(zp),
            source_type="zip",
            sha256=sha256,
            entries=entries,
            redact_names=redact_names,
        )

    @classmethod
    def _analyze_collection(
        cls,
        *,
        source_path: str,
        source_type: str,
        sha256: str,
        entries: list[tuple[str, bytes]],
        redact_names: bool,
    ) -> LabViewReport:
        vis: list[ViRecord] = []
        pes: list[dict[str, Any]] = []
        projects: list[dict[str, Any]] = []
        configs: list[dict[str, Any]] = []

        for rel, raw in entries:
            low = rel.lower()
            if raw.startswith(RSRC_MAGIC):
                top, embedded = _analyze_vi_rsrc(
                    raw,
                    name=rel,
                    container_source=source_type,
                    redact_names=redact_names,
                )
                if top.file_type == "LVAR":
                    vis.extend(embedded)
                else:
                    vis.append(top)
                    vis.extend(embedded)
            elif low.endswith(".exe") and raw[:2] == b"MZ":
                pe_info, embedded = _analyze_pe_executable(raw, name=rel, redact_names=redact_names)
                if pe_info["embedded_containers"] or pe_info["zip_overlay_offsets"]:
                    pes.append(pe_info)
                    vis.extend(embedded)
            elif low.endswith(".lvproj"):
                projects.append(_parse_lvproj_xml(raw, name=rel))
            elif low.endswith((".ini", ".aliases")):
                # Skip zero-byte STEP 7 usfapx.ini locks inside mixed PLC/LabVIEW archives
                if raw.strip():
                    configs.append(_parse_lv_config_file(raw, name=rel))

        return cls._finalize_report(
            source_path=source_path,
            source_type=source_type,
            sha256=sha256,
            vis=vis,
            pes=pes,
            projects=projects,
            configs=configs,
        )

    @classmethod
    def _finalize_report(
        cls,
        *,
        source_path: str,
        source_type: str,
        sha256: str,
        vis: list[ViRecord],
        pes: list[dict[str, Any]],
        projects: list[dict[str, Any]],
        configs: list[dict[str, Any]],
    ) -> LabViewReport:
        all_frames: list[dict[str, Any]] = []
        for v in vis:
            for fr in v.protocol_frames:
                tagged = dict(fr)
                tagged["vi"] = v.name
                tagged["container_source"] = v.container_source
                all_frames.append(tagged)

        findings = _build_labview_findings(
            vis=vis,
            pes=pes,
            configs=configs,
            protocol_frames=all_frames,
        )

        return LabViewReport(
            source_path=source_path,
            source_type=source_type,
            sha256=sha256,
            vis=vis,
            pe_executables=pes,
            projects=projects,
            configs=configs,
            protocol_frames=all_frames,
            findings=findings,
        )


def _build_labview_findings(
    *,
    vis: list[ViRecord],
    pes: list[dict[str, Any]],
    configs: list[dict[str, Any]],
    protocol_frames: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []

    fetch_write = [
        f for f in protocol_frames
        if f["protocol"] in {"RFC1006_SIEMENS_FETCH_WRITE", "RFC1006_S7COMM"}
    ]
    cotp_crs = [f for f in protocol_frames if f["protocol"] == "RFC1006_COTP_CR"]

    if fetch_write or cotp_crs:
        tsaps = sorted({f["called_tsap"] for f in cotp_crs if f.get("called_tsap")})
        ops = sorted({
            f"{f.get('operation', f.get('function'))} {f.get('target', '')} ({f.get('length_bytes', '')}B)".strip()
            for f in fetch_write
        })
        findings.append({
            "severity": "HIGH",
            "category": "LABVIEW_UNAUTH_PLC_RFC1006",
            "title": "Direct unauthenticated RFC 1006 / ISO-on-TCP PLC memory access in LabVIEW VIs",
            "detail": (
                f"Recovered {len(cotp_crs)} COTP Connection Request frame(s) (TSAPs: {', '.join(tsaps) or 'n/a'}) "
                f"and {len(fetch_write)} PLC data telegram(s) ({'; '.join(ops) or 'COTP handshake only'}) on TCP/102."
            ),
        })

    plc_ips = sorted({c["plc_ip"] for c in configs if c.get("plc_ip")})
    if len(plc_ips) > 1:
        findings.append({
            "severity": "MEDIUM",
            "category": "LABVIEW_CONFIG_IP_DRIFT",
            "title": "Distinct target PLC IPv4 addresses across LabVIEW Startup.ini profiles",
            "detail": f"Configured PLC target IPs differ across environments: {', '.join(plc_ips)}.",
        })

    vi_server_inis = [
        c["path"]
        for c in configs
        if str(c.get("settings", {}).get("server.vi.callsEnabled", "")).lower() == "true"
        or str(c.get("settings", {}).get("server.ole.enabled", "")).lower() == "true"
    ]
    if vi_server_inis:
        findings.append({
            "severity": "MEDIUM",
            "category": "LABVIEW_VISERVER_OLE_ENABLED",
            "title": "LabVIEW VI Server remote call / OLE automation properties enabled in runtime INI",
            "detail": f"Enabled in {', '.join(vi_server_inis)} (server.vi.callsEnabled / server.ole.enabled).",
        })

    unlocked_bd = [v.name for v in vis if v.has_block_diagram and not v.password_protected]
    stripped_bd = [v.name for v in vis if v.block_diagram_stripped]
    if unlocked_bd:
        findings.append({
            "severity": "LOW",
            "category": "LABVIEW_CLEARTEXT_DIAGRAMS",
            "title": "Source VIs contain unlocked block diagrams (empty BDPW MD5)",
            "detail": f"{len(unlocked_bd)} VI(s) retain full zlib-compressed block diagrams without password lock.",
        })
    if stripped_bd:
        findings.append({
            "severity": "INFO",
            "category": "LABVIEW_EXE_STRIPPED_DIAGRAMS",
            "title": "Standalone LabVIEW PE executable strips block diagrams while retaining DFDS/VICD",
            "detail": (
                f"{len(stripped_bd)} embedded VI(s) inside PE LVAR container(s) have BDHb removed "
                "but retain compiled x86 VICD code and DFDS default protocol buffers."
            ),
        })

    return findings
