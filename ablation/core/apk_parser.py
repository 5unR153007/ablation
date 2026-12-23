#!/usr/bin/env python3
"""
apk_parser.py -- Zero-dependency APK, AXML, and DEX format parser.

Covers:
  APK  — ZIP container; manifest, DEX files, native lib inventory, assets
  AXML — Android binary XML (chunk type 0x0003); used in AndroidManifest.xml
  DEX  — Dalvik Executable format (magic dex\\n035\\0 through dex\\n041\\0)

No external dependencies beyond Python stdlib (zipfile, struct, dataclasses).

Usage:
    from ablation.core.apk_parser import APKParser

    apk = APKParser.from_path('/path/to/app.apk')
    mf  = apk.parse_manifest()
    print(mf.package, mf.version_name)
    for p in mf.permissions:
        print(p)

    for dx in apk.iter_dex():
        print(dx.filename, dx.method_count, 'methods')
        for m in dx.iter_method_refs():
            if 'crypto' in m.class_name.lower():
                print(m)
"""

from __future__ import annotations

import re
import struct
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, Generator, Iterator, List, Optional, Tuple


# ── AXML constants ────────────────────────────────────────────────────────────

_CHUNK_STRING_POOL   = 0x0001
_CHUNK_XML           = 0x0003
_CHUNK_RESOURCE_MAP  = 0x0180
_CHUNK_XML_START_NS  = 0x0100
_CHUNK_XML_END_NS    = 0x0101
_CHUNK_XML_START_ELM = 0x0102
_CHUNK_XML_END_ELM   = 0x0103
_CHUNK_XML_TEXT      = 0x0104

_FLAG_UTF8           = 0x00000100  # string pool uses UTF-8 instead of UTF-16LE

# Attribute value types
_AVAL_NULL      = 0x00
_AVAL_REFERENCE = 0x01
_AVAL_ATTRIBUTE = 0x02
_AVAL_STRING    = 0x03
_AVAL_FLOAT     = 0x04
_AVAL_INT_DEC   = 0x10
_AVAL_INT_HEX   = 0x11
_AVAL_BOOLEAN   = 0x12

# DEX constants
_DEX_MAGIC_PREFIX = b"dex\n"
_DEX_ENDIAN_CONST = 0x12345678

# Access flag masks (shared DEX / AXML uses-permission flags)
_ACC_PUBLIC    = 0x0001
_ACC_PRIVATE   = 0x0002
_ACC_PROTECTED = 0x0004
_ACC_STATIC    = 0x0008
_ACC_FINAL     = 0x0010
_ACC_NATIVE    = 0x0100  # method-level: declared native (no DEX code_item)
_ACC_INTERFACE = 0x0200
_ACC_ABSTRACT  = 0x0400
_ACC_SYNTHETIC = 0x1000
_ACC_ANNOTATION= 0x2000
_ACC_ENUM      = 0x4000


# ── Manifest dataclasses ──────────────────────────────────────────────────────

@dataclass
class ComponentInfo:
    tag: str                   # activity / service / receiver / provider
    name: str
    exported: Optional[bool]
    permission: Optional[str]
    intent_filters: List[str] = field(default_factory=list)
    read_permission: Optional[str] = None
    write_permission: Optional[str] = None
    enabled: bool = True
    data_uris: List[str] = field(default_factory=list)
    isolated_process: bool = False
    system_user_only: bool = False
    direct_boot_aware: bool = False
    process: str = ""

    def is_exported_or_implicit(self) -> bool:
        if not self.enabled:
            return False
        if self.exported is True:
            return True
        if self.exported is None and self.intent_filters:
            return True
        return False

    def is_permission_guarded(self, app_permission: Optional[str] = None) -> bool:
        if self.permission or app_permission:
            return True
        if self.tag == "provider" and (self.read_permission or self.write_permission):
            return True
        return False


@dataclass
class ManifestInfo:
    package: str
    version_name: str
    version_code: int
    min_sdk: int
    target_sdk: int
    permissions: List[str] = field(default_factory=list)
    declared_permissions: List[str] = field(default_factory=list)
    declared_permission_details: List[Dict[str, str]] = field(default_factory=list)
    uses_libraries: List[str] = field(default_factory=list)
    uses_native_libraries: List[str] = field(default_factory=list)
    components: List[ComponentInfo] = field(default_factory=list)
    network_security_config: Optional[str] = None
    debuggable: bool = False
    allow_backup: bool = True
    uses_cleartext_traffic: bool = False
    application_permission: Optional[str] = None

    def exported_components(self) -> List[ComponentInfo]:
        return [c for c in self.components if c.is_exported_or_implicit()]

    def unguarded_exported_components(self) -> List[ComponentInfo]:
        return [
            c for c in self.exported_components()
            if not c.is_permission_guarded(self.application_permission)
        ]

    def dangerous_permissions(self) -> List[str]:
        danger = {
            "android.permission.READ_CONTACTS",
            "android.permission.WRITE_CONTACTS",
            "android.permission.READ_CALL_LOG",
            "android.permission.WRITE_CALL_LOG",
            "android.permission.PROCESS_OUTGOING_CALLS",
            "android.permission.READ_SMS",
            "android.permission.SEND_SMS",
            "android.permission.RECEIVE_SMS",
            "android.permission.RECEIVE_WAP_PUSH",
            "android.permission.RECEIVE_MMS",
            "android.permission.READ_EXTERNAL_STORAGE",
            "android.permission.WRITE_EXTERNAL_STORAGE",
            "android.permission.ACCESS_FINE_LOCATION",
            "android.permission.ACCESS_COARSE_LOCATION",
            "android.permission.ACCESS_BACKGROUND_LOCATION",
            "android.permission.CAMERA",
            "android.permission.RECORD_AUDIO",
            "android.permission.READ_PHONE_STATE",
            "android.permission.CALL_PHONE",
            "android.permission.GET_ACCOUNTS",
            "android.permission.BODY_SENSORS",
            "android.permission.BLUETOOTH_SCAN",
            "android.permission.BLUETOOTH_CONNECT",
            "android.permission.UWB_RANGING",
            "android.permission.MANAGE_EXTERNAL_STORAGE",
            "android.permission.INSTALL_PACKAGES",
            "android.permission.DELETE_PACKAGES",
            "android.permission.CHANGE_WIFI_STATE",
            "android.permission.READ_PRIVILEGED_PHONE_STATE",
        }
        return [p for p in self.permissions if p in danger]


# ── DEX dataclasses ───────────────────────────────────────────────────────────

@dataclass
class NativeMethod:
    """A method declared native (ACC_NATIVE) in class_data_item."""
    class_name: str
    method_name: str
    proto_shorty: str
    method_idx: int
    is_abstract: bool
    has_code: bool   # code_off != 0; native methods have code_off==0


@dataclass
class MethodRef:
    class_name: str    # e.g. "Landroid/util/Log;"  (descriptor form)
    method_name: str
    proto_shorty: str  # e.g. "VLjava/lang/String;"

    def __str__(self) -> str:
        return f"{self.class_name}->{self.method_name}({self.proto_shorty})"


@dataclass
class FieldRef:
    class_name: str
    field_name: str
    type_desc: str


@dataclass
class ClassDef:
    class_name: str
    access_flags: int
    superclass: str
    source_file: str

    def access_str(self) -> str:
        parts = []
        if self.access_flags & _ACC_PUBLIC:    parts.append("public")
        if self.access_flags & _ACC_PRIVATE:   parts.append("private")
        if self.access_flags & _ACC_ABSTRACT:  parts.append("abstract")
        if self.access_flags & _ACC_INTERFACE: parts.append("interface")
        if self.access_flags & _ACC_FINAL:     parts.append("final")
        if self.access_flags & _ACC_ENUM:      parts.append("enum")
        return " ".join(parts)


@dataclass
class DEXFile:
    filename: str
    version: str           # e.g. "035"
    file_size: int
    string_count: int
    type_count: int
    method_count: int
    field_count: int
    class_count: int
    _data: bytes = field(repr=False)
    _str_offsets: List[int] = field(repr=False, default_factory=list)
    _type_ids: List[int] = field(repr=False, default_factory=list)
    _proto_ids: List[Tuple[int,int,int]] = field(repr=False, default_factory=list)
    _method_ids: List[Tuple[int,int,int]] = field(repr=False, default_factory=list)
    _field_ids: List[Tuple[int,int,int]] = field(repr=False, default_factory=list)
    _class_defs_raw: List[Tuple] = field(repr=False, default_factory=list)

    # ── string access ──────────────────────────────────────────────────────

    def string_at(self, idx: int) -> str:
        if idx < 0 or idx >= len(self._str_offsets):
            return f"<str#{idx}>"
        return _dex_read_string(self._data, self._str_offsets[idx])

    def iter_strings(self) -> Iterator[str]:
        for off in self._str_offsets:
            yield _dex_read_string(self._data, off)

    # ── type / class name ──────────────────────────────────────────────────

    def type_name(self, idx: int) -> str:
        if idx == 0xFFFFFFFF or idx >= len(self._type_ids):
            return "<no_type>"
        return self.string_at(self._type_ids[idx])

    # ── method / field iteration ───────────────────────────────────────────

    def iter_method_refs(self) -> Iterator[MethodRef]:
        for class_idx, proto_idx, name_idx in self._method_ids:
            class_name  = self.type_name(class_idx)
            method_name = self.string_at(name_idx)
            shorty      = self.string_at(self._proto_ids[proto_idx][0]) if proto_idx < len(self._proto_ids) else ""
            yield MethodRef(class_name, method_name, shorty)

    def iter_field_refs(self) -> Iterator[FieldRef]:
        for class_idx, type_idx, name_idx in self._field_ids:
            yield FieldRef(
                class_name = self.type_name(class_idx),
                field_name = self.string_at(name_idx),
                type_desc  = self.type_name(type_idx),
            )

    def iter_classes(self) -> Iterator[ClassDef]:
        for row in self._class_defs_raw:
            (class_idx, access_flags, super_idx,
             _ifaces_off, src_idx, _ann_off, _data_off, _sv_off) = row
            yield ClassDef(
                class_name   = self.type_name(class_idx),
                access_flags = access_flags,
                superclass   = self.type_name(super_idx),
                source_file  = self.string_at(src_idx) if src_idx != 0xFFFFFFFF else "",
            )

    def iter_native_methods(self) -> Iterator[NativeMethod]:
        """
        Parse class_data_item for each ClassDef and yield methods with ACC_NATIVE set.

        Parses the encoded_method ULEB128 triples (method_idx_diff, access_flags, code_off)
        for both direct and virtual method arrays. Skips classes with class_data_off == 0.
        """
        for row in self._class_defs_raw:
            (class_idx, _cls_flags, _super_idx,
             _ifaces_off, _src_idx, _ann_off, data_off, _sv_off) = row
            if not data_off:
                continue
            class_name = self.type_name(class_idx)
            try:
                yield from self._parse_class_data(data_off, class_name)
            except Exception:
                pass

    def _parse_class_data(self, off: int, class_name: str) -> Iterator[NativeMethod]:
        data = self._data
        # four ULEB128 counts
        sf_size, off  = _uleb128(data, off)
        if_size, off  = _uleb128(data, off)
        dm_size, off  = _uleb128(data, off)
        vm_size, off  = _uleb128(data, off)

        # skip encoded_field arrays (field_idx_diff + access_flags each)
        for _ in range(sf_size + if_size):
            _, off = _uleb128(data, off)  # field_idx_diff
            _, off = _uleb128(data, off)  # access_flags

        # direct_methods and virtual_methods each use method_idx_diff relative
        # to the previous entry WITHIN their own array (not across the boundary).
        # The running index MUST reset to 0 between the two arrays.
        for dm_count in (dm_size, vm_size):
            running_idx = 0
            for _ in range(dm_count):
                idx_diff, off = _uleb128(data, off)
                flags, off    = _uleb128(data, off)
                code_off, off = _uleb128(data, off)
                running_idx += idx_diff
                if flags & _ACC_NATIVE:
                    method_name, shorty = self._method_info(running_idx)
                    yield NativeMethod(
                        class_name   = class_name,
                        method_name  = method_name,
                        proto_shorty = shorty,
                        method_idx   = running_idx,
                        is_abstract  = bool(flags & _ACC_ABSTRACT),
                        has_code     = code_off != 0,
                    )

    def dump_class_methods(self, class_name: str) -> str:
        """
        Debug dump: per-method table for a single class showing kind, access flags,
        code_off, and classification notes. Useful for verifying class_data_item parsing.

        class_name accepts either descriptor form ('Lcom/foo/Bar;') or dotted Java form.
        """
        # normalize to descriptor form
        if not class_name.startswith("L"):
            class_name = "L" + class_name.replace(".", "/") + ";"

        lines = [f"Class: {class_name}"]
        found = False
        for row in self._class_defs_raw:
            (class_idx, _cls_flags, _super_idx,
             _ifaces_off, _src_idx, _ann_off, data_off, _sv_off) = row
            if self.type_name(class_idx) != class_name:
                continue
            found = True
            lines.append(f"  class_data_off = {data_off:#010x}")
            if not data_off:
                lines.append("  (no class_data_item)")
                break

            lines.append("")
            lines.append(f"  {'#':<4} {'meth_idx':<10} {'kind':<10} "
                         f"{'access':<24} {'code_off':<12} notes / name")
            lines.append(f"  {'-'*4} {'-'*10} {'-'*10} {'-'*24} {'-'*12} {'-'*30}")

            data = self._data
            off = data_off
            sf_size, off  = _uleb128(data, off)
            if_size, off  = _uleb128(data, off)
            dm_size, off  = _uleb128(data, off)
            vm_size, off  = _uleb128(data, off)

            # skip fields
            for _ in range(sf_size + if_size):
                _, off = _uleb128(data, off)
                _, off = _uleb128(data, off)

            entry_num = 0
            for kind_label, count in (("direct", dm_size), ("virtual", vm_size)):
                running_idx = 0
                for _ in range(count):
                    idx_diff, off = _uleb128(data, off)
                    flags, off    = _uleb128(data, off)
                    code_off, off = _uleb128(data, off)
                    running_idx += idx_diff

                    # decode access flags
                    parts = []
                    if flags & _ACC_PUBLIC:    parts.append("public")
                    if flags & _ACC_PRIVATE:   parts.append("private")
                    if flags & _ACC_PROTECTED: parts.append("protected")
                    if flags & _ACC_STATIC:    parts.append("static")
                    if flags & _ACC_FINAL:     parts.append("final")
                    if flags & _ACC_NATIVE:    parts.append("native")
                    if flags & _ACC_ABSTRACT:  parts.append("abstract")
                    access_str = " ".join(parts) if parts else "package"

                    # classify
                    is_native   = bool(flags & _ACC_NATIVE)
                    is_abstract = bool(flags & _ACC_ABSTRACT)
                    has_code    = code_off != 0
                    if is_native and has_code:
                        notes = "NATIVE + code (?)"  # anomaly
                    elif is_native:
                        notes = "NATIVE (no DEX code)"
                    elif is_abstract:
                        notes = "ABSTRACT (no DEX code)"
                    elif has_code:
                        notes = "DEX code"
                    else:
                        notes = "NO code (unusual)"

                    name, _ = self._method_info(running_idx)
                    lines.append(
                        f"  {entry_num:<4} {running_idx:08X}  {kind_label:<10} "
                        f"{access_str:<24} {code_off:08X}  {notes}  {name}"
                    )
                    entry_num += 1
            break

        if not found:
            lines.append(f"  (class not found in this DEX file)")
        return "\n".join(lines)

    def _method_info(self, method_idx: int) -> Tuple[str, str]:
        if method_idx >= len(self._method_ids):
            return (f"<method#{method_idx}>", "")
        _class_idx, proto_idx, name_idx = self._method_ids[method_idx]
        name   = self.string_at(name_idx)
        shorty = self.string_at(self._proto_ids[proto_idx][0]) if proto_idx < len(self._proto_ids) else ""
        return name, shorty


# ── AXML parser internals ─────────────────────────────────────────────────────

def _sp_read_utf8(data: bytes, off: int) -> str:
    """Read one UTF-8 string from a UTF-8 string pool at given offset."""
    # Two ULEB128 lengths: first = char_count (utf16), second = byte_count (utf8)
    _char_len, off = _uleb128(data, off)
    byte_len, off  = _uleb128(data, off)
    raw = data[off : off + byte_len]
    return raw.decode("utf-8", errors="replace")


def _sp_read_utf16(data: bytes, off: int) -> str:
    """Read one UTF-16LE string from a UTF-16 string pool at given offset."""
    length = struct.unpack_from("<H", data, off)[0]
    off += 2
    raw = data[off : off + length * 2]
    return raw.decode("utf-16-le", errors="replace")


def _axml_read_string_pool(data: bytes, base: int) -> Tuple[List[str], int]:
    """
    Parse a STRING_POOL chunk starting at base.
    Returns (strings_list, chunk_end_offset).
    """
    # chunk header: type(2) + header_size(2) + chunk_size(4) + string_count(4) + ...
    header_size = struct.unpack_from("<H", data, base + 2)[0]
    chunk_size  = struct.unpack_from("<I", data, base + 4)[0]

    string_count  = struct.unpack_from("<I", data, base +  8)[0]
    _style_count  = struct.unpack_from("<I", data, base + 12)[0]
    flags         = struct.unpack_from("<I", data, base + 16)[0]
    strings_start = struct.unpack_from("<I", data, base + 20)[0]

    if header_size < 28 or chunk_size < header_size or base + chunk_size > len(data):
        raise ValueError("Invalid AXML string-pool bounds")
    if string_count > (chunk_size - header_size) // 4:
        raise ValueError("AXML string count exceeds its chunk")

    offsets_base = base + header_size
    strings_base = base + strings_start  # relative to chunk start, not file start
    # Actually strings_start is relative to the string pool header start
    strings_base = base + 8 + strings_start  # after the fixed ResStringPool_header
    # Per AOSP: strings_start is offset from beginning of the chunk body (after the u16 type/header_size/chunk_size trio)
    # Correct: strings_start is from start of the ResStringPool_header (which starts at base)
    strings_base = base + strings_start

    utf8 = bool(flags & _FLAG_UTF8)
    strings: List[str] = []

    for i in range(string_count):
        off_idx = offsets_base + i * 4
        if off_idx + 4 > len(data):
            strings.append("")
            continue
        rel_off = struct.unpack_from("<I", data, off_idx)[0]
        abs_off = strings_base + rel_off
        if abs_off >= len(data):
            strings.append("")
            continue
        if utf8:
            strings.append(_sp_read_utf8(data, abs_off))
        else:
            strings.append(_sp_read_utf16(data, abs_off))

    return strings, base + chunk_size


def _aval_to_str(val_type: int, val_data: int, strings: List[str]) -> str:
    if val_type == _AVAL_STRING:
        return strings[val_data] if val_data < len(strings) else f"<str#{val_data}>"
    if val_type == _AVAL_BOOLEAN:
        return "true" if val_data else "false"
    if val_type == _AVAL_INT_DEC:
        return str(val_data)
    if val_type == _AVAL_INT_HEX:
        return hex(val_data)
    if val_type in (_AVAL_REFERENCE, _AVAL_ATTRIBUTE):
        return f"@{val_data:#010x}"
    if val_type == _AVAL_NULL:
        return ""
    return f"[type={val_type:#x} data={val_data:#010x}]"


def _parse_axml(data: bytes) -> Dict:
    """
    Parse a complete binary AXML buffer.
    Returns a tree of dicts: {"tag": name, "attrs": {}, "children": [...]}
    Raises ValueError on invalid magic.
    """
    if len(data) < 8:
        raise ValueError("AXML too short")
    chunk_type = struct.unpack_from("<H", data, 0)[0]
    if chunk_type != _CHUNK_XML:
        raise ValueError(f"Not an XML chunk: {chunk_type:#x}")

    strings: List[str] = []
    namespaces: Dict[int, str] = {}
    pos = 8

    root: Optional[Dict] = None
    stack: List[Dict] = []

    while pos < len(data) - 7:
        ctype = struct.unpack_from("<H", data, pos)[0]
        csize = struct.unpack_from("<I", data, pos + 4)[0]
        if csize < 8 or pos + csize > len(data):
            break

        if ctype == _CHUNK_STRING_POOL:
            strings, _ = _axml_read_string_pool(data, pos)

        elif ctype == _CHUNK_XML_START_NS:
            body = pos + 8
            prefix_idx, uri_idx = struct.unpack_from("<II", data, body + 8)
            if prefix_idx < len(strings) and uri_idx < len(strings):
                namespaces[uri_idx] = strings[uri_idx]

        elif ctype == _CHUNK_XML_START_ELM:
            body = pos + 8
            ns_idx = struct.unpack_from("<I", data, body + 8)[0]
            nm_idx = struct.unpack_from("<I", data, body + 12)[0]
            attr_start = struct.unpack_from("<H", data, body + 16)[0]
            attr_count = struct.unpack_from("<H", data, body + 20)[0]

            tag_name = strings[nm_idx] if nm_idx < len(strings) else f"<tag#{nm_idx}>"
            node: Dict = {
                "tag": tag_name,
                "attrs": {},
                "children": [],
                "namespace": namespaces.get(ns_idx, ""),
                "attr_namespaces": {},
            }

            attr_base = body + 8 + attr_start
            for i in range(attr_count):
                ap = attr_base + i * 20
                if ap + 20 > len(data):
                    break
                a_ns = struct.unpack_from("<I", data, ap)[0]
                a_name_i = struct.unpack_from("<I", data, ap + 4)[0]
                a_raw = struct.unpack_from("<I", data, ap + 8)[0]
                a_val_typ = data[ap + 15]
                a_val_dat = struct.unpack_from("<I", data, ap + 16)[0]

                attr_name = strings[a_name_i] if a_name_i < len(strings) else f"<attr#{a_name_i}>"
                if a_raw != 0xFFFFFFFF and a_raw < len(strings):
                    node["attrs"][attr_name] = strings[a_raw]
                else:
                    node["attrs"][attr_name] = _aval_to_str(a_val_typ, a_val_dat, strings)
                node["attr_namespaces"][attr_name] = namespaces.get(a_ns, "")

            if stack:
                stack[-1]["children"].append(node)
            else:
                root = node
            stack.append(node)

        elif ctype == _CHUNK_XML_TEXT and stack:
            text_idx = struct.unpack_from("<I", data, pos + 16)[0]
            if text_idx < len(strings):
                stack[-1]["text"] = strings[text_idx]

        elif ctype == _CHUNK_XML_END_ELM:
            if stack:
                stack.pop()

        pos += csize

    return root or {}


def decode_axml(data: bytes) -> Dict:
    """Decode Android binary XML into a lossless attribute/element tree."""
    return _parse_axml(data)


def axml_to_xml(data: bytes) -> str:
    """Decode Android binary XML and serialize it as namespace-aware XML."""
    import xml.etree.ElementTree as ET

    tree = _parse_axml(data)
    if not tree:
        return ""

    ET.register_namespace("android", "http://schemas.android.com/apk/res/android")

    def convert(node: Dict) -> ET.Element:
        ns = node.get("namespace", "")
        tag = f"{{{ns}}}{node['tag']}" if ns else node["tag"]
        element = ET.Element(tag)
        for name, value in node.get("attrs", {}).items():
            attr_ns = node.get("attr_namespaces", {}).get(name, "")
            key = f"{{{attr_ns}}}{name}" if attr_ns else name
            element.set(key, value)
        element.text = node.get("text")
        for child in node.get("children", []):
            element.append(convert(child))
        return element

    return ET.tostring(convert(tree), encoding="unicode")


# ── Manifest builder from AXML tree ─────────────────────────────────────────

def _attr(node: Dict, *names: str, default: str = "") -> str:
    for n in names:
        v = node["attrs"].get(n)
        if v is not None:
            return v
    return default


def _decode_protection_level(raw: str) -> str:
    if not raw:
        return "normal"
    low = raw.strip().lower()
    if low in ("normal", "dangerous", "signature", "signatureorsystem", "internal"):
        return low
    try:
        val = int(low, 0)
    except ValueError:
        return raw
    base = {0: "normal", 1: "dangerous", 2: "signature", 3: "signatureOrSystem", 4: "internal"}.get(val & 0xF, f"base_{val & 0xF}")
    flags = []
    if val & 0x10:
        flags.append("privileged")
    if val & 0x20:
        flags.append("development")
    if val & 0x40:
        flags.append("appop")
    if val & 0x80:
        flags.append("pre23")
    if val & 0x100:
        flags.append("installer")
    if val & 0x400:
        flags.append("preinstalled")
    if val & 0x800:
        flags.append("setup")
    if val & 0x1000:
        flags.append("instant")
    if val & 0x2000:
        flags.append("runtime")
    return "|".join([base] + flags) if flags else base


def _build_manifest(tree: Dict) -> ManifestInfo:
    mf = ManifestInfo(
        package      = _attr(tree, "package"),
        version_name = _attr(tree, "versionName"),
        version_code = int(_attr(tree, "versionCode", default="0") or "0"),
        min_sdk      = 0,
        target_sdk   = 0,
    )

    def walk(node: Dict, parent_tag: str = "") -> None:
        tag = node.get("tag", "")
        attrs = node.get("attrs", {})

        if tag == "uses-permission":
            name = _attr(node, "name")
            if name:
                mf.permissions.append(name)

        elif tag == "permission":
            name = _attr(node, "name")
            if name:
                mf.declared_permissions.append(name)
                mf.declared_permission_details.append({
                    "name": name,
                    "protection_level": _decode_protection_level(_attr(node, "protectionLevel")),
                })

        elif tag == "uses-library":
            name = _attr(node, "name")
            if name:
                mf.uses_libraries.append(name)

        elif tag == "uses-native-library":
            name = _attr(node, "name")
            if name:
                mf.uses_native_libraries.append(name)

        elif tag == "uses-sdk":
            min_v = _attr(node, "minSdkVersion")
            tgt_v = _attr(node, "targetSdkVersion")
            if min_v.lstrip("-").isdigit():
                mf.min_sdk = int(min_v)
            if tgt_v.lstrip("-").isdigit():
                mf.target_sdk = int(tgt_v)

        elif tag == "application":
            dbg = _attr(node, "debuggable")
            mf.debuggable = dbg == "true"
            bak = _attr(node, "allowBackup", default="true")
            mf.allow_backup = bak != "false"
            clr = _attr(node, "usesCleartextTraffic")
            mf.uses_cleartext_traffic = clr == "true"
            mf.network_security_config = _attr(node, "networkSecurityConfig") or None
            mf.application_permission = _attr(node, "permission") or None

        elif tag in ("activity", "service", "receiver", "provider"):
            name = _attr(node, "name")
            exp_str = attrs.get("exported")
            exported: Optional[bool] = None
            if exp_str == "true":
                exported = True
            elif exp_str == "false":
                exported = False

            perm = _attr(node, "permission") or None
            read_perm = _attr(node, "readPermission") or None
            write_perm = _attr(node, "writePermission") or None
            enabled_str = _attr(node, "enabled")
            enabled = enabled_str != "false"
            comp = ComponentInfo(
                tag=tag,
                name=name,
                exported=exported,
                permission=perm,
                read_permission=read_perm,
                write_permission=write_perm,
                enabled=enabled,
                isolated_process=_attr(node, "isolatedProcess") == "true",
                system_user_only=_attr(node, "systemUserOnly") == "true",
                direct_boot_aware=_attr(node, "directBootAware") == "true",
                process=_attr(node, "process"),
            )

            # collect intent filter actions and <data> deep-link / secret-code URIs
            for child in node.get("children", []):
                if child.get("tag") == "intent-filter":
                    for sub in child.get("children", []):
                        sub_tag = sub.get("tag")
                        if sub_tag == "action":
                            act = _attr(sub, "name")
                            if act:
                                comp.intent_filters.append(act)
                        elif sub_tag == "data":
                            scheme = _attr(sub, "scheme")
                            host = _attr(sub, "host")
                            port = _attr(sub, "port")
                            path = (
                                _attr(sub, "path")
                                or _attr(sub, "pathPrefix")
                                or _attr(sub, "pathPattern")
                                or _attr(sub, "pathSuffix")
                            )
                            mime = _attr(sub, "mimeType")
                            if scheme or host or path:
                                uri = f"{scheme}://" if scheme else ""
                                if host:
                                    uri += host
                                if port:
                                    uri += f":{port}"
                                if path:
                                    uri += path
                                comp.data_uris.append(uri)
                            elif mime:
                                comp.data_uris.append(f"mime:{mime}")

            mf.components.append(comp)

        for child in node.get("children", []):
            walk(child, tag)

    walk(tree)
    return mf


# ── DEX parser internals ─────────────────────────────────────────────────────

def _uleb128(data: bytes, off: int) -> Tuple[int, int]:
    """Read a bounded 32-bit ULEB128 integer from data at offset."""
    result = 0
    shift = 0
    for _ in range(5):
        if off >= len(data):
            raise ValueError("Truncated ULEB128 value")
        b = data[off]
        off += 1
        result |= (b & 0x7F) << shift
        if not (b & 0x80):
            return result, off
        shift += 7
    raise ValueError("ULEB128 value exceeds 32 bits")


def _dex_read_string(data: bytes, off: int) -> str:
    """Read a DEX string (ULEB128 utf16_len + UTF-8 bytes + null)."""
    _utf16_len, off = _uleb128(data, off)
    end = data.index(b'\x00', off)
    raw = data[off:end]
    return raw.decode("utf-8", errors="replace")


def _parse_dex(data: bytes, filename: str = "classes.dex") -> DEXFile:
    """
    Parse a single DEX file buffer.
    Raises ValueError on bad magic or unsupported endianness.
    """
    if not data.startswith(_DEX_MAGIC_PREFIX):
        raise ValueError(f"Not a DEX file: {data[:8]!r}")
    version = data[4:7].decode("ascii", errors="replace")

    endian = struct.unpack_from("<I", data, 40)[0]
    if endian != _DEX_ENDIAN_CONST:
        raise ValueError(f"Big-endian or corrupt DEX not supported: {endian:#010x}")

    file_size        = struct.unpack_from("<I", data, 32)[0]
    string_ids_size  = struct.unpack_from("<I", data, 56)[0]
    string_ids_off   = struct.unpack_from("<I", data, 60)[0]
    type_ids_size    = struct.unpack_from("<I", data, 64)[0]
    type_ids_off     = struct.unpack_from("<I", data, 68)[0]
    proto_ids_size   = struct.unpack_from("<I", data, 72)[0]
    proto_ids_off    = struct.unpack_from("<I", data, 76)[0]
    field_ids_size   = struct.unpack_from("<I", data, 80)[0]
    field_ids_off    = struct.unpack_from("<I", data, 84)[0]
    method_ids_size  = struct.unpack_from("<I", data, 88)[0]
    method_ids_off   = struct.unpack_from("<I", data, 92)[0]
    class_defs_size  = struct.unpack_from("<I", data, 96)[0]
    class_defs_off   = struct.unpack_from("<I", data, 100)[0]

    # String IDs: array of u32 data offsets
    str_offsets: List[int] = list(
        struct.unpack_from(f"<{string_ids_size}I", data, string_ids_off)
    ) if string_ids_size else []

    # Type IDs: array of u32 string_idx
    type_ids: List[int] = list(
        struct.unpack_from(f"<{type_ids_size}I", data, type_ids_off)
    ) if type_ids_size else []

    # Proto IDs: array of {shorty_idx(u32), return_type_idx(u32), params_off(u32)}
    proto_ids: List[Tuple[int,int,int]] = []
    for i in range(proto_ids_size):
        base = proto_ids_off + i * 12
        proto_ids.append(struct.unpack_from("<III", data, base))

    # Method IDs: array of {class_idx(u16), proto_idx(u16), name_idx(u32)}
    method_ids: List[Tuple[int,int,int]] = []
    for i in range(method_ids_size):
        base = method_ids_off + i * 8
        ci, pi = struct.unpack_from("<HH", data, base)
        ni,    = struct.unpack_from("<I",  data, base + 4)
        method_ids.append((ci, pi, ni))

    # Field IDs: array of {class_idx(u16), type_idx(u16), name_idx(u32)}
    field_ids: List[Tuple[int,int,int]] = []
    for i in range(field_ids_size):
        base = field_ids_off + i * 8
        ci, ti = struct.unpack_from("<HH", data, base)
        ni,    = struct.unpack_from("<I",  data, base + 4)
        field_ids.append((ci, ti, ni))

    # Class defs: 8 x u32 per entry
    class_defs_raw: List[Tuple] = []
    for i in range(class_defs_size):
        base = class_defs_off + i * 32
        class_defs_raw.append(struct.unpack_from("<8I", data, base))

    return DEXFile(
        filename         = filename,
        version          = version,
        file_size        = file_size,
        string_count     = string_ids_size,
        type_count       = type_ids_size,
        method_count     = method_ids_size,
        field_count      = field_ids_size,
        class_count      = class_defs_size,
        _data            = data,
        _str_offsets     = str_offsets,
        _type_ids        = type_ids,
        _proto_ids       = proto_ids,
        _method_ids      = method_ids,
        _field_ids       = field_ids,
        _class_defs_raw  = class_defs_raw,
    )


# ── resources.arsc (RES_TABLE_TYPE) parser ───────────────────────────────────

_CHUNK_TABLE = 0x0002
_CHUNK_TABLE_PACKAGE = 0x0200
_CHUNK_TABLE_TYPE = 0x0201
_FLAG_SPARSE = 0x01
_FLAG_OFFSET16 = 0x02
_ENTRY_FLAG_COMPLEX = 0x0001
_ENTRY_FLAG_COMPACT = 0x0008


def _res_read_utf8_len(data: bytes, off: int) -> Tuple[int, int]:
    if off >= len(data):
        return 0, off
    b = data[off]
    off += 1
    if b & 0x80 and off < len(data):
        val = ((b & 0x7F) << 8) | data[off]
        return val, off + 1
    return b, off


def _res_read_string_pool(data: bytes, base: int) -> Tuple[List[str], int]:
    """Parse an Android ResStringPool chunk (used by both AXML and resources.arsc)."""
    header_size = struct.unpack_from("<H", data, base + 2)[0]
    chunk_size = struct.unpack_from("<I", data, base + 4)[0]
    string_count = struct.unpack_from("<I", data, base + 8)[0]
    flags = struct.unpack_from("<I", data, base + 16)[0]
    strings_start = struct.unpack_from("<I", data, base + 20)[0]
    if header_size < 28 or chunk_size < header_size or base + chunk_size > len(data):
        raise ValueError("Invalid ResStringPool bounds")
    offsets_base = base + header_size
    strings_base = base + strings_start
    utf8 = bool(flags & _FLAG_UTF8)
    strings: List[str] = []
    n = len(data)
    for i in range(string_count):
        off_idx = offsets_base + i * 4
        if off_idx + 4 > n:
            strings.append("")
            continue
        rel_off = struct.unpack_from("<I", data, off_idx)[0]
        abs_off = strings_base + rel_off
        if abs_off >= n:
            strings.append("")
            continue
        if utf8:
            _, p = _res_read_utf8_len(data, abs_off)
            byte_len, p = _res_read_utf8_len(data, p)
            strings.append(data[p:min(n, p + byte_len)].decode("utf-8", errors="replace"))
        else:
            if abs_off + 2 > n:
                strings.append("")
                continue
            c0 = struct.unpack_from("<H", data, abs_off)[0]
            p = abs_off + 2
            if c0 & 0x8000 and p + 2 <= n:
                c1 = struct.unpack_from("<H", data, p)[0]
                length = ((c0 & 0x7FFF) << 16) | c1
                p += 2
            else:
                length = c0
            strings.append(data[p:min(n, p + length * 2)].decode("utf-16-le", errors="replace"))
    return strings, base + chunk_size


def parse_resources_arsc(data: bytes) -> Dict[int, List[str]]:
    """Resolve string-typed resource IDs (0x7fTTNNNN) from an Android resources.arsc table."""
    if len(data) < 12:
        return {}
    ctype, hsz, csize = struct.unpack_from("<HHI", data, 0)
    if ctype != _CHUNK_TABLE or hsz < 12:
        return {}
    end = min(len(data), csize)
    pos = hsz
    global_strings: List[str] = []
    resolved: Dict[int, List[str]] = {}

    while pos + 8 <= end:
        sub_type, sub_hsz, sub_size = struct.unpack_from("<HHI", data, pos)
        if sub_size < 8 or pos + sub_size > end:
            break
        if sub_type == _CHUNK_STRING_POOL and not global_strings:
            try:
                global_strings, _ = _res_read_string_pool(data, pos)
            except ValueError:
                pass
        elif sub_type == _CHUNK_TABLE_PACKAGE and sub_hsz >= 284:
            pkg_id = struct.unpack_from("<I", data, pos + 8)[0] & 0xFF
            pkg_end = pos + sub_size
            p = pos + sub_hsz
            while p + 8 <= pkg_end:
                t_type, t_hsz, t_size = struct.unpack_from("<HHI", data, p)
                if t_size < 8 or p + t_size > pkg_end:
                    break
                if t_type == _CHUNK_TABLE_TYPE and t_hsz >= 20 and global_strings:
                    type_id = data[p + 8]
                    t_flags = data[p + 9]
                    entry_count, entries_start = struct.unpack_from("<II", data, p + 12)
                    t_end = p + t_size
                    off_base = p + t_hsz
                    entry_base = p + entries_start
                    is_sparse = bool(t_flags & _FLAG_SPARSE)
                    is_off16 = bool(t_flags & _FLAG_OFFSET16)
                    for i in range(entry_count):
                        if is_sparse:
                            if off_base + (i + 1) * 4 > t_end:
                                break
                            e_idx, e_off16 = struct.unpack_from("<HH", data, off_base + i * 4)
                            if e_off16 == 0xFFFF:
                                continue
                            ep = entry_base + e_off16 * 4
                        elif is_off16:
                            if off_base + (i + 1) * 2 > t_end:
                                break
                            e_off16 = struct.unpack_from("<H", data, off_base + i * 2)[0]
                            if e_off16 == 0xFFFF:
                                continue
                            e_idx = i
                            ep = entry_base + e_off16 * 4
                        else:
                            if off_base + (i + 1) * 4 > t_end:
                                break
                            e_off = struct.unpack_from("<I", data, off_base + i * 4)[0]
                            if e_off == 0xFFFFFFFF:
                                continue
                            e_idx = i
                            ep = entry_base + e_off
                        if ep + 8 > t_end:
                            continue
                        w0, e_flags = struct.unpack_from("<HH", data, ep)
                        if e_flags & _ENTRY_FLAG_COMPACT:
                            val_type = (e_flags >> 8) & 0xFF
                            val_data = struct.unpack_from("<I", data, ep + 4)[0]
                        elif e_flags & _ENTRY_FLAG_COMPLEX:
                            continue
                        else:
                            vpos = ep + w0
                            if w0 < 8 or vpos + 8 > t_end:
                                continue
                            val_type = data[vpos + 3]
                            val_data = struct.unpack_from("<I", data, vpos + 4)[0]
                        if val_type == _AVAL_STRING and val_data < len(global_strings):
                            res_id = (pkg_id << 24) | (type_id << 16) | e_idx
                            s = global_strings[val_data]
                            bucket = resolved.setdefault(res_id, [])
                            if s not in bucket:
                                bucket.append(s)
                p += t_size
        pos += sub_size
    return resolved


# ── APK Signing Block (v2 / v3 / v3.1 / Source Stamp) parser ─────────────────

_APK_SIG_BLOCK_MAGIC = b"APK Sig Block 42"
_SIG_V2_ID = 0x7109871A
_SIG_V3_ID = 0xF05368C0
_SIG_V31_ID = 0x1B93AD61
_SOURCE_STAMP_V1_ID = 0x2B09189E
_SOURCE_STAMP_V2_ID = 0x6DFF800D
_V3_PROOF_OF_ROTATION_ATTR_ID = 0x3BA06F8C


def _read_len_prefixed(buf: bytes, pos: int) -> Tuple[bytes, int]:
    if pos + 4 > len(buf):
        raise ValueError("Truncated length-prefixed APK signing block")
    length = struct.unpack_from("<I", buf, pos)[0]
    end = pos + 4 + length
    if end > len(buf):
        raise ValueError("Out-of-bounds length-prefixed APK signing block")
    return buf[pos + 4:end], end


def _parse_sig_scheme_signers(payload: bytes, *, is_v3: bool) -> Tuple[List[str], bool, List[Tuple[int, int]]]:
    import hashlib

    cert_hashes: List[str] = []
    has_lineage = False
    sdk_ranges: List[Tuple[int, int]] = []
    try:
        signers_seq, _ = _read_len_prefixed(payload, 0)
        pos = 0
        while pos < len(signers_seq):
            signer, pos = _read_len_prefixed(signers_seq, pos)
            signed_data, _ = _read_len_prefixed(signer, 0)
            spos = 0
            _, spos = _read_len_prefixed(signed_data, spos)  # digests
            certs_seq, spos = _read_len_prefixed(signed_data, spos)
            cpos = 0
            while cpos < len(certs_seq):
                cert_der, cpos = _read_len_prefixed(certs_seq, cpos)
                if cert_der:
                    h = hashlib.sha256(cert_der).hexdigest()
                    if h not in cert_hashes:
                        cert_hashes.append(h)
            if is_v3 and spos + 8 <= len(signed_data):
                min_sdk, max_sdk = struct.unpack_from("<II", signed_data, spos)
                sdk_ranges.append((min_sdk, max_sdk))
                spos += 8
            if spos + 4 <= len(signed_data):
                attrs_seq, _ = _read_len_prefixed(signed_data, spos)
                apos = 0
                while apos < len(attrs_seq):
                    attr, apos = _read_len_prefixed(attrs_seq, apos)
                    if len(attr) >= 4:
                        attr_id = struct.unpack_from("<I", attr, 0)[0]
                        if attr_id == _V3_PROOF_OF_ROTATION_ATTR_ID:
                            has_lineage = True
    except ValueError:
        pass
    return cert_hashes, has_lineage, sdk_ranges


def parse_apk_signing_block(data: bytes, zip_names: Optional[List[str]] = None) -> Dict:
    """Inspect APK v1 JAR signature files and v2/v3/v3.1/Source-Stamp APK Signing Block."""
    schemes: List[str] = []
    signer_sha256: List[str] = []
    has_v3_lineage = False
    has_source_stamp = False
    v3_sdk_ranges: List[Dict[str, int]] = []
    block_ids: List[str] = []

    if zip_names is not None:
        has_v1 = any(
            n.startswith("META-INF/") and n.upper().endswith((".RSA", ".DSA", ".EC"))
            for n in zip_names
        )
        if has_v1:
            schemes.append("v1")

    eocd = data.rfind(b"PK\x05\x06", max(0, len(data) - 65557))
    if eocd >= 0 and eocd + 20 <= len(data):
        cd_off = struct.unpack_from("<I", data, eocd + 16)[0]
        if cd_off >= 32 and cd_off <= len(data) and data[cd_off - 16:cd_off] == _APK_SIG_BLOCK_MAGIC:
            sz_footer = struct.unpack_from("<Q", data, cd_off - 24)[0]
            blk_start = cd_off - sz_footer - 8
            if blk_start >= 0 and blk_start + 8 <= cd_off - 24:
                sz_header = struct.unpack_from("<Q", data, blk_start)[0]
                if sz_header == sz_footer:
                    pos = blk_start + 8
                    end = cd_off - 24
                    while pos + 12 <= end:
                        pair_len = struct.unpack_from("<Q", data, pos)[0]
                        if pair_len < 4 or pos + 8 + pair_len > end:
                            break
                        pair_id = struct.unpack_from("<I", data, pos + 8)[0]
                        val = data[pos + 12:pos + 8 + pair_len]
                        block_ids.append(f"{pair_id:#010x}")
                        if pair_id == _SIG_V2_ID:
                            if "v2" not in schemes:
                                schemes.append("v2")
                            hashes, _, _ = _parse_sig_scheme_signers(val, is_v3=False)
                            for h in hashes:
                                if h not in signer_sha256:
                                    signer_sha256.append(h)
                        elif pair_id == _SIG_V3_ID:
                            if "v3" not in schemes:
                                schemes.append("v3")
                            hashes, lineage, ranges = _parse_sig_scheme_signers(val, is_v3=True)
                            for h in hashes:
                                if h not in signer_sha256:
                                    signer_sha256.append(h)
                            if lineage:
                                has_v3_lineage = True
                            for lo, hi in ranges:
                                v3_sdk_ranges.append({"min_sdk": lo, "max_sdk": hi})
                        elif pair_id == _SIG_V31_ID:
                            if "v3.1" not in schemes:
                                schemes.append("v3.1")
                            hashes, lineage, ranges = _parse_sig_scheme_signers(val, is_v3=True)
                            for h in hashes:
                                if h not in signer_sha256:
                                    signer_sha256.append(h)
                            if lineage:
                                has_v3_lineage = True
                            for lo, hi in ranges:
                                v3_sdk_ranges.append({"min_sdk": lo, "max_sdk": hi})
                        elif pair_id in (_SOURCE_STAMP_V1_ID, _SOURCE_STAMP_V2_ID):
                            has_source_stamp = True
                        pos += 8 + pair_len

    v1_only_risk = ("v1" in schemes) and not any(s in schemes for s in ("v2", "v3", "v3.1"))
    return {
        "schemes": schemes,
        "signer_sha256": signer_sha256,
        "has_v3_lineage": has_v3_lineage,
        "has_source_stamp": has_source_stamp,
        "v1_only_risk": v1_only_risk,
        "v3_sdk_ranges": v3_sdk_ranges,
        "block_ids": block_ids,
    }


# ── ART VDEX / OAT (.vdex / .odex / .oat) container parsers ──────────────────

_VDEX_SECTION_NAMES = {
    0: "checksums",
    1: "dex_files",
    2: "verifier_deps",
    3: "type_lookup_table",
}
_OAT_ISA_NAMES = {
    0: "none",
    1: "arm",
    2: "arm64",
    3: "thumb2",
    4: "x86",
    5: "x86_64",
    6: "mips",
    7: "mips64",
    8: "riscv64",
}


def _carve_embedded_dex(data: bytes) -> List[Tuple[int, bytes]]:
    """Extract validated embedded standard DEX payloads (dex\\n035..041) from an ART container."""
    found: List[Tuple[int, bytes]] = []
    n = len(data)
    pos = 0
    while pos < n:
        idx = data.find(b"dex\n0", pos)
        if idx < 0 or idx + 112 > n:
            break
        if data[idx + 7:idx + 8] == b"\x00":
            file_size = struct.unpack_from("<I", data, idx + 32)[0]
            header_size = struct.unpack_from("<I", data, idx + 36)[0]
            endian = struct.unpack_from("<I", data, idx + 40)[0]
            if (
                endian == _DEX_ENDIAN_CONST
                and header_size in (0x70, 0x78)
                and header_size <= file_size <= n - idx
            ):
                found.append((idx, data[idx:idx + file_size]))
                pos = idx + file_size
                continue
        pos = idx + 4
    return found


def parse_vdex(data: bytes) -> Dict:
    """Parse an Android ART .vdex header (v019/v021/v027), sections, and embedded DEX payloads."""
    if len(data) < 16 or data[:4] != b"vdex":
        raise ValueError("Not an Android VDEX file")
    version = data[4:8].split(b"\x00", 1)[0].decode("ascii", errors="replace")
    sections: List[Dict[str, int | str]] = []
    dex_checksums: List[str] = []
    if version >= "027" and len(data) >= 12:
        num_sections = struct.unpack_from("<I", data, 8)[0]
        if num_sections <= 64 and 12 + num_sections * 12 <= len(data):
            for i in range(num_sections):
                kind, s_off, s_size = struct.unpack_from("<III", data, 12 + i * 12)
                sections.append({
                    "kind": _VDEX_SECTION_NAMES.get(kind, f"section_{kind}"),
                    "offset": s_off,
                    "size": s_size,
                })
                if kind == 0 and s_size >= 4 and s_off + s_size <= len(data):
                    for c_off in range(s_off, s_off + (s_size - (s_size % 4)), 4):
                        val = struct.unpack_from("<I", data, c_off)[0]
                        dex_checksums.append(f"{val:#010x}")
    dex_blobs = _carve_embedded_dex(data)
    return {
        "kind": "vdex",
        "version": version,
        "size_bytes": len(data),
        "sections": sections,
        "dex_checksums": dex_checksums,
        "embedded_dex_offsets": [off for off, _ in dex_blobs],
        "embedded_dex_blobs": [blob for _, blob in dex_blobs],
    }


def parse_oat(data: bytes) -> Dict:
    """Parse an Android ART .odex/.oat ELF wrapper or raw oat\\n header and embedded DEX files."""
    oat_off = data.find(b"oat\n")
    if oat_off < 0 or oat_off + 84 > len(data):
        raise ValueError("Not an Android OAT/ODEX file")
    version = data[oat_off + 4:oat_off + 8].split(b"\x00", 1)[0].decode("ascii", errors="replace")
    isa_id = struct.unpack_from("<I", data, oat_off + 12)[0]
    dex_count = struct.unpack_from("<I", data, oat_off + 20)[0]
    kv_store: Dict[str, str] = {}
    # Key-value store size is the last uint32 of the fixed OAT header (+72 on OAT 281, +80/+76/+68 on earlier OAT)
    for kv_len_off in (oat_off + 72, oat_off + 80, oat_off + 76, oat_off + 68):
        if kv_len_off + 4 > len(data):
            continue
        kv_size = struct.unpack_from("<I", data, kv_len_off)[0]
        if 4 <= kv_size <= 65536 and kv_len_off + 4 + kv_size <= len(data):
            raw_kv = data[kv_len_off + 4:kv_len_off + 4 + kv_size]
            parts = raw_kv.split(b"\x00")
            candidate: Dict[str, str] = {}
            valid_keys = {"compiler-filter", "dex2oat-cmdline", "classpath", "bootclasspath", "pic", "debuggable", "apex-versions"}
            i = 0
            while i + 1 < len(parts):
                k = parts[i].decode("ascii", errors="ignore")
                if not k:
                    i += 1
                    continue
                v = parts[i + 1].decode("utf-8", errors="ignore")
                if all(32 <= ord(ch) < 127 for ch in k):
                    candidate[k] = v
                i += 2
            if valid_keys & set(candidate.keys()):
                kv_store = candidate
                break
    dex_blobs = _carve_embedded_dex(data)
    return {
        "kind": "oat",
        "version": version,
        "isa": _OAT_ISA_NAMES.get(isa_id, f"isa_{isa_id}"),
        "oat_header_offset": oat_off,
        "declared_dex_count": dex_count,
        "size_bytes": len(data),
        "key_value_store": kv_store,
        "embedded_dex_offsets": [off for off, _ in dex_blobs],
        "embedded_dex_blobs": [blob for _, blob in dex_blobs],
    }


# ── Android APEX / CAPEX container parser ────────────────────────────────────

_AVB_ALGO_NAMES = {
    0: "NONE",
    1: "SHA256_RSA2048",
    2: "SHA256_RSA4096",
    3: "SHA256_RSA8192",
    4: "SHA512_RSA2048",
    5: "SHA512_RSA4096",
    6: "SHA512_RSA8192",
}


def _pb_read_varint(data: bytes, pos: int) -> Tuple[int, int]:
    result = 0
    shift = 0
    n = len(data)
    while pos < n and shift < 70:
        b = data[pos]
        pos += 1
        result |= (b & 0x7F) << shift
        if not (b & 0x80):
            return result, pos
        shift += 7
    raise ValueError("Truncated protobuf varint")


def parse_apex_manifest_pb(data: bytes) -> Dict:
    """Decode an Android apex_manifest.pb protobuf without external protobuf dependencies."""
    pos = 0
    n = len(data)
    out: Dict = {
        "name": "",
        "version": 0,
        "version_name": "",
        "pre_install_hook": "",
        "post_install_hook": "",
        "no_code": False,
        "provide_native_libs": [],
        "require_native_libs": [],
        "jni_libs": [],
        "provide_shared_apex_libs": False,
        "require_shared_apex_libs": [],
        "supports_rebootless_update": False,
    }
    while pos < n:
        try:
            tag, pos = _pb_read_varint(data, pos)
        except ValueError:
            break
        field_num = tag >> 3
        wire_type = tag & 0x7
        if wire_type == 0:
            val, pos = _pb_read_varint(data, pos)
            if field_num == 2:
                out["version"] = val
            elif field_num == 6:
                out["no_code"] = bool(val)
            elif field_num == 10:
                out["provide_shared_apex_libs"] = bool(val)
            elif field_num == 13:
                out["supports_rebootless_update"] = bool(val)
        elif wire_type == 1:
            pos += 8
        elif wire_type == 2:
            length, pos = _pb_read_varint(data, pos)
            if pos + length > n:
                break
            raw = data[pos:pos + length]
            pos += length
            text = raw.decode("utf-8", errors="replace")
            if field_num == 1:
                out["name"] = text
            elif field_num == 3:
                out["pre_install_hook"] = text
            elif field_num == 4:
                out["post_install_hook"] = text
            elif field_num == 5:
                out["version_name"] = text
            elif field_num == 7:
                out["provide_native_libs"].append(text)
            elif field_num == 8:
                out["require_native_libs"].append(text)
            elif field_num == 9:
                out["jni_libs"].append(text)
            elif field_num == 11:
                out["require_shared_apex_libs"].append(text)
        elif wire_type == 5:
            pos += 4
        else:
            break
    return out


_ACONFIG_STATES = {1: "ENABLED", 2: "DISABLED"}
_ACONFIG_PERMS = {1: "READ_ONLY", 2: "READ_WRITE"}
_ACONFIG_PURPOSES = {1: "FEATURE", 2: "BUGFIX"}


def _parse_single_aconfig_flag(msg: bytes) -> Dict:
    pos = 0
    n = len(msg)
    out: Dict = {
        "package": "",
        "name": "",
        "namespace": "",
        "description": "",
        "bugs": [],
        "state": "UNKNOWN",
        "permission": "UNKNOWN",
        "is_fixed_read_only": False,
        "is_exported": False,
        "container": "",
        "purpose": "",
    }
    while pos < n:
        try:
            tag, pos = _pb_read_varint(msg, pos)
        except ValueError:
            break
        fnum = tag >> 3
        wtype = tag & 0x7
        if wtype == 0:
            val, pos = _pb_read_varint(msg, pos)
            if fnum == 6:
                out["state"] = _ACONFIG_STATES.get(val, f"STATE_{val}")
            elif fnum == 7:
                out["permission"] = _ACONFIG_PERMS.get(val, f"PERM_{val}")
            elif fnum == 9:
                out["is_fixed_read_only"] = bool(val)
            elif fnum == 10:
                out["is_exported"] = bool(val)
            elif fnum == 13:
                out["purpose"] = _ACONFIG_PURPOSES.get(val, f"PURPOSE_{val}")
        elif wtype == 1:
            pos += 8
        elif wtype == 2:
            ln, pos = _pb_read_varint(msg, pos)
            if pos + ln > n:
                break
            raw = msg[pos:pos + ln]
            pos += ln
            if fnum in (1, 2, 3, 4, 5, 11):
                txt = raw.decode("utf-8", errors="replace")
                if fnum == 1:
                    out["package"] = txt
                elif fnum == 2:
                    out["name"] = txt
                elif fnum == 3:
                    out["namespace"] = txt
                elif fnum == 4:
                    out["description"] = txt
                elif fnum == 5:
                    out["bugs"].append(txt)
                elif fnum == 11:
                    out["container"] = txt
        elif wtype == 5:
            pos += 4
        else:
            break
    return out


def parse_aconfig_flags_pb(data: bytes) -> List[Dict]:
    """Decode an Android 14-17 aconfig_flags.pb protobuf (parsed_flags) with zero external deps."""
    pos = 0
    n = len(data)
    flags: List[Dict] = []
    while pos < n:
        try:
            tag, pos = _pb_read_varint(data, pos)
        except ValueError:
            break
        fnum = tag >> 3
        wtype = tag & 0x7
        if wtype == 2:
            ln, pos = _pb_read_varint(data, pos)
            if pos + ln > n:
                break
            if fnum == 1:
                flags.append(_parse_single_aconfig_flag(data[pos:pos + ln]))
            pos += ln
        elif wtype == 0:
            _, pos = _pb_read_varint(data, pos)
        elif wtype == 1:
            pos += 8
        elif wtype == 5:
            pos += 4
        else:
            break
    return flags


def _lz4_decompress_erofs_block(src: bytes, dst_len: int) -> bytes:
    """Pure-stdlib LZ4 raw block decompressor handling EROFS zero-padded front alignment."""
    i = 0
    n = len(src)
    while i < n and src[i] == 0:
        i += 1
    out = bytearray()
    while i < n and len(out) < dst_len:
        tok = src[i]
        i += 1
        lit_len = tok >> 4
        if lit_len == 15:
            while i < n:
                b = src[i]
                i += 1
                lit_len += b
                if b != 255:
                    break
        if lit_len:
            out.extend(src[i:i + lit_len])
            i += lit_len
        if len(out) >= dst_len or i + 2 > n:
            break
        match_off = src[i] | (src[i + 1] << 8)
        i += 2
        if match_off == 0 or match_off > len(out):
            break
        match_len = (tok & 0x0F) + 4
        if (tok & 0x0F) == 15:
            while i < n:
                b = src[i]
                i += 1
                match_len += b
                if b != 255:
                    break
        start = len(out) - match_off
        if match_off >= match_len:
            out.extend(out[start:start + match_len])
        else:
            for k in range(match_len):
                out.append(out[start + k])
    return bytes(out[:dst_len])


class ErofsReader:
    """Pure-stdlib zero-mount EROFS reader supporting flat, inline, and LZ4 compact-2B/4B files."""

    def __init__(self, img: bytes) -> None:
        if len(img) < 1152 or struct.unpack_from("<I", img, 1024)[0] != 0xE0F5E1E2:
            raise ValueError("Not an EROFS image")
        self.img = img
        sb = img[1024:1152]
        self.checksum, self.feature_compat, blkszbits, _, self.root_nid = struct.unpack_from("<IIBBH", sb, 4)
        self.inodes, _, _, self.blocks, self.meta_blkaddr, _ = struct.unpack_from("<QQIIII", sb, 16)
        self.volume_name = sb[64:80].split(b"\x00", 1)[0].decode("utf-8", errors="replace")
        self.feature_incompat = struct.unpack_from("<I", sb, 80)[0]
        self.block_size = 1 << blkszbits if 9 <= blkszbits <= 16 else 4096
        self._path_to_nid: Optional[Dict[str, Tuple[int, int, int]]] = None

    def _inode_info(self, nid: int) -> Tuple[int, int, int, int, int]:
        off = self.meta_blkaddr * self.block_size + nid * 32
        if off + 32 > len(self.img):
            raise ValueError(f"EROFS inode nid={nid} out of range")
        fmt, xattr = struct.unpack_from("<HH", self.img, off)
        ver = fmt & 1
        layout = (fmt >> 1) & 7
        xsz = (12 + (xattr - 1) * 4) if xattr else 0
        if ver == 0:
            size, raw_blk = struct.unpack_from("<II", self.img, off + 8)
            data_off = off + 32 + xsz
        else:
            if off + 64 > len(self.img):
                raise ValueError(f"EROFS extended inode nid={nid} truncated")
            size = struct.unpack_from("<Q", self.img, off + 8)[0]
            raw_blk = struct.unpack_from("<I", self.img, off + 16)[0]
            data_off = off + 64 + xsz
        return ver, layout, size, raw_blk, data_off

    def _read_compact_compressed(self, m_off: int, size: int, max_bytes: int) -> bytes:
        img = self.img
        blk = self.block_size
        if m_off + 8 > len(img):
            return b""
        h_advise = struct.unpack_from("<H", img, m_off + 4)[0]
        h_clusterbits = img[m_off + 7] & 0x0F
        lcluster_sz = blk << h_clusterbits
        lobits = 12 + h_clusterbits
        lomask = (1 << lobits) - 1
        cblk_flag = 1 << (lobits - 1)
        read_limit = min(size, max_bytes)
        total_lcn = (size + lcluster_sz - 1) // lcluster_sz
        base = m_off + 8
        use_2b = bool(h_advise & 0x1)
        big_pcluster = bool(h_advise & 0x2)

        rem32 = (32 - (base % 32)) % 32
        init_4b = (rem32 // 4) if (use_2b and rem32) else (0 if use_2b else total_lcn)
        if init_4b > total_lcn:
            init_4b = total_lcn
        rem = total_lcn - init_4b
        cnt_2b = ((rem // 16) * 16) if use_2b else 0
        end_4b = rem - cnt_2b

        lclusters: List[Tuple[int, int, int, int]] = []
        pos = base
        done = 0
        while done < init_4b and pos + 8 <= len(img):
            lo0, lo1, blkaddr = struct.unpack_from("<HHI", img, pos)
            pos += 8
            lclusters.append(((lo0 >> lobits) & 3, lo0 & lomask, blkaddr, 0))
            done += 1
            if done < init_4b:
                lclusters.append(((lo1 >> lobits) & 3, lo1 & lomask, blkaddr, 1))
                done += 1
        encbits = lobits + 2
        encmask = (1 << encbits) - 1
        for _ in range(cnt_2b // 16):
            if pos + 32 > len(img):
                break
            bits_int = int.from_bytes(img[pos:pos + 28], "little")
            blkaddr = struct.unpack_from("<I", img, pos + 28)[0]
            pos += 32
            for j in range(16):
                lo = (bits_int >> (j * encbits)) & encmask
                lclusters.append(((lo >> lobits) & 3, lo & lomask, blkaddr, j))
        done = 0
        while done < end_4b and pos + 8 <= len(img):
            lo0, lo1, blkaddr = struct.unpack_from("<HHI", img, pos)
            pos += 8
            lclusters.append(((lo0 >> lobits) & 3, lo0 & lomask, blkaddr, 0))
            done += 1
            if done < end_4b:
                lclusters.append(((lo1 >> lobits) & 3, lo1 & lomask, blkaddr, 1))
                done += 1

        spans: List[Tuple[int, int, int, int]] = []
        cur_blk = 0
        for i, (lt, lv, pblk, idx_in_pack) in enumerate(lclusters):
            if idx_in_pack == 0:
                cur_blk = pblk
            if lt in (0, 1, 3):
                cblks = 1
                if big_pcluster and lt in (1, 3) and i + 1 < len(lclusters):
                    nlt, nlv, _, _ = lclusters[i + 1]
                    if nlt == 2 and (nlv & cblk_flag):
                        cblks = nlv & (cblk_flag - 1)
                spans.append((i * lcluster_sz + lv, lt, cur_blk, cblks))
                cur_blk += cblks

        out = bytearray(read_limit)
        for idx, (start_b, lt, pblk, cblks) in enumerate(spans):
            if start_b >= read_limit:
                break
            end_b = min(spans[idx + 1][0] if idx + 1 < len(spans) else size, read_limit)
            if end_b <= start_b:
                continue
            want = end_b - start_b
            raw_p = img[pblk * blk:(pblk + cblks) * blk]
            if lt == 0:
                out[start_b:end_b] = raw_p[:want]
            else:
                dec = _lz4_decompress_erofs_block(raw_p, want)
                out[start_b:start_b + len(dec)] = dec
        return bytes(out)

    def read_inode(self, nid: int, max_bytes: int = 64 * 1024 * 1024) -> bytes:
        _, layout, size, raw_blk, data_off = self._inode_info(nid)
        want = min(size, max_bytes)
        if layout == 0:  # FLAT_PLAIN
            start = raw_blk * self.block_size
            return self.img[start:min(len(self.img), start + want)]
        if layout == 2:  # FLAT_INLINE
            tail_sz = size % self.block_size
            full_sz = size - tail_sz
            buf = bytearray()
            if full_sz > 0:
                start = raw_blk * self.block_size
                buf.extend(self.img[start:min(len(self.img), start + min(full_sz, want))])
            if len(buf) < want and tail_sz > 0:
                rem = want - len(buf)
                buf.extend(self.img[data_off:min(len(self.img), data_off + min(tail_sz, rem))])
            return bytes(buf[:want])
        if layout == 3:  # Z_EROFS_VLE_COMPRESSION_COMPACT
            m_off = (data_off + 3) & ~3
            return self._read_compact_compressed(m_off, size, max_bytes)
        return b""

    def list_dir(self, nid: int) -> List[Dict]:
        raw = self.read_inode(nid, max_bytes=1024 * 1024)
        entries: List[Dict] = []
        pos = 0
        blk = self.block_size
        while pos < len(raw):
            block = raw[pos:pos + blk]
            if len(block) < 12:
                break
            first_nameoff = struct.unpack_from("<H", block, 8)[0]
            if first_nameoff < 12 or first_nameoff > len(block) or first_nameoff % 12 != 0:
                break
            count = first_nameoff // 12
            for idx in range(count):
                enid, nameoff, ftype = struct.unpack_from("<QHB", block, idx * 12)
                next_off = (
                    struct.unpack_from("<H", block, (idx + 1) * 12 + 8)[0]
                    if idx + 1 < count
                    else len(block)
                )
                if nameoff < next_off <= len(block):
                    name = block[nameoff:next_off].rstrip(b"\x00").decode("utf-8", errors="replace")
                    if name and name not in (".", ".."):
                        entries.append({"name": name, "nid": enid, "file_type": ftype})
            pos += blk
        return entries

    def walk(self, max_entries: int = 5000) -> List[Dict]:
        results: List[Dict] = []
        mapping: Dict[str, Tuple[int, int, int]] = {}
        seen_dirs: set = set()

        def _rec(nid: int, prefix: str) -> None:
            if nid in seen_dirs or len(results) >= max_entries:
                return
            seen_dirs.add(nid)
            for ent in self.list_dir(nid):
                if len(results) >= max_entries:
                    break
                p = f"{prefix}/{ent['name']}"
                enid = ent["nid"]
                ft = ent["file_type"]
                try:
                    _, _, sz, _, _ = self._inode_info(enid)
                except ValueError:
                    sz = 0
                is_dir = ft == 2
                is_reg = ft == 1
                mapping[p] = (enid, ft, sz)
                results.append({
                    "path": p,
                    "nid": enid,
                    "size": sz,
                    "is_dir": is_dir,
                    "is_reg": is_reg,
                    "file_type": ft,
                })
                if is_dir:
                    _rec(enid, p)

        _rec(self.root_nid, "")
        self._path_to_nid = mapping
        return results

    def read_file(self, path: str, max_bytes: int = 64 * 1024 * 1024) -> Optional[bytes]:
        if self._path_to_nid is None:
            self.walk()
        assert self._path_to_nid is not None
        rec = self._path_to_nid.get(path)
        if rec is None:
            return None
        return self.read_inode(rec[0], max_bytes=max_bytes)


def parse_erofs_superblock(img: bytes) -> Dict:
    """Parse an EROFS (0xE0F5E1E2) superblock and list root directory entries."""
    reader = ErofsReader(img)
    return {
        "filesystem": "erofs",
        "block_size": reader.block_size,
        "root_nid": reader.root_nid,
        "inodes": reader.inodes,
        "blocks": reader.blocks,
        "meta_blkaddr": reader.meta_blkaddr,
        "volume_name": reader.volume_name,
        "feature_compat": reader.feature_compat,
        "feature_incompat": reader.feature_incompat,
        "root_entries": reader.list_dir(reader.root_nid),
    }


def _inspect_apex_payload_img(img: bytes) -> Dict:
    fs_type = "unknown"
    if len(img) > 1084 and struct.unpack_from("<H", img, 1024 + 0x38)[0] == 0xEF53:
        fs_type = "ext4"
    elif len(img) > 1028 and struct.unpack_from("<I", img, 1024)[0] == 0xE0F5E1E2:
        fs_type = "erofs"
    elif img[:4] == b"hsqs":
        fs_type = "squashfs"

    avb: Dict = {"has_footer": False}
    if len(img) >= 64 and img[-64:-60] == b"AVBf":
        maj, minv, orig_size, vbmeta_off, vbmeta_size = struct.unpack_from(">IIQQQ", img, len(img) - 60)
        avb = {
            "has_footer": True,
            "footer_version": f"{maj}.{minv}",
            "original_image_size": orig_size,
            "vbmeta_offset": vbmeta_off,
            "vbmeta_size": vbmeta_size,
        }
        if vbmeta_off + 176 <= len(img) and img[vbmeta_off:vbmeta_off + 4] == b"AVB0":
            algo_id = struct.unpack_from(">I", img, vbmeta_off + 28)[0]
            rollback_idx = struct.unpack_from(">Q", img, vbmeta_off + 112)[0]
            flags = struct.unpack_from(">I", img, vbmeta_off + 120)[0]
            release_str = img[vbmeta_off + 128:vbmeta_off + 176].split(b"\x00", 1)[0].decode("ascii", errors="ignore")
            avb["vbmeta_magic"] = "AVB0"
            avb["algorithm"] = _AVB_ALGO_NAMES.get(algo_id, f"algo_{algo_id}")
            avb["rollback_index"] = rollback_idx
            avb["vbmeta_flags"] = flags
            if release_str:
                avb["avb_release"] = release_str

    files: List[Dict] = []
    erofs_info: Dict = {}
    if fs_type == "ext4":
        try:
            import io
            from ablation.parsers.wic_ext4 import Ext4Reader

            reader = Ext4Reader(io.BytesIO(img), 0, len(img))
            for node in reader.walk(max_entries=5000):
                if node.is_reg:
                    files.append({"path": node.path, "size": node.size})
        except Exception:
            pass
    elif fs_type == "erofs":
        try:
            reader = ErofsReader(img)
            erofs_info = {
                "filesystem": "erofs",
                "block_size": reader.block_size,
                "root_nid": reader.root_nid,
                "inodes": reader.inodes,
                "blocks": reader.blocks,
                "meta_blkaddr": reader.meta_blkaddr,
                "volume_name": reader.volume_name,
                "feature_compat": reader.feature_compat,
                "feature_incompat": reader.feature_incompat,
            }
            for node in reader.walk(max_entries=5000):
                if node["is_reg"]:
                    files.append({"path": node["path"], "size": node["size"]})
        except Exception:
            pass

    out: Dict = {
        "size_bytes": len(img),
        "filesystem": fs_type,
        "avb": avb,
        "disk_images_mounted": 0,
        "file_count": len(files),
        "files": files,
    }
    if erofs_info:
        out["erofs"] = erofs_info
    return out


def parse_apex(
    data: bytes,
    name: str = "module.apex",
    max_payload_bytes: int = 256 * 1024 * 1024,
    *,
    include_payload_bytes: bool = False,
) -> Dict:
    """Parse an Android .apex or compressed .capex container (manifest.pb, AVB pubkey, signing, payload)."""
    import hashlib
    import io

    with zipfile.ZipFile(io.BytesIO(data), "r") as zf:
        names = zf.namelist()
        is_compressed = "original_apex" in names
        manifest: Dict = {}
        if "apex_manifest.pb" in names:
            manifest = parse_apex_manifest_pb(zf.read("apex_manifest.pb"))
        elif "apex_manifest.json" in names:
            import json as _json
            manifest = _json.loads(zf.read("apex_manifest.json").decode("utf-8", errors="replace"))

        pubkey: Dict = {}
        if "apex_pubkey" in names:
            pk = zf.read("apex_pubkey")
            key_bits = struct.unpack_from(">I", pk, 0)[0] if len(pk) >= 4 else 0
            pubkey = {
                "size_bytes": len(pk),
                "rsa_bits": key_bits,
                "sha256": hashlib.sha256(pk).hexdigest(),
            }

        signing = parse_apk_signing_block(data, names)
        payload_info: Dict = {}
        payload_bytes: Optional[bytes] = None
        inner_entries: List[str] = []

        if "apex_payload.img" in names:
            if zf.getinfo("apex_payload.img").file_size <= max_payload_bytes:
                payload_bytes = zf.read("apex_payload.img")
                payload_info = _inspect_apex_payload_img(payload_bytes)
        elif is_compressed and zf.getinfo("original_apex").file_size <= max_payload_bytes:
            orig_bytes = zf.read("original_apex")
            with zipfile.ZipFile(io.BytesIO(orig_bytes), "r") as inner:
                inner_entries = inner.namelist()
                if "apex_payload.img" in inner_entries and inner.getinfo("apex_payload.img").file_size <= max_payload_bytes:
                    payload_bytes = inner.read("apex_payload.img")
                    payload_info = _inspect_apex_payload_img(payload_bytes)

        result: Dict = {
            "name": name,
            "format": "capex" if is_compressed else "apex",
            "compressed_original_apex": is_compressed,
            "size_bytes": len(data),
            "entries": names,
            "inner_entries": inner_entries,
            "manifest": manifest,
            "pubkey": pubkey,
            "signing": signing,
            "payload": payload_info,
        }
        if include_payload_bytes and payload_bytes is not None:
            result["_payload_bytes"] = payload_bytes
        return result


# ── APKParser public API ──────────────────────────────────────────────────────

class APKParser:
    """
    Zero-dependency APK parser.

    Reads the APK ZIP container and exposes:
      - parse_manifest() -> ManifestInfo
      - iter_dex()       -> Iterator[DEXFile]
      - native_libs()    -> List[str]
      - list_assets()    -> List[str]
    """

    def __init__(self, path: Path) -> None:
        self._path = path
        self._zf: Optional[zipfile.ZipFile] = None
        self._raw_bytes: Optional[bytes] = None
        self._arsc_cache: Optional[Dict[int, List[str]]] = None

    @classmethod
    def from_path(cls, path: str | Path) -> "APKParser":
        p = Path(path)
        if not p.exists():
            raise FileNotFoundError(f"APK not found: {p}")
        inst = cls(p)
        inst._zf = zipfile.ZipFile(p, "r")
        return inst

    @classmethod
    def from_bytes(cls, data: bytes, name: str = "classes.apk") -> "APKParser":
        """Open an APK held in memory, including an APK embedded in an XAPK."""
        import io

        inst = cls(Path(name))
        inst._raw_bytes = data
        inst._zf = zipfile.ZipFile(io.BytesIO(data), "r")
        return inst

    def close(self) -> None:
        if self._zf:
            self._zf.close()

    def __enter__(self) -> "APKParser":
        return self

    def __exit__(self, *_) -> None:
        self.close()

    # ── manifest & resources & signing ───────────────────────────────────────

    def parse_manifest(self) -> ManifestInfo:
        """Parse AndroidManifest.xml and return a ManifestInfo."""
        raw = self.read_file("AndroidManifest.xml")
        tree = _parse_axml(raw)
        return _build_manifest(tree)

    def resolve_resource(self, ref: Optional[str]) -> List[str]:
        """Resolve an Android @0x7fTTNNNN resource ID via resources.arsc."""
        if not ref:
            return []
        text = ref.strip()
        if text.startswith("@"):
            text = text[1:]
        try:
            res_id = int(text, 16) if text.lower().startswith("0x") else int(text, 16)
        except ValueError:
            return []
        if self._arsc_cache is None:
            if "resources.arsc" in self.namelist():
                try:
                    self._arsc_cache = parse_resources_arsc(self.read_file("resources.arsc", max_size=64 * 1024 * 1024))
                except Exception:
                    self._arsc_cache = {}
            else:
                self._arsc_cache = {}
        return list(self._arsc_cache.get(res_id, []))

    def parse_signing_block(self) -> Dict:
        """Inspect v1/v2/v3/v3.1/Source-Stamp signing metadata for this APK."""
        raw = self._raw_bytes
        if raw is None and self._path.is_file():
            raw = self._path.read_bytes()
        if raw is None:
            return parse_apk_signing_block(b"", self.namelist())
        return parse_apk_signing_block(raw, self.namelist())

    # ── DEX ───────────────────────────────────────────────────────────────────

    def iter_dex(self) -> Iterator[DEXFile]:
        """Yield a DEXFile for each classes*.dex in the APK."""
        names = sorted(
            n for n in self._zf.namelist()
            if re.match(r"^classes\d*\.dex$", n)
        )
        for name in names:
            data = self.read_file(name)
            yield _parse_dex(data, filename=name)

    def read_dex(self, name: str = "classes.dex") -> DEXFile:
        """Read a specific DEX file by name."""
        data = self.read_file(name)
        return _parse_dex(data, filename=name)

    # ── native libs ───────────────────────────────────────────────────────────

    def native_libs(self, abi: str = "") -> List[str]:
        """
        Return paths to bundled .so files.
        Optionally filter by ABI prefix (e.g. abi='armeabi-v7a').
        """
        prefix = f"lib/{abi}" if abi else "lib/"
        return [
            n for n in self._zf.namelist()
            if n.startswith(prefix) and n.endswith(".so")
        ]

    def extract_native_lib(self, entry_path: str, dest: Path) -> Path:
        """Extract a native lib by its in-APK path to dest directory."""
        dest.mkdir(parents=True, exist_ok=True)
        out = dest / Path(entry_path).name
        out.write_bytes(self.read_file(entry_path))
        return out

    # ── assets / misc ─────────────────────────────────────────────────────────

    def list_assets(self) -> List[str]:
        return [n for n in self._zf.namelist() if n.startswith("assets/")]

    def read_file(self, name: str, max_size: int = 256 * 1024 * 1024) -> bytes:
        if max_size <= 0:
            raise ValueError("max_size must be positive")
        if self._zf.getinfo(name).file_size > max_size:
            raise ValueError(f"APK member {name!r} exceeds the {max_size}-byte limit")
        return self._zf.read(name)

    def namelist(self) -> List[str]:
        return self._zf.namelist()
