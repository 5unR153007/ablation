"""IBM i OPM Object Definition Table (ODV + OES) parser.

Implements the non-bound program ODT binary specification from the IBM i
Program Object Specification using only the Python standard library.
"""

from .errors import FormatError, UnsupportedFormatError
from .savf import _u16, _u32

ADDRESSABILITY_TYPES = {
    0: "direct_static",
    1: "direct_automatic",
    2: "based",
    3: "defined",
    4: "parameter",
    5: "based_pco",
}

SCALAR_TYPES_G1 = {
    0: "signed_binary",
    1: "floating_point",
    2: "zoned_decimal",
    3: "packed_decimal",
    4: "character",
}

SCALAR_TYPES_G2 = {
    0: "unsigned_binary",
}

POINTER_TYPES = {
    0: "unspecified",
    1: "space_pointer",
    2: "system_pointer",
    3: "data_pointer",
    4: "instruction_pointer",
}

CONSTANT_TYPES = {
    0: "signed_binary",
    1: "floating_point",
    2: "zoned_decimal",
    3: "packed_decimal",
    4: "character",
    10: "unsigned_binary",
}

EXCEPTION_HANDLER_TYPES = {
    0: "external_entry",
    1: "internal_entry",
    2: "internal_branch",
}

EXCEPTION_ACTIONS = {
    0: "ignore",
    1: "continue_search",
    2: "resignal",
    4: "defer",
    5: "pass_control",
}

BOUNDARY_ALIGNMENTS = {
    0: "none",
    1: "2",
    2: "4",
    3: "8",
    4: "16",
}


def _ebcdic(raw):
    return raw.decode("cp037", errors="replace")


def _require(buf, pos, size, label):
    if pos < 4 or size < 0 or pos + size > len(buf):
        raise FormatError(f"OPM OES {label} extends outside the OES component")
    return buf[pos:pos + size]


def _read_u8(buf, pos, label):
    return _require(buf, pos, 1, label)[0], pos + 1


def _read_u16(buf, pos, label):
    raw = _require(buf, pos, 2, label)
    return _u16(raw, 0), pos + 2


def _read_u32(buf, pos, label):
    raw = _require(buf, pos, 4, label)
    return _u32(raw, 0), pos + 4


def _read_i32(buf, pos, label):
    raw = _require(buf, pos, 4, label)
    return int.from_bytes(raw, "big", signed=True), pos + 4


def _read_insn_ref(buf, pos, extended, label):
    if not extended:
        value, pos = _read_u16(buf, pos, label)
        return {"direct": bool(value & 0x8000), "value": value & 0x7FFF}, pos
    raw = _require(buf, pos, 3, label)
    value = int.from_bytes(raw, "big")
    return {"direct": bool(value & 0x800000), "value": value & 0xFFFF}, pos + 3


def _read_replicated_bytes(oes, pos, total_length, label):
    if total_length <= 0 or total_length > 16_776_191:
        raise FormatError(f"OPM OES {label} has out-of-range replicated length")
    acc = bytearray()
    chunks = []
    while len(acc) < total_length:
        rep_count, pos = _read_u16(oes, pos, f"{label} replication count")
        val_len, pos = _read_u16(oes, pos, f"{label} replication length")
        if rep_count == 0 or val_len == 0:
            raise FormatError(f"OPM OES {label} has zero replication count or length")
        if rep_count * val_len > total_length - len(acc):
            raise FormatError(f"OPM OES {label} replication exceeds declared length")
        chunk = _require(oes, pos, val_len, f"{label} replication bytes")
        pos += val_len
        acc.extend(chunk * rep_count)
        chunks.append({"count": rep_count, "length": val_len, "hex": chunk.hex()})
    if len(acc) != total_length:
        raise FormatError(f"OPM OES {label} replicated length mismatch")
    return bytes(acc), chunks, pos


def _decode_scalar_value(scalar_type, raw):
    if scalar_type == "character":
        return {"hex": raw.hex(), "ebcdic": _ebcdic(raw)}
    if scalar_type == "signed_binary":
        return {"hex": raw.hex(), "int": int.from_bytes(raw, "big", signed=True)}
    if scalar_type == "unsigned_binary":
        return {"hex": raw.hex(), "int": int.from_bytes(raw, "big", signed=False)}
    return {"hex": raw.hex()}


def _parse_scalar(rec, b0, b1, lo, oes, group):
    rec["kind"] = "scalar"
    addr_code = b0 & 0x07
    if addr_code not in ADDRESSABILITY_TYPES:
        raise UnsupportedFormatError(f"unsupported scalar addressability code {addr_code}")
    rec["addressability"] = ADDRESSABILITY_TYPES[addr_code]
    rec["abnormal_value"] = bool(b1 & 0x80)
    boundary_code = (b1 >> 4) & 0x07
    if boundary_code not in BOUNDARY_ALIGNMENTS:
        raise UnsupportedFormatError(f"unsupported scalar boundary code {boundary_code}")
    rec["boundary"] = BOUNDARY_ALIGNMENTS[boundary_code]
    rec["default_initial_value"] = bool(b1 & 0x08)
    type_map = SCALAR_TYPES_G1 if group == 1 else SCALAR_TYPES_G2
    stype_code = b1 & 0x07
    if stype_code not in type_map:
        raise UnsupportedFormatError(f"unsupported scalar type code {stype_code} for group {group}")
    rec["scalar_type"] = type_map[stype_code]

    if not rec["has_oes"]:
        rec["length"] = lo
        return None

    rec["oes_offset"] = lo
    pos = lo
    hdr, pos = _read_u8(oes, pos, "scalar header")
    rec["oes_header"] = f"0x{hdr:02x}"
    ext_hdr = 0
    if hdr & 0x01:
        ext_hdr, pos = _read_u8(oes, pos, "scalar extended header")
        rec["oes_header_extension"] = f"0x{ext_hdr:02x}"

    if hdr & 0x80:
        name_len, pos = _read_u16(oes, pos, "scalar name length")
        name_raw = _require(oes, pos, name_len, "scalar name")
        pos += name_len
        rec["name"] = _ebcdic(name_raw)

    length = 0
    if hdr & 0x40:
        if ext_hdr & 0x40:
            length, pos = _read_u32(oes, pos, "scalar extended length")
        else:
            length, pos = _read_u16(oes, pos, "scalar length")
        rec["length"] = length

    is_array = bool(hdr & 0x20)
    array_elements = 1
    if is_array:
        array_elements, pos = _read_u32(oes, pos, "scalar array element count")
        elem_offset, pos = _read_u16(oes, pos, "scalar array element offset")
        arr = {"elements": array_elements, "element_offset": elem_offset}
        if ext_hdr & 0x20:
            lb, pos = _read_i32(oes, pos, "scalar array lower bound")
            ub, pos = _read_i32(oes, pos, "scalar array upper bound")
            arr["lower_bound"] = lb
            arr["upper_bound"] = ub
        rec["array"] = arr

    if hdr & 0x10:
        rec["base_odt"], pos = _read_u16(oes, pos, "scalar base ODT")

    if hdr & 0x08:
        rec["position"], pos = _read_u32(oes, pos, "scalar position")

    if hdr & 0x04:
        if hdr & 0x02:
            total = length * array_elements if is_array else length
            val_bytes, chunks, pos = _read_replicated_bytes(oes, pos, total, "scalar initial value")
            rec["initial_value"] = _decode_scalar_value(rec["scalar_type"], val_bytes)
            rec["initial_value_replications"] = chunks
        elif is_array or length >= 32768:
            iv_len, pos = _read_u32(oes, pos, "scalar array/long initial value length")
            val_bytes = _require(oes, pos, iv_len, "scalar array/long initial value")
            pos += iv_len
            rec["initial_value"] = _decode_scalar_value(rec["scalar_type"], val_bytes)
        else:
            val_bytes = _require(oes, pos, length, "scalar initial value")
            pos += length
            rec["initial_value"] = _decode_scalar_value(rec["scalar_type"], val_bytes)

    return (lo, pos)


def _parse_pointer(rec, b0, b1, lo, oes):
    rec["kind"] = "pointer"
    addr_code = b0 & 0x07
    if addr_code not in ADDRESSABILITY_TYPES:
        raise UnsupportedFormatError(f"unsupported pointer addressability code {addr_code}")
    rec["addressability"] = ADDRESSABILITY_TYPES[addr_code]
    rec["abnormal_value"] = bool(b1 & 0x80)
    ptr_code = b1 & 0x0F
    if ptr_code not in POINTER_TYPES:
        raise UnsupportedFormatError(f"unsupported pointer type code {ptr_code}")
    rec["pointer_type"] = POINTER_TYPES[ptr_code]

    if not rec["has_oes"]:
        return None

    rec["oes_offset"] = lo
    pos = lo
    hdr, pos = _read_u8(oes, pos, "pointer header")
    rec["oes_header"] = f"0x{hdr:02x}"
    ext_hdr = 0
    if hdr & 0x01:
        ext_hdr, pos = _read_u8(oes, pos, "pointer extended header")
        rec["oes_header_extension"] = f"0x{ext_hdr:02x}"

    if hdr & 0x20:
        elements, pos = _read_u32(oes, pos, "pointer array element count")
        elem_offset, pos = _read_u16(oes, pos, "pointer array element offset")
        arr = {"elements": elements, "element_offset": elem_offset}
        if ext_hdr & 0x20:
            lb, pos = _read_i32(oes, pos, "pointer array lower bound")
            ub, pos = _read_i32(oes, pos, "pointer array upper bound")
            arr["lower_bound"] = lb
            arr["upper_bound"] = ub
        rec["array"] = arr

    if hdr & 0x10:
        rec["base_odt"], pos = _read_u16(oes, pos, "pointer base ODT")

    if hdr & 0x08:
        rec["position"], pos = _read_u32(oes, pos, "pointer position")

    if hdr & 0x04:
        if ptr_code == 1:
            rec["initial_target_odt"], pos = _read_u16(oes, pos, "space pointer initial target")
        elif ptr_code == 2:
            name_count, pos = _read_u16(oes, pos, "system pointer name count")
            if name_count not in (1, 2):
                raise FormatError(f"invalid system pointer initial name count {name_count}")
            names = []
            for _ in range(name_count):
                obj_type, pos = _read_u8(oes, pos, "system pointer object type")
                obj_subtype, pos = _read_u8(oes, pos, "system pointer object subtype")
                auth, pos = _read_u16(oes, pos, "system pointer authority")
                nlen, pos = _read_u16(oes, pos, "system pointer name length")
                nraw = _require(oes, pos, nlen, "system pointer name")
                pos += nlen
                names.append({
                    "object_type": f"0x{obj_type:02x}{obj_subtype:02x}",
                    "authority": f"0x{auth:04x}",
                    "name": _ebcdic(nraw),
                })
            rec["initial_system_pointer"] = names
        elif ptr_code == 4:
            ref, pos = _read_insn_ref(oes, pos, bool(hdr & 0x40), "instruction pointer initial value")
            rec["initial_instruction_ref"] = ref
        else:
            raise UnsupportedFormatError(f"unsupported pointer initial value for type {rec['pointer_type']}")

    if ext_hdr & 0x10:
        opt, pos = _read_u8(oes, pos, "pointer optimization appendage")
        rec["optimization_priority"] = opt

    return (lo, pos)


def _parse_entry_point(rec, b0, b1, lo, oes):
    rec["kind"] = "entry_point"
    rec["scope"] = "external" if (b1 & 0x01) else "internal"
    if not rec["has_oes"]:
        rec["instruction_number"] = lo
        return None
    rec["oes_offset"] = lo
    pos = lo
    hdr, pos = _read_u8(oes, pos, "entry point header")
    rec["oes_header"] = f"0x{hdr:02x}"
    if hdr & 0x80:
        rec["breakpoint_instruction"], pos = _read_u16(oes, pos, "entry point breakpoint")
    if hdr & 0x10:
        rec["parameter_list_odt"], pos = _read_u16(oes, pos, "entry point parameter list")
    if hdr & 0x01:
        rec["instruction_number"], pos = _read_u16(oes, pos, "entry point instruction number")
    return (lo, pos)


def _parse_branch_point(rec, lo):
    if rec["has_oes"]:
        raise FormatError("OPM branch point cannot have an OES entry")
    rec["kind"] = "branch_point"
    rec["instruction_number"] = lo
    return None


def _parse_idl(rec, lo, oes):
    if not rec["has_oes"]:
        raise FormatError("OPM instruction definition list requires an OES entry")
    rec["kind"] = "instruction_definition_list"
    rec["oes_offset"] = lo
    pos = lo
    hdr, pos = _read_u8(oes, pos, "IDL header")
    rec["oes_header"] = f"0x{hdr:02x}"
    extended = bool(hdr & 0x40)
    count, pos = _read_u16(oes, pos, "IDL count")
    elements = []
    for _ in range(count):
        ref, pos = _read_insn_ref(oes, pos, extended, "IDL element")
        elements.append(ref)
    rec["elements"] = elements
    return (lo, pos)


def _parse_operand_list(rec, b0, b1, lo, oes):
    if not rec["has_oes"]:
        raise FormatError("OPM operand list requires an OES entry")
    rec["kind"] = "operand_list"
    rec["is_argument_list"] = bool(b0 & 0x04)
    param_code = b0 & 0x03
    param_map = {0: "none", 2: "internal", 3: "external"}
    if param_code not in param_map:
        raise UnsupportedFormatError(f"unsupported operand list parameter code {param_code}")
    rec["parameter_list_kind"] = param_map[param_code]
    rec["fixed_length"] = bool(b1 & 0x80)
    rec["oes_offset"] = lo
    pos = lo
    hdr, pos = _read_u8(oes, pos, "operand list header")
    rec["oes_header"] = f"0x{hdr:02x}"
    count, pos = _read_u16(oes, pos, "operand list count")
    aux, pos = _read_u16(oes, pos, "operand list auxiliary count")
    elements = []
    for _ in range(count):
        odt_ref, pos = _read_u16(oes, pos, "operand list entry")
        elements.append(odt_ref)
    rec["elements"] = elements
    if not rec["fixed_length"]:
        rec["initial_or_minimum_elements"] = aux
    return (lo, pos)


def _parse_constant(rec, b0, b1, lo, oes):
    rec["kind"] = "constant"
    rec["default_initial_value"] = bool(b0 & 0x04)
    inline_byte = bool(b0 & 0x02)
    if inline_byte:
        rec["scalar_type"] = "character"
        rec["length"] = lo
        rec["value"] = _decode_scalar_value("character", bytes([b1]) * lo)
        return None
    ctype_code = b1 & 0x1F
    if ctype_code not in CONSTANT_TYPES:
        raise UnsupportedFormatError(f"unsupported constant scalar type code {ctype_code}")
    rec["scalar_type"] = CONSTANT_TYPES[ctype_code]
    if not rec["has_oes"]:
        rec["length"] = lo
        return None
    rec["oes_offset"] = lo
    pos = lo
    hdr, pos = _read_u8(oes, pos, "constant header")
    rec["oes_header"] = f"0x{hdr:02x}"
    length = 0
    if hdr & 0x40:
        length, pos = _read_u16(oes, pos, "constant length")
        rec["length"] = length
    if hdr & 0x02:
        if hdr & 0x01:
            val_bytes, chunks, pos = _read_replicated_bytes(oes, pos, length, "constant value")
            rec["value"] = _decode_scalar_value(rec["scalar_type"], val_bytes)
            rec["value_replications"] = chunks
        else:
            val_bytes = _require(oes, pos, length, "constant value")
            pos += length
            rec["value"] = _decode_scalar_value(rec["scalar_type"], val_bytes)
    return (lo, pos)


def _parse_exception_description(rec, b0, b1, lo, oes):
    if not rec["has_oes"]:
        raise FormatError("OPM exception description requires an OES entry")
    rec["kind"] = "exception_description"
    rec["return_exception_data"] = not bool(b0 & 0x04)
    htype_code = (b1 >> 6) & 0x03
    if htype_code not in EXCEPTION_HANDLER_TYPES:
        raise UnsupportedFormatError(f"unsupported exception handler type {htype_code}")
    rec["handler_type"] = EXCEPTION_HANDLER_TYPES[htype_code]
    action_code = (b1 >> 3) & 0x07
    if action_code not in EXCEPTION_ACTIONS:
        raise UnsupportedFormatError(f"unsupported exception action {action_code}")
    rec["action"] = EXCEPTION_ACTIONS[action_code]
    rec["oes_offset"] = lo
    pos = lo
    hdr, pos = _read_u8(oes, pos, "exception header")
    rec["oes_header"] = f"0x{hdr:02x}"
    if hdr & 0x80:
        if htype_code == 2:
            rec["target_ref"], pos = _read_insn_ref(oes, pos, bool(hdr & 0x40), "exception branch target")
        else:
            rec["target_odt"], pos = _read_u16(oes, pos, "exception target ODT")
    if hdr & 0x04:
        clen, pos = _read_u16(oes, pos, "exception compare length")
        craw = _require(oes, pos, clen, "exception compare value")
        pos += clen
        rec["compare_value"] = {"hex": craw.hex(), "ebcdic": _ebcdic(craw)}
    if hdr & 0x02:
        rec["user_data_odt"], pos = _read_u16(oes, pos, "exception user data ODT")
    if hdr & 0x01:
        count, pos = _read_u16(oes, pos, "exception id count")
        ids = []
        for _ in range(count):
            eid, pos = _read_u16(oes, pos, "exception id")
            ids.append(f"0x{eid:04x}")
        rec["exception_ids"] = ids
    return (lo, pos)


def _summarize_entry(rec):
    kind = rec["kind"]
    if kind == "scalar":
        base = f"{rec['scalar_type']}({rec.get('length', '?')}) {rec['addressability']}"
        if "name" in rec:
            base += f" name={rec['name']!r}"
        if "base_odt" in rec:
            base += f" base=ODT({rec['base_odt']})"
        if "position" in rec:
            base += f" pos={rec['position']}"
        if "array" in rec:
            base += f" array[{rec['array']['elements']}]"
        return base
    if kind == "pointer":
        base = f"{rec['pointer_type']} {rec['addressability']}"
        if "base_odt" in rec:
            base += f" base=ODT({rec['base_odt']})"
        if "position" in rec:
            base += f" pos={rec['position']}"
        if "array" in rec:
            base += f" array[{rec['array']['elements']}]"
        if "initial_target_odt" in rec:
            base += f" init=ODT({rec['initial_target_odt']})"
        return base
    if kind == "entry_point":
        base = f"{rec['scope']}_entry insn={rec.get('instruction_number')}"
        if "parameter_list_odt" in rec:
            base += f" params=ODT({rec['parameter_list_odt']})"
        return base
    if kind == "branch_point":
        return f"branch_point insn={rec['instruction_number']}"
    if kind == "instruction_definition_list":
        return f"idl[{len(rec['elements'])}]"
    if kind == "operand_list":
        role = "arglist" if rec["is_argument_list"] else f"paramlist({rec['parameter_list_kind']})"
        return f"{role}({','.join(str(x) for x in rec['elements'])})"
    if kind == "constant":
        base = f"const {rec['scalar_type']}({rec.get('length', '?')})"
        if "value" in rec:
            base += f" hex={rec['value']['hex']}"
        return base
    if kind == "exception_description":
        cmp_text = rec.get("compare_value", {}).get("ebcdic", "")
        ids = ",".join(rec.get("exception_ids", []))
        return f"exception {cmp_text}{ids} {rec['action']}"
    return kind


def parse_odt(odv_bytes, oes_bytes):
    if len(odv_bytes) < 4 or _u32(odv_bytes, 0) != len(odv_bytes) or (len(odv_bytes) - 4) % 4:
        raise FormatError("invalid OPM ODV component length or prefix")
    if len(oes_bytes) < 4 or _u32(oes_bytes, 0) != len(oes_bytes):
        raise FormatError("invalid OPM OES component length or prefix")

    entry_count = (len(odv_bytes) - 4) // 4
    covered = bytearray(len(oes_bytes))
    covered[0:4] = b"\x01" * 4
    entries = []
    kind_counts = {}

    for index in range(1, entry_count + 1):
        off = 4 + (index - 1) * 4
        raw = odv_bytes[off:off + 4]
        b0, b1 = raw[0], raw[1]
        lo = _u16(raw, 2)
        type_code = (b0 >> 4) & 0x0F
        rec = {
            "index": index,
            "raw": raw.hex(),
            "type_code": type_code,
            "has_oes": bool(b0 & 0x08),
        }
        if type_code == 0:
            span = _parse_scalar(rec, b0, b1, lo, oes_bytes, group=1)
        elif type_code == 9:
            span = _parse_scalar(rec, b0, b1, lo, oes_bytes, group=2)
        elif type_code == 1:
            span = _parse_pointer(rec, b0, b1, lo, oes_bytes)
        elif type_code == 2:
            span = _parse_entry_point(rec, b0, b1, lo, oes_bytes)
        elif type_code == 3:
            span = _parse_branch_point(rec, lo)
        elif type_code == 4:
            span = _parse_idl(rec, lo, oes_bytes)
        elif type_code == 5:
            span = _parse_operand_list(rec, b0, b1, lo, oes_bytes)
        elif type_code == 6:
            span = _parse_constant(rec, b0, b1, lo, oes_bytes)
        elif type_code == 7:
            span = _parse_exception_description(rec, b0, b1, lo, oes_bytes)
        else:
            raise UnsupportedFormatError(f"unsupported OPM ODV type code 0x{type_code:x} at ODT {index}")

        if span is not None:
            start, end = span
            rec["oes_span"] = {"start": start, "end_inclusive": end - 1, "length": end - start}
            for k in range(start, end):
                covered[k] = 1

        rec["summary"] = _summarize_entry(rec)
        kind_counts[rec["kind"]] = kind_counts.get(rec["kind"], 0) + 1
        entries.append(rec)

    by_index = {entry["index"]: entry for entry in entries}
    for entry in entries:
        if entry["kind"] == "instruction_definition_list":
            resolved = []
            for ref in entry["elements"]:
                if ref["direct"]:
                    resolved.append({"direct": True, "instruction_number": ref["value"]})
                else:
                    target = by_index.get(ref["value"])
                    insn = target["instruction_number"] if target and target["kind"] == "branch_point" else None
                    resolved.append({"direct": False, "odt_index": ref["value"], "instruction_number": insn})
            entry["resolved_targets"] = resolved
        elif entry["kind"] == "exception_description" and "target_ref" in entry:
            ref = entry["target_ref"]
            if ref["direct"]:
                entry["resolved_target_instruction"] = ref["value"]
            else:
                target = by_index.get(ref["value"])
                if target and target["kind"] == "branch_point":
                    entry["resolved_target_instruction"] = target["instruction_number"]

    return {
        "entry_count": entry_count,
        "odv_length": len(odv_bytes),
        "oes_length": len(oes_bytes),
        "oes_bytes_covered": sum(covered),
        "oes_bytes_uncovered": len(oes_bytes) - sum(covered),
        "kind_counts": kind_counts,
        "entries": entries,
    }
