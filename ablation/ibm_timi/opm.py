import hashlib
import json
from dataclasses import dataclass

from .errors import FormatError, UnsupportedFormatError
from .io_utils import ensure_directory, write_bytes, write_text
from .odt import parse_odt
from .savf import _text, _u16, _u32, _u64
from .sept import is_pco_sept_subscript, resolve_sept_entry

# Verified against IBM SC41-8226-02 (AS/400 MI Functional Reference):
# opcode -> (mnemonic, fixed_operand_count, has_extender)
OPCODE_SPECS = {
    0x0022: ("SETSPPFP", 2, False),
    0x0082: ("SETSPP", 2, False),
    0x0093: ("SETSPPD", 3, False),
    0x0132: ("CPYBWP", 2, False),
    0x0252: ("SETIEXIT", 2, False),
    0x0260: ("END", 0, False),
    0x0283: ("CALLX", 3, False),
    0x0293: ("CALLI", 3, False),
    0x03EF: ("MODEXCPD", 3, False),
    0x1011: ("B", 1, False),
    0x1042: ("CPYNV", 2, False),
    0x10B2: ("CPYBLA", 2, False),
    0x10BB: ("CPYBOLAP", 3, False),
    0x1C46: ("CMPNVB", 2, True),
    0x1CC2: ("CMPBLAB", 2, True),
}

OPCODE_NAMES = {code: spec[0] for code, spec in OPCODE_SPECS.items()}

# Verified compare-branch extender masks (IBM SC41-8226-02 / Program Object Specification)
COMPARE_BRANCH_EXTENDERS = {
    0x4000: ("EQ", 1),
}

COMPONENT_FIELDS = (("instruction_stream", 0x70), ("odv", 0x74), ("oes", 0x78))


def _read_halfword(data, offset, end):
    if offset + 2 > end:
        raise FormatError("OPM instruction is truncated")
    return _u16(data, offset), offset + 2


def _decode_operand(data, offset, end, *, allow_compound=True):
    value, next_offset = _read_halfword(data, offset, end)
    if value == 0:
        return {"kind": "null", "raw": "0x0000"}, next_offset
    kind = value >> 13
    if kind == 0:
        return {"kind": "odt_reference", "raw": f"0x{value:04x}", "index": value}, next_offset
    if kind in (1, 5):
        immediate = value & 0x1FFF
        if value & 0x8000:
            immediate -= 0x2000
        return {"kind": "immediate", "raw": f"0x{value:04x}", "value": immediate}, next_offset

    if not allow_compound:
        raise FormatError(f"nested OPM compound operand 0x{value:04x} is not valid")
    base_index = value & 0x1FFF
    if base_index == 0:
        raise FormatError(f"OPM compound operand 0x{value:04x} has null base ODT")

    if kind == 2:
        index_op, next_offset = _decode_operand(data, next_offset, end, allow_compound=False)
        return {
            "kind": "subscript",
            "raw": f"0x{value:04x}",
            "base_index": base_index,
            "subscript": index_op,
        }, next_offset
    if kind == 3:
        pos_op, next_offset = _decode_operand(data, next_offset, end, allow_compound=False)
        len_op, next_offset = _decode_operand(data, next_offset, end, allow_compound=False)
        return {
            "kind": "substring",
            "raw": f"0x{value:04x}",
            "base_index": base_index,
            "position": pos_op,
            "length": len_op,
        }, next_offset
    if kind == 4:
        ptr_op, next_offset = _decode_operand(data, next_offset, end, allow_compound=False)
        return {
            "kind": "based",
            "raw": f"0x{value:04x}",
            "base_index": base_index,
            "pointer": ptr_op,
        }, next_offset
    if kind == 6:
        ptr_op, next_offset = _decode_operand(data, next_offset, end, allow_compound=False)
        index_op, next_offset = _decode_operand(data, next_offset, end, allow_compound=False)
        return {
            "kind": "based_subscript",
            "raw": f"0x{value:04x}",
            "base_index": base_index,
            "pointer": ptr_op,
            "subscript": index_op,
        }, next_offset
    if kind == 7:
        ptr_op, next_offset = _decode_operand(data, next_offset, end, allow_compound=False)
        pos_op, next_offset = _decode_operand(data, next_offset, end, allow_compound=False)
        len_op, next_offset = _decode_operand(data, next_offset, end, allow_compound=False)
        return {
            "kind": "based_substring",
            "raw": f"0x{value:04x}",
            "base_index": base_index,
            "pointer": ptr_op,
            "position": pos_op,
            "length": len_op,
        }, next_offset
    raise UnsupportedFormatError(f"unsupported OPM operand kind {kind}")


def decode_opm_instruction(data, offset=0, end=None):
    limit = len(data) if end is None else end
    if offset < 0 or offset % 2 or offset + 2 > limit:
        raise FormatError("OPM instruction is truncated or unaligned")
    opcode_entry = _u16(data, offset)
    breakpoint_flag = bool(opcode_entry & 0x2000)
    opcode = opcode_entry & 0xDFFF
    if opcode not in OPCODE_SPECS:
        if (opcode_entry & 0x1000) and ((opcode_entry >> 8) & 0x0F):
            raise UnsupportedFormatError("optional OPM instruction forms are not implemented")
        raise UnsupportedFormatError(f"unsupported OPM opcode 0x{opcode:04x}")

    mnemonic, fixed_ops, has_extender = OPCODE_SPECS[opcode]
    cursor = offset + 2
    extender_info = None
    extra_ops = 0
    if has_extender:
        ext_val, cursor = _read_halfword(data, cursor, limit)
        if ext_val not in COMPARE_BRANCH_EXTENDERS:
            raise UnsupportedFormatError(f"unsupported OPM extender 0x{ext_val:04x} for {mnemonic}")
        cond_name, extra_ops = COMPARE_BRANCH_EXTENDERS[ext_val]
        extender_info = {"raw": f"0x{ext_val:04x}", "condition": cond_name, "branch_targets": extra_ops}

    operands = []
    for _ in range(fixed_ops + extra_ops):
        operand, cursor = _decode_operand(data, cursor, limit)
        operands.append(operand)

    result = {
        "offset": offset,
        "encoding": data[offset:cursor].hex(),
        "length": cursor - offset,
        "opcode_entry": f"0x{opcode_entry:04x}",
        "opcode": f"0x{opcode:04x}",
        "breakpoint": breakpoint_flag,
        "mnemonic": mnemonic,
        "operands": operands,
        "scope": "verified IBM SC41-8226-02 TIMI instruction with simple and compound operand decoding",
    }
    if extender_info is not None:
        result["extender"] = extender_info
    return result


def _annotate_operand(operand, odt_by_index, pco_base_pointers=None):
    enriched = dict(operand)
    kind = operand["kind"]
    if kind == "odt_reference":
        entry = odt_by_index.get(operand["index"])
        if entry is not None:
            enriched["odt_kind"] = entry["kind"]
            enriched["odt_summary"] = entry["summary"]
            if "instruction_number" in entry:
                enriched["target_instruction"] = entry["instruction_number"]
            elif "resolved_targets" in entry:
                enriched["resolved_targets"] = entry["resolved_targets"]
    elif kind in ("subscript", "substring", "based", "based_subscript", "based_substring"):
        entry = odt_by_index.get(operand["base_index"])
        if entry is not None:
            enriched["base_odt_kind"] = entry["kind"]
            enriched["base_odt_summary"] = entry["summary"]
            if "resolved_targets" in entry:
                enriched["resolved_targets"] = entry["resolved_targets"]
        for subkey in ("pointer", "subscript", "position", "length"):
            if subkey in operand:
                enriched[subkey] = _annotate_operand(operand[subkey], odt_by_index, pco_base_pointers)
        if kind == "subscript":
            sept_idx = is_pco_sept_subscript(operand, odt_by_index, pco_base_pointers=pco_base_pointers)
            if sept_idx is not None:
                enriched["sept_resolution"] = resolve_sept_entry(sept_idx)
    return enriched


def disassemble_opm_stream(data, start, end_inclusive, odt=None):
    first = start + 4
    limit = end_inclusive + 1
    if first > limit or (limit - first) % 2:
        raise FormatError("OPM instruction stream bounds are invalid or unaligned")
    odt_by_index = {entry["index"]: entry for entry in odt["entries"]} if odt else {}
    pco_base_pointers = {
        idx for idx, entry in odt_by_index.items()
        if entry.get("kind") == "pointer" and entry.get("addressability") == "based_pco"
    }

    instructions = []
    copied_sept_by_odt = {}
    cursor = first
    insn_number = 0
    while cursor < limit:
        insn_number += 1
        decoded = decode_opm_instruction(data, cursor, limit)
        decoded["instruction_number"] = insn_number
        decoded["stream_offset"] = cursor - start
        if odt_by_index:
            ops = [_annotate_operand(op, odt_by_index, pco_base_pointers) for op in decoded["operands"]]
            mnemonic = decoded["mnemonic"]
            if mnemonic == "CPYBWP" and len(ops) >= 2 and ops[0].get("kind") == "odt_reference":
                dst_idx = ops[0]["index"]
                if "sept_resolution" in ops[1]:
                    copied = dict(ops[1]["sept_resolution"])
                    copied["via_instruction"] = insn_number
                    copied["via_mnemonic"] = "CPYBWP"
                    copied_sept_by_odt[dst_idx] = copied
                    pco_base_pointers.discard(dst_idx)
                elif ops[1].get("kind") == "odt_reference" and ops[1]["index"] in pco_base_pointers:
                    pco_base_pointers.add(dst_idx)
                    copied_sept_by_odt.pop(dst_idx, None)
                else:
                    pco_base_pointers.discard(dst_idx)
                    copied_sept_by_odt.pop(dst_idx, None)
            elif mnemonic == "SETIEXIT" and ops and ops[0].get("kind") == "odt_reference":
                copied = copied_sept_by_odt.get(ops[0]["index"])
                if copied is not None:
                    ops[0]["sept_resolution"] = dict(copied)
            decoded["operands"] = ops
        instructions.append(decoded)
        cursor += decoded["length"]

    if cursor != limit:
        raise FormatError("OPM instruction stream did not terminate cleanly on component boundary")

    summary = _build_control_flow_summary(instructions, odt)
    return {
        "instruction_count": len(instructions),
        "bytes_consumed": cursor - first,
        "bytes_total": limit - first,
        "instructions": instructions,
        "control_flow_summary": summary,
    }


def _build_control_flow_summary(instructions, odt):
    total = len(instructions)
    mnemonic_counts = {}
    calls_external = []
    calls_internal = []
    branches = []
    exception_mods = []
    invocation_exits = []
    sept_buckets = {}

    def _record_sept(res, insn_num, context):
        if not res:
            return
        idx = res["sept_index"]
        bucket = sept_buckets.setdefault(
            idx,
            {
                "sept_index": idx,
                "sept_hex": res["sept_hex"],
                "api_name": res["api_name"],
                "cl_runtime_role": res["cl_runtime_role"],
                "confidence": res["confidence"],
                "provenance": res["provenance"],
                "instruction_numbers": [],
                "contexts": [],
            },
        )
        if insn_num not in bucket["instruction_numbers"]:
            bucket["instruction_numbers"].append(insn_num)
        if context not in bucket["contexts"]:
            bucket["contexts"].append(context)

    for insn in instructions:
        m = insn["mnemonic"]
        mnemonic_counts[m] = mnemonic_counts.get(m, 0) + 1
        num = insn["instruction_number"]
        ops = insn["operands"]
        if m == "CALLX":
            entry = {"instruction_number": num, "target": ops[0], "arglist": ops[1], "return_list": ops[2]}
            res = ops[0].get("sept_resolution")
            if res is not None:
                entry["sept_resolution"] = res
                _record_sept(res, num, "CALLX")
            calls_external.append(entry)
        elif m == "CALLI":
            calls_internal.append({"instruction_number": num, "entry_point": ops[0], "arglist": ops[1], "return_target": ops[2]})
        elif m in ("B", "CMPNVB", "CMPBLAB"):
            target_op = ops[-1]
            branches.append({"instruction_number": num, "mnemonic": m, "target": target_op})
        elif m == "MODEXCPD":
            exception_mods.append({"instruction_number": num, "exception_desc": ops[0], "attribute": ops[1], "value": ops[2]})
        elif m == "SETIEXIT":
            entry = {"instruction_number": num, "exit_program": ops[0], "arglist": ops[1]}
            res = ops[0].get("sept_resolution")
            if res is not None:
                entry["sept_resolution"] = res
                _record_sept(res, num, "SETIEXIT")
            invocation_exits.append(entry)
        elif m == "CPYBWP" and len(ops) >= 2 and "sept_resolution" in ops[1]:
            _record_sept(ops[1]["sept_resolution"], num, "CPYBWP")

    out_of_range_targets = []
    entry_points = []
    exception_descriptions = []
    if odt:
        for entry in odt["entries"]:
            if entry["kind"] == "branch_point":
                if not (1 <= entry["instruction_number"] <= total):
                    out_of_range_targets.append({"odt_index": entry["index"], "kind": "branch_point", "instruction_number": entry["instruction_number"]})
            elif entry["kind"] == "entry_point":
                insn_num = entry.get("instruction_number")
                entry_points.append({
                    "odt_index": entry["index"],
                    "scope": entry["scope"],
                    "instruction_number": insn_num,
                    "parameter_list_odt": entry.get("parameter_list_odt"),
                })
                if insn_num is not None and not (1 <= insn_num <= total):
                    out_of_range_targets.append({"odt_index": entry["index"], "kind": "entry_point", "instruction_number": insn_num})
            elif entry["kind"] == "exception_description":
                exception_descriptions.append({
                    "odt_index": entry["index"],
                    "action": entry["action"],
                    "handler_type": entry["handler_type"],
                    "compare_value": entry.get("compare_value", {}).get("ebcdic"),
                    "exception_ids": entry.get("exception_ids", []),
                    "resolved_target_instruction": entry.get("resolved_target_instruction"),
                })

    return {
        "mnemonic_counts": mnemonic_counts,
        "ends_with_end": bool(instructions and instructions[-1]["mnemonic"] == "END"),
        "entry_points": entry_points,
        "exception_descriptions": exception_descriptions,
        "external_call_count": len(calls_external),
        "external_calls": calls_external,
        "internal_call_count": len(calls_internal),
        "branch_count": len(branches),
        "exception_mod_count": len(exception_mods),
        "invocation_exit_count": len(invocation_exits),
        "invocation_exits": invocation_exits,
        "pco_sept_indices": [sept_buckets[k] for k in sorted(sept_buckets)],
        "out_of_range_targets": out_of_range_targets,
    }


def _serialized_sections(data):
    sections = []
    offset = 0x200
    while offset < len(data):
        if len(sections) >= 16 or offset + 0x20 > len(data):
            raise FormatError("invalid serialized program section count or header")
        section_type = _u16(data, offset)
        units = _u16(data, offset + 2)
        length = units * 512
        if not units or offset + length > len(data):
            raise FormatError("serialized program section lies outside the item")
        sections.append({
            "index": len(sections),
            "offset": offset,
            "type_raw": f"0x{section_type:04x}",
            "declared_512_byte_units": units,
            "length": length,
            "end_inclusive": offset + length - 1,
        })
        offset += length
    return sections


def _component(data, template, template_end, name, field_offset):
    relative = _u32(data, template + field_offset)
    start = template + relative
    if relative < 0x100 or start + 4 > template_end:
        raise FormatError(f"OPM {name} offset lies outside the template")
    length = _u32(data, start)
    alignment = 2 if name == "instruction_stream" else 4 if name == "odv" else 1
    if length < 4 or length % alignment or start + length > template_end:
        raise FormatError(f"OPM {name} length lies outside the template")
    raw = data[start:start + length]
    return {
        "name": name,
        "offset_relative_to_template": relative,
        "start": start,
        "end_inclusive": start + length - 1,
        "length": length,
        "length_includes_prefix": True,
        "sha256": hashlib.sha256(raw).hexdigest(),
    }


@dataclass
class OpmProgramRecovery:
    source_name: str
    source_sha256: str
    object_header: object
    template_offset: int
    template_size: int
    template_pointer_raw: str
    sections: list[dict]
    components: list[dict]
    code_start: int
    code_end: int
    code_sha256: str

    def to_dict(self):
        return {
            "source": self.source_name,
            "sha256": self.source_sha256,
            "layout": "legacy OPM program template with length-prefixed MI components",
            "object_header": self.object_header.to_dict(),
            "opm_template": {
                "offset": self.template_offset,
                "declared_size": self.template_size,
                "pointer_raw": self.template_pointer_raw,
            },
            "serialized_section_count": len(self.sections),
            "serialized_sections": self.sections,
            "components": self.components,
            "code_region": {
                "start": self.code_start,
                "end_inclusive": self.code_end,
                "length": self.code_end - self.code_start + 1,
                "sha256": self.code_sha256,
                "boundary": "length-prefixed OPM MI instruction-stream component; two-byte entries follow the prefix",
            },
            "supported_opcodes": sorted(OPCODE_NAMES.values()),
            "instruction_analysis": "full linear TIMI disassembly with ODV/OES resolution, compound operands, and control-flow summary",
        }

    def _component_bytes(self, data, name):
        comp = next(c for c in self.components if c["name"] == name)
        return data[comp["start"]:comp["end_inclusive"] + 1]

    def parse_odt(self, data):
        return parse_odt(self._component_bytes(data, "odv"), self._component_bytes(data, "oes"))

    def disassemble(self, data):
        odt = self.parse_odt(data)
        disasm = disassemble_opm_stream(data, self.code_start, self.code_end, odt=odt)
        return {
            "source": self.source_name,
            "sha256": self.source_sha256,
            "object_name": self.object_header.name,
            "odt_summary": {
                "entry_count": odt["entry_count"],
                "oes_bytes_covered": odt["oes_bytes_covered"],
                "oes_bytes_uncovered": odt["oes_bytes_uncovered"],
                "kind_counts": odt["kind_counts"],
            },
            **disasm,
        }

    def extract(self, data, output_directory):
        output = ensure_directory(output_directory)
        filenames = {"instruction_stream": "code.bin", "odv": "odv.bin", "oes": "oes.bin"}
        for component in self.components:
            write_bytes(output / filenames[component["name"]], data[component["start"]:component["end_inclusive"] + 1])
        write_text(output / "program.json", json.dumps(self.to_dict(), indent=2) + "\n")
        return output

    def decode_at(self, data, offset):
        first = self.code_start + 4
        if offset < first or offset > self.code_end - 1 or (offset - first) % 2:
            raise FormatError("OPM instruction offset lies outside the instruction stream or is unaligned")
        result = decode_opm_instruction(data, offset, self.code_end + 1)
        if offset + result["length"] - 1 > self.code_end:
            raise FormatError("OPM instruction extends beyond the instruction stream")
        return result


def recover_opm_program(data, source_name, object_header):
    sections = _serialized_sections(data)
    expected_types = ("0x0181", "0x0581", "0x0281")
    if len(sections) != 3 or tuple(section["type_raw"] for section in sections) != expected_types:
        raise UnsupportedFormatError("unsupported OPM serialized-section layout")
    first, second, _ = sections
    if first["offset"] != object_header.segment_offset:
        raise FormatError("OPM first section does not match the object header")
    header = object_header.program_header_offset
    if header + 16 > first["end_inclusive"] + 1:
        raise FormatError("OPM program header is truncated")
    pointer = _u64(data, header + 8)
    if pointer >> 24 != object_header.segment_id + 1 or pointer & 0xFFFFFF != 0x20:
        raise UnsupportedFormatError("unsupported OPM template pointer")
    template = second["offset"] + 0x20
    second_end = second["end_inclusive"] + 1
    if template + 0x100 > second_end:
        raise FormatError("OPM template header is truncated")
    if _u16(data, template + 8) != 0x0201 or _text(data[template + 10:template + 40]) != object_header.name:
        raise FormatError("OPM template object identity does not match the object header")
    template_size = _u32(data, template)
    if template_size < 0x100 or template + template_size > second_end:
        raise FormatError("OPM template size lies outside its section")
    template_end = template + template_size
    components = [_component(data, template, template_end, name, offset) for name, offset in COMPONENT_FIELDS]
    for previous, following in zip(components, components[1:]):
        if previous["end_inclusive"] >= following["start"]:
            raise FormatError("OPM template components overlap")
    instruction = components[0]
    return OpmProgramRecovery(
        source_name, hashlib.sha256(data).hexdigest(), object_header, template,
        template_size, f"0x{pointer:016x}", sections, components,
        instruction["start"], instruction["end_inclusive"], instruction["sha256"],
    )
