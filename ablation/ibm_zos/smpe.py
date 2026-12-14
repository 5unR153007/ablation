"""Pure-stdlib IBM SMP/E MCS (PTF / APAR / FUNCTION / USERMOD) 80-byte EBCDIC parser.

Segments 80-byte CP037 SMP/E streams into structured SYSMOD metadata
(++PTF/++APAR, ++VER, ++IF, ++HOLD) and inline element payloads (++MOD,
++MAC, ++DATA*, ++JCLIN, ++SAMP, ++SRCUPD), delegating ++MOD object-deck
streams to ablation.ibm_zos.objdeck.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field
from pathlib import Path

from .errors import FormatError, SafetyError
from .io_utils import ensure_directory, write_bytes, write_text
from .objdeck import CARD_SIZE, ObjectModule, is_object_deck, parse_object_decks


SMPE_PREFIX = b"\x4e\x4e"  # EBCDIC "++"
SAFE_ELEMENT_NAME = re.compile(r"^[A-Za-z0-9@#$_.-]+$")

SYSMOD_VERBS = frozenset({"PTF", "APAR", "FUNCTION", "USERMOD"})
METADATA_VERBS = frozenset({"VER", "IF", "HOLD", "DELETE", "MOVE", "RENAME"})
INLINE_ELEMENT_VERBS = frozenset({
    "MOD", "MAC", "MACUPD", "SRC", "SRCUPD", "JCLIN", "SAMP",
    "DATA", "DATA1", "DATA2", "DATA3", "DATA4", "DATA5",
    "CLIST", "EXEC", "HELP", "MSG", "MSGENU", "PNL", "PNLENU",
    "SKL", "SKLENU", "TBL", "TBLENU", "JAR", "HFS", "ZAP",
})

_OPERAND_RE = re.compile(r"\b([A-Z0-9]+)\s*\(([^)]*)\)")


@dataclass
class SmpeStatement:
    verb: str
    start_card: int
    end_card: int
    raw_text: str
    primary_operand: str | None = None
    operands: dict[str, list[str]] = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "verb": self.verb,
            "start_card": self.start_card,
            "end_card": self.end_card,
            "primary_operand": self.primary_operand,
            "operands": self.operands,
        }


@dataclass
class SmpeElement:
    verb: str
    name: str
    statement: SmpeStatement
    payload_start_card: int
    payload_end_card: int
    payload_bytes: bytes = field(repr=False)
    object_modules: list[ObjectModule] = field(default_factory=list)
    parse_error: str | None = None

    @property
    def sha256(self) -> str:
        return hashlib.sha256(self.payload_bytes).hexdigest()

    @property
    def card_count(self) -> int:
        return self.payload_end_card - self.payload_start_card

    def to_dict(self, include_objects: bool = True) -> dict:
        result = {
            "verb": self.verb,
            "name": self.name,
            "statement": self.statement.to_dict(),
            "payload_start_card": self.payload_start_card,
            "payload_end_card": self.payload_end_card,
            "payload_card_count": self.card_count,
            "payload_size": len(self.payload_bytes),
            "payload_sha256": self.sha256,
            "object_module_count": len(self.object_modules),
            "total_esd_count": sum(len(mod.esd_entries) for mod in self.object_modules),
            "total_txt_cards": sum(mod.txt_card_count for mod in self.object_modules),
            "total_rld_count": sum(len(mod.relocations) for mod in self.object_modules),
            "total_sym_cards": sum(mod.sym_card_count for mod in self.object_modules),
            "total_text_bytes": sum(len(mod.text) for mod in self.object_modules),
            "parse_error": self.parse_error,
        }
        if include_objects and self.object_modules:
            result["object_modules"] = [
                mod.to_dict(include_entries=False) for mod in self.object_modules
            ]
        return result


@dataclass
class SmpeSysmod:
    kind: str
    sysmod_id: str
    rework: str | None
    fmid: str | None
    srel: str | None
    pre: list[str] = field(default_factory=list)
    req: list[str] = field(default_factory=list)
    sup: list[str] = field(default_factory=list)
    holds: list[dict] = field(default_factory=list)
    conditionals: list[dict] = field(default_factory=list)
    statements: list[SmpeStatement] = field(default_factory=list)
    elements: list[SmpeElement] = field(default_factory=list)

    def to_dict(self, include_objects: bool = True) -> dict:
        return {
            "kind": self.kind,
            "sysmod_id": self.sysmod_id,
            "rework": self.rework,
            "fmid": self.fmid,
            "srel": self.srel,
            "pre_count": len(self.pre),
            "pre": list(self.pre),
            "req_count": len(self.req),
            "req": list(self.req),
            "sup_count": len(self.sup),
            "sup": list(self.sup),
            "hold_count": len(self.holds),
            "holds": list(self.holds),
            "conditional_count": len(self.conditionals),
            "conditionals": list(self.conditionals),
            "element_count": len(self.elements),
            "mod_count": sum(1 for el in self.elements if el.verb == "MOD"),
            "object_module_count": sum(len(el.object_modules) for el in self.elements),
            "elements": [el.to_dict(include_objects=include_objects) for el in self.elements],
        }


@dataclass
class SmpePackage:
    source_name: str
    source_sha256: str
    card_count: int
    sysmods: list[SmpeSysmod]

    def find_mod(self, name: str) -> SmpeElement:
        upper = name.strip().upper()
        for sysmod in self.sysmods:
            for element in sysmod.elements:
                if element.verb == "MOD" and element.name.upper() == upper:
                    return element
        raise KeyError(f"SMP/E ++MOD element {name!r} not found")

    def to_dict(self, include_objects: bool = True) -> dict:
        total_elements = sum(len(sm.elements) for sm in self.sysmods)
        total_mods = sum(sum(1 for el in sm.elements if el.verb == "MOD") for sm in self.sysmods)
        total_omf = sum(sum(len(el.object_modules) for el in sm.elements) for sm in self.sysmods)
        total_esd = sum(
            sum(len(mod.esd_entries) for el in sm.elements for mod in el.object_modules)
            for sm in self.sysmods
        )
        total_txt = sum(
            sum(mod.txt_card_count for el in sm.elements for mod in el.object_modules)
            for sm in self.sysmods
        )
        total_rld = sum(
            sum(len(mod.relocations) for el in sm.elements for mod in el.object_modules)
            for sm in self.sysmods
        )
        total_text_bytes = sum(
            sum(len(mod.text) for el in sm.elements for mod in el.object_modules)
            for sm in self.sysmods
        )
        parse_errors = [
            {"sysmod": sm.sysmod_id, "element": el.name, "error": el.parse_error}
            for sm in self.sysmods for el in sm.elements if el.parse_error is not None
        ]
        return {
            "format": "IBM SMP/E MCS",
            "source": self.source_name,
            "sha256": self.source_sha256,
            "card_count": self.card_count,
            "sysmod_count": len(self.sysmods),
            "element_count": total_elements,
            "mod_count": total_mods,
            "object_module_count": total_omf,
            "total_esd_count": total_esd,
            "total_txt_cards": total_txt,
            "total_rld_count": total_rld,
            "total_text_bytes": total_text_bytes,
            "parse_error_count": len(parse_errors),
            "parse_errors": parse_errors,
            "sysmods": [sm.to_dict(include_objects=include_objects) for sm in self.sysmods],
        }


def is_smpe_stream(data: bytes) -> bool:
    """Return True if data is a nonempty 80-byte EBCDIC card stream starting with '++'."""
    if not data or len(data) < CARD_SIZE or len(data) % CARD_SIZE != 0:
        return False
    return data[:2] == SMPE_PREFIX


def _find_mcs_terminator(text: str) -> int:
    """Return index of terminating '.' outside /* ... */ comments and '...' strings, or -1."""
    i = 0
    n = len(text)
    comment_depth = 0
    in_quote = False
    while i < n:
        if comment_depth > 0:
            if text[i:i + 2] == "/*":
                comment_depth += 1
                i += 2
            elif text[i:i + 2] == "*/":
                comment_depth -= 1
                i += 2
            else:
                i += 1
        elif in_quote:
            if text[i] == "'":
                if i + 1 < n and text[i + 1] == "'":
                    i += 2
                else:
                    in_quote = False
                    i += 1
            else:
                i += 1
        else:
            if text[i:i + 2] == "/*":
                comment_depth += 1
                i += 2
            elif text[i] == "'":
                in_quote = True
                i += 1
            elif text[i] == ".":
                return i
            else:
                i += 1
    return -1


def _strip_comments(text: str) -> str:
    """Remove /* ... */ comment blocks (including nested blocks) safely."""
    out = []
    i = 0
    n = len(text)
    depth = 0
    while i < n:
        if depth > 0:
            if text[i:i + 2] == "/*":
                depth += 1
                i += 2
            elif text[i:i + 2] == "*/":
                depth -= 1
                i += 2
            else:
                i += 1
        elif text[i:i + 2] == "/*":
            depth += 1
            out.append(" ")
            i += 2
        else:
            out.append(text[i])
            i += 1
    return "".join(out)


def _split_tokens(raw_value: str) -> list[str]:
    tokens = []
    for part in re.split(r"[\s,]+", raw_value.strip()):
        cleaned = part.strip()
        if cleaned:
            tokens.append(cleaned)
    return tokens


def _parse_mcs_header(raw_text: str, start_card: int, end_card: int) -> SmpeStatement:
    cleaned = _strip_comments(raw_text)
    body = cleaned.lstrip()
    if body.startswith("++"):
        body = body[2:].lstrip()
    term = _find_mcs_terminator(body)
    if term >= 0:
        body = body[:term]
    verb_match = re.match(r"([A-Za-z][A-Za-z0-9]*)", body)
    if not verb_match:
        raise FormatError(f"missing SMP/E MCS verb at card {start_card}")
    verb = verb_match.group(1).upper()
    rest = body[verb_match.end():].strip()

    primary_operand = None
    if rest.startswith("("):
        close_idx = rest.find(")")
        if close_idx > 0:
            tokens = _split_tokens(rest[1:close_idx])
            if tokens:
                primary_operand = tokens[0]
            rest = rest[close_idx + 1:].strip()

    operands: dict[str, list[str]] = {}
    for match in _OPERAND_RE.finditer(rest):
        key = match.group(1).upper()
        values = _split_tokens(match.group(2))
        operands.setdefault(key, []).extend(values)

    return SmpeStatement(
        verb=verb,
        start_card=start_card,
        end_card=end_card,
        raw_text=raw_text,
        primary_operand=primary_operand,
        operands=operands,
    )


def _peek_mcs_verb(card: bytes) -> str:
    line = card[:72].decode("cp037", errors="replace").lstrip()
    if line.startswith("++"):
        line = line[2:].lstrip()
    match = re.match(r"([A-Za-z][A-Za-z0-9]*)", line)
    return match.group(1).upper() if match else ""


def _read_mcs_statement(cards: list[bytes], start_index: int) -> tuple[SmpeStatement, int]:
    """Consume cards belonging to one ++ MCS statement until its terminating '.'."""
    verb = _peek_mcs_verb(cards[start_index])
    is_meta = verb in SYSMOD_VERBS or verb in METADATA_VERBS
    lines: list[str] = []
    idx = start_index
    while idx < len(cards):
        card = cards[idx]
        if idx > start_index and (card[:2] == SMPE_PREFIX or card[0] == 0x02):
            break
        line = card[:72].decode("cp037", errors="replace")
        lines.append(line)
        idx += 1
        if not is_meta:
            joined = "\n".join(lines)
            if _find_mcs_terminator(joined) >= 0:
                break
    stmt = _parse_mcs_header("\n".join(lines), start_index, idx)
    return stmt, idx


def parse_smpe(
    data: bytes,
    source_name: str = "<memory>",
    parse_objects: bool = True,
) -> SmpePackage:
    """Parse an 80-byte EBCDIC IBM SMP/E PTF/APAR stream."""
    if not data:
        raise FormatError("empty SMP/E input")
    if len(data) % CARD_SIZE != 0:
        raise FormatError(f"SMP/E input length {len(data)} is not a multiple of 80 bytes")
    if data[:2] != SMPE_PREFIX:
        raise FormatError("SMP/E stream must begin with EBCDIC '++' (0x4E4E)")

    total_cards = len(data) // CARD_SIZE
    cards = [data[i * CARD_SIZE:(i + 1) * CARD_SIZE] for i in range(total_cards)]
    sysmods: list[SmpeSysmod] = []
    current: SmpeSysmod | None = None

    idx = 0
    while idx < total_cards:
        if cards[idx][:2] != SMPE_PREFIX:
            raise FormatError(f"unexpected non-MCS card outside element payload at card {idx}")
        stmt, next_idx = _read_mcs_statement(cards, idx)
        idx = next_idx

        if stmt.verb in SYSMOD_VERBS:
            sysmod_id = stmt.primary_operand or f"SYSMOD_{len(sysmods) + 1}"
            rework = stmt.operands.get("REWORK", [None])[0]
            current = SmpeSysmod(
                kind=stmt.verb,
                sysmod_id=sysmod_id,
                rework=rework,
                fmid=None,
                srel=None,
                statements=[stmt],
            )
            sysmods.append(current)
            continue

        if current is None:
            raise FormatError(f"SMP/E statement ++{stmt.verb} precedes SYSMOD header at card {stmt.start_card}")
        current.statements.append(stmt)

        if stmt.verb == "VER":
            current.srel = stmt.primary_operand or current.srel
            if "FMID" in stmt.operands and stmt.operands["FMID"]:
                current.fmid = stmt.operands["FMID"][0]
            current.pre.extend(stmt.operands.get("PRE", []))
            current.req.extend(stmt.operands.get("REQ", []))
            current.sup.extend(stmt.operands.get("SUP", []))
            continue

        if stmt.verb == "IF":
            current.conditionals.append({
                "fmid": stmt.operands.get("FMID", [None])[0],
                "req": list(stmt.operands.get("REQ", [])),
                "start_card": stmt.start_card,
            })
            continue

        if stmt.verb == "HOLD":
            current.holds.append({
                "sysmod": stmt.primary_operand,
                "fmid": stmt.operands.get("FMID", [None])[0],
                "reason": stmt.operands.get("REASON", [None])[0],
                "date": stmt.operands.get("DATE", [None])[0],
                "body_cards": max(0, stmt.end_card - stmt.start_card - 1),
            })
            continue

        if stmt.verb in METADATA_VERBS:
            continue

        # Inline element payload (++MOD, ++MAC, ++DATA*, ++JCLIN, ++SAMP, ++SRCUPD, etc.)
        payload_start = idx
        while idx < total_cards and cards[idx][:2] != SMPE_PREFIX:
            idx += 1
        payload_bytes = data[payload_start * CARD_SIZE:idx * CARD_SIZE]
        el_name = stmt.primary_operand or f"{stmt.verb}_{len(current.elements):04d}"

        object_modules: list[ObjectModule] = []
        parse_error: str | None = None
        if parse_objects and stmt.verb == "MOD" and payload_bytes:
            if is_object_deck(payload_bytes):
                try:
                    object_modules = parse_object_decks(
                        payload_bytes,
                        source_name=f"{source_name}:{current.sysmod_id}/{el_name}",
                    )
                except FormatError as exc:
                    parse_error = str(exc)
            else:
                parse_error = "++MOD payload does not begin with an OMF 0x02 card"

        current.elements.append(SmpeElement(
            verb=stmt.verb,
            name=el_name,
            statement=stmt,
            payload_start_card=payload_start,
            payload_end_card=idx,
            payload_bytes=payload_bytes,
            object_modules=object_modules,
            parse_error=parse_error,
        ))

    if not sysmods:
        raise FormatError("no SMP/E SYSMOD statements found")
    return SmpePackage(
        source_name=source_name,
        source_sha256=hashlib.sha256(data).hexdigest(),
        card_count=total_cards,
        sysmods=sysmods,
    )


def read_smpe(path: str | Path, parse_objects: bool = True) -> SmpePackage:
    file_path = Path(path)
    return parse_smpe(file_path.read_bytes(), str(file_path), parse_objects=parse_objects)


def _safe_segment(value: str) -> str:
    cleaned = value.strip()
    if not cleaned or not SAFE_ELEMENT_NAME.fullmatch(cleaned) or cleaned in (".", ".."):
        raise SafetyError(f"unsafe SMP/E identifier {value!r}")
    return cleaned


def extract_smpe(
    package: SmpePackage,
    output_directory: str | Path,
    overwrite: bool = False,
) -> Path:
    """Extract SMP/E element payloads and per-MOD OMF decks safely to disk."""
    root = ensure_directory(output_directory)
    write_text(root / "smpe.json", json.dumps(package.to_dict(), indent=2) + "\n", overwrite)
    for sysmod in package.sysmods:
        sm_dir = ensure_directory(root / _safe_segment(sysmod.sysmod_id))
        for idx, element in enumerate(sysmod.elements):
            el_safe = _safe_segment(element.name)
            verb_safe = _safe_segment(element.verb)
            suffix = ".obj" if element.verb == "MOD" else ".bin"
            payload_path = sm_dir / f"{idx:03d}-{verb_safe}-{el_safe}{suffix}"
            write_bytes(payload_path, element.payload_bytes, overwrite)
            if element.object_modules:
                mod_meta_path = sm_dir / f"{idx:03d}-{verb_safe}-{el_safe}.json"
                write_text(
                    mod_meta_path,
                    json.dumps(element.to_dict(include_objects=True), indent=2) + "\n",
                    overwrite,
                )
    return root
