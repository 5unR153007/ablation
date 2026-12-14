"""Pure-stdlib IBM S/390 80-byte Object Module Format (OMF) parser.

Parses fixed-length 80-byte EBCDIC object decks containing 0x02 ESD, TXT,
RLD, SYM, and END cards (single or concatenated decks) and reconstructs
LoadImage instances compatible with ablation.ibm_zos analyzers.
"""

from __future__ import annotations

import hashlib
import json
import re
import struct
from dataclasses import dataclass, field
from pathlib import Path

from .errors import FormatError, SafetyError
from .image import LoadImage, Symbol, TextChunk
from .io_utils import ensure_directory, write_bytes, write_text
from .relocation import Relocation, parse_rld


CARD_SIZE = 80
MAX_CARD_PAYLOAD = 56
MAX_OMF_IMAGE_SIZE = 64 * 1024 * 1024
EBCDIC_BLANK = 0x40
EBCDIC_BLANK_U16 = 0x4040
EBCDIC_BLANK_U24 = 0x404040

OMF_ESD_TYPES = {
    0x00: "SD",
    0x01: "LD",
    0x02: "ER",
    0x04: "PC",
    0x05: "CM",
    0x06: "PR",
    0x07: "NULL",
    0x0A: "WX",
    0x0D: "SD_QUAD",
    0x0E: "PC_QUAD",
    0x0F: "CM_QUAD",
}

TAG_ESD = b"\x02\xc5\xe2\xc4"
TAG_TXT = b"\x02\xe3\xe7\xe3"
TAG_RLD = b"\x02\xd9\xd3\xc4"
TAG_END = b"\x02\xc5\xd5\xc4"
TAG_SYM = b"\x02\xe2\xe8\xd4"
OMF_CARD_TAGS = (TAG_ESD, TAG_TXT, TAG_RLD, TAG_END, TAG_SYM)

SAFE_DECK_NAME = re.compile(r"^[A-Za-z0-9@#$_.-]+$")
BINDER_CONTROL_VERBS = frozenset({
    "ALIAS", "CHANGE", "ENTRY", "EXPAND", "IDENTIFY", "INCLUDE",
    "INSERT", "LIBRARY", "MODE", "NAME", "ORDER", "OVERLAY",
    "PAGE", "REPLACE", "SETCODE", "SETOPT", "SETSSI",
})


@dataclass
class EsdEntry:
    esdid: int | None
    name: str
    kind: str
    raw_type: int
    address: int
    flags: int
    length: int | None
    owner_esdid: int | None
    card_index: int

    def to_dict(self) -> dict:
        return {
            "esdid": self.esdid,
            "name": self.name,
            "kind": self.kind,
            "raw_type": self.raw_type,
            "address": self.address,
            "flags": self.flags,
            "length": self.length,
            "owner_esdid": self.owner_esdid,
            "card_index": self.card_index,
        }


@dataclass
class IdrStamp:
    translator_id: str
    version_level: str
    date_code: str
    raw: str

    def to_dict(self) -> dict:
        return {
            "translator_id": self.translator_id,
            "version_level": self.version_level,
            "date_code": self.date_code,
            "raw": self.raw,
        }


@dataclass
class EndRecord:
    card_index: int
    entry_rva: int | None
    entry_esdid: int | None
    entry_symbol: str | None
    length_override: int | None
    idr_stamps: list[IdrStamp] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "card_index": self.card_index,
            "entry_rva": self.entry_rva,
            "entry_esdid": self.entry_esdid,
            "entry_symbol": self.entry_symbol,
            "length_override": self.length_override,
            "idr_stamps": [stamp.to_dict() for stamp in self.idr_stamps],
        }


@dataclass
class SymCard:
    card_index: int
    byte_count: int
    payload_hex: str

    def to_dict(self) -> dict:
        return {
            "card_index": self.card_index,
            "byte_count": self.byte_count,
            "payload_hex": self.payload_hex,
        }


@dataclass
class ObjectModule:
    source_name: str
    module_index: int
    start_card: int
    end_card: int
    raw_bytes: bytes = field(repr=False)
    esd_entries: list[EsdEntry] = field(default_factory=list)
    txt_chunks: list[TextChunk] = field(default_factory=list)
    txt_esdids: list[int] = field(default_factory=list)
    relocations: list[Relocation] = field(default_factory=list)
    sym_cards: list[SymCard] = field(default_factory=list)
    end_record: EndRecord | None = None
    control_cards: list[str] = field(default_factory=list)
    text: bytes = field(default=b"", repr=False)
    esd_card_count: int = 0
    txt_card_count: int = 0
    rld_card_count: int = 0
    sym_card_count: int = 0

    @property
    def primary_name(self) -> str:
        for entry in self.esd_entries:
            if entry.kind in ("SD", "SD_QUAD") and entry.name:
                return entry.name
        for entry in self.esd_entries:
            if entry.kind == "LD" and entry.name:
                return entry.name
        return f"OBJ_{self.module_index:04d}"

    @property
    def sha256(self) -> str:
        return hashlib.sha256(self.raw_bytes).hexdigest()

    @property
    def text_sha256(self) -> str:
        return hashlib.sha256(self.text).hexdigest()

    def symbols(self) -> list[Symbol]:
        result = []
        for entry in self.esd_entries:
            result.append(Symbol(
                name=entry.name or (f"PC_{entry.esdid}" if entry.esdid is not None else "UNNAMED"),
                address=entry.address,
                kind=entry.kind,
                length=entry.length,
                symbol_id=entry.esdid,
                attributes=entry.flags,
                source="OMF_ESD",
            ))
        return result

    def to_load_image(self) -> LoadImage:
        symbols = self.symbols()
        entry_rva = self.end_record.entry_rva if self.end_record is not None else None
        records = [
            {"kind": "OMF_ESD", "count": self.esd_card_count},
            {"kind": "OMF_TXT", "count": self.txt_card_count},
            {"kind": "OMF_RLD", "count": self.rld_card_count},
            {"kind": "OMF_SYM", "count": self.sym_card_count},
            {"kind": "OMF_END", "count": 1 if self.end_record is not None else 0},
        ]
        metadata = {
            "primary_name": self.primary_name,
            "module_index": self.module_index,
            "start_card": self.start_card,
            "end_card": self.end_card,
            "card_count": self.end_card - self.start_card,
            "esd_card_count": self.esd_card_count,
            "txt_card_count": self.txt_card_count,
            "rld_card_count": self.rld_card_count,
            "sym_card_count": self.sym_card_count,
            "csects": [
                entry.to_dict() for entry in self.esd_entries
                if entry.kind in ("SD", "PC", "CM", "SD_QUAD", "PC_QUAD", "CM_QUAD")
            ],
            "external_references": [
                entry.name for entry in self.esd_entries if entry.kind in ("ER", "WX")
            ],
            "relocations": [rel.to_dict() for rel in self.relocations],
            "end_record": self.end_record.to_dict() if self.end_record is not None else None,
            "control_cards": list(self.control_cards),
        }
        return LoadImage(
            source_name=f"{self.source_name}[{self.module_index}:{self.primary_name}]",
            source_sha256=self.sha256,
            format="OMF_OBJ",
            text=self.text,
            symbols=symbols,
            chunks=list(self.txt_chunks),
            entry_rva=entry_rva,
            records=records,
            metadata=metadata,
        )

    def to_dict(self, include_entries: bool = True) -> dict:
        csects = [
            entry for entry in self.esd_entries
            if entry.kind in ("SD", "PC", "CM", "SD_QUAD", "PC_QUAD", "CM_QUAD")
        ]
        labels = [entry for entry in self.esd_entries if entry.kind == "LD"]
        externs = [entry for entry in self.esd_entries if entry.kind in ("ER", "WX")]
        payload = {
            "source": self.source_name,
            "module_index": self.module_index,
            "primary_name": self.primary_name,
            "sha256": self.sha256,
            "text_size": len(self.text),
            "text_sha256": self.text_sha256,
            "start_card": self.start_card,
            "end_card": self.end_card,
            "card_count": self.end_card - self.start_card,
            "esd_card_count": self.esd_card_count,
            "txt_card_count": self.txt_card_count,
            "rld_card_count": self.rld_card_count,
            "sym_card_count": self.sym_card_count,
            "esd_count": len(self.esd_entries),
            "csect_count": len(csects),
            "label_count": len(labels),
            "external_ref_count": len(externs),
            "relocation_count": len(self.relocations),
            "resolved_relocation_count": sum(1 for rel in self.relocations if rel.resolved),
            "entry_rva": self.end_record.entry_rva if self.end_record is not None else None,
            "end_record": self.end_record.to_dict() if self.end_record is not None else None,
            "control_cards": list(self.control_cards),
        }
        if include_entries:
            payload["esd_entries"] = [entry.to_dict() for entry in self.esd_entries]
            payload["relocations"] = [rel.to_dict() for rel in self.relocations]
        return payload

    def write(self, output_directory: str | Path, overwrite: bool = False) -> Path:
        root = ensure_directory(output_directory)
        write_bytes(root / "deck.obj", self.raw_bytes, overwrite)
        write_bytes(root / "text.bin", self.text, overwrite)
        write_text(root / "object.json", json.dumps(self.to_dict(), indent=2) + "\n", overwrite)
        return root


def _u16(data: bytes, offset: int) -> int:
    return struct.unpack_from(">H", data, offset)[0]


def _u24(data: bytes, offset: int) -> int:
    return int.from_bytes(data[offset:offset + 3], "big")


def _u32(data: bytes, offset: int) -> int:
    return struct.unpack_from(">I", data, offset)[0]


def _decode_ebcdic(data: bytes) -> str:
    return data.decode("cp037", errors="replace").rstrip(" \x00")


def is_object_deck(data: bytes) -> bool:
    """Return True if data is a nonempty 80-byte card stream starting with an OMF card."""
    if not data or len(data) < CARD_SIZE or len(data) % CARD_SIZE != 0:
        return False
    return data[:4] in (TAG_ESD, TAG_SYM, TAG_TXT)


def _parse_idr_stamps(card: bytes) -> list[IdrStamp]:
    count_char = card[32:33].decode("cp037", errors="replace")
    if count_char not in ("1", "2"):
        return []
    count = int(count_char)
    stamps = []
    for idx in range(count):
        start = 33 + idx * 19
        raw_chunk = card[start:start + 19]
        text = raw_chunk.decode("cp037", errors="replace").rstrip(" \x00")
        if not text:
            continue
        translator_id = text[:10].strip()
        version_level = text[10:14].strip()
        date_code = text[14:19].strip()
        stamps.append(IdrStamp(translator_id, version_level, date_code, text))
    return stamps


def _parse_esd_card(card: bytes, card_index: int) -> list[EsdEntry]:
    byte_count = _u16(card, 10)
    if byte_count > MAX_CARD_PAYLOAD or byte_count % 16 != 0:
        raise FormatError(f"invalid OMF ESD byte count {byte_count} at card {card_index}")
    esdid_raw = _u16(card, 14)
    next_esdid = None if esdid_raw == EBCDIC_BLANK_U16 else esdid_raw
    entries = []
    for offset in range(16, 16 + byte_count, 16):
        name = _decode_ebcdic(card[offset:offset + 8])
        raw_type = card[offset + 8]
        kind = OMF_ESD_TYPES.get(raw_type)
        if kind is None:
            raise FormatError(f"unknown OMF ESD type {raw_type:#x} at card {card_index}")
        address = _u24(card, offset + 9)
        flags = card[offset + 12]
        field_13_15 = _u24(card, offset + 13)
        if kind == "LD":
            esdid = None
            length = None
            owner_esdid = None if field_13_15 == EBCDIC_BLANK_U24 else field_13_15
        else:
            if next_esdid is None:
                raise FormatError(f"missing ESDID for {kind} entry at card {card_index}")
            esdid = next_esdid
            next_esdid += 1
            owner_esdid = None
            if kind in ("ER", "WX", "NULL"):
                length = None
            else:
                length = None if field_13_15 == EBCDIC_BLANK_U24 else field_13_15
        entries.append(EsdEntry(
            esdid=esdid,
            name=name,
            kind=kind,
            raw_type=raw_type,
            address=0 if kind in ("ER", "WX", "NULL") else address,
            flags=flags,
            length=length,
            owner_esdid=owner_esdid,
            card_index=card_index,
        ))
    return entries


def _parse_end_card(card: bytes, card_index: int) -> EndRecord:
    entry_raw = _u24(card, 5)
    esdid_raw = _u16(card, 14)
    entry_rva = None if entry_raw == EBCDIC_BLANK_U24 else entry_raw
    entry_esdid = None if esdid_raw == EBCDIC_BLANK_U16 else esdid_raw
    entry_symbol_text = _decode_ebcdic(card[16:24])
    entry_symbol = entry_symbol_text or None
    len_raw = card[28:32]
    if len_raw == b"\x40\x40\x40\x40" or len_raw == b"\x00\x00\x00\x00":
        length_override = None
    else:
        val = _u32(card, 28)
        length_override = val if 0 < val <= MAX_OMF_IMAGE_SIZE else None
    return EndRecord(
        card_index=card_index,
        entry_rva=entry_rva,
        entry_esdid=entry_esdid,
        entry_symbol=entry_symbol,
        length_override=length_override,
        idr_stamps=_parse_idr_stamps(card),
    )


def _finalize_module(
    source_name: str,
    module_index: int,
    start_card: int,
    end_card: int,
    raw_bytes: bytes,
    esd_entries: list[EsdEntry],
    txt_items: list[tuple[int, int, int, bytes]],
    rld_chunks: list[tuple[int, int, bytes]],
    sym_cards: list[SymCard],
    end_record: EndRecord | None,
    control_cards: list[str],
    esd_card_count: int,
    txt_card_count: int,
    rld_card_count: int,
) -> ObjectModule:
    # Apply END card length override when a single 0-length SD/PC CSECT exists.
    if end_record is not None and end_record.length_override is not None:
        zero_csects = [
            entry for entry in esd_entries
            if entry.kind in ("SD", "PC", "SD_QUAD", "PC_QUAD") and (entry.length is None or entry.length == 0)
        ]
        if len(zero_csects) == 1:
            zero_csects[0].length = end_record.length_override

    max_end = 0
    for entry in esd_entries:
        if entry.kind in ("SD", "PC", "CM", "SD_QUAD", "PC_QUAD", "CM_QUAD") and entry.length:
            span = entry.address + entry.length
            if span > max_end:
                max_end = span
    for addr, _esdid, _foff, payload in txt_items:
        span = addr + len(payload)
        if span > max_end:
            max_end = span
    if max_end > MAX_OMF_IMAGE_SIZE:
        raise FormatError(f"OMF module image span {max_end} exceeds limit {MAX_OMF_IMAGE_SIZE}")

    image_buf = bytearray(max_end)
    chunks: list[TextChunk] = []
    txt_esdids: list[int] = []
    for addr, esdid, file_offset, payload in txt_items:
        image_buf[addr:addr + len(payload)] = payload
        chunks.append(TextChunk(address=addr, file_offset=file_offset, length=len(payload)))
        txt_esdids.append(esdid)

    # Build temporary Symbol list so relocation.parse_rld resolves target & resident names.
    symbols = [
        Symbol(
            name=entry.name or (f"PC_{entry.esdid}" if entry.esdid is not None else "UNNAMED"),
            address=entry.address,
            kind=entry.kind,
            length=entry.length,
            symbol_id=entry.esdid,
            attributes=entry.flags,
            source="OMF_ESD",
        )
        for entry in esd_entries
    ]
    relocations: list[Relocation] = []
    rld_state: dict = {}
    for card_index, file_offset, rld_bytes in rld_chunks:
        relocations.extend(
            parse_rld(
                rld_bytes,
                symbols=symbols,
                record_index=card_index,
                file_offset=file_offset,
                state=rld_state,
            )
        )

    return ObjectModule(
        source_name=source_name,
        module_index=module_index,
        start_card=start_card,
        end_card=end_card,
        raw_bytes=raw_bytes,
        esd_entries=esd_entries,
        txt_chunks=chunks,
        txt_esdids=txt_esdids,
        relocations=relocations,
        sym_cards=sym_cards,
        end_record=end_record,
        control_cards=control_cards,
        text=bytes(image_buf),
        esd_card_count=esd_card_count,
        txt_card_count=txt_card_count,
        rld_card_count=rld_card_count,
        sym_card_count=len(sym_cards),
    )


def parse_object_decks(data: bytes, source_name: str = "<memory>") -> list[ObjectModule]:
    """Parse one or more concatenated 80-byte IBM S/390 OMF object decks."""
    if not data:
        raise FormatError("empty OMF object deck")
    if len(data) % CARD_SIZE != 0:
        raise FormatError(f"OMF input length {len(data)} is not a multiple of 80 bytes")

    total_cards = len(data) // CARD_SIZE
    modules: list[ObjectModule] = []
    module_start: int | None = None
    esd_entries: list[EsdEntry] = []
    txt_items: list[tuple[int, int, int, bytes]] = []
    rld_chunks: list[tuple[int, int, bytes]] = []
    sym_cards: list[SymCard] = []
    control_cards: list[str] = []
    esd_card_count = 0
    txt_card_count = 0
    rld_card_count = 0

    def reset_state() -> None:
        nonlocal module_start, esd_entries, txt_items, rld_chunks, sym_cards, control_cards
        nonlocal esd_card_count, txt_card_count, rld_card_count
        module_start = None
        esd_entries = []
        txt_items = []
        rld_chunks = []
        sym_cards = []
        control_cards = []
        esd_card_count = 0
        txt_card_count = 0
        rld_card_count = 0

    for card_index in range(total_cards):
        file_offset = card_index * CARD_SIZE
        card = data[file_offset:file_offset + CARD_SIZE]
        tag = card[:4]

        if tag == TAG_ESD:
            if module_start is None:
                module_start = card_index
            esd_entries.extend(_parse_esd_card(card, card_index))
            esd_card_count += 1
        elif tag == TAG_TXT:
            if module_start is None:
                module_start = card_index
            byte_count = _u16(card, 10)
            if byte_count > MAX_CARD_PAYLOAD:
                raise FormatError(f"invalid OMF TXT byte count {byte_count} at card {card_index}")
            addr = _u24(card, 5)
            esdid = _u16(card, 14)
            txt_items.append((addr, esdid, file_offset + 16, card[16:16 + byte_count]))
            txt_card_count += 1
        elif tag == TAG_RLD:
            if module_start is None:
                module_start = card_index
            byte_count = _u16(card, 10)
            if byte_count > MAX_CARD_PAYLOAD:
                raise FormatError(f"invalid OMF RLD byte count {byte_count} at card {card_index}")
            rld_chunks.append((card_index, file_offset + 16, card[16:16 + byte_count]))
            rld_card_count += 1
        elif tag == TAG_SYM:
            if module_start is None:
                module_start = card_index
            byte_count = _u16(card, 10)
            if byte_count > MAX_CARD_PAYLOAD:
                raise FormatError(f"invalid OMF SYM byte count {byte_count} at card {card_index}")
            sym_cards.append(SymCard(card_index, byte_count, card[16:16 + byte_count].hex()))
        elif tag == TAG_END:
            if module_start is None:
                module_start = card_index
            end_record = _parse_end_card(card, card_index)
            end_card = card_index + 1
            raw_slice = data[module_start * CARD_SIZE:end_card * CARD_SIZE]
            modules.append(_finalize_module(
                source_name=source_name,
                module_index=len(modules),
                start_card=module_start,
                end_card=end_card,
                raw_bytes=raw_slice,
                esd_entries=esd_entries,
                txt_items=txt_items,
                rld_chunks=rld_chunks,
                sym_cards=sym_cards,
                end_record=end_record,
                control_cards=control_cards,
                esd_card_count=esd_card_count,
                txt_card_count=txt_card_count,
                rld_card_count=rld_card_count,
            ))
            reset_state()
        else:
            text_line = _decode_ebcdic(card[:72]).strip()
            if not text_line:
                continue
            verb = text_line.split()[0].split("(")[0].upper()
            if verb in BINDER_CONTROL_VERBS or text_line.startswith("*"):
                if modules and module_start is None:
                    modules[-1].control_cards.append(text_line)
                else:
                    control_cards.append(text_line)
            else:
                raise FormatError(f"unexpected non-OMF card at index {card_index}: {text_line[:32]!r}")

    if module_start is not None:
        raise FormatError(f"unterminated OMF object module starting at card {module_start} (missing END card)")
    if not modules:
        raise FormatError("no OMF object modules found in input")
    return modules


def parse_object_deck(data: bytes, source_name: str = "<memory>") -> ObjectModule:
    """Parse a single 80-byte IBM S/390 OMF object deck."""
    modules = parse_object_decks(data, source_name)
    if len(modules) != 1:
        raise FormatError(f"expected 1 OMF object module, found {len(modules)}; use parse_object_decks()")
    return modules[0]


def read_object_decks(path: str | Path) -> list[ObjectModule]:
    file_path = Path(path)
    return parse_object_decks(file_path.read_bytes(), str(file_path))


def read_object_deck(path: str | Path) -> ObjectModule:
    file_path = Path(path)
    return parse_object_deck(file_path.read_bytes(), str(file_path))


def safe_deck_filename(name: str, index: int) -> str:
    candidate = name.strip()
    if not candidate or not SAFE_DECK_NAME.fullmatch(candidate) or candidate in (".", ".."):
        raise SafetyError(f"unsafe OMF module name {name!r}")
    return f"{index:04d}-{candidate}"
