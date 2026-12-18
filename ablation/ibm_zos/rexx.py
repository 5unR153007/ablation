"""Pure-stdlib IBM z/OS Compiled REXX (REXX/370 4.0) executable stub parser.

Parses IBM z/OS / MVS Compiled REXX (``EXECPROCEAGRTPRC`` / ``Compiled REXX 4.0``)
binaries such as ``CommServer-6.4/downloads/nfilter``:
  - Validates S/390 entry branch prologue (``0x47FF....`` / ``0x47F0....``) and EBCDIC
    ``EXECPROC`` / ``EAGRTPRC`` header signature at offset ``+0x04``
  - Decodes compiler version, compile timestamp, MVS REXXC370 build level, APAR LVL,
    and source PDS/CLIST dataset name from CP500 EBCDIC
  - Disassembles S/390 entry instructions at the branch target offset via Ablation's
    pure-stdlib ``S390Decoder``
  - Extracts printable EBCDIC string runs from the compiled image

Pure static analysis only; zero execution.
"""
from __future__ import annotations

from dataclasses import dataclass, field
import hashlib
from pathlib import Path
import re
import struct
from typing import Any, Dict, List, Tuple

from .errors import IbmZosError
from .s390 import S390Decoder

_EBCDIC_EXECPROC = b"\xc5\xe7\xc5\xc3\xd7\xd9\xd6\xc3"  # "EXECPROC" in CP500
_EBCDIC_EAGRTPRC = b"\xc5\xc1\xc7\xd9\xe3\xd7\xd9\xc3"  # "EAGRTPRC" in CP500

_VERSION_RE = re.compile(r"Compiled REXX\s+([0-9.]+)\s+(\d{1,2}\s+[A-Za-z]{3}\s+\d{4}\s+\d{2}:\d{2}:\d{2})")
_COMPILER_RE = re.compile(r"(MVS\s+REXXC370\s+[0-9.]+\s+\d{1,2}\s+[A-Za-z]{3}\s+\d{4})")
_APAR_RE = re.compile(r"LVL\s+([A-Z0-9]+)")
_DATASET_RE = re.compile(r"([A-Z0-9$#@]{1,8}(?:\.[A-Z0-9$#@]{1,8})+(?:\([A-Z0-9$#@]{1,8}\))?)")


@dataclass(frozen=True)
class CompiledRexxImage:
    source: str
    file_size: int
    sha256: str
    entry_branch_word: int
    entry_offset: int
    runtime_stub_id: str
    rexx_version: str
    compile_timestamp: str
    compiler_banner: str
    apar_level: str
    source_dataset: str
    header_banner_ebcdic: str
    entry_instructions: Tuple[Dict[str, Any], ...] = field(default_factory=tuple)
    ebcdic_strings_total: int = 0
    ebcdic_strings_sample: Tuple[str, ...] = field(default_factory=tuple)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "source": self.source,
            "format": "ibm_zos_compiled_rexx",
            "arch": "s390",
            "file_size": self.file_size,
            "sha256": self.sha256,
            "entry_branch_word": f"0x{self.entry_branch_word:08x}",
            "entry_offset": f"0x{self.entry_offset:x}",
            "runtime_stub_id": self.runtime_stub_id,
            "rexx_version": self.rexx_version,
            "compile_timestamp": self.compile_timestamp,
            "compiler_banner": self.compiler_banner,
            "apar_level": self.apar_level,
            "source_dataset": self.source_dataset,
            "header_banner_ebcdic": self.header_banner_ebcdic,
            "entry_instruction_count": len(self.entry_instructions),
            "entry_instructions": list(self.entry_instructions),
            "ebcdic_strings_total": self.ebcdic_strings_total,
            "ebcdic_strings_sample": list(self.ebcdic_strings_sample),
        }


def is_compiled_rexx(data: bytes) -> bool:
    """Return True when data starts with a z/OS Compiled REXX S/390 stub header."""
    if len(data) < 0x60:
        return False
    # S/390 unconditional BC 15, disp(base) at offset 0: 0x47F. ....
    if data[0] != 0x47 or (data[1] & 0xF0) != 0xF0:
        return False
    return data[4:12] == _EBCDIC_EXECPROC or data[12:20] == _EBCDIC_EAGRTPRC


def _extract_ebcdic_strings(data: bytes, min_len: int = 6, max_total: int = 2000) -> List[str]:
    decoded = data.decode("cp500", errors="replace")
    out: List[str] = []
    start = -1
    for idx, ch in enumerate(decoded):
        if 0x20 <= ord(ch) < 0x7F and (ch.isalnum() or ch in " _.:/-()$,=*'\"@#"):
            if start < 0:
                start = idx
        else:
            if start >= 0 and idx - start >= min_len:
                text = decoded[start:idx].strip()
                if len(text) >= min_len and any(c.isalpha() for c in text):
                    out.append(text)
                    if len(out) >= max_total:
                        break
            start = -1
    if start >= 0 and len(decoded) - start >= min_len and len(out) < max_total:
        text = decoded[start:].strip()
        if len(text) >= min_len and any(c.isalpha() for c in text):
            out.append(text)
    return out


def parse_compiled_rexx(
    data: bytes,
    source: str = "<memory>",
    *,
    insns_limit: int = 16,
    strings_limit: int = 40,
) -> CompiledRexxImage:
    if not is_compiled_rexx(data):
        raise IbmZosError(f"{source}: not an IBM z/OS Compiled REXX image")

    word0 = struct.unpack_from(">I", data, 0)[0]
    entry_offset = word0 & 0x0FFF
    stub_id = data[4:20].decode("cp500", errors="replace").strip()

    banner_end = min(len(data), max(entry_offset, 0xA0))
    raw_banner = data[4:banner_end].decode("cp500", errors="replace")
    clean_banner = "".join(ch if 0x20 <= ord(ch) < 0x7F else " " for ch in raw_banner)
    clean_banner = " ".join(clean_banner.split())

    m_ver = _VERSION_RE.search(clean_banner)
    rexx_ver = m_ver.group(1) if m_ver else ""
    compile_ts = m_ver.group(2) if m_ver else ""

    m_comp = _COMPILER_RE.search(clean_banner)
    comp_banner = m_comp.group(1) if m_comp else ""

    m_apar = _APAR_RE.search(clean_banner)
    apar_lvl = m_apar.group(1) if m_apar else ""

    src_ds = ""
    search_after = m_apar.end() if m_apar else 0
    m_ds = _DATASET_RE.search(clean_banner[search_after:])
    if m_ds:
        src_ds = m_ds.group(1)

    insns: List[Dict[str, Any]] = []
    if 0 < entry_offset < len(data) and insns_limit > 0:
        decoder = S390Decoder()
        cursor = entry_offset
        end = min(len(data), entry_offset + insns_limit * 6)
        while cursor < end and len(insns) < insns_limit:
            try:
                ins = decoder.decode(data, cursor)
            except (IbmZosError, ValueError):
                break
            insns.append(ins.to_dict())
            cursor = ins.end

    all_strings = _extract_ebcdic_strings(data)
    return CompiledRexxImage(
        source=source,
        file_size=len(data),
        sha256=hashlib.sha256(data).hexdigest(),
        entry_branch_word=word0,
        entry_offset=entry_offset,
        runtime_stub_id=stub_id,
        rexx_version=rexx_ver,
        compile_timestamp=compile_ts,
        compiler_banner=comp_banner,
        apar_level=apar_lvl,
        source_dataset=src_ds,
        header_banner_ebcdic=clean_banner,
        entry_instructions=tuple(insns),
        ebcdic_strings_total=len(all_strings),
        ebcdic_strings_sample=tuple(all_strings[: max(0, int(strings_limit))]),
    )


def read_compiled_rexx(
    path: str | Path,
    *,
    insns_limit: int = 16,
    strings_limit: int = 40,
) -> CompiledRexxImage:
    p = Path(path)
    return parse_compiled_rexx(
        p.read_bytes(),
        source=str(p),
        insns_limit=insns_limit,
        strings_limit=strings_limit,
    )


__all__ = [
    "CompiledRexxImage",
    "is_compiled_rexx",
    "parse_compiled_rexx",
    "read_compiled_rexx",
]
