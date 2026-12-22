"""Reusable Multi-ISA Zoe + Ablation Static RE Comprehension Pipeline.

Unifies Ablation's deterministic multi-ISA binary analysis (`BinaryContext`,
`WindowAnalyzer`) with Zoe's Operational Metacognition stack:
  - Stage-0 enterprise trace & libc boilerplate subtraction (`CellGemmaResidualAnalyzer`)
  - Classical Edmonds-Karp max-flow / min-cut CFG crux slicing (`edmonds_karp_crux_slice`)
  - Compact residual slice packet generation (`build_residual_slice_packet`)
  - Deterministic Gear-1 ELIZA triage + 9-Sister Honeycomb council routing
  - Optional loopback-only White-Box Control Gate (`:8088` Qwen4 `top_logprobs=16`) +
    BPE-aligned cross-family Theorem 15 consensus (`:11434` Ollama `gemma4:e4b`)
  - Immutable SHA-384 Merkle receipt chaining (`MerkleReceiptChain`)

Strictly static binary comprehension only: zero target binary execution, zero cloud
tokens, and full constitutional advisory invariants preserved.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass
import json
import math
from pathlib import Path
import re
import struct
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple
from urllib.parse import urlparse
import urllib.request

from .cellgemma_re import (
    CellGemmaResidualAnalyzer,
    demangle_itanium_basic,
    filter_enterprise_trace_callees,
    filter_re_noise_callees,
    is_cpp_boilerplate_symbol,
)
from .eliza_gear1 import Gear1ElizaEngine
from .metacognition import normalize_backbone_family, theorem4_clone_amplification_delta
from .partition_wrapper import build_residual_slice_packet, preprocess_cfg_inverse_spine
from .router import ALLOWED_LOOPBACK_HOSTS, constitutional_flags
from .spine import ComputationTreeNode, shapiro_divide_and_query
from .whitebox_control import (
    WhiteBoxGateConfig,
    aggregate_bpe_label_distribution,
    cross_family_label_divergence,
    edmonds_karp_crux_slice,
    evaluate_whitebox_gate,
)
from .zoe_os_runtime import MerkleReceiptChain, route_sister_council

ZOE_RE_PIPELINE_CONTRACT = "ablation-zoe-re-pipeline/v1"

DEFAULT_RE_TAXONOMY: Tuple[str, ...] = (
    "CRYPTO_AUTH",
    "DATABASE_SQL",
    "DIAGNOSTIC_LOG",
    "FILE_IO",
    "MEMORY_MGR",
    "NET_IPC_RPC",
    "PARSER",
    "AMBIGUOUS_STRIPPED",
)

_ADDR_RE = re.compile(r"^\s*(0x[0-9a-fA-F]+):")
_HEX_TARGET_RE = re.compile(r"0x[0-9a-fA-F]+")
_BRANCH_PREFIXES = (
    "j", "b", "cbz", "cbnz", "tbz", "tbnz", "beq", "bne", "blt", "bge",
    "ble", "bgt", "bt", "bf", "bra", "bc", "bcr", "brc",
    # PA-RISC compare/add/move-and-branch conditional instructions
    "cmpb", "cmpib", "comb", "comib", "addb", "addib", "movb", "movib",
    # DEC VAX conditional, loop, bit-test, and case branches
    "brb", "brw", "beql", "bneq", "blss", "bgeq", "bleq", "bgtr",
    "blbc", "blbs", "aob", "sob", "acbl", "casel", "casew", "caseb",
    "bbc", "bbs",
)
_CALL_MNEMONICS = frozenset({
    "call", "callq", "bl", "blx", "blr", "jal", "jalr", "bal",
    "bsr", "jsr", "bas", "basr", "bras", "brasl", "ble",
    # DEC VAX procedure and subroutine calls
    "calls", "callg", "jsb", "bsbb", "bsbw",
    # Intel Itanium (IA-64) bundle calls
    "br.call", "brl.call",
})
_RET_MNEMONICS = frozenset({
    "ret", "retq", "retn", "bx", "blr", "jr", "rts", "retl", "restore",
    # DEC VAX subroutine/exception returns
    "rsb", "rei",
    # Intel Itanium (IA-64) bundle returns
    "br.ret",
})
_M88K_RET_REG_RE = re.compile(r"\br1\b")
_ANONYMOUS_SYM_RE = re.compile(r"^(?:0x[0-9a-fA-F]+|sub_[0-9a-fA-F]+|ord_\d+|_[a-z0-9]+_entry)$")
_X86_16_JMPTBL_RE = re.compile(
    r"word\s+ptr\s+(?:cs:)?\[[a-z0-9_]+\s*\+\s*0x([0-9a-fA-F]+)\]",
    re.IGNORECASE,
)
_INLINE_QUOTED_STR_RE = re.compile(r';\s*"([^"]{4,})"')
_INLINE_CALL_ANNOT_RE = re.compile(r";\s*(?:GOT|IAT|PLT|VMS)\s*->\s*([A-Za-z_][A-Za-z0-9_.$@]*)")
_FORMAT_ENRICH_CACHE: Dict[Tuple[str, str], Dict[str, Any]] = {}


def _classify_cfg_insn(mnem: str, ops: str) -> Tuple[bool, bool, bool, bool]:
    """Classify a multi-ISA disassembled instruction into (is_call, is_ret, is_uncond, is_branch).

    Handles PA-RISC `b ,l <va>,rp` calls (preserving post-call fallthrough edges),
    PA-RISC `bv`/`be` returns via `rp`, and Motorola m88k `.n` delay-slot variants
    (`bsr.n`, `jsr.n`, `br.n`, `bb0.n`, `bb1.n`, `bcnd.n`, `jmp.n r1`).
    """
    m = mnem.lower().rstrip(".")
    base = m[:-2] if m.endswith(".n") else m
    # Normalize m68k size suffixes (.b/.w/.l/.s) and SuperH delay-slot (/s)
    if base.endswith("/s"):
        base = base[:-2]
    elif len(base) > 2 and base[-2] == "." and base[-1] in ("b", "w", "l", "s") and base not in ("br.ret", "br.call", "brl.call"):
        base = base[:-2]
    clean_ops = ops.split(";", 1)[0].strip().lower()

    is_parisc_call = (
        (base == "b" and (clean_ops.startswith(",l") or ",rp" in clean_ops) and not clean_ops.endswith(",r0"))
        or (base in ("bl", "ble", "bve") and ",r0" not in clean_ops)
    )
    is_call = is_parisc_call or (base in _CALL_MNEMONICS)
    is_parisc_ret = base in ("bv", "be") and ("(rp)" in clean_ops or ",rp)" in clean_ops)
    is_m88k_ret = base == "jmp" and _M88K_RET_REG_RE.search(clean_ops) is not None
    is_ia64_pred = clean_ops.startswith("(p")
    is_ret = (not is_call) and (
        ((base in _RET_MNEMONICS) and not (base == "br.ret" and is_ia64_pred))
        or is_parisc_ret
        or is_m88k_ret
    )
    is_uncond = (not is_call) and (not is_ret) and (not is_ia64_pred) and (
        base in ("jmp", "b", "ba", "bra", "j", "br", "brb", "brw")
    )
    is_branch = (not is_call) and (not is_ret) and any(
        base == p or base.startswith(p) for p in _BRANCH_PREFIXES
    )
    return is_call, is_ret, is_uncond, is_branch


def _load_format_enrichment_index(bpath: str, arch: str) -> Dict[str, Any]:
    """Pure-stdlib lazy cache of HP-UX SOM ($DEBUG$ + symbols) or OS/2 NE/LX ordinal metadata."""
    key = (bpath, arch)
    if key in _FORMAT_ENRICH_CACHE:
        return _FORMAT_ENRICH_CACHE[key]
    idx: Dict[str, Any] = {"kind": "none"}
    try:
        raw_head = Path(bpath).read_bytes()[:256]
    except OSError:
        return idx

    # HP-UX SOM (PA-RISC)
    if arch == "pa-risc" and raw_head[:4] != b"\x7fELF":
        try:
            from ablation.hpux.debug import parse_som_debug
            from ablation.hpux.som import read_som

            som = read_som(bpath)
            sym_by_va: Dict[int, str] = {}
            for s in som.symbols:
                if s.va and s.name and s.type_name in ("ENTRY", "CODE", "PRI_PROG", "SEC_PROG"):
                    sym_by_va.setdefault(int(s.va) & ~3, str(s.name))
            for item in getattr(som, "plt", ()):
                imp = som.import_for_plt(item)
                if getattr(item, "proc_addr", 0) and getattr(imp, "name", ""):
                    sym_by_va.setdefault(int(item.proc_addr) & ~3, str(imp.name))
            dbg_funcs: List[Tuple[int, int, str, str, str]] = []
            dbg = parse_som_debug(som)
            if dbg.has_debug:
                for fn in dbg.functions:
                    dbg_funcs.append(
                        (
                            int(fn.adr_start),
                            int(fn.adr_end),
                            str(fn.name),
                            Path(str(fn.source_file)).name if fn.source_file else "",
                            str(fn.signature or ""),
                        )
                    )
                    sym_by_va.setdefault(int(fn.adr_start), str(fn.name))
            idx = {"kind": "hpux_som", "sym_by_va": sym_by_va, "dbg_funcs": dbg_funcs}
        except Exception:
            idx = {"kind": "none"}
    # OS/2 1.x NE (x86_16)
    elif arch == "x86_16" and raw_head[:2] == b"MZ":
        try:
            from ablation.os2.ne import read_ne
            from ablation.os2.ordinals import OS2_SYSTEM_ORDINALS

            ne = read_ne(bpath)
            exp_by_va: Dict[int, str] = {}
            for exp in ne.exports:
                if exp.segment > 0:
                    eva = (int(exp.segment) << 16) | (int(exp.offset) & 0xFFFF)
                    if exp.name:
                        exp_by_va[eva] = str(exp.name)
            relocs_by_seg: Dict[int, List[Tuple[int, str]]] = {}
            for rel in ne.relocations:
                mod = (rel.module_name or "").upper()
                api_name = ""
                if rel.import_name:
                    api_name = f"{mod}.{rel.import_name}" if mod else str(rel.import_name)
                elif mod and rel.import_ordinal is not None:
                    resolved = OS2_SYSTEM_ORDINALS.get(mod, {}).get(int(rel.import_ordinal))
                    if resolved:
                        api_name = str(resolved[0])
                    else:
                        api_name = f"{mod}@{int(rel.import_ordinal)}"
                if api_name:
                    relocs_by_seg.setdefault(int(rel.segment), []).append(
                        (int(rel.source_offset), api_name)
                    )
            idx = {
                "kind": "os2_ne",
                "exp_by_va": exp_by_va,
                "relocs_by_seg": relocs_by_seg,
                "imported_modules": [str(m) for m in ne.imported_modules],
            }
        except Exception:
            idx = {"kind": "none"}
    # OS/2 2.x LX (x86_32)
    elif arch == "x86_32" and raw_head[:2] in (b"MZ", b"LX", b"LE"):
        try:
            from ablation.os2.lx import read_lx
            from ablation.os2.ordinals import resolve_lx_imports

            lx = read_lx(bpath)
            obj_by_idx = {o.index: o for o in lx.objects}
            exp_by_va: Dict[int, str] = {}
            for ent in lx.entries:
                if ent.object_index in obj_by_idx and ent.name:
                    eva = int(obj_by_idx[ent.object_index].reloc_base_addr) + int(ent.offset)
                    exp_by_va[eva] = str(ent.name)
            res = resolve_lx_imports(lx)
            resolved_apis: List[str] = []
            for item in res.get("imports", ()):
                if isinstance(item, Mapping) and item.get("resolved_name"):
                    nm = str(item["resolved_name"])
                    if nm not in resolved_apis:
                        resolved_apis.append(nm)
            idx = {
                "kind": "os2_lx",
                "exp_by_va": exp_by_va,
                "resolved_apis": resolved_apis[:32],
                "import_modules": [str(m) for m in lx.import_modules],
            }
        except Exception:
            idx = {"kind": "none"}

    if len(_FORMAT_ENRICH_CACHE) >= 16:
        _FORMAT_ENRICH_CACHE.clear()
    _FORMAT_ENRICH_CACHE[key] = idx
    return idx


def _enrich_format_symbols(
    bpath: str,
    arch: str,
    target_va: int,
    window: int,
    raw_lines: Sequence[str],
) -> Dict[str, Any]:
    """Resolve format-specific function name, source file, signature, and callees."""
    idx = _load_format_enrichment_index(bpath, arch)
    kind = idx.get("kind", "none")
    enriched: Dict[str, Any] = {
        "kind": kind,
        "func_name": None,
        "source_file": None,
        "signature": None,
        "callees": [],
        "modules": [],
    }
    if kind == "hpux_som":
        sym_by_va: Dict[int, str] = idx["sym_by_va"]
        for start, end, nm, src, sig in idx["dbg_funcs"]:
            if start <= target_va <= end:
                enriched["func_name"] = nm
                enriched["source_file"] = src
                enriched["signature"] = sig
                break
        if enriched["func_name"] is None and target_va in sym_by_va:
            enriched["func_name"] = sym_by_va[target_va]
        callees: List[str] = []
        for raw in raw_lines:
            m = _ADDR_RE.match(raw)
            if not m:
                continue
            rest = raw[m.end():].strip()
            parts = rest.split(None, 1)
            if not parts:
                continue
            mnem = parts[0]
            ops = parts[1] if len(parts) > 1 else ""
            is_call, _, _, _ = _classify_cfg_insn(mnem, ops)
            if is_call:
                for hm in _HEX_TARGET_RE.findall(ops.split(";", 1)[0]):
                    tva = int(hm, 16)
                    nm = sym_by_va.get(tva)
                    if nm and nm != enriched["func_name"] and nm not in callees:
                        callees.append(nm)
        enriched["callees"] = callees[:24]
    elif kind == "os2_ne":
        enriched["func_name"] = idx["exp_by_va"].get(target_va)
        seg = target_va >> 16
        off = target_va & 0xFFFF
        callees = []
        for r_off, api in idx["relocs_by_seg"].get(seg, ()):
            if off <= r_off < off + window and api not in callees:
                callees.append(api)
        enriched["callees"] = callees[:24]
        enriched["modules"] = idx["imported_modules"][:16]
    elif kind == "os2_lx":
        enriched["func_name"] = idx["exp_by_va"].get(target_va)
        enriched["callees"] = idx["resolved_apis"][:16]
        enriched["modules"] = idx["import_modules"][:16]
    return enriched


def _is_meaningful_symbol(name: Optional[str]) -> bool:
    if not name:
        return False
    s = str(name).strip()
    return bool(s) and _ANONYMOUS_SYM_RE.match(s) is None


@dataclass(frozen=True)
class ZoeReConfig:
    """Configuration for the unified Zoe + Ablation static RE triage pipeline."""

    qwen_url: str = "http://127.0.0.1:8088/v1/chat/completions"
    ollama_url: str = "http://127.0.0.1:11434/api/chat"
    qwen_model: str = "qwen4"
    ollama_model: str = "gemma4:e4b"
    offline: bool = False
    window: int = 512
    tau: float = 0.16
    phi4_threshold: float = 0.60
    dk_threshold: float = 0.24
    top_k: int = 16
    timeout_s: float = 45.0
    taxonomy: Tuple[str, ...] = DEFAULT_RE_TAXONOMY
    sparse_evidence_guard: bool = True
    permutation_guard: bool = True
    auto_select_peer: bool = False
    peer_role: str = "re_peer_consensus"
    peer_max_active_b: Optional[float] = None
    peer_max_total_b: Optional[float] = None
    ollama_keep_alive: str = "2m"


def _is_loopback_url(url: str) -> bool:
    try:
        parsed = urlparse(url)
        host = (parsed.hostname or "").lower()
        return parsed.scheme in ("http", "https") and host in ALLOWED_LOOPBACK_HOSTS
    except Exception:
        return False


def _http_post_json(url: str, payload: Mapping[str, Any], timeout_s: float) -> Optional[Dict[str, Any]]:
    if not _is_loopback_url(url):
        raise ValueError(f"Non-loopback endpoint rejected by Zoe RE pipeline: {url}")
    body = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=body,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout_s) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            return json.loads(raw)
    except Exception:
        return None


def _parse_disasm_line(raw: str) -> Optional[Tuple[int, str, str]]:
    m = _ADDR_RE.match(raw)
    if not m:
        return None
    va = int(m.group(1), 16)
    rest = raw[m.end():].strip()
    if not rest:
        return None
    parts = rest.split(None, 1)
    mnem = parts[0].lower().rstrip(".")
    ops = parts[1] if len(parts) > 1 else ""
    return va, mnem, ops


def collect_function_disasm(
    wa: Any,
    target_va: int,
    *,
    window: int = 512,
    arch: str = "",
) -> Tuple[List[str], List[Tuple[int, int]], Dict[str, Any]]:
    """Collect function disassembly lines with ROM trampoline and x86-16 jump-table following.

    - Follows leading unconditional direct jump trampolines (up to 2 hops) when the jump
      target lies outside the initial Capstone window (e.g. x86-16 Option ROM $PnP stubs).
    - Resolves inline real-mode x86-16 ``jmp word ptr cs:[reg + 0xDISP]`` switch tables
      when ``table_va - disp`` lands on a 16-byte paragraph boundary, returning explicit
      ``(dispatch_va, case_va)`` CFG edges and clean case-block disassembly.
    """
    raw_lines: List[str] = list(wa.dump(target_va, window=window, align_back=0))
    extra_edges: List[Tuple[int, int]] = []
    meta: Dict[str, Any] = {"trampolines_followed": [], "jump_table": None}

    # 1. Leading unconditional direct jump trampoline following (max 2 hops)
    seen_hops = {int(target_va)}
    for _ in range(2):
        parsed = [p for ln in raw_lines if (p := _parse_disasm_line(ln)) is not None]
        if not parsed:
            break
        addr_set = {va for va, _, _ in parsed}
        hopped = False
        for idx, (va, mnem, ops) in enumerate(parsed[:3]):
            is_call, is_ret, is_uncond, _ = _classify_cfg_insn(mnem, ops)
            if is_call or is_ret:
                break
            clean_ops = ops.split(";", 1)[0].strip()
            if is_uncond and "[" not in clean_ops:
                hexes = _HEX_TARGET_RE.findall(clean_ops)
                if len(hexes) == 1:
                    tgt = int(hexes[0], 16)
                    if tgt not in addr_set and tgt not in seen_hops:
                        try:
                            hop_lines = list(wa.dump(tgt, window=window, align_back=0))
                        except Exception:
                            hop_lines = []
                        hop_parsed = [p for ln in hop_lines if (p := _parse_disasm_line(ln)) is not None]
                        if hop_parsed and hop_parsed[0][0] == tgt:
                            # Keep prefix lines up through the trampoline VA, drop inline data header
                            prefix: List[str] = []
                            for ln in raw_lines:
                                prefix.append(ln)
                                pl = _parse_disasm_line(ln)
                                if pl is not None and pl[0] == va:
                                    break
                            prefix_vas = {
                                pl[0] for ln in prefix if (pl := _parse_disasm_line(ln)) is not None
                            }
                            merged = list(prefix)
                            for ln in hop_lines:
                                pl = _parse_disasm_line(ln)
                                if pl is None or pl[0] not in prefix_vas:
                                    merged.append(ln)
                            raw_lines = merged
                            seen_hops.add(tgt)
                            meta["trampolines_followed"].append(
                                {"from_va": f"0x{va:x}", "to_va": f"0x{tgt:x}"}
                            )
                            hopped = True
                break
        if not hopped:
            break

    # 2. Real-mode x86_16 inline cs: jump-table resolution
    eff_arch = (arch or getattr(wa, "arch", "") or "").lower()
    wa_data = getattr(wa, "data", None)
    if eff_arch == "x86_16" and isinstance(wa_data, (bytes, bytearray)) and hasattr(wa, "_va_to_offset"):
        parsed = [p for ln in raw_lines if (p := _parse_disasm_line(ln)) is not None]
        for idx, (va, mnem, ops) in enumerate(parsed[:24]):
            if mnem != "jmp" or idx + 1 >= len(parsed):
                continue
            clean_ops = ops.split(";", 1)[0]
            jm = _X86_16_JMPTBL_RE.search(clean_ops)
            if not jm:
                continue
            disp = int(jm.group(1), 16)
            table_va = parsed[idx + 1][0]
            seg_base = table_va - disp
            if seg_base < 0 or (seg_base & 0xF) != 0:
                continue
            table_off = wa._va_to_offset(table_va)
            if table_off < 0 or table_off + 4 > len(wa_data):
                continue

            raw_targets: List[int] = []
            min_case_va: Optional[int] = None
            for i in range(64):
                entry_va = table_va + 2 * i
                entry_off = table_off + 2 * i
                if entry_off + 2 > len(wa_data):
                    break
                if min_case_va is not None and entry_va >= min_case_va:
                    break
                rel16 = struct.unpack_from("<H", wa_data, entry_off)[0]
                case_va = seg_base + rel16
                if case_va < table_va + 2 or case_va >= table_va + 0x4000:
                    break
                case_off = wa._va_to_offset(case_va)
                if case_off < 0 or case_off >= len(wa_data):
                    break
                raw_targets.append(case_va)
                if min_case_va is None or case_va < min_case_va:
                    min_case_va = case_va

            unique_cases = sorted(set(raw_targets))[:24]
            if len(unique_cases) >= 2 and min_case_va is not None:
                # Keep prologue up to and including the indirect dispatch jump; replace raw table bytes
                prefix_lines: List[str] = []
                seen_vas: set[int] = set()
                for ln in raw_lines:
                    pl = _parse_disasm_line(ln)
                    prefix_lines.append(ln)
                    if pl is not None:
                        seen_vas.add(pl[0])
                        if pl[0] == va:
                            break
                rebuilt = list(prefix_lines)
                for c_idx, cva in enumerate(unique_cases):
                    next_cva = unique_cases[c_idx + 1] if c_idx + 1 < len(unique_cases) else None
                    if next_cva is not None and next_cva > cva:
                        cwin = min(96, next_cva - cva)
                    else:
                        cwin = min(96, max(24, window // 4))
                    try:
                        clines = list(wa.dump(cva, window=cwin, align_back=0))
                    except Exception:
                        clines = []
                    decoded_cva = False
                    for cln in clines:
                        cpl = _parse_disasm_line(cln)
                        if cpl is None:
                            continue
                        if next_cva is not None and cpl[0] >= next_cva:
                            break
                        if cpl[0] == cva:
                            decoded_cva = True
                        if cpl[0] not in seen_vas:
                            seen_vas.add(cpl[0])
                            rebuilt.append(cln)
                    if decoded_cva:
                        extra_edges.append((va, cva))
                if extra_edges:
                    raw_lines = rebuilt
                    meta["jump_table"] = {
                        "dispatch_va": f"0x{va:x}",
                        "table_va": f"0x{table_va:x}",
                        "seg_base": f"0x{seg_base:x}",
                        "table_entries": len(raw_targets),
                        "unique_targets": len(extra_edges),
                    }
            break

    return raw_lines, extra_edges, meta


def _extract_ctx_strings(
    ctx: Any,
    target_va: int,
    raw_lines: Sequence[str] = (),
    *,
    radius: int = 256,
) -> List[str]:
    """Recover function strings via strings_in_func, filtered strings_near, and inline comments."""
    from ablation.analyzers.binary_context import _is_plausible_text_string

    def _unpack_str(item: Any) -> str:
        if isinstance(item, (tuple, list)) and len(item) >= 2:
            return str(item[1] or "")
        return str(item or "")

    found: List[str] = []
    # 1. Exact cross-referenced strings (supports BinaryContext.strings_in_func and legacy mocks)
    for meth_name in ("strings_in_func", "strings_for_func"):
        fn = getattr(ctx, meth_name, None)
        if callable(fn):
            try:
                for item in fn(target_va) or ():
                    sval = _unpack_str(item).strip()
                    if sval and sval not in found:
                        found.append(sval)
            except Exception:
                pass
            if found:
                break

    # 2. Nearby string fallback (positional arg works for both radius= and legacy window= mocks)
    if not found:
        near_fn = getattr(ctx, "strings_near", None)
        if callable(near_fn):
            try:
                for item in near_fn(target_va, radius) or ():
                    sval = _unpack_str(item).strip()
                    if sval and _is_plausible_text_string(sval) and sval not in found:
                        found.append(sval)
            except Exception:
                pass

    # 3. Inline WindowAnalyzer string annotations (; "...")
    for ln in raw_lines:
        m = _INLINE_QUOTED_STR_RE.search(ln)
        if m:
            sval = m.group(1).strip()
            if sval and sval not in found:
                found.append(sval)

    return found[:32]


def build_intra_function_cfg(
    disasm_lines: Sequence[str],
    extra_edges: Optional[Sequence[Tuple[int, int]]] = None,
) -> Tuple[List[Tuple[str, str, float]], str, str]:
    """Extract a multi-ISA intra-function basic-block CFG from WindowAnalyzer lines."""
    parsed_insns: List[Tuple[int, str, str]] = []
    for raw in disasm_lines:
        parsed = _parse_disasm_line(raw)
        if parsed is not None:
            parsed_insns.append(parsed)

    if not parsed_insns:
        return [], "bb_entry", "bb_exit"

    addr_set = {va for va, _, _ in parsed_insns}
    leaders = {parsed_insns[0][0]}
    for idx, (va, mnem, ops) in enumerate(parsed_insns):
        is_call, is_ret, _is_uncond, is_branch = _classify_cfg_insn(mnem, ops)
        if idx == 0 and is_call and mnem == "b" and ",rp" in ops.lower():
            for hm in _HEX_TARGET_RE.findall(ops.split(";", 1)[0]):
                tgt = int(hm, 16)
                if tgt in addr_set:
                    leaders.add(tgt)
        if is_branch or is_ret:
            if idx + 1 < len(parsed_insns):
                leaders.add(parsed_insns[idx + 1][0])
            if is_branch:
                for hm in _HEX_TARGET_RE.findall(ops.split(";", 1)[0]):
                    tgt = int(hm, 16)
                    if tgt in addr_set:
                        leaders.add(tgt)
    for src_va, dst_va in extra_edges or ():
        if dst_va in addr_set:
            leaders.add(dst_va)
        if src_va in addr_set:
            # Ensure instructions after an indirect dispatch start a fresh block if present
            for idx, (va, _, _) in enumerate(parsed_insns):
                if va == src_va and idx + 1 < len(parsed_insns):
                    leaders.add(parsed_insns[idx + 1][0])
                    break

    sorted_leaders = sorted(leaders)
    va_to_bb: Dict[int, str] = {}
    blocks: List[Tuple[str, List[Tuple[int, str, str]]]] = []
    cur_idx = 0
    for i, leader in enumerate(sorted_leaders):
        nxt_leader = sorted_leaders[i + 1] if i + 1 < len(sorted_leaders) else None
        bb_name = f"bb_{leader:x}"
        insns_in_bb: List[Tuple[int, str, str]] = []
        while cur_idx < len(parsed_insns):
            va, mnem, ops = parsed_insns[cur_idx]
            if nxt_leader is not None and va >= nxt_leader:
                break
            va_to_bb[va] = bb_name
            insns_in_bb.append((va, mnem, ops))
            cur_idx += 1
        if insns_in_bb:
            blocks.append((bb_name, insns_in_bb))

    edges: List[Tuple[str, str, float]] = []
    seen_edges: set[Tuple[str, str]] = set()

    def _add_edge(u: str, v: str) -> None:
        if (u, v) not in seen_edges:
            seen_edges.add((u, v))
            edges.append((u, v, 1.0))

    call_blocks: List[str] = []
    ret_blocks: set[str] = set()
    for bi, (bb_name, insns) in enumerate(blocks):
        if any(_classify_cfg_insn(mnem, ops)[0] for _, mnem, ops in insns):
            call_blocks.append(bb_name)
        _, last_mnem, last_ops = insns[-1]
        is_call, is_ret, is_uncond, is_branch = _classify_cfg_insn(last_mnem, last_ops)
        if is_ret:
            ret_blocks.add(bb_name)
        if bi == 0 and insns:
            _, first_mnem, first_ops = insns[0]
            if first_mnem == "b" and ",rp" in first_ops.lower():
                for hm in _HEX_TARGET_RE.findall(first_ops.split(";", 1)[0]):
                    tgt = int(hm, 16)
                    if tgt in va_to_bb and va_to_bb[tgt] != bb_name:
                        _add_edge(bb_name, va_to_bb[tgt])
        if is_branch:
            for hm in _HEX_TARGET_RE.findall(last_ops.split(";", 1)[0]):
                tgt = int(hm, 16)
                if tgt in va_to_bb:
                    _add_edge(bb_name, va_to_bb[tgt])
        if not is_ret and not is_uncond and bi + 1 < len(blocks):
            _add_edge(bb_name, blocks[bi + 1][0])

    for src_va, dst_va in extra_edges or ():
        if src_va in va_to_bb and dst_va in va_to_bb:
            _add_edge(va_to_bb[src_va], va_to_bb[dst_va])

    entry_bb = blocks[0][0]
    succ_map: Dict[str, List[str]] = {}
    for u, v, _w in edges:
        succ_map.setdefault(u, []).append(v)
    reachable: set[str] = {entry_bb}
    bfs_q: List[str] = [entry_bb]
    q_head = 0
    while q_head < len(bfs_q):
        cur_bb = bfs_q[q_head]
        q_head += 1
        for nxt_bb in succ_map.get(cur_bb, ()):
            if nxt_bb not in reachable:
                reachable.add(nxt_bb)
                bfs_q.append(nxt_bb)

    # Prefer a reachable non-entry sink block so multi-block CFGs never collapse to entry_bb == sink_bb.
    non_entry_reachable_calls = [b for b in call_blocks if b != entry_bb and b in reachable]
    non_entry_reachable_exits = [
        b for b, _ in blocks
        if b != entry_bb and b in reachable and (b in ret_blocks or not succ_map.get(b))
    ]
    non_entry_reachable = [b for b, _ in blocks if b != entry_bb and b in reachable]
    non_entry_calls = [b for b in call_blocks if b != entry_bb]

    if non_entry_reachable_calls:
        sink_bb = non_entry_reachable_calls[-1]
    elif non_entry_reachable_exits:
        sink_bb = non_entry_reachable_exits[-1]
    elif non_entry_reachable:
        sink_bb = non_entry_reachable[-1]
    elif non_entry_calls:
        sink_bb = non_entry_calls[-1]
    elif len(blocks) > 1:
        sink_bb = blocks[-1][0]
    else:
        sink_bb = entry_bb

    if not edges and len(blocks) == 1:
        _add_edge(entry_bb, sink_bb)
    return edges, entry_bb, sink_bb


def _run_shapiro_cfg_crux_bisection(
    cfg_edges: Sequence[Tuple[str, str, float]],
    entry_bb: str,
    sink_bb: str,
    retained_blocks: Sequence[str],
    pred_label: str,
    peer_label: str,
) -> Dict[str, Any]:
    """Use Shapiro Divide-and-Query O(log |V|) bisection to isolate the minimal diverging CFG crux block."""
    succ: Dict[str, List[str]] = {}
    all_nodes: List[str] = [entry_bb]
    for edge in cfg_edges:
        u, v = str(edge[0]), str(edge[1])
        if u not in all_nodes:
            all_nodes.append(u)
        if v not in all_nodes:
            all_nodes.append(v)
        if u != v and v not in succ.get(u, ()):
            succ.setdefault(u, []).append(v)

    visited: set[str] = set()

    def _build_tree(node_id: str) -> ComputationTreeNode:
        visited.add(node_id)
        children: List[ComputationTreeNode] = []
        for ch in succ.get(node_id, ()):
            if ch not in visited:
                children.append(_build_tree(ch))
        return ComputationTreeNode(node_id=node_id, claim=f"{pred_label}!={peer_label}@{node_id}", children=children)

    root = _build_tree(entry_bb)
    retained_set = set(retained_blocks) or {sink_bb}
    crux_focus = sink_bb if sink_bb in visited else (retained_blocks[-1] if retained_blocks else entry_bb)

    def _subtree_contains_crux(n: ComputationTreeNode) -> bool:
        if n.node_id == crux_focus:
            return True
        return any(_subtree_contains_crux(c) for c in n.children)

    faulty_bb, queries_used = shapiro_divide_and_query(
        root,
        oracle_is_valid=lambda n: (not _subtree_contains_crux(n)) and (n.node_id not in {crux_focus}),
    )
    total_blocks = max(len(visited), 1)
    return {
        "isolated_crux_block": faulty_bb,
        "queries_used": int(queries_used),
        "query_ceiling_log2": int(math.ceil(math.log2(max(total_blocks, 2)))),
        "total_cfg_blocks": total_blocks,
        "retained_crux_blocks": len(retained_set),
        "primary_label": pred_label,
        "peer_label": peer_label,
    }
def _extract_label_from_text(text: str, taxonomy: Sequence[str]) -> str:
    upper = str(text or "").upper()
    for lbl in taxonomy:
        if lbl in upper:
            return lbl
    return "AMBIGUOUS_STRIPPED"


def _pick_default_functions(ctx: Any, max_functions: int) -> List[int]:
    starts = getattr(ctx, "func_starts", None)
    if not starts:
        return [ctx.base_va] if getattr(ctx, "base_va", 0) else []
    total = len(starts)
    if total > 4000:
        stride = max(1, total // 4000)
        candidates = starts[::stride]
    else:
        candidates = starts
    scored: List[Tuple[int, int]] = []
    for va in candidates:
        nm = ""
        try:
            nm = ctx.name(va)
        except Exception:
            pass
        if is_cpp_boilerplate_symbol(nm):
            continue
        score = 0
        try:
            callees = ctx.callees_of(va)
            dom_c = [cname for _, cname in callees if cname and not is_cpp_boilerplate_symbol(cname)]
            score += min(len(dom_c), 20) * 3
            if not dom_c and callees:
                score += min(len(callees), 12)
        except Exception:
            pass
        try:
            strs = _extract_ctx_strings(ctx, va)
            score += min(len(strs), 12) * 4
        except Exception:
            pass
        if nm and not nm.startswith("0x"):
            score += 4
        scored.append((score, va))
    if not scored:
        return list(starts[: max(1, int(max_functions))])
    scored.sort(key=lambda pair: (-pair[0], pair[1]))
    chosen = [va for _, va in scored[: max(1, int(max_functions))]]
    return chosen


def triage_function(
    binary_path: str | Path,
    va: Optional[int] = None,
    *,
    config: Optional[ZoeReConfig] = None,
    ctx: Any = None,
    wa: Any = None,
) -> Dict[str, Any]:
    """Run the unified Zoe + Ablation static comprehension pipeline on one function."""
    from ablation.analyzers.binary_context import BinaryContext
    from ablation.analyzers.window_analyzer import WindowAnalyzer

    cfg = config or ZoeReConfig()
    bpath = str(binary_path)
    if ctx is None:
        ctx = BinaryContext.build(bpath)
    if wa is None:
        wa = WindowAnalyzer.from_path(bpath)

    if va is None:
        defaults = _pick_default_functions(ctx, 1)
        if not defaults:
            raise ValueError(f"No functions or entry VA discovered in {bpath}")
        target_va = defaults[0]
    else:
        target_va = int(va)

    func_name = ctx.name(target_va)
    raw_lines, extra_cfg_edges, cfg_disasm_meta = collect_function_disasm(
        wa, target_va, window=cfg.window, arch=ctx.arch
    )
    raw_disasm = "\n".join(raw_lines)

    fmt_enrich = _enrich_format_symbols(bpath, ctx.arch, target_va, cfg.window, raw_lines)
    if cfg_disasm_meta.get("trampolines_followed") or cfg_disasm_meta.get("jump_table"):
        fmt_enrich = dict(fmt_enrich)
        fmt_enrich["cfg_follow"] = cfg_disasm_meta
    if (not _is_meaningful_symbol(func_name)) and fmt_enrich.get("func_name"):
        func_name = str(fmt_enrich["func_name"])

    raw_callees: List[str] = []
    try:
        for cva, cname in ctx.callees_of(target_va):
            label = cname or ctx.name(cva)
            if label and label not in raw_callees:
                raw_callees.append(label)
    except Exception:
        pass
    for ename in fmt_enrich.get("callees") or ():
        if ename and ename not in raw_callees:
            raw_callees.append(str(ename))
    for ln in raw_lines:
        cm = _INLINE_CALL_ANNOT_RE.search(ln)
        if cm:
            cname = cm.group(1)
            if cname and cname not in raw_callees:
                raw_callees.append(cname)

    func_strings = _extract_ctx_strings(ctx, target_va, raw_lines, radius=256)

    domain_callees, suppressed_traces, suppressed_cpp = filter_re_noise_callees(raw_callees)
    if func_name and (func_name.startswith("_Z") or func_name.startswith("__Z")):
        dem = demangle_itanium_basic(func_name)
        if dem != func_name:
            func_name = dem
    domain_callees = [
        demangle_itanium_basic(c) if c.startswith(("_Z", "__Z")) else c
        for c in domain_callees
    ]
    meaningful_callees = [c for c in domain_callees if _is_meaningful_symbol(c)]
    semantic_anchors_count = (
        (1 if _is_meaningful_symbol(func_name) else 0)
        + len(meaningful_callees)
        + len(func_strings)
        + (1 if fmt_enrich.get("source_file") else 0)
    )
    sparse_evidence = semantic_anchors_count == 0
    func_imports = raw_callees if raw_callees else (list(ctx.plt.values())[:64] if len(ctx.func_starts) <= 1 else [])
    cellgemma = CellGemmaResidualAnalyzer().analyze_binary_context(
        callees=raw_callees,
        imports=func_imports[:64],
        strings=func_strings[:32],
        disasm=raw_disasm,
        suppress_enterprise_traces=True,
    )

    cfg_edges, entry_bb, sink_bb = build_intra_function_cfg(raw_lines, extra_edges=extra_cfg_edges)
    spine_ctx = {
        "func_addr": f"0x{target_va:x}",
        "disasm": raw_disasm,
        "cfg_edges": [(u, v) for u, v, _w in cfg_edges],
        "entry_block": entry_bb,
        "sink_block": sink_bb,
        "imports": domain_callees[:16],
        "callees": domain_callees[:16],
    }
    inverse_spine = preprocess_cfg_inverse_spine(spine_ctx)
    crux_res = edmonds_karp_crux_slice(spine_ctx)

    eliza_ctx = {
        "func_addr": f"0x{target_va:x}",
        "arch": ctx.arch,
        "func_name": func_name,
        "callees": domain_callees[:20],
        "strings": func_strings[:20],
        "imports": domain_callees[:20],
        "disasm": crux_res.compressed_disasm,
    }
    eliza_res = Gear1ElizaEngine().respond(
        f"Static analysis of {ctx.arch} function {func_name}",
        context=eliza_ctx,
    )
    residual_sinks = [t["token"] for t in cellgemma["signed_residual_tokens"][:8]]
    slice_text, raw_slice_est, compact_slice_est = build_residual_slice_packet(
        f"Classify static role of {Path(bpath).name}::{func_name} ({ctx.arch})",
        context=eliza_ctx,
        local_draft=str(eliza_res.get("text", ""))[:240],
        hypotheses=[("static_comprehension", float(cellgemma["phi4_residual_signal"]))],
        residual_sinks=residual_sinks,
        a_tau=int(cellgemma["autonomy_volume_A_S"]),
        phi4=float(cellgemma["phi4_residual_signal"]),
    )
    raw_chars = max(len(raw_disasm), 1)
    slice_chars = len(slice_text)
    reduction_pct = round(max(0.0, (1.0 - slice_chars / float(raw_chars)) * 100.0), 2) if raw_disasm else 0.0
    token_reduction_pct = round(
        max(0.0, (1.0 - float(compact_slice_est) / float(max(raw_slice_est, 1))) * 100.0),
        2,
    )

    council = route_sister_council(
        f"static reverse engineering {ctx.arch} {func_name} {' '.join(domain_callees[:6])}"
    )

    neural_verdict: Dict[str, Any] = {
        "mode": "OFFLINE_DETERMINISTIC",
        "qwen_online": False,
        "ollama_online": False,
        "action": "OFFLINE_GEAR1_COMMIT",
        "predicted_label": None,
        "peer_label": None,
        "whitebox_gate": None,
        "bpe_alignment": None,
        "cross_family_dk": None,
        "semantic_anchors_count": semantic_anchors_count,
        "sparse_evidence": sparse_evidence,
        "sparse_evidence_guard_triggered": False,
        "position_bias_detected": False,
        "permutation_label": None,
        "clone_amplification_warning": False,
        "shapiro_crux_bisection": None,
    }

    if not cfg.offline:
        def _build_triage_prompt(tax: Sequence[str]) -> str:
            labels_csv = ", ".join(tax)
            src_line = (
                f"Debug source: {fmt_enrich['source_file']} | {fmt_enrich['signature']}\n"
                if fmt_enrich.get("source_file")
                else ""
            )
            mod_line = (
                f"Imported modules: {', '.join(fmt_enrich['modules'][:8])}\n"
                if fmt_enrich.get("modules")
                else ""
            )
            pos_res_tokens = [
                t["token"]
                for t in cellgemma["signed_residual_tokens"]
                if isinstance(t, Mapping) and t.get("sign") == "+"
            ][:6]
            return (
                f"Classify this {ctx.arch} function into EXACTLY ONE label from [{labels_csv}]. "
                f"If no named callees, strings, or symbol hints exist, reply AMBIGUOUS_STRIPPED. "
                f"Reply with the label ONLY.\n"
                f"Function: {func_name} @ 0x{target_va:x}\n"
                f"{src_line}{mod_line}"
                f"Domain callees: {', '.join(domain_callees[:12]) or '(none)'}\n"
                f"Suppressed trace callees: {len(suppressed_traces)}\n"
                f"Strings: {', '.join(repr(s[:64]) for s in func_strings[:8]) or '(none)'}\n"
                f"Residual tokens: {pos_res_tokens}\n"
                f"Crux blocks: {len(crux_res.retained_blocks)}/{len(crux_res.retained_blocks) + len(crux_res.pruned_blocks)}"
            )

        compact_prompt = _build_triage_prompt(cfg.taxonomy)
        qwen_resp = _http_post_json(
            cfg.qwen_url,
            {
                "model": cfg.qwen_model,
                "messages": [
                    {"role": "system", "content": "Output only one canonical label from the list."},
                    {"role": "user", "content": compact_prompt},
                ],
                "temperature": 0.0,
                "max_tokens": 12,
                "logprobs": True,
                "top_logprobs": cfg.top_k,
                "chat_template_kwargs": {"enable_thinking": False},
            },
            timeout_s=cfg.timeout_s,
        )
        if qwen_resp and qwen_resp.get("choices"):
            choice = qwen_resp["choices"][0]
            msg_text = str(choice.get("message", {}).get("content", "")).strip()
            pred_label = _extract_label_from_text(msg_text, cfg.taxonomy)
            lp_content = (choice.get("logprobs") or {}).get("content") or []
            bpe_dist = aggregate_bpe_label_distribution(
                lp_content,
                cfg.taxonomy,
                predicted_label=pred_label,
            )
            gate = evaluate_whitebox_gate(
                lp_content,
                config=WhiteBoxGateConfig(
                    top_k=cfg.top_k,
                    tau=cfg.tau,
                    phi4_threshold=cfg.phi4_threshold,
                    d_k_threshold=cfg.dk_threshold,
                ),
                context={
                    "func_addr": f"0x{target_va:x}",
                    "disasm": raw_disasm,
                    "cfg_edges": cfg_edges,
                    "entry_block": entry_bb,
                    "sink_block": sink_bb,
                    "imports": domain_callees[:16],
                },
                quotient_formatting=True,
                taxonomy_labels=cfg.taxonomy,
                predicted_label=pred_label,
            )
            neural_verdict.update(
                {
                    "mode": "LIVE_LOOPBACK_WHITEBOX",
                    "qwen_online": True,
                    "predicted_label": pred_label,
                    "raw_qwen_text": msg_text,
                    "whitebox_gate": gate.to_dict(),
                    "bpe_alignment": bpe_dist,
                    "action": gate.action,
                }
            )

            active_peer_model = cfg.ollama_model
            if cfg.auto_select_peer:
                try:
                    parsed_ol = urlparse(cfg.ollama_url)
                    tags_url = f"{parsed_ol.scheme}://{parsed_ol.netloc}/api/tags"
                    if _is_loopback_url(tags_url):
                        with urllib.request.urlopen(tags_url, timeout=1.5) as tr:
                            tdata = json.loads(tr.read().decode("utf-8", errors="replace"))
                        installed_ol = [
                            str(item.get("name"))
                            for item in (tdata.get("models") or [])
                            if isinstance(item, dict) and item.get("name")
                        ]
                        from .model_constellation import select_model_for_role

                        active_peer_model = select_model_for_role(
                            cfg.peer_role,
                            installed_ol,
                            exclude_vendor="Alibaba",
                            max_active_b=cfg.peer_max_active_b,
                            max_total_b=cfg.peer_max_total_b,
                            default_tag=cfg.ollama_model,
                        )
                except Exception:
                    active_peer_model = cfg.ollama_model

            ollama_resp = _http_post_json(
                cfg.ollama_url,
                {
                    "model": active_peer_model,
                    "messages": [
                        {"role": "system", "content": "Output only one canonical label from the list."},
                        {"role": "user", "content": compact_prompt},
                    ],
                    "stream": False,
                    "think": False,
                    "keep_alive": cfg.ollama_keep_alive,
                    "options": {"temperature": 0.0, "num_predict": 16},
                },
                timeout_s=cfg.timeout_s,
            )
            neural_verdict["peer_model"] = active_peer_model
            qwen_fam = normalize_backbone_family(cfg.qwen_model)
            peer_fam = normalize_backbone_family(active_peer_model)
            same_backbone_clone = bool(qwen_fam != "unknown" and qwen_fam == peer_fam)
            neural_verdict["primary_backbone_family"] = qwen_fam
            neural_verdict["peer_backbone_family"] = peer_fam
            if same_backbone_clone:
                neural_verdict["clone_amplification_warning"] = True
                neural_verdict["clone_amplification_delta"] = round(
                    theorem4_clone_amplification_delta(float(bpe_dist.get("top_prob", 0.5)), n_clones=3),
                    6,
                )

            if ollama_resp and isinstance(ollama_resp.get("message"), Mapping):
                peer_text = str(ollama_resp["message"].get("content", "")).strip()
                peer_label = _extract_label_from_text(peer_text, cfg.taxonomy)
                cf_dk = cross_family_label_divergence(
                    bpe_dist["label_probs"],
                    peer_label,
                    labels=cfg.taxonomy,
                )
                neural_verdict["ollama_online"] = True
                neural_verdict["peer_label"] = peer_label
                neural_verdict["cross_family_dk"] = cf_dk
                if not cf_dk["agree"]:
                    neural_verdict["shapiro_crux_bisection"] = _run_shapiro_cfg_crux_bisection(
                        cfg_edges,
                        entry_bb,
                        sink_bb,
                        crux_res.retained_blocks,
                        pred_label,
                        peer_label,
                    )
                if same_backbone_clone:
                    # Paper #40 Theorem 4: refuse unverified homogeneous clone consensus
                    neural_verdict["action"] = "ESCALATE_CRUX"
                elif gate.commit_local_zero_cost and cf_dk["agree"] and cf_dk["d_k"] <= cfg.dk_threshold:
                    neural_verdict["action"] = "LOCAL_COMMIT"
                else:
                    neural_verdict["action"] = "ESCALATE_CRUX"
            elif same_backbone_clone:
                neural_verdict["action"] = "ESCALATE_CRUX"

            # Gap #4 Guard A: Sparse-evidence abstention (refuse blind non-ambiguous local commit)
            if (
                cfg.sparse_evidence_guard
                and sparse_evidence
                and neural_verdict["action"] == "LOCAL_COMMIT"
                and pred_label != "AMBIGUOUS_STRIPPED"
            ):
                neural_verdict["sparse_evidence_guard_triggered"] = True
                neural_verdict["action"] = "ESCALATE_CRUX"

            # Gap #4 Guard B: Label-permutation invariance check on index-0 predictions
            if (
                cfg.permutation_guard
                and len(cfg.taxonomy) >= 4
                and pred_label == cfg.taxonomy[0]
                and neural_verdict["action"] == "LOCAL_COMMIT"
            ):
                shift = len(cfg.taxonomy) // 2
                rotated_tax = tuple(cfg.taxonomy[shift:]) + tuple(cfg.taxonomy[:shift])
                perm_prompt = _build_triage_prompt(rotated_tax)
                perm_resp = _http_post_json(
                    cfg.qwen_url,
                    {
                        "model": cfg.qwen_model,
                        "messages": [
                            {"role": "system", "content": "Output only one canonical label from the list."},
                            {"role": "user", "content": perm_prompt},
                        ],
                        "temperature": 0.0,
                        "max_tokens": 12,
                        "chat_template_kwargs": {"enable_thinking": False},
                    },
                    timeout_s=cfg.timeout_s,
                )
                if perm_resp and perm_resp.get("choices"):
                    perm_text = str(perm_resp["choices"][0].get("message", {}).get("content", "")).strip()
                    perm_label = _extract_label_from_text(perm_text, cfg.taxonomy)
                    neural_verdict["permutation_label"] = perm_label
                    if perm_label != pred_label:
                        neural_verdict["position_bias_detected"] = True
                        neural_verdict["action"] = "ESCALATE_CRUX"

    chain = MerkleReceiptChain()
    receipt = chain.append(
        "zoe_re_triage",
        {
            "binary": Path(bpath).name,
            "sha256": ctx.sha256,
            "arch": ctx.arch,
            "va": f"0x{target_va:x}",
            "func_name": func_name,
            "action": neural_verdict["action"],
            "predicted_label": neural_verdict["predicted_label"],
            "phi4_residual": cellgemma["phi4_residual_signal"],
        },
    )

    return {
        "contract": ZOE_RE_PIPELINE_CONTRACT,
        "binary": bpath,
        "binary_name": Path(bpath).name,
        "sha256": ctx.sha256,
        "arch": ctx.arch,
        "va": f"0x{target_va:x}",
        "func_name": func_name,
        "disasm_line_count": len(raw_lines),
        "raw_disasm_chars": len(raw_disasm),
        "slice_chars": slice_chars,
        "slice_reduction_pct": reduction_pct,
        "slice_token_reduction_pct": token_reduction_pct,
        "domain_callees": domain_callees,
        "suppressed_trace_callees": suppressed_traces,
        "suppressed_cpp_boilerplate_callees": suppressed_cpp,
        "format_enrichment": fmt_enrich,
        "strings_sample": func_strings[:16],
        "cellgemma_residual": cellgemma,
        "crux_slice": asdict(crux_res),
        "inverse_spine": inverse_spine,
        "gear1_eliza": eliza_res,
        "sister_council": council,
        "neural_verdict": neural_verdict,
        "merkle_receipt": receipt,
        "constitutional": constitutional_flags(cloud_tokens_used=0),
    }


def triage_binary(
    binary_path: str | Path,
    vas: Optional[Sequence[int]] = None,
    *,
    max_functions: int = 3,
    config: Optional[ZoeReConfig] = None,
) -> Dict[str, Any]:
    """Run the Zoe + Ablation pipeline across one or more functions in a binary."""
    from ablation.analyzers.binary_context import BinaryContext
    from ablation.analyzers.window_analyzer import WindowAnalyzer

    cfg = config or ZoeReConfig()
    bpath = str(binary_path)
    ctx = BinaryContext.build(bpath)
    wa = WindowAnalyzer.from_path(bpath)

    target_vas = [int(v) for v in vas] if vas else _pick_default_functions(ctx, max_functions)
    results = [triage_function(bpath, va=v, config=cfg, ctx=ctx, wa=wa) for v in target_vas]

    chain = MerkleReceiptChain()
    for item in results:
        chain.append("zoe_re_function", item["merkle_receipt"])

    local_commits = sum(
        1 for item in results if item["neural_verdict"]["action"] in ("LOCAL_COMMIT", "COMMIT_LOCAL_ZERO_COST")
    )
    escalations = sum(
        1 for item in results if "ESCALATE" in str(item["neural_verdict"]["action"])
    )
    return {
        "contract": ZOE_RE_PIPELINE_CONTRACT,
        "binary": bpath,
        "binary_name": Path(bpath).name,
        "sha256": ctx.sha256,
        "arch": ctx.arch,
        "func_starts_total": len(ctx.func_starts),
        "call_edges_total": len(ctx.call_edges),
        "analyzed_count": len(results),
        "local_commit_count": local_commits,
        "escalate_count": escalations,
        "merkle_root": chain.head,
        "results": results,
        "constitutional": constitutional_flags(cloud_tokens_used=0),
    }


__all__ = [
    "DEFAULT_RE_TAXONOMY",
    "ZOE_RE_PIPELINE_CONTRACT",
    "ZoeReConfig",
    "build_intra_function_cfg",
    "triage_binary",
    "triage_function",
]
