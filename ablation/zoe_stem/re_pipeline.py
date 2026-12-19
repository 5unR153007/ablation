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
from pathlib import Path
import re
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple
from urllib.parse import urlparse
import urllib.request

from .cellgemma_re import (
    CellGemmaResidualAnalyzer,
    filter_enterprise_trace_callees,
)
from .eliza_gear1 import Gear1ElizaEngine
from .partition_wrapper import build_residual_slice_packet
from .router import ALLOWED_LOOPBACK_HOSTS, constitutional_flags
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
)
_CALL_MNEMONICS = frozenset({
    "call", "callq", "bl", "blx", "blr", "jal", "jalr", "bal",
    "bsr", "jsr", "bas", "basr", "bras", "brasl", "ble",
})
_RET_MNEMONICS = frozenset({
    "ret", "retq", "retn", "bx", "blr", "jr", "rts", "retl", "restore",
})
_M88K_RET_REG_RE = re.compile(r"\br1\b")
_ANONYMOUS_SYM_RE = re.compile(r"^(?:0x[0-9a-fA-F]+|sub_[0-9a-fA-F]+|ord_\d+|_[a-z0-9]+_entry)$")
_FORMAT_ENRICH_CACHE: Dict[Tuple[str, str], Dict[str, Any]] = {}


def _classify_cfg_insn(mnem: str, ops: str) -> Tuple[bool, bool, bool, bool]:
    """Classify a multi-ISA disassembled instruction into (is_call, is_ret, is_uncond, is_branch).

    Handles PA-RISC `b ,l <va>,rp` calls (preserving post-call fallthrough edges),
    PA-RISC `bv`/`be` returns via `rp`, and Motorola m88k `.n` delay-slot variants
    (`bsr.n`, `jsr.n`, `br.n`, `bb0.n`, `bb1.n`, `bcnd.n`, `jmp.n r1`).
    """
    m = mnem.lower().rstrip(".")
    base = m[:-2] if m.endswith(".n") else m
    clean_ops = ops.split(";", 1)[0].strip().lower()

    is_parisc_call = (
        (base == "b" and (clean_ops.startswith(",l") or ",rp" in clean_ops) and not clean_ops.endswith(",r0"))
        or (base in ("bl", "ble", "bve") and ",r0" not in clean_ops)
    )
    is_call = is_parisc_call or (base in _CALL_MNEMONICS)
    is_parisc_ret = base in ("bv", "be") and ("(rp)" in clean_ops or ",rp)" in clean_ops)
    is_m88k_ret = base == "jmp" and _M88K_RET_REG_RE.search(clean_ops) is not None
    is_ret = (not is_call) and (base in _RET_MNEMONICS or is_parisc_ret or is_m88k_ret)
    is_uncond = (not is_call) and (not is_ret) and (base in ("jmp", "b", "ba", "bra", "j", "br"))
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


def build_intra_function_cfg(
    disasm_lines: Sequence[str],
) -> Tuple[List[Tuple[str, str, float]], str, str]:
    """Extract a multi-ISA intra-function basic-block CFG from WindowAnalyzer lines."""
    parsed_insns: List[Tuple[int, str, str]] = []
    for raw in disasm_lines:
        m = _ADDR_RE.match(raw)
        if not m:
            continue
        va = int(m.group(1), 16)
        rest = raw[m.end():].strip()
        if not rest:
            continue
        parts = rest.split(None, 1)
        mnem = parts[0].lower().rstrip(".")
        ops = parts[1] if len(parts) > 1 else ""
        parsed_insns.append((va, mnem, ops))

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
    call_blocks: List[str] = []
    for bi, (bb_name, insns) in enumerate(blocks):
        if any(_classify_cfg_insn(mnem, ops)[0] for _, mnem, ops in insns):
            call_blocks.append(bb_name)
        _, last_mnem, last_ops = insns[-1]
        is_call, is_ret, is_uncond, is_branch = _classify_cfg_insn(last_mnem, last_ops)
        if bi == 0 and insns:
            _, first_mnem, first_ops = insns[0]
            if first_mnem == "b" and ",rp" in first_ops.lower():
                for hm in _HEX_TARGET_RE.findall(first_ops.split(";", 1)[0]):
                    tgt = int(hm, 16)
                    if tgt in va_to_bb and va_to_bb[tgt] != bb_name:
                        edges.append((bb_name, va_to_bb[tgt], 1.0))
        if is_branch:
            for hm in _HEX_TARGET_RE.findall(last_ops.split(";", 1)[0]):
                tgt = int(hm, 16)
                if tgt in va_to_bb:
                    edges.append((bb_name, va_to_bb[tgt], 1.0))
        if not is_ret and not is_uncond and bi + 1 < len(blocks):
            edges.append((bb_name, blocks[bi + 1][0], 1.0))

    entry_bb = blocks[0][0]
    sink_bb = call_blocks[-1] if call_blocks else blocks[-1][0]
    if not edges and len(blocks) == 1:
        edges.append((entry_bb, sink_bb, 1.0))
    return edges, entry_bb, sink_bb


def _extract_label_from_text(text: str, taxonomy: Sequence[str]) -> str:
    upper = str(text or "").upper()
    for lbl in taxonomy:
        if lbl in upper:
            return lbl
    return "AMBIGUOUS_STRIPPED"


def _pick_default_functions(ctx: Any, max_functions: int) -> List[int]:
    if not getattr(ctx, "func_starts", None):
        return [ctx.base_va] if getattr(ctx, "base_va", 0) else []
    scored: List[Tuple[int, int]] = []
    for va in ctx.func_starts[:2000]:
        score = 0
        try:
            callees = ctx.callees_of(va)
            score += min(len(callees), 20) * 3
        except Exception:
            pass
        try:
            strs = ctx.strings_for_func(va)
            score += min(len(strs), 10) * 2
        except Exception:
            pass
        nm = ""
        try:
            nm = ctx.name(va)
        except Exception:
            pass
        if nm and not nm.startswith("0x"):
            score += 4
        scored.append((score, va))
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
    raw_lines = wa.dump(target_va, window=cfg.window, align_back=0)
    raw_disasm = "\n".join(raw_lines)

    fmt_enrich = _enrich_format_symbols(bpath, ctx.arch, target_va, cfg.window, raw_lines)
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

    func_strings: List[str] = []
    try:
        for _, sval in ctx.strings_for_func(target_va):
            if sval and sval not in func_strings:
                func_strings.append(sval)
    except Exception:
        pass
    if not func_strings:
        try:
            for sval in ctx.strings_near(target_va, window=256):
                if sval and sval not in func_strings:
                    func_strings.append(sval)
        except Exception:
            pass

    domain_callees, suppressed_traces = filter_enterprise_trace_callees(raw_callees)
    meaningful_callees = [c for c in domain_callees if _is_meaningful_symbol(c)]
    semantic_anchors_count = (
        (1 if _is_meaningful_symbol(func_name) else 0)
        + len(meaningful_callees)
        + len(func_strings)
        + (1 if fmt_enrich.get("source_file") else 0)
    )
    sparse_evidence = semantic_anchors_count == 0
    cellgemma = CellGemmaResidualAnalyzer().analyze_binary_context(
        callees=raw_callees,
        imports=list(ctx.plt.values())[:64],
        strings=func_strings[:32],
        disasm=raw_disasm,
        suppress_enterprise_traces=True,
    )

    cfg_edges, entry_bb, sink_bb = build_intra_function_cfg(raw_lines)
    crux_res = edmonds_karp_crux_slice(
        {
            "func_addr": f"0x{target_va:x}",
            "disasm": raw_disasm,
            "cfg_edges": cfg_edges,
            "entry_block": entry_bb,
            "sink_block": sink_bb,
            "imports": domain_callees[:16],
        }
    )

    eliza_ctx = {
        "arch": ctx.arch,
        "func_name": func_name,
        "callees": domain_callees[:20],
        "strings": func_strings[:20],
        "imports": list(ctx.plt.values())[:20],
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
        local_draft=str(eliza_res.get("response", ""))[:240],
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
            return (
                f"Classify this {ctx.arch} function into EXACTLY ONE label from [{labels_csv}]. "
                f"If no named callees, strings, or symbol hints exist, reply AMBIGUOUS_STRIPPED. "
                f"Reply with the label ONLY.\n"
                f"Function: {func_name} @ 0x{target_va:x}\n"
                f"{src_line}{mod_line}"
                f"Domain callees: {', '.join(domain_callees[:12]) or '(none)'}\n"
                f"Suppressed trace callees: {len(suppressed_traces)}\n"
                f"Strings: {', '.join(repr(s[:64]) for s in func_strings[:8]) or '(none)'}\n"
                f"Residual tokens: {[t['token'] for t in cellgemma['signed_residual_tokens'][:6]]}\n"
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
            )
            bpe_dist = aggregate_bpe_label_distribution(
                lp_content,
                cfg.taxonomy,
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

            ollama_resp = _http_post_json(
                cfg.ollama_url,
                {
                    "model": cfg.ollama_model,
                    "messages": [
                        {"role": "system", "content": "Output only one canonical label from the list."},
                        {"role": "user", "content": compact_prompt},
                    ],
                    "stream": False,
                    "think": False,
                    "options": {"temperature": 0.0, "num_predict": 16},
                },
                timeout_s=cfg.timeout_s,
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
                if gate.commit_local_zero_cost and cf_dk["agree"] and cf_dk["d_k"] <= cfg.dk_threshold:
                    neural_verdict["action"] = "LOCAL_COMMIT"
                else:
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
        "format_enrichment": fmt_enrich,
        "strings_sample": func_strings[:16],
        "cellgemma_residual": cellgemma,
        "crux_slice": asdict(crux_res),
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
