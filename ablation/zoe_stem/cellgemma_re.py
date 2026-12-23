"""CellGemma + Bio-Binary Super Reverse Engineering Engine for Ablation x Zoe.

Unifies Theorems 18, 19, and 20 directly into Ablation's reverse-engineering core:
  1. CFGMinCutDominatorEngine (Theorem 18):
     Iterative Cooper-Harvey-Kennedy dominator sets + exact Edmonds-Karp max-flow /
     min-cut isolating minimal security chokepoints, multi-branch bypass paths, and
     dead security checks in control-flow and call graphs.
  2. CellGemmaResidualAnalyzer (Theorem 18):
     Stage-0 runtime/libc/RTOS mean-shift boilerplate subtraction (`mean_delta_runtime`),
     converting raw binary primitives into signed residual vulnerability tokens
     (`+UNAUTH_MMIO_SINK`, `-HMAC_TAG_CHECK`, `-NONCE_REPLAY_GUARD`, `+STACK_COPY_SINK`)
     scored with Nicholas Michael Kloster quartic spectral concentration Phi_4(p)
     and Autonomy A(S).
  3. TemporalSequenceCascade (Theorems 19-20):
     Exponentially decayed call-trace sequence memory with quiescent bias `-b` and
     target cosine specificity for multi-step taint and protocol state analysis.
  4. BehavioralShiftIndex:
     Zero-keyword semantic binary behavior matching via cosine similarity over signed
     residual shift vectors (matches stripped functions without symbol names).

Zero heavy ML dependencies required (pure Python + stdlib math); 0 cloud tokens.
"""

from __future__ import annotations

from collections import deque
import math
import re
from typing import Any, Dict, Iterable, List, Mapping, Sequence, Set, Tuple

from .router import constitutional_flags

CELLGEMMA_RE_CONTRACT: str = "ablation-cellgemma-super-re/v1"

# Stage-0 baseline frequencies of standard libc/CRT/RTOS boilerplate primitives
# subtracted before scoring true security-relevant residual tokens.
DEFAULT_RUNTIME_BASELINE: Dict[str, float] = {
    "CRT_PROLOGUE": 0.92,
    "CRT_EPILOGUE": 0.92,
    "STACK_CANARY_INIT": 0.78,
    "LIBC_MEMSET_ZERO": 0.70,
    "LIBC_STRLEN": 0.68,
    "LOG_PRINT_INFO": 0.62,
    "HEAP_ALLOC_GUARDED": 0.55,
    "MUTEX_LOCK_UNLOCK": 0.50,
    "HMAC_TAG_CHECK": 0.65,
    "NONCE_REPLAY_GUARD": 0.60,
    "BOUNDS_LENGTH_CHECK": 0.72,
    "AUTH_SESSION_CHECK": 0.64,
    "UNAUTH_MMIO_SINK": 0.02,
    "STACK_COPY_SINK": 0.05,
    "FORMAT_STRING_SINK": 0.03,
    "CMD_EXEC_SINK": 0.02,
    "UNBOUNDED_DMA_WRITE": 0.01,
    "HARDCODED_KEY_MATERIAL": 0.02,
    "DESERIALIZE_UNTRUSTED": 0.03,
    "IOCTL_RAW_POINTER": 0.02,
}

# Enterprise middleware tracing/logging wrapper substrings collapsed into Stage-0
# LOG_PRINT_INFO boilerplate so call graphs keep domain semantics dominant.
ENTERPRISE_TRACE_SYMBOLS: Tuple[str, ...] = (
    "cmnlogfunc",
    "trace_preloadformatwithparentandtype",
    "trace_output_v2",
    "trace_init",
    "trace_close",
    "trace_message",
    "trace_write",
    "outputdebugstring",
    "__0froutputdebugstringpcc",
    "write_output_msg",
    "log_error",
    "log_debug",
    "log_trace",
    "udt_err_printf",
    "dbgprintf",
)


# Compiler / C++ STL / CRT boilerplate markers excluded from candidate ranking
# and separated from domain callees on large stripped C++ binaries.
CPP_RUNTIME_BOILERPLATE_MARKERS: Tuple[str, ...] = (
    "_znst",
    "_znkst",
    "_zst",
    "_zn9__gnu_cxx",
    "_znwm",
    "_znam",
    "_zdlpv",
    "_zdapv",
    "__cxa_",
    "_unwind_",
    "__gxx_personality",
    "__stack_chk_fail",
    "__libc_",
    "frame_dummy",
    "register_tm_clones",
    "deregister_tm_clones",
    "__do_global_",
    "__security_check_cookie",
    "_guard_dispatch_icall",
    "__std_terminate",
    "std::basic_string",
    "std::__1::basic_string",
    "std::ctype",
    "operator new",
    "operator delete",
)


def is_cpp_boilerplate_symbol(name: str) -> bool:
    """Return True when a symbol is C++ STL / runtime / CRT boilerplate."""
    raw = str(name or "").strip()
    if not raw:
        return False
    low = raw.lower()
    if low.startswith(("??0", "??1", "??2", "??3", "??_")):
        return True
    return any(low.startswith(m) or m in low for m in CPP_RUNTIME_BOILERPLATE_MARKERS)


def demangle_itanium_basic(name: str) -> str:
    """Pure-stdlib basic Itanium C++ demangler (_ZN3Pan7Service4InitEv -> Pan::Service::Init, _Z13foo_barv -> foo_bar)."""
    s = str(name or "").strip()
    if s.startswith("__Z"):
        s = s[1:]
    if not s.startswith("_Z"):
        return name
    n = len(s)
    # Top-level function: _Z<len><ident>...
    if n > 2 and s[2].isdigit():
        j = 2
        while j < n and s[j].isdigit():
            j += 1
        length = int(s[2:j])
        if 0 < length <= n - j:
            return s[j : j + length]
        return name
    if not s.startswith("_ZN") and not s.startswith("_ZNK"):
        return name
    pos = 4 if s.startswith("_ZNK") else 3
    parts: List[str] = []
    while pos < n and s[pos] != "E":
        if s[pos] == "S" and pos + 1 < n and s[pos + 1] == "t":
            parts.append("std")
            pos += 2
            continue
        if s[pos].isdigit():
            j = pos
            while j < n and s[j].isdigit():
                j += 1
            length = int(s[pos:j])
            if length <= 0 or j + length > n:
                break
            parts.append(s[j : j + length])
            pos = j + length
            continue
        break
    return "::".join(parts) if len(parts) >= 2 else (parts[0] if parts else name)


def is_enterprise_trace_symbol(name: str) -> bool:
    """Return True when a symbol name matches a known enterprise trace/log wrapper."""
    low = str(name or "").strip().lower()
    if not low:
        return False
    return any(marker in low for marker in ENTERPRISE_TRACE_SYMBOLS)


def filter_enterprise_trace_callees(
    callees: Sequence[str],
) -> Tuple[List[str], List[str]]:
    """Split callees into (domain_callees, suppressed_trace_callees)."""
    domain: List[str] = []
    suppressed: List[str] = []
    for raw in callees:
        sym = str(raw)
        if is_enterprise_trace_symbol(sym):
            suppressed.append(sym)
        else:
            domain.append(sym)
    return domain, suppressed


def filter_re_noise_callees(
    callees: Sequence[str],
) -> Tuple[List[str], List[str], List[str]]:
    """Split callees into (domain_callees, suppressed_trace_callees, suppressed_cpp_boilerplate)."""
    domain: List[str] = []
    traces: List[str] = []
    boilerplate: List[str] = []
    for raw in callees:
        sym = str(raw)
        if is_enterprise_trace_symbol(sym):
            traces.append(sym)
        elif is_cpp_boilerplate_symbol(sym):
            boilerplate.append(sym)
        else:
            domain.append(sym)
    return domain, traces, boilerplate


_SYMBOL_TO_PRIMITIVE: Tuple[Tuple[Tuple[str, ...], str, float], ...] = (
    (("strcpy", "strcat", "sprintf", "vsprintf", "gets", "memcpy", "bcopy"), "STACK_COPY_SINK", 0.92),
    (("system", "popen", "execve", "execl", "execvp", "shellexecute", "createprocess"), "CMD_EXEC_SINK", 0.96),
    (("printf", "fprintf", "sprintf", "vsprintf", "syslog", "vprintf", "snprintf"), "FORMAT_STRING_SINK", 0.78),
    (("mmio", "ioremap", "writel", "outb", "devmem", "mmap"), "UNAUTH_MMIO_SINK", 0.88),
    (("ioctl", "deviceiocontrol", "irp_mj_device_control", "probeforread"), "IOCTL_RAW_POINTER", 0.86),
    (("dma_map", "dma_alloc", "scatterlist"), "UNBOUNDED_DMA_WRITE", 0.84),
    (("hmac", "evp_digestverify", "crypto_verify", "consttime_memequal"), "HMAC_TAG_CHECK", 0.85),
    (("nonce", "replay", "seq_num", "anti_replay", "monotonic"), "NONCE_REPLAY_GUARD", 0.82),
    (("strnlen", "strlcpy", "memcpy_s", "bounds", "max_len"), "BOUNDS_LENGTH_CHECK", 0.84),
    (("auth", "verify_token", "check_session", "require_role", "pam_"), "AUTH_SESSION_CHECK", 0.84),
    (("aes_key", "private_key", "hardcoded", "secret_key", "rsa_key"), "HARDCODED_KEY_MATERIAL", 0.88),
    (("pickle", "marshal", "unserialize", "readobject", "yaml_load"), "DESERIALIZE_UNTRUSTED", 0.86),
    (("memset", "bzero"), "LIBC_MEMSET_ZERO", 0.72),
    (("strlen",), "LIBC_STRLEN", 0.70),
    (("__stack_chk_fail", "__stack_chk_guard", "__security_check_cookie"), "STACK_CANARY_INIT", 0.80),
    (("pthread_mutex", "spin_lock", "mutex_lock"), "MUTEX_LOCK_UNLOCK", 0.54),
    (ENTERPRISE_TRACE_SYMBOLS, "LOG_PRINT_INFO", 0.68),
)


def quartic_spectral_concentration(weights: Sequence[float]) -> float:
    """Compute Kloster quartic spectral moment Phi_4(p) = (sum p_i^4)^(1/4) over normalized mass."""
    pos = [max(0.0, float(x)) for x in weights if float(x) > 0.0]
    total = sum(pos)
    if total <= 0.0:
        return 0.0
    probs = [x / total for x in pos]
    return sum(p ** 4 for p in probs) ** 0.25


def autonomy_volume(probabilities: Sequence[float], tau: float = 0.05) -> int:
    """Compute Nicholas Michael Kloster Autonomy A(S) = vol({a | P(a | h_T(S)) > tau})."""
    return sum(1 for p in probabilities if float(p) > tau)


class CFGMinCutDominatorEngine:
    """Exact iterative dominator trees + Edmonds-Karp min-cut on binary CFGs / call graphs."""

    @staticmethod
    def compute_dominators(entry_node: str, edges: Sequence[Tuple[str, str]]) -> Dict[str, Set[str]]:
        nodes: Set[str] = {entry_node}
        preds: Dict[str, List[str]] = {}
        succs: Dict[str, List[str]] = {}
        for u, v in edges:
            nodes.add(u)
            nodes.add(v)
            succs.setdefault(u, []).append(v)
            preds.setdefault(v, []).append(u)

        # Nielson (1999) Table C.1 DFSF rPostorder traversal over reachable subgraph
        # guarantees <= d(G) + 2 passes (1 pass on DAGs) instead of lexicographic order.
        visited: Set[str] = set()
        postorder: List[str] = []
        dfs_stack: List[Tuple[str, int]] = [(entry_node, 0)]
        visited.add(entry_node)
        while dfs_stack:
            cur, idx = dfs_stack[-1]
            nxt_list = succs.get(cur, ())
            if idx < len(nxt_list):
                dfs_stack[-1] = (cur, idx + 1)
                nxt = nxt_list[idx]
                if nxt not in visited:
                    visited.add(nxt)
                    dfs_stack.append((nxt, 0))
            else:
                dfs_stack.pop()
                postorder.append(cur)
        rpo_order = list(reversed(postorder))
        reachable = set(rpo_order)

        dom: Dict[str, Set[str]] = {
            n: ({entry_node} if n == entry_node else set(reachable))
            for n in reachable
        }
        changed = True
        while changed:
            changed = False
            for n in rpo_order:
                if n == entry_node:
                    continue
                p_list = [p for p in preds.get(n, ()) if p in reachable]
                if not p_list:
                    continue
                new_dom = set.intersection(*(dom[p] for p in p_list)) | {n}
                if new_dom != dom[n]:
                    dom[n] = new_dom
                    changed = True
        return dom

    @staticmethod
    def edmonds_karp_min_cut(
        source: str,
        sink: str,
        capacities: Sequence[Tuple[str, str, float]],
    ) -> Dict[str, Any]:
        """Isolate exact minimal edge cut separating untrusted source from dangerous sink."""
        if not source or not sink or source == sink:
            return {
                "source": source,
                "sink": sink,
                "max_flow": 0.0,
                "min_cut_edges": [],
                "source_partition": [source] if source else [],
                "degenerate": True,
            }

        adj: Dict[str, Dict[str, float]] = {}
        for u, v, cap in capacities:
            adj.setdefault(u, {})
            adj.setdefault(v, {})
            adj[u][v] = adj[u].get(v, 0.0) + max(0.0, float(cap))
            adj[v].setdefault(u, 0.0)

        residual = {u: dict(vs) for u, vs in adj.items()}
        max_flow = 0.0

        while True:
            parent: Dict[str, str] = {}
            q: deque[str] = deque([source])
            visited = {source}
            while q and sink not in visited:
                u = q.popleft()
                for v, cap in residual.get(u, {}).items():
                    if cap > 1e-12 and v not in visited:
                        visited.add(v)
                        parent[v] = u
                        q.append(v)
            if sink not in visited:
                break
            bottleneck = float("inf")
            cur = sink
            while cur != source:
                prev = parent[cur]
                bottleneck = min(bottleneck, residual[prev][cur])
                cur = prev
            if bottleneck <= 1e-12 or not math.isfinite(bottleneck):
                break
            cur = sink
            while cur != source:
                prev = parent[cur]
                residual[prev][cur] -= bottleneck
                residual[cur][prev] = residual[cur].get(prev, 0.0) + bottleneck
                cur = prev
            max_flow += bottleneck

        # Reachable set in residual graph defines the canonical s-t min-cut
        s_side: Set[str] = {source}
        q = deque([source])
        while q:
            u = q.popleft()
            for v, cap in residual.get(u, {}).items():
                if cap > 1e-12 and v not in s_side:
                    s_side.add(v)
                    q.append(v)

        cut_edges: List[Dict[str, Any]] = []
        for u, v, cap in capacities:
            if u in s_side and v not in s_side and cap > 0.0:
                cut_edges.append({"from": u, "to": v, "capacity": round(float(cap), 6)})

        return {
            "source": source,
            "sink": sink,
            "max_flow": round(max_flow, 6),
            "min_cut_edges": cut_edges,
            "source_partition": sorted(s_side),
        }


_DISASM_CALL_LINE_RE = re.compile(
    r"^\s*(?:\+[0-9a-fA-F]+\s+|0x[0-9a-fA-F]+:?\s+)?"
    r"(?:callq?|blx?|blr|jalr?|bal|bsr|jsr|basr?|brasl?|calls|callg|jsb|br\.call|brl\.call)\b(.*)$",
    re.IGNORECASE,
)
_INLINE_QUOTED_COMMENT_RE = re.compile(r';\s*"[^"]*"')
_SYM_TOKEN_RE = re.compile(r"[a-zA-Z_][a-zA-Z0-9_]*")


def _normalize_call_symbols(
    callees: Sequence[str] = (),
    imports: Sequence[str] = (),
    disasm: str = "",
) -> Tuple[Set[str], List[str]]:
    """Extract normalized API/callee symbol names from callees, imports, and call instructions ONLY.

    Never inspects .rodata prose strings so English words like 'system' or 'free' in
    help/copyright banners cannot trigger false-positive sink primitives.
    """
    exact_syms: Set[str] = set()
    ordered_syms: List[str] = []

    def _add_raw_sym(raw_sym: str) -> None:
        s = str(raw_sym or "").strip()
        if not s:
            return
        s = s.split("@", 1)[0].strip()
        for prefix in ("imp.", "sym.imp.", "sym.", "plt.", "j_", "__imp_"):
            if s.lower().startswith(prefix):
                s = s[len(prefix):]
        for tok in _SYM_TOKEN_RE.findall(s):
            norm = tok.lower().lstrip("_")
            if norm:
                if norm not in exact_syms:
                    ordered_syms.append(norm)
                exact_syms.add(norm)
                if norm.endswith("_chk") and len(norm) > 4:
                    base_chk = norm[:-4]
                    if base_chk not in exact_syms:
                        ordered_syms.append(base_chk)
                    exact_syms.add(base_chk)
            low_full = tok.lower()
            if low_full and low_full not in exact_syms:
                ordered_syms.append(low_full)
                exact_syms.add(low_full)

    for item in callees:
        _add_raw_sym(str(item))
    for item in imports:
        _add_raw_sym(str(item))

    if disasm:
        for raw_line in str(disasm).splitlines():
            clean_line = _INLINE_QUOTED_COMMENT_RE.sub("", raw_line)
            m_call = _DISASM_CALL_LINE_RE.match(clean_line)
            if m_call:
                _add_raw_sym(m_call.group(1))
            elif "->" in clean_line and ";" in clean_line:
                annot = clean_line.split(";", 1)[1]
                if "->" in annot:
                    _add_raw_sym(annot.split("->", 1)[1])

    return exact_syms, ordered_syms


class CellGemmaResidualAnalyzer:
    """Stage-0 runtime mean-shift boilerplate subtraction for stripped binaries & firmware."""

    def __init__(self, baseline: Mapping[str, float] | None = None) -> None:
        self.baseline: Dict[str, float] = dict(DEFAULT_RUNTIME_BASELINE if baseline is None else baseline)

    def extract_primitive_profile(
        self,
        *,
        callees: Sequence[str] = (),
        imports: Sequence[str] = (),
        strings: Sequence[str] = (),
        disasm: str = "",
    ) -> Dict[str, float]:
        """Project binary call/import targets onto whole-primitive scores without .rodata prose pollution."""
        _ = strings  # Strictly excluded from API/sink matching to prevent .rodata prose false positives
        sym_set, sym_list = _normalize_call_symbols(callees=callees, imports=imports, disasm=disasm)
        profile: Dict[str, float] = {
            "CRT_PROLOGUE": 0.90,
            "CRT_EPILOGUE": 0.90,
        }
        for needles, primitive, weight in _SYMBOL_TO_PRIMITIVE:
            hits = 0
            for needle in needles:
                nd = needle.lower().strip("_")
                if not nd:
                    continue
                if needle.endswith("_") or nd in ("evp_digestverify", "pthread_mutex", "dma_map", "dma_alloc"):
                    pref = needle.lower()
                    if any(s == nd or s.startswith(pref) or s.startswith(nd) for s in sym_list):
                        hits += 1
                elif nd in sym_set or needle.lower() in sym_set:
                    hits += 1
            if hits > 0:
                profile[primitive] = min(1.0, weight + 0.04 * (hits - 1))
        return profile

    def analyze_residuals(
        self,
        observed: Mapping[str, float],
        *,
        threshold: float = 0.22,
    ) -> Dict[str, Any]:
        """Subtract Stage-0 runtime boilerplate and score residual security signal concentration."""
        all_keys = sorted(set(self.baseline.keys()) | set(observed.keys()))
        raw_weights: List[float] = []
        residual_weights: List[float] = []
        signed_tokens: List[Dict[str, Any]] = []

        for key in all_keys:
            obs = float(observed.get(key, 0.0))
            base = float(self.baseline.get(key, 0.0))
            delta = obs - base
            if obs > 0.0:
                raw_weights.append(obs)
            if abs(delta) >= threshold:
                sign = "+" if delta > 0 else "-"
                residual_weights.append(abs(delta))
                signed_tokens.append(
                    {
                        "token": f"{sign}{key}",
                        "primitive": key,
                        "sign": sign,
                        "observed": round(obs, 4),
                        "baseline": round(base, 4),
                        "delta": round(delta, 4),
                    }
                )

        signed_tokens.sort(key=lambda item: abs(item["delta"]), reverse=True)
        phi4_raw = quartic_spectral_concentration(raw_weights)
        phi4_residual = quartic_spectral_concentration(residual_weights)

        total_res = sum(residual_weights) or 1.0
        res_probs = [w / total_res for w in residual_weights]
        autonomy_s = autonomy_volume(res_probs, tau=0.08)

        return {
            "contract": CELLGEMMA_RE_CONTRACT,
            "signed_residual_tokens": signed_tokens,
            "phi4_raw_firmware": round(phi4_raw, 5),
            "phi4_residual_signal": round(phi4_residual, 5),
            "signal_gain_ratio": round(phi4_residual / phi4_raw, 4) if phi4_raw > 0 else 0.0,
            "autonomy_volume_A_S": autonomy_s,
            "boilerplate_suppressed": sum(
                1 for k in all_keys if abs(float(observed.get(k, 0.0)) - float(self.baseline.get(k, 0.0))) < threshold
            ),
            "constitutional": constitutional_flags(cloud_tokens_used=0),
        }

    def analyze_binary_context(
        self,
        *,
        callees: Sequence[str] = (),
        imports: Sequence[str] = (),
        strings: Sequence[str] = (),
        disasm: str = "",
        suppress_enterprise_traces: bool = True,
    ) -> Dict[str, Any]:
        suppressed_traces: List[str] = []
        active_callees: Sequence[str] = callees
        if suppress_enterprise_traces and callees:
            active_callees, suppressed_traces = filter_enterprise_trace_callees(callees)
        profile = self.extract_primitive_profile(
            callees=active_callees,
            imports=imports,
            strings=strings,
            disasm=disasm,
        )
        if suppressed_traces:
            profile["LOG_PRINT_INFO"] = max(profile.get("LOG_PRINT_INFO", 0.0), 0.68)
        result = self.analyze_residuals(profile)
        result["suppressed_trace_callees"] = suppressed_traces
        result["domain_callees"] = list(active_callees)
        return result


class TemporalSequenceCascade:
    """Theorems 19-20: Exponentially decayed call-trace sequence memory with quiescent bias."""

    def __init__(self, decay_lambda: float = 0.85, quiescent_bias: float = -4.0) -> None:
        self.decay_lambda = float(decay_lambda)
        self.quiescent_bias = float(quiescent_bias)

    @staticmethod
    def _sigmoid(u: float) -> float:
        if u >= 0:
            return 1.0 / (1.0 + math.exp(-u))
        ez = math.exp(u)
        return ez / (1.0 + ez)

    @staticmethod
    def _cosine(a: Sequence[float], b: Sequence[float]) -> float:
        dot = sum(float(x) * float(y) for x, y in zip(a, b))
        na = math.sqrt(sum(float(x) * float(x) for x in a))
        nb = math.sqrt(sum(float(y) * float(y) for y in b))
        if na <= 1e-12 or nb <= 1e-12:
            return 0.0
        return dot / (na * nb)

    def score_trace(
        self,
        events: Sequence[Tuple[Sequence[float], float]],
        target_embedding: Sequence[float],
    ) -> Dict[str, Any]:
        """Compute recency-decayed, specificity-weighted activation probability for a call sequence."""
        t = len(events)
        accum = 0.0
        for idx, (emb, amplitude) in enumerate(events, start=1):
            age = t - idx
            decay = self.decay_lambda ** age
            spec = max(0.0, self._cosine(emb, target_embedding))
            accum += decay * spec * float(amplitude)
        logit = self.quiescent_bias + 3.0 * accum
        prob = self._sigmoid(logit)
        baseline_prob = self._sigmoid(self.quiescent_bias)
        return {
            "steps": t,
            "decayed_signal": round(accum, 6),
            "logit": round(logit, 6),
            "activation_probability": round(prob, 6),
            "quiescent_baseline": round(baseline_prob, 6),
        }


class BehavioralShiftIndex:
    """Zero-keyword semantic binary index using cosine similarity over signed residual shift vectors."""

    def __init__(self) -> None:
        self._records: List[Dict[str, Any]] = []

    def add(self, identifier: str, shift_vector: Mapping[str, float], metadata: Mapping[str, Any] | None = None) -> None:
        self._records.append(
            {
                "id": str(identifier),
                "vector": {str(k): float(v) for k, v in shift_vector.items()},
                "metadata": dict(metadata or {}),
            }
        )

    def query(self, shift_vector: Mapping[str, float], top_k: int = 5) -> List[Dict[str, Any]]:
        q_norm = math.sqrt(sum(float(v) * float(v) for v in shift_vector.values()))
        if q_norm <= 1e-12:
            return []
        scored: List[Dict[str, Any]] = []
        for rec in self._records:
            vec = rec["vector"]
            r_norm = math.sqrt(sum(v * v for v in vec.values()))
            if r_norm <= 1e-12:
                continue
            dot = sum(float(shift_vector[k]) * vec.get(k, 0.0) for k in shift_vector)
            sim = dot / (q_norm * r_norm)
            scored.append({"id": rec["id"], "cosine_similarity": round(sim, 6), "metadata": rec["metadata"]})
        scored.sort(key=lambda item: item["cosine_similarity"], reverse=True)
        return scored[: max(1, int(top_k))]


__all__ = [
    "BehavioralShiftIndex",
    "CELLGEMMA_RE_CONTRACT",
    "CFGMinCutDominatorEngine",
    "CellGemmaResidualAnalyzer",
    "DEFAULT_RUNTIME_BASELINE",
    "ENTERPRISE_TRACE_SYMBOLS",
    "TemporalSequenceCascade",
    "autonomy_volume",
    "filter_enterprise_trace_callees",
    "is_enterprise_trace_symbol",
    "quartic_spectral_concentration",
]
