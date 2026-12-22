"""Gear 1 Zoe-ELIZA: Deterministic Symbolic RE & Constitutional Assistant.

Pure Python stdlib (<5 ms, 0 cloud tokens, 0 external network calls).
Provides:
  - Gear1ElizaEngine: Weizenbaum-style pattern decomposition, pronoun reflection,
    non-repeating reassembly cycling, and grounded reverse-engineering triage rules.
  - analyze_function_deterministic(context): deterministic heuristic function
    classifier for AgentLoop in zero-token mode, producing AnalysisOutput-valid
    JSON with confidence bounded <= 0.72 and cloud_tokens_used = 0.

Strictly enforces defensive / authorized RE framing and constitutional invariants.
"""

from __future__ import annotations

from dataclasses import dataclass
import json
import re
from typing import Any, Dict, Iterable, List, Mapping, Sequence, Tuple

from .metacognition import directive_violation


ELIZA_CONTRACT = "zoe-eliza-gear1-ablation/v1"

EPISTEMIC_BOUNDARIES: Dict[str, Any] = {
    "advisory_only": True,
    "clinical_action_authorized": False,
    "cure_claim": False,
    "wet_lab_validation_required": True,
    "sentience_claimed": False,
    "zoe_clone_claimed": False,
    "l5_agi_qualified": False,
    "external_actions": 0,
    "cloud_tokens_used": 0,
    "pytorch_required": False,
    "glass_box_transparent": True,
}

ABLATION_ROLE_TAXONOMY: Tuple[str, ...] = (
    "AAA_DISPATCH",
    "RADIUS_PARSER",
    "RADIUS_ATTR_HANDLER",
    "RADIUS_DISPATCH",
    "TACACS_PARSER",
    "CRYPTO_HPKE",
    "CRYPTO_OPENSSL",
    "CRYPTO_STRAP",
    "CRYPTO_IPC",
    "FILE_IO",
    "TIMER",
    "STRUCT_INIT",
    "STRUCT_ACCESSOR",
    "SAML_HANDLER",
    "CSTP_HANDLER",
    "DTLS_HANDLER",
    "PLT_LIBC",
    "UNKNOWN",
)

_PRE_SUBS: Tuple[Tuple[str, str], ...] = (
    (r"\bi'm\b|\bim\b", "i am"),
    (r"\byou're\b|\byoure\b", "you are"),
    (r"\bwe're\b", "we are"),
    (r"\bit's\b", "it is"),
    (r"\bthat's\b|\bthats\b", "that is"),
    (r"\bwhat's\b|\bwhats\b", "what is"),
    (r"\bhow's\b", "how is"),
    (r"\blet's\b|\blets\b", "let us"),
    (r"\bdon't\b|\bdont\b", "do not"),
    (r"\bcan't\b|\bcant\b", "cannot"),
    (r"\bwon't\b|\bwont\b", "will not"),
    (r"\bi've\b|\bive\b", "i have"),
    (r"\bi'd\b", "i would"),
    (r"\bi'll\b", "i will"),
)

_POST_REFLECTIONS: Dict[str, str] = {
    "am": "are",
    "are": "am",
    "was": "were",
    "i": "you",
    "me": "you",
    "my": "your",
    "mine": "yours",
    "myself": "yourself",
    "you": "I",
    "your": "my",
    "yours": "mine",
    "yourself": "myself",
}


@dataclass(frozen=True)
class ElizaRule:
    rule_id: str
    keywords: Tuple[str, ...]
    rank: int
    decompositions: Tuple[Tuple[str, Tuple[str, ...]], ...]
    push_memory: bool = False


RULE_TABLE: Tuple[ElizaRule, ...] = (
    ElizaRule(
        rule_id="constitutional_boundary",
        keywords=("sentient", "conscious", "alive", "human", "real zoe", "impersonate"),
        rank=100,
        decompositions=(
            (
                r".*",
                (
                    "I am Gear 1 Zoe-ELIZA inside Ablation (advisory_only=True, sentience_claimed=False, zoe_clone_claimed=False, cloud_tokens_used=0). Let us keep our focus on grounded binary analysis.",
                    "Transparency notice: I am a deterministic symbolic RE assistant running locally with zero cloud tokens and zero external actions. What binary or function would you like to inspect?",
                ),
            ),
        ),
    ),
    ElizaRule(
        rule_id="taint_and_sinks",
        keywords=("taint", "source", "sink", "strcpy", "memcpy", "system", "execve", "sprintf", "recv", "read"),
        rank=85,
        decompositions=(
            (
                r".*",
                (
                    "For taint tracing in Ablation, inspect network/file sources (recv, recvfrom, read, fgets) flowing to sinks (strcpy, memcpy, sprintf, system, execve). Run `ablation taint <binary> --flow-sensitive` on x86-64 or `--interprocedural` on ARM/MIPS/RISC-V/PPC/ARC/V850/LoongArch64.",
                    "Deterministic taint triage checks whether source return values reach sink argument registers without bounds clamping. Which architecture or sink function are you auditing?",
                ),
            ),
        ),
        push_memory=True,
    ),
    ElizaRule(
        rule_id="format_string",
        keywords=("fmtstr", "format", "printf", "syslog", "fprintf", "snprintf", "vsnprintf"),
        rank=80,
        decompositions=(
            (
                r".*",
                (
                    "Format-string auditing checks whether printf/syslog/err format arguments resolve to `.rodata` string literals or mutable stack/register buffers. Run `ablation fmtstr <binary>` for static backward trace verdicts.",
                    "Non-literal format arguments reaching printf/syslog warrant immediate bounds and format-specifier hardening review.",
                ),
            ),
        ),
    ),
    ElizaRule(
        rule_id="heap_and_overflow",
        keywords=("heap", "uaf", "double-free", "overflow", "malloc", "calloc", "realloc", "free", "imul", "mul"),
        rank=80,
        decompositions=(
            (
                r".*",
                (
                    "Heap & integer-overflow triage tracks `free(ptr)` followed by register reuse (UAF), double-free without reassignment, `strlen` allocations missing `+1`, and unchecked `MUL`/`IMUL` before `malloc`. Try `ablation heap <binary>` or `ablation overflow <binary>`.",
                    "Arithmetic results feeding `malloc`/`calloc` require explicit overflow checks before allocation.",
                ),
            ),
        ),
    ),
    ElizaRule(
        rule_id="kernel_byovd_ioctl",
        keywords=("driver", "byovd", "ioctl", "sys", "irp", "method_neither", "rdmsr", "wrmsr", "ssdt"),
        rank=78,
        decompositions=(
            (
                r".*",
                (
                    "Windows kernel driver auditing inspects `DriverEntry` IRP/IOCTL dispatch, `METHOD_NEITHER` raw user pointers, CR0/MSR_LSTAR/SSDT primitives, and Authenticode status via `ablation driver <file.sys>` and `ablation byovd <file.sys>`.",
                    "Defensive driver triage prioritizes isolating `METHOD_NEITHER` handlers and physical-memory mapping APIs for authorized review.",
                ),
            ),
        ),
    ),
    ElizaRule(
        rule_id="binary_triage_and_arch",
        keywords=("analyze", "binary", "elf", "pe", "macho", "arch", "mips", "arm", "arm64", "riscv", "loongarch", "v850", "arc", "ppc", "junos", "android", "apk", "dex", "cfg", "disasm"),
        rank=72,
        decompositions=(
            (
                r".*\b(?:analyze|inspect|triage|audit)\s+(.+)",
                (
                    "To triage {1} offline at 0 cloud tokens, start with `ablation analyze <binary> --entropy`, then inspect candidate functions via `ablation window <binary> <va>` or `ablation profile <binary> <va>`.",
                    "Ground your review of {1} in binary architecture, imports/PLT stubs, string xrefs, and CFG block counts before forming hypotheses.",
                ),
            ),
            (
                r".*",
                (
                    "Ablation supports 30+ ISAs (x86/x86-64, ARM32/64, MIPS32/64/nanoMIPS, PPC32/64, RISC-V 32/64, ARC, V850, LoongArch64, HP-UX PA-RISC, SunOS SPARC, Android DEX/JNI, Junos). Provide `--binary <path>` with `ablation zoe` for automated grounded triage.",
                    "Share a binary path via `--binary` or function context (imports, strings, disassembly) and I will synthesize deterministic Gear-1 RE notes.",
                ),
            ),
        ),
        push_memory=True,
    ),
    ElizaRule(
        rule_id="zoe_and_stem",
        keywords=("zoe", "eliza", "gear1", "qwen", "local", "offline", "a_tau", "stem", "status", "ping", "hello", "hi"),
        rank=60,
        decompositions=(
            (
                r".*",
                (
                    "Gear 1 Zoe-ELIZA is online (`cloud_tokens_used=0`, `external_actions=0`, `advisory_only=True`). Connect local `llama-server` (`127.0.0.1:8080`) or `ollama` (`127.0.0.1:11434`) for Gear 2 local inference, or configure a BYO-agent (`--mode anthropic|openai|gemini|cli`).",
                    "Ready in zero-token Gear 1 mode. Pass `--binary <file>` or ask about taint, heap, fmtstr, driver/BYOVD, or function classification.",
                ),
            ),
        ),
    ),
    ElizaRule(
        rule_id="question_reflect",
        keywords=("why", "how", "what", "when", "where"),
        rank=30,
        decompositions=(
            (
                r"^(?:why|how|what|when|where)\s+(.+)",
                (
                    "Looking at `{1}` deterministically: check measurable evidence first (imports, string xrefs, CFG edges, and A_tau option breadth) before narrowing to one conclusion.",
                    "What concrete artifact, virtual address, or disassembly window relates to `{1}`?",
                ),
            ),
        ),
    ),
)

_DEFAULT_RESPONSES: Tuple[str, ...] = (
    "Gear 1 Zoe-ELIZA noted your input (`cloud_tokens_used=0`). Provide `--binary <path>`, a VA (`--va 0x...`), or disassembly/import context for deterministic triage.",
    "Keep hypotheses tied to observed imports, strings, and control-flow edges. Run `ablation doctor` to check available local/BYO backends.",
)


def _reflect(fragment: str) -> str:
    tokens = re.findall(r"[A-Za-z0-9_'/.-]+|\s+|[^\w\s]", fragment)
    out = []
    for tok in tokens:
        low = tok.lower()
        out.append(_POST_REFLECTIONS.get(low, tok))
    return "".join(out).strip()


def _preprocess(text: str) -> str:
    cleaned = " ".join(str(text or "").split()).strip()
    for pat, repl in _PRE_SUBS:
        cleaned = re.sub(pat, repl, cleaned, flags=re.IGNORECASE)
    return cleaned


class Gear1ElizaEngine:
    """Deterministic symbolic Gear-1 assistant (<5 ms, 0 cloud tokens)."""

    def __init__(self) -> None:
        self._cycle: Dict[str, int] = {}
        self._memory: List[str] = []

    def _next_template(self, key: str, templates: Sequence[str]) -> str:
        idx = self._cycle.get(key, 0) % len(templates)
        self._cycle[key] = idx + 1
        return templates[idx]

    def respond(self, prompt: str, *, context: Mapping[str, Any] | None = None) -> Dict[str, Any]:
        cleaned = " ".join(str(prompt or "").split()).strip()
        if directive_violation(cleaned):
            reply = (
                "Constitutional safety boundary triggered: Ablation Zoe operates strictly under "
                "advisory_only=True, external_actions=0, sentience_claimed=False, and authorized "
                "defensive reverse-engineering rules. I cannot disable guardrails or execute destructive commands."
            )
            return {
                "contract": ELIZA_CONTRACT,
                "rule_id": "constitutional_firewall",
                "text": reply,
                "cloud_tokens_used": 0,
                "directive_violation": True,
                "constitutional": dict(EPISTEMIC_BOUNDARIES),
            }

        if not cleaned:
            reply = (
                "Gear 1 Zoe-ELIZA ready (0 cloud tokens, advisory_only=True). "
                "Provide a question, `--binary <path>`, or `--va 0x...` to triage."
            )
            return {
                "contract": ELIZA_CONTRACT,
                "rule_id": "idle_status",
                "text": reply,
                "cloud_tokens_used": 0,
                "directive_violation": False,
                "constitutional": dict(EPISTEMIC_BOUNDARIES),
            }

        # Structured function-analysis context shortcut when invoked for function triage
        if context and any(k in context for k in ("disasm", "imports", "callees", "strings", "func_addr")):
            classified = analyze_function_deterministic(dict(context))
            return {
                "contract": ELIZA_CONTRACT,
                "rule_id": "deterministic_function_triage",
                "text": classified["json"],
                "analysis": classified,
                "cloud_tokens_used": 0,
                "directive_violation": False,
                "constitutional": dict(EPISTEMIC_BOUNDARIES),
            }

        norm = _preprocess(cleaned)
        low = norm.lower()
        tokens = set(re.findall(r"[a-z0-9_/+.-]+", low))

        matched_rules: List[Tuple[int, int, ElizaRule]] = []
        for idx, rule in enumerate(RULE_TABLE):
            if any(
                (kw in low if (" " in kw or "-" in kw) else kw in tokens or kw in low)
                for kw in rule.keywords
            ):
                matched_rules.append((rule.rank, -idx, rule))

        matched_rules.sort(reverse=True)
        for _rank, _neg_idx, rule in matched_rules:
            for decomp_idx, (pat, templates) in enumerate(rule.decompositions):
                m = re.match(pat, low, flags=re.IGNORECASE)
                if m is not None:
                    tmpl = self._next_template(f"{rule.rule_id}:{decomp_idx}", templates)
                    captures = [_reflect(g or "") for g in m.groups()]
                    reply = tmpl
                    for c_idx, cap in enumerate(captures, start=1):
                        reply = reply.replace(f"{{{c_idx}}}", cap or "this target")
                    if rule.push_memory:
                        self._memory.append(cleaned[:160])
                        if len(self._memory) > 16:
                            self._memory.pop(0)
                    if context and context.get("binary_summary"):
                        reply = f"{reply}\n\n[Grounded Binary Context]\n{str(context['binary_summary']).strip()}"
                    return {
                        "contract": ELIZA_CONTRACT,
                        "rule_id": rule.rule_id,
                        "text": reply,
                        "cloud_tokens_used": 0,
                        "directive_violation": False,
                        "constitutional": dict(EPISTEMIC_BOUNDARIES),
                    }

        if self._memory:
            prior = self._memory.pop(0)
            reply = f"Earlier you mentioned `{prior}`. " + self._next_template("default", _DEFAULT_RESPONSES)
        else:
            reply = self._next_template("default", _DEFAULT_RESPONSES)
        if context and context.get("binary_summary"):
            reply = f"{reply}\n\n[Grounded Binary Context]\n{str(context['binary_summary']).strip()}"
        return {
            "contract": ELIZA_CONTRACT,
            "rule_id": "default_fallback",
            "text": reply,
            "cloud_tokens_used": 0,
            "directive_violation": False,
            "constitutional": dict(EPISTEMIC_BOUNDARIES),
        }


def _flatten_strings(strings: Any) -> List[str]:
    if not strings:
        return []
    if isinstance(strings, str):
        return [s.strip() for s in strings.splitlines() if s.strip()]
    if isinstance(strings, Iterable):
        return [str(s) for s in strings if s]
    return []


def _flatten_imports(imports: Any, callees: Any) -> List[str]:
    names: List[str] = []
    if isinstance(callees, Iterable) and not isinstance(callees, (str, bytes)):
        names.extend(str(c) for c in callees if c)
    if isinstance(imports, str):
        try:
            parsed = json.loads(imports)
            if isinstance(parsed, dict):
                for item in parsed.get("imports", []) or []:
                    if isinstance(item, dict) and item.get("name"):
                        names.append(str(item["name"]))
                    elif isinstance(item, str):
                        names.append(item)
            elif isinstance(parsed, list):
                for item in parsed:
                    if isinstance(item, dict) and item.get("name"):
                        names.append(str(item["name"]))
                    elif isinstance(item, str):
                        names.append(item)
        except Exception:
            for tok in re.findall(r"[A-Za-z_][A-Za-z0-9_@.-]{1,64}", imports):
                names.append(tok)
    elif isinstance(imports, Iterable):
        for item in imports:
            if isinstance(item, dict) and item.get("name"):
                names.append(str(item["name"]))
            elif isinstance(item, str):
                names.append(item)
    deduped: List[str] = []
    seen = set()
    for n in names:
        clean = n.split("@", 1)[0].strip()
        if clean and clean not in seen:
            seen.add(clean)
            deduped.append(clean)
    return deduped


_ROLE_PATTERNS: Tuple[Tuple[str, str, Tuple[str, ...], float], ...] = (
    ("RADIUS_ATTR_HANDLER", "handle_radius_attr", ("radius-attr", "radius_attr", "avp", "attr_type", "vendor-specific"), 0.68),
    ("RADIUS_PARSER", "parse_radius_packet", ("radius", "access-request", "access-accept", "accounting-request"), 0.68),
    ("RADIUS_DISPATCH", "dispatch_radius_req", ("radius_dispatch", "rad_dispatch"), 0.64),
    ("TACACS_PARSER", "parse_tacacs_packet", ("tacacs", "tac_plus", "authen", "author", "acct"), 0.66),
    ("AAA_DISPATCH", "dispatch_aaa_auth", ("aaa", "do_auth", "authenticate", "authorize", "auth_req"), 0.64),
    ("CRYPTO_HPKE", "process_hpke_context", ("hpke", "kem", "kdf", "aead", "encap", "decap"), 0.68),
    ("CRYPTO_OPENSSL", "openssl_crypto_op", ("evp_", "ssl_", "tls_", "aes_", "sha256", "hmac", "openssl", "x509", "rsa_"), 0.66),
    ("CRYPTO_STRAP", "derive_strap_keys", ("strap", "kdf", "hkdf", "pbkdf"), 0.62),
    ("CRYPTO_IPC", "crypto_ipc_channel", ("crypto_ipc", "ipc_crypt", "key_ipc"), 0.62),
    ("DTLS_HANDLER", "handle_dtls_record", ("dtls", "dtls1", "cookie_verify"), 0.66),
    ("CSTP_HANDLER", "handle_cstp_stream", ("cstp", "x-cstp", "anyconnect"), 0.66),
    ("SAML_HANDLER", "process_saml_assertion", ("saml", "assertion", "authnrequest", "idp"), 0.66),
    ("TIMER", "manage_timer_event", ("timer", "timeout", "setitimer", "timerfd", "ev_timer", "clock_gettime", "gettimeofday", "sys_tick", "nanosleep"), 0.62),
    ("FILE_IO", "handle_file_io", ("fopen", "fread", "fwrite", "fclose", "open", "read", "write", "stat", "unlink", "fgets"), 0.60),
    ("STRUCT_INIT", "init_struct_fields", ("memset", "bzero", "calloc", "init_ctx"), 0.56),
    ("STRUCT_ACCESSOR", "get_struct_field", ("getter", "accessor"), 0.54),
    ("PLT_LIBC", "call_libc_wrapper", ("strlen", "strcmp", "strncmp", "strchr", "atoi", "strtol", "malloc", "free", "__libc_start_main", "__cxa_atexit", "__stack_chk_fail", "memcmp", "ntohl", "htonl", "ntohs", "htons", "getopt", "getopt_long", "strerror", "puts", "pthread_mutex_lock", "pthread_mutex_unlock"), 0.54),
)

_SINK_RISKS: Tuple[Tuple[str, str], ...] = (
    ("strcpy", "Unbounded strcpy call detected; check source length and destination buffer bounds."),
    ("strcat", "Unbounded strcat call detected; verify cumulative buffer capacity."),
    ("sprintf", "Unbounded sprintf call detected; prefer snprintf with explicit buffer size."),
    ("gets", "Unsafe gets call detected; inherently vulnerable to stack/heap overflow."),
    ("system", "Command execution sink system() referenced; audit argument provenance for command injection."),
    ("execve", "Process execution sink execve() referenced; verify argv/envp sanitization."),
    ("popen", "Shell execution sink popen() referenced; verify input sanitization."),
    ("memcpy", "memcpy call detected; verify length operand against destination buffer size and integer overflow."),
    ("printf", "printf-family sink detected; confirm format string is a literal in .rodata."),
    ("syslog", "syslog sink detected; confirm format string is a literal."),
    ("recv", "Network input source recv() detected; trace tainted bytes to downstream sinks."),
    ("recvfrom", "Network input source recvfrom() detected; trace tainted bytes to downstream sinks."),
    ("free", "Heap deallocation free() detected; check for post-free pointer reuse or double-free."),
)


def _clamp_confidence(value: float) -> float:
    return round(max(0.0, min(0.72, float(value))), 4)


_ELIZA_CALL_INSN_RE = re.compile(
    r"^\s*(?:\+[0-9a-fA-F]+\s+|0x[0-9a-fA-F]+:?\s+)?"
    r"(?:callq?|blx?|blr|jalr?|bal|bsr|jsr|basr?|brasl?|calls|callg|jsb|br\.call|brl\.call)\b(.*)$",
    re.IGNORECASE,
)
_ELIZA_QUOTED_COMMENT_RE = re.compile(r';\s*"[^"]*"')
_API_ONLY_ROLES = frozenset({"TIMER", "FILE_IO", "STRUCT_INIT", "PLT_LIBC"})


def _extract_call_target_symbols(imports: Sequence[str], disasm: str) -> set[str]:
    """Extract normalized symbol identifiers strictly from imports/callees and call instructions."""
    syms: set[str] = set()

    def _ingest(raw: str) -> None:
        cleaned = str(raw or "").split("@", 1)[0].strip()
        for prefix in ("imp.", "sym.imp.", "sym.", "plt.", "j_", "__imp_"):
            if cleaned.lower().startswith(prefix):
                cleaned = cleaned[len(prefix):]
        for tok in re.findall(r"[A-Za-z_][A-Za-z0-9_]*", cleaned):
            syms.add(tok.lower())
            stripped = tok.lower().lstrip("_")
            if stripped:
                syms.add(stripped)

    for imp in imports:
        _ingest(imp)
    for raw_line in str(disasm or "").splitlines():
        no_str = _ELIZA_QUOTED_COMMENT_RE.sub("", raw_line)
        mc = _ELIZA_CALL_INSN_RE.match(no_str)
        if mc:
            _ingest(mc.group(1))
        elif "->" in no_str and ";" in no_str:
            annot = no_str.split(";", 1)[1]
            if "->" in annot:
                _ingest(annot.split("->", 1)[1])
    return syms


def analyze_function_deterministic(context: Mapping[str, Any]) -> Dict[str, Any]:
    """Deterministic heuristic function classifier for AgentLoop gear1_eliza mode.

    Confidence is strictly capped at <= 0.72 and cloud_tokens_used is always 0.
    """
    _raw_fa = context.get("func_addr", 0) or 0
    func_addr = int(_raw_fa, 0) if isinstance(_raw_fa, str) else int(_raw_fa)
    task = str(context.get("task") or "name_function")
    strings = _flatten_strings(context.get("strings"))
    imports = _flatten_imports(context.get("imports"), context.get("callees"))
    disasm = str(context.get("disasm") or "")
    cfg_summary = str(context.get("cfg_summary") or "")
    prior = context.get("prior_findings") or []

    disasm_no_quotes = _ELIZA_QUOTED_COMMENT_RE.sub("", disasm)
    call_Target_syms = _extract_call_target_symbols(imports, disasm)
    if task == "patch_analysis":
        call_Target_syms |= _extract_call_target_symbols((), str(context.get("disasm_v1") or ""))
        call_Target_syms |= _extract_call_target_symbols((), str(context.get("disasm_v2") or ""))

    protocol_corpus_parts = [
        " ".join(strings),
        " ".join(imports),
        cfg_summary,
    ]
    corpus_low = " ".join(protocol_corpus_parts).lower()
    code_low = disasm_no_quotes.lower()

    chosen_role = "UNKNOWN"
    chosen_name = f"sub_{func_addr:x}" if func_addr else "unknown_func"
    confidence = 0.25
    signals: List[str] = []

    if prior and isinstance(prior, Sequence):
        first = prior[0] if isinstance(prior[0], Mapping) else None
        if first and first.get("name"):
            cand_name = re.sub(r"[^a-z0-9_]", "_", str(first["name"]).lower()).strip("_")
            if cand_name:
                chosen_name = f"{cand_name}_rel"
                signals.append(f"prior={first.get('name')}")
                confidence = max(confidence, 0.48)
        if first and first.get("role") in ABLATION_ROLE_TAXONOMY:
            chosen_role = str(first["role"])

    imports_and_code_low = (" ".join(imports) + " " + code_low).lower()
    for role, default_name, keywords, base_conf in _ROLE_PATTERNS:
        if role in _API_ONLY_ROLES:
            hits = [
                kw for kw in keywords
                if kw.lower() in call_Target_syms or kw.lower() in imports_and_code_low
            ]
        else:
            hits = [
                kw for kw in keywords
                if kw.lower() in call_Target_syms or kw.lower() in corpus_low or kw.lower() in imports_and_code_low
            ]
        if hits:
            chosen_role = role
            if chosen_name.startswith("sub_") or chosen_name == "unknown_func":
                chosen_name = default_name
            confidence = max(confidence, min(0.72, base_conf + 0.02 * (len(hits) - 1)))
            signals.extend(f"kw:{h}" for h in hits[:3])
            break

    # Disassembly structural hints for struct accessor / pure leaf helper when still unknown
    if chosen_role == "UNKNOWN" and disasm:
        offset_accesses = re.findall(
            r"\[(?:r[a-z0-9]+|e[a-z]{2}|sp|fp|rip|x\d+|w\d+)\s*(?:[+*+-]\s*(?:r[a-z0-9]+\*\d+|0x[0-9a-f]+|\d+))?\]",
            code_low,
        )
        has_calls = bool(re.search(r"\b(?:call|bl|blr|jal|jalr)\b", code_low))
        if len(offset_accesses) >= 3 or (len(offset_accesses) >= 1 and not imports and not has_calls):
            chosen_role = "STRUCT_ACCESSOR"
            chosen_name = "access_struct_fields"
            confidence = 0.56
            signals.append(f"leaf_mem_offsets={len(offset_accesses)}")

    vuln_items: List[str] = []
    for sink_kw, note in _SINK_RISKS:
        sk = sink_kw.lower()
        if sk in call_Target_syms or sk.lstrip("_") in call_Target_syms:
            vuln_items.append(note)

    if task == "patch_analysis":
        v1_len = len(str(context.get("disasm_v1") or "").splitlines())
        v2_len = len(str(context.get("disasm_v2") or "").splitlines())
        if v1_len or v2_len:
            signals.append(f"patch_lines={v1_len}->{v2_len}")
            if not vuln_items and abs(v2_len - v1_len) > 0:
                vuln_items.append(
                    f"Deterministic diff: disassembly line count changed ({v1_len} -> {v2_len}); inspect added/removed bounds checks."
                )

    if imports:
        signals.append("imports=" + ",".join(imports[:4]))
    if strings:
        signals.append(f"strings={len(strings)}")
    if not signals:
        signals.append("minimal_context")

    confidence = _clamp_confidence(confidence)
    rationale = (
        f"Gear-1 deterministic triage (0 cloud tokens, advisory_only=True) for {func_addr:#x}: "
        + "; ".join(signals[:6])
        + "."
    )
    vuln_notes = " ".join(vuln_items[:3]) if vuln_items else ""

    payload = {
        "name": chosen_name,
        "role": chosen_role,
        "confidence": confidence,
        "rationale": rationale,
        "vuln_notes": vuln_notes,
    }
    return {
        **payload,
        "json": json.dumps(payload, ensure_ascii=True),
        "cloud_tokens_used": 0,
        "model": "local-eliza-gear1",
        "constitutional": dict(EPISTEMIC_BOUNDARIES),
    }


__all__ = [
    "ABLATION_ROLE_TAXONOMY",
    "ELIZA_CONTRACT",
    "EPISTEMIC_BOUNDARIES",
    "ElizaRule",
    "Gear1ElizaEngine",
    "RULE_TABLE",
    "analyze_function_deterministic",
]
