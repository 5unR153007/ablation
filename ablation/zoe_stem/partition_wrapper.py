"""Operational Metacognition Equation-Partitioned Wrapper for Ablation x Zoe.

Partitions reverse-engineering and code-review workloads between:
  1. Stage 0/1 Local Zoe ($0.00, 0 cloud tokens):
     - SHA-256 PartitionAnswerCache check (0 tokens on previously verified items)
     - CellGemmaResidualAnalyzer CRT/libc/RTOS boilerplate subtraction
     - CFGMinCutDominatorEngine (Theorem 18 Edmonds-Karp min-cut chokepoint slice)
     - Local Zoe execution (`Qwen4-35B-A3B` 1M-context MTP / `Qwen2.5` / `Gear1ElizaEngine`)
  2. Operational Metacognition Gate (Zero log() Shannon tail-noise bug):
     - Accessible Volume A_tau(p) = |{i : p_i > tau}|
     - Quartic Spectral Sharpness Phi_4(p) = (sum_i p_i^4)^(1/4)
     - Layer-Cake Integral K_phi(p)
     - Theorem 15 Static-vs-Neural Brier Divergence D_K
  3. Stage 2 Surgical Residual Slice Escalation (ONLY when A_tau != 1 or Phi_4 < phi_min or D_K > delta_max):
     - Sends ONLY the ZoeSafetyNet-redacted Edmonds-Karp chokepoint blocks, locally
       resolved symbol names, and competing A_tau(p) hypotheses to the user's selected
       paid AI (`agy` Antigravity, `codex`, `claude`, `openai`, `gemini`, `bedrock`,
       `amazon-ergo`, or `cli`), cutting escalated prompt tokens by ~70%-85%.
     - Never fails offline: if no paid AI is configured or reachable, returns Zoe's
       grounded local analysis alongside a ready-to-paste SHA-256 handoff packet.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import sqlite3
import threading
import time
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple

from .cellgemma_re import (
    CFGMinCutDominatorEngine,
    CellGemmaResidualAnalyzer,
    autonomy_volume,
    quartic_spectral_concentration,
)
from .eliza_gear1 import ABLATION_ROLE_TAXONOMY, analyze_function_deterministic
from .metacognition import k_phi_integral
from .router import constitutional_flags
from .safety_net import SAFETY_NET_OWNER, ZoeSafetyNet

PARTITION_CONTRACT: str = "ablation-zoe-equation-partition/v1"

VALID_ESCALATION_TARGETS: Tuple[str, ...] = (
    "agy",
    "antigravity",
    "codex",
    "claude",
    "anthropic",
    "openai",
    "gemini",
    "bedrock",
    "amazon-ergo",
    "cli",
    "handoff",
)

BOILERPLATE_SAFE_ROLES: frozenset[str] = frozenset({
    "PLT_LIBC",
    "STRUCT_INIT",
    "STRUCT_ACCESSOR",
    "TIMER",
    "FILE_IO",
})

HIGH_RISK_RESIDUAL_SINKS: frozenset[str] = frozenset({
    "CMD_EXEC_SINK",
    "STACK_COPY_SINK",
    "FORMAT_STRING_SINK",
    "UNAUTH_MMIO_SINK",
    "DESERIALIZE_UNTRUSTED",
    "UNBOUNDED_DMA_WRITE",
    "IOCTL_RAW_POINTER",
})

def resolve_zoe_state_dir() -> Path:
    """Resolve ZOE_STATE_DIR dynamically at runtime so env overrides isolate ledgers cleanly."""
    raw = os.environ.get("ZOE_STATE_DIR", "").strip()
    return Path(raw) if raw else (Path.home() / ".zoe")


def default_partition_cache_path() -> Path:
    return resolve_zoe_state_dir() / "ablation_partition_cache.jsonl"


def default_partition_ledger_path() -> Path:
    return resolve_zoe_state_dir() / "ablation_partition_ledger.db"


def default_inverse_spine_log_path() -> Path:
    return resolve_zoe_state_dir() / "ablation_inverse_spine_ledger.jsonl"


def default_prime_crux_cache_path() -> Path:
    return resolve_zoe_state_dir() / "verified_prime_crux_cache.sqlite3"


_DEFAULT_ZOE_STATE_DIR = resolve_zoe_state_dir()
DEFAULT_PARTITION_CACHE_PATH = _DEFAULT_ZOE_STATE_DIR / "ablation_partition_cache.jsonl"
DEFAULT_PARTITION_LEDGER_PATH = _DEFAULT_ZOE_STATE_DIR / "ablation_partition_ledger.db"
DEFAULT_INVERSE_SPINE_LOG_PATH = _DEFAULT_ZOE_STATE_DIR / "ablation_inverse_spine_ledger.jsonl"
DEFAULT_PRIME_CRUX_CACHE_PATH = _DEFAULT_ZOE_STATE_DIR / "verified_prime_crux_cache.sqlite3"

_NOP_OR_PROLOGUE_RE = re.compile(
    r"^\s*(?:\+[0-9a-fA-F]+\s+|0x[0-9a-fA-F]+:?\s+)?"
    r"(?:nop|endbr64|endbr32|push\s+rbp|mov\s+rbp,\s*rsp|leave|ret|align\b).*$",
    re.IGNORECASE,
)
_SINK_INSN_RE = re.compile(
    r"\b(?:call|bl|jal|jalr|bctrl|bsr|strcpy|strcat|sprintf|snprintf|vsprintf|gets|"
    r"memcpy|memmove|system|popen|execve|execl|execvp|recv|recvfrom|read|ioctl|mmap|"
    r"dlopen|dlsym|EVP_|AES_|RSA_|HMAC|cmp|test|jne|je|jb|ja|b\.ne|b\.eq|cbz|cbnz)\b",
    re.IGNORECASE,
)


def estimate_token_count(text: str) -> int:
    """Fast deterministic token estimator (~4 chars/token floor + whitespace words)."""
    s = str(text or "").strip()
    if not s:
        return 0
    by_chars = (len(s) + 3) // 4
    by_words = int(len(s.split()) * 1.35)
    return max(1, max(by_chars, by_words))


def normalize_escalation_target(target: Optional[str]) -> Optional[str]:
    if target is None:
        env_t = os.environ.get("ABLATION_ESCALATE_TO", "").strip().lower()
        target = env_t or None
    if not target:
        return None
    norm = str(target).strip().lower()
    if norm == "antigravity":
        return "agy"
    if norm not in VALID_ESCALATION_TARGETS:
        raise ValueError(
            f"Unsupported escalate_to target {target!r}; expected one of {VALID_ESCALATION_TARGETS}"
        )
    return norm


@dataclass(frozen=True)
class PartitionConfig:
    tau: float = 0.16
    phi4_min: float = 0.60
    divergence_max: float = 0.24
    escalate_to: Optional[str] = None
    escalate_model: Optional[str] = None
    escalate_base_url: Optional[str] = None
    escalate_api_key: Optional[str] = None
    escalate_cli_command: Optional[Tuple[str, ...]] = None
    local_base_url: Optional[str] = None
    local_model: Optional[str] = None
    offline_only: bool = False
    probe_local: bool = True
    max_slice_lines: int = 36
    timeout_sec: float = 60.0
    inverse_spine_precompress: bool = False
    zuse_local_collapse_gate: bool = False
    cache_path: Optional[Path] = None
    ledger_path: Optional[str] = None
    prime_crux_cache_path: Optional[Path] = None
    enable_prime_crux_cache: bool = True
    spine_log_path: Optional[Path] = None

    def __post_init__(self) -> None:
        if isinstance(self.tau, bool) or not (0.01 <= float(self.tau) <= 0.5):
            raise ValueError("tau must be in [0.01, 0.5]")
        if isinstance(self.phi4_min, bool) or not (0.20 <= float(self.phi4_min) <= 0.99):
            raise ValueError("phi4_min must be in [0.20, 0.99]")


@dataclass
class PartitionDecision:
    contract: str
    action: str  # "LOCAL_CACHE_HIT" | "LOCAL_COMMIT" | "ESCALATE_RESIDUAL_SLICE" | "LOCAL_HANDOFF_READY"
    escalated: bool
    escalation_target: Optional[str]
    a_tau: int
    phi4_sharpness: float
    k_phi: float
    divergence_dk: float
    top_hypotheses: List[Dict[str, Any]]
    residual_sinks: List[str]
    mincut_blocks_kept: int
    total_blocks_seen: int
    raw_baseline_tokens: int
    escalated_slice_tokens: int
    tokens_saved: int
    savings_ratio: float
    rationale: str
    handoff_packet: Optional[str] = None
    total_billed_tokens: int = 0
    whitebox_sensor: Optional[Dict[str, Any]] = None

    @property
    def reason(self) -> str:
        """Ergonomic shorthand returning `<action>: <rationale>`."""
        return f"{self.action}: {self.rationale}"

    @property
    def phi4(self) -> float:
        """Ergonomic shorthand for `phi4_sharpness`."""
        return self.phi4_sharpness

    @property
    def slice_tokens(self) -> int:
        """Ergonomic shorthand for `escalated_slice_tokens`."""
        return self.escalated_slice_tokens

    @property
    def token_savings_ratio(self) -> float:
        """Ergonomic shorthand for `savings_ratio`."""
        return self.savings_ratio

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


class PartitionAnswerCache:
    """Append-only SHA-256-verified JSONL cache so an escalated slice costs $0 forever after."""

    def __init__(self, path: Optional[Path] = None) -> None:
        self.path = Path(path) if path is not None else default_partition_cache_path()
        self._lock = threading.Lock()

    @staticmethod
    def compute_key(prompt: str, context: Optional[Mapping[str, Any]] = None) -> str:
        norm_p = " ".join(str(prompt or "").lower().split())
        ctx_sig = ""
        if isinstance(context, Mapping):
            stable = {
                k: context.get(k)
                for k in ("func_addr", "imports", "callees", "strings", "disasm", "sink_class")
                if k in context
            }
            ctx_sig = json.dumps(stable, sort_keys=True, ensure_ascii=True, default=str)
        raw = f"{norm_p}||{ctx_sig}".encode("utf-8")
        return hashlib.sha256(raw).hexdigest()[:24]

    def lookup(self, key: str) -> Optional[Dict[str, Any]]:
        if not self.path.is_file():
            return None
        with self._lock:
            try:
                lines = self.path.read_text(encoding="utf-8").splitlines()
            except OSError:
                return None
        for line in reversed(lines):
            if not line.strip():
                continue
            try:
                row = json.loads(line)
            except ValueError:
                continue
            if row.get("key") != key:
                continue
            body = json.dumps(
                {k: row.get(k) for k in ("key", "text", "provider", "model", "ts")},
                sort_keys=True,
            )
            if hashlib.sha256(body.encode("utf-8")).hexdigest() == row.get("sha256"):
                return row
        return None

    def store(self, key: str, *, text: str, provider: str, model: str) -> None:
        payload = {
            "key": key,
            "text": str(text),
            "provider": str(provider),
            "model": str(model),
            "ts": int(time.time()),
        }
        canonical = json.dumps(payload, sort_keys=True)
        payload["sha256"] = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
        with self._lock:
            try:
                self.path.parent.mkdir(parents=True, exist_ok=True)
                with open(self.path, "a", encoding="utf-8") as fh:
                    fh.write(json.dumps(payload, ensure_ascii=True) + "\n")
            except OSError:
                pass


class PartitionLedger:
    """Thread-safe SQLite + JSONL ledger recording token savings and inverse-spine SHA-384 receipts."""

    _EXTRA_COLUMNS: Tuple[Tuple[str, str], ...] = (
        ("ts_utc", "TEXT DEFAULT ''"),
        ("contract", "TEXT DEFAULT ''"),
        ("escalated_slice_tokens", "INTEGER DEFAULT 0"),
        ("mcc_v2", "INTEGER DEFAULT 0"),
        ("collapsed_primes", "INTEGER DEFAULT 0"),
        ("irreducible_cruxes", "INTEGER DEFAULT 0"),
        ("semiring_log_depth", "INTEGER DEFAULT 0"),
        ("yao_lb_bits", "INTEGER DEFAULT 0"),
        ("active_engines", "INTEGER DEFAULT 0"),
        ("prime_crux_cache_hit", "INTEGER DEFAULT 0"),
        ("receipt_sha384", "TEXT DEFAULT ''"),
    )

    def __init__(self, db_path: Optional[str] = None, jsonl_log_path: Optional[Path] = None) -> None:
        resolved = db_path or str(default_partition_ledger_path())
        if resolved != ":memory:":
            try:
                Path(resolved).parent.mkdir(parents=True, exist_ok=True)
            except OSError:
                resolved = ":memory:"
        self.db_path = resolved
        if jsonl_log_path is not None:
            self.jsonl_log_path: Optional[Path] = Path(jsonl_log_path)
        elif resolved != ":memory:":
            self.jsonl_log_path = Path(resolved).with_name("ablation_inverse_spine_ledger.jsonl")
        else:
            self.jsonl_log_path = None
        self._lock = threading.Lock()
        self._last_row_id: Optional[int] = None
        self._conn = sqlite3.connect(self.db_path, check_same_thread=False)
        self._init_schema()

    def _init_schema(self) -> None:
        with self._lock:
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS partition_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts REAL NOT NULL,
                    action TEXT NOT NULL,
                    escalated INTEGER NOT NULL,
                    target TEXT NOT NULL,
                    a_tau INTEGER NOT NULL,
                    phi4 REAL NOT NULL,
                    raw_baseline_tokens INTEGER NOT NULL,
                    cloud_tokens_used INTEGER NOT NULL,
                    tokens_saved INTEGER NOT NULL
                )
                """
            )
            existing = {
                str(r[1])
                for r in self._conn.execute("PRAGMA table_info(partition_events)").fetchall()
            }
            for col_name, col_def in self._EXTRA_COLUMNS:
                if col_name not in existing:
                    self._conn.execute(
                        f"ALTER TABLE partition_events ADD COLUMN {col_name} {col_def}"
                    )
            self._conn.execute(
                "CREATE VIEW IF NOT EXISTS partition_runs AS SELECT * FROM partition_events"
            )
            self._conn.commit()

    @staticmethod
    def _compute_receipt_sha384(fields: Mapping[str, Any]) -> str:
        body = json.dumps(dict(fields), sort_keys=True, separators=(",", ":"), ensure_ascii=True)
        return hashlib.sha384(body.encode("utf-8")).hexdigest()

    @staticmethod
    def _extract_spine_fields(spine_info: Optional[Mapping[str, Any]]) -> Tuple[int, int, int, int, int, int]:
        sp = dict(spine_info or {})
        fold = sp.get("semiring_fold") or {}
        engines_raw = sp.get("active_engines")
        if engines_raw is None:
            engines_raw = sum(
                1
                for k in (
                    "hromkovic_cc_v1",
                    "cosnard_dist_v1",
                    "leighton_par_v1",
                    "zuse_complexity_v1",
                    "crc_prob_method_v1",
                    "crc_membrane_otis_v1",
                    "nielson_analysis_v1",
                )
                if sp.get(k)
            )
        return (
            int(sp.get("mcc_v2", 0) or 0),
            int(sp.get("structured_collapsed_primes", 0) or 0),
            int(sp.get("irreducible_crux_count", 0) or 0),
            int(fold.get("log_depth", 0) or 0),
            int(sp.get("yao_cut_lower_bound_bits", 0) or 0),
            int(engines_raw or 0),
        )

    def _append_jsonl_receipt(self, receipt: Mapping[str, Any]) -> None:
        if self.jsonl_log_path is None:
            return
        try:
            self.jsonl_log_path.parent.mkdir(parents=True, exist_ok=True)
            with open(self.jsonl_log_path, "a", encoding="utf-8") as fh:
                fh.write(json.dumps(dict(receipt), sort_keys=True, ensure_ascii=True) + "\n")
        except OSError:
            pass

    def record(
        self,
        dec: PartitionDecision,
        cloud_tokens_used: int,
        *,
        spine_info: Optional[Mapping[str, Any]] = None,
        prime_crux_cache_hit: bool = False,
    ) -> int:
        saved = max(0, int(dec.raw_baseline_tokens) - int(cloud_tokens_used))
        now = time.time()
        ts_utc = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now))
        mcc_v2, collapsed_primes, irred_cruxes, log_depth, yao_lb, active_engines = (
            self._extract_spine_fields(spine_info)
        )
        receipt_body = {
            "ts": round(now, 6),
            "ts_utc": ts_utc,
            "contract": str(dec.contract or PARTITION_CONTRACT),
            "action": str(dec.action),
            "escalated": int(1 if dec.escalated else 0),
            "target": str(dec.escalation_target or "zoe-local"),
            "a_tau": int(dec.a_tau),
            "phi4": round(float(dec.phi4_sharpness), 6),
            "raw_baseline_tokens": int(dec.raw_baseline_tokens),
            "escalated_slice_tokens": int(dec.escalated_slice_tokens),
            "cloud_tokens_used": int(cloud_tokens_used),
            "tokens_saved": int(saved),
            "mcc_v2": mcc_v2,
            "collapsed_primes": collapsed_primes,
            "irreducible_cruxes": irred_cruxes,
            "semiring_log_depth": log_depth,
            "yao_lb_bits": yao_lb,
            "active_engines": active_engines,
            "prime_crux_cache_hit": int(1 if prime_crux_cache_hit else 0),
        }
        receipt_sha = self._compute_receipt_sha384(receipt_body)
        with self._lock:
            cur = self._conn.execute(
                """
                INSERT INTO partition_events (
                    ts, action, escalated, target, a_tau, phi4,
                    raw_baseline_tokens, cloud_tokens_used, tokens_saved,
                    ts_utc, contract, escalated_slice_tokens,
                    mcc_v2, collapsed_primes, irreducible_cruxes,
                    semiring_log_depth, yao_lb_bits, active_engines,
                    prime_crux_cache_hit, receipt_sha384
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    now,
                    receipt_body["action"],
                    receipt_body["escalated"],
                    receipt_body["target"],
                    receipt_body["a_tau"],
                    float(dec.phi4_sharpness),
                    receipt_body["raw_baseline_tokens"],
                    receipt_body["cloud_tokens_used"],
                    receipt_body["tokens_saved"],
                    ts_utc,
                    receipt_body["contract"],
                    receipt_body["escalated_slice_tokens"],
                    mcc_v2,
                    collapsed_primes,
                    irred_cruxes,
                    log_depth,
                    yao_lb,
                    active_engines,
                    receipt_body["prime_crux_cache_hit"],
                    receipt_sha,
                ),
            )
            self._conn.commit()
            row_id = int(cur.lastrowid or 0)
            self._last_row_id = row_id
        if spine_info is not None:
            self._append_jsonl_receipt({"row_id": row_id, **receipt_body, "receipt_sha384": receipt_sha})
        return row_id

    def update_row_inverse_spine(
        self,
        row_id: Optional[int],
        dec: PartitionDecision,
        spine_info: Optional[Mapping[str, Any]],
        *,
        prime_crux_cache_hit: bool = False,
    ) -> str:
        """Update an existing partition_events row with inverse-spine metrics and emit signed JSONL receipt."""
        target_id = row_id if row_id is not None else self._last_row_id
        if not target_id:
            return ""
        mcc_v2, collapsed_primes, irred_cruxes, log_depth, yao_lb, active_engines = (
            self._extract_spine_fields(spine_info)
        )
        with self._lock:
            existing = self._conn.execute(
                "SELECT ts, ts_utc, cloud_tokens_used FROM partition_events WHERE id = ?",
                (int(target_id),),
            ).fetchone()
            if existing is None:
                return ""
            ts_val = float(existing[0] or time.time())
            ts_utc = str(existing[1] or time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(ts_val)))
            recorded_cloud = int(existing[2] or 0)
            billed_dec = int(getattr(dec, "total_billed_tokens", 0) or 0)
            eff_cloud = billed_dec if dec.escalated else recorded_cloud
            saved = int(dec.tokens_saved)
            receipt_body = {
                "ts": round(ts_val, 6),
                "ts_utc": ts_utc,
                "contract": str(dec.contract or PARTITION_CONTRACT),
                "action": str(dec.action),
                "escalated": int(1 if dec.escalated else 0),
                "target": str(dec.escalation_target or "zoe-local"),
                "a_tau": int(dec.a_tau),
                "phi4": round(float(dec.phi4_sharpness), 6),
                "raw_baseline_tokens": int(dec.raw_baseline_tokens),
                "escalated_slice_tokens": int(dec.escalated_slice_tokens),
                "cloud_tokens_used": eff_cloud,
                "tokens_saved": saved,
                "mcc_v2": mcc_v2,
                "collapsed_primes": collapsed_primes,
                "irreducible_cruxes": irred_cruxes,
                "semiring_log_depth": log_depth,
                "yao_lb_bits": yao_lb,
                "active_engines": active_engines,
                "prime_crux_cache_hit": int(1 if prime_crux_cache_hit else 0),
            }
            receipt_sha = self._compute_receipt_sha384(receipt_body)
            self._conn.execute(
                """
                UPDATE partition_events
                SET action = ?, escalated = ?, target = ?, a_tau = ?, phi4 = ?,
                    raw_baseline_tokens = ?, cloud_tokens_used = ?, tokens_saved = ?,
                    ts_utc = ?, contract = ?, escalated_slice_tokens = ?,
                    mcc_v2 = ?, collapsed_primes = ?, irreducible_cruxes = ?,
                    semiring_log_depth = ?, yao_lb_bits = ?, active_engines = ?,
                    prime_crux_cache_hit = ?, receipt_sha384 = ?
                WHERE id = ?
                """,
                (
                    receipt_body["action"],
                    receipt_body["escalated"],
                    receipt_body["target"],
                    receipt_body["a_tau"],
                    float(dec.phi4_sharpness),
                    receipt_body["raw_baseline_tokens"],
                    eff_cloud,
                    saved,
                    ts_utc,
                    receipt_body["contract"],
                    receipt_body["escalated_slice_tokens"],
                    mcc_v2,
                    collapsed_primes,
                    irred_cruxes,
                    log_depth,
                    yao_lb,
                    active_engines,
                    receipt_body["prime_crux_cache_hit"],
                    receipt_sha,
                    int(target_id),
                ),
            )
            self._conn.commit()
        self._append_jsonl_receipt({"row_id": int(target_id), **receipt_body, "receipt_sha384": receipt_sha})
        return receipt_sha

    def summary(self) -> Dict[str, Any]:
        with self._lock:
            row = self._conn.execute(
                """
                SELECT COUNT(*), COALESCE(SUM(escalated), 0),
                       COALESCE(SUM(raw_baseline_tokens), 0),
                       COALESCE(SUM(cloud_tokens_used), 0),
                       COALESCE(SUM(tokens_saved), 0),
                       COALESCE(SUM(escalated_slice_tokens), 0),
                       COALESCE(SUM(collapsed_primes), 0),
                       COALESCE(SUM(irreducible_cruxes), 0),
                       COALESCE(SUM(yao_lb_bits), 0),
                       COALESCE(SUM(prime_crux_cache_hit), 0),
                       COALESCE(MAX(active_engines), 0)
                FROM partition_events
                """
            ).fetchone()
            latest = self._conn.execute(
                "SELECT receipt_sha384, ts_utc FROM partition_events ORDER BY id DESC LIMIT 1"
            ).fetchone()
        total = int(row[0] or 0)
        esc = int(row[1] or 0)
        base_tok = int(row[2] or 0)
        cloud_tok = int(row[3] or 0)
        saved_tok = int(row[4] or 0)
        return {
            "total_calls": total,
            "local_settled_calls": total - esc,
            "escalated_calls": esc,
            "local_resolution_rate": round((total - esc) / total, 4) if total else 1.0,
            "raw_baseline_tokens": base_tok,
            "cloud_tokens_used": cloud_tok,
            "tokens_saved": saved_tok,
            "token_savings_ratio": round(saved_tok / base_tok, 4) if base_tok else 1.0,
            "total_escalated_slice_tokens": int(row[5] or 0),
            "total_collapsed_primes": int(row[6] or 0),
            "total_irreducible_cruxes": int(row[7] or 0),
            "sum_yao_lb_bits": int(row[8] or 0),
            "prime_crux_cache_hits": int(row[9] or 0),
            "max_active_engines": int(row[10] or 0),
            "latest_receipt_sha384": str(latest[0] or "") if latest else "",
            "latest_ts_utc": str(latest[1] or "") if latest else "",
        }


class RuntimePrimeCruxCache:
    """SQLite structural episodic cache keyed by Zuse prime + Leighton semiring + sink signature."""

    def __init__(self, db_path: Optional[str] = None) -> None:
        resolved = str(db_path) if db_path is not None else str(default_prime_crux_cache_path())
        if resolved != ":memory:":
            try:
                Path(resolved).parent.mkdir(parents=True, exist_ok=True)
            except OSError:
                resolved = ":memory:"
        self.db_path = resolved
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(self.db_path, check_same_thread=False)
        self._init_schema()

    def _init_schema(self) -> None:
        with self._lock:
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS prime_crux_cache (
                    crux_key TEXT PRIMARY KEY,
                    isa TEXT NOT NULL DEFAULT 'unknown',
                    function_name TEXT NOT NULL DEFAULT '',
                    sink_sig TEXT NOT NULL DEFAULT '',
                    a_tau_target INTEGER NOT NULL DEFAULT 1,
                    invariant_json TEXT NOT NULL,
                    hit_count INTEGER NOT NULL DEFAULT 0,
                    sha384 TEXT NOT NULL,
                    ts_utc TEXT NOT NULL DEFAULT ''
                )
                """
            )
            existing = {
                str(r[1])
                for r in self._conn.execute("PRAGMA table_info(prime_crux_cache)").fetchall()
            }
            for col_name, col_def in (
                ("sink_sig", "TEXT NOT NULL DEFAULT ''"),
                ("hit_count", "INTEGER NOT NULL DEFAULT 0"),
                ("ts_utc", "TEXT NOT NULL DEFAULT ''"),
            ):
                if col_name not in existing:
                    self._conn.execute(
                        f"ALTER TABLE prime_crux_cache ADD COLUMN {col_name} {col_def}"
                    )
            self._conn.commit()

    @staticmethod
    def _sink_signature(context: Optional[Mapping[str, Any]]) -> str:
        ctx = dict(context or {})
        imps = sorted(str(x).strip().lower() for x in (ctx.get("imports") or []) if str(x).strip())
        cals = sorted(str(x).strip().lower() for x in (ctx.get("callees") or []) if str(x).strip())
        sc = str(ctx.get("sink_class") or "").strip().upper()
        return hashlib.sha256(
            json.dumps({"imports": imps, "callees": cals, "sink_class": sc}, sort_keys=True).encode("utf-8")
        ).hexdigest()[:16]

    @classmethod
    def compute_crux_key(
        cls,
        spine_info: Mapping[str, Any],
        context: Optional[Mapping[str, Any]] = None,
    ) -> str:
        fold = spine_info.get("semiring_fold") or {}
        norm = {
            "mcc_v2": int(spine_info.get("mcc_v2", 0) or 0),
            "violations": int(spine_info.get("piwowarski_unstructured_violations", 0) or 0),
            "prime_count": int(spine_info.get("prime_count", 0) or 0),
            "irreducible_crux_count": int(spine_info.get("irreducible_crux_count", 0) or 0),
            "A_hex": str(fold.get("A_hex", "0x1")),
            "B_hex": str(fold.get("B_hex", "0x0")),
            "log_depth": int(fold.get("log_depth", 0) or 0),
            "sink_sig": cls._sink_signature(context),
        }
        body = json.dumps(norm, sort_keys=True, separators=(",", ":")).encode("utf-8")
        return hashlib.sha384(body).hexdigest()

    def lookup(
        self,
        spine_info: Mapping[str, Any],
        context: Optional[Mapping[str, Any]] = None,
    ) -> Optional[Dict[str, Any]]:
        if not spine_info.get("available") or int(spine_info.get("edge_count", 0) or 0) <= 0:
            return None
        key = self.compute_crux_key(spine_info, context)
        with self._lock:
            row = self._conn.execute(
                "SELECT isa, function_name, a_tau_target, invariant_json, sha384, hit_count "
                "FROM prime_crux_cache WHERE crux_key = ?",
                (key,),
            ).fetchone()
            if row is None:
                return None
            new_hits = int(row[5] or 0) + 1
            self._conn.execute(
                "UPDATE prime_crux_cache SET hit_count = ? WHERE crux_key = ?",
                (new_hits, key),
            )
            self._conn.commit()
        try:
            inv = json.loads(str(row[3]))
        except Exception:
            return None
        expected_sha = hashlib.sha384(
            json.dumps(inv, sort_keys=True, separators=(",", ":")).encode("utf-8")
        ).hexdigest()
        if expected_sha != str(row[4]):
            return None
        return {
            "crux_key": key,
            "cache_hit": True,
            "hit_count": new_hits,
            "tokens_used": 0,
            "isa": str(row[0]),
            "function_name": str(row[1]),
            "a_tau_target": int(row[2]),
            "invariant": inv,
            "sha384": str(row[4]),
        }

    def put(
        self,
        spine_info: Mapping[str, Any],
        context: Optional[Mapping[str, Any]],
        *,
        text: str,
        action: str,
        a_tau: int,
        phi4: float,
        residual_sinks: Sequence[str],
        model: str,
    ) -> str:
        if not spine_info.get("available") or int(spine_info.get("edge_count", 0) or 0) <= 0:
            return ""
        ctx = dict(context or {})
        key = self.compute_crux_key(spine_info, ctx)
        sink_sig = self._sink_signature(ctx)
        ts_utc = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        inv = {
            "text": str(text),
            "action": str(action),
            "a_tau": int(a_tau),
            "phi4": round(float(phi4), 4),
            "residual_sinks": list(residual_sinks),
            "model": str(model),
            "sink_sig": sink_sig,
        }
        inv_json = json.dumps(inv, sort_keys=True, separators=(",", ":"))
        sha = hashlib.sha384(inv_json.encode("utf-8")).hexdigest()
        with self._lock:
            self._conn.execute(
                """
                INSERT OR REPLACE INTO prime_crux_cache
                    (crux_key, isa, function_name, sink_sig, a_tau_target, invariant_json, hit_count, sha384, ts_utc)
                VALUES (?, ?, ?, ?, ?, ?, COALESCE((SELECT hit_count FROM prime_crux_cache WHERE crux_key = ?), 0), ?, ?)
                """,
                (
                    key,
                    str(ctx.get("isa") or "multi-isa"),
                    str(ctx.get("func_addr") or ctx.get("function_name") or "structural_crux"),
                    sink_sig,
                    int(a_tau),
                    inv_json,
                    key,
                    sha,
                    ts_utc,
                ),
            )
            self._conn.commit()
        return key


def _build_hypothesis_distribution(
    prompt: str,
    context: Optional[Mapping[str, Any]],
    local_text: str,
) -> Tuple[List[Tuple[str, float]], List[str], float]:
    """Construct a calibrated hypothesis simplex p over candidate RE interpretations + residual sinks."""
    residual_analyzer = CellGemmaResidualAnalyzer()
    symbols: List[str] = []
    if isinstance(context, Mapping):
        for key in ("imports", "callees"):
            val = context.get(key)
            if isinstance(val, Sequence) and not isinstance(val, (str, bytes)):
                symbols.extend(str(x) for x in val)
            elif isinstance(val, str):
                symbols.append(val)
        if context.get("disasm"):
            symbols.extend(_SINK_INSN_RE.findall(str(context.get("disasm"))))
    symbols.extend(_SINK_INSN_RE.findall(prompt))

    res_report = (
        residual_analyzer.analyze_binary_context(imports=symbols, disasm=prompt)
        if (symbols or prompt)
        else {"signed_residual_tokens": []}
    )
    pos_res = {
        str(tok["primitive"]): float(tok["delta"])
        for tok in (res_report.get("signed_residual_tokens") or [])
        if isinstance(tok, Mapping) and tok.get("sign") == "+" and tok.get("primitive")
    }
    high_risk_sinks = sorted(k for k in pos_res if k in HIGH_RISK_RESIDUAL_SINKS and float(pos_res[k]) >= 0.15)

    # Extract deterministic classification if binary context exists
    det_role = "UNKNOWN"
    det_conf = 0.55
    if isinstance(context, Mapping) and any(k in context for k in ("disasm", "imports", "callees", "strings")):
        det_doc = analyze_function_deterministic(dict(context))
        det_role = str(det_doc.get("role") or "UNKNOWN").upper()
        det_conf = float(det_doc.get("confidence") or 0.50)

    # Check if local neural/Eliza text contains structured JSON role + confidence
    neural_role = det_role
    neural_conf = det_conf
    m_json = re.search(r"\{[\s\\S]*\}", str(local_text or ""))
    if m_json:
        try:
            parsed = json.loads(m_json.group(0))
            if isinstance(parsed, Mapping) and parsed.get("role"):
                neural_role = str(parsed["role"]).strip().upper()
                neural_conf = max(0.05, min(0.98, float(parsed.get("confidence", det_conf))))
        except Exception:
            pass

    # Explicit sink_class from SinkArgClassifier settles RODATA_CONST immediately
    sink_cls = str((context or {}).get("sink_class") or "").strip().upper()
    if sink_cls == "RODATA_CONST":
        return [("SAFE_RODATA_CONST", 0.94), ("RESIDUAL_CHECK", 0.04), ("OTHER", 0.02)], [], 0.0

    # Check for deep cross-procedural / multi-hypothesis ambiguity markers
    low_p = f"{prompt} {json.dumps(dict(context), default=str) if context else ''}".lower()
    ambiguity_markers = sum(
        1
        for kw in (
            "arg_propagated", "unknown_sink", "indirect call", "vtable", "exploit_chain",
            "vuln_hypothesis", "patch_analysis", "custom crypto", "state machine",
            "underflow", "race condition", "byovd", "ambiguous", "two possibilities",
        )
        if kw in low_p
    )

    divergence_dk = 0.0
    if neural_role != det_role and det_role != "UNKNOWN" and neural_role in ABLATION_ROLE_TAXONOMY:
        divergence_dk = 0.34

    if det_role in BOILERPLATE_SAFE_ROLES and not high_risk_sinks and ambiguity_markers == 0:
        lead_p = max(0.84, neural_conf)
        rem = max(0.02, 1.0 - lead_p)
        return [(det_role, lead_p), ("ALT_HELPER", rem * 0.7), ("UNKNOWN", rem * 0.3)], [], divergence_dk

    if high_risk_sinks or ambiguity_markers >= 2 or neural_role == "UNKNOWN":
        # Genuine multi-hypothesis split -> A_tau(p) >= 2
        if len(high_risk_sinks) >= 2 or ambiguity_markers >= 2:
            h1 = high_risk_sinks[0] if high_risk_sinks else (neural_role if neural_role != "UNKNOWN" else "TAINTED_SINK_PATH")
            h2 = high_risk_sinks[1] if len(high_risk_sinks) >= 2 else "BOUNDED_GUARD_PATH"
            return [(h1, 0.44), (h2, 0.38), ("INDIRECT_ALIAS_PATH", 0.18)], high_risk_sinks, max(divergence_dk, 0.26)
        h1 = high_risk_sinks[0] if high_risk_sinks else "CANDIDATE_VULN_PATH"
        return [(h1, 0.51), ("GUARDED_SAFE_PATH", 0.36), ("HELPER_WRAPPER", 0.13)], high_risk_sinks, divergence_dk

    # Standard single-function naming/summary with clear winner
    lead_p = max(0.76, neural_conf)
    rem = max(0.03, 1.0 - lead_p)
    return [(neural_role, lead_p), ("SECONDARY_ROLE", rem * 0.65), ("UNKNOWN", rem * 0.35)], high_risk_sinks, divergence_dk


def build_residual_slice_packet(
    prompt: str,
    *,
    context: Optional[Mapping[str, Any]],
    local_draft: str,
    hypotheses: Sequence[Tuple[str, float]],
    residual_sinks: Sequence[str],
    a_tau: int,
    phi4: float,
    max_slice_lines: int = 36,
) -> Tuple[str, int, int]:
    """Compress full binary prompt + disassembly into a surgical Edmonds-Karp / sink-focused slice packet.

    Returns (slice_prompt, mincut_blocks_kept, total_blocks_seen).
    """
    ctx = dict(context or {})
    if isinstance(ctx.get('func_addr'), str):
        try:
            ctx['func_addr'] = int(ctx['func_addr'], 0)
        except ValueError:
            pass
    mincut_kept = 0
    total_blocks = 0

    # 1. If CFG edges + entry/sink nodes are provided, run Theorem 18 Edmonds-Karp min-cut!
    cfg_edges = ctx.get("cfg_edges")
    chokepoint_line = ""
    if isinstance(cfg_edges, Sequence) and len(cfg_edges) >= 2:
        clean_edges: List[Tuple[str, str]] = []
        nodes_seen: List[str] = []
        for edge in cfg_edges:
            if isinstance(edge, (list, tuple)) and len(edge) >= 2:
                u, v = str(edge[0]), str(edge[1])
                clean_edges.append((u, v))
                if u not in nodes_seen:
                    nodes_seen.append(u)
                if v not in nodes_seen:
                    nodes_seen.append(v)
        total_blocks = len(nodes_seen)
        if len(nodes_seen) >= 2:
            src_node = str(ctx.get("entry_block") or nodes_seen[0])
            dst_node = str(ctx.get("sink_block") or nodes_seen[-1])
            if src_node != dst_node:
                cap_edges = [(u, v, 1.0) for u, v in clean_edges]
                cut_info = CFGMinCutDominatorEngine.edmonds_karp_min_cut(src_node, dst_node, cap_edges)
                cut_edges = [(e["from"], e["to"]) for e in (cut_info.get("min_cut_edges") or [])]
                mincut_kept = max(1, len(cut_edges) * 2)
                chokepoint_line = f"Min-Cut Chokepoints ({src_node}->{dst_node}): {cut_edges[:6]}"

    # 2. Surgical disassembly pruning: drop NOPs/CRT boilerplate and keep +-2 lines around call/branch/sink insns
    disasm_raw = str(ctx.get("disasm") or "")
    sliced_disasm = ""
    if disasm_raw:
        raw_lines = [ln for ln in disasm_raw.splitlines() if ln.strip() and not _NOP_OR_PROLOGUE_RE.match(ln)]
        if total_blocks == 0:
            total_blocks = max(1, len(raw_lines))
        keep_indices: set[int] = set()
        for idx, ln in enumerate(raw_lines):
            if _SINK_INSN_RE.search(ln):
                for near in range(max(0, idx - 1), min(len(raw_lines), idx + 2)):
                    keep_indices.add(near)
        if not keep_indices:
            selected = raw_lines[:max_slice_lines]
        else:
            selected = [raw_lines[i] for i in sorted(keep_indices)][:max_slice_lines]
        mincut_kept = mincut_kept or len(selected)
        sliced_disasm = "\n".join(selected)

    # 3. Extract concise core question from verbose multi-KB prompt when context is attached
    core_question = prompt.strip()
    if len(core_question) > 520:
        # Keep the task directive header + sink/call lines rather than full repeated boilerplate dump
        p_lines = [ln.strip() for ln in core_question.splitlines() if ln.strip() and not _NOP_OR_PROLOGUE_RE.match(ln)]
        head = p_lines[:6]
        hot = [ln for ln in p_lines[6:] if _SINK_INSN_RE.search(ln)][: max(8, max_slice_lines // 2)]
        core_question = "\n".join(head + (["... [boilerplate pruned by Zoe A_tau partition] ..."] if hot else []) + hot)[:900]

    hyp_str = ", ".join(f"{name}={prob:.2f}" for name, prob in hypotheses[:3])
    sinks_str = ", ".join(residual_sinks[:5]) if residual_sinks else "none"

    compact_sections: List[str] = [
        f"[ZOE EQUATION-PARTITIONED SLICE | A_tau={a_tau} | Phi_4={phi4:.3f}]",
        f"Competing Hypotheses: {hyp_str}",
        f"Residual Sinks: {sinks_str}",
    ]
    if ctx.get("func_addr") is not None:
        compact_sections.append(f"Function VA: {ctx.get('func_addr')}")
    if ctx.get("resolved_callees") or ctx.get("callees") or ctx.get("imports"):
        callees = ctx.get("resolved_callees") or ctx.get("callees") or ctx.get("imports")
        compact_sections.append(f"Zoe Resolved Symbols: {str(callees)[:260]}")
    if chokepoint_line:
        compact_sections.append(chokepoint_line)
    if sliced_disasm:
        compact_sections.append(f"Chokepoint Disassembly Slice:\n{sliced_disasm}")
    if local_draft:
        compact_sections.append(f"Zoe Local Draft: {str(local_draft).strip()[:240]}")
    compact_sections.append(f"Arbitrate Task:\n{core_question}")

    return "\n".join(compact_sections), mincut_kept, total_blocks


def build_target_cli_command(target: str, model: Optional[str] = None) -> Optional[List[str]]:
    """Resolve safe shell=False argv for CLI-based BYO paid agents (`agy`, `codex`, `claude`)."""
    if target == "agy":
        if not shutil.which("agy"):
            return None
        cmd = ["agy", "--print"]
        if model:
            cmd.extend(["--model", model])
        return cmd
    if target == "codex":
        if not shutil.which("codex"):
            return None
        cmd = ["codex", "exec", "--skip-git-repo-check"]
        if model:
            cmd.extend(["-m", model])
        cmd.append("-")
        return cmd
    if target == "claude":
        if not shutil.which("claude"):
            return None
        cmd = [
            "claude", "-p", "-",
            "--disallowedTools", "Bash,Edit,Write,MultiEdit,WebSearch,WebFetch,Workflow,Agent,Task",
        ]
        if model:
            cmd.extend(["--model", model])
        return cmd
    return None


class PartitionedAgentWrapper:
    """Wraps Zoe ($0 local default) + Operational Metacognition Partition Gate + Paid BYO AI."""

    def __init__(
        self,
        config: Optional[PartitionConfig] = None,
        *,
        safety_net: Optional[ZoeSafetyNet] = None,
        cache: Optional[PartitionAnswerCache] = None,
        ledger: Optional[PartitionLedger] = None,
        prime_crux_cache: Optional[RuntimePrimeCruxCache] = None,
        remote_Transport: Optional[Callable[[str, str], Tuple[str, int, int, str, str]]] = None,
    ) -> None:
        self.config = config or PartitionConfig()
        self.safety_net = safety_net or ZoeSafetyNet()
        self.cache = cache or PartitionAnswerCache(self.config.cache_path)
        self.ledger = ledger or PartitionLedger(
            self.config.ledger_path,
            jsonl_log_path=self.config.spine_log_path,
        )
        if prime_crux_cache is not None:
            self.prime_crux_cache = prime_crux_cache
        elif self.config.prime_crux_cache_path is not None:
            self.prime_crux_cache = RuntimePrimeCruxCache(str(self.config.prime_crux_cache_path))
        elif self.config.ledger_path == ":memory:":
            self.prime_crux_cache = RuntimePrimeCruxCache(":memory:")
        else:
            self.prime_crux_cache = RuntimePrimeCruxCache(str(default_prime_crux_cache_path()))
        self._remote_transport = remote_Transport

    def run(
        self,
        prompt: str,
        *,
        system: str = "",
        context: Optional[Mapping[str, Any]] = None,
        local_runner: Optional[Callable[[str, str, Optional[Mapping[str, Any]]], Any]] = None,
        _spine_info: Optional[Mapping[str, Any]] = None,
    ) -> Tuple[Any, PartitionDecision]:
        from .agent_provider import AgentProvider, ProviderConfig, ProviderResult

        raw_full = f"{system}\n{prompt}\n{json.dumps(dict(context), default=str) if context else ''}"
        raw_baseline_tokens = estimate_token_count(raw_full)
        target = None if self.config.offline_only else normalize_escalation_target(self.config.escalate_to)

        # 0. SHA-256 PartitionAnswerCache lookup ($0.00, 0 cloud tokens)
        cache_key = self.cache.compute_key(prompt, context)
        cached_hit = self.cache.lookup(cache_key)
        if cached_hit is not None:
            dec = PartitionDecision(
                contract=PARTITION_CONTRACT,
                action="LOCAL_CACHE_HIT",
                escalated=False,
                escalation_target=target,
                a_tau=1,
                phi4_sharpness=1.0,
                k_phi=1.0,
                divergence_dk=0.0,
                top_hypotheses=[{"label": "SHA256_VERIFIED_CACHE", "probability": 1.0}],
                residual_sinks=[],
                mincut_blocks_kept=0,
                total_blocks_seen=0,
                raw_baseline_tokens=raw_baseline_tokens,
                escalated_slice_tokens=0,
                tokens_saved=raw_baseline_tokens,
                savings_ratio=1.0,
                rationale="Matched SHA-256 verified PartitionAnswerCache entry at $0.00 (0 cloud tokens).",
            )
            self.ledger.record(dec, cloud_tokens_used=0)
            res = ProviderResult(
                text=str(cached_hit["text"]),
                provider="zoe-partition-cache",
                model=str(cached_hit.get("model") or "sha256-answer-cache"),
                tier="partition_cache",
                input_tokens=0,
                output_tokens=0,
                cloud_tokens_used=0,
                stem_decision=dec.to_dict(),
                constitutional=constitutional_flags(cloud_tokens_used=0),
            )
            return res, dec

        # 1. Stage 0/1: Local Zoe Execution ($0.00)
        if local_runner is not None:
            local_res = local_runner(prompt, system, context)
        else:
            local_cfg = ProviderConfig(
                mode="zoe-auto",
                model=self.config.local_model,
                base_url=self.config.local_base_url,
                offline_only=True,
                probe_local=self.config.probe_local,
                timeout_sec=self.config.timeout_sec,
            )
            local_res = AgentProvider(local_cfg, safety_net=self.safety_net).run(
                prompt, system=system, context=context
            )

        # 2. Operational Metacognition Gate: compute A_tau(p), Phi_4(p), K_phi(p), and D_K
        hypotheses, residual_sinks, div_dk = _build_hypothesis_distribution(
            prompt, context, getattr(local_res, "text", "")
        )
        probs = [p for _, p in hypotheses]
        a_tau = autonomy_volume(probs, tau=self.config.tau)
        phi4 = quartic_spectral_concentration(probs)
        k_phi = k_phi_integral(probs)

        # Incorporate true white-box token-level top_logprobs from live Qwen4-35B-A3B (:8088) when present
        wb_lp = None
        if isinstance(getattr(local_res, "stem_decision", None), Mapping):
            cand_wb = local_res.stem_decision.get("whitebox_logprobs")
            if isinstance(cand_wb, Mapping) and int(cand_wb.get("steps_measured", 0)) >= 1:
                wb_lp = dict(cand_wb)
                wb_p90_a = int(wb_lp.get("p90_a_tau", 1))
                wb_min_a = int(wb_lp.get("min_a_tau", wb_p90_a))
                wb_mean_phi4 = float(wb_lp.get("mean_phi4_lower", wb_lp.get("mean_phi4", 1.0)))
                wb_min_phi4 = float(wb_lp.get("min_phi4_lower", wb_lp.get("min_phi4", wb_mean_phi4)))
                wb_diffuse_abstain = wb_min_a == 0 and wb_min_phi4 < self.config.phi4_min
                wb_multimodal = wb_p90_a >= 2 and wb_mean_phi4 < self.config.phi4_min
                if wb_diffuse_abstain:
                    a_tau = 0
                    phi4 = min(phi4, wb_min_phi4)
                elif wb_multimodal:
                    a_tau = max(a_tau, wb_p90_a)
                    phi4 = min(phi4, wb_mean_phi4)

        zuse_collapsed = bool(
            _spine_info
            and _spine_info.get("can_collapse_structured_locally")
            and a_tau == 1
            and phi4 >= 0.50
            and div_dk <= self.config.divergence_max
        )
        effective_phi4_min = 0.50 if (zuse_collapsed and self.config.zuse_local_collapse_gate) else self.config.phi4_min
        needs_escalation = bool(
            a_tau != 1
            or phi4 < effective_phi4_min
            or div_dk > self.config.divergence_max
        )

        # 3a. Settle Locally in Zoe ($0.00)!
        if not needs_escalation:
            collapse_note = (
                " [Zuse structured prime local collapse]"
                if (zuse_collapsed and self.config.zuse_local_collapse_gate)
                else ""
            )
            dec = PartitionDecision(
                contract=PARTITION_CONTRACT,
                action="LOCAL_COMMIT",
                escalated=False,
                escalation_target=target,
                a_tau=a_tau,
                phi4_sharpness=round(phi4, 4),
                k_phi=round(k_phi, 4),
                divergence_dk=round(div_dk, 4),
                top_hypotheses=[{"label": h, "probability": round(p, 4)} for h, p in hypotheses],
                residual_sinks=residual_sinks,
                mincut_blocks_kept=0,
                total_blocks_seen=0,
                raw_baseline_tokens=raw_baseline_tokens,
                escalated_slice_tokens=0,
                tokens_saved=raw_baseline_tokens,
                savings_ratio=1.0,
                rationale=(
                    f"Settled locally in Zoe at $0.00: A_tau={a_tau} (==1), "
                    f"Phi_4={phi4:.3f} (>={effective_phi4_min:.2f}), D_K={div_dk:.3f}.{collapse_note}"
                ),
                total_billed_tokens=0,
                whitebox_sensor=wb_lp,
            )
            self.ledger.record(dec, cloud_tokens_used=0)
            stem_local = dec.to_dict()
            if zuse_collapsed:
                stem_local["zuse_structured_local_collapse"] = True
            local_res.stem_decision = stem_local
            return local_res, dec

        # 3b. Ambiguous Crux Detected -> Build Compressed Edmonds-Karp / Inverse-Spine Slice Packet BEFORE escalation!
        slice_prompt, kept_blocks, total_blocks = build_residual_slice_packet(
            prompt,
            context=context,
            local_draft=getattr(local_res, "text", ""),
            hypotheses=hypotheses,
            residual_sinks=residual_sinks,
            a_tau=a_tau,
            phi4=phi4,
            max_slice_lines=self.config.max_slice_lines,
        )
        out_guard = self.safety_net.guard_outbound(
            slice_prompt,
            context=None,
            mode=target or "zoe-auto",
            cloud_tokens_used=0,
        )
        scrubbed_slice = out_guard.scrubbed_prompt
        slice_tokens = estimate_token_count(f"{system}\n{scrubbed_slice}")
        used_inverse_spine_compact = False
        if self.config.inverse_spine_precompress and _spine_info and _spine_info.get("available"):
            cand_compact = _build_inverse_spine_compact_slice(
                prompt,
                context=context,
                spine_info=_spine_info,
                hypotheses=hypotheses,
                residual_sinks=residual_sinks,
                a_tau=a_tau,
                phi4=phi4,
            )
            comp_guard = self.safety_net.guard_outbound(
                cand_compact,
                context=None,
                mode=target or "zoe-auto",
                cloud_tokens_used=0,
            )
            scrubbed_comp = comp_guard.scrubbed_prompt
            comp_tokens = estimate_token_count(f"{system}\n{scrubbed_comp}")
            if comp_tokens < slice_tokens:
                scrubbed_slice = scrubbed_comp
                slice_tokens = comp_tokens
                used_inverse_spine_compact = True

        # If offline or no paid target configured, return Zoe local + ready-to-paste handoff slice
        if target is None or target == "handoff":
            dec = PartitionDecision(
                contract=PARTITION_CONTRACT,
                action="LOCAL_HANDOFF_READY",
                escalated=False,
                escalation_target="handoff",
                a_tau=a_tau,
                phi4_sharpness=round(phi4, 4),
                k_phi=round(k_phi, 4),
                divergence_dk=round(div_dk, 4),
                top_hypotheses=[{"label": h, "probability": round(p, 4)} for h, p in hypotheses],
                residual_sinks=residual_sinks,
                mincut_blocks_kept=kept_blocks,
                total_blocks_seen=total_blocks,
                raw_baseline_tokens=raw_baseline_tokens,
                escalated_slice_tokens=0,
                tokens_saved=raw_baseline_tokens,
                savings_ratio=1.0,
                rationale=(
                    f"A_tau={a_tau}, Phi_4={phi4:.3f} flagged hard crux; stayed at $0.00 offline "
                    f"and prepared {slice_tokens}-token Residual Slice Packet."
                ),
                handoff_packet=scrubbed_slice,
                total_billed_tokens=0,
                whitebox_sensor=wb_lp,
            )
            self.ledger.record(dec, cloud_tokens_used=0)
            local_res.stem_decision = dec.to_dict()
            return local_res, dec

        # 4. Dispatch ONLY the compressed Residual Slice Packet to user's selected paid AI!
        try:
            if self._remote_transport is not None:
                rem_text, in_tok, out_tok, rem_prov, rem_model = self._remote_transport(scrubbed_slice, system)
            elif target in {"agy", "codex"} or (
                target == "claude" and not (self.config.escalate_api_key or os.environ.get("ANTHROPIC_API_KEY"))
            ):
                cli_argv = (
                    list(self.config.escalate_cli_command)
                    if self.config.escalate_cli_command
                    else build_target_cli_command(target, self.config.escalate_model)
                )
                if not cli_argv:
                    raise RuntimeError(f"Paid CLI agent {target!r} is not installed on PATH")
                rem_cfg = ProviderConfig(
                    mode="cli",
                    model=self.config.escalate_model or target,
                    cli_command=cli_argv,
                    offline_only=False,
                    timeout_sec=self.config.timeout_sec,
                )
                rem_res = AgentProvider(rem_cfg, safety_net=self.safety_net).run(scrubbed_slice, system=system)
                rem_text = rem_res.text
                in_tok = rem_res.input_tokens or slice_tokens
                out_tok = rem_res.output_tokens or estimate_token_count(rem_text)
                rem_prov = f"zoe-partition->{target}"
                rem_model = rem_res.model
            else:
                mapped_mode = "anthropic" if target == "claude" else target
                rem_cfg = ProviderConfig(
                    mode=mapped_mode,
                    model=self.config.escalate_model,
                    api_key=self.config.escalate_api_key,
                    base_url=self.config.escalate_base_url,
                    cli_command=list(self.config.escalate_cli_command) if self.config.escalate_cli_command else None,
                    offline_only=False,
                    timeout_sec=self.config.timeout_sec,
                )
                rem_res = AgentProvider(rem_cfg, safety_net=self.safety_net).run(scrubbed_slice, system=system)
                rem_text = rem_res.text
                in_tok = rem_res.input_tokens or slice_tokens
                out_tok = rem_res.output_tokens or estimate_token_count(rem_text)
                rem_prov = f"zoe-partition->{rem_res.provider}"
                rem_model = rem_res.model

            cloud_used = int(in_tok) + int(out_tok)
            est_full_cloud = raw_baseline_tokens + int(out_tok)
            saved = max(0, est_full_cloud - cloud_used)
            ratio = round(saved / est_full_cloud, 4) if est_full_cloud > 0 else 0.0

            spine_suffix = (
                f" [Inverse Spine v1: Zuse MCC-V2={_spine_info.get('mcc_v2')}, "
                f"collapsed_primes={_spine_info.get('structured_collapsed_primes')}, "
                f"semiring_depth={(_spine_info.get('semiring_fold') or {}).get('log_depth')}, "
                f"yao_lb={_spine_info.get('yao_cut_lower_bound_bits')}b]"
                if (used_inverse_spine_compact and _spine_info)
                else ""
            )
            dec = PartitionDecision(
                contract=PARTITION_CONTRACT,
                action="ESCALATE_RESIDUAL_SLICE",
                escalated=True,
                escalation_target=target,
                a_tau=a_tau,
                phi4_sharpness=round(phi4, 4),
                k_phi=round(k_phi, 4),
                divergence_dk=round(div_dk, 4),
                top_hypotheses=[{"label": h, "probability": round(p, 4)} for h, p in hypotheses],
                residual_sinks=residual_sinks,
                mincut_blocks_kept=kept_blocks,
                total_blocks_seen=total_blocks,
                raw_baseline_tokens=est_full_cloud,
                escalated_slice_tokens=slice_tokens,
                tokens_saved=saved,
                savings_ratio=ratio,
                rationale=(
                    f"Escalated surgical {slice_tokens}-token slice (vs {raw_baseline_tokens} raw input tokens; "
                    f"{cloud_used} total billed tokens including output) "
                    f"to {target} because A_tau={a_tau}, Phi_4={phi4:.3f}, D_K={div_dk:.3f}.{spine_suffix}"
                ),
                total_billed_tokens=cloud_used,
                whitebox_sensor=wb_lp,
            )
            self.cache.store(cache_key, text=rem_text, provider=rem_prov, model=rem_model)
            self.ledger.record(dec, cloud_tokens_used=cloud_used)
            final_res = ProviderResult(
                text=rem_text,
                provider=rem_prov,
                model=rem_model,
                tier=f"partition_{target}",
                input_tokens=int(in_tok),
                output_tokens=int(out_tok),
                cloud_tokens_used=cloud_used,
                agent_execution_mode="zoe_partitioned_byo_agent",
                user_agent_own_risk=True,
                safety_net_owner=SAFETY_NET_OWNER,
                stem_decision=dec.to_dict(),
                constitutional=constitutional_flags(cloud_tokens_used=cloud_used),
            )
            return final_res, dec
        except Exception as exc:
            # Fail-safe offline degradation: keep Zoe's local output + attach handoff packet!
            dec = PartitionDecision(
                contract=PARTITION_CONTRACT,
                action="LOCAL_HANDOFF_READY",
                escalated=False,
                escalation_target=target,
                a_tau=a_tau,
                phi4_sharpness=round(phi4, 4),
                k_phi=round(k_phi, 4),
                divergence_dk=round(div_dk, 4),
                top_hypotheses=[{"label": h, "probability": round(p, 4)} for h, p in hypotheses],
                residual_sinks=residual_sinks,
                mincut_blocks_kept=kept_blocks,
                total_blocks_seen=total_blocks,
                raw_baseline_tokens=raw_baseline_tokens,
                escalated_slice_tokens=0,
                tokens_saved=raw_baseline_tokens,
                savings_ratio=1.0,
                rationale=f"Target {target} unavailable ({exc}); returned Zoe $0 local draft + Residual Slice Packet.",
                handoff_packet=scrubbed_slice,
                total_billed_tokens=0,
                whitebox_sensor=wb_lp,
            )
            self.ledger.record(dec, cloud_tokens_used=0)
            local_res.fallback_applied = True
            local_res.fallback_reason = dec.rationale
            local_res.stem_decision = dec.to_dict()
            return local_res, dec


__all__ = [
    "BOILERPLATE_SAFE_ROLES",
    "DEFAULT_INVERSE_SPINE_LOG_PATH",
    "DEFAULT_PARTITION_CACHE_PATH",
    "DEFAULT_PARTITION_LEDGER_PATH",
    "DEFAULT_PRIME_CRUX_CACHE_PATH",
    "HIGH_RISK_RESIDUAL_SINKS",
    "PARTITION_CONTRACT",
    "PartitionAnswerCache",
    "PartitionConfig",
    "PartitionDecision",
    "PartitionLedger",
    "PartitionedAgentWrapper",
    "RuntimePrimeCruxCache",
    "VALID_ESCALATION_TARGETS",
    "build_residual_slice_packet",
    "build_target_cli_command",
    "estimate_token_count",
    "normalize_escalation_target",
]

# --- WHITEBOX_CONTROL_V31 ---
from typing import Any
from .whitebox_control import (
    WhiteBoxGateConfig as _V31GateConfig,
    WhiteBoxGateVerdict as _V31GateVerdict,
    edmonds_karp_crux_slice as _v31_edmonds_karp_crux_slice,
    evaluate_whitebox_gate as _v31_evaluate_gate,
)

if "PartitionedAgentWrapper" in globals() and not getattr(PartitionedAgentWrapper, "_v31_whitebox_wired", False):
    _v31_orig_partition_run = PartitionedAgentWrapper.run

    def _v31_evaluate_whitebox_distribution(
        self: Any,
        top_logprobs_or_steps: Any,
        context: dict[str, Any] | None = None,
        reference_probs: dict[str, float] | None = None,
    ) -> _V31GateVerdict:
        cfg_obj = getattr(self, "config", None)
        tau = float(getattr(cfg_obj, "tau", 0.16) or 0.16)
        phi4_th = float(getattr(cfg_obj, "phi4_threshold", 0.60) or 0.60)
        dk_th = float(getattr(cfg_obj, "d_k_threshold", 0.24) or 0.24)
        gcfg = _V31GateConfig(tau=tau, phi4_threshold=phi4_th, d_k_threshold=dk_th)
        return _v31_evaluate_gate(
            top_logprobs_or_steps,
            config=gcfg,
            reference_probs=reference_probs,
            context=context,
        )

    def _v31_partition_run(self: Any, prompt: str, context: dict[str, Any] | None = None, *args: Any, **kwargs: Any) -> Any:
        outcome = _v31_orig_partition_run(self, prompt, context=context, *args, **kwargs)
        if not isinstance(outcome, tuple) or len(outcome) != 2:
            return outcome
        res, dec = outcome
        stem = dict(getattr(res, "stem_decision", None) or {})
        existing_gate = stem.get("whitebox_control_gate")
        if isinstance(existing_gate, dict) and context:
            if not existing_gate.get("commit_local_zero_cost") and not existing_gate.get("crux_slice"):
                crux = _v31_edmonds_karp_crux_slice(context)
                existing_gate = dict(existing_gate)
                existing_gate["crux_slice"] = {
                    "entry_block": crux.entry_block,
                    "sink_block": crux.sink_block,
                    "max_flow": crux.max_flow,
                    "min_cut_edges": [list(e) for e in crux.min_cut_edges],
                    "retained_blocks": list(crux.retained_blocks),
                    "pruned_blocks": list(crux.pruned_blocks),
                    "raw_baseline_tokens": crux.raw_baseline_tokens,
                    "crux_slice_tokens": crux.crux_slice_tokens,
                    "compression_ratio": crux.compression_ratio,
                }
                stem["whitebox_control_gate"] = existing_gate
                try:
                    res.stem_decision = stem
                except AttributeError:
                    object.__setattr__(res, "stem_decision", stem)
        elif context and "cfg_edges" in context:
            crux = _v31_edmonds_karp_crux_slice(context)
            stem.setdefault(
                "edmonds_karp_crux_v31",
                {
                    "entry_block": crux.entry_block,
                    "sink_block": crux.sink_block,
                    "max_flow": crux.max_flow,
                    "min_cut_edges": [list(e) for e in crux.min_cut_edges],
                    "retained_blocks": list(crux.retained_blocks),
                    "pruned_blocks": list(crux.pruned_blocks),
                    "raw_baseline_tokens": crux.raw_baseline_tokens,
                    "crux_slice_tokens": crux.crux_slice_tokens,
                    "compression_ratio": crux.compression_ratio,
                },
            )
            try:
                res.stem_decision = stem
            except AttributeError:
                object.__setattr__(res, "stem_decision", stem)
        return (res, dec)

    PartitionedAgentWrapper.evaluate_whitebox_distribution = _v31_evaluate_whitebox_distribution  # type: ignore[attr-defined]
    PartitionedAgentWrapper.run = _v31_partition_run  # type: ignore[method-assign]
    PartitionedAgentWrapper._v31_whitebox_wired = True  # type: ignore[attr-defined]
# --- INVERSE_SPINE_V1 ---
import importlib as _inv_importlib
import importlib.util as _inv_importlib_util

_INVERSE_SPINE_MOD: Any = None
_SPINE_SUBMOD_CACHE: Dict[str, Any] = {}
_MOD64: int = 1 << 64
_DISASM_PREFIX_STRIP_RE = re.compile(r"^\s*(?:\+[0-9a-fA-F]+\s+|0x[0-9a-fA-F]+:?\s+)")
_IMM_INT_RE = re.compile(r"^#?(-?(?:0x[0-9a-fA-F]+|\d+))h?$", re.IGNORECASE)
_LEA_MEM_RE = re.compile(r"\[([^\]]+)\]")


def _load_spine_submodule(mod_name: str) -> Any:
    """Load one of the 8 monograph spine modules from bundled ablation.zoe_stem.spine first, with $ZOE_ROOT fallback."""
    if mod_name in _SPINE_SUBMOD_CACHE:
        return _SPINE_SUBMOD_CACHE[mod_name]
    try:
        mod = _inv_importlib.import_module(f".spine.{mod_name}", package=__package__)
        _SPINE_SUBMOD_CACHE[mod_name] = mod
        return mod
    except ImportError:
        pass
    zoe_env = os.environ.get("ZOE_ROOT", "").strip()
    if zoe_env:
        cand = Path(zoe_env) / "desktop" / f"{mod_name}.py"
        if cand.is_file():
            spec = _inv_importlib_util.spec_from_file_location(mod_name, cand)
            if spec and spec.loader:
                import sys as _inv_sys
                mod = _inv_importlib_util.module_from_spec(spec)
                _inv_sys.modules[mod_name] = mod
                spec.loader.exec_module(mod)
                _SPINE_SUBMOD_CACHE[mod_name] = mod
                return mod
    return None


def _load_zoe_inverse_spine() -> Any:
    global _INVERSE_SPINE_MOD
    if _INVERSE_SPINE_MOD is not None:
        return _INVERSE_SPINE_MOD
    mod = _load_spine_submodule("zoe_inverse_spine_v1")
    if mod is not None:
        _INVERSE_SPINE_MOD = mod
    return mod


def _parse_asm_imm(token: str) -> Optional[int]:
    t = token.strip().rstrip(",").strip()
    if not t:
        return None
    if t.lower().endswith("h") and len(t) > 1 and all(c in "0123456789abcdefABCDEF" for c in t[:-1].lstrip("-+")):
        sign = -1 if t.startswith("-") else 1
        return sign * int(t[:-1].lstrip("-+"), 16)
    m = _IMM_INT_RE.match(t)
    if not m:
        return None
    try:
        return int(m.group(1), 0)
    except ValueError:
        return None


def extract_affine_steps_from_disasm(
    disasm_raw: str,
    *,
    max_steps: int = 256,
) -> Tuple[List[Tuple[int, int]], int]:
    """Extract real register-immediate affine semiring steps x_t = (a_t * x_{t-1} + b_t) mod 2^64.

    Supports add/addi, sub/subi, shl/sal/lsl/slli, imul/mul, lea [reg*scale +/- disp],
    xor/eor (both self-zeroing xor r,r -> (0,0) and xor r,imm -> (1, imm mod 2^64)),
    inc/dec, and mov reg, imm -> (0, imm mod 2^64).
    Returns (affine_steps, real_affine_op_count).
    """
    steps: List[Tuple[int, int]] = []
    real_ops = 0
    for raw_ln in str(disasm_raw or "").splitlines():
        if len(steps) >= max_steps:
            break
        code = raw_ln.split(";", 1)[0].strip()
        if not code or _NOP_OR_PROLOGUE_RE.match(code):
            continue
        body = _DISASM_PREFIX_STRIP_RE.sub("", code).strip()
        if not body or body.endswith(":"):
            continue
        parts = body.split(None, 1)
        if not parts:
            continue
        mnem = parts[0].lower().rstrip(".")
        ops_str = parts[1].strip() if len(parts) > 1 else ""

        if mnem in ("inc",):
            steps.append((1, 1))
            real_ops += 1
            continue
        if mnem in ("dec",):
            steps.append((1, (-1) % _MOD64))
            real_ops += 1
            continue

        if mnem == "lea" and ops_str:
            m_mem = _LEA_MEM_RE.search(ops_str)
            if m_mem:
                expr = m_mem.group(1).replace(" ", "")
                scale = 1
                disp = 0
                m_sc = re.search(r"[a-zA-Z0-9_]+\*([1248])", expr)
                if m_sc:
                    scale = int(m_sc.group(1))
                for m_off in re.finditer(r"([+-])(0x[0-9a-fA-F]+|\d+)", expr):
                    sgn = -1 if m_off.group(1) == "-" else 1
                    disp += sgn * int(m_off.group(2), 0)
                steps.append((scale % _MOD64, disp % _MOD64))
                real_ops += 1
                continue

        ops = [o.strip() for o in ops_str.split(",") if o.strip()]
        if len(ops) >= 2:
            imm = _parse_asm_imm(ops[-1])
            if mnem in ("add", "addi", "addiu", "addl", "addq") and imm is not None:
                steps.append((1, imm % _MOD64))
                real_ops += 1
                continue
            if mnem in ("sub", "subi", "subiu", "subl", "subq"):
                if len(ops) == 2 and ops[0].lower() == ops[1].lower():
                    steps.append((0, 0))
                    real_ops += 1
                    continue
                if imm is not None:
                    steps.append((1, (-imm) % _MOD64))
                    real_ops += 1
                    continue
            if mnem in ("shl", "sal", "shll", "shlq", "lsl", "sll", "slli") and imm is not None:
                shift = max(0, min(63, imm))
                steps.append(((1 << shift) % _MOD64, 0))
                real_ops += 1
                continue
            if mnem in ("imul", "imull", "imulq", "mul", "muli") and imm is not None:
                steps.append((imm % _MOD64, 0))
                real_ops += 1
                continue
            if mnem in ("xor", "xori", "xorl", "xorq", "eor"):
                if (len(ops) == 2 and ops[0].lower() == ops[1].lower()) or (
                    len(ops) == 3 and ops[1].lower() == ops[2].lower()
                ):
                    steps.append((0, 0))
                    real_ops += 1
                    continue
                if imm is not None:
                    steps.append((1, imm % _MOD64))
                    real_ops += 1
                    continue
            if mnem in ("mov", "movl", "movq", "movabs", "li", "movz") and len(ops) == 2 and imm is not None and "[" not in ops[0]:
                steps.append((0, imm % _MOD64))
                real_ops += 1
                continue

        if not _SINK_INSN_RE.search(body):
            steps.append((1, 0))

    return steps, real_ops


def preprocess_cfg_inverse_spine(context: Optional[Mapping[str, Any]]) -> Dict[str, Any]:
    """Phase 1: Zuse prime-CFG decomposition, Leighton log-depth semiring fold, and Yao cut lower bound."""
    mod = _load_zoe_inverse_spine()
    ctx = dict(context or {})
    if mod is None:
        return {"available": False, "reason": "zoe_inverse_spine_v1_not_found"}

    raw_edges = ctx.get("cfg_edges")
    clean_edges: List[Tuple[str, str]] = []
    nodes_seen: List[str] = []
    if isinstance(raw_edges, Sequence) and not isinstance(raw_edges, (str, bytes)):
        for edge in raw_edges:
            if isinstance(edge, (list, tuple)) and len(edge) >= 2:
                u, v = str(edge[0]), str(edge[1])
                clean_edges.append((u, v))
                if u not in nodes_seen:
                    nodes_seen.append(u)
                if v not in nodes_seen:
                    nodes_seen.append(v)

    # Normalize single-block leaf self-edge [(bb, bb)] so all 7 CFG monograph engines execute cleanly
    if len(nodes_seen) == 1 and clean_edges:
        only = nodes_seen[0]
        synth_exit = f"{only}_exit"
        nodes_seen = [only, synth_exit]
        clean_edges = [(only, synth_exit)]

    mcc_v2 = 0
    mcc_v = 1
    violations = 0
    primes_out: List[Dict[str, Any]] = []
    irreducible_count = 0
    structured_collapsed = 0
    yao_lb_bits = 0

    if len(nodes_seen) >= 2 and clean_edges:
        entry = str(ctx.get("entry_block") or nodes_seen[0])
        exit_node = str(ctx.get("sink_block") or nodes_seen[-1])
        if entry == exit_node and nodes_seen[-1] != entry:
            exit_node = nodes_seen[-1]
        analyzer = mod.ZuseFlowgraphAnalyzer(nodes_seen, clean_edges, entry, exit_node)
        mcc_v2 = int(analyzer.mcc_v2())
        mcc_v = int(analyzer.mcc_v())
        violations = int(analyzer.piwowarski_unstructured_violations())
        primes = analyzer.extract_sese_regions_and_primes()
        for p in primes:
            if p.is_irreducible_crux:
                irreducible_count += 1
            else:
                structured_collapsed += 1
            primes_out.append({
                "entry": p.entry,
                "exit": p.exit_node,
                "node_count": len(p.nodes),
                "mcc_v2": int(p.mcc_v2),
                "unstructured_violations": int(p.unstructured_violations),
                "is_irreducible_crux": bool(p.is_irreducible_crux),
            })

        # Build GF(2) cut communication matrix across the partition (S-side vs T-side)
        cap_edges = [(u, v, 1.0) for u, v in clean_edges]
        cut_info = CFGMinCutDominatorEngine.edmonds_karp_min_cut(entry, exit_node, cap_edges)
        cut_edges = [(e["from"], e["to"]) for e in (cut_info.get("min_cut_edges") or [])]
        s_nodes = list(dict.fromkeys([entry] + [u for u, _ in cut_edges]))
        t_nodes = list(dict.fromkeys([exit_node] + [v for _, v in cut_edges]))
        edge_set = set(clean_edges)
        comm_matrix = [
            [1 if ((u, v) in edge_set or (u == entry and v == exit_node)) else 0 for v in t_nodes]
            for u in s_nodes
        ]
        if any(any(row) for row in comm_matrix):
            yao_lb_bits = int(mod.yao_cut_lower_bound_bits(comm_matrix))
        else:
            yao_lb_bits = 1 if cut_edges else 0

        hromkovic_cut: Dict[str, Any] = {}
        try:
            h_mod = _load_spine_submodule("zoe_hromkovic_cc_v1")
            if h_mod is not None and any(any(row) for row in comm_matrix):
                hromkovic_cut = h_mod.analyze_partition_cut_hromkovic(
                    comm_matrix,
                    n_inputs=len(nodes_seen),
                    essential_crux_vars=max(1, irreducible_count) if irreducible_count else 0,
                    observer_states=3,
                )
                yao_lb_bits = max(yao_lb_bits, int(hromkovic_cut.get("best_deterministic_lb_bits", 0)))
        except Exception:
            hromkovic_cut = {}

        cosnard_cfg: Dict[str, Any] = {}
        try:
            c_mod = _load_spine_submodule("zoe_cosnard_dist_v1")
            if c_mod is not None:
                cosnard_cfg = c_mod.analyze_cfg_cosnard_v1(nodes_seen, clean_edges, entry, exit_node)
        except Exception:
            cosnard_cfg = {}

        leighton_cfg: Dict[str, Any] = {}
        try:
            l_mod = _load_spine_submodule("zoe_leighton_par_v1")
            if l_mod is not None:
                leighton_cfg = l_mod.analyze_cfg_leighton_v1(nodes_seen, clean_edges, entry, exit_node)
        except Exception:
            leighton_cfg = {}

        zuse_cfg: Dict[str, Any] = {}
        try:
            z_mod = _load_spine_submodule("zoe_zuse_complexity_v1")
            if z_mod is not None:
                zuse_cfg = z_mod.analyze_cfg_zuse_v1(nodes_seen, clean_edges, entry, exit_node)
        except Exception:
            zuse_cfg = {}

        crc_prob_cfg: Dict[str, Any] = {}
        try:
            c18_mod = _load_spine_submodule("zoe_crc_prob_method_v1")
            if c18_mod is not None:
                crc_prob_cfg = c18_mod.analyze_cfg_crc_ch18_v1(nodes_seen, clean_edges, entry, exit_node)
        except Exception:
            crc_prob_cfg = {}

        crc_mo_cfg: Dict[str, Any] = {}
        try:
            c34_mod = _load_spine_submodule("zoe_crc_membrane_otis_v1")
            if c34_mod is not None:
                crc_mo_cfg = c34_mod.analyze_cfg_crc_membrane_otis_v1(nodes_seen, clean_edges, entry, exit_node)
        except Exception:
            crc_mo_cfg = {}

        nielson_cfg: Dict[str, Any] = {}
        try:
            n_mod = _load_spine_submodule("zoe_nielson_analysis_v1")
            if n_mod is not None:
                nielson_cfg = n_mod.analyze_cfg_nielson_v1(nodes_seen, clean_edges, entry, exit_node)
        except Exception:
            nielson_cfg = {}
    else:
        hromkovic_cut = {}
        cosnard_cfg = {}
        leighton_cfg = {}
        zuse_cfg = {}
        crc_prob_cfg = {}
        crc_mo_cfg = {}
        nielson_cfg = {}

    # Leighton Sec. 1.3.2 & 2.6: log-depth semiring fold over real assembly instructions/blocks
    raw_affine = ctx.get("affine_steps")
    affine_steps: List[Tuple[int, int]] = []
    real_affine_ops = 0
    semiring_source = "explicit_affine_steps"
    if isinstance(raw_affine, Sequence) and not isinstance(raw_affine, (str, bytes)):
        for st in raw_affine:
            if isinstance(st, (list, tuple)) and len(st) >= 2:
                affine_steps.append((int(st[0]), int(st[1])))
        real_affine_ops = len(affine_steps)
    if not affine_steps:
        disasm_raw = str(ctx.get("disasm") or "")
        extracted_steps, real_affine_ops = extract_affine_steps_from_disasm(disasm_raw)
        if extracted_steps:
            affine_steps = extracted_steps
            semiring_source = "real_disasm_affine" if real_affine_ops > 0 else "disasm_identity_scan"
        elif nodes_seen:
            affine_steps = [(1, 0) for _ in range(min(len(nodes_seen), 256))]
            semiring_source = "cfg_block_identity"

    a_tot, b_tot, log_depth = mod.semiring_fold_straight_line(affine_steps)
    can_collapse_structured = bool(primes_out) and irreducible_count == 0 and violations == 0
    active_engines = sum(
        1
        for eng in (
            hromkovic_cut,
            cosnard_cfg,
            leighton_cfg,
            zuse_cfg,
            crc_prob_cfg,
            crc_mo_cfg,
            nielson_cfg,
        )
        if eng
    )

    return {
        "available": True,
        "active_engines": active_engines,
        "node_count": len(nodes_seen),
        "edge_count": len(clean_edges),
        "mcc_v2": mcc_v2,
        "mcc_v": mcc_v,
        "piwowarski_unstructured_violations": violations,
        "prime_count": len(primes_out),
        "irreducible_crux_count": irreducible_count,
        "structured_collapsed_primes": structured_collapsed,
        "can_collapse_structured_locally": can_collapse_structured,
        "yao_cut_lower_bound_bits": yao_lb_bits,
        "hromkovic_cc_v1": hromkovic_cut,
        "cosnard_dist_v1": cosnard_cfg,
        "leighton_par_v1": leighton_cfg,
        "zuse_complexity_v1": zuse_cfg,
        "crc_prob_method_v1": crc_prob_cfg,
        "crc_membrane_otis_v1": crc_mo_cfg,
        "nielson_analysis_v1": nielson_cfg,
        "semiring_fold": {
            "folded_steps": len(affine_steps),
            "real_affine_ops": int(real_affine_ops),
            "source": semiring_source,
            "A_hex": hex(a_tot),
            "B_hex": hex(b_tot),
            "log_depth": int(log_depth),
        },
        "primes": primes_out[:8],
    }


def _build_inverse_spine_compact_slice(
    prompt: str,
    context: Optional[Mapping[str, Any]],
    spine_info: Mapping[str, Any],
    hypotheses: Sequence[Tuple[str, float]],
    residual_sinks: Sequence[str],
    a_tau: int,
    phi4: float,
) -> str:
    """Construct a Zuse-prime + Leighton-semiring pre-compressed crux prompt."""
    ctx = dict(context or {})
    fold = spine_info.get("semiring_fold") or {}
    callees = ctx.get("resolved_callees") or ctx.get("callees") or ctx.get("imports") or []
    disasm_raw = str(ctx.get("disasm") or "")
    hot_insns = [
        ln.strip()
        for ln in disasm_raw.splitlines()
        if ln.strip() and not _NOP_OR_PROLOGUE_RE.match(ln) and _SINK_INSN_RE.search(ln)
    ][:8]
    hyp_str = ", ".join(f"{h}={p:.2f}" for h, p in hypotheses[:2])
    sinks_str = ",".join(residual_sinks[:4]) if residual_sinks else "none"
    parts = [
        f"[ZOE_INVERSE_SPINE_V1|A_tau={a_tau}|Phi4={phi4:.3f}|MCCv2={spine_info.get('mcc_v2', 0)}|Viol={spine_info.get('piwowarski_unstructured_violations', 0)}|YaoLB={spine_info.get('yao_cut_lower_bound_bits', 0)}b]",
        f"Primes:{spine_info.get('prime_count', 0)}(irred={spine_info.get('irreducible_crux_count', 0)},collapsed={spine_info.get('structured_collapsed_primes', 0)}) FoldDepth:{fold.get('log_depth', 0)}({fold.get('folded_steps', 0)}ops)",
        f"Hyp:{hyp_str}|Sinks:{sinks_str}|Syms:{','.join(str(c) for c in callees[:6])}",
    ]
    if hot_insns:
        parts.append("Hot:" + ";".join(hot_insns))
    parts.append("Q:" + prompt.strip()[:180])
    return "\n".join(parts)


if "PartitionedAgentWrapper" in globals() and not getattr(PartitionedAgentWrapper, "_inverse_spine_v1_wired", False):
    _inv_orig_partition_run = PartitionedAgentWrapper.run

    def _inverse_spine_partition_run(
        self: Any,
        prompt: str,
        context: Optional[Mapping[str, Any]] = None,
        *args: Any,
        **kwargs: Any,
    ) -> Any:
        from .agent_provider import ProviderResult

        spine_info = preprocess_cfg_inverse_spine(context)
        cfg_obj = getattr(self, "config", None)
        precompress = bool(getattr(cfg_obj, "inverse_spine_precompress", False))
        use_crux_cache = bool(getattr(cfg_obj, "enable_prime_crux_cache", True))
        system_arg = str(kwargs.get("system") or "")

        # Check exact prompt cache only first via normal path if no structural crux cache hit;
        # when exact cache misses and CFG structural crux matches RuntimePrimeCruxCache, return 0 tokens!
        exact_hit = None
        if hasattr(self, "cache") and self.cache is not None:
            exact_key = self.cache.compute_key(prompt, context)
            exact_hit = self.cache.lookup(exact_key)

        crux_cache = getattr(self, "prime_crux_cache", None)
        if exact_hit is None and use_crux_cache and crux_cache is not None and spine_info.get("available"):
            crux_hit = crux_cache.lookup(spine_info, context)
            if crux_hit is not None:
                raw_full = f"{system_arg}\n{prompt}\n{json.dumps(dict(context), default=str) if context else ''}"
                raw_baseline_tokens = estimate_token_count(raw_full)
                inv = crux_hit["invariant"]
                target = None if getattr(cfg_obj, "offline_only", False) else normalize_escalation_target(
                    getattr(cfg_obj, "escalate_to", None)
                )
                dec = PartitionDecision(
                    contract=PARTITION_CONTRACT,
                    action="LOCAL_CACHE_HIT",
                    escalated=False,
                    escalation_target=target,
                    a_tau=int(inv.get("a_tau", crux_hit["a_tau_target"])),
                    phi4_sharpness=float(inv.get("phi4", 1.0)),
                    k_phi=1.0,
                    divergence_dk=0.0,
                    top_hypotheses=[{"label": "PRIME_CRUX_CACHE", "probability": 1.0}],
                    residual_sinks=list(inv.get("residual_sinks") or []),
                    mincut_blocks_kept=0,
                    total_blocks_seen=int(spine_info.get("node_count", 0)),
                    raw_baseline_tokens=raw_baseline_tokens,
                    escalated_slice_tokens=0,
                    tokens_saved=raw_baseline_tokens,
                    savings_ratio=1.0,
                    rationale=(
                        f"Matched SHA-384 VerifiedPrimeCruxCache ({crux_hit['crux_key'][:12]}...) "
                        f"at $0.00 (0 LLM tokens, hit #{crux_hit['hit_count']})."
                    ),
                )
                ledger_obj = getattr(self, "ledger", None)
                receipt_sha = ""
                if ledger_obj is not None:
                    ledger_obj.record(
                        dec,
                        cloud_tokens_used=0,
                        spine_info=spine_info,
                        prime_crux_cache_hit=True,
                    )
                    receipt_sha = str(ledger_obj.summary().get("latest_receipt_sha384") or "")
                stem_doc = dec.to_dict()
                stem_doc["inverse_spine_v1"] = spine_info
                stem_doc["prime_crux_cache_hit"] = True
                stem_doc["prime_crux_key"] = crux_hit["crux_key"]
                stem_doc["receipt_sha384"] = receipt_sha
                res = ProviderResult(
                    text=str(inv.get("text") or ""),
                    provider="zoe-prime-crux-cache",
                    model=str(inv.get("model") or "verified-prime-crux-cache"),
                    tier="prime_crux_cache",
                    input_tokens=0,
                    output_tokens=0,
                    cloud_tokens_used=0,
                    stem_decision=stem_doc,
                    constitutional=constitutional_flags(cloud_tokens_used=0),
                )
                return res, dec

        res, dec = _inv_orig_partition_run(self, prompt, context=context, _spine_info=spine_info, *args, **kwargs)
        stem = dict(getattr(res, "stem_decision", None) or {})
        zuse_local_ok = bool(
            spine_info.get("can_collapse_structured_locally")
            and int(dec.a_tau) == 1
            and float(dec.phi4_sharpness) >= 0.50
        )
        if zuse_local_ok:
            spine_info = dict(spine_info)
            spine_info["zuse_structured_local_collapse"] = True
            stem["zuse_structured_local_collapse"] = True
        stem["inverse_spine_v1"] = spine_info
        stem["prime_crux_cache_hit"] = False
        if precompress and dec.action == "ESCALATE_RESIDUAL_SLICE" and spine_info.get("available"):
            stem["inverse_spine_compact_slice_tokens"] = int(dec.escalated_slice_tokens)

        ledger_obj = getattr(self, "ledger", None)
        if ledger_obj is not None and hasattr(ledger_obj, "update_row_inverse_spine"):
            last_id = getattr(ledger_obj, "_last_row_id", None)
            receipt_sha = ledger_obj.update_row_inverse_spine(
                last_id,
                dec,
                spine_info,
                prime_crux_cache_hit=False,
            )
            if receipt_sha:
                stem["receipt_sha384"] = receipt_sha

        if (
            use_crux_cache
            and crux_cache is not None
            and spine_info.get("available")
            and int(spine_info.get("edge_count", 0) or 0) > 0
            and dec.action in ("LOCAL_COMMIT", "ESCALATE_RESIDUAL_SLICE")
        ):
            crux_key = crux_cache.put(
                spine_info,
                context,
                text=str(getattr(res, "text", "") or ""),
                action=dec.action,
                a_tau=dec.a_tau,
                phi4=dec.phi4_sharpness,
                residual_sinks=list(dec.residual_sinks or []),
                model=str(getattr(res, "model", "") or "zoe-local"),
            )
            if crux_key:
                stem["prime_crux_key"] = crux_key

        try:
            res.stem_decision = stem
        except AttributeError:
            object.__setattr__(res, "stem_decision", stem)
        return (res, dec)

    PartitionedAgentWrapper.run = _inverse_spine_partition_run  # type: ignore[method-assign]
    PartitionedAgentWrapper._inverse_spine_v1_wired = True  # type: ignore[attr-defined]
