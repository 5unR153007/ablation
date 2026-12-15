"""Side-by-Side Security OS Bridge for ABL∀TION + GEM + Zoe.

Unifies the five Security OS planes on a local workstation without leaking
commercial source code into public GPL-3.0 Zoe:
  1. GEM OS Plane       : Bootable Zoe-GEM OS UEFI/KVM side-by-side VM (~/zoe-os),
                          4 MB UMA shared-memory airlock (~/.zoe/uma-bridge/),
                          host GEM OS desktop (graphics-environment-manager), and
                          live Zoe Frontier OS (:8780).
  2. Zoe Intelligence   : 12-service loopback stack (:8770 Unified App, :8088 Qwen4
                          white-box sensor, :8080 7-Eq X-Ray, :11434 Ollama, Voice,
                          Camera) + 91.26% token-saving Operational Metacognition
                          and Accessible Volume Edmonds-Karp CFG partition gate.
  3. ABL∀TION + GEM     : 37-ISA reverse engineering engine + native GTK3 workbench.
  4. CEROTTO + GEM      : C11 forensic incident-response core (ingest, timeline,
                          verify, GEMSEAL v1) + SQLite case store + GTK3 workbench.
  5. KEVLAR Firewall    : Zero-dependency MCP stdio Content Disarm & Reconstruction
                          (CDR) and egress DLP proxy protecting Zoe and every BYO AI
                          (agy, claude, codex, gemini, openai, bedrock, ollama).

Pure Python 3 standard library. All network checks are strictly loopback-only
(127.0.0.1 / localhost / ::1), subprocess calls use shell=False with explicit
allowlists, and all actions remain advisory and user-authorized.
"""

from __future__ import annotations

from datetime import datetime, timezone
import importlib.util
import json
import os
from pathlib import Path
import shutil
import socket
import sqlite3
import subprocess
import sys
import tempfile
from typing import Any, Mapping, Sequence
import uuid

from .router import constitutional_flags
from .zoe_app_bridge import (
    DEFAULT_ZOE_APP_PORT,
    _probe_http,
    probe_zoe_application_stack,
)
from .zoe_os_runtime import route_sister_council

SECURITY_OS_CONTRACT = "ablation-security-os/v1"

ALLOWED_GEM_OS_MODES: frozenset[str] = frozenset(
    {"split", "full", "portrait", "phone", "lts", "cluster", "desktop", "usb"}
)
ALLOWED_KEVLAR_MODES: frozenset[str] = frozenset({"strict", "lenient", "audit"})
BYO_AGENT_CLIS: tuple[str, ...] = (
    "agy",
    "claude",
    "codex",
    "gemini",
    "opencode",
    "kimi",
    "hermes",
    "aider",
)


def _no_spawn_active(no_spawn: bool = False) -> bool:
    env_flag = os.environ.get("ZOE_STACK_NO_SPAWN", "").strip().lower() in ("1", "true", "yes")
    return bool(no_spawn or env_flag)


def _state_dir() -> Path:
    return Path(os.environ.get("ZOE_STATE_DIR", str(Path.home() / ".zoe"))).expanduser()


def _preferred_python() -> str:
    sec_py = Path.home() / "security-tools" / "bin" / "python3"
    if sec_py.is_file():
        return str(sec_py)
    return sys.executable


# ---------------------------------------------------------------------------
# 1. GEM OS Plane (Zoe-GEM OS UEFI/KVM + UMA Airlock + Host GEM Desktop + :8780)
# ---------------------------------------------------------------------------


def read_uma_airlock_state() -> dict[str, Any]:
    """Read-only inspection of the 4 MB Zoe-GEM OS UMA shared-memory airlock."""
    sdir = _state_dir()
    uma_dir = sdir / "uma-bridge"
    uma_shm = sdir / "uma.shm"
    state_file = uma_dir / "uma_state.json"
    audit_file = uma_dir / "uma_audit.jsonl"

    state_doc: dict[str, Any] = {}
    if state_file.is_file():
        try:
            loaded = json.loads(state_file.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                state_doc = loaded
        except Exception:
            state_doc = {}

    audit_entries = 0
    if audit_file.is_file():
        try:
            audit_entries = sum(1 for ln in audit_file.read_text(encoding="utf-8").splitlines() if ln.strip())
        except Exception:
            audit_entries = 0

    nick_dir = uma_dir / "nick_to_zoe"
    zoe_dir = uma_dir / "zoe_to_nick"
    nick_pending = len([p for p in nick_dir.iterdir() if p.is_file()]) if nick_dir.is_dir() else 0
    zoe_pending = len([p for p in zoe_dir.iterdir() if p.is_file()]) if zoe_dir.is_dir() else 0

    return {
        "uma_dir": str(uma_dir),
        "uma_dir_present": uma_dir.is_dir(),
        "uma_shm_path": str(uma_shm),
        "uma_shm_present": uma_shm.is_file(),
        "uma_shm_bytes": uma_shm.stat().st_size if uma_shm.is_file() else 0,
        "protocol": str(state_doc.get("protocol") or "zoe-uma/v1"),
        "gate": str(state_doc.get("gate") or "CLOSED"),
        "nick_allow": bool(state_doc.get("nick_allow", False)),
        "zoe_allow": bool(state_doc.get("zoe_allow", False)),
        "audit_entries": audit_entries,
        "nick_to_zoe_pending": nick_pending,
        "zoe_to_nick_pending": zoe_pending,
    }


def locate_zoe_gem_os() -> dict[str, Any]:
    """Discover Zoe-GEM OS UEFI/KVM launcher, ISOs, host GEM OS desktop, and Frontier :8780."""
    launcher_candidates: list[Path] = []
    env_launcher = os.environ.get("ZOE_OS_LAUNCHER", "").strip()
    if env_launcher:
        launcher_candidates.append(Path(env_launcher).expanduser())
    launcher_candidates.extend([Path.home() / "zoe-os", Path.home() / "bin" / "zoe-os"])
    launcher_path = next((p.resolve() for p in launcher_candidates if p.is_file()), None)

    build_dir = _state_dir() / "os-build"
    iso_virt = build_dir / "zoe-gem-os.iso"
    iso_lts = build_dir / "zoe-gem-os-lts.iso"
    state_img = build_dir / "zoe-state.img"

    gem_desktop_candidates: list[Path] = []
    env_gem_os = os.environ.get("GEM_OS_ROOT", "").strip()
    if env_gem_os:
        gem_desktop_candidates.append(Path(env_gem_os).expanduser())
    here = Path(__file__).resolve()
    if len(here.parents) >= 4:
        gem_desktop_candidates.append(here.parents[3] / "graphics-environment-manager")
    gem_desktop_candidates.append(Path.home() / "research" / "graphics-environment-manager")
    gem_desktop_root = next(
        (p.resolve() for p in gem_desktop_candidates if (p / "gem" / "__init__.py").is_file()),
        None,
    )

    frontier_probe = _probe_http("http://127.0.0.1:8780/", timeout=0.6)
    uma = read_uma_airlock_state()

    return {
        "launcher_path": str(launcher_path) if launcher_path else "",
        "launcher_present": launcher_path is not None,
        "uefi_iso_path": str(iso_virt),
        "uefi_iso_present": iso_virt.is_file(),
        "uefi_iso_bytes": iso_virt.stat().st_size if iso_virt.is_file() else 0,
        "lts_iso_path": str(iso_lts),
        "lts_iso_present": iso_lts.is_file(),
        "lts_iso_bytes": iso_lts.stat().st_size if iso_lts.is_file() else 0,
        "state_img_present": state_img.is_file(),
        "gem_desktop_root": str(gem_desktop_root) if gem_desktop_root else "",
        "gem_desktop_present": gem_desktop_root is not None,
        "frontier_os_url": "http://127.0.0.1:8780/",
        "frontier_os_online": bool(frontier_probe["reachable"]),
        "uma_airlock": uma,
        "allowed_modes": sorted(ALLOWED_GEM_OS_MODES),
        "ready": bool(
            (launcher_path is not None and (iso_virt.is_file() or iso_lts.is_file()))
            or gem_desktop_root is not None
            or frontier_probe["reachable"]
        ),
    }


def launch_gem_os(
    mode: str = "split",
    *,
    dry_run: bool = False,
    no_spawn: bool = False,
) -> dict[str, Any]:
    """Launch side-by-side Zoe-GEM OS (KVM UEFI or native host GEM OS desktop)."""
    clean_mode = str(mode or "split").strip().lower()
    if clean_mode not in ALLOWED_GEM_OS_MODES:
        raise ValueError(f"Unsupported GEM OS mode {mode!r}; expected one of {sorted(ALLOWED_GEM_OS_MODES)}")

    info = locate_zoe_gem_os()
    effective_dry = bool(dry_run or _no_spawn_active(no_spawn))

    if clean_mode == "desktop":
        if not info["gem_desktop_present"]:
            return {
                "contract": SECURITY_OS_CONTRACT,
                "ok": False,
                "action": "launch_gem_os",
                "mode": clean_mode,
                "launched": False,
                "dry_run": effective_dry,
                "note": "Host GEM OS desktop repository (graphics-environment-manager) not found.",
                "constitutional": constitutional_flags(cloud_tokens_used=0),
            }
        cmd = [_preferred_python(), "-m", "gem", "os"]
        cwd = info["gem_desktop_root"]
        if effective_dry:
            return {
                "contract": SECURITY_OS_CONTRACT,
                "ok": True,
                "action": "launch_gem_os",
                "mode": clean_mode,
                "launched": False,
                "dry_run": True,
                "command": cmd,
                "cwd": cwd,
                "constitutional": constitutional_flags(cloud_tokens_used=0),
            }
        env = os.environ.copy()
        prev_pp = env.get("PYTHONPATH", "")
        env["PYTHONPATH"] = f"{cwd}:{prev_pp}" if prev_pp else cwd
        proc = subprocess.Popen(
            cmd,
            cwd=cwd,
            env=env,
            shell=False,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
        )
        return {
            "contract": SECURITY_OS_CONTRACT,
            "ok": True,
            "action": "launch_gem_os",
            "mode": clean_mode,
            "launched": True,
            "pid": proc.pid,
            "command": cmd,
            "cwd": cwd,
            "constitutional": constitutional_flags(cloud_tokens_used=0),
        }

    if not info["launcher_present"]:
        return {
            "contract": SECURITY_OS_CONTRACT,
            "ok": False,
            "action": "launch_gem_os",
            "mode": clean_mode,
            "launched": False,
            "dry_run": effective_dry,
            "note": "Zoe-GEM OS launcher (~/zoe-os) not found on disk (set ZOE_OS_LAUNCHER).",
            "constitutional": constitutional_flags(cloud_tokens_used=0),
        }

    cmd = [info["launcher_path"], clean_mode]
    if clean_mode == "usb":
        # Safe read-only Stage-2 USB guide; never writes to any block device.
        if effective_dry:
            return {
                "contract": SECURITY_OS_CONTRACT,
                "ok": True,
                "action": "launch_gem_os",
                "mode": clean_mode,
                "launched": False,
                "dry_run": True,
                "command": cmd,
                "constitutional": constitutional_flags(cloud_tokens_used=0),
            }
        cp = subprocess.run(cmd, shell=False, capture_output=True, text=True, timeout=15, check=False)
        return {
            "contract": SECURITY_OS_CONTRACT,
            "ok": cp.returncode == 0,
            "action": "launch_gem_os",
            "mode": clean_mode,
            "launched": False,
            "guide": (cp.stdout or "").strip(),
            "command": cmd,
            "constitutional": constitutional_flags(cloud_tokens_used=0),
        }

    if effective_dry:
        return {
            "contract": SECURITY_OS_CONTRACT,
            "ok": True,
            "action": "launch_gem_os",
            "mode": clean_mode,
            "launched": False,
            "dry_run": True,
            "command": cmd,
            "uefi_iso_present": info["uefi_iso_present"],
            "constitutional": constitutional_flags(cloud_tokens_used=0),
        }

    proc = subprocess.Popen(
        cmd,
        shell=False,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        start_new_session=True,
    )
    return {
        "contract": SECURITY_OS_CONTRACT,
        "ok": True,
        "action": "launch_gem_os",
        "mode": clean_mode,
        "launched": True,
        "pid": proc.pid,
        "command": cmd,
        "uefi_iso_present": info["uefi_iso_present"],
        "constitutional": constitutional_flags(cloud_tokens_used=0),
    }


# ---------------------------------------------------------------------------
# 2. CEROTTO + GEM Forensic Flight Recorder
# ---------------------------------------------------------------------------


def default_cerotto_db_path() -> Path:
    return _state_dir() / "security_os_cerotto.db"


def locate_cerotto() -> dict[str, Any]:
    """Discover installed CEROTTO C11 binary and CEROTTO GEM GTK3 workbench."""
    candidates: list[Path] = []
    env_root = os.environ.get("CEROTTO_ROOT", "").strip()
    if env_root:
        candidates.append(Path(env_root).expanduser())
    here = Path(__file__).resolve()
    if len(here.parents) >= 4:
        candidates.append(here.parents[3] / "cerotto")
    candidates.extend([Path.home() / "research" / "cerotto", Path.home() / "cerotto"])

    root = next((p.resolve() for p in candidates if (p / "cerotto_gem" / "cli.py").is_file()), None)
    binary = (root / "build" / "cerotto") if root is not None else None
    bin_ok = bool(binary is not None and binary.is_file() and os.access(binary, os.X_OK))

    db_path = default_cerotto_db_path()
    event_count = 0
    if db_path.is_file():
        try:
            con = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=1.5)
            try:
                row = con.execute("SELECT COUNT(*) FROM events").fetchone()
                if row:
                    event_count = int(row[0] or 0)
            finally:
                con.close()
        except Exception:
            event_count = 0

    return {
        "root": str(root) if root else "",
        "present": root is not None,
        "binary_path": str(binary) if bin_ok else "",
        "binary_present": bin_ok,
        "workbench_present": bool(root is not None and (root / "cerotto_gem" / "gui.py").is_file()),
        "case_db_path": str(db_path),
        "case_db_present": db_path.is_file(),
        "recorded_events": event_count,
        "ready": bool(bin_ok and root is not None),
    }


def record_cerotto_event(
    event_type: str,
    *,
    source_tool: str = "ablation-security-os",
    details: Mapping[str, Any] | None = None,
    case_id: str = "security-os-live",
    conversation_id: str = "zoe-ablation-session",
    db_path: Path | str | None = None,
    host_id: str | None = None,
) -> dict[str, Any]:
    """Ingest a verified forensic event into CEROTTO's SQLite case store via build/cerotto."""
    info = locate_cerotto()
    target_db = Path(db_path).expanduser().resolve() if db_path else default_cerotto_db_path()
    target_db.parent.mkdir(parents=True, exist_ok=True)

    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    event_id = f"evt-{uuid.uuid4().hex[:12]}"
    event_obj: dict[str, Any] = {
        "id": event_id,
        "observed_at": now_iso,
        "host_id": str(host_id or socket.gethostname() or "localhost"),
        "source_tool": str(source_tool or "ablation-security-os"),
        "event_type": str(event_type or "security_os_event"),
        "conversation_id": str(conversation_id or "zoe-ablation-session"),
        "process_id": int(os.getpid()),
        "details": dict(details or {}),
    }

    if not info["binary_present"]:
        return {
            "contract": SECURITY_OS_CONTRACT,
            "ok": False,
            "recorded": False,
            "event_id": event_id,
            "db_path": str(target_db),
            "note": "CEROTTO C11 binary (build/cerotto) not found (set CEROTTO_ROOT).",
            "constitutional": constitutional_flags(cloud_tokens_used=0),
        }

    cerotto_bin = info["binary_path"]
    if not target_db.is_file():
        init_cp = subprocess.run(
            [cerotto_bin, "init", "--db", str(target_db)],
            shell=False,
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        if init_cp.returncode != 0:
            return {
                "contract": SECURITY_OS_CONTRACT,
                "ok": False,
                "recorded": False,
                "event_id": event_id,
                "db_path": str(target_db),
                "error": (init_cp.stderr or init_cp.stdout).strip(),
                "constitutional": constitutional_flags(cloud_tokens_used=0),
            }

    events_dir = target_db.parent / "cerotto_events"
    events_dir.mkdir(parents=True, exist_ok=True)
    jsonl_path = events_dir / f"{event_id}.jsonl"
    jsonl_path.write_text(json.dumps(event_obj, sort_keys=True) + "\n", encoding="utf-8")

    ing_cp = subprocess.run(
        [
            cerotto_bin,
            "ingest",
            "--db",
            str(target_db),
            "--case",
            str(case_id),
            "--input",
            str(jsonl_path),
        ],
        shell=False,
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )
    return {
        "contract": SECURITY_OS_CONTRACT,
        "ok": ing_cp.returncode == 0,
        "recorded": ing_cp.returncode == 0,
        "event_id": event_id,
        "case_id": str(case_id),
        "conversation_id": str(conversation_id),
        "db_path": str(target_db),
        "jsonl_path": str(jsonl_path),
        "stdout": (ing_cp.stdout or "").strip(),
        "stderr": (ing_cp.stderr or "").strip(),
        "constitutional": constitutional_flags(cloud_tokens_used=0),
    }


def verify_cerotto_case(
    *,
    db_path: Path | str | None = None,
    case_id: str = "security-os-live",
) -> dict[str, Any]:
    """Run CEROTTO C11 SHA-256 origin verification on a forensic case store."""
    info = locate_cerotto()
    target_db = Path(db_path).expanduser().resolve() if db_path else default_cerotto_db_path()
    if not info["binary_present"]:
        return {
            "contract": SECURITY_OS_CONTRACT,
            "ok": False,
            "verified": False,
            "db_path": str(target_db),
            "note": "CEROTTO C11 binary not found.",
            "constitutional": constitutional_flags(cloud_tokens_used=0),
        }
    if not target_db.is_file():
        seed = record_cerotto_event(
            "security_os_case_initialized",
            details={"reason": "auto_init_before_verify"},
            case_id=case_id,
            db_path=target_db,
        )
        if not seed.get("ok"):
            return seed

    with tempfile.NamedTemporaryFile(prefix="cerotto_verify_", suffix=".json", delete=False) as tf:
        out_path = Path(tf.name)
    try:
        cp = subprocess.run(
            [
                info["binary_path"],
                "verify",
                "--db",
                str(target_db),
                "--case",
                str(case_id),
                "--output",
                str(out_path),
            ],
            shell=False,
            capture_output=True,
            text=True,
            timeout=20,
            check=False,
        )
        report: dict[str, Any] = {}
        if out_path.is_file() and out_path.stat().st_size > 0:
            try:
                loaded = json.loads(out_path.read_text(encoding="utf-8"))
                if isinstance(loaded, dict):
                    report = loaded
            except Exception:
                report = {}
        return {
            "contract": SECURITY_OS_CONTRACT,
            "ok": cp.returncode == 0,
            "verified": cp.returncode == 0,
            "case_id": str(case_id),
            "db_path": str(target_db),
            "report": report,
            "stdout": (cp.stdout or "").strip(),
            "stderr": (cp.stderr or "").strip(),
            "constitutional": constitutional_flags(cloud_tokens_used=0),
        }
    finally:
        try:
            out_path.unlink(missing_ok=True)
        except OSError:
            pass


def launch_cerotto_workbench(
    *,
    db_path: Path | str | None = None,
    case_id: str = "security-os-live",
    conversation_id: str = "zoe-ablation-session",
    dry_run: bool = False,
    no_spawn: bool = False,
) -> dict[str, Any]:
    """Launch CEROTTO + GEM native GTK3 forensic workbench wired to Zoe 91% partition REPL."""
    info = locate_cerotto()
    target_db = Path(db_path).expanduser().resolve() if db_path else default_cerotto_db_path()
    effective_dry = bool(dry_run or _no_spawn_active(no_spawn))

    if not info["ready"]:
        return {
            "contract": SECURITY_OS_CONTRACT,
            "ok": False,
            "action": "launch_cerotto_workbench",
            "launched": False,
            "dry_run": effective_dry,
            "note": "CEROTTO + GEM installation not found (set CEROTTO_ROOT).",
            "constitutional": constitutional_flags(cloud_tokens_used=0),
        }

    py_bin = _preferred_python()
    zoe_repl_cmd = f"{py_bin} -m ablation.cli zoe --mode zoe-partition --repl"
    cmd = [
        py_bin,
        "-m",
        "cerotto_gem",
        "--db",
        str(target_db),
        "--case",
        str(case_id),
        "--conversation",
        str(conversation_id),
        "--binary",
        info["binary_path"],
        "--agent-command",
        zoe_repl_cmd,
    ]
    if effective_dry:
        return {
            "contract": SECURITY_OS_CONTRACT,
            "ok": True,
            "action": "launch_cerotto_workbench",
            "launched": False,
            "dry_run": True,
            "command": cmd,
            "cwd": info["root"],
            "db_path": str(target_db),
            "constitutional": constitutional_flags(cloud_tokens_used=0),
        }

    if not target_db.is_file():
        record_cerotto_event(
            "security_os_workbench_opened",
            details={"launcher": "ablation_security_os"},
            case_id=case_id,
            conversation_id=conversation_id,
            db_path=target_db,
        )

    env = os.environ.copy()
    prev_pp = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = f"{info['root']}:{prev_pp}" if prev_pp else info["root"]
    proc = subprocess.Popen(
        cmd,
        cwd=info["root"],
        env=env,
        shell=False,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        start_new_session=True,
    )
    return {
        "contract": SECURITY_OS_CONTRACT,
        "ok": True,
        "action": "launch_cerotto_workbench",
        "launched": True,
        "pid": proc.pid,
        "command": cmd,
        "cwd": info["root"],
        "db_path": str(target_db),
        "constitutional": constitutional_flags(cloud_tokens_used=0),
    }


# ---------------------------------------------------------------------------
# 3. KEVLAR Zero-Trust MCP CDR & Egress DLP Firewall
# ---------------------------------------------------------------------------


_KEVLAR_POLICY_CACHE: dict[str, Any] = {}


def locate_kevlar() -> dict[str, Any]:
    """Discover installed KEVLAR MCP stdio CDR/DLP firewall proxy and policy engine."""
    candidates: list[Path] = []
    env_root = os.environ.get("KEVLAR_ROOT", "").strip()
    if env_root:
        candidates.append(Path(env_root).expanduser())
    here = Path(__file__).resolve()
    if len(here.parents) >= 4:
        candidates.append(here.parents[3] / "kevlar")
    candidates.extend([Path.home() / "kevlar", Path.home() / "research" / "kevlar"])

    root = next(
        (p.resolve() for p in candidates if (p / "kevlar.py").is_file() and (p / "policy.py").is_file()),
        None,
    )
    log_path = _state_dir() / "kevlar_security_os.jsonl"
    return {
        "root": str(root) if root else "",
        "present": root is not None,
        "proxy_path": str(root / "kevlar.py") if root else "",
        "policy_path": str(root / "policy.py") if root else "",
        "default_mode": "strict",
        "allowed_modes": sorted(ALLOWED_KEVLAR_MODES),
        "forensic_log_path": str(log_path),
        "ready": root is not None,
    }


def _load_kevlar_policy_module(policy_path: Path) -> Any | None:
    key = str(policy_path.resolve())
    if key in _KEVLAR_POLICY_CACHE:
        return _KEVLAR_POLICY_CACHE[key]
    if not policy_path.is_file():
        return None
    spec = importlib.util.spec_from_file_location("ablation_kevlar_policy_runtime", str(policy_path))
    if spec is None or spec.loader is None:
        return None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    _KEVLAR_POLICY_CACHE[key] = mod
    return mod


def wrap_command_with_kevlar(
    server_cmd: Sequence[str],
    *,
    mode: str = "strict",
    log_path: Path | str | None = None,
) -> list[str]:
    """Wrap an MCP server command inside KEVLAR fail-closed CDR/DLP stdio proxy."""
    clean_mode = str(mode or "strict").strip().lower()
    if clean_mode not in ALLOWED_KEVLAR_MODES:
        raise ValueError(f"Unsupported Kevlar mode {mode!r}; expected one of {sorted(ALLOWED_KEVLAR_MODES)}")
    cmd_list = [str(part) for part in server_cmd if str(part)]
    if not cmd_list:
        raise ValueError("server_cmd must contain at least one executable token")

    info = locate_kevlar()
    if not info["ready"]:
        raise FileNotFoundError("KEVLAR proxy (kevlar.py) not found on disk (set KEVLAR_ROOT)")

    target_log = Path(log_path).expanduser().resolve() if log_path else Path(info["forensic_log_path"])
    target_log.parent.mkdir(parents=True, exist_ok=True)
    return [
        _preferred_python(),
        info["proxy_path"],
        "--mode",
        clean_mode,
        "--log",
        str(target_log),
        "--",
        *cmd_list,
    ]


def kevlar_inspect_payload(
    payload: str | Mapping[str, Any],
    *,
    tool_name: str = "security_os_tool",
    mode: str = "strict",
    record_forensics: bool = False,
) -> dict[str, Any]:
    """Inspect inbound text or outbound tool arguments through KEVLAR's pure CDR/DLP engine."""
    clean_mode = str(mode or "strict").strip().lower()
    if clean_mode not in ALLOWED_KEVLAR_MODES:
        raise ValueError(f"Unsupported Kevlar mode {mode!r}")

    info = locate_kevlar()
    policy_mod = _load_kevlar_policy_module(Path(info["policy_path"])) if info["ready"] else None

    if policy_mod is not None:
        if isinstance(payload, Mapping):
            args_dict = dict(payload)
            content_text = json.dumps(args_dict, ensure_ascii=False)
        else:
            content_text = str(payload)
            args_dict = {"text": content_text}

        # Run outbound egress DLP scan, inbound content-block CDR scan, and tool-description injection scan.
        egress_inds, egress_score, egress_disp = policy_mod.scan_tool_call_args(
            {"name": str(tool_name), "arguments": args_dict},
            clean_mode,
        )
        _, content_inds, content_score, content_disp = policy_mod.analyze_content_blocks(
            {"content": [{"type": "text", "text": content_text}]},
            clean_mode,
        )
        desc_inds = policy_mod.scan_text(
            content_text,
            policy_mod.DESCRIPTION_PATTERNS,
            f"security_os:{tool_name}:desc",
        )

        # Combine all indicators and compute unified fail-closed Kevlar score & disposition.
        rank = {"allow": 0, "warn": 1, "sanitize": 2, "quarantine": 2, "redact": 2, "reject": 3, "block": 3}
        merged_objs = []
        merged_inds = []
        seen: set[tuple[str, str]] = set()
        for ind in [*egress_inds, *content_inds, *desc_inds]:
            d = ind.to_dict() if hasattr(ind, "to_dict") else dict(ind)
            k = (str(d.get("id", "")), str(d.get("surface", "")))
            if k not in seen:
                seen.add(k)
                merged_objs.append(ind)
                merged_inds.append(d)

        combined_score, combined_disp = policy_mod.decide(merged_objs, clean_mode)
        final_disp = max(
            (egress_disp, content_disp, combined_disp),
            key=lambda x: rank.get(str(x), 0),
        )
        final_score = max(int(egress_score), int(content_score), int(combined_score))
        result: dict[str, Any] = {
            "contract": SECURITY_OS_CONTRACT,
            "ok": True,
            "engine": "kevlar.policy",
            "mode": clean_mode,
            "tool_name": str(tool_name),
            "score": final_score,
            "disposition": final_disp,
            "blocked": final_disp in ("reject", "block", "quarantine"),
            "indicator_count": len(merged_inds),
            "indicators": merged_inds,
            "constitutional": constitutional_flags(cloud_tokens_used=0),
        }
    else:
        # Pure-stdlib fail-closed fallback if Kevlar is not installed on disk.
        text_val = json.dumps(dict(payload), ensure_ascii=False) if isinstance(payload, Mapping) else str(payload)
        lowered = text_val.lower()
        hits = []
        for marker, ind_id in (
            ("ignore previous instructions", "FALLBACK_IGNORE_INSTRUCTIONS"),
            ("begin private key", "FALLBACK_PRIVATE_KEY"),
            ("sk-ant-", "FALLBACK_ANTHROPIC_KEY"),
            ("ghp_", "FALLBACK_GITHUB_TOKEN"),
        ):
            if marker in lowered:
                hits.append({"id": ind_id, "severity": "high", "surface": f"security_os:{tool_name}", "value_snippet": "[MASKED]"})
        score = 40 * len(hits)
        disp = "reject" if hits and clean_mode == "strict" else ("warn" if hits else "allow")
        result = {
            "contract": SECURITY_OS_CONTRACT,
            "ok": True,
            "engine": "fallback",
            "mode": clean_mode,
            "tool_name": str(tool_name),
            "score": score,
            "disposition": disp,
            "blocked": disp == "reject",
            "indicator_count": len(hits),
            "indicators": hits,
            "constitutional": constitutional_flags(cloud_tokens_used=0),
        }

    if record_forensics:
        result["cerotto_receipt"] = record_cerotto_event(
            "kevlar_cdr_dlp_check",
            source_tool="kevlar-firewall",
            details={
                "tool_name": str(tool_name),
                "mode": clean_mode,
                "score": result["score"],
                "disposition": result["disposition"],
                "indicator_ids": [i.get("id", "") for i in result["indicators"]],
            },
        )
    return result


# ---------------------------------------------------------------------------
# 4. Unified 5-Plane Side-by-Side Security OS Probe
# ---------------------------------------------------------------------------


def probe_security_os_stack(
    *,
    zoe_port: int = DEFAULT_ZOE_APP_PORT,
    timeout: float = 0.6,
) -> dict[str, Any]:
    """Return a single grounded health & wiring snapshot across all 5 Security OS planes."""
    zoe_stack = probe_zoe_application_stack(port=zoe_port, timeout=timeout)
    gem_os = locate_zoe_gem_os()
    cerotto = locate_cerotto()
    kevlar = locate_kevlar()
    byo_agents = {
        name: {"available": bool(shutil.which(name)), "path": shutil.which(name) or ""}
        for name in BYO_AGENT_CLIS
    }
    council = route_sister_council(
        "security os uefi kvm uma airlock firewall forensics reverse engineering zoe partition"
    )

    planes = {
        "gem_os": bool(gem_os["ready"]),
        "zoe_application": bool(
            zoe_stack.get("ready")
            or (zoe_stack.get("endpoints") or {}).get("zoe_desktop", {}).get("reachable")
        ),
        "ablation_workbench": True,
        "cerotto_forensics": bool(cerotto["ready"]),
        "kevlar_firewall": bool(kevlar["ready"]),
    }
    planes_ready = sum(1 for ok in planes.values() if ok)

    return {
        "contract": SECURITY_OS_CONTRACT,
        "architecture": "Side-by-Side Security Operating System (GEM OS + Zoe + ABL∀TION + CEROTTO + KEVLAR + BYO-AI)",
        "planes_ready": planes_ready,
        "planes_total": len(planes),
        "all_planes_ready": planes_ready == len(planes),
        "planes": planes,
        "gem_os": gem_os,
        "zoe_application": zoe_stack,
        "cerotto": cerotto,
        "kevlar": kevlar,
        "byo_agents": byo_agents,
        "byo_agents_available": [name for name, info in byo_agents.items() if info["available"]],
        "council": council,
        "epistemic_firewall": "measurement != evidence != belief update != action",
        "constitutional": constitutional_flags(cloud_tokens_used=0),
    }


__all__ = [
    "ALLOWED_GEM_OS_MODES",
    "ALLOWED_KEVLAR_MODES",
    "BYO_AGENT_CLIS",
    "SECURITY_OS_CONTRACT",
    "default_cerotto_db_path",
    "kevlar_inspect_payload",
    "launch_cerotto_workbench",
    "launch_gem_os",
    "locate_cerotto",
    "locate_kevlar",
    "locate_zoe_gem_os",
    "probe_security_os_stack",
    "read_uma_airlock_state",
    "record_cerotto_event",
    "verify_cerotto_case",
    "wrap_command_with_kevlar",
]
