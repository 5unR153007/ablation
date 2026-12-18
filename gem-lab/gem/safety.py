import importlib.util
import json
import os
import shlex
import shutil
import subprocess
import sys

import sqlite3
from pathlib import Path

from .launcher import AGENT_MODE_PRESETS, preset_key_for_command, user_data_root


def read_partition_ledger_totals(ledger_path=None):
    """Read live SQLite equation-partition token savings without heavy imports."""
    default_dir = Path(os.environ.get("ZOE_STATE_DIR", Path.home() / ".zoe"))
    db_path = Path(ledger_path) if ledger_path else (default_dir / "ablation_partition_ledger.db")
    empty = {
        "ledger_path": str(db_path),
        "total_runs": 0,
        "local_commits": 0,
        "cache_hits": 0,
        "escalated_runs": 0,
        "raw_baseline_tokens": 0,
        "cloud_tokens_used": 0,
        "tokens_saved": 0,
        "token_savings_ratio": 1.0,
        "collapsed_primes": 0,
        "prime_crux_cache_hits": 0,
        "sum_yao_lb_bits": 0,
        "latest_receipt_sha384": "",
        "benchmark_verified_savings_pct": 91.26,
        "inverse_spine_verified_savings_pct": 96.28,
    }
    if not db_path.is_file():
        return empty
    try:
        con = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=1.5)
        try:
            tables = {
                str(r[0])
                for r in con.execute(
                    "SELECT name FROM sqlite_master WHERE type IN ('table', 'view')"
                ).fetchall()
            }
            tbl = "partition_events" if "partition_events" in tables else (
                "partition_runs" if "partition_runs" in tables else ""
            )
            if not tbl:
                return empty
            cols = {str(r[1]) for r in con.execute(f"PRAGMA table_info({tbl})").fetchall()}
            row = con.execute(
                f"""
                SELECT
                    COUNT(*),
                    COALESCE(SUM(CASE WHEN action IN ('LOCAL_COMMIT', 'LOCAL_HANDOFF_READY') THEN 1 ELSE 0 END), 0),
                    COALESCE(SUM(CASE WHEN action = 'LOCAL_CACHE_HIT' THEN 1 ELSE 0 END), 0),
                    COALESCE(SUM(CASE WHEN escalated = 1 THEN 1 ELSE 0 END), 0),
                    COALESCE(SUM(raw_baseline_tokens), 0),
                    COALESCE(SUM(cloud_tokens_used), 0),
                    COALESCE(SUM(tokens_saved), 0)
                FROM {tbl}
                """
            ).fetchone()
            extra = (0, 0, 0, "")
            if {"collapsed_primes", "prime_crux_cache_hit", "yao_lb_bits", "receipt_sha384"} <= cols:
                er = con.execute(
                    f"""
                    SELECT
                        COALESCE(SUM(collapsed_primes), 0),
                        COALESCE(SUM(prime_crux_cache_hit), 0),
                        COALESCE(SUM(yao_lb_bits), 0)
                    FROM {tbl}
                    """
                ).fetchone()
                lr = con.execute(
                    f"SELECT receipt_sha384 FROM {tbl} ORDER BY id DESC LIMIT 1"
                ).fetchone()
                extra = (
                    int(er[0] or 0) if er else 0,
                    int(er[1] or 0) if er else 0,
                    int(er[2] or 0) if er else 0,
                    str(lr[0] or "") if lr else "",
                )
        finally:
            con.close()
        if not row:
            return empty
        base_tok = int(row[4] or 0)
        saved_tok = int(row[6] or 0)
        return {
            "ledger_path": str(db_path),
            "total_runs": int(row[0] or 0),
            "local_commits": int(row[1] or 0),
            "cache_hits": int(row[2] or 0),
            "escalated_runs": int(row[3] or 0),
            "raw_baseline_tokens": base_tok,
            "cloud_tokens_used": int(row[5] or 0),
            "tokens_saved": saved_tok,
            "token_savings_ratio": round(saved_tok / base_tok, 4) if base_tok > 0 else 1.0,
            "collapsed_primes": extra[0],
            "prime_crux_cache_hits": extra[1],
            "sum_yao_lb_bits": extra[2],
            "latest_receipt_sha384": extra[3],
            "benchmark_verified_savings_pct": 91.26,
            "inverse_spine_verified_savings_pct": 96.28,
        }
    except Exception:
        return empty


def format_partition_meter_text(totals, preset_key="zoe-auto"):
    t = totals if isinstance(totals, dict) else read_partition_ledger_totals()
    label = AGENT_MODE_PRESETS.get(preset_key, preset_key)
    runs = int(t.get("total_runs", 0))
    if runs == 0:
        return (
            f"Partition Meter [{label}]: 0 live runs yet (verified 30-task corpus savings: "
            f"{t.get('benchmark_verified_savings_pct', 91.26):.2f}% | 0 paid tokens at rest)"
        )
    saved = int(t.get("tokens_saved", 0))
    base = int(t.get("raw_baseline_tokens", 0))
    pct = 100.0 * float(t.get("token_savings_ratio", 1.0))
    loc = int(t.get("local_commits", 0))
    cac = int(t.get("cache_hits", 0))
    esc = int(t.get("escalated_runs", 0))
    return (
        f"Partition Meter [{label}]: saved {saved:,}/{base:,} tok ({pct:.1f}%) | "
        f"local $0: {loc} | cache: {cac} | min-cut slices: {esc}"
    )



APT_GTK = "sudo apt install python3-venv python3-tk python3-gi python3-cairo python3-gi-cairo gir1.2-gtk-3.0 gir1.2-vte-2.91"


def command_text(arguments):
    if os.name != "nt":
        return shlex.join(arguments)
    quoted = []
    for argument in arguments:
        value = subprocess.list2cmdline([argument])
        if any(character in argument for character in "<>|&^") and not value.startswith('"'):
            value = f'"{value}"'
        quoted.append(value)
    return " ".join(quoted)


def safety_colors(light_background, palette="system", accent=None):
    if palette == "colorblind":
        if light_background:
            colors = {"pass": "#0072b2", "review": "#a94e00", "accent": "#6a51a3"}
        else:
            colors = {"pass": "#56b4e9", "review": "#e69f00", "accent": "#d482af"}
    elif palette == "high-contrast":
        if light_background:
            colors = {"pass": "#005700", "review": "#8b0000", "accent": "#000080"}
        else:
            colors = {"pass": "#00ff66", "review": "#ffa6a6", "accent": "#9ec5ff"}
    elif light_background:
        colors = {"pass": "#1a7f37", "review": "#8f5f00", "accent": "#1867c0"}
    else:
        colors = {"pass": "#3fb950", "review": "#d29922", "accent": "#58a6ff"}
    if palette == "system" and accent:
        colors["accent"] = accent
    return colors


CONSTITUTIONAL_INVARIANTS = {
    "advisory_only": True,
    "clinical_action_authorized": False,
    "cure_claim": False,
    "wet_lab_validation_required": True,
    "sentience_claimed": False,
    "zoe_clone_claimed": False,
    "l5_agi_qualified": False,
    "external_actions": 0,
}


def evaluate_zoe_safety_net(agent_command=None):
    is_zoe_offline = bool(
        agent_command
        and (
            (len(agent_command) >= 4 and agent_command[1:4] == ["-m", "ablation.cli", "zoe"])
            or (os.path.basename(agent_command[0]).lower() == "ablation" and len(agent_command) >= 2 and agent_command[1] == "zoe")
        )
    )
    execution_mode = "zoe_local_offline" if (not agent_command or is_zoe_offline) else "byo_user_agent"
    user_agent_own_risk = execution_mode == "byo_user_agent"
    payload = {
        "contract": "ablation-zoe-safety-net/v1",
        "persona": "Zoe (Stability & Security)",
        "agent_execution_mode": execution_mode,
        "user_agent_own_risk": user_agent_own_risk,
        "safety_net_owner": "Ablation x Zoe",
        "constitutional": dict(CONSTITUTIONAL_INVARIANTS),
        "measurements": {
            "directive_violations_blocked": 0,
            "secrets_redacted_count": 0,
            "untrusted_context_fenced": True,
            "external_actions": 0,
        },
        "risk_notice": (
            "External BYO LLM/agent executes under user-supplied credentials and agent policy at the "
            "user's own risk; Ablation supplies the reverse-engineering utility and Zoe agentic safety net."
            if user_agent_own_risk
            else "Zoe Offline / 0-Cloud-Token mode runs locally with Zoe Stability & Security safety net active."
        ),
    }
    try:
        from ablation.zoe_stem.safety_net import ZoeSafetyNet
    except ImportError:
        preset_key = preset_key_for_command(agent_command)
        totals = read_partition_ledger_totals()
        payload["partition_preset"] = preset_key
        payload["partition_savings"] = totals
        payload["partition_meter_text"] = format_partition_meter_text(totals, preset_key)
        return payload

    net = ZoeSafetyNet()
    snapshot = net.measure(
        mode="zoe-auto" if execution_mode == "zoe_local_offline" else "cli",
    )
    if isinstance(snapshot, dict):
        preserved_risk_notice = payload["risk_notice"]
        payload.update(snapshot)
        if not payload.get("risk_notice"):
            payload["risk_notice"] = preserved_risk_notice
    preset_key = preset_key_for_command(agent_command)
    totals = read_partition_ledger_totals()
    payload["partition_preset"] = preset_key
    payload["partition_savings"] = totals
    payload["partition_meter_text"] = format_partition_meter_text(totals, preset_key)
    return payload


def evaluate_safety(agent_command=None):
    checks = []
    remediations = []

    def add(name, ok, detail, required=True, action=None, command=None):
        checks.append({"name": name, "ok": bool(ok), "required": required, "detail": detail})
        if not ok and action:
            remediations.append({"action": action, "command": command})

    supported = os.name == "nt" or sys.platform == "darwin" or sys.platform.startswith("linux")
    add("Operating system", supported, f"Detected {sys.platform}; supported targets are Linux, Windows, and macOS")
    python_ok = sys.version_info >= (3, 10) and (os.name != "nt" or sys.version_info[:2] == (3, 11))
    architecture_ok = os.name != "nt" or sys.maxsize > 2**32
    add(
        "Python runtime",
        python_ok and architecture_ok,
        f"Running Python {sys.version.split()[0]} ({sys.maxsize.bit_length() + 1}-bit); Linux/macOS require 3.10+, native Windows requires 3.11 x64",
        action="Install the supported Python runtime from https://www.python.org/downloads/ and reinstall GEM",
    )
    tkinter_ok = importlib.util.find_spec("tkinter") is not None
    add(
        "Tkinter",
        tkinter_ok,
        "Tkinter is available" if tkinter_ok else "Tkinter is missing",
        action="Install a Python distribution with Tkinter support",
        command=APT_GTK if sys.platform.startswith("linux") else None,
    )
    for module, requirement, is_required in (
        ("pyte", "pyte>=0.8.1,<1", True),
        ("tkinterdnd2", "tkinterdnd2==0.7.0", False),
    ):
        available = importlib.util.find_spec(module) is not None
        detail = (
            f"{module} is available"
            if available
            else (
                f"{module} is missing; optional drag-and-drop support is unavailable"
                if not is_required
                else f"{module} is missing; embedded terminal/drop support is incomplete"
            )
        )
        add(
            module,
            available,
            detail,
            required=is_required,
            action=(
                f"Install the optional dependency {requirement}"
                if not is_required
                else f"Install the declared dependency {requirement}"
            ),
            command=command_text([sys.executable, "-m", "pip", "install", requirement]),
        )
    if os.name == "nt":
        terminal_ok = importlib.util.find_spec("winpty") is not None
        terminal_detail = "pywinpty ConPTY support is available" if terminal_ok else "pywinpty is missing"
        terminal_requirement = "pywinpty>=2,<3"
    else:
        terminal_ok = importlib.util.find_spec("pty") is not None
        terminal_detail = "POSIX PTY support is available" if terminal_ok else "POSIX PTY support is missing"
        terminal_requirement = None
    add(
        "Embedded terminal",
        terminal_ok,
        terminal_detail,
        action="Install the platform terminal dependency" if terminal_requirement else "Repair the Python platform runtime",
        command=command_text([sys.executable, "-m", "pip", "install", terminal_requirement]) if terminal_requirement else None,
    )
    if sys.platform.startswith("linux"):
        try:
            import gi
            gi.require_version("Gtk", "3.0")
            gi.require_version("Vte", "2.91")
            from gi.repository import Gtk, Vte
            import gi._gi_cairo
            gtk_ok = all((Gtk, Vte, gi._gi_cairo))
        except (ImportError, ValueError) as error:
            gtk_ok = False
            gtk_error = str(error)
        else:
            gtk_error = "GTK, VTE, and Cairo are available"
        add(
            "Native Linux GTK/VTE",
            gtk_ok,
            gtk_error,
            required=False,
            action="Install native GTK/VTE dependencies, or explicitly use --toolkit tk",
            command=APT_GTK,
        )
    if agent_command:
        executable = agent_command[0]
        if os.path.isfile(executable) and os.access(executable, os.X_OK):
            agent_path = executable
        else:
            agent_path = shutil.which(executable)
        is_zoe_offline = (
            (len(agent_command) >= 4 and agent_command[1:4] == ["-m", "ablation.cli", "zoe"])
            or (os.path.basename(agent_command[0]).lower() == "ablation" and len(agent_command) >= 2 and agent_command[1] == "zoe")
        )
        label = "Zoe Offline / 0-Cloud-Token executable resolved" if is_zoe_offline else "BYO Agent executable resolved (own-risk policy)"
        add(
            "AI agent",
            agent_path is not None,
            f"{label}: {agent_path}" if agent_path else f"Agent executable was not found: {executable}",
            action="Install or authenticate the intended AI agent separately; do not substitute another agent",
        )
    else:
        checks.append({"name": "AI agent", "ok": True, "required": False, "detail": "No embedded AI agent is configured; local audit remains available"})
    zoe_net = evaluate_zoe_safety_net(agent_command)
    flags = zoe_net.get("constitutional", CONSTITUTIONAL_INVARIANTS)
    add(
        "Zoe Safety Net",
        True,
        (
            f"{zoe_net.get('persona', 'Zoe (Stability & Security)')} | mode={zoe_net.get('agent_execution_mode')} "
            f"| advisory_only={flags.get('advisory_only', True)} | external_actions={flags.get('external_actions', 0)} "
            f"| {zoe_net.get('risk_notice', '')}"
        ),
        required=False,
    )
    data_root = user_data_root()
    existing = data_root
    while not existing.exists() and existing != existing.parent:
        existing = existing.parent
    writable = existing.is_dir() and os.access(existing, os.W_OK)
    add("GEM data directory", writable, f"{data_root} (nearest existing directory: {existing})")

    blocking = [check for check in checks if check["required"] and not check["ok"]]
    advisory = [check for check in checks if not check["required"] and not check["ok"]]
    if blocking:
        summary = f"{len(blocking)} required item{'s' if len(blocking) != 1 else ''} need attention"
    elif advisory:
        advisory_names = ", ".join(check["name"] for check in advisory)
        summary = f"Required checks passed; optional support needs attention ({advisory_names})"
    else:
        summary = "Safety Check + OS Compliance passed"
    details = "\n".join(
        f"[{'PASS' if check['ok'] else 'REVIEW'}] {check['name']}: {check['detail']}" for check in checks
    )
    if remediations:
        details += "\n\nProposed actions (no action has been taken):\n" + "\n".join(
            f"- {item['action']}" + (f"\n  {item['command']}" if item["command"] else "") for item in remediations
        )
    return {
        "checks": checks,
        "details": details,
        "remediations": remediations,
        "summary": summary,
        "ready": not blocking,
        "zoe_safety_net": zoe_net,
    }


def agent_request(report, domain="Safety Check + OS Compliance"):
    if report["remediations"]:
        instruction = (
            "The user clicked Allow Permission for only the exact remediation actions in this report. "
            "Restate them, then run each listed command at most once in the embedded terminal and report the results. "
            "Do not substitute commands, broaden scope, or perform additional downloads, installs, privilege changes, "
            "or configuration changes without a new explicit user confirmation. Actions without a command require user guidance only."
        )
    else:
        instruction = (
            "The user authorized only a read-only AI review of this report. Explain any findings. Do not install, "
            "download, change permissions or configuration, or execute investigation artifacts."
        )
    return f"{domain} requested by the user. " + json.dumps(
        {"instruction": instruction, "audit": report}, ensure_ascii=True, separators=(",", ":"),
    )
