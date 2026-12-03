"""CLI Accessibility Helpers for Ablation x Zoe.

Supports:
  - Explicit flags: `--accessible`, `--no-color`
  - Standard environment variables: `NO_COLOR`, `CLICOLOR=0`, `TERM=dumb`, `ABLATION_ACCESSIBLE=1`
  - Semantic text status tags (`[PASS]`, `[WARN]`, `[FAIL]`, `[INFO]`)
  - Zero ANSI escape sequences and zero decorative spinner/box noise in accessible/no-color mode
"""

from __future__ import annotations

from dataclasses import dataclass
import os
import re
import sys
from typing import Any, Mapping, TextIO

_ANSI_ESCAPE_RE = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")

_STATUS_TAGS = {
    "pass": "[PASS]",
    "ok": "[PASS]",
    "warn": "[WARN]",
    "warning": "[WARN]",
    "fail": "[FAIL]",
    "error": "[FAIL]",
    "info": "[INFO]",
}


@dataclass(frozen=True)
class AccessibilityProfile:
    accessible: bool
    no_color: bool
    use_color: bool
    screen_reader: bool

    def to_dict(self) -> dict[str, Any]:
        return {
            "accessible": self.accessible,
            "no_color": self.no_color,
            "use_color": self.use_color,
            "screen_reader": self.screen_reader,
        }


def resolve_accessibility(
    *,
    accessible: bool = False,
    no_color: bool = False,
    stream: TextIO | None = None,
    env: Mapping[str, str] | None = None,
) -> AccessibilityProfile:
    """Resolve CLI accessibility & color profile from flags and environment."""
    env_map = os.environ if env is None else env
    env_accessible = str(env_map.get("ABLATION_ACCESSIBLE", "")).strip().lower() in {
        "1",
        "true",
        "yes",
        "on",
    }
    env_no_color = (
        bool(str(env_map.get("NO_COLOR", "")))
        or str(env_map.get("CLICOLOR", "")).strip() == "0"
        or str(env_map.get("TERM", "")).strip().lower() == "dumb"
    )
    resolved_accessible = bool(accessible or env_accessible)
    resolved_no_color = bool(no_color or env_no_color or resolved_accessible)

    target_stream = stream if stream is not None else sys.stdout
    isatty_fn = getattr(target_stream, "isatty", None)
    is_tty = bool(isatty_fn()) if callable(isatty_fn) else False
    use_color = (not resolved_no_color) and is_tty

    return AccessibilityProfile(
        accessible=resolved_accessible,
        no_color=resolved_no_color,
        use_color=use_color,
        screen_reader=resolved_accessible,
    )


def strip_ansi(text: str) -> str:
    """Remove ANSI escape sequences from text."""
    return _ANSI_ESCAPE_RE.sub("", str(text or ""))


def status_tag(kind: str) -> str:
    """Return explicit semantic text status tag (non-color-only signaling)."""
    return _STATUS_TAGS.get(str(kind or "info").strip().lower(), "[INFO]")


def format_heading(title: str, profile: AccessibilityProfile | None = None) -> str:
    clean = strip_ansi(title).strip()
    if profile and (profile.accessible or profile.no_color):
        return f"== {clean} =="
    return clean


def format_status_line(
    kind: str,
    label: str,
    detail: str = "",
    profile: AccessibilityProfile | None = None,
) -> str:
    tag = status_tag(kind)
    clean_label = strip_ansi(label).strip()
    clean_detail = strip_ansi(detail).strip()
    if clean_detail:
        return f"{tag} {clean_label}: {clean_detail}"
    return f"{tag} {clean_label}"


def emit_accessible(
    text: str,
    *,
    profile: AccessibilityProfile | None = None,
    stream: TextIO | None = None,
) -> None:
    target = stream if stream is not None else sys.stdout
    output = strip_ansi(text) if (profile is None or profile.no_color or profile.accessible) else text
    target.write(output + ("\n" if not output.endswith("\n") else ""))
    target.flush()


__all__ = [
    "AccessibilityProfile",
    "emit_accessible",
    "format_heading",
    "format_status_line",
    "resolve_accessibility",
    "status_tag",
    "strip_ansi",
]
