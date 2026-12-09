"""ABL∀TION by Nuclide Research - Obsidian + Caustic Astroidal Ellipse Terminal Emblem Renderer.

Pure Python stdlib pixel-art renderer using Unicode half-blocks (`\u2580` / `\u2584`)
and ANSI 24-bit color escapes in color TTY mode, degrading cleanly to a
screen-reader-friendly plain-text header in `--accessible`, `--no-color`, or
non-TTY environments.
"""

from __future__ import annotations

import os
import sys
from typing import Mapping, Tuple

EMBLEM_ALT_LINE: str = "[ABL∀TION | Obsidian + Caustic Elliptical Emblem]"
EMBLEM_ACCESSIBLE_ALT: str = "[ABL∀TION by Nuclide Research: Parametric 16-Ellipse Astroidal Caustic Emblem - Stability & Security]"

# 16x16 Obsidian + Caustic 16-Ellipse Astroidal Caustic tile:
# Mineral Teal (#2E6E86) outer caustic wings -> Mid-Cyan (#53A4C2) -> Archival Bone (#E9E3D3) vertical elliptical caustic.
_PIXEL_GRID: Tuple[str, ...] = (
    "..OOOOOOOOOOOO..",
    ".OOOOOOBBOOOOOO.",
    "OOOOOOBCCBBOOOOO",
    "OOOOOBCTTTCBOOOO",
    "OOOOBCTTTTCCBOOO",
    "OOOBCTOOOOOCBOOO",
    "OOTCBTOOOOBCTTOO",
    "OTCCBOOOOOOBCCTO",
    "OTCCBOOOOOOBCCTO",
    "OOTCBTOOOOBCTTOO",
    "OOOBCTOOOOOCBOOO",
    "OOOOBCTTTTCCBOOO",
    "OOOOOBCTTTCBOOOO",
    "OOOOOOBCCBBOOOOO",
    ".OOOOOOBBOOOOOO.",
    "..OOOOOOOOOOOO..",
)

_PALETTE: dict[str, Tuple[int, int, int]] = {
    "O": (14, 16, 18),     # Obsidian Ink tile (#0E1012)
    "T": (46, 110, 134),   # Mineral Teal horizontal caustic (#2E6E86)
    "C": (83, 164, 194),   # Mid-Cyan caustic curve (#53A4C2)
    "B": (233, 227, 211),  # Archival Bone vertical ellipse (#E9E3D3)
}


def _rgb_fg(rgb: Tuple[int, int, int]) -> str:
    return f"\x1b[38;2;{rgb[0]};{rgb[1]};{rgb[2]}m"


def _rgb_bg(rgb: Tuple[int, int, int]) -> str:
    return f"\x1b[48;2;{rgb[0]};{rgb[1]};{rgb[2]}m"


def _render_pixel_rows(width: int = 16) -> list[str]:
    rows = _PIXEL_GRID
    scale = 2 if width >= 24 else 1
    lines: list[str] = []
    for r in range(0, len(rows), 2):
        top_row = rows[r]
        bot_row = rows[r + 1] if r + 1 < len(rows) else ("." * len(top_row))
        parts: list[str] = []
        for c_idx in range(len(top_row)):
            top_ch = top_row[c_idx]
            bot_ch = bot_row[c_idx]
            top_rgb = _PALETTE.get(top_ch)
            bot_rgb = _PALETTE.get(bot_ch)
            if top_rgb is None and bot_rgb is None:
                cell = " "
            elif top_rgb is not None and bot_rgb is None:
                cell = f"{_rgb_fg(top_rgb)}\x1b[49m\u2580\x1b[0m"
            elif top_rgb is None and bot_rgb is not None:
                cell = f"{_rgb_fg(bot_rgb)}\x1b[49m\u2584\x1b[0m"
            elif top_rgb == bot_rgb:
                cell = f"{_rgb_fg(top_rgb)}\u2588\x1b[0m"
            else:
                cell = f"{_rgb_fg(top_rgb)}{_rgb_bg(bot_rgb)}\u2580\x1b[0m"
            parts.append(cell * scale)
        lines.append("".join(parts))
    return lines


def render_terminal_emblem(
    accessible: bool = False,
    no_color: bool = False,
    width: int = 16,
    *,
    title: str = "Ablation v3.0.0",
    subtitle: str = "Zoe (Stability & Security)",
    detail: str = "Perpetual $500 | 0-Cloud-Token Ready",
    env: Mapping[str, str] | None = None,
    is_tty: bool | None = None,
) -> str:
    """Render the ABL∀TION Obsidian + Caustic 16-ellipse astroidal caustic terminal header emblem."""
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
    tty_active = bool(sys.stdout.isatty()) if is_tty is None else bool(is_tty)

    if accessible or env_accessible or no_color or env_no_color or not tty_active:
        header = EMBLEM_ACCESSIBLE_ALT if (accessible or env_accessible) else EMBLEM_ALT_LINE
        lines = [header, f"  {title}", f"  {subtitle}"]
        if detail:
            lines.append(f"  {detail}")
        return "\n".join(lines)

    art_lines = _render_pixel_rows(width=width)
    info_lines = [
        "",
        f"\x1b[1;38;2;233;227;211m{title}\x1b[0m",
        f"\x1b[38;2;83;164;194m{subtitle}\x1b[0m",
        f"\x1b[2m{detail}\x1b[0m" if detail else "",
        "\x1b[2madvisory_only=True | external_actions=0\x1b[0m",
        "",
        "",
        "",
    ]
    combined: list[str] = []
    for idx, art in enumerate(art_lines):
        right = info_lines[idx] if idx < len(info_lines) else ""
        if right:
            combined.append(f"{art}   {right}")
        else:
            combined.append(art)
    return "\n".join(combined)


__all__ = [
    "EMBLEM_ACCESSIBLE_ALT",
    "EMBLEM_ALT_LINE",
    "render_terminal_emblem",
]
