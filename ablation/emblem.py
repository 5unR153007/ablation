"""Ablation x Zoe Ruby-Diamond-With-Sprout Terminal Emblem Renderer.

Pure Python stdlib pixel-art renderer using Unicode half-blocks (`\u2580` / `\u2584`)
and ANSI 24-bit color escapes in color TTY mode, degrading cleanly to a
screen-reader-friendly plain-text header in `--accessible`, `--no-color`, or
non-TTY environments.
"""

from __future__ import annotations

import os
import sys
from typing import Mapping, Tuple

EMBLEM_ALT_LINE: str = "[Ablation x Zoe | Ruby-Sprout Emblem]"
EMBLEM_ACCESSIBLE_ALT: str = "[Ablation x Zoe Emblem: Ruby Diamond with Sprout - Stability & Security]"

# 16x16 pixel-art grid depicting the faceted crimson-ruby diamond with
# happy arc eyes and two-leaf mint-green sprout rising from the base.
_PIXEL_GRID: Tuple[str, ...] = (
    "...BBBBBBBBBB...",
    "..BMMLLLLLLMMB..",
    ".BMPPPPPPPPPPMB.",
    "BRMPEEPPPPEEPPRB",
    "BRMPPPPEEPPPPMRB",
    "BBRMMMPPPPMMMRRB",
    ".BRRMMMMMMMMRRB.",
    ".BRRRMMMMMMRRRB.",
    "..BRRGGMMGGRRB..",
    "..BRGGGGGGGGRB..",
    "...BRRGSSGRRB...",
    "...BRRRSSRRRB...",
    "....BRRSSRRB....",
    ".....BRSSRB.....",
    "......BRRB......",
    ".......BB.......",
)

_PALETTE: dict[str, Tuple[int, int, int]] = {
    "B": (168, 12, 44),    # Dark ruby outer bezel
    "R": (218, 30, 68),    # Deep crimson facet
    "M": (238, 72, 108),   # Medium rose facet
    "P": (248, 148, 172),  # Soft pink crown facet
    "L": (253, 198, 210),  # Highlight pink
    "E": (44, 34, 38),     # Charcoal happy eyes / smile
    "G": (126, 232, 168),  # Mint-green sprout leaves
    "S": (88, 208, 140),   # Mint-green sprout stem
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
    """Render the Ablation x Zoe ruby-diamond-with-sprout terminal header emblem."""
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
        f"\x1b[1;38;2;240;72;108m{title}\x1b[0m",
        f"\x1b[38;2;126;232;168m{subtitle}\x1b[0m",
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
