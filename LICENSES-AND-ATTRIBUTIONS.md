# Licenses, Upstream Attributions, and Commercial Boundary

This document records the grounded license audit for **Ablation** (`ablation-tool` `2.96.0`), the embedded **GEM Lab** (`gem-lab`) workbench, the integrated **Zoe** source tree (`zoe/`), and declared Python dependencies.

---

## 1. Core Project & Dual-Licensing Scope

| Component | Path | License | Copyright / Holder | Commercial Dual-License Scope |
| :--- | :--- | :--- | :--- | :--- |
| **Ablation Engine, CLI & Analyzers** | `ablation/`, `modules/`, `sweeps/`, `LICENSE` | `GPL-3.0-or-later` | Nicholas Michael Kloster | Original `ablation` code authored by Nicholas Michael Kloster is eligible for commercial dual-licensing (see `docs/COMMERCIAL-AND-MONETIZATION.md`), excluding third-party copyleft files. |
| **Ablation x Zoe Stem Layer** | `ablation/zoe_stem/` | `GPL-3.0-or-later` | Nicholas Michael Kloster | Pure Python stdlib implementation of Kloster $A_\tau(p)$ / $K_\phi(p)$ operational metacognition (originally formulated March 6, 2026), Gear-1 Zoe-ELIZA, and BYO-Agent routing. Eligible for commercial dual-licensing. |

---

## 2. ZOE Source Tree (`zoe/ZOE-SOURCE.json`, `zoe/NOTICE`, `zoe/components.lock.json`)

- **Base Tree (`zoe/`):** `GPL-3.0-or-later` (`zoe/LICENSE`), imported via `git archive` from `https://github.com/Ablation-Tool/zoe` at revision `8ac90bb7364d27eb4814498c93a2b7c00ef109f6` (`identity: "ZOE is allgems"`).
- **Historical Recognition (`zoe/NOTICE`):** Recognizes **Gary Arlen Kildall (1942-1994)** (CP/M, Digital Research, oversight of GEM introduced February 28, 1985), **Dorothy McEwen Kildall**, **Lee Jay Lorenzen**, and **Don Heiskell's GSX team**. ZOE and GEM Lab are separate modern projects containing no original 1985 Digital Research source code, and imply no affiliation or endorsement.
- **Accessible-Volume Attribution:** The accessible-volume / operational metacognition equation ($A_\tau(p)$) is credited to **Nicholas Michael Kloster** (March 6, 2026).

### Subcomponents in `zoe/components/`

| Component | License | Copyright / Notice | Distribution Rule |
| :--- | :--- | :--- | :--- |
| `zoe/components/cerotto` | **Proprietary / All Rights Reserved** (`zoe/components/cerotto/LICENSE`) | `Copyright (c) 2026 Nicholas Kloster` | **Strictly excluded** from open-source GPL sdist/wheel builds (`pyproject.toml` package/data exclusions). Distributed only as a separate external-process commercial/enterprise add-on. Contains vendored `sqlite3.c` (Public Domain) inside the proprietary tree. |
| `zoe/components/kevlar` | `MIT` (`zoe/components/kevlar/LICENSE`) | `Copyright (c) 2026 Ablation-Tool` | GPL-3.0-compatible; MCP Content Disarm & Reconstruct / policy firewall. |
| `zoe/components/next-token-predictability` | `MIT` (`zoe/components/next-token-predictability/LICENSE`) | `Copyright (c) 2026 Nicholas Michael Kloster` | GPL-3.0-compatible; accessible-volume measurement research harness. |
| `zoe/components/brain-gem` | `GPL-3.0-or-later` (`LICENSE`, `NOTICE`) | Nicholas Michael Kloster + upstream notices | Retains upstream `GPL-2.0-or-later` (Baobab / UpdateManager) and `LGPL-3.0` (Vanilla icons) obligations. |
| `zoe/components/graphics-environment-manager` | `GPL-3.0-or-later` (`LICENSE`, `NOTICE`, `UPSTREAM-NOTICE`) | Nicholas Michael Kloster + upstream notices | Retains upstream `GPL-2.0-or-later` and `LGPL-3.0` obligations. |
| `zoe/components/gem-helen` | `GPL-3.0-or-later` (`zoe/LICENSE`) | Covered by `zoe/LICENSE` & `zoe/NOTICE` | No separate subdirectory `LICENSE` file. |
| `zoe/components/pdf-signature-toolkit` | `GPL-3.0-or-later` (`zoe/LICENSE`) | Covered by `zoe/LICENSE` & `zoe/NOTICE` | No separate subdirectory `LICENSE` file. |
| `zoe/components/Chalkboard` | `GPL-3.0-or-later` (`zoe/LICENSE`) | Covered by `zoe/LICENSE` & `zoe/NOTICE` | Content/template library; not a GUI process. |
| `zoe/guiai-lab` | `GPL-3.0-or-later` (`zoe/LICENSE`) | Covered by `zoe/LICENSE` & `zoe/NOTICE` | Host component registry and unified CLI. |

---

## 3. GEM Lab Workbench (`gem-lab/NOTICE`, `gem-lab/licenses/`)

`gem-lab/` retains upstream copyleft and permissive attributions per `gem-lab/NOTICE`:

| Upstream Work | Affected Files | License | Copyright / Reference |
| :--- | :--- | :--- | :--- |
| **GNOME Baobab 49.1** | `gem-lab/gem/rings_view.py`, `gem-lab/gem/chart_colors.py` | `GPL-2.0-or-later` | Copyright (C) 2008 Igalia; 2013 Stefano Facchini (`baobab-ringschart.vala`, `baobab-treemap.vala`, `baobab-chart.vala`, `baobab-window.vala`). See `gem-lab/licenses/GPL-2.0.txt`. |
| **Canonical Vanilla Framework Icons** | `gem-lab/gem/icons/p-icon--*.svg` | `LGPL-3.0` | Copyright Canonical Ltd. (commit `0afdee45c2e14373e9c0df9c3f846148f08f84c9`). See `gem-lab/licenses/LGPL-3.0.txt`. |
| **Ubuntu UpdateManager Patterns** | `gem-lab/gem/gtk_app.py` | `GPL-2.0-or-later` (behavioral notice) | Behavioral patterns only (no copied source files). |
| **Solarized Terminal Palettes** | `gem-lab/gem/preferences.py` | `MIT` | Ethan Schoonover (`gem-lab/licenses/Solarized-MIT.txt`). |

**Commercial Boundary Note:** Because GNOME Baobab chart code (`GPL-2.0-or-later`) and Vanilla SVG paths (`LGPL-3.0`) carry upstream copyleft obligations, commercial dual-licensing of Ablation applies strictly to Nicholas Michael Kloster's original codebase. Proprietary commercial distributions that omit copyleft obligations must replace or exclude those third-party copyleft files, or ship the workbench under its GPL/LGPL terms.

---

## 4. Python Runtime & Optional Dependencies

Verified against installed package metadata (`importlib.metadata`) and `pyproject.toml` / `gem-lab/pyproject.toml`:

| Package | Extra / Tier | Declared License | Commercial / Copyleft Notes |
| :--- | :--- | :--- | :--- |
| `capstone` (`>=5.0.1`) | Core | `BSD` | Permissive disassembly engine. |
| `numpy` (`>=1.26.0`) | Core | `BSD-3-Clause` (with `0BSD`/`MIT`/`Zlib`/`CC0-1.0` components) | Permissive array mathematics. |
| `lief` (`>=0.16.0`) | Core | `Apache-2.0` | Permissive ELF/PE/Mach-O parser. |
| `fastembed` (`>=0.3.0`) | Core | `Apache-2.0` | Permissive local embedding runtime. |
| `pyelftools` (`>=0.29`) | Core | `Public Domain` (`Unlicense` / PD) | Permissive ELF/DWARF parser. |
| `pydantic` (`>=2.0.0`) | Core | `MIT` | Required by `ablation/analyzers/llm_analyst/schemas.py`. |
| `anthropic` (`>=0.30.0`) | `byo-agent`, `llm` | `MIT` | Optional BYO-Agent SDK. |
| `openai` (`>=1.0.0`) | `byo-agent` | `Apache-2.0` | Optional BYO-Agent SDK. |
| `google-genai` (`>=1.0.0`) | `byo-agent` | `Apache-2.0` | Optional BYO-Agent SDK. |
| `pyte` (`>=0.8.1,<1`) | `gui`, `gem-lab` core | `LGPLv3` | Optional in `ablation` CLI (`gui` extra); required for `gem-lab` embedded terminal. |
| `tkinterdnd2` (`==0.7.0`) | `gem-lab[dnd]` | `MIT` | Strictly optional extra in `gem-lab`; desktop falls back cleanly when absent. |
| `pywinpty` (`>=2,<3`) | `gem-lab` (Windows) | `MIT` | Windows ConPTY support only. |
| `pyyaml` (`>=6.0`) | `yaml` | `MIT` | Optional extra; lazily imported only inside `JunosTargetProfile.from_name()`. |
| `lz4` (`>=4.0`) | `bytecode` | `BSD` | Optional extra for compressed containers. |
| `xdis` (`>=6.0`) | `bytecode` | `GPL` | Optional bytecode analyzer dependency; isolated from core install. |
| `angr` (`>=9.2.90`) | `full` | `BSD-2-Clause` | Heavy optional symbolic execution extra. |
| `unicorn` (`>=2.0.0`) | **`emulation` ONLY** | Python bindings `BSD`; bundled C/QEMU TCG core (`libunicorn.so`) **`GPL-2.0-only`** | **Strictly isolated** under `[project.optional-dependencies] emulation` and lazily imported only inside `ablation/analyzers/dynamic_sandbox.py`. Never included in the core install or `full` extra to prevent unintended `GPL-2.0-only` C binary coupling. |

---

## 5. Constitutional & Scope Invariants

- **Authorized Defensive Use Only:** Ablation is designed strictly for authorized reverse engineering, firmware auditing, software composition verification, and security research.
- **Constitutional Flags:** `advisory_only=True`, `clinical_action_authorized=False`, `cure_claim=False`, `sentience_claimed=False`, `zoe_clone_claimed=False`, `l5_agi_qualified=False`, `external_actions=0`.
