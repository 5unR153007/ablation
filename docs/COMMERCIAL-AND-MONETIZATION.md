# Ablation: Commercial Packaging, Licensing & Reverse Engineering Stack

**Product:** `ablation-tool` `3.0.0` for Reverse Engineering CLI, `gem-lab` Workbench, **Zoe Stability & Security** Safety Net, and Headless Engine.  
**Website:** `https://nuclide-research.com/`  
**Positioning:** Unified reverse-engineering platform merging 37+ ISA static/taint/decompilation engines, **Zoe** as the personification of stability and security, live custom module building during reverse engineering, bring-any-LLM and own-agent support under the **Zoe Safety Net**, **Zoe-GEM OS** runtime across the 9 Canonical Sisters, **Amazon Frontier Models**, **CellGemma** bio-binary residual subtraction and CFG min-cut, 38-family cryptanalysis, full UI/CLI accessibility, and **Nicholas Michael Kloster**'s Autonomy Equation `A(S)` and Operational Metacognition.

---

## 1. Licensing & Distribution Model

Ablation source code in this repository is licensed under `GPL-3.0-or-later` (see `LICENSE` and `LICENSES-AND-ATTRIBUTIONS.md`). Commercial licensing, team distributions, and packaged releases are maintained separately at `https://www.nuclide-research.com/ablation/`.

| Edition | Licensing | Scope | Included Capabilities |
| :--- | :--- | :--- | :--- |
| **Ablation Perpetual** | **Perpetual commercial license** (see `nuclide-research.com/ablation`) | Individuals and teams. Perpetual use with updates included when released. Zero subscriptions. | Full platform: all 37+ CPU, ECU, firmware, and VM disassemblers and local decompilers; live **Custom Module Builder** via `ablation module create` and GEM Lab `Build Custom Module`; **BYO any-LLM & own-agent** support under the **Zoe Safety Net**; **Zoe Offline / 0-Cloud-Token** mode via `--zoe-offline`; native **GEM Lab** desktop workbench via `ablation gui` or `gem launch` with WCAG AA/AAA accessibility; GUI-free `ablation headless` CLI & `HeadlessEngine` Python API with SARIF 2.1.0 and CNSA 2.0 SHA-384 Merkle receipts; **CellGemma** residual boilerplate subtraction & CFG min-cut; 38-family Cryptanalysis Observatory; and **Zoe Stability & Security** telemetry. |

- **Teams included:** No per-seat surcharge or floating-seat add-on.
- **Keep forever:** Perpetual license with no recurring renewal.
- **Updates included:** Future Ablation updates included when released.
- **Zero subscriptions:** No monthly plans, no annual renewals, and no paid add-ons.

*Dual-License Scope Boundary: Commercial licensing applies strictly to Nicholas Michael Kloster's original `ablation` codebase in `ablation/` plus `ablation/zoe_stem/`, `modules/`, and `sweeps/`. Third-party copyleft components inside `gem-lab/` such as GNOME Baobab `GPL-2.0-or-later` chart views/palettes and Canonical Vanilla `LGPL-3.0` SVG icons retain their upstream copyleft obligations unless replaced or excluded in proprietary distributions, and `unicorn` under `GPL-2.0-only` remains isolated in the optional `emulation` extra. `zoe/components/cerotto` remains strictly proprietary/separate. See `LICENSES-AND-ATTRIBUTIONS.md`.*

---

## 2. Unified Reverse Engineering Architecture

1. **Zoe Stability & Security Safety Net (`ablation.zoe_stem.safety_net`):** Launching `ablation gui` or `gem launch` docks Ablation's analysis tree on the left and **Zoe** in `Zoe Offline / 0-Cloud-Token` mode by default on the right, enforcing NFKD homoglyph filtering, untrusted binary data fencing, `shell=False` execution, loopback SSRF checks, outbound DLP secret redaction, SHA-384 Merkle receipts, and objective Kloster `A(S)` / `A_tau(p)` / `K_phi(p)` measurements.
2. **BYO Any-LLM & Own-Agent-At-Your-Own-Risk:** Bring any model ID, OpenAI-compatible endpoint, local loopback server, or external AI agent CLI via `--mode openai --base-url ... --model ...`, `--mode zoe-local`, or `--mode cli --agent-cmd ...` with zero closed allowlists. External agents execute under user-supplied credentials and agent policy at the user's own risk while Ablation supplies the reverse-engineering utility and Zoe agentic safety net. Ablation runs directly with standalone CLI and Python APIs with zero external server bridges or disassembler extensions.
3. **Live Custom Module Builder (`ablation.module_builder`):** Analysts scaffold, AST-validate against unsafe subprocess/network/eval patterns, SHA-256 verify, and register custom `scanner`, `parser`, `taint`, and `analyzer` modules directly while inspecting a binary via `ablation module create`, REPL `/module`, or GEM Lab's `Build Custom Module` via `Alt+M`.
4. **Full Accessibility across UI and CLI:** CLI `--accessible` and `--no-color` honor `NO_COLOR`, `CLICOLOR=0`, `TERM=dumb`, and `ABLATION_ACCESSIBLE=1` alongside GEM Lab WCAG AA `>= 4.5:1` and AAA `>= 7.0:1` palettes, 85% to 200% text scaling, line/letter spacing, reduced motion, 2px focus rings, Atk screen-reader descriptions, and keyboard shortcuts.
5. **CellGemma, Zoe-GEM OS & Formal Foundations in `ablation.zoe_stem.cellgemma_re` and `zoe_os_runtime`:** Theorem 18 Stage-0 libc/CRT/RTOS boilerplate mean-shift subtraction, Cooper-Harvey-Kennedy CFG dominators plus Edmonds-Karp min-cut, 38-family Cryptanalysis Observatory, CNSA 2.0 SHA-384 Merkle receipt chains, and Nicholas Michael Kloster's Autonomy Equation `A(S)` from March 2026.

---

## 3. Constitutional & Governance Guardrails

- Strictly defensive and authorized reverse engineering and security research only.
- Enforces all 7 constitutional flags globally: `advisory_only=True`, `clinical_action_authorized=False`, `cure_claim=False`, `wet_lab_validation_required=True`, `sentience_claimed=False`, `zoe_clone_claimed=False`, `l5_agi_qualified=False`, and `external_actions=0`.
