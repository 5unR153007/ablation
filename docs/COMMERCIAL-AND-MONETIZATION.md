# Ablation x Zoe: Commercial Packaging, Licensing Tiers & Portfolio Moat

**Product:** `ablation-tool` `2.96.0` (CLI + `gem-lab` Workbench + Self-Contained `ablation.zoe_stem` Engine)  
**Positioning:** Offline-capable, cryptographically auditable binary & firmware security platform combining 30+ ISA static/taint analysis with Kloster $A_\tau(p)$ zero-cloud-token metacognition and Bring-Your-Own-Agent (BYO-Agent) orchestration.

---

## 1. Harmonized Commercial Tiers

| Tier | Target User | Price / License | Included Capabilities |
| :--- | :--- | :--- | :--- |
| **Community CLI** | Individual researchers, students, air-gapped labs | **Free (`$0`)** (`GPL-3.0-or-later`) | Core Ablation CLI (`ablation`) + GEM Lab workbench (`gem-lab`), Zoe Free-Token Mode (`gear1_eliza` + loopback `local_qwen` + Kloster $A_\tau(p)$ stem routing, `0` cloud tokens), BYO-Agent adapters (Anthropic, OpenAI, Gemini, MCP/CLI), core ELF/PE/Mach-O/ARM/x86/MIPS/RISC-V analyzers, SARIF 2.1.0 & JSON exports. |
| **Pro / Researcher** | Independent vulnerability researchers, security consultants | **`$149-$299/yr`** (or **`$199` perpetual + 1 yr updates**) Commercial Dual-License* | Commercial dual-license without GPL copyleft disclosure obligations on Nicholas Michael Kloster's original codebase; full 30+ ISA & esoteric target pack (HP-UX SOM PA-RISC, SunOS SPARC, IBM TIMi / z/OS S/390, Xilinx Versal PDI/CDO & ZynqMP, automotive TriCore/V850/RH850/C166, Android DEX/JNI cross-layer, BYOVD/IOCTL kernel drivers); MCP taint & Kevlar firewall policy profiles; pre-built cross-platform desktop bundles; priority updates. |
| **Team / Commercial** | Security engineering teams, firmware vendors, DFIR & defense contractors | **`$750-$1,500+/seat/yr`** (+ Custom Enterprise / Air-Gapped IR) | Multi-seat commercial licensing, air-gapped offline distribution bundle + reproducible SHA-256 / PKCS #7 `PDF Signature Toolkit` provenance packs, optional proprietary `Cerotto` C11 forensic agent-incident & vault workbench add-on, TCL3 labeled-taint qualification & SSDF/SBOM attestation deliverables, custom ISA lifters, and advisory engineering retainer. |

*\*Dual-License Scope Boundary: Commercial dual-licensing applies strictly to Nicholas Michael Kloster's original `ablation` codebase (`ablation/`, `ablation/zoe_stem/`, `modules/`, `sweeps/`). Third-party copyleft components inside `gem-lab/` (GNOME Baobab `GPL-2.0-or-later` chart views/palettes and Canonical Vanilla `LGPL-3.0` SVG icons) retain their upstream copyleft obligations unless replaced or excluded in proprietary distributions, and `unicorn` (`GPL-2.0-only` C/QEMU TCG core) remains strictly isolated in the optional `emulation` extra. `zoe/components/cerotto` remains strictly proprietary/separate (`Copyright (c) 2026 Nicholas Kloster. All Rights Reserved`). See `LICENSES-AND-ATTRIBUTIONS.md`.*

---

## 2. Portfolio Moat: Capabilities No Single Competitor Combines

Grounded strictly in verified capabilities implemented across the `Nicholas-Michael-Kloster` repository ecosystem:

1. **30+ Native, Automotive, Legacy Enterprise & FPGA Firmware ISAs + MCP Security**
   - Commodity decompilers focus on x86/x64/ARM and standard ELF/PE. Ablation provides pure-Python and binary-backed lifters, decoders, and taint trackers spanning:
     - **Legacy Enterprise & Mainframe:** HP-UX SOM / PA-RISC 1.0/1.1, SunOS SPARC OMAGIC `a.out`, IBM TIMi / z/OS S/390, DG/UX ELF + Motorola MC88100.
     - **FPGA & Telecom Silicon:** Xilinx Versal PDI/CDO/RNPI/RCDO/WDB & ZynqMP, Juniper Octeon MIPS, Broadcom/SoC containers.
     - **Automotive & Embedded ECUs:** Infineon TriCore, Renesas V850/RH850, Infineon/Siemens C166/C167, LoongArch64, ARC, NanoMIPS, PowerPC 32/64, RISC-V 32/64.
     - **Mobile, Cross-Layer & Agentic Surfaces:** Android APK/XAPK/DEX/JNI/Binder cross-layer taint, HarmonyOS ArkTS (`abc_parser` / `abc_disasm`), C++ Itanium vtable reconstruction, BYOVD/IOCTL driver audits, and MCP tool taint / AI-agent binary auditors (`mcp_tool_taint_scanner.py`, `agent_authority_audit.py`, `ai_control_indicators.py`).

2. **Kloster $A_\tau(p)$ Zero-Cloud-Token Metacognition + Dual AI Mode**
   - **Zoe Free-Token Mode (`ablation zoe`, `gem --zoe-free`):** Runs completely offline at `$0` marginal cloud token cost (`cloud_tokens_used = 0`), combining deterministic Gear-1 Zoe-ELIZA (`<5 ms`) with strict loopback (`127.0.0.1` / `localhost` / `::1`) `local_qwen` / `ollama` routing and calibrated $A_\tau(p)$ / Theorem 15 consensus abstention guards.
   - **BYO-Agent Mode (`--mode anthropic|openai|gemini|cli|mcp`):** Lets paying teams and researchers attach their own frontier LLM keys or local CLI/MCP agents (`kimi`, `claude`, `codex`) without vendor lock-in or telemetry harvesting.

3. **End-to-End Auditable Ecosystem**
   - **Ablation** (static, semantic, taint, and symbolic analysis) integrates cleanly with:
     - **GEM Lab** (`gem-lab`): Deterministic Spatial IR / VDI replay, compare-and-commit `gem begin` investigation protocol, and native GTK/Tkinter workbench.
     - **Kevlar** (`MIT`): MCP Content Disarm & Reconstruct (CDR) and secret-egress firewall.
     - **Cerotto** (Proprietary enterprise add-on): C11 forensic agent-incident ledger and encrypted vault workbench.
     - **PDF Signature Toolkit**: PKCS #7 / X.509 signed evidence and compliance attestation packs.

---

## 3. Sustainable Services & Distribution Channels

- **Perpetual / Annual Commercial Licenses (`Pro` & `Team`):** Unlocks non-GPL commercial embedding, full esoteric/automotive ISA packs, and signed offline wheel/installer bundles.
- **Air-Gapped & Regulated Industry Bundles (`Team / Commercial`):** Offline installer distributions with SHA-256 verification (`CHECKSUMS.txt`), SSDF/SBOM artifacts, and TCL3 labeled-taint qualification documentation (`pyproject.toml` `[tool.coverage.run]` scope).
- **Custom ISA Lifter & Advisory Retainers:** Fixed-scope engineering engagements for proprietary silicon decoders, firmware container parsers, and deterministic verification harnesses.
- **Open-Research Sponsorship:** Community patronage via `https://github.com/sponsors/Nicholas-Michael-Kloster` supporting open verification tooling and reproducible research.

---

## 4. Constitutional & Governance Guardrails

- Strictly defensive and authorized reverse engineering / security auditing only.
- All outputs uphold non-clinical computational research framing: `advisory_only=True`, `clinical_action_authorized=False`, `cure_claim=False`, `sentience_claimed=False`, `zoe_clone_claimed=False`, `l5_agi_qualified=False`, `external_actions=0`.
