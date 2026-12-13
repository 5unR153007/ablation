# Zoe Offline Default and Equation-Partitioned Token Slicing

Offline-first reverse-engineering inference (`$0.00` default) combined with Operational Metacognition mathematical partitioning and Edmonds-Karp CFG min-cut slicing (`ablation/zoe_stem/partition_wrapper.py`).

## Purpose and Architectural Role

Reverse-engineering binaries at scale involves thousands of repetitive runtime functions (`_start`, libc wrappers, stack-canary epilogues, struct field getters/setters, `.rodata` constant format calls) alongside a small fraction of genuinely ambiguous multi-sink or cross-procedural vulnerability cruxes. Sending entire binaries or full function disassemblies to paid online LLMs wastes `85%-95%` of tokens on boilerplate while exposing unnecessary binary context.

`ABL∀TION` solves this in two layers:

1. **Universal `$0.00` Zoe Offline Default**: Out of the box, `AgentLoop`, `Advisor`, `ablation headless`, and `ablation gui` run Zoe locally with **zero API keys**, **zero cloud tokens**, and **zero external network calls** (`Gear-1 Zoe-ELIZA` deterministic triage + local `Qwen4-35B-A3B` 1M-context `llama.cpp` loopback on `127.0.0.1:8088` with `--lazy-mode auto` NVMe Per-Layer Embedding streaming and built-in Multi-Token Prediction speculative decoding).
2. **Equation-Partitioned Crux Slicing (`--mode zoe-partition`)**: When a researcher opts into a paid external agent (`--escalate-to agy`, `codex`, `claude`, `openai`, `gemini`, `bedrock`, or `handoff`), Zoe evaluates every function locally first and uses four Operational Metacognition invariants to decide whether the function settles locally at `$0.00` or escalates **only a compressed Edmonds-Karp CFG min-cut Residual Slice Packet**.

## How It Works

```mermaid
flowchart TD
    A["Binary Function / RE Query"] --> B["SHA-256 PartitionAnswerCache Lookup"]
    B -->|"Cache Hit (0 tokens)"| C["LOCAL_CACHE_HIT ($0.00)"]
    B -->|"Cache Miss"| D["Local Zoe Pass (Gear-1 + Qwen4-35B-A3B :8088 + CellGemma)"]
    D --> E["Compute A_tau(p), Phi_4(p), K_phi(p), Theorem 15 D_K"]
    E -->|"A_tau == 1 and Phi_4 >= 0.60 and D_K <= 0.24"| F["LOCAL_COMMIT ($0.00, 0 Paid Tokens)"]
    E -->|"A_tau >= 2 or Phi_4 < 0.60 or D_K > 0.24"| G["Edmonds-Karp s-t CFG Min-Cut + ZoeSafetyNet DLP Scrub"]
    G -->|"escalate_to = handoff"| H["LOCAL_HANDOFF_READY ($0.00 Compact Slice)"]
    G -->|"escalate_to = agy / codex / claude"| I["ESCALATE_RESIDUAL_SLICE (72.8% Smaller Slice)"]
```

### Mathematical Partition Gate

Given the post-boilerplate hypothesis distribution $p = (p_1, \dots, p_n)$ produced after `CellGemmaResidualAnalyzer` subtracts 20 baseline CRT/libc/RTOS primitives:

1. **Accessible Autonomy Volume**:
   $$A_\tau(p) = |\{i : p_i \ge \tau\}|, \quad \tau = 0.16$$
   When $A_\tau(p) = 1$, a single dominant interpretation survives above threshold. When $A_\tau(p) \ge 2$, genuinely competing vulnerability or control-flow hypotheses remain alive.
2. **Quartic Spectral Concentration**:
   $$\Phi_4(p) = \left(\sum_{i=1}^n p_i^4\right)^{1/4}, \quad \Phi_{4,\min} = 0.60$$
   High $\Phi_4(p) \ge 0.60$ confirms sharp probability mass concentration; diffuse $\Phi_4(p) < 0.60$ flags multi-hypothesis ambiguity.
3. **Theorem 15 Cross-Tier Divergence ($D_K \le 0.24$)**: Detects disagreement between deterministic static role signatures and local neural classification.
4. **Theorem 18 Edmonds-Karp `s-t` CFG Min-Cut Slicing**: Whenever escalation triggers, `CFGMinCutDominatorEngine.edmonds_karp_min_cut` isolates the exact minimal edge cut separating untrusted input sources from high-risk residual sinks (`+CMD_EXEC_SINK`, `+STACK_COPY_SINK`, `+FORMAT_STRING_SINK`, `+IOCTL_RAW_POINTER`), strips NOP/prologue sleds, fences untrusted strings via `ZoeSafetyNet`, and caches the resulting decision by SHA-256.

## Verified 30-Task Empirical Benchmark Proof

All benchmark artifacts are committed under [`evidence/partition-benchmark/`](../../evidence/partition-benchmark/VERIFICATION_MANIFEST.json) and sealed under CNSA 2.0 SHA-384 Merkle root `4b174fa33735b8eb37e5ee3b76145102f26e5d12a4be2243b8fc403113fca671fe17dee3438881d6fc643ef89362230d`:

| Metric | Measured Value |
| :--- | :--- |
| **Corpus Size** | `30` stripped-binary RE tasks (`20` boilerplate/safe, `6` multi-sink cruxes, `4` cross-build homologs) |
| **Settled Locally by Zoe (`$0.00`)** | `20 / 30` (`LOCAL_COMMIT`, `0` paid tokens) |
| **Settled by SHA-256 Slice Cache (`$0.00`)** | `4 / 30` (`LOCAL_CACHE_HIT`, `0` paid tokens) |
| **Zero-Paid-Call Rate** | **`80.0%`** (`24 / 30` functions require zero online LLM calls) |
| **Full-Context Online LLM Baseline** | `16,255` tokens |
| **Equation-Partitioned Paid Slice Tokens** | **`1,217` tokens** (`72.79%` min-cut compression on escalated cruxes) |
| **Net Paid Tokens Saved** | **`14,834` tokens (`91.26%` total reduction)** |

### Reproducing the Proof Data Locally

```bash
python3 tools/run_partition_benchmark.py --verify
```

## CLI, Python API, and GEM Workbench Usage

```bash
# 1. Default $0.00 offline batch triage (Zoe is the automatic default; zero API keys needed)
ablation headless /bin/ls

# 2. Equation-partitioned CLI escalation to Antigravity, Codex, Claude, or offline Handoff
ablation zoe --mode zoe-partition --escalate-to agy "Audit multi-sink vtable dispatch"
ablation headless ./firmware.elf --mode zoe-partition --escalate-to claude

# 3. Provision and serve local Qwen4-35B-A3B (1M context + NVMe lazy PLE + MTP on :8088)
zoe-qwen4 --serve --daemon
```

Inside **GEM Lab** (`ablation gui <target>`) and **Zoe Desktop** (`ABL∀TION + GEM` hub pane), the **Zoe Partition Mode** dropdown switches live between `Zoe Offline ($0.00 Default)` and `Zoe Partition -> Handoff / Antigravity / Codex / Claude / OpenAI / Gemini / Bedrock` while streaming real-time token savings from `~/.zoe/ablation_partition_ledger.db`.

## Limitations and Verification Boundaries

- Constitutional invariants remain active on every local and partitioned turn: `advisory_only=True`, `external_actions=0`, `sentience_claimed=False`.
- External BYO agents (`agy`, `codex`, `claude`, API keys) execute only when explicitly selected via `--escalate-to` or `ABLATION_ESCALATE_TO`, and receive only `ZoeSafetyNet`-scrubbed Residual Slice Packets.
