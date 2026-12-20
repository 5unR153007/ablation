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
    E -->|"A_tau != 1 or Phi_4 < 0.60 or D_K > 0.24"| G["Edmonds-Karp s-t CFG Min-Cut + ZoeSafetyNet DLP Scrub"]
    G -->|"escalate_to = handoff"| H["LOCAL_HANDOFF_READY ($0.00 Compact Slice)"]
    G -->|"escalate_to = agy / codex / claude"| I["ESCALATE_RESIDUAL_SLICE (72.8% Smaller Slice)"]
```

### Mathematical Partition Gate

Given the post-boilerplate hypothesis distribution $p = (p_1, \dots, p_n)$ produced after `CellGemmaResidualAnalyzer` subtracts 20 baseline CRT/libc/RTOS primitives (fused conservatively with white-box token-level `top_logprobs` from local `Qwen4-35B-A3B` when available):

1. **Accessible Autonomy Volume (Discrete Superlevel Count)**:
   $$A_\tau(p) = |\{i : p_i > \tau\}| = \sum_{i=1}^n \mathbf{1}[p_i > \tau], \quad \tau = 0.16$$
   When $A_\tau(p) = 1$, a single dominant interpretation survives strictly above threshold. When $A_\tau(p) \ge 2$ (multi-modal ambiguity) or $A_\tau(p) = 0$ (diffuse abstention), escalation triggers. Every additive symmetric functional with $\phi(0) = 0$ (absolutely continuous on $(0, 1]$) admits the layer-cake identity $K_\phi(p) = \int_0^1 \phi'(\tau)\,A_\tau(p)\,d\tau = \sum_i \phi(p_i)$.
2. **Quartic Spectral Concentration (`1`-Lipschitz Outer Root)**:
   $$\Phi_4(p) = \|p\|_4 = \bigl(K_{t^4}(p)\bigr)^{1/4} = \left(\sum_{i=1}^n p_i^4\right)^{1/4}, \quad \Phi_{4,\min} = 0.60$$
   $\Phi_4(p)$ is `1`-Lipschitz in $\ell_1$ and $\ell_4$. High $\Phi_4(p) \ge 0.60$ confirms sharp probability mass concentration; diffuse $\Phi_4(p) < 0.60$ flags ambiguity.
3. **Exact Top-$K$ Tail Bounds (`extract_whitebox_logprob_metrics`, $K = 16$)**:
   Because sorted top-$16$ logprobs satisfy $p_{17} \le p_{16} \le 1/16 = 0.0625 < \tau = 0.16$, zero hidden tail tokens can strictly exceed $\tau$, making $A_{0.16}(p)$ **identically exact** from the observed head without tail approximation. Because $\Phi_4(p)$ is Schur-convex, `extract_whitebox_logprob_metrics` computes the exact fail-safe lower bound $\Phi_{4,\mathrm{lower}}(p) = \bigl(\sum_{i=1}^K p_i^4\bigr)^{1/4}$ (used by the local-commit gate so hidden tail mass can never overestimate sharpness) alongside the tight greedy-packing upper bound $\Phi_{4,\mathrm{upper}}(p)$ with tail atoms capped at $c = \min(p_K, p_{\mathrm{tail}})$.
4. **Theorem 15 Cross-Tier Divergence ($D_K \le 0.24$)**: Detects disagreement between deterministic static role signatures and local neural classification.
5. **Theorem 18 Edmonds-Karp `s-t` CFG Min-Cut Slicing**: Whenever escalation triggers ($A_\tau(p) \neq 1$, $\Phi_4(p) < 0.60$, or $D_K > 0.24$), `CFGMinCutDominatorEngine.edmonds_karp_min_cut` isolates the exact minimal edge cut separating untrusted input sources from high-risk residual sinks (`+CMD_EXEC_SINK`, `+STACK_COPY_SINK`, `+FORMAT_STRING_SINK`, `+IOCTL_RAW_POINTER`), strips NOP/prologue sleds, fences untrusted strings via `ZoeSafetyNet`, and caches the resulting decision by SHA-256.

## Verified 30-Task Empirical Benchmark Proof

All benchmark artifacts are committed under [`evidence/partition-benchmark/`](../../evidence/partition-benchmark/VERIFICATION_MANIFEST.json) and sealed under CNSA 2.0 SHA-384 Merkle root `4b174fa33735b8eb37e5ee3b76145102f26e5d12a4be2243b8fc403113fca671fe17dee3438881d6fc643ef89362230d`:

| Metric | Measured Value |
| :--- | :--- |
| **Corpus Size** | `30` stripped-binary RE tasks (`20` boilerplate/safe, `6` multi-sink cruxes, `4` cross-build homologs) |
| **Settled Locally by Zoe (`$0.00`)** | `20 / 30` (`LOCAL_COMMIT`, `0` paid tokens) |
| **Settled by SHA-256 Slice Cache (`$0.00`)** | `4 / 30` (`LOCAL_CACHE_HIT`, `0` paid tokens) |
| **Zero-Paid-Call Rate** | **`80.0%`** (`24 / 30` functions require zero online LLM calls) |
| **Full-Context Online LLM Baseline** | `16,255` tokens |
| **Escalated Prompt-Slice Input Tokens** | **`1,217` tokens** (`72.79%` min-cut compression from `4,472` crux baseline; `92.51%` input-only reduction vs `16,255`) |
| **Total Billed Tokens (Slice Input + Completions)** | **`1,421` tokens** (`1,217` slice input + `204` completion tokens across `6` escalated cruxes) |
| **Net Paid Tokens Saved** | **`14,834` tokens (`91.26%` total billed reduction: `14,834 / 16,255`)** |

### Reproducing the Proof Data Locally

```bash
python3 tools/run_partition_benchmark.py --verify
python3 tools/run_partition_benchmark.py --verify --inverse-spine --out-dir ../Zoe/evidence/qwen4-partition-benchmark
python3 -m pytest tests/test_whitebox_control_gate_v31.py tests/test_zoe_default_and_partition_wrapper.py -q
```

Standalone white-box top-`K=16` control gate kernel: `ablation/zoe_stem/whitebox_control.py` (wired into `agent_provider.py`, `partition_wrapper.py`, and `__init__.py`), with live `:8088` SHA-384 receipt sealed at [`evidence/whitebox-control-gate-v31/verification_receipt_v31.json`](../../evidence/whitebox-control-gate-v31/verification_receipt_v31.json).

### Live Runtime Telemetry & Cross-ISA Structural Caching

`PartitionedAgentWrapper` (`ablation/zoe_stem/partition_wrapper.py`) records every live call with post-compression savings and 7-engine inverse-spine telemetry (Books #1-#6 including Nielson, Nielson & Hankin 1999 `rPostorder` dominators, Lemma C.12 reducibility, `3`-Queue SCC worklist, and `rho_SIP` pruning; `mcc_v2`, `collapsed_primes`, `irreducible_cruxes`, `semiring_log_depth`, `yao_lb_bits`, `active_engines`, `prime_crux_cache_hit`, and canonical `receipt_sha384`) into:
- `~/.zoe/ablation_partition_ledger.db` (`partition_events` table + `partition_runs` compatibility view)
- `~/.zoe/ablation_inverse_spine_ledger.jsonl` (SHA-384-signed append-only JSONL receipts)
- `~/.zoe/verified_prime_crux_cache.sqlite3` (`RuntimePrimeCruxCache`, delivering `$0.00` `0`-token hits across functions and ISAs that share identical Zuse prime + Leighton semiring + sink signatures).
- Both `ablation/analyzers/cfg_builder.py` (`CFG.dominator_tree`) and `ablation/zoe_stem/cellgemma_re.py` (`CFGMinCutDominatorEngine.compute_dominators`) iterate in Nielson Table C.1 `rPostorder` with `O(1)` rank lookup (`14.73x` faster on 301-block binary CFGs with exact dominator parity; verified at `2.22x-3.64x` on real 1990s IBM PA-RISC, Motorola `m88k`, and SGI MIPS-IV N32 CFGs in Sessions 103-104).
- `ablation/zoe_stem/re_pipeline.py` (Session 104) adds PA-RISC `b ,l`/`cmpb`/`cmpib` & SOM export-stub CFG traversal, MC88100 `.n` delay-slot classification, format-aware SOM `$DEBUG$` & OS/2 NE/LX ordinal enrichment, `sparse_evidence_guard=True`, and `permutation_guard=True` label-order invariance probing (`-91.19%` real-IBM Book #6 3-Queue SCC worklist reduction across `16/16` verified functions; see [`session104-tool-gap-closures.md`](session104-tool-gap-closures.md)).
- `ablation/zoe_stem/re_pipeline.py` & `ablation/zoe_stem/model_constellation.py` (Session 106, `v2.98.0`) close Tru64 Alpha ECOFF defined `.got` symbol drops (`+49,397` names), XCOFF32 `.text`/`.data` string extraction (`1 -> 3,362` strings), `x86_16` ROM trampoline + inline `cs:` jump-table CFG recovery (`rom_madge_multi::_rom0_init_target` `0/7 -> 7/7` engines, `7526b323::sub_aa32` `1/4 -> 25/25` blocks), silent `strings_in_func`/`strings_near` drops, and wire the 27-model, 10-vendor local Open-Weight Constellation (`ablation zoe-re --auto-peer`; see [`session106-tool-gap-closures.md`](session106-tool-gap-closures.md)).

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
