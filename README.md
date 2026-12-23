<img src="assets/branding/ablation-brand/repo/ablation-banner-dark.png" width="680" alt="ABLATION by Nuclide Research">

![](https://komarev.com/ghpvc/?username=Ablation-Tool&color=grey)

# ABL∀TION

**An AI-assisted reverse engineering (AIARE) framework for compiled software and firmware across 39+ processor architectures, with built-in AI confidence checking from Zoe.**

[Quickstart](#quickstart) · [Downloads (`v3.12.0`)](https://github.com/Nicholas-Michael-Kloster/ablation/releases) · [Zoe + ABL∀TION](#zoe-operational-metacognition-in-ablation) · [Capabilities](#capabilities) · [Zoe Repository](https://github.com/Nicholas-Michael-Kloster/Zoe) · [Website](https://www.nuclide-research.com/ablation)

![GEM native workbench demo](assets/demos/gem-workbench-demo.gif)

## Quickstart

Requires **Python 3.10+**. Runs fully offline on Linux, macOS, and Windows (standalone cross-platform `GEM-Linux.zip`, `GEM-macOS.zip`, `GEM-Windows-Native.zip`, `forall.py`, and Python wheel are available on [GitHub Releases](https://github.com/Nicholas-Michael-Kloster/ablation/releases)).

```bash
# 1. Install ABLATION (from release wheel / ./install.sh, or cross-platform forall.py)
git clone https://github.com/Nicholas-Michael-Kloster/ablation.git && cd ablation
./install.sh

# 2. Reverse-engineer a binary with automatic code slicing and Zoe confidence checking
ablation --version
ablation zoe-re /usr/bin/true --offline --max-functions 1 --no-color

# 3. Check encryption protocols for design flaws, run taint tracking, or open the GEM workbench
ablation verify-protocol --demo
ablation taint /path/to/target.bin
ablation app
```

Real output from `ablation zoe-re /usr/bin/true --offline --max-functions 1 --no-color`:

```text
Zoe+Ablation RE: true (x86_64) analyzed=1 local_commits=0 escalations=0 merkle=5138cdb1f6f81c4a...
  0x2850 0x2850: action=OFFLINE_GEAR1_COMMIT label=OFFLINE slice_cut=54.41% suppressed_traces=0
```

## Zoe Operational Metacognition in ABL∀TION

ABL∀TION installs and runs completely standalone (no separate Zoe install is required; if both are installed on the same machine, they connect automatically). Reverse-engineering tools normally either run blind heuristics or send raw disassembly dumps to expensive cloud models. ABL∀TION embeds **[Zoe's](https://github.com/Nicholas-Michael-Kloster/Zoe)** confidence-checking engine directly into the analysis loop (`ablation zoe-re`):

- **Automatic Code Slicing (Edmonds-Karp Min-Cut):** Strips boilerplate blocks out of stripped functions before a model ever sees them (`72.79%` mean slice compression).
- **Local Confidence Gate:** Measures Accessible Volume $A_\tau(p)$ and quartic sharpness $\Phi_4(p) = M_4^{1/4}$ on your free local model so routine functions commit locally at `$0` (`80.0%` zero-paid-call rate across 30 stripped-binary tasks).
- **Targeted Escalation & Cross-Family Checks:** Only ambiguous slices (`A_tau != 1` or high Theorem 15 disagreement $D_K$) escalate upstream, cutting paid cloud AI tokens by **`91.26%`** (`16,255 -> 1,217`, and up to `95.04%`–`96.28%` with built-in static program slicing).
- **Verifiable Receipts:** Every analysis run records SHA-384 Merkle receipts and local artifacts (`advisory_only=True`).

## Why This Is Different

1. **Fixes Shannon entropy failure on large vocabularies:** On 150,000+ token vocabularies, tiny tail-dust probabilities make a confident `65%` winner read `4.26x` more uncertain than a 3-way tie. Accessible Volume $A_\tau(p)$ and zero-`log` quartic sharpness $M_4^{1/4}$ suppress tail dust at $O(N^{-3})$, raising routing accuracy from `31.20%` to `93.20%` and cutting unsafe blind commits from `42.20%` to `4.00%` across `3,000` trials.
2. **Pre-commit gating without clone voting:** Majority voting across three copies of the same model amplifies systematic blind spots (`Theorem 4`: `70.0% -> 78.4%` error). Inspecting `top_logprobs=16` before commit gives exact $A_{0.16}$ via pigeonhole bounds ($p_{17} \le 0.0625 < 0.16$), groups synonyms in `< 1 ms` (`EQ-15`), catches unsupported citations in `0.06 ms` (`EQ-16`), and cross-checks two independent model families (`THM-15`).
3. **Measured token and cost reductions:** Local resolution rises from `17.0%` to `79.0%` on general prompts (`74.7%` fewer cloud calls), and `ablation zoe-re` cuts paid reverse-engineering tokens by `91.26%` (`16,255 -> 1,217`, and up to `96.28%` with built-in static program slicing).
4. **Commodity hardware and local privacy:** The same control math compiles to zero-heap `C99`, `C++17`, and `Rust` kernels under `45 MiB` RAM (`< 1e-12` Python parity) and pairs with local reverse engineering across 39+ processor architectures so proprietary firmware and binaries never leave your machine.
5. **Machine-checked verification:** Anyone can clone the repos and verify `46/46` zero-residual SymPy proofs, `646/646` cyber-physical tests, `108` SHA-384-sealed evidence suites (including preserved negative controls), and `41` papers offline in seconds.

## Capabilities

<details>
<summary>ABL∀TION's Default GEM</summary>

| Capability | Code | Description |
|:---|:---|:---|
| [**a11y Optimization**](gem-lab/README.md) | [1](gem-lab/gem/accessibility.py)&nbsp;[2](gem-lab/gem/app.py)&nbsp;[3](gem-lab/gem/gtk_app.py) | Auto-detects OS accessibility preferences and persists WCAG AA/AAA palettes, text scaling, line spacing, focus ring, and reduced motion |
| [**Operational Metacognition**](docs/reference-modules/accessible-volume.md) | [1](gem-lab/gem/accessible_volume.py)&nbsp;[2](gem-lab/gem/cli.py) | Measures and records next-token forecast breadth with a local model |
| [**Agent Bridge**](gem-lab/README.md) | [1](gem-lab/gem/environment.py)&nbsp;[2](gem-lab/metrix/desktop.py) | Embeds your AI Agent into the GEM |
| [**Debug Diagnostics**](gem-lab/README.md) | [1](gem-lab/gem/app.py)&nbsp;[2](gem-lab/gem/gtk_app.py) | Shows dependency and terminal diagnostics before requesting troubleshooting permission |
| [**Evidence Integrity**](gem-lab/README.md) | [1](gem-lab/gem/events.py)&nbsp;[2](gem-lab/gem/cli.py)&nbsp;[3](gem-lab/gem/app.py) | Tracks reviews and validates evidence targets |
| [**GEM Verification**](gem-lab/GEM.md) | [1](gem-lab/gem/model.py)&nbsp;[2](gem-lab/gem/geometry.py)&nbsp;[3](gem-lab/gem/runner.py) | Verifies and replays spatial investigation evidence |
| [**Lab Navigation**](gem-lab/README.md) | [1](gem-lab/gem/events.py)&nbsp;[2](gem-lab/gem/map_view.py)&nbsp;[3](gem-lab/metrix/cli.py) | Searches and visualizes discoveries while restoring sessions, agents, and preferences |
| [**OS Optimization**](gem-lab/README.md) | [1](gem-lab/gem/app.py)&nbsp;[2](gem-lab/gem/gtk_app.py) | Recognizes the operating system in use and adapts GEM to that environment |
| [**OS Support**](gem-lab/README.md) | [1](gem-lab/gem/launcher.py)&nbsp;[2](gem-lab/packaging/forall.py)&nbsp;[3](gem-lab/packaging/install_linux.sh) | Supports Linux, Windows, macOS, adaptive presentation, and safe installation |

</details>

<details>
<summary>Decompilers, Disassemblers & Analyzers</summary>

**Native CPUs**

| ISA | Variants |
|---|---|
| [**AMD AMDGPU (HSACO)**](docs/reference-modules/session123-tool-gap-closures.md) | `EM_AMDGPU=224` ELF64 GPU Code Objects (`ablation/analyzers/amdgpu_elf.py`: `gfx600`..`gfx1201` incl. `gfx90a`, `.note` `NT_AMDGPU_METADATA` MessagePack, kernels/`.kd` descriptors, `BC==WA` strings, `0` LIEF stderr) |
| [**Alpha AXP**](docs/reference-modules/taint-tracker-alpha.md) | Alpha 21064 · 21164 · 21264 · [ECOFF & NT PE32](docs/reference-modules/alpha-ecoff.md) (`.got` + static `.lita` GP literal tables, `+8` GP-prologue skip target resolution, `ldah`+`lda` string xrefs) · [OpenVMS EIHD](docs/reference-modules/openvms.md) · ELF |
| [**ARC**](docs/reference-modules/binary-lifter.md) | ARC EM · ARC HS |
| [**ARM**](docs/reference-modules/binary-lifter.md) | ARM-32 (instruction-decoded 16-byte OABI & 12-byte EABI PLT stubs, Thumb-2, AAPCS `FuncProfiler`) · ARM-64 (GOT `optarg`/`environ` + `__snprintf_chk` stack-buffer propagation, dynamic stack VLA `sub sp, sp, reg` detection, AAPCS64 `x8` indirect-return tracking, `[sp, #off]` uninit scanner, `arm64_raw` boot blob detection) · Thumb |
| [**DEC VAX**](docs/reference-modules/openvms.md) | VAX CISC · OpenVMS VAX IHD (`$FIXUP$` `0x0C` & shareable code promotion) · VAX CFG mnemonics · VMS BACKUP · PCSI |
| [**Intel Itanium (IA-64)**](docs/reference-modules/session121-tool-gap-closures.md) | IA-64 / IPF (`EM_IA_64=50`) · HP-UX 11i ELF32-BE & ELF64-BE (incl. `DT_PLTGOT` 32B `.text` import veneer aliasing & `ET_REL` `.rela.text` `R_IA64_PCREL21B`/`PCREL60B` kmod relocs) & Linux ELF64 · 128-bit bundle decoder · `.IA_64.unwind` · `.rela.plt`/`.bortext` PLT · `br.call`/`brl.call` CFG |
| [**Intel MCS**](docs/reference-modules/isa-8051.md) | 8051 / MCS-51 · CC254x |
| [**LoongArch**](docs/reference-modules/loongarch.md) | LoongArch64 · [KASAN/KCOV V2](docs/reference-modules/loongarch64-v2.md) |
| [**MIPS**](docs/reference-modules/mips.md) | MIPS-32 (ELF, WinCE PE `0x0166` IAT thunk aliasing, Tandem NonStop Code 700 SRL `.entry.vector`/`.tandem_ginfo`, `.rdata`/`.data` `BC==WA` strings) · SGI IRIX MIPS-IV N32 (`EF_MIPS_ABI2` / `CS_MODE_MIPS64`) · [nanoMIPS](docs/reference-modules/nanomips.md) · MIPS-64 |
| [**PowerPC**](docs/reference-modules/ppc32-taint-tracker.md) | PPC-32 (Secure-PLT PIC `r30`-relative incl. GCC `-O2` scheduled `mflr r30` lookahead & `WA` `PT_LOAD` strings, non-PIC `.text` stubs, Linux BSS-PLT `.rela.plt` `R_PPC_JMP_SLOT`, `ET_REL` `.ko`/`.o` `R_PPC_REL24` & Wind River VxWorks `-mlongcall` `ADDR16_HA`/`LO` -> `mtctr`/`bctrl` relocs + `.rodata.*` strings) · PPC-64 (ELFv2 LE incl. IBM POWER10 ISA 3.1 16-byte `-mpcrel` `pld r12, disp34@pcrel` PLT stubs, 5-insn medium/large-TOC `.text`/`.init` PLTs & ELFv1 BE `.opd` deref + GNU `ld` lazy PLT) · [VLE](docs/reference-modules/ecu-vle-decoder.md) · [PPC476 Book E](docs/reference-modules/ppc476-lifter.md) · [XCOFF32 / XCOFF64 / AIX](docs/reference-modules/xcoff32-decompiler.md) (`.loader` glink PLT with exact `BC==WA` parity, native `load_or_build()`, `Xcoff32Decompiler.from_context()`, AIX BFF `FS_NAME_X` symlink support, AIX XCOFF32 taint & length-underflow detection, & AIX 3.x `.debug` guard) |
| [**PA-RISC**](docs/reference-modules/hpux-som.md) | PA-RISC 1.0 · 1.1 · 2.0 (22-bit wide `b,l` calls, `bve` returns/indirect calls, SOM intra-function `b,l ...,%r0` goto filter) · HP-UX SOM (dynamic & static `$SHLIB_INFO$` executables, unpinned shlib imports, `STUB`/`MILLICODE` exact `BC==WA` PLT parity, 24B stub aliases, `$DEBUG$` `PXDB`/`DNTT`/`SLT`/`VT`) · DLT/PLT · Unwind · `b,l`/`cmpb` CFG traversal |
| [**RISC-V**](docs/reference-modules/risc-v.md) | RV32 · RV64 · [HiSilicon ext](docs/reference-modules/hisi-rv32-ext.md) |
| [**S/390**](docs/reference-modules/s390.md) | Big-endian 31-bit S/390 (`ELF32-BE` literal-pool `basr`/`bas` call graphs & `.rela.plt` `WA` parity) & 64-bit `s390x` · z/Arch subset · LE/C++ PPA · XPLINK · BFP · Compiled REXX 4.0 · `AMATERSE`/`TRSMAIN` `.TRS` (`PACK`/`SPACK`/`NATIVE`) · SMP/E `GIMDTS` F80 payloads · Pseudo-C |
| [**SPARC**](docs/reference-modules/session102-zoe-re-sunos4-wince-storage-prc-rexx.md) | SPARC v7/v8/v9 · ELF (incl. `.rodata1`/`.data1`/`.data` string parity, `ET_REL` `BC==WA` synthetic external PLTs & non-PIC `ET_DYN` `DT_TEXTREL` `.rela.text` `R_SPARC_WPLT30`/`WDISP30` call graphs) · SunOS 4 static & dynamic ZMAGIC `a.out` (`0x01030107`/`0x8103010b`) |
| [**x86**](docs/reference-modules/x86.md) | x86-16 (FlexOS `.286`, Win16/OS/2 `NE` relocation PLTs & far-call graphs, 16-bit `OBJALIAS16` OS/2 `LX` `EXEPACK2`/`ITERDATA1`) · x86-32 (ELF `ET_EXEC`/`ET_DYN` PIC `ff a3` PLT, non-PIC `ET_DYN` `DT_TEXTREL` `.rel.text` `R_386_PC32` & `ET_REL` `BC==WA` synthetic PLT parity, PE32 incl. MSVC `-Oy` FPO call-target discovery & `FF 15`/`FF 25` IAT calls, MSVC `/Gy` COMDAT COFF up to `4,096` sections, Unix `ar_archive` detection, OS/2 `LX` `EXEPACK2` & fixup call graphs, QNX4/Watcom `0xF0` OMF `.lib`, SVR3 COFF `0x0154`) · x86-64 |
| [**Xilinx**](docs/reference-modules/session128-cern-wave1-upgrades.md) | MicroBlaze (native `EM_MICROBLAZE=189` / `0xBAAB` ELF + `microblaze_raw` boot blobs with `0` LIEF stderr) · [Versal PDI/CDO](docs/reference-modules/versal-pdi.md) · [ZynqMP BOOT.BIN](docs/reference-modules/zynqmp-boot-image.md) (UG1085 Table 11-4 combined `PMUFW` + `FSBL` automatic split) · [Bitstreams](docs/reference-modules/xilinx-bitfile.md) · [AXI / DTBO UIO](docs/reference-modules/xilinx-axi-bd.md) |

**Automotive ECUs**

| ISA | Variants |
|---|---|
| [**Infineon**](docs/reference-modules/tricore-taint-tracker.md) | TriCore TC1.6x |
| [**Infineon C166**](docs/reference-modules/c166-c167-decoding.md) | C166 · C167 |
| [**Motorola**](docs/reference-modules/ecu-m68k-decoder.md) | M68K / CPU32 (ECU, native PalmOS `.prc` dispatch in `BinaryContext` & `WindowAnalyzer`, & VxWorks/BSD `68040` `OMAGIC`/`NMAGIC`/`ZMAGIC` `a.out` objects + Capstone `CS_MODE_M68K_040` CFGs) · [MC88100](docs/reference-modules/m88k-decoder.md) (`ELF32 BE` `SHT_SYMTAB` exports/calls & `BCS COFF` + `WindowAnalyzer` `M88kDecoder`) |
| [**Renesas SH**](docs/reference-modules/binary-lifter-sh2a.md) | SH-2A · WinCE SH3/SH4 PE (`.text` `mov.l/jmp` IAT thunk aliasing, `BC==WA`) & MS COFF `.OBJ` (`0x01A2`) with relocation call graphs |
| [**TI DSP**](docs/reference-modules/ecu-c28x-decoder.md) | TMS320C28x |
| [**V850/RH850**](docs/reference-modules/v850-rh850.md) | V850-32 · RH850 |

**VMs & Runtimes**

| ISA | Variants |
|---|---|
| [**ARK**](docs/reference-modules/harmonyos.md) | ArkTS |
| [**BEAM**](docs/reference-modules/beam.md) | Erlang BEAM bytecode |
| [**DEX**](docs/reference-modules/android-cross-layer.md) | Dalvik · ART · Java-like pseudocode · JNI |
| [**Java**](docs/reference-modules/java-class-jar-parsing.md) | .class · JAR |
| [**MicroPython**](docs/reference-modules/micropython.md) | .mpy v6 |
| [**Python**](docs/reference-modules/python-pyc-scanning.md) | .pyc (3.8–3.12) |

</details>

<details>
<summary>Core Engine</summary>

| Capability | Code | Description |
|:---|:---|:---|
| [**ABI Models**](docs/reference-modules/isa-models.md) | [1](ablation/analyzers/insn_x86.py)&nbsp;[2](ablation/analyzers/isa_x86.py) | Normalizes x86 instructions and models register aliases, calling conventions |
| [**Analysis Caching**](docs/reference-modules/on-demand-analysis.md) | [1](ablation/analyzers/binary_context.py)&nbsp;[2](ablation/analyzers/xref_graph.py) | Reuses analysis results and session state across runs |
| [**Architecture DSL**](docs/reference-modules/encoding-dag.md) | [1](ablation/analyzers/encoding_dag.py) | Describes ISA encodings and semantics as reusable graphs |
| [**Argument Tracking**](docs/reference-modules/call-argument-annotation.md) | [1](ablation/analyzers/reg_annotator.py)&nbsp;[2](ablation/analyzers/arm32_reg_annotator.py) | Tracks registers and sink arguments across calls |
| [**ARM Disassembly**](docs/reference-modules/streaming-and-windowed-disassembly.md) | [1](ablation/core/disasm_engine.py)&nbsp;[2](ablation/analyzers/window_analyzer.py) | Provides targeted disassembly and dataflow analysis |
| [**ARM64 Slicing**](docs/reference-modules/arm64-symbolic-slicing.md) | [1](modules/sse_slicer.py)&nbsp;[2](modules/arm64_global_tracker.py) | Traces ARM64 store addresses backward |
| [**Binary Parsing**](docs/reference-modules/binary-format-and-platform-identification.md) | [1](ablation/core/binary_parser.py)&nbsp;[2](ablation/core/elf_parser.py) | Parses ELF, PE, and Mach-O metadata and inspects ELF hardening |
| [**Cryptographic Analysis**](docs/reference-modules/cryptographic-analysis.md) | [1](modules/crypto_audit.py)&nbsp;[2](ablation/analyzers/xor_solver.py) | Detects cipher implementations, recovers XOR and affine keys |
| [**Data-Flow Analysis**](docs/reference-modules/control-flow-graph-construction.md) | [1](ablation/analyzers/dataflow_engine.py)&nbsp;[2](ablation/analyzers/structurizer.py) | Builds control-flow graphs, propagates dataflow facts |
| [**Entropy Mapping**](docs/reference-modules/entropy-mapper.md) | [1](ablation/analyzers/entropy_mapper.py) | Locates compressed and encrypted regions using entropy |
| [**Expression Analysis**](docs/reference-modules/expr-lifter.md) | [1](ablation/analyzers/expr_lifter.py) | Converts instructions into typed expressions and merges computations |
| [**Function Discovery**](docs/reference-modules/stripped-function-discovery.md) | [1](ablation/analyzers/arm32_function_scanner.py)&nbsp;[2](ablation/analyzers/static_elf32_func_start_scanner.py) | Recovers function entries from stripped binaries and ROMs |
| [**Function Emulation**](docs/reference-modules/dynamic-sandbox.md) | [1](ablation/analyzers/dynamic_sandbox.py) | Emulates ARM64 and x86-64 leaf functions |
| [**Function Prioritization**](docs/reference-modules/single-function-profiling.md) | [1](ablation/analyzers/func_profiler.py)&nbsp;[2](ablation/analyzers/func_reachability.py) | Profiles calls and filters findings in functions |
| [**Intermediate Representation**](docs/reference-modules/binary-lifting.md) | [1](ablation/analyzers/binary_lifter.py) | Lifts machine code into shared intermediate representations |
| [**Knowledge Graph**](docs/reference-modules/knowledge-graph.md) | [1](ablation/analyzers/knowledge_graph.py)&nbsp;[2](sweeps/build_ablation_graph.py) | Combines knowledge graphs with agent-driven retrieval |
| [**SSA Modeling**](docs/reference-modules/ssa.md) | [1](ablation/analyzers/ssa.py)&nbsp;[2](ablation/analyzers/ir.py) | Models register definitions using static single assignment |
| [**Symbol Recovery**](docs/reference-modules/debug-metadata-recovery.md) | [1](ablation/analyzers/i386_absolute_xref_scanner.py)&nbsp;[2](ablation/analyzers/dwarf_loongarch64.py) | Recovers ELF function addresses and names from unwind metadata, DWARF |

</details>

<details>
<summary>ReAct (Reasoning + Acting)</summary>

| Capability | Code | Description |
|:---|:---|:---|
| [**AI-Guided Analysis**](docs/reference-modules/llm-analyst-loop.md) | [1](ablation/analyzers/llm_analyst/agent_loop.py)&nbsp;[2](ablation/analyzers/llm_analyst/rag_retriever.py) | Pre-fetches function context for LLM analysis |
| [**Approximate Matching**](docs/reference-modules/sax-approximate-indexing.md) | [1](ablation/analyzers/sax_index.py)&nbsp;[2](ablation/analyzers/subsequence_searcher.py) | Indexes opcode sequences for approximate matching |
| [**Cross-Target Learning**](docs/reference-modules/flywheel.md) | [1](ablation/analyzers/pattern_library.py)&nbsp;[2](ablation/analyzers/finding_registry.py) | Reuses findings and vendor sink patterns |
| [**Evidence Validation**](docs/reference-modules/evidence-scoring-and-probe-ranking.md) | [1](ablation/analyzers/probe_ranker.py)&nbsp;[2](ablation/analyzers/probe_adapters.py) | Ranks probes by expected information gain and executes approved adapters |
| [**Function Identification**](docs/reference-modules/function-identity-database.md) | [1](ablation/analyzers/corpus_builder.py)&nbsp;[2](ablation/analyzers/func_id_db.py) | Names known functions and preserves analyst names |
| [**Hypothesis Tracking**](docs/reference-modules/hypothesis-engine-2.md) | [1](ablation/analyzers/hypothesis_engine.py) | Ranks and preserves vulnerability hypotheses |
| [**Pattern Mining**](docs/reference-modules/corpus-mining-cve-patterns.md) | [1](sweeps/corpus_miner.py)&nbsp;[2](modules/cve_byte_patterns.py) | Mines CWE patterns and scans binaries |
| [**Semantic Search**](docs/reference-modules/semantic-code-search.md) | [1](ablation/analyzers/semantic_search.py) | Ranks functions via binary-scoped `SemanticSearcher.from_context(ctx)` (`ablation sweep`; `--all-db` for full corpus) |
| **Conformal BERT + Jaccard Matching** | [1](ablation/analyzers/conformal_matcher.py)&nbsp;[2](ablation/analyzers/sig_library.py)&nbsp;[3](ablation/analyzers/version_delta.py) | Finite-sample split conformal calibration (`ConformalVulnerabilityCalibrator`, `match_description_conformal`, `find_homolog_conformal`, `strip_shaky_claims`) emitting sharp singletons, calibrated ambiguous sets, or novel abstentions with SHA-384 receipts |
| [**Zoe + Ablation RE Pipeline**](docs/reference-modules/session125-tool-gap-closures.md) | [1](ablation/zoe_stem/re_pipeline.py)&nbsp;[2](ablation/zoe_stem/model_constellation.py)&nbsp;[3](ablation/zoe_stem/whitebox_control.py)&nbsp;[4](ablation/zoe_stem/cellgemma_re.py)&nbsp;[5](ablation/analyzers/amdgpu_elf.py) | Unified multi-ISA comprehension (`ablation zoe-re --auto-peer --peer-max-total-b`): 7/7 deterministic inverse-spine (Books #1-#6 incl. Nielson 1999 `rPostorder`, 3-Queue SCC, degenerate `source==sink` Edmonds-Karp guard & reachable non-entry CFG sink selection), instruction-decoded ARM32 OABI 16B & EABI 12B PLTs + ARM32 `FuncProfiler`, native AIX XCOFF32/64 `load_or_build()` + `Xcoff32Decompiler.from_context()` + section-mapped module scanners, SVR4 `cpio newc` hardlink RPM streaming (`4 GiB` cap) + `tar.gz` `.ipk`, native PalmOS 68k `.prc` dispatch, Motorola `m88k` `SHT_SYMTAB` & DEC Alpha static `.lita`/`+8` ECOFF calls, PocketPC WinCE 4-ISA (`ARM32`/`MIPS32`/`SH-3`/`x86`) IAT thunk parity + SGI IRIX `WA` strings, function-boundary scanner clipping & 64-bit `movsxd` FP suppression, IBM POWER10 ISA 3.1 `-mpcrel` ELFv2 PLTs, pure-stdlib `EM_AMDGPU=224` GPU `HSACO` loader (`0` LIEF stderr), PPC476 Book-E scheduled `r30` PLTs, PA-RISC 2.0 22-bit `b,l` + `bve` & SOM goto filter, SPARC `ET_REL` `WA` PLTs, ROCm `KPAK` v1, PPC32 Secure-PLT, non-PIC `i386` `DT_TEXTREL`, HP-UX IA-64 import veneers, 31-bit `s390`, OS/2 `LX` `EXEPACK2` + `PKZIP` Shrink/Implode, VxWorks `m68040`, z/OS `AMATERSE`/`GIMDTS`, OpenVMS VAX/Alpha, 27-model / 10-vendor CPU-budgeted constellation, Eq. 16/17 White-Box Control Gate, Theorem 15 consensus, and SHA-384 Merkle receipts |

</details>

<details>
<summary>Security Research</summary>

| Capability | Code | Description |
|:---|:---|:---|
| [**Attack-Surface Detection**](docs/reference-modules/network-sink-finder.md) | [1](ablation/analyzers/network_sink_finder.py) | Prioritizes network-reachable propagated-argument sinks |
| [**Bounds Checking**](docs/reference-modules/length-underflow.md) | [1](ablation/analyzers/length_underflow.py)&nbsp;[2](modules/chunk_walker_validator.py) | Detects underflows and validates chunk bounds |
| [**Call Classification**](docs/reference-modules/sink-arg-classifier.md) | [1](ablation/analyzers/sink_arg_classifier.py)&nbsp;[2](ablation/analyzers/sink_arg_classifier_arm32.py)&nbsp;[3](ablation/analyzers/sink_arg_classifier_loongarch64.py) | Classifies sink arguments and filters constant-format calls |
| [**Call Wrappers**](docs/reference-modules/transitive-sink-wrapper-discovery.md) | [1](ablation/analyzers/sink_propagator.py)&nbsp;[2](ablation/analyzers/sanitizer_detector.py) | Discovers sink wrappers and profiles sanitization coverage |
| [**Compiler Hardening**](docs/reference-modules/compiler-defects.md) | [1](ablation/analyzers/loongarch64_max_not_min_scanner.py)&nbsp;[2](ablation/analyzers/compiler_security_gate.py) | Detects miscompilations and inconsistent binary hardening |
| [**Driver Vulnerabilities**](docs/reference-modules/kernel-drivers.md) | [1](ablation/analyzers/kernel_driver_analyzer.py)&nbsp;[2](ablation/analyzers/byovd_detector.py) | Ranks BYOVD primitives and identifies unsafe IOCTL handlers |
| [**Engine Analysis**](docs/reference-modules/engine-pattern-library.md) | [1](ablation/analyzers/engine_pattern_library.py) | Identifies game engines and RCE surfaces |
| [**Exploit Scoring**](docs/reference-modules/shellcode-templates.md) | [1](ablation/core/shellcode_utils.py)&nbsp;[2](modules/bare_adapter.py) | Builds shellcode and computes cyclic offsets |
| [**Extension Security**](docs/reference-modules/browser-extension-auditing.md) | [1](ablation/analyzers/browser_extension_auditor.py) | Detects insecure externally connectable browser extensions |
| [**Format-String Vulnerabilities**](docs/reference-modules/format-string-scanner.md) | [1](ablation/analyzers/format_string_scanner.py) | Finds non-constant format arguments with provenance |
| [**Fortinet Surfaces**](docs/reference-modules/apache-module-analysis.md) | [1](ablation/analyzers/apache_module_analyzer.py)&nbsp;[2](ablation/analyzers/cmdb_surface_mapper.py) | Reconstructs Apache handlers and Fortinet execution sinks |
| [**Function Checks**](docs/reference-modules/scanf-family-overflow-candidates.md) | [1](ablation/analyzers/sscanf_sink_classifier.py)&nbsp;[2](ablation/analyzers/deprecated_func_scanner.py) | Classifies risky calls and deprecated functions |
| [**Heap Vulnerabilities**](docs/reference-modules/heap-vulnerability-scanner.md) | [1](ablation/analyzers/heap_vuln_scanner.py)&nbsp;[2](modules/heap_uaf_scanner.py) | Detects allocation overflows, use-after-free, double-free |
| [**Injection Analysis**](docs/reference-modules/sql-injection-scanner.md) | [1](ablation/analyzers/sql_sink_scanner.py)&nbsp;[2](ablation/analyzers/lua_injection_analyzer.py) | Classifies SQL and Lua injection provenance |
| [**KASAN Validation**](docs/workflows/kasan-oracle.md) | [1](ablation/analyzers/loongarch_decoder_v2.py) | Verifies KASAN candidates in stripped binaries |
| [**Path Validation**](docs/reference-modules/finding-validation.md) | [1](modules/path_solver.py)&nbsp;[2](ablation/analyzers/finding_registry.py) | Checks path feasibility and stores reviewed findings |
| [**Source Analysis**](docs/reference-modules/source-code-auditing.md) | [1](ablation/analyzers/source_audit_compressor.py)&nbsp;[2](ablation/analyzers/source_taint_tracker.py) | Profiles sources and traces dangerous sinks |
| [**Taint Analysis**](docs/reference-modules/taint-analysis.md) | [1](ablation/analyzers/taint_tracker.py)&nbsp;[2](ablation/analyzers/taint_tracker_arm64.py)&nbsp;[3](ablation/analyzers/cross_layer_taint.py) | Traces attacker-controlled data across architectures (including `ARM64TaintTracker.from_context` with stripped `func_starts`) |
| [**Unauthenticated Exposure**](docs/reference-modules/preauth-exposure.md) | [1](ablation/analyzers/preauth_route_auditor.py) | Maps unauthenticated routes and reachable sinks |
| [**Vulnerability Sweeps**](docs/reference-modules/multi-phase-vulnerability-sweeps.md) | [1](sweeps/base_sweep.py)&nbsp;[2](sweeps/fortinet_sweep.py) | Runs resumable pre-filtering, sink classification, and taint analysis |

</details>

<details>
<summary>Firmware Analysis</summary>

| Capability | Code | Description |
|:---|:---|:---|
| [**Architecture Detection**](docs/reference-modules/ecu-architecture-detector.md) | [1](ablation/analyzers/ecu_arch_detector.py)&nbsp;[2](ablation/analyzers/ecu_rom_layout_analyzer.py) | Identifies ROM architectures and classifies regions |
| [**bFLT Loader**](docs/reference-modules/bflt.md) | [1](ablation/parsers/bflt.py)&nbsp;[2](ablation/analyzers/bflt_arm32.py)&nbsp;[3](ablation/analyzers/bflt_context.py) | Loads bFLT executables and applies ARM32 relocations |
| [**C166 Toolkit**](docs/reference-modules/c166-cfg.md) | [1](ablation/analyzers/c166_cfg.py)&nbsp;[2](ablation/analyzers/c166_execution.py) | Analyzes C166 control flow and CAN updates |
| [**CAEN Containers**](docs/reference-modules/caen-ascii-hex.md) | [1](ablation/parsers/caen_hex.py) | Decodes CAEN firmware and verifies additive checksums |
| [**Cyber-Physical Mini-Lab**](examples/cyber-physical-mini-lab/README.md) | [1](examples/cyber-physical-mini-lab/run_mini_lab.py)&nbsp;[2](examples/cyber-physical-mini-lab/build_synthetic_targets.py) | Synthesizes clean-room PLC, LabVIEW, Vivado LTX, ZynqMP AXI/UIO, HSIO PCAP/Wupper DMA, and 4-SLR Versal XSA targets and verifies all six layers in under one second |
| [**ECU Calibration**](docs/reference-modules/calibration-parsers.md) | [1](ablation/analyzers/ecu_xdf_parser.py)&nbsp;[2](ablation/analyzers/ecu_a2l_parser.py) | Parses ECU calibration and scaling metadata |
| [**ECU Security**](docs/reference-modules/ecu-security-access-scanner.md) | [1](ablation/analyzers/ecu_security_access_scanner.py)&nbsp;[2](ablation/analyzers/taint_tracker_tricore.py) | Detects predictable seeds and traces diagnostic writes |
| [**Embedded Decoding**](docs/reference-modules/c166-c167-decoding.md) | [1](ablation/analyzers/ecu_c166_decoder.py)&nbsp;[2](ablation/analyzers/ecu_c28x_decoder.py) | Decodes C166 and C28x instructions |
| [**Embedded Rootfs**](docs/reference-modules/embedded-rootfs-scanner.md) | [1](ablation/analyzers/embedded_rootfs_scanner.py) | Streams directory, WIC, tar, and CPIO rootfs images with prefix stripping, security audits, and ELF/FPGA inventory (`ablation rootfs`) |
| [**Firmware Steganography**](docs/reference-modules/proto-fsm.md) | [1](ablation/analyzers/lsb_stego_extractor.py) | Extracts cryptographic material from firmware images |
| [**Firmware Triage**](docs/reference-modules/firmware-signature-and-secret-triage.md) | [1](ablation/core/firmware_analyzer.py)&nbsp;[2](ablation/analyzers/firmware_container.py) | Scans firmware with ELF section filtering and JFFS2 header checks; extracts vendor partitions |
| [**Fortinet**](docs/reference-modules/firmware-extraction.md) | [1](ablation/analyzers/fortios_firmware_extractor.py)&nbsp;[2](ablation/analyzers/firmware_container_key_extractor.py) | Recovers FortiOS keys and firmware containers |
| [**Hardware Bus Mapper**](docs/reference-modules/hw-bus-mapper.md) | [1](ablation/analyzers/hw_bus_mapper.py) | Recovers `/dev/i2c-*`, `spidev`, `uio`, `/dev/mem`, `ioctl`, and `mmap` ranges (`ablation hwmap`) |
| [**HSIO & Wupper DAQ**](docs/reference-modules/hsio-wupper-daq.md) | [1](ablation/analyzers/hsio_wupper_daq.py)&nbsp;[2](ablation/parsers/pcap_reader.py) | Dissects CERN HSIO `0x8765` raw Ethernet PCAP and Wireshark captures and audits FELIX/Wupper PCIe DMA `regmap` YAML schemas and `cmem_rcc`/`flx` Linux kernel drivers (`ablation daq`) |
| [**HP-UX SOM**](docs/reference-modules/hpux-som.md) | [1](ablation/hpux/som.py)&nbsp;[2](ablation/hpux/pa_risc.py)&nbsp;[3](ablation/hpux/cli.py) | Recovers SOM dynamic linkage, unwind ranges, and PA-RISC calls |
| [**JFFS2 Recovery**](docs/reference-modules/jffs2.md) | [1](ablation/parsers/jffs2.py) | Reconstructs little-endian JFFS2 files with 12-byte node-header (`validate_jffs2_node_header`) and extent CRC validation |
| [**Juniper**](docs/reference-modules/junos.md) | [1](ablation/core/junos_package.py)&nbsp;[2](ablation/core/junos_signature.py)&nbsp;[3](ablation/analyzers/junos_function_diff.py)&nbsp;[4](ablation/analyzers/gencfg.py)&nbsp;[5](ablation/analyzers/mips_ownership.py)&nbsp;[6](ablation/analyzers/gencfg_provenance.py)&nbsp;[7](ablation/analyzers/mips_message_provenance.py) | Verifies Junos packages and analyzes MIPS functions |
| [**Legacy Formats**](docs/reference-modules/m88k-decoder.md) | [1](ablation/core/coff_m88k_parser.py)&nbsp;[2](ablation/core/elf_m88k_parser.py)&nbsp;[3](ablation/core/guardian_pak_extractor.py) | Parses M88K COFF, DG/UX ELF, and Guardian PAK archives |
| [**NI LabVIEW**](docs/reference-modules/labview-vi.md) | [1](ablation/parsers/labview_vi.py) | Parses LabVIEW `RSRC` `.vi`/`.ctl`/`.llb` heaps, PE `LVAR` executables, `.lvproj`/`.ini` configs, and RFC 1006 frames (`ablation labview`) |
| [**Siemens STEP 7**](docs/reference-modules/siemens-step7.md) | [1](ablation/parsers/siemens_step7.py) | Parses SIMATIC STEP 7 dBase `.DBF`/`.DBT` projects, bounded MC7 bytecode call/IO graphs, and NetPro TSAPs (`ablation step7`) |
| [**Texas Instruments**](docs/reference-modules/texas-instruments-firmware.md) | [1](ablation/analyzers/ti_coff_loader.py)&nbsp;[2](ablation/analyzers/ti_nnc_scanner.py) | Parses TI COFF2 symbols and embedded models |
| [**TIMI Saves**](docs/reference-modules/ibm-timi.md) | [1](ablation/ibm_timi/savf.py)&nbsp;[2](ablation/ibm_timi/catalogue.py)&nbsp;[3](ablation/ibm_timi/program.py)&nbsp;[4](ablation/ibm_timi/cli.py) | Verifies QSYS SAVF records and extracts objects |
| [**U-Boot FIT / DTBO**](docs/reference-modules/uboot-fit.md) | [1](ablation/analyzers/uboot_fit.py) | Verifies legacy `uImage`/`boot.scr` CRC32, FIT `hash@*`/`signature@*`, and DTBO overlays (`ablation fit`) |
| [**WDB Reader**](docs/reference-modules/xilinx-wdb.md) | [1](ablation/analyzers/xilinx_wdb.py) | Streams Xilinx waveform events with bounded memory |
| [**Xilinx AXI / UIO**](docs/reference-modules/xilinx-axi-bd.md) | [1](ablation/analyzers/xilinx_axi_bd.py) | Correlates Vivado `.bd`/`.tcl` AXI maps, IP-XACT and VHDL/Verilog register banks, DTBO `generic-uio` overlays, and userland ELF consumers (`ablation aximap`) |
| [**Xilinx Bitfile**](docs/reference-modules/xilinx-bitfile.md) | [1](ablation/analyzers/xilinx_bitfile.py) | Parses `.bit` and raw/Bootgen/word-swapped/bit-reversed `.bit.bin` bitstreams (`from_raw`), ZynqMP IDCODEs, and `diff_payload()` |
| [**Xilinx LTX / CDC**](docs/reference-modules/xilinx-ltx.md) | [1](ablation/analyzers/xilinx_ltx.py) | Parses Vivado JSON/XML `.ltx` and ChipScope `.cdc` debug probes, NoC apertures, VIO injection nets, and `.bit`/`.pdi` pairs (`ablation ltx`) |
| [**Xilinx XSA / PLM**](docs/reference-modules/xilinx-xsa.md) | [1](ablation/analyzers/xilinx_xsa.py)&nbsp;[2](ablation/analyzers/versal_pdi.py)&nbsp;[3](ablation/analyzers/xilinx_npi.py) | Audits Xilinx `.xsa`/`.hwh`/`.bda` handoffs, `.mmi` BRAM placement, MicroBlaze `plm.elf`/`psm_fw.elf` CFGs, 4-SLR SSI PDIs, and PetaLinux `project-spec` configs (`ablation xsa`) |

</details>

<details>
<summary>Platform & Runtime Analysis</summary>

| Capability | Code | Description |
|:---|:---|:---|
| [**Android Cross-Layer**](docs/reference-modules/android-cross-layer.md) | [1](ablation/core/android_package.py)&nbsp;[2](ablation/analyzers/dex_decompiler.py)&nbsp;[3](ablation/analyzers/elf_disassembler.py)&nbsp;[4](ablation/analyzers/apk_jni_mapper.py)&nbsp;[5](ablation/analyzers/cross_layer_taint.py)&nbsp;[6](ablation/analyzers/android_audit.py) | Multi-DEX APK/XAPK/APEX (5-layer zero-mount `ext4` & LZ4-compressed `erofs` `.apex`/`.capex`/`.jar`)/ART `.vdex`/`.odex` auditing (`ablation android manifest`, `hardening`, `device`, `apex`, `platform`, `jni`, `trace`, `decompile`) with ARM64/ARM32 PLT & taint, `APS2`/`SHT_RELR` relocations, `.gnu_debugdata` XZ symbol recovery, `JNINativeMethod[]` table-cluster disambiguation, `--extra-lib` external `.so` mapping, LLVM CFI / Shadow Call Stack / MTE / 16 KB `PT_LOAD` hardening checks, `resources.arsc` R8-shrunk `network_security_config.xml` & permission `protectionLevel`/isolation auditing, v1-v3.1 APK Signing Block inspection, and VINTF / `init.rc` / SELinux / `aconfig_flags.pb` / kernel `/proc/config.gz` posture auditing |
| [**C++ Calls**](docs/reference-modules/cpp-vtable-reconstructor.md) | [1](modules/cpp_vtable_reconstructor.py)&nbsp;[2](ablation/analyzers/vtable_resolver.py) | Reconstructs C++ hierarchies and virtual call graphs |
| [**Erlang/MicroPython**](docs/reference-modules/beam.md) | [1](ablation/analyzers/beam_context.py)&nbsp;[2](modules/mpy_lifter.py) | Lifts BEAM bytecode and flags dynamic operations |
| [**Go Binaries**](docs/workflows/go-binaries.md) | [1](ablation/analyzers/go_pclntab.py)&nbsp;[2](modules/go_binary_re.py) | Recovers Go names, handlers, and message framing |
| [**HarmonyOS Apps**](docs/reference-modules/harmonyos.md) | [1](ablation/analyzers/abc_parser.py)&nbsp;[2](ablation/analyzers/abc_disasm.py)&nbsp;[3](ablation/analyzers/abc_decompiler.py) | Reconstructs ArkTS pseudocode and embedded endpoints |
| [**IBM 4690 / FlexOS**](docs/reference-modules/ibm-4690-flexos.md) | [1](ablation/flexos/cmd286.py)&nbsp;[2](ablation/flexos/dat.py)&nbsp;[3](ablation/flexos/cli.py) | Parses FlexOS `.286`/`.SRL` binaries, `.DAT` CSD containers (`0x98765432`/`0x98765AA5`), `.386` PE32 modules, and non-mounting ISO inventories (`ablation flexos`) |
| [**IBM AIX**](docs/reference-modules/tandem-rom-aix-xar-linker.md) | [1](ablation/aix/bff.py)&nbsp;[2](ablation/core/xcoff_parser.py)&nbsp;[3](ablation/aix/cli.py)&nbsp;[4](modules/bff_decompressor.py)&nbsp;[5](ablation/analyzers/aix_big_ar_extractor.py) | Parses structural AIX BFF (`60011`/`60012` Huffman, `FS_NAME_X`, `lpp_name`), `<bigaf>` and classic `<aiaff>` archives, and XCOFF32/64 (`0x01DF`/`0x01F7`/`0x01EF`) binaries (`ablation aix`) |
| [**IBM POWER & Storage Firmware**](docs/reference-modules/power-firmware-secex.md) | [1](ablation/powerfw/ui3.py)&nbsp;[2](ablation/powerfw/stb.py)&nbsp;[3](ablation/powerfw/pseries.py)&nbsp;[4](ablation/powerfw/storage_fw.py)&nbsp;[5](ablation/ibm_zos/secex.py)&nbsp;[6](ablation/powerfw/cli.py) | Parses IBM POWER `UI\x00\x03`/LID/STB containers, RS/6000 PPS Microcode & PReP multi-module scans (`prep-scan`), IBM 357x/TS3400 `.fmrz` & TS2240/TS2350 `0xA1700Dxx` `.ro` / 3583 `PTIMGHDRFILE_IMG` / TS2900 `JACK` `.fmg` / 3995 microcode (`storage-info`), `mcode_ecc.outf`, and IBM Z `IBMSecEx` P-521 headers (`ablation powerfw`, `ablation ibm-zos secex-info`) |
| [**IBM z/OS & Linux on z**](docs/reference-modules/ibm-zos.md) | [1](ablation/ibm_zos/netdata.py)&nbsp;[2](ablation/ibm_zos/loadmodule.py)&nbsp;[3](ablation/ibm_zos/relocation.py)&nbsp;[4](ablation/ibm_zos/callgraph.py)&nbsp;[5](ablation/ibm_zos/decompiler.py)&nbsp;[6](ablation/ibm_zos/sid.py)&nbsp;[7](ablation/ibm_zos/compare.py)&nbsp;[8](ablation/ibm_zos/secex.py)&nbsp;[9](ablation/ibm_zos/linker.py)&nbsp;[10](ablation/ibm_zos/rexx.py)&nbsp;[11](ablation/ibm_zos/terse.py)&nbsp;[12](ablation/ibm_zos/smpe.py) | Decode z/OS binaries, `AMATERSE`/`TRSMAIN` `.TRS` archives (`terse-info`/`terse-extract`), SMP/E OMF & `GIMDTS` F80 decks (`smpe-extract --decode-gimdts`), DB2 DBRMs, Compiled REXX 4.0 (`rexx-info`), multi-CSECT link-editing (`obj-link`), `IBMSecEx` headers, and Linux `s390x` ELF64 (`BRASL`/`LARL` call graph & string xrefs) |
| [**Hardware ROMs, DOS .SYS, macOS XAR/Mach-O & Windows MSI**](docs/reference-modules/session110-paloalto-macho-msi-arm32-xar-cpp.md) | [1](ablation/rom/option_rom.py)&nbsp;[2](ablation/rom/x86_rom.py)&nbsp;[3](ablation/rom/dos_mz.py)&nbsp;[4](ablation/rom/dos_sys.py)&nbsp;[5](ablation/parsers/xar.py)&nbsp;[6](ablation/parsers/msi_ole2.py)&nbsp;[7](ablation/analyzers/macho_loader.py)&nbsp;[8](ablation/tandem/pak.py)&nbsp;[9](ablation/tandem/tns.py) | Parses PCI/PnP Option ROMs (`0x55AA`/`PCIR`/`$PnP`), x86-16 reset-vector ROMs, DOS MZ & chained `.SYS` device drivers, macOS `xar!` `.pkg` (with XMLDSig/CMS X.509 cert chains, Apple `BOMStore`, and `pbzx` payloads), Universal/Thin Mach-O + `LC_FUNCTION_STARTS` + `LC_CODE_SIGNATURE`, Windows Installer `.msi` (pure-stdlib OLE2/CFBF, tables, Authenticode, and embedded CABs), and Tandem NonStop `PAK`/Code 100/Code 700 (`ablation rom`, `ablation xar`, `ablation macho`, `ablation msi`, `ablation tandem`) |
| [**Packages, Legacy Archives & PalmOS**](docs/reference-modules/session123-tool-gap-closures.md) | [1](ablation/parsers/pkg_archives.py)&nbsp;[2](ablation/parsers/rocm_kpack.py)&nbsp;[3](ablation/parsers/legacy_archives.py)&nbsp;[4](ablation/parsers/sfx_containers.py)&nbsp;[5](ablation/analyzers/rtos_objects.py)&nbsp;[6](ablation/parsers/palmos_prc.py)&nbsp;[7](ablation/parsers/uefi_fv.py) | Pure-stdlib `RPM` (gzip/bzip2/xz/lzma + incremental chunked Python 3.14 stdlib `zstd` streaming for `>2.15 GiB` RPMs + zero-decompression header manifests & `rpm-stream-extract`), AMD ROCm 7.x `KPAK` v1 (`kpack-info` MessagePack TOC + bounded Zstd `hsaco` extractor), `DEB`, SVR4 `# PaCkAgE DaTaStReAm` (`svr4-info`/`svr4-extract`, incl. `V203` & `.gz`/`.Z`), PKZIP Method 1 `Shrink` (`unshrink_pkzip`) & Method 6 `Implode`/`Explode` (`zip-info`/`zip-extract`, CRC-32 verified), QNX4/Watcom `0xF0` OMF `.lib` (`omf-info`), VxWorks `m68040` `OMAGIC`, WinCE `SH-3` COFF `.OBJ`, static HP-UX `shar`/SD-UX depot, sparse-tar bomb guard, CAB `NONE`/`MSZIP`/`LZX`, LHA `-lh0-`/`-lh5-`/`-lh6-`/`-lh7-`, Intel/OS2 OMF `.LIB`/`.OBJ`, PalmOS 68k `.prc` (`ablation prc`), IBM `ZZ0100`, InstallShield `ISc(`, OS/2 `PACK`/`PACK2`, SFX carver, PA-RISC64 ELF, and WinCE ARM32/ARM64/MIPS/SH3 PE (`ablation pkg`, `ablation sfx`, `ablation cab`, `ablation lha`, `ablation os2`, `ablation prc`) |
| [**Java/Spring**](docs/reference-modules/java-class-jar-parsing.md) | [1](modules/java_re.py)&nbsp;[2](modules/java_decompiler.py) | Parses Java artifacts and detects deserialization gadgets |
| [**LoongArch/nanoMIPS**](docs/reference-modules/loongarch64-2.md) | [1](ablation/analyzers/loongarch_decoder.py)&nbsp;[2](ablation/analyzers/nanomips_decoder.py)&nbsp;[3](ablation/analyzers/sink_arg_classifier_loongarch64.py) | Decodes and analyzes LoongArch and nanoMIPS |
| [**PowerPC Calls**](docs/reference-modules/ppc32-got2-resolver.md) | [1](modules/ppc32_got2_resolver.py)&nbsp;[2](ablation/analyzers/ppc32_plt_tracer.py)&nbsp;[3](ablation/analyzers/ppc64_vmx_density.py) | Resolves PowerPC indirect calls and trampolines |
| [**Runtime Security**](docs/reference-modules/python-pyc-scanning.md) | [1](ablation/analyzers/pyc_bytecode_scanner.py)&nbsp;[2](ablation/analyzers/perl_taint_scanner.py)&nbsp;[3](ablation/analyzers/electron_security_scanner.py) | Audits Python, Perl, and Electron code |
| [**Sequent DYNIX/ptx**](docs/reference-modules/dynix-ptx.md) | [1](ablation/dynix/lzw.py)&nbsp;[2](ablation/dynix/cpio.py)&nbsp;[3](ablation/dynix/coff.py)&nbsp;[4](ablation/dynix/cli.py) | Decodes Unix `.Z` LZW streams, binary/newc CPIO archives, and Sequent i386 SVR3 COFF (`0x0154`/`0x014C`) binaries (`ablation dynix`) |
| [**VPI Bridge**](docs/reference-modules/mixed-hdl-vpi-bridge.md) | [1](docs/reference-modules/mixed-hdl-vpi-bridge.md)&nbsp;[2](docs/reference-anomalies/mixed-hdl-vpi-bridge.md) | Links VHDL and Verilog simulators |
| [**Windows Binaries**](docs/reference-modules/windows-pe.md) | [1](sweeps/pe_sweep.py)&nbsp;[2](ablation/analyzers/cfg_bypass_detector.py)&nbsp;[3](ablation/analyzers/seh_chain_analyzer.py)&nbsp;[4](ablation/analyzers/com_attack_surface_mapper.py)&nbsp;[5](ablation/analyzers/etw_provider_extractor.py)&nbsp;[6](ablation/analyzers/rpc_server_analyzer.py) | Detects Windows CFG bypasses and COM hijacks |

</details>

<details>
<summary>Protocol Analysis</summary>

| Capability | Code | Description |
|:---|:---|:---|
| [**Agent Security**](docs/reference-modules/inference-endpoint-enumeration.md) | [1](modules/llm_enum.py)&nbsp;[2](ablation/analyzers/mcp_tool_taint_scanner.py) | Audits AI endpoints and trust chains |
| [**API Security**](docs/reference-modules/unknown-http-api-mapping.md) | [1](modules/api_re.py) | Discovers APIs and tests transport weaknesses |
| [**CAN Decoding**](docs/reference-modules/calibration-parsers.md) | [1](modules/can_dbc_parser.py) | Maps CAN frames using DBC metadata |
| [**Nginx Security**](docs/reference-modules/nginx-fingerprinting-and-exposure.md) | [1](modules/nginx_enum.py) | Fingerprints Nginx and probes exposed endpoints |
| [**SPECS Verifier**](docs/reference-modules/specs-protocol.md) | [1](ablation/analyzers/specs_protocol.py)&nbsp;[2](tests/test_specs_protocol.py) | Verifies all 256 SPECS read counts |
| [**State Machines**](docs/reference-modules/proto-fsm.md) | [1](modules/proto_fsm.py) | Reconstructs ARM64 protocol state machines |
| [**TLS Analysis**](docs/reference-modules/tls-certificate-and-protocol-probing.md) | [1](ablation/core/tls_analyzer.py)&nbsp;[2](modules/tls_enum.py) | Audits TLS certificates and downgrade paths |

</details>

<details>
<summary>Live Ecosystems</summary>

| Capability | Code | Description |
|:---|:---|:---|
| [**Cisco Assessment**](docs/reference-modules/ios-ios-xe-appliance-enumeration.md) | [1](modules/ios_enum.py)&nbsp;[2](modules/nxos_enum.py) | Audits Cisco configurations and trust paths |
| [**Industrial Protocols**](docs/reference-modules/local-network-inventory.md) | [1](modules/network_analyze.py)&nbsp;[2](modules/net_sniffer.py) | Discovers protocols, credentials, and lateral movement |
| [**Kubernetes Security**](docs/reference-modules/docker-inventory-and-posture.md) | [1](modules/docker_enum.py)&nbsp;[2](modules/k8s_enum.py) | Assesses container privilege and metadata risks |
| [**Malware Forensics**](docs/reference-modules/windows-artifact-discovery.md) | [1](modules/forensics_enum.py)&nbsp;[2](modules/physmem_elf_vfs.py) | Collects forensic artifacts and recovers memory binaries |
| [**Privilege Assessment**](docs/reference-modules/host-platform-inventory.md) | [1](modules/process_enum.py)&nbsp;[2](modules/privesc_enum.py) | Inventories hosts and privilege-escalation misconfigurations |
| [**VoIP Security**](docs/reference-modules/sip-service-and-extension-discovery.md) | [1](modules/sip_enum.py) | Enumerates VoIP services and security weaknesses |

</details>

<details>
<summary>DocIN (Documentation + Integrity)</summary>

| Capability | Code | Description |
|:---|:---|:---|
| [**Finding Export**](docs/reference-modules/yara-json-sarif-export.md) | [1](ablation/core/yara_generator.py)&nbsp;[2](ablation/export/json_export.py)&nbsp;[3](ablation/export/sarif.py) | Exports findings as YARA, SARIF, and JSON |
| [**FORGE Gate**](docs/reference-modules/forge.md) | [1](ablation/analyzers/forge.py) | Blocks commits with high-risk audit findings |
| [**Patch Tracking**](docs/workflows/cross-version.md) | [1](ablation/analyzers/version_delta.py) | Matches functions and reports patch changes |
| [**Sequence Matching**](docs/reference-modules/dtw-matrix-profile-similarity.md) | [1](ablation/analyzers/dtw_matcher.py)&nbsp;[2](ablation/analyzers/matrix_profile_diff.py) | Matches functions and localizes patched windows |
| [**Structural Matching**](docs/reference-modules/structural.md) | [1](modules/structural_sim.py) | Matches functions using control-flow topology |
| [**Supply Chain**](docs/reference-modules/dependency-and-supply-chain-tooling.md) | [1](modules/sbom_extractor.py)&nbsp;[2](modules/third_party_library_identifier.py) | Extracts library provenance into SBOM records |
| [**Threat Classification**](docs/reference-modules/attandck-labeling.md) | [1](ablation/core/attck_tagger.py) | Labels findings with MITRE ATT&CK IDs |

</details>

<details>
<summary>Rubric Library</summary>

| Capability | Description |
|:---|:---|
| [**Index**](docs/prompts/analysis-rubric.md) | Applies versioned LLM behavior specifications to analysis tasks |

</details>


## Setup & About

<details>
<summary>Universal OS Installation Prompt</summary>

```text
Ask me to choose one installation type and wait for my answer before installing anything:

1. GEM: install the standard Ablation CLI and GEM, then launch the workbench with you, the AI Agent I am currently using, embedded in its terminal.
2. CLI Only: install the standard Ablation CLI without GEM.

Do not continue until I explicitly choose GEM or CLI Only.

If I choose GEM:
- Check my operating system and Python first. Native Windows requires Python 3.11 x64 with Tcl/Tk; macOS and Linux require Python 3.10 or newer with Tkinter. Explain missing prerequisites and ask before system changes.
- Download and review https://github.com/Ablation-Tool/ablation/releases/latest/download/forall.py and run it with the checked Python. Use the default full installation, which includes both Ablation and GEM, verifies release checksums, installs GEM's wheels offline, and downloads standard Ablation dependencies from PyPI.
- Open GEM and choose the RE target inside the application; the session is created automatically outside the target. On macOS, open the generated GEM.app. On Windows and macOS, use --toolkit tk when launching through the CLI. Use your actual executable for the embedded AI Agent; if you cannot identify it, ask me instead of substituting another agent.
- Verify ablation --help and gem --help, choose a target in GEM, and confirm that the workbench opens with your real CLI inside it. Select an artifact, ask the agent to begin working on the selected item, and verify that it reads the current GEM selection and records an evidence-backed status update visible in the Lab; do not treat terminal startup alone as proof of integration.
- If I explicitly do not want a Desktop shortcut, use python forall.py --no-desktop-shortcut. Otherwise, confirm that the installed icon opens GEM directly with in-app Open binary and Open directory actions, stable per-target sessions, installed Kimi, Claude, or Codex CLI detection when available, and the GEM session and workspace environment supplied to its embedded terminal. Use gem launch --no-agent only when I explicitly want the investigation tree without an agent. Dropping local files or folders into the embedded CLI inserts quoted paths without pressing Enter; never execute an RE artifact merely to validate it.
- The ruby-diamond-with-sprout emblem exposes **a11y Optimization**, **OS Optimization**, **Zoe Safety Net**, **Debug**, **Operational Metacognition**, and **Build Custom Module** (`Alt+M`). Each audit shows visible findings and proposed commands before requesting permission; Deny must do nothing, and Allow may send only the displayed bounded request to the active AI agent. Accessibility includes persistent colorblind-safe and high-contrast palettes, descriptive labels, text alternatives, and keyboard navigation. Do not claim screen-reader or accessibility compliance without testing with the user's assistive technology.

If I choose CLI Only:
- Create a project-local virtual environment and activate it for my operating system. For an existing source checkout, verify its origin and preserve uncommitted changes.
- Install the standard package with python -m pip install ablation-tool, or from a reviewed source checkout with python -m pip install . Do not run forall.py because its default includes GEM.
- Verify ablation --help. Do not launch GEM.

For either choice:
- Preserve my files and local changes. Do not use sudo, overwrite an existing installation, skip failed validation, or bypass my permissions.
- Do not install an AI model, credentials, optional analysis extras, or firmware analysis. Do not execute the RE target.
- Report my selected option, operating system, Ablation and GEM versions when applicable, installation and project paths, validation result, and exact launch command.
```

</details>

<details>
<summary>Acknowledgments</summary>


Ablation couldn't exist without these creative individuals.

Though no code was written by these authors, doctors, and engineers, their work has direct influence on the production of code, and the aesthetics that makes Ablation what it is.

Thank you.

-Nick

**Research Papers**

| Title | Authors |
|---|---|
| [Reverse Compilation Techniques](https://scholar.google.com/citations?view_op=view_citation&hl=en&user=iseZ69MAAAAJ&citation_for_view=iseZ69MAAAAJ:u-x6o8ySG0sC) · [Specifying the Semantics of Machine Instructions](https://ieeexplore.ieee.org/document/693702) · [UQBT: Adaptable Binary Translation at Low Cost](https://ieeexplore.ieee.org/document/825697) · [Machine-Adaptable Dynamic Binary Translation](https://dl.acm.org/doi/10.1145/351397.351414) | [Dr. Cristina Cifuentes](https://scholar.google.com/citations?hl=en&user=iseZ69MAAAAJ) |
| [Design of a Retargetable Decompiler for a Static Platform-Independent Malware Analysis](https://www.researchgate.net/publication/220849941_Design_of_a_Retargetable_Decompiler_for_a_Static_Platform-Independent_Malware_Analysis) | Petr Zemek, Lukáš Ďurfina, Jakub Křoustek, Dušan Kolář, Tomas Hruska, Karel Masařík, Alexander Meduna |
| [Finding Taint-Style Vulnerabilities in Linux-based Embedded Firmware with SSE-based Alias Analysis](https://arxiv.org/abs/2109.12209) | Cheng, Zheng, Liu, Guan, Liu, Li, Zhu, Ye, Sun |
| [iResolveX: Multi-Layered Indirect Call Resolution via Static Reasoning and Learning-Augmented Refinement](https://arxiv.org/abs/2601.17888) | Monika Santra, Bokai Zhang, Mark Lim, [Vishnu Asutosh Dasu](https://github.com/vdasu), Dongrui Zeng, [Gang Tan](https://github.com/gangtan) |
| [Extracting Protocol Format as State Machine via Controlled Static Loop Analysis](https://arxiv.org/abs/2305.13483) | [Qingkai Shi](https://github.com/qingkaishi), Xiangzhe Xu, Xiangyu Zhang |
| [NEMETYL: Message Type Identification of Binary Network Protocols using Continuous Segment Similarity](https://arxiv.org/abs/2002.03391) | [Stephan Kleber](https://github.com/vs-uulm), Rens Wouter van der Heijden, [Frank Kargl](https://github.com/fkargl) |
| [Imperfect Forward Secrecy: How Diffie-Hellman Fails in Practice](https://dl.acm.org/doi/10.1145/2810103.2813707) | [David Adrian](https://github.com/dadrian), Karthikeyan Bhargavan, [Zakir Durumeric](https://github.com/zakird), Pierrick Gaudry, Matthew Green, [J. Alex Halderman](https://github.com/jhalderm), [Nadia Heninger](https://github.com/factorable), Drew Springall, Emmanuel Thomé, [Luke Valenta](https://github.com/lukevalenta) |
| [Nonce-Disrespecting Adversaries: Practical Forgery Attacks on GCM in TLS](https://www.usenix.org/conference/woot16/workshop-program/presentation/bock) | [Hanno Böck](https://github.com/hannob), [Aaron Zauner](https://github.com/azet), Sean Devlin, [Juraj Somorovsky](https://github.com/jurajsomorovsky), [Philipp Jovanovic](https://github.com/Daeinar) |
| [Whitening Sentence Representations for Better Semantics and Faster Retrieval](https://arxiv.org/abs/2103.15316) | [Jianlin Su](https://github.com/bojone), [Jiarun Cao](https://github.com/jiaruncao), Weijie Liu, Yangyiwen Ou |
| [Constant Propagation with Conditional Branches](https://dl.acm.org/doi/abs/10.1145/103135.103136) | Mark N. Wegman, F. Kenneth Zadeck |
| [A Simple, Fast Dominance Algorithm](https://www.cs.princeton.edu/techreports/2005/737.pdf) | Cooper, Harvey, Kennedy |
| [libdft: Practical Dynamic Data Flow Tracking for Commodity Systems](https://dl.acm.org/doi/10.1145/2151024.2151042) | [Vasileios P. Kemerlis](https://github.com/vkemerlis), [Georgios Portokalidis](https://github.com/portokalidis), [Kangkook Jee](https://github.com/jikk), Angelos D. Keromytis |

**Books** supplied by [www.oreilly.com](https://www.oreilly.com) | [github.com/oreillymedia](https://github.com/oreillymedia)

| Title | Authors |
|---|---|
| The Art of Software Security Assessment | [Mark Dowd](https://github.com/mdowd79), John McDonald, [Justin Schuh](https://github.com/jschuh) |
| Practical Binary Analysis | [Dennis Andriesse](https://github.com/dennisaa) |
| Practical Malware Analysis | Michael Sikorski, Andrew Honig |
| Practical Reverse Engineering | Bruce Dang, Alexandre Gazet, [Elias Bachaalany](https://github.com/0xeb) |
| Hacking: The Art of Exploitation (2e) | Jon Erickson |
| Learning Linux Binary Analysis | [Ryan O'Neill](https://github.com/elfmaster) |
| Windows Internals Part 1 & 2 | [Pavel Yosifovich](https://github.com/zodiacon), [Mark Russinovich](https://github.com/markrussinovich), David Solomon, [Alex Ionescu](https://github.com/ionescu007), [Andrea Allievi](https://github.com/AaLl86) |
| Rootkits: Subverting the Windows Kernel | Greg Hoglund, Jamie Butler |
| Advanced Compiler Design and Implementation | Steven Muchnick |
| Engineering a Compiler | Keith Cooper, Linda Torczon |
| Practical IoT Hacking | [Fotios Chantzis](https://github.com/ithilgore), Ioannis Stais, Paulino Calderon, Evangelos Deirmentzoglou, Beau Woods |
| Inside the Android OS: Building, Customizing, Managing and Operating Android System Services | [G. Blake Meike](https://github.com/bmeike) |
| Malware Analysis and Detection Engineering | [Abhijit Mohanta](https://github.com/amohanta), Anoop Saldanha |
| Evasive Malware | [Kyle Cucci](https://github.com/d4rksystem) |
| Hacking Cryptography | [Kamran Khan](https://github.com/krkhan), [Bill Cox](https://github.com/waywardgeek) |
| Real-World Cryptography | David Wong |
| Agentic GraphRAG | [Anthony Alcaraz](https://github.com/anthonyalcaraz), [Sam Julien](https://github.com/samjulien) |

**GEM Design and Direction**

[Dr. Helen R Horkan](https://github.com/HorkanHR) contributed ideas and design feedback that helped shape GEM’s development and the direction of its native workbench. I’m grateful for her insight and for the influence it had on the project.

**Honorable Mention**

[Microsoft Excel (Data Analysis ToolPak)](https://support.microsoft.com/en-us/office/use-the-analysis-toolpak-to-perform-complex-data-analysis-6c67ccf0-f4a9-487c-8dec-bdb5a2cefab6). When analyzing closed infrastructure or securing black-box systems, this exact process is called timing analysis or telemetry reverse engineering. Without source code, the Data Analysis ToolPak mathematically deconstructs how an application works on the backend by strictly observing its inputs and outputs.

</details>

<details>
<summary>Real-World Results</summary>

Ablation has been used to analyze production firmware and kernel drivers from Cisco, Fortinet, IBM, Juniper, TencentOS, Huawei, and more.

Following coordinated disclosure, the **Cisco Product Security Incident Response Team (PSIRT)** adopted Ablation for internal vulnerability triage and continues to use it to evaluate ongoing disclosure reports. Cisco Adaptive Security Appliance (ASA) LINA is among the artifacts analyzed, with findings submitted through CERT/CC VINCE.

| CVE | Product | Title | CVSS |
|---|---|---|---|
| [CVE‑2026‑76420](https://sec.cloudapps.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-fmc2-multivulns-HXgcqRG) | Secure Firewall Management Center (FMC) | Peer Impersonation | **9.0 Critical** |
| [CVE‑2025‑4364](https://www.cisa.gov/news-events/ics-advisories/icsa-25-140-11) | Industrial Control Systems ([ICSA-25-140-11](https://www.cisa.gov/news-events/ics-advisories/icsa-25-140-11)) | CISA ICS Coordinated Disclosure | **8.7 High** |
| [CVE‑2026‑76412](https://sec.cloudapps.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-fmc2-multivulns-HXgcqRG) | Secure Firewall Management Center (FMC) | Privilege Escalation to root | **8.5 High** |
| [CVE‑2026‑76413](https://sec.cloudapps.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-fmc2-multivulns-HXgcqRG) | Secure Firewall Management Center (FMC) | Single Sign-On Token Forgery | **8.5 High** |
| [CVE‑2026‑76447](https://sec.cloudapps.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-ise-multiauth-bypass-sgD2HbL4) | Identity Services Engine (ISE) | OCSP Responder Authentication Bypass | **5.3 Medium** |
| [CVE‑2026‑20241](https://sec.cloudapps.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-ise-cert-mE9BD5GO) | Identity Services Engine (ISE) and ISE Passive Identity Connector (ISE-PIC) | Authorization Bypass | **5.3 Medium** |

</details>

<details>
<summary>Demonstrations</summary>

### 30-Second Cyber-Physical Mini-Lab

Run `python3 examples/cyber-physical-mini-lab/run_mini_lab.py` or follow the [Cyber-Physical Mini-Lab guide](examples/cyber-physical-mini-lab/README.md) to synthesize clean-room PLC, LabVIEW, Vivado LTX, ZynqMP AXI/UIO, HSIO PCAP/Wupper DMA, and 4-SLR Versal XSA targets and verify all six cross-layer invariants locally.

<table>
  <tr>
    <td><a href="docs/assets/demos/demo-step7-labview.svg"><img src="docs/assets/demos/demo-step7-labview.svg" alt="Siemens STEP 7 MC7 and NI LabVIEW RFC 1006 closed-loop terminal cast" width="600"></a></td>
    <td><a href="docs/assets/demos/demo-ltx-debug-hub.svg"><img src="docs/assets/demos/demo-ltx-debug-hub.svg" alt="Vivado LTX v4.0 AXI Debug Hub and VIO signal-injection terminal cast" width="600"></a></td>
  </tr>
  <tr>
    <td><a href="docs/assets/demos/demo-aximap-uio.svg"><img src="docs/assets/demos/demo-aximap-uio.svg" alt="Four-layer ZynqMP AXI and DTBO UIO correlation with ARM64 ELF bus mapping" width="600"></a></td>
    <td><a href="docs/assets/demos/demo-daq-pcap-race.svg"><img src="docs/assets/demos/demo-daq-pcap-race.svg" alt="HSIO 0x8765 77 us FIFO race dissection and Wupper PCIe DMA driver audit" width="600"></a></td>
  </tr>
  <tr>
    <td><a href="docs/assets/demos/demo-xsa-versal-4slr.svg"><img src="docs/assets/demos/demo-xsa-versal-4slr.svg" alt="Four-SLR Versal xcvp1802 XSA and MicroBlaze PLM handoff with PetaLinux audit" width="600"></a></td>
  </tr>
</table>

### Ablation + GEM (Graphics Environment Manager) architecture notes

These visual notes explain the naming, framework relationship, shared Lab protocol, and single Ablation + GEM (Graphics Environment Manager) distribution.

<table>
  <tr>
    <td><a href="assets/demos/gem-architecture-01.png"><img src="assets/demos/gem-architecture-01.png" alt="Comparison of the former GUIAI workbench with GEM (Graphics Environment Manager) and its graphical verification capabilities" width="600"></a></td>
    <td><a href="assets/demos/gem-architecture-02.png"><img src="assets/demos/gem-architecture-02.png" alt="GEM (Graphics Environment Manager) naming and architecture layers" width="600"></a></td>
  </tr>
  <tr>
    <td><a href="assets/demos/gem-architecture-03.png"><img src="assets/demos/gem-architecture-03.png" alt="AI Agent interaction with the shared GEM (Graphics Environment Manager) Lab" width="600"></a></td>
    <td><a href="assets/demos/gem-architecture-04.png"><img src="assets/demos/gem-architecture-04.png" alt="Ablation framework dependency and GEM (Graphics Environment Manager) graphical environment" width="600"></a></td>
  </tr>
  <tr>
    <td><a href="assets/demos/gem-architecture-05.png"><img src="assets/demos/gem-architecture-05.png" alt="One Ablation and GEM (Graphics Environment Manager) distribution with a CLI Only option" width="600"></a></td>
  </tr>
</table>

### GEM (Graphics Environment Manager) Workbench

<table>
  <tr>
    <td><a href="assets/demos/gem-demo-01.png"><img src="assets/demos/gem-demo-01.png" alt="Investigation Lab and embedded AI terminal" width="600"></a></td>
    <td><a href="assets/demos/gem-demo-02.png"><img src="assets/demos/gem-demo-02.png" alt="GEM settings controls and optimization buttons" width="600"></a></td>
    <td><a href="assets/demos/gem-demo-03.png"><img src="assets/demos/gem-demo-03.png" alt="Accessibility audit and keyboard navigation options" width="600"></a></td>
  </tr>
  <tr>
    <td><a href="assets/demos/gem-demo-04.png"><img src="assets/demos/gem-demo-04.png" alt="OS Optimization read-only audit with permission controls" width="600"></a></td>
    <td><a href="assets/demos/gem-demo-05.png"><img src="assets/demos/gem-demo-05.png" alt="Debug diagnostics with pass and review findings" width="600"></a></td>
    <td><a href="assets/demos/gem-demo-06.png"><img src="assets/demos/gem-demo-06.png" alt="Node details for an investigation artifact" width="600"></a></td>
  </tr>
  <tr>
    <td><a href="assets/demos/gem-demo-07.png"><img src="assets/demos/gem-demo-07.png" alt="Resizable Lab and embedded terminal panes" width="600"></a></td>
    <td><a href="assets/demos/gem-demo-08.png"><img src="assets/demos/gem-demo-08.png" alt="Full-width Lab with radial chart" width="600"></a></td>
    <td><a href="assets/demos/gem-demo-09.png"><img src="assets/demos/gem-demo-09.png" alt="Treemap visualization of investigation nodes" width="600"></a></td>
  </tr>
  <tr>
    <td><a href="assets/demos/gem-demo-10.png"><img src="assets/demos/gem-demo-10.png" alt="Lab tree and embedded AI terminal layout" width="600"></a></td>
    <td><a href="assets/demos/gem-demo-11.png"><img src="assets/demos/gem-demo-11.png" alt="Treemap chart beside the embedded AI terminal" width="600"></a></td>
    <td><a href="assets/demos/gem-demo-12.png"><img src="assets/demos/gem-demo-12.png" alt="Radial chart beside the embedded AI terminal" width="600"></a></td>
  </tr>
  <tr>
    <td><a href="assets/demos/gem-demo-13.png"><img src="assets/demos/gem-demo-13.png" alt="Expanded embedded AI terminal workspace" width="600"></a></td>
    <td><a href="assets/demos/gem-demo-14.png"><img src="assets/demos/gem-demo-14.png" alt="Workspace layout and terminal preferences" width="600"></a></td>
    <td><a href="assets/demos/gem-demo-15.png"><img src="assets/demos/gem-demo-15.png" alt="Dragging a folder into the embedded AI terminal" width="600"></a></td>
  </tr>
  <tr>
    <td><a href="assets/demos/gem-demo-16.png"><img src="assets/demos/gem-demo-16.png" alt="Investigation review statuses and flagged follow-up" width="600"></a></td>
    <td><a href="assets/demos/gem-demo-17.png"><img src="assets/demos/gem-demo-17.png" alt="Reviewed status filter for Lab nodes" width="600"></a></td>
    <td><a href="assets/demos/gem-demo-18.png"><img src="assets/demos/gem-demo-18.png" alt="Status selection menu for Lab review" width="600"></a></td>
  </tr>
  <tr>
    <td><a href="assets/demos/gem-demo-19.png"><img src="assets/demos/gem-demo-19.png" alt="Teal accent applied to the desktop workbench" width="600"></a></td>
    <td><a href="assets/demos/gem-demo-20.png"><img src="assets/demos/gem-demo-20.png" alt="Teal OS accent color in GEM" width="600"></a></td>
    <td><a href="assets/demos/gem-demo-21.png"><img src="assets/demos/gem-demo-21.png" alt="Green OS accent color in GEM" width="600"></a></td>
  </tr>
  <tr>
    <td><a href="assets/demos/gem-demo-22.png"><img src="assets/demos/gem-demo-22.png" alt="Orange OS accent color in GEM" width="600"></a></td>
    <td><a href="assets/demos/gem-demo-23.png"><img src="assets/demos/gem-demo-23.png" alt="Red OS accent color in GEM" width="600"></a></td>
    <td><a href="assets/demos/gem-demo-24.png"><img src="assets/demos/gem-demo-24.png" alt="Purple OS accent color in GEM" width="600"></a></td>
  </tr>
</table>

</details>

<details>
<summary>Code Standards</summary>

**[NIST SP 800-218](https://csrc.nist.gov/pubs/sp/800/218/final)**

This defines how software should be built, organized around four practice areas: preparing the development environment, protecting the codebase from unauthorized changes, writing software with security built into every layer, and responding when vulnerabilities surface after release.

What this means for Ablation in practice is a mandatory ten-section security audit on every module before it touches the repository. The audit covers input validation, memory handling, integer safety, error handling, concurrency, dependency security, injection prevention, secrets handling, logging, and residual risks. No module is committed without passing it.

Taint trackers, which are the modules that matter most if they get something wrong, carry an additional requirement: 85% statement coverage enforced by a hard gate in the test suite, verified against byte-exact synthetic instruction sequences that test ABI register behavior, not just whether the code runs without crashing. Dependencies are pinned with exact hashes and scanned weekly for known CVEs.

**[CISA Secure by Design](https://www.cisa.gov/securebydesign)**

CISA asks software manufacturers to commit to three things: take ownership of the security outcomes of the people who rely on the software, be transparent about its limitations, and treat security as a requirement rather than a recommendation.

For a RE framework, taking ownership of security outcomes has a specific meaning. A taint tracker that misses a vulnerability does not just produce a wrong answer. It produces a result someone may act on as evidence the binary is clean. That is why a false negative in any Ablation taint tracker is classified as a CRITICAL defect.

Every tracker ships with a documented known-anomalies file describing the exact conditions under which it can produce false negatives, so a researcher knows when to apply manual verification on top of the automated result. The precommit gate is not advisory. No code enters the repository without passing it.

**[MIL-HDBK-115C](https://www.nsa.gov)**

The US Department of Defense handbook for reverse engineering methodology defines four phases:

* **Phase 1:** Every engagement starts with a session file recording the target description, artifact hash, tool selection, and documentation plan before any analysis runs. The rule that semantic search runs before manual disassembly maps to the following phase.
* **Phase 2:** Requires characterizing a binary at the function level before doing detailed trace work. The `DynamicSandbox` covers the following.
* **Phase 3:** The structured retrospective written at the close of every completed project maps to the final phase.
* **Phase 4:** The standards document tracks 29 specific requirements drawn from all three frameworks. All 29 are met.

</details>

<details>
<summary>Responsible Use & Contact</summary>

**Responsible Use:** Ablation is built for authorized security research. Use it only against systems you own or have explicit written permission to test. Running it against systems without authorization violates computer fraud laws in most jurisdictions. The author is not responsible for misuse.

**Contact:** Feel free to contact me if you have any questions, ideas, complaints, or bugs:
* 📧 ablation@nuclide-research.com
* 𝕏 [@showxlate](https://x.com/showxlate)

</details>
