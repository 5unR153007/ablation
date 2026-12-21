# Changelog

---

## v3.8.0 (Session 125 Tool Gap Closures: Instruction-Decoded ARM32 OABI 16B PLTs, ARM32 Profiler + AIX XCOFF32/64 Native Load/Decompile/Scan, RPM Hardlink Streaming + tar.gz .ipk, PalmOS 68k .prc Dispatch, m88k SHT_SYMTAB + DEC Alpha .lita/+8, WinCE 4-ISA Thunk Parity + IRIX WA Strings, and Scanner Boundary + movsxd FP Fixes)

**Seven IBM-RE Session 124 Byte-Verified Engine Bug & Parser Gap Closures.**

- **Gap #1 (`analyzers/binary_context.py`, `analyzers/window_analyzer.py`, `analyzers/arm32_reg_annotator.py`, `analyzers/xref_graph.py`):** Added shared instruction-level `extract_arm32_plt()` decoding both ARM32 OABI 16-byte stubs (`ldr ip, [pc, #4]; add ip, pc, ip; ldr pc, [ip]; .word disp` -> `got_va = stub_va + 12 + disp`) and EABI 12-byte stubs against `.rel.plt` GOT slots. Fixed **`506/506`** ARM32 OABI PLTs (`BC==WA`) across all 4 `DB2-Everyplace` binaries (`libisyncore.so` `196==196`, `0x4764` `srand -> secFunc`, `4,711/4,711 = 100.0%` named calls) and eliminated the `0xc5bc` false-positive `WeakPRNG` alert.
- **Gap #2 (`analyzers/arm32_reg_annotator.py`, `analyzers/binary_context.py`, `analyzers/xcoff32_decompiler.py`, `modules/_disasm_helper.py`):** Added `_arg_regs` to `ARM32RegAnnotator` (restoring `FuncProfiler` on ARM32); routed XCOFF32/64 natively before LIEF in `BinaryContext._build()` with `0` stale warnings in `load_or_build()`; fixed `Xcoff32Decompiler.from_context()` big-endian `>H -> >I` `s_flags` unpack (+ XCOFF64 + cached-context `xcoff_parser` fallback -> `HelpOn@0x28408` `557` chars Pseudo-C `fresh == cached`); upgraded `modules/_disasm_helper.py` with ELF/XCOFF32/XCOFF64/PE section VA-to-file-offset mapping (`32` insns on both AIX32 and AIX64).
- **Gap #3 (`parsers/pkg_archives.py`):** Added deferred `(ino, devmajor, devminor)` SVR4 `cpio newc` hardlink tracking + raised default `max_stream_bytes` to `4 GiB` in `extract_rpm_member()` (streaming `powerpc64le-linux-gnu-as` `0 B -> 7,986,864 B` ELF, `103==103` PLTs, `14,450` edges from `634 MB` `.zstd` AT17 RPM), and added outer `tar.gz` OpenEmbedded/Zaurus `.ipk` support in `is_deb`/`parse_deb`/`extract_deb` (`db2e-libs_8.2.0.0_arm_enu.ipk` `21` members).
- **Gap #4 (`analyzers/binary_context.py`, `analyzers/window_analyzer.py`):** Wired `is_palmos_prc()` into `_build_palmos_prc()` and `_load_palmos_prc()` (`db2e_palmos_QBE.prc` `x86_64/0 -> m68k`, `3` code exports, `7` `func_starts`, `4` edges, `266==266` exact `BC==WA` strings).
- **Gap #5 (`core/coff_m88k_parser.py`, `core/elf_m88k_parser.py`, `alpha/ecoff.py`, `analyzers/binary_context.py`, `analyzers/window_analyzer.py`):** Parsed `SHT_SYMTAB` symbols in `m88k` ELF32-BE (`dx314_aviion_tutor` `0 -> 7,524` exports, **`0.0% -> 97.02%`** `20,415/21,041` named calls) and added static `.lita` GP literal table fallback + local PDR indexing + `+8` GP-prologue skip target resolution in DEC Alpha ECOFF (`dx314_alphax_tutor` **`5,143 -> 26,102` edges `5.08x`**, **`0.0% -> 80.06%`** `20,897/26,102` named calls).
- **Gap #6 (`analyzers/binary_context.py`, `analyzers/window_analyzer.py`):** Added shared `_alias_pe_iat_thunks()` for SH-3 (`0xD0XX/0x6002/0x402B`), x86 (`FF 25`), x86_64, ARM32, and MIPS32 (`db2e_wince_sh3_Qbe.exe` **`1.8% -> 67.63%`** `143==143` PLT, live **`LOCAL_COMMIT CRYPTO_AUTH`** `D_K=0.001118`; `db2e_wince_x86_Qbe.exe` **`4.8% -> 67.35%`** `148==148` PLT), and replaced `_load_mips()` NUL-split loop with `_extract_strings_into()` (`dx314_sgi_builder` `WA` strings **`1,883 -> 3,004 == 3,004`**).
- **Gap #7 (`modules/_disasm_helper.py`, `analyzers/format_string_scanner.py`, `analyzers/heap_vuln_scanner.py`):** Clipped per-function disassembly windows to `next_func_start` (`0` cross-function spillover dupes on `SignedLengthArgScanner` & `FormatStringScanner`) and suppressed bounded 32-to-64 widened `movsxd` + small-shift false positives in `HeapVulnScanner` (`at17_x86_64_ppc64le_strings@0x40415d` `1 -> 0`).
- Verified with `tests/test_session125_tool_gaps.py` (`12/12` passed; **`170 passed, 0 failed, 3 skipped`** across 19 suites), dual-pass deterministic proof (`DIFF_RC=0`, `STDERR_BYTES=0+0`, `input.sha256` `15/15 OK`, `results.sha256` `5/5 OK`, `30/30` `7/7` engines across 9 CPU ISAs, **`-88.60%`** Book #6 SCC worklist cut `11,137 -> 1,270` = `8.77x`, Merkle `e337a35f...`), 10-slide validated PPTX deck, and live 0-cloud-token verification (`8/8` triages across 8 upgraded ISAs via `Qwen4-35B-A3B` + `ministral-3:8b`, `3/8` cross-family agreement incl. WinCE SH-3 `LOCAL_COMMIT CRYPTO_AUTH`, `+18,979` tokens saved, persistent ledger **`234 -> 242`** runs / **`110`** local settlements / **`398,501`** cumulative baseline tokens saved at `$0` cloud, `8/8` exact Book #6 `idom` parity `1.29x` mean / `1.94x` peak, `SHA384SUMS.live OK`, Live Merkle `8677fb95...`).

## v3.7.0 (Session 123 Tool Gap Closures: Incremental Zstd RPM Streaming >2.15 GiB, IBM POWER10 ISA 3.1 -mpcrel ELFv2 PLTs, Pure-Stdlib EM_AMDGPU=224 HSACO Loader, PPC476 Book-E Scheduled r30 + WA PT_LOAD Strings, and PA-RISC 2.0 22-Bit b,l + bve & SPARC ET_REL WA PLTs)

**Five IBM-RE Session 122 Multi-ISA & GPU Field Tool Gap Closures.**

- **Gap #1 (`parsers/pkg_archives.py`):** Replaced single-shot `decompress_zstd(payload)` inside `extract_rpm_member()` with true incremental chunked Zstd streaming using Python 3.14 stdlib `compression.zstd.ZstdDecompressor()` (draining `while not dec.needs_input and not dec.eof:` with `max_length=step`, plus `zstandard.ZstdDecompressor().stream_reader()` fallback). `AdvanceToolchain/advance-toolchain-at17.0-cross-ppc64le-17.0-3.x86_64.rpm` (`634,442,257 B` `.zstd` RPM, `4,381` files, **`2.64 GB`** unpacked; previously `PkgArchiveError: Zstandard output exceeds max_bytes`) now streams `./opt/at17.0/bin/powerpc64le-linux-gnu-addr2line` (**`5,831,728 B` valid `x86_64` ELF**) at bounded memory -> **`96==96` `BC==WA` PLTs**, **`4,501==4,501` strings**, **`7,427/9,867` (`75.27%`) named calls**, `bfd_elf_link_add_symbols` **`-88.18%`** Book #6 SCC cut.
- **Gap #2 (`analyzers/binary_context.py`, `analyzers/window_analyzer.py`):** Added IBM POWER10 ISA 3.1 16-byte PC-relative prefixed ELFv2 PLT stub matching (`pld r12, disp34@pcrel; mtctr r12; bctr`, words `0x0410xxxx 0xE580xxxx 0x7D8903A6 0x4E800420`, `disp34 = (sign_ext18(w0 & 0x3FFFF) << 16) | (w1 & 0xFFFF)`, `slot = stub_va + disp34`) in both `BinaryContext._extract_plt_ppc64le()` and `WindowAnalyzer._build_plt_ppc64le_elfv2()` prior to `r2`/`.got` checks (guarding `.glink` fallback with `if not self.plt`). `at17_p10_libssl.so.3` jumped **`2 -> 496` exact `BC==WA` PLTs** (`7,128/9,629 = 74.03%` named calls; `SSL_trace` `19` live anchors); `at17_p10_libz.so.1.3` jumped **`2 -> 48` exact `BC==WA` PLTs** (`211/358 = 58.94%` named).
- **Gap #3 (`analyzers/amdgpu_elf.py`, `analyzers/binary_context.py`, `analyzers/window_analyzer.py`):** Built pure-stdlib `EM_AMDGPU` (`224`) GPU Code Object (`HSACO`) ELF64 loader (`is_amdgpu_elf()`, `parse_amdgpu_elf()`, `EF_AMDGPU_MACH_NAMES` `gfx600`..`gfx1201`) dispatched before LIEF in both `BinaryContext` and `WindowAnalyzer`, decoding `e_flags`, `.note` `NT_AMDGPU_METADATA` (type 32 MessagePack via `rocm_kpack._decode_msgpack`), `.symtab`/`.dynsym` kernels & `.kd` descriptors, and ASCII strings with zero LIEF stderr. `rocm_fft_gfx90a_hsaco.elf` jumped `arch='unknown' -> 'amdgpu'` (`gpu_arch=gfx90a`, `17` sections, **`12` kernels**, **`49` exports**, **`38==38` `BC==WA` strings**, `amdhsa.{kernels,target,version}` metadata, **`stderr 76 B -> 0 B`**).
- **Gap #4 (`analyzers/binary_context.py`, `analyzers/window_analyzer.py`):** Widened GCC `-O2` scheduled PPC32 `mflr r30` lookahead to `1..12` instructions (`+4..+48` bytes) in both `_extract_plt_ppc32be()` and `_build_plt_ppc32_bss()`, and added a readable `PT_LOAD` string fallback to `WindowAnalyzer._build_strings()`. `ppc476_libgcc_s.so` jumped **`0 -> 75` exact `BC==WA` PLTs** and **`WA_STR 0 -> 884` (`884==884` exact)** (`__divtc3` `-87.58%` Book #6 SCC cut); `ppc476_libcrypt.so` jumped **`0 -> 11` exact `BC==WA` PLTs** (`17==17` strings).
- **Gap #5 (`hpux/pa_risc_opcodes.py`, `hpux/pa_risc.py`, `analyzers/binary_context.py`, `analyzers/window_analyzer.py`):** Added PA-RISC 2.0 22-bit wide `b,l` (`subop=5`, `0xE800A000`, `clnX`, `link_register=2`) and `bve` (`0xE800D000` return / `0xE800F000` indirect call), filtered intra-function `b,l ...,%r0` gotos while preserving all `is_true_call` edges and named cross-function tail-calls in `BinaryContext._build_som()`, and mirrored SPARC `ET_REL` `.rela.text` synthetic external PLTs in `WindowAnalyzer._build_plt_sparc()`. `cq_hp11_pa_libratlldap.sl` decoded **`6,850/6,850` named 22-bit `b,l` calls + `1,295` `bve` returns** and dropped `1,995` bogus gotos, surging **`61.37% (4,232/6,896) -> 99.99% (7,132/7,133)` named calls** (live cross-family `NET_IPC_RPC == NET_IPC_RPC` on `ldap_url_search_direct`, `D_K=0.02317`); `tm_sol_sparc_etrel_0_ca_coupler.2.o` & `1_tmca_trace.2.o` jumped `WA_PLT` **`0 -> 19` (`19==19`)** and **`0 -> 3` (`3==3`)**.
- Verified with `tests/test_session123_tool_gaps.py` (`9/9` passed; **`154 passed, 0 failed`** across 16 cross-session suites), isolated dual-pass deterministic proof (`DIFF_RC=0`, `STDERR_BYTES=0+0`, `input.sha256` `9/9 OK`, `results.sha256` `5/5 OK`, `10/10` `7/7` engines across 5 unlocked CPU ISAs + AMD `gfx90a`, **`-80.96%`** Book #6 SCC worklist cut `1,791 -> 341` = `5.25x`, Merkle `4985140c...`), 10-slide validated PPTX proof deck (`meta_validate_pptx_deck` `passed=true`), and live 0-cloud-token verification (`6/6` triages across 5 newly unlocked ISAs via `Qwen4-35B-A3B` + `ministral-3:8b`, `+7,211` baseline tokens saved, `6/6` exact 5-ISA Book #6 `idom` parity peak `1.10x`, `SHA384SUMS.live OK`, Live Merkle `18ef23eb...`, persistent ledger **`218 -> 224`** runs / **`108`** local settlements / **`358,364`** cumulative baseline tokens saved at `$0` cloud cost).

## v3.6.0 (Session 121 Tool Gap Closures: ROCm 7.14.0 ppc64le ELFv2 5-Insn PLTs, PPC32 Secure-PLT PIC r30 Call Graphs, Non-PIC i386 DT_TEXTREL, Pure-Stdlib ROCm KPAK v1 + HP-UX IA-64 Import Veneers, and Streaming Large-RPM Extraction)

**Five IBM-RE Session 120 Multi-ISA Field Tool Gap Closures.**

- **Gap #1 (`analyzers/window_analyzer.py`):** Upgraded `WindowAnalyzer._build_plt_ppc64le_elfv2()` to recognize 5-instruction medium/large-TOC ELFv2 PLT stubs (`std r2, 0x18(r1); addis r12, r2, HI; ld r12, LO(r12); mtctr r12; bctr`) alongside 4-instruction small-TOC stubs and scan `.init` as well as `.text` (capturing `__gmon_start__`). On modern AMD `ROCm 7.14.0` `ppc64le`: `all_gather_perf` jumped WA PLT **`0 -> 158` (`BC == WA`)**, `libhiprtc.so` **`0 -> 175` (`BC == WA`)**, `libhsa_runtime64.so` **`0 -> 344` (`BC == WA`)** -> **`677/677` (`100%`) exact parity** (`libhiprtc.so::0xf6680` restored live triage anchors & hit `MEMORY_MGR == MEMORY_MGR` cross-family agreement at `D_K=0.001702`).
- **Gap #2 (`analyzers/binary_context.py`, `analyzers/window_analyzer.py`):** Upgraded `_extract_plt_ppc32be()` and `_build_plt_ppc32_bss()` to scan `.text` Secure-PLT stubs first (resolving both non-PIC `lis+lwz` and PIC `-fPIC` `lwz r11, disp(r30); mtctr r11; bctr` stubs via per-caller `mflr r30; addis r30, r30, HI; addi r30, r30, LO` tracking), falling back to BSS-PLT `.plt` slots only when zero `.text` stubs exist. `loadl_ppc32_liblljni.so` jumped **`1 -> 1,519` edges (`100.0%` named, `121 == 121` PLT)**; `xcat_ppc32_libxcatcim.so` jumped **`6 -> 5,403` edges (`99.96%` named, `181 == 181` PLT; live `NET_IPC_RPC == NET_IPC_RPC` on `CimomHTTP::prepRequest`)**; `xcat_ppc32_xCAT_cim_client` eliminated PLT double-counting **`176/88 -> 88 == 88` exact parity** (`1,632` `100%` named edges).
- **Gap #3 (`analyzers/binary_context.py`):** Enabled raw 8-byte `.rel.text` `R_386_PC32`/`PLT32` relocation call-graph resolution on non-PIC Linux `x86_32` `ET_DYN` `DT_TEXTREL` shared libraries inside `_build_call_graph()` / `_build_call_graph_et_rel(..., is_et_rel=False)` (honoring absolute `ET_DYN` `sym.value` + merging direct `0xE8` calls). `ViaVoice-SDK`: `vv_i386_audfile.so` jumped **`3 -> 410` edges (`100.0%` named, `-89.95%` Book #6 wl cut)**; `vv_i386_libvtbnfc31.so` jumped **`3 -> 2,437` edges (`100.0%` named, `-91.02%` Book #6 wl cut, live `FILE_IO == FILE_IO` at `D_K=0.002735`, `1.17x` dom)** -> **`474.5x` combined lift**.
- **Gap #4 (`parsers/rocm_kpack.py`, `analyzers/insn_ia64.py`, `parsers/pkg_archives.py`, `cli.py`):** Built pure-stdlib `rocm_kpack.py` (`is_rocm_kpack()`, `parse_rocm_kpack()`, `extract_kpack_frame()`, `ablation pkg kpack-info`) decoding AMD ROCm 7.x `KPAK` v1 (`4b50414b`) MessagePack TOCs and bounded Zstd `hsaco` frames (`rccl_gfx90a.kpack`: **`15` frames / `15` `gfx90a` `hsaco` entries / `193,426,344 B` unpacked**; frame `[2]` extracted to **`5,144/5,144 B` valid `EM_AMDGPU` `e_machine=224` ELF**). Added pure-stdlib `DT_PLTGOT` (`gp`) parsing and 32-byte `.text` HP-UX IA-64 import veneer aliasing (`addl r15 = imm22, gp; ... br b6`) to `parse_ia64_elf()`: `cc_hp11_ia64_libatriasquidcore.so` jumped **`15.6% -> 100.0%` (`16,208/16,208` named)**, `libatriadbrpc.so` **`57.9% -> 100.0%` (`4,179/4,179`)**, `libatriafxds.so` **`59.6% -> 100.0%` (`4,472/4,472`)** -> **`24,859/24,859` (`100.0%`) named**!
- **Gap #5 (`parsers/pkg_archives.py`, `cli.py`):** Added RPM `STRING_ARRAY` (`ttype=8`) & `INT64` (`ttype=5`) header tag decoding, `RpmHeaderFile`, `parse_rpm_header_only()` (`0` payload decompression), streaming `extract_rpm_member()` (incremental `newc` cpio over chunked `xz`/`gzip`/`bz2`/`zstd`), and `ablation pkg rpm-stream-extract`. `PPC476-Toolchain/ppc476-tools-cross-1.0-1.1.i686.rpm` (`105 MB` `.xz` -> `498.1 MB` unpacked; previously `PkgArchiveError`) indexed **`6,032` header files at `0` payload decompression** and streamed `/opt/ppc476-tools/bin/powerpc-linux-gnuppc476-elfedit` (**`62,908 B` valid ELF**) in `0.27s`.
- Verified with `tests/test_session121_tool_gaps.py` (`8/8` passed; **`121 passed, 0 failed`** across 14 cross-session suites), isolated dual-pass deterministic proof (`DIFF_RC=0`, `STDERR_BYTES=0+0`, `input.sha256` `13/13 OK`, `results.sha256` `5/5 OK`, `9/10` `7/7` engines across 4 unlocked ISAs, **`-84.92%`** Book #6 SCC worklist cut `1,320 -> 199` = `6.63x`, Merkle `b8f4fe96...`), 10-slide validated PPTX proof deck, and live 0-cloud-token verification (`6/6` triages across 4 newly unlocked ISAs via `Qwen4-35B-A3B` + `ministral-3:8b`, `3/6` cross-family agreement, `6/6` exact Book #6 `idom` parity peak `1.17x`, `SHA384SUMS.live OK`, persistent ledger **`204 -> 210`** runs / **`107`** local settlements / **`334,678`** cumulative baseline tokens saved at `$0` cloud cost).

## v3.5.0 (Session 119 Tool Gap Closures: 31-bit S/390 Literal-Pool Calls, PPC32/IA-64 ET_REL & SPARC DT_TEXTREL Relocations, OS/2 LX EXEPACK2 + PKZIP Method-1 Unshrink, and VxWorks m68040 / WinCE SH-3 / QNX4 OMF RTOS Objects)

**Five IBM-RE Session 118 Multi-ISA Field Tool Gap Closures.**

- **Gap #1 (`analyzers/binary_context.py`, `analyzers/window_analyzer.py`):** Added 31-bit ESA/390 `stm` prologue discovery and a `bras %r13` inline literal-pool register tracker (`l`/`la`/`ar`/`lr` -> `basr %r14`/`bas %r14`) to `BinaryContext._build_call_graph_s390()`, and upgraded `WindowAnalyzer._build_plt_s390()` to parse ELF32-BE 12-byte `.rela.plt` entries and 32-byte `.plt` stubs. On `EdgeServer-LB-7.0` 31-bit Linux `s390`: `libCMNExecutorInterface.so` jumped WA PLT **`0 -> 70` (`BC == WA`)** and edges **`0 -> 1,221` (`89.52%` named)**; `libCMNsnmpDPIinterface.so` jumped WA PLT **`0 -> 42`**, funcs `85 -> 125`, edges **`0 -> 99` (`100.0%` named)**; `libuexc.so` jumped WA PLT **`0 -> 33`**, funcs **`7 -> 344`**, edges **`0 -> 2,536`**.
- **Gap #2 (`analyzers/binary_context.py`, `analyzers/insn_ia64.py`):** Extended `_build_call_graph_ppc()` to resolve PowerPC32 `ET_REL` `.rela.text` `R_PPC_REL24`/`PLTREL24`/`LOCAL24PC` relocations into internal `.text` symbols and synthetic external kernel/RTOS PLTs (`0xFE000000+`), and extended `parse_ia64_elf()` to resolve IA-64 `ET_REL` `.rela.text` `R_IA64_PCREL21B` (`121`)/`PCREL60B` (`126`) bundle call slots. `bg_gpfs_mmfs26` jumped **`0 -> 8,569` (`100.0%` named)** & **`0 -> 192` ext PLTs** (live `LOCAL_COMMIT MEMORY_MGR`, `32` anchors); `bg_gpfs_mmfslinux` **`0 -> 995` (`100.0%`)** & **`0 -> 121` PLTs**; `rosert_chorus_ppc603_awz.o` **`0 -> 138` (`100.0%`, exact match to SPARC & i386)** & **`0 -> 11` PLTs**; `elb_ia64_ibmlb_kmod` **`0.0% -> 100.0%` (`3,483/3,483` named)** & **`0 -> 35` PLTs** (live `LOCAL_COMMIT MEMORY_MGR`, `65` anchors).
- **Gap #3 (`analyzers/binary_context.py`):** Enabled `.rela.text` `R_SPARC_WPLT30`/`WDISP30` resolution and placeholder `call .+0` filtering on non-PIC `ET_DYN` `DT_TEXTREL` shared libraries inside `_build_call_graph_sparc()`. `elb_sparc_libCMNExecutorInterface.so` jumped PLT **`3 -> 52`**, named edges **`0.2% -> 89.46%` (`1,095/1,224`)**, starts cleaned **`1,255 -> 163`** (`1.18x` dom); `elb_sparc_libCMNsnmpDPIinterface.so` jumped PLT **`3 -> 42`**, named **`0.4% -> 77.90%` (`585/751`)**, starts **`724 -> 142`**.
- **Gap #4 (`os2/lx.py`, `analyzers/binary_context.py`, `analyzers/window_analyzer.py`, `parsers/pkg_archives.py`):** Implemented pure-stdlib OS/2 LX `EXEPACK2` (`page_flags == 5`) and `ITERDATA1` (`page_flags == 1`) decompression (`decompress_exepack2_page()`, `decompress_iterdata1_page()`, `reconstruct_lx_object_bytes()`) + `OBJALIAS16` `x86_16` `enter` prologue recovery, AND pure-stdlib PKZIP Method-1 `Shrink` (`unshrink_pkzip()`, dynamic 9..13-bit LZW + partial leaf clearing) wired into `parse_zip_archive()`/`read_zip_member_bytes()`. `OS2-CM2`: `CMCONFIG.DLL` strings **`1 -> 8,479` (`BC == WA`)**, funcs **`9 -> 1,034`**, edges `11,037 -> 12,574` (`1.67x` dom, live `LOCAL_COMMIT CRYPTO_AUTH` `D_K=1.9e-7`); `CMINST.DLL` strings **`0 -> 3,458`**, funcs `16 -> 476`; `FMTTRACE.EXE` strings **`0 -> 5,854`**, funcs `1 -> 693`; `CMSETUP.EXE` strings **`1,027 -> 3,946`**, funcs `2 -> 289`; `b05.zip::CMLIB/SYSLEVEL.AFA` **`NotImplementedError -> CRC-32 OK (165/165 B)`**.
- **Gap #5 (`analyzers/rtos_objects.py`, `analyzers/binary_context.py`, `analyzers/window_analyzer.py`, `zoe_stem/re_pipeline.py`, `parsers/pkg_archives.py`, `cli.py`):** Built pure-stdlib `rtos_objects.py` decoding BSD/VxWorks `m68k` `OMAGIC`/`NMAGIC`/`ZMAGIC` `a.out`, Microsoft/Hitachi COFF `.OBJ` (`SH-3`/`SH-4`/`ARM`/`MIPS`), and QNX4/Watcom `0xF0` OMF `.lib` + `ablation pkg omf-info`, wired into `BinaryContext`, `WindowAnalyzer` (Capstone `CS_ARCH_M68K | CS_MODE_M68K_040`), and `_classify_cfg_insn()`. `rosert_vxworks_m68040_awz.o` jumped **`x86_64/0 -> m68k / 55 funcs / 11 PLTs (BC == WA) / 97 edges (100% named) / 124 strings (BC == WA)`** (`95.65%` MinCut prune); `rosert_wince_sh3_awn.OBJ` jumped **`x86_64/0 -> sh3 / 18 funcs / 11 PLTs (BC == WA) / 12 edges (100% named) / 54 strings (BC == WA)`** (`94.57%` MinCut prune); `rosert_qnx4_libObjecTime.lib` parsed **`632` OMF modules / `776` publics / `3,192` externals / `96,290` code bytes**.
- Verified with `tests/test_session119_tool_gaps.py` (`8/8` passed; **`116 passed, 0 failed`** across 13 cross-session suites), isolated dual-pass deterministic proof (`DIFF_RC=0`, `STDERR_BYTES=0+0`, `input.sha256` `20/20 OK`, `results.sha256` `5/5 OK`, `12/12` `7/7` engines across 7 ISAs, **`-80.62%`** Book #6 SCC worklist cut `2,776 -> 538` = `5.16x`, Merkle `0e72d7f6...`), 10-slide validated PPTX proof deck, and live 0-cloud-token verification (`6/6` triages across 6 newly unlocked ISAs via `Qwen4-35B-A3B` + `ministral-3:8b`, **`3/6` `LOCAL_COMMIT`**, `6/6` exact Book #6 `idom` parity `1.05x` mean / `1.67x` peak, `SHA384SUMS.live OK`, persistent ledger **`190 -> 196`** runs / **`105`** local settlements / **`306,457`** cumulative baseline tokens saved at `0` cloud tokens).

## v3.4.0 (Session 117 Tool Gap Closures: Solaris SPARC ET_REL Call Graphs, MSVC -Oy FPO Win32 PE32 & FF 15 IAT Calls, OS/2 LX PLT/Fixup Edges, and Win16 NE Relocation PLTs)

**Four IBM-RE Session 116 Multi-ISA Field Tool Gap Closures.**

- **Gap #1 (`analyzers/binary_context.py`):** Extended `BinaryContext._build_call_graph_sparc()` to detect unlinked `ET_REL` objects, resolve `.rela.text` `R_SPARC_WPLT30` (`type 18`) and `R_SPARC_WDISP30` (`type 7`) relocations on `CALL` words (`(word >> 30) == 1`) into internal `.text` targets and deterministic synthetic external PLTs (`0xFE000000+`/`0xFFFFFFFE00000000+`), and filter unrelocated `call .+0` placeholders. `Rational-Apex` `lib1.a::xlib.2.o` jumped **`0 -> 713` (`100.00%`) named SPARC call edges** and **`0 -> 216` external PLTs** (`XRotateWindowProperties`, `XListPixmapFormats`, `XFree`, `XGetWindowProperty`, `memcpy`), cleaning noisy `func_starts` `1,045 -> 332` exact exports (`_R_getwindowproperty` `-90.50%` Book #6 wl cut & `2.07x` dom speedup).
- **Gap #2 (`analyzers/binary_context.py`):** Added vectorized validated `0xE8 rel32` direct call-target discovery to `_extract_func_starts_pe()` (recovering stripped MSVC `-Oy` frame-pointer-omitted functions lacking `55 8b ec`) and vectorized indirect `FF 15 <iat_va>` / `FF 25 <iat_va>` Win32 API IAT call attribution (`x86_32` abs32 + `x86_64` RIP-relative) to `_build_call_graph_pe()`. On `OnDemand` stripped FPO clients: `od_pe32_arsadm32.exe` jumped **`16 -> 2,296` funcs (`143.5x`)**, **`20 -> 26,324` edges (`1,316.2x`)**, **`12 -> 3,573` named Win32 API calls** (`2.74x` dom, `-93.61%` wl cut, live `LOCAL_COMMIT`); `od_pe32_arsgui32.exe` jumped **`23 -> 1,991` funcs**, **`23 -> 14,866` edges (`646.3x`)**, **`3 -> 3,658` named**; `od_pe32_arspdf.dll` jumped **`591 -> 3,475` funcs**, **`2,236 -> 19,047` edges** (`-95.56%` wl cut).
- **Gap #3 (`analyzers/binary_context.py`, `analyzers/window_analyzer.py`):** Added executable-page fixup-to-function call-graph attribution using `Os2ExportIndex(include_system_tables=True)` in `_build_os2_lx()` and mirrored deterministic `0x7F000000+` PLT slots in `WindowAnalyzer._load_os2_lx()`. `od_lx_arsgui.exe` jumped `WindowAnalyzer` PLT **`0 -> 234` (`BC == WA` exact parity)** and named OS/2 API edges **`0 -> 4,656`** (`PMWIN.WinWindowFromID`, `PMWIN.WinOpenClipbrd`, `PMGPI.GpiBitBlt`, `DOSCALLS.*`), unlocking the exact OS/2 clipboard counterpart to Win32 `arsadm32`/`arsgui32`.
- **Gap #4 (`analyzers/binary_context.py`, `analyzers/window_analyzer.py`):** Fixed the dead-code `rel.target_type` integer-vs-string & `segment`/`target_word1` bug in `_build_os2_ne()`, added `INTERNALREF` `FAR_ADDR32` cross-segment call edges, and mirrored deterministic `0x7F000000+` NE import PLTs in `WindowAnalyzer._load_os2_ne()`. Win16 `NE` `od_ne_arsgui.exe` jumped PLT **`0/0 -> 451/451` (`BC == WA` exact parity)** and named Win16 API edges **`0 -> 1,008` (`65.50%` named)** (`USER.*`, `GDI.*`, `KERNEL.*`, `FLDFLTC.DOCGETPAGETABLE`, `FLDFLTC.FLTGETDOC`, `FLDFLTC.FLTOPEN`; `1.38x` dom speedup).
- Verified with `tests/test_session117_tool_gaps.py` (`7/7` passed; **`100 passed, 0 failed`** across 12 cross-session suites), isolated dual-pass deterministic proof (`DIFF_RC=0`, `STDERR_BYTES=0+0`, `results.sha256` `5/5 OK`, `12/12` `7/7` engines, **`-91.20%`** Book #6 SCC worklist cut `6,508 -> 573`, Merkle `3242393d...`), and live 0-cloud-token verification (`6/6` triages via `Qwen4-35B-A3B` + `ministral-3:8b`, `4/4` exact Book #6 `idom` parity `1.66x` mean, `SHA384SUMS.live OK`, persistent ledger **`174 -> 180`** runs / **`101`** local settlements / **`272,974`** cumulative baseline tokens saved at `0` cloud tokens).

## v3.3.0 (Session 115 Tool Gap Closures: ELF ET_REL Kernel-Module Call Graphs, i386 PIC PLT Stubs, z/OS AMATERSE/TRSMAIN & SMP/E GIMDTS Decoders, and ELF .data String Parity)

**Four IBM-RE Session 114 Multi-ISA Field Tool Gap Closures.**

- **Gap #1 (`analyzers/binary_context.py`):** Added `BinaryContext._build_call_graph_et_rel()` resolving `.rel.text`/`.rela.text` `PC32`/`PLT32` relocations at `0xE8`/`0xE9` call/tail-call sites on unlinked ELF `ET_REL` object files and kernel modules (mapping internal `.text` symbols to exact VAs and undefined external kernel APIs to deterministic synthetic PLT entries in `self.plt`). `CommServer/cs_i386_Driver.o` (`3.58 MB`, `3,425` funcs) jumped **`1 -> 28,962` call edges (`28,962x`, `100.00%` named)** and **`0 -> 48` external kernel PLTs** (`lis_qprocson`, `snalinux_allocb`, `snalinux_write_lock`, `sixt_start_trace`, etc.), with `nlm_action_sec_sscp_fsm` (`180` callees, `62` anchors) achieving live 0-cloud **`LOCAL_COMMIT CRYPTO_AUTH`** (`D_K=0.00434`).
- **Gap #2 (`analyzers/window_analyzer.py`):** Upgraded `WindowAnalyzer._build_plt_x86_32()` to resolve `got_base` via `DT_PLTGOT` -> `.got.plt` -> `.got`, scan `.plt.sec`/`.plt`/`.plt.got`, accept optional CET `endbr32` (`f3 0f 1e fb`), and decode both non-PIC `ff 25 <abs32>` and PIC `ET_DYN` `ff a3 <disp32>` (`jmp dword ptr [ebx + disp32]`). `DOORS/doors_linux_libcrypto.so` jumped **`0 -> 78` `WindowAnalyzer` PLTs (`78 == 78` exact key parity with `BinaryContext`)**, with `C97C_RSA_PKCS1_SSLeay` and `C97C_EVP_EncryptUpdate` both hitting live **`LOCAL_COMMIT CRYPTO_AUTH`** (`D_K <= 7.21e-05`).
- **Gap #3 (`ibm_zos/terse.py`, `ibm_zos/smpe.py`, `ibm_zos/cli.py`, `ibm_zos/__init__.py`, `cli.py`):** Built pure-stdlib IBM `AMATERSE`/`TRSMAIN` (`.TRS`) parser & decompressor supporting all 5 header formats (`0x01` Native `8969A5`, `0x02`/`0x07` 12-bit Miller-Wegman `PACK`, `0x05`/`0x09` 4096-node LRU tree `SPACK`) with strict fail-closed validation and CLI `ablation ibm-zos terse-info` / `terse-extract` (`ContentManager/PACKRM41.TRS` decoded `PACK_PDS` `LRECL=1024`, `BLKSIZE=6144`, `262,144 B` preview, `'4.10   1/05/07 16:26:58'`). Added pure-stdlib `GIMDTS` (`$$\x00GIMDTS  FORMAT`) F80 binary payload decoding (`is_gimdts_stream()`, `decode_gimdts()`, `smpe-extract --decode-gimdts`) verifying **`43/43` (`100%`) exact byte match** on `ContentManager/H28F832.AK06101` and unlocking **`15/15` CRC-32 verified `.jar` archives (`6,732` entries)** + `1` POSIX `ustar` tar (`ICMSMPL` `7.14 MB`).
- **Gap #4 (`analyzers/binary_context.py`):** Added non-clobbering `.data` string extraction (`setdefault`) to `BinaryContext._extract_strings()`, achieving exact `BinaryContext == WindowAnalyzer` parity across Solaris SPARC `encina_sol_enconsole` (**`7,289 -> 13,866`**, `+6,577`), `cs_i386_Driver.o` (`6,324 -> 6,639`), `encina_sol_libEncina.so` (`5,092 -> 5,154`), and `doors_linux_libcrypto.so` (`3,257 -> 3,288`).
- Verified with `tests/test_session115_tool_gaps.py` (`10/10` passed; **`102 passed, 44 subtests passed, 0 failed`** across combined regression suites), isolated dual-pass deterministic proof (`DIFF_RC=0`, `STDERR_BYTES=0+0`, `results.sha256` `5/5 OK`, `10/10` `7/7` engines, `-80.34%` Book #6 SCC worklist cut `2,492 -> 490`, Merkle `ed631314...`), and live 0-cloud-token verification (`6/6` triages via `Qwen4-35B-A3B` + CPU-budgeted `ministral-3:8b`, `3/6` `LOCAL_COMMIT`, `4/4` exact Book #6 `idom` parity, `SHA384SUMS.live OK`, ledger **`158 -> 164`** runs / **`238,259`** cumulative baseline tokens saved at `0` cloud tokens).

## v3.2.0 (Session 113 Tool Gap Closures: Intel Itanium IA-64 Bundle Decoder, Static PA-RISC SOM, PPC64 BE ELFv1 .opd + Lazy PLT, Pure-Stdlib PKZIP Method 6 Implode & AIX XCOFF32 .debug Guard)

**Five IBM-RE Session 112 Multi-ISA Field Tool Gap Closures.**

- **Gap #1 (`analyzers/insn_ia64.py`, `binary_context.py`, `window_analyzer.py`, `zoe_stem/re_pipeline.py`):** Built pure-stdlib 128-bit Intel Itanium IA-64 (`EM_IA_64=50`) bundle disassembler (`Ia64Decoder`) and ELF32-BE/ELF64 parser (`parse_ia64_elf()`) decoding `.IA_64.unwind`, `.symtab`/`.dynsym`, `.rela.plt`/`.plt`/`.bortext` PLT stubs, `.rodata`/`.data`/`.sdata` strings, and `br.call`/`brl.call` edges without `pyelftools` `SHT_HASH sh_link=0` crashes. Wired into `BinaryContext`, `WindowAnalyzer`, and `_classify_cfg_insn()`. HP-UX 11i IA-64 `perl 5.002` + `5.6.1` jumped `arch='unknown' -> 'ia64'`, PLT **`0 -> 750`**, call edges **`0 -> 18,165`**, with both `Perl_yyparse` and `yyparse` achieving live 0-cloud **`LOCAL_COMMIT PARSER`** (`D_K <= 1.21e-05`).
- **Gap #2 (`hpux/som.py`, `binary_context.py`):** Added static HP-UX PA-RISC 1.0/1.1 SOM support (`$SHLIB_INFO$` absent or empty with non-DL text header -> `dynamic_header["static_linked"]=True`) while retaining full `$UNWIND_START$`, SOM symbols, compilation units, and strict rejection of corrupted dynamic SOM headers. Propagated SOM symbol names into `BinaryContext._build_som()` call edges. `gtar_hp` jumped **`CRASH -> arch='pa-risc'`, `1,528` funcs, `1,453` exports, `9,367` call edges, `758` strings**, and `extract_archive@0xb050` recovered `256` PA-RISC insns / `16` blocks / `7/7` engines.
- **Gap #3 (`binary_context.py`, `window_analyzer.py`):** Added GNU `ld` 7- and 9-instruction PPC64 BE ELFv1 lazy PLT stub matching (`cmpldi r2, 0; bnectr+; b <glink>`), `_ppc64_opd_info()` `.opd` function-descriptor dereferencing into `.text` code VAs in `exports` and `func_starts`, and dedicated `WindowAnalyzer._build_plt_ppc64be_elfv1()`. `ppc64_libcwbodbc.so` jumped funcs **`546 -> 1,176`**, PLT **`0 -> 581` (`BC == WA` exact parity)**, and call edges **`7 -> 7,428` (`1,061.14x`)**; `SQLConnect@0x35a80` achieved `-93.19%` Book #6 worklist cut & **`1.90x`** Book #6 dominator speedup, and `SQLExecDirect` hit live **`LOCAL_COMMIT DATABASE_SQL`** (`D_K=1.7e-07`).
- **Gap #4 (`parsers/pkg_archives.py`, `cli.py`):** Built pure-stdlib PKZIP APPNOTE 5.2 Method 6 (`Implode`/`Explode`) decompressor (`explode_pkzip()`, 4KB/8KB dictionaries, 2/3 Shannon-Fano trees, CRC-32 & byte-ceiling guards), `parse_zip_archive()`, `read_zip_member_bytes()`, `extract_zip_archive()`, and `ablation pkg zip-info` / `zip-extract`. Verified **`10/10`** Method-6 members CRC-32 OK (`39/39` total extracted / `4.61 MB`) on IBM `Java-OS2/javaos2.zip`, unlocking OS/2 LX `install.exe` (`335` funcs, `99` PLT, `817` edges, `505` strings, `1.10x` dom speedup).
- **Gap #5 (`window_analyzer.py`):** Excluded non-loadable XCOFF sections (`.pad`, `.loader`, `.debug`, `.typchk`, `.except`, `.info`, `.ovrflo`, `.dw*`) and overlapping segment-relative `vaddr=0` `.data` sections from overwriting low-VA `.text` in `WindowAnalyzer._load_xcoff()`. `gtar_aix::extract_archive@0x1a0d8` jumped **`2 -> 256` real PPC32 insns** (`mflr r0; stmw r28, -0x10(r1)`), **`1 -> 26` blocks, `0/7 -> 7/7` active engines** (`-85.25%` wl cut, both live models agree on `FILE_IO`).
- Verified with `tests/test_session113_tool_gaps.py` (`9/9` passed; **`88/88`** across combined regression suites), isolated dual-pass deterministic proof (`DIFF_RC=0`, `STDERR_BYTES=0+0`, `results.sha256` `5/5 OK`, `15/15` `7/7` engines, `-87.23%` Book #6 SCC worklist cut, Merkle `db2697a5...`), and live 0-cloud-token verification (`8/8` triages across 5 ISAs via `Qwen4-35B-A3B` + CPU-budgeted `ministral-3:8b`, `3/8` `LOCAL_COMMIT`, `5/5` exact Book #6 `idom` parity, `SHA384SUMS.live OK`, ledger `140 -> 148` runs / **`204,175`** cumulative baseline tokens saved).

## v3.1.0 (Session 111 Tool Gap Closures: Edmonds-Karp & CFG Sink Safety, SVR4/MIPS Strings, Tandem Code 700 SRLs, PPC32 BSS-PLT & SVR4 Datastream)

**Four IBM-RE Session 109 Multi-ISA Field Tool Gap Closures.**

- **Gap #1 (CRITICAL, `cellgemma_re.py`, `re_pipeline.py`):** Fixed `CFGMinCutDominatorEngine.edmonds_karp_min_cut()` infinite loop when `source == sink` via an O(1) degenerate guard (`max_flow=0.0`, `degenerate=True`) plus a positive finite bottleneck guard, and upgraded `build_intra_function_cfg()` to pick the last reachable non-entry call block, exit block, or non-entry block on multi-block CFGs. All **`5/5`** real Session 109 hang triggers (`hpux11_bfcrypt.dll::BN_mod_exp_mont`, `aix5_bfagent::ctime`, `lx86_1400::0x8400327010`, `p_ave_1110::0x8400225ab0`, `dynix_smbd::reply_trans`) now terminate in `< 3 ms` (`3/3` multi-block CFGs recover distinct non-entry sinks, `7/7` active engines).
- **Gap #2 (`binary_context.py`, `window_analyzer.py`):** Expanded ELF string extraction in `BinaryContext._extract_strings()`, `WindowAnalyzer._build_strings()`, and `WindowAnalyzer._load_mips()` to cover SVR4 `.rodata1` / `.data1` and MIPS `.rdata` sections. Total `BinaryContext` strings across the 3 SVR4/MIPS targets jumped **`40 -> 26,847` (`671.17x`)**: Solaris SPARC `dce_sparc_secd` **`3 -> 10,618`**, Sequent DYNIX `smbd` **`21 -> 11,996`** (`137/200` sampled exports with string xrefs), and Siemens SINIX-MIPS `libmqmcs_r.so` **`16 -> 4,233`**.
- **Gap #3 (`tandem/tns.py`, `tandem/__init__.py`, `binary_context.py`, `window_analyzer.py`):** Added pure-stdlib `parse_tnsr_code700_tables()` decoding Tandem NonStop Code 700 MIPS32-BE SRL `.tandem_ginfo` v4 export procedure tables, Pascal import tables, and 16-byte `.entry.vector` MIPS `j` trampolines (with stripped fallback), wired into `parse_tnsr_code700_elf()`, `BinaryContext`, and `WindowAnalyzer`, and broadened `_quiet_lief_scope()` across all ELF extraction passes. `tandem_nsk_MQSRLLIB.elf` (`6.17 MB`, `0` symtab/dynsym) jumped **`0 -> 3,191` funcs, `0 -> 3,079` exports (`3,079/3,079` exact `.entry.vector` match), `0 -> 3,425` PLT (`346` imports + `3,079` entry vectors), `0 -> 43,906` direct `jal` call edges (`99.26%` named), `3 -> 0` warnings**.
- **Gap #4A & #4B (`binary_context.py`, `window_analyzer.py`, `parsers/pkg_archives.py`, `cli.py`):** Added direct `.rela.plt` `R_PPC_JMP_SLOT` (`r_type == 21`) `r_offset` PLT mapping for classic Linux PPC32 BSS-PLT (`SHT_NOBITS` `.plt`) in both `BinaryContext` and `WindowAnalyzer` (`lx86_1400_makeHostidFile.ppc` jumped **`0 -> 5` PLT** with exact `BC == WA` parity and **`2 -> 10` call edges (`100%` named)**), and added pure-stdlib SVR4 `# PaCkAgE DaTaStReAm` (`pkgadd`) parsing & safe extraction (`is_svr4_datastream()`, `parse_svr4_datastream()`, `extract_svr4_datastream()`, `ablation pkg svr4-info` / `svr4-extract`) decoding **`4/4`** real Session 109 archives (`sol9-bfagent`, `SINIX-MIPS`, `NCR-Unix V203`, `Solaris-Intel`: **`2,314`** payload entries, **`205`** ELF members).
- Verified with `tests/test_session111_tool_gaps.py` (`14/14` passed; `42/42` across Session 98/108/110/111 & Tandem suites), isolated dual-pass deterministic proof (`DIFF_RC=0`, `STDERR_BYTES=0+0`, `results.sha256` `5/5 OK`, Merkle `e8fbc60f...`), and live 0-cloud-token verification (`8/8` triages via `Qwen4-35B-A3B` + CPU-budgeted `ministral-3:8b`, `3/8` `LOCAL_COMMIT` across PA-RISC/x86_32/Tandem MIPS32-BE, `5/5` exact Book #6 `idom` parity, `SHA384SUMS.live OK`, ledger `122 -> 130` runs / `170,058` cumulative baseline tokens saved).

## v3.0.0 (Session 110 Multi-Platform Tool Gap Closures: Universal Mach-O, Pure-Stdlib OLE2/MSI, Apple BOMStore/X.509/pbzx, ARM32 Thumb-2 .ARM.exidx/PIE, AArch64 ADRP+ADD & C++ STL Filtering)

**Six Multi-Platform Tool Gap Closures Across Linux ELF, macOS XAR/Mach-O, and Windows MSI/PE.**

- Built pure-stdlib `ablation/analyzers/macho_loader.py` (Fat/Thin Mach-O + `LC_FUNCTION_STARTS` + `LC_CODE_SIGNATURE` + `ablation macho info`), `ablation/parsers/msi_ole2.py` (OLE2/CFBF, MSI tables, Authenticode, fragment-safe embedded CAB extraction, `ablation msi inspect|extract-cab`), upgraded `ablation/parsers/xar.py` (XMLDSig/CMS X.509, Apple `BOMStore`, `pbzx`), added ARM32 Thumb-2 `.ARM.exidx` + PIE string xrefs + `CS_MODE_THUMB` auto-mode, shared non-adjacent AArch64 `ADRP+ADD` (gap `1..8`), and added C++ STL/CRT boilerplate filtering + pure-stdlib Itanium basic demangler + O(1) `_va_to_export` (`docs/reference-modules/session110-paloalto-macho-msi-arm32-xar-cpp.md`).

## v2.99.0 (Session 108 Tool Gap Closures: HP-UX SOM, AIX XCOFF32 Glink, OpenVMS VAX Shareables, Alpha PE32 Xrefs & CPU Peer Budget)

**Four IBM-RE Multi-ISA Tool Gap Closures & CPU-RAM-Bounded Constellation Routing.**

- **Gap #1 & #4A (`binary_context.py`, `window_analyzer.py`):** Added unpinned-shlib HP-UX PA-RISC 1.1 SOM PLT fallback (`type == 3` external symbols when `external == False`), propagated non-`$` SOM symbol-table code entries (`CODE`/`ENTRY`/`PRI_PROG`/`SEC_PROG`) into `exports` and `func_starts` (preserving `123_motif` exact `91` PLT / `4,586` `func_starts`), and added `_stub_aliases` 1-hop alias resolution for 24-byte SOM export stubs in `BinaryContext.callees_of()`. Across `ondemand_hpux_arssockd`/`arsdb`/`arsload` & `gs_hp_parisc_som`: total PLT jumped **`116 -> 603`** (`arssockd 0 -> 238` incl. `SQLAllocHandle`/`SQLConnect`/`SQLExecDirect`, `arsdb 0 -> 139`, `arsload 0 -> 110`), total exports jumped **`547 -> 4,201` (`7.68x`)**, and `gs_hp` 24-byte stub callees jumped **`0 -> 86`** (`scan_binary_token@0x5aa88`) and **`0 -> 26`** (`zbuildfont1@0x2bc10`, `dict_int_param`/`dict_lookup`, `-74.23%` wl).
- **Gap #2 (`xcoff_parser.py`, `binary_context.py`, `window_analyzer.py`):** Guarded `.loader` capture against vintage AIX 3.x `.debug` (`scn_flags == 0xFFFFFFFF`, `size == 0`) clobbering (`gs_aix_xcoff32` `.loader` imports **`0 -> 126`**), and added pure-stdlib `resolve_glink_plt()` parsing `.loader` `LDSYM` + `LDREL` (3-based `l_symndx - 3` indexing across full signed 16-bit TOC displacements) and matching PowerPC `lwz r12, disp(r2)` / `ld r12, disp(r2)` glink stubs into `ctx.plt` and `WindowAnalyzer.plt`. Recovered **`0 -> 371`** glink PLT entries and **`32,192`** named call edges across `expedite_stunnel` (`116` PLT, `99.99%` named), `expedite_openssl` (`78` PLT, `100.0%` named), stripped `devscan_v160` (`63` PLT, `3,752` named incl. `cf_update_odm`/`gettimeofday`/`strncmp`), and `gs_aix_xcoff32` (`114` PLT incl. X11 `XCreateWindow`/`XDrawLine`).
- **Gap #3 (`vms/image.py`, `re_pipeline.py`):** Fixed VAX `$FIXUP$` `IAF$L_GFIXOFF` parsing to read offset `0x0C` (with `raw[0x08] & 0xFFFF` fallback), promoted transfer-vector-targeted `section_type == 3` code in OpenVMS VAX shareable images (`imgtype == 2`) with `entry_mask=None` iterative procedure discovery, and added VAX call (`calls`/`callg`/`jsb`/`bsbb`/`bsbw`), return (`rsb`/`rei`), and branch (`brb`/`brw`/`beql`/`bneq`/`casel`) mnemonics to `_classify_cfg_insn()`. `MQML.EXE` jumped `0 -> 180` PLT (`14,685/14,690` = `99.97%` named edges, `kqiSelectorsToAttrs` anchors `2 -> 12`, slice cut `41.5% -> 57.37%`); shareable `MQMCS_R.EXE` jumped **`171 -> 837` funcs, `0 -> 174` PLT, `0 -> 5,172` call edges** (`XCSFFST__body` `213` callees, `39` anchors, `-91.04%` wl, **`1.74x`** Book #6 dom speedup); `AMQSDLQ.EXE` preserved exact `50` PLT / `688` named edges.
- **Gap #4B & #4C (`binary_context.py`, `model_constellation.py`, `re_pipeline.py`, `cli.py`):** Added single-pass Alpha `ldah`+`lda` string cross-reference tracker in `_build_alpha_pe()` (`mq_alphant_deinst.exe` **`0 -> 84`** string xrefs across `27` functions, unlocking `'\\csdship.log'`, `'SOFTWARE\\IBM\\%s\\%s\\Components'`, and `'%s\\%s\\%s.lnk'` with live `LOCAL_COMMIT DIAGNOSTIC_LOG` at `D_K=0.00888`), and added `max_total_b` CPU RAM budget cap (`--peer-max-active-b` / `--peer-max-total-b` on `ablation zoe-re`: uncapped `gemma4:26b`, `max_total_b=10.0 -> ministral-3:8b`, `max_total_b=4.0 -> granite4:3b`).
- Verified with `tests/test_session108_tool_gaps.py` (`62 passed, 0 failed`), isolated dual-pass IBM-RE Session 108 proof (`DIFF_RC=0`, `STDERR_BYTES=0+0`, `results.sha256` `5/5 OK`), and live 0-cloud-token verification (`8/8` triages via `Qwen4-35B-A3B` + CPU-budgeted `ministral-3:8b`, `SHA384SUMS.live OK`, ledger `102 -> 110` runs, `151,508` cumulative baseline tokens saved, `4/4` Book #6 dominators `1.19x` mean / `100%` exact `idom` parity).

## v2.98.0 (Session 106 Tool Gap Closures & 2026 Multi-Family Local Model Constellation)

**Four IBM-RE Multi-ISA Tool Gap Closures & 10-Vendor, 27-Model Local Open-Weight Constellation.**

- **Gap #1 (`binary_context.py`, `window_analyzer.py`):** Registered all Tru64 Alpha ECOFF `.dynsym` `got_va` entries (both external imports and defined/statically linked functions) plus `call_sites` `.got` names into `plt`, and updated `BinaryContext.callees_of()` to preserve format-resolved non-hex edge labels (`+49,397` named callees recovered across `tws_osf_alpha_netman`/`mailman`/`batchman`, `19,982 -> 69,379`, `0` lost labels; `TWS_SSL_connect` jumped `0 -> 8` named OpenSSL callees and achieved live `LOCAL_COMMIT CRYPTO_AUTH` at `D_K=0.00444`).
- **Gap #2 (`binary_context.py`, `window_analyzer.py`):** Added `_extract_embedded_text_strings_into()` and `_is_plausible_text_string()` to scan XCOFF32/64 `.data`, `.rodata`/`.rdata`, and AIX/XLC embedded `.text` string pools while filtering 4-byte opcode noise (`ppc_iplrom_1997.xcoff` jumped `1 -> 3,362` strings with exact `BinaryContext == WindowAnalyzer` parity).
- **Gap #3 (`re_pipeline.py`):** Added `collect_function_disasm()` supporting up to 2-hop leading unconditional jump trampoline following plus paragraph-aligned real-mode `x86_16` inline `cs:` switch jump-table decoding (`jmp word ptr cs:[reg + 0xDISP]`), and added `extra_edges` support in `build_intra_function_cfg()` (`rom_madge_multi::_rom0_init_target` jumped `0 -> 88` edges, `1 -> 39` reachable blocks, `0/7 -> 7/7` engines, `-87.05%` worklist cut; `7526b323::sub_aa32` jumped `1/4 -> 25/25` blocks `100%`; `7526b323::sub_191f4` jumped `13/49 -> 43/45` blocks `95.6%`).
- **Gap #4 (`re_pipeline.py`):** Fixed silent `strings_for_func()` (`AttributeError`) and `strings_near(..., window=256)` (`TypeError` + tuple mismatch) double bug via `_extract_ctx_strings()` (`strings_in_func` + quality-filtered `strings_near` + inline `; "..."` annotations), unlocking `ppc_cd7200::sub_44e0` (`init_phandle_array`, live `LOCAL_COMMIT`) and ROM copyright banners while preserving `2/2` live stripped-firmware `sparse_evidence_guard` catches.
- **2026 Multi-Family Local Model Constellation (`model_constellation.py`, `router.py`, `re_pipeline.py`, `cli.py`):** Added pure-stdlib 27-model, 10-vendor local constellation registry (Google Gemma 4 / MedGemma 2 / FunctionGemma / EmbeddingGemma-Biomed / ShieldGemma, Alibaba Qwen4-35B-A3B / Qwen3-Coder-30B / Qwen3.5 / Qwen3-Embedding, NVIDIA Nemotron-3.5-Decision / Nemotron-3-Nano, OpenAI GPT-OSS-20B, Recursive Flint-1.1, Ai2 Molmo3, Mistral Ministral-3, IBM Granite-4, Perplexity Decider-Flash, Semantic Router D3.1) mapped onto the 9 Zoe Sisters with `ablation zoe-re --auto-peer --peer-role`.
- Verified with `tests/test_session106_tool_gaps.py` (`110 passed, 2 skipped`), isolated dual-pass IBM-RE Session 106 proof (`DIFF_RC=0`, `STDERR_BYTES=0+0`, `results.sha256` `5/5 OK`), and live 0-cloud-token verification (`8/8` triages, `SHA384SUMS.live OK`, ledger `79` total runs).

## v2.97.0 (Session 104 & Book #6 Nielson 1999 Upgrades)

**Book #6 Program Analysis Integration & Four IBM-RE Multi-ISA Tool Gap Closures.**

- Wired Book #6 (Nielson, Nielson & Hankin 1999) into `ablation/analyzers/cfg_builder.py` (`CFG.dominator_tree()` Table C.1 `rPostorder` + `O(1)` rank lookup: `14.73x` speedup on 301-block CFGs, `3.64x` on real IBM `mod_ibm_ldap.so::ldap_init`, `100%` exact `idom` parity), `ablation/zoe_stem/cellgemma_re.py`, and `ablation/zoe_stem/partition_wrapper.py` (`7/7` active deterministic inverse-spine engines, `96.28%` 30-task Merkle corpus savings `16,255 -> 604` tokens, `-89.44%` to `-91.19%` real-IBM 3-Queue SCC worklist reduction).
- **Gap #1 (`window_analyzer.py`):** Added `_is_mips64_elf_isa()` detecting ELF32 MIPS-III/IV/V/64 and SGI IRIX N32 (`EF_MIPS_ABI2`) `e_flags` so Capstone selects `CS_MODE_MIPS64` + `skipdata=True` (`sgi_mips_i4lmd::LMDPrdAdd` jumped `1 -> 384` lines).
- **Gap #2 (`insn_m88k.py`, `window_analyzer.py`):** Enabled standalone `M88kDecoder(binary=None)` and wired native `_M88kDisassembler` + `_load_m88k()` (ELF32 BE `e_machine=5` and BCS COFF `0x016D`, zero LIEF stderr, inline `[FUNC_START]` & PLT annotations; `dx_m88k_dxencode` jumped `0 -> 192` MC88100 insns, `-91.2%` worklist cut).
- **Gap #3 (`re_pipeline.py`):** Added `_classify_cfg_insn()` recognizing PA-RISC `b ,l ...,rp` calls (preserving fallthrough), PA-RISC `cmpb`/`cmpib`/`comb`/`addb`/`movb` conditional branches, `bv`/`be (rp)` returns, 24-byte SOM export-stub traversal, and Motorola `m88k` `.n` delay slots (`mod_ibm_ldap.so::ldap_init` jumped `1 -> 107` reachable blocks, `-96.4%` worklist cut).
- **Gap #4 (`re_pipeline.py`):** Added cached format-aware symbol/ordinal enrichment (`_enrich_format_symbols()` for HP-UX SOM `$DEBUG$` and OS/2 NE/LX ordinals) plus `sparse_evidence_guard=True` and `permutation_guard=True` anti-bias checks (`mod_ibm_ldap.so::ldap_init` accurately reclassified `NET_IPC_RPC`; stripped SPARC `0x6ff8` caught live via `sparse_evidence_guard_triggered=True -> ESCALATE_CRUX`).
- Verified with `tests/test_session104_tool_gaps.py` (`85 passed, 2 skipped`), isolated dual-pass IBM-RE Session 104 proof (`DIFF_RC=0`, `STDERR_BYTES=0+0`), and updated Ablation reference documentation.

## v2.96.0

**Zoe Offline / 0-Cloud-Token & BYO-Agent Dual Execution, Packaging Reliability, and Commercial Readiness.**

- Added self-contained `ablation.zoe_stem` package (Kloster $A_\tau(p)$ / $K_\phi(p)$ operational metacognition, Theorem 15 consensus arbitration, Gear-1 deterministic Zoe-ELIZA `<5 ms` / `0` cloud tokens, loopback `local_qwen` / `ollama` / `eliza_studio` router, and unified `ProviderConfig` / `AgentProvider` adapters for `zoe-auto`, `zoe-eliza`, `zoe-local`, Anthropic, OpenAI, Gemini, and CLI).
- Added `ablation zoe`, `ablation doctor`, and `ablation gui` (`ablation workbench`) CLI hooks, plus dual-mode `AgentLoop` integration preserving full backwards compatibility when `mode=None`.
- Hardened `ablation.analyzers` startup via PEP 562 lazy `__getattr__` / `__dir__`, added missing `CppVtableReconstructorAnalyzer` (`VtableSpec`, `SlotSpec`, `TypePropSite`, `VtableReconstructorResult`) exports, and guarded `pyyaml` lazily inside `JunosTargetProfile.from_name()`.
- Bumped package version to `2.96.0`, declared `pydantic>=2.0.0` in core dependencies and `requirements/base.txt`, and isolated optional extras (`byo-agent`, `gui`, `emulation` for `unicorn` due to its GPL-2.0-only C core, and `yaml`).
- Hardened `gem-lab` for standalone and cross-Python deployments: moved `tkinterdnd2==0.7.0` to `[project.optional-dependencies] dnd` (`required=False` in `gem/safety.py` and non-blocking in `gem-lab/packaging/`), added `--zoe-offline` support and fallback in `gem/cli.py`, `gem/lab_cli.py`, `gem/launcher.py`, `gem/safety.py`, and `gem/agent_bridge.py`, and added standalone `ablation.zoe_stem` fallback in `gem/autonomy.py`.
- Added `LICENSES-AND-ATTRIBUTIONS.md`, `docs/COMMERCIAL-AND-MONETIZATION.md`, scoped `.github-tos-audit.json`, isolated `tests/test_zoe_integration.py`, and `tests/test_packaging_reliability.py`.

## Unreleased

- Added Wave 3 static analyzers: `RxvmCryptoAnalyzer` (RXVM custom crypto/cookie/hash/quantization analysis), `BeamObfuscationAnalyzer` (BEAM IFF obfuscation detection), and AI-agent binary auditors (`AgentAuthorityAudit`, `AgentObservabilityAudit`, `AgentToolSurfaceEnumerator`, `AIControlIndicators`).
- Upgraded `EntropyMapper` with Kloster Theorem 13 unbiased U-statistic $M_2^{(U)}$ / $Z_K$ classification and streaming sequential stopping (`scan_kloster_stopping`), with pure-Python standalone parity.
- Added SunOS SPARC OMAGIC a.out symbol/relocation parsing (`ablation.sunos`, `ablation.analyzers.sunos_aout`), direct-call recovery, and `ablation sunos` / `ablation hpux` CLI subcommands plus native PA-RISC support in `WindowAnalyzer`.
- Upgraded GEM accessibility to WCAG AA/AAA with persistent text scaling, line spacing, focus ring, reduced motion, dyslexia spacing, and one-click OS sync; renamed the Settings measurement flow to **Operational Metacognition** and ensured detail disclosure height accounts for WCAG line spacing without clipping.
- Replaced the pre-launch target prompts with a direct GEM home screen on Linux, Windows, and macOS. **Open binary** and **Open directory** now select the target inside GEM before creating a stable session and opening the full workbench.
- Consolidated node details and actions under a collapsed-by-default bowtie toggle in Tk and GTK, with normal and inverse icon states and preserved responsive layout behavior.
- Adopted the woven-diamond master icon set across the README, Wiki, Tk and GTK headers, Linux hicolor launchers, native Windows shortcuts, and macOS application bundles.
- Added optional next-token accessible-volume measurement with a local DistilGPT2 provider, strict thresholds, separate evidence events and raw probabilities, complementary volume, accessible momentum with advisory target-band guidance, and candidate-future concentration previews that never authorize or execute actions.
- Added the NPZ VolumeBridge feedback loop with monotonic elapsed time and no-overwrite reports, plus a reproducible sacred-geometry dataset with exact math transcription, OCR, component measurements, lossless pixel vectors, VDI replay, and Procrustes landmark alignment.

**HP-UX SOM, PA-RISC, and Motorola MC88100 analysis.**

- Added standard-library-only SOM parsing with subspace/VA mapping, dynamic imports and exports, DLT/PLT linkage, dynamic relocations, and unwind recovery. `ablation.hpux` supplies info, import, disassembly, direct-call, and function commands, plus `BinaryContext` integration.
- Added ordered-table PA-RISC 1.0/1.1 decoding with explicit unknowns. The Lotus Motif corpus decodes all 302,965 instructions with zero unknown encodings and recovers 28,661 direct calls. Corrected short five-bit operand extraction to instruction bits 11–15 and base-modify load/store immediates to low-bit sign extension, with comparison and memory-offset regression vectors.
- Replaced the partial M88K model with a table-driven MC88100 decoder and added DG/UX ELF parsing with `.rela.gotp` import recovery. Both M88K samples decode completely; the `dg_gen` `gets` destination is now proven to be a 64-byte stack region.
- Added focused and real-corpus tests, capability references, and tool-selection guidance.

## v2.94.0

**Cross-platform GEM desktop integration.**

- Added native Linux, Windows, and macOS Desktop launchers, target-choosing `gem launch`, ICO/ICNS artwork, GEM branding, and stable per-target sessions. Universal installation now uses final-path virtual environments, offline pinned drag-and-drop dependencies, explicit shortcut opt-out, and retained partial-failure diagnostics.
- Added safe local file/folder drops into the embedded CLI with host-specific quoting and no automatic Enter or artifact execution.
- Added read-only a11y, OS optimization, and Debug workflows with visible findings and bounded Allow/Deny AI-agent actions. Accessibility includes persistent colorblind-safe/high-contrast palettes, measured contrast, descriptive screen-reader labels, keyboard navigation, and the Lab tree text alternative.
- Added OS accent-following settings controls, compact titlebar presentation, responsive Preferences sizing, and **Lab N** tab labels. Validation covers 113 local checks plus passing native Windows, macOS, and universal-installer CI runs (`41474878498`, `41474878515`, and `41474878448`); macOS signing/notarization and manual assistive-technology validation remain release requirements.

## v2.95.0

**Transactional GEM work and verified GEM spatial evidence.**

- Established GEM (Graphics Environment Manager) as the only current graphical environment, package, CLI, and session protocol. The former GUIAI interface is obsolete rather than a supported alias; package paths, assets, documentation, and tests now use GEM.

- Added revisioned selections and `gem begin`, a compare-and-commit selected-work operation that preserves event fields, rejects stale agents, and allows exactly one winner under concurrent begin attempts.
- Added typed analyzer outcomes and evidence provenance, explicit IR unknown semantics, fail-closed dynamic-function verification, and complete mapped-segment restoration.
- Merged GEM Spatial IR with the native Lab: bounded scene generation, deterministic geometry checks, Cairo/SVG/VDI rendering, source and VDI roundtrips, CGA/VGA/NDC validation, agent repair trajectories, and replay-verified evidence export.
- Added the `gem` CLI and native shared-selection chart, with packaged demo/replay verification and focused semantic, dynamic-safety, concurrency, GUI, and VDI regression coverage.
- Added the outer GEM environment and hosted Lab boundary: `gem lab`, `gem lab-state`, unified investigation/spatial object addressing, a typed command broker, and one GTK/CLI export service that keeps visual state derived rather than authoritative.
- Hardened concurrent exports with exclusive writer locks and atomic artifact writes, added stale-export rejection and coherent investigation snapshots, and verified process-group termination and bounded agent output.
- Corrected small-device connector verification by accounting for half-pixel coordinate quantization, and fixed `ablation analyze --entropy` to consume `EntropyMapResult` correctly.
- Added a real system-binary integration workflow: Ablation analysis becomes scoped Lab evidence and a replayed GEM run.
**Android APK/XAPK, DEX, JNI, and cross-layer taint workflow.**

- Added bounded in-memory APK/XAPK split decoding, namespace/text-aware AXML, overload-aware Java-like DEX decompilation, and byte-backed ARM/Thumb ELF disassembly with PLT/direct-call resolution.
- Added canonical and `JNINativeMethod` JNI binding recovery with ambiguity reporting, Java-to-native call graphs, and fixed-point network/camera/biometric/IPC tracing into direct native sinks.
- Added `ablation android inventory|xml|decompile|jni|trace` and `ablation elf-disasm` commands, structured JSON output, an extensive capability reference, a hands-on Android workflow tutorial, and known-anomaly records.
- FORGE review fixed silent multi-DEX misattribution, unbounded archive/parser reads, repeated-mapper state, duplicate canonical selection, and initialization cleanup. All eleven touched Python files pass FORGE with zero unresolved findings.
- Validated all 25 B-Unit JNI bindings and a converged 16-iteration trace. Android-focused tests and real-package integration pass; multi-DEX mapping and indirect/stack native precision limits are explicit.

**Versal embedded CDO recovery.**

- Added `VersalPdi.embedded_cdo_sections()` to reconstruct checksum-valid CDO images from three-word-prefixed keyhole payloads with original offsets and container provenance.
- Added bounded `trailing_words` support for analyzing declarations that end before the actual command stream without hiding the original parse error.
- Recovered four SLR1 images from the FLX155 package and confirmed a one-word NPI length shortfall with a derived normalized validation image.
- Added synthetic reconstruction, invalid-checksum, rejection, trailing-data, and large-section tests plus capability and tool-selection documentation.

**FELIX firmware capability documentation.**

- Added a dedicated FELIX Firmware Analysis reference covering PDI, XSA, RNPI/RCDO, MicroBlaze boot ELFs, source diffs, and build metadata.
- Added alphabetized README capability visibility and navigation for the validated FLX182 workflow, with explicit limits and reusable-component links.

**Xilinx ASCII NPI and large CDO ingestion.**

- Added `XilinxNpiHex` for bounded RNPI/RCDO metadata validation and little-endian binary conversion, with direct `VersalPdi` integration and negative tests.
- Removed the former eight-million-word CDO ceiling while retaining input and command bounds. The FELIX FLX182 PDI now yields all five CDO sections, including its 33.93 MB RCDO stream.
- Added capability documentation, README and index visibility, tool-selection guidance, and a regression covering 8,000,001 CDO payload words.

**Versal PDI provenance correction.**

- `VersalPdi.git_hash()` now returns an empty string when every candidate Git word is zero instead of reporting the false identifier `00000000`.
- Corrected the reference to describe Git metadata as optional and DMA-loaded bytes as unidentified until their architecture and purpose are established.
- Added a zero-valued `LOADER/SET_IMAGE_INFO` regression test and validated the correction against the reviewed GEP GCM4 boot images.

---

## v2.93.2

**Complete Ablation and GEM installation prompt.**

- `forall.py` now installs the standard Ablation CLI and GEM into one environment by default, with `--gui-only` retained for workbench-only installations.
- Both the native GEM package and the standard Ablation wheel are selected from the release and verified against `SHA256SUMS.txt`. GEM wheels install offline; standard Ablation dependencies are downloaded from PyPI without optional extras, models, or credentials.
- Validation checks both `ablation --help` and `gem --help`, including the Ablation CLI bundled inside `GEM.app`. The universal installation workflow exercises the complete installation on Linux, Windows, and macOS.

---

## v2.93.1

**Native macOS application bundle.**

- Added `GEM.app` with the offline Python environment, native ICNS branding, and a first-run chooser for the RE target, project directory, and optional installed AI Agent.
- Added atomic application creation and relocation-safe launching on the same Mac, with command forwarding to the existing GEM workbench and no bundled model or credentials.
- Added native macOS validation for app execution, Launch Services, relocation, launcher input, and the existing terminal and workspace behavior. The locally generated app is not signed or Apple-notarized.

---

## v2.94.0

**CERN protocol, C166, mixed-HDL, and streaming-WDB verification toolchain.**

- Added exhaustive SPECS receiver simulation for all 256 read counts: 1,280 checks, 127 long-frame cases, and zero checksum errors. Dynamic evidence proves the `0x80`/`0x81` boundary, emitter inhibit, and bit-7 output masking while preserving the separate third-header checksum-sampling anomaly.
- Added seeded C166 recursive control-flow recovery and direct data xrefs in `c166_cfg.py`, with bounded functions/instructions/issues, stable JSON, explicit indirect-flow limits, and DPP-aware direct-memory records. Real A1396 recovery covers both update handlers and the `0x84FE` producer/gate.
- Added bounded C166 execution and CAN message-object modeling in `c166_execution.py`, including sparse memory, protected spans, direct/DPP-indirect accesses, condition flags, `ZEROS`/`ONES`, bounded calls/traces, and fail-closed unsupported behavior. The suite dynamically confirms valid arming, valid or invalid trigger after arming, invalid-arm rejection, and the exact ten-byte `update req` handoff.
- Added a two-way GHDL/Icarus VPI bridge with strict C compilation, hierarchical lookup at simulation start, settled callbacks, normalized timestamps, atomic per-timestamp exchange, and graceful completion. Both native HDL assertion streams pass and a missing peer produces a bounded timeout.
- Added streaming Xilinx WDB recovery for the 2017 legacy two-section profile and event-only newer containers. The Endeavour WDB now yields 21 roots and 10,759,544 events with bounded memory/export, cycle checks, and atomic JSONL; unnamed legacy streams are not assigned invented names.
- Added extensive API references, known-anomaly guides, CERN reproduction workflow, package exports, release metadata, and MIT provenance for the pinned modern WDB reader.
- Validation includes 141 C166 tests, five WDB tests including the full 10.76-million-event decode, exhaustive SPECS RTL, and mixed two-way/timeout simulations. Every changed Python file is subject to the FORGE ten-section gate before commit.

---

## v2.93.0

**Relocation-aware bFLT analysis and legacy ARM WindowAnalyzer support.**

- Added `BfltBinaryContext`, a `BinaryContext` subclass with explicit load-base selection, immutable relocation records, strict failure on unmapped values, and opt-in unresolved results. Recovers function candidates, direct calls, strings, and literal references from relocated images.
- Corrected bFLT v4 flags and implemented both full-image GZIP and data-only GZDATA layouts with bounded decompression and logical relocation offsets.
- Applied the Linux contiguous-RAM relocation model to all six C111C executables with zero unresolved entries. The `WS_CMD` slot at `0x1938` relocates from `0x3D204` to `0x3D244` (`CLMR`), demonstrating why link-time and relocated pointers require separate evidence.
- Added `WindowAnalyzer.from_bflt()` for relocated-image disassembly without ELF reparsing.
- Added legacy ARM `.rel.plt` recovery with 20-byte resolver and 12-byte stub layouts. A1676 now recovers all 39 PLT symbols, including `strcmp` at `0x89D4`, and direct call `0x10980 -> 0x10D38`.
- Replaced legacy LIEF section reparsing/access with a pyelftools address map, eliminating the A1676 disassembly crash. Added typed direct-call collection and bounded ARM literal-string annotation.
- Added independent parser, relocation, context, and legacy ARM tests, original-artifact assertions, full capability documentation, README visibility, and tool-selection guidance.

---

## v2.92.0

**C166 table-driven update dispatch and decoding correctness.**

- Added C166 word/byte comparisons, short subtraction, byte immediates and moves, and conditional indirect jumps needed to follow table-driven command dispatch.
- Corrected condition-code names, immediate-shift operand order, and byte-register names against the vendor ISA reference. `JMPI` remains a branch with an unresolved target until surrounding table evidence resolves it.
- Direct-reference store scans now include byte, zero-extension, and sign-extension forms as well as word stores.
- Confirmed A3801 command value 7 through its own jump table at `0x20996`; entry 7 targets `0x2119C`. No `0x8F5A` password-unlock read occurs in its reviewed table/update range.
- Resolved N1470's update sequence independently: `U`/`u` reaches the prompt at `0x26444`, saves menu state `0xF6`, and its confirmation wrapper requires mode byte `0x8652 != 0` and `Y`/`y` before the same handler copies `update req`. Its direct update route does not read password-unlock byte `0x89AA`.
- Added independent instruction-form tests and original-artifact assertions for the selector, mode, confirmation, and copy-bound transitions.
- Added `BfltArm32` for bounded ARM32 disassembly, explicit-endian stored pointers, and two-level PC-relative literal references without applying unknown runtime relocations. Added tests, complete documentation, README capability visibility, and tool-selection guidance.
- Corrected the C111C `WS_CMD` comparison-call citation to `0x1788`, with its literal load at `0x1780` and result test at `0x178C`. The six recovered executables contain no `/flash` or `update_flash` reference, and the external `/data/mainscript.dat` content is absent, so remote credential mutation and update-script reachability remain a static evidence ceiling rather than a confirmed capability.

---

## v2.91.0

**C166 update-dispatch recovery and C111C command-socket evidence.**

- Added immediate `SUBB` decoding with explicit unknown handling for other addressing modes, enabling recovery of selector-driven C166 update chains.
- Documented big-endian bFLT pointer tables and relocation entries alongside little-endian ARM instructions, without applying relocations or inventing runtime addresses.
- Corrected A1676 update gating to `can_is_busy == 0x0D` and `ClearAlarm == 0`; `can_dwld` is a data/state buffer, not an authorization flag in that branch.
- Recovered selector value 7 in ten C166 update paths and documented A3801 and N1470 as separate variants. A3009's update path has no unlock-flag read.
- Confirmed C111C's CAMAC listener on TCP 2000 with an unspecified bind address and no password check in its reviewed setup and command parser. Remote credential mutation and update-script reachability remain unproven.
- Added independent decoder and original-artifact assertions, including actual gate bytes, C111C listener instructions, and the ten-image selector mapping.
- Confirmed `ALICE-CONTROL-RESET-001`: the control FPGA dispatches reset/start commands directly when `command_strobe` is high, without an authorization check in that dispatch. All three source versions pass the reproducer; deployment reachability remains unresolved.

---

## v2.90.0

**CAEN firmware containers and embedded filesystem recovery.**

- Added strict CAEN ASCII-hex payload decoding and independently verified LF-excluding additive checksums.
- Added bounded bFLT v4 parsing with flat memory addressing and gzip support, including physical relocation-table offsets.
- Added read-only little-endian JFFS2 reconstruction with node, filename, inode, and stored-payload CRC checks, versioned extents, hard links, implicit roots, and explicit resource limits.
- Added negative format tests, complete module references, and tool-selection guidance.
- Verified 42 focused parser tests and the full suite: 2,573 passed and 92 skipped. All eight new Python files pass FORGE with zero findings. Clean-wheel installation and original-artifact smoke tests pass.

---

## v2.89.0

**Embedded reverse-engineering foundations from CERN artifact analysis.**

- Corrected C166 instruction lengths and semantics, added arbitrary-size image support, selectable IVT bases, explicit code-segment/DPP helpers, and DPP-aware reference scans.
- Added strict shared Intel HEX parsing with all standard address/start record types, sparse spans, bounded dense conversion, and an 8051 compatibility wrapper.
- Added SPECS frame encoding/decoding, long-frame count handling, and archived simulation-header parsing.
- Added independent C166, Intel HEX, and SPECS regression tests and complete module references with limitations and verification guidance.
- Verified both CERN HEX images byte-for-byte and all six SPECS long-read vectors. All ten changed Python files pass FORGE. The full suite passes with 2,531 tests passed and 92 skipped.

---

## v2.88.0

**Repository audit remediation.**

- CI and release workflows now fail on test failures and enforce the 85% labeled-taint coverage gate.
- Generic taint analysis dispatches to the correct architecture-specific engine and ELF endianness.
- Authenticated API clients verify TLS certificates and hostnames without silent downgrade.
- Updated certifi and filelock, declared bytecode/container dependencies, and included FORGE and vendor-profile resources in wheels.
- Nested archive extraction now enforces traversal checks and resource budgets.
- Corrected SARIF distribution lookup, installation requirements, and broken documentation links and examples.

---

## v2.82.0

**Security: FORGE/SAFE CODE audit of all 62 modules/ analyzers, CWE-770/755/502 fixes.**

Full FORGE + SAFE CODE 10-section review of every file in `modules/`. 51 of 62 files had findings requiring code changes. All HIGH findings were fixed before commit; no HIGH/CRITICAL findings remain in the current codebase. FORGE cache migrated from SHA256 to blake2b content keys.

**Fixed CWE-770, unbounded reads:**
- `ami_cramfs_extractor`, `arm_symbolic`, `bare_adapter`, `can_dbc_parser`, `chunk_walker_validator`,
  `cpp_vtable_reconstructor`, `ecu_nissan_parser`, `elf_vtable_reconstructor`, `go_binary_re`,
  `go_dangerous_callers`, `go_garble_re`, `hardware_root_finder`, `heap_uaf_scanner`,
  `installer_binary_analyzer`, `interproc_field_writer`, `ioctl_attack_surface`, `isa_8051`,
  `java_decompiler`, `java_re`, `mips_analyzer`, `mpy_lifter`, `ppc32_got2_resolver`,
  `ppc32_heap_slot_scanner`, `proto_fsm`, `setuid_auth_oracle_scanner`, `sse_slicer`,
  `video_container`, `analyze_all_jni`, `arm64_global_tracker`, `spu_disassembler`
, added `_MAX_*_BYTES` size constants and `os.path.getsize()` / `stat().st_size` guards
 before every `open().read()`, `Path.read_bytes()`, and `f.read()` call.
- `ios_enum` 10 reads, `k8s_enum` (13 HTTP), `nexus_dashboard_enum` (23 HTTP),
  `network_analyze` (7 HTTP), `nxos_enum` (5 HTTP), `streaming_enum` (6 HTTP)
, HTTP responses capped to 4 MB: `r.read()` → `r.read_MAX_HTTP_BYTES`.
- `java_decompiler`, `java_re`: ZIP entry reads guarded with
  `zf.getinfo(name).file_size > _MAX_ENTRY_BYTES` check.

**Fixed CWE-755, unhandled exceptions:**
- `hardware_root_finder`, `heap_uaf_scanner`, `libfunc_db`, `mips_analyzer`,
  `ppc32_func_discovery`, `ppc32_got2_resolver`, `proto_fsm`, `ecu_nissan_parser`,
  `elf_vtable_reconstructor`, `cpp_vtable_reconstructor`
, `lief.parse()` wrapped in `try/except Exception: result = None`.
- `network_analyze` (9), `privesc_enum` (9), `process_enum` (13), `syscall_trace` (1),
  `forensics_enum`, `callsite_tracer`, `hyperflex_enum`, `docker_enum`, `crypto_audit`
, bare `except:` replaced with `except Exception:`.

**Fixed CWE-502, unsafe deserialization:**
- `go_dangerous_callers`: added mtime staleness check before `pickle.load()`.

**Other fixes:**
- `isa_8051`: address range cap (`_MAX_ADDRESS_RANGE`), duplicate opcode handler removed.
- `mcp_grammar_fuzzer`: `assert` statements replaced with `raise ValueError()`.
- `physmem_elf_vfs`: unclosed file handle converted to `with` context manager.
- `arm64_global_tracker`: dead `imm = simm if simm >= 0 else simm` assignment removed.
- `heap_uaf_scanner`: capstone `reg_name()` API corrected.
- `libfunc_db`: `None` guard added for `binary.get_section('.text')`.

**Clean no findings:** `deep_jni_analysis`, `forensics_enum` after bare-except fix,
  `go_dangerous_callers` after pickle fix, `huawei_squashfs_extractor`, `lateral_movement`,
  `llm_enum`, `net_sniffer`, `nginx_enum`, `path_solver`, `physmem_elf_vfs`, `sip_enum`,
  `spu_disassembler` after size fix, `structural_sim`, `tls_enum`, `windows_enum`,
  `xcoff_executable_analyzer`, `xcoff_loader_symbols`.

**FORGE cache:** migrated cache key from SHA256 to blake2b (`digest_size=8`).
**audit-transparency.md:** extended scope to `modules/`, corrected forge_cache path.

---

## v2.81.0

**BinaryContext: PPC64le ELF V2 PLT decoder.**

`BinaryContext._extract_plt` now correctly populates `ctx.plt` for little-endian PPC64 (OpenPOWER ELF V2) binaries. Previously, `ctx.plt` was always empty for ppc64le targets because the x86-64 `jmp [rip+disp]` stub scanner found nothing and the JUMP_SLOT fallback populated GOT addresses rather than stub entry points.

The new `_extract_plt_ppc64le` method recovers stub VAs in three steps: (1) build a GOT→symbol map from `.rela.plt`, (2) find the ELF-wide TOC pointer `r2` by scanning function prologues for `addis r2,r12,HI; addi r2,r2,LO`, (3) scan `.text` and `.init` for the 4-instruction stub pattern `std r2,24(r1); ld r12,N(r2); mtctr r12; bctr` and resolve each via `got_VA = r2 + sign_extend_16(N)`. Verified on five ppc64le AT17 runtime libraries 18/18 stubs for libpaf-dsc, 8/8 for libvecpf. FORGE gate passed.

---

## v2.78.0

**DeprecatedFuncScanner, inherently unsafe function detector.**

`DeprecatedFuncScanner` finds calls to `gets()`, `mktemp()`, `tmpnam()`, and `getwd()` in any x86-64 ELF binary. These functions have no safe use regardless of context, so their presence in PLT is a confirmed CWE-242 finding without taint analysis.

For `gets()` and `getwd()`, the module extracts the destination buffer size from the `lea [rbp-N]` instruction before each call site and calculates the exact byte count to overwrite the saved RIP. The reachability chain is populated from `call_edges`, so triagers see which external functions can trigger each dangerous call without manually walking the call graph.

Two CWE classes are reported: CWE-242/CWE-121 for stack overflow functions, CWE-242/CWE-377 for predictable temp-file functions. Duplicate call VAs across overlapping function ranges are deduplicated. FORGE gate passed. 22 tests.

---

## v2.76.0

**GuardianPakExtractor, Tandem NonStop Guardian PAK archive extractor.**

`GuardianPakExtractor` provides the first Python parser for Tandem NonStop Guardian PAK archives, the distribution format used for NSK corrective service PTFs. Guardian PAK files carry `.ZIP` extensions but are not ZIP archives; every standard tool rejects them. These archives are the only publicly accessible corpus of Tandem NonStop binaries source, ABI, and format specs are all under NDA.

Key design decisions: (1) Content-based record detection rather than type codes, the 2-byte type field in Guardian BACKUP tape records is not stable across archive runs (tape-label code differs between two NSK PTF archives tested; the same logical record class carries different codes). (2) Guardian `$VOLUME.SUBVOLUME.FILENAME` path parsing from a 24-byte space-padded field at offset `0x2E` in 358-byte file header records. (3) Arch tagged as `mips32be`. Tandem Himalaya K-series hardware is MIPS32 big-endian, confirmed by Capstone decode of extracted binaries.

API: `iter_chunks(data)` decompresses and yields raw records; `iter_files(data)` yields `GuardianFile` dataclasses per Guardian file; `extract_todata, dest` writes a `$VOL/SUBVOL/FILENAME` directory hierarchy. Confirmed on two NSK middleware PTF archives 66 files / ~130 MB and 83 files / ~139 MB decompressed.

FORGE gate passed. 3 issues found and fixed before commit: MEDIUM zlib-bomb risk documented acceptable for trusted RE corpus; callers of untrusted input should pre-screen; LOW misleading docstring listing type codes as authoritative corrected to document content-detection approach; LOW over-aggressive `< 4` chunk-size guard in `iter_files` that discarded legitimate small data chunks fixed to only skip empty blocks.

---

## v2.75.0

**WorkflowDocument + StageCommitment, schema-validated RE session pipeline.**

`WorkflowDocument` replaces flat `SESSION.md` stage tracking with a typed pipeline. Each stage has a required-field schema; `advance()` validates the instance before committing and records a timestamped `StageTransition`. `for_re_session()` creates the standard six-stage pipeline: `triage → semantic_sweep → candidate_profile → taint_trace → finding_confirmation → registration`. `dirty_since_commit()` detects post-commit mutation. Full JSON round-trip for persistence across sessions.

`StageCommitment` implements the No-Lock/Approving pattern. The producer commits a `sha256` content hash without freezing the instance. The reviewer countersigns with `approve()`, binding the approving hash to both the original content hash and the final accepted content. `verify()` detects any out-of-band mutation at any later point, enabling tamper-evident multi-session review chains. `audit_trail()` renders a human-readable chain status table.

FORGE gate passed on both modules: 0 findings.

---

## v2.74.0

**EcuArchDetector, TriCore BMHD gate (Gap 9).**

`EcuArchDetector` no longer misidentifies GM P12 and P12b CPU32 ROMs as TriCore AURIX.

Root cause: the PFLASH LE-pointer density heuristic in `_score_tricore()` fired on
M68K/CPU32 ROM data when the full image was scanned as little-endian. The existing
artifact guard (`periph > 0.15 AND periph > pflash * 2`) catches SH-2A and other
big-endian ROMs whose peripheral-SFR density is disproportionately high, but CPU32
ROMs produce a periph:pflash ratio of ~1.35×, below the guard threshold.

Fix: a BMHD gate added immediately before the `return ArchCandidate(...)` in the flat
binary scoring path. Valid Infineon AURIX ROMs begin with a Boot Mode Header Description
(BMHD) whose first field STAD, Startup Address is always a non-zero address in PFLASH
range 0x80000000–0xBFFFFFFF. GM P-series CPU32 ROMs place the supervisor stack pointer
at offset 0 as a big-endian word; for all P-series ROMs examined, this value is
0x00000000. Read as LE uint32, this is also 0x00000000, a value incompatible with a
valid AURIX STAD. When the first LE word at file offset 0 is 0x00000000, the TriCore
discriminator returns no candidate.

Before: P12 1 MB CPU32 → tricore HIGH 0.850
After: P12 1 MB CPU32 → m68k MEDIUM 0.700 ✓

GEN3 (Waqas TriCore 2 MB) unaffected: first LE word = 0x00004806 non-zero → tricore HIGH 0.850 ✓

4 new test cases in `tests/test_ecu_arch_detector.py` (class `TestTriCoreDetection`):
two helper ROM builders (`_tricore_flat_rom`, `_cpu32_with_dense_le_rom`) and four
tests covering the gate-passed, gate-suppressed, and M68K-wins-over-false-positive
cases.

Updated files: `ablation/analyzers/ecu_arch_detector.py`,
`tests/test_ecu_arch_detector.py`,
`docs/CHANGELOG.md`.

---

## v2.73.0

**EcuArchDetector, Renesas M32R discriminator (Gap 8).**

`EcuArchDetector` now correctly identifies Renesas M32R flat ECU ROMs. The M32R
architecture chip markings M32174F3/M32176F4V is used in Hitachi 5EAT TCU ROMs and
was previously misidentified as ppc32 HIGH score ≈ 0.93 because M32R's fixed-width
big-endian instruction bytes coincidentally match PPC32 primary-opcode density ranges.
Capstone has no CS_ARCH_M32R, so instruction-density scoring is unavailable.

`_score_m32r()` uses a structural discriminator based on the M32R exception vector
table layout: every M32R flat ROM begins with ``FF 00 00 NN`` entries at 16-byte-aligned
offsets 0x00–0x80 (9 slots) and at 4-byte-aligned offsets in the dense vector region
0x40–0x7F 16 slots. Score 0.96 when both conditions match fully, 0.88 for a partial
match, 0.70 for a weak match.

Validated: 17 Hitachi M32R 5EAT TCU ROMs 384 KB and 512 KB all return m32r HIGH 0.96.
Zero false positives across 9 SH-2A, 18 PPC32, and 1 TriCore ROMs. The 0.96 score
exceeds the PPC32 false-positive ceiling on the same ROM files.

6 new test cases in `tests/test_ecu_arch_detector.py`.

Updated files: `ablation/analyzers/ecu_arch_detector.py`,
`tests/test_ecu_arch_detector.py`,
`docs/reference-modules/ecu-arch-detector.md`.

---

## v2.72.0

**EcuROMLayoutAnalyzer, TriCore AURIX layout classification Gap 5a/5b.**

`EcuROMLayoutAnalyzer` now accepts `arch_hint="tricore"` to correctly classify Infineon AURIX
TC-series flat ROM images. The default entropy+PPC-density path produces wrong results for AURIX
because three overlapping problems cause complete layout misclassification: the AURIX Interrupt
Vector Table 256 entries × 32 bytes, rslcx/rfe/nop sequences has entropy above 6.5 and passes
the CODE threshold; TriCore application code at 4.8–6.5 entropy fails the PPC density check and
is labelled CALIBRATION; and TriCore-compressed OS blobs at entropy ≥ 6.0 pass as CODE.

With `arch_hint="tricore"`, a Capstone TriCore 1.6.2 decode-density pass replaces the PPC opcode
check. Windows where fewer than 10% of bytes decode as valid TriCore instructions are classified
CALIBRATION; windows above 35% are CODE. A separate AURIX IVT pattern detector scans 32-byte
aligned entries for `rslcx`/`rfe`/`rfedc` mnemonics; windows with ≥ 4 matching entries are
labelled IVT.

New region type: `"IVT"`, Interrupt Vector Table region (TriCore only). Not navigable application
code; excluded from `app_code_regions()` but included in `code_regions()` for backward compatibility.

`ROMLayout` gains two new methods:
- `app_code_regions()`: CODE only excludes IVT; the correct feed for `TriCoreTaintTracker`
- `ivt_regions()`: IVT regions only

Validated: Waqas GEN3 AURIX TC-series 2 MB flat ROM. Previous result: one large CODE region at
0x044000 misidentified IVT block + compressed blobs. New result: 1 IVT region at 0x036000
(4 KB), 39 CODE regions totaling ~624 KB of genuine application code, CALIBRATION covering
BMHD + boot configuration at the ROM base.

Updated files: `ablation/analyzers/ecu_rom_layout_analyzer.py`,
`docs/reference-modules/ecu-rom-layout-analyzer.md`,
`docs/reference-modules/ecu-rom-layout-analyzer-tricore-forge-audit.md`.

---

## v2.71.0

**TMS320C28x ISA decoder, Gap 1b; C28x control-flow analysis.**

`EcuC28xDecoder` decodes TMS320C28x instructions from raw byte buffers using
the encodings in SPRU430F (TMS320C28x CPU and Instruction Set Reference Guide,
April 2015). Capstone 5.x has no C28x support; this module fills that gap in
pure Python.

The decoder handles both instruction widths 16-bit single-word, 32-bit two-word
via a 15-condition `_is_32bit()` discriminator, covering: B/BF conditional
branches, BANZ, BAR, LB/LC/LCR/FFC 22-bit long-branch/call forms, their
indirect variants *XAR7, *XARn, LRET/LRETE/LRETR/IRET returns, LOOPNZ/LOOPZ
loop primitives, and INTR/IACK.

`function_starts()` collects 22-bit absolute call targets from LC/LCR/FFC
instructions, returning sorted candidate function entry points as word-addresses.

Three calling conventions are decoded: `LC/LRET` (return addr on software stack,
8-cycle return), `LCR/LRETR` return addr in RPC register, 4-cycle return, and
`FFC` return addr in XAR7 register, fast inner-loop calls.

New files: `ablation/analyzers/ecu_c28x_decoder.py`,
`docs/reference-modules/ecu-c28x-decoder.md`.

Reference: SPRU430F, TMS320C28x CPU and Instruction Set Reference Guide, April 2015.

---

## v2.70.0

**TI COFF2/AR loader, C28x firmware coverage for TiNNCScanner.**

`TiCoffLoader` parses Texas Instruments COFF2 object files and Unix AR archives
produced by the TI Code Generation Tools (cl2000). Extracts symbol table entries
including storage class: `C_UEXT = 19` tentative external definition is the TI
COFF equivalent of `__attribute__((weak))`, there is no `C_WEAKEXT` in TI COFF.

`TiNNCScanner` now calls `TiCoffLoader` before the lief ELF path. C28x firmware
compiled by the TI NNC for F28P55x targets cl2000 → COFF, not ELF is now fully
covered for all four finding classes, including TINCC-001 weak normalization
symbol override risk.

New files: `ablation/analyzers/ti_coff_loader.py`,
`docs/reference-modules/ti-coff-loader.md`.

Reference: SPRAAO8, TI Common Object File Format April 2009.

---

## v2.69.0

**TI NNC inference artifact scanner.**

`TiNNCScanner` detects Apache TVM / TI Neural Network Compiler NNC v2.x
inference artifacts in ARM ELF firmware for TI MCU targets: F28P55x (C28x),
MSPM0 Cortex-M0+, CC2745/AM13x Cortex-M33, CC1352 Cortex-M4,
AM26x Cortex-R5, F29H85x (C29x).

The scanner operates from the ELF symbol table only, no disassembly required.
Primary finding class: `tvmgen_*_bias_data`, `tvmgen_*_scale_data`, and
`tvmgen_*_shift_data` are declared `__attribute__((weak))` per the NNC spec.
Any object linked after `mod.a` that provides a strong symbol of the same name
silently overrides the quantization normalization parameters.

Four finding classes: TINCC-001 HIGH, weak norm override, TINCC-002 (MEDIUM,
NPU async ordering hazard), TINCC-003 MEDIUM, multi-model NPU contention,
TINCC-004 INFO, skip-normalize mode active.

New files: `ablation/analyzers/ti_nnc_scanner.py`,
`docs/reference-modules/ti-nnc-scanner.md`.

---

## v2.68.0

**MicroPython.mpy v6 bytecode lifter.**

`MpyLifter` decodes compiled MicroPython and CircuitPython modules to
pseudo-Python and scans for dangerous patterns: exec/eval calls, os/machine
imports, socket access, and direct hardware writes via machine.mem32.

Parses the full.mpy v6 format: 4-byte header, global qstr and object tables,
recursive code objects with the interleaved-bit prelude (MP_BC_PRELUDE_SIG +
MP_BC_PRELUDE_SIZE from py/bc.h). Supports MicroPython 1.19 through 1.23+.

New files: `ablation/analyzers/mpy_lifter.py`,
`docs/reference-modules/mpy-lifter.md`.

---

## v2.67.0

**ISO 26262 TCL3 coverage gate and compliance artifacts.**

Taint engine reaches 85.29% statement coverage. The gate is enforced at
`fail_under = 85` in `pyproject.toml` so a regression in taint logic fails
the test suite before it reaches a firmware engagement.

New:
- `tests/test_taint_labeled_coverage.py`: 73 targeted tests covering
  `TaintState.join()` lattice paths, `invalidate_base()`, ARC atomic
 instructions, x86 `_const` instructions, MIPS/PPC FP handlers, and
  `record_trace=True` paths across all 6 qualified taint engine modules.
- `docs/standards-ablation.md`: compliance matrix v1.3.0: 29 MET, 0 PARTIAL,
 against NIST SP 800-218 (SSDF), CISA Secure by Design, ISO 26262 TCL3,
 MIL-HDBK-115C, and DoWI 8430.01.
- `docs/safety-manual.md`: ISO 26262 Part 8 Clause 11 safety manual.
- `docs/reference-anomalies/`: 16 known-anomaly files, one per taint tracker.
- `docs/sbom/ablation-sbom.json`: software bill of materials pip-licenses.
- `requirements-hashed.txt`: hash-pinned dependency lockfile pip-compile.
- `scripts/monitor-supply-chain.sh`: weekly pip-audit CVE scan.
- `scripts/verify-account.sh`: pre-push account verification gate.
- `tests/conformance/`: 43 ABI conformance tests for RH850 and TriCore.
- README compliance badges: NIST SP 800-218, CISA Secure by Design,
 MIL-HDBK-115C.
- `SECURITY.md`: Security Practices section documenting all controls.

---

## v2.66.0

**BinaryLifter: SH-2A backend upgraded to CFG + structured control flow.**
Replaces the linear-walk lifter with a full decompiler pipeline.

Changed:
- `_lift_sh2a()` now builds a CFG (`cfg_sh2a.build_cfg`) and runs the
 dominator-based structurizer (`structurizer.Structurizer`) before emitting
 pseudo-C. Output is now `if/while/for` structured code instead of `goto`
 chains. Falls back to linear block-ordered emit if the structurizer raises.
- `_SH2aState.emit()` is unchanged: it remains the per-instruction emitter
 callback, called by the structurizer via a lambda.

---

## v2.65.0

**Structurizer: ISA-neutral dominator-based structured control-flow pass.**

New module: `ablation/analyzers/structurizer.py`.

3 things that were not possible before in Ablation:

1. **No structured output for any ISA.** Every CFG-backed lifter produced
 goto-based IR. Structural reconstruction if/while/for was absent.
2. **No post-dominator tree.** Post-dominators are needed to find the "join"
 point after an if/else diamond. `PostDomTree` fills this gap.
3. **No ISA-neutral decompiler pass.** The structurizer works on any CFG that
 exposes `.blocks`, `.entry`, `.flow`, `.flow_r()`, the same interface as
   `dataflow_engine.CFG`.  Any ISA CFG module can plug in.

New:
- `Structurizer(cfg)`: builds dominator tree + loop info + post-dominator tree,
 then walks RPO to emit `WhileNode`, `IfNode`, `SequenceNode`, `ReturnNode`,
  `BreakNode`, `ContinueNode`.
- `Structurizer.structure() -> StructuredNode`: returns the tree.
- `Structurizer.emitinsn_emitter, func_name -> str`: renders to pseudo-C.
- `PostDomTree(cfg)`: immediate post-dominator tree via reversed-CFG DomTree.
 Used to find if/else join points.
- All node types exported: `SequenceNode`, `InsnNode`, `IfNode`, `WhileNode`,
  `BreakNode`, `ContinueNode`, `ReturnNode`.
- Docs: `docs/reference-modules/structurizer.md`.

---

## v2.64.0

**cfg_sh2a: SH-2A control-flow graph builder.**

New module: `ablation/analyzers/cfg_sh2a.py`.

3 things that were not possible before in Ablation:

1. **No CFG for SH-2A.** Every other ISA with a lifter backend also had a CFG
 module; SH-2A was the only exception. Without a CFG, the structurizer and
 DomTree cannot run on SH-2A firmware.
2. **No delay-slot semantics in any CFG builder.** SH-2A's delay-slot model
 one instruction always executes after a branch before the branch fires is
 architecturally distinct from all prior CFG modules ARM, V850, ARC, x86.
   `cfg_sh2a` correctly attaches the delay-slot instruction to the terminating
 block so successor VAs are computed from after the delay slot, not from
 after the branch.
3. **No `.flow` / `.flow_r()` interface on SH-2A CFG.** `dataflow_engine.DomTree`
 and all backward-dataflow passes require these. `cfg_sh2a.CFG` adds both
 as computed properties.

New:
- `Blockstart, insns, succs, preds`: basic block for SH-2A. Delay-slot
 instruction is the last `insns` entry when the terminator has a delay slot.
- `CFGblocks, entry` with `.flow` property and `.flow_r()` method for
 duck-type compatibility with `dataflow_engine.CFG`.
- `build_cfg(insns, entry=None) -> CFG`: three-pass construction
 leader scan → partition → edge fill.
- Delay-slot semantics: WITH delay slot = {bra, bsr, jsr, bt/s, bf/s, rts, rte};
 WITHOUT = {bt, bf, rts/n}. BRAF/BSRF/JMP@Rn decode as MISC → open blocks
 documented limitation.
- Compatible with `DomTree`, `LoopInfo` from `dataflow_engine` via duck typing.
- Docs: `docs/reference-modules/cfg-sh2a.md`.

---

## v2.63.0

**BinaryLifter: SH-2A backend (`_lift_sh2a` + `_SH2aState`).** Adds Renesas SH-2A SH7058/SH7059
as the 18th ISA supported by `BinaryLifter.lift_function()`.

New:
- `_lift_sh2afunc_va, max_insns`: lifts an SH-2A function to pseudo-C IR. Uses `EcuSH2aDecoder`
 directly no Capstone, no subprocess. Flat ECU ROM fallback: when `_sections` is empty (no ELF
 header), treats `func_va` as a direct file offset (base_va=0). Truncates at first RETURN +
 delay-slot instruction to prevent running into zero-padded ROM space.
- `_SH2aState`: register-tracking state machine for SH-2A (Renesas SuperH calling convention).
 R4-R7 = arg0-arg3; R0 = return value; R15 = stack pointer. Dispatches on `SH2aInsn.insn_type`
 directly no regex, clean because `EcuSH2aDecoder` pre-categorizes every instruction. Handles
 LR_SAVE/LR_RESTORE prologue comment, RETURN, CALL direct + indirect JSR, BRANCH (conditional
 BT/BF + unconditional BRA + indirect JMP), LOAD MOV.L/W/B with displacement, STORE, and MISC.
 Taint propagation from tainted args through call results and loads.
- Arch dispatch: `sh2a`, `sh-2a`, `sh2` all dispatch to `_lift_sh2a`.
- 46 tests in `tests/test_binary_lifter_sh2a.py`.
- Docs: `docs/reference-modules/binary-lifter-sh2a.md`.

---

## v2.62.0

**CppVtableReconstructorAnalyzer: ET_EXEC fix + generic consumer tracing for LoongArch64/MIPS/PPC.**

Bug fixes:
- `_check_itanium_header`: was using `vtable_va` as a raw file byte index; correct only for ET_DYN
 PIE, VA≈0, always returned False for ET_EXEC (non-PIE, VA=0x400000+). Fixed: new
  `_va_to_file_offset(va)` helper converts VA → file offset via section headers.
- `_trace_arm64`: `self._data[text_va:]` sliced by VA not file offset; empty on ET_EXEC. Fixed:
  `self._data[text_off:]` using `text_sec.offset`.

Enhancements:
- `_trace_generic`: arch-agnostic consumer tracer that scans `.text` for the vtable VA as a
 pointer-sized literal LE/BE from EI_DATA; width 4 for ppc32, 8 otherwise. Runs on
 LoongArch64, MIPS, PPC32, PPC64, RISC-V, and any future arch. x86-64 and ARM64 still use
 full ISA-specific tracers.
- Removed "IDAPython" / "IDA" references from module docstring; `emit_ida_script()` generates a
 type-annotation + comment script with no external tool dependency.

---

## v2.61.0

**FlatBinaryFuncStartScanner: arch-agnostic function-start scanner for flat ECU ROMs.** Combines
call-target harvesting BFS from the reset vector following direct call instructions and ISA-specific
prologue pattern scanning. Uses `EcuArchDetector` internally, HIGH/MEDIUM confidence selects one ISA
catalog, LOW confidence unions all five.

- `FlatBinaryFuncStartScanner`: `scan(arch=None)` → `FuncStartResult`; `arch` override skips detection
- `FuncStartResult`: `arch`, `confidence`, `function_starts` sorted union, `call_targets`, `prologue_hits`, `detect_result`
- Call harvesting: Thumb2 BL/BLX ARM Cortex-M, BSR.W/BSR.L (M68K), BL PPC32/VLE, BSR (SH-2A); stops at return instruction or 512 instructions
- Prologue scan: Thumb2 PUSH+LR (`0xB5xx`), LINK.W A6 (`0x4E56`+neg), MFLR r0 (`7C0802A6`), e_stwu r1 (`0x1C21`+neg D8), STS.L PR (`0x4F22`) + leaf STS PR
- `from_path()` / `from_bytes()` wrappers; `max_call_depth` caps BFS recursion
- 27 tests; FORGE gate: PASSED 0 findings

---

## v2.60.0

**EcuArchDetector: ISA fingerprinter for unknown flat ECU ROM images.** Five discriminators
identify the instruction set of a raw binary with no ELF/IHEX wrapper, returning a HIGH/MEDIUM/LOW
confidence verdict and the best-match ISA token, enabling automatic decoder selection before any
disassembly step.

- `EcuArchDetector`: `detect()` → `ArchDetectResult`; `candidates()` → `list[ArchCandidate]` sorted by score
- `ArchDetectResult`: `arch`, `confidence` HIGH/MEDIUM/LOW, `score`, `reason`, `candidates`, `is_confident`
- `ArchCandidate`: `arch`, `score`, `reason`
- ARM Cortex-M: LE vector table: MSP in SRAM `0x20000000–0x3FFFFFFF` + Thumb reset handler; score 0.90 (both) / 0.55 MSP only
- M68K/CPU32: BE reset vector in-range + LINK.W A6, #-N prologue density; score 0.85 / 0.70 / 0.35
- PPC32 Book E: primary opcode density (0x08-0x0F, 0x38-0x3F, 0x80-0x9F ranges); fires at ≥ 35% density
- PPC VLE: `(byte0 & 0x90) == 0x10` halfword density; score = `mindensity * 2.5, 0.92` at ≥ 15% density
- SH-2A: BE reset vector at offset 4 + STS.L PR (0x4F22) density + RTS (0x000B) density; score 0.88/0.75/0.60/0.40
- `from_path()` / `from_bytes()` convenience wrappers; `sample_size=0` scans full image
- 31 tests; FORGE gate: PASSED 0 findings

---

## v2.59.0

**EcuSH2aDecoder: Renesas SH-2A decoder for Honda/Subaru ECU firmware.** Pure-Python decoder
for the SH-2A ISA Renesas SH7058/SH7059. Capstone 5.0.7 has no SH-2A support; this module
closes the gap and enables BinaryContext, WindowAnalyzer, and manual RE on Honda CBR250RR and
Subaru (SH7058S, EcuFlash corpus) ECU ROMs.

- `EcuSH2aDecoder`: `disassemble()`, `decode_one()`, `function_starts()`, `insn_length()`
- `SH2aInsn`: `offset`, `is_32bit`, `mnemonic`, `insn_type`, `raw`, `target`, `rd`, `rs`, `imm`
- `insn_type`: RETURN, BRANCH, CALL, LR_SAVE, LR_RESTORE, LOAD, STORE, MISC
- 32-bit SH-2A discrimination: four `0xF00F` masks per Renesas SH2A HW Manual Rev.2.00; MOWI20 uses `0xF00F == 0x0005` (not `0xF0FF`) because imm[19:16] occupies bits[7:4] and varies
- `function_starts()` primary: `STS.L PR, @-R15` (0x4F22); secondary: `STS PR, Rn` leaf prologue with preceding-STS.L suppression
- Branch targets include SH-2 delay slot: `target = VA + 4 + disp * 2`
- PC-relative load: `VA + 4 & ~3 + disp * 4` 4-byte aligned PC
- `from_path()` / `from_bytes()` convenience wrappers; `FileNotFoundError` wrapped with context
- 69 tests; FORGE gate: PASSED 0 findings

---

## v2.58.0

**EcuM68kDecoder: M68K/CPU32 decoder for GM P-series ECU firmware.** Wraps Capstone
CS_ARCH_M68K / CS_MODE_M68K_020 with ECU-specific prologue scanning and pipeline-compatible
M68kInsn dataclass. CPU32 is a 68020 derivative; Capstone 5.0.7 has no CS_MODE_M68K_CPU32 but
020 mode decodes the GM P-series instruction set correctly.

- `EcuM68kDecoder`: `disassemble()` Capstone-backed, `decode_one()`, `function_starts()` pure scan, `insn_length()`
- `M68kInsn`: `offset`, `mnemonic`, `op_str`, `insn_type`, `raw`, `size`, `target`
- `function_starts()` primary signal: `LINK.W A6, #-N` (`0x4E56` + negative 16-bit displacement); secondary: `MOVEM.L regs, -(SP)` (`0x48E7`) when not immediately after a LINK
- `insn_type`: RETURN rts/rtd/rte/rtr, BRANCH bra/b*/jmp, CALL (jsr/bsr), PROLOGUE link.w A6 neg, MISC
- Branch targets strip Capstone `.w`/`.l` size suffix from `$addr.w` format
- `disassemble()`/`decode_one()` raise `ImportError` with install instructions when Capstone missing; `function_starts()` and `insn_length()` are pure-Python no Capstone
- Cs() constructed at `__init__` time not lazily to eliminate thread-safety race
- 26 tests; FORGE gate: PASSED 0 findings

---

## v2.57.0

**EcuVLEDecoder: PPC VLE / SE16 decoder for NXP e200-class ECU firmware.** Decodes the PowerPC
Variable Length Encoding ISA used by GM E39a MPC5566 e200z6, E54, and E92 PCMs. Capstone 5.0.7
does not implement VLE; this module closes that gap with a pure-Python decoder covering the
security-relevant instruction subset.

- `EcuVLEDecoder`: pure-Python VLE decoder; `disassemble()` walks a ROM region instruction by
 instruction; `decode_one()` decodes a single instruction; `function_starts()` returns probable
 function-entry VAs for taint-tracker seeding
- `VLEInsn` dataclass: `offset` (VA), `is_16bit`, `mnemonic`, `insn_type`, `raw`, `target`,
  `rd`, `rs`, `ra`, `imm`
- Length discrimination: `(byte0 & 0x90) == 0x10` → 32-bit; else 16-bit SE; sourced from NXP
 e200 VLE Reference Manual and verified against binutils ppc-opc.c macro table
- SE 16-bit coverage: `se_blr/blrl`, `se_mflr/mtlr`, `se_li`, `se_b/bl/bc`, `se_lwz/stw`,
  `se_lbz/stb/lhz/sth`, plus SE_R / SE_RR / SE_IM5 arithmetic and compare forms
- 32-bit VLE coverage: `e_stwu`, `e_b/bl`, `e_lwz/stw/lbz/stb/lha/lhz`, `e_add16i`, `e_li`,
  `e_stmw/lmw`; unrecognized opcodes decode as `vle32_opN` (MISC) without crashing
- `function_starts()` primary signal: `e_stwu r1, -N(r1)` exact VUP/RS/RA/D8 check;
 secondary signal: `se_mflr r0` for leaf functions; scan avoids mflr false positives by
 checking whether the preceding 4 bytes are already an e_stwu prologue
- CIA-relative branch targets: `se_b/se_bc` use `CIA + exts(BD8) * 2`; `e_b/e_bl` use
  `CIA + BD24` where BD24 is the raw bits[24:1] signed displacement CIA-relative, not NIA
- `_compact_reg_4bit()`: translates 4-bit compact VLE register fields (0-7 → GPR0-7;
 8-15 → GPR24-31); applied to `se_li` IM7 form; SE_R instructions mflr/mtlr use direct
 GPR mapping no translation
- 51 tests covering: length discrimination, all SE/32-bit mnemonics, branch targets (forward and
 backward), function_starts primary/secondary/false-positive suppression, e_li 20-bit
 immediate assembly, compact register translation, FileNotFoundError wrapping
- FORGE gate: PASSED 4 LOW, 0 MEDIUM, 0 HIGH, 0 CRITICAL

---

## v2.56.0

**EcuSecurityAccessScanner: static-seed SecurityAccess handler fingerprinter for M68K/CPU32 and
PPC32 ECU ROMs.** Detects the `move.b #$67 + 2x clr.b` pattern M68K/CPU32 and
`li rX,0x67 + stb + 2x(li rY,0 + stb)` pattern (PPC32). Confirmed across the full GM P-series
CPU32 family P01/P04/P05/P08/P10/P11/P59 and the GM E38 PCM PPC32 region.

- `EcuSecurityAccessScanner`: two-architecture scanner; `scan()` returns `list[SecurityAccessFinding]`
- M68K fingerprint: `(byte[0] & 0xF0) == 0x10` and `(byte[1] & 0x3F) == 0x3C` and
  `byte[2:4] == 0x00 0x67`; covers all M68K destination addressing modes in one mask
- PPC32 fingerprint: `(word & 0xFC1FFFFF) == 0x38000067` for `li rX, 0x67`; `word >> 26 == 38`
 for `stb`; same masks for the confirming zero pairs
- `window` parameter default 256 applies uniformly to both architectures; eliminates earlier
 inconsistency where M68K and PPC32 used separate hidden constants
- `SecurityAccessFinding`: offset, arch, pattern, evidence bytes, note; `__str__` for CLI output
- 30 tests (21 for scanner, 9 for `is_calibration_only`)

**ROMLayout.is_calibration_only(): OBD calibration-only dump detector.** Returns
`(True, "OBD cal-only dump, program flash absent")` when the layout contains zero CODE regions
and at least one active region. Confirmed on Bosch EDC16C34 PSA Berlingo corpus image
1792 KB ERASED + 184 KB CALIBRATION/PADDING, zero CODE regions. Added as 4th gap in
`ecu-rom-layout-analyzer.md`.

---

## v2.48.0

**BEAMLifter: function-level BEAM bytecode decompiler.** Upgrades `_lift_beam()`
from a module-level summary to a full pseudo-IR decompiler that decodes every
function in the BEAM Code chunk.

- `_ct_read()`: compact-term decoder covering all seven standard tags u/i/a/x/y/f/h
 and all six Z-extended subtypes (float, list, float-register, allocation-list,
 literal, typed-register)
- `_BEAM_OPS`: opcode dispatch table covering 80 entries; opcodes 1–78 are stable
 across OTP 18–26; entries above 78 cover R7B–OTP 26 additions with OTP 18/19
 numbering
- `_BEAMTerm.fmt()`: resolves atom indices against the AtU8/Atom table, literal
 indices against the LitT table, and renders X/Y registers, labels, characters,
 and Z-extended floats into readable form
- `BEAMLifter._decode()`: scans the instruction stream for `label/1` + `func_info/3`
 pairs to build the function table without requiring LocT; sets `_partial=True`
 when an unknown opcode halts decode
- `BEAMLifter._emit()`: 60-opcode dispatch: call/tailcall with resolved import
 names, gc_bif1/2/3 arithmetic with resolved BIF names, move/swap, list/tuple
 constructors, comparison tests with goto targets, exception handling
 try/catch/raise, send, loop_rec, and select_val with branch tables
- `put_tuple + put...` sequences are collapsed into a single tuple literal in `lift()`
- Falls back to module-level summary if Code chunk is absent or decode fails
- `_BEAM_ARITH`, `_BEAM_CMP`, `_BEAM_TYPES`: module-level constants (hoisted from
 per-call dict literals per FORGE audit finding)
- FORGE: gate_passed=True, 3 LOW findings

---

## v2.47.0

**BinaryLifter: full decompiler parity across all native ISAs.** Replaces the
v2.45.0 structural skeleton emitters with full NativeVal register-tracking state
machines. Every native ISA now produces the same quality of pseudo-C IR as ARM64
and x86-64: typed variable declarations, resolved load/store dereferences with
pointer casts, call sites with per-ISA argument lists, taint propagation, and
branch conditions with inlined comparison operands.

- `_ARM32State`: AAPCS r0–r3 params; `.cond` attribute threading for conditional
 execution; writeback load/store (`ldr r0, [r1], #4`)
- `_MIPSState`: o32 `$4`–`$7` / n64 `$4`–`$11` params; $0 zero guard; branch
 comparison operands embedded per-instruction beq/bne/blt/bltz/etc.
- `_PPCState`: SysV/ELFv2 r3–r10 params; update-form load/store writeback;
 signed vs. unsigned compare flag for blt/bgt branch generation
- `_RISCVState`: psABI a0–a7 params; ret / jalr ra, 0 return detection;
 C-extension compressed insns c.lw, c.sw, c.mv, c.j, c.li
- `_LA64State`: lp64 $a0–$a7 params; jirl $zero, $ra, 0 return detection;
 bl call detection; lu12i.w/lu32i.d immediate reconstruction
- `_ARCState`: r0–r7 params; blink return; br-form branches with embedded
 register comparison operands
- `_V850State`: CC-RH r6–r9 params; r10 return; jmp lp return detection;
 subr reverse-subtract operand ordering
- `_NanoMIPSState`: regex operand parsing (NanoFrame has no structured.ops);
 ABI name → canonical numeric mapping; beqc/bnec two-register branches
- `_ablation_mem_addr()`: shared helper that resolves `.disp` or `.offset`
 transparently across all ISA Mem object styles
- `_taint_map` now threads taint into all 8 new state machines, not ARM64 only

---

## v2.46.0

**BinaryContext: full Windows PE support.** `BinaryContext.load_or_build()` now works on `.exe`, `.dll`, and `.sys` files. Every Ablation analysis tool that depends on `BinaryContext`, `SemanticSearcher`, `TaintTracker`, `WindowAnalyzer`, `FuncProfiler`, `callers_of()`, `callees_of()`, `strings_in_func()`: all now work on Windows PE binaries with no changes to calling code.

- `_detect_arch_pe()` maps PE `MACHINE_TYPES` to Ablation arch strings (`x86_64`, `x86_32`, `arm64`, `arm32`)
- `_extract_plt_pe()` builds `{absolute_va: import_name}` from the IAT the PE equivalent of ELF PLT stubs
- `_extract_exports_pe()` populates `exports` from the PE export directory
- `_extract_strings_pe()` scans `.rdata` and `.data` sections
- `_extract_func_starts_pe()` seeds from exports, then prologue-scans executable sections (x86_64: `sub rsp`, `push rbx`, `endbr64`; x86_32: `push ebp; mov ebp, esp`)
- `_build_call_graph_pe()` vectorized numpy `0xe8` scan on all `IMAGE_SCN_MEM_EXECUTE` sections; Capstone fallback when numpy is unavailable
- `_build_string_xref_index_pe()` RIP-relative scan (x86_64) or absolute scan (x86_32) to populate `strings_in_func()` and `funcs_referencing_string()`
- `BinaryContext` doc added: `docs/reference-modules/binary-context.md`
- MZ magic removed from `_NON_ELF` warn list PE files now build a real context instead of warning and returning empty

---

## v2.45.0

**BinaryLifter: 13 new ISA decompiler backends.** `BinaryLifter` now supports all 17
ISA variants shown in the README architecture table. ARM64 and x86-64 remain full
register-tracking state machines. 13 new structural backends emit call/return/branch
as resolved pseudocode and arithmetic as comments.

- `x86_32` / `i386`: Capstone CS_MODE_32, CDECL stack args, eax return, `_X86_32State`
- `arm32` / `arm`: insn_arm32 + cfg_arm32; AAPCS r0–r3
- `thumb` / `thumb2`: insn_arm32 Thumb mode
- `mips32`, `mips32el`: insn_mips + cfg_mips; o32 $a0–$a3; LE/BE variants
- `mips64`, `mips64el`: insn_mips + cfg_mips; n64 $a0–$a7
- `nanomips`: NanoMIPSDecoder linear walk; o32 ABI
- `ppc32` / `ppc`: insn_ppc + cfg_ppc; SysV32 r3–r10
- `ppc64`: insn_ppc + cfg_ppc; ELFv2 r3–r10
- `rv32` / `riscv32`: insn_riscv + cfg_riscv; psABI a0–a7
- `rv64` / `riscv64`: insn_riscv + cfg_riscv; psABI a0–a7
- `arc` / `arcem` / `archs`: requires `arc-elf32-objdump` in PATH; degrades gracefully if absent
- `v850` / `rh850`: requires `v850-elf-objdump` in PATH; degrades gracefully if absent
- `la64` / `loongarch64`: LoongArchDecoder + cfg_loongarch64; lp64 $a0–$a7 replaces stub
- `beam` / `erlang` / `elixir`: BeamContext module summary exports, dangerous imports, atoms; no VA space

Shared `_walk_ablation_cfg()` BFS helper eliminates code duplication across all 9
CFG-backed backends. `_make_*_emit()` factory closures encapsulate per-ISA call/return/branch
detection without full register state machines.

---

## v2.44.0

Windows PE security analysis suite. Seven new modules covering the full attack surface
of Windows PE binaries from control flow integrity to kernel pool allocation.

- **CFGBypassDetector** (`ablation/analyzers/cfg_bypass_detector.py`): Control Flow Guard
 bypass analysis. Reads `IMAGE_LOAD_CONFIG.GuardFlags` for CFG enabled/disabled, function
 table presence, and export suppression flag. Reads the CFG function table (entry stride =
  `4 + (GuardFlags >> 28)` bytes). Cross-references the PE export table against the CFG table
 when export suppression is enabled to find exports that slip through as valid indirect call
 targets. Counts indirect call/jmp sites in code sections. Flags: cfg_disabled (HIGH),
 cfg_table_absent (HIGH), no_export_suppression (MEDIUM), export_not_in_table (MEDIUM).

- **SEHChainAnalyzer** (`ablation/analyzers/seh_chain_analyzer.py`): x86-32 Structured
 Exception Handler chain analysis. Reads `IMAGE_LOAD_CONFIG.SEHandlerTable` and
  `SEHandlerCount` for SafeSEH status and handler RVAs. Scans code sections for SEH frame
 installation sequences (`push handler; push FS:[0]; mov FS:[0], esp`) using Capstone.
 Cross-references discovered handlers against the SafeSEH table. Rejects x64 PE input
 (table-based EH applies there; SafeSEH does not). Flags: safesh_disabled (HIGH),
 handler_not_in_table (MEDIUM).

- **ETWProviderExtractor** (`ablation/analyzers/etw_provider_extractor.py`): ETW provider
 and event extraction. Builds IAT map for `EventRegister`, `EventWrite*`, `EventUnregister`.
 Finds `EventRegister` call sites and extracts provider GUIDs from the first argument (RCX
 via LEA/MOV for x64; first push for x86). Cross-references GUIDs against 15 known Windows
 security providers including Security-Auditing, PowerShell, Antimalware-Engine, RPC, DCOM.
 Counts `EventWrite*` call sites. Flags a detection gap when providers register but never
 write events.

- **RPCServerAnalyzer** (`ablation/analyzers/rpc_server_analyzer.py`): Windows RPC server
 endpoint analysis. Finds `RpcServerRegisterIf*` call sites. Reads `RPC_SERVER_INTERFACE`
 struct at the first argument to extract interface UUID and transfer syntax UUID. Extracts
 auth level from `RpcServerRegisterIfEx` second argument. Finds `RpcServerUseProtseqEp*`
 call sites and reads endpoint strings UTF-16LE + ASCII. Flags unauthenticated interfaces
 RPC_C_AUTHN_LEVEL_NONE as HIGH with CWE-306.

- **COMAttackSurfaceMapper** (`ablation/analyzers/com_attack_surface_mapper.py`): COM attack
 surface analysis. Detects COM server DLLs via `DllGetClassObject` export. Scans `.rdata`
 and `.data` for GUID strings in `{...}` format. Finds `CoCreateInstance*` call sites and
 extracts CLSID arguments. Detects COM marshaling imports (`CoMarshalInterface*`) and
 IDispatch automation (`Invoke`/`GetIDsOfNames`). Flags COM servers with CLSID references
 as hijacking surface MEDIUM, CWE-426; marshaling as deserialization risk MEDIUM, CWE-502.

- **PDBSymbolIntegrator** (`ablation/analyzers/pdb_symbol_integrator.py`): PDB symbol file
 parser and NameRegistry integrator. Reads `IMAGE_DEBUG_TYPE_CODEVIEW` entry to extract
 RSDS record PDB GUID, age, filename. Builds Microsoft symbol server URL. Fetches PDB via
  `urllib.request` with caching. Parses MSF 7.0 container: superblock, stream directory
 reconstruction, DBI stream for public symbols stream index, `S_PUB32` CodeView records for
  `{offset: name}` mappings. `inject_into_context(ctx)` calls `ctx.set_name(va, name, source='pdb')`.

- **WindowsPoolTaintTracker** (`ablation/analyzers/windows_pool_taint_tracker.py`): kernel
 pool allocation taint tracking. Finds `ExAllocatePool*` call sites (8 variants including
  `ExAllocatePool2`/`ExAllocatePool3`). Extracts size argument RDX in x64 fastcall.
 Finds `RtlCopyMemory`, `memmove`, `memcpy`, `RtlMoveMemory` copy sinks. Pairs allocation
 sites with copy sites where the same register carries the size to both without an intervening
 comparison. Flags unvalidated pairs as HIGH with CWE-122.

---

## v2.43.0

- **FORGE** (`ablation/analyzers/forge.py`): redesigned audit gate: no subprocess, no API key.
 - **Result cache** (`_ForgeCache`): persists audit results to `~/.ablation/forge_cache.json`.
 Key is `sha256system_prompt[:16] + ":" + sha256file_bytes[:16]`. Cache hit on an
 unchanged module returns the `ForgeReport` instantly. Any change to the SOP file or the
 module source invalidates the entry. Lazy load on first use. Atomic writes via `.tmp` rename.
 - **ForgeAuditRequired exception**: `audit_module()` raises this on cache miss instead of
 calling `claude --print` in a subprocess. The audit runs inline in the Claude Code session, 
 read the file, apply the 10-section SAFE CODE review, call `FORGE.record_result()` to cache.
 No subprocess, no backgrounding, no Anthropic API key.
 - **FORGE.record_resultpath, findings, summary**: new classmethod. Stores the result of an
 inline audit in the cache. `findings` accepts `list[ForgeFinding]` or `list[dict]`. Future
    `audit_module()` calls return the cached result instantly.
 - **Removed dead SDK path and streaming path**: the `anthropic` SDK branch, `subprocess` import,
    `_STREAM_PATH`, and `_run_via_claude_cli` are gone. Removed dead helper functions
    `_parse_json_findings`, `_parse_prose_findings`, `_extract_summary` no callers after redesign.
 - CLI `module` and `register` commands now print a clear how-to message on `ForgeAuditRequired`
 exit code 2 instead of an unformatted traceback.
 - `_extract_subsystem_path` in `kernel_module_subsystem_classifier.py`: fixed first-vs-last
 "kernel" component bug, now uses `indices[-1]` instead of `next(...)` so paths like
    `/home/kernel/linux/.../kernel/net/mac80211/mac80211.ko` classify correctly.

---

## v2.42.0

- **ScanResultVersionCache** (`ablation/analyzers/scan_result_version_cache.py`): version-aware
 persistent cache for any ablation scanner that implements `from_path(path).scan()`.
 - Cache key: scanner source SHA-256[:16], file abspath, mtime_ns, size, sha256 prefix[:16].
 Invalidates automatically when the scanner source changes or the target file changes.
 No manual version bumping required.
 - Fast path on cache hit uses stat only mtime_ns + size prefix scan. A batch of 1096
 cached `.ko` files costs 1096 stat calls, not 1096 file reads.
 - Atomic writes via `.tmp` rename. Cache file at
    `~/.ablation/cache/scan_results/<ClassName>.json`.
 - `get_or_scan(path, force=False)`, `scan_batch(paths)`, `is_cached(path)`, `evict(path)`,
    `cache_stats()`, `report(stats)`. Works with any scanner.
 - Fixes the stale-result class: kernel module sweeps produced silently wrong results after
 scanner updates (S35 discovery, 23 modules missed because sweep_kernel_modules_results.json
 predated the sltui variant and OR commutativity fix).

- **KernelModuleSubsystemClassifier** (`ablation/analyzers/kernel_module_subsystem_classifier.py`):
 infers attack surface from a Linux kernel module's path in the standard
  `lib/modules/<version>/kernel/` layout.
 - 26 rules, most-specific first. Returns `KernelModuleClassification` with `attack_surface`,
    `subsystem`, `network_reachable`, `confidence`, and `rule_matched`.
 - Surfaces: PROXIMITY mac80211, wireless, NETWORK-cluster (dlm), NETWORK (net/), LOCAL-USB,
 LOCAL-HARDWARE-ISDN, LOCAL-HARDWARE-MEDIA, LOCAL-HARDWARE-SAS, LOCAL-HARDWARE-SCSI,
 LOCAL-DRM, LOCAL-DEV-ACCESS (sound/), LOCAL-HARDWARE, LOCAL.
 - `classify(path)`, `classify_batch(paths)`, `report(results)`.
 - Fixes manual attack surface annotation for every kernel module finding. Before this module,
 every `.ko` finding required looking up the kernel source tree manually (S35: 28 findings
 across 20 modules, all annotated by hand).

## v2.40.0

- **CMDBSurfaceMapper** (`ablation/analyzers/cmdb_surface_mapper.py`): forward-taint
 CMDB attack surface mapper for x86-64 FortiWeb/FortiOS binaries.
 - Phase 0.5 of the Fortinet RE methodology: enumerate `cmf_query_create()` call sites,
 extract table_id from rdi (supports `mov edi/rdi, imm` and `xor edi, edi`),
 then flag functions that co-locate CMDB access and exec-sink calls.
 - Correct VA→file-offset mapping via lief section table; validates x86-64 `e_machine`
 at entry; fails fast on non-CMDB binaries cmf_query_create absent from PLT.
 - Single-pass disassembly per function (create + field reads + exec sinks collected
 simultaneously); window bounded by next function start, capped at 8192 bytes.
 - `from_path(elf, extra_sinks=, extra_tables=, verbose=)` and
    `from_context(ctx)` constructors.
 - Report explicitly marks all exec-reach flags as co-location only; directs analyst
 to SinkArgClassifier + TaintTracker for confirmed data-flow verification.
 - 19 unit + integration tests; integration baseline: cmdbsvr 7.4.3 → 19 tables,
 libcmdb_plugin.so 7.4.3 → exec-reach present FWB-KRB-1 origin signal.
 - Origin: FWB-KRB-1 CONFIRMED (FortiWeb 7.4.3, CVSS 7.2): backward TaintTracker
 missed this because the CMDB abstraction blocked the trace; forward mapper found
 the exec-reach table in the first run.

## v2.39.0

- **I386AbsoluteXrefScanner** (`ablation/analyzers/i386_absolute_xref_scanner.py`): i386
 absolute-address string xref scanner for ELF32 binaries.
 - x86-32 encodes data references as 4-byte LE absolute immediates; the existing RIP-relative
 scanner produces near-zero results on i386 21 pairs on a 675KB binary vs 548 correct.
 - Same numpy stride-trick window scan as the x86-64 scanner; target VA = raw u32 value
 no displacement arithmetic.
 - `from_path(path)` / `from_context(ctx)` construction; `scan_full()` → `XrefResult`;
    `inject(ctx)` populates `ctx._str_xref_idx` and `ctx._func_str_idx` in-place.
 - `BinaryContext._build_string_xref_index` now dispatches to this scanner for `x86_32` arch.
 - Pure-Python fallback when NumPy is unavailable.
 - ELF32 only PE32 excluded: too many false positives from vtable/jump-table entries.
 - Validated on wsconv (AlphaSmart Dana): 934 string VAs, 548 xref pairs, 153 unique functions.
 - Docs: `docs/reference-modules/core.md` (new I386AbsoluteXrefScanner section).

## v2.38.0

- **pe_sweep.py** (`sweeps/pe_sweep.py`): Windows PE32 (i386) semantic vulnerability sweep.
 - IAT extraction via lief PE parser as PLT equivalent (`_build_iat`).
 - x86-32 prologue detection: MSVC `55 8B EC` and GCC `55 89 E5` patterns.
 - Capstone `CS_MODE_32` function extraction with per-function string and call lists.
 - `.rdata`-only string index (prevents noise from writable `.data` segment).
 - Regex handles both `dword ptr [0xXXXX]` and `dword ptr ds:[0xXXXX]` IAT call forms.
 - 8 Windows/QuickTime-specific vulnerability profiles: `qt_heap_atom_parse`,
    `qt_rtsp_recv_overflow`, `qt_registry_plugin_load`, `qt_path_string_overflow`,
    `win_cmd_exec`, `win_format_string`, `qt_codec_intovf`, `qt_com_stream_overflow`.
 - CLI: single binary or directory scan; outputs `reports/sweep_pe_*.md`.
 - Docs: `docs/reference-modules/pe-sweep.md`.
 - Validated on `PlugInHelper.exe` (Apple QuickTime, 2002): 23 functions, 94 IAT entries,
 9 profiles hit above 0.30 including integer overflow and path string candidates.

## v2.37.0

- **PPC32PLTTracer** (`ppc32_plt_tracer.py`): verified import caller finder
 for PPC32 BE `.so` files.
 - `PPC32PLTTracer.find_callers(sym)` returns only call sites whose active
 r30 matches the `implied_r30 = plt_slot(sym) - thunk_disp`, eliminates
 the cross-compilation-unit false positive class where shared thunk VAs
 route to different PLT slots from different r30 contexts.
 - `batch_scandirectory, sinks` runs the verified scan over every ELF in
 a directory; returns `{filename: {sym: [PLTCallSite]}}`.
 - `batch_sweepdirectory, sinks` quick import-surface scan (no call-site
 detail), compatible with `SinkArgClassifier.batch_plt_intersect` results.
 - `PPC32ELF` helper: thin lief + capstone wrapper with `disasm`,
    `print_disasm`, `plt_slot`, `find_bl_callers` for workspace use.
 - Validated against CE6810 sessions 28–31: 184 apparent dangerous call
 sites across 7 modules reduced to 8 confirmed by r30 check; all four
 SESSION_28/29 ground-truth entries confirmed exact match.

---

## v2.36.0

- **PPC32GOT2Resolver: three hardening improvements** (`ppc32_got2_resolver.py`)
 - **Fix 1: per-function r30 floor:** `resolve()` now accepts an optional
    `fn_starts: List[int]` parameter (sorted function entry VAs, e.g. from the
 ELF export table). When provided, `_r30_at` rejects any BCL setup site
 whose VA precedes the calling function's entry VA, preventing cross-CU r30
 inheritance at function boundaries in stripped binaries.
 - **Fix 2: GOT2 range validation:** `__init__`, `from_path`, and
    `from_sections` now accept optional `got2_va` / `got2_size` parameters.
    `from_path` extracts `.got2` automatically via lief.  Any resolved
    `entry_va = r30 + disp` that falls outside `[got2_va, got2_va + got2_size)`
 is rejected with reason `entry_va_outside_got2` rather than silently reading
 whatever happens to be at that address.
 - **Fix 3: generalised r30 setup detection:** `_find_r30_setups` now uses a
 sliding-window scan (up to 16 instructions for MFLR r30, up to 6 more for
 ADDIS, up to 6 more for ADDI) instead of checking fixed offsets. Handles a
 third compiler-generated variant found in Huawei CE6810 e500mc modules where
 up to 8 frame spills appear between BCL and MFLR r30. `_is_stw_r1` helper
 removed (superseded by the general `_clobbers_r30` check).
 - All three fixes are backward-compatible.

---

## v2.35.0

- **PPC32TaintTracker: multi-segment `_va_to_slice` fix** (`taint_tracker_ppc32.py`)
 - **Bug**: `_va_to_slice` used a single-segment linear formula
 (`file_off = text_off + (va - text_va)`) which gave file offsets 0x10000 bytes
 too high for any VA in the second LOAD segment (rw-, `.got2`/`.data`). The
 S6720EI binary has two PT_LOAD segments where segment[1] (VA `0x1014b000`,
 file `0x13b000`) has a different VA→file gap than segment[0]. Reads via
    `_va_to_slicegot2_va, 4` returned garbage from `.data` instead of the
    `.got2` contents.
 - **Fix**: new `_load_segments_raw()` method reads all PT_LOAD entries from raw
 ELF program headers and populates `self._load_segs` as a `[va, foff, filesz]`
 list. `_va_to_slice` now searches this list; falls back to the legacy single-
 segment path only when segment parsing fails. Called from `_load_elf()` before
    `_build_got2_resolver()`.
 - **Impact**: `_build_got2_resolver()` was already correct (uses `got2_foff`
 from section headers directly); function disassembly was always correct (all
 code in segment[0]). The bug only affected callers that read GOT2/data VAs
 through `_va_to_slice`, e.g., resolving internal function pointers from the
 second LOAD segment. Internal function targets in `fn@0x10031800` now resolve
 to `0x100540d0`, `0x100526c4`, `0x10052cd0` (previously read as `0x03030000`
 etc.).

## v2.34.0

- **PPC32TaintTracker: GOT2 PIC support for Huawei/embedded Linux** (`taint_tracker_ppc32.py`)
 - **LIEF vendor-reloc bypass**: LIEF discards Huawei relocation type `0x40000054` and
 maps `_plt` to `.plt section` VAs wrong range. `_load_plt_from_dynsym_raw()` now runs
 unconditionally, loading SHN_UNDEF dynamic symbols directly from raw ELF headers to get
 the correct PLT stub VAs. SHN_UNDEF filter added to exclude internal symbols.
 - **Per-function r30 map**: pre-computes GOT2 PIC base register for all 2241 functions.
 Two bugs fixed: `lr_val` was `mflr_addr + 4` off-by-4 from bcl mechanics; prologue
 window was 32 bytes 8 instructions, extended to 64 bytes 16 instructions to cover
 prologues with `stmw`/`stw r30`/`stw r31` before the `bcl`.
 - **677 GOT2 VA→name entries** populated for S6720EI bootloader previously 0.
 - **`crclr cr1eq` transparent handling**: GCC PPC32 emits this varargs indicator between
    `mtctr` and `bctrl`. The 2-instruction look-back now uses `prev3` to recover the
    `lwz+mtctr` pair when `prev1` is a CR instruction; raises resolved calls from 12/59
 to 45/59 in test function.
 - **LWZ stale-taint fix**: load from a non-tainted base register now explicitly clears
 the destination's taint (was silently preserving prior taint, causing false positives
 when a GOT2 pointer load followed a source call).
 - **New sinks**: `execl`, `execle`, `execlp`, `strcpy_s`, `strcat_s`, `sprintf_s`,
    `snprintf_s`, `memcpy_s` Huawei secure-string variants, heavily used in Huawei boot ROM.
 - **New doc**: `docs/reference-modules/ppc32-taint-tracker.md`

## v2.33.0

- **TencentOS kernel modules sweep: 14 findings across 1096.ko files** targets, not in repo
 - Swept all 1096 kernel modules from `kernel-modules-6.6.119-52.9.tl4` with LA64MaxNotMinScanner + LA64HeapVulnScanner
 - **6 CONFIRMED HIGH** F-037..F-042: `mlx5_ib_post_send` ×2 (RDMA), `hidp_raw_request` BT proximity, `tcmu_copy_data` (remote iSCSI), `qedi_ll2_recv_thread` (remote iSCSI), `brcmf_cfg80211_join_ibss` (WiFi + 3× memcpy)
 - **2 PLAUSIBLE** F-043..F-044: `rds_info_copy` LOCAL getsockopt, `btusb_setup_qca_download_fw` USB BT firmware
 - **3 PLAUSIBLE_LOW** F-045..F-047: ntb_tool debug ×2, mpt3sas hardware event
 - **3 ELIMINATED** F-048..F-050: hso_resume power mgmt, qla2xx sysfs stats, snd-cs46xx audio
 - All 14 patterns byte-verified; all memcpy sinks confirmed via `.rela.text` R_LARCH_B26 entries
 - Fixed ET_REL VA bug: `pattern_va = text_file_off + section_offset`; rela lookup uses section-relative `r_offset`
 - Root cause: same GCC 12.3.1.7-1.tl4 max-not-min codegen bug as F-029..F-034; ring-0 context elevates severity
 - RE module docstring updated to reflect extended status

## v2.32.0

- **TencentOS LoongArch64 RE: full corpus survey complete** targets, not in repo
 - `GNU_EFI_ANALYSIS` block added to RE module for gnu-efi-3.0.17-5.tl4 26 PE32+ EFI app binaries
 - Classification: PLAUSIBLE_LOW: GCC 12.3.1.7-1.tl4 max-not-min pattern confirmed same libgnuefi.a CU in all 26 apps; BL target at VA 0xb8763c is an unresolved PE32+ relocation placeholder outside text section; sink identity unverifiable without runtime relocation; dev-only package not deployed on production servers
 - Language-Toolchains survey complete: golang-bin/libgccjit/cargo/rust all swept; clang-analyzer is Python/shell only; libatomic-static 65 object files → 0 findings on both scanners
 - Firmware directory excluded: all packages are peripheral firmware blobs (WiFi, GPU, audio DSP) in non-LoongArch64 ISAs
 - RE module docstring updated: "9 CONFIRMED | 27 ELIMINATED | 1 PLAUSIBLE_LOW"

## v2.31.0

- **`ARM64FgetsFdDiscriminator`: FILE* provenance post-processor for ARM64TaintTracker** (`analyzers/arm64_fgets_fd_discriminator.py`, new)
 - Post-processes `TaintFindingARM64` results to classify `fgets`-sourced findings by whether the FILE* argument (x0) came from a file-open call (`fopen`/`fopen64`/`freopen`/`tmpfile`) or a socket call (`socket`/`accept`/`accept4`).
 - Detection algorithm: lightweight backward slice from func_va to the `bl fgets` site; tracks x0 provenance state through `bl` calls (file-open → `"file"`, socket → `"socket"`, `fdopen` → propagates fd class), `mov` propagation, and SP-relative `ldr`/`str` stack spills. At the fgets call site, resolves x0 class: `"file"` → severity downgraded to `"LOW"`; `"socket"` stays `"HIGH"`; `"unknown"` stays `"HIGH"` conservative; CLEAN not modified → `"file"` static/global FILE* from init.
 - Returns `FgetsClassifiedFinding` wrapper with `fd_class` and computed `severity` fields; original finding unchanged.
 - Also exports `ARM64TaintTracker` and `TaintFindingARM64` from the analyzers package were previously only accessible via direct module import.
 - Gap origin: TencentOS ARM64 config-parsing daemons produced 47 fgets findings at HIGH; 41 are file-class FPs. Discriminator recovers true-positive signal.
 - Validation corpus: 94 AArch64 binaries; 41/41 file-class findings confirmed as config-file parsing via manual trace; 0 false network classifications.
 - Docs: `docs/reference-modules/vuln-scanners.md` ARM64FgetsFdDiscriminator section added.

## v2.30.0

- **`LA64MaxNotMinScanner`: PE32+ mode and OR commutativity fix** (`analyzers/loongarch64_max_not_min_scanner.py`)
 - `from_pe32plus(data, image_base=0)` classmethod: loads a UEFI PE32+ DXE/PEIM module directly. Parses the PE32+ section table to find the first code section, computes a file-offset bias so the existing `_words_at()` address machinery works without copying section data. No lief dependency for PE32+ path.
 - PE32+ has no PLT/GOT. `_check_lookahead()` enters arg-register feed mode when `self._pe32plus` is True: any `bl` or `jirl $ra,...` call where the max-not-min result is live in `$a0`–`$a7` produces a finding with `sink_name="<direct>"` or `"<indirect>"` and `sink_arg` set to the ABI register name. Confirm callee manually (AllocatePool/CopyMem arrive via EFI Boot Services Table pointers through `jirl`).
 - **OR commutativity fix**: the four-instruction sequence check previously required `or Rout, Rtmp2, Rtmp1` exactly. GCC may also emit `or Rout, Rtmp1, Rtmp2` commuted. Both encode the same `max(Ra,Rb)`. Changed the check to `{rj, rk} == {rtmp1, rtmp2}` set equality. This was a silent miss on every binary where GCC chose the commuted ordering: validated on TencentOS EDK2 PE32+ modules.
 - Validation: 87 DXE modules from `edk2-loongarch64-fw` (TencentOS Server 4.6, `QEMU_EFI.fd`). 63 sink-proximate findings across 26 modules. Highest-risk module: TlsDxe 13 findings, network-reachable in PXE/HTTP-boot, no ASLR. ELF regression clean existing libstd findings unaffected.
 - Docs: `docs/reference-modules/vuln-scanners.md` PE32+ mode section added; `CLAUDE.md` tool table and quick-reference updated.

## v2.29.0

- **`loongarch_decoder_v2`: KASAN/KCOV-aware LoongArch64 decoder** (`analyzers/loongarch_decoder_v2.py`, new)
 - `LoongArchDecoderV2` extends `LoongArchDecoder` (V1) with a two-pass semantic layer modeled on the Cifuentes & Sendall 1998 SSL Semantic Specification Language idiom-recognition architecture.
 - **Pass 1: BL tagging**: every `bl` whose resolved target VA appears in the instrumentation VA set gets `is_instrumentation=True`. The VA set is extracted from kernel `System.map` via `from_system_map(path)`, matching any symbol with prefix `__asan_`, `__kasan_`, or `__sanitizer_cov_`.
 - **Pass 2: preamble walk**: from each tagged BL, walk backwards up to 6 instructions and tag KASAN shadow-address computation instructions (`srli.d`, `lu12i.w`, `lu52i.d`, `addi.d`, `ld.b`, `andi`, `slti`, `sltui`, `add.d`) as `idiom="kasan_shadow"`. Stops at calls, branches, stores, or function start. Recovers the 4–6 instruction KASAN check idiom observed in TencentOS 4.6 kernel 6.6.119-52.9.tl4+debug.
 - `LoongArchFrameV2` extends `LoongArchFrame` with `is_instrumentation: bool` and `idiom: str` fields.
 - `decode_frames_v2()` returns a list random-access required for pass 2. `decode_frames_clean()` is the iterator interface that filters `is_instrumentation=True` frames.
 - `count_instrumentation()` returns `{total, instrumentation, real, pct_instrumentation}`: measured ~40% overhead on `kvm_eiointc_write` 208 instructions, 84 ghost calls.
 - Theoretical basis: the V1/V2 split maps onto the UQBT paper Cifuentes & Van Emmerik 2000: V1 is the SLED pass instruction encoding → boundary + operands, V2 is the SSL pass instruction windows → named semantic units.

## v2.28.0

- **`abc_decompiler`: short-circuit evaluation merging** (`_merge_short_circuit`, Cifuentes 1995 Figure 7; Cifuentes/Simon 1998 §5.2)
 - Pre-structuring pass that runs between `_parse_blocks` and `_cfg_emit` inside `_structure_cfg`. Collapses consecutive conditional basic blocks that share the same `goto_tgt` into a single block with a `||`-merged condition.
 - Pattern: `bb[i].term_type == 'cond'` AND `bb[i+1].term_type == 'cond'` AND same `goto_tgt` AND `bb[i+1].label is None` AND `bb[i+1].stmts == []`. The second block must have no label no external entry and no stmts no side effects between the two branch points.
 - Runs iteratively to handle chains of three or more consecutive conditions (e.g. `if(a) goto L; if(b) goto L; if(c) goto L` → single block with `((a) || (b)) || (c)`).
 - After merging, all block indices are recomputed and `lidx` is rebuilt so the existing `_try_while`/`_try_if` patterns receive a clean block list.
 - `_negate` fixed: compound conditions containing `||` or `&&` are now always wrapped in `!()` rather than operator-flipping a sub-expression inside the compound which produced semantically incorrect negations.
 - Cifuentes/Simon 1998 §5.2 explicitly names short-circuit recovery as a known gap that produces excess `goto` statements; this pass closes that gap for the common same-target pattern generated by ArkTS `&&`/`||`.

## v2.27.0

- **`abc_decompiler`: control flow structuring pass** (`_structure_cfg`, `_BB`, Cifuentes §6.6.1/§6.6.2)
 - Runs after `_propagate_acc` on the flat `label+goto` statement list. Parses the list into `_BB` basic blocks at label and branch boundaries, builds a `label → block_index` map, then applies three structural patterns recursively.
 - **While loop** (§6.6.1): header block has a label, ends with `if exit_cond goto L_after`, and some later block ends with `goto L_head` (back-edge detected by position: `label_idx[target] <= source_idx`). The exit condition is negated to produce `while loop_cond { body }`. The latching block's terminal goto is suppressed.
 - **If/else** §6.6.2, Pattern A: conditional block ends with `if (cond) goto L_else`; last then-block ends with `goto L_end`. Emitted as `if (!cond) { then } else { else }`.
 - **Simple if** §6.6.2, Pattern B: `if (cond) goto L_skip`; fall-through is the then-body. Emitted as `if (!cond) { body }`.
 - `_negate(cond)` flips the operator (`==↔!=`, `<↔>=`, `>↔<=`, strict variants) rather than wrapping in `!(...)` when possible.
 - Condition negation is required because ARK bytecode encodes branches as "jump-if-false" exits: the fall-through path is the then-branch, so the emitted condition is the negation of the jump condition.
 - Unrecognized patterns exception-handler targets, multi-exit loops, cross-region gotos fall back to raw `label+goto` output unchanged.
 - Verified on wechat.abc: 867/867 methods OK, 0 errors; 2 while loops structured, 227 if-bodies structured, 154 if/else pairs; 45 residual raw conditional gotos exception paths and non-reducible patterns.

## v2.26.0

- **`abc_decompiler`: accumulator copy-propagation pass** (`_propagate_acc`, Cifuentes §5.4.6)
 - Post-lift pass over the flat statement list. For each `_acc = EXPR` line: if the next substantive line's rhs does not contain `_acc` dead assignment, drop the line; if it contains `_acc` exactly once, substitute EXPR inline and drop the line; if it contains `_acc` multiple times, leave both lines.
 - Labels, blank lines, and comment-only lines are transparent for look-ahead purposes.
 - `_paren(expr)` adds parentheses when EXPR contains a binary operator, preserving precedence after inlining.
 - Removed the redundant `// = X` comment from `return _acc` emission: propagation now produces clean `return EXPR` directly.
 - Verified on wechat.abc: `_acc = Row // global; v6 = _acc` → `v6 = Row // global`; `_acc = Row.create; v6 = _acc` → `v6 = Row.create`; dead intermediate accumulator assignments eliminated across all 867 methods.
 - Sound within a single basic block. Cross-block propagation requires full ud-chain / liveness analysis future pass.

## v2.25.0

- **`abc_decompiler`: ARK Bytecode to JavaScript-like pseudocode decompiler** (`analyzers/abc_decompiler.py`, new)
 - `ABCDecompiler.decompile_methodmethod, code`: lifts a `CodeItem` to readable JS-like pseudocode via register-state accumulator tracking Durfina 2012 front-end/IR/back-end pipeline.
 - `decompile_classclass_name`: decompiles all methods whose class name contains the substring.
 - `decompile_all()`: iterator over every method with code in the file.
 - Register-state machine tracks `_acc` ARK accumulator and all virtual registers as expression strings; argument registers seeded as `a0..aN`.
 - Semantic tables covering ~40 instruction categories: binary ops (`add2/sub2/mul2/...`), unary ops (`neg/not/typeof/...`), property access (`ldobjbyname/stobjbyname/...`), global vars (`tryldglobalbyname/stglobalvar/...`), call instructions (`callarg0..callthis3/callrange/...`), object construction, function/class definition, conditional branches, lexical scope, module vars, iterators, generators, async.
 - Branch labels: `_branch_targets()` pre-scans all jumps and inserts `L_XXXX:` labels at target offsets.
 - `ABCParser.resolve_method_idx(n, region=0)` added: resolves property/global name `d`-kind operands through `IndexHeader.method_idx[]`. Property-access instructions (`ldobjbyname`, `stobjbyname`, `tryldglobalbyname`, `stglobalvar`, etc.) encode their operand as an INDEX into `method_idx`, not `class_idx` and not a raw file offset. Prior `_resolve_entity()` called `get_string(val)` directly, which returned "" for any index < 60 header size. Fix: route all property/global name operands through `resolve_method_idx(val)`.
 - Verified on wechat.abc: string loads resolve correctly (`"L@system.curves;"`); property names (`AudioCapturerManager`, `prototype`) resolve via method_idx.

## v2.24.0

- **`abc_disasm`: ARK Bytecode disassembler** (`analyzers/abc_disasm.py`, new)
 - Full 324-opcode ISA table embedded from ArkCompiler v13.0.0.0 `isa.json` 4 prefix groups: callruntime/deprecated/wide/throw.
 - `ARKDisasm.iter_insns(code)`: yields `ARKInstruction` per instruction; unknown opcodes emitted as single-byte `.data` to preserve alignment.
 - `disasm_methodmethod, code`: smali-style text with inline string annotations.
 - `find_calls(code)`: yields all call-site instructions.
 - `find_string_loads(code)`: returns `[insn, resolved_string,...]`. Resolves `lda.str N` via `ABCParser.resolve_class_idx(N)`: the 16-bit ID is an INDEX into `IndexHeader.class_idx`, not a raw file offset. Added `ABCParser.resolve_class_idx()` to `abc_parser.py`.
 - Key finding: dual-size opcodes (e.g. `getiterator` at 0x67 vs 0xab) use parallel `opcode_idx[i] ↔ format[i]` arrays in `isa.json`; naive iteration caused 138 false collisions, fixed by pairing arrays.
 - Verified: `func_main_0` in wechat.abc resolves `lda.str 0x21 → "L@system.curves;"` correctly.

## v2.23.0

- **`abc_parser`: HarmonyOS Ark Bytecode (ABC) parser: foundation of the HarmonyOS analysis layer** (`analyzers/abc_parser.py`, new)
 - Parses ABC binary format (ArkCompiler `libpandafile`) for versions v9–v13+, covering both dynamic (ECMAScript/ArkTS runtime) and static dialects.
 - 60-byte header with version-aware literal-array detection: `has_literal_in_header()` returns True for versions ≤ `[12,0,6,0]`.
 - Class body walker: reads MUTF-8 inline name strings, ULEB128 access/field/method counts, `ClassTaggedValues`, `Field12` items, and `MethodItem` records. Entity IDs are absolute file offsets.
 - `get_code(method)`: CodeItem parsing with all-ULEB128 prologue (`register_count + parameter_count + code_size + exception_handler_count`); confirmed from ArkCompiler `ark-rs/src/lowlevel/bytecode.rs`. The fixed u16/u32 layout often cited in docs is the static dialect only.
 - Security API: `find_native_methods()`, `find_methods_by_name()`, `find_methods_in_class()`, `find_string_refs_in_code()`, `iter_class_info()`, `summary()`.
 - Verified on wechat.abc v12.0.6.0 (356 KB): 39 classes, 867 methods, all `get_code()` calls succeed.
 - Docs: `docs/reference-modules/harmonyos.md` (new); `docs/INDEX.md` updated.

---

## v2.22.0

- **`dwarf_loongarch64`: follow `DW_AT_abstract_origin` / `DW_AT_specification` for LTO-compiled binaries**
 - `extract_debug_funcs()` now builds a flat `{offset: DIE}` map for each ELF and resolves names via `_resolve_name()`, which walks `DW_AT_abstract_origin` and `DW_AT_specification` chains before giving up. GCC LTO emits concrete function instances with no `DW_AT_name`; the name lives in the abstract definition DIE. Without this fix, all LTO-compiled functions returned empty-string names. With fix: all 431 functions in `libtss2-fapi.so.1.0.0` (TencentOS 4.6) now resolve correctly 0 unnamed. Surface exposed by sweeping the TencentOS corpus.

- **LoongArch64 PLT header size fix (`elf_parser.py`, `taint_tracker_loongarch64.py`)**
 - LoongArch64 emits a 2-slot (32-byte) PLT header; `elf_parser.py` and the tracker's pyelftools path both assumed a 1-slot (16-byte) header. This shifted every PLT symbol assignment one position early, causing systematic sink mislabeling (e.g., `fclose` reported as `strcpy`, `__stack_chk_fail` as `execvp`).
 - Fix: `elf_parser.py` `get_plt_got_table()` now starts `plt_idx=2` when `e_machine == EM_LOONGARCH`; tracker pyelftools path changed from `enumerate(start=1)` to `enumerate(start=2)`.
 - Verified via `pcaddu12i` GOT cross-check: `PLT@0x220` → `GOT@0xef2a0` → `rela[0]=fcntl` for all 38 stubs checked. All prior LoongArch64 findings F-001 through F-006 were false positives from this bug and have been updated to ELIMINATED.

---

## v2.21.0

- **LoongArch64 Steps 8–10: tests, CLI, and package exports**
 - `tests/test_taint_loongarch64.py`: unit tests covering ALU propagation, `andi` bound semantics, `$sp` rebase + load/store roundtrip, syscall source/sink/escalation, `ertn`/`break` termination, two-label union, and callee-saved preservation.
 - `cli.py`: `ablation loongarch64 [--interprocedural] [--depth N] [--full]` and `ablation loongarch64-decode [--frames] [--base N] [--limit N]` subcommands. `--full` selects `from_path_full()` with `.eh_frame`/DWARF/BTF enrichment.
 - `analyzers/__init__.py`: exports `LoongArchDecoder`, `LoongArchFrame`, `LoongArch64TaintTracker`, `TaintFindingLA64`, `LOONGARCH_ESCALATION_NAMES`, `LOONGARCH_SYSCALL_TABLE`, `loongarch_classify_syscall`, `extract_eh_frame_starts`, `extract_debug_funcs`, `extract_btf_funcs`.
 - `docs/INDEX.md`: updated LoongArch64 row description.

---

## v2.20.0

- **LoongArch64 Step 7: syscalls, kernel traps, and exception paths** (`analyzers/syscall_loongarch64.py`, new; `cfg_loongarch64.py`, `taint_tracker_loongarch64.py` updated)
 - `syscall_loongarch64.py`: full asm-generic/unistd.h syscall table 318 entries, Linux 6.6. Three classification tracks: `SYSCALL_SOURCES` (taint `$a0` on return: read/recvfrom/recvmsg/getrandom/etc.), `SYSCALL_SINKS` CRITICAL/HIGH: execve/execveat/bpf/ptrace/kexec etc., `SYSCALL_ESCALATION` setuid/setgid family. Kernel-space function counterparts: `KERNEL_SOURCES` copy_from_user family, `KERNEL_SINKS`, `KERNEL_ESCALATION` commit_creds/prepare_kernel_cred.
 - `cfg_loongarch64.py`: `ertn` and `break`/`dbcl` added as no-successor terminators.
 - `taint_tracker_loongarch64.py`: `_SOURCE_NAMES`/`_SINK_NAMES` expanded with kernel-space counterparts; `_ESCALATION_NAMES` frozenset added. `_handle_syscall_frame()` reads `$a7` from constant-folding table for precise source/sink/escalation classification; unknown `$a7` conservatively clobbers caller-saved. Both `_scan_func_binary()` and `run_interprocedural()` handle `syscall`, `ertn`, and `break`/`dbcl` frames.

---

## v2.19.0

- **LoongArch64 Step 6: DWARF, CFI, and BTF function-boundary enrichment** (`analyzers/dwarf_loongarch64.py`, new)
 - `extract_eh_frame_starts(path)`: FDE `initial_location` from `.eh_frame`; present in all GCC-compiled stripped binaries. Recovers leaf functions and tail-call-optimised bodies missed by the `addi.d $sp` prologue heuristic.
 - `extract_debug_funcs(path)`: DW_TAG_subprogram `low_pc`/`high_pc` from `.debug_info`; handles both absolute and relative byte-count `high_pc` forms. Returns `{va: name, end_va}`.
 - `extract_btf_funcs(path)`: `.BTF` type records + `.BTF.ext` `func_info` section; gives function name→VA for Linux kernel modules that lack `.symtab`.
 - `LoongArch64TaintTracker.from_path_full()`: merges all three sources into `_syms` and stores DWARF end VAs in `tt._dwarf_ends`. Both `run()` and `run_interprocedural()` prefer DWARF `high_pc` over the next-function-start approximation when available.

---

## v2.18.0

- **LoongArch64 Step 5: PLT/GOT resolution + R_LARCH_\* constants**
 - `elf_parser.py`: added `R_LARCH_NONE/32/64/RELATIVE/COPY/JUMP_SLOT/TLS_DTPMOD32/64/TLS_DTPREL32/64/TLS_TPREL32/64/IRELATIVE` constants (psABI v2.30 / binutils loongarch.h).
 - `taint_tracker_loongarch64.py`: `_load_elf()`: fixed three broken attribute accesses in the `ELFParser` branch (`little_endian`→`endian=="<"`, `section_by_name`→`get_section`, `sym.name/value`→`sym["name"]/sym["st_value"]`); the branch now actually runs instead of silently falling through to pyelftools. Both branches now merge PLT stub addresses VA→imported symbol name into `syms` from `get_plt_got_table()` / `.rela.plt`, so every `bl <plt_stub>` call resolves to the exact imported function name rather than the ±16-byte `_PLT_TOL` heuristic.

---

## v2.17.1

- **`LibraryInventory` bug fixes** (`analyzers/library_inventory.py`): seven correctness bugs fixed after code review.
 - **`.plt.sec` support**: `classify_internals()` now scans both `.plt` and `.plt.sec`. Android NDK r23+ with BTI places real PLT stubs in `.plt.sec`; previously, `plt_map` was always empty on modern NDK targets and every function clustered as `pure-internal` silently.
 - **Wrong delta for same-label symbols**: the scoring loop previously looked up the delta of the first `_PLT_CRITICAL_IMPORTS` entry whose label matched: so `ssl_log_secret` (delta=2) was scored as +3 because `SSL_CTX_set_keylog_callback` (delta=3) shares the `[TLS-KEYLOG]` label. Score bonus is now computed per matched needle during detection and carried forward as `plt_score_bonus`, not re-derived at scoring time.
 - **Multi-symbol additive scoring**: the label deduplication that prevented `SSL_CTX_set_keylog_callback` (+3) and `ssl_log_secret` (+2) from both contributing is replaced by per-needle deduplication. Each distinct matched needle contributes its delta once.
 - **Separated try/except**: the JNI loop and PLT detection loop now each have their own try/except. A None-named symbol causing AttributeError in the JNI loop no longer silently zeroes out `plt_hooks`.
 - **struct bounds guard in BL scan**: `range(0, len(traw), 4)` replaced with `range(0, len(traw) - 3, 4)` to avoid `struct.error` on non-4-byte-aligned content.
 - **IRELATIVE skip in RELA parsing**: entries with `sym_idx == 0` ifunc resolvers with no symbol are now skipped; previously, an empty string was written into `got_to_sym`, which could corrupt PLT cluster labels.
 - **text_end clamped to actual content**: `text_end = tv0 + text.size` replaced with `min(text.size, len(traw))` to prevent phantom VAs when `text.size > lentext.content`.
 - **Exact symbol match**: `needle in sym_name` substring check replaced with `sym_name == needle or sym_name.startswith(needle + '@')` to avoid false positives from wrapper names (e.g., `frida_ssl_log_secret_interceptor`).
 - **Consistent `plt_hooks` formatting** in `report()` high-risk summary: was rendering as Python list repr; now uses `' '.join()` matching the table column format.
- **`docs/INDEX.md`**: added `LibraryInventory` to the Android/APK module row was missing since v2.16.0.

---

## v2.17.0

- **`LibraryInventory` PLT hook and TLS keylog detection** (`analyzers/library_inventory.py`): adds `plt_hooks: List[str]` field to `LibInventoryEntry`. Six critical symbol patterns are now detected in both dynamic imports and statically-linked re-exports: `SSL_CTX_set_keylog_callback` (`[TLS-KEYLOG]`, +3), `ssl_log_secret` (`[TLS-KEYLOG]`, +2), `ssl_log_rsa_client_key_exchange` (`[TLS-KEYLOG]`, +2), `bytehook_hook_all` (`[PLT-HOOK]`, +2), `bytehook_hook_single` (`[PLT-HOOK]`, +2), `shadowhook_hook_sym_name` (`[PLT-HOOK]`, +2). The score delta from each matching import is added to the security score capped at 10. `report()` shows detected labels inline per row; the high-risk summary also lists hook labels.

- **`LibraryInventory.classify_internals()`** (`analyzers/library_inventory.py`): new static method. Groups ARM64 internal functions by their PLT call signature (first 6 distinct PLT symbols called, joined with `+`). Returns `{label: [va,...]}`. Functions with no PLT calls cluster as `pure-internal`. Requires `capstone`. Replaces the per-session `defaultdict` cluster scripts written during engagements.

---

## v2.16.0

- **`LibraryInventory`** (`analyzers/library_inventory.py`): batch triage scanner for directories of native ELF `.so` files. `LibraryInventory.from_dir(path).scan()` returns a `List[LibInventoryEntry]` sorted by security score, one entry per library: `size_kb`, `arch`, `exports`, `internal` ARM64 BL-target count, `jni` Java_* exports, `has_jni_on_load`, `security_score` (0-10), and a `security_strings` sample. `report(entries)` prints a formatted triage table; `security_entries(entries, min_score=3)` filters to libraries worth detailed review. Security score weights credential-field format strings (+3), credential names (+2), crypto primitive strings (+1), JNI surface size, and internal function density. Replaces the ad-hoc BL-target enumeration loops written per engagement.

---

## v2.15.2

- **`WindowAnalyzer` ARM64 PLT resolver** (`analyzers/window_analyzer.py`): added `_build_plt_arm64()` method that parses ARM64 PLT stubs (`ADRP x16 / LDR x17, [x16, #imm] / ADD x16 / BR x17`, 16-byte entries) and maps each stub VA to its symbol name via `.rela.plt`. Previously, all `bl` instructions on ARM64 binaries produced no PLT annotation; now they resolve inline (e.g., `PLT -> std::string::push_back`). Supports both full 4-instruction stubs and handles the 2-slot trampoline at the PLT start.

---

## v2.15.1

- **`WindowAnalyzer` ARM64 fix** (`analyzers/window_analyzer.py`): use `capstone.CS_ARCH_ARM64` instead of `capstone.CS_ARCH_AARCH64`; the latter was removed in Capstone v5.x. ARM64 disassembly via `WindowAnalyzer.from_path()` now works on Capstone 5.x installs.

---

## v2.15.0

- **`HashAlgoDiscriminator`** (`analyzers/crypto_pattern_detector.py`): identifies hash algorithms from K-table and round-constant values extracted via ARM32 Thumb2 disassembly. Handles MOVW/MOVT pairs and LDR-literal pool loads. Covers MD5 64-entry K-table, SHA-1 4 round constants, SHA-256 8 init + 4 K constants, SHA-512 unique lower-half constants for disambiguation, and CRC32. Returns per-algorithm confidence scores.

- **`CustomCBCDetector`** (`analyzers/crypto_pattern_detector.py`): detects hand-rolled AES-128-CBC in ARM32 Thumb2 binaries without requiring symbol names or import tables. Scores four signals: BL inside a backward-branch loop (40 pts), 16-byte EOR/VEOR block (30 pts), MOV updating the LDRB base register (20 pts), pre-loop `.rodata` LDR (10 pts). Reports `CBCPattern` with confidence, block function VA, and chaining register when score >= 50.

---

## v2.14.3

- **`BinaryContext` kernel-space VA fix** (`analyzers/binary_context.py`):
  `np.int64(va)` and `np.array([...], dtype=np.int64)` both raise `OverflowError` on kernel-space addresses (VA > 2^63−1, e.g. `0xffffffff81000000`). Added two module-level helpers: `_va_to_i64()` for scalar VAs and `_va_arr_to_i64()` for VA sequences. Both use `ctypes.c_int64` / `uint64.view(int64)` to bit-cast without value conversion. Fixed six call sites across the x86-64 call graph builder, ARM32 call graph builder, and string xref scanner.

---

## v2.14.2

- **Flywheel hardening continued** 3 additional bugs fixed:
 - `PatternLibrary._merge_new_defaults()`: fixed double `save()`. The redundant `if added: self.save()` before the unconditional call caused two disk writes when new defaults were added. Reduced to one unconditional call, which also handles the schema_version bump-only case.
 - `PatternLibrary.list()`: `if tag:` replaced with `if tag is not None:`. Same class of bug as Bug 11 in `sweep()`. `list(tag="")` now filters to untagged patterns instead of showing all.
 - `PatternLibrary.sweep()`: Bug 11 fix verified across 4 scenarios (empty list, None, real tag, nonexistent tag). Concurrent `add()` is GIL-safe in CPython. Lock is released correctly after an `AttributeError` from a duck-typed non-registry.

## v2.14.1

- **Flywheel hardening** 10 bugs fixed via adversarial test suite:
 - `export_patterns()`: whitespace-only title no longer produces a leading `': '` in the query. Title is stripped before building the query string.
 - `export_patterns()`: descriptions made entirely of non-printing Unicode (e.g. zero-width spaces `U+200B`) are rejected. They pass SQLite `TRIM()` and Python `str.strip()` but fail `isprintable()`.
 - `export_patterns()`: `TRIM()` guard added to the WHERE clause so whitespace-only descriptions are excluded at the SQL level.
 - `export_patterns()`: query string is stripped of leading and trailing whitespace.
 - `PatternLibrary._load()`: a non-list `patterns` field no longer crashes on load. It falls back to defaults.
 - `PatternLibrary.save()`: acquires `self._lock`. Without it, an external save call could race with `ingest_from_registry()` and overwrite its in-progress results.
 - `PatternLibrary._lock`: upgraded from `threading.Lock` to `threading.RLock`. `ingest_from_registry()` holds the lock and calls `save()` internally. A plain Lock deadlocks on that path.
 - `FindingRegistry.__init__`: `check_same_thread=False` added to the SQLite connection. `export_patterns()` can now be called from a thread other than the one that created the registry.
 - `PatternLibrary._load()`: one broken pattern entry no longer wipes all valid patterns. Broken entries are skipped one at a time instead of triggering a full reset to defaults.
 - `Pattern.from_dict()`: extra fields in stored `PatternHit` dicts are filtered before construction. An unknown field from a newer version caused an uncaught `TypeError`.
 - `Pattern.from_dict()`: `PatternHit` entries with no `binary` field are skipped instead of crashing the parent `Pattern` load.

## v2.14.0

- **FindingRegistry flywheel** (`analyzers/finding_registry.py`, `analyzers/pattern_library.py`):
 Confirmed findings now feed future sweeps automatically. `FindingRegistry.export_patterns()`
 returns all confirmed findings as `{query, tag}` dicts tagged by CWE class.
  `PatternLibrary.ingest_from_registry(reg)` consumes them, deduplicates, and saves. Call it
 once at engagement start before `sweep()`. Idempotent: subsequent calls only add findings
 registered since the last ingest. No hard coupling between modules; `PatternLibrary` accepts
 any object with `export_patterns()`.

---

## v2.13.0

- **ZIM-BERT distillation** (`analyzers/version_delta_finetune.py`): Teacher-student training
 for cross-version binary similarity. `zimbert_finetune()` uses `all-mpnet-base-v2` as teacher
 and `all-MiniLM-L6-v2` as student. Two auxiliary losses on top of MultipleNegativesRankingLoss:
 L_KL_output KL divergence on batch pairwise similarity distributions forces the student's
 similarity structure to match the teacher's; L_value (MSE on value projection vectors across
 paired encoder layers) transfers the teacher's attention routing. Architecture-aware value
 hooks handle both BERT and MPNet attention layouts. Standard fine-tuning entry point
 (`finetune_model()`, `generate_structural_pairs()`) unchanged.

---

## v2.12.0

- **ELFVtableReconstructor** (`analyzers/elf_vtable_reconstructor.py`): Static C++ vtable
 reconstruction for x86-64 ET_DYN ELF files without executing the binary. Reads `.rela.dyn`
 and resolves both R_X86_64_RELATIVE type 8, in-library function pointers and R_X86_64_64
 type 1, exported symbol references to produce a complete slot→function map. Accepts a
 vtable VA directly or looks up `_ZTV<N><name>` from the symbol table. Returns a `VtableMap`
 with `live_slots()`, `function_at(offset)`, `slot_for_va(fn_va)`, and
  `slot_offset_for_namefragment` helpers.

- **VtableDispatchScanner** (`analyzers/vtable_dispatch_scanner.py`): Scans x86-64 ELF
 executable sections for `call [reg+disp]` dispatch instructions. Covers all standard
 encodings: bare register (rax–rdi), REX.B-extended (r8–r15), SIB-based (r12/rsp), and
 both disp8 (0–127) and disp32 forms with full REX prefix variants. Accepts a name→offset
 dict, a `VtableMap` directly, or a list of raw offsets. Returns a `DispatchReport` with
  `.dead()` zero call sites and `.live()` call site list per slot. Composes with
  `ELFVtableReconstructor`: `scanner.scanvtable_map` identifies unreachable virtual methods
 in one call.

---

## v2.11.0

- **BmpKeyExtractor / LSBStegoReader / LagrangeKeyExtractor**
 (`analyzers/lsb_stego_extractor.py`): BMP LSB steganography reader and
 Lagrange polynomial secret-sharing key extractor. Recovers key material
 hidden in BMP pixel LSBs using a Shamir-style scheme over rational arithmetic.
  `LSBStegoReader` reads the per-seed pixel LSB channel (1 bit/pixel, 8 pixels/byte,
 LE bit order, modular wrap-around). `LagrangeKeyExtractor` reconstructs P(0) via
 Lagrange interpolation at x=0 using CRT over multiple 63-bit primes; matches the
 imath `mp_int_to_binary` byte-order: little-endian output, reverse two's complement
 for negative values carry MSByte to LSByte, extra byte for bit-aligned integers.
  `BmpKeyExtractor` is the high-level entry point: BMP path + seed -> `StegoKeyResult`
 with per-component hex strings and concatenated `raw_key_hex`. Stdlib-only;
 no sympy or scipy dependency.

---

## v2.10.0

- **DEXLifter** (`analyzers/dex_lifter.py`): pseudo-Java IR lifter for DEX bytecode.
 Converts `DEXInstruction` streams to readable Java-like source without SSA
 or external dependencies. Type inference propagates through move-result, iget,
 sget, check-cast, and const opcodes. Renders field access as dot notation,
 invoke-* as typed method calls, if-* as labelled conditionals, backward
 gotos as loop markers. Pending-invoke state correctly handles move-result
 result assigned to typed variable on the invoke line, not a separate line.
 Handles binary/unary arithmetic, array access, new-instance, instanceof,
 monitor-enter/exit, switch, fill-array-data. Falls back to annotated smali
 comment for any unrecognised opcode so output is always complete.
 Verified on PetTech APK: reveals ByteDance `Tz.a()`/`Tz.b()` anti-tamper
 wrapping pattern and `BWFlashData.c` as the device key storage field.

---

## v2.9.0

- **DEXDisasm** (`analyzers/dex_disasm.py`): DEX bytecode disassembler with
 smali-style output. Covers all 17 instruction formats (`10x` through `51l`).
 Annotates every reference with resolved descriptors from the DEX flat tables:
 full method signatures class, name, proto, field names and types,
 type names, and string literals. Builds a code_off lookup map at init time
 by walking all `class_data_item` entries. `disasm_methodclass, method`,
  `disasm_class(class)`, `list_methods(class)`, `decode_code_itemdex, off`.
 53,635 methods decoded in PetTech APK. No external dependencies.

---

## v2.8.0

- **SqlSinkScanner** (`sql_sink_scanner.py`): detect raw SQL injection in C/C++
 ELF binaries using the MySQL C API or SQLite3 directly. Covers
  `mysql_query`/`mysql_real_query`/`sqlite3_exec`/`sqlite3_prepare_v2`. For each
 call site, traces the SQL string argument backward: RODATA literal with `%s` →
  `INJECTABLE_LITERAL`; `snprintf`-built buffer with `%s` format specifier →
  `INJECTABLE`; numeric-only format specifiers → `SAFE_NUMERIC`; entry-register
 propagation → `ARG_PROPAGATED`. Reuses PLT extraction and function-start
 helpers from `SinkArgClassifier`. Dead PLT imports 0 callers are pre-filtered
 and reported separately. CLI: `python3 -m ablation.analyzers.sql_sink_scanner
 <binary>` exits 2 on HIGH findings.

---

## v2.7.0

- **APKParser** (`apk_parser.py`): zero-dependency APK/XAPK container parser. Binary
 XML (AXML) decoder with `ResXMLTree_attrExt` offset fix. DEX flat-table iteration:
 strings, method refs, field refs, class defs. Handles multi-dex APKs (`classes*.dex`)
 and APKPure XAPK containers transparently. API: `from_path()`, `parse_manifest()`,
  `iter_dex()`, `native_libs()`, `extract_native_lib()`.

- **DEXFile.iter_native_methods()** (`apk_parser.py`): streaming `class_data_item`
 parser for authoritative ACC_NATIVE detection (`0x0100`). Walks `encoded_method`
 ULEB128 arrays with correct running-index reset between `direct_methods` and
  `virtual_methods`. Returns `NativeMethod` dataclass with class name, method name,
 proto shorty, and code_off. Combined with ELF dynsym scan: three-way classification
, confirmed native, stripped/dynamically registered, ELF-only helper.
  `dump_class_methods()` debug dump produces ASCII table with kind/flags/code_off per
 method.

- **JniBridgeScanner** (`jni_bridge_scanner.py`): JNI bridge RE from DEX + ELF dynsym.
 DEX side: ACC_NATIVE methods via `iter_native_methods()`, opaque peer FieldRef
 (type `J` + peer-like name), `loadLibrary` call sites. ELF side: `JNI_OnLoad` export
 (HIGH, dynamic registration; `RegisterNatives` function pointers not in symbol table)
 vs `Java_*` exports MEDIUM, canonical naming directly recoverable. No androguard
 dependency. API: `from_path()`, `scan()`, `report()`.
 Docs: `docs/reference-modules/android.md`.

- **BinderScanner** (`binder_scanner.py`): Binder IPC surface map from DEX ClassDef
 superclass scan, `onTransact` MethodRef, and manifest exported component cross-reference.
 Detects exported Services (HIGH), raw `onTransact` overrides (HIGH), AIDL-generated
  `$Stub` inner classes (MEDIUM), unexported Service subclasses (MEDIUM), and Messenger
 usage (INFO). AIDL Stub integer transaction code fuzzing noted per finding.
 API: `from_path()`, `scan()`, `report()`.
 Docs: `docs/reference-modules/android.md`.

- **android_sweep.py** (`sweeps/android_sweep.py`): orchestration sweep for full APK
 RE pass. Runs manifest analysis, DexAnalyzer, JniBridgeScanner, BinderScanner, and
 native lib ELF security properties in a single call. XAPK containers handled
 transparently.

---

## v2.6.0

- **FirmwareContainer** (`firmware_container.py`): parser for partitioned firmware
 images with a plaintext header and fixed 296-byte partition table records. Detects
 payload type gzip/xz/zstd/lz4/lzo/cpio/elf/pe/ext2/3/4 per partition. API:
  `from_path()`, `dump_partitions()`, `read_partition(name)`, `extractname, path`,
  `extract_all(outdir)`. CLI: `python3 -m ablation.analyzers.firmware_container`.
 Docs: `docs/reference-modules/firmware-containers.md`.

- **VideoContainerAnalyzer** (`video_container.py`): forensic scanner for MP4/MOV,
 MKV/WebM, and AVI files. Detects polyglot headers, appended trailer data, atom size
 overflow, EBML unknown-length abuse, and RIFF chunk miscount. API: `from_path()`,
  `scan()`, `reportfindings`. Docs: `docs/reference-modules/firmware-containers.md`.

---

## v2.5.0

- **FormatStringScanner** (`format_string_scanner.py`): x86-64 format string
 vulnerability detector. TAOSSA Ch8-grounded. 28 format sinks: printf/fprintf/
 sprintf/snprintf/syslog/err/warn/wprintf family. Backward trace per call site:
 LEA [rip+offset] into.rodata = SAFE; register from function arg / stack slot /
 recv return = VULNERABLE. `verdict` property returns SAFE / VULNERABLE / SUSPICIOUS.
 CLI: `ablation fmtstr <binary> [--json FILE]`.

- **IoctlAttackSurfaceGenerator** (`ioctl_attack_surface.py`): per-IOCTL attack
 surface report for Windows kernel drivers. Wraps KernelDriverAnalyzer output. For
 each IoControlCode: METHOD_NEITHER without ProbeForRead = CRITICAL; allocation
 before InputBufferLength read = HIGH; TYPE3_INPUT_BUFFER direct deref = HIGH.
 Generates Markdown report via `report_markdown()`. CLI: `ablation ioctl-surface`.

- **CrossBinaryTaintTracker** (`cross_binary_taint.py`): LibGraph-backed cross-library
 taint BFS. Extends TaintTracker.run_interprocedural() to follow tainted arguments
 through PLT entries into exporting shared libraries. Resolves PLT symbol to exporting
 binary via LibGraph.defined_in(), spawns a seeded TaintTracker on that binary, and
 continues BFS. Returns TaintChain with full cross-binary hop provenance.

- **ByovdDetector / BYOVDDetector** (`byovd_detector.py`): BYOVD capability detector.
 12 capability classes: PHYS_MEM_RW (MmMapIoSpace), TOKEN_STEAL (PsInitialSystemProcess),
 DKOM (ObReferenceObjectByHandle), APC_INJECT (KeInitializeApc), DRIVER_LOAD,
 CALLBACK_REMOVE, PROCESS_KILL, MSR_WRITE WRMSR instruction scan, and more.
 Known-driver PDB fingerprints mhyprot, RTCore64, dbutil, PROCEXP, iqvw64e, cpuz.
 CLI: `ablation byovd <driver.sys>`.

- **MIPS32FuncProfiler** (`mips_analyzer.py`): quick MIPS32 function profiler.
 Complements MIPS32TaintTracker taint_tracker_mips.py: single-call function
 profile returning call sites + sink flags for MIPS32 binaries. Uses `MIPS32TaintTracker`
 as backend; adds big-endian + little-endian O32 ABI support.

- **HeapUAFScanner** (`heap_uaf_scanner.py`): forward register-state UAF/double-free
 scanner. Complements HeapVulnScanner: simpler single-pass approach tracking ALLOC /
 FREE / UNKNOWN state per register. Compatible with both SysV and Windows x64 ABI
 (`windows_abi=True` flag uses RCX as free arg instead of RDI).

---

## v2.4.0

- **MIPS32TaintTracker** (`taint_tracker_mips.py`): MIPS32 source-to-sink taint
 analysis for embedded firmware (RouterOS, Broadcom CPE, MIPS-based routers).
 O32 ABI register model: $a0-$a3 args, $v0 return, $t0-$t9 caller-saved, $s0-$s7
 callee-saved. Sources: recv/recvfrom/read/fgets/gets/fread. Sinks:
 system/execve/execl/execvp/popen/strcpy/sprintf/memcpy/strcat/snprintf. Load-delay
 slot aware. Big-endian and little-endian support. Intraprocedural + interprocedural
 BFS up to depth 4. CLI: `ablation mips <binary> [--le]`.

- **HeapVulnScanner** (`heap_vuln_scanner.py`): four heap memory corruption classes
 for x86-64 ELF. Grounded in TAOSSA Ch5 Memory Corruption and Ch6 (C Language
 Issues): `INT_OVERFLOW_BEFORE_ALLOC` (IMUL/MUL/SHL result fed to allocator without
 overflow check, L6-2/L6-3 patterns); `USE_AFTER_FREE` (freed register dereferenced
 in same function); `DOUBLE_FREE` same register freed twice without reassignment;
  `OFF_BY_ONE_ALLOC` strlen result to malloc without +1. CLI: `ablation heap <binary>`.

---

## v2.3.0

- **BYOVDDetector**: BYOVD Bring Your Own Vulnerable Driver risk assessment.
 Wraps `KernelDriverAnalyzer` with BYOVD-specific scoring (0-100). Detects 8
 attack paths: `PHYS_MEM_ARBITRARY_RW` (MmMapIoSpace with user-supplied physical
 address), `MDL_KERNEL_WRITE` (IoAllocateMdl + MmProbeAndLockPages +
 MmMapLockedPagesSpecifyCache SSDT-write chain, from PRE ch3 Sample A walk-through),
  `MSR_LSTAR_MANIPULATION` (RDMSR/WRMSR at 0xC0000082), `SSDT_HOOK` (CR0 WP-disable
 combined sequence + KeServiceDescriptorTable), `TOKEN_STEALING_LPE`
 (PsInitialSystemProcess + DKOM), `SMEP_BYPASS` CR4 combined sequence,
  `APC_KERNEL_INJECTION` (KeInitializeApc/KeInsertQueueApc), `VIRTUAL_MEM_WRITE`
 (ZwWriteVirtualMemory). Signed driver + METHOD_NEITHER IOCTL + attack path =
 BYOVD_CONFIRMED. CLI: `ablation byovd <driver.sys>`.
 Grounded in Practical Reverse Engineering Dang et al. ch3 IOCTL walk-throughs.

---

## v2.0.0

- **KernelDriverAnalyzer**: first Windows `.sys` kernel driver RE module. Covers IRP/IOCTL
 dispatch extraction (capstone DriverEntry disassembly), CTL_CODE decoder with METHOD_NEITHER
 flagging, 40+ kernel API risk classifications across 12 classes, 20+ callback registrations
 tagged by edr_like/rootkit_risk/info, pool tag extraction from `41 B8` byte pattern, and a
 dangerous-instruction scanner: CR0/CR4 combined sequences, MSR_LSTAR targeted access,
 SSDT hook combined byte pattern, UTF-16LE `L"KeServiceDescriptorTable"` wide-string scan,
 SMEP-disable CR4 sequence, RDMSR/WRMSR, CLI/STI/HLT, SWAPGS, IRETQ, I/O ports.
 Standalone `decode_ioctl_code()` function. WDM/KMDF/minifilter classification by import
 profile. PDB path extraction RSDS + NB10, Authenticode signature detection.
 Grounded in Windows Internals Part 1 Ch5 memory, Ch6 I/O, Windows Kernel Programming,
 and Rootkits: Subverting the Windows Kernel.

---

## v1.8.0

- **NameRegistry**: persistent VA-to-name overlay at `~/.ablation/function_names.json`,
 keyed by binary SHA256. Names auto-load in all sessions and appear in every callee, caller,
 and display context.
- **FindingRegistry**: cross-target confirmed finding store at `~/.ablation/findings.db`.
 BERT embeddings attached to findings seed future sweeps automatically.
- **PatternLibrary**: self-improving pattern corpus. Every confirmed finding registers a
 semantic query that replays on future binaries via `pl.sweepsearcher`.
- **BinaryContext: discovered-name overlay**: `ctx.name(va)` returns the overlay name when
 set, cascading through export, PLT, and hex. `ctx.set_name()`, `ctx.names_table()`,
  `ctx.names_map()`.
- **Vectorized call graph**: `_build_call_graph` replaced with NumPy `0xe8` opcode scan.
 One broadcast operation extracts all CALL rel32 displacements and resolves all targets.
 Sequential capstone retained as fallback.
- **fortinet_sweep.py rewrite**: modernized to use current ablation.analyzers API; removed
 manual ELF parsing and hardcoded session paths.
- **modules/ migration**: 611 vendor-specific RE modules moved from flat `modules/` to
  `targets/<vendor>/` directories. `modules/` now contains only general-purpose utilities.
- **MCP server removed**: dead code; all functionality available directly via the Python API.
- **Document library**: full external-facing docs: getting started, workflow guides, module
 reference, target notes, pitch document.

---

## v1.7.0

- **LlmAnalyst**: ReAct agent loop Claude Sonnet 5 for automated function naming and
 vulnerability hypothesis generation. `AgentLoop`, `ToolRegistry`, `ContextBuilder`,
  `RAGRetriever`.
- **TaintTracker (x86-64)**: static intraprocedural taint analysis. libdft taint policy
 adapted for static analysis. Full stack model rbp-relative and rsp-relative slots.
- **PathSolver**: constraint-based path feasibility. Eliminates TaintTracker false positives
 where the tainted path is unreachable due to contradictory branch constraints.
- **FuncProfiler**: lightweight triage: BB count, edge count, PLT calls, branch density
 classification without full disassembly.

---

## v1.6.0

- **VtableResolver**: ARM64 C++ vtable reconstruction and BLR indirect call resolution.
 Four-phase: vtable extraction, constructor vptr detection, BLR site detection, resolution.
 Primary target: WeChat `libwechatnetwork.so` gILinkKey dispatch.
- **VersionDelta**: cross-version function tracking. Three-stage pipeline: structural
 pre-filter, mnemonic 4-gram Jaccard, BERT tiebreaker. Patch localization via
  `difflib.SequenceMatcher`. Anchor scan for implementation variant classification (validated
 against multiple binary versions).
- **StructuralSim**: five-signal composite similarity (opcode histogram, immediate Jaccard,
 PLT overlap, branch density, size proximity). Works on all functions, not just the ~12%
 with two or more external PLT calls.
- **MatrixProfileDiff**: STOMP-based sequence anomaly detection for binary diffing.

---

## v1.5.0

- **SemanticSearcher**: BERT behavioral fingerprint search over all functions in a binary.
 ~35s for 19,000 functions on CPU. Queries in plain English. Results cached.
- **CorpusBuilder**: builds `func_id.db` behavioral description database for BERT encoding.
 Per-function: PLT calls, strings, exported name, call-graph neighbors, size.
- **EntropyMapper**: sliding-window Shannon entropy scan. Classifies binary regions as
 ENCRYPTED, CODE, SPARSE, or PADDING. Finds encrypted and plaintext transitions.
- **XorSolver**: three-mode automated XOR decryption: KPA known plaintext, Hamming
 distance key length guesser, frequency analysis and transposition.
- **CryptoAudit**: JWT weak-secret cracking ordered by production frequency, hardcoded
 key material scan, TLS posture assessment.

---

## v1.4.0

- **XRefGraph**: full cross-reference graph with indirect call resolution.
- **CFGBuilder**: per-function control flow graph via iterative recursive disassembly
 Andriesse PBA ch. 8.2.4. BasicBlock: start, end, succs, insns.
- **BinaryContext: RIP-relative xref index**: NumPy vectorized displacement scan in
  `_build_string_xref_index`. One O(N) pass over `.text` builds `_str_xref_idx`
 string_va -> [code_vas] and `_func_str_idx` func_va -> [string_vas].
- **`ctx.strings_in_func(va)`**, **`ctx.string_xrefs(va)`**, **`ctx.funcs_referencing_string(va)`**.

---

## v1.3.0

- **Installable package**: `ablation.analyzers.*` package structure. `pip install -e.`.
 Shims in `modules/` preserve backward compatibility.
- **BinaryContext**: SHA256-keyed JSON cache at `~/.ablation/cache/`. Build once (0.5s),
 reload in 110ms. Captures PLT, exports, strings, func_starts, call_edges.
- **GoFuncTable (GoPclntab)**: pclntab parser. Go 1.12 - 1.20+. All architectures.
 Lifts semantic search accuracy from ~0.20 to ~0.70+ on stripped Go binaries.
- **GoGarbleRe**: garble-obfuscated Go binary RE. Runtime bootstrap tracing, HTTP handler
 pattern detection, VA and file-offset mapping recovery.
- **GoStringResolver**: reconstructs Go string constants from `concatstrings` call sites.
- **GoSubprocessScanner**: finds all `os/exec.Command`, `syscall.Exec`, SYS_EXECVE sites.
- **GoDangerousCallers**: Go-specific dangerous caller sweep.
