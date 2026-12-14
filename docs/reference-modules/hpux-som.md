<a id="hpux-som"></a>
# HP-UX SOM and PA-RISC Analysis

`ablation.hpux` parses 32-bit big-endian HP-UX System Object Model (SOM) executables and shared libraries (`SHL_MAGIC` `0x010E`) and decodes PA-RISC 1.0/1.1 instructions using only the Python standard library. It verifies SOM header XOR checksums and recovers auxiliary header chains, spaces, subspaces, 20-byte SOM symbol dictionaries, 36-byte compilation units, dynamic imports and exports, DLT/PLT linkage, DL initializers, dynamic relocations, 16-byte unwind records, 24-byte export stubs, 16-byte PIC long-branch trampolines, and `$DEBUG$` (`$HEADER$`/`$GNTT$`/`$LNTT$`/`$SLT$`/`$VT$`) PXDB/DNTT/SLT/VT debug records (source files, function parameter signatures, struct/class field layouts, and line-to-address tables). Direct calls can be attributed to import stubs, SOM symbols, PIC trampolines, and unwind owners, and the same data can populate `BinaryContext`.

## Why this exists

1. **SOM is not ELF.** Section headers, virtual addresses, dynamic symbols, and linkage tables use different structures and cannot be passed safely to the native ELF workflow.
2. **Both stripped executables and unstripped HP-UX 10/11 shared libraries must remain usable.** SOM imports are indexed through DLT and PLT tables (`0..dlt_count-1` through the DLT and the remaining imports one-for-one through the PLT). Shared libraries built for HP-UX 10.x/11.x use `HDR_VERSION = 0x058C7910` (`93092112`), 24-byte export stubs, `+z` PIC PC-materialization (`b,l .+8, rp`), and 16-byte PIC long-branch trampolines (`b,l .+8,r1; addil; ldo; bv[,n] r0(r1)`).
3. **Instruction recovery must be native and explicit.** `PaRiscDecoder` uses ordered opcode masks and operand encodings for PA-RISC 1.0/1.1, distinguishing unconditional `r0` branches and `b,l .+8` PIC PC-reads from true calls (`Instruction.is_true_call`). Unsupported words remain `.word`; they are never silently skipped or assigned guessed semantics.
4. **Function and call evidence must stay bounded.** Sixteen-byte unwind records provide candidate ranges that correlate against SOM `CODE`/`ENTRY`/`MILLICODE` symbols (masking PA-RISC privilege bits `raw_value & ~3`). All table counts and extents are bounds-checked (`MAX_TABLE_ENTRIES`) and PIC trampoline resolution is cycle-guarded (`_depth < 1`).
5. **HP-UX `$DEBUG$` symbols are native SOM tables, not ELF DWARF.** `ablation.hpux.debug` (`parse_som_debug`) parses the 48-byte `$HEADER$` (`PXDB_header_t`), `$GNTT$` PXDB quick-lookup tables (`40` B `PD`, `28` B `FD`, `28` B `MD`, `20` B `CD`), 12-byte `$LNTT$` `DNTT` slots with bounded cycle-guarded type/chain decoding (`MAX_TYPE_DEPTH = 16`, `MAX_CHAIN_STEPS = 4096`), 8-byte `$SLT$` source-line records with address lookup (`SomDebugInfo.lookup_address`), and `$VT$` string tables, while returning `has_debug=False` cleanly on stripped SOM binaries.

This workflow does not use a third-party disassembler, decompiler, loader, or emulator.

## How it works

```mermaid
flowchart TD
    A(["SOM input"]):::input --> B["Validate SOM header, XOR checksum,\nand auxiliary header chain"]:::primary
    B --> C["Map spaces, subspaces, 20B symbols,\nand 36B compilation units"]:::secondary
    C --> D["Read DL header (0x054EF630 / 0x058C7910),\nimports, exports, initializers, relocs"]:::primary
    D --> E["Map DLT/PLT slots, 24B export stubs,\nand 16B PIC long-branch trampolines"]:::secondary
    C --> F["Read 16B unwind records and correlate\nagainst SOM symbols and exports"]:::neutral
    E --> G["Decode PA-RISC words, filter r0 branches\nand PIC PC-reads, resolve true calls"]:::primary
    F --> G
    G --> H(["SOM inventory, symbols, compilers,\nnamed direct calls, BinaryContext"]):::output
    classDef input fill:#0d47a1,stroke:#1565c0,color:#fff
    classDef primary fill:#e65100,stroke:#bf360c,color:#fff
    classDef secondary fill:#004d40,stroke:#00695c,color:#fff
    classDef neutral fill:#37474f,stroke:#546e7a,color:#fff
    classDef output fill:#1b5e20,stroke:#2e7d32,color:#fff
```

The parser validates all table extents and requires `dlt_count + plt_count == import_list_count`. VA-to-file translation uses the containing subspace rather than assuming a single image-wide offset. Dynamic relocation entries are preserved but not applied, so recovered PLT procedure addresses describe the static image, not a loaded process.

## Usage

```bash
ablation hpux info INPUT
ablation hpux info INPUT --full
ablation hpux inventory INPUT
ablation hpux imports INPUT --external-code --json
ablation hpux imports INPUT --code --json
ablation hpux symbols INPUT --type CODE --json
ablation hpux compilers INPUT --json
ablation hpux debug INPUT [--functions] [--structs] [--lines] [--addr 0xVA]
ablation hpux disassemble INPUT 0xSTART --length 0x80 --json
ablation hpux calls INPUT 0xSTART --length 0x80 --true-calls --json
ablation hpux functions INPUT --json
ablation window INPUT 0xSTART --calls --funcs
```

The equivalent module entry point is `python3 -m ablation.hpux`. Zoe users can launch the same CLI with `zoe launch ablation -- hpux ...`.

Python callers can use `read_som(path)` or `parse_som(data)` plus `parse_som_debug(image)` from `ablation.hpux`. `SomImage.instructions(start, end)` yields typed `Instruction` objects; `call_sites(start, end, true_calls_only=True)` adds symbol/PLT/trampoline names and unwind owners; `code_inventory()` sweeps all executable subspaces (`$MILLICODE$`, `$CODE$`, `$STUBS$`); `SomDebugInfo.lookup_address(va)` maps PA-RISC virtual addresses to `(source_file, function_name, line)`. `BinaryContext.load_or_build(path)` detects SOM before attempting ELF parsing.

## Validated evidence

For the recovered Lotus 1-2-3 `123_motif` image (SHA256 `42bdf512ad55cd7071acecba13cdae3ca4da90118f3ed41b0e24cbdb55cac218`):

- Valid SOM header checksum (`0x4719bbc1`), 2 spaces, 31 subspaces, 2,321 imports, 819 exports, 445 DLT entries, 1,876 PLT entries, three dynamic relocations, and 4,586 unwind ranges;
- 91 external code imports;
- 302,965 decoded instructions with zero unknown encodings and 28,661 direct calls;
- Short five-bit operands are decoded from instruction bits 11-15, with regression vectors for zero and negative comparisons and byte, halfword, and word offsets; base-modify load/store immediates use low-bit sign extension;
- `execlp` at `0x2f9dc`, owned by `0x2f8f8`, and `execvp` at `0x2d560`;
- `systemcode_wrapper` and `output_of_wrapper` recovered through import-to-PLT mappings.

For the WebSphere PQ73937 HP-UX 11.00 shared library `mod_ibm_ldap.so` (SHA256 `8d2547535e1368af58bd8d60417ef3640c54701d3ce5378259c8cbf0ef54a94a`):

- Valid SOM header checksum (`0x4703adf6`), `SHL_MAGIC` (`0x010E`), `HDR_VERSION` `0x058C7910` (`93092112`), 5 auxiliary headers, 4 spaces, 23 subspaces, 4,492 SOM symbols, 53 compilation units (`36` ANSI C++, `11` HPC, `6` PA-RISC 2.0 Assembler), 1 initializer (`__shlinit`), 745 imports (`447` CODE, `443` bypassable), 535 exports (`462/462` CODE exports detected as 24-byte export stubs), 253 DLT entries, 492 PLT entries, and 305 dynamic relocations;
- 78,944 decoded PA-RISC 1.1 words with zero unknown encodings across `$MILLICODE$` and three `$CODE$` subspaces;
- 662 of 665 unwind entries named via SOM symbol correlation (`100%` of all 656 `$CODE$` unwind entries);
- 3,692 of 3,692 (`100.0%`) true direct calls resolved (`2,643` `plt`, `805` `symbol`, `161` via `37` unique 16-byte PIC long-branch trampolines, `83` `stub`), after filtering `3,208` unconditional `r0` branches and `964` `b,l .+8` PIC PC-reads;
- Full `$DEBUG$` (`314,769` B, `33.25%` of file: `$HEADER$` `48` B, `$GNTT$` `22,200` B, `$LNTT$` `166,632` B, `$SLT$` `95,744` B, `$VT$` `30,145` B) recovery via `parse_som_debug`: `PXDB` v6 (`22,200 / 22,200` B exact across `475` `PD`, `35` `FD`, `35` `MD`, `62` `CD`), `13,886` `$LNTT$` slots (`0` unknown primitive codes), `11,968` `$SLT$` records (`8,957` `SLT_NORMAL` line-to-address entries), `2,101` `$VT$` strings, `475` typed function signatures (e.g., `int ldap_bind(struct ldap * ld, const char * dn, const char * passwd, int authmethod)` in `bind.c:132-144` with `0x1fd04 -> bind.c:134`), `63` C/C++ struct/class layouts (e.g., `struct ldap` `312` B / `51` fields, `struct berval` `8` B / `2` fields, `struct ldapmsg` `24` B / `6` fields, `struct ldap_linked_list` `16` B / `4` fields), and `35` unique source paths. Stripped `123_motif` cleanly reports `has_debug=False`.

These are format and structural observations, not a vulnerability verdict or proof of complete application coverage.

## Limits

- Only PA-RISC 1.0/1.1 instruction variants are selected. PA2.0 and wide encodings are not claimed.
- Unwind ranges are candidates, not complete function-boundary proof; indirect calls and dynamically relocated targets remain unresolved.
- `$DEBUG$` parsing covers `PXDB` quick-lookup headers (`$HEADER$`/`$GNTT$`), `$LNTT$` `DNTT` function signatures and `STRUCT`/`UNION`/`CLASS_STRUCT` field layouts, `$SLT$` line-to-address records, and `$VT$` strings. Local variable live-range expressions (`DVAR`/`SVAR`), macro tables, and non-PXDB pre-linked `$GNTT$` tables are inventoried in `lntt_kind_counts` rather than reconstructed as full ASTs.
- `BinaryContext` gains architecture, symbols, strings, function candidates, and direct call edges. `WindowAnalyzer` uses the native decoder for mapped instruction windows, direct calls, and unwind-based alignment. Generic ELF-only analyzers and pseudo-C backends are not implied to support PA-RISC.
- `ablation.hpux` itself provides no dynamic HP-UX execution, loader simulation, or complete ABI emulator.
