<a id="alpha-ecoff"></a>
# DEC Alpha OSF/1 and Tru64 ECOFF Analysis

`ablation.alpha` parses 64-bit little-endian DEC Alpha OSF/1 and Tru64 Unix Extended COFF (`ALPHAMAGIC` `0x0183`) executables (`F_CALL_SHARED`, `F_NO_SHARED`) and shared libraries (`F_SHARABLE`) and decodes 32-bit Alpha AXP instructions using only the Python standard library. It recovers `FILHDR`/`AOUTHDR` metadata, 64-byte section tables, `.dynamic` tags, `.liblist` shared-library dependencies, 24-byte Tru64 `.dynsym` (`<IIQIBBH>`) and `.dynstr` tables, multi-GOT `.got` slot mappings via `(DT_MIPS_LOCAL_GOTNO, DT_MIPS_GOTSYM)`, `.rel.dyn` dynamic relocations, `.pdata`/`.xdata` runtime procedure descriptors, optional 144-byte `HDRR` (`0x1992`) `PDR`/`EXTR` symbols, and direct `bsr` plus GP-relative GOT `jsr` call sites. The same parser integrates directly into `BinaryContext`, `WindowAnalyzer`, and `ablation alpha`.

## Why this exists

1. **OSF/1 and Tru64 Alpha binaries are ECOFF, not ELF.** Prior to `ablation.alpha`, `BinaryContext` fell back to `arch='x86_64'` and `func_starts=0` on `0x0183` Alpha ECOFF images, leaving stripped executables and shared libraries opaque to standard call-graph and window workflows.
2. **Tru64 dynamic tables have platform-specific layouts.** Tru64 `.dynsym` entries use the 24-byte `<IIQIBBH>` layout (`st_name`, `st_pad`, `st_value`, `st_size`, `st_info`, `st_other`, `st_shndx`), `.dynamic` integer tags carry high-word `0x100000000` artifacts from Tru64 `ld` that must be masked to 32 bits while pointer tags remain 64-bit, and `.got` indices map onto `.dynsym` via one or more `(DT_MIPS_LOCAL_GOTNO, DT_MIPS_GOTSYM)` partitions rather than direct 1-to-1 symbol indices.
3. **Stripped binaries still carry exact procedure tables.** Mandatory Tru64 `.pdata` (8-byte Code Range Descriptors with self-relative `rpd_offset` into `.xdata`) recovers every procedure entry boundary even when `FILHDR.symptr == 0` (`stripped=True`), while unstripped images additionally expose 144-byte `HDRR` (`0x1992`) `PDR` and `EXTR` tables.
4. **Instruction decoding must remain native and explicit.** `AlphaDecoder` decodes all standard Alpha AXP formats (memory, branch, integer arithmetic/logical/shift/multiply, IEEE and VAX floating-point with trapping/rounding suffixes, FP operate, misc memory, jump, PALcode, and EV6 extensions). Unsupported words remain explicit `.long` entries with `is_unknown=True`.

This workflow does not invoke a third-party disassembler, decompiler, loader, or emulator.

## How it works

```mermaid
flowchart TD
    A(["Alpha ECOFF input (0x0183)"]):::input --> B["Validate 24B FILHDR, 80B AOUTHDR,\nand 64B SCNHDR extents"]:::primary
    B --> C["Parse .dynamic, .liblist, .dynstr,\n24B .dynsym, .got multi-GOT, .rel.dyn"]:::secondary
    B --> D["Parse .pdata/.xdata descriptors and\noptional 144B HDRR (0x1992) PDR/EXTR"]:::neutral
    C --> E["Decode 32-bit Alpha AXP words and\nattribute BSR + GP-relative GOT JSR calls"]:::primary
    D --> E
    E --> F(["CLI JSON, BinaryContext (arch=alpha),\nand WindowAnalyzer inline annotations"]):::output
    classDef input fill:#0d47a1,stroke:#1565c0,color:#fff
    classDef primary fill:#e65100,stroke:#bf360c,color:#fff
    classDef secondary fill:#004d40,stroke:#00695c,color:#fff
    classDef neutral fill:#37474f,stroke:#546e7a,color:#fff
    classDef output fill:#1b5e20,stroke:#2e7d32,color:#fff
```

## Usage

```bash
ablation alpha info INPUT [--full]
ablation alpha sections INPUT
ablation alpha libraries INPUT
ablation alpha imports INPUT [--functions]
ablation alpha exports INPUT [--functions]
ablation alpha symbols INPUT [--source dynsym|hdrr|all]
ablation alpha procedures INPUT [--limit N]
ablation alpha disassemble INPUT 0xSTART [--length 0x80]
ablation alpha calls INPUT [0xSTART] [--length 0x400] [--limit N]
ablation alpha inventory INPUT
ablation window INPUT 0xSTART --calls --funcs
```

The equivalent module entry point is `python3 -m ablation.alpha`. Python callers can import `read_alpha_ecoff`, `parse_alpha_ecoff`, `AlphaDecoder`, `AlphaEcoffImage`, and `AlphaEcoffError` from `ablation.alpha`. `BinaryContext.load_or_build(path)` and `WindowAnalyzer.from_path(path)` automatically detect `0x0183` Alpha ECOFF before ELF parsing.

## Validated evidence

Swept across 17 real DEC Alpha OSF/1 and Tru64 Unix ECOFF binaries in the IBM-RE corpus (`dxexec`, 5 Tivoli Workload Scheduler OSF/1 executables, and 11 MQSeries Tru64 executables and shared libraries): **`1,529,484 / 1,529,484` instructions decoded with `0` unknown encodings**, `7,535` procedures recovered (`4,258` named), `49,050` direct `bsr` calls, and `21,979 / 24,229` (`90.7%`) indirect `jsr` calls statically resolved through `.got`.

Highlighted verified binaries (`analysis/dxexec/3bf4ab0546ea9861/20261214T221000Z-alpha-ecoff/`):

- **IBM Data Explorer `dxexec` (`6,356,992` B, SHA256 `3bf4ab0546ea9861673aba4dfe1888af548f97d30a39a9c4b4ba5ca9d320db8f`, stripped OSF/1 3.11 `F_CALL_SHARED`):**
  - `20` sections, `4` needed libraries (`libX11.so`, `libXext.so`, `libm.so`, `libc.so`), `3,103` `.dynsym` entries (`267` imports, `2,829` exports), `4,276` `.got` slots (`2,551` mapped to `.dynsym`), and `5,476` `.pdata` procedures (`2,426` named, including `main` at `0x120035bd0` and `DXmain` at `0x120035c00`);
  - `1,263,200 / 1,263,200` Alpha AXP instructions decoded (`0` unknown), `47,887` direct `bsr` calls (`42,043` named), and `10,557 / 11,439` (`92.3%`) indirect `jsr` calls resolved via `.got`;
  - `BinaryContext` populates `arch='alpha'`, `base_va=0x120000000`, `5,476` `func_starts`, `2,434` exports, `21,081` strings, and `58,446` call edges; `WindowAnalyzer` annotates `[FUNC_START main]`, `PLT -> DXmain`, and `GOT -> getrlimit`.
- **Tivoli `TWSbackup` (`28,688` B, unstripped Tru64 5.1B `F_CALL_SHARED`):**
  - `HDRR` (`0x1992`) with `8` `PDR`s matching `.pdata` 1-for-1 (`8/8` named) and `71` external symbols, multi-GOT `[(5, 31), (46, 71)]`, `1,088 / 1,088` instructions (`0` unknown), and `113 / 118` (`95.8%`) indirect `jsr` calls resolved via `.got`.
- **MQSeries `libmqmr.so` (`530,608` B, Tru64 `F_SHARABLE` shared library):**
  - `19` sections, `8` needed libraries, `53` active `.rel.dyn` relocations, `412` `.dynsym` entries, `298` procedures (`208` named), `94,928 / 94,928` instructions (`0` unknown), and `3,406 / 4,051` (`84.1%`) indirect `jsr` calls resolved via `.got`.

These are format and structural observations, not a vulnerability verdict or proof of complete application coverage.

## Limits

- Indirect calls through runtime function pointers, vtables, or `.init`/`.fini` arrays remain labeled `indirect_unresolved` rather than guessed.
- Local/internal `HDRR` debug line tables (`cbLine`) and local symbol blocks (`isymMax`) are recorded in the `hdrr` header summary rather than reconstructed into full source-level ASTs.
- `ablation.alpha` performs static binary parsing and Alpha AXP disassembly only; it does not emulate Tru64 `rld`, execute Alpha binaries, or claim pseudo-C lifting for Alpha AXP.
