<a id="dynix-ptx"></a>
# Sequent DYNIX/ptx Archive, CPIO, and i386 COFF Analysis

`ablation.dynix` provides pure-stdlib static decoding and inspection for Sequent DYNIX/ptx software distributions: Unix `compress(1)` (`.Z`) 9..16-bit LZW streams, `cpio` archives (`0o70707` binary little-endian and big-endian, `070707` ASCII ODC, and `070701`/`070702` SVR4 `newc`/`crc`), and Sequent / SVR3 i386 COFF (`I386_SEQUENT_MAGIC` `0x0154` and `I386_SYSV_MAGIC` `0x014C`) executables and shared libraries, plus deterministic census support for DYNIX/ptx i386 ELF (`PT_SEQUENT` `10001` / `0x2711`) binaries.

## Why this exists

1. **Legacy Sequent DYNIX/ptx distributions wrap tapes in `.tar.Z`, `.Z`, and binary `cpio`.** Standard Python `tarfile` and `zlib`/`gzip` modules do not decode Unix `compress(1)` `.Z` (`0x1f 0x9d`) LZW streams or `cpio` tape containers (`PART,Install` SVR4 `newc` and `PART.0`/`PART.1`/`PART.2`/`PART_1.Z` binary little-endian `0o70707`), leaving installation kits opaque without external unpackers.
2. **Sequent SVR3 i386 COFF uses machine magic `0x0154`.** Unlike standard SVR3 i386 COFF (`0x014C`), Sequent DYNIX/ptx COFF binaries carry `f_magic = 0x0154` (`I386_SEQUENT_MAGIC`), `ZMAGIC` (`0x010B`) or `SHMAGIC` (`0x0123`, octal `0443`) optional headers, non-alloc `.comment` sections (`vaddr = 0`) filled with RCS `$Header` / SCCS `@(#)` strings, and optional `.lib` (`STYP_LIB` `0x0800`) shared-library tables.
3. **Extraction and recursive inspection must stay strictly bounded and non-executing.** `ablation.dynix` enforces input/output byte budgets, entry/file count caps, relative-path traversal validation, symlink parent and target containment checks, overwrite protection, and safe special-node (FIFO/device/socket) skipping without invoking external binaries or mounting tape images.

## How it works

```mermaid
flowchart TD
    A(["DYNIX/ptx input (.tar, .tar.Z, .Z, cpio, COFF, ELF)"]):::input --> B["Pure-stdlib .Z LZW decoder\n(9..16-bit, block_mode CLEAR=256, bounded)"]:::primary
    B --> C["CPIO parser & safe extractor\n(bin_le, bin_be, odc, newc, crc)"]:::secondary
    C --> D["i386 COFF parser (0x0154 / 0x014C)\nFILHDR, AOUTHDR, SCNHDR, SYMENT, RELOC, .comment, .lib"]:::primary
    C --> E["ELF PT_SEQUENT (10001) sniffer\n(pure-stdlib Phdr census)"]:::neutral
    D --> F(["JSON CLI output (z-info, cpio-info, coff-*, inventory)"]):::output
    E --> F
    classDef input fill:#0d47a1,stroke:#1565c0,color:#fff
    classDef primary fill:#e65100,stroke:#bf360c,color:#fff
    classDef secondary fill:#004d40,stroke:#00695c,color:#fff
    classDef neutral fill:#37474f,stroke:#546e7a,color:#fff
    classDef output fill:#1b5e20,stroke:#2e7d32,color:#fff
```

### Container and binary formats supported

- **`ablation.dynix.lzw` (`LzwError`, `is_unix_compress`, `parse_z_header`, `decompress_z`, `decompress_z_file`):**
  - Validates `0x1f 0x9d` header, rejects reserved flag bits (`flags & 0x60`), enforces `max_bits` in `[9, 16]`, tracks `block_mode = bool(flags & 0x80)`, handles group-aligned `n_bits`-byte buffer refills on width transitions and `CLEAR` (`256`) resets, and fails closed on corrupt LZW codes or `max_output` / `max_input` overflows.
- **`ablation.dynix.cpio` (`CpioError`, `CpioEntry`, `is_cpio`, `parse_cpio`, `extract_cpio`):**
  - Parses `bin_le` (`0xc7 0x71`), `bin_be` (`0x71 0xc7`), `odc` (`070707`), `newc` (`070701`), and `crc` (`070702`) records up to `TRAILER!!!`, enforcing `max_entries` and `max_total_bytes`.
  - Safely extracts regular files, directories (including root empty/dot directory entries), and contained relative symlinks while blocking absolute paths, `..` traversal, NUL bytes, symlink `output_dir` or parent directories, symlink escapes outside `output_dir`, unintended overwrites, and unsafe device/FIFO creation.
- **`ablation.dynix.coff` (`DynixCoffError`, `I386_SEQUENT_MAGIC`, `I386_SYSV_MAGIC`, `CoffSection`, `CoffSymbol`, `CoffReloc`, `DynixCoffImage`, `is_i386_coff`, `parse_i386_coff`, `read_i386_coff`):**
  - Parses 20-byte `FILHDR`, 28-byte `AOUTHDR` (`OMAGIC` `0x0107`, `NMAGIC` `0x0108`, `ZMAGIC` `0x010B`, `SHMAGIC` `0x0123`), 40-byte `SCNHDR` (including `/N` string-table long section names), 18-byte `SYMENT` with `AUXENT` skipping, 10-byte `RELOC` entries, `.comment` (`STYP_INFO`) NUL-delimited version strings, and `.lib` (`STYP_LIB` `0x0800`) shared-library paths.

## Usage

All subcommands emit JSON unconditionally to stdout and exit with status `2` on invalid arguments or parse/safety errors. Nested archive members can be addressed directly with `archive::member` or `archive.tar::cpio_member::inner_path`:

```bash
python3 -m ablation.dynix z-info INPUT.Z
python3 -m ablation.dynix z-extract INPUT.Z OUTPUT_FILE [--overwrite]
python3 -m ablation.dynix cpio-info INPUT [--no-members]
python3 -m ablation.dynix cpio-extract INPUT OUTPUT_DIR [--overwrite]
python3 -m ablation.dynix coff-info INPUT [--full]
python3 -m ablation.dynix coff-sections INPUT
python3 -m ablation.dynix coff-symbols INPUT [--limit N]
python3 -m ablation.dynix coff-comments INPUT
python3 -m ablation.dynix inventory TARGET_DIR_OR_ARCHIVE [--include-other]
```

Inspecting a COFF executable inside a nested `tar` + `cpio` tape image without modifying the archive:

```bash
python3 -m ablation.dynix coff-info \
  "sequentlink_v421.tar::image/sqntlink/tape/PART.0::sqntlink/deltacpio" --full
```

Python callers can import `decompress_z`, `decompress_z_file`, `parse_cpio`, `extract_cpio`, `is_i386_coff`, `parse_i386_coff`, and `read_i386_coff` directly from `ablation.dynix`.

## Validated evidence

Verified read-only against the Sequent DYNIX/ptx corpus in `/media/cowboy/research/IBM-RE/Dynix-ptx`:

- **Unix `.Z` LZW parity (`9/9` streams verified byte-for-byte against `gzip -dc`):**
  - `FPkit.WO5017021.tar.Z`: `41,551,889` B -> `84,832,256` B (`686` tar members, `286` i386 ELF binaries/libraries);
  - `samba-2.2.3a.tar.Z`: `20,856,435` B -> `53,673,984` B (`1,841` tar members);
  - `libpthread-128.tar.Z`: `5,306,033` B -> `14,032,896` B (`231` tar members, `3` ELF binaries);
  - `top2.ptx4.tar.Z`: `6,017,177` B -> `5,757,952` B (`137` tar members);
  - `lsof.tar.Z`: `1,172,865` B -> `3,120,128` B (`259` tar members);
  - `diskio.tar.Z`: `40,577` B -> `96,256` B (`7` tar members);
  - `sequentlink_v432.tar` inner `.Z` streams: `PART_1.Z` (`2,218,330` B -> `4,214,272` B, `126` `bin_le` cpio entries), `PART_2.Z` (`1,721` B -> `3,072` B), and `prod_supp.Z` (`17,058` B -> `40,960` B).
- **SequentLink v4.2.1 (`sequentlink_v421.tar`, `3,964,928` B):**
  - `PART,Install` (`52,736` B, `newc`): `1` entry (`sqntlink/INSTALL`, `52,336` B);
  - `PART.0` (`524,288` B, `bin_le`): `9` entries including all `6` `0x0154` `ZMAGIC` COFF executables (`sqntlink/deltacpio` `117,940` B with `600` `.comment` strings, `sqntlink/delta` `69,824` B, `sqntlink/preview` `73,656` B, `sqntlink/preload` `75,720` B, `sqntlink/remove` `64,772` B, `sqntlink/reporter` `42,760` B, all with `entry=0xd0` and sections `[.text, .data, .bss, .comment]`);
  - `PART.1` (`3,145,728` B, `bin_le`): `107` entries (`26` i386 ELFs, `25` carrying `PT_SEQUENT` `10001`);
  - `PART.2` (`65,536` B, `bin_le`): `9` entries including `init.d/sqntlink`, `rc0.d/K00sqntlink`, `rc2.d/S99sqntlink`, and a root empty-name directory record (`""`, `0o40755`).
- **SequentLink v4.3.2 (`sequentlink_v432.tar`, `2,260,992` B):**
  - `inventory` reports `3` `.Z` streams, `3` `bin_le` `cpio` archives, and `37` i386 ELFs (`36` with `PT_SEQUENT` `10001`).

These results are static format and structural observations, not a vulnerability verdict or runtime emulation claim.

## Limits

- `ablation.dynix` parses container, header, section, relocation, symbol, and `.comment`/`.lib` metadata; it does not execute DYNIX/ptx binaries, emulate SVR3 syscalls, or claim full DWARF/COFF source-level decompilation.
- DYNIX/ptx ELF disassembly and CFG analysis belong to the core `BinaryContext` and `WindowAnalyzer` pipeline rather than `ablation.dynix`.

## See also

- [DEC Alpha OSF/1 and Tru64 ECOFF Analysis](alpha-ecoff.md)
- [OpenVMS BACKUP, PCSI, and Alpha/VAX Image Analysis](openvms.md)
- [OS/2 NE, LX, and SaveDskF Analysis](os2-ne-lx.md)
