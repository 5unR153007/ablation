<a id="ibm-4690-flexos"></a>
# IBM 4690 / FlexOS Format Analysis

`ablation.flexos` parses Digital Research / IBM 4690 FlexOS `.286` (and `.SRL`) 16-bit/protected-mode binaries, IBM 4690 `.DAT` CSD package containers (`0x98765432` and `0x98765AA5`), IBM 4690 `.386` PE32 modules, and non-mounting ISO9660/directory inventories using only the Python standard library (with optional lazy `capstone` 16-bit disassembly inside the CLI `disassemble` subcommand).

## Why this exists

1. **FlexOS `.286` binaries are neither DOS MZ nor OS/2 NE.** Digital Research FlexOS and IBM 4690 OS store 16-bit protected-mode executables, drivers, and shared runtime libraries (`.286`, `.SRL`) behind a 128-byte header containing either an `8 x 9`-byte `<BHHHH>` group descriptor table (`CODE`, `DATA`, `EXTRA`, `STACK`, `SHARED`, `CODE|SHARED` type `9`, `OVERLAY`) or a 32-bit flat-length variant (`0x00000000`, `0x00100000`, `0x00101000` with `code_flags` in `u32[4:8] >> 24`).
2. **Relocations, fastload headers, and RLL/SRL records vary across builds.** `ablation.flexos.cmd286` distinguishes standard, relocatable (`flag=0x80` at offset `127` with `fixup_count_hint * 128` 4-byte fixup tables including `0x00000000` segment separators), fastload (`0x00fe` + paragraph table length at `0x50..0x57`), and flat-32bit `.286` variants, and extracts both FlexOS length-framed driver exports (`RAMDISK`/`GETCONFIG`) and SRL import tables (`SHELLSRL`, `UTOOL_SB`).
3. **Large IBM 4690 `.DAT` containers must stream via seekable I/O.** `ablation.flexos.dat` parses `0x98765432` (`6`-byte header) and `0x98765AA5` (`12`-byte header) containers using seekable `BinaryIO` / `BoundedSubStream` windows so `462.27 MiB` `ADXASM.DAT` (`1,307` entries) inside `eng-4690osv6r4.iso` is indexed in milliseconds without buffering payloads in RAM. Each member's fixed 38-byte record (`<13sBIII4sH6B`) tracks uncompressed size, total compressed size, and per-volume `chunk_size` (handling multi-diskette split chunks cleanly), while `extract_4690_dat` enforces traversal, symlink, overwrite, `max_files`, `max_output`, and fail-closed compressed-member guards.
4. **IBM 4690 `.386` PE32 modules import FlexOS runtime DLLs.** `pe386-info` parses PE32 headers, sections, timestamps, and DLL imports (`crtfmi36.dll`, `oslib.dll`, `rpc.dll`, `tcpip.dll`) directly in stdlib without executing any binary or mounting any ISO image.

## Usage

```bash
python3 -m ablation.flexos info INPUT [--full]
python3 -m ablation.flexos sections INPUT
python3 -m ablation.flexos fixups INPUT [--limit N]
python3 -m ablation.flexos symbols INPUT
python3 -m ablation.flexos disassemble INPUT [--start 0xOFF --length 0x80 --limit N]
python3 -m ablation.flexos dat-info INPUT [--no-members]
python3 -m ablation.flexos dat-extract INPUT OUTPUT_DIR [--overwrite] [--skip-compressed]
python3 -m ablation.flexos pe386-info INPUT
python3 -m ablation.flexos inventory TARGET [--include-other]
```

Inputs for `info`, `sections`, `fixups`, `symbols`, `disassemble`, `dat-info`, `dat-extract`, and `pe386-info` accept either filesystem paths or `iso_path::inner_path` specifications (case-insensitive ISO9660 lookup).

Python callers can import `is_flexos_286`, `parse_flexos_286`, `read_flexos_286`, `is_4690_dat`, `parse_4690_dat`, `parse_4690_dat_stream`, `extract_4690_dat`, `BoundedSubStream`, `FlexOs286Error`, and `FlexOsDatError` from `ablation.flexos`.

## Validated evidence

Across all `13` IBM 4690 ISO9660 images in `IBM-RE/IBM4690/`:

- **737 FlexOS `.286` / `.SRL` modules (`0` parse errors):** `603` `fastload`, `122` `relocatable`, `10` `flat32`, and `2` `standard` images, recovering `62,111` 4-byte relocation fixups and `64` RLL/SRL driver/import symbols (`81` in `eng-4690osv6r4.iso`, `14` in `4690gsa-csd.iso`, `54` in `k001-multi-4690gsatof.iso`).
- **120 IBM 4690 `.DAT` containers (`0` parse errors, `25,719` members):** `68` `0x98765432` and `52` `0x98765AA5` containers totaling `4,166` `raw_bytes` members, `21,553` `opaque_compressed_bytes` members (`8,496` with `a5 5a RRR` prefix and `6` multi-diskette split chunks), including `484,726,953` B `4690ASM/ADXASM.DAT` (`1,307` members).
- **6 `.386` PE32 binaries (`ADXHSINL.386`, `ADXVFSVL.386`, `ADXVFSXL.386`):** `x86_32` (`0x014c`), subsystem `3`, with `ADXHSINL.386` importing `115` functions across `crtfmi36.dll`, `oslib.dll`, `rpc.dll`, and `tcpip.dll`.
- **Non-mounting ISO inventory (`eng-4690osv6r4.iso`):** `100` classified artifacts (`81` `flexos_286`, `8` `flexos_dat`, `3` `pe386`, `3` `pe32`, `2` `os2_ne`, `2` `squashfs`, `1` `fat12`), `0` errors.

These are static structural observations only, not behavioral execution claims or vulnerability verdicts.

## Limits

- Proprietary `a5 5a RRR` compressed `.DAT` streams and non-`a5 5a RRR` compressed streams (`compressed_size != uncompressed_size`) are framed at the metadata level, tagged `opaque_compressed_bytes`, and rejected fail-closed by `extract_4690_dat` unless `--skip-compressed` / `skip_compressed=True` is requested for raw members only.
- `disassemble` requires optional `capstone` (`CS_ARCH_X86`, `CS_MODE_16`); all parsing, container inspection, and extraction paths use Python stdlib only.
