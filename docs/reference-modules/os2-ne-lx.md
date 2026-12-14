<a id="os2-ne-lx"></a>
# OS/2 NE, LX, and SaveDskF Format Analysis

`ablation.os2` parses 16-bit OS/2 1.x / Win16 New Executable (`NE`) files, 32-bit OS/2 2.x Linear Executable (`LX`/`LE`) files, and IBM SaveDskF (`0x59AA`/`0x5AAA`/`0x5BAA`) floppy disk images using only the Python standard library. It recovers segments, resident and non-resident export tables, entry-table bundles, per-segment NE relocations (`INTERNALREF`, `IMPORTORDINAL`, `IMPORTNAME`, `OSFIXUP`), LX object/page tables and variable-length fixup records, cross-module NE ordinal linkage, SaveDskF `sum16` checksums, and FAT12 directory inventories without executing or mounting any sample.

## Why this exists

1. **OS/2 binaries are neither PE nor ELF.** Legacy OS/2 1.x NE and OS/2 2.x LX modules store exports in packed entry bundles joined to resident/non-resident Pascal name tables and encode imported DLL calls inside per-segment relocation tables (NE) or per-page fixup record tables (LX).
2. **Ordinal-level import recovery must stay grounded.** `ablation.os2.ne` parses every NE relocation record (`IMPORTORDINAL`, `IMPORTNAME`, `INTERNALREF`, `OSFIXUP`) and resolves cross-module ordinals strictly against sibling DLL exports present in the analyzed directory (`resolve_cross_module_imports`), leaving external OS/2 runtime ordinals explicit rather than guessed.
3. **LX fixup coverage must be byte-exact.** `ablation.os2.lx` decodes official IBM OS/2 LX fixup target flags (`0x04` additive, `0x10` 32-bit offset/ordinal, `0x20` 32-bit additive, `0x40` 16-bit object/module index, `0x80` 8-bit ordinal) and tracks `fixup_bytes_parsed`, `fixup_bytes_declared`, and `fixup_page_mismatches`.
4. **SaveDskF disk images require verified checksums and cycle-safe FAT12 inspection.** Uncompressed `0x59AA` images are verified against the exact 32-bit `sum16` little-endian word sum before walking FAT12 cluster chains (guarded by visited-set cycle detection and depth limits). Compressed `0x5AAA`/`0x5BAA` payloads are preserved explicitly as `opaque_compressed_bytes`.

This workflow does not invoke a third-party disassembler, decompiler, emulator, or filesystem mount.

## Usage

```bash
python3 -m ablation.os2 ne-info INPUT [--relocs]
python3 -m ablation.os2 lx-info INPUT [--fixups]
python3 -m ablation.os2 dsk-info INPUT [--no-files]
python3 -m ablation.os2 scan-dir DIRECTORY
```

Python callers can import `read_ne`, `parse_ne`, `resolve_cross_module_imports`, `read_lx`, `parse_lx`, `read_savedskf`, and `parse_savedskf` from `ablation.os2`.

## Validated evidence

Across the extracted Lotus Notes OS/2 corpus (`analysis/LotusNotes/cd9f50ab0aebb908/`):

- **34 OS/2 1.x NE binaries** (`12` in `20261103T184336Z-initial/extracted` + `22` decoded TSComp members in `20261103T190552Z-tscomp/decoded`): `266` segments, `485` exports, `3,371` per-segment relocations, `0` parser errors. Cross-module resolution links `SQLSDL.DLL` to `PDBLIB.DLL` across `29` exported Sybase DB-Library ordinals (`_dbcancel@10` through `_dbsetlogintime@67`). AppleTalk `ATALK2.OS2` (`107` exports, `275` relocations) and `ATALK2V2.OS2` (`108` exports, `276` relocations) differ by one export and one relocation.
- **1 OS/2 2.x LX DLL (`IDESK.DLL`, `1,471,550` B, SHA256 `79d132d4a01ed8a59189f9082cdd4fcfe8a516e6f4269d306741abfcec4e979a`):** `11` objects, `322` pages, `408 / 408` named exported entries, `17` import modules (`1,326` unique imports dominated by `INOTES`, `INEM`, and `PMWIN`), and `14,065` fixup records covering `36,037` sites across `148,798 / 148,798` fixup bytes (`0` page mismatches).
- **3 IBM SaveDskF floppy containers:** `WARPBDSK.1DK` (`0x59AA`, `checksum_status="verified"` `0x1eadf32e`, `2,865` sectors, `51` files + volume label `SP DISK.1`, including `OS2KRNLI` sniffed as 32-bit `LX`), `WARPBDSK.2DK` (`0x59AA`, `checksum_status="verified"` `0xd2347ad8`, `2,683` sectors, `58` files + volume label `SP DISK.2`, `49` embedded MZ/NE/LX binaries), and `XR_W003.DSK` (`0x5AAA`, `78` stored sectors, compressed payload preserved as `opaque_compressed_bytes`).

These are format and structural observations, not a vulnerability verdict or proof of complete behavioral coverage.

## Limits

- External OS/2 system DLL ordinals (`DOSCALLS`, `MSG`, `PMWIN`, `PMGPI`, `INOTES`, `INEM`, etc.) are preserved as exact `(module, ordinal)` tuples rather than guessed without the corresponding provider DLL or published ordinal table.
- Compressed SaveDskF (`0x5AAA`/`0x5BAA`) payloads are framed at the header level and marked `opaque_compressed_bytes` without decompression.
- `ablation.os2` performs static binary/container structure recovery only; it does not disassemble 16-bit/32-bit x86 code or execute OS/2 images.
