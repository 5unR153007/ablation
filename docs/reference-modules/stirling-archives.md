<a id="stirling-archives"></a>
# Stirling Archives & PKWARE DCL Unpacking

`ablation.stirling` is a pure-stdlib static parser and lossless decompressor for Stirling Technologies legacy software distribution containers:

- **PKWARE DCL Implode (`dcl_explode`)**: canonical bit-inverted Huffman literal (256 symbols), length (16 symbols), and distance (64 symbols) decoding with 4/5/6-bit sliding-window dictionaries and overlapping RLE back-references.
- **Stirling `TSComp` (`0x655D138C`)**: single-file compressed containers used by Lotus Notes OS/2 DataLens drivers and legacy DOS/OS/2 installers.
- **Stirling InstallShield 3.x `Z` (`0x135D658C`)**: single-volume (`.Z`, `_setup.lib`) and multi-volume split (`.1..N`) installer archives, including automatic sibling volume discovery and cross-volume split stream reassembly.

No third-party tools (`unshield`, `icomp`, `blast`, `libmspack`, or external decompressors) are required. This is a static format-unpacking utility only; no extracted binary is executed and no vulnerability verdict is made.

---

## Architecture

```mermaid
flowchart TD
    A(["Input File / Volume Set"]):::input --> B{"Format Magic"}:::neutral
    B -->|"0x655D138C"| C["TSComp Parser\nHeader, DOS date/time, ASCII name"]:::primary
    B -->|"0x135D658C"| D["InstallShield 3.x Z Parser\n255-byte header + sibling .2..N discovery"]:::primary
    B -->|"Raw PKWARE DCL"| E["dcl_explode()\n2-byte header (lit_mode, dict_bits)"]:::secondary
    C --> E
    D --> F["TOC Directory & File Tables\nCross-volume [0xFF:toc_offset) concatenation"]:::secondary
    F --> E
    E --> G["Kraft-Verified Canonical Huffman\n256 lit / 16 len / 64 dist + max_output cap"]:::tertiary
    G --> H(["Safe Extraction & SHA-256 Manifest\nSymlink / traversal / overwrite fail-closed"]):::output
    classDef input fill:#0d47a1,stroke:#1565c0,color:#fff
    classDef primary fill:#e65100,stroke:#bf360c,color:#fff
    classDef secondary fill:#004d40,stroke:#00695c,color:#fff
    classDef tertiary fill:#4a148c,stroke:#6a1b9a,color:#fff
    classDef neutral fill:#37474f,stroke:#546e7a,color:#fff
    classDef output fill:#1b5e20,stroke:#2e7d32,color:#fff
```

---

## CLI Usage

Run through either `ablation stirling` or `python3 -m ablation.stirling`:

```bash
# Inspect or extract a Stirling TSComp (0x655D138C) single-file container
python3 -m ablation.stirling tscomp-info INPUT.DL$ --hash
python3 -m ablation.stirling tscomp-extract INPUT.DL$ OUTPUT_DIR [--overwrite]

# Inspect or extract an InstallShield 3.x Z (0x135D658C) single or multi-volume archive
python3 -m ablation.stirling isz-info _setup.lib
python3 -m ablation.stirling isz-info rgwiis.1 --no-members
python3 -m ablation.stirling isz-extract rgwiis.1 OUTPUT_DIR [--volumes v2 v3 ...] [--overwrite]

# Decompress a raw PKWARE DCL Implode stream
python3 -m ablation.stirling explode INPUT.dcl OUTPUT.bin [--max-output 67108864]
```

Every extraction subcommand enforces strict fail-closed path safety:

- Rejects symlink root directories, symlink ancestor segments, symlink target paths, and directory collisions.
- Enforces safe filename/path segment allowlists and verifies resolved output stays strictly inside the destination root.
- Caps per-file output (`DEFAULT_MAX_OUTPUT = 64 MiB`), multi-file extraction totals (`DEFAULT_MAX_TOTAL_OUTPUT = 512 MiB`), and input volume reads (`256 MiB`) against zip-bomb and memory-exhaustion payloads.
- Refuses to overwrite existing files unless `--overwrite` is explicitly passed.

---

## Python API

```python
from ablation.stirling import (
    dcl_explode,
    read_tscomp,
    extract_tscomp,
    read_installshield_z,
    extract_installshield_z,
)

# TSComp
ts = read_tscomp("$DBDLENS.DL$")
raw_dll = ts.decompress()

# Single- or multi-volume InstallShield 3.x Z (auto-discovers rgwiis.2..7)
isz = read_installshield_z("rgwiis.1")
for member in isz.members:
    data = isz.read_member_bytes(member)
```

---

## Verified Corpus Evidence

Validated across real IBM-RE archives with byte-identical independent CLI reruns (`results/` vs `rerun/`) and zero errors:

| Corpus Archive | Format | Members | Compressed Bytes | Uncompressed Bytes | Verification |
|---|---|---:|---:|---:|---|
| Lotus Notes OS/2 `datalo/*` | `TSComp` (`0x655D138C`) | `39 / 39` | - | `2,041,824` | 39/39 bit-for-bit SHA-256 identical to prior decoded ground truth (`$DBDLENS.DLL` `77,312` B `04ac1de5...`, `PDBLIB.DLL` `187,353` B `4bcc0d17...`) |
| Informix `rbosvr` `_setup.lib` | InstallShield 3.x `Z` (1 vol) | `5 / 5` | `70,396` | `219,653` | Exact declared size match (`setup.ini`, `_ISRES.DLL`, `_isuser.dll`, `install.dll`, `CTL3D32.DLL`) |
| Informix `rbosvr` `rgwiis.1..7` | InstallShield 3.x `Z` (7 vols, 14 dirs) | `519 / 519` | `8,156,593` | `8,888,420` | Exact declared size match across all `519` members including all `4` cross-volume splits (`rbodemo.zip` vols 1..2, `pspbrwse.jbf` vols 2..3, `shoe_men32.jpg` vols 3..4, `JavaRboScope.war` `3,556,405` B vols 4..7) |

---

## Validation and Boundaries

Run unit and corpus tests with:

```bash
python3 -m pytest -v tests/test_stirling_archives.py
```

Current boundaries:

- Targets Stirling `TSComp` (`0x655D138C`), InstallShield 3.x `Z` (`0x135D658C`), and raw PKWARE DCL Implode streams only.
- InstallShield 5+/6+ CAB archives (`ISc(` / `0x28635349`) use a separate cabinet format and are out of scope for `ablation.stirling`.
- `StirlingError` is raised fail-closed on invalid magic, truncated streams, out-of-range Huffman codes or back-reference distances, missing split volumes, declared-vs-actual size mismatches, or unsafe output paths.

### Source Map

| Module | Responsibility |
|---|---|
| `ablation/stirling/dcl.py` | Pure-stdlib PKWARE DCL Implode `dcl_explode()` with Kraft-verified Huffman tables and `max_output` guard |
| `ablation/stirling/tscomp.py` | Stirling `TSComp` (`0x655D138C`) parser, decompressor, and fail-closed extractor |
| `ablation/stirling/installshield_z.py` | Single- and multi-volume InstallShield 3.x `Z` (`0x135D658C`) parser, split-stream reader, and safe extractor |
| `ablation/stirling/cli.py` | `tscomp-info`, `tscomp-extract`, `isz-info`, `isz-extract`, and `explode` CLI commands |
| `tests/test_stirling_archives.py` | Unit, negative/safety, CLI, and IBM-RE corpus verification tests |
