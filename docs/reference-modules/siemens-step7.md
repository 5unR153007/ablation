# Siemens SIMATIC STEP 7 Project Parser

`Step7Project` and `DbfTable` decode classic Siemens SIMATIC STEP 7 v5.x project trees and `.zip` archives using only the Python standard library. The parser reads dBase III and dBase IV tables, reconstructs memo streams, disassembles bounded S7-300 and S7-400 MC7 bytecode, maps inter-block calls and peripheral I/O accesses, and reports network and configuration findings without temporary disk extraction.

---

## Why parse STEP 7 project archives directly?

Industrial control backups often arrive as archived engineering projects rather than flat ROM dumps. A STEP 7 project splits symbol names, block headers, compiled MC7 machine code, hardware addresses, NetPro transport endpoints, and Structured Control Language sources across dozens of dBase `.DBF` and `.DBT` files.

Inspecting individual files with string searches misses how those records join:

- `SYMLIST.DBF` maps symbolic names such as `DB_Input` or `FB_Step_Dual_Mode` to logical block addresses.
- `SUBBLK.DBF` and `SUBBLK.DBT` store compiled MC7 instructions, data block layouts, languages, and Know-How Protection flags inside dBase IV memo blocks.
- `BSTCNTOF.DBF` and `BSTCNTON.DBF` record offline versus online block containers, exposing configuration drift between engineering workstations and deployed CPUs.
- `CONN/VERBTAB.DBF`, `CONN/S7wnrfc/IPVERB.DBF`, and `sdb/*.PG` system data blocks hold ISO-on-TCP TSAP identifiers and station IPv4 addresses.

`Step7Project` joins these tables in memory and produces one reproducible inventory and security assessment.

---

## Format overview

### dBase III and dBase IV tables

STEP 7 stores project relational tables in dBase format:

- Version `0x03` indicates a dBase III table without memo fields.
- Version `0x83` indicates a dBase III+ table paired with 512-byte `.DBT` memo blocks terminated by `0x1A`.
- Version `0x8B` indicates a dBase IV table paired with `.DBT` memo blocks prefixed by the eight-byte header `FF FF 08 00 <uint32_le total_length>`.

`DbfTable` validates header lengths, record counts, and column widths before slicing active rows and resolving memo pointers.

### Bounded MC7 static analysis

Executable `SUBBLK.DBF` rows carry big-endian MC7 bytecode for `OB`, `FB`, `FC`, `SFB`, and `SFC` blocks. `analyze_mc7` walks instruction boundaries up to an explicit instruction budget and extracts:

- Unconditional and conditional block calls such as `UC FC`, `CC FC`, `UC FB`, `UC SFC`, and `UC SFB`, skipping trailing `70 0B` area-pointer parameter descriptors without losing instruction alignment.
- Data block context switches via `OPN DB`, `OPN DI`, and `CDB`.
- Peripheral, process-image, bit-memory, and data-block loads and transfers across `PI`, `PQ`, `I`, `Q`, `M`, `DB`, and `DI` areas.

---

## Usage

### Python API

```python
from ablation.parsers.siemens_step7 import Step7Project, DbfTable

project = Step7Project.from_zip('/path/to/plc_project.zip')
print(project.summary())

report = project.to_dict()
for edge in report['call_graph']:
    print(edge['caller'], '->', edge['callee'])

table = DbfTable.from_path('/path/to/SYMLIST.DBF')
print(table.active_records if hasattr(table, 'active_records') else len(table.records))
```

### CLI

```bash
ablation step7 /path/to/plc_project.zip
ablation step7 /path/to/plc_project_dir --json
ablation step7 /path/to/SYMLIST.DBF --json step7_symlist.json
```

---

## Privacy and safety boundaries

- `redact_names=True` is enabled by default. Engineer attributions in `CREATOR` columns, `MkProfil` workstation paths, and source comments are structurally redacted while preserving technical group codes, block identifiers, TSAP strings, and SHA-256 digests.
- `Step7Project.from_zip()` streams archive entries in memory and skips oversized WinCC SQL `.hmi` database blobs rather than unpacking archives to disk.
- `know_how_protected` reports whether the `PASSWORD` column in `SUBBLK.DBF` is non-zero. The parser does not modify project files or strip protection flags.
- Findings describe static project configuration such as passive RFC 1006 TSAP listeners with unspecified remote peers, online versus offline container drift, and minimal fault-masking `OB86` or `OB122` handlers. Static archive findings do not establish live network reachability on deployed plant networks.
