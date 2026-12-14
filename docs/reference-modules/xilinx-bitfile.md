# XilinxBitfile

Parse standard Xilinx `.bit` files or raw/Bootgen-wrapped/word-swapped/bit-reversed `.bit.bin` and `BOOT.BIN` PL bitstreams, extract IDCODEs (including Zynq UltraScale+ `XCZU*`), and diff normalized payloads without loading a `BinaryContext`.

---

## Why this exists

1. **ATLAS ITk strip firmware ships as .bit files, not ELFs.** FELIX FLX712, ABC130 driver, Atlys ITSDAQ, and HSIO boards all use Xilinx bitfile format. BinaryContext.load_or_build() cannot run on them, so the entire analysis chain is blocked until a parser exists that reads the metadata.

2. **The header fields a through d are always plaintext even when the bitstream is compressed.** Vivado COMPRESS=TRUE scrambles the config packets so they cannot be decoded, but it never touches fields a through d. A parser that reads only those fields returns design name, part number, and build timestamp from a 37 MB file by reading the first 256 bytes.

3. **IDCODE extraction lets you cross-check the declared part number against the silicon.** Every uncompressed 7-series bitstream contains a Type1 Write packet to the IDCODE register with header 0x30018001. Reading the four bytes that follow gives the actual silicon IDCODE. This matters because bitfile filenames and field-b strings are sometimes renamed or wrong.

4. **Batch RE of 100 or more firmware versions requires fast metadata enumeration.** scan_directory() parses all matching .bit files in a directory tree, skips malformed files, and returns XilinxBitfile instances ready for .design_name(), .build_datetime(), and .part_name() queries without touching the bitstream payload.

---

## How it works

```mermaid
flowchart TD
    A(["XilinxBitfile.from_path(path)"]):::input --> B["Path.read_bytes()"]:::primary
    B:::primary --> C["_parse_header(data)"]:::primary
    C:::primary --> D{"preamble == 13-byte magic?"}:::neutral
    D:::neutral -->|no| E(["BitfileError raised"]):::error
    D:::neutral -->|yes| F["Read fields a-d: 16-bit len + ASCII value"]:::secondary
    F:::secondary --> G["Read field e: 32-bit bitstream length + offset"]:::secondary
    G:::secondary --> H["Return _BitfileHeader dataclass"]:::secondary
    H:::secondary --> I(["XilinxBitfile instance"]):::output
    I:::output --> J{"is_compressed()?"}:::neutral
    J:::neutral -->|COMPRESS=TRUE| K(["part_name() gives device from field b"]):::output
    J:::neutral -->|uncompressed| L["bitstream_bytes() loads bs"]:::secondary
    L:::secondary --> M["bs.find(0xAA995566) locates sync word"]:::tertiary
    M:::tertiary --> N["Scan bs at 4-byte stride up to 4096 bytes past sync"]:::tertiary
    N:::tertiary --> O{"word == 0x30018001?"}:::neutral
    O:::neutral -->|yes| P(["idcode_candidate() returns next 4 bytes"]):::output
    O:::neutral -->|not found| Q(["idcode_candidate() returns 0"]):::output
    classDef input     fill:#0d47a1,stroke:#1565c0,color:#fff
    classDef primary   fill:#e65100,stroke:#bf360c,color:#fff
    classDef secondary fill:#004d40,stroke:#00695c,color:#fff
    classDef tertiary  fill:#4a148c,stroke:#6a1b9a,color:#fff
    classDef neutral   fill:#37474f,stroke:#546e7a,color:#fff
    classDef output    fill:#1b5e20,stroke:#2e7d32,color:#fff
    classDef error     fill:#b71c1c,stroke:#c62828,color:#fff
```

---

## Constructor

```python
from ablation.analyzers.xilinx_bitfile import XilinxBitfile, scan_directory

# Standard .bit file
bf = XilinxBitfile.from_path('/path/to/design.bit')
print(bf.summary())

# Raw, 32-bit word-swapped, bit-reversed, or Bootgen-wrapped .bit.bin / BOOT.BIN PL partition
raw_bf = XilinxBitfile.from_raw('/path/to/emp_firmware_TE0807_wrapper.bit.bin')
boot_pl = XilinxBitfile.from_raw(raw_bytes, name='01-emp_firmware_TE0807_wrapper.bit.0.bin')
diff = raw_bf.diff_payload(boot_pl, max_regions=32)
print(diff['identical'], diff['differing_bytes'], diff['diff_regions'][:4])
```

No `from_context()` variant because this is a file-format parser that does not use `BinaryContext`.

### Raw normalization (`from_raw`) and `XilinxFrameDecoder` compatibility

`XilinxBitfile.from_raw(source, *, name=None)` accepts `str`, `Path`, `bytes`, or `bytearray`:

- If the 13-byte `.bit` `_PREAMBLE` is present, parses via `_parse_header()` and populates `_bs_cache`.
- Otherwise probes 4 byte/word orientations (`"native"`, `"word-swapped"`, `"bit-reversed"`, `"bit-reversed+word-swapped"`) to locate the `0xAA995566` sync word.
- Skips Bootgen width-detection headers where `0xAA995566` is immediately followed by `b"XLNX"` (`0x584C4E58`) and prefers the sync offset with valid Type1 config packets / `0x30018001` IDCODE.
- Populates `_bs_cache` with the normalized big-endian bitstream bytes so `bitstream_bytes()`, `idcode_candidate()`, and `XilinxFrameDecoder.from_bitfile(bf)` work directly on in-memory raw images without disk reads.

---

## Key methods

| Method | Returns |
|---|---|
| `bf.summary()` | One block with design, part, date, bitstream size, and IDCODE |
| `bf.design_name()` | Field a: design name and Vivado directives |
| `bf.part_name()` | Field b: full part string such as xcku115-flvf1924-2-e |
| `bf.build_date()` | YYYY/MM/DD |
| `bf.build_time()` | HH:MM:SS |
| `bf.build_datetime()` | YYYY/MM/DD HH:MM:SS |
| `bf.is_compressed()` | True if COMPRESS=TRUE in design name |
| `bf.bitstream_bytes()` | Raw bitstream bytes, loads up to 37 MB into memory |
| `bf.extract_strings(min_len=6)` | ASCII strings from uncompressed bitstreams only |
| `bf.sync_word_offset()` | Byte offset of 0xAA995566 in the bitstream (skipping Bootgen `XLNX` width headers), or -1 |
| `bf.idcode_candidate()` | IDCODE from Type1 Write packet, or 0 if compressed or not found |
| `bf.device_name()` | Device string from `XILINX_IDCODES` (exact match, then lower-28-bit revision-nibble fallback), or lowercase prefix of `part_name` |
| `bf.diff_payload(other, *, max_regions=32)` | Compare normalized payloads from each image's `0xAA995566` sync word; returns `self_len`, `other_len`, `common_len`, `self_sha256`, `other_sha256`, `identical`, `differing_bytes`, `differing_words`, `first_diff_offset`, `self_idcode`, `other_idcode`, `same_idcode`, and `diff_regions` |

---

## Batch use

```python
results = scan_directory('/media/research/flx_fw/', '*.bit')

from collections import Counter
parts = Counter(r.part_name().split('-')[0] for r in results)
print(parts)  # Counter({'xcku115': 39})

for bf in sorted(results, key=lambda x: x.build_datetime()):
    print(bf.build_datetime(), bf.design_name()[:60])
```

---

## Known IDCODEs

| IDCODE | Device | Application |
|---|---|---|
| 0x01C22093 | XC3S50AN | ABC130 driver PCB |
| 0x04001093 | XC6SLX45 | Atlys ITSDAQ board |
| 0x03651093 | XC7K325T | Genesys2 ITSDAQ |
| 0x0363C093 | XC7K160T | Generic 7-series |
| 0x38425093 | XCKU115 | FELIX FLX712 readout card |
| 0x14B37093 | XC2VP30 | Virtex-2 Pro legacy |
| 0x04A47093 | XCZU4CG/XCZU4EG/XCZU4EV | CERN EMP TE0807 (`xczu4eg-fbvb900-1-e`) PL IDCODE |
| 0x04711093 / 0x14711093 | XCZU2CG/XCZU2EG | ZynqMP ES1 / production |
| 0x04710093 / 0x14710093 | XCZU3CG/XCZU3EG | ZynqMP ES1 / production |
| 0x04721093 | XCZU4CG/XCZU4EG/XCZU4EV (PS) | ZynqMP PS IDCODE |
| 0x04720093 | XCZU5CG/XCZU5EG/XCZU5EV (PS) | ZynqMP PS IDCODE |
| 0x14730093 | XCZU7CG/XCZU7EG/XCZU7EV (PS) | ZynqMP PS IDCODE |
| 0x24738093 | XCZU9CG/XCZU9EG (PS) | ZynqMP PS IDCODE |

`device_name()` checks exact `XILINX_IDCODES` first and falls back to matching the lower 28 bits (`idcode & 0x0FFFFFFF`) when only the silicon revision nibble `[31:28]` differs.

---

## Header format

```
Offset  Width  Field
0       13     Preamble: 00 09 0F F0 0F F0 0F F0 0F F0 00 00 01
13       1     Tag 'a' (0x61)
14       2     Length (big-endian uint16)
16       N     Design name (null-padded ASCII)
               Tags 'b', 'c', 'd' follow in the same format
               Tag 'e' (0x65)
               4     Bitstream length (big-endian uint32)
               N     Bitstream data
```

Fields a through d are always plaintext ASCII. Field e is the raw FPGA configuration bitstream. Vivado COMPRESS=TRUE applies a bitswap transform to field e only.

---

## Limitations

- Versal PDI format has a different header magic and is not handled. FLX155 and FLX182 use PDI.
- Compressed bitstreams: config packets are not parseable. Use part_name() for device identification.
- MCS format is not handled here.

---

## FORGE status

**PASSED** 0 CRITICAL, 0 HIGH, 2 MEDIUM. Cached in ~/.ablation/forge_cache.json.

| Finding | Severity |
|---|---|
| from_path() loads the entire file to parse a 128-byte header | MEDIUM |
| bitstream_len is not validated against file size so truncated files return short data silently | MEDIUM |
