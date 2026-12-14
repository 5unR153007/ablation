# UBootFitAnalyzer

**Module:** `ablation/analyzers/uboot_fit.py` · **CLI:** `ablation fit`

Pure-stdlib analyzer for U-Boot legacy `uImage` / `boot.scr` containers (`0x27051956`) and Flattened Image Tree / Device Tree blobs (`0xD00DFEED`): FIT, DTBO overlays, and plain FDT/DTB.

---

## Why this exists

Embedded Linux and ZynqMP boot chains ship stage-2 boot scripts (`boot.scr`), kernel/DTB FIT bundles (`image.ub`), and runtime FPGA device-tree overlays (`.dtbo`) that are neither ELFs nor standard filesystems. Inspecting them manually with `dumpimage` or `dtc` misses automated verified-boot checks, digest mismatches, and hardware MMIO/FPGA overlay extraction. `UBootFitAnalyzer` parses both container families directly in pure Python with strict bounds checking and structured findings.

---

## Usage

### Python API

```python
from ablation.analyzers.uboot_fit import UBootFitAnalyzer, UBootFitError

analyzer = UBootFitAnalyzer.from_path('/path/to/image.ub')
report = analyzer.analyze()
print(report.summary())

# Extract legacy boot.scr script commands
scr = UBootFitAnalyzer.from_path('/path/to/boot.scr')
script_text = scr.extract_script()

# Extract FIT image payloads safely into a directory
paths = analyzer.extract_images('/tmp/fit-images')
```

`UBootFitAnalyzer.from_bytes(data, name="<bytes>")` accepts an in-memory buffer. Both `from_path()` and `from_bytes()` enforce `MAX_IMAGE_BYTES = 256 * 1024 * 1024` (256 MiB).

### CLI

```bash
ablation fit /path/to/boot.scr
ablation fit /path/to/boot.scr --extract-script boot.txt
ablation fit /path/to/image.ub --json
ablation fit /path/to/image.ub --json report.json --extract-dir ./fit_out
ablation fit /path/to/overlay.dtbo --json
```

CLI options:

| Flag | Default | Description |
|---|---|---|
| `<target>` | required | Path to `uImage`, `boot.scr`, `image.ub`, `.dtb`, or `.dtbo` |
| `--json [FILE]` | `None` | Emit JSON to stdout when `--json` is passed alone, or write JSON to `FILE` |
| `--extract-script FILE` | `None` | Write decoded U-Boot `IH_TYPE_SCRIPT` text to `FILE` |
| `--extract-dir DIR` | `None` | Extract FIT image payloads (or legacy payload) into `DIR` |

---

## Supported formats and verification

### 1. Legacy uImage / `boot.scr` (`0x27051956`)

- Unpacks the 64-byte big-endian header (`>7I4B32s`).
- Validates header CRC32 `ih_hcrc`, computed with bytes `[4:8]` zeroed, and payload CRC32 `ih_dcrc` via `zlib.crc32`.
- Records `header_crc_valid`, `data_crc_valid`, `timestamp_utc`, `os_name`, `arch_name`, `image_type`, `compression`, `load_address`, `entry_point`, and `name`.
- For `IH_TYPE_SCRIPT` (`ih_type == 6`), parses the big-endian `>I` length table terminated by `0`, decodes script text, strips comments into `script_commands`, and extracts `boot_targets` from `fatload`, `ext4load`, `ext2load`, `load`, `tftpboot`, `tftp`, `pxe`, `bootm`, `booti`, `bootz`, and `test -e`/`boot_target` references.
- Reports `HIGH` `INTEGRITY` findings on `hcrc` or `dcrc` mismatches, and an `INFO` `VERIFIED_BOOT` finding explaining that legacy `uImage` relies on CRC32 without cryptographic signatures.

### 2. FIT, DTBO, and FDT (`0xD00DFEED`)

- Validates FDT v17 header (`>10I`), `totalsize`, `off_dt_struct`, `off_dt_strings`, and walks `FDT_BEGIN_NODE`, `FDT_END_NODE`, `FDT_PROP`, `FDT_NOP`, `FDT_END` with 4-byte alignment and `_MAX_FDT_DEPTH = 64`.
- Classifies `kind` as `"fit"` when `/images` or `/configurations` is present, `"dtbo"` when `/__fixups__`, `/__local_fixups__`, `fragment@*`, or `__overlay__` is present, or `"fdt"`.
- Under `/images/*`: parses `description`, `type`, `arch`, `os`, `compression`, `load`, `entry`, `data_size`, and `data_sha256`, and verifies every `hash@*` child digest (`sha1`, `sha256`, `sha384`, `sha512`, `md5`, `crc32`). Also inspects embedded FDT payloads for `chosen/bootargs`.
- Under `/configurations/*`: records `kernel`, `fdt`, `ramdisk`, `loadables`, `hash@*`, and `signature@*` metadata (`algo`, `key-name-hint`, `value_len`, `signer-name`, `signer-version`). Sets `verified_boot_enforced = True` when non-empty `signature@*` nodes are present, while explicitly noting that cryptographic signature verification requires the corresponding public key. Emits a `MEDIUM` `VERIFIED_BOOT` finding when a FIT image has zero `signature@*` nodes.
- For DTBO overlays: parses `/__symbols__` and `/__fixups__`, resolves `target_symbol` on `fragment@*` phandle fixups, and extracts `firmware_name` (`firmware-name`) plus overlay node `compatible`, decoded `reg` (`[{"addr": hex, "size": hex}]` from `#address-cells`/`#size-cells`, defaulting to `2` and `2`), `interrupts`, `resets`, and `clocks`.

---

## Report dataclasses

| Class | Purpose |
|---|---|
| `UBootFitReport` | Top-level report with `kind`, `path`, `size`, `sha256`, `legacy`, `fdt_version`, `description`, `timestamp_utc`, `chosen_bootargs`, `images`, `configurations`, `hash_nodes`, `signature_nodes`, `verified_boot_enforced`, `dtbo_fragments`, `symbols`, `fixups`, `findings`; provides `to_dict()` and `summary()` |
| `LegacyUImage` | Legacy header fields, CRC validity booleans, decoded OS/arch/type/compression, `payload`, `script_text`, `script_commands`, `boot_targets` |
| `FitImageEntry` | Image entry metadata, `data_sha256`, `hashes`, `signatures` |
| `FitConfiguration` | Configuration entry: `kernel`, `fdt`, `ramdisk`, `loadables`, `hashes`, `signatures` |
| `FitHashNode` | `path`, `algo`, `expected_hex`, `actual_hex`, `valid`, `note` |
| `FitSignatureNode` | `path`, `algo`, `key_name_hint`, `value_len`, `signer_name`, `signer_version` |
| `DtboOverlayFragment` | `name`, `target_path`, `target_phandle`, `target_symbol`, `firmware_name`, `overlay_nodes` |

---

## Safety and error handling

- Fatal structural corruption raises `UBootFitError`, including unknown magic, `< 64`-byte legacy headers, out-of-bounds `ih_size`, `< 40`-byte FDT headers, out-of-bounds offsets or tokens, and nesting depth above 64.
- Non-fatal integrity failures on structurally valid images are recorded in `findings` and reflected on `valid`, `header_crc_valid`, and `data_crc_valid` flags, covering bad `hcrc`/`dcrc`, mismatched or missing FIT `hash@*` digests, and missing `signature@*` nodes.
- `extract_images(out_dir)` sanitizes FIT node names by replacing `/`, `\`, and `..`, stripping leading `.` or `_`, and deduplicating collisions, then verifies `dest.resolve().is_relative_to(out_dir.resolve())` before writing bytes.
- Signature presence indicates structural metadata only; cryptographic signature verification against a public key is not performed.

---

## See also

- [ZynqMpBootImage](zynqmp-boot-image.md)
- [XilinxBitfile](xilinx-bitfile.md)
- [EmbeddedRootfsScanner](embedded-rootfs-scanner.md)
- [↑ Back to INDEX](../INDEX.md)
