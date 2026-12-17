<a id="power-firmware-secex"></a>
# IBM POWER System Firmware & IBM Z Secure Execution Headers

`ablation.powerfw` and `ablation.ibm_zos.secex` parse IBM POWER system firmware packages and IBM Z Secure Execution (`IBMSecEx`) Ultravisor headers strictly statically using only the Python standard library, with zero target code execution, zero disk/ISO mounting, and zero external cryptographic dependencies.

## Capabilities

1. **IBM POWER `UI\x00\x03` Update Images & `0x0222` LID Containers (`ablation/powerfw/ui3.py`):**
   - Streams large firmware images (`322+ MB`) at constant memory, parsing the 128-byte `UI\x00\x03` header, 16-byte LID Table of Contents, and 108-byte (`0x6c`) `0x0222` LID headers (including BCD timestamps and payload classification).
   - Verifies every LID payload against its MPEG-2 MSB-first CRC-32 (`poly=0x04C11DB7, init=0, xorout=0`) at C speed via byte bit-reversal plus `zlib.crc32`.
   - Parses the Marker LID (`0x80a00001`), the Master Container Directory (`MSTCONT`, `0x80d00020`), and multi-LID OpenPOWER Secure Boot (`STB`) component SHA-512 digests, with traversal-, symlink-, overwrite-, and size-bounded LID extraction.
2. **OpenPOWER Secure Boot (`STB` `0x17082011`) Containers (`ablation/powerfw/stb.py`):**
   - Parses 4096-byte `ROM_container_raw`, `ROM_prefix_header_raw` (ECDSA-P521 HW/SW public key layout and SHA-512 prefix key-hash check), and `ROM_sw_header_raw` (`component_id`, payload size, SHA-512 software payload digest) for both inline and detached STB header LIDs.
3. **IBM RS/6000 pSeries PPS Microcode & PReP `.6xe` (`ablation/powerfw/pseries.py`):**
   - Extracts part numbers, copyright banners, PowerPC `0x0100` reset exception vectors and branch targets, ASCII build timestamps, erased `0xFF` flash margins, and PPC32 `blr`/`mflr` counts across RS/6000 flash ROMs and PReP `.6xe` standalone big-endian PowerPC32 flash utilities.
4. **IBM `mcode_ecc.outf` Microcode Catalog & Non-Mounting ISO Inventory (`ablation/powerfw/mcode.py`, `cli.py`):**
   - Parses `%`-delimited `key=value` IBM microcode catalog files and summarizes ISO9660 firmware bundles via pure-stdlib `ISO9660` without mounting.
5. **IBM POWER / AIX CHRP Boot Images (`ablation/powerfw/chrp.py`) & Multi-LID Tarball Inventory (`ui3-tarballs`):**
   - Parses sectionless big-endian PPC32 CHRP boot images (`cd7200_bootfile.exe`), decoding OpenFirmware/RPA `PT_NOTE` descriptors (`PowerPC` `0x1275`, `IBM,RPA-Client-Config` `0x12759999`), 64-byte AIX `bosboot` (`0x11112015`) headers, LZW-compressed AIX XCOFF64/32 kernels via `ablation.dynix.lzw.decompress_z`, and AIX `0x01020304` 4 KiB per-block compressed RAMFS directories (keeping compressed RAMFS blocks explicitly `opaque_compressed_bytes` fail-closed).
   - Inventories gzipped POSIX tarball LIDs (`FIPSFS` and `ROOTFS`) inside `UI\x00\x03` images purely in memory with hard per-LID decompression ceilings and zero disk mounting.
6. **IBM Z Secure Execution (`IBMSecEx`) Ultravisor Headers (`ablation/ibm_zos/secex.py`):**
   - Parses `s390x` Protected Virtualization `pv_hdr` v1.0 headers (`signature=IBMSecEx`, `version`, `header_size`, AES-GCM IV, key-slot count `nks`, encrypted area size `sea`, encrypted page count `nep`, plaintext control flags `pcf`, `pld`/`ald`/`tld` SHA-512 digests, 80-byte host-key slots with 32-byte `PHKH`, encrypted area, and 16-byte GCM tag).
   - Verifies NIST P-521 (`secp521r1`) affine elliptic-curve membership (`y^2 = x^3 - 3x + b mod (2^521 - 1)`) of the 160-byte customer communication public key in pure Python modular arithmetic.

## Architecture

```mermaid
flowchart TD
    A(["IBM POWER Firmware / IBMSecEx Input"]):::input --> B["UI3/LID Streamer + MPEG-2 CRC-32\n(ablation/powerfw/ui3.py)"]:::primary
    B --> C["OpenPOWER STB (0x17082011) &\nMSTCONT Multi-LID SHA-512 Verifier"]:::secondary
    A --> D["pSeries PPS Microcode / PReP .6xe /\nmcode_ecc.outf / Non-Mounting ISO"]:::neutral
    A --> E["IBM Z IBMSecEx pv_hdr v1.0 &\nPure-Python NIST P-521 Verifier"]:::secondary
    C --> F(["Deterministic JSON CLI Output &\nBounded LID Extraction"]):::output
    D --> F
    E --> F
    classDef input fill:#0d47a1,stroke:#1565c0,color:#fff
    classDef primary fill:#e65100,stroke:#bf360c,color:#fff
    classDef secondary fill:#004d40,stroke:#00695c,color:#fff
    classDef neutral fill:#37474f,stroke:#546e7a,color:#fff
    classDef output fill:#1b5e20,stroke:#2e7d32,color:#fff
```

## Usage

```bash
ablation powerfw ui3-info 01VL930_139_040.img [--summary-only]
ablation powerfw ui3-verify 01VL930_139_040.img
ablation powerfw ui3-extract 01VL930_139_040.img OUT_DIR --lid 0x80d00020 --strip-stb
ablation powerfw ui3-tarballs 01VL930_139_040.img [--component FIPSFS]
ablation powerfw chrp-info cd7200_bootfile.exe [--skip-kernel]
ablation powerfw chrp-extract-kernel cd7200_bootfile.exe OUT_KERNEL.xcoff
ablation powerfw stb-info CONTAINER.bin
ablation powerfw pseries-info TR97069.img
ablation powerfw mcode-info mcode_ecc.outf [--include-entries]
ablation powerfw inventory FIRMWARE_DIR [--scan-iso]
ablation ibm-zos secex-info hpse-pipeline-prod-vm-25.3.1-se-header.bin
```

Module entry points: `python3 -m ablation.powerfw` and `python3 -m ablation.ibm_zos secex-info`.

## Validated Evidence (Session 92)

Verified in deterministic isolated run `analysis/firmware/20261217T210000Z-powerfw-secex-alpha-pe/` (`14/14` byte-identical JSONs across `results/` and `rerun/`, `28` empty `.stderr` files):

- **`01VL930_139_040.img` (`322,754,208` B, IBM POWER `FW930.41` / `VL930_139`, build `20210303`):**
  - **`156 / 156` (`100.000%`)** LID MPEG-2 CRC-32 checksums verified with `0` failures.
  - **`32 / 32` (`100.000%`)** OpenPOWER `STB` (`0x17082011`) prefix SHA-512 key-hashes verified; **`34`** `MSTCONT` (`0x80d00020`) components decoded; **`29 / 31`** signed multi-LID software payloads verified directly by SHA-512 (including `POWERVM` `64 MiB`, `PNOR` `64 MiB`, `HOSTBOOT` `5.59 MiB`, `HBRT`, `OPAL`, `OPALP`, `OCC`, `ULTRAV`, and `MSTCONT`), while `FIPSFS` and `ROOTFS` are flagged as multi-LID split gzipped POSIX tarballs (`opt/fips/...`, `usr/sbin/...`, `etc/...`).
- **`eserver-pseries/` & `system-firmware/`:**
  - `5 / 5` RS/6000 PPS Microcode flash ROMs (`P12H0456.IMG`, `TR97069.img`, `tig97161.img`, `DOR97069.img`, `beta112.img`), `2 / 2` PReP `.6xe` big-endian PowerPC32 flash tools (`flash.6xe`, `43` and `45` `blr` returns), `1` `IPLROM` XCOFF32, `mcode_ecc.outf` (`2,173` microcode records), and `io_image_all.iso` (`2,355` files indexed non-mounting).
- **2025 IBM Z `IBMSecEx` Ultravisor Headers (`collections/firmware/hyper-protect/`):**
  - `hpse-pipeline-prod-vm-25.3.1-se-header.bin` (`720` B, `7,256` encrypted pages = `29.72 MiB`, `P-521 on_curve_verified=True`) and `ibm-hyper-protect-container-runtime-25.1.0-se-header.bin` (`720` B, `7,222` encrypted pages = `29.58 MiB`, `P-521 on_curve_verified=True`), sharing the same two 32-byte host-key `PHKH` digests in swapped slot order.

- **Session 94 Additions (`analysis/session94/20261217T220000Z-dbrm-tns100-chrp-xcoff64-rom/`):**
  - `cd7200_bootfile.exe` (`28,311,552` B CHRP PPC32 boot image): decoded `PowerPC` (`0x1275`) and `IBM,RPA-Client-Config` (`0x12759999`) notes, 64-byte `bosboot` (`0x11112015`), LZW-decompressed AIX 64-bit XCOFF64 kernel (`9,678,722` B -> `37,548,762` B exact header match, `20,524` named exports with `0` anonymous entries after the `ldsym_64`/`syment_64`/`aouthdr_64` fix), and `0x01020304` AIX RAMFS table (`9,125` contiguous 4 KiB blocks = `37,376,000` B logical, `opaque_compressed_bytes`); `BinaryContext` recovers `334` functions, `2,196` call edges, and `2,033` strings in the PPC32 bootstrap stub.
  - `01VL930_139_040.img` (`ui3-tarballs`): inventoried all `7 / 7` gzipped POSIX tarball LIDs non-mounting (`FIPSFS` `3` LIDs / `729` files / `252` ELFs / `85.07 MB` + `ROOTFS` `4` LIDs / `795` files / `469` ELFs / `68.31 MB` = **`1,524` files**, **`721` ELFs**, `153.38 MB` uncompressed).

These are static format, integrity, and architectural structure observations only, not a vulnerability verdict or dynamic emulation claim.

## Limits

- Does not verify ECDSA-P521 signatures against external IBM hardware root certificates or decrypt `IBMSecEx` AES-256-GCM confidential VM encrypted areas.
- AIX `0x01020304` compressed RAMFS blocks inside `cd7200_bootfile.exe` remain explicitly tagged `opaque_compressed_bytes` fail-closed.
