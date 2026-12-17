<a id="openvms"></a>
# OpenVMS BACKUP, PCSI, EIHD/IHD, and DEC VAX Analysis

`ablation.vms` parses OpenVMS `BACKUP` save sets (`0x0100` `BBH` 256-byte headers across VAX `0x0400`, Alpha `0x0800`, and IA64 `0x1000`), OpenVMS POLYCENTER Software Installation (`.pcsi`) ASN.1 BER sequential containers (`0xFFFF` + `0x74`), OpenVMS Alpha Extended Image Headers (`EIHD`, `EIHA`, `EIHS`, `EIHI`, `EISD`, `EIAF`), and OpenVMS VAX Image Headers (`IHD`, `IHA`, `IHS`, `IHI`, `ISD`, `IHF`), and decodes variable-length DEC VAX CISC instructions using only the Python standard library. Both OpenVMS Alpha `EIHD` and OpenVMS VAX `IHD` integrate directly into `BinaryContext`, `WindowAnalyzer`, and `ablation vms`.

## Why this exists

1. **OpenVMS kits use native block and ASN.1 BER containers.** Legacy OpenVMS distributions ship either as multi-block `BACKUP` save sets (`BBH` + `BRH` + `BSA` attribute TLVs with 32-byte PDP-11 mixed-endian `FAT` record descriptors and `/GROUP_SIZE` `applic=2` XOR parity blocks) or as `.pcsi` indefinite-length ASN.1 BER kits containing Product Description Language (PDL) statements and multi-chunk file streams.
2. **OpenVMS Alpha and VAX executables are neither ELF nor ECOFF.** OpenVMS Alpha binaries use `EIHD` (`majorid=3`) with Linkage Section Procedure Descriptors (`PD`) and `EIAF` linkage-pair fixups, while OpenVMS VAX binaries use `IHD` (`0205`) with 2-byte procedure entry register masks (`^m<r2..r11,iv,dv>`) and in-place `IHF` `G^` shareable-image vectors.
3. **Shareable images and unstripped binaries carry rich RMS-framed symbol tables.** `ablation.vms` parses both RMS-framed Global Symbol Tables (`GST`: Alpha `EOBJ$C_EGSD` and VAX `OBJ$C_GSD` universal exports) and Debug Symbol Tables (`DST`: 16-bit Alpha and 8-bit VAX `MODBEG`/`RTNBEG`/`RTNEND` routine bounds and compiler stamps).
4. **DEC VAX requires a variable-length CISC operand-specifier decoder.** `VaxDecoder` decodes all 16 VAX addressing modes (short literal, `[Rx]` indexed, register, deferred, autodecrement, autoincrement, PC-immediate, PC-absolute, and byte/word/long displacements and deferred displacements), 1-byte (`0x00..0xFC`) and 2-byte (`0xFD`-prefixed) opcodes, and inline `CASEB`/`CASEW`/`CASEL` 16-bit branch displacement tables.

This workflow does not invoke an external unpacker, disassembler, loader, or emulator, and never executes target binaries or mounts images.

## How it works

```mermaid
flowchart TD
    A(["OpenVMS .pcsi kit, BACKUP save set,\nor Alpha EIHD / VAX IHD binary"]):::input --> B["Verify PCSI ASN.1 BER tree or\nVMS BACKUP 32-bit IEEE block CRCs"]:::primary
    B --> C["Unpack bounded members using\n32B FAT (efblk, ffbyte) & path guards"]:::secondary
    C --> D["Parse Alpha EIHD/EISD/EIAF or\nVAX IHD/ISD/IHF + GST & DST symbols"]:::neutral
    D --> E["Decode Alpha AXP or DEC VAX CISC\ninstructions and resolve SHR imports"]:::primary
    E --> F(["CLI JSON, BinaryContext (alpha / vax),\nand WindowAnalyzer inline annotations"]):::output
    classDef input fill:#0d47a1,stroke:#1565c0,color:#fff
    classDef primary fill:#e65100,stroke:#bf360c,color:#fff
    classDef secondary fill:#004d40,stroke:#00695c,color:#fff
    classDef neutral fill:#37474f,stroke:#546e7a,color:#fff
    classDef output fill:#1b5e20,stroke:#2e7d32,color:#fff
```

## Usage

```bash
ablation vms backup-info SAVESET [--no-members]
ablation vms backup-extract SAVESET OUTPUT_DIR [--overwrite]
ablation vms pcsi-info KIT.pcsi [--include-pdl] [--no-members]
ablation vms pcsi-extract KIT.pcsi OUTPUT_DIR [--overwrite]
ablation vms info IMAGE.EXE [--full]
ablation vms sections IMAGE.EXE
ablation vms libraries IMAGE.EXE
ablation vms imports IMAGE.EXE
ablation vms exports IMAGE.EXE
ablation vms symbols IMAGE.EXE
ablation vms procedures IMAGE.EXE [--limit N]
ablation vms disassemble IMAGE.EXE [--start 0xVA --length 0x80]
ablation vms calls IMAGE.EXE [--limit N]
ablation vms inventory TARGET_DIR_OR_ZIP
ablation window IMAGE.EXE 0xSTART
```

The equivalent module entry point is `python3 -m ablation.vms`. Python callers can import `parse_vms_backup`, `extract_vms_backup`, `parse_pcsi`, `extract_pcsi`, `parse_openvms_image`, `VaxDecoder`, and `decode_entry_mask` from `ablation.vms`.

## Validated evidence

Verified across all 17 deduplicated MQSeries OpenVMS ZIP archives (`4` `.pcsi` sequential kits totaling `50,233,344` B / `50.23 MB` and `130` unique VMS `BACKUP` save sets totaling `185,518,080` B / `185.52 MB`) plus standalone DHE OpenVMS binaries (`unzipaxp.exe` and `unzipvax.exe`):

- **Full 17-ZIP OpenVMS corpus census (`analysis/openvms/20261216T191500Z-pcsi-backup-eihd-vax/`):**
  - **VMS `BACKUP` block CRC-32 integrity:** `20,130 / 20,130` (`100.0%`) save-set blocks verified with exact 32-bit IEEE / AUTODIN-II block CRCs (`bbh$l_crc`), including `/GROUP_SIZE` `applic=2` XOR parity blocks with `bbh$l_blocksize=0`.
  - **OpenVMS `.pcsi` containers:** `4 / 4` kits (`552` members) unpacked with `0` errors.
  - **OpenVMS Alpha `EIHD` binaries:** `830` unique images, `52,554` procedures, `10,270` universal `GST` exports, and **`9,760,640 / 9,760,640` (`100.0%`, `0` unknown)** Alpha AXP instructions decoded.
  - **OpenVMS VAX `IHD` binaries:** `351` unique images, `19,062` procedures, `5,422` universal `GST` exports, and **`2,518,047 / 2,534,075` (`99.37%`)** VAX CISC procedure-range entries decoded.
- **Highlighted single-kit and binary benchmarks:**
  - `ibm-axpvms-mqseries0510_eco01-v0100--4.pcsi` (`10,108,928` B): `286` PDL statements, `128` members, `99` embedded Alpha `EIHD` images, `5,711` procedures, `898` universal `GST` exports, and `1,049,408 / 1,049,408` Alpha AXP instructions decoded (`0` unknown).
  - `unzipaxp.exe` (`82,944` B): `10` `EISD` sections, `4` shareable libraries (`DECC$SHR_001`, `LIBRTL_001`, `LIBOTS_001`, `SYS$PUBLIC_VECTORS_001`), `137` `EIAF` linkage-pair imports, `99` procedures, `14,848 / 14,848` instructions decoded (`0` unknown), and `506 / 588` (`86.1%`) calls statically resolved.
  - `mqseries_eco8_022.d` (`5,916,672` B): `642 / 642` blocks CRC-verified, `70` members (`69` VAX `IHD` images), `3,700` procedures, `948` universal `GST` exports, and `501,717 / 504,603` (`99.43%`) procedure-range VAX entries decoded (`AMQSTAT.EXE`: `278 / 278` instructions, `0` unknown).
  - `unzipvax.exe` (`50,176` B): `13` `ISD` sections, `5` shareable libraries (`VAXCRTL_001`, `FORRTL_001`, `LIBRTL_001`, `MTHRTL_001`, `SMGSHR_001`), `51` `IHF` `G^` imports, `76` procedures, `9,846 / 9,851` (`99.95%`) VAX instructions decoded, and `531 / 672` (`79.0%`) calls statically resolved.

These are format and structural observations, not a vulnerability verdict.

## Limits

- `CASEB`/`CASEW`/`CASEL` jump tables with non-immediate register limits cannot determine table length from the single instruction alone and stop inline table skipping conservatively.
- VAX `JSB` subroutines without `DST` symbols or `CALLS`/`CALLG` 2-byte entry masks are disassembled within enclosing procedure ranges rather than listed as standalone `CALLS` procedures.
- Shareable-image imports record `LIBRARY+0xSYMVEC_OFFSET` unless cross-image `GST` symbol maps are correlated separately; system RTLs (`DECC$SHR`, `VAXCRTL`, `LIBRTL`) are not shipped inside product patch kits.
