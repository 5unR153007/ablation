# HwBusMapper

**Module:** `ablation/analyzers/hw_bus_mapper.py` · **CLI:** `ablation hwmap`

Recovers Linux userspace hardware peripheral interfaces (`/dev/i2c-*`, `/dev/spidev*`, `/dev/uio*`, `/dev/mem`, `/dev/xdevcfg`, `/dev/fpga*`, `/dev/gpiochip*`), `ioctl` requests, `mmap` MMIO ranges, and IC/transceiver hints from ELF binaries.

---

## Why this exists

Embedded Linux control binaries configure clock synthesizers (such as Si5345 over `/dev/i2c-*`), optical transceivers (SFP+/QSFP over I2C), SPI peripherals, and FPGA MMIO windows via `open`, `ioctl`, and `mmap`. Standard vulnerability scanners focus on string-copy or command-injection sinks and leave hardware bus bindings unmapped. `HwBusMapper` automates peripheral interface discovery and links recovered device paths and IC strings directly to their `ioctl` and `mmap` call sites.

---

## Usage

### Python API

```python
from ablation.analyzers.hw_bus_mapper import HwBusMapper

mapper = HwBusMapper.from_path('/path/to/pll_cmd_line')
report = mapper.analyze()  # alias: mapper.scan()
print(mapper.report(report))

# Or reuse an existing BinaryContext
from ablation.analyzers.binary_context import BinaryContext
ctx = BinaryContext.load_or_build('/path/to/sfp_cmd_line')
report = HwBusMapper.from_context(ctx).analyze()
data = report.to_dict()
```

### CLI

```bash
ablation hwmap /path/to/pll_cmd_line
ablation hwmap /path/to/pll_cmd_line --json
ablation hwmap /path/to/sfp_cmd_line --json hwmap_sfp.json
```

CLI options:

| Flag | Default | Description |
|---|---|---|
| `<binary>` | required | Target ELF binary |
| `--json [FILE]` | `None` | Emit JSON to stdout when `--json` is passed alone, or write JSON to `FILE` |

---

## Supported interfaces and recovery mechanics

### Device paths and IC hints

`HwBusMapper` scans `ctx.strings` (falling back to raw binary bytes when `ctx.strings` is empty) for:

| Bus type | Pattern |
|---|---|
| `i2c` | `/dev/i2c(?:-\d+)?` |
| `spi` | `/dev/spidev[\d.]+` |
| `uio` | `/dev/uio\d*` |
| `devmem` | `/dev/mem\b` |
| `fpga` | `/dev/(?:xdevcfg|fpga\d*)` |
| `gpio` | `/dev/gpiochip\d*` |

It also extracts IC and hardware hints: `Si5345`, `Si534x`, `Si53xx`, `Si570`, `LMK`, `AD95xx`, `CDCE`, `SFP+` (covering `SFP`, `SFP+`, `QSFP+`, and `QSFP28`), `FireFly`, `INA`, `TMP`, `PCA95xx`, `TCA95xx`, `UCD90xx`, `LTC`, `MAX`, `AT24C`, `TE0807`, and `ZynqMP`.

### `ioctl` and `mmap` argument recovery

For supported Capstone architectures (`arm64`, `arm32`, `x86_64`), `HwBusMapper`:

1. Identifies `ioctl` / `__ioctl_time64` and `mmap` / `mmap64` targets via `ctx.plt` and `ctx.exports`, and discovers caller functions via `ctx.callers_of(...)` (falling back to scanning `ctx.func_starts` if `callers_of` is empty).
2. Performs bounded intra-function constant and address propagation across registers and stack slots: `mov`/`movz`/`movn`/`movk`, `adrp`/`adr`+`add`/`sub`/`orr`, and `ldr`/`str` on ARM64; `mov`/`movw`/`movt`, `orr`, and PC-relative `ldr` on ARM32; `mov`/`movabs`, `xor`, and RIP-relative `lea` on x86-64.
3. Decodes `ioctl(fd, request, arg)` arguments (`x1`/`x2` on ARM64, `r1`/`r2` on ARM32, `rsi`/`rdx` on x86-64) via `decode_ioctl_request(code)`:
   - I2C (`0x0701..0x0720`): `I2C_RETRIES`, `I2C_TIMEOUT`, `I2C_SLAVE`, `I2C_TENBIT`, `I2C_FUNCS`, `I2C_SLAVE_FORCE`, `I2C_RDWR`, `I2C_PEC`, `I2C_SMBUS`
   - SPI (`0x6B` `'k'`): `SPI_IOC_RD_*`, `SPI_IOC_WR_*`, `SPI_IOC_MESSAGE(N)`
   - VFIO (`0x3B` `';'`): `VFIO_GET_API_VERSION`, `VFIO_DEVICE_GET_INFO`, `VFIO_DEVICE_GET_REGION_INFO`, etc.
   - GPIO (`0xB4`): `GPIO_GET_CHIPINFO_IOCTL`, `GPIO_GET_LINEINFO_IOCTL`, `GPIO_V2_GET_LINE_IOCTL`, etc.
4. Decodes `mmap(addr, length, prot, flags, fd, offset)` parameters: `length`, `prot`, `flags`, and `phys_offset`.
5. Links device strings and IC hints to call sites using direct string xrefs (`ADRP+ADD` / `LEA` / `LDR` literal pool + `ctx.strings_in_func`), one-hop `call_edges` callers, and bus-type matching.

---

## Report dataclasses

| Class | Fields |
|---|---|
| `HwBusMapReport` | `binary`, `arch`, `devices`, `ioctls`, `mmaps`, `ic_hints`, `findings`; methods `to_dict()` and `summary()` |
| `BusDeviceRef` | `device_path`, `bus_type`, `string_va`, `xref_funcs` |
| `IoctlCallSite` | `func_va`, `func_name`, `call_va`, `request_code`, `request_name`, `arg_hint`, `device_hints` |
| `MmapRange` | `func_va`, `func_name`, `call_va`, `length`, `prot`, `flags`, `phys_offset`, `device_hints` |

---

## Graceful degradation and limitations

- When Capstone is unavailable, `ctx.arch` is outside `{arm64, arm32, x86_64}`, or `ctx.callers_of` is empty (such as statically linked ELFs without PLT entries), `analyze()` does not raise; it still returns recovered `devices`, `ic_hints`, and `findings` with empty `ioctls` and `mmaps`.
- Constant propagation is intra-function and path-insensitive; dynamically computed or cross-function `ioctl` request codes are reported with `request_code=None` and `request_name="UNKNOWN"`.
- Findings assign `HIGH` to `/dev/mem`, `MEDIUM` to `uio`, `fpga`, and MMIO `mmap` ranges, and `INFO` to bus devices, `ioctl` call sites, and IC hints; all describe hardware interface exposure and require authorized hardware/system validation.

---

## See also

- [BinaryContext](binary-context.md)
- [UBootFitAnalyzer](uboot-fit.md)
- [EmbeddedRootfsScanner](embedded-rootfs-scanner.md)
- [↑ Back to INDEX](../INDEX.md)
