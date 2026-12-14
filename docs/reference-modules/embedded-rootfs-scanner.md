# EmbeddedRootfsScanner

**Module**: `ablation/analyzers/embedded_rootfs_scanner.py` · **CLI**: `ablation rootfs`

---

## Why this exists

1. Every embedded Linux firmware image (PetaLinux, OpenWRT, Yocto, Buildroot) requires the same manual security checks: empty/weak credentials, inetd dangerous services, systemd autostart units, SSH config, SUID binaries. These were repeated manually on every new image.
2. The PetaLinux GEP analysis session for facility ATLAS confirmed the pattern: the same 8-step enumeration applied to every rootfs from every board variant.
3. Wrapping this into a structured scanner produces machine-readable findings rather than prose notes, enabling programmatic triage across multiple image variants (e.g., all 10 GCM415/GCM4 images).

---

## Inputs

Four constructor paths:

```python
# From an extracted rootfs directory tree
scanner = EmbeddedRootfsScanner.from_dir('/tmp/rootfs_extract/', max_file_bytes=2 * 1024 * 1024)

# From a raw WIC/img disk image (delegates to DiskImageExtractor)
scanner = EmbeddedRootfsScanner.from_image('/path/to/image.wic', partition_index=1)

# From a streaming tar archive (.tar, .tar.gz, .tar.bz2, .tar.xz)
scanner = EmbeddedRootfsScanner.from_tar('/path/to/rootfs.tar', strip_prefix=None, max_file_bytes=2 * 1024 * 1024)

# From a streaming CPIO archive (070701 newc, 070702 crc, 070707 odc; + .gz/.xz/.bz2)
scanner = EmbeddedRootfsScanner.from_cpio('/path/to/rootfs.cpio.gz', strip_prefix=None, max_file_bytes=2 * 1024 * 1024)
```

### Streaming `_ArchiveVFS` and mount-prefix stripping

`from_tar()` and `from_cpio()` stream archives in a single pass into a bounded `_ArchiveVFS` index without extracting gigabytes to disk:

- **Memory bound:** `from_tar()` clears `tarfile.members` after each entry so memory stays proportional to captured `/etc/` configuration files and the `/usr/local/bin/`, `/opt/`, `/usr/lib/firmware/` inventory rather than the full archive size.
- **Auto-strip mount prefix:** When `strip_prefix=None`, `_ArchiveVFS` detects leading mount prefixes before standard rootfs directories (`etc`, `usr`, `bin`, `sbin`, `lib`, `lib64`, `opt`, `var`, `boot`, `root`, `home`) such as `run/media/warren/ROOTFSPART/` and strips them cleanly.
- **Path-traversal & symlink safety:** Members containing `..` components or null bytes are rejected; intra-archive relative symlinks (including systemd `multi-user.target.wants/*.service` links and `/etc/os-release`) are resolved safely without escaping `/` or reading host files.
- **Bounded reads:** `max_file_bytes` (default `2 * 1024 * 1024`) is checked before buffering config files, and inventory SHA-256 hashing is capped at 32 MiB (`_INVENTORY_HASH_MAX_BYTES`).

---

## CLI (`ablation rootfs`)

```bash
ablation rootfs /path/to/rootfs.tar --inventory
ablation rootfs /path/to/rootfs.tar --strip-prefix run/media/warren/ROOTFSPART --json
ablation rootfs /path/to/rootfs.cpio.gz --json rootfs_report.json
ablation rootfs /path/to/image.wic --partition 1
```

Auto-detects directory, tar (`.tar*`), CPIO (`.cpio*` or `070701`/`070702`/`070707` magic, including compressed wrappers), and disk images (`.wic`/`.img`/`.ext*`).

| Flag | Default | Description |
|---|---|---|
| `<target>` | required | Rootfs directory, `.tar*`, `.cpio*`, or `.wic`/`.img` |
| `--strip-prefix PREFIX` | `None` (auto) | Mount prefix to strip from archive paths |
| `--inventory` | `False` | Print metadata and `/usr/local/bin`, `/opt`, `/usr/lib/firmware` inventory |
| `--partition INDEX` | `1` | 0-based partition index for disk images |
| `--json [FILE]` | `None` | Emit JSON (`target`, `metadata`, `findings`, `inventory`) to stdout or `FILE` |

---

## Checks performed

| Check | Files read | Key signal |
|-------|-----------|------------|
| `_check_shadow` | `/etc/shadow` | Empty password field (`root::`) or weak/non-standard hash |
| `_check_passwd` | `/etc/passwd` | Inline plaintext password, non-root `uid=0` (`HIGH`), non-root login accounts (`INFO`) |
| `_check_group_and_sudoers` | `/etc/group`, `/etc/sudoers`, `/etc/sudoers.d/*` | Privileged group members (`wheel`, `sudo`, `admin`, `adm`, `docker`), `NOPASSWD: ALL` (`HIGH`), active group/user sudo rules (`LOW`/`INFO`) |
| `_check_inetd` | `/etc/inetd.conf` | Dangerous services (telnet, ftp, rsh, rlogin, rexec, tftp) running as root |
| `_check_ssh_config` | `/etc/ssh/sshd_config` | `PermitRootLogin yes` (`HIGH`), `PermitEmptyPasswords yes` (`HIGH`), `PasswordAuthentication yes` with `UsePAM yes` (`MEDIUM`; `kbdinteractiveauthentication` defaults to `no`), `X11Forwarding yes` (`LOW`) |
| `_check_systemd_autostart` | `multi-user.target.wants/` in `/etc/`, `/usr/lib/`, `/lib/` | TCF agent (`HIGH`), telnet (`HIGH`), inetd (`MEDIUM`), NFS/SSH services |
| `_check_ipbus_shim` | `/usr/bin/runGepIpbusShim.sh`, `/usr/bin/runIpbusShim.sh` | Ports and `/dev/mem` base addresses of TCP-to-register bridges |
| `_check_suid` | `find -perm -4000` or archive mode `0o4000` | SUID binaries (capped at 50 results) |
| `_check_custom_inventory` | `/usr/local/bin/`, `/opt/`, `/usr/lib/firmware/` | Custom ELFs (`is_elf`, `elf_arch`, `stripped`, `sha256`), runtime FPGA payloads (`.bit.bin`, `.bit`, `.dtbo`, `.xclbin`) |

---

## RootfsFinding dataclass

```python
@dataclass
class RootfsFinding:
    severity: str   # HIGH | MEDIUM | LOW | INFO
    category: str   # CREDENTIAL | SERVICE | INETD | SSH | NFS | DEBUG | SUID | INVENTORY
    title:    str
    detail:   str   # evidence (file content snippet, path)
```

Findings are sorted by severity (HIGH → INFO) in the returned list.

---

## Constructor patterns

```python
from ablation.analyzers.embedded_rootfs_scanner import EmbeddedRootfsScanner

# Directory tree
scanner = EmbeddedRootfsScanner.from_dir('/tmp/rootfs/')
findings = scanner.scan()
print(scanner.report(findings))

# Filter to HIGH only
high = [f for f in findings if f.severity == 'HIGH']

# Tar archive with inventory & metadata
scanner = EmbeddedRootfsScanner.from_tar('/path/to/emp_sdcard_rootfs_updated.tar')
findings = scanner.scan()
meta = scanner.metadata()   # source_type, strip_prefix, entry_count, hostname, login_users, wheel_members
inv = scanner.inventory()   # usr_local_bin, opt, usr_lib_firmware, counts

# Batch across multiple images
from ablation.analyzers.disk_image_extractor import DiskImageExtractor
for wic in Path('/media/cowboy/research/facility/fw/gep/').glob('*.wic.gz'):
    # Decompress first, then:
    scanner = EmbeddedRootfsScanner.from_image(str(wic_decompressed))
    findings = scanner.scan()
    high_count = sum(1 for f in findings if f.severity == 'HIGH')
    print(f'{wic.name}: {high_count} HIGH findings')
```

---

## Known limitations

- SUID enumeration in `from_image()` mode delegates to `DiskImageExtractor.find_suid()`, which inspects mode bits via `istat` (capped at 2000 files). In `from_tar()` and `from_cpio()` mode, SUID bits (`mode & 0o4000`) are recorded directly during the single-pass stream.
- `/etc/init.d` SysV init scripts are not checked (systemd only).
- Does not analyze the actual service binaries directly - use `HwBusMapper`, `ARM64TaintTracker`, or `SinkArgClassifier` on binaries surfaced by `inventory()` and `_check_systemd_autostart` for the next RE step.

[↑ Back to INDEX](../INDEX.md)
