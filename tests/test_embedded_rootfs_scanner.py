"""Unit tests for EmbeddedRootfsScanner.

Tests exercise the scanner against temporary rootfs directory trees.
Each test creates a minimal /etc structure with specific security
signals and asserts the expected findings are produced.
"""

import pathlib
import tempfile

import pytest

from ablation.analyzers.embedded_rootfs_scanner import (
    EmbeddedRootfsScanner,
    RootfsFinding,
)


# ── helpers ───────────────────────────────────────────────────────────────────

def make_rootfs(files: dict[str, str]) -> pathlib.Path:
    """
    Create a temporary rootfs directory from a path→content mapping.

    Keys may use nested paths, e.g. 'etc/shadow'. The tmpdir is automatically
    cleaned up when the test ends; call site must hold the reference.
    """
    d = pathlib.Path(tempfile.mkdtemp(prefix='ablation_rootfs_test_'))
    for rel_path, content in files.items():
        target = d / rel_path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content)
    return d


def scan(rootfs: pathlib.Path) -> list[RootfsFinding]:
    return EmbeddedRootfsScanner.from_dir(str(rootfs)).scan()


def titles(findings: list[RootfsFinding]) -> list[str]:
    return [f.title for f in findings]


# ── credential tests ──────────────────────────────────────────────────────────

def test_empty_root_password_detected() -> None:
    """Empty password field in /etc/shadow (root::...) → HIGH CREDENTIAL finding."""
    d = make_rootfs({'etc/shadow': 'root::15069:0:99999:7:::\n'})
    findings = scan(d)
    assert any(f.severity == 'HIGH' and f.category == 'CREDENTIAL' for f in findings), (
        f'Expected HIGH CREDENTIAL, got: {[(f.severity, f.category, f.title) for f in findings]}'
    )


def test_empty_password_title_names_user() -> None:
    """Finding title includes the username with the empty password."""
    d = make_rootfs({'etc/shadow': 'root::15069:0:99999:7:::\n'})
    findings = scan(d)
    cred = next((f for f in findings if f.category == 'CREDENTIAL'), None)
    assert cred is not None
    assert 'root' in cred.title.lower()


def test_non_empty_password_not_flagged() -> None:
    """A properly hashed root password should not produce a CREDENTIAL finding."""
    hashed = '$6$salt$hashedpassword1234'
    d = make_rootfs({'etc/shadow': f'root:{hashed}:15069:0:99999:7:::\n'})
    findings = scan(d)
    cred = [f for f in findings if f.category == 'CREDENTIAL']
    assert not cred, f'Unexpected CREDENTIAL findings: {cred}'


def test_multiple_empty_passwords_all_found() -> None:
    """Multiple users with empty passwords should all be flagged."""
    d = make_rootfs({'etc/shadow': (
        'root::15069:0:99999:7:::\n'
        'admin::15069:0:99999:7:::\n'
        'user1:$6$hash:15069:0:99999:7:::\n'
    )})
    findings = scan(d)
    cred = [f for f in findings if f.category == 'CREDENTIAL']
    assert len(cred) >= 2, f'Expected >= 2 CREDENTIAL findings, got {len(cred)}'


# ── inetd tests ───────────────────────────────────────────────────────────────

def test_inetd_telnet_detected() -> None:
    """telnet service in /etc/inetd.conf → HIGH INETD finding."""
    d = make_rootfs({'etc/inetd.conf': 'telnet\tstream\ttcp\tnowait\troot\ttelnetd\ttelnetd -i\n'})
    findings = scan(d)
    inetd = [f for f in findings if f.category == 'INETD']
    assert inetd, f'Expected INETD finding, got: {[(f.category, f.title) for f in findings]}'
    assert inetd[0].severity == 'HIGH'


def test_inetd_rsh_detected() -> None:
    """rsh in /etc/inetd.conf (remote shell) → HIGH INETD finding."""
    d = make_rootfs({'etc/inetd.conf': 'shell\tstream\ttcp\tnowait\troot\t/usr/sbin/in.rshd\tin.rshd\n'})
    findings = scan(d)
    inetd = [f for f in findings if f.category == 'INETD']
    assert inetd, 'Expected INETD finding for rsh/shell service'


def test_inetd_comment_ignored() -> None:
    """Lines starting with # in inetd.conf should be ignored."""
    d = make_rootfs({'etc/inetd.conf': '# telnet stream tcp nowait root telnetd telnetd\n'})
    findings = scan(d)
    inetd = [f for f in findings if f.category == 'INETD']
    assert not inetd, f'Comment line should not produce INETD finding: {inetd}'


def test_inetd_safe_service_not_flagged() -> None:
    """A non-dangerous service (e.g. time) in inetd.conf should not produce HIGH/MEDIUM findings."""
    d = make_rootfs({'etc/inetd.conf': 'time\tstream\ttcp\tnowait\troot\t/usr/sbin/in.timed\tin.timed\n'})
    findings = scan(d)
    # Scanner may emit INFO for unknown services; only HIGH/MEDIUM indicate dangerous svc
    high_medium = [f for f in findings if f.category == 'INETD' and f.severity in ('HIGH', 'MEDIUM')]
    assert not high_medium, f'Safe service should not produce HIGH/MEDIUM INETD finding: {high_medium}'


# ── SSH config tests ──────────────────────────────────────────────────────────

def test_ssh_permit_root_login_detected() -> None:
    """PermitRootLogin yes in sshd_config → SSH finding."""
    d = make_rootfs({'etc/ssh/sshd_config': 'PermitRootLogin yes\nPasswordAuthentication yes\n'})
    findings = scan(d)
    ssh = [f for f in findings if f.category == 'SSH']
    assert ssh, f'Expected SSH finding, got: {[(f.category, f.title) for f in findings]}'


def test_ssh_permit_root_no_not_flagged() -> None:
    """PermitRootLogin no should not produce an SSH finding."""
    d = make_rootfs({'etc/ssh/sshd_config': 'PermitRootLogin no\n'})
    findings = scan(d)
    ssh = [f for f in findings if f.category == 'SSH']
    assert not ssh, f'PermitRootLogin no should not be flagged: {ssh}'


# ── systemd autostart tests ───────────────────────────────────────────────────

def test_tcf_agent_autostart_detected() -> None:
    """tcf-agent.service in multi-user.target.wants → HIGH SERVICE finding."""
    d = make_rootfs({
        'etc/systemd/system/multi-user.target.wants/tcf-agent.service': '[Unit]\nDescription=TCF\n'
    })
    findings = scan(d)
    service = [f for f in findings if f.category == 'DEBUG']
    assert service, f'Expected DEBUG finding for tcf-agent, got: {[(f.category, f.title) for f in findings]}'
    assert service[0].severity == 'HIGH'


def test_no_services_no_service_findings() -> None:
    """A rootfs with no systemd units produces no SERVICE findings."""
    d = make_rootfs({'etc/passwd': 'root:x:0:0:root:/root:/bin/sh\n'})
    # No multi-user.target.wants directory at all
    findings = scan(d)
    service = [f for f in findings if f.category in ('DEBUG', 'SERVICE', 'NFS')]
    assert not service, f'Unexpected service findings: {service}'


# ── IPBus shim tests ──────────────────────────────────────────────────────────

def test_ipbus_shim_port_and_address_extracted() -> None:
    """IPBus shim startup script with -p and -m args → SERVICE finding with port info."""
    d = make_rootfs({
        'usr/bin/runGepIpbusShim.sh': (
            '#!/bin/sh\n'
            'versalTcpIpbusShim -p 8061 -m 0x20200000000 &\n'
        )
    })
    findings = scan(d)
    service = [f for f in findings if 'IPBus' in f.title or 'ipbus' in f.title.lower()
               or 'shim' in f.title.lower() or 'shim' in f.detail.lower()]
    assert service, (
        f'Expected IPBus shim finding, got: {[(f.title, f.detail[:60]) for f in findings]}'
    )


# ── severity ordering tests ───────────────────────────────────────────────────

def test_findings_sorted_by_severity() -> None:
    """scan() returns findings sorted HIGH → MEDIUM → LOW → INFO."""
    order = {'HIGH': 0, 'MEDIUM': 1, 'LOW': 2, 'INFO': 3}
    d = make_rootfs({
        'etc/shadow': 'root::15069:0:99999:7:::\n',
        'etc/inetd.conf': 'telnet\tstream\ttcp\tnowait\troot\ttelnetd\ttelnetd\n',
    })
    findings = scan(d)
    ranks = [order.get(f.severity, 99) for f in findings]
    assert ranks == sorted(ranks), f'Findings not sorted by severity: {[f.severity for f in findings]}'


# ── no-findings case ──────────────────────────────────────────────────────────

def test_clean_rootfs_no_findings() -> None:
    """A rootfs with no security signals produces no findings."""
    hashed = '$6$salt$somehashvalue'
    d = make_rootfs({
        'etc/shadow': f'root:{hashed}:15069:0:99999:7:::\n',
        'etc/ssh/sshd_config': 'PermitRootLogin no\nPasswordAuthentication no\n',
    })
    findings = scan(d)
    assert not findings, f'Unexpected findings on clean rootfs: {[(f.severity, f.title) for f in findings]}'


# ── report smoke test ─────────────────────────────────────────────────────────

def test_report_string_output() -> None:
    """report() returns a non-empty string without raising."""
    d = make_rootfs({'etc/shadow': 'root::15069:0:99999:7:::\n'})
    scanner = EmbeddedRootfsScanner.from_dir(str(d))
    findings = scanner.scan()
    out = scanner.report(findings)
    assert isinstance(out, str)
    assert 'HIGH' in out


def test_real_gcm4_dummy_links_rootfs():
    import gzip
    import shutil

    image = pathlib.Path(
        '/media/cowboy/research/CERN/fw/gep/'
        'petalinux-sdimage_gcm4_dummy_240_links_CERN.wic.gz'
    )
    if not image.is_file():
        pytest.skip('GCM4 dummy-links WIC image not found')
    work = image.parents[1] / '.analysis-work'
    work.mkdir(exist_ok=True)
    raw = work / 'test_dummy_links.wic'
    try:
        with gzip.open(image, 'rb') as source, raw.open('wb') as destination:
            shutil.copyfileobj(source, destination, 1024 * 1024)
        findings = EmbeddedRootfsScanner.from_image(str(raw)).scan()
    finally:
        raw.unlink(missing_ok=True)

    high = [finding for finding in findings if finding.severity == 'HIGH']
    medium = [finding for finding in findings if finding.severity == 'MEDIUM']
    assert len(high) == 5
    assert len(medium) == 1
    assert any('Empty password' in finding.title for finding in high)
    assert any('telnet' in finding.title for finding in high)
    assert any('ftp' in finding.title for finding in high)
    assert any('tcf-agent' in finding.title for finding in high)
    shim = next(finding for finding in high if 'IPBus TCP shim' in finding.title)
    assert all(port in shim.title for port in ('8061', '8062', '8063', '8064'))


# ── archive helpers ──────────────────────────────────────────────────────────

def _make_minimal_elf64(e_machine: int = 183, *, with_symtab: bool = True) -> bytes:
    """Construct a minimal valid ELF64 binary with optional .symtab section."""
    import struct

    shstrtab = b'\x00.shstrtab\x00.symtab\x00' if with_symtab else b'\x00.shstrtab\x00'
    shstr_off = 64
    shoff = shstr_off + len(shstrtab)
    shnum = 3 if with_symtab else 2
    shstrndx = 1

    e_ident = b'\x7fELF' + bytes([2, 1, 1, 0]) + b'\x00' * 8
    ehdr = e_ident + struct.pack(
        '<HHIQQQIHHHHHH',
        2,          # e_type = ET_EXEC
        e_machine,  # e_machine (183=aarch64, 62=x86_64)
        1,          # e_version
        0x400000,   # e_entry
        0,          # e_phoff
        shoff,      # e_shoff
        0,          # e_flags
        64,         # e_ehsize
        0,          # e_phentsize
        0,          # e_phnum
        64,         # e_shentsize
        shnum,      # e_shnum
        shstrndx,   # e_shstrndx
    )
    sh_null = struct.pack('<IIQQQQIIQQ', 0, 0, 0, 0, 0, 0, 0, 0, 0, 0)
    sh_shstr = struct.pack('<IIQQQQIIQQ', 1, 3, 0, 0, shstr_off, len(shstrtab), 0, 0, 1, 0)
    sections = sh_null + sh_shstr
    if with_symtab:
        symtab_name_off = shstrtab.index(b'.symtab')
        sh_sym = struct.pack('<IIQQQQIIQQ', symtab_name_off, 2, 0, 0, 0, 0, 0, 0, 8, 24)
        sections += sh_sym
    return ehdr + shstrtab + sections


def _build_cpio_newc(
    entries: list[tuple[str, int, bytes]],
    *,
    magic: bytes = b'070701',
) -> bytes:
    """Build a pure-Python CPIO newc/crc archive ending with TRAILER!!!."""
    out = bytearray()
    all_entries = list(entries) + [('TRAILER!!!', 0, b'')]
    for idx, (name, mode, payload) in enumerate(all_entries, start=1):
        name_bytes = name.encode('utf-8') + b'\x00'
        hdr = (
            magic
            + f'{idx:08x}'.encode()
            + f'{mode:08x}'.encode()
            + b'00000000' * 2
            + b'00000001'
            + b'00000000'
            + f'{len(payload):08x}'.encode()
            + b'00000000' * 4
            + f'{len(name_bytes):08x}'.encode()
            + b'00000000'
        )
        assert len(hdr) == 110
        out.extend(hdr)
        out.extend(name_bytes)
        name_pad = (4 - ((110 + len(name_bytes)) % 4)) % 4
        out.extend(b'\x00' * name_pad)
        out.extend(payload)
        data_pad = (4 - (len(payload) % 4)) % 4
        out.extend(b'\x00' * data_pad)
    return bytes(out)


def _build_cpio_odc(entries: list[tuple[str, int, bytes]]) -> bytes:
    """Build a pure-Python POSIX.1-1988 CPIO odc (070707) archive."""
    out = bytearray()
    all_entries = list(entries) + [('TRAILER!!!', 0, b'')]
    for idx, (name, mode, payload) in enumerate(all_entries, start=1):
        name_bytes = name.encode('utf-8') + b'\x00'
        hdr = (
            b'070707'
            + b'000000'
            + f'{idx:06o}'.encode()
            + f'{mode:06o}'.encode()
            + b'000000' * 2
            + b'000001'
            + b'000000'
            + b'00000000000'
            + f'{len(name_bytes):06o}'.encode()
            + f'{len(payload):011o}'.encode()
        )
        assert len(hdr) == 76
        out.extend(hdr)
        out.extend(name_bytes)
        out.extend(payload)
    return bytes(out)


def _add_tar_bytes(tf, name: str, data: bytes, *, mode: int = 0o644) -> None:
    import io
    import tarfile

    ti = tarfile.TarInfo(name=name)
    ti.size = len(data)
    ti.mode = mode
    tf.addfile(ti, io.BytesIO(data))


def _add_tar_dir(tf, name: str, *, mode: int = 0o755) -> None:
    import tarfile

    ti = tarfile.TarInfo(name=name)
    ti.type = tarfile.DIRTYPE
    ti.mode = mode
    tf.addfile(ti)


def _add_tar_symlink(tf, name: str, target: str) -> None:
    import tarfile

    ti = tarfile.TarInfo(name=name)
    ti.type = tarfile.SYMTYPE
    ti.linkname = target
    ti.mode = 0o777
    tf.addfile(ti)


# ── tar streaming tests ──────────────────────────────────────────────────────

def test_from_tar_auto_strip_prefix_symlinks_audits_and_inventory(tmp_path: pathlib.Path) -> None:
    import hashlib
    import tarfile

    tar_path = tmp_path / 'emp_sample.tar.gz'
    elf_arm64 = _make_minimal_elf64(183, with_symtab=True)
    elf_x86 = _make_minimal_elf64(62, with_symtab=False)
    bit_payload = b'\x66\x55\x99\xaa' * 64

    pfx = 'run/media/warren/ROOTFSPART'
    with tarfile.open(tar_path, 'w:gz') as tf:
        _add_tar_dir(tf, f'{pfx}/')
        _add_tar_symlink(tf, f'{pfx}/sbin', 'usr/sbin')
        _add_tar_dir(tf, f'{pfx}/etc')
        _add_tar_bytes(tf, f'{pfx}/etc/hostname', b'pprempt\n')
        _add_tar_bytes(
            tf,
            f'{pfx}/etc/passwd',
            b'root:x:0:0:root:/root:/bin/bash\n'
            b'toor:x:0:0:rogue:/root:/bin/sh\n'
            b'dummyuser:x:1000:1000::/home/dummyuser:/bin/bash\n'
            b'sshd:x:74:74:PrivSep:/var/empty/sshd:/sbin/nologin\n',
        )
        _add_tar_bytes(tf, f'{pfx}/etc/group', b'wheel:x:10:dummyuser\ndocker:x:998:dummyuser\n')
        _add_tar_bytes(
            tf,
            f'{pfx}/etc/sudoers',
            b'Defaults env_reset\n'
            b'root ALL=(ALL) ALL\n'
            b'%wheel ALL=(ALL) ALL\n',
        )
        _add_tar_bytes(tf, f'{pfx}/etc/sudoers.d/dummy', b'dummyuser ALL=(ALL) NOPASSWD: ALL\n')
        _add_tar_bytes(
            tf,
            f'{pfx}/etc/ssh/sshd_config',
            b'PermitRootLogin no\n'
            b'PasswordAuthentication yes\n'
            b'UsePAM yes\n'
            b'X11Forwarding yes\n',
        )
        _add_tar_bytes(tf, f'{pfx}/usr/lib/os-release', b'PRETTY_NAME="CentOS Stream 8"\n')
        _add_tar_symlink(tf, f'{pfx}/etc/os-release', '../usr/lib/os-release')
        _add_tar_symlink(
            tf,
            f'{pfx}/etc/systemd/system/multi-user.target.wants/tcf-agent.service',
            '/lib/systemd/system/tcf-agent.service',
        )
        _add_tar_bytes(tf, f'{pfx}/usr/local/bin/pll_cmd_line', elf_arm64, mode=0o755)
        _add_tar_bytes(tf, f'{pfx}/usr/lib/firmware/emp_firmware_TE0807_wrapper.bit.bin', bit_payload)
        _add_tar_bytes(tf, f'{pfx}/opt/puppetlabs/bin/agent', elf_x86, mode=0o755)
        _add_tar_bytes(tf, f'{pfx}/usr/bin/sudo', b'suid-bin', mode=0o4755)

    scanner = EmbeddedRootfsScanner.from_tar(str(tar_path))
    findings = scanner.scan()
    meta = scanner.metadata()
    inv = scanner.inventory()

    assert meta['source_type'] == 'tar'
    assert meta['strip_prefix'] == pfx
    assert meta['hostname'] == 'pprempt'
    assert meta['login_users'] == ['root', 'toor', 'dummyuser']
    assert meta['wheel_members'] == ['dummyuser']
    assert 'CentOS Stream 8' in (meta['os_release'] or '')

    assert inv['counts']['usr_local_bin'] == 1
    assert inv['counts']['usr_lib_firmware'] == 1
    assert inv['counts']['opt'] == 1
    assert inv['usr_local_bin'][0]['is_elf'] is True
    assert inv['usr_local_bin'][0]['elf_arch'] == 'aarch64'
    assert inv['usr_local_bin'][0]['stripped'] is False
    assert inv['usr_local_bin'][0]['sha256'] == hashlib.sha256(elf_arm64).hexdigest()
    assert inv['opt'][0]['elf_arch'] == 'x86_64'
    assert inv['opt'][0]['stripped'] is True
    assert inv['usr_lib_firmware'][0]['sha256'] == hashlib.sha256(bit_payload).hexdigest()

    high_titles = [f.title for f in findings if f.severity == 'HIGH']
    med_titles = [f.title for f in findings if f.severity == 'MEDIUM']
    low_titles = [f.title for f in findings if f.severity == 'LOW']
    assert any('Non-root UID 0 account "toor"' in t for t in high_titles)
    assert any('NOPASSWD: ALL' in t for t in high_titles)
    assert any('tcf-agent.service' in t for t in high_titles)
    assert any('UsePAM yes' in t for t in med_titles)
    assert any('Sudo rule for %wheel' in t for t in low_titles)
    assert any('X11Forwarding yes' in t for t in low_titles)
    assert any(f.category == 'SUID' and f.detail == '/usr/bin/sudo' for f in findings)
    assert any(f.category == 'INVENTORY' and '/usr/local/bin/pll_cmd_line' in f.title for f in findings)
    assert any(f.category == 'INVENTORY' and 'emp_firmware_TE0807_wrapper.bit.bin' in f.title for f in findings)


def test_from_tar_explicit_strip_prefix(tmp_path: pathlib.Path) -> None:
    import tarfile

    tar_path = tmp_path / 'explicit.tar'
    with tarfile.open(tar_path, 'w') as tf:
        _add_tar_bytes(tf, 'custom/root/etc/hostname', b'emp-node\n')
        _add_tar_bytes(tf, 'outside/etc/hostname', b'wrong\n')

    scanner = EmbeddedRootfsScanner.from_tar(str(tar_path), strip_prefix='custom/root/')
    assert scanner.metadata()['hostname'] == 'emp-node'
    assert scanner.metadata()['strip_prefix'] == 'custom/root'


# ── cpio streaming tests ─────────────────────────────────────────────────────

@pytest.mark.parametrize('fmt', ['newc', 'newc_gz', 'crc', 'odc'])
def test_from_cpio_formats_and_compression(tmp_path: pathlib.Path, fmt: str) -> None:
    import gzip

    elf_arm64 = _make_minimal_elf64(183, with_symtab=False)
    entries = [
        ('mnt/rootfs', 0o040755, b''),
        ('mnt/rootfs/etc', 0o040755, b''),
        ('mnt/rootfs/etc/hostname', 0o100644, b'cpio-target\n'),
        ('mnt/rootfs/etc/shadow', 0o100600, b'root::15069:0:99999:7:::\n'),
        ('mnt/rootfs/etc/ssh', 0o040755, b''),
        ('mnt/rootfs/etc/ssh/sshd_config', 0o100644, b'PermitRootLogin yes\n'),
        ('mnt/rootfs/etc/systemd/system/multi-user.target.wants', 0o040755, b''),
        (
            'mnt/rootfs/etc/systemd/system/multi-user.target.wants/telnet.service',
            0o120777,
            b'/lib/systemd/system/telnet.service',
        ),
        ('mnt/rootfs/usr/local/bin/sensor_ctl', 0o100755, elf_arm64),
        ('mnt/rootfs/bin/su', 0o104755, b'suid'),
    ]

    if fmt == 'newc':
        raw = _build_cpio_newc(entries, magic=b'070701')
        out_path = tmp_path / 'rootfs.cpio'
        out_path.write_bytes(raw)
    elif fmt == 'newc_gz':
        raw = _build_cpio_newc(entries, magic=b'070701')
        out_path = tmp_path / 'rootfs.cpio.gz'
        out_path.write_bytes(gzip.compress(raw))
    elif fmt == 'crc':
        raw = _build_cpio_newc(entries, magic=b'070702')
        out_path = tmp_path / 'rootfs.crc.cpio'
        out_path.write_bytes(raw)
    else:
        raw = _build_cpio_odc(entries)
        out_path = tmp_path / 'rootfs.odc.cpio'
        out_path.write_bytes(raw)

    scanner = EmbeddedRootfsScanner.from_cpio(str(out_path))
    findings = scanner.scan()
    meta = scanner.metadata()
    inv = scanner.inventory()

    assert meta['source_type'] == 'cpio'
    assert meta['strip_prefix'] == 'mnt/rootfs'
    assert meta['hostname'] == 'cpio-target'
    assert inv['counts']['usr_local_bin'] == 1
    assert inv['usr_local_bin'][0]['elf_arch'] == 'aarch64'
    assert inv['usr_local_bin'][0]['stripped'] is True

    high_titles = [f.title for f in findings if f.severity == 'HIGH']
    assert any('Empty password' in t for t in high_titles)
    assert any('PermitRootLogin yes' in t for t in high_titles)
    assert any('telnet.service' in t for t in high_titles)
    assert any(f.category == 'SUID' and f.detail == '/bin/su' for f in findings)


# ── traversal, size bounds, and error guards ────────────────────────────────

def test_archive_traversal_symlink_escape_and_size_guards(tmp_path: pathlib.Path) -> None:
    import tarfile

    tar_path = tmp_path / 'guarded.tar'
    large_elf = _make_minimal_elf64(183, with_symtab=True) + (b'\x00' * 4096)

    with tarfile.open(tar_path, 'w') as tf:
        _add_tar_bytes(tf, '../../etc/shadow', b'root::0:0:99999:7:::\n')
        _add_tar_bytes(tf, 'etc/../../../tmp/escape', b'pwned')
        _add_tar_bytes(tf, 'etc/bad\x00name', b'nope')
        _add_tar_symlink(tf, 'etc/escape_link', '../../../../etc/passwd')
        _add_tar_bytes(tf, 'etc/huge_config', b'A' * 4096)
        _add_tar_bytes(tf, 'etc/hostname', b'safe-host\n')
        _add_tar_bytes(tf, 'usr/local/bin/big_tool', large_elf, mode=0o755)

    scanner = EmbeddedRootfsScanner.from_tar(str(tar_path), max_file_bytes=512)
    assert scanner._read_file('/etc/shadow') is None
    assert scanner._file_exists('/etc/shadow') is False
    assert scanner._read_file('/etc/escape_link') is None
    assert scanner._read_file('/etc/huge_config') is None
    assert scanner.metadata()['hostname'] == 'safe-host'

    # Large inventory binary > max_file_bytes still gets arch & sha256 without loading full ELF sections
    inv = scanner.inventory()
    assert inv['counts']['usr_local_bin'] == 1
    assert inv['usr_local_bin'][0]['is_elf'] is True
    assert inv['usr_local_bin'][0]['elf_arch'] == 'aarch64'
    assert inv['usr_local_bin'][0]['stripped'] is None
    assert inv['usr_local_bin'][0]['sha256'] is not None


def test_empty_and_corrupt_archives_raise_value_error(tmp_path: pathlib.Path) -> None:
    empty_tar = tmp_path / 'empty.tar'
    empty_tar.write_bytes(b'')
    with pytest.raises(ValueError):
        EmbeddedRootfsScanner.from_tar(str(empty_tar))

    corrupt_tar = tmp_path / 'corrupt.tar'
    corrupt_tar.write_bytes(b'not-a-tar-archive' * 32)
    with pytest.raises(ValueError):
        EmbeddedRootfsScanner.from_tar(str(corrupt_tar))

    empty_cpio = tmp_path / 'empty.cpio'
    empty_cpio.write_bytes(b'')
    with pytest.raises(ValueError):
        EmbeddedRootfsScanner.from_cpio(str(empty_cpio))

    corrupt_cpio = tmp_path / 'corrupt.cpio'
    corrupt_cpio.write_bytes(b'BADMAGICHDR' * 12)
    with pytest.raises(ValueError):
        EmbeddedRootfsScanner.from_cpio(str(corrupt_cpio))


def test_from_dir_inventory_metadata_and_ssh_options(tmp_path: pathlib.Path) -> None:
    elf_arm64 = _make_minimal_elf64(183, with_symtab=True)
    d = make_rootfs({
        'etc/hostname': 'dir-host\n',
        'etc/passwd': 'root:x:0:0:root:/root:/bin/bash\nops:x:1001:1001::/home/ops:/bin/sh\n',
        'etc/group': 'wheel:x:10:ops\n',
        'etc/ssh/sshd_config': (
            'PermitRootLogin no\n'
            'PermitEmptyPasswords yes\n'
            'PasswordAuthentication yes\n'
            'KbdInteractiveAuthentication yes\n'
            'UsePAM yes\n'
        ),
    })
    (d / 'usr/local/bin').mkdir(parents=True, exist_ok=True)
    (d / 'usr/local/bin/tool').write_bytes(elf_arm64)
    (d / 'usr/lib/firmware').mkdir(parents=True, exist_ok=True)
    (d / 'usr/lib/firmware/overlay.dtbo').write_bytes(b'\xd0\x0d\xfe\xed' + b'\x00' * 36)

    scanner = EmbeddedRootfsScanner.from_dir(str(d))
    findings = scanner.scan()
    meta = scanner.metadata()
    inv = scanner.inventory()

    assert meta['source_type'] == 'dir'
    assert meta['hostname'] == 'dir-host'
    assert meta['login_users'] == ['root', 'ops']
    assert meta['wheel_members'] == ['ops']
    assert inv['counts']['usr_local_bin'] == 1
    assert inv['counts']['usr_lib_firmware'] == 1
    assert inv['usr_local_bin'][0]['elf_arch'] == 'aarch64'
    assert inv['usr_local_bin'][0]['stripped'] is False

    ssh_high = [f for f in findings if f.category == 'SSH' and f.severity == 'HIGH']
    ssh_med = [f for f in findings if f.category == 'SSH' and f.severity == 'MEDIUM']
    assert any('PermitEmptyPasswords yes' in f.title for f in ssh_high)
    assert not ssh_med


def test_real_cern_emp_rootfs_tar_streaming() -> None:
    emp_tar = pathlib.Path(
        '/media/cowboy/research/CERN/Boutique/02-firmware/fw/emp/'
        'sdcard.bak/emp_sdcard_rootfs_updated.tar'
    )
    if not emp_tar.is_file():
        pytest.skip('CERN EMP rootfs tar archive not found')

    scanner = EmbeddedRootfsScanner.from_tar(str(emp_tar))
    findings = scanner.scan()
    meta = scanner.metadata()
    inv = scanner.inventory()

    assert meta['source_type'] == 'tar'
    assert meta['strip_prefix'] == 'run/media/warren/ROOTFSPART'
    assert meta['entry_count'] == 122813
    assert meta['hostname'] == 'pprempt'
    assert meta['login_users'] == ['root', 'dummyuser']
    assert meta['wheel_members'] == ['dummyuser']

    bin_paths = {item['path']: item for item in inv['usr_local_bin']}
    assert '/usr/local/bin/pll_cmd_line' in bin_paths
    assert '/usr/local/bin/sfp_cmd_line' in bin_paths
    assert bin_paths['/usr/local/bin/pll_cmd_line']['elf_arch'] == 'aarch64'
    assert bin_paths['/usr/local/bin/sfp_cmd_line']['elf_arch'] == 'aarch64'

    fw_paths = {item['path']: item for item in inv['usr_lib_firmware']}
    assert '/usr/lib/firmware/emp_firmware_TE0807_wrapper.bit.bin' in fw_paths
    assert '/usr/lib/firmware/emp_firmware_TE0807_wrapper.dtbo' in fw_paths

    high = [f for f in findings if f.severity == 'HIGH']
    med = [f for f in findings if f.severity == 'MEDIUM']
    assert len(high) == 1 and 'PermitRootLogin yes' in high[0].title
    assert len(med) == 1 and 'UsePAM yes' in med[0].title

