from pathlib import Path
from types import SimpleNamespace

import pytest

import ablation.cli as cli
from ablation.analyzers.binary_context import BinaryContext, _detect_arch
from ablation.analyzers.taint_tracker_arm32 import ARM32TaintTracker
from ablation.analyzers.taint_tracker_arm64 import ARM64TaintTracker
from ablation.analyzers.taint_tracker_x86 import TaintTracker
from ablation.analyzers.taint_tracker_x86_32 import X86_32TaintTracker
from ablation.analyzers.xref_graph import XRefGraph


def _args(**overrides):
    values = {
        'binary': '/fake',
        'interprocedural': False,
        'flow_sensitive': False,
        'depth': 4,
    }
    values.update(overrides)
    return SimpleNamespace(**values)


def _context(monkeypatch, arch):
    monkeypatch.setattr(cli, '_require_binary', lambda path: Path(path))
    monkeypatch.setattr(
        BinaryContext, 'load_or_build', lambda path: SimpleNamespace(arch=arch)
    )


@pytest.mark.parametrize('arch,handler', [
    ('mips32', 'cmd_mips'),
    ('mips64', 'cmd_mips64'),
    ('ppc32', 'cmd_ppc32'),
    ('ppc64', 'cmd_ppc64'),
    ('riscv32', 'cmd_riscv32'),
    ('riscv64', 'cmd_riscv64'),
    ('loongarch64', 'cmd_loongarch64'),
    ('arc', 'cmd_arc'),
])
def test_taint_delegates_to_architecture_handler(monkeypatch, arch, handler):
    _context(monkeypatch, arch)
    monkeypatch.setattr(cli, '_elf_endian', lambda path: 'big')
    called = {}

    def fake_handler(args):
        called['args'] = args

    monkeypatch.setattr(cli, handler, fake_handler)
    args = _args()
    cli.cmd_taint(args)

    assert called['args'] is args
    assert args.le is False
    assert args.be is True
    assert args.json is None
    assert args.full is False


def test_taint_arm64_uses_arm64_tracker(monkeypatch):
    _context(monkeypatch, 'arm64')
    called = {}

    class Tracker:
        def run(self):
            called['run'] = True
            return []

    monkeypatch.setattr(ARM64TaintTracker, 'from_context', lambda ctx: Tracker())
    cli.cmd_taint(_args())
    assert called == {'run': True}


def test_taint_arm64_interprocedural_depth(monkeypatch):
    _context(monkeypatch, 'arm64')
    called = {}

    class Tracker:
        def run_interprocedural(self, depth=4):
            called['depth'] = depth
            return []

    monkeypatch.setattr(ARM64TaintTracker, 'from_context', lambda ctx: Tracker())
    cli.cmd_taint(_args(interprocedural=True, depth=7))
    assert called == {'depth': 7}


def test_taint_x86_32_uses_32_bit_tracker(monkeypatch):
    _context(monkeypatch, 'x86_32')

    class Tracker:
        def run_interprocedural(self):
            return []

    monkeypatch.setattr(X86_32TaintTracker, 'from_path', lambda path: Tracker())
    cli.cmd_taint(_args())


def test_taint_arm32_uses_arm32_tracker(monkeypatch):
    _context(monkeypatch, 'arm32')

    class Tracker:
        def run_interprocedural(self):
            return []

    monkeypatch.setattr(ARM32TaintTracker, 'from_context', lambda ctx: Tracker())
    cli.cmd_taint(_args())


def test_taint_x86_64_keeps_xref_workflow(monkeypatch):
    _context(monkeypatch, 'x86_64')

    class Xref:
        _plt = {}

        def build(self):
            return self

    monkeypatch.setattr(XRefGraph, 'from_path', lambda path: Xref())
    monkeypatch.setattr(TaintTracker, 'run', lambda self: [])
    cli.cmd_taint(_args(binary='/usr/bin/ls'))


def test_taint_rejects_flow_sensitive_on_non_x86(monkeypatch):
    _context(monkeypatch, 'arm64')
    with pytest.raises(SystemExit, match='only for x86-64'):
        cli.cmd_taint(_args(flow_sensitive=True))


def test_taint_rejects_unknown_architecture(monkeypatch):
    _context(monkeypatch, 'unknown')
    with pytest.raises(SystemExit, match='not supported'):
        cli.cmd_taint(_args())


def test_elf_endian_reads_elf_identity(tmp_path):
    path = tmp_path / 'target.elf'
    path.write_bytes(b'\x7fELF\x02\x02')
    assert cli._elf_endian(str(path)) == 'big'
    path.write_bytes(b'\x7fELF\x01\x01')
    assert cli._elf_endian(str(path)) == 'little'
    path.write_bytes(b'not an elf')
    assert cli._elf_endian(str(path), default='big') == 'big'


def test_detect_arch_returns_unknown_for_invalid_object():
    assert _detect_arch(object()) == 'unknown'


def test_analyze_entropy_prints_regions(capsys):
    cli.cmd_analyze(_args(binary='/bin/true', entropy=True))

    output = capsys.readouterr().out
    assert 'Entropy regions (' in output
    assert 'H=' in output
    assert 'CODE/DATA' in output or 'SPARSE' in output


def test_hpux_delegates_all_arguments(monkeypatch):
    import ablation.hpux.cli as hpux_cli

    called = {}
    monkeypatch.setattr(hpux_cli, 'main', lambda arguments: called.setdefault('arguments', arguments))
    arguments = ['disassemble', 'sample.som', '0x23330', '--length', '0x40']
    cli.cmd_hpux(SimpleNamespace(arguments=arguments))
    assert called['arguments'] is arguments


def test_sunos_delegates_all_arguments(monkeypatch):
    import ablation.sunos.cli as sunos_cli

    called = {}
    monkeypatch.setattr(sunos_cli, 'main', lambda arguments: called.setdefault('arguments', arguments))
    arguments = ['calls', 'sample.aout', '--target', '0xf624', '--json']
    cli.cmd_sunos(SimpleNamespace(arguments=arguments))
    assert called['arguments'] is arguments


def test_tiers_reports_flat_500_perpetual_only(capsys):
    import json
    import sys
    from unittest.mock import patch

    with patch.object(sys, 'argv', ['ablation', 'tiers', '--json']):
        cli.main()
    data = json.loads(capsys.readouterr().out)
    assert data['contract'] == 'ablation-tiers/v2'
    assert data['license_model'] == 'perpetual'
    assert 'price_usd' not in data
    assert data['subscriptions_available'] is False
    assert data['teams_included'] is True
    assert data['updates_included'] is True
    assert data['keep_forever'] is True
    assert data['addons'] == []
    assert len(data['editions']) == 1
    assert 'price' not in data['editions'][0]


def test_safety_subcommand_json_and_accessible(capsys):
    import json
    import sys
    from unittest.mock import patch

    with patch.object(sys, 'argv', ['ablation', 'safety', '--json']):
        cli.main()
    data = json.loads(capsys.readouterr().out)
    assert data['contract'] == 'ablation-zoe-safety-net/v1'
    assert data['constitutional']['wet_lab_validation_required'] is True
    assert data['constitutional']['external_actions'] == 0
    assert len(data['telemetry']['merkle_receipt_sha384']) == 96

    with patch.object(sys, 'argv', ['ablation', '--accessible', 'safety']):
        cli.main()
    out = capsys.readouterr().out
    assert '\x1b[' not in out
    assert '[PASS]' in out
    assert 'Astroidal Caustic Emblem' in out


def test_mcp_mode_rejected_by_cli():
    import sys
    from unittest.mock import patch

    for argv in (
        ['ablation', 'zoe', '--mode', 'mcp'],
        ['ablation', 'zoe', '--mcp-cmd', 'echo hi'],
        ['ablation', 'headless', '/bin/true', '--mode', 'mcp'],
        ['ablation', 'gui', '--mode', 'mcp'],
    ):
        with patch.object(sys, 'argv', argv):
            with pytest.raises(SystemExit) as exc_info:
                cli.main()
            assert exc_info.value.code != 0


# ── R1b: cmd_sweep scoped vs --all-db ─────────────────────────────────────────

def test_sweep_default_scoped_default_db_uses_1arg_from_context(monkeypatch, tmp_path, capsys):
    import sys
    from unittest.mock import patch
    import ablation.analyzers.pattern_library as pl_mod
    import ablation.analyzers.semantic_search as ss_mod

    bin_path = tmp_path / 'sample.elf'
    bin_path.write_bytes(b'\x7fELF')
    default_db = tmp_path / 'func_id.db'
    default_db.write_bytes(b'')

    monkeypatch.setattr(ss_mod, '_DEFAULT_DB', default_db)
    monkeypatch.setattr(cli, '_DEFAULT_DB', default_db)
    monkeypatch.setattr(cli, '_build_corpus_for', lambda p, db: None)
    fake_ctx = SimpleNamespace(sha256='ab' * 32, arch='arm64')
    monkeypatch.setattr(BinaryContext, 'load_or_build', lambda p: fake_ctx)

    from_context_calls = []
    full_init_calls = []

    class FakeSearcher:
        def __init__(self, db_path):
            full_init_calls.append(db_path)
            self._meta = []

        @classmethod
        def from_context(cls, ctx, **kwargs):
            from_context_calls.append((ctx, kwargs))
            obj = object.__new__(cls)
            obj._meta = [{'va': 0x1000, 'name': 'fn1'}]
            return obj

    class FakePatternLibrary:
        def sweep(self, searcher, top_k=5, min_score=0.30):
            return {}

        def fmt_sweep(self, results, binary_name=''):
            return f'PatternLibrary sweep: {binary_name}'

    monkeypatch.setattr(ss_mod, 'SemanticSearcher', FakeSearcher)
    monkeypatch.setattr(pl_mod, 'PatternLibrary', FakePatternLibrary)

    with patch.object(sys, 'argv', ['ablation', 'sweep', str(bin_path)]):
        cli.main()

    out = capsys.readouterr().out
    assert '1 scoped functions' in out
    assert from_context_calls == [(fake_ctx, {})]
    assert full_init_calls == []


def test_sweep_default_scoped_custom_db_passes_db_path_and_handles_empty(monkeypatch, tmp_path, capsys):
    import json
    import sys
    from unittest.mock import patch
    import ablation.analyzers.pattern_library as pl_mod
    import ablation.analyzers.semantic_search as ss_mod

    bin_path = tmp_path / 'stripped.elf'
    bin_path.write_bytes(b'\x7fELF')
    default_db = tmp_path / 'default_func_id.db'
    custom_db = tmp_path / 'custom.db'
    out_json = tmp_path / 'sweep.json'

    monkeypatch.setattr(ss_mod, '_DEFAULT_DB', default_db)
    monkeypatch.setattr(cli, '_build_corpus_for', lambda p, db: None)
    fake_ctx = SimpleNamespace(sha256='cd' * 32, arch='arm64')
    monkeypatch.setattr(BinaryContext, 'load_or_build', lambda p: fake_ctx)

    from_context_calls = []
    full_init_calls = []

    class FakeSearcher:
        def __init__(self, db_path):
            full_init_calls.append(db_path)
            self._meta = []

        @classmethod
        def from_context(cls, ctx, **kwargs):
            from_context_calls.append((ctx, kwargs))
            obj = object.__new__(cls)
            obj._meta = []  # 0 scoped functions -> must not fall back to full DB
            return obj

    class FakePatternLibrary:
        def sweep(self, searcher, top_k=5, min_score=0.30):
            raise AssertionError('sweep should not run when scoped corpus has 0 functions')

        def fmt_sweep(self, results, binary_name=''):
            return f'PatternLibrary sweep: {binary_name}'

    monkeypatch.setattr(ss_mod, 'SemanticSearcher', FakeSearcher)
    monkeypatch.setattr(pl_mod, 'PatternLibrary', FakePatternLibrary)

    with patch.object(sys, 'argv', [
        'ablation', 'sweep', str(bin_path), '--db', str(custom_db), '--json', str(out_json),
    ]):
        cli.main()

    out = capsys.readouterr().out
    assert '0 scoped functions' in out
    assert from_context_calls == [(fake_ctx, {'db_path': str(custom_db)})]
    assert full_init_calls == []
    data = json.loads(out_json.read_text())
    assert data['total_hits'] == 0
    assert data['findings'] == []


def test_sweep_all_db_uses_full_database(monkeypatch, tmp_path, capsys):
    import sys
    from unittest.mock import patch
    import ablation.analyzers.pattern_library as pl_mod
    import ablation.analyzers.semantic_search as ss_mod

    bin_path = tmp_path / 'sample.elf'
    bin_path.write_bytes(b'\x7fELF')
    db_path = tmp_path / 'func_id.db'

    monkeypatch.setattr(cli, '_build_corpus_for', lambda p, db: None)
    init_calls = []
    from_context_calls = []

    class FakeSearcher:
        def __init__(self, db):
            init_calls.append(db)
            self._meta = None

        def build_corpus(self):
            return 42

        @classmethod
        def from_context(cls, ctx, **kwargs):
            from_context_calls.append((ctx, kwargs))
            return cls('')

    class FakePatternLibrary:
        def sweep(self, searcher, top_k=5, min_score=0.30):
            return {}

        def fmt_sweep(self, results, binary_name=''):
            return f'PatternLibrary sweep: {binary_name}'

    monkeypatch.setattr(ss_mod, 'SemanticSearcher', FakeSearcher)
    monkeypatch.setattr(pl_mod, 'PatternLibrary', FakePatternLibrary)

    with patch.object(sys, 'argv', [
        'ablation', 'sweep', str(bin_path), '--db', str(db_path), '--all-db',
    ]):
        cli.main()

    out = capsys.readouterr().out
    assert 'Corpus: 42 functions.' in out
    assert init_calls == [str(db_path)]
    assert from_context_calls == []


# ── R2: ablation fit ──────────────────────────────────────────────────────────

def _make_legacy_boot_scr(script_text: str) -> bytes:
    import struct
    import zlib
    from ablation.analyzers.uboot_fit import IH_TYPE_SCRIPT, LEGACY_MAGIC

    raw = script_text.encode('utf-8')
    payload = struct.pack('>II', len(raw), 0) + raw
    dcrc = zlib.crc32(payload) & 0xFFFFFFFF
    name_padded = b'Boot script\x00' + b'\x00' * 20
    hdr = bytearray(struct.pack(
        '>7I4B32s',
        LEGACY_MAGIC, 0, 1700000000, len(payload), 0, 0, dcrc,
        5, 2, IH_TYPE_SCRIPT, 0, name_padded,
    ))
    hcrc = zlib.crc32(hdr) & 0xFFFFFFFF
    struct.pack_into('>I', hdr, 4, hcrc)
    return bytes(hdr) + payload


def test_fit_cli_legacy_script_json_and_extract(tmp_path, capsys):
    import json
    import sys
    from unittest.mock import patch

    scr_path = tmp_path / 'boot.scr'
    scr_path.write_bytes(_make_legacy_boot_scr('fatload mmc 0:1 0x10000000 image.ub\nbootm 0x10000000\n'))

    # Summary mode
    with patch.object(sys, 'argv', ['ablation', 'fit', str(scr_path)]):
        cli.main()
    summary_out = capsys.readouterr().out
    assert 'legacy_script' in summary_out
    assert 'hcrc_valid=True' in summary_out

    # --json stdout mode
    with patch.object(sys, 'argv', ['ablation', 'fit', str(scr_path), '--json']):
        cli.main()
    data = json.loads(capsys.readouterr().out)
    assert data['kind'] == 'legacy_script'
    assert data['legacy']['header_crc_valid'] is True
    assert data['legacy']['data_crc_valid'] is True
    assert 'image.ub' in data['legacy']['boot_targets']

    # --json FILE + --extract-script + --extract-dir
    out_json = tmp_path / 'fit.json'
    out_scr = tmp_path / 'extracted.txt'
    out_dir = tmp_path / 'images'
    with patch.object(sys, 'argv', [
        'ablation', 'fit', str(scr_path),
        '--json', str(out_json),
        '--extract-script', str(out_scr),
        '--extract-dir', str(out_dir),
    ]):
        cli.main()
    capsys.readouterr()
    assert json.loads(out_json.read_text())['kind'] == 'legacy_script'
    assert 'fatload mmc 0:1' in out_scr.read_text()
    assert list(out_dir.iterdir())


def test_fit_cli_rejects_corrupt_magic(tmp_path, capsys):
    import sys
    from unittest.mock import patch

    bad = tmp_path / 'bad.bin'
    bad.write_bytes(b'NOT_UBOOT_IMAGE_1234')
    with patch.object(sys, 'argv', ['ablation', 'fit', str(bad)]):
        with pytest.raises(SystemExit) as exc_info:
            cli.main()
        assert exc_info.value.code != 0
    assert 'unrecognized' in capsys.readouterr().err


# ── R3: ablation rootfs ───────────────────────────────────────────────────────

def _make_cpio_newc(entries: list[tuple[str, int, bytes]]) -> bytes:
    out = bytearray()
    for idx, (name, mode, payload) in enumerate(list(entries) + [('TRAILER!!!', 0, b'')], start=1):
        name_bytes = name.encode('utf-8') + b'\x00'
        hdr = (
            b'070701'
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
        out.extend(hdr)
        out.extend(name_bytes)
        out.extend(b'\x00' * ((4 - ((110 + len(name_bytes)) % 4)) % 4))
        out.extend(payload)
        out.extend(b'\x00' * ((4 - (len(payload) % 4)) % 4))
    return bytes(out)


def test_rootfs_cli_tar_inventory_and_json(tmp_path, capsys):
    import io
    import json
    import sys
    import tarfile
    from unittest.mock import patch

    tar_path = tmp_path / 'rootfs.tar.gz'
    with tarfile.open(tar_path, 'w:gz') as tf:
        files = {
            'run/media/warren/ROOTFSPART/etc/hostname': b'emp-te0807\n',
            'run/media/warren/ROOTFSPART/etc/passwd': b'root:x:0:0:root:/root:/bin/sh\n',
            'run/media/warren/ROOTFSPART/etc/shadow': b'root::15069:0:99999:7:::\n',
            'run/media/warren/ROOTFSPART/usr/local/bin/pll_cmd_line': b'\x7fELF\x02\x01\x01' + b'\x00' * 64,
        }
        for name, data in files.items():
            ti = tarfile.TarInfo(name)
            ti.size = len(data)
            ti.mode = 0o755
            tf.addfile(ti, io.BytesIO(data))

    # --inventory human-readable
    with patch.object(sys, 'argv', ['ablation', 'rootfs', str(tar_path), '--inventory']):
        cli.main()
    text_out = capsys.readouterr().out
    assert 'Empty password' in text_out
    assert 'emp-te0807' in text_out
    assert '/usr/local/bin/pll_cmd_line' in text_out

    # --json stdout
    with patch.object(sys, 'argv', ['ablation', 'rootfs', str(tar_path), '--json']):
        cli.main()
    data = json.loads(capsys.readouterr().out)
    assert data['metadata']['source_type'] == 'tar'
    assert data['metadata']['strip_prefix'] == 'run/media/warren/ROOTFSPART'
    assert data['metadata']['hostname'] == 'emp-te0807'
    assert data['inventory']['counts']['usr_local_bin'] == 1
    assert any(f['severity'] == 'HIGH' for f in data['findings'])

    # --json FILE + --strip-prefix
    out_file = tmp_path / 'rootfs.json'
    with patch.object(sys, 'argv', [
        'ablation', 'rootfs', str(tar_path),
        '--strip-prefix', 'run/media/warren/ROOTFSPART',
        '--json', str(out_file),
    ]):
        cli.main()
    capsys.readouterr()
    assert json.loads(out_file.read_text())['metadata']['hostname'] == 'emp-te0807'


def test_rootfs_cli_cpio_magic_and_dir_and_image_partition(monkeypatch, tmp_path, capsys):
    import json
    import stat
    import sys
    from unittest.mock import patch
    from ablation.analyzers.embedded_rootfs_scanner import EmbeddedRootfsScanner

    # Extensionless CPIO detected via 070701 magic
    cpio_path = tmp_path / 'initrd.blob'
    cpio_bytes = _make_cpio_newc([
        ('etc', stat.S_IFDIR | 0o755, b''),
        ('etc/hostname', stat.S_IFREG | 0o644, b'cpio-node\n'),
        ('etc/ssh', stat.S_IFDIR | 0o755, b''),
        ('etc/ssh/sshd_config', stat.S_IFREG | 0o644, b'PermitRootLogin yes\n'),
    ])
    cpio_path.write_bytes(cpio_bytes)

    with patch.object(sys, 'argv', ['ablation', 'rootfs', str(cpio_path), '--json']):
        cli.main()
    cpio_data = json.loads(capsys.readouterr().out)
    assert cpio_data['metadata']['source_type'] == 'cpio'
    assert cpio_data['metadata']['hostname'] == 'cpio-node'
    assert any('PermitRootLogin' in f['title'] for f in cpio_data['findings'])

    # Directory mode
    root_dir = tmp_path / 'rootfs_dir'
    (root_dir / 'etc').mkdir(parents=True)
    (root_dir / 'etc' / 'hostname').write_text('dir-node\n')
    with patch.object(sys, 'argv', ['ablation', 'rootfs', str(root_dir), '--json']):
        cli.main()
    dir_data = json.loads(capsys.readouterr().out)
    assert dir_data['metadata']['source_type'] == 'dir'
    assert dir_data['metadata']['hostname'] == 'dir-node'

    # Disk image --partition forwarding
    img_path = tmp_path / 'disk.wic'
    img_path.write_bytes(b'\x00' * 512)
    seen = {}

    def fake_from_image(cls, image_path, partition_index=1):
        seen['args'] = (image_path, partition_index)
        return EmbeddedRootfsScanner.from_dir(str(root_dir))

    monkeypatch.setattr(EmbeddedRootfsScanner, 'from_image', classmethod(fake_from_image))
    with patch.object(sys, 'argv', ['ablation', 'rootfs', str(img_path), '--partition', '2', '--json']):
        cli.main()
    capsys.readouterr()
    assert seen['args'] == (str(img_path), 2)


# ── R4b: ablation hwmap ───────────────────────────────────────────────────────

def test_hwmap_cli_summary_and_json_modes(monkeypatch, tmp_path, capsys):
    import json
    import sys
    from unittest.mock import patch
    from ablation.analyzers.hw_bus_mapper import (
        BusDeviceRef,
        HwBusMapReport,
        HwBusMapper,
        IoctlCallSite,
        MmapRange,
    )

    bin_path = tmp_path / 'pll_cmd_line'
    bin_path.write_bytes(b'\x7fELF')

    sample_report = HwBusMapReport(
        binary=str(bin_path),
        arch='arm64',
        devices=[BusDeviceRef(device_path='/dev/i2c-13', bus_type='i2c', string_va=0x410000, xref_funcs=['main'])],
        ioctls=[IoctlCallSite(
            func_va=0x401a00, func_name='main', call_va=0x401a40,
            request_code=0x0703, request_name='I2C_SLAVE', arg_hint='0x68', device_hints=['/dev/i2c-13', 'Si5345'],
        )],
        mmaps=[MmapRange(
            func_va=0x401b00, func_name='map_regs', call_va=0x401b40,
            length=0x1000, prot=0x3, flags=0x1, phys_offset=0x80000000, device_hints=['/dev/mem'],
        )],
        ic_hints=['Si5345'],
        findings=[{'severity': 'INFO', 'category': 'HW_BUS', 'title': 'I2C device access', 'detail': '/dev/i2c-13'}],
    )

    class FakeMapper:
        def analyze(self):
            return sample_report

    monkeypatch.setattr(HwBusMapper, 'from_path', classmethod(lambda cls, p: FakeMapper()))

    # Human summary
    with patch.object(sys, 'argv', ['ablation', 'hwmap', str(bin_path)]):
        cli.main()
    summary_out = capsys.readouterr().out
    assert '/dev/i2c-13' in summary_out
    assert 'I2C_SLAVE' in summary_out
    assert 'Si5345' in summary_out

    # --json stdout
    with patch.object(sys, 'argv', ['ablation', 'hwmap', str(bin_path), '--json']):
        cli.main()
    stdout_data = json.loads(capsys.readouterr().out)
    assert stdout_data['arch'] == 'arm64'
    assert stdout_data['devices'][0]['device_path'] == '/dev/i2c-13'
    assert stdout_data['ioctls'][0]['request_name'] == 'I2C_SLAVE'

    # --json FILE
    out_json = tmp_path / 'hwmap.json'
    with patch.object(sys, 'argv', ['ablation', 'hwmap', str(bin_path), '--json', str(out_json)]):
        cli.main()
    file_msg = capsys.readouterr().out
    assert 'JSON written to' in file_msg
    assert json.loads(out_json.read_text())['ic_hints'] == ['Si5345']
