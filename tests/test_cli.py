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


# ── R5: ablation step7 & ablation labview ─────────────────────────────────────

def test_step7_cli_dir_zip_and_dbf_modes(tmp_path, capsys):
    import json
    import sys
    import zipfile
    from unittest.mock import patch
    from tests.test_siemens_step7 import _build_dbf, _build_dbt_v4

    symlist = _build_dbf(
        0x03,
        [('_SKZ', 'C', 20, 0), ('_OPIEC', 'C', 12, 0), ('_DATATYP', 'C', 10, 0), ('_COMMENT', 'C', 40, 0)],
        [(False, [b'OB_MainCycle', b'OB      1', b'OB      1', b'Main cycle'])],
    )
    mc7_ob1 = bytes.fromhex('681d682c3d01700b00026500')
    subblk_dbf = _build_dbf(
        0x8B,
        [
            ('OBJECTID', 'N', 6, 0), ('BLKLANG', 'C', 5, 0), ('SUBBLKTYP', 'C', 5, 0),
            ('BLKNUMBER', 'C', 5, 0), ('BLKTOTLEN', 'N', 6, 0), ('MC5LEN', 'N', 6, 0),
            ('PASSWORD', 'N', 4, 0), ('USERNAME', 'C', 8, 0), ('BLOCKNAME', 'C', 8, 0),
            ('MC5CODE', 'M', 10, 0),
        ],
        [(False, [b'1', b'00004', b'00008', b'00001', b'32', str(len(mc7_ob1)).encode(), b'0', b'ABATBIF', b'OB_Main', b'1'])],
    )
    subblk_dbt = _build_dbt_v4({1: mc7_ob1})

    proj_dir = tmp_path / 'Step7CliProj'
    (proj_dir / 'YDBs' / '1').mkdir(parents=True)
    (proj_dir / 'ombstx' / 'offline' / '00000001').mkdir(parents=True)
    (proj_dir / 'Demo.s7p').write_bytes(b'\x00Demo{11111111-2222-3333-4444-555555555555}')
    dbf_path = proj_dir / 'YDBs' / '1' / 'SYMLIST.DBF'
    dbf_path.write_bytes(symlist)
    (proj_dir / 'ombstx' / 'offline' / '00000001' / 'SUBBLK.DBF').write_bytes(subblk_dbf)
    (proj_dir / 'ombstx' / 'offline' / '00000001' / 'SUBBLK.DBT').write_bytes(subblk_dbt)

    # Directory summary
    with patch.object(sys, 'argv', ['ablation', 'step7', str(proj_dir)]):
        cli.main()
    out_summary = capsys.readouterr().out
    assert 'STEP 7 Project:' in out_summary
    assert 'Demo' in out_summary

    # Zip --json stdout
    zip_path = tmp_path / 'step7.zip'
    with zipfile.ZipFile(zip_path, 'w') as zf:
        for f in proj_dir.rglob('*'):
            if f.is_file():
                zf.write(f, f.relative_to(tmp_path).as_posix())
    with patch.object(sys, 'argv', ['ablation', 'step7', str(zip_path), '--json']):
        cli.main()
    zdata = json.loads(capsys.readouterr().out)
    assert zdata['source_type'] == 'zip'
    assert zdata['metadata']['block_count'] == 1
    assert zdata['call_graph'][0]['callee'] == 'FC1'

    # Standalone .DBF table summary + --json FILE
    with patch.object(sys, 'argv', ['ablation', 'step7', str(dbf_path)]):
        cli.main()
    assert 'DBF Table: SYMLIST.DBF' in capsys.readouterr().out

    out_dbf_json = tmp_path / 'dbf.json'
    with patch.object(sys, 'argv', ['ablation', 'step7', str(dbf_path), '--json', str(out_dbf_json)]):
        cli.main()
    capsys.readouterr()
    assert json.loads(out_dbf_json.read_text())['active_records'] == 1


def test_labview_cli_vi_exe_lvproj_dir_and_zip_modes(tmp_path, capsys):
    import json
    import sys
    import zipfile
    from unittest.mock import patch
    from ablation.parsers.labview_vi import EMPTY_PASSWORD_MD5
    from tests.test_labview_vi import (
        _build_minimal_pe_with_rsrc_section,
        _build_rsrc,
        _zlib_lv_block,
    )

    cotp_cr = bytes.fromhex('0300001c17e00000443100c0010ac1055443502d31c2055443502d31')
    vi_bytes = _build_rsrc([
        (b'vers', 4, '', b'\x08\x20\x80\x00\x00\x00\x038.2\x00'),
        (b'BDPW', 0, '', EMPTY_PASSWORD_MD5 + b'\x00' * 32),
        (b'DFDS', 0, '', _zlib_lv_block(b'\x00' * 8 + cotp_cr)),
        (b'BDHb', 0, '', _zlib_lv_block(b'diagram port 102')),
    ])
    lvar = _build_rsrc([(b'UCRF', 1, 'Embedded.vi', vi_bytes)], file_type=b'LVAR')
    pe_bytes = _build_minimal_pe_with_rsrc_section(lvar)

    lv_dir = tmp_path / 'lv_suite'
    lv_dir.mkdir()
    vi_path = lv_dir / 'Open_RFC1006.vi'
    exe_path = lv_dir / 'App.exe'
    proj_path = lv_dir / 'Suite.lvproj'
    vi_path.write_bytes(vi_bytes)
    exe_path.write_bytes(pe_bytes)
    proj_path.write_text(
        "<?xml version='1.0'?><Project Type='Project' LVVersion='8208000'>"
        "<Item Name='My Computer' Type='My Computer'>"
        "<Item Name='Open_RFC1006.vi' Type='VI' URL='Open_RFC1006.vi'/>"
        "</Item></Project>"
    )

    # Single .vi summary
    with patch.object(sys, 'argv', ['ablation', 'labview', str(vi_path)]):
        cli.main()
    assert 'LabVIEW Analysis:' in capsys.readouterr().out

    # PE .exe --json stdout
    with patch.object(sys, 'argv', ['ablation', 'labview', str(exe_path), '--json']):
        cli.main()
    edata = json.loads(capsys.readouterr().out)
    assert edata['source_type'] == 'pe_exe'
    assert edata['summary_counts']['exe_embedded_vis'] == 1

    # .lvproj --json stdout
    with patch.object(sys, 'argv', ['ablation', 'labview', str(proj_path), '--json']):
        cli.main()
    pdata = json.loads(capsys.readouterr().out)
    assert pdata['source_type'] == 'lvproj'
    assert pdata['projects'][0]['vis'] == ['Open_RFC1006.vi']

    # Zip --json FILE
    zpath = tmp_path / 'lv.zip'
    with zipfile.ZipFile(zpath, 'w') as zf:
        for f in lv_dir.iterdir():
            zf.write(f, f.name)
    out_json = tmp_path / 'lv_out.json'
    with patch.object(sys, 'argv', ['ablation', 'labview', str(zpath), '--json', str(out_json)]):
        cli.main()
    assert 'JSON written to' in capsys.readouterr().out
    zrep = json.loads(out_json.read_text())
    assert zrep['summary_counts']['total_vis'] == 2


def test_ltx_cli_single_paired_and_directory_modes(tmp_path, capsys):
    import json
    import sys
    from unittest.mock import patch
    from tests.test_xilinx_ltx import (
        SAMPLE_CDC_INSERTER,
        SAMPLE_JSON_VERSAL_LTX,
        _build_synthetic_versal_pdi,
    )

    suite_dir = tmp_path / 'ltx_suite'
    suite_dir.mkdir()
    ltx_path = suite_dir / 'versal_vio.ltx'
    pdi_path = suite_dir / 'versal_vio.pdi'
    cdc_path = suite_dir / 'netloop.cdc'
    ltx_path.write_text(json.dumps(SAMPLE_JSON_VERSAL_LTX), encoding='utf-8')
    pdi_path.write_bytes(_build_synthetic_versal_pdi())
    cdc_path.write_text(SAMPLE_CDC_INSERTER, encoding='utf-8')

    # Single .ltx summary with automatic .pdi correlation
    with patch.object(sys, 'argv', ['ablation', 'ltx', str(ltx_path)]):
        cli.main()
    out_txt = capsys.readouterr().out
    assert 'XilinxLtx: versal_vio.ltx' in out_txt
    assert 'Paired Image : versal_vio.pdi [PDI]' in out_txt

    # Single .cdc --json stdout
    with patch.object(sys, 'argv', ['ablation', 'ltx', str(cdc_path), '--json']):
        cli.main()
    cdata = json.loads(capsys.readouterr().out)
    assert cdata['format_kind'] == 'chipscope_cdc'
    assert cdata['summary_counts']['writable_probe_count'] == 1

    # Directory --json FILE
    out_json = tmp_path / 'ltx_dir.json'
    with patch.object(sys, 'argv', ['ablation', 'ltx', str(suite_dir), '--json', str(out_json)]):
        cli.main()
    assert 'JSON written to' in capsys.readouterr().out
    drep = json.loads(out_json.read_text())
    assert drep['source_type'] == 'directory'
    assert drep['summary_counts']['manifest_count'] == 2
    assert drep['summary_counts']['paired_image_count'] == 1


def test_aximap_cli_bd_dtbo_dir_and_tar_modes(tmp_path, capsys):
    import io
    import json
    import sys
    import tarfile
    from unittest.mock import patch
    from tests.test_xilinx_axi_bd import (
        SAMPLE_AIRHDL_VHDL,
        SAMPLE_BD_JSON,
        _build_minimal_arm64_uio_elf,
        _build_sample_dtbo,
    )

    fw_dir = tmp_path / 'emp_fw'
    fw_dir.mkdir()
    bd_path = fw_dir / 'emp_firmware_TE0807.bd'
    vhd_path = fw_dir / 'emp_itkspp2_interface_regs_pkg.vhd'
    dtbo_path = tmp_path / 'emp_firmware_TE0807_wrapper.dtbo'
    elf_path = tmp_path / 'PeekPokeUio'

    bd_path.write_text(json.dumps(SAMPLE_BD_JSON), encoding='utf-8')
    vhd_path.write_text(SAMPLE_AIRHDL_VHDL, encoding='utf-8')
    dtbo_path.write_bytes(_build_sample_dtbo())
    elf_path.write_bytes(
        _build_minimal_arm64_uio_elf(['libuio.so', 'uio_find_by_uio_name', 'emp_lpgbt_0'])
    )

    # Single .bd + --dtbo + --binary text summary
    with patch.object(
        sys,
        'argv',
        ['ablation', 'aximap', str(bd_path), '--dtbo', str(dtbo_path), '--binary', str(elf_path)],
    ):
        cli.main()
    out_txt = capsys.readouterr().out
    assert 'XilinxAxiDesign: emp_firmware_TE0807' in out_txt
    assert 'RENAMED_INSTANCE_MATCH' in out_txt

    # Directory --json stdout
    with patch.object(
        sys,
        'argv',
        ['ablation', 'aximap', str(fw_dir), '--dtbo', str(dtbo_path), '--json'],
    ):
        cli.main()
    ddata = json.loads(capsys.readouterr().out)
    assert ddata['segment_count'] == 2
    assert ddata['register_map_count'] == 1
    assert len(ddata['dtbo_correlation']['matches']) == 2

    # Tar --prefix --json FILE
    tar_path = tmp_path / 'emp.tar'
    with tarfile.open(tar_path, 'w') as tf:
        for arc, raw in (
            ('mnt/ROOTFSPART/home/dummyuser/emp-firmware/emp_firmware_TE0807.bd', bd_path.read_bytes()),
            ('mnt/ROOTFSPART/usr/lib/firmware/emp_firmware_TE0807_wrapper.dtbo', dtbo_path.read_bytes()),
        ):
            ti = tarfile.TarInfo(arc)
            ti.size = len(raw)
            tf.addfile(ti, io.BytesIO(raw))

    out_json = tmp_path / 'aximap_tar.json'
    with patch.object(
        sys,
        'argv',
        [
            'ablation',
            'aximap',
            str(tar_path),
            '--prefix',
            'home/dummyuser/emp-firmware',
            '--json',
            str(out_json),
        ],
    ):
        cli.main()
    assert 'JSON written to' in capsys.readouterr().out
    trep = json.loads(out_json.read_text())
    assert trep['source_format'] == 'tar'
    assert len(trep['dtbo_correlation']['uio_nodes']) == 2


def test_daq_cli_pcap_regmap_and_source_tree_modes(tmp_path, capsys):
    import json
    import sys
    from unittest.mock import patch
    from tests.test_hsio_wupper_daq import (
        FPGA_MAC_BYTES,
        HOST_MAC_BYTES,
        SAMPLE_REGMAP_YAML,
        SAMPLE_WUPPER_C,
        SAMPLE_WUPPER_COMMON_H,
        _build_hsio_v2_frame,
        _build_pcap_bytes,
    )

    # 1. PCAP summary mode
    pcap_path = tmp_path / 'sample_hsio.pcap'
    f1 = _build_hsio_v2_frame(
        src=FPGA_MAC_BYTES,
        dst=HOST_MAC_BYTES,
        seq=100,
        ops=[(0xD004, 1, b'\x00\x00' + b'\x55' * 16)],
    )
    pcap_path.write_bytes(_build_pcap_bytes([(10, 0, f1)]))

    with patch.object(sys, 'argv', ['ablation', 'daq', str(pcap_path)]):
        cli.main()
    out_txt = capsys.readouterr().out
    assert 'HsioCaptureReport: sample_hsio.pcap' in out_txt
    assert '0xd004 (Capture data)' in out_txt

    # 2. Regmap YAML --json stdout mode
    src_dir = tmp_path / 'felix_tree'
    (src_dir / 'regmap' / 'yaml').mkdir(parents=True)
    (src_dir / 'drivers' / 'src').mkdir(parents=True)
    (src_dir / 'drivers' / 'wupper').mkdir(parents=True)
    yaml_path = src_dir / 'regmap' / 'yaml' / 'registers-5.5.yaml'
    yaml_path.write_text(SAMPLE_REGMAP_YAML, encoding='utf-8')
    (src_dir / 'drivers' / 'src' / 'wupper.c').write_text(SAMPLE_WUPPER_C, encoding='utf-8')
    (src_dir / 'drivers' / 'wupper' / 'wupper_common.h').write_text(SAMPLE_WUPPER_COMMON_H, encoding='utf-8')

    with patch.object(sys, 'argv', ['ablation', 'daq', str(yaml_path), '--json']):
        cli.main()
    ydata = json.loads(capsys.readouterr().out)
    assert ydata['report_type'] == 'wupper_dma_audit'
    assert ydata['primary_regmap']['version'] == '5.5'
    assert ydata['primary_regmap']['dma_descriptor_count'] == 8

    # 3. FELIX/Wupper directory --json FILE mode
    out_json = tmp_path / 'wupper_audit.json'
    with patch.object(sys, 'argv', ['ablation', 'daq', str(src_dir), '--json', str(out_json)]):
        cli.main()
    assert 'JSON written to' in capsys.readouterr().out
    adata = json.loads(out_json.read_text())
    assert adata['pci_ids'] == ['10dc:0427', '10ee:7038']
    assert any(f['finding_id'] == 'DAQ-DRV-ARBITRARY-PHYS-MMAP' for f in adata['findings'])


def test_xsa_cli_xsa_mmi_elf_and_project_spec_modes(tmp_path, capsys):
    import json
    import sys
    from unittest.mock import patch
    from tests.test_xilinx_xsa import (
        SAMPLE_MMI_VERSAL_XML,
        build_synthetic_microblaze_elf,
        build_synthetic_project_spec_tar_bytes,
        build_synthetic_xsa_bytes,
    )

    # 1. XSA human-readable summary mode
    xsa_path = tmp_path / 'system.xsa'
    xsa_path.write_bytes(build_synthetic_xsa_bytes())
    with patch.object(sys, 'argv', ['ablation', 'xsa', str(xsa_path)]):
        cli.main()
    out_txt = capsys.readouterr().out
    assert 'XilinxXsaReport: system.xsa' in out_txt
    assert 'xcvp1802-lsvc4072-2MP-e-S' in out_txt
    assert 'ipb_axi[Reg]' in out_txt

    # 2. MMI --json stdout mode
    mmi_path = tmp_path / 'design.mmi'
    mmi_path.write_text(SAMPLE_MMI_VERSAL_XML, encoding='utf-8')
    with patch.object(sys, 'argv', ['ablation', 'xsa', str(mmi_path), '--json']):
        cli.main()
    mdata = json.loads(capsys.readouterr().out)
    assert mdata['report_type'] == 'xilinx_mmi'
    assert mdata['total_bram_primitives'] == 2
    assert mdata['total_capacity_bytes'] == 8192

    # 3. MicroBlaze PLM ELF --json stdout mode
    elf_path = tmp_path / 'plm.elf'
    elf_path.write_bytes(build_synthetic_microblaze_elf())
    with patch.object(sys, 'argv', ['ablation', 'xsa', str(elf_path), '--json']):
        cli.main()
    edata = json.loads(capsys.readouterr().out)
    assert edata['report_type'] == 'microblaze_elf'
    assert edata['role'] == 'versal_pmc_ppu_plm'
    assert 'XPlmi_SsitSyncSlaves' in edata['ssit_slr_symbols']

    # 4. PetaLinux project-spec.tar.gz --json FILE mode
    tar_path = tmp_path / 'project-spec.tar.gz'
    tar_path.write_bytes(build_synthetic_project_spec_tar_bytes())
    out_json = tmp_path / 'xsa_report.json'
    with patch.object(sys, 'argv', ['ablation', 'xsa', str(tar_path), '--json', str(out_json)]):
        cli.main()
    assert 'JSON written to' in capsys.readouterr().out
    pdata = json.loads(out_json.read_text())
    assert pdata['source_kind'] == 'project_spec_tar'
    assert pdata['petalinux_audit']['ethernet_mac'] == 'e0:dd:cc:bb:aa:b5'
    assert any(f['finding_id'] == 'XSA-ROOTFS-DEFAULT-CREDENTIALS' for f in pdata['findings'])





