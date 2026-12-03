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
    assert data['price_usd'] == 500
    assert data['free_tier_available'] is False
    assert data['subscriptions_available'] is False
    assert data['teams_included'] is True
    assert data['updates_included'] is True
    assert data['keep_forever'] is True
    assert data['addons'] == []
    assert len(data['editions']) == 1
    assert data['editions'][0]['price'] == '$500'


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
    assert 'Ruby Diamond with Sprout' in out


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
