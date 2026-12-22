from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import tomllib
import unittest
from unittest import mock


ROOT = Path(__file__).resolve().parents[1]
GEM_LAB_ROOT = ROOT / "gem-lab"


class PackagingAndLazyImportTests(unittest.TestCase):
    def test_version_and_pyproject_metadata(self):
        import ablation

        pyproject = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
        project = pyproject["project"]
        self.assertEqual(project["version"], ablation.__version__)
        self.assertEqual(ablation.__version__, "3.12.0")

        deps = project["dependencies"]
        self.assertTrue(any(dep.startswith("pydantic>=2.0.0") for dep in deps))
        self.assertFalse(any(dep.startswith("unicorn") for dep in deps))
        self.assertFalse(any(dep.startswith("pyyaml") for dep in deps))

        extras = project["optional-dependencies"]
        for key in ("byo-agent", "gui", "emulation", "yaml"):
            self.assertIn(key, extras)
        self.assertTrue(any(dep.startswith("unicorn") for dep in extras["emulation"]))
        self.assertFalse(any(dep.startswith("unicorn") for dep in extras["full"]))

        req_base = (ROOT / "requirements" / "base.txt").read_text(encoding="utf-8")
        self.assertIn("pydantic>=2.0.0", req_base)

        find_cfg = pyproject["tool"]["setuptools"]["packages"]["find"]
        excludes = find_cfg.get("exclude", [])
        self.assertTrue(any("cerotto" in item for item in excludes))
        self.assertEqual(project.get("license-files"), ["LICENSE", "LICENSES-AND-ATTRIBUTIONS.md"])
        self.assertTrue((ROOT / "LICENSES-AND-ATTRIBUTIONS.md").is_file())

        init_py = (ROOT / "ablation" / "__init__.py").read_text(encoding="utf-8")
        self.assertIn('__version__ = "3.12.0"', init_py)

    def test_lazy_analyzers_import_avoids_heavy_modules_and_preserves_exports(self):
        script = f"""
import sys, time
from unittest import mock

sys.path.insert(0, {str(ROOT)!r})
# Warm import check in clean subprocess with ROOT first on sys.path
t0 = time.perf_counter()
import ablation.analyzers as az
t1 = time.perf_counter()
assert (t1 - t0) < 0.15, f"import ablation.analyzers too slow: {{t1 - t0:.4f}}s"
for heavy in ("unicorn", "yaml", "fastembed", "angr"):
    assert heavy not in sys.modules, f"{{heavy}} was eagerly imported"

for sym in (
    "CppVtableReconstructorAnalyzer",
    "VtableSpec",
    "SlotSpec",
    "TypePropSite",
    "VtableReconstructorResult",
):
    assert sym in az.__all__
    assert sym in dir(az)
    assert getattr(az, sym) is not None

with mock.patch("ablation.analyzers.binary_context.BinaryContext") as patched:
    assert az.binary_context.BinaryContext is patched
"""
        env = os.environ.copy()
        env["PYTHONNOUSERSITE"] = "1"
        env["PYTHONPATH"] = str(ROOT)
        subprocess.run(
            [sys.executable, "-c", script],
            cwd=ROOT,
            env=env,
            check=True,
            capture_output=True,
            text=True,
        )

    def test_junos_target_lazy_yaml_guard(self):
        script = f"""
import builtins, sys
sys.path.insert(0, {str(ROOT)!r})
from ablation.analyzers.junos_target import JunosTargetProfile

real_import = builtins.__import__
def blocked_yaml(name, *args, **kwargs):
    if name == "yaml":
        raise ImportError("simulated missing yaml")
    return real_import(name, *args, **kwargs)

builtins.__import__ = blocked_yaml
try:
    try:
        JunosTargetProfile.from_name("junos-octeon-o32")
    except RuntimeError as exc:
        assert "PyYAML" in str(exc), str(exc)
    else:
        raise AssertionError("Expected RuntimeError when PyYAML is missing")
finally:
    builtins.__import__ = real_import
"""
        env = os.environ.copy()
        env["PYTHONNOUSERSITE"] = "1"
        env["PYTHONPATH"] = str(ROOT)
        subprocess.run(
            [sys.executable, "-c", script],
            cwd=ROOT,
            env=env,
            check=True,
            capture_output=True,
            text=True,
        )


class GemLabHardeningTests(unittest.TestCase):
    def setUp(self):
        if str(GEM_LAB_ROOT) not in sys.path:
            sys.path.insert(0, str(GEM_LAB_ROOT))

    def test_gem_lab_pyproject_and_packagers_keep_tkinterdnd2_optional(self):
        gem_pyproject = tomllib.loads((GEM_LAB_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
        deps = gem_pyproject["project"]["dependencies"]
        self.assertFalse(any("tkinterdnd2" in dep for dep in deps))
        self.assertIn("dnd", gem_pyproject["project"]["optional-dependencies"])
        self.assertIn("tkinterdnd2==0.7.0", gem_pyproject["project"]["optional-dependencies"]["dnd"])

        for script_name in ("build_linux.py", "build_macos.py", "build_windows_native.py"):
            content = (GEM_LAB_ROOT / "packaging" / script_name).read_text(encoding="utf-8")
            self.assertIn("check=False", content, f"{script_name} must keep tkinterdnd2 download non-fatal")

    def test_safety_allows_missing_tkinterdnd2_and_resolves_zoe_offline_executable(self):
        from gem.safety import evaluate_safety, evaluate_zoe_safety_net

        with mock.patch("subprocess.run", side_effect=AssertionError("audit must be read-only")):
            report = evaluate_safety([sys.executable, "-m", "ablation.cli", "zoe", "--repl"])
        self.assertTrue(report["ready"], report["details"])
        dnd_check = next(item for item in report["checks"] if item["name"] == "tkinterdnd2")
        self.assertFalse(dnd_check["required"])
        agent_check = next(item for item in report["checks"] if item["name"] == "AI agent")
        self.assertTrue(agent_check["ok"])
        self.assertIn("Zoe Offline / 0-Cloud-Token", agent_check["detail"])
        zoe_net_check = next(item for item in report["checks"] if item["name"] == "Zoe Safety Net")
        self.assertTrue(zoe_net_check["ok"])
        self.assertTrue(report["zoe_safety_net"]["constitutional"]["advisory_only"])
        self.assertFalse(report["zoe_safety_net"]["constitutional"]["sentience_claimed"])
        self.assertTrue(report["zoe_safety_net"]["constitutional"]["wet_lab_validation_required"])

        for cmd, expected_own_risk in (
            ([sys.executable, "-m", "ablation.cli", "zoe", "--repl"], False),
            (["custom-agent"], True),
        ):
            snap = evaluate_zoe_safety_net(cmd)
            self.assertEqual(snap["user_agent_own_risk"], expected_own_risk)
            receipt = snap.get("merkle_receipt_sha384", "")
            self.assertEqual(len(receipt), 96, snap)
            self.assertTrue(all(ch in "0123456789abcdef" for ch in receipt), receipt)
            self.assertGreaterEqual(snap["measurements"].get("a_tau_breadth", 0), 1)
            self.assertTrue(snap["risk_notice"])

    def test_agent_bridge_and_launcher_zoe_offline_mode(self):
        from gem.agent_bridge import byo_agent_safety_notice, is_zoe_offline_command, prepare_agent_command
        from gem.events import Session
        from gem.launcher import resolve_launch_agent, zoe_offline_command

        zoe_cmd = zoe_offline_command()
        self.assertEqual(zoe_cmd, [sys.executable, "-m", "ablation.cli", "zoe", "--repl"])
        self.assertTrue(is_zoe_offline_command(zoe_cmd))
        self.assertIn("Zoe Offline / 0-Cloud-Token", byo_agent_safety_notice(zoe_cmd))
        self.assertIn("own risk", byo_agent_safety_notice(["custom-agent"]))

        with tempfile.TemporaryDirectory() as tmp:
            session = Session(Path(tmp) / "session", "/bin/true")
            prepared, bootstrap = prepare_agent_command(zoe_cmd, session)
            self.assertEqual(prepared, zoe_cmd)
            self.assertEqual(bootstrap, "")
            self.assertNotIn("--agent-file", prepared)
            self.assertNotIn("--append-system-prompt", prepared)

        # Fallback to zoe_offline_command when no external CLI is present
        agent, cmd = resolve_launch_agent(detector=lambda: "")
        self.assertIsNone(agent)
        self.assertEqual(cmd, zoe_cmd)

        # Explicit --no-agent is preserved
        agent, cmd = resolve_launch_agent(no_agent=True, detector=lambda: "kimi")
        self.assertIsNone(agent)
        self.assertIsNone(cmd)

        # Explicit --zoe-offline selects zoe_offline_command even if kimi exists
        agent, cmd = resolve_launch_agent(zoe_offline=True, detector=lambda: "kimi")
        self.assertIsNone(agent)
        self.assertEqual(cmd, zoe_cmd)

    def test_gem_cli_and_lab_cli_accept_zoe_offline(self):
        from gem.cli import _parser as gem_parser
        from gem.lab_cli import build_parser as lab_parser

        lab_args = lab_parser().parse_args(["desktop", "/bin/true", "--zoe-offline"])
        self.assertTrue(lab_args.zoe_offline)
        launch_args = lab_parser().parse_args(["launch", "--zoe-offline"])
        self.assertTrue(launch_args.zoe_offline)

        cli_lab_args = gem_parser().parse_args(["lab", "/bin/true", "--session", "/tmp/s", "--zoe-offline"])
        self.assertTrue(cli_lab_args.zoe_offline)
        cli_launch_args = gem_parser().parse_args(["launch", "--zoe-offline"])
        self.assertTrue(cli_launch_args.zoe_offline)

        with self.assertRaises(SystemExit):
            lab_parser().parse_args(["desktop", "/bin/true", "--zoe-free"])
        with self.assertRaises(SystemExit):
            gem_parser().parse_args(["launch", "--zoe-free"])

    def test_tk_build_custom_module_background_thread_and_zoe_safety_net(self):
        import os
        import time
        import tkinter as tk
        from gem.app import InvestigationApp
        from gem.events import Session

        try:
            tk_root = tk.Tk()
        except tk.TclError:
            self.skipTest("No Tk display available")
        tk_root.withdraw()
        with tempfile.TemporaryDirectory(prefix="gem-tk-mod-") as tmp:
            modules_dir = Path(tmp) / "modules"
            session = Session(Path(tmp) / "session", "/bin/true")
            app = InvestigationApp(tk_root, session)
            try:
                self.assertIn("[ZOE SAFETY NET: ACTIVE]", app.zoe_safety_net_var.get())
                self.assertEqual(app.module_builder_button.cget("text"), "Build Custom Module")
                features = app.accessibility_features()
                self.assertTrue(all(features.values()), features)

                fake_proc = mock.Mock(
                    returncode=0,
                    stdout=json.dumps({"name": "demo_scanner", "template": "scanner", "path": "/tmp/demo_scanner.py"}),
                    stderr="",
                )
                with mock.patch("gem.app.subprocess.run", return_value=fake_proc) as mocked_run:
                    app.build_custom_module(module_name="demo_scanner", template="scanner", description="test")
                    deadline = time.monotonic() + 3.0
                    while app.module_build_running and time.monotonic() < deadline:
                        tk_root.update()
                        time.sleep(0.01)
                self.assertFalse(app.module_build_running)
                mocked_run.assert_called_once()
                called_cmd = mocked_run.call_args.args[0]
                self.assertEqual(called_cmd[1:5], ["-m", "ablation.cli", "module", "create"])
                self.assertIn("[PASS] Custom module 'demo_scanner' ready", app.counts_variable.get())

                fake_err = mock.Mock(returncode=1, stdout="", stderr="cli unavailable")
                with (
                    mock.patch.dict(os.environ, {"ABLATION_MODULES_DIR": str(modules_dir)}),
                    mock.patch("gem.app.subprocess.run", return_value=fake_err) as mocked_fallback_run,
                ):
                    app.build_custom_module(
                        module_name="fallback_scanner",
                        template="scanner",
                        description="fallback test",
                        register=True,
                    )
                    deadline = time.monotonic() + 3.0
                    while app.module_build_running and time.monotonic() < deadline:
                        tk_root.update()
                        time.sleep(0.01)
                self.assertFalse(app.module_build_running)
                mocked_fallback_run.assert_called_once()
                self.assertIn("[PASS] Custom module 'fallback_scanner' ready", app.counts_variable.get())
                self.assertTrue((modules_dir / "fallback_scanner.py").is_file())
                registry_file = modules_dir / "registry.json"
                self.assertTrue(registry_file.is_file())
                registry_payload = json.loads(registry_file.read_text(encoding="utf-8"))
                self.assertIn("fallback_scanner", registry_payload.get("modules", {}))
            finally:
                app.close()


class DocsAndComplianceTests(unittest.TestCase):
    def test_license_monetization_and_tos_allowlist(self):
        licenses_doc = (ROOT / "LICENSES-AND-ATTRIBUTIONS.md").read_text(encoding="utf-8")
        commercial_doc = (ROOT / "docs" / "COMMERCIAL-AND-MONETIZATION.md").read_text(encoding="utf-8")
        readme_doc = (ROOT / "README.md").read_text(encoding="utf-8")
        claude_doc = (ROOT / "CLAUDE.md").read_text(encoding="utf-8")
        safety_doc = (ROOT / "docs" / "safety-manual.md").read_text(encoding="utf-8")
        claude_code_doc = (ROOT / "docs" / "integrations" / "claude-code.md").read_text(encoding="utf-8")
        nav_text = (ROOT / ".github" / "wiki" / "navigation.json").read_text(encoding="utf-8")

        for label, text in (
            ("LICENSES", licenses_doc),
            ("COMMERCIAL", commercial_doc),
            ("README", readme_doc),
            ("CLAUDE", claude_doc),
            ("SAFETY_MANUAL", safety_doc),
            ("CLAUDE_CODE", claude_code_doc),
        ):
            self.assertNotIn("\u2014", text, label)
            self.assertNotIn("companion", text.lower(), label)
            self.assertNotIn("artificial", text.lower(), label)

        self.assertIn("GPL-3.0-or-later", licenses_doc)
        self.assertIn("GPL-2.0-only", licenses_doc)
        self.assertIn("cerotto", licenses_doc.lower())
        self.assertIn("Baobab", licenses_doc)
        self.assertIn("Vanilla Framework", licenses_doc)

        self.assertIn("Perpetual", commercial_doc)
        self.assertIn("Teams", commercial_doc)
        self.assertNotIn("Ablation Free", commercial_doc)
        for banned_price in ("$200", "$500", "$1,099", "$8,599", "+$3,300"):
            self.assertNotIn(banned_price, commercial_doc)
            self.assertNotIn(banned_price, readme_doc)
            self.assertNotIn(banned_price, claude_doc)
        self.assertNotIn("MCP", commercial_doc)

        self.assertNotIn("Ablation Free", readme_doc)
        self.assertNotIn("binja_plugin", readme_doc)
        self.assertNotIn("binary-ninja-plugin", nav_text)
        self.assertFalse((ROOT / "docs" / "integrations" / "binja.md").exists())
        self.assertFalse((ROOT / "docs" / "reference-modules" / "binary-ninja-plugin.md").exists())
        self.assertNotIn("MCP server coming soon", claude_code_doc)

        agents_doc = (ROOT / "AGENTS.md").read_text(encoding="utf-8")
        for doc_name, doc_text in (("AGENTS", agents_doc), ("safety-manual", safety_doc)):
            for flag in (
                "advisory_only=True",
                "clinical_action_authorized=False",
                "cure_claim=False",
                "wet_lab_validation_required=True",
                "sentience_claimed=False",
                "zoe_clone_claimed=False",
                "l5_agi_qualified=False",
            ):
                self.assertIn(flag, doc_text, f"Missing {flag} in {doc_name}")

        tos = json.loads((ROOT / ".github-tos-audit.json").read_text(encoding="utf-8"))
        self.assertEqual(tos["schema_version"], 1)
        for entry in tos["allowlist"]:
            if entry["path"] == "*":
                self.assertEqual(entry["category"], "vendors")
            else:
                self.assertFalse(entry["path"].startswith("components/ablation/"))
                self.assertTrue((ROOT / entry["path"]).exists(), f"Missing allowlist path: {entry['path']}")

    def test_universal_agent_agnostic_support(self):
        for rel in ("AGENTS.md", "CLAUDE.md", "GEMINI.md", ".github/copilot-instructions.md"):
            path = ROOT / rel
            self.assertTrue(path.is_file(), f"missing universal agent file {rel}")
            text = path.read_text(encoding="utf-8")
            self.assertNotIn("\u2014", text, rel)
            self.assertNotIn("companion", text.lower(), rel)
            self.assertNotIn("artificial", text.lower(), rel)
        agents_doc = (ROOT / "AGENTS.md").read_text(encoding="utf-8")
        self.assertNotIn("$200", agents_doc)
        self.assertNotIn("$500", agents_doc)
        self.assertIn("GPL-3.0-or-later", agents_doc)
        self.assertIn("Antigravity", agents_doc)
        self.assertIn("Codex", agents_doc)
        self.assertIn("Claude Code", agents_doc)
        forge_src = (ROOT / "ablation" / "analyzers" / "forge.py").read_text(encoding="utf-8")
        self.assertNotIn("inline as Claude Code", forge_src)
        self.assertNotIn("Open this file in your Claude Code session", forge_src)
        from ablation.cli import _collect_doctor_report
        report = _collect_doctor_report()
        for agent_cli in ("agy", "claude", "codex", "opencode", "gemini", "kimi"):
            self.assertIn(agent_cli, report["byo_agent_clis"])
        self.assertTrue(report["agent_context_files"]["AGENTS.md"])
        self.assertTrue(report["agent_context_files"]["GEMINI.md"])
        self.assertTrue(report["agent_context_files"]["CLAUDE.md"])
        self.assertTrue(report["agent_context_files"][".github/copilot-instructions.md"])


if __name__ == "__main__":
    unittest.main()
