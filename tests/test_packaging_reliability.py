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
        pyproject = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
        project = pyproject["project"]
        self.assertEqual(project["version"], "3.0.0")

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
        self.assertIn('__version__ = "3.0.0"', init_py)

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

    def test_safety_allows_missing_tkinterdnd2_and_resolves_zoe_free_executable(self):
        from gem.safety import evaluate_safety

        with mock.patch("subprocess.run", side_effect=AssertionError("audit must be read-only")):
            report = evaluate_safety([sys.executable, "-m", "ablation.cli", "zoe", "--repl"])
        self.assertTrue(report["ready"], report["details"])
        dnd_check = next(item for item in report["checks"] if item["name"] == "tkinterdnd2")
        self.assertFalse(dnd_check["required"])
        agent_check = next(item for item in report["checks"] if item["name"] == "AI agent")
        self.assertTrue(agent_check["ok"])
        self.assertIn("Zoe Free-Token", agent_check["detail"])

    def test_agent_bridge_and_launcher_zoe_free_mode(self):
        from gem.agent_bridge import prepare_agent_command
        from gem.events import Session
        from gem.launcher import resolve_launch_agent, zoe_free_command

        zoe_cmd = zoe_free_command()
        self.assertEqual(zoe_cmd, [sys.executable, "-m", "ablation.cli", "zoe", "--repl"])

        with tempfile.TemporaryDirectory() as tmp:
            session = Session(Path(tmp) / "session", "/bin/true")
            prepared, bootstrap = prepare_agent_command(zoe_cmd, session)
            self.assertEqual(prepared, zoe_cmd)
            self.assertEqual(bootstrap, "")
            self.assertNotIn("--agent-file", prepared)
            self.assertNotIn("--append-system-prompt", prepared)

        # Fallback to zoe_free_command when no external CLI is present
        agent, cmd = resolve_launch_agent(detector=lambda: "")
        self.assertIsNone(agent)
        self.assertEqual(cmd, zoe_cmd)

        # Explicit --no-agent is preserved
        agent, cmd = resolve_launch_agent(no_agent=True, detector=lambda: "kimi")
        self.assertIsNone(agent)
        self.assertIsNone(cmd)

        # Explicit --zoe-free selects zoe_free_command even if kimi exists
        agent, cmd = resolve_launch_agent(zoe_free=True, detector=lambda: "kimi")
        self.assertIsNone(agent)
        self.assertEqual(cmd, zoe_cmd)

    def test_gem_cli_and_lab_cli_accept_zoe_free(self):
        from gem.cli import _parser as gem_parser
        from gem.lab_cli import build_parser as lab_parser

        lab_args = lab_parser().parse_args(["desktop", "/bin/true", "--zoe-free"])
        self.assertTrue(lab_args.zoe_free)
        launch_args = lab_parser().parse_args(["launch", "--zoe-free"])
        self.assertTrue(launch_args.zoe_free)

        cli_lab_args = gem_parser().parse_args(["lab", "/bin/true", "--session", "/tmp/s", "--zoe-free"])
        self.assertTrue(cli_lab_args.zoe_free)
        cli_launch_args = gem_parser().parse_args(["launch", "--zoe-free"])
        self.assertTrue(cli_launch_args.zoe_free)


class DocsAndComplianceTests(unittest.TestCase):
    def test_license_monetization_and_tos_allowlist(self):
        licenses_doc = (ROOT / "LICENSES-AND-ATTRIBUTIONS.md").read_text(encoding="utf-8")
        commercial_doc = (ROOT / "docs" / "COMMERCIAL-AND-MONETIZATION.md").read_text(encoding="utf-8")

        self.assertNotIn("\u2014", licenses_doc)
        self.assertNotIn("\u2014", commercial_doc)
        self.assertIn("GPL-3.0-or-later", licenses_doc)
        self.assertIn("GPL-2.0-only", licenses_doc)
        self.assertIn("cerotto", licenses_doc.lower())
        self.assertIn("Baobab", licenses_doc)
        self.assertIn("Vanilla Framework", licenses_doc)
        self.assertIn("Ablation Free", commercial_doc)
        self.assertIn("$1,099 / year", commercial_doc)
        self.assertIn("Ablation Headless", commercial_doc)
        self.assertIn("$8,599 / year", commercial_doc)

        tos = json.loads((ROOT / ".github-tos-audit.json").read_text(encoding="utf-8"))
        self.assertEqual(tos["schema_version"], 1)
        for entry in tos["allowlist"]:
            if entry["path"] == "*":
                self.assertEqual(entry["category"], "vendors")
            else:
                self.assertFalse(entry["path"].startswith("components/ablation/"))
                self.assertTrue((ROOT / entry["path"]).exists(), f"Missing allowlist path: {entry['path']}")


if __name__ == "__main__":
    unittest.main()
