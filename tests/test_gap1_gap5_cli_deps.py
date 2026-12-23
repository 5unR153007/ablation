"""Black-box acceptance & regression tests for Gap 1 (optional deps) and Gap 5 (--no-color CLI).

Uses Python stdlib unittest only (no pytest dependency).
"""

from __future__ import annotations

import contextlib
import io
import json
import os
from pathlib import Path
import py_compile
import re
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest import mock


REPO_ROOT = Path(__file__).resolve().parents[1]
VENV_PYTHON = REPO_ROOT / ".venv" / "bin" / "python"
VENV_ABLATION = REPO_ROOT / ".venv" / "bin" / "ablation"
ANSI_ESCAPE_RE = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")


def _python_exe() -> str:
    return str(VENV_PYTHON) if VENV_PYTHON.is_file() else sys.executable


def _ablation_cmd(*args: str) -> list[str]:
    if VENV_ABLATION.is_file():
        return [str(VENV_ABLATION), *args]
    return [_python_exe(), "-m", "ablation.cli", *args]


def _clean_env() -> dict[str, str]:
    env = os.environ.copy()
    env.pop("NO_COLOR", None)
    env.pop("ABLATION_ACCESSIBLE", None)
    env["PYTHONPATH"] = str(REPO_ROOT)
    return env


def _build_minimal_elf64(machine: int, code: bytes, base_va: int = 0x400000) -> tuple[bytes, int]:
    """Build a minimal valid ELF64 ET_EXEC with one PT_LOAD RWX/RX segment."""
    code_offset = 0x100
    entry_va = base_va + code_offset
    e_ident = b"\x7fELF" + bytes([2, 1, 1, 0]) + b"\x00" * 8
    ehdr = struct.pack(
        "<16sHHIQQQIHHHHHH",
        e_ident,
        2,          # ET_EXEC
        machine,    # EM_AARCH64=183 or EM_X86_64=62
        1,          # EV_CURRENT
        entry_va,   # e_entry
        64,         # e_phoff
        0,          # e_shoff
        0,          # e_flags
        64,         # e_ehsize
        56,         # e_phentsize
        1,          # e_phnum
        64,         # e_shentsize
        0,          # e_shnum
        0,          # e_shstrndx
    )
    total_size = max(0x1000, code_offset + len(code))
    phdr = struct.pack(
        "<IIQQQQQQ",
        1,           # PT_LOAD
        5,           # PF_R | PF_X
        0,           # p_offset
        base_va,     # p_vaddr
        base_va,     # p_paddr
        total_size,  # p_filesz
        total_size,  # p_memsz
        0x1000,      # p_align
    )
    buf = bytearray(total_size)
    buf[0:64] = ehdr
    buf[64:120] = phdr
    buf[code_offset : code_offset + len(code)] = code
    return bytes(buf), entry_va


class _TtyStringIO(io.StringIO):
    def isatty(self) -> bool:
        return True


class _ClearedLeafXref:
    _built = True

    def callees_of(self, _va: int) -> list[int]:
        return []


class Gap1OptionalDepsTests(unittest.TestCase):
    def test_optional_deps_importable_in_venv(self):
        py_exe = _python_exe()
        self.assertTrue(Path(py_exe).is_file(), f"Missing python interpreter at {py_exe}")
        script = (
            "import unicorn, xdis, lz4, lz4.block, lz4.frame\n"
            "assert unicorn.__name__ == 'unicorn'\n"
            "assert xdis.__name__ == 'xdis'\n"
            "assert lz4.__name__ == 'lz4'\n"
        )
        proc = subprocess.run(
            [py_exe, "-c", script],
            cwd=REPO_ROOT,
            env=_clean_env(),
            capture_output=True,
            text=True,
            timeout=30,
        )
        self.assertEqual(proc.returncode, 0, f"stderr:\n{proc.stderr}\nstdout:\n{proc.stdout}")

    def test_analyzers_lazy_import_does_not_load_unicorn(self):
        script = (
            "import sys\n"
            "import ablation.analyzers\n"
            "assert 'unicorn' not in sys.modules, 'unicorn was eagerly imported'\n"
        )
        proc = subprocess.run(
            [_python_exe(), "-c", script],
            cwd=REPO_ROOT,
            env=_clean_env(),
            capture_output=True,
            text=True,
            timeout=30,
        )
        self.assertEqual(proc.returncode, 0, f"stderr:\n{proc.stderr}\nstdout:\n{proc.stdout}")

    def test_unicorn_direct_arm64_and_x86_64_emulation(self):
        import unicorn
        from unicorn.arm64_const import UC_ARM64_REG_LR, UC_ARM64_REG_X0, UC_ARM64_REG_X1
        from unicorn.x86_const import (
            UC_X86_REG_RAX,
            UC_X86_REG_RDI,
            UC_X86_REG_RSI,
            UC_X86_REG_RSP,
        )

        # ARM64: add x0, x0, x1 ; ret
        code_addr = 0x100000
        halt_addr = 0x200000
        arm64_code = b"\x00\x00\x01\x8b\xc0\x03\x5f\xd6"
        uc_arm = unicorn.Uc(unicorn.UC_ARCH_ARM64, unicorn.UC_MODE_ARM)
        uc_arm.mem_map(code_addr, 0x1000, unicorn.UC_PROT_ALL)
        uc_arm.mem_map(halt_addr, 0x1000, unicorn.UC_PROT_ALL)
        uc_arm.mem_write(code_addr, arm64_code)
        uc_arm.reg_write(UC_ARM64_REG_X0, 42)
        uc_arm.reg_write(UC_ARM64_REG_X1, 8)
        uc_arm.reg_write(UC_ARM64_REG_LR, halt_addr)
        uc_arm.emu_start(code_addr, halt_addr, count=10)
        self.assertEqual(uc_arm.reg_read(UC_ARM64_REG_X0), 50)

        # x86_64: mov rax, rdi ; add rax, rsi ; ret
        x86_code = b"\x48\x89\xf8\x48\x01\xf0\xc3"
        stack_addr = 0x300000
        uc_x86 = unicorn.Uc(unicorn.UC_ARCH_X86, unicorn.UC_MODE_64)
        uc_x86.mem_map(code_addr, 0x1000, unicorn.UC_PROT_ALL)
        uc_x86.mem_map(halt_addr, 0x1000, unicorn.UC_PROT_ALL)
        uc_x86.mem_map(stack_addr, 0x1000, unicorn.UC_PROT_ALL)
        uc_x86.mem_write(code_addr, x86_code)
        rsp = stack_addr + 0x800
        uc_x86.mem_write(rsp, struct.pack("<Q", halt_addr))
        uc_x86.reg_write(UC_X86_REG_RSP, rsp)
        uc_x86.reg_write(UC_X86_REG_RDI, 19)
        uc_x86.reg_write(UC_X86_REG_RSI, 23)
        uc_x86.emu_start(code_addr, halt_addr, count=10)
        self.assertEqual(uc_x86.reg_read(UC_X86_REG_RAX), 42)

    def test_dynamic_sandbox_arm64_and_x86_64_leaf_execution(self):
        from ablation.analyzers.dynamic_sandbox import DynamicSandbox, LeafFunctionChecker

        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)

            # ARM64 leaf ELF64: add x0, x0, x1 ; ret
            arm_elf, arm_entry = _build_minimal_elf64(183, b"\x00\x00\x01\x8b\xc0\x03\x5f\xd6")
            arm_path = tmp_dir / "leaf_arm64.elf"
            arm_path.write_bytes(arm_elf)
            arm_sb = DynamicSandbox.from_path(str(arm_path), arch="arm64")
            arm_sb._leaf_checker = LeafFunctionChecker.from_xref_graph(_ClearedLeafXref())
            arm_res = arm_sb.run_function(arm_entry, args={"x0": 0x100, "x1": 0x23})
            self.assertFalse(arm_res.aborted, arm_res.abort_reason)
            self.assertEqual(arm_res.return_value, 0x123)

            # x86_64 leaf ELF64: mov rax, rdi ; add rax, rsi ; ret
            x86_elf, x86_entry = _build_minimal_elf64(62, b"\x48\x89\xf8\x48\x01\xf0\xc3")
            x86_path = tmp_dir / "leaf_x86_64.elf"
            x86_path.write_bytes(x86_elf)
            x86_sb = DynamicSandbox.from_path(str(x86_path), arch="x86_64")
            x86_sb._leaf_checker = LeafFunctionChecker.from_xref_graph(_ClearedLeafXref())
            x86_res = x86_sb.run_function(x86_entry, args={"rdi": 0x200, "rsi": 0x55})
            self.assertFalse(x86_res.aborted, x86_res.abort_reason)
            self.assertEqual(x86_res.return_value, 0x255)

    def test_pyc_bytecode_scanner_xdis_current_python(self):
        from ablation.analyzers.pyc_bytecode_scanner import PycBytecodeScanner

        expected_ver = f"{sys.version_info.major}.{sys.version_info.minor}"
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            danger_py = tmp_dir / "sample_danger.py"
            danger_py.write_text(
                "import os\n\n"
                "def benign_add(a, b):\n"
                "    return a + b\n\n"
                "def run_cmd(cmd):\n"
                "    return os.system(cmd)\n",
                encoding="utf-8",
            )
            danger_pyc = tmp_dir / "sample_danger.pyc"
            py_compile.compile(str(danger_py), cfile=str(danger_pyc), doraise=True)

            clean_py = tmp_dir / "sample_clean.py"
            clean_py.write_text(
                "def square(x):\n"
                "    return x * x\n",
                encoding="utf-8",
            )
            clean_pyc = tmp_dir / "sample_clean.pyc"
            py_compile.compile(str(clean_py), cfile=str(clean_pyc), doraise=True)

            scanner = PycBytecodeScanner()
            danger_res = scanner.scan_file(str(danger_pyc))
            self.assertIsNone(danger_res.error, danger_res.error)
            self.assertEqual(danger_res.python_version, expected_ver)
            self.assertIn("os", danger_res.co_names)
            self.assertIn("system", danger_res.co_names)
            self.assertIn("system", danger_res.danger_hits)
            self.assertTrue(danger_res.os_module_present)
            self.assertEqual(danger_res.confidence, "HIGH")

            clean_res = scanner.scan_file(str(clean_pyc))
            self.assertIsNone(clean_res.error, clean_res.error)
            self.assertEqual(clean_res.python_version, expected_ver)
            self.assertTrue(clean_res.is_clean)

    def test_bv41_decoder_and_lz4_frame_roundtrip(self):
        import lz4.block
        import lz4.frame
        from ablation.core.bv41_decoder import decode_bv41, probe_bv41

        payload1 = b"ABLA7ION-BV41-TEST-" * 64
        payload2 = b"PASSTHROUGH-CHUNK"
        comp1 = lz4.block.compress(payload1, store_size=False)
        stream = (
            b"bv41"
            + struct.pack("<II", len(payload1), len(comp1))
            + comp1
            + b"bv4-"
            + struct.pack("<II", len(payload2), len(payload2))
            + payload2
            + b"bv4$"
        )

        meta = probe_bv41(stream)
        self.assertEqual(meta["chunk_count"], 2)
        self.assertEqual(meta["total_uncompressed_bytes"], len(payload1) + len(payload2))

        decoded = decode_bv41(stream)
        self.assertEqual(decoded, payload1 + payload2)

        framed = lz4.frame.compress(payload1)
        self.assertEqual(lz4.frame.decompress(framed), payload1)

    def test_doctor_json_reports_unicorn_xdis_lz4_available(self):
        proc = subprocess.run(
            _ablation_cmd("doctor", "--json", "--no-color"),
            cwd=REPO_ROOT,
            env=_clean_env(),
            capture_output=True,
            text=True,
            timeout=45,
        )
        self.assertEqual(proc.returncode, 0, f"stderr:\n{proc.stderr}\nstdout:\n{proc.stdout}")
        self.assertIsNone(ANSI_ESCAPE_RE.search(proc.stdout))
        report = json.loads(proc.stdout)
        optional = {entry["name"]: entry for entry in report["optional_deps"]}
        for pkg in ("unicorn", "xdis", "lz4"):
            self.assertIn(pkg, optional)
            self.assertTrue(optional[pkg]["available"], f"{pkg} not available in doctor report: {optional[pkg]}")
            self.assertTrue(optional[pkg]["version"], f"{pkg} missing version in doctor report: {optional[pkg]}")


class Gap5NoColorCliTests(unittest.TestCase):
    def test_cli_no_color_before_and_after_subcommands(self):
        cases = [
            ["verify-protocol", "--no-color", "--demo"],
            ["--no-color", "verify-protocol", "--demo"],
            ["verify-protocol", "--no-color"],
            ["android", "--no-color", "--help"],
            ["--no-color", "android", "--help"],
            ["android", "inventory", "--no-color", "--help"],
            ["android", "manifest", "--no-color", "--help"],
            ["android", "hardening", "--no-color", "--help"],
            ["android", "jni", "--no-color", "--help"],
            ["android", "trace", "--no-color", "--help"],
            ["doctor", "--no-color"],
            ["--no-color", "doctor"],
            ["zoe-re", "--no-color", "--help"],
            ["junos", "--no-color", "--help"],
            ["crypto", "--no-color", "--help"],
            ["analyze", "--no-color", "--help"],
            ["dynix", "--no-color", "--help"],
            ["flexos", "--no-color", "--help"],
            ["hpux", "--no-color", "--help"],
        ]

        env = _clean_env()
        for argv in cases:
            with self.subTest(argv=argv):
                proc = subprocess.run(
                    _ablation_cmd(*argv),
                    cwd=REPO_ROOT,
                    env=env,
                    capture_output=True,
                    text=True,
                    timeout=45,
                )
                self.assertEqual(
                    proc.returncode,
                    0,
                    f"Command failed for {argv} (rc={proc.returncode}):\nSTDERR:\n{proc.stderr}\nSTDOUT:\n{proc.stdout}",
                )
                combined = proc.stdout + "\n" + proc.stderr
                self.assertNotIn("unrecognized arguments", combined, f"CLI rejected args for {argv}:\n{combined}")
                self.assertIsNone(
                    ANSI_ESCAPE_RE.search(proc.stdout),
                    f"ANSI escape found in stdout for {argv}: {proc.stdout!r}",
                )
                self.assertIsNone(
                    ANSI_ESCAPE_RE.search(proc.stderr),
                    f"ANSI escape found in stderr for {argv}: {proc.stderr!r}",
                )

    def test_module_invocation_no_color_matches_entrypoint(self):
        proc = subprocess.run(
            [_python_exe(), "-m", "ablation.cli", "verify-protocol", "--no-color", "--demo"],
            cwd=REPO_ROOT,
            env=_clean_env(),
            capture_output=True,
            text=True,
            timeout=45,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIsNone(ANSI_ESCAPE_RE.search(proc.stdout + proc.stderr))

    def test_inprocess_cli_main_suppresses_render_colors_and_restores_state(self):
        import ablation.cli as cli
        import ablation.core.render as render

        orig_no_color = os.environ.pop("NO_COLOR", None)
        orig_a11y = os.environ.pop("ABLATION_ACCESSIBLE", None)
        orig_term = os.environ.get("TERM")
        os.environ["TERM"] = "xterm-256color"

        fake_stdout = _TtyStringIO()
        observed_during_call: dict[str, object] = {}
        orig_verify = cli.cmd_verify_protocol

        def spy_verify(args):
            observed_during_call["no_color_env"] = os.environ.get("NO_COLOR")
            observed_during_call["render_mode"] = render.MODE
            observed_during_call["render_reset"] = render.RESET
            observed_during_call["render_green"] = render.GREEN
            return orig_verify(args)

        try:
            with contextlib.redirect_stdout(fake_stdout):
                render.refresh_mode()
                pre_mode = render.MODE
                pre_reset = render.RESET
                self.assertNotEqual(pre_mode, "plain")
                self.assertEqual(pre_reset, "\033[0m")

                with (
                    mock.patch.object(cli, "cmd_verify_protocol", side_effect=spy_verify),
                    mock.patch.object(sys, "argv", ["ablation", "verify-protocol", "--no-color", "--demo"]),
                ):
                    cli.main()

                self.assertEqual(observed_during_call.get("no_color_env"), "1")
                self.assertEqual(observed_during_call.get("render_mode"), "plain")
                self.assertEqual(observed_during_call.get("render_reset"), "")
                self.assertEqual(observed_during_call.get("render_green"), "")
                self.assertNotIn("NO_COLOR", os.environ)
                self.assertEqual(render.MODE, pre_mode)
                self.assertEqual(render.RESET, pre_reset)
                self.assertIsNone(ANSI_ESCAPE_RE.search(fake_stdout.getvalue()))
        finally:
            if orig_no_color is None:
                os.environ.pop("NO_COLOR", None)
            else:
                os.environ["NO_COLOR"] = orig_no_color
            if orig_a11y is None:
                os.environ.pop("ABLATION_ACCESSIBLE", None)
            else:
                os.environ["ABLATION_ACCESSIBLE"] = orig_a11y
            if orig_term is None:
                os.environ.pop("TERM", None)
            else:
                os.environ["TERM"] = orig_term
            render.refresh_mode()


class ConstitutionalAndHygieneTests(unittest.TestCase):
    def test_constitutional_flags_intact_in_router(self):
        from ablation.zoe_stem.router import constitutional_flags

        expected = {
            "advisory_only": True,
            "clinical_action_authorized": False,
            "cure_claim": False,
            "wet_lab_validation_required": True,
            "l5_agi_qualified": False,
            "zoe_clone_claimed": False,
            "sentience_claimed": False,
        }
        flags = constitutional_flags(cloud_tokens_used=0)
        for key, val in expected.items():
            self.assertIn(key, flags)
            self.assertEqual(flags[key], val)

        router_src = (REPO_ROOT / "ablation" / "zoe_stem" / "router.py").read_text(encoding="utf-8")
        for key, val in expected.items():
            self.assertIn(f'"{key}": {val}', router_src)

    def test_zero_su_dash_s_in_ablation_package(self):
        ablation_dir = REPO_ROOT / "ablation"
        hits: list[str] = []
        for py_file in sorted(ablation_dir.rglob("*.py")):
            text = py_file.read_text(encoding="utf-8", errors="replace")
            if "su -s" in text:
                hits.append(str(py_file.relative_to(REPO_ROOT)))
        self.assertEqual(hits, [], f"Found forbidden 'su -s' in: {hits}")


if __name__ == "__main__":
    unittest.main()
