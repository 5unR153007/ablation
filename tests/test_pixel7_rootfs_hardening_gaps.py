"""Regression tests for empirical Pixel 7 Android 16 AVF Debian 13 rootfs & hardening gaps.

Uses Python stdlib unittest only (zero pytest dependency; compatible with both
`python -m unittest` and `pytest`).

Covers:
  1. Standard locked /etc/shadow markers (`!*`, `*!`, `NP`, `*LK*`, locked crypt hashes)
     do not trigger MEDIUM `Unusual shadow hash`, while empty passwords remain HIGH
     and truly unusual hashes remain MEDIUM.
  2. Merged-/usr (`/lib -> usr/lib`) systemd autostart deduplication emits zero
     duplicate `Autostart:` findings while preserving distinct units and archive behavior.
  3. `audit_hardening_target()` gracefully returns a structured `non_binary` report
     for Python/shell scripts and other non-ELF/non-ZIP files instead of raising
     `zipfile.BadZipFile`, while preserving ELF and APK/XAPK auditing.
"""

from __future__ import annotations

import io
import os
import struct
import tarfile
import tempfile
import unittest
import zipfile
from pathlib import Path

from ablation.analyzers.android_audit import audit_hardening_target
from ablation.analyzers.embedded_rootfs_scanner import EmbeddedRootfsScanner


def _make_minimal_arm64_pie_elf(code: bytes) -> bytes:
    """Build a minimal valid ARM64 PIE ELF binary with a .text section."""
    text_va = 0x400
    shstr_va = 0x500
    shoff = 0x600
    total_size = shoff + 3 * 64

    buf = bytearray(total_size)
    buf[text_va:text_va + len(code)] = code

    shstr = b"\x00.text\x00.shstrtab\x00"
    buf[shstr_va:shstr_va + len(shstr)] = shstr

    e_ident = b"\x7fELF\x02\x01\x01" + b"\x00" * 9
    struct.pack_into(
        "<16sHHIQQQIHHHHHH",
        buf,
        0,
        e_ident,
        3,          # ET_DYN (PIE)
        183,        # EM_AARCH64
        1,          # EV_CURRENT
        text_va,    # e_entry
        64,         # e_phoff
        shoff,      # e_shoff
        0,          # e_flags
        64,         # e_ehsize
        56,         # e_phentsize
        1,          # e_phnum
        64,         # e_shentsize
        3,          # e_shnum
        2,          # e_shstrndx
    )
    # Single PT_LOAD segment aligned to 16 KiB
    struct.pack_into("<IIQQQQQQ", buf, 64, 1, 5, 0, 0, 0, total_size, total_size, 0x4000)
    shdrs = [
        (0, 0, 0, 0, 0, 0, 0, 0, 0, 0),
        (1, 1, 6, text_va, text_va, len(code), 0, 0, 4, 0),
        (7, 3, 0, 0, shstr_va, len(shstr), 0, 0, 1, 0),
    ]
    for idx, sh in enumerate(shdrs):
        struct.pack_into("<IIQQQQIIQQ", buf, shoff + idx * 64, *sh)
    return bytes(buf)


class TestPixel7RootfsHardeningGaps(unittest.TestCase):
    """Regression suite for Debian 13 locked shadows, merged-/usr wants, and non-binary hardening."""

    # ── Gap 1: Debian 13 locked shadow markers ───────────────────────────────

    def test_debian13_locked_shadow_markers_no_false_positives(self) -> None:
        """Standard locked markers (!*, *!, NP, *LK*, locked crypt hashes) emit 0 findings."""
        with tempfile.TemporaryDirectory() as td:
            tmp_path = Path(td)
            etc = tmp_path / "etc"
            etc.mkdir()
            (etc / "shadow").write_text(
                "root:*:20000:0:99999:7:::\n"
                "daemon:!:20000:0:99999:7:::\n"
                "bin:!!:20000:0:99999:7:::\n"
                "systemd-network:!*:20000:0:99999:7:::\n"
                "systemd-timesync:!*:20000:0:99999:7:::\n"
                "messagebus:!*:20000:0:99999:7:::\n"
                "systemd-resolve:!*:20000:0:99999:7:::\n"
                "polkitd:!*:20000:0:99999:7:::\n"
                "altlocked:*!:20000:0:99999:7:::\n"
                "solaris_np:NP:20000:0:99999:7:::\n"
                "solaris_lk:*LK*:20000:0:99999:7:::\n"
                "ext_auth:x:20000:0:99999:7:::\n"
                "locked_sha512:!$6$saltsalt$hashedpassword123456:20000:0:99999:7:::\n"
                "locked_yescrypt:!$y$j9T$saltsalt$hashedvalue123456:20000:0:99999:7:::\n"
                "dbl_locked_sha512:!!$6$saltsalt$hashedpassword123456:20000:0:99999:7:::\n"
                "active_user:$6$saltsalt$hashedpassword123456:20000:0:99999:7:::\n"
            )

            findings = EmbeddedRootfsScanner.from_dir(str(tmp_path)).scan()
            unusual = [f for f in findings if "Unusual shadow hash" in f.title]
            empty = [f for f in findings if "Empty password" in f.title]
            self.assertEqual(unusual, [], f"Unexpected unusual shadow hash findings: {unusual}")
            self.assertEqual(empty, [], f"Unexpected empty password findings: {empty}")

    def test_shadow_empty_password_high_and_unusual_hash_medium(self) -> None:
        """Empty password stays HIGH and genuinely unusual hashes stay MEDIUM."""
        with tempfile.TemporaryDirectory() as td:
            tmp_path = Path(td)
            etc = tmp_path / "etc"
            etc.mkdir()
            (etc / "shadow").write_text(
                "emptyacct::20000:0:99999:7:::\n"
                "zeroacct:0:20000:0:99999:7:::\n"
                "plainacct:plaintext:20000:0:99999:7:::\n"
                "shortacct:$6$short:20000:0:99999:7:::\n"
                "lockedbad:!notacrypt1234567:20000:0:99999:7:::\n"
                "lockedshort:!$6$short:20000:0:99999:7:::\n"
                "deslegacy:ab12cd34ef56g:20000:0:99999:7:::\n"
            )

            findings = EmbeddedRootfsScanner.from_dir(str(tmp_path)).scan()
            high_titles = {f.title for f in findings if f.severity == "HIGH"}
            med_titles = {f.title for f in findings if f.severity == "MEDIUM"}

            self.assertEqual(
                high_titles,
                {
                    'Empty password for user "emptyacct"',
                    'Empty password for user "zeroacct"',
                },
            )
            self.assertEqual(
                med_titles,
                {
                    'Unusual shadow hash for user "plainacct"',
                    'Unusual shadow hash for user "shortacct"',
                    'Unusual shadow hash for user "lockedbad"',
                    'Unusual shadow hash for user "lockedshort"',
                    'Unusual shadow hash for user "deslegacy"',
                },
            )

    # ── Gap 2: Merged-/usr systemd autostart deduplication ───────────────────

    def test_merged_usr_systemd_autostart_deduplication(self) -> None:
        """Debian 13 merged-/usr (/lib -> usr/lib) emits zero duplicate Autostart findings."""
        with tempfile.TemporaryDirectory() as td:
            tmp_path = Path(td)
            usr_sys = tmp_path / "usr/lib/systemd/system"
            usr_wants = usr_sys / "multi-user.target.wants"
            usr_wants.mkdir(parents=True)
            for unit in ("dbus.service", "getty.target", "systemd-logind.service"):
                (usr_sys / unit).write_text("[Unit]\nDescription=Test\n")
                os.symlink(f"../{unit}", usr_wants / unit)

            # Debian 13 merged-/usr symlink: /lib -> usr/lib
            os.symlink("usr/lib", tmp_path / "lib")

            # Also add /etc wants with one unique unit AND one link targeting dbus.service via /lib
            etc_sys = tmp_path / "etc/systemd/system"
            etc_wants = etc_sys / "multi-user.target.wants"
            etc_wants.mkdir(parents=True)
            (etc_sys / "aza-terminal.service").write_text("[Unit]\nDescription=AZA\n")
            os.symlink("/etc/systemd/system/aza-terminal.service", etc_wants / "aza-terminal.service")
            os.symlink("/lib/systemd/system/dbus.service", etc_wants / "dbus.service")

            findings = EmbeddedRootfsScanner.from_dir(str(tmp_path)).scan()
            autostarts = [f for f in findings if f.title.startswith("Autostart:")]
            autostart_titles = [f.title for f in autostarts]

            self.assertEqual(
                len(autostart_titles),
                len(set(autostart_titles)),
                f"Duplicate Autostart findings detected: {autostart_titles}",
            )
            self.assertEqual(
                set(autostart_titles),
                {
                    "Autostart: aza-terminal.service",
                    "Autostart: dbus.service",
                    "Autostart: getty.target",
                    "Autostart: systemd-logind.service",
                },
            )

    def test_unmerged_usr_and_tar_archive_autostart_accuracy(self) -> None:
        """Distinct /usr/lib and /lib units are preserved; tar archives deduplicate identical targets."""
        with tempfile.TemporaryDirectory() as td:
            tmp_path = Path(td)

            # 1. Unmerged directory layout: /usr/lib and /lib are distinct real directories
            unmerged = tmp_path / "unmerged"
            (unmerged / "usr/lib/systemd/system/multi-user.target.wants").mkdir(parents=True)
            (unmerged / "lib/systemd/system/multi-user.target.wants").mkdir(parents=True)
            (unmerged / "usr/lib/systemd/system/alpha.service").write_text("[Unit]\n")
            (unmerged / "lib/systemd/system/beta.service").write_text("[Unit]\n")
            os.symlink(
                "../alpha.service",
                unmerged / "usr/lib/systemd/system/multi-user.target.wants/alpha.service",
            )
            os.symlink(
                "../beta.service",
                unmerged / "lib/systemd/system/multi-user.target.wants/beta.service",
            )

            dir_findings = EmbeddedRootfsScanner.from_dir(str(unmerged)).scan()
            dir_titles = sorted(f.title for f in dir_findings if f.title.startswith("Autostart:"))
            self.assertEqual(dir_titles, ["Autostart: alpha.service", "Autostart: beta.service"])

            # 2. Tar archive: duplicate symlink targets across /etc and /usr/lib deduplicate cleanly
            tar_path = tmp_path / "rootfs.tar"
            with tarfile.open(tar_path, "w") as tf:
                def _sym(name: str, target: str) -> None:
                    ti = tarfile.TarInfo(name=name)
                    ti.type = tarfile.SYMTYPE
                    ti.linkname = target
                    ti.mode = 0o777
                    tf.addfile(ti)

                def _file(name: str, content: bytes) -> None:
                    ti = tarfile.TarInfo(name=name)
                    ti.size = len(content)
                    ti.mode = 0o644
                    tf.addfile(ti, io.BytesIO(content))

                _file("etc/hostname", b"tar-test\n")
                _sym(
                    "etc/systemd/system/multi-user.target.wants/tcf-agent.service",
                    "/usr/lib/systemd/system/tcf-agent.service",
                )
                _sym(
                    "usr/lib/systemd/system/multi-user.target.wants/tcf-agent.service",
                    "../tcf-agent.service",
                )
                _sym(
                    "usr/lib/systemd/system/multi-user.target.wants/sshd.service",
                    "../sshd.service",
                )

            tar_findings = EmbeddedRootfsScanner.from_tar(str(tar_path)).scan()
            tar_autostarts = [f for f in tar_findings if f.title.startswith("Autostart:")]
            self.assertEqual(len(tar_autostarts), 2)
            self.assertTrue(
                any(f.severity == "HIGH" and "tcf-agent.service" in f.title for f in tar_autostarts)
            )
            self.assertTrue(
                any(f.severity == "INFO" and "sshd.service" in f.title for f in tar_autostarts)
            )

    # ── Gap 3: Graceful non-ELF / non-ZIP handling in audit_hardening_target ──

    def test_audit_hardening_target_graceful_non_binary(self) -> None:
        """Non-ELF, non-ZIP targets return structured non_binary dict without raising BadZipFile."""
        cases = (
            ("restore-backup", b"#!/usr/bin/env python3\nprint('ok')\n"),
            ("nextos.sh", b"#!/bin/sh\necho hello\n"),
            ("empty.txt", b""),
            ("notes.md", b"# plain markdown text\n"),
        )
        with tempfile.TemporaryDirectory() as td:
            tmp_path = Path(td)
            for filename, payload in cases:
                with self.subTest(filename=filename):
                    target = tmp_path / filename
                    target.write_bytes(payload)
                    report = audit_hardening_target(target)
                    self.assertEqual(
                        report,
                        {
                            "path": str(target),
                            "target_kind": "non_binary",
                            "library_count": 0,
                            "libraries": [],
                            "note": "Target is neither an ELF binary nor a ZIP-based APK/XAPK package",
                        },
                    )

    def test_audit_hardening_target_missing_file_raises(self) -> None:
        """Non-existent targets still raise FileNotFoundError."""
        with tempfile.TemporaryDirectory() as td:
            with self.assertRaises(FileNotFoundError):
                audit_hardening_target(Path(td) / "does_not_exist")

    def test_audit_hardening_target_elf_and_apk_intact(self) -> None:
        """Real ELF binaries and ZIP-based APKs continue to be audited accurately."""
        # paciasp (0xD503233F), bti c (0xD503245F), ret (0xD65F03C0)
        code = struct.pack("<3I", 0xD503233F, 0xD503245F, 0xD65F03C0)
        elf_bytes = _make_minimal_arm64_pie_elf(code)

        with tempfile.TemporaryDirectory() as td:
            tmp_path = Path(td)

            elf_path = tmp_path / "sample_tool"
            elf_path.write_bytes(elf_bytes)
            elf_report = audit_hardening_target(elf_path)
            self.assertEqual(elf_report["target_kind"], "elf")
            self.assertEqual(len(elf_report["libraries"]), 1)
            self.assertEqual(elf_report["libraries"][0]["arch"], "arm64")
            self.assertEqual(elf_report["libraries"][0]["pac_insns"], 1)
            self.assertEqual(elf_report["libraries"][0]["bti_insns"], 1)
            self.assertTrue(elf_report["libraries"][0]["pie"])
            self.assertTrue(elf_report["libraries"][0]["page_16kb_ready"])

            apk_path = tmp_path / "sample.apk"
            with zipfile.ZipFile(apk_path, "w") as zf:
                zf.writestr("AndroidManifest.xml", b"dummy")
                zf.writestr("lib/arm64-v8a/libsample.so", elf_bytes)

            apk_report = audit_hardening_target(apk_path)
            self.assertEqual(apk_report["target_kind"], "apk")
            self.assertEqual(apk_report["library_count"], 1)
            self.assertEqual(apk_report["libraries"][0]["abi"], "arm64-v8a")
            self.assertEqual(apk_report["libraries"][0]["pac_insns"], 1)
            self.assertEqual(apk_report["libraries"][0]["bti_insns"], 1)


if __name__ == "__main__":
    unittest.main()
