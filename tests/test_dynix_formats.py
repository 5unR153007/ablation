"""Unit, security, CLI, and IBM-RE corpus tests for pure-stdlib ablation.dynix."""
from __future__ import annotations

import ast
import hashlib
import io
import json
import os
from pathlib import Path
import stat
import struct
import subprocess
import sys
import tarfile
import tempfile
import unittest

from ablation.dynix import (
    CpioError,
    DynixCoffError,
    I386_SEQUENT_MAGIC,
    I386_SYSV_MAGIC,
    LzwError,
    SHMAGIC,
    STYP_BSS,
    STYP_DATA,
    STYP_INFO,
    STYP_LIB,
    STYP_TEXT,
    ZMAGIC,
    decompress_z,
    decompress_z_file,
    extract_cpio,
    is_cpio,
    is_i386_coff,
    is_unix_compress,
    parse_cpio,
    parse_i386_coff,
    parse_z_header,
)
from ablation.dynix.cli import main as dynix_cli_main

ROOT = Path(__file__).resolve().parents[1]
DYNIX_DIR = Path("/media/cowboy/research/IBM-RE/Dynix-ptx")


def _encode_unix_z(
    payload: bytes,
    *,
    max_bits: int = 12,
    block_mode: bool = True,
    force_clear_after: int | None = None,
) -> bytes:
    """Minimal Unix compress(1) / ncompress LZW encoder for synthetic tests."""
    assert 9 <= max_bits <= 16
    flags = (0x80 if block_mode else 0) | max_bits
    out = bytearray([0x1F, 0x9D, flags])
    if not payload:
        return bytes(out)

    clear_code = 256
    first_code = 257 if block_mode else 256
    n_bits = 9
    maxcode = (1 << n_bits) - 1
    maxmaxcode = 1 << max_bits
    free_ent = first_code
    table: dict[tuple[int, int], int] = {}

    bit_buf = 0
    bit_cnt = 0
    group = bytearray()

    def flush_group(pad_to_nbits: bool = False) -> None:
        nonlocal bit_buf, bit_cnt
        if bit_cnt > 0:
            group.append(bit_buf & 0xFF)
            bit_buf >>= 8
            bit_cnt = 0
        if group:
            if pad_to_nbits and len(group) < n_bits:
                group.extend(b"\x00" * (n_bits - len(group)))
            out.extend(group)
            group.clear()

    def write_code(code: int, cur_free: int, do_clear: bool = False) -> None:
        nonlocal bit_buf, bit_cnt, n_bits, maxcode
        bit_buf |= code << bit_cnt
        bit_cnt += n_bits
        while bit_cnt >= 8:
            group.append(bit_buf & 0xFF)
            bit_buf >>= 8
            bit_cnt -= 8
        if len(group) >= n_bits:
            out.extend(group[:n_bits])
            del group[:n_bits]
        if do_clear:
            flush_group(pad_to_nbits=True)
            n_bits = 9
            maxcode = (1 << n_bits) - 1
        elif cur_free > maxcode:
            flush_group(pad_to_nbits=True)
            n_bits += 1
            maxcode = maxmaxcode if n_bits == max_bits else (1 << n_bits) - 1

    ent = payload[0]
    emitted = 0
    for b in payload[1:]:
        key = (ent, b)
        if key in table:
            ent = table[key]
        else:
            write_code(ent, free_ent)
            emitted += 1
            if free_ent < maxmaxcode:
                table[key] = free_ent
                free_ent += 1
            ent = b
            if block_mode and force_clear_after is not None and emitted >= force_clear_after:
                write_code(clear_code, free_ent, do_clear=True)
                table.clear()
                free_ent = first_code
                emitted = 0

    write_code(ent, free_ent)
    flush_group()
    return bytes(out)


def _pack_cpio_bin(entries: list[tuple[str, int, bytes]], *, endian: str = "<", include_trailer: bool = True) -> bytes:
    buf = bytearray()
    all_items = list(entries)
    if include_trailer:
        all_items.append(("TRAILER!!!", 0, b""))
    for idx, (name, mode, data) in enumerate(all_items):
        name_b = name.encode("ascii") + b"\x00"
        nsz = len(name_b)
        fsz = len(data)
        buf.extend(
            struct.pack(
                f"{endian}13H",
                0o70707,
                1,
                idx + 1,
                mode,
                0,
                0,
                1,
                0,
                0,
                1000 + idx,
                nsz,
                (fsz >> 16) & 0xFFFF,
                fsz & 0xFFFF,
            )
        )
        buf.extend(name_b)
        if nsz & 1:
            buf.append(0)
        buf.extend(data)
        if fsz & 1:
            buf.append(0)
    return bytes(buf)


def _pack_cpio_odc(entries: list[tuple[str, int, bytes]], *, include_trailer: bool = True) -> bytes:
    buf = bytearray()
    all_items = list(entries)
    if include_trailer:
        all_items.append(("TRAILER!!!", 0, b""))
    for idx, (name, mode, data) in enumerate(all_items):
        name_b = name.encode("ascii") + b"\x00"
        hdr = (
            f"070707"
            f"{1:06o}{idx + 1:06o}{mode:06o}{0:06o}{0:06o}{1:06o}{0:06o}"
            f"{1000 + idx:011o}{len(name_b):06o}{len(data):011o}"
        ).encode("ascii")
        buf.extend(hdr)
        buf.extend(name_b)
        buf.extend(data)
    return bytes(buf)


def _pack_cpio_newc(
    entries: list[tuple[str, int, bytes]],
    *,
    magic: bytes = b"070701",
    include_trailer: bool = True,
) -> bytes:
    buf = bytearray()
    all_items = list(entries)
    if include_trailer:
        all_items.append(("TRAILER!!!", 0, b""))
    for idx, (name, mode, data) in enumerate(all_items):
        name_b = name.encode("ascii") + b"\x00"
        hdr = (
            magic
            + f"{idx + 1:08x}{mode:08x}{0:08x}{0:08x}{1:08x}{1000 + idx:08x}"
            f"{len(data):08x}{0:08x}{1:08x}{0:08x}{0:08x}{len(name_b):08x}{0:08x}".encode("ascii")
        )
        buf.extend(hdr)
        buf.extend(name_b)
        while len(buf) % 4:
            buf.append(0)
        buf.extend(data)
        while len(buf) % 4:
            buf.append(0)
    return bytes(buf)


def _build_synthetic_coff(
    *,
    f_magic: int = I386_SEQUENT_MAGIC,
    aout_magic: int = ZMAGIC,
    include_long_section: bool = True,
) -> bytes:
    text_bytes = b"\x55\x89\xe5\xe8\x05\x00\x00\x00\x5d\xc3\x55\x89\xe5\x5d\xc3\x90"
    data_bytes = b"Sequent\x00DYNIX/ptx\x00"
    comment_bytes = b"@(#)crt0.s 1.7\x00$Header: test.c 1.2 $\x00"
    lib_path = b"/shlib/libc_s\x00\x00\x00"  # 16 bytes = 4 words
    lib_rec = struct.pack("<II", 2 + len(lib_path) // 4, 2) + lib_path

    sec_defs = [
        (b".text\x00\x00\x00", 0xD0, len(text_bytes), STYP_TEXT, text_bytes, True),
        (b".data\x00\x00\x00", 0x1000, len(data_bytes), STYP_DATA, data_bytes, False),
        (b".bss\x00\x00\x00\x00", 0x2000, 0x100, STYP_BSS, b"", False),
        (b".comment", 0, len(comment_bytes), STYP_INFO, comment_bytes, False),
        (b".lib\x00\x00\x00\x00", 0, len(lib_rec), STYP_LIB, lib_rec, False),
    ]

    # String table: 4-byte length + strings
    strtab_body = bytearray()
    long_sec_off = 4 + len(strtab_body)
    strtab_body.extend(b".long_custom_sec\x00")
    long_sym_off = 4 + len(strtab_body)
    strtab_body.extend(b"very_long_sequent_symbol\x00")
    strtab = struct.pack("<I", 4 + len(strtab_body)) + bytes(strtab_body)

    if include_long_section:
        sec_defs.append(
            (f"/{long_sec_off}".encode("ascii").ljust(8, b"\x00"), 0x3000, 4, STYP_DATA, b"\x01\x02\x03\x04", False)
        )

    nscns = len(sec_defs)
    opthdr_sz = 28
    header_total = 20 + opthdr_sz + nscns * 40

    # Place section contents sequentially after header_total
    cursor = header_total
    scnptrs: list[int] = []
    for _name, _va, _sz, flags, sec_raw, _has_rel in sec_defs:
        if (flags & STYP_BSS) or not sec_raw:
            scnptrs.append(0)
        else:
            scnptrs.append(cursor)
            cursor += len(sec_raw)

    relptr = cursor
    reloc_bytes = struct.pack("<IIH", 0xD4, 0, 20)
    cursor += len(reloc_bytes)

    symptr = cursor
    # Symbol 0: short name + 1 AUXENT
    sym0 = struct.pack("<8sIhHBB", b"main\x00\x00\x00\x00", 0xD0, 1, 0x20, 2, 1)
    aux0 = b"\x00" * 18
    # Symbol 2: long name in string table, 0 AUXENT
    sym2 = struct.pack("<IIIhHBB", 0, long_sym_off, 0x100, 1, 0x20, 2, 0)
    symtab_bytes = sym0 + aux0 + sym2
    nsyms = 3

    out = bytearray(cursor + len(symtab_bytes) + len(strtab))
    struct.pack_into("<HHIIIHH", out, 0, f_magic, nscns, 893353474, symptr, nsyms, opthdr_sz, 0x010F)
    struct.pack_into(
        "<HHIIIIII",
        out,
        20,
        aout_magic,
        1,
        len(text_bytes),
        len(data_bytes),
        0x100,
        0xD0,
        0xD0,
        0x1000,
    )

    for idx, (sname, va, sz, _flags, sec_raw, has_rel) in enumerate(sec_defs):
        flags = _flags
        sptr = scnptrs[idx]
        rptr = relptr if has_rel else 0
        nrel = 1 if has_rel else 0
        struct.pack_into(
            "<8sIIIIIIHHI",
            out,
            20 + opthdr_sz + idx * 40,
            sname,
            va,
            va,
            sz,
            sptr,
            rptr,
            0,
            nrel,
            0,
            flags,
        )
        if sptr and sec_raw:
            out[sptr : sptr + len(sec_raw)] = sec_raw

    out[relptr : relptr + len(reloc_bytes)] = reloc_bytes
    out[symptr : symptr + len(symtab_bytes)] = symtab_bytes
    out[symptr + len(symtab_bytes) :] = strtab
    return bytes(out)


def _build_synthetic_sequent_elf() -> bytes:
    """Build minimal 32-bit LE ELF with PT_SEQUENT (10001) program header."""
    buf = bytearray(52 + 32)
    buf[0:16] = b"\x7fELF\x01\x01\x01" + b"\x00" * 9
    struct.pack_into("<HHIIIIIHHHHHH", buf, 16, 2, 3, 1, 0x08048000, 52, 0, 0, 52, 32, 1, 40, 0, 0)
    struct.pack_into("<IIIIIIII", buf, 52, 10001, 0, 0, 0, 0, 0, 0, 0)
    return bytes(buf)


class PureStdlibGuardTests(unittest.TestCase):
    def test_ablation_dynix_uses_only_python_stdlib(self):
        dynix_dir = ROOT / "ablation" / "dynix"
        stdlib_names = sys.stdlib_module_names
        banned = {"lief", "capstone", "unicorn", "yaml", "numpy"}
        for py_file in sorted(dynix_dir.glob("*.py")):
            text = py_file.read_text(encoding="utf-8")
            self.assertNotIn("\u2014", text, f"em dash found in {py_file}")
            tree = ast.parse(text, filename=str(py_file))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        top = alias.name.split(".")[0]
                        self.assertNotIn(top, banned, f"{py_file} imports {top}")
                        self.assertIn(top, stdlib_names, f"{py_file} imports non-stdlib {top}")
                elif isinstance(node, ast.ImportFrom):
                    if node.level > 0:
                        continue
                    assert node.module is not None
                    top = node.module.split(".")[0]
                    self.assertNotIn(top, banned, f"{py_file} imports {top}")
                    self.assertIn(top, stdlib_names, f"{py_file} imports non-stdlib {top}")


class UnixLzwTests(unittest.TestCase):
    def test_roundtrip_block_mode_clear_and_bit_width_growth(self):
        # Repetitive payload large enough to cross 9->10 bits and trigger CLEAR reset
        payload = (b"SEQUENT_DYNIX_PTX_LZW_TEST_BLOCK_" * 40) + bytes(range(256)) * 2
        compressed = _encode_unix_z(payload, max_bits=12, block_mode=True, force_clear_after=300)
        self.assertTrue(is_unix_compress(compressed))
        self.assertEqual(parse_z_header(compressed), (12, True))
        self.assertEqual(decompress_z(compressed), payload)

    def test_roundtrip_non_block_mode_and_kwkwk_case(self):
        # ABABABA... triggers code == free_ent (KwKwK)
        payload = b"ABABABABABABABABABABABAB" + b"X" * 200
        compressed = _encode_unix_z(payload, max_bits=16, block_mode=False)
        self.assertEqual(parse_z_header(compressed), (16, False))
        self.assertEqual(decompress_z(compressed), payload)

    def test_empty_header_only_and_validation_errors(self):
        self.assertEqual(decompress_z(b"\x1f\x9d\x90"), b"")
        self.assertFalse(is_unix_compress(b"\x1f\x8b\x08"))
        with self.assertRaises(LzwError):
            decompress_z(b"not-z-stream")
        with self.assertRaises(LzwError):
            decompress_z(b"\x1f\x9d\x88")  # max_bits=8 < 9
        with self.assertRaises(LzwError):
            decompress_z(b"\x1f\x9d\x91")  # max_bits=17 > 16
        with self.assertRaises(LzwError):
            decompress_z(b"\x1f\x9d\xb0")  # reserved bits 0x20 set
        # Corrupt code >= free_ent on initial code (0x0101 = 257 in 9 bits LE: 01 01)
        with self.assertRaises(LzwError):
            decompress_z(b"\x1f\x9d\x90\x01\x01")
        # Corrupt code > free_ent mid-stream
        good = bytearray(_encode_unix_z(b"HELLO_WORLD", max_bits=12))
        good[-1] ^= 0x7F
        good.extend(b"\xff\xff\x03")
        with self.assertRaises(LzwError):
            decompress_z(bytes(good))

    def test_max_output_and_file_max_input_bounds(self):
        payload = b"A" * 4096
        compressed = _encode_unix_z(payload, max_bits=12)
        with self.assertRaises(LzwError):
            decompress_z(compressed, max_output=512)
        with tempfile.TemporaryDirectory() as tmp:
            zpath = Path(tmp) / "test.Z"
            zpath.write_bytes(compressed)
            self.assertEqual(decompress_z_file(zpath), payload)
            with self.assertRaises(LzwError):
                decompress_z_file(zpath, max_input=10)

    def test_max_bits_9_full_table_does_not_raise_index_error(self):
        # 256 9-bit literals (288 bytes) fill dictionary to free_ent=512 (maxmaxcode),
        # followed by two 10-bit 512 codes. Must raise LzwError, never IndexError.
        bitbuf = 0
        bitcnt = 0
        stream = bytearray([0x1F, 0x9D, 0x89])
        for c in range(256):
            bitbuf |= c << bitcnt
            bitcnt += 9
            while bitcnt >= 8:
                stream.append(bitbuf & 0xFF)
                bitbuf >>= 8
                bitcnt -= 8
        for c in (512, 512):
            bitbuf |= c << bitcnt
            bitcnt += 10
            while bitcnt >= 8:
                stream.append(bitbuf & 0xFF)
                bitbuf >>= 8
                bitcnt -= 8
        if bitcnt:
            stream.append(bitbuf & 0xFF)
        with self.assertRaises(LzwError):
            decompress_z(bytes(stream))


class CpioTests(unittest.TestCase):
    def test_parse_all_four_cpio_variants(self):
        items = [
            ("dir", stat.S_IFDIR | 0o755, b""),
            ("dir/hello.txt", stat.S_IFREG | 0o644, b"hello dynix!\n"),
            ("dir/link", stat.S_IFLNK | 0o777, b"hello.txt"),
            ("dev/null", stat.S_IFCHR | 0o666, b""),
        ]
        builders = [
            ("bin_le", lambda: _pack_cpio_bin(items, endian="<")),
            ("bin_be", lambda: _pack_cpio_bin(items, endian=">")),
            ("odc", lambda: _pack_cpio_odc(items)),
            ("newc", lambda: _pack_cpio_newc(items, magic=b"070701")),
            ("crc", lambda: _pack_cpio_newc(items, magic=b"070702")),
        ]
        for variant, build in builders:
            raw = build()
            self.assertTrue(is_cpio(raw), variant)
            entries = parse_cpio(raw)
            self.assertEqual(len(entries), 4, variant)
            self.assertTrue(all(e.format_variant == variant for e in entries), variant)
            self.assertTrue(entries[0].is_dir)
            self.assertTrue(entries[1].is_regular)
            self.assertEqual(entries[1].data, b"hello dynix!\n")
            self.assertTrue(entries[2].is_symlink)
            self.assertEqual(entries[2].symlink_target, "hello.txt")
            self.assertTrue(entries[3].is_special)

    def test_extract_cpio_security_guards(self):
        # Safe extraction with root "" dir, contained symlink, and special node skipped
        safe_raw = _pack_cpio_bin(
            [
                ("", stat.S_IFDIR | 0o755, b""),
                ("sub", stat.S_IFDIR | 0o755, b""),
                ("sub/a.txt", stat.S_IFREG | 0o644, b"payload"),
                ("sub/link.txt", stat.S_IFLNK | 0o777, b"a.txt"),
                ("sub/fifo", stat.S_IFIFO | 0o600, b""),
            ]
        )
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp) / "out"
            extracted = extract_cpio(safe_raw, out_dir)
            self.assertEqual(extracted, ["sub/a.txt", "sub/link.txt"])
            self.assertEqual((out_dir / "sub" / "a.txt").read_bytes(), b"payload")
            self.assertTrue((out_dir / "sub" / "link.txt").is_symlink())
            self.assertFalse((out_dir / "sub" / "fifo").exists())

            # Overwrite guard
            with self.assertRaises(CpioError):
                extract_cpio(safe_raw, out_dir, overwrite=False)
            extract_cpio(safe_raw, out_dir, overwrite=True)

            # Symlink output_dir guard
            sym_out = Path(tmp) / "sym_out"
            os.symlink(out_dir, sym_out)
            with self.assertRaises(CpioError):
                extract_cpio(safe_raw, sym_out, overwrite=True)

            # Symlink parent traversal guard
            parent_sym_root = Path(tmp) / "parent_sym"
            parent_sym_root.mkdir()
            outside = Path(tmp) / "outside"
            outside.mkdir()
            os.symlink(outside, parent_sym_root / "sub")
            with self.assertRaises(CpioError):
                extract_cpio(safe_raw, parent_sym_root, overwrite=True)

        # Traversal and symlink-escape payloads
        for bad_items in (
            [("/etc/passwd", stat.S_IFREG | 0o644, b"x")],
            [("a/../../evil", stat.S_IFREG | 0o644, b"x")],
            [("escape_abs", stat.S_IFLNK | 0o777, b"/etc/passwd")],
            [("sub/escape_rel", stat.S_IFLNK | 0o777, b"../../outside")],
        ):
            bad_raw = _pack_cpio_newc(bad_items)
            with tempfile.TemporaryDirectory() as tmp:
                with self.assertRaises(CpioError):
                    extract_cpio(bad_raw, Path(tmp) / "dst")

        # Budget guards
        bomb_raw = _pack_cpio_newc([("big.bin", stat.S_IFREG | 0o644, b"B" * 2048)])
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(CpioError):
                extract_cpio(bomb_raw, Path(tmp) / "dst", max_output=1024)
            with self.assertRaises(CpioError):
                extract_cpio(safe_raw, Path(tmp) / "dst2", max_files=1)

        # Unterminated CPIO rejected
        no_trailer = _pack_cpio_newc([("a.txt", stat.S_IFREG | 0o644, b"hi")], include_trailer=False)
        with self.assertRaises(CpioError):
            parse_cpio(no_trailer)

    def test_extract_cpio_rejects_symlink_ancestor_in_output_dir(self):
        safe_raw = _pack_cpio_bin([("a.txt", stat.S_IFREG | 0o644, b"payload")])
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            real_dir = base / "real_dir"
            real_dir.mkdir()
            sym_dir = base / "sym_dir"
            os.symlink(real_dir, sym_dir)
            with self.assertRaises(CpioError):
                extract_cpio(safe_raw, sym_dir / "nested_sub")
            self.assertFalse((real_dir / "nested_sub").exists())


class CoffTests(unittest.TestCase):
    def test_parse_sequent_and_sysv_coff_with_long_names_symbols_relocs_lib(self):
        for f_magic, expected_machine in (
            (I386_SEQUENT_MAGIC, "i386-sequent"),
            (I386_SYSV_MAGIC, "i386-sysv"),
        ):
            raw = _build_synthetic_coff(f_magic=f_magic, aout_magic=SHMAGIC, include_long_section=True)
            self.assertTrue(is_i386_coff(raw))
            img = parse_i386_coff(raw, source="synth.coff")
            self.assertEqual(img.machine, expected_machine)
            self.assertEqual(img.magic, f_magic)
            self.assertEqual(img.aout_magic, SHMAGIC)
            self.assertEqual(img.aout_magic_name, "SHMAGIC")
            self.assertEqual(img.entry_va, 0xD0)
            self.assertEqual([s.name for s in img.sections], [
                ".text", ".data", ".bss", ".comment", ".lib", ".long_custom_sec"
            ])
            self.assertEqual(len(img.symbols), 2)
            self.assertEqual(img.symbols[0].name, "main")
            self.assertEqual(img.symbols[0].numaux, 1)
            self.assertEqual(img.symbols[1].name, "very_long_sequent_symbol")
            self.assertEqual(len(img.relocations), 1)
            self.assertEqual(img.relocations[0].vaddr, 0xD4)
            self.assertEqual(img.comment_strings, ("@(#)crt0.s 1.7", "$Header: test.c 1.2 $"))
            self.assertEqual(img.lib_paths, ("/shlib/libc_s",))

    def test_coff_rejects_bad_or_truncated_inputs(self):
        self.assertFalse(is_i386_coff(b"MZ" + b"\x00" * 64))
        with self.assertRaises(DynixCoffError):
            parse_i386_coff(b"\x00" * 16)
        good = _build_synthetic_coff()
        with self.assertRaises(DynixCoffError):
            parse_i386_coff(good[: len(good) // 2])


class CliTests(unittest.TestCase):
    def test_all_cli_subcommands_emit_json_and_fail_nonzero_on_errors(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            coff_bytes = _build_synthetic_coff()
            elf_bytes = _build_synthetic_sequent_elf()
            cpio_bytes = _pack_cpio_bin(
                [
                    ("bin/tool", stat.S_IFREG | 0o755, coff_bytes),
                    ("bin/elf_tool", stat.S_IFREG | 0o755, elf_bytes),
                ]
            )
            z_cpio = _encode_unix_z(cpio_bytes, max_bits=12)
            z_file = tmp_path / "tape.cpio.Z"
            z_file.write_bytes(z_cpio)

            tar_path = tmp_path / "bundle.tar"
            with tarfile.open(tar_path, "w:") as tf:
                ti = tarfile.TarInfo("tape.cpio.Z")
                ti.size = len(z_cpio)
                tf.addfile(ti, io.BytesIO(z_cpio))

            # Verify JSON outputs via subprocess for clean stdout/stderr separation
            cmds = [
                ["z-info", str(z_file)],
                ["z-extract", str(z_file), str(tmp_path / "tape.cpio")],
                ["cpio-info", str(z_file)],
                ["cpio-extract", str(z_file), str(tmp_path / "unpacked")],
                ["coff-info", f"{tar_path}::tape.cpio.Z::bin/tool", "--full"],
                ["coff-sections", str(tmp_path / "unpacked" / "bin" / "tool")],
                ["coff-symbols", str(tmp_path / "unpacked" / "bin" / "tool"), "--limit", "1"],
                ["coff-comments", str(tmp_path / "unpacked" / "bin" / "tool")],
                ["inventory", str(tar_path)],
            ]
            for args in cmds:
                proc = subprocess.run(
                    [sys.executable, "-m", "ablation.dynix", *args],
                    cwd=ROOT,
                    capture_output=True,
                    text=True,
                    check=True,
                )
                self.assertEqual(proc.stderr, "", f"Unexpected stderr for {args}: {proc.stderr}")
                parsed = json.loads(proc.stdout)
                self.assertIsInstance(parsed, dict)

            inv = json.loads(
                subprocess.run(
                    [sys.executable, "-m", "ablation.dynix", "inventory", str(tar_path)],
                    cwd=ROOT,
                    capture_output=True,
                    text=True,
                    check=True,
                ).stdout
            )
            self.assertEqual(inv["counts"]["coff_sequent_0x0154"], 1)
            self.assertEqual(inv["counts"]["elf_pt_sequent"], 1)

            # Error path must raise SystemExit(2)
            with self.assertRaises(SystemExit) as cm:
                dynix_cli_main(["coff-info", str(tmp_path / "missing.coff")])
            self.assertEqual(cm.exception.code, 2)

    def test_z_extract_rejects_symlink_ancestor_in_output_path(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            z_file = tmp_path / "empty.Z"
            z_file.write_bytes(b"\x1f\x9d\x90")
            real_dir = tmp_path / "real_z_out"
            real_dir.mkdir()
            sym_dir = tmp_path / "sym_z_out"
            os.symlink(real_dir, sym_dir)
            z_bad_out = subprocess.run(
                [sys.executable, "-m", "ablation.dynix", "z-extract", str(z_file), str(sym_dir / "new_sub" / "out.bin")],
                cwd=ROOT,
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(z_bad_out.returncode, 0)
            self.assertFalse((real_dir / "new_sub").exists())


@unittest.skipUnless(DYNIX_DIR.is_dir(), "IBM-RE Dynix-ptx corpus not mounted")
class RealCorpusDynixTests(unittest.TestCase):
    def test_sequentlink_v421_part_install_part0_part2(self):
        v421 = DYNIX_DIR / "sequentlink_v421.tar"
        with tarfile.open(v421, "r:") as tf:
            part_inst = tf.extractfile("image/sqntlink/tape/PART,Install").read()
            part0 = tf.extractfile("image/sqntlink/tape/PART.0").read()
            part2 = tf.extractfile("image/sqntlink/tape/PART.2").read()

        inst_entries = parse_cpio(part_inst)
        self.assertEqual(len(inst_entries), 1)
        self.assertEqual(inst_entries[0].format_variant, "newc")
        self.assertEqual(inst_entries[0].name, "sqntlink/INSTALL")
        self.assertEqual(inst_entries[0].size, 52336)

        p0_entries = parse_cpio(part0)
        self.assertEqual(len(p0_entries), 9)
        self.assertTrue(all(e.format_variant == "bin_le" for e in p0_entries))
        coff_bins = {e.name: parse_i386_coff(e.data, e.name) for e in p0_entries if is_i386_coff(e.data)}
        self.assertEqual(
            set(coff_bins.keys()),
            {
                "sqntlink/deltacpio",
                "sqntlink/delta",
                "sqntlink/preview",
                "sqntlink/preload",
                "sqntlink/remove",
                "sqntlink/reporter",
            },
        )
        for name, img in coff_bins.items():
            self.assertEqual(img.magic, I386_SEQUENT_MAGIC, name)
            self.assertEqual(img.aout_magic, ZMAGIC, name)
            self.assertEqual(img.entry_va, 0xD0, name)
            self.assertEqual([s.name for s in img.sections], [".text", ".data", ".bss", ".comment"], name)
            self.assertTrue(any("crt0.s" in c for c in img.comment_strings), name)

        # PART.2 contains an initial root directory entry with empty name b"\x00"
        with tempfile.TemporaryDirectory() as tmp:
            extracted = extract_cpio(part2, Path(tmp) / "p2")
            self.assertIn("init.d/sqntlink", extracted)
            self.assertTrue((Path(tmp) / "p2" / "rc2.d" / "S99sqntlink").is_file())

    def test_sequentlink_v432_lzw_cpio_and_elf_census(self):
        v432 = DYNIX_DIR / "sequentlink_v432.tar"
        with tarfile.open(v432, "r:") as tf:
            p1_z = tf.extractfile("1003-76606-02_A00/PART_1.Z").read()
            p2_z = tf.extractfile("1003-76606-02_A00/PART_2.Z").read()
            ps_z = tf.extractfile("1003-76606-02_A00/prod_supp.Z").read()

        p1 = decompress_z(p1_z)
        p2 = decompress_z(p2_z)
        ps = decompress_z(ps_z)
        self.assertEqual(len(p1), 4214272)
        self.assertEqual(len(p2), 3072)
        self.assertEqual(len(ps), 40960)
        self.assertEqual(len(parse_cpio(p1)), 126)

        buf = io.StringIO()
        from contextlib import redirect_stdout
        with redirect_stdout(buf):
            dynix_cli_main(["inventory", str(v432)])
        inv = json.loads(buf.getvalue())
        self.assertEqual(inv["counts"]["unix_compress_streams"], 3)
        self.assertEqual(inv["counts"]["cpio_archives"], 3)
        self.assertEqual(inv["counts"]["elf_binaries"], 37)
        self.assertEqual(inv["counts"]["elf_pt_sequent"], 36)

    def test_tar_z_archives_diskio_and_libpthread(self):
        diskio_dec = decompress_z_file(DYNIX_DIR / "diskio.tar.Z")
        self.assertEqual(len(diskio_dec), 96256)
        with tarfile.open(fileobj=io.BytesIO(diskio_dec), mode="r:") as tf:
            self.assertEqual(len(tf.getmembers()), 7)

        lp_dec = decompress_z_file(DYNIX_DIR / "libpthread-128.tar.Z")
        self.assertEqual(len(lp_dec), 14032896)
        with tarfile.open(fileobj=io.BytesIO(lp_dec), mode="r:") as tf:
            self.assertEqual(len(tf.getmembers()), 231)


if __name__ == "__main__":
    unittest.main()
