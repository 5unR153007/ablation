"""Black-box acceptance tests for Session 83+ Track 1 (ibm_zos) and Track 2 (ibm_timi)."""

from __future__ import annotations

import ast
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest

from ablation.ibm_timi.cli import _ppc_disasm, main as timi_main
from ablation.ibm_timi.errors import FormatError, UnsupportedFormatError
from types import SimpleNamespace
from ablation.ibm_timi.program import recover_program
from ablation.ibm_timi.savf import (
    global_checksum,
    parse_savf,
    read_qzrdpack_header,
    read_savf,
    record_checksum,
)
from ablation.ibm_zos.callgraph import build_call_graph
from ablation.ibm_zos.decompiler import S390Decompiler
from ablation.ibm_zos.functions import recover_functions
from ablation.ibm_zos.inventory import instruction_inventory
from ablation.ibm_zos.loadmodule import read_load_image
from ablation.ibm_zos.s390 import S390Decoder
from ablation.ibm_zos.sid import read_side_deck


REPO_ROOT = Path(__file__).resolve().parents[1]
IBM_RE = Path(os.environ.get("IBM_RE", "/media/cowboy/research/IBM-RE"))

ZOS_CLAS = IBM_RE / "analysis/zos-ioc/76d992873e0a878a/20261029T054323Z-ioc-dll/recovered/TSKRIK.SCLBDLL/CLB3CLAS.bin"
ZOS_ECOLL = IBM_RE / "analysis/zos-ioc/808914d8f458a7f2/20261029T055542Z-ioc-dll2/recovered/TSKRIK.SCLBDLL2/CLBECOLL.bin"
ZOS_EIOC = IBM_RE / "analysis/zos-ioc/808914d8f458a7f2/20261029T055542Z-ioc-dll2/recovered/TSKRIK.SCLBDLL2/CLBEIOC.bin"
ZOS_SID_DIR = IBM_RE / "analysis/zos-ioc/5c0751aef203db91/20261029T055542Z-ioc-sid/recovered/TSKRIK.SCLBSID"

TIMI_SAVF = IBM_RE / "NC-AS400/qzrdu0mm.sav"
TIMI_PGM_INPUT = IBM_RE / "analysis/as400-timi/6aa933fd4379d4b8/20261030T003743Z-pgm-segments/input"
TIMI_QZRDPACK_SAVOBJ = IBM_RE / "analysis/as400-timi/6aa933fd4379d4b8/20261029T234341Z-savlib-bootstrap/recovered/savf/items/05-QZRDPACK.bin"
TIMI_FIL_FILES = (
    ("AS400-NC/C05PGM.fil", "truncated", 17, True),
    ("AS400-NC/a0700mm.fil", "complete", 6, False),
    ("AS400-NC/C05LNG24.fil", "complete", 1, False),
    ("NC-AS400/navio/b1000mm.fil", "complete", 1, False),
)

_LABEL_DEF_RE = re.compile(r"^\s*(loc_[0-9a-fA-F]+):", re.MULTILINE)
_LABEL_GOTO_RE = re.compile(r"\bgoto\s+(loc_[0-9a-fA-F]+)\b")


def _run_cli(module: str, *args: str) -> subprocess.CompletedProcess[str]:
    env = os.environ.copy()
    env["PYTHONPATH"] = str(REPO_ROOT)
    return subprocess.run(
        [sys.executable, "-B", "-m", module, *args],
        cwd=REPO_ROOT,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )


def _synthetic_savf_with_global(payload: bytes = b"session83", include_global: bool = True) -> bytes:
    timestamp = bytes.fromhex("7b342b8ba70000e3")
    descriptor = bytearray(512)
    descriptor[:4] = b"\xff" * 4
    encoded = "TEST".encode("cp500")
    descriptor[4:14] = encoded + b"\x40" * (10 - len(encoded))
    descriptor[0x22:0x24] = (0x0201).to_bytes(2, "big")
    descriptor[0x48:0x4C] = (1).to_bytes(4, "big")
    descriptor[0xCC:0xD0] = (2).to_bytes(4, "big")
    item = bytes(descriptor) + payload + bytes(512 - len(payload))

    header = bytearray(1024)
    header[:8] = timestamp
    header[0x34:0x38] = (1024).to_bytes(4, "big")
    stream = bytearray(header + item)
    count = len(stream) // 512
    stream[8:12] = count.to_bytes(4, "big")
    if include_global:
        backup = bytes(stream[-16:])
        stream[0x40:0x50] = b"\x00" * 16
        gsum = global_checksum(bytes(stream), zero_backup_slot=True)
        stream[0x40:0x50] = backup
        stream[-16:] = gsum

    physical = bytearray()
    for index in range(count):
        block = bytes(stream[index * 512:(index + 1) * 512])
        physical.extend(block)
        physical.extend(record_checksum(index + 1, block, timestamp))
    return bytes(physical)


class SyntheticBlackBoxAcceptanceTests(unittest.TestCase):
    def test_s390_mc_and_bas_opcodes_always_verified(self):
        decoder = S390Decoder()
        bas = decoder.decode(bytes.fromhex("4de0f010"), 0)
        mc = decoder.decode(bytes.fromhex("af070547"), 0)
        self.assertTrue(bas.known)
        self.assertEqual(bas.mnemonic, "bas")
        self.assertTrue(mc.known)
        self.assertEqual(mc.mnemonic, "mc")
        self.assertEqual(mc.format, "SI")

    def test_savf_global_checksum_contract_verified_missing_and_tampered(self):
        valid = _synthetic_savf_with_global(include_global=True)
        parsed = parse_savf(valid, verify=True, verify_global=True)
        self.assertEqual(parsed.global_checksum["algorithm"], "sandbox_rotl29_shuffle_128")
        self.assertEqual(parsed.global_checksum["status"], "verified")

        missing = _synthetic_savf_with_global(include_global=False)
        parsed_missing = parse_savf(missing, verify=True, verify_global=False)
        self.assertEqual(parsed_missing.global_checksum["status"], "not_present")
        with self.assertRaises(FormatError):
            parse_savf(missing, verify=True, verify_global=True)

        tampered = bytearray(valid)
        last_rec = (len(tampered) // 528 - 1) * 528
        tampered[last_rec + 511] ^= 0x01
        ts = bytes(tampered[:8])
        tampered[last_rec + 512:last_rec + 528] = record_checksum(
            len(tampered) // 528, bytes(tampered[last_rec:last_rec + 512]), ts
        )
        with self.assertRaises(FormatError):
            parse_savf(bytes(tampered), verify=True, verify_global=True)

        with tempfile.TemporaryDirectory() as tmp:
            sav_path = Path(tmp) / "valid.sav"
            sav_path.write_bytes(valid)
            proc = _run_cli("ablation.ibm_timi", "savf-info", str(sav_path), "--verify-global", "--summary")
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertEqual(proc.stderr, "")
            report = json.loads(proc.stdout)
            self.assertEqual(report["global_checksum"]["status"], "verified")


@unittest.skipUnless(ZOS_CLAS.is_file() and ZOS_ECOLL.is_file() and ZOS_EIOC.is_file(), "IBM-RE z/OS corpus unavailable")
class Track1ZosAcceptanceTests(unittest.TestCase):
    def test_cli_subcommands_exit_zero_empty_stderr_and_additive_schema(self):
        sid_ioc = ZOS_SID_DIR / "CLBEIOC.txt"
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)

            inv_path = root / "clas_inv.json"
            proc_inv = _run_cli("ablation.ibm_zos", "opcode-inventory", str(ZOS_CLAS), str(inv_path), "--maximum", "20000")
            self.assertEqual(proc_inv.returncode, 0, proc_inv.stderr)
            self.assertEqual(proc_inv.stderr, "")
            inv_stdout = json.loads(proc_inv.stdout)
            for key in ("source", "sha256", "function_count", "incomplete_function_count", "instruction_count", "known_instruction_count", "unknown_instruction_count", "data_regions"):
                self.assertIn(key, inv_stdout)

            sid_dir = root / "sid"
            proc_sid = _run_cli("ablation.ibm_zos", "sid", str(sid_ioc), str(sid_dir))
            self.assertEqual(proc_sid.returncode, 0, proc_sid.stderr)
            self.assertEqual(proc_sid.stderr, "")
            sid_stdout = json.loads(proc_sid.stdout)
            for key in ("source", "sha256", "format", "import_count", "kind_counts", "dll_counts", "demangle_counts"):
                self.assertIn(key, sid_stdout)
            self.assertEqual(sid_stdout["demangle_counts"].get("unparsed", 0), 0)

            cg_dir = root / "cg"
            proc_cg = _run_cli("ablation.ibm_zos", "callgraph", str(ZOS_EIOC), str(cg_dir), "--sid", str(sid_ioc))
            self.assertEqual(proc_cg.returncode, 0, proc_cg.stderr)
            self.assertEqual(proc_cg.stderr, "")
            cg_stdout = json.loads(proc_cg.stdout)
            for key in ("node_count", "edge_count", "unresolved_call_count", "external_call_count", "binder_link_count", "evidence_counts"):
                self.assertIn(key, cg_stdout)

            dec_dir = root / "dec"
            first_fn = recover_functions(read_load_image(ZOS_EIOC), True, 20000).functions[0]
            proc_dec = _run_cli("ablation.ibm_zos", "decompile", str(ZOS_EIOC), str(dec_dir), "--sid", str(sid_ioc), "--function", hex(first_fn.entry_rva))
            self.assertEqual(proc_dec.returncode, 0, proc_dec.stderr)
            self.assertEqual(proc_dec.stderr, "")
            dec_stdout = json.loads(proc_dec.stdout)
            for key in ("function_count", "structured_loop_count", "unknown_statement_count"):
                self.assertIn(key, dec_stdout)
            dec_json = json.loads((dec_dir / "decompilation.json").read_text(encoding="utf-8"))
            self.assertEqual(dec_json["function_count"], 1)
            self.assertIn("function_pointers", dec_json["functions"][0])

    def test_clb3clas_clbecoll_clbeioc_recovery_and_adcon_classification(self):
        clas = read_load_image(ZOS_CLAS)
        clas_rec = recover_functions(clas, True, 20000)
        clas_inv = instruction_inventory(clas, 20000)
        self.assertEqual(clas_inv["incomplete_function_count"], 0)
        self.assertEqual(clas_inv["data_regions"]["non_halfword_unknown_count"], 0)
        self.assertEqual(sum(fn.kind == "PPA_CPP" for fn in clas_rec.functions), 5918)

        mc_site = S390Decoder().decode(clas.text, 0x260D60)
        self.assertTrue(mc_site.known)
        self.assertEqual(mc_site.mnemonic, "mc")
        self.assertTrue(any(
            insn.mnemonic == "bas" and insn.data[0] == 0x4D
            for fn in clas_rec.functions
            for insn in fn.instructions
        ))

        for path in (ZOS_ECOLL, ZOS_EIOC):
            with self.subTest(dll=path.name):
                inv = instruction_inventory(read_load_image(path), 20000)
                self.assertEqual(inv["incomplete_function_count"], 0)
                regions = inv["data_regions"]
                self.assertGreater(regions["adcon_table_region_count"], 0)
                self.assertGreater(regions["adcon_table_entry_count"], 0)
                self.assertEqual(len(regions["adcon_table_regions"]), regions["adcon_table_region_count"])

    def test_all_19546_side_deck_records_parse_zero_unparsed(self):
        deck_names = ("CLB3D003", "CLB3D004", "CLB3D008", "CLBECOLL", "CLBEIOC")
        decks = [read_side_deck(ZOS_SID_DIR / f"{name}.txt") for name in deck_names]
        statements = [stmt for deck in decks for stmt in deck.statements]
        self.assertEqual(len(statements), 19546)

        status_counts: dict[str, int] = {}
        by_symbol: dict[str, list] = {}
        for stmt in statements:
            status_counts[stmt.demangle_status] = status_counts.get(stmt.demangle_status, 0) + 1
            by_symbol.setdefault(stmt.symbol, []).append(stmt)

        self.assertEqual(status_counts.get("unparsed", 0), 0)
        self.assertEqual(status_counts["demangled"], 18347)
        self.assertEqual(status_counts["virtual_table"], 1147)
        self.assertEqual(status_counts["static_table"], 27)
        self.assertEqual(status_counts["c_identifier"], 25)

        prev_13_code = {
            "CompareKeys__26IKeySortedSetAsAvlTreeImplCFPCvT18IArgType": "demangled",
            "CompareKeys__26IKeySortedSetAsBstTreeImplCFPCvT18IArgType": "demangled",
            "AtomicDecrement__FPCVPv": "demangled",
            "AtomicGet__FPCVPv": "demangled",
            "AtomicIncrement__FPCVPv": "demangled",
            "AtomicSwap__FPVPvPvT2": "demangled",
            "ComparisonFunction__H5IText_RC5ITextT1_l": "demangled",
            "iintervaltimerHandler": "c_identifier",
            "imprintf": "c_identifier",
            "initThread": "c_identifier",
            "printf_": "c_identifier",
            "vmountCompare": "c_identifier",
            "ITLSHandle_threadTerm": "c_identifier",
        }
        for symbol, expected_status in prev_13_code.items():
            self.assertIn(symbol, by_symbol)
            for stmt in by_symbol[symbol]:
                self.assertEqual(stmt.demangle_status, expected_status)
                self.assertTrue(stmt.demangled)

        data_stmts = [stmt for stmt in statements if stmt.kind == "DATA"]
        self.assertEqual(len(data_stmts), 1858)
        self.assertTrue(all(stmt.demangle_status != "unparsed" for stmt in data_stmts))
        self.assertEqual(
            sum(stmt.demangle_status in ("demangled", "c_identifier") for stmt in data_stmts),
            684,
        )

    def test_structural_pseudo_c_labels_and_typed_function_pointers(self):
        decks = [read_side_deck(ZOS_SID_DIR / f"{name}.txt") for name in ("CLB3D003", "CLB3D004", "CLB3D008", "CLBECOLL", "CLBEIOC")]
        total_fps = 0
        for path in (ZOS_CLAS, ZOS_ECOLL, ZOS_EIOC):
            with self.subTest(dll=path.name):
                img = read_load_image(path)
                rec = recover_functions(img, True, 20000)
                cg = build_call_graph(img, rec, decks)
                dec = S390Decompiler(img, rec, cg, decks)
                for fn in rec.functions:
                    res = dec.decompile(fn)
                    defined = _LABEL_DEF_RE.findall(res.pseudo_c)
                    used = set(_LABEL_GOTO_RE.findall(res.pseudo_c))
                    self.assertEqual(len(defined), len(set(defined)), f"duplicate label in {path.name}@{fn.entry_rva:#x}")
                    self.assertEqual(used - set(defined), set(), f"undefined label in {path.name}@{fn.entry_rva:#x}")
                    for fp in res.function_pointers:
                        total_fps += 1
                        self.assertIsInstance(fp.pointer_type, str)
                        self.assertTrue(fp.pointer_type)
                        self.assertIn(fp.indirect_kind, ("register", "memory_slot", "rld"))
        self.assertGreater(total_fps, 0)


@unittest.skipUnless(TIMI_SAVF.is_file() and (TIMI_PGM_INPUT / "01-QZRDPDSP.bin").is_file(), "IBM-RE TIMI corpus unavailable")
class Track2TimiAcceptanceTests(unittest.TestCase):
    def test_savf_info_summary_and_verify_global_contract(self):
        proc = _run_cli("ablation.ibm_timi", "savf-info", str(TIMI_SAVF), "--summary")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(proc.stderr, "")
        report = json.loads(proc.stdout)
        self.assertEqual(report["record_count"], 352)
        self.assertEqual(report["record_checksums"]["verified_count"], 352)
        self.assertEqual(report["record_checksums"]["failure_count"], 0)
        self.assertEqual(report["global_checksum"]["status"], "not_present")

        with self.assertRaises(FormatError):
            read_savf(TIMI_SAVF, verify=True, verify_global=True)
        proc_fail = _run_cli("ablation.ibm_timi", "savf-info", str(TIMI_SAVF), "--verify-global", "--summary")
        self.assertNotEqual(proc_fail.returncode, 0)

    def test_opm_disasm_annotates_pco_sept_indices_without_fabrication(self):
        expected_indices = [277, 312, 313, 314, 316, 334]
        for filename in ("02-QZRDPDSPCL.bin", "04-QZRDPEXTCL.bin"):
            with self.subTest(program=filename):
                proc = _run_cli("ablation.ibm_timi", "opm-disasm", str(TIMI_PGM_INPUT / filename))
                self.assertEqual(proc.returncode, 0, proc.stderr)
                self.assertEqual(proc.stderr, "")
                payload = json.loads(proc.stdout)
                entries = payload["control_flow_summary"]["pco_sept_indices"]
                self.assertEqual([item["sept_index"] for item in entries], expected_indices)
                for item in entries:
                    self.assertEqual(item["confidence"], "unverified")
                    self.assertIsNone(item["api_name"])
                    self.assertTrue(item["cl_runtime_role"])
                self.assertNotIn("QINSEPT", proc.stdout)

    def test_qzrd_info_fil_containers_and_savobj_separation(self):
        for rel_path, expected_status, expected_chunks, expected_trunc in TIMI_FIL_FILES:
            target = IBM_RE / rel_path
            if not target.is_file():
                self.skipTest(f"missing {target}")
            with self.subTest(file=rel_path):
                proc = _run_cli("ablation.ibm_timi", "qzrd-info", str(target))
                self.assertEqual(proc.returncode, 0, proc.stderr)
                self.assertEqual(proc.stderr, "")
                info = json.loads(proc.stdout)
                layout = info["container_layout"]
                self.assertEqual(layout["status"], expected_status)
                self.assertEqual(layout["chunk_count"], expected_chunks)
                self.assertEqual(layout["truncation_detected"], expected_trunc)
                self.assertEqual(layout["payload_encoding"], "opaque_compressed_bytes")
                self.assertEqual(layout["decompression"], "not_implemented_unverified")
                if expected_status == "truncated":
                    self.assertTrue(layout["chunks"][16]["truncated"])
                else:
                    self.assertTrue(all(not chunk["truncated"] for chunk in layout["chunks"]))

        if TIMI_QZRDPACK_SAVOBJ.is_file():
            with self.assertRaises(FormatError):
                read_qzrdpack_header(TIMI_QZRDPACK_SAVOBJ)
            proc_savobj = _run_cli("ablation.ibm_timi", "qzrd-info", str(TIMI_QZRDPACK_SAVOBJ))
            self.assertNotEqual(proc_savobj.returncode, 0)
            sav = read_savf(TIMI_SAVF)
            qzrd_item = next(item for item in sav.items if item.name == "QZRDPACK" and item.object_type == 0x0E03)
            self.assertEqual(qzrd_item.raw, TIMI_QZRDPACK_SAVOBJ.read_bytes())

    def test_ppc_disasm_anchors_interval_separation_and_program_info_contract(self):
        dsp_path = TIMI_PGM_INPUT / "01-QZRDPDSP.bin"
        ext_path = TIMI_PGM_INPUT / "03-QZRDPEXT.bin"

        proc_dsp = _run_cli("ablation.ibm_timi", "ppc-disasm", str(dsp_path))
        self.assertEqual(proc_dsp.returncode, 0, proc_dsp.stderr)
        self.assertEqual(proc_dsp.stderr, "")
        dsp = json.loads(proc_dsp.stdout)
        by_offset = {
            insn["offset"]: insn
            for proc in dsp["procedures"]
            for insn in proc["instructions"]
        }
        for offset in (0x1000, 0x100C, 0x1010):
            self.assertEqual(by_offset[offset]["mnemonic"], "addic")
            self.assertTrue(by_offset[offset]["known"])

        proc_ext = _run_cli("ablation.ibm_timi", "ppc-disasm", str(ext_path))
        self.assertEqual(proc_ext.returncode, 0, proc_ext.stderr)
        self.assertEqual(proc_ext.stderr, "")
        ext = json.loads(proc_ext.stdout)
        code_intervals = [
            (region["start"], region["end"])
            for region in ext["layout"]["regions"]
            if region["kind"] == "procedure_code"
        ]
        # 0xfe0..0x1050 in 03-QZRDPEXT.bin holds EBCDIC metadata, never decoded as procedure_code
        self.assertTrue(all(end <= 0xFE0 or start >= 0x1050 for start, end in code_intervals))

        for opm_name in ("02-QZRDPDSPCL.bin", "04-QZRDPEXTCL.bin"):
            opm_path = TIMI_PGM_INPUT / opm_name
            with self.assertRaises(UnsupportedFormatError):
                _ppc_disasm(SimpleNamespace(input=str(opm_path)))
            with self.assertRaises(SystemExit) as exit_ctx:
                timi_main(["ppc-disasm", str(opm_path)])
            self.assertNotEqual(exit_ctx.exception.code, 0)
            proc_err = _run_cli("ablation.ibm_timi", "ppc-disasm", str(opm_path))
            self.assertNotEqual(proc_err.returncode, 0)
            self.assertIn("error:", proc_err.stderr)

        for pgm in (dsp_path, ext_path):
            proc_info = _run_cli("ablation.ibm_timi", "program-info", str(pgm))
            self.assertEqual(proc_info.returncode, 0, proc_info.stderr)
            self.assertEqual(proc_info.stderr, "")
            self.assertEqual(json.loads(proc_info.stdout)["instruction_analysis"], "not_decoded")
            with tempfile.TemporaryDirectory() as tmp:
                self.assertEqual(timi_main(["program-info", str(pgm)]), 0)
                self.assertEqual(timi_main(["program-extract", str(pgm), tmp]), 0)
                extracted = json.loads((Path(tmp) / "program.json").read_text(encoding="utf-8"))
                self.assertEqual(extracted["instruction_analysis"], "not_decoded")


class HygieneAndStdlibPurityAcceptanceTests(unittest.TestCase):
    def test_pure_stdlib_and_repo_hygiene(self):
        stdlib_names = sys.stdlib_module_names
        pkg_dirs = [REPO_ROOT / "ablation/ibm_zos", REPO_ROOT / "ablation/ibm_timi"]
        doc_files = [
            REPO_ROOT / "docs/reference-modules/ibm-zos.md",
            REPO_ROOT / "docs/reference-modules/s390.md",
            REPO_ROOT / "docs/reference-modules/ibm-timi.md",
        ]

        py_files = [path for pkg in pkg_dirs for path in sorted(pkg.glob("*.py"))]
        self.assertGreater(len(py_files), 0)

        for path in py_files:
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        top = alias.name.split(".")[0]
                        self.assertIn(top, stdlib_names | {"ablation"}, f"non-stdlib import {top} in {path}")
                elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                    top = node.module.split(".")[0]
                    self.assertIn(top, stdlib_names | {"ablation"}, f"non-stdlib import {top} in {path}")

        commercial_re = re.compile(r"\$\d+|perpetual " + r"license|pric" + r"ing", re.IGNORECASE)
        doc_forbidden_re = re.compile(r"\b(companion|artificial)\b", re.IGNORECASE)
        secret_re = re.compile(
            r"(ghp" + r"_|gho" + r"_|AI" + r"za[0-9A-Za-z_-]{20,}|BEGIN (RSA|EC|OPENSSH) " + r"PRIVATE KEY)"
        )

        for path in [*py_files, *doc_files]:
            text = path.read_text(encoding="utf-8")
            self.assertNotIn("\u2014", text, f"U+2014 em dash in {path}")
            self.assertNotIn("&md" + "ash;", text.lower(), f"HTML em-dash entity in {path}")
            self.assertIsNone(commercial_re.search(text), f"commercial rate term in {path}")
            self.assertIsNone(secret_re.search(text), f"secret pattern in {path}")
            if path in doc_files:
                self.assertIsNone(doc_forbidden_re.search(text), f"forbidden doc term in {path}")


if __name__ == "__main__":
    unittest.main()
