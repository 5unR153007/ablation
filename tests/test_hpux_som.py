import io
import json
import os
import struct
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from ablation.analyzers.binary_context import BinaryContext
from ablation.hpux import PaRiscDecoder, SomError, read_som
from ablation.hpux.cli import main
from ablation.hpux.som import SomImage, Subspace, parse_som

IBM_RE = Path(os.environ.get("IBM_RE", "/media/cowboy/research/IBM-RE"))
SOM = IBM_RE / "analysis/Lotus123/42bdf512ad55cd70/20261106T195800Z-motif-som/input/123_motif"
LDAP_SHL = IBM_RE / "collections/dhe/websphere/appserv/support/fixes/PQ73937/mod_ibm_ldap.so"


class SomValidationTests(unittest.TestCase):
    def test_bad_magic(self):
        with self.assertRaises(SomError):
            parse_som(b"\0" * 128)

    def test_short_input(self):
        with self.assertRaises(SomError):
            parse_som(b"\x02\x10")

    def test_pa_risc_branch_vs_true_call_classification(self):
        decoder = PaRiscDecoder()
        # Unconditional branch: b,l 0x1053c, r0
        br = decoder.decode(0xE8000018, 0x10528)
        self.assertTrue(br.is_call)  # backward-compatible flag preserved
        self.assertEqual(br.link_register, 0)
        self.assertTrue(br.is_unconditional_branch)
        self.assertFalse(br.is_pic_pc_read)
        self.assertFalse(br.is_true_call)

        # PIC PC-materialization idiom: b,l .+8, rp
        pic = decoder.decode(0xE8400000, 0x10390)
        self.assertEqual(pic.link_register, 2)
        self.assertEqual(pic.branch_target, 0x10398)
        self.assertFalse(pic.is_unconditional_branch)
        self.assertTrue(pic.is_pic_pc_read)
        self.assertFalse(pic.is_true_call)

        # True direct call: b,l 0x16440, rp
        call = decoder.decode(0xE8431DB4, 0x0E560)
        self.assertEqual(call.link_register, 2)
        self.assertEqual(call.branch_target, 0x16440)
        self.assertFalse(call.is_unconditional_branch)
        self.assertFalse(call.is_pic_pc_read)
        self.assertTrue(call.is_true_call)

    def test_cyclic_pic_trampoline_does_not_recurse(self):
        # Two 16-byte PIC long-branch trampolines pointing at each other (0x1000 <-> 0x1010)
        # 0x1000: b,l .+8,r1; addil 0,r1,r1; ldo 8(r1),r1 -> 0x1010; bv,n r0(r1)
        # 0x1010: b,l .+8,r1; addil 0,r1,r1; ldo -24(r1),r1 -> 0x1000; bv,n r0(r1)
        def encode_ldo_r1(disp: int) -> int:
            # 14-bit low_sign_extend encoding: sign bit in bit 0, value>>0 in bits 1..13
            if disp < 0:
                imm14 = (((disp + (1 << 13)) & 0x1FFF) << 1) | 1
            else:
                imm14 = (disp & 0x1FFF) << 1
            return 0x34210000 | imm14

        blob = struct.pack(
            ">8I",
            0xE8200000, 0x28200000, encode_ldo_r1(8), 0xE820C002,
            0xE8200000, 0x28200000, encode_ldo_r1(-24), 0xE820C002,
        )
        sub = Subspace(0, "$CODE$", 0, 0, 0, len(blob), 0x1000, len(blob), 4, 0, 0)
        img = SomImage(
            data=blob, source="<synthetic>", header={"a_magic": 0x010E},
            exec_header={"exec_tmem": 0x1000, "exec_tsize": len(blob), "exec_dmem": 0, "exec_dsize": 0, "exec_entry": 0},
            dynamic_header={}, subspaces=[sub], shared_libraries=[], imports=[],
            exports=[], dynamic_relocations=[], dlt=[], plt=[], unwind=[],
        )
        self.assertEqual(img.resolve_pic_long_branch(0x1000), 0x1010)
        self.assertEqual(img.resolve_pic_long_branch(0x1010), 0x1000)
        resolved = img.resolve_target(0x1000)
        self.assertEqual(resolved["kind"], "unresolved")
        self.assertIsNone(resolved["name"])


@unittest.skipUnless(SOM.is_file(), "SOM corpus unavailable")
class SomCorpusTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = read_som(SOM)

    def test_dynamic_layout(self):
        image = self.image
        self.assertEqual(image.sha256, "42bdf512ad55cd7071acecba13cdae3ca4da90118f3ed41b0e24cbdb55cac218")
        self.assertTrue(image.header["checksum_valid"])
        self.assertEqual(image.entry, 0x19C08)
        self.assertEqual(len(image.spaces), 2)
        self.assertEqual(len(image.subspaces), 31)
        self.assertEqual(len(image.imports), 2321)
        self.assertEqual(len(image.exports), 819)
        self.assertEqual(len(image.dynamic_relocations), 3)
        self.assertEqual(len(image.dlt), 445)
        self.assertEqual(len(image.plt), 1876)
        self.assertEqual(len(image.unwind), 4586)
        self.assertEqual(sum(item.type == 3 and item.external for item in image.imports), 91)
        self.assertEqual(image.plt[28].proc_addr, 0x2F8DC)
        self.assertEqual(image.import_for_plt(image.plt[28]).name, "execlp")
        self.assertEqual(image.plt[172].proc_addr, 0x30094)
        self.assertEqual(image.import_for_plt(image.plt[172]).name, "systemcode_wrapper")

    def test_builtin_calls(self):
        calls = list(self.image.call_sites(0x2F9BC, 0x2F9E8))
        self.assertEqual(len(calls), 2)
        self.assertEqual(calls[0]["name"], "execlp")
        self.assertEqual(calls[0]["call_va"], 0x2F9DC)
        self.assertEqual(calls[0]["owner_start"], 0x2F8F8)
        self.assertEqual(calls[1]["name"], "exit")
        execvp = next(call for call in self.image.call_sites(0x2D55C, 0x2D568) if call["name"] == "execvp")
        self.assertEqual(execvp["call_va"], 0x2D560)
        self.assertEqual(execvp["target_va"], 0x2D1B4)

    def test_mapping_bounds(self):
        self.assertEqual(self.image.bytes_at(0x16BA0, 3), b"sh\0")
        with self.assertRaises(SomError):
            self.image.bytes_at(0x1103C, 8)
        with self.assertRaises(SomError):
            list(self.image.instructions(0x2000000, 0x2000004))

    def test_binary_context(self):
        context = BinaryContext.load_or_build(str(SOM), force_rebuild=True)
        self.assertEqual(context.arch, "pa-risc")
        self.assertEqual(context.base_va, 0x1000)
        self.assertEqual(len(context.func_starts), 4586)
        self.assertEqual(len(context.plt), 91)
        self.assertEqual(len(context.call_edges), 28661)
        self.assertEqual(context.plt[0x2F8DC], "execlp")

    def test_cli(self):
        with redirect_stdout(io.StringIO()):
            self.assertEqual(main(["info", str(SOM)]), 0)
            self.assertEqual(main(["imports", str(SOM), "--external-code", "--json"]), 0)
            self.assertEqual(main(["disassemble", str(SOM), "0x2f9bc", "--length", "0x30", "--json"]), 0)
            self.assertEqual(main(["calls", str(SOM), "0x2f9bc", "--length", "0x30", "--json"]), 0)
            self.assertEqual(main(["functions", str(SOM), "--json"]), 0)
            self.assertEqual(main(["symbols", str(SOM), "--json"]), 0)
            self.assertEqual(main(["compilers", str(SOM), "--json"]), 0)


@unittest.skipUnless(LDAP_SHL.is_file(), "mod_ibm_ldap.so corpus unavailable")
class SomSharedLibraryTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = read_som(LDAP_SHL)

    def test_shl_header_symbols_and_compilers(self):
        image = self.image
        self.assertEqual(image.sha256, "8d2547535e1368af58bd8d60417ef3640c54701d3ce5378259c8cbf0ef54a94a")
        self.assertTrue(image.is_shared_library)
        self.assertEqual(image.header["a_magic"], 0x010E)
        self.assertEqual(image.header["magic_name"], "SHL_MAGIC")
        self.assertTrue(image.header["checksum_valid"])
        self.assertEqual(image.dynamic_header["hdr_version"], 0x058C7910)
        self.assertEqual(image.embedded_path, "mod_ibm_ldap.so")
        self.assertEqual(len(image.aux_headers), 5)
        self.assertEqual(len(image.spaces), 4)
        self.assertEqual(len(image.subspaces), 23)
        self.assertEqual(len(image.symbols), 4492)
        self.assertEqual(len(image.compilation_units), 53)
        self.assertEqual(image.compilation_units[0].name, "cppshl0")
        self.assertEqual(image.compilation_units[11].name, "mod_ibm_ldap")
        self.assertEqual(image.compilation_units[52].name, "dyncallU")
        self.assertEqual(len(image.initializers), 1)
        self.assertEqual(image.initializers[0]["name"], "__shlinit")
        self.assertEqual(image.shared_libraries[0]["name"], "/usr/lib/libpthread.1")
        self.assertEqual(len(image.imports), 745)
        self.assertEqual(len(image.exports), 535)
        self.assertEqual(len(image.dlt), 253)
        self.assertEqual(len(image.plt), 492)
        self.assertEqual(len(image.unwind), 665)

    def test_shl_inventory_trampolines_and_export_stubs(self):
        inv = self.image.code_inventory()
        self.assertEqual(inv["instructions"]["total"], 78944)
        self.assertEqual(inv["instructions"]["known"], 78944)
        self.assertEqual(inv["instructions"]["unknown"], 0)
        self.assertEqual(inv["unwind"]["total"], 665)
        self.assertEqual(inv["unwind"]["named"], 662)
        self.assertEqual(inv["unwind"]["unnamed"], 3)
        self.assertEqual(inv["calls"]["true_calls"], 3692)
        self.assertEqual(inv["calls"]["resolved"], 3692)
        self.assertEqual(inv["calls"]["unresolved"], 0)
        self.assertEqual(inv["calls"]["unconditional_r0_branches_filtered"], 3208)
        self.assertEqual(inv["calls"]["pic_pc_reads_filtered"], 964)
        self.assertEqual(inv["calls"]["unique_pic_trampolines"], 37)
        self.assertEqual(inv["export_stubs_detected"], 462)
        self.assertEqual(self.image.resolve_pic_long_branch(0x4D47C), 0x0E1E0)
        self.assertEqual(self.image.resolve_target(0x4D47C)["name"], "$$divU")
        self.assertEqual(self.image.resolve_export_stub(0x0E560), 0x16440)
        self.assertEqual(self.image.resolve_export_stub(0x28B58), 0x2B204)

    def test_shl_cli(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            self.assertEqual(main(["inventory", str(LDAP_SHL)]), 0)
        parsed = json.loads(buf.getvalue())
        self.assertEqual(parsed["calls"]["resolved"], 3692)
        with redirect_stdout(io.StringIO()):
            self.assertEqual(main(["info", str(LDAP_SHL)]), 0)
            self.assertEqual(main(["imports", str(LDAP_SHL), "--code", "--json"]), 0)
            self.assertEqual(main(["symbols", str(LDAP_SHL), "--type", "MILLICODE", "--json"]), 0)
            self.assertEqual(main(["compilers", str(LDAP_SHL), "--json"]), 0)
            self.assertEqual(main(["calls", str(LDAP_SHL), "0x4d950", "--length", "0x40", "--true-calls", "--json"]), 0)


if __name__ == "__main__":
    unittest.main()
