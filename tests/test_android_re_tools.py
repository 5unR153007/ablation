import struct
from pathlib import Path
from types import SimpleNamespace

import pytest

from ablation.core.apk_parser import _parse_dex
from ablation.analyzers.apk_jni_mapper import JNIBinding, JNIGraph, canonical_jni_names, valid_method_signature
from ablation.analyzers.cross_layer_taint import CrossLayerTaintAnalyzer
from ablation.analyzers.dex_decompiler import DEXDecompiler


def _uleb(value):
    out = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        out.append(byte | (0x80 if value else 0))
        if not value:
            return bytes(out)


def _sample_dex():
    strings = [
        "LExample;", "Ljava/lang/Object;", "[B", "V", "I",
        "Ljava/io/InputStream;", "VL", "V", "IL", "Example.java",
        "nativeData", "flow", "read",
    ]
    types = [0, 1, 2, 3, 4, 5]
    protos = [(6, 3, 1), (7, 3, 0), (8, 4, 1)]
    methods = [(0, 0, 10), (0, 1, 11), (5, 2, 12)]
    string_count = len(strings)
    header_size = 0x70
    string_off = header_size
    type_off = string_off + string_count * 4
    proto_off = type_off + len(types) * 4
    method_off = proto_off + len(protos) * 12
    class_off = method_off + len(methods) * 8
    data_off = class_off + 32
    data = bytearray()
    string_offsets = []
    for value in strings:
        string_offsets.append(data_off + len(data))
        encoded = value.encode("utf-8")
        data += _uleb(len(value)) + encoded + b"\x00"
    while len(data) % 4:
        data.append(0)
    byte_array_list = data_off + len(data)
    data += struct.pack("<IH", 1, 2) + b"\x00\x00"
    while len(data) % 4:
        data.append(0)
    code_off = data_off + len(data)
    instructions = [
        0x1012, 0x0023, 0x0002,
        0x0122, 0x0005,
        0x206E, 0x0002, 0x0001,
        0x010A,
        0x1071, 0x0000, 0x0000,
        0x000E,
    ]
    data += struct.pack("<HHHHII", 2, 0, 2, 0, 0, len(instructions))
    data += struct.pack("<13H", *instructions)
    class_data_off = data_off + len(data)
    class_data = bytearray(_uleb(0) + _uleb(0) + _uleb(2) + _uleb(0))
    class_data += _uleb(0) + _uleb(0x109) + _uleb(0)
    class_data += _uleb(1) + _uleb(0x9) + _uleb(code_off)
    data += class_data
    file_size = data_off + len(data)
    output = bytearray(file_size)
    output[:8] = b"dex\n035\x00"
    struct.pack_into("<I", output, 32, file_size)
    struct.pack_into("<I", output, 36, 0x70)
    struct.pack_into("<I", output, 40, 0x12345678)
    struct.pack_into("<I", output, 52, data_off)
    struct.pack_into("<I", output, 56, string_count)
    struct.pack_into("<I", output, 60, string_off)
    struct.pack_into("<I", output, 64, len(types))
    struct.pack_into("<I", output, 68, type_off)
    struct.pack_into("<I", output, 72, len(protos))
    struct.pack_into("<I", output, 76, proto_off)
    struct.pack_into("<I", output, 88, len(methods))
    struct.pack_into("<I", output, 92, method_off)
    struct.pack_into("<I", output, 96, 1)
    struct.pack_into("<I", output, 100, class_off)
    struct.pack_into("<I", output, 104, len(data))
    struct.pack_into("<I", output, 108, data_off)
    for index, offset in enumerate(string_offsets):
        struct.pack_into("<I", output, string_off + index * 4, offset)
    for index, string_idx in enumerate(types):
        struct.pack_into("<I", output, type_off + index * 4, string_idx)
    proto_offsets = [byte_array_list, 0, byte_array_list]
    for index, (shorty, returns, _) in enumerate(protos):
        struct.pack_into("<III", output, proto_off + index * 12, shorty, returns, proto_offsets[index])
    for index, (class_idx, proto_idx, name_idx) in enumerate(methods):
        struct.pack_into("<HHI", output, method_off + index * 8, class_idx, proto_idx, name_idx)
    struct.pack_into("<8I", output, class_off, 0, 1, 1, 0, 9, 0, class_data_off, 0)
    output[data_off:] = data
    return bytes(output)


def test_dex_decompiler_models_native_and_code_methods():
    dec = DEXDecompiler(_parse_dex(_sample_dex()))
    methods = {method.name: method for method in dec.iter_methods()}
    assert methods["nativeData"].is_native
    assert methods["flow"].code_off
    assert "nativeData([B)V" in methods["nativeData"].descriptor
    assert "Example.nativeData(v0);" in dec.decompile_method(methods["flow"])
    assert [call.target_idx for call in dec.calls(methods["flow"])] == [2, 0]


def test_cross_layer_dex_taint_reaches_native_declaration():
    dec = DEXDecompiler(_parse_dex(_sample_dex()))
    native = next(dec.iter_native_methods())
    binding = JNIBinding(
        method_idx=native.method_idx,
        java_method=native.descriptor,
        library="libsample.so",
        library_entry="sample.apk!/lib/armeabi-v7a/libsample.so",
        native_address=0x1000,
        native_name="Java_Example_nativeData",
        binding_kind="canonical",
        confidence="exact",
    )
    mapper = SimpleNamespace(
        decompilers=[dec],
        graph=JNIGraph(bindings=[binding]),
        libraries={},
    )
    analyzer = CrossLayerTaintAnalyzer(mapper)
    analyzer._initialize()
    analyzer._propagate_dex()
    entries = analyzer._native_entry_flows()
    flow = analyzer.report.native_entry_flows[0]
    assert flow["source_kind"] == "network"
    assert flow["java_argument"] == 0
    assert entries[("libsample.so", native.method_idx)][0]


def test_jni_name_and_signature_decoding():
    dec = DEXDecompiler(_parse_dex(_sample_dex()))
    native = next(dec.iter_native_methods())
    assert canonical_jni_names(native)[0] == "Java_Example_nativeData"
    assert valid_method_signature("([B)V")
    assert valid_method_signature("(I[[Ljava/lang/String;)J")
    assert not valid_method_signature("([B")
    assert not valid_method_signature("not-a-signature")


def test_byte_backed_elf_disassembler():
    binary = Path("/usr/bin/ls")
    if not binary.exists():
        return
    from ablation.analyzers.elf_disassembler import ELFDisassembler

    elf = ELFDisassembler.from_bytes(binary.read_bytes(), binary.name)
    instructions = elf.disassemble(elf.elf.header["e_entry"], 32)
    assert elf.architecture == "x86_64"
    assert instructions
    assert instructions[0].address == elf.elf.header["e_entry"]


def test_apk_member_and_uleb_limits():
    import io
    import zipfile
    from ablation.core.apk_parser import APKParser, _uleb128

    stream = io.BytesIO()
    with zipfile.ZipFile(stream, "w") as archive:
        archive.writestr("payload.bin", b"12345")
    with APKParser.from_bytes(stream.getvalue()) as apk:
        with pytest.raises(ValueError, match="exceeds the 4-byte limit"):
            apk.read_file("payload.bin", max_size=4)
    with pytest.raises(ValueError, match="exceeds 32 bits"):
        _uleb128(b"\x80\x80\x80\x80\x80\x00", 0)


def test_xapk_member_limit(tmp_path):
    import zipfile
    from ablation.core.android_package import AndroidPackage

    target = tmp_path / "limited.xapk"
    with zipfile.ZipFile(target, "w") as archive:
        archive.writestr("base.apk", b"more-than-four-bytes")
        archive.writestr("manifest.json", '{"split_apks":[{"file":"base.apk","id":"base"}]}')
    with AndroidPackage.from_path(target, max_apk_bytes=4) as package:
        with pytest.raises(ValueError, match="exceeds the 4-byte limit"):
            package.read_apk("base.apk")


def _make_arm64_so(export_name: str, code: bytes, plt_symbol: str) -> bytes:
    """Build a minimal valid EM_AARCH64 ELF64 shared library with .text, .plt, .dynsym, .rela.plt."""
    text_va = 0x800
    plt_va = 0x900
    dynsym_va = 0xA00
    dynstr_va = 0xB00
    rela_va = 0xC00
    shstr_va = 0xD00
    shoff = 0xE00
    total_size = shoff + 7 * 64

    buf = bytearray(total_size)
    # .text
    buf[text_va:text_va + len(code)] = code
    # .plt: adrp x16, #0x1000; ldr x17, [x16]; add x16, x16, #0; br x17
    plt_code = struct.pack("<4I", 0xB0000010, 0xF9400211, 0x91000210, 0xD61F0220)
    buf[plt_va:plt_va + len(plt_code)] = plt_code

    # .dynstr
    dynstr = bytearray(b"\x00")
    exp_off = len(dynstr)
    dynstr += export_name.encode("ascii") + b"\x00"
    plt_off = len(dynstr)
    dynstr += plt_symbol.encode("ascii") + b"\x00"
    buf[dynstr_va:dynstr_va + len(dynstr)] = dynstr

    # .dynsym (3 x 24 bytes: NULL, export, plt_import)
    dynsym = bytearray(24)
    dynsym += struct.pack("<IBBHQQ", exp_off, 0x12, 0, 1, text_va, len(code))
    dynsym += struct.pack("<IBBHQQ", plt_off, 0x12, 0, 0, 0, 0)
    buf[dynsym_va:dynsym_va + len(dynsym)] = dynsym

    # .rela.plt (1 x 24 bytes: GOT=0x1000, sym=2, R_AARCH64_JUMP_SLOT=1026)
    rela = struct.pack("<QQq", 0x1000, (2 << 32) | 1026, 0)
    buf[rela_va:rela_va + len(rela)] = rela

    # .shstrtab
    sec_names = ["", ".text", ".plt", ".dynsym", ".dynstr", ".rela.plt", ".shstrtab"]
    shstr = bytearray()
    sec_name_offs = []
    for name in sec_names:
        sec_name_offs.append(len(shstr))
        shstr += name.encode("ascii") + b"\x00"
    buf[shstr_va:shstr_va + len(shstr)] = shstr

    # ELF64 header
    e_ident = b"\x7fELF\x02\x01\x01" + b"\x00" * 9
    struct.pack_into(
        "<16sHHIQQQIHHHHHH",
        buf,
        0,
        e_ident,
        3,          # ET_DYN
        183,        # EM_AARCH64
        1,
        text_va,
        64,         # e_phoff
        shoff,      # e_shoff
        0,
        64,         # e_ehsize
        56,         # e_phentsize
        1,          # e_phnum
        64,         # e_shentsize
        7,          # e_shnum
        6,          # e_shstrndx
    )
    # Single PT_LOAD segment covering entire image
    struct.pack_into("<IIQQQQQQ", buf, 64, 1, 5, 0, 0, 0, total_size, total_size, 0x1000)

    # Section headers
    shdrs = [
        (sec_name_offs[0], 0, 0, 0, 0, 0, 0, 0, 0, 0),
        (sec_name_offs[1], 1, 6, text_va, text_va, len(code), 0, 0, 4, 0),
        (sec_name_offs[2], 1, 6, plt_va, plt_va, len(plt_code), 0, 0, 16, 16),
        (sec_name_offs[3], 11, 2, dynsym_va, dynsym_va, len(dynsym), 4, 1, 8, 24),
        (sec_name_offs[4], 3, 2, dynstr_va, dynstr_va, len(dynstr), 0, 0, 1, 0),
        (sec_name_offs[5], 4, 2, rela_va, rela_va, len(rela), 3, 2, 8, 24),
        (sec_name_offs[6], 3, 0, 0, shstr_va, len(shstr), 0, 0, 1, 0),
    ]
    for idx, sh in enumerate(shdrs):
        struct.pack_into("<IIQQQQIIQQ", buf, shoff + idx * 64, *sh)
    return bytes(buf)


def _make_arm32_so(export_name: str, code: bytes, plt_symbol: str) -> bytes:
    """Build a minimal valid EM_ARM ELF32 shared library with .text, .plt, .dynsym, .rel.plt."""
    text_va = 0x400
    plt_va = 0x500
    dynsym_va = 0x600
    dynstr_va = 0x700
    rel_va = 0x800
    shstr_va = 0x900
    shoff = 0xA00
    total_size = shoff + 7 * 40

    buf = bytearray(total_size)
    buf[text_va:text_va + len(code)] = code
    # ARM32 PLT stub at 0x500 targeting GOT 0x1000:
    #   add ip, pc, #0x0       (ip = 0x508)
    #   add ip, ip, #0xaf8     (not rotated: use 0x508 + 0xaf8 -> 0x1000: add ip, pc, #0; add ip, ip, #0xa00; ldr pc, [ip, #0xf8]!)
    #   0xe28fc600 = add ip, pc, #0
    #   0xe28cca0a = add ip, ip, #0xa00  (0x0a ror 24 = 0xa00? Wait: rot=12 -> 0xa00 = 10<<8 -> rot=12 (24 bits right = 8 left) -> imm12 = 0xc0a -> 0xe28ccc0a)
    #   0xe5bcf0f8 = ldr pc, [ip, #0xf8]!
    plt_code = struct.pack("<3I", 0xE28FC600, 0xE28CCC0A, 0xE5BCF0F8)
    buf[plt_va:plt_va + len(plt_code)] = plt_code

    dynstr = bytearray(b"\x00")
    exp_off = len(dynstr)
    dynstr += export_name.encode("ascii") + b"\x00"
    plt_off = len(dynstr)
    dynstr += plt_symbol.encode("ascii") + b"\x00"
    buf[dynstr_va:dynstr_va + len(dynstr)] = dynstr

    # .dynsym (3 x 16 bytes)
    dynsym = bytearray(16)
    dynsym += struct.pack("<IIIBBH", exp_off, text_va, len(code), 0x12, 0, 1)
    dynsym += struct.pack("<IIIBBH", plt_off, 0, 0, 0x12, 0, 0)
    buf[dynsym_va:dynsym_va + len(dynsym)] = dynsym

    # .rel.plt (1 x 8 bytes: GOT=0x1000, sym=2, R_ARM_JUMP_SLOT=22)
    rel = struct.pack("<II", 0x1000, (2 << 8) | 22)
    buf[rel_va:rel_va + len(rel)] = rel

    sec_names = ["", ".text", ".plt", ".dynsym", ".dynstr", ".rel.plt", ".shstrtab"]
    shstr = bytearray()
    sec_name_offs = []
    for name in sec_names:
        sec_name_offs.append(len(shstr))
        shstr += name.encode("ascii") + b"\x00"
    buf[shstr_va:shstr_va + len(shstr)] = shstr

    e_ident = b"\x7fELF\x01\x01\x01" + b"\x00" * 9
    struct.pack_into(
        "<16sHHIIIIIHHHHHH",
        buf,
        0,
        e_ident,
        3,       # ET_DYN
        40,      # EM_ARM
        1,
        text_va,
        52,      # e_phoff
        shoff,   # e_shoff
        0x05000000,
        52,      # e_ehsize
        32,      # e_phentsize
        1,       # e_phnum
        40,      # e_shentsize
        7,       # e_shnum
        6,       # e_shstrndx
    )
    struct.pack_into("<IIIIIIII", buf, 52, 1, 0, 0, 0, total_size, total_size, 5, 0x1000)

    shdrs = [
        (sec_name_offs[0], 0, 0, 0, 0, 0, 0, 0, 0, 0),
        (sec_name_offs[1], 1, 6, text_va, text_va, len(code), 0, 0, 4, 0),
        (sec_name_offs[2], 1, 6, plt_va, plt_va, len(plt_code), 0, 0, 4, 4),
        (sec_name_offs[3], 11, 2, dynsym_va, dynsym_va, len(dynsym), 4, 1, 4, 16),
        (sec_name_offs[4], 3, 2, dynstr_va, dynstr_va, len(dynstr), 0, 0, 1, 0),
        (sec_name_offs[5], 9, 2, rel_va, rel_va, len(rel), 3, 2, 4, 8),
        (sec_name_offs[6], 3, 0, 0, shstr_va, len(shstr), 0, 0, 1, 0),
    ]
    for idx, sh in enumerate(shdrs):
        struct.pack_into("<IIIIIIIIII", buf, shoff + idx * 40, *sh)
    return bytes(buf)


def _sample_second_dex_native_only():
    """Second DEX defining LHelper;->extraNative([B)V at method_idx=0 to test multi-DEX collisions."""
    strings = ["LHelper;", "Ljava/lang/Object;", "[B", "V", "VL", "Helper.java", "extraNative"]
    types = [0, 1, 2, 3]
    protos = [(4, 3, 1)]
    methods = [(0, 0, 6)]
    header_size = 0x70
    string_off = header_size
    type_off = string_off + len(strings) * 4
    proto_off = type_off + len(types) * 4
    method_off = proto_off + len(protos) * 12
    class_off = method_off + len(methods) * 8
    data_off = class_off + 32
    data = bytearray()
    string_offsets = []
    for value in strings:
        string_offsets.append(data_off + len(data))
        encoded = value.encode("utf-8")
        data += _uleb(len(value)) + encoded + b"\x00"
    while len(data) % 4:
        data.append(0)
    byte_array_list = data_off + len(data)
    data += struct.pack("<IH", 1, 2) + b"\x00\x00"
    while len(data) % 4:
        data.append(0)
    class_data_off = data_off + len(data)
    class_data = bytearray(_uleb(0) + _uleb(0) + _uleb(1) + _uleb(0))
    class_data += _uleb(0) + _uleb(0x109) + _uleb(0)
    data += class_data
    file_size = data_off + len(data)
    output = bytearray(file_size)
    output[:8] = b"dex\n035\x00"
    struct.pack_into("<I", output, 32, file_size)
    struct.pack_into("<I", output, 36, 0x70)
    struct.pack_into("<I", output, 40, 0x12345678)
    struct.pack_into("<I", output, 52, data_off)
    struct.pack_into("<I", output, 56, len(strings))
    struct.pack_into("<I", output, 60, string_off)
    struct.pack_into("<I", output, 64, len(types))
    struct.pack_into("<I", output, 68, type_off)
    struct.pack_into("<I", output, 72, len(protos))
    struct.pack_into("<I", output, 76, proto_off)
    struct.pack_into("<I", output, 88, len(methods))
    struct.pack_into("<I", output, 92, method_off)
    struct.pack_into("<I", output, 96, 1)
    struct.pack_into("<I", output, 100, class_off)
    struct.pack_into("<I", output, 104, len(data))
    struct.pack_into("<I", output, 108, data_off)
    for index, offset in enumerate(string_offsets):
        struct.pack_into("<I", output, string_off + index * 4, offset)
    for index, string_idx in enumerate(types):
        struct.pack_into("<I", output, type_off + index * 4, string_idx)
    struct.pack_into("<III", output, proto_off, 4, 3, byte_array_list)
    struct.pack_into("<HHI", output, method_off, 0, 0, 6)
    struct.pack_into("<8I", output, class_off, 0, 1, 1, 0, 5, 0, class_data_off, 0)
    output[data_off:] = data
    return bytes(output)


def test_jni_mapper_supports_multidex_and_is_repeatable():
    import io
    import zipfile
    from ablation.core.apk_parser import APKParser
    from ablation.analyzers.apk_jni_mapper import APKJNIMapper

    def apk_bytes(multidex):
        stream = io.BytesIO()
        with zipfile.ZipFile(stream, "w") as archive:
            archive.writestr("classes.dex", _sample_dex())
            if multidex:
                archive.writestr("classes2.dex", _sample_second_dex_native_only())
        return stream.getvalue()

    class Package:
        def __init__(self, data):
            self.data = data

        def iter_apks(self):
            return iter([APKParser.from_bytes(self.data)])

        def iter_native_libraries(self, abi=""):
            return iter([])

    multi_graph = APKJNIMapper(Package(apk_bytes(True))).analyze()
    assert multi_graph.dex_count == 2
    assert len(multi_graph.unresolved_native_methods) == 2
    assert "LExample;->nativeData([B)V" in multi_graph.unresolved_native_methods
    assert "LHelper;->extraNative([B)V" in multi_graph.unresolved_native_methods

    mapper = APKJNIMapper(Package(apk_bytes(False)))
    first = mapper.analyze()
    second = mapper.analyze()
    assert first.dex_count == 1
    assert len(first.unresolved_native_methods) == 1
    assert len(second.unresolved_native_methods) == 1
    assert not second.bindings


def test_arm64_abi_priority_plt_and_cross_so_taint(tmp_path):
    import zipfile
    from ablation.analyzers.apk_jni_mapper import APKJNIMapper
    from ablation.analyzers.cross_layer_taint import CrossLayerTaintAnalyzer
    from ablation.analyzers.elf_disassembler import ELFDisassembler

    # libjni.so (ARM64): mov x19, x0; mov x1, x2; blr x8; bl helper_parse@plt; ret
    jni_code64 = struct.pack("<5I", 0xAA0003F3, 0xAA0203E1, 0xD63F0100, 0x9400003D, 0xD65F03C0)
    # libhelper.so (ARM64): mov x1, x0; bl memcpy@plt; ret
    helper_code64 = struct.pack("<3I", 0xAA0003E1, 0x9400003F, 0xD65F03C0)
    # libjni.so (ARM32): mov r1, r2; bl memcpy@plt (0x404 -> 0x500 = +0xfc -> offset=(0xfc-8)>>2=0x3d -> 0xeb00003d); bx lr
    jni_code32 = struct.pack("<3I", 0xE1A01002, 0xEB00003D, 0xE12FFF1E)

    libjni64 = _make_arm64_so("Java_Example_nativeData", jni_code64, "helper_parse")
    libhelper64 = _make_arm64_so("helper_parse", helper_code64, "memcpy")
    libjni32 = _make_arm32_so("Java_Example_nativeData", jni_code32, "memcpy")

    # Verify ARM64 PLT resolution directly
    elf64 = ELFDisassembler.from_bytes(libjni64, "libjni.so")
    assert elf64.plt_symbols() == {0x900: "helper_parse"}

    apk_path = tmp_path / "pixel_multi_abi.apk"
    with zipfile.ZipFile(apk_path, "w") as zf:
        zf.writestr("AndroidManifest.xml", b"dummy")
        zf.writestr("classes.dex", _sample_dex())
        zf.writestr("classes2.dex", _sample_second_dex_native_only())
        # Place arm64-v8a FIRST and armeabi-v7a SECOND to verify armeabi-v7a no longer overwrites arm64-v8a
        zf.writestr("lib/arm64-v8a/libjni.so", libjni64)
        zf.writestr("lib/arm64-v8a/libhelper.so", libhelper64)
        zf.writestr("lib/armeabi-v7a/libjni.so", libjni32)

    with APKJNIMapper.from_path(apk_path) as mapper:
        graph = mapper.analyze()
        assert graph.selected_abi == "arm64-v8a"
        assert graph.available_abis == ["arm64-v8a", "armeabi-v7a"]
        assert graph.dex_count == 2
        assert len(graph.bindings) == 1
        assert graph.bindings[0].abi == "arm64-v8a"
        assert graph.bindings[0].library_entry.endswith("lib/arm64-v8a/libjni.so")
        cross_edges = [e for e in graph.native_edges if e.cross_library]
        assert len(cross_edges) == 1
        assert cross_edges[0].target_library == "libhelper.so"
        assert cross_edges[0].target_name == "helper_parse"

        report = CrossLayerTaintAnalyzer(mapper, native_depth=4).analyze()
        assert report.native_sink_surface
        assert any(
            s["sink"] == "memcpy" and s["target_library"] == "libhelper.so" and s["hops"] == 2
            for s in report.native_sink_surface
        )
        assert report.findings
        finding = report.findings[0]
        assert finding.source_kind == "network"
        assert finding.sink_kind == "memory"
        assert "libhelper.so!memcpy" in finding.sink
        assert any("libhelper.so!helper_parse" in step for step in finding.native_path)

    # Explicit ABI override to armeabi-v7a + fixed ARM32 canonical register taint
    with APKJNIMapper.from_path(apk_path, abi="armeabi-v7a") as mapper32:
        graph32 = mapper32.analyze()
        assert graph32.selected_abi == "armeabi-v7a"
        assert graph32.bindings[0].abi == "armeabi-v7a"
        report32 = CrossLayerTaintAnalyzer(mapper32, native_depth=3).analyze()
        assert any(f.sink_kind == "memory" and "memcpy" in f.sink for f in report32.findings)


def test_manifest_component_provider_and_disabled_guards():
    from ablation.core.apk_parser import ComponentInfo, ManifestInfo

    guarded_provider = ComponentInfo(
        tag="provider",
        name="com.example.ConfProvider",
        exported=True,
        permission=None,
        read_permission="com.example.READ",
        write_permission="com.example.WRITE",
    )
    disabled_receiver = ComponentInfo(
        tag="receiver",
        name="com.example.DisabledReceiver",
        exported=True,
        permission=None,
        enabled=False,
    )
    unguarded_receiver = ComponentInfo(
        tag="receiver",
        name="com.example.DebugReceiver",
        exported=True,
        permission=None,
    )
    mf = ManifestInfo(
        package="com.example",
        version_name="1.0",
        version_code=1,
        min_sdk=30,
        target_sdk=37,
        components=[guarded_provider, disabled_receiver, unguarded_receiver],
    )
    assert [c.name for c in mf.exported_components()] == [
        "com.example.ConfProvider",
        "com.example.DebugReceiver",
    ]
    assert [c.name for c in mf.unguarded_exported_components()] == [
        "com.example.DebugReceiver",
    ]
    mf_app_guarded = ManifestInfo(
        package="com.example",
        version_name="1.0",
        version_code=1,
        min_sdk=30,
        target_sdk=37,
        components=[unguarded_receiver],
        application_permission="com.example.APP_PERM",
    )
    assert mf_app_guarded.unguarded_exported_components() == []


def test_dex_22c_format_decodes_w1_ref_idx():
    from ablation.analyzers.dex_disasm import _decode_fmt

    # Format 22c: B|A|op CCCC (2 code units: w0=0x2154 -> iget-object v1, v2; w1=0x0007 -> field@7)
    # Append a decoy 3rd word (0xBEEF) to prove w(1) is used and NOT w(2)
    raw = struct.pack("<HHH", 0x2154, 0x0007, 0xBEEF)
    insn = _decode_fmt(raw, 0, 0, 0x54, "iget-object", "22c", 0x21, 3)
    assert insn.regs == [1, 2]
    assert insn.ref_idx == 7


def _make_arm64_rela_dynamic_jni_so(method_name: str, signature: str, code: bytes) -> bytes:
    """Build a minimal ARM64 PIE ELF whose JNINativeMethod table uses R_AARCH64_RELATIVE in .rela.dyn."""
    text_va = 0x800
    rodata_va = 0x900
    relro_va = 0xA00
    rela_va = 0xB00
    shstr_va = 0xC00
    shoff = 0xD00
    total_size = shoff + 6 * 64

    buf = bytearray(total_size)
    buf[text_va:text_va + len(code)] = code

    # Put method name and JNI signature in .rodata
    ro = bytearray()
    name_va = rodata_va + len(ro)
    ro += method_name.encode("ascii") + b"\x00"
    sig_va = rodata_va + len(ro)
    ro += signature.encode("ascii") + b"\x00"
    buf[rodata_va:rodata_va + len(ro)] = ro

    # .data.rel.ro stays ALL ZEROS (3 x 8 bytes = 24 bytes) -- real pointers live in .rela.dyn!
    # .rela.dyn: 3 R_AARCH64_RELATIVE (type=1027) entries at relro_va, +8, +16
    rela = (
        struct.pack("<QQq", relro_va, 1027, name_va)
        + struct.pack("<QQq", relro_va + 8, 1027, sig_va)
        + struct.pack("<QQq", relro_va + 16, 1027, text_va)
    )
    buf[rela_va:rela_va + len(rela)] = rela

    sec_names = ["", ".text", ".rodata", ".data.rel.ro", ".rela.dyn", ".shstrtab"]
    shstr = bytearray()
    sec_offs = []
    for s in sec_names:
        sec_offs.append(len(shstr))
        shstr += s.encode("ascii") + b"\x00"
    buf[shstr_va:shstr_va + len(shstr)] = shstr

    e_ident = b"\x7fELF\x02\x01\x01" + b"\x00" * 9
    struct.pack_into(
        "<16sHHIQQQIHHHHHH",
        buf,
        0,
        e_ident, 3, 183, 1, text_va, 64, shoff, 0, 64, 56, 1, 64, 6, 5,
    )
    struct.pack_into("<IIQQQQQQ", buf, 64, 1, 5, 0, 0, 0, total_size, total_size, 0x1000)
    shdrs = [
        (sec_offs[0], 0, 0, 0, 0, 0, 0, 0, 0, 0),
        (sec_offs[1], 1, 6, text_va, text_va, len(code), 0, 0, 4, 0),
        (sec_offs[2], 1, 2, rodata_va, rodata_va, len(ro), 0, 0, 1, 0),
        (sec_offs[3], 1, 3, relro_va, relro_va, 24, 0, 0, 8, 0),
        (sec_offs[4], 4, 2, rela_va, rela_va, len(rela), 0, 0, 8, 24),
        (sec_offs[5], 3, 0, 0, shstr_va, len(shstr), 0, 0, 1, 0),
    ]
    for idx, sh in enumerate(shdrs):
        struct.pack_into("<IIQQQQIIQQ", buf, shoff + idx * 64, *sh)
    return bytes(buf)


def test_arm64_rela_relative_dynamic_jni_recovery(tmp_path):
    import zipfile
    from ablation.analyzers.apk_jni_mapper import APKJNIMapper
    from ablation.analyzers.android_audit import audit_elf_hardening, audit_hardening_target

    # ret = 0xd65f03c0; also embed a paciasp + bti c to test hardening counters
    code = struct.pack("<3I", 0xD503233F, 0xD503245F, 0xD65F03C0)
    so_bytes = _make_arm64_rela_dynamic_jni_so("nativeData", "([B)V", code)

    hardening = audit_elf_hardening(so_bytes, name="libdyn.so")
    assert hardening["arch"] == "arm64"
    assert hardening["pac_insns"] == 1
    assert hardening["bti_insns"] == 1

    apk_path = tmp_path / "rela_dyn.apk"
    with zipfile.ZipFile(apk_path, "w") as zf:
        zf.writestr("AndroidManifest.xml", b"dummy")
        zf.writestr("classes.dex", _sample_dex())
        zf.writestr("lib/arm64-v8a/libdyn.so", so_bytes)

    with APKJNIMapper.from_path(apk_path) as mapper:
        graph = mapper.analyze()
        assert len(graph.bindings) == 1
        assert graph.bindings[0].binding_kind == "JNINativeMethod"
        assert graph.bindings[0].native_address == 0x800
        assert not graph.unresolved_native_methods

    h_report = audit_hardening_target(apk_path)
    assert h_report["library_count"] == 1
    assert h_report["libraries"][0]["pac_insns"] == 1


def test_dex_lifter_isolates_registers_across_return_and_decodes_switch():
    from ablation.analyzers.dex_lifter import _decode_switch_payload, _merge_block_states, RegVal

    # 1. Verify merge demotes conflicting branch constants back to canonical parameter name
    init_params = {2: RegVal("Context", "p1", True)}
    dead_branch = {2: RegVal("String", '" is unknown "', True)}
    live_branch = {2: RegVal("Context", "p1", True)}
    merged = _merge_block_states([dead_branch, live_branch], init_params, lambda r: f"r{r}")
    assert merged[2].expr == "p1"
    # After unconditional return with no incoming branch, fallback restores initial params
    fallback = _merge_block_states([], init_params, lambda r: f"r{r}")
    assert fallback[2].expr == "p1"

    # 2. Verify packed-switch and sparse-switch payload decoding
    # Fake DEX buffer: 16-byte code_item header + 4 CU (8 bytes) before payload at CU 4
    packed_payload = struct.pack("<HHi2i", 0x0100, 2, 10, 5, 9)
    fake_dex = SimpleNamespace(_data=b"\x00" * (16 + 8) + packed_payload)
    cases = _decode_switch_payload(fake_dex, code_off=0, switch_cu=1, payload_cu=4)
    assert cases == [(10, 6), (11, 10)]

    sparse_payload = struct.pack("<HH2i2i", 0x0200, 2, -5, 42, 3, 7)
    fake_dex_sparse = SimpleNamespace(_data=b"\x00" * (16 + 8) + sparse_payload)
    sparse_cases = _decode_switch_payload(fake_dex_sparse, code_off=0, switch_cu=2, payload_cu=4)
    assert sparse_cases == [(-5, 5), (42, 9)]


def test_cross_layer_field_taint_and_worklist():
    from ablation.analyzers.cross_layer_taint import CrossLayerTaintAnalyzer, _ENTRY_SOURCES

    assert "onStartCommand" in _ENTRY_SOURCES
    assert "query" in _ENTRY_SOURCES
    assert "call" in _ENTRY_SOURCES
    assert "onMessageReceived" in _ENTRY_SOURCES

    # Verify worklist converges cleanly on the standard sample DEX
    dec = DEXDecompiler(_parse_dex(_sample_dex()))
    native = next(dec.iter_native_methods())
    binding = JNIBinding(
        method_idx=native.method_idx,
        java_method=native.descriptor,
        library="libsample.so",
        library_entry="sample.apk!/lib/arm64-v8a/libsample.so",
        native_address=0x1000,
        native_name="Java_Example_nativeData",
        binding_kind="canonical",
        confidence="exact",
        abi="arm64-v8a",
    )
    mapper = SimpleNamespace(decompilers=[dec], graph=JNIGraph(bindings=[binding]), libraries={})
    report = CrossLayerTaintAnalyzer(mapper).analyze()
    assert len(report.native_entry_flows) == 1
    assert not report.warnings
    # Gap #17: verify ContentProvider entrypoints require Android Uri/Bundle parameter prefix
    assert _ENTRY_SOURCES["delete"][2] == ("Landroid/net/Uri;",)
    assert _ENTRY_SOURCES["query"][2] == ("Landroid/net/Uri;",)
    assert _ENTRY_SOURCES["call"][2] == ("Ljava/lang/String;", "Ljava/lang/String;", "Landroid/os/Bundle;")


def test_android_decompile_cli_searches_multidex_automatically(tmp_path, capsys):
    import zipfile
    import ablation.cli as cli

    apk_path = tmp_path / "multidex_decompile.apk"
    with zipfile.ZipFile(apk_path, "w") as zf:
        zf.writestr("AndroidManifest.xml", b"dummy")
        zf.writestr("classes.dex", _sample_dex())
        zf.writestr("classes2.dex", _sample_second_dex_native_only())

    # LHelper; only exists in classes2.dex -- default --dex None must locate it automatically
    cli.cmd_android(SimpleNamespace(
        android_command="decompile",
        package=str(apk_path),
        apk_name=None,
        dex=None,
        class_name="Helper",
        method="extraNative",
        output=None,
    ))
    out = capsys.readouterr().out
    assert "extraNative(byte[] p0);" in out


def _sleb128(value: int) -> bytes:
    out = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        done = (value == 0 and (byte & 0x40) == 0) or (value == -1 and (byte & 0x40) != 0)
        if not done:
            byte |= 0x80
        out.append(byte)
        if done:
            return bytes(out)


def test_aps2_packed_relocations_and_gnu_debugdata_recovery():
    import lzma
    from ablation.analyzers.elf_disassembler import ELFDisassembler, _iter_aps2_relocations

    # 1. Verify APS2 SLEB128 relocation stream decoder (3 R_AARCH64_RELATIVE entries)
    stream = bytearray(b"APS2")
    stream += _sleb128(3)          # num_relocs = 3
    stream += _sleb128(0x1000)     # base r_offset = 0x1000
    stream += _sleb128(3)          # group_size = 3
    stream += _sleb128(1 | 2 | 8)  # grouped_by_info | grouped_by_offset_delta | has_addend
    stream += _sleb128(8)          # offset_delta = 8
    stream += _sleb128(1027)       # R_AARCH64_RELATIVE
    stream += _sleb128(0x900)      # addend 1 = 0x900
    stream += _sleb128(0x20)       # addend 2 = 0x920
    stream += _sleb128(-0x120)     # addend 3 = 0x800
    decoded = list(_iter_aps2_relocations(bytes(stream)))
    assert decoded == [
        (0x1008, 1027, 0x900),
        (0x1010, 1027, 0x920),
        (0x1018, 1027, 0x800),
    ]

    # 2. Verify .gnu_debugdata XZ MiniDebugInfo recovers stripped internal symbol without polluting exports()
    inner_code = struct.pack("<I", 0xD65F03C0)
    inner_elf = _make_arm64_so("internal_secret_fn", inner_code, "memcpy")
    compressed = lzma.compress(inner_elf)
    # Build outer stripped ARM64 ELF containing .text + .gnu_debugdata + .shstrtab
    text_va = 0x800
    dbg_off = 0x900
    shstr_off = dbg_off + len(compressed)
    sec_names = ["", ".text", ".gnu_debugdata", ".shstrtab"]
    shstr = bytearray()
    sec_offs = []
    for name in sec_names:
        sec_offs.append(len(shstr))
        shstr += name.encode("ascii") + b"\x00"
    shoff = (shstr_off + len(shstr) + 7) & ~7
    total = shoff + 4 * 64
    buf = bytearray(total)
    buf[text_va:text_va + len(inner_code)] = inner_code
    buf[dbg_off:dbg_off + len(compressed)] = compressed
    buf[shstr_off:shstr_off + len(shstr)] = shstr
    e_ident = b"\x7fELF\x02\x01\x01" + b"\x00" * 9
    struct.pack_into("<16sHHIQQQIHHHHHH", buf, 0, e_ident, 3, 183, 1, text_va, 64, shoff, 0, 64, 56, 1, 64, 4, 3)
    struct.pack_into("<IIQQQQQQ", buf, 64, 1, 5, 0, 0, 0, total, total, 0x1000)
    shdrs = [
        (sec_offs[0], 0, 0, 0, 0, 0, 0, 0, 0, 0),
        (sec_offs[1], 1, 6, text_va, text_va, len(inner_code), 0, 0, 4, 0),
        (sec_offs[2], 1, 0, 0, dbg_off, len(compressed), 0, 0, 1, 0),
        (sec_offs[3], 3, 0, 0, shstr_off, len(shstr), 0, 0, 1, 0),
    ]
    for idx, sh in enumerate(shdrs):
        struct.pack_into("<IIQQQQIIQQ", buf, shoff + idx * 64, *sh)
    outer = ELFDisassembler.from_bytes(bytes(buf), "stripped.so")
    assert outer.symbol_name(0x800) == "internal_secret_fn"
    assert "internal_secret_fn" not in outer.exports()


def test_apex_dex_jar_and_network_security_config_audit(tmp_path):
    import zipfile
    from ablation.core.android_package import AndroidPackage
    from ablation.analyzers.android_audit import audit_apk_manifest, _audit_network_security_configs
    from ablation.core.apk_parser import APKParser

    # 1. Verify standalone DEX JAR (no AndroidManifest.xml, like /apex/*/javalib/*.jar)
    jar_path = tmp_path / "service-npumanager.jar"
    with zipfile.ZipFile(jar_path, "w") as zf:
        zf.writestr("classes.dex", _sample_dex())
    with AndroidPackage.from_path(jar_path) as pkg:
        inv = pkg.to_dict()
        assert inv["format"] == "jar"
        assert inv["apks"][0]["dex_files"] == ["classes.dex"]
        assert inv["apks"][0]["error"] == ""
        mf_audit = audit_apk_manifest(pkg)
        assert mf_audit["format"] == "jar"
        assert mf_audit["apks"][0]["dex_only_jar"] is True

    # 2. Verify plaintext/decoded res/xml/network_security_config.xml auditing
    nsc_xml = (
        '<network-security-config>'
        '<base-config cleartextTrafficPermitted="true">'
        '<trust-anchors><certificates src="user"/></trust-anchors>'
        '</base-config>'
        '<domain-config cleartextTrafficPermitted="true"><domain>127.0.0.1</domain></domain-config>'
        '</network-security-config>'
    )
    apk_path = tmp_path / "nsc_test.apk"
    with zipfile.ZipFile(apk_path, "w") as zf:
        zf.writestr("res/xml/network_security_config.xml", nsc_xml)
    with APKParser.from_path(apk_path) as apk:
        configs = _audit_network_security_configs(apk)
        assert len(configs) == 1
        assert configs[0]["base_cleartext_permitted"] is True
        assert configs[0]["trusts_user_certs"] is True
        assert configs[0]["cleartext_domains"] == ["127.0.0.1"]


def test_relr_relocations_and_16kb_page_alignment_and_extra_libs(tmp_path):
    import struct
    import zipfile
    from ablation.analyzers.elf_disassembler import ELFDisassembler, _iter_relr_offsets
    from ablation.analyzers.android_audit import audit_elf_hardening
    from ablation.analyzers.apk_jni_mapper import APKJNIMapper

    # 1. Verify SHT_RELR / SHT_ANDROID_RELR bitmap decoder directly (64-bit)
    # Entry 0: 0x4000 -> emits 0x4000, where=0x4008
    # Entry 1: bitmap (bit 0 = 0x4008, bit 2 = 0x4018) -> ((1 | (1 << 2)) << 1) | 1 = 0xB
    relr_stream = struct.pack("<QQ", 0x4000, 0xB)
    assert list(_iter_relr_offsets(relr_stream, 64, "<")) == [0x4000, 0x4008, 0x4018]

    # 2. Build a synthetic AArch64 ELF64 with PT_LOAD p_align=0x4000 (16 KB NDK r27+ style)
    #    and SHT_ANDROID_RELR (0x6fffff00) pointing to in-place words in .data.rel.ro
    text_va = 0x1000
    text_code = bytes.fromhex("c0035fd6")  # ret
    data_va = 0x2000
    data_bytes = struct.pack("<QQQQ", 0x1000, 0x1004, 0x0, 0x1008)
    relr_off = 0x2040
    # Base 0x2000, then bitmap selecting bit 0 (0x2008) and bit 2 (0x2018)
    relr_bytes = struct.pack("<QQ", data_va, 0xB)
    shstr_off = relr_off + len(relr_bytes)
    sec_names = ["", ".text", ".data.rel.ro", ".relr.dyn", ".shstrtab"]
    shstr = bytearray()
    sec_offs = []
    for name in sec_names:
        sec_offs.append(len(shstr))
        shstr += name.encode("ascii") + b"\x00"
    shoff = (shstr_off + len(shstr) + 7) & ~7
    total = shoff + len(sec_names) * 64
    buf = bytearray(total)
    buf[text_va:text_va + len(text_code)] = text_code
    buf[data_va:data_va + len(data_bytes)] = data_bytes
    buf[relr_off:relr_off + len(relr_bytes)] = relr_bytes
    buf[shstr_off:shstr_off + len(shstr)] = shstr
    e_ident = b"\x7fELF\x02\x01\x01" + b"\x00" * 9
    struct.pack_into("<16sHHIQQQIHHHHHH", buf, 0, e_ident, 3, 183, 1, text_va, 64, shoff, 0, 64, 56, 1, 64, len(sec_names), 4)
    # PT_LOAD with p_align = 0x4000 (16 KB)
    struct.pack_into("<IIQQQQQQ", buf, 64, 1, 5, 0, 0, 0, total, total, 0x4000)
    shdrs = [
        (sec_offs[0], 0, 0, 0, 0, 0, 0, 0, 0, 0),
        (sec_offs[1], 1, 6, text_va, text_va, len(text_code), 0, 0, 4, 0),
        (sec_offs[2], 1, 3, data_va, data_va, len(data_bytes), 0, 0, 8, 0),
        (sec_offs[3], 0x6FFFFF00, 2, relr_off, relr_off, len(relr_bytes), 0, 0, 8, 8),
        (sec_offs[4], 3, 0, 0, shstr_off, len(shstr), 0, 0, 1, 0),
    ]
    for idx, sh in enumerate(shdrs):
        struct.pack_into("<IIQQQQIIQQ", buf, shoff + idx * 64, *sh)

    dis = ELFDisassembler.from_bytes(bytes(buf), "librelr.so")
    assert dis.relr_offsets() == [0x2000, 0x2008, 0x2018]
    rels = dis.relative_relocations()
    assert rels[0x2000] == 0x1000
    assert rels[0x2008] == 0x1004
    assert rels[0x2018] == 0x1008

    hard = audit_elf_hardening(bytes(buf), name="librelr.so")
    assert hard["min_load_align"] == 0x4000
    assert hard["pad_16kb"] is False
    assert hard["page_16kb_ready"] is True
    assert "relr" in hard["relocation_formats"]

    # 3. Verify --extra-lib / extra_libs binds DEX native method to external companion .so
    ext_so = tmp_path / "libcompanion_apex.so"
    ext_so.write_bytes(bytes(buf))
    # Create an APK containing DEX only (no embedded .so)
    apk_path = tmp_path / "apex_companion.apk"
    with zipfile.ZipFile(apk_path, "w") as zf:
        zf.writestr("classes.dex", _sample_dex())
    with APKJNIMapper.from_path(apk_path, extra_libs=[ext_so]) as mapper:
        graph = mapper.analyze()
        assert "libcompanion_apex.so" in mapper.libraries
        assert graph.selected_abi == "arm64-v8a"


def test_wave6_arsc_signing_block_vdex_oat_and_jni_cluster(tmp_path):
    import hashlib
    import struct
    import zipfile
    from ablation.core.apk_parser import (
        parse_apk_signing_block,
        parse_oat,
        parse_resources_arsc,
        parse_vdex,
    )
    from ablation.core.android_package import AndroidPackage
    from ablation.analyzers.android_audit import audit_apk_manifest, _audit_network_security_configs
    from ablation.core.apk_parser import APKParser

    # 1. Synthetic resources.arsc with AAPT2 FLAG_OFFSET16 + FLAG_COMPACT string entry @0x7f120000 -> "res/8G.xml"
    s_bytes = b"\x0a\x0ares/8G.xml\x00"
    sp_hdr_size = 28
    sp_strings_start = sp_hdr_size + 4
    sp_chunk_size = sp_strings_start + len(s_bytes)
    sp_chunk = struct.pack("<HHIIIII", 0x0001, sp_hdr_size, sp_chunk_size, 1, 0, 0x0100, sp_strings_start) + b"\x00\x00\x00\x00" + struct.pack("<I", 0) + s_bytes

    # RES_TABLE_TYPE_TYPE (0x0201) with type_id=0x12, flags=FLAG_OFFSET16(0x02), entry_count=1, compact entry
    t_hdr_size = 20
    entries_start = t_hdr_size + 4  # 2-byte offset + 2-byte pad
    # Compact entry: key=0, flags=(TYPE_STRING(0x03) << 8) | FLAG_COMPACT(0x0008), data=0
    compact_entry = struct.pack("<HHI", 0, (0x03 << 8) | 0x0008, 0)
    t_chunk_size = entries_start + len(compact_entry)
    t_chunk = struct.pack("<HHIBBHI I", 0x0201, t_hdr_size, t_chunk_size, 0x12, 0x02, 0, 1, entries_start) + struct.pack("<HH", 0, 0) + compact_entry

    pkg_hdr_size = 288
    pkg_chunk_size = pkg_hdr_size + len(t_chunk)
    pkg_hdr = bytearray(pkg_hdr_size)
    struct.pack_into("<HHII", pkg_hdr, 0, 0x0200, pkg_hdr_size, pkg_chunk_size, 0x7F)
    pkg_chunk = bytes(pkg_hdr) + t_chunk

    tbl_chunk_size = 12 + len(sp_chunk) + len(pkg_chunk)
    arsc_bytes = struct.pack("<HHII", 0x0002, 12, tbl_chunk_size, 1) + sp_chunk + pkg_chunk
    res_map = parse_resources_arsc(arsc_bytes)
    assert res_map[0x7F120000] == ["res/8G.xml"]

    # Verify R8-shrunk res/8G.xml resolution inside APK
    nsc_xml = '<network-security-config><base-config cleartextTrafficPermitted="true"/></network-security-config>'
    apk_path = tmp_path / "shrunk_nsc.apk"
    with zipfile.ZipFile(apk_path, "w") as zf:
        zf.writestr("resources.arsc", arsc_bytes)
        zf.writestr("res/8G.xml", nsc_xml)
    with APKParser.from_path(apk_path) as apk:
        assert apk.resolve_resource("@0x7f120000") == ["res/8G.xml"]
        cfgs = _audit_network_security_configs(apk, manifest_nsc_ref="@0x7f120000")
        assert len(cfgs) == 1
        assert cfgs[0]["entry"] == "res/8G.xml"
        assert cfgs[0]["base_cleartext_permitted"] is True

    # 2. Synthetic APK Signing Block (v2 + v3 + Proof-of-Rotation lineage + Source Stamp)
    def _lp(b: bytes) -> bytes:
        return struct.pack("<I", len(b)) + b

    fake_cert = b"\x30\x82\x01\x00FAKECERT"
    por_attr = struct.pack("<I", 0x3BA06F8C) + b"lineage"
    v3_signed_data = _lp(b"") + _lp(_lp(fake_cert)) + struct.pack("<II", 28, 37) + _lp(_lp(por_attr))
    v3_payload = _lp(_lp(_lp(v3_signed_data)))
    v2_signed_data = _lp(b"") + _lp(_lp(fake_cert)) + _lp(b"")
    v2_payload = _lp(_lp(_lp(v2_signed_data)))
    pairs = b"".join(
        struct.pack("<QI", 4 + len(val), pid) + val
        for pid, val in (
            (0x7109871A, v2_payload),
            (0xF05368C0, v3_payload),
            (0x6DFF800D, b"stamp"),
        )
    )
    blk_size = len(pairs) + 24
    sig_block = struct.pack("<Q", blk_size) + pairs + struct.pack("<Q", blk_size) + b"APK Sig Block 42"
    raw_zip = apk_path.read_bytes()
    eocd_pos = raw_zip.rfind(b"PK\x05\x06")
    cd_off = struct.unpack_from("<I", raw_zip, eocd_pos + 16)[0]
    signed_apk = bytearray(raw_zip[:cd_off] + sig_block + raw_zip[cd_off:])
    new_eocd = len(signed_apk) - (len(raw_zip) - eocd_pos)
    struct.pack_into("<I", signed_apk, new_eocd + 16, cd_off + len(sig_block))
    sig_info = parse_apk_signing_block(bytes(signed_apk), ["META-INF/CERT.RSA"])
    assert sig_info["schemes"] == ["v1", "v2", "v3"]
    assert sig_info["signer_sha256"] == [hashlib.sha256(fake_cert).hexdigest()]
    assert sig_info["has_v3_lineage"] is True
    assert sig_info["has_source_stamp"] is True
    assert sig_info["v1_only_risk"] is False
    assert parse_apk_signing_block(raw_zip, ["META-INF/CERT.RSA"])["v1_only_risk"] is True

    # 3. Synthetic VDEX v027 + OAT v281 with embedded DEX carving and AndroidPackage opening
    sample_dex = _sample_dex()
    vdex_hdr_sz = 12 + 2 * 12
    csum_off = vdex_hdr_sz
    dex_off = csum_off + 4
    vdex_bytes = (
        b"vdex027\x00"
        + struct.pack("<I", 2)
        + struct.pack("<III", 0, csum_off, 4)
        + struct.pack("<III", 1, dex_off, len(sample_dex))
        + struct.pack("<I", 0xCAFEBABE)
        + sample_dex
    )
    vdex_parsed = parse_vdex(vdex_bytes)
    assert vdex_parsed["version"] == "027"
    assert vdex_parsed["dex_checksums"] == ["0xcafebabe"]
    assert len(vdex_parsed["embedded_dex_blobs"]) == 1
    vdex_path = tmp_path / "Sample.vdex"
    vdex_path.write_bytes(vdex_bytes)
    with AndroidPackage.from_path(vdex_path) as pkg:
        inv = pkg.to_dict()
        assert inv["format"] == "vdex"
        assert inv["apks"][0]["dex_files"] == ["classes.dex"]
        mf = audit_apk_manifest(pkg)
        assert mf["format"] == "vdex"
        assert mf["apks"][0]["art_container"]["version"] == "027"

    kv_blob = b"compiler-filter\x00speed-profile\x00apex-versions\x00/1/\x00"
    oat_hdr = bytearray(76)
    oat_hdr[0:8] = b"oat\n281\x00"
    struct.pack_into("<I", oat_hdr, 12, 2)   # arm64
    struct.pack_into("<I", oat_hdr, 20, 1)   # 1 dex
    struct.pack_into("<I", oat_hdr, 72, len(kv_blob))
    oat_bytes = b"\x7fELF" + b"\x00" * 12 + bytes(oat_hdr) + kv_blob + sample_dex
    oat_parsed = parse_oat(oat_bytes)
    assert oat_parsed["version"] == "281"
    assert oat_parsed["isa"] == "arm64"
    assert oat_parsed["key_value_store"]["compiler-filter"] == "speed-profile"
    assert len(oat_parsed["embedded_dex_blobs"]) == 1
    odex_path = tmp_path / "Sample.odex"
    odex_path.write_bytes(oat_bytes)
    with AndroidPackage.from_path(odex_path) as pkg:
        assert pkg.to_dict()["format"] == "oat"
        assert pkg.to_dict()["apks"][0]["dex_files"] == ["classes.dex"]

    # 4. Verify contiguous JNINativeMethod[] table-cluster disambiguation directly
    from ablation.analyzers.apk_jni_mapper import APKJNIMapper
    from ablation.analyzers.dex_decompiler import DEXMethod
    from types import SimpleNamespace

    m_a_uniq = DEXMethod("classes.dex", 0, "Lcom/example/Alpha;", "uniqueAlpha", 0x100, 0, (), "V", True)
    m_a_shared = DEXMethod("classes.dex", 1, "Lcom/example/Alpha;", "cleanupNative", 0x100, 0, (), "V", True)
    m_b_shared = DEXMethod("classes.dex", 2, "Lcom/example/Beta;", "cleanupNative", 0x100, 0, (), "V", True)
    fake_lib = SimpleNamespace(
        name="libtest.so",
        bits=64,
        symbol_name=lambda addr: f"sub_{addr:x}",
    )
    mapper = APKJNIMapper.__new__(APKJNIMapper)
    mapper.methods_by_descriptor = {m.descriptor: m for m in (m_a_uniq, m_a_shared, m_b_shared)}
    mapper.libraries = {"libtest.so": fake_lib}
    mapper.library_entries = {"libtest.so": "base.apk!/lib/arm64-v8a/libtest.so"}
    mapper.library_abis = {"libtest.so": "arm64-v8a"}
    mapper.class_loads = {}
    from ablation.analyzers.apk_jni_mapper import JNIGraph
    mapper.graph = JNIGraph()
    mapper._registration_records = lambda _lib: iter([
        (0x3000, "uniqueAlpha", "()V", 0x1000, False),
        (0x3018, "cleanupNative", "()V", 0x1020, False),  # contiguous +24 bytes -> belongs to Alpha!
    ])
    bound = {}
    mapper._bind_dynamic(bound)
    by_desc = {b.java_method: b for b in mapper.graph.bindings}
    assert m_a_uniq.descriptor in by_desc
    assert m_a_shared.descriptor in by_desc
    assert by_desc[m_a_shared.descriptor].confidence == "table-cluster-disambiguated"
    assert not mapper.graph.ambiguous_registrations


def test_wave7_cfi_scs_memtag_apex_vintf_and_init_rc(tmp_path):
    import io
    import struct
    import zipfile
    from ablation.core.apk_parser import parse_apex, parse_apex_manifest_pb
    from ablation.analyzers.android_audit import (
        audit_apex_package,
        audit_elf_hardening,
        audit_init_rc,
        audit_vintf_manifests,
    )

    # 1. Synthetic AArch64 ELF with Shadow Call Stack (SCS), .note.android.memtag (async+heap=0x5), and __cfi_check
    text_va = 0x1000
    # str x30, [x18], #8 (0xF800865E) + ldr x30, [x18, #-8]! (0xF85F8E5E) + ret (0xD65F03C0)
    text_code = struct.pack("<III", 0xF800865E, 0xF85F8E5E, 0xD65F03C0)
    # .note.android.memtag: namesz=8 ("Android\0"), descsz=4, type=4, desc=0x05 (async | heap)
    memtag_note = struct.pack("<III", 8, 4, 4) + b"Android\x00" + struct.pack("<I", 0x05)
    sym_strtab = b"\x00__cfi_check\x00"
    # Elf64_Sym: 24 bytes each (null sym + __cfi_check STB_GLOBAL STT_FUNC in section 1)
    symtab = struct.pack("<IBBHQQ", 0, 0, 0, 0, 0, 0) + struct.pack("<IBBHQQ", 1, (1 << 4) | 2, 0, 1, text_va, 12)
    sec_names = ["", ".text", ".note.android.memtag", ".dynsym", ".dynstr", ".shstrtab"]
    shstr = bytearray()
    sec_offs = []
    for name in sec_names:
        sec_offs.append(len(shstr))
        shstr += name.encode("ascii") + b"\x00"
    note_off = 0x1100
    sym_off = 0x1140
    str_off = 0x1180
    shstr_off = 0x11C0
    shoff = 0x1240
    total = shoff + len(sec_names) * 64
    buf = bytearray(total)
    buf[text_va:text_va + len(text_code)] = text_code
    buf[note_off:note_off + len(memtag_note)] = memtag_note
    buf[sym_off:sym_off + len(symtab)] = symtab
    buf[str_off:str_off + len(sym_strtab)] = sym_strtab
    buf[shstr_off:shstr_off + len(shstr)] = shstr
    e_ident = b"\x7fELF\x02\x01\x01" + b"\x00" * 9
    struct.pack_into("<16sHHIQQQIHHHHHH", buf, 0, e_ident, 3, 183, 1, text_va, 64, shoff, 0, 64, 56, 1, 64, len(sec_names), 5)
    struct.pack_into("<IIQQQQQQ", buf, 64, 1, 5, 0, 0, 0, total, total, 0x4000)
    shdrs = [
        (sec_offs[0], 0, 0, 0, 0, 0, 0, 0, 0, 0),
        (sec_offs[1], 1, 6, text_va, text_va, len(text_code), 0, 0, 4, 0),
        (sec_offs[2], 7, 2, note_off, note_off, len(memtag_note), 0, 0, 4, 0),
        (sec_offs[3], 11, 2, sym_off, sym_off, len(symtab), 4, 1, 8, 24),
        (sec_offs[4], 3, 2, str_off, str_off, len(sym_strtab), 0, 0, 1, 0),
        (sec_offs[5], 3, 0, 0, shstr_off, len(shstr), 0, 0, 1, 0),
    ]
    for idx, sh in enumerate(shdrs):
        struct.pack_into("<IIQQQQIIQQ", buf, shoff + idx * 64, *sh)

    hard = audit_elf_hardening(bytes(buf), name="libhardened.so")
    assert hard["cfi"] is True
    assert hard["scs_insns"] == 2
    assert hard["memtag"]["enabled"] is True
    assert hard["memtag"]["mode"] == "async"
    assert hard["memtag"]["heap"] is True
    assert hard["memtag"]["stack"] is False

    # 2. Synthetic compressed .capex with apex_manifest.pb, AVB RSA-4096 pubkey, and ext4+AVB0/AVBf payload
    pb = (
        b"\x0a\x16com.android.npumanager"
        + b"\x10\x2a"  # version = 42
        + b"\x3a\x0blibfoo.so\x00"[:13]
    )
    # Build clean exact protobuf
    pb = (
        b"\x0a" + bytes([len("com.android.npumanager")]) + b"com.android.npumanager"
        + b"\x10\x2a"
        + b"\x3a" + bytes([len("libnpu.so")]) + b"libnpu.so"
        + b"\x42" + bytes([len("libc.so")]) + b"libc.so"
        + b"\x68\x01"  # field 13 supportsRebootlessUpdate = true
    )
    mf_pb = parse_apex_manifest_pb(pb)
    assert mf_pb["name"] == "com.android.npumanager"
    assert mf_pb["version"] == 42
    assert mf_pb["provide_native_libs"] == ["libnpu.so"]
    assert mf_pb["require_native_libs"] == ["libc.so"]
    assert mf_pb["supports_rebootless_update"] is True

    # Build synthetic ext4 + AVB0 vbmeta + AVBf footer
    img = bytearray(4096)
    struct.pack_into("<H", img, 1024 + 0x38, 0xEF53)  # ext4 magic
    vbmeta_off = 2048
    img[vbmeta_off:vbmeta_off + 4] = b"AVB0"
    struct.pack_into(">I", img, vbmeta_off + 28, 2)    # SHA256_RSA4096
    struct.pack_into(">Q", img, vbmeta_off + 112, 7)   # rollback_index = 7
    struct.pack_into(">I", img, vbmeta_off + 120, 0)
    img[vbmeta_off + 128:vbmeta_off + 141] = b"avbtool 1.4.0"
    footer_off = len(img) - 64
    img[footer_off:footer_off + 4] = b"AVBf"
    struct.pack_into(">IIQQQ", img, footer_off + 4, 1, 0, 2048, vbmeta_off, 256)

    inner_buf = io.BytesIO()
    with zipfile.ZipFile(inner_buf, "w") as izf:
        izf.writestr("apex_manifest.pb", pb)
        izf.writestr("apex_payload.img", bytes(img))
    capex_path = tmp_path / "sample.capex"
    with zipfile.ZipFile(capex_path, "w") as ozf:
        ozf.writestr("apex_manifest.pb", pb)
        ozf.writestr("apex_pubkey", struct.pack(">II", 4096, 1) + b"\x00" * 1024)
        ozf.writestr("original_apex", inner_buf.getvalue())
    apex_rep = audit_apex_package(capex_path)
    assert apex_rep["format"] == "capex"
    assert apex_rep["manifest"]["name"] == "com.android.npumanager"
    assert apex_rep["pubkey"]["rsa_bits"] == 4096
    assert apex_rep["payload"]["filesystem"] == "ext4"
    assert apex_rep["payload"]["avb"]["algorithm"] == "SHA256_RSA4096"
    assert apex_rep["payload"]["avb"]["rollback_index"] == 7

    # 3. VINTF HAL manifest & init.rc posture auditors
    vintf_xml = tmp_path / "manifest.xml"
    vintf_xml.write_text(
        '<manifest version="1.0" type="device">'
        '<hal format="aidl"><name>android.hardware.keymint</name><version>3</version><fqname>IKeyMintDevice/strongbox</fqname></hal>'
        '<hal format="hidl"><name>vendor.legacy.radio</name><transport>passthrough</transport><version>1.0</version></hal>'
        '</manifest>',
        encoding="utf-8",
    )
    vrep = audit_vintf_manifests(vintf_xml)
    assert vrep["total_hals"] == 2
    assert vrep["aidl_count"] == 1
    assert vrep["hidl_count"] == 1
    assert vrep["passthrough_count"] == 1

    rc_file = tmp_path / "demo.rc"
    rc_file.write_text(
        "service demo_root /vendor/bin/demo\n"
        "    class main\n"
        "    user root\n"
        "    capabilities NET_ADMIN SYS_ADMIN\n"
        "    socket demo_sock stream 0666 root system\n"
        "service demo_safe /system/bin/safe\n"
        "    user system\n"
        "    seclabel u:r:safe:s0\n",
        encoding="utf-8",
    )
    rrep = audit_init_rc(rc_file)
    assert rrep["total_services"] == 2
    assert rrep["root_without_seclabel_count"] == 1
    assert rrep["world_writable_socket_count"] == 1
    assert rrep["capabilities_service_count"] == 1

    # 4. SELinux binary policy + service_contexts + seapp_contexts auditor
    from ablation.analyzers.android_audit import audit_selinux_policy

    se_dir = tmp_path / "selinux"
    se_dir.mkdir()
    (se_dir / "precompiled_sepolicy").write_bytes(
        struct.pack("<II", 0xF97CFF8C, 8) + b"SE Linux" + struct.pack("<IIII", 30, 0x1, 8, 7)
    )
    (se_dir / "plat_service_contexts").write_text(
        "activity u:object_r:activity_service:s0\n* u:object_r:default_android_service:s0\n",
        encoding="utf-8",
    )
    (se_dir / "plat_seapp_contexts").write_text(
        "isPrivApp=true domain=priv_app type=app_data_file\nuser=_app domain=untrusted_app type=app_data_file\n",
        encoding="utf-8",
    )
    srep = audit_selinux_policy(se_dir)
    assert len(srep["binary_policies"]) == 1
    assert srep["binary_policies"][0]["policy_version"] == 30
    assert srep["binary_policies"][0]["mls_enabled"] is True
    assert srep["binary_policies"][0]["handle_unknown"] == "deny"
    assert srep["service_context_count"] == 2
    assert len(srep["wildcard_service_entries"]) == 1
    assert srep["seapp_rule_count"] == 2
    assert "priv_app" in srep["seapp_domains"]
    assert not srep["priv_untrusted_rules"]


def test_wave9_aconfig_kconfig_and_erofs(tmp_path):
    import gzip
    import struct
    from ablation.core.apk_parser import parse_aconfig_flags_pb, parse_erofs_superblock
    from ablation.analyzers.android_audit import audit_aconfig_flags, audit_kernel_config

    # 1. Synthetic Android aconfig_flags.pb with 2 flags (1 ENABLED READ_ONLY, 1 DISABLED READ_WRITE)
    def _str_field(fnum: int, text: str) -> bytes:
        b = text.encode("utf-8")
        return bytes([(fnum << 3) | 2, len(b)]) + b

    flag1 = (
        _str_field(1, "android.security.flag")
        + _str_field(2, "enable_mte_hardening")
        + _str_field(3, "security")
        + b"\x30\x01\x38\x01"  # state=ENABLED(1), perm=READ_ONLY(1)
        + _str_field(11, "system")
    )
    flag2 = (
        _str_field(1, "android.media.flag")
        + _str_field(2, "experimental_codec")
        + _str_field(3, "media")
        + b"\x30\x02\x38\x02"  # state=DISABLED(2), perm=READ_WRITE(2)
        + _str_field(11, "vendor")
    )
    pb_bytes = (
        bytes([(1 << 3) | 2, len(flag1)]) + flag1
        + bytes([(1 << 3) | 2, len(flag2)]) + flag2
    )
    parsed = parse_aconfig_flags_pb(pb_bytes)
    assert len(parsed) == 2
    assert parsed[0]["state"] == "ENABLED" and parsed[0]["permission"] == "READ_ONLY"
    assert parsed[1]["state"] == "DISABLED" and parsed[1]["permission"] == "READ_WRITE"
    pb_file = tmp_path / "aconfig_flags.pb"
    pb_file.write_bytes(pb_bytes)
    arep = audit_aconfig_flags(pb_file)
    assert arep["total_flags"] == 2
    assert arep["enabled"] == 1 and arep["disabled"] == 1
    assert arep["read_write"] == 1 and arep["security_related_count"] == 1

    # 2. Synthetic gzipped /proc/config.gz hardening audit
    kcfg = (
        "# Linux/arm64 6.1.172 Kernel Configuration\n"
        "CONFIG_CFI_CLANG=y\n"
        "# CONFIG_CFI_PERMISSIVE is not set\n"
        "CONFIG_SHADOW_CALL_STACK=y\n"
        "CONFIG_ARM64_PTR_AUTH=y\n"
        "# CONFIG_DEVMEM is not set\n"
        "CONFIG_SECURITY_SELINUX=y\n"
        "CONFIG_SECURITY_SELINUX_DEVELOP=y\n"
    )
    gz_path = tmp_path / "config.gz"
    gz_path.write_bytes(gzip.compress(kcfg.encode("utf-8")))
    krep = audit_kernel_config(gz_path)
    assert "6.1.172" in krep["kernel_release"]
    assert krep["checks_passed"] >= 6
    failed_opts = {c["option"] for c in krep["failed_checks"]}
    assert "CONFIG_SECURITY_SELINUX_DEVELOP" in failed_opts
    assert "CONFIG_CFI_CLANG" not in failed_opts

    # 3. Synthetic EROFS image with compact root inode & flat dirent listing
    img = bytearray(8192)
    # Superblock at 1024: magic=0xE0F5E1E2, blkszbits=12 (4096), root_nid=0, inos=2, blocks=2, meta_blkaddr=1
    struct.pack_into("<IIIBBH", img, 1024, 0xE0F5E1E2, 0, 0, 12, 0, 0)
    struct.pack_into("<QQIIII", img, 1024 + 16, 2, 0, 0, 2, 1, 0)
    img[1024 + 64:1024 + 74] = b"apex_erofs"
    # Compact root inode at block 1 (4096): i_format=0x0004 (version=0, datalayout=2 inline), i_size=32
    name_bytes = b"lib64\x00"
    dirent = struct.pack("<QHB", 1, 12, 2) + b"\x00" + name_bytes
    struct.pack_into("<H", img, 4096, 0x0004)
    struct.pack_into("<II", img, 4096 + 8, len(dirent), 0)
    img[4096 + 32:4096 + 32 + len(dirent)] = dirent
    erofs = parse_erofs_superblock(bytes(img))
    assert erofs["filesystem"] == "erofs"
    assert erofs["volume_name"] == "apex_erofs"
    assert erofs["block_size"] == 4096
    assert erofs["root_entries"][0]["name"] == "lib64"

    # 4. Verify Wave 10 pure-stdlib LZ4 EROFS block decompression & protectionLevel decoding
    from ablation.core.apk_parser import _lz4_decompress_erofs_block, _decode_protection_level

    # LZ4 literal-only block with 3 leading EROFS zero-padding bytes: token=0x50 (5 literals) + b"HELLO"
    assert _lz4_decompress_erofs_block(b"\x00\x00\x00\x50HELLO", 5) == b"HELLO"
    assert _decode_protection_level("") == "normal"
    assert _decode_protection_level("0x2") == "signature"
    assert _decode_protection_level("0x12") == "signature|privileged"


def test_android_trace_cli_uses_mapper(monkeypatch, capsys):
    import ablation.cli as cli
    import ablation.core.android_package as package_module
    import ablation.analyzers.apk_jni_mapper as mapper_module
    import ablation.analyzers.cross_layer_taint as taint_module

    class FakePackage:
        def __enter__(self):
            return self

        def __exit__(self, *_):
            pass

    class FakeMapper:
        def __init__(self, package):
            self.package = package

    class FakeAnalyzer:
        def __init__(self, mapper, max_iterations):
            assert isinstance(mapper, FakeMapper)
            assert max_iterations == 6

        def analyze(self):
            return SimpleNamespace(to_dict=lambda: {"summary": {"source_to_sink_candidates": 0}})

    monkeypatch.setattr(cli, "_require_binary", lambda path: Path(path))
    monkeypatch.setattr(package_module.AndroidPackage, "from_path", classmethod(lambda cls, path: FakePackage()))
    monkeypatch.setattr(mapper_module, "APKJNIMapper", FakeMapper)
    monkeypatch.setattr(taint_module, "CrossLayerTaintAnalyzer", FakeAnalyzer)
    cli.cmd_android(SimpleNamespace(android_command="trace", package="sample.xapk", iterations=6, json=None))
    assert '"source_to_sink_candidates": 0' in capsys.readouterr().out


@pytest.mark.integration
def test_bunit_xapk_inventory_and_jni_bindings():
    from ablation.core.android_package import AndroidPackage
    from ablation.analyzers.apk_jni_mapper import APKJNIMapper

    target = Path("/media/cowboy/research/Bloomberg Terminal/binaries-for-re/android-bunit.xapk")
    if not target.exists():
        pytest.skip("B-Unit integration fixture is unavailable")
    with AndroidPackage.from_path(target) as package:
        records = package.inventory()
        assert len(records) == 20
        assert not [record for record in records if record.error]
        xml = package.decode_xml("com.bloomberg.android.bUnit.apk", "res/xml/network_config.xml")
        assert "api.bloomberg.com" in xml
    with APKJNIMapper.from_path(target) as mapper:
        graph = mapper.analyze()
    assert len(graph.bindings) == 25
    assert not graph.unresolved_native_methods
    assert not graph.ambiguous_registrations
