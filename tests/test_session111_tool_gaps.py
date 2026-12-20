"""Session 111 regression and real-corpus tests for all 4 Session 109 IBM-RE tool-gap closures.

Covers:
  - GAP-1 (CRITICAL): CFGMinCutDominatorEngine.edmonds_karp_min_cut() degenerate source==sink
    guard (prevents infinite loop) plus build_intra_function_cfg() reachable non-entry sink
    selection on multi-block CFGs where only the entry block contains a call instruction.
  - GAP-2: SVR4 / Solaris / DYNIX / MIPS ELF .rodata1, .rdata, and .data1 string recovery in
    BinaryContext._extract_strings(), WindowAnalyzer._build_strings(), and WindowAnalyzer._load_mips().
  - GAP-3: Tandem NonStop Code 700 MIPS32-BE SRL pure-stdlib .entry.vector and .tandem_ginfo
    parser (parse_tnsr_code700_tables() / parse_tnsr_code700_elf()) wired into BinaryContext
    and WindowAnalyzer with zero LIEF RuntimeWarnings on Tandem SHT_LOPROC section types.
  - GAP-4A & GAP-4B: Classic Linux PPC32 BSS-PLT .rela.plt (R_PPC_JMP_SLOT) direct r_offset
    resolution in BinaryContext._extract_plt_ppc32be() and WindowAnalyzer._build_plt_ppc32_bss(),
    plus pure-stdlib SVR4 '# PaCkAgE DaTaStReAm' parser/extractor (is_svr4_datastream(),
    parse_svr4_datastream(), extract_svr4_datastream(), and ablation pkg svr4-info / svr4-extract).
"""
from __future__ import annotations

import gzip
import io
import json
import struct
import tarfile
import time
import warnings
from pathlib import Path

import pytest

from ablation.analyzers.binary_context import BinaryContext
from ablation.analyzers.window_analyzer import WindowAnalyzer
from ablation.dynix.lzw import decompress_z
from ablation.parsers.pkg_archives import (
    PkgArchiveError,
    SVR4_DATASTREAM_MAGIC,
    extract_svr4_datastream,
    is_svr4_datastream,
    main_pkg,
    parse_svr4_datastream,
)
from ablation.tandem.tns import (
    SHT_TANDEM_ENTRY_VECTOR,
    SHT_TANDEM_GINFO,
    parse_tnsr_code700_elf,
    parse_tnsr_code700_tables,
)
from ablation.zoe_stem.cellgemma_re import CFGMinCutDominatorEngine
from ablation.zoe_stem.re_pipeline import build_intra_function_cfg, collect_function_disasm

S109_ROOT = Path(
    "/media/cowboy/research/IBM-RE/analysis/session109/"
    "20261220T141500Z-buildforge-mqunix-lx86-dce-dynix"
)
S109_STAGED = S109_ROOT / "staged"
HAS_S109 = S109_STAGED.is_dir()

IBM_RE_ROOT = Path("/media/cowboy/research/IBM-RE")
SOL9_BFAGENT_GZ = IBM_RE_ROOT / "BuildForge-Agents/sol9-bfagent-7.1.1.3-0-0041-sparc-opt.gz"
SINIX_TARZ = IBM_RE_ROOT / "MQSeries-UNIX/SINIX-MIPS/U463815.tar.Z"
NCR_TARZ = IBM_RE_ROOT / "MQSeries-UNIX/NCR-Unix/U457037.tar.Z"
SOL_I386_TARZ = IBM_RE_ROOT / "MQSeries-UNIX/Solaris-Intel/U478911_solaris_intel_mq51.tar.Z"
HAS_SVR4_RAW = all(p.is_file() for p in (SOL9_BFAGENT_GZ, SINIX_TARZ, NCR_TARZ, SOL_I386_TARZ))


# ---------------------------------------------------------------------------
# Synthetic Helpers (always run on any host, zero external fixtures needed)
# ---------------------------------------------------------------------------


def _make_cpio_newc_entry(name: str, payload: bytes, mode: int = 0o100644) -> bytes:
    name_b = name.encode("ascii") + b"\x00"
    hdr = (
        f"070701"
        f"{1:08x}"
        f"{mode:08x}"
        f"{0:08x}"
        f"{0:08x}"
        f"{1:08x}"
        f"{0:08x}"
        f"{len(payload):08x}"
        f"{0:08x}"
        f"{0:08x}"
        f"{0:08x}"
        f"{0:08x}"
        f"{len(name_b):08x}"
        f"{0:08x}"
    ).encode("ascii")
    out = bytearray(hdr)
    out.extend(name_b)
    while len(out) % 4:
        out.append(0)
    out.extend(payload)
    while len(out) % 4:
        out.append(0)
    return bytes(out)


def _make_cpio_stream(items: list[tuple[str, bytes]]) -> bytes:
    buf = bytearray()
    for name, payload in items:
        buf.extend(_make_cpio_newc_entry(name, payload))
    buf.extend(_make_cpio_newc_entry("TRAILER!!!", b"", mode=0))
    return bytes(buf)


def _pad512(blob: bytes) -> bytes:
    rem = len(blob) % 512
    return blob if rem == 0 else blob + b"\x00" * (512 - rem)


def _build_synthetic_svr4_datastream(
    *,
    magic_line: str = "# PaCkAgE DaTaStReAm",
    pkg_id: str = "TESTpkg",
    payload_items: list[tuple[str, bytes]] | None = None,
) -> bytes:
    header_txt = f"{magic_line}\n{pkg_id} 1 4\n# end of header\n".encode("ascii")
    pkginfo = (
        f"PKG={pkg_id}\n"
        f"NAME=Synthetic SVR4 Test Package\n"
        f"ARCH=sparc\n"
        f"VERSION=1.2.3\n"
    ).encode("ascii")
    hdr_cpio = _make_cpio_stream([(f"{pkg_id}/pkginfo", pkginfo), (f"{pkg_id}/pkgmap", b": 1 4\n")])
    items = payload_items if payload_items is not None else [
        ("pkginfo", pkginfo),
        ("reloc/bin/demo", b"\x7fELFdemo-binary-payload"),
    ]
    body_cpio = _make_cpio_stream(items)
    return _pad512(header_txt) + _pad512(hdr_cpio) + _pad512(body_cpio)


def _build_synthetic_tandem_code700_elf(*, with_ginfo: bool = True) -> bytes:
    """Build a minimal valid ELF32 big-endian EM_MIPS Tandem Code 700 SRL binary."""
    text_va = 0x74020000
    ev_va = 0x74000000
    imp_va = 0x79EA0FF0

    # Two tiny functions in .text:
    #   fn0 at text_va + 0x00: jal imp_va; nop; jal fn1; nop; jr $ra; nop (24 B)
    #   fn1 at text_va + 0x18: jr $ra; nop (8 B)
    fn0_va = text_va
    fn1_va = text_va + 0x18
    jal_imp = (3 << 26) | ((imp_va >> 2) & 0x03FFFFFF)
    jal_fn1 = (3 << 26) | ((fn1_va >> 2) & 0x03FFFFFF)
    jr_ra = 0x03E00008
    nop = 0x00000000
    text_bytes = struct.pack(">8I", jal_imp, nop, jal_fn1, nop, jr_ra, nop, jr_ra, nop)

    # .entry.vector: two 16-byte slots jumping to fn0_va and fn1_va
    j_fn0 = (2 << 26) | ((fn0_va >> 2) & 0x03FFFFFF)
    j_fn1 = (2 << 26) | ((fn1_va >> 2) & 0x03FFFFFF)
    ev_bytes = struct.pack(">8I", j_fn0, 0, 0, 0, j_fn1, 0, 0, 0)

    # .tandem_ginfo: 128-byte header + 2 export descriptors (28 B each) + pascal names
    #                + 1 import VA (4 B) + 1 pascal import name
    ginfo_bytes = b""
    if with_ginfo:
        hdr = [0] * 32
        hdr[0] = 4  # version
        fn_tbl_off = 128
        fn_entsz = 28
        fn_str_off = fn_tbl_off + 2 * fn_entsz
        fn_names = b"\x09AlphaProc\x00\x08BetaProc\x00"
        imp_vas_off = fn_str_off + len(fn_names)
        imp_names_off = imp_vas_off + 4
        imp_names = b"\x04time\x00"

        hdr[5] = 1  # imp_cnt
        hdr[6] = imp_vas_off
        hdr[8] = imp_names_off
        hdr[9] = len(imp_names)
        hdr[13] = 2  # fn_cnt
        hdr[14] = fn_tbl_off
        hdr[15] = fn_entsz
        hdr[16] = fn_str_off
        hdr[17] = len(fn_names)

        rec0 = struct.pack(">7I", 0, fn0_va, 0, 0, fn0_va, 24, 0x1000)
        rec1 = struct.pack(">7I", 11, fn1_va, 0, 0, fn1_va, 8, 0x1000)
        ginfo_bytes = (
            struct.pack(">32I", *hdr)
            + rec0
            + rec1
            + fn_names
            + struct.pack(">I", imp_va)
            + imp_names
        )

    # .rodata with one ASCII string
    rodata_va = 0x74040000
    rodata_bytes = b"TANDEM_SRL_BANNER\x00\x00\x00"

    sec_names = [b"", b".text", b".rodata", b".entry.vector"]
    if with_ginfo:
        sec_names.append(b".tandem_ginfo")
    sec_names.append(b".shstrtab")
    shstr = bytearray()
    name_offs: list[int] = []
    for nm in sec_names:
        name_offs.append(len(shstr))
        shstr.extend(nm + b"\x00")
    shstr_bytes = bytes(shstr)

    # File layout: 52-byte ELF header + 32-byte PT_LOAD + sections + section headers
    ehdr_sz = 52
    phdr_sz = 32
    cur_off = ehdr_sz + phdr_sz
    text_off = cur_off
    cur_off += len(text_bytes)
    rodata_off = cur_off
    cur_off += len(rodata_bytes)
    ev_off = cur_off
    cur_off += len(ev_bytes)
    ginfo_off = cur_off
    if with_ginfo:
        cur_off += len(ginfo_bytes)
    shstr_off = cur_off
    cur_off += len(shstr_bytes)
    while cur_off % 4:
        cur_off += 1
    shoff = cur_off

    shdrs: list[bytes] = []
    # 0: SHT_NULL
    shdrs.append(struct.pack(">10I", 0, 0, 0, 0, 0, 0, 0, 0, 0, 0))
    # 1: .text
    shdrs.append(struct.pack(">10I", name_offs[1], 1, 0x6, text_va, text_off, len(text_bytes), 0, 0, 4, 0))
    # 2: .rodata
    shdrs.append(struct.pack(">10I", name_offs[2], 1, 0x2, rodata_va, rodata_off, len(rodata_bytes), 0, 0, 4, 0))
    # 3: .entry.vector
    shdrs.append(
        struct.pack(">10I", name_offs[3], SHT_TANDEM_ENTRY_VECTOR, 0x6, ev_va, ev_off, len(ev_bytes), 0, 0, 16, 0)
    )
    if with_ginfo:
        shdrs.append(
            struct.pack(">10I", name_offs[4], SHT_TANDEM_GINFO, 0, 0, ginfo_off, len(ginfo_bytes), 0, 0, 4, 0)
        )
        shstr_idx = 5
    else:
        shstr_idx = 4
    # .shstrtab
    shdrs.append(struct.pack(">10I", name_offs[shstr_idx], 3, 0, 0, shstr_off, len(shstr_bytes), 0, 0, 1, 0))

    e_ident = b"\x7fELF\x01\x02\x01" + b"\x00" * 9
    ehdr = e_ident + struct.pack(
        ">HHIIIIIHHHHHH",
        2,          # ET_EXEC
        8,          # EM_MIPS
        1,          # EV_CURRENT
        fn0_va,     # e_entry
        ehdr_sz,    # e_phoff
        shoff,      # e_shoff
        0x000D0000, # e_flags
        ehdr_sz,
        phdr_sz,
        1,          # e_phnum
        40,         # e_shentsize
        len(shdrs), # e_shnum
        shstr_idx,  # e_shstrndx
    )
    phdr = struct.pack(">8I", 1, text_off, text_va, text_va, len(text_bytes), len(text_bytes), 5, 0x1000)
    blob = bytearray(ehdr + phdr + text_bytes + rodata_bytes + ev_bytes)
    if with_ginfo:
        blob.extend(ginfo_bytes)
    blob.extend(shstr_bytes)
    while len(blob) < shoff:
        blob.append(0)
    for sh in shdrs:
        blob.extend(sh)
    return bytes(blob)


# ---------------------------------------------------------------------------
# GAP-1 Tests: Edmonds-Karp source==sink guard & CFG reachable non-entry sink
# ---------------------------------------------------------------------------


def test_gap1_edmonds_karp_degenerate_source_equals_sink_no_hang() -> None:
    t0 = time.perf_counter()
    res = CFGMinCutDominatorEngine.edmonds_karp_min_cut(
        "bb_1000", "bb_1000", [("bb_1000", "bb_1000", 1.0), ("bb_1000", "bb_1020", 1.0)]
    )
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    assert elapsed_ms < 250.0
    assert res["source"] == "bb_1000"
    assert res["sink"] == "bb_1000"
    assert res["max_flow"] == 0.0
    assert res["min_cut_edges"] == []
    assert res["degenerate"] is True


def test_gap1_edmonds_karp_empty_endpoints_safe() -> None:
    res = CFGMinCutDominatorEngine.edmonds_karp_min_cut("", "bb_2", [("bb_1", "bb_2", 1.0)])
    assert res["max_flow"] == 0.0
    assert res["min_cut_edges"] == []
    assert res["degenerate"] is True


def test_gap1_build_intra_function_cfg_avoids_entry_equals_sink_on_multi_block() -> None:
    """When only the entry block has a call, sink must still pick a reachable non-entry block."""
    disasm = [
        "  0x1000: push ebp",
        "  0x1001: call 0x2000",
        "  0x1006: test eax, eax",
        "  0x1008: je 0x1014",
        "  0x100a: mov eax, 1",
        "  0x100f: jmp 0x1019",
        "  0x1014: xor eax, eax",
        "  0x1019: pop ebp",
        "  0x101a: ret",
    ]
    edges, entry_bb, sink_bb = build_intra_function_cfg(disasm)
    assert entry_bb == "bb_1000"
    assert sink_bb != entry_bb
    assert sink_bb == "bb_1019"
    mc = CFGMinCutDominatorEngine.edmonds_karp_min_cut(entry_bb, sink_bb, edges)
    assert mc["max_flow"] >= 1.0
    assert len(mc["min_cut_edges"]) >= 1


def test_gap1_build_intra_function_cfg_single_block_terminates_cleanly() -> None:
    disasm = [
        "  0x2000: mov eax, 0",
        "  0x2005: ret",
    ]
    edges, entry_bb, sink_bb = build_intra_function_cfg(disasm)
    assert entry_bb == sink_bb == "bb_2000"
    mc = CFGMinCutDominatorEngine.edmonds_karp_min_cut(entry_bb, sink_bb, edges)
    assert mc["max_flow"] == 0.0
    assert mc["degenerate"] is True


# ---------------------------------------------------------------------------
# GAP-3 Synthetic Tests: Tandem NonStop Code 700 .entry.vector & .tandem_ginfo
# ---------------------------------------------------------------------------


def test_gap3_synthetic_tandem_code700_ginfo_and_entry_vector(tmp_path: Path) -> None:
    raw = _build_synthetic_tandem_code700_elf(with_ginfo=True)
    tables = parse_tnsr_code700_tables(raw)
    assert tables is not None
    assert tables.has_ginfo is True
    assert tables.has_entry_vector is True
    assert tables.ginfo_version == 4
    assert len(tables.exports) == 2
    assert [e.name for e in tables.exports] == ["AlphaProc", "BetaProc"]
    assert tables.exports[0].text_va == 0x74020000
    assert tables.exports[0].entry_vec_va == 0x74000000
    assert tables.exports[1].text_va == 0x74020018
    assert len(tables.imports) == 1
    assert tables.imports[0].name == "time"
    assert tables.imports[0].target_va == 0x79EA0FF0

    summary = parse_tnsr_code700_elf(raw, source="synth_srl.elf")
    assert summary.entry_vector_count == 2
    assert summary.ginfo_export_count == 2
    assert summary.ginfo_import_count == 1
    assert summary.defined_func_count == 2
    assert "AlphaProc" in summary.sample_functions
    assert "time" in summary.sample_imports

    elf_path = tmp_path / "synth_srl.elf"
    elf_path.write_bytes(raw)
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        ctx = BinaryContext.build(str(elf_path))
        wa = WindowAnalyzer.from_path(str(elf_path))
    assert len(caught) == 0
    assert ctx.arch == "mips32"
    assert ctx.exports["AlphaProc"] == 0x74020000
    assert ctx.exports["BetaProc"] == 0x74020018
    assert ctx.plt[0x79EA0FF0] == "time"
    assert 0x74020000 in ctx.func_starts
    assert 0x74020018 in ctx.func_starts
    callee_names = {nm for _, nm in ctx.callees_of(0x74020000)}
    assert "time" in callee_names
    assert "BetaProc" in callee_names
    assert wa.plt[0x79EA0FF0] == "time"
    assert wa._sym_names[0x74020000] == "AlphaProc"


def test_gap3_synthetic_tandem_code700_stripped_entry_vector_fallback() -> None:
    raw = _build_synthetic_tandem_code700_elf(with_ginfo=False)
    tables = parse_tnsr_code700_tables(raw)
    assert tables is not None
    assert tables.has_ginfo is False
    assert tables.has_entry_vector is True
    assert len(tables.exports) == 2
    assert [e.name for e in tables.exports] == ["entry_vec_0", "entry_vec_1"]
    assert tables.exports[0].text_va == 0x74020000


# ---------------------------------------------------------------------------
# GAP-4B Synthetic Tests: SVR4 '# PaCkAgE DaTaStReAm' Parser & Safe Extractor
# ---------------------------------------------------------------------------


def test_gap4b_svr4_datastream_parse_and_extract_roundtrip(tmp_path: Path) -> None:
    raw = _build_synthetic_svr4_datastream(magic_line="# PaCkAgE DaTaStReAm V203", pkg_id="DEMO1")
    assert is_svr4_datastream(raw) is True

    arc = parse_svr4_datastream(raw, source="demo.ds")
    assert arc.compression == "none"
    assert arc.header_magic == "# PaCkAgE DaTaStReAm V203"
    assert len(arc.packages) == 1
    pkg = arc.packages[0]
    assert pkg.pkg_id == "DEMO1"
    assert pkg.pkginfo["NAME"] == "Synthetic SVR4 Test Package"
    assert pkg.pkginfo["ARCH"] == "sparc"
    assert len(pkg.entries) == 2

    # Gzip-wrapped SVR4 datastream works transparently (matches sol9-bfagent .gz)
    gz_raw = gzip.compress(raw)
    arc_gz = parse_svr4_datastream(gz_raw, source="demo.ds.gz")
    assert arc_gz.compression == "gzip"
    assert arc_gz.packages[0].pkg_id == "DEMO1"

    ds_file = tmp_path / "demo.ds.gz"
    ds_file.write_bytes(gz_raw)
    out_dir = tmp_path / "extracted"
    extracted = extract_svr4_datastream(ds_file, out_dir)
    assert len(extracted) == 2
    assert (out_dir / "reloc/bin/demo").read_bytes() == b"\x7fELFdemo-binary-payload"


def test_gap4b_svr4_datastream_path_traversal_rejected(tmp_path: Path) -> None:
    evil = _build_synthetic_svr4_datastream(
        payload_items=[("../escape.bin", b"blocked")]
    )
    ds_file = tmp_path / "evil.ds"
    ds_file.write_bytes(evil)
    with pytest.raises(PkgArchiveError):
        extract_svr4_datastream(ds_file, tmp_path / "out")


def test_gap4b_cli_svr4_info_and_extract(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    raw = _build_synthetic_svr4_datastream(pkg_id="CLITEST")
    ds_file = tmp_path / "cli.ds"
    ds_file.write_bytes(raw)
    rc = main_pkg(["svr4-info", str(ds_file)])
    assert rc == 0
    doc = json.loads(capsys.readouterr().out)
    assert doc["format"] == "svr4_datastream"
    assert doc["package_count"] == 1
    assert doc["packages"][0]["pkg_id"] == "CLITEST"

    out_dir = tmp_path / "cli_out"
    rc2 = main_pkg(["svr4-extract", str(ds_file), str(out_dir)])
    assert rc2 == 0
    doc2 = json.loads(capsys.readouterr().out)
    assert doc2["extracted_count"] == 2


# ---------------------------------------------------------------------------
# Real Session 109 IBM-RE Corpus Integration Tests (skipped if drive absent)
# ---------------------------------------------------------------------------


@pytest.mark.integration
@pytest.mark.skipif(not HAS_S109, reason="Session 109 IBM-RE corpus not mounted")
def test_s109_real_gap1_all_5_triggers_terminate_fast() -> None:
    triggers = [
        ("trackA/hpux11_bfcrypt.dll", "BN_mod_exp_mont", True),
        ("trackA/aix5_bfagent", "ctime", False),
        ("trackC/lx86_1400_powervm-lx86", 0x8400327010, True),
        ("trackC/lx86_1110_p-ave", 0x8400225ab0, False),
        ("trackD/dynix_i386_smbd", "reply_trans", True),
    ]
    for rel, sym, expect_distinct in triggers:
        path = str(S109_STAGED / rel)
        ctx = BinaryContext.build(path)
        if isinstance(sym, int):
            va = sym
        else:
            va = ctx.exports.get(sym) or ctx.exports.get("." + sym)
            if va is None:
                va = next(k for k, v in ctx.plt.items() if v in (sym, "." + sym))
        wa = WindowAnalyzer.from_path(path)
        t0 = time.perf_counter()
        raw_lines, extra_edges, _ = collect_function_disasm(wa, va, window=512, arch=ctx.arch)
        edges, ebb, sbb = build_intra_function_cfg(raw_lines, extra_edges=extra_edges)
        mc = CFGMinCutDominatorEngine.edmonds_karp_min_cut(ebb, sbb, edges)
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        assert elapsed_ms < 1000.0, f"{rel}::{sym} took {elapsed_ms:.1f} ms"
        if expect_distinct:
            assert ebb != sbb, f"{rel}::{sym} collapsed to {ebb} == {sbb}"
            assert mc["max_flow"] >= 1.0


@pytest.mark.integration
@pytest.mark.skipif(not HAS_S109, reason="Session 109 IBM-RE corpus not mounted")
def test_s109_real_gap2_svr4_mips_string_recovery() -> None:
    expectations = [
        ("trackD/dce_sparc_secd", 10_000),
        ("trackD/dynix_i386_smbd", 11_000),
        ("trackB/sinix_mips_libmqmcs_r.so", 4_000),
    ]
    for rel, min_strings in expectations:
        path = str(S109_STAGED / rel)
        ctx = BinaryContext.build(path)
        wa = WindowAnalyzer.from_path(path)
        assert len(ctx.strings) >= min_strings, f"{rel}: BC strings={len(ctx.strings)}"
        assert len(wa.strings) >= min_strings, f"{rel}: WA strings={len(wa.strings)}"


@pytest.mark.integration
@pytest.mark.skipif(not HAS_S109, reason="Session 109 IBM-RE corpus not mounted")
def test_s109_real_gap3_tandem_code700_mqsrllib() -> None:
    tp = S109_STAGED / "trackB/tandem_nsk_MQSRLLIB.elf"
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        ctx = BinaryContext.build(str(tp))
        wa = WindowAnalyzer.from_path(str(tp))
    assert len(caught) == 0
    assert ctx.arch == "mips32"
    assert len(ctx.exports) == 3079
    assert len(ctx.func_starts) >= 3079
    assert len(ctx.plt) >= 3425
    assert len(ctx.call_edges) >= 43_000
    assert "AddAltChlAttrs" in ctx.exports
    assert ctx.exports["AddAltChlAttrs"] == 0x742CC640
    assert any(nm == "AddReqStrParm" for _, nm in ctx.callees_of(0x742CC640))
    assert wa.plt.get(0x79EA0FF0) == "time"
    assert wa._sym_names.get(0x742CC640) == "AddAltChlAttrs"

    summary = parse_tnsr_code700_elf(tp.read_bytes(), source=tp.name)
    assert summary.entry_vector_count == 3079
    assert summary.ginfo_export_count == 3079
    assert summary.ginfo_import_count == 346


@pytest.mark.integration
@pytest.mark.skipif(not HAS_S109, reason="Session 109 IBM-RE corpus not mounted")
def test_s109_real_gap4a_ppc32_bss_plt_makehostidfile() -> None:
    pp = str(S109_STAGED / "trackC/lx86_1400_makeHostidFile.ppc")
    ctx = BinaryContext.build(pp)
    wa = WindowAnalyzer.from_path(pp)
    expected = {
        0x10010AC4: "write",
        0x10010ACC: "__libc_start_main",
        0x10010AD4: "memcpy",
        0x10010ADC: "open",
        0x10010AE4: "gethostid",
    }
    assert ctx.plt == expected
    assert wa.plt == expected
    named_targets = {nm for _, _, nm in ctx.call_edges if nm}
    assert {"write", "memcpy", "open", "gethostid"}.issubset(named_targets)


@pytest.mark.integration
@pytest.mark.skipif(not HAS_SVR4_RAW, reason="Session 109 raw SVR4 IBM-RE archives not mounted")
def test_s109_real_gap4b_all_4_svr4_datastreams() -> None:
    arc_sol9 = parse_svr4_datastream(SOL9_BFAGENT_GZ.read_bytes(), source=str(SOL9_BFAGENT_GZ))
    assert arc_sol9.compression == "gzip"
    assert arc_sol9.packages[0].pkg_id == "BFAgent"
    assert len(arc_sol9.packages[0].entries) == 9

    for tar_path, expected_pkg, min_entries in [
        (SINIX_TARZ, "mqm-08", 1400),
        (NCR_TARZ, "mqm-upd07", 550),
        (SOL_I386_TARZ, "mqm-upd02", 240),
    ]:
        tar_raw = decompress_z(tar_path.read_bytes())
        found = False
        with tarfile.open(fileobj=io.BytesIO(tar_raw), mode="r:") as tf:
            for member in tf.getmembers():
                if not member.isfile():
                    continue
                buf = tf.extractfile(member).read()
                if is_svr4_datastream(buf):
                    arc = parse_svr4_datastream(buf, source=member.name)
                    assert arc.packages[0].pkg_id == expected_pkg
                    assert len(arc.packages[0].entries) >= min_entries
                    found = True
                    break
        assert found, f"No SVR4 datastream found inside {tar_path}"
