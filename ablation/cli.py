"""
ablation.cli: command-line interface.

Usage:
    ablation analyze  <binary>              binary summary: arch, PLT, exports, funcs
    ablation search   <binary> <query>      semantic search across all functions
    ablation taint    <binary>              taint trace from network sources to sinks (arch-aware)
    ablation taint    <binary> --interprocedural      cross-function BFS taint chains
    ablation taint    <binary> --flow-sensitive        CFG MFP + interprocedural (most precise)
    ablation overflow <binary>              ARM32 integer overflow scan (MUL -> malloc without check)
    ablation hpux     info|imports|disassemble|calls|functions  HP-UX SOM / PA-RISC
    ablation alpha    info|sections|imports|exports|procedures|disassemble|calls|inventory  DEC Alpha Tru64 ECOFF
    ablation stirling tscomp-info|tscomp-extract|isz-info|isz-extract|explode  Stirling TSComp / InstallShield Z
    ablation vms      backup-info|backup-extract|pcsi-info|pcsi-extract|info|disassemble|calls|inventory  OpenVMS & DEC VAX
    ablation sunos    info|calls|render|dispatch    SunOS SPARC a.out
    ablation dynix    z-info|z-extract|cpio-info|cpio-extract|coff-info|coff-sections|coff-symbols|coff-comments|inventory  Sequent DYNIX/ptx
    ablation flexos   info|sections|fixups|symbols|disassemble|dat-info|dat-extract|pe386-info|inventory  IBM 4690 / FlexOS POS
    ablation window   <binary> <va>         annotated disassembly window around a VA
    ablation profile  <binary> <va>         full function profile: strings + call args + sinks
    ablation cfg      <binary> <va>         control-flow graph for one function (hex VA)
    ablation crypto   <binary>              entropy scan + XOR/AES key search
    ablation corpus   <binary>              build or rebuild the semantic function corpus
    ablation sweep    <binary>              run all registered patterns against a binary
    ablation fit      <target>              U-Boot legacy uImage/boot.scr, FIT, FDT, DTBO analyzer
    ablation rootfs   <target>              embedded Linux rootfs scanner (dir, tar, cpio, WIC/img)
    ablation hwmap    <binary>              hardware bus, ioctl, and MMIO mmap mapper
    ablation step7    <target>              Siemens SIMATIC STEP 7 project, zip, or DBF analyzer
    ablation labview  <target>              NI LabVIEW .vi/.ctl/.llb, PE .exe, .lvproj, or zip analyzer
    ablation ltx      <target>              Vivado .ltx (JSON/XML) and ChipScope .cdc debug-probe analyzer
    ablation aximap   <target>              Xilinx Vivado .bd/.tcl, IP-XACT/VHDL regmap, and DTBO UIO correlator
    ablation daq      <target>              CERN HSIO 0x8765 wire dissector and FELIX/Wupper PCIe DMA auditor
    ablation xsa      <target>              Xilinx .xsa/.hwh/.mmi, MicroBlaze PLM/PSM ELF, and PetaLinux auditor
    ablation findings                       list confirmed findings in ~/.ablation/findings.db
    ablation driver   <binary.sys>          Windows kernel driver: IOCTL, callbacks, dangerous patterns
    ablation byovd    <binary.sys>          BYOVD risk score: signed driver + IOCTL surface + dangerous primitive
    ablation fmtstr   <binary>              format string scan: printf/syslog with non-literal format arg
    ablation news                           show recent updates

Web/chat LLM workflow (any AI chat or coding agent):
    Run any command above, copy the output, and paste into any LLM or coding agent
    (Antigravity, ChatGPT/Codex, Gemini, Claude, Kimi, OpenCode, or a local model).
    ablation analyze  gives the full binary context block to start a session.
    ablation window   gives disassembly you can ask any LLM to annotate.
    ablation taint    gives source-to-sink findings to triage.
"""

import argparse
import json
import sys
from pathlib import Path

_DEFAULT_DB = Path('~/.ablation/func_id.db').expanduser()


def _require_binary(path: str) -> Path:
    p = Path(path)
    if not p.exists():
        print(f"error: file not found: {path}", file=sys.stderr)
        sys.exit(1)
    return p


def _build_corpus_for(binary_path: str, db: Path) -> None:
    """Ensure func_id.db contains an up-to-date corpus entry for binary_path."""
    from ablation.analyzers.corpus_builder import CorpusBuilder
    product = Path(binary_path).stem
    cb = CorpusBuilder(db_path=str(db))
    cb.build(binary_path, product=product, version='unknown', progress=False)


def cmd_analyze(args):
    from ablation.analyzers.binary_context import BinaryContext
    from ablation.analyzers.entropy_mapper import EntropyMapper

    ctx = BinaryContext.load_or_build(str(_require_binary(args.binary)))
    print(ctx.summary())
    if ctx.arch in ('mips32', 'mips64'):
        from ablation.analyzers.mips_elf import describe_mips_elf
        print(f"  ISA/ABI    : {describe_mips_elf(args.binary)}")

    if args.entropy:
        result = EntropyMapper(str(args.binary)).run()
        print(f"\nEntropy regions ({len(result.regions)} found):")
        for region in result.regions[:20]:
            print(f"  {region.fmt()}")


def cmd_search(args):
    from ablation.analyzers.semantic_search import SemanticSearcher

    p = str(_require_binary(args.binary))
    db = Path(args.db).expanduser()

    print(f"Building corpus for {Path(p).name} ...")
    _build_corpus_for(p, db)

    searcher = SemanticSearcher(str(db))
    n = searcher.build_corpus()
    print(f"Corpus: {n} functions. Querying ...")

    results = searcher.query(args.query, top_k=args.top_k)
    if not results:
        print("No results.")
        return

    print(f"\nTop {len(results)} matches for: {args.query!r}\n")
    for r in results:
        name = r.name or hex(r.va)
        print(f"  0x{r.va:x}  {name:<50s}  score={r.score:.3f}")


def _elf_endian(path: str, default: str = 'little') -> str:
    try:
        with open(path, 'rb') as handle:
            header = handle.read(6)
    except OSError:
        return default
    if header[:4] != b'\x7fELF' or len(header) < 6:
        return default
    if header[5] == 1:
        return 'little'
    if header[5] == 2:
        return 'big'
    return default


def cmd_taint(args):
    from ablation.analyzers.binary_context import BinaryContext

    p = str(_require_binary(args.binary))
    ctx = BinaryContext.load_or_build(p)
    arch = ctx.arch

    if getattr(args, 'flow_sensitive', False) and arch != 'x86_64':
        raise SystemExit(f"--flow-sensitive is supported only for x86-64, not {arch}")

    if arch == 'arm32':
        from ablation.analyzers.taint_tracker_arm32 import ARM32TaintTracker
        tracker = ARM32TaintTracker.from_context(ctx)
        findings = tracker.run_interprocedural()
        if not findings:
            print("No taint paths found.")
            return
        print(tracker.report(findings))
        return

    if arch == 'arm64':
        from ablation.analyzers.taint_tracker_arm64 import ARM64TaintTracker
        tracker = ARM64TaintTracker.from_context(ctx)
        if getattr(args, 'interprocedural', False):
            findings = tracker.run_interprocedural(depth=getattr(args, 'depth', 4))
        else:
            findings = tracker.run()
        if not findings:
            print("No taint paths found.")
            return
        print(tracker.report(findings))
        return

    if arch == 'x86_32':
        from ablation.analyzers.taint_tracker_x86_32 import X86_32TaintTracker
        tracker = X86_32TaintTracker.from_path(p)
        findings = tracker.run_interprocedural()
        if not findings:
            print("No taint paths found.")
            return
        for finding in findings:
            print(finding)
        return

    delegated = {
        'mips32': cmd_mips,
        'mips64': cmd_mips64,
        'ppc32': cmd_ppc32,
        'ppc64': cmd_ppc64,
        'riscv32': cmd_riscv32,
        'riscv64': cmd_riscv64,
        'loongarch64': cmd_loongarch64,
        'arc': cmd_arc,
    }
    if arch in delegated:
        endian = _elf_endian(p)
        defaults = {
            'json': None,
            'full': False,
            'le': endian == 'little',
            'be': endian == 'big',
        }
        for name, value in defaults.items():
            if not hasattr(args, name):
                setattr(args, name, value)
        return delegated[arch](args)

    if arch != 'x86_64':
        raise SystemExit(f"Taint analysis is not supported for architecture: {arch}")

    from ablation.analyzers.xref_graph import XRefGraph
    from ablation.analyzers.taint_tracker_x86 import TaintTracker
    xg = XRefGraph.from_path(p)
    xg.build()
    tracker = TaintTracker(p, xref=xg)

    if getattr(args, 'flow_sensitive', False):
        print("[*] Running flow-sensitive CFG taint analysis (MFP + interprocedural BFS) ...")
        findings, chains = tracker.run_flow_sensitive()
        if not findings and not chains:
            print("No taint paths found.")
            return
        if findings:
            print(f"{len(findings)} intraprocedural finding(s):\n")
            for f in findings:
                print(f)
        if chains:
            print(f"\n{len(chains)} interprocedural chain(s):\n")
            for c in chains:
                print(c)
    elif getattr(args, 'interprocedural', False):
        depth = getattr(args, 'depth', 4)
        print(f"[*] Running interprocedural taint analysis (depth={depth}) ...")
        chains = tracker.run_interprocedural(depth=depth)
        if not chains:
            print("No taint paths found.")
            return
        print(f"{len(chains)} interprocedural chain(s):\n")
        for c in chains:
            print(c)
    else:
        findings = tracker.run()
        if not findings:
            print("No taint paths found.")
            return
        print(f"{len(findings)} taint finding(s):\n")
        for f in findings:
            print(f)


def cmd_overflow(args):
    """ARM32 integer overflow scan: MUL/UMULL with wire-controlled operands before allocation."""
    from ablation.analyzers.binary_context import BinaryContext

    p = str(_require_binary(args.binary))
    ctx = BinaryContext.load_or_build(p)

    if ctx.arch != 'arm32':
        print(f"overflow scan is ARM32-only (binary arch: {ctx.arch})")
        return

    from ablation.analyzers.intoverflow_scanner_arm32 import ARM32IntOverflowScanner
    scanner = ARM32IntOverflowScanner.from_context(ctx)
    findings = scanner.scan()
    print(scanner.report(findings))


def cmd_hpux(args):
    from ablation.hpux.cli import main as hpux_main

    return hpux_main(args.arguments)


def cmd_alpha(args):
    from ablation.alpha.cli import main as alpha_main

    return alpha_main(args.arguments)


def cmd_stirling(args):
    from ablation.stirling.cli import main as stirling_main

    return stirling_main(args.arguments)


def cmd_vms(args):
    from ablation.vms.cli import main as vms_main

    return vms_main(args.arguments)


def cmd_sunos(args):
    from ablation.sunos.cli import main as sunos_main

    return sunos_main(args.arguments)


def cmd_dynix(args):
    from ablation.dynix.cli import main as dynix_main

    return dynix_main(args.arguments)


def cmd_flexos(args):
    from ablation.flexos.cli import main as flexos_main

    return flexos_main(args.arguments)


def cmd_powerfw(args):
    from ablation.powerfw.cli import main as powerfw_main

    return powerfw_main(args.arguments)


def cmd_tandem(args):
    from ablation.tandem.cli import main as tandem_main

    return tandem_main(args.arguments)


def cmd_rom(args):
    from ablation.rom.cli import main as rom_main

    return rom_main(args.arguments)


def cmd_aix(args):
    from ablation.aix.cli import main as aix_main

    return aix_main(args.arguments)


def cmd_xar(args):
    from ablation.parsers.xar import main as xar_main

    return xar_main(args.arguments)


def cmd_msi(args):
    from ablation.parsers.msi_ole2 import main as msi_main

    return msi_main(args.arguments)


def cmd_macho(args):
    from ablation.analyzers.macho_loader import main as macho_main

    return macho_main(args.arguments)


def cmd_ibm_zos(args):
    from ablation.ibm_zos.cli import main as zos_main

    return zos_main(args.arguments)


def cmd_ibm_timi(args):
    from ablation.ibm_timi.cli import main as timi_main

    return timi_main(args.arguments)


def cmd_os2(args):
    from ablation.os2.cli import main as os2_main

    return os2_main(args.arguments)


def cmd_uefi(args):
    from ablation.parsers.uefi_fv import main as uefi_main

    return uefi_main(args.arguments)


def cmd_fat(args):
    from ablation.parsers.fat_eltorito import main as fat_main

    return fat_main(args.arguments)


def cmd_cab(args):
    from ablation.parsers.legacy_archives import main_cab

    return main_cab(args.arguments)


def cmd_lha(args):
    from ablation.parsers.legacy_archives import main_lha

    return main_lha(args.arguments)


def cmd_pkg(args):
    from ablation.parsers.pkg_archives import main_pkg

    return main_pkg(args.arguments)


def cmd_sfx(args):
    from ablation.parsers.sfx_containers import main_sfx

    return main_sfx(args.arguments)


def cmd_wic(args):
    from ablation.parsers.wic_ext4 import main_wic

    return main_wic(args.arguments)


def cmd_felix_fleet(args):
    from ablation.analyzers.felix_fleet import main_felix_fleet

    return main_felix_fleet(args.arguments)


def cmd_root(args):
    from ablation.parsers.cern_root import main_root

    return main_root(args.arguments)


def cmd_aria2(args):
    from ablation.parsers.aria2_control import main_aria2

    return main_aria2(args.arguments)


def cmd_window(args):
    """Annotated disassembly window around a VA: suitable for any coding agent or LLM."""
    from ablation.analyzers.window_analyzer import WindowAnalyzer

    p = str(_require_binary(args.binary))
    va = int(args.va, 16)
    back = args.back
    window = args.window

    wa = WindowAnalyzer.from_path(p)
    text = wa.dump_text(va=va, window=window, align_back=back, header=True)
    print(text)

    if args.calls:
        calls = wa.calls_in_window(va=va, window=window, align_back=back)
        if calls:
            print(f"\nCall sites ({len(calls)}):")
            for site, target, label in calls:
                tag = f"  -> {label}" if label else ""
                print(f"  0x{site:x}  ->  0x{target:x}{tag}")

    if args.funcs:
        starts = wa.find_func_starts(va=va, window=window, align_back=back)
        if starts:
            print(f"\nFunction starts ({len(starts)}):")
            for s in starts:
                print(f"  0x{s:x}")


def cmd_profile(args):
    """Full function profile: strings + call site args + sink flags."""
    from ablation.analyzers.binary_context import BinaryContext
    from ablation.analyzers.func_profiler import FuncProfiler

    p = str(_require_binary(args.binary))
    va = int(args.va, 16)
    ctx = BinaryContext.load_or_build(p)

    fp = FuncProfiler.from_context(ctx)
    profile = fp.profile(va=va)
    print(profile.fmt())

    if profile.sink_calls:
        print(f"\nSink calls ({len(profile.sink_calls)}):")
        for sc in profile.sink_calls:
            print(f"  0x{sc.va:x}  {sc.target_name}  [SINK]")


def cmd_cfg(args):
    from ablation.analyzers.cfg_builder import CFGBuilder

    p = str(_require_binary(args.binary))
    va = int(args.va, 16)

    builder = CFGBuilder(p)
    cfg = builder.build_function(va)

    s = cfg.stats()
    print(f"CFG for 0x{va:x}: {s['blocks']} blocks, {s['edges']} edges, {s['instructions']} instructions\n")
    for bb_va, bb in sorted(cfg.blocks.items()):
        succs = ', '.join(f'0x{s:x}' for s in bb.succs)
        print(f"  0x{bb_va:x}..0x{bb.end:x}  succs=[{succs}]")
        if args.insns:
            for insn_va, mnem, ops in bb.insns:
                print(f"    0x{insn_va:x}  {mnem} {ops}")


def cmd_crypto(args):
    from ablation.core.firmware_analyzer import scan_firmware_file
    from ablation.core.render import (
        RED, ORANGE, YELLOW, GREEN, GRAY, BOLD, DIM, RESET,
        box, sbox, section,
    )

    p = str(_require_binary(args.binary))
    result = scan_firmware_file(p)

    _SEV_COLOR = {'CRITICAL': RED, 'HIGH': RED, 'MEDIUM': ORANGE, 'LOW': YELLOW}

    print(box([
        BOLD + f"crypto  {result['filepath']}" + RESET,
        DIM + (f"size: {result['size']:,} bytes  "
               f"entropy sections: {len(result['entropy_sections'])}  "
               f"signatures: {len(result['signatures'])}") + RESET,
    ]))
    print()

    findings = result['findings']
    if findings:
        print(section('FINDINGS', RED))
        print()
        for f in findings:
            c = _SEV_COLOR.get(f['severity'], GRAY)
            print(sbox([
                c + f"[{f['severity']}]  {f['category']}" + RESET,
                DIM + str(f['detail']) + RESET,
            ], c))
            print()
    else:
        print(GREEN + 'No findings.' + RESET)
        print()

    if result['entropy_sections']:
        print(section('ENTROPY TRANSITIONS', GRAY))
        print()
        _ETYPE_COLOR = {'encrypted': RED, 'compressed': YELLOW}
        for sec in result['entropy_sections']:
            ec = _ETYPE_COLOR.get(sec['type'], GRAY)
            print(f"  {ec}{sec['type']:<14}{RESET}"
                  f"  {DIM}offset 0x{sec['offset']:08x}  "
                  f"entropy {sec['entropy']:.2f}{RESET}")
        print()


def cmd_corpus(args):
    from ablation.analyzers.corpus_builder import CorpusBuilder

    p = str(_require_binary(args.binary))
    db = Path(args.db).expanduser()
    product = args.product or Path(p).stem
    version = args.version or 'unknown'

    cb = CorpusBuilder(db_path=str(db))
    n = cb.build(p, product=product, version=version, progress=True)
    print(f"\nCorpus built: {n} functions indexed")
    print(f"DB: {db}")

    if args.sigs:
        from ablation.analyzers.sig_library import SigLibrary
        print("\nRunning signature matching on unnamed functions ...")
        lib = SigLibrary()
        renamed = lib.auto_name(str(db), dry_run=False)
        if renamed:
            print(f"Renamed {renamed} fn_0x* functions via signature matching")
        else:
            print("No unnamed functions matched known signatures")


def cmd_sweep(args):
    import json as _json
    from ablation.analyzers.binary_context import BinaryContext
    from ablation.analyzers.pattern_library import PatternLibrary
    from ablation.analyzers.semantic_search import SemanticSearcher, _DEFAULT_DB as _SEARCHER_DEFAULT_DB

    p = str(_require_binary(args.binary))
    db = Path(args.db).expanduser()

    print(f"Building corpus for {Path(p).name} ...")
    _build_corpus_for(p, db)

    if getattr(args, 'all_db', False):
        searcher = SemanticSearcher(str(db))
        n = searcher.build_corpus()
        print(f"Corpus: {n} functions. Running pattern sweep ...")
    else:
        ctx = BinaryContext.load_or_build(p)
        if db.resolve() == Path(_SEARCHER_DEFAULT_DB).expanduser().resolve():
            searcher = SemanticSearcher.from_context(ctx)
        else:
            searcher = SemanticSearcher.from_context(ctx, db_path=str(db))
        n = len(searcher._meta) if searcher._meta is not None else searcher.build_corpus()
        print(f"Corpus: {n} scoped functions. Running pattern sweep ...")

    pl = PatternLibrary()
    if n == 0 and not getattr(args, 'all_db', False):
        results = {}
    else:
        results = pl.sweep(searcher, top_k=args.top_k, min_score=args.min_score)

    if args.sarif:
        from ablation.export.sarif import sweep_to_sarif
        doc = sweep_to_sarif(results, binary_path=p, min_score=args.min_score)
        Path(args.sarif).write_text(_json.dumps(doc, indent=2))
        print(f"SARIF written to {args.sarif}")
    elif args.json:
        from ablation.export.json_export import sweep_to_json
        doc = sweep_to_json(results, binary_path=p, min_score=args.min_score)
        Path(args.json).write_text(_json.dumps(doc, indent=2))
        print(f"JSON written to {args.json}")
    else:
        print(pl.fmt_sweep(results, binary_name=Path(p).name))


def _emit_flex_json(payload: dict, json_arg: str | None) -> bool:
    """Emit JSON to stdout (when json_arg == '-') or write to file. Returns True if emitted."""
    if json_arg is None:
        return False
    text = json.dumps(payload, indent=2)
    if json_arg == '-':
        print(text)
    else:
        Path(json_arg).write_text(text + '\n', encoding='utf-8')
        print(f"JSON written to {json_arg}")
    return True


def cmd_fit(args):
    from ablation.analyzers.uboot_fit import UBootFitAnalyzer, UBootFitError

    target = _require_binary(args.target)
    try:
        analyzer = UBootFitAnalyzer.from_path(target)
        report = analyzer.analyze()
    except UBootFitError as exc:
        print(f"error: {exc}", file=sys.stderr)
        sys.exit(1)

    json_arg = getattr(args, 'json', None)

    extract_script = getattr(args, 'extract_script', None)
    if extract_script:
        script_text = analyzer.extract_script()
        if script_text is None:
            print("error: target does not contain a U-Boot legacy script", file=sys.stderr)
            sys.exit(1)
        Path(extract_script).write_text(script_text, encoding='utf-8')
        if json_arg != '-':
            print(f"Script extracted to {extract_script}")

    extract_dir = getattr(args, 'extract_dir', None)
    if extract_dir:
        try:
            written = analyzer.extract_images(extract_dir)
        except UBootFitError as exc:
            print(f"error: {exc}", file=sys.stderr)
            sys.exit(1)
        if json_arg != '-':
            print(f"Extracted {len(written)} image(s) to {extract_dir}")

    if _emit_flex_json(report.to_dict(), json_arg):
        return

    print(report.summary())


def _detect_rootfs_source(target: Path) -> str:
    """Auto-detect rootfs source type: 'dir', 'tar', 'cpio', or 'image'."""
    import bz2
    import gzip
    import lzma

    if target.is_dir():
        return 'dir'

    lower = target.name.lower()
    if lower.endswith(('.tar', '.tar.gz', '.tgz', '.tar.bz2', '.tbz2', '.tar.xz', '.txz', '.tar.zst')):
        return 'tar'
    if lower.endswith(('.cpio', '.cpio.gz', '.cpio.xz', '.cpio.bz2', '.cpgz')):
        return 'cpio'
    if lower.endswith(('.wic', '.img', '.ext2', '.ext3', '.ext4')):
        return 'image'

    try:
        with target.open('rb') as fh:
            head = fh.read(512)
    except OSError:
        return 'image'

    if head[:6] in (b'070701', b'070702', b'070707'):
        return 'cpio'
    if len(head) >= 263 and head[257:262] == b'ustar':
        return 'tar'

    decompressed = b''
    try:
        if head[:2] == b'\x1f\x8b':
            with gzip.open(target, 'rb') as gz:
                decompressed = gz.read(512)
        elif head[:6] == b'\xfd7zXZ\x00':
            with lzma.open(target, 'rb') as xz:
                decompressed = xz.read(512)
        elif head[:3] == b'BZh':
            with bz2.BZ2File(target, 'rb') as bz:
                decompressed = bz.read(512)
    except Exception:
        decompressed = b''

    if decompressed[:6] in (b'070701', b'070702', b'070707'):
        return 'cpio'
    if len(decompressed) >= 263 and decompressed[257:262] == b'ustar':
        return 'tar'

    return 'image'


def cmd_rootfs(args):
    from ablation.analyzers.embedded_rootfs_scanner import EmbeddedRootfsScanner

    target = _require_binary(args.target)
    source_type = _detect_rootfs_source(target)
    strip_prefix = getattr(args, 'strip_prefix', None)
    partition = getattr(args, 'partition', 1)

    try:
        if source_type == 'dir':
            scanner = EmbeddedRootfsScanner.from_dir(str(target))
        elif source_type == 'tar':
            scanner = EmbeddedRootfsScanner.from_tar(str(target), strip_prefix=strip_prefix)
        elif source_type == 'cpio':
            scanner = EmbeddedRootfsScanner.from_cpio(str(target), strip_prefix=strip_prefix)
        else:
            scanner = EmbeddedRootfsScanner.from_image(str(target), partition_index=partition)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        sys.exit(1)

    findings = scanner.scan()
    include_inventory = bool(getattr(args, 'inventory', False))
    json_arg = getattr(args, 'json', None)

    if json_arg is not None:
        payload = {
            'target': str(target),
            'metadata': scanner.metadata(),
            'findings': [
                {
                    'severity': f.severity,
                    'category': f.category,
                    'title': f.title,
                    'detail': f.detail,
                }
                for f in findings
            ],
            'inventory': scanner.inventory(),
        }
        _emit_flex_json(payload, json_arg)
        return

    print(scanner.report(findings), end='')
    if include_inventory:
        meta = scanner.metadata()
        inv = scanner.inventory()
        counts = inv.get('counts', {})
        print("Metadata:")
        print(f"  source_type  : {meta.get('source_type')}")
        print(f"  strip_prefix : {meta.get('strip_prefix') or '<none>'}")
        print(f"  entry_count  : {meta.get('entry_count')}")
        print(f"  hostname     : {meta.get('hostname') or '<none>'}")
        print(f"  login_users  : {', '.join(meta.get('login_users') or []) or '<none>'}")
        print(f"  wheel_members: {', '.join(meta.get('wheel_members') or []) or '<none>'}")
        print("Inventory:")
        print(
            f"  total={counts.get('total', 0)}  "
            f"usr_local_bin={counts.get('usr_local_bin', 0)}  "
            f"opt={counts.get('opt', 0)}  "
            f"usr_lib_firmware={counts.get('usr_lib_firmware', 0)}  "
            f"elf_binaries={counts.get('elf_binaries', 0)}  "
            f"fpga_payloads={counts.get('fpga_payloads', 0)}"
        )
        for bucket in ('usr_local_bin', 'opt', 'usr_lib_firmware'):
            entries = inv.get(bucket, [])
            if not entries:
                continue
            print(f"  [{bucket}]")
            for item in entries:
                kind = item.get('type', 'file')
                arch = item.get('elf_arch') or '-'
                print(
                    f"    {item['path']}  ({kind}, size={item.get('size', 0)}, "
                    f"elf={item.get('is_elf')}, arch={arch})"
                )


def cmd_hwmap(args):
    from ablation.analyzers.hw_bus_mapper import HwBusMapper

    p = str(_require_binary(args.binary))
    report = HwBusMapper.from_path(p).analyze()
    if _emit_flex_json(report.to_dict(), getattr(args, 'json', None)):
        return
    print(report.summary())


def cmd_step7(args):
    from ablation.parsers.siemens_step7 import DbfTable, Step7Project

    p = _require_binary(args.target)
    result = Step7Project.from_target(p)
    if _emit_flex_json(result.to_dict(), getattr(args, 'json', None)):
        return
    if isinstance(result, DbfTable):
        col_names = ', '.join(f"{f.name}:{f.field_type}({f.length})" for f in result.fields[:10])
        print(
            f"DBF Table: {result.name} (version=0x{result.version:02x}, "
            f"active={len(result.records)}/{result.record_count}, deleted={result.deleted_count})\n"
            f"  Columns : {col_names}"
        )
        return
    print(result.summary())


def cmd_labview(args):
    from ablation.parsers.labview_vi import LabViewAnalyzer

    p = _require_binary(args.target)
    report = LabViewAnalyzer.from_target(p)
    if _emit_flex_json(report.to_dict(), getattr(args, 'json', None)):
        return
    print(report.summary())


def cmd_ltx(args):
    from ablation.analyzers.xilinx_ltx import XilinxLtx, XilinxLtxError

    target = _require_binary(args.target)
    auto_pair = not bool(getattr(args, 'no_pair', False))
    explicit_image = getattr(args, 'image', None)
    try:
        if explicit_image:
            report = XilinxLtx.from_file(target, auto_pair=False)
            report.pair_with_image(explicit_image)
        else:
            report = XilinxLtx.from_target(target, auto_pair=auto_pair)
    except XilinxLtxError as exc:
        print(f"error: {exc}", file=sys.stderr)
        sys.exit(1)

    if _emit_flex_json(report.to_dict(), getattr(args, 'json', None)):
        return
    print(report.summary())


def cmd_aximap(args):
    from ablation.analyzers.xilinx_axi_bd import XilinxAxiDesign, XilinxAxiError

    target = _require_binary(args.target)
    dtbo_arg = getattr(args, 'dtbo', None)
    binaries_arg = getattr(args, 'binary', None) or []
    prefix_arg = getattr(args, 'prefix', None)
    try:
        low_name = target.name.lower()
        if target.is_file() and low_name.endswith(('.tar', '.tar.gz', '.tgz', '.tar.bz2', '.tar.xz')):
            report = XilinxAxiDesign.from_tar(
                target,
                prefix_filter=prefix_arg,
                dtbo=dtbo_arg,
                binaries=binaries_arg or None,
            )
        else:
            report = XilinxAxiDesign.from_file(
                target,
                dtbo=dtbo_arg,
                binaries=binaries_arg or None,
            )
    except XilinxAxiError as exc:
        print(f"error: {exc}", file=sys.stderr)
        sys.exit(1)

    if _emit_flex_json(report.to_dict(), getattr(args, 'json', None)):
        return
    print(report.summary())


def cmd_daq(args):
    from ablation.analyzers.hsio_wupper_daq import HsioWupperDaqError, analyze_daq_target

    target = _require_binary(args.target)
    max_pkts = getattr(args, 'max_packets', 4096)
    try:
        report = analyze_daq_target(target, max_stored_packets=max_pkts)
    except HsioWupperDaqError as exc:
        print(f"error: {exc}", file=sys.stderr)
        sys.exit(1)

    if _emit_flex_json(report.to_dict(), getattr(args, 'json', None)):
        return
    print(report.summary())


def cmd_xsa(args):
    from ablation.analyzers.xilinx_xsa import XilinxXsaError, analyze_xsa_target

    target = _require_binary(args.target)
    try:
        report = analyze_xsa_target(target)
    except XilinxXsaError as exc:
        print(f"error: {exc}", file=sys.stderr)
        sys.exit(1)

    if _emit_flex_json(report.to_dict(), getattr(args, 'json', None)):
        return
    print(report.summary())


def cmd_findings(args):
    import json as _json
    from ablation.analyzers.finding_registry import FindingRegistry

    reg = FindingRegistry()
    findings = reg.list_findings()

    if not findings:
        print("No confirmed findings recorded.")
        return

    if args.sarif:
        from ablation.export.sarif import findings_to_sarif
        doc = findings_to_sarif(findings)
        Path(args.sarif).write_text(_json.dumps(doc, indent=2))
        print(f"SARIF written to {args.sarif}")
        return

    if args.json:
        from ablation.export.json_export import findings_to_json
        doc = findings_to_json(findings)
        Path(args.json).write_text(_json.dumps(doc, indent=2))
        print(f"JSON written to {args.json}")
        return

    print(f"{len(findings)} finding(s):\n")
    for f in findings:
        print(f"  [{f.get('severity','?')}] {f.get('product','')}  {f.get('title','')}")


def cmd_driver(args):
    from ablation.analyzers.kernel_driver_analyzer import KernelDriverAnalyzer
    import json as _json2

    p = _require_binary(args.binary)
    kda = KernelDriverAnalyzer.from_path(str(p))
    report = kda.analyze()

    if report.error:
        print(f"error: {report.error}", file=sys.stderr)
        sys.exit(1)

    if args.json:
        Path(args.json).write_text(_json2.dumps(report.summary(), indent=2))
        print(f"JSON written to {args.json}")
        return

    print(report.fmt())


def cmd_byovd(args):
    from ablation.analyzers.byovd_detector import BYOVDDetector
    import json as _json3

    p = _require_binary(args.binary)
    det = BYOVDDetector.from_path(str(p))
    report = det.analyze()

    if args.json:
        Path(args.json).write_text(_json3.dumps(report.summary(), indent=2))
        print(f"JSON written to {args.json}")
        return

    print(report.fmt())


_RECENT_UPDATES = """\
v3.4.0 (2026-09-30)  LoongArch64 taint tracker + decoder
  ablation loongarch64       <binary> [--interprocedural] [--depth N] [--full] [--json FILE]
  ablation loongarch64-decode <binary> [--base N] [--frames] [--limit N] [--json FILE]
  - LoongArch64TaintTracker: lp64 ABI; $a0-$a7 args, $ra caller-saved
  - Sources: recv/recvfrom/read/fgets (libc) + copy_from_user/nla_get_string (kernel)
  - Sinks: system/execve/strcpy/memcpy (libc) + copy_to_user/call_usermodehelper (kernel)
  - Escalation (CRITICAL): commit_creds, prepare_kernel_cred
  - Syscall tracking: $a7 const-folding -> 318-entry asm-generic table; source/sink/escalation
  - Exception paths: ertn (no successors), break/dbcl (trap)
  - from_path_full(): .eh_frame FDE + DWARF subprogram + BTF func_info
  - PLT resolution: R_LARCH_JUMP_SLOT -> exact plt_va -> sym_name (no ±16 scan)
  - Targets: TencentOS 4.6 server packages, Loongson 3A5000/3C5000, kernel modules

v3.3.0 (2026-09-30)  nanoMIPS taint tracker
  ablation nanomips-taint <binary> [--le] [--interprocedural] [--depth N] [--json FILE]
  - NanoMIPSTaintTracker: O32-compatible ABI; $a0-$a3 args, $v0 return,
    $t0-$t9 caller-saved; no branch delay slots
  - Sources: recv/recvfrom/read/fgets/gets/fread (return value in $v0)
  - Sinks: system/execve/execl/execvp/popen/strcpy/sprintf/snprintf/memcpy/strcat/bcopy
  - Two paths: capstone 6.x full decode (register-level) or conservative fallback
    (frame-walk BALC target extraction + conservative $a0-$a3 taint after source call)
  - BALC target decode: P32 bits[31:26]=0x2a, 26-bit signed offset; P16 bits[15:10]=0b110010, 10-bit
  - Return: JRC $ra (no delay slot); Call: BALC (P16/P32), JALRC (P32)
  - PLT stub size: 12 bytes (3 × P32 insns); prologue: ADDIU $sp, $sp, -N
  - Targets: Ingenic X-series (JZ4780, X1000, X2000), MediaTek Helio embedded,
    MIPS32r6 microcontrollers

v3.2.0 (2026-09-24)  Renesas V850 taint tracker + frame decoder
  ablation v850       <binary> [--be] [--interprocedural] [--depth N] [--json FILE]
  ablation v850-decode <binary> [--be] [--base N] [--frames] [--limit N] [--json FILE]
  - V850TaintTracker: V850 EABI ABI; r6-r9 args (4 regs only), r10 return,
    r20-r29 callee-saved; pure-Python (no capstone V850)
  - Sources: recv/recvfrom/read/fgets/gets/fread (return value in r10)
  - Sinks: system/execve/execl/execvp/popen/strcpy/sprintf/snprintf/memcpy/strcat
  - V850Decoder: mixed 16/32-bit frame walker; width discriminant: op6>=0x20 -> 32-bit
  - JARL disp22, lp: direct call; JMP [lp]: return
  - JARL target: sign_extend_22({hw1[15:0], hw0[15:11]<<1})
  - Prologue scan: PREPARE instruction (GCC V850 EABI function entry marker)
  - Default little-endian (V850ES/SJ3 GCC); --be for big-endian variants
  - DisasmEngine: arch='v850' routes through V850Decoder (_v850_stream)
  - Targets: Renesas RH850/G3M + G3MH (automotive ECU, AUTOSAR), V850E2R (industrial),
    V850E3V5 (dual-core ASIL-D), NEC V850ES/SJ3 (power systems, white goods)

v3.1.0 (2026-09-24)  RISC-V 64-bit taint tracker
  ablation riscv64    <binary> [--interprocedural] [--depth N] [--json FILE]
  - RISCV64TaintTracker: RISC-V Linux lp64 ABI; a0-a7 args (8 regs), a0 return,
    s0-s11 callee-saved; capstone CS_ARCH_RISCV + CS_MODE_RISCV64 + CS_MODE_RISCVC
  - RV64-specific ops: ld/sd, addiw, addw/subw/mulw/divw/remw, sllw/srlw/sraw,
    c.ld/c.ldsp/c.addiw/c.addw/c.subw
  - Call/ret detection identical to RV32: jal/jalr/ret/c.jr ra
  - Targets: VisionFive 2, SiFive Unmatched, Milk-V Pioneer, SpacemiT K1,
    SOPHON BM1684, OpenWrt RISC-V 64, PLCT RISC-V Linux servers

v3.0.0 (2026-09-24)  RISC-V 32-bit taint tracker
  ablation riscv32    <binary> [--interprocedural] [--depth N] [--json FILE]
  - RISCV32TaintTracker: RISC-V Linux ilp32 ABI; a0-a7 args (8 regs), a0 return,
    s0-s11 callee-saved; no delay slots; capstone CS_ARCH_RISCV + CS_MODE_RISCV32 + CS_MODE_RISCVC
  - Sources: recv/recvfrom/read/fgets/gets/fread (return value in a0)
  - Sinks: system/execve/execl/execvp/popen/strcpy/sprintf/snprintf/memcpy/strcat
  - Call detection: jal (direct, PC-rel 21-bit), jalr (indirect), c.jal/c.jalr (RVC)
  - Return detection: ret (= jalr zero, 0(ra)), c.jr ra, jr ra
  - Prologue scan: addi sp, sp, -N (or c.addi16sp for RVC); function-start heuristic
  - DisasmEngine: arch='riscv'/'riscv32' + CS_MODE_RISCVC (compressed always on)
  - Targets: SiFive/StarFive Linux SoCs, Allwinner D1, ESP32-C3, GD32VF103, VisionFive 2,
    Milk-V Duo, Kendryte K210, OpenWrt RISC-V, Sipeed Maix

v2.9.0 (2026-09-25)  Synopsys DesignWare ARC taint tracker + frame decoder
  ablation arc        <binary> [--be] [--interprocedural] [--depth N] [--json FILE]
  ablation arc-decode <binary> [--be] [--base N] [--frames] [--limit N] [--json FILE]
  - ARCTaintTracker: ARC Linux ABI; r0-r7 args (8 regs), r0 return,
    r13-r25 callee-saved; no delay slots; pure-Python (no capstone ARC)
  - Sources: recv/recvfrom/read/fgets/gets/fread (return value in r0)
  - Sinks: system/execve/execl/execvp/popen/strcpy/sprintf/snprintf/memcpy/strcat
  - ARCDecoder: mixed 16/32-bit frame walker; discriminant: (hw0>>11)&0x1f >= 0x18 -> 16-bit
  - BL detection: (hw0 & 0xFE00) == 0x2200 (op5=4, unconditional, link bit set)
  - J[blink] return: (hw0 & 0xFE00)==0x3800 + (hw1 & 0x003F)==0x001F
  - Prologue scan: push_s blink (compact 16-bit) or op5=0x18 heuristic
  - Default little-endian (Linux ARC HS); --be for ARC 600/700 big-endian targets
  - DisasmEngine: arch='arc'/'arc32' routes through ARCDecoder (_arc_stream)
  - Targets: ARC EM/HS (IoT MCU, smart TV, storage), ARC 770D, automotive SoCs

v2.8.0 (2026-09-24)  PowerPC 64-bit taint tracker
  ablation ppc64   <binary> [--le] [--interprocedural] [--depth N] [--json FILE]
  - PPC64TaintTracker: ELFv2 (OpenPOWER Linux) and ELFv1 (AIX/old Linux PPC64)
    ABI; r3-r10 args (8 regs), r3 return, r14-r31 callee-saved; no delay slots
  - Sources: recv/recvfrom/read/fgets/gets/fread (return value in r3)
  - Sinks: system/execve/execl/execvp/popen/strcpy/sprintf/snprintf/memcpy/strcat
  - 64-bit ops: LD/STD/STDU/MULLD/DIVD/DIVDU/SLD/SRD/RLDICL/RLDICR/EXTSW
  - Prologue scan: stdu r1, -N(r1) for function-start discovery without symbols
  - Interprocedural BFS: follows tainted args r3-r10 through direct bl callees
  - Big-endian (IBM POWER/AIX, old OpenPOWER, Apple G5, Juniper MX/PTX)
  - Little-endian: POWER8+ OpenPOWER Linux
  - DisasmEngine: ppc64 arch stdu prologue detection added

v2.7.0 (2026-09-24)  PowerPC 32-bit taint tracker
  ablation ppc32   <binary> [--le] [--interprocedural] [--depth N] [--json FILE]
  - PPC32TaintTracker: System V / EABI ABI; r3-r10 args (8 regs), r3 return,
    r13-r31 callee-saved; no branch delay slots
  - Sources: recv/recvfrom/read/fgets/gets/fread (return value in r3)
  - Sinks: system/execve/execl/execvp/popen/strcpy/sprintf/snprintf/memcpy/strcat
  - Call detection: bl (direct), bctrl (indirect via CTR for PLT stubs)
  - Return detection: blr/blrl
  - Prologue scan: stwu r1, -N(r1) for function-start discovery without symbols
  - Interprocedural BFS: follows tainted args r3-r10 through direct bl callees
  - Big-endian (Cisco IOS 7200/3700, MikroTik RB600, VxWorks)
  - Little-endian: POWER LE Linux userspace
  - DisasmEngine: arch='ppc'/'ppc32'/'ppc64' + endian kwarg;
    _is_prologue stwu detection; stream() PPC branch/call/ret classification

v2.6.0 (2026-09-24)  MIPS 32+nM and MIPS 64 support
  ablation mips64   <binary> [--le] [--json FILE]
  ablation nanomips <binary> [--le] [--json FILE]
  - MIPS64TaintTracker: N64 ABI; 8 arg regs ($a0-$a3 + $t0-$t3 for $8-$11);
    64-bit ops LD/SD/DADDU/DADDIU/DMULT; delay-slot aware; interprocedural BFS
    big-endian (Cisco IOS/OCTEON) and little-endian (RouterOS 64)
  - NanoMIPSDecoder: variable-length frame walker P16/P32/P48 (16/32/48-bit);
    full decode with capstone 6.x; branch-hint fallback on capstone 5.x;
    function-start prologue heuristic; Ingenic SoC and MediaTek embedded
  - DisasmEngine: arch='mips32'/'mips64'/'mips32r6'/'nanomips' + endian kwarg;
    MIPS prologue detection (addiu/daddiu $sp,$sp,-N); MIPS stream() classification

v2.5.0 (2026-09-24)  HeapUAFScanner, MIPS32FuncProfiler, ByovdDetector aliases

v2.4.0 (2026-09-24)  MIPS32 taint tracker + cross-binary taint + IOCTL surface
  ablation mips <binary> [--le]
  ablation ioctl-surface <driver.sys>
  - MIPS32TaintTracker: O32 ABI; $a0-$a3 args, $v0 return; caller/callee-saved model
  - Sources: recv/recvfrom/read/fgets/gets/fread
  - Sinks: system/execve/execl/execvp/popen/strcpy/sprintf/memcpy/strcat/snprintf
  - Load-delay slot aware (delay slot instruction executes before branch takes effect)
  - Big-endian (RouterOS, Broadcom) and little-endian (embedded CPE) support
  - Intraprocedural + interprocedural BFS up to depth 4
  - CrossBinaryTaintTracker: follows taint across library boundaries via LibGraph;
    seeds tainted return values at each export crossing
  - IoctlAttackSurface: per-IOCTL handler attack surface report; pairs CTL_CODE
    decode with METHOD_NEITHER flag and handler disassembly window

v2.3.0 (2026-09-24)  Heap vulnerability scanner
  ablation heap <binary>
  - INT_OVERFLOW_BEFORE_ALLOC: IMUL/MUL/SHL result to malloc without overflow check
    (TAOSSA Ch6 L6-2 width*height pattern, L6-3 nresp*sizeof pattern)
  - USE_AFTER_FREE: free(ptr) then dereference of same register in same function
  - DOUBLE_FREE: same register freed twice without intervening reassignment
  - OFF_BY_ONE_ALLOC: strlen result to malloc without +1 for NUL terminator

v2.2.0 (2026-09-24)  BYOVD detector
  ablation byovd <file.sys>
  - Wraps KernelDriverAnalyzer with BYOVD-specific scoring (0-100)
  - 8 attack paths: PHYS_MEM_ARBITRARY_RW, MDL_KERNEL_WRITE,
    MSR_LSTAR_MANIPULATION, SSDT_HOOK, TOKEN_STEALING_LPE, SMEP_BYPASS,
    APC_KERNEL_INJECTION, VIRTUAL_MEM_WRITE
  - Signed driver + METHOD_NEITHER IOCTL + dangerous primitive = BYOVD_CONFIRMED
  - Grounded in PRE ch3 IRP walk-through: MmMapIoSpace, MapMdl sequence,
    KeServiceDescriptorTable SSDT hook, MSR_LSTAR read/write

v2.1.0 (2026-09-24)  Format string vulnerability scanner
  ablation fmtstr <binary>
  - Scans x86-64 ELF for printf/fprintf/syslog/err/warn family calls
    where the format argument is not a string literal
  - 28 format string sinks: printf, fprintf, sprintf, snprintf, syslog,
    err, errx, warn, warnx, wprintf, fwprintf, vsnprintf, and variants
  - Static backward trace from each call site: LEA [rip+offset] into
    .rodata = SAFE; MOV from stack slot or arg register = VULNERABLE
  - Two-hop detection: vsnprintf output buffer reused as syslog format arg
  - Verdicts: VULNERABLE / SUSPICIOUS / SAFE with write instruction context

v2.0.0 (2026-09-24)  Windows kernel driver RE
  ablation driver <file.sys>
  - IRP/IOCTL dispatch extraction (capstone DriverEntry disassembly)
  - CTL_CODE decoder; METHOD_NEITHER (raw user pointer) flagged
  - 40+ kernel API risk classifications across 12 classes
  - 20+ callback registrations (edr_like / rootkit_risk / info)
  - Pool tag extraction from MOV R8D byte pattern
  - Dangerous patterns: CR0/CR4 sequences, MSR_LSTAR read/write,
    L"KeServiceDescriptorTable" wide-string scan, RDMSR/WRMSR,
    CLI/STI/HLT, SWAPGS, IRETQ, I/O ports
  - WDM / KMDF / minifilter classification; PDB path; Authenticode

v1.9.1 (2026-09-24)  see CHANGELOG.md for earlier entries
"""


def cmd_fmtstr(args):
    from ablation.analyzers.format_string_scanner import FormatStringScanner

    p = str(_require_binary(args.binary))
    scanner = FormatStringScanner.from_path(p)
    findings = scanner.scan()

    if args.json:
        import json
        out = [f.as_dict() for f in findings if f.verdict != 'SAFE']
        with open(args.json, 'w') as fh:
            json.dump(out, fh, indent=2)
        print(f"Wrote {len(out)} findings to {args.json}")
    else:
        non_safe = [f for f in findings if f.verdict != 'SAFE']
        print(scanner.report(non_safe))


def cmd_heap(args):
    from ablation.analyzers.heap_vuln_scanner import HeapVulnScanner

    p = str(_require_binary(args.binary))
    scanner = HeapVulnScanner.from_path(p)
    findings = scanner.scan()

    if args.json:
        import json
        data = [
            {
                'kind': f.kind, 'func_va': hex(f.func_va), 'site_va': hex(f.site_va),
                'severity': f.severity, 'description': f.description,
                'alloc_sym': f.alloc_sym, 'freed_at': hex(f.freed_at) if f.freed_at else '',
            }
            for f in findings
        ]
        Path(args.json).write_text(json.dumps(data, indent=2))
        print(f"Wrote {len(data)} findings to {args.json}")
    else:
        print(scanner.report(findings))


def cmd_mips(args):
    from ablation.analyzers.taint_tracker_mips import MIPS32TaintTracker

    p = str(_require_binary(args.binary))
    endian = 'little' if args.le else 'big'
    tracker = MIPS32TaintTracker.from_path(p, endian=endian)
    if args.interprocedural:
        findings = tracker.run_interprocedural(depth=args.depth)
    else:
        findings = tracker.run()

    if args.json:
        import json
        data = [
            {
                'func_va': hex(f.func_va), 'sink_va': hex(f.sink_va),
                'sink_name': f.sink_name, 'tainted_args': f.tainted_args,
                'source': f.source_name,
            }
            for f in findings
        ]
        Path(args.json).write_text(json.dumps(data, indent=2))
        print(f"Wrote {len(data)} findings to {args.json}")
    else:
        print(tracker.report(findings))


def cmd_mips64(args):
    from ablation.analyzers.taint_tracker_mips64 import MIPS64TaintTracker

    p = str(_require_binary(args.binary))
    endian = 'little' if args.le else 'big'
    tracker = MIPS64TaintTracker.from_path(p, endian=endian)
    if args.interprocedural:
        findings = tracker.run_interprocedural(depth=args.depth)
    else:
        findings = tracker.run()

    if args.json:
        import json
        data = [
            {
                'func_va': hex(f.func_va), 'func_name': f.func_name,
                'sink_va': hex(f.sink_va), 'sink_name': f.sink_name,
                'tainted_args': f.tainted_args, 'source': f.source_name,
            }
            for f in findings
        ]
        Path(args.json).write_text(json.dumps(data, indent=2))
        print(f"Wrote {len(data)} findings to {args.json}")
    else:
        print(tracker.report(findings))


def cmd_nanomips(args):
    from ablation.analyzers.nanomips_decoder import NanoMIPSDisasm

    binary_path = _require_binary(args.binary)
    data = binary_path.read_bytes()
    endian = 'little' if args.le else 'big'
    dis = NanoMIPSDisasm(endian=endian)

    if args.frames:
        print(dis.report_frames(data, base_addr=args.base, limit=args.limit))
        return

    starts = dis.find_function_starts(data, base_addr=args.base)
    if args.json:
        import json
        out = [{'func_va': hex(va)} for va in starts]
        Path(args.json).write_text(json.dumps(out, indent=2))
        print(f"Wrote {len(out)} function starts to {args.json}")
    else:
        print(f"nanoMIPS function starts ({len(starts)} found, base={hex(args.base)}):")
        for va in starts:
            print(f"  {hex(va)}")
        if not dis.has_full_decode:
            print("\nNote: install capstone 6.x for full nanoMIPS decode.")


def cmd_nanomips_taint(args):
    from ablation.analyzers.taint_tracker_nanomips import NanoMIPSTaintTracker

    p = str(_require_binary(args.binary))
    endian = 'little' if args.le else 'big'
    tracker = NanoMIPSTaintTracker.from_path(p, endian=endian)

    if not tracker.has_full_decode:
        print("Note: capstone 6.x not available; using conservative fallback decode.")
        print("      Install capstone 6.x for register-level precision.\n")

    if args.interprocedural:
        findings = tracker.run_interprocedural(depth=args.depth)
    else:
        findings = tracker.run()

    if args.json:
        import json
        data = [
            {
                'func_va': hex(f.func_va) if hasattr(f, 'func_va') else hex(f.func_chain[0]),
                'sink_va': hex(f.sink_va),
                'sink_name': f.sink_name,
                'tainted_args': f.tainted_args,
                'source': f.source_name,
                'full_decode': f.full_decode,
            }
            for f in findings
        ]
        Path(args.json).write_text(json.dumps(data, indent=2))
        print(f"Wrote {len(data)} findings to {args.json}")
    else:
        print(tracker.report(findings))


def cmd_arc(args):
    from ablation.analyzers.taint_tracker_arc import ARCTaintTracker

    p = str(_require_binary(args.binary))
    endian = 'big' if args.be else 'little'
    tracker = ARCTaintTracker.from_path(p, endian=endian)
    if args.interprocedural:
        findings = tracker.run_interprocedural(depth=args.depth)
    else:
        findings = tracker.run()

    if args.json:
        import json
        data = [
            {
                'func_va': hex(f.func_va), 'func_name': f.func_name,
                'sink_va': hex(f.sink_va), 'sink_name': f.sink_name,
                'tainted_args': f.tainted_args, 'source': f.source_name,
            }
            for f in findings
        ]
        Path(args.json).write_text(json.dumps(data, indent=2))
        print(f"Wrote {len(data)} findings to {args.json}")
    else:
        print(tracker.report(findings))


def cmd_arc_decode(args):
    from ablation.analyzers.arc_decoder import ARCDisasm

    binary_path = _require_binary(args.binary)
    data = binary_path.read_bytes()
    endian = 'big' if args.be else 'little'
    dis = ARCDisasm(endian=endian)

    if args.frames:
        print(dis.report_frames(data, base_addr=args.base, limit=args.limit))
        return

    starts = dis.find_function_starts(data, base_addr=args.base)
    if args.json:
        import json
        out = [{'func_va': hex(va)} for va in starts]
        Path(args.json).write_text(json.dumps(out, indent=2))
        print(f"Wrote {len(out)} function starts to {args.json}")
    else:
        print(f"ARC function starts ({len(starts)} found, base={hex(args.base)}):")
        for va in starts:
            print(f"  {hex(va)}")


def cmd_riscv64(args):
    from ablation.analyzers.taint_tracker_riscv64 import RISCV64TaintTracker

    p = str(_require_binary(args.binary))
    tracker = RISCV64TaintTracker.from_path(p)
    if args.interprocedural:
        findings = tracker.run_interprocedural(depth=args.depth)
    else:
        findings = tracker.run()

    if args.json:
        import json
        data = [
            {
                'func_va': hex(f.func_va), 'func_name': f.func_name,
                'sink_va': hex(f.sink_va), 'sink_name': f.sink_name,
                'tainted_args': f.tainted_args, 'source': f.source_name,
            }
            for f in findings
        ]
        Path(args.json).write_text(json.dumps(data, indent=2))
        print(f"Wrote {len(data)} findings to {args.json}")
    else:
        print(tracker.report(findings))


def cmd_riscv32(args):
    from ablation.analyzers.taint_tracker_riscv32 import RISCV32TaintTracker

    p = str(_require_binary(args.binary))
    tracker = RISCV32TaintTracker.from_path(p)
    if args.interprocedural:
        findings = tracker.run_interprocedural(depth=args.depth)
    else:
        findings = tracker.run()

    if args.json:
        import json
        data = [
            {
                'func_va': hex(f.func_va), 'func_name': f.func_name,
                'sink_va': hex(f.sink_va), 'sink_name': f.sink_name,
                'tainted_args': f.tainted_args, 'source': f.source_name,
            }
            for f in findings
        ]
        Path(args.json).write_text(json.dumps(data, indent=2))
        print(f"Wrote {len(data)} findings to {args.json}")
    else:
        print(tracker.report(findings))


def cmd_ppc64(args):
    from ablation.analyzers.taint_tracker_ppc64 import PPC64TaintTracker

    p = str(_require_binary(args.binary))
    endian = 'little' if args.le else 'big'
    tracker = PPC64TaintTracker.from_path(p, endian=endian)
    if args.interprocedural:
        findings = tracker.run_interprocedural(depth=args.depth)
    else:
        findings = tracker.run()

    if args.json:
        import json
        data = [
            {
                'func_va': hex(f.func_va), 'func_name': f.func_name,
                'sink_va': hex(f.sink_va), 'sink_name': f.sink_name,
                'tainted_args': f.tainted_args, 'source': f.source_name,
            }
            for f in findings
        ]
        Path(args.json).write_text(json.dumps(data, indent=2))
        print(f"Wrote {len(data)} findings to {args.json}")
    else:
        print(tracker.report(findings))


def cmd_ppc32(args):
    from ablation.analyzers.taint_tracker_ppc32 import PPC32TaintTracker

    p = str(_require_binary(args.binary))
    endian = 'little' if args.le else 'big'
    tracker = PPC32TaintTracker.from_path(p, endian=endian)
    if args.interprocedural:
        findings = tracker.run_interprocedural(depth=args.depth)
    else:
        findings = tracker.run()

    if args.json:
        import json
        data = [
            {
                'func_va': hex(f.func_va), 'func_name': f.func_name,
                'sink_va': hex(f.sink_va), 'sink_name': f.sink_name,
                'tainted_args': f.tainted_args, 'source': f.source_name,
            }
            for f in findings
        ]
        Path(args.json).write_text(json.dumps(data, indent=2))
        print(f"Wrote {len(data)} findings to {args.json}")
    else:
        print(tracker.report(findings))


def cmd_v850(args):
    from ablation.analyzers.taint_tracker_v850 import V850TaintTracker

    p = str(_require_binary(args.binary))
    endian = 'big' if args.be else 'little'
    tracker = V850TaintTracker.from_path(p)
    if args.interprocedural:
        findings = tracker.run_interprocedural(depth=args.depth)
    else:
        findings = tracker.run()

    if args.json:
        import json
        data = [
            {
                'func_va': hex(f.func_va), 'func_name': f.func_name,
                'sink_va': hex(f.sink_va), 'sink_name': f.sink_name,
                'tainted_args': f.tainted_args, 'source': f.source_name,
            }
            for f in findings
        ]
        Path(args.json).write_text(json.dumps(data, indent=2))
        print(f"Wrote {len(data)} findings to {args.json}")
    else:
        print(tracker.report(findings))


def cmd_v850_decode(args):
    from ablation.analyzers.v850_decoder import V850Disasm

    binary_path = _require_binary(args.binary)
    data = binary_path.read_bytes()
    endian = 'big' if args.be else 'little'
    dis = V850Disasm(endian=endian)

    if args.frames:
        print(dis.report_frames(data, base_addr=args.base, limit=args.limit))
        return

    starts = dis.find_function_starts(data, base_addr=args.base)
    if args.json:
        import json
        out = [{'func_va': hex(va)} for va in starts]
        Path(args.json).write_text(json.dumps(out, indent=2))
        print(f"Wrote {len(out)} function starts to {args.json}")
    else:
        print(f"V850 function starts ({len(starts)} found, base={hex(args.base)}):")
        for va in starts:
            print(f"  {hex(va)}")


def cmd_loongarch64(args):
    from ablation.analyzers.taint_tracker_loongarch64 import LoongArch64TaintTracker

    p = str(_require_binary(args.binary))
    if args.full:
        tracker = LoongArch64TaintTracker.from_path_full(p)
    else:
        tracker = LoongArch64TaintTracker.from_path(p)

    if args.interprocedural:
        findings = tracker.run_interprocedural(depth=args.depth)
    else:
        findings = tracker.run()

    if args.json:
        import json
        data = [
            {
                'func_va':     hex(f.func_va),
                'func_name':   f.func_name,
                'sink_va':     hex(f.sink_va),
                'sink_name':   f.sink_name,
                'tainted_args': f.tainted_args,
                'source':      f.source_name,
                'severity':    f.severity,
            }
            for f in findings
        ]
        Path(args.json).write_text(json.dumps(data, indent=2))
        print(f"Wrote {len(data)} findings to {args.json}")
    else:
        print(tracker.report(findings))


def cmd_loongarch64_decode(args):
    from ablation.analyzers.loongarch_decoder import LoongArchDecoder

    binary_path = _require_binary(args.binary)
    data        = binary_path.read_bytes()
    dec         = LoongArchDecoder()

    if args.frames:
        frames = list(dec.decode_frames(data, base_addr=args.base))
        if args.limit:
            frames = frames[:args.limit]
        if args.json:
            import json
            out = [
                {
                    'va': hex(f.va), 'mnemonic': f.mnemonic, 'op_str': f.op_str,
                    'is_branch': f.is_branch, 'is_call': f.is_call,
                    'is_ret': f.is_ret, 'target': hex(f.target) if f.target else None,
                }
                for f in frames
            ]
            Path(args.json).write_text(json.dumps(out, indent=2))
            print(f"Wrote {len(out)} frames to {args.json}")
        else:
            for f in frames:
                cf = ""
                if f.is_call:   cf = " [call]"
                elif f.is_ret:  cf = " [ret]"
                elif f.is_branch: cf = f" [branch -> {f.target:#x}]" if f.target else " [branch]"
                print(f"  {f.va:#010x}  {f.mnemonic:<16} {f.op_str}{cf}")
        return

    # Function start discovery: use prologue heuristic via the tracker
    from ablation.analyzers.taint_tracker_loongarch64 import LoongArch64TaintTracker
    tracker = LoongArch64TaintTracker(data, 0, args.base, args.base + len(data), {})
    starts  = tracker._get_func_starts()
    if args.json:
        import json
        out = [{'func_va': hex(va)} for va in starts]
        Path(args.json).write_text(json.dumps(out, indent=2))
        print(f"Wrote {len(out)} function starts to {args.json}")
    else:
        print(f"LoongArch64 function starts ({len(starts)} found, base={args.base:#x}):")
        for va in starts:
            print(f"  {va:#x}")


def cmd_junos(args):
    import json
    from dataclasses import asdict

    if args.junos_command == 'target':
        from ablation.analyzers.junos_target import JunosTargetProfile
        print(json.dumps(JunosTargetProfile.from_name().report(args.binary), indent=2))
        return

    if args.junos_command == 'xrefs':
        from ablation.analyzers.binary_context import BinaryContext
        from ablation.analyzers.mips_string_xrefs import resolve_string_xrefs
        ctx = BinaryContext.load_or_build(args.binary)
        targets = {va for va, value in ctx.strings.items() if args.substring in value}
        if not targets:
            raise SystemExit(f'error: no strings contain {args.substring!r}')
        results = resolve_string_xrefs(args.binary, targets)
        print(json.dumps([asdict(result) for result in results], indent=2))
        return

    if args.junos_command == 'overlay':
        from ablation.analyzers.binary_context import BinaryContext
        from ablation.analyzers.junos_overlay import recover_overlay
        from ablation.analyzers.mips_string_xrefs import resolve_string_xrefs
        ctx = BinaryContext.load_or_build(args.binary)
        results = resolve_string_xrefs(args.binary, set(ctx.strings))
        result = recover_overlay(ctx, results)
        print(json.dumps(asdict(result), indent=2))
        return

    if args.junos_command == 'gencfg':
        from ablation.analyzers.gencfg import load_schemas, serialize_vrf_group, validate_message
        if args.list_schemas:
            print(json.dumps(load_schemas(), indent=2))
            return
        if getattr(args, 'encode', False):
            if args.family != 'vrf-group':
                raise SystemExit('error: --encode currently supports only --family vrf-group')
            try:
                message = serialize_vrf_group(
                    args.group_id, args.vrf or [], operation=args.operation, lsys_id=args.lsys_id,
                )
            except ValueError as exc:
                raise SystemExit(f'error: {exc}') from exc
            print(json.dumps({
                'message': message.hex(),
                'validation': validate_message(message, family=args.family),
            }, indent=2))
            return
        if not args.message:
            raise SystemExit('error: provide a hexadecimal message, --encode, or --list')
        try:
            message = bytes.fromhex(args.message)
        except ValueError as exc:
            raise SystemExit(f'error: invalid hexadecimal message: {exc}') from exc
        print(json.dumps(validate_message(message, family=args.family), indent=2))
        return

    if args.junos_command == 'function-diff':
        from ablation.analyzers.junos_function_diff import (
            compare_functions, comparison_cache_key, write_json_atomic,
        )
        cache_path = None
        if args.cache:
            key = comparison_cache_key(
                args.old, args.new, args.old_va, args.new_va, args.old_size, args.new_size,
            )
            cache_path = Path(args.cache, key + '.json')
            if cache_path.is_file():
                report = json.loads(cache_path.read_text())
                report['cache_hit'] = True
                print(json.dumps(report, indent=2))
                return
        try:
            report = compare_functions(
                args.old, args.new, args.old_va, args.new_va,
                old_size=args.old_size, new_size=args.new_size,
                max_size=args.max_size, timeout=args.timeout,
            )
        except (ValueError, TimeoutError) as exc:
            raise SystemExit(f'error: {exc}') from exc
        report['cache_hit'] = False
        if cache_path:
            write_json_atomic(cache_path, report)
        text = json.dumps(report, indent=2)
        if args.json:
            write_json_atomic(args.json, report)
        print(text)
        return

    if args.junos_command == 'ownership':
        from ablation.analyzers.junos_function_diff import write_json_atomic
        from ablation.analyzers.mips_ownership import analyze_ownership
        spec = json.loads(Path(args.spec).read_text())

        def integers(values):
            return {int(value, 0) if isinstance(value, str) else int(value) for value in values or []}

        functions = []
        for item in spec.get('functions', []):
            normalized = dict(item)
            normalized['va'] = int(normalized['va'], 0) if isinstance(normalized['va'], str) else int(normalized['va'])
            if isinstance(normalized.get('size'), str):
                normalized['size'] = int(normalized['size'], 0)
            functions.append(normalized)
        if not functions:
            raise SystemExit('error: ownership specification contains no functions')
        try:
            report = analyze_ownership(
                args.binary, functions,
                free_functions=integers(spec.get('free_functions')),
                free_names=set(spec.get('free_names') or ['free', 'mod_free']),
                allocator_functions=integers(spec.get('allocator_functions')),
                allocator_names=set(spec.get('allocator_names') or ['malloc', 'calloc', 'mod_kzalloc']),
                max_paths=args.max_paths, max_steps=args.max_steps,
            )
        except ValueError as exc:
            raise SystemExit(f'error: {exc}') from exc
        text = json.dumps(report, indent=2)
        if args.json:
            write_json_atomic(args.json, report)
        print(text)
        return

    if args.junos_command == 'gencfg-graph':
        from ablation.analyzers.gencfg_provenance import build_provenance_graph
        from ablation.analyzers.junos_function_diff import write_json_atomic
        spec = json.loads(Path(args.spec).read_text())
        try:
            report = build_provenance_graph(args.root, spec)
        except (OSError, ValueError) as exc:
            raise SystemExit(f'error: {exc}') from exc
        text = json.dumps(report, indent=2)
        if args.json:
            write_json_atomic(args.json, report)
        print(text)
        return

    if args.junos_command == 'provenance-slice':
        from ablation.analyzers.isa_mips import canon_reg
        from ablation.analyzers.junos_function_diff import write_json_atomic
        from ablation.analyzers.mips_message_provenance import analyze_direct_callers
        arguments = tuple(canon_reg(value.strip()) for value in args.args.split(','))
        if any(value is None for value in arguments):
            raise SystemExit('error: --args must be a comma-separated list of MIPS registers')
        try:
            report = analyze_direct_callers(
                args.binary, args.target, arguments=arguments,
                max_instructions=args.back, max_results=args.max_callers, max_size=args.max_size,
            )
        except (OSError, ValueError) as exc:
            raise SystemExit(f'error: {exc}') from exc
        text = json.dumps(report, indent=2)
        if args.json:
            write_json_atomic(args.json, report)
        print(text)
        return

    if args.junos_command == 'extract':
        from ablation.core.junos_package import extract_package
        result = extract_package(args.package, args.output, extract_iso=not args.no_iso)
        print(json.dumps(asdict(result), indent=2))
        return

    if args.junos_command == 'verify':
        from ablation.core.junos_package import verify_embedded_hashes
        from ablation.core.junos_signature import verify_package_directory
        hashes = verify_embedded_hashes(args.root)
        signatures = verify_package_directory(args.root)
        report = {
            'hashes': [asdict(item) for item in hashes],
            'signatures': [asdict(item) for item in signatures],
        }
        text = json.dumps(report, indent=2)
        if args.json:
            Path(args.json).write_text(text + '\n')
        print(text)
        if args.require_all and (
            any(not item.valid for item in hashes)
            or any(not item.valid or item.chain_valid is False for item in signatures)
        ):
            raise SystemExit(1)
        return

    from ablation.analyzers.binary_diff import build_manifest, diff_manifests, manifest_json
    if args.junos_command == 'inventory':
        records = build_manifest(args.root)
        text = manifest_json(records)
        if args.json:
            Path(args.json).write_text(text + '\n')
        print(json.dumps({
            'entries': len(records),
            'files': sum(record.kind == 'file' for record in records.values()),
            'symlinks': sum(record.kind == 'symlink' for record in records.values()),
            'elf': sum(record.elf for record in records.values()),
        }, indent=2))
        return

    old = build_manifest(args.old)
    new = build_manifest(args.new)
    report = diff_manifests(old, new)
    selected = list(args.functions or [])
    if args.top_k:
        selected.extend(change['path'] for change in report['ranked'][:args.top_k])
    selected = list(dict.fromkeys(selected))
    if selected:
        from ablation.analyzers.binary_diff import compare_elf, diff_elf_functions
        deep = {}
        for relative in selected:
            old_path = Path(args.old, relative)
            new_path = Path(args.new, relative)
            if not old_path.is_file() or not new_path.is_file():
                raise SystemExit(f'error: diff target must exist in both trees: {relative}')
            deep[relative] = {
                'elf': compare_elf(old_path, new_path),
                'functions': diff_elf_functions(old_path, new_path),
            }
        report['deep'] = deep
    text = json.dumps(report, indent=2)
    if args.json:
        Path(args.json).write_text(text + '\n')
        print(f"Wrote Junos diff to {args.json}")
    else:
        print(json.dumps(report['summary'], indent=2))
        for change in report['ranked'][:20]:
            print(f"{change['delta']:>10} {change['status']:<8} {change['path']}")


def _emit_json(report, output=None):
    text = json.dumps(report, indent=2)
    if output:
        Path(output).write_text(text + '\n')
        print(f"Wrote JSON to {output}")
    else:
        print(text)


def cmd_android(args):
    from ablation.core.android_package import AndroidPackage
    from ablation.analyzers.apk_jni_mapper import APKJNIMapper

    if args.android_command == 'device':
        from ablation.analyzers.android_audit import audit_adb_device

        report = audit_adb_device(
            serial=getattr(args, 'serial', '') or '',
            packages=getattr(args, 'package_names', None) or None,
            pull_dir=Path(args.out) if getattr(args, 'out', None) else None,
        )
        _emit_json(report, args.json)
        return
    if args.android_command == 'hardening':
        from ablation.analyzers.android_audit import audit_hardening_target

        report = audit_hardening_target(
            str(_require_binary(args.package)),
            abi=getattr(args, 'abi', '') or '',
        )
        _emit_json(report, args.json)
        return
    if args.android_command == 'apex':
        from ablation.analyzers.android_audit import audit_apex_package

        report = audit_apex_package(str(_require_binary(args.package)))
        _emit_json(report, args.json)
        return
    if args.android_command == 'platform':
        from ablation.analyzers.android_audit import (
            audit_aconfig_flags,
            audit_init_rc,
            audit_kernel_config,
            audit_selinux_policy,
            audit_vintf_manifests,
        )

        report = {}
        if getattr(args, 'vintf', None):
            report['vintf'] = audit_vintf_manifests(args.vintf)
        if getattr(args, 'init', None):
            report['init_rc'] = audit_init_rc(args.init)
        if getattr(args, 'selinux', None):
            report['selinux'] = audit_selinux_policy(args.selinux)
        if getattr(args, 'aconfig', None):
            report['aconfig'] = audit_aconfig_flags(args.aconfig)
        if getattr(args, 'kconfig', None):
            report['kconfig'] = audit_kernel_config(args.kconfig)
        if not report:
            raise SystemExit("error: supply --vintf, --init, --selinux, --aconfig, and/or --kconfig")
        _emit_json(report, args.json)
        return

    with AndroidPackage.from_path(str(_require_binary(args.package))) as package:
        if args.android_command == 'inventory':
            _emit_json(package.to_dict(), args.json)
            return
        if args.android_command == 'manifest':
            from ablation.analyzers.android_audit import audit_apk_manifest

            _emit_json(audit_apk_manifest(package), args.json)
            return
        if args.android_command == 'xml':
            print(package.decode_xml(args.apk_name, args.entry))
            return
        if args.android_command == 'decompile':
            from ablation.core.apk_parser import APKParser
            from ablation.analyzers.dex_decompiler import DEXDecompiler

            apk_name = args.apk_name
            if not apk_name:
                apk_name = next(
                    (name for name in package.apk_names() if package.split_id(name) == 'base'),
                    package.apk_names()[0],
                )
            with APKParser.from_bytes(package.read_apk(apk_name), name=apk_name) as apk:
                dex_list = [apk.read_dex(args.dex)] if args.dex else list(apk.iter_dex())
            if args.class_name:
                class_name = args.class_name if args.class_name.startswith('L') else 'L' + args.class_name.replace('.', '/') + ';'
                found_decompiler = None
                for dex in dex_list:
                    dec = DEXDecompiler(dex)
                    if class_name in dec.classes:
                        found_decompiler = dec
                        break
                if found_decompiler is None:
                    raise SystemExit(f'error: class not found: {args.class_name}')
                if args.method:
                    matches = [
                        method for method in found_decompiler.iter_methods()
                        if method.class_name == class_name and method.name == args.method
                    ]
                    if not matches:
                        raise SystemExit('error: method not found')
                    text = '\n\n'.join(found_decompiler.decompile_method(method) for method in matches)
                else:
                    text = found_decompiler.decompile_class(class_name)
            else:
                decompilers = [DEXDecompiler(dex) for dex in dex_list]
                text = json.dumps({
                    'dex_files': [dec.dex.filename for dec in decompilers],
                    'classes': sum(len(dec.classes) for dec in decompilers),
                    'methods': sum(len(list(dec.iter_methods())) for dec in decompilers),
                    'native_methods': sum(len(list(dec.iter_native_methods())) for dec in decompilers),
                    'hint': 'use --class and optionally --method to emit Java-like source',
                }, indent=2)
            if args.output:
                Path(args.output).write_text(text + '\n')
                print(f"Wrote decompilation to {args.output}")
            else:
                print(text)
            return
        if args.android_command == 'jni':
            abi = getattr(args, 'abi', '') or ''
            extra_libs = getattr(args, 'extra_libs', None) or []
            kwargs = {}
            if abi:
                kwargs['abi'] = abi
            if extra_libs:
                kwargs['extra_libs'] = extra_libs
            mapper = APKJNIMapper(package, **kwargs)
            graph = mapper.analyze()
            _emit_json(graph.to_dict(), args.json)
            return
        if args.android_command == 'trace':
            from ablation.analyzers.cross_layer_taint import CrossLayerTaintAnalyzer

            abi = getattr(args, 'abi', '') or ''
            extra_libs = getattr(args, 'extra_libs', None) or []
            depth = getattr(args, 'depth', None)
            kwargs = {}
            if abi:
                kwargs['abi'] = abi
            if extra_libs:
                kwargs['extra_libs'] = extra_libs
            mapper = APKJNIMapper(package, **kwargs)
            if depth is not None:
                analyzer = CrossLayerTaintAnalyzer(mapper, max_iterations=args.iterations, native_depth=depth)
            else:
                analyzer = CrossLayerTaintAnalyzer(mapper, max_iterations=args.iterations)
            report = analyzer.analyze()
            _emit_json(report.to_dict(), args.json)
            return
        raise SystemExit(f"error: unsupported Android command: {args.android_command}")


def cmd_elf_disasm(args):
    from ablation.analyzers.elf_disassembler import ELFDisassembler

    elf = ELFDisassembler.from_path(str(_require_binary(args.binary)))
    address = int(args.va, 0)
    if args.function:
        instructions = elf.disassemble_function(address, thumb=args.thumb)
    else:
        instructions = elf.disassemble(address, args.size, thumb=args.thumb)
    print(f"{elf.name}: {elf.architecture}, {len(instructions)} instructions")
    for insn in instructions:
        print(insn.text())


def cmd_news(args):
    print(_RECENT_UPDATES)


def cmd_sigs(args):
    from ablation.analyzers.sig_library import SigLibrary

    lib = SigLibrary(threshold=args.threshold)

    if args.list:
        for s in lib.known_signatures():
            print(f"  {s['name']:<25s} [{s.get('category','')}]  {s['description'][:60]}")
        return

    db = Path(args.db).expanduser()
    if not db.exists():
        print(f"error: DB not found: {db}", file=sys.stderr)
        sys.exit(1)

    print("Loading model ...")
    lib.load_model()
    print(f"Matching {len(lib.known_signatures())} signatures against {db.name} ...")
    n = lib.auto_name(str(db), dry_run=args.dry_run)
    tag = "(dry-run) would rename" if args.dry_run else "renamed"
    print(f"{tag} {n} functions")


def _synthesize_binary_triage_context(binary_path: str, va_arg: str | None = None) -> tuple[str, dict]:
    from ablation.analyzers.binary_context import BinaryContext

    p = str(_require_binary(binary_path))
    ctx = BinaryContext.load_or_build(p)
    summary = ctx.summary()
    context: dict = {
        'binary_path': p,
        'binary_summary': summary,
    }
    prompt_parts = [f"Triage binary {Path(p).name} ({ctx.arch}):\n{summary}"]

    if va_arg:
        from ablation.analyzers.func_profiler import FuncProfiler

        va = int(va_arg, 0)
        context['func_addr'] = va
        try:
            fp = FuncProfiler.from_context(ctx)
            profile = fp.profile(va=va)
            prof_txt = profile.fmt()
            context['strings'] = [
                s[1] if isinstance(s, (tuple, list)) and len(s) >= 2 else str(s)
                for s in (getattr(profile, 'strings', []) or [])
                if (s[1] if isinstance(s, (tuple, list)) and len(s) >= 2 else str(s))
            ]
            raw_calls = list(getattr(profile, 'calls', None) or [])
            if not raw_calls:
                raw_calls = list(getattr(profile, 'sink_calls', None) or [])
            callees = []
            seen_callees = set()
            for sc in raw_calls:
                name = getattr(getattr(sc, 'site', None), 'target_name', '') or getattr(sc, 'target_name', '')
                if name and name not in seen_callees:
                    seen_callees.add(name)
                    callees.append(name)
            context['callees'] = callees
            prompt_parts.append(f"Function profile at {va:#x}:\n{prof_txt}")
        except Exception as exc:
            prompt_parts.append(f"Function VA {va:#x} (profile note: {exc})")

    return "\n\n".join(prompt_parts), context


def cmd_prc(args):
    from ablation.parsers.palmos_prc import open_palmos_prc

    img = open_palmos_prc(args.input)
    payload = img.to_dict(include_resources=not args.summary_only)
    if args.disasm_code is not None:
        payload["code_disassembly"] = img.disassemble_code_resource(
            res_id=args.disasm_code,
            max_insns=args.max_insns,
        )
    print(json.dumps(payload, indent=2))
    return 0


def cmd_verify_protocol(args):
    from ablation.analyzers.protocol_spdl_verifier import (
        audit_protocol_spdl_and_diffusion,
        run_protocol_spdl_and_diffusion_demo,
    )

    if args.demo or (not args.spdl_cipher and not args.rounds_hex):
        payload = run_protocol_spdl_and_diffusion_demo()
    else:
        spdl_text = ""
        round_outputs = None
        if args.spdl_cipher:
            cand_path = Path(args.spdl_cipher)
            if cand_path.is_file():
                raw = cand_path.read_text(encoding="utf-8", errors="replace")
                if cand_path.suffix.lower() == ".json":
                    spec = json.loads(raw)
                    spdl_text = str(spec.get("spdl_text") or "")
                    if spec.get("rounds_hex"):
                        round_outputs = [bytes.fromhex(h) for h in spec["rounds_hex"]]
                    payload = audit_protocol_spdl_and_diffusion(
                        spdl_text=spdl_text,
                        declared_primitives=spec.get("declared_primitives") or (),
                        type_env=spec.get("type_env"),
                        encryption_terms=spec.get("encryption_terms") or (),
                        round_outputs=round_outputs,
                    )
                    if args.json:
                        print(json.dumps(payload, indent=2))
                    else:
                        print(
                            f"Protocol SPDL Audit: passed={payload['passed']} "
                            f"allow_lowering={payload['allow_spdl_lowering']} "
                            f"findings={len(payload['findings'])} "
                            f"receipt={payload['receipt_sha384'][:16]}..."
                        )
                    return 0
                spdl_text = raw
            else:
                spdl_text = str(args.spdl_cipher)
        if args.rounds_hex:
            round_outputs = [bytes.fromhex(chunk.strip()) for chunk in args.rounds_hex.split(",") if chunk.strip()]
        payload = audit_protocol_spdl_and_diffusion(
            spdl_text=spdl_text,
            round_outputs=round_outputs,
        )

    if args.json:
        print(json.dumps(payload, indent=2))
    else:
        if "cipher_diffusion_cliff" in payload:
            cliff = payload["cipher_diffusion_cliff"]
            dh = payload["dolev_yao_dh_soundness"]
            print(
                f"Protocol SPDL + Diffusion Cliff Demo: "
                f"yahalom_kinded={payload['yahalom_session_key']['repaired_galois_kinded']} "
                f"dh_mitm_caught={dh['equational_dh_exposes_mitm']} "
                f"allow_spdl={dh['allow_spdl_lowering']} "
                f"cliff_round={cliff['cliff_round']}"
            )
        else:
            cliff = payload.get("diffusion_cliff") or {}
            print(
                f"Protocol SPDL Audit: passed={payload['passed']} "
                f"allow_lowering={payload['allow_spdl_lowering']} "
                f"cliff_round={cliff.get('cliff_round')} "
                f"findings={len(payload['findings'])}"
            )
    return 0


def cmd_zoe_re(args):
    from ablation.zoe_stem.re_pipeline import ZoeReConfig, triage_binary, triage_function

    cfg = ZoeReConfig(
        qwen_url=args.qwen_url,
        ollama_url=args.ollama_url,
        qwen_model=args.qwen_model,
        ollama_model=args.ollama_model,
        offline=bool(args.offline),
        window=int(args.window),
        auto_select_peer=bool(getattr(args, "auto_peer", False)),
        peer_role=str(getattr(args, "peer_role", "re_peer_consensus") or "re_peer_consensus"),
        peer_max_active_b=(
            float(args.peer_max_active_b)
            if getattr(args, "peer_max_active_b", None) is not None
            else None
        ),
        peer_max_total_b=(
            float(args.peer_max_total_b)
            if getattr(args, "peer_max_total_b", None) is not None
            else None
        ),
    )
    if args.va is not None:
        payload = triage_function(args.binary, va=int(args.va, 0), config=cfg)
    else:
        payload = triage_binary(args.binary, max_functions=int(args.max_functions), config=cfg)
    if args.json:
        print(json.dumps(payload, indent=2))
    else:
        if "results" in payload:
            print(
                f"Zoe+Ablation RE: {payload['binary_name']} ({payload['arch']}) "
                f"analyzed={payload['analyzed_count']} local_commits={payload['local_commit_count']} "
                f"escalations={payload['escalate_count']} merkle={payload['merkle_root'][:16]}..."
            )
            for item in payload["results"]:
                nv = item["neural_verdict"]
                print(
                    f"  {item['va']} {item['func_name']}: action={nv['action']} "
                    f"label={nv['predicted_label'] or 'OFFLINE'} "
                    f"slice_cut={item['slice_reduction_pct']}% "
                    f"suppressed_traces={len(item['suppressed_trace_callees'])}"
                )
        else:
            nv = payload["neural_verdict"]
            print(
                f"Zoe+Ablation RE: {payload['binary_name']}::{payload['func_name']} ({payload['arch']} @ {payload['va']}) "
                f"action={nv['action']} label={nv['predicted_label'] or 'OFFLINE'} "
                f"slice_cut={payload['slice_reduction_pct']}% "
                f"suppressed_traces={len(payload['suppressed_trace_callees'])} "
                f"merkle={payload['merkle_receipt']['receipt_sha384'][:16]}..."
            )
    return 0


def cmd_zoe(args):
    import shlex
    from ablation.a11y_cli import format_heading, format_status_line, resolve_accessibility, strip_ansi
    from ablation.emblem import render_terminal_emblem
    from ablation.zoe_stem.agent_provider import (
        VALID_MODES,
        AgentProvider,
        resolve_provider_config,
    )
    from ablation.zoe_stem.router import constitutional_flags, probe_local_endpoints
    from ablation.zoe_stem.safety_net import ZoeSafetyNet, describe_safety_net

    a11y = resolve_accessibility(
        accessible=bool(getattr(args, 'accessible', False)),
        no_color=bool(getattr(args, 'no_color', False)),
    )

    if getattr(args, 'app', False):
        return cmd_app(args)

    raw_prompt = " ".join(str(args.prompt or "").split()).strip()
    binary_arg = getattr(args, 'binary', None)
    va_arg = getattr(args, 'va', None)
    as_json = bool(getattr(args, 'json', False))
    offline = bool(getattr(args, 'offline', False))
    repl = bool(getattr(args, 'repl', False))

    cfg = resolve_provider_config(
        getattr(args, 'mode', None),
        model=getattr(args, 'model', None),
        base_url=getattr(args, 'base_url', None),
        cli_command=shlex.split(args.agent_cmd) if getattr(args, 'agent_cmd', None) else None,
        offline_only=offline,
        escalate_to=getattr(args, 'escalate_to', None),
    )

    if not raw_prompt and not binary_arg and not repl:
        probes = probe_local_endpoints(timeout_sec=0.35)
        safety_snap = ZoeSafetyNet().measure(prompt="zoe status", mode=cfg.mode, cloud_tokens_used=0)
        status = {
            'contract': 'ablation-zoe-cli/v1',
            'status': 'ready',
            'mode': cfg.mode,
            'available_modes': list(VALID_MODES),
            'local_endpoints': probes,
            'safety_net': safety_snap,
            'constitutional': constitutional_flags(cloud_tokens_used=0),
            'usage': 'ablation zoe "<prompt>" [--mode zoe-auto|zoe-eliza|zoe-local|amazon-ergo|bedrock|anthropic|openai|gemini|cli] [--binary PATH] [--va HEX] [--repl] [--json]',
        }
        if as_json:
            print(json.dumps(status, indent=2))
        else:
            llama_up = probes['llama_server']['available']
            ollama_up = probes['ollama']['available']
            print(render_terminal_emblem(accessible=a11y.accessible, no_color=a11y.no_color))
            print(format_heading(f"Ablation x Zoe Stem Ready (mode={cfg.mode}, cloud_tokens_used=0, advisory_only=True)", a11y))
            print(format_status_line('pass', 'Gear 1 ELIZA', 'ready (offline deterministic, <5 ms)', a11y))
            print(format_status_line('info' if llama_up else 'warn', 'llama-server', f"{'online' if llama_up else 'offline'} ({probes['llama_server']['endpoint']})", a11y))
            print(format_status_line('info' if ollama_up else 'warn', 'Ollama', f"{'online' if ollama_up else 'offline'} ({probes['ollama']['endpoint']})", a11y))
            print(format_status_line('info', 'Usage', status['usage'], a11y))
        return

    context: dict = {}
    synth_prompt = ""
    if binary_arg:
        synth_prompt, context = _synthesize_binary_triage_context(binary_arg, va_arg=va_arg)

    provider = AgentProvider(cfg)

    if raw_prompt or binary_arg:
        effective_prompt = raw_prompt
        if binary_arg:
            if not effective_prompt:
                effective_prompt = synth_prompt
            else:
                effective_prompt = f"{raw_prompt}\n\n[BINARY CONTEXT]\n{synth_prompt}"
        result = provider.run(effective_prompt, context=context or None)
        if as_json:
            print(json.dumps(result.to_dict(), indent=2), flush=True)
        else:
            out_txt = strip_ansi(result.text) if (a11y.accessible or a11y.no_color) else result.text
            print(out_txt, flush=True)
            print(
                f"\n[provider={result.provider} model={result.model} tier={result.tier} "
                f"cloud_tokens_used={result.cloud_tokens_used} mode={result.agent_execution_mode}]",
                flush=True,
            )

    if repl:
        if not raw_prompt and not binary_arg:
            probes = probe_local_endpoints(timeout_sec=0.35)
            llama_up = probes['llama_server']['available']
            ollama_up = probes['ollama']['available']
            print(render_terminal_emblem(accessible=a11y.accessible, no_color=a11y.no_color), flush=True)
            print(
                f"Ablation x Zoe Frontier Interactive REPL "
                f"(mode={cfg.mode}, cloud_tokens_used=0, advisory_only=True)",
                flush=True,
            )
            print(
                f"  Gear 1 ELIZA: ready | llama-server: {'online' if llama_up else 'offline'} "
                f"| Ollama: {'online' if ollama_up else 'offline'} | Amazon/CellGemma/OS: merged",
                flush=True,
            )
            print(
                "  Type any RE question, or /app /partition /security-os /kevlar /cerotto /sisters /os /amazon /cellgemma /autonomy /tiers /safety /module /headless /exit.",
                flush=True,
            )

        while True:
            try:
                sys.stdout.write("zoe> ")
                sys.stdout.flush()
                line = sys.stdin.readline()
            except (EOFError, KeyboardInterrupt):
                print("", flush=True)
                break
            if not line:
                print("", flush=True)
                break
            user_line = " ".join(line.split()).strip()
            if not user_line:
                continue
            low_cmd = user_line.lower()
            if low_cmd in {"/exit", "/quit", "exit", "quit"}:
                break
            if low_cmd == "/sisters":
                from ablation.zoe_stem.zoe_os_runtime import NINE_SISTERS
                for s in NINE_SISTERS:
                    print(f"  [{s.slot}] {s.name:<6} ({s.coords[0]:>2},{s.coords[1]:>2}) {s.os_name:<10} - {s.re_role}", flush=True)
                continue
            if low_cmd == "/os":
                from ablation.zoe_stem.zoe_os_runtime import ZoeOSRuntime
                print(json.dumps(ZoeOSRuntime().descriptor(), indent=2), flush=True)
                continue
            if low_cmd == "/amazon":
                from ablation.zoe_stem.amazon_models import resolve_amazon_profile
                print(json.dumps(resolve_amazon_profile(allow_network=False), indent=2), flush=True)
                continue
            if low_cmd == "/cellgemma":
                from ablation.zoe_stem.cellgemma_re import CellGemmaResidualAnalyzer
                sample = CellGemmaResidualAnalyzer().analyze_binary_context(
                    callees=context.get("callees", ()) if context else ("strcpy", "ioremap"),
                    imports=context.get("imports", ()) if context else (),
                    strings=context.get("strings", ()) if context else (),
                )
                print(json.dumps(sample, indent=2), flush=True)
                continue
            if low_cmd == "/autonomy":
                from ablation.zoe_stem.zoe_os_runtime import compute_kloster_autonomy
                print(json.dumps(compute_kloster_autonomy([0.28, 0.19, 0.11, 0.09, 0.06, 0.02, 0.01], tau=0.05), indent=2), flush=True)
                continue
            if low_cmd == "/tiers":
                from ablation.tiers import get_tiers_manifest
                print(json.dumps(get_tiers_manifest(), indent=2), flush=True)
                continue
            if low_cmd == "/headless":
                print("Usage: ablation headless <binary...> [--json] [--sarif out.sarif] [--mode zoe-auto|amazon-ergo|bedrock]", flush=True)
                continue
            if low_cmd == "/safety":
                print(json.dumps(describe_safety_net(binary_context=context or None, mode=cfg.mode), indent=2), flush=True)
                continue
            if low_cmd == "/module" or low_cmd.startswith("/module "):
                from ablation.module_builder import list_registered_modules, scaffold_module, validate_module_file

                try:
                    parts = shlex.split(user_line)[1:]
                    sub_op = parts[0].lower() if parts else "list"
                    if sub_op == "list":
                        print(json.dumps(list_registered_modules(), indent=2), flush=True)
                    elif sub_op == "create" and len(parts) >= 2:
                        mod_name = parts[1]
                        tmpl = parts[2] if len(parts) >= 3 else "scanner"
                        sink_arg = parts[3] if len(parts) >= 4 else None
                        res_mod = scaffold_module(
                            mod_name,
                            template=tmpl,
                            binary_path=binary_arg,
                            va=va_arg,
                            sink=sink_arg,
                            register=True,
                        )
                        print(json.dumps(res_mod, indent=2), flush=True)
                    elif sub_op == "validate" and len(parts) >= 2:
                        print(json.dumps(validate_module_file(parts[1], binary_path=binary_arg), indent=2), flush=True)
                    else:
                        print("Usage: /module list | /module create <name> [scanner|parser|taint|analyzer] [sink] | /module validate <path>", flush=True)
                except Exception as exc:
                    print(f"[module-error] {exc}", flush=True)
                continue
            if low_cmd == "/app":
                from ablation.zoe_stem.zoe_app_bridge import probe_zoe_application_stack
                print(json.dumps(probe_zoe_application_stack(), indent=2), flush=True)
                continue
            if low_cmd == "/partition" or low_cmd.startswith("/partition "):
                from ablation.zoe_stem.zoe_app_bridge import run_partitioned_re_with_zoe
                part_prompt = user_line[len("/partition"):].strip()
                if not part_prompt:
                    print("Usage: /partition <reverse-engineering question>", flush=True)
                else:
                    try:
                        part_res = run_partitioned_re_with_zoe(
                            part_prompt,
                            context=context or None,
                            mode="zoe-partition",
                            escalate_to=cfg.escalate_to or "handoff",
                            offline_only=bool(cfg.offline_only),
                        )
                        if as_json:
                            print(json.dumps(part_res, ensure_ascii=False), flush=True)
                        else:
                            dec = part_res.get("partition_decision") or {}
                            print(part_res.get("reply", ""), flush=True)
                            print(
                                f"[partition action={dec.get('action')} a_tau={dec.get('a_tau')} "
                                f"phi4={dec.get('phi4_sharpness')} tokens_saved={dec.get('tokens_saved')} "
                                f"savings_ratio={dec.get('token_savings_ratio')} "
                                f"cloud_tokens={part_res.get('cloud_tokens_used')} "
                                f"zoe_17eq_live={part_res.get('zoe_equations_live')}]",
                                flush=True,
                            )
                    except Exception as exc:
                        print(f"[partition-error] {exc}", flush=True)
                continue
            if low_cmd in ("/security-os", "/security_os", "/secos"):
                from ablation.zoe_stem.security_os_bridge import probe_security_os_stack
                print(json.dumps(probe_security_os_stack(), indent=2), flush=True)
                continue
            if low_cmd == "/kevlar" or low_cmd.startswith("/kevlar "):
                from ablation.zoe_stem.security_os_bridge import kevlar_inspect_payload
                k_text = user_line[len("/kevlar"):].strip()
                if not k_text:
                    print("Usage: /kevlar <text or MCP tool payload to inspect>", flush=True)
                else:
                    print(json.dumps(kevlar_inspect_payload(k_text, tool_name="zoe_repl_probe", mode="strict"), indent=2), flush=True)
                continue
            if low_cmd == "/cerotto":
                from ablation.zoe_stem.security_os_bridge import verify_cerotto_case
                print(json.dumps(verify_cerotto_case(), indent=2), flush=True)
                continue
            if low_cmd == "/help":
                print("Commands: /app, /partition <q>, /security-os, /kevlar <text>, /cerotto, /sisters, /os, /amazon, /cellgemma, /autonomy, /tiers, /safety, /module, /headless, /exit", flush=True)
                continue
            turn_prompt = (
                f"{user_line}\n\n[BINARY CONTEXT]\n{synth_prompt}"
                if binary_arg
                else user_line
            )
            try:
                res = provider.run(turn_prompt, context=context or None)
            except Exception as exc:
                print(f"[error] {exc}", flush=True)
                continue
            if as_json:
                print(json.dumps(res.to_dict(), ensure_ascii=False), flush=True)
            else:
                print(res.text, flush=True)
                print(
                    f"[provider={res.provider} model={res.model} tier={res.tier} "
                    f"cloud_tokens_used={res.cloud_tokens_used}]",
                    flush=True,
                )


def _collect_doctor_report() -> dict:
    import importlib.metadata as importlib_metadata
    import importlib.util
    import os
    import shutil
    from ablation.zoe_stem.router import constitutional_flags, probe_local_endpoints

    def _pkg_info(import_name: str, dist_name: str | None = None, *, required: bool = True) -> dict:
        found = importlib.util.find_spec(import_name) is not None
        version = None
        if found:
            try:
                version = importlib_metadata.version(dist_name or import_name)
            except Exception:
                version = None
        return {
            'name': dist_name or import_name,
            'import': import_name,
            'available': bool(found),
            'version': version,
            'required': required,
        }

    core_deps = [
        _pkg_info('capstone', 'capstone', required=True),
        _pkg_info('numpy', 'numpy', required=True),
        _pkg_info('lief', 'lief', required=True),
        _pkg_info('elftools', 'pyelftools', required=True),
        _pkg_info('pydantic', 'pydantic', required=True),
    ]
    optional_deps = [
        _pkg_info('fastembed', 'fastembed', required=False),
        _pkg_info('unicorn', 'unicorn', required=False),
        _pkg_info('yaml', 'PyYAML', required=False),
        _pkg_info('xdis', 'xdis', required=False),
        _pkg_info('lz4', 'lz4', required=False),
        _pkg_info('anthropic', 'anthropic', required=False),
        _pkg_info('openai', 'openai', required=False),
        _pkg_info('google.genai', 'google-genai', required=False),
    ]

    tkinter_ok = importlib.util.find_spec('tkinter') is not None
    pyte_ok = importlib.util.find_spec('pyte') is not None
    tkdnd_ok = importlib.util.find_spec('tkinterdnd2') is not None
    gtk_ok = False
    try:
        sys_dist = Path('/usr/lib/python3/dist-packages')
        added_sys_dist = False
        if sys_dist.is_dir() and str(sys_dist) not in sys.path:
            sys.path.append(str(sys_dist))
            added_sys_dist = True
        import gi
        gi.require_version('Gtk', '3.0')
        gi.require_version('Vte', '2.91')
        from gi.repository import Gtk, Vte  # noqa: F401
        gtk_ok = True
    except Exception:
        gtk_ok = False
    finally:
        if 'added_sys_dist' in locals() and added_sys_dist:
            try:
                sys.path.remove(str(sys_dist))
            except ValueError:
                pass

    repo_root = Path(__file__).resolve().parent.parent
    gem_lab_dir = repo_root / 'gem-lab'
    local_endpoints = probe_local_endpoints(timeout_sec=0.35)
    byo_clis = {
        name: {'available': bool(shutil.which(name)), 'path': shutil.which(name)}
        for name in ('agy', 'claude', 'codex', 'opencode', 'gemini', 'kimi', 'hermes', 'aider')
    }
    agent_context_files = {
        rel: (repo_root / rel).is_file()
        for rel in ('AGENTS.md', 'CLAUDE.md', 'GEMINI.md', '.github/copilot-instructions.md')
    }
    env_keys = {
        key: bool(os.environ.get(key))
        for key in (
            'ANTHROPIC_API_KEY',
            'OPENAI_API_KEY',
            'GEMINI_API_KEY',
            'GOOGLE_API_KEY',
            'AWS_BEARER_TOKEN_BEDROCK',
            'AWS_BEDROCK_API_KEY',
            'OPENROUTER_API_KEY',
            'ERGO_BASE_URL',
            'ABLATION_AGENT_MODE',
            'ABLATION_LOCAL_URL',
        )
    }

    from ablation.zoe_stem.amazon_models import resolve_amazon_profile
    from ablation.zoe_stem.security_os_bridge import probe_security_os_stack
    from ablation.zoe_stem.zoe_os_runtime import ZoeOSRuntime

    sec_os = probe_security_os_stack(timeout=0.35)

    return {
        'contract': 'ablation-doctor/v1',
        'product': 'ABL∀TION + GEM · Zoe Security OS',
        'default_right_side_agent': 'zoe',
        'python': {
            'version': sys.version.split()[0],
            'executable': sys.executable,
            'supported': sys.version_info >= (3, 10),
        },
        'core_deps': core_deps,
        'optional_deps': optional_deps,
        'gui_readiness': {
            'gem_lab_present': (gem_lab_dir / 'gem' / 'lab_cli.py').is_file(),
            'tkinter': {'available': tkinter_ok, 'required': False},
            'pyte': {'available': pyte_ok, 'required': False},
            'tkinterdnd2': {'available': tkdnd_ok, 'required': False},
            'gtk_vte': {'available': gtk_ok, 'required': False},
            'ready': bool(gtk_ok or tkinter_ok),
        },
        'local_endpoints': local_endpoints,
        'zoe_application': sec_os['zoe_application'],
        'security_os': {
            'contract': sec_os['contract'],
            'planes_ready': sec_os['planes_ready'],
            'planes_total': sec_os['planes_total'],
            'all_planes_ready': sec_os['all_planes_ready'],
            'planes': sec_os['planes'],
            'gem_os': sec_os['gem_os'],
            'cerotto': sec_os['cerotto'],
            'kevlar': sec_os['kevlar'],
            'byo_agents_available': sec_os['byo_agents_available'],
        },
        'amazon_models': resolve_amazon_profile(allow_network=False),
        'zoe_os_runtime': ZoeOSRuntime().descriptor(),
        'cellgemma_re_ready': True,
        'byo_agent_clis': byo_clis,
        'agent_context_files': agent_context_files,
        'env_keys_present': env_keys,
        'zoe_offline_ready': True,
        'zoe_offline_mode': 'Zoe Offline / 0-Cloud-Token',
        'constitutional': constitutional_flags(cloud_tokens_used=0),
    }


def cmd_doctor(args):
    from ablation.a11y_cli import format_heading, format_status_line, resolve_accessibility

    a11y = resolve_accessibility(
        accessible=bool(getattr(args, 'accessible', False)),
        no_color=bool(getattr(args, 'no_color', False)),
    )
    report = _collect_doctor_report()
    if getattr(args, 'json', False):
        print(json.dumps(report, indent=2))
        return

    print(format_heading(f"Ablation Doctor (Python {report['python']['version']}, supported={report['python']['supported']})", a11y))
    print("\nCore dependencies:")
    for dep in report['core_deps']:
        ver = f" ({dep['version']})" if dep['version'] else ""
        print("  " + format_status_line('pass' if dep['available'] else 'fail', dep['name'], ver.strip() or ('available' if dep['available'] else 'missing'), a11y))
    print("\nOptional dependencies:")
    for dep in report['optional_deps']:
        ver = f" ({dep['version']})" if dep['version'] else ""
        print("  " + format_status_line('pass' if dep['available'] else 'info', dep['name'], ver.strip() or ('available' if dep['available'] else 'not installed'), a11y))
    gui = report['gui_readiness']
    print(f"\nGUI readiness (ready={gui['ready']}):")
    print(f"  gem-lab={gui['gem_lab_present']}  gtk_vte={gui['gtk_vte']['available']}  tkinter={gui['tkinter']['available']}  pyte={gui['pyte']['available']}  tkinterdnd2(opt)={gui['tkinterdnd2']['available']}")
    eps = report['local_endpoints']
    print("\nLocal Zoe loopback endpoints:")
    print("  " + format_status_line('info', 'llama-server', f"{'online' if eps['llama_server']['available'] else 'offline'} ({eps['llama_server']['endpoint']})", a11y))
    print("  " + format_status_line('info', 'ollama', f"{'online' if eps['ollama']['available'] else 'offline'} ({eps['ollama']['endpoint']})", a11y))
    print("  " + format_status_line('info', 'eliza-studio', f"{'online' if eps['eliza_studio']['available'] else 'offline'} ({eps['eliza_studio']['endpoint']})", a11y))
    print("\nBYO-agent CLIs:")
    for name, info in report['byo_agent_clis'].items():
        print(f"  {name:<8}: {'found' if info['available'] else 'not found'}")
    print("\nEnvironment keys configured (booleans only):")
    for key, present in report['env_keys_present'].items():
        print(f"  {key:<20}: {present}")
    print("\n" + format_status_line('pass', 'Zoe Offline / 0-Cloud-Token Mode', 'READY (Gear 1 ELIZA offline fallback active, cloud_tokens_used=0)', a11y))
    sec_os = report.get('security_os') or {}
    if sec_os:
        planes = sec_os.get('planes') or {}
        summary = ", ".join(f"{k}={'OK' if v else 'OFF'}" for k, v in planes.items())
        print(
            format_status_line(
                'pass' if sec_os.get('all_planes_ready') else 'info',
                'Side-by-Side Security OS',
                f"{sec_os.get('planes_ready', 0)}/{sec_os.get('planes_total', 5)} planes ({summary})",
                a11y,
            )
        )


def cmd_app(args):
    """Launch or inspect the unified ABL∀TION + GEM + Zoe Security OS application."""
    import os
    import shlex
    import subprocess
    from ablation.zoe_stem.security_os_bridge import (
        kevlar_inspect_payload,
        launch_cerotto_workbench,
        launch_gem_os,
        probe_security_os_stack,
        record_cerotto_event,
        verify_cerotto_case,
    )
    from ablation.zoe_stem.zoe_app_bridge import DEFAULT_ZOE_APP_PORT, ensure_zoe_app_server

    as_json = bool(getattr(args, 'json', False))
    dry_run = bool(getattr(args, 'dry_run', False))
    zoe_port = int(getattr(args, 'zoe_port', DEFAULT_ZOE_APP_PORT) or DEFAULT_ZOE_APP_PORT)

    kevlar_payload = getattr(args, 'kevlar_check', None)
    if kevlar_payload is not None:
        k_mode = getattr(args, 'kevlar_mode', None) or 'strict'
        k_res = kevlar_inspect_payload(kevlar_payload, tool_name='ablation_cli_check', mode=k_mode)
        if as_json:
            print(json.dumps(k_res, indent=2))
        else:
            print(
                f"KEVLAR [{k_res['engine']} mode={k_res['mode']}]: disposition={k_res['disposition']} "
                f"score={k_res['score']} indicators={k_res['indicator_count']}"
            )
        return

    if getattr(args, 'cerotto_verify', False):
        c_res = verify_cerotto_case()
        if as_json:
            print(json.dumps(c_res, indent=2))
        else:
            print(f"CEROTTO verify: verified={c_res.get('verified')} db={c_res.get('db_path')}")
        return

    gem_os_mode = getattr(args, 'launch_gem_os', None)
    if gem_os_mode:
        g_res = launch_gem_os(gem_os_mode, dry_run=dry_run)
        if not dry_run and g_res.get('ok'):
            g_res['cerotto_receipt'] = record_cerotto_event(
                'gem_os_launched_cli',
                details={'mode': gem_os_mode, 'pid': g_res.get('pid')},
            )
        if as_json:
            print(json.dumps(g_res, indent=2))
        else:
            print(f"GEM OS ({gem_os_mode}): ok={g_res.get('ok')} launched={g_res.get('launched')} dry_run={g_res.get('dry_run', False)}")
            if g_res.get('guide'):
                print(g_res['guide'])
        return

    if getattr(args, 'launch_cerotto', False):
        c_launch = launch_cerotto_workbench(dry_run=dry_run)
        if as_json:
            print(json.dumps(c_launch, indent=2))
        else:
            print(f"CEROTTO + GEM: ok={c_launch.get('ok')} launched={c_launch.get('launched')} db={c_launch.get('db_path')}")
        return

    if getattr(args, 'status', False):
        snap = probe_security_os_stack(zoe_port=zoe_port)
        if as_json:
            print(json.dumps(snap, indent=2))
        else:
            planes = snap['planes']
            zoe_app = snap['zoe_application']
            part = zoe_app.get('partition_savings', {})
            print(f"ABL∀TION + GEM · Zoe Security OS ({snap['planes_ready']}/{snap['planes_total']} planes ready)")
            for pname, pok in planes.items():
                print(f"  - {pname:<20}: {'READY' if pok else 'OFFLINE'}")
            print(
                f"  - Zoe Loopback      : {zoe_app['online_count']}/{zoe_app['total_endpoints']} online "
                f"({zoe_app['equations_wired']} equations wired)"
            )
            print(
                f"  - Token Reduction   : {part.get('benchmark_verified_reduction_pct', 91.26)}% verified "
                f"(ledger saved={part.get('tokens_saved', 0)})"
            )
            print(f"  - BYO AI CLIs       : {', '.join(snap['byo_agents_available']) or 'none'}")
        return

    server_res = ensure_zoe_app_server(port=zoe_port, headless=True, timeout_s=10.0, no_spawn=dry_run)
    gem_lab_dir = Path(__file__).resolve().parent.parent / 'gem-lab'
    if gem_lab_dir.is_dir() and str(gem_lab_dir) not in sys.path:
        sys.path.insert(0, str(gem_lab_dir))

    from gem import lab_cli, launcher

    target = getattr(args, 'target', None)
    welcome = bool(getattr(args, 'welcome', False))
    toolkit = getattr(args, 'toolkit', 'auto') or 'auto'
    session_arg = getattr(args, 'session', None)
    no_agent = bool(getattr(args, 'no_agent', False))
    agent_name = getattr(args, 'agent', None)
    mode = getattr(args, 'mode', None) or 'zoe-partition'
    escalate_to = getattr(args, 'escalate_to', None) or 'handoff'
    initial_tab = str(getattr(args, 'tab', 'zoe') or 'zoe').strip().lower()

    os.environ['ZOE_APP_PORT'] = str(zoe_port)
    os.environ['ZOE_ABLATION_INITIAL_TAB'] = initial_tab
    os.environ['ZOE_ABLATION_OPEN_ZOE_TAB'] = '1' if initial_tab == 'zoe' else '0'

    if target or not welcome:
        resolved_target = str(Path(target or Path.cwd()).expanduser().resolve())
        session_dir = session_arg or str(launcher.session_for_target(resolved_target))
        cmd = ['desktop', resolved_target, '--session', session_dir, '--toolkit', toolkit]
    else:
        cmd = ['launch', '--toolkit', toolkit]

    if no_agent:
        cmd.append('--no-agent')
    elif agent_name:
        cmd.extend(['--agent', agent_name])
    else:
        raw_cmd = [sys.executable, '-m', 'ablation.cli', 'zoe', '--mode', mode]
        if mode == 'zoe-partition':
            raw_cmd.extend(['--escalate-to', escalate_to])
        raw_cmd.append('--repl')
        agent_cmd = subprocess.list2cmdline(raw_cmd) if os.name == 'nt' else shlex.join(raw_cmd)
        cmd.extend(['--agent-command', agent_cmd])

    if dry_run:
        plan = {
            'contract': 'ablation-security-os/v1',
            'ok': True,
            'dry_run': True,
            'zoe_server': server_res,
            'initial_tab': initial_tab,
            'mode': mode,
            'escalate_to': escalate_to,
            'lab_cli_args': cmd,
        }
        print(json.dumps(plan, indent=2))
        return

    rc = lab_cli.main(cmd)
    if isinstance(rc, int) and rc != 0:
        raise SystemExit(rc)


def cmd_gui(args):
    import os
    import shlex
    import subprocess

    gem_lab_dir = Path(__file__).resolve().parent.parent / 'gem-lab'
    if gem_lab_dir.is_dir() and str(gem_lab_dir) not in sys.path:
        sys.path.insert(0, str(gem_lab_dir))

    from gem import lab_cli, launcher

    target = getattr(args, 'target', None)
    toolkit = getattr(args, 'toolkit', 'auto')
    session_arg = getattr(args, 'session', None)
    no_agent = bool(getattr(args, 'no_agent', False))
    agent_name = getattr(args, 'agent', None)
    mode = getattr(args, 'mode', None) or 'zoe-auto'

    if target:
        resolved_target = str(Path(target).expanduser().resolve())
        session_dir = session_arg or str(launcher.session_for_target(resolved_target))
        cmd = ['desktop', resolved_target, '--session', session_dir, '--toolkit', toolkit]
    else:
        cmd = ['launch', '--toolkit', toolkit]

    if no_agent:
        cmd.append('--no-agent')
    elif agent_name:
        cmd.extend(['--agent', agent_name])
    else:
        raw_cmd = [sys.executable, '-m', 'ablation.cli', 'zoe', '--mode', mode, '--repl']
        zoe_offline_fn = getattr(launcher, 'zoe_offline_command', None)
        if mode == 'zoe-auto' and callable(zoe_offline_fn) and '--repl' in zoe_offline_fn():
            cmd.append('--zoe-offline')
        else:
            agent_cmd = subprocess.list2cmdline(raw_cmd) if os.name == 'nt' else shlex.join(raw_cmd)
            cmd.extend(['--agent-command', agent_cmd])

    rc = lab_cli.main(cmd)
    if isinstance(rc, int) and rc != 0:
        raise SystemExit(rc)


def cmd_headless(args):
    from ablation.headless import HeadlessEngine

    engine = HeadlessEngine(
        zoe_mode=getattr(args, 'mode', None) or 'zoe-auto',
        offline_only=not bool(getattr(args, 'allow_cloud', False)),
        model=getattr(args, 'model', None),
        base_url=getattr(args, 'base_url', None),
    )
    report = engine.analyze_batch(args.targets, prompt=getattr(args, 'prompt', None))
    sarif_path = getattr(args, 'sarif', None)
    if sarif_path:
        Path(sarif_path).write_text(json.dumps(engine.to_sarif(report), indent=2), encoding='utf-8')
    if getattr(args, 'json', False):
        print(json.dumps(report, indent=2))
    else:
        print(f"Ablation Headless Batch Complete ({report['count']} targets)")
        print(f"  Merkle SHA-384 Head: {report['merkle_head_sha384'][:32]}...")
        for item in report['results']:
            toks = ", ".join(t['token'] for t in item['cellgemma_residual']['signed_residual_tokens'][:4]) or "clean"
            print(
                f"  - {item['filename']} ({item['format']}/{item['arch']}): "
                f"Phi_4={item['cellgemma_residual']['phi4_residual_signal']} | "
                f"Council={item['council']['lead']['name']} | Tokens={toks}"
            )


def cmd_super_re(args):
    from ablation.zoe_stem.amazon_models import resolve_amazon_profile
    from ablation.zoe_stem.cellgemma_re import CellGemmaResidualAnalyzer
    from ablation.zoe_stem.router import constitutional_flags
    from ablation.zoe_stem.safety_net import ZoeSafetyNet
    from ablation.zoe_stem.zoe_os_runtime import ZoeOSRuntime, route_sister_council

    synth, ctx = _synthesize_binary_triage_context(args.binary, va_arg=getattr(args, 'va', None))
    cg = CellGemmaResidualAnalyzer().analyze_binary_context(
        callees=ctx.get('callees', ()),
        imports=ctx.get('imports', ()),
        strings=ctx.get('strings', ()),
        disasm=synth,
    )
    council = route_sister_council(f"super-re {args.binary} " + " ".join(ctx.get('callees', ())))
    safety_telemetry = ZoeSafetyNet().measure(
        prompt=f"Super-RE triage of {Path(args.binary).name}",
        context=ctx,
        mode="zoe-auto",
        cloud_tokens_used=0,
    )
    payload = {
        'contract': 'ablation-super-re/v1',
        'binary': str(Path(args.binary).expanduser().resolve()),
        'va': getattr(args, 'va', None),
        'cellgemma_residual': cg,
        'council': council,
        'amazon_profile': resolve_amazon_profile(allow_network=False),
        'zoe_os': ZoeOSRuntime().descriptor(),
        'safety_net': safety_telemetry,
        'constitutional': constitutional_flags(cloud_tokens_used=0),
    }
    if getattr(args, 'json', False):
        print(json.dumps(payload, indent=2))
    else:
        print(f"Ablation Super-RE Analysis: {Path(args.binary).name}")
        print(f"  Lead Sister : {council['lead']['name']} ({council['lead']['os']})")
        print(f"  CellGemma   : Phi_4(raw)={cg['phi4_raw_firmware']} -> Phi_4(residual)={cg['phi4_residual_signal']}")
        for tok in cg['signed_residual_tokens'][:6]:
            print(f"    {tok['token']} (delta={tok['delta']:+.3f})")


def cmd_tiers(args):
    from ablation.a11y_cli import format_heading, format_status_line, resolve_accessibility
    from ablation.tiers import get_tiers_manifest

    a11y = resolve_accessibility(
        accessible=bool(getattr(args, 'accessible', False)),
        no_color=bool(getattr(args, 'no_color', False)),
    )
    manifest = get_tiers_manifest()
    if getattr(args, 'json', False):
        print(json.dumps(manifest, indent=2))
        return
    print(format_heading("Ablation Licensing & Capabilities (nuclide-research.com)", a11y))
    for ed in manifest['editions']:
        print(format_status_line('info', f"{ed['name']} ({ed['badge']})", ed['billing'], a11y))
        print(f"  {ed['summary']}")
        for feat in ed.get('features', ()):
            print(f"    - {feat}")
    print(format_status_line('info', 'Licensing details', manifest['licensing_url'], a11y))
    print(format_status_line('info', 'Subscriptions', 'None (keep forever, teams & updates included)', a11y))


def cmd_safety(args):
    from ablation.a11y_cli import format_heading, format_status_line, resolve_accessibility
    from ablation.emblem import render_terminal_emblem
    from ablation.zoe_stem.safety_net import describe_safety_net

    a11y = resolve_accessibility(
        accessible=bool(getattr(args, 'accessible', False)),
        no_color=bool(getattr(args, 'no_color', False)),
    )
    binary_ctx = None
    if getattr(args, 'binary', None):
        _, binary_ctx = _synthesize_binary_triage_context(args.binary)

    report = describe_safety_net(
        prompt=getattr(args, 'prompt', None),
        binary_context=binary_ctx,
        mode=getattr(args, 'mode', None) or 'zoe-auto',
    )
    if getattr(args, 'json', False):
        print(json.dumps(report, indent=2))
        return

    print(render_terminal_emblem(accessible=a11y.accessible, no_color=a11y.no_color))
    print(format_heading("Zoe Stability & Security Safety Net", a11y))
    tel = report['telemetry']
    meas = tel['measurements']
    const = report['constitutional']
    print(format_status_line('pass', 'Persona', report['persona'], a11y))
    print(format_status_line('info', 'Execution Boundary', f"{tel['agent_execution_mode']} (user_agent_own_risk={tel['user_agent_own_risk']})", a11y))
    print(format_status_line('pass', 'Firewall & DLP', f"active ({len(report['dlp_patterns_active'])} secret patterns)", a11y))
    print("\nObjective Measurements:")
    for k, v in meas.items():
        print(f"  {k:<30}: {v}")
    print(f"  {'merkle_receipt_sha384':<30}: {tel['merkle_receipt_sha384']}")
    print("\nConstitutional Invariants:")
    for k, v in const.items():
        print(f"  {k:<30}: {v}")
    print("\nSafety Background:")
    for item in report['safety_background']:
        print(f"  - {item['pillar']}: {item['role']}")


def cmd_module(args):
    from ablation.a11y_cli import format_status_line, resolve_accessibility
    from ablation.module_builder import (
        list_registered_modules,
        register_module,
        scaffold_module,
        validate_module_file,
    )

    a11y = resolve_accessibility(
        accessible=bool(getattr(args, 'accessible', False)),
        no_color=bool(getattr(args, 'no_color', False)),
    )
    as_json = bool(getattr(args, 'json', False))
    subcmd = args.module_command

    if subcmd == 'create':
        res = scaffold_module(
            args.name,
            template=args.template,
            binary_path=getattr(args, 'binary', None),
            va=getattr(args, 'va', None),
            sink=getattr(args, 'sink', None),
            description=getattr(args, 'description', None),
            output_dir=getattr(args, 'output_dir', None),
            register=bool(getattr(args, 'register', False)),
            force=bool(getattr(args, 'force', False)),
        )
        if as_json:
            print(json.dumps(res, indent=2))
        else:
            print(format_status_line('pass', f"Created module {res['name']}", res['path'], a11y))
            print(format_status_line('info', 'SHA-256', res['sha256'], a11y))
            if res['registered']:
                print(format_status_line('pass', 'Registered', 'verified in local module store', a11y))
        return

    if subcmd == 'validate':
        res = validate_module_file(args.path, binary_path=getattr(args, 'binary', None))
        if as_json:
            print(json.dumps(res, indent=2))
        else:
            print(format_status_line('pass', f"Validated {res['name']}", f"sha256={res['sha256'][:16]}...", a11y))
        return

    if subcmd == 'register':
        res = register_module(
            args.path,
            modules_dir=getattr(args, 'modules_dir', None),
            force=bool(getattr(args, 'force', False)),
        )
        if as_json:
            print(json.dumps(res, indent=2))
        else:
            print(format_status_line('pass', f"Registered {res['name']}", res['path'], a11y))
        return

    if subcmd == 'list':
        items = list_registered_modules(modules_dir=getattr(args, 'modules_dir', None))
        if as_json:
            print(json.dumps({'modules': items, 'count': len(items)}, indent=2))
        else:
            if not items:
                print(format_status_line('info', 'Custom modules', 'none registered', a11y))
            else:
                for it in items:
                    tag = 'pass' if it.get('sha256_verified') else 'warn'
                    print(format_status_line(tag, it['name'], f"{it.get('template', 'analyzer')} ({it['path']})", a11y))
        return

    raise SystemExit(f"error: unsupported module subcommand: {subcmd}")


def main():
    a11y_sub = argparse.ArgumentParser(add_help=False)
    a11y_sub.add_argument('--accessible', action='store_true', default=argparse.SUPPRESS,
                          help='screen-reader-friendly plain text output without ANSI escapes')
    a11y_sub.add_argument('--no-color', action='store_true', default=argparse.SUPPRESS,
                          help='suppress ANSI color codes (also honors NO_COLOR, CLICOLOR=0, TERM=dumb)')

    from ablation import __version__

    parser = argparse.ArgumentParser(
        prog='ablation',
        description='Semantic firmware analysis for vulnerability researchers.',
    )
    parser.add_argument('-V', '--version', action='version', version=f'ablation {__version__}')
    parser.add_argument('--accessible', action='store_true', default=False,
                        help='screen-reader-friendly plain text output without ANSI escapes')
    parser.add_argument('--no-color', action='store_true', default=False,
                        help='suppress ANSI color codes (also honors NO_COLOR, CLICOLOR=0, TERM=dumb)')
    sub = parser.add_subparsers(dest='command', metavar='<command>')
    sub.required = True

    def _inherit_a11y(subparsers_action):
        orig_add_parser = subparsers_action.add_parser

        def _add_parser(name, **kwargs):
            parents = list(kwargs.get('parents') or ())
            if a11y_sub not in parents:
                parents.append(a11y_sub)
            kwargs['parents'] = parents
            return orig_add_parser(name, **kwargs)

        subparsers_action.add_parser = _add_parser
        return subparsers_action

    _inherit_a11y(sub)

    # analyze
    p_analyze = sub.add_parser('analyze', help='binary summary, strings, entropy')
    p_analyze.add_argument('binary')
    p_analyze.add_argument('--entropy', action='store_true', help='include entropy scan')
    p_analyze.set_defaults(func=cmd_analyze)

    p_android = sub.add_parser('android', help='APK/XAPK, DEX, JNI, and cross-layer analysis')
    android_sub = _inherit_a11y(p_android.add_subparsers(dest='android_command', metavar='<command>'))
    android_sub.required = True
    p_android_inventory = android_sub.add_parser('inventory', help='decode package and split APK metadata')
    p_android_inventory.add_argument('package')
    p_android_inventory.add_argument('--json', help='write JSON to FILE')
    p_android_inventory.set_defaults(func=cmd_android)
    p_android_xml = android_sub.add_parser('xml', help='decode binary Android XML')
    p_android_xml.add_argument('package')
    p_android_xml.add_argument('apk_name')
    p_android_xml.add_argument('entry')
    p_android_xml.set_defaults(func=cmd_android)
    p_android_decompile = android_sub.add_parser('decompile', help='emit Java-like DEX source')
    p_android_decompile.add_argument('package')
    p_android_decompile.add_argument('--apk', dest='apk_name', help='embedded APK name (default: base)')
    p_android_decompile.add_argument('--dex', default=None, help='specific DEX member (default: search all classes*.dex)')
    p_android_decompile.add_argument('--class', dest='class_name')
    p_android_decompile.add_argument('--method')
    p_android_decompile.add_argument('--output', help='write source to FILE')
    p_android_decompile.set_defaults(func=cmd_android)
    p_android_jni = android_sub.add_parser('jni', help='map Java native methods to ELF implementations')
    p_android_jni.add_argument('package')
    p_android_jni.add_argument('--abi', default='', help='restrict native analysis to ABI (default: prefer arm64-v8a)')
    p_android_jni.add_argument('--extra-lib', dest='extra_libs', action='append', default=[], help='external system/APEX .so library to include in JNI mapping (repeatable)')
    p_android_jni.add_argument('--json', help='write JSON to FILE')
    p_android_jni.set_defaults(func=cmd_android)
    p_android_trace = android_sub.add_parser('trace', help='trace DEX sources through JNI to native sinks')
    p_android_trace.add_argument('package')
    p_android_trace.add_argument('--abi', default='', help='restrict native analysis to ABI (default: prefer arm64-v8a)')
    p_android_trace.add_argument('--extra-lib', dest='extra_libs', action='append', default=[], help='external system/APEX .so library to include in JNI trace (repeatable)')
    p_android_trace.add_argument('--iterations', type=int, default=6)
    p_android_trace.add_argument('--depth', type=int, default=None, help='max native call hops across functions and sibling .so files')
    p_android_trace.add_argument('--json', help='write JSON to FILE')
    p_android_trace.set_defaults(func=cmd_android)
    p_android_manifest = android_sub.add_parser('manifest', help='audit manifest permissions and unguarded exported components')
    p_android_manifest.add_argument('package')
    p_android_manifest.add_argument('--json', help='write JSON to FILE')
    p_android_manifest.set_defaults(func=cmd_android)
    p_android_hardening = android_sub.add_parser('hardening', help='audit ELF hardening, NDK/API metadata, PAC/BTI, and unsafe imports on an APK or .so')
    p_android_hardening.add_argument('package', help='APK, XAPK, or native ELF .so path')
    p_android_hardening.add_argument('--abi', default='', help='restrict APK library scan to a single ABI')
    p_android_hardening.add_argument('--json', help='write JSON to FILE')
    p_android_hardening.set_defaults(func=cmd_android)
    p_android_device = android_sub.add_parser('device', help='profile a connected ADB Android device and optionally pull+audit packages')
    p_android_device.add_argument('--serial', default='', help='ADB device serial (default: first connected device)')
    p_android_device.add_argument('--package', dest='package_names', action='append', default=[], help='Android package name to pull and audit (repeatable)')
    p_android_device.add_argument('--out', help='directory for pulled APKs (default: ./.ablation_adb_pull)')
    p_android_device.add_argument('--json', help='write JSON to FILE')
    p_android_device.set_defaults(func=cmd_android)
    p_android_apex = android_sub.add_parser('apex', help='audit an Android .apex or compressed .capex container')
    p_android_apex.add_argument('package', help='path to .apex or .capex file')
    p_android_apex.add_argument('--json', help='write JSON to FILE')
    p_android_apex.set_defaults(func=cmd_android)
    p_android_platform = android_sub.add_parser('platform', help='audit Android VINTF HALs, init.rc, SELinux, Aconfig flags, and kernel config.gz')
    p_android_platform.add_argument('--vintf', help='VINTF manifest XML file or directory')
    p_android_platform.add_argument('--init', help='init.rc file or directory')
    p_android_platform.add_argument('--selinux', help='SELinux precompiled_sepolicy or *_contexts file/directory')
    p_android_platform.add_argument('--aconfig', help='Android aconfig_flags.pb file or directory')
    p_android_platform.add_argument('--kconfig', help='Linux/Android /proc/config.gz or plain Kconfig file')
    p_android_platform.add_argument('--json', help='write JSON to FILE')
    p_android_platform.set_defaults(func=cmd_android)

    p_elf_disasm = sub.add_parser('elf-disasm', help='disassemble an ELF virtual address')
    p_elf_disasm.add_argument('binary')
    p_elf_disasm.add_argument('va', help='virtual address, hexadecimal accepted')
    p_elf_disasm.add_argument('--size', type=lambda value: int(value, 0), default=0x80)
    p_elf_disasm.add_argument('--function', action='store_true', help='use symbol/function boundaries')
    p_elf_disasm.add_argument('--thumb', action='store_true', default=None, help='force ARM Thumb mode')
    p_elf_disasm.set_defaults(func=cmd_elf_disasm)

    p_junos = sub.add_parser('junos', help='Junos package, signature, inventory, and diff workflows')
    junos_sub = _inherit_a11y(p_junos.add_subparsers(dest='junos_command', metavar='<command>'))
    junos_sub.required = True
    p_junos_target = junos_sub.add_parser('target', help='report Junos target and ELF ISA/ABI')
    p_junos_target.add_argument('binary')
    p_junos_target.set_defaults(func=cmd_junos)
    p_junos_xrefs = junos_sub.add_parser('xrefs', help='resolve a string to internal MIPS functions')
    p_junos_xrefs.add_argument('binary')
    p_junos_xrefs.add_argument('substring')
    p_junos_xrefs.set_defaults(func=cmd_junos)
    p_junos_overlay = junos_sub.add_parser('overlay', help='recover and persist Junos function names')
    p_junos_overlay.add_argument('binary')
    p_junos_overlay.set_defaults(func=cmd_junos)
    p_junos_gencfg = junos_sub.add_parser('gencfg', help='validate a gencfg message against Junos schemas')
    p_junos_gencfg.add_argument('message', nargs='?', help='hexadecimal message bytes')
    p_junos_gencfg.add_argument('--family', default='vrf-group')
    p_junos_gencfg.add_argument('--list', dest='list_schemas', action='store_true', help='list schemas')
    p_junos_gencfg.add_argument('--encode', action='store_true', help='construct and validate a VRF-group message')
    p_junos_gencfg.add_argument('--group-id', type=lambda value: int(value, 0), default=0)
    p_junos_gencfg.add_argument('--lsys-id', type=lambda value: int(value, 0), default=0)
    p_junos_gencfg.add_argument('--operation', type=lambda value: int(value, 0), default=2)
    p_junos_gencfg.add_argument('--vrf', type=lambda value: int(value, 0), action='append', help='VRF ID; repeat for multiple entries')
    p_junos_gencfg.set_defaults(func=cmd_junos)
    p_junos_fdiff = junos_sub.add_parser('function-diff', help='compare two explicitly bounded MIPS functions')
    p_junos_fdiff.add_argument('old')
    p_junos_fdiff.add_argument('new')
    p_junos_fdiff.add_argument('old_va', type=lambda value: int(value, 0))
    p_junos_fdiff.add_argument('new_va', type=lambda value: int(value, 0))
    p_junos_fdiff.add_argument('--old-size', type=lambda value: int(value, 0))
    p_junos_fdiff.add_argument('--new-size', type=lambda value: int(value, 0))
    p_junos_fdiff.add_argument('--max-size', type=lambda value: int(value, 0), default=16384)
    p_junos_fdiff.add_argument('--timeout', type=float, default=30.0)
    p_junos_fdiff.add_argument('--cache', help='directory for content-addressed, resumable results')
    p_junos_fdiff.add_argument('--json', help='write the complete comparison atomically')
    p_junos_fdiff.set_defaults(func=cmd_junos)
    p_junos_owner = junos_sub.add_parser('ownership', help='analyze bounded MIPS pointer ownership paths')
    p_junos_owner.add_argument('binary')
    p_junos_owner.add_argument('spec', help='JSON function and allocator/free model')
    p_junos_owner.add_argument('--max-paths', type=int, default=256)
    p_junos_owner.add_argument('--max-steps', type=int, default=20000)
    p_junos_owner.add_argument('--json', help='write the complete ownership report')
    p_junos_owner.set_defaults(func=cmd_junos)
    p_junos_graph = junos_sub.add_parser('gencfg-graph', help='verify and report gencfg provenance and authorization edges')
    p_junos_graph.add_argument('root', help='extracted Junos root for relative binary paths')
    p_junos_graph.add_argument('spec', help='JSON node, edge, transport, and authorization specification')
    p_junos_graph.add_argument('--json', help='write the complete graph report')
    p_junos_graph.set_defaults(func=cmd_junos)
    p_junos_slice = junos_sub.add_parser('provenance-slice', help='trace direct callers and basic-block call arguments')
    p_junos_slice.add_argument('binary')
    p_junos_slice.add_argument('target', type=lambda value: int(value, 0), help='callee virtual address')
    p_junos_slice.add_argument('--args', default='a0,a1,a2', help='comma-separated argument registers')
    p_junos_slice.add_argument('--back', type=int, default=64, help='backward instruction and event budget')
    p_junos_slice.add_argument('--max-callers', type=int, default=64)
    p_junos_slice.add_argument('--max-size', type=int, default=16384, help='maximum caller function size in bytes')
    p_junos_slice.add_argument('--json', help='write the complete provenance report atomically')
    p_junos_slice.set_defaults(func=cmd_junos)
    p_junos_extract = junos_sub.add_parser('extract', help='extract a signed Junos package')
    p_junos_extract.add_argument('package')
    p_junos_extract.add_argument('output')
    p_junos_extract.add_argument('--no-iso', action='store_true', help='stop after recovering the ISO')
    p_junos_extract.set_defaults(func=cmd_junos)
    p_junos_verify = junos_sub.add_parser('verify', help='verify hashes and detached RSA/EC signatures')
    p_junos_verify.add_argument('root')
    p_junos_verify.add_argument('--json', help='write JSON report')
    p_junos_verify.add_argument('--require-all', action='store_true', help='fail if any verification fails')
    p_junos_verify.set_defaults(func=cmd_junos)
    p_junos_inventory = junos_sub.add_parser('inventory', help='build a filesystem and ELF manifest')
    p_junos_inventory.add_argument('root')
    p_junos_inventory.add_argument('--json', help='write complete manifest JSON')
    p_junos_inventory.set_defaults(func=cmd_junos)
    p_junos_diff = junos_sub.add_parser('diff', help='compare two extracted Junos userlands')
    p_junos_diff.add_argument('old')
    p_junos_diff.add_argument('new')
    p_junos_diff.add_argument('--json', help='write complete diff JSON')
    p_junos_diff.add_argument('--functions', nargs='+', help='relative ELF paths for function-level diff')
    p_junos_diff.add_argument('--top-k', type=int, default=0, help='deep-diff the K largest changed ELFs')
    p_junos_diff.set_defaults(func=cmd_junos)

    # hpux
    p_hpux = sub.add_parser('hpux', help='HP-UX SOM and PA-RISC analysis')
    p_hpux.add_argument('arguments', nargs=argparse.REMAINDER, help='info, imports, disassemble, calls, or functions arguments')
    p_hpux.set_defaults(func=cmd_hpux)

    # alpha
    p_alpha = sub.add_parser('alpha', help='DEC Alpha OSF/1, Tru64 ECOFF, and Windows NT Alpha PE analysis')
    p_alpha.add_argument('arguments', nargs=argparse.REMAINDER, help='info, sections, libraries, imports, exports, symbols, procedures, disassemble, calls, inventory, or pe-* arguments')
    p_alpha.set_defaults(func=cmd_alpha)

    # stirling
    p_stirling = sub.add_parser('stirling', help='Stirling TSComp, InstallShield 3.x Z, and PKWARE DCL unpacking')
    p_stirling.add_argument('arguments', nargs=argparse.REMAINDER, help='tscomp-info, tscomp-extract, isz-info, isz-extract, or explode arguments')
    p_stirling.set_defaults(func=cmd_stirling)

    # vms
    p_vms = sub.add_parser('vms', help='OpenVMS BACKUP, PCSI, Alpha EIHD, VAX IHD, and DEC VAX analysis')
    p_vms.add_argument('arguments', nargs=argparse.REMAINDER, help='backup-info, backup-extract, pcsi-info, pcsi-extract, info, sections, libraries, imports, exports, symbols, procedures, disassemble, calls, or inventory arguments')
    p_vms.set_defaults(func=cmd_vms)

    # sunos
    p_sunos = sub.add_parser('sunos', help='SunOS SPARC a.out analysis')
    p_sunos.add_argument('arguments', nargs=argparse.REMAINDER, help='info, calls, render, or dispatch arguments')
    p_sunos.set_defaults(func=cmd_sunos)

    # dynix
    from ablation.dynix.cli import register_dynix_subparser
    register_dynix_subparser(sub)

    # flexos
    from ablation.flexos.cli import register_flexos_subparser
    register_flexos_subparser(sub)

    # powerfw
    p_powerfw = sub.add_parser('powerfw', help='IBM POWER UI3/LID, CHRP bootfile, OpenPOWER STB, pSeries PPS/PReP, mcode_ecc.outf, and IBM storage firmware analysis')
    p_powerfw.add_argument('arguments', nargs=argparse.REMAINDER, help='ui3-info, ui3-verify, ui3-extract, ui3-tarballs, chrp-info, stb-info, pseries-info, prep-scan, storage-info, mcode-info, or inventory arguments')
    p_powerfw.set_defaults(func=cmd_powerfw)

    # tandem
    p_tandem = sub.add_parser('tandem', help='Tandem / Compaq NonStop PAK, Guardian BACKUP, Code 100 TNS (plus 16-bit TNS disasm), and Code 700 TNS/R MIPS32-BE ELF analysis')
    p_tandem.add_argument('arguments', nargs=argparse.REMAINDER, help='pak-info, pak-extract, obj-info, tns-disasm, or inventory arguments')
    p_tandem.set_defaults(func=cmd_tandem)

    # rom
    p_rom = sub.add_parser('rom', help='PCI/PnP Option ROM (0x55AA/PCIR/$PnP), real-mode x86-16 reset-vector ROM, DOS MZ, and DOS/OS2 .SYS analysis')
    p_rom.add_argument('arguments', nargs=argparse.REMAINDER, help='option-info, x86-info, mz-info, sys-info, disasm, or inventory arguments')
    p_rom.set_defaults(func=cmd_rom)

    # aix
    p_aix = sub.add_parser('aix', help='Structural AIX BFF (dumprestor.h 60011/60012), <bigaf>/<aiaff> archive, and XCOFF32/XCOFF64 analysis')
    p_aix.add_argument('arguments', nargs=argparse.REMAINDER, help='bff-info, bff-extract, bff-inventory, bigaf-info, bigaf-extract, aiaff-info, aiaff-extract, or xcoff-info arguments')
    p_aix.set_defaults(func=cmd_aix)

    # xar
    p_xar = sub.add_parser('xar', help='Apple / macOS XAR (xar!) .pkg archive analysis and safe extraction')
    p_xar.add_argument('arguments', nargs=argparse.REMAINDER, help='info or extract arguments')
    p_xar.set_defaults(func=cmd_xar)

    p_msi = sub.add_parser('msi', help='Windows Installer (.msi) OLE2/CFBF table, Authenticode, and CAB analysis')
    p_msi.add_argument('arguments', nargs=argparse.REMAINDER, help='inspect or extract-cab arguments')
    p_msi.set_defaults(func=cmd_msi)

    p_macho = sub.add_parser('macho', help='Mach-O and Universal/Fat Mach-O binary & LC_CODE_SIGNATURE analysis')
    p_macho.add_argument('arguments', nargs=argparse.REMAINDER, help='info arguments')
    p_macho.set_defaults(func=cmd_macho)

    # ibm-zos
    p_zos = sub.add_parser('ibm-zos', help='IBM z/OS NETDATA, AMATERSE/TRSMAIN, SMP/E (+ GIMDTS), DB2 DBRM, Compiled REXX, S/390 load module, OMF object deck, SECEX, and side-deck analysis')
    p_zos.add_argument('arguments', nargs=argparse.REMAINDER, help='netdata-list, terse-info, terse-extract, smpe-inspect, smpe-extract, dbrm-inspect, rexx-info, image-info, disasm, functions, callgraph, obj-link, secex-info, or sid arguments')
    p_zos.set_defaults(func=cmd_ibm_zos)

    # ibm-timi
    p_timi = sub.add_parser('ibm-timi', help='IBM i / OS/400 SAVF, QZRDPACK, OPM CL TIMI, and PowerPC AS 64-bit program analysis')
    p_timi.add_argument('arguments', nargs=argparse.REMAINDER, help='savf-info, savf-stream-info, qzrd-info, catalogue-info, program-info, opm-disasm, or ppc-disasm arguments')
    p_timi.set_defaults(func=cmd_ibm_timi)

    # os2
    p_os2 = sub.add_parser('os2', help='IBM OS/2 1.x NE, OS/2 2.x LX/LE, Intel/OS2 OMF .LIB/.OBJ, and SaveDskF (.dsk) analysis')
    p_os2.add_argument('arguments', nargs=argparse.REMAINDER, help='ne-info, lx-info, omf-info, dsk-info, dsk-extract, dsk-binaries, or scan-dir arguments')
    p_os2.set_defaults(func=cmd_os2)

    # uefi
    p_uefi = sub.add_parser('uefi', help='UEFI PI _FVH Firmware Volume / FFS and IBM/Lenovo BoMC .uxz/.upd analysis')
    p_uefi.add_argument('arguments', nargs=argparse.REMAINDER, help='info or bomc-iso arguments')
    p_uefi.set_defaults(func=cmd_uefi)

    # fat
    p_fat = sub.add_parser('fat', help='Raw FAT12/FAT16 disk image and ISO 9660 El Torito boot-catalog analysis')
    p_fat.add_argument('arguments', nargs=argparse.REMAINDER, help='info, extract, or el-torito arguments')
    p_fat.set_defaults(func=cmd_fat)

    # cab
    p_cab = sub.add_parser('cab', help='Microsoft Cabinet (MSCF) NONE/MSZIP/LZX archive analysis and safe extraction')
    p_cab.add_argument('arguments', nargs=argparse.REMAINDER, help='info or extract arguments')
    p_cab.set_defaults(func=cmd_cab)

    # lha
    p_lha = sub.add_parser('lha', help='LHA/LZH (-lh0-/-lh5-/-lh6-/-lh7-) archive and SFX analyzer, CRC-16 verifier, and extractor')
    p_lha.add_argument('arguments', nargs=argparse.REMAINDER, help='info, verify, or extract arguments')
    p_lha.set_defaults(func=cmd_lha)

    # pkg
    p_pkg = sub.add_parser('pkg', help='Pure-stdlib RPM, DEB, SVR4 datastream, PKZIP Method 6 Implode, Zstandard (.zst), HP-UX shar, and safe sparse-tar bomb-guard analyzer')
    p_pkg.add_argument('arguments', nargs=argparse.REMAINDER, help='rpm-info, rpm-extract, rpm-stream-extract, deb-info, deb-extract, svr4-info, svr4-extract, zip-info, zip-extract, omf-info, kpack-info, shar-info, or tar-audit arguments')
    p_pkg.set_defaults(func=cmd_pkg)

    # sfx
    p_sfx = sub.add_parser('sfx', help='Unified SFX payload carver, InstallShield ISc(, IBM ZZ0100, and OS/2 PACK/PACK2 analyzer')
    p_sfx.add_argument('arguments', nargs=argparse.REMAINDER, help='carve, iscab-info, iscab-extract, zz-info, or pack2-info arguments')
    p_sfx.set_defaults(func=cmd_sfx)

    # wic (Zero-mount MBR/GPT + FAT32 + ext2/3/4 disk image analyzer)
    p_wic = sub.add_parser('wic', help='Zero-mount MBR/GPT + FAT32 + ext2/ext3/ext4 .wic/.wic.gz static disk image analyzer')
    p_wic.add_argument('arguments', nargs=argparse.REMAINDER, help='audit, ls, or cat arguments')
    p_wic.set_defaults(func=cmd_wic)

    # felix-fleet (Zero-unpack CERN FELIX FPGA release fleet analyzer)
    p_ff = sub.add_parser('felix-fleet', help='Zero-unpack streaming analyzer for CERN FELIX FLX712/FLX182/FLX155 FPGA release fleets')
    p_ff.add_argument('arguments', nargs=argparse.REMAINDER, help='directory or .tar.gz path')
    p_ff.set_defaults(func=cmd_felix_fleet)

    # root (CERN ROOT TFile binary container parser)
    p_root = sub.add_parser('root', help='Pure-stdlib CERN ROOT TFile (.root) binary histogram/tree container parser')
    p_root.add_argument('arguments', nargs=argparse.REMAINDER, help='path and optional --summary-only')
    p_root.set_defaults(func=cmd_root)

    # aria2 (aria2 control file & partial download analyzer)
    p_aria2 = sub.add_parser('aria2', help='Pure-stdlib .aria2 control-file bitfield and partial-archive boundary analyzer')
    p_aria2.add_argument('arguments', nargs=argparse.REMAINDER, help='path to .aria2 control file')
    p_aria2.set_defaults(func=cmd_aria2)

    # prc (PalmOS 68k Resource Database)
    p_prc = sub.add_parser('prc', help='PalmOS 68k .prc resource database analyzer and Motorola 68000 code disassembler')
    p_prc.add_argument('input', help='path to PalmOS .prc database')
    p_prc.add_argument('--summary-only', action='store_true', help='omit per-resource table')
    p_prc.add_argument('--disasm-code', type=int, default=None, help='disassemble M68K code resource ID (e.g. 1)')
    p_prc.add_argument('--max-insns', type=int, default=64, help='maximum M68K instructions to disassemble (default: 64)')
    p_prc.set_defaults(func=cmd_prc)

    # zoe-re (Unified Zoe + Ablation multi-ISA static comprehension pipeline)
    p_zoe_re = sub.add_parser('zoe-re', parents=[a11y_sub], help='Unified Zoe + Ablation multi-ISA static RE pipeline (CellGemma + Edmonds-Karp + Eq.16/17 + Thm 15)')
    p_zoe_re.add_argument('binary', help='target binary file (ELF, PE, SunOS a.out, XCOFF, SOM, ECOFF, etc.)')
    p_zoe_re.add_argument('--va', default=None, help='specific function virtual address (hex, e.g. 0x10027370)')
    p_zoe_re.add_argument('--max-functions', type=int, default=3, help='max functions to analyze when --va is omitted (default: 3)')
    p_zoe_re.add_argument('--window', type=int, default=512, help='disassembly window in bytes (default: 512)')
    p_zoe_re.add_argument('--offline', action='store_true', help='deterministic offline Gear-1 + CellGemma + Edmonds-Karp mode (zero HTTP)')
    p_zoe_re.add_argument('--qwen-url', default='http://127.0.0.1:8088/v1/chat/completions', help='loopback Qwen4 white-box endpoint')
    p_zoe_re.add_argument('--ollama-url', default='http://127.0.0.1:11434/api/chat', help='loopback Ollama peer endpoint')
    p_zoe_re.add_argument('--qwen-model', default='qwen4', help='local Qwen4 model name')
    p_zoe_re.add_argument('--ollama-model', default='gemma4:e4b', help='local Ollama peer model name')
    p_zoe_re.add_argument('--auto-peer', action='store_true', help='auto-select strongest installed cross-family Ollama peer from the 2026 constellation')
    p_zoe_re.add_argument('--peer-role', default='re_peer_consensus', help='constellation role when --auto-peer is set (e.g. re_peer_consensus, decision_classifier, code_re_moe)')
    p_zoe_re.add_argument('--peer-max-active-b', type=float, default=None, help='optional active parameter budget in billions for --auto-peer (e.g. 8.0)')
    p_zoe_re.add_argument('--peer-max-total-b', type=float, default=None, help='optional total parameter RAM budget in billions for --auto-peer on CPU-only hosts (e.g. 10.0)')
    p_zoe_re.add_argument('--json', action='store_true', help='emit structured JSON output')
    p_zoe_re.set_defaults(func=cmd_zoe_re)

    # search
    p_search = sub.add_parser('search', help='semantic function search')
    p_search.add_argument('binary')
    p_search.add_argument('query')
    p_search.add_argument('--top-k', type=int, default=10)
    p_search.add_argument('--db', default=str(_DEFAULT_DB), help='func_id DB path')
    p_search.set_defaults(func=cmd_search)

    # taint
    p_taint = sub.add_parser('taint', help='taint analysis: network sources to sinks (arch-aware)')
    p_taint.add_argument('binary')
    p_taint.add_argument('--interprocedural', action='store_true',
                         help='cross-function BFS taint tracking (x86-64)')
    p_taint.add_argument('--flow-sensitive', action='store_true',
                         help='CFG MFP fixpoint + interprocedural BFS (most precise, x86-64)')
    p_taint.add_argument('--depth', type=int, default=4,
                         help='max hop depth for interprocedural analysis (default 4)')
    p_taint.set_defaults(func=cmd_taint)

    # overflow
    p_overflow = sub.add_parser('overflow', help='ARM32 integer overflow scan: MUL -> alloc without check')
    p_overflow.add_argument('binary')
    p_overflow.set_defaults(func=cmd_overflow)

    # window
    p_window = sub.add_parser('window', help='annotated disassembly window around a VA')
    p_window.add_argument('binary')
    p_window.add_argument('va', help='center VA in hex, e.g. 0x1234')
    p_window.add_argument('--window', type=int, default=1536, help='bytes to disassemble (default 1536)')
    p_window.add_argument('--back', type=int, default=0, help='bytes before VA to include')
    p_window.add_argument('--calls', action='store_true', help='list call sites in window')
    p_window.add_argument('--funcs', action='store_true', help='list function starts in window')
    p_window.set_defaults(func=cmd_window)

    # profile
    p_profile = sub.add_parser('profile', help='full function profile: strings + call args + sinks')
    p_profile.add_argument('binary')
    p_profile.add_argument('va', help='function VA in hex, e.g. 0x1234')
    p_profile.set_defaults(func=cmd_profile)

    # cfg
    p_cfg = sub.add_parser('cfg', help='control-flow graph for one function')
    p_cfg.add_argument('binary')
    p_cfg.add_argument('va', help='function VA in hex, e.g. 0x1234')
    p_cfg.add_argument('--insns', action='store_true', help='print instructions')
    p_cfg.set_defaults(func=cmd_cfg)

    # crypto
    p_crypto = sub.add_parser('crypto', help='entropy scan and crypto key detection')
    p_crypto.add_argument('binary')
    p_crypto.set_defaults(func=cmd_crypto)

    # verify-protocol (Paper #41 Galois-kinded SPDL + Theorem 13 Cipher Diffusion Cliff)
    p_vprot = sub.add_parser(
        'verify-protocol',
        help='Paper #41 Galois-kinded SPDL soundness gate and Theorem 13 cipher diffusion cliff verifier',
    )
    p_vprot.add_argument('--demo', action='store_true', help='run built-in Yahalom/DH/ARX-diffusion verification suite')
    p_vprot.add_argument('--spdl-cipher', default=None, help='SPDL specification file, JSON spec path, or inline SPDL text')
    p_vprot.add_argument('--rounds-hex', default=None, help='comma-separated hex byte samples per cipher round')
    p_vprot.add_argument('--json', action='store_true', help='emit structured JSON output')
    p_vprot.set_defaults(func=cmd_verify_protocol)

    # corpus
    p_corpus = sub.add_parser('corpus', help='build semantic function corpus')
    p_corpus.add_argument('binary')
    p_corpus.add_argument('--product', default=None)
    p_corpus.add_argument('--version', default=None)
    p_corpus.add_argument('--db', default=str(_DEFAULT_DB), help='func_id DB path')
    p_corpus.add_argument('--sigs', action='store_true', help='auto-name fn_0x* functions after build')
    p_corpus.set_defaults(func=cmd_corpus)

    # sweep
    p_sweep = sub.add_parser('sweep', help='run all registered patterns against a binary')
    p_sweep.add_argument('binary')
    p_sweep.add_argument('--top-k', type=int, default=5)
    p_sweep.add_argument('--min-score', type=float, default=0.30)
    p_sweep.add_argument('--db', default=str(_DEFAULT_DB), help='func_id DB path')
    p_sweep.add_argument('--all-db', action='store_true', default=False,
                         help='sweep entire func_id.db instead of scoping to target binary')
    p_sweep.add_argument('--sarif', metavar='FILE', default=None, help='write SARIF 2.1.0 to FILE')
    p_sweep.add_argument('--json', metavar='FILE', default=None, help='write JSON to FILE')
    p_sweep.set_defaults(func=cmd_sweep)

    # fit
    p_fit = sub.add_parser('fit', help='analyze U-Boot legacy uImage/boot.scr, FIT, FDT, and DTBO images')
    p_fit.add_argument('target', help='path to uImage, boot.scr, image.ub, .dtb, or .dtbo')
    p_fit.add_argument('--json', nargs='?', const='-', default=None, metavar='FILE',
                       help='emit JSON to stdout or write to FILE')
    p_fit.add_argument('--extract-script', metavar='FILE', default=None,
                       help='extract legacy boot.scr script text to FILE')
    p_fit.add_argument('--extract-dir', metavar='DIR', default=None,
                       help='extract embedded image payloads into DIR')
    p_fit.set_defaults(func=cmd_fit)

    # rootfs
    p_rootfs = sub.add_parser('rootfs', help='scan embedded Linux rootfs (directory, tar, cpio, or WIC/img)')
    p_rootfs.add_argument('target', help='rootfs directory, .tar*, .cpio*, or .wic/.img')
    p_rootfs.add_argument('--strip-prefix', default=None,
                          help='mount prefix to strip from archive paths (default: auto-detect)')
    p_rootfs.add_argument('--inventory', action='store_true',
                          help='include /usr/local/bin, /opt, and /usr/lib/firmware inventory and metadata')
    p_rootfs.add_argument('--partition', type=int, default=1,
                          help='0-based partition index for disk images (default: 1)')
    p_rootfs.add_argument('--json', nargs='?', const='-', default=None, metavar='FILE',
                          help='emit JSON to stdout or write to FILE')
    p_rootfs.set_defaults(func=cmd_rootfs)

    # hwmap
    p_hwmap = sub.add_parser('hwmap', help='recover hardware bus devices (/dev/i2c, spidev, uio, mem), ioctls, and mmap ranges')
    p_hwmap.add_argument('binary', help='target ELF binary')
    p_hwmap.add_argument('--json', nargs='?', const='-', default=None, metavar='FILE',
                         help='emit JSON to stdout or write to FILE')
    p_hwmap.set_defaults(func=cmd_hwmap)

    # step7
    p_step7 = sub.add_parser('step7', help='analyze Siemens SIMATIC STEP 7 project directory, .zip archive, or .DBF table')
    p_step7.add_argument('target', help='STEP 7 project directory, .zip archive, or .DBF table')
    p_step7.add_argument('--json', nargs='?', const='-', default=None, metavar='FILE',
                         help='emit JSON to stdout or write to FILE')
    p_step7.set_defaults(func=cmd_step7)

    # labview
    p_labview = sub.add_parser('labview', help='analyze NI LabVIEW .vi/.ctl/.llb, standalone PE .exe, .lvproj, directory, or .zip')
    p_labview.add_argument('target', help='LabVIEW .vi, .exe, .lvproj, directory, or .zip archive')
    p_labview.add_argument('--json', nargs='?', const='-', default=None, metavar='FILE',
                           help='emit JSON to stdout or write to FILE')
    p_labview.set_defaults(func=cmd_labview)

    # ltx
    p_ltx = sub.add_parser('ltx', help='analyze Xilinx/AMD Vivado .ltx (JSON/XML) and ChipScope .cdc debug-probe manifests')
    p_ltx.add_argument('target', help='Vivado .ltx, ChipScope .cdc, or directory of debug-probe manifests')
    p_ltx.add_argument('--image', metavar='FILE', default=None,
                       help='explicit sibling .bit or .pdi image to correlate')
    p_ltx.add_argument('--no-pair', action='store_true',
                       help='disable automatic sibling .bit/.pdi image correlation')
    p_ltx.add_argument('--json', nargs='?', const='-', default=None, metavar='FILE',
                       help='emit JSON to stdout or write to FILE')
    p_ltx.set_defaults(func=cmd_ltx)

    # aximap
    p_aximap = sub.add_parser(
        'aximap',
        help='correlate Xilinx/AMD Vivado .bd/.tcl AXI address maps, IP-XACT/VHDL register banks, and DTBO generic-uio overlays',
    )
    p_aximap.add_argument('target', help='Vivado .bd, .tcl, component.xml, HDL regs pkg, directory, or .tar/.tar.gz archive')
    p_aximap.add_argument('--dtbo', metavar='FILE', default=None,
                          help='explicit Linux .dtbo or .dtb overlay to correlate against AXI segments')
    p_aximap.add_argument('--binary', metavar='FILE', action='append', default=None,
                          help='optional userland ELF binary or shared library to correlate UIO consumers (repeatable)')
    p_aximap.add_argument('--prefix', metavar='SUBPATH', default=None,
                          help='optional archive subpath filter when streaming a large rootfs .tar')
    p_aximap.add_argument('--json', nargs='?', const='-', default=None, metavar='FILE',
                          help='emit JSON to stdout or write to FILE')
    p_aximap.set_defaults(func=cmd_aximap)

    # daq
    p_daq = sub.add_parser(
        'daq',
        help='dissect CERN HSIO 0x8765 PCAP/Wireshark captures and audit FELIX/Wupper PCIe DMA regmaps and kernel drivers',
    )
    p_daq.add_argument('target', help='.pcap, Wireshark .txt/.txt.gz export, FELIX regmap .yaml, or FELIX/Wupper source directory')
    p_daq.add_argument('--max-packets', type=int, default=4096, metavar='N',
                       help='maximum dissected packet records retained in report output (default: 4096)')
    p_daq.add_argument('--json', nargs='?', const='-', default=None, metavar='FILE',
                       help='emit JSON to stdout or write to FILE')
    p_daq.set_defaults(func=cmd_daq)

    # xsa
    p_xsa = sub.add_parser(
        'xsa',
        help='analyze Xilinx/AMD .xsa, .hwh, .mmi, MicroBlaze PLM/PSM .elf, and PetaLinux project-spec archives',
    )
    p_xsa.add_argument('target', help='.xsa, .mmi, .hwh, MicroBlaze .elf, or PetaLinux project-spec directory/.tar.gz')
    p_xsa.add_argument('--json', nargs='?', const='-', default=None, metavar='FILE',
                       help='emit JSON to stdout or write to FILE')
    p_xsa.set_defaults(func=cmd_xsa)

    # driver
    p_driver = sub.add_parser('driver', help='Windows .sys kernel driver analysis (IOCTL, callbacks, dangerous patterns)')
    p_driver.add_argument('binary')
    p_driver.add_argument('--json', metavar='FILE', default=None, help='write JSON summary to FILE')
    p_driver.set_defaults(func=cmd_driver)

    # byovd
    p_byovd = sub.add_parser('byovd', help='BYOVD risk score: signed driver + IOCTL + dangerous primitive')
    p_byovd.add_argument('binary')
    p_byovd.add_argument('--json', metavar='FILE', default=None, help='write JSON summary to FILE')
    p_byovd.set_defaults(func=cmd_byovd)

    # fmtstr
    p_fmtstr = sub.add_parser('fmtstr', help='format string vulnerability scan (printf/syslog/err with non-literal format arg)')
    p_fmtstr.add_argument('binary')
    p_fmtstr.add_argument('--json', metavar='FILE', default=None, help='write JSON to FILE')
    p_fmtstr.set_defaults(func=cmd_fmtstr)

    # heap
    p_heap = sub.add_parser('heap', help='heap vulnerability scan: int overflow before alloc, UAF, double-free, off-by-one')
    p_heap.add_argument('binary')
    p_heap.add_argument('--json', metavar='FILE', default=None, help='write JSON to FILE')
    p_heap.set_defaults(func=cmd_heap)

    # mips (MIPS32 O32)
    p_mips = sub.add_parser('mips', help='MIPS 32+nM taint analysis: recv/read to system/strcpy/exec (O32 ABI)')
    p_mips.add_argument('binary')
    p_mips.add_argument('--le', action='store_true', help='little-endian (default: big-endian)')
    p_mips.add_argument('--json', metavar='FILE', default=None, help='write JSON to FILE')
    p_mips.set_defaults(func=cmd_mips)

    # mips64 (MIPS64 N64)
    p_mips64 = sub.add_parser('mips64', help='MIPS 64 taint analysis: N64 ABI; Cisco IOS/OCTEON + RouterOS 64')
    p_mips64.add_argument('binary')
    p_mips64.add_argument('--le', action='store_true', help='little-endian (default: big-endian)')
    p_mips64.add_argument('--interprocedural', action='store_true', help='cross-function BFS (default: intraprocedural)')
    p_mips64.add_argument('--depth', type=int, default=4, help='BFS depth (default: 4)')
    p_mips64.add_argument('--json', metavar='FILE', default=None, help='write JSON to FILE')
    p_mips64.set_defaults(func=cmd_mips64)

    # nanomips (nanoMIPS frame decoder)
    p_nm = sub.add_parser('nanomips', help='nanoMIPS frame decoder: function-start detection, frame walk (Ingenic/MediaTek)')
    p_nm.add_argument('binary')
    p_nm.add_argument('--le', action='store_true', help='little-endian (default: big-endian)')
    p_nm.add_argument('--base', type=lambda x: int(x, 0), default=0, help='base address (default: 0)')
    p_nm.add_argument('--frames', action='store_true', help='dump frame listing instead of function starts')
    p_nm.add_argument('--limit', type=int, default=0, help='max frames to print (0 = all)')
    p_nm.add_argument('--json', metavar='FILE', default=None, help='write function starts JSON to FILE')
    p_nm.set_defaults(func=cmd_nanomips)

    # nanomips-taint (nanoMIPS taint tracker)
    p_nmt = sub.add_parser('nanomips-taint', help='nanoMIPS taint analysis: O32 ABI; Ingenic X-series, MediaTek Helio embedded')
    p_nmt.add_argument('binary')
    p_nmt.add_argument('--le', action='store_true', help='little-endian (default: big-endian)')
    p_nmt.add_argument('--interprocedural', action='store_true', help='cross-function BFS (default: intraprocedural)')
    p_nmt.add_argument('--depth', type=int, default=4, help='BFS depth (default: 4)')
    p_nmt.add_argument('--json', metavar='FILE', default=None, help='write JSON to FILE')
    p_nmt.set_defaults(func=cmd_nanomips_taint)

    # ppc32 (PowerPC 32-bit taint tracker)
    p_ppc32 = sub.add_parser('ppc32', help='PPC32 taint analysis: System V/EABI; Cisco IOS, VxWorks, MikroTik RB600')
    p_ppc32.add_argument('binary')
    p_ppc32.add_argument('--le', action='store_true', help='little-endian (default: big-endian)')
    p_ppc32.add_argument('--interprocedural', action='store_true', help='cross-function BFS (default: intraprocedural)')
    p_ppc32.add_argument('--depth', type=int, default=4, help='BFS depth (default: 4)')
    p_ppc32.add_argument('--json', metavar='FILE', default=None, help='write JSON to FILE')
    p_ppc32.set_defaults(func=cmd_ppc32)

    # ppc64 (PowerPC 64-bit taint tracker)
    p_ppc64 = sub.add_parser('ppc64', help='PPC64 taint analysis: ELFv2/ELFv1; IBM POWER, OpenPOWER Linux, AIX')
    p_ppc64.add_argument('binary')
    p_ppc64.add_argument('--le', action='store_true', help='little-endian POWER8+ (default: big-endian)')
    p_ppc64.add_argument('--interprocedural', action='store_true', help='cross-function BFS (default: intraprocedural)')
    p_ppc64.add_argument('--depth', type=int, default=4, help='BFS depth (default: 4)')
    p_ppc64.add_argument('--json', metavar='FILE', default=None, help='write JSON to FILE')
    p_ppc64.set_defaults(func=cmd_ppc64)

    # riscv64 (RISC-V 64-bit taint tracker)
    p_riscv64 = sub.add_parser('riscv64', help='RISC-V 64 taint analysis: lp64 ABI; VisionFive 2, SiFive Unmatched, Milk-V Pioneer, SpacemiT K1')
    p_riscv64.add_argument('binary')
    p_riscv64.add_argument('--interprocedural', action='store_true', help='cross-function BFS (default: intraprocedural)')
    p_riscv64.add_argument('--depth', type=int, default=4, help='BFS depth (default: 4)')
    p_riscv64.add_argument('--json', metavar='FILE', default=None, help='write JSON to FILE')
    p_riscv64.set_defaults(func=cmd_riscv64)

    # riscv32 (RISC-V 32-bit taint tracker)
    p_riscv32 = sub.add_parser('riscv32', help='RISC-V 32 taint analysis: ilp32 ABI; SiFive, StarFive, Allwinner D1, ESP32-C3, GD32VF103')
    p_riscv32.add_argument('binary')
    p_riscv32.add_argument('--interprocedural', action='store_true', help='cross-function BFS (default: intraprocedural)')
    p_riscv32.add_argument('--depth', type=int, default=4, help='BFS depth (default: 4)')
    p_riscv32.add_argument('--json', metavar='FILE', default=None, help='write JSON to FILE')
    p_riscv32.set_defaults(func=cmd_riscv32)

    # arc (ARC taint tracker)
    p_arc = sub.add_parser('arc', help='ARC taint analysis: ARC EM/HS/770D; smart TV SoCs, storage controllers, automotive')
    p_arc.add_argument('binary')
    p_arc.add_argument('--be', action='store_true', help='big-endian (default: little-endian)')
    p_arc.add_argument('--interprocedural', action='store_true', help='cross-function BFS (default: intraprocedural)')
    p_arc.add_argument('--depth', type=int, default=4, help='BFS depth (default: 4)')
    p_arc.add_argument('--json', metavar='FILE', default=None, help='write JSON to FILE')
    p_arc.set_defaults(func=cmd_arc)

    # arc-decode (ARC frame decoder)
    p_arc_decode = sub.add_parser('arc-decode', help='ARC instruction frame decoder: width discriminant + BL/J[blink] classification')
    p_arc_decode.add_argument('binary')
    p_arc_decode.add_argument('--be', action='store_true', help='big-endian (default: little-endian)')
    p_arc_decode.add_argument('--base', type=lambda x: int(x, 0), default=0, help='base VA for .text (hex ok)')
    p_arc_decode.add_argument('--frames', action='store_true', help='dump all frames (not just control-flow)')
    p_arc_decode.add_argument('--limit', type=int, default=0, help='limit output to N frames (0 = all)')
    p_arc_decode.add_argument('--json', metavar='FILE', default=None, help='write JSON to FILE')
    p_arc_decode.set_defaults(func=cmd_arc_decode)

    # v850 (V850 taint tracker)
    p_v850 = sub.add_parser('v850', help='V850 taint analysis: V850 EABI; RH850/G3M automotive ECU, V850E2R industrial, V850E3V5 ASIL-D')
    p_v850.add_argument('binary')
    p_v850.add_argument('--be', action='store_true', help='big-endian (default: little-endian)')
    p_v850.add_argument('--interprocedural', action='store_true', help='cross-function BFS (default: intraprocedural)')
    p_v850.add_argument('--depth', type=int, default=4, help='BFS depth (default: 4)')
    p_v850.add_argument('--json', metavar='FILE', default=None, help='write JSON to FILE')
    p_v850.set_defaults(func=cmd_v850)

    # v850-decode (V850 frame decoder)
    p_v850_decode = sub.add_parser('v850-decode', help='V850 instruction frame decoder: 16/32-bit width discriminant + JARL/JMP[lp] classification')
    p_v850_decode.add_argument('binary')
    p_v850_decode.add_argument('--be', action='store_true', help='big-endian (default: little-endian)')
    p_v850_decode.add_argument('--base', type=lambda x: int(x, 0), default=0, help='base VA for .text (hex ok)')
    p_v850_decode.add_argument('--frames', action='store_true', help='dump all frames (not just control-flow)')
    p_v850_decode.add_argument('--limit', type=int, default=0, help='limit output to N frames (0 = all)')
    p_v850_decode.add_argument('--json', metavar='FILE', default=None, help='write JSON to FILE')
    p_v850_decode.set_defaults(func=cmd_v850_decode)

    # loongarch64 (LoongArch64 taint tracker)
    p_la64 = sub.add_parser('loongarch64', help='LoongArch64 taint analysis: lp64 ABI; TencentOS 4.6, Loongson 3A5000/3C5000, kernel modules')
    p_la64.add_argument('binary')
    p_la64.add_argument('--interprocedural', action='store_true', help='cross-function BFS (default: intraprocedural)')
    p_la64.add_argument('--depth', type=int, default=4, help='BFS depth (default: 4)')
    p_la64.add_argument('--full', action='store_true', help='use from_path_full: .eh_frame FDE + DWARF + BTF for precise function boundaries')
    p_la64.add_argument('--json', metavar='FILE', default=None, help='write JSON to FILE')
    p_la64.set_defaults(func=cmd_loongarch64)

    # loongarch64-decode (LoongArch64 frame decoder)
    p_la64d = sub.add_parser('loongarch64-decode', help='LoongArch64 instruction frame decoder: fixed 32-bit width, jirl polymorphism, branch classification')
    p_la64d.add_argument('binary')
    p_la64d.add_argument('--base', type=lambda x: int(x, 0), default=0, help='base VA for .text (hex ok)')
    p_la64d.add_argument('--frames', action='store_true', help='dump all frames (not just function starts)')
    p_la64d.add_argument('--limit', type=int, default=0, help='limit output to N frames (0 = all)')
    p_la64d.add_argument('--json', metavar='FILE', default=None, help='write JSON to FILE')
    p_la64d.set_defaults(func=cmd_loongarch64_decode)

    # news
    p_news = sub.add_parser('news', help='show recent updates')
    p_news.set_defaults(func=cmd_news)

    # findings
    p_findings = sub.add_parser('findings', help='list confirmed findings')
    p_findings.add_argument('--sarif', metavar='FILE', default=None, help='write SARIF 2.1.0 to FILE')
    p_findings.add_argument('--json', metavar='FILE', default=None, help='write JSON to FILE')
    p_findings.set_defaults(func=cmd_findings)

    # sigs
    p_sigs = sub.add_parser('sigs', help='match and auto-name functions from signature library')
    p_sigs.add_argument('--db', default=str(_DEFAULT_DB), help='func_id DB path')
    p_sigs.add_argument('--threshold', type=float, default=0.62, help='similarity threshold (0-1)')
    p_sigs.add_argument('--dry-run', action='store_true', help='report matches without writing')
    p_sigs.add_argument('--list', action='store_true', help='list all signatures in the library')
    p_sigs.set_defaults(func=cmd_sigs)

    # zoe
    p_zoe = sub.add_parser('zoe', parents=[a11y_sub], help='Zoe Stability & Security agent, stem-layering, Amazon models, CellGemma & Zoe OS')
    p_zoe.add_argument('prompt', nargs='?', default=None, help='question or triage request (optional)')
    p_zoe.add_argument(
        '--mode',
        choices=['zoe-auto', 'zoe-partition', 'zoe-eliza', 'zoe-local', 'amazon-ergo', 'bedrock', 'anthropic', 'openai', 'gemini', 'cli'],
        default=None,
        help='execution mode (default: ABLATION_AGENT_MODE or zoe-auto)',
    )
    p_zoe.add_argument('--binary', default=None, help='optional binary path for grounded triage')
    p_zoe.add_argument('--va', default=None, help='optional function virtual address (hex) for profile triage')
    p_zoe.add_argument('--model', default=None, help='explicit model override (any model ID accepted)')
    p_zoe.add_argument('--base-url', default=None, help='OpenAI-compatible or local loopback endpoint URL')
    p_zoe.add_argument('--agent-cmd', default=None, help='custom BYO CLI agent command string')
    p_zoe.add_argument('--escalate-to', choices=['agy', 'antigravity', 'codex', 'claude', 'anthropic', 'openai', 'gemini', 'bedrock', 'amazon-ergo', 'cli', 'handoff'], default=None, help='Operational Metacognition partition target for hard A_tau>=2 cruxes')
    p_zoe.add_argument('--offline', action='store_true', help='force offline zero-cloud-token mode')
    p_zoe.add_argument('--app', action='store_true', help='launch the unified ABLATION + GEM + Zoe Security OS application')
    p_zoe.add_argument('--repl', action='store_true', help='Enter interactive line-by-line Zoe session for embedded terminals')
    p_zoe.add_argument('--json', action='store_true', help='emit structured JSON output')
    p_zoe.set_defaults(func=cmd_zoe)

    # headless
    p_headless = sub.add_parser('headless', parents=[a11y_sub], help='GUI-free batch reverse engineering & CI/CD pipeline engine')
    p_headless.add_argument('targets', nargs='+', help='one or more binary files to analyze headlessly')
    p_headless.add_argument(
        '--mode',
        choices=['zoe-auto', 'zoe-partition', 'zoe-eliza', 'zoe-local', 'amazon-ergo', 'bedrock', 'anthropic', 'openai', 'gemini', 'cli'],
        default='zoe-auto',
        help='Zoe agent backend mode (default: zoe-auto)',
    )
    p_headless.add_argument('--allow-cloud', action='store_true', help='allow configured BYO cloud/Amazon backends')
    p_headless.add_argument('--escalate-to', choices=['agy', 'antigravity', 'codex', 'claude', 'anthropic', 'openai', 'gemini', 'bedrock', 'amazon-ergo', 'cli', 'handoff'], default=None, help='equation-partitioned paid escalation target for ambiguous functions')
    p_headless.add_argument('--model', default=None, help='explicit model override')
    p_headless.add_argument('--base-url', default=None, help='endpoint override')
    p_headless.add_argument('--prompt', default=None, help='custom batch triage prompt')
    p_headless.add_argument('--sarif', metavar='FILE', default=None, help='write SARIF 2.1.0 report to FILE')
    p_headless.add_argument('--json', action='store_true', help='emit structured JSON output')
    p_headless.set_defaults(func=cmd_headless)

    # super-re
    p_super = sub.add_parser('super-re', parents=[a11y_sub], help='unified CellGemma residual subtraction, 9-Sister Council, Amazon & Zoe-GEM OS analysis')
    p_super.add_argument('binary', help='target binary file')
    p_super.add_argument('--va', default=None, help='optional function virtual address (hex)')
    p_super.add_argument('--json', action='store_true', help='emit structured JSON output')
    p_super.set_defaults(func=cmd_super_re)

    # tiers
    p_tiers = sub.add_parser('tiers', parents=[a11y_sub], help='show Ablation licensing and included platform capabilities')
    p_tiers.add_argument('--json', action='store_true', help='emit structured JSON manifest')
    p_tiers.set_defaults(func=cmd_tiers)

    # safety
    p_safety = sub.add_parser('safety', parents=[a11y_sub], help='inspect Zoe stability & security safety background, telemetry, and constitutional invariants')
    p_safety.add_argument('--prompt', default=None, help='optional prompt to measure through ZoeSafetyNet')
    p_safety.add_argument('--binary', default=None, help='optional binary path to evaluate with untrusted context fencing')
    p_safety.add_argument('--mode', default='zoe-auto', help='execution boundary mode to evaluate')
    p_safety.add_argument('--json', action='store_true', help='emit structured JSON output')
    p_safety.set_defaults(func=cmd_safety)

    # module
    p_module = sub.add_parser('module', parents=[a11y_sub], help='scaffold, AST-validate, register, and list custom reverse-engineering modules')
    module_sub = _inherit_a11y(p_module.add_subparsers(dest='module_command', metavar='<command>'))
    module_sub.required = True
    p_mod_create = module_sub.add_parser('create', parents=[a11y_sub], help='scaffold a safe custom RE module')
    p_mod_create.add_argument('name', help='module identifier (^[a-z][a-z0-9_]{1,63}$)')
    p_mod_create.add_argument('--template', choices=['scanner', 'parser', 'taint', 'analyzer'], default='scanner')
    p_mod_create.add_argument('--binary', default=None, help='optional binary path for read-only BinaryContext prefill')
    p_mod_create.add_argument('--va', default=None, help='optional function virtual address (hex)')
    p_mod_create.add_argument('--sink', default=None, help='optional target sink/API pattern hint')
    p_mod_create.add_argument('--description', default=None, help='module description')
    p_mod_create.add_argument('--output-dir', default=None, help='target output directory')
    p_mod_create.add_argument('--register', action='store_true', help='register into local module store after creation')
    p_mod_create.add_argument('--force', action='store_true', help='overwrite existing file/registration')
    p_mod_create.add_argument('--json', action='store_true', help='emit structured JSON output')
    p_mod_create.set_defaults(func=cmd_module)

    p_mod_validate = module_sub.add_parser('validate', parents=[a11y_sub], help='AST-validate a custom RE module')
    p_mod_validate.add_argument('path', help='path to module .py file')
    p_mod_validate.add_argument('--binary', default=None, help='optional binary path context check')
    p_mod_validate.add_argument('--json', action='store_true', help='emit structured JSON output')
    p_mod_validate.set_defaults(func=cmd_module)

    p_mod_reg = module_sub.add_parser('register', parents=[a11y_sub], help='validate and register a custom RE module with SHA-256 verification')
    p_mod_reg.add_argument('path', help='path to module .py file')
    p_mod_reg.add_argument('--modules-dir', default=None, help='custom modules store directory')
    p_mod_reg.add_argument('--force', action='store_true', help='overwrite existing registration')
    p_mod_reg.add_argument('--json', action='store_true', help='emit structured JSON output')
    p_mod_reg.set_defaults(func=cmd_module)

    p_mod_list = module_sub.add_parser('list', parents=[a11y_sub], help='list registered custom RE modules and SHA-256 verification status')
    p_mod_list.add_argument('--modules-dir', default=None, help='custom modules store directory')
    p_mod_list.add_argument('--json', action='store_true', help='emit structured JSON output')
    p_mod_list.set_defaults(func=cmd_module)

    # doctor
    p_doctor = sub.add_parser('doctor', parents=[a11y_sub], help='check Python, deps, GUI readiness, Zoe Safety Net, Amazon models, and BYO agents')
    p_doctor.add_argument('--json', action='store_true', help='emit structured JSON diagnostic report')
    p_doctor.set_defaults(func=cmd_doctor)

    # gui / workbench
    for gui_name in ('gui', 'workbench'):
        p_gui = sub.add_parser(gui_name, parents=[a11y_sub], help='launch the Ablation GEM Lab graphical workbench (Zoe right-side agent default)')
        p_gui.add_argument('target', nargs='?', default=None, help='optional binary file or workspace directory')
        p_gui.add_argument(
            '--mode',
            choices=['zoe-auto', 'zoe-partition', 'zoe-eliza', 'zoe-local', 'amazon-ergo', 'bedrock', 'anthropic', 'openai', 'gemini', 'cli'],
            default='zoe-auto',
            help='embedded Zoe or BYO-agent mode (default: zoe-auto)',
        )
        p_gui.add_argument('--agent', default=None, help='optional alternate interactive CLI executable (e.g. agy, claude, codex, opencode, gemini, kimi)')
        p_gui.add_argument('--no-agent', action='store_true', help='launch GUI without embedded AI agent')
        p_gui.add_argument('--toolkit', choices=['auto', 'gtk', 'tk'], default='auto', help='native UI toolkit')
        p_gui.add_argument('--session', default=None, help='optional GEM session directory')
        p_gui.set_defaults(func=cmd_gui)

    # app / zoe-app / security-os (Unified Side-by-Side Security OS Workbench)
    for app_name in ('app', 'zoe-app', 'security-os'):
        p_app = sub.add_parser(
            app_name,
            parents=[a11y_sub],
            help='launch or inspect the unified ABLATION + GEM + Zoe Security OS (GEM OS, Cerotto, Kevlar, 91%% partition)',
        )
        p_app.add_argument('target', nargs='?', default=None, help='binary file or directory (defaults to current directory)')
        p_app.add_argument(
            '--mode',
            choices=['zoe-partition', 'zoe-auto', 'zoe-eliza', 'zoe-local', 'amazon-ergo', 'bedrock', 'anthropic', 'openai', 'gemini', 'cli'],
            default='zoe-partition',
            help='Zoe RE engine mode (default: zoe-partition for 91.26%% token reduction)',
        )
        p_app.add_argument(
            '--escalate-to',
            choices=['handoff', 'agy', 'antigravity', 'codex', 'claude', 'anthropic', 'openai', 'gemini', 'bedrock', 'amazon-ergo', 'cli'],
            default='handoff',
            help='BYO-AI escalation target for high-entropy A_tau>=2 cruxes (default: handoff)',
        )
        p_app.add_argument('--zoe-port', type=int, default=8770, help='local Zoe Unified App loopback port (default: 8770)')
        p_app.add_argument('--tab', choices=['zoe', 'security-os', 'terminal'], default='zoe', help='initial right-side tab (default: zoe)')
        p_app.add_argument('--welcome', action='store_true', help='show target picker welcome screen instead of opening current directory')
        p_app.add_argument('--status', action='store_true', help='print 5-plane Security OS status without opening GUI')
        p_app.add_argument('--launch-gem-os', choices=['split', 'full', 'portrait', 'phone', 'lts', 'cluster', 'desktop', 'usb'], default=None, help='launch side-by-side GEM OS directly')
        p_app.add_argument('--launch-cerotto', action='store_true', help='launch CEROTTO + GEM forensic workbench wired to Zoe 91%% partition')
        p_app.add_argument('--cerotto-verify', action='store_true', help='verify CEROTTO Security OS forensic case store (SHA-256)')
        p_app.add_argument('--kevlar-check', default=None, help='inspect text/payload via KEVLAR CDR/DLP firewall')
        p_app.add_argument('--kevlar-mode', choices=['strict', 'lenient', 'audit'], default='strict', help='KEVLAR enforcement mode (default: strict)')
        p_app.add_argument('--dry-run', action='store_true', help='plan/inspect actions without spawning GUI or VM processes')
        p_app.add_argument('--agent', default=None, help='optional alternate BYO interactive CLI executable')
        p_app.add_argument('--no-agent', action='store_true', help='launch GUI without embedded AI terminal')
        p_app.add_argument('--toolkit', choices=['auto', 'gtk', 'tk'], default='auto', help='native UI toolkit')
        p_app.add_argument('--session', default=None, help='optional GEM session directory')
        p_app.add_argument('--json', action='store_true', help='emit structured JSON output')
        p_app.set_defaults(func=cmd_app)

    args = parser.parse_args()

    if hasattr(args, 'arguments') and isinstance(args.arguments, list):
        cleaned_args = []
        after_sentinel = False
        for item in args.arguments:
            if after_sentinel:
                cleaned_args.append(item)
                continue
            if item == '--':
                after_sentinel = True
                cleaned_args.append(item)
            elif item == '--no-color':
                args.no_color = True
            elif item == '--accessible':
                args.accessible = True
            else:
                cleaned_args.append(item)
        args.arguments = cleaned_args

    import os

    use_no_color = bool(getattr(args, 'no_color', False))
    use_accessible = bool(getattr(args, 'accessible', False))
    saved_env: dict[str, str | None] = {}
    if use_no_color or use_accessible:
        saved_env['NO_COLOR'] = os.environ.get('NO_COLOR')
        os.environ['NO_COLOR'] = '1'
        if use_accessible:
            saved_env['ABLATION_ACCESSIBLE'] = os.environ.get('ABLATION_ACCESSIBLE')
            os.environ['ABLATION_ACCESSIBLE'] = '1'
        if 'ablation.core.render' in sys.modules:
            sys.modules['ablation.core.render'].refresh_mode()

    try:
        args.func(args)
    except KeyboardInterrupt:
        sys.exit(0)
    except Exception as e:
        print(f"error: {e}", file=sys.stderr)
        if '--debug' in sys.argv:
            raise
        sys.exit(1)
    finally:
        if saved_env:
            for key, prev in saved_env.items():
                if prev is None:
                    os.environ.pop(key, None)
                else:
                    os.environ[key] = prev
            if 'ablation.core.render' in sys.modules:
                sys.modules['ablation.core.render'].refresh_mode()


if __name__ == '__main__':
    main()
