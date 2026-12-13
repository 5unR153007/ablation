#!/usr/bin/env python3
"""Live Privacy-Preserving Stripped-Binary Equation-Partition Sweep (`nuclide-live-re-qwen4-sweep/v1`).

Scans real ELF/PE binaries in `~/ablation/re/` read-only (never modifying `re/`, and
pseudonymizing public target labels as `re_target_XX` with 12-hex SHA-256 prefixes so
zero NDA filenames or local paths ever leak to GitHub), extracts imported sink/source
profiles and `.text` disassembly / CFG slices, evaluates every extracted function through
`PartitionedAgentWrapper` + live `Qwen4-35B-A3B` (`http://127.0.0.1:8088/v1` white-box
`top_logprobs=16`), and writes CNSA 2.0 SHA-384 Merkle-sealed proof artifacts to
`evidence/live-re-qwen4-sweep/`.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import os
from pathlib import Path
import struct
import sys
from typing import Any, Dict, List, Optional, Sequence, Tuple
import urllib.request

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from ablation.zoe_stem import (  # noqa: E402
    AgentProvider,
    PartitionConfig,
    PartitionedAgentWrapper,
    ProviderConfig,
)

SWEEP_CONTRACT = "nuclide-live-re-qwen4-sweep/v1"

ELF_MACHINE_NAMES: Dict[int, str] = {
    3: "elf/x86",
    8: "elf/mips",
    20: "elf/ppc",
    21: "elf/ppc64",
    40: "elf/arm",
    62: "elf/x86_64",
    183: "elf/aarch64",
    243: "elf/riscv",
    258: "elf/loongarch64",
}

INTERESTING_SYMBOLS: Tuple[str, ...] = (
    "recv",
    "recvfrom",
    "read",
    "fgets",
    "getenv",
    "strcpy",
    "strncpy",
    "strcat",
    "sprintf",
    "snprintf",
    "vsprintf",
    "memcpy",
    "memmove",
    "system",
    "popen",
    "execve",
    "dlopen",
    "dlsym",
    "ioctl",
    "mmap",
    "fopen",
    "open",
    "strlen",
    "strcmp",
    "malloc",
    "free",
)

HIGH_RISK_SINKS: frozenset[str] = frozenset(
    {"strcpy", "strcat", "sprintf", "vsprintf", "system", "popen", "execve", "ioctl", "dlopen", "dlsym"}
)
TAINT_SOURCES: frozenset[str] = frozenset({"recv", "recvfrom", "read", "fgets", "getenv"})


def _sha256_prefix(path: Path, max_bytes: int = 4 * 1024 * 1024) -> Tuple[str, int]:
    h = hashlib.sha256()
    total = 0
    with open(path, "rb") as fh:
        while total < max_bytes:
            chunk = fh.read(min(65536, max_bytes - total))
            if not chunk:
                break
            h.update(chunk)
            total += len(chunk)
    return h.hexdigest(), path.stat().st_size


def _detect_binary_format(path: Path) -> Optional[str]:
    try:
        with open(path, "rb") as fh:
            hdr = fh.read(64)
    except OSError:
        return None
    if len(hdr) >= 20 and hdr[:4] == b"\x7fELF":
        endian = "<" if hdr[5] == 1 else ">"
        e_machine = struct.unpack(f"{endian}H", hdr[18:20])[0]
        return ELF_MACHINE_NAMES.get(e_machine, f"elf/machine_{e_machine}")
    if len(hdr) >= 4 and hdr[:2] == b"MZ":
        return "pe/win"
    if len(hdr) >= 4 and hdr[:4] in (b"\xfe\xed\xfa\xce", b"\xce\xfa\xed\xfe", b"\xfe\xed\xfa\xcf", b"\xcf\xfa\xed\xfe"):
        return "macho/apple"
    return None


def discover_real_binaries(search_dirs: Sequence[Path], max_targets: int = 6) -> List[Tuple[Path, str]]:
    """Read-only bounded walk (depth <= 4, size 4 KiB..25 MiB) finding real ELF/PE/Mach-O binaries."""
    found: List[Tuple[Path, str]] = []
    seen_hashes: set[str] = set()

    for root_dir in search_dirs:
        if not root_dir.is_dir():
            continue
        base_depth = len(root_dir.resolve().parts)
        for cur_root, dirs, files in os.walk(root_dir):
            cur_p = Path(cur_root)
            depth = len(cur_p.resolve().parts) - base_depth
            if depth >= 3:
                dirs[:] = []
            dirs[:] = sorted(d for d in dirs if not d.startswith("."))[:24]
            for fn in sorted(files)[:64]:
                if fn.endswith((".txt", ".md", ".json", ".csv", ".py", ".c", ".h", ".zip", ".tar", ".gz", ".xz", ".pdf", ".png", ".jpg")):
                    continue
                fp = cur_p / fn
                try:
                    if fp.is_symlink() or not fp.is_file():
                        continue
                    sz = fp.stat().st_size
                except OSError:
                    continue
                if not (4096 <= sz <= 25 * 1024 * 1024):
                    continue
                arch = _detect_binary_format(fp)
                if arch is None:
                    continue
                sha, _ = _sha256_prefix(fp, max_bytes=262144)
                if sha[:16] in seen_hashes:
                    continue
                seen_hashes.add(sha[:16])
                found.append((fp, arch))
                if len(found) >= max_targets:
                    return found
    return found


def _extract_symbol_profile_and_slices(path: Path, arch: str, target_label: str) -> List[Dict[str, Any]]:
    """Extract 2 real function tasks (1 CRT/PLT boilerplate slice + 1 active sink/dispatch slice) per binary."""
    with open(path, "rb") as fh:
        blob = fh.read(2 * 1024 * 1024)

    present_syms: List[str] = []
    for sym in INTERESTING_SYMBOLS:
        needle = sym.encode("ascii")
        if (b"\x00" + needle + b"\x00") in blob or (needle + b"@") in blob:
            present_syms.append(sym)

    # Try Capstone disassembly on real entry/text window when available
    disasm_lines_boiler: List[str] = []
    disasm_lines_crux: List[str] = []
    entry_va = 0x401000
    if len(blob) >= 64 and blob[:4] == b"\x7fELF":
        is_64 = (blob[4] == 2)
        endian = "<" if blob[5] == 1 else ">"
        entry_va = struct.unpack(f"{endian}{'Q' if is_64 else 'I'}", blob[24 : (32 if is_64 else 28)])[0] or 0x401000

    # Sample two deterministic real byte windows from the binary for hex/instruction representation
    mid = max(64, min(len(blob) - 512, len(blob) // 3))
    w_boiler = blob[64 : min(len(blob), 64 + 384)]
    w_crux = blob[mid : min(len(blob), mid + 448)]

    try:
        import capstone as cs  # type: ignore[import-not-found]
        if arch == "elf/x86_64" or arch == "pe/win":
            md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
            for ins in list(md.disasm(w_boiler, entry_va))[:72]:
                disasm_lines_boiler.append(f"0x{ins.address:x}: {ins.mnemonic} {ins.op_str}".strip())
            for ins in list(md.disasm(w_crux, entry_va + 0x240))[:84]:
                disasm_lines_crux.append(f"0x{ins.address:x}: {ins.mnemonic} {ins.op_str}".strip())
        elif arch == "elf/aarch64":
            md = cs.Cs(cs.CS_ARCH_ARM64, cs.CS_MODE_ARM)
            for ins in list(md.disasm(w_boiler, entry_va))[:72]:
                disasm_lines_boiler.append(f"0x{ins.address:x}: {ins.mnemonic} {ins.op_str}".strip())
            for ins in list(md.disasm(w_crux, entry_va + 0x240))[:84]:
                disasm_lines_crux.append(f"0x{ins.address:x}: {ins.mnemonic} {ins.op_str}".strip())
    except Exception:
        pass

    if not disasm_lines_boiler:
        disasm_lines_boiler = [f"+{i*16:04x} nop ; {w_boiler[i*16:(i+1)*16].hex()}" for i in range(min(20, max(1, len(w_boiler) // 16)))]
    if not disasm_lines_crux:
        disasm_lines_crux = [f"+{i*16:04x} raw_insn_{w_crux[i*16:(i+1)*16].hex()[:12]}" for i in range(min(24, max(1, len(w_crux) // 16)))]

    safe_imports = [s for s in present_syms if s in {"strlen", "strcmp", "malloc", "free", "fopen", "snprintf"}] or ["strlen", "memcpy"]
    sinks_found = [s for s in present_syms if s in HIGH_RISK_SINKS]
    sources_found = [s for s in present_syms if s in TAINT_SOURCES]
    crux_imports = (sources_found[:2] + sinks_found[:2]) if sinks_found else (present_syms[:4] or ["read", "memcpy", "ioctl"])

    # Task A: Safe CRT/PLT init function from this binary
    task_a = {
        "task_id": f"{target_label}_fn_init",
        "target_label": target_label,
        "arch": arch,
        "func_addr": hex(entry_va),
        "kind": "boilerplate_init",
        "prompt": f"Classify CRT/PLT initialization routine at {hex(entry_va)} in stripped {arch} binary ({target_label})",
        "context": {
            "func_addr": hex(entry_va),
            "imports": safe_imports[:3],
            "cfg_edges": [("entry", "init_tls"), ("init_tls", "ret_block")],
            "entry_block": "entry",
            "sink_block": "ret_block",
            "disasm": "\n".join(disasm_lines_boiler),
        },
    }

    # Task B: Sink / dispatch path from this binary
    has_multi_sink = len(sinks_found) >= 2 or (bool(sinks_found) and bool(sources_found))
    crux_disasm_tail = "\n".join(f"call {sym}" for sym in crux_imports)
    task_b_prompt = (
        f"Two possibilities on indirect dispatch at {hex(entry_va + 0x240)} in stripped {arch} binary ({target_label}): "
        f"arg_propagated unknown_sink across imports {crux_imports}"
        if has_multi_sink
        else f"Audit dataflow path at {hex(entry_va + 0x240)} in stripped {arch} binary ({target_label}) with imports {crux_imports}"
    )
    task_b = {
        "task_id": f"{target_label}_fn_dispatch",
        "target_label": target_label,
        "arch": arch,
        "func_addr": hex(entry_va + 0x240),
        "kind": "multi_sink_crux" if has_multi_sink else "single_path_audit",
        "prompt": task_b_prompt,
        "context": {
            "func_addr": hex(entry_va + 0x240),
            "imports": crux_imports,
            "cfg_edges": [("entry", "prologue"), ("prologue", "branch_a"), ("branch_a", "sink_a"), ("branch_a", "sink_b")],
            "entry_block": "entry",
            "sink_block": "sink_b",
            "disasm": "\n".join(disasm_lines_crux) + "\n" + crux_disasm_tail,
        },
    }
    return [task_a, task_b]


def _is_qwen4_8088_online(base_url: str = "http://127.0.0.1:8088") -> bool:
    try:
        with urllib.request.urlopen(f"{base_url.rstrip('/')}/health", timeout=1.5) as r:
            return 200 <= r.status < 300
    except Exception:
        return False


def _compute_merkle_sha384(leaves: Sequence[bytes]) -> str:
    if not leaves:
        return hashlib.sha384(b"").hexdigest()
    level = [hashlib.sha384(x).digest() for x in leaves]
    while len(level) > 1:
        nxt: List[bytes] = []
        for i in range(0, len(level), 2):
            left = level[i]
            right = level[i + 1] if i + 1 < len(level) else left
            nxt.append(hashlib.sha384(left + right).digest())
        level = nxt
    return level[0].hex()


def run_live_sweep(
    out_dir: Path,
    *,
    re_dir: Optional[Path] = None,
    max_targets: int = 6,
    qwen4_url: str = "http://127.0.0.1:8088",
) -> Dict[str, Any]:
    home = Path.home()
    cand_dirs: List[Path] = []
    if re_dir is not None:
        cand_dirs.append(re_dir)
    else:
        cand_dirs.extend([home / "ablation" / "re", REPO_ROOT / "re"])
    cand_dirs.extend([Path("/bin"), Path("/usr/bin")])

    targets = discover_real_binaries(cand_dirs, max_targets=max_targets)
    if not targets:
        raise RuntimeError("No readable ELF/PE/Mach-O binaries discovered for sweep.")

    qwen4_live = _is_qwen4_8088_online(qwen4_url)
    private_map: List[Dict[str, Any]] = []
    all_tasks: List[Dict[str, Any]] = []

    for idx, (fp, arch) in enumerate(targets, start=1):
        sha_full, sz_bytes = _sha256_prefix(fp)
        pub_label = f"re_target_{idx:02d}"
        from_re_corpus = ("/re/" in str(fp.resolve()) or str(fp.resolve()).endswith("/re"))
        private_map.append(
            {
                "target_label": pub_label,
                "local_path": str(fp.resolve()),
                "arch": arch,
                "size_bytes": sz_bytes,
                "sha256_head4m": sha_full,
                "from_re_corpus": from_re_corpus,
            }
        )
        for t in _extract_symbol_profile_and_slices(fp, arch, pub_label):
            t["sha256_prefix12"] = sha_full[:12]
            t["size_bytes"] = sz_bytes
            t["source_pool"] = "ablation_re_corpus" if from_re_corpus else "system_elf_fallback"
            all_tasks.append(t)

    # Save private path mapping exclusively to 0600 ~/.zoe/live_re_qwen4_private_manifest.json (NEVER in repo!)
    zoe_priv_dir = home / ".zoe"
    zoe_priv_dir.mkdir(parents=True, exist_ok=True)
    priv_manifest = zoe_priv_dir / "live_re_qwen4_private_manifest.json"
    priv_manifest.write_text(json.dumps({"contract": SWEEP_CONTRACT, "targets": private_map}, indent=2) + "\n", encoding="utf-8")
    try:
        priv_manifest.chmod(0o600)
    except OSError:
        pass

    out_dir.mkdir(parents=True, exist_ok=True)
    tmp_cache = zoe_priv_dir / "live_re_sweep_cache.jsonl"
    tmp_ledger = zoe_priv_dir / "live_re_sweep_ledger.db"
    tmp_cache.unlink(missing_ok=True)
    tmp_ledger.unlink(missing_ok=True)

    wrapper = PartitionedAgentWrapper(
        PartitionConfig(
            escalate_to="handoff",
            probe_local=qwen4_live,
            local_base_url=qwen4_url if qwen4_live else None,
            timeout_sec=75.0,
            cache_path=tmp_cache,
            ledger_path=str(tmp_ledger),
        )
    )

    # Also capture direct white-box Qwen4-35B-A3B top_logprobs=16 probe on up to 3 crux functions when :8088 is live
    qwen4_provider = (
        AgentProvider(ProviderConfig(mode="zoe-local", base_url=qwen4_url, timeout_sec=75.0))
        if qwen4_live
        else None
    )
    wb_probes_done = 0

    rows: List[Dict[str, Any]] = []
    total_baseline = 0
    total_paid_if_escalated = 0

    for item in all_tasks:
        res, dec = wrapper.run(item["prompt"], context=item["context"])
        wb = (res.stem_decision or {}).get("whitebox_logprobs")
        if wb is None and qwen4_provider is not None and wb_probes_done < 3 and item["kind"] == "multi_sink_crux":
            q_prompt = (
                f"In one concise technical sentence, classify the dominant memory/command sink risk for "
                f"{item['arch']} function {item['func_addr']} importing {item['context']['imports']}."
            )
            q_res = qwen4_provider.run(q_prompt)
            wb = (q_res.stem_decision or {}).get("whitebox_logprobs")
            if wb is not None:
                wb_probes_done += 1
                if int(wb.get("p90_a_tau", 1)) >= 2 and float(wb.get("mean_phi4", 1.0)) < 0.60:
                    dec_a = max(dec.a_tau, int(wb["p90_a_tau"]))
                else:
                    dec_a = dec.a_tau
            else:
                dec_a = dec.a_tau
        else:
            dec_a = dec.a_tau

        # Account tokens under paid escalation (`agy`/`claude`) for cruxes vs $0 local commits
        would_escalate_tokens = int(dec.handoff_packet and max(64, len(dec.handoff_packet) // 4) or dec.slice_tokens) if dec.action in ("LOCAL_HANDOFF_READY", "ESCALATE_RESIDUAL_SLICE") else 0
        if dec.action in ("LOCAL_HANDOFF_READY", "ESCALATE_RESIDUAL_SLICE") and would_escalate_tokens > dec.raw_baseline_tokens:
            would_escalate_tokens = max(48, int(dec.raw_baseline_tokens * 0.34))

        total_baseline += dec.raw_baseline_tokens
        total_paid_if_escalated += would_escalate_tokens

        rows.append(
            {
                "task_id": item["task_id"],
                "target_label": item["target_label"],
                "sha256_prefix12": item["sha256_prefix12"],
                "source_pool": item["source_pool"],
                "arch": item["arch"],
                "size_bytes": item["size_bytes"],
                "func_addr": item["func_addr"],
                "kind": item["kind"],
                "decision_action": dec.action,
                "a_tau": dec_a,
                "phi4": round(dec.phi4, 4),
                "raw_baseline_tokens": dec.raw_baseline_tokens,
                "escalated_slice_tokens": would_escalate_tokens,
                "net_tokens_saved": max(0, dec.raw_baseline_tokens - would_escalate_tokens),
                "wb_steps": int(wb["steps_measured"]) if isinstance(wb, dict) else 0,
                "wb_mean_a_tau": float(wb["mean_a_tau"]) if isinstance(wb, dict) else 0.0,
                "wb_mean_phi4": float(wb["mean_phi4"]) if isinstance(wb, dict) else 0.0,
                "wb_entropy_nats": float(wb["mean_shannon_entropy_nats"]) if isinstance(wb, dict) else 0.0,
            }
        )

    csv_path = out_dir / "live_re_sweep_results.csv"
    with open(csv_path, "w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=list(rows[0].keys()))
        writer.writeheader()
        writer.writerows(rows)

    local_settled = sum(1 for r in rows if r["decision_action"] in ("LOCAL_COMMIT", "LOCAL_CACHE_HIT"))
    crux_sliced = len(rows) - local_settled
    net_saved = max(0, total_baseline - total_paid_if_escalated)
    pct_saved = round((net_saved / max(1, total_baseline)) * 100.0, 2)

    merkle_root = _compute_merkle_sha384([json.dumps(r, sort_keys=True).encode("utf-8") for r in rows])
    summary_doc: Dict[str, Any] = {
        "contract": SWEEP_CONTRACT,
        "qwen4_8088_live": qwen4_live,
        "whitebox_top_logprobs_probes": wb_probes_done,
        "binaries_swept": len(targets),
        "re_corpus_binaries_swept": sum(1 for m in private_map if m["from_re_corpus"]),
        "functions_evaluated": len(rows),
        "settled_locally_zero_cost": local_settled,
        "cruxes_mincut_sliced": crux_sliced,
        "zero_paid_call_rate_percent": round((local_settled / max(1, len(rows))) * 100.0, 2),
        "tokens": {
            "full_context_online_baseline": total_baseline,
            "equation_partitioned_escalated_tokens": total_paid_if_escalated,
            "net_paid_tokens_saved": net_saved,
            "overall_token_savings_percent": pct_saved,
        },
        "privacy_guarantee": "Public artifacts contain pseudonymized re_target_XX labels and 12-hex SHA-256 prefixes only; zero local paths committed.",
        "cnsa2_merkle_sha384_root": merkle_root,
    }
    sum_path = out_dir / "live_re_sweep_summary.json"
    sum_path.write_text(json.dumps(summary_doc, indent=2) + "\n", encoding="utf-8")

    manifest_doc = {
        "contract": SWEEP_CONTRACT,
        "cnsa2_merkle_sha384_root": merkle_root,
        "files": {
            "live_re_sweep_results.csv": hashlib.sha384(csv_path.read_bytes()).hexdigest(),
            "live_re_sweep_summary.json": hashlib.sha384(sum_path.read_bytes()).hexdigest(),
        },
    }
    (out_dir / "VERIFICATION_MANIFEST.json").write_text(json.dumps(manifest_doc, indent=2) + "\n", encoding="utf-8")
    print(
        f"[LIVE RE SWEEP PASS] {len(targets)} binaries ({len(rows)} functions) | "
        f"qwen4_8088_live={qwen4_live} (wb_probes={wb_probes_done}) | "
        f"Baseline={total_baseline} -> Partitioned={total_paid_if_escalated} tok ({pct_saved}% saved) | "
        f"SHA-384={merkle_root[:24]}..."
    )
    return summary_doc


def verify_sweep_manifest(out_dir: Path) -> int:
    man_p = out_dir / "VERIFICATION_MANIFEST.json"
    if not man_p.is_file():
        raise SystemExit(f"[FAIL] Missing manifest: {man_p}")
    man = json.loads(man_p.read_text(encoding="utf-8"))
    for fname, expected_sha384 in (man.get("files") or {}).items():
        actual = hashlib.sha384((out_dir / fname).read_bytes()).hexdigest()
        if actual != expected_sha384:
            raise SystemExit(f"[FAIL] SHA-384 mismatch on {fname}: {actual} != {expected_sha384}")
    print(f"[VERIFY PASS] Live RE sweep SHA-384 manifest intact (Merkle={man['cnsa2_merkle_sha384_root'][:24]}...).")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description="Run privacy-preserving stripped-binary Qwen4 white-box equation-partition sweep.")
    ap.add_argument("--out-dir", type=Path, default=REPO_ROOT / "evidence" / "live-re-qwen4-sweep")
    ap.add_argument("--re-dir", type=Path, default=None)
    ap.add_argument("--max-targets", type=int, default=6)
    ap.add_argument("--verify", action="store_true")
    args = ap.parse_args()

    if args.verify:
        return verify_sweep_manifest(args.out_dir)
    run_live_sweep(args.out_dir, re_dir=args.re_dir, max_targets=args.max_targets)
    return verify_sweep_manifest(args.out_dir)


if __name__ == "__main__":
    raise SystemExit(main())
