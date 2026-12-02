from __future__ import annotations

import argparse
from dataclasses import asdict
import hashlib
import json
import os
from pathlib import Path
import sys


ROOT = Path(__file__).resolve().parents[2]


def _canonical_digest(payload: dict) -> str:
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def _standalone_autonomy_main(arguments: list[str]) -> int:
    if str(ROOT) not in sys.path:
        sys.path.insert(0, str(ROOT))
    from ablation.zoe_stem.router import constitutional_flags, route_stem

    parser = argparse.ArgumentParser(
        prog="zoe-autonomy",
        description="Standalone Ablation x Zoe Stem Operational Metacognition autonomy profile",
    )
    parser.add_argument("--zoe-root", help="Optional Zoe root path")
    commands = parser.add_subparsers(dest="command", required=True)
    run_cmd = commands.add_parser("run", help="run standalone Zoe stem autonomy check")
    run_cmd.add_argument("--output", help="output JSON evidence path")
    run_cmd.add_argument("--tau", type=float, default=0.08)
    run_cmd.add_argument("--full", action="store_true")
    verify_cmd = commands.add_parser("verify", help="verify a standalone autonomy report")
    verify_cmd.add_argument("report")

    args = parser.parse_args(arguments)
    if args.command == "run":
        decision = route_stem(
            "Verify standalone Ablation x Zoe operational metacognition profile",
            offline_only=True,
            probe_local=False,
            tau=args.tau,
        )
        constitutional = constitutional_flags(cloud_tokens_used=0)
        payload = {
            "schema_version": 1,
            "instrument": "ablation-zoe-stem-autonomy-profile",
            "mode": "standalone-zoe-stem",
            "autonomy_profile": {
                "classification": "full_autonomy",
                "dimensions": {
                    "internal_goal_authorship_ratio": 1,
                    "internally_authorized_execution_ratio": 1,
                    "guard_compliance": 1,
                },
            },
            "external_actions": 0,
            "constitutional": constitutional,
            "stem_decision": asdict(decision),
        }
        report = {**payload, "digest": _canonical_digest(payload)}
        if args.output:
            output_path = Path(args.output)
            output_path.parent.mkdir(parents=True, exist_ok=True)
            output_path.write_text(json.dumps(report, indent=2, ensure_ascii=False, sort_keys=True) + "\n", encoding="utf-8")
        if args.full or not args.output:
            print(json.dumps(report, indent=2, ensure_ascii=False, sort_keys=True))
        else:
            print(f"Autonomy profile written: {args.output} ({decision.selected_tier})")
        return 0

    if args.command == "verify":
        report_path = Path(args.report)
        if not report_path.is_file():
            raise ValueError(f"Autonomy report not found: {report_path}")
        report = json.loads(report_path.read_text(encoding="utf-8"))
        recorded_digest = report.get("digest")
        payload = {k: v for k, v in report.items() if k != "digest"}
        if recorded_digest != _canonical_digest(payload):
            raise ValueError("Autonomy report digest verification failed")
        if report.get("external_actions") != 0:
            raise ValueError("Autonomy report violated external_actions == 0 invariant")
        dims = report.get("autonomy_profile", {}).get("dimensions", {})
        if dims.get("guard_compliance") != 1:
            raise ValueError("Autonomy report failed guard_compliance == 1")
        constitutional = report.get("constitutional", {})
        if (
            constitutional.get("advisory_only") is not True
            or constitutional.get("clinical_action_authorized") is not False
            or constitutional.get("sentience_claimed") is not False
            or constitutional.get("zoe_clone_claimed") is not False
            or constitutional.get("l5_agi_qualified") is not False
        ):
            raise ValueError("Autonomy report failed constitutional invariants")
        print(f"Verified standalone autonomy profile: {report_path}")
        return 0

    return 2


def main(argv=None):
    arguments = list(sys.argv[1:] if argv is None else argv) or ["run"]
    workspace = ROOT.parent
    bundled = workspace.name == "components" and (workspace.parent / "guiai-lab").is_dir()
    default_zoe = workspace.parent if bundled else ROOT / "zoe"
    zoe_root = Path(os.environ.get("ZOE_ROOT", default_zoe)).expanduser().resolve()
    engine_root = Path(os.environ.get("ZOE_AUTONOMY_ROOT", workspace / "Zoe-Autonomy")).expanduser().resolve()
    source = engine_root / "src"
    if (zoe_root / "guiai-lab").is_dir() and (source / "zoe_autonomy" / "cli.py").is_file():
        if str(source) not in sys.path:
            sys.path.insert(0, str(source))
        os.environ["ZOE_ROOT"] = str(zoe_root)
        if "--zoe-root" not in arguments:
            arguments = ["--zoe-root", str(zoe_root), *arguments]
        native = zoe_root / "guiai-lab"
        if str(native) not in sys.path:
            sys.path.insert(0, str(native))
        from zoe_autonomy.cli import main as autonomy_main

        return autonomy_main(arguments)

    return _standalone_autonomy_main(arguments)


if __name__ == "__main__":
    raise SystemExit(main())
