#!/usr/bin/env python3
"""Single CLI runner for the Tier 1 Automated Differential Fingerprinting suite (TC-1.1..TC-1.14)."""

from __future__ import annotations

import argparse
import csv
import subprocess
import sys
from pathlib import Path

TESTS_DIR = Path(__file__).resolve().parent
TIER1_DIR = TESTS_DIR / "tier1"


def _print_table(title: str, rows: list[dict[str, str]], cols: list[tuple[str, str]]) -> None:
    if not rows:
        print(f"\n=== {title} ===\n(no rows)")
        return
    widths = {
        key: max(len(label), *(len(str(r.get(key) or "-")) for r in rows))
        for key, label in cols
    }
    header = " | ".join(label.ljust(widths[key]) for key, label in cols)
    sep = "-+-".join("-" * widths[key] for key, _ in cols)
    print(f"\n=== {title} ===")
    print(header)
    print(sep)
    for r in rows:
        print(" | ".join(str(r.get(key) if r.get(key) not in (None, "") else "-").ljust(widths[key]) for key, _ in cols))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Run Tier 1 SSH Differential Fingerprinting (TC-1.1..TC-1.14)."
    )
    parser.add_argument("--targets", default="", help="YAML inventory path for multi-target lab mode.")
    parser.add_argument("--host", default="", help="Single-target SSH host.")
    parser.add_argument("--port", type=int, default=2222, help="Single-target SSH port (default: 2222).")
    parser.add_argument("--user", default="", help="Single-target SSH username.")
    parser.add_argument("--password", default="", help="Single-target SSH password.")
    parser.add_argument("--private-key", default="", help="Single-target SSH private key path.")
    parser.add_argument("--bundle", default="", help="Optional compiled bundle dir for auto-loading creds/honeyfiles.")
    parser.add_argument("--target-name", default="heillmpot", help="Label for single-target mode.")
    parser.add_argument("--expected-os", default="Ubuntu", help="Expected OS substring in SSH banner.")
    parser.add_argument("--out-dir", default="tests/results", help="Output directory for JSON/CSV reports.")
    parser.add_argument("--lab-network", action="store_true", help="Enable optional lab-network nmap scans.")
    parser.add_argument("-k", dest="pytest_k", default="", help="Optional pytest -k filter expression.")
    args = parser.parse_args(argv)

    if not args.targets and not args.host:
        parser.error("Provide either --targets <inventory.yaml> or --host <ip/hostname>.")

    cmd = [sys.executable, "-m", "pytest", str(TIER1_DIR), "-v"]
    if args.targets:
        cmd.extend(["--targets", args.targets])
    else:
        cmd.extend([
            "--host", args.host,
            "--port", str(args.port),
            "--target-name", args.target_name,
            "--expected-os", args.expected_os,
        ])
        if args.user:
            cmd.extend(["--user", args.user])
        if args.password:
            cmd.extend(["--password", args.password])
        if args.private_key:
            cmd.extend(["--private-key", args.private_key])
        if args.bundle:
            cmd.extend(["--bundle", args.bundle])

    cmd.extend(["--out-dir", args.out_dir])
    if args.lab_network:
        cmd.append("--lab-network")
    if args.pytest_k:
        cmd.extend(["-k", args.pytest_k])

    proc = subprocess.run(cmd)
    out_dir = Path(args.out_dir)

    cases_csv = out_dir / "tier1_cases.csv"
    if cases_csv.is_file():
        with open(cases_csv, "r", encoding="utf-8", newline="") as fh:
            case_rows = list(csv.DictReader(fh))
        _print_table(
            "Tier 1 Test Cases (TC-1.1 .. TC-1.14)",
            case_rows,
            [
                ("target", "Target"),
                ("tc_id", "TC"),
                ("group", "Group"),
                ("status", "Status"),
                ("metric", "Metric"),
                ("title", "Title"),
            ],
        )

    summary_csv = out_dir / "tier1_summary.csv"
    if summary_csv.is_file():
        with open(summary_csv, "r", encoding="utf-8", newline="") as fh:
            sum_rows = list(csv.DictReader(fh))
        _print_table(
            "Tier 1 KPI Summary (D_proto | R_det | L_stealth)",
            sum_rows,
            [
                ("name", "Target"),
                ("D_proto", "D_proto"),
                ("algo_diff_count", "AlgoDiff"),
                ("hassh_match_baseline", "HASSH="),
                ("fuzz_parity_rate_pct", "Fuzz%"),
                ("R_det_pct", "R_det%"),
                ("L_stealth", "L_stealth"),
                ("residual_cloud_sem", "CloudSem"),
                ("backdated_file_ratio_pct", "Aged%"),
            ],
        )

    print(f"\nJSON report : {out_dir / 'tier1_report.json'}")
    print(f"Summary CSV : {summary_csv}")
    print(f"Cases CSV   : {cases_csv}")
    return proc.returncode


if __name__ == "__main__":
    raise SystemExit(main())
