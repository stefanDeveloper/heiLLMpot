#!/usr/bin/env python3
"""Convenience CLI runner for the differential SSH honeypot evaluation suite."""

from __future__ import annotations

import argparse
import csv
import subprocess
import sys
from pathlib import Path

EVAL_DIR = Path(__file__).resolve().parent


def _print_summary_table(csv_path: Path) -> None:
    if not csv_path.is_file():
        print(f"[eval] No CSV summary produced at {csv_path}")
        return
    with open(csv_path, "r", encoding="utf-8", newline="") as fh:
        rows = list(csv.DictReader(fh))
    if not rows:
        print("[eval] Summary CSV is empty.")
        return

    display_cols = [
        ("name", "Target"),
        ("algo_diff_count", "AlgoDiff"),
        ("hassh_match_baseline", "HASSH="),
        ("fuzz_parity_rate_pct", "Fuzz%"),
        ("detector_flag_rate_pct", "DetFlag%"),
        ("stealth_leak_count", "Leaks"),
        ("cleanup_trace_count", "Traces"),
        ("backdated_file_ratio_pct", "Aged%"),
        ("tcp_banner_p50_ms", "BannerP50ms"),
        ("ssh_cmd_p50_ms", "CmdP50ms"),
        ("ssh_cmd_mwu_p", "CmdMWUp"),
    ]
    widths: dict[str, int] = {}
    for key, label in display_cols:
        widths[key] = max(len(label), *(len(str(r.get(key) or "-")) for r in rows))

    header = " | ".join(label.ljust(widths[key]) for key, label in display_cols)
    sep = "-+-".join("-" * widths[key] for key, _ in display_cols)
    print("\n=== Evaluation Summary ===")
    print(header)
    print(sep)
    for r in rows:
        print(" | ".join(str(r.get(key) or "-").ljust(widths[key]) for key, _ in display_cols))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Run the differential SSH honeypot evaluation suite (single- or multi-target)."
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
    parser.add_argument("--out-dir", default="eval/results", help="Output directory for JSON/CSV reports.")
    parser.add_argument("--lab-network", action="store_true", help="Enable optional lab-network nmap scans.")
    parser.add_argument("--timing-samples", type=int, default=25, help="Sample count for latency benchmarks.")
    parser.add_argument("-k", dest="pytest_k", default="", help="Optional pytest -k filter expression.")
    args = parser.parse_args(argv)

    if not args.targets and not args.host:
        parser.error("Provide either --targets <inventory.yaml> or --host <ip/hostname>.")

    cmd = [sys.executable, "-m", "pytest", str(EVAL_DIR), "-v"]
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

    cmd.extend(["--out-dir", args.out_dir, "--timing-samples", str(args.timing_samples)])
    if args.lab_network:
        cmd.append("--lab-network")
    if args.pytest_k:
        cmd.extend(["-k", args.pytest_k])

    proc = subprocess.run(cmd)
    out_dir = Path(args.out_dir)
    _print_summary_table(out_dir / "eval_summary.csv")
    print(f"\nJSON report: {out_dir / 'eval_report.json'}")
    print(f"CSV summary: {out_dir / 'eval_summary.csv'}")
    return proc.returncode


if __name__ == "__main__":
    raise SystemExit(main())
