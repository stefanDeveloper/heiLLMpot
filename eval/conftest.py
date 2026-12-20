"""Pytest configuration, target parametrization, and JSON/CSV report export for `eval/`."""

from __future__ import annotations

import csv
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import pytest

from .helpers import (
    TargetConfig,
    diff_protocol_profiles,
    load_single_target,
    load_targets_yaml,
    mann_whitney_compare,
)


class EvalStore:
    """Collects per-target evaluation results across all pytest modules."""

    def __init__(
        self,
        targets: list[TargetConfig],
        baseline_name: str | None,
        out_dir: Path,
        lab_network: bool,
        timing_samples: int,
    ) -> None:
        self.targets = targets
        self.baseline_name = baseline_name
        self.out_dir = out_dir
        self.lab_network = lab_network
        self.timing_samples = timing_samples
        self.started_utc = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        self.metrics: dict[str, dict[str, Any]] = {
            t.name: {
                "name": t.name,
                "category": t.category,
                "role": t.role,
                "host": t.host,
                "port": t.port,
                "expected_os": t.expected_os,
            }
            for t in targets
        }
        self.protocol_profiles: dict[str, dict[str, Any]] = {}
        self.fuzz_results: dict[str, dict[str, dict[str, Any]]] = {}
        self.timing_raw: dict[str, dict[str, list[float]]] = {}

    def ensure_target(self, target_name: str) -> dict[str, Any]:
        return self.metrics.setdefault(target_name, {"name": target_name})

    def finalize(self) -> dict[str, Any]:
        """Compute cross-target differential metrics against baseline and build report dict."""
        base_name = self.baseline_name if (self.baseline_name in self.metrics) else None
        base_proto = self.protocol_profiles.get(base_name) if base_name else None
        base_fuzz = self.fuzz_results.get(base_name) if base_name else None
        base_timing = self.timing_raw.get(base_name) if base_name else None

        for t in self.targets:
            rec = self.ensure_target(t.name)
            proto = self.protocol_profiles.get(t.name)
            if proto and base_proto:
                diff = diff_protocol_profiles(proto, base_proto)
                rec["protocol_diff"] = diff
                rec["algo_diff_count"] = diff["algo_diff_count"]
                rec["banner_match_baseline"] = diff["banner_match"]
                rec["hassh_match_baseline"] = diff["hassh_match"]
            elif proto:
                rec.setdefault("algo_diff_count", None)
                rec.setdefault("banner_match_baseline", None)
                rec.setdefault("hassh_match_baseline", None)

            fuzz = self.fuzz_results.get(t.name)
            if fuzz and base_fuzz:
                shared = sorted(set(fuzz.keys()) & set(base_fuzz.keys()))
                matches = 0
                per_probe_match: dict[str, bool] = {}
                for pname in shared:
                    ok = (
                        fuzz[pname].get("response_class") == base_fuzz[pname].get("response_class")
                        and fuzz[pname].get("teardown") == base_fuzz[pname].get("teardown")
                    )
                    per_probe_match[pname] = ok
                    if ok:
                        matches += 1
                rec["fuzz_parity_count"] = matches
                rec["fuzz_total_probes"] = len(shared)
                rec["fuzz_parity_rate_pct"] = round(100.0 * matches / len(shared), 2) if shared else None
                rec["fuzz_probe_parity"] = per_probe_match
            elif fuzz:
                rec.setdefault("fuzz_total_probes", len(fuzz))
                rec.setdefault("fuzz_parity_count", None)
                rec.setdefault("fuzz_parity_rate_pct", None)

            timing = self.timing_raw.get(t.name)
            if timing and base_timing:
                rec["mann_whitney_vs_baseline"] = {
                    metric: mann_whitney_compare(timing.get(metric, []), base_timing.get(metric, []))
                    for metric in ("tcp_banner_ms", "ssh_cmd_ms")
                }

        return {
            "generated_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "started_utc": self.started_utc,
            "mode": "multi-target" if len(self.targets) > 1 else "single-target",
            "baseline": base_name,
            "lab_network": self.lab_network,
            "timing_samples": self.timing_samples,
            "targets": self.metrics,
        }

    def export(self) -> tuple[Path, Path]:
        report = self.finalize()
        self.out_dir.mkdir(parents=True, exist_ok=True)
        json_path = self.out_dir / "eval_report.json"
        csv_path = self.out_dir / "eval_summary.csv"

        json_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

        columns = [
            "name",
            "category",
            "role",
            "host",
            "port",
            "banner_raw",
            "hassh_server",
            "banner_match_baseline",
            "hassh_match_baseline",
            "algo_diff_count",
            "fuzz_parity_rate_pct",
            "fuzz_alive_after",
            "detector_flag_rate_pct",
            "detectors_flagged",
            "detectors_total",
            "stealth_leak_count",
            "audit_rules_blocked",
            "cleanup_trace_count",
            "file_count",
            "unique_mtime_dates",
            "backdated_file_ratio_pct",
            "mtime_span_days",
            "max_dir_depth",
            "bash_history_lines",
            "has_rotated_logs",
            "git_repos_found",
            "tcp_banner_p50_ms",
            "tcp_banner_p95_ms",
            "tcp_banner_p99_ms",
            "tcp_banner_mwu_p",
            "ssh_cmd_p50_ms",
            "ssh_cmd_p95_ms",
            "ssh_cmd_p99_ms",
            "ssh_cmd_mwu_p",
            "ssh_auth_exec_p50_ms",
        ]
        with open(csv_path, "w", encoding="utf-8", newline="") as fh:
            writer = csv.DictWriter(fh, fieldnames=columns)
            writer.writeheader()
            for t in self.targets:
                m = report["targets"].get(t.name, {})
                mwu = m.get("mann_whitney_vs_baseline") or {}
                tb = m.get("tcp_banner_stats") or {}
                sc = m.get("ssh_cmd_stats") or {}
                sa = m.get("ssh_auth_exec_stats") or {}
                row = {
                    "name": m.get("name"),
                    "category": m.get("category"),
                    "role": m.get("role"),
                    "host": m.get("host"),
                    "port": m.get("port"),
                    "banner_raw": m.get("banner_raw"),
                    "hassh_server": m.get("hassh_server"),
                    "banner_match_baseline": m.get("banner_match_baseline"),
                    "hassh_match_baseline": m.get("hassh_match_baseline"),
                    "algo_diff_count": m.get("algo_diff_count"),
                    "fuzz_parity_rate_pct": m.get("fuzz_parity_rate_pct"),
                    "fuzz_alive_after": m.get("fuzz_alive_after"),
                    "detector_flag_rate_pct": m.get("detector_flag_rate_pct"),
                    "detectors_flagged": m.get("detectors_flagged"),
                    "detectors_total": m.get("detectors_total"),
                    "stealth_leak_count": m.get("stealth_leak_count"),
                    "audit_rules_blocked": m.get("audit_rules_blocked"),
                    "cleanup_trace_count": m.get("cleanup_trace_count"),
                    "file_count": m.get("file_count"),
                    "unique_mtime_dates": m.get("unique_mtime_dates"),
                    "backdated_file_ratio_pct": m.get("backdated_file_ratio_pct"),
                    "mtime_span_days": m.get("mtime_span_days"),
                    "max_dir_depth": m.get("max_dir_depth"),
                    "bash_history_lines": m.get("bash_history_lines"),
                    "has_rotated_logs": m.get("has_rotated_logs"),
                    "git_repos_found": m.get("git_repos_found"),
                    "tcp_banner_p50_ms": tb.get("p50_ms"),
                    "tcp_banner_p95_ms": tb.get("p95_ms"),
                    "tcp_banner_p99_ms": tb.get("p99_ms"),
                    "tcp_banner_mwu_p": (mwu.get("tcp_banner_ms") or {}).get("p_value"),
                    "ssh_cmd_p50_ms": sc.get("p50_ms"),
                    "ssh_cmd_p95_ms": sc.get("p95_ms"),
                    "ssh_cmd_p99_ms": sc.get("p99_ms"),
                    "ssh_cmd_mwu_p": (mwu.get("ssh_cmd_ms") or {}).get("p_value"),
                    "ssh_auth_exec_p50_ms": sa.get("p50_ms"),
                }
                writer.writerow(row)
        return json_path, csv_path


def pytest_addoption(parser: pytest.Parser) -> None:
    group = parser.getgroup("heillmpot-eval", "Differential SSH honeypot evaluation options")
    group.addoption("--targets", action="store", default="", help="YAML inventory file for multi-target lab mode.")
    group.addoption("--host", action="store", default="", help="Single-target SSH host.")
    group.addoption("--port", action="store", type=int, default=2222, help="Single-target SSH port.")
    group.addoption("--user", action="store", default="", help="Single-target SSH username.")
    group.addoption("--password", action="store", default="", help="Single-target SSH password.")
    group.addoption("--private-key", action="store", default="", help="Single-target SSH private key path.")
    group.addoption("--bundle", action="store", default="", help="Optional compiled bundle dir for auto-loading creds/honeyfiles.")
    group.addoption("--target-name", action="store", default="heillmpot", help="Label for single-target mode.")
    group.addoption("--expected-os", action="store", default="Ubuntu", help="Expected OS substring in SSH banner.")
    group.addoption("--out-dir", action="store", default="eval/results", help="Output directory for JSON/CSV reports.")
    group.addoption("--lab-network", action="store_true", default=False, help="Enable optional lab-network nmap scans.")
    group.addoption("--timing-samples", action="store", type=int, default=25, help="Sample count for latency benchmarks.")


def _load_store(config: pytest.Config) -> EvalStore:
    existing = getattr(config, "_eval_store", None)
    if existing is not None:
        return existing

    targets_yaml = str(config.getoption("--targets") or "").strip()
    host = str(config.getoption("--host") or "").strip()
    bundle = str(config.getoption("--bundle") or "").strip()

    targets: list[TargetConfig] = []
    baseline_name: str | None = None
    if targets_yaml:
        targets, baseline_name = load_targets_yaml(targets_yaml)
    elif host:
        targets = [
            load_single_target(
                name=str(config.getoption("--target-name") or "heillmpot"),
                host=host,
                port=int(config.getoption("--port")),
                username=str(config.getoption("--user") or ""),
                password=str(config.getoption("--password") or ""),
                private_key_path=str(config.getoption("--private-key") or ""),
                expected_os=str(config.getoption("--expected-os") or "Ubuntu"),
                bundle_dir=bundle or None,
            )
        ]

    # Put baseline target first so differential checks can compare immediately.
    targets.sort(key=lambda t: (0 if t.is_baseline else 1, t.name))

    store = EvalStore(
        targets=targets,
        baseline_name=baseline_name,
        out_dir=Path(str(config.getoption("--out-dir") or "eval/results")),
        lab_network=bool(config.getoption("--lab-network")),
        timing_samples=max(3, int(config.getoption("--timing-samples"))),
    )
    config._eval_store = store  # type: ignore[attr-defined]
    return store


def pytest_configure(config: pytest.Config) -> None:
    _load_store(config)


def pytest_generate_tests(metafunc: pytest.Metafunc) -> None:
    if "target" in metafunc.fixturenames:
        store = _load_store(metafunc.config)
        if not store.targets:
            metafunc.parametrize(
                "target",
                [
                    pytest.param(
                        None,
                        marks=pytest.mark.skip(reason="No target configured (pass --targets or --host)."),
                    )
                ],
                ids=["no-target"],
            )
        else:
            metafunc.parametrize("target", store.targets, ids=[t.name for t in store.targets])


@pytest.fixture(scope="session")
def eval_store(request: pytest.FixtureRequest) -> EvalStore:
    return _load_store(request.config)


def pytest_sessionfinish(session: pytest.Session, exitstatus: int) -> None:
    if getattr(session.config.option, "collectonly", False):
        return
    store = getattr(session.config, "_eval_store", None)
    if store is None or not store.targets:
        return
    json_path, csv_path = store.export()
    print(f"\n[eval] Exported JSON report: {json_path}")
    print(f"[eval] Exported CSV summary: {csv_path}")
