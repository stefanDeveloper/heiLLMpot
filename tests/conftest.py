"""Pytest configuration, target parametrization, metric collection, and JSON/CSV export for Tier 1."""

from __future__ import annotations

import csv
import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import pytest

TESTS_DIR = Path(__file__).resolve().parent
if str(TESTS_DIR) not in sys.path:
    sys.path.insert(0, str(TESTS_DIR))

from helpers import (  # noqa: E402
    TargetConfig,
    compute_hassh_server,
    load_single_target,
    load_targets_yaml,
    run_ssh_audit,
)

GROUP_1B_TCS = ("TC-1.6", "TC-1.7", "TC-1.8", "TC-1.9", "TC-1.10", "TC-1.11")


class Tier1Store:
    """Collects per-target Tier 1 (`TC-1.1`..`TC-1.14`) results and KPIs."""

    def __init__(
        self,
        targets: list[TargetConfig],
        baseline_name: str | None,
        out_dir: Path,
        lab_network: bool,
    ) -> None:
        self.targets = targets
        self.baseline_name = baseline_name
        self.out_dir = out_dir
        self.lab_network = lab_network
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
        self.cases: dict[tuple[str, str], dict[str, Any]] = {}

    def ensure_target(self, target_name: str) -> dict[str, Any]:
        return self.metrics.setdefault(target_name, {"name": target_name})

    def get_protocol_profile(self, target: TargetConfig) -> dict[str, Any]:
        """Cache `ssh-audit` + raw `hasshServer` capture once per target across TC-1.1..TC-1.4."""
        cached = self.protocol_profiles.get(target.name)
        if cached is not None:
            return cached
        audit = run_ssh_audit(target.host, target.port)
        hassh = compute_hassh_server(target.host, target.port)
        profile = {
            "banner_raw": hassh["banner_raw"] or audit["banner_raw"],
            "hassh_server": hassh["hassh_server"],
            "hassh_raw": hassh["hassh_raw"],
            "kex": audit["kex"] or hassh["kex"],
            "key": audit["key"] or hassh["host_key"],
            "enc": audit["enc"] or hassh["enc_s2c"],
            "mac": audit["mac"] or hassh["mac_s2c"],
            "compression": audit["compression"] or hassh["comp_s2c"],
            "fingerprints": audit["fingerprints"],
            "cves": audit["cves"],
            "ssh_audit_rc": audit["return_code"],
        }
        self.protocol_profiles[target.name] = profile
        rec = self.ensure_target(target.name)
        rec["banner_raw"] = profile["banner_raw"]
        rec["hassh_server"] = profile["hassh_server"]
        rec["hassh_raw"] = profile["hassh_raw"]
        rec["kex_count"] = len(profile["kex"])
        rec["key_count"] = len(profile["key"])
        rec["enc_count"] = len(profile["enc"])
        rec["mac_count"] = len(profile["mac"])
        rec["compression_count"] = len(profile["compression"])
        rec["ssh_audit_cves"] = len(profile["cves"])
        rec["ssh_audit_rc"] = profile["ssh_audit_rc"]
        return profile

    def record_case(
        self,
        target_name: str,
        tc_id: str,
        group: str,
        title: str,
        passed: bool,
        metric: Any,
        detail: str,
    ) -> None:
        self.cases[(target_name, tc_id)] = {
            "target": target_name,
            "tc_id": tc_id,
            "group": group,
            "title": title,
            "status": "PASS" if passed else "FAIL",
            "metric": metric,
            "detail": detail,
        }

    def finalize(self) -> dict[str, Any]:
        """Compute `D_proto`, `R_det (%)`, and `L_stealth` KPIs per target."""
        base_name = self.baseline_name if (self.baseline_name in self.metrics) else None
        for t in self.targets:
            rec = self.ensure_target(t.name)

            # Group 1A KPI: Protocol/Banner Diff Count (D_proto)
            if base_name and t.name != base_name:
                d_proto = 0
                if rec.get("banner_match_baseline") is False:
                    d_proto += 1
                d_proto += int(rec.get("algo_diff_count") or 0)
                if rec.get("hassh_match_baseline") is False:
                    d_proto += 1
                fuzz_total = int(rec.get("fuzz_total_probes") or 0)
                fuzz_match = rec.get("fuzz_parity_count")
                if fuzz_match is not None:
                    d_proto += max(0, fuzz_total - int(fuzz_match))
            elif base_name and t.name == base_name:
                d_proto = 0
            else:
                # Single-target mode: count detected protocol/banner/fuzz anomalies.
                d_proto = 0
                if rec.get("banner_valid") is False:
                    d_proto += 1
                d_proto += len(rec.get("banner_emulator_hits") or [])
                if rec.get("hassh_valid") is False:
                    d_proto += 1
                if rec.get("fuzz_alive_after") is False:
                    d_proto += 1
            rec["D_proto"] = d_proto

            # Group 1B KPI: Automated Detector Flag Rate % (R_det)
            det_total = 0
            det_flagged = 0
            for tc_id in GROUP_1B_TCS:
                entry = self.cases.get((t.name, tc_id))
                if entry is not None:
                    det_total += 1
                    if entry["status"] != "PASS":
                        det_flagged += 1
            rec["detectors_total"] = det_total
            rec["detectors_flagged"] = det_flagged
            rec["R_det_pct"] = round(100.0 * det_flagged / det_total, 2) if det_total else None

            # Group 1C KPI: Stealth-Leak Count (L_stealth)
            artifact_leaks = int(rec.get("artifact_leak_count") or 0)
            audit_perm_leaks = 0 if rec.get("audit_rules_blocked", True) else 1
            ubuntu_leak = 0 if rec.get("ubuntu_removed", True) else 1
            critical_traces = int(rec.get("critical_cleanup_traces") or 0)
            rec["L_stealth"] = artifact_leaks + audit_perm_leaks + ubuntu_leak + critical_traces

        ordered_cases = sorted(
            self.cases.values(),
            key=lambda c: (c["target"], int(c["tc_id"].split(".")[1])),
        )
        return {
            "generated_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "started_utc": self.started_utc,
            "mode": "multi-target" if len(self.targets) > 1 else "single-target",
            "baseline": base_name,
            "lab_network": self.lab_network,
            "targets": self.metrics,
            "cases": ordered_cases,
        }

    def export(self) -> tuple[Path, Path, Path]:
        report = self.finalize()
        self.out_dir.mkdir(parents=True, exist_ok=True)
        json_path = self.out_dir / "tier1_report.json"
        summary_csv = self.out_dir / "tier1_summary.csv"
        cases_csv = self.out_dir / "tier1_cases.csv"

        json_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

        sum_cols = [
            "name",
            "category",
            "role",
            "host",
            "port",
            "banner_raw",
            "hassh_server",
            "D_proto",
            "algo_diff_count",
            "hassh_match_baseline",
            "fuzz_parity_rate_pct",
            "R_det_pct",
            "detectors_flagged",
            "detectors_total",
            "signature_match_count",
            "whoami_median_ms",
            "nproc",
            "cpuinfo_cores",
            "L_stealth",
            "artifact_leak_count",
            "audit_rules_blocked",
            "ubuntu_removed",
            "critical_cleanup_traces",
            "residual_cloud_sem",
            "file_count",
            "unique_mtime_dates",
            "backdated_file_ratio_pct",
            "bash_history_lines",
            "has_rotated_logs",
            "git_repos_found",
        ]
        with open(summary_csv, "w", encoding="utf-8", newline="") as fh:
            writer = csv.DictWriter(fh, fieldnames=sum_cols)
            writer.writeheader()
            for t in self.targets:
                m = report["targets"].get(t.name, {})
                writer.writerow({col: m.get(col) for col in sum_cols})

        case_cols = ["target", "tc_id", "group", "title", "status", "metric", "detail"]
        with open(cases_csv, "w", encoding="utf-8", newline="") as fh:
            writer = csv.DictWriter(fh, fieldnames=case_cols)
            writer.writeheader()
            for row in report["cases"]:
                writer.writerow({col: row.get(col) for col in case_cols})

        return json_path, summary_csv, cases_csv


def pytest_addoption(parser: pytest.Parser) -> None:
    group = parser.getgroup("heillmpot-tier1", "Tier 1 differential SSH fingerprinting options")
    group.addoption("--targets", action="store", default="", help="YAML inventory file for multi-target lab mode.")
    group.addoption("--host", action="store", default="", help="Single-target SSH host.")
    group.addoption("--port", action="store", type=int, default=2222, help="Single-target SSH port.")
    group.addoption("--user", action="store", default="", help="Single-target SSH username.")
    group.addoption("--password", action="store", default="", help="Single-target SSH password.")
    group.addoption("--private-key", action="store", default="", help="Single-target SSH private key path.")
    group.addoption("--bundle", action="store", default="", help="Optional compiled bundle dir for auto-loading creds/honeyfiles.")
    group.addoption("--target-name", action="store", default="heillmpot", help="Label for single-target mode.")
    group.addoption("--expected-os", action="store", default="Ubuntu", help="Expected OS substring in SSH banner.")
    group.addoption("--out-dir", action="store", default="tests/results", help="Output directory for JSON/CSV reports.")
    group.addoption("--lab-network", action="store_true", default=False, help="Enable optional lab-network nmap scans.")


def _load_store(config: pytest.Config) -> Tier1Store:
    existing = getattr(config, "_tier1_store", None)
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

    targets.sort(key=lambda t: (0 if t.is_baseline else 1, t.name))
    store = Tier1Store(
        targets=targets,
        baseline_name=baseline_name,
        out_dir=Path(str(config.getoption("--out-dir") or "tests/results")),
        lab_network=bool(config.getoption("--lab-network")),
    )
    config._tier1_store = store  # type: ignore[attr-defined]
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
def tier1_store(request: pytest.FixtureRequest) -> Tier1Store:
    return _load_store(request.config)


def pytest_sessionfinish(session: pytest.Session, exitstatus: int) -> None:
    if getattr(session.config.option, "collectonly", False):
        return
    store = getattr(session.config, "_tier1_store", None)
    if store is None or not store.targets:
        return
    json_path, summary_csv, cases_csv = store.export()
    print(f"\n[tier1] JSON report : {json_path}")
    print(f"[tier1] Summary CSV : {summary_csv}")
    print(f"[tier1] Cases CSV   : {cases_csv}")
