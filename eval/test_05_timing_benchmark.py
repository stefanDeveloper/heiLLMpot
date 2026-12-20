"""Repeated TCP/banner and SSH command latency benchmarks with Mann-Whitney U comparison."""

from __future__ import annotations

import time

from .helpers import (
    mann_whitney_compare,
    open_paramiko_client,
    read_ssh_banner,
    ssh_exec,
    summarize_latencies,
)


def test_latency_benchmark(target, eval_store) -> None:
    """Measure TCP+banner, warm SSH command exec, and fresh SSH auth+exec latencies."""
    n_samples = max(3, int(eval_store.timing_samples))
    n_auth_samples = min(10, n_samples)

    # 1. Warmup + repeated TCP connect + SSH banner latency
    for _ in range(2):
        read_ssh_banner(target.host, target.port, timeout=8.0)

    tcp_banner_ms: list[float] = []
    for _ in range(n_samples):
        _banner, ms = read_ssh_banner(target.host, target.port, timeout=8.0)
        tcp_banner_ms.append(round(ms, 3))

    # 2. Warmup + repeated SSH exec latency on an established Paramiko session
    ssh_cmd_ms: list[float] = []
    client = open_paramiko_client(target)
    try:
        for _ in range(2):
            ssh_exec(client, "true", timeout=10.0)
        for _ in range(n_samples):
            t0 = time.perf_counter()
            rc, _out, _err = ssh_exec(client, "echo ok", timeout=10.0)
            elapsed = (time.perf_counter() - t0) * 1000.0
            assert rc == 0, f"{target.name}: timed command failed with rc={rc}"
            ssh_cmd_ms.append(round(elapsed, 3))
    finally:
        client.close()

    # 3. Repeated full fresh auth + exec RTT
    ssh_auth_exec_ms: list[float] = []
    for _ in range(n_auth_samples):
        t0 = time.perf_counter()
        c = open_paramiko_client(target)
        try:
            rc, _out, _err = ssh_exec(c, "true", timeout=10.0)
            elapsed = (time.perf_counter() - t0) * 1000.0
            assert rc == 0, f"{target.name}: auth+exec probe failed with rc={rc}"
            ssh_auth_exec_ms.append(round(elapsed, 3))
        finally:
            c.close()

    eval_store.timing_raw[target.name] = {
        "tcp_banner_ms": tcp_banner_ms,
        "ssh_cmd_ms": ssh_cmd_ms,
        "ssh_auth_exec_ms": ssh_auth_exec_ms,
    }

    rec = eval_store.ensure_target(target.name)
    rec["tcp_banner_stats"] = summarize_latencies(tcp_banner_ms)
    rec["ssh_cmd_stats"] = summarize_latencies(ssh_cmd_ms)
    rec["ssh_auth_exec_stats"] = summarize_latencies(ssh_auth_exec_ms)

    base_name = eval_store.baseline_name
    if base_name and base_name != target.name and base_name in eval_store.timing_raw:
        base_t = eval_store.timing_raw[base_name]
        rec["mann_whitney_vs_baseline"] = {
            "tcp_banner_ms": mann_whitney_compare(tcp_banner_ms, base_t.get("tcp_banner_ms", [])),
            "ssh_cmd_ms": mann_whitney_compare(ssh_cmd_ms, base_t.get("ssh_cmd_ms", [])),
        }

    assert len(tcp_banner_ms) == n_samples
    assert len(ssh_cmd_ms) == n_samples
