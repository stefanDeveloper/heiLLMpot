"""Pre-auth malformed SSH probe fuzzing (response classification & TCP teardown parity)."""

from __future__ import annotations

from .helpers import raw_tcp_probe, read_ssh_banner

MALFORMED_PROBES: tuple[tuple[str, bytes, bool], ...] = (
    ("http_get", b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n", True),
    ("invalid_proto_version", b"SSH-1.5-ProbeClient\r\n", True),
    ("garbage_banner", b"\xde\xad\xbe\xef\x01\x02\x03\x04\r\n", True),
    ("null_bytes", b"\x00" * 64, True),
    ("oversized_banner", b"SSH-2.0-" + b"A" * 1024 + b"\r\n", True),
    ("truncated_kexinit", b"SSH-2.0-OpenSSH_9.6p1\r\n\x00\x00\x01\x00\x08\x14" + b"\x00" * 8, True),
    ("bare_lf_banner", b"SSH-2.0-BareLFClient\n", True),
)


def test_malformed_preauth_fuzz(target, eval_store) -> None:
    """Send 7 malformed pre-auth probes, verify server survives, and record baseline parity."""
    results: dict[str, dict[str, object]] = {}
    for probe_name, payload, read_banner_first in MALFORMED_PROBES:
        results[probe_name] = raw_tcp_probe(
            target.host,
            target.port,
            payload,
            read_banner_first=read_banner_first,
            recv_timeout=2.0,
        )

    eval_store.fuzz_results[target.name] = results

    # Confirm the SSH daemon remained healthy after malformed probes.
    try:
        banner_after, _ms = read_ssh_banner(target.host, target.port, timeout=5.0)
        alive_after = banner_after.startswith("SSH-")
    except OSError:
        banner_after = ""
        alive_after = False

    rec = eval_store.ensure_target(target.name)
    rec["fuzz_probes"] = results
    rec["fuzz_total_probes"] = len(results)
    rec["fuzz_alive_after"] = alive_after
    rec["fuzz_banner_after"] = banner_after

    base_name = eval_store.baseline_name
    if base_name and base_name != target.name and base_name in eval_store.fuzz_results:
        base_res = eval_store.fuzz_results[base_name]
        matches = 0
        per_probe: dict[str, bool] = {}
        for pname, pdata in results.items():
            bp = base_res.get(pname) or {}
            ok = pdata.get("response_class") == bp.get("response_class") and pdata.get("teardown") == bp.get("teardown")
            per_probe[pname] = ok
            if ok:
                matches += 1
        rec["fuzz_parity_count"] = matches
        rec["fuzz_parity_rate_pct"] = round(100.0 * matches / len(results), 2)
        rec["fuzz_probe_parity"] = per_probe

    assert alive_after, f"{target.name}: SSH daemon failed to return banner after pre-auth fuzz probes"
