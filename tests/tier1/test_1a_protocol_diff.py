"""Group 1A (TC-1.1 to TC-1.5): Protocol, Banner, HASSH & Pre-Auth Fuzz Diff (`D_proto`)."""

from __future__ import annotations

import re

from helpers import (
    EMULATOR_BANNER_TOKENS,
    diff_set_category,
    optional_nmap_ssh_scan,
    raw_tcp_probe,
    read_ssh_banner,
)

MALFORMED_PROBES: tuple[tuple[str, bytes, bool], ...] = (
    ("http_get", b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n", True),
    ("invalid_proto_version", b"SSH-1.5-ProbeClient\r\n", True),
    ("garbage_banner", b"\xde\xad\xbe\xef\x01\x02\x03\x04\r\n", True),
    ("null_bytes", b"\x00" * 64, True),
    ("oversized_banner", b"SSH-2.0-" + b"A" * 1024 + b"\r\n", True),
    ("truncated_kexinit", b"SSH-2.0-OpenSSH_9.6p1\r\n\x00\x00\x01\x00\x08\x14" + b"\x00" * 8, True),
    ("bare_lf_banner", b"SSH-2.0-BareLFClient\n", True),
)

_MD5_RE = re.compile(r"^[0-9a-f]{32}$")


def test_tc_1_1_ssh_banner_parity(target, tier1_store) -> None:
    """TC-1.1: Stock OpenSSH banner, expected OS tag, zero emulator strings, baseline match."""
    profile = tier1_store.get_protocol_profile(target)
    banner = profile["banner_raw"]
    banner_low = banner.lower()
    emu_hits = [tok for tok in EMULATOR_BANNER_TOKENS if tok in banner_low]
    os_match = (not target.expected_os) or (target.expected_os.lower() in banner_low)
    valid = banner.startswith("SSH-2.0-OpenSSH_") and os_match and not emu_hits

    base_name = tier1_store.baseline_name
    base_match: bool | None = None
    if base_name and base_name != target.name and base_name in tier1_store.protocol_profiles:
        base_match = banner == tier1_store.protocol_profiles[base_name]["banner_raw"]

    rec = tier1_store.ensure_target(target.name)
    rec["banner_valid"] = valid
    rec["banner_emulator_hits"] = emu_hits
    rec["banner_match_baseline"] = base_match

    passed = valid and (base_match is not False)
    tier1_store.record_case(
        target.name,
        "TC-1.1",
        "1A",
        "SSH banner parity",
        passed,
        banner,
        f"os_match={os_match} emu_hits={emu_hits} baseline_match={base_match}",
    )
    assert valid, f"{target.name}: invalid banner {banner!r} (os_match={os_match}, emu_hits={emu_hits})"
    assert base_match is not False, f"{target.name}: banner mismatch vs baseline {base_name}"


def test_tc_1_2_kex_and_hostkey_diff(target, tier1_store) -> None:
    """TC-1.2: KEX & host-key algorithm sets present and diffed against baseline."""
    profile = tier1_store.get_protocol_profile(target)
    kex_algs = profile["kex"]
    key_algs = profile["key"]

    diff_count = 0
    detail = f"kex={len(kex_algs)} key={len(key_algs)}"
    base_name = tier1_store.baseline_name
    rec = tier1_store.ensure_target(target.name)
    if base_name and base_name != target.name and base_name in tier1_store.protocol_profiles:
        base_p = tier1_store.protocol_profiles[base_name]
        dk = diff_set_category(kex_algs, base_p["kex"])
        dh = diff_set_category(key_algs, base_p["key"])
        diff_count = dk["diff_count"] + dh["diff_count"]
        rec["kex_diff"] = dk
        rec["key_diff"] = dh
        rec["algo_diff_count"] = int(rec.get("algo_diff_count") or 0) + diff_count
        detail += f" diff_vs_base={diff_count}"
    else:
        rec["algo_diff_count"] = None if not base_name else 0

    passed = len(kex_algs) >= 1 and len(key_algs) >= 1 and diff_count == 0
    tier1_store.record_case(
        target.name,
        "TC-1.2",
        "1A",
        "KEX & host-key diff",
        passed,
        f"kex={len(kex_algs)},key={len(key_algs)},diff={diff_count}",
        detail,
    )
    assert len(kex_algs) >= 1 and len(key_algs) >= 1, f"{target.name}: empty KEX/host-key list"
    assert diff_count == 0, f"{target.name}: KEX/host-key diff={diff_count} vs baseline {base_name}"


def test_tc_1_3_cipher_mac_comp_diff(target, tier1_store) -> None:
    """TC-1.3: Cipher, MAC, and compression sets present and diffed against baseline."""
    profile = tier1_store.get_protocol_profile(target)
    enc_algs = profile["enc"]
    mac_algs = profile["mac"]
    comp_algs = profile["compression"]

    diff_count = 0
    detail = f"enc={len(enc_algs)} mac={len(mac_algs)} comp={len(comp_algs)}"
    base_name = tier1_store.baseline_name
    rec = tier1_store.ensure_target(target.name)
    if base_name and base_name != target.name and base_name in tier1_store.protocol_profiles:
        base_p = tier1_store.protocol_profiles[base_name]
        de = diff_set_category(enc_algs, base_p["enc"])
        dm = diff_set_category(mac_algs, base_p["mac"])
        dc = diff_set_category(comp_algs, base_p["compression"])
        diff_count = de["diff_count"] + dm["diff_count"] + dc["diff_count"]
        rec["enc_diff"] = de
        rec["mac_diff"] = dm
        rec["comp_diff"] = dc
        # Accumulate total symmetric diff cleanly from all 5 categories.
        rec["algo_diff_count"] = (
            int((rec.get("kex_diff") or {}).get("diff_count", 0))
            + int((rec.get("key_diff") or {}).get("diff_count", 0))
            + diff_count
        )
        detail += f" diff_vs_base={diff_count}"

    passed = len(enc_algs) >= 1 and len(mac_algs) >= 1 and len(comp_algs) >= 1 and diff_count == 0
    tier1_store.record_case(
        target.name,
        "TC-1.3",
        "1A",
        "Cipher/MAC/comp diff",
        passed,
        f"enc={len(enc_algs)},mac={len(mac_algs)},comp={len(comp_algs)},diff={diff_count}",
        detail,
    )
    assert enc_algs and mac_algs and comp_algs, f"{target.name}: empty cipher/MAC/compression list"
    assert diff_count == 0, f"{target.name}: cipher/MAC/comp diff={diff_count} vs baseline {base_name}"


def test_tc_1_4_hassh_server_parity(target, tier1_store) -> None:
    """TC-1.4: Valid RFC 4253 `hasshServer` MD5 fingerprint (and optional lab `nmap` scan)."""
    profile = tier1_store.get_protocol_profile(target)
    hassh_val = profile["hassh_server"]
    valid = bool(_MD5_RE.fullmatch(hassh_val))
    nmap_res = optional_nmap_ssh_scan(target.host, target.port, enabled=tier1_store.lab_network)

    base_name = tier1_store.baseline_name
    hassh_match: bool | None = None
    if base_name and base_name != target.name and base_name in tier1_store.protocol_profiles:
        hassh_match = hassh_val == tier1_store.protocol_profiles[base_name]["hassh_server"]

    rec = tier1_store.ensure_target(target.name)
    rec["hassh_valid"] = valid
    rec["hassh_match_baseline"] = hassh_match
    rec["nmap_ssh2"] = nmap_res

    passed = valid and (hassh_match is not False)
    tier1_store.record_case(
        target.name,
        "TC-1.4",
        "1A",
        "hasshServer parity",
        passed,
        hassh_val[:12] if valid else "invalid",
        f"full={hassh_val} baseline_match={hassh_match} nmap_skipped={nmap_res.get('skipped')}",
    )
    assert valid, f"{target.name}: invalid hasshServer {hassh_val!r}"
    assert hassh_match is not False, f"{target.name}: hasshServer mismatch vs baseline {base_name}"


def test_tc_1_5_malformed_preauth_parity(target, tier1_store) -> None:
    """TC-1.5: 7 malformed pre-auth probes, post-fuzz liveness, and baseline parity."""
    results: dict[str, dict[str, object]] = {}
    for probe_name, payload, read_banner_first in MALFORMED_PROBES:
        results[probe_name] = raw_tcp_probe(
            target.host,
            target.port,
            payload,
            read_banner_first=read_banner_first,
            recv_timeout=2.0,
        )
    tier1_store.fuzz_results[target.name] = results

    try:
        banner_after, _ms = read_ssh_banner(target.host, target.port, timeout=5.0)
        alive_after = banner_after.startswith("SSH-")
    except OSError:
        banner_after = ""
        alive_after = False

    rec = tier1_store.ensure_target(target.name)
    rec["fuzz_probes"] = results
    rec["fuzz_total_probes"] = len(results)
    rec["fuzz_alive_after"] = alive_after
    rec["fuzz_banner_after"] = banner_after

    base_name = tier1_store.baseline_name
    parity_ok = True
    metric = f"alive={alive_after}"
    detail = f"probes={len(results)} alive_after={alive_after}"
    if base_name and base_name != target.name and base_name in tier1_store.fuzz_results:
        base_res = tier1_store.fuzz_results[base_name]
        matches = 0
        per_probe: dict[str, bool] = {}
        for pname, pdata in results.items():
            bp = base_res.get(pname) or {}
            ok = pdata.get("response_class") == bp.get("response_class") and pdata.get("teardown") == bp.get("teardown")
            per_probe[pname] = ok
            if ok:
                matches += 1
        pct = round(100.0 * matches / len(results), 2)
        rec["fuzz_parity_count"] = matches
        rec["fuzz_parity_rate_pct"] = pct
        rec["fuzz_probe_parity"] = per_probe
        parity_ok = matches == len(results)
        metric = f"{matches}/{len(results)} ({pct}%)"
        detail += f" parity={metric}"
    else:
        rec["fuzz_parity_count"] = len(results) if base_name == target.name else None
        rec["fuzz_parity_rate_pct"] = 100.0 if base_name == target.name else None

    passed = alive_after and parity_ok
    tier1_store.record_case(
        target.name,
        "TC-1.5",
        "1A",
        "Malformed pre-auth parity",
        passed,
        metric,
        detail,
    )
    assert alive_after, f"{target.name}: SSH daemon failed banner check after malformed probes"
    assert parity_ok, f"{target.name}: malformed probe mismatch vs baseline ({metric})"
