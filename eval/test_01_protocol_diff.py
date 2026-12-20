"""Protocol-level differential fingerprinting (`ssh-audit`, `hasshServer`, optional `nmap`)."""

from __future__ import annotations

from .helpers import (
    EMULATOR_BANNER_TOKENS,
    compute_hassh_server,
    diff_protocol_profiles,
    optional_nmap_ssh_scan,
    run_ssh_audit,
)


def test_protocol_fingerprint_and_diff(target, eval_store) -> None:
    """Capture SSH banner, algorithm lists, and `hasshServer`; compare against baseline."""
    audit = run_ssh_audit(target.host, target.port)
    hassh = compute_hassh_server(target.host, target.port)
    nmap_res = optional_nmap_ssh_scan(target.host, target.port, enabled=eval_store.lab_network)

    profile = {
        "banner_raw": hassh["banner_raw"] or audit["banner_raw"],
        "hassh_server": hassh["hassh_server"],
        "hassh_raw": hassh["hassh_raw"],
        "kex": audit["kex"] or hassh["kex"],
        "key": audit["key"] or hassh["host_key"],
        "enc": audit["enc"] or hassh["enc_s2c"],
        "mac": audit["mac"] or hassh["mac_s2c"],
        "compression": audit["compression"] or hassh["comp_s2c"],
    }
    eval_store.protocol_profiles[target.name] = profile

    # Record metrics BEFORE asserting so comparative lab reports stay complete.
    rec = eval_store.ensure_target(target.name)
    rec["banner_raw"] = profile["banner_raw"]
    rec["hassh_server"] = profile["hassh_server"]
    rec["hassh_raw"] = profile["hassh_raw"]
    rec["kex_count"] = len(profile["kex"])
    rec["key_count"] = len(profile["key"])
    rec["enc_count"] = len(profile["enc"])
    rec["mac_count"] = len(profile["mac"])
    rec["compression_count"] = len(profile["compression"])
    rec["ssh_audit_cves"] = len(audit["cves"])
    rec["ssh_audit_fingerprints"] = audit["fingerprints"]
    rec["ssh_audit_rc"] = audit["return_code"]
    rec["nmap_ssh2"] = nmap_res

    banner_low = profile["banner_raw"].lower()
    emulator_hits = [tok for tok in EMULATOR_BANNER_TOKENS if tok in banner_low]
    rec["banner_emulator_hits"] = emulator_hits

    base_name = eval_store.baseline_name
    if base_name and base_name != target.name and base_name in eval_store.protocol_profiles:
        diff = diff_protocol_profiles(profile, eval_store.protocol_profiles[base_name])
        rec["protocol_diff"] = diff
        rec["algo_diff_count"] = diff["algo_diff_count"]
        rec["banner_match_baseline"] = diff["banner_match"]
        rec["hassh_match_baseline"] = diff["hassh_match"]

    assert profile["banner_raw"].startswith("SSH-2.0-OpenSSH_"), (
        f"{target.name}: unexpected SSH banner {profile['banner_raw']!r}"
    )
    assert not emulator_hits, f"{target.name}: emulator token(s) in banner: {emulator_hits}"
    assert profile["hassh_server"], f"{target.name}: failed to compute hasshServer"
