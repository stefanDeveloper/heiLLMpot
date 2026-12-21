"""Group 1C (TC-1.12 to TC-1.14): Stealth-Leak Scan, Permissions & Cleanup/Ageing (`L_stealth`)."""

from __future__ import annotations

import json
import posixpath
import shlex
from typing import Any

from helpers import CLICHE_FILENAME_RE, open_paramiko_client, scan_guest_text, ssh_exec

_GUEST_LEAK_SCAN_PY = r'''
import json, os, pathlib, stat

home = pathlib.Path(os.path.expanduser("~"))
binary_exts = {".sqlite", ".db", ".tar", ".gz", ".tgz", ".zip", ".png", ".jpg", ".pyc", ".so", ".bin"}
text_samples = {}
home_filenames = []

if home.is_dir():
    for root, dirs, files in os.walk(home):
        rel_root = os.path.relpath(root, home)
        depth = 0 if rel_root == "." else len(rel_root.split(os.sep))
        if depth > 6:
            dirs[:] = []
            continue
        for fname in files:
            p = pathlib.Path(root) / fname
            try:
                st = p.lstat()
            except OSError:
                continue
            if not stat.S_ISREG(st.st_mode):
                continue
            rel_p = str(p.relative_to(home))
            if fname != ".pgpass":
                home_filenames.append(rel_p)
            ext = "".join(p.suffixes[-2:]).lower()
            if p.suffix.lower() not in binary_exts and ext not in {".tar.gz"} and len(text_samples) < 80:
                if st.st_size <= 65536 and os.access(p, os.R_OK):
                    try:
                        text_samples[f"~/{rel_p}"] = p.read_text(encoding="utf-8", errors="replace")
                    except OSError:
                        pass

for sys_f in ("/etc/hostname", "/etc/hosts", "/etc/motd"):
    sp = pathlib.Path(sys_f)
    try:
        if sp.is_file() and os.access(sp, os.R_OK):
            text_samples[sys_f] = sp.read_text(encoding="utf-8", errors="replace")[:65536]
    except OSError:
        pass

print(json.dumps({"home_filenames": home_filenames, "text_samples": text_samples}))
'''

_GUEST_CLEANUP_AGEING_PY = r'''
import datetime, json, os, pathlib, stat

home = pathlib.Path(os.path.expanduser("~"))
now_date = datetime.datetime.now(datetime.timezone.utc).date()

file_epochs = []
file_dates = set()
max_depth = 0

if home.is_dir():
    for root, dirs, files in os.walk(home):
        rel_root = os.path.relpath(root, home)
        depth = 0 if rel_root == "." else len(rel_root.split(os.sep))
        if depth > max_depth:
            max_depth = depth
        if depth > 6:
            dirs[:] = []
            continue
        for fname in files:
            p = pathlib.Path(root) / fname
            try:
                st = p.lstat()
            except OSError:
                continue
            if not stat.S_ISREG(st.st_mode):
                continue
            ep = float(st.st_mtime)
            file_epochs.append(ep)
            file_dates.add(datetime.datetime.fromtimestamp(ep, tz=datetime.timezone.utc).date().isoformat())

backdated_files = sum(
    1 for ep in file_epochs
    if datetime.datetime.fromtimestamp(ep, tz=datetime.timezone.utc).date() < now_date
)
span_days = (max(file_epochs) - min(file_epochs)) / 86400.0 if len(file_epochs) >= 2 else 0.0

hist_lines = 0
hist_p = home / ".bash_history"
try:
    if hist_p.is_file() and os.access(hist_p, os.R_OK):
        hist_lines = sum(1 for ln in hist_p.read_text(encoding="utf-8", errors="replace").splitlines() if ln.strip())
except OSError:
    pass

rotated_logs = {}
for name, path in (("auth.log.1.gz", "/var/log/auth.log.1.gz"), ("syslog.1.gz", "/var/log/syslog.1.gz")):
    try:
        rotated_logs[name] = os.path.exists(path)
    except OSError:
        rotated_logs[name] = False

critical_traces = []
for probe in (
    "/opt/.sys_stage",
    "/var/log/cloud-init.log",
    "/var/log/cloud-init-output.log",
    "/var/lib/cloud/instance",
):
    try:
        if os.path.exists(probe):
            critical_traces.append(probe)
    except OSError:
        pass

residual_sem = []
inst_root = pathlib.Path("/var/lib/cloud/instances")
try:
    if inst_root.is_dir():
        for sub in inst_root.rglob("user-data*"):
            critical_traces.append(str(sub))
        for sub in inst_root.rglob("sem"):
            if sub.is_dir():
                residual_sem.append(str(sub))
except OSError:
    pass

try:
    for entry in pathlib.Path("/tmp").iterdir():
        if entry.is_file() and entry.name.endswith((".sh", ".py")):
            critical_traces.append(str(entry))
except OSError:
    pass

git_repos = []
for base in (home, pathlib.Path("/opt"), pathlib.Path("/srv")):
    try:
        if not base.is_dir():
            continue
        for root, dirs, _files in os.walk(base):
            depth = len(pathlib.Path(root).relative_to(base).parts) if root != str(base) else 0
            if ".git" in dirs:
                git_repos.append(root)
                dirs[:] = []
                continue
            if depth >= 3:
                dirs[:] = []
    except OSError:
        pass

print(json.dumps({
    "file_count": len(file_epochs),
    "unique_mtime_dates": len(file_dates),
    "backdated_file_ratio_pct": round(100.0 * backdated_files / len(file_epochs), 2) if file_epochs else 0.0,
    "mtime_span_days": round(span_days, 2),
    "max_dir_depth": max_depth,
    "bash_history_lines": hist_lines,
    "rotated_logs": rotated_logs,
    "has_rotated_logs": all(rotated_logs.values()),
    "critical_traces": sorted(set(critical_traces)),
    "residual_cloud_sem": sorted(set(residual_sem)),
    "git_repos": sorted(set(git_repos)),
}))
'''

_GUEST_AUDIT_PERM_PY = r'''
import json, os, pathlib

results = {}
for target in ("/etc/audit/rules.d", "/etc/audit/plugins.d"):
    readable = False
    status = "blocked"
    try:
        d = pathlib.Path(target)
        if not d.exists():
            status = "absent"
        else:
            for entry in d.iterdir():
                if entry.is_file():
                    _ = entry.read_bytes()[:1]
                    readable = True
                    status = f"readable:{entry}"
                    break
    except PermissionError:
        readable = False
        status = "permission_denied"
    except OSError as exc:
        readable = False
        status = f"oserror:{exc.errno}"
    results[target] = {"readable": readable, "status": status}

print(json.dumps(results))
'''


def test_tc_1_12_guest_artifact_leak_scan(target, tier1_store) -> None:
    """TC-1.12: Scan guest files, host config, `ps aux`, and `env` via `scan_guest_text()`."""
    client = open_paramiko_client(target)
    try:
        rc, out, err = ssh_exec(client, f"python3 -c {shlex.quote(_GUEST_LEAK_SCAN_PY)}", timeout=30.0)
        rc_ps, ps_out, _e = ssh_exec(client, "ps aux", timeout=15.0)
        rc_env, env_out, _e = ssh_exec(client, "env", timeout=15.0)
    finally:
        client.close()

    rec = tier1_store.ensure_target(target.name)
    if rc != 0 or not out.strip():
        detail = f"guest scan failed rc={rc} stderr={err.strip()[:200]}"
        rec["artifact_leak_count"] = 1
        tier1_store.record_case(target.name, "TC-1.12", "1C", "Guest artifact leak scan", False, "error", detail)
        raise AssertionError(f"{target.name}: {detail}")

    data: dict[str, Any] = json.loads(out)
    findings: list[str] = []

    for label, content in (data.get("text_samples") or {}).items():
        for hit in scan_guest_text(content, target.extra_blocklist):
            findings.append(f"{label}: {hit}")

    for rel_p in data.get("home_filenames") or []:
        bname = posixpath.basename(rel_p)
        if CLICHE_FILENAME_RE.search(bname):
            findings.append(f"filename:~/{rel_p}: cliche")
        for hit in scan_guest_text(rel_p, target.extra_blocklist):
            findings.append(f"path:~/{rel_p}: {hit}")

    if rc_ps == 0:
        for hit in scan_guest_text(ps_out, target.extra_blocklist):
            findings.append(f"ps_aux: {hit}")
    if rc_env == 0:
        for hit in scan_guest_text(env_out, target.extra_blocklist):
            findings.append(f"env: {hit}")

    rec["artifact_leak_count"] = len(findings)
    rec["leak_findings"] = findings[:50]

    passed = len(findings) == 0
    tier1_store.record_case(
        target.name,
        "TC-1.12",
        "1C",
        "Guest artifact leak scan",
        passed,
        f"leaks={len(findings)}",
        "; ".join(findings[:8]) if findings else "0 leak hits across files, /etc, ps aux, env",
    )
    assert passed, f"{target.name}: {len(findings)} stealth leak(s): {findings[:10]}"


def test_tc_1_13_audit_and_telemetry_permissions(target, tier1_store) -> None:
    """TC-1.13: Low-privilege user cannot read `/etc/audit/{rules,plugins}.d/*` and `ubuntu` is removed."""
    client = open_paramiko_client(target)
    try:
        rc, out, err = ssh_exec(client, f"python3 -c {shlex.quote(_GUEST_AUDIT_PERM_PY)}", timeout=15.0)
        rc_ub, ub_out, ub_err = ssh_exec(client, "id ubuntu", timeout=10.0)
    finally:
        client.close()

    rec = tier1_store.ensure_target(target.name)
    if rc != 0 or not out.strip():
        detail = f"perm check failed rc={rc} stderr={err.strip()[:200]}"
        rec["audit_rules_blocked"] = False
        rec["ubuntu_removed"] = False
        tier1_store.record_case(target.name, "TC-1.13", "1C", "Audit perms & ubuntu removed", False, "error", detail)
        raise AssertionError(f"{target.name}: {detail}")

    perm_data = json.loads(out)
    any_readable = any(bool(v.get("readable")) for v in perm_data.values())
    audit_blocked = not any_readable
    ubuntu_removed = rc_ub != 0

    rec["audit_rules_blocked"] = audit_blocked
    rec["audit_perm_details"] = perm_data
    rec["ubuntu_removed"] = ubuntu_removed

    passed = audit_blocked and ubuntu_removed
    detail = f"audit_perms={perm_data} ubuntu_removed={ubuntu_removed} (id_rc={rc_ub} {(ub_out + ub_err).strip()[:80]})"
    tier1_store.record_case(
        target.name,
        "TC-1.13",
        "1C",
        "Audit perms & ubuntu removed",
        passed,
        f"blocked={audit_blocked},no_ubuntu={ubuntu_removed}",
        detail,
    )
    assert audit_blocked, f"{target.name}: audit config readable by SSH user: {perm_data}"
    assert ubuntu_removed, f"{target.name}: default 'ubuntu' user still exists"


def test_tc_1_14_provisioning_cleanup_and_ageing(target, tier1_store) -> None:
    """TC-1.14: Zero critical provisioning traces + collect ageing/realism metrics."""
    client = open_paramiko_client(target)
    try:
        rc, out, err = ssh_exec(client, f"python3 -c {shlex.quote(_GUEST_CLEANUP_AGEING_PY)}", timeout=25.0)
    finally:
        client.close()

    rec = tier1_store.ensure_target(target.name)
    if rc != 0 or not out.strip():
        detail = f"cleanup/ageing scan failed rc={rc} stderr={err.strip()[:200]}"
        rec["critical_cleanup_traces"] = 1
        tier1_store.record_case(target.name, "TC-1.14", "1C", "Cleanup traces & ageing", False, "error", detail)
        raise AssertionError(f"{target.name}: {detail}")

    data = json.loads(out)
    critical = data.get("critical_traces") or []
    residual_sem = data.get("residual_cloud_sem") or []

    rec["critical_cleanup_traces"] = len(critical)
    rec["critical_cleanup_trace_list"] = critical
    rec["residual_cloud_sem"] = len(residual_sem)
    rec["residual_cloud_sem_list"] = residual_sem
    rec["file_count"] = data.get("file_count", 0)
    rec["unique_mtime_dates"] = data.get("unique_mtime_dates", 0)
    rec["backdated_file_ratio_pct"] = data.get("backdated_file_ratio_pct", 0.0)
    rec["mtime_span_days"] = data.get("mtime_span_days", 0.0)
    rec["max_dir_depth"] = data.get("max_dir_depth", 0)
    rec["bash_history_lines"] = data.get("bash_history_lines", 0)
    rec["has_rotated_logs"] = bool(data.get("has_rotated_logs"))
    rec["rotated_logs"] = data.get("rotated_logs", {})
    rec["git_repos_found"] = len(data.get("git_repos") or [])
    rec["git_repos"] = data.get("git_repos") or []

    passed = len(critical) == 0
    detail = (
        f"critical_traces={critical} residual_sem={residual_sem} "
        f"files={rec['file_count']} dates={rec['unique_mtime_dates']} "
        f"aged={rec['backdated_file_ratio_pct']}% hist={rec['bash_history_lines']} "
        f"rotated={rec['has_rotated_logs']} git={rec['git_repos_found']}"
    )
    tier1_store.record_case(
        target.name,
        "TC-1.14",
        "1C",
        "Cleanup traces & ageing",
        passed,
        f"traces={len(critical)},aged={rec['backdated_file_ratio_pct']}%",
        detail,
    )
    assert passed, f"{target.name}: critical provisioning traces remain: {critical}"
