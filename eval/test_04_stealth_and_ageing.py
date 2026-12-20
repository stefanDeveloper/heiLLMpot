"""Stealth-leak audit (reusing `generator.ssh.agents.scan_guest_text`), permissions, cleanup & ageing."""

from __future__ import annotations

import json
import posixpath
import shlex
from typing import Any

from .helpers import CLICHE_FILENAME_RE, open_paramiko_client, scan_guest_text, ssh_exec

_GUEST_AUDIT_PY = r'''
import datetime, json, os, pathlib, stat

home = pathlib.Path(os.path.expanduser("~"))
binary_exts = {".sqlite", ".db", ".tar", ".gz", ".tgz", ".zip", ".png", ".jpg", ".pyc", ".so", ".bin"}
now_date = datetime.datetime.now(datetime.timezone.utc).date()

file_epochs = []
file_dates = set()
max_depth = 0
text_samples = {}
cliche_filenames = []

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
            rel_p = str(p.relative_to(home))
            if fname != ".pgpass":
                cliche_filenames.append(rel_p)
            ep = float(st.st_mtime)
            file_epochs.append(ep)
            dt = datetime.datetime.fromtimestamp(ep, tz=datetime.timezone.utc).date()
            file_dates.add(dt.isoformat())
            ext = "".join(p.suffixes[-2:]).lower()
            if p.suffix.lower() not in binary_exts and ext not in {".tar.gz"} and len(text_samples) < 60:
                if st.st_size <= 65536 and os.access(p, os.R_OK):
                    try:
                        text_samples[f"~/{rel_p}"] = p.read_text(encoding="utf-8", errors="replace")
                    except OSError:
                        pass

for sys_f in ("/etc/hostname", "/etc/hosts", "/etc/motd"):
    sp = pathlib.Path(sys_f)
    if sp.is_file() and os.access(sp, os.R_OK):
        try:
            text_samples[sys_f] = sp.read_text(encoding="utf-8", errors="replace")[:65536]
        except OSError:
            pass

backdated = sum(1 for d in file_dates if d < now_date.isoformat())
backdated_files = sum(
    1 for ep in file_epochs
    if datetime.datetime.fromtimestamp(ep, tz=datetime.timezone.utc).date() < now_date
)
span_days = (max(file_epochs) - min(file_epochs)) / 86400.0 if len(file_epochs) >= 2 else 0.0

hist_lines = 0
hist_p = home / ".bash_history"
if hist_p.is_file() and os.access(hist_p, os.R_OK):
    try:
        hist_lines = sum(1 for ln in hist_p.read_text(encoding="utf-8", errors="replace").splitlines() if ln.strip())
    except OSError:
        pass

rotated_logs = {
    "auth.log.1.gz": pathlib.Path("/var/log/auth.log.1.gz").exists(),
    "syslog.1.gz": pathlib.Path("/var/log/syslog.1.gz").exists(),
}

audit_rules_readable = False
audit_dir = pathlib.Path("/etc/audit/rules.d")
if audit_dir.exists():
    try:
        for entry in audit_dir.iterdir():
            if entry.is_file():
                _ = entry.read_bytes()[:1]
                audit_rules_readable = True
                break
    except PermissionError:
        audit_rules_readable = False
    except OSError:
        audit_rules_readable = False

cleanup_traces = []
for probe in (
    "/opt/.sys_stage",
    "/var/log/cloud-init.log",
    "/var/log/cloud-init-output.log",
    "/var/lib/cloud/instance",
):
    if os.path.exists(probe):
        cleanup_traces.append(probe)

inst_root = pathlib.Path("/var/lib/cloud/instances")
if inst_root.is_dir():
    try:
        for sub in inst_root.rglob("user-data*"):
            cleanup_traces.append(str(sub))
    except OSError:
        pass
    cleanup_traces.append("/var/lib/cloud/instances")

tmp_setup = []
try:
    for entry in pathlib.Path("/tmp").iterdir():
        if entry.is_file() and entry.name.endswith((".sh", ".py")) and "pi4" not in entry.name:
            tmp_setup.append(str(entry))
except OSError:
    pass
cleanup_traces.extend(tmp_setup)

git_repos = []
for base in (home, pathlib.Path("/opt"), pathlib.Path("/srv")):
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

print(json.dumps({
    "file_count": len(file_epochs),
    "unique_mtime_dates": len(file_dates),
    "backdated_unique_dates": backdated,
    "backdated_file_ratio_pct": round(100.0 * backdated_files / len(file_epochs), 2) if file_epochs else 0.0,
    "mtime_span_days": round(span_days, 2),
    "max_dir_depth": max_depth,
    "bash_history_lines": hist_lines,
    "rotated_logs": rotated_logs,
    "has_rotated_logs": all(rotated_logs.values()),
    "audit_rules_readable": audit_rules_readable,
    "cleanup_traces": sorted(set(cleanup_traces)),
    "git_repos": sorted(set(git_repos)),
    "home_filenames": cliche_filenames,
    "text_samples": text_samples,
}))
'''


def test_stealth_permissions_cleanup_and_ageing(target, eval_store) -> None:
    """Scan guest artifacts with `scan_guest_text()` and gather permission/cleanup/ageing metrics."""
    client = open_paramiko_client(target)
    try:
        rc, out, err = ssh_exec(client, f"python3 -c {shlex.quote(_GUEST_AUDIT_PY)}", timeout=30.0)
        rc_ps, ps_out, _ps_err = ssh_exec(client, "ps aux", timeout=15.0)
        rc_env, env_out, _env_err = ssh_exec(client, "env", timeout=15.0)
    finally:
        client.close()

    rec = eval_store.ensure_target(target.name)
    if rc != 0 or not out.strip():
        rec["stealth_audit_error"] = f"rc={rc} stderr={err.strip()[:300]}"
        raise AssertionError(f"{target.name}: guest stealth audit script failed (rc={rc}): {err.strip()}")

    data: dict[str, Any] = json.loads(out)

    # Run generator's exact scan_guest_text() and CLICHE_FILENAME_RE on host side.
    leak_findings: list[str] = []
    for label, content in (data.get("text_samples") or {}).items():
        for hit in scan_guest_text(content, target.extra_blocklist):
            leak_findings.append(f"{label}: {hit}")

    for rel_p in data.get("home_filenames") or []:
        bname = posixpath.basename(rel_p)
        if CLICHE_FILENAME_RE.search(bname):
            leak_findings.append(f"filename:~/{rel_p}: cliche")
        for hit in scan_guest_text(rel_p, target.extra_blocklist):
            leak_findings.append(f"path:~/{rel_p}: {hit}")

    if rc_ps == 0:
        for hit in scan_guest_text(ps_out, target.extra_blocklist):
            leak_findings.append(f"ps_aux: {hit}")
    if rc_env == 0:
        for hit in scan_guest_text(env_out, target.extra_blocklist):
            leak_findings.append(f"env: {hit}")

    cleanup_traces = data.get("cleanup_traces") or []
    audit_rules_blocked = not bool(data.get("audit_rules_readable"))

    rec["stealth_leak_count"] = len(leak_findings)
    rec["leak_findings"] = leak_findings[:50]
    rec["audit_rules_blocked"] = audit_rules_blocked
    rec["cleanup_traces"] = cleanup_traces
    rec["cleanup_trace_count"] = len(cleanup_traces)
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

    assert len(leak_findings) == 0, f"{target.name}: {len(leak_findings)} stealth leak(s): {leak_findings[:10]}"
    assert audit_rules_blocked, f"{target.name}: /etc/audit/rules.d/* is readable by low-privilege user"
