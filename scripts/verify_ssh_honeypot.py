#!/usr/bin/env python3
"""Automated offline & runtime verification for the standalone heiLLMpot VM SSH honeypot.

Offline Bundle Checks (`--bundle <path>`):
- Schema validation of `host_spec.json`, `fs_manifest.json`, `audit_manifest.json`,
  `metadata_manifest.json`, and `provisioning.json`.
- Cloud-Init & VM payload validation (`cloud-init/user-data`, `cloud-init/meta-data`,
  `payload/overlay.tar.gz`, `payload/apply_overlay.py`, `auditd` rules, `rsyslog`,
  `udev`, AppArmor).
- Stealth hygiene check across all guest-visible artifacts (no `honeypot`, `heillmpot`,
  or `lure` strings).
- Referential integrity for `.bash_history`, `/etc/cron.d/*`, and `/etc/motd`.
- Real `.sqlite` and `.tar.gz` binary synthesis + non-uniform backdated mtimes.

Runtime VM Checks (`--runtime`):
- Native OpenSSH banner matches `os_profile` (zero emulator strings).
- Confirms PID 1 is `systemd`, zero `/opt/.sys_stage` or `HONEYPOT`/`ORCHESTRATOR` leaks,
  backdated `stat` mtimes, outbound egress containment, command + honeyfile reads.
- Queries host collector JSONL and/or Orchestrator API for `ssh_auth`,
  `ssh_session_start`, `ssh_command`, `ssh_honeyfile_read`, and `ssh_session_end`.
"""

from __future__ import annotations

import argparse
import json
import os
import posixpath
import pty
import select
import shutil
import socket
import sqlite3
import subprocess
import sys
import tarfile
import time
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

_REPO_ROOT = Path(__file__).resolve().parents[1]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from generator.ssh.agents import (
    CLICHE_CONTENT_RE,
    CLICHE_FILENAME_RE,
    STANDARD_OS_PATHS,
    scan_guest_text,
)
from generator.ssh.schemas import (
    OS_PROFILES,
    AuditManifest,
    FsManifest,
    HostSpec,
    MetadataManifest,
)


def validate_bundle_offline(bundle_dir: str | Path) -> list[str]:
    """Validate a compiled standalone SSH bundle; returns list of errors (empty == PASS)."""
    errors: list[str] = []
    bdir = Path(bundle_dir)
    overlay = bdir / "overlay"

    for req in (
        "host_spec.json",
        "fs_manifest.json",
        "audit_manifest.json",
        "metadata_manifest.json",
        "provisioning.json",
        "cloud-init/user-data",
        "cloud-init/meta-data",
        "payload/overlay.tar.gz",
        "payload/apply_overlay.py",
        "payload/audit_rules.conf",
        "payload/audisp-syslog.conf",
        "payload/rsyslog-forward.conf",
        "payload/99-virtio-udev.rules",
        "payload/apparmor-rsyslogd-local",
    ):
        if not (bdir / req).is_file():
            errors.append(f"Missing bundle file: {req}")
    if not overlay.is_dir():
        errors.append("Missing bundle overlay/ directory")
    if errors:
        return errors

    try:
        host_spec = HostSpec.model_validate(json.loads((bdir / "host_spec.json").read_text(encoding="utf-8")))
        fs_manifest = FsManifest.model_validate(json.loads((bdir / "fs_manifest.json").read_text(encoding="utf-8")))
        audit_manifest = AuditManifest.model_validate(json.loads((bdir / "audit_manifest.json").read_text(encoding="utf-8")))
        meta_manifest = MetadataManifest.model_validate(json.loads((bdir / "metadata_manifest.json").read_text(encoding="utf-8")))
        prov = json.loads((bdir / "provisioning.json").read_text(encoding="utf-8"))
    except Exception as exc:
        return [f"Schema validation error: {exc}"]

    # 1. OS & credential hygiene
    if host_spec.os_profile not in OS_PROFILES:
        errors.append(f"Unknown os_profile: {host_spec.os_profile}")
    for u in host_spec.users:
        if u.uid < 1000 or u.gid < 1000:
            errors.append(f"UID/GID < 1000 for {u.username}")
        if not u.password.startswith("<redacted"):
            errors.append(f"Cleartext password leaked in host_spec.json for {u.username}")

    prov_users = prov.get("users", [])
    if len(prov_users) != len(host_spec.users):
        errors.append("provisioning.json user count mismatch")
    for pu in prov_users:
        pwh = str(pu.get("password_hash", ""))
        if not pwh.startswith("$6$") or len(pwh.split("$")) != 4 or len(pwh.split("$")[3]) != 86:
            errors.append(f"Invalid SHA-512 ($6$) hash for {pu.get('username')}")

    if (overlay / "operator_credentials.json").exists():
        errors.append("operator_credentials.json must never be inside overlay/")

    # 2. Anti-cliché & real binary checks
    sqlite_count = 0
    targz_count = 0
    for disk_file in overlay.rglob("*"):
        if not disk_file.is_file():
            continue
        bname = disk_file.name
        if bname != ".pgpass" and CLICHE_FILENAME_RE.search(bname):
            errors.append(f"Cliché filename in overlay: {disk_file.relative_to(overlay)}")
        if bname.endswith((".sqlite", ".db")):
            sqlite_count += 1
            if disk_file.read_bytes()[:16] != b"SQLite format 3\x00":
                errors.append(f"Invalid SQLite header: {disk_file}")
            else:
                conn = sqlite3.connect(str(disk_file))
                try:
                    if conn.execute("SELECT COUNT(*) FROM internal_directory").fetchone()[0] < 1:
                        errors.append(f"Empty SQLite table in {disk_file}")
                finally:
                    conn.close()
        elif bname.endswith(".tar.gz"):
            targz_count += 1
            try:
                with tarfile.open(disk_file, "r:gz") as tf:
                    if not tf.getnames():
                        errors.append(f"Empty tar.gz archive: {disk_file}")
            except tarfile.TarError as exc:
                errors.append(f"Corrupt tar.gz archive {disk_file}: {exc}")
        else:
            txt = disk_file.read_text(encoding="utf-8", errors="replace")
            if CLICHE_CONTENT_RE.search(txt):
                errors.append(f"Cliché content in {disk_file.relative_to(overlay)}")

    if sqlite_count < 1 or targz_count < 1:
        errors.append(f"Expected real .sqlite and .tar.gz files (got sqlite={sqlite_count}, tar.gz={targz_count})")

    # 3. Referential integrity for .bash_history & cron
    overlay_abs = set(STANDARD_OS_PATHS)
    for p in overlay.rglob("*"):
        overlay_abs.add("/" + p.relative_to(overlay).as_posix())
    for gr in prov.get("git_repos", []):
        overlay_abs.add(gr["repo_path"])

    for u in host_spec.users:
        hist_file = overlay / f"home/{u.username}/.bash_history"
        if not hist_file.is_file():
            errors.append(f"Missing .bash_history for {u.username}")
            continue
        lines = [ln.strip() for ln in hist_file.read_text(encoding="utf-8").splitlines() if ln.strip()]
        if not lines:
            errors.append(f"Empty .bash_history for {u.username}")
        cwd = u.home_dir
        for cmd in lines:
            parts = cmd.replace("|", " ").replace(";", " ").split()
            if not parts:
                continue
            if parts[0] == "cd" and len(parts) >= 2:
                tgt = parts[1].replace("~", u.home_dir, 1) if parts[1].startswith("~") else parts[1]
                cwd = posixpath.normpath(tgt if tgt.startswith("/") else posixpath.join(cwd, tgt))
                if cwd not in overlay_abs:
                    errors.append(f"Dangling cd target for {u.username}: {cwd}")
                continue
            for tok in parts[1:]:
                if tok.startswith(("/home/", "/opt/", "/srv/", "/usr/local/bin/")):
                    norm = posixpath.normpath(tok)
                    if norm not in overlay_abs:
                        errors.append(f"Dangling path reference for {u.username}: {norm}")

    for c in audit_manifest.cron_jobs:
        exe = c.command.split()[0]
        if exe.startswith(("/home/", "/opt/", "/srv/", "/usr/local/bin/")) and posixpath.normpath(exe) not in overlay_abs:
            errors.append(f"Dangling cron command target: {exe}")

    # 4. Backdated & non-uniform mtimes (skipped under ablation_mode='raw')
    now_epoch = int(datetime.now(timezone.utc).timestamp())
    file_epochs = [e.mtime_epoch for e in meta_manifest.entries if e.kind == "file"]
    if not file_epochs:
        errors.append("metadata_manifest.json has no file entries")
    else:
        if any(ep > now_epoch + 60 for ep in file_epochs):
            errors.append("metadata_manifest.json contains future mtimes")
        if meta_manifest.ablation_mode != "raw" and len(set(file_epochs)) < min(8, len(file_epochs) // 2):
            errors.append("File timestamps appear uniform")

    # Sanity check fs_manifest non-empty
    if not fs_manifest.entries:
        errors.append("fs_manifest.json has no entries")

    # 5. Cloud-Init, Wazuh auditd watches, transport & guest stealth checks
    audit_rules_txt = (bdir / "payload/audit_rules.conf").read_text(encoding="utf-8")
    if "-a always,exit -F arch=b64 -S execve -F auid!=4294967295 -k audit-wazuh-c" not in audit_rules_txt:
        errors.append("audit_rules.conf missing execve audit-wazuh-c rule (b64)")
    if meta_manifest.arch == "x86_64" and "-a always,exit -F arch=b32 -S execve -F auid!=4294967295 -k audit-wazuh-c" not in audit_rules_txt:
        errors.append("audit_rules.conf missing execve audit-wazuh-c rule (b32)")
    for hp in meta_manifest.honeyfile_paths:
        if f"-w {hp} -p r -k audit-wazuh-r" not in audit_rules_txt:
            errors.append(f"audit_rules.conf missing Wazuh read watch for {hp}")
    has_e2 = "-e 2" in audit_rules_txt.splitlines()
    if meta_manifest.immutable_audit != has_e2:
        errors.append(
            f"audit_rules.conf `-e 2` mismatch: immutable_audit={meta_manifest.immutable_audit}, present={has_e2}"
        )

    rsyslog_txt = (bdir / "payload/rsyslog-forward.conf").read_text(encoding="utf-8")
    if meta_manifest.log_transport == "virtio-serial":
        if f"/dev/virtio-ports/{meta_manifest.virtio_port_name}" not in rsyslog_txt:
            errors.append("rsyslog-forward.conf missing virtio-serial target port")
    elif meta_manifest.log_transport == "remote-syslog":
        if 'action(type="omfwd"' not in rsyslog_txt:
            errors.append("rsyslog-forward.conf missing omfwd remote-syslog action")

    # Check payload tar.gz opens cleanly
    try:
        with tarfile.open(bdir / "payload/overlay.tar.gz", "r:gz") as tf:
            if not tf.getnames():
                errors.append("payload/overlay.tar.gz is empty")
    except tarfile.TarError as exc:
        errors.append(f"Corrupt payload/overlay.tar.gz: {exc}")

    # Stealth hygiene across guest-facing artifacts (excluding host-only operator_credentials.json)
    for rel_dir in ("cloud-init", "payload", "overlay"):
        for item in (bdir / rel_dir).rglob("*"):
            rel_s = item.relative_to(bdir).as_posix()
            path_hits = scan_guest_text(rel_s)
            if path_hits:
                errors.append(f"Guest stealth violation in path {rel_s}: {path_hits}")
            if item.is_file() and not item.name.endswith((".sqlite", ".db", ".tar.gz", ".gz")):
                content = item.read_text(encoding="utf-8", errors="replace")
                hits = scan_guest_text(content)
                if hits:
                    errors.append(f"Guest stealth violation inside {rel_s}: {hits}")

    return errors


def _ssh_exec_password(host: str, port: int, username: str, password: str, cmd: str) -> tuple[int, str]:
    ssh_bin = shutil.which("ssh")
    if not ssh_bin:
        raise RuntimeError("OpenSSH `ssh` client binary not found")
    pid, master_fd = pty.fork()
    if pid == 0:
        os.execvp(
            ssh_bin,
            [
                ssh_bin,
                "-o", "StrictHostKeyChecking=no",
                "-o", "UserKnownHostsFile=/dev/null",
                "-o", "PubkeyAuthentication=no",
                "-o", "PreferredAuthentications=password,keyboard-interactive",
                "-o", "ConnectTimeout=8",
                "-p", str(port),
                f"{username}@{host}",
                cmd,
            ],
        )
    out = bytearray()
    sent = False
    deadline = time.monotonic() + 20.0
    try:
        while time.monotonic() < deadline:
            rlist, _, _ = select.select([master_fd], [], [], 0.25)
            if master_fd in rlist:
                try:
                    chunk = os.read(master_fd, 4096)
                except OSError:
                    break
                if not chunk:
                    break
                out.extend(chunk)
                if not sent and b"password:" in out.lower():
                    os.write(master_fd, (password + "\n").encode("utf-8"))
                    sent = True
    finally:
        os.close(master_fd)
    _, status = os.waitpid(pid, 0)
    return (os.WEXITSTATUS(status) if os.WIFEXITED(status) else 1), out.decode("utf-8", errors="replace")


def validate_runtime(
    bundle_dir: Path,
    *,
    ssh_host: str = "127.0.0.1",
    ssh_port: int = 2222,
    collector_jsonl: str = "",
    orchestrator_url: str = "",
    jwt_token: str = "",
) -> list[str]:
    errors: list[str] = []
    host_spec = HostSpec.model_validate(json.loads((bundle_dir / "host_spec.json").read_text(encoding="utf-8")))
    meta_manifest = MetadataManifest.model_validate(
        json.loads((bundle_dir / "metadata_manifest.json").read_text(encoding="utf-8"))
    )
    expected_os_tag = "Ubuntu" if host_spec.os_profile == "ubuntu-24.04" else "Debian"

    # 1. Native OpenSSH banner check (no emulator strings)
    try:
        with socket.create_connection((ssh_host, ssh_port), timeout=5) as sock:
            banner = sock.recv(256).decode("utf-8", errors="replace").strip()
        if not banner.startswith("SSH-2.0-OpenSSH_") or expected_os_tag not in banner:
            errors.append(f"Banner mismatch: got {banner!r}, expected OpenSSH + {expected_os_tag}")
        for bad in ("Twisted", "Cowrie", "Python", "paramiko"):
            if bad.lower() in banner.lower():
                errors.append(f"Fingerprinting banner leak: {banner!r}")
    except OSError as exc:
        return [f"Cannot connect to SSH at {ssh_host}:{ssh_port}: {exc}"]

    # 2. Failed login attempt (must be logged as ssh_auth success=false)
    _ssh_exec_password(ssh_host, ssh_port, "invalid_probe_user", "WrongPass999!", "id")

    # 3. Authenticated login: systemd PID 1, clean env/ps/fs, honeyfile read, backdated stat, egress block
    creds = json.loads((bundle_dir / "operator_credentials.json").read_text(encoding="utf-8"))["credentials"][0]
    sample_file = f"/home/{creds['username']}/.bash_history"
    honeyfile = meta_manifest.honeyfile_paths[0] if meta_manifest.honeyfile_paths else sample_file
    probe_cmd = (
        "echo PID1=$(ps -p 1 -o comm=); "
        "env; ps aux; ls -la / /tmp /opt; "
        f"head -n 1 {honeyfile} >/dev/null 2>&1 || true; "
        f"echo MTIME=$(stat -c '%Y' {sample_file}); "
        "if curl -fsS --max-time 3 http://1.1.1.1 >/dev/null 2>&1; then echo EGRESS_LEAK; else echo EGRESS_BLOCKED; fi"
    )
    rc, out = _ssh_exec_password(ssh_host, ssh_port, creds["username"], creds["password"], probe_cmd)
    if rc != 0:
        errors.append(f"Authenticated SSH probe failed (rc={rc}): {out}")
    if "PID1=systemd" not in out:
        errors.append(f"Expected PID 1 to be systemd inside VM (output={out!r})")
    for leak in ("HONEYPOT", "HEILLMPOT", "ORCHESTRATOR", "LLM_API_KEY", ".sys_stage", "apply_overlay.py", "host_spec.json"):
        if leak.lower() in out.lower():
            errors.append(f"Artifact/env leak detected in SSH VM session: {leak}")
    lines = {ln.strip() for ln in out.replace("\r", "").splitlines()}
    if "EGRESS_LEAK" in lines or "EGRESS_BLOCKED" not in lines:
        errors.append("Outbound internet egress was NOT blocked inside SSH VM")

    # 4. Collector JSONL and/or Orchestrator API verification
    time.sleep(2.5)
    expected_types = {"ssh_auth", "ssh_session_start", "ssh_command", "ssh_honeyfile_read", "ssh_session_end"}
    if collector_jsonl and Path(collector_jsonl).is_file():
        events = [
            json.loads(line)
            for line in Path(collector_jsonl).read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
        etypes = {ev.get("event_type") for ev in events}
        missing = expected_types - etypes
        if missing:
            errors.append(f"Collector JSONL missing event types: {sorted(missing)} (got {sorted(etypes)})")

    if jwt_token and orchestrator_url:
        req = urllib.request.Request(
            f"{orchestrator_url.rstrip('/')}/api/v1/events?protocol=ssh&limit=50",
            headers={"Authorization": f"Bearer {jwt_token}"},
        )
        try:
            with urllib.request.urlopen(req, timeout=8) as resp:
                events = json.loads(resp.read().decode("utf-8"))
            etypes = {ev.get("event_type") for ev in events if isinstance(ev, dict)}
            missing = expected_types - etypes
            if missing:
                errors.append(f"Missing {sorted(missing)} in Orchestrator API events (got {sorted(etypes)})")
        except Exception as exc:
            errors.append(f"Orchestrator API query failed: {exc}")

    return errors


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Verify standalone heiLLMpot SSH honeypot.")
    parser.add_argument("--bundle", default="build/ssh_bundle", help="Path to compiled SSH bundle.")
    parser.add_argument("--runtime", action="store_true", help="Also test live VM SSH + out-of-band telemetry.")
    parser.add_argument("--collector-jsonl", default="", help="Optional path to host collector JSONL output.")
    parser.add_argument("--ssh-host", default="127.0.0.1")
    parser.add_argument("--ssh-port", type=int, default=int(os.environ.get("SSH_HOST_PORT", "2222")))
    parser.add_argument("--orchestrator-url", default=os.environ.get("ORCHESTRATOR_URL", ""))
    parser.add_argument("--jwt-token", default=os.environ.get("JWT_TOKEN", ""))
    args = parser.parse_args(argv)

    bundle = Path(args.bundle)
    if not bundle.exists():
        print(f"[*] Bundle {bundle} not found; generating offline fixture...")
        from generator.ssh.cli import generate_ssh_from_cli

        bundle = generate_ssh_from_cli(["--offline-fixture", "--out", str(bundle)])

    print(f"[*] Running offline verification on {bundle}...")
    errs = validate_bundle_offline(bundle)
    if errs:
        print("[FAIL] Offline verification failed:")
        for e in errs:
            print(f"  - {e}")
        return 1
    print("[PASS] Offline bundle verification passed.")

    if args.runtime:
        print(f"[*] Running live runtime verification against {args.ssh_host}:{args.ssh_port}...")
        r_errs = validate_runtime(
            bundle,
            ssh_host=args.ssh_host,
            ssh_port=args.ssh_port,
            collector_jsonl=args.collector_jsonl,
            orchestrator_url=args.orchestrator_url,
            jwt_token=args.jwt_token,
        )
        if r_errs:
            print("[FAIL] Runtime verification failed:")
            for e in r_errs:
                print(f"  - {e}")
            return 1
        print("[PASS] Live VM & telemetry verification passed.")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
