"""Stage 4: Deterministic Post-Processor & Compiler (`compiler.py`).

Generates:
- Valid glibc-compatible SHA-512 (``$6$``) password hashes for ``/etc/shadow``
- Fresh Ed25519 user SSH keypairs (``authorized_keys`` + private keys)
- Real binary ``.tar.gz`` archives and populated ``.sqlite`` databases
- Chronologically coherent backdated ``metadata_manifest.json``
- ``host_spec.json``, ``fs_manifest.json``, ``audit_manifest.json``,
  ``provisioning.json``, and host-only ``operator_credentials.json``
"""

from __future__ import annotations

import base64
import gzip
import hashlib
import io
import json
import os
import posixpath
import re
import shutil
import sqlite3
import subprocess
import tarfile
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from ..shared.context import InstitutionContext
from ..shared.utils import (
    make_rng,
    normalize_octal_mode,
    schedule_backdated_mtime,
    write_json,
)
from .agents import CLICHE_FILENAME_RE, scan_guest_text
from .config import SshGenConfig
from .schemas import AuditManifest, FsManifest, HostSpec, MetadataEntry, MetadataManifest

# ---------------------------------------------------------------------------
# Pure-Python Ulrich Drepper SHA-512 crypt (`$6$`)
# ---------------------------------------------------------------------------

_CRYPT_B64 = "./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"

_SHA512_TRANSPOSE = (
    (0, 21, 42), (22, 43, 1), (44, 2, 23), (3, 24, 45), (25, 46, 4),
    (47, 5, 26), (6, 27, 48), (28, 49, 7), (50, 8, 29), (9, 30, 51),
    (31, 52, 10), (53, 11, 32), (12, 33, 54), (34, 55, 13), (56, 14, 35),
    (15, 36, 57), (37, 58, 16), (59, 17, 38), (18, 39, 60), (40, 61, 19),
    (62, 20, 41),
)


def _b64_from_24bit(b2: int, b1: int, b0: int, n: int) -> str:
    w = (b2 << 16) | (b1 << 8) | b0
    out: list[str] = []
    for _ in range(n):
        out.append(_CRYPT_B64[w & 0x3F])
        w >>= 6
    return "".join(out)


def sha512_crypt(password: str, salt: str = "", rounds: int = 5000) -> str:
    """Compute glibc-compatible ``$6$`` SHA-512 shadow password hash."""
    pw = password.encode("utf-8")
    if not salt:
        raw = hashlib.sha256(b"salt:" + pw).digest()
        salt = "".join(_CRYPT_B64[b & 0x3F] for b in raw[:16])
    salt_b = re.sub(r"[^./0-9A-Za-z]", ".", salt)[:16].encode("ascii")

    ctx_b = hashlib.sha512(pw + salt_b + pw).digest()
    ctx_a = hashlib.sha512()
    ctx_a.update(pw)
    ctx_a.update(salt_b)
    plen = len(pw)
    while plen > 64:
        ctx_a.update(ctx_b)
        plen -= 64
    ctx_a.update(ctx_b[:plen])

    plen = len(pw)
    while plen > 0:
        ctx_a.update(ctx_b if (plen & 1) else pw)
        plen >>= 1
    digest_a = ctx_a.digest()

    ctx_dp = hashlib.sha512()
    for _ in range(len(pw)):
        ctx_dp.update(pw)
    dp = ctx_dp.digest()
    p_bytes = (dp * ((len(pw) // 64) + 1))[: len(pw)]

    ctx_ds = hashlib.sha512()
    for _ in range(16 + digest_a[0]):
        ctx_ds.update(salt_b)
    ds = ctx_ds.digest()
    s_bytes = (ds * ((len(salt_b) // 64) + 1))[: len(salt_b)]

    digest_c = digest_a
    for i in range(rounds):
        c = hashlib.sha512()
        c.update(p_bytes if (i & 1) else digest_c)
        if i % 3:
            c.update(s_bytes)
        if i % 7:
            c.update(p_bytes)
        c.update(digest_c if (i & 1) else p_bytes)
        digest_c = c.digest()

    encoded = "".join(_b64_from_24bit(digest_c[a], digest_c[b], digest_c[c], 4) for a, b, c in _SHA512_TRANSPOSE)
    encoded += _b64_from_24bit(0, 0, digest_c[63], 2)
    prefix = f"$6${salt_b.decode('ascii')}$" if rounds == 5000 else f"$6$rounds={rounds}${salt_b.decode('ascii')}$"
    return prefix + encoded


# ---------------------------------------------------------------------------
# SSH Keypair & Binary Builders
# ---------------------------------------------------------------------------

def _generate_ssh_keypair(comment: str, key_type: str = "ed25519") -> tuple[str, str]:
    """Generate a real Ed25519 or RSA keypair via ssh-keygen (fallback to deterministic pubkey)."""
    ktype = "rsa" if key_type == "rsa" else "ed25519"
    keygen = shutil.which("ssh-keygen")
    if keygen:
        with tempfile.TemporaryDirectory() as tmp:
            priv_path = Path(tmp) / f"id_{ktype}"
            cmd = [keygen, "-q", "-t", ktype, "-C", comment, "-N", "", "-f", str(priv_path)]
            if ktype == "rsa":
                cmd.extend(["-b", "3072"])
            res = subprocess.run(cmd, capture_output=True, text=True)
            if res.returncode == 0 and priv_path.exists():
                return (
                    priv_path.read_text(encoding="utf-8"),
                    Path(f"{priv_path}.pub").read_text(encoding="utf-8"),
                )
    raw = hashlib.sha512(f"{ktype}:{comment}".encode("utf-8")).digest()[:32]
    blob = b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00 " + raw
    return "", f"ssh-ed25519 {base64.b64encode(blob).decode('ascii')} {comment}\n"


def _build_sqlite_db(dest: Path, host_spec: HostSpec, ref_iso: str) -> None:
    dest.parent.mkdir(parents=True, exist_ok=True)
    if dest.exists():
        dest.unlink()
    conn = sqlite3.connect(str(dest))
    try:
        cur = conn.cursor()
        cur.execute(
            "CREATE TABLE internal_directory ("
            "id INTEGER PRIMARY KEY, username TEXT UNIQUE, full_name TEXT, "
            "email TEXT, role TEXT, last_login_at TEXT)"
        )
        for idx, u in enumerate(host_spec.users, start=1):
            cur.execute(
                "INSERT INTO internal_directory VALUES (?, ?, ?, ?, ?, ?)",
                (idx, u.username, u.full_name, u.email, u.role, ref_iso),
            )
        conn.commit()
    finally:
        conn.close()


def _build_targz_archive(dest: Path, host_spec: HostSpec, mtime_epoch: int) -> None:
    dest.parent.mkdir(parents=True, exist_ok=True)
    info_bytes = (
        f"Host: {host_spec.fqdn}\nRole: {host_spec.server_role}\nOS: {host_spec.os_name}\n"
    ).encode("utf-8")
    hosts_bytes = "\n".join(
        f"{h.ip} {' '.join(h.hostnames)}" for h in host_spec.etc_hosts
    ).encode("utf-8")

    raw_tar = io.BytesIO()
    with tarfile.open(fileobj=raw_tar, mode="w") as tf:
        for arcname, payload in (("backup/host_info.txt", info_bytes), ("backup/hosts.bak", hosts_bytes)):
            ti = tarfile.TarInfo(name=arcname)
            ti.size = len(payload)
            ti.mtime = mtime_epoch
            ti.mode = 0o640
            ti.uname = host_spec.users[0].username
            ti.gname = host_spec.users[0].primary_group or host_spec.users[0].username
            tf.addfile(ti, io.BytesIO(payload))

    with open(dest, "wb") as fh:
        with gzip.GzipFile(filename="", mode="wb", fileobj=fh, mtime=mtime_epoch) as gz:
            gz.write(raw_tar.getvalue())


# ---------------------------------------------------------------------------
# VM Cloud-Init, Auditd & Stealth Telemetry Config Builders
# ---------------------------------------------------------------------------

def _assert_guest_stealth(
    content: str,
    label: str,
    extra_blocklist: list[str] | None = None,
) -> str:
    """Fail-closed check ensuring no stealth, placeholder, cliché, or API-key leak enters guest artifacts."""
    findings = scan_guest_text(content, extra_blocklist=extra_blocklist)
    if findings:
        raise ValueError(f"Guest stealth violation in {label}: {', '.join(findings)}")
    return content


def _build_gzip_bytes(raw: bytes, mtime_epoch: int) -> bytes:
    buf = io.BytesIO()
    with gzip.GzipFile(filename="", mode="wb", fileobj=buf, mtime=mtime_epoch) as gz:
        gz.write(raw)
    return buf.getvalue()


def _build_overlay_tar_gz(overlay_dir: Path, dest_tar_gz: Path, mtime_epoch: int) -> None:
    """Create a compressed tar archive of overlay/ with relative paths for `/` extraction."""
    dest_tar_gz.parent.mkdir(parents=True, exist_ok=True)
    raw_tar = io.BytesIO()
    with tarfile.open(fileobj=raw_tar, mode="w") as tf:
        for disk_path in sorted(overlay_dir.rglob("*")):
            rel = disk_path.relative_to(overlay_dir).as_posix()
            ti = tf.gettarinfo(str(disk_path), arcname=rel)
            ti.uid = 0
            ti.gid = 0
            ti.uname = "root"
            ti.gname = "root"
            if disk_path.is_file():
                with open(disk_path, "rb") as f:
                    tf.addfile(ti, f)
            else:
                tf.addfile(ti)
    with open(dest_tar_gz, "wb") as fh:
        with gzip.GzipFile(filename="", mode="wb", fileobj=fh, mtime=mtime_epoch) as gz:
            gz.write(raw_tar.getvalue())


def _build_audit_rules(
    honeyfile_paths: list[str],
    immutable_audit: bool,
    arch: str = "x86_64",
    extra_blocklist: list[str] | None = None,
) -> str:
    lines = [
        "# Kernel audit policy for process execution and monitored file access",
        "-D",
        "-b 8192",
        "-f 1",
        "-a always,exit -F arch=b64 -S execve -F auid!=4294967295 -k audit-wazuh-c",
    ]
    if arch == "x86_64":
        lines.append("-a always,exit -F arch=b32 -S execve -F auid!=4294967295 -k audit-wazuh-c")
    for path in sorted(dict.fromkeys(honeyfile_paths)):
        lines.append(f"-w {path} -p r -k audit-wazuh-r")
    if immutable_audit:
        lines.append("-e 2")
    return _assert_guest_stealth("\n".join(lines) + "\n", "audit_rules.conf", extra_blocklist)


def _build_audisp_syslog_conf(extra_blocklist: list[str] | None = None) -> str:
    return _assert_guest_stealth(
        "active = yes\n"
        "direction = out\n"
        "path = /sbin/audisp-syslog\n"
        "type = always\n"
        "args = LOG_INFO\n"
        "format = string\n",
        "audisp-syslog.conf",
        extra_blocklist,
    )


def _build_udev_rules(virtio_port_name: str, extra_blocklist: list[str] | None = None) -> str:
    return _assert_guest_stealth(
        "# Allow system logging daemon group access to serial telemetry channel\n"
        f'SUBSYSTEM=="virtio-ports", ATTR{{name}}=="{virtio_port_name}", GROUP="adm", MODE="0660"\n',
        "99-virtio-udev.rules",
        extra_blocklist,
    )


def _build_apparmor_rsyslog_local(extra_blocklist: list[str] | None = None) -> str:
    return _assert_guest_stealth(
        "# Local permissions for rsyslogd serial device output\n"
        "/dev/vport* rw,\n"
        "/dev/virtio-ports/* rw,\n",
        "apparmor-rsyslogd-local",
        extra_blocklist,
    )


def _parse_host_port(target: str, default_port: int = 5514) -> tuple[str, int]:
    raw = (target or "").strip()
    if ":" in raw and not raw.startswith("["):
        host, port_s = raw.rsplit(":", 1)
        try:
            if host.strip():
                return host.strip(), int(port_s)
        except ValueError:
            pass
    if raw:
        return raw, default_port
    raise ValueError("remote_syslog_target must be a non-empty host:port")


def _build_rsyslog_conf(cfg: SshGenConfig) -> str:
    if cfg.log_transport == "wazuh-local":
        return _assert_guest_stealth(
            "# Local auditd and syslog collection active\n",
            "rsyslog-forward.conf",
            cfg.extra_blocklist,
        )

    condition = (
        "$programname == 'sshd' or $programname == 'audispd' or "
        "$programname == 'auditd' or $programname == 'audit' or "
        "$programname == 'audisp-syslog' or $syslogfacility-text == 'auth' or "
        "$syslogfacility-text == 'authpriv' or $msg contains 'msg=audit('"
    )
    if cfg.log_transport == "virtio-serial":
        text = (
            "# Forward system authentication and kernel audit events to virtio-serial\n"
            'template(name="SystemAuditForward" type="string" '
            'string="<%pri%>1 %timestamp:::date-rfc3339% %HOSTNAME% %syslogtag% - - %msg%\\n")\n\n'
            f"if ({condition}) then {{\n"
            f'    action(type="omfile" file="/dev/virtio-ports/{cfg.virtio_port_name}" '
            'template="SystemAuditForward" flushOnTXEnd="on" ioBufferSize="4k" '
            'createDirs="off" action.resumeRetryCount="-1" action.resumeInterval="2")\n'
            "}\n"
        )
    else:
        host, port = _parse_host_port(cfg.remote_syslog_target)
        text = (
            "# Forward system authentication and kernel audit events to management collector\n"
            'template(name="SystemAuditForward" type="string" '
            'string="<%pri%>1 %timestamp:::date-rfc3339% %HOSTNAME% %syslogtag% - - %msg%\\n")\n\n'
            f"if ({condition}) then {{\n"
            f'    action(type="omfwd" target="{host}" port="{port}" protocol="tcp" '
            'template="SystemAuditForward" queue.type="LinkedList" '
            'queue.filename="sysaudit_fwd" queue.saveonshutdown="on" '
            'action.resumeRetryCount="-1")\n'
            "}\n"
        )
    return _assert_guest_stealth(text, "rsyslog-forward.conf", cfg.extra_blocklist)


def _build_apply_overlay_script(extra_blocklist: list[str] | None = None) -> str:
    script = '''#!/usr/bin/env python3
"""One-shot guest provisioning helper invoked by cloud-init and deleted afterward."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import tarfile
from pathlib import Path

STAGE = Path("/opt/.sys_stage")


def run(cmd: list[str], *, env: dict[str, str] | None = None, check: bool = True) -> None:
    subprocess.run(cmd, check=check, env=env)


def main() -> None:
    prov = json.loads((STAGE / "provisioning.json").read_text(encoding="utf-8"))
    meta = json.loads((STAGE / "metadata_manifest.json").read_text(encoding="utf-8"))

    # 1. Remove default cloud image user to prevent UID/directory leaks before creating persona accounts
    if subprocess.run(["id", "ubuntu"], capture_output=True).returncode == 0:
        run(["userdel", "-r", "ubuntu"], check=False)

    # 2. Groups & institutional accounts
    for grp in prov.get("groups", []):
        gname = grp["name"]
        gid = str(grp["gid"])
        res = subprocess.run(["getent", "group", gname], capture_output=True)
        if res.returncode != 0:
            run(["groupadd", "-f", "-g", gid, gname])

    for usr in prov.get("users", []):
        uname = usr["username"]
        pgroup = usr["primary_group"]
        res_pg = subprocess.run(["getent", "group", pgroup], capture_output=True)
        if res_pg.returncode != 0:
            run(["groupadd", "-f", "-g", str(usr["gid"]), pgroup])

        sup_groups = [g for g in usr.get("groups", []) if g != pgroup]
        res_u = subprocess.run(["id", uname], capture_output=True)
        if res_u.returncode != 0:
            cmd = [
                "useradd", "-m",
                "-u", str(usr["uid"]),
                "-g", pgroup,
                "-d", usr["home_dir"],
                "-s", usr["shell"],
                "-c", usr.get("full_name", uname),
            ]
            if sup_groups:
                cmd.extend(["-G", ",".join(sup_groups)])
            cmd.append(uname)
            run(cmd)
        run(["usermod", "-p", usr["password_hash"], uname])

    # Ensure syslog daemon user can write to adm-owned virtio ports
    syslog_uid: int | None = None
    syslog_adm_gid: int | None = None
    if subprocess.run(["id", "syslog"], capture_output=True).returncode == 0:
        run(["usermod", "-a", "-G", "adm", "syslog"], check=False)
        try:
            import pwd
            import grp
            syslog_uid = pwd.getpwnam("syslog").pw_uid
            syslog_adm_gid = grp.getgrnam("adm").gr_gid
        except KeyError:
            pass

    # 3. Extract generated filesystem overlay onto /
    tar_path = STAGE / "overlay.tar.gz"
    if tar_path.exists():
        with tarfile.open(tar_path, "r:gz") as tf:
            tf.extractall(path="/")

    # 4. Install telemetry/audit configs after apt packages finish
    staged_config_targets = [
        ("audit_rules.conf", "/etc/audit/rules.d/50-system-audit.rules", 0o600),
        ("audisp-syslog.conf", "/etc/audit/plugins.d/syslog.conf", 0o600),
        ("rsyslog-forward.conf", "/etc/rsyslog.d/49-audit-forward.conf", 0o644),
        ("99-virtio-udev.rules", "/etc/udev/rules.d/99-virtio-console.rules", 0o644),
        ("apparmor-rsyslogd-local", "/etc/apparmor.d/local/usr.sbin.rsyslogd", 0o644),
    ]
    audisp_bin = shutil.which("audisp-syslog") or "/sbin/audisp-syslog"
    for src_name, dst_str, mode_oct in staged_config_targets:
        src = STAGE / src_name
        if not src.is_file():
            continue
        dst = Path(dst_str)
        dst.parent.mkdir(parents=True, exist_ok=True)
        content = src.read_text(encoding="utf-8")
        if src_name == "audisp-syslog.conf":
            content = content.replace("/sbin/audisp-syslog", audisp_bin)
        dst.write_text(content, encoding="utf-8")
        try:
            os.chown(dst, 0, 0)
        except OSError:
            pass
        os.chmod(dst, mode_oct)

    # 5. Initialize backdated git repositories and backdate .git tree
    for repo in prov.get("git_repos", []):
        rpath = Path(repo["repo_path"])
        rpath.mkdir(parents=True, exist_ok=True)
        readme = rpath / "README.md"
        if not readme.exists():
            readme.write_text(f"# {rpath.name}\\n", encoding="utf-8")
        if not (rpath / ".git").exists():
            run(["git", "-C", str(rpath), "init", "-b", repo.get("default_branch", "main")], check=False)
            run(["git", "-C", str(rpath), "config", "user.name", "Repository Maintainer"])
            run(["git", "-C", str(rpath), "config", "user.email", "maintainers@localhost"])
            if repo.get("remote_url"):
                run(["git", "-C", str(rpath), "remote", "add", "origin", repo["remote_url"]], check=False)
            commits = repo.get("commits", [])
            for idx, commit in enumerate(commits):
                env = os.environ.copy()
                env["GIT_AUTHOR_NAME"] = commit["author_name"]
                env["GIT_AUTHOR_EMAIL"] = commit["author_email"]
                env["GIT_COMMITTER_NAME"] = commit["author_name"]
                env["GIT_COMMITTER_EMAIL"] = commit["author_email"]
                env["GIT_AUTHOR_DATE"] = commit["timestamp_iso"]
                env["GIT_COMMITTER_DATE"] = commit["timestamp_iso"]
                if idx == 0:
                    run(["git", "-C", str(rpath), "add", "-A"], env=env)
                run(["git", "-C", str(rpath), "commit", "--allow-empty", "-m", commit["message"]], env=env, check=False)
        owner = repo.get("owner", "root")
        group = repo.get("group", "root")
        run(["chown", "-R", f"{owner}:{group}", str(rpath)], check=False)
        commits = repo.get("commits", [])
        if commits and (rpath / ".git").exists():
            last_ep = int(commits[-1]["epoch"])
            git_nodes = sorted((rpath / ".git").rglob("*"), key=lambda p: len(p.as_posix()), reverse=True)
            for gp in git_nodes + [rpath / ".git"]:
                try:
                    os.utime(gp, (last_ep, last_ep), follow_symlinks=False)
                except OSError:
                    pass

    # 6. Enforce exact ownership, modes, and bottom-up backdated mtimes
    entries = meta.get("entries", [])
    files = [e for e in entries if e["kind"] == "file"]
    dirs = sorted(
        (e for e in entries if e["kind"] == "dir"),
        key=lambda e: len(e["abs_path"]),
        reverse=True,
    )
    for item in files + dirs:
        p = Path(item["abs_path"])
        if not p.exists():
            continue
        try:
            uid_v = int(item["uid"])
            gid_v = int(item["gid"])
            if syslog_uid is not None and syslog_adm_gid is not None and item["abs_path"] in (
                "/var/log/auth.log",
                "/var/log/syslog",
            ):
                uid_v, gid_v = syslog_uid, syslog_adm_gid
            os.chown(p, uid_v, gid_v)
        except OSError:
            pass
        try:
            os.chmod(p, int(item["mode"], 8))
        except OSError:
            pass
        try:
            ep = int(item["mtime_epoch"])
            os.utime(p, (ep, ep), follow_symlinks=False)
        except OSError:
            pass

    # 7. Native OpenSSH server policy (01- precedence beats Ubuntu 50-cloud-init.conf)
    sshd_dropin_dir = Path("/etc/ssh/sshd_config.d")
    sshd_dropin_dir.mkdir(parents=True, exist_ok=True)
    for stale_cfg in ("50-cloud-init.conf", "60-cloudimg-settings.conf"):
        (sshd_dropin_dir / stale_cfg).unlink(missing_ok=True)
    (sshd_dropin_dir / "01-host-policy.conf").write_text(
        "PermitRootLogin no\\n"
        "PasswordAuthentication yes\\n"
        "PubkeyAuthentication yes\\n"
        "KbdInteractiveAuthentication no\\n"
        "UsePAM yes\\n"
        "AllowTcpForwarding no\\n"
        "PermitTunnel no\\n"
        "X11Forwarding no\\n"
        "LogLevel VERBOSE\\n",
        encoding="utf-8",
    )
    host_keys = list(Path("/etc/ssh").glob("ssh_host_*_key"))
    if not host_keys:
        run(["ssh-keygen", "-A"], check=False)

    # 8. Enable auditd + udev + AppArmor + rsyslog + ssh
    run(["udevadm", "control", "--reload-rules"], check=False)
    run(["udevadm", "trigger"], check=False)
    if Path("/etc/apparmor.d/usr.sbin.rsyslogd").exists():
        run(["apparmor_parser", "-r", "/etc/apparmor.d/usr.sbin.rsyslogd"], check=False)
    if shutil.which("augenrules"):
        run(["augenrules", "--load"], check=False)
    run(["systemctl", "enable", "auditd", "rsyslog"], check=False)
    if subprocess.run(["service", "auditd", "restart"], check=False).returncode != 0:
        run(["pkill", "-HUP", "auditd"], check=False)
    run(["systemctl", "restart", "rsyslog"], check=False)
    run(["sshd", "-t"], check=True)
    run(["systemctl", "enable", "ssh"], check=False)
    run(["systemctl", "restart", "ssh.socket", "ssh.service"], check=False)
    run(["systemctl", "restart", "ssh"], check=False)

    # 9. Scrub provisioning staging directory
    shutil.rmtree(STAGE, ignore_errors=True)


if __name__ == "__main__":
    main()
'''
    return _assert_guest_stealth(script, "apply_overlay.py", extra_blocklist)


def _b64_gz(data: bytes) -> str:
    return base64.b64encode(_build_gzip_bytes(data, 0)).decode("ascii")


def _build_cloud_init_meta_data(
    host_spec: HostSpec,
    deployment_id: str,
    extra_blocklist: list[str] | None = None,
) -> str:
    digest = hashlib.sha256(f"{host_spec.fqdn}:{deployment_id}".encode("utf-8")).hexdigest()[:12]
    instance_id = f"i-{digest}"
    return _assert_guest_stealth(
        f"instance-id: {instance_id}\n"
        f"local-hostname: {host_spec.hostname}\n",
        "cloud-init/meta-data",
        extra_blocklist,
    )


def _build_cloud_init_user_data(
    inst: InstitutionContext,
    host_spec: HostSpec,
    files_for_stage: list[tuple[str, bytes, str, str]],
    *,
    extra_blocklist: list[str] | None = None,
) -> str:
    """Build `#cloud-config` user-data with gzip+b64 staged payload and clean scrub."""
    packages = [
        "openssh-server",
        "auditd",
        "audispd-plugins",
        "rsyslog",
        "git",
        "sqlite3",
        "python3",
        "vim",
        "nano",
        "tar",
        "gzip",
        "curl",
        "iproute2",
        "net-tools",
    ]

    lines: list[str] = [
        "#cloud-config",
        f"hostname: {host_spec.hostname}",
        f"fqdn: {host_spec.fqdn}",
        "manage_etc_hosts: false",
        "ssh_pwauth: true",
        f"timezone: {inst.timezone}",
        "package_update: true",
        "packages:",
        *[f"  - {pkg}" for pkg in packages],
        "write_files:",
    ]
    for target_path, raw_bytes, perms, encoding_mode in files_for_stage:
        if encoding_mode == "gzip+b64":
            payload_b64 = base64.b64encode(raw_bytes).decode("ascii")
            lines.extend([
                f"  - path: {target_path}",
                f"    permissions: '{perms}'",
                "    encoding: b64",
                f"    content: {payload_b64}",
            ])
        else:
            b64_gz = _b64_gz(raw_bytes)
            lines.extend([
                f"  - path: {target_path}",
                f"    permissions: '{perms}'",
                "    encoding: gzip+b64",
                f"    content: {b64_gz}",
            ])

    lines.extend([
        "runcmd:",
        "  - python3 /opt/.sys_stage/apply_overlay.py",
        "  - rm -rf /opt/.sys_stage /tmp/* /var/tmp/* /var/log/cloud-init* /var/lib/cloud/instance* /var/lib/cloud/data/* /var/lib/cloud/sem/* /root/.bash_history",
        "  - mkdir -p /etc/cloud && touch /etc/cloud/cloud-init.disabled",
        "  - journalctl --rotate && journalctl --vacuum-time=1s || true",
    ])
    return _assert_guest_stealth("\n".join(lines) + "\n", "cloud-init/user-data", extra_blocklist)


# ---------------------------------------------------------------------------
# Compiler
# ---------------------------------------------------------------------------

def compile_bundle(
    out_dir: str | Path,
    inst: InstitutionContext,
    cfg: SshGenConfig,
    host_spec: HostSpec,
    fs_manifest: FsManifest,
    audit: AuditManifest,
    *,
    reference_utc: datetime | None = None,
) -> Path:
    """Compile the SSH bundle (`overlay/`, `host_spec.json`, `metadata_manifest.json`, etc.)."""
    bundle_dir = Path(out_dir)
    overlay_dir = bundle_dir / "overlay"
    if bundle_dir.exists():
        shutil.rmtree(bundle_dir)
    overlay_dir.mkdir(parents=True, exist_ok=True)

    rng = make_rng(cfg.seed)
    anchor = (reference_utc or datetime.now(timezone.utc)).astimezone(timezone.utc)
    anchor_epoch = int(anchor.timestamp())
    is_raw_ablation = getattr(cfg, "ablation", "none") == "raw"

    # UID/GID lookup table
    uid_map: dict[str, tuple[int, int]] = {"root": (0, 0), "adm": (0, 4)}
    gid_by_group: dict[str, int] = {"root": 0, "adm": 4}
    for g in host_spec.groups:
        gid_by_group[g.name] = g.gid
    for u in host_spec.users:
        uid_map[u.username] = (u.uid, u.gid)
        gid_by_group[u.primary_group or u.username] = u.gid

    file_specs: dict[str, tuple[str, str, str, int]] = {}

    def _eff_epoch(days_ago: float, abs_path: str) -> int:
        if is_raw_ablation:
            return anchor_epoch
        return schedule_backdated_mtime(anchor, days_ago, abs_path, rng)

    def write_overlay(abs_path: str, content: str, owner: str, group: str, mode: str, days_ago: float) -> None:
        rel = abs_path.lstrip("/")
        target = overlay_dir / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
        ep = _eff_epoch(days_ago, abs_path)
        file_specs[rel] = (owner, group, normalize_octal_mode(mode), ep)

    # 1. /etc configs
    hosts_lines = ["# Institutional hosts table"] + [
        f"{h.ip:<16} {' '.join(h.hostnames)}" for h in host_spec.etc_hosts
    ]
    write_overlay("/etc/hostname", host_spec.hostname + "\n", "root", "root", "0644", float(cfg.history_span_days))
    write_overlay("/etc/hosts", "\n".join(hosts_lines) + "\n", "root", "root", "0644", float(cfg.history_span_days) - 1.2)
    write_overlay("/etc/motd", host_spec.motd.rstrip() + "\n", "root", "root", "0644", float(cfg.history_span_days) * 0.7)
    if not is_raw_ablation:
        write_overlay("/etc/issue", f"{host_spec.os_name} \\n \\l\n\n", "root", "root", "0644", float(cfg.history_span_days) * 0.8)

    cron_lines = [
        f"# /etc/cron.d/{audit.cron_file_name}",
        "SHELL=/bin/bash",
        "PATH=/usr/local/sbin:/usr/local/bin:/sbin:/bin:/usr/sbin:/usr/bin",
    ]
    for c in audit.cron_jobs:
        if c.comment:
            cron_lines.append(f"# {c.comment}")
        cron_lines.append(f"{c.schedule} {c.user} {c.command}")
    write_overlay(f"/etc/cron.d/{audit.cron_file_name}", "\n".join(cron_lines) + "\n", "root", "root", "0644", 32.4)

    sudo_lines = ["# Restricted operational sudo privileges"]
    for u in host_spec.users:
        if u.sudo_commands:
            sudo_lines.append(f"{u.username} ALL=(root) NOPASSWD: {', '.join(u.sudo_commands)}")
    write_overlay("/etc/sudoers.d/90-institutional", "\n".join(sudo_lines) + "\n", "root", "root", "0440", 48.1)

    # 2. User dotfiles, authorized_keys, keypairs, and .bash_history
    user_private_keys: dict[str, str] = {}
    for idx, u in enumerate(host_spec.users):
        write_overlay(
            f"{u.home_dir}/.bashrc",
            "HISTSIZE=2000\nHISTFILESIZE=4000\nalias ll='ls -alF'\nPS1='\\u@\\h:\\w\\$ '\n",
            u.username,
            u.primary_group or u.username,
            "0644",
            float(cfg.history_span_days) - 2.0,
        )
        write_overlay(
            f"{u.home_dir}/.profile",
            "if [ -n \"$BASH_VERSION\" ] && [ -f \"$HOME/.bashrc\" ]; then . \"$HOME/.bashrc\"; fi\n",
            u.username,
            u.primary_group or u.username,
            "0644",
            float(cfg.history_span_days) - 2.0,
        )
        ktype = "rsa" if (idx % 3 == 2) else "ed25519"
        priv_pem, pub_line = _generate_ssh_keypair(
            u.ssh_pubkey_comment or f"{u.username}@{inst.base_domain}",
            key_type=ktype,
        )
        if priv_pem:
            user_private_keys[u.username] = priv_pem
        write_overlay(
            f"{u.home_dir}/.ssh/authorized_keys",
            pub_line,
            u.username,
            u.primary_group or u.username,
            "0600",
            float(cfg.history_span_days) - 3.5,
        )
        if priv_pem and idx in (0, 2):
            key_name = f"id_{ktype}"
            write_overlay(
                f"{u.home_dir}/.ssh/{key_name}",
                priv_pem,
                u.username,
                u.primary_group or u.username,
                "0600",
                float(cfg.history_span_days) - 3.5,
            )
            write_overlay(
                f"{u.home_dir}/.ssh/{key_name}.pub",
                pub_line,
                u.username,
                u.primary_group or u.username,
                "0644",
                float(cfg.history_span_days) - 3.5,
            )
        hist_cmds = audit.bash_histories.get(u.username, ["ls -la", "exit"])
        write_overlay(
            f"{u.home_dir}/.bash_history",
            "\n".join(hist_cmds) + "\n",
            u.username,
            u.primary_group or u.username,
            "0600",
            0.5 + idx * 0.4,
        )

    # 3. FsManifest files (text + real SQLite / tar.gz binaries)
    for entry in fs_manifest.entries:
        rel = entry.path.lstrip("/")
        target = overlay_dir / rel
        ep = _eff_epoch(entry.age_days, entry.path)
        mode = normalize_octal_mode(entry.mode)
        if entry.file_type == "sqlite":
            ref_iso = datetime.fromtimestamp(ep, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            _build_sqlite_db(target, host_spec, ref_iso)
            file_specs[rel] = (entry.owner, entry.group, mode, ep)
        elif entry.file_type == "tar_gz":
            _build_targz_archive(target, host_spec, ep)
            file_specs[rel] = (entry.owner, entry.group, mode, ep)
        else:
            body = fs_manifest.file_contents.get(entry.path, f"# {entry.summary}\n")
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(body, encoding="utf-8")
            file_specs[rel] = (entry.owner, entry.group, mode, ep)

    # 4. Historical auth.log & syslog (+ rotated .1.gz archives under ageing)
    auth_txt = "\n".join(audit.auth_log_lines) + "\n"
    sys_txt = "\n".join(audit.syslog_lines) + "\n"
    write_overlay("/var/log/auth.log", auth_txt, "root", "adm", "0640", 0.5)
    write_overlay("/var/log/syslog", sys_txt, "root", "adm", "0640", 0.5)
    if not is_raw_ablation:
        for log_name, raw_txt in (("auth.log.1.gz", auth_txt), ("syslog.1.gz", sys_txt)):
            rot_ep = _eff_epoch(14.0, f"/var/log/{log_name}")
            rot_target = overlay_dir / "var/log" / log_name
            rot_target.parent.mkdir(parents=True, exist_ok=True)
            rot_target.write_bytes(_build_gzip_bytes(raw_txt.encode("utf-8"), rot_ep))
            file_specs[f"var/log/{log_name}"] = ("root", "adm", "0640", rot_ep)

    # 5. Compute directory + file metadata_manifest.json
    dir_max_epoch: dict[str, int] = {}
    for rel, (_o, _g, _m, ep) in file_specs.items():
        parent = posixpath.dirname(rel)
        while parent:
            dir_max_epoch[parent] = max(dir_max_epoch.get(parent, 0), ep)
            parent = posixpath.dirname(parent)

    meta_entries: list[MetadataEntry] = []
    for d_rel in sorted(dir_max_epoch.keys()):
        abs_d = "/" + d_rel
        owner, group, d_mode = "root", "root", "0755"
        for u in host_spec.users:
            if abs_d == u.home_dir:
                owner, group, d_mode = u.username, u.primary_group or u.username, "0750"
                break
            if abs_d == f"{u.home_dir}/.ssh":
                owner, group, d_mode = u.username, u.primary_group or u.username, "0700"
                break
            if abs_d.startswith(f"{u.home_dir}/"):
                owner, group, d_mode = u.username, u.primary_group or u.username, "0755"
                break
        uid, gid = uid_map.get(owner, (0, 0))
        gid = gid_by_group.get(group, gid)
        ep = dir_max_epoch[d_rel]
        os.utime(overlay_dir / d_rel, (ep, ep))
        meta_entries.append(
            MetadataEntry(
                path=d_rel,
                abs_path=abs_d,
                kind="dir",
                owner=owner,
                group=group,
                uid=uid,
                gid=gid,
                mode=d_mode,
                mtime_epoch=ep,
                mtime_iso=datetime.fromtimestamp(ep, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                size_bytes=0,
            )
        )

    for rel in sorted(file_specs.keys()):
        owner, group, f_mode, ep = file_specs[rel]
        uid, gid = uid_map.get(owner, (0, 0))
        gid = gid_by_group.get(group, gid)
        disk_p = overlay_dir / rel
        os.utime(disk_p, (ep, ep))
        meta_entries.append(
            MetadataEntry(
                path=rel,
                abs_path="/" + rel,
                kind="file",
                owner=owner,
                group=group,
                uid=uid,
                gid=gid,
                mode=f_mode,
                mtime_epoch=ep,
                mtime_iso=datetime.fromtimestamp(ep, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                size_bytes=disk_p.stat().st_size,
            )
        )

    honeyfile_paths = sorted(
        {entry.path for entry in fs_manifest.entries if entry.is_honeyfile}
    )
    metadata_manifest = MetadataManifest(
        deployment_id=cfg.deployment_id,
        os_profile=cfg.os_profile,
        arch=cfg.arch,
        log_transport=cfg.log_transport,
        virtio_port_name=cfg.virtio_port_name,
        immutable_audit=cfg.immutable_audit,
        ablation_mode=cfg.ablation,
        generated_reference_utc=anchor.strftime("%Y-%m-%dT%H:%M:%SZ"),
        honeyfile_paths=honeyfile_paths,
        entries=meta_entries,
    )

    # 6. Provisioning hashes + host-only credentials
    prov_users: list[dict[str, Any]] = []
    op_creds: list[dict[str, Any]] = []
    for u in host_spec.users:
        prov_users.append({
            "username": u.username,
            "full_name": u.full_name,
            "uid": u.uid,
            "gid": u.gid,
            "primary_group": u.primary_group or u.username,
            "groups": u.groups,
            "shell": u.shell,
            "home_dir": u.home_dir,
            "password_hash": sha512_crypt(u.password),
        })
        op_creds.append({
            "username": u.username,
            "password": u.password,
            "role": u.role,
            "email": u.email,
            "private_key_openssh": user_private_keys.get(u.username, ""),
        })

    git_repos_out: list[dict[str, Any]] = []
    for gr in audit.git_repos:
        commits_out = []
        for c in gr.commits:
            ep = schedule_backdated_mtime(anchor, c.days_ago, c.message, rng)
            commits_out.append({
                "author_name": c.author_name,
                "author_email": c.author_email,
                "timestamp_iso": datetime.fromtimestamp(ep, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "epoch": ep,
                "message": c.message,
            })
        git_repos_out.append({
            "repo_path": gr.repo_path,
            "owner": gr.owner,
            "group": gr.group,
            "default_branch": gr.default_branch,
            "remote_url": gr.remote_url,
            "commits": commits_out,
        })

    sanitized_host = host_spec.model_copy(deep=True)
    for u in sanitized_host.users:
        u.password = "<redacted-see-operator_credentials.json>"

    provisioning_payload = {
        "deployment_id": cfg.deployment_id,
        "os_profile": cfg.os_profile,
        "arch": cfg.arch,
        "log_transport": cfg.log_transport,
        "virtio_port_name": cfg.virtio_port_name,
        "remote_syslog_target": cfg.remote_syslog_target,
        "immutable_audit": cfg.immutable_audit,
        "hostname": host_spec.hostname,
        "fqdn": host_spec.fqdn,
        "timezone": inst.timezone,
        "groups": [g.model_dump() for g in host_spec.groups],
        "users": prov_users,
        "git_repos": git_repos_out,
    }

    write_json(bundle_dir / "host_spec.json", sanitized_host.model_dump())
    write_json(bundle_dir / "fs_manifest.json", fs_manifest.model_dump())
    write_json(bundle_dir / "audit_manifest.json", audit.model_dump())
    write_json(bundle_dir / "metadata_manifest.json", metadata_manifest.model_dump())
    write_json(bundle_dir / "provisioning.json", provisioning_payload)
    write_json(
        bundle_dir / "operator_credentials.json",
        {
            "deployment_id": cfg.deployment_id,
            "warning": "HOST-SIDE RESEARCH/VERIFICATION FILE ONLY — NEVER COPIED INTO VM IMAGE",
            "credentials": op_creds,
        },
    )

    # 7. VM Cloud-Init & Out-of-Band Telemetry Payload (guest-staged metadata stripped of study identifiers)
    payload_dir = bundle_dir / "payload"
    cloud_init_dir = bundle_dir / "cloud-init"
    payload_dir.mkdir(parents=True, exist_ok=True)
    cloud_init_dir.mkdir(parents=True, exist_ok=True)

    overlay_tar_path = payload_dir / "overlay.tar.gz"
    _build_overlay_tar_gz(overlay_dir, overlay_tar_path, anchor_epoch)

    audit_rules_txt = _build_audit_rules(
        honeyfile_paths, cfg.immutable_audit, arch=cfg.arch, extra_blocklist=cfg.extra_blocklist
    )
    audisp_syslog_txt = _build_audisp_syslog_conf(cfg.extra_blocklist)
    udev_rules_txt = _build_udev_rules(cfg.virtio_port_name, cfg.extra_blocklist)
    apparmor_txt = _build_apparmor_rsyslog_local(cfg.extra_blocklist)
    rsyslog_conf_txt = _build_rsyslog_conf(cfg)
    apply_script_txt = _build_apply_overlay_script(cfg.extra_blocklist)

    guest_prov = {
        "os_profile": cfg.os_profile,
        "arch": cfg.arch,
        "hostname": host_spec.hostname,
        "fqdn": host_spec.fqdn,
        "timezone": inst.timezone,
        "groups": [g.model_dump() for g in host_spec.groups],
        "users": prov_users,
        "git_repos": git_repos_out,
    }
    guest_meta = {
        "os_profile": cfg.os_profile,
        "entries": [e.model_dump() for e in meta_entries],
    }

    write_json(payload_dir / "provisioning.json", guest_prov)
    write_json(payload_dir / "metadata_manifest.json", guest_meta)
    (payload_dir / "audit_rules.conf").write_text(audit_rules_txt, encoding="utf-8")
    (payload_dir / "audisp-syslog.conf").write_text(audisp_syslog_txt, encoding="utf-8")
    (payload_dir / "99-virtio-udev.rules").write_text(udev_rules_txt, encoding="utf-8")
    (payload_dir / "apparmor-rsyslogd-local").write_text(apparmor_txt, encoding="utf-8")
    (payload_dir / "rsyslog-forward.conf").write_text(rsyslog_conf_txt, encoding="utf-8")
    (payload_dir / "apply_overlay.py").write_text(apply_script_txt, encoding="utf-8")

    # Fail-closed stealth & cliché check over host identity and every file in overlay/
    _assert_guest_stealth(host_spec.hostname, "host_spec.hostname", cfg.extra_blocklist)
    _assert_guest_stealth(host_spec.fqdn, "host_spec.fqdn", cfg.extra_blocklist)
    _assert_guest_stealth(host_spec.motd, "/etc/motd", cfg.extra_blocklist)
    for u in host_spec.users:
        _assert_guest_stealth(u.username, f"username:{u.username}", cfg.extra_blocklist)
    for disk_f in overlay_dir.rglob("*"):
        rel_str = disk_f.relative_to(overlay_dir).as_posix()
        _assert_guest_stealth(rel_str, f"overlay path {rel_str}", cfg.extra_blocklist)
        if disk_f.is_file():
            if disk_f.name != ".pgpass" and CLICHE_FILENAME_RE.search(disk_f.name):
                raise ValueError(f"Cliché filename in overlay/{rel_str}")
            if not disk_f.name.endswith((".sqlite", ".db", ".tar.gz", ".gz")):
                _assert_guest_stealth(
                    disk_f.read_text(encoding="utf-8", errors="replace"),
                    f"overlay/{rel_str}",
                    cfg.extra_blocklist,
                )

    staged_files: list[tuple[str, bytes, str, str]] = [
        ("/opt/.sys_stage/overlay.tar.gz", overlay_tar_path.read_bytes(), "0600", "gzip+b64"),
        ("/opt/.sys_stage/provisioning.json", json.dumps(guest_prov).encode("utf-8"), "0600", "text"),
        ("/opt/.sys_stage/metadata_manifest.json", json.dumps(guest_meta).encode("utf-8"), "0600", "text"),
        ("/opt/.sys_stage/apply_overlay.py", apply_script_txt.encode("utf-8"), "0700", "text"),
        ("/opt/.sys_stage/audit_rules.conf", audit_rules_txt.encode("utf-8"), "0600", "text"),
        ("/opt/.sys_stage/audisp-syslog.conf", audisp_syslog_txt.encode("utf-8"), "0600", "text"),
        ("/opt/.sys_stage/rsyslog-forward.conf", rsyslog_conf_txt.encode("utf-8"), "0600", "text"),
    ]
    if cfg.log_transport == "virtio-serial":
        staged_files.extend([
            ("/opt/.sys_stage/99-virtio-udev.rules", udev_rules_txt.encode("utf-8"), "0600", "text"),
            ("/opt/.sys_stage/apparmor-rsyslogd-local", apparmor_txt.encode("utf-8"), "0600", "text"),
        ])

    meta_data_txt = _build_cloud_init_meta_data(host_spec, cfg.deployment_id, cfg.extra_blocklist)
    user_data_txt = _build_cloud_init_user_data(
        inst,
        host_spec,
        staged_files,
        extra_blocklist=cfg.extra_blocklist,
    )
    (cloud_init_dir / "meta-data").write_text(meta_data_txt, encoding="utf-8")
    (cloud_init_dir / "user-data").write_text(user_data_txt, encoding="utf-8")

    print(
        f"  [SSH 4/4] Compiled VM bundle ({cfg.arch}, {cfg.log_transport}) -> {bundle_dir}"
    )
    return bundle_dir
