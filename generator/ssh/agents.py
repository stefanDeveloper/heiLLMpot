"""Multi-stage standalone LLM agents for the SSH honeypot pipeline.

Stages:
  1. ``HostAgent``: generates ``HostSpec`` (hostname, /etc/hosts, /etc/motd,
     groups GID >= 1000, users UID >= 1000, /etc/sudoers.d/ rules).
  2a. ``FsAgent``: two-pass workspace & honeyfile generator (``FsManifest`` +
     realistic file contents tailored to ``server_role`` and ``InstitutionContext``).
  2b. ``HistoryAgent`` & ``LogsAgent``: generates per-user ``.bash_history``
     (strictly matching ``bash_history_length``), ``/etc/cron.d/`` entries,
     backdated ``.git`` commit plans, and historical ``auth.log`` / ``syslog``.
  3. ``CriticAgent``: anti-cliché critic + programmatic referential integrity gate.
"""

from __future__ import annotations

import concurrent.futures
import hashlib
import json
import posixpath
import random
import re
import shlex
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from pydantic import BaseModel, Field

from ..shared.context import InstitutionContext
from ..shared.llm_client import SchemaLLMClient
from ..shared.utils import RESERVED_SYSTEM_USERS, make_rng, sanitize_username
from .config import SshGenConfig
from .schemas import (
    OS_PROFILES,
    AuditManifest,
    CronJobSpec,
    FsEntry,
    FsManifest,
    GitCommitSpec,
    GitRepoSpec,
    GroupSpec,
    HostEntry,
    HostSpec,
    UserSpec,
)

FORBIDDEN_STEALTH_TERMS: tuple[str, ...] = (
    "honeypot",
    "heillmpot",
    "honeybot",
    "decoy",
    "lure",
    "canary",
    "cowrie",
    "beelzebub",
    "ablation",
    "masterthesis",
    "masterarbeit",
)

_FORBIDDEN_SUBSTR_RE = re.compile(
    r"(?:honeypot|heillmpot|honeybot|cowrie|beelzebub|masterthesis|masterarbeit)",
    re.IGNORECASE,
)
_FORBIDDEN_TOKEN_RE = re.compile(
    r"(?:^|[\W_])(?:decoy|lure|canary|ablation)s?(?:$|[\W_])",
    re.IGNORECASE,
)
API_KEY_PREFIX_RE = re.compile(
    r"\b(?:sk-[A-Za-z0-9_-]{8,}|AIza[0-9A-Za-z_-]{10,}|ghp_[A-Za-z0-9]{10,})\b"
)
LLM_METATEXT_RE = re.compile(
    r"(?:as an ai(?: language model)?|here is a\b|certainly!|```|\[COMPANY\]|\bTODO\b|\bINSERT_[A-Z0-9_]*)",
    re.IGNORECASE,
)

CLICHE_FILENAME_RE = re.compile(
    r"(?:^|[/_.-])(passwords?|passwd_bak|secrets?|secret_admin|secret_flag|flag|ctf|"
    r"honeypot|heillmpot|honeybot|decoy|lure|canary|cowrie|beelzebub|hackme|credentials|"
    r"admin_pass|root_key|id_rsa_root|todo_pass|admin123|testuser)(?:[._-]|$)",
    re.IGNORECASE,
)

CLICHE_CONTENT_RE = re.compile(
    r"(flag\{[^}\n]{1,80}\}|ctf\{[^}\n]{1,80}\}|\b(?:john|jane)\s+doe\b|\bacme\s+corp\b|"
    r"example\.(?:com|org|net)|\btestuser\b|\badmin123\b|super_secret_password|"
    r"lorem ipsum dolor sit amet|i cannot fulfill this request|hack_the_planet)",
    re.IGNORECASE,
)


def scan_guest_text(text: str, extra_blocklist: list[str] | None = None) -> list[str]:
    """Return list of stealth, placeholder, cliché, or secret-prefix findings in guest text."""
    findings: list[str] = []
    if not text:
        return findings
    m = _FORBIDDEN_SUBSTR_RE.search(text)
    if m:
        findings.append(f"forbidden_term:{m.group(0)}")
    m = _FORBIDDEN_TOKEN_RE.search(text)
    if m:
        findings.append(f"forbidden_term:{m.group(0).strip('_ ')}")
    m = API_KEY_PREFIX_RE.search(text)
    if m:
        findings.append(f"api_key_prefix:{m.group(0)[:10]}...")
    m = LLM_METATEXT_RE.search(text)
    if m:
        findings.append(f"llm_metatext:{m.group(0)}")
    m = CLICHE_CONTENT_RE.search(text)
    if m:
        findings.append(f"cliche:{m.group(0)}")
    for custom in extra_blocklist or []:
        term = custom.strip()
        if term and re.search(re.escape(term), text, re.IGNORECASE):
            findings.append(f"blocklist:{term}")
    return findings

STANDARD_OS_PATHS = frozenset({
    "/", "/bin", "/usr/bin", "/usr/sbin", "/usr/local/bin", "/etc",
    "/etc/os-release", "/etc/hosts", "/etc/hostname", "/etc/passwd", "/etc/group",
    "/etc/motd", "/etc/crontab", "/var/log", "/var/log/auth.log", "/var/log/syslog",
    "/var/backups", "/opt", "/srv", "/tmp", "/dev/null",
})

_ROLE_SUBDIR_THEMES: dict[str, dict[str, Any]] = {
    "bastion": {
        "host_prefix": "bastion",
        "opt_dir": "/opt/ops-tools",
        "tools": ["ssh-audit-check", "tunnel-inventory", "cert-expiry"],
        "subdirs": ["scripts", "inventory", "notes", "keys"],
    },
    "internal-compute": {
        "host_prefix": "compute",
        "opt_dir": "/opt/compute-jobs",
        "tools": ["worker-health", "queue-drain", "metrics-sync"],
        "subdirs": ["jobs", "scripts", "configs", "notes"],
    },
    "backup-node": {
        "host_prefix": "backup",
        "opt_dir": "/opt/backup-runner",
        "tools": ["pg-snapshot", "rsync-verify", "retention-prune"],
        "subdirs": ["manifests", "scripts", "reports", "archives"],
    },
    "dev-staging": {
        "host_prefix": "staging",
        "opt_dir": "/opt/staging-svc",
        "tools": ["deploy-stage", "seed-check", "log-tail"],
        "subdirs": ["projects", "scripts", "configs", "notes"],
    },
    "db-host": {
        "host_prefix": "db01",
        "opt_dir": "/opt/pg-maint",
        "tools": ["vacuum-check", "wal-archive", "replica-lag"],
        "subdirs": ["queries", "scripts", "exports", "notes"],
    },
}

_STAFF_POOL: dict[str, list[tuple[str, str, str]]] = {
    "DE": [
        ("mweber", "Markus Weber", "sysadmin"),
        ("akeller", "Anna Keller", "developer"),
        ("lbrandt", "Lukas Brandt", "operator"),
        ("sneumann", "Sabine Neumann", "researcher"),
        ("tkrause", "Thomas Krause", "developer"),
        ("kbraun", "Katrin Braun", "analyst"),
        ("fbecker", "Felix Becker", "operator"),
        ("mrichter", "Miriam Richter", "engineer"),
    ],
    "CH": [
        ("tmeier", "Tobias Meier", "sysadmin"),
        ("lhofmann", "Laura Hofmann", "developer"),
        ("pwidmer", "Pascal Widmer", "operator"),
        ("nberger", "Nina Berger", "engineer"),
        ("dkeller", "David Keller", "analyst"),
    ],
    "DEFAULT": [
        ("mchen", "Marcus Chen", "sysadmin"),
        ("erodriguez", "Elena Rodriguez", "developer"),
        ("dpatel", "Dev Patel", "operator"),
        ("khansen", "Kristin Hansen", "researcher"),
        ("jwilson", "Jordan Wilson", "engineer"),
        ("akim", "Alice Kim", "analyst"),
        ("rpatterson", "Ryan Patterson", "developer"),
        ("lchen", "Lucas Chen", "operator"),
    ],
}


_DEFAULT_SUDO_COMMANDS = [
    "/usr/bin/systemctl status *",
    "/usr/bin/journalctl -n 100 *",
]


def _short_hash(seed_str: str, length: int = 12) -> str:
    return hashlib.sha256(seed_str.encode("utf-8")).hexdigest()[:length]


def _make_password(username: str, org: str, weak: bool, rng: random.Random) -> str:
    token = re.sub(r"[^A-Za-z]", "", org)[:5].capitalize() or "Infra"
    if weak:
        year = rng.choice(["2024", "2025", "2026"])
        return f"{token}-{year}!"
    digest = _short_hash(f"{org}:{username}:{rng.randint(1, 999999)}", 8)
    return f"{token}#{digest}!{rng.randint(10, 99)}"


# ---------------------------------------------------------------------------
# LLM response helper schemas
# ---------------------------------------------------------------------------

class _LlmHostOutput(BaseModel):
    hostname: str
    motd: str
    groups: list[str] = Field(default_factory=list)
    users: list[dict[str, Any]] = Field(default_factory=list)
    etc_hosts: list[HostEntry] = Field(default_factory=list)


class _LlmFsManifestOutput(BaseModel):
    entries: list[FsEntry] = Field(default_factory=list)


class _LlmFileContentsOutput(BaseModel):
    files: dict[str, str] = Field(default_factory=dict)


class _LlmHistoryOutput(BaseModel):
    bash_histories: dict[str, list[str]] = Field(default_factory=dict)
    cron_jobs: list[CronJobSpec] = Field(default_factory=list)


# ---------------------------------------------------------------------------
# Stage 1: Host & Account Spec Agent
# ---------------------------------------------------------------------------

class HostAgent:
    """Generates `host_spec.json` strictly from `InstitutionContext` + `SshGenConfig`."""

    def run(
        self,
        inst: InstitutionContext,
        cfg: SshGenConfig,
        llm: SchemaLLMClient | None = None,
    ) -> HostSpec:
        rng = make_rng(cfg.seed)
        baseline = self._build_baseline(inst, cfg, rng)
        if llm is None:
            return baseline

        prompt = (
            f"Design a realistic Linux host specification for {inst.organization_name} "
            f"({inst.sector}, location={inst.location}, domain={inst.domain}).\n"
            f"Server role: {cfg.server_role}\n"
            f"OS profile (LOCKED): {baseline.os_name} ({baseline.ssh_banner})\n"
            f"Need {cfg.num_groups} Unix groups and {cfg.num_users} realistic staff usernames "
            f"following naming convention: {inst.naming_convention}.\n"
            f"Respond ONLY with JSON matching: "
            f'{{"hostname": "short-label", "motd": "2-4 plain lines", '
            f'"groups": ["ops", ...], '
            f'"users": [{{"username": "...", "full_name": "...", "role": "..."}}], '
            f'"etc_hosts": [{{"ip": "10.x.x.x", "hostnames": ["fqdn", "short"]}}]}}'
        )
        try:
            out = llm.generate_structured(
                prompt,
                _LlmHostOutput,
                model=cfg.reasoning_model or cfg.model,
                temperature=cfg.temperature,
            )
            short_host = re.sub(r"[^a-z0-9-]", "-", out.hostname.lower().split(".")[0]).strip("-")[:28]
            if short_host:
                baseline.hostname = short_host
                baseline.fqdn = f"{short_host}.{inst.base_domain}"
            if out.motd.strip() and not CLICHE_CONTENT_RE.search(out.motd):
                baseline.motd = out.motd.rstrip() + "\n"

            if len(out.groups) >= 2:
                groups: list[GroupSpec] = []
                seen_g: set[str] = set()
                for idx, g in enumerate(out.groups[: cfg.num_groups]):
                    gname = sanitize_username(g, f"grp{idx}")
                    if gname not in seen_g:
                        seen_g.add(gname)
                        groups.append(GroupSpec(name=gname, gid=1100 + len(groups)))
                while len(groups) < cfg.num_groups:
                    fallback_g = f"team{len(groups) + 1}"
                    groups.append(GroupSpec(name=fallback_g, gid=1100 + len(groups)))
                baseline.groups = groups

            if len(out.users) >= 2:
                users: list[UserSpec] = []
                seen_u: set[str] = set()
                group_names = [g.name for g in baseline.groups]
                for idx, item in enumerate(out.users[: cfg.num_users]):
                    uname = sanitize_username(str(item.get("username", "")), f"staff{idx + 1}")
                    if uname in seen_u:
                        continue
                    seen_u.add(uname)
                    uid = 1050 + len(users)
                    sec_group = group_names[len(users) % len(group_names)]
                    has_sudo = len(users) < cfg.num_sudo_users
                    weak = cfg.allow_weak_test_credentials and len(users) == 1
                    users.append(
                        UserSpec(
                            username=uname,
                            full_name=str(item.get("full_name") or uname),
                            email=f"{uname}@{inst.base_domain}",
                            role=str(item.get("role") or "staff"),
                            uid=uid,
                            gid=uid,
                            primary_group=uname,
                            groups=[sec_group, "adm"] if has_sudo else [sec_group],
                            shell="/bin/bash",
                            home_dir=f"/home/{uname}",
                            password=_make_password(uname, inst.organization_name, weak, rng),
                            auth_methods=list(cfg.auth_methods),
                            sudo_commands=list(_DEFAULT_SUDO_COMMANDS) if has_sudo else [],
                            ssh_pubkey_comment=f"{uname}@ws.{inst.base_domain}",
                        )
                    )
                # Fill remaining count from baseline if LLM returned fewer
                for bu in baseline.users:
                    if len(users) >= cfg.num_users:
                        break
                    if bu.username not in seen_u:
                        uid = 1050 + len(users)
                        bu.uid = uid
                        bu.gid = uid
                        bu.sudo_commands = (
                            list(_DEFAULT_SUDO_COMMANDS) if len(users) < cfg.num_sudo_users else []
                        )
                        users.append(bu)
                        seen_u.add(bu.username)
                baseline.users = users[: cfg.num_users]

            if out.etc_hosts:
                extra = [
                    h for h in out.etc_hosts
                    if h.ip not in {"127.0.0.1", "127.0.1.1"} and not any("example.com" in n for n in h.hostnames)
                ]
                if extra:
                    baseline.etc_hosts = baseline.etc_hosts[:3] + extra[:5]
        except Exception as exc:
            print(f"  [warn] HostAgent LLM fallback: {exc}")

        return baseline

    def _build_baseline(
        self, inst: InstitutionContext, cfg: SshGenConfig, rng: random.Random
    ) -> HostSpec:
        os_meta = OS_PROFILES[cfg.os_profile]
        role_meta = _ROLE_SUBDIR_THEMES[cfg.server_role]
        prefix = role_meta["host_prefix"]
        node_num = rng.randint(1, 4)
        hostname = f"{prefix}-{node_num:02d}"
        fqdn = f"{hostname}.{inst.base_domain}"
        subnet = f"10.{rng.randint(12, 48)}.{rng.randint(4, 30)}"
        internal_ip = f"{subnet}.{rng.randint(15, 60)}"

        default_group_names = [
            "ops",
            "developers",
            "backups",
            "research",
            "auditors",
            "infra",
            "analytics",
            "support",
            "platform",
            "devops",
        ][: cfg.num_groups]
        groups = [
            GroupSpec(name=sanitize_username(g, f"grp{i}"), gid=1100 + i)
            for i, g in enumerate(default_group_names)
        ]

        pool = list(_STAFF_POOL.get(inst.country.upper(), _STAFF_POOL["DEFAULT"]))
        while len(pool) < cfg.num_users:
            idx = len(pool) + 1
            pool.append((f"staff{idx:02d}", f"Staff Member {idx}", "operator"))

        users: list[UserSpec] = []
        for i in range(cfg.num_users):
            uname, full_name, role = pool[i]
            uname = sanitize_username(uname, f"user{i + 1}")
            uid = 1050 + i
            has_sudo = i < cfg.num_sudo_users
            weak = cfg.allow_weak_test_credentials and (i == 1 or cfg.num_users == 2)
            sec_grp = groups[i % len(groups)].name
            users.append(
                UserSpec(
                    username=uname,
                    full_name=full_name,
                    email=f"{uname}@{inst.base_domain}",
                    role=role,
                    uid=uid,
                    gid=uid,
                    primary_group=uname,
                    groups=[sec_grp, "adm"] if has_sudo else [sec_grp],
                    shell="/bin/bash",
                    home_dir=f"/home/{uname}",
                    password=_make_password(uname, inst.organization_name, weak, rng),
                    auth_methods=list(cfg.auth_methods),
                    sudo_commands=list(_DEFAULT_SUDO_COMMANDS) if has_sudo else [],
                    ssh_pubkey_comment=f"{uname}@ws.{inst.base_domain}",
                )
            )

        motd = (
            f"{os_meta['os_name']} ({fqdn})\n"
            f"Organization : {inst.organization_name} — {inst.primary_department}\n"
            f"Role         : {cfg.server_role} ({internal_ip})\n"
            f"Authorized institutional access only. Operational changes tracked in internal git.\n"
        )

        etc_hosts = [
            HostEntry(ip="127.0.0.1", hostnames=["localhost"]),
            HostEntry(ip="127.0.1.1", hostnames=[fqdn, hostname]),
            HostEntry(ip=internal_ip, hostnames=[fqdn, hostname]),
            HostEntry(ip=f"{subnet}.10", hostnames=[f"ldap.internal.{inst.base_domain}", "ldap01"]),
            HostEntry(ip=f"{subnet}.12", hostnames=[f"git.internal.{inst.base_domain}", "git01"]),
            HostEntry(ip=f"{subnet}.20", hostnames=[f"backup01.internal.{inst.base_domain}", "backup01"]),
        ]

        return HostSpec(
            deployment_id=cfg.deployment_id,
            organization_name=inst.organization_name,
            domain=inst.domain,
            hostname=hostname,
            fqdn=fqdn,
            internal_ip=internal_ip,
            subnet_cidr=f"{subnet}.0/24",
            os_profile=cfg.os_profile,
            os_name=os_meta["os_name"],
            os_id=os_meta["os_id"],
            os_version_id=os_meta["os_version_id"],
            os_codename=os_meta["os_codename"],
            kernel_release_hint=os_meta["kernel_hint"],
            ssh_banner=os_meta["ssh_banner"],
            server_role=cfg.server_role,
            motd=motd,
            etc_hosts=etc_hosts,
            groups=groups,
            users=users,
        )


# ---------------------------------------------------------------------------
# Stage 2a: Workspace & Honeyfile Agent (Two-Pass)
# ---------------------------------------------------------------------------

class FsAgent:
    """Two-pass filesystem manifest + realistic file content generator."""

    def run(
        self,
        inst: InstitutionContext,
        cfg: SshGenConfig,
        host_spec: HostSpec,
        llm: SchemaLLMClient | None = None,
    ) -> FsManifest:
        rng = make_rng(cfg.seed)
        manifest = self._build_baseline_fs(inst, cfg, host_spec, rng)

        if llm is None:
            return manifest

        # Pass 1: Ask LLM to enrich/customize up to 8 additional entries
        users_info = [{"username": u.username, "role": u.role, "home": u.home_dir} for u in host_spec.users]
        prompt1 = (
            f"Propose 6 realistic operational files for {host_spec.fqdn} ({inst.organization_name}, "
            f"role={cfg.server_role}). Users: {json.dumps(users_info)}.\n"
            f"Max subdir depth inside /home/<user>/: {cfg.dir_depth}. "
            f"Age in days must span 2 to {cfg.history_span_days}.\n"
            f"FORBIDDEN filenames: passwords.txt, secret.txt, flag.txt, admin123.\n"
            f"Respond ONLY with JSON: {{\"entries\": [{{\"path\": \"/home/...\", \"owner\": \"...\", "
            f"\"group\": \"...\", \"mode\": \"0644\", \"file_type\": \"script|python|sql|config|markdown|csv|text\", "
            f"\"age_days\": 23.4, \"summary\": \"...\", \"is_honeyfile\": false}}]}}"
        )
        valid_owners = {u.username for u in host_spec.users}
        existing = {e.path for e in manifest.entries}
        added: list[FsEntry] = []
        try:
            res1 = llm.generate_structured(prompt1, _LlmFsManifestOutput, model=cfg.model, temperature=cfg.temperature)
            for e in res1.entries[:8]:
                if e.path not in existing and e.owner in valid_owners and e.path.startswith(("/home/", "/opt/", "/srv/")):
                    e.age_days = min(float(cfg.history_span_days), max(1.5, e.age_days))
                    manifest.entries.append(e)
                    existing.add(e.path)
                    if e.file_type not in ("sqlite", "tar_gz"):
                        added.append(e)
        except Exception as exc:
            print(f"  [warn] FsAgent pass-1 LLM fallback: {exc}")

        if added:
            prompt2 = (
                f"Generate terse, realistic contents for these files on {host_spec.fqdn} ({inst.organization_name}):\n"
                f"{json.dumps([e.model_dump() for e in added])}\n"
                f"Respond ONLY with JSON: {{\"files\": {{\"/path\": \"content...\"}}}}"
            )
            try:
                res2 = llm.generate_structured(prompt2, _LlmFileContentsOutput, model=cfg.model, temperature=cfg.temperature)
                for e in added:
                    body = res2.files.get(e.path)
                    manifest.file_contents[e.path] = (
                        body if isinstance(body, str) and body.strip() else f"# {e.summary}\n"
                    )
            except Exception as exc:
                print(f"  [warn] FsAgent pass-2 LLM fallback: {exc}")
                for e in added:
                    manifest.file_contents[e.path] = f"# {e.summary}\n# Host: {host_spec.fqdn}\n"

        return manifest

    def _build_baseline_fs(
        self,
        inst: InstitutionContext,
        cfg: SshGenConfig,
        host_spec: HostSpec,
        rng: random.Random,
    ) -> FsManifest:
        role_meta = _ROLE_SUBDIR_THEMES[cfg.server_role]
        opt_dir = role_meta["opt_dir"]
        tools: list[str] = role_meta["tools"]
        subdirs: list[str] = role_meta["subdirs"]
        span = float(cfg.history_span_days)
        base_dom = inst.base_domain
        entries: list[FsEntry] = []
        contents: dict[str, str] = {}

        def add_file(
            path: str,
            owner: str,
            group: str,
            mode: str,
            ftype: str,
            age_days: float,
            summary: str,
            body: str = "",
            honey: bool = False,
        ) -> None:
            bounded_age = round(min(span, max(0.8, age_days)), 2)
            entries.append(
                FsEntry(
                    path=path,
                    owner=owner,
                    group=group,
                    mode=mode,
                    file_type=ftype,  # type: ignore[arg-type]
                    age_days=bounded_age,
                    summary=summary,
                    is_honeyfile=honey,
                )
            )
            if ftype not in ("sqlite", "tar_gz"):
                contents[path] = body

        admin = host_spec.users[0]

        # Shared /opt scripts referenced by cron jobs
        for idx, tool in enumerate(tools):
            script_path = f"{opt_dir}/bin/{tool}.sh"
            add_file(
                script_path,
                admin.username,
                admin.primary_group,
                "0750",
                "script",
                rng.uniform(span * 0.25, span * 0.9),
                f"{cfg.server_role} operational helper: {tool}",
                (
                    "#!/usr/bin/env bash\n"
                    "set -euo pipefail\n"
                    f"# {inst.organization_name} — {tool} ({host_spec.fqdn})\n"
                    f"LOG_TAG=\"{tool}\"\n"
                    "date -u '+%Y-%m-%dT%H:%M:%SZ' >/dev/null\n"
                    "exit 0\n"
                ),
            )

        # Optional nested depth prefix when dir_depth >= 3
        nest_suffix = "ops/active" if cfg.dir_depth >= 4 else ("active" if cfg.dir_depth >= 3 else "")

        for u_idx, u in enumerate(host_spec.users):
            age_base = rng.uniform(span * 0.4, span * 0.95)
            user_files = 0

            # 1. .ssh/config & .ssh/known_hosts
            add_file(
                f"{u.home_dir}/.ssh/config",
                u.username,
                u.primary_group,
                "0600",
                "ssh_config",
                age_base - 4.2,
                "Internal SSH client host aliases",
                (
                    f"Host git01\n"
                    f"    HostName git.internal.{base_dom}\n"
                    f"    User git\n"
                    f"    Port 22\n\n"
                    f"Host backup01\n"
                    f"    HostName backup01.internal.{base_dom}\n"
                    f"    User {u.username}\n"
                    f"    Port 22\n"
                ),
                honey=(u_idx == 0),
            )
            user_files += 1

            if getattr(cfg, "ablation", "none") != "raw":
                add_file(
                    f"{u.home_dir}/.ssh/known_hosts",
                    u.username,
                    u.primary_group,
                    "0600",
                    "known_hosts",
                    age_base - 6.1,
                    "Internal SSH known_hosts",
                    f"git.internal.{base_dom} ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI{_short_hash(base_dom, 32)}\n",
                )
                user_files += 1

            # 2. Realistic operational artifacts per user up to files_per_user
            sub0 = f"{subdirs[0]}/{nest_suffix}".strip("/")
            sub1 = subdirs[1 % len(subdirs)]
            sub2 = subdirs[2 % len(subdirs)]

            templates: list[tuple[str, str, str, str, str, bool]] = [
                (
                    f"{u.home_dir}/{sub0}/service_check.py",
                    "0750",
                    "python",
                    "Local host health check utility",
                    (
                        f'"""Health check helper for {host_spec.fqdn}."""\n\n'
                        "import socket\n\n"
                        "def check_port(port: int) -> bool:\n"
                        "    with socket.socket() as s:\n"
                        "        s.settimeout(1.0)\n"
                        "        return s.connect_ex(('127.0.0.1', port)) == 0\n"
                    ),
                    False,
                ),
                (
                    f"{u.home_dir}/{sub1}/runbook_notes.md",
                    "0640",
                    "markdown",
                    "Operational runbook and maintenance notes",
                    (
                        f"# {host_spec.hostname} ({cfg.server_role}) Runbook\n\n"
                        f"- Department: {inst.primary_department}\n"
                        f"- Tools directory: `{opt_dir}/bin/`\n"
                        f"- Internal Git: `git.internal.{base_dom}`\n"
                    ),
                    False,
                ),
                (
                    f"{u.home_dir}/{sub2}/inventory_export.csv",
                    "0640",
                    "csv",
                    "Host & staff inventory CSV",
                    "username,email,role,department\n"
                    + "\n".join(
                        f"{m.username},{m.email},{m.role},{inst.primary_department}"
                        for m in host_spec.users
                    )
                    + "\n",
                    False,
                ),
                (
                    f"{u.home_dir}/{sub2}/local_cache.sqlite",
                    "0640",
                    "sqlite",
                    "Local SQLite cache of operational tasks",
                    "",
                    False,
                ),
                (
                    f"{u.home_dir}/{sub2}/etc_snapshot.tar.gz",
                    "0640",
                    "tar_gz",
                    "Archived configuration backup",
                    "",
                    False,
                ),
                (
                    f"{u.home_dir}/{sub1}/audit_queries.sql",
                    "0644",
                    "sql",
                    "Read-only diagnostic SQL query",
                    (
                        f"-- Diagnostic report for {inst.organization_name}\n"
                        "SELECT username, role, last_login_at\n"
                        "FROM internal_directory\n"
                        "ORDER BY last_login_at DESC LIMIT 25;\n"
                    ),
                    False,
                ),
                (
                    f"{u.home_dir}/{sub0}/staging_sync.ini",
                    "0600",
                    "config",
                    "Internal staging API configuration",
                    (
                        "[internal_api]\n"
                        f"endpoint = https://api.internal.{base_dom}\n"
                        f"service_user = {u.email}\n"
                        f"token = tok_{_short_hash(u.username + ':' + base_dom, 20)}\n"
                    ),
                    True,
                ),
            ]

            for rel_path, mode, ftype, summ, body, honey in templates:
                if user_files >= cfg.files_per_user:
                    break
                add_file(
                    rel_path,
                    u.username,
                    u.primary_group,
                    mode,
                    ftype,
                    rng.uniform(2.0, span * 0.85),
                    summ,
                    body,
                    honey=honey,
                )
                user_files += 1

            while user_files < cfg.files_per_user:
                idx = user_files + 1
                add_file(
                    f"{u.home_dir}/{sub1}/shift_log_{idx:02d}.txt",
                    u.username,
                    u.primary_group,
                    "0644",
                    "text",
                    rng.uniform(2.0, span * 0.85),
                    f"Shift handover note #{idx}",
                    f"[{host_spec.hostname}] Routine maintenance check #{idx} completed by {u.username}.\n",
                )
                user_files += 1

        return FsManifest(entries=entries, file_contents=contents)


# ---------------------------------------------------------------------------
# Stage 2b: Operational History & Logs Agents
# ---------------------------------------------------------------------------

class HistoryAgent:
    """Generates per-user `.bash_history` (strictly == bash_history_length), crons, and Git plan."""

    def run(
        self,
        inst: InstitutionContext,
        cfg: SshGenConfig,
        host_spec: HostSpec,
        fs_manifest: FsManifest,
        llm: SchemaLLMClient | None = None,
    ) -> AuditManifest:
        rng = make_rng(cfg.seed)
        audit = self._build_baseline_history(inst, cfg, host_spec, fs_manifest, rng)
        if llm is None:
            return audit

        known_paths = sorted(e.path for e in fs_manifest.entries)[:40]
        prompt = (
            f"Generate realistic bash_histories (target {cfg.bash_history_length} commands per user) "
            f"and {cfg.num_cron_jobs} cron jobs for {host_spec.fqdn} ({cfg.server_role}).\n"
            f"Users: {[u.username for u in host_spec.users]}\n"
            f"Known files (ONLY reference files from this list or standard /etc, /var/log paths):\n"
            f"{json.dumps(known_paths)}\n"
            f"Respond ONLY with JSON: {{\"bash_histories\": {{\"user\": [\"cmd1\", ...]}}, "
            f"\"cron_jobs\": [{{\"schedule\": \"15 3 * * *\", \"user\": \"...\", \"command\": \"...\", \"comment\": \"...\"}}]}}"
        )
        try:
            out = llm.generate_structured(prompt, _LlmHistoryOutput, model=cfg.model, temperature=cfg.temperature)
            for u in host_spec.users:
                cmds = out.bash_histories.get(u.username)
                if cmds and len(cmds) >= 15:
                    audit.bash_histories[u.username] = self._fit_history_length(
                        [c.strip() for c in cmds if c.strip()],
                        cfg.bash_history_length,
                        u.home_dir,
                        rng,
                    )
            valid_users = {u.username for u in host_spec.users} | {"root"}
            valid_crons = [
                c for c in out.cron_jobs
                if len(c.schedule.split()) == 5 and c.user in valid_users and c.command.startswith("/")
            ]
            if valid_crons and cfg.num_cron_jobs > 0:
                audit.cron_jobs = valid_crons[: cfg.num_cron_jobs]
        except Exception as exc:
            print(f"  [warn] HistoryAgent LLM fallback: {exc}")

        return audit

    @staticmethod
    def _fit_history_length(
        cmds: list[str], target_len: int, home_dir: str, rng: random.Random
    ) -> list[str]:
        filler = [
            "uptime",
            "df -h",
            "free -m",
            "ss -tulpn",
            "ps aux",
            f"ls -la {home_dir}",
            "date -u",
            "cat /etc/hosts",
            "tail -n 20 /var/log/auth.log",
            "who",
        ]
        while len(cmds) < target_len:
            cmds.insert(max(0, len(cmds) - 1), rng.choice(filler))
        return cmds[:target_len]

    def _build_baseline_history(
        self,
        inst: InstitutionContext,
        cfg: SshGenConfig,
        host_spec: HostSpec,
        fs_manifest: FsManifest,
        rng: random.Random,
    ) -> AuditManifest:
        role_meta = _ROLE_SUBDIR_THEMES[cfg.server_role]
        opt_dir = role_meta["opt_dir"]
        tools = role_meta["tools"]

        by_owner: dict[str, list[str]] = {u.username: [] for u in host_spec.users}
        for e in fs_manifest.entries:
            if e.owner in by_owner and not e.path.endswith("known_hosts"):
                by_owner[e.owner].append(e.path)

        histories: dict[str, list[str]] = {}
        for u in host_spec.users:
            cmds = [
                "whoami",
                "uname -a",
                "cat /etc/os-release",
                "uptime",
                "df -h",
                "free -m",
                "ip -br a",
                "ss -tulpn",
                "cat /etc/hosts",
                "tail -n 25 /var/log/auth.log",
                "tail -n 25 /var/log/syslog",
            ]
            for p in by_owner.get(u.username, []):
                if p.endswith(".sh"):
                    cmds.extend([f"ls -l {p}", f"bash -n {p}"])
                elif p.endswith(".py"):
                    cmds.extend([f"head -n 20 {p}", f"python3 -m py_compile {p}"])
                elif p.endswith((".md", ".ini", ".sql", ".csv", ".txt")) or p.endswith("/.ssh/config"):
                    cmds.extend([f"cat {p}", f"wc -l {p}"])
                elif p.endswith(".sqlite"):
                    cmds.append(f"sqlite3 {p} '.tables'")
                elif p.endswith(".tar.gz"):
                    cmds.append(f"tar -tzf {p} | head")
            if cfg.include_git_repos:
                cmds.extend([f"cd {opt_dir}", "git status", "git log --oneline -n 5"])
            cmds.append("exit")
            histories[u.username] = self._fit_history_length(
                cmds, cfg.bash_history_length, u.home_dir, rng
            )

        admin = host_spec.users[0]
        cron_jobs: list[CronJobSpec] = []
        for idx in range(cfg.num_cron_jobs):
            tool = tools[idx % len(tools)]
            cron_jobs.append(
                CronJobSpec(
                    schedule=f"{(idx * 17 + 5) % 60} {(idx * 3 + 2) % 24} * * *",
                    user=admin.username if idx > 0 else "root",
                    command=f"{opt_dir}/bin/{tool}.sh >/dev/null 2>&1",
                    comment=f"Scheduled {tool} check",
                )
            )

        git_repos: list[GitRepoSpec] = []
        if cfg.include_git_repos:
            commits: list[GitCommitSpec] = []
            span = float(cfg.history_span_days)
            for idx in range(6):
                author = host_spec.users[idx % len(host_spec.users)]
                days_ago = round(span * (0.9 - idx * 0.14), 1)
                commits.append(
                    GitCommitSpec(
                        author_name=author.full_name,
                        author_email=author.email,
                        days_ago=max(2.0, days_ago),
                        message=f"Update {cfg.server_role} helper scripts ({tools[idx % len(tools)]})",
                    )
                )
            git_repos.append(
                GitRepoSpec(
                    repo_path=opt_dir,
                    owner=admin.username,
                    group=admin.primary_group,
                    default_branch="main",
                    remote_url=f"ssh://git@git.internal.{inst.base_domain}/{cfg.server_role}.git",
                    commits=commits,
                )
            )

        return AuditManifest(
            bash_histories=histories,
            cron_file_name=f"{cfg.server_role}-maint",
            cron_jobs=cron_jobs,
            git_repos=git_repos,
        )


class LogsAgent:
    """Populates historical `/var/log/auth.log` and `/var/log/syslog` across `history_span_days`."""

    def run(
        self,
        cfg: SshGenConfig,
        host_spec: HostSpec,
        audit: AuditManifest,
    ) -> AuditManifest:
        rng = make_rng(cfg.seed)
        now = datetime.now(timezone.utc)
        net = ".".join(host_spec.internal_ip.split(".")[:3])
        auth_lines: list[str] = []
        sys_lines: list[str] = []

        events_count = max(8, min(24, cfg.history_span_days // 5))
        ages = sorted((rng.uniform(0.5, float(cfg.history_span_days)) for _ in range(events_count)), reverse=True)

        for idx, age in enumerate(ages):
            ts = (now - timedelta(days=age, seconds=rng.randint(0, 3600))).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "+00:00"
            user = host_spec.users[idx % len(host_spec.users)]
            pid = 1200 + idx * 137
            src_ip = f"{net}.{rng.randint(60, 140)}"
            src_port = rng.randint(41000, 62000)
            auth_lines.append(
                f"{ts} {host_spec.hostname} sshd[{pid}]: Accepted publickey for {user.username} "
                f"from {src_ip} port {src_port} ssh2: ED25519 SHA256:{_short_hash(user.username + str(idx), 16)}"
            )
            auth_lines.append(
                f"{ts} {host_spec.hostname} sshd[{pid}]: pam_unix(sshd:session): "
                f"session opened for user {user.username}(uid={user.uid}) by (uid=0)"
            )
            sys_lines.append(
                f"{ts} {host_spec.hostname} systemd[1]: Started Session {100 + idx} of User {user.username}."
            )

        audit.auth_log_lines = auth_lines
        audit.syslog_lines = sys_lines
        return audit


# ---------------------------------------------------------------------------
# Stage 3: Critic & Referential Integrity Gate
# ---------------------------------------------------------------------------

class CriticAgent:
    """Anti-cliché rewriter + programmatic referential integrity gate."""

    def run(
        self,
        inst: InstitutionContext,
        cfg: SshGenConfig,
        host_spec: HostSpec,
        fs_manifest: FsManifest,
        audit: AuditManifest,
    ) -> AuditManifest:
        # 1. Anti-cliché filenames & contents
        used_paths = {e.path for e in fs_manifest.entries}
        for idx, entry in enumerate(fs_manifest.entries):
            bname = posixpath.basename(entry.path)
            if bname != ".pgpass" and CLICHE_FILENAME_RE.search(bname):
                dirname = posixpath.dirname(entry.path)
                ext = f".{bname.rsplit('.', 1)[1]}" if "." in bname and not bname.startswith(".") else ""
                stem = bname[: -len(ext)] if ext else bname
                for _ in range(5):
                    if not CLICHE_FILENAME_RE.search(stem):
                        break
                    stem = CLICHE_FILENAME_RE.sub("_ops_notes_", stem)
                stem = re.sub(r"_+", "_", stem).strip("_-")
                if not stem or CLICHE_FILENAME_RE.search(stem):
                    stem = f"{cfg.server_role.replace('-', '_')}_notes_{idx + 1}"
                new_path = posixpath.join(dirname, f"{stem}{ext}")
                if new_path in used_paths and new_path != entry.path:
                    new_path = posixpath.join(dirname, f"{stem}_{idx + 1}{ext}")
                old_path = entry.path
                used_paths.discard(old_path)
                used_paths.add(new_path)
                entry.path = new_path
                if old_path in fs_manifest.file_contents:
                    fs_manifest.file_contents[new_path] = fs_manifest.file_contents.pop(old_path)
                for cmds in audit.bash_histories.values():
                    for i, c in enumerate(cmds):
                        if old_path in c:
                            cmds[i] = c.replace(old_path, new_path)
                audit.cliches_rewritten.append(f"Renamed {old_path} -> {new_path}")

        for path, body in list(fs_manifest.file_contents.items()):
            pre_findings = scan_guest_text(body, cfg.extra_blocklist)
            if pre_findings:
                cleaned = re.sub(r"(?i)flag\{[^}\n]{1,80}\}", f"ref:{cfg.server_role}-ops", body)
                cleaned = re.sub(r"(?i)ctf\{[^}\n]{1,80}\}", f"ref:{cfg.server_role}-ops", cleaned)
                cleaned = _FORBIDDEN_SUBSTR_RE.sub("internal-node", cleaned)
                cleaned = _FORBIDDEN_TOKEN_RE.sub(" ops ", cleaned)
                cleaned = re.sub(r"(?i)\badmin123\b|\btestuser\b|super_secret_password", "VaultManaged!", cleaned)
                cleaned = re.sub(r"(?i)\b(?:john|jane)\s+doe\b", "Staff Engineer", cleaned)
                cleaned = re.sub(r"(?i)\bacme\s+corp\b", inst.organization_name, cleaned)
                cleaned = re.sub(r"(?i)(?:https?://)?[\w.-]*example\.(?:com|org|net)", inst.base_domain, cleaned)
                cleaned = re.sub(r"(?i)as an ai(?: language model)?[, ]*", "", cleaned)
                cleaned = re.sub(r"(?i)(?:here is a|certainly!)[^\n]*\n?", "", cleaned)
                cleaned = re.sub(r"```[^\n]*\n?", "", cleaned)
                cleaned = re.sub(r"\[COMPANY\]", inst.organization_name, cleaned, flags=re.IGNORECASE)
                cleaned = re.sub(r"\b(?:TODO|INSERT_[A-Z0-9_]*)\b", "configured", cleaned)
                cleaned = re.sub(r"(?i)i cannot fulfill this request[^\n]*", "", cleaned)
                cleaned = re.sub(r"(?i)lorem ipsum dolor sit amet[^\n]*", "Operational check record.", cleaned)
                fs_manifest.file_contents[path] = cleaned
                audit.cliches_rewritten.append(f"Sanitized content in {path}")

        if scan_guest_text(host_spec.motd, cfg.extra_blocklist):
            motd = _FORBIDDEN_SUBSTR_RE.sub("internal-node", host_spec.motd)
            motd = _FORBIDDEN_TOKEN_RE.sub(" ops ", motd)
            motd = re.sub(r"(?i)example\.(?:com|org|net)", inst.base_domain, motd)
            host_spec.motd = motd
            audit.cliches_rewritten.append("Sanitized /etc/motd")

        # 1b. Fail-closed re-verification across usernames, hostname, MOTD, paths, and contents
        for field_label, val in [
            ("hostname", host_spec.hostname),
            ("fqdn", host_spec.fqdn),
            ("motd", host_spec.motd),
            *[(f"username:{u.username}", u.username) for u in host_spec.users],
        ]:
            rem = scan_guest_text(val, cfg.extra_blocklist)
            if rem:
                raise ValueError(f"Critic fail-closed check failed on {field_label}: {rem}")
        for entry in fs_manifest.entries:
            bname = posixpath.basename(entry.path)
            if bname != ".pgpass" and CLICHE_FILENAME_RE.search(bname):
                raise ValueError(f"Critic fail-closed check failed on filename: {entry.path}")
            rem = scan_guest_text(entry.path, cfg.extra_blocklist)
            if rem:
                raise ValueError(f"Critic fail-closed check failed on path {entry.path}: {rem}")
        for path, body in fs_manifest.file_contents.items():
            rem = scan_guest_text(body, cfg.extra_blocklist)
            if rem:
                raise ValueError(f"Critic fail-closed check failed in {path}: {rem}")

        # 2. Programmatic Referential Integrity Check
        known_files = {e.path for e in fs_manifest.entries} | {
            "/var/log/auth.log",
            "/var/log/syslog",
            f"/etc/cron.d/{audit.cron_file_name}",
        }
        known_dirs = set(STANDARD_OS_PATHS)
        for u in host_spec.users:
            known_dirs.add(u.home_dir)
            known_dirs.add(f"{u.home_dir}/.ssh")
        for gr in audit.git_repos:
            known_dirs.add(gr.repo_path)
        for f in list(known_files):
            p = posixpath.dirname(f)
            while p and p != "/":
                known_dirs.add(p)
                p = posixpath.dirname(p)

        admin = host_spec.users[0]
        home_by_user = {u.username: u.home_dir for u in host_spec.users}

        refs: list[tuple[str, str]] = []
        for uname, cmds in audit.bash_histories.items():
            home = home_by_user.get(uname, f"/home/{uname}")
            cwd = home
            for cmd in cmds:
                cleaned_cmd = re.sub(r"[|;&><]+", " ", cmd)
                try:
                    tokens = shlex.split(cleaned_cmd)
                except ValueError:
                    tokens = cleaned_cmd.split()
                if not tokens:
                    continue
                if tokens[0] == "cd" and len(tokens) >= 2:
                    tgt = tokens[1]
                    if tgt == "~":
                        cwd = home
                    elif tgt.startswith("~/"):
                        cwd = posixpath.normpath(posixpath.join(home, tgt[2:]))
                    elif tgt.startswith("/"):
                        cwd = posixpath.normpath(tgt)
                    else:
                        cwd = posixpath.normpath(posixpath.join(cwd, tgt))
                    refs.append((uname, cwd))
                    continue
                for tok in tokens[1:]:
                    if tok.startswith("-") or "://" in tok or "@" in tok:
                        continue
                    if tok.startswith("~/"):
                        refs.append((uname, posixpath.normpath(posixpath.join(home, tok[2:]))))
                    elif tok.startswith(("/home/", "/opt/", "/srv/", "/usr/local/bin/")):
                        refs.append((uname, posixpath.normpath(tok)))

        for cron in audit.cron_jobs:
            exe = cron.command.strip().split()[0] if cron.command.strip() else ""
            if exe.startswith(("/home/", "/opt/", "/srv/", "/usr/local/bin/")):
                refs.append((cron.user, posixpath.normpath(exe)))

        for motd_match in re.findall(r"(/(?:home|opt|srv|usr/local/bin)/[A-Za-z0-9_./-]+)", host_spec.motd):
            cleaned_motd_path = motd_match.rstrip(".,;:)`'\"")
            if cleaned_motd_path:
                refs.append((admin.username, posixpath.normpath(cleaned_motd_path)))

        for owner_hint, ref_path in refs:
            if ref_path in known_files or ref_path in known_dirs:
                continue
            owner = owner_hint if owner_hint in home_by_user else admin.username
            for u in host_spec.users:
                if ref_path.startswith(f"{u.home_dir}/"):
                    owner = u.username
                    break
            is_script = ref_path.endswith((".sh", ".py")) or "/bin/" in ref_path or "/scripts/" in ref_path
            ftype = "script" if ref_path.endswith(".sh") or "/bin/" in ref_path else ("python" if ref_path.endswith(".py") else "text")
            mode = "0750" if is_script else "0644"
            body = (
                "#!/usr/bin/env bash\nset -euo pipefail\n# Materialized operational script\nexit 0\n"
                if ftype == "script"
                else f"# Materialized operational artifact ({host_spec.fqdn})\n"
            )
            fs_manifest.entries.append(
                FsEntry(
                    path=ref_path,
                    owner=owner,
                    group=owner,
                    mode=mode,
                    file_type=ftype,  # type: ignore[arg-type]
                    age_days=18.5,
                    summary="Materialized referenced artifact",
                )
            )
            fs_manifest.file_contents[ref_path] = body
            known_files.add(ref_path)
            audit.missing_references_repaired.append(ref_path)

        audit.referential_integrity_passed = True
        return audit


def run_ssh_pipeline(
    inst: InstitutionContext,
    cfg: SshGenConfig,
    llm: SchemaLLMClient | None = None,
) -> tuple[HostSpec, FsManifest, AuditManifest]:
    """Execute Stages 1 -> 2 (parallel) -> 3 and return validated specs."""
    eff_cfg = cfg.model_copy(update={"include_git_repos": False}) if cfg.ablation == "raw" else cfg

    print(f"  [SSH 1/4] Host & Account Spec Agent ({eff_cfg.os_profile}, {eff_cfg.server_role})...")
    host_spec = HostAgent().run(inst, eff_cfg, llm=llm)

    print("  [SSH 2/4] Parallel Artifact Agents (Workspace/Honeyfiles, History, Logs)...")
    fs_manifest = FsAgent().run(inst, eff_cfg, host_spec, llm=llm)

    with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
        fut_hist = pool.submit(HistoryAgent().run, inst, eff_cfg, host_spec, fs_manifest, llm)
        audit = fut_hist.result()
    audit = LogsAgent().run(eff_cfg, host_spec, audit)

    print("  [SSH 3/4] Critic & Referential Integrity Gate...")
    audit = CriticAgent().run(inst, eff_cfg, host_spec, fs_manifest, audit)
    return host_spec, fs_manifest, audit
