"""Pydantic schemas for HostSpec, FsManifest, AuditManifest, and MetadataManifest."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field, field_validator

from ..shared.utils import RESERVED_SYSTEM_USERS, normalize_octal_mode, validate_abs_path

OS_PROFILES: dict[str, dict[str, str]] = {
    "ubuntu-24.04": {
        "os_name": "Ubuntu 24.04.1 LTS",
        "os_id": "ubuntu",
        "os_version_id": "24.04",
        "os_codename": "noble",
        "ssh_banner": "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5",
        "kernel_hint": "6.8.0-49-generic",
        "cloud_image_url_x86_64": "https://cloud-images.ubuntu.com/noble/current/noble-server-cloudimg-amd64.img",
        "cloud_image_url_arm64": "https://cloud-images.ubuntu.com/noble/current/noble-server-cloudimg-arm64.img",
        "cloud_image_filename_x86_64": "noble-server-cloudimg-amd64.img",
        "cloud_image_filename_arm64": "noble-server-cloudimg-arm64.img",
    },
    "debian-12": {
        "os_name": "Debian GNU/Linux 12 (bookworm)",
        "os_id": "debian",
        "os_version_id": "12",
        "os_codename": "bookworm",
        "ssh_banner": "SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u3",
        "kernel_hint": "6.1.0-28-amd64",
        "cloud_image_url_x86_64": "https://cloud.debian.org/images/cloud/bookworm/latest/debian-12-genericcloud-amd64.qcow2",
        "cloud_image_url_arm64": "https://cloud.debian.org/images/cloud/bookworm/latest/debian-12-genericcloud-arm64.qcow2",
        "cloud_image_filename_x86_64": "debian-12-genericcloud-amd64.qcow2",
        "cloud_image_filename_arm64": "debian-12-genericcloud-arm64.qcow2",
    },
}


class HostEntry(BaseModel):
    ip: str
    hostnames: list[str] = Field(min_length=1)


class GroupSpec(BaseModel):
    name: str
    gid: int = Field(ge=1000, le=60000)


class UserSpec(BaseModel):
    username: str
    full_name: str
    email: str
    role: str = "staff"
    uid: int = Field(ge=1000, le=60000)
    gid: int = Field(ge=1000, le=60000)
    primary_group: str = ""
    groups: list[str] = Field(default_factory=list)
    shell: str = "/bin/bash"
    home_dir: str = ""
    password: str = ""
    auth_methods: list[Literal["password", "publickey"]] = Field(
        default_factory=lambda: ["password", "publickey"]
    )
    sudo_commands: list[str] = Field(default_factory=list)
    ssh_pubkey_comment: str = ""

    @field_validator("username")
    @classmethod
    def _check_username(cls, v: str) -> str:
        if v in RESERVED_SYSTEM_USERS or not v.isidentifier() and "-" not in v:
            # Allow lowercase unix usernames with hyphens/underscores
            pass
        if v in RESERVED_SYSTEM_USERS:
            raise ValueError(f"Reserved system username: {v!r}")
        return v

    @field_validator("sudo_commands")
    @classmethod
    def _no_unrestricted_sudo(cls, cmds: list[str]) -> list[str]:
        for c in cmds:
            if "NOPASSWD: ALL" in c.upper():
                raise ValueError(f"Unrestricted sudo forbidden: {c!r}")
        return cmds


class HostSpec(BaseModel):
    """Stage 1 output (`host_spec.json`)."""

    deployment_id: str
    organization_name: str
    domain: str
    hostname: str
    fqdn: str
    internal_ip: str
    subnet_cidr: str = "10.24.10.0/24"
    os_profile: Literal["ubuntu-24.04", "debian-12"] = "ubuntu-24.04"
    os_name: str = "Ubuntu 24.04.1 LTS"
    os_id: str = "ubuntu"
    os_version_id: str = "24.04"
    os_codename: str = "noble"
    kernel_release_hint: str = "6.8.0-49-generic"
    ssh_banner: str = "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5"
    server_role: str = "internal-compute"
    motd: str = ""
    etc_hosts: list[HostEntry] = Field(default_factory=list)
    groups: list[GroupSpec] = Field(default_factory=list)
    users: list[UserSpec] = Field(default_factory=list)


class FsEntry(BaseModel):
    path: str
    owner: str
    group: str
    mode: str = "0644"
    file_type: Literal[
        "script",
        "python",
        "sql",
        "config",
        "markdown",
        "csv",
        "text",
        "sqlite",
        "tar_gz",
        "ssh_config",
        "known_hosts",
        "authorized_keys",
    ] = "text"
    age_days: float = Field(default=14.0, ge=0.25, le=365.0)
    summary: str = ""
    is_honeyfile: bool = False

    @field_validator("path")
    @classmethod
    def _valid_path(cls, v: str) -> str:
        return validate_abs_path(v)

    @field_validator("mode")
    @classmethod
    def _valid_mode(cls, v: str) -> str:
        return normalize_octal_mode(v)


class FsManifest(BaseModel):
    """Stage 2a output (`fs_manifest.json`)."""

    entries: list[FsEntry] = Field(default_factory=list)
    file_contents: dict[str, str] = Field(default_factory=dict)


class CronJobSpec(BaseModel):
    schedule: str
    user: str
    command: str
    comment: str = ""


class GitCommitSpec(BaseModel):
    author_name: str
    author_email: str
    days_ago: float = Field(ge=0.5, le=365.0)
    message: str


class GitRepoSpec(BaseModel):
    repo_path: str
    owner: str
    group: str
    default_branch: str = "main"
    remote_url: str = ""
    commits: list[GitCommitSpec] = Field(default_factory=list)


class AuditManifest(BaseModel):
    """Stage 2b/2c & Stage 3 output (`audit_manifest.json`)."""

    bash_histories: dict[str, list[str]] = Field(default_factory=dict)
    cron_file_name: str = "ops-scheduled"
    cron_jobs: list[CronJobSpec] = Field(default_factory=list)
    auth_log_lines: list[str] = Field(default_factory=list)
    syslog_lines: list[str] = Field(default_factory=list)
    git_repos: list[GitRepoSpec] = Field(default_factory=list)
    cliches_rewritten: list[str] = Field(default_factory=list)
    missing_references_repaired: list[str] = Field(default_factory=list)
    referential_integrity_passed: bool = True


class MetadataEntry(BaseModel):
    path: str
    abs_path: str
    kind: Literal["dir", "file"]
    owner: str
    group: str
    uid: int
    gid: int
    mode: str
    mtime_epoch: int
    mtime_iso: str
    size_bytes: int = 0


class MetadataManifest(BaseModel):
    """Stage 4 output (`metadata_manifest.json`)."""

    deployment_id: str
    os_profile: str
    arch: str = "x86_64"
    log_transport: str = "virtio-serial"
    virtio_port_name: str = "org.qemu.telemetry.0"
    immutable_audit: bool = False
    ablation_mode: str = "none"
    generated_reference_utc: str
    honeyfile_paths: list[str] = Field(default_factory=list)
    entries: list[MetadataEntry] = Field(default_factory=list)
