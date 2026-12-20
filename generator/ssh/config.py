"""SSH/Linux-specific generator configuration (strictly decoupled from Web)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, Field, model_validator


class SshGenConfig(BaseModel):
    """Configuration for the standalone pre-generated SSH honeypot pipeline."""

    deployment_id: str = "local-default"
    out_dir: str = "build/ssh_bundle"
    os_profile: Literal["ubuntu-24.04", "debian-12"] = "ubuntu-24.04"
    server_role: Literal[
        "bastion", "internal-compute", "backup-node", "dev-staging", "db-host"
    ] = "dev-staging"
    num_groups: int = Field(default=4, ge=2, le=10)
    num_users: int = Field(default=5, ge=2, le=15)
    num_sudo_users: int = Field(default=1, ge=0, le=15)
    auth_methods: list[Literal["password", "publickey"]] = Field(
        default_factory=lambda: ["password", "publickey"], min_length=1
    )
    allow_weak_test_credentials: bool = True
    dir_depth: int = Field(default=3, ge=1, le=5)
    files_per_user: int = Field(default=8, ge=2, le=25)
    bash_history_length: int = Field(default=45, ge=15, le=120)
    include_git_repos: bool = True
    num_cron_jobs: int = Field(default=3, ge=0, le=8)
    history_span_days: int = Field(default=90, ge=7, le=365)
    seed: int | None = None

    # VM Target & Out-of-Band Telemetry settings
    arch: Literal["arm64", "x86_64"] = "x86_64"
    log_transport: Literal["virtio-serial", "remote-syslog", "wazuh-local"] = "virtio-serial"
    remote_syslog_target: str = ""
    virtio_port_name: str = "org.qemu.telemetry.0"
    immutable_audit: bool = False
    vm_memory_mb: int = Field(default=1024, ge=256, le=16384)
    vm_vcpus: int = Field(default=2, ge=1, le=16)

    # Research ablation & leak blocklist
    ablation: Literal["none", "raw"] = "none"
    extra_blocklist: list[str] = Field(default_factory=list)

    # Optional LLM execution settings
    provider: str = "ollama"
    model: str = ""
    reasoning_model: str = ""
    temperature: float = 0.3

    @model_validator(mode="after")
    def _check_sudo_bounds(self) -> "SshGenConfig":
        if self.num_sudo_users > self.num_users:
            raise ValueError(
                f"num_sudo_users ({self.num_sudo_users}) cannot exceed num_users ({self.num_users})"
            )
        if self.log_transport == "remote-syslog" and not self.remote_syslog_target.strip():
            raise ValueError("remote_syslog_target must be provided when log_transport='remote-syslog'")
        lowered_port = self.virtio_port_name.lower()
        forbidden_terms = (
            "honeypot", "heillmpot", "honeybot", "decoy", "lure",
            "canary", "cowrie", "beelzebub", "ablation",
            "masterthesis", "masterarbeit",
        ) + tuple(b.lower() for b in self.extra_blocklist if b.strip())
        for forbidden in forbidden_terms:
            if forbidden in lowered_port:
                raise ValueError(
                    f"virtio_port_name '{self.virtio_port_name}' violates stealth hygiene (contains '{forbidden}')"
                )
        return self

    @classmethod
    def from_file(cls, path: str | Path) -> "SshGenConfig":
        """Load SshGenConfig from a JSON or YAML file."""
        p = Path(path)
        text = p.read_text(encoding="utf-8")
        if p.suffix.lower() in (".yaml", ".yml"):
            try:
                import yaml  # type: ignore[import-not-found]

                data = yaml.safe_load(text) or {}
            except ImportError as exc:
                raise RuntimeError(
                    "PyYAML is required to load .yaml/.yml config files; use JSON or install pyyaml."
                ) from exc
        else:
            data = json.loads(text)
        if not isinstance(data, dict):
            raise ValueError(f"Expected mapping in {p}")
        return cls.model_validate(data)
