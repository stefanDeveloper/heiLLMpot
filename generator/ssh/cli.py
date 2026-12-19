"""Standalone CLI entrypoint: `python -m generator.ssh.cli ...`."""

from __future__ import annotations

import argparse
import platform
from pathlib import Path

from ..shared.context import InstitutionContext
from ..shared.llm_client import SchemaLLMClient
from .agents import run_ssh_pipeline
from .compiler import compile_bundle
from .config import SshGenConfig


def build_ssh_parser(prog: str | None = None) -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog=prog,
        description="Generate a standalone, pre-generated LLM SSH honeypot bundle.",
    )
    parser.add_argument("--context", default="university", help="Sector preset name or InstitutionContext JSON path.")
    parser.add_argument("--config", default="", help="Optional SshGenConfig JSON or YAML file.")
    parser.add_argument("--out", default="build/ssh_bundle", help="Output bundle directory (default: build/ssh_bundle).")
    parser.add_argument("--deployment-id", default="local-default", help="Deployment ID.")

    parser.add_argument("--organization", default="", help="Override institution organization name.")
    parser.add_argument("--domain", default="", help="Override institutional domain.")
    parser.add_argument("--department", default="", help="Override department name.")
    parser.add_argument("--country", default="", help="ISO country code (e.g. DE, US).")
    parser.add_argument("--language", default="English", help="Language for generated content.")

    parser.add_argument("--os-profile", choices=("ubuntu-24.04", "debian-12"), default=None)
    parser.add_argument(
        "--server-role",
        choices=("bastion", "internal-compute", "backup-node", "dev-staging", "db-host"),
        default=None,
    )
    parser.add_argument("--num-groups", type=int, default=None)
    parser.add_argument("--num-users", type=int, default=None)
    parser.add_argument("--num-sudo-users", type=int, default=None)
    parser.add_argument("--dir-depth", type=int, default=None)
    parser.add_argument("--files-per-user", type=int, default=None)
    parser.add_argument("--bash-history-length", type=int, default=None)
    parser.add_argument("--num-cron-jobs", type=int, default=None)
    parser.add_argument("--history-span-days", type=int, default=None)
    parser.add_argument("--seed", type=int, default=None)
    parser.add_argument(
        "--arch",
        choices=("auto", "arm64", "x86_64"),
        default=None,
        help="Target VM CPU architecture (arm64, x86_64, or auto).",
    )
    parser.add_argument(
        "--log-transport",
        choices=("virtio-serial", "remote-syslog", "wazuh-local"),
        default=None,
        help="Out-of-band or local Wazuh telemetry transport mode.",
    )
    parser.add_argument(
        "--remote-syslog-target",
        default="",
        help="Collector host:port when --log-transport=remote-syslog.",
    )
    parser.add_argument(
        "--ablation",
        choices=("none", "raw"),
        default=None,
        help="Ablation mode: 'none' (full ageing/critic) or 'raw' (disable ageing/clutter).",
    )
    parser.add_argument(
        "--blocklist",
        default="",
        help="Comma-separated extra terms blocked from entering guest-visible artifacts.",
    )
    parser.add_argument(
        "--immutable-audit",
        action="store_true",
        default=None,
        help="Append `-e 2` to auditd rules to make them immutable until reboot.",
    )

    parser.add_argument("--offline-fixture", action="store_true", help="Run deterministically without LLM API calls.")
    parser.add_argument("--provider", default="ollama", help="LLM provider (ollama, openai, anthropic, google).")
    parser.add_argument("--model", default="", help="LLM model name.")
    parser.add_argument("--reasoning-model", default="", help="Optional reasoning model.")
    parser.add_argument("--api-base-url", default="", help="Override LLM provider base URL.")
    parser.add_argument("--api-key", default="", help="Explicit provider API key.")
    parser.add_argument("--temperature", type=float, default=None)
    return parser


def generate_ssh_from_cli(argv: list[str] | None = None) -> Path:
    parser = build_ssh_parser()
    args = parser.parse_args(argv)

    cfg = SshGenConfig.from_file(args.config) if args.config else SshGenConfig()
    overrides: dict[str, object] = {
        "deployment_id": args.deployment_id,
        "out_dir": args.out,
        "provider": args.provider,
    }
    for field_name in (
        "os_profile",
        "server_role",
        "num_groups",
        "num_users",
        "num_sudo_users",
        "dir_depth",
        "files_per_user",
        "bash_history_length",
        "num_cron_jobs",
        "history_span_days",
        "seed",
        "log_transport",
        "remote_syslog_target",
        "ablation",
        "model",
        "reasoning_model",
        "temperature",
    ):
        val = getattr(args, field_name)
        if val is not None and val != "":
            overrides[field_name] = val

    if args.blocklist:
        overrides["extra_blocklist"] = [t.strip() for t in args.blocklist.split(",") if t.strip()]

    if args.arch is not None:
        if args.arch == "auto":
            mach = platform.machine().lower()
            overrides["arch"] = "arm64" if mach in ("arm64", "aarch64") else "x86_64"
        else:
            overrides["arch"] = args.arch

    if args.immutable_audit:
        overrides["immutable_audit"] = True

    cfg = cfg.model_copy(update=overrides)
    inst = InstitutionContext.resolve(
        args.context,
        organization_name=args.organization,
        domain=args.domain,
        department=args.department,
        country=args.country,
        language=args.language,
    )

    llm: SchemaLLMClient | None = None
    if not args.offline_fixture:
        llm = SchemaLLMClient(
            provider=cfg.provider,
            model=cfg.model,
            base_url=args.api_base_url,
            api_key=args.api_key,
            seed=cfg.seed,
        )
        if not cfg.model:
            cfg = cfg.model_copy(update={"model": llm.model})

    host_spec, fs_manifest, audit = run_ssh_pipeline(inst, cfg, llm=llm)
    return compile_bundle(cfg.out_dir, inst, cfg, host_spec, fs_manifest, audit)


def main() -> None:
    generate_ssh_from_cli()


if __name__ == "__main__":
    main()
