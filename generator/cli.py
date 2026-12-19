"""Unified heiLLMpot generator CLI dispatching cleanly to independent Web or SSH pipelines."""

from __future__ import annotations

import argparse
import sys


def _extract_target(argv: list[str]) -> tuple[str, list[str]]:
    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument("--target", choices=("web", "ssh"), default="web")
    known, rest = parser.parse_known_args(argv)
    return known.target, rest


def main(argv: list[str] | None = None) -> int:
    raw = list(sys.argv[1:] if argv is None else argv)
    if raw in (["-h"], ["--help"]):
        print("Targets: --target web (default) | --target ssh")
        print("Pass --target <t> --help to inspect target-specific flags.")
        return 0

    target, rest = _extract_target(raw)
    if target == "ssh":
        from .ssh.cli import generate_ssh_from_cli

        generate_ssh_from_cli(rest)
        return 0

    from .web.sitegen import cli as web_cli

    old_argv = list(sys.argv)
    try:
        sys.argv = [old_argv[0], *rest]
        web_cli.main()
    finally:
        sys.argv = old_argv
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
