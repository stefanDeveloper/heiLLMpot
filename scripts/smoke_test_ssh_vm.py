#!/usr/bin/env python3
"""End-to-end QEMU Linked Clone smoke test (designed for macOS M1 ARM64 HVF or Linux KVM).

Workflow:
1. Uses an existing `--golden` QCOW2 image (or builds one via `GoldenImageBuilder`
   from `--bundle` if `--golden` does not yet exist).
2. Spawns an isolated Copy-on-Write linked clone via `VmLifecycleManager`.
3. Starts `OutOfBandCollector` listening on the VM's `virtio-serial` Unix socket
   with host-side study metadata (`participant_id`, `session_id`, `condition`).
4. Waits for native OpenSSH port readiness, logs in via password, asserts:
   - PID 1 is `systemd`
   - An executed command is logged out-of-band (`ssh_command`)
   - Reading a compiled honeyfile triggers `ssh_honeyfile_read`
   - Events arrive in host JSONL enriched with `ts_host_utc`, `participant_id`, `condition`.
5. Destroys the ephemeral linked clone cleanly on exit.
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import socket
import sys
import tempfile
import threading
import time
from pathlib import Path

_REPO_ROOT = Path(__file__).resolve().parents[1]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from generator.ssh.cli import generate_ssh_from_cli
from honeybot.ssh.collector import HostSessionContext, OutOfBandCollector, TelemetrySink
from honeybot.ssh.vm import GoldenImageBuilder, VmLifecycleManager, find_host_binary
from scripts.verify_ssh_honeypot import _ssh_exec_password


def _wait_for_ssh_banner(host: str, port: int, timeout_sec: float = 120.0) -> str:
    deadline = time.monotonic() + timeout_sec
    last_err = ""
    while time.monotonic() < deadline:
        try:
            with socket.create_connection((host, port), timeout=3) as sock:
                sock.settimeout(5)
                data = sock.recv(256).decode("utf-8", errors="replace").strip()
                if data.startswith("SSH-2.0-OpenSSH_"):
                    return data
        except OSError as exc:
            last_err = str(exc)
        time.sleep(1.0)
    raise TimeoutError(f"Timed out waiting for OpenSSH banner on {host}:{port} ({last_err})")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="End-to-end QEMU SSH VM smoke test.")
    parser.add_argument("--bundle", default="build/ssh_bundle", help="Path to compiled SSH bundle.")
    parser.add_argument("--golden", default="build/golden.qcow2", help="Path to golden QCOW2 image.")
    parser.add_argument("--base-image", default="", help="Optional local base cloud image (avoids download).")
    parser.add_argument("--arch", choices=("arm64", "x86_64"), default="arm64")
    parser.add_argument("--ssh-port", type=int, default=2222)
    parser.add_argument("--participant-id", default="p-smoke-01")
    parser.add_argument("--condition", default="ssh-vm-smoke")
    parser.add_argument("--keep-instance", action="store_true", help="Do not destroy linked clone after test.")
    args = parser.parse_args(argv)

    qemu_bin = "qemu-system-aarch64" if args.arch == "arm64" else "qemu-system-x86_64"
    if not find_host_binary(qemu_bin) or not find_host_binary("qemu-img"):
        print(
            f"[BLOCKED] Missing QEMU tools (`{qemu_bin}` / `qemu-img`) in PATH or /opt/homebrew/bin.\n"
            "  On macOS Apple Silicon run:\n"
            "    brew install qemu\n"
            "  Then re-run:\n"
            f"    {sys.executable} scripts/smoke_test_ssh_vm.py --arch {args.arch}"
        )
        return 2

    bundle_dir = Path(args.bundle)
    if not (bundle_dir / "cloud-init/user-data").is_file():
        print(f"[*] Generating offline fixture VM bundle ({args.arch}) -> {bundle_dir}")
        bundle_dir = generate_ssh_from_cli([
            "--offline-fixture",
            "--arch", args.arch,
            "--log-transport", "virtio-serial",
            "--out", str(bundle_dir),
        ])

    golden_path = Path(args.golden)
    if not golden_path.is_file():
        print(f"[*] Building golden QCOW2 image -> {golden_path}")
        builder = GoldenImageBuilder()
        builder.build_golden_image(
            bundle_dir,
            golden_path,
            base_image=args.base_image or None,
        )

    meta = json.loads((bundle_dir / "metadata_manifest.json").read_text(encoding="utf-8"))
    creds = json.loads((bundle_dir / "operator_credentials.json").read_text(encoding="utf-8"))["credentials"][0]
    fs_manifest = json.loads((bundle_dir / "fs_manifest.json").read_text(encoding="utf-8"))
    honeyfiles = meta.get("honeyfile_paths") or []
    user_owned = {
        e["path"]
        for e in fs_manifest.get("entries", [])
        if e.get("is_honeyfile") and (e.get("owner") == creds["username"] or e.get("mode", "").endswith(("4", "5", "6", "7")))
    }
    readable_hf = [p for p in honeyfiles if p in user_owned]
    target_honeyfile = readable_hf[0] if readable_hf else (honeyfiles[0] if honeyfiles else f"/home/{creds['username']}/.bash_history")

    with tempfile.TemporaryDirectory(prefix="hlp_", dir="/tmp") as tmp:
        rt_dir = Path(tmp) / "instances"
        jsonl_path = Path(tmp) / "smoke_telemetry.jsonl"
        mgr = VmLifecycleManager(runtime_dir=rt_dir)
        inst_id = f"smoke-{os.getpid()}"
        record = mgr.spawn(
            golden_path,
            inst_id,
            arch=args.arch,
            deployment_id=meta.get("deployment_id", "local-default"),
            backend_name="qemu",
            log_transport="virtio-serial",
            virtio_port_name=meta.get("virtio_port_name", "org.qemu.telemetry.0"),
            ssh_port=args.ssh_port,
            participant_id=args.participant_id,
            session_id=inst_id,
            condition=args.condition,
            start_vm=True,
        )

        stop_evt = threading.Event()
        sink = TelemetrySink(jsonl_path)
        collector = OutOfBandCollector(sink)
        ctx = HostSessionContext(
            node_id=inst_id,
            deployment_id=record.deployment_id,
            participant_id=args.participant_id,
            session_id=inst_id,
            condition=args.condition,
        )
        t = threading.Thread(
            target=collector.connect_unix_socket,
            args=(record.virtio_socket_path, ctx, stop_evt),
            daemon=True,
        )
        t.start()

        try:
            print(f"[*] Waiting for OpenSSH on 127.0.0.1:{args.ssh_port}...")
            banner = _wait_for_ssh_banner("127.0.0.1", args.ssh_port)
            print(f"[*] Received banner: {banner}")

            cmd = (
                "echo PID1=$(ps -p 1 -o comm=); "
                "id; "
                f"cat {target_honeyfile} >/dev/null 2>&1 || true"
            )
            rc, out = _ssh_exec_password("127.0.0.1", args.ssh_port, creds["username"], creds["password"], cmd)
            if rc != 0 or "PID1=systemd" not in out:
                print(f"[FAIL] Guest check failed (rc={rc}):\n{out}")
                return 1
            print(f"[PASS] Guest PID 1 is systemd and SSH command + honeyfile read executed.")

            time.sleep(2.5)
            stop_evt.set()
            t.join(timeout=3.0)

            events = [
                json.loads(line)
                for line in jsonl_path.read_text(encoding="utf-8").splitlines()
                if line.strip()
            ] if jsonl_path.is_file() else []
            etypes = {e.get("event_type") for e in events}
            print(f"[*] Collector received event types: {sorted(etypes)}")
            for req_ev in ("ssh_auth", "ssh_command", "ssh_honeyfile_read"):
                if req_ev not in etypes:
                    print(f"[FAIL] Missing expected out-of-band event {req_ev!r} in {jsonl_path}")
                    return 1
            for ev in events:
                if ev.get("participant_id") != args.participant_id or ev.get("condition") != args.condition:
                    print(f"[FAIL] Missing host enrichment metadata on event: {ev}")
                    return 1
            print("[PASS] Smoke test succeeded: out-of-band virtio-serial telemetry verified.")
            return 0
        finally:
            stop_evt.set()
            if not args.keep_instance:
                mgr.destroy(inst_id, backend_name="qemu")


if __name__ == "__main__":
    raise SystemExit(main())
