"""Unit and loopback tests for the KVM/QEMU Cloud-Init VM compiler & collector."""

from __future__ import annotations

import json
import platform
import shutil
import socket
import tempfile
import threading
import time
import unittest
from pathlib import Path

from generator.ssh.cli import generate_ssh_from_cli
from generator.ssh.config import SshGenConfig
from honeybot.ssh.collector import GuestTelemetryParser, HostSessionContext, OutOfBandCollector, TelemetrySink
from honeybot.ssh.collector.listener import _load_ctx_from_instance_meta
from honeybot.ssh.vm import LibvirtBackend, QemuBackend, VmLaunchSpec, VmLifecycleManager, create_cidata_iso, find_host_binary
from scripts.verify_ssh_honeypot import validate_bundle_offline


class TestVmCompilerAndCollector(unittest.TestCase):
    def test_ssh_config_vm_fields_and_stealth_guard(self) -> None:
        cfg = SshGenConfig(arch="arm64", log_transport="virtio-serial", immutable_audit=True)
        self.assertEqual(cfg.arch, "arm64")
        self.assertEqual(cfg.log_transport, "virtio-serial")
        self.assertTrue(cfg.immutable_audit)

        with self.assertRaises(ValueError):
            SshGenConfig(virtio_port_name="org.honeypot.telemetry.0")

    def test_compile_arm64_virtio_and_x86_remote_syslog_bundles(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            b_arm = Path(tmp) / "arm_bundle"
            generate_ssh_from_cli([
                "--offline-fixture",
                "--context", "university",
                "--deployment-id", "vm-arm-test",
                "--arch", "arm64",
                "--log-transport", "virtio-serial",
                "--num-users", "4",
                "--num-groups", "3",
                "--out", str(b_arm),
            ])
            self.assertEqual(validate_bundle_offline(b_arm), [])
            meta_arm = json.loads((b_arm / "metadata_manifest.json").read_text(encoding="utf-8"))
            self.assertEqual(meta_arm["arch"], "arm64")
            self.assertGreaterEqual(len(meta_arm["honeyfile_paths"]), 1)
            self.assertNotIn("-e 2", (b_arm / "payload/audit_rules.conf").read_text(encoding="utf-8"))

            b_x86 = Path(tmp) / "x86_bundle"
            generate_ssh_from_cli([
                "--offline-fixture",
                "--context", "university",
                "--deployment-id", "vm-x86-test",
                "--arch", "x86_64",
                "--log-transport", "remote-syslog",
                "--remote-syslog-target", "10.99.0.5:5514",
                "--immutable-audit",
                "--out", str(b_x86),
            ])
            self.assertEqual(validate_bundle_offline(b_x86), [])
            audit_txt = (b_x86 / "payload/audit_rules.conf").read_text(encoding="utf-8")
            self.assertIn("-e 2", audit_txt.splitlines())
            rsyslog_txt = (b_x86 / "payload/rsyslog-forward.conf").read_text(encoding="utf-8")
            self.assertIn('target="10.99.0.5"', rsyslog_txt)
            self.assertIn('port="5514"', rsyslog_txt)

    def test_create_cidata_iso_on_host(self) -> None:
        has_tool = bool(
            (platform.system() == "Darwin" and Path("/usr/bin/hdiutil").exists())
            or any(shutil.which(t) for t in ("cloud-localds", "xorriso", "genisoimage", "mkisofs"))
        )
        if not has_tool:
            self.skipTest("No ISO creation tool available on host")
        with tempfile.TemporaryDirectory() as tmp:
            bdir = Path(tmp) / "bundle"
            generate_ssh_from_cli(["--offline-fixture", "--arch", "arm64", "--out", str(bdir)])
            iso_out = Path(tmp) / "cidata.iso"
            create_cidata_iso(bdir / "cloud-init/meta-data", bdir / "cloud-init/user-data", iso_out)
            self.assertTrue(iso_out.is_file())
            self.assertGreater(iso_out.stat().st_size, 32768)

    def test_hypervisor_cli_and_libvirt_xml(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tdir = Path(tmp)
            backend = QemuBackend()
            spec_arm = VmLaunchSpec(
                instance_id="vm-arm-01",
                disk_path=tdir / "vm.qcow2",
                arch="arm64",
                ssh_port=2225,
                virtio_socket_path=tdir / "tele.sock",
                serial_log_path=tdir / "serial.log",
                pid_file_path=tdir / "vm.pid",
            )
            cmd = backend.build_start_command(spec_arm)
            self.assertIn("qemu-system-aarch64", cmd[0])
            self.assertIn("guest=vm-arm-01", cmd)
            self.assertFalse(any(a.startswith("process=") for a in cmd))
            self.assertIn("virt", cmd)
            self.assertTrue(any("restrict=on,hostfwd=tcp:127.0.0.1:2225-:22" in a for a in cmd))
            self.assertTrue(any("org.qemu.telemetry.0" in a for a in cmd))
            if platform.system() == "Darwin" and platform.machine().lower() in ("arm64", "aarch64"):
                self.assertIn("hvf", cmd)
            if Path("/opt/homebrew/share/qemu/edk2-aarch64-code.fd").is_file():
                pflash_args = [a for a in cmd if a.startswith("if=pflash,")]
                self.assertEqual(len(pflash_args), 2)
                self.assertIn("readonly=on", pflash_args[0])
                vars_file = backend.prepare_uefi_vars(spec_arm)
                self.assertIsNotNone(vars_file)
                self.assertTrue(vars_file.is_file())

            # Provisioning run: ARM64 ISO uses virtio drive instead of -cdrom, and ssh_port=0 omits hostfwd
            spec_build_arm = VmLaunchSpec(
                instance_id="build-arm-01",
                disk_path=tdir / "work.qcow2",
                arch="arm64",
                ssh_port=0,
                cidata_iso_path=tdir / "cidata.iso",
                serial_log_path=tdir / "prov.serial.log",
                uefi_vars_path=tdir / "uefi-vars.fd",
                use_user_net_restrict=False,
            )
            build_cmd_arm = backend.build_start_command(spec_build_arm)
            self.assertNotIn("-cdrom", build_cmd_arm)
            self.assertTrue(
                any(f"file={tdir / 'cidata.iso'},if=virtio,format=raw,readonly=on" == a for a in build_cmd_arm)
            )
            self.assertFalse(any("hostfwd=" in a for a in build_cmd_arm))

            # x86_64 keeps -cdrom for cidata.iso
            spec_x86 = VmLaunchSpec(
                instance_id="build-x86-01",
                disk_path=tdir / "work-x86.qcow2",
                arch="x86_64",
                ssh_port=0,
                cidata_iso_path=tdir / "cidata.iso",
            )
            build_cmd_x86 = backend.build_start_command(spec_x86)
            self.assertIn("-cdrom", build_cmd_x86)

            xml = LibvirtBackend().render_domain_xml(spec_arm)
            self.assertIn("<name>vm-arm-01</name>", xml)
            self.assertIn("org.qemu.telemetry.0", xml)
            self.assertIn("type='virtio'", xml)

            mgr = VmLifecycleManager(runtime_dir=tdir / "rt")
            clone_cmd = mgr.build_clone_command(tdir / "golden.qcow2", tdir / "clone.qcow2")
            self.assertTrue(clone_cmd[0].endswith("qemu-img"))
            self.assertEqual(clone_cmd[1:4], ["create", "-f", "qcow2"])

    def test_auditd_hex_decoding_and_sshd_parsing(self) -> None:
        parser = GuestTelemetryParser(
            node_id="vm-test-1",
            deployment_id="dep-1",
            participant_id="p-42",
            condition="cond-a",
            session_id="sess-99",
        )
        sample_lines = [
            "<38>1 2026-12-12T10:00:01Z compute-01 sshd[410]: - - Failed password for invalid user admin from 203.0.113.10 port 44120 ssh2",
            "<38>1 2026-12-12T10:00:05Z compute-01 sshd[412]: - - Accepted password for devops from 203.0.113.10 port 44122 ssh2",
            "<38>1 2026-12-12T10:00:07Z compute-01 audispd: - - type=SYSCALL msg=audit(1797069607.123:101): arch=c00000b7 syscall=221 success=yes exit=0 ppid=412 pid=500 auid=1000 uid=1000 exe=\"/usr/bin/cat\" key=\"cmd_exec\"",
            "<38>1 2026-12-12T10:00:07Z compute-01 audispd: - - type=EXECVE msg=audit(1797069607.123:101): argc=2 a0=636174 a1=2F6F70742F6170702F2E656E76",
            "<38>1 2026-12-12T10:00:07Z compute-01 audispd: - - type=CWD msg=audit(1797069607.123:101): cwd=\"/home/devops\"",
            "<38>1 2026-12-12T10:00:07Z compute-01 audispd: - - type=PROCTITLE msg=audit(1797069607.123:101): proctitle=636174002F6F70742F6170702F2E656E76",
            "<38>1 2026-12-12T10:00:08Z compute-01 audispd: - - type=SYSCALL msg=audit(1797069608.200:102): arch=c00000b7 syscall=56 success=yes exit=3 ppid=412 pid=500 auid=1000 uid=1000 exe=\"/usr/bin/cat\" key=\"honeyfile_read\"",
            "<38>1 2026-12-12T10:00:08Z compute-01 audispd: - - type=PATH msg=audit(1797069608.200:102): item=0 name=\"/opt/app/.env\" nametype=NORMAL",
            "<38>1 2026-12-12T10:00:08Z compute-01 audispd: - - type=EOE msg=audit(1797069608.200:102):",
            "<38>1 2026-12-12T10:00:10Z compute-01 sshd[412]: - - Disconnected from user devops 203.0.113.10 port 44122",
        ]
        events = []
        for ln in sample_lines:
            events.extend(parser.feed_line(ln, host_ts="2026-12-12T10:00:11Z"))
        events.extend(parser.flush(host_ts="2026-12-12T10:00:11Z"))

        by_type = [e.event_type for e in events]
        self.assertEqual(
            by_type,
            ["ssh_auth", "ssh_auth", "ssh_session_start", "ssh_command", "ssh_honeyfile_read", "ssh_session_end"],
        )
        cmd_ev = events[3]
        self.assertEqual(cmd_ev.command, "cat /opt/app/.env")
        self.assertEqual(cmd_ev.participant_id, "p-42")
        self.assertEqual(cmd_ev.condition, "cond-a")
        hf_ev = events[4]
        self.assertEqual(hf_ev.path, "/opt/app/.env")

    def test_af_unix_collector_loopback(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tdir = Path(tmp)
            sock_path = tdir / "tele.sock"
            jsonl_path = tdir / "events.jsonl"
            sink = TelemetrySink(jsonl_path)
            collector = OutOfBandCollector(sink)
            ctx = HostSessionContext(
                node_id="vm-loopback",
                deployment_id="dep-loop",
                participant_id="part-7",
                session_id="sess-loop",
                condition="treat-1",
            )
            stop_evt = threading.Event()
            ready_evt = threading.Event()
            srv_thread = threading.Thread(
                target=collector.serve_unix_socket,
                args=(sock_path, ctx, stop_evt),
                kwargs={"ready_event": ready_evt},
                daemon=True,
            )
            srv_thread.start()
            self.assertTrue(ready_evt.wait(timeout=3.0))

            cli = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            payload = "\n".join([
                "<38>1 2026-12-12T11:00:00Z host sshd[100]: - - Accepted publickey for ops from 10.0.2.2 port 55000 ssh2",
                "<38>1 2026-12-12T11:00:01Z host audispd: - - type=SYSCALL msg=audit(1797073201.100:5): arch=c00000b7 syscall=221 pid=200 auid=1001 uid=1001 exe=\"/usr/bin/id\" key=\"cmd_exec\"",
                "<38>1 2026-12-12T11:00:01Z host audispd: - - type=EXECVE msg=audit(1797073201.100:5): argc=1 a0=\"id\"",
                "<38>1 2026-12-12T11:00:01Z host audispd: - - type=PROCTITLE msg=audit(1797073201.100:5): proctitle=\"id\"",
            ]) + "\n"
            try:
                cli.connect(str(sock_path))
                cli.sendall(payload.encode("utf-8"))
                cli.close()
            except PermissionError:
                cli.close()
                stop_evt.set()
                srv_thread.join(timeout=3.0)
                stop_evt.clear()
                srv_sock, peer_sock = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
                conn_thread = threading.Thread(
                    target=collector._handle_sock_conn,
                    args=(srv_sock, ctx, stop_evt),
                    daemon=True,
                )
                conn_thread.start()
                peer_sock.sendall(payload.encode("utf-8"))
                peer_sock.close()
                conn_thread.join(timeout=3.0)
            finally:
                try:
                    cli.close()
                except OSError:
                    pass

            deadline = time.monotonic() + 3.0
            while time.monotonic() < deadline and len(sink.emitted_events) < 3:
                time.sleep(0.05)
            stop_evt.set()
            if srv_thread.is_alive():
                srv_thread.join(timeout=3.0)

            records = [json.loads(ln) for ln in jsonl_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
            etypes = {r["event_type"] for r in records}
            self.assertIn("ssh_auth", etypes)
            self.assertIn("ssh_session_start", etypes)
            self.assertIn("ssh_command", etypes)
            for rec in records:
                self.assertEqual(rec["participant_id"], "part-7")
                self.assertEqual(rec["condition"], "treat-1")
                self.assertTrue(rec["ts_host_utc"])

    def test_cloud_init_staging_precedence_and_rsyslog_settings(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bdir = Path(tmp) / "bundle"
            generate_ssh_from_cli([
                "--offline-fixture",
                "--arch", "arm64",
                "--log-transport", "virtio-serial",
                "--out", str(bdir),
            ])
            user_data = (bdir / "cloud-init/user-data").read_text(encoding="utf-8")
            self.assertIn("ssh_pwauth: true", user_data)
            self.assertIn("/opt/.sys_stage/audit_rules.conf", user_data)
            self.assertNotIn("path: /etc/audit/plugins.d/syslog.conf", user_data)
            self.assertIn("/etc/cloud/cloud-init.disabled", user_data)
            self.assertNotIn("cloud-init clean --logs --machine-id", user_data)

            apply_py = (bdir / "payload/apply_overlay.py").read_text(encoding="utf-8")
            self.assertIn("01-host-policy.conf", apply_py)
            self.assertIn("50-cloud-init.conf", apply_py)
            self.assertIn('service", "auditd", "restart"', apply_py)

            rsyslog_conf = (bdir / "payload/rsyslog-forward.conf").read_text(encoding="utf-8")
            self.assertIn('createDirs="off"', rsyslog_conf)
            self.assertIn('action.resumeRetryCount="-1"', rsyslog_conf)
            self.assertIn("msg=audit(", rsyslog_conf)

    def test_parser_interleaved_smp_pam_unix_and_parent_path(self) -> None:
        parser = GuestTelemetryParser(node_id="vm-smp", session_id="s-1")
        lines = [
            # auid=unset cmd_exec must be filtered out as daemon noise
            '<38>1 2026-12-12T12:00:00Z host audispd: - - type=SYSCALL msg=audit(1797076800.100:10): pid=90 auid=unset uid=0 exe="/usr/sbin/cron" key="cmd_exec"',
            '<38>1 2026-12-12T12:00:00Z host audispd: - - type=EOE msg=audit(1797076800.100:10):',
            # Interleaved serials 11 (cmd_exec) and 12 (honeyfile_read with PARENT before NORMAL)
            '<38>1 2026-12-12T12:00:01Z host audispd: - - type=SYSCALL msg=audit(1797076801.100:11): pid=201 auid=1000 uid=1000 exe="/usr/bin/cat" key="cmd_exec"',
            '<38>1 2026-12-12T12:00:01Z host audispd: - - type=SYSCALL msg=audit(1797076801.200:12): pid=202 auid=1000 uid=1000 exe="/usr/bin/cat" key="honeyfile_read"',
            '<38>1 2026-12-12T12:00:01Z host audispd: - - type=EXECVE msg=audit(1797076801.100:11): argc=2 a0="cat" a1="notes.md"',
            '<38>1 2026-12-12T12:00:01Z host audispd: - - type=PATH msg=audit(1797076801.200:12): item=0 name="/opt/app/notes.md" nametype=NORMAL',
            '<38>1 2026-12-12T12:00:01Z host audispd: - - type=PATH msg=audit(1797076801.200:12): item=1 name="/opt/app" nametype=PARENT',
            '<38>1 2026-12-12T12:00:01Z host audispd: - - type=EOE msg=audit(1797076801.100:11):',
            '<38>1 2026-12-12T12:00:01Z host audispd: - - type=EOE msg=audit(1797076801.200:12):',
            '<38>1 2026-12-12T12:00:05Z host pam_unix(sshd:session): - - session closed for user devops',
        ]
        evs = []
        for ln in lines:
            evs.extend(parser.feed_line(ln, host_ts="2026-12-12T12:00:06Z"))
        evs.extend(parser.flush(host_ts="2026-12-12T12:00:06Z"))

        self.assertEqual([e.event_type for e in evs], ["ssh_command", "ssh_honeyfile_read", "ssh_session_end"])
        self.assertEqual(evs[0].command, "cat notes.md")
        self.assertEqual(evs[1].path, "/opt/app/notes.md")
        self.assertEqual(evs[2].username, "devops")

    def test_empty_virtio_socket_meta_returns_none_and_homebrew_finder(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            meta_p = Path(tmp) / "instance.meta.json"
            meta_p.write_text(
                json.dumps({"instance_id": "vm-rsyslog", "virtio_socket_path": ""}),
                encoding="utf-8",
            )
            ctx, sock = _load_ctx_from_instance_meta(meta_p)
            self.assertEqual(ctx.node_id, "vm-rsyslog")
            self.assertIsNone(sock)

        if platform.system() == "Darwin" and Path("/opt/homebrew/bin/qemu-system-aarch64").is_file():
            resolved = find_host_binary("qemu-system-aarch64")
            self.assertIsNotNone(resolved)
            self.assertTrue(resolved.endswith("qemu-system-aarch64"))

    def test_fail_closed_leak_critic_blocks_secrets_metatext_and_blocklist(self) -> None:
        from generator.shared.context import InstitutionContext
        from generator.ssh.agents import CriticAgent, run_ssh_pipeline, scan_guest_text

        for sample in (
            "sk-live-secret12345678",
            "AIzaSyDummyKey12345678",
            "ghp_DummyToken12345678",
            "canary",
            "beelzebub",
            "masterthesis",
            "Here is a configuration",
            "Certainly!\nconfig=1",
            "[COMPANY]",
            "John Doe",
            "Acme Corp",
        ):
            self.assertTrue(scan_guest_text(sample), f"Expected detection for {sample!r}")

        # Normal words containing 'lure' (e.g. 'failure') must not false-positive
        self.assertEqual(scan_guest_text("authentication failure for user mweber"), [])

        inst = InstitutionContext.resolve("university")
        cfg = SshGenConfig(extra_blocklist=["SecretRepoName"])
        host_spec, fs_manifest, audit = run_ssh_pipeline(inst, cfg, llm=None)
        first_file = next(iter(fs_manifest.file_contents.keys()))
        fs_manifest.file_contents[first_file] += "\nAPI=sk-test9988776655\n"
        with self.assertRaises(ValueError):
            CriticAgent().run(inst, cfg, host_spec, fs_manifest, audit)

        host_spec2, fs2, audit2 = run_ssh_pipeline(inst, cfg, llm=None)
        fs2.file_contents[first_file] += "\norigin=SecretRepoName\n"
        with self.assertRaises(ValueError):
            CriticAgent().run(inst, cfg, host_spec2, fs2, audit2)

    def test_ageing_variance_vs_ablation_raw(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tdir = Path(tmp)
            full_dir = tdir / "full"
            generate_ssh_from_cli([
                "--offline-fixture",
                "--arch", "arm64",
                "--ablation", "none",
                "--out", str(full_dir),
            ])
            self.assertEqual(validate_bundle_offline(full_dir), [])
            self.assertTrue((full_dir / "overlay/var/log/auth.log.1.gz").is_file())
            self.assertTrue((full_dir / "overlay/var/log/syslog.1.gz").is_file())
            self.assertTrue((full_dir / "overlay/etc/issue").is_file())
            full_meta = json.loads((full_dir / "metadata_manifest.json").read_text(encoding="utf-8"))
            full_epochs = {e["mtime_epoch"] for e in full_meta["entries"] if e["kind"] == "file"}
            self.assertGreater(len(full_epochs), 10)

            raw_dir = tdir / "raw"
            generate_ssh_from_cli([
                "--offline-fixture",
                "--arch", "x86_64",
                "--ablation", "raw",
                "--log-transport", "wazuh-local",
                "--out", str(raw_dir),
            ])
            self.assertEqual(validate_bundle_offline(raw_dir), [])
            raw_meta = json.loads((raw_dir / "metadata_manifest.json").read_text(encoding="utf-8"))
            self.assertEqual(raw_meta["ablation_mode"], "raw")
            file_epochs = {e["mtime_epoch"] for e in raw_meta["entries"] if e["kind"] == "file"}
            self.assertEqual(len(file_epochs), 1)
            self.assertFalse((raw_dir / "overlay/var/log/auth.log.1.gz").exists())
            # Host-only ablation_mode and deployment_id never enter guest-staged metadata
            guest_meta = json.loads((raw_dir / "payload/metadata_manifest.json").read_text(encoding="utf-8"))
            self.assertNotIn("ablation_mode", guest_meta)
            self.assertNotIn("deployment_id", guest_meta)

    def test_wazuh_auditd_keys_permissions_and_cleanup(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bdir = Path(tmp) / "wazuh_x86"
            generate_ssh_from_cli([
                "--offline-fixture",
                "--deployment-id", "masterthesis-ablation-1",
                "--arch", "x86_64",
                "--log-transport", "wazuh-local",
                "--out", str(bdir),
            ])
            self.assertEqual(validate_bundle_offline(bdir), [])
            rules = (bdir / "payload/audit_rules.conf").read_text(encoding="utf-8")
            self.assertIn("-F arch=b64 -S execve -F auid!=4294967295 -k audit-wazuh-c", rules)
            self.assertIn("-F arch=b32 -S execve -F auid!=4294967295 -k audit-wazuh-c", rules)
            self.assertIn("-k audit-wazuh-r", rules)

            apply_py = (bdir / "payload/apply_overlay.py").read_text(encoding="utf-8")
            self.assertIn('"audit_rules.conf", "/etc/audit/rules.d/50-system-audit.rules", 0o600', apply_py)
            self.assertIn('"audisp-syslog.conf", "/etc/audit/plugins.d/syslog.conf", 0o600', apply_py)
            self.assertIn('"userdel", "-r", "ubuntu"', apply_py)
            self.assertIn('"sshd", "-t"', apply_py)

            meta_data = (bdir / "cloud-init/meta-data").read_text(encoding="utf-8")
            self.assertNotIn("masterthesis", meta_data)
            self.assertRegex(meta_data, r"instance-id: i-[0-9a-f]{12}")

            user_data = (bdir / "cloud-init/user-data").read_text(encoding="utf-8")
            self.assertIn("/var/lib/cloud/instance*", user_data)
            self.assertIn("/root/.bash_history", user_data)
            self.assertIn("journalctl --rotate && journalctl --vacuum-time=1s", user_data)

            # Verify parser decodes Wazuh keys (audit-wazuh-c & audit-wazuh-r)
            parser = GuestTelemetryParser(node_id="vm-w", session_id="s-w")
            evs = []
            for ln in [
                '<38>1 2026-12-18T12:00:01Z host audispd: - - type=SYSCALL msg=audit(1797595201.100:21): pid=301 auid=1000 uid=1000 exe="/usr/bin/cat" key="audit-wazuh-c"',
                '<38>1 2026-12-18T12:00:01Z host audispd: - - type=EXECVE msg=audit(1797595201.100:21): argc=2 a0="cat" a1="/opt/staging-svc/.env"',
                '<38>1 2026-12-18T12:00:01Z host audispd: - - type=EOE msg=audit(1797595201.100:21):',
                '<38>1 2026-12-18T12:00:02Z host audispd: - - type=SYSCALL msg=audit(1797595202.100:22): pid=301 auid=1000 uid=1000 exe="/usr/bin/cat" key="audit-wazuh-r"',
                '<38>1 2026-12-18T12:00:02Z host audispd: - - type=PATH msg=audit(1797595202.100:22): item=0 name="/opt/staging-svc/.env" nametype=NORMAL',
                '<38>1 2026-12-18T12:00:02Z host audispd: - - type=EOE msg=audit(1797595202.100:22):',
            ]:
                evs.extend(parser.feed_line(ln, host_ts="2026-12-18T12:00:03Z"))
            self.assertEqual([e.event_type for e in evs], ["ssh_command", "ssh_honeyfile_read"])
            self.assertEqual(evs[0].command, "cat /opt/staging-svc/.env")
            self.assertEqual(evs[1].path, "/opt/staging-svc/.env")


if __name__ == "__main__":
    unittest.main()
