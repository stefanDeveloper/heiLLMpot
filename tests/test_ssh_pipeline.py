"""Unit tests for SshGenConfig, WebGenConfig, standalone SSH agents, and compiler.py."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from pydantic import ValidationError

from generator.shared.context import InstitutionContext
from generator.ssh.agents import CLICHE_CONTENT_RE, CLICHE_FILENAME_RE, CriticAgent, run_ssh_pipeline
from generator.ssh.cli import generate_ssh_from_cli
from generator.ssh.compiler import compile_bundle, sha512_crypt
from generator.ssh.config import SshGenConfig
from generator.ssh.schemas import FsEntry
from generator.web.config import WebGenConfig
from scripts.verify_ssh_honeypot import validate_bundle_offline


class TestConfigsAndSshPipeline(unittest.TestCase):
    def test_ssh_and_web_configs_are_decoupled_and_validated(self) -> None:
        ssh_cfg = SshGenConfig(num_users=4, num_groups=3, os_profile="ubuntu-24.04", server_role="bastion")
        web_cfg = WebGenConfig()
        self.assertEqual(ssh_cfg.num_users, 4)
        self.assertEqual(ssh_cfg.num_groups, 3)
        self.assertTrue(hasattr(web_cfg, "routes"))
        self.assertFalse(hasattr(ssh_cfg, "routes"))

        with self.assertRaises(ValidationError):
            SshGenConfig(num_users=1)  # below ge=2
        with self.assertRaises(ValidationError):
            SshGenConfig(num_users=3, num_sudo_users=4)  # exceeds num_users
        with self.assertRaises(ValidationError):
            SshGenConfig(bash_history_length=150)  # above le=120
        with self.assertRaises(ValidationError):
            SshGenConfig(history_span_days=3)  # below ge=7
        with self.assertRaises(ValidationError):
            SshGenConfig(files_per_user=1)  # below ge=2

    def test_ssh_config_loads_from_json_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg_path = Path(tmp) / "ssh.json"
            cfg_path.write_text(
                json.dumps({"os_profile": "debian-12", "server_role": "backup-node", "num_users": 4, "num_groups": 3}),
                encoding="utf-8",
            )
            loaded = SshGenConfig.from_file(cfg_path)
            self.assertEqual(loaded.os_profile, "debian-12")
            self.assertEqual(loaded.server_role, "backup-node")
            self.assertEqual(loaded.num_users, 4)

    def test_drepper_sha512_crypt_vector(self) -> None:
        expected = (
            "$6$saltstring$svn8UoSVapNtMuq1ukKS4tPQd8iKwSMHWjl/"
            "O817G3uBnIFNjnQJuesI68u4OTLiBFdcbYEdFCoEOfaS35inz1"
        )
        self.assertEqual(sha512_crypt("Hello world!", "saltstring"), expected)

    def test_compiler_and_cli_standalone_generation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp) / "ssh_bundle"
            bundle = generate_ssh_from_cli([
                "--offline-fixture",
                "--context", "bank",
                "--num-users", "4",
                "--num-groups", "3",
                "--bash-history-length", "35",
                "--seed", "77",
                "--out", str(out_dir),
            ])
            errors = validate_bundle_offline(bundle)
            self.assertEqual(errors, [], f"Offline verifier failed: {errors}")

            host_spec = json.loads((bundle / "host_spec.json").read_text(encoding="utf-8"))
            self.assertEqual(len(host_spec["users"]), 4)
            self.assertEqual(len(host_spec["groups"]), 3)
            for u in host_spec["users"]:
                hist = (bundle / "overlay" / f"home/{u['username']}/.bash_history").read_text(encoding="utf-8").splitlines()
                self.assertEqual(len(hist), 35)

    def test_critic_rewrites_cliches_and_repairs_dangling_refs(self) -> None:
        inst = InstitutionContext.resolve("corporate")
        cfg = SshGenConfig(num_users=3, num_groups=3, bash_history_length=30, seed=11)
        host_spec, fs_manifest, audit = run_ssh_pipeline(inst, cfg, llm=None)

        admin = host_spec.users[0]
        bad_path = f"{admin.home_dir}/notes/passwords.txt"
        fs_manifest.entries.append(
            FsEntry(path=bad_path, owner=admin.username, group=admin.primary_group, mode="0600", file_type="text", age_days=8.0)
        )
        fs_manifest.file_contents[bad_path] = "admin123 flag{nope} contact admin@example.com\n"
        audit.bash_histories[admin.username].insert(1, f"cat {admin.home_dir}/scripts/missing_helper.sh")
        host_spec.motd += "\nSee /opt/ops-tools/runbook_notice.md for maintenance windows.\n"

        audit = CriticAgent().run(inst, cfg, host_spec, fs_manifest, audit)
        self.assertTrue(len(audit.cliches_rewritten) >= 2)
        self.assertIn(f"{admin.home_dir}/scripts/missing_helper.sh", audit.missing_references_repaired)
        self.assertIn("/opt/ops-tools/runbook_notice.md", audit.missing_references_repaired)
        for e in fs_manifest.entries:
            self.assertIsNone(CLICHE_FILENAME_RE.search(Path(e.path).name))
        for body in fs_manifest.file_contents.values():
            self.assertIsNone(CLICHE_CONTENT_RE.search(body))

    def test_compiler_generates_rsa_and_ed25519_keys_and_non_uniform_mtimes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp) / "ssh_keys_bundle"
            bundle = generate_ssh_from_cli([
                "--offline-fixture",
                "--context", "corporate",
                "--server-role", "dev-staging",
                "--num-users", "4",
                "--num-groups", "3",
                "--seed", "99",
                "--out", str(out_dir),
            ])
            creds = json.loads((bundle / "operator_credentials.json").read_text(encoding="utf-8"))["credentials"]
            keyed = [c for c in creds if c.get("private_key_openssh")]
            self.assertEqual(len(keyed), 4)
            self.assertTrue((bundle / "overlay" / f"home/{creds[0]['username']}/.ssh/id_ed25519").is_file())
            self.assertTrue((bundle / "overlay" / f"home/{creds[2]['username']}/.ssh/id_rsa").is_file())

            meta = json.loads((bundle / "metadata_manifest.json").read_text(encoding="utf-8"))
            file_epochs = {e["mtime_epoch"] for e in meta["entries"] if e["kind"] == "file"}
            self.assertGreater(len(file_epochs), 15)


if __name__ == "__main__":
    unittest.main()
