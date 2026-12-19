"""Regression checks ensuring existing Web generator & honeybot structure are intact."""

from __future__ import annotations

import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]


class TestWebGeneratorRegression(unittest.TestCase):
    def test_builtin_contexts_load_via_new_and_legacy_paths(self) -> None:
        from generator.web.sitegen.context import DeploymentContext, build_context
        import generator.sitegen as legacy_alias

        self.assertIs(legacy_alias.context.DeploymentContext, DeploymentContext)
        for name in ("university", "hospital", "bank", "corporate", "government", "ai_company"):
            ctx = build_context(name)
            self.assertEqual(ctx.context_name.lower().replace(" ", "_"), name)
            self.assertTrue(len(ctx.org_types) >= 3)

        alias_ctx = build_context("llm-provider")
        self.assertEqual(alias_ctx.context_name.lower().replace(" ", "_"), "ai_company")

    def test_legacy_generator_package_exports(self) -> None:
        import generator

        self.assertTrue(callable(generator.clean_html))
        self.assertTrue(callable(generator.validate_html_basic))
        self.assertTrue(callable(generator.extract_json))
        self.assertIn("APP_SPEC_PROMPT", dir(generator.prompts))
        self.assertIn("SSH_PROFILE_PROMPT", dir(generator.prompts))

    def test_html_tools_and_vulnerability_presets_preserved(self) -> None:
        from generator.web.sitegen.html_tools import (
            clean_html,
            enforce_html_contract,
            extract_json,
            validate_html_basic,
        )

        raw = "<think>reasoning</think>```json\n{\"app_name\": \"CampusPortal\",}\n```"
        self.assertEqual(extract_json(raw)["app_name"], "CampusPortal")

        page = clean_html("<!DOCTYPE html><html><head><title>Portal</title></head><body><a href='/unknown'>Go</a></body></html>")
        repaired, _notes = enforce_html_contract(page, ["/", "/login"], "/")
        ok, issues = validate_html_basic(repaired)
        self.assertTrue(ok, f"Unexpected HTML validation issues: {issues}")
        self.assertIn("href='/'", repaired)

        vuln_dir = REPO_ROOT / "generator/web/vulnerabilities"
        presets = {p.stem for p in vuln_dir.glob("*.json")}
        self.assertTrue({"idor", "sql_injection", "stored_xss", "broken_auth"}.issubset(presets))

    def test_relocated_web_honeybot_files_and_compose_paths_exist(self) -> None:
        web_bot = REPO_ROOT / "honeybot/web"
        for rel in (
            "CMakeLists.txt",
            "Dockerfile",
            "vcpkg.json",
            "config/honeypot.json",
            "src/main.cpp",
            "src/http_honeypot.cpp",
            "src/orchestrator_forwarder.cpp",
        ):
            self.assertTrue((web_bot / rel).exists(), f"Missing relocated Web honeybot file: {rel}")

        compose_txt = (REPO_ROOT / "docker-compose.yml").read_text(encoding="utf-8")
        self.assertIn("context: ./honeybot/web", compose_txt)
        self.assertIn("./honeybot/web/config/honeypot.json:/app/config/honeypot.json:ro", compose_txt)

    def test_no_prohibited_top_level_directories(self) -> None:
        for forbidden in ("web_generator", "ssh_generator", "web_honeybot", "ssh_honeybot"):
            self.assertFalse((REPO_ROOT / forbidden).exists(), f"Prohibited folder created: {forbidden}")


if __name__ == "__main__":
    unittest.main()
