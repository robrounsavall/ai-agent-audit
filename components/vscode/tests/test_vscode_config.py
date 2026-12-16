"""
Tests for vscode.py settings parsing and workspace MCP parsing.

Run:
    python -m unittest discover -s phase1-audit/tests -v
"""

from __future__ import annotations

import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

os.environ["USERPROFILE"] = "C:\\Users\\Test User"
import bootstrap  # noqa: E402,F401

import vscode  # noqa: E402


def ids(findings):
    return {f["id"] for f in findings}


class TestParseVscodeSettings(unittest.TestCase):
    def test_empty_settings_flags_missing_excludes(self):
        rules, findings, summary = vscode.parse_vscode_settings({})
        self.assertIn("vscode.copilot.exclude.none_configured", ids(findings))
        self.assertEqual(summary["copilot_enabled"], "unset")
        self.assertFalse(summary["tools_auto_approve"])

    def test_excludes_present_no_finding(self):
        rules, findings, summary = vscode.parse_vscode_settings(
            {"github.copilot.advanced.exclude": ["**/*.env"]}
        )
        self.assertNotIn("vscode.copilot.exclude.none_configured", ids(findings))
        self.assertEqual(summary["exclude_patterns"], 1)
        self.assertTrue(any(r["decision"] == "deny" for r in rules))

    def test_global_auto_approve_is_high_finding(self):
        rules, findings, _ = vscode.parse_vscode_settings(
            {"chat.tools.autoApprove": True}
        )
        f = next(f for f in findings if f["id"] == "vscode.copilot.tools.auto_approve")
        self.assertEqual(f["severity"], "high")
        self.assertTrue(any(r["rule_type"] == "approval_event" and r["decision"] == "allow" for r in rules))

    def test_auto_approve_variant_key_names_match(self):
        for key in ("chat.tools.global.autoApprove", "chat.tools.terminal.enableAutoApprove"):
            _, findings, summary = vscode.parse_vscode_settings({key: True})
            self.assertIn("vscode.copilot.tools.auto_approve", ids(findings), key)
            self.assertTrue(summary["tools_auto_approve"], key)

    def test_terminal_auto_approve_map_rules(self):
        rules, findings, _ = vscode.parse_vscode_settings(
            {"chat.tools.terminal.autoApprove": {"git status": True, "rm": False}}
        )
        decisions = {r["command_or_tool_redacted"]: r["decision"] for r in rules}
        self.assertEqual(decisions["git status"], "allow")
        self.assertEqual(decisions["rm"], "deny")
        self.assertIn("vscode.copilot.tools.auto_approve", ids(findings))

    def test_auto_approve_false_no_finding(self):
        _, findings, summary = vscode.parse_vscode_settings(
            {"chat.tools.autoApprove": False}
        )
        self.assertNotIn("vscode.copilot.tools.auto_approve", ids(findings))
        self.assertFalse(summary["tools_auto_approve"])

    def test_workspace_trust_disabled(self):
        _, findings, summary = vscode.parse_vscode_settings(
            {"security.workspace.trust.enabled": False}
        )
        self.assertIn("vscode.workspace_trust.disabled", ids(findings))
        self.assertFalse(summary["workspace_trust"])

    def test_max_requests_raised(self):
        _, findings, summary = vscode.parse_vscode_settings(
            {"chat.agent.maxRequests": 500}
        )
        self.assertIn("vscode.copilot.agent.max_requests_raised", ids(findings))
        self.assertEqual(summary["agent_max_requests"], 500)

    def test_public_code_enabled_finding(self):
        _, findings, _ = vscode.parse_vscode_settings(
            {"github.copilot.advanced.publicCodeSuggestions": True}
        )
        self.assertIn("vscode.copilot.public_code.enabled", ids(findings))

    def test_workspace_scope_prefixes_summary(self):
        _, findings, summary = vscode.parse_vscode_settings(
            {}, scope="workspace", scope_label="workspace#abc123"
        )
        self.assertIn("workspace_copilot_enabled", summary)
        # missing-excludes finding is user-scope only
        self.assertNotIn("vscode.copilot.exclude.none_configured", ids(findings))

    def test_enable_object_uses_wildcard(self):
        data = {"github.copilot.enable": {"*": False, "python": True, "markdown": False}}
        rules, _findings, summary = vscode.parse_vscode_settings(data)
        self.assertIs(summary["copilot_enabled"], False)
        by_lang = {r["command_or_tool_redacted"]: r["decision"] for r in rules}
        self.assertEqual(by_lang["*"], "deny")
        self.assertEqual(by_lang["python"], "allow")
        self.assertEqual(by_lang["markdown"], "deny")

    def test_enable_object_without_wildcard_is_unset(self):
        data = {"github.copilot.enable": {"markdown": False}}
        _rules, _findings, summary = vscode.parse_vscode_settings(data)
        self.assertEqual(summary["copilot_enabled"], "unset")

    def test_non_string_setting_key_is_skipped(self):
        rules, findings, summary = vscode.parse_vscode_settings(
            {1: True, "github.copilot.enable": {"*": False}}
        )
        self.assertIs(summary["copilot_enabled"], False)
        self.assertTrue(rules)
        self.assertNotIn("vscode.config.parse_error", ids(findings))


def _tool_paths(root: Path):
    dummy = root / "unused"
    code = root / "Code"
    return vscode.toolpaths.ToolPaths(
        claude_home=dummy,
        claude_projects=dummy,
        codex_home=dummy,
        codex_sessions=dummy,
        codex_config=dummy,
        codex_auth=dummy,
        cursor_projects=dummy,
        cursor_db=dummy,
        cursor_user_mcp=dummy,
        cursor_appdata_mcp=dummy,
        shared_mcp=dummy,
        grok_home=dummy,
        grok_sessions=dummy,
        grok_config=dummy,
        grok_logs=dummy,
        grok_auth=dummy,
        grok_project_config=None,
        vscode_root=code,
        vscode_settings=code / "User" / "settings.json",
        vscode_global_storage=code / "User" / "globalStorage",
        vscode_workspace_storage=code / "User" / "workspaceStorage",
        vscode_logs=code / "logs",
    )


class TestSkuAndConfigFiles(unittest.TestCase):
    def _collect(self, root: Path):
        code = root / "Code"
        code.mkdir(parents=True, exist_ok=True)
        with mock.patch.object(vscode, "JETBRAINS_ROOT", root / "missing-jb"), mock.patch.object(
            vscode, "EXTENSIONS_DIR", root / "missing-ext"
        ), mock.patch.dict(os.environ, COPILOT_HOME=str(root / "missing-cli")):
            return vscode.collect(_tool_paths(root), [])

    def test_org_login_maps_to_business_without_leaking(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            code = root / "Code"
            settings = code / "User" / "settings.json"
            settings.parent.mkdir(parents=True)
            settings.write_text(
                json.dumps(
                    {
                        "github.copilot.enable": {"*": False},
                        "telemetry.telemetryLevel": "all",
                    }
                ),
                encoding="utf-8",
            )
            storage = code / "User" / "globalStorage" / "github.copilot"
            storage.mkdir(parents=True)
            (storage / "state.json").write_text(
                json.dumps({"organizationLogin": "secret-org-name"}),
                encoding="utf-8",
            )
            env = self._collect(root)
        self.assertEqual(env["summary"]["sku"], "business")
        self.assertIs(env["summary"]["copilot_enabled"], False)
        self.assertIn("vscode.copilot.telemetry.enabled", ids(env["findings"]))
        self.assertNotIn("secret-org-name", json.dumps(env))

    def test_unrecognized_sku_is_not_copied(self):
        with tempfile.TemporaryDirectory() as tmp:
            storage = Path(tmp) / "github.copilot"
            storage.mkdir()
            (storage / "state.json").write_text(
                json.dumps({"sku": "secret-org-name"}),
                encoding="utf-8",
            )
            self.assertEqual(vscode.detect_sku(Path(tmp)), "unknown")

    def test_jsonc_bom_settings_and_bad_byte(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            code = root / "Code"
            settings = code / "User" / "settings.json"
            settings.parent.mkdir(parents=True)
            settings.write_bytes(
                b'\xef\xbb\xbf{\n  // comment\n  "github.copilot.enable": {"*": false},\n}\n'
            )
            env = self._collect(root)
            self.assertIs(env["summary"]["copilot_enabled"], False)
            self.assertNotIn("vscode.config.parse_error", ids(env["findings"]))

            settings.write_bytes(b"\xff")
            env = self._collect(root)
        self.assertIn("vscode.config.parse_error", ids(env["findings"]))
        self.assertNotIn("vscode.copilot.exclude.none_configured", ids(env["findings"]))
        self.assertNotIn(str(settings), json.dumps(env))


class TestParseWorkspaceMcp(unittest.TestCase):
    def test_non_localhost_server_flagged(self):
        rules, findings, count = vscode.parse_workspace_mcp(
            {"servers": {"corp": {"url": "https://mcp.example.com/sse"}}}, "abc123"
        )
        self.assertIn("vscode.mcp.non_local_server", ids(findings))
        self.assertEqual(count, 1)
        self.assertTrue(all(r["scope_label_redacted"].startswith("workspace") for r in rules))

    def test_localhost_server_not_flagged(self):
        _, findings, _ = vscode.parse_workspace_mcp(
            {"servers": {"local": {"url": "http://localhost:8000/mcp"}}}, "abc123"
        )
        self.assertNotIn("vscode.mcp.non_local_server", ids(findings))

    def test_locality_uses_hostname(self):
        for url, remote in (
            ("https://localhost.evil.com", True),
            ("https://example.test/?host=127.0.0.1", True),
            ("http://[::1]:8080", False),
            ("http://[::1", True),
            ("http://127.0.0.1", False),
            ("localhost:8080", False),
            ("example.test:8080", True),
        ):
            with self.subTest(url=url):
                _, findings, _ = vscode.parse_workspace_mcp({"servers": {"test": {"url": url}}}, "abc")
                self.assertEqual(bool(findings), remote)

    def test_stdio_server_counts(self):
        rules, findings, count = vscode.parse_workspace_mcp(
            {"mcpServers": {"tool": {"command": "python", "args": ["server.py"]}}}, "abc123"
        )
        self.assertEqual(count, 1)
        self.assertNotIn("vscode.mcp.non_local_server", ids(findings))

    def test_no_raw_server_names_in_rules(self):
        rules, _, _ = vscode.parse_workspace_mcp(
            {"servers": {"secret-project-server": {"url": "https://mcp.example.com"}}}, "abc123"
        )
        for r in rules:
            self.assertNotIn("secret-project-server", str(r))


class TestCopilotCli(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.home = self.root / "cli"
        self.home.mkdir()
        self.enterContext(mock.patch.dict(os.environ, COPILOT_HOME=str(self.home)))
        self.enterContext(mock.patch.object(vscode, "JETBRAINS_ROOT", self.root / "jb"))
        self.enterContext(mock.patch.object(vscode, "EXTENSIONS_DIR", self.root / "ext"))

    def collect(self):
        result = vscode.collect(_tool_paths(self.root), [self.root])
        self.assertNotIn("fixture-marker", json.dumps(result))
        return result

    def test_empty_and_absent_home(self):
        result = self.collect()
        self.assertFalse(result["platform_detected"])
        self.assertFalse(result["summary"]["copilot_cli_present"])
        self.assertEqual(result["findings"], [])
        self.home.rmdir()
        self.assertFalse(self.collect()["platform_detected"])

    def test_home_is_file(self):
        self.home.rmdir()
        self.home.touch()
        self.assertFalse(self.collect()["platform_detected"])

    def test_activity_alone(self):
        folder = self.home / "session-state" / "session"
        folder.mkdir(parents=True)
        self.assertTrue(self.collect()["platform_detected"])
        folder.rmdir()
        (self.home / "logs").mkdir()
        self.assertFalse(self.collect()["platform_detected"])
        (self.home / "logs" / "test.log").touch()
        self.assertTrue(self.collect()["platform_detected"])

    def test_unreadable_sessions(self):
        (self.home / "settings.json").write_text("{}", encoding="utf-8")
        original = Path.iterdir
        def guarded(path):
            if path == self.home / "session-state":
                raise PermissionError
            return original(path)
        with mock.patch.object(Path, "iterdir", guarded):
            self.assertEqual(self.collect()["summary"]["copilot_cli_sessions"], 0)

    def test_invalid_sections(self):
        (self.home / "settings.json").write_text(
            '{"permissions":[],"sandbox":true}', encoding="utf-8")
        (self.home / "mcp-config.json").write_text('{"mcpServers":["fixture-marker"]}', encoding="utf-8")
        result = self.collect()
        self.assertFalse(result["summary"]["copilot_cli_sandbox_disabled"])
        self.assertEqual(result["summary"]["copilot_cli_mcp_servers"], 0)
        self.assertEqual(result["rules"], [])

    def test_camel_case_wins_without_mutation(self):
        data = {"permissions": {"disableBypassPermissionsMode": False,
                                "disable_bypass_permissions_mode": True}, "sandbox": {"enabled": False}}
        perms = vscode._cli_section(data, "permissions")
        self.assertEqual(perms, {"disableBypassPermissionsMode": False})
        self.assertIn("disable_bypass_permissions_mode", data["permissions"])
        self.assertIsNot(vscode._cli_section(data, "sandbox"), data["sandbox"])

    def test_all_host_patterns(self):
        patterns = ["*", "*.*", "*://*", "http://*", "https://*", "https://*/*", "*://*/*", " HTTPS://*/ "]
        data = {"allowedUrls": patterns + ["https://*.example.test", "https://example.test/*"]}
        (self.home / "settings.json").write_text(json.dumps(data), encoding="utf-8")
        finding, = self.collect()["findings"]
        self.assertEqual(finding["id"], "vscode.copilot_cli.allowed_urls_wildcard")
        self.assertEqual(finding["evidence_count"], len(patterns))

    def test_legacy_config(self):
        self.home = self.home.rename(self.root / ".copilot")
        os.environ["COPILOT_HOME"] = str(self.home)
        (self.home / "config.json").write_text(
            '{"trusted_folders":["fixture-marker"],"allowed_urls":["*"],'
            '"permissions":{"allow":["Bash(fixture-marker *)"],'
            '"disable_bypass_permissions_mode":true}}', encoding="utf-8"
        )
        result = self.collect()
        summary = result["summary"]
        self.assertEqual(summary["copilot_cli_trusted_folders"], 1)
        self.assertTrue(summary["copilot_cli_disable_bypass_permissions_mode"])
        self.assertEqual(result["rules"][0]["rule_type"], "bash")
        self.assertIn("vscode.copilot_cli.allowed_urls_wildcard", ids(result["findings"]))

    def test_jsonc_overrides_and_permissions(self):
        (self.home / "config.json").write_text(
            '// User settings belong in settings.json.\n// This file is managed automatically.\n'
            '{"trustedFolders":["fixture-marker"],"allowed_urls":["*"],'
            '"permissions":{"deny":["fixture-marker"]}}', encoding="utf-8"
        )
        (self.home / "settings.json").write_text(
            '{/* comment */ "allowedUrls":["https://*", "*://*", "https://fixture-marker",],'
            '"denied_urls":["fixture-marker"],"sandbox":{"enabled":false},'
            '"permissions":{"disableBypassPermissionsMode":true,'
            '"allow":["Edit(fixture-marker)", 1, ""],"ask":["fixture-marker"],},}',
            encoding="utf-8",
        )
        result = self.collect()
        summary = result["summary"]
        for key in ("trusted_folders", "denied_urls", "allow_rules", "ask_rules", "deny_rules"):
            self.assertEqual(summary["copilot_cli_" + key], 1)
        self.assertEqual(summary["copilot_cli_allowed_urls"], 3)
        self.assertTrue(summary["copilot_cli_sandbox_disabled"])
        self.assertTrue(summary["copilot_cli_disable_bypass_permissions_mode"])
        self.assertEqual({r["decision"] for r in result["rules"]}, {"allow", "ask", "deny"})
        self.assertEqual(
            {r["decision"]: r["settings_source"] for r in result["rules"]},
            {"allow": "settings.json", "ask": "settings.json", "deny": "config.json"},
        )
        alerts = {f["id"]: f for f in result["findings"]}
        wildcard = alerts["vscode.copilot_cli.allowed_urls_wildcard"]
        self.assertEqual(wildcard["severity"], "medium")
        self.assertEqual(wildcard["evidence_count"], 2)
        self.assertEqual(alerts["vscode.copilot_cli.allow_rules"]["severity"], "low")

    def test_sandbox_disabled(self):
        path = self.home / "settings.json"
        for enabled in (False, True, "false", None):
            with self.subTest(enabled=enabled):
                path.write_text(json.dumps({"sandbox": {"enabled": enabled}}), encoding="utf-8")
                alerts = {f["id"]: f["severity"] for f in self.collect()["findings"]}
                self.assertEqual(alerts, {"vscode.copilot_cli.sandbox_disabled": "low"} if enabled is False else {})

    def test_cli_mcp(self):
        (self.home / "mcp-config.json").write_text(
            '{"mcpServers":{ // servers\n"fixture-marker":{"url":"https://fixture-marker",'
            '"headers":{"fixture-marker":"fixture-marker"}},'
            '"local":{"command":"fixture-marker","env":{"fixture-marker":"fixture-marker"}},}}',
            encoding="utf-8",
        )
        result = self.collect()
        self.assertEqual(result["summary"]["copilot_cli_mcp_servers"], 2)
        self.assertIn("vscode.copilot_cli.mcp.non_local_server", ids(result["findings"]))
        remote, local = result["rules"]
        for rule in (remote, local):
            self.assertTrue({"has_headers", "has_env"}.isdisjoint(rule))
        self.assertEqual(local["rule"], "mcp:stdio")

    def test_repo_counts(self):
        (self.home / "settings.json").write_text("{}", encoding="utf-8")
        repo = self.root / "fixture-marker"
        folder = repo / ".github" / "copilot"
        folder.mkdir(parents=True)
        for filename in ("settings.json", "settings.local.json"):
            (folder / filename).write_text(
                '{"permissions":{"ask":["fixture-marker"],"deny":[false]}}', encoding="utf-8"
            )
        result = self.collect()
        self.assertEqual(result["summary"]["copilot_cli_repo_settings_files"], 2)
        self.assertEqual(result["summary"]["copilot_cli_repo_rules"], 2)
        self.assertEqual(result["rules"], [])

    def test_metadata_only(self):
        for index in range(2):
            folder = self.home / "session-state" / f"fixture-marker-{index}"
            folder.mkdir(parents=True)
            (folder / "events.jsonl").touch()
            stamp = 1704067200 + index * 86400
            os.utime(folder / "events.jsonl", (stamp, stamp))
            os.utime(folder, (stamp, stamp))
        logs = self.home / "logs"
        logs.mkdir()
        (logs / "fixture-marker.log").touch()
        (logs / "ignored.txt").touch()
        with mock.patch.object(Path, "open", side_effect=AssertionError):
            summary = vscode._cli_activity(self.home)
        self.assertEqual(summary["copilot_cli_sessions"], 2)
        self.assertEqual(summary["copilot_cli_logs"], 1)
        self.assertEqual(summary["copilot_cli_last_activity"], "2024-01-02")

    def test_session_append_updates_activity(self):
        folder = self.home / "session-state" / "session"
        folder.mkdir(parents=True)
        events = folder / "events.jsonl"
        events.touch()
        os.utime(folder, (1704067200, 1704067200))
        with events.open("a", encoding="utf-8") as stream:
            stream.write("fixture-marker")
        os.utime(events, (1704240000, 1704240000))
        with mock.patch.object(Path, "open", side_effect=AssertionError):
            self.assertEqual(vscode._cli_activity(self.home)["copilot_cli_last_activity"], "2024-01-03")

    def test_malformed_config(self):
        (self.home / "settings.json").write_text("fixture-marker", encoding="utf-8")
        (self.home / "config.json").write_text("[", encoding="utf-8")
        finding, = self.collect()["findings"]
        self.assertEqual(finding["id"], "vscode.copilot_cli.parse_error")
        self.assertEqual(finding["evidence_count"], 2)

    def test_user_mcp_parse_error(self):
        user = self.root / "Code" / "User"
        user.mkdir(parents=True)
        (user / "mcp.json").write_text("{fixture-marker", encoding="utf-8")
        findings = self.collect()["findings"]
        self.assertIn("vscode.user_mcp.parse_error", ids(findings))
        self.assertNotIn("vscode.config.parse_error", ids(findings))

    def test_shared_repo_candidates(self):
        (self.root / "Code").mkdir()
        (self.home / "settings.json").write_text("{}", encoding="utf-8")
        with mock.patch.object(vscode, "_repo_candidates", wraps=vscode._repo_candidates) as candidates:
            self.collect()
        candidates.assert_called_once_with([self.root])

    def test_user_mcp(self):
        user = self.root / "Code" / "User"
        user.mkdir(parents=True)
        (user / "mcp.json").write_text(
            '{"inputs":[],"servers":{"fixture-marker":{"url":"https://fixture-marker"},}}',
            encoding="utf-8",
        )
        result = self.collect()
        self.assertEqual(result["summary"]["user_mcp_servers"], 1)
        self.assertIn("vscode.user_mcp.non_local_server", ids(result["findings"]))
        self.assertNotIn("vscode.mcp.non_local_server", ids(result["findings"]))
        rule, = result["rules"]
        self.assertEqual(rule["scope"], "user")
        self.assertEqual(rule["rule"], "mcp:http")


if __name__ == "__main__":
    unittest.main()
