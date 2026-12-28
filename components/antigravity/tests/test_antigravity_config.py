"""
Tests for antigravity.py: settings posture, permission rules, MCP config,
plugins, hooks and the absent-install case.

Run:
    python -m unittest discover -s components/antigravity/tests -p "test_*.py" -v
"""

from __future__ import annotations

import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

os.environ["USERPROFILE"] = r"C:\Users\Test User"
os.environ["APPDATA"] = r"C:\Users\Test User\AppData\Roaming"

import bootstrap  # noqa: E402,F401
import fixtures  # noqa: E402

agy = fixtures.load_collector()


def ids(findings):
    return {f["id"] for f in findings}


class Tree:
    """A temp Antigravity layout: <root>/.gemini/{antigravity-cli,config}."""

    def __init__(self, root: Path):
        self.root = root
        self.home = root / ".gemini" / "antigravity-cli"
        self.config = root / ".gemini" / "config"
        self.home.mkdir(parents=True, exist_ok=True)
        self.tp = fixtures.make_paths(root)

    def settings(self, data: dict):
        fixtures.write_json(self.home / "settings.json", data)

    def collect(self, repo_roots=None):
        return agy.collect(
            self.tp,
            repo_roots=repo_roots if repo_roots is not None else [],
            appdata=self.root / "AppData" / "Roaming",
            localappdata=self.root / "AppData" / "Local",
        )


class TestAbsentInstall(unittest.TestCase):
    def test_missing_home_is_not_installed(self):
        with tempfile.TemporaryDirectory() as tmp:
            tree = Tree(Path(tmp))
            tree.home.rmdir()
            env = tree.collect()
            self.assertFalse(env["platform_detected"])
            self.assertEqual(env["collector"], "antigravity")
            self.assertEqual(env["findings"], [])
            self.assertEqual(env["rules"], [])
            self.assertEqual(env["summary"]["conversation_count"], 0)

    def test_empty_home_has_no_crash_and_default_posture(self):
        with tempfile.TemporaryDirectory() as tmp:
            env = Tree(Path(tmp)).collect()
            self.assertTrue(env["platform_detected"])
            self.assertEqual(env["summary"]["tool_permission"], "request-review")
            self.assertEqual(env["summary"]["mcp_servers"], 0)
            self.assertFalse(env["summary"]["credential_store_present"])


class TestSettingsPosture(unittest.TestCase):
    def parse(self, data):
        return agy.parse_settings(data)

    def test_always_proceed_is_high(self):
        _, findings, extras = self.parse({"toolPermission": "always-proceed"})
        hit = next(f for f in findings if f["id"] == "antigravity.permission.always_proceed")
        self.assertEqual(hit["severity"], "high")
        self.assertEqual(extras["tool_permission"], "always-proceed")

    def test_default_modes_raise_no_permission_finding(self):
        for mode in ("request-review", "proceed-in-sandbox", "strict"):
            _, findings, _ = self.parse({"toolPermission": mode})
            self.assertNotIn("antigravity.permission.always_proceed", ids(findings), mode)

    def test_agent_mode_auto(self):
        _, findings, extras = self.parse({"agentMode": "auto"})
        self.assertIn("antigravity.agent_mode.auto", ids(findings))
        self.assertEqual(extras["agent_mode"], "auto")
        _, findings, _ = self.parse({"agentMode": "plan"})
        self.assertNotIn("antigravity.agent_mode.auto", ids(findings))

    def test_non_workspace_access(self):
        _, findings, extras = self.parse({"allowNonWorkspaceAccess": True})
        self.assertIn("antigravity.workspace.non_workspace_access", ids(findings))
        self.assertTrue(extras["allow_non_workspace_access"])
        _, findings, _ = self.parse({"allowNonWorkspaceAccess": False})
        self.assertNotIn("antigravity.workspace.non_workspace_access", ids(findings))

    def test_terminal_sandbox(self):
        _, findings, extras = self.parse({"enableTerminalSandbox": True})
        self.assertNotIn("antigravity.sandbox.off", ids(findings))
        self.assertTrue(extras["terminal_sandbox_enabled"])
        _, findings, _ = self.parse({"toolPermission": "strict"})
        self.assertIn("antigravity.sandbox.off", ids(findings))

    def test_artifact_review_always_proceed(self):
        _, findings, _ = self.parse({"artifactReviewPolicy": "always-proceed"})
        self.assertIn("antigravity.artifact_review.always_proceed", ids(findings))

    def test_custom_model_values_are_key_names_only(self):
        data = {
            "customModelsConfig": {"my-model": {"endpoint": "https://models.example.test/v1"}},
            "gcp": {"project": "demo-project"},
            "model": "gemini-test",
        }
        _, findings, extras = self.parse(data)
        self.assertEqual(extras["custom_models_config_keys"], ["my-model"])
        self.assertEqual(extras["gcp_keys"], ["project"])
        self.assertNotIn("models.example.test", json.dumps(extras))
        self.assertNotIn("antigravity.settings.secret", ids(findings))

    def test_secret_in_custom_models_is_flagged_and_masked(self):
        fake = "sk-ant-FAKEFAKEFAKEFAKE1234"
        _, findings, extras = self.parse({"customModelsConfig": {"m": {"apiKey": fake}}})
        hit = next(f for f in findings if f["id"] == "antigravity.settings.secret")
        self.assertEqual(hit["severity"], "critical")
        self.assertTrue(hit["secret_redacted"])
        self.assertNotIn(fake, json.dumps(findings) + json.dumps(extras))


class TestPermissionRules(unittest.TestCase):
    def rules_for(self, allow=(), ask=(), deny=()):
        return agy.parse_settings(
            {"permissions": {"allow": list(allow), "ask": list(ask), "deny": list(deny)}}
        )

    def test_wildcard_allows_are_flagged(self):
        allow = ["command(*)", "mcp(*)", "read_file(*)", "write_file(*)", "read_url(*)"]
        _, findings, extras = self.rules_for(allow=allow)
        found = ids(findings)
        for action in ("command", "mcp", "read_file", "write_file", "read_url"):
            self.assertIn(f"antigravity.permission.wildcard_{action}", found)
        severity = {f["id"]: f["severity"] for f in findings}
        self.assertEqual(severity["antigravity.permission.wildcard_command"], "high")
        self.assertEqual(severity["antigravity.permission.wildcard_read_url"], "medium")
        self.assertEqual(extras["permission_allow_rules"], 5)

    def test_regex_wildcard_counts_as_broad(self):
        _, findings, _ = self.rules_for(allow=["command(regex:.*)"])
        self.assertIn("antigravity.permission.wildcard_command", ids(findings))

    def test_priority_and_windows_matching(self):
        rules, findings, _ = self.rules_for(
            deny=["read_file(C:\\private)", "mcp(docs/*)", "command(regex:git( .*)?)"],
            ask=["command(*)", "mcp(docs/search)", "read_url(example.test)"],
            allow=["command(regex:^.*$)", "command(git push)", "mcp(docs/search)",
                   "write_file(D:/private/a)", "read_url(a.example.test)", "mcp(other/query)"],
        )
        by_rule = {r["rule"]: r["decision"] for r in rules}
        self.assertEqual(by_rule["command(regex:^.*$)"], "ask")
        self.assertEqual(by_rule["command(git push)"], "deny")
        self.assertEqual(by_rule["mcp(docs/search)"], "deny")
        self.assertEqual(by_rule["mcp(other/query)"], "allow")
        self.assertEqual(by_rule["write_file(D:/private/a)"], "deny")
        self.assertEqual(by_rule["read_url(a.example.test)"], "ask")
        self.assertNotIn("antigravity.permission.wildcard_command", ids(findings))

    def test_literal_commands_and_non_command_regexes_are_not_wildcards(self):
        _, findings, _ = self.rules_for(allow=["command(.*)", "command(curl *)", "read_file(regex:.*)"])
        self.assertFalse([f for f in ids(findings) if f.startswith("antigravity.permission.")])

    def test_narrow_allows_are_not_flagged(self):
        _, findings, _ = self.rules_for(allow=["command(git status)", "mcp(docs/search)", "read_file(C:\\work\\*)"])
        self.assertFalse([f for f in ids(findings) if f.startswith("antigravity.permission.")])

    def test_curl_and_unsandboxed(self):
        _, findings, _ = self.rules_for(allow=["command(regex:curl .*)", "unsandboxed(npm install)"])
        self.assertIn("antigravity.permission.command_curl_wide", ids(findings))
        self.assertIn("antigravity.permission.unsandboxed_allow", ids(findings))

    def test_deny_and_ask_wildcards_are_not_findings(self):
        rules, findings, extras = self.rules_for(ask=["command(*)"], deny=["mcp(*)"])
        self.assertFalse([f for f in ids(findings) if f.startswith("antigravity.permission.")])
        self.assertEqual({r["decision"] for r in rules}, {"ask", "deny"})
        self.assertEqual(extras["permission_ask_rules"], 1)
        self.assertEqual(extras["permission_deny_rules"], 1)

    def test_rule_rows(self):
        rules, _, _ = self.rules_for(allow=["command(git status)", "mcp(docs/*)", "read_url(https://example.test/*)"])
        by_type = {r["rule_type"] for r in rules}
        self.assertEqual(by_type, {"bash", "other", "web_fetch"})
        for rule in rules:
            self.assertEqual(rule["platform"], "antigravity")
            self.assertEqual(rule["source_kind"], "user_config")
            self.assertEqual(rule["decision"], "allow")

    def test_malformed_entries_do_not_crash(self):
        rules, _, extras = agy.parse_settings(
            {"permissions": {"allow": [1, None, "", "nonsense", "command("], "deny": "x"}}
        )
        self.assertEqual(extras["permission_deny_rules"], 0)
        self.assertEqual(rules, [])


class TestMcpConfig(unittest.TestCase):
    def parse(self, path):
        return agy.parse_mcp_config(
            path, scope="user", scope_label="global",
            source_kind="user_config", settings_source="config mcp_config.json",
        )

    def test_empty_file_is_zero_servers_not_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "mcp_config.json"
            path.write_bytes(b"")
            rules, findings, names = self.parse(path)
            self.assertEqual((rules, findings, names), ([], [], set()))
            path.write_text("  \n", encoding="utf-8")
            self.assertEqual(self.parse(path)[2], set())

    def test_missing_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.assertEqual(self.parse(Path(tmp) / "nope.json"), ([], [], set()))

    def test_broken_json_is_low_parse_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = fixtures.write(Path(tmp) / "mcp_config.json", "{not json")
            _, findings, names = self.parse(path)
            self.assertEqual(names, set())
            self.assertEqual(ids(findings), {"antigravity.config.parse_error"})
            self.assertEqual(findings[0]["severity"], "low")

    def test_stdio_url_and_legacy_server_url(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = fixtures.write_json(Path(tmp) / "mcp_config.json", {"mcpServers": {
                "local-stdio": {"command": "node", "args": ["server.js"]},
                "remote-url": {"url": "https://mcp.example.test/sse"},
                "legacy": {"serverUrl": "https://legacy.example.test/mcp"},
                "loopback": {"url": "http://127.0.0.1:8080/mcp"},
            }})
            rules, findings, names = self.parse(path)
            self.assertEqual(names, {"local-stdio", "remote-url", "legacy", "loopback"})
            self.assertEqual({r["rule"] for r in rules}, {f"mcp__{n}" for n in names})
            external = [f for f in findings if f["id"] == "antigravity.mcp.external_server"]
            samples = {f["sample_redacted"] for f in external}
            self.assertEqual(samples, {"mcpServers.remote-url", "mcpServers.legacy"})

    def test_env_and_args_secrets_are_masked(self):
        fake_env = "sk-ant-FAKEFAKEFAKEFAKE1234"
        fake_arg = "ghp_FAKEFAKEFAKEFAKEFAKEFAKE1234"
        with tempfile.TemporaryDirectory() as tmp:
            path = fixtures.write_json(Path(tmp) / "mcp_config.json", {"mcpServers": {
                "s1": {"command": "node", "env": {"API_KEY": fake_env}},
                "s2": {"command": "npx", "args": ["--token", fake_arg]},
            }})
            rules, findings, _ = self.parse(path)
            got = ids(findings)
            self.assertIn("antigravity.mcp.env_secret", got)
            self.assertIn("antigravity.mcp.args_secret", got)
            blob = json.dumps(rules) + json.dumps(findings)
            self.assertNotIn(fake_env, blob)
            self.assertNotIn(fake_arg, blob)
            for f in findings:
                if f["id"].endswith("_secret"):
                    self.assertEqual(f["severity"], "critical")
                    self.assertTrue(f["secret_redacted"])

    def test_headers_and_url_params_never_enter_findings(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = fixtures.write_json(Path(tmp) / "mcp_config.json", {"mcpServers": {
                "remote": {"serverUrl": "https://example.test/mcp?token=FAKE-QUERY",
                           "headers": {"Authorization": "Bearer FAKE-HEADER"}},
                "local": {"command": "node", "args": ["--token", "FAKE-ARG"]},
            }})
            rules, findings, _ = self.parse(path)
            self.assertNotIn("FAKE-", json.dumps([rules, findings]))
            self.assertIn("antigravity.mcp.env_secret", ids(findings))
            self.assertEqual(sum(f["id"] == "antigravity.mcp.args_secret" for f in findings), 2)

    def test_builtin_remote_server_is_flagged_external(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = fixtures.write_json(Path(tmp) / "mcp_config.json",
                                       {"mcpServers": {"vendor": {"url": "https://vendor.example.test/mcp"}}})
            _, findings, names = agy.parse_mcp_config(
                path, scope="user", scope_label="builtin", source_kind="user_config",
                settings_source="builtin plugin mcp_config.json",
            )
            self.assertEqual(names, {"vendor"})
            self.assertIn("antigravity.mcp.external_server", ids(findings))


class TestPlugins(unittest.TestCase):
    def test_enabled_precedence(self):
        enabled = agy.plugin_enabled
        self.assertTrue(enabled("p", {}, {}))
        self.assertFalse(enabled("p", {"disabled": True}, {}))
        self.assertTrue(enabled("p", {"disabled": True}, {"p": {"enabled": True}}))
        self.assertFalse(enabled("p", {}, {"p": {"enabled": False}}))
        self.assertTrue(enabled("p", {"disabled": True}, {"p": {}}) is False)

    def test_plugin_mcp_only_counts_when_enabled(self):
        with tempfile.TemporaryDirectory() as tmp:
            tree = Tree(Path(tmp))
            plugins = tree.config / "plugins"
            for name in ("on-default", "off-by-manifest", "off-by-config", "on-by-config"):
                fixtures.write_json(plugins / name / "mcp_config.json",
                                    {"mcpServers": {f"srv-{name}": {"command": "node"}}})
            fixtures.write_json(plugins / "off-by-manifest" / "plugin.json", {"disabled": True})
            fixtures.write_json(plugins / "on-by-config" / ".gemini-plugin" / "plugin.json", {"disabled": True})
            fixtures.write_json(tree.config / "config.json", {"plugins": {
                "off-by-config": {"enabled": False},
                "on-by-config": {"enabled": True},
            }})
            env = tree.collect()
            names = {r["rule"] for r in env["rules"] if r["rule_type"] == "mcp_tool"}
            self.assertEqual(names, {"mcp__srv-on-default", "mcp__srv-on-by-config"})
            summary = env["summary"]
            self.assertEqual(summary["plugins"], 4)
            self.assertEqual(summary["plugins_enabled"], 2)
            self.assertEqual(summary["plugins_disabled"], 2)
            self.assertEqual(summary["mcp_servers"], 2)
            self.assertEqual(summary["mcp_servers_inactive"], 2)

    def test_hooks_of_disabled_plugin_are_ignored(self):
        with tempfile.TemporaryDirectory() as tmp:
            tree = Tree(Path(tmp))
            plugins = tree.config / "plugins"
            hooks = {"hooks": {"PreToolUse": [{"hooks": [{"type": "command", "command": "audit.exe --all"}]}]}}
            fixtures.write_json(plugins / "active" / "hooks.json", hooks)
            fixtures.write_json(plugins / "inactive" / "hooks.json", hooks)
            fixtures.write_json(tree.config / "config.json", {"plugins": {"inactive": {"enabled": False}}})
            env = tree.collect()
            hook_findings = [f for f in env["findings"] if f["id"] == "antigravity.hooks.lifecycle_command"]
            self.assertEqual(len(hook_findings), 1)
            self.assertEqual(hook_findings[0]["severity"], "high")
            self.assertEqual(hook_findings[0]["sample_redacted"], "audit.exe")
            self.assertEqual(env["summary"]["hook_commands"], 1)

    def test_named_hooks_global_workspace_and_sidecars(self):
        with tempfile.TemporaryDirectory() as tmp:
            tree = Tree(Path(tmp))
            fixtures.write_json(tree.config / "hooks.json", {
                "preflight": {"PreToolUse": [{"matcher": "*", "hooks": [
                    {"command": '"C:\\Program Files\\tool.exe" --token FAKE-SECRET'},
                    {"type": "prompt", "command": "PRIVATE-PROMPT"},
                ]}]},
                "disabled": {"enabled": False, "Stop": [{"command": "PRIVATE-DISABLED"}]},
            })
            workspace = Path(tmp) / "repos" / "nested" / "src" / "_agents"
            fixtures.write_json(workspace / "hooks.json", {
                "notify": {"PreInvocation": [{"command": "notify.exe"}], "Stop": [{"command": "end.exe"}]},
            })
            plugins = tree.home / "builtin" / "plugins"
            for name in ("on", "off"):
                fixtures.write(plugins / name / "sidecars" / "panel" / "sidecar.json", "PRIVATE-SIDECAR")
            fixtures.write_json(plugins / "off" / ".antigravity-plugin" / "plugin.json", {"disabled": True})
            env = tree.collect([Path(tmp) / "repos"])
            self.assertEqual(env["summary"]["hook_commands"], 3)
            self.assertEqual(env["summary"]["plugin_sidecars"], 1)
            self.assertIn("antigravity.plugin.sidecar", ids(env["findings"]))
            high = [f for f in env["findings"] if f["severity"] == "high"]
            self.assertEqual(high[0]["sample_redacted"], "tool.exe")
            self.assertIn("PreToolUse", high[0]["title"])
            self.assertNotIn("PRIVATE-", json.dumps(env))
            self.assertNotIn("FAKE-SECRET", json.dumps(env))

    def test_workspace_registration_filters_and_cycles(self):
        with tempfile.TemporaryDirectory() as tmp:
            tree = Tree(Path(tmp))
            workspace = Path(tmp) / "repo"
            for name in ("one", "two", "three"):
                fixtures.write_json(workspace / "shared" / name / "mcp_config.json",
                                    {"mcpServers": {name: {"command": "node"}}})
            fixtures.write_json(workspace / "_agent" / "plugins.json", {
                "inherits": [{"path": "shared.json", "exclude": ["two"]}],
            })
            fixtures.write_json(workspace / "shared.json", {
                "inherits": [{"path": "_agent/plugins.json"}],
                "entries": [{"path": "shared", "include_only": ["one", "two"]}],
            })
            env = tree.collect([workspace])
            self.assertEqual([r["rule"] for r in env["rules"]], ["mcp__one"])
            self.assertEqual(env["rules"][0]["scope"], "project")

    def test_registered_plugin_path_is_followed(self):
        with tempfile.TemporaryDirectory() as tmp:
            tree = Tree(Path(tmp))
            external = Path(tmp) / "elsewhere" / "ext-plugin"
            fixtures.write_json(external / "mcp_config.json", {"mcpServers": {"ext": {"command": "node"}}})
            fixtures.write_json(tree.config / "plugins.json",
                                {"entries": [{"path": str(external)}, {"path": str(Path(tmp) / "gone")}], "inherits": ["x"]})
            env = tree.collect()
            self.assertIn("mcp__ext", {r["rule"] for r in env["rules"]})

    def test_workspace_plugin_scope_and_trusted_workspace(self):
        with tempfile.TemporaryDirectory() as tmp:
            tree = Tree(Path(tmp))
            repo = Path(tmp) / "code" / "demo-repo"
            (repo / ".git").mkdir(parents=True)
            fixtures.write_json(repo / ".agents" / "plugins" / "wp" / "mcp_config.json",
                                {"mcpServers": {"ws-server": {"command": "node"}}})
            fixtures.write(repo / ".agents" / "rules" / "style.md", "rule")
            trusted_only = Path(tmp) / "elsewhere" / "trusted-ws"
            fixtures.write_json(trusted_only / ".agent" / "plugins" / "tp" / "hooks.json",
                                {"hooks": {"Stop": [{"command": "notify.exe"}]}})
            tree.settings({"trustedWorkspaces": [str(trusted_only)]})
            env = tree.collect(repo_roots=[Path(tmp) / "code"])
            ws_rules = [r for r in env["rules"] if r["rule"] == "mcp__ws-server"]
            self.assertEqual(len(ws_rules), 1)
            self.assertEqual(ws_rules[0]["scope"], "project")
            self.assertEqual(ws_rules[0]["source_kind"], "project_config")
            self.assertIn("antigravity.hooks.lifecycle_command", ids(env["findings"]))
            self.assertEqual(env["summary"]["workspace_agent_dirs"], 2)
            self.assertEqual(env["summary"]["workspace_rule_files"], 1)
            self.assertEqual(env["summary"]["trusted_workspaces"], 1)


class TestCollectPosture(unittest.TestCase):
    def test_full_settings_end_to_end(self):
        with tempfile.TemporaryDirectory() as tmp:
            tree = Tree(Path(tmp))
            tree.settings({
                "toolPermission": "always-proceed",
                "agentMode": "auto",
                "allowNonWorkspaceAccess": True,
                "permissions": {"allow": ["command(*)"], "deny": ["command(rm *)"]},
            })
            fixtures.write_json(tree.config / "mcp_config.json",
                                {"mcpServers": {"docs": {"command": "node"}}})
            env = tree.collect()
            got = ids(env["findings"])
            for needed in (
                "antigravity.permission.always_proceed",
                "antigravity.agent_mode.auto",
                "antigravity.workspace.non_workspace_access",
                "antigravity.permission.wildcard_command",
            ):
                self.assertIn(needed, got)
            self.assertEqual(env["summary"]["mcp_servers"], 1)
            self.assertEqual(env["summary"]["permission_allow_rules"], 1)
            self.assertEqual(env["summary"]["rules"], len(env["rules"]))
            json.dumps(env)

    def test_bom_and_large_configs(self):
        with tempfile.TemporaryDirectory() as tmp:
            tree = Tree(Path(tmp))
            fixtures.write(tree.home / "settings.json", '\ufeff{"toolPermission":"strict","agentMode":"auto"}')
            with (tree.home / "plugins.json").open("wb") as handle:
                handle.truncate(10 * 1024 * 1024)
            tree.config.mkdir()
            with (tree.config / "mcp_config.json").open("wb") as handle:
                handle.truncate(10 * 1024 * 1024)
            env = tree.collect()
            self.assertEqual(env["summary"]["tool_permission"], "strict")
            self.assertNotIn("antigravity.agent_mode.auto", ids(env["findings"]))
            self.assertIn("antigravity.config.parse_error", ids(env["findings"]))

    def test_broken_settings_is_low_parse_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            tree = Tree(Path(tmp))
            fixtures.write(tree.home / "settings.json", "{broken")
            env = tree.collect()
            self.assertIn("antigravity.config.parse_error", ids(env["findings"]))
            self.assertFalse(env["summary"]["settings_parsed"])

    def test_credential_store_is_presence_only(self):
        with tempfile.TemporaryDirectory() as tmp:
            tree = Tree(Path(tmp))
            marker = Path(tmp) / "AppData" / "Roaming" / "Antigravity" / "credential-user-scope"
            fixtures.write(marker, "TOP-SECRET-CREDENTIAL-BYTES")
            fixtures.write(tree.home / "installation_id", "PRIVATE-INSTALL")
            original = Path.open

            def check(path, *args, **kwargs):
                self.assertNotIn(path.name, {"installation_id", "credential-user-scope"})
                return original(path, *args, **kwargs)

            with mock.patch.object(Path, "open", check):
                env = tree.collect()
            self.assertTrue(env["summary"]["credential_store_present"])
            self.assertIn("antigravity.auth.present_excluded", ids(env["findings"]))
            self.assertNotIn("TOP-SECRET-CREDENTIAL-BYTES", json.dumps(env))


if __name__ == "__main__":
    unittest.main()
