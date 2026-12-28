"""Antigravity CLI in the access map, briefing, remediation and finding detail."""

from __future__ import annotations

import importlib.util
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "core"))
sys.path.insert(0, str(ROOT / "report"))

import paths  # noqa: E402
from access_map import AGENTS, build_access_map  # noqa: E402
from finding_detail import describe_path  # noqa: E402
from remediation import guidance_for  # noqa: E402


def _load(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


agy = _load("agy_collector_for_briefing", ROOT / "components" / "antigravity" / "antigravity.py")
briefing = _load("briefing_for_agy", ROOT / "report" / "build-briefing.py")


def collect(root: Path, settings: dict, servers: dict | None = None) -> dict:
    home = root / ".gemini" / "antigravity-cli"
    home.mkdir(parents=True, exist_ok=True)
    (home / "settings.json").write_text(json.dumps(settings), encoding="utf-8")
    if servers is not None:
        config = root / ".gemini" / "config"
        config.mkdir(parents=True, exist_ok=True)
        (config / "mcp_config.json").write_text(json.dumps({"mcpServers": servers}), encoding="utf-8")
    tp = paths.resolve_tool_paths(cli_overrides={"antigravity_home": str(home)})
    return agy.collect(tp, repo_roots=[], appdata=root / "AppData", localappdata=root / "Local")


class TestAccessMap(unittest.TestCase):
    def test_antigravity_is_a_row(self):
        self.assertIn(("antigravity", "Antigravity", "antigravity"), AGENTS)
        grid = build_access_map({})
        row = next(r for r in grid["rows"] if r["id"] == "antigravity")
        self.assertFalse(row["present"])
        self.assertEqual(grid["cells"]["antigravity"]["shell"]["value"], "unknown")

    def test_always_proceed_with_wildcards(self):
        with tempfile.TemporaryDirectory() as tmp:
            env = collect(
                Path(tmp),
                {"toolPermission": "always-proceed",
                 "permissions": {"allow": ["command(*)", "write_file(*)", "command(git push)"]}},
                {"docs": {"command": "node"}, "remote": {"url": "https://mcp.example.test/x"}},
            )
        cells = build_access_map({"antigravity": env})["cells"]["antigravity"]
        self.assertEqual(cells["shell"]["value"], "yes")
        self.assertIn("command(*)", cells["shell"]["reason"])
        self.assertEqual(cells["files"]["value"], "yes")
        self.assertEqual(cells["git"]["value"], "yes")
        self.assertEqual(cells["approval"]["value"], "yes")
        self.assertEqual(cells["network"]["value"], "yes")
        self.assertEqual(cells["network"]["mcp_count"], 2)
        self.assertEqual(cells["remote"]["value"], "unknown")

    def test_default_review_mode_asks(self):
        with tempfile.TemporaryDirectory() as tmp:
            env = collect(Path(tmp), {"toolPermission": "request-review", "agentMode": ""})
        cells = build_access_map({"antigravity": env})["cells"]["antigravity"]
        self.assertEqual(cells["approval"]["value"], "no")
        self.assertEqual(cells["shell"]["value"], "unknown")

    def test_read_file_allow_is_not_a_write_grant(self):
        with tempfile.TemporaryDirectory() as tmp:
            env = collect(Path(tmp), {"permissions": {"allow": ["read_file(*)"]}})
        self.assertNotEqual(build_access_map({"antigravity": env})["cells"]["antigravity"]["files"]["value"], "yes")

    def test_regex_command_wildcard_counts_as_unrestricted_shell(self):
        with tempfile.TemporaryDirectory() as tmp:
            env = collect(Path(tmp), {"permissions": {"allow": ["command(regex:.*)"]}})
        self.assertEqual(build_access_map({"antigravity": env})["cells"]["antigravity"]["shell"]["value"], "yes")

    def test_priority_in_map_and_no_phantom_servers(self):
        with tempfile.TemporaryDirectory() as tmp:
            env = collect(Path(tmp), {"toolPermission": "always-proceed", "permissions": {
                "deny": ["command(*)", "read_file(*)"],
                "allow": ["command(git push)", "write_file(*)", "mcp(docs/search)"],
            }})
        cells = build_access_map({"antigravity": env})["cells"]["antigravity"]
        self.assertEqual(cells["shell"]["value"], "no")
        self.assertNotEqual(cells["git"]["value"], "yes")
        self.assertNotEqual(cells["files"]["value"], "yes")
        self.assertEqual(cells["network"]["mcp_count"], 0)

    def test_auto_and_strict(self):
        with tempfile.TemporaryDirectory() as tmp:
            for mode, value in (("request-review", "partial"), ("strict", "no")):
                env = collect(Path(tmp), {"toolPermission": mode, "agentMode": "auto"})
                cells = build_access_map({"antigravity": env})["cells"]["antigravity"]
                self.assertEqual(cells["approval"]["value"], value)

    def test_unset_mode_without_settings_is_unknown(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / ".gemini" / "antigravity-cli"
            home.mkdir(parents=True)
            tp = paths.resolve_tool_paths(cli_overrides={"antigravity_home": str(home)})
            env = agy.collect(tp, repo_roots=[], appdata=Path(tmp) / "A", localappdata=Path(tmp) / "L")
        self.assertEqual(build_access_map({"antigravity": env})["cells"]["antigravity"]["approval"]["value"], "unknown")


class TestBriefing(unittest.TestCase):
    def _html(self, env: dict) -> str:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "evidence").mkdir()
            (root / "evidence" / "antigravity.json").write_text(json.dumps(env), encoding="utf-8")
            return briefing.build_html(root, customer="Example", operator="Test")

    def test_detected_install_shows_posture_and_state(self):
        with tempfile.TemporaryDirectory() as tmp:
            env = collect(Path(tmp), {"toolPermission": "always-proceed"}, {"docs": {"command": "node"}})
        html = self._html(env)
        self.assertIn("Antigravity CLI", html)
        self.assertIn("Antigravity CLI local permission state", html)
        self.assertIn("always-proceed", html)
        self.assertIn("bypassed", html)

    def test_absent_install_is_listed_as_not_detected(self):
        with tempfile.TemporaryDirectory() as tmp:
            tp = paths.resolve_tool_paths(cli_overrides={"antigravity_home": str(Path(tmp) / "none")})
            env = agy.collect(tp, repo_roots=[], appdata=Path(tmp) / "A", localappdata=Path(tmp) / "L")
        html = self._html(env)
        self.assertIn("Antigravity CLI", html)
        self.assertNotIn("Antigravity CLI local permission state", html)

    def test_no_prompt_or_hit_text_even_in_reveal_mode(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "evidence").mkdir()
            cases = [
                ("chat-history", "chat_history.secret.antigravity", "chat-history-hits/secret-hits.csv",
                 "raw/chat-history/antigravity/date.md"),
                ("pii-scan", "pii_scan.email_address", "pii-scan/findings.csv",
                 "D:/.gemini/antigravity-cli/history.jsonl"),
            ]
            for collector, fid, path, file in cases:
                env = collect(root, {})
                env["collector"] = collector
                env["findings"] = [{"id": fid, "title": "Test hit", "severity": "high",
                                    "category": "Secrets Exposure", "evidence_count": 1,
                                    "raw_evidence_ref": "raw/" + path}]
                (root / "evidence" / (collector + ".json")).write_text(json.dumps(env), encoding="utf-8")
                csv_path = root / "raw" / path
                csv_path.parent.mkdir(parents=True)
                csv_path.write_text(
                    "file,tool,type,entity,sample,before,after,line\n"
                    f"{file},antigravity,github_pat,EMAIL_ADDRESS,SENSITIVE-HIT,PRIVATE-PROMPT,PRIVATE-ANSWER,42\n",
                    encoding="utf-8")
            html = briefing.build_html(root, customer="Example", operator="Test", show_secrets=True)
            self.assertIn("line 42", html)
            for text in ("SENSITIVE-HIT", "PRIVATE-PROMPT", "PRIVATE-ANSWER"):
                self.assertNotIn(text, html)

    def test_tool_label_and_last_used(self):
        self.assertEqual(briefing.TOOL_LABELS["antigravity"], "Antigravity CLI")
        self.assertIn("antigravity", briefing.PLATFORM_COLLECTORS)
        envs = {"antigravity": {"summary": {"newest_activity": "2026-06-03T12:30:00+00:00"}}}
        self.assertEqual(briefing._tool_last_used("antigravity", envs), "2026-06-03")


class TestGuidance(unittest.TestCase):
    def test_every_antigravity_finding_has_a_guide(self):
        with tempfile.TemporaryDirectory() as tmp:
            env = collect(
                Path(tmp),
                {"toolPermission": "always-proceed", "agentMode": "auto", "allowNonWorkspaceAccess": True,
                 "artifactReviewPolicy": "always-proceed",
                 "permissions": {"allow": ["command(*)", "mcp(*)", "write_file(*)", "read_file(*)",
                                           "read_url(*)", "command(regex:curl .*)", "unsandboxed(x)"]}},
                {"remote": {"url": "https://mcp.example.test/x"}},
            )
        self.assertGreaterEqual(len(env["findings"]), 9)
        for finding in env["findings"]:
            guide = guidance_for(finding)
            self.assertTrue(guide and guide.get("steps"), finding["id"])
            self.assertTrue(finding["id"].startswith("antigravity."))

    def test_chat_secret_guide_and_path_description(self):
        guide = guidance_for({"id": "chat_history.secret.antigravity"})
        self.assertIn("antigravity-cli", " ".join(guide["steps"]))
        tool, kind = describe_path("D:\\data\\.gemini\\antigravity-cli\\brain\\c1\\.system_generated\\logs\\transcript.jsonl")
        self.assertEqual((tool, kind), ("Antigravity CLI", "conversation file"))
        self.assertEqual(describe_path("D:/data/.gemini/antigravity-cli/history.jsonl")[1], "prompt history")
        self.assertEqual(describe_path("D:/data/raw/chat-history/antigravity/2026-06-01.md")[0], "Antigravity CLI")


if __name__ == "__main__":
    unittest.main()
