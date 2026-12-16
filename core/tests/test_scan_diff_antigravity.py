"""scan_diff over real Antigravity collector output: MCP, posture and allow-rule changes."""

from __future__ import annotations

import importlib.util
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

import bootstrap  # noqa: E402,F401
import paths  # noqa: E402
import scan_diff  # noqa: E402

REPO = Path(__file__).resolve().parents[2]
_spec = importlib.util.spec_from_file_location(
    "agy_collector_for_diff", REPO / "components" / "antigravity" / "antigravity.py"
)
agy = importlib.util.module_from_spec(_spec)
sys.modules["agy_collector_for_diff"] = agy
_spec.loader.exec_module(agy)


def scan(root: Path, settings: dict, servers: dict) -> dict:
    """Build an Antigravity evidence envelope from a synthetic tree under root."""
    home = root / ".gemini" / "antigravity-cli"
    home.mkdir(parents=True, exist_ok=True)
    (home / "settings.json").write_text(json.dumps(settings), encoding="utf-8")
    config = root / ".gemini" / "config"
    config.mkdir(parents=True, exist_ok=True)
    (config / "mcp_config.json").write_text(json.dumps({"mcpServers": servers}), encoding="utf-8")
    tp = paths.resolve_tool_paths(cli_overrides={"antigravity_home": str(home)})
    return agy.collect(tp, repo_roots=[], appdata=root / "AppData", localappdata=root / "Local")


class TestAntigravityDiff(unittest.TestCase):
    def test_posture_mcp_and_allow_rule_changes(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            before = scan(root, {"toolPermission": "request-review", "permissions": {"allow": ["command(git status)"]}},
                          {"docs": {"command": "node"}})
            after = scan(
                root,
                {"toolPermission": "always-proceed",
                 "permissions": {"allow": ["command(git status)", "command(*)"]}},
                {"docs": {"command": "node"}, "search": {"command": "node"}},
            )
        entry, _findings = scan_diff._diff_collector("antigravity", before, after)
        self.assertEqual(entry["mcp_servers"]["added"], ["search"])
        self.assertEqual(entry["mcp_servers"]["removed"], [])
        added_ids = {f["id"] for f in entry["findings"]["added"]}
        self.assertIn("antigravity.permission.always_proceed", added_ids)
        self.assertIn("antigravity.permission.wildcard_command", added_ids)
        self.assertEqual([r["rule"] for r in entry["allow_rules"]["added"] if r["rule_type"] == "bash"], ["command(*)"])
        moved = {c["key"] for c in entry["counters"]}
        self.assertIn("permission_allow_rules", moved)
        self.assertIn("mcp_servers", moved)

    def test_posture_without_findings_and_mcp_permission(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            before = scan(root, {"toolPermission": "request-review"}, {})
            after = scan(root, {"toolPermission": "proceed-in-sandbox"}, {})
            entry, _ = scan_diff._diff_collector("antigravity", before, after)
            self.assertEqual(entry["posture"], [
                {"key": "tool_permission", "before": "request-review", "after": "proceed-in-sandbox"}
            ])
            changed = scan(root, {"permissions": {"allow": ["mcp(docs/search)"]}}, {})
            entry, findings = scan_diff._diff_collector("antigravity", before, changed)
            self.assertEqual(entry["mcp_servers"]["added"], [])
            self.assertIn("mcp(docs/search)", [f.get("sample_redacted") for f in findings])

    def test_removed_server_and_resolved_posture(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            before = scan(root, {"toolPermission": "always-proceed"}, {"gone": {"command": "node"}})
            after = scan(root, {"toolPermission": "strict"}, {})
        entry, _ = scan_diff._diff_collector("antigravity", before, after)
        self.assertEqual(entry["mcp_servers"]["removed"], ["gone"])
        resolved = {f["id"] for f in entry["findings"]["resolved"]}
        self.assertIn("antigravity.permission.always_proceed", resolved)

    def test_new_high_finding_is_reported_in_the_changes_envelope(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            prev_root = root / "prev"
            cur_root = root / "cur"
            for target, settings in ((prev_root, {"toolPermission": "strict"}),
                                     (cur_root, {"toolPermission": "always-proceed"})):
                env = scan(root / f"home-{target.name}", settings, {})
                (target / "evidence").mkdir(parents=True)
                (target / "evidence" / "antigravity.json").write_text(json.dumps(env), encoding="utf-8")
            envelope = scan_diff.build_changes_envelope(cur_root, prev_root)
        ids = {f["id"] for f in envelope["findings"]}
        self.assertIn("changes.finding.new.antigravity.antigravity.permission.always_proceed", ids)


if __name__ == "__main__":
    unittest.main()
