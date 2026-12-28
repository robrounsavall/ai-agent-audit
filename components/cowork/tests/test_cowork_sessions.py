"""Unit tests for the Cowork session collector."""

from __future__ import annotations

import json
import os
import tempfile
import unittest
from pathlib import Path

os.environ["USERPROFILE"] = r"C:\Users\Test User"
os.environ["APPDATA"] = r"C:\Users\Test User\AppData\Roaming"

import bootstrap  # noqa: E402,F401
import cowork  # noqa: E402


def ids(findings):
    return {f["id"] for f in findings}


def make_fixture(root: Path) -> None:
    sess = root / "local-agent-mode-sessions" / "acct-1" / "org-1" / "local_aaaa"
    (sess / ".claude" / "projects" / "proj").mkdir(parents=True)
    (sess / ".claude" / "projects" / "proj" / "s1.jsonl").write_text("{}\n", encoding="utf-8")
    (sess / ".claude" / "projects" / "proj" / "s2.jsonl").write_text("{}\n", encoding="utf-8")
    (sess / "audit.jsonl").write_text("{}\n", encoding="utf-8")
    (sess / "outputs").mkdir()
    (sess / "outputs" / "report.docx").write_bytes(b"x")
    (sess / "uploads").mkdir()

    meta = root / "claude-code-sessions" / "acct-1" / "org-1"
    meta.mkdir(parents=True)
    (meta / "local_aaaa.json").write_text("{}", encoding="utf-8")

    cache = root / "cowork-file-preview" / "office-cache"
    cache.mkdir(parents=True)
    (cache / "abc123.pdf").write_bytes(b"%PDF")

    (root / "bridge-state.json").write_text(
        json.dumps({"acct:org": {"enabled": True, "environmentId": "env_x"}}),
        encoding="utf-8",
    )

    (root / "design").write_text("{}", encoding="utf-8")
    idb = root / "IndexedDB" / "https_claude.ai_0.indexeddb.leveldb"
    idb.mkdir(parents=True)
    (idb / "000001.log").write_bytes(b"x")


class TestCoworkCollect(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        make_fixture(self.root)

    def tearDown(self):
        self.tmp.cleanup()

    def test_platform_detected_and_counts(self):
        env = cowork.collect(self.root)
        self.assertTrue(env["platform_detected"])
        s = env["summary"]
        self.assertEqual(s["sessions"], 1)
        self.assertEqual(s["transcript_files"], 2)
        self.assertEqual(s["audit_logs"], 1)
        self.assertEqual(s["output_files"], 1)
        self.assertEqual(s["upload_files"], 0)
        self.assertEqual(s["preview_pdfs"], 1)
        self.assertEqual(s["bridge_synced_sessions"], 1)
        self.assertEqual(s["metadata_files"], 1)
        self.assertTrue(s["webview_state_present"])
        self.assertTrue(s["last_webview_activity"])
        self.assertTrue(s["design_used"])
        self.assertTrue(s["last_design_activity"])
        self.assertEqual(s["org_backups_files"], 0)

    def test_findings_emitted(self):
        env = cowork.collect(self.root)
        found = ids(env["findings"])
        self.assertIn("cowork.sessions.transcripts_on_disk", found)
        self.assertIn("cowork.workspace.artifacts_on_disk", found)
        self.assertIn("cowork.office_cache.previews", found)
        self.assertIn("cowork.bridge.remote_sync", found)
        self.assertIn("cowork.webview.local_state", found)
        self.assertIn("cowork.design.in_use", found)
        # Fresh fixture dirs: no retention finding.
        self.assertNotIn("cowork.retention.exceeds_90d", found)

    def test_not_detected(self):
        with tempfile.TemporaryDirectory() as empty:
            env = cowork.collect(Path(empty))
            self.assertFalse(env["platform_detected"])
            self.assertEqual(env["summary"]["sessions"], 0)

    def test_webview_only_root_detected(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "design").write_text("{}", encoding="utf-8")
            env = cowork.collect(root)
            self.assertTrue(env["platform_detected"])
            self.assertEqual(env["summary"]["sessions"], 0)
            self.assertIn("cowork.webview.local_state", ids(env["findings"]))
            self.assertIn("cowork.design.in_use", ids(env["findings"]))

    def test_config_only_prefs_detected(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            prefs = {"preferences": {"allowAllBrowserActions": True}}
            (root / "claude_desktop_config.json").write_text(json.dumps(prefs), encoding="utf-8")
            env = cowork.collect(root)
            self.assertTrue(env["platform_detected"])
            self.assertEqual(env["summary"]["sessions"], 0)
            self.assertIn("cowork.browser.allow_all_actions", ids(env["findings"]))

    def test_config_only_scheduled_tasks_detected(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            org = root / "claude-code-sessions" / "acct-1" / "org-1"
            org.mkdir(parents=True)
            (org / "scheduled-tasks.json").write_text(
                json.dumps({"scheduledTasks": [{"prompt": "x"}]}), encoding="utf-8")
            (root / "claude_desktop_config.json").write_text(
                json.dumps({"preferences": {"coworkScheduledTasksEnabled": True}}), encoding="utf-8")
            env = cowork.collect(root)
            self.assertTrue(env["platform_detected"])
            self.assertEqual(env["summary"]["scheduled_tasks"], 1)
            self.assertIn("cowork.scheduled_tasks.enabled", ids(env["findings"]))

    def test_unrelated_config_not_detected(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "claude_desktop_config.json").write_text(
                json.dumps({"preferences": {"theme": "dark"}, "mcpServers": {}}), encoding="utf-8")
            self.assertFalse(cowork.collect(root)["platform_detected"])

    def test_bridge_disabled_not_counted(self):
        (self.root / "bridge-state.json").write_text(
            json.dumps({"acct:org": {"enabled": False}}), encoding="utf-8"
        )
        env = cowork.collect(self.root)
        self.assertEqual(env["summary"]["bridge_synced_sessions"], 0)
        self.assertNotIn("cowork.bridge.remote_sync", ids(env["findings"]))


if __name__ == "__main__":
    unittest.main()


class TestCoworkPosture(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        make_fixture(self.root)
        org = self.root / "local-agent-mode-sessions" / "acct-1" / "org-1"
        (org / "local_bbbb.json").write_text("{}", encoding="utf-8")
        prefs = {
            "preferences": {
                "allowAllBrowserActions": True,
                "bypassPermissionsOptInByAccount": {"acct-1": True, "acct-2": False},
                "localAgentModeTrustedFolders": ["C:/fake/one", "C:/fake/two"],
                "dispatchTrustedCodeWorkspaces": ["C:/fake/three"],
                "remoteChatFolderGrants": {
                    "g1": {"accountUuid": "a", "orgUuid": "o", "folders": ["x", "y", "z"]},
                    "g2": "odd",
                },
                "coworkScheduledTasksEnabled": True,
                "ccdScheduledTasksEnabled": False,
                "coworkWebSearchEnabled": True,
                "coworkBrowserToolsEnabled": False,
            }
        }
        (self.root / "claude_desktop_config.json").write_text(json.dumps(prefs), encoding="utf-8")
        meta = self.root / "claude-code-sessions" / "acct-1" / "org-1"
        tasks = {"scheduledTasks": [{"prompt": "secret text"}, {"prompt": "more"}]}
        (meta / "scheduled-tasks.json").write_text(json.dumps(tasks), encoding="utf-8")

    def test_summary_counts(self):
        s = cowork.collect(self.root)["summary"]
        self.assertTrue(s["allow_all_browser_actions"])
        self.assertEqual(s["bypass_permissions_accounts"], 1)
        self.assertEqual(s["trusted_folders"], 2)
        self.assertEqual(s["dispatch_trusted_workspaces"], 1)
        self.assertEqual(s["remote_chat_folder_grants"], 3)
        self.assertEqual(s["scheduled_tasks"], 2)
        self.assertTrue(s["cowork_scheduled_tasks_enabled"])
        self.assertFalse(s["ccd_scheduled_tasks_enabled"])
        self.assertTrue(s["web_search_enabled"])
        self.assertFalse(s["browser_tools_enabled"])
        self.assertEqual(s["session_meta_files"], 1)

    def test_findings_and_severity(self):
        env = cowork.collect(self.root)
        by_id = {f["id"]: f for f in env["findings"]}
        self.assertEqual(by_id["cowork.permissions.bypass_opted_in"]["severity"], "high")
        self.assertEqual(by_id["cowork.browser.allow_all_actions"]["severity"], "medium")
        self.assertEqual(by_id["cowork.folders.trusted_grants"]["evidence_count"], 6)
        self.assertEqual(by_id["cowork.scheduled_tasks.enabled"]["evidence_count"], 2)
        blob = json.dumps(env)
        for private in ("C:/fake", "secret text", "acct-2"):
            self.assertNotIn(private, blob)

    def test_no_prefs_no_posture_findings(self):
        (self.root / "claude_desktop_config.json").unlink()
        env = cowork.collect(self.root)
        posture = {"cowork.permissions.bypass_opted_in", "cowork.browser.allow_all_actions",
                   "cowork.folders.trusted_grants"}
        self.assertFalse(posture & ids(env["findings"]))
        self.assertFalse(env["summary"]["prefs_present"])

    def test_odd_preference_types(self):
        odd = {"preferences": {"bypassPermissionsOptInByAccount": [], "localAgentModeTrustedFolders": "x",
                               "remoteChatFolderGrants": 5, "allowAllBrowserActions": "yes"}}
        (self.root / "claude_desktop_config.json").write_text(json.dumps(odd), encoding="utf-8")
        s = cowork.collect(self.root)["summary"]
        self.assertEqual(s["bypass_permissions_accounts"], 0)
        self.assertFalse(s["allow_all_browser_actions"])
