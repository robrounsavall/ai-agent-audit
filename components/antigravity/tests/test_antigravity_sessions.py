"""
Tests for antigravity.py conversation metadata: conversation_summaries.db,
brain/ transcripts, history.jsonl, logs and onboarding. Text never reaches evidence.

Run:
    python -m unittest discover -s components/antigravity/tests -p "test_*.py" -v
"""

from __future__ import annotations

import json
import os
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest import mock

os.environ["USERPROFILE"] = r"C:\Users\Test User"
os.environ["APPDATA"] = r"C:\Users\Test User\AppData\Roaming"

import bootstrap  # noqa: E402,F401
import fixtures  # noqa: E402

from test_antigravity_config import Tree  # noqa: E402

agy = fixtures.load_collector()

ROWS = [
    {"id": "c1", "steps": 10, "modified": "2026-06-01 10:00:00+00:00",
     "user_input": "2026-06-01 09:59:00+00:00",
     "workspaces": ["file:///c%3A/Users/demo/code/alpha", "file:///c%3A/Users/demo/code/beta"],
     "status": "IDLE", "agent": "planner"},
    {"id": "c2", "steps": 5, "modified": "2026-06-03T12:30:00Z",
     "workspaces": ["file:///c%3A/Users/demo/code/alpha"], "parent": "c1", "killed": 1},
    {"id": "c3", "steps": 0},  # live session: zero time stamps
]


class TestConversationIndex(unittest.TestCase):
    def test_metadata_only(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "conversation_summaries.db"
            fixtures.make_db(db, ROWS)
            out = agy.read_conversation_index(db)
            self.assertEqual(out["conversation_count"], 3)
            self.assertEqual(out["total_steps"], 15)
            self.assertTrue(out["newest_activity"].startswith("2026-06-03T12:30:00"))
            self.assertTrue(out["oldest_activity"].startswith("2026-06-01T10:00:00"))
            self.assertTrue(out["newest_user_input"].startswith("2026-06-01T09:59:00"))
            self.assertEqual(out["workspace_count"], 2)
            self.assertEqual(out["workspace_names"], ["alpha", "beta"])
            self.assertEqual(out["subagent_conversations"], 1)
            self.assertEqual(out["killed_conversations"], 1)
            self.assertEqual(out["status_distribution"], {"idle": 3})
            blob = json.dumps(out)
            self.assertNotIn("SECRET-TITLE-TEXT", blob)
            self.assertNotIn("SECRET-PREVIEW-TEXT", blob)
            self.assertNotIn("c%3A", blob)

    def test_wal_copy_is_removed_even_on_query_failure(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "index #%.db"
            fixtures.make_db(db, ROWS)
            writer = sqlite3.connect(db)
            try:
                writer.execute("PRAGMA journal_mode=WAL")
                writer.execute("UPDATE conversation_summaries SET step_count=10")
                writer.commit()
                with mock.patch.object(tempfile, "tempdir", tmp):
                    self.assertEqual(agy.read_conversation_index(db)["total_steps"], 30)
                    with mock.patch.object(agy, "_summarize_rows", side_effect=sqlite3.OperationalError):
                        self.assertIn("error", agy.read_conversation_index(db))
                    self.assertFalse(list(Path(tmp).glob("aiscan-agy-*")))
            finally:
                writer.close()

    def test_locked_read_fallback_is_readonly(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "locked.db"
            fixtures.make_db(db, ROWS)
            connect = sqlite3.connect
            calls = []
            def locked(database, **kwargs):
                calls.append(database)
                if len(calls) == 1:
                    raise sqlite3.OperationalError("locked")
                return connect(database, **kwargs)
            with mock.patch.object(sqlite3, "connect", side_effect=locked), mock.patch.object(tempfile, "tempdir", tmp):
                self.assertEqual(agy.read_conversation_index(db)["total_steps"], 15)
            self.assertEqual(len(calls), 2)
            self.assertTrue(all("mode=ro" in uri for uri in calls))
            self.assertEqual(list(Path(tmp).iterdir()), [db])

    def test_redacted_workspace_names(self):
        with tempfile.TemporaryDirectory() as tmp, mock.patch.dict(os.environ, {"AISCAN_REDACT": "1"}):
            db = Path(tmp) / "conversation_summaries.db"
            fixtures.make_db(db, ROWS)
            out = agy.read_conversation_index(db)
            self.assertEqual(out["workspace_count"], 2)
            self.assertTrue(all(n.startswith("workspace#") for n in out["workspace_names"]))

    def test_missing_and_broken_db(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.assertIsNone(agy.read_conversation_index(Path(tmp) / "none.db"))
            bad = fixtures.write(Path(tmp) / "bad.db", "this is not sqlite")
            self.assertIn("error", agy.read_conversation_index(bad))
            empty = Path(tmp) / "empty.db"
            sqlite3.connect(empty).close()
            self.assertIn("error", agy.read_conversation_index(empty))

    def test_database_is_not_modified(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "conversation_summaries.db"
            fixtures.make_db(db, ROWS)
            before = db.read_bytes()
            agy.read_conversation_index(db)
            self.assertEqual(db.read_bytes(), before)
            self.assertEqual(sorted(p.name for p in Path(tmp).iterdir()), ["conversation_summaries.db"])

    def test_view_cannot_substitute_body_text_for_metadata(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "index.db"
            con = sqlite3.connect(db)
            con.execute("CREATE VIEW conversation_summaries AS SELECT 'PRIVATE' AS status")
            con.close()
            self.assertIn("error", agy.read_conversation_index(db))

    def test_fts_table_is_never_queried(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "conversation_summaries.db"
            fixtures.make_db(db, ROWS[:1])
            con = sqlite3.connect(db)
            con.execute("CREATE TABLE conversations_fts (user_body TEXT, agent_body TEXT)")
            con.execute("INSERT INTO conversations_fts VALUES ('FTS-USER-BODY', 'FTS-AGENT-BODY')")
            con.commit()
            con.close()
            blob = json.dumps(agy.read_conversation_index(db))
            self.assertNotIn("FTS-", blob)

    def test_missing_optional_columns(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "conversation_summaries.db"
            con = sqlite3.connect(db)
            con.execute("CREATE TABLE conversation_summaries (conversation_id TEXT, step_count INTEGER)")
            con.execute("INSERT INTO conversation_summaries VALUES ('a', 4)")
            con.commit()
            con.close()
            out = agy.read_conversation_index(db)
            self.assertEqual((out["conversation_count"], out["total_steps"]), (1, 4))
            self.assertEqual(out["newest_activity"], "")


class TestCollectConversations(unittest.TestCase):
    def build(self, root: Path) -> Tree:
        tree = Tree(root)
        fixtures.make_db(tree.home / "conversation_summaries.db", ROWS)
        for cid in ("c1", "c2"):
            logs = tree.home / "brain" / cid / ".system_generated" / "logs"
            fixtures.write(logs / "transcript.jsonl", '{"content":"PROMPT-TEXT-ONE"}\n')
            fixtures.write(logs / "transcript_full.jsonl", '{"content":"PROMPT-TEXT-ONE"}\n' * 2)
            fixtures.write(logs / "chunks" / "transcript" / "00000000.jsonl", "dup\n")
            fixtures.write(tree.home / "brain" / cid / ".system_generated" / "steps" / "1" / "output.txt", "out")
            fixtures.write(tree.home / "brain" / cid / ".system_generated" / "steps" / "2" / "output.txt", "out")
        fixtures.write(tree.home / "brain" / "c1" / ".user_uploaded" / "notes.txt", "upload")
        fixtures.write(tree.home / "brain" / "c1" / "scratch" / "a" / "b.txt", "scratch")
        for cid in ("c1", "c2", "c3"):
            fixtures.write(tree.home / "conversations" / f"{cid}.db", "blob")
        fixtures.write(
            tree.home / "history.jsonl",
            json.dumps({"display": "RAW-PROMPT-WITH-SECRET", "timestamp": 1780000000000, "workspace": "w"}) + "\n"
            + json.dumps({"display": "second", "timestamp": 1780000500000, "workspace": "w"}) + "\n\n",
        )
        fixtures.write(tree.home / "cli.log", "log line")
        fixtures.write(tree.home / "log" / "cli-20260601_100000.log", "more log")
        fixtures.write_json(tree.home / "cache" / "onboarding.json",
                            {"consumerOnboardingComplete": True, "enterpriseOnboardingComplete": True,
                             "onboardingComplete": True})
        fixtures.write(tree.home / "installation_id", "INSTALL-ID-VALUE")
        (tree.home / "cache" / "marketplaces" / "official").mkdir(parents=True)
        return tree

    def test_bad_timestamps_do_not_abort_collection(self):
        with tempfile.TemporaryDirectory() as tmp:
            tree = Tree(Path(tmp))
            fixtures.write(tree.home / "history.jsonl", '\ufeff{"timestamp":1234}\n{"timestamp":1e999}\n')
            self.assertTrue(tree.collect()["summary"]["prompt_history_newest"].startswith("1970"))
            self.assertIsNone(agy._norm_time("9999-12-31T23:00:00-02:00"))

    def test_summary_counts(self):
        with tempfile.TemporaryDirectory() as tmp:
            env = self.build(Path(tmp)).collect()
            s = env["summary"]
            self.assertEqual(s["conversation_count"], 3)
            self.assertEqual(s["total_steps"], 15)
            self.assertEqual(s["conversation_db_files"], 3)
            self.assertEqual(s["brain_conversations"], 2)
            self.assertEqual(s["transcript_files"], 4)
            self.assertEqual(s["step_output_files"], 4)
            self.assertEqual(s["user_uploaded_files"], 1)
            self.assertEqual(s["scratch_files"], 1)
            self.assertEqual(s["prompt_history_records"], 2)
            self.assertTrue(s["prompt_history_newest"].startswith("2026-"))
            self.assertEqual(s["log_files"], 2)
            self.assertEqual(s["account_type"], "enterprise")
            self.assertTrue(s["onboarding_complete"])
            self.assertEqual(s["plugin_marketplaces"], 1)
            self.assertEqual(s["workspace_names"], ["alpha", "beta"])

    def test_no_conversation_text_in_evidence(self):
        with tempfile.TemporaryDirectory() as tmp:
            blob = json.dumps(self.build(Path(tmp)).collect())
            for needle in ("PROMPT-TEXT-ONE", "RAW-PROMPT-WITH-SECRET", "SECRET-TITLE-TEXT",
                           "SECRET-PREVIEW-TEXT", "INSTALL-ID-VALUE"):
                self.assertNotIn(needle, blob)

    def test_without_index_falls_back_to_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            tree = self.build(Path(tmp))
            (tree.home / "conversation_summaries.db").unlink()
            env = tree.collect()
            self.assertEqual(env["summary"]["conversation_count"], 3)
            self.assertFalse(env["summary"]["conversation_index_present"])

    def test_unreadable_index_is_a_low_finding_not_a_crash(self):
        with tempfile.TemporaryDirectory() as tmp:
            tree = Tree(Path(tmp))
            fixtures.write(tree.home / "conversation_summaries.db", "garbage")
            env = tree.collect()
            self.assertIn("antigravity.config.parse_error", {f["id"] for f in env["findings"]})

    def test_high_volume_finding(self):
        with tempfile.TemporaryDirectory() as tmp:
            tree = Tree(Path(tmp))
            fixtures.make_db(tree.home / "conversation_summaries.db",
                             [{"id": f"c{i}"} for i in range(agy.SESSION_HIGH_VOLUME_THRESHOLD + 1)])
            env = tree.collect()
            hit = next(f for f in env["findings"] if f["id"] == "antigravity.session.high_volume")
            self.assertEqual(hit["severity"], "low")
            self.assertEqual(hit["evidence_count"], agy.SESSION_HIGH_VOLUME_THRESHOLD + 1)


if __name__ == "__main__":
    unittest.main()
