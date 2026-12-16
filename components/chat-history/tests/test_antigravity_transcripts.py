"""Antigravity CLI (agy) transcript export in chat-history."""

from __future__ import annotations

import importlib.util
import json
import os
import tempfile
import unittest
from collections import defaultdict
from pathlib import Path

os.environ["USERPROFILE"] = r"C:\Users\Test User"
os.environ["APPDATA"] = r"C:\Users\Test User\AppData\Roaming"

import bootstrap  # noqa: E402,F401

_mod_path = Path(__file__).resolve().parent.parent / "chat-history.py"
_spec = importlib.util.spec_from_file_location("chat_history_agy_mod", _mod_path)
ch = importlib.util.module_from_spec(_spec)
assert _spec.loader is not None
_spec.loader.exec_module(ch)


def _records(*items):
    return "\n".join(json.dumps(item) for item in items) + "\n"


def _logs(brain: Path, conversation: str) -> Path:
    path = brain / conversation / ".system_generated" / "logs"
    path.mkdir(parents=True, exist_ok=True)
    return path


USER = {"step_index": 0, "source": "USER", "type": "USER_INPUT", "status": "DONE",
        "created_at": "2026-06-01T10:00:00Z",
        "content": "<USER_REQUEST>\nfix the parser\n</USER_REQUEST>"}
ANSWER = {"step_index": 1, "source": "MODEL", "type": "PLANNER_RESPONSE", "status": "DONE",
          "created_at": "2026-06-01T10:00:05Z", "content": "I fixed the parser."}
TOOL = {"step_index": 2, "source": "MODEL", "type": "GENERIC", "status": "DONE",
        "created_at": "2026-06-01T10:00:09Z", "content": "ran pytest: 3 passed"}


def entries(buckets):
    return [e for day in buckets.values() for e in day]


class TestCollectAntigravity(unittest.TestCase):
    def collect(self, brain: Path, tool_details=False, problems=None):
        buckets = defaultdict(list)
        ch.collect_antigravity(buckets, tool_details, brain, problems=problems)
        return entries(buckets)

    def test_missing_brain_is_empty(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.assertEqual(self.collect(Path(tmp) / "none"), [])

    def test_user_request_wrapper_is_removed_and_roles_mapped(self):
        with tempfile.TemporaryDirectory() as tmp:
            brain = Path(tmp) / "brain"
            (_logs(brain, "c1") / "transcript.jsonl").write_text(_records(USER, ANSWER, TOOL), encoding="utf-8")
            got = self.collect(brain)
        self.assertEqual([(e["role"], e["text"]) for e in got],
                         [("user", "fix the parser"), ("assistant", "I fixed the parser.")])
        self.assertTrue(all(e["tool"] == "Antigravity" for e in got))
        self.assertEqual(got[0]["ts"].year, 2026)

    def test_tool_steps_only_with_details(self):
        with tempfile.TemporaryDirectory() as tmp:
            brain = Path(tmp) / "brain"
            (_logs(brain, "c1") / "transcript.jsonl").write_text(_records(USER, TOOL), encoding="utf-8")
            got = self.collect(brain, tool_details=True)
        self.assertEqual([e["role"] for e in got], ["user", "tool"])

    def test_chunk_copies_are_not_double_counted(self):
        with tempfile.TemporaryDirectory() as tmp:
            brain = Path(tmp) / "brain"
            logs = _logs(brain, "c1")
            body = _records(USER, ANSWER)
            (logs / "transcript.jsonl").write_text(body, encoding="utf-8")
            (logs / "transcript_full.jsonl").write_text(body, encoding="utf-8")
            for sub in ("transcript", "transcript_full"):
                (logs / "chunks" / sub).mkdir(parents=True)
                (logs / "chunks" / sub / "00000000.jsonl").write_text(body, encoding="utf-8")
            self.assertEqual(len(self.collect(brain)), 2)

    def test_falls_back_to_full_then_chunks(self):
        with tempfile.TemporaryDirectory() as tmp:
            brain = Path(tmp) / "brain"
            (_logs(brain, "c1") / "transcript_full.jsonl").write_text(_records(USER), encoding="utf-8")
            chunks = _logs(brain, "c2") / "chunks" / "transcript"
            chunks.mkdir(parents=True)
            (chunks / "00000000.jsonl").write_text(_records(USER), encoding="utf-8")
            (chunks / "00000001.jsonl").write_text(_records(ANSWER), encoding="utf-8")
            self.assertEqual(len(self.collect(brain)), 1 + 2)

    def test_bom_zero_time_and_empty_primary(self):
        with tempfile.TemporaryDirectory() as tmp:
            brain = Path(tmp) / "brain"
            logs = _logs(brain, "c1")
            (logs / "transcript.jsonl").touch()
            (logs / "transcript_full.jsonl").write_text(
                _records(dict(USER, created_at="0001-01-01T00:00:00Z")), encoding="utf-8-sig")
            self.assertGreater(self.collect(brain)[0]["ts"].year, 2000)

    def test_bad_lines_and_bad_bytes_do_not_abort(self):
        with tempfile.TemporaryDirectory() as tmp:
            brain = Path(tmp) / "brain"
            (_logs(brain, "c1") / "transcript.jsonl").write_text("not json\n[1]\n" + _records(USER), encoding="utf-8")
            (_logs(brain, "c2") / "transcript.jsonl").write_bytes(b"\xff\xfe\x00")
            problems: list[str] = []
            got = self.collect(brain, problems=problems)
        self.assertEqual(len(got), 1)
        self.assertTrue(problems)

    def test_workspace_label_comes_from_last_conversations(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            brain = home / "brain"
            (_logs(brain, "c1") / "transcript.jsonl").write_text(_records(USER), encoding="utf-8")
            (home / "cache").mkdir()
            (home / "cache" / "last_conversations.json").write_text(
                json.dumps({"C:\\work\\demo-app": "c1"}), encoding="utf-8")
            got = self.collect(brain)
        self.assertEqual(got[0]["workspace"], "demo-app")

    def test_export_writes_under_antigravity_folder_and_flags_secrets(self):
        fake = "ghp_FAKEFAKEFAKEFAKEFAKEFAKE1234"
        leak = dict(USER, content=f"<USER_REQUEST>use token {fake}</USER_REQUEST>")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            brain = root / "brain"
            (_logs(brain, "c1") / "transcript.jsonl").write_text(_records(leak), encoding="utf-8")
            buckets = defaultdict(list)
            ch.collect_antigravity(buckets, False, brain)
            result = ch.export_buckets(buckets, "Antigravity", "antigravity", root / "chat")
            written = next((root / "chat" / "antigravity").glob("*.md"))
            self.assertIn(fake, written.read_text(encoding="utf-8"))
            self.assertEqual(result["folder"], "antigravity")
            self.assertTrue(any(f["has_secret"] for f in result["files_info"]))


if __name__ == "__main__":
    unittest.main()


class UserRequestExtractionTests(unittest.TestCase):
    def test_unwrapped_and_unclosed_text_is_kept(self):
        self.assertEqual(ch._agy_user_request("<USER_REQUEST>\n hi \n</USER_REQUEST>\nmeta"), "hi")
        self.assertEqual(ch._agy_user_request("plain"), "plain")
        self.assertEqual(ch._agy_user_request("<USER_REQUEST> open only"), "<USER_REQUEST> open only")

    def test_many_unclosed_openers_do_not_stall(self):
        import time
        text = "<USER_REQUEST>   " * 20000
        started = time.monotonic()
        ch._agy_user_request(text)
        self.assertLess(time.monotonic() - started, 2)

