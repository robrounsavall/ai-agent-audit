"""Console hints for compressed Claude cache entries."""
import contextlib
import io
import os
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import bootstrap
import claude
import web_visibility as wv


class CompressionHints(unittest.TestCase):
    def web(self):
        return {"desktop": [], "limits": []}

    def test_hint_selection(self):
        caches = [
            {"not_inspected_entries": [{"status": "compressed (brotli), not inspected"}]},
            {"not_inspected_entries": [
                {"status": "compressed (zstd), not inspected"},
                {"status": "compressed (dcz), not inspected"},
            ]},
        ]
        hints = wv.compression_hints(caches)
        self.assertEqual(len(hints), 2)
        self.assertIn("python -m pip install --user brotli", hints[0]["en"])
        self.assertIn("Python 3.14 or newer", hints[1]["en"])
        self.assertEqual(wv.compression_hints([]), [])
        self.assertEqual(wv.compression_hints([
            {"not_inspected_entries": [{"status": "compressed (dcz), dictionary not found"}]}
        ]), [])

    def test_scan_records_hint_when_brotli_missing(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            cache = home / ".config" / "Claude" / "Cache" / "Cache_Data"
            cache.mkdir(parents=True)
            con = sqlite3.connect(cache / "sqldb0")
            try:
                con.executescript(
                    "CREATE TABLE resources (res_id INTEGER PRIMARY KEY, last_used INTEGER,"
                    " cache_key TEXT, head BLOB);"
                    "CREATE TABLE blobs (blob_id INTEGER PRIMARY KEY, res_id INTEGER,"
                    " start INTEGER, blob BLOB);")
                con.execute("INSERT INTO resources VALUES (1, 0, ?, ?)", (
                    "1/0/https://example.com/app.js",
                    b"HTTP/1.1 200 OK\x00content-encoding: br\x00"))
                con.execute("INSERT INTO blobs (res_id, start, blob) VALUES (1, 0, ?)", (b"synthetic",))
                con.commit()
            finally:
                con.close()
            env = {"HOME": str(home), "XDG_CONFIG_HOME": str(home / ".config")}
            with mock.patch.dict(sys.modules, {"brotli": None}):
                summary, _ = wv.scan_web_visibility(platform="linux", env=env, home=home)
            self.assertEqual(summary["compression_hints"][0]["en"], wv.BROTLI_HINT)

    def test_console_language_and_dry_run(self):
        envelope = {
            "platform_detected": True,
            "summary": {"claude_web_visibility": {
                "compression_hints": wv.compression_hints([
                    {"not_inspected_entries": [
                        {"status": "compressed (brotli), not inspected"},
                        {"status": "compressed (dcz), not inspected"},
                    ]}])}},
        }
        with tempfile.TemporaryDirectory() as tmp:
            for lang, expected in (("en", "en"), ("es", "es")):
                err = io.StringIO()
                argv = ["claude.py", "--evidence-root", tmp]
                with mock.patch.object(sys, "argv", argv), \
                        mock.patch.dict(os.environ, {"AISCAN_CONSOLE_LANG": lang}), \
                        mock.patch.object(claude, "collect", return_value=envelope), \
                        mock.patch.object(claude, "finish_collector"), \
                        mock.patch.object(claude.paths, "resolve_from_args"), \
                        mock.patch.object(claude, "default_repo_roots"), \
                        mock.patch.object(claude.wsl, "claude_homes", return_value=[]), \
                        contextlib.redirect_stderr(err):
                    with self.assertRaises(SystemExit) as stopped:
                        claude.main()
                self.assertEqual(stopped.exception.code, 0)
                hints = envelope["summary"]["claude_web_visibility"]["compression_hints"]
                self.assertEqual(err.getvalue().splitlines(), [h[expected] for h in hints])


if __name__ == "__main__":
    unittest.main()
