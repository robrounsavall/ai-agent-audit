"""Antigravity CLI (agy) path resolution and discovery."""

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
import discover  # noqa: E402
import paths  # noqa: E402


def resolve(cli=None, config=None):
    with tempfile.TemporaryDirectory() as tmp:
        config_path = None
        if config is not None:
            config_path = Path(tmp) / "paths.json"
            config_path.write_text(json.dumps(config), encoding="utf-8-sig")
        return paths.resolve_tool_paths(cli_overrides=cli, config_path=config_path)


class TestAntigravityPaths(unittest.TestCase):
    def test_defaults_under_the_user_profile(self):
        tp = resolve()
        gemini = paths.USERPROFILE / ".gemini"
        self.assertEqual(tp.antigravity_home, gemini / "antigravity-cli")
        self.assertEqual(tp.antigravity_config_dir, gemini / "config")
        self.assertEqual(tp.antigravity_settings, gemini / "antigravity-cli" / "settings.json")
        self.assertEqual(tp.antigravity_brain, gemini / "antigravity-cli" / "brain")
        self.assertEqual(tp.antigravity_summaries_db, gemini / "antigravity-cli" / "conversation_summaries.db")
        self.assertEqual(tp.antigravity_history, gemini / "antigravity-cli" / "history.jsonl")
        self.assertEqual(tp.sources["antigravity"], "default")

    def test_cli_flag_moves_home_and_shared_config(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / "gemini" / "agy"
            tp = resolve(cli={"antigravity_home": str(home)})
            self.assertEqual(tp.antigravity_home, home)
            self.assertEqual(tp.antigravity_brain, home / "brain")
            self.assertEqual(tp.antigravity_config_dir, home.parent / "config")
            self.assertEqual(tp.sources["antigravity"], "cli")

    def test_config_key_and_precedence(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg_home = Path(tmp) / "from-config"
            cli_home = Path(tmp) / "from-cli"
            self.assertEqual(resolve(config={"antigravity_home": str(cfg_home)}).antigravity_home, cfg_home)
            self.assertEqual(resolve(config={"antigravity_home": str(cfg_home)}).sources["antigravity"], "config")
            tp = resolve(cli={"antigravity_home": str(cli_home)}, config={"antigravity_home": str(cfg_home)})
            self.assertEqual(tp.antigravity_home, cli_home)

    def test_no_environment_override(self):
        with mock.patch.dict(os.environ, {"ANTIGRAVITY_HOME": "/nowhere", "GEMINI_HOME": "/nowhere"}):
            self.assertEqual(resolve().sources["antigravity"], "default")

    def test_cli_arg_round_trip(self):
        import argparse

        parser = argparse.ArgumentParser()
        paths.add_path_args(parser)
        args = parser.parse_args(["--antigravity-home", "somewhere"])
        self.assertEqual(paths.overrides_from_args(args)["antigravity_home"], "somewhere")
        tp = resolve(cli={"antigravity_home": "somewhere"})
        flags = paths.paths_to_cli_args(tp)
        self.assertEqual(flags[flags.index("--antigravity-home") + 1], str(tp.antigravity_home))


class TestAntigravityDiscovery(unittest.TestCase):
    def test_native_dirs_and_safe_meta(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / ".gemini" / "antigravity-cli"
            transcript = home / "brain" / "c1" / ".system_generated" / "logs" / "transcript.jsonl"
            transcript.parent.mkdir(parents=True)
            transcript.write_text("{}\n", encoding="utf-8")
            tp = resolve(cli={"antigravity_home": str(home)})
            native = discover._json_output(tp)["native_dirs"]
            self.assertEqual(native["antigravity_brain"], str(home / "brain"))
            self.assertEqual(native["antigravity_cli_log"], str(home / "cli.log"))
            self.assertEqual(native["antigravity_logs"], str(home / "log"))
            self.assertEqual(native["antigravity_history"], str(home / "history.jsonl"))
            meta = paths.safe_path_meta(tp)["antigravity_brain"]
            self.assertTrue(meta["detected"])
            self.assertEqual(meta["file_count"], 1)
            self.assertEqual(meta["source"], "cli")
            self.assertNotIn(tmp, json.dumps(paths.safe_path_meta(tp)))

    def test_absent_install_is_not_detected(self):
        with tempfile.TemporaryDirectory() as tmp:
            tp = resolve(cli={"antigravity_home": str(Path(tmp) / "none")})
            self.assertFalse(paths.safe_path_meta(tp)["antigravity_brain"]["detected"])
            self.assertIn("Antigravity", discover._console_report(tp))

    def test_discovery_envelope_has_no_raw_paths(self):
        with tempfile.TemporaryDirectory() as tmp:
            tp = resolve(cli={"antigravity_home": str(Path(tmp) / "agy")})
            dest = discover._write_discovery(tp, str(Path(tmp) / "out"))
            text = dest.read_text(encoding="utf-8")
            self.assertIn("antigravity_brain", text)
            self.assertNotIn(tmp, text)


if __name__ == "__main__":
    unittest.main()
