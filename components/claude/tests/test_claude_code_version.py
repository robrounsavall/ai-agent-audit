"""Claude Code version comes from the installed native launcher before transcripts."""

from __future__ import annotations

import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

os.environ["USERPROFILE"] = r"C:\Users\Test User"
os.environ["APPDATA"] = r"C:\Users\Test User\AppData\Roaming"

import bootstrap  # noqa: E402,F401
import claude  # noqa: E402
from test_claude_project_settings import tool_paths  # noqa: E402


def make_home(root: Path, transcript_version: str | None = "2.1.100") -> Path:
    home = root / "user" / ".claude"
    (home / "projects" / "-repo").mkdir(parents=True)
    if transcript_version:
        (home / "projects" / "-repo" / "s.jsonl").write_text(
            json.dumps({"version": transcript_version, "entrypoint": "cli"}) + "\n",
            encoding="utf-8",
        )
    return home


def native_install(home: Path, version: str, launcher: str = "claude", symlink: bool = True) -> Path:
    versions = home.parent / ".local" / "share" / "claude" / "versions"
    versions.mkdir(parents=True, exist_ok=True)
    target = versions / version
    bin_dir = home.parent / ".local" / "bin"
    bin_dir.mkdir(parents=True, exist_ok=True)
    link = bin_dir / launcher
    if symlink:
        target.write_text("", encoding="utf-8")
        link.symlink_to(target)
    else:
        target.write_text("", encoding="utf-8")
        link.write_text("", encoding="utf-8")
    return link


def can_symlink(root: Path) -> bool:
    try:
        (root / "probe-link").symlink_to(root / "probe-target")
    except (OSError, NotImplementedError):
        return False
    return True


class TestInstalledVersion(unittest.TestCase):
    def test_symlink_target_wins_over_older_transcript(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            home = make_home(root)
            if not can_symlink(root):
                self.skipTest("symlinks not available")
            native_install(home, "2.1.200")
            native_install_old = home.parent / ".local" / "share" / "claude" / "versions" / "2.1.100"
            native_install_old.write_text("", encoding="utf-8")
            self.assertEqual(claude.installed_claude_code_version(home), "2.1.200")
            self.assertEqual(
                claude.detect_claude_code_version(home / "projects", home), "2.1.200"
            )

    def test_windows_exe_launcher_symlink(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            home = make_home(root)
            if not can_symlink(root):
                self.skipTest("symlinks not available")
            native_install(home, "2.1.201", launcher="claude.exe")
            self.assertEqual(claude.installed_claude_code_version(home), "2.1.201")

    def test_falls_back_to_transcripts_without_native_install(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = make_home(Path(tmp))
            self.assertEqual(claude.installed_claude_code_version(home), "")
            self.assertEqual(
                claude.detect_claude_code_version(home / "projects", home), "2.1.100"
            )

    def test_overridden_claude_home_ignores_native_launcher(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            home = make_home(root)
            if not can_symlink(root):
                self.skipTest("symlinks not available")
            native_install(home, "2.1.200")
            other = root / "user" / "custom-claude"
            (other / "projects").mkdir(parents=True)
            self.assertEqual(claude.installed_claude_code_version(other), "")

    def test_symlink_outside_versions_dir_is_ignored(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            home = make_home(root)
            if not can_symlink(root):
                self.skipTest("symlinks not available")
            elsewhere = root / "elsewhere" / "9.9.9"
            elsewhere.parent.mkdir()
            elsewhere.write_text("", encoding="utf-8")
            bin_dir = home.parent / ".local" / "bin"
            bin_dir.mkdir(parents=True)
            (bin_dir / "claude").symlink_to(elsewhere)
            with mock.patch.object(claude.subprocess, "run", side_effect=OSError("no")):
                self.assertEqual(claude.installed_claude_code_version(home), "")

    @unittest.skipIf(sys.platform == "win32", "shell launcher fixture is POSIX only")
    def test_regular_file_launcher_uses_version_output(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = make_home(Path(tmp))
            link = native_install(home, "2.1.150", symlink=False)
            link.write_text("#!/bin/sh\necho '2.1.150 (Claude Code)'\n", encoding="utf-8")
            link.chmod(0o755)
            self.assertEqual(claude.installed_claude_code_version(home), "2.1.150")

    def test_collect_reports_installed_version(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            home = make_home(root)
            if not can_symlink(root):
                self.skipTest("symlinks not available")
            native_install(home, "2.1.200")
            tp = tool_paths(root, home)
            with mock.patch.object(claude, "scan_device_check", return_value=({}, [])), \
                    mock.patch.object(claude, "desktop_config_path", return_value=root / "missing.json"):
                env = claude.collect("all", tp, repo_roots=[], wsl_homes=[])
            self.assertEqual(env["summary"]["claude_code_version"], "2.1.200")


if __name__ == "__main__":
    unittest.main()
