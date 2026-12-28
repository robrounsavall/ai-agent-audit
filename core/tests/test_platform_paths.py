"""Synthetic cross-platform checks for the shared roots and collector consumers."""
import os
import runpy
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import bootstrap  # noqa: F401
import common
import paths
from platform_paths import PlatformPaths


def collector(name):
    folder = Path(__file__).resolve().parents[2] / "components" / name
    return runpy.run_path(str(folder / (name + ".py")))


class PlatformPathTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home = Path(tmp.name) / "testuser"

    def tool_paths(self, roots):
        with patch.object(paths, "ROOTS", roots), patch.object(
            paths, "DEFAULT_CONFIG_PATH", self.home / "missing.json"
        ), patch.dict(os.environ, {}, clear=True):
            return paths.resolve_tool_paths()

    def test_windows(self):
        home = self.home
        env = {"USERPROFILE": str(home), "HOME": "ignored"}
        for key in ("APPDATA", "LOCALAPPDATA", "ProgramData", "ProgramFiles"):
            env[key] = str(home.parent / key)
        roots = PlatformPaths("win32", env=env)
        tp = self.tool_paths(roots)
        app = Path(env["APPDATA"])
        local = Path(env["LOCALAPPDATA"])
        self.assertEqual(roots.home, home)
        self.assertEqual(roots.scans_root, home / "aiscan/scans")
        self.assertEqual(roots.appdata, app)
        self.assertEqual(roots.data, local)
        self.assertEqual(roots.hub_root, local / "aiscan/hub")
        self.assertEqual(roots.cursor_installs, [
            ("system", Path(env["ProgramFiles"]) / "Cursor"),
            ("user", local / "Programs/cursor"),
        ])
        self.assertEqual(roots.claude_policy, Path(env["ProgramData"]) / "ClaudeCode/managed-settings.json")
        self.assertEqual(roots.codex_policy, Path(env["ProgramData"]) / "OpenAI/Codex")
        self.assertEqual(tp.cursor_db, app / "Cursor/User/globalStorage/state.vscdb")
        self.assertEqual(tp.vscode_settings, app / "Code/User/settings.json")
        self.assertEqual(tp.claude_home, home / ".claude")
        self.assertEqual(tp.codex_home, home / ".codex")
        self.assertEqual(tp.grok_home, home / ".grok")
        self.assertEqual(PlatformPaths("win32", home, {}).appdata, home / "AppData/Roaming")

    def test_linux(self):
        home = self.home
        roots = PlatformPaths("linux", home, {})
        self.assertEqual(roots.appdata, home / ".config")
        self.assertEqual(roots.data, home / ".local/share")
        self.assertEqual(roots.claude_policy, Path("/etc/claude-code/managed-settings.json"))
        roots = PlatformPaths("linux", home, {
            "XDG_CONFIG_HOME": str(home / "config"), "XDG_DATA_HOME": str(home / "data"),
            "AISCAN_SCANS_ROOT": str(home / "output"),
        })
        self.assertEqual(self.tool_paths(roots).vscode_root, home / "config/Code")
        self.assertEqual(roots.hub_root, home / "data/aiscan/hub")
        self.assertEqual(roots.scans_root, home / "output")

    @unittest.skipUnless(os.name == "posix", "Bash launcher")
    def test_named_scan_and_briefing(self):
        repo = Path(__file__).resolve().parents[2]
        self.home.mkdir()
        root = self.home / "scan root"
        env = {"PATH": str(Path(sys.executable).parent) + os.pathsep + os.defpath,
               "HOME": str(self.home), "AISCAN_PLATFORM": "darwin"}
        subprocess.run(["bash", str(repo / "aiscan.sh"), "cowork", "--out-dir", str(root),
                        "--briefing"], cwd=self.home, env=env, check=True, capture_output=True)
        scan = root / (root / "latest.txt").read_text().strip()
        self.assertTrue((scan / "briefing" / "briefing.html").is_file())
        names = sorted(p.name for p in (scan / "evidence").glob("*.json"))
        self.assertIn("cowork.json", names)
        self.assertIn("agent-summary.json", names)

    def test_mac_collectors(self):
        home = self.home
        app = home / "Library/Application Support"
        env = {"HOME": str(home), "AISCAN_PLATFORM": "darwin",
               "USERPROFILE": "ignored", "APPDATA": "ignored", "LOCALAPPDATA": "ignored"}
        roots = PlatformPaths("darwin", home, env)
        tp = self.tool_paths(roots)
        self.assertEqual(roots.data, app)
        self.assertEqual(roots.scans_root, home / "aiscan/scans")
        self.assertEqual(roots.claude_policy, Path("/Library/Application Support/ClaudeCode/managed-settings.json"))
        self.assertEqual(roots.gemini_home, home / ".gemini")
        self.assertEqual(tp.cursor_db, app / "Cursor/User/globalStorage/state.vscdb")
        self.assertEqual(tp.cursor_user_mcp, home / ".cursor/mcp.json")
        self.assertEqual(tp.cursor_appdata_mcp, app / "Cursor/mcp.json")
        self.assertEqual(tp.vscode_global_storage, app / "Code/User/globalStorage")
        native = [home / name for name in (".claude/projects", ".codex/sessions",
                                           ".cursor/projects", ".grok/sessions")]
        agy_native = [home / name for name in (
            ".gemini/antigravity-cli/brain", ".gemini/antigravity-cli/log",
            ".gemini/antigravity-cli/history.jsonl", ".gemini/antigravity-cli/cli.log",
        )]
        for folder in native + [home / "repos"]:
            folder.mkdir(parents=True)
        self.assertEqual(paths.native_chat_dirs(tp), native + agy_native)
        with patch.dict(os.environ, env, clear=True), patch.multiple(
            common, APPDATA=roots.appdata, USERPROFILE=roots.home
        ):
            desktop = app / "Claude/claude_desktop_config.json"
            self.assertEqual(collector("claude")["desktop_config_path"](), desktop)
            self.assertEqual(collector("cowork")["default_root"](), desktop.parent)
            self.assertEqual(collector("grok-bot")["default_root"](), app / "Grok Bot")
            self.assertEqual(collector("vscode")["EXTENSIONS_DIR"], home / ".vscode/extensions")
            self.assertEqual(collector("chat-history")["claude_history_roots"](tp),
                             [native[0], desktop.parent])
            self.assertEqual(collector("pii-scan")["default_targets"](home / "raw", tp), native)
            for name in ("git-posture", "secrets-scan"):
                self.assertEqual(collector(name)["default_repo_roots"](), [home / "repos"])
            loc = collector("accounts")["locations_from_runtime"](tp, [], env)
            self.assertEqual(loc.claude_desktop_config, desktop)
            self.assertEqual(loc.grok_bot_root, app / "Grok Bot")
            self.assertEqual(loc.copilot_dirs[0], tp.vscode_global_storage / "github.copilot")

    def test_blank_windows_env_is_unset(self):
        home = self.home
        fallback = Path.home()
        roots = PlatformPaths("win32", env={"USERPROFILE": "", "HOME": str(home)})
        self.assertEqual(roots.home, home)
        self.assertNotEqual(roots.home, Path("."))
        roots = PlatformPaths("win32", env={"USERPROFILE": "   ", "HOME": ""})
        self.assertEqual(roots.home, fallback)
        roots = PlatformPaths("win32", env={
            "USERPROFILE": str(home), "APPDATA": "  ", "LOCALAPPDATA": "",
            "ProgramData": "", "ProgramFiles": "  ",
        })
        self.assertEqual(roots.appdata, home / "AppData/Roaming")
        self.assertIsNone(roots.windows_local)
        self.assertIsNone(roots.legacy_local)
        self.assertEqual(roots.data, home / "AppData/Local")
        self.assertEqual(roots.claude_policy, Path(r"C:\ProgramData") / "ClaudeCode/managed-settings.json")
        self.assertEqual(roots.cursor_installs[0], ("system", Path(r"C:\Program Files") / "Cursor"))
        self.assertEqual(roots.scans_root, home / "aiscan/scans")

    def test_mac_antigravity_and_hub_paths(self):
        home = self.home
        roots = PlatformPaths("darwin", home, {"HOME": str(home)})
        tp = self.tool_paths(roots)
        gemini = home / ".gemini"
        self.assertEqual(tp.antigravity_home, gemini / "antigravity-cli")
        self.assertEqual(tp.antigravity_config_dir, gemini / "config")
        self.assertEqual(tp.antigravity_brain, gemini / "antigravity-cli/brain")
        self.assertEqual(roots.hub_root, home / "Library/Application Support/aiscan/hub")
        self.assertEqual(roots.codex_policy, Path("/etc/codex"))
        self.assertEqual(roots.cursor_installs[0][1], Path("/Applications/Cursor.app/Contents"))

    @unittest.skipUnless(os.name == "posix", "Bash launcher")
    def test_all_continues_after_a_collector_failure(self):
        repo = Path(__file__).resolve().parents[2]
        self.home.mkdir()
        root = self.home / "scans"
        env = {"PATH": str(Path(sys.executable).parent) + os.pathsep + os.defpath,
               "HOME": str(self.home), "AISCAN_PLATFORM": "darwin"}
        broken = repo / "components" / "cowork" / "cowork.py"
        original = broken.read_bytes()
        try:
            broken.write_text("import sys\nsys.exit(1)\n", encoding="utf-8")
            proc = subprocess.run(
                ["bash", str(repo / "aiscan.sh"), "all", "--out-dir", str(root), "--briefing"],
                cwd=self.home, env=env, capture_output=True, text=True,
            )
        finally:
            broken.write_bytes(original)
        self.assertEqual(proc.returncode, 2, proc.stderr)
        scan = root / (root / "latest.txt").read_text().strip()
        self.assertTrue((scan / "evidence" / "accounts.json").is_file())
        self.assertTrue((scan / "evidence" / "antigravity.json").is_file())
        self.assertTrue((scan / "evidence" / "changes.json").is_file())
        self.assertTrue((scan / "evidence" / "agent-summary.json").is_file())
        self.assertTrue((scan / "briefing" / "briefing.html").is_file())
        self.assertIn("cowork failed", proc.stderr)
