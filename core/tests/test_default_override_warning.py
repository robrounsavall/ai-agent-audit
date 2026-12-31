"""Default locations passed through by the launchers do not warn as overrides."""

from __future__ import annotations

import io
import os
import tempfile
import unittest
from contextlib import redirect_stderr
from pathlib import Path
from unittest import mock

import bootstrap  # noqa: F401
import paths
from platform_paths import PlatformPaths


class TestDefaultOverrideWarning(unittest.TestCase):
    def resolve_with_flags(self, home: Path, flags: dict):
        roots = PlatformPaths("linux", home=home)
        err = io.StringIO()
        with mock.patch.object(paths, "ROOTS", roots), mock.patch.object(
            paths, "DEFAULT_CONFIG_PATH", home / "missing-paths.json"
        ), mock.patch.dict(os.environ, {}, clear=True), redirect_stderr(err):
            paths.resolve_tool_paths(cli_overrides=flags)
        return err.getvalue()

    def test_missing_default_locations_do_not_warn(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            flags = {
                "codex_home": str(home / ".codex"),
                "grok_home": str(home / ".grok"),
                "cursor_projects": str(home / ".cursor" / "projects"),
            }
            out = self.resolve_with_flags(home, flags)
        self.assertNotIn("explicit override", out)

    def test_missing_custom_override_still_warns(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            out = self.resolve_with_flags(home, {"codex_home": str(home / "elsewhere" / "codex")})
        self.assertIn("explicit override codex_home", out)


if __name__ == "__main__":
    unittest.main()
