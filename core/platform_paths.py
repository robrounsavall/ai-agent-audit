"""Host defaults shared by collectors, launchers and standalone tools."""
from __future__ import annotations

import os
import sys
from pathlib import Path
from typing import Mapping


class PlatformPaths:
    """Inject home and env together for filesystem-independent tests."""

    def __init__(self, platform: str | None = None, home: Path | None = None,
                 env: Mapping[str, str] | None = None):
        env = os.environ if env is None else env
        self.platform = platform or env.get("AISCAN_PLATFORM") or sys.platform
        windows = self.platform == "win32"

        def env_text(key: str) -> str | None:
            # Blank or whitespace values count as unset, matching the older
            # `os.environ.get(key, "").strip()` checks. Otherwise Path("")
            # would resolve to the current directory.
            value = env.get(key)
            if value is None:
                return None
            value = value.strip()
            return value or None

        if windows:
            # USERPROFILE first, then HOME (Git Bash / MSYS), then Path.home().
            profile = env_text("USERPROFILE") or env_text("HOME")
        else:
            profile = env_text("HOME")
        if home is not None:
            profile = None
        else:
            home = Path(profile) if profile is not None else Path.home()
        self.home = Path(home)
        self.config = self.home / ".config"
        self.codex_policy = Path("/etc/codex")
        self.windows_local = None
        self.legacy_local = None
        if windows:
            self.appdata = Path(env_text("APPDATA") or self.home / "AppData/Roaming")
            local = env_text("LOCALAPPDATA")
            self.windows_local = Path(local) if local else None
            self.legacy_local = self.windows_local
            self.data = self.windows_local or self.home / "AppData/Local"
            system = Path(env_text("ProgramData") or r"C:\ProgramData")
            policy = system / "ClaudeCode"
            self.codex_policy = system / "OpenAI/Codex"
            programs = Path(env_text("ProgramFiles") or r"C:\Program Files")
            self.cursor_installs = [("system", programs / "Cursor")]
            if self.windows_local:
                self.cursor_installs.append(("user", self.windows_local / "Programs/cursor"))
        elif self.platform == "darwin":
            self.data = self.appdata = self.home / "Library/Application Support"
            policy = Path("/Library/Application Support/ClaudeCode")
            self.cursor_installs = [
                ("system", Path("/Applications/Cursor.app/Contents")),
                ("user", self.home / "Applications/Cursor.app/Contents"),
            ]
        else:
            config = Path(env_text("XDG_CONFIG_HOME") or "")
            data = Path(env_text("XDG_DATA_HOME") or "")
            if config.is_absolute():
                self.config = config
            self.appdata = self.config
            self.data = data if data.is_absolute() else self.home / ".local/share"
            policy = Path("/etc/claude-code")
            self.cursor_installs = [("system", Path("/usr/share/cursor"))]
        self.claude_policy = policy / "managed-settings.json"
        self.gemini_home = self.home / ".gemini"
        override = env_text("AISCAN_SCANS_ROOT")
        self.scans_root = Path(override) if override else self.home / "aiscan/scans"
        base = self.data
        if windows:
            xdg = env_text("XDG_DATA_HOME")
            base = self.legacy_local or Path(xdg or self.home / ".local/share")
        self.hub_root = base / "aiscan/hub"
