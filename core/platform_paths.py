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
        profile = env.get("USERPROFILE") if windows else env.get("HOME")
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
            self.appdata = Path(env.get("APPDATA", self.home / "AppData/Roaming"))
            local = env.get("LOCALAPPDATA")
            self.windows_local = Path(local) if local else None
            if local and local.strip():
                self.legacy_local = Path(local.strip())
            self.data = self.windows_local or self.home / "AppData/Local"
            system = Path(env.get("ProgramData", r"C:\ProgramData"))
            policy = system / "ClaudeCode"
            self.codex_policy = system / "OpenAI/Codex"
            programs = Path(env.get("ProgramFiles", r"C:\Program Files"))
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
            config = Path(env.get("XDG_CONFIG_HOME") or "")
            data = Path(env.get("XDG_DATA_HOME") or "")
            if config.is_absolute():
                self.config = config
            self.appdata = self.config
            self.data = data if data.is_absolute() else self.home / ".local/share"
            policy = Path("/etc/claude-code")
            self.cursor_installs = [("system", Path("/usr/share/cursor"))]
        self.claude_policy = policy / "managed-settings.json"
        self.gemini_home = self.home / ".gemini"
        override = env.get("AISCAN_SCANS_ROOT", "").strip()
        scan_home = Path(profile.strip()) if windows and profile and profile.strip() else self.home
        self.scans_root = Path(override) if override else scan_home / "aiscan/scans"
        base = self.data
        if windows:
            xdg = env.get("XDG_DATA_HOME", "").strip()
            base = self.legacy_local or Path(xdg or self.home / ".local/share")
        self.hub_root = base / "aiscan/hub"
