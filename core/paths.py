"""
Unified, override-aware tool-path resolution for aiscan collectors.

Single source of truth for where each AI coding tool keeps its data on the
current Windows user profile. Models tool *homes* and the data paths derived
from them so every collector (claude, cursor, codex, chat-history) and the
discovery command agree on the same locations.

Precedence per override unit (highest wins):
    CLI flag  >  config file entry  >  tool env var  >  default

Override units (homes; subpaths derive):
    claude          -> claude_home          (env: CLAUDE_CONFIG_DIR)
    codex           -> codex_home           (env: CODEX_HOME)
    cursor_projects -> cursor_projects      (no env var)
    cursor_db       -> cursor_db            (no env var)
    grok            -> grok_home            (env: GROK_HOME)
    antigravity     -> antigravity_home     (no env var)

Safe source labels (never expose the resolved value):
    default | cli | config | env:CLAUDE_CONFIG_DIR | env:CODEX_HOME | env:GROK_HOME

Antigravity CLI (`agy`) keeps its data in `<home>` (default
`~/.gemini/antigravity-cli`) and shares a global config dir with sibling tools at
`~/.gemini/config`. The config dir derives from the home's parent, so overriding
`antigravity_home` moves both.

Project-scoped Grok config (`<git-root>/.grok/config.toml`) has no env var or CLI
override; it is resolved on demand from the current working directory via
`find_repo_root()` / `resolve_grok_project_config()`.

Evidence boundary (SCHEMA.md): full resolved paths are LOCAL-only. Stored
evidence uses safe_path_meta() — detected/count/newest/source label + a hashed
path identity, never the raw path.
"""

from __future__ import annotations

import argparse
import json
import sys
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

import agy
import compressed
from common import ROOTS, sha256_short

# Override units and their config keys / env vars.
OVERRIDE_KEYS = (
    "claude_home",
    "codex_home",
    "cursor_projects",
    "cursor_db",
    "grok_home",
    "antigravity_home",
    "vscode_root",
)
ENV_VARS = {
    "claude_home": "CLAUDE_CONFIG_DIR",
    "codex_home": "CODEX_HOME",
    "grok_home": "GROK_HOME",
}
# Source label per override unit, set during resolution.
_SOURCE_UNITS = ("claude", "codex", "cursor_projects", "cursor_db", "grok", "antigravity", "vscode")

DEFAULT_CONFIG_PATH = Path(__file__).resolve().parent.parent / "paths.json"


@dataclass
class ToolPaths:
    # Claude
    claude_home: Path
    claude_projects: Path
    # Codex
    codex_home: Path
    codex_sessions: Path
    codex_config: Path
    codex_auth: Path
    # Cursor
    cursor_projects: Path
    cursor_db: Path
    # Cursor / shared MCP registries (derived defaults; not CLI override units)
    cursor_user_mcp: Path
    cursor_appdata_mcp: Path
    shared_mcp: Path
    # Grok Build (xAI)
    grok_home: Path
    grok_sessions: Path
    grok_config: Path
    grok_logs: Path
    grok_auth: Path
    # Project-scoped Grok config (<git-root>/.grok/config.toml); None if no repo
    # root was found or the file does not exist. No CLI/env override (SCHEMA
    # boundary: derived from cwd, never persisted).
    grok_project_config: Path | None
    # VS Code (surface for Copilot Chat and other AI extensions); derives from root
    vscode_root: Path = ROOTS.appdata / "Code"
    vscode_settings: Path = ROOTS.appdata / "Code" / "User" / "settings.json"
    vscode_global_storage: Path = ROOTS.appdata / "Code" / "User" / "globalStorage"
    vscode_workspace_storage: Path = ROOTS.appdata / "Code" / "User" / "workspaceStorage"
    vscode_logs: Path = ROOTS.appdata / "Code" / "logs"
    # Antigravity CLI (agy). Config dir is shared with other ~/.gemini tools.
    antigravity_home: Path = ROOTS.home / ".gemini" / "antigravity-cli"
    antigravity_brain: Path = ROOTS.home / ".gemini" / "antigravity-cli" / "brain"
    antigravity_conversations: Path = ROOTS.home / ".gemini" / "antigravity-cli" / "conversations"
    antigravity_settings: Path = ROOTS.home / ".gemini" / "antigravity-cli" / "settings.json"
    antigravity_summaries_db: Path = (
        ROOTS.home / ".gemini" / "antigravity-cli" / "conversation_summaries.db"
    )
    antigravity_history: Path = ROOTS.home / ".gemini" / "antigravity-cli" / "history.jsonl"
    antigravity_logs: Path = ROOTS.home / ".gemini" / "antigravity-cli" / "log"
    antigravity_cache: Path = ROOTS.home / ".gemini" / "antigravity-cli" / "cache"
    antigravity_config_dir: Path = ROOTS.home / ".gemini" / "config"
    # Safe source label per override unit (claude|codex|cursor_projects|cursor_db|grok|antigravity|vscode)
    sources: dict[str, str] = field(default_factory=dict)


def native_chat_dirs(tp: ToolPaths) -> list[Path]:
    """Native transcript roots shared by the secrets and PII scans."""
    return [
        tp.claude_projects,
        tp.codex_sessions,
        tp.cursor_projects,
        tp.grok_sessions,
        tp.antigravity_brain,
        tp.antigravity_logs,
        tp.antigravity_history,
        tp.antigravity_home / "cli.log",
    ]


# --------------------------------------------------------------------------- #
# Config loading
# --------------------------------------------------------------------------- #
def _load_config(config_path: Path | str | None) -> tuple[dict, Path | None]:
    """Load the paths config. Malformed config is fatal (fail closed).

    Returns (config_dict, used_path). If no config is requested and the default
    does not exist, returns ({}, None).
    """
    if config_path is not None:
        path = Path(config_path)
        if not path.exists():
            print(f"Error: --paths-config not found: {path}", file=sys.stderr)
            raise SystemExit(2)
    else:
        path = DEFAULT_CONFIG_PATH
        if not path.exists():
            return {}, None

    try:
        data = json.loads(path.read_text(encoding="utf-8-sig"))
    except (OSError, ValueError, RecursionError) as exc:
        print(f"Error: malformed paths config {path}: {exc}", file=sys.stderr)
        raise SystemExit(2)

    if not isinstance(data, dict):
        print(f"Error: paths config {path} must be a JSON object", file=sys.stderr)
        raise SystemExit(2)

    unknown = set(data) - set(OVERRIDE_KEYS)
    if unknown:
        print(
            f"Error: paths config {path} has unknown keys: {sorted(unknown)}; "
            f"allowed: {list(OVERRIDE_KEYS)}",
            file=sys.stderr,
        )
        raise SystemExit(2)

    return data, path


def _pick(unit: str, cli: dict, config: dict, env_value: str | None) -> tuple[Path, str]:
    """Resolve one override unit, returning (path, safe_source_label)."""
    cli_val = cli.get(unit)
    if cli_val:
        return Path(cli_val), "cli"
    cfg_val = config.get(unit)
    if cfg_val:
        return Path(cfg_val), "config"
    if env_value:
        return Path(env_value), f"env:{ENV_VARS[unit]}"
    return _default_for(unit), "default"


def _default_for(unit: str) -> Path:
    if unit == "claude_home":
        return ROOTS.home / ".claude"
    if unit == "codex_home":
        return ROOTS.home / ".codex"
    if unit == "cursor_projects":
        return ROOTS.home / ".cursor" / "projects"
    if unit == "cursor_db":
        return ROOTS.appdata / "Cursor" / "User" / "globalStorage" / "state.vscdb"
    if unit == "grok_home":
        return ROOTS.home / ".grok"
    if unit == "antigravity_home":
        return ROOTS.home / ".gemini" / "antigravity-cli"
    if unit == "vscode_root":
        return ROOTS.appdata / "Code"
    raise ValueError(unit)


def find_repo_root(start: Path | None = None) -> Path | None:
    """Walk up from `start` (default: cwd) looking for a `.git` directory.

    Returns None if no repo root is found. Used only to derive project-scoped
    config locations (e.g. Grok's `<repo>/.grok/config.toml|`); never persisted.
    """
    cur = (start or Path.cwd()).resolve()
    for candidate in (cur, *cur.parents):
        if (candidate / ".git").exists():
            return candidate
    return None


def resolve_grok_project_config(start: Path | None = None) -> Path | None:
    """Resolve `<git-root>/.grok/config.toml` for the current repo, if any.

    Returns None when no repo root is found. Does not check existence of the
    file itself; callers check `.exists()` same as other config paths.
    """
    root = find_repo_root(start)
    if root is None:
        return None
    return root / ".grok" / "config.toml"


def _agy_config_dir(agy_home: Path, source: str) -> Path:
    """Shared global config dir (`<gemini root>/config`) next to the Antigravity home."""
    if source == "default":
        return ROOTS.home / ".gemini" / "config"
    return agy_home.parent / "config"


def resolve_tool_paths(
    cli_overrides: dict | None = None,
    config_path: Path | str | None = None,
) -> ToolPaths:
    """Resolve all tool paths with CLI > config > env > default precedence."""
    cli = {k: v for k, v in (cli_overrides or {}).items() if v}
    config, _ = _load_config(config_path)

    import os

    claude_home, claude_src = _pick(
        "claude_home", cli, config, os.environ.get("CLAUDE_CONFIG_DIR")
    )
    codex_home, codex_src = _pick(
        "codex_home", cli, config, os.environ.get("CODEX_HOME")
    )
    cursor_projects, cursor_proj_src = _pick("cursor_projects", cli, config, None)
    cursor_db, cursor_db_src = _pick("cursor_db", cli, config, None)
    grok_home, grok_src = _pick("grok_home", cli, config, os.environ.get("GROK_HOME"))
    agy_home, agy_src = _pick("antigravity_home", cli, config, None)
    vscode_root, vscode_src = _pick("vscode_root", cli, config, None)

    paths = ToolPaths(
        claude_home=claude_home,
        claude_projects=claude_home / "projects",
        codex_home=codex_home,
        codex_sessions=codex_home / "sessions",
        codex_config=codex_home / "config.toml",
        codex_auth=codex_home / "auth.json",
        cursor_projects=cursor_projects,
        cursor_db=cursor_db,
        cursor_user_mcp=ROOTS.home / ".cursor" / "mcp.json",
        cursor_appdata_mcp=ROOTS.appdata / "Cursor" / "mcp.json",
        shared_mcp=ROOTS.home / ".mcp.json",
        grok_home=grok_home,
        grok_sessions=grok_home / "sessions",
        grok_config=grok_home / "config.toml",
        grok_logs=grok_home / "logs",
        grok_auth=grok_home / "auth.json",
        grok_project_config=resolve_grok_project_config(),
        antigravity_home=agy_home,
        antigravity_brain=agy_home / "brain",
        antigravity_conversations=agy_home / "conversations",
        antigravity_settings=agy_home / "settings.json",
        antigravity_summaries_db=agy_home / "conversation_summaries.db",
        antigravity_history=agy_home / "history.jsonl",
        antigravity_logs=agy_home / "log",
        antigravity_cache=agy_home / "cache",
        antigravity_config_dir=_agy_config_dir(agy_home, agy_src),
        vscode_root=vscode_root,
        vscode_settings=vscode_root / "User" / "settings.json",
        vscode_global_storage=vscode_root / "User" / "globalStorage",
        vscode_workspace_storage=vscode_root / "User" / "workspaceStorage",
        vscode_logs=vscode_root / "logs",
        sources={
            "claude": claude_src,
            "codex": codex_src,
            "cursor_projects": cursor_proj_src,
            "cursor_db": cursor_db_src,
            "grok": grok_src,
            "antigravity": agy_src,
            "vscode": vscode_src,
        },
    )
    _warn_missing_explicit_overrides(paths, cli, config)
    return paths


def _is_default_location(unit: str, target: Path) -> bool:
    """True when target is the built-in default for unit.

    The launchers pass every resolved path to the collectors as a flag, so a
    default location that does not exist (the tool is simply not installed)
    arrives here looking like an explicit override.
    """
    try:
        return Path(target) == _default_for(unit)
    except (ValueError, OSError):
        return False


def _warn_missing_explicit_overrides(paths: ToolPaths, cli: dict, config: dict) -> None:
    """Warn (stderr, console-only) when an explicit override points nowhere.

    Default paths are allowed to be absent (the tool may simply not be installed);
    an explicit CLI/config override that does not exist is likely an operator
    error worth surfacing, but is non-fatal so the audit still records 'not found'.
    """
    explicit = set(cli) | set(config)
    unit_to_attr = {
        "claude_home": paths.claude_home,
        "codex_home": paths.codex_home,
        "cursor_projects": paths.cursor_projects,
        "cursor_db": paths.cursor_db,
        "grok_home": paths.grok_home,
        "antigravity_home": paths.antigravity_home,
        "vscode_root": paths.vscode_root,
    }
    for unit in explicit:
        target = unit_to_attr.get(unit)
        if target is not None and not target.exists() and not _is_default_location(unit, target):
            print(
                f"Warning: explicit override {unit} -> {target} does not exist; "
                f"continuing (will report as not detected).",
                file=sys.stderr,
            )


# --------------------------------------------------------------------------- #
# Detection / metadata
# --------------------------------------------------------------------------- #
def _scan_dir(path: Path, pattern: str = "*.jsonl") -> tuple[bool, int, str | None]:
    if not path.exists():
        return False, 0, None
    if path.is_file():
        ts = datetime.fromtimestamp(path.stat().st_mtime).strftime("%Y-%m-%d")
        return True, 1, ts
    if pattern == "transcript.jsonl":
        files = [file for logs in path.glob("*/.system_generated/logs") for file in agy.transcript_files(logs)]
    elif pattern == "*.jsonl":
        # Also counts Codex's compressed rollouts (*.jsonl.zst). A plain file
        # and its .jsonl.zst twin count once. Compression keeps the mtime.
        files = compressed.jsonl_files(path, pattern)
    else:
        files = list(path.rglob(pattern))
    if not files:
        return True, 0, None
    newest = max(f.stat().st_mtime for f in files)
    return True, len(files), datetime.fromtimestamp(newest).strftime("%Y-%m-%d")


# Logical data paths reported by detection, keyed by name -> (attr, source_unit, pattern).
_DATA_PATHS = {
    "claude_projects": ("claude_projects", "claude", "*.jsonl"),
    "codex_sessions": ("codex_sessions", "codex", "*.jsonl"),
    "cursor_projects": ("cursor_projects", "cursor_projects", "*.jsonl"),
    "cursor_db": ("cursor_db", "cursor_db", "*.vscdb"),
    "cursor_user_mcp": ("cursor_user_mcp", "cursor_projects", "mcp.json"),
    "cursor_appdata_mcp": ("cursor_appdata_mcp", "cursor_db", "mcp.json"),
    "shared_mcp": ("shared_mcp", "cursor_projects", "mcp.json"),
    "grok_sessions": ("grok_sessions", "grok", "summary.json"),
    "antigravity_brain": ("antigravity_brain", "antigravity", "transcript.jsonl"),
    "vscode_settings": ("vscode_settings", "vscode", "settings.json"),
    "vscode_chat_sessions": ("vscode_workspace_storage", "vscode", "*.jsonl"),
}


def detected(paths: ToolPaths) -> dict[str, dict]:
    """Per data-path detection: {detected, file_count, newest, source}."""
    out: dict[str, dict] = {}
    for name, (attr, unit, pattern) in _DATA_PATHS.items():
        target: Path = getattr(paths, attr)
        try:
            ok, count, newest = _scan_dir(target, pattern)
        except (OSError, OverflowError, ValueError):
            ok, count, newest = False, 0, None
        out[name] = {
            "detected": ok,
            "file_count": count,
            "newest": newest,
            "source": paths.sources.get(unit, "default"),
        }
    return out


def safe_path_meta(paths: ToolPaths) -> dict:
    """Evidence-safe metadata: NO raw paths. Hashed identity + safe fields only."""
    det = detected(paths)
    meta: dict[str, dict] = {}
    for name, (attr, _unit, _pattern) in _DATA_PATHS.items():
        target: Path = getattr(paths, attr)
        info = det[name]
        meta[name] = {
            "detected": info["detected"],
            "file_count": info["file_count"],
            "newest": info["newest"],
            "source": info["source"],
            "path_id": sha256_short(str(target).replace("\\", "/").lower()),
        }
    return meta


# --------------------------------------------------------------------------- #
# CLI integration
# --------------------------------------------------------------------------- #
def add_path_args(parser: argparse.ArgumentParser) -> None:
    """Add the shared path-override flags to a collector's arg parser."""
    group = parser.add_argument_group("path overrides")
    group.add_argument("--claude-home", default=None, help="Claude home dir (default ~/.claude)")
    group.add_argument("--codex-home", default=None, help="Codex home dir (default ~/.codex)")
    group.add_argument(
        "--cursor-projects", default=None, help="Cursor projects dir (default ~/.cursor/projects)"
    )
    group.add_argument(
        "--cursor-db", default=None, help="Cursor state.vscdb (default %%APPDATA%%/Cursor/...)"
    )
    group.add_argument("--grok-home", default=None, help="Grok Build home dir (default ~/.grok)")
    group.add_argument(
        "--antigravity-home",
        default=None,
        help="Antigravity CLI (agy) home dir (default ~/.gemini/antigravity-cli)",
    )
    group.add_argument(
        "--vscode-root",
        default=None,
        help="VS Code data dir for Copilot/AI extension audit (default %%APPDATA%%/Code)",
    )
    group.add_argument(
        "--paths-config", default=None, help="JSON file overriding tool roots"
    )


def overrides_from_args(args: argparse.Namespace) -> dict:
    """Extract CLI override dict from parsed args (None values dropped)."""
    return {
        "claude_home": getattr(args, "claude_home", None),
        "codex_home": getattr(args, "codex_home", None),
        "cursor_projects": getattr(args, "cursor_projects", None),
        "cursor_db": getattr(args, "cursor_db", None),
        "grok_home": getattr(args, "grok_home", None),
        "antigravity_home": getattr(args, "antigravity_home", None),
        "vscode_root": getattr(args, "vscode_root", None),
    }


def resolve_from_args(args: argparse.Namespace) -> ToolPaths:
    """Convenience: resolve ToolPaths directly from a parsed Namespace."""
    return resolve_tool_paths(
        cli_overrides=overrides_from_args(args),
        config_path=getattr(args, "paths_config", None),
    )


def paths_to_cli_args(paths: ToolPaths) -> list[str]:
    """Re-emit resolved homes/paths as flags for orchestrator pass-through.

    Full paths only — caller MUST treat the result as local/transient (process
    args), never persisted to evidence or logs.
    """
    return [
        "--claude-home", str(paths.claude_home),
        "--codex-home", str(paths.codex_home),
        "--cursor-projects", str(paths.cursor_projects),
        "--cursor-db", str(paths.cursor_db),
        "--grok-home", str(paths.grok_home),
        "--antigravity-home", str(paths.antigravity_home),
        "--vscode-root", str(paths.vscode_root),
    ]
