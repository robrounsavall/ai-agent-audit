"""Antigravity CLI paths shared by the collectors and MCP inventory."""

from __future__ import annotations

import os
from pathlib import Path

from common import USERPROFILE, read_json_object

WORKSPACE_AGENT_DIRS = (".agents", ".agent", "_agents", "_agent")


def transcript_files(logs_dir: Path) -> list[Path]:
    """One transcript source per conversation. The chunk copies are the last resort."""
    for name in ("transcript.jsonl", "transcript_full.jsonl"):
        path = logs_dir / name
        try:
            if path.is_file() and path.stat().st_size:
                return [path]
        except OSError:
            continue
    for chunk_dir in ("transcript", "transcript_full"):
        chunks = sorted((logs_dir / "chunks" / chunk_dir).glob("*.jsonl"))
        if chunks:
            return chunks
    return []


def private_source(path: Path | str) -> bool:
    name = "/" + str(path).replace("\\", "/").lower().lstrip("/")
    return ("/chat-history/antigravity/" in name or "/.gemini/antigravity-cli/" in name
            or "/.system_generated/" in name)


def plugin_enabled(name: str, manifest: dict, config_plugins: dict) -> bool:
    entry = config_plugins.get(name)
    if isinstance(entry, dict) and isinstance(entry.get("enabled"), bool):
        return entry["enabled"]
    return manifest.get("disabled") is not True


def plugin_manifest(folder: Path) -> dict:
    for subdir in ("", ".antigravity-plugin", ".gemini-plugin"):
        data, _ = read_json_object(folder / subdir / "plugin.json")
        if data is not None:
            return data
    return {}


def subdirs(parent: Path) -> list[Path]:
    try:
        return sorted(p for p in parent.iterdir() if p.is_dir())
    except OSError:
        return []


def local_path(raw: object, base: Path, profile: Path = USERPROFILE) -> Path | None:
    if not isinstance(raw, str) or not raw.strip() or "\0" in raw:
        return None
    raw = raw.strip().replace("\\", "/")
    if raw.startswith("//") or raw.startswith("~//") or "://" in raw:
        return None
    path = profile / raw[2:] if raw.startswith("~/") else base / raw
    try:
        return path.resolve()
    except (OSError, RuntimeError, ValueError):
        return None


def _selected(path: Path, entry: dict, base: Path | None = None) -> bool:
    def matches(pattern: str, include: bool) -> bool:
        if "/" not in pattern:
            return pattern == path.name
        if include and base is not None:
            return path.is_relative_to(base) and path.relative_to(base).as_posix() == pattern
        return path.as_posix().endswith(pattern)

    include = entry.get("include_only")
    exclude = entry.get("exclude")
    if isinstance(exclude, list) and any(matches(p, False) for p in exclude if isinstance(p, str)):
        return False
    return not isinstance(include, list) or not include or any(
        matches(p, True) for p in include if isinstance(p, str)
    )


def registered_plugins(root: Path, workspace: Path, profile: Path = USERPROFILE) -> list[Path]:
    """Read local plugin lists, with cycle protection and one directory level per entry."""
    active: set[Path] = set()
    project = next((p for p in workspace.parents if (p / ".git").exists()), None) if (
        root.name in WORKSPACE_AGENT_DIRS and not (workspace / ".git").exists()
    ) else None

    def visit(config: Path) -> list[Path]:
        if config in active or len(active) >= 32:
            return []
        data, _ = read_json_object(config)
        if not data:
            return []
        active.add(config)
        found = []
        for key in ("inherits", "entries"):
            entries = data.get(key)
            if not isinstance(entries, list):
                continue
            for entry in entries:
                if not isinstance(entry, dict):
                    continue
                raw = entry.get("path")
                path = local_path(raw, workspace, profile)
                if path is None:
                    continue
                if project and not path.exists():
                    path = local_path(raw, project, profile)
                    if path is None:
                        continue
                if key == "inherits":
                    if path.suffix.lower() == ".json" and not any(
                        word in path.name.lower() for word in ("auth", "credential", "token", "secret")
                    ):
                        found.extend(p for p in visit(path) if _selected(p, entry))
                    continue
                if not path.is_dir():
                    continue
                candidates = subdirs(path)
                if any((path / item).is_file() for item in ("plugin.json", "mcp_config.json", "hooks.json")):
                    candidates = [path]
                include = entry.get("include_only")
                for item in include if isinstance(include, list) else []:
                    if isinstance(item, str) and "/" in item and ".." not in item.split("/"):
                        candidate = local_path(item, path, profile)
                        if candidate and candidate.is_relative_to(path) and candidate.is_dir():
                            candidates.append(candidate)
                found.extend(p for p in candidates if _selected(p, entry, path) and _selected(p, data))
        active.remove(config)
        return found

    return list(dict.fromkeys(visit(root / "plugins.json")))


def workspace_dirs(roots: list[Path], rule_files: set[Path] | None = None):
    """Walk source trees, skipping dependencies, VCS metadata and directory links."""
    seen = set()
    for root in roots:
        for folder, dirs, files in os.walk(root):
            path = Path(folder)
            if rule_files is not None:
                rule_files.update(path / name for name in ("AGENTS.md", "GEMINI.md") if name in files)
            for name in WORKSPACE_AGENT_DIRS:
                if name in dirs and path / name not in seen:
                    seen.add(path / name)
                    yield path / name
            dirs[:] = [d for d in dirs if d not in WORKSPACE_AGENT_DIRS
                       and d not in (".git", "node_modules", ".venv", "__pycache__")]


def mcp_server(config: object) -> bool:
    return isinstance(config, dict) and any(
        isinstance(config.get(k), str) and config[k].strip() for k in ("command", "url", "serverUrl")
    )
