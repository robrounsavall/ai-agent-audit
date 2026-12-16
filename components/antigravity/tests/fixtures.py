"""Synthetic Antigravity CLI trees for unit tests. All values are fake."""
from __future__ import annotations

import importlib.util
import json
import sqlite3
import sys
from pathlib import Path

import bootstrap  # noqa: F401

import paths

COLLECTOR_PATH = Path(__file__).resolve().parent.parent / "antigravity.py"


def load_collector():
    """Load by file path. A bare `import antigravity` can resolve to the stdlib module."""
    name = "aiscan_antigravity_collector"
    if name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(name, COLLECTOR_PATH)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


def write(path: Path, text: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


def write_json(path: Path, data) -> Path:
    return write(path, json.dumps(data))


def make_paths(root: Path) -> paths.ToolPaths:
    """ToolPaths with the Antigravity home and config dir under a temp root."""
    return paths.resolve_tool_paths(
        cli_overrides={
            "antigravity_home": str(root / ".gemini" / "antigravity-cli"),
        },
    )


def make_db(path: Path, rows: list[dict]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(path)
    con.execute(
        "CREATE TABLE conversation_summaries ("
        "conversation_id TEXT PRIMARY KEY, title TEXT, preview TEXT, step_count INTEGER, "
        "last_modified_time TEXT, workspace_uris TEXT, status TEXT, source TEXT, "
        "agent_name TEXT, parent_conversation_id TEXT, killed INTEGER, "
        "last_user_input_time TEXT)"
    )
    for i, row in enumerate(rows):
        con.execute(
            "INSERT INTO conversation_summaries VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
            (
                row.get("id", f"conv-{i}"),
                row.get("title", "SECRET-TITLE-TEXT"),
                row.get("preview", "SECRET-PREVIEW-TEXT"),
                row.get("steps", 0),
                row.get("modified", "0001-01-01 00:00:00+00:00"),
                json.dumps(row.get("workspaces", [])),
                row.get("status", "idle"),
                row.get("source", "cli"),
                row.get("agent", ""),
                row.get("parent", ""),
                row.get("killed", 0),
                row.get("user_input", "0001-01-01 00:00:00+00:00"),
            ),
        )
    con.commit()
    con.close()
