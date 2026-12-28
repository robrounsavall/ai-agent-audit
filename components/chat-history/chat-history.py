"""
Chat history exporter and evidence collector.

Usage:
    python chat-history.py --evidence-root ./audit-run [--raw-root ./raw] [--include-tool-details] [--dry-run]

Writes raw markdown under <raw-root>/chat-history/{claude,codex,cursor,cursor-composer,grok,antigravity,copilot}/YYYY-MM-DD.md
and emits evidence/chat-history.json with counts, sizes, and secret-hit findings only.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sqlite3
import sys
from collections import defaultdict
from datetime import datetime, timedelta
from pathlib import Path
from urllib.parse import unquote

import agy
import compressed
import paths
import wsl
from common import (
    APPDATA,
    LineIndex,
    add_base_args,
    compute_scope_hash,
    finish_collector,
    hit_context,
    make_envelope,
    make_finding,
    read_json_object,
    redact_sample,
    redaction_disabled,
    resolve_raw_root,
    secret_spans,
    validate_evidence_root,
)

__version__ = "1.7.0"

# Kept beside raw/chat-history, not inside it: pii-scan and secrets-scan walk
# that folder, and a list of the values found there would be scanned again.
SECRET_HITS_DIR = "chat-history-hits"
SECRET_HITS_FILE = "secret-hits.csv"
SECRET_HITS_REF = f"raw/{SECRET_HITS_DIR}/{SECRET_HITS_FILE}"
# Stored rows per secret type per transcript file. Counts are always complete.
MAX_HIT_ROWS_PER_TYPE = 25
SECRET_HIT_COLUMNS = [
    "tool", "file", "line", "col", "type", "sample", "before", "after",
    "source", "workspace", "role", "time",
]

COLLECTOR = "chat-history"

RETENTION_DAYS = 90
ACTIVE_GAP_CAP_MINUTES = 30
_TIMESTAMP_RE = re.compile(r"<timestamp>([^<]+)</timestamp>")
CLAUDE_PERMISSION_SUBTYPES = {"permission_request", "permission_response"}


def metric_token(value: str) -> str:
    spaced = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", value.strip())
    return re.sub(r"[^a-z0-9]+", "_", spaced.lower()).strip("_")


def escape_md_fence(value):
    if value is None:
        return ""
    text = value if isinstance(value, str) else json.dumps(value, ensure_ascii=False)
    return text.replace("```", "``\\`")


def get_content_text(content, include_tool_details=False):
    if content is None:
        return ""
    if isinstance(content, str):
        return content.strip()

    parts = []
    if isinstance(content, list):
        for item in content:
            if not isinstance(item, dict):
                continue
            t = item.get("type")
            if t == "text" and item.get("text"):
                parts.append(str(item["text"]).strip())
            elif t in ("input_text", "output_text") and item.get("text"):
                parts.append(str(item["text"]).strip())
            elif t == "tool_use":
                if include_tool_details:
                    parts.append(
                        f"\n[tool_use: {item.get('name')}]\n```json\n"
                        + escape_md_fence(item.get("input"))
                        + "\n```"
                    )
                else:
                    parts.append(f"[tool_use: {item.get('name')}]")
            elif t == "tool_result":
                if include_tool_details:
                    parts.append(
                        "\n[tool_result]\n```text\n"
                        + escape_md_fence(item.get("content"))
                        + "\n```"
                    )
                else:
                    parts.append("[tool_result omitted]")
            elif t:
                parts.append(f"[{t} omitted]")
    elif isinstance(content, dict):
        if content.get("text"):
            parts.append(str(content["text"]).strip())
        elif content.get("message"):
            parts.append(str(content["message"]).strip())
        else:
            parts.append(escape_md_fence(content))

    return "\n\n".join(p for p in parts if p and p.strip()).strip()


def _json_object(raw: str) -> dict | None:
    """One JSON value, or None when it is not an object. Never raises."""
    try:
        obj = json.loads(raw)
    except (json.JSONDecodeError, ValueError, RecursionError):
        return None
    return obj if isinstance(obj, dict) else None


def _message_parts(message) -> tuple[object, str]:
    """Content and role from a message that may be an object or a plain string."""
    if isinstance(message, dict):
        return message.get("content"), str(message.get("role") or "")
    if isinstance(message, str):
        return message, ""
    return None, ""


def _sqlite_ro_uri(path: Path) -> str:
    """Read-only SQLite URI. Encodes #, ?, and % so they stay in the path."""
    return Path(path).resolve().as_uri() + "?mode=ro&immutable=1"


def read_text_lines(path: Path, problems: list | None = None) -> list[str] | None:
    """Lines from a UTF-8 file. A BOM is accepted. A bad byte is reported, not fatal."""
    try:
        return path.read_text(encoding="utf-8-sig").splitlines()
    except (OSError, UnicodeDecodeError):
        if problems is not None:
            problems.append("unreadable")
        return None


def parse_iso(s):
    if not s or not isinstance(s, str):
        return None
    try:
        s = s.replace("Z", "+00:00")
        dt = datetime.fromisoformat(s)
        if dt.tzinfo is not None:
            dt = dt.astimezone().replace(tzinfo=None)
        return dt
    except (ValueError, TypeError, OverflowError, OSError):
        return None


def parse_cursor_embedded_timestamp(content):
    raw = None
    if isinstance(content, list):
        for item in content:
            if isinstance(item, dict) and item.get("type") == "text":
                raw = item.get("text", "")
                break
    elif isinstance(content, str):
        raw = content
    if raw:
        m = _TIMESTAMP_RE.search(raw)
        if m:
            try:
                s = m.group(1).strip()
                s_clean = re.sub(r"\s*\(UTC[^)]*\)$", "", s).strip()
                return datetime.strptime(s_clean, "%A, %B %d, %Y, %I:%M %p")
            except ValueError:
                pass
    return None


def add_entry(buckets, ts, tool, role, text, source, workspace=""):
    if not text or not text.strip():
        return
    date_key = ts.strftime("%Y-%m-%d")
    buckets[date_key].append({
        "ts": ts,
        "tool": tool,
        "role": role,
        "text": text.strip(),
        "source": source,
        "workspace": workspace,
    })


def estimate_active_minutes(buckets, cap_minutes=ACTIVE_GAP_CAP_MINUTES) -> int:
    """Estimate active time from transcript timestamps.

    This is intentionally a capped-gap estimate, not a timesheet. Consecutive
    messages from the same source/session count when they are close together;
    long breaks are capped so overnight gaps do not become work time.
    """
    by_source: dict[str, list[datetime]] = defaultdict(list)
    for entries in buckets.values():
        for entry in entries:
            by_source[str(entry.get("source", ""))].append(entry["ts"])

    cap_seconds = cap_minutes * 60
    total_seconds = 0.0
    for timestamps in by_source.values():
        ordered = sorted(timestamps)
        for prev, curr in zip(ordered, ordered[1:]):
            gap = (curr - prev).total_seconds()
            if gap <= 0:
                continue
            total_seconds += min(gap, cap_seconds)
    return round(total_seconds / 60)


def locate_secret_hits(content, marks, path, tool_key, max_per_type=MAX_HIT_ROWS_PER_TYPE):
    """Where each secret-shaped value sits in one exported transcript.

    ``marks`` is a list of (first line of a message, entry) in file order.
    Returns (rows, counts): rows are capped per type, counts are complete.
    Each row names the export file, the line and column, and the message the
    line belongs to: the tool's own session file, the workspace, the role,
    and the time.
    """
    import bisect
    from collections import Counter

    counts: Counter = Counter()
    rows: list[dict] = []
    spans = secret_spans(content)
    if not spans:
        return rows, counts
    index = LineIndex(content)
    starts = [mark[0] for mark in marks]
    for secret_type, start, end in spans:
        counts[secret_type] += 1
        if counts[secret_type] > max_per_type:
            continue
        line, col = index.locate(start)
        pos = bisect.bisect_right(starts, line) - 1
        entry = marks[pos][1] if pos >= 0 else {}
        before, after = hit_context(content, start, end, index)
        ts = entry.get("ts")
        rows.append({
            "tool": tool_key,
            "file": str(path),
            "line": line,
            "col": col,
            "type": secret_type,
            "sample": content[start:end],
            "before": before,
            "after": after,
            "source": str(entry.get("source") or ""),
            "workspace": str(entry.get("workspace") or ""),
            "role": str(entry.get("role") or ""),
            "time": ts.isoformat(timespec="seconds") if isinstance(ts, datetime) else "",
        })
    return rows, counts


def write_secret_hits(raw_root: Path, results: list[dict]) -> int:
    """Write raw/chat-history-hits/secret-hits.csv. Returns the row count.

    The file stays under raw/, beside the transcripts it points into. With
    -Redact the value is masked and the surrounding text is left out.
    """
    rows = [
        row
        for result in results
        for finfo in result.get("files_info", [])
        for row in finfo.get("secret_hits", [])
    ]
    out_dir = Path(raw_root) / SECRET_HITS_DIR
    target = out_dir / SECRET_HITS_FILE
    if not rows:
        target.unlink(missing_ok=True)
        return 0
    show_raw = redaction_disabled()
    out_dir.mkdir(parents=True, exist_ok=True)
    import csv

    with target.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.writer(handle)
        writer.writerow(
            [c if c != "sample" or show_raw else "sample_redacted" for c in SECRET_HIT_COLUMNS]
        )
        for row in rows:
            out = dict(row)
            if not show_raw:
                out["sample"] = redact_sample(row["sample"], row["type"])
                out["before"] = out["after"] = ""
            writer.writerow([out[c] for c in SECRET_HIT_COLUMNS])
    return len(rows)


def export_buckets(buckets, tool_name, folder_name, output_root):
    out_dir = output_root / folder_name
    out_dir.mkdir(parents=True, exist_ok=True)
    written = 0
    total_entries = 0
    files_info = []

    for date_key in sorted(buckets):
        entries = sorted(buckets[date_key], key=lambda e: (e["ts"], e["source"]))
        path = out_dir / f"{date_key}.md"

        lines = []
        line_total = 0
        # (first file line of a message body, entry). Lets a hit on line N be
        # traced back to the session file and message it came from.
        marks = []

        def emit(*items):
            nonlocal line_total
            lines.extend(items)
            line_total += sum(item.count("\n") + 1 for item in items)

        emit(
            f"# {tool_name} Chat History - {date_key}",
            "",
            f"Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
            f"Entries: {len(entries)}",
            "",
        )

        by_source = {}
        for e in entries:
            by_source.setdefault(e["source"], []).append(e)

        for source in sorted(by_source):
            group = by_source[source]
            ws = group[0].get("workspace", "")
            ws_label = f" - {ws}" if ws else ""
            emit(f"## Session{ws_label}", "", f"Source: `{source}`", "")
            for e in group:
                role = e["role"] or "message"
                emit(f"### {e['ts'].strftime('%H:%M:%S')} - {role}", "")
                marks.append((line_total + 1, e))
                emit(e["text"], "")

        content = "\n".join(lines)
        # newline="" writes the text as built. The default would turn every
        # "\n" into "\r\n" on Windows and a lone "\r" inside a message would
        # then shift the line numbers recorded for the hits below.
        with path.open("w", encoding="utf-8", newline="") as handle:
            handle.write(content)
        written += 1
        total_entries += len(entries)
        hit_rows, hit_counts = locate_secret_hits(content, marks, path, folder_name)
        files_info.append({
            "path": path,
            "date": date_key,
            "entries": len(entries),
            "size": len(content.encode("utf-8")),
            # A file is flagged when it holds at least one listed hit. This
            # used to be any secret-shaped text at all, which flagged files
            # whose only match was a commit id or a response id.
            "has_secret": bool(hit_counts),
            "secret_types": sorted(hit_counts),
            "secret_hits": hit_rows,
            "secret_hit_count": sum(hit_counts.values()),
            "secret_hit_types": sorted(hit_counts),
        })

    return {
        "tool": tool_name,
        "folder": folder_name,
        "files": written,
        "entries": total_entries,
        "active_minutes_estimated": estimate_active_minutes(buckets),
        "files_info": files_info,
    }


def collect_claude(buckets, include_tool_details, root, metrics=None, problems=None):
    if not root.exists():
        return
    metrics = metrics if metrics is not None else {}
    for jsonl in root.rglob("*.jsonl"):
        relative = jsonl.relative_to(root)
        workspace = relative.parts[0] if relative.parts else ""
        lines = read_text_lines(jsonl, problems)
        if lines is None:
            continue
        for raw in lines:
            obj = _json_object(raw)
            if obj is None:
                continue
            try:
                subtype = obj.get("subtype")
                if subtype in CLAUDE_PERMISSION_SUBTYPES:
                    metrics[f"claude_{subtype}s"] = int(metrics.get(f"claude_{subtype}s", 0)) + 1
                    if subtype == "permission_response" and obj.get("granted") is True:
                        metrics["claude_granted_permission_responses"] = (
                            int(metrics.get("claude_granted_permission_responses", 0)) + 1
                        )
                permission_mode = obj.get("permissionMode")
                if isinstance(permission_mode, str) and permission_mode.strip():
                    mode_key = metric_token(permission_mode)
                    metrics[f"claude_permission_mode_{mode_key}"] = (
                        int(metrics.get(f"claude_permission_mode_{mode_key}", 0)) + 1
                    )
                    metrics["claude_permission_mode_events_total"] = (
                        int(metrics.get("claude_permission_mode_events_total", 0)) + 1
                    )
                if obj.get("type") not in ("user", "assistant") or not obj.get("timestamp"):
                    continue
                ts = parse_iso(obj["timestamp"])
                if ts is None:
                    continue
                content, role = _message_parts(obj.get("message"))
                text = get_content_text(content, include_tool_details)
                add_entry(buckets, ts, "Claude", role, text, str(jsonl), workspace)
            except (TypeError, ValueError, AttributeError, RecursionError):
                continue


def claude_history_roots(tp: paths.ToolPaths) -> list[Path]:
    roots = [tp.claude_projects]
    # Older Claude installs kept JSONL transcript history under AppData\Roaming\Claude.
    roots.append(APPDATA / "Claude")

    unique: list[Path] = []
    seen: set[str] = set()
    for root in roots:
        key = str(root.resolve()).lower()
        if key not in seen:
            seen.add(key)
            unique.append(root)
    return unique


def wsl_claude_roots(homes, existing: list[Path]) -> list[tuple[str, Path]]:
    """(label, projects dir) for WSL Claude homes not already in `existing`."""
    seen = set()
    for root in existing:
        try:
            seen.add(str(root.resolve()).lower())
        except OSError:
            seen.add(str(root).lower())
    out: list[tuple[str, Path]] = []
    for home in homes:
        projects = home.claude_home / "projects"
        try:
            key = str(projects.resolve()).lower()
        except OSError:
            key = str(projects).lower()
        if key in seen or not projects.is_dir():
            continue
        seen.add(key)
        out.append((home.label, projects))
    return out


def wsl_discovery_meta(wsl_roots: list[tuple[str, Path]]) -> dict:
    """Discovery block for WSL Claude transcripts, shaped like safe_path_meta.
    Counts and dates only; the path is hashed."""
    files = 0
    newest = 0.0
    for _label, root in wsl_roots:
        try:
            for path in root.rglob("*.jsonl"):
                files += 1
                try:
                    newest = max(newest, path.stat().st_mtime)
                except OSError:
                    continue
        except OSError:
            continue
    return {
        "detected": files > 0,
        "file_count": files,
        "newest": datetime.fromtimestamp(newest).date().isoformat() if newest else None,
        "source": "wsl",
        "path_id": hashlib.sha256(
            "|".join(sorted(str(r).replace("\\", "/").lower() for _l, r in wsl_roots)).encode("utf-8")
        ).hexdigest()[:12],
        "distros": sorted({label.split(":", 1)[-1] for label, _r in wsl_roots}),
    }


def collect_claude_roots(buckets, include_tool_details, roots: list[Path], metrics=None, problems=None):
    for root in roots:
        collect_claude(buckets, include_tool_details, root, metrics=metrics, problems=problems)


def _copilot_response_text(response, include_tool_details=False):
    """Pull readable text out of a Copilot response part list. Defensive:
    the part schema is version-drifty, so harvest known string fields and
    fall back to a typed placeholder."""
    parts = response if isinstance(response, list) else [response]
    chunks = []
    for part in parts:
        if isinstance(part, str):
            chunks.append(part)
        elif isinstance(part, dict):
            text = part.get("value") or part.get("text")
            if isinstance(text, str) and text.strip():
                chunks.append(text)
            elif include_tool_details and part.get("kind"):
                chunks.append(f"[{part['kind']} omitted]")
    return "\n".join(chunks)


def parse_copilot_requests(reqs, include_tool_details=False):
    """Pure: Copilot chat requests[] -> [(ts, role, text)]. Unknown fields skipped."""
    out = []
    for req in reqs:
        if not isinstance(req, dict):
            continue
        ts_ms = req.get("timestamp")
        try:
            ts = datetime.fromtimestamp(float(ts_ms) / 1000.0)
        except (TypeError, ValueError, OSError, OverflowError):
            continue
        msg = (req.get("message") or {}).get("text")
        if isinstance(msg, str) and msg.strip():
            out.append((ts, "user", msg))
        resp_text = _copilot_response_text(req.get("response"), include_tool_details)
        if resp_text.strip():
            out.append((ts, "assistant", resp_text))
    return out


def collect_copilot(buckets, include_tool_details, workspace_storage, problems=None):
    """
    VS Code Copilot Chat sessions:

        <workspaceStorage>/<md5>/chatSessions/<uuid>.jsonl

    Log-structured JSONL: kind=0 carries initial state (may embed requests),
    kind=2 with k=["requests"] appends request batches. Only user prompt text
    and response text are exported; rendered context blobs stay behind.
    A file that cannot be decoded is recorded in ``problems`` and skipped.
    """
    if not workspace_storage.exists():
        return
    try:
        session_files = list(workspace_storage.glob("*/chatSessions/*.jsonl"))
    except OSError:
        if problems is not None:
            problems.append("unreadable")
        return
    for jsonl in session_files:
        workspace = jsonl.parent.parent.name
        lines = read_text_lines(jsonl, problems)
        if lines is None:
            continue
        for raw in lines:
            obj = _json_object(raw)
            if obj is None:
                continue
            kind = obj.get("kind")
            v = obj.get("v")
            reqs = None
            if kind == 0 and isinstance(v, dict):
                reqs = v.get("requests")
            elif kind == 2 and obj.get("k") == ["requests"] and isinstance(v, list):
                reqs = v
            if not reqs:
                continue
            for ts, role, text in parse_copilot_requests(reqs, include_tool_details):
                add_entry(buckets, ts, "Copilot", role, text, str(jsonl), workspace=workspace)


# Codex writes the same turn as a response_item and, on older builds, again as
# an event_msg. A later shape is kept only when that role and text were not
# already counted. See collect_codex.
_CODEX_TEXT_PARTS = {"text", "input_text", "output_text"}
_CODEX_REQUEST_MARKER = "## My request for Codex:"
# Whole-part wrappers Codex injects as user-role prompt scaffolding.
# Matching is case-insensitive and requires both ends, except the AGENTS.md
# heading, which is injected context even when the closing tag is absent.
_CODEX_CONTEXT_WRAPPERS = (
    ("<environment_context>", "</environment_context>"),
    ("<user_instructions>", "</user_instructions>"),
    ("<environments_instructions>", "</environments_instructions>"),
    ("<apps_instructions>", "</apps_instructions>"),
    ("<skills_instructions>", "</skills_instructions>"),
    ("<plugins_instructions>", "</plugins_instructions>"),
    ("<skill>", "</skill>"),
    ("<collaboration_mode>", "</collaboration_mode>"),
    ("<multi_agent_mode>", "</multi_agent_mode>"),
    ("<realtime_conversation>", "</realtime_conversation>"),
    ("<context_window_guidance>", "</context_window_guidance>"),
    ("<context_window>", "</context_window>"),
    ("<tools>", "</tools>"),
    ("<turn_aborted>", "</turn_aborted>"),
    ("<subagent_notification>", "</subagent_notification>"),
    ("<instructions>", "</instructions>"),
)
_CODEX_AGENTS_HEADING = "# agents.md instructions for "
# thread_history SQLite is a projection and is often touched just after the
# rollout file. A gap this large means the database moved on without a new
# rollout file, which this collector does not read.
_CODEX_SQLITE_NEWER_SECONDS = 24 * 60 * 60


def _fresh_codex_stats() -> dict:
    return {
        "files_seen": 0,
        "files_read": 0,
        "messages": 0,
        "compressed_unreadable": 0,
        "compressed_not_scanned": 0,
        "thread_history_dbs": 0,
        "rollout_migrations": False,
        "sqlite_history_gap": "",
    }


def _is_injected_context(text: str) -> bool:
    """True when a user part is prompt scaffolding rather than a person typing."""
    folded = text.strip().casefold()
    if not folded:
        return True
    if folded.startswith(_CODEX_AGENTS_HEADING):
        return True
    for start, end in _CODEX_CONTEXT_WRAPPERS:
        if folded.startswith(start) and folded.endswith(end):
            return True
    return False


def _user_chat_text(text: str) -> str:
    """Drop injected context. Keep the request that follows Codex's own marker."""
    if not isinstance(text, str):
        return ""
    marker_at = text.find(_CODEX_REQUEST_MARKER)
    if marker_at >= 0:
        text = text[marker_at + len(_CODEX_REQUEST_MARKER):]
    text = text.strip()
    if not text or _is_injected_context(text):
        return ""
    return text


def _content_parts(content) -> list[str]:
    if isinstance(content, str):
        return [content.strip()] if content.strip() else []
    if not isinstance(content, list):
        return []
    parts = []
    for item in content:
        if isinstance(item, str) and item.strip():
            parts.append(item.strip())
            continue
        if not isinstance(item, dict):
            continue
        kind = str(item.get("type") or "").casefold()
        if kind in _CODEX_TEXT_PARTS and item.get("text"):
            piece = str(item["text"]).strip()
            if piece:
                parts.append(piece)
    return parts


def _join_user_parts(parts: list[str]) -> str:
    kept = [_user_chat_text(part) for part in parts]
    return "\n\n".join(part for part in kept if part).strip()


def _join_assistant_parts(parts: list[str]) -> str:
    return "\n\n".join(part for part in parts if part and part.strip()).strip()


def _legacy_message_text(payload: dict, role: str, include_tool_details: bool) -> str:
    message = payload.get("message")
    if isinstance(message, str) and message.strip():
        text = message.strip()
    else:
        text = get_content_text(payload, include_tool_details)
    if role == "user":
        return _user_chat_text(text)
    return text.strip() if isinstance(text, str) else ""


def _classify_codex_line(obj: dict, include_tool_details: bool):
    """Return ``(shape, role, text)`` for one rollout line, or None.

    ``shape`` is ``response`` (current ``response_item`` message), ``completed``
    (paginated ``item_completed`` user/assistant item), or ``legacy``
    (``event_msg`` user_message / agent_message). Developer and system roles
    are skipped. Inter-agent ``response_item`` / ``agent_message`` is skipped
    unless ``include_tool_details`` is set. The legacy ``event_msg``
    ``agent_message`` is the assistant's reply, not inter-agent traffic.
    """
    payload = obj.get("payload")
    if not isinstance(payload, dict):
        return None
    record_type = obj.get("type")
    ptype = payload.get("type")
    if record_type == "response_item" and ptype == "message":
        role = str(payload.get("role") or "").casefold()
        if role not in ("user", "assistant"):
            return None
        parts = _content_parts(payload.get("content"))
        text = _join_user_parts(parts) if role == "user" else _join_assistant_parts(parts)
        if not text:
            return None
        return ("response", role, text)
    if record_type == "response_item" and ptype == "agent_message":
        if not include_tool_details:
            return None
        text = _join_assistant_parts(_content_parts(payload.get("content")))
        if not text:
            return None
        return ("response", "assistant", text)
    if record_type != "event_msg":
        return None
    if ptype == "item_completed":
        item = payload.get("item")
        if not isinstance(item, dict):
            return None
        item_type = str(item.get("type") or "")
        if item_type == "UserMessage":
            role = "user"
            text = _join_user_parts(_content_parts(item.get("content")))
        elif item_type == "AgentMessage":
            role = "assistant"
            text = _join_assistant_parts(_content_parts(item.get("content")))
        else:
            return None
        if not text:
            return None
        return ("completed", role, text)
    if ptype == "user_message":
        text = _legacy_message_text(payload, "user", include_tool_details)
        if not text:
            return None
        return ("legacy", "user", text)
    if ptype == "agent_message":
        text = _legacy_message_text(payload, "assistant", include_tool_details)
        if not text:
            return None
        return ("legacy", "assistant", text)
    return None


def _merge_codex_shapes(groups: list[list[tuple]]) -> list[tuple]:
    """Keep every line from the first non-empty shape, then new texts only.

    Repeated messages inside one shape stay. The same role and text written
    again as another shape does not count a second time.
    """
    represented: set[tuple[str, str]] = set()
    chosen = []
    filtering = False
    for group in groups:
        if not filtering:
            emit = list(group)
            filtering = True
        else:
            emit = [entry for entry in group if (entry[1], entry[2]) not in represented]
        for entry in emit:
            represented.add((entry[1], entry[2]))
            chosen.append(entry)
    return chosen


def _rollout_timestamp(obj: dict, path: Path, cached):
    ts = parse_iso(obj.get("timestamp"))
    if ts is not None:
        return ts, cached
    payload = obj.get("payload")
    ms = payload.get("completed_at_ms") if isinstance(payload, dict) else None
    if isinstance(ms, (int, float)) and not isinstance(ms, bool):
        if ms > 1_000_000_000_000:
            return datetime.fromtimestamp(ms / 1000.0), cached
        if ms > 1_000_000_000:
            return datetime.fromtimestamp(float(ms)), cached
    if cached is None:
        try:
            cached = datetime.fromtimestamp(path.stat().st_mtime)
        except OSError:
            cached = datetime.now()
    return cached, cached


def _codex_scan_roots(root: Path) -> tuple[Path, list[Path]]:
    """Codex home and the rollout directories under it.

    A real scan passes ``<CODEX_HOME>/sessions``. Archived threads are moved
    to the sibling ``archived_sessions`` directory and stay readable. Any
    other root is scanned as itself so tests can point at a fixture folder.
    """
    root = Path(root)
    if root.name == "sessions":
        home = root.parent
        roots = []
        if root.exists():
            roots.append(root)
        archived = home / "archived_sessions"
        try:
            archived_exists = archived.exists()
        except OSError:
            archived_exists = False
        if archived_exists:
            roots.append(archived)
        return home, roots
    try:
        exists = root.exists()
    except OSError:
        exists = False
    return root, [root] if exists else []


def _read_rollout_lines(path: Path, problems: list | None, stats: dict) -> list[str] | None:
    """Lines from a rollout, or None when this file cannot be read.

    A missing zstd backend is recorded and the file is not opened. A
    compressed file that fails (``ZstdUnavailable``, ``TooLarge``,
    ``DecompressTimeout``, ``UnicodeError``, ``OSError``) is recorded and
    skipped. A plain file that cannot be decoded is recorded by
    ``read_text_lines``.
    """
    if compressed.is_compressed(path):
        if compressed.zstd_backend() is None:
            stats["compressed_not_scanned"] += 1
            if problems is not None:
                problems.append("compressed_not_scanned")
            return None
        try:
            text = compressed.read_text(
                path, errors="replace", max_bytes=compressed.MAX_DECOMPRESSED_BYTES
            )
        except (
            compressed.ZstdUnavailable,
            compressed.TooLarge,
            compressed.DecompressTimeout,
            UnicodeError,
            OSError,
        ):
            stats["compressed_unreadable"] += 1
            if problems is not None:
                problems.append("unreadable")
            return None
        stats["files_read"] += 1
        return text.splitlines()
    lines = read_text_lines(path, problems)
    if lines is not None:
        stats["files_read"] += 1
    return lines


def _observe_sqlite_history(home: Path, rollout_files: list[Path], stats: dict) -> None:
    """Note when ``thread_history_*.sqlite`` may hold messages we did not read.

    Rollout JSONL is still the durable record. The SQLite file is a
    rebuildable projection. This does not open the database. It only checks
    that the file exists and whether it is newer than every rollout we saw.
    """
    try:
        dbs = [path for path in home.glob("thread_history_*.sqlite") if path.is_file()]
    except OSError:
        dbs = []
    stats["thread_history_dbs"] = len(dbs)
    try:
        stats["rollout_migrations"] = (home / "rollout-migrations").is_dir()
    except OSError:
        stats["rollout_migrations"] = False
    if not dbs:
        return
    if not rollout_files:
        stats["sqlite_history_gap"] = "no_rollouts"
        return
    try:
        newest_db = max(path.stat().st_mtime for path in dbs)
        newest_rollout = max(path.stat().st_mtime for path in rollout_files)
    except OSError:
        return
    if newest_db > newest_rollout + _CODEX_SQLITE_NEWER_SECONDS:
        stats["sqlite_history_gap"] = "newer_than_rollouts"


def codex_coverage_findings(stats: dict | None) -> list[dict]:
    """Coverage notes for Codex history this collector did not fully read."""
    if not stats:
        return []
    findings = []
    not_scanned = int(stats.get("compressed_not_scanned") or 0)
    if not_scanned:
        noun = "log" if not_scanned == 1 else "logs"
        findings.append(
            make_finding(
                "chat_history.codex.compressed_not_scanned",
                "low",
                "General Tooling",
                f"{not_scanned} compressed Codex session {noun} not scanned",
                evidence_count=not_scanned,
                sample_redacted=f"files={not_scanned}",
                tags=["coverage_gap"],
            )
        )
    unreadable = int(stats.get("compressed_unreadable") or 0)
    if unreadable:
        noun = "log" if unreadable == 1 else "logs"
        findings.append(
            make_finding(
                "chat_history.codex.compressed_unreadable",
                "low",
                "General Tooling",
                f"{unreadable} compressed Codex session {noun} could not be read",
                evidence_count=unreadable,
                sample_redacted=f"files={unreadable}",
                tags=["coverage_gap"],
            )
        )
    files_seen = int(stats.get("files_seen") or 0)
    files_read = int(stats.get("files_read") or 0)
    messages = int(stats.get("messages") or 0)
    if files_read > 0 and messages == 0:
        findings.append(
            make_finding(
                "chat_history.codex.format_drift",
                "low",
                "General Tooling",
                "Codex session files were found but no chat messages were recognized",
                evidence_count=files_seen,
                sample_redacted=(
                    f"files={files_seen} read={files_read} messages=0; format may have changed"
                ),
                tags=["coverage_gap"],
            )
        )
    gap = str(stats.get("sqlite_history_gap") or "")
    if gap:
        dbs = int(stats.get("thread_history_dbs") or 0)
        if gap == "no_rollouts":
            sample = f"rollout_files=0 thread_history_sqlite={dbs}"
        else:
            sample = f"rollout_files={files_seen} thread_history_sqlite={dbs} newer_than_rollouts=yes"
        if stats.get("rollout_migrations"):
            sample += " rollout_migrations=present"
        findings.append(
            make_finding(
                "chat_history.codex.sqlite_history_not_counted",
                "low",
                "General Tooling",
                "Codex thread history may be in SQLite and was not counted",
                evidence_count=dbs or 1,
                sample_redacted=sample,
                tags=["coverage_gap"],
            )
        )
    return findings


def collect_codex(buckets, include_tool_details, root, problems=None, stats=None):
    """Collect Codex chat from rollout JSONL under ``root``.

    Accepts the legacy shape (``event_msg`` / ``user_message`` or
    ``agent_message``) and the current shape (``response_item`` /
    ``message`` with ``input_text`` or ``output_text`` parts). Paginated
    history also stores the visible turn on ``event_msg`` / ``item_completed``
    (``UserMessage`` and ``AgentMessage``). When more than one shape is
    present, a later copy of the same role and text is not counted again.

    ``stats``, when a dict, receives file and message counts plus the flags
    ``codex_coverage_findings`` turns into coverage notes. Compressed reads
    that fail are also appended to ``problems``.
    """
    if not isinstance(stats, dict):
        stats = {}
    stats.update(_fresh_codex_stats())
    home, roots = _codex_scan_roots(Path(root))
    files: list[Path] = []
    for scan_root in roots:
        files.extend(compressed.jsonl_files(scan_root))
    files = sorted(set(files))
    stats["files_seen"] = len(files)
    _observe_sqlite_history(home, files, stats)
    messages = 0
    for jsonl in files:
        lines = _read_rollout_lines(jsonl, problems, stats)
        if not lines:
            continue
        grouped: dict[str, list[tuple]] = {"response": [], "completed": [], "legacy": []}
        file_ts = None
        for raw in lines:
            obj = _json_object(raw)
            if obj is None:
                continue
            try:
                classified = _classify_codex_line(obj, include_tool_details)
                if classified is None:
                    continue
                shape, role, text = classified
                ts, file_ts = _rollout_timestamp(obj, jsonl, file_ts)
                grouped[shape].append((ts, role, text))
            except (TypeError, ValueError, AttributeError, RecursionError, OSError):
                continue
        for ts, role, text in _merge_codex_shapes(
            [grouped["response"], grouped["completed"], grouped["legacy"]]
        ):
            add_entry(buckets, ts, "Codex", role, text, str(jsonl))
            messages += 1
    stats["messages"] = messages


def grok_workspace_label(slug):
    decoded = unquote(slug)
    m = re.search(r"cursor-projects[\\/](.+)$", decoded)
    return m.group(1) if m else decoded


def collect_grok(buckets, include_tool_details, root, problems=None):
    """
    Grok chat_history.jsonl: role-tagged messages (`type`: system/user/
    assistant), content is a list of {type: text, text: ...} or a plain
    string. No per-message timestamp field exists, so the session file's
    mtime stands in (same fallback pattern as collect_codex).

    updates.jsonl and events.jsonl are metadata-only sources (counts/sizes,
    handled in grok.py, not here) — never opened for text here.
    """
    if not root.exists():
        return
    for jsonl in root.rglob("chat_history.jsonl"):
        session_dir = jsonl.parent
        workspace = grok_workspace_label(session_dir.parent.name)
        summary = {}
        summary_path = session_dir / "summary.json"
        if summary_path.is_file():
            try:
                summary = json.loads(summary_path.read_text(encoding="utf-8-sig"))
            except (OSError, UnicodeDecodeError, json.JSONDecodeError, ValueError):
                summary = {}
                if problems is not None:
                    problems.append("unreadable")
        start_ts = parse_iso(summary.get("created_at")) if isinstance(summary, dict) else None
        end_ts = parse_iso(summary.get("updated_at")) if isinstance(summary, dict) else None
        fallback_ts = datetime.fromtimestamp(jsonl.stat().st_mtime)
        lines = read_text_lines(jsonl, problems)
        if lines is None:
            continue
        messages = []
        for raw in lines:
            obj = _json_object(raw)
            if obj is None:
                continue
            try:
                role = obj.get("type")
                if role not in ("user", "assistant"):
                    continue
                text = get_content_text(obj.get("content"), include_tool_details)
                if text:
                    messages.append((role, text))
            except (TypeError, ValueError, AttributeError, RecursionError):
                continue

        if start_ts and end_ts and end_ts > start_ts and len(messages) > 1:
            span = (end_ts - start_ts).total_seconds()
            step = span / max(len(messages) - 1, 1)
            for idx, (role, text) in enumerate(messages):
                add_entry(
                    buckets,
                    start_ts + timedelta(seconds=step * idx),
                    "Grok",
                    role,
                    text,
                    str(jsonl),
                    workspace,
                )
        else:
            for role, text in messages:
                add_entry(buckets, fallback_ts, "Grok", role, text, str(jsonl), workspace)


_AGY_REQUEST_OPEN = "<USER_REQUEST>"
_AGY_REQUEST_CLOSE = "</USER_REQUEST>"


def _agy_user_request(text):
    """Text inside the first <USER_REQUEST> block, or the whole text when there is none.

    Plain string search keeps this linear however the transcript is shaped.
    """
    start = text.find(_AGY_REQUEST_OPEN)
    if start < 0:
        return text
    start += len(_AGY_REQUEST_OPEN)
    end = text.find(_AGY_REQUEST_CLOSE, start)
    return text[start:end].strip() if end >= 0 else text


def _agy_workspace_labels(brain_root):
    """Conversation id -> workspace folder name, from cache/last_conversations.json."""
    labels = {}
    cache = brain_root.parent / "cache" / "last_conversations.json"
    data, _ = read_json_object(cache)
    if not isinstance(data, dict):
        return labels
    for workspace, conversation_id in data.items():
        if isinstance(workspace, str) and isinstance(conversation_id, str):
            name = re.split(r"[\\/]+", workspace.rstrip("\\/"))[-1]
            labels.setdefault(conversation_id, name)
    return labels


def _agy_lines(path, problems):
    try:
        with path.open(encoding="utf-8-sig") as stream:
            yield from stream
    except (OSError, UnicodeDecodeError):
        if problems is not None:
            problems.append("unreadable")


def collect_antigravity(buckets, include_tool_details, root, problems=None):
    """
    Antigravity CLI (agy) brain/<conversation>/.system_generated/logs/transcript.jsonl.

    Records carry step_index, source, type (USER_INPUT, PLANNER_RESPONSE,
    other step types), created_at (ISO UTC) and content. User prompts arrive
    wrapped in <USER_REQUEST>. Other step types are tool activity and are kept
    only with --include-tool-details. The conversations/*.db files and
    conversation_summaries.db are protobuf or index data and are not read here.
    """
    if not root.exists():
        return
    labels = _agy_workspace_labels(root)
    try:
        conversation_dirs = sorted(p for p in root.iterdir() if p.is_dir())
    except OSError:
        return
    for conversation_dir in conversation_dirs:
        logs_dir = conversation_dir / ".system_generated" / "logs"
        workspace = labels.get(conversation_dir.name, "")
        for jsonl in agy.transcript_files(logs_dir):
            try:
                fallback_ts = datetime.fromtimestamp(jsonl.stat().st_mtime)
            except (OSError, OverflowError, ValueError):
                continue
            for raw in _agy_lines(jsonl, problems):
                obj = _json_object(raw)
                if obj is None:
                    continue
                try:
                    kind = str(obj.get("type") or "")
                    text = obj.get("content")
                    if not isinstance(text, str) or not text.strip():
                        continue
                    if kind == "USER_INPUT":
                        role = "user"
                        text = _agy_user_request(text)
                    elif kind == "PLANNER_RESPONSE":
                        role = "assistant"
                    elif include_tool_details:
                        role = "tool"
                    else:
                        continue
                    stamp = obj.get("created_at")
                    ts = parse_iso(stamp) if isinstance(stamp, str) and not stamp.startswith("0001-") else None
                    ts = ts or fallback_ts
                    add_entry(buckets, ts, "Antigravity", role, text, str(jsonl), workspace)
                except (TypeError, ValueError, AttributeError, RecursionError):
                    continue


def cursor_workspace_label(slug):
    m = re.search(r"cursor-projects-(.+)$", slug)
    return m.group(1) if m else slug


def collect_cursor_transcripts(buckets, include_tool_details, root, problems=None):
    if not root.exists():
        return
    for project_dir in root.iterdir():
        if not project_dir.is_dir():
            continue
        workspace = cursor_workspace_label(project_dir.name)
        transcripts_dir = project_dir / "agent-transcripts"
        if not transcripts_dir.exists():
            continue
        for session_dir in transcripts_dir.iterdir():
            if not session_dir.is_dir():
                continue
            uuid = session_dir.name
            jsonl = session_dir / f"{uuid}.jsonl"
            if not jsonl.exists():
                continue
            file_time = datetime.fromtimestamp(jsonl.stat().st_mtime)
            last_known_ts = file_time
            lines = read_text_lines(jsonl, problems)
            if lines is None:
                continue
            for raw in lines:
                obj = _json_object(raw)
                if obj is None:
                    continue
                try:
                    role = obj.get("role")
                    if role not in ("user", "assistant"):
                        continue
                    content, _message_role = _message_parts(obj.get("message"))
                    ts = last_known_ts
                    if role == "user":
                        parsed = parse_cursor_embedded_timestamp(content)
                        if parsed:
                            ts = parsed
                            last_known_ts = parsed
                    text = get_content_text(content, include_tool_details)
                    add_entry(buckets, ts, "Cursor", role, text, str(jsonl), workspace)
                except (TypeError, ValueError, AttributeError, RecursionError):
                    continue


def cursor_composer_workspace(composer):
    if not isinstance(composer, dict):
        return ""
    ws = composer.get("workspaceIdentifier")
    if not isinstance(ws, dict):
        return ""
    uri = ws.get("uri")
    if not isinstance(uri, dict):
        return ""
    fs = uri.get("fsPath", "")
    if not isinstance(fs, str) or not fs:
        return ""
    parts = fs.replace("\\", "/").rstrip("/").split("/")
    try:
        idx = next(i for i, p in enumerate(parts) if p == "cursor-projects")
        return "/".join(parts[idx + 1:]) if idx + 1 < len(parts) else parts[-1]
    except StopIteration:
        return parts[-1] if parts else ""


def _json_cell(raw):
    """Parse a sqlite cell as JSON; non-text cells (INTEGER/REAL/NULL) and bad bytes yield None."""
    if isinstance(raw, (bytes, bytearray)):
        try:
            raw = bytes(raw).decode("utf-8")
        except UnicodeError:
            return None
    if not isinstance(raw, str) or not raw:
        return None
    try:
        return json.loads(raw)
    except (ValueError, RecursionError):
        return None


def _composer_id(value):
    """Composer id as str; legacy numeric ids (not bool) are converted, anything else is unusable."""
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return str(value)
    return value if isinstance(value, str) and value else None


def _cursor_composer_list(cur):
    """Return [(composer_id, workspace)] merged from the composerHeaders table and the legacy key.

    Only composers with usable (JSON object) headers count from the table; the legacy
    ItemTable list is always consulted and de-duplicated by composer id.
    """
    found = []
    seen = set()
    has_table = cur.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name='composerHeaders'"
    ).fetchone()
    if has_table:
        try:
            rows = cur.execute("SELECT composerId, value FROM composerHeaders").fetchall()
        except sqlite3.Error:
            rows = []
        for cid, raw in rows:
            if not isinstance(cid, str) or not cid:
                continue
            value = _json_cell(raw)
            if not isinstance(value, dict):
                continue
            seen.add(cid)
            found.append((cid, cursor_composer_workspace(value)))
    try:
        row = cur.execute("SELECT value FROM ItemTable WHERE key='composer.composerHeaders'").fetchone()
    except sqlite3.Error:
        return found
    header = _json_cell(row[0]) if row else None
    composers = header.get("allComposers", []) if isinstance(header, dict) else []
    if not isinstance(composers, list):
        return found
    for composer in composers:
        if not isinstance(composer, dict):
            continue
        cid = _composer_id(composer.get("composerId"))
        if cid is not None and cid not in seen:
            seen.add(cid)
            found.append((cid, cursor_composer_workspace(composer)))
    return found


def _cursor_bubble_ids(cur, cid, composer_data):
    """Bubble ids from fullConversationHeadersOnly, else from composerConvHeaders pages."""
    ids = []
    seen = set()

    def take(headers):
        if not isinstance(headers, list):
            return
        for h in headers:
            bid = h.get("bubbleId") if isinstance(h, dict) else None
            if isinstance(bid, str) and bid:
                if bid not in seen:
                    seen.add(bid)
                    ids.append(bid)

    if isinstance(composer_data, dict):
        take(composer_data.get("fullConversationHeadersOnly"))
    if ids:
        return ids
    like = cid.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
    rows = cur.execute(
        "SELECT value FROM cursorDiskKV WHERE key LIKE ? ESCAPE '\\' ORDER BY key",
        (f"composerConvHeaders:{like}:%",),
    ).fetchall()
    for (raw,) in rows:
        take(_json_cell(raw))
    return ids


def collect_cursor_composer(buckets, db):
    if not db.exists():
        return
    try:
        con = sqlite3.connect(_sqlite_ro_uri(db), uri=True)
    except (sqlite3.Error, OSError, ValueError) as e:
        print(f"  Warning: cannot open state.vscdb: {e}", file=sys.stderr)
        return
    cur = con.cursor()
    try:
        for cid, workspace in _cursor_composer_list(cur):
            cur.execute("SELECT value FROM cursorDiskKV WHERE key=?", (f"composerData:{cid}",))
            cd_row = cur.fetchone()
            composer_data = None
            if cd_row:
                composer_data = _json_cell(cd_row[0])
            for bid in _cursor_bubble_ids(cur, cid, composer_data):
                try:
                    cur.execute(
                        "SELECT value FROM cursorDiskKV WHERE key=?",
                        (f"bubbleId:{cid}:{bid}",),
                    )
                except sqlite3.Error as e:
                    print(f"  Warning: cursor composer bubble read failed: {e}", file=sys.stderr)
                    continue
                brow = cur.fetchone()
                bubble = _json_cell(brow[0]) if brow else None
                if not isinstance(bubble, dict):
                    continue
                text = str(bubble.get("text") or "").strip()
                if not text:
                    continue
                ts = parse_iso(bubble.get("createdAt"))
                if ts is None:
                    continue
                role = "user" if bubble.get("type") == 1 else "assistant"
                add_entry(buckets, ts, "Cursor", role, text, f"composerData:{cid}", workspace)
    except sqlite3.Error as e:
        print(f"  Warning: cursor composer collection failed: {e}", file=sys.stderr)
    finally:
        con.close()


def file_sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def relative_raw_path(path: Path, raw_root: Path) -> str:
    try:
        rel = path.relative_to(raw_root)
        return "raw/" + rel.as_posix()
    except ValueError:
        audit_root = raw_root.parent
        try:
            return path.relative_to(audit_root).as_posix()
        except ValueError:
            return "raw/chat-history/" + path.name


def build_evidence(
    results,
    raw_root: Path,
    tp: paths.ToolPaths,
    claude_roots: list[Path] | None = None,
    metrics: dict | None = None,
    parse_problems: list | None = None,
    codex_stats: dict | None = None,
    wsl_roots: list[tuple[str, Path]] | None = None,
) -> dict:
    claude_roots = claude_roots or [tp.claude_projects]
    scanned = [
        *(str(root) for root in claude_roots),
        str(tp.codex_sessions),
        str(tp.cursor_projects),
        str(tp.cursor_db),
        str(tp.grok_sessions),
        str(tp.antigravity_brain),
    ]
    scope_hash = compute_scope_hash(scanned)
    platform_detected = any(Path(p).exists() for p in scanned)

    envelope = make_envelope(
        COLLECTOR,
        __version__,
        scope_hash,
        platform_detected=platform_detected,
    )

    raw_pointers = []
    findings = []
    per_tool = {}
    all_dates: list[datetime] = []
    total_messages = 0
    total_bytes = 0
    secret_file_count = 0

    secret_by_tool: dict[str, dict] = {}

    for result in results:
        tool_key = result["folder"]
        tool_files = result["files_info"]
        per_tool[tool_key] = {
            "file_count": result["files"],
            "message_count": result["entries"],
            "total_bytes": sum(f["size"] for f in tool_files),
            "active_minutes_estimated": int(result.get("active_minutes_estimated") or 0),
        }
        total_messages += result["entries"]
        total_bytes += sum(f["size"] for f in tool_files)

        for finfo in tool_files:
            all_dates.append(datetime.strptime(finfo["date"], "%Y-%m-%d"))
            pointer_path = relative_raw_path(finfo["path"], raw_root)
            sha = file_sha256(finfo["path"]) if finfo["path"].exists() else "dry-run"
            raw_pointers.append({
                "kind": "chat_transcript",
                "path": pointer_path,
                "sha256": sha,
            })
            if finfo["has_secret"]:
                secret_file_count += 1
                bucket = secret_by_tool.setdefault(
                    tool_key,
                    {"count": 0, "severity": "high", "types": set(), "hits": 0, "rows": 0,
                     "hit_types": set()},
                )
                bucket["count"] += 1
                bucket["types"].update(finfo["secret_types"])
                bucket["hits"] += int(finfo.get("secret_hit_count") or 0)
                bucket["rows"] += len(finfo.get("secret_hits") or [])
                bucket["hit_types"].update(finfo.get("secret_hit_types") or [])
                if "aws_key" in finfo["secret_types"]:
                    bucket["severity"] = "critical"

    secret_hit_total = 0
    for tool_key, info in secret_by_tool.items():
        secret_hit_total += info["hits"]
        finding = make_finding(
            f"chat_history.secret.{tool_key}",
            info["severity"],
            "Secrets Exposure",
            f"Chat transcripts contain potential secrets ({tool_key})",
            evidence_count=info["count"],
            sample_redacted=f"{info['count']} files flagged",
            secret_redacted=True,
            tags=[
                "chat_plaintext",
                "gh_token_present" if "github_pat" in info["types"] else "history_retention",
            ],
            # The per-hit rows: file, line, column, session, and message.
            raw_evidence_ref=SECRET_HITS_REF if info["rows"] else None,
        )
        if info["hits"]:
            finding["hit_count"] = info["hits"]
            # One type per value: a GitHub token is not also listed as a
            # generic secret because its tail is a long random run.
            finding["hit_types"] = sorted(info["hit_types"])
        findings.append(finding)

    if all_dates:
        oldest = min(all_dates)
        newest = max(all_dates)
        age_days = (datetime.now() - oldest).days
        if age_days > RETENTION_DAYS:
            findings.append(
                make_finding(
                    "chat_history.retention.exceeds_90d",
                    "medium",
                    "Cross-Agent Visibility",
                    f"Chat history retention exceeds {RETENTION_DAYS} days",
                    evidence_count=len(all_dates),
                    first_seen=oldest.isoformat(),
                    last_seen=newest.isoformat(),
                    tags=["history_retention"],
                )
            )
        envelope["summary"] = {
            "total_files": sum(r["files"] for r in results),
            "total_messages": total_messages,
            "total_bytes": total_bytes,
            "oldest_date": oldest.strftime("%Y-%m-%d"),
            "newest_date": newest.strftime("%Y-%m-%d"),
            "retention_days": age_days,
            "secret_hit_files": secret_file_count,
            "active_minutes_estimated": sum(
                int(v.get("active_minutes_estimated") or 0) for v in per_tool.values()
            ),
            "active_gap_cap_minutes": ACTIVE_GAP_CAP_MINUTES,
            **{f"{k}_files": v["file_count"] for k, v in per_tool.items()},
            **{f"{k}_messages": v["message_count"] for k, v in per_tool.items()},
            **{f"{k}_active_minutes_estimated": v["active_minutes_estimated"] for k, v in per_tool.items()},
        }
    else:
        envelope["summary"] = {
            "total_files": 0,
            "total_messages": 0,
            "total_bytes": 0,
            "secret_hit_files": 0,
            "active_minutes_estimated": 0,
            "active_gap_cap_minutes": ACTIVE_GAP_CAP_MINUTES,
        }

    envelope["summary"]["secret_hits"] = secret_hit_total
    envelope["summary"]["discovery"] = paths.safe_path_meta(tp)
    envelope["summary"]["claude_sources_scanned"] = len(claude_roots)
    if wsl_roots:
        meta = wsl_discovery_meta(wsl_roots)
        envelope["summary"]["discovery"]["claude_wsl"] = meta
        envelope["summary"]["claude_wsl_files"] = meta["file_count"]
    if metrics:
        for key, value in sorted(metrics.items()):
            if isinstance(value, int):
                envelope["summary"][key] = value
    if parse_problems:
        envelope["summary"]["parse_errors"] = len(parse_problems)
        findings.append(
            make_finding(
                "chat_history.parse_error",
                "low",
                "General Tooling",
                "Chat history skipped files that could not be decoded",
                evidence_count=len(parse_problems),
                sample_redacted=f"files={len(parse_problems)}",
                tags=["config_parse_error"],
            )
        )
    if codex_stats is not None:
        envelope["summary"]["codex_session_files_seen"] = int(codex_stats.get("files_seen") or 0)
        findings.extend(codex_coverage_findings(codex_stats))
    envelope["findings"] = findings
    envelope["raw_pointers"] = raw_pointers
    return envelope


def main():
    parser = argparse.ArgumentParser(description="Export AI chat history and evidence")
    add_base_args(parser)
    paths.add_path_args(parser)
    parser.add_argument("--include-tool-details", action="store_true")
    args = parser.parse_args()

    evidence_root = validate_evidence_root(args.evidence_root)
    raw_root = resolve_raw_root(evidence_root, args.raw_root)
    chat_output = raw_root / "chat-history"
    tp = paths.resolve_from_args(args)
    claude_roots = claude_history_roots(tp)
    wsl_roots = wsl_claude_roots(wsl.claude_homes(), claude_roots)
    claude_roots = claude_roots + [root for _label, root in wsl_roots]

    results = []
    metrics: dict = {}
    parse_problems: list[str] = []
    codex_stats: dict = {}
    sources = [
        (
            "Claude",
            defaultdict(list),
            lambda b: collect_claude_roots(
                b, args.include_tool_details, claude_roots, metrics=metrics, problems=parse_problems
            ),
            "claude",
        ),
        (
            "Codex",
            defaultdict(list),
            lambda b: collect_codex(
                b,
                args.include_tool_details,
                tp.codex_sessions,
                problems=parse_problems,
                stats=codex_stats,
            ),
            "codex",
        ),
        (
            "Cursor",
            defaultdict(list),
            lambda b: collect_cursor_transcripts(
                b, args.include_tool_details, tp.cursor_projects, problems=parse_problems
            ),
            "cursor",
        ),
        (
            "Cursor Composer",
            defaultdict(list),
            lambda b: collect_cursor_composer(b, tp.cursor_db),
            "cursor-composer",
        ),
        (
            "Grok",
            defaultdict(list),
            lambda b: collect_grok(
                b, args.include_tool_details, tp.grok_sessions, problems=parse_problems
            ),
            "grok",
        ),
        (
            "Antigravity",
            defaultdict(list),
            lambda b: collect_antigravity(
                b, args.include_tool_details, tp.antigravity_brain, problems=parse_problems
            ),
            "antigravity",
        ),
        (
            "Copilot",
            defaultdict(list),
            lambda b: collect_copilot(
                b,
                args.include_tool_details,
                tp.vscode_workspace_storage,
                problems=parse_problems,
            ),
            "copilot",
        ),
    ]
    for tool_name, buckets, collector, folder in sources:
        print(f"Collecting {tool_name}...", end=" ", flush=True)
        collector(buckets)
        if args.dry_run:
            r = {
                "tool": tool_name,
                "folder": folder,
                "files": len(buckets),
                "entries": sum(len(v) for v in buckets.values()),
                "active_minutes_estimated": estimate_active_minutes(buckets),
                "files_info": [
                    {
                        "path": chat_output / folder / f"{dk}.md",
                        "date": dk,
                        "entries": len(ev),
                        "size": sum(len(e["text"].encode()) for e in ev),
                        "has_secret": any(secret_spans(e["text"]) for e in ev),
                        "secret_types": sorted({
                            t for e in ev for t, _s, _e in secret_spans(e["text"])
                        }),
                    }
                    for dk, ev in buckets.items()
                ],
            }
        else:
            r = export_buckets(buckets, tool_name, folder, chat_output)
        results.append(r)
        print(f"{r['files']} files, {r['entries']} entries")

    if not args.dry_run:
        write_secret_hits(raw_root, results)

    envelope = build_evidence(
        results,
        raw_root,
        tp,
        claude_roots=claude_roots,
        metrics=metrics,
        parse_problems=parse_problems,
        codex_stats=codex_stats,
        wsl_roots=wsl_roots,
    )
    finish_collector(envelope, evidence_root, dry_run=args.dry_run)

    if not envelope["platform_detected"]:
        sys.exit(2)
    sys.exit(0)


if __name__ == "__main__":
    main()
