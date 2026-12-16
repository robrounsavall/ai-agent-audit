"""
Antigravity CLI (agy) permission, MCP and conversation collector.

Usage:
    python antigravity.py --evidence-root ./audit-run [--repo-roots ...] [--dry-run]

Reads ~/.gemini/antigravity-cli/settings.json for durable posture
(toolPermission, agentMode, allowNonWorkspaceAccess, enableTerminalSandbox,
artifactReviewPolicy, permissions allow/ask/deny rules), the shared
~/.gemini/config/mcp_config.json plus plugin MCP and hooks files, and
conversation metadata (conversation_summaries.db, brain/ folders, history.jsonl,
logs) as counts, sizes and times only.

Never copies conversation text, titles, previews or prompts into evidence.
Never opens installation_id, credential files or the OS keyring. The signed-in
Antigravity credential file is only checked for existence.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import sqlite3
import sys
import tempfile
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import unquote

import paths
from agy import (
    local_path,
    mcp_server,
    plugin_enabled,
    plugin_manifest,
    registered_plugins,
    subdirs,
    workspace_dirs,
)
from common import (
    APPDATA,
    add_base_args,
    clip_sanitized,
    compute_scope_hash,
    config_has_remote_url,
    default_repo_roots,
    finish_collector,
    make_envelope,
    make_finding,
    make_rule,
    mask_secrets,
    redaction_disabled,
    read_json_object,
    rule_risk,
    secret_types_in,
    sha256_short,
    url_host,
    validate_evidence_root,
)

__version__ = "1.0.0"

COLLECTOR = "antigravity"

# Conversation count above which we note it as a (low-severity) finding.
SESSION_HIGH_VOLUME_THRESHOLD = 100

RULE_RE = re.compile(r"^\s*([a-z_]+)\((.*)\)\s*$", re.S)
CURL_WGET_RE = re.compile(r"^(curl|wget)(\s|$)", re.I)
BROAD_COMMAND = re.compile(r"regex:\^?\.[*+]\$?")

# Action -> (rule_type, severity of a wildcard allow). Data actions are medium
# and anything that runs code or writes is high.
ACTION_TABLE = {
    "command": ("bash", "high"),
    "unsandboxed": ("bash", "high"),
    "write_file": ("edit", "high"),
    "mcp": ("other", "high"),  # mcp_tool rows identify registered servers.
    "execute_url": ("web_fetch", "high"),
    "read_file": ("edit", "medium"),
    "read_url": ("web_fetch", "medium"),
    "download_url": ("web_fetch", "medium"),
}

PERMISSION_DECISIONS = ("deny", "ask", "allow")


def _is_broad(action: str, target: str) -> bool:
    return target == "*" or (action in ("command", "unsandboxed") and bool(BROAD_COMMAND.fullmatch(target)))


def _covers(action: str, pattern: str, target: str) -> bool:
    if pattern == target or _is_broad(action, pattern):
        return True
    if action == "mcp":
        return pattern.endswith("/*") and target.startswith(pattern[:-1])
    if action in ("read_file", "write_file"):
        def normalize(path: str) -> str:
            return re.sub("^[a-z]:", "", path.lower().replace("\\", "/")).rstrip("/")
        return (normalize(target) + "/").startswith(normalize(pattern) + "/")
    if action.endswith("_url"):
        domain, host = url_host(pattern), url_host(target)
        return bool(domain and host and (host == domain or host.endswith("." + domain)))
    # Recognize simple Windows full-line patterns without running untrusted regexes.
    if action in ("command", "unsandboxed") and not target.startswith("regex:"):
        match = re.fullmatch(r"regex:\^?([\w .-]+?)( \.\*|\( \.\*\)\?)?\$?", pattern)
        if match and "." not in match[1]:
            return ((match[2] != " .*" and target == match[1])
                    or bool(match[2] and target.startswith(match[1] + " ")))
    return False


def _parse_permission_rule(raw: str) -> tuple[str, str] | None:
    """Split ``action(target)``. Unknown shapes return None."""
    match = RULE_RE.match(raw)
    if not match:
        return None
    action, target = match.group(1), match.group(2).strip()
    if action == "mcp" and target != "*" and not re.fullmatch(r"[^/\s]+/[^/\s]+", target):
        return None
    if action in ("command", "unsandboxed") and target == "regex:":
        return None
    return action, target


def _permission_findings(action: str, target: str, raw: str) -> list[dict]:
    """Findings for one allow rule. Deny and ask rules never reach this."""
    findings: list[dict] = []
    if action not in ACTION_TABLE:
        return findings
    _rule_type, wildcard_severity = ACTION_TABLE[action]
    if _is_broad(action, target):
        findings.append(
            make_finding(
                f"antigravity.permission.wildcard_{action}",
                wildcard_severity,
                "Shell Execution" if action in ("command", "unsandboxed") else "Data Access",
                f"Antigravity has a broad {action} allow rule, subject to ask and deny rules",
                sample_redacted=clip_sanitized(raw, 120),
                tags=["wildcard"],
            )
        )
        return findings
    if action == "command":
        body = target.removeprefix("regex:").lstrip("^")
        if target.startswith("regex:") and CURL_WGET_RE.match(body) and (".*" in body or ".+" in body):
            findings.append(
                make_finding(
                    "antigravity.permission.command_curl_wide",
                    "high",
                    "Network Egress",
                    "Antigravity allow rule grants wide curl/wget use",
                    sample_redacted=clip_sanitized(raw, 120),
                    tags=["egress"],
                )
            )
    if action == "unsandboxed":
        findings.append(
            make_finding(
                "antigravity.permission.unsandboxed_allow",
                "medium",
                "Shell Execution",
                "Antigravity allow rule lets a command run outside the sandbox",
                sample_redacted=clip_sanitized(raw, 120),
                tags=["sandbox"],
            )
        )
    return findings


def _rule_risk_for(action: str, target: str, decision: str) -> str:
    if decision != "allow":
        return "low"
    if _is_broad(action, target) and action in ACTION_TABLE:
        return ACTION_TABLE[action][1]
    if action == "command":
        return rule_risk(target)
    if action in ("mcp", "unsandboxed"):
        return "medium"
    return "low"


def _mcp_config_findings(server_name: str, config: dict) -> list[dict]:
    """Remote endpoint and secret findings for one MCP server. Never embeds secrets."""
    findings: list[dict] = []
    if config_has_remote_url({k: config.get(k) for k in ("command", "args", "url", "serverUrl")}):
        findings.append(
            make_finding(
                "antigravity.mcp.external_server",
                "high",
                "MCP Tooling",
                f"Antigravity MCP server {server_name} may point outside localhost",
                sample_redacted=f"mcpServers.{server_name}",
                tags=["mcp_external"],
            )
        )

    for key in ("env", "headers"):
        values = config.get(key)
        if isinstance(values, dict) and any(
            isinstance(v, str) and v and (secret_types_in(v) or (
                re.search(r"(?i)authorization|token|password|api[_-]?key|secret", name)
                and not v.startswith(("$", "%"))
            )) for name, v in values.items()
        ):
            findings.append(
                make_finding(
                    "antigravity.mcp.env_secret",
                    "critical",
                    "Secrets Exposure",
                    f"MCP server {server_name} {key} contains secrets",
                    secret_redacted=True,
                )
            )
            break

    args = config.get("args")
    arg_blob = " ".join(str(a) for a in args) if isinstance(args, list) else ""
    auth_hint = re.compile(r"(?i)\bAuthorization\s*:|(?:--|[?&])(?:api[_-]?key|token|password|secret)[= ]\S")
    blobs = (
        arg_blob,
        str(config.get("command") or ""),
        str(config.get("url") or ""),
        str(config.get("serverUrl") or ""),
    )
    for blob in blobs:
        if blob and (secret_types_in(blob) or auth_hint.search(blob)):
            findings.append(
                make_finding(
                    "antigravity.mcp.args_secret",
                    "critical",
                    "Secrets Exposure",
                    f"MCP server {server_name} command, arguments or URL contain secrets",
                    secret_redacted=True,
                )
            )
            break
    return findings


def parse_mcp_config(
    path: Path,
    *,
    scope: str,
    scope_label: str,
    source_kind: str,
    settings_source: str,
) -> tuple[list[dict], list[dict], set[str]]:
    """Parse one mcp_config.json. Returns (rules, findings, server_names).

    A missing file and a 0-byte file are both zero servers, not an error.
    """
    rules: list[dict] = []
    findings: list[dict] = []
    names: set[str] = set()
    data, err = read_json_object(path)
    if err == "empty file":
        return rules, findings, names
    if err:
        findings.append(
            make_finding(
                "antigravity.config.parse_error",
                "low",
                "General Tooling",
                f"Antigravity {settings_source} is present but could not be parsed",
                sample_redacted=err,
                tags=["config_parse_error"],
            )
        )
        return rules, findings, names
    servers = (data or {}).get("mcpServers")
    if not isinstance(servers, dict):
        if data:
            findings.append(make_finding(
                "antigravity.config.parse_error", "low", "General Tooling",
                "Antigravity mcp_config.json has no mcpServers object",
            ))
        return rules, findings, names
    for server_name, config in servers.items():
        if not isinstance(server_name, str) or not server_name.strip():
            continue
        if not mcp_server(config):
            findings.append(make_finding(
                "antigravity.config.parse_error", "low", "General Tooling",
                "Antigravity MCP server has no usable command or URL",
            ))
            continue
        name = mask_secrets(server_name.strip())
        names.add(name)
        rules.append(
            make_rule(
                "antigravity",
                scope,
                scope_label,
                "mcp_tool",
                f"mcp__{name}",
                "allow",
                command_or_tool=name,
                risk="medium",
                source_kind=source_kind,
                settings_source=settings_source,
                confidence="high",
            )
        )
        findings.extend(_mcp_config_findings(name, config))
    return rules, findings, names


def _key_names(value: object) -> list[str]:
    """Key names of an object setting. Values can hold endpoints, so none are kept."""
    if not isinstance(value, dict):
        return []
    return sorted(clip_sanitized(mask_secrets(k), 64) for k in value)[:50]


def parse_settings(data: dict) -> tuple[list[dict], list[dict], dict]:
    """
    Parse agy settings.json into (rules, findings, summary_extras).

    Rules are permission allow/ask/deny entries (source_kind="user_config").
    Everything else is a finding or a summary metric.
    """
    rules: list[dict] = []
    findings: list[dict] = []
    extras: dict = {}

    def setting(key: str, choices: tuple[str, ...], default: str) -> str:
        value = data.get(key)
        if value is None or value == "":
            return default
        return value if value in choices else "unknown"

    tool_permission = setting(
        "toolPermission", ("request-review", "strict", "always-proceed", "proceed-in-sandbox"), "request-review"
    )
    agent_mode = (
        setting("agentMode", ("auto", "accept-edits", "plan"), "default") if "agentMode" in data else "unspecified"
    )
    artifact_policy = setting("artifactReviewPolicy", ("asks-for-review", "agent-decides", "always-proceed"), "unset")
    extras["tool_permission"] = tool_permission
    extras["agent_mode"] = agent_mode
    extras["artifact_review_policy"] = artifact_policy

    if tool_permission == "always-proceed":
        findings.append(
            make_finding(
                "antigravity.permission.always_proceed",
                "high",
                "Shell Execution",
                "Antigravity toolPermission is always-proceed (commands, web requests and "
                "MCP tools run without a prompt unless an ask or deny rule matches)",
                sample_redacted="toolPermission=always-proceed",
                tags=["auto_approve"],
            )
        )
    if agent_mode == "auto" and tool_permission != "strict":
        findings.append(
            make_finding(
                "antigravity.agent_mode.auto",
                "medium",
                "Shell Execution",
                "Antigravity agentMode is auto",
                sample_redacted="agentMode=auto",
                tags=["auto_approve"],
            )
        )

    non_workspace = data.get("allowNonWorkspaceAccess") is True
    extras["allow_non_workspace_access"] = non_workspace
    if non_workspace:
        findings.append(
            make_finding(
                "antigravity.workspace.non_workspace_access",
                "medium",
                "Data Access",
                "Antigravity can read and edit files outside the workspace folders",
                sample_redacted="allowNonWorkspaceAccess=true",
                tags=["workspace_escape"],
            )
        )

    sandbox_on = data.get("enableTerminalSandbox") is True
    extras["terminal_sandbox_enabled"] = sandbox_on
    if not sandbox_on and tool_permission != "proceed-in-sandbox" and (
        agent_mode != "auto" or tool_permission in ("strict", "always-proceed")
    ):
        findings.append(
            make_finding(
                "antigravity.sandbox.off",
                "low",
                "Shell Execution",
                "Antigravity enableTerminalSandbox is off in settings",
                tags=["sandbox"],
            )
        )

    if artifact_policy == "always-proceed":
        findings.append(
            make_finding(
                "antigravity.artifact_review.always_proceed",
                "medium",
                "Data Access",
                "Antigravity artifactReviewPolicy is always-proceed (artifacts are not "
                "held for review)",
                sample_redacted="artifactReviewPolicy=always-proceed",
                tags=["auto_approve"],
            )
        )

    trusted = data.get("trustedWorkspaces")
    extras["trusted_paths"] = (
        [t for t in trusted if isinstance(t, str) and t.strip()] if isinstance(trusted, list) else []
    )
    extras["trusted_workspaces"] = len(extras["trusted_paths"])

    extras["model_provider"] = setting("modelProvider", ("gemini",), "default")
    model = data.get("model")
    extras["model"] = clip_sanitized(mask_secrets(model), 80) if isinstance(model, str) and model else ""
    extras["gcp_keys"] = _key_names(data.get("gcp"))
    extras["custom_models_config_keys"] = _key_names(data.get("customModelsConfig"))

    for key in ("gcp", "customModelsConfig"):
        blob = json.dumps(data.get(key), default=str) if data.get(key) else ""
        if blob and secret_types_in(blob):
            findings.append(
                make_finding(
                    "antigravity.settings.secret",
                    "critical",
                    "Secrets Exposure",
                    f"Antigravity settings.json {key} contains secrets",
                    secret_redacted=True,
                )
            )
            break

    permissions = data.get("permissions")
    counts = {decision: 0 for decision in PERMISSION_DECISIONS}
    restrictions = []
    for decision in PERMISSION_DECISIONS:
        entries = permissions.get(decision) if isinstance(permissions, dict) else None
        if not isinstance(entries, list):
            continue
        for raw in entries:
            parsed = _parse_permission_rule(raw) if isinstance(raw, str) else None
            if not parsed or not parsed[1] or parsed[0] not in ACTION_TABLE:
                continue
            action, target = parsed
            counts[decision] += 1
            effective = decision
            if decision != "deny":
                for priority, restricted, pattern in restrictions:
                    if priority == decision:
                        continue
                    if restricted == action and _covers(action, pattern, target):
                        effective = priority
                        break
            if decision != "allow":
                restrictions.append((decision, action, target))
                if decision == "deny" and action == "read_file":
                    restrictions.append(("deny", "write_file", target))
            text = mask_secrets(raw.strip())
            command = mask_secrets(target).split(None, 1)[0] if action == "command" else action
            rule = make_rule(
                "antigravity", "user", "permission", ACTION_TABLE[action][0], text, effective,
                exposure_category="MCP Tooling" if action == "mcp" else None,
                command_or_tool=command, risk=_rule_risk_for(action, target, effective),
                source_kind="user_config", settings_source="settings.json permissions", confidence="high",
            )
            if effective != decision:
                rule["configured_decision"] = decision
            if _is_broad(action, target):
                rule["wildcard"] = True
            rules.append(rule)
            if effective == "allow":
                findings.extend(_permission_findings(action, target, text))
    extras["permission_allow_rules"] = counts["allow"]
    extras["permission_ask_rules"] = counts["ask"]
    extras["permission_deny_rules"] = counts["deny"]
    return rules, findings, extras


# --------------------------------------------------------------------------- #
# Plugins, hooks
# --------------------------------------------------------------------------- #
def parse_hooks(path: Path, source_label: str) -> tuple[list[dict], int, list[str]]:
    """Read named hook specs with flat handlers or grouped tool matchers."""
    data, err = read_json_object(path)
    if not data:
        return [], 0, [err] if err else []
    findings = []
    for spec in data.values():
        if not isinstance(spec, dict) or spec.get("enabled") is False:
            continue
        for event in ("SessionStart", "PreToolUse", "PostToolUse", "PreInvocation", "PostInvocation", "Stop"):
            handlers = spec.get(event)
            if not isinstance(handlers, list):
                continue
            if event in ("PreToolUse", "PostToolUse"):
                handlers = [h for g in handlers if isinstance(g, dict) and isinstance(g.get("hooks"), list)
                            for h in g["hooks"]]
            for handler in handlers:
                if not isinstance(handler, dict) or handler.get("type", "command") != "command":
                    continue
                command = handler.get("command")
                if not isinstance(command, str) or not command.strip():
                    continue
                executable = command.strip().split(None, 1)[0]
                if command.strip().startswith('"'):
                    executable = command.strip().split('"', 2)[1]
                name = re.split(r"[\\/]", executable)[-1]
                findings.append(make_finding(
                    "antigravity.hooks.lifecycle_command",
                    "high" if event == "PreToolUse" else "medium",
                    "Shell Execution",
                    f"Antigravity hook {event} runs a command ({source_label})",
                    sample_redacted=clip_sanitized(mask_secrets(name), 80) if "=" not in name else "",
                    tags=["hook"],
                ))
    return findings, len(findings), []


# --------------------------------------------------------------------------- #
# Conversations
# --------------------------------------------------------------------------- #
def _norm_time(value: object) -> datetime | None:
    """Parse a stored timestamp to aware UTC. The zero time 0001-01-01 is no time."""
    if not isinstance(value, str) or not value.strip() or value.strip().startswith("0001-"):
        return None
    text = value.strip().replace(" ", "T", 1).replace("Z", "+00:00")
    try:
        parsed = datetime.fromisoformat(text)
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return parsed.astimezone(timezone.utc)
    except (ValueError, OverflowError):
        return None


def _iso(value: datetime | None) -> str:
    return value.isoformat() if value else ""


def _workspace_basename(uri: str) -> str:
    text = unquote(uri)
    if text.lower().startswith("file:///"):
        text = text[8:]
    parts = [p for p in re.split(r"[\\/]+", text) if p]
    return parts[-1] if parts else ""


def _read_index(path: Path, *, immutable: bool) -> dict:
    uri = path.resolve().as_uri() + "?mode=ro" + ("&immutable=1" if immutable else "")
    # Close the cursor before the connection. A query that raises leaves the
    # SELECT statement open, and on Windows sqlite3_close then keeps the file
    # locked until that cursor is garbage-collected (WinError 32). The caller
    # deletes the WAL copy only after this returns, so both closes must finish
    # first.
    con = sqlite3.connect(uri, uri=True, timeout=0.2)
    try:
        with closing(con.cursor()) as cur:
            if not cur.execute(
                "SELECT 1 FROM sqlite_master WHERE name='conversation_summaries' AND type='table'"
            ).fetchone():
                return {"error": "no conversation_summaries table"}
            columns = {row[1] for row in cur.execute("PRAGMA table_info(conversation_summaries)")}
            wanted = [
                "step_count", "last_modified_time", "last_user_input_time", "workspace_uris",
                "status", "source", "agent_name", "parent_conversation_id", "killed",
            ]
            selected = [c for c in wanted if c in columns]
            cur.execute(f"SELECT {', '.join(selected) or '1'} FROM conversation_summaries")
            return _summarize_rows(cur, selected)
    finally:
        con.close()


def read_conversation_index(db_path: Path) -> dict | None:
    """Read metadata only. Never let SQLite create shared memory beside a live WAL."""
    try:
        if not db_path.is_file():
            return None
        wal = Path(str(db_path) + "-wal")
        if not wal.exists() and not Path(str(db_path) + "-journal").exists():
            try:
                return _read_index(db_path, immutable=True)
            except (sqlite3.Error, OSError):
                pass
        with tempfile.TemporaryDirectory(prefix="aiscan-agy-") as tmp:
            copy = Path(tmp) / db_path.name
            shutil.copyfile(db_path, copy)
            for suffix in ("-wal", "-journal"):
                source = Path(str(db_path) + suffix)
                if source.is_file():
                    shutil.copyfile(source, str(copy) + suffix)
            return _read_index(copy, immutable=False)
    except (sqlite3.Error, OSError, ValueError, RecursionError):
        return {"error": "unreadable"}


def _summarize_rows(rows: sqlite3.Cursor, selected: list[str]) -> dict:
    index = {name: i for i, name in enumerate(selected)}

    def cell(row, name):
        return row[index[name]] if name in index else None

    def bump(bucket: dict, value: object) -> None:
        text = clip_sanitized(str(value or "").strip().lower(), 40) or "unset"
        bucket[text] = bucket.get(text, 0) + 1

    total_steps = 0
    count = 0
    oldest = newest = last_input = None
    workspaces: set[str] = set()
    status: dict[str, int] = {}
    sources: dict[str, int] = {}
    agents: dict[str, int] = {}
    subagent = 0
    killed = 0
    for row in rows:
        count += 1
        steps = cell(row, "step_count")
        if isinstance(steps, int) and not isinstance(steps, bool):
            total_steps += steps
        modified = _norm_time(cell(row, "last_modified_time"))
        if modified:
            oldest = min(oldest or modified, modified)
            newest = max(newest or modified, modified)
        user_input = _norm_time(cell(row, "last_user_input_time"))
        if user_input:
            last_input = max(last_input or user_input, user_input)
        raw_uris = cell(row, "workspace_uris")
        if isinstance(raw_uris, str) and raw_uris.strip():
            try:
                uris = json.loads(raw_uris)
            except (ValueError, RecursionError):
                uris = []
            for uri in uris if isinstance(uris, list) else []:
                if isinstance(uri, str):
                    base = _workspace_basename(uri)
                    if base:
                        workspaces.add(clip_sanitized(mask_secrets(base), 80) if redaction_disabled()
                                       else "workspace#" + sha256_short(base))
        bump(status, cell(row, "status"))
        bump(sources, cell(row, "source"))
        if cell(row, "agent_name"):
            bump(agents, cell(row, "agent_name"))
        if cell(row, "parent_conversation_id"):
            subagent += 1
        if cell(row, "killed") in (1, True, "1", "true"):
            killed += 1
    return {
        "conversation_count": count,
        "total_steps": total_steps,
        "oldest_activity": _iso(oldest),
        "newest_activity": _iso(newest),
        "newest_user_input": _iso(last_input),
        "status_distribution": status,
        "source_distribution": sources,
        "agent_distribution": agents,
        "subagent_conversations": subagent,
        "killed_conversations": killed,
        "workspace_count": len(workspaces),
        "workspace_names": sorted(workspaces)[:50],
    }


def _file_size(path: Path) -> int:
    try:
        return path.stat().st_size
    except OSError:
        return 0


def scan_brain(brain: Path) -> dict:
    """Count transcript, tool output and user file sizes. No file is opened."""
    out = {
        "brain_conversations": 0,
        "transcript_files": 0,
        "transcript_bytes": 0,
        "step_output_files": 0,
        "user_uploaded_files": 0,
        "scratch_files": 0,
    }
    if not brain.is_dir():
        return out
    try:
        conversation_dirs = [p for p in brain.iterdir() if p.is_dir()]
    except OSError:
        return out
    out["brain_conversations"] = len(conversation_dirs)
    for conv in conversation_dirs:
        logs = conv / ".system_generated" / "logs"
        for name in ("transcript", "transcript_full"):
            main = logs / (name + ".jsonl")
            files = [main] if _file_size(main) else (logs / "chunks" / name).glob("*.jsonl")
            for file in files:
                if file.is_file():
                    out["transcript_files"] += 1
                    out["transcript_bytes"] += _file_size(file)
        steps = conv / ".system_generated" / "steps"
        if steps.is_dir():
            out["step_output_files"] += sum(1 for _ in steps.glob("*/output.txt"))
        for key, folder in (("user_uploaded_files", ".user_uploaded"), ("scratch_files", "scratch")):
            root = conv / folder
            if root.is_dir():
                out[key] += sum(1 for p in root.rglob("*") if p.is_file())
    return out


def scan_prompt_history(history: Path) -> dict:
    """Count history.jsonl records and read only the newest timestamp. Prompt text is discarded."""
    out = {"prompt_history_records": 0, "prompt_history_bytes": 0, "prompt_history_newest": ""}
    if not history.is_file():
        return out
    out["prompt_history_bytes"] = _file_size(history)
    newest = 0
    try:
        with history.open("r", encoding="utf-8-sig", errors="replace") as handle:
            for line in handle:
                line = line.strip()
                if not line:
                    continue
                out["prompt_history_records"] += 1
                try:
                    stamp = json.loads(line).get("timestamp")
                except (ValueError, AttributeError, RecursionError):
                    continue
                if type(stamp) in (int, float) and 0 < stamp < 253402300800000:
                    newest = max(newest, int(stamp))
    except OSError:
        pass
    if newest:
        try:
            out["prompt_history_newest"] = datetime.fromtimestamp(newest / 1000, tz=timezone.utc).isoformat()
        except (OverflowError, OSError, ValueError):
            pass
    return out


def scan_logs(home: Path, logs_dir: Path) -> dict:
    files: list[Path] = []
    if (home / "cli.log").is_file():
        files.append(home / "cli.log")
    if logs_dir.is_dir():
        files.extend(p for p in logs_dir.glob("cli-*.log") if p.is_file())
    return {"log_files": len(files), "log_bytes": sum(_file_size(p) for p in files)}


def read_onboarding(cache: Path) -> dict:
    """onboarding.json holds three booleans. Anything else is ignored."""
    data, _err = read_json_object(cache / "onboarding.json")
    if not isinstance(data, dict):
        return {"account_type": "unknown"}
    enterprise = data.get("enterpriseOnboardingComplete") is True
    consumer = data.get("consumerOnboardingComplete") is True
    if enterprise:
        kind = "enterprise"
    elif consumer:
        kind = "consumer"
    else:
        kind = "unknown"
    return {
        "account_type": kind,
        "onboarding_complete": data.get("onboardingComplete") is True,
    }


# --------------------------------------------------------------------------- #
# Workspace scope
# --------------------------------------------------------------------------- #
def discover_workspaces(repo_roots: list[Path], trusted: list[str]) -> list[Path]:
    found = [root for root in repo_roots if root.is_dir()]
    for raw in trusted:
        path = local_path(raw, Path.cwd())
        if path and path.is_dir() and path not in found:
            found.append(path)
    return found


# --------------------------------------------------------------------------- #
# Collect
# --------------------------------------------------------------------------- #
def collect(
    tp: paths.ToolPaths,
    repo_roots: list[Path] | None = None,
    *,
    appdata: Path | None = None,
    localappdata: Path | None = None,
) -> dict:
    roots = repo_roots if repo_roots is not None else default_repo_roots()
    appdata = appdata if appdata is not None else APPDATA
    if localappdata is None:
        env_local = os.environ.get("LOCALAPPDATA")
        localappdata = Path(env_local) if env_local else appdata.parent / "Local"
    home = tp.antigravity_home
    config_dir = tp.antigravity_config_dir
    credential_marker = appdata / "Antigravity" / "credential-user-scope"
    binary = localappdata / "agy" / "bin" / "agy.exe"

    scanned = [
        str(home), str(config_dir), str(tp.antigravity_settings), str(tp.antigravity_brain),
        str(credential_marker),
    ]
    scope_hash = compute_scope_hash(scanned)
    platform_detected = home.is_dir() or binary.is_file()

    envelope = make_envelope(COLLECTOR, __version__, scope_hash, platform_detected=platform_detected)
    if not platform_detected:
        envelope["summary"] = {
            "conversation_count": 0,
            "rules": 0,
            "mcp_servers": 0,
            "binary_present": False,
        }
        return envelope

    rules: list[dict] = []
    findings: list[dict] = []
    parse_reasons: list[str] = []

    # settings.json
    extras: dict = {}
    settings_exists = tp.antigravity_settings.is_file()
    settings_parsed = False
    if settings_exists:
        data, err = read_json_object(tp.antigravity_settings)
        if err or data is None:
            parse_reasons.append(err or "unreadable")
        else:
            s_rules, s_findings, extras = parse_settings(data)
            rules.extend(s_rules)
            findings.extend(s_findings)
            settings_parsed = True
    else:
        _, defaults, extras = parse_settings({})
        findings.extend(defaults)
    trusted: list[str] = extras.pop("trusted_paths", [])

    # Global MCP
    mcp_names: set[str] = set()
    global_mcp = config_dir / "mcp_config.json"
    m_rules, m_findings, names = parse_mcp_config(
        global_mcp,
        scope="user",
        scope_label="global",
        source_kind="user_config",
        settings_source="config mcp_config.json",
    )
    rules.extend(m_rules)
    findings.extend(m_findings)
    mcp_names |= names

    # Plugins (user, builtin, registered, workspace)
    config_data, _cerr = read_json_object(config_dir / "config.json")
    if _cerr:
        parse_reasons.append(_cerr)
    config_plugins = config_data.get("plugins") if isinstance(config_data, dict) else None
    config_plugins = config_plugins if isinstance(config_plugins, dict) else {}

    plugin_total = plugin_enabled_count = plugin_disabled_count = 0
    mcp_inactive = 0
    hook_commands = sidecars = 0

    def visit_hooks(folder: Path, label: str) -> None:
        nonlocal hook_commands
        hits, count, reasons = parse_hooks(folder / "hooks.json", label)
        findings.extend(hits)
        hook_commands += count
        parse_reasons.extend(reasons)

    seen_plugin_dirs: set[str] = set()

    def visit_plugin(plugin_dir: Path, *, scope: str, label: str, builtin: bool = False) -> None:
        nonlocal plugin_total, plugin_enabled_count, plugin_disabled_count, mcp_inactive, sidecars
        try:
            key = os.path.normcase(str(plugin_dir.resolve()))
        except (OSError, RuntimeError):
            return
        if key in seen_plugin_dirs:
            return
        seen_plugin_dirs.add(key)
        plugin_total += 1
        name = plugin_dir.name
        enabled = plugin_enabled(name, plugin_manifest(plugin_dir), config_plugins)
        mcp_path = plugin_dir / "mcp_config.json"
        if not enabled:
            plugin_disabled_count += 1
            if mcp_path.is_file():
                _, inactive_findings, inactive = parse_mcp_config(
                    mcp_path, scope=scope, scope_label=label, source_kind="plugin_config",
                    settings_source="plugin mcp_config.json",
                )
                mcp_inactive += len(inactive)
                findings.extend(f for f in inactive_findings if f.get("secret_redacted"))
            return
        plugin_enabled_count += 1
        source_kind = "project_config" if scope == "project" else "user_config"
        p_rules, p_findings, p_names = parse_mcp_config(
            mcp_path,
            scope=scope,
            scope_label=label,
            source_kind=source_kind,
            settings_source=f"{'builtin ' if builtin else ''}plugin mcp_config.json",
        )
        rules.extend(p_rules)
        findings.extend(p_findings)
        mcp_names.update(p_names)
        visit_hooks(plugin_dir, f"{label} plugin hooks.json")
        count = sum((p / "sidecar.json").is_file() for p in subdirs(plugin_dir / "sidecars"))
        if count:
            sidecars += count
            findings.append(make_finding(
                "antigravity.plugin.sidecar", "medium", "Shell Execution",
                "An enabled Antigravity plugin declares sidecars that can start processes",
                sample_redacted=clip_sanitized(mask_secrets(name), 80),
                evidence_count=count, tags=["sidecar"],
            ))

    visit_hooks(config_dir, "global hooks.json")
    for plugin_dir in subdirs(config_dir / "plugins"):
        visit_plugin(plugin_dir, scope="user", label="global")
    for plugin_dir in subdirs(home / "builtin" / "plugins"):
        visit_plugin(plugin_dir, scope="user", label="builtin", builtin=True)
    for base in (config_dir, home):
        for plugin_dir in registered_plugins(base, base):
            visit_plugin(plugin_dir, scope="user", label="registered")

    workspaces = discover_workspaces(roots, trusted)
    workspace_agent_dirs = workspace_rule_files = workspace_skills = 0
    rule_files: set[Path] = set()
    for agent_dir in workspace_dirs(workspaces, rule_files):
        workspace_agent_dirs += 1
        visit_hooks(agent_dir, "workspace hooks.json")
        plugins = subdirs(agent_dir / "plugins") + registered_plugins(agent_dir, agent_dir.parent)
        for plugin_dir in plugins:
            visit_plugin(plugin_dir, scope="project", label="workspace")
        workspace_rule_files += sum(p.is_file() for p in (agent_dir / "rules").glob("*.md"))
        workspace_rule_files += (agent_dir / "rules.json").is_file()
        workspace_skills += sum(p.is_file() for p in (agent_dir / "skills").glob("*/SKILL.md"))
        workspace_skills += (agent_dir / "skills.json").is_file()

    if parse_reasons:
        unique: list[str] = []
        for reason in parse_reasons:
            if reason not in unique:
                unique.append(reason)
        findings.append(
            make_finding(
                "antigravity.config.parse_error",
                "low",
                "General Tooling",
                "An Antigravity config file is present but could not be parsed",
                evidence_count=len(parse_reasons),
                sample_redacted="; ".join(unique)[:180],
                tags=["config_parse_error"],
            )
        )

    # Conversations
    index = read_conversation_index(tp.antigravity_summaries_db)
    index_summary: dict = {}
    if isinstance(index, dict) and "error" in index:
        findings.append(
            make_finding(
                "antigravity.config.parse_error",
                "low",
                "General Tooling",
                "Antigravity conversation_summaries.db is present but could not be read",
                sample_redacted=index["error"],
                tags=["config_parse_error"],
            )
        )
    elif isinstance(index, dict):
        index_summary = index

    conversation_dbs = []
    if tp.antigravity_conversations.is_dir():
        conversation_dbs = [p for p in tp.antigravity_conversations.glob("*.db") if p.is_file()]
    brain_summary = scan_brain(tp.antigravity_brain)
    history_summary = scan_prompt_history(tp.antigravity_history)
    log_summary = scan_logs(home, tp.antigravity_logs)
    onboarding = read_onboarding(tp.antigravity_cache)
    marketplaces = tp.antigravity_cache / "marketplaces"
    marketplace_count = len(subdirs(marketplaces)) if marketplaces.is_dir() else 0

    conversation_count = int(
        index_summary.get("conversation_count")
        or max(len(conversation_dbs), brain_summary["brain_conversations"])
    )
    if conversation_count > SESSION_HIGH_VOLUME_THRESHOLD:
        findings.append(
            make_finding(
                "antigravity.session.high_volume",
                "low",
                "Cross-Agent Visibility",
                f"Antigravity has {conversation_count} local conversations",
                evidence_count=conversation_count,
            )
        )

    credential_present = credential_marker.exists()
    if credential_present:
        findings.append(
            make_finding(
                "antigravity.auth.present_excluded",
                "low",
                "Identity & SSO",
                "Antigravity credential store present (contents excluded from collection)",
                tags=["auth_excluded"],
            )
        )

    envelope["rules"] = rules
    envelope["findings"] = findings
    envelope["summary"] = {
        "binary_present": binary.is_file(),
        "settings_exists": settings_exists,
        "settings_parsed": settings_parsed,
        "tool_permission": extras.get("tool_permission", "unknown"),
        "agent_mode": extras.get("agent_mode", "unknown"),
        "artifact_review_policy": extras.get("artifact_review_policy", "unset"),
        "allow_non_workspace_access": extras.get("allow_non_workspace_access", False),
        "terminal_sandbox_enabled": extras.get("terminal_sandbox_enabled", False),
        "trusted_workspaces": extras.get("trusted_workspaces", 0),
        "model_provider": extras.get("model_provider", "default"),
        "model": extras.get("model", ""),
        "gcp_keys": extras.get("gcp_keys", []),
        "custom_models_config_keys": extras.get("custom_models_config_keys", []),
        "permission_allow_rules": extras.get("permission_allow_rules", 0),
        "permission_ask_rules": extras.get("permission_ask_rules", 0),
        "permission_deny_rules": extras.get("permission_deny_rules", 0),
        "mcp_servers": len(mcp_names),
        "mcp_servers_inactive": mcp_inactive,
        "plugins": plugin_total,
        "plugins_enabled": plugin_enabled_count,
        "plugins_disabled": plugin_disabled_count,
        "plugin_marketplaces": marketplace_count,
        "hook_commands": hook_commands,
        "plugin_sidecars": sidecars,
        "workspace_skill_files": workspace_skills,
        "workspaces_scanned": len(workspaces),
        "workspace_agent_dirs": workspace_agent_dirs,
        "workspace_rule_files": workspace_rule_files + len(rule_files),
        "conversation_count": conversation_count,
        "conversation_index_present": bool(index_summary),
        "conversation_db_files": len(conversation_dbs),
        "conversation_db_bytes": sum(_file_size(p) for p in conversation_dbs),
        "credential_store_present": credential_present,
        "rules": len(rules),
        "findings": len(findings),
        **{k: v for k, v in index_summary.items() if k != "conversation_count"},
        **brain_summary,
        **history_summary,
        **log_summary,
        **onboarding,
    }
    return envelope


def main() -> None:
    parser = argparse.ArgumentParser(description="Antigravity CLI (agy) permission collector")
    add_base_args(parser)
    paths.add_path_args(parser)
    parser.add_argument(
        "--repo-roots",
        default=None,
        help="Comma-separated repo scan roots for workspace .agents/ plugin MCP and hooks "
        "(default: common code dirs under the user profile; see common.DEFAULT_REPO_ROOT_NAMES)",
    )
    args = parser.parse_args()
    evidence_root = validate_evidence_root(args.evidence_root)
    tp = paths.resolve_from_args(args)

    if args.repo_roots:
        repo_roots = [Path(p.strip()) for p in args.repo_roots.split(",") if p.strip()]
    else:
        repo_roots = default_repo_roots()

    envelope = collect(tp, repo_roots=repo_roots)
    finish_collector(envelope, evidence_root, dry_run=args.dry_run)
    sys.exit(0 if envelope["platform_detected"] else 2)


if __name__ == "__main__":
    main()
