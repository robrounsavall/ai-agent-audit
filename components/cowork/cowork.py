"""
Cowork (Claude desktop app) local session collector.

Usage:
    python cowork.py --evidence-root ./audit-run [--cowork-root DIR] [--dry-run]

Cowork sessions run out of %APPDATA%\\Claude, not ~/.claude. Each session keeps
a full workspace on disk:

    local-agent-mode-sessions/<account>/<org>/local_<uuid>/
        .claude/projects/**/*.jsonl   conversation transcripts
        audit.jsonl                   per-session action audit log
        outputs/ uploads/             files the agent produced or received
    claude-code-sessions/<account>/<org>/local_*.json   session metadata
    cowork-file-preview/office-cache/*.pdf   rendered previews of Office docs
                                      (older installs; newer builds unpack
                                      Office files into per-session outputs/)
    claude-code-sessions/<account>/<org>/scheduled-tasks.json   task count only
    claude_desktop_config.json        "preferences" permission settings (booleans
                                      and counts only; paths and ids never copied)
    bridge-state.json                 local -> remote cloud session mapping

The same %APPDATA%\\Claude root also holds the claude.ai desktop webview state
(the `design` window file, IndexedDB, Local Storage). Those stores persist
draft composer state and attachment metadata locally; this collector reports
their existence and newest mtime date only, never their contents.

This collector inventories that surface and reports persistence and egress
findings. Read-only; no session content is read, only structure and counts.
"""

from __future__ import annotations

import argparse
import sys
from datetime import datetime
from pathlib import Path
from typing import Iterable

from common import (
    APPDATA,
    add_base_args,
    compute_scope_hash,
    finish_collector,
    load_json,
    make_envelope,
    make_finding,
    validate_evidence_root,
)

__version__ = "1.3.0"

COLLECTOR = "cowork"

RETENTION_DAYS = 90


def default_root() -> Path:
    return APPDATA / "Claude"


def _mtime_date(path: Path) -> str:
    try:
        return datetime.fromtimestamp(path.stat().st_mtime).strftime("%Y-%m-%d")
    except OSError:
        return ""


def _count_files(root: Path) -> int:
    if not root.exists():
        return 0
    return sum(1 for p in root.rglob("*") if p.is_file())


def iter_session_dirs(agent_sessions_root: Path) -> Iterable[Path]:
    """Yield local_<uuid> session dirs under <account>/<org>/."""
    if not agent_sessions_root.exists():
        return
    for account in agent_sessions_root.iterdir():
        if not account.is_dir():
            continue
        for org in account.iterdir():
            if not org.is_dir():
                continue
            for sess in org.glob("local_*"):
                if sess.is_dir():
                    yield sess


def scan_sessions(agent_sessions_root: Path) -> dict:
    sessions = 0
    transcript_files = 0
    audit_logs = 0
    output_files = 0
    upload_files = 0
    newest = ""
    oldest_mtime: float | None = None

    for sess in iter_session_dirs(agent_sessions_root):
        sessions += 1
        projects = sess / ".claude" / "projects"
        if projects.exists():
            transcript_files += sum(1 for _ in projects.rglob("*.jsonl"))
        if (sess / "audit.jsonl").exists():
            audit_logs += 1
        output_files += _count_files(sess / "outputs")
        upload_files += _count_files(sess / "uploads")
        try:
            mtime = sess.stat().st_mtime
        except OSError:
            continue
        if oldest_mtime is None or mtime < oldest_mtime:
            oldest_mtime = mtime
        stamp = datetime.fromtimestamp(mtime).strftime("%Y-%m-%d")
        if stamp > newest:
            newest = stamp

    oldest_age_days = 0
    if oldest_mtime is not None:
        oldest_age_days = max(0, int((datetime.now().timestamp() - oldest_mtime) // 86400))

    return {
        "sessions": sessions,
        "transcript_files": transcript_files,
        "audit_logs": audit_logs,
        "output_files": output_files,
        "upload_files": upload_files,
        "newest_session": newest,
        "oldest_session_age_days": oldest_age_days,
    }


def scan_office_cache(root: Path) -> dict:
    cache = root / "cowork-file-preview" / "office-cache"
    pdfs = list(cache.glob("*.pdf")) if cache.exists() else []
    newest = max((_mtime_date(p) for p in pdfs), default="")
    return {"preview_pdfs": len(pdfs), "newest_preview": newest}


def scan_bridge_state(root: Path) -> dict:
    data = load_json(root / "bridge-state.json") or {}
    synced = 0
    if isinstance(data, dict):
        for entry in data.values():
            if isinstance(entry, dict) and entry.get("enabled"):
                synced += 1
    return {"bridge_synced_sessions": synced}


# Org-level dirs that sit alongside the local_* session dirs.
ORG_SIDE_DIRS = ("backups", "cowork_plugins", "spaces")


def scan_org_dirs(agent_sessions_root: Path) -> dict:
    counts = {f"org_{name}_files": 0 for name in ORG_SIDE_DIRS}
    if not agent_sessions_root.exists():
        return counts
    for account in agent_sessions_root.iterdir():
        if not account.is_dir():
            continue
        for org in account.iterdir():
            if not org.is_dir():
                continue
            for name in ORG_SIDE_DIRS:
                counts[f"org_{name}_files"] += _count_files(org / name)
    return counts


# claude.ai desktop webview state under %APPDATA%\Claude. Existence and mtime
# only — the leveldb stores hold draft composer state and attachment metadata.
WEBVIEW_MARKERS = (
    Path("design"),
    Path("IndexedDB") / "https_claude.ai_0.indexeddb.leveldb",
    Path("Local Storage") / "leveldb",
)


def scan_webview_state(root: Path) -> dict:
    present = False
    newest = ""
    for rel in WEBVIEW_MARKERS:
        p = root / rel
        if not p.exists():
            continue
        present = True
        if p.is_file():
            stamp = _mtime_date(p)
        else:
            stamp = max(
                (_mtime_date(f) for f in p.glob("*") if f.is_file()),
                default=_mtime_date(p),
            )
        if stamp > newest:
            newest = stamp
    # The `design` window-geometry file exists only once the Claude Design
    # window has been opened; its mtime is the last open. This is the one
    # Design-specific signal on disk (Design documents themselves are
    # cloud-side).
    design = root / "design"
    return {
        "webview_state_present": present,
        "last_webview_activity": newest,
        "design_used": design.is_file(),
        "last_design_activity": _mtime_date(design) if design.is_file() else "",
    }


def scan_metadata(root: Path) -> int:
    meta_root = root / "claude-code-sessions"
    if not meta_root.exists():
        return 0
    return sum(1 for _ in meta_root.rglob("local_*.json"))


def _is_true(value) -> bool:
    return value is True


def _list_len(value) -> int:
    return len(value) if isinstance(value, list) else 0


COWORK_PREF_KEYS = (
    "allowAllBrowserActions",
    "bypassPermissionsOptInByAccount",
    "localAgentModeTrustedFolders",
    "dispatchTrustedCodeWorkspaces",
    "remoteChatFolderGrants",
    "coworkScheduledTasksEnabled",
    "ccdScheduledTasksEnabled",
    "coworkWebSearchEnabled",
    "coworkBrowserToolsEnabled",
)


def has_scheduled_tasks_file(root: Path) -> bool:
    base = root / "claude-code-sessions"
    return base.is_dir() and any(p.is_file() for p in base.glob("*/*/scheduled-tasks.json"))


def scan_preferences(root: Path) -> dict:
    """Cowork permission settings from claude_desktop_config.json. Counts and booleans only."""
    data = load_json(root / "claude_desktop_config.json")
    prefs = data.get("preferences") if isinstance(data, dict) else None
    prefs = prefs if isinstance(prefs, dict) else {}
    bypass = prefs.get("bypassPermissionsOptInByAccount")
    grants = prefs.get("remoteChatFolderGrants")
    grant_folders = 0
    if isinstance(grants, dict):
        for grant in grants.values():
            if isinstance(grant, dict):
                grant_folders += _list_len(grant.get("folders"))
    return {
        "prefs_present": bool(prefs),
        "cowork_keys_present": any(k in prefs for k in COWORK_PREF_KEYS),
        "allow_all_browser_actions": _is_true(prefs.get("allowAllBrowserActions")),
        "bypass_permissions_accounts": (
            sum(1 for v in bypass.values() if v is True) if isinstance(bypass, dict) else 0
        ),
        "trusted_folders": _list_len(prefs.get("localAgentModeTrustedFolders")),
        "dispatch_trusted_workspaces": _list_len(prefs.get("dispatchTrustedCodeWorkspaces")),
        "remote_chat_folder_grants": grant_folders,
        "cowork_scheduled_tasks_enabled": _is_true(prefs.get("coworkScheduledTasksEnabled")),
        "ccd_scheduled_tasks_enabled": _is_true(prefs.get("ccdScheduledTasksEnabled")),
        "web_search_enabled": _is_true(prefs.get("coworkWebSearchEnabled")),
        "browser_tools_enabled": _is_true(prefs.get("coworkBrowserToolsEnabled")),
    }


def scan_scheduled_tasks(root: Path) -> int:
    """Number of scheduled tasks across <account>/<org>/scheduled-tasks.json. Entries are counted only."""
    base = root / "claude-code-sessions"
    if not base.is_dir():
        return 0
    total = 0
    for path in base.glob("*/*/scheduled-tasks.json"):
        data = load_json(path)
        if isinstance(data, dict):
            total += _list_len(data.get("scheduledTasks"))
    return total


def scan_session_meta_files(agent_sessions_root: Path) -> int:
    """local_<uuid>.json files that sit beside session folders. Counted, never parsed."""
    if not agent_sessions_root.is_dir():
        return 0
    return sum(1 for p in agent_sessions_root.glob("*/*/local_*.json") if p.is_file())


def build_posture_findings(p: dict) -> list[dict]:
    out: list[dict] = []
    if p.get("bypass_permissions_accounts", 0) > 0:
        n = p["bypass_permissions_accounts"]
        out.append(make_finding(
            "cowork.permissions.bypass_opted_in", "high", "Shell Execution",
            "Cowork bypass permissions is opted in",
            evidence_count=n, sample_redacted=f"accounts_opted_in={n}",
        ))
    if p.get("allow_all_browser_actions"):
        out.append(make_finding(
            "cowork.browser.allow_all_actions", "medium", "Shell Execution",
            "Cowork is set to allow all browser actions without asking",
            evidence_count=1, sample_redacted="allowAllBrowserActions=true",
        ))
    folders = (
        p.get("trusted_folders", 0)
        + p.get("dispatch_trusted_workspaces", 0)
        + p.get("remote_chat_folder_grants", 0)
    )
    if folders > 0:
        out.append(make_finding(
            "cowork.folders.trusted_grants", "low", "Data Access",
            "Cowork has trusted folders or workspaces granted",
            evidence_count=folders,
            sample_redacted=(
                f"trusted_folders={p.get('trusted_folders', 0)}; "
                f"dispatch_workspaces={p.get('dispatch_trusted_workspaces', 0)}; "
                f"remote_chat_folders={p.get('remote_chat_folder_grants', 0)}"
            ),
        ))
    tasks = p.get("scheduled_tasks", 0)
    if tasks > 0 and (p.get("cowork_scheduled_tasks_enabled") or p.get("ccd_scheduled_tasks_enabled")):
        out.append(make_finding(
            "cowork.scheduled_tasks.enabled", "low", "General Tooling",
            f"Cowork scheduled tasks are enabled with {tasks} task(s)",
            evidence_count=tasks,
            sample_redacted=(
                f"tasks={tasks}; cowork_enabled={bool(p.get('cowork_scheduled_tasks_enabled'))}; "
                f"code_enabled={bool(p.get('ccd_scheduled_tasks_enabled'))}"
            ),
        ))
    return out


def build_findings(
    session_info: dict, office: dict, bridge: dict, webview: dict, posture: dict | None = None
) -> list[dict]:
    findings: list[dict] = []
    findings.extend(build_posture_findings(posture or {}))

    if webview["design_used"]:
        findings.append(
            make_finding(
                "cowork.design.in_use",
                "low",
                "Cross-Agent Visibility",
                "Claude Design is in use on this machine",
                evidence_count=1,
                sample_redacted=(
                    f"last_opened={webview['last_design_activity'] or 'unknown'}"
                ),
                tags=["chat_history"],
            )
        )

    if webview["webview_state_present"]:
        findings.append(
            make_finding(
                "cowork.webview.local_state",
                "low",
                "Cross-Agent Visibility",
                "claude.ai desktop webview persists draft/composer state locally",
                evidence_count=1,
                sample_redacted=(
                    f"last_activity={webview['last_webview_activity'] or 'unknown'}"
                ),
                tags=["chat_history"],
            )
        )

    if session_info["transcript_files"] > 0:
        findings.append(
            make_finding(
                "cowork.sessions.transcripts_on_disk",
                "medium",
                "Cross-Agent Visibility",
                "Cowork session transcripts persist under AppData",
                evidence_count=session_info["transcript_files"],
                sample_redacted=(
                    f"sessions={session_info['sessions']}; "
                    f"transcripts={session_info['transcript_files']}; "
                    f"newest={session_info['newest_session'] or 'unknown'}"
                ),
                tags=["chat_history"],
            )
        )

    artifact_count = session_info["output_files"] + session_info["upload_files"]
    if artifact_count > 0:
        findings.append(
            make_finding(
                "cowork.workspace.artifacts_on_disk",
                "low",
                "Cross-Agent Visibility",
                "Cowork session outputs/uploads persist on disk",
                evidence_count=artifact_count,
                sample_redacted=(
                    f"outputs={session_info['output_files']}; "
                    f"uploads={session_info['upload_files']}"
                ),
                tags=["chat_history"],
            )
        )

    if office["preview_pdfs"] > 0:
        findings.append(
            make_finding(
                "cowork.office_cache.previews",
                "medium",
                "Cross-Agent Visibility",
                "Cowork caches rendered PDF previews of Office documents unredacted",
                evidence_count=office["preview_pdfs"],
                sample_redacted=(
                    f"pdfs={office['preview_pdfs']}; "
                    f"newest={office['newest_preview'] or 'unknown'}"
                ),
                tags=["chat_history"],
            )
        )

    if bridge["bridge_synced_sessions"] > 0:
        findings.append(
            make_finding(
                "cowork.bridge.remote_sync",
                "low",
                "Network Egress",
                "Cowork session(s) bridged to a remote cloud environment",
                evidence_count=bridge["bridge_synced_sessions"],
                sample_redacted=f"synced_sessions={bridge['bridge_synced_sessions']}",
                tags=["network_egress"],
            )
        )

    if session_info["oldest_session_age_days"] > RETENTION_DAYS:
        findings.append(
            make_finding(
                "cowork.retention.exceeds_90d",
                "medium",
                "Cross-Agent Visibility",
                f"Oldest Cowork session workspace is {session_info['oldest_session_age_days']} days old",
                evidence_count=session_info["sessions"],
                sample_redacted=f"oldest_age_days={session_info['oldest_session_age_days']}",
                tags=["chat_history"],
            )
        )

    return findings


def collect(root: Path) -> dict:
    agent_sessions_root = root / "local-agent-mode-sessions"
    scanned = [
        agent_sessions_root,
        root / "claude-code-sessions",
        root / "cowork-file-preview" / "office-cache",
        root / "bridge-state.json",
        root / "claude_desktop_config.json",
        *(root / rel for rel in WEBVIEW_MARKERS),
    ]
    scope_hash = compute_scope_hash(str(p) for p in scanned)

    webview = scan_webview_state(root)
    prefs = scan_preferences(root)
    scheduled_tasks = scan_scheduled_tasks(root)
    # A config-only install (Cowork preference keys or scheduled-tasks.json) still has posture to report.
    config_detected = prefs["cowork_keys_present"] or has_scheduled_tasks_file(root)
    platform_detected = (
        agent_sessions_root.exists() or webview["webview_state_present"] or config_detected
    )
    envelope = make_envelope(
        COLLECTOR,
        __version__,
        scope_hash,
        platform_detected=platform_detected,
    )

    if not platform_detected:
        envelope["summary"] = {"sessions": 0, "findings": 0}
        return envelope

    session_info = scan_sessions(agent_sessions_root)
    office = scan_office_cache(root)
    bridge = scan_bridge_state(root)
    metadata_files = scan_metadata(root)

    posture ={**prefs, "scheduled_tasks": scheduled_tasks}
    findings = build_findings(session_info, office, bridge, webview, posture)

    envelope["findings"] = findings
    envelope["summary"] = {
        **session_info,
        **office,
        **bridge,
        **webview,
        **scan_org_dirs(agent_sessions_root),
        "metadata_files": metadata_files,
        "session_meta_files": scan_session_meta_files(agent_sessions_root),
        **posture,
        "findings": len(findings),
    }
    return envelope


def main() -> None:
    parser = argparse.ArgumentParser(description="Cowork local session collector")
    add_base_args(parser)
    parser.add_argument(
        "--cowork-root",
        default=None,
        help="Claude desktop app data dir (default %%APPDATA%%\\Claude)",
    )
    args = parser.parse_args()
    evidence_root = validate_evidence_root(args.evidence_root)

    root = Path(args.cowork_root) if args.cowork_root else default_root()
    envelope = collect(root)
    finish_collector(envelope, evidence_root, dry_run=args.dry_run)
    sys.exit(0 if envelope["platform_detected"] else 2)


if __name__ == "__main__":
    main()
