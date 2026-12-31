#!/usr/bin/env python3
"""
Build a self-contained executive HTML briefing from aiscan evidence.

This rev targets the dark editorial template — Geist +
JetBrains Mono, warm-near-black background, single amber accent, mono `/NN`
section kickers. Structural change worth flagging:

  - Secret-scanner hits are grouped by rule and severity in the summary bars,
    the findings table, and the appendix.
    The evidence column is the hit count. Per-hit samples stay in the local CSV.
  - Obvious placeholder or example values are labeled "likely test value"
    and counted as low. They stay in the report.
  - Section kickers are numbered in render order after the page is assembled.

Usage:
    python build-briefing.py --evidence-root <path> --out <html-path> \\
        [--customer <name>] [--operator <name>] [--lang en|es]
"""

from __future__ import annotations

import argparse
import ast
import csv
import hashlib
import html
import json
import re
import sys
import urllib.parse
from collections import Counter, defaultdict
from datetime import datetime
from pathlib import Path, PurePosixPath, PureWindowsPath
from typing import Any

REPORT_DIR = Path(__file__).resolve().parent
LIB_DIR = REPORT_DIR.parent / "lib"
CORE_DIR = REPORT_DIR.parent / "core"
TEMPLATES_DIR = REPORT_DIR / "templates"
sys.path.insert(0, str(LIB_DIR))
sys.path.insert(0, str(CORE_DIR))
sys.path.insert(0, str(REPORT_DIR))
sys.path.insert(0, str(TEMPLATES_DIR))

from access_map import build_access_map  # noqa: E402
from briefing_template import REPORT_V2_CSS, REPORT_V2_JS  # noqa: E402
import common as _common  # noqa: E402
import finding_detail  # noqa: E402
import i18n  # noqa: E402
from common import (  # noqa: E402
    DERIVED_EVIDENCE_STEMS,
    SECRET_HIT_TITLE_RE as _SECRET_TITLE_RE,
    _hash_path,
    display_path,
    mask_secrets,
    redact_paths,
    redact_sample,
    redaction_disabled,
    rule_key,
    sanitize_text,
    secret_placeholder_reason,
)
from run_origin import format_origin_line, load_run_origin  # noqa: E402
from scan_diff import load_changes_envelope  # noqa: E402
from sections.access_map import render_access_map_section  # noqa: E402
from sections.claude_device_check import device_link, render_device_check  # noqa: E402
from sections.claude_web_tracking import render_web_tracking  # noqa: E402
from sections.accounts import render_accounts_block  # noqa: E402
from sections.changes import render_changes_section  # noqa: E402
from sections.telemetry import (  # noqa: E402
    has_approval_evidence,
    render_approvals_section,
    render_usage_section,
)


def read_frontmatter(evidence_root: Path) -> dict[str, str]:
    """Read optional chain-of-custody frontmatter if a run produced one.

    aiscan runs have no chain-of-custody file, so this normally returns {}.
    Kept for compatibility with evidence roots produced by engagement tooling.
    """
    path = evidence_root / "chain-of-custody.md"
    if not path.exists():
        return {}
    text = path.read_text(encoding="utf-8")
    if not text.startswith("---"):
        return {}
    match = re.match(r"^---\r?\n(.*?)\r?\n---\r?\n", text, re.DOTALL)
    if not match:
        return {}
    meta: dict[str, str] = {}
    for line in match.group(1).splitlines():
        if ":" in line:
            key, _, value = line.partition(":")
            meta[key.strip()] = value.strip()
    return meta


SUPPORTED_MAJOR = 1

# changes.json is a derived envelope, not a collector. The briefing reads it
# with load_changes_envelope and must not treat it as another tool.
# agent-summary.json and run-status.json are the safe agent rollup. They are
# not versioned collector envelopes and must not fail the schema check.
# The stem list lives in core/common.py so the summary and scan diff share it.
_NON_COLLECTOR_ENVELOPES = set(DERIVED_EVIDENCE_STEMS)

PLATFORM_COLLECTORS = (
    "claude", "cowork", "cursor", "codex", "vscode", "grok", "grok-bot", "antigravity",
)

# The copilot collector (v1.0.0) was replaced by the vscode surface collector.
# Older evidence folders still carry copilot.json; load it under the new key so
# earlier scans keep rendering and diffing.
LEGACY_COLLECTOR_ALIASES = {"copilot": "vscode"}


def _is_detected(env: dict[str, Any] | None) -> bool:
    return bool(env and env.get("platform_detected", True))


def _visible_platform_collectors(envelopes: dict[str, dict[str, Any]]) -> tuple[str, ...]:
    return tuple(
        key for key in PLATFORM_COLLECTORS
        if not (key == "vscode" and not _is_detected(envelopes.get(key)))
    )


TOOL_LABELS = {
    "claude": "Claude Code",
    "cowork": "Claude Cowork",
    "cursor": "Cursor",
    "codex": "Codex Desktop",
    "vscode": "VS Code / Copilot",
    "grok": "Grok Build",
    "grok-bot": "Grok Bot",
    "antigravity": "Antigravity CLI",
    "chat-history": "Chat History",
    "secrets-scan": "Secrets Scan",
    "git-posture": "Git Posture",
    "discovery": "Discovery",
    "pii-scan": "PII Scan",
    "telemetry": "Telemetry import",
    "cloud-agents": "Cursor Cloud Agents",
    "accounts": "Account identities",
}
COLLECTOR_PURPOSES = {
    "chat-history": ("Chat transcripts", "Transcript export across detected AI tools"),
    "claude": ("Claude posture", "Claude settings, permissions, and MCP posture"),
    "cowork": ("Cowork posture", "Claude desktop app session workspaces, preview cache, and cloud bridging"),
    "cursor": ("Cursor posture", "Cursor local state, durable rules, and approval events"),
    "codex": ("Codex posture", "Codex config, trusted projects, and MCP posture"),
    "vscode": (
        "VS Code posture",
        "Copilot settings, agent mode, MCP, AI extensions, and chat-session metadata",
    ),
    "git-posture": ("Git posture", "Local repository hygiene checks"),
    "grok": ("Grok Build posture", "Grok Build config and session posture"),
    "grok-bot": (
        "Grok Bot posture",
        "Grok Bot desktop presence, secrets-store and lockfile signals",
    ),
    "antigravity": (
        "Antigravity CLI posture",
        "Antigravity CLI (agy) settings, permissions, MCP servers, plugin hooks, and conversation metadata",
    ),
    "secrets-scan": ("Secrets scan", "Secret scanner run over chat exports and repo roots"),
    "discovery": ("Discovery", "Local tool path and capability discovery"),
    "pii-scan": ("PII scan", "Regulated-data scan: cards, SSNs, IBANs, emails, phones, public IPs"),
    "cloud-agents": (
        "Cursor cloud agents",
        "Opt-in read-only inventory via the official Cloud Agents API (api.cursor.com)",
    ),
    "accounts": (
        "Account identities",
        "Signed-in account for each tool, from local config only",
    ),
}

SCANNER_LABELS = {"betterleaks": "Betterleaks", "gitleaks": "gitleaks", "trufflehog": "trufflehog"}


def secrets_scan_purpose(env: dict[str, Any] | None) -> str:
    """Collection-scope text for secrets-scan, naming the scanner that ran."""
    scanner = str(((env or {}).get("summary") or {}).get("scanner") or "")
    if scanner == "none":
        return "No secret scanner was installed; chat exports and repo roots were not scanned"
    label = SCANNER_LABELS.get(scanner, scanner)
    if not label:
        return COLLECTOR_PURPOSES["secrets-scan"][1]
    return f"{label} scan over chat exports and repo roots"


SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}


def _severity_class(value: Any) -> str:
    """CSS class for a severity pill.

    Anything that is not one of the four levels becomes "low", so a tampered
    severity cannot break out of a class attribute.
    """
    sev = str(value or "low").strip().lower()
    if sev not in SEVERITY_ORDER:
        return "low"
    return sev


EXPOSURE_CATEGORIES = [
    "Shell Execution",
    "Network Egress",
    "Data Access",
    "Telemetry Configuration",
    "Cross-Agent Visibility",
    "MCP Tooling",
    "Secrets Exposure",
    "Source Code Egress",
    "Git Posture",
    "Identity & SSO",
    "General Tooling",
    "PII Exposure",
]

PERMISSION_CATEGORIES = {
    "Shell Execution",
    "Network Egress",
    "Data Access",
    "Telemetry Configuration",
    "Cross-Agent Visibility",
    "MCP Tooling",
    "General Tooling",
}

# ─────────────────────────────────────────────────────────────────────────────
# Loaders & helpers (largely unchanged)
# ─────────────────────────────────────────────────────────────────────────────


def _parse_major(version: str) -> int | None:
    match = re.match(r"^(\d+)", str(version or ""))
    return int(match.group(1)) if match else None


def _esc(value: Any) -> str:
    return html.escape(str(value if value is not None else ""))


def _scope_label_display(scope: str, scope_label: str) -> str:
    label = str(scope_label or "")
    if not label:
        return str(scope or "")
    if re.fullmatch(rf"{re.escape(str(scope))}#[0-9a-f]{{12}}", label):
        if scope == "user":
            return "user configuration"
        if scope == "project":
            return "project configuration"
        if scope == "workspace":
            return "workspace configuration"
        return f"{scope} configuration"
    return label


def _display_redaction_tokens(value: Any) -> str:
    text = str(value or "")
    replacements = {
        "user": "user configuration",
        "project": "project configuration",
        "workspace": "workspace configuration",
    }
    for scope, label in replacements.items():
        text = re.sub(rf"\b{scope}#[0-9a-f]{{12}}\b", label, text)
    return text


_TRAILING_COUNT_RE = re.compile(r"^(?P<body>.+?):\s*(?P<count>\d+)\s*$")
_REDACTED_SAMPLE_RE = re.compile(r"^(?P<body>.*?)\s+\((?P<kind>[^)]+)\)\s*$")
_SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_KICKER_NUM_RE = re.compile(
    r"(<div class=\"kicker\">\s*<span class=\"num\">)(.*?)(</span>)",
    re.DOTALL,
)
_PLACEHOLDER_LABEL = "likely test value"
_PII_TITLE_RE = re.compile(
    r"^(?P<entity>[A-Z][A-Z0-9_]*) detected \((?P<hits>\d+) hit\(s\) across (?P<files>\d+) file\(s\)\)$"
)
_CHAT_SECRET_TITLE_RE = re.compile(
    r"^Chat transcripts contain potential secrets \((?P<tool>[A-Za-z0-9_-]+)\)$"
)
_SECRET_RULE_LABELS = {
    "generic-api-key": "Generic API key",
    "generic": "Generic secret",
    "curl-auth-user": "curl username and password",
    "curl-auth-header": "curl authorization header",
    "github-oauth": "GitHub token",
    "github-pat": "GitHub token",
    "private-key": "Private key",
    "jwt": "JSON web token",
}
_PII_ENTITY_LABELS = {
    "CREDIT_CARD": "Credit card numbers",
    "TEST_CARD": "Test card numbers",
    "US_SSN": "US Social Security numbers",
    "IBAN_CODE": "IBANs",
    "EMAIL_ADDRESS": "Email addresses",
    "PHONE_NUMBER": "Phone numbers",
    "IP_ADDRESS": "Public IP addresses",
    "SECRET_GITHUB_PAT": "GitHub tokens",
    "SECRET_GENERIC_SECRET": "Generic secrets",
    "SECRET_HEX_SECRET": "Hex secrets",
    "SECRET_AWS_KEY": "AWS access keys",
    "SECRET_SLACK_TOKEN": "Slack tokens",
}
_TOOL_ALIASES = {
    "cursor-composer": "Cursor composer",
    "composer": "Cursor composer",
    "copilot": "GitHub Copilot",
    "vscode": "GitHub Copilot",
    "vs-code": "GitHub Copilot",
    "vs code": "GitHub Copilot",
    "codex": "Codex Desktop",
    "claude": "Claude Code",
    "grok": "Grok Build",
    "antigravity": "Antigravity CLI",
    "agy": "Antigravity CLI",
    "cursor": "Cursor",
}


def _strip_redundant_count(title: str, evidence_count: Any) -> str:
    """Drop a trailing ': N' when N is already the evidence-column count."""
    match = _TRAILING_COUNT_RE.match(title)
    if not match:
        return title
    try:
        shown = int(match.group("count"))
        evidence = int(evidence_count)
    except (TypeError, ValueError):
        return title
    if shown == evidence and evidence > 0:
        return match.group("body").strip()
    return title


def _tool_display_name(key: str) -> str:
    text = str(key or "").strip()
    if text in TOOL_LABELS:
        return TOOL_LABELS[text]
    lowered = text.lower()
    if lowered in TOOL_LABELS:
        return TOOL_LABELS[lowered]
    if lowered in _TOOL_ALIASES:
        return _TOOL_ALIASES[lowered]
    return text


def _fix_plurals(text: str) -> str:
    def files_flagged(match: re.Match[str]) -> str:
        count = int(match.group(1))
        noun = "file" if count == 1 else "files"
        return f"{count} {noun} flagged"

    def paren_plural(match: re.Match[str]) -> str:
        count = int(match.group(1))
        noun = match.group(2)
        if count == 1:
            return f"{count} {noun}"
        return f"{count} {noun}s"

    updated = re.sub(r"\b(\d+) files flagged\b", files_flagged, text)
    return re.sub(r"\b(\d+) (hit|file)\(s\)", paren_plural, updated)


def _plain_pii_title(title: str) -> str | None:
    match = _PII_TITLE_RE.match(title.strip())
    if not match:
        return None
    entity = match.group("entity")
    files = int(match.group("files"))
    label = _PII_ENTITY_LABELS.get(entity, entity.replace("_", " ").title())
    noun = "file" if files == 1 else "files"
    return f"{label} across {files} {noun}"


def _display_finding_title(finding: dict[str, Any]) -> str:
    finding_id = str(finding.get("id", ""))
    if finding_id == "claude.permission.skip_dangerous_prompt":
        title = "Claude dangerous-mode confirmation prompt is disabled"
    elif finding.get("_rule"):
        rule = str(finding.get("_rule") or "")
        label = _SECRET_RULE_LABELS.get(rule.lower(), rule.replace("-", " ").replace("_", " "))
        scanner = str(finding.get("_scanner") or "")
        title = f"{label} ({scanner})" if scanner else label
    else:
        title = str(finding.get("title") or "")
        plain = _plain_pii_title(title)
        if plain:
            title = plain
        else:
            chat = _CHAT_SECRET_TITLE_RE.match(title)
            if chat:
                title = (
                    "Chat transcripts contain potential secrets "
                    f"({_tool_display_name(chat.group('tool'))})"
                )
    title = _strip_redundant_count(title, finding.get("evidence_count"))
    title = _fix_plurals(title)
    reason = finding.get("_placeholder_reason")
    if reason and _PLACEHOLDER_LABEL not in title.lower():
        title = f"{title} · {_PLACEHOLDER_LABEL}"
    return title


def _secret_title_base(title: str) -> str:
    base = str(title or "")
    marker = f" · {_PLACEHOLDER_LABEL}"
    if base.endswith(marker):
        base = base[: -len(marker)]
    return base.strip()


def _secret_title_match(title: str) -> re.Match[str] | None:
    return _SECRET_TITLE_RE.match(_secret_title_base(title))


def _secret_title_parts(title: str) -> tuple[str, str] | None:
    match = _secret_title_match(title)
    if not match:
        return None
    return match.group("scanner").strip().lower(), match.group("rule").strip()


def _secret_title_grouped(title: str) -> bool:
    """True when the collector already rolled this rule into one finding."""
    match = _secret_title_match(title)
    return bool(match and match.group("hits"))


def _redacted_sample_parts(sample: str) -> tuple[str, str]:
    text = str(sample or "").strip()
    match = _REDACTED_SAMPLE_RE.match(text)
    if not match:
        return text, ""
    return match.group("body").strip(), match.group("kind").strip().lower()


def _sample_compact(sample: str) -> str:
    body, _kind = _redacted_sample_parts(sample)
    return re.sub(r"\s+", "", body).lower()


def likely_placeholder_reason(finding: dict[str, Any]) -> str | None:
    """Return an explainable reason when a secret hit looks like an example.

    Only scanner hits titled "Secret detected by <scanner>: <rule>" are
    considered. Nothing is deleted; callers relabel and downgrade.
    """
    parts = _secret_title_parts(str(finding.get("title") or ""))
    if parts is None:
        return None
    _scanner, rule = parts
    return secret_placeholder_reason(rule, str(finding.get("sample_redacted") or ""))


def _count_or(value: Any, default: int) -> int:
    if value is None or isinstance(value, bool):
        return default
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def _group_is_all_placeholders(finding: dict[str, Any]) -> bool:
    """True when the collector counted every hit in this rule as a placeholder.

    A grouped row carries one sample. That sample is not enough: the row is
    downgraded only when placeholder_count equals the hit count. Older rows
    that have no placeholder_count stay at the collector severity.
    """
    if "placeholder_count" not in finding:
        return False
    total = _count_or(finding.get("evidence_count"), 0)
    counted = _count_or(finding.get("placeholder_count"), -1)
    return total > 0 and counted == total


def _placeholder_hit_count(finding: dict[str, Any]) -> int:
    """Hits that should be labeled as test values for this finding."""
    title = str(finding.get("title") or "")
    if _secret_title_grouped(title):
        if not _group_is_all_placeholders(finding):
            return 0
    elif likely_placeholder_reason(finding) is None:
        return 0
    count = _count_or(finding.get("evidence_count"), 1)
    return count if count > 0 else 0


def canonical_secret_severity(finding: dict[str, Any]) -> str | None:
    """One severity per secret type, whichever scanner recorded it.

    GitHub, AWS, Slack, and private keys are critical. Generic secrets, JWTs,
    curl auth, and hex secrets are high. Placeholders are downgraded later.
    """
    token = ""
    parts = _secret_title_parts(str(finding.get("title") or ""))
    if parts:
        token = parts[1]
    else:
        title = str(finding.get("title") or "")
        match = re.match(r"^(SECRET_[A-Z0-9_]+)\b", title)
        if match:
            token = match.group(1)
        else:
            finding_id = str(finding.get("id") or "")
            if finding_id.startswith("pii_scan.secret_"):
                token = finding_id[len("pii_scan.") :]
            else:
                return None
    bare = token.lower().replace("-", "_")
    if bare.startswith("secret_"):
        bare = bare[len("secret_") :]
    if any(piece in bare for piece in ("github", "aws", "private_key", "slack")):
        return "critical"
    if any(piece in bare for piece in ("generic", "jwt", "curl_auth", "hex_secret", "api_key")):
        return "high"
    return None


def _secret_file_key(finding: dict[str, Any]) -> str:
    for key in ("file", "path", "filename", "source_file"):
        value = finding.get(key)
        if isinstance(value, str) and value.strip():
            return value.strip()
    return ""


def _secret_group_key(finding: dict[str, Any]) -> tuple[str, ...] | None:
    scanner = str(finding.get("_scanner") or "")
    rule = str(finding.get("_rule") or "")
    if not scanner or not rule:
        parts = _secret_title_parts(str(finding.get("title") or ""))
        if parts is None:
            return None
        scanner, rule = parts
    return (
        scanner.lower(),
        rule.lower(),
        _sample_compact(str(finding.get("sample_redacted") or "")),
        str(finding.get("severity") or "low"),
        str(finding.get("_placeholder_reason") or ""),
    )


def _collapse_secret_group(members: list[dict[str, Any]]) -> dict[str, Any]:
    first = dict(members[0])
    hits = sum(_as_int((m.get("evidence_count")) or 1, 1) for m in members)
    first["evidence_count"] = hits
    first["_grouped_members"] = len(members)
    files: list[str] = []
    samples: list[str] = []
    for member in members:
        file_key = _secret_file_key(member)
        if file_key and file_key not in files:
            files.append(file_key)
        sample = str(member.get("sample_redacted") or "").strip()
        if sample and sample not in samples:
            samples.append(sample)
    first["_files"] = files
    first["_member_samples"] = samples
    reason = str(first.get("_placeholder_reason") or "")
    if samples:
        shown = samples[0]
        first["sample_redacted"] = f"{shown} · {reason}" if reason else shown
    elif reason:
        first["sample_redacted"] = reason
    elif hits > 1:
        first["sample_redacted"] = "Per-hit samples stay in raw/secrets-scan/findings.csv"
    last_seen = [str(m.get("last_seen") or "") for m in members if m.get("last_seen")]
    if last_seen:
        first["last_seen"] = max(last_seen)
    first_seen = [str(m.get("first_seen") or "") for m in members if m.get("first_seen")]
    if first_seen:
        first["first_seen"] = min(first_seen)
    return first


def present_findings(
    findings: list[dict[str, Any]],
) -> tuple[list[dict[str, Any]], dict[str, int]]:
    """Label placeholders, then group secret-scanner hits for the report.

    Returns the rows the briefing should count and render, plus hit stats.
    Placeholder rows stay in the list at low severity.
    """
    stats = {
        "secret_hits": 0,
        "secret_rows": 0,
        "placeholder_hits": 0,
        "placeholder_rows": 0,
    }
    passthrough: list[dict[str, Any]] = []
    buckets: dict[tuple[str, ...], list[dict[str, Any]]] = {}
    order: list[tuple[str, ...]] = []

    for raw in findings:
        if not isinstance(raw, dict):
            continue
        row = dict(raw)
        parts = _secret_title_parts(str(row.get("title") or ""))
        if parts:
            row["_scanner"], row["_rule"] = parts
        grouped = _secret_title_grouped(str(row.get("title") or ""))
        if grouped:
            row["_rule_grouped"] = True
        # A current secrets-scan envelope already stores the rule-map severity.
        # Overriding it here made openai/gcp keys high and example/webhook
        # rules critical, so the HTML disagreed with the summary. Substring
        # severity stays for older per-hit titles and for pii-scan secret rows.
        if not grouped:
            canon = canonical_secret_severity(row)
            if canon:
                row["severity"] = canon
        if grouped and _group_is_all_placeholders(row):
            reason = likely_placeholder_reason(row) or "every hit in this rule is a placeholder"
        elif grouped:
            reason = None
        else:
            reason = likely_placeholder_reason(row)
        if reason:
            row["severity"] = "low"
            row["_placeholder_reason"] = reason
            tags = [str(tag) for tag in (row.get("tags") or [])]
            if "likely_test_value" not in tags:
                tags.append("likely_test_value")
            row["tags"] = tags
            stats["placeholder_hits"] += _as_int((row.get("evidence_count")) or 1, 1)
        row["title"] = _display_finding_title(row)
        key = _secret_group_key(row)
        if key is None:
            passthrough.append(row)
            continue
        stats["secret_hits"] += _as_int((row.get("evidence_count")) or 1, 1)
        if key not in buckets:
            order.append(key)
            buckets[key] = []
        buckets[key].append(row)

    grouped = [_collapse_secret_group(buckets[key]) for key in order]
    stats["secret_rows"] = len(grouped)
    stats["placeholder_rows"] = sum(1 for row in grouped if row.get("_placeholder_reason"))
    presented = passthrough + grouped
    presented.sort(
        key=lambda f: (
            SEVERITY_ORDER.get(str(f.get("severity", "low")), 9),
            -(_as_int((f.get("evidence_count")) or 1, 1)),
            str(f.get("title", "")),
        )
    )
    return presented, stats


def secret_rule_breakdown(findings: list[dict[str, Any]]) -> list[tuple[str, int]]:
    """Hit counts by rule, with likely placeholders called out separately."""
    counts: Counter[tuple[str, bool]] = Counter()
    saw = False
    for finding in findings:
        if not isinstance(finding, dict):
            continue
        parts = _secret_title_parts(str(finding.get("title") or ""))
        if parts is None:
            continue
        saw = True
        _scanner, rule = parts
        title = str(finding.get("title") or "")
        if _secret_title_grouped(title):
            placeholder = _group_is_all_placeholders(finding)
        else:
            placeholder = likely_placeholder_reason(finding) is not None
        counts[(rule, placeholder)] += _as_int((finding.get("evidence_count")) or 1, 1)
    if not saw:
        return []
    rows: list[tuple[str, int]] = []
    for (rule, placeholder), count in sorted(
        counts.items(),
        key=lambda item: (-item[1], item[0][0].lower(), item[0][1]),
    ):
        label = f"{rule} · {_PLACEHOLDER_LABEL}" if placeholder else rule
        rows.append((label, count))
    return rows


def number_section_kickers(html: str) -> str:
    """Assign /01, /02, ... to section kickers in the order they are rendered."""
    counter = 0

    def repl(match: re.Match[str]) -> str:
        nonlocal counter
        counter += 1
        return f"{match.group(1)}/{counter:02d}{match.group(3)}"

    return _KICKER_NUM_RE.sub(repl, html)


def manifest_briefing_text(digest_or_status: str) -> tuple[str, str]:
    """Header fragment and attestation sentence for the manifest line.

    A real SHA-256 is shown as its first 16 hex chars, with that limit stated.
    Any other status (for example "manifest not present") is shown in full.
    """
    if _SHA256_RE.fullmatch(digest_or_status or ""):
        short = digest_or_status[:16].lower()
        header = f"Manifest SHA-256 · {short} (first 16 of 64 hex chars)"
        attest = (
            '<p><strong style="color: var(--green); font-weight: 500;">Manifest SHA-256</strong> '
            f"(first 16 of 64 hex chars): <code>{_esc(short)}</code></p>"
        )
        return header, attest
    header = "Manifest: not generated"
    attest = (
        '<p><strong style="color: var(--green); font-weight: 500;">Manifest</strong>: '
        "<code>not generated</code></p>"
    )
    return header, attest


def _load_json(path: Path) -> dict[str, Any] | None:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else None
    except (OSError, ValueError, RecursionError):
        return None


def load_evidence(evidence_root: Path) -> dict[str, dict[str, Any]]:
    evidence_dir = evidence_root / "evidence"
    if not evidence_dir.is_dir():
        raise FileNotFoundError(f"Evidence directory not found: {evidence_dir}")

    files = sorted(evidence_dir.glob("*.json"))
    if not files:
        raise FileNotFoundError(f"No evidence JSON files in {evidence_dir}")

    envelopes: dict[str, dict[str, Any]] = {}
    for path in files:
        if path.name == "changes.json" or path.stem in _NON_COLLECTOR_ENVELOPES:
            continue
        data = _load_json(path)
        if data is None:
            print(
                f"Warning: skipped unreadable evidence file {path.name}",
                file=sys.stderr,
            )
            continue
        name = str(data.get("collector") or path.stem)
        if name in _NON_COLLECTOR_ENVELOPES:
            continue
        legacy_target = LEGACY_COLLECTOR_ALIASES.get(name)
        if legacy_target:
            if legacy_target in envelopes or (evidence_dir / f"{legacy_target}.json").exists():
                continue
            name = legacy_target
        major = _parse_major(str(data.get("version", "")))
        if major is None or major != SUPPORTED_MAJOR:
            raise ValueError(
                f"Schema version mismatch in {path.name}: "
                f"got {data.get('version')}, supported major {SUPPORTED_MAJOR}"
            )
        envelopes[name] = data
    if not envelopes:
        raise FileNotFoundError(f"No evidence JSON files in {evidence_dir}")
    return envelopes


def load_collectors_run(evidence_root: Path) -> list[dict[str, Any]]:
    path = evidence_root / "collectors_run.json"
    if not path.exists():
        return []
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(data, list):
            return data
        if isinstance(data, dict):
            return [data]
        return []
    except (OSError, json.JSONDecodeError):
        return []


def manifest_sha256(evidence_root: Path) -> str:
    path = evidence_root / "manifest.json"
    if not path.exists():
        return "manifest not present"
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def collector_status(
    name: str,
    envelope: dict[str, Any] | None,
    run_row: dict[str, Any] | None,
) -> str:
    if envelope is not None and not envelope.get("platform_detected", True):
        return "skipped"
    if run_row is None:
        if envelope is not None:
            return "ok"
        return "skipped"
    exit_code = run_row.get("exit_code")
    if exit_code is None:
        return "error"
    return "ok" if exit_code == 0 else "error"


def _duration_sec(run_row: dict[str, Any] | None) -> str:
    if not run_row:
        return "unknown"
    started = run_row.get("started_at", "")
    ended = run_row.get("ended_at", "")
    if not started or not ended:
        return "unknown"
    try:
        t0 = datetime.fromisoformat(str(started))
        t1 = datetime.fromisoformat(str(ended))
        elapsed = (t1 - t0).total_seconds()
        if 0 < elapsed < 1:
            return "<1s"
        secs = int(elapsed)
        if secs < 60:
            return f"{secs}s"
        return f"{secs // 60}m {secs % 60}s"
    except ValueError:
        return "unknown"


def _format_timestamp(value: Any) -> str:
    if not value:
        return "not recorded"
    try:
        dt = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        offset = dt.strftime("%z")
        suffix = f" {offset}" if offset else ""
        return dt.strftime("%Y-%m-%d %H:%M:%S") + suffix
    except ValueError:
        return str(value)


def aggregate_findings(envelopes: dict[str, dict[str, Any]]) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    for collector, env in envelopes.items():
        if collector == "discovery":
            continue
        for item in env.get("findings") or []:
            if not isinstance(item, dict):
                continue
            row = dict(item)
            row["_collector"] = collector
            if row.get("id") == "claude.permission.skip_dangerous_prompt":
                row["severity"] = "high"
                row["title"] = _display_finding_title(row)
                row["sample_redacted"] = "skipDangerousModePermissionPrompt=true"
            findings.append(row)
    findings.sort(
        key=lambda f: (
            SEVERITY_ORDER.get(str(f.get("severity", "low")), 9),
            -(_as_int((f.get("evidence_count")) or 1, 1)),
            str(f.get("title", "")),
        )
    )
    return findings


def severity_counts(findings: list[dict[str, Any]]) -> Counter[str]:
    counts: Counter[str] = Counter()
    for f in findings:
        sev = str(f.get("severity", "low"))
        if sev in SEVERITY_ORDER:
            counts[sev] += 1
    return counts


CHAT_HISTORY_TOOL_KEYS = (
    "claude", "codex", "cursor", "cursor-composer", "grok", "antigravity", "copilot",
)


def _chat_per_tool_breakdown_exists(chat_sum: dict[str, Any]) -> bool:
    if not chat_sum:
        return False
    for key in ("sources", "by_tool", "per_tool"):
        val = chat_sum.get(key)
        if isinstance(val, dict) and val:
            return True
    return any(
        f"{tool}_messages" in chat_sum or f"{tool}_files" in chat_sum
        for tool in CHAT_HISTORY_TOOL_KEYS
    )


def _platform_chat_metric(chat_sum: dict[str, Any], platform_key: str, metric: str) -> int | None:
    """Per-platform chat metric from chat-history summary, or None if absent."""
    if platform_key == "cursor":
        cursor = chat_sum.get(f"cursor_{metric}")
        composer = chat_sum.get(f"cursor-composer_{metric}")
        if cursor is None and composer is None:
            return None
        return _as_int(cursor) + _as_int(composer)
    # chat-history keeps the transcript source name (copilot) for VS Code chats.
    chat_key = "copilot" if platform_key == "vscode" else platform_key
    key = f"{chat_key}_{metric}"
    if key not in chat_sum:
        return None
    return _as_int(chat_sum.get(key))


def _platform_chat_cell(chat_sum: dict[str, Any], platform_key: str) -> str:
    messages = _platform_chat_metric(chat_sum, platform_key, "messages")
    if messages is not None:
        return str(messages)
    files = _platform_chat_metric(chat_sum, platform_key, "files")
    if files is not None:
        noun = "file" if files == 1 else "files"
        return f"{files} {noun}"
    return "-"


def _platform_active_time_cell(chat_sum: dict[str, Any], platform_key: str) -> str:
    minutes = _platform_chat_metric(chat_sum, platform_key, "active_minutes_estimated")
    if minutes is None:
        return "-"
    return _format_minutes_estimate(minutes)


def _approval_evidence_cell(
    platform: str,
    env: dict[str, Any] | None,
    allow_cnt: int,
    chat_sum: dict[str, Any] | None = None,
) -> str:
    if not env:
        return "-"
    summary = env.get("summary") or {}
    chat_sum = chat_sum or {}
    if platform == "claude":
        summary = env.get("summary") or {}
        if summary.get("otel_enabled"):
            return "OTEL configured"
        return "available via OTEL"
    events = _as_int(summary.get("permission_events") or summary.get("approval_requests"))
    if events:
        return str(events)
    if platform == "grok" and (
        str(summary.get("permission_mode") or "").lower() == "always-approve"
        or bool(summary.get("yolo"))
    ):
        return "bypassed"
    if platform == "antigravity" and str(summary.get("tool_permission") or "").lower() == "always-proceed":
        return "bypassed"
    if platform == "claude" and allow_cnt:
        return "settings only"
    return "-"


def render_posture_grid(envelopes: dict[str, dict[str, Any]]) -> str:
    """Glanceable per-platform posture table (A6).

    Reads only summary + rules/findings. Graceful for missing evidence.
    """
    row_items: list[tuple[int, int, str]] = []
    chat_env = envelopes.get("chat-history") or {}
    chat_sum = chat_env.get("summary") or {}
    secrets_env = envelopes.get("secrets-scan") or {}
    secrets_summary = secrets_env.get("summary") or {}
    secrets_hits = _as_int(secrets_summary.get("hits"))
    secrets_targets = _as_int(secrets_summary.get("targets"))
    has_per_tool_chat = _chat_per_tool_breakdown_exists(chat_sum)
    chat_corpus_total = _as_int(chat_sum.get("total_messages"))

    for seq, key in enumerate(_visible_platform_collectors(envelopes)):
        label = TOOL_LABELS.get(key, key)
        env = envelopes.get(key)
        detected = bool(env and env.get("platform_detected", True)) if env is not None else False

        det_label = "yes" if detected else ("not collected" if env is None else "no")

        # highest-risk severity from findings, falling back to rule risk
        risk_flag = "none"
        risk_rank = 9
        if env:
            for f in (env.get("findings") or []):
                sev = str(f.get("severity", "low")).lower()
                if sev in SEVERITY_ORDER and SEVERITY_ORDER[sev] < risk_rank:
                    risk_rank, risk_flag = SEVERITY_ORDER[sev], sev
            for r in (env.get("rules") or []):
                rk = str(r.get("risk", "")).lower()
                if rk in SEVERITY_ORDER and SEVERITY_ORDER[rk] < risk_rank:
                    risk_rank, risk_flag = SEVERITY_ORDER[rk], rk

        # counts
        rules = [r for r in (env.get("rules") or []) if isinstance(r, dict)] if env else []
        allow_cnt = sum(
            1 for r in rules
            if r.get("decision") == "allow"
            and r.get("rule_type") != "mcp_tool"
            and r.get("source_kind") not in ("session_event", "session_prefix")
        )
        mcp_cnt = sum(1 for r in rules if r.get("rule_type") == "mcp_tool")
        approval_evidence = _approval_evidence_cell(key, env, allow_cnt, chat_sum)

        if has_per_tool_chat:
            chat_cell = _platform_chat_cell(chat_sum, key)
            active_cell = _platform_active_time_cell(chat_sum, key)
        else:
            chat_cell = "n/a"
            active_cell = "n/a"

        row_items.append((
            risk_rank, seq,
            f"<tr>"
            f"<td data-label='Platform'><strong>{_esc(label)}</strong></td>"
            f"<td data-label='Detected'>{det_label}</td>"
            f"<td data-label='Highest risk' class='risk-word {_esc(risk_flag)}'>{_esc(risk_flag)}</td>"
            f"<td data-label='MCP rules' class='num'>{mcp_cnt}</td>"
            f"<td data-label='Stored allow rules' class='num'>{allow_cnt}</td>"
            f"<td data-label='Approval evidence' class='num'>{_esc(approval_evidence)}</td>"
            f"<td data-label='Chat messages' class='num'>{chat_cell}</td>"
            f"<td data-label='Active estimate' class='num'>{_esc(active_cell)}</td>"
            f"</tr>"
        ))

    # Most severe platforms first; stable within equal risk.
    row_items.sort(key=lambda t: (t[0], t[1]))
    rows = [html for _, _, html in row_items]

    header = "<tr><th>Platform</th><th>Detected</th><th>Highest-risk</th><th>MCP rules</th><th>Stored allow rules</th><th>Approval evidence</th><th>Chat msgs</th><th>Active est.</th></tr>"
    caption_parts: list[str] = []
    caption_parts.append(
        "Stored allow rules are durable non-MCP permission entries. Approval evidence shows recorded prompt decisions when available. For Claude Code, local transcripts do not reliably distinguish a user-click accept from config, mode, or always-allow behavior; use OTEL tool_decision telemetry for click/source attribution."
    )
    if not has_per_tool_chat and chat_corpus_total:
        caption_parts.append(f"Chat corpus total: {chat_corpus_total} messages across all tools.")
    elif has_per_tool_chat and _as_int(chat_sum.get("active_minutes_estimated")):
        caption_parts.append(
            f"Active estimate total: {_format_minutes_estimate(_as_int(chat_sum.get('active_minutes_estimated')))} using a {_as_int((chat_sum.get('active_gap_cap_minutes')) or 30, 30)}-minute capped-gap method."
        )
    if secrets_env:
        target_text = f" across {secrets_targets} targets" if secrets_targets else ""
        secret_findings = [
            item for item in (secrets_env.get("findings") or []) if isinstance(item, dict)
        ]
        placeholder_hits = sum(_placeholder_hit_count(item) for item in secret_findings)
        placeholder_text = (
            f" {placeholder_hits} look like test values and are labeled low, not dropped."
            if placeholder_hits
            else ""
        )
        caption_parts.append(
            "Secrets scan total: "
            f"{secrets_hits} hits{target_text}; grouped by rule under Findings."
            f"{placeholder_text}"
        )
    caption = (
        f"<p class='posture-grid-caption'>{_esc(' '.join(caption_parts))}</p>"
        if caption_parts
        else ""
    )
    table = (
        f"<div class='table-scroll'><table class='posture-grid'><thead>{header}</thead>"
        f"<tbody>{''.join(rows)}</tbody></table></div>{caption}"
    )
    return table


def build_tools_table(
    envelopes: dict[str, dict[str, Any]],
    discovery: dict[str, Any] | None,
    runs: dict[str, dict[str, Any]],
) -> list[dict[str, Any]]:
    """Return one row per scoped tool/collector with detection + status."""
    discovery_tools: dict[str, dict[str, Any]] = {}
    if discovery:
        summary = discovery.get("summary") or {}
        for item in summary.get("tools") or []:
            if isinstance(item, dict) and item.get("name"):
                discovery_tools[str(item["name"])] = item

    rows: list[dict[str, Any]] = []
    for key in PLATFORM_COLLECTORS:
        label = TOOL_LABELS.get(key, key)
        env = envelopes.get(key)
        disc = discovery_tools.get(key, {})
        detected = disc.get("detected")
        if detected is None:
            detected = bool(env and env.get("platform_detected"))
        if key == "vscode" and not detected:
            continue
        version = disc.get("version") or _summary_dict(env).get("version", "unknown")
        if version == "unknown" and env:
            version = env.get("version", "unknown")
        last_used = (
            _tool_last_used(key, envelopes)
            or disc.get("last_used")
            or disc.get("last_seen")
            or "unknown"
        )
        status = collector_status(key, env, runs.get(key))
        if not detected:
            status = "skipped"
        # Per-tool evidence summary for cover-cell stats.
        extra = ""
        if env and detected:
            rules = env.get("rules") or []
            summary = _summary_dict(env)
            permission_events = _as_int(summary.get("permission_events") or summary.get("approval_requests"))
            findings_n = len(env.get("findings") or [])
            if rules:
                extra = f"{len(rules)} permission rules"
            elif permission_events:
                extra = f"{permission_events} approval events"
            elif findings_n:
                extra = f"{findings_n} posture findings"
            elif key == "cursor":
                extra = "local state found"
            elif key in ("grok", "antigravity"):
                extra = "session metadata found"
            elif key == "vscode":
                extra = "settings found"
        rows.append(
            {
                "tool": label,
                "key": key,
                "detected": detected,
                "version": version if detected else "Tool not detected",
                "last_used": last_used if detected else "n/a",
                "status": status,
                "extra": extra,
            }
        )

    for key in ("chat-history", "secrets-scan", "git-posture", "pii-scan", "telemetry", "cloud-agents", "accounts"):
        env = envelopes.get(key)
        if not env:
            continue
        summary = env.get("summary") or {}
        # Per-collector extra count
        extra = ""
        if key == "chat-history":
            messages = _as_int(summary.get("total_messages"))
            files = _as_int(summary.get("total_files"))
            if messages:
                extra = f"{messages} chat messages"
            elif files:
                extra = f"{files} transcript files"
        elif key == "secrets-scan":
            n = _as_int(summary.get("hits"))
            extra = f"{n} secret hits" if n else ""
        elif key == "git-posture":
            n = _as_int(summary.get("repos_scanned"))
            extra = f"{n} git repos" if n else ""
        elif key == "pii-scan":
            n = _as_int(summary.get("hits"))
            extra = f"{n} pattern hits" if n else "scan recorded"
        elif key == "telemetry":
            n = _as_int(summary.get("approval_events") or summary.get("usage_events"))
            extra = f"{n} telemetry events" if n else "export recorded"
        elif key == "cloud-agents":
            n = _as_int(summary.get("total_agents"))
            extra = f"{n} cloud agents" if n else "no agents listed"
        elif key == "accounts":
            signed = int(summary.get("signed_in") or 0)
            distinct = int(summary.get("distinct_accounts") or 0)
            extra = f"{signed} signed in, {distinct} distinct"
        rows.append(
            {
                "tool": TOOL_LABELS.get(key, key),
                "key": key,
                "detected": bool(env.get("platform_detected", True)),
                "version": env.get("version", "unknown"),
                "last_used": (env.get("ran_at") or "")[:10] or "unknown",
                "status": collector_status(key, env, runs.get(key)),
                "extra": extra,
            }
        )
    return rows


def engagement_dates(evidence_root: Path, envelopes: dict[str, dict[str, Any]]) -> str:
    meta = read_frontmatter(evidence_root)
    start = meta.get("engagement_start", "")
    if start:
        start_date = start[:10]
    else:
        ran_times = [str(e.get("ran_at", ""))[:10] for e in envelopes.values() if e.get("ran_at")]
        start_date = min(ran_times) if ran_times else "unknown"
    end_times = [str(e.get("ran_at", ""))[:10] for e in envelopes.values() if e.get("ran_at")]
    end_date = max(end_times) if end_times else start_date
    if start_date == end_date:
        return start_date
    return f"{start_date} to {end_date}"


def detected_tool_names(
    envelopes: dict[str, dict[str, Any]],
    tools_rows: list[dict[str, Any]],
) -> list[str]:
    platform_labels = {TOOL_LABELS[k] for k in _visible_platform_collectors(envelopes)}
    names: list[str] = []
    for row in tools_rows:
        if row["detected"] and row["tool"] in platform_labels:
            names.append(row["tool"])
    if not names:
        for key in _visible_platform_collectors(envelopes):
            env = envelopes.get(key)
            if env and env.get("platform_detected"):
                names.append(TOOL_LABELS[key])
    cowork_summary = (envelopes.get("cowork") or {}).get("summary") or {}
    if cowork_summary.get("design_used") and "Claude Design" not in names:
        names.append("Claude Design")
    return names


# ─────────────────────────────────────────────────────────────────────────────
# Hero / cover renderers
# ─────────────────────────────────────────────────────────────────────────────


def render_hero_lede(tool_names: list[str], counts: Counter[str]) -> str:
    n_tools = len(tool_names)
    crit = counts.get("critical", 0)
    high = counts.get("high", 0)

    if n_tools == 0:
        tool_part = "No coding agents were detected on this endpoint."
    elif n_tools == 1:
        tool_part = f"{tool_names[0]} is in use on the endpoint."
    else:
        n_word = {2: "Two", 3: "Three", 4: "Four"}.get(n_tools, str(n_tools))
        tool_part = f"{n_word} coding agents are in use on the endpoint."

    if crit:
        sev_part = (
            f"{crit} critical finding{'s' if crit != 1 else ''} need"
            f"{'' if crit != 1 else 's'} action."
        )
    elif high:
        sev_part = f"{high} high-severity findings need review."
    else:
        sev_part = "No critical findings — routine posture work only."

    return f"{tool_part} {sev_part}"


def render_executive_headline(counts: Counter[str]) -> str:
    total = sum(counts.values())
    crit = counts.get("critical", 0)
    high = counts.get("high", 0)
    if crit:
        return (
            f"{total} findings. "
            f"{crit} require{'s' if crit == 1 else ''} action."
        )
    if high:
        return f"{total} findings. {high} high-severity items to review."
    return f"{total} findings recorded. No critical exposure."


def render_executive_sub(envelopes: dict[str, dict[str, Any]], counts: Counter[str]) -> str:
    crit = counts.get("critical", 0)
    detected = [TOOL_LABELS[k] for k in _visible_platform_collectors(envelopes)
                if envelopes.get(k) and envelopes[k].get("platform_detected")]
    detected_list = ", ".join(detected[:-1]) + (" and " + detected[-1] if len(detected) > 1 else (detected[0] if detected else ""))
    if not detected_list:
        detected_list = "No coding agents"
    if crit:
        return (
            f"{detected_list} are in active use. The items below represent durable secret "
            f"exposure, persistent permission state with no prompt, and runtime configuration "
            f"that bypasses sandboxing."
        )
    return f"{detected_list} are in active use. Posture is largely clean — review the medium-tier items below."


def _tool_last_used(key: str, envelopes: dict[str, dict[str, Any]]) -> str:
    """Newest activity date for a tool, from chat-history's discovery block
    (per-data-path `newest` mtimes) or the tool's own summary."""
    disc = ((envelopes.get("chat-history") or {}).get("summary") or {}).get("discovery") or {}

    def newest(*names: str) -> str:
        return max(((disc.get(n) or {}).get("newest") or "" for n in names), default="")

    if key == "claude":
        recorded = str(((envelopes.get(key) or {}).get("summary") or {}).get("wsl_last_activity") or "")
        return max(newest("claude_projects", "claude_wsl"), recorded)
    if key == "codex":
        recorded = str(((envelopes.get("codex") or {}).get("summary") or {}).get("last_used") or "")
        return recorded or newest("codex_sessions")
    if key == "cursor":
        return newest("cursor_projects", "cursor_db")
    if key == "grok":
        return newest("grok_sessions")
    if key == "antigravity":
        recorded = str(((envelopes.get(key) or {}).get("summary") or {}).get("newest_activity") or "")
        return recorded[:10] or newest("antigravity_brain")
    if key == "grok-bot":
        return str(
            ((envelopes.get(key) or {}).get("summary") or {}).get("newest_local_activity")
            or ""
        )
    if key == "cowork":
        return str(((envelopes.get(key) or {}).get("summary") or {}).get("newest_session") or "")
    if key == "vscode":
        # Settings.json mtime is an edit, not use: only chat and agent sessions count.
        recorded = str(((envelopes.get(key) or {}).get("summary") or {}).get("last_activity") or "")
        return recorded or newest("vscode_chat_sessions")
    return ""


def render_cover_status(
    envelopes: dict[str, dict[str, Any]],
    runs_map: dict[str, dict[str, Any]],
    counts: Counter[str],
) -> str:
    """Cover-right evidence status panel."""
    rows: list[tuple[str, str, str, str]] = []
    detected_tools = 0
    not_detected = 0

    for key in PLATFORM_COLLECTORS:
        env = envelopes.get(key)
        label = TOOL_LABELS.get(key, key)
        if not _is_detected(env):
            not_detected += 1
            rows.append((label, "not detected", "-", "-"))
            continue
        detected_tools += 1
        run = runs_map.get(key)
        dur = _duration_sec(run) if run else ""
        duration = dur if dur and dur != "unknown" else "-"
        rows.append((label, "detected", duration, _tool_last_used(key, envelopes) or "unknown"))

    # Codex Desktop (Store app) is an install/launch signal for Codex, not a
    # separate tool, so it does not bump the detected count. Its date is when
    # the app was last opened (log mtimes); the Codex row stays last used.
    codex_summary = (envelopes.get("codex") or {}).get("summary") or {}
    if codex_summary.get("desktop_installed"):
        codex_label = TOOL_LABELS.get("codex", "codex")
        index = next((i + 1 for i, row in enumerate(rows) if row[0] == codex_label), len(rows))
        opened = codex_summary.get("desktop_last_opened") or "unknown"
        rows.insert(index, ("Codex Desktop app", "installed", "-", f"opened {opened}"))

    # Claude Design is not a collector; its usage signal rides in the cowork
    # summary (design window file presence + last-open date).
    cowork_summary = (envelopes.get("cowork") or {}).get("summary") or {}
    if cowork_summary.get("design_used"):
        detected_tools += 1
        rows.append((
            "Claude Design",
            "detected",
            "-",
            cowork_summary.get("last_design_activity") or "unknown",
        ))

    crit = counts.get("critical", 0)
    high = counts.get("high", 0)
    med = counts.get("medium", 0)
    low = counts.get("low", 0)
    show_duration = any(
        measure not in ("", "-", "unknown", "not recorded") for _name, _status, measure, _detail in rows
    )
    row_html = []
    for name, status, measure, detail in rows:
        status_class = "ok" if status in ("detected", "collected", "installed") else "muted"
        duration_cell = f"<td>{_esc(measure)}</td>" if show_duration else ""
        row_html.append(
            f"<tr><td><span class='status-dot {status_class}'></span>{_esc(name)}</td>"
            f"<td>{_esc(status)}</td>"
            f"{duration_cell}"
            f"<td class='date'>{_esc(detail)}</td></tr>"
        )
    duration_head = "<th>Duration</th>" if show_duration else ""

    return f"""      <div class="evidence-panel-body">
        <div class="evidence-metrics">
          <div><span>Detected tools</span><strong>{detected_tools}</strong></div>
          <div><span>Not detected</span><strong>{not_detected}</strong></div>
          <div><span>Findings</span><strong>{sum(counts.values())}</strong></div>
        </div>
        <div class="severity-inline">
          <span class="critical">critical {crit}</span>
          <span>high {high}</span>
          <span>medium {med}</span>
          <span>low {low}</span>
        </div>
        <div class="table-scroll"><table class="evidence-status-table">
          <thead><tr><th>Tool</th><th>Status</th>{duration_head}<th>Last used</th></tr></thead>
          <tbody>{''.join(row_html)}</tbody>
        </table></div>
      </div>"""


def render_cover_terminal(
    envelopes: dict[str, dict[str, Any]],
    runs_map: dict[str, dict[str, Any]],
    customer: str,
    counts: Counter[str],
) -> str:
    """Cover-right terminal block. Whitespace preserved via <pre>."""
    lines: list[str] = []
    lines.append(
        f'<span class="pfx">$</span> .\\aiscan.ps1 all -Briefing'
        + (f' -Customer "{_esc(customer)}"' if customer and customer != "Unknown customer" else "")
    )

    rows: list[tuple[str, str, str]] = []  # (status_cls, name, note)

    # discover
    disc = envelopes.get("discovery")
    if disc:
        disc_summary = _summary_dict(disc)
        tools_n = len(disc_summary.get("tools") or [])
        caps = disc_summary.get("capabilities") or {}
        missing = sorted(k for k, v in caps.items() if not v)
        suffix = f" · {missing[0]}: missing" if missing else ""
        rows.append(("ok", "discover", f"{tools_n} collectors{suffix}" if tools_n else f"preflight only{suffix}"))

    # platform collectors
    for key in PLATFORM_COLLECTORS:
        env = envelopes.get(key)
        if not env or not env.get("platform_detected", True):
            rows.append(("com", key, "not detected"))
            continue
        rules_n = len(env.get("rules") or [])
        run = runs_map.get(key)
        dur = _duration_sec(run) if run else ""
        if rules_n:
            note = f"{rules_n} permission rules"
        elif dur and dur != "unknown":
            note = f"ran in {dur}"
        else:
            note = "local data found"
        rows.append(("ok", key, note))

    # chat-history
    env = envelopes.get("chat-history")
    if env:
        s = env.get("summary") or {}
        files = _as_int(s.get("total_files"))
        hits = _as_int(s.get("secret_hit_files"))
        rows.append(("ok", "chat", f"{files} transcript files; {hits} secret hit{'s' if hits != 1 else ''}"))

    # git-posture
    env = envelopes.get("git-posture")
    if env:
        s = env.get("summary") or {}
        repos = _as_int(s.get("repos_scanned"))
        rows.append(("ok", "git-posture", f"{repos} repos"))

    # cloud-agents (opt-in; absent from offline `all` runs)
    env = envelopes.get("cloud-agents")
    if env:
        s = env.get("summary") or {}
        n = _as_int(s.get("total_agents"))
        state = "ok" if env.get("platform_detected", True) else "com"
        rows.append((state, "cloud-agents", f"{n} agents"))

    # secrets-scan
    env = envelopes.get("secrets-scan")
    if env:
        s = env.get("summary") or {}
        hits = _as_int(s.get("hits"))
        scanner = str(s.get("scanner") or "unknown scanner")
        rows.append(("ok", "secrets", f"{scanner} · {hits} hits"))

    max_name = max((len(name) for _, name, _ in rows), default=0) + 1
    for status_cls, name, note in rows:
        icon = "✓" if status_cls == "ok" else "—"
        icon_cls = "ok" if status_cls == "ok" else "com"
        padded = name.ljust(max_name)
        lines.append(
            f'<span class="{icon_cls}">{icon}</span> {_esc(padded)}<span class="com">{_esc(note)}</span>'
        )

    lines.append("")
    lines.append('<span class="pfx">$</span> build-briefing.py')

    crit = counts.get("critical", 0)
    high = counts.get("high", 0)
    med = counts.get("medium", 0)
    low = counts.get("low", 0)
    sev_line = '<span class="acc">[severity]</span> '
    if crit:
        sev_line += f'<span class="red">crit:{crit}</span> · '
    else:
        sev_line += f'crit:{crit} · '
    sev_line += f'<span class="acc">high:{high}</span> · med:{med} · low:{low}'
    lines.append(sev_line)

    lines.append("")
    lines.append('<span class="pfx">$</span> <span class="term-cursor"></span>')

    body = "\n".join(lines)
    return (
        '<pre style="margin:0;font-family:var(--f-mono);'
        'font-size:12.5px;line-height:1.7;white-space:pre;color:var(--fg-2)">'
        f"{body}"
        "</pre>"
    )


# ─────────────────────────────────────────────────────────────────────────────
# Severity strip + bar
# ─────────────────────────────────────────────────────────────────────────────


def render_severity_bar_segments(counts: Counter[str]) -> str:
    """Horizontal stacked bar — flex segments proportional to count."""
    out = []
    for sev, cls in (("critical", "crit"), ("high", "high"), ("medium", "med"), ("low", "low")):
        n = counts.get(sev, 0)
        if n <= 0:
            continue
        label = sev.upper()[:4] if sev != "medium" else "MED"
        out.append(
            f'        <div class="{cls}" style="flex: {n};">'
            f'<span class="n">{n}</span><span>{label}</span></div>'
        )
    return "\n".join(out) if out else (
        '        <div class="low" style="flex: 1;">'
        '<span class="n">0</span><span>NONE</span></div>'
    )


def render_severity_bar_note(
    counts: Counter[str],
    envelopes: dict[str, dict[str, Any]],
    secret_stats: dict[str, int] | None = None,
) -> str:
    """Right-side annotation on the severity bar."""
    del counts, envelopes
    stats = secret_stats or {}
    hits = _as_int(stats.get("secret_hits"))
    rows = _as_int(stats.get("secret_rows"))
    placeholders = _as_int(stats.get("placeholder_hits"))
    parts: list[str] = []
    if hits and rows and hits != rows:
        parts.append(f"{hits} secret hits grouped into {rows} rows")
    elif hits and rows:
        parts.append(f"{hits} secret hits")
    if placeholders:
        parts.append(f"{placeholders} likely test values labeled low")
    if parts:
        return " · ".join(parts)
    return "see appendix for grouped evidence index"


# ─────────────────────────────────────────────────────────────────────────────
# Risk register (top critical findings as cases)
# ─────────────────────────────────────────────────────────────────────────────


def _revealed_sample_text(finding: dict[str, Any], ctx: "EvidenceContext") -> str:
    """First few raw hit values for a case card when this build shows secrets."""
    values: list[str] = []
    seen: set[str] = set()
    for hit in ctx.hits.hits(finding):
        if hit.get("masked"):
            continue
        value = str(finding_detail._shown_value(hit, ctx) or "").strip()
        if not value or "REDACTED" in value or value in seen:
            continue
        seen.add(value)
        values.append(value)
        if len(values) == 3:
            break
    return ", ".join(values)


def render_risk_register(
    findings: list[dict[str, Any]],
    ctx: "EvidenceContext | None" = None,
) -> str:
    """Numbered case cards for the critical findings (all of them, so the count
    reconciles with the executive strip). When there are none, preview up to 4
    high-severity findings instead."""
    crits = [f for f in findings if str(f.get("severity")) == "critical"]
    pool = crits if crits else [f for f in findings if str(f.get("severity")) == "high"][:4]
    if not pool:
        return (
            '<article class="case">'
            '<p class="case-summary">No critical or high-severity findings recorded.</p>'
            "</article>"
        )

    # Group findings that are the same issue into one card with the affected
    # targets listed, instead of N near-identical cards. First-seen order.
    # Default key is the rule id; a few cross-tool classes (MCP config secrets)
    # collapse across differing ids into one canonical issue.
    CANON_TITLES = {"mcp.config_secret": "MCP server config contains secrets"}

    def _group_key(f: dict[str, Any]) -> str:
        fid = str(f.get("id") or "")
        if ".mcp." in fid and "secret" in fid:
            return "mcp.config_secret"
        return fid or str(f.get("title") or id(f))

    groups: dict[str, list[dict[str, Any]]] = {}
    for f in pool:
        groups.setdefault(_group_key(f), []).append(f)

    chunks: list[str] = []
    # Reconciliation caption when grouping collapsed anything, so the card count
    # is explained against the severity-strip finding count.
    if len(groups) != len(pool):
        sev0 = str(pool[0].get("severity", "critical"))
        n_issue = len(groups)
        chunks.append(
            f'<p class="cases-caption">{len(pool)} {sev0} finding'
            f'{"s" if len(pool) != 1 else ""} across {n_issue} issue'
            f'{"s" if n_issue != 1 else ""}.</p>'
        )

    for i, (gkey, members) in enumerate(groups.items(), start=1):
        f = members[0]
        occurrences = len(members)
        sev = str(f.get("severity", "low"))
        sev_label = sev.upper()
        category = str(f.get("category", "General"))
        title = CANON_TITLES.get(gkey, str(f.get("title", "")))
        sample = _display_redaction_tokens(f.get("sample_redacted") or "")
        if ctx is not None and ctx.reveal:
            shown = _revealed_sample_text(f, ctx)
            if shown:
                sample = shown

        # Per-member rows: (target, evidence ref). Target is the member's sample,
        # or its own title + tool when the sample is secret-suppressed.
        member_rows: list[tuple[str, str]] = []
        seen: set[tuple[str, str]] = set()
        for m in members:
            loc = _display_redaction_tokens(m.get("sample_redacted") or "").strip()
            if not loc:
                mt = str(m.get("title", ""))
                mc = str(m.get("_collector", ""))
                # Trim the boilerplate the group's canonical title already carries.
                if mt.startswith("MCP server "):
                    mt = mt[len("MCP server "):]
                for suf in (" contains secrets", " contain secrets",
                            " contains secret", " contain secret"):
                    if mt.endswith(suf):
                        mt = mt[: -len(suf)]
                        break
                loc = f"{mt} ({mc})" if mc else mt
            if loc.startswith("project:"):
                loc = loc[len("project:"):]
            mref = str(m.get("raw_evidence_ref")
                       or (f"evidence/{m.get('_collector')}.json" if m.get("_collector") else ""))
            row = (loc, mref)
            if loc and row not in seen:
                seen.add(row)
                member_rows.append(row)

        # Column noun for the target, tuned to the group.
        if gkey == "mcp.config_secret":
            target_noun = "Server"
        elif "git" in category.lower():
            target_noun = "Project"
        else:
            target_noun = "Target"

        meta_parts = [category]
        if occurrences == 1 and f.get("_collector"):
            meta_parts.append(f"collector: {f.get('_collector')}")
        meta_html = "<span class='dot-sep'>·</span>".join(
            f"<span>{_esc(p)}</span>" for p in meta_parts
        )

        # A single finding shows its sample as a summary line; a group lists its
        # targets in a per-row table instead.
        if occurrences > 1:
            summary_text = ""
        elif sample and len(sample) < 220:
            summary_text = sample
        else:
            summary_text = "No sample stored for this finding."

        status_cls = "is-crit" if sev == "critical" else "is-active"
        tag_cls = "crit" if sev == "critical" else "high"
        tag_id = f"C{i}"
        occ_tag = f'\n      <span class="tag {tag_cls}">×{occurrences}</span>' if occurrences > 1 else ""
        summary_html = f"\n  <p class=\"case-summary\">{_esc(summary_text)}</p>" if summary_text else ""

        if occurrences > 1:
            rows_html = "".join(
                f"<tr><td>{_esc(t)}</td><td class='mono'>{_esc(r) if r else 'n/a'}</td></tr>"
                for (t, r) in member_rows
            )
            detail_html = (
                '  <table class="case-rows">\n'
                f"    <thead><tr><th>{_esc(target_noun)}</th><th>Evidence</th></tr></thead>\n"
                f"    <tbody>{rows_html}</tbody>\n"
                "  </table>"
            )
        else:
            single_ref = member_rows[0][1] if member_rows else ""
            evn = _as_int((f.get("evidence_count")) or 1, 1)
            detail_html = f"""  <div class="case-grid">
    <div>
      <div class="case-lbl">Category</div>
      <p>{_esc(category)}</p>
    </div>
    <div>
      <div class="case-lbl">Evidence count</div>
      <p>{evn} row{'s' if evn != 1 else ''}</p>
    </div>
    <div>
      <div class="case-lbl">Reference</div>
      <p class="mono">{_esc(single_ref) if single_ref else 'n/a'}</p>
    </div>
  </div>"""

        chunks.append(f"""<article class="case" data-search="{_esc(_finding_search_blob(f))}">
  <div class="case-head">
    <div class="case-num">C{i}</div>
    <div>
      <h3 class="case-title">{_esc(title)}</h3>
      <div class="case-meta">{meta_html}</div>
    </div>
    <div class="status {status_cls}"><span class="status-dot"></span>{_esc(sev)}</div>
  </div>{summary_html}
{detail_html}
  <div class="case-foot">
    <div class="tags">
      <span class="tag {tag_cls}">{_esc(tag_id)}</span>
      <span class="tag">{_esc(category.lower())}</span>{occ_tag}
    </div>
  </div>
</article>""")
    return "\n".join(chunks)


# ─────────────────────────────────────────────────────────────────────────────
# Tools coverage cells
# ─────────────────────────────────────────────────────────────────────────────


def render_coverage_cells(rows: list[dict[str, Any]]) -> str:
    cells: list[str] = []
    for row in rows:
        skipped_cls = " skipped" if not row["detected"] else ""
        det_text = "Detected" if row["detected"] else "Not detected"
        det_cls = "" if row["detected"] else " no"
        status = row["status"]
        status_label = {"ok": "ok", "skipped": "skipped", "error": "error"}.get(status, status)
        if row.get("extra"):
            extra = row["extra"]
        elif not row["detected"]:
            extra = "no local data found"
        elif status == "error":
            extra = "collector error"
        else:
            extra = "local evidence found"
        cells.append(f"""      <div class="cell{skipped_cls}">
        <div class="name">{_esc(row['tool'].lower())}</div>
        <div class="det{det_cls}">{_esc(det_text)}</div>
        <span class="pill {status}">{_esc(status_label)}</span>
        <div class="evidence-label">found</div>
        <div class="ct">{_esc(extra)}</div>
      </div>""")
    return "\n".join(cells)


def render_collection_scope(rows: list[dict[str, Any]]) -> str:
    visible = [row for row in rows if row.get("detected")]
    if not visible:
        return ""
    row_html: list[str] = []
    for row in visible:
        status = str(row.get("status") or "ok")
        status_label = {"ok": "collected", "error": "error", "skipped": "skipped"}.get(status, status)
        evidence = str(row.get("extra") or "local evidence found")
        row_html.append(
            f"<tr><td><strong>{_esc(row.get('tool', ''))}</strong></td>"
            f"<td>{_esc(status_label)}</td>"
            f"<td>{_esc(str(row.get('version') or 'unknown'))}</td>"
            f"<td>{_esc(evidence)}</td></tr>"
        )
    return f"""    <div class="collection-scope">
      <div class="collection-scope-head">
        <h3>Collection scope</h3>
        <p>{len(visible)} collectors produced local evidence. Versions are in the table below.</p>
      </div>
      <div class="table-scroll">
      <table>
        <thead><tr><th>Collector</th><th>Status</th><th>Version</th><th>Evidence volume</th></tr></thead>
        <tbody>{''.join(row_html)}</tbody>
      </table>
      </div>
    </div>"""


def render_tools_sub(rows: list[dict[str, Any]]) -> str:
    n_collectors = sum(1 for r in rows if r["status"] in ("ok", "error"))
    not_detected = [r["tool"] for r in rows if not r["detected"]]
    parts = [
        f"{n_collectors} collector{'s' if n_collectors != 1 else ''} ran against this endpoint.",
        "Each tile shows whether local tool data was found and the primary evidence volume collected.",
        "Collector versions are in the table below."
    ]
    if not_detected:
        if len(not_detected) == 1:
            parts.append(f"{not_detected[0]} was not detected.")
        else:
            parts.append(f"Not detected: {', '.join(not_detected)}.")
    return " ".join(parts)


# ─────────────────────────────────────────────────────────────────────────────
# Findings (tabs + panels)
# ─────────────────────────────────────────────────────────────────────────────


def _finding_search_blob(f: dict[str, Any]) -> str:
    tags = " ".join(f.get("tags") or [])
    return " ".join(
        [
            str(f.get("title", "")),
            _fix_plurals(_display_redaction_tokens(f.get("sample_redacted", ""))),
            tags,
            str(f.get("category", "")),
        ]
    ).lower()


# ─────────────────────────────────────────────────────────────────────────────
# Evidence cards: locations from raw CSVs, path display, opt-in local links
# ─────────────────────────────────────────────────────────────────────────────

_MAX_CSV_ROWS = 5000
_MAX_LOCATIONS = 20
_EXTRA_VALUE_LIMIT = 300
_STD_FINDING_KEYS = frozenset(
    {
        "id", "severity", "category", "title", "evidence_count", "first_seen",
        "last_seen", "sample_redacted", "secret_redacted", "tags", "raw_evidence_ref",
        "file", "path", "filename", "source_file",
    }
)
_WIN_DRIVE_RE = re.compile(r"^[A-Za-z]:[\\/]")
_WIN_UNC_RE = re.compile(r"^\\\\[^\\/]+\\[^\\/]+")
_WSL_MNT_RE = re.compile(r"^/mnt/([A-Za-z])(?:/(.*))?$")


def _pure_path(path: str) -> PureWindowsPath | PurePosixPath | None:
    """Classify an absolute path as Windows (incl. UNC, WSL /mnt) or POSIX."""
    text = str(path or "")
    if not text.strip() or text.startswith("\\\\?\\") or text.startswith("//?/"):
        return None
    wsl = _WSL_MNT_RE.match(text)
    if wsl:
        text = f"{wsl.group(1).upper()}:\\" + (wsl.group(2) or "").replace("/", "\\")
    if _WIN_DRIVE_RE.match(text) or _WIN_UNC_RE.match(text):
        return PureWindowsPath(text)
    if text.startswith("/") and not text.startswith("//"):
        return PurePosixPath(text)
    return None


def local_file_uri(path: str, is_dir: bool = False) -> str | None:
    """file: URI for an absolute local path, or None when it cannot be linked."""
    try:
        pure = _pure_path(path)
        if pure is None:
            return None
        uri = pure.as_uri()
        if is_dir and not uri.endswith("/"):
            uri += "/"
        return uri
    except Exception:
        return None


def local_folder_uri(path: str) -> str | None:
    try:
        pure = _pure_path(path)
        if pure is None:
            return None
        return local_file_uri(str(pure.parent), is_dir=True)
    except Exception:
        return None


def path_has_secret(path: str) -> bool:
    """True when a local path itself holds something that looks like a secret.

    The generic matcher counts "/" as part of a token, so a long absolute
    path such as a macOS per-user temp folder
    (/private/var/folders/<xx>/<hash>/T/...) can match as a whole even though
    no folder or file name is a secret. Each path component is checked on its
    own for that case. Every other matcher still runs on the full path, so a
    match that spans separators keeps the path unlinked.
    """
    text = str(path or "")
    if not text or mask_secrets(text) == text:
        return False
    parts = [part for part in re.split(r"[\\/]+", text) if part]
    if any(mask_secrets(part) != part for part in parts):
        return True
    for secret_type, pattern in _common.SECRET_PATTERNS:
        if secret_type == "generic_secret":
            continue
        for match in pattern.finditer(text):
            if _common._is_plausible_secret(secret_type, match.group(0)):
                return True
    return False


# redact_sample writes either a full mask or prefix...suffix (type). The
# revealed sides are 1-16 characters (at most 32 shown, split in half).
_SAMPLE_FORMAT_RE = re.compile(
    r"(?:.{1,16}\.\.\..{1,16} \([^()]*\)|\*\*\*\*REDACTED:[^*]*\*\*\*\*)"
)
_CLEAN_REL_RE = re.compile(r"[\w.\-]+(?:/[\w.\-]+)*/?")
_ABS_LOOKING_RE = re.compile(
    r"[A-Za-z]:[\\/]|\\\\|file:|(?<![\w:.])/[^/\s]+/[^/\s]*", re.I
)


def _looks_redacted(value: str) -> bool:
    """True only for the exact formats redact_sample writes."""
    return _SAMPLE_FORMAT_RE.fullmatch(value) is not None


def _safe_display_path(text: str) -> str:
    """Display form of a path-bearing string when local links are off."""
    text = str(text or "")
    if not text:
        return text
    if _CLEAN_REL_RE.fullmatch(text) and ".." not in text.split("/"):
        return text
    shown = redact_paths(text)
    if (_pure_path(text) is not None and "<userprofile>" not in shown) or _ABS_LOOKING_RE.search(shown):
        return _hash_path(text)
    return shown


_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9\-]+(?:\.[A-Za-z0-9\-]+)+")
_ENTITY_RE = re.compile(r"[A-Za-z0-9_\-]{1,40}")
_RULE_RE = re.compile(r"[A-Za-z0-9_.\- ]{1,80}")
_EXTRA_KEY_RE = re.compile(r"[A-Za-z0-9_.\-]{1,64}")


def _scrub_user_slug(text: str) -> str:
    """Replace the account name where a tool has folded it into a folder name.

    redact_paths removes the profile path and the bare username. Claude Code
    names a project folder after its path with every separator turned into a
    dash (C--Users-Jane-Doe-code), and Grok percent-encodes it, so a username
    with a space survives there in a different spelling.
    """
    name = _common.USERPROFILE.name
    if len(name) < 3 or not re.search(r"[ ._-]", name):
        return text
    parts = [re.escape(part) for part in re.split(r"[ ._-]+", name) if part]
    if len(parts) < 2:
        return text
    # In the percent-encoded form the name follows %5C or %2F, whose last
    # character is a letter, so that case is allowed for explicitly.
    pattern = (
        r"(?:(?<![A-Za-z0-9])|(?<=%5C)|(?<=%2F))"
        + r"(?:[ ._-]|%20)".join(parts)
        + r"(?![A-Za-z0-9])"
    )
    return re.sub(pattern, "<user>", text, flags=re.IGNORECASE)


def _card_text(text: Any, local_links: bool = False) -> str:
    """Single sink for evidence-derived text shown in cards and hit-file lists."""
    text = mask_secrets(str(text if text is not None else ""))
    text = _EMAIL_RE.sub(lambda m: redact_sample(m.group(0), "EMAIL"), text)
    if not local_links:
        text = _scrub_user_slug(_safe_display_path(text))
    return text


def _clean_score(value: str) -> str:
    try:
        number = float(value)
    except (TypeError, ValueError):
        return ""
    if number != number or number in (float("inf"), float("-inf")):
        return ""
    return f"{number:.3f}".rstrip("0").rstrip(".")


def _read_csv_rows(path: Path) -> list[dict[str, str]]:
    rows: list[dict[str, str]] = []
    try:
        with path.open("r", encoding="utf-8-sig", errors="replace", newline="") as handle:
            for idx, row in enumerate(csv.DictReader(handle)):
                if idx >= _MAX_CSV_ROWS:
                    break
                rows.append(
                    {
                        str(k).strip().lower(): (v if isinstance(v, str) else "")
                        for k, v in row.items()
                        if k is not None
                    }
                )
    except Exception:
        pass
    return rows


class EvidenceContext:
    """Build-time lookups behind the evidence cards (raw CSV locations, path display)."""

    def __init__(
        self,
        evidence_root: Path | str | None,
        local_links: bool = False,
        *,
        reveal: bool = False,
        envelopes: dict[str, dict[str, Any]] | None = None,
    ):
        self.root = Path(evidence_root) if evidence_root else None
        # Showing values is a local-only build, so it always has local paths.
        self.reveal = bool(reveal)
        self.local_links = bool(local_links) or self.reveal
        self.envelopes = envelopes
        self.hits = finding_detail.HitStore(self.root)
        self._secrets: dict[str, list[tuple[str, dict[str, Any]]]] = defaultdict(list)
        self._pii: dict[str, list[dict[str, Any]]] = defaultdict(list)
        if self.root is not None:
            self._load_secrets()
            self._load_pii()

    @staticmethod
    def _line(value: str) -> str:
        value = (value or "").strip()
        return value if value.isascii() and value.isdigit() else ""

    def _load_secrets(self) -> None:
        assert self.root is not None
        for row in _read_csv_rows(self.root / "raw" / "secrets-scan" / "findings.csv"):
            rule = (row.get("rule") or "").strip()
            file = (row.get("file") or "").strip()
            if not rule or not file:
                continue
            if not _RULE_RE.fullmatch(rule):
                rule = "unknown rule"
                index_key = rule
            else:
                index_key = rule_key(rule) or rule.lower()
            sample = (row.get("sample_redacted") or "").strip()
            if sample and sample != rule and not _looks_redacted(sample):
                sample = redact_sample(sample, rule)
            self._secrets[index_key].append(
                (
                    _sample_compact(sample),
                    {"path": file, "line": self._line(row.get("line", "")), "sample": sample},
                )
            )

    def _load_pii(self) -> None:
        assert self.root is not None
        for row in _read_csv_rows(self.root / "raw" / "pii-scan" / "findings.csv"):
            entity = (row.get("entity") or "").strip()
            file = (row.get("file") or "").strip()
            if not entity or not file:
                continue
            shown_entity = entity if _ENTITY_RE.fullmatch(entity) else ""
            if finding_detail.private_source(file):
                sample = ""
            elif "sample_redacted" in row:
                sample = (row.get("sample_redacted") or "").strip()
                if sample and not _looks_redacted(sample):
                    sample = redact_sample(sample, entity)
            else:
                raw = (row.get("sample") or "").strip()
                sample = redact_sample(raw, entity) if raw else ""
            self._pii[entity.lower()].append(
                {
                    "path": file,
                    "line": self._line(row.get("line", "")),
                    "entity": shown_entity,
                    "score": _clean_score((row.get("score") or "").strip()),
                    "sample": sample,
                }
            )

    def locations(self, finding: dict[str, Any]) -> list[dict[str, Any]]:
        found: list[dict[str, Any]] = []
        seen: set[tuple[str, str]] = set()

        def add(loc: dict[str, Any]) -> None:
            key = (str(loc.get("path") or ""), str(loc.get("line") or ""))
            if key in seen or not key[0]:
                return
            seen.add(key)
            found.append(loc)

        file_key = _secret_file_key(finding)
        if file_key:
            add({"path": file_key, "line": ""})
        for path in finding.get("_files") or []:
            if str(path).strip():
                add({"path": str(path).strip(), "line": ""})
        rule = rule_key(str(finding.get("_rule") or ""))
        if rule and rule in self._secrets:
            # Collector-grouped rules are one row for every hit of that rule, so
            # the card lists every file in the CSV, not only the sample's file.
            if finding.get("_rule_grouped"):
                for _compact, loc in self._secrets[rule]:
                    add(dict(loc))
            else:
                members = finding.get("_member_samples") or [finding.get("sample_redacted") or ""]
                wanted = {_sample_compact(str(m)) for m in members}
                for compact, loc in self._secrets[rule]:
                    if compact in wanted:
                        add(dict(loc))
        fid = str(finding.get("id") or "").lower()
        if fid.startswith("pii_scan."):
            candidates = [fid[len("pii_scan."):]]
            candidates += [str(t).lower() for t in (finding.get("tags") or [])]
            for cand in dict.fromkeys(candidates):
                for loc in self._pii.get(cand, []):
                    add(dict(loc))
        return found

    # -- path display -------------------------------------------------------

    def text(self, value: Any) -> str:
        """Evidence-derived text as this build may show it."""
        return _display_redaction_tokens(_card_text(value, self.local_links))

    def _path_is_plain(self, path: str) -> bool:
        """True when the path can be shown, copied, and linked as written.

        A path that itself looks like a secret is masked and gets no link.
        The show-secrets build skips that check: session files are often
        named with a long hex id, and the page already holds real values.
        """
        return self.local_links and (self.reveal or not path_has_secret(path))

    def path_text(self, path: str) -> str:
        path = str(path or "")
        if self.reveal:
            return path
        return _display_redaction_tokens(_card_text(path, self.local_links))

    def path_html(self, path: str, *, label: str | None = None, folder: bool = True) -> str:
        text = _esc(label if label is not None else self.path_text(path))
        if not self._path_is_plain(path):
            return f'<span class="ev-path">{text}</span>'
        return self._with_actions(path, f'<span class="ev-path">{text}</span>', folder=folder)

    def editor_links_html(self, path: str, line: str = "", col: str = "", *, folder: bool = False) -> str:
        """Links that open a local file at a line in VS Code or Cursor.

        Local builds only. Both editors register a <scheme>://file/<path>:<line>:<col>
        handler. Nothing is written when the path cannot be linked.
        """
        path = str(path or "")
        if not self._path_is_plain(path):
            return ""
        uri = local_file_uri(path, is_dir=folder)
        if not uri or not uri.startswith("file:///"):
            return ""
        target = uri[len("file://"):].rstrip("/") if folder else uri[len("file://"):]
        if str(line).isdigit():
            target += f":{line}"
            if str(col).isdigit():
                target += f":{col}"
        return " ".join(
            f'<a class="editor-link" href="{_esc(scheme)}://file{_esc(target)}">{label} ↗</a>'
            for scheme, label in (("vscode", "Open in VS Code"), ("cursor", "Open in Cursor"))
        )

    def _with_actions(self, path: str, inner: str, *, folder: bool = True) -> str:
        parts = [
            inner,
            f'<button type="button" class="copy-path" data-path="{_esc(path)}">Copy path</button>',
        ]
        furi = local_folder_uri(path) if folder else None
        if furi:
            parts.append(
                f'<a class="folder-link" href="{_esc(furi)}" target="_blank" '
                f'rel="noopener">Folder ↗</a>'
            )
        return " ".join(parts)

    def raw_ref_html(self, ref: str) -> str:
        if not self.local_links:
            return f'<span class="ev-path">{_esc(_card_text(ref))}</span>'
        absolute = ref if _pure_path(ref) is not None else (
            str(self.root.resolve() / ref) if self.root is not None else ref
        )
        label = _esc(_card_text(ref, True))
        if path_has_secret(absolute):
            return f'<span class="ev-path">{label}</span>'
        uri = local_file_uri(absolute)
        inner = (
            f'<a class="ev-path" href="{_esc(uri)}" target="_blank" rel="noopener">{label}</a>'
            if uri
            else f'<span class="ev-path">{label}</span>'
        )
        return self._with_actions(absolute, inner)


def _effective_reveal(requested: bool, *, warn: bool = False) -> bool:
    if not redaction_disabled():
        if warn:
            print(
                "-Redact turns off -ShowSecrets; building a briefing without secret values.",
                file=sys.stderr,
            )
        return False
    return bool(requested)


def _effective_local_links(requested: bool) -> bool:
    if requested and not redaction_disabled():
        print(
            "-Redact turns off -LocalLinks; building a shareable briefing without local paths.",
            file=sys.stderr,
        )
        return False
    return bool(requested)


def _truncate(text: str, limit: int = _EXTRA_VALUE_LIMIT) -> str:
    return text if len(text) <= limit else text[: limit - 1] + "…"


_SENSITIVE_KEY_PARTS = (
    "secret", "token", "password", "passwd", "credential", "apikey", "api_key",
    "sample", "match", "raw",
)
_SCALARS = (str, int, float, bool)


def _extra_finding_items(finding: dict[str, Any], ctx: EvidenceContext) -> list[tuple[str, str]]:
    items: list[tuple[str, str]] = []
    for key, value in finding.items():
        if key in _STD_FINDING_KEYS or str(key).startswith("_"):
            continue
        if not _EXTRA_KEY_RE.fullmatch(str(key)):
            continue
        lowered = str(key).lower()
        if not lowered.endswith("_redacted") and any(p in lowered for p in _SENSITIVE_KEY_PARTS):
            continue
        if isinstance(value, _SCALARS):
            text = str(value)
        elif isinstance(value, (list, tuple)) and all(isinstance(v, _SCALARS) for v in value):
            text = ", ".join(str(v) for v in value)
        else:
            items.append((str(key), "(structured value omitted)"))
            continue
        items.append((str(key), _truncate(_card_text(text, ctx.local_links))))
    return items


def _kv(label: str, inner_html: str) -> str:
    return f"<dt>{_esc(label)}</dt><dd>{inner_html}</dd>"


def render_evidence_card(finding: dict[str, Any], ctx: EvidenceContext) -> str:
    links = ctx.local_links
    collector = str(finding.get("_collector") or "")
    meta = [f"id {_card_text(finding.get('id', ''), links)}"]
    if collector:
        meta.append(f"collector {_card_text(collector, links)}")
    tags = [_card_text(t, links) for t in (finding.get("tags") or []) if str(t)]
    if tags:
        meta.append("tags " + ", ".join(tags))
    if finding.get("first_seen"):
        meta.append(f"first seen {_card_text(str(finding['first_seen'])[:19], links)}")
    if finding.get("last_seen"):
        meta.append(f"last seen {_card_text(str(finding['last_seen'])[:19], links)}")
    meta_html = f'<p class="ev-meta">{_esc(" · ".join(meta))}</p>'

    trig: list[str] = []
    sample = _fix_plurals(_display_redaction_tokens(finding.get("sample_redacted") or ""))
    if sample:
        trig.append(_kv("Sample", f"<code>{_esc(sample)}</code>"))
    if finding.get("_rule"):
        rule = _card_text(finding["_rule"], links)
        scanner = _card_text(finding.get("_scanner") or "", links)
        trig.append(_kv("Rule", _esc(f"{rule} ({scanner})" if scanner else rule)))
    fid = str(finding.get("id") or "")
    if fid.lower().startswith("pii_scan."):
        trig.append(_kv("Entity", _esc(_card_text(fid[len("pii_scan."):].upper(), links))))
    members = _as_int(finding.get("_grouped_members"))
    if members > 1:
        trig.append(_kv("Grouped", _esc(f"{members} scanner rows with the same rule")))
    if finding.get("_placeholder_reason"):
        trig.append(_kv("Placeholder reason", _esc(_card_text(finding["_placeholder_reason"], links))))
    for key, text in _extra_finding_items(finding, ctx):
        trig.append(_kv(key, f"<code>{_esc(text)}</code>"))

    raw_ref = str(finding.get("raw_evidence_ref") or "")
    # What to do comes first: it is what the reader opened the row for.
    guidance_html = finding_detail.render_guidance(finding)
    hits = ctx.hits.hits(finding)
    repo_rows = ctx.hits.repo_rows(finding)
    hits_html = finding_detail.render_hits(
        finding, hits, ctx, raw_ref or f"raw/{collector}/"
    ) or finding_detail.render_repo_rows(repo_rows, ctx)
    rules_html = finding_detail.render_rules(
        finding_detail.related_rules(finding, ctx.envelopes), ctx
    )
    # Per-hit rows replace the plain file list; without them it is still shown.
    locs = [] if hits_html else ctx.locations(finding)
    if not (trig or locs or raw_ref or hits_html):
        none_html = "" if rules_html else '<p class="ev-none">No detail recorded by this collector.</p>'
        return f'<div class="ev-card">{meta_html}{none_html}{guidance_html}{rules_html}</div>'

    sections = [meta_html, guidance_html]
    if trig:
        sections.append(
            f'<div class="ev-sec"><h4>What triggered it</h4><dl class="ev-kv">{"".join(trig)}</dl></div>'
        )
    sections.append(hits_html)
    sections.append(rules_html)
    if locs:
        items = []
        for loc in locs[:_MAX_LOCATIONS]:
            bits = [ctx.path_html(str(loc["path"]))]
            if loc.get("line"):
                bits.append(f'<span class="ev-line">line {_esc(loc["line"])}</span>')
            if loc.get("entity") and _ENTITY_RE.fullmatch(str(loc["entity"])):
                bits.append(f'<span class="ev-line">{_esc(_card_text(loc["entity"], links))}</span>')
            if loc.get("score") and _clean_score(str(loc["score"])):
                bits.append(f'<span class="ev-line">score {_esc(_clean_score(str(loc["score"])))}</span>')
            if loc.get("sample"):
                bits.append(f'<code>{_esc(_display_redaction_tokens(_card_text(loc["sample"], links)))}</code>')
            items.append(f"<li>{' '.join(bits)}</li>")
        more = ""
        if len(locs) > _MAX_LOCATIONS:
            where = raw_ref or (f"raw/{collector}/" if collector else "raw/")
            where = _card_text(where, links)
            more = f'<p class="ev-more">+{len(locs) - _MAX_LOCATIONS} more in {_esc(where)}</p>'
        sections.append(
            f'<div class="ev-sec"><h4>Where</h4><ul class="ev-locs">{"".join(items)}</ul>{more}</div>'
        )
    ref = raw_ref or (f"evidence/{collector}.json" if collector else "")
    if ref:
        sections.append(f'<div class="ev-sec"><h4>Raw evidence</h4><p>{ctx.raw_ref_html(ref)}</p></div>')
    return f'<div class="ev-card">{"".join(sections)}</div>'


def _short_sample(sample: str, limit: int = 96) -> str:
    text = sample.strip()
    if len(text) <= limit:
        return text
    return text[: limit - 3].rstrip() + "..."


def _finding_dom_id(finding: dict[str, Any], index: int) -> str:
    raw = str(finding.get("id") or f"row-{index}")
    slug = re.sub(r"[^a-zA-Z0-9_-]+", "-", raw).strip("-") or f"row-{index}"
    return f"finding-{index}-{slug}"


def render_findings_section(
    findings: list[dict[str, Any]],
    *,
    evidence_root: Path | str | None = None,
    local_links: bool = False,
    ctx: EvidenceContext | None = None,
    reveal: bool = False,
    envelopes: dict[str, dict[str, Any]] | None = None,
) -> tuple[str, str]:
    if ctx is None:
        ctx = EvidenceContext(evidence_root, local_links, reveal=reveal, envelopes=envelopes)
    by_category: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for f in findings:
        cat = str(f.get("category") or "General Tooling")
        by_category[cat].append(f)

    categories = [c for c in EXPOSURE_CATEGORIES if c in by_category]
    for cat in sorted(by_category.keys()):
        if cat not in categories:
            categories.append(cat)

    if not categories:
        return "", '<div class="panel"><p>No findings recorded.</p></div>'

    tabs = []
    panels = []
    for idx, cat in enumerate(categories):
        slug = re.sub(r"[^a-z0-9]+", "-", cat.lower()).strip("-")
        active = " active" if idx == 0 else ""
        count = len(by_category[cat])
        selected = "true" if idx == 0 else "false"
        tab_index = "0" if idx == 0 else "-1"
        tabs.append(
            f'<button type="button" class="tab-btn{active}" role="tab" id="findings-tab-{slug}" '
            f'aria-controls="findings-panel-{slug}" aria-selected="{selected}" tabindex="{tab_index}" '
            f'data-tab="{slug}" data-label="{_esc(cat)}">'
            f'{_esc(cat)}<span class="ct">{count}</span></button>'
        )
        rows = []
        for offset, f in enumerate(by_category[cat]):
            sev = _severity_class(f.get("severity", "low"))
            blob = _esc(_finding_search_blob(f))
            sample = _fix_plurals(_display_redaction_tokens(f.get("sample_redacted") or ""))
            files: list[str] = []
            for loc in ctx.locations(f):
                shown = ctx.path_text(str(loc["path"]))
                if shown not in files:
                    files.append(shown)
            if sample:
                sample_html = f"<code>{_esc(_short_sample(sample))}</code>"
            elif files:
                noun = "file" if len(files) == 1 else "files"
                sample_html = f"<span class='mono'>{len(files)} {noun}</span>"
            else:
                sample_html = "<span class='mono' style='color:var(--fg-4)'>n/a</span>"
            last_seen = (f.get("last_seen") or "")[:10] or "n/a"
            dom_id = _finding_dom_id(f, idx * 1000 + offset)
            title = _esc(f.get("title", ""))
            rows.append(
                f'<tr class="frow" data-search="{blob}">'
                f'<td class="sev" data-label="Severity"><span class="pill {sev}">{_esc(sev)}</span></td>'
                f'<td class="title" data-label="Title">'
                f'<button type="button" class="finding-toggle" aria-expanded="false" aria-controls="{dom_id}">'
                f'<span class="chevron" aria-hidden="true"></span>'
                f'<span class="finding-title">{title}</span></button></td>'
                f'<td class="num meta" data-label="Evidence">{_as_int((f.get("evidence_count")) or 1, 1)}</td>'
                f'<td class="mono date meta" data-label="Last seen">{_esc(last_seen)}</td>'
                f'<td class="sample meta" data-label="Sample">{sample_html}</td>'
                f"</tr>"
                f'<tr class="fdetail" id="{dom_id}" hidden>'
                f'<td colspan="5"><div class="ev-panel">{render_evidence_card(f, ctx)}'
                f'<div class="ev-collapse-bar"><button type="button" class="ev-collapse">Collapse</button></div>'
                f"</div></td></tr>"
            )
        panels.append(
            f'<div class="tab-panel{active}" role="tabpanel" id="findings-panel-{slug}" '
            f'aria-labelledby="findings-tab-{slug}" data-tab="{slug}">'
            f'<div class="findings-tools">'
            f'<button type="button" class="expand-all" aria-pressed="false">Expand all</button>'
            f"</div>"
            f'<div class="table-wrap findings-table"><table class="findings">'
            f"<colgroup><col class='col-sev'><col class='col-title'><col class='col-evidence'>"
            f"<col class='col-seen'><col class='col-sample'></colgroup>"
            f"<thead><tr><th>Severity</th><th>Title</th>"
            f"<th>Evidence</th><th>Last seen</th>"
            f"<th>Sample</th></tr></thead>"
            f"<tbody>{''.join(rows)}"
            f'<tr class="filter-empty" hidden><td colspan="5">No findings match this search.</td></tr>'
            f"</tbody></table></div></div>"
        )
    return "\n".join(tabs), "\n".join(panels)


# ─────────────────────────────────────────────────────────────────────────────
# Permissions (per-platform: stat strip + rule group)
# ─────────────────────────────────────────────────────────────────────────────


def _rule_display(rule: dict[str, Any]) -> str:
    text = rule.get("rule") or rule.get("command_or_tool_redacted") or ""
    if text.startswith("Bash(") and text.endswith(")"):
        return _prefix_rule_display(rule, _compact_command_text(text[5:-1]))
    if text.startswith("PowerShell(") and text.endswith(")"):
        return _prefix_rule_display(rule, _compact_command_text(text[11:-1]))
    if text.startswith("[") and text.endswith("]"):
        try:
            parsed = ast.literal_eval(text)
        except (SyntaxError, ValueError):
            parsed = None
        if isinstance(parsed, list):
            parts = [str(part) for part in parsed if part not in (None, "")]
            if parts:
                return _prefix_rule_display(rule, _compact_command_text(" ".join(parts)))
    return _prefix_rule_display(rule, _compact_command_text(str(text)))


def _prefix_rule_display(rule: dict[str, Any], text: str) -> str:
    if rule.get("source_kind") not in ("session_event", "session_prefix"):
        return text
    if not text or text.endswith("*"):
        return text
    return f"{text} *"


def _compact_command_text(text: str, limit: int = 180) -> str:
    compact = str(text).replace("\\\\", "\\").strip()
    home = str(_common.USERPROFILE)
    if home:
        compact = compact.replace(home, "%USERPROFILE%")
    compact = re.sub(
        r"C:\\WINDOWS\\System32\\WindowsPowerShell\\v1\.0\\powershell\.exe",
        "powershell.exe",
        compact,
        flags=re.I,
    )
    compact = re.sub(
        r"^<path#[0-9a-f]+>\s+-Command\b",
        "powershell.exe -Command",
        compact,
        flags=re.I,
    )
    compact = re.sub(
        r"%USERPROFILE%\\\.cache\\codex-runtimes\\\S*?\\node\\bin\\node(?:\.exe)?",
        "node.exe",
        compact,
        flags=re.I,
    )
    compact = re.sub(r"\s+", " ", compact)
    if len(compact) > limit:
        return compact[: limit - 3].rstrip() + "..."
    return compact


def _scope_list_items(
    rules: list[dict[str, Any]],
    limit: int = 16,
    trim_scope_prefix: bool = False,
) -> tuple[str, int]:
    labels = set()
    for rule in rules:
        label = _scope_label_display(
            str(rule.get("scope", "")),
            str(rule.get("scope_label_redacted", "")),
        )
        if trim_scope_prefix:
            label = re.sub(r"^(user|project|workspace):", "", label)
        labels.add(label)
    labels = sorted(labels)
    labels = [label for label in labels if label]
    shown = labels[:limit]
    return "".join(f"<li><code>{_esc(label)}</code></li>" for label in shown), max(0, len(labels) - len(shown))


def _render_codex_allow_rules_summary(platform: str, rules: list[dict[str, Any]]) -> str:
    allow_rules = [
        r for r in rules
        if r.get("decision") == "allow" and r.get("rule_type") != "mcp_tool"
    ]
    if not allow_rules:
        return ""

    trusted_rules = [r for r in allow_rules if str(r.get("rule")) == "trust_level=trusted"]
    session_rules = [
        r for r in allow_rules
        if r.get("source_kind") in ("session_event", "session_prefix")
    ]
    other_config_rules = [
        r for r in allow_rules
        if r not in trusted_rules and r not in session_rules
    ]

    cards: list[str] = []
    if trusted_rules:
        trust_lis, trust_overflow = _scope_list_items(trusted_rules, limit=18, trim_scope_prefix=True)
        more = f" +{trust_overflow} more" if trust_overflow else ""
        cards.append(f"""        <div class="codex-surface-card">
          <div class="allow-source-head">
            <h5>Trusted project workspaces</h5>
            <span>{len(trusted_rules)} entries - config.toml</span>
          </div>
          <p class="surface-note">Configured Codex projects with <code>trust_level=trusted</code>. This records workspace trust, not blanket command approval.</p>
          <ul class="rule-list compact">{trust_lis}</ul>
          <div class="more">evidence/{platform}.json{_esc(more)}</div>
        </div>""")

    if session_rules:
        by_source: dict[str, list[dict[str, Any]]] = defaultdict(list)
        for rule in session_rules:
            by_source[_rule_source_label(rule)].append(rule)
        session_blocks: list[str] = []
        for source, items in sorted(by_source.items(), key=lambda item: item[0].lower()):
            commands = sorted({_rule_display(r) for r in items if _rule_display(r)})
            shown = commands[:12]
            overflow = len(commands) - len(shown)
            command_lis = "".join(f"<li><code>{_esc(command)}</code></li>" for command in shown)
            more_parts = []
            if overflow > 0:
                more_parts.append(f"+{overflow} more")
            more_parts.append(f"{len(items)} entries")
            session_blocks.append(f"""            <div class="rule-subgroup">
              <div class="rule-subgroup-head"><h5>{_esc(source)}</h5><span>{_esc(' - '.join(more_parts))}</span></div>
              <ul class="rule-list compact">{command_lis}</ul>
            </div>""")
        cards.append(f"""        <div class="codex-surface-card">
          <div class="allow-source-head">
            <h5>Previously approved command prefixes</h5>
            <span>{len(session_rules)} entries - session history</span>
          </div>
          <p class="surface-note">Command prefixes observed in approval history or session snapshots. These show what has been permitted before; they are separate from project trust and MCP registration.</p>
          {''.join(session_blocks)}
          <div class="more">evidence/{platform}.json</div>
        </div>""")

    if other_config_rules:
        commands = sorted({_rule_display(r) for r in other_config_rules if _rule_display(r)})
        command_lis = "".join(f"<li><code>{_esc(command)}</code></li>" for command in commands[:12])
        overflow = max(0, len(commands) - 12)
        more = f" +{overflow} more" if overflow else ""
        cards.append(f"""        <div class="codex-surface-card">
          <div class="allow-source-head">
            <h5>Other config grants</h5>
            <span>{len(other_config_rules)} entries - config.toml</span>
          </div>
          <ul class="rule-list compact">{command_lis}</ul>
          <div class="more">evidence/{platform}.json{_esc(more)}</div>
        </div>""")

    return f"""<div class="allow-summary">
        <div class="rule-group-head">
          <h4>Codex permission surface</h4>
          <span class="meta">{len(allow_rules)} non-MCP entries</span>
        </div>
        <div class="codex-surface-grid">{''.join(cards)}</div>
      </div>"""


def _mcp_rule_parts(rule: dict[str, Any]) -> tuple[str, str | None]:
    text = str(rule.get("rule") or rule.get("command_or_tool_redacted") or "")
    if text.startswith("mcp__"):
        if rule.get("platform") == "antigravity":
            return text[5:], None
        parts = text.split("__")
        server = parts[1] if len(parts) > 1 and parts[1] else text
        tool = parts[2] if len(parts) > 2 and parts[2] else None
        return server, tool
    return text, None


def _rule_source_label(rule: dict[str, Any]) -> str:
    settings_source = str(rule.get("settings_source") or "").strip()
    if settings_source:
        return settings_source
    source_kind = str(rule.get("source_kind") or "").strip()
    labels = {
        "user_config": "user config",
        "project_config": "project config",
        "session_event": "approval prompts",
        "session_prefix": "approved-prefix snapshot",
    }
    return labels.get(source_kind, "-")


def _mcp_scope_display(rule: dict[str, Any]) -> str:
    """Human scope for MCP table rows. Prefer settings_source over opaque IDs."""
    src = _rule_source_label(rule)
    by_source = {
        "shared mcp.json": "user (shared)",
        "user mcp.json": "user",
        "appdata mcp.json": "user (appdata)",
        "project mcp.json": "project",
        "state.vscdb approvedProjectMcpServers": "project approval",
        "state.vscdb knownServerIds": "runtime known",
        "events.jsonl mcp_config_resolved": "runtime",
        "config.toml mcp_servers": "user config",
        "config.toml permission": "user config",
        "project config.toml": "project",
    }
    if src in by_source:
        return by_source[src]
    scope = _scope_label_display(
        str(rule.get("scope", "")),
        str(rule.get("scope_label_redacted", "")),
    )
    return scope or "unknown scope"


def _render_mcp_summary(platform: str, rules: list[dict[str, Any]]) -> str:
    mcp_rules = [r for r in rules if r.get("rule_type") == "mcp_tool"]
    if not mcp_rules:
        return ""

    server_rows: dict[tuple[str, str], dict[str, Any]] = {}
    any_tools = False
    for rule in mcp_rules:
        server, tool = _mcp_rule_parts(rule)
        scope = _mcp_scope_display(rule)
        info = server_rows.setdefault(
            (server, scope),
            {
                "tools": set(),
                "registered": 0,
                "sources": set(),
            },
        )
        if tool:
            info["tools"].add(tool)
            any_tools = True
        else:
            info["registered"] += 1
        info["sources"].add(_rule_source_label(rule))

    rows = []
    unique_servers = {server for server, _scope in server_rows}
    for (server, scope), info in sorted(
        server_rows.items(),
        key=lambda item: (item[0][0].lower(), item[0][1].lower()),
    ):
        tool_count = len(info["tools"])
        registered = int(info["registered"])
        state_parts = []
        if tool_count:
            state_parts.append(f"{tool_count} explicit tool allow{'s' if tool_count != 1 else ''}")
        if registered:
            state_parts.append("server registered")
        state_text = " + ".join(state_parts) if state_parts else "recorded"
        sources = ", ".join(sorted(info["sources"]))
        tool_cell = (
            f"<td class='num'>{tool_count if tool_count else '-'}</td>"
            if any_tools
            else ""
        )
        rows.append(
            f"<tr><td><code>{_esc(server)}</code></td>"
            f"<td class='mono'>{_esc(scope)}</td>"
            f"{tool_cell}"
            f"<td>{_esc(state_text)}</td>"
            f"<td class='mono'>{_esc(sources)}</td>"
            f"</tr>"
        )

    tool_header = "<th>Explicit tool allows</th>" if any_tools else ""
    return f"""<div class="mcp-summary">
        <div class="rule-group-head">
          <h4>MCP servers and allowed tools</h4>
          <span class="meta">{len(unique_servers)} server{'s' if len(unique_servers) != 1 else ''} - {len(server_rows)} scoped row{'s' if len(server_rows) != 1 else ''}</span>
        </div>
        <table class="mcp-table">
          <thead><tr><th>Server</th><th>Scope</th>{tool_header}<th>Evidence</th><th>Source</th></tr></thead>
          <tbody>{''.join(rows)}</tbody>
        </table>
      </div>"""


def _render_allow_rules_summary(platform: str, rules: list[dict[str, Any]]) -> str:
    if platform == "codex":
        return _render_codex_allow_rules_summary(platform, rules)

    allow_rules = [
        r for r in rules
        if r.get("decision") == "allow" and r.get("rule_type") != "mcp_tool"
    ]
    if not allow_rules:
        return ""

    groups: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
    for rule in allow_rules:
        scope = _scope_label_display(
            str(rule.get("scope", "")),
            str(rule.get("scope_label_redacted", "")),
        ) or "unknown scope"
        groups[(_rule_source_label(rule), scope)].append(rule)

    cards: list[str] = []
    for (source, scope), items in sorted(
        groups.items(),
        key=lambda item: (item[0][0].lower(), item[0][1].lower()),
    ):
        category_counts = Counter(str(r.get("exposure_category", "General Tooling")) for r in items)
        cat_html = "".join(
            f"<span>{_esc(cat)} <b>{count}</b></span>"
            for cat, count in category_counts.most_common()
        )
        commands = sorted({_rule_display(r) for r in items if _rule_display(r)})
        shown = commands[:12]
        overflow = len(commands) - len(shown)
        rule_lis = "".join(f"<li><code>{_esc(command)}</code></li>" for command in shown)
        more_parts = []
        if overflow > 0:
            more_parts.append(f"+{overflow} more")
        more_parts.append(f"evidence/{platform}.json")
        more_html = f"<div class='more'>{_esc(' - '.join(more_parts))}</div>"
        source_title = source if source != "-" else "Recorded source"
        cards.append(f"""        <div class="allow-source">
          <div class="allow-source-head">
            <h5>{_esc(source_title)}</h5>
            <span>{len(items)} allow rule{'s' if len(items) != 1 else ''} - {_esc(scope)}</span>
          </div>
          <div class="allow-cats">{cat_html}</div>
          <ul class="rule-list compact">{rule_lis}</ul>
          {more_html}
        </div>""")

    return f"""<div class="allow-summary">
        <div class="rule-group-head">
          <h4>Configured command allow rules</h4>
          <span class="meta">{len(allow_rules)} non-MCP allow rule{'s' if len(allow_rules) != 1 else ''}</span>
        </div>
        <div class="allow-source-grid">{''.join(cards)}</div>
      </div>"""


def _render_claude_mode_history(chat_sum: dict[str, Any]) -> str:
    mode_rows = [
        ("plan", "Plan mode"),
        ("auto", "Auto mode"),
        ("accept_edits", "Accept edits"),
        ("default", "Default"),
        ("bypass_permissions", "Bypass permissions"),
    ]
    cells: list[str] = []
    for key, label in mode_rows:
        count = _as_int(chat_sum.get(f"claude_permission_mode_{key}"))
        if count:
            cells.append(
                f"<div class='mode-chip'><span>{_esc(label)}</span><strong>{count}</strong></div>"
            )

    permission_responses = _as_int(
        chat_sum.get("claude_granted_permission_responses")
        or chat_sum.get("claude_approval_events")
       )
    if permission_responses:
        cells.append(
            f"<div class='mode-chip'><span>Granted permission responses</span><strong>{permission_responses}</strong></div>"
        )

    total = _as_int(chat_sum.get("claude_permission_mode_events_total"))
    if not cells and not total:
        return ""

    meta = f"{total} mode-tagged event{'s' if total != 1 else ''} - chat-history evidence"
    return f"""<div class="mode-summary">
        <div class="rule-group-head">
          <h4>Claude mode history</h4>
          <span class="meta">{_esc(meta)}</span>
        </div>
        <p class="surface-note">Mode tags are observed Claude session states in JSONL history. Local transcripts do not provide a reliable approval-click audit trail; use Claude Code OTEL <code>tool_decision</code> telemetry to distinguish user-click accepts, rejections, and config-rule decisions.</p>
        <div class="mode-grid">{''.join(cells)}</div>
      </div>"""


def _render_telemetry_summary(platform: str, summary: dict[str, Any]) -> str:
    """Telemetry-export card: what the tool's local config says it sends where."""
    if platform == "codex":
        if not summary.get("otel_log_user_prompt_configured"):
            return ""
        title = "Codex telemetry export"
        dest = sanitize_text(str(summary.get("otel_exporter_destination") or "").strip())
        protocol = sanitize_text(str(summary.get("otel_exporter_protocol") or "").strip())
        transport = "OTEL"
        if protocol:
            transport = f"OTEL/{protocol}"
        chips = [
            ("Source", "Codex OTEL (user prompts)"),
            ("Transport", transport),
            ("Status", "user-prompt export on"),
        ]
        if dest:
            chips.insert(2, ("Endpoint", dest))
        headers = bool(summary.get("otel_exporter_headers_configured"))
        meta = "from config.toml"
        if headers:
            meta = f"{meta} · headers configured"
        note = (
            "Codex is configured to export user prompts over OTEL. Prompt text leaves the "
            "endpoint for the configured destination; verify that destination is one you control."
        )
    elif platform == "claude":
        if not summary.get("otel_enabled"):
            return ""
        title = "Claude Code telemetry export"
        dest = sanitize_text(str(summary.get("otel_destination") or "").strip())
        protocol = sanitize_text(str(summary.get("otel_protocol") or "").strip())
        transport = "OTLP"
        if protocol:
            transport = f"OTLP/{protocol}"
        chips = [
            ("Source", "Claude Code OTLP"),
            ("Transport", transport),
            ("Status", "configured"),
        ]
        if dest:
            chips.insert(2, ("Endpoint", dest))
        headers = bool(summary.get("otel_headers_configured"))
        sources = summary.get("otel_sources") or []
        meta = ", ".join(str(s) for s in sources) or "local environment"
        if headers:
            meta = f"{meta} · headers configured"
        note = (
            "Claude Code native OTLP telemetry is enabled and pointed at the endpoint above. "
            "If you run a collector there, its tool_decision events are the reliable source for "
            "approval attribution: user-click accepts, rejections, and config-rule decisions."
        )
    else:
        return ""

    chip_parts = []
    for label, value in chips:
        value_text = str(value)
        chip_parts.append(
            f"<div class='mode-chip route-chip'><span>{_esc(label)}</span>"
            f"<strong>{_esc(value_text)}</strong></div>"
        )
    chip_html = "".join(chip_parts)
    return f"""<div class="telemetry-summary">
        <div class="rule-group-head">
          <h4>{_esc(title)}</h4>
          <span class="meta">{_esc(meta)}</span>
        </div>
        <p class="surface-note">{_esc(note)}</p>
        <div class="mode-grid">{chip_html}</div>
      </div>"""


def _render_cursor_state_summary(summary: dict[str, Any]) -> str:
    if not summary:
        return ""
    chips = [
        ("Registered MCP", str(_as_int(summary.get("mcp_registered")))),
        ("Approved project MCP", str(_as_int(summary.get("approved_project_mcp_servers")))),
        ("Known MCP (runtime)", str(_as_int(summary.get("known_mcp_servers")))),
        ("Unmatched known", str(_as_int(summary.get("known_mcp_unmatched")))),
        ("Approval-like events", str(_as_int(summary.get("permission_events")))),
        ("Auto-accept workspaces", str(_as_int(summary.get("composer_auto_accept_workspaces")))),
    ]
    if summary.get("agent_autorun_default_attempted"):
        chips.append(("Agent autorun default", "attempted"))
    # Run mode and allowlists from the IDE state blob and the Agent CLI config.
    if summary.get("ide_run_mode"):
        chips.append(("IDE run mode", str(summary.get("ide_run_mode"))))
    full_auto = summary.get("ide_full_auto_modes") or []
    if isinstance(full_auto, list) and full_auto:
        chips.append(("Full auto-run modes", ", ".join(str(m) for m in full_auto[:4])))
    if "ide_allowlist_count" in summary:
        chips.append(("IDE command allowlist", str(_as_int(summary.get("ide_allowlist_count")))))
    if summary.get("cli_config_present"):
        chips.append(("CLI approvalMode", str(summary.get("cli_approval_mode") or "unset")))
        chips.append(("CLI allow / deny", f"{_as_int(summary.get('cli_allow_count'))} / {_as_int(summary.get('cli_deny_count'))}"))
    chip_html = "".join(
        f"<div class='mode-chip'><span>{_esc(label)}</span><strong>{_esc(value)}</strong></div>"
        for label, value in chips
    )
    note = (
        "The MCP table lists registrations from mcp.json plus project approvals. "
        "Known (runtime) counts servers Cursor has seen in state.vscdb; unmatched known "
        "servers have no local mcp.json row. Local state cannot reconstruct every clicked "
        "approval as a reusable command allow-list."
    )
    return f"""<div class="telemetry-summary">
        <div class="rule-group-head">
          <h4>Cursor local permission state</h4>
          <span class="meta">mcp.json + cli-config.json + state.vscdb + agent transcripts</span>
        </div>
        <p class="surface-note">{_esc(note)}</p>
        <div class="mode-grid">{chip_html}</div>
      </div>"""


def _format_byte_size(n: int) -> str:
    value = float(max(0, _as_int(n)))
    for unit in ("B", "KB", "MB", "GB"):
        if value < 1024 or unit == "GB":
            if unit == "B":
                return f"{int(value)} {unit}"
            return f"{value:.1f} {unit}"
        value /= 1024
    return f"{int(n)} B"


def _render_grok_state_summary(summary: dict[str, Any]) -> str:
    if not summary:
        return ""
    mode = str(summary.get("permission_mode") or "unset")
    yolo = "yes" if summary.get("yolo") else "no"
    models = summary.get("model_distribution") or {}
    if isinstance(models, dict) and models:
        top = sorted(models.items(), key=lambda kv: (-_as_int(kv[1]), str(kv[0])))[:3]
        model_text = ", ".join(f"{name} ({count})" for name, count in top)
    else:
        model_text = "none"
    chips = [
        ("Permission mode", mode),
        ("Yolo", yolo),
        ("Sessions", str(_as_int(summary.get("session_count")))),
        ("Messages", str(_as_int(summary.get("total_messages")))),
        ("Tool calls", str(_as_int(summary.get("total_tool_calls")))),
        ("Transcript size", _format_byte_size(_as_int(summary.get("transcript_bytes")))),
        ("Models", model_text),
        ("Prompt-history cwds", str(_as_int(summary.get("cwd_groups_with_prompt_history")))),
        ("Runtime MCP", str(_as_int(summary.get("mcp_runtime_servers")))),
        ("Config MCP", str(_as_int(summary.get("mcp_servers")))),
    ]
    small_attr = ' class="small-value"'
    chip_html = "".join(
        f"<div class='mode-chip'><span>{_esc(label)}</span>"
        f"<strong{small_attr if len(str(value)) > 24 else ''}>{_esc(value)}</strong></div>"
        for label, value in chips
    )
    note = (
        "Inventory from config.toml, session summary/signals, and events.jsonl MCP "
        "resolution. Chat history and updates.jsonl content stay out of evidence. "
        "always-approve / yolo means tool use is not prompted."
    )
    return f"""<div class="telemetry-summary">
        <div class="rule-group-head">
          <h4>Grok Build local permission state</h4>
          <span class="meta">config.toml + sessions + events.jsonl</span>
        </div>
        <p class="surface-note">{_esc(note)}</p>
        <div class="mode-grid">{chip_html}</div>
      </div>"""


def _render_antigravity_state_summary(summary: dict[str, Any]) -> str:
    if not summary:
        return ""
    chips = [
        ("Tool permission", str(summary.get("tool_permission") or "unset")),
        ("Agent mode", str(summary.get("agent_mode") or "default")),
        ("Outside workspace", "yes" if summary.get("allow_non_workspace_access") else "no"),
        ("Sandbox setting", "enabled" if summary.get("terminal_sandbox_enabled") else "not enabled"),
        ("Artifact review", str(summary.get("artifact_review_policy") or "unset")),
        ("Conversations", str(_as_int(summary.get("conversation_count")))),
        ("Steps", str(_as_int(summary.get("total_steps")))),
        ("Transcript size", _format_byte_size(_as_int(summary.get("transcript_bytes")))),
        ("Prompt-history records", str(_as_int(summary.get("prompt_history_records")))),
        ("Account type", str(summary.get("account_type") or "unknown")),
        ("MCP servers", str(_as_int(summary.get("mcp_servers")))),
        ("Plugins on / off", f"{_as_int(summary.get('plugins_enabled'))} / {_as_int(summary.get('plugins_disabled'))}"),
        ("Hook commands", str(_as_int(summary.get("hook_commands")))),
        ("Plugin sidecars", str(_as_int(summary.get("plugin_sidecars")))),
    ]
    small_attr = ' class="small-value"'
    chip_html = "".join(
        f"<div class='mode-chip'><span>{_esc(label)}</span>"
        f"<strong{small_attr if len(str(value)) > 24 else ''}>{_esc(value)}</strong></div>"
        for label, value in chips
    )
    note = (
        "Inventory from the agy settings.json, the shared ~/.gemini/config MCP and plugin files, "
        "conversation_summaries.db, and the brain folders. Conversation text, titles and prompts "
        "stay out of evidence. Deny rules override ask rules, which override allows and execution defaults. "
        "With agentMode unspecified, recent versions can start in auto mode where available."
    )
    return f"""<div class="telemetry-summary">
        <div class="rule-group-head">
          <h4>Antigravity CLI local permission state</h4>
          <span class="meta">settings.json + mcp_config.json + conversations</span>
        </div>
        <p class="surface-note">{_esc(note)}</p>
        <div class="mode-grid">{chip_html}</div>
      </div>"""


def _render_claude_wsl_summary(summary: dict[str, Any]) -> str:
    """Claude Code homes found inside running WSL distros (claude 1.5.0+)."""
    homes = summary.get("wsl_homes")
    if not isinstance(homes, list) or not homes:
        return ""
    blocks = []
    for home in homes:
        if not isinstance(home, dict):
            continue
        chips = [
            ("Distro", str(home.get("distro") or "unknown")),
            ("Sessions", str(_as_int(home.get("sessions")))),
            ("Last activity", str(home.get("last_activity") or "unknown")),
            ("Permission mode", str(home.get("permission_mode") or "unset")),
            ("Claude Code", str(home.get("claude_code_version") or "unknown")),
            ("Settings files", str(_as_int(home.get("settings_files")))),
            ("Rules", str(_as_int(home.get("rules")))),
        ]
        small_attr = ' class="small-value"'
        blocks.append(
            "<div class='mode-grid'>"
            + "".join(
                f"<div class='mode-chip'><span>{_esc(label)}</span>"
                f"<strong{small_attr if len(str(value)) > 24 else ''}>{_esc(value)}</strong></div>"
                for label, value in chips
            )
            + "</div>"
        )
    note = (
        "Claude Code run inside WSL keeps its own ~/.claude, separate from Windows. "
        "Only distros that were already running were read; a stopped distro is not started. "
        "These sessions are included in the Claude Code chat counts and findings, labeled wsl:<distro>."
    )
    return f"""<div class="telemetry-summary">
        <div class="rule-group-head">
          <h4>Claude Code in WSL</h4>
          <span class="meta">running WSL distros: /home/*/.claude</span>
        </div>
        <p class="surface-note">{_esc(note)}</p>
        {''.join(blocks)}
      </div>"""


def _render_vscode_state_summary(summary: dict[str, Any]) -> str:
    """Agent-host posture and session counts. Empty for pre-1.2.0 evidence."""
    if not summary or "agent_host_config" not in summary:
        return ""

    def flag(key: str) -> str:
        value = summary.get(key)
        if value is True:
            return "on"
        if value is False:
            return "off"
        return "unset"

    providers = summary.get("agent_host_providers") or {}
    provider_text = (
        ", ".join(f"{name} ({_as_int(n)})" for name, n in sorted(providers.items()))
        if isinstance(providers, dict) and providers
        else "none"
    )
    protected = _as_int(summary.get("agent_host_edit_protected_patterns"))
    edits = (
        f"auto ({protected} protected)"
        if summary.get("agent_host_edit_auto_approve_all") is True
        else "prompt"
    )
    hosted = [
        name
        for key, name in (("agent_host_github_mcp", "GitHub"), ("agent_host_mcp_connectors", "connectors"))
        if summary.get(key) is True
    ]
    chips = [
        ("Sandbox", str(summary.get("agent_host_sandbox") or "unset")),
        ("Global auto-approve", flag("agent_host_global_auto_approve")),
        ("File edits", edits),
        ("Allow rules", str(_as_int(summary.get("agent_host_allow_rules")))),
        ("Computer use", flag("agent_host_computer_use")),
        ("Hosted MCP", ", ".join(hosted) or "none"),
        ("Agent merge", flag("agent_host_agent_merge")),
        ("Trusted folders", str(_as_int(summary.get("agent_host_trusted_folders")))),
        ("Agent sessions", provider_text),
        ("Deleted sessions", str(_as_int(summary.get("agent_host_deleted_sessions")))),
        ("Copilot chats", str(_as_int(summary.get("chat_sessions")))),
        ("Last activity", str(summary.get("last_activity") or "unknown")),
    ]
    small_attr = ' class="small-value"'
    chip_html = "".join(
        f"<div class='mode-chip'><span>{_esc(label)}</span>"
        f"<strong{small_attr if len(str(value)) > 24 else ''}>{_esc(value)}</strong></div>"
        for label, value in chips
    )
    note = (
        "VS Code's agent host runs Copilot and other agents from the Agents view. "
        "Settings come from agent-host-config.json; session counts from agent-host.db. "
        "Trusted folder paths, chat titles and prompts stay out of evidence. "
        "Claude Code used inside VS Code is reported under Claude Code."
    )
    return f"""<div class="telemetry-summary">
        <div class="rule-group-head">
          <h4>VS Code agent host</h4>
          <span class="meta">agent-host-config.json + agent-host.db + chatSessions</span>
        </div>
        <p class="surface-note">{_esc(note)}</p>
        <div class="mode-grid">{chip_html}</div>
      </div>"""


def _render_grok_bot_state_summary(summary: dict[str, Any]) -> str:
    if not summary:
        return ""

    def yes_no(value: Any) -> str:
        return "yes" if value else "no"

    newest = str(summary.get("newest_local_activity") or "none")
    local_exec = str(summary.get("local_execution") or "unknown")
    chips = [
        ("Desktop app data", yes_no(summary.get("app_present"))),
        ("Secrets store", yes_no(summary.get("sand_secrets_present"))),
        ("Lockfile", yes_no(summary.get("lockfile_present"))),
        ("Browser/client state", yes_no(summary.get("browser_state_present") or summary.get("client_persistence_present"))),
        ("Local execution", local_exec),
        ("Files", str(_as_int(summary.get("file_count")))),
        ("Newest local activity", newest),
    ]
    chip_html = "".join(
        f"<div class='mode-chip'><span>{_esc(label)}</span><strong>{_esc(value)}</strong></div>"
        for label, value in chips
    )
    note = (
        "Cursor's Grok Bot desktop app, separate from Grok Build. "
        "Evidence is presence, size, and mtime only. sand-secrets.json, browser storage, "
        "and sand-client-persistence are not opened. Local execution is unknown: a real "
        "install does not leave a file that shows the ask/always/never policy. Connector grants, "
        "Cloud Agent delegation, and outbound messaging stay in Cursor's cloud."
    )
    return f"""<div class="telemetry-summary">
        <div class="rule-group-head">
          <h4>Grok Bot local desktop state</h4>
          <span class="meta">AppData presence only</span>
        </div>
        <p class="surface-note">{_esc(note)}</p>
        <div class="mode-grid">{chip_html}</div>
      </div>"""


def render_permissions_section(envelopes: dict[str, dict[str, Any]]) -> str:
    chunks: list[str] = []
    chat_sum = (envelopes.get("chat-history") or {}).get("summary") or {}
    for platform in _visible_platform_collectors(envelopes):
        env = envelopes.get(platform)
        label = TOOL_LABELS.get(platform, platform)

        if not env:
            chunks.append(
                f'<div class="platform"><div class="platform-head">'
                f'<h3>{_esc(label)}</h3>'
                f'<div class="stats"><span>collector did not run</span></div></div></div>'
            )
            continue
        if not env.get("platform_detected", True):
            chunks.append(
                f'<div class="platform"><div class="platform-head">'
                f'<h3>{_esc(label)}</h3>'
                f'<div class="stats"><span>tool not detected on this endpoint</span></div></div></div>'
            )
            continue

        rules = [r for r in (env.get("rules") or []) if isinstance(r, dict)]
        state_early = ""
        if platform == "cursor":
            state_early = _render_cursor_state_summary(env.get("summary") or {})
        elif platform == "grok":
            state_early = _render_grok_state_summary(env.get("summary") or {})
        elif platform == "grok-bot":
            state_early = _render_grok_bot_state_summary(env.get("summary") or {})
        elif platform == "antigravity":
            state_early = _render_antigravity_state_summary(env.get("summary") or {})
        elif platform == "vscode":
            state_early = _render_vscode_state_summary(env.get("summary") or {})
        if not rules:
            posture_findings = [
                f for f in (env.get("findings") or [])
                if str(f.get("category", "")) in PERMISSION_CATEGORIES
            ]
            if posture_findings:
                finding_rows = []
                for f in posture_findings[:5]:
                    sev = _severity_class(f.get("severity", "low"))
                    sample = _display_redaction_tokens(f.get("sample_redacted") or "")
                    sample_html = f"<code>{_esc(sample)}</code>" if sample else "<span>configuration state</span>"
                    finding_rows.append(
                        f"<li><span class='pill {sev}'>{_esc(sev)}</span>"
                        f"<strong>{_esc(_display_finding_title(f))}</strong>{sample_html}</li>"
                    )
                more = len(posture_findings) - len(finding_rows)
                more_html = f"<div class='more'>+{more} more posture finding{'s' if more != 1 else ''}</div>" if more > 0 else ""
                chunks.append(f"""    <div class="platform">
      <div class="platform-head">
        <h3>{_esc(label)}</h3>
        <div class="stats"><span>no persistent allow-list rules</span><span>{len(posture_findings)} posture finding{'s' if len(posture_findings) != 1 else ''}</span></div>
      </div>
      {state_early}
      <div class="rule-group posture-findings">
        <div class="rule-group-head">
          <h4>Runtime permission posture</h4>
          <span class="meta">configuration finding</span>
        </div>
        <ul class="posture-list">{''.join(finding_rows)}</ul>
        {more_html}
      </div>
    </div>""")
                continue
            if state_early:
                chunks.append(f"""    <div class="platform">
      <div class="platform-head">
        <h3>{_esc(label)}</h3>
        <div class="stats"><span>no persistent permission rules recorded</span></div>
      </div>
      {state_early}
    </div>""")
                continue
            chunks.append(
                f'<div class="platform"><div class="platform-head">'
                f'<h3>{_esc(label)}</h3>'
                f'<div class="stats"><span>no persistent permission rules recorded</span></div></div></div>'
            )
            continue

        permission_findings = [
            f for f in (env.get("findings") or [])
            if str(f.get("category", "")) in PERMISSION_CATEGORIES
        ]

        # Counts
        n_total = len(rules)
        n_high = (
            sum(1 for r in rules if r.get("risk") == "high")
            + sum(1 for f in permission_findings if str(f.get("severity")) == "high")
        )
        n_medium = (
            sum(1 for r in rules if r.get("risk") == "medium")
            + sum(1 for f in permission_findings if str(f.get("severity")) == "medium")
        )
        n_crit = (
            sum(1 for r in rules if r.get("risk") == "critical")
            + sum(1 for f in permission_findings if str(f.get("severity")) == "critical")
        )
        warn_cls = " warn" if n_high else ""
        stats_html = (
            f'<div class="stats">'
            f'<span><b>{n_total}</b> rules</span>'
            f'<span><b class="{warn_cls.strip()}">{n_high}</b> high</span>'
            f'<span><b>{n_crit}</b> critical</span></div>'
        )

        # Exposure breakdown for the perm-summary strip
        exp_counts: Counter[str] = Counter()
        for r in rules:
            exp_counts[str(r.get("exposure_category", "General Tooling"))] += 1
        # Highest risk
        highest = "low"
        for r in rules:
            risk = str(r.get("risk", "low"))
            if SEVERITY_ORDER.get(risk, 9) < SEVERITY_ORDER.get(highest, 9):
                highest = risk
        for f in permission_findings:
            risk = str(f.get("severity", "low"))
            if SEVERITY_ORDER.get(risk, 9) < SEVERITY_ORDER.get(highest, 9):
                highest = risk
        highest_color = {
            "critical": "var(--red)",
            "high": "var(--amber)",
            "medium": "var(--yellow)",
            "low": "var(--green)",
        }.get(highest, "var(--fg-3)")
        highest_note = " - ".join(
            [f"{n_crit} critical", f"{n_high} high", f"{n_medium} medium"]
        )

        stored_allow_count = sum(
            1 for r in rules
            if r.get("decision") == "allow"
            and r.get("rule_type") != "mcp_tool"
            and r.get("source_kind") not in ("session_event", "session_prefix")
        )

        # Top 2 exposure categories + stored allow count + highest risk tile.
        top_exposures = exp_counts.most_common(2)
        ps_cells: list[str] = []
        for cat, n in top_exposures:
            ps_cells.append(
                f'<div class="ps"><div class="label">{_esc(cat)}</div>'
                f'<div class="n">{n}</div>'
                f'<div class="note">rule{"s" if n != 1 else ""}</div></div>'
            )
        ps_cells.append(
            f'<div class="ps"><div class="label">Stored allow rules</div>'
            f'<div class="n">{stored_allow_count}</div>'
            f'<div class="note">non-MCP rules</div></div>'
        )
        ps_cells.append(
            f'<div class="ps"><div class="label">Highest risk</div>'
            f'<div class="n risk-word" style="color: {highest_color};">{_esc(highest)}</div>'
            f'<div class="note">{_esc(highest_note)}</div></div>'
        )
        # Filler cards are intentionally disabled; every visible tile carries evidence.
        while False:
            ps_cells.append(
                '<div class="ps"><div class="label">—</div>'
                '<div class="n">0</div><div class="note">no data</div></div>'
            )
        ps_html = '<div class="perm-summary">' + "".join(ps_cells) + "</div>"
        telemetry_html = _render_telemetry_summary(platform, env.get("summary") or {})
        if platform == "cursor":
            state_html = _render_cursor_state_summary(env.get("summary") or {})
        elif platform == "grok":
            state_html = _render_grok_state_summary(env.get("summary") or {})
        elif platform == "antigravity":
            state_html = _render_antigravity_state_summary(env.get("summary") or {})
        elif platform == "vscode":
            state_html = _render_vscode_state_summary(env.get("summary") or {})
        elif platform == "claude":
            state_html = _render_claude_wsl_summary(env.get("summary") or {})
        else:
            state_html = ""
        mode_html = _render_claude_mode_history(chat_sum) if platform == "claude" else ""
        mcp_html = _render_mcp_summary(platform, rules)

        # Configured allow-rule sample.
        groups: dict[tuple[str, str, str, str], list[dict[str, Any]]] = defaultdict(list)
        for r in rules:
            scope = str(r.get("scope", ""))
            scope_label = _scope_label_display(scope, str(r.get("scope_label_redacted", "")))
            key = (
                str(r.get("exposure_category", "General Tooling")),
                scope,
                scope_label,
                _rule_source_label(r),
            )
            groups[key].append(r)
        rg_html = ""
        if groups:
            group_rows = sorted(
                groups.items(),
                key=lambda kv: (-len(kv[1]), kv[0][0], kv[0][2]),
            )
            (exposure, scope, scope_label, settings_source), items = group_rows[0]
            display_scope_label = _scope_label_display(scope, scope_label)
            commands = sorted({_rule_display(r) for r in items if _rule_display(r)})
            other_rules = n_total - len(items)
            scope_text = (
                f"{_esc(exposure)} / <span style='color: var(--accent);'>{_esc(display_scope_label)}</span>"
                if display_scope_label
                else f"{_esc(exposure)} · {_esc(scope)}"
            )
            decision_counts = Counter(str(r.get("decision", "unknown")) for r in items)
            decision_meta = " - ".join(
                f"{count} {decision}" for decision, count in sorted(decision_counts.items())
            )
            source_meta = f"Source: {settings_source}" if settings_source != "-" else ""
            rule_lis = "".join(f"<li><code>{_esc(c)}</code></li>" for c in commands)
            more_text_parts = []
            if other_rules > 0:
                more_text_parts.append(f"{other_rules} rule{'s' if other_rules != 1 else ''} shown in other groups below")
            more_text_parts.append(f"evidence/{platform}.json")
            more_text = " · ".join(more_text_parts)
            subgroup_html_parts: list[str] = []
            for (sub_exposure, sub_scope, sub_scope_label, sub_settings_source), sub_items in group_rows[1:]:
                sub_display_scope_label = _scope_label_display(sub_scope, sub_scope_label)
                sub_scope_text = (
                    f"{_esc(sub_exposure)} / <span style='color: var(--accent);'>{_esc(sub_display_scope_label)}</span>"
                    if sub_display_scope_label
                    else f"{_esc(sub_exposure)} · {_esc(sub_scope)}"
                )
                sub_commands = sorted({_rule_display(r) for r in sub_items if _rule_display(r)})
                sub_decisions = Counter(str(r.get("decision", "unknown")) for r in sub_items)
                sub_decision_meta = " - ".join(
                    f"{count} {decision}" for decision, count in sorted(sub_decisions.items())
                )
                sub_meta_parts = [f"{len(sub_items)} rules", _esc(sub_decision_meta)]
                if sub_settings_source != "-":
                    sub_meta_parts.append(_esc(sub_settings_source))
                sub_meta = " - ".join(sub_meta_parts)
                sub_lis = "".join(f"<li><code>{_esc(c)}</code></li>" for c in sub_commands)
                subgroup_html_parts.append(f"""        <div class="rule-subgroup">
          <div class="rule-subgroup-head">
            <h5>{sub_scope_text}</h5>
            <span>{sub_meta}</span>
          </div>
          <ul class="rule-list compact">{sub_lis}</ul>
        </div>""")
            subgroup_html = (
                '<div class="other-rule-groups"><h5>Other rule groups</h5>'
                + "".join(subgroup_html_parts)
                + "</div>"
                if subgroup_html_parts
                else ""
            )

            rg_html = f"""<div class="rule-group">
        <div class="rule-group-head">
          <h4>Configured allow rules · {scope_text}</h4>
          <span class="meta">{len(items)} rules - {_esc(decision_meta)}</span>
        </div>
        {f'<div class="settings-source">{_esc(source_meta)}</div>' if source_meta else ''}
        <ul class="rule-list">{rule_lis}</ul>
        <div class="more">{more_text}</div>
        {subgroup_html}
      </div>"""

        rg_html = _render_allow_rules_summary(platform, rules)

        chunks.append(f"""    <div class="platform">
      <div class="platform-head">
        <h3>{_esc(label)}</h3>
        {stats_html}
      </div>
      {ps_html}
      {telemetry_html}
      {state_html}
      {mode_html}
      {mcp_html}
      {rg_html}
    </div>""")
    return "\n".join(chunks) if chunks else "<p>No permission collectors ran.</p>"


# ─────────────────────────────────────────────────────────────────────────────
# Chat exposure
# ─────────────────────────────────────────────────────────────────────────────


def _format_minutes_estimate(minutes: int) -> str:
    if minutes <= 0:
        return "0m"
    hours, mins = divmod(minutes, 60)
    if hours <= 0:
        return f"{mins}m"
    if mins == 0:
        return f"{hours}h"
    return f"{hours}h {mins}m"


def per_tool_chat_stats(chat_env: dict[str, Any] | None) -> list[dict[str, Any]]:
    if not chat_env:
        return []
    summary = chat_env.get("summary") or {}
    pointers = chat_env.get("raw_pointers") or []
    by_tool: dict[str, dict[str, Any]] = defaultdict(
        lambda: {"dates": [], "bytes": 0, "files": 0, "secret_hits": 0}
    )

    for ptr in pointers:
        if not isinstance(ptr, dict):
            continue
        path = str(ptr.get("path", ""))
        parts = path.replace("\\", "/").split("/")
        if len(parts) < 4 or parts[1] != "chat-history":
            continue
        tool = parts[2]
        date_part = parts[3].replace(".md", "")
        try:
            by_tool[tool]["dates"].append(datetime.strptime(date_part, "%Y-%m-%d"))
        except ValueError:
            pass
        by_tool[tool]["files"] += 1

    for key, val in summary.items():
        if key.endswith("_files") and isinstance(val, int):
            tool = key[: -len("_files")]
            by_tool[tool]["files"] = max(by_tool[tool]["files"], val)

    # Per-tool secret-hit file counts come from chat_history.secret.<tool>
    # evidence_count (files flagged), not the number of findings (usually 1).
    secret_hits: Counter[str] = Counter()
    for f in chat_env.get("findings") or []:
        fid = str(f.get("id", ""))
        if not fid.startswith("chat_history.secret."):
            continue
        tool = fid[len("chat_history.secret.") :]
        if not tool:
            continue
        secret_hits[tool] += _as_int(f.get("evidence_count"))

    tool_labels = {
        "claude": _tool_display_name("claude"),
        "codex": _tool_display_name("codex"),
        "cursor": _tool_display_name("cursor"),
        "cursor-composer": _tool_display_name("cursor-composer"),
        "grok": _tool_display_name("grok"),
        "antigravity": _tool_display_name("antigravity"),
    }
    rows: list[dict[str, Any]] = []
    for tool, label in tool_labels.items():
        info = by_tool.get(tool, {"dates": [], "files": 0})
        files = info["files"] or _as_int(summary.get(f"{tool}_files"))
        if files <= 0:
            continue
        dates = info["dates"]
        oldest = min(dates).strftime("%Y-%m-%d") if dates else "n/a"
        newest = max(dates).strftime("%Y-%m-%d") if dates else "n/a"
        retention = (datetime.now() - min(dates)).days if dates else 0
        rows.append(
            {
                "tool_key": tool,
                "tool_label": label,
                "tool_display": label,
                "oldest": oldest,
                "newest": newest,
                "files": files,
                "retention_days": _as_int(retention),
                "secret_hits": secret_hits.get(tool, 0),
                "active_minutes_estimated": _as_int(summary.get(f"{tool}_active_minutes_estimated")),
            }
        )
    return rows


def render_chat_section(chat_env: dict[str, Any] | None) -> str:
    if not chat_env:
        return "<p>Chat history collector did not run.</p>"
    if not chat_env.get("platform_detected", True):
        return "<p>Tool not detected. No chat transcripts found.</p>"

    summary = chat_env.get("summary")
    if not isinstance(summary, dict):
        summary = {}
    rows = per_tool_chat_stats(chat_env)
    total_files = _as_int(summary.get("total_files")) or sum(
        _as_int(r.get("files") if isinstance(r, dict) else None) for r in rows
    )
    active_minutes = _as_int(summary.get("active_minutes_estimated"))
    active_gap_cap = _as_int((summary.get("active_gap_cap_minutes")) or 30, 30)
    secret_files = _as_int(summary.get("secret_hit_files"))
    max_retention = max((r["retention_days"] for r in rows), default=0)

    # Stat cards (left column)
    pct = round((secret_files / total_files) * 100, 1) if total_files else 0
    max_class = "red" if max_retention > 90 else "accent"
    max_over = max_retention - 90
    max_note = (
        f"{rows and max((r['tool_display'] for r in rows if r['retention_days'] == max_retention), default='—') or '—'}"
    )
    if max_over > 0:
        max_note += f" · {max_over}d over policy"

    stat_cards = f"""      <div class="side">
        <div class="stat">
          <div class="stat-num">{total_files}</div>
          <div class="stat-lbl">exported transcript files</div>
        </div>
        <div class="stat">
          <div class="stat-num">{_esc(_format_minutes_estimate(active_minutes))}</div>
          <div class="stat-lbl">estimated active conversation time</div>
        </div>
        <div class="stat">
          <div class="stat-num accent">{secret_files}<span>·files</span></div>
          <div class="stat-lbl">transcript files with secret patterns · ≈ {pct}% of all transcripts</div>
        </div>
        <div class="stat">
          <div class="stat-num {max_class}">{max_retention}<span>·days</span></div>
          <div class="stat-lbl">max retention · {_esc(max_note)}</div>
        </div>
      </div>"""

    # Retention rows
    scale = max(max_retention, 100)  # always show 100-day reference scale
    retention_rows: list[str] = []
    for r in rows:
        days = r["retention_days"]
        bar_pct = round((days / scale) * 100) if scale else 0
        over_cls = " over" if days > 90 else ""
        file_noun = "file" if r["files"] == 1 else "files"
        retention_rows.append(f"""        <div class="retention-row">
          <span class="name">{_esc(r['tool_display'])}</span>
          <div class="track"><div class="bar{over_cls}" style="width: {bar_pct}%;"></div><div class="ninety" style="left: {round((90/scale)*100)}%;"></div></div>
          <span class="right">{days}d · {r['files']} {file_noun} · {_esc(_format_minutes_estimate(r['active_minutes_estimated']))} active est.</span>
        </div>""")

    # Name the tool that is furthest past the 90-day mark, not the first one.
    over_rows = [r for r in rows if r["retention_days"] > 90]
    over_row = max(over_rows, key=lambda r: r["retention_days"]) if over_rows else None
    over_tool = over_row["tool_display"] if over_row else None
    over_days = (over_row["retention_days"] - 90) if over_row else 0
    cap = (
        f"▮ 90-day policy mark · {_esc(over_tool)} over by {over_days} days"
        if over_tool
        else "▮ 90-day policy mark"
    )

    retention_panel = f"""      <div class="retention">
        <h3>Retention by tool · days held on disk</h3>
{"".join(retention_rows)}
        <div class="ninety-cap">{cap}</div>
      </div>"""

    # Table
    table_rows = "\n".join(
        f"        <tr><td>{_esc(r['tool_display'])}</td>"
        f"<td class='mono date'>{_esc(r['oldest'])}</td>"
        f"<td class='mono date'>{_esc(r['newest'])}</td>"
        f"<td class='num'>{r['files']}</td>"
        f"<td class='num'>{_esc(_format_minutes_estimate(r['active_minutes_estimated']))}</td>"
        f"<td class='num'>{r['secret_hits']}</td>"
        f"<td class='num{(' hot' if r['retention_days'] > 90 else '')}'>{r['retention_days']}d</td></tr>"
        for r in rows
    )

    return f"""    <div class="chat-grid">
{stat_cards}
{retention_panel}
    </div>

    <div class="table-wrap table-scroll" style="margin-top: 24px; max-height: none;"><table>
      <thead><tr><th>Tool</th><th>Oldest</th><th>Newest</th><th>Files</th><th>Active estimate</th><th>Secret-hit files</th><th>Retention</th></tr></thead>
      <tbody>
{table_rows}
      </tbody>
    </table></div>
    <p class="posture-grid-caption">Active time is a capped-gap estimate from transcript timestamps: gaps between consecutive messages in the same session count up to {active_gap_cap} minutes. It is directional, not a timesheet, and tools with coarse timestamps may undercount.</p>"""


# ─────────────────────────────────────────────────────────────────────────────
# Secrets + git posture
# ─────────────────────────────────────────────────────────────────────────────


def _safe_https(url: str) -> str | None:
    text = str(url or "").strip()
    parsed = urllib.parse.urlparse(text)
    if parsed.scheme != "https" or not parsed.netloc:
        return None
    if parsed.username or parsed.password:
        return None
    return text


def _maybe_link(url: str, label: str | None = None) -> str:
    safe = _safe_https(url)
    text = _esc(label if label is not None else url)
    if not safe:
        return text
    return f'<a href="{html.escape(safe, quote=True)}">{text}</a>'


def _fmt_duration_ms(value: Any) -> str:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        return "n/a"
    seconds = value / 1000
    if seconds < 60:
        return f"{seconds:.1f}s"
    minutes = int(seconds // 60)
    rem = int(round(seconds - minutes * 60))
    return f"{minutes}m {rem}s"


def _fmt_token_count(value: Any) -> str:
    if isinstance(value, bool) or not isinstance(value, int):
        return "n/a"
    return f"{value:,}"


def _cloud_int(value: Any, default: int = 0) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        return default
    return value


def render_cloud_agents_nav(env: dict[str, Any] | None) -> str:
    if not env:
        return ""
    return '<a href="#cloud-agents">Cloud agents</a>'


def render_cloud_agents_section(env: dict[str, Any] | None) -> str:
    """Opt-in panel. Omitted entirely when cloud-agents evidence was not collected."""
    if not env:
        return ""
    summary = env.get("summary") if isinstance(env.get("summary"), dict) else {}
    agents = env.get("agents") if isinstance(env.get("agents"), list) else []
    limits = env.get("limits") if isinstance(env.get("limits"), list) else []
    detected = bool(env.get("platform_detected", True))

    if not detected:
        body = (
            '<p class="surface-note">No Cursor API key was set, so no cloud agents were queried. '
            "This inventory is opt-in and is not part of an offline aiscan all run.</p>"
        )
    else:
        total = _cloud_int(summary.get("total_agents"))
        active = _cloud_int(summary.get("agents_active"))
        with_prs = _cloud_int(summary.get("agents_with_prs"))
        tokens = _cloud_int(summary.get("total_tokens"))
        active_cls = " amber" if active else ""
        cells = [
            ("agents", str(total), ""),
            ("still active", str(active), active_cls),
            ("with pull requests", str(with_prs), ""),
            ("total tokens", _fmt_token_count(tokens), ""),
        ]
        grid = "\n".join(
            f"""          <div>
            <div class="label">{_esc(label)}</div>
            <div class="v{cls}">{value}</div>
          </div>"""
            for label, value, cls in cells
        )
        by_status = summary.get("by_status") if isinstance(summary.get("by_status"), dict) else {}
        status_bits = []
        for name in sorted(by_status):
            status_bits.append(f"{_esc(name)} {_cloud_int(by_status.get(name))}")
        status_line = ""
        if status_bits:
            status_line = (
                '<p class="surface-note">By status · '
                + " · ".join(status_bits)
                + "</p>"
            )
        rows = _cloud_agent_rows(agents)
        table = (
            '<div class="table-wrap" style="max-height: none; margin-top: 8px;"><table>'
            "<thead><tr><th>Agent</th><th>Status</th><th>Env</th><th>Write</th>"
            "<th>Pull requests</th><th>Latest run</th><th>Tokens</th></tr></thead>"
            f"<tbody>{rows}</tbody></table></div>"
        )
        result_note = ""
        if summary.get("include_run_result"):
            result_note = (
                '<p class="surface-note">Latest run result text was stored in evidence '
                "and may contain source code. It follows the scan redaction setting.</p>"
            )
        else:
            result_note = (
                '<p class="surface-note">Run result text was not stored. '
                "Pass -IncludeRunResult to keep it.</p>"
            )
        body = f"""        <div class="git-grid">
{grid}
        </div>
{status_line}
{table}
{result_note}"""

    limit_html = ""
    if limits:
        items = "\n".join(
            f"          <li>{_esc(item)}</li>" for item in limits if str(item).strip()
        )
        limit_html = f"""        <ul class="surface-note">
{items}
        </ul>"""

    return f"""<section id="cloud-agents" class="section">
  <div class="wrap">
    <header class="sh">
      <div class="kicker">
        <span class="num">/06b</span>
        <span class="kicker-label">CURSOR CLOUD AGENTS</span>
      </div>
      <h2 class="h2">Cloud agents on this Cursor account.</h2>
      <p class="sub">Opt-in read-only inventory from the official Cloud Agents API at api.cursor.com. Not part of an offline aiscan all run. The user API key is not stored. Dollar cost, conversation text, and pull-request state are outside this data.</p>
    </header>
    <div class="panel">
{body}
{limit_html}
    </div>
  </div>
</section>
"""


def _cloud_agent_rows(agents: list[Any]) -> str:
    if not agents:
        return "<tr><td colspan='7'>No cloud agents returned.</td></tr>"
    rows: list[str] = []
    for agent in agents:
        if not isinstance(agent, dict):
            continue
        name = str(agent.get("name") or "").strip() or "(unnamed)"
        url = str(agent.get("url") or "")
        created = str(agent.get("created_at") or "")
        updated = str(agent.get("updated_at") or "")
        when = " · ".join(
            part for part in (
                f"created {_esc(created)}" if created else "",
                f"updated {_esc(updated)}" if updated else "",
            ) if part
        )
        name_html = _maybe_link(url, name) if _safe_https(url) else _esc(name)
        meta = f"<div class='mono'>{when}</div>" if when else ""
        env_type = str(agent.get("env_type") or "")
        env_name = str(agent.get("env_name") or "")
        env = _esc(env_type or "unknown")
        if env_name:
            env += f"<div class='mono'>{_esc(env_name)}</div>"
        repos = agent.get("repos") if isinstance(agent.get("repos"), list) else []
        repo_urls = [
            str(repo.get("url") or "").strip()
            for repo in repos
            if isinstance(repo, dict) and str(repo.get("url") or "").strip()
        ]
        if not repo_urls:
            write = "none"
        elif agent.get("work_on_current_branch") is True:
            write = "current branch"
        elif agent.get("work_on_current_branch") is False:
            write = "new branch"
        else:
            write = "unknown"
        prs: list[str] = []
        for branch in agent.get("branches") or []:
            if isinstance(branch, dict) and str(branch.get("pr_url") or "").strip():
                prs.append(str(branch["pr_url"]).strip())
        for repo in repos:
            if isinstance(repo, dict) and str(repo.get("pr_url") or "").strip():
                prs.append(str(repo["pr_url"]).strip())
        deduped: list[str] = []
        for pr in prs:
            if pr not in deduped:
                deduped.append(pr)
        if deduped:
            pr_html = "<br/>".join(_maybe_link(pr) for pr in deduped)
        else:
            pr_html = "—"
        run = agent.get("latest_run") if isinstance(agent.get("latest_run"), dict) else {}
        run_status = str(run.get("status") or "none")
        duration = _fmt_duration_ms(run.get("duration_ms"))
        tokens = agent.get("tokens") if isinstance(agent.get("tokens"), dict) else None
        token_html = "n/a" if agent.get("usage_unavailable") or not tokens else _fmt_token_count(tokens.get("total_tokens"))
        repo_line = ""
        if repo_urls:
            shown = ", ".join(_esc(url) for url in repo_urls[:3])
            if len(repo_urls) > 3:
                shown += _esc(f" +{len(repo_urls) - 3}")
            repo_line = f"<div class='mono'>{shown}</div>"
        rows.append(
            "<tr>"
            f"<td><strong>{name_html}</strong>{meta}{repo_line}</td>"
            f"<td class='mono'>{_esc(agent.get('status') or 'UNKNOWN')}</td>"
            f"<td class='mono'>{env}</td>"
            f"<td class='mono'>{_esc(write)}</td>"
            f"<td class='mono'>{pr_html}</td>"
            f"<td class='mono'>{_esc(run_status)}<div class='mono'>{_esc(duration)}</div></td>"
            f"<td class='mono'>{token_html}</td>"
            "</tr>"
        )
    return "\n".join(rows) if rows else "<tr><td colspan='7'>No cloud agents returned.</td></tr>"


def render_secrets_section(secrets_env: dict[str, Any] | None) -> str:
    if not secrets_env:
        return "<p>Secrets scan did not run.</p>"
    summary = secrets_env.get("summary") or {}
    scanner = summary.get("scanner", "unknown")

    by_rule = secret_rule_breakdown(secrets_env.get("findings") or [])
    if not by_rule:
        for key, val in sorted(summary.items()):
            if key.startswith("rule_") and isinstance(val, int):
                by_rule.append((key[5:], val))
        by_rule.sort(key=lambda kv: -kv[1])

    chat_hits = 0
    repo_hits = 0
    for f in secrets_env.get("findings") or []:
        sample = str(f.get("sample_redacted", ""))
        tags = f.get("tags") or []
        if "chat" in sample.lower() or "chat_plaintext" in tags:
            chat_hits += 1
        else:
            repo_hits += 1
    total = _as_int(summary.get("hits"))
    if total and not chat_hits and not repo_hits:
        repo_hits = total

    if by_rule:
        max_val = max(v for _, v in by_rule) or 1
        bars = "\n".join(
            f"""        <div class="secret-rules">
          <span class="name">{_esc(name)}</span>
          <div class="track"><div class="b" style="width: {round((val / max_val) * 100, 1)}%;"></div></div>
          <span class="v">{val}</span>
        </div>"""
            for name, val in by_rule[:12]
        )
    else:
        bars = "<p style='color: var(--fg-3);'>No rule breakdown recorded.</p>"

    placeholder_note = ""
    if any(_PLACEHOLDER_LABEL in name for name, _val in by_rule):
        placeholder_note = (
            "<br/>// likely test values stay in this report at low severity"
        )
    note = (
        f'<p style="margin-top: 20px; font-family: var(--f-mono); font-size: 11.5px; '
        f'color: var(--fg-3); line-height: 1.6;">'
        f"// by location · chat: {chat_hits} · repos: {repo_hits}<br/>"
        f"// scanner: {_esc(scanner)}"
        f"{placeholder_note}</p>"
    )
    return bars + "\n" + note


def render_git_section(git_env: dict[str, Any] | None) -> str:
    if not git_env:
        return "<p>Git posture collector did not run.</p>"
    if not git_env.get("platform_detected", True):
        return "<p>No git repositories found in scan scope.</p>"

    s = git_env.get("summary") or {}
    repos = _as_int(s.get("repos_scanned"))
    env_hist = _as_int(s.get("env_in_history"))
    no_hooks = _as_int(s.get("no_pre_commit"))
    no_prot = _as_int(s.get("no_branch_protection"))
    gh_checked = bool(s.get("gh_checked"))

    pre_commit_have = repos - no_hooks
    pre_commit_pct = round((pre_commit_have / repos) * 100) if repos else 0
    env_cls = "red" if env_hist > 0 else ""
    hooks_cls = "amber" if pre_commit_pct < 50 else ""

    cells: list[str] = []
    cells.append(f"""          <div>
            <div class="label">.env in history</div>
            <div class="v {env_cls}">{env_hist}<small>/ {repos}</small></div>
          </div>""")
    cells.append(f"""          <div>
            <div class="label">pre-commit coverage</div>
            <div class="v {hooks_cls}">{pre_commit_pct}%<small>{pre_commit_have} / {repos}</small></div>
          </div>""")
    cells.append(f"""          <div>
            <div class="label">repos scanned</div>
            <div class="v">{repos}</div>
          </div>""")
    if gh_checked:
        prot_have = repos - no_prot
        prot_pct = round((prot_have / repos) * 100) if repos else 0
        cells.append(f"""          <div>
            <div class="label">branch protection</div>
            <div class="v">{prot_pct}%<small>{prot_have} / {repos}</small></div>
          </div>""")
    else:
        cells.append("""          <div>
            <div class="label">branch protection</div>
            <div class="v" style="font-size: 22px; color: var(--fg-3); padding-top: 12px;">not checked</div>
            <div style="font-family: var(--f-mono); font-size: 11.5px; color: var(--fg-4);">(gh not enabled)</div>
          </div>""")

    return f"""        <div class="git-grid">
{chr(10).join(cells)}
        </div>"""


# ─────────────────────────────────────────────────────────────────────────────
# Methodology table
# ─────────────────────────────────────────────────────────────────────────────


def render_collectors_table(
    envelopes: dict[str, dict[str, Any]],
    runs: list[dict[str, Any]],
) -> tuple[str, bool]:
    run_map = {str(r.get("name", "")): r for r in runs}
    rows = []
    for name in sorted(envelopes.keys()):
        env = envelopes[name]
        if name == "vscode" and not _is_detected(env):
            continue
        run = run_map.get(name)
        version = env.get("version", run.get("version", "unknown") if run else "unknown")
        produced_at = _format_timestamp((run or {}).get("ended_at") or env.get("ran_at"))
        duration = _duration_sec(run) if run else "not recorded"
        status = collector_status(name, env, run)
        status_label = "ok"
        if not env.get("platform_detected", True):
            status_label = "tool not detected"
            status = "skipped"
        elif status == "skipped":
            status_label = "skipped"
        elif status == "error":
            status_label = "error"
        label, purpose = COLLECTOR_PURPOSES.get(name, (name, "Collector run"))
        if name == "secrets-scan":
            purpose = secrets_scan_purpose(env)
        rows.append(
            {
                "html_lead": (
                    f"<td><strong>{_esc(label)}</strong><div class='mono'>{_esc(name)}</div></td>"
                    f"<td>{_esc(purpose)}</td>"
                    f"<td class='mono date'>{_esc(produced_at)}</td>"
                ),
                "duration": duration,
                "tail": (
                    f"<td class='mono'>{_esc(version)}</td>"
                    f"<td><span class='pill {status}'>{_esc(status_label)}</span></td>"
                ),
            }
        )
    if not rows:
        return "<tr><td colspan='5'>No collectors recorded.</td></tr>", False
    show_duration = any(
        str(row["duration"]) not in {"", "unknown", "not recorded", "-"} for row in rows
    )
    rendered = []
    for row in rows:
        duration_cell = f"<td class='mono'>{_esc(row['duration'])}</td>" if show_duration else ""
        rendered.append(f"        <tr>{row['html_lead']}{duration_cell}{row['tail']}</tr>")
    return "\n".join(rendered), show_duration


# ─────────────────────────────────────────────────────────────────────────────
# Appendix — KEY FIX: group identical findings by (severity, title, ref)
# ─────────────────────────────────────────────────────────────────────────────


def render_appendix_grouped(findings: list[dict[str, Any]]) -> tuple[str, str]:
    """Group identical-shape findings into single rows with a count badge.

    Returns (rows_html, note_html). The note appears above the table when
    aggregation actually collapsed something (e.g., 168 gitleaks rows → 4).
    """
    groups: dict[tuple[str, str, str], dict[str, Any]] = {}
    raw_count = 0

    for f in findings:
        raw_count += 1
        collector = str(f.get("_collector", ""))
        # Prefer per-finding raw_evidence_ref; otherwise fall back to the
        # collector's primary evidence file so every finding has a pointer.
        ref = str(f.get("raw_evidence_ref") or (f"evidence/{collector}.json" if collector else "n/a"))
        sev = str(f.get("severity", "low"))
        title = str(f.get("title", ""))

        key = (sev, title, ref)
        if key not in groups:
            groups[key] = {"severity": sev, "title": title, "ref": ref, "count": 0}
        groups[key]["count"] += _as_int((f.get("evidence_count")) or 1, 1)

    if not groups:
        return "<tr><td colspan='4'>No findings recorded.</td></tr>", ""

    sorted_groups = sorted(
        groups.values(),
        key=lambda g: (
            SEVERITY_ORDER.get(g["severity"], 9),
            -g["count"],
            g["title"].lower(),
        ),
    )

    row_html: list[str] = []
    for g in sorted_groups:
        sev = _severity_class(g["severity"])
        count = g["count"]
        count_cls = "count one" if count <= 1 else "count"
        search = _esc(f"{g['title']} {g['ref']}".lower())
        row_html.append(
            f"          <tr data-search=\"{search}\">"
            f"<td><span class='pill {sev}'>{_esc(sev)}</span></td>"
            f"<td>{_esc(g['title'])}</td>"
            f"<td class='num'><span class='{count_cls}'>{count}</span></td>"
            f"<td class='mono'>{_esc(g['ref'])}</td></tr>"
        )

    biggest = max(sorted_groups, key=lambda g: g["count"])
    note_html = ""
    if biggest["count"] > 1 or raw_count != len(groups):
        note_html = (
            '    <div class="appendix-note">\n'
            "      <strong>Hits are matches, findings are rows. </strong>"
            f"The largest row is <span class='mono'>{_esc(biggest['title'])}</span> "
            f"with {biggest['count']} hits. "
            "That number can be larger than the finding-row total because one row "
            "stands for many matches. Per-hit paths stay in the local CSV.\n"
            "    </div>"
        )
    return "\n".join(row_html), note_html


# ─────────────────────────────────────────────────────────────────────────────
# Report v2: summary, then tabs
# ─────────────────────────────────────────────────────────────────────────────

_PAGE_TABS = (
    ("findings", "Findings"),
    ("access-map", "Access map"),
    ("changes", "Changes"),
    ("agents", "Agents / collectors"),
    ("approvals", "Approvals"),
    ("usage", "Usage"),
    ("coverage", "Coverage gaps"),
)


def _as_int(value: Any, default: int = 0) -> int:
    """Integer from evidence, or default when the value is missing or not numeric."""
    if isinstance(value, bool) or value is None:
        return default
    if isinstance(value, int):
        return value
    if isinstance(value, str) and not value.strip():
        return default
    try:
        return int(value)
    except (TypeError, ValueError, OverflowError):
        return default


def _summary_dict(env: Any) -> dict[str, Any]:
    if not isinstance(env, dict):
        return {}
    summary = env.get("summary")
    return summary if isinstance(summary, dict) else {}


def _not_collected(command: str) -> str:
    del command
    return '<div class="wrap"><p class="empty-note">Not collected in this scan.</p></div>'


def _changes_headline(env: dict[str, Any] | None) -> str:
    """One sentence for the summary card. Detail stays on the Changes tab."""
    if not isinstance(env, dict):
        return "Not collected in this scan."
    summary = env.get("summary") if isinstance(env.get("summary"), dict) else {}
    if summary.get("comparison") == "first_scan":
        label = str(summary.get("current_label") or "This scan")
        return f"{label} is the baseline. The next scan will show what changed."
    if _as_int(summary.get("drift_warnings")):
        return "A collector that used to find data now looks empty."
    if _as_int(summary.get("new_high_or_critical")):
        return "New high-severity findings since the last scan."
    if _as_int(summary.get("collectors_changed")):
        added = _as_int(summary.get("findings_added"))
        resolved = _as_int(summary.get("findings_resolved"))
        return (
            f"What changed since the last scan: {added} findings added, "
            f"{resolved} resolved."
        )
    return "No material changes since the last scan."


def _cloud_headline(env: dict[str, Any] | None) -> str | None:
    if not isinstance(env, dict) or not env.get("platform_detected", True):
        return None
    summary = env.get("summary") if isinstance(env.get("summary"), dict) else {}
    total = _as_int(summary.get("total_agents"))
    active = _as_int(summary.get("agents_active"))
    tokens = _as_int(summary.get("total_tokens"))
    return (
        f"{total} cloud agents ({active} active), {tokens:,} tokens. "
        "Token totals are not dollars."
    )


def _approvals_headline(env: dict[str, Any] | None) -> str | None:
    if not has_approval_evidence(env):
        return None
    summary = env.get("summary") if isinstance(env, dict) and isinstance(env.get("summary"), dict) else {}
    approvals = _as_int(summary.get("approvals"))
    denials = _as_int(summary.get("denials"))
    percent = _as_int(summary.get("config_approval_percent"))
    approval_word = "approval" if approvals == 1 else "approvals"
    denial_word = "denial" if denials == 1 else "denials"
    return (
        f"{approvals} {approval_word} and {denials} {denial_word} in the imported export. "
        f"{percent}% of approvals came from config rules, which apply without a prompt."
    )


def _summary_card(title: str, body_html: str) -> str:
    return (
        '<article class="summary-card">'
        f"<h3>{_esc(title)}</h3>"
        f"{body_html}"
        "</article>"
    )


def _agent_status_list(envelopes: dict[str, dict[str, Any]]) -> str:
    items: list[str] = []
    for key in PLATFORM_COLLECTORS:
        env = envelopes.get(key)
        label = TOOL_LABELS.get(key, key)
        if not env:
            status = "not collected"
        elif not _is_detected(env):
            status = "not detected"
        else:
            status = "detected"
        items.append(
            f"<li><span>{_esc(label)}</span> <strong>{_esc(status)}</strong></li>"
        )
    cowork_summary = (envelopes.get("cowork") or {}).get("summary") or {}
    if cowork_summary.get("design_used"):
        items.append("<li><span>Claude Design</span> <strong>detected</strong></li>")
    return f'<ul class="agent-status">{"".join(items)}</ul>'


def render_coverage_gaps(envelopes: dict[str, dict[str, Any]]) -> str:
    """UNCAPTURED schema gaps plus cells this scan cannot decide."""
    grid = build_access_map(envelopes or {})
    uncaptured = {
        (str(item.get("agent_id")), str(item.get("column_id"))): str(item.get("reason") or "")
        for item in grid.get("uncaptured") or []
        if isinstance(item, dict)
    }
    columns = {str(column["id"]): str(column.get("label") or column["id"]) for column in grid["columns"]}
    grouped: dict[tuple[str, str, str], list[str]] = {}
    for row in grid["rows"]:
        agent_id = str(row["id"])
        label = str(row.get("label") or agent_id)
        for column in grid["columns"]:
            column_id = str(column["id"])
            cell = grid["cells"][agent_id][column_id]
            value = str(cell.get("value") or "unknown")
            key = (agent_id, column_id)
            if key in uncaptured:
                kind = "Not collected by design"
                reason = uncaptured[key]
            elif value == "unknown":
                kind = "Not determinable from this scan"
                reason = str(cell.get("reason") or "")
            else:
                continue
            question = columns.get(column_id, column_id)
            grouped.setdefault((question, kind, reason), [])
            if label not in grouped[(question, kind, reason)]:
                grouped[(question, kind, reason)].append(label)
    rows: list[str] = []
    for (question, kind, reason), agents in grouped.items():
        rows.append(
            "<tr>"
            f"<td>{_esc(question)}</td>"
            f"<td>{_esc(kind)}</td>"
            f"<td>{_esc(', '.join(agents))}</td>"
            f"<td>{_esc(reason)}</td>"
            "</tr>"
        )
    if not rows:
        body = "<p>No coverage gaps in this evidence.</p>"
    else:
        body = (
            '<div class="table-wrap table-scroll" style="max-height:none"><table>'
            "<thead><tr><th>Question</th><th>Gap</th><th>Agents</th><th>Why</th></tr></thead>"
            f"<tbody>{''.join(rows)}</tbody></table></div>"
        )
    return f"""<section id="coverage-gaps" class="section">
  <div class="wrap">
    <header class="sh">
      <div class="kicker"><span class="num">/07</span><span class="kicker-label">COVERAGE GAPS</span></div>
      <h2 class="h2">What this evidence cannot tell you.</h2>
      <p class="sub">Not collected by design means that collector has no field for the question, so the cell stays unknown on purpose. Not determinable from this scan means this evidence does not settle it. Each gap is listed once. Presence and counts only.</p>
    </header>
    {body}
  </div>
</section>"""


def _panel_not_collected(fragment: str) -> bool:
    return "Not collected in this scan." in fragment and "<h2" not in fragment


_PLACEHOLDER_NAMES = {"", "unknown", "unknown customer", "unknown operator"}


def _is_placeholder_name(value: str) -> bool:
    return value.strip().lower() in _PLACEHOLDER_NAMES


def _changes_card_html(env: dict[str, Any] | None) -> str:
    """Counts plus a control that opens the Changes tab."""
    sentence = _esc(_changes_headline(env))
    counts = ""
    summary = env.get("summary") if isinstance(env, dict) and isinstance(env.get("summary"), dict) else {}
    if isinstance(env, dict) and summary.get("comparison") == "diff":
        high = _as_int(summary.get("new_high_or_critical"))
        added = _as_int(summary.get("findings_added"))
        resolved = _as_int(summary.get("findings_resolved"))
        drift = _as_int(summary.get("drift_warnings"))
        counts = (
            '<ul class="change-counts">'
            f"<li><strong>{high}</strong> new high or critical</li>"
            f"<li><strong>{added}</strong> findings added</li>"
            f"<li><strong>{resolved}</strong> resolved</li>"
            f"<li><strong>{drift}</strong> drift warnings</li>"
            "</ul>"
        )
    return (
        f"<p>{sentence}</p>{counts}"
        '<p><button type="button" class="goto-tab" data-goto-tab="changes">'
        "Open the Changes tab</button></p>"
    )


def _page_tabs(active: str = "findings", empty: set[str] | None = None) -> str:
    empty = empty or set()
    buttons = []
    for tab_id, label in _PAGE_TABS:
        selected = tab_id == active
        classes = "page-tab page-tab--empty" if tab_id in empty else "page-tab"
        tag = '<span class="tab-tag">not collected</span>' if tab_id in empty else ""
        buttons.append(
            f'<button type="button" class="{classes}" role="tab" id="tab-{tab_id}" '
            f'aria-controls="panel-{tab_id}" aria-selected="{"true" if selected else "false"}" '
            f'tabindex="{"0" if selected else "-1"}" data-page-tab="{tab_id}">'
            f"{_esc(label)}{tag}</button>"
        )
    return (
        '<div class="page-tablist" role="tablist" aria-label="Briefing sections">'
        '<div class="page-tablist-inner">'
        + "".join(buttons)
        + "</div></div>"
    )


def _page_panel(tab_id: str, inner: str, *, active: bool) -> str:
    hidden = "" if active else " hidden"
    active_cls = " is-active" if active else ""
    return (
        f'<section class="page-panel{active_cls}" role="tabpanel" id="panel-{tab_id}" '
        f'aria-labelledby="tab-{tab_id}" data-page-panel="{tab_id}"{hidden}>'
        f"{inner}</section>"
    )


def _telemetry_or_note(fragment: str, env: dict[str, Any] | None, empty_sentence: str) -> str:
    if fragment and fragment.strip():
        return fragment
    if isinstance(env, dict) and env.get("platform_detected", True):
        return f'<p class="empty-note">{_esc(empty_sentence)}</p>'
    return _not_collected("aiscan telemetry -OtelFile <file> -SplunkExport <file>")


def build_html(
    evidence_root: Path,
    *,
    customer: str | None,
    operator: str | None,
    local_links: bool = False,
    show_secrets: bool | None = None,
    mask_secrets: bool = False,
    lang: str = i18n.DEFAULT_LANG,
) -> str:
    # Raises ValueError for an unsupported language before any work is done.
    lang = i18n.normalize_lang(lang)
    # Default briefing shows values. --local-links alone keeps them masked.
    # --mask-secrets (and AISCAN_REDACT / -Redact) always masks them.
    if mask_secrets:
        requested_reveal = False
        explicit_reveal = False
    elif show_secrets is None:
        requested_reveal = not local_links
        explicit_reveal = False
    else:
        requested_reveal = bool(show_secrets)
        explicit_reveal = requested_reveal
    show_secrets = _effective_reveal(requested_reveal, warn=explicit_reveal)
    local_links = _effective_local_links(local_links or show_secrets)
    envelopes = load_evidence(evidence_root)
    discovery = envelopes.get("discovery")
    runs_list = load_collectors_run(evidence_root)
    runs_map = {str(r.get("name", "")): r for r in runs_list}

    meta = read_frontmatter(evidence_root)
    customer_name = customer or meta.get("customer") or "Unknown customer"
    operator_name = operator or meta.get("operator") or "Unknown operator"
    generated_at = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    engagement_date = engagement_dates(evidence_root, envelopes)

    findings, secret_stats = present_findings(aggregate_findings(envelopes))
    counts = severity_counts(findings)
    tools_rows = build_tools_table(envelopes, discovery, runs_map)
    posture_grid = render_posture_grid(envelopes)
    tool_names = detected_tool_names(envelopes, tools_rows)

    evidence_ctx = EvidenceContext(
        evidence_root,
        local_links,
        reveal=show_secrets,
        envelopes=envelopes,
    )
    findings_tabs, findings_panels = render_findings_section(
        findings,
        evidence_root=evidence_root,
        local_links=local_links,
        reveal=show_secrets,
        envelopes=envelopes,
    )
    appendix_rows, appendix_note = render_appendix_grouped(findings)

    secrets_env = envelopes.get("secrets-scan")
    total_secret_hits = _as_int(_summary_dict(secrets_env).get("hits"))
    git_env = envelopes.get("git-posture")
    git_repos = _as_int(_summary_dict(git_env).get("repos_scanned"))

    manifest_header, manifest_attest = manifest_briefing_text(manifest_sha256(evidence_root))

    css = (TEMPLATES_DIR / "briefing.css").read_text(encoding="utf-8") + "\n" + REPORT_V2_CSS

    # The changes envelope is loaded on its own. It is not in `envelopes`.
    changes_env = load_changes_envelope(evidence_root)
    changes_section = render_changes_section(changes_env)
    if changes_section:
        changes_panel = changes_section
    else:
        changes_panel = _not_collected("scan diff")

    telemetry_env = envelopes.get("telemetry")
    approvals_panel = _telemetry_or_note(
        render_approvals_section(telemetry_env),
        telemetry_env,
        "This telemetry export has no approval events.",
    )
    usage_panel = _telemetry_or_note(
        render_usage_section(telemetry_env),
        telemetry_env,
        "This telemetry export has no usage rows.",
    )

    cloud_env = envelopes.get("cloud-agents")
    cloud_section = render_cloud_agents_section(cloud_env)
    if not cloud_section:
        cloud_section = _not_collected("aiscan cloud-agents")
    grok_bot_note = "" if envelopes.get("grok-bot") else _not_collected("aiscan grok-bot")

    cloud_line = _cloud_headline(cloud_env)
    approvals_line = _approvals_headline(telemetry_env)
    summary_cards = [
        _summary_card("Agents and harnesses", _agent_status_list(envelopes)),
        _summary_card("What changed since last scan", _changes_card_html(changes_env)),
    ]
    if cloud_line:
        summary_cards.append(_summary_card("Cloud agents", f"<p>{_esc(cloud_line)}</p>"))
    if approvals_line:
        summary_cards.append(
            _summary_card("Telemetry approvals", f"<p>{_esc(approvals_line)}</p>")
        )

    category_count = len({f.get("category") for f in findings if f.get("category")})
    if show_secrets:
        values_hint = " This copy shows the matched values and the text around them."
    else:
        values_hint = (
            " Values are masked in this copy. Rebuild without -Redact "
            "(or with -ShowSecrets) to see them."
        )
    findings_inner = f"""<section id="findings" class="section">
  <div class="wrap">
    <header class="sh">
      <div class="kicker"><span class="num">/03</span><span class="kicker-label">FINDINGS</span></div>
      <h2 class="h2">{sum(counts.values())} findings across {category_count} categories.</h2>
      <p class="sub">Tabs below are exposure categories. Search covers the findings table on every category tab and stays on the tab you are viewing. Samples are unredacted unless this scan used -Redact. Secret-scanner hits are grouped by rule and severity, with the hit count in the evidence column. Likely test values are labeled and counted as low. Select a row to open it: what to do about it, then every place it was found, with the tool, file, and line.{values_hint}</p>
    </header>
    <div class="sev-bar">
      <div class="hdr">
        <span>severity distribution · n = {sum(counts.values())}</span>
        <span>{_esc(render_severity_bar_note(counts, envelopes, secret_stats))}</span>
      </div>
      <div class="sev-bar-track">{render_severity_bar_segments(counts)}</div>
    </div>
    <div class="cases" style="margin-top: 28px;">{render_risk_register(findings, evidence_ctx)}</div>
    <div class="filter">
      <label class="filter-label" for="findings-search">Search findings</label>
      <input id="findings-search" type="search" placeholder="title, sample text, or tag" />
      <button type="button" id="findings-search-clear" hidden>Clear search</button>
    </div>
    <p id="findings-search-status" class="search-status" aria-live="polite"></p>
    <div id="findings-search-other" class="search-other"></div>
    <div class="tab-bar" id="findings-tabs" role="tablist" aria-label="Finding categories">{findings_tabs}</div>
    {findings_panels}
    <header class="sh" style="margin-top: 48px;">
      <div class="kicker"><span class="num">/08</span><span class="kicker-label">APPENDIX</span></div>
      <h2 class="h2">Evidence index</h2>
      <p class="sub">Secret-scanner hits collapse to one row per rule and severity, with a hit count. Rows labeled likely test value were downgraded to low and kept. Expand a finding row above for the stored sample and the files where the scanner recorded the hits.</p>
    </header>
    {appendix_note}
    <div class="table-wrap appendix-table" style="max-height: none;">
      <table>
        <thead><tr><th>Severity</th><th>Finding</th><th>Hits</th><th>Evidence reference</th></tr></thead>
        <tbody>{appendix_rows}<tr class="filter-empty" hidden><td colspan="4">No findings match this search.</td></tr></tbody>
      </table>
    </div>
  </div>
</section>"""

    collector_rows, collector_show_duration = render_collectors_table(envelopes, runs_list)
    if manifest_header.startswith("Manifest SHA-256"):
        attest_html = manifest_attest
    else:
        attest_html = ""
    if _is_placeholder_name(operator_name):
        sig_line = _esc(generated_at)
    else:
        sig_line = f"{_esc(operator_name)} · {_esc(generated_at)}"
    agents_inner = f"""<section id="agents" class="section">
  <div class="wrap">
    <header class="sh" id="agents-recorded">
      <div class="kicker"><span class="num">/04</span><span class="kicker-label">AGENTS AND COLLECTORS</span></div>
      <h2 class="h2">What each collector recorded.</h2>
      <p class="sub">Presence, counts, and posture only. The account table names the signed-in identity for each tool. Prompts, transcript text, and secret values stay out of this page. Grok Bot is the desktop app, separate from Grok Build. Cloud agents are an opt-in inventory.</p>
    </header>
    <nav class="agents-toc" aria-label="On this tab">
      <button type="button" data-jump="agents-accounts">Accounts</button>
      <button type="button" data-jump="agents-posture">Posture</button>
      <button type="button" data-jump="agents-permissions">Permissions</button>
      <button type="button" data-jump="agents-counts">Chat, secrets, git</button>
      <button type="button" data-jump="agents-scope">How this was produced</button>
    </nav>
    {render_accounts_block(envelopes.get("accounts"))}
    <div id="agents-posture">
    {render_cover_status(envelopes, runs_map, counts)}
    {posture_grid}
    </div>
    <header class="sh" id="agents-permissions" style="margin-top: 36px;">
      <div class="kicker"><span class="num">/04b</span><span class="kicker-label">PERMISSIONS</span></div>
      <h2 class="h2">Configured permission surface.</h2>
    </header>
    {grok_bot_note}
    {render_permissions_section(envelopes)}
    {cloud_section}
    <header class="sh" id="agents-counts" style="margin-top: 36px;">
      <div class="kicker"><span class="num">/05</span><span class="kicker-label">CHAT, SECRETS, GIT</span></div>
      <h2 class="h2">Counts from chat, secrets, and git collectors.</h2>
      <p class="sub">Transcript text stays in local raw/. This page shows file counts and hit totals. Samples follow the scan's redaction setting.</p>
    </header>
    {render_chat_section(envelopes.get("chat-history"))}
    <div class="two-col">
      <div class="panel"><h3>Secrets scan · {total_secret_hits} hits</h3>{render_secrets_section(secrets_env)}</div>
      <div class="panel"><h3>Git posture · {git_repos} repos</h3>{render_git_section(git_env)}</div>
    </div>
    <header class="sh" id="agents-scope" style="margin-top: 36px;">
      <div class="kicker"><span class="num">/07</span><span class="kicker-label">COLLECTION SCOPE</span></div>
      <h2 class="h2">How this evidence was produced.</h2>
    </header>
    {render_collection_scope(tools_rows)}
    <div class="table-wrap table-scroll" style="max-height: none;"><table>
      <thead><tr><th>Collector</th><th>Work performed</th><th>Completed at</th>{'<th>Duration</th>' if collector_show_duration else ''}<th>Version</th><th>Status</th></tr></thead>
      <tbody>{collector_rows}</tbody>
    </table></div>
    <div class="attestation">
      {attest_html}
      <p>Raw evidence stays in the local output directory.</p>
      <div class="sig-line">{sig_line}</div>
    </div>
  </div>
</section>"""

    # Same line as run-origin.txt. Missing file is an older folder: unknown.
    origin_line = format_origin_line(load_run_origin(evidence_root))
    if manifest_header.startswith("Manifest SHA-256"):
        manifest_item = f"<li><span class=\"meta-dash\">—</span>{_esc(manifest_header)}</li>"
    else:
        manifest_item = ""
    meta_items = [
        f"<li><span class=\"meta-dash\">—</span>Run origin · {_esc(origin_line)}</li>",
    ]
    if not _is_placeholder_name(customer_name):
        meta_items.append(
            f"<li><span class=\"meta-dash\">—</span>Customer · <strong>{_esc(customer_name)}</strong></li>"
        )
    if engagement_date.strip().lower() not in {"", "unknown"}:
        meta_items.append(
            f"<li><span class=\"meta-dash\">—</span>Engagement · {_esc(engagement_date)}</li>"
        )
    if not _is_placeholder_name(operator_name):
        meta_items.append(
            f"<li><span class=\"meta-dash\">—</span>Operator · {_esc(operator_name)}</li>"
        )
    if manifest_item:
        meta_items.append(manifest_item)
    footer_who = "" if _is_placeholder_name(customer_name) else f" · {_esc(customer_name)}"
    if _is_placeholder_name(customer_name):
        title = _esc("AI Coding Tool Exposure Review")
    else:
        title = _esc(f"{customer_name} · AI Coding Tool Exposure Review")
    empty_tabs = {
        tab_id
        for tab_id, fragment in (
            ("changes", changes_panel),
            ("approvals", approvals_panel),
            ("usage", usage_panel),
        )
        if _panel_not_collected(fragment)
    }
    noindex_meta = '<meta name="robots" content="noindex" />' if local_links else ""
    if show_secrets:
        local_banner = (
            '<div class="local-links-banner secrets-banner" role="note">'
            "<span>Contains secret values, transcript excerpts, and local file paths. "
            "Keep this file on this machine and delete it when you are done.</span> "
            '<button type="button" class="toggle-values" aria-pressed="false">Hide values</button>'
            "</div>"
        )
    elif local_links:
        local_banner = (
            '<div class="local-links-banner" role="note">Contains local file paths. '
            "Don't share this file. Build without -LocalLinks for a shareable copy.</div>"
        )
    else:
        local_banner = ""
    if show_secrets:
        surface_note = (
            "This copy includes matched secret values and short transcript excerpts on the "
            "Findings tab. It does not include full prompts or transcripts."
        )
    else:
        surface_note = (
            "Presence and counts only. This page does not include prompts, transcript text, "
            "or secret values."
        )
    findings_intro = f"""<header class="report-summary compact" id="top">
    <div class="wrap">
      <div class="mono-eyebrow"><span>ENDPOINT POSTURE BRIEFING</span></div>
      <h1 class="display">AI coding tool exposure<span class="display-period">.</span></h1>
      <p class="lede">{_esc(render_hero_lede(tool_names, counts))}</p>
      <ul class="meta-list">{''.join(meta_items)}</ul>
      <header class="sh">
        <div class="kicker"><span class="num">/01</span><span class="kicker-label">EXECUTIVE SUMMARY</span></div>
        <h2 class="h2">{_esc(render_executive_headline(counts))}</h2>
        <p class="sub">{_esc(render_executive_sub(envelopes, counts))}</p>
      </header>
      <div class="sev-strip">
        <div><div class="lbl">Critical</div><div class="v red">{counts.get("critical", 0)}</div><div class="note">needs action</div></div>
        <div><div class="lbl">High</div><div class="v amber">{counts.get("high", 0)}</div><div class="note">high priority</div></div>
        <div><div class="lbl">Medium</div><div class="v yellow">{counts.get("medium", 0)}</div><div class="note">policy / backlog</div></div>
        <div><div class="lbl">Low</div><div class="v green">{counts.get("low", 0)}</div><div class="note">informational</div></div>
      </div>
      <p class="posture-grid-caption">These counts are finding rows. A row's evidence number is how many underlying hits it stands for, so a hit total can be larger than the row total.</p>
      <div class="summary-cards">{''.join(summary_cards)}</div>
      <p class="surface-note">{surface_note}</p>{device_link(envelopes)}
    </div>
  </header>"""
    html_doc = f"""<!doctype html>
<html lang="{i18n.t('meta.html_lang', lang)}">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover" />
  <title>{title}</title>
  {noindex_meta}
  <style>
{css}
  </style>
</head>
<body>
  {local_banner}
  {_page_tabs(empty=empty_tabs)}
  <main>
    {_page_panel("findings", findings_intro + render_device_check(envelopes, evidence_ctx) + render_web_tracking(envelopes, evidence_ctx) + findings_inner, active=True)}
    {_page_panel("access-map", render_access_map_section(envelopes), active=False)}
    {_page_panel("changes", changes_panel, active=False)}
    {_page_panel("agents", agents_inner, active=False)}
    {_page_panel("approvals", approvals_panel, active=False)}
    {_page_panel("usage", usage_panel, active=False)}
    {_page_panel("coverage", render_coverage_gaps(envelopes), active=False)}
  </main>
  <footer class="footer">
    <div class="foot-inner">
      <span>aiscan briefing{footer_who}</span>
      <span class="foot-meta"><span>{_esc(engagement_date) if engagement_date.strip().lower() not in {"", "unknown"} else ""}</span></span>
    </div>
  </footer>
  <script>
{REPORT_V2_JS}
  </script>
</body>
</html>
"""
    # The page is built in English. Other languages swap the visible text last.
    return i18n.translate_html(number_section_kickers(html_doc), lang)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Build executive HTML briefing from aiscan evidence.")
    parser.add_argument("--evidence-root", required=True, help="Engagement root directory")
    parser.add_argument("--out", required=True, help="Output HTML path")
    parser.add_argument("--customer", default=None, help="Customer name override")
    parser.add_argument("--operator", default=None, help="Operator name override")
    parser.add_argument(
        "--local-links",
        action="store_true",
        help="Show full local paths with Copy path and folder links (do not share the output)",
    )
    parser.add_argument(
        "--show-secrets",
        action="store_true",
        help="Show each matched value and the text around it, with full local paths. "
        "Implies --local-links. The output must stay on this machine. Ignored under AISCAN_REDACT. "
        "The default briefing already shows values when redaction is off.",
    )
    parser.add_argument(
        "--mask-secrets",
        action="store_true",
        help="Keep matched values out of the briefing even when redaction is off. "
        "Used by -AgentMode. -Redact already implies this.",
    )
    parser.add_argument(
        "--lang",
        choices=i18n.SUPPORTED_LANGS,
        default=i18n.DEFAULT_LANG,
        help="Briefing language: en (default) or es (Spanish). Evidence files stay as recorded.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    root = Path(args.evidence_root)
    out = Path(args.out)

    try:
        html_content = build_html(
            root,
            customer=args.customer,
            operator=args.operator,
            local_links=args.local_links,
            show_secrets=True if args.show_secrets else None,
            mask_secrets=args.mask_secrets,
            lang=args.lang,
        )
    except (FileNotFoundError, ValueError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(html_content, encoding="utf-8", newline="\n")
    print(f"Wrote {display_path(out, root)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
