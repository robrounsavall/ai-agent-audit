"""
Shared helpers for aiscan collectors.

Sanitization, envelope construction, atomic evidence writes, and CLI utilities.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import socket
import sys
import tempfile
from datetime import datetime
from pathlib import Path
from typing import Any, Iterable

from tool_version import tool_version

USERPROFILE = Path(os.environ.get("USERPROFILE", Path.home()))
APPDATA = Path(os.environ.get("APPDATA", USERPROFILE / "AppData" / "Roaming"))

# JSON under evidence/ that is not a collector envelope. The agent summary,
# scan diff, and briefing all skip these stems.
DERIVED_EVIDENCE_STEMS = frozenset({"changes", "agent-summary", "run-status"})

# Common developer code roots checked by cursor, grok, git-posture and
# secrets-scan when no --repo-roots is given. Directory names only; each is
# used iff it exists.
DEFAULT_REPO_ROOT_NAMES = (
    "repos", "code", "src", "projects", "source", "dev", "git", "work",
    "workspace", "cursor-projects",
)
DEFAULT_REPO_ROOT_EXTRA = (
    ("Documents", "GitHub"),
    ("Documents", "repos"),
)


def default_repo_roots() -> list[Path]:
    """Return the default repo roots that exist under the user profile."""
    home = Path(os.environ.get("USERPROFILE", Path.home()))
    roots = [home / name for name in DEFAULT_REPO_ROOT_NAMES]
    roots += [home.joinpath(*parts) for parts in DEFAULT_REPO_ROOT_EXTRA]
    return [r for r in roots if r.exists()]

# Vendor and header patterns sit above the length-only matchers. A dashed key
# such as sk-ant- never reaches 32 characters in one run, and a short Bearer
# or password= value would otherwise be left intact.
SECRET_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("aws_key", re.compile(r"AKIA[0-9A-Z]{16}")),
    ("github_pat", re.compile(r"gh[pousr]_[A-Za-z0-9_]{20,}")),
    ("slack_token", re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}")),
    (
        "vendor_token",
        re.compile(
            r"(?<![A-Za-z0-9])(?:sk-ant-|sk-proj-|xai-)[A-Za-z0-9_-]{8,}(?![A-Za-z0-9_-])"
        ),
    ),
    (
        "google_api",
        re.compile(r"(?<![A-Za-z0-9])AIza[A-Za-z0-9_-]{12,}(?![A-Za-z0-9_-])"),
    ),
    (
        "authorization",
        re.compile(
            r"(?i)\bAuthorization\s*:\s*\S+(?:\s+[A-Za-z0-9._~+/=-]{6,})?"
        ),
    ),
    (
        "bearer",
        re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{6,}"),
    ),
    (
        "password_assign",
        re.compile(r"""(?i)\bpassword\s*=\s*[^\s&#"']+"""),
    ),
    (
        "url_userinfo",
        re.compile(r"(?i)\b[a-z][a-z0-9+.-]*://[^/\s:@]+(?::[^/\s@]+)?@"),
    ),
    (
        "generic_secret",
        re.compile(r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/=]{32,}(?![A-Za-z0-9+/=])"),
    ),
    ("hex_secret", re.compile(r"(?<![A-Fa-f0-9])[A-Fa-f0-9]{32,}(?![A-Fa-f0-9])")),
]

EXPOSURE_CATEGORIES = {
    "bash": "Shell Execution",
    "powershell": "Shell Execution",
    "mcp_tool": "MCP Tooling",
    "web_fetch": "Network Egress",
    "edit": "Data Access",
    "approval_event": "Shell Execution",
    "other": "General Tooling",
}


def sha256_short(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()[:12]


def sha256_full(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def redact_scope_label(name: str, scope: str) -> str:
    label = name or "unknown"
    if redaction_disabled():
        # Local aiscan output may show a readable project/user label, but keep it
        # to the final path segment so full filesystem paths still stay out of
        # report tables.
        safe_label = label.rstrip("\\/")
        safe_label = re.split(r"[\\/]", safe_label)[-1] or "unknown"
        if scope == "user" and safe_label in {"global", "session", "session_snapshot"}:
            return f"user:{safe_label}"
        return f"{scope}:{safe_label}"
    return f"{scope}#{sha256_short(label)}"


def _is_plausible_secret(secret_type: str, value: str) -> bool:
    """Reject false positives from the length-only matchers.

    The generic/hex matchers fire on any 32+ char run, which also catches long
    camelCase identifiers (e.g. "skipDangerousModePermissionPrompt=") where the
    char class swallowed a trailing assignment '='. A real base64/hex key or
    token of that length always carries a digit; a word does not. The structured
    matchers (aws/github/slack) are specific enough to trust as-is.
    """
    if secret_type in ("generic_secret", "hex_secret"):
        return any(c.isdigit() for c in value)
    return True


def _mask_match(secret_type: str, match: re.Match[str]) -> str:
    value = match.group(0)
    if _is_plausible_secret(secret_type, value):
        return f"****REDACTED:{secret_type}****"
    return value


def mask_secrets(text: str, *, filesystem_path: bool = False) -> str:
    if not text:
        return text
    masked = text
    for secret_type, pattern in SECRET_PATTERNS:
        if filesystem_path and secret_type == "generic_secret":
            # Slash-separated paths can look like a single base64 token.
            continue
        masked = pattern.sub(
            lambda m, st=secret_type: _mask_match(st, m), masked
        )
    return masked


def looks_like_secret(text: str) -> bool:
    if not text:
        return False
    return any(
        _is_plausible_secret(name, m.group(0))
        for name, pattern in SECRET_PATTERNS
        for m in pattern.finditer(text)
    )


def secret_types_in(text: str) -> list[str]:
    return [
        name
        for name, pattern in SECRET_PATTERNS
        if any(_is_plausible_secret(name, m.group(0)) for m in pattern.finditer(text))
    ]


# Per-hit location of secret-shaped text. Used by the collectors that write
# hit rows under raw/ so the briefing can show where each value sits.
#
# One span of text is reported once. The length-only matchers overlap the
# vendor ones (the tail of a ghp_ token is also a 32+ character run) and each
# other (every hex run is also a base64 run), so the specific pattern wins and
# hex is tried before generic.
_HIT_PRIORITY = {"hex_secret": 1, "generic_secret": 2}
HIT_CONTEXT_CHARS = 80


# A base64 image or a minified bundle is one unbroken run of thousands of
# characters. That is a blob, not a credential, so the length-only matchers
# skip a run longer than this when listing hits.
HIT_MAX_UNSTRUCTURED_LEN = 512


# --------------------------------------------------------------------------- #
# Noise filter for listed hits
#
# mask_secrets() deliberately over-matches: masking a harmless string costs
# nothing. A list of hits is the opposite. Every row is something a person
# has to read, so a row that is plainly not a credential is dropped here.
# These checks apply to secret_spans() only. Masking is unchanged.
# --------------------------------------------------------------------------- #
_PLACEHOLDER_WORDS = frozenset({
    "password", "passwd", "pass", "pwd", "secret", "changeme", "change_me",
    "example", "test", "testing", "none", "null", "nil", "undefined", "true",
    "false", "xxx", "xxxx", "xxxxx", "redacted", "hidden", "token", "string",
    "value", "placeholder", "dummy", "sample", "foo", "bar", "your_password",
    "yourpassword", "your_token", "yourtoken", "your_key", "api_key", "apikey",
    "user", "username", "admin", "root", "postgres", "empty", "todo",
})
_PLACEHOLDER_SYNTAX_RE = re.compile(r"[$<>{}\[\]%*]|\.\.\.|^x{3,}$|^\*+$", re.I)
_LOCAL_HOST_RE = re.compile(r"^(?:localhost|127\.0\.0\.1|\[?::1\]?|0\.0\.0\.0|host\.docker\.internal)(?![A-Za-z0-9.-])", re.I)

# Object ids that vendors write as <prefix>_<hex>: OpenAI response items,
# Anthropic tool calls, and the like. They identify a message. They do not
# authenticate anything.
_ID_PREFIX_RE = re.compile(
    r"(?:^|[^A-Za-z0-9])(?:rs|fc|msg|ws|ctc|resp|call|item|run|thread|toolu|srvtoolu|"
    r"req|chatcmpl|cmpl|file|asst|step|evt|sess|conv|turn|exec|av_agt|ig|mcp|rev|"
    r"batch|task|span|trace)_$",
    re.I,
)
# A JSON key or variable name just before the value that says what it is.
_BENIGN_KEY_RE = re.compile(
    r"(?:encrypted_content|encrypted|signature|sig|thinking|hash|shapehash|digest|"
    r"requestdigest|checksum|integrity|etag|md5|sha\d*|commit|commit_hash|commitid|"
    r"commit_id|revision|rev|tree|parent|blob|oid|object|trace_id|traceid|span_id|"
    r"spanid|request_id|requestid|uuid|guid|fingerprint|thumbprint|nonce|tail|"
    r"cursor|image|data|base64|content|uri|url|href|src|path|filename|file)"
    r"[\"'\\]*\s*[:=]\s*[\[\(]?\s*(?:[A-Za-z0-9+/=_-]{0,80}[\"'\\,\s]+){0,3}[\"'\\]*$",
    re.I,
)
_HEX_COMMON_HASH_CONTEXT_RE = re.compile(
    # No leading \b on commit/hash/digest: in a JSON-escaped log the word
    # follows a literal "\n", which reads as the letter n glued to it.
    r"(?:commit\b|\bsha\b|hash\b|digest\b|\bgit\b|\bblob\b|\btree\b|\bmerge\b|"
    r"\bcherry-pick\b|\brevert\b|\bcheckout\b|\bHEAD\b|[0-9a-f]{7,40}\.\.)[^\n]{0,40}$",
    re.I,
)


def shannon_entropy(value: str) -> float:
    """Bits per character. Random base64 is near 5, prose and paths near 4."""
    if not value:
        return 0.0
    import math
    from collections import Counter as _Counter

    total = len(value)
    return -sum((n / total) * math.log2(n / total) for n in _Counter(value).values())


def _credential_like(token: str) -> bool:
    """True when a token could be a real credential and not a word or a slot."""
    token = token.strip("\"'`,;)(\\")
    if len(token) < 12 or _PLACEHOLDER_SYNTAX_RE.search(token):
        return False
    if token.lower() in _PLACEHOLDER_WORDS:
        return False
    has_digit = any(c.isdigit() for c in token)
    mixed_case = any(c.islower() for c in token) and any(c.isupper() for c in token)
    return has_digit or (mixed_case and len(token) >= 20)


def _placeholder_value(value: str) -> bool:
    value = value.strip("\"'`,;)(\\")
    return (
        not value
        or value.lower() in _PLACEHOLDER_WORDS
        or bool(_PLACEHOLDER_SYNTAX_RE.search(value))
    )


def _path_like(value: str) -> bool:
    """A/long/path/of/words, not a base64 string that happens to hold slashes."""
    if value.count("/") < 2:
        return False
    segments = [seg for seg in value.split("/") if seg]
    if not segments:
        return True
    wordy = sum(1 for seg in segments if len(seg) <= 24 and re.fullmatch(r"[A-Za-z][A-Za-z0-9]*\d{0,4}|\d{1,4}", seg))
    return wordy >= max(2, (len(segments) * 2 + 2) // 3)


def hit_is_noise(secret_type: str, text: str, start: int, end: int) -> bool:
    """True when a match is plainly not a credential and should not be listed."""
    value = text[start:end]
    before = text[max(0, start - 96):start]
    if secret_type == "authorization":
        parts = value.split(":", 1)[1].split()
        if not parts:
            return True
        scheme_only = len(parts) == 1 and parts[0].strip("\"'`,;\\").lower() in (
            "bearer", "basic", "token", "digest", "negotiate", "apikey", "api-key",
        )
        return scheme_only or not _credential_like(parts[-1])
    if secret_type == "bearer":
        return not _credential_like(value.split(None, 1)[1] if " " in value or "\t" in value else "")
    if secret_type == "password_assign":
        return _placeholder_value(value.split("=", 1)[1])
    if secret_type == "url_userinfo":
        creds = value.split("://", 1)[1].rstrip("@")
        user, sep, password = creds.partition(":")
        if not sep or _placeholder_value(password) or _placeholder_value(user) and user.lower() not in ("user", "admin", "root", "postgres"):
            return True
        # user:user or postgres:postgres on this machine is a dev default.
        return bool(_LOCAL_HOST_RE.match(text[end:end + 40])) and (
            password.lower() == user.lower() or password.lower() in _PLACEHOLDER_WORDS
        )
    if secret_type == "hex_secret":
        if _ID_PREFIX_RE.search(before) or _BENIGN_KEY_RE.search(before):
            return True
        if len(value) in (40, 64) and _HEX_COMMON_HASH_CONTEXT_RE.search(before):
            return True
        # 32 random hex characters use about 14 of the 16 digits. A run built
        # from a handful is padding or a pattern, not a key.
        if len(set(value.lower())) < 8:
            return True
        # A hex run glued to more identifier text is part of a longer id.
        prev, nxt = text[start - 1:start], text[end:end + 1]
        return prev in ("_", "-") or nxt in ("_", "-") or prev.isalnum() or nxt.isalnum()
    if secret_type == "generic_secret":
        if _path_like(value) or _BENIGN_KEY_RE.search(before) or _ID_PREFIX_RE.search(before):
            return True
        core = value.rstrip("=")
        if len(set(core)) < 12 or shannon_entropy(core) < 4.0:
            return True
        # An alphabet written out for an encoder or a random-string helper.
        if "abcdefghijklm" in core.lower() or "0123456789" in core:
            return True
        prev, nxt = text[start - 1:start], text[end:end + 1]
        return prev in ("_", "-", ".", "%", "\\") or nxt in ("_", "-", ".", "%")
    return False


def secret_spans(text: str) -> list[tuple[str, int, int]]:
    """Every listable secret match as (type, start, end), in text order.

    Overlapping matches collapse to the most specific pattern, and a match
    that hit_is_noise() rejects is left out. A rejected match still claims
    its span, so a looser pattern cannot report the same text instead.
    """
    if not text:
        return []
    ordered = sorted(
        SECRET_PATTERNS, key=lambda item: _HIT_PRIORITY.get(item[0], 0)
    )
    claimed: list[tuple[int, int]] = []
    found: list[tuple[str, int, int]] = []
    import bisect

    for secret_type, pattern in ordered:
        fresh: list[tuple[int, int]] = []
        for match in pattern.finditer(text):
            start, end = match.span()
            if end <= start or not _is_plausible_secret(secret_type, match.group(0)):
                continue
            if secret_type in _HIT_PRIORITY and end - start > HIT_MAX_UNSTRUCTURED_LEN:
                continue
            pos = bisect.bisect_right(claimed, (start, end))
            if pos and claimed[pos - 1][1] > start:
                continue
            if pos < len(claimed) and claimed[pos][0] < end:
                continue
            fresh.append((start, end))
            if not hit_is_noise(secret_type, text, start, end):
                found.append((secret_type, start, end))
        if fresh:
            claimed = sorted(claimed + fresh)
    found.sort(key=lambda item: item[1])
    return found


class LineIndex:
    """Map a character offset to a 1-based (line, column)."""

    def __init__(self, text: str):
        self._text = text
        self._starts = [0]
        find = text.find
        pos = find("\n")
        while pos != -1:
            self._starts.append(pos + 1)
            pos = find("\n", pos + 1)

    def locate(self, offset: int) -> tuple[int, int]:
        import bisect

        line = bisect.bisect_right(self._starts, offset)
        return line, offset - self._starts[line - 1] + 1

    def line_bounds(self, offset: int) -> tuple[int, int]:
        import bisect

        line = bisect.bisect_right(self._starts, offset)
        start = self._starts[line - 1]
        end = self._starts[line] - 1 if line < len(self._starts) else len(self._text)
        return start, end


_CONTEXT_WS_RE = re.compile(r"[\x00-\x1f\x7f]+")


def hit_context(
    text: str,
    start: int,
    end: int,
    index: LineIndex,
    width: int = HIT_CONTEXT_CHARS,
) -> tuple[str, str]:
    """Text on the same line just before and just after a match.

    A JSONL record can be megabytes on one line, so each side is cut to
    ``width`` characters. Control characters become one space.
    """
    line_start, line_end = index.line_bounds(start)
    before = text[max(line_start, start - width):start]
    after = text[end:min(line_end, end + width)]
    return _CONTEXT_WS_RE.sub(" ", before), _CONTEXT_WS_RE.sub(" ", after)


# Generic absolute-path matcher. Unquoted segments exclude whitespace so the
# match does not run past a path into surrounding prose. The running operator's
# own profile (which may contain spaces, e.g. "Test User") is handled by
# the literal pass in redact_paths() before this regex runs. Quoted paths and
# the username segment of C:\Users\... may contain spaces. UNC (\\server\share
# and \\wsl$\...) is included; bare //host/path is not, so https:// URLs stay.
_GENERIC_PATH_RE = re.compile(
    r"""(?ix)
    (?:
        "(?:[A-Za-z]:[\\/]|\\\\)[^"\r\n]+"             # quoted Windows or UNC
      | '(?:[A-Za-z]:[\\/]|\\\\)[^'\r\n]+'             # single-quoted
      | \\\\[^\\/:*?"<>|\r\n\s]+\\(?:[^\\/:*?"<>|\r\n\s]+\\?)+  # UNC \\server\share, \\wsl$\...
      | [A-Za-z]:[\\/]Users[\\/][^\\/:*?"<>|\r\n]+?[\\/](?:[^\\/:*?"<>|\r\n\s]+[\\/]?)*
      | [A-Za-z]:[\\/](?:[^\\/:*?"<>|\r\n\s]+[\\/]?)+   # Windows  C:\a\b
      | /mnt/[a-z]/(?:[^/\0"'\r\n\s]+/?)+                # WSL      /mnt/c/a/b
      | /(?:home|Users)/(?:[^/\0"'\r\n\s]+/?)+           # POSIX    /home/x  /Users/x
    )
    """
)


def _hash_path(raw: str) -> str:
    norm = raw.rstrip("\\/").replace("\\", "/").lower()
    return f"<path#{sha256_short(norm)}>"


def redact_paths(text: str) -> str:
    """Replace identifying filesystem paths with stable hashed tokens.

    Two passes:
      1. Literal removal of the running user's profile dir and bare username
         across Windows, WSL, mac, and POSIX forms. This catches usernames that
         contain spaces, which the generic regex cannot. Replacements require
         an alphanumeric boundary, so a short name such as "dev" does not
         rewrite "development", and a short profile does not eat a longer
         directory that only shares its prefix.
      2. Generic absolute paths, including UNC and quoted paths -> <path#hash>.

    Deterministic: the same path always maps to the same token, so evidence
    stays correlatable without exposing the value. Applied centrally by
    make_rule() and make_finding(); collectors do not call it directly.
    """
    if not text:
        return text

    out = text
    user = USERPROFILE.name
    profile = str(USERPROFILE)
    drive = profile[0].lower() if len(profile) > 1 and profile[1:2] == ":" else "c"
    variants = {
        profile,
        profile.replace("\\", "/"),
        f"/mnt/{drive}/Users/{user}",
        f"/home/{user}",
        f"/Users/{user}",
    }
    for variant in sorted((v for v in variants if v), key=len, reverse=True):
        out = re.sub(
            r"(?<![A-Za-z0-9])" + re.escape(variant) + r"(?![A-Za-z0-9])",
            "<userprofile>",
            out,
            flags=re.IGNORECASE,
        )

    if user:
        out = re.sub(
            r"(?<![A-Za-z0-9])" + re.escape(user) + r"(?![A-Za-z0-9])",
            "<user>",
            out,
            flags=re.IGNORECASE,
        )

    out = _GENERIC_PATH_RE.sub(lambda m: _hash_path(m.group(0)), out)
    return out


def redaction_disabled() -> bool:
    """True unless AISCAN_REDACT is set to a truthy value.

    aiscan runs on the operator's own machine, where masking real rules and
    paths only hides the thing being inspected — so unredacted is the default
    everywhere, including standalone collector runs. Set AISCAN_REDACT=1 (or
    pass -Redact to aiscan.ps1) to mask output you intend to share.
    """
    return os.environ.get("AISCAN_REDACT", "").strip().lower() not in ("1", "true", "yes")


def sanitize_text(text: str) -> str:
    """Defense-in-depth: redact identifying paths, then mask secret values."""
    if redaction_disabled():
        return text
    return mask_secrets(redact_paths(text))


def clip_sanitized(text: str, limit: int) -> str:
    """Mask the whole value, then keep the first ``limit`` characters.

    Cutting first can split a token so a later mask no longer recognizes it,
    and the fragment is what gets stored.
    """
    if not isinstance(text, str):
        text = "" if text is None else str(text)
    clipped = sanitize_text(text)
    if limit < 0:
        return ""
    return clipped[:limit]


def hostname_short() -> str:
    return socket.gethostname().split(".")[0]


def compute_scope_hash(paths: Iterable[str | Path]) -> str:
    normalized = sorted({str(Path(p).resolve()) for p in paths if p})
    payload = "\n".join(normalized)
    return sha256_full(payload)


def agent_mode() -> bool:
    """True when aiscan.ps1 -AgentMode set AISCAN_AGENT_MODE."""
    return os.environ.get("AISCAN_AGENT_MODE", "").strip().lower() in ("1", "true", "yes")


def display_path(path: str | Path, root: str | Path | None = None) -> str:
    """Path for an informational line.

    Absolute unless agent mode is on, then relative to the scan root so the
    console does not repeat a username. Error text should keep the raw path.
    """
    text = os.fspath(path)
    if not agent_mode() or root is None:
        return text
    try:
        rel = Path(text).resolve().relative_to(Path(root).resolve())
    except (OSError, ValueError):
        return text
    return os.fspath(rel)


def make_envelope(
    collector: str,
    version: str,
    scope_hash: str,
    *,
    platform_detected: bool = True,
    host: str | None = None,
) -> dict[str, Any]:
    return {
        "collector": collector,
        "version": version,
        "aiscan_version": tool_version(),
        "ran_at": datetime.now().astimezone().isoformat(),
        "host": host or hostname_short(),
        "platform_detected": platform_detected,
        "scope_hash": scope_hash,
        "summary": {},
        "findings": [],
        "rules": [],
        "raw_pointers": [],
    }


def write_evidence(envelope: dict[str, Any], evidence_root: str | Path) -> Path:
    root = Path(evidence_root)
    out_dir = root / "evidence"
    out_dir.mkdir(parents=True, exist_ok=True)
    collector = envelope["collector"]
    dest = out_dir / f"{collector}.json"
    fd, tmp_name = tempfile.mkstemp(suffix=".json", dir=out_dir)
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(envelope, handle, indent=2, ensure_ascii=False)
            handle.write("\n")
        tmp_path.replace(dest)
    except Exception:
        tmp_path.unlink(missing_ok=True)
        raise
    return dest


def add_base_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--evidence-root",
        required=True,
        help="Parent directory; writes to <root>/evidence/<collector>.json",
    )
    parser.add_argument(
        "--raw-root",
        default=None,
        help="Override raw artifact root (default: <evidence-root>/raw/)",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Scan and print summary; write nothing",
    )
    parser.add_argument(
        "--scope",
        choices=["user", "workspace", "all"],
        default="all",
        help="Scope filter for workspace vs user settings",
    )


def validate_evidence_root(path: str | Path) -> Path:
    root = Path(path)
    if not root.exists():
        print(f"Error: --evidence-root does not exist: {root}", file=sys.stderr)
        sys.exit(1)
    return root


def resolve_raw_root(evidence_root: str | Path, raw_root: str | Path | None) -> Path:
    if raw_root:
        return Path(raw_root)
    return Path(evidence_root) / "raw"


def parse_iso(value: Any) -> str:
    if not value:
        return ""
    try:
        return datetime.fromisoformat(str(value).replace("Z", "+00:00")).isoformat()
    except ValueError:
        return str(value)


def classify_rule(rule: str) -> tuple[str, str, str]:
    if rule.startswith("Bash(") and rule.endswith(")"):
        inner = rule[5:-1]
        command = inner.split(None, 1)[0] if inner.strip() else "Bash"
        return "bash", command, inner
    if rule.startswith("PowerShell(") and rule.endswith(")"):
        inner = rule[11:-1]
        command = inner.split(None, 1)[0] if inner.strip() else "PowerShell"
        return "powershell", command, inner
    if rule.startswith("mcp__"):
        parts = rule.split("__")
        server = parts[1] if len(parts) > 1 else ""
        tool = parts[2] if len(parts) > 2 else rule
        return "mcp_tool", server, tool
    if rule.startswith("WebFetch("):
        return "web_fetch", "WebFetch", rule
    if rule.startswith("Edit("):
        return "edit", "Edit", rule
    return "other", rule.split("(", 1)[0], rule


def rule_risk(rule: str) -> str:
    low = rule.lower()
    critical_bits = [
        "bypasspermissions",
        "dangerously-skip-permissions",
        "skipdangerousmodepermissionprompt=true",
    ]
    high_bits = [
        "curl *",
        "curl:*",
        "wget *",
        "wget:*",
        "docker run *",
        "docker compose *",
        "pip install",
        "npm install",
        "powershell",
        "setx ",
        "rm ",
        "del ",
        "remove-item",
    ]
    if any(bit in low for bit in critical_bits):
        return "critical"
    if any(bit in low for bit in high_bits):
        return "high"
    if "*" in rule or low.startswith("mcp__"):
        return "medium"
    return "low"


def exposure_for_rule_type(rule_type: str) -> str:
    return EXPOSURE_CATEGORIES.get(rule_type, "General Tooling")


def make_finding(
    finding_id: str,
    severity: str,
    category: str,
    title: str,
    *,
    evidence_count: int = 1,
    first_seen: str = "",
    last_seen: str = "",
    sample_redacted: str = "",
    secret_redacted: bool = False,
    tags: list[str] | None = None,
    raw_evidence_ref: str | None = None,
) -> dict[str, Any]:
    def _field(value: Any) -> Any:
        return sanitize_text(value) if isinstance(value, str) else value

    finding: dict[str, Any] = {
        "id": finding_id,
        "severity": severity,
        "category": category,
        "title": _field(title),
        "evidence_count": evidence_count,
        "first_seen": _field(first_seen),
        "last_seen": _field(last_seen),
        "sample_redacted": _field(sample_redacted),
        "secret_redacted": secret_redacted,
        "tags": tags or [],
    }
    if raw_evidence_ref:
        finding["raw_evidence_ref"] = raw_evidence_ref
    return finding


def make_rule(
    platform: str,
    scope: str,
    scope_label: str,
    rule_type: str,
    rule: str,
    decision: str,
    *,
    command_or_tool: str = "",
    risk: str | None = None,
    exposure_category: str | None = None,
    source_kind: str | None = None,
    settings_source: str | None = None,
    confidence: str | None = None,
) -> dict[str, Any]:
    resolved_risk = risk or rule_risk(rule)
    rule_obj: dict[str, Any] = {
        "platform": platform,
        "scope": scope,
        "scope_label_redacted": redact_scope_label(scope_label, scope),
        "rule_type": rule_type,
        "rule": sanitize_text(rule),
        "decision": decision,
        "command_or_tool_redacted": sanitize_text(command_or_tool or rule),
        "risk": resolved_risk,
        "exposure_category": exposure_category or exposure_for_rule_type(rule_type),
    }
    # Optional source metadata (SCHEMA.md). source_kind: user_config | project_config
    # | session_prefix | session_event. confidence: high | medium | observed_event.
    if source_kind is not None:
        rule_obj["source_kind"] = source_kind
    if settings_source is not None:
        rule_obj["settings_source"] = settings_source
    if confidence is not None:
        rule_obj["confidence"] = confidence
    return rule_obj


def load_json(path: Path) -> Any | None:
    """Parse JSON or JSONC. Missing, unreadable, and broken files return None.

    Tolerates a UTF-8 BOM and comments. Never raises UnicodeDecodeError or
    JSONDecodeError. Callers that need to tell "missing" from "broken" should
    use read_json_object.
    """
    import configfmt

    try:
        data, err = configfmt.load_jsonc(Path(path))
    except (RecursionError, ValueError):
        return None
    if err:
        return None
    return data


def read_json_object(path: Path) -> tuple[dict[str, Any] | None, str | None]:
    """Load a JSON/JSONC object.

    (None, None) when the file is missing. (data, None) when it parsed to an
    object. (None, reason) when it is present but not a usable object. The
    reason never includes file contents.
    """
    import configfmt

    file_path = Path(path)
    try:
        data, err = configfmt.load_jsonc(file_path)
    except RecursionError:
        return None, "invalid or excessively nested JSON"
    except ValueError:
        return None, "invalid JSON"
    if err:
        return None, err
    if not file_path.is_file():
        return None, None
    if not isinstance(data, dict):
        return None, "expected object"
    return data, None


def read_toml_table(path: Path) -> tuple[dict[str, Any] | None, str | None]:
    """Load a TOML table. Same return contract as read_json_object."""
    import configfmt

    file_path = Path(path)
    try:
        data, err = configfmt.load_toml(file_path)
    except RecursionError:
        return None, "invalid or excessively nested TOML"
    except ValueError:
        return None, "invalid TOML"
    if err:
        return None, err
    if not file_path.is_file():
        return None, None
    if not isinstance(data, dict):
        return None, "expected table"
    return data, None


def iter_jsonl(path: Path):
    """Yield (line_no, value) pairs. A bad file or a bad line is skipped.

    Lines are decoded one at a time so a single bad byte does not discard the
    rest of the file or escape to the caller.
    """
    try:
        handle = path.open("rb")
    except OSError:
        return
    try:
        first = handle.read(3)
        if first != b"\xef\xbb\xbf":
            handle.seek(0)
        for line_no, line in enumerate(handle, 1):
            try:
                raw = line.decode("utf-8").strip()
            except UnicodeDecodeError:
                continue
            if not raw:
                continue
            try:
                yield line_no, json.loads(raw)
            except (ValueError, RecursionError):
                continue
    except OSError:
        return
    finally:
        handle.close()


_LOOPBACK_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})
_URL_FIELD_NAMES = frozenset({"url", "httpurl", "serverurl"})
_HTTP_URL_RE = re.compile(r"https?://[^\s\"'<>]+", re.I)


def url_host(url: object) -> str | None:
    """Hostname of a URL string, or None when it is not a string with a host.

    ``urlsplit`` drops userinfo, the port, the path, and the query, so a
    lookalike such as ``localhost.evil.example`` or a query ``?h=127.0.0.1``
    cannot pass a substring check.
    """
    if not isinstance(url, str):
        return None
    text = url.strip()
    if not text or any(ch.isspace() for ch in text):
        return None
    from urllib.parse import urlsplit

    try:
        host = urlsplit(text).hostname
        if host is None and "://" not in text:
            host = urlsplit("//" + text).hostname
    except ValueError:
        return None
    if not host or any(ch.isspace() for ch in host):
        return None
    return host.lower().rstrip(".")


def is_loopback_url(url: object) -> bool:
    """True only when url's host is exactly localhost, 127.0.0.1, or ::1."""
    host = url_host(url)
    return bool(host) and host in _LOOPBACK_HOSTS


def _config_url_strings(config: object) -> list[str]:
    found: list[str] = []

    def walk(value: object, key: str | None = None) -> None:
        if isinstance(value, str):
            text = value.strip()
            if not text:
                return
            if key and key.lower() in _URL_FIELD_NAMES:
                found.append(text)
                return
            found.extend(_HTTP_URL_RE.findall(text))
            return
        if isinstance(value, dict):
            for child_key, child in value.items():
                walk(child, child_key if isinstance(child_key, str) else None)
            return
        if isinstance(value, list):
            for child in value:
                walk(child, key)

    walk(config)
    return found


def config_has_remote_url(config: object) -> bool:
    """True when a URL field or an http(s) URL has a non-loopback host.

    A command name such as ``stdio`` has no host with a dot and no scheme, so
    it is not treated as a remote endpoint. Non-string values are ignored.
    """
    for url in _config_url_strings(config):
        host = url_host(url)
        if not host or host in _LOOPBACK_HOSTS:
            continue
        if "://" in url or "." in host:
            return True
    return False


def nested_text(value: Any) -> str:
    chunks: list[str] = []

    def walk(item: Any) -> None:
        if isinstance(item, str):
            chunks.append(item)
        elif isinstance(item, dict):
            for child in item.values():
                walk(child)
        elif isinstance(item, list):
            for child in item:
                walk(child)

    walk(value)
    return "\n".join(chunks)


def redact_sample(secret: str, secret_type: str = "generic") -> str:
    """Mask a secret for a sample line.

    Values shorter than 24 characters are masked completely. A 9-12 character
    token used to keep 8 characters, which is most of the value. Longer values
    keep at most a quarter of their characters, and never more than 32, split
    between the start and the end.
    """
    secret = secret.strip()
    if len(secret) < 24:
        return f"****REDACTED:{secret_type}****"
    reveal = min(len(secret) // 4, 32)
    head = reveal // 2
    tail = reveal - head
    if head < 1 or tail < 1 or head + tail >= len(secret):
        return f"****REDACTED:{secret_type}****"
    return f"{secret[:head]}...{secret[-tail:]} ({secret_type})"


def rule_key(rule: str) -> str:
    """Normalize a scanner rule id for lookup and grouping.

    Lowercase, and treat spaces and underscores as hyphens, so
    "AWS Access Token" and "aws-access-token" are the same rule.
    """
    text = str(rule or "").strip().lower().replace("_", " ")
    text = re.sub(r"\s+", "-", text)
    text = re.sub(r"-+", "-", text).strip("-")
    return text


# One finding title for a secrets-scan rule. The file clause is optional:
# a hit with no path must not read "across 0 file(s)". The briefing parses
# this same pattern.
SECRET_HIT_TITLE_RE = re.compile(
    r"^Secret detected by (?P<scanner>[A-Za-z0-9_.-]+):\s*(?P<rule>.+?)"
    r"(?: \((?P<hits>\d+) hit\(s\)(?: across (?P<files>\d+) file\(s\))?\))?$"
)


def format_secret_hit_title(scanner: str, rule: str, hits: int, files: int) -> str:
    """Title for one secrets-scan finding (one rule and severity)."""
    title = f"Secret detected by {scanner}: {rule} ({int(hits)} hit(s)"
    if int(files) > 0:
        title += f" across {int(files)} file(s)"
    return title + ")"


_REDACTED_SAMPLE_RE = re.compile(r"^(?P<body>.*?)\s+\((?P<kind>[^)]+)\)\s*$")


def _sample_compact(sample: str) -> str:
    text = str(sample or "").strip()
    match = _REDACTED_SAMPLE_RE.match(text)
    body = match.group("body").strip() if match else text
    return re.sub(r"\s+", "", body).lower()


def secret_placeholder_reason(rule: str, sample_redacted: str) -> str | None:
    """Why a redacted secret sample looks like an example, or None.

    Short values that redact to ****REDACTED:...**** are left alone: the
    letters are gone, so a placeholder cannot be distinguished from a real
    secret. Callers decide whether to downgrade.
    """
    rule_name = str(rule or "").strip().lower()
    sample = str(sample_redacted or "")
    compact = _sample_compact(sample)
    match = _REDACTED_SAMPLE_RE.match(sample.strip())
    kind = match.group("kind").strip().lower() if match else ""
    if "redacted" in compact and "..." not in compact:
        return None

    # Documentation tokens such as YOUR_API_KEY_HERE redact to YOUR...HERE.
    if re.fullmatch(r"your\.\.\.here", compact):
        return "redacted sample is YOUR...HERE, a documentation placeholder"

    # curl -u examples. Compared only for this rule, and only for the
    # redaction windows of admin:admin, admin:password / admin:Password,
    # admin:pass / admin:PASS, and admin:passwd.
    if rule_name == "curl-auth-user" or kind == "curl-auth-user":
        if re.fullmatch(r"admi\.\.\.(dmin|word|pass|sswd)", compact):
            return (
                "redacted sample matches an admin:admin, admin:password, "
                "or admin:PASS example credential"
            )
        if re.fullmatch(r"(root|user|test|guest|demo)\.\.\.\1", compact):
            return "redacted sample matches a repeated example username and password"

    # generic-api-key sometimes matches the scanner's own name. The windows
    # are what redact_sample keeps of betterleaks, gitleaks, trufflehog, or two
    # names written together (gitleaks...trufflehog -> gitl...ehog).
    if rule_name in {"generic-api-key", "generic"} or kind in {"generic-api-key", "generic"}:
        if compact in {
            "gitl...ehog", "gitl...eaks", "truf...ehog", "truf...eaks",
            "bett...eaks", "bett...ehog",
        }:
            return "redacted sample matches a literal scanner name (betterleaks, gitleaks, or trufflehog)"
        if compact in {"betterleaks", "gitleaks", "trufflehog"}:
            return "sample is a literal scanner name (betterleaks, gitleaks, or trufflehog)"
        prefix = compact.split("...", 1)[0]
        if prefix in {"gpl-", "lgpl", "agpl", "gfdl"} or prefix.startswith(("gpl-", "lgpl", "agpl", "gfdl")):
            return "redacted sample starts with a license name (GPL, LGPL, AGPL, or GFDL)"
        if re.fullmatch(r"ed25\.\.\.ekey", compact):
            return "redacted sample matches an ed25519 key-type name, not a secret value"
    return None


def _finding_evidence_count(finding: dict[str, Any]) -> int:
    """evidence_count, including a real 0. Missing or invalid values count as 1."""
    if "evidence_count" not in finding or finding.get("evidence_count") is None:
        return 1
    try:
        return int(finding["evidence_count"])
    except (TypeError, ValueError):
        return 1


def merge_duplicate_findings(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Collapse rows that share a severity and a title.

    evidence_count is the sum. A repeated title otherwise shows up as several
    findings and swamps the severity counts. Different titles stay separate.
    """
    merged: list[dict[str, Any]] = []
    index: dict[tuple[str, str], dict[str, Any]] = {}
    for finding in findings:
        if not isinstance(finding, dict):
            continue
        key = (str(finding.get("severity") or ""), str(finding.get("title") or ""))
        current = index.get(key)
        if current is None:
            current = dict(finding)
            tags = finding.get("tags")
            current["tags"] = list(tags) if isinstance(tags, list) else []
            index[key] = current
            merged.append(current)
            continue
        extra = _finding_evidence_count(finding)
        base = _finding_evidence_count(current)
        current["evidence_count"] = base + extra
        extra_sample = str(finding.get("sample_redacted") or "").strip()
        have = str(current.get("sample_redacted") or "").strip()
        parts = [part.strip() for part in have.split(", ") if part.strip()] if have else []
        if extra_sample and extra_sample not in parts and len(parts) < 5:
            current["sample_redacted"] = f"{have}, {extra_sample}" if have else extra_sample
        for tag in finding.get("tags") or []:
            if tag not in current["tags"]:
                current["tags"].append(tag)
        if finding.get("secret_redacted"):
            current["secret_redacted"] = True
        for field, pick in (("first_seen", min), ("last_seen", max)):
            left = str(current.get(field) or "")
            right = str(finding.get(field) or "")
            if left and right:
                current[field] = pick(left, right)
            elif right and not left:
                current[field] = right
    return merged


def finish_collector(
    envelope: dict[str, Any],
    evidence_root: Path,
    *,
    dry_run: bool = False,
) -> None:
    findings = envelope.get("findings")
    if isinstance(findings, list):
        envelope["findings"] = merge_duplicate_findings(findings)
    if dry_run:
        print(json.dumps(envelope, indent=2, ensure_ascii=False))
        return
    path = write_evidence(envelope, evidence_root)
    print(f"Wrote {path}")
