"""
PII scanner collector (pure stdlib: patterns + checksum validation).

Scans one or more target directory trees for regulated-data indicators using
regex patterns backed by real validation (Luhn for cards, mod-97 for IBANs,
SSN issuance rules), plus the secret patterns from common. No models, no pip
install, runs in `aiscan all`.

v2 dropped Microsoft Presidio. Its NER entities (PERSON, LOCATION) tagged code
identifiers and paths as people and places (~89% of hit volume, near-zero true
PII on a dev corpus), and its pattern-only entities (US_DRIVER_LICENSE,
MEDICAL_LICENSE) matched version strings and git hashes. What survived triage
was exactly the validatable, structured set below — all detectable in stdlib.

Entities:
    CREDIT_CARD     IIN prefix + Luhn checksum          critical
                    a built-in list of common test
                    card numbers is split out           low
    US_SSN          ddd-dd-dddd + issuance rules        critical
    IBAN_CODE       pattern + mod-97 checksum           critical
    EMAIL_ADDRESS   pattern                             medium
    PHONE_NUMBER    NANP with separators or +intl       medium
    IP_ADDRESS      public/global only (private and     medium
                    loopback are counted in the summary
                    but are not findings)

Usage:
    python pii-scan.py --evidence-root ./out
    python pii-scan.py --evidence-root ./out --target ./corpus --entities EMAIL_ADDRESS,CREDIT_CARD

With no --target, scans the chat-history export (<raw-root>/chat-history, if a
chat-history run left one) plus the native chat-history locations resolved via
paths.py (Claude projects, Codex sessions, Cursor projects, Grok sessions,
Antigravity brain, logs and prompt history).

Outputs:
    <evidence-root>/evidence/pii-scan.json  (envelope, severity findings only)
    <evidence-root>/raw/pii-scan/findings.csv  (one row per stored hit)
    <evidence-root>/raw/pii-scan/summary.md  (human-readable rollup)
"""

from __future__ import annotations

import argparse
import csv
import ipaddress
import re
import sys
from collections import Counter, defaultdict
from pathlib import Path
from typing import Callable, Iterable

import agy
import compressed
import paths
from common import (
    HIT_CONTEXT_CHARS,
    LineIndex,
    add_base_args,
    compute_scope_hash,
    finish_collector,
    hit_context,
    make_envelope,
    make_finding,
    redact_sample,
    redaction_disabled,
    resolve_raw_root,
    sanitize_text,
    secret_spans,
    sha256_short,
    validate_evidence_root,
)

# Major stays 1: the envelope version doubles as the evidence schema major
# (build-briefing.py gates on it) and the envelope shape is unchanged. The
# Presidio->stdlib engine swap is internal to the collector.
__version__ = "1.5.0"

COLLECTOR = "pii-scan"

TEXT_EXTENSIONS = {
    ".md", ".markdown", ".txt", ".json", ".jsonl", ".ndjson",
    ".csv", ".tsv", ".log", ".yaml", ".yml", ".html", ".htm",
}

SEVERITY_BY_ENTITY = {
    "CREDIT_CARD": "critical",
    "TEST_CARD": "low",
    "US_SSN": "critical",
    "IBAN_CODE": "critical",
    "EMAIL_ADDRESS": "medium",
    "PHONE_NUMBER": "medium",
    "IP_ADDRESS": "medium",
}

# Same ceiling as secrets-scan and the other collectors: 64 MiB unpacked,
# and the shared 30 s decompress budget inside compressed.read_text.
MAX_FILE_BYTES = compressed.MAX_DECOMPRESSED_BYTES


# --------------------------------------------------------------------------- #
# Validators
# --------------------------------------------------------------------------- #
def luhn_ok(digits: str) -> bool:
    total = 0
    for i, ch in enumerate(reversed(digits)):
        d = int(ch)
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


# Major-network IIN prefixes. A Luhn pass alone is 1-in-10 on random digit
# runs; requiring a known prefix keeps sequential fixture numbers out.
_CC_PREFIX_RE = re.compile(
    r"^(?:4\d*|5[1-5]\d*|2(?:22[1-9]|2[3-9]\d|[3-6]\d{2}|7[01]\d|720)\d*"
    r"|3[47]\d*|6011\d*|64[4-9]\d*|65\d*|35\d*)$"
)


def _card_digits(raw: str) -> str:
    return re.sub(r"[ -]", "", raw)


# How card numbers are written when they are grouped: 4-4-4-4, American
# Express 4-6-5, Diners 4-6-4, 19-digit 4-4-4-4-3, and 13-digit 4-4-5. A run
# of digits broken up any other way (2-4-4-3, 1-4-4-4) is the tail of one
# UUID group and the start of the next, not a card.
_CARD_GROUPINGS = frozenset({
    (4, 4, 4, 4), (4, 6, 5), (4, 6, 4), (4, 4, 4, 4, 3), (4, 4, 5), (4, 4, 4, 2), (4, 4, 4, 3),
})


def card_grouping_ok(raw: str) -> bool:
    """True for an unbroken number or one grouped the way cards are printed."""
    if " " not in raw and "-" not in raw:
        return True
    if " " in raw and "-" in raw:
        return False
    groups = tuple(len(part) for part in raw.replace("-", " ").split(" "))
    return groups in _CARD_GROUPINGS


def credit_card_ok(raw: str) -> bool:
    digits = _card_digits(raw)
    if not 13 <= len(digits) <= 19:
        return False
    if len(set(digits)) == 1:
        return False
    if not card_grouping_ok(raw):
        return False
    return bool(_CC_PREFIX_RE.match(digits)) and luhn_ok(digits)


# A built-in list of common test card numbers (Visa, Mastercard, Amex,
# Discover, JCB). They pass the IIN + Luhn checks above, so they are counted
# apart from other cards. This is the short set that shows up in docs and
# fixtures, including Stripe's basic per-brand success cards. It is not every
# published test number; regional and decline cards still rate critical.
# Diners Club and UnionPay test numbers are omitted because this scanner's
# IIN list does not match them.
TEST_PANS = frozenset({
    "4111111111111111",
    "4012888888881881",
    "4222222222222",
    "4242424242424242",
    "4000056655665556",
    "5555555555554444",
    "2223003122003222",
    "5200828282828210",
    "5105105105105100",
    "5500000000000004",
    "378282246310005",
    "371449635398431",
    "340000000000009",
    "6011111111111117",
    "6011000990139424",
    "6011000000000004",
    "6011981111111113",
    "6555900000604105",
    "3566002020360505",
    "3530111333300000",
})


def is_test_pan(raw: str) -> bool:
    return _card_digits(raw) in TEST_PANS


# Two numbers the Social Security Administration lists as invalid because
# they were printed in public: the 1938 wallet-insert card and the SSA's own
# pamphlet. Both still turn up in validator code and test data.
_SSN_NEVER_ISSUED = frozenset({"078-05-1120", "219-09-9999"})


def ssn_ok(raw: str) -> bool:
    if raw in _SSN_NEVER_ISSUED:
        return False
    area, group, serial = raw.split("-")
    if area in ("000", "666") or area >= "900":
        return False
    return group != "00" and serial != "0000"


def iban_ok(raw: str) -> bool:
    rearranged = raw[4:] + raw[:4]
    try:
        numeric = int("".join(str(int(c, 36)) for c in rearranged))
    except ValueError:
        return False
    return numeric % 97 == 1


def public_ip_ok(raw: str) -> bool:
    try:
        return ipaddress.ip_address(raw).is_global
    except ValueError:
        return False


def private_ip(raw: str) -> bool:
    try:
        return not ipaddress.ip_address(raw).is_global
    except ValueError:
        return False


# --------------------------------------------------------------------------- #
# Detectors: entity -> (regex, validator or None, score)
# Score 1.0 = checksum/rule validated, 0.9 = pattern-only.
# --------------------------------------------------------------------------- #
DETECTORS: dict[str, tuple[re.Pattern, Callable[[str], bool] | None, float]] = {
    "CREDIT_CARD": (
        # Not inside a longer token. A letter, a digit, or a dash or
        # underscore joined to one on either side means the digits are part
        # of an identifier: a UUID, a message id, a hash, a file name.
        re.compile(
            r"(?<![A-Za-z0-9.])(?<![A-Za-z0-9][-_])"
            r"(?:\d[ -]?){12,18}\d"
            r"(?![A-Za-z0-9])(?![-_.][A-Za-z0-9])"
        ),
        credit_card_ok,
        1.0,
    ),
    "US_SSN": (
        re.compile(r"(?<![\d-])(\d{3}-\d{2}-\d{4})(?![\d-])"),
        ssn_ok,
        1.0,
    ),
    "IBAN_CODE": (
        re.compile(r"\b([A-Z]{2}\d{2}[A-Z0-9]{10,30})\b"),
        iban_ok,
        1.0,
    ),
    "EMAIL_ADDRESS": (
        re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}\b"),
        None,
        0.9,
    ),
    # Separators or +intl prefix required: bare 10-digit runs are timestamps
    # and IDs far more often than phone numbers in a dev corpus.
    "PHONE_NUMBER": (
        re.compile(
            r"(?:\+1[-. ]?)?\(\d{3}\)\s?\d{3}[-.]\d{4}"
            r"|(?<![\d-])\d{3}[-.]\d{3}[-.]\d{4}(?![\d-])"
            r"|\+\d{1,3}[-. ]\d{2,4}[-. ]\d{3,4}[-. ]\d{3,4}"
        ),
        None,
        0.9,
    ),
    "IP_ADDRESS": (
        re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])"),
        public_ip_ok,
        0.9,
    ),
}

DEFAULT_ENTITIES = list(DETECTORS)


# Four dotted numbers after a product name or a slash are a version
# (Chrome/131.0.6778.86, version 10.0.19045.5131), not an address.
_VERSION_BEFORE_RE = re.compile(
    r"(?:/|\bv|\b(?:version|ver|release|build|chrome|chromium|firefox|safari|edge|edg|"
    r"opera|opr|electron|node|python|windows|win|nt|android|ios|macos|linux|kernel|"
    r"sdk|runtime|framework|net|dotnet|java|jdk|jre|office|excel|word|"
    r"nversion|assemblyversion|fileversion|productversion)[\s/=:\"']*)$",
    re.IGNORECASE,
)


def context_rejects(entity: str, line: str, start: int, end: int) -> bool:
    """True when the text around a match shows it is not what the entity says."""
    if entity == "IP_ADDRESS":
        if _VERSION_BEFORE_RE.search(line[max(0, start - 24):start]):
            return True
        # A fifth dotted part, or a build suffix, makes it a version too.
        return line[end:end + 1] in ("-", "+", "_")
    return False


def _text_suffix(path: Path) -> str:
    """Extension that decides text-ness. ``a.jsonl.zst`` is judged as ``.jsonl``."""
    if compressed.is_compressed(path):
        return compressed.plain_twin(path).suffix.lower()
    return path.suffix.lower()


def iter_text_files(root: Path) -> Iterable[Path]:
    for path in ([root] if root.is_file() else root.rglob("*")):
        if not path.is_file():
            continue
        if _text_suffix(path) not in TEXT_EXTENSIONS:
            continue
        is_zst = compressed.is_compressed(path)
        # A plain file and its .jsonl.zst twin: scan the plain one only.
        if is_zst and compressed.plain_twin(path).is_file():
            continue
        if not is_zst:
            # Oversize plain files are still yielded. collect() counts them
            # instead of skipping them with no note. Stat failures are skipped.
            try:
                path.stat()
            except OSError:
                continue
        yield path


def _plain_file_too_large(path: Path) -> bool:
    """True when a plain file is over the shared byte cap.

    Compressed files are judged after unpack, inside ``read_text``.
    """
    if compressed.is_compressed(path):
        return False
    try:
        return path.stat().st_size > MAX_FILE_BYTES
    except OSError:
        return False


def read_text(path: Path) -> str:
    if compressed.is_compressed(path):
        return compressed.read_text(path, errors="replace", max_bytes=MAX_FILE_BYTES)
    return path.read_text(encoding="utf-8", errors="replace")


def severity_for(entity: str) -> str:
    return SEVERITY_BY_ENTITY.get(entity, "medium")


_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f]+")


DEFAULT_CONTEXT_ROWS = 25


def scan_file(
    path: Path, entities: list[str], context_rows: int = DEFAULT_CONTEXT_ROWS
) -> tuple[list[dict], int]:
    """Return (hits, private_ip_count) for one file.

    Every hit carries its line and column. The first ``context_rows`` hits of
    each entity also carry the text on either side of the match. collect()
    stores no more rows than that, so a file with thousands of hits stays
    small in memory.
    """
    text = read_text(path)
    if not text:
        return [], 0

    hits: list[dict] = []
    private_ips = 0
    seen: Counter[str] = Counter()
    # split("\n") keeps the same line numbers as LineIndex below. splitlines()
    # also breaks on form feeds and Unicode separators, which an editor does
    # not count as lines.
    for line_no, line in enumerate(text.split("\n"), start=1):
        for entity in entities:
            pattern, validator, score = DETECTORS[entity]
            for match in pattern.finditer(line):
                value = match.group(0)
                if validator is not None and not validator(value):
                    if entity == "IP_ADDRESS" and private_ip(value):
                        private_ips += 1
                    continue
                if context_rejects(entity, line, match.start(), match.end()):
                    continue
                recorded = entity
                if entity == "CREDIT_CARD" and is_test_pan(value):
                    recorded = "TEST_CARD"
                hit = {
                    "file": str(path),
                    "entity": recorded,
                    "score": score,
                    "line": line_no,
                    "col": match.start() + 1,
                    "sample": value,
                }
                seen[recorded] += 1
                if seen[recorded] <= context_rows:
                    lo = max(0, match.start() - HIT_CONTEXT_CHARS)
                    hi = match.end() + HIT_CONTEXT_CHARS
                    hit["before"] = _CONTROL_RE.sub(" ", line[lo:match.start()])
                    hit["after"] = _CONTROL_RE.sub(" ", line[match.end():hi])
                hits.append(hit)

    # One row per secret-shaped value, at its real line and column. This used
    # to be one row per type per file at line 0, which said a file had a
    # GitHub token somewhere and nothing about where.
    spans = secret_spans(text)
    if spans:
        index = LineIndex(text)
        for secret_type, start, end in spans:
            entity = f"SECRET_{secret_type.upper()}"
            line_no, col = index.locate(start)
            hit = {
                "file": str(path),
                "entity": entity,
                "score": 1.0,
                "line": line_no,
                "col": col,
                "sample": text[start:end],
            }
            seen[entity] += 1
            if seen[entity] <= context_rows:
                hit["before"], hit["after"] = hit_context(text, start, end, index)
            hits.append(hit)

    return hits, private_ips


def write_raw_outputs(
    raw_dir: Path,
    hits: list[dict],
    entity_counts: Counter,
    file_counts: Counter,
    samples_truncated: int = 0,
) -> None:
    raw_dir.mkdir(parents=True, exist_ok=True)
    csv_path = raw_dir / "findings.csv"
    # findings.csv lives under raw/, which never leaves the machine (SCHEMA.md).
    # In the default unredacted local mode show the real matched text so hits
    # can be triaged; -Redact (AISCAN_REDACT=1) restores masking and leaves the
    # before/after columns empty, because that text is transcript content.
    show_raw = redaction_disabled()
    with csv_path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.writer(handle)
        writer.writerow(
            ["file", "entity", "score", "line",
             "sample" if show_raw else "sample_redacted",
             "col", "before", "after"]
        )
        for hit in hits:
            writer.writerow(
                [
                    hit["file"],
                    hit["entity"],
                    hit["score"],
                    hit["line"],
                    hit["sample"] if show_raw else redact_sample(hit["sample"], hit["entity"]),
                    hit.get("col", ""),
                    hit.get("before", "") if show_raw else "",
                    hit.get("after", "") if show_raw else "",
                ]
            )

    summary_path = raw_dir / "summary.md"
    lines = ["# PII scan summary", ""]
    lines.append(f"- Total hits: {sum(entity_counts.values())}")
    lines.append(f"- Files with hits: {len(file_counts)}")
    if samples_truncated:
        lines.append(
            f"- Sample rows stored in findings.csv: {len(hits)} "
            f"({samples_truncated} over the per-file/per-entity cap omitted; counts above are complete)"
        )
    lines.append("")
    lines.append("## Hits by entity")
    lines.append("")
    lines.append("| Entity | Count |")
    lines.append("|---|---|")
    for entity, count in entity_counts.most_common():
        lines.append(f"| {entity} | {count} |")
    lines.append("")
    lines.append("## Top files")
    lines.append("")
    lines.append("| File | Hits |")
    lines.append("|---|---|")
    for file_path, count in file_counts.most_common(25):
        lines.append(f"| {file_path} | {count} |")
    summary_path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def _evidence_target(path: Path) -> str:
    """Path label for the share-safe envelope.

    Unredacted local runs keep the path so the operator can see what was
    scanned. -Redact stores a hash only; summary is take-home data.
    """
    text = str(path)
    if redaction_disabled():
        return text
    norm = text.rstrip("\\/").replace("\\", "/").lower()
    return f"<path#{sha256_short(norm)}>"


def _target_summary(targets: list[Path]) -> dict:
    return {
        "target_count": len(targets),
        "targets": [_evidence_target(t) for t in targets],
    }


def collect(
    targets: list[Path],
    entities: list[str],
    raw_dir: Path,
    max_samples_per_file: int = 25,
    *,
    write_raw: bool = True,
    antigravity_home: Path | None = None,
) -> tuple[dict, list[dict]]:
    existing_targets = [t for t in targets if t.exists()]
    missing_targets = [t for t in targets if not t.exists()]

    scope_hash = compute_scope_hash(str(t) for t in targets)
    envelope = make_envelope(COLLECTOR, __version__, scope_hash, platform_detected=bool(existing_targets))

    findings: list[dict] = []

    for t in missing_targets:
        findings.append(
            make_finding(
                "pii_scan.target_missing",
                "low",
                "PII Exposure",
                sanitize_text(f"Target path not found: {_evidence_target(t)}"),
                tags=["env_read"],
            )
        )

    if not existing_targets:
        envelope["findings"] = findings
        envelope["summary"] = {
            **_target_summary(targets),
            "files_scanned": 0,
            "hits": 0,
            "compressed_files_unreadable": 0,
            "files_too_large": 0,
        }
        return envelope, []

    all_hits: list[dict] = []
    compressed_unreadable = 0
    files_too_large = 0
    zstd_ok = compressed.zstd_backend() is not None
    files_scanned = 0
    total_hits = 0
    unreadable = 0
    samples_truncated = 0
    private_ip_total = 0
    entity_counts: Counter[str] = Counter()
    file_counts: Counter[str] = Counter()
    per_entity_files: dict[str, set[str]] = defaultdict(set)

    # Progress goes to stderr: aiscan.ps1 suppresses collector stdout but
    # passes stderr through.
    for target in existing_targets:
        target_files = list(iter_text_files(target))
        print(
            f"pii-scan: scanning {len(target_files)} file(s) in target "
            f"{existing_targets.index(target) + 1}/{len(existing_targets)}",
            file=sys.stderr, flush=True,
        )
        for file_path in target_files:
            if compressed.is_compressed(file_path) and not zstd_ok:
                compressed_unreadable += 1
                continue
            if _plain_file_too_large(file_path):
                files_too_large += 1
                continue
            files_scanned += 1
            if files_scanned % 200 == 0:
                print(
                    f"pii-scan: {files_scanned} files scanned, {total_hits} hits so far",
                    file=sys.stderr, flush=True,
                )
            try:
                if max_samples_per_file > DEFAULT_CONTEXT_ROWS:
                    hits, private_ips = scan_file(
                        file_path, entities, context_rows=max_samples_per_file
                    )
                else:
                    hits, private_ips = scan_file(file_path, entities)
            except compressed.TooLarge:
                files_too_large += 1
                files_scanned -= 1
                continue
            except (OSError, compressed.DecompressTimeout, compressed.ZstdUnavailable):
                if compressed.is_compressed(file_path):
                    compressed_unreadable += 1
                    files_scanned -= 1
                    continue
                unreadable += 1
                files_scanned -= 1
                continue
            private_ip_total += private_ips
            if not hits:
                continue
            total_hits += len(hits)
            file_counts[str(file_path)] += len(hits)
            # True counts always accumulate; stored sample rows are capped per
            # (file, entity) so one noisy entity cannot flood memory or the CSV.
            per_file_entity: Counter[str] = Counter()
            private = agy.private_source(file_path) or (
                antigravity_home is not None and file_path.is_relative_to(antigravity_home)
            )
            for hit in hits:
                if private:
                    hit["sample"] = hit["before"] = hit["after"] = ""
                entity_counts[hit["entity"]] += 1
                per_entity_files[hit["entity"]].add(str(file_path))
                per_file_entity[hit["entity"]] += 1
                if per_file_entity[hit["entity"]] <= max_samples_per_file:
                    all_hits.append(hit)
                else:
                    samples_truncated += 1
    print(
        f"pii-scan: done. {files_scanned} files scanned, {total_hits} hits"
        f" ({samples_truncated} sample rows over the per-file cap not stored;"
        f" {private_ip_total} private/loopback IPs counted, not findings).",
        file=sys.stderr, flush=True,
    )

    if compressed_unreadable:
        if zstd_ok:
            title = (
                f"{compressed_unreadable} compressed file(s) (.jsonl.zst) "
                "could not be read for PII"
            )
        else:
            title = (
                f"{compressed_unreadable} compressed file(s) (.jsonl.zst) "
                "were not scanned for PII"
            )
        findings.append(make_finding(
            "pii_scan.compressed_files_unreadable",
            "low",
            "PII Exposure",
            title,
            evidence_count=compressed_unreadable,
            tags=["coverage_gap"],
        ))

    if unreadable:
        findings.append(make_finding(
            "pii_scan.files_unreadable", "low", "PII Exposure",
            f"{unreadable} file(s) could not be read for PII", evidence_count=unreadable,
            tags=["coverage_gap"],
        ))

    if files_too_large:
        findings.append(make_finding(
            "pii_scan.files_too_large",
            "low",
            "PII Exposure",
            f"{files_too_large} file(s) not scanned (too large)",
            evidence_count=files_too_large,
            tags=["coverage_gap"],
        ))

    if write_raw:
        write_raw_outputs(raw_dir, all_hits, entity_counts, file_counts, samples_truncated)

    for entity, count in entity_counts.most_common():
        sample_hit = next((h for h in all_hits if h["entity"] == entity), None)
        sample = redact_sample(sample_hit["sample"], entity) if sample_hit else ""
        if entity == "TEST_CARD":
            tags = ["pii", "test_data"]
        elif entity.startswith("SECRET_"):
            tags = ["pii", "secret"]
        else:
            tags = ["pii"]
        findings.append(
            make_finding(
                f"pii_scan.{entity.lower()}",
                severity_for(entity),
                "PII Exposure",
                f"{entity} detected ({count} hit(s) across {len(per_entity_files[entity])} file(s))",
                evidence_count=count,
                sample_redacted=sample,
                secret_redacted=entity.startswith("SECRET_"),
                tags=tags,
                raw_evidence_ref="raw/pii-scan/findings.csv",
            )
        )

    envelope["findings"] = findings
    envelope["summary"] = {
        **_target_summary(targets),
        "files_scanned": files_scanned,
        "compressed_files_unreadable": compressed_unreadable,
        "files_unreadable": unreadable,
        "files_too_large": files_too_large,
        "files_with_hits": len(file_counts),
        "hits": total_hits,
        "sample_rows_stored": len(all_hits),
        "sample_rows_truncated": samples_truncated,
        "max_samples_per_file": max_samples_per_file,
        "private_ips_skipped": private_ip_total,
        "entities_scanned": entities,
        **{f"entity_{k}": v for k, v in entity_counts.items()},
    }
    return envelope, all_hits


def default_targets(raw_root: Path, tp: paths.ToolPaths) -> list[Path]:
    """Resolve scan targets when no --target is given.

    The chat-history export under raw_root (when a chat-history run produced
    one) plus every native chat-history location that exists on this machine.
    """
    candidates = [
        raw_root / "chat-history",
        *paths.native_chat_dirs(tp),
    ]
    return [c for c in candidates if c.exists()]


def main() -> None:
    parser = argparse.ArgumentParser(description="Stdlib PII scan collector")
    add_base_args(parser)
    paths.add_path_args(parser)
    parser.add_argument(
        "--target",
        action="append",
        dest="targets",
        metavar="DIR",
        help="Directory tree to scan (repeatable). Default: <raw-root>/chat-history "
        "plus native chat locations (Claude/Codex/Cursor/Grok/Antigravity) that exist.",
    )
    parser.add_argument(
        "--entities",
        default=",".join(DEFAULT_ENTITIES),
        help=f"Comma-separated entity types (supported: {', '.join(DETECTORS)})",
    )
    parser.add_argument(
        "--max-samples-per-file",
        type=int,
        default=25,
        help="Max stored sample rows per entity type per file (true counts are "
        "always complete; this only caps findings.csv detail rows). Default 25.",
    )
    args = parser.parse_args()

    evidence_root = validate_evidence_root(args.evidence_root)
    raw_root = resolve_raw_root(evidence_root, args.raw_root)
    raw_dir = raw_root / "pii-scan"
    tp = paths.resolve_from_args(args)
    entities = [e.strip().upper() for e in args.entities.split(",") if e.strip()]
    unknown = [e for e in entities if e not in DETECTORS]
    if unknown:
        parser.error(f"unknown entities: {unknown}; supported: {list(DETECTORS)}")
    if args.targets:
        targets = [Path(t).expanduser().resolve() for t in args.targets]
    else:
        targets = default_targets(raw_root, tp)
        if not targets:
            # Nothing to scan is "not detected", not a usage error. Write the
            # envelope so launchers can record the collector and continue.
            envelope, _ = collect(
                [], entities or list(DEFAULT_ENTITIES), raw_dir,
                write_raw=False, antigravity_home=tp.antigravity_home,
            )
            finish_collector(envelope, evidence_root, dry_run=args.dry_run)
            raise SystemExit(2)

    envelope, hits = collect(
        targets, entities, raw_dir,
        max_samples_per_file=max(1, args.max_samples_per_file),
        write_raw=not args.dry_run,
        antigravity_home=tp.antigravity_home,
    )

    finish_collector(envelope, evidence_root, dry_run=args.dry_run)

    if not args.dry_run:
        print(
            f"PII scan: {envelope['summary'].get('files_scanned', 0)} files scanned, "
            f"{envelope['summary'].get('hits', 0)} hits. "
            f"Details: {raw_dir / 'summary.md'}"
        )


if __name__ == "__main__":
    main()
