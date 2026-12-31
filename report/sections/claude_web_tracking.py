"""Timeline of cached Claude web tracking metadata."""
import re
from datetime import datetime, timezone
from html import escape

from common import _hash_path, mask_secrets, redact_paths

SIFT = "s-cdn.anthropic.com"
MARKERS = ("cai_glistening_summit", "device_check_token", "browser_report")
BROWSERS = {"chrome": "Chrome", "edge": "Edge", "brave": "Brave", "firefox": "Firefox"}


def _d(v):
    return v if isinstance(v, dict) else {}


def _l(v):
    return [x for x in v if isinstance(x, dict)] if isinstance(v, list) else []


def _n(v):
    return v if type(v) is int and v >= 0 else 0


def _s(v):
    return v if isinstance(v, str) else ""


def _time(value):
    if not isinstance(value, str) or not value:
        return None
    try:
        dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone()
    except (ValueError, OverflowError, OSError):
        return None


def _span(text):
    return f"<span>{escape(text)}</span>"


def render_web_tracking(envelopes, evidence_ctx=None):
    summary = _d(_d(_d(envelopes).get("claude")).get("summary"))
    web = _d(summary.get("claude_web_visibility"))
    if not web:
        return ""
    masked = bool(evidence_ctx is not None and not evidence_ctx.reveal)

    def code(value):
        return f"<code>{escape(value)}</code>"

    def host(value):
        value = _s(value).lower()
        if not re.fullmatch(r"[a-z0-9.-]{1,253}", value):
            return ""
        if masked:
            value = mask_secrets(redact_paths(value))
        return value

    rows = []
    counts = {"dcz": 0, "brotli": 0, "other": 0, "locked": 0, "unreadable": 0}

    def add(date, event, location="", details="", source="", date_source=""):
        rows.append({
            "time": _time(date), "event": event, "location": location,
            "details": details, "source": source, "date_source": date_source,
        })

    def location(entry, default_host=""):
        h = host(entry.get("host")) or default_host
        path = _s(entry.get("path"))
        allowed = (path in ("/images/*.gif", "/js/*.js", "/s.js")
                   or re.fullmatch(r"/js/s-[0-9]{1,4}\.js", path))
        if h and allowed:
            return code(h + path)
        return code(h) if h else ""

    sources = [("Claude Desktop", e) for e in _l(web.get("desktop"))]
    for profile in _l(_d(web.get("browsers")).get("profiles")):
        sources.append((BROWSERS.get(_s(profile.get("browser")), "Browser"), profile))

    for source, entry in sources:
        data_path = _s(entry.get("path"))
        src = _span(source)
        if data_path:
            if masked and not re.fullmatch(r"<path#[0-9a-f]{12}>", data_path):
                data_path = _hash_path(data_path)
            src += "<br>" + code(data_path)

        cache = _d(entry.get("cache"))
        for item in _l(cache.get("s_cdn_entries")):
            kind = item.get("kind")
            status = item.get("http_status")
            details = []
            if type(status) is int and 100 <= status <= 599:
                details.append(f'{_span("HTTP status:")} {status}')
            else:
                details.append(_span("HTTP status unknown"))
            if kind == "beacon":
                event = _span("Sift beacon sent")
                details.append(f'{_span("Parameter count:")} {_n(item.get("parameter_name_count"))}')
            elif kind == "script":
                event = _span("Sift script downloaded")
            else:
                event = _span("Other Sift file downloaded")
            add(item.get("date"), event, location(item, SIFT), "<br>".join(details),
                src, item.get("date_source"))

        for item in _l(cache.get("marker_entries")):
            markers = item.get("markers")
            markers = [m for m in markers if m in MARKERS] if isinstance(markers, list) else []
            if markers:
                h = host(item.get("host"))
                add(item.get("date"), _span("Cached file contains a tracking marker"),
                    code(h) if h else _span("Host unknown"),
                    ", ".join(code(m) for m in markers), src, item.get("date_source"))

        net = _d(entry.get("network_state"))
        if net.get("s_cdn_listed") is True:
            add(net.get("mtime"), _span("Sift host listed"), code(SIFT),
                _span("Network Persistent State last modified"), src)

        ls = _d(_d(entry.get("local_storage")).get("origins"))
        for origin, data in ls.items():
            for item in _l(_d(data).get("glistening_summit_keys")):
                key = _s(item.get("key"))
                if re.fullmatch(r"cai_glistening_summit(?:\.[a-z0-9_]+)?", key):
                    add(item.get("file_mtime"), _span("Glistening Summit storage key"),
                        "", code(key), src, "file mtime")
        for item in _l(_d(entry.get("indexeddb")).get("origins")):
            if item.get("glistening_summit") is True:
                add(item.get("mtime"), _span("Glistening Summit storage key"), "",
                    code("cai_glistening_summit"), src, "file mtime")

        listed = _l(cache.get("not_inspected_entries"))
        for item in listed:
            state = _s(item.get("status"))
            if item.get("encoding") in ("dcz", "dcb"):
                counts["dcz"] += 1
            elif state == "compressed (brotli), not inspected":
                counts["brotli"] += 1
            else:
                counts["other"] += 1
        counts["other"] += max(0, _n(cache.get("not_inspected")) - len(listed))
        locked = _n(cache.get("locked_files"))
        if cache.get("status") == "unreadable (locked)" and not locked:
            locked = 1
        counts["locked"] += locked
        counts["unreadable"] += max(0, _n(cache.get("unreadable")) - locked)
        if cache.get("status") == "partial (file limit)":
            counts["unreadable"] += 1

    if not rows and not any(counts.values()):
        return ""

    # Stable ordering keeps equal timestamps in collection order; unknown times go last.
    rows.sort(key=lambda r: (r["time"] is None,
                             r["time"].timestamp() if r["time"] is not None else 0))
    body = []
    for row in rows:
        dt = row["time"]
        if dt is None:
            when = _span("Time unknown")
        else:
            when = f'<time datetime="{escape(dt.isoformat())}">{escape(dt.strftime("%Y-%m-%d %H:%M:%S %z"))}</time>'
        fallback = {"entry last_used": "Last used time; download time unavailable",
                    "file mtime": "File modification time"}.get(_s(row["date_source"]))
        if fallback:
            when += "<br><small>" + _span(fallback) + "</small>"
        body.append(f'<tr><td>{when}</td><td>{row["event"]}</td><td>{row["location"]}</td>'
                    f'<td>{row["details"]}</td><td>{row["source"]}</td></tr>')

    versions = []
    for item in _l(_d(summary.get("claude_device_check")).get("installs")):
        if item.get("state", "current") != "current":
            continue
        version = _s(item.get("version"))
        if re.fullmatch(r"[0-9]+(?:[.][0-9]+)+", version) and version not in versions:
            versions.append(version)
    version_html = ", ".join(code(v) for v in versions) if versions else _span("Version unknown")

    hint_brotli = False
    hint_zstd = False
    for _, entry in sources:
        for item in _l(_d(entry.get("cache")).get("not_inspected_entries")):
            state = item.get("status")
            if state == "compressed (brotli), not inspected":
                hint_brotli = True
            elif state in ("compressed (zstd), not inspected", "compressed (dcz), not inspected"):
                hint_zstd = True
    hints = ""
    if hint_brotli:
        hints += (f'<p>{_span("To read Brotli-compressed cache entries, run")}'
                  f' <code>python -m pip install --user brotli</code></p>')
    if hint_zstd:
        hints += (f'<p>{_span("To read zstd and dictionary-compressed (dcz) cache entries, upgrade to Python 3.14 or newer.")}</p>')

    partial = any(counts.values())
    coverage = ""
    if partial:
        labels = [
            ("dcz", "Entries not inspected (dictionary compression):"),
            ("brotli", "Entries not inspected (Brotli module missing):"),
            ("other", "Entries not inspected (other reasons):"),
            ("locked", "Locked cache files:"),
            ("unreadable", "Other unreadable cache files or limits:"),
        ]
        items = "".join(f"<li>{_span(label)} <strong>{counts[key]}</strong></li>"
                        for key, label in labels if counts[key] or key in ("dcz", "brotli", "locked"))
        locked_note = ""
        if counts["locked"]:
            locked_note = _span("The number of entries in locked cache files is unknown.")
            locked_note = f"<p>{locked_note} {_span('Close Claude Desktop and scan again to read these files.')}</p>"
        coverage = (f'<div class="surface-note"><p><strong>This cache check is partial.</strong></p>'
                    f'<ul>{items}</ul>{locked_note}{hints}</div>')

    table = ""
    if body:
        table = f"""<div class="table-wrap table-scroll"><table>
<thead><tr><th>Local time</th><th>Event</th><th>Host and path</th><th>Details</th><th>Source</th></tr></thead>
<tbody>{''.join(body)}</tbody></table></div>"""

    return f"""<section class="section" id="claude-web-tracking-timeline">
<div class="wrap">
<header class="sh">
<div class="kicker"><span class="num">/02</span><span class="kicker-label">WEB TRACKING</span></div>
<h2 class="h2">Claude web tracking timeline</h2>
<p><strong>Installed Claude Desktop version:</strong> {version_html}</p>
<p class="sub">{_span("Cache dates are download or request times.")} {_span("Finding downloaded Glistening Summit code does not show that it ran.")} {_span("The cache keeps only some requests, so the timeline may be incomplete.")} {_span("Times are shown in the local time zone of the computer that builds this briefing.")}</p>
</header>
{coverage}
{table}
</div>
</section>"""
