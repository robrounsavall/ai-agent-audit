"""Desktop scanner visibility shared by Findings and Access Map."""
import re
from html import escape

from common import _hash_path

TITLE = "Claude Desktop Device-Check Scanner"
STATUS = {
    "detected": ("DETECTED", "Active scanner code was detected in the installed app."),
    "not_detected": ("NOT DETECTED", "Active scanner code was not detected in the installed app."),
    "not_installed": ("NOT INSTALLED", "No Claude Desktop installation was found."),
    "unreadable": ("UNREADABLE", "Some locations could not be read, so scanner presence is unknown."),
}


def _check(envelopes):
    summary = (envelopes.get("claude") or {}).get("summary") or {}
    check = summary.get("claude_device_check") if isinstance(summary, dict) else None
    if isinstance(check, dict) and isinstance(check.get("status"), str) and check["status"] in STATUS:
        return check
    return None


def _dict(value):
    return value if isinstance(value, dict) else {}


def _items(value):
    return [v for v in value if isinstance(v, dict)] if isinstance(value, list) else []


def _text(value):
    return value if isinstance(value, str) else ""


def _pill(status):
    colors = {"detected": "critical", "not_detected": "ok", "not_installed": "skipped",
              "unreadable": "medium", "present": "medium", "none": "skipped"}
    label = STATUS[status][0] if status in STATUS else status.upper()
    return f'<strong class="pill {colors[status]}">{label}</strong>'


def device_link(envelopes):
    check = _check(envelopes)
    if not check:
        return ""
    return (f'<p class="surface-note"><a href="#claude-device-check"><u>{TITLE}</u></a> '
            f'<span>Active scanner code</span> {_pill(check["status"])}</p>')


def device_note(envelopes):
    check = _check(envelopes)
    if not check:
        return ""
    state = _dict(check.get("leftover_remnants")).get("status")
    note = f'<span>Leftover remnants</span> {_pill(state)}' if state in ("present", "unreadable") else ""
    return (f'<p class="surface-note"><strong>{TITLE}</strong> <span>Active scanner code</span> '
            f'{_pill(check["status"])} {note}</p>')


def render_device_check(envelopes, evidence_ctx=None):
    check = _check(envelopes)
    if not check:
        return ""
    status = check["status"]
    sentence = STATUS[status][1]
    items = _items(check.get("installs"))
    installs = [item for item in items if item.get("state", "current") == "current"]
    leftover = _dict(check.get("leftover_remnants"))
    keys = _dict(leftover.get("hardware_keys")) or _dict(check.get("hardware_keys"))
    state = leftover.get("status", "present" if _items(keys.get("files")) else "none")
    if state not in ("present", "none"):
        state = "unreadable"
    extra = ""
    if state == "present" and status in ("not_detected", "not_installed"):
        extra = "<span>The listed items are leftover remnants only.</span>"

    def location(item, filename=False):
        path = _text(item.get("path"))
        name = _text(item.get("name"))
        masked = re.fullmatch(r"<path#[0-9a-f]{12}>", path)
        if filename and name and not masked and path.replace("\\", "/").split("/")[-1] != name:
            separator = "\\" if "\\" in path else "/"
            path = path.rstrip("/\\") + separator + name if path else name
        if evidence_ctx and path:
            if not evidence_ctx.reveal and not masked:
                path = _hash_path(path)
            path = evidence_ctx.path_text(path)
        return f"<code>{escape(path)}</code>"

    def version(item):
        value = _text(item.get("version"))
        if not re.fullmatch(r"[0-9]+(?:[.][0-9]+)+", value):
            value = "Version unknown"
        return f'<strong>{value}</strong> {location(item)}'

    versions = "".join(f'<p><strong>Installed Claude Desktop version:</strong> {version(item)}</p>'
                       for item in installs)
    older = ""
    for item in items:
        if item.get("state") == "superseded":
            heading = "Older install folders still on disk" if item.get("artifacts") else "Superseded version"
            older += f'<p><strong>{heading}</strong> {version(item)}</p>'
        elif item.get("state") == "undetermined":
            older += f'<p><strong>Current version could not be determined.</strong> {version(item)}</p>'

    hits = []

    def add_hit(name, locations):
        paths = "<br>".join(locations)
        hits.append(f'<tr><td><code>{escape(name)}</code> <span>found inside Claude Desktop\'s app bundle</span></td>'
                    f'<td>yes</td><td class="mono">{paths}</td></tr>')

    # Only umber-finch and device_check_token count as active scanner code.
    # heavyWorkWorker also ships in builds without the scanner, so it is never listed.
    for install in installs:
        for item in _items(install.get("umber_finch_files")):
            name = _text(item.get("name"))
            if not re.fullmatch(r"umber-finch[\w.-]*", name):
                name = "umber-finch"
            add_hit(name, [location(item, True)])
    for token in ("umber-finch", "device_check_token"):
        locations = []
        for install in installs:
            archive = _dict(install.get("asar"))
            if _dict(archive.get("indicators")).get(token) is True:
                locations.append(location(archive if _text(archive.get("path")) else install))
        if locations:
            add_hit(token, locations)
    hit_table = ""
    if hits and status == "detected":
        hit_table = f"""<div class="table-wrap table-scroll"><table>
      <thead><tr><th>Artifact checked</th><th>Found</th><th>Redacted location</th></tr></thead>
      <tbody>{''.join(hits)}</tbody>
    </table></div>"""
    traces = []
    for hit in _items(leftover.get("log_hits")):
        values = hit.get("markers")
        values = values if isinstance(values, list) else []
        markers = ", ".join(v for v in values if v in ("umber-finch", "device_check_token"))
        matches = hit.get("matches")
        count = matches if type(matches) is int else ""
        traces.append(f'<tr><td>{location(hit, True)}</td>'
                      f'<td><code>{markers}</code></td><td>{count}</td></tr>')
    for key in _items(keys.get("files")):
        traces.append(f'<tr><td>{location(key, True)}</td><td></td><td></td></tr>')
    trace_table = ""
    if traces:
        trace_table = f"""<div class="table-wrap table-scroll"><table>
          <thead><tr><th>Redacted location</th><th>Log markers</th><th>Match count</th></tr></thead>
          <tbody>{''.join(traces)}</tbody>
        </table></div>"""
    return f"""<section class="section" id="claude-device-check">
  <div class="wrap">
    <header class="sh">
      <div class="kicker"><span class="num">/02</span><span class="kicker-label">DEVICE CHECK</span></div>
      <h2 class="h2">{TITLE}</h2>
      {versions}
      <p class="sub"><span>{escape(sentence)}</span> {extra}</p>
      <p><span>Active scanner code</span> {_pill(status)}</p>
    </header>
    {hit_table}
    <p><span>Leftover remnants</span> {_pill(state)}</p>
    {older}
    {trace_table}
  </div>
</section>"""
