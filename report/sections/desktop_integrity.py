"""Desktop evidence shared by the findings and access panels."""

from html import escape

DESKTOP_CSS = """
.desktop-integrity {
  margin-block: 1rem;
  padding: 1rem;
  border-left: 5px solid currentColor;
  overflow-wrap: anywhere;
}
.desktop-integrity--critical { background: var(--red-bg); border-color: #c53b36; }
.desktop-integrity--medium { border-color: #b7791f; }
.desktop-integrity--ok { border-color: #25835c; }
.desktop-integrity--skipped { border-color: #808080; }
.desktop-integrity h2 { display: inline-block; margin: 0 1rem .5rem 0; }
.desktop-integrity b, .desktop-integrity code { margin-inline-end: .75rem; }
.desktop-integrity .table-wrap { overflow-x: auto; margin-block: .75rem; }
"""

STATUS = {"modified": "Modified", "tampered": "Integrity alert", "clean": "Clean",
          "unreadable": "Not readable", "not_installed": "Not installed"}


def code(value):
    return "<code>" + escape(str(value)) + "</code>" if value else "<span>Unknown</span>"


def state(value):
    return "Enabled" if value is True else "Disabled" if value is False else "Unknown"


def render_desktop(data, compact=False, display=str, display_path=None):
    if not isinstance(data, dict) or not data:
        return ""

    def evidence(value):
        return code(display(value) if isinstance(value, str) and value else None)

    def path(value):
        return code(display_path(value)) if display_path and isinstance(value, str) else evidence(value)

    def items(value):
        return value if isinstance(value, list) else []

    status = str(data.get("status"))
    installs = [r for r in items(data.get("installs")) if isinstance(r, dict)]
    plugins = [p for p in items(data.get("plugins")) if isinstance(p, dict)]
    sides = data.get("settings_side_effects")
    sides = sides if isinstance(sides, dict) else {}
    artifacts = data.get("anticheck_artifacts") or data.get("network_inspector_artifacts")
    if status == "not_installed" and not (
            installs or plugins or artifacts or any(sides.values()) or data.get("device_check_artifacts")
            or data.get("liteloader_data_present") or data.get("logs") or data.get("backups")):
        return ""
    alert = artifacts or status in ("modified", "tampered") or any(p.get("main") for p in plugins)
    tone = "critical" if alert else {"clean": "ok", "unreadable": "medium"}.get(status, "skipped")
    body = [f'<section class="desktop-integrity wrap desktop-integrity--{tone}"><h2>Desktop Agent Integrity</h2>',
            f'<strong class="pill {tone}">{STATUS.get(status, "Unknown")}</strong>']
    if status == "clean" and not compact:
        body.extend(path(row.get("path")) for row in installs)
    if data.get("liteloader_data_present"):
        body.append("<b>LiteLoaderCC data present</b>")
    for row in installs:
        if row.get("redirected"):
            body.append("<b>ASAR redirected</b>")
        if row.get("loader_present"):
            body.append("<b>Plugin loader detected</b>")
        switches = row.get("integrity_switch")
        switches = switches if isinstance(switches, dict) else {}
        if compact or status == "clean":
            if False in switches.values():
                body.append("<b>Electron ASAR validation is disabled</b>")
            if row.get("hash_match") is False:
                body.append("<b>ASAR hash mismatch</b>")
            if row.get("signature_indicators"):
                body.append("<b>Claude Desktop has unusual bundle or ownership markers</b>")
            continue
        body.append("<div>" + path(row.get("path")))
        if not row.get("readable"):
            body.append("<b>Not readable</b>")
        body.append("<p><span>Expected ASAR entry</span> <code>.vite/build/launcher.js</code> "
                    "<span>Observed ASAR entry</span> " + evidence(row.get("asar_main")) + "</p>")
        if row.get("hash_match") is False:
            body.append("<b>ASAR hash mismatch</b>")
        if row.get("readable") and row.get("loader_present") is False:
            body.append("<span>No plugin loader detected</span>")
        for key, label in (("fuse4", "Electron fuse 4"), ("__asar_integrity", "__asar_integrity")):
            if key in switches or (key == "fuse4" and row.get("binary")):
                if key == "__asar_integrity":
                    label = code(label)
                body.append(f"<span>{label}</span> <b>{state(switches.get(key))}</b>")
        if signs := row.get("signature_indicators"):
            body.append("<span>Bundle and ownership indicators</span> " + ", ".join(evidence(v) for v in items(signs)))
        body.append("</div>")
    if plugins:
        count = sum(bool(p.get("main")) for p in plugins)
        body.append(f"<span>Main process plugins</span> <b>{count}</b>")
    if plugins and not compact:
        body.append('<div class="table-wrap"><table class="posture-grid"><thead><tr>'
                    '<th>Plugin ID</th><th>Plugin version</th><th>Privileges</th>'
                    '<th>Classification</th><th>Plugin state</th></tr></thead><tbody>')
        for plugin in plugins:
            privilege = {"main": "Main process (full Node.js)", "renderer": "Renderer only"}.get(
                str(plugin.get("privilege")), "Unknown")
            kind = plugin.get("classification")
            cells = (evidence(plugin.get("id")), evidence(plugin.get("version")), privilege,
                     evidence(kind) if kind != "unknown" else "Unknown", state(plugin.get("enabled")))
            body.append("<tr>" + "".join(f"<td>{v}</td>" for v in cells) + "</tr>")
        body.append("</tbody></table></div>")
    for key, name in (("anticheck_artifacts", "AntiCheck"), ("network_inspector_artifacts", "NetworkInspector"),
                      ("device_check_artifacts", "Device checks")):
        if records := items(data.get(key)):
            body.append(f'<span class="pill medium"><span>{name}</span> {len(records)}</span>')
            if key == "device_check_artifacts" and not compact:
                for marker in ("umber-finch.bin", "Claude-HwKey-device-registry"):
                    if any(isinstance(item, dict) and marker == item.get("marker") for item in records):
                        body.append(code(marker))
    if not compact and (sides.get("variables") or sides.get("proxy_configured") or sides.get("plugin_home")):
        body.append("<p><b>Configuration signals</b> ")
        body.extend(evidence(key) for key in items(sides.get("variables")))
        if sides.get("plugin_home"):
            body.append(path(sides["plugin_home"]))
        if sides.get("proxy_configured"):
            body.append("<span>Proxy configured (credentials redacted)</span>")
        if sides.get("telemetry_with_loader"):
            body.append("<span>Telemetry preferences coexist with LiteLoaderCC data.</span>")
        body.append("</p>")
    return " ".join(body) + "</section>"
