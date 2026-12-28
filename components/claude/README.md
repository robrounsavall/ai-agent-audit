# Claude Code collector

Inventories Claude Code permission settings, MCP servers, and bypass modes from `~/.claude`, from `<repo>/.claude/settings.json` and `settings.local.json`, and from the Claude Desktop MCP config (even when Claude Code itself is not installed).

| | |
|---|---|
| Evidence | `evidence/claude.json` |
| In `aiscan all` | yes |
| Deps | stdlib only |

## Test

```powershell
.\scripts\test-component.ps1 -Name claude
.\aiscan.ps1 claude
```

## WSL

Claude Code run inside WSL keeps its own `~/.claude` under the Linux home, so
the collector also reads every `/home/<user>/.claude` in WSL distros that are
already running (`wsl.exe --list --running`, read over `\\wsl.localhost`). A
stopped distro is not started. For each one it reads user `settings.json` and
`settings.local.json` (rules get scope label `wsl:<distro>`), the same
side-artifact checks as Windows, and the implicit auto-mode default. Findings
that also exist on Windows are merged into one finding with a
`wsl:<distro>:` note. The summary gains `wsl_homes` (per distro: sessions,
last activity, permission mode, Claude Code version, settings files, rules),
`wsl_sessions` and `wsl_last_activity`. The Linux username and home path are
not written to evidence. Set `AISCAN_WSL=0` to skip WSL.

## Permission mode findings

The start mode is read from `permissions.defaultMode` (legacy top-level `defaultMode` / `permissionMode` still accepted).

| Finding id | Severity | Meaning |
|---|---|---|
| `claude.permission.bypass_mode` | critical | `bypassPermissions` in user settings |
| `claude.permission.auto_mode` | medium | `auto` in user settings |
| `claude.permission.auto_mode_default` | medium | No mode set; Claude Code 2.1.284+ starts in `auto` on every plan and provider (2.1.283: only third-party providers or telemetry off; older versions may not) |
| `claude.permission.accept_edits_mode` | low | `acceptEdits` auto-accepts file edits |
| `claude.permission.mode_not_applied` | low | `auto`/`bypassPermissions` set in project or `settings.local.json` (ignored by Claude Code 2.1.257+), or disabled via `disableAutoMode` / `disableBypassPermissionsMode` |

The summary adds `permission_mode`, `permission_mode_source`, `claude_code_version` (from transcripts), `auto_mode_disabled` and `bypass_mode_disabled`.

## Desktop Agent Integrity

Claude 1.7.0 records desktop evidence under `summary.desktop_integrity`.
The scanner checks Windows MSIX app directories, system and user macOS
bundles (including Claude LiteLoader), and `/usr/lib/claude-desktop`.
Each install records readability, the ASAR entry point, loader presence,
integrity switches and bundle indicators. The expected entry point is
`.vite/build/launcher.js`. The collector reads the ASAR header and only
the package manifest from its payload.

On macOS the collector compares the raw header hash with Info.plist and
records signature file metadata. It does not authenticate the publisher.
On Windows it discovers MSIX packages through Appx registry metadata,
falling back to directory enumeration when available. It uses the Windows
security API to query ownership and explicit administrator grants. Pass
`acl=False` to `desktop_integrity.scan` to skip that query.

- `tampered` indicates an application integrity finding.
- `modified` indicates loader data, backups, plugins or related artifacts.
  Leftover files alone do not establish that a plugin ran.
- `unreadable` indicates an incomplete inspection.
- `clean` means the checks found no modification indicators.
- `not_installed` means no desktop installation was found.

The plugin inventory uses `CLAUDE_PLUGIN_HOME`, then an absolute
`pluginHome` setting, then the LiteLoaderCC plugins directory. It records
manifest metadata, file totals and hashes of local code entries. A main
entry grants full Node.js privileges when loaded. Disabled plugins remain
visible. The scanner never runs plugins. AntiCheck state, NetworkInspector
logs and certificates, loader logs and device-check artifacts receive
metadata-only checks. Proxy values are omitted. The report lists the
names of configured telemetry and proxy variables without their values.
