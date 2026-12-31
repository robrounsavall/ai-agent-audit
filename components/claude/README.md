# Claude Code collector

Inventories Claude Code permission settings, MCP servers, and bypass modes from `~/.claude`, from `<repo>/.claude/settings.json` and `settings.local.json`, and from the Claude Desktop MCP config (even when Claude Code itself is not installed).

| | |
|---|---|
| Evidence | `evidence/claude.json` |
| In `aiscan all` | yes |
| Deps | stdlib only by default; optional Brotli package and Python 3.14+ for some compressed web cache entries (see [Prerequisites](../../README.md#prerequisites)) |

## Claude Desktop device checks

User-scope scans report `summary.claude_device_check` in the briefing and
Access Map. Compare the installed versions before and after an update.
The collector records each version and its source using the MSIX directory,
AppxManifest.xml, macOS Info.plist or app-<version> directory, with the root
package.json in app.asar as a fallback. Metadata reads are capped at 1 MiB each.

The collector checks local Desktop installations and user data on Windows,
macOS and Linux. It records redacted paths, sizes and modification times for
`umber-finch*` resources and `Claude-HwKey-device-registry-*` files without
opening them. It checks `app.asar` entry names and streams archive content for
`heavyWorkWorker`, `device_check_token` and `umber-finch`. The header limit
is 64 MiB and the scan covers at most the first 256 MiB per archive.
Links and network share paths are skipped.

Within each Squirrel directory or MSIX package family and architecture,
the highest numeric version counts as current. Older copies are recorded
as `superseded`. Matches in those copies count only as remnants. If several
copies cannot be ranked, their state is `undetermined` and the scan reports
the uncertainty.

The top-level status follows `active_scanner`. A `resources/umber-finch*`
file or an `umber-finch` or `device_check_token` archive match gives
`detected` but does not establish execution. `heavyWorkWorker` is still
recorded in the archive indicators, but on its own it does not count as
active scanner code or as a superseded scanner remnant. It is listed with
the artifacts only when `umber-finch` or `device_check_token` is also
present. Without a match, incomplete reads give `unreadable`, no installation gives `not_installed`, and a completed
check gives `not_detected`. Non-user scopes omit the check.

`leftover_remnants` reports hardware keys and matches for `umber-finch` or
`device_check_token` in main*.log files in the data directory and its logs
subdirectory. This includes both MSIX LocalCache data locations on Windows
and `~/Library/Logs/Claude` on macOS. The collector streams up to 32 files and 32 MiB per file.
Only file metadata, marker names and counts appear in evidence. Log lines
are never included. A result of `not_detected` with remnants marked `present`
means the installed app had no matching code in the locations checked.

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

The summary adds `permission_mode`, `permission_mode_source`, `claude_code_version` (installed native version, else from transcripts), `auto_mode_disabled` and `bypass_mode_disabled`.
