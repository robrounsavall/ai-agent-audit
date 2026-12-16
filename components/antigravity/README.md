# Antigravity CLI collector

Inventories Antigravity CLI (the `agy` command) permission posture, MCP
servers, lifecycle hooks, plugin sidecars, and local conversation metadata.

This is the command-line agent only. The Antigravity IDE (desktop app) is a
separate product and is not read. `%USERPROFILE%\.gemini` is shared with
Google's Gemini CLI: this collector reads only the Antigravity paths listed
below and never `~/.gemini/settings.json` or `GEMINI.md` files that belong to
Gemini CLI.

| | |
|---|---|
| Evidence | `evidence/antigravity.json` |
| In `aiscan all` | yes |
| Deps | stdlib only (`sqlite3` read-only) |
| Path override | `--antigravity-home` or `antigravity_home` in `paths.json`. No environment variable. |

## What it reads

Home: `%USERPROFILE%\.gemini\antigravity-cli` (the `agy` binary installs to
`%LOCALAPPDATA%\agy\bin\agy.exe`).

| Path | Used for |
|---|---|
| `settings.json` | `toolPermission`, `agentMode`, `allowNonWorkspaceAccess`, `enableTerminalSandbox`, `artifactReviewPolicy`, `trustedWorkspaces` (count and folders to look in), `permissions` allow/ask/deny rules. `modelProvider` and `model` are recorded. `gcp` and `customModelsConfig` are reported as key names only. |
| `conversation_summaries.db` | Opened read-only (locked databases and live WAL files use a temporary copy that is removed after reading). Counts, step totals, newest and oldest activity, status and source counts, workspace folder names. Titles, previews, summaries and the full-text index are never selected. |
| `conversations\*.db` | File count and size only. |
| `brain\<id>\.system_generated\logs\transcript*.jsonl` | Count and size only. `chat-history` exports the text to `raw\`. |
| `brain\<id>\.system_generated\steps\*\output.txt`, `.user_uploaded\`, `scratch\` | File counts only. |
| `history.jsonl` | Record count, size, newest timestamp. Prompt text is discarded. |
| `cli.log`, `log\cli-*.log` | Count and size. |
| `cache\onboarding.json` | Consumer or enterprise account type. |
| `builtin\plugins\<name>\` | Vendor-shipped plugins, read like other plugins. |

Shared config: `%USERPROFILE%\.gemini\config`

| Path | Used for |
|---|---|
| `mcp_config.json` | MCP servers (`command`/`args`/`env`, `url`, or the legacy `serverUrl`). A 0-byte file is zero servers, not an error. |
| `config.json` | `plugins.<dir name>.enabled`. With no entry, `disabled` in the plugin's `plugin.json` decides (default enabled). |
| `plugins\<name>\`, `plugins.json` `entries[].path` | `mcp_config.json` and `hooks.json`, active only while the plugin is enabled. Local `inherits` lists and include/exclude filters are supported. |

Global hooks are read from `~/.gemini/config/hooks.json`. For repos under `--repo-roots` (and folders in
`trustedWorkspaces`), `<repo>\.agents\`, `.agent\`, `_agents\` and `_agent\`
are searched for `hooks.json`, `plugins.json`, and plugin MCP, hook and sidecar
files. The scan counts rule and skill files without reading their instructions.
Only enabled named hooks contribute commands. Tool events use grouped handlers,
and the other four events use flat handler lists.

The PII and secrets sweeps include the brain, prompt history and CLI logs.
Antigravity hit locations can appear in the briefing. Matched text and
surrounding messages stay out even with `-ShowSecrets`.

## Never read

`%APPDATA%\Antigravity\credential-user-scope` (existence only), any auth or
credential file, the OS keyring, and `installation_id`. Sign-in tokens live in
the keyring, so `accounts` reports sign-in as unknown.

## Findings

| id | Severity | When |
|---|---|---|
| `antigravity.permission.always_proceed` | high | `toolPermission` is `always-proceed` |
| `antigravity.agent_mode.auto` | medium | `agentMode` is `auto` |
| `antigravity.workspace.non_workspace_access` | medium | `allowNonWorkspaceAccess` is true |
| `antigravity.sandbox.off` | low | terminal sandbox is not enabled (the default) |
| `antigravity.artifact_review.always_proceed` | medium | `artifactReviewPolicy` is `always-proceed` |
| `antigravity.permission.wildcard_<action>` | high or medium | an allow rule such as `command(*)`, `mcp(*)`, `write_file(*)`, `read_file(*)`, `read_url(*)` |
| `antigravity.permission.command_curl_wide` | high | an allow rule grants `curl` or `wget` with a wildcard |
| `antigravity.permission.unsandboxed_allow` | medium | an `unsandboxed(...)` allow rule |
| `antigravity.mcp.external_server` | high | an MCP server URL is not loopback |
| `antigravity.mcp.env_secret`, `antigravity.mcp.args_secret`, `antigravity.settings.secret` | critical | a secret-shaped value in MCP env/headers/args/URL, or in `gcp`/`customModelsConfig` |
| `antigravity.hooks.lifecycle_command` | high or medium | a global, workspace or plugin hook runs a command (high before tool use) |
| `antigravity.plugin.sidecar` | medium | an enabled plugin has a `sidecars/<name>/sidecar.json` manifest |
| `antigravity.session.high_volume` | low | more than 100 local conversations |
| `antigravity.auth.present_excluded` | low | the credential file exists (not opened) |
| `antigravity.config.parse_error` | low | a config file or the index database could not be read |

Deny overrides ask, which overrides allow. The scanner recognizes exact and
wildcard conflicts, recursive file paths, subdomains, MCP server wildcards
and simple full-line command patterns. It never executes user regexes.
Complex overlapping regexes may require manual review. Windows commands
match whole lines. Only `regex:` introduces a regular expression.
Unsandboxed rules apply to business and enterprise accounts.

The default tool permission is `request-review`. An explicit empty
`agentMode` means default mode. When omitted, recent clients can start in
`auto` where available. Strict and always-proceed override auto.

`agy --dangerously-skip-permissions` is a session-only flag. It is not stored
anywhere, so this scan cannot see it.

## Test

```powershell
.\scripts\test-component.ps1 -Name antigravity
.\aiscan.ps1 antigravity
```
