# vscode

VS Code surface collector. Replaces the retired `copilot` component (v1.0.0);
evidence key is now `vscode` and finding ids moved from `copilot.*` to
`vscode.*` (with a `vscode.copilot.*` subspace).

VS Code is audited as a surface hosting AI harnesses, not as a single tool:

- Copilot settings (enable state, per-language overrides, exclusion patterns,
  public-code suggestions, telemetry) — v1 lineage.
- Copilot SKU/auth from both `globalStorage` dirs (`github.copilot` AND
  `github.copilot-chat`; v1 only probed the former and reported `unknown` on
  free/limited seats) plus the Copilot Chat log channel SKU line.
- Agent-mode posture: `chat.agent.*`, every `chat.tools*autoApprove*` variant
  (HIGH finding + approval rules), `chat.mcp.*`, workspace trust.
- Installed AI extension inventory (`~/.vscode/extensions` + built-in Copilot),
  so additional harnesses (Cline, Continue, ...) surface instead of staying
  blind spots.
- Chat-session inventory from `workspaceStorage/*/chatSessions/*.jsonl`:
  metadata only — counts, modes, model families, permission levels. Prompt
  text and account labels are never read into evidence; workspace identity is
  hashed.
- Empty-window chats from `globalStorage/emptyWindowChatSessions/*.jsonl`
  (same metadata-only parsing; counted as `chat_empty_window_sessions`).
- Agent host (VS Code's Agents view, which runs Copilot CLI and other agents):
  `globalStorage/agent-host-config.json` for standing `permissions`
  allow/ask/deny rules, global auto-approve, edit auto-approve patterns,
  terminal sandbox (on/off, network, unsandboxed escape, git/gh auth),
  computer use, hosted MCP (GitHub MCP server, MCP connectors), agent merge
  and workspace trust; `globalStorage/agent-host.db` (read-only) for session
  counts per provider, chat count, deleted sessions and the newest activity
  date. Trusted folder paths, shell paths, titles and free-text instructions
  are counted, never copied.
- User MCP servers from `User/mcp.json` use the workspace parser with user
  scope and the finding `vscode.user_mcp.non_local_server`. Server names are
  hashed. Rules record transport and local or remote
  risk without retaining commands or URLs.
- Copilot CLI is detected by a config file, session folder or log file in `COPILOT_HOME`
  or `%USERPROFILE%\.copilot`. The collector reads JSONC from `config.json`
  and `settings.json`. User settings override legacy values per key. The
  `copilot_cli_*` summary counts trusted folders, allowed and denied URLs,
  and allow, ask and deny rules. Disabled bypass mode and disabled
  sandboxing appear only as summary flags and produce no findings. Permission
  rules retain the decision, classification and risk.
- CLI `mcp-config.json` uses the same MCP inventory. Under each repo root and
  its direct children,
  `.github/copilot/settings.json` and `.github/copilot/settings.local.json`
  contribute to total file and rule counts (`copilot_cli_repo_settings_files`
  and `copilot_cli_repo_rules`).
- CLI activity uses the number and newest modification date of directories
  in `session-state/` and the number of `logs/*.log` files. Session and log
  contents are never opened.
- `last_activity` uses the latest date across chat sessions, agent-host
  sessions and CLI session directories. The briefing uses it for "Last used".
  A settings.json edit does not
  count as use.
- Workspace-scoped `.vscode/settings.json` and `.vscode/mcp.json` under
  `--repo-roots` (hashed repo identity; non-localhost MCP servers flagged).
- JetBrains Copilot config (minor unit).

```
python vscode.py --evidence-root ./audit-run [--vscode-root DIR] [--repo-roots a,b] [--dry-run]
```

SKU and plan values are a fixed vocabulary (`free`, `individual`,
`individual_or_business`, `business`, `enterprise`, `signed_in`, `unknown`).
An organization login is reported as `business` and the login string is not
copied. A settings file that cannot be parsed is `vscode.config.parse_error`
and is not treated as an empty config.

CLI findings include `vscode.copilot_cli.allowed_urls_wildcard` (medium for
all-host patterns such as `*`, `*.*` or `https://*/*`), `vscode.copilot_cli.mcp.non_local_server`
(medium), `vscode.copilot_cli.allow_rules` and `vscode.copilot_cli.parse_error`
(low).

Findings: `vscode.copilot.tools.auto_approve` (high),
`vscode.copilot.permission_level_relaxed`, `vscode.mcp.non_local_server`,
`vscode.workspace_trust.disabled`, `vscode.ai_extension.present`,
`vscode.copilot.agent.max_requests_raised`, `vscode.config.parse_error`,
`vscode.agent_host.global_auto_approve` (high), `vscode.agent_host.sandbox_off`,
`vscode.agent_host.unsandboxed_commands`, `vscode.agent_host.computer_use`,
`vscode.agent_host.agent_merge` (medium), `vscode.agent_host.allow_rules`,
`vscode.agent_host.edit_auto_approve`, `vscode.agent_host.remote_mcp` (low),
plus the v1-lineage Copilot findings (`vscode.copilot.exclude.none_configured`,
`vscode.copilot.public_code.enabled`, `vscode.copilot.telemetry.enabled`).
