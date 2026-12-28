# Changelog

All notable changes to aiscan are listed here, newest first. The format
follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and
releases use [Semantic Versioning](https://semver.org/).

Collector versions (for example `pii-scan 1.3.0`) are tracked separately in
each collector's `__version__` and appear in the evidence envelopes.

## [Unreleased]

### Added

- Claude Desktop versions and separate indicators for active device-check
  code and persistent log or hardware key traces in the English and Spanish
  briefing and Access Map. Only installed code triggers the active finding.

- GitHub Copilot CLI coverage in the `vscode` collector: reads
  `~/.copilot` (or `COPILOT_HOME`) `settings.json`, the older
  `config.json` layout, and `mcp-config.json` (comments and trailing
  commas allowed), plus repo `.github/copilot/settings.json` and
  `settings.local.json`. Records trusted folder and URL rule counts,
  allow/ask/deny rules, MCP servers, and session and log counts.
  Session files are counted, never opened.
- VS Code user-level MCP servers from `%APPDATA%\Code\User\mcp.json`.
- Cowork permission settings from the `preferences` block of
  `claude_desktop_config.json` (bypass permissions opt-in, allow all
  browser actions, trusted folder counts, scheduled tasks), with
  scheduled task counts from `scheduled-tasks.json`. Counts and
  booleans only. The access map shows Cowork approval as partial when
  bypass or allow all browser actions is on.
- Antigravity CLI (`agy`) support. New `antigravity` collector (1.0.0,
  `evidence/antigravity.json`, included in `all`) reads
  `~/.gemini/antigravity-cli/settings.json` and the shared
  `~/.gemini/config` MCP and plugin files. It reports `toolPermission`
  (`always-proceed` is a high finding), `agentMode` auto,
  `allowNonWorkspaceAccess`, terminal sandbox and artifact review
  settings, `permissions` allow/ask/deny rules (wildcard allows such as
  `command(*)` and `mcp(*)` are flagged), MCP servers (an empty
  `mcp_config.json` is zero servers; `url` and the legacy `serverUrl` are
  both checked), global and workspace hooks, enabled plugin hooks and
  sidecars, and conversation metadata from
  `conversation_summaries.db`, `brain/`, `history.jsonl` and logs as
  counts, sizes and times. Plugin `config.json` entries decide whether a
  plugin (and its MCP servers and hooks) is active. Conversation text,
  titles and prompts never enter evidence, and credential files are only
  checked for existence.
- New path override `--antigravity-home` and `antigravity_home` in
  `paths.json` (default `%USERPROFILE%\.gemini\antigravity-cli`; no
  environment variable). `secrets-scan` and `pii-scan` now sweep the agy
  `brain` folders, logs and `history.jsonl`. The briefing omits Antigravity
  hit values and surrounding text even in reveal mode.
- `chat-history` 1.7.0 exports Antigravity transcripts
  (`brain/<id>/.system_generated/logs/transcript.jsonl`, written to
  `raw/chat-history/antigravity/`).
- `accounts` reports an `antigravity` row (presence and plan type from
  `cache/onboarding.json` only; sign-in state is unknown because tokens
  live in the OS keyring).
- `tools/mcp-visibility` lists Antigravity MCP servers from
  `~/.gemini/config`, plugin folders and `<repo>/.agents/plugins`.
- Antigravity CLI is a row in the access map and the briefing posture
  table, with remediation guidance for each of its findings. Scan-to-scan
  changes (new or removed MCP servers, posture findings, allow rules)
  work with no extra setup.
- Spanish briefing. `-Lang es` on `aiscan.ps1` and
  `scripts\build-draft-report.ps1` (`--lang es` on
  `report\build-briefing.py`) writes the HTML briefing in Spanish. The
  default stays `en` and its output is unchanged. Text comes from
  `report\locales\en.json` and `es.json`; anything without a Spanish entry
  stays English. Paths, commands, config keys, and tool names are not
  translated.

### Changed

- Cursor chat history reads the new `composerHeaders` table in
  `state.vscdb` and the paged `composerConvHeaders:<id>:<page>` rows.
  Newer Cursor builds dropped the `composer.composerHeaders` key, so
  composer chats were missed. The old layout still works.
- Codex desktop permission mode is read from
  `.codex-global-state.sqlite` (the desktop app moved its state there)
  before the older `.codex-global-state.json`. Only the permission
  keys are queried. The summary adds `desktop_state_source`.
- Claude Code's implicit auto mode default now starts at 2.1.284 (every
  plan and provider). 2.1.283 did this only for third-party providers
  or with telemetry off.
- Grok Bot presence check knows the newer top-level file and folder
  names. Names are still stat-only.
- macOS and Linux support for local scans, with a Bash launcher, optional
  HTML briefing and dated output under `~/aiscan/scans`.
- Claude managed policy discovery on macOS and Linux, macOS Application
  Support paths and Linux XDG defaults. Added Bash test runs on macOS and
  Ubuntu. Windows does not read the Claude managed policy file.
- `aiscan.sh` runs the same local collectors as `aiscan.ps1`, including
  Antigravity, continues after a collector fails, and writes the agent
  summary, scan diff and `briefing/briefing.html`. `--agent-mode` masks
  secret values in the briefing and keeps local paths off the terminal.

## [0.3.1] - 2026-11-12

### Added

- Default scans are kept under `%USERPROFILE%\aiscan\scans\<yyyy-MM-dd_HHmm[ss]>`
  (override the root with `AISCAN_SCANS_ROOT` or a single run with
  `-OutDir` / `-Here`). `latest.txt` in that folder names the newest
  scan. The one-liner and `aiscan.ps1` use the same default. Existing
  folders in `%TEMP%` or `%LOCALAPPDATA%\aiscan-results` are left
  where they are.

### Changed

- The default briefing (`all -Briefing`, written to `briefing.html`) now
  shows each matched value, the text around it, and local file paths on
  the Findings tab. It used to mask those unless you passed `-ShowSecrets`.
  The page has a warning banner and a Hide values button for a screen
  share. The file holds live credentials: keep it on this machine and
  delete it when you are done. Pass `-Redact` for a shareable copy with
  values masked and paths hashed. `-LocalLinks` still writes
  `briefing-local.html` with full paths and values masked. `-ShowSecrets`
  still writes the same unmasked content to `briefing-unmasked.html`.
  `-AgentMode` still builds a masked briefing.
- `aiscan summary` with no `-OutDir` reads the newest full scan in the
  default scans folder. If that folder is empty it falls back to the
  older `aiscan-results` location and says so.
- `aiscan hub` ingests the default scans folder when the dashboard
  starts, so past default scans are listed without a separate import.
  `aiscan hub-import` with no `-OutDir` does the same. A leftover
  `aiscan-results` folder is mentioned, not moved. `demo` does not
  ingest real scans.
- A briefing's "changes since the last scan" compares against the
  previous sibling in the default scans folder automatically.

## [0.3.0] - 2026-11-12

### Added

- The hub: a local SQLite database and a dashboard for scans, in `hub/`.
  `aiscan all -Hub` stores a scan, `aiscan hub-import -OutDir <folder>`
  adds scans you already have, and `aiscan hub` serves the dashboard on
  `127.0.0.1` behind an access token. It tracks each finding across scans
  (first seen, last seen, open or resolved), charts open findings over
  time, shows changes between scans using `core/scan_diff.py`, lists
  current permissions, MCP servers, and accounts, and keeps a review
  decision per finding. Only the `evidence` layer is stored. `raw\` is
  never read. `python hub\aiscan_hub.py push` can send one masked,
  share-safe scan to a hub on another machine. It is opt-in and is the
  only hub command that makes an outbound call. `python hub\aiscan_hub.py
  demo` runs the dashboard on invented data. Stdlib only. See
  [hub/README.md](hub/README.md) and
  [docs/hub-architecture.md](docs/hub-architecture.md).
- Claude Code inside WSL is now scanned. `claude` 1.5.0 and `chat-history`
  1.5.0 find `~/.claude` in every user home of WSL distros that are already
  running, without starting stopped ones. `claude` reads WSL user settings,
  history and file-history artifacts and the implicit auto-mode default, and
  merges matching findings with a `wsl:<distro>` note. `chat-history` exports
  WSL transcripts with the other Claude sessions and adds a `claude_wsl`
  discovery entry. The briefing shows a "Claude Code in WSL" panel, and Claude
  Code "Last used" counts WSL sessions. Set `AISCAN_WSL=0` to skip WSL.
- `vscode` collector 1.2.0 reads VS Code's agent host. From
  `agent-host-config.json` it reports standing allow/ask/deny rules (as
  rules), global and file-edit auto-approve, the terminal sandbox, computer
  use, hosted MCP, agent merge and workspace trust, with new
  `vscode.agent_host.*` findings. From `agent-host.db` (opened read-only) it
  counts agent sessions per provider, chats and deleted sessions. Empty-window
  chats in `emptyWindowChatSessions` are now counted too. Before this, a
  machine that used VS Code mainly through the Agents view showed almost no
  VS Code evidence.
- The briefing shows a VS Code agent host panel, and VS Code "Last used" is
  now the newest chat or agent session date instead of always `unknown`.
  The access map fills VS Code shell, file-write, network, git and approval
  cells from the agent-host settings.
- Opening a finding in the briefing now says what to do about it and where
  it is. Each finding has a short risk statement and numbered steps (which
  credential to rotate and where, which config key to change, which file to
  delete). Secret and PII findings list one entry per distinct value with
  every location: tool, file, line, column, and for chat transcripts the
  tool's own session file, workspace, message role, and time. Named
  credential types come first; hash-length hex values are marked as unlikely
  to be credentials. A `.env` finding lists the repository, path, and commit.
  A permission finding lists the rules it is about. A filter box narrows the
  locations.
- `-ShowSecrets` (with `-Briefing`) writes `briefing\briefing-unmasked.html`:
  the matched values in full, up to 80 characters of text on each side, full
  local paths, a Copy value button, and links that open the file at the line
  in VS Code or Cursor. It is opt-in and local only. `-Redact` and
  `-AgentMode` turn it off. The default `briefing.html` still masks values
  and hides paths, and `-LocalLinks` still shows paths with values masked;
  both now show line and column.
- `pii-scan` 1.4.0 records one row per secret-shaped value with its line,
  column, and surrounding text in `raw/pii-scan/findings.csv`. It used to
  record one row per type per file at line 0, so `SECRET_*` counts are much
  larger on the first scan after upgrading. A value is reported once, by the
  most specific matcher, and an unbroken run of more than 512 characters is
  not a hit.
- `chat-history` 1.6.0 writes `raw/chat-history-hits/secret-hits.csv`: each
  secret-shaped value in an exported transcript with its line and column and
  the session file, workspace, role, and time of the message it is in.
  Findings carry `hit_count` and `hit_types`.
- Far fewer false positives in listed hits. On one developer machine the
  same files went from about 131,000 hits to about 6,900.
  - `pii-scan` 1.5.0: a card number must stand alone. Digits inside a UUID,
    a message id, a hash, or a file name are not a card, and a grouped
    number must be grouped the way cards are printed (4-4-4-4, 4-6-5, and
    so on). Two SSNs the SSA lists as never valid are skipped. Four dotted
    numbers after a product name or a slash are a version, not an IP.
  - Listed secret hits skip vendor object ids (`rs_`, `fc_`, `msg_`, ...),
    values whose key says they are a hash, digest, commit, signature, or
    encrypted blob, path-like and low-entropy runs, `Authorization: Bearer`
    with no real token after it, placeholder passwords, and placeholder or
    localhost-default connection strings. Masking under `-Redact` is
    unchanged and still covers all of these.
  - `chat-history` 1.6.0 flags a transcript file only when it holds a listed
    hit, so the files-flagged count drops with it.
- `git-posture` 1.2.0 writes `raw/git-posture/locations.csv`: the repository
  behind each finding, and for a committed `.env` the path, the commit that
  added it, the date, and whether it is still tracked.
- `vscode` collector 1.1.0 replaces `copilot` and is included in `aiscan all`.
  It reads VS Code user and workspace settings, Copilot chat-session
  metadata, AI extensions, and JetBrains Copilot config. Finding ids moved
  from `copilot.*` to `vscode.*`. An older `copilot.json` still loads as
  `vscode` in the briefing, access map, and scan diff. Finding ids are not
  rewritten, so the first comparison after the rename reports the old ids
  as resolved and the new ids as added. `chat-history` 1.3.0 also exports
  Copilot chat sessions to `raw/chat-history/copilot/`.
- Every scan writes one run-origin line: who or what launched it, the start
  time (ISO 8601 with a timezone offset), and why. Pass `-LaunchedBy` and
  `-Reason`, or set `AISCAN_LAUNCHED_BY` and `AISCAN_REASON`. The parameters
  win. If neither is set, the field is `unknown`. The computer name and the
  Windows account are not used. The line is `run-origin.txt` in the scan
  folder, a `run_origin` object in `evidence/agent-summary.json` (and in
  `aiscan summary`), and a line near the top of the briefing. Secrets and
  paths in those fields are masked even when `-Redact` is off. `-Redact`
  stays off unless you pass it. An older folder without the file still
  summarizes, still builds a briefing, and does not show up as a diff.
- `accounts` collector, included in `aiscan all`. It reports which identity
  each local AI tool is signed in as: tool, signed-in yes/no/unknown, email
  or username, organization, plan, auth method, home-relative source path,
  and last sign-in time when a timestamp is stored. Claude Code reads
  `oauthAccount` in `~/.claude.json`. Codex decodes the `id_token` payload
  in `~/.codex/auth.json` for email and plan, and takes the organization
  from `organization_name`, `org_name`, or the default (or first)
  `organizations` entry's title or name. Cursor copies `state.vscdb` and
  reads only `cursorAuth/cachedEmail` and `cursorAuth/stripeMembershipType`
  (plus two related auth keys). Grok CLI, Copilot, Grok Bot plain config,
  `gh` `hosts.yml` user, and global git `user.email` are included. MCP
  configs contribute auth method only (env var or header name).
  `ANTHROPIC_API_KEY`, `OPENAI_API_KEY`, `XAI_API_KEY`, and `CURSOR_API_KEY`
  are presence-only. Findings: more than one distinct account, and API-key
  auth alongside subscription auth. `-Redact` stays off unless it is passed.
  With `-Redact`, emails are masked as `<email>`. Token, API key, password,
  and cookie values are not written. No network calls and no
  credential-store decryption. [RUN-AISCAN.md](RUN-AISCAN.md) tells an agent
  to summarize those identifiers instead of quoting them.
- [RUN-AISCAN.md](RUN-AISCAN.md), instructions an AI agent can follow to run
  one scan without reading transcripts or uploading results. The scan
  command in that file does not pass `-Redact`.
- `aiscan summary` prints a safe summary of a finished scan: collector,
  detection status, and each finding's severity, title, category, and
  evidence count. Paths, samples, rules, and raw pointers are left out.
  Titles and categories are masked even when the scan was unredacted.
  Coverage gaps are listed only as caveats, not as ranked findings. A bad
  evidence file is one collector error and does not stop the summary.
  Every run also writes `evidence\agent-summary.json`. The summary includes
  `aiscan_version`. `OUTDIR_ID=<folder name>` is printed only when that
  folder exists and will be kept. Running `summary` again keeps stored
  collector exit codes. With no `-OutDir`, `summary` reads the newest folder
  under `%LOCALAPPDATA%\aiscan-results`.
- `-AgentMode` prints scan paths relative to the output folder and omits the
  closing "Evidence kept at" line. The summary table and errors stay.
- Evidence envelopes include `aiscan_version`, the tool version that wrote
  them.

### Changed

- The briefing is easier to use on one offline HTML file. Access-map cells
  are buttons that open the evidence beside the cell (with a full label and
  a visible column help control) instead of links that only scroll. Finding
  rows open one evidence panel under the row, without a 580px table cap.
  Section tabs sit at the top, use tab roles and arrow keys, and scroll the
  new section into view. Empty tabs are marked not collected. Search stays
  on the current category and says when other tabs have matches. The Changes
  tab sorts high and critical first, folds low new allow rules into one
  line, and shows the first 20 rows with Show all. Light-mode severity chips
  use darker text on a solid fill at 12px. Placeholder customer, operator,
  and manifest lines are omitted when the scan did not set them. Refs #32.
- Docs no longer say the default output has no identifying paths or is
  redacted. `-Redact` stays off unless you pass it. It masks paths and
  secrets in evidence and the briefing, and it does not clean `raw/`.
- `aiscan all` prints the tool version from `git describe --tags` in a
  checkout, and from the `VERSION` file in a release zip. A checkout that is
  not exactly the release tag no longer prints `dev`.
- The release build refuses to publish when `VERSION` does not match the tag.
  Bump `VERSION` in the commit you tag.
- `secrets-scan` 1.1.0 reports one finding per scanner rule and severity.
  `evidence_count` is the number of hits, and the title includes how many
  files were involved. Per-hit rows stay in `raw/secrets-scan/findings.csv`.
  Severity comes from an explicit rule list (high-impact tokens are
  critical; every other rule is high) instead of a substring of the rule
  name. A rule whose hits are all placeholders is counted, and the briefing
  labels that rule as a likely test value.
- `git-posture` 1.1.0 reports one finding per check, with the repo or blob
  count in the title. The large-blob title includes the largest size.
  `.env.example`, `.env.sample`, `.env.template`, and `.env.dist` are not
  treated as a committed `.env`. A `.gitignore` comment or a `!.env` line
  no longer counts as ignoring that file.
- The briefing keeps the severity stored on these grouped secret findings,
  so the HTML matches the summary. Older per-hit secret titles still use
  the previous substring severity. Evidence cards for a grouped rule list
  every file for that rule, including when the scanner spelled the rule
  two ways.
- `secrets-scan` does not scan its own output folder when that folder sits
  inside a repository being scanned.
- The next scan diff can show each secret once as changed, because the
  title and the hit count moved from one row per hit to one row per rule.
  Finding ids keep the previous `secrets_scan.<rule>` shape (lowercase,
  spaces as underscores, 40 characters). A rule name longer than that gains
  a short hash so two long names do not share an id. Those ids are not
  reported as resolved and added back.

### Fixed

- `chat-history` 1.4.0 counts current Codex rollout messages. A session line
  is kept when it is a legacy `event_msg` (`user_message` or `agent_message`),
  a current `response_item` message (`role` user or assistant, text in
  `input_text` or `output_text` parts), or a paginated `item_completed`
  `UserMessage` or `AgentMessage`. The same role and text written in more
  than one of those shapes counts once. Developer and system lines are
  skipped, as are injected user parts such as `AGENTS.md` and
  `<environment_context>`. Inter-agent `response_item` `agent_message` lines
  are skipped unless `--include-tool-details` is set. Archived sessions
  under `archived_sessions` are included. A compressed rollout that cannot
  be read is a coverage note, and so is a Codex install whose session files
  contain no recognized messages. `thread_history_*.sqlite` is not read; when
  that database is present and there are no rollout files, or it is more than
  a day newer than the newest rollout, a coverage note says that SQLite
  history was not counted.
- A single collector without `-Json` printed the detailed console view,
  including the machine hostname, finding titles, and samples, even with
  `-AgentMode` or `-Redact`. With `-AgentMode` it now prints only the
  summary line (collector, detected, finding count). With `-Redact` and
  without `-AgentMode`, that view masks the hostname as `<host>`.
  `-Redact` stays off unless you pass it.
- A one-collector run was used as the comparison baseline when it was the
  newest earlier folder. The next full scan then reported collectors as
  newly detected or no longer detected, and findings as resolved. Auto-pick
  now prefers an earlier scan with the same collectors, including an older
  one over a newer scan that is missing a collector, and skips a scan with
  fewer than half as many. A one-collector run does not write a diff
  unless you pass `--previous` (or `-Previous`). `aiscan summary` with no
  `-OutDir` uses the newest scan under `%LOCALAPPDATA%\aiscan-results`
  that has at least half as many collectors as the largest folder there,
  so a newer one-collector folder is skipped and a scan missing one
  collector is not. An explicit previous folder is still compared as given.
- `pii-scan` 1.3.1 used a 5 MiB cap. Compressed logs over that cap were
  reported as "could not be read", and plain files over 5 MiB were skipped
  with no note. It now uses the shared 64 MiB limit and 30 second unpack
  budget. A file over that cap, plain or compressed, is a low coverage
  finding: "N file(s) not scanned (too large)", with the count in the title
  and in `evidence_count`. Corrupt or timed-out compressed files are still
  "could not be read".
- Two pii finding ids used the prefix `pii-scan.` while every other pii
  finding uses `pii_scan.`. They are now `pii_scan.target_missing` and
  `pii_scan.compressed_files_unreadable`. Each id changes once. The next
  diff can show the old id as resolved and the new id as added.
- The process exits 2 when a collector errors, writes no evidence file, or
  writes a file that is not a readable envelope. It exits 3 when the only
  failure is the briefing. A normal run, including "platform not detected",
  still exits 0.
- A previous envelope in the output folder is removed before that collector
  runs, so a new failure cannot be read as "not detected".
- `Opened briefing in default browser` is printed only when the browser
  launch succeeds.
- Throwaway output folders include a unique id, so two runs started in the
  same second do not share a directory.
- A byte-order mark in `VERSION` is ignored, and the release zip writes that
  file once.
- With `-Redact`, the closing note says this run's new evidence and briefing
  are redacted, that `raw\` is not, and that older files already in the folder
  are left as they were. Without `-Redact`, the previous warning is unchanged.
- The README asked for Python 3.10+, but collectors import `tomllib` (3.11).
  It now says 3.11+, and `aiscan.ps1` stops immediately if `python` is older.
- Windows PowerShell 5.1 was reading evidence with the ANSI code page and
  discovery JSON with the OEM code page, which mangled non-ASCII text. Evidence
  is read as UTF-8, and discovery JSON escapes non-ASCII paths.
- On Python 3.14 and newer, compressed Codex session logs (`.jsonl.zst`)
  are decompressed with the standard-library `compression.zstd` module and
  scanned (Codex, chat history, PII, and secrets). On older Python they are
  counted, not opened, and reported as a low finding, "N compressed Codex
  session logs not scanned". A compressed log that is corrupt, too large,
  or too slow to unpack is a coverage note, not a failed run. The Codex
  briefing row uses session activity for last used, and shows the Desktop
  app's last opened date on its own row.
- trufflehog is started with `--no-verification` and `--no-update`, so a
  secrets scan does not check secrets online or phone home for updates.
- A gitleaks or trufflehog run that fails is a finding. It is no longer
  reported as zero hits.
- PII scan counts a built-in list of common test card numbers as a low
  finding. The briefing calls them "Test card numbers". Other valid card
  numbers stay critical.
- With `-Redact`, pii-scan does not write scan-target paths into the
  evidence file.
- `--dry-run` does not write the pii-scan or secrets-scan raw files.
- git-posture does not lazy-fetch missing objects from a partial clone, and
  reports those repos as a coverage gap.
- Claude project settings are read from `<repo>/.claude/settings.json` and
  `settings.local.json`. A Claude Desktop install with no Claude Code home
  is still collected.
- "Is this MCP server local?" compares the URL host. `localhost.evil.example`
  and a query string of `127.0.0.1` are not treated as localhost.
- A config file with a BOM or comments is read. A file that cannot be decoded
  is reported as a parse problem instead of aborting the collector or looking
  like the file was missing.
- Copilot's enable setting is read when it is a per-language object, and an
  organization login is not copied into the summary.
- A chat transcript line that is not a JSON object, or a message stored as a
  plain string, is skipped or kept. It does not stop the chat-history export.
- An OpenTelemetry URL with a port above 65535 is recorded as
  `invalid-endpoint` instead of stopping the Claude or Codex collector.
- Cursor's state database still opens when the path contains `#`, `?`, or `%`.
- A telemetry timestamp has to be a real date. Trailing junk is not stored as
  the first or last time seen. One oversized or deeply nested export is
  counted as failed and the other files are still read.
- An MCP config whose `args` is not a list, or whose URL is a broken IPv6
  address, is recorded as unknown instead of stopping the MCP inventory.
- A Grok session with a missing, unreadable, or non-object `summary.json` is
  counted as sandbox unknown. It is not reported as sandbox off. A readable
  `sandbox_profile` of `off` is unchanged.
- The briefing skips one unreadable evidence file and keeps going. A count
  that is not a number is shown as zero instead of stopping the report.
- With `-Redact`, finding titles and first/last-seen dates are masked, and a
  redacted scan no longer copies raw rules, titles, or MCP names out of an
  older unredacted scan. Secrets shorter than 24 characters are fully masked.
  Lines are masked before they are shortened, so a cut token cannot leak as a
  fragment. Secret masking covers dashed vendor keys (`sk-ant-`, `sk-proj-`,
  `xai-`, `AIza`), `Authorization` and `Bearer` headers, `password=` values,
  and credentials in URLs. Path masking covers UNC paths (`\\server\share`,
  `\\wsl$`) and quoted paths, and a short username no longer rewrites a longer
  word. Telemetry endpoint, protocol, and service name are masked with the
  rest of the evidence. The briefing only uses a severity of critical, high,
  medium, or low in a pill's class.
- The scrub gate treats a Windows hostname as uppercase `DESKTOP-` plus the
  7-character suffix, so a file named `desktop-status.json` is not flagged.
  The documented AWS example keys are allowed only as those exact values. A
  realistic `DESKTOP-` hostname is still rejected.
- `secrets-scan` does not walk a repository for compressed transcripts when
  Windows spells that folder as both a short 8.3 name and a long name.

## [0.2.0] - 2026-10-15

### Added

- Release automation. Pushing a `v*` tag builds `aiscan-<version>.zip`
  (runtime files only), its `.sha256` file, and `get-aiscan.ps1`, and
  attaches them to the GitHub release (#10).
- `get-aiscan.ps1`, a one-line way to run aiscan without cloning. It
  downloads the release zip to `%LOCALAPPDATA%\aiscan\<version>`, checks the
  SHA256, extracts it, and runs `aiscan.ps1` with your arguments. No admin
  rights, and no machine-wide execution policy change. `-Version` pins a
  release and `-InstallOnly` stops after install (#10).
- `aiscan all` prints the aiscan version at the start (`dev` in a checkout)
  (#10).
- Report v2: a summary-first, tabbed HTML briefing with tabs for Findings,
  Access map, Changes, Agents / collectors, Approvals, Usage and Coverage
  gaps (#7, combining #1, #3, #4, #5, #6 and #8).
- Access map: what each agent can do (shell, files, network, secrets, git,
  remote, approval), read only from the evidence (#7).
- Scan-to-scan changes: `core/scan_diff.py` writes `evidence\changes.json`
  against the previous scan before a briefing is built. New `-Previous` and
  `-HistoryRoot` options (#7).
- `grok-bot` collector: Grok Bot desktop app presence, sizes and newest
  activity. Contents are not read (#7).
- `cloud-agents` command (opt-in, not part of `all`): read-only inventory of
  Cursor cloud agents through `GET https://api.cursor.com` with a
  `CURSOR_API_KEY` you supply. `-IncludeRunResult` is off by default (#7).
- `telemetry` command (opt-in, not part of `all`): approval and usage counts
  from local OTLP and Splunk export files, via `-OtelFile` and
  `-SplunkExport` (#7).
- `scripts/build-draft-report.ps1`, to rebuild the HTML from evidence you
  already have, and a synthetic draft at `samples/report-v2-draft.html` (#7).
- `cowork` collector: Claude desktop app Cowork sessions (transcripts,
  outputs, Office preview cache, cloud bridging), structure and counts only.
  Later versions add a webview local-state check (1.1.0) and a Claude
  Design usage finding (1.2.0). Runs in `all`.
- `claude` collector: MCP servers from the Claude desktop app config, and
  findings for `history.jsonl`, `file-history/` and `bash-audit.log`
  retention (presence and size only).

### Changed

- `pii-scan` 1.3.0 is a pure stdlib rewrite. Presidio and spaCy are gone,
  `requirements.txt` is removed, and detectors use real validation (Luhn for
  cards, SSN issuance rules, IBAN mod-97, public IPs). `pii-scan` now runs in
  `all`.
- Redaction is opt-in everywhere. `AISCAN_REDACT=1` (or `-Redact`) masks
  output for sharing and replaces `AISCAN_NO_REDACT`.
- `pii-scan` drops noisy default entities (DATE_TIME, URL, PERSON,
  LOCATION) and caps stored samples per file.
- The briefing cover shows last-used dates per tool. Collector versions
  moved to the Collection scope table.
- The briefing opens offline with no font download.

### Fixed

- Cowork evidence loaded but never rendered in the briefing.
- `pii-scan` `findings.csv` masked samples even in unredacted local mode.

## [0.1.0] - 2026-07-11

### Added

- First public release. `aiscan.ps1` runs one collector or `all` and
  writes evidence envelopes defined in `SCHEMA.md`.
- Collectors: `claude`, `cursor`, `codex`, `copilot`, `grok` (Grok Build),
  `chat-history`, `git-posture`, `secrets-scan` (gitleaks or trufflehog) and
  `pii-scan` (Presidio-based at this version).
- HTML briefing (`-Briefing`) and a sample report built from synthetic data.
- `tools/mcp-visibility`, a standalone MCP server inventory.
- Per-component tests and a CI matrix on `windows-latest`.

[Unreleased]: https://github.com/robrounsavall/ai-agent-audit/compare/v0.3.1...HEAD
[0.3.1]: https://github.com/robrounsavall/ai-agent-audit/compare/v0.3.0...v0.3.1
[0.3.0]: https://github.com/robrounsavall/ai-agent-audit/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/robrounsavall/ai-agent-audit/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/robrounsavall/ai-agent-audit/releases/tag/v0.1.0
