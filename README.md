# ai-agent-audit (aiscan)

aiscan is an offline scanner for Windows, macOS, and Linux that shows
what AI coding agents can reach and do on a machine. One command
inventories what Claude Code, Claude Cowork, Cursor, Codex, GitHub
Copilot, Grok Build, Grok Bot and Antigravity CLI (`agy`) are
allowed to do, what chat history they keep locally, and where
secrets may have ended up. It also shows Claude Desktop device-check
visibility: the installed Desktop versions, whether the current install
carries device-check scanner code (`umber-finch` / `device_check_token`),
and any leftover log or hardware key traces.
The output is an evidence folder and a one-file HTML briefing. Raw chat
transcripts stay in the local `raw/` directory. By default the evidence and
the briefing are unredacted: they can include real paths, usernames,
hostnames, and secret samples. On Windows, pass `-Redact` to mask those in
the evidence and the briefing. `-Redact` does not clean `raw/`. `aiscan.sh`
on macOS and Linux has no `--redact` option.

Current release: **[v0.3.1](https://github.com/robrounsavall/ai-agent-audit/releases/tag/v0.3.1)**
(2026-11-12). That release is Windows only. macOS and Linux support and
the Claude Desktop device-check section are on `main` and are not in a
tagged release yet. What changed in each release is in
[CHANGELOG.md](CHANGELOG.md).

[![Sample briefing, synthetic data](docs/briefing-screenshot.png)](https://robrounsavall.github.io/ai-agent-audit/sample-report.html)

The screenshot and the
[sample report](https://robrounsavall.github.io/ai-agent-audit/sample-report.html)
are built from synthetic data, not a real machine. The briefing opens with a
summary, then tabs for findings, the access map, what changed since the last
scan, agent and collector detail, telemetry approvals, usage, and coverage
gaps. See [docs/report-v2.md](docs/report-v2.md).

## Quick start

### macOS and Linux

Clone `main` from GitHub, then use Bash and Python 3.11 or newer.
No pip install is needed. The latest release, v0.3.1, does not include
`aiscan.sh`, and there is no release installer for macOS or Linux yet.

```bash
git clone https://github.com/robrounsavall/ai-agent-audit.git
cd ai-agent-audit
./aiscan.sh all --briefing
./aiscan.sh cursor --out-dir "$HOME/audit runs"
bash scripts/test-component.sh core
```

The script runs the 13 local collectors, including Antigravity CLI, or one named collector. Use
`./aiscan.sh --help` for names. Only an explicit
`cloud-agents` command queries the network. To import a local export, use
`./aiscan.sh telemetry --otel-file FILE` or `--splunk-export FILE`.
Hub commands remain separate. Each run creates a
dated folder under `~/aiscan/scans`. Set `AISCAN_SCANS_ROOT` to change
that parent or use `--out-dir` for one run. With `--briefing`, the HTML
file is `briefing/briefing.html` inside the dated folder, and the script
prints an `open` command for it on macOS, or an `xdg-open` command on
Linux. Add `--lang es` for a Spanish briefing. `aiscan.sh` has no
`--redact` option. Keep the whole folder private. It can contain credentials
and raw conversations.

On macOS, Claude Desktop and Cowork use `~/Library/Application Support/Claude`.
Under the same Application Support folder, aiscan checks
`Cursor/User/globalStorage`, `Code/User` for VS Code and Copilot,
`JetBrains` and `Grok Bot`. On Linux these apps use `$XDG_CONFIG_HOME`
or `~/.config`. Claude Code, Cursor, Codex and Grok also use `~/.claude`,
`~/.cursor`, `~/.codex` and `~/.grok`. The full Claude scan checks
`/Library/Application Support/ClaudeCode/managed-settings.json` on macOS
and `/etc/claude-code/managed-settings.json` on Linux. Repository checks
include existing folders such as `~/repos` and `~/Documents/GitHub`.

To run a collector directly, choose a fresh evidence folder.

```bash
out=$(python3 core/scan_paths.py --alloc)
PYTHONPATH=core python3 components/claude/claude.py --evidence-root "$out" --raw-root "$out/raw"
```

### Windows

You need Windows 10/11, PowerShell 5.1+ and Python 3.11+ on PATH. See
[Prerequisites](#prerequisites).

**Option 1: run the latest release without cloning.** In PowerShell:

```powershell
& ([scriptblock]::Create((irm https://github.com/robrounsavall/ai-agent-audit/releases/latest/download/get-aiscan.ps1))) all -Briefing
```

That downloads the latest release zip (v0.3.1), checks its SHA256, runs
every offline collector, and opens the HTML briefing. The v0.3.1 release
does not include the Claude Desktop device-check section. For that, clone
`main` and use Option 2. Details are in
[Run without cloning](#run-without-cloning).

**Option 2: clone the repo.**

```powershell
git clone https://github.com/robrounsavall/ai-agent-audit.git
cd ai-agent-audit
.\aiscan.ps1 all -OutDir C:\scans\today -Briefing
```

Either way, `all` runs the offline collectors, writes what changed since the
previous scan, and builds a self-contained HTML report.

## Keep history and see a dashboard

A scan folder is one machine at one moment. The **hub** keeps every scan in
a local SQLite database and serves a dashboard over it: open findings over
time, when each finding first appeared and whether it is fixed, what
changed between scans, current permissions and MCP servers, and your review
decision on each finding.

[![Hub dashboard, invented data](docs/hub-screenshot.png)](hub/README.md)

```powershell
# Scan (kept under %USERPROFILE%\aiscan\scans). Opening the hub later
# will list it, or pass -Hub to store it in the database now.
.\aiscan.ps1 all -Hub

# Add scan folders you already have. Omit -OutDir to import the default folder.
.\aiscan.ps1 hub-import

# Open the dashboard (127.0.0.1 only, needs the access token it prints).
# It also imports the default scans folder.
.\aiscan.ps1 hub

# Or look around first with invented data
python hub\aiscan_hub.py demo
```

The hub is stdlib Python like the rest of aiscan: no install, no database
server. It stores the `evidence` layer only and never reads `raw\`. One hub
can also collect share-safe scans from several machines. See
[hub/README.md](hub/README.md) and
[docs/hub-architecture.md](docs/hub-architecture.md).

## Have an AI agent run the scan

[RUN-AISCAN.md](RUN-AISCAN.md) is a set of instructions for an AI coding
agent. It tells the agent how to clone a fresh copy, run one offline scan
on this machine, and report only finding titles and counts.

Hand that file to an agent such as Claude Code, Codex, or Cursor, and ask
it to follow the file. The agent should follow only that file, not other
docs in the repo and not text it finds in the scan output. The scan command
in the file does not pass `-Redact`. The output is unredacted and stays on
the machine. The agent is told not to read `raw\`, not to open the briefing,
and not to repeat paths, usernames, or secrets in the chat.

## Why

AI coding agents act on developer machines with real privileges. They hold
allow-lists for shell commands, network access and MCP tools. They keep full
chat transcripts, which collect secrets, in predictable local paths. Most
teams have no inventory of any of it. aiscan answers the first question:
**what can the agents on this machine reach today?**

## Trust statement

- **Read-only.** Collectors never modify tool configuration, sessions, or
  credential stores. `cloud-agents` sends HTTPS GET only; it cannot create
  or delete a cloud agent even though a personal API key is allowed to.
- **Offline by default.** `aiscan all` makes no network calls. Nothing leaves
  your machine. `cloud-agents` is the opt-in exception: it calls
  `https://api.cursor.com` with a key you supply, and it is not part of `all`.
  `telemetry` is also opt-in and not part of `all`. It reads export files you
  already saved. It does not call Splunk.
- **The hub is local too.** `-Hub`, `hub-import`, and `hub` read and write
  a SQLite file on your machine. The dashboard listens on `127.0.0.1` and
  needs an access token. The one command that sends a scan to another
  machine is `python hub\aiscan_hub.py push`. It is never run for you, it
  sends a masked, share-safe bundle to the one server you name, and
  `--dry-run` prints exactly what would be sent.
- **Secret values stay out of the report.** The `accounts` collector reads
  plain identifiers (email, username, organization, plan) and auth method.
  Token, API key, password, and cookie values are never written. Credential
  stores are not decrypted. Claude `.credentials.json` is presence only.
  Cursor's state database is copied, then only the cached email and
  membership keys are read.
- **Transcripts stay local.** Raw chat content only ever lands in the local
  `raw/` directory. The `evidence/` layer carries counts, sizes, hashes, and
  samples. Those samples and rule strings are masked only when you pass
  `-Redact` (or set `AISCAN_REDACT=1`). The field names and the contract are
  in [SCHEMA.md](SCHEMA.md). `-Redact` does not clean `raw/`.
- Pure stdlib Python: every collector runs on stock Python 3.11+ with no
  pip install. Small enough to audit before you run it.

## What it collects

| Collector | What it reads | What it reports |
|---|---|---|
| `claude` | `~/.claude` settings + project settings + desktop app MCP config, Desktop packages, main*.log markers and hardware key metadata | [Desktop versions, active device-check code and leftover remnants](components/claude/README.md#claude-desktop-device-checks), allow/deny/ask rules, MCP servers, bypass modes, prompt-history/file-snapshot retention |
| `cowork` | `%APPDATA%\Claude` (Claude desktop app) | Cowork session workspaces: transcripts, outputs, Office preview cache (if present), cloud bridging, claude.ai webview local-state presence |
| `cursor` | Cursor `state.vscdb`, `mcp.json` files, agent-transcript metadata | permission allow-lists, MCP configuration |
| `codex` | `~/.codex` sessions + `config.toml` | approval events, trusted projects, sandbox/telemetry posture |
| `vscode` | VS Code user + workspace settings, `.vscode/mcp.json`, extensions, chat-session metadata; JetBrains Copilot config | Copilot enable state/SKU, agent-mode auto-approve, MCP servers, workspace trust, AI extensions, chat-session counts (no prompt text). Replaces `copilot` |
| `grok` | `~/.grok/config.toml` + session metadata | permission mode (always-approve/yolo), MCP servers |
| `grok-bot` | `%APPDATA%\Grok Bot` presence, sizes, and mtimes | desktop app data, secrets-store and lockfile presence, newest activity. Local execution is reported unknown, not absent |
| `antigravity` | `~/.gemini/antigravity-cli` (`settings.json`, `conversation_summaries.db`, `brain/`, `history.jsonl`, logs) + shared `~/.gemini/config` (`mcp_config.json`, `config.json`, plugins and hooks) + workspace `.agents/` plugins | `toolPermission` (always-proceed), agent mode, non-workspace access, sandbox, allow/ask/deny rules with wildcard allows, MCP servers, hooks, plugin sidecars, conversation counts and times (no text). Credential files are only checked for existence |
| `accounts` | Plain identity fields in local config for Claude Code, Codex, Cursor, Copilot, Grok CLI, Grok Bot, Antigravity CLI (presence and plan type only), git, `gh`, and MCP auth method | signed-in yes/no/unknown, email or username, org, plan, auth method, home-relative source, last sign-in when a timestamp is stored. No token or API key values |
| `chat-history` | all transcript sources | volume, retention, secret-hit indicators (content stays in local `raw/`) |
| `git-posture` | repos under `-RepoRoots`, or by default whichever of `~/repos`, `~/code`, `~/src`, `~/projects`, `~/source`, `~/dev`, `~/git`, `~/work`, `~/workspace`, `~/cursor-projects`, `~/Documents/GitHub`, `~/Documents/repos` exist | `.env` in history, hooks, ignore posture, large blobs |
| `secrets-scan` | chat corpus + repo roots | Betterleaks, gitleaks, or trufflehog findings. Secret samples in evidence are shortened. Full file paths stay in `raw/`. Other paths in evidence are masked only with `-Redact`. Needs one of them installed, see [Prerequisites](#prerequisites) |
| `pii-scan` | chat corpus | regulated-data indicators: cards (Luhn), SSNs, IBANs, emails, phones, public IPs |
| `cloud-agents` (not in `all`) | Cursor Cloud Agents API (`GET https://api.cursor.com` only) | agent status, repos, branches, PR URLs, latest run, token totals. No dollar cost, no conversation text by default |
| `telemetry` (not in `all`) | Local OTLP and Splunk export files | Approval counts and usage. Cursor `cost_cents` is labeled as from the Cursor dashboard usage export. Dollars are never estimated from tokens |
| `tools/mcp-visibility` (separate tool, not in `aiscan.ps1`) | MCP configs for Claude, Cursor, Codex, Grok Build, Antigravity CLI, shared `.mcp.json` and repo-scoped files | server inventory, definition drift, auth posture (tokens always masked) |
| `tools/github-access` (separate tool, not in `aiscan.ps1`) | GitHub API, with a token you already have | GitHub Apps installed on organizations you own, and SAML-authorized credentials. A token cannot list personal-account installs, OAuth grants, or tokens you created |

## Prerequisites

Required:

- macOS or Linux with Bash, or Windows 10/11 with PowerShell 5.1+
- Python 3.11+ on PATH (collectors import `tomllib`, which is not in 3.10)

`aiscan.ps1` checks `python` before it scans and stops if that Python is
older than 3.11.

Every collector runs on that alone: pure stdlib, no pip install.

**`secrets-scan` needs a secret scanner.** It shells out to the first one it
finds: [Betterleaks](https://github.com/betterleaks/betterleaks)
(`BETTERLEAKS_PATH` or PATH), then [gitleaks](https://github.com/gitleaks/gitleaks)
(`GITLEAKS_PATH` or PATH), then
[trufflehog](https://github.com/trufflesecurity/trufflehog) (`TRUFFLEHOG_PATH`
or PATH). aiscan never turns on Betterleaks credential validation: it forces
validation and analysis off on the command line and removes `BETTERLEAKS_VALIDATE` /
`BETTERLEAKS_ANALYZE` from the scanner's environment, so found secrets are
never sent anywhere. If none is installed, the scan still runs: every other
collector works as usual, secret scanning is skipped, and the report gets a
medium finding, "No secrets scanner found." `scripts\get-betterleaks.ps1`
downloads a pinned, checksum-verified Betterleaks to
`%LOCALAPPDATA%\aiscan\tools` (opt-in, no admin). Or install gitleaks and make
sure it is on PATH:

```powershell
winget install Gitleaks.Gitleaks
# or: scoop install gitleaks / choco install gitleaks
# or download the release binary from https://github.com/gitleaks/gitleaks/releases
# and either add its folder to PATH or set GITLEAKS_PATH to the .exe
```

Open a new PowerShell window after installing so PATH is refreshed.

On macOS or Linux, put an optional scanner on PATH as `betterleaks`, `gitleaks` or `trufflehog`.

## Run without cloning

The release installer is for Windows. On macOS or Linux, clone `main` and
use [`aiscan.sh`](#macos-and-linux).

Each [GitHub release](https://github.com/robrounsavall/ai-agent-audit/releases)
carries a versioned zip (`aiscan-<version>.zip`), its SHA256 file, and a small
installer, `get-aiscan.ps1`. The installer downloads the zip to
`%LOCALAPPDATA%\aiscan\<version>`, checks the SHA256, extracts it, and runs
`aiscan.ps1` with whatever arguments you give it. No admin rights, and no
machine-wide execution policy change: only the child PowerShell that runs
aiscan gets `-ExecutionPolicy Bypass`. Python 3.11+ (and gitleaks, for
`secrets-scan`) are still needed, as above. Output goes wherever you point
`-OutDir`, or under `%USERPROFILE%\aiscan\scans` if you don't (set
`AISCAN_SCANS_ROOT` to choose a different default root).

```powershell
# Latest release, with arguments
& ([scriptblock]::Create((irm https://github.com/robrounsavall/ai-agent-audit/releases/latest/download/get-aiscan.ps1))) all -Briefing

# Latest release, no arguments (same as .\aiscan.ps1)
irm https://github.com/robrounsavall/ai-agent-audit/releases/latest/download/get-aiscan.ps1 | iex
```

`-Version 0.2.0` pins a release, and `-InstallOnly` downloads, verifies and
prints the install path without running anything. A version that is already
installed and verified is reused, not downloaded again. Delete
`%LOCALAPPDATA%\aiscan` to remove it.

Prefer to read before you run? Download the script, look at it, then run it:

```powershell
irm https://github.com/robrounsavall/ai-agent-audit/releases/latest/download/get-aiscan.ps1 -OutFile get-aiscan.ps1
notepad get-aiscan.ps1
powershell -ExecutionPolicy Bypass -File .\get-aiscan.ps1 -InstallOnly
```

To check a zip by hand, compare `Get-FileHash .\aiscan-<version>.zip` with the
hash in `aiscan-<version>.zip.sha256` from the same release.

## Usage

The examples below use Windows PowerShell and `aiscan.ps1`. On macOS or
Linux, use the `aiscan.sh` commands in [Quick start](#macos-and-linux).

```powershell
# Everything (same as `all`). Kept under %USERPROFILE%\aiscan\scans.
.\aiscan.ps1

# One collector
.\aiscan.ps1 claude

# Persistent output + HTML briefing.
# Writes evidence\changes.json against the previous full sibling scan.
# A one-collector folder is not the baseline. Pass -Previous to force one.
.\aiscan.ps1 all -OutDir C:\scans\2026-10-07 -Briefing

# Safe summary of a scan you already have. Prints collector, detection,
# and finding severity / title / category / evidence count only.
# Titles are masked. No -OutDir uses the newest full scan under
# %USERPROFILE%\aiscan\scans (or AISCAN_SCANS_ROOT). A newer
# one-collector folder is skipped.
# The JSON includes run_origin (who launched the scan, when, and why).
.\aiscan.ps1 summary -OutDir C:\scans\2026-10-07

# Say who started the scan and why. The line is run-origin.txt in the folder,
# near the top of the briefing, and in the summary. Secrets and paths in
# those two fields are masked even without -Redact. -Redact stays off unless
# you pass it. Leave both off and the line says unknown.
.\aiscan.ps1 all -OutDir C:\scans\today -Briefing -LaunchedBy "Claude Code" -Reason "comparison baseline"

# The default briefing already shows each matched value, the text around it,
# the file, line and column, and links that open the file at that line.
# briefing.html holds live credentials: keep it on this machine and delete
# it when you are done. The page has a Hide values button for a screen share.
# -ShowSecrets writes the same content to briefing\briefing-unmasked.html.
# -Redact builds a shareable copy with values masked and paths hashed.
.\aiscan.ps1 all -OutDir C:\scans\today -Briefing

# Same, with an explicit previous scan folder
.\aiscan.ps1 all -OutDir C:\scans\2026-10-07 -Previous C:\scans\2026-10-01 -Briefing

# Write output to the current folder, with names on the briefing
.\aiscan.ps1 all -Here -Briefing -Customer "Acme Corp" -Operator "Jane Doe"

# Spanish briefing (see "Spanish reports" below)
.\aiscan.ps1 all -Here -Briefing -Lang es

# Only scan these repo roots (git-posture, secrets-scan, project MCP configs)
.\aiscan.ps1 git-posture -RepoRoots C:\Users\me\source -Keep

# Mask usernames, paths, secrets, and account emails for output you intend to share
.\aiscan.ps1 all -Redact

# Paths relative to the scan folder; no "Evidence kept at" line.
# One collector prints the summary line only (no hostname, titles, or samples).
.\aiscan.ps1 all -OutDir C:\scans\today -AgentMode

# What would be scanned, reading nothing
.\aiscan.ps1 discover

# Opt-in Cursor cloud agents (network, not part of `all`)
$env:CURSOR_API_KEY = "crsr_..."   # user API key from Cursor Dashboard -> API Keys
.\aiscan.ps1 cloud-agents -OutDir C:\scans\today
```

`cloud-agents` uses a user API key you create on the Cursor Dashboard API Keys
page. It does not read the Cursor IDE session token and it does not call
`cursor.com/api/dashboard`. The key is sent as `Authorization: Bearer` to
`https://api.cursor.com` and is never printed or written to evidence. Personal
keys cannot be limited to read-only; this command still refuses every method
except GET, refuses every host except `api.cursor.com`, and does not call
`GET /v1/repositories` or the enterprise Admin API (so there is no dollar
cost). Without `CURSOR_API_KEY` it exits 0 and prints how to set the variable.

`-IncludeRunResult` stores the latest run's result text. Leave it off unless
you need that text: it can contain source code or secrets. `-Redact` applies
to it the same way it applies to other collectors.

Opt-in telemetry import (local files, not part of `all`):

```powershell
.\aiscan.ps1 telemetry -OutDir C:\scans\today -OtelFile C:\exports\otel.json -SplunkExport C:\exports\cursor-usage.csv
```

Rebuild the report v2 HTML from a scan you already have, without re-running
the offline collectors. From the repo root in Windows PowerShell 5.1:

```powershell
.\scripts\build-draft-report.ps1 -EvidenceRoot C:\scans\2026-10-07
```

That writes `C:\scans\2026-10-07\briefing\report-v2.html`. The scan folder
must contain `evidence\` with the collector JSON files (`version` major 1).
`changes.json`, `raw\`, `manifest.json`, and `run-origin.txt` are optional.
`-Previous`, `-Out`, `-Customer`, `-Operator`, `-OtelFile`,
`-SplunkExport`, and `-Lang` are optional. A missing folder prints
`Scan folder not found: C:\scans\2026-10-07` and exits 1. A path that exists
but is not a scan folder prints
`Not a scan folder: C:\scans\2026-10-07 (expected an evidence directory)`
and exits 1.

```powershell
.\scripts\build-draft-report.ps1 -EvidenceRoot C:\scans\2026-10-07 -Previous C:\scans\2026-10-01 -Out C:\scans\2026-10-07\briefing\report-v2.html -OtelFile C:\exports\otel.json -SplunkExport C:\exports\cursor-usage.csv
```

### Spanish reports (`--lang es`)

The HTML briefing can be written in Spanish. Pass `-Lang es` to `aiscan.ps1`
or `scripts\build-draft-report.ps1`, or `--lang es` to
`report\build-briefing.py`. The default is `en`, and English output does not
change. Any other value is rejected.

```powershell
.\aiscan.ps1 all -Here -Briefing -Lang es
python report\build-briefing.py --evidence-root C:\scans\today --out briefing-es.html --lang es
```

Headings, labels, severity names, summaries, finding text, fix steps, and the
buttons on the page are translated, and the page is marked `lang="es"`. File
paths, commands, config keys, tool names, and evidence values are left as
recorded. Text without a Spanish entry stays in English. The text lives in
`report\locales\en.json` and `report\locales\es.json`. Evidence files and
the scan itself are not affected.

On macOS or Linux, pass `--lang es` to `aiscan.sh`:

```bash
./aiscan.sh all --briefing --lang es
python3 report/build-briefing.py --evidence-root ~/aiscan/scans/<folder> --out briefing-es.html --lang es
```

If a tool keeps its data somewhere non-standard, copy
[paths.example.json](paths.example.json) to `paths.json` (gitignored) and edit
it, or set `CLAUDE_CONFIG_DIR`, `CODEX_HOME` or `GROK_HOME`. Antigravity CLI has
no environment variable: use `antigravity_home` in `paths.json` or pass
`--antigravity-home` to a collector.

More on scan history and telemetry: [docs/scan-history.md](docs/scan-history.md),
[docs/telemetry-import.md](docs/telemetry-import.md).

## Output and exit codes

The script prints a summary table, then a closing line. `-AgentMode` prints
paths relative to the scan folder and omits `Evidence kept at`. The table
and error lines stay. A single collector without `-Json` normally prints a
detailed view that includes the hostname and finding titles. With
`-AgentMode` that view is skipped and only the summary line is printed.
With `-Redact` and without `-AgentMode`, the hostname in that view is
shown as `<host>`. Text a collector writes to its own error stream is
unchanged, and can still contain a path.

When `-Briefing` writes the HTML and the default browser opens, the script
prints `Opened briefing in default browser`.

| Exit | Meaning |
|---|---|
| 0 | The scan finished. "Platform not detected" is a normal result. |
| 1 | Usage error. `-Here` and `-OutDir` cannot be used together. |
| 2 | A collector failed, wrote no evidence file, or wrote a file that is not a readable evidence envelope. |
| 3 | Every collector was fine and only the briefing failed to generate. Whether the browser opened is separate; a failed open still exits 0 when the HTML was written. |

Comparing this scan with the previous one is a warning when it fails. That
warning does not change the exit code.

MCP server inventory (Claude, Cursor, Codex, Grok Build, Antigravity CLI and repo-scoped
configs). This is a separate tool and prints real local paths by default:

```powershell
python tools\mcp-visibility\mcp_visibility.py --format summary
```

GitHub Apps installed on organizations you own, plus SAML-authorized
credentials, using a token you already have. This is not part of `aiscan`
(that scan stays offline). A token cannot list personal-account app installs
or the OAuth apps you authorized; the tool prints those settings links instead.

```powershell
python tools\github-access\github_access.py
```

## Evidence model

Every collector writes one JSON envelope to `evidence/<name>.json`:
`findings` (severity-ranked), `rules` (normalized allow/deny/ask inventory),
`summary` (numeric / controlled vocabulary only), `raw_pointers` (local-only
file references, never share-safe). `accounts` also writes an `accounts`
array of identifiers. Without `-Redact`, samples, rules, workspace labels,
and those identifiers can contain real names and paths. With `-Redact`,
workspace labels are hashed (`scope_label_redacted`), path and secret text
in samples and rules is masked, and emails in that array are replaced with
`<email>`. Transcript text stays in the local `raw/` directory either way.
[SCHEMA.md](SCHEMA.md) is the contract; collectors that violate it are bugs.

## Repo layout (components)

One GitHub repository; tools are folders so each can be tested alone:

```
core/                 # shared common.py, paths.py, discover.py
  platform_paths.py   # home and app data locations on Windows, macOS, Linux
components/
  claude/             # collector + tests + fixtures + README
  cowork/             # Claude desktop app Cowork sessions (counts, not contents)
  cursor/
  codex/
  vscode/
  grok/               # Grok Build (~/.grok), not the Grok Bot desktop app
  grok-bot/           # Grok Bot desktop presence (AppData names, contents unread)
  antigravity/        # Antigravity CLI (agy): ~/.gemini/antigravity-cli and ~/.gemini/config
  accounts/           # signed-in identity per tool (no token values)
  chat-history/
  git-posture/
  secrets-scan/
  pii-scan/
  cloud-agents/       # opt-in Cursor Cloud Agents API inventory (not in `all`)
  telemetry-import/   # opt-in approvals and usage from local exports (not in `all`)
core/scan_diff.py     # what changed since the previous scan (changes.json)
report/               # HTML briefing builder (summary, then tabs) + access map
hub/                  # scan database, dashboard, and share-safe push (see hub/README.md)
samples/              # synthetic demo evidence and the report v2 draft
tools/mcp-visibility/ # cross-tool MCP inventory utility
tools/github-access/  # opt-in GitHub App and SAML credential inventory
scripts/
  test-component.ps1  # run one component's tests, or all (Windows)
  test-component.sh   # run one component's tests, or all (macOS, Linux)
  build-draft-report.ps1  # rebuild the HTML from existing evidence
  get-aiscan.ps1      # release installer (published with each release)
  build-release-zip.sh    # used by the release workflow
aiscan.ps1            # Windows orchestrator (one tool or all)
aiscan.sh             # macOS and Linux orchestrator (one tool or all)
SCHEMA.md             # evidence contract (all collectors)
```

## Development / testing one tool

```powershell
# One component
.\scripts\test-component.ps1 -Name claude
.\scripts\test-component.ps1 -Name codex
.\scripts\test-component.ps1 -Name cloud-agents
.\scripts\test-component.ps1 -Name telemetry-import
.\scripts\test-component.ps1 -Name hub

# Everything (all components + hub + integration + mcp-visibility + github-access)
.\scripts\test-component.ps1 -Name all

# Live scan one tool on this machine
.\aiscan.ps1 claude
```

On macOS or Linux, use the Bash test runner:

```bash
bash scripts/test-component.sh claude
bash scripts/test-component.sh all
./aiscan.sh claude
```

CI runs a matrix job per component on `windows-latest` so a regression in
one collector fails only that cell. A separate `posix` job runs
`bash scripts/test-component.sh all` on `macos-latest` and
`ubuntu-latest`. Other Windows jobs cover Python 3.14 zstd tests, the
`mcp-visibility` and `github-access` tools, and a sensitive-string scrub
gate. Pushing a `v*` tag (or running the
release workflow by hand) builds `aiscan-<version>.zip`, its `.sha256`, and
`get-aiscan.ps1`, and attaches them to the GitHub release.

Synthetic demo evidence (no real machine data) lives in
`samples/synthetic-demo/`; regenerate with `python samples\make-synthetic-demo.py`.
`.\scripts\build-draft-report.ps1` with no arguments rebuilds
[samples/report-v2-draft.html](samples/report-v2-draft.html) from it.

## License

MIT. See [LICENSE](LICENSE) and [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
Not affiliated with Anthropic, OpenAI, Cursor, xAI, Microsoft, or GitHub.
