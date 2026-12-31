#Requires -Version 5.1
<#
.SYNOPSIS
    Local AI coding agent posture scan (one collector or all stdlib collectors).

.DESCRIPTION
    Runs the collectors and prints results to the console. By default each scan
    is kept under %USERPROFILE%\aiscan\scans\<yyyy-MM-dd_HHmm[ss]>, with
    latest.txt pointing at the newest run. Set AISCAN_SCANS_ROOT to choose a
    different root, or pass -OutDir or -Here. Read-only against tool data. The
    collectors in 'all' are offline
    and make no network calls. 'cloud-agents' and 'telemetry' are opt-in and are
    not part of 'all'. cloud-agents sends HTTPS GET requests only to the Cursor
    Cloud Agents API. telemetry reads local export files. A briefing run also
    writes evidence\changes.json from the previous scan before building HTML.

    Every collector runs on stock Python 3.11+ with no install. secrets-scan needs
    a scanner: betterleaks.exe (BETTERLEAKS_PATH or PATH), gitleaks.exe, or
    trufflehog.exe. aiscan never turns on Betterleaks credential validation.

.PARAMETER Collector
    One of: claude cowork cursor codex vscode chat-history git-posture
    secrets-scan pii-scan grok grok-bot antigravity accounts cloud-agents telemetry
    discover summary hub hub-import all. Defaults to 'all' when omitted.

    'discover' is read-only and writes nothing.
    'summary' reads a finished scan and prints a safe summary (collector,
    detection, and finding severity, title, category, and evidence count).
    It does not run collectors. Omit -OutDir to use the newest scan under
    %USERPROFILE%\aiscan\scans (or AISCAN_SCANS_ROOT) that has at least
    half as many collectors as the largest run there. A newer one-collector
    folder is skipped. If that folder is empty, summary looks in the older
    %LOCALAPPDATA%\aiscan-results location and says so.
    'all' runs the 13 offline collectors and prints a combined summary.
    'hub' runs the local dashboard over the hub database (hub\aiscan_hub.py
    serve). It ingests the default scans folder first, so past default
    scans show up without a separate import. It listens on 127.0.0.1 and
    needs the access token it prints.
    'hub-import' adds scan folders you already have to the hub database.
    Omit -OutDir to import the default scans folder. Pass -OutDir with one
    scan folder or a folder that holds several (including older locations).
    Neither runs collectors, and neither makes an outbound network call.
    'accounts' reports which identity each tool is signed in as. It stores
    emails and plan names, never token or API key values. -Redact stays off
    unless it is passed; with -Redact, emails in that output become <email>.
    'cloud-agents' and 'telemetry' are not included in 'all'. cloud-agents
    reads CURSOR_API_KEY and never prints that key. telemetry reads export
    files you pass with -OtelFile and -SplunkExport.

.PARAMETER Json
    Dump raw collector JSON instead of pretty-printed PowerShell formatting.

.PARAMETER RepoRoots
    Comma-separated repo roots for git-posture, secrets-scan, Cursor project
    .cursor/mcp.json, Grok project .grok/config.toml, and Antigravity
    workspace .agents/ plugin discovery.

.PARAMETER Keep
    Accepted and implied. Default scans are kept under
    %USERPROFILE%\aiscan\scans (or AISCAN_SCANS_ROOT). The folder is not
    deleted. -OutDir and -Here also keep their target.

.PARAMETER Redact
    Mask secrets and hash paths in the output. Off by default: aiscan runs on your
    own machine, where masking only hides what you came to inspect. Use this if
    you intend to share aiscan output.

.PARAMETER LocalLinks
    With -Briefing, write briefing\briefing-local.html with full local file
    paths, Copy path buttons, and folder links, but keep matched values masked.
    The file contains local paths: do not share it. Ignored (with a warning)
    when -Redact is set. The default briefing already includes paths when it
    shows values.

.PARAMETER ShowSecrets
    With -Briefing, write briefing\briefing-unmasked.html with the same
    unmasked content the default briefing.html already has: every matched
    value in full, the text on either side of it, the file, line and column,
    and links that open the file at that line in VS Code or Cursor. The file
    holds live credentials. Keep it on this machine and delete it when you
    are done. Ignored (with a warning) when -Redact or -AgentMode is set.

.PARAMETER OutDir
    Write this scan to a specific folder instead of the default scans root.
    Creates <OutDir>\evidence and <OutDir>\raw and writes collector output
    there. Implies -Keep: the directory is never deleted. Omit to use
    %USERPROFILE%\aiscan\scans\<yyyy-MM-dd_HHmm[ss]>, or set
    AISCAN_SCANS_ROOT to choose a different default root.

.PARAMETER Here
    Write persistent output to the current working directory. Creates
    .\evidence, .\raw, and optionally .\briefing. Mutually exclusive with -OutDir.

.PARAMETER Briefing
    After collectors finish, build an HTML briefing from the evidence root with
    report\build-briefing.py and open it (Start-Process). Written to
    <root>\briefing\briefing.html. Unless -Redact or -AgentMode is set, the
    Findings tab shows matched values, surrounding text, and local paths. The
    file holds live credentials: keep it on this machine and delete it when
    you are done. A banner on the page has a Hide values button for a screen
    share. Pass -Redact for a shareable copy with values masked and paths
    hashed. Implies -Keep (the briefing lives inside the evidence root).
    Failures print a warning and do not stop the scan.

.PARAMETER Customer
    Customer / engagement name shown on the briefing hero and footer. Passed to
    build-briefing.py as --customer.

.PARAMETER Operator
    Operator name shown on the briefing hero and attestation. Passed to
    build-briefing.py as --operator.

.PARAMETER Lang
    Language of the HTML briefing: en (default) or es (Spanish). Passed to
    build-briefing.py as --lang only when it is not en. Technical identifiers,
    file paths, commands, and tool names stay as recorded.

.PARAMETER IncludeRunResult
    cloud-agents only. Store the latest run's result text in evidence. Off by
    default because that text can contain source code or secrets. When set,
    the text follows the same -Redact behavior as other collectors. The API
    key is never written either way.

.PARAMETER OtelFile
    telemetry only. Repeatable path to an OTLP JSON or JSON-lines export of
    Claude Code tool_decision events. Not used by 'all'.

.PARAMETER SplunkExport
    telemetry only. Repeatable path to a Splunk JSON or CSV export (approval
    rows and/or Cursor dashboard usage rows). Not used by 'all'.

.PARAMETER Previous
    Evidence root of the prior scan. When -Briefing is set, aiscan runs
    core\\scan_diff.py against this folder before building the HTML. Omit to
    let scan_diff pick the newest earlier sibling with the same collectors,
    or else the newest that has at least half as many. A one-collector run
    does not write a diff unless -Previous is set. -Previous is used as given.

.PARAMETER HistoryRoot
    Folder of dated scan directories. Passed to scan_diff as --history-root
    when -Previous is omitted. Default is the parent of the scan folder,
    which for a default run is %USERPROFILE%\aiscan\scans (or
    AISCAN_SCANS_ROOT). That is how the briefing finds the previous scan.

.PARAMETER AgentMode
    Print paths relative to the scan folder and omit the closing
    "Evidence kept at" line. The summary table and error lines stay.
    A single collector without -Json prints only that summary line
    (collector, detected, finding count): no hostname, finding titles,
    or samples. For agent runs that must not repeat absolute paths.
    Messages this script prints are scrubbed. Stderr from a collector
    process is not, and can still contain a path. A briefing built in this
    mode keeps matched values masked.

.PARAMETER Hub
    After the scan, add its evidence to the local hub database so it shows
    in the dashboard ('aiscan hub'). Default scans are already kept on disk
    and 'aiscan hub' also ingests the default scans folder, so this flag is
    useful when -OutDir or -Here wrote the scan somewhere else. raw\ is
    never read. A failure here warns and does not change the exit code.
    Nothing is sent to another machine.

.PARAMETER LaunchedBy
    Who or what started this scan, such as a harness name ("Claude Code")
    or a person's name for a manual run. Overrides the AISCAN_LAUNCHED_BY
    environment variable. If neither is set, the run origin says unknown.
    The computer name and the Windows account are not used to fill this in.

.PARAMETER Reason
    Short note on why this scan was started. Overrides AISCAN_REASON.
    If neither is set, the run origin says unknown.

.NOTES
    Exit codes: 0 the scan finished, including "platform not detected".
    1 usage error (-Here and -OutDir together). 2 a collector failed,
    wrote nothing, or wrote evidence that is not a readable envelope.
    3 every collector was fine and only the briefing failed to generate.

.EXAMPLE
    .\aiscan.ps1
    Runs every stdlib collector, unredacted unless -Redact, and prints a combined summary.

.EXAMPLE
    .\aiscan.ps1 claude

.EXAMPLE
    .\aiscan.ps1 all -Redact

.EXAMPLE
    .\aiscan.ps1 git-posture -RepoRoots C:\Users\me\source -Keep

.EXAMPLE
    .\aiscan.ps1 all -OutDir C:\scans\2026-07-06 -Briefing
    Runs every stdlib collector into a persistent directory, then builds and
    opens an HTML briefing from that evidence.

.EXAMPLE
    .\aiscan.ps1 all -OutDir C:\scans\today -Briefing -LocalLinks
    Builds briefing\briefing-local.html with full paths, Copy path buttons and
    folder links. Local use only.

.EXAMPLE
    .\aiscan.ps1 all -OutDir C:\scans\today -Briefing -ShowSecrets
    Builds briefing\briefing-unmasked.html for the person fixing the findings:
    each secret in full with its file, line, and surrounding text. Local use only.

.EXAMPLE
    .\aiscan.ps1 all -Here -Briefing -Customer "Acme Corp" -Operator "Jane Doe"

.EXAMPLE
    .\aiscan.ps1 all -Here -Briefing -Lang es
    Builds the HTML briefing in Spanish. Evidence files are unchanged.

.EXAMPLE
    $env:CURSOR_API_KEY = "crsr_..."
    .\aiscan.ps1 cloud-agents -OutDir C:\scans\today
    Opt-in inventory of Cursor cloud agents. Not part of 'all'.

.EXAMPLE
    .\aiscan.ps1 telemetry -OutDir C:\scans\today -OtelFile C:\exports\otel.json -SplunkExport C:\exports\usage.csv
    Opt-in import of local telemetry exports. Not part of 'all'.

.EXAMPLE
    .\aiscan.ps1 all -OutDir C:\scans\2026-10-07 -Previous C:\scans\2026-10-01 -Briefing
    Offline collectors, then a changes envelope versus the previous scan, then the HTML briefing.

.EXAMPLE
    .\aiscan.ps1 summary -OutDir C:\scans\2026-10-07
    Safe summary of a scan that already finished. No -OutDir selects the newest
    full scan under %USERPROFILE%\aiscan\scans (or AISCAN_SCANS_ROOT). A
    newer one-collector folder is skipped. An older aiscan-results folder
    is used only if the default root has no scans.

.EXAMPLE
    .\aiscan.ps1 all -OutDir C:\scans\today -AgentMode
    Summary table and errors stay. Paths are relative to that folder, and the
    closing "Evidence kept at" line is omitted. One collector prints that
    summary line instead of the detailed view.

.EXAMPLE
    .\aiscan.ps1 all -Hub
    Runs the offline collectors and stores the result in the local hub
    database. Then '.\aiscan.ps1 hub' opens the dashboard.

.EXAMPLE
    .\aiscan.ps1 hub-import
    Adds every scan folder under %USERPROFILE%\aiscan\scans (or
    AISCAN_SCANS_ROOT) to the hub database. Pass -OutDir to import a
    different folder, including an older aiscan-results directory.

.EXAMPLE
    .\aiscan.ps1 all -OutDir C:\scans\today -Briefing -LaunchedBy "Claude Code" -Reason "comparison baseline"
    Records one run-origin line: who launched the scan, the start time, and why.
    Secrets and paths in those two fields are masked even when -Redact is off.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $false, Position = 0)]
    [ValidateSet("claude", "cowork", "cursor", "codex", "vscode", "chat-history",
        "git-posture", "secrets-scan", "pii-scan", "grok", "grok-bot", "antigravity", "accounts",
        "cloud-agents", "telemetry", "discover", "all", "summary", "hub", "hub-import")]
    [string]$Collector = "all",

    [switch]$Json,

    [string]$RepoRoots,

    [switch]$Keep,

    [switch]$Redact,

    [switch]$LocalLinks,

    [switch]$ShowSecrets,

    [string]$OutDir,

    [switch]$Here,

    [switch]$Briefing,

    [string]$Customer,

    [string]$Operator,

    [ValidateSet("en", "es")]
    [string]$Lang = "en",

    [switch]$IncludeRunResult,

    [string[]]$OtelFile,

    [string[]]$SplunkExport,

    [string]$Previous,

    [string]$HistoryRoot,

    [switch]$AgentMode,

    [switch]$Hub,

    [string]$LaunchedBy,

    [string]$Reason
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Continue"

if ($Here -and $OutDir) {
    Write-Host "-Here and -OutDir are mutually exclusive. Use one output target." -ForegroundColor Red
    exit 1
}

# Captured here, in the script body. Inside a function, $PSBoundParameters
# is that function's parameters, not these. A parameter that was not passed
# must not fall through from an empty string: only a real -LaunchedBy /
# -Reason wins over the environment variable.
$script:AiscanLaunchedByGiven = $PSBoundParameters.ContainsKey("LaunchedBy")
$script:AiscanReasonGiven = $PSBoundParameters.ContainsKey("Reason")
# Copied into script scope so Write-RunOrigin can read them. A function's
# own variables would hide the script parameters.
$script:AiscanLaunchedByValue = $LaunchedBy
$script:AiscanReasonValue = $Reason
$script:AiscanScanStarted = ""

# aiscan runs on your own machine, so it shows real rules/paths/samples by default.
# The collectors read AISCAN_REDACT centrally (sanitize_text). -Redact turns on
# masking for output you intend to share.
if ($Redact) { $env:AISCAN_REDACT = "1" } else { $env:AISCAN_REDACT = $null }
if ($AgentMode) { $env:AISCAN_AGENT_MODE = "1" } else { $env:AISCAN_AGENT_MODE = $null }
$UseLocalLinks = [bool]$LocalLinks
if ($LocalLinks -and $Redact) {
    Write-Host "-Redact turns off -LocalLinks; building a shareable briefing without local paths." -ForegroundColor Yellow
    $UseLocalLinks = $false
}
$UseShowSecrets = [bool]$ShowSecrets
if ($ShowSecrets -and $Redact) {
    Write-Host "-Redact turns off -ShowSecrets; building a briefing without secret values." -ForegroundColor Yellow
    $UseShowSecrets = $false
}
elseif ($ShowSecrets -and $AgentMode) {
    # Agent mode exists so an agent that launches a scan never reads raw values.
    Write-Host "-AgentMode turns off -ShowSecrets; building a briefing without secret values." -ForegroundColor Yellow
    $UseShowSecrets = $false
}
$env:PYTHONUTF8 = "1"
$env:PYTHONIOENCODING = "utf-8"

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$CoreDir = Join-Path $ScriptDir "core"
$ComponentsDir = Join-Path $ScriptDir "components"
$Python = "python"

# tomllib is stdlib only in Python 3.11+. Stop here so an older python fails
# with a clear message instead of dying inside the first collector that imports it.
# The -c script contains no double quotes: Windows PowerShell 5.1 drops those
# when it rebuilds a native command line.
if (-not (Get-Command -Name $Python -ErrorAction SilentlyContinue)) {
    Write-Host "Python 3.11 or newer is required, and 'python' was not found on PATH." -ForegroundColor Red
    exit 1
}
# A function or alias named python does not set $LASTEXITCODE. Under
# Set-StrictMode an unset $LASTEXITCODE throws, and a stale code from an
# earlier native command would be blamed on this probe. Zero it, keep what
# the probe itself wrote, then clear it so later steps are not affected.
$global:LASTEXITCODE = 0
$versionText = & $Python -c "import sys; sys.stdout.write('%d.%d.%d' % (sys.version_info[0], sys.version_info[1], sys.version_info[2]))" 2>$null
$pythonExit = $global:LASTEXITCODE
if ($null -eq $pythonExit) { $pythonExit = 0 }
$global:LASTEXITCODE = 0
$versionText = "$versionText".Trim()
$parsed = $versionText -match '^(\d+)\.(\d+)\.\d+$'
$tooOld = $false
if ($parsed) {
    $pyMajor = [int]$Matches[1]
    $pyMinor = [int]$Matches[2]
    $tooOld = ($pyMajor -lt 3) -or (($pyMajor -eq 3) -and ($pyMinor -lt 11))
}
if ($pythonExit -ne 0 -or -not $parsed -or $tooOld) {
    if ($tooOld) {
        Write-Host "Python $versionText is too old. aiscan needs Python 3.11 or newer (it uses tomllib)." -ForegroundColor Red
    }
    else {
        Write-Host "Python 3.11 or newer is required, but 'python' did not report a usable version." -ForegroundColor Red
    }
    exit 1
}

# core/ holds shared common.py + paths.py; every collector script imports them.
# Prepend so child Python processes resolve imports without an install step.
$env:PYTHONPATH = if ($env:PYTHONPATH) { "$CoreDir;$env:PYTHONPATH" } else { $CoreDir }

# Map collector name -> components/<name>/<script>.py
$ScriptFor = @{
    "claude"       = "claude\claude.py"
    "cowork"       = "cowork\cowork.py"
    "cursor"       = "cursor\cursor.py"
    "codex"        = "codex\codex.py"
    "vscode"       = "vscode\vscode.py"
    "chat-history" = "chat-history\chat-history.py"
    "git-posture"  = "git-posture\git-posture.py"
    "secrets-scan" = "secrets-scan\secrets-scan.py"
    "pii-scan"     = "pii-scan\pii-scan.py"
    "grok"         = "grok\grok.py"
    "grok-bot"     = "grok-bot\grok-bot.py"
    "antigravity"  = "antigravity\antigravity.py"
    "accounts"     = "accounts\accounts.py"
    "cloud-agents" = "cloud-agents\cloud-agents.py"
    "telemetry"    = "telemetry-import\telemetry-import.py"
}

# Opt-in collectors stay out of $StdlibOrder: cloud-agents (network) and
# telemetry (local export files). A GitHub access inventory, if added later,
# is the same kind of opt-in and must not be appended here.

# Collectors run by 'all', in order. pii-scan runs last so it can pick up the
# chat-history export under raw/ from the same run.
$StdlibOrder = @("claude", "cowork", "cursor", "codex", "vscode", "chat-history",
    "git-posture", "secrets-scan", "grok", "grok-bot", "antigravity", "pii-scan", "accounts")

# Resolve real tool-history paths via the shared discover.py so coverage
# includes override locations. The --json output is SENSITIVE (raw filesystem
# paths). It is used transiently to build child-process args only; it is never
# printed or written.
$script:PathArgs = @()
$script:NativeRoots = @()
function Resolve-Discovery {
    $script:PathArgs = @()
    $script:NativeRoots = @()
    try {
        $discJson = & $Python (Join-Path $CoreDir "discover.py") "--json"
        if ($LASTEXITCODE -eq 0 -and $discJson) {
            $disc = ($discJson | Out-String) | ConvertFrom-Json
            if ($disc.PSObject.Properties.Name -contains "cli_args" -and $disc.cli_args) {
                $script:PathArgs = @($disc.cli_args)
            }
            if ($disc.PSObject.Properties.Name -contains "native_dirs" -and $disc.native_dirs) {
                foreach ($d in @($disc.native_dirs.claude_projects, $disc.native_dirs.codex_sessions, $disc.native_dirs.cursor_projects, $disc.native_dirs.grok_sessions, $disc.native_dirs.antigravity_brain, $disc.native_dirs.antigravity_logs, $disc.native_dirs.antigravity_cli_log, $disc.native_dirs.antigravity_history)) {
                    if ($d) { $script:NativeRoots += @("--native-roots", $d) }
                }
            }
        }
        else {
            Write-Host "Path discovery returned no data; collectors use defaults." -ForegroundColor DarkGray
        }
    }
    catch {
        Write-Host "Path discovery failed; collectors use defaults." -ForegroundColor DarkGray
    }
}

function Get-CollectorExtras {
    param([string]$Name)
    $extra = @()
    switch ($Name) {
        "claude" {
            $extra += $script:PathArgs
            if ($RepoRoots) { $extra += @("--repo-roots", $RepoRoots) }
        }
        "codex" {
            $extra += $script:PathArgs
        }
        "vscode" {
            $extra += $script:PathArgs
            if ($RepoRoots) { $extra += @("--repo-roots", $RepoRoots) }
        }
        "cursor" {
            $extra += $script:PathArgs
            if ($RepoRoots) { $extra += @("--repo-roots", $RepoRoots) }
        }
        "grok" {
            $extra += $script:PathArgs
            if ($RepoRoots) { $extra += @("--repo-roots", $RepoRoots) }
        }
        "antigravity" {
            $extra += $script:PathArgs
            if ($RepoRoots) { $extra += @("--repo-roots", $RepoRoots) }
        }
        "chat-history" {
            $extra += $script:PathArgs
            $extra += "--include-tool-details"
        }
        "git-posture" {
            if ($RepoRoots) { $extra += @("--repo-roots", $RepoRoots) }
        }
        "secrets-scan" {
            if ($RepoRoots) { $extra += @("--repo-roots", $RepoRoots) }
            $extra += $script:NativeRoots
        }
        "pii-scan" {
            # Path overrides only; pii-scan resolves its own default targets
            # (raw\chat-history export + native chat locations) from these.
            $extra += $script:PathArgs
        }
        "accounts" {
            $extra += $script:PathArgs
            if ($RepoRoots) { $extra += @("--repo-roots", $RepoRoots) }
        }
        "cloud-agents" {
            if ($IncludeRunResult) { $extra += "--include-run-result" }
        }
        "telemetry" {
            if ($OtelFile) {
                foreach ($path in @($OtelFile)) {
                    if ($path) { $extra += @("--otel-file", $path) }
                }
            }
            if ($SplunkExport) {
                foreach ($path in @($SplunkExport)) {
                    if ($path) { $extra += @("--splunk-export", $path) }
                }
            }
        }
    }
    return $extra
}

# Drop a previous run's envelope before this collector starts. A reused
# -OutDir must not keep an old file when the new run fails to write one.
function Clear-CollectorEvidence {
    param(
        [string]$Name,
        [string]$EvidenceRoot
    )
    $script:StaleEvidenceRemained = $false
    $evidenceFile = Join-Path $EvidenceRoot "evidence\$Name.json"
    if (-not (Test-Path -LiteralPath $evidenceFile)) { return }
    Remove-Item -LiteralPath $evidenceFile -Force -ErrorAction SilentlyContinue
    if (Test-Path -LiteralPath $evidenceFile) {
        $script:StaleEvidenceRemained = $true
        Write-Host "Could not clear previous evidence for $Name." -ForegroundColor Red
    }
}

# A readable envelope is a JSON object with findings and platform_detected.
# null, an array, or any other JSON is not evidence.
function Read-EvidenceEnvelope {
    param([string]$Path)
    if (-not (Test-Path -LiteralPath $Path)) { return $null }
    try {
        $raw = Read-EvidenceText -Path $Path
        if ($null -eq $raw -or "$raw".Trim() -eq "") { return $null }
        $parsedJson = $raw | ConvertFrom-Json -ErrorAction Stop
    }
    catch {
        return $null
    }
    if ($null -eq $parsedJson) { return $null }
    if ($parsedJson -is [System.Array]) { return $null }
    $names = @($parsedJson.PSObject.Properties.Name)
    if (($names -notcontains "findings") -or ($names -notcontains "platform_detected")) {
        return $null
    }
    return $parsedJson
}

# Runs one collector against $EvidenceRoot. Returns the exit code.
function Invoke-OneCollector {
    param(
        [string]$Name,
        [string]$EvidenceRoot
    )
    Clear-CollectorEvidence -Name $Name -EvidenceRoot $EvidenceRoot
    if ($script:StaleEvidenceRemained) { return 1 }
    $scriptPath = Join-Path $ComponentsDir $ScriptFor[$Name]
    if (-not (Test-Path -LiteralPath $scriptPath)) {
        $shown = Format-AiscanPath -Path $scriptPath -Root $ScriptDir
        Write-Host "Collector script missing: $shown" -ForegroundColor Yellow
        return 1
    }

    $args = @(
        $scriptPath,
        "--evidence-root", $EvidenceRoot,
        "--raw-root", (Join-Path $EvidenceRoot "raw")
    )
    $args += Get-CollectorExtras -Name $Name

    # Suppress the collector's own stdout ("Wrote <path>" line); we print the JSON
    # ourselves. stderr passes through. Out-Null keeps it out of the return value.
    $previousConsoleLang = $env:AISCAN_CONSOLE_LANG
    try {
        $env:AISCAN_CONSOLE_LANG = if ($Lang -eq "es") { "es" } else { "en" }
        & $Python @args | Out-Null
        $collectorExit = $LASTEXITCODE
    }
    finally {
        $env:AISCAN_CONSOLE_LANG = $previousConsoleLang
    }
    return $collectorExit
}

function Write-OutDirId {
    param([string]$Root)
    # Leaf name only, and only after the folder exists. A later shell rebuilds
    # $env:USERPROFILE\aiscan\scans\<id> (or AISCAN_SCANS_ROOT\<id>).
    # The full path is not printed.
    # Split-Path -Leaf of a drive root is the drive itself, which is not an id.
    if (-not $Root) { return }
    if (-not (Test-Path -LiteralPath $Root -PathType Container)) { return }
    $trimmed = $Root.TrimEnd('\', '/')
    if (-not $trimmed) { return }
    $leaf = Split-Path -Leaf $trimmed
    if (-not $leaf) { return }
    if ($leaf -match '^[A-Za-z]:\\?$') { return }
    Write-Host "OUTDIR_ID=$leaf"
}

# Banner version. core/tool_version.py is the source of truth. The fallback
# covers a machine where that helper cannot run: VERSION file, then "dev".
function Get-AiscanVersion {
    $helper = Join-Path $CoreDir "tool_version.py"
    if ((Test-Path -LiteralPath $helper) -and (Get-Command $Python -ErrorAction SilentlyContinue)) {
        $out = & $Python $helper 2>$null
        if ($LASTEXITCODE -eq 0 -and $out) {
            $text = "$($out | Select-Object -Last 1)".Trim()
            if ($text) { return $text }
        }
    }
    $versionFile = Join-Path $ScriptDir "VERSION"
    if (Test-Path -LiteralPath $versionFile) {
        $line = "$(Get-Content -LiteralPath $versionFile -TotalCount 1)".Trim().TrimStart([char]0xFEFF)
        if ($line) { return $line }
    }
    return "dev"
}

# One collector, in the form core/run_status.py reads:
# "<exit>,<1 if an evidence file exists>,<1 if that file parsed>".
function New-CollectorStatusRow {
    param(
        [int]$ExitCode,
        [bool]$HasEvidence,
        [bool]$Parsed
    )
    $hasFlag = if ($HasEvidence) { "1" } else { "0" }
    $parsedFlag = if ($Parsed) { "1" } else { "0" }
    return "$ExitCode,$hasFlag,$parsedFlag"
}

# 2 when any collector errors or its evidence does not parse.
# 3 when collectors were fine and only the briefing failed.
# 0 otherwise, including "platform not detected".
function Get-AiscanScanExitCode {
    param(
        [string[]]$Rows,
        [bool]$BriefingFailed
    )
    $helper = Join-Path $CoreDir "run_status.py"
    $brief = if ($BriefingFailed) { "1" } else { "0" }
    $argList = @($helper)
    if ($Rows) { $argList += $Rows }
    $argList += @("--briefing", $brief)
    $out = & $Python @argList
    if ($LASTEXITCODE -eq 0 -and $null -ne $out) {
        return [int]("$($out | Select-Object -Last 1)".Trim())
    }
    Write-Host "Could not compute the scan exit code." -ForegroundColor Yellow
    return 2
}

# In -AgentMode, paths under the scan folder are printed relative to it.
function Format-AiscanPath {
    param(
        [string]$Path,
        [string]$Root
    )
    if (-not $AgentMode -or -not $Path -or -not $Root) { return $Path }
    $sep = [System.IO.Path]::DirectorySeparatorChar
    $rootFull = [System.IO.Path]::GetFullPath($Root).TrimEnd('\', '/')
    $pathFull = [System.IO.Path]::GetFullPath($Path)
    if ($pathFull.Equals($rootFull, [System.StringComparison]::OrdinalIgnoreCase)) {
        return "."
    }
    $prefix = $rootFull + $sep
    if ($pathFull.StartsWith($prefix, [System.StringComparison]::OrdinalIgnoreCase)) {
        return $pathFull.Substring($prefix.Length)
    }
    return $Path
}

# Replace scan-folder and repo-folder prefixes inside a message. Used for
# exception text, where the path is in the middle of the sentence.
function Format-AiscanText {
    param(
        [string]$Text,
        [string[]]$Roots
    )
    if (-not $AgentMode -or -not $Text) { return $Text }
    $out = $Text
    foreach ($base in @($Roots)) {
        if (-not $base) { continue }
        try {
            $full = [System.IO.Path]::GetFullPath($base).TrimEnd('\', '/')
        }
        catch { continue }
        if (-not $full -or $full.Length -lt 3) { continue }
        $out = $out.Replace($full, ".")
        $slash = $full.Replace('\', '/')
        if ($slash -ne $full) { $out = $out.Replace($slash, ".") }
        $back = $full.Replace('/', '\')
        if ($back -ne $full) { $out = $out.Replace($back, ".") }
    }
    return $out
}

function Write-RunOrigin {
    param([string]$Root)
    # Bookkeeping. A failure warns and the scan continues. The line is
    # written by run_origin.py (UTF-8, no BOM), the same pattern as other
    # evidence files. PowerShell 5.1's Set-Content -Encoding UTF8 writes a BOM.
    if (-not $Root) { return }
    $originScript = Join-Path $CoreDir "run_origin.py"
    if (-not (Test-Path -LiteralPath $originScript)) {
        Write-Host "run_origin.py not found; skipping run origin." -ForegroundColor Yellow
        return
    }
    if (-not $script:AiscanScanStarted) {
        $script:AiscanScanStarted = [DateTimeOffset]::Now.ToString(
            "yyyy-MM-ddTHH:mm:sszzz",
            [System.Globalization.CultureInfo]::InvariantCulture
        )
    }
    # Concatenate instead of interpolating inside quotes, so a value that
    # contains a double quote stays one argument on Windows PowerShell 5.1.
    $originArgs = @($originScript, "--root", $Root, "--started", $script:AiscanScanStarted)
    if ($script:AiscanLaunchedByGiven) {
        $originArgs += ("--launched-by=" + $script:AiscanLaunchedByValue)
    }
    if ($script:AiscanReasonGiven) {
        $originArgs += ("--reason=" + $script:AiscanReasonValue)
    }
    & $Python @originArgs | Out-Null
    if ($LASTEXITCODE -ne 0) {
        Write-Host "Run origin was not written." -ForegroundColor Yellow
    }
}

function Get-AiscanScansRoot {
    # Same rule as core/scan_paths.py: AISCAN_SCANS_ROOT, else
    # %USERPROFILE%\aiscan\scans. Prefers the Python helper so both agree.
    $helper = Join-Path $CoreDir "scan_paths.py"
    if ((Test-Path -LiteralPath $helper) -and (Get-Command $Python -ErrorAction SilentlyContinue)) {
        $out = & $Python $helper "--print-root" 2>$null
        if ($LASTEXITCODE -eq 0 -and $out) {
            $text = "$($out | Select-Object -Last 1)".Trim()
            if ($text) { return $text }
        }
    }
    if ($env:AISCAN_SCANS_ROOT -and $env:AISCAN_SCANS_ROOT.Trim()) {
        return $env:AISCAN_SCANS_ROOT.Trim()
    }
    if ($env:USERPROFILE) {
        return Join-Path $env:USERPROFILE "aiscan\scans"
    }
    return $null
}

function New-DefaultScanFolder {
    # Exclusive dated folder plus latest.txt. Failures must not fall back to TEMP.
    $helper = Join-Path $CoreDir "scan_paths.py"
    if (-not (Test-Path -LiteralPath $helper)) {
        Write-Host "scan_paths.py not found. Pass -OutDir to choose the scan folder." -ForegroundColor Red
        exit 1
    }
    $out = & $Python $helper "--alloc"
    if ($LASTEXITCODE -ne 0) {
        Write-Host "Could not create the default scan folder." -ForegroundColor Red
        exit 1
    }
    $text = "$($out | Select-Object -Last 1)".Trim()
    if (-not $text) {
        Write-Host "Could not create the default scan folder." -ForegroundColor Red
        exit 1
    }
    return $text
}

function New-PeekRoot {
    # Scan start, before collectors. ISO 8601 with a numeric offset.
    # DateTimeOffset and this format work on Windows PowerShell 5.1.
    $script:AiscanScanStarted = [DateTimeOffset]::Now.ToString(
        "yyyy-MM-ddTHH:mm:sszzz",
        [System.Globalization.CultureInfo]::InvariantCulture
    )
    # -Here/-OutDir write to a chosen folder; otherwise use the stable
    # default under %USERPROFILE%\aiscan\scans (or AISCAN_SCANS_ROOT).
    $root = if ($OutDir) {
        $OutDir
    }
    elseif ($Here) {
        (Get-Location).ProviderPath
    }
    else {
        New-DefaultScanFolder
    }
    New-Item -ItemType Directory -Force -Path (Join-Path $root "evidence") | Out-Null
    New-Item -ItemType Directory -Force -Path (Join-Path $root "raw") | Out-Null
    # Default scans are kept. Print the id so a later shell can rebuild the path.
    Write-OutDirId -Root $root
    Write-RunOrigin -Root $root
    return $root
}

function Remove-PeekRoot {
    param([string]$Root)
    # Default scans, -OutDir, and -Here are all kept. The briefing lives
    # inside the root; deleting it would also race the browser open.
    Write-Host ""
    # -AgentMode drops this absolute path. The warning line stays.
    if (-not $AgentMode) {
        Write-Host "Evidence kept at: $Root" -ForegroundColor Cyan
    }
    if ($Redact) {
        # Only files written by this run are redacted. A reused -OutDir can
        # still hold an older unredacted evidence file or briefing.
        Write-Host "Redaction was on for this run: evidence and the briefing written now are redacted. raw\ is NOT redacted, keep it local. Files left from earlier runs in this folder are not re-redacted." -ForegroundColor DarkGray
    }
    else {
        Write-Host "(unredacted by default: real secrets / paths / transcript metadata - delete when done)" -ForegroundColor DarkGray
    }
}

function Read-EvidenceText {
    param([string]$Path)
    # Windows PowerShell 5.1 reads a BOM-less file with the ANSI code page.
    # Collectors write UTF-8. -Encoding UTF8 is that code page on 5.1 and
    # UTF-8 on PowerShell 7.
    return Get-Content -LiteralPath $Path -Encoding UTF8 -Raw
}

# Writes evidence\changes.json by comparing this scan with the previous one.
# Failures warn and fall through; the briefing then says changes were not collected.
function Invoke-ScanDiff {
    param([string]$Root)
    $diffScript = Join-Path $CoreDir "scan_diff.py"
    if (-not (Test-Path -LiteralPath $diffScript)) {
        Write-Host "scan_diff.py not found; changes will be marked not collected." -ForegroundColor Yellow
        return
    }
    Write-Host ""
    Write-Host "Computing changes versus the previous scan..." -ForegroundColor Cyan
    $diffArgs = @($diffScript, "--current", $Root)
    if ($Previous) {
        $diffArgs += @("--previous", $Previous)
    }
    elseif ($HistoryRoot) {
        $diffArgs += @("--history-root", $HistoryRoot)
    }
    # Default scans live as siblings under the scans root, so the parent
    # (scan_diff's default) is the history. -OutDir / -Here keep that same
    # parent-of-the-scan-folder rule.
    & $Python @diffArgs
    if ($LASTEXITCODE -ne 0) {
        Write-Host "Scan diff failed (exit $LASTEXITCODE). The briefing will say changes were not collected." -ForegroundColor Yellow
    }
}

# Builds the HTML briefing from the evidence root. Failures warn and fall
# through; a briefing is a nice-to-have on a local scan, not a gate.
function Invoke-AiscanBriefing {
    param([string]$Root)
    # Stays true until the HTML is written. Opening the browser is separate:
    # a failed Start-Process does not fail the briefing.
    $script:AiscanBriefingFailed = $true
    $briefingScript = Join-Path $ScriptDir "report\build-briefing.py"
    $briefingName = if ($UseShowSecrets) { "briefing-unmasked.html" }
    elseif ($UseLocalLinks) { "briefing-local.html" }
    else { "briefing.html" }
    $briefingOut = Join-Path $Root "briefing\$briefingName"
    if (-not (Test-Path -LiteralPath $briefingScript)) {
        Write-Host "build-briefing.py not found; skipping briefing." -ForegroundColor Yellow
        return
    }
    New-Item -ItemType Directory -Force -Path (Split-Path $briefingOut) | Out-Null
    Write-Host ""
    Write-Host "Building briefing..." -ForegroundColor Cyan
    $briefingArgs = @(
        $briefingScript,
        "--evidence-root", $Root,
        "--out", $briefingOut
    )
    if ($UseLocalLinks) { $briefingArgs += "--local-links" }
    if ($UseShowSecrets) { $briefingArgs += "--show-secrets" }
    elseif ($AgentMode) { $briefingArgs += "--mask-secrets" }
    if ($Customer) { $briefingArgs += @("--customer", $Customer) }
    if ($Operator) { $briefingArgs += @("--operator", $Operator) }
    if ($Lang -ne "en") { $briefingArgs += @("--lang", $Lang) }
    try {
        & $Python @briefingArgs
        $code = $LASTEXITCODE
    }
    catch {
        $detail = Format-AiscanText -Text "$_" -Roots @($Root, $ScriptDir)
        Write-Host "Briefing generation threw: $detail" -ForegroundColor Yellow
        return
    }
    if ($code -ne 0) {
        Write-Host "Briefing generation failed (exit $code)." -ForegroundColor Yellow
        return
    }
    Write-Host ("Briefing written: {0}" -f (Format-AiscanPath -Path $briefingOut -Root $Root)) -ForegroundColor Green
    if ($UseShowSecrets -or (-not $Redact -and -not $AgentMode -and -not $UseLocalLinks)) {
        Write-Host "This briefing shows secret values in full. Keep it on this machine and delete it when you are done." -ForegroundColor Yellow
    }
    try {
        # Continue would swallow a non-terminating Start-Process error and
        # still print the success line. Stop makes that error hit the catch.
        Start-Process -FilePath $briefingOut -ErrorAction Stop
        Write-Host "Opened briefing in default browser" -ForegroundColor Green
    }
    catch {
        $detail = Format-AiscanText -Text "$_" -Roots @($Root, $ScriptDir)
        Write-Host "Could not open briefing automatically: $detail" -ForegroundColor Yellow
    }
    $script:AiscanBriefingFailed = $false
}

function Get-SevColor {
    param([string]$Severity)
    switch ("$Severity".ToLower()) {
        "critical" { "Red" }
        "high"     { "Red" }
        "medium"   { "Yellow" }
        "low"      { "DarkGray" }
        default    { "Gray" }
    }
}

# Truncate a single-line string to $Max chars with an ellipsis.
function Limit-Str {
    param([string]$Text, [int]$Max = 64)
    $t = ("$Text" -replace "\s+", " ").Trim()
    if ($t.Length -gt $Max) { return $t.Substring(0, $Max - 3) + "..." }
    return $t
}

# Human-readable console rendering of one collector result object.
function Show-Peek {
    param([Parameter(Mandatory = $true)] $Result)

    $hasProp = { param($obj, $name) $obj.PSObject.Properties.Name -contains $name }

    # --- header ---
    $detected = if ((& $hasProp $Result "platform_detected")) { $Result.platform_detected } else { "?" }
    $ranAt = if ((& $hasProp $Result "ran_at")) { $Result.ran_at } else { "" }
    $host_ = if ((& $hasProp $Result "host")) { $Result.host } else { "" }
    # The evidence file keeps the short hostname. -Redact masks it here only,
    # the same way other share-bound fields are replaced with a token.
    if ($Redact -and $host_) { $host_ = "<host>" }
    $scope = if ((& $hasProp $Result "scope_hash")) { "$($Result.scope_hash)".Substring(0, [Math]::Min(12, "$($Result.scope_hash)".Length)) } else { "" }

    Write-Host ("{0}  " -f $Result.collector) -ForegroundColor Cyan -NoNewline
    Write-Host ("v{0}  detected={1}  host={2}  scope={3}" -f $Result.version, $detected, $host_, $scope) -ForegroundColor DarkGray
    Write-Host ("ran {0}" -f $ranAt) -ForegroundColor DarkGray

    # --- summary ---
    if ((& $hasProp $Result "summary") -and $null -ne $Result.summary) {
        Write-Host ""
        Write-Host "Summary" -ForegroundColor White
        foreach ($p in $Result.summary.PSObject.Properties) {
            Write-Host ("  {0,-18} {1}" -f $p.Name, $p.Value)
        }
    }

    # --- findings ---
    # Direct assignment (not an if-expression): an if/else block that emits an
    # empty array unrolls to $null, and $null.Count throws under StrictMode.
    $findings = @()
    if ((& $hasProp $Result "findings") -and $null -ne $Result.findings) {
        $findings = @($Result.findings)
    }
    Write-Host ""
    Write-Host ("Findings ({0})" -f $findings.Count) -ForegroundColor White
    if ($findings.Count -gt 0) {
        $sevRank = @{ critical = 0; high = 1; medium = 2; low = 3 }
        $sorted = $findings | Sort-Object @{ Expression = { if ($sevRank.ContainsKey("$($_.severity)".ToLower())) { $sevRank["$($_.severity)".ToLower()] } else { 9 } } }
        foreach ($f in $sorted) {
            $sev = "$($f.severity)".ToUpper()
            Write-Host ("  [{0,-8}] " -f $sev) -ForegroundColor (Get-SevColor $f.severity) -NoNewline
            Write-Host ("{0}" -f $f.title)
            Write-Host ("             {0}  |  {1}  |  evidence={2}" -f $f.category, $f.id, $f.evidence_count) -ForegroundColor DarkGray
            if ((& $hasProp $f "sample_redacted") -and $f.sample_redacted) {
                Write-Host ("             {0}" -f (Limit-Str $f.sample_redacted 80)) -ForegroundColor DarkGray
            }
        }
    }

    # --- rules ---
    $rules = @()
    if ((& $hasProp $Result "rules") -and $null -ne $Result.rules) {
        $rules = @($Result.rules)
    }
    # --- accounts ---
    $accounts = @()
    if ((& $hasProp $Result "accounts") -and $null -ne $Result.accounts) {
        $accounts = @($Result.accounts)
    }
    if ($accounts.Count -gt 0) {
        Write-Host ""
        Write-Host ("Accounts ({0})" -f $accounts.Count) -ForegroundColor White
        $accounts |
            Select-Object `
                @{ N = "Tool"; E = { $_.tool } },
                @{ N = "SignedIn"; E = { $_.signed_in } },
                @{ N = "Account"; E = { Limit-Str $_.account 48 } },
                @{ N = "Org"; E = { Limit-Str $_.organization 24 } },
                @{ N = "Plan"; E = { $_.plan } },
                @{ N = "Auth"; E = { Limit-Str $_.auth_method 32 } },
                @{ N = "Source"; E = { Limit-Str $_.source 48 } } |
            Format-Table -AutoSize
    }

    if ($rules.Count -gt 0) {
        Write-Host ""
        Write-Host ("Rules ({0})" -f $rules.Count) -ForegroundColor White
        $rules |
            Select-Object `
                @{ N = "Decision"; E = { $_.decision } },
                @{ N = "Risk"; E = { $_.risk } },
                @{ N = "Type"; E = { $_.rule_type } },
                @{ N = "Category"; E = { $_.exposure_category } },
                @{ N = "Rule"; E = { Limit-Str $_.rule 60 } } |
            Format-Table -AutoSize
    }

    # --- raw pointers ---
    if ((& $hasProp $Result "raw_pointers") -and $null -ne $Result.raw_pointers) {
        $rp = @($Result.raw_pointers)
        if ($rp.Count -gt 0) {
            Write-Host ("Raw pointers: {0}" -f $rp.Count) -ForegroundColor DarkGray
        }
    }
    Write-Host ""
}

# One row of the same table `all` prints. Used for a single collector under
# -AgentMode so the console does not repeat the hostname, titles, or samples.
function Show-CollectorSummary {
    param([Parameter(Mandatory = $true)] $Result)

    $names = @($Result.PSObject.Properties.Name)
    $collector = if ($names -contains "collector") { $Result.collector } else { "" }
    $detected = if ($names -contains "platform_detected") { $Result.platform_detected } else { "?" }
    $count = 0
    if (($names -contains "findings") -and $null -ne $Result.findings) {
        $count = @($Result.findings).Count
    }
    [PSCustomObject]@{
        Collector = $collector
        Detected  = $detected
        Findings  = $count
    } | Format-Table -AutoSize
}

# Writes evidence\agent-summary.json. Failures warn and fall through; the
# scan result is already on disk. Stdout is swallowed so the console table
# stays the collector summary. Each row is the same exit,has,parsed string
# the scan exit code uses, prefixed with the collector name. OUTDIR_ID comes
# from Write-OutDirId.
function Write-AgentSummary {
    param(
        [string]$Root,
        [string[]]$Names,
        [string[]]$Rows
    )
    $summaryScript = Join-Path $CoreDir "agent_summary.py"
    if (-not (Test-Path -LiteralPath $summaryScript)) {
        Write-Host "agent_summary.py not found; skipping agent summary." -ForegroundColor Yellow
        return
    }
    $sumArgs = @($summaryScript, "--evidence-root", $Root, "--write")
    $nameList = @($Names)
    $rowList = @($Rows)
    for ($i = 0; $i -lt $nameList.Count; $i++) {
        if (-not $nameList[$i] -or -not $rowList[$i]) { continue }
        $sumArgs += @("--collector-status", ("{0},{1}" -f $nameList[$i], $rowList[$i]))
    }
    & $Python @sumArgs | Out-Null
    if ($LASTEXITCODE -ne 0) {
        Write-Host "Agent summary was not written." -ForegroundColor Yellow
    }
}

# --- discover: read-only, no temp dir ---
if ($Collector -eq "discover") {
    & $Python (Join-Path $CoreDir "discover.py")
    exit $LASTEXITCODE
}

# --- summary: safe fields only, no collectors ---
if ($Collector -eq "summary") {
    $summaryScript = Join-Path $CoreDir "agent_summary.py"
    if (-not (Test-Path -LiteralPath $summaryScript)) {
        Write-Host "agent_summary.py not found." -ForegroundColor Red
        exit 1
    }
    # Python prints the JSON only. OUTDIR_ID is printed here, after the folder
    # is known to exist, so a missing path does not get an id.
    $sumArgs = @($summaryScript, "--write")
    if ($OutDir) {
        if (-not (Test-Path -LiteralPath $OutDir -PathType Container)) {
            Write-Host "Output folder not found." -ForegroundColor Red
            exit 1
        }
        $sumArgs += @("--evidence-root", $OutDir)
        Write-OutDirId -Root $OutDir
    }
    elseif ($Here) {
        $herePath = (Get-Location).ProviderPath
        if (-not (Test-Path -LiteralPath $herePath -PathType Container)) {
            Write-Host "Output folder not found." -ForegroundColor Red
            exit 1
        }
        $sumArgs += @("--evidence-root", $herePath)
        Write-OutDirId -Root $herePath
    }
    else {
        $resultsRoot = Get-AiscanScansRoot
        if (-not $resultsRoot) {
            Write-Host "USERPROFILE is not set. Pass -OutDir to choose the scan folder, or set AISCAN_SCANS_ROOT." -ForegroundColor Red
            exit 1
        }
        $picked = $null
        if (Test-Path -LiteralPath $resultsRoot -PathType Container) {
            $picked = & $Python @($summaryScript, "--results-root", $resultsRoot, "--print-id")
            if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
        }
        $outLeaf = "$picked".Trim()
        $usedLegacy = $false
        if (-not $outLeaf -and $env:LOCALAPPDATA) {
            $legacyRoot = Join-Path $env:LOCALAPPDATA "aiscan-results"
            if (Test-Path -LiteralPath $legacyRoot -PathType Container) {
                $picked = & $Python @($summaryScript, "--results-root", $legacyRoot, "--print-id")
                if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
                $outLeaf = "$picked".Trim()
                if ($outLeaf) {
                    $resultsRoot = $legacyRoot
                    $usedLegacy = $true
                }
            }
        }
        if (-not $outLeaf) {
            Write-Host "No scan folders found." -ForegroundColor Red
            exit 1
        }
        $chosen = Join-Path $resultsRoot $outLeaf
        if (-not (Test-Path -LiteralPath $chosen -PathType Container)) {
            Write-Host "Output folder not found." -ForegroundColor Red
            exit 1
        }
        if ($usedLegacy) {
            Write-Host "Using a scan from the older aiscan-results folder. New scans go under %USERPROFILE%\aiscan\scans (or AISCAN_SCANS_ROOT). Older folders were not moved." -ForegroundColor DarkGray
        }
        $sumArgs += @("--evidence-root", $chosen)
        Write-OutDirId -Root $chosen
    }
    & $Python @sumArgs
    exit $LASTEXITCODE
}

# --- hub: local database and dashboard, no collectors ---
# hub\aiscan_hub.py does the work. These two commands and -Hub read and
# write a SQLite file on this machine. None of them sends anything out;
# pushing to another machine is a separate, explicit python command.
$HubScript = Join-Path $ScriptDir "hub\aiscan_hub.py"
if ($Collector -eq "hub" -or $Collector -eq "hub-import") {
    if (-not (Test-Path -LiteralPath $HubScript)) {
        Write-Host "hub\aiscan_hub.py not found." -ForegroundColor Red
        exit 1
    }
    if ($Collector -eq "hub") {
        & $Python $HubScript "serve"
        exit $LASTEXITCODE
    }
    $importRoot = if ($OutDir) { $OutDir } elseif ($Here) { (Get-Location).ProviderPath } else { $null }
    if ($importRoot) {
        if (-not (Test-Path -LiteralPath $importRoot -PathType Container)) {
            Write-Host "Output folder not found." -ForegroundColor Red
            exit 1
        }
        & $Python $HubScript "ingest" $importRoot
        exit $LASTEXITCODE
    }
    # No -OutDir / -Here: import the default scans folder.
    & $Python $HubScript "ingest"
    exit $LASTEXITCODE
}

# Adds this scan's evidence layer to the hub database. Bookkeeping: a
# failure warns and the scan result stands. Default scans are also kept
# on disk under the scans root; this writes them into the hub database.
function Add-ScanToHub {
    param([string]$Root)
    if (-not $Hub) { return }
    if (-not (Test-Path -LiteralPath $HubScript)) {
        Write-Host "hub\aiscan_hub.py not found; scan not added to the hub." -ForegroundColor Yellow
        return
    }
    Write-Host ""
    & $Python $HubScript "ingest" $Root
    if ($LASTEXITCODE -ne 0) {
        Write-Host "Scan was not added to the hub." -ForegroundColor Yellow
    }
    else {
        Write-Host "Open the dashboard with: .\aiscan.ps1 hub" -ForegroundColor DarkGray
    }
}

# Banner version, also stamped on every evidence envelope via AISCAN_VERSION.
# After discover and summary return, so a path listing does not spawn git.
$AiscanVersion = Get-AiscanVersion
$env:AISCAN_VERSION = $AiscanVersion

# Resolve real history paths once (skipped for 'discover' and 'summary').
# Feeds the shared path overrides into every collector.
Resolve-Discovery

# --- all: run collectors, combined summary ---
if ($Collector -eq "all") {
    $root = New-PeekRoot
    Write-Host "aiscan $AiscanVersion" -ForegroundColor DarkGray
    $rows = @()
    $statusRows = @()
    $summaryNames = @()
    foreach ($name in $StdlibOrder) {
        Write-Host "Running $name..." -ForegroundColor Cyan
        $code = Invoke-OneCollector -Name $name -EvidenceRoot $root
        if ($null -eq $code) { $code = 1 }
        $jsonPath = Join-Path $root "evidence\$name.json"
        $findings = "-"
        $detected = "-"
        $hasEvidence = $false
        $parsed = $false
        # Collectors write their evidence envelope even when the platform is not
        # detected (exit 2). Exit 2 WITHOUT an envelope is a real failure (e.g.
        # argparse rejects bad args with exit 2), not "not detected". A file
        # left from an earlier run was removed before this collector started.
        if ($script:StaleEvidenceRemained) {
            $detected = "error (exit $code)"
        }
        else {
            $hasEvidence = Test-Path -LiteralPath $jsonPath
            if ($hasEvidence) {
                $j = Read-EvidenceEnvelope -Path $jsonPath
                if ($null -ne $j) {
                    $parsed = $true
                    if ($j.PSObject.Properties.Name -contains "findings") { $findings = @($j.findings).Count }
                    if ($j.PSObject.Properties.Name -contains "platform_detected") { $detected = $j.platform_detected }
                    if ($code -eq 2) { $detected = "not detected" }
                    elseif ($code -ne 0) { $detected = "error (exit $code)" }
                }
                else { $detected = "parse error" }
            }
            elseif ($code -ne 0) {
                $detected = "error (exit $code)"
            }
            else {
                $detected = "error (no evidence)"
            }
        }
        $statusRows += (New-CollectorStatusRow -ExitCode $code -HasEvidence $hasEvidence -Parsed $parsed)
        $summaryNames += $name
        $rows += [PSCustomObject]@{ Collector = $name; Detected = $detected; Findings = $findings }
    }
    Write-Host ""
    $rows | Format-Table -AutoSize
    Write-AgentSummary -Root $root -Names $summaryNames -Rows $statusRows
    $script:AiscanBriefingFailed = $false
    if ($Briefing) {
        Invoke-ScanDiff -Root $root
        Invoke-AiscanBriefing -Root $root
    }
    Add-ScanToHub -Root $root
    Remove-PeekRoot -Root $root
    exit (Get-AiscanScanExitCode -Rows $statusRows -BriefingFailed $script:AiscanBriefingFailed)
}

# --- single collector ---
$root = New-PeekRoot
$code = Invoke-OneCollector -Name $Collector -EvidenceRoot $root
if ($null -eq $code) { $code = 1 }
$jsonPath = Join-Path $root "evidence\$Collector.json"
$hasEvidence = $false
$parsed = $false
$j = $null
if (-not $script:StaleEvidenceRemained) {
    $hasEvidence = Test-Path -LiteralPath $jsonPath
    if ($hasEvidence) {
        $j = Read-EvidenceEnvelope -Path $jsonPath
        if ($null -ne $j) { $parsed = $true }
    }
}
$statusRow = New-CollectorStatusRow -ExitCode $code -HasEvidence $hasEvidence -Parsed $parsed
Write-AgentSummary -Root $root -Names @($Collector) -Rows @($statusRow)

# Exit 2 with a readable envelope means "platform not detected". Exit 2
# without one is a real failure (argparse errors also exit 2). No file at
# all is a failure too, including exit 0: the collector wrote nothing.
if ($script:StaleEvidenceRemained) {
    Write-Host ""
    Write-Host "$Collector failed (exit $code)." -ForegroundColor Red
}
elseif ($parsed -and $code -eq 2) {
    Write-Host ""
    Write-Host "${Collector}: platform not detected (tool not installed, no local data, or no telemetry export)." -ForegroundColor Yellow
}
elseif ($hasEvidence -and -not $parsed) {
    Write-Host ""
    Write-Host "$Collector evidence could not be parsed." -ForegroundColor Red
}
elseif ($code -ne 0) {
    Write-Host ""
    Write-Host "$Collector failed (exit $code)." -ForegroundColor Red
}
elseif (-not $hasEvidence) {
    Write-Host ""
    Write-Host "$Collector produced no evidence file." -ForegroundColor Yellow
}

if ($parsed -and $code -eq 0) {
    Write-Host ""
    if ($Json) {
        Read-EvidenceText -Path $jsonPath
    }
    elseif ($AgentMode) {
        Show-CollectorSummary -Result $j
    }
    else {
        Show-Peek -Result $j
    }
}

$script:AiscanBriefingFailed = $false
# A hard failure or a parse error skips the briefing; those already exit 2.
if ($Briefing -and -not $parsed) {
    Write-Host "Briefing skipped because $Collector did not write a readable evidence file." -ForegroundColor Yellow
}
if ($Briefing -and $parsed -and ($code -eq 0 -or $code -eq 2)) {
    # A one-collector retry must not become the next full scan's baseline,
    # and it must not replace a diff already in this folder.
    if ($Previous) {
        Invoke-ScanDiff -Root $root
    }
    else {
        Write-Host "Single-collector run: not comparing with an earlier scan. Pass -Previous to choose a baseline." -ForegroundColor DarkGray
    }
    Invoke-AiscanBriefing -Root $root
}
if ($parsed) { Add-ScanToHub -Root $root }
Remove-PeekRoot -Root $root
exit (Get-AiscanScanExitCode -Rows @($statusRow) -BriefingFailed $script:AiscanBriefingFailed)
