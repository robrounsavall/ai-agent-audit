#!/usr/bin/env bash
# macOS and Linux launcher. Mirrors the local scan flow of aiscan.ps1:
# run every local collector, keep going when one fails, then write the
# agent summary, the scan diff and the HTML briefing.
set -uo pipefail
umask 077

# Resolve this script's folder even through a symlink, and ignore CDPATH.
source_path=${BASH_SOURCE[0]}
while [[ -L $source_path ]]; do
    link_dir=$(CDPATH= cd -P -- "$(dirname -- "$source_path")" >/dev/null 2>&1 && pwd -P)
    source_path=$(readlink -- "$source_path")
    [[ $source_path == /* ]] || source_path=$link_dir/$source_path
done
repo=$(CDPATH= cd -P -- "$(dirname -- "$source_path")" >/dev/null 2>&1 && pwd -P)
export PYTHONPATH="$repo/core${PYTHONPATH:+:$PYTHONPATH}" PYTHONUTF8=1

# Same order as aiscan.ps1. pii-scan runs after chat-history so it can read
# the chat-history export from the same run.
collectors=(claude cowork cursor codex vscode chat-history git-posture secrets-scan grok grok-bot antigravity pii-scan accounts)

usage() {
    echo "Usage: ./aiscan.sh [all|COLLECTOR] [--out-dir ROOT] [--briefing] [--agent-mode]"
    echo "                   [--launched-by NAME] [--reason TEXT] [--lang en|es]"
    echo "Local collectors: ${collectors[*]}"
    echo "Explicit only: cloud-agents (network), telemetry --otel-file FILE or --splunk-export FILE"
    echo "Set PYTHON=/path/to/python3.11 to choose the Python interpreter."
}

need_value() {
    # $1 option name, $2 remaining argument count, $3 next argument (may be unset)
    if (( $2 < 2 )) || [[ -z ${3:-} ]]; then
        echo "Missing value for $1" >&2
        usage >&2
        exit 2
    fi
}

name=all
if [[ $# -gt 0 && $1 != -* ]]; then name=$1; shift; fi
if [[ $name == telemetry-import ]]; then name=telemetry; fi
root=
briefing=no
agent_mode=no
launched_by=
reason=
lang=en
exports=()
while (( $# )); do
    case $1 in
        --briefing) briefing=yes ;;
        --agent-mode) agent_mode=yes ;;
        --otel-file|--splunk-export)
            if [[ $name != telemetry ]]; then usage >&2; exit 2; fi
            need_value "$1" "$#" "${2:-}"
            exports+=("$1" "$2"); shift ;;
        --out-dir)
            need_value "$1" "$#" "${2:-}"
            root=$2; shift ;;
        --launched-by)
            need_value "$1" "$#" "${2:-}"
            launched_by=$2; shift ;;
        --reason)
            need_value "$1" "$#" "${2:-}"
            reason=$2; shift ;;
        --lang)
            need_value "$1" "$#" "${2:-}"
            lang=$2; shift
            if [[ $lang != en && $lang != es ]]; then
                echo "--lang must be en or es" >&2
                exit 2
            fi ;;
        -h|--help) usage; exit 0 ;;
        *) usage >&2; exit 2 ;;
    esac
    shift
done
if [[ $name == telemetry && ${#exports[@]} == 0 ]]; then usage >&2; exit 2; fi
if [[ $name != all ]]; then
    found=no
    for item in "${collectors[@]}" cloud-agents telemetry; do
        if [[ $item == "$name" ]]; then found=yes; fi
    done
    if [[ $found != yes ]]; then usage >&2; exit 2; fi
    collectors=("$name")
fi

# Python 3.11+ (tomllib). Prefer PYTHON, then python3, then versioned names,
# then python. macOS ships Python 3.9 as python3, so a newer install may only
# be on PATH as python3.12 or similar.
python_ok() {
    "$1" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 11) else 1)' >/dev/null 2>&1
}
python_bin=
if [[ -n ${PYTHON:-} ]]; then
    if python_ok "$PYTHON"; then
        python_bin=$PYTHON
    else
        echo "PYTHON is set to '$PYTHON', but it is missing or older than Python 3.11." >&2
        exit 1
    fi
else
    for candidate in python3 python3.14 python3.13 python3.12 python3.11 python; do
        if command -v "$candidate" >/dev/null 2>&1 && python_ok "$candidate"; then
            python_bin=$candidate
            break
        fi
    done
fi
if [[ -z $python_bin ]]; then
    echo "Python 3.11 or newer is required, but no suitable python3 was found on PATH." >&2
    echo "Install Python 3.11+ or set PYTHON to its path, for example PYTHON=/usr/local/bin/python3.12 ./aiscan.sh all --briefing" >&2
    exit 1
fi

if [[ $agent_mode == yes ]]; then export AISCAN_AGENT_MODE=1; fi

# Same source as aiscan.ps1: git describe in a checkout, VERSION in a release
# zip. A checkout that is not on a release tag must not print a bare release.
version=$("$python_bin" "$repo/core/tool_version.py" 2>/dev/null) || version=
version=${version:-dev}
export AISCAN_VERSION=$version

alloc=(--alloc)
if [[ -n $root ]]; then alloc+=("--root=$root"); fi
out=$("$python_bin" "$repo/core/scan_paths.py" "${alloc[@]}") || {
    echo "Could not create the scan folder." >&2
    exit 1
}
mkdir -p -- "$out/evidence" "$out/raw"

if [[ $agent_mode == yes ]]; then
    echo "aiscan $version"
    echo "OUTDIR_ID=$(basename -- "$out")"
else
    echo "aiscan $version"
    echo "Scan folder: $out"
fi

# Run origin is bookkeeping. A failure warns and the scan continues.
origin_args=("$repo/core/run_origin.py" "--root=$out")
if [[ -n $launched_by ]]; then origin_args+=("--launched-by=$launched_by"); fi
if [[ -n $reason ]]; then origin_args+=("--reason=$reason"); fi
"$python_bin" "${origin_args[@]}" >/dev/null 2>&1 || echo "Run origin was not written." >&2

# Shared path overrides from discover.py, passed to the collectors that accept
# them, as aiscan.ps1 does. The JSON holds local paths and is never printed.
path_args=()
if disc_lines=$("$python_bin" - "$repo/core/discover.py" <<'PY' 2>/dev/null
import json, subprocess, sys
proc = subprocess.run([sys.executable, sys.argv[1], "--json"], capture_output=True, text=True)
if proc.returncode != 0:
    sys.exit(1)
data = json.loads(proc.stdout)
for arg in data.get("cli_args") or []:
    if isinstance(arg, str) and "\n" not in arg:
        print(arg)
PY
); then
    while IFS= read -r line; do
        [[ -n $line ]] && path_args+=("$line")
    done <<< "$disc_lines"
else
    echo "Path discovery failed; collectors use defaults." >&2
fi

accepts_path_args() {
    case $1 in
        claude|codex|vscode|cursor|grok|antigravity|chat-history|pii-scan|accounts) return 0 ;;
        *) return 1 ;;
    esac
}

failed=()
status_args=()
for item in "${collectors[@]}"; do
    module=$item
    args=("--evidence-root=$out" "--raw-root=$out/raw")
    case $item in
        telemetry)
            module=telemetry-import
            args+=("${exports[@]}") ;;
        chat-history) args+=(--include-tool-details) ;;
        secrets-scan) args+=(--include-native) ;;
    esac
    if accepts_path_args "$item" && (( ${#path_args[@]} )); then
        args+=("${path_args[@]}")
    fi
    rm -f -- "$out/evidence/$item.json"
    [[ $agent_mode == yes ]] || echo "Running $item..."
    code=0
    if [[ $agent_mode == yes ]]; then
        AISCAN_CONSOLE_LANG="$lang" "$python_bin" "$repo/components/$module/$module.py" "${args[@]}" >/dev/null 2>&1 || code=$?
    else
        AISCAN_CONSOLE_LANG="$lang" "$python_bin" "$repo/components/$module/$module.py" "${args[@]}" || code=$?
    fi
    evidence="$out/evidence/$item.json"
    has=0
    parsed=0
    if [[ -s $evidence ]]; then
        has=1
        if "$python_bin" -c 'import json, sys; json.load(open(sys.argv[1], encoding="utf-8-sig"))' "$evidence" >/dev/null 2>&1; then
            parsed=1
        fi
    fi
    # Exit 2 with a readable envelope means the tool was not detected.
    if [[ $parsed == 1 && ( $code == 0 || $code == 2 ) ]]; then
        :
    else
        failed+=("$item")
        echo "$item failed (exit $code)" >&2
    fi
    status_args+=(--collector-status "$item,$code,$has,$parsed")
done

if [[ $agent_mode == yes ]]; then
    "$python_bin" "$repo/core/agent_summary.py" "--evidence-root=$out" --write "${status_args[@]}" \
        || echo "Agent summary was not written." >&2
else
    "$python_bin" "$repo/core/agent_summary.py" "--evidence-root=$out" --write "${status_args[@]}" >/dev/null \
        || echo "Agent summary was not written." >&2
fi

briefing_failed=no
briefing_path=
if [[ $briefing == yes || $agent_mode == yes ]]; then
    if [[ $name == all || $name == telemetry || $name == cloud-agents ]]; then
        if [[ $agent_mode == yes ]]; then
            "$python_bin" "$repo/core/scan_diff.py" "--current=$out" >/dev/null 2>&1 \
                || echo "Scan diff failed. The briefing will say changes were not collected." >&2
        else
            "$python_bin" "$repo/core/scan_diff.py" "--current=$out" \
                || echo "Scan diff failed. The briefing will say changes were not collected." >&2
        fi
    fi
    mkdir -p -- "$out/briefing"
    briefing_path="$out/briefing/briefing.html"
    brief_args=("$repo/report/build-briefing.py" "--evidence-root=$out" "--out=$briefing_path")
    if [[ $agent_mode == yes ]]; then brief_args+=(--mask-secrets); fi
    if [[ $lang != en ]]; then brief_args+=(--lang "$lang"); fi
    if [[ $agent_mode == yes ]]; then
        "$python_bin" "${brief_args[@]}" >/dev/null || briefing_failed=yes
    else
        "$python_bin" "${brief_args[@]}" || briefing_failed=yes
    fi
    if [[ $briefing_failed == yes ]]; then
        echo "Briefing generation failed." >&2
        briefing_path=
    elif [[ $agent_mode == yes ]]; then
        echo "Briefing written (secret values masked)."
    else
        echo "Briefing written: $briefing_path"
        echo "This briefing shows secret values in full. Keep it on this machine and delete it when you are done."
        case $(uname -s) in
            Darwin) echo "Open it with: open \"$briefing_path\"" ;;
            *) echo "Open it with: xdg-open \"$briefing_path\"" ;;
        esac
    fi
fi

if (( ${#failed[@]} )); then
    echo "Collectors that failed: ${failed[*]}" >&2
    exit 2
fi
if [[ $briefing_failed == yes ]]; then
    exit 3
fi
exit 0
