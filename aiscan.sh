#!/usr/bin/env bash
set -euo pipefail
umask 077
repo=$(cd "$(dirname "$0")" && pwd)
export PYTHONPATH="$repo/core${PYTHONPATH:+:$PYTHONPATH}" PYTHONUTF8=1
collectors=(claude cowork cursor codex vscode chat-history git-posture secrets-scan grok grok-bot pii-scan accounts)
usage() {
    echo "Usage: ./aiscan.sh [all|COLLECTOR] [--out-dir ROOT] [--briefing]"
    echo "Local collectors: ${collectors[*]}"
    echo "Explicit only: cloud-agents (network), telemetry --otel-file FILE or --splunk-export FILE"
}
name=all
if [[ $# -gt 0 && $1 != -* ]]; then name=$1; shift; fi
if [[ $name == telemetry-import ]]; then name=telemetry; fi
root=
briefing=no
exports=()
while (( $# )); do
    case $1 in
        --briefing) briefing=yes ;;
        --otel-file|--splunk-export)
            if [[ $name != telemetry ]]; then usage >&2; exit 2; fi
            exports+=("$1" "${2:?Missing export file}"); shift ;;
        --out-dir) root=${2:?Missing output root}; shift ;;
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
python3 -c 'import sys; sys.version_info >= (3, 11) or sys.exit("Python 3.11+ required")'
alloc=(--alloc)
if [[ -n $root ]]; then alloc+=(--root "$root"); fi
out=$(python3 "$repo/core/scan_paths.py" "${alloc[@]}")
echo "Scan folder: $out"
for item in "${collectors[@]}"; do
    module=$item
    args=(--evidence-root "$out" --raw-root "$out/raw")
    case $item in
        telemetry)
            module=telemetry-import
            args+=("${exports[@]}") ;;
        chat-history) args+=(--include-tool-details) ;;
        secrets-scan) args+=(--include-native) ;;
    esac
    code=0
    python3 "$repo/components/$module/$module.py" "${args[@]}" || code=$?
    # Exit 2 with evidence means the tool was absent.
    if [[ $code != 0 && $code != 2 ]] || [[ ! -s "$out/evidence/$item.json" ]]; then
        echo "$item failed" >&2
        exit 1
    fi
done
if [[ $briefing == yes ]]; then
    python3 "$repo/report/build-briefing.py" --evidence-root "$out" --out "$out/briefing.html"
fi
