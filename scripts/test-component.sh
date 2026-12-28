#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
export PYTHONPATH="$PWD/core${PYTHONPATH:+:$PYTHONPATH}" PYTHONUTF8=1
case ${1:-all} in
    all) suites=(core/tests components/*/tests hub/tests tests/integration tools/*/tests) ;;
    core|hub) suites=("$1/tests") ;;
    integration) suites=(tests/integration) ;;
    mcp-visibility|github-access) suites=("tools/$1/tests") ;;
    *) suites=("components/$1/tests") ;;
esac
status=0
for suite in "${suites[@]}"; do
    echo "Testing $suite"
    python3 -m unittest discover -s "$suite" -p 'test_*.py' || status=1
done
exit "$status"
