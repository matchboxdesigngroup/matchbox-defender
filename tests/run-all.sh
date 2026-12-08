#!/usr/bin/env bash
# Run the whole suite: unit tests first (fast, no nginx), then integration
# tests, which drive a private unprivileged nginx (added by a later issue).
set -uo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

printf '\033[1m=== Unit tests ===\033[0m\n'
python3 -m unittest discover -s "$ROOT/tests" -p "test_*.py" 2>&1 | tail -5
unit=${PIPESTATUS[0]}

integration=0
if [ -x "$ROOT/tests/integration.sh" ]; then
  printf '\n\033[1m=== Integration tests ===\033[0m\n'
  "$ROOT/tests/integration.sh"
  integration=$?
fi

printf '\n\033[1m=== Result ===\033[0m\n'
[ "$unit" -eq 0 ] && echo "unit:        pass" || echo "unit:        FAIL"
[ "$integration" -eq 0 ] && echo "integration: pass" || echo "integration: FAIL"
[ "$unit" -eq 0 ] && [ "$integration" -eq 0 ]
