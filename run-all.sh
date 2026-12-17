#!/usr/bin/env bash
# Run every project (or the ones you name) and print a summary table.
#   ./run-all.sh              all twelve
#   ./run-all.sh 03 08 12     only these
# Logs go to ~/kbx-tool-logs/<project>.log. Run it inside tmux: the whole set takes a while.
set -uo pipefail
ROOT="$(cd "$(dirname "$0")" && pwd)"
LOGS="$HOME/kbx-tool-logs"; mkdir -p "$LOGS"

projects=()
if (( $# )); then
  for n in "$@"; do projects+=("$(ls -d "$ROOT"/"$n"-*/ 2>/dev/null | head -1)"); done
else
  for d in "$ROOT"/[0-9][0-9]-*/; do projects+=("$d"); done
fi

printf '%-34s %-6s %8s  %s\n' project result time "checks"
total_start=$(date +%s); failed=0
for dir in "${projects[@]}"; do
  [[ -x "$dir/run.sh" ]] || continue
  name="$(basename "$dir")"; start=$(date +%s)
  if "$dir/run.sh" > "$LOGS/$name.log" 2>&1; then result=PASS; else result=FAIL; failed=$((failed + 1)); fi
  checks="$(grep -aoE '[0-9]+ passed, [0-9]+ failed' "$LOGS/$name.log" | tail -1)"
  printf '%-34s %-6s %7ss  %s\n' "$name" "$result" "$(( $(date +%s) - start ))" "${checks:-see log}"
done
echo "total $(( $(date +%s) - total_start ))s, $failed project(s) failed; logs in $LOGS"
(( failed == 0 ))
