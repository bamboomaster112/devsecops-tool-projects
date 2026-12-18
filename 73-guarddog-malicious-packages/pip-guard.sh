#!/usr/bin/env bash
# pip-guard.sh <venv> <requirement or local sdist>: scan with GuardDog first, install only if it is not high risk.
# A sketch of a pre-install gate, for project 73: a real one sits in CI or in front of a package proxy.
set -uo pipefail
VENV="$1"; TARGET="$2"; HERE="$(cd "$(dirname "$0")" && pwd)"
GD="${GUARDDOG:-$HOME/.venvs/guarddog/bin/guarddog}"
WORK="$(mktemp -d)"; trap 'rm -rf "$WORK"' EXIT
if [ -f "$TARGET" ]; then
  FILE="$TARGET"; META=()
  [ -f "${TARGET%-*}.metadata.json" ] && META=(--metadata "${TARGET%-*}.metadata.json")
else
  # Scan exactly what pip would install: the wheel if there is one (no setup.py runs), else the sdist.
  "$VENV/bin/pip" download -q --no-deps -d "$WORK" "$TARGET" >/dev/null 2>&1 || { echo "pip-guard: could not download $TARGET"; exit 2; }
  FILE="$(ls "$WORK"/* | head -1)"; META=()
fi
"$GD" pypi scan "$FILE" ${SANDBOX:---no-sandbox} "${META[@]}" --output-format json > "$WORK/report.json" 2>/dev/null
read -r SCORE LABEL < <(python3 "$HERE/gd_report.py" "$WORK/report.json" --risk)
if [ "$LABEL" = high_risk ]; then
  echo "pip-guard: BLOCKED $(basename "$FILE"): GuardDog risk $SCORE ($LABEL)"
  exit 1
fi
echo "pip-guard: allowed $(basename "$FILE"): GuardDog risk $SCORE ($LABEL); installing"
"$VENV/bin/pip" install -q --no-deps "$FILE"
