#!/usr/bin/env bash
# Record each project's real terminal output, with colours, for the lab documents.
#   ./setup/record-screens.sh 13 14 15      -> ~/kbx-screens/<project>.log (raw terminal output)
# Each log starts with the project's file list, then the run itself. Page breaks are marked
# (KBX_SCREENS=1), so a renderer can cut the log into one picture per step. Run it inside tmux
# with a fixed size, for example:  tmux new -d -s rec -x 121 -y 40 './setup/record-screens.sh 13 14'
set -uo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
DEST="$HOME/kbx-screens"; mkdir -p "$DEST"
for n in "$@"; do
  dir="$(ls -d "$ROOT"/"$n"-*/ 2>/dev/null | head -1)"; [[ -n "$dir" ]] || { echo "no project $n"; continue; }
  name="$(basename "$dir")"
  script -q -e -c "cd '$ROOT' && clear && printf '\$ find $name -type f -not -path \"*/out/*\" | sort\n' \
    && find '$name' -type f -not -path '*/out/*' | sort && printf '\n@@KBX-PAGE@@\n' \
    && printf '\$ ./$name/run.sh\n' && KBX_SCREENS=1 './$name/run.sh'" "$DEST/$name.log" >/dev/null
  printf '%-34s exit %s, %s bytes\n' "$name" "$?" "$(wc -c < "$DEST/$name.log")"
done
