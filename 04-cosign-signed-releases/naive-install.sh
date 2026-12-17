#!/usr/bin/env bash
# The "curl | sh" way: run whatever install.sh the download server hands you.
#   naive-install.sh <download-dir> <install-dir>
set -uo pipefail
sh "$1/install.sh" "$2" | sed 's/^/    /'
