#!/usr/bin/env bash
# Refresh the Trivy and Grype vulnerability databases once, up front.
# Grype refuses a database older than 5 days, so on a box that has been idle for a while
# the first scan would otherwise stop to download about 1 GB. Run this inside tmux.
set -euo pipefail
start=$(date +%s)
echo "==> Trivy vulnerability DB";  trivy image --download-db-only --quiet
echo "==> Trivy Java DB (for .jar files)"; trivy image --download-java-db-only --quiet
echo "==> Grype DB"; grype db update
grype db status | sed 's/^/    /'
echo "Done in $(( $(date +%s) - start ))s"
