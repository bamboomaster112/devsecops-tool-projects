#!/bin/sh
# Git pre-commit hook: run detect-secrets-hook on the staged files, against the team's baseline.
# Known findings (in .secrets.baseline) pass; any new secret stops the commit.
files=$(git diff --cached --name-only --diff-filter=ACM)
[ -z "$files" ] && exit 0
# shellcheck disable=SC2086
docker run --rm -v "$PWD:/src" -u "$(id -u):$(id -g)" -e HOME=/tmp "${DS_IMAGE:-kbx-detect-secrets:1.5.0}" \
  detect-secrets-hook --no-verify --baseline .secrets.baseline $files
