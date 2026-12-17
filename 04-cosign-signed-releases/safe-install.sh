#!/usr/bin/env bash
# Client side: install kbx-tool from a download folder ONLY if
#   1. the manifest is signed by the publisher key we pinned,
#   2. every file matches the SHA-256 in that manifest, and
#   3. the version is newer than the one already installed (no rollback).
#   safe-install.sh <download-dir> <pinned-public-key> <install-dir>
# Exit codes: 0 installed, 10 bad signature, 11 file tampered, 12 rollback refused.
set -uo pipefail
dl="$1"; pub="$2"; dest="$3"
state="$dest/installed-version"

if ! cosign verify-blob --key "$pub" --bundle "$dl/manifest.json.bundle" \
      --insecure-ignore-tlog=true "$dl/manifest.json" >/dev/null 2>&1; then
  echo "    refused: manifest signature does not verify with the pinned publisher key"; exit 10
fi

if ! python3 - "$dl" <<'PY'
import hashlib, json, sys, pathlib
dl = pathlib.Path(sys.argv[1])
manifest = json.loads((dl / "manifest.json").read_text())
listed = set(manifest["files"])
present = {p.name for p in dl.iterdir()} - {"manifest.json", "manifest.json.bundle"}
bad = [n for n in sorted(listed | present)
       if n not in listed or not (dl / n).exists()
       or hashlib.sha256((dl / n).read_bytes()).hexdigest() != manifest["files"][n]]
if bad:
    print("    refused: these files do not match the signed manifest: " + ", ".join(bad))
    sys.exit(1)
PY
then exit 11; fi

new="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["version"])' "$dl/manifest.json")"
old="$(cat "$state" 2>/dev/null || echo 0)"
if [[ "$(printf '%s\n%s\n' "$old" "$new" | sort -V | tail -1)" != "$new" || "$old" == "$new" ]]; then
  echo "    refused: version $new is not newer than installed $old (rollback attempt?)"; exit 12
fi

sh "$dl/install.sh" "$dest" | sed 's/^/    /'
echo "$new" > "$state"
