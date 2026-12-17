#!/usr/bin/env bash
# Publisher side: build release <version> of "kbx-tool", write a manifest with the SHA-256
# of every file, and sign the manifest with the publisher's Cosign key.
#   publish.sh <version> <release-dir> <key-dir>
set -euo pipefail
version="$1"; rel="$2"; keys="$3"
mkdir -p "$rel"
work="$(mktemp -d)"; trap 'rm -rf "$work"' EXIT

# The "product": a tiny CLI that prints its version.
mkdir -p "$work/kbx-tool"
printf '#!/bin/sh\necho "kbx-tool %s"\n' "$version" > "$work/kbx-tool/kbx-tool"
chmod +x "$work/kbx-tool/kbx-tool"
tar -C "$work" -czf "$rel/kbx-tool-$version.tar.gz" kbx-tool

# The installer people are told to run. It only unpacks into the folder it is given.
cat > "$rel/install.sh" <<'INSTALL'
#!/bin/sh
# kbx-tool installer: unpacks the release tarball into $1/bin
set -eu
dest="$1"; here="$(cd "$(dirname "$0")" && pwd)"
mkdir -p "$dest/bin"
tar -xzf "$here"/kbx-tool-*.tar.gz -C "$dest/bin" --strip-components=1
echo "installed $("$dest/bin/kbx-tool")"
INSTALL

# The manifest says what this release is; the signature says who said so.
python3 - "$rel" "$version" > "$rel/manifest.json" <<'PY'
import hashlib, json, sys, pathlib
rel, version = pathlib.Path(sys.argv[1]), sys.argv[2]
files = {p.name: hashlib.sha256(p.read_bytes()).hexdigest()
         for p in sorted(rel.iterdir()) if p.name not in {"manifest.json", "manifest.json.bundle"}}
print(json.dumps({"name": "kbx-tool", "version": version, "files": files}, indent=2))
PY

COSIGN_PASSWORD="$(cat "$keys/password")" cosign sign-blob --yes \
  --key "$keys/cosign.key" --signing-config "$keys/signing-config.json" \
  --bundle "$rel/manifest.json.bundle" "$rel/manifest.json" >/dev/null 2>"$work/sign.log" \
  || { cat "$work/sign.log" >&2; exit 1; }
