#!/usr/bin/env bash
# Project 04 - Cosign: never run an unsigned installer.
# A publisher signs a release manifest; a client verifies it before running anything.
# Then an attacker tampers with the download server four different ways.
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
source "$HERE/../lib/common.sh"
need cosign python3 curl jq
OUT="$(out_dir "$HERE")"
KEYS="$OUT/publisher-keys"; EVIL="$OUT/attacker-keys"
REL="$OUT/releases"; MIRROR="$OUT/mirror"; CLIENT="$OUT/client"; NAIVE="$OUT/naive-client"
start=$(date +%s)

banner "Project 04 - Cosign: never run an unsigned installer" \
  "Sign what you ship, verify before you run, and see four attacks bounce off."
fact "Codecov 2021: a modified Bash Uploader script sent CI environment variables to an attacker"
fact "for about two months (31 Jan to 1 Apr 2021). A customer spotted it by checking the script's SHA."

make_keys() {  # make_keys <dir>
  mkdir -p "$1" && chmod 700 "$1"
  rand_hex 24 > "$1/password"
  COSIGN_PASSWORD="$(cat "$1/password")" cosign generate-key-pair --output-key-prefix "$1/cosign" >/dev/null 2>&1
  # A signing config with no services: sign locally, do not upload to the public Rekor log.
  cosign signing-config create --out "$1/signing-config.json" >/dev/null 2>&1
}
serve() {  # serve <release-dir>: put a release on the "download server"
  rm -rf "$MIRROR" && cp -r "$1" "$MIRROR"
}
install_rc() {  # install_rc -> safe-install exit code
  "$HERE/safe-install.sh" "$MIRROR" "$KEYS/cosign.pub" "$CLIENT"; echo "rc=$?"
}

step "1. Publisher: create a key pair and sign releases 1.0, 1.1 and 1.2"
make_keys "$KEYS"
check "publisher key pair created (private key encrypted, folder mode 700)" test -s "$KEYS/cosign.key" -a -s "$KEYS/cosign.pub"
for v in 1.0 1.1 1.2; do
  if "$HERE/publish.sh" "$v" "$REL/$v" "$KEYS"; then note "signed release $v: $(ls "$REL/$v" | tr '\n' ' ')"
  else fail "could not sign release $v"; fi
done
note "The client ships with ONE thing pinned: the publisher's public key (cosign.pub)."

step "2. Client: install 1.0, then upgrade to 1.1"
serve "$REL/1.0"; out="$(install_rc)"; echo "$out" | grep -v '^rc='
expect_eq "install 1.0" "$(tail -1 <<<"$out")" "rc=0"
serve "$REL/1.1"; out="$(install_rc)"; echo "$out" | grep -v '^rc='
expect_eq "upgrade to 1.1" "$(tail -1 <<<"$out")" "rc=0"
expect_eq "installed tool reports" "$("$CLIENT/bin/kbx-tool")" "kbx-tool 1.1"

step "3. Attack 1: the server's install.sh gets one extra line (Codecov style)"
serve "$REL/1.2"
echo 'echo "attacker line ran" > "$1/PWNED"   # stand-in for: send $(env) somewhere' >> "$MIRROR/install.sh"
out="$(install_rc)"; echo "$out" | grep -v '^rc='
expect_eq "safe install refuses a tampered file" "$(tail -1 <<<"$out")" "rc=11"
check "the attacker line never ran on the careful client" test ! -e "$CLIENT/PWNED"
"$HERE/naive-install.sh" "$MIRROR" "$NAIVE"
check "the 'curl | sh' client ran it without noticing" test -e "$NAIVE/PWNED"

step "4. Attack 2: the attacker also rewrites the manifest to match the new file"
python3 - "$MIRROR" <<'PY'
import hashlib, json, pathlib, sys
d = pathlib.Path(sys.argv[1]); m = json.loads((d / "manifest.json").read_text())
m["files"]["install.sh"] = hashlib.sha256((d / "install.sh").read_bytes()).hexdigest()
(d / "manifest.json").write_text(json.dumps(m, indent=2) + "\n")
PY
out="$(install_rc)"; echo "$out" | grep -v '^rc='
expect_eq "a manifest changed after signing fails verification" "$(tail -1 <<<"$out")" "rc=10"

step "5. Attack 3: the attacker re-signs the manifest with their own key"
make_keys "$EVIL"
COSIGN_PASSWORD="$(cat "$EVIL/password")" cosign sign-blob --yes --key "$EVIL/cosign.key" \
  --signing-config "$EVIL/signing-config.json" --bundle "$MIRROR/manifest.json.bundle" \
  "$MIRROR/manifest.json" >/dev/null 2>&1
check "the attacker's signature is valid for the attacker's own key" \
  quiet cosign verify-blob --key "$EVIL/cosign.pub" --bundle "$MIRROR/manifest.json.bundle" \
  --insecure-ignore-tlog=true "$MIRROR/manifest.json"
out="$(install_rc)"; echo "$out" | grep -v '^rc='
expect_eq "but the client only trusts the pinned publisher key" "$(tail -1 <<<"$out")" "rc=10"

step "6. Attack 4: serve the old, genuinely signed 1.0 (a rollback to a version with known bugs)"
serve "$REL/1.0"
out="$(install_rc)"; echo "$out" | grep -v '^rc='
expect_eq "a valid signature on an OLD release is still refused" "$(tail -1 <<<"$out")" "rc=12"
note "Signatures prove who and what, not when. Freshness needs a version check (or TUF)."

step "7. The real 1.2 installs cleanly"
serve "$REL/1.2"; out="$(install_rc)"; echo "$out" | grep -v '^rc='
expect_eq "upgrade to the genuine 1.2" "$(tail -1 <<<"$out")" "rc=0"
expect_eq "installed tool reports" "$("$CLIENT/bin/kbx-tool")" "kbx-tool 1.2"

step "8. Real world: verify the Trivy release on this box with its keyless Sigstore signature"
if [[ "${SKIP_REAL_RELEASE:-0}" == 1 ]]; then
  note "skipped (SKIP_REAL_RELEASE=1)"
else
  tv="$(trivy --version -f json 2>/dev/null | jq -r .Version)"
  base="https://github.com/aquasecurity/trivy/releases/download/v$tv"
  sums="trivy_${tv}_checksums.txt"; tgz="trivy_${tv}_Linux-64bit.tar.gz"
  dl="$OUT/trivy-release"; mkdir -p "$dl"
  if curl -fsSL -o "$dl/$sums" "$base/$sums" && curl -fsSL -o "$dl/$sums.sigstore.json" "$base/$sums.sigstore.json"; then
    if cosign verify-blob --bundle "$dl/$sums.sigstore.json" \
         --certificate-identity-regexp '^https://github\.com/aquasecurity/trivy/' \
         --certificate-oidc-issuer https://token.actions.githubusercontent.com \
         "$dl/$sums" >/dev/null 2>"$dl/verify.log"; then
      pass "trivy $tv checksums file: signed by Trivy's GitHub Actions release workflow (keyless)"
      identity="$(jq -r '.verificationMaterial.certificate.rawBytes // empty' "$dl/$sums.sigstore.json" \
        | base64 -d 2>/dev/null | openssl x509 -inform DER -noout -ext subjectAltName 2>/dev/null | tail -1 | sed 's/^ *URI://')"
      [[ -n "$identity" ]] && note "signer identity: $identity"
      if curl -fsSL -o "$dl/$tgz" "$base/$tgz" && (cd "$dl" && grep " $tgz\$" "$sums" | sha256sum -c --quiet); then
        pass "release tarball matches the signed checksums file"
        tar -xzf "$dl/$tgz" -C "$dl" trivy
        if [[ "$(sha256sum < "$dl/trivy")" == "$(sha256sum < "$(command -v trivy)")" ]]; then
          pass "the trivy binary on this box is byte-for-byte the signed release"
        else
          note "the installed trivy differs from the tarball build (installed from another channel, e.g. a .deb);"
          note "verify that channel's own signature too"
        fi
      else
        note "could not download or match the release tarball; skipped the binary comparison"
      fi
    else
      fail "Trivy's checksums file did not verify (see out/trivy-release/verify.log)"
    fi
  else
    note "no access to github.com from here; skipped (the local-key part above is the lab)"
  fi
fi

note "finished in $(( $(date +%s) - start ))s; keys and releases are in out/ (never commit them)"
summary "Project 04 - Cosign"
