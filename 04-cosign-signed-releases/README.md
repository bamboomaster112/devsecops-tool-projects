# 04 · Cosign: never run an unsigned installer

> `curl https://example.com/install.sh | bash` trusts whoever controls that URL today. Here a
> publisher signs every release, a careful client verifies before running anything, and an
> attacker who owns the download server tries four tricks. None of them work.

**Tool:** Cosign v3.1.3 · **Time:** 25 minutes · **Run:** `./04-cosign-signed-releases/run.sh`

## Did you know?

- **Codecov, 2021:** an attacker modified Codecov's Bash Uploader script and, from 31 January
  to 1 April 2021, every CI job that downloaded it sent its environment variables (tokens,
  keys) to the attacker. A customer noticed because the script's checksum did not match.
- **Sigstore** (Cosign's project) launched on 9 March 2021 at the Linux Foundation, founded by
  Red Hat, Google and Purdue University, as "Let's Encrypt for code signing".
- Real releases sign their checksums: this box's Trivy 0.76.0 ships
  `trivy_0.76.0_checksums.txt.sigstore.json`, a keyless signature made by Trivy's GitHub
  Actions release workflow. Step 8 verifies it.

## The idea

| Who | What they do | Script |
|---|---|---|
| Publisher | builds `kbx-tool-<v>.tar.gz` and `install.sh`, writes `manifest.json` with every file's SHA-256 and the version, signs the manifest | `publish.sh` |
| Careful client | pins ONE thing, the publisher's `cosign.pub`; verifies the signature, then every hash, then refuses older versions | `safe-install.sh` |
| `curl \| sh` client | runs whatever `install.sh` it downloads | `naive-install.sh` |

| Attack on the download server | Careful client | `curl \| sh` |
|---|---|---|
| 1. Add one line to `install.sh` (Codecov style) | refused: hash mismatch | runs it |
| 2. Also rewrite the manifest to match | refused: bad signature | |
| 3. Re-sign with the attacker's own key | refused: not the pinned key | |
| 4. Serve the old, genuinely signed 1.0 (rollback) | refused: not newer | |

## How this makes you safer

- A compromised CDN, mirror or bucket can no longer change what your users run.
- Pinning the public key means a valid signature from **someone** is not enough.
- The version check closes the gap signatures leave open: signatures prove who and what,
  not when.
- Verifying your scanners' own releases (step 8) is how you notice a poisoned security tool.

## Notes on Cosign 3

Cosign 3 uploads signatures to the public Rekor log by default. For local lab keys the
scripts use an empty signing config (`cosign signing-config create`), so nothing leaves the
box, and verify with `--insecure-ignore-tlog=true`. In production prefer keyless signing in
CI (as Trivy does) or a KMS-held key.

## Run it

```bash
./04-cosign-signed-releases/run.sh
SKIP_REAL_RELEASE=1 ./04-cosign-signed-releases/run.sh     # without the download in step 8
```

## Try this next

1. Rotate the publisher key and ship the new public key inside a signed release.
2. Read about TUF (The Update Framework), which adds freshness and key rotation properly.
3. Verify another tool on this box the same way, for example the Kyverno CLI release
   (`checksums.txt.sigstore.json`).

## Sources

- [Codecov security update](https://about.codecov.io/security-update/) and [CISA alert](https://www.cisa.gov/news-events/alerts/2021/04/30/codecov-releases-new-detections-supply-chain-compromise)
- [Linux Foundation: sigstore announcement](https://www.linuxfoundation.org/press-release/linux-foundation-announces-free-sigstore-signing-service-to-confirm-origin-and-authenticity-of-software/)
- [Trivy supply chain advisory](https://github.com/aquasecurity/trivy/security/advisories/GHSA-69fq-xp46-6x23)
