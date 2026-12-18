# 71 · Build Provenance You Can Verify

> A release file says nothing about where it came from. witness, an in-toto implementation, wraps each pipeline step, hashes what went in and what came out, records the command, the git state and the environment, and signs the record. A policy signed by the security team then says which steps must exist, which key must sign them, and what Rego rules their records must pass. This project builds a small Python app through two witnessed steps, verifies the result, and then tries five artifacts the pipeline did not make. witness rejects each, with the reason.

| | |
|---|---|
| Tool | witness v0.12.0 (in-toto attestations, DSSE envelopes, Rego policies), OpenSSL for ed25519 keys |
| Run | `./71-witness-build-provenance/run.sh` |
| Builds on | Practical DevSecOps CDP chapter 4.45; signed releases with Cosign in [project 04](../04-cosign-signed-releases) |
| Result | 11 checks |

## Did you know?

- in-toto came out of research at NYU (the USENIX Security 2019 paper) and graduated in the CNCF in 2025. It describes a supply chain as steps, who may perform each one, and what each step produced.
- A signature on a file proves who signed it. An attestation also says what happened: which command ran, on which commit, with which inputs, and what it produced. SLSA provenance is one kind of in-toto attestation.
- witness records environment variables in the attestation. This project runs each step with `env -i` and a short allowlist, so no token or key from the shell can end up in a signed, shareable record.
- The policy is itself signed, by a different key than the pipeline's. Changing what counts as a valid build needs the security team's key, not the CI system's.

## The idea

| Step | What happens |
|---|---|
| 0 | Two ed25519 keys made for the run (`ci` for the pipeline, `owner` for the policy), the app committed to git, and `policy.json` with steps `test` and `build` and three Rego rules, signed by `owner` |
| 1 | The pipeline: `witness run --step test` around the unit tests, `witness run --step build` around `python3 -m zipapp`; each writes a signed attestation |
| 2 | `witness verify` with the signed policy and the owner's public key: the pipeline's `dist/hello.pyz` passes |
| 3 | Five artifacts the pipeline did not make, each rejected: a laptop hotfix, a file changed after the build, an attacker's own key, an extra command in the build, and a build from uncommitted changes |
| 4 | The checks, including the reason witness gave for each rejection and that no variable from this shell is in any attestation |

## Files

- `app/`: the Python app (`src/__main__.py`, `src/greet.py`), its unit test and a `.gitignore`.
- `make_policy.py`: writes `policy.json`: the two steps, the `ci` key as the only functionary for both, and the Rego rules: the tests exited 0; the build ran exactly the release command and exited 0; git reports no modified files.
- `why.py`: turns `witness verify`'s log into one line of reason.
- `run.sh`: makes the keys, runs the pipeline and the five bad builds in a copy of the app under `out/`, verifies each artifact and keeps every attestation.

## Walkthrough

### Step 0: Keys and a signed policy

```rego
package commandrun.build

import rego.v1

expected := ["python3", "-m", "zipapp", "src", "-o", "dist/hello.pyz", "-p", "/usr/bin/env python3"]

deny contains msg if {
  input.cmd != expected
  msg := sprintf("unexpected build command: %v", [concat(" ", input.cmd)])
}
```

Each rule runs against one attestor's record: `commandrun` for the command and its exit code, `git` for the working tree. `witness policy check` validates the policy (6 checks passed) before `witness sign` wraps it in a DSSE envelope signed with `keys/owner`.

### Step 1: The pipeline

`dist/hello.pyz` prints `Hello, KodeBox! This build came from the pipeline.` The build attestation is a DSSE envelope of type `application/vnd.in-toto+json` with one signature, from the `ci` key. Inside:

| Part | What it records |
|---|---|
| Subjects | the commit hash and `dist/hello.pyz` with its SHA-256 |
| environment | OS, user and the 5 variables the pipeline allowed |
| git | commit `b5d5e51` on `main`, no paths that differ from it |
| material | 37 files hashed before the command ran |
| command-run | the exact command and exit code 0 |
| product | `dist/hello.pyz` |

### Step 2: The real release passes

`witness verify -p policy.signed.json -k owner.pub -f dist/hello.pyz` checks the policy's signature, finds attestations whose subjects include the artifact's SHA-256, checks that each required step is there and signed by a trusted key, and runs the Rego rules. PASS.

### Step 3: Five artifacts that are not the release

| Try | Why it is rejected |
|---|---|
| a) A hotfix committed and built on a laptop, copied to the release server | No attestation from the pipeline names this file's SHA-256 |
| b) The real release with one line appended | Same: the hash changed, so no attestation matches |
| c) An attacker with their own key runs both steps under witness | Step `build` is signed by a key the policy does not trust |
| d) The pipeline key, with an extra command in the build | Rego: `unexpected build command: sh -c python3 -m zipapp ... && echo extra` |
| e) The pipeline key and the right command, from a tree with an uncommitted change to `src/greet.py` | Rego: `built from uncommitted changes: src/greet.py (modified)` |

c) shows why the key matters; d) and e) show why the key alone is not enough: a stolen or misused pipeline key still has to produce a record that passes the rules.

## Results

- Signed attestations for every pipeline step, and a signed policy that says what a valid release is.
- One artifact verified and five rejected, each with a reason a person can act on.
- Under 10 seconds; keys, the policy and every attestation in `out/` (lab keys only).

## How this makes you safer

- An artifact built anywhere but the pipeline, or changed after it, fails verification before it is deployed.
- A stolen pipeline key is not enough on its own: the command and the git state are checked too.
- The record of how each release was built can be shared and checked later, by anyone with the public key.

## Try this next

1. Add a `product` rule that requires exactly one file in `dist/`, then build a second file in the same step.
2. Use `witness run --signer-fulcio-url` with Sigstore keyless signing instead of a key file, in a CI system that has OIDC.
3. Add the `sbom` attestor to the build step and require an SBOM in the policy.
4. Store the attestations in Archivista and let `witness verify` fetch them by the artifact's hash.
