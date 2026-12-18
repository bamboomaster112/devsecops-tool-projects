# 82 · Secure Delivery to Kubernetes: Scan, Sign, Attest, Admit, Watch

> The capstone of the Kubernetes sections. A small pipeline builds an image, gates it on Trivy, signs it and attaches the scan as a signed Cosign attestation. In the cluster, two admission controllers each answer one question: Gatekeeper asks whether the image comes from the company registry, and Sigstore policy-controller asks whether it carries the pipeline's signature and a signed scan. The scanned image runs; a Docker Hub image, a signed but unscanned build, an unsigned build and a moved tag are all refused. Then someone opens a shell in the running pod, and Falco, reading the API server's audit log, raises a CRITICAL alert with who did it.

| | |
|---|---|
| Tool | Trivy 0.77.0, Cosign 3 (`attest --type vuln`), OPA Gatekeeper 3.24.0, Sigstore policy-controller (Helm chart 0.10.8), Falco 0.45.2 with the k8saudit plugin 0.18.0, kind 1.37 |
| Run | `./82-secure-delivery-k8s/run.sh` |
| Builds on | Practical DevSecOps CCNSE modules 10 and 11; [project 64](../64-gatekeeper-rego) (the registry template), [project 66](../66-signed-images-only) (signatures at admission), [project 70](../70-falco-k8s-audit) (Falco on the audit log) |
| Result | 10 checks |

## Did you know?

- A signature says an image is unchanged since someone signed it. It says nothing about whether the image was scanned. An attestation is a signed statement about the image, here "this is what Trivy found", and policy-controller can require one next to the signature.
- policy-controller's `no-match-policy` decides what happens to images that no ClusterImagePolicy covers. This project sets it to `warn`, so a Docker Hub image is Gatekeeper's to judge, and the two controllers do not both answer for it.
- Admission control only sees pods being created. A shell opened in a running pod never goes through admission, but it does go through the API server, and so it is in the audit log.
- `kubectl exec` records the command in the audit event's request URI (`?command=sh&command=-c&...`), which is what the Falco rule reads.

## The idea

| Step | What happens |
|---|---|
| 0 | `registry:3` on the kind network as `registry.local:5000` (the company registry), `127.0.0.1:5082` for pushes, and a `hosts.toml` on the node |
| 1 | The pipeline: build `kbx82/app:1.0`, Trivy gate (no fixable CRITICAL), the full scan as a `cosign-vuln` predicate, then `cosign sign` and `cosign attest --type vuln` with the pipeline's key |
| 2 | Gatekeeper with project 64's `KbxAllowedRegistries` template (only `registry.local:5000/kbx82/` in `kbx82`), and policy-controller with a ClusterImagePolicy that needs the signature and a `vuln` attestation |
| 3 | A Deployment with 1.0 runs; `alpine:3.22` from Docker Hub, 1.1 (signed, not scanned), 1.2 (unsigned) and 1.0 after 1.2 was pushed under its tag are all refused |
| 4 | `kubectl exec` runs `sh` in the app's pod; Falco reads the audit log from the start of the step and raises `KBX Shell In A Delivered App` |

## Files

- `app.Dockerfile`: the delivered app, Alpine with a non-root user (uid 10001) and a heartbeat loop. The `VERSION` build argument gives each build its own digest.
- `constraint.yaml`: the Gatekeeper constraint: in namespaces labelled `kbx82-delivery=on`, pod images must start with `registry.local:5000/kbx82/`. It uses the template from project 64.
- `deploy.yaml`: the Deployment, with no service account token, `runAsNonRoot`, seccomp `RuntimeDefault`, no privilege escalation and all capabilities dropped. `run.sh` fills in the image.
- `falco.yaml`: Falco with no kernel driver; the k8saudit plugin reads the saved audit log (with `useAsync: false`, see project 70), and every matching rule at NOTICE or above raises an alert.
- `kbx82_rules.yaml`: one rule, `KBX Shell In A Delivered App`: `exec` or `attach` with a shell as the command in `kbx82`, CRITICAL, with the user and the source IP.
- `run.sh`: the whole project. The key pair, the Trivy output and predicate, the generated ClusterImagePolicy, the Cosign and Helm logs, the audit window and the alerts go to `out/`. Everything it installs is removed at the end.

## Walkthrough

### Step 0: The company registry

The same pattern as project 66: the registry joins the `kind` network as `registry.local`, the node gets a `hosts.toml` for plain HTTP, and the KodeBox pushes to `127.0.0.1:5082`.

### Step 1: The pipeline

```bash
trivy image --severity CRITICAL --ignore-unfixed --exit-code 1 localhost:5082/kbx82/app:1.0   # the gate
trivy image --format cosign-vuln -o out/vuln-1.0.json localhost:5082/kbx82/app:1.0       # the evidence
cosign sign   --key out/cosign.key ... localhost:5082/kbx82/app@sha256:d56d356d...
cosign attest --key out/cosign.key --type vuln --predicate out/vuln-1.0.json ... localhost:5082/kbx82/app@sha256:d56d356d...
```

The gate passes (exit 0). The predicate records the scanner (`pkg:github/aquasecurity/trivy@0.77.0`) and its findings. The registry now holds an `att` tag and a `sig` tag next to the image, and `cosign verify` and `cosign verify-attestation --type vuln` both succeed with the public key. Signing and attesting use the classic layout and skip the public transparency log, as in project 66.

### Step 2: Two admission controllers

Gatekeeper and policy-controller are installed with Helm. Gatekeeper gets the `KbxAllowedRegistries` template from project 64 and a constraint for `kbx82`. policy-controller gets this policy (the public key is filled in by `run.sh`):

```yaml
spec:
  images:
    - glob: "registry.local:5000/kbx82/**"
  authorities:
    - name: pipeline
      key:
        data: |
          -----BEGIN PUBLIC KEY-----
          ...
      attestations:
        - name: scanned
          predicateType: vuln
```

The API server prints a warning that `vuln` is not a URI. policy-controller accepts the short names Cosign uses (`vuln`, `slsaprovenance`, ...) and maps them to the full predicate type, and step 3 shows the attestation check working.

### Step 3: What gets in

| Image | Answer |
|---|---|
| `registry.local:5000/kbx82/app:1.0` (signed, scanned) | The Deployment becomes ready; the pod runs `@sha256:d56d356d...` |
| `docker.io/library/alpine:3.22` | policy-controller warns that no policy matches; Gatekeeper refuses it |
| `kbx82/app:1.1` (signed, no attestation) | policy-controller: `failed policy: kbx82-signed-and-scanned` |
| `kbx82/app:1.2` (neither) | policy-controller: the same |
| `kbx82/app:1.0` after 1.2 was pushed under its tag | policy-controller: the tag now resolves to 1.2's digest, which has neither |

The running pod is not affected by the moved tag: it was pinned to the verified digest when it was admitted.

### Step 4: At runtime

Someone runs `kubectl exec <pod> -- sh -c 'id; head -2 /etc/passwd'`. The pod answers as uid 10001. The project copies the audit log events written since the start of the step out of the node and runs Falco over them in a container with no network:

```text
Notice    Attach/Exec to pod (user=kubernetes-admin pod=app-... resource=pods ns=kbx82 action=exec command=sh)
Critical  Shell in a delivered app (user=kubernetes-admin pod=app-... ns=kbx82 command=sh source=172.18.0.1)
```

The first alert is the upstream rule; the second is this project's rule, which knows that nobody should need a shell in this namespace.

## Results

- The scanned, signed image runs; four other images are refused, each by the controller whose question it fails.
- A CRITICAL alert names who opened the shell, in which pod, and from where.
- About 8 minutes, most of it the two Helm installs.

## How this makes you safer

- Three separate questions (where from, unchanged, scanned) are each checked by a control that can only answer that one, so a gap in one does not open the others.
- A pushed or moved tag cannot replace what runs, and an image that skipped the scan cannot start.
- What admission cannot see, a shell in a running pod, still leaves a trail that raises an alert.

## Try this next

1. Make the policy check the content of the attestation, not just its presence: policy-controller can run a CUE or Rego policy over the predicate, for example "no CRITICAL findings".
2. Add a SLSA provenance attestation from [project 71](../71-witness-build-provenance)'s ideas and require it too.
3. Send the Falco alerts to the backlog from [project 78](../78-one-backlog-sarif-epss-kev) or to a chat channel with Falcosidekick.
4. Replace `kubectl exec` with an ephemeral debug container (`kubectl debug`) and extend the rule to catch it.
