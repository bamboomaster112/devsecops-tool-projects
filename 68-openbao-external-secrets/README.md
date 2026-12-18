# 68 · OpenBao and External Secrets Operator

> The password lives in OpenBao, not in Git and not typed into the cluster. External Secrets Operator (ESO) logs in to OpenBao as a Kubernetes service account, reads the one path its policy allows, and keeps a Kubernetes Secret in step. When the password is rotated in OpenBao, the Secret follows within seconds and the file mounted in the running pod follows a minute later, with no redeploy. An environment variable does not, and a path outside the policy is refused.

| | |
|---|---|
| Tool | OpenBao 2.7.4 (dev mode), External Secrets Operator 2.15.0 (Helm chart), kind 1.37 |
| Run | `./68-openbao-external-secrets/run.sh` |
| Builds on | Practical DevSecOps CCNSE module 8; the Git-side answer in [project 67](../67-secrets-in-git) |
| Result | 7 checks |

## Did you know?

- OpenBao is the open-source fork of HashiCorp Vault, run under the Linux Foundation since Vault moved to the Business Source License. Its API is the same, so ESO's `vault` provider talks to it unchanged.
- With the Kubernetes auth method, ESO sends a short-lived token for its service account and OpenBao checks it with the cluster's TokenReview API. No OpenBao credential is stored in the cluster.
- The kubelet updates a mounted Secret in place, on its own sync period plus a cache delay, typically within one to two minutes. Environment variables are set when the container starts and never change.
- A Secret mounted with `subPath` is never updated at all.

## The idea

| Step | What happens |
|---|---|
| 0 | OpenBao in dev mode in `kbx68-bao` (in memory, root token in a Secret, lab only), ESO in `external-secrets` |
| 1 | `secret/kbx68/db` gets a password made for the run; a policy allows reading `secret/data/kbx68/*` only; a role maps service account `eso-reader` in `kbx68` to that policy |
| 2 | A SecretStore that logs in as `eso-reader` and an ExternalSecret that refreshes every 10 seconds; the Secret `db-creds` appears and the app reads it as a file and as an env var |
| 3 | The password is rotated in OpenBao only: the Secret follows in seconds, the file in the pod about a minute later, same pod, no restart; the env var keeps the old value |
| 4 | An ExternalSecret for `secret/kbx68-admin/db` through the same store: OpenBao answers 403, no Secret is created |

## Files

- `openbao.yaml`: OpenBao 2.7.4 in dev mode, listening on 8200 inside the cluster, with the root token taken from a Secret.
- `sync.yaml`: the `eso-reader` ServiceAccount, the SecretStore `openbao` (Kubernetes auth, role `kbx68-app`, KV v2 at `secret`) and the ExternalSecret `db-creds`.
- `app.yaml`: a pod that prints the password from the mounted file and from the environment every 3 seconds, with no service account token of its own.
- `run.sh`: configures OpenBao with its own CLI inside the pod, installs ESO with Helm, times the rotation, and removes OpenBao, ESO and both namespaces at the end.

## Walkthrough

### Step 1: The secret and its policy

```hcl
path "secret/data/kbx68/*" {
  capabilities = ["read"]
}
```

KV version 2 stores data under `secret/data/...`, which is why the policy names that path. The role `kbx68-app` binds the policy to one service account in one namespace, with a 10-minute token TTL. A second secret, `secret/kbx68-admin/db`, sits right next to it, outside the policy.

### Step 2: The sync

The SecretStore reports `store validated` once ESO has logged in. The ExternalSecret reports `secret synced`, and `db-creds` holds the password from OpenBao. The app pod mounts `db-creds` as a file and also reads it into `DB_PASSWORD`. Both show the same value.

### Step 3: Rotation, timed on the KodeBox

| What | When |
|---|---|
| New password written to `secret/kbx68/db` (version 2) | 0 s |
| Kubernetes Secret updated by ESO | 3 s |
| Mounted file in the running pod updated | 69 s |
| Environment variable | never, until the pod restarts |

The pod is the same one, with 0 restarts. Apps that read the file on each use pick up a rotated password on their own. Apps that read it once at start need a restart, which is what tools like Reloader automate.

### Step 4: Least privilege in OpenBao

A second ExternalSecret asks for `secret/kbx68-admin/db` through the same SecretStore. ESO's status says `could not get secret data from provider`, its log shows OpenBao's `Code: 403`, and no Secret is created. Giving a namespace a SecretStore does not give it all of OpenBao.

## Results

- A password that exists only in OpenBao, synced into the cluster and rotated without a deploy.
- Measured delays on the KodeBox: 3 seconds to the Secret, 70 to 90 seconds to the file in the pod.
- About 4 to 5 minutes, most of it installing ESO and waiting for the kubelet.

## How this makes you safer

- Secrets are managed and audited in one place, and rotating one does not mean a change in every repository.
- No long-lived credential for the secret store sits in the cluster: ESO proves who it is with a short-lived service account token.
- A policy per path keeps one team's SecretStore from reading another team's secrets.

## Try this next

1. Use a ClusterSecretStore with a `namespaceSelector` and see how the blast radius changes.
2. Run OpenBao with integrated storage and auto-unseal instead of dev mode, and restart it to see that secrets survive.
3. Add OpenBao's database secrets engine and let ESO sync a credential that OpenBao creates and expires on its own.
4. Mount the same Secret with `subPath` and confirm that the file never updates.
