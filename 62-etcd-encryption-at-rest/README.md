# 62 · Encrypt Secrets at Rest in etcd

> A Kubernetes Secret is base64 in the API, not encrypted, and etcd stores it as it arrives. This project reads a Secret straight out of etcd with `etcdctl` and finds the password as typed. It then gives the API server an EncryptionConfiguration with a new secretbox key, shows that existing Secrets stay in plain text until they are rewritten, rewrites them, and reads etcd again: ciphertext. Finally it rolls the change back in the only order that does not lock every Secret away.

| | |
|---|---|
| Tool | EncryptionConfiguration (`apiserver.config.k8s.io/v1`, secretbox provider), `etcdctl` in kind's etcd pod, kind 1.37 |
| Run | `./62-etcd-encryption-at-rest/run.sh` |
| Builds on | Practical DevSecOps CCNSE module 8; the static pod manifests from [project 58](../58-kube-bench-node) |
| Result | 8 checks |

## Did you know?

- Encryption at rest happens when a Secret is written. Turning it on changes nothing in etcd until each Secret is written again.
- The first provider in the list encrypts new writes; every provider in the list can decrypt. That is how keys rotate, and how you get back out safely.
- `identity` means "no encryption". Removing the config while Secrets are still encrypted leaves the API server unable to read them.
- secretbox (XSalsa20 and Poly1305) and aescbc keep the key in a file on the control plane node. A KMS v2 provider keeps it in an external key service instead, so a copy of the node's disk is not enough.

## The idea

| Step | What happens |
|---|---|
| 0 | `kbx62/db-creds` with a password generated for the run; `kubectl` shows it base64-encoded |
| 1 | `etcdctl get /registry/secrets/kbx62/db-creds`: the password is there in plain text |
| 2 | A new 32-byte key, an EncryptionConfiguration (secretbox first, identity second) on the node, and `--encryption-provider-config` on the API server |
| 3 | Right after the restart the old Secret is still plain text; after every Secret is rewritten, etcd holds `k8s:enc:secretbox:v1:key1:` and noise, and `kubectl` still returns the password |
| 4 | The rollback: identity first, rewrite, then remove the config and restore the original manifest |

## Files

- `run.sh`: everything happens on the kind node through `docker exec`: the key and config in `/etc/kubernetes/kbx62-enc` (mode 600), the API server manifest edited with a backup kept, and `etcdctl` run inside the etcd pod with etcd's own certificates. Each read of etcd is saved in `out/` with non-printable bytes replaced by dots.

## Walkthrough

### Step 0: A Secret

The password is made for this run (`kbx62-` and 16 random characters). `kubectl get secret -o jsonpath='{.data.password}'` prints it base64-encoded, which anyone can decode.

### Step 1: Straight from etcd

The API server stores objects under `/registry/<resource>/<namespace>/<name>` in a binary protobuf envelope that starts with `k8s`. The project asks etcd for that key directly. Among the printable characters are the Secret's name, its type and the password, exactly as typed. Anyone with etcd's client certificate, a copy of an etcd backup, or the node's disk has every Secret in the cluster.

### Step 2: Turn on encryption

```yaml
apiVersion: apiserver.config.k8s.io/v1
kind: EncryptionConfiguration
resources:
  - resources: ["secrets"]
    providers:
      - secretbox:
          keys:
            - name: key1
              secret: <32 random bytes, base64>
      - identity: {}
```

The project backs up the API server manifest, adds the flag, a read-only mount for the config folder and the volume behind it, and waits for the kubelet to restart the API server with the new flag.

### Step 3: Existing Secrets are still plain text

Right after the restart, `db-creds` is still readable in etcd: nothing has written it since. `kubectl get secrets -A -o json | kubectl replace -f -` writes every Secret back through the API server, and now the value in etcd starts with `k8s:enc:secretbox:v1:key1:` followed by ciphertext. A Secret created from now on is encrypted from the start. Through the API nothing changed: `kubectl` returns the same password.

### Step 4: Getting out safely

Removing the flag now would leave every encrypted Secret unreadable. The safe order is the same as for a key rotation:

1. Make `identity` the first provider and keep `secretbox` second, so new writes are plain text and old ones can still be read.
2. Restart the API server. It reads the config only at start, so the project moves the manifest out of the kubelet's folder and back.
3. Rewrite every Secret: etcd holds plain text again.
4. Only then restore the original manifest and delete the key and the config from the node.

The Secret is still readable through the API at the end, and later projects start from kind's defaults.

## Results

- The same etcd key read three times: plain text, still plain text after the restart, ciphertext after the rewrite.
- A rollback that never leaves a Secret unreadable.
- About 3 minutes, most of it waiting for the API server to restart.

## How this makes you safer

- An etcd backup or a stolen disk no longer gives away every Secret in the cluster.
- Knowing that only writes are encrypted avoids a false sense of safety after turning the flag on.
- The rollback order is the same as a key rotation, so you have practised both.

## Try this next

1. Rotate the key: add `key2` above `key1`, restart, rewrite every Secret, then remove `key1`.
2. Encrypt ConfigMaps too by adding `configmaps` to `resources`, and measure how long the rewrite takes.
3. Try `aescbc` and `aesgcm` and read why aesgcm needs a key rotation before 2^32 writes.
4. Read the cluster's own answer with `kubectl get --raw /metrics | grep apiserver_storage_transformation`.
