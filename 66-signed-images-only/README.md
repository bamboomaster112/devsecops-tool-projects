# 66 · Only Signed Images Run: Cosign and Sigstore policy-controller

> Signing an image is half the job; the other half is a cluster that refuses anything unsigned. This project builds two tiny images, signs one with a Cosign key and pushes both to a local registry. Sigstore policy-controller, an admission webhook, then checks every pod in an opted-in namespace against the public key. The signed image starts, the unsigned one is rejected, and so is the unsigned build pushed under the signed image's tag, because a signature belongs to a digest and not to a tag.

| | |
|---|---|
| Tool | Cosign 3 (classic `.sig` layout), Sigstore policy-controller (Helm chart 0.10.8), registry 3, kind 1.37 |
| Run | `./66-signed-images-only/run.sh` |
| Builds on | Practical DevSecOps CCNSE module 10; registry and image policy from [project 64](../64-gatekeeper-rego) |
| Result | 7 checks |

## Did you know?

- policy-controller resolves each image to a digest before it checks anything, and the pod is stored with that digest. The node then pulls exactly the image that was verified, even if the tag moves a second later.
- A Cosign signature is an OCI artifact in the same repository as the image, under the tag `sha256-<digest>.sig`. Copy an image without its `.sig` tag and the signature is gone.
- policy-controller only looks at namespaces labelled `policy.sigstore.dev/include=true`. A namespace without the label is not checked at all, so the label belongs in your namespace template.
- A key authority without a `ctlog` section checks the signature against the key only. That suits a private key whose signatures were never sent to the public transparency log.

## The idea

| Step | What happens |
|---|---|
| 0 | `registry:3` on the kind network as `registry.local:5000` (the cluster's view) and on `127.0.0.1:5066` (where the project pushes); containerd gets a `hosts.toml` for plain HTTP |
| 1 | Two builds, `kbx66/app:signed` and `kbx66/app:unsigned`; a new key pair; the signed one is signed by digest, and Cosign verifies one and not the other |
| 2 | policy-controller installed with Helm; namespace `kbx66` opted in; a ClusterImagePolicy for `registry.local:5000/kbx66/**` with the public key |
| 3 | `kubectl run` with each image: the signed pod starts with its tag replaced by the verified digest, the unsigned one is denied |
| 4 | The unsigned build is pushed as `kbx66/app:signed`; the same `kubectl run` is now denied |

## Files

- `run.sh`: the whole project. It writes the key pair (`cosign.key`, `cosign.pub`), the signing log and the generated `policy.yaml` to `out/`, and removes the registry, the namespaces, policy-controller and the node's `hosts.toml` at the end. The private key and its password are made for this run only.

## Walkthrough

### Step 0: A registry the cluster can pull from

The registry container joins the `kind` Docker network with the alias `registry.local`, so the node reaches it as `registry.local:5000`, and publishes port 5000 on `127.0.0.1:5066` for pushes from the KodeBox. Registries whose names end in `.local` are treated as plain HTTP by Cosign and policy-controller. containerd on the node needs to be told the same, with a `hosts.toml` under `/etc/containerd/certs.d/registry.local:5000/`.

### Step 1: Build, push and sign

Each build is `alpine:3.22` with a different version label, so the two images have different digests. `cosign generate-key-pair` writes a key pair with a random password, and `cosign sign` signs the signed image by digest:

```bash
cosign sign --yes --key out/cosign.key --new-bundle-format=false \
  --use-signing-config=false --tlog-upload=false localhost:5066/kbx66/app@sha256:<digest>
```

`--new-bundle-format=false` keeps Cosign 3's classic layout, a `.sig` tag next to the image, which policy-controller reads. `--tlog-upload=false` keeps the lab key's signature out of the public Rekor log. The registry's tag list now shows `sha256-<digest>.sig`. `cosign verify` with the public key succeeds for the signed digest and fails for the unsigned one.

### Step 2: The admission policy

policy-controller is installed in `cosign-system` with Helm. The namespace `kbx66` gets the opt-in label, and the policy says that any image under `registry.local:5000/kbx66/` needs a signature from this key:

```yaml
apiVersion: policy.sigstore.dev/v1beta1
kind: ClusterImagePolicy
metadata:
  name: kbx66-signed
spec:
  images:
    - glob: "registry.local:5000/kbx66/**"
  authorities:
    - key:
        data: |
          -----BEGIN PUBLIC KEY-----
          ...
```

### Step 3: Admission

`kubectl run signed --image=registry.local:5000/kbx66/app:signed` is created and the pod becomes Ready. The stored pod spec shows `app:signed@sha256:<digest of the signed build>`: policy-controller rewrote the tag to the digest it verified. `kubectl run unsigned` gets `admission webhook "policy.sigstore.dev" denied the request: validation failed: failed policy: kbx66-signed`, and no pod exists.

### Step 4: A moved tag

Someone pushes the unsigned build under the `signed` tag. The tag now points to the unsigned digest, which has no signature, so the same `kubectl run` that worked a minute ago is denied with the same message. The signature never followed the tag.

## Results

- The signed image runs, pinned to its verified digest.
- The unsigned image and the moved tag are both denied at admission.
- One to two minutes once the cluster is up, most of it the Helm install.

## How this makes you safer

- Only images that went through your signing step can start, so an image pushed straight to the registry, or a tag someone moved, does not run.
- Pods are pinned to the verified digest, so what was checked is what runs.
- The policy names the key, so a signature from any other key, even a valid one, is not enough.

## Try this next

1. Add a second authority with keyless signing (an OIDC identity and issuer) and require either one.
2. Set the policy's `mode: warn` and compare what `kubectl run` prints with `enforce`.
3. Sign with the new bundle format and see what policy-controller says; then check which release reads it.
4. Combine this with a vulnerability attestation, as in [project 82](../82-secure-delivery-k8s), so an image needs both a signature and a passing scan.
