# 65 · Built-in Guardrails: Pod Security Admission and CEL Policies

> Kubernetes now ships two kinds of guardrails that need no add-on. Pod Security Admission checks pods against three standard levels, set with one label per namespace. ValidatingAdmissionPolicy runs rules written in CEL inside the API server itself, with no webhook to deploy or keep alive. This project rolls the restricted level out the careful way, warn first, then baseline, then a dry run before restricted, and adds two CEL rules for things Pod Security does not cover: `:latest` images and NodePort Services.

| | |
|---|---|
| Tool | Pod Security Admission, ValidatingAdmissionPolicy (`admissionregistration.k8s.io/v1`), kind 1.37 |
| Run | `./65-psa-and-cel-policies/run.sh` |
| Builds on | Practical DevSecOps CCNSE module 7; compare with the Rego policies in [project 64](../64-gatekeeper-rego) |
| Result | 8 checks |

## Did you know?

- Pod Security has three modes, each its own label: `enforce` rejects the pod, `audit` writes an annotation into the audit log, `warn` shows the user a warning. A namespace can enforce baseline and warn about restricted at the same time.
- Enforcement applies to pods. A Deployment that breaks the level is still created; its ReplicaSet then fails to create pods, and the reason is only in the events.
- `kubectl label --dry-run=server` on a namespace lists the running pods that would break the new level, before you switch.
- ValidatingAdmissionPolicy is GA since Kubernetes 1.30. CEL expressions are checked for cost when the policy is created, so a rule cannot slow the API server down without limit.

## The idea

| Step | What happens |
|---|---|
| 0 | Namespace `kbx65`; the three levels: privileged, baseline, restricted |
| 1 | `warn=restricted`: the `shop` Deployment is created, and every gap to restricted comes back as a warning |
| 2 | `enforce=baseline`: a privileged pod in the host PID namespace is rejected |
| 3 | A server-side dry run of `enforce=restricted` names the running pod that would break; after the switch, a restart cannot create pods until the Deployment is fixed |
| 4 | Two CEL policies: a Deployment with `:latest` is denied, a NodePort Service is denied, a ClusterIP Service is created |

## Files

- `app.yaml`: the `shop` Deployment as most teams write it, with no securityContext.
- `app-restricted.yaml`: the same Deployment with `runAsNonRoot`, `seccompProfile: RuntimeDefault`, `allowPrivilegeEscalation: false` and every capability dropped.
- `privileged-pod.yaml`: a `debug-node` pod with `hostPID` and `privileged: true`.
- `cel-policies.yaml`: the ValidatingAdmissionPolicies `kbx65-no-latest-tag` and `kbx65-no-nodeport`, and a binding for each that denies in `kbx65`.
- `run.sh`: sets the labels step by step, keeps each answer from the API server in `out/`, and wraps it for reading.

## Walkthrough

### Step 1: Warn first

With only `warn=restricted` on the namespace, `kubectl apply -f app.yaml` succeeds and prints what restricted would refuse: `allowPrivilegeEscalation != false`, unrestricted capabilities, `runAsNonRoot != true` and no seccomp profile. The warning goes to whoever applied the manifest, so teams find out before anything breaks.

### Step 2: Enforce baseline now

Baseline blocks the known ways to escalate: host namespaces, privileged containers, hostPath volumes, added capabilities beyond a small set. It does not break ordinary apps, so it can be enforced at once. The privileged `debug-node` pod is refused for `hostPID=true` and `privileged`.

### Step 3: Restricted, checked before the switch

`kubectl label namespace kbx65 pod-security.kubernetes.io/enforce=restricted --dry-run=server` answers with the running `shop` pod and its four gaps. After the real switch nothing stops: the running pod keeps running. A `rollout restart` shows the problem: the new ReplicaSet's pods are forbidden, and the reason appears only as a `FailedCreate` event. Applying `app-restricted.yaml` fixes it, and the new pod runs.

### Step 4: CEL for what Pod Security does not cover

```yaml
validations:
  - expression: >-
      object.spec.template.spec.containers.all(c,
        c.image.contains('@sha256:') || (c.image.contains(':') && !c.image.endsWith(':latest')))
    messageExpression: >-
      'every image needs a version tag or a digest, not latest or nothing: ' +
      object.spec.template.spec.containers.map(c, c.image).join(', ')
```

| Request | Result |
|---|---|
| Deployment with `registry.k8s.io/pause:latest` | Denied by `kbx65-no-latest-tag`, with the image in the message |
| NodePort Service | Denied by `kbx65-no-nodeport`: it opens a port on every node |
| ClusterIP Service | Created |

The policy says what to check; the binding says where (here, namespace `kbx65`) and what to do (`Deny`; `Warn` and `Audit` are the other actions).

## Results

- The restricted level rolled out in three safe steps, with the API server's own answers saved in `out/`.
- Two CEL rules enforced by the API server with nothing extra installed.
- Under 30 seconds once the cluster is up.

## How this makes you safer

- Privileged pods and host namespaces stop at admission in every namespace that sets a level.
- Warnings and dry runs show what would break before you enforce, so hardening does not cause an outage.
- CEL rules cover your own conventions without a webhook that can go down and block deployments.

## Try this next

1. Find the image reference the `:latest` rule still lets through (a registry with a port and no tag, such as `registry.local:5000/shop`) and fix the expression.
2. Add `pod-security.kubernetes.io/audit=restricted` and find the annotation it writes in the audit log.
3. Change the NodePort binding's `validationActions` to `["Warn", "Audit"]` and compare.
4. Use `paramKind` to move the list of forbidden Service types into a ConfigMap, so one policy serves several namespaces with different lists.
