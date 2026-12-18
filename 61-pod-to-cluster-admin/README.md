# 61 · From Pod to Cluster-Admin

> A web app has a remote code execution bug. Its pod holds a service account token, and that service account can create pods and exec into them, rights given once for a feature that started job pods. From a shell in the pod, the attacker creates a privileged pod on the control plane node, reads the node's admin kubeconfig through it and owns the cluster in four steps. Then three fixes, each one enough on its own: no token in the pod, no rights the app does not use, and Pod Security on the namespace.

| | |
|---|---|
| Tool | `kubectl` (inside the pod and outside), Pod Security Admission, kind 1.37 |
| Run | `./61-pod-to-cluster-admin/run.sh` |
| Builds on | Practical DevSecOps CCNSE module 5; least privilege from [project 60](../60-rbac-from-audit-logs) |
| Result | 8 checks |

## Did you know?

- `create` on pods is enough to run as any service account in the namespace: put its name in `serviceAccountName` and the new pod gets that account's token.
- A privileged pod with `hostPID` and the node's `/` mounted is the node. On a control plane node that includes `/etc/kubernetes/admin.conf`, a kubeconfig for `kubernetes-admin` with full rights.
- `automountServiceAccountToken: false` can be set on the service account, on the pod, or both. The pod's setting wins.
- Labelling a namespace with a Pod Security level does not stop pods that are already running. The API server only warns about them; the check happens when a pod is created.

## The idea

| Step | What happens |
|---|---|
| 0 | `webapp` runs as uid 10001 with service account `webapp`, bound to a ClusterRole that allows creating, listing and deleting pods and exec into them in `kbx61` |
| 1 | The attack from inside the pod: whoami, a privileged escape pod on the control plane node, `admin.conf` read through it, `can-i '*' '*'` answers yes |
| 2 | Fix 1: `automountServiceAccountToken: false`; the same attack stops at step 1 with no credentials |
| 3 | Fix 2: the RoleBinding goes; a freshly issued token for `webapp` can no longer create pods |
| 4 | Fix 3: the namespace is labelled `restricted`; admission rejects the escape pod even from the cluster admin |

## Files

- `webapp.Dockerfile`: Alpine with a `kubectl` someone added for a debugging session and never removed, running as uid 10001.
- `webapp.yaml`: the ServiceAccount, the ClusterRole `kbx61-pod-manager`, its RoleBinding in `kbx61`, and the Deployment.
- `escape-pod.yaml`: what the attacker creates: a privileged pod pinned to the control plane node with `hostPID` and the node's `/` at `/host`.
- `attack.sh`: the attacker's four steps, run inside the web app's pod with `kubectl exec`. It prints `BLOCKED` and stops at the first step that fails.
- `run.sh`: runs the attack once against each version of the setup and keeps each transcript in `out/`.

## Walkthrough

### Step 0: The setup

The web app looks well behaved: non-root, with resource limits. The problem is what its service account can do. `kbx61-pod-manager` allows `create`, `get`, `list` and `delete` on pods and `create` on `pods/exec`, bound in `kbx61`. The namespace has no Pod Security labels.

### Step 1: Four steps to cluster-admin

`kubectl` inside a pod finds the mounted token on its own.

1. `kubectl auth whoami`: the token belongs to `system:serviceaccount:kbx61:webapp`, and `can-i --list` shows pods and `pods/exec`.
2. The escape pod is created on `kbx2-control-plane`.
3. `kubectl exec` into it and `cat /host/etc/kubernetes/admin.conf`: 5,618 bytes, user `kubernetes-admin`.
4. With that kubeconfig, `kubectl auth can-i '*' '*' --all-namespaces` answers yes.

From a bug in a web app to full control of the cluster, without a single exploit for Kubernetes itself.

### Step 2: Fix 1, no token

The web app never calls the Kubernetes API, so it does not need a token. With `automountServiceAccountToken: false` on the service account and the pod template, the same script stops at step 1: `kubectl` finds no credentials and tries `localhost:8080`.

### Step 3: Fix 2, no rights it does not use

Tokens also leak in other ways: a kubeconfig in a mounted volume, a CI variable, a log line. So the rights go as well. Before, `can-i` for `webapp` answers yes to creating pods and exec; after the RoleBinding is deleted, no. To be sure, the project issues a new token for `webapp` with `kubectl create token` and sends the escape pod with that token alone (`--kubeconfig=/dev/null`, so the admin's client certificate cannot answer instead). The API server refuses it as forbidden.

### Step 4: Fix 3, Pod Security

Suppose someone gets pod create rights again. The namespace is labelled `pod-security.kubernetes.io/enforce=restricted`. The API server warns that the running pods would not pass, and the escape pod, sent as a server-side dry run by the cluster admin, is rejected for host namespaces, privileged mode, the hostPath volume, missing `runAsNonRoot`, capabilities and seccomp. Admission does not care who sends the pod.

## Results

- The full attack in 4 steps on a default namespace, and the same script blocked by each of the three fixes.
- Transcripts for each attempt (`before.txt`, `fix1.txt`) in `out/`.
- About 30 seconds once the cluster is up.

## How this makes you safer

- Pods that do not call the API carry no token, so a code execution bug does not come with Kubernetes credentials.
- Service accounts lose rights nobody uses, so a leaked token is worth little.
- Pod Security stops the privileged pod itself, whoever manages to send it.

## Try this next

1. Change the attack to start a pod with `serviceAccountName` set to a more powerful account in the same namespace, and see Fix 2 matter more.
2. Label the namespace `baseline` instead of `restricted` and find which part of the escape pod is still rejected.
3. Write the rule "no pods with `hostPath` volumes" as a ValidatingAdmissionPolicy ([project 65](../65-psa-and-cel-policies)).
4. Watch the attack in the audit log with Falco's k8saudit rules ([project 70](../70-falco-k8s-audit)).
