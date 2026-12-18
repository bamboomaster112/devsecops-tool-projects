# 60 · RBAC Least Privilege from Audit Logs

> An app was given the built-in `edit` role because that made it work. `edit` also lets it read every Secret in its namespace and delete any Deployment there. This project reads the API server's audit log to see what the app really calls, has audit2rbac turn those calls into the smallest Role that covers them, swaps the binding, and proves the app still works while it can no longer read Secrets. rbac-tool shows who in the cluster can read Secrets before and after.

| | |
|---|---|
| Tool | audit2rbac v0.10.0, rbac-tool 1.20.0, `kubectl auth can-i`, the API server audit log on kind 1.37 |
| Run | `./60-rbac-from-audit-logs/run.sh` |
| Builds on | Practical DevSecOps CCNSE modules 6 and 10; the audit log that `lib/kind.sh` turns on ([project 58](../58-kube-bench-node)) |
| Result | 10 checks |

## Did you know?

- `edit` is an aggregated ClusterRole: anything a CRD adds with the label `rbac.authorization.k8s.io/aggregate-to-edit: "true"` lands in it too, so it grows as you install operators.
- `get` on Secrets is enough to read their values. There is no separate "read the data" permission.
- audit2rbac writes `resourceNames` when the app always asked for the same object by name, so the Role allows that one ConfigMap and no other.
- An audit log at `Metadata` level records who, what and the response code, but never request or response bodies, so it holds no Secret values.

## The idea

| Step | What happens |
|---|---|
| 0 | A `reporter` app in `kbx60` lists pods and reads its ConfigMap every 5 seconds, bound to `edit` |
| 1 | `kubectl auth can-i` shows what `edit` allows: read Secrets, delete Deployments, create Pods; rbac-tool lists the reporter among the service accounts that can read Secrets |
| 2 | The audit log for the reporter's service account: two calls, over and over |
| 3 | audit2rbac turns those calls into `reporter-least`: get one ConfigMap by name, get, list and watch pods |
| 4 | The RoleBinding to `edit` is swapped for the generated one: the app's calls still return 200, Secrets and Deployments are now refused |
| 5 | rbac-tool again: the reporter is off the list |

## Files

- `reporter.yaml`: the ServiceAccount, its ConfigMap, the RoleBinding to `edit`, and the reporter Deployment (`curlimages/curl`, non-root, read-only root filesystem, every capability dropped). It calls the API with its own token.
- `run.sh`: deploys the app with a fake database Secret generated for the run, reads the audit log on the kind node with `jq` (skipping any line the API server is still writing), runs audit2rbac and rbac-tool, swaps the binding and checks the app afterwards. The audit events, the generated Role and both rbac-tool reports are saved in `out/`.

## Walkthrough

### Step 0: An app that works, for the wrong reason

The reporter prints one line per round: `list pods: 200  get configmap: 200`. Someone bound it to `edit` because the first version got 403s, and nobody went back.

### Step 1: What `edit` allows

`kubectl auth can-i --list --as system:serviceaccount:kbx60:reporter -n kbx60` lists create, delete, patch and update on pods, services, deployments, configmaps, PVCs and more. Three questions make it concrete: can it read Secrets? Yes. Delete Deployments? Yes. Create Pods? Yes. A pod that can create pods in its namespace can mount any service account there, so `edit` is close to "everything in this namespace".

### Step 2: What the reporter actually did

The cluster's audit policy (from `lib/kind.sh`) logs every request at `Metadata` level. The project filters the log for the reporter's username and the time since it started. In 32 seconds on the KodeBox: 12 events, 6 `list pods` and 6 `get configmaps/reporter-config`, all 200. Nothing else, ever.

### Step 3: audit2rbac writes the Role

```yaml
kind: Role
metadata:
  name: reporter-least
  namespace: kbx60
rules:
- apiGroups: [""]
  resourceNames: [reporter-config]
  resources: [configmaps]
  verbs: [get]
- apiGroups: [""]
  resources: [pods]
  verbs: [get, list, watch]
```

audit2rbac adds `get` and `watch` to the observed `list`, the usual set for a reader, and writes a RoleBinding for the service account next to it.

### Step 4: Swap the binding

The generated Role and RoleBinding are applied and `reporter-edit` is deleted. Twelve seconds later the reporter's last line still says 200 for both calls, the audit log shows its calls since the swap with no 403s, and `can-i` now answers no for Secrets and for deleting Deployments.

### Step 5: Who can read Secrets now

rbac-tool's `who-can get secrets` lists every subject in the cluster that can read Secrets, through ClusterRoleBindings and RoleBindings. The reporter was there before the swap and is gone after.

## Results

- A Role built from about 30 seconds of real traffic, applied with no 403s afterwards.
- The reporter lost read access to Secrets and the ability to delete Deployments or create Pods.
- The audit events, `reporter-least.yaml` and the rbac-tool reports in `out/`.

## How this makes you safer

- A stolen token from the reporter pod can now list pods and read one ConfigMap, instead of reading every Secret in the namespace.
- The Role is built from evidence, so tightening it does not break the app.
- `who-can` turns "who can read our Secrets?" into a list you can review.

## Try this next

1. Let the app run for a day, including a restart and a deploy, before generating the Role, so rare calls are in the log.
2. Run `rbac-tool policy-rules -e '^system:'` and look for other subjects with more than they need.
3. Run `rbac-tool viz --outformat dot` and render the bindings in the cluster as a graph.
4. Write a Gatekeeper or ValidatingAdmissionPolicy rule ([projects 64](../64-gatekeeper-rego) and [65](../65-psa-and-cel-policies)) that refuses RoleBindings to `edit` and `admin` for service accounts.
