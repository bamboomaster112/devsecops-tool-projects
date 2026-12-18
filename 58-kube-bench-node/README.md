# 58 · kube-bench: The CIS Benchmark for a Cluster Node

> kube-bench checks a Kubernetes node against the CIS Kubernetes Benchmark: the flags and config files of the API server, controller manager, scheduler, etcd and kubelet. This project runs it as a Job on the kind node that Series 2 uses for every cluster lab. Eleven checks fail out of the box. Each FAIL is traced to the flag behind it, four of them are fixed in the static pod manifests, kube-bench runs again, and the cluster is put back the way it was.

| | |
|---|---|
| Tool | kube-bench v0.17.0 (CIS Kubernetes Benchmark 2.0), kind 0.33.0 with Kubernetes 1.37.0 |
| Run | `./58-kube-bench-node/run.sh` |
| Builds on | Practical DevSecOps CCNSE module 10; the kind cluster in `lib/kind.sh` that projects 58 to 70 and 82 share |
| Result | 7 checks |

## Did you know?

- `--profiling` defaults to `true` on the API server, the controller manager and the scheduler. It serves pprof data that shows a lot about the process to anyone allowed to reach `/debug/pprof`.
- The control plane components on a kubeadm or kind node are static pods: the kubelet starts them from YAML files in `/etc/kubernetes/manifests` and restarts a pod as soon as its file changes.
- kube-bench maps a Kubernetes version to a benchmark. v0.17.0 knows versions up to 1.35, so on 1.37 the Job has to name the benchmark (`--benchmark cis-2.0`).
- Section 5 (Kubernetes policies) is all WARN: those checks need a person to look at RBAC, network policies and pod security, so kube-bench never marks them PASS on its own.

## The idea

| Step | What happens |
|---|---|
| 0 | The kind cluster `kbx2` starts (one node, Calico, API server audit log on), with a namespace for the Job |
| 1 | kube-bench runs as a Job with `hostPID` and the node's config folders mounted read-only: 11 FAILs across sections 1 and 4 |
| 2 | The FAILs are traced: three `--profiling` checks and the audit log retention check, all flags missing from the manifests |
| 3 | The manifests are backed up on the node and four flags added; the kubelet restarts each component |
| 4 | kube-bench runs again: four checks go from FAIL to PASS, section 1 drops from 9 FAILs to 5 |
| 5 | The original manifests go back, so the next project starts from kind's defaults |

## Files

- `kube-bench-job.yaml`: the upstream kube-bench Job (v0.17.0) with a fixed benchmark and JSON output.
- `bench_json.py`: per-section totals and each FAIL with what kube-bench found, the FAIL numbers alone, the status of one test, or the tests whose status changed between two runs.
- `run.sh`: runs the Job twice around the fix, saves `before.json` and `after.json` in `out/`, and restores the manifests on exit, even if a step fails.

## Walkthrough

### Step 0: The shared cluster

`lib/kind.sh` creates the cluster the first time a Series 2 project needs it: kind 0.33.0 with the pinned `kindest/node` v1.37.0 image, Calico v3.33.1 from a checksummed manifest, and an audit policy so the API server writes an audit log that projects 60 and 70 read. Later projects reuse it.

### Step 1: The first run

kube-bench sees the node as the kubelet does: it reads the processes' command lines through the host PID namespace and the files in `/etc/kubernetes` and `/var/lib/kubelet`.

| Section | PASS | FAIL | WARN |
|---|---|---|---|
| 1 Control plane security configuration | 40 | 9 | 11 |
| 2 Etcd node configuration | 7 | 0 | 0 |
| 3 Control plane configuration | 1 | 0 | 4 |
| 4 Worker node security configuration | 17 | 2 | 6 |
| 5 Kubernetes policies | 0 | 0 | 34 |

The FAILs on the KodeBox: etcd's data folder owned by `root:root` (1.1.12), no `--kubelet-certificate-authority` (1.2.5), `--profiling` not set to false on three components (1.2.15, 1.3.2, 1.4.1), no audit log retention limits (1.2.17 to 1.2.19), `--service-account-extend-token-expiration` left on (1.2.30), and mode 644 on the kubelet's service and config files (4.1.1, 4.1.9).

### Step 2: Trace each FAIL to its flag

For every FAIL, kube-bench prints what it found and what it wanted. The three `--profiling` checks fail for the same reason: `kube-apiserver.yaml` has no `--profiling` line at all, so the default `true` applies. The audit check fails because kind's API server writes an audit log without a retention age.

### Step 3: Four flags in the static pod manifests

The project copies the manifests to `/etc/kubernetes/kbx58-backup` on the node, then adds `--profiling=false` to the API server, controller manager and scheduler, and `--audit-log-maxage=30` to the API server. The kubelet notices each file change and restarts that component. The project waits until the API server answers again and all three pods run with the new flag.

### Step 4: The second run

| Check | Before | After |
|---|---|---|
| 1.2.15 API server `--profiling=false` | FAIL | PASS |
| 1.2.17 `--audit-log-maxage` set | FAIL | PASS |
| 1.3.2 Controller manager `--profiling=false` | FAIL | PASS |
| 1.4.1 Scheduler `--profiling=false` | FAIL | PASS |

Section 1 goes from 40 PASS and 9 FAIL to 44 PASS and 5 FAIL. The rest stay as they were on purpose: `--kubelet-certificate-authority` needs kubelet serving certificates signed by the cluster CA, and file ownership and mode belong in the node image, not in a lab.

### Step 5: Put it back

The backup goes back into `/etc/kubernetes/manifests` and the project waits for `/readyz`, so every later project starts from the same cluster. This also runs on exit if anything fails halfway.

## Results

- A CIS Kubernetes Benchmark report for the kind node, before and after, in `out/before.json` and `out/after.json`.
- 11 FAILs on kind's defaults; four fixed with one flag each, 7 left with a reason.
- About 5 minutes, most of it creating the cluster the first time.

## How this makes you safer

- The control plane's flags are checked against a benchmark instead of being left at defaults nobody reviewed.
- Each FAIL comes with the flag or file behind it, so a fix is a one-line change in a manifest, not a guess.
- Running the bench before and after a change proves the change did what it was meant to.

## Try this next

1. Add `--audit-log-maxbackup=10` and `--audit-log-maxsize=100` to the API server and see 1.2.18 and 1.2.19 pass.
2. Run only the worker checks with `kube-bench run --targets node` and compare them with section 4 here.
3. `chmod 600 /var/lib/kubelet/config.yaml` on the node and watch 4.1.9 change.
4. Run kube-bench on a managed cluster (EKS, AKS or GKE) with its own benchmark (`--benchmark eks-1.7.0`) and see which checks become the provider's job.
