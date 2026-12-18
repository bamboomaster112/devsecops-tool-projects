# 70 · Falco on Kubernetes Audit Logs: From Noise to Signal

> Every request to the Kubernetes API can be written to an audit log: who, which verb, which object, from which address, allowed or not. Falco's k8saudit plugin reads that log with the same rule language Falco uses for system calls. This project records a normal stretch of admin work, then an incident: a CI service account token used from outside the cluster, an exec into a pod, a port-forward and a debug container. Falco runs over the saved log twice: with the upstream rules as published, which mostly report bookkeeping, and tuned, with one exception and one new rule, which report the incident.

| | |
|---|---|
| Tool | Falco 0.45.2 (no kernel driver), k8saudit plugin 0.18.0, json plugin 0.7.4, k8saudit-rules 0.18, kind 1.37 with an audit policy |
| Run | `./70-falco-k8s-audit/run.sh` |
| Builds on | Practical DevSecOps CCNSE module 10; Series 1 [project 12](../12-falco-cloudtrail-detective), where a Falco plugin reads CloudTrail files the same way; the audit log from [project 60](../60-rbac-from-audit-logs) |
| Result | 13 checks (see Status below) |

## Status

Not yet verified end to end. On the KodeBox, the plugin and rules install and the audit window is collected; Falco over a saved window gave 27 alerts with the upstream rules and 10 tuned, before the last two changes below. A full run has not been recorded: the project deliberately uses a stolen token, an exec and a debug container, which is the kind of activity a shared lab platform's security monitoring reports, so run it on a cluster of your own. Changes made after the partial tests: the k8saudit plugin runs with `useAsync: false` (with the default, the plugin starved the 2-vCPU box and Falco seemed never to finish), the port-forward uses `--address 127.0.0.1`, and the tuning exempts the controller manager instead of the kubelet.

## Did you know?

- Falco does not need a kernel driver to read an audit log. With `engine.kind: nodriver` and `--disable-source syscall`, it reads the file through the plugin and exits at its end.
- The upstream rule `K8s Secret Get Successfully` fires for every `get` on a Secret. The kubelet uses `watch` to read the Secrets it mounts, so it does not flood this rule, but service accounts that read Secrets do.
- A service account token carries no address. Whoever holds it can use it from anywhere that reaches the API server; the audit event's `sourceIPs` is what tells you it was not a pod.
- k8saudit's async extraction (`useAsync`, on by default) keeps a thread spinning on a CPU. On a small box it can make Falco look stuck; this project turns it off.

## The idea

| Step | What happens |
|---|---|
| 0 | The plugins and rules from `setup/install-series2.sh`, the Falco image, the cluster; the audit window opens; namespace `kbx70` with an app, a Secret `db-creds` and a service account `ci-bot` that may get Secrets |
| 1 | A normal stretch: an admin runs `get pods`, `get deploy`, `describe`, `logs`, `get events` |
| 2 | The incident: `ci-bot`'s token used from the KodeBox to read `db-creds` and try a Secret in `kube-system`; `kubectl exec`; a port-forward; `kubectl debug` adds an ephemeral container |
| 3 | The audit events since the window opened are copied out of the node, with a count per user |
| 4 | Falco with the upstream rules at every priority: alerts per rule |
| 5 | Falco tuned: NOTICE and above, the controller manager exempted from one rule, and a new CRITICAL rule for tokens used off the pod network; the timeline |
| 6 | Checks: each part of the incident raised its alert, the controller manager's noise is gone, and tuning cut the alerts by more than half |

## Files

- `app.yaml`: the Deployment `app` (Alpine, `sleep infinity`), the service account `ci-bot`, and a Role and RoleBinding that let it `get` Secrets in `kbx70`.
- `falco-raw.yaml`: Falco with no driver, the k8saudit and json plugins, the upstream rules only, every priority, JSON output.
- `falco-tuned.yaml`: the same, plus `kbx_k8s_rules.yaml`, and only NOTICE and above.
- `kbx_k8s_rules.yaml`: an override that appends `and not ka.user.name = "system:kube-controller-manager"` to `Service Account Created in Kube Namespace`, and the rule `KBX Service Account Token Used Off The Pod Network` (CRITICAL): a service account outside `kube-system` whose request came from an address outside `10.244.0.0/16`.
- `falco_report.py`: summaries of the JSON alerts: totals, alerts per rule, a timeline, and counts per rule and user for the checks.
- `run.sh`: the whole project. The audit window, both alert files and Falco's own logs go to `out/`. Falco runs in a container with no network and a 5-minute safety timeout.

## Walkthrough

### Step 0: The audit log

The shared cluster (`lib/kind.sh`) starts the API server with an audit policy at the Metadata level, writing to `/var/log/kubernetes/audit/audit.log` inside the node. Metadata means who, what and where, without request or response bodies, so the log never holds a Secret's value.

### Step 1: A normal stretch

Five read-only admin commands. They produce audit events, and with the tuned rules none of them should alert.

### Step 2: The incident

The CI token is issued with `kubectl create token ci-bot` and used from the KodeBox with nothing else (`--kubeconfig=/dev/null`, the API server's address, its CA and the token), as someone who found it in a build log would. It reads `db-creds` (allowed) and tries a Secret in `kube-system` (forbidden). Then an admin execs into the pod, opens a port-forward and adds a debug container.

### Step 3: The window

The project copies the audit log out of the node and keeps the events whose `stageTimestamp` is after the window opened. Most of them come from the control plane's own controllers and the kubelet; the per-user count makes that visible.

### Step 4: Upstream rules as published

Every priority, every rule: most alerts are INFO bookkeeping (a service account created with every namespace) and WARNINGs about the controller manager creating its own service accounts in `kube-system` when it starts. The incident is in there, but hard to find.

### Step 5: Tuned

Two changes and a priority floor. The controller manager is exempt from `Service Account Created in Kube Namespace`, and the new rule reports any service account token used from outside the pod network:

```yaml
- rule: KBX Service Account Token Used Off The Pod Network
  condition: >
    kevt and ka.user.name startswith "system:serviceaccount:"
    and not ka.user.name startswith "system:serviceaccount:kube-system:"
    and not jevt.value[/sourceIPs/0] startswith "10.244."
  priority: CRITICAL
  source: k8s_audit
```

The timeline then reads like the incident: the token used from outside, the Secret read, the forbidden try, the exec, the port-forward and the debug container.

### Step 6: Checks

`Attach/Exec Pod`, `K8s Secret Get Successfully` by `ci-bot`, `K8s Secret Get Unsuccessfully Tried`, at least three `KBX Service Account Token Used Off The Pod Network`, `port-forward` and `EphemeralContainers Created` each fire; no alert names the controller manager after tuning; and the tuned run has fewer than half the alerts of the raw one.

## Results

- Falco over a saved audit log, with no kernel driver and no network.
- The upstream rules report everything, mostly bookkeeping; two small changes and a priority floor leave the incident.
- One new rule catches what the upstream rules do not: a pod's token used from outside the cluster.

## How this makes you safer

- An exec, a debug container or a port-forward into production leaves an alert with the user's name, not just a log line.
- A stolen service account token is caught the first time it is used from the wrong place.
- Tuning against a recorded window first means the rules that go live are the ones you have seen fire.

## Try this next

1. Send the API server's audit events to Falco live with an audit webhook instead of a file, and watch the alerts appear as you type.
2. Write a rule for a ClusterRoleBinding to `cluster-admin`, and replay [project 61](../61-pod-to-cluster-admin)'s attack against it on a cluster of your own.
3. Raise the audit level to `Request` for Secrets in one namespace and see what the log gains and what it now holds.
4. Send the tuned alerts to Falcosidekick and on to the backlog from [project 78](../78-one-backlog-sarif-epss-kev).
