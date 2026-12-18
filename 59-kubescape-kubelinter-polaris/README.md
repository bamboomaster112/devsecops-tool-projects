# 59 · Three Views of the Same Manifests: Kubescape, kube-linter, Polaris

> Three popular Kubernetes manifest scanners, one app. The payments app's first manifests run a privileged worker on the host network, mount the Docker socket into the API, keep a password in an env var and bind the default service account to `cluster-admin`. Kubescape scores them 45% against the NSA hardening guide, kube-linter's defaults report 14 errors, Polaris gives 38 out of 100. Side by side, the three agree on the container basics and differ on the rest, and kube-linter only catches up once it has a config. The fixed manifests score 100%, 0 and 91, and a Helm chart shows that its defaults matter as much as its templates.

| | |
|---|---|
| Tool | Kubescape 4.0.23, kube-linter 0.8.3, Polaris 10.2.9, Helm 4.3.3 |
| Run | `./59-kubescape-kubelinter-polaris/run.sh` (no cluster needed) |
| Builds on | Practical DevSecOps CCNSE module 10; [project 09](../09-checkov-iac-review) and [project 48](../48-kics-five-formats) for IaC scanning |
| Result | 10 checks |

## Did you know?

- Kubescape's NSA framework follows the NSA/CISA Kubernetes Hardening Guide; its MITRE framework maps controls to the MITRE ATT&CK matrix for Kubernetes.
- kube-linter's default list is short on purpose. `--add-all-built-in` turns on every check, including style checks like `sorted-keys`, which on these manifests adds noise nobody will act on.
- A scanner that reads files can only judge what is in the files: a `ClusterRoleBinding` to `cluster-admin` points at a role that lives in the cluster, not in the manifests.
- Polaris sorts its checks into `danger` and `warning`, and its dashboard turns the score into a letter grade.
- A Helm chart's `values.yaml` is part of its security: anyone who installs it without `-f` gets the defaults.

## The idea

| Step | What happens |
|---|---|
| 0 | `manifests/` (the app as first deployed), `manifests-fixed/` (after review), `chart/payments` (the API as a chart) |
| 1 | Kubescape: NSA 45%, MITRE 82%, 15 failed controls |
| 2 | kube-linter: 14 errors with the defaults; 22 with `.kube-linter.yaml` (4 more built-in checks and a custom one) |
| 3 | Polaris: score 38, 11 danger and 35 warning results |
| 4 | One table: which tool flags which of 14 problems |
| 5 | The fixed manifests: Kubescape 100% and 100%, kube-linter 0, Polaris 91 |
| 6 | The chart with default and production values: kube-linter 5 → 0, Polaris 61 → 91, Kubescape NSA 70% → 100% |

## Files

- `manifests/payments.yaml`: the namespace, two Deployments, a NodePort Service and a `ClusterRoleBinding` from the default service account to `cluster-admin`.
- `manifests-fixed/payments.yaml`: pinned images by digest, non-root, read-only, no capabilities, limits, probes, anti-affinity, its own service account without a token, the password from a Secret, a default-deny NetworkPolicy, and no binding.
- `.kube-linter.yaml`: the default checks plus `cluster-admin-role-binding`, `no-liveness-probe`, `no-readiness-probe`, `non-isolated-pod` and a custom `env-var-credential` check.
- `chart/payments/`: a chart with a Deployment and a NetworkPolicy; `values.yaml` has demo defaults and `chart/values-prod.yaml` the production values.
- `compare.py`: maps each tool's check IDs to 14 common problems and prints the table.
- `run.sh`: runs all three on the manifests, the fixed manifests and the rendered chart; every report is in `out/`.

## Walkthrough

### Step 1: Kubescape

`kubescape scan framework nsa,mitre manifests --keep-local` gives NSA 45% and MITRE 82%. The 15 failed controls include C-0057 (privileged container), C-0041 (host network), C-0045 and C-0048 (writable hostPath), C-0012 (credentials in configuration) and C-0034 (service account token mounted). `--keep-local` keeps the results on this machine.

### Step 2: kube-linter

The default checks find 14 errors: the privileged container, host network, the Docker socket, `latest`, root, no read-only root filesystem, no CPU or memory requests. They miss the password, the `cluster-admin` binding, the probes and the missing NetworkPolicy. The built-in `env-var-secret` check only matches names containing "secret", so `DB_PASSWORD` slips past it; the custom `env-var-credential` check in `.kube-linter.yaml` matches passwords, tokens and API keys too. With the config: 22 errors.

### Step 3: Polaris

Score 38. The 11 danger results include `clusterrolebindingClusterAdmin`, `runAsPrivileged`, `hostNetworkSet`, `sensitiveContainerEnvVar` and `tagNotSpecified`. The 35 warnings add availability checks: replicas, probes, PodDisruptionBudgets, priority classes.

### Step 4: Side by side

| Problem | Kubescape | kube-linter | + config | Polaris |
|---|---|---|---|---|
| privileged, host network, hostPath, root, privilege escalation, capabilities, writable root, limits | yes | yes | yes | yes |
| image tag `latest` | - | yes | yes | yes |
| password in an env var | yes | - | yes | yes |
| `cluster-admin` for a service account | - | - | yes | yes |
| service account token mounted | yes | - | - | yes |
| no NetworkPolicy | yes | - | yes | yes |
| no liveness or readiness probe | - | - | yes | yes |

Eight problems are found by all three. Kubescape can't judge the `cluster-admin` binding from files, because the role it points at lives in the cluster.

### Step 5: The fixed manifests

Kubescape scores NSA 100% and MITRE 100%, kube-linter with the config reports nothing, and Polaris gives 91. What Polaris still lists is availability (PodDisruptionBudget, priority class, topology spread, labels) and `missingNetworkPolicy`, which it reports from files even though the file has a default-deny policy for the namespace.

### Step 6: The Helm chart

The chart renders twice with `helm template`: once with its own defaults (`tag: latest`, no resources, empty security contexts) and once with `values-prod.yaml`. The same templates go from 5 kube-linter errors, Polaris 61 and Kubescape NSA 70% to 0, 91 and 100%. Scan the chart with the values you deploy, and make the defaults safe.

## Results

- One set of manifests scored by three tools: NSA 45% / kube-linter 14 (22 with config) / Polaris 38 before; 100% / 0 / 91 after.
- A table of what each tool finds and misses, and a kube-linter config that closes kube-linter's gaps.
- A Helm chart checked with both its default and its production values.

## How this makes you safer

- Running the scanners on manifests catches privileged pods, host access and root containers before anything reaches a cluster.
- Knowing what each tool's defaults miss tells you which one to configure, or which two to run.
- Checking a chart's defaults protects the people who install it without reading `values.yaml`.

## Try this next

1. Run `kubescape list frameworks` and scan the manifests with one of the CIS frameworks; compare with NSA.
2. Run `kube-linter lint --add-all-built-in manifests` and count how many of the findings you would fix.
3. Add a PodDisruptionBudget to `manifests-fixed/` and watch the Polaris score.
4. Point all three at the kind cluster from project 58 (`kubescape scan`, `polaris audit` with no path) and see what the live scan adds.
