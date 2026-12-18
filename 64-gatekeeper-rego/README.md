# 64 · OPA Gatekeeper: Policy in Rego

> Gatekeeper is a validating admission webhook: the API server asks it about every matching request before storing it, and it answers with policies written in Rego. This project writes two of them, trusted registries and required labels, as ConstraintTemplates, sets one to deny and one to warn, and tries three new pods against them. Two pods that were running before the policies existed are found by Gatekeeper's audit, which admission alone would never see.

| | |
|---|---|
| Tool | OPA Gatekeeper 3.24.0 (Helm chart), Rego, kind 1.37 |
| Run | `./64-gatekeeper-rego/run.sh` |
| Builds on | Practical DevSecOps CCNSE module 7; the trusted registry idea returns at admission in [project 82](../82-secure-delivery-k8s) |
| Result | 7 checks |

## Did you know?

- A ConstraintTemplate holds the Rego and creates a new resource kind (here `KbxAllowedRegistries`). Each Constraint of that kind sets the parameters and the scope, so one template serves many teams.
- `enforcementAction` can be `deny`, `warn` or `dryrun`. `warn` lets the request through and shows the message to the user, which is how a new rule is rolled out without breaking anyone.
- Admission only sees create and update requests. Gatekeeper's audit re-checks everything already in the cluster on a timer and writes the violations into each Constraint's status.
- A Kubernetes label value cannot contain `@`, so an "owner must be an email address" rule cannot be enforced with a label; it needs an annotation.

## The idea

| Step | What happens |
|---|---|
| 0 | Gatekeeper is installed with Helm (one replica, audit every 10 seconds); two pods start in `kbx64` from Docker Hub, without the agreed labels |
| 1 | Two ConstraintTemplates in Rego, compiled into two new kinds; Constraints `trusted-registries` (deny) and `owner-and-team` (warn) for namespaces labelled `kbx64-policy=on` |
| 2 | Three new pods: Docker Hub is denied, a trusted image without labels is created with two warnings, a trusted image with the agreed labels is created silently |
| 3 | The audit lists the two older pods under both Constraints, with a message for each problem |

## Files

- `template-allowed-registries.yaml`: Rego that checks every container, init container and ephemeral container, and reports each image that does not start with one of the trusted prefixes.
- `template-required-labels.yaml`: Rego that reports each required label that is missing and each label that does not match its regex.
- `constraints.yaml`: `trusted-registries` (`registry.k8s.io/`, `ghcr.io/kbx/`, deny) and `owner-and-team` (`owner` as `first.last`, `team` one of payments, search, platform; warn), both limited to Pods in namespaces labelled `kbx64-policy=on`.
- `run.sh`: installs Gatekeeper, applies the policies, creates the pods, waits for the audit and removes Gatekeeper again at the end.

## Walkthrough

### Step 0: Pods that were there first

`legacy-nginx` and `legacy-tools` start from Docker Hub before any policy exists. `legacy-tools` has `owner=ops`, the other no labels at all. The namespace already carries the label `kbx64-policy=on`, which is what the Constraints will select, but nothing checks it yet.

### Step 1: Policy as code

The registry rule in Rego:

```rego
trusted(image) { startswith(image, input.parameters.registries[_]) }

violation[{"msg": msg}] {
  c := containers[_]
  not trusted(c.image)
  msg := sprintf("container %v uses %v, which is not from a trusted registry %v", [c.name, c.image, input.parameters.registries])
}
```

`containers` collects regular, init and ephemeral containers, so `kubectl debug` with an untrusted image is caught too. Gatekeeper compiles each template into a CRD, `kbxallowedregistries.constraints.gatekeeper.sh` and `kbxrequiredlabels.constraints.gatekeeper.sh`, and the Constraints are instances of them.

### Step 2: Admission

| Pod | Image | Labels | Result |
|---|---|---|---|
| `new-nginx` | `docker.io/library/nginx:1.29-alpine` | owner, team | Denied by `[trusted-registries]` |
| `new-pause1` | `registry.k8s.io/pause:3.10` | none | Created, with `missing label owner` and `missing label team` warnings |
| `new-pause2` | `registry.k8s.io/pause:3.10` | `owner=ana.silva`, `team=payments` | Created, no warning |

Each check looks at the reason as well as the outcome, so a pod refused by the API server for some other reason would not count as a Gatekeeper deny.

### Step 3: The audit

Every 10 seconds Gatekeeper's audit evaluates every Pod in scope and writes the results into each Constraint's `status.violations`. The two legacy pods show up under `trusted-registries` as deny violations, and under `owner-and-team` with `missing label team`, `missing label owner` and `label owner=ops does not match ^[a-z]+\.[a-z]+$`. These pods were never refused, because they existed before the rule. Without the audit, nobody would know.

## Results

- Two policies in Rego, one denying and one warning, tested on three new pods.
- An audit list of the pods that broke the rules before the rules existed.
- About a minute, including installing and removing Gatekeeper.

## How this makes you safer

- Images from untrusted registries never start in namespaces that opt in.
- A warning first, deny later, lets teams fix their labels before the rule bites.
- The audit turns "we have a policy now" into a list of what still breaks it.

## Try this next

1. Change `owner-and-team` to `deny` and see which of the three new pods still starts.
2. Add a `gator verify` test suite for the templates, so the Rego is tested in CI before it reaches a cluster.
3. Add `excludedNamespaces` to the Gatekeeper config and find out why `kube-system` needs it.
4. Write the trusted registry rule as a ValidatingAdmissionPolicy in CEL ([project 65](../65-psa-and-cel-policies)) and compare the two.
