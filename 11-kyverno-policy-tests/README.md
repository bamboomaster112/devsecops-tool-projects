# 11 · Kyverno CLI: policy tests without a cluster

> Admission policies are code that decides what may run in production. This project tests
> them like code: a matrix of expected verdicts, a mutation with its expected output, and
> proof that the tests catch a policy someone weakened by mistake.

**Tool:** Kyverno CLI v1.20.0 · **Time:** 20 minutes · **Run:** `./11-kyverno-policy-tests/run.sh`

## Did you know?

- Kyverno was created by Nirmata, joined the CNCF sandbox in November 2020, and became a
  **graduated** project on 16 March 2026 (announced at KubeCon Europe on 24 March).
- Kyverno 1.20 writes policies in **CEL** (the Common Expression Language Kubernetes itself
  uses for ValidatingAdmissionPolicy), as `ValidatingPolicy` and `MutatingPolicy` resources.
- The Kyverno CLI runs the same engine as the admission controller, so `kyverno test` in CI
  gives the same answer the cluster would.

## The idea

| Policy | Kind | Rule |
|---|---|---|
| require-run-as-non-root | ValidatingPolicy | `runAsNonRoot: true` on the pod or every container |
| disallow-privileged | ValidatingPolicy | no `privileged: true` |
| disallow-host-path | ValidatingPolicy | no `hostPath` volumes |
| restrict-image-registries | ValidatingPolicy | images only from `registry.kbx.local/` or `cgr.dev/` |
| add-safe-defaults | MutatingPolicy | adds `automountServiceAccountToken: false` and seccomp `RuntimeDefault` |

`kyverno-test.yaml` pins the expected verdict for each policy against five pods (one good,
four with one problem each), and the expected mutated pod in `patched/good-pod.yaml`.

Step 4 copies everything, "simplifies" `disallow-privileged` to always pass, and runs the
tests again: they fail, which is the point. The weakened policy never gets near a cluster.

## How this makes you safer

- Policies get the same review, tests and CI as application code.
- A typo that turns a guardrail off is caught before it ships.
- Developers can run `kyverno apply` locally and see the exact message the cluster would give.

## Run it

```bash
./11-kyverno-policy-tests/run.sh
kyverno test 11-kyverno-policy-tests
kyverno apply 11-kyverno-policy-tests/policies --resource 11-kyverno-policy-tests/resources/root-pod.yaml
```

## Try this next

1. Add a pod with `hostNetwork: true` and a policy that denies it, with its test cases.
2. Write the test first, watch it fail, then write the policy (test-driven policy).
3. Apply the policies to a real cluster with the Kyverno Helm chart (see project 05 of the
   companion repository).

## Sources

- [CNCF: Kyverno graduation announcement](https://www.cncf.io/announcements/2026/03/24/cloud-native-computing-foundation-announces-kyvernos-graduation/) and [CNCF project page](https://presentations.cncf.io/projects/kyverno/) (dates)
- [Kyverno docs: CLI test command](https://kyverno.io/docs/kyverno-cli/)
