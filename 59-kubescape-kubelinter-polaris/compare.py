#!/usr/bin/env python3
"""Put Kubescape, kube-linter and Polaris findings side by side.

  compare.py ks.json kl.json kl-config.json polaris.json            which tool flagged which problem
  compare.py ks.json kl.json kl-config.json polaris.json --missed   problems that only one tool flagged
  compare.py kubescape.json --scores                                  Kubescape's framework scores
  compare.py kube-linter.json --kl-count                              number of kube-linter errors
"""
import json
import sys

# One row per problem, and the check that reports it in each tool (None: not in that tool's default set).
PROBLEMS = [
    ("privileged container", ["C-0057"], ["privileged-container"], ["runAsPrivileged"]),
    ("host network", ["C-0041"], ["host-network"], ["hostNetworkSet"]),
    ("Docker socket / hostPath mount", ["C-0045", "C-0048"], ["docker-sock"], ["hostPathSet"]),
    ("runs as root", ["C-0013"], ["run-as-non-root"], ["runAsRootAllowed"]),
    ("privilege escalation allowed", ["C-0016"], ["privilege-escalation-container"], ["privilegeEscalationAllowed"]),
    ("dangerous capabilities", ["C-0046"], ["drop-net-raw-capability"], ["dangerousCapabilities"]),
    ("writable root filesystem", ["C-0017"], ["no-read-only-root-fs"], ["notReadOnlyRootFilesystem"]),
    ("no CPU / memory limits", ["C-0270", "C-0271"], ["unset-cpu-requirements", "unset-memory-requirements"],
     ["cpuLimitsMissing", "memoryLimitsMissing"]),
    ("image tag latest", [], ["latest-tag"], ["tagNotSpecified"]),
    ("password in an env var", ["C-0012"], ["env-var-credential"], ["sensitiveContainerEnvVar"]),
    ("cluster-admin for a service account", [], ["cluster-admin-role-binding"], ["clusterrolebindingClusterAdmin"]),
    ("service account token mounted", ["C-0034"], [], ["automountServiceAccountToken"]),
    ("no NetworkPolicy", ["C-0030"], ["non-isolated-pod"], ["missingNetworkPolicy"]),
    ("no liveness / readiness probe", [], ["no-liveness-probe", "no-readiness-probe"],
     ["livenessProbeMissing", "readinessProbeMissing"]),
]


def kubescape_failed(path):
    with open(path) as f:
        controls = json.load(f)["summaryDetails"]["controls"]
    return {cid for cid, c in controls.items() if c["ResourceCounters"]["failedResources"] > 0}


def kubelinter_failed(path):
    with open(path) as f:
        return {r["Check"] for r in json.load(f).get("Reports") or []}


def polaris_failed(path):
    with open(path) as f:
        results = json.load(f)["Results"]
    failed = set()

    def walk(res):
        for check, r in (res or {}).items():
            if not r["Success"]:
                failed.add(check)

    for r in results:
        walk(r.get("Results"))
        pod = r.get("PodResult") or {}
        walk(pod.get("Results"))
        for c in pod.get("ContainerResults") or []:
            walk(c.get("Results"))
    return failed


def main():
    if "--scores" in sys.argv:
        with open(sys.argv[1]) as f:
            sd = json.load(f)["summaryDetails"]
        print(" ".join("%s %.0f%%" % (fw["name"], fw["complianceScore"]) for fw in sd["frameworks"]))
        return
    if "--kl-count" in sys.argv:
        with open(sys.argv[1]) as f:
            print(len(json.load(f).get("Reports") or []))
        return
    ks, kl, klc, po = (kubescape_failed(sys.argv[1]), kubelinter_failed(sys.argv[2]), kubelinter_failed(sys.argv[3]),
                       polaris_failed(sys.argv[4]))
    rows = []
    for name, ks_ids, kl_ids, po_ids in PROBLEMS:
        hit = [bool(set(ids) & found) for ids, found in ((ks_ids, ks), (kl_ids, kl), (kl_ids, klc), (po_ids, po))]
        rows.append((name, hit))
    if "--missed" in sys.argv:   # with each tool as you would run it: kube-linter with its config
        for name, hit in rows:
            if sum((hit[0], hit[2], hit[3])) == 1:
                print(name)
        return
    print("    %-37s %-10s %-12s %-14s %s" % ("problem", "Kubescape", "kube-linter", "+ config", "Polaris"))
    for name, hit in rows:
        print("    %-37s %-10s %-12s %-14s %s" % (name, *("yes" if h else "-" for h in hit)))


if __name__ == "__main__":
    main()
