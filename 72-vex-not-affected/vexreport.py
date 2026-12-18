#!/usr/bin/env python3
"""Summaries of Trivy and Grype JSON results for project 72.

  vexreport.py trivy FILE [--suppressed] [--count] [--pkgs]
  vexreport.py grype FILE [--ignored] [--count] [--pkgs] [--python]
"""
import collections, json, sys

def trivy(path):
    d = json.load(open(path))
    vulns, sup = [], []
    for r in d.get("Results", []) or []:
        for v in r.get("Vulnerabilities", []) or []:
            vulns.append((v["PkgName"].lower(), v["InstalledVersion"], v["VulnerabilityID"], v.get("Severity", "")))
        for m in r.get("ExperimentalModifiedFindings", []) or []:
            f = m.get("Finding", {})
            sup.append((f.get("PkgName", "").lower(), f.get("VulnerabilityID"), m.get("Status"), m.get("Statement", "")))
    return vulns, sup

def grype(path, python_only):
    d = json.load(open(path))
    def rows(key):
        out = []
        for m in d.get(key, []) or []:
            a = m["artifact"]
            if python_only and a["type"] != "python":
                continue
            cve = next((r["id"] for r in m.get("relatedVulnerabilities", []) if r["id"].startswith("CVE-")), "")
            rules = m.get("appliedIgnoreRules", [])
            st = ", ".join(filter(None, [r.get("vex-status", "") for r in rules]))
            out.append((a["name"].lower(), a["version"], m["vulnerability"]["id"], cve, m["vulnerability"].get("severity", ""), st))
        return out
    return rows("matches"), rows("ignoredMatches")

def main():
    tool, path, flags = sys.argv[1], sys.argv[2], set(sys.argv[3:])
    if tool == "trivy":
        vulns, sup = trivy(path)
        if "--count" in flags:
            print(len(sup) if "--suppressed" in flags else len(vulns)); return
        if "--suppressed" in flags:
            for p, cve, st, why in sup:
                print(f"{cve:<16} {p:<10} {st:<13} {why[:84]}")
            return
        if "--pkgs" in flags:
            c = collections.Counter(f"{p} {v}" for p, v, _, _ in vulns)
            for k, n in sorted(c.items(), key=lambda x: -x[1]):
                print(f"{n:3d}  {k}")
            return
        for p, v, cve, sev in vulns:
            print(f"{cve:<18} {sev:<9} {p} {v}")
    else:
        matches, ignored = grype(path, "--python" in flags)
        rows = ignored if "--ignored" in flags else matches
        if "--count" in flags:
            print(len(rows)); return
        if "--pkgs" in flags:
            c = collections.Counter(f"{p} {v}" for p, v, *_ in rows)
            for k, n in sorted(c.items(), key=lambda x: -x[1]):
                print(f"{n:3d}  {k}")
            return
        for p, v, gid, cve, sev, st in rows:
            print(f"{gid:<20} {cve:<16} {p:<10} {st}")

if __name__ == "__main__":
    main()
