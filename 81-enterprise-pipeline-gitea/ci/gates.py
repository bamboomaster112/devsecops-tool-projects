#!/usr/bin/env python3
"""The pipeline's gates (project 81): read each scanner's SARIF, decide pass or fail, print one table.

  gates.py REPORTS_DIR      exit 1 if any gate fails
"""
import json, os, sys

D = sys.argv[1]

def results(name):
    p = os.path.join(D, name)
    if not os.path.exists(p) or os.path.getsize(p) == 0:
        return None, {}
    d = json.load(open(p))
    out, rules = [], {}
    for run in d.get("runs", []):
        for r in run["tool"]["driver"].get("rules", []):
            rules[r["id"]] = r
        out += run.get("results", [])
    return out, rules

def level(r, rules):
    rule = rules.get(r.get("ruleId"), {})
    return r.get("level") or rule.get("defaultConfiguration", {}).get("level") or "warning"

def score(r, rules):
    try:
        return float(rules.get(r.get("ruleId"), {}).get("properties", {}).get("security-severity", 0))
    except ValueError:
        return 0.0

GATES = [
    ("secrets", "gitleaks.sarif", "any secret in the history", lambda r, ru: True),
    ("sast", "semgrep.sarif", "a Semgrep ERROR", lambda r, ru: level(r, ru) == "error"),
    ("sast", "bandit.sarif", "a Bandit HIGH", lambda r, ru: r.get("properties", {}).get("issue_severity") == "HIGH"),
    ("sca", "osv.sarif", "a dependency CVE with CVSS 7+", lambda r, ru: score(r, ru) >= 7.0),
    ("iac", "hadolint.sarif", "a Hadolint error", lambda r, ru: level(r, ru) == "error"),
    ("iac", "trivy-config.sarif", "a HIGH or CRITICAL misconfiguration", lambda r, ru: level(r, ru) == "error"),
    ("image", "trivy-image.sarif", "a fixable CRITICAL in the image", lambda r, ru: True),
    ("dast", "nuclei.sarif", "a HIGH or CRITICAL web finding", lambda r, ru: level(r, ru) == "error" or score(r, ru) >= 7.0),
]

failed = set()
print(f"GATE {'gate':<8} {'tool':<13} {'results':>7} {'blocking':>8}  rule")
for gate, f, rule, blocks in GATES:
    res, rules = results(f)
    if res is None:
        print(f"GATE {gate:<8} {f.split('.')[0]:<13} {'-':>7} {'-':>8}  {rule} (no report)")
        continue
    n = sum(1 for r in res if blocks(r, rules))
    if n:
        failed.add(gate)
    print(f"GATE {gate:<8} {f.split('.')[0]:<13} {len(res):>7} {n:>8}  {rule}")
for g in ["secrets", "sast", "sca", "iac", "image", "dast"]:
    print(f"GATE-RESULT {g} {'FAIL' if g in failed else 'PASS'}")
sys.exit(1 if failed else 0)
