#!/usr/bin/env python3
"""Read a GuardDog JSON report (project 73).

  gd_report.py FILE --risk          score and label, e.g. "9.4 high_risk"
  gd_report.py FILE --threats       one line per triggered threat rule, with where it matched
  gd_report.py FILE --capabilities  the capability rules (what the code can do, not proof of intent)
  gd_report.py FILE --rule NAME     1 if the rule triggered, else 0
"""
import json, sys

d = json.load(open(sys.argv[1]))
res = {k: v for k, v in d.get("results", {}).items() if v}
flag = sys.argv[2]
if flag == "--risk":
    r = d.get("risk_score") or {}
    print(f"{r.get('score', 0)} {r.get('label', 'unknown')}")
elif flag == "--rule":
    print(1 if sys.argv[3] in res else 0)
elif flag in ("--threats", "--capabilities"):
    want = "threat-" if flag == "--threats" else "capability-"
    for k in sorted(res):
        v = res[k]
        if flag == "--threats" and not (k.startswith(want) or not k.startswith("capability-")):
            continue
        if flag == "--capabilities" and not k.startswith(want):
            continue
        if isinstance(v, list):
            where = ", ".join(sorted({x.get("location", "?").split("/", 1)[-1] for x in v}))[:44]
            match = (v[0].get("match") or "").replace("\n", " ")[:34]
            print(f"{k:<40} {where:<44} {match}")
        else:
            print(f"{k:<40} {str(v)[:80]}")
