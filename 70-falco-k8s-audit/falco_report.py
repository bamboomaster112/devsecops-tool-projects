#!/usr/bin/env python3
"""Summaries of Falco's JSON alerts for project 70.

  falco_report.py alerts.jsonl --top N          alerts per rule, most first
  falco_report.py alerts.jsonl --timeline       time, priority, rule and the key fields of each alert
  falco_report.py alerts.jsonl --count RULE     alerts for one rule (optionally --user U)
  falco_report.py alerts.jsonl --total
"""
import argparse, collections, json, sys

def load(path):
    out = []
    for line in open(path, encoding="utf-8"):
        line = line.strip()
        if line.startswith("{"):
            try:
                out.append(json.loads(line))
            except json.JSONDecodeError:
                pass
    return out

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("file")
    ap.add_argument("--top", type=int)
    ap.add_argument("--timeline", action="store_true")
    ap.add_argument("--count")
    ap.add_argument("--user")
    ap.add_argument("--total", action="store_true")
    a = ap.parse_args()
    alerts = load(a.file)
    if a.total:
        print(len(alerts)); return
    if a.count:
        print(sum(1 for x in alerts if x.get("rule") == a.count
                  and (a.user is None or x.get("output_fields", {}).get("ka.user.name") == a.user)))
        return
    if a.top:
        c = collections.Counter(x.get("rule") for x in alerts)
        for rule, n in c.most_common(a.top):
            prio = next(x.get("priority") for x in alerts if x.get("rule") == rule)
            print(f"{n:5d}  {prio:<9} {rule}")
        if len(c) > a.top:
            print(f"       ... and {len(c) - a.top} more rules")
        return
    if a.timeline:
        for x in alerts:
            f = x.get("output_fields", {})
            t = (x.get("time") or "")[11:19]
            user = f.get("ka.user.name", "")
            user = user.replace("system:serviceaccount:", "sa:")
            target = f.get("ka.target.name") or f.get("ka.uri") or ""
            sub = f.get("ka.target.subresource") or ""
            res = f.get("ka.target.resource")
            what = (f"{res}/{target}" if res else target) + (f" {sub}" if sub and sub != "<NA>" else "")
            print(f"{t}  {x.get('priority', ''):<9} {x.get('rule', '')[:52]:<52} {user[:26]:<26} {what[:48]}")
        return
    ap.print_help()

if __name__ == "__main__":
    sys.exit(main())
