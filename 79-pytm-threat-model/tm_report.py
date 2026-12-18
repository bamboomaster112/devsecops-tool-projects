#!/usr/bin/env python3
"""Summaries of pytm's JSON output (project 79).

  tm_report.py FILE --count                       number of threats
  tm_report.py FILE --severity                    threats per severity
  tm_report.py FILE --elements                    threats per element
  tm_report.py FILE --top SEVERITY [N]            threats of one severity, one line each
  tm_report.py FILE --excluded                    threats ruled out by an assumption, with the assumption
  tm_report.py FILE --all                         every threat, one line each
  tm_report.py OLD NEW --diff                     threats in OLD that are gone in NEW, per element
"""
import collections, json, sys

ORDER = ["Very High", "High", "Medium", "Low", "Very Low", "Info"]

def load(p):
    return json.load(open(p))

def line(f):
    return f"{f['severity']:<9} {f['threat_id']:<6} {f['target'][:16]:<16} {f['description'][:62]}"

def main():
    a = sys.argv[1:]
    if "--diff" in a:
        old, new = load(a[0])["findings"], load(a[1])["findings"]
        keep = {(f["target"], f["threat_id"]) for f in new}
        gone = collections.defaultdict(list)
        for f in old:
            if (f["target"], f["threat_id"]) not in keep:
                gone[f["target"]].append(f["threat_id"])
        for t, ids in sorted(gone.items(), key=lambda x: -len(x[1])):
            print(f"{len(ids):4d}  {t[:18]:<18} {' '.join(sorted(set(ids)))[:96]}")
        return
    d = load(a[0]); f = d["findings"]; flag = a[1]
    if flag == "--count":
        print(len(f))
    elif flag == "--severity":
        c = collections.Counter(x["severity"] for x in f)
        print(", ".join(f"{s} {c[s]}" for s in ORDER if c.get(s)))
    elif flag == "--elements":
        c = collections.Counter(x["target"] for x in f)
        for t, n in c.most_common():
            print(f"{n:4d}  {t}")
    elif flag == "--top":
        n = int(a[3]) if len(a) > 3 else 99
        for x in [x for x in f if x["severity"] == a[2]][:n]:
            print(line(x))
    elif flag == "--excluded":
        for x in d.get("excluded_findings", []):
            why = (x.get("assumption") or {}).get("name") if isinstance(x.get("assumption"), dict) else x.get("assumption")
            print(f"{x['threat_id']:<6} {x['target'][:16]:<16} {x['description'][:36]:<36} <- {str(why)[:52]}")
    elif flag == "--all":
        for x in sorted(f, key=lambda x: (ORDER.index(x["severity"]) if x["severity"] in ORDER else 9, x["target"])):
            print(line(x))

if __name__ == "__main__":
    main()
