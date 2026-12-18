"""Apply a zap-baseline style rules file to a ZAP JSON report, the way zap-baseline.py does.

Usage: python3 zap_gate.py <rules.conf> <zap report.json>
Prints one line per rule (FAIL-NEW, WARN-NEW, IGNORE, PASS) and exits like zap-baseline.py:
0 = no FAIL or WARN alerts, 1 = at least one FAIL alert, 2 = WARN alerts only.
"""
import json
import sys

rules = {}
for line in open(sys.argv[1]):
    if line.strip() and not line.startswith("#"):
        rid, action, *_ = line.rstrip("\n").split("\t")
        rules[rid] = action

alerts = {}
for a in json.load(open(sys.argv[2]))["site"][0]["alerts"]:
    entry = alerts.setdefault(a["pluginid"], {"names": [], "count": 0, "risk": a["riskdesc"].split()[0]})
    entry["names"].append(a["name"])
    entry["count"] += int(a["count"])

totals = {"FAIL": 0, "WARN": 0, "IGNORE": 0, "PASS": 0}
order = {"FAIL": 0, "WARN": 1, "IGNORE": 2}
for rid in sorted(alerts, key=lambda r: (order[rules.get(r, "WARN")], r)):
    action = rules.get(rid, "WARN")
    a = alerts[rid]
    label = {"FAIL": "FAIL-NEW", "WARN": "WARN-NEW", "IGNORE": "IGNORE"}[action]
    note = "" if rid in rules else "  <- not in rules"
    names = "; ".join(sorted(set(a["names"])))
    print(f"    {label:<9} {rid:<6} x{a['count']:<3} {a['risk']:<14}{names[:56]}{note}")
    totals[action] += 1
passed = sorted(r for r in rules if r not in alerts)
totals["PASS"] = len(passed)
if passed:
    print(f"    PASS      {', '.join(passed)}  (listed, no alerts)")
print(f"    FAIL-NEW: {totals['FAIL']}  WARN-NEW: {totals['WARN']}  IGNORE: {totals['IGNORE']}  PASS: {totals['PASS']}")
sys.exit(1 if totals["FAIL"] else 2 if totals["WARN"] else 0)
