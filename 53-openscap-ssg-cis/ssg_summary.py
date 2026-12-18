#!/usr/bin/env python3
"""Summarise an OpenSCAP XCCDF results file.

  ssg_summary.py results.xml               counts, score and the failing rules with their severity
  ssg_summary.py results.xml --counts      only the counts and the score
  ssg_summary.py results.xml --count R     how many rules have result R (pass, fail, notapplicable, notselected)
  ssg_summary.py results.xml --score       the XCCDF score (0 to 100)
  ssg_summary.py results.xml --result ID   the result of one rule (ID without the xccdf_org... prefix)
"""
import collections
import sys
import xml.etree.ElementTree as ET

NS = "{http://checklists.nist.gov/xccdf/1.2}"
PREFIX = "xccdf_org.ssgproject.content_rule_"


def load(path):
    root = ET.parse(path).getroot()
    rules = {}
    for rr in root.iter(NS + "rule-result"):
        rules[rr.get("idref").replace(PREFIX, "")] = (rr.find(NS + "result").text, rr.get("severity"))
    score = float(next(root.iter(NS + "score")).text)
    return rules, score


def main():
    rules, score = load(sys.argv[1])
    counts = collections.Counter(result for result, _ in rules.values())
    order = ["pass", "fail", "notapplicable", "notselected", "error", "unknown"]
    line = "    " + "   ".join("%s %d" % (k, counts[k]) for k in order if counts.get(k)) + "   score %.1f" % score
    if len(sys.argv) > 2:
        arg = sys.argv[2]
        if arg == "--counts":
            print(line)
        elif arg == "--count":
            print(counts.get(sys.argv[3], 0))
        elif arg == "--score":
            print("%.1f" % score)
        elif arg == "--result":
            print(rules.get(sys.argv[3], ("missing", ""))[0])
        return
    print(line)
    for rule, (result, severity) in sorted(rules.items(), key=lambda kv: kv[0]):
        if result in ("fail", "error", "unknown"):
            print("      %-6s %-8s %s" % (result, severity, rule))


if __name__ == "__main__":
    main()
