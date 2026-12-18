#!/usr/bin/env python3
"""Summarise docker-bench-security JSON logs.

  bench_report.py log.json                  one line per section: PASS, WARN, INFO and NOTE counts, then the score
  bench_report.py log.json --warn [SECTION] the WARN checks, one per line (optionally one section only)
  bench_report.py log.json --count RESULT   how many checks have RESULT
  bench_report.py log.json --score          the score (scored PASS minus scored WARN)
  bench_report.py before.json after.json --diff   checks whose result changed
"""
import collections
import json
import sys


def load(path):
    with open(path) as f:
        return json.load(f)


def results(data):
    for section in data["tests"]:
        for r in section["results"]:
            yield section, r


def main():
    args = sys.argv[1:]
    if "--diff" in args:
        before = {r["id"]: r for _, r in results(load(args[0]))}
        for _, r in results(load(args[1])):
            old = before.get(r["id"], {}).get("result")
            if old and old != r["result"]:
                print("      %-5s %s -> %s  %s" % (r["id"], old, r["result"], r["desc"].split(" (")[0]))
        return
    data = load(args[0])
    if len(args) > 1:
        if args[1] == "--warn":
            for section, r in results(data):
                if r["result"] == "WARN" and (len(args) < 3 or section["id"] == args[2]):
                    print("      %-6s %s" % (r["id"], r["desc"].split(" (")[0]))
        elif args[1] == "--count":
            print(sum(r["result"] == args[2] for _, r in results(data)))
        elif args[1] == "--score":
            print(data["score"])
        return
    for section in data["tests"]:
        c = collections.Counter(r["result"] for r in section["results"])
        print("    %-2s %-40s %s" % (section["id"], section["desc"][:40],
              "  ".join("%s %2d" % (k, c.get(k, 0)) for k in ("PASS", "WARN", "INFO", "NOTE"))))
    print("    checks %d, score %d (scored PASS minus scored WARN)" % (data["checks"], data["score"]))


if __name__ == "__main__":
    main()
