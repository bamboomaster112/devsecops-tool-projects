#!/usr/bin/env python3
"""Read kube-bench --json output.

  bench_json.py run.json                  totals per section, then each FAIL with what kube-bench found
  bench_json.py run.json --fails          the FAIL test numbers, one per line
  bench_json.py run.json --status NUMBER  PASS, FAIL, WARN or INFO for one test
  bench_json.py before.json after.json --diff   tests whose status changed
"""
import json
import sys


def tests(path):
    with open(path) as f:
        data = json.load(f)
    for control in data["Controls"]:
        for group in control["tests"]:
            for r in group["results"]:
                yield control, r


def short(text, width):
    text = " ".join(str(text or "").split())
    return text if len(text) <= width else text[: width - 3] + "..."


def main():
    args = sys.argv[1:]
    if "--diff" in args:
        before = {r["test_number"]: r["status"] for _, r in tests(args[0])}
        for _, r in tests(args[1]):
            if before.get(r["test_number"]) not in (None, r["status"]):
                print("      %-8s %s -> %s  %s" % (r["test_number"], before[r["test_number"]], r["status"], short(r["test_desc"], 70)))
        return
    if len(args) > 1:
        if args[1] == "--fails":
            print("\n".join(r["test_number"] for _, r in tests(args[0]) if r["status"] == "FAIL"))
        elif args[1] == "--status":
            print(next((r["status"] for _, r in tests(args[0]) if r["test_number"] == args[2]), "missing"))
        return
    with open(args[0]) as f:
        data = json.load(f)
    for control in data["Controls"]:
        print("    %-4s %-44s PASS %3d  FAIL %3d  WARN %3d  INFO %3d" % (
            control["id"], short(control["text"], 44), control["total_pass"], control["total_fail"],
            control["total_warn"], control["total_info"]))
    for control, r in tests(args[0]):
        if r["status"] == "FAIL":
            print("      %-8s %s" % (r["test_number"], short(r["test_desc"], 90)))
            print("               found: %s" % short(r.get("actual_value") or "(not set)", 60))
            print("               wants: %s" % short(r.get("expected_result"), 60))


if __name__ == "__main__":
    main()
