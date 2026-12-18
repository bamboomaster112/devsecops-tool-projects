#!/usr/bin/env python3
"""Summarise a Cinc Auditor JSON report of the kbx-asvs-v3 profile: one line per ASVS requirement.

  asvs_report.py report.json                 the table
  asvs_report.py report.json --count STATUS  how many requirements have STATUS (pass, FAIL, skipped)
  asvs_report.py report.json --status ID     pass, FAIL or skipped for one requirement
  asvs_report.py report.json --where ID      the paths where one requirement failed
"""
import json
import re
import sys


def load(path):
    with open(path) as f:
        controls = json.load(f)["profiles"][0]["controls"]
    rows = []
    for c in controls:
        results = c.get("results", [])
        failed = [r for r in results if r["status"] == "failed"]
        skipped = results and all(r["status"] == "skipped" for r in results)
        where = []
        for r in failed:
            m = re.search(r"https://[^/ ]+(/\S*)", r.get("code_desc", ""))
            spot = m.group(1) if m else "?"
            if "headers.Set-Cookie" in r["code_desc"] or " body " in r["code_desc"]:
                spot = "/login (" + ("Set-Cookie" if "Set-Cookie" in r["code_desc"] else "body") + ")"
            if spot not in where:
                where.append(spot)
        status = "skipped" if skipped else ("FAIL" if failed else "pass")
        rows.append({"id": c["id"], "level": c["tags"].get("level"), "title": c["title"], "status": status,
                     "failed": len(failed), "tests": len(results), "where": where})
    return sorted(rows, key=lambda r: [int(x) for x in r["id"].split("-")[1].split(".")])


def main():
    rows = load(sys.argv[1])
    if len(sys.argv) > 2:
        if sys.argv[2] == "--count":
            print(sum(r["status"] == sys.argv[3] for r in rows))
        else:
            row = next(r for r in rows if r["id"] == sys.argv[3])
            print(row["status"] if sys.argv[2] == "--status" else " ".join(row["where"]))
        return
    for r in rows:
        detail = ""
        if r["status"] == "FAIL":
            detail = "%d of %d tests: %s" % (r["failed"], r["tests"], ", ".join(r["where"]))
        print("    %-11s L%s  %-7s %-53s %s" % (r["id"], r["level"], r["status"], r["title"][:53], detail))


if __name__ == "__main__":
    main()
