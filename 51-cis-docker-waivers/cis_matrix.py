#!/usr/bin/env python3
"""Turn a Cinc Auditor JSON report of the CIS Docker profile into a control x container table.

Each docker-5.x test describes one container (its inspect data includes Name="/<name>"), so the results
can be grouped per container. A control with a waiver shows as "waived" while the waiver is valid; an
expired waiver is evaluated normally and the table says so.

  cis_matrix.py report.json                 print the table
  cis_matrix.py report.json --fails NAME    print how many controls NAME fails (waived ones do not count)
  cis_matrix.py report.json --failing NAME  print the controls NAME fails, comma-separated
  cis_matrix.py report.json --cell ID NAME  print the verdict for one control and container
"""
import json
import re
import sys

NAME = re.compile(r'Name="/([^"]+)"')


def load(path):
    with open(path) as f:
        report = json.load(f)
    rows = {}
    for control in report["profiles"][0]["controls"]:
        waiver = control.get("waiver_data") or {}
        message = waiver.get("message", "")
        waived = bool(waiver) and waiver.get("run") and not waiver.get("skipped_due_to_waiver") and message == ""
        expired = "expired" in message.lower()
        cells = rows.setdefault(control["id"], {})
        for result in control.get("results", []):
            match = NAME.search(result.get("code_desc", ""))
            name = match.group(1) if match else "(mounts)"
            status = result["status"]
            cell = cells.setdefault(name, {"failed": 0, "passed": 0, "skipped": 0})
            cell[status] = cell.get(status, 0) + 1
            cell["waived"], cell["expired"] = waived, expired
    return rows


def verdict(cell):
    if cell is None:
        return "-"
    if cell["failed"]:
        if cell["waived"]:
            return "waived"
        return "FAIL (expired waiver)" if cell["expired"] else "FAIL"
    return "pass" if cell["passed"] else "skipped"


def order(cid):
    return [int(p) for p in cid.split("-")[1].split(".")]


def main():
    rows = load(sys.argv[1])
    if len(sys.argv) == 4 and sys.argv[2] in ("--fails", "--failing"):
        failing = [cid for cid, cells in rows.items() if verdict(cells.get(sys.argv[3])).startswith("FAIL")]
        print(len(failing) if sys.argv[2] == "--fails" else ",".join(sorted(failing, key=order)))
        return
    if len(sys.argv) == 5 and sys.argv[2] == "--cell":
        print(verdict(rows.get(sys.argv[3], {}).get(sys.argv[4])))
        return
    names = ["kbx51-legacy", "kbx51-hardened", "kbx51-auditor"]
    print("    %-12s %-23s %-23s %s" % ("control", *names))
    for cid in sorted(rows, key=order):
        cells = rows[cid]
        if set(cells) == {"(mounts)"}:
            mounts = cells["(mounts)"]
            print("    %-12s %d of %d bind mounts include docker.sock" % (cid, mounts["failed"], mounts["failed"] + mounts["passed"]))
            continue
        print("    %-12s %-23s %-23s %s" % (cid, *(verdict(cells.get(n)) for n in names)))


if __name__ == "__main__":
    main()
