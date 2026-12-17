#!/usr/bin/env python3
"""Turn Trivy JSON reports into short, readable summaries (standard library only).

    summarize.py vulns     <report.json>          severity counts and the worst five
    summarize.py secrets   <report.json>          what was found and where (values stay masked)
    summarize.py misconfig <report.json>          failed checks by file
    summarize.py licenses  <report.json>          license categories found in the image
    summarize.py count     <report.json> <kind>   one number: vulns | secrets | misconfig | licenses
    summarize.py ids       <report.json>          unique vulnerability IDs, one per line
    summarize.py purl      <report.json> <pkg> <vuln-id>   the package URL a VEX statement needs
"""
from __future__ import annotations

import json
import sys
from collections import Counter, defaultdict

SEV = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"]


def load(path: str) -> dict:
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def items(report: dict, key: str) -> list[tuple[str, dict]]:
    return [(r.get("Target", "?"), item) for r in report.get("Results", []) for item in (r.get(key) or [])]


def sev_line(rows: list[dict]) -> str:
    c = Counter((r.get("Severity") or "UNKNOWN").upper() for r in rows)
    return "  ".join(f"{s.title()}={c.get(s, 0)}" for s in SEV) + f"  | total {len(rows)}"


def vulns(report: dict) -> None:
    rows = [v for _, v in items(report, "Vulnerabilities")]
    print("    " + sev_line(rows))
    fixable = sum(1 for v in rows if v.get("FixedVersion"))
    print(f"    {fixable} of {len(rows)} can be fixed by upgrading the package")
    rows.sort(key=lambda v: (SEV.index((v.get("Severity") or "UNKNOWN").upper()), v.get("PkgName", "")))
    for v in rows[:5]:
        print(f"    {v.get('Severity', '?'):<8} {v['VulnerabilityID']:<20} {v['PkgName']} "
              f"{v.get('InstalledVersion', '')} -> {v.get('FixedVersion') or 'no fix yet'}")


def secrets(report: dict) -> None:
    for target, s in items(report, "Secrets"):
        print(f"    {s.get('Severity', '?'):<8} {s.get('RuleID')} in {target}:{s.get('StartLine')}")
        print(f"             matched text as Trivy reports it: {s.get('Match', '').strip()}")


def misconfig(report: dict) -> None:
    by_file: dict[str, list[dict]] = defaultdict(list)
    for target, m in items(report, "Misconfigurations"):
        if m.get("Status", "FAIL") == "FAIL":
            by_file[target].append(m)
    for target, rows in by_file.items():
        print(f"    {target}: {sev_line(rows)}")
        rows.sort(key=lambda m: SEV.index((m.get("Severity") or "UNKNOWN").upper()))
        for m in rows[:6]:
            print(f"      {m.get('Severity', '?'):<8} {m.get('ID', ''):<10} {m.get('Title', '')}")


def licenses(report: dict) -> None:
    rows = [lic for _, lic in items(report, "Licenses")]
    by_cat = Counter(lic.get("Category", "unknown") for lic in rows)
    print("    by category: " + ", ".join(f"{k}={v}" for k, v in by_cat.most_common()))
    names = Counter(lic.get("Name", "?") for lic in rows)
    print("    most common: " + ", ".join(f"{k} ({v})" for k, v in names.most_common(5)))


def count(report: dict, kind: str) -> int:
    key = {"vulns": "Vulnerabilities", "secrets": "Secrets",
           "misconfig": "Misconfigurations", "licenses": "Licenses"}[kind]
    rows = [r for _, r in items(report, key)]
    if kind == "misconfig":
        rows = [r for r in rows if r.get("Status", "FAIL") == "FAIL"]
    return len(rows)


def main(argv: list[str]) -> int:
    if len(argv) < 3:
        print(__doc__, file=sys.stderr)
        return 2
    cmd, report = argv[1], load(argv[2])
    if cmd == "vulns":
        vulns(report)
    elif cmd == "secrets":
        secrets(report)
    elif cmd == "misconfig":
        misconfig(report)
    elif cmd == "licenses":
        licenses(report)
    elif cmd == "count":
        print(count(report, argv[3]))
    elif cmd == "ids":
        print("\n".join(sorted({v["VulnerabilityID"] for _, v in items(report, "Vulnerabilities")})))
    elif cmd == "purl":
        pkg, vid = argv[3].lower(), argv[4]
        for _, v in items(report, "Vulnerabilities"):
            if v.get("PkgName", "").lower() == pkg and v["VulnerabilityID"] == vid:
                print(v.get("PkgIdentifier", {}).get("PURL", ""))
                return 0
        return 1
    else:
        print(__doc__, file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
