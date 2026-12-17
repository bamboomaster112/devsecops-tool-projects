#!/usr/bin/env python3
"""Risk-based triage of a Grype JSON report (standard library only).

    triage.py report <grype.json>   numbers, severity-first vs risk-first top 10
    triage.py gate   <grype.json>   exit 1 when a known-exploited (KEV) finding has a fix
    triage.py stat   <grype.json> <name>   one number: matches | kev | fixable | notfixed | epss10
    triage.py has    <grype.json> <CVE>    exit 0 when the CVE appears (directly or as related ID)

Grype adds three signals to every match:
  severity  how bad it is if exploited (from the CVSS data)
  epss      the FIRST EPSS probability that the CVE is exploited in the next 30 days
  kev       present when CISA lists the CVE in its Known Exploited Vulnerabilities catalog
and combines them into a single "risk" number that its table output sorts by.
"""
from __future__ import annotations

import json
import sys
from collections import Counter

SEV_ORDER = ["Critical", "High", "Medium", "Low", "Negligible", "Unknown"]


def load(path: str) -> list[dict]:
    with open(path, encoding="utf-8") as fh:
        return json.load(fh).get("matches", [])


def cves(m: dict) -> list[str]:
    ids = [m["vulnerability"]["id"]] + [r["id"] for r in m.get("relatedVulnerabilities", [])]
    return [i for i in dict.fromkeys(ids)]


def label(m: dict) -> str:
    """Prefer the CVE number people recognise; fall back to the advisory ID."""
    cve = [i for i in cves(m) if i.startswith("CVE-")]
    return cve[0] if cve else m["vulnerability"]["id"]


def kev(m: dict) -> list[dict]:
    return m["vulnerability"].get("knownExploited") or []


def epss(m: dict) -> float:
    scores = m["vulnerability"].get("epss") or []
    return max((s.get("epss", 0.0) for s in scores), default=0.0)


def fixable(m: dict) -> bool:
    return m["vulnerability"].get("fix", {}).get("state") == "fixed"


def sev(m: dict) -> str:
    s = (m["vulnerability"].get("severity") or "Unknown").title()
    return s if s in SEV_ORDER else "Unknown"


def row(m: dict) -> str:
    a = m["artifact"]
    flags = []
    if kev(m):
        ransomware = any(str(k.get("knownRansomwareCampaignUse", "")).lower() == "known" for k in kev(m))
        flags.append("KEV+ransomware" if ransomware else "KEV")
    if fixable(m):
        flags.append("fix:" + ",".join(m["vulnerability"]["fix"].get("versions", [])[:1]))
    return (f"    {sev(m):<9} {label(m):<16} EPSS {epss(m) * 100:5.1f}%  risk {m['vulnerability'].get('risk', 0):5.1f}  "
            f"{a['name']} {a['version']}  {' '.join(flags)}")


def stat(matches: list[dict], name: str) -> int:
    return {
        "matches": len(matches),
        "kev": sum(1 for m in matches if kev(m)),
        "fixable": sum(1 for m in matches if fixable(m)),
        "notfixed": sum(1 for m in matches if not fixable(m)),
        "epss10": sum(1 for m in matches if epss(m) >= 0.10),
    }[name]


def report(matches: list[dict]) -> None:
    by_sev = Counter(sev(m) for m in matches)
    print("    findings: " + "  ".join(f"{s}={by_sev.get(s, 0)}" for s in SEV_ORDER if by_sev.get(s)) +
          f"  | total {len(matches)}")
    print(f"    fixable now: {stat(matches, 'fixable')}   no fix yet: {stat(matches, 'notfixed')}")
    print(f"    EPSS >= 10%: {stat(matches, 'epss10')}   on CISA KEV: {stat(matches, 'kev')}")

    by_severity = sorted(matches, key=lambda m: (SEV_ORDER.index(sev(m)), label(m)))[:10]
    by_risk = sorted(matches, key=lambda m: -(m["vulnerability"].get("risk") or 0))[:10]
    print("\n    Top 10 if you sort by severity (what many teams do):")
    for m in by_severity:
        print(row(m))
    print(f"    -> {sum(1 for m in by_severity if kev(m))} of these 10 are known to be exploited")
    print("\n    Top 10 by Grype's risk score (severity + EPSS + KEV):")
    for m in by_risk:
        print(row(m))
    print(f"    -> {sum(1 for m in by_risk if kev(m))} of these 10 are known to be exploited")


def gate(matches: list[dict]) -> int:
    blockers = [m for m in matches if kev(m) and fixable(m)]
    watch = [m for m in matches if not kev(m) and epss(m) >= 0.5]
    for m in blockers:
        print("    BLOCK " + row(m)[4:])
    for m in watch[:5]:
        print("    WATCH " + row(m)[4:])
    print(f"    gate: {len(blockers)} blocking (KEV with a fix), {len(watch)} to watch (EPSS >= 50%)")
    return 1 if blockers else 0


def main(argv: list[str]) -> int:
    if len(argv) < 3:
        print(__doc__, file=sys.stderr)
        return 2
    cmd, matches = argv[1], load(argv[2])
    if cmd == "report":
        report(matches)
        return 0
    if cmd == "gate":
        return gate(matches)
    if cmd == "stat":
        print(stat(matches, argv[3]))
        return 0
    if cmd == "has":
        return 0 if any(argv[3] in cves(m) for m in matches) else 1
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
