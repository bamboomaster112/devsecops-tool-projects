#!/usr/bin/env python3
"""One backlog from many scanners (project 78).

  backlog.py --sarif FILE... --triage triage.json --kev kev.json --epss epss.json
             --out-md backlog.md --out-sarif backlog.sarif [--cves-only]

Reads SARIF 2.1.0 from any number of tools and:
  1. normalizes each result (tool, rule, file, line, severity, package, vulnerability ids);
  2. merges duplicates: the same vulnerability in the same package (aliases from OSV-Scanner and Grype join
     CVE and GHSA ids), the same weakness (CWE) within two lines in the same file, the same secret;
  3. applies triage.json: false positives and accepted risks keep their reason, nothing is deleted;
  4. ranks what is left: CISA KEV first, then EPSS, then severity;
  5. writes a Markdown backlog and one merged SARIF file, with suppressions for what triage closed.
With --cves-only it prints the CVE ids found (to fetch their EPSS scores) and stops.
"""
import argparse, fnmatch, json, re, sys
from collections import defaultdict

CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}")
GHSA_RE = re.compile(r"GHSA(?:-[23456789cfghjmpqrvwx]{4}){3}")
SEV_ORDER = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFO": 0}
# Bandit's SARIF has no CWE; these are the CWEs Semgrep's rules use for the same weaknesses, so the two merge.
BANDIT_CWE = {"B608": "CWE-89", "B602": "CWE-78", "B604": "CWE-78", "B605": "CWE-78", "B607": "CWE-78",
              "B404": "CWE-78", "B506": "CWE-502", "B301": "CWE-502", "B201": "CWE-489", "B324": "CWE-327",
              "B104": "CWE-605", "B101": "CWE-703", "B105": "CWE-259", "B106": "CWE-259"}

def sev_from_score(s):
    s = float(s)
    return "CRITICAL" if s >= 9 else "HIGH" if s >= 7 else "MEDIUM" if s >= 4 else "LOW" if s > 0 else "INFO"

def norm_path(uri):
    uri = re.sub(r"^file://", "", uri or "")
    uri = re.sub(r"^.*/app/", "", uri) if "/app/" in uri else uri
    return re.sub(r"^(\./|/)+", "", uri) or "?"

def load(paths):
    out = []
    for p in paths:
        d = json.load(open(p))
        for run in d.get("runs", []):
            tool = run["tool"]["driver"]["name"].split()[0].lower()   # "Semgrep OSS" -> semgrep
            rules = {r["id"]: r for r in run["tool"]["driver"].get("rules", [])}
            for r in run.get("results", []):
                rid = r.get("ruleId", "")
                rule = rules.get(rid, {})
                props, rprops = rule.get("properties", {}), r.get("properties", {})
                loc = (r.get("locations") or [{}])[0].get("physicalLocation", {})
                text = r.get("message", {}).get("text", "")
                blob = " ".join([rid, text, json.dumps(rule.get("help", {})), json.dumps(rule.get("shortDescription", {}))])
                f = {"tool": tool, "rule": rid, "path": norm_path(loc.get("artifactLocation", {}).get("uri")),
                     "line": (loc.get("region") or {}).get("startLine") or 0, "message": text.split("\n")[0][:160],
                     "ids": sorted(set(CVE_RE.findall(blob)) | set(GHSA_RE.findall(blob))), "package": None,
                     "version": None, "fixed": None, "cwe": None, "severity": "MEDIUM"}
                if tool == "semgrep":
                    f["rule"] = rid.split(".")[-1]
                    cwe = [t for t in props.get("tags", []) if t.startswith("CWE-")]
                    f["cwe"] = cwe[0].split(":")[0] if cwe else None
                    level = r.get("level") or rule.get("defaultConfiguration", {}).get("level") or "warning"
                    f["severity"] = {"error": "HIGH", "warning": "MEDIUM", "note": "LOW"}.get(level, "MEDIUM")
                elif tool == "bandit":
                    f["cwe"] = BANDIT_CWE.get(rid)
                    f["severity"] = rprops.get("issue_severity", "MEDIUM").upper()
                elif tool == "gitleaks":
                    f["kind"] = "secret"; f["severity"] = "HIGH"
                elif tool in ("trivy", "grype", "osv-scanner"):
                    m = (re.search(r"Package: ([^\s|]+)", text) or re.search(r"package: ([^,\s]+)", text)
                         or re.search(r"Package '([^@']+)@", text) or re.search(r"Package: (\S+)", json.dumps(rule.get("help", {}))))
                    f["package"] = m.group(1).lower() if m else None
                    v = re.search(r"Installed Version: (\S+)|version ([^\s,]+)|@([^']+)'", text)
                    f["version"] = next((g for g in v.groups() if g), None) if v else None
                    fx = re.search(r"Fixed Version: ([^|\n]+)", text) or re.search(r"Fix Version: ([^\\\n]+)", json.dumps(rule.get("help", {})))
                    f["fixed"] = fx.group(1).strip() if fx else None
                    score = props.get("security-severity")
                    tags = [t for t in props.get("tags", []) if t in SEV_ORDER]
                    f["severity"] = tags[0] if tags else sev_from_score(score) if score else "MEDIUM"
                    f["kind"] = "dependency"
                f.setdefault("kind", "code")
                out.append(f)
    return out

def merge(findings):
    # Vulnerability aliases: any finding that names two ids (OSV: CVE plus GHSA) joins them.
    parent = {}
    def find(x):
        parent.setdefault(x, x)
        while parent[x] != x:
            parent[x] = parent[parent[x]]; x = parent[x]
        return x
    for f in findings:
        for a in f["ids"][1:]:
            parent[find(a)] = find(f["ids"][0])
        for a in f["ids"]:
            find(a)
    groups = {}
    for f in findings:
        if f["kind"] == "dependency" and f["ids"] and f["package"]:
            root = find(f["ids"][0])
            key = ("dep", f["package"], root)
        elif f["kind"] == "secret":
            key = ("secret", f["path"], f["line"])
        else:
            key = None
            for k, g in groups.items():
                if k[0] == "code" and k[1] == f["path"] and f["cwe"] and k[2] == f["cwe"] and abs(g["line"] - f["line"]) <= 2:
                    key = k; break
            key = key or ("code", f["path"], f["cwe"] or f["rule"], f["line"])
        g = groups.setdefault(key, {"kind": f["kind"], "path": f["path"], "line": f["line"], "package": f.get("package"),
                                    "version": f.get("version"), "fixed": None, "ids": set(), "rules": set(), "tools": set(),
                                    "cwe": f.get("cwe"), "severity": "INFO", "message": f["message"], "raw": 0})
        g["tools"].add(f["tool"]); g["rules"].add(f["rule"]); g["ids"].update(f["ids"]); g["raw"] += 1
        g["fixed"] = g["fixed"] or f.get("fixed")
        if SEV_ORDER.get(f["severity"], 0) > SEV_ORDER.get(g["severity"], 0):
            g["severity"] = f["severity"]
    for g in groups.values():
        all_ids = set()
        for i in g["ids"]:
            all_ids |= {x for x in parent if find(x) == find(i)}
        g["ids"] = sorted(all_ids)
        g["cve"] = next((i for i in g["ids"] if i.startswith("CVE-")), None)
        g["id"] = g["cve"] or (g["ids"][0] if g["ids"] else sorted(g["rules"])[0])
    return list(groups.values())

def triage(groups, rules):
    for g in groups:
        g["status"], g["reason"], g["until"] = "open", "", None
        for t in rules:
            m = t["match"]
            if "tool" in m and m["tool"] not in g["tools"]: continue
            if "rule" in m and not any(re.fullmatch(m["rule"], r) for r in g["rules"]): continue
            if "path" in m and not fnmatch.fnmatch(g["path"], m["path"]): continue
            if "vuln" in m and m["vuln"] not in g["ids"]: continue
            if "package" in m and m["package"] != g["package"]: continue
            g["status"], g["reason"], g["until"] = t["status"], t["reason"], t.get("until")
            break

def rank(groups, kev, epss):
    for g in groups:
        k = kev.get(g["cve"]) if g["cve"] else None
        e = epss.get(g["cve"]) if g["cve"] else None
        g["kev"] = k; g["epss"] = float(e["epss"]) if e else None; g["pct"] = float(e["percentile"]) if e else None
        if g["status"] != "open": g["priority"] = "closed"
        elif k: g["priority"] = "P1"
        elif (g["epss"] or 0) >= 0.10 or (g["kind"] == "code" and g["severity"] == "HIGH" and len(g["tools"]) >= 2) or g["kind"] == "secret":
            g["priority"] = "P2"
        elif g["severity"] in ("CRITICAL", "HIGH"): g["priority"] = "P3"
        else: g["priority"] = "P4"
    order = {"P1": 0, "P2": 1, "P3": 2, "P4": 3, "closed": 4}
    groups.sort(key=lambda g: (order[g["priority"]], -(g["epss"] or 0), -SEV_ORDER.get(g["severity"], 0), g["path"], g["line"]))

def what(g):
    if g["kind"] == "dependency": return f"{g['id']} in {g['package']} {g['version'] or ''}".strip()
    if g["kind"] == "secret": return "secret: " + "/".join(sorted(g["rules"]))
    return f"{g['cwe'] or ''} {g['message'][:70]}".strip()

def write_md(groups, path, totals):
    L = ["# Security backlog", "", f"{totals['raw']} results from {totals['tools']} tools -> {len(groups)} findings "
         f"after merging -> {sum(1 for g in groups if g['status'] == 'open')} open.", "",
         "| Priority | Finding | Where | Tools | Severity | EPSS | KEV | Fix / reason |", "|---|---|---|---|---|---|---|---|"]
    for g in groups:
        where = g["path"] if g["kind"] == "dependency" else f"{g['path']}:{g['line']}"
        epss = f"{g['epss']:.3f}" if g["epss"] is not None else ""
        kev = f"yes ({g['kev']['dateAdded']})" if g["kev"] else ""
        fix = g["reason"] + (f" (until {g['until']})" if g["until"] else "") if g["status"] != "open" else (f"upgrade to {g['fixed']}" if g["fixed"] else "")
        L.append(f"| {g['priority']} | {what(g)} | {where} | {', '.join(sorted(g['tools']))} | {g['severity']} | {epss} | {kev} | {fix} |")
    open(path, "w").write("\n".join(L) + "\n")

def write_sarif(groups, path):
    rules, results = {}, []
    for g in groups:
        rules.setdefault(g["id"], {"id": g["id"], "shortDescription": {"text": what(g)[:120]}})
        r = {"ruleId": g["id"], "level": {"CRITICAL": "error", "HIGH": "error", "MEDIUM": "warning"}.get(g["severity"], "note"),
             "message": {"text": what(g)},
             "locations": [{"physicalLocation": {"artifactLocation": {"uri": g["path"]}, "region": {"startLine": max(g["line"], 1)}}}],
             "properties": {"priority": g["priority"], "tools": sorted(g["tools"]), "aliases": g["ids"], "epss": g["epss"],
                            "epssPercentile": g["pct"], "cisaKev": bool(g["kev"]), "package": g["package"], "fixedVersion": g["fixed"]}}
        if g["status"] != "open":
            r["suppressions"] = [{"kind": "external", "status": "accepted",
                                  "justification": f"{g['status']}: {g['reason']}" + (f" (until {g['until']})" if g["until"] else "")}]
        results.append(r)
    sarif = {"version": "2.1.0", "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
             "runs": [{"tool": {"driver": {"name": "kbx-backlog", "informationUri": "https://github.com/bamboomaster112/devsecops-tool-projects",
                                           "rules": list(rules.values())}}, "results": results}]}
    json.dump(sarif, open(path, "w"), indent=1)

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--sarif", nargs="+", required=True)
    ap.add_argument("--triage"); ap.add_argument("--kev"); ap.add_argument("--epss")
    ap.add_argument("--out-md"); ap.add_argument("--out-sarif"); ap.add_argument("--cves-only", action="store_true")
    ap.add_argument("--summary", action="store_true")
    a = ap.parse_args()
    raw = load(a.sarif)
    groups = merge(raw)
    if a.cves_only:
        print("\n".join(sorted({g["cve"] for g in groups if g["cve"]}))); return
    triage(groups, json.load(open(a.triage)) if a.triage else [])
    kev = {v["cveID"]: v for v in json.load(open(a.kev))["vulnerabilities"]} if a.kev else {}
    epss = {}
    if a.epss:
        for row in json.load(open(a.epss)):
            epss[row["cve"]] = row
    rank(groups, kev, epss)
    totals = {"raw": len(raw), "tools": len({f["tool"] for f in raw})}
    if a.out_md: write_md(groups, a.out_md, totals)
    if a.out_sarif: write_sarif(groups, a.out_sarif)
    per_tool = defaultdict(int)
    for f in raw: per_tool[f["tool"]] += 1
    json.dump({"raw": len(raw), "per_tool": per_tool, "findings": len(groups),
               "by_kind": {k: sum(1 for g in groups if g["kind"] == k) for k in ("dependency", "code", "secret")},
               "multi_tool": sum(1 for g in groups if len(g["tools"]) > 1),
               "closed": sum(1 for g in groups if g["status"] != "open"),
               "priority": {p: sum(1 for g in groups if g["priority"] == p) for p in ("P1", "P2", "P3", "P4", "closed")}},
              sys.stdout)

if __name__ == "__main__":
    main()
