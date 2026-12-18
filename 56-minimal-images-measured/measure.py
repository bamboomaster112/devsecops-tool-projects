#!/usr/bin/env python3
"""Compare images from their Syft SBOMs and Grype results.

  measure.py OUT NAME...            the table: size, packages, CVEs by severity, fixable, package manager
  measure.py OUT NAME --packages    how many packages Syft found
  measure.py OUT NAME --os-cves     how many CVEs are in operating system packages (deb, apk)
  measure.py OUT NAME --binary-cves how many CVEs are in the Go binary (go-module)
  measure.py OUT NAME --cves        all CVEs
  measure.py OUT NAME --top N       the N packages with the most CVEs

OUT holds sbom-NAME.json, vulns-NAME.json and size-NAME.txt for each NAME.
"""
import collections
import json
import os
import sys

SEVERITIES = ["Critical", "High", "Medium", "Low", "Negligible", "Unknown"]


def load(out, name):
    with open(os.path.join(out, f"sbom-{name}.json")) as f:
        sbom = json.load(f)
    with open(os.path.join(out, f"vulns-{name}.json")) as f:
        matches = json.load(f)["matches"]
    with open(os.path.join(out, f"size-{name}.txt")) as f:
        size = int(f.read().strip())
    return sbom["artifacts"], matches, size


def main():
    out, names = sys.argv[1], [a for a in sys.argv[2:] if not a.startswith("--") and not a.isdigit()]
    flags = [a for a in sys.argv[2:] if a.startswith("--")]
    if flags:
        artifacts, matches, _ = load(out, names[0])
        flag = flags[0]
        if flag == "--packages":
            print(len(artifacts))
        elif flag == "--os-cves":
            print(sum(m["artifact"]["type"] in ("deb", "apk") for m in matches))
        elif flag == "--binary-cves":
            print(sum(m["artifact"]["type"] == "go-module" for m in matches))
        elif flag == "--cves":
            print(len(matches))
        elif flag == "--top":
            top = collections.Counter(m["artifact"]["name"] for m in matches).most_common(int(sys.argv[-1]))
            print(", ".join("%s %d" % kv for kv in top))
        return
    print("    %-11s %8s %9s %6s %5s %5s %5s %5s %8s  %s" % (
        "image", "size MB", "packages", "CVEs", "crit", "high", "med", "low", "fixable", "package manager"))
    for name in names:
        artifacts, matches, size = load(out, name)
        sev = collections.Counter(m["vulnerability"]["severity"] for m in matches)
        fixable = sum(m["vulnerability"].get("fix", {}).get("state") == "fixed" for m in matches)
        managers = sorted({a["name"] for a in artifacts if a["name"] in ("apt", "apk-tools")}) or ["none"]
        print("    %-11s %8.1f %9d %6d %5d %5d %5d %5d %8d  %s" % (
            name, size / 1e6, len(artifacts), len(matches), sev["Critical"], sev["High"], sev["Medium"],
            sev["Low"], fixable, ", ".join(managers)))


if __name__ == "__main__":
    main()
