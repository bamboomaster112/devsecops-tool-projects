"""Summarise an Nmap XML report: one line per open port, then each NSE script's output, indented.

Usage: python3 nmap_report.py <scan.xml> [--json out.json]
The JSON form ({"host:port": {"service": ..., "version": ..., "scripts": {id: output}}}) is what run.sh checks.
"""
import json
import sys
import xml.etree.ElementTree as ET

NAMES = {"192.168.237.10": "web", "192.168.237.20": "files", "192.168.237.30": "cache", "192.168.237.40": "bastion"}

root = ET.parse(sys.argv[1]).getroot()
result = {}
for host in root.findall("host"):
    addr = host.find("address").get("addr")
    for port in host.findall("ports/port"):
        if port.find("state").get("state") != "open":
            continue
        svc = port.find("service")
        name = svc.get("name", "?") if svc is not None else "?"
        version = " ".join(filter(None, [svc.get(k) for k in ("product", "version", "extrainfo")])) if svc is not None else ""
        scripts = {s.get("id"): s.get("output", "").strip() for s in port.findall("script")}
        result[f"{addr}:{port.get('portid')}"] = {"service": name, "version": version, "scripts": scripts}

for key, r in result.items():
    addr, port = key.split(":")
    print(f"    {NAMES.get(addr, addr):<8} {key:<21} {r['service']:<10} {r['version']}")
    for sid, out in r["scripts"].items():
        lines = [line.strip() for line in out.splitlines() if line.strip()]
        print(f"        {sid}: {lines[0] if lines else ''}")
        for line in lines[1:4]:
            print(f"        {'':<{len(sid) + 2}}{line}")

if len(sys.argv) > 3 and sys.argv[2] == "--json":
    json.dump(result, open(sys.argv[3], "w"), indent=2)
