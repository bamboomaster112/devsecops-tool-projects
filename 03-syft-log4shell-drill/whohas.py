#!/usr/bin/env python3
"""Answer "which of our images ship package X?" from a folder of Syft JSON SBOMs.

    whohas.py <sbom-dir> <package-name> [--affected ">=2.0.0,<2.15.0"] [--quiet]

Matches the package name exactly (log4j-core is not log4j-api, and not log4j 1.x).
With --affected, every hit is labelled AFFECTED or ok against a simple version range.
Exit code: 0 when nothing is affected, 1 when at least one hit is affected.
"""
from __future__ import annotations

import json
import re
import sys
import time
from pathlib import Path


def vkey(version: str) -> tuple:
    """Comparable key for versions like 2.14.1, 2.0-beta9, 1.2.17."""
    parts = re.split(r"[.\-]", version)
    key = []
    for p in parts:
        if p.isdigit():
            key.append((1, int(p), ""))
        else:  # pre-release tags sort below the release
            key.append((0, 0, p))
    return tuple(key)


def in_range(version: str, spec: str) -> bool:
    for cond in spec.split(","):
        m = re.match(r"\s*(>=|<=|>|<|==)\s*(\S+)", cond)
        if not m:
            raise SystemExit(f"bad range: {cond!r}")
        op, bound = m.groups()
        a, b = vkey(version), vkey(bound)
        ok = {">=": a >= b, "<=": a <= b, ">": a > b, "<": a < b, "==": a == b}[op]
        if not ok:
            return False
    return True


def main(argv: list[str]) -> int:
    if len(argv) < 3:
        print(__doc__, file=sys.stderr)
        return 2
    folder, name = Path(argv[1]), argv[2]
    spec = argv[argv.index("--affected") + 1] if "--affected" in argv else None
    quiet = "--quiet" in argv

    started = time.perf_counter()
    hits, scanned, packages = [], 0, 0
    for sbom in sorted(folder.glob("*.syft.json")):
        doc = json.loads(sbom.read_text(encoding="utf-8"))
        scanned += 1
        image = doc.get("source", {}).get("metadata", {}).get("userInput") or sbom.stem
        packages += len(doc.get("artifacts", []))
        for art in doc.get("artifacts", []):
            if art.get("name") != name:
                continue
            meta = art.get("metadata") or {}
            where = meta.get("virtualPath") or (art.get("locations") or [{}])[0].get("path", "?")
            hits.append((image, art.get("version", "?"), where))
    elapsed = time.perf_counter() - started

    affected = 0
    for image, version, where in hits:
        tag = ""
        if spec:
            bad = in_range(version, spec)
            affected += bad
            tag = "AFFECTED" if bad else "ok      "
        if not quiet:
            print(f"    {tag} {image:<20} {name} {version:<10} {where}")
    if not quiet:
        print(f"    searched {packages} packages in {scanned} SBOMs in {elapsed * 1000:.0f} ms: "
              f"{len(hits)} hit(s)" + (f", {affected} affected" if spec else ""))
    return 1 if affected else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
