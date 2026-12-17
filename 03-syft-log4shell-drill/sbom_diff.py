#!/usr/bin/env python3
"""Compare two Syft JSON SBOMs: what was added, removed and upgraded.

    sbom_diff.py <old.syft.json> <new.syft.json> [--show N]
"""
from __future__ import annotations

import json
import sys


def packages(path: str) -> dict[tuple[str, str], str]:
    with open(path, encoding="utf-8") as fh:
        doc = json.load(fh)
    out: dict[tuple[str, str], str] = {}
    for art in doc.get("artifacts", []):
        version = art.get("version") or "?"
        if version == "UNKNOWN":  # e.g. launcher .exe files inside pip; not packages anyone patches
            continue
        out[(art.get("type", "?"), art.get("name", "?"))] = version
    return out


def main(argv: list[str]) -> int:
    if len(argv) < 3:
        print(__doc__, file=sys.stderr)
        return 2
    show = int(argv[argv.index("--show") + 1]) if "--show" in argv else 8
    old, new = packages(argv[1]), packages(argv[2])
    added = sorted(set(new) - set(old))
    removed = sorted(set(old) - set(new))
    changed = sorted(k for k in set(old) & set(new) if old[k] != new[k])
    print(f"    {len(old)} -> {len(new)} packages: {len(added)} added, {len(removed)} removed, "
          f"{len(changed)} changed version")
    notable = [k for k in changed if k[1] in {"python", "openssl", "libc6", "libssl3", "bash", "pip"}]
    for k in (notable + [k for k in changed if k not in notable])[:show]:
        print(f"      ~ {k[1]:<18} {old[k]} -> {new[k]}  ({k[0]})")
    for k in removed[: max(0, show // 2)]:
        print(f"      - {k[1]:<18} {old[k]}  ({k[0]})")
    for k in added[: max(0, show // 2)]:
        print(f"      + {k[1]:<18} {new[k]}  ({k[0]})")
    print(f"CHANGES {len(added)} {len(removed)} {len(changed)}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
