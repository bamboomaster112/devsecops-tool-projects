#!/usr/bin/env python3
"""Unpack every layer of a `docker save` archive into its own folder.

    extract_layers.py <image.tar> <out-dir>

Prints one line per layer: index, size and the instruction that created it, so you can
see which layer a finding came from. Device files, links that point outside the folder
and ownership are skipped: we only want file contents to scan.
"""
from __future__ import annotations

import json
import sys
import tarfile
from pathlib import Path


def safe_members(tf: tarfile.TarFile, dest: Path):
    for m in tf.getmembers():
        if not (m.isfile() or m.isdir()):
            continue
        target = (dest / m.name).resolve()
        if not str(target).startswith(str(dest.resolve())):
            continue  # path traversal in a layer: skip it
        m.mode = 0o644 if m.isfile() else 0o755
        m.uid = m.gid = 0
        m.uname = m.gname = ""
        yield m


def main(argv: list[str]) -> int:
    if len(argv) != 3:
        print(__doc__, file=sys.stderr)
        return 2
    image_tar, out = Path(argv[1]), Path(argv[2])
    out.mkdir(parents=True, exist_ok=True)
    with tarfile.open(image_tar) as outer:
        manifest = json.load(outer.extractfile("manifest.json"))[0]
        config = json.load(outer.extractfile(manifest["Config"]))
        history = [h for h in config.get("history", []) if not h.get("empty_layer")]
        for i, layer in enumerate(manifest["Layers"]):
            dest = out / f"layer-{i:02d}"
            dest.mkdir(exist_ok=True)
            blob = outer.extractfile(layer)
            with tarfile.open(fileobj=blob, mode="r:*") as inner:
                members = list(safe_members(inner, dest))
                inner.extractall(dest, members=members, filter="fully_trusted") \
                    if sys.version_info >= (3, 12) else inner.extractall(dest, members=members)
            created = history[i]["created_by"] if i < len(history) else "?"
            created = created.replace("/bin/sh -c ", "").strip()[:90]
            print(f"    layer-{i:02d}  {len(members):5d} entries  {created}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
