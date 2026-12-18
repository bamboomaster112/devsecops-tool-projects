"""What pip's resolver would check: does every pin in a requirements file satisfy the
requirements of the other pins? Reads each pinned release's metadata from PyPI.

    python check_pins.py requirements.txt
Prints one line per broken or missing requirement; prints nothing when the pins agree.
"""
import json
import sys
import urllib.request

from packaging.requirements import Requirement
from packaging.utils import canonicalize_name as canon

pins = {}
for line in open(sys.argv[1]):
    line = line.split("#")[0].strip()
    if "==" in line:
        name, version = line.split("==")
        pins[canon(name)] = (name, version)

for name, version in pins.values():
    url = f"https://pypi.org/pypi/{name}/{version}/json"
    info = json.load(urllib.request.urlopen(url, timeout=20))["info"]
    for spec in info.get("requires_dist") or []:
        req = Requirement(spec)
        if req.marker and not req.marker.evaluate({"extra": ""}):
            continue  # optional extras and other platforms
        dep = canon(req.name)
        if dep in pins and not req.specifier.contains(pins[dep][1], prereleases=True):
            print(f"{name} {version} needs {req.name}{req.specifier}; the file pins {pins[dep][0]}=={pins[dep][1]}")
        elif dep not in pins:
            print(f"{name} {version} needs {req.name}{req.specifier}; the file does not list it")
