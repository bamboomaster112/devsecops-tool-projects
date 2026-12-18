"""Score the five scanners against the zoo's ground truth.

Usage: python3 score.py <cases.tsv> <hits.tsv> <out.json>
hits.tsv has one "<case id> <tool> <rule>" line per finding. Prints the results table and the
totals, and writes the numbers to out.json for the checks in run.sh.
"""
import itertools
import json
import sys

TOOLS = ["gitleaks", "trufflehog", "detect-secrets", "semgrep", "kingfisher"]
W = [10, 12, 16, 9, 12]  # column widths, so the table fits a 121-column terminal

cases = [line.rstrip("\n").split("\t") for line in open(sys.argv[1]) if line.strip() and not line.startswith("#")]
hits = {}
for line in open(sys.argv[2]):
    parts = line.split()
    if len(parts) >= 2:
        hits.setdefault(parts[1], set()).add(parts[0])

real = [c[0] for c in cases if c[1] == "real"]
decoy = [c[0] for c in cases if c[1] == "decoy"]

print("    {:<4} {:<5} {:<36}".format("case", "kind", "what") + "".join(f"{t:>{w}}" for t, w in zip(TOOLS, W)))
for cid, kind, _, what in cases:
    cells = []
    for t in TOOLS:
        hit = cid in hits.get(t, set())
        cells.append(("found" if hit else "-") if kind == "real" else ("FALSE+" if hit else "."))
    print(f"    {cid:<4} {kind:<5} {what[:36]:<36}" + "".join(f"{c:>{w}}" for c, w in zip(cells, W)))

caught = {t: sorted(set(real) & hits.get(t, set())) for t in TOOLS}
false = {t: sorted(set(decoy) & hits.get(t, set())) for t in TOOLS}
print("    " + "-" * (47 + sum(W)))
print(f"    {'real secrets found (of ' + str(len(real)) + ')':<47}" + "".join(f"{len(caught[t]):>{w}}" for t, w in zip(TOOLS, W)))
print(f"    {'decoys flagged (of ' + str(len(decoy)) + ')':<47}" + "".join(f"{len(false[t]):>{w}}" for t, w in zip(TOOLS, W)))

union = set().union(*[set(v) for v in caught.values()])
only = {c: [t for t in TOOLS if c in caught[t]] for c in real}
unique = {c: ts[0] for c, ts in only.items() if len(ts) == 1}
nobody = [c for c, ts in only.items() if not ts]
pairs = []
for a, b in itertools.combinations(TOOLS, 2):
    found = set(caught[a]) | set(caught[b])
    fp = set(false[a]) | set(false[b])
    pairs.append((len(found), -len(fp), a, b, len(fp)))
pairs.sort(reverse=True)

json.dump({"caught": {t: len(v) for t, v in caught.items()}, "false": {t: len(v) for t, v in false.items()},
           "false_cases": false, "union": len(union), "real": len(real), "decoys": len(decoy),
           "unique": unique, "nobody": nobody,
           "best_pairs": [{"pair": f"{a} + {b}", "found": n, "false": fp} for n, _, a, b, fp in pairs[:3]]},
          open(sys.argv[3], "w"), indent=2)
