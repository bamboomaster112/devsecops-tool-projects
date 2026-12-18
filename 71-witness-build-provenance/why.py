#!/usr/bin/env python3
"""Turn a failed `witness verify` log into one line per reason (project 71)."""
import re, sys

log = open(sys.argv[1], encoding="utf-8", errors="replace").read().replace("\\n", "\n").replace('\\"', "'")
reasons = []
for m in re.finditer(r"policy was denied due to: ([^\n\"]+)", log):
    reasons.append("Rego: " + m.group(1).strip())
for step in re.findall(r"collection rejected: (\w+), Reason: no verifiers present", log):
    reasons.append(f"step {step}: signed by a key the policy does not trust")
if not reasons and "no passed collections present" in log:
    reasons.append("no attestation from the pipeline names this artifact's SHA-256")
seen = []
for r in reasons:
    if r not in seen:
        seen.append(r)
print("\n".join(seen[:3]) if seen else "verification failed (see out/verify.log)")
