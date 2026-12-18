#!/usr/bin/env python3
"""Write the witness policy for project 71.

  make_policy.py <pipeline public key> <policy.json> [--expires 2027-12-31T00:00:00Z]

Two steps, test and build, each signed by the pipeline's key (the only functionary). Two Rego rules on the
build step: the command must be exactly the release build, and the git tree must have had no uncommitted
changes. Witness identifies a public key by the SHA-256 of its PEM file.
"""
import argparse, base64, hashlib, json

BUILD_COMMAND = '''package commandrun.build

import rego.v1

expected := ["python3", "-m", "zipapp", "src", "-o", "dist/hello.pyz", "-p", "/usr/bin/env python3"]

deny contains msg if {
  input.exitcode != 0
  msg := "the build command failed"
}

deny contains msg if {
  input.cmd != expected
  msg := sprintf("unexpected build command: %v", [concat(" ", input.cmd)])
}
'''

CLEAN_TREE = '''package git.clean

import rego.v1

deny contains msg if {
  some f
  input.status[f].worktree != "untracked"
  msg := sprintf("built from uncommitted changes: %v (%v)", [f, input.status[f].worktree])
}
'''

TESTS_PASSED = '''package commandrun.test

import rego.v1

deny contains msg if {
  input.exitcode != 0
  msg := "the tests failed"
}
'''

def rego(name, src):
    return {"name": name, "module": base64.b64encode(src.encode()).decode()}

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("pubkey")
    ap.add_argument("out")
    ap.add_argument("--expires", default="2027-12-31T00:00:00Z")
    a = ap.parse_args()
    pem = open(a.pubkey, "rb").read()
    kid = hashlib.sha256(pem).hexdigest()
    who = [{"type": "PublicKey", "publickeyid": kid}]
    att = lambda kind, *regos: dict({"type": f"https://witness.dev/attestations/{kind}/v0.1"},
                                    **({"regopolicies": list(regos)} if regos else {}))
    policy = {
        "expires": a.expires,
        "steps": {
            "test": {"name": "test", "functionaries": who,
                     "attestations": [att("material"), att("command-run", rego("tests-passed", TESTS_PASSED))]},
            "build": {"name": "build", "functionaries": who,
                      "attestations": [att("material"), att("command-run", rego("release-build-command", BUILD_COMMAND)),
                                       att("product"), att("git", rego("clean-tree", CLEAN_TREE))]},
        },
        "publickeys": {kid: {"keyid": kid, "key": base64.b64encode(pem).decode()}},
    }
    json.dump(policy, open(a.out, "w"), indent=2)
    print(kid)

if __name__ == "__main__":
    main()
