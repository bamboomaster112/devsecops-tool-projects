#!/usr/bin/env python3
"""Build a seccomp profile that allows only the system calls in an strace log, plus the runtime's own.

  make_profile.py trace.txt runc-start.txt [--without NAME,...] > profile.json
  make_profile.py trace.txt --names                         the system calls in the trace, one per line

Everything else returns EPERM ("Operation not permitted"), which programs report as a normal error.
"""
import json
import re
import sys


def traced(path):
    names = set()
    with open(path) as f:
        for line in f:
            m = re.match(r"^\d+\s+([a-z0-9_]+)\(", line)
            if m:
                names.add(m.group(1))
    return names


def main():
    names = traced(sys.argv[1])
    if sys.argv[2] == "--names":
        print("\n".join(sorted(names)))
        return
    with open(sys.argv[2]) as f:
        names |= {line.strip() for line in f if line.strip() and not line.startswith("#")}
    if "--without" in sys.argv:
        names -= set(sys.argv[sys.argv.index("--without") + 1].split(","))
    profile = {
        "defaultAction": "SCMP_ACT_ERRNO",
        "defaultErrnoRet": 1,
        "architectures": ["SCMP_ARCH_X86_64", "SCMP_ARCH_X86", "SCMP_ARCH_X32"],
        "syscalls": [{"names": sorted(names), "action": "SCMP_ACT_ALLOW"}],
    }
    print(json.dumps(profile, indent=2))


if __name__ == "__main__":
    main()
