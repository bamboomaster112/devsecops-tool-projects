# 07 · Dockle: climb the CIS Docker Benchmark ladder

> The same small web service, built five times. Rung 0 gets everything wrong; each rung
> fixes one class of problem; rung 4 leaves Dockle with nothing to say.

**Tool:** Dockle 0.4.15 · **Time:** 20 minutes · **Run:** `./07-dockle-cis-ladder/run.sh`

## Did you know?

- Dockle checks the **built image**, not the Dockerfile. It reads the image's history,
  config and files, so it sees what a base image brought in and files a Dockerfile
  "deleted". Its checkpoints come from the CIS Docker Benchmark plus Dockle's own.
- **PwnKit** (CVE-2021-4034) was a bug in `pkexec`, a **setuid-root** program installed by
  default on every major Linux distribution. It had been there for more than 12 years.
  A program without the setuid bit cannot be that kind of door to root.
- Scanners age too. The Debian 13 based `python:3.13-slim` cleans its package lists with
  `apt-get dist-clean`, which Dockle 0.4.15's DKL-DI-0005 check does not recognise, so it
  reports a FATAL the image does not really have. The ladder uses `python:3.13-slim-bookworm`
  (Debian 12, `rm -rf /var/lib/apt/lists/*`) so every finding you see is a real one.
- Docker began **retiring Docker Content Trust** in July 2025. Dockle's content-trust check
  (CIS-DI-0005) is therefore accepted on purpose here, in `.dockleignore`, with the reason
  written next to it.

## The ladder (measured on the KodeBox, 17 Dec 2026)

| Rung | What it fixes | FATAL | WARN | INFO | Still flagged |
|---|---|---|---|---|---|
| 0-worst | (nothing) | 5 | 1 | 2 | password in ENV + `id_rsa` (CIS-DI-0010), `apt-get update` alone (CIS-DI-0007), sudo (DKL-DI-0001), apt cache (DKL-DI-0005), empty password (DKL-LI-0001), root user, no HEALTHCHECK, setuid files |
| 1-no-secrets | no credentials in ENV or files | 4 | 1 | 2 | the same minus CIS-DI-0010 |
| 2-clean-build | COPY, no sudo, no apt, locked password | 0 | 1 | 2 | root user (CIS-DI-0001), no HEALTHCHECK (CIS-DI-0006), setuid files (CIS-DI-0008) |
| 3-least-privilege | `USER app`, `HEALTHCHECK` | 0 | 0 | 1 | setuid/setgid files |
| 4-no-setuid | strip setuid and setgid bits | 0 | 0 | 0 | nothing |

Rung 3 still carries eleven setuid or setgid programs from the base image: `su`, `mount`,
`umount`, `passwd`, `chsh`, `chfn`, `newgrp`, `gpasswd`, `chage`, `expiry` and `unix_chkpwd`.
Rung 4 has none.

`run.sh` prints a scoreboard (FATAL, WARN, INFO, PASS per rung), lists rung 0's problems in
Dockle's own words, shows the setuid files in rung 3 and their absence in rung 4, and uses
`dockle --exit-code 1 --exit-level warn` as a CI gate.

## How this makes you safer

- What ships is what gets checked, including base-image leftovers.
- Non-root plus no setuid binaries removes the usual path from "app bug" to "root".
- Every accepted exception is written down with its reason.

## Run it

```bash
./07-dockle-cis-ladder/run.sh
dockle kbx/dockle-ladder:0        # read the full report for rung 0
```

## Try this next

1. Run Dockle on an image you use every day and see which rung it is on.
2. Rung 4 still has a shell and a package manager. Try a distroless or Chainguard base and rerun.
3. Combine with project 05: Hadolint for the Dockerfile, Dockle for the image.

## Sources

- [Dockle README and CHECKPOINT.md](https://github.com/goodwithtech/dockle)
- [Qualys: PwnKit (CVE-2021-4034)](https://blog.qualys.com/vulnerabilities-threat-research/2022/01/25/pwnkit-local-privilege-escalation-vulnerability-discovered-in-polkits-pkexec-cve-2021-4034)
- [Docker: Retiring Docker Content Trust](https://www.docker.com/blog/retiring-docker-content-trust/)
