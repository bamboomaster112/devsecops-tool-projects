# 51 · CIS Docker Benchmark as Code, with Waivers

> A platform team runs the DevSec CIS Docker Benchmark profile against three running containers: a privileged legacy app, a hardened app, and the auditor itself. The legacy app fails seven controls. One control fails everywhere, so the team writes a dated waiver for it, and the lab shows why a waiver must be checked as carefully as a finding: the waiver written for a false positive also hides the one container where the gap is real. A second waiver has expired, and the control it covered is back. After a redeploy, both apps pass.

| | |
|---|---|
| Tool | CinC Auditor 7.3.4, DevSec `cis-docker-benchmark` profile 2.1.3 |
| Run | `./51-cis-docker-waivers/run.sh` |
| Builds on | Practical DevSecOps CDP 8.9, 8.11; [project 50](../50-cinc-auditor-profile) |
| Result | 12 checks |

## Did you know?

- The CIS Docker Benchmark has over 100 recommendations, in sections for the host, the daemon, daemon files, images, the container runtime, security operations and Swarm. The DevSec profile turns them into InSpec controls named after the section numbers: `docker-5.4` is "Do not use privileged containers".
- A waiver does not delete a control. With `run: true` the control still runs and its results stay in the report, marked as waived. After `expiration_date`, the waiver is ignored and the control counts again.
- `--privileged` turns off Docker's seccomp filter. `/proc/1/status` inside the container shows `Seccomp: 0`; a normal container shows `Seccomp: 2`.
- Compliance profiles have false negatives too: `docker-5.28` (PIDs limit) passes when no limit is set at all, because it only rejects `0` and `-1`. The legacy container passes it with no limit.

## The idea

| Step | What happens |
|---|---|
| 0 | `kbx51-legacy` (`--privileged`, no limits, no health check) and `kbx51-hardened` (read-only, `cap-drop ALL`, `no-new-privileges`, limits, health check); the profile cloned at tag 2.1.3 |
| 1 | Nine runtime controls: legacy fails 7, hardened fails only `docker-5.21` (seccomp), the auditor fails `docker-5.21` and `docker-5.26` (health check) |
| 2 | `docker-5.21` checked against the kernel: the hardened container has a seccomp filter (a false positive), the privileged one has none (a real gap) |
| 3 | `--waiver-file`: the seccomp waiver marks `docker-5.21` waived for every container, the privileged one included; the expired health check waiver no longer hides `docker-5.26` |
| 4 | The legacy container is redeployed with the hardened settings: 0 failing controls for both apps |

## Files

- `waivers.yml`: two waivers, each with an expiry date, a justification and a ticket: `docker-5.21` until 2027-06-30, `docker-5.26` until 2026-12-01 (expired).
- `auditor.Dockerfile`: CinC Auditor 7.3.4 plus the Docker CLI and the `inspec-docker-resources` gem. InSpec 7 moved the `docker` resources into that gem, and the profile calls the `docker` command.
- `cis_matrix.py`: turns the JSON report into a control by container table. It reads the container name from each test, and shows `waived`, `FAIL` and `FAIL (expired waiver)`.
- `run.sh`: starts the containers, clones the profile, runs three audits and saves the JSON reports in `out/`.

## Walkthrough

### Step 0: Three containers

The orders app was deployed in 2021 with `--privileged` and nothing else. The hardened app runs with a read-only root filesystem (with `tmpfs` for the few paths nginx writes to), all capabilities dropped except four, `no-new-privileges`, memory, CPU and PID limits, and a health check.

The auditor needs the Docker socket to inspect the other containers, so it is a running container while it works and the profile audits it too. It runs hardened as well: as your own user plus the socket's group, read-only, no capabilities, limits.

### Step 1: The first audit

| Control | legacy | hardened | auditor |
|---|---|---|---|
| 5.4 privileged | FAIL | pass | pass |
| 5.10 memory limit | FAIL | pass | pass |
| 5.11 CPU shares | FAIL | pass | pass |
| 5.12 read-only root | FAIL | pass | pass |
| 5.21 seccomp | FAIL | FAIL | FAIL |
| 5.25 no-new-privileges | FAIL | pass | pass |
| 5.26 health check | FAIL | pass | FAIL |
| 5.28 PIDs limit | pass | pass | pass |

`docker-5.31` (Docker socket mounted) finds one of five bind mounts: the auditor's own.

### Step 2: Is the seccomp finding real?

`docker-5.21` passes only when `--security-opt seccomp=...` appears in the container's settings. Docker applies its built-in seccomp profile to every container that doesn't opt out, and `docker info` shows `name=seccomp,profile=builtin`. The kernel's view of PID 1 in each container settles it:

| Container | `Seccomp:` in `/proc/1/status` | Meaning |
|---|---|---|
| kbx51-hardened | 2 | A filter is active (Docker's built-in profile): the finding is a false positive |
| kbx51-legacy | 0 | No filter, because `--privileged` turns seccomp off: the finding is real |

### Step 3: Waivers

`waivers.yml` holds two exceptions. The seccomp one is valid until 2027-06-30. The health check one expired on 2026-12-01, so Cinc Auditor reports "Waiver expired on 2026-12-01, evaluating control normally" and `docker-5.26` fails again.

The seccomp waiver shows the catch: waivers apply to a control, not to a container. `docker-5.21` is now waived for the privileged container too, the one with no seccomp filter at all. The justification is true for two containers and false for the third.

### Step 4: Redeploy

The legacy container gets the hardened settings and a health check. Its PID 1 now shows `Seccomp: 2`, so the waiver's justification is true for every app container. Both apps fail 0 controls. The auditor still fails `docker-5.26` (a short job has no health check) and holds the one socket mount `docker-5.31` finds.

## Results

- The CIS runtime controls as code: legacy 7 failing controls → 0, hardened 1 → 0 (the remaining one waived with a reason and a date).
- An expired waiver that brings its control back without anyone editing the profile.
- A waiver that hid a real gap, found by checking its justification against each container.
- Three JSON reports in `out/`.

## How this makes you safer

- The benchmark runs against the containers that are actually running, not against a document about them.
- Every exception is written down with a reason, a ticket and an end date, and it stops working on that date.
- Checking a waiver's justification on each container it covers keeps a false positive fix from hiding a true positive.

## Try this next

1. Add `--security-opt seccomp=/path/to/profile.json` to the hardened container and remove the `docker-5.21` waiver.
2. Run the whole profile (`--controls '/^docker-/'`) and count failures per section: host, daemon, files, images, runtime.
3. Change the `docker-5.26` expiry to a date next month and run again: the control is waived once more.
4. Write a control of your own that fails when `HostConfig.PidsLimit` is not set at all, to close the gap in `docker-5.28`.
