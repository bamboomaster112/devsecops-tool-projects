# 54 · Docker Bench for Security: Audit the Docker Host

> Docker Bench for Security checks a Docker host against the CIS Docker Benchmark: the host, the daemon's settings, its files, images, running containers and Swarm. This project runs it against the KodeBox's own Docker daemon with every host path bound read-only, so nothing on the box changes. Section 2, the daemon settings, warns on almost every check, because Docker's defaults favour convenience. A hardened `daemon.json` is then tried on a throwaway Docker daemon: six of seven warnings turn into passes, and the one left needs a policy decision, not a config line.

| | |
|---|---|
| Tool | docker-bench-security v1.6.1 (CIS Docker Benchmark 1.6.0), Docker-in-Docker 29.10.2 |
| Run | `./54-docker-bench-host/run.sh` |
| Builds on | Practical DevSecOps CCNSE module 3; [project 51](../51-cis-docker-waivers) for the container runtime checks |
| Result | 7 checks |

## Did you know?

- The bench's score is the number of scored checks that pass minus the number that warn. INFO and NOTE results don't count, so a score near zero is normal on a default install.
- `userns-remap` moves Docker's storage to `/var/lib/docker/<uid>.<gid>`. Turn it on and the existing images and containers seem to vanish; turn it off and they come back.
- `icc: false` only affects the default bridge. Containers on a user-defined network still reach each other, which is one more reason to use user-defined networks.
- `live-restore` keeps containers running while the daemon restarts or is upgraded.

## The idea

| Step | What happens |
|---|---|
| 0 | docker-bench-security cloned at v1.6.1 and run from an Alpine image; only host paths that exist are bound, all read-only |
| 1 | All seven sections against this host's daemon: counts per section, the score (5 on the KodeBox), and the section 2 warnings |
| 2 | A throwaway Docker-in-Docker daemon with default settings: 7 section 2 warnings, score -1 |
| 3 | The same daemon with `daemon.hardened.json`: 6 warnings become passes, score 11; 2.12 (authorization plugin) remains |
| 4 | What this host's `daemon.json` sets today, the two settings that change behaviour, and a check that the host daemon is unchanged |

## Files

- `bench.Dockerfile`: Alpine 3.22 with `docker-cli`, `iproute2`, `jq` and `dumb-init`, the packages the upstream image uses. The script is mounted read-only.
- `daemon.hardened.json`: `icc`, `log-level`, `userns-remap`, `no-new-privileges`, `live-restore`, `userland-proxy` and a remote `syslog` log driver.
- `bench_report.py`: per-section counts, warnings, score, and the checks whose result changed between two runs.
- `run.sh`: clones the bench, builds the runner, runs it three times and saves the logs and JSON in `out/`.

## Walkthrough

### Step 0: Read-only by design

The upstream instructions mount all of `/etc`. This project binds only the paths the checks read, each with `readonly`: the daemon config, the systemd unit files, the Docker and containerd binaries, `/var/lib/docker` and the socket. A path that doesn't exist on the host is skipped instead of being created by Docker. The bench runs with the host's PID and network namespaces so it can read `dockerd`'s command line.

### Step 1: This host's daemon

All seven sections run: 117 checks on the KodeBox, with a score of 5. Section 2 is the interesting one: on the KodeBox, as on any default install, it warns on the bridge traffic (`icc`), user namespaces, the authorization plugin, remote logging, `no-new-privileges`, live restore and the userland proxy. Sections 4 and 5 check every image and running container on the host.

### Step 2: Docker's defaults

A Docker-in-Docker daemon with no `daemon.json` shows what an untouched install gets in section 2: 7 warnings and a score of -1. Nobody made a mistake here; these are the defaults.

### Step 3: The hardened config, tried safely

The same throwaway daemon starts with `daemon.hardened.json`, and the bench runs inside its namespaces with the same file in place:

| Check | Before | After |
|---|---|---|
| 2.2 Restrict traffic between containers on the default bridge | WARN | PASS |
| 2.9 Enable user namespace support | WARN | PASS |
| 2.13 Centralized and remote logging | WARN | PASS |
| 2.14 Restrict containers from acquiring new privileges | WARN | PASS |
| 2.15 Live restore | WARN | PASS |
| 2.16 Userland proxy disabled | WARN | PASS |
| 2.12 Authorization for Docker client commands | WARN | WARN |

`docker info` on the hardened daemon lists `userns` and `no-new-privileges` in its security options, `syslog` as the log driver and live restore on. 2.12 needs an authorization plugin, such as OPA's, with a policy that says who may do what: a decision for the platform team.

### Step 4: The host stays as it was

The KodeBox's own `daemon.json` sets only `log-driver` and `log-opts`. The project prints the two settings that change behaviour on a real host and checks that the host daemon's security options, log driver and live restore setting are the same at the end as at the start.

## Results

- A CIS Docker Benchmark report for the KodeBox's daemon, with nothing changed on the host.
- Section 2 on a default daemon: 7 warnings, score -1. With `daemon.hardened.json`: 1 warning, score 11.
- Logs and JSON for all three runs in `out/`.

## How this makes you safer

- The daemon's settings are checked against a benchmark instead of being left at defaults nobody chose.
- Trying a config change on a throwaway daemon shows its effect before it can break a real host.
- Knowing what `userns-remap` and `icc` change avoids a surprise outage in the change window.

## Try this next

1. Run only the image checks with `-c container_images` and read which images have no `HEALTHCHECK` or `USER`.
2. Start a container inside the hardened daemon and compare `id` inside it with the owner of its process on the daemon's host (`ps -o user`).
3. Add `"default-ulimits"` to `daemon.hardened.json` and see check 2.8 change.
4. Use `-p` to print the remediation for every warning.
