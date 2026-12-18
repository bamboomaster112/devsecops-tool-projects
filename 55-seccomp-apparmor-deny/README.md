# 55 · Seccomp and AppArmor: Deny the System Call

> Every container escape needs the kernel's help: a new namespace, a mount, a connection out. This project shows what Docker's default seccomp and AppArmor profiles already refuse, then records every system call a small web server makes while it serves pages and errors, and turns that list into a seccomp profile. Under it the server works as before, while an attacker's shell in the same container cannot connect out, change permissions, create files or make namespaces.

| | |
|---|---|
| Tool | Docker seccomp and AppArmor profiles, strace, BusyBox httpd |
| Run | `./55-seccomp-apparmor-deny/run.sh` |
| Builds on | Practical DevSecOps CCNSE module 10; [project 51](../51-cis-docker-waivers) for `--privileged` and seccomp |
| Result | 13 checks |

## Did you know?

- A blocked system call never reaches the kernel's code for it. The program gets an error, here `EPERM` ("Operation not permitted"), and handles it like any other failure.
- Docker's default seccomp profile allows about 400 system call names across architectures and capabilities. This web server needs 25, plus about 40 that runc and its Go runtime use to start it.
- `unshare` is the first step of many container escapes, because a new user namespace gives a process capabilities inside it. The default profile blocks it unless the container has `CAP_SYS_ADMIN`.
- `--privileged` turns seccomp and AppArmor off, along with every other default protection.
- On a host with AppArmor, the `docker-default` profile denies `mount` even to a container that was given `CAP_SYS_ADMIN`.

## The idea

| Step | What happens |
|---|---|
| 0 | `kbx55-app` (BusyBox httpd on Alpine 3.22) and a lab network; the host's security options |
| 1 | The default seccomp profile: `Seccomp: 2` in the container, `unshare -U` and `unshare -m` blocked; with `seccomp=unconfined`, `Seccomp: 0` |
| 2 | AppArmor `docker-default`: `mount` denied even with `CAP_SYS_ADMIN`, allowed with `apparmor=unconfined` (on a host without AppArmor, only the capability check remains) |
| 3 | `strace -f` records the server's system calls while it serves 3 pages and 3 not-found errors: 25 calls, with `accept` and no `connect` |
| 4 | `make_profile.py`: the traced calls plus `runc-start.txt` become `tight.json`, about 60 calls, everything else `EPERM` |
| 5 | Under `tight.json` the page is served; outbound connections, `chmod`, `touch`, `unshare` and `ls -l` fail |
| 6 | The same profile without `accept`: the container runs but serves nothing |

## Files

- `app.Dockerfile`: Alpine 3.22 with `busybox-extras` (for `httpd`) and `strace` (only so the lab can trace).
- `runc-start.txt`: the calls runc and its Go runtime make after the filter is installed and before the app starts.
- `make_profile.py`: reads an strace log and writes a seccomp profile with `defaultAction: SCMP_ACT_ERRNO` and one allow list.
- `run.sh`: runs the demos and the trace, builds the profiles and saves `trace.txt`, `tight.json` and `broken.json` in `out/`.

## Walkthrough

### Step 1: The default seccomp profile

PID 1 in a normal container shows `Seccomp: 2`, a filter in place. `unshare -U id` and `unshare -m true` both fail with "Operation not permitted". With `--security-opt seccomp=unconfined` the filter is gone (`Seccomp: 0`) and `unshare -U` succeeds where the host allows user namespaces.

### Step 2: AppArmor

On a host with AppArmor, PID 1 runs under `docker-default (enforce)`. A container given `CAP_SYS_ADMIN` gets past seccomp's check for `mount`, and AppArmor still denies it; with `--security-opt apparmor=unconfined` the same mount works. On a host without AppArmor the script says so, and shows that only the capability check stands in the way.

### Step 3: Trace the app

The server runs under `strace -f` with `CAP_SYS_PTRACE` while another container requests the page three times and a missing page three times. The log has 25 distinct calls: `socket`, `bind`, `listen`, `accept`, `fork` per connection, `open`, `stat` and `read` for the file, `write` and `shutdown` for the answer, and the start-up calls. There is no `connect`: the server never opens a connection to anything.

### Step 4: The profile

`make_profile.py` adds the calls in `runc-start.txt`, because the runtime installs the filter before it starts the app and needs calls of its own after that. runc is written in Go, so that includes the Go scheduler's calls (`futex`, `nanosleep`, `sched_yield`, signal handling). A smaller list, cut down until the container stopped starting on one host, left `runc init` spinning at 100% CPU on another: the runtime is part of what the profile has to allow. `tight.json` allows about 60 calls; every other call returns `EPERM`.

### Step 5: The server, and an attacker's shell

| Command in the container | Result |
|---|---|
| `wget http://1.1.1.1/` | can't connect: Operation not permitted |
| `chmod 777 /www` | Operation not permitted |
| `touch /tmp/x` | Operation not permitted |
| `unshare -U id` | Operation not permitted |
| `ls -l /www` | Operation not permitted (`lstat` was never traced) |
| `cat /www/index.html` | works: the server reads files too |
| `nc -l -p 9000` | keeps listening: the server listens too |

A reverse shell needs `connect`, so it fails. A bind shell on a new port would still work, because `listen` is in the server's own list. A profile allows what the app does, and nothing else.

### Step 6: Too tight

Without `accept` the container starts and runs, but every request times out. A trace that misses a code path (an error page, a reload, a health check) breaks the app the first time that path runs. Trace real traffic including errors, or run the profile with `SCMP_ACT_LOG` first and read the kernel log before you enforce it.

## Results

- The default seccomp and AppArmor profiles, shown blocking `unshare` and `mount`.
- A seccomp profile of about 60 calls from a trace, against about 400 names in Docker's default.
- The server working under it, and five attacker commands failing.

## How this makes you safer

- An attacker who gets code running in the container inherits the profile: calls the app never makes are not available to them either.
- The default profiles stay on for every container; this project shows what turning them off with `unconfined` or `--privileged` gives away.
- Building the profile from a trace of real traffic keeps it tight without breaking the app.

## Try this next

1. Change `defaultAction` to `SCMP_ACT_LOG`, run the attacker commands, and find them in `dmesg` or the audit log on the host.
2. Remove `fork` from `tight.json` and see what the first request gets: the server forks for every connection.
3. Trace `wget` instead of the server and compare the two lists.
4. Run the tight profile with `docker run --security-opt no-new-privileges` too, and check `/proc/1/status` for `NoNewPrivs`.
