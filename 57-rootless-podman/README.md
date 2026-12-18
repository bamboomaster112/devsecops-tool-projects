# 57 · Rootless Podman: Root in a Container Is Not Root on the Host

> Under Docker, `root` inside a container is `root` on the host: the daemon runs as root, so the container's processes do too, kept in by namespaces, capabilities, seccomp and AppArmor. Rootless Podman adds a user namespace and runs everything as your own user. This project runs the same `sleep` under both and looks at it from the host, then mounts a root-only file into both: Docker's root reads it, Podman's root is refused, because on the host it is just you.

| | |
|---|---|
| Tool | Podman 4.9.3 (rootless), Docker 29 for comparison |
| Run | `./57-rootless-podman/run.sh` (as your normal user, not with sudo) |
| Builds on | Practical DevSecOps CCNSE module 3; [project 54](../54-docker-bench-host) for Docker's own `userns-remap` |
| Result | 10 checks |

## Did you know?

- Podman has no daemon. Each container is a child process of the user who started it, so there is no root service to attack and no socket that is root on the host.
- `/etc/subuid` gives each user a range of uids (here 65,536 from 100000). Rootless Podman maps container uid 0 to your own uid and container uids 1 and up into that range.
- `newuidmap` and `newgidmap` are small setuid helpers: they write the mapping, and only within the range `/etc/subuid` allows.
- Ubuntu 24.04 restricts unprivileged user namespaces with AppArmor, and ships a profile that lets Podman create them.
- Files written by container uids other than root belong to uids like 100999 on the host. `podman unshare` runs a command inside the namespace, where you can change or delete them.

## The idea

| Step | What happens |
|---|---|
| 0 | Your uid and subuid range; Docker's daemon runs as root; Podman reports `rootless=true` |
| 1 | `id` in both containers says root; Podman's `uid_map` shows 0 → your uid, 1 → 100000 |
| 2 | The same `sleep 600` in each: from the host, Docker's is owned by root, Podman's by you |
| 3 | Files written to a shared folder: Docker's root writes root-owned files; Podman's root writes yours; Podman's uid 1000 writes uid 100999 |
| 4 | A root-only file (mode 600) mounted into both: Docker's root reads it, Podman's root gets `Permission denied` |
| 5 | A folder left by container uid 1000: plain `rm` fails, `podman unshare rm` works |

## Files

- `run.sh`: runs both engines side by side and checks what the host sees. Everything uses `--network none`, because nothing here needs the network.
- `setup/install-series2.sh` installs Podman with apt (the one step in the installer that uses `sudo`), because rootless Podman needs the distribution's setuid helpers and AppArmor profile.

## Walkthrough

### Step 1: Inside, both are root

`id` prints `uid=0(root) gid=0(root)` in both containers. Podman's `/proc/self/uid_map` shows the trick:

| Inside | Outside | Count |
|---|---|---|
| 0 | your uid (1000 on the KodeBox) | 1 |
| 1 | 100000 | 65536 |

### Step 2: From the host

`ps` on the host shows Docker's `sleep` owned by `root (uid 0)` and Podman's owned by you. `podman top` puts both views side by side: `USER root`, `HUSER 1000`. If that process broke out of its container, it would hold root's power under Docker and your user's under Podman.

### Step 3: Files

| Written by | On the host |
|---|---|
| root in the Docker container | root (uid 0) |
| root in the Podman container | you |
| uid 1000 in the Podman container | uid 100999, which has no account |

### Step 4: A root-only file

`root-secret.txt` was written by Docker's root with mode 600, so your own user can't read it. Mounted into a Docker container, root reads it. Mounted into a Podman container, root gets `Permission denied`, and the file shows as `nobody:nobody`, because host root has no mapping in Podman's namespace.

### Step 5: Clean up

A container user other than root made `shared/app/cache/`. On the host it belongs to uid 100999, so `rm -rf` as you fails with `Permission denied`. `podman unshare rm -rf shared/app` runs inside the namespace, where uid 100999 is container uid 1000 and you are its root, and the folder goes. The script does the same at its start, so it can be run again.

## Results

- The same container process: root on the host under Docker, your user under rootless Podman.
- A root-only host file: readable by Docker's container root, refused to Podman's.
- The uid arithmetic of `/etc/subuid`, checked against real file owners.

## How this makes you safer

- A container escape under rootless Podman lands in an unprivileged account, not root.
- No root daemon and no root-equivalent socket for an attacker to aim at.
- Knowing how uids map avoids the usual rootless surprises with volumes and file ownership.

## Try this next

1. Run `podman run --rm --network none --userns=keep-id docker.io/library/alpine:3.22 id` and see your own uid inside.
2. Compare `docker run --rm alpine cat /proc/self/uid_map` with Podman's: Docker's shows the whole range mapped to itself.
3. Try `podman run --rm -p 80:80 ...` and read why a rootless user cannot bind ports below 1024 by default.
4. Turn on `userns-remap` for Docker (project 54's `daemon.hardened.json`) on a throwaway daemon and repeat step 2.
