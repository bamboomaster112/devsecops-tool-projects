# 56 · Minimal Images, Measured

> "Use a minimal base image" is advice everyone has heard. This project measures it. One static Go binary goes into five images: full Debian with curl for the health check, Debian slim, distroless, Chainguard's static image and scratch. Syft counts the packages, Grype counts the CVEs, dive finds the wasted layers, and the containers themselves show which ones have a shell and which run as root. The Debian image carries 110 packages and about 400 CVEs, a quarter of them from the curl it installs for its health check; the three minimal images carry under ten packages and no operating system CVEs at all.

| | |
|---|---|
| Tool | Syft 1.58, Grype 0.124, dive 0.13.1; distroless, Chainguard and scratch base images |
| Run | `./56-minimal-images-measured/run.sh` |
| Builds on | Practical DevSecOps CCNSE module 3; [project 02](../02-grype-risk-triage) and [project 03](../03-syft-log4shell-drill) for Grype and Syft |
| Result | 12 checks |

## Did you know?

- Distroless images, from Google, contain the app's runtime and nothing else: no shell, no package manager. The `nonroot` tags run as uid 65532.
- Chainguard's images are built on Wolfi, a distribution made for containers, and are rebuilt daily to keep CVE counts near zero. The free tier offers the `latest` tags.
- A package the app never loads still shows up in every scan, and someone still has to decide whether it matters.
- In a layered image, deleting a file in a later `RUN` hides it but doesn't remove it: the bytes stay in the earlier layer and are pulled with every deploy.
- A container without a shell can still be debugged: start a throwaway container that shares its process and network namespaces.

## The idea

| Step | What happens |
|---|---|
| 0 | One Dockerfile, a Go build stage and five runtime targets: `debian`, `slim`, `distroless`, `chainguard`, `scratch` |
| 1 | Syft and Grype on each image: size, packages, CVEs by severity, fixable CVEs, package manager |
| 2 | CVEs in the Go binary itself: the same in all five images |
| 3 | Each image started: shell or not, the uid the app runs as, health check status |
| 4 | Debugging the distroless container from a side container that shares its namespaces |
| 5 | dive with CI rules: the `debian` image fails on 43 MB of wasted layers; `slim` and `distroless` pass |

## Files

- `app/main.go`, `app/go.mod`: a status API on the standard library only. `app -health` checks the running server, so no image needs curl for its `HEALTHCHECK`.
- `Dockerfile`: the build stage (`golang:1.27-alpine`, `CGO_ENABLED=0`) and the five targets.
- `measure.py`: the comparison table from the Syft and Grype JSON, and single numbers for the checks.
- `run.sh`: builds the images, runs Syft, Grype and dive, starts the containers and saves SBOMs, scan results and dive reports in `out/`.
- `setup/install-series2.sh` installs dive 0.13.1 (checksum verified).

## Walkthrough

### Step 0: Five images

The binary is built once, with CGO off, so it needs no C library at runtime. The `debian` target is the way many images start: `debian:13`, `apt-get install curl ca-certificates` for the health check, the apt cleanup in its own `RUN`, and no `USER`. `slim` puts the binary on `debian:13-slim` with a non-root user. `distroless`, `chainguard` and `scratch` copy in the binary and nothing else.

### Step 1: Packages and CVEs

| Image | Size | Packages | CVEs | Package manager |
|---|---|---|---|---|
| debian | 281 MB | 110 | 394 | apt |
| slim | 128 MB | 80 | 226 | apt |
| distroless | 17 MB | 8 | 0 | none |
| chainguard | 11 MB | 4 | 0 | none |
| scratch | 10 MB | 2 | 0 | none |

The numbers come from the Grype database of the day you run it. The packages with the most CVEs in the `debian` image are curl and libcurl, which are there only for the health check, then the C library and SQLite. The status API is a static binary and loads none of them.

### Step 2: The binary's own CVEs

The binary is identical in all five images, so Grype finds the same CVEs in it everywhere (none, with Go 1.27.5 on the day this was written). A minimal base removes the operating system's packages; it does not remove the app's own risk. When a CVE in Go's standard library is published, every image gets it, and only a rebuild with the fixed Go release clears it.

### Step 3: Shells, users, health checks

Only `debian` and `slim` have `/bin/sh`. Only `debian` runs the app as root (uid 0), because nobody set `USER`; the others run as 65532. All five report healthy: `debian` through curl, the rest through `app -health`.

### Step 4: Debug without a shell

`docker run --pid container:kbx56-distroless --network container:kbx56-distroless alpine:3.22 ...` starts Alpine in the app's namespaces: `ps` shows `/app` as PID 1 owned by 65532, and `wget` reaches `/healthz` on localhost. The tools leave with the debug container.

### Step 5: dive

With CI rules for efficiency (at least 95%), wasted bytes (at most 20 MB) and wasted share of added bytes (at most 10%), the `debian` image fails all three: 82% efficient, 43 MB wasted. The largest waste is the apt package lists, deleted one `RUN` too late, and a second copy of `libcrypto.so.3`, because installing curl upgraded OpenSSL in a new layer while the old copy stays in the base layer. `slim` and `distroless` pass.

## Results

- 281 MB, 110 packages and about 400 CVEs on Debian against 10 to 17 MB, 2 to 8 packages and no OS CVEs on the minimal bases, for the same binary.
- Root and a shell in the Debian image; uid 65532 and no shell in distroless, Chainguard and scratch.
- 43 MB of wasted layers found by dive, and a CI rule that fails the build on it.

## How this makes you safer

- Fewer packages means fewer CVEs to triage, fewer tools for an attacker, and smaller images to pull and store.
- Measuring makes the case: the numbers show where the CVEs come from, including the ones a health check brought in.
- dive in CI catches layer mistakes that copy secrets or caches into an image forever.

## Try this next

1. Put the apt commands in the `debian` target into one `RUN` with `--no-install-recommends` and run dive again.
2. Change the health check in the `debian` target to `app -health` and remove curl: count the CVEs that go with it.
3. Build the binary with an older Go release (`golang:1.25-alpine`) and see the binary's CVEs appear in all five images.
4. Run `dive kbx56:debian` without `--ci` and browse the layers in the terminal UI.
