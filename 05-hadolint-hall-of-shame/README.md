# 05 · Hadolint: the Dockerfile hall of shame

> Eleven tiny Dockerfiles, one real-world mistake each. Hadolint has to catch every exhibit,
> then one fixed Dockerfile has to pass the team policy and actually build.

**Tool:** Hadolint 2.15.1 · **Time:** 15 minutes · **Run:** `./05-hadolint-hall-of-shame/run.sh`

## Did you know?

- Hadolint is written in **Haskell**. It parses a Dockerfile into a syntax tree, applies its
  `DL` rules to it, and runs **ShellCheck** on the shell code inside every `RUN`, which is
  where the `SC` codes come from.
- Policy can live in a file: `hadolint.yaml` here lists the registries this team trusts
  (DL3026) and the labels every image must carry (DL3049), and sets the failure threshold.

## The exhibits

| # | Mistake | Rule | Why it hurts |
|---|---|---|---|
| 01 | `FROM python:latest` | DL3007 | the image you tested is not the one you ship next week |
| 02 | `FROM python` (no tag) | DL3006 | the same, but nobody notices |
| 03 | `curl ... \| bash` without pipefail | DL4006 | runs whatever the server returns; failures pass silently |
| 04 | `sudo` in a build | DL3004 | ships sudo and a way back to root |
| 05 | last `USER root` | DL3002 | a compromised app is root in the container |
| 06 | unpinned `apt-get install`, extras, cache kept | DL3008, DL3015, DL3009 | unreproducible builds, extra attack surface |
| 07 | `pip install flask` unpinned, cache kept | DL3013, DL3042 | a hijacked release lands in your next build |
| 08 | `ADD` for a local file | DL3020 | ADD also unpacks archives and fetches URLs |
| 09 | base image from an untrusted registry | DL3026 | code from a stranger, by policy |
| 10 | `for f in $(ls ...)`, unquoted `$f` | SC2086 | odd file names split into several words: path tricks start here |
| 11 | no `owner` label | DL3049 | nobody knows who must patch it |

`fixed/Dockerfile` applies every lesson: trusted registry, pinned packages, `pipefail`,
`COPY`, a real user with a numeric UID (`USER 10001`, which Kubernetes `runAsNonRoot` can
verify), labels and a health check. `run.sh` checks that it passes the policy,
builds, and runs as `app`.

## How this makes you safer

- Mistakes are caught in the pull request, in seconds, before an image exists.
- Team rules (registries, labels) become code that every Dockerfile is checked against.
- SARIF output shows findings inline on GitHub pull requests.

## Run it

```bash
./05-hadolint-hall-of-shame/run.sh
hadolint --config 05-hadolint-hall-of-shame/hadolint.yaml path/to/your/Dockerfile
```

## Try this next

1. Add an exhibit of your own: a new file with `# expect:` and `# why:` lines. `run.sh` picks it up.
2. Add `hadolint` as a pre-commit hook so mistakes never reach a pull request.
3. Compare with project 07: Dockle checks the **built image**, so it also sees what the base
   image brought in, which no Dockerfile linter can.

## Sources

- [Hadolint README](https://github.com/hadolint/hadolint) (Haskell, AST, ShellCheck, rules list)
