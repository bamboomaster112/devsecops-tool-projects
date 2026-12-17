# 01 · Trivy: one scanner, five targets

> One binary scans your Python dependencies, finds a leaked token, reviews your Dockerfile
> and Kubernetes YAML, inspects the built image and its licenses, and rescans an SBOM. Then
> you write down, in a standard format, why one CVE does not apply to you.

**Tool:** Trivy 0.76.0 · **Time:** 20 to 30 minutes · **Run:** `./01-trivy-five-targets/run.sh`

## Did you know?

- Trivy started in 2019 as a personal project by Teppei Fukuda, who then joined Aqua Security
  with it. It is now one of the most widely used open source scanners.
- On **19 March 2026** attackers used stolen credentials to publish a credential-stealing
  **Trivy v0.69.4**, force-pushed malicious code to most `trivy-action` tags, and on 22 March
  pushed malicious 0.69.5 and 0.69.6 images to Docker Hub. Security tools are part of your
  supply chain too, which is why `run.sh` starts by checking the scanner's own version and
  project 04 verifies the Trivy release signature.
- **VEX** (Vulnerability Exploitability eXchange) is how a vendor or a team says "this CVE is
  in our image, but it is not exploitable here, and this is why." Trivy reads OpenVEX,
  CycloneDX and CSAF VEX documents and hides those findings, with the reason attached.

## The idea

A tiny "notes" API (`target/`) is deliberately weak: pinned 2020-era Python packages, a
Dockerfile that runs as root, a Kubernetes Deployment that is privileged and mounts the
host's `/`, and (generated at run time) a config file with a GitHub token in it.

| Target | Command | Finds |
|---|---|---|
| 1 Dependencies | `trivy fs --scanners vuln` | CVEs in `requirements.txt` |
| 2 Secrets | `trivy fs --scanners secret` | the GitHub token, masked in the report |
| 3 IaC | `trivy config` | root user, privileged pod, hostPath mount, and more |
| 4 Image | `trivy image --scanners vuln,license` | OS + Python CVEs, package licenses |
| 5 SBOM | `trivy image -f cyclonedx` then `trivy sbom` | the same CVEs, without the image |

Finally `run.sh` writes an **OpenVEX** statement: CVE-2024-22195 (an XSS in Jinja2's
`xmlattr` filter) is `not_affected` because this API returns JSON and renders no templates.
Trivy rescans and reports exactly one fewer finding, with the statement attached.

## What you will see (measured on the KodeBox, 17 December 2026)

| Target | Result |
|---|---|
| 1 dependencies | 32 vulnerabilities in six pinned packages |
| 2 secrets | 1 GitHub token, reported as `GITHUB_TOKEN=****...` |
| 3 IaC | 24 failed checks: 2 in the Dockerfile (root user, no HEALTHCHECK), 22 in the Deployment |
| 4 image | 722 vulnerabilities and 677 package licenses (354 in the "restricted" category, mostly GPL) |
| 5 SBOM | 122 components in a 240 KB CycloneDX file; rescanning it finds the same 414 unique CVEs |
| VEX | 32 findings drop to 31; CVE-2024-22195 is listed as suppressed with its justification |

## How this makes you safer

- **One tool, five blind spots covered.** Most teams scan images and forget IaC and secrets.
- **Secrets never reach the report in clear text.** Trivy masks the value it matched.
- **SBOM rescans** let you check last month's release against today's CVE data in seconds,
  without pulling the image again.
- **VEX turns "ignore" into an auditable decision**: who said it, when, and why.

## Run it

```bash
./01-trivy-five-targets/run.sh
ls 01-trivy-five-targets/out/        # every JSON report, the SBOM and the VEX file
```

## Try this next

1. Add an HTML page rendered with a Jinja2 template that uses `xmlattr`, and ask yourself
   whether the VEX statement is still true. (It is not: VEX statements must be reviewed when
   code changes.)
2. Fix the Dockerfile (non-root user, `HEALTHCHECK`, newer base) and rerun step 3.
3. Run `trivy k8s --report summary` against a kind cluster to scan a live cluster.

## Sources

- Trivy supply chain advisory: [GHSA-69fq-xp46-6x23](https://github.com/aquasecurity/trivy/security/advisories/GHSA-69fq-xp46-6x23) and [Aqua's write-up](https://www.aquasec.com/blog/trivy-supply-chain-attack-what-you-need-to-know/)
- Trivy's history: [Aqua blog, Trivy joins Aqua](https://www.aquasec.com/blog/trivy-vulnerability-scanner-joins-aqua-family)
- [OpenVEX specification](https://github.com/openvex/spec)
