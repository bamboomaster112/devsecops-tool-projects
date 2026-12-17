# DevSecOps Tool Projects

Twelve small projects, **one security tool each**, built and tested on a KodeKloud
**KodeBox** running the DevSecOps Toolkit. Every project starts from a real incident or a
classic mistake, shows the tool catching it, proves the fix, and prints PASS or FAIL for
each check, so you know when you are done.

They are a companion to [devsecops-kodebox-projects](https://github.com/bamboomaster112/devsecops-kodebox-projects),
which strings the same tools into one pipeline. Here each tool gets the stage to itself.

| # | Project | Tool | The idea | How it makes you safer |
|---|---|---|---|---|
| 01 | [One scanner, five targets](01-trivy-five-targets/README.md) | Trivy | Scan dependencies, secrets, IaC, an image and its SBOM; record "not affected" in VEX | One tool, one report format, and a written reason for every CVE you accept |
| 02 | [Fix what attackers actually use](02-grype-risk-triage/README.md) | Grype | Rank 700+ findings by EPSS and CISA KEV instead of severity alone | Your first fixes are the bugs being exploited today, like Log4Shell and the Equifax bug |
| 03 | [The Log4Shell drill](03-syft-log4shell-drill/README.md) | Syft | Answer "are we affected?" from SBOMs in about a second | Finds the library hidden inside a fat jar that a file search misses |
| 04 | [Never run an unsigned installer](04-cosign-signed-releases/README.md) | Cosign | Sign a release manifest; four attacks on the download server fail | Stops Codecov-style tampering, forged signatures and rollbacks |
| 05 | [Dockerfile hall of shame](05-hadolint-hall-of-shame/README.md) | Hadolint | Eleven classic Dockerfile mistakes, each caught by its rule | Mistakes are fixed in review, before an image exists |
| 06 | [Deleted is not gone](06-gitleaks-deleted-not-gone/README.md) | Gitleaks | Find a "deleted" token in an image layer and a build arg in the history | Shows exactly how Codecov's key leaked, and the BuildKit fix |
| 07 | [Climb the CIS ladder](07-dockle-cis-ladder/README.md) | Dockle | Five versions of one image, from everything wrong to nothing flagged | Non-root, no secrets, no setuid doors to root, checked on the real image |
| 08 | [Rules you write and test](08-semgrep-custom-rules/README.md) | Semgrep | Five custom rules: taint tracking, autofix and unit tests | Finds the one real SQL injection where grep raises four alarms |
| 09 | [Review infra and pipelines](09-checkov-iac-review/README.md) | Checkov | Terraform and GitHub Actions mistakes, custom YAML and Python checks | Catches the public bucket and the "pwn request" workflow in the pull request |
| 10 | [Python's sharp edges, with proof](10-bandit-python-sharp-edges/README.md) | Bandit | Each finding comes with a ten-line proof that it is real | Developers see why pickle, eval and shell=True matter, then fix them |
| 11 | [Policy tests without a cluster](11-kyverno-policy-tests/README.md) | Kyverno CLI | Unit-test admission policies, including a mutation, in CI | A weakened policy fails its tests instead of reaching production |
| 12 | [The CloudTrail detective](12-falco-cloudtrail-detective/README.md) | Falco | Falco reads AWS audit logs and rebuilds a five-minute intrusion | Root login without MFA to logging switched off, six alerts, zero noise |

## Quick start

```bash
git clone https://github.com/bamboomaster112/devsecops-tool-projects.git
cd devsecops-tool-projects
tmux new -A -s tools               # long steps survive a browser refresh
./setup/install-extras.sh          # Semgrep, Checkov, Bandit, Kyverno CLI, Falco plugins
source ~/.bashrc
./setup/update-vuln-dbs.sh         # refresh Trivy and Grype databases (slow the first time)
./setup/check-env.sh               # every tool, its version, and free capacity
```

Then open a project's README and follow it, or run it directly:

```bash
./03-syft-log4shell-drill/run.sh
./run-all.sh                       # all twelve, with a summary table
./run-all.sh 06 09 12              # only some of them
KBX_PAUSE=1 ./05-hadolint-hall-of-shame/run.sh   # guided mode: one step per screen, Enter to go on
```

## Measured run

A fresh clone on the KodeBox (17 December 2026), `./run-all.sh` with warm vulnerability
databases and base images already pulled:

| Project | Result | Time | Checks |
|---|---|---|---|
| 01 Trivy | PASS | 10s | 13 |
| 02 Grype | PASS | 276s | 10 |
| 03 Syft | PASS | 264s | 8 |
| 04 Cosign | PASS | 22s | 16 |
| 05 Hadolint | PASS | 10s | 16 |
| 06 Gitleaks | PASS | 55s | 13 |
| 07 Dockle | PASS | 116s | 11 |
| 08 Semgrep | PASS | 70s | 11 |
| 09 Checkov | PASS | 82s | 14 |
| 10 Bandit | PASS | 16s | 12 |
| 11 Kyverno CLI | PASS | 29s | 7 |
| 12 Falco | PASS | 4s | 11 |
| **All twelve** | **PASS** | **954s (about 16 minutes)** | **142** |

Grype and Syft dominate because each scan loads a large database or walks a whole image
on 2 vCPU. The first run of project 01 is about 40 seconds while Trivy pulls its image.

## The box

Built for the KodeKloud KodeBox with the DevSecOps Toolkit: Ubuntu 24.04.5, 2 vCPU, 4 GB RAM,
30 GB disk, Docker 29.9.3.

| Preinstalled | Version | Added by `setup/install-extras.sh` | Version |
|---|---|---|---|
| Trivy | 0.76.0 | Semgrep | 1.186.0 |
| Grype | 0.120.1 | Checkov | 3.4.6 |
| Syft | 1.54.1 | Bandit | 1.9.4 |
| Cosign | v3.1.3 | Kyverno CLI | v1.20.0 (SHA-256 checked) |
| Hadolint | 2.15.1 | Falco | 0.45.2 (container image) |
| Gitleaks | 8.30.1 | Falco plugins | cloudtrail 0.17.1, json 0.7.4 (signatures verified by falcoctl) |
| Dockle | 0.4.15 | | |

## Safe by design

- **No real secrets anywhere.** Every token, password and key the projects use is random,
  generated at run time into an ignored `out/` folder, so the repository itself never holds
  anything that looks like a credential.
- **No vulnerable code.** The "vulnerable" Java libraries are decoy jars that contain only
  Maven metadata (see `lib/decoy_jar.py`). Scanners identify libraries by that metadata,
  so they report Log4Shell, but there is nothing to run.
- **Harmless attacks.** The tampering, injection and deserialization demos print a line or
  write a marker file inside `out/`. Nothing reaches the network.
- **The platform's own Falco is never touched.** Project 12 runs a separate Falco with no
  kernel driver and no privileges; it only reads log files.
- **Nothing is exposed.** No project opens a port to the internet.

## Things that will bite you on a KodeBox

- **Grype's database expires after 5 days.** On a box built more than 5 days ago the first
  Grype run downloads about 1 GB. `setup/update-vuln-dbs.sh` does it once, up front.
- **A browser refresh kills foreground jobs.** Work inside `tmux` (preinstalled).
- **Each Grype scan spends about 30 to 45 seconds loading its database** on 2 vCPU. Projects
  02 and 03 are the slow ones for that reason.

## Layout

```text
setup/        install-extras.sh, update-vuln-dbs.sh, check-env.sh
lib/          common.sh (PASS/FAIL helpers), decoy_jar.py (metadata-only jars)
NN-name/      run.sh, the files it needs, and a README with facts, steps and sources
run-all.sh    runs every project and prints a summary
```

Everything a project generates goes to its own `out/` folder, which git ignores.
