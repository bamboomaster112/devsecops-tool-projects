# DevSecOps Tool Projects

Small projects, **one security tool each**, built and tested on a KodeKloud
**KodeBox** running the DevSecOps Toolkit: twelve in Series 1 (below) and 65 more in
[Series 2](#series-2-65-more-labs). Every project starts from a real incident or a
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

## Series 2: 65 more labs

Series 2 follows the Practical DevSecOps course material section by section, with open-source tools only:
pipelines, software component analysis, SAST, secrets, DAST, infrastructure as code, compliance as code,
containers, Kubernetes, the software supply chain, vulnerability management, threat modeling and two
capstones. Every lab works the same way as Series 1: `./NN-name/run.sh`, PASS or FAIL per check, and a
README with facts, steps and what to try next.

```bash
./setup/install-series2.sh                  # the extra pinned tools Series 2 needs (checksums verified)
./58-kube-bench-node/run.sh                 # the Kubernetes labs create a shared kind cluster on first use
./setup/record-screens.sh 58 60 61          # optional: record each step's terminal output for documentation
```

The Kubernetes labs (58 to 70 and 82) share one kind cluster, `kbx2`, which `lib/kind.sh` creates with
Calico and the API server's audit log switched on. Five planned labs need more memory than a KodeBox has
(SonarQube, CodeQL, DefectDojo twice, Dependency-Track) and are not built yet.

Some labs reproduce attacks on purpose, inside the box and against the box's own lab services: a pod
escaping to cluster-admin (61), reading Secrets straight out of etcd (62), packet capture in a pod (69),
a stolen service account token, an exec and a debug container (70), a malicious-looking package (73),
dependency confusion (74) and a shell in a running pod (82). A shared lab platform's security monitoring
can stop a box that does this, as KodeKloud's did once during these runs: check the platform's
acceptable-use rules, or run these labs on a machine or cluster of your own. Labs 69 and 70 have not been
run end to end yet; their READMEs say what was tested.

**Pipelines you can run on the KodeBox**

| # | Project | What you see |
|---|---|---|
| 13 | [Gitea Actions: Your Own GitHub on the Box](13-gitea-actions-ci/README.md) | A push starts a workflow on the KodeBox; this becomes the CI server for later labs |
| 14 | [act: Run GitHub Actions Workflows on the Box](14-act-local-actions/README.md) | The same workflow file runs on the box and on GitHub, so a security job can be debugged without pushing |
| 15 | [Jenkins: Pipeline as Code with a Security Gate](15-jenkins-pipeline-gate/README.md) | A Jenkinsfile whose failing scan stops the deploy stage |
| 16 | [Lint the Pipeline Itself: zizmor and actionlint](16-zizmor-actionlint/README.md) | Script injection, write-all tokens and actions pinned to tags, the gap the tj-actions/changed-files compromise (March 2025) went through |

**Software Component Analysis**

| # | Project | What you see |
|---|---|---|
| 17 | [pip-audit: One Requirements File, Two Databases](17-pip-audit-two-databases/README.md) | Which advisories both report, which only one does, and the smallest upgrade that clears them |
| 18 | [RetireJS: The jQuery npm audit Never Sees](18-retirejs-vendored-js/README.md) | A copied-in jquery.min.js under /static is invisible to npm audit and caught by RetireJS |
| 19 | [OWASP Dependency-Check: Log4Shell Inside a Fat JAR](19-dependency-check-fat-jar/README.md) | Name matching finds Log4j inside a fat JAR; a suppression file handles a false positive |
| 20 | [bundler-audit and Composer audit: Ruby and PHP Lockfiles](20-bundler-audit-composer-audit/README.md) | Two more ecosystems, and where their advisories come from |
| 21 | [OSV-Scanner: Five Ecosystems, One Scan, Guided Fixes](21-osv-scanner-monorepo/README.md) | One scan across Python, npm, Go, Maven and Ruby, then a proposed set of minimal upgrades |
| 22 | [cdxgen and Syft: The Source SBOM and the Image SBOM](22-cdxgen-source-vs-image/README.md) | A source SBOM next to an image SBOM, and the components only one of them sees |
| 23 | [Renovate on Gitea: From Vulnerable Dependency to Merged Pull Request](23-renovate-security-prs/README.md) | Renovate opens a fix pull request and the pipeline from lab 1 proves it |
| 24 | [License Gate: A Copyleft Dependency in a Closed-Source Product](24-license-gate/README.md) | An AGPL package fails the build; an allowlist records the approved licenses |

**Static Analysis (SAST)**

| # | Project | What you see |
|---|---|---|
| 25 | [gosec: Go's Sharp Edges, With Proof](25-gosec-go-proofs/README.md) | SQL built with Sprintf, math/rand tokens, path traversal and unchecked errors, each with a short proof |
| 26 | [Brakeman: What Only a Rails-Aware Scanner Finds](26-brakeman-rails/README.md) | Mass assignment, an open redirect and SQL injection in a small Rails app, with confidence levels |
| 27 | [njsscan: Node.js and Express Pitfalls](27-njsscan-express/README.md) | NoSQL injection, eval and missing security headers, with SARIF for the pipeline |
| 28 | [SpotBugs and FindSecBugs: Bugs in Compiled Java](28-spotbugs-findsecbugs/README.md) | Bytecode analysis finds an XXE-prone XML parser and a predictable random number |
| 29 | [PHPStan: When a Type Bug Becomes an Auth Bypass](29-phpstan-type-auth-bypass/README.md) | A loose == lets a “magic hash” password log in; strict rules catch it |
| 30 | [Bearer: Where Does Personal Data Flow?](30-bearer-personal-data/README.md) | Emails and card numbers flowing into logs and a third-party call, shown in a privacy report |
| 31 | SonarQube Community Build: a quality gate on new code (SonarQube): planned, needs a bigger box than the KodeBox | The gate judges only new code, so old debt does not block a release |
| 32 | CodeQL: query your code like a database (CodeQL CLI): planned, needs a bigger box than the KodeBox | A custom query finds our own bug pattern and shows its data-flow path |

**Secrets**

| # | Project | What you see |
|---|---|---|
| 33 | [TruffleHog: Secrets in Deep Git History](33-trufflehog-deep-history/README.md) | A key in a force-pushed branch, a dangling commit and an image layer; verified versus unverified findings |
| 34 | [detect-secrets: A Baseline, a Hook and an Audit](34-detect-secrets-baseline/README.md) | A baseline accepts today’s known findings, so only new secrets fail; the audit step labels each one |
| 35 | [pre-commit and Talisman: Stop the Key Before It Leaves](35-precommit-talisman/README.md) | A commit hook and a push hook block a planted key before it leaves the machine |
| 36 | [Secrets Scanner Shootout](36-secrets-shootout/README.md) | Five scanners on one planted set: what each catches, misses and wrongly flags |

**Dynamic Analysis (DAST)**

| # | Project | What you see |
|---|---|---|
| 37 | [Nmap and NSE: Map Your Own Lab Network](37-nmap-nse-lab-network/README.md) | Open ports, service versions and NSE script findings on the lab’s Docker network |
| 38 | [Nikto: The Web Server's Loose Ends](38-nikto-web-server/README.md) | A server banner, a directory listing and a forgotten backup file; the fixed config comes back clean |
| 39 | [Grade a Bad TLS Setup: SSLyze and testssl.sh](39-tls-sslyze-testssl/README.md) | TLS 1.0, weak ciphers and an expired certificate, then a config that meets Mozilla’s intermediate profile |
| 40 | [ZAP Baseline on Juice Shop, with a Rules File](40-zap-baseline-rules/README.md) | A passive scan in CI; a rules file marks each alert as fail, warn or ignore |
| 41 | [ZAP API Scan from an OpenAPI File](41-zap-api-scan-vampi/README.md) | The scanner learns every endpoint from the spec and attacks each one |
| 42 | [Nuclei: Write a Template for Your Own Bug](42-nuclei-custom-template/README.md) | A short YAML template detects the app’s exposed debug endpoint, and goes quiet after the fix |
| 43 | [Katana and Nuclei: Crawl First, Then Fuzz](43-katana-nuclei-dast/README.md) | A crawl finds endpoints only the JavaScript knows about; Nuclei’s DAST mode fuzzes their parameters |

**Infrastructure as Code**

| # | Project | What you see |
|---|---|---|
| 44 | [Ansible Hardening, Measured](44-ansible-hardening-lynis/README.md) | A target’s Lynis hardening index before and after the DevSec OS hardening role |
| 45 | [Ansible Vault and no_log](45-ansible-vault-no-log/README.md) | Encrypted variables in Git, and a failing task that prints a password until no_log hides it |
| 46 | [TFLint: Errors terraform plan Will Not Tell You](46-tflint-aws/README.md) | An instance type that does not exist, deprecated syntax and missing tags |
| 47 | [tfsec Now Lives in Trivy: Migrate the Gate](47-tfsec-to-trivy/README.md) | The same Terraform checks, with tfsec:ignore comments moved to trivy:ignore |
| 48 | [KICS: One Scanner for Five IaC Formats](48-kics-five-formats/README.md) | Terraform, Kubernetes, Dockerfile, Ansible and CloudFormation in one run, plus a custom Rego query |
| 49 | [Secrets in Terraform State](49-opentofu-state-encryption/README.md) | A database password sits in plain text in the state file; OpenTofu’s state encryption hides it |

**Compliance as Code**

| # | Project | What you see |
|---|---|---|
| 50 | [CinC Auditor: Your First Compliance Profile](50-cinc-auditor-profile/README.md) | Controls for SSH settings, users and packages on a container, each with an impact score |
| 51 | [CIS Docker Benchmark as Code, with Waivers](51-cis-docker-waivers/README.md) | Host and container checks; a waiver with an expiry date turns a known gap into a tracked exception |
| 52 | [ASVS Controls as Code: Cookies and Security Headers](52-asvs-controls-as-code/README.md) | ASVS checks for cookie flags and security headers, run against a live app |
| 53 | [OpenSCAP and the SCAP Security Guide: CIS on a Web Image](53-openscap-ssg-cis/README.md) | A CIS profile scan of an Ubuntu image, an HTML report and a generated fix script |

**Container security**

| # | Project | What you see |
|---|---|---|
| 54 | [Docker Bench for Security: Audit the Docker Host](54-docker-bench-host/README.md) | CIS Docker host checks on the box’s own Docker daemon, read-only |
| 55 | [Seccomp and AppArmor: Deny the System Call](55-seccomp-apparmor-deny/README.md) | unshare and mount blocked inside a container; a tight profile allows only what the app needs |
| 56 | [Minimal Images, Measured](56-minimal-images-measured/README.md) | Packages, CVEs and shells in a Debian image versus a minimal one; dive shows wasted layers |
| 57 | [Rootless Podman: Root in a Container Is Not Root on the Host](57-rootless-podman/README.md) | The same “root” process shows up as an unprivileged user on the host |

**Kubernetes: cluster hardening and access**

| # | Project | What you see |
|---|---|---|
| 58 | [kube-bench: The CIS Benchmark for a Cluster Node](58-kube-bench-node/README.md) | Control plane and kubelet checks on the kind node, each FAIL traced to the flag that causes it |
| 59 | [Three Views of the Same Manifests: Kubescape, kube-linter, Polaris](59-kubescape-kubelinter-polaris/README.md) | NSA and MITRE framework scores, lint errors and a Polaris grade for one set of manifests and a Helm chart |
| 60 | [RBAC Least Privilege from Audit Logs](60-rbac-from-audit-logs/README.md) | The smallest Role built from what the app actually did, and who in the cluster can read Secrets |
| 61 | [From Pod to Cluster-Admin](61-pod-to-cluster-admin/README.md) | A compromised pod uses an over-privileged service account token to take the cluster; the fix removes every step |
| 62 | [Encrypt Secrets at Rest in etcd](62-etcd-encryption-at-rest/README.md) | A Secret read straight from etcd in plain text, then stored encrypted after the change |
| 63 | [NetworkPolicies with Calico: Default Deny, Then Allow](63-calico-network-policies/README.md) | A pod reaches the database until a default-deny policy stops it; one allow rule opens exactly one path |

**Kubernetes: admission, secrets, mesh and runtime**

| # | Project | What you see |
|---|---|---|
| 64 | [OPA Gatekeeper: Policy in Rego](64-gatekeeper-rego/README.md) | Constraints for trusted registries and required labels; audit mode lists pods that already break them |
| 65 | [Built-in Guardrails: Pod Security Admission and CEL Policies](65-psa-and-cel-policies/README.md) | The restricted profile enforced on a namespace, and a CEL policy with no add-on installed |
| 66 | [Only Signed Images Run: Cosign and Sigstore policy-controller](66-signed-images-only/README.md) | An unsigned image is rejected at admission; the signed one starts |
| 67 | [Secrets in Git, Safely](67-secrets-in-git/README.md) | Encrypted Secrets committed to Git that only the cluster or the key holder can open |
| 68 | [OpenBao and External Secrets Operator](68-openbao-external-secrets/README.md) | A Secret synced from OpenBao, rotated there, and updated in the cluster without a redeploy |
| 69 | [Linkerd: Mutual TLS Without Code Changes](69-linkerd-mtls/README.md) | Plain-text traffic between two services, then mTLS after injection, shown by Linkerd’s own tools |
| 70 | [Falco on Kubernetes Audit Logs: From Noise to Signal](70-falco-k8s-audit/README.md) | An exec into a pod and a Secret read raise alerts; Falco reads the audit log file, as in Series 1 lab 12 |

**Software supply chain**

| # | Project | What you see |
|---|---|---|
| 71 | [Build Provenance You Can Verify](71-witness-build-provenance/README.md) | Every build step recorded as a signed attestation; a policy rejects an artifact built outside the pipeline |
| 72 | [VEX: Say "Not Affected" in a Way Scanners Understand](72-vex-not-affected/README.md) | An OpenVEX file silences a CVE in code that never runs, and the reason travels with the image |
| 73 | [GuardDog: Catch a Malicious Package Before Install](73-guarddog-malicious-packages/README.md) | Install-time scripts, data exfiltration and a look-alike name flagged in a harmless planted package |
| 74 | [Dependency Confusion with a Private Registry](74-dependency-confusion/README.md) | A public package with your internal name wins the install; scopes and registry pinning stop it |

**Vulnerability management**

| # | Project | What you see |
|---|---|---|
| 75 | DefectDojo: one place for every finding (DefectDojo): planned, needs a bigger box than the KodeBox | Trivy, Semgrep and ZAP results imported, duplicates merged and findings triaged |
| 76 | DefectDojo from the pipeline (DefectDojo API, Gitea Actions): planned, needs a bigger box than the KodeBox | Each pipeline run uploads its reports, and findings close when the fix ships |
| 77 | Dependency-Track: keep watching SBOMs after release (Dependency-Track): planned, needs a bigger box than the KodeBox | An SBOM uploaded at release keeps being checked, so new advisories show up without a rebuild |
| 78 | [One Backlog Without a Server: SARIF, EPSS and KEV](78-one-backlog-sarif-epss-kev/README.md) | SARIF from five tools merged, duplicates and false positives marked with reasons, then ranked by EPSS and KEV |

**Threat modeling**

| # | Project | What you see |
|---|---|---|
| 79 | [pytm: A Threat Model as Python Code](79-pytm-threat-model/README.md) | A data-flow diagram and a threat list generated from a short Python file |
| 80 | [Threagile: Risk Rules Over a YAML Model](80-threagile-yaml-risks/README.md) | A YAML model of the app produces risks, a report and diagrams; fixing the model closes risks |

**Capstones**

| # | Project | What you see |
|---|---|---|
| 81 | [An Enterprise Pipeline on Gitea Actions](81-enterprise-pipeline-gitea/README.md) | SCA, SAST, secrets, IaC, image and DAST gates in one pipeline, with results sent to DefectDojo or the lab 66 backlog |
| 82 | [Secure Delivery to Kubernetes: Scan, Sign, Attest, Admit, Watch](82-secure-delivery-k8s/README.md) | A signed, scanned image is admitted, a tampered one is rejected, and a shell in the running pod raises an alert |
