# 78 · One Backlog Without a Server: SARIF, EPSS and KEV

> Six scanners on one small service produce 384 results in six SARIF files. The same CVE comes from three tools, the same SQL injection from two, and some results are not problems at all. This project merges them into one backlog with a 220-line Python script: duplicates folded into one finding, false positives closed with a written reason, and the rest ranked by what attackers actually do, CISA's Known Exploited Vulnerabilities catalog first, then EPSS. The output is a Markdown backlog for people and one merged SARIF file, with the closed findings marked as suppressed, for tools.

| | |
|---|---|
| Tool | Semgrep 1.186.0, Bandit 1.9.4 (SARIF formatter), Trivy 0.77.0, Grype 0.120.1, Gitleaks 8.30.0, OSV-Scanner 2.8.0; CISA KEV, FIRST EPSS API, Python |
| Run | `./78-one-backlog-sarif-epss-kev/run.sh` |
| Builds on | Practical DevSecOps CDP chapters 5.5 and 4.44; EPSS and KEV triage with Grype in [project 02](../02-grype-risk-triage). A lighter stand-in for DefectDojo (labs 75 and 76 need a bigger box) |
| Result | 10 checks |

## Did you know?

- SARIF 2.1.0 is an OASIS standard. GitHub code scanning, Azure DevOps and most scanners read and write it, but each tool fills it differently: where the CVE id lives, how severity is written, what a "location" is for a package.
- EPSS (from FIRST) gives each CVE the probability of exploitation in the next 30 days, refreshed daily. CISA KEV lists the CVEs already exploited in the wild: about 1,850, a small fraction of all published CVEs.
- SARIF has a `suppressions` field. A finding closed with a reason stays in the file, marked, so the next tool does not raise it again and an auditor can still read why.
- The versions inside SARIF files are not always true: gitleaks writes `v8.0.0` whatever its real version, and Bandit's formatter writes none.

## The idea

| Step | What happens |
|---|---|
| 0 | `billing-api`: a Flask service with 7 pinned dependencies (Langflow 1.2.0 and Pillow 9.5.0 among them), a test file, a Dockerfile and a fake AWS key made for the run |
| 1 | Six scanners, six SARIF files: Semgrep 4, Bandit 12, Trivy 108, Grype 150, Gitleaks 1, OSV-Scanner 109 results |
| 2 | The KEV catalog (cached for a day) and EPSS scores for the 94 CVEs found |
| 3 | `backlog.py`: 384 results become 107 findings, 7 closed by `triage.json` with reasons, 100 open and ranked P1 to P4 |
| 4 | Checks: duplicates merged, the SQL injection is one finding from two tools, the two KEV CVEs are P1, the merged SARIF is valid with 7 suppressions |

## Files

- `app/`: `app.py` (a SQL query built from a string, `subprocess` with `shell=True`, `yaml.load`, an MD5 cache key), `tests/test_app.py`, `requirements.txt` and a Dockerfile.
- `semgrep-rules.yml`: four Semgrep rules for this service, each with its CWE in the metadata.
- `backlog.py`: reads the six SARIF dialects, maps each result to a CVE or a CWE, merges duplicates (aliases such as GHSA ids are joined to their CVE), applies `triage.json`, ranks with KEV and EPSS, and writes `backlog.md` and `backlog.sarif`.
- `triage.json`: the team's decisions: each match rule with a status (`false_positive` or `accepted`), a reason and, for accepted risks, an expiry date.
- `run.sh`: runs the scanners on a copy of the app in `out/`, fetches KEV and EPSS, builds the backlog and checks it.

## Walkthrough

### Step 1: Six dialects of one standard

Each tool gets the same folder. Semgrep and OSV-Scanner are told to ignore `.gitignore` (`--no-git-ignore`, `--no-ignore`), because the copy lives in the ignored `out/` folder. Trivy, Grype and OSV-Scanner overlap almost completely on the dependencies; Semgrep and Bandit overlap on the code.

### Step 2: What attackers use

The KEV catalog of 17 December 2026 lists 1,853 CVEs. The FIRST EPSS API answers for all 94 CVEs in a single request. Both are public data, no account needed.

### Step 3: Merge, triage, rank

| Priority | Rule | Count on the KodeBox |
|---|---|---|
| P1 | in CISA KEV | 5 |
| P2 | EPSS of 0.1 or more, a secret, or a high-severity code finding two tools agree on | 9 |
| P3 | critical or high severity | 62 |
| P4 | the rest | 24 |
| closed | matched in `triage.json` | 7 |

The top of the backlog is Langflow 1.2.0: CVE-2025-3248, the unauthenticated code execution that CISA added to KEV in 2025, found by Grype, OSV-Scanner and Trivy and shown once, with EPSS 1.000 and the fix (`upgrade to 1.3.0`). Next is CVE-2023-4863, the libwebp heap overflow inside Pillow 9.5.0. The SQL injection is one P2 finding "found by bandit, semgrep", not two.

The seven closed findings carry their reasons into the report: `assert` in tests, a fixed command in a test, MD5 used for a cache key, and CVE-2023-30861 in Flask accepted until 31 March 2027 because there is no caching proxy in front of the session cookie.

### Step 4: Checks

384 results become 107 findings, about 3.5 results per finding. The merged `backlog.sarif` is SARIF 2.1.0 with one run and seven `suppressions`, so GitHub code scanning or any SARIF viewer shows the closed findings as dismissed, with the reason.

## Results

- One ranked backlog in `out/backlog.md` and one SARIF file in `out/backlog.sarif`, from six tools.
- 384 results reduced to 100 open findings, the 5 that attackers already use at the top.
- Two to four minutes on the KodeBox, most of it Grype and Trivy loading their databases.

## How this makes you safer

- The first item on the list is the one being exploited today, not the one with the scariest severity label.
- Every closed finding has a reason and, where a risk is accepted, an expiry date, so decisions are reviewed instead of forgotten.
- One finding per problem means developers fix it once, whichever scanner reported it.

## Try this next

1. Upload `out/backlog.sarif` to GitHub code scanning and see the suppressed findings marked as dismissed.
2. Change the P2 threshold to EPSS 0.05 and watch the backlog move.
3. Upgrade Langflow and Pillow in `requirements.txt` and run it again: which P1s are left?
4. Import the same six SARIF files into DefectDojo on a bigger box and compare its deduplication with `backlog.py`.
