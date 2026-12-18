# 72 · VEX: Say "Not Affected" in a Way Scanners Understand

> A scanner reports every CVE in every package it finds, whether or not the code that has the bug ever runs. Teams triage the same findings again on every scan, or ignore them in a file only one scanner reads. VEX (Vulnerability Exploitability eXchange) writes the triage down once, per product and per CVE, with a status and a reason from a fixed list. This project triages a small Python image with vexctl, lets Trivy and Grype apply the same OpenVEX document, signs it onto the image with Cosign so it travels with the release, and shows that it does not carry over to a different image by accident.

| | |
|---|---|
| Tool | vexctl 0.4.4 (OpenVEX), Trivy 0.77.0, Grype 0.120.1, Cosign 3 (`attest --type openvex`), registry 3 |
| Run | `./72-vex-not-affected/run.sh` |
| Builds on | Practical DevSecOps CDP chapters 4.44 and 4.45; Grype triage in [project 02](../02-grype-risk-triage) |
| Result | 10 checks |

## Did you know?

- A VEX status is one of `not_affected`, `affected`, `fixed` or `under_investigation`. `not_affected` must give one of five justifications, such as `vulnerable_code_not_in_execute_path`, so the claim can be checked and argued with.
- An `affected` statement does not hide anything. It adds an action statement, the plan, to the finding.
- Trivy matches VEX statements by CVE id; Grype reports Python advisories by their GHSA id. A statement that lists both ids as aliases works for both scanners.
- The product in a statement is the image digest, not a tag. A rebuilt image with the same packages is a different product and needs its own triage.

## The idea

| Step | What happens |
|---|---|
| 0 | `status-report` 1.0: `python:3.13-alpine` with Jinja2 3.1.2 and requests 2.31.0 as they shipped, pushed to a lab registry on 127.0.0.1:5072 |
| 1 | Trivy finds 27 vulnerabilities in Python packages, Grype 19; 8 of Trivy's are in the app's own pins |
| 2 | `triage.tsv` becomes `vex.json` with vexctl: 6 `not_affected` with justifications, 1 `affected` with an action |
| 3 | Trivy goes from 27 to 21 findings and lists the 6 it suppressed with the reason; Grype from 19 to 13; the `affected` CVE stays |
| 4 | `cosign attest --type openvex` signs the document onto the image's digest; a consumer verifies it with the team's key and scans with the copy from the registry |
| 5 | Release 1.0.1, same packages, new digest: the 1.0 VEX document suppresses nothing |

## Files

- `app/`: `app.py` with a docstring that says exactly how it uses Jinja2 and requests, the one template, `requirements.txt` with the pins, and a Dockerfile running as uid 10001.
- `triage.tsv`: one line per CVE: id, GHSA alias, package URL, status, justification or action, and the reason in words.
- `vexreport.py`: reads Trivy's and Grype's JSON and lists what each suppressed and why.
- `run.sh`: starts the registry, builds and pushes, scans, runs vexctl, attests with a key pair made for the run, and repeats the scan for 1.0.1.

## Walkthrough

### Step 0 and 1: An image with old pins

The app renders a status page with Jinja2 and fetches its data with `requests.get()`. Trivy finds 27 vulnerabilities in Python packages: urllib3 2.2.1 (9), Jinja2 3.1.2 (5), requests 2.31.0 (3), and some in packages that come with requests or with the base image's pip. Grype finds 19.

### Step 2: The triage, once

Reading `app.py` against each advisory:

| CVE | Package | Status | Why |
|---|---|---|---|
| CVE-2024-22195, CVE-2024-34064 | Jinja2 | not_affected: `vulnerable_code_not_in_execute_path` | the `xmlattr` filter is never used |
| CVE-2024-56326, CVE-2025-27516 | Jinja2 | not_affected: `vulnerable_code_not_in_execute_path` | sandbox escapes; the app never uses `SandboxedEnvironment` |
| CVE-2024-56201 | Jinja2 | not_affected: `vulnerable_code_cannot_be_controlled_by_adversary` | needs control of a template's name and content; templates are fixed files in the image |
| CVE-2024-35195 | requests | not_affected: `vulnerable_code_not_in_execute_path` | needs a Session with `verify=False` |
| CVE-2024-47081 | requests | affected | `.netrc` credentials can leak; upgrade to 2.32.4 in the next release |

`vexctl create` writes the first statement and `vexctl add` appends the others, giving one OpenVEX document whose product is the image's `pkg:oci` URL with its digest.

### Step 3: Both scanners apply it

`trivy image --vex out/vex.json --show-suppressed` drops 6 findings and prints each with the status and justification it read. `grype --vex out/vex.json` moves the same 6 to `ignoredMatches`. CVE-2024-47081 stays in both reports: VEX is not a mute button.

### Step 4: The triage travels with the image

`cosign attest --type openvex --predicate out/vex.json` signs the document and stores it in the same repository under a tag derived from the image's digest (`sha256-c90fd96c...`). A consumer runs `cosign verify-attestation` with the team's public key, extracts the predicate and scans with it: 7 statements, 6 suppressed. With someone else's key the verification fails, so a VEX document from an untrusted source is never applied.

### Step 5: One product, one triage

1.0.1 has the same packages but a new digest. Scanned with the 1.0 document, nothing is suppressed and all 27 findings are back. That is on purpose: a claim about one build is not silently applied to another. `vexctl` can copy statements forward once someone has checked they still hold.

## Results

- One triage file used by two scanners, with the reasons shown in their reports.
- A signed VEX attestation stored next to the image, and a scan that uses it only after verifying it.
- About 5 to 8 minutes on the KodeBox, most of it the two scanners' databases and the image builds.

## How this makes you safer

- Teams stop re-triaging the same findings, so the ones that matter get attention.
- Each "not affected" carries a standard reason someone can review, instead of a line in an ignore file.
- The affected CVE stays visible with its plan, and nothing carries over to a new build unchecked.

## Try this next

1. Change `app.py` to use `|xmlattr` and decide which statements no longer hold.
2. Mark CVE-2024-47081 `fixed` in a 1.1 VEX document after upgrading requests.
3. Add statements for the urllib3 findings: which ones can `requests.get()` with verification on actually reach?
4. Publish the VEX document as a CSAF file as well and compare the two formats.
