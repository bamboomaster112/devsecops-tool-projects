# 80 · Threagile: Risk Rules Over a YAML Model

> Project 79 drew the checkout system as Python with pytm. Threagile describes the same system in YAML: data assets with their confidentiality, integrity and availability, technical assets, the links between them with protocol and authentication, and trust boundaries. Its built-in risk rules run over the model and write a risk list, statistics, data flow and data asset diagrams and a PDF report. This project analyses today's system, then a reviewed model in which some risks are removed at their source (a WAF, TLS everywhere, a vault for the service credentials) and every risk that is left has a recorded decision: mitigated, accepted, in progress or false positive, with a reason, a ticket and who checked it.

| | |
|---|---|
| Tool | Threagile {VERSION} (`threagile/threagile:0.9.1` image), run in a container with no network |
| Run | `./80-threagile-yaml-risks/run.sh` |
| Builds on | [project 79](../79-pytm-threat-model) (the same checkout in pytm); risk decisions point to projects 51 to 68 |
| Result | 6 checks |

## Did you know?

- Threagile (2020) is threat modeling as code: the model is a YAML file that lives in the repository, so a change to the architecture and a change to the threat model can be reviewed in the same pull request.
- Its rules look at the model's facts, not at code: an `http` link that carries `strictly-confidential` data, a database with `encryption: none`, an internet-facing asset without a WAF in front of it, a service that keeps credentials without a vault.
- Each risk gets a stable ID such as `unencrypted-communication@payment-service>card-processor@payment-service@card-processor`. `risk_tracking` keys on those IDs, and `*` matches any part between the `@` signs, so one decision can cover a rule everywhere it fires.
- A risk with no tracking entry has the status `unchecked`. The goal of a review is not zero risks, it is zero unchecked ones.

## The idea

| Step | What happens |
|---|---|
| 0 | `model.yaml`: three data assets (card number, order, session), six technical assets (browser, web app, payment service, orders database, receipt mailer, card processor) and three trust boundaries |
| 1 | Threagile analyses today's system: {N1} risks, all `unchecked`; counts by severity and by rule; `report.pdf`, `risks.json` and both diagrams |
| 2 | `model-fixed.yaml`: the changes marked `REVIEW`, and a `risk_tracking` section with a decision for every rule still expected to fire |
| 3 | Threagile analyses the reviewed system: {N2} risks, none `unchecked`; the rules that no longer fire, and the decision for each one that still does |

## Files

- `model.yaml`: today's checkout, as in project 79: the web app reachable from the internet with no WAF, plain HTTP from the web app to the payment service and from there to the mailer, an unencrypted database connection and unencrypted volumes, and service credentials kept by the services themselves.
- `model-fixed.yaml`: the same model after review. Changes are marked `REVIEW`: a WAF in front of the web app, which is no longer internet-facing; HTTPS with a client certificate to the payment service, allowed only from the web app's address; TLS to PostgreSQL; HTTPS with a service token to the mailer; encrypted volumes; a `service-secrets` data asset kept in an OpenBao vault (project 68) in a trust boundary of its own. `risk_tracking` records the decisions.
- `run.sh`: runs the analysis twice and compares the results. Each run's `risks.json`, `stats.json`, `report.pdf` and diagrams go to `out/as-is` and `out/fixed`.

## Walkthrough

### Step 0: The model

{STEP0}

### Step 1: Today's system

{STEP1}

### Step 2: The review

{STEP2}

### Step 3: The reviewed system

{STEP3}

## Results

{RESULTS}

## How this makes you safer

- The threat model is a file in the repository, so it changes with the system and is reviewed like code.
- Rules over the model find the same classes of problems every time, and the questions a reviewer must answer are the risks left `unchecked`.
- Every accepted risk has a reason, a ticket, a date and a name, so "we knew about it" becomes something you can show.

## Try this next

1. Add the receipt mailer's SMTP link to an external mail provider and see which rules fire for it.
2. Change `business_criticality` to `important` and compare the severities.
3. Fail a pipeline when `risks.json` has any `unchecked` risk, the way project 78 gates on findings.
4. Compare with [project 79](../79-pytm-threat-model): which of pytm's findings have a Threagile rule, and which do not?
