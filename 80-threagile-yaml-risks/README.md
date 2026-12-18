# 80 · Threagile: Risk Rules Over a YAML Model

> Project 79 drew the checkout system as Python with pytm. Threagile describes the same system in YAML: data assets with their confidentiality, integrity and availability, technical assets, the links between them with protocol and authentication, and trust boundaries. Its built-in risk rules run over the model and write a risk list, statistics, data flow and data asset diagrams and a PDF report. This project analyses today's system, then a reviewed model in which some risks are removed at their source (a WAF, TLS everywhere, a vault for the service credentials) and every risk that is left has a recorded decision: mitigated, accepted, in progress or false positive, with a reason, a ticket and who checked it.

| | |
|---|---|
| Tool | Threagile (image `threagile/threagile:0.9.1`, which reports version 1.0.0), run in a container with no network |
| Run | `./80-threagile-yaml-risks/run.sh` |
| Builds on | [project 79](../79-pytm-threat-model) (the same checkout in pytm); risk decisions point to projects 51 to 68 |
| Result | 7 checks |

## Did you know?

- Threagile (2020) is threat modeling as code: the model is a YAML file that lives in the repository, so a change to the architecture and a change to the threat model can be reviewed in the same pull request.
- Its rules look at the model's facts, not at code: an `http` link that carries `strictly-confidential` data, a database with `encryption: none`, an internet-facing asset without a WAF in front of it, a service that keeps credentials without a vault.
- Each risk gets a stable ID made of the rule and the assets it concerns, such as `missing-waf@payment-service`. `risk_tracking` keys on those IDs, and `*` matches any part between the `@` signs, so one decision can cover a rule everywhere it fires.
- A risk with no tracking entry has the status `unchecked`. The goal of a review is not zero risks, it is zero unchecked ones.

## The idea

| Step | What happens |
|---|---|
| 0 | `model.yaml`: three data assets (card number, order, session), six technical assets (browser, web app, payment service, orders database, receipt mailer, card processor) and three trust boundaries |
| 1 | Threagile analyses today's system: 36 risks, all `unchecked`; counts by severity and by rule; `report.pdf`, `risks.json` and both diagrams |
| 2 | `model-fixed.yaml`: the changes marked `REVIEW`, and a `risk_tracking` section with a decision for every rule still expected to fire |
| 3 | Threagile analyses the reviewed system: 32 risks, none `unchecked`; the rules that no longer fire, and the decision for each one that still does |

## Files

- `model.yaml`: today's checkout, as in project 79: the web app reachable from the internet with no WAF, plain HTTP from the web app to the payment service and from there to the mailer, an unencrypted database connection and unencrypted volumes, and service credentials kept by the services themselves.
- `model-fixed.yaml`: the same model after review. Changes are marked `REVIEW`: a WAF in front of the web app, which is no longer internet-facing; HTTPS with a client certificate to the payment service, allowed only from the web app's address; TLS to PostgreSQL; HTTPS with a service token to the mailer; encrypted volumes; a `service-secrets` data asset kept in an OpenBao vault (project 68) in a trust boundary of its own. `risk_tracking` records the decisions.
- `run.sh`: runs the analysis twice and compares the results. Each run's `risks.json`, `stats.json`, `report.pdf` and diagrams go to `out/as-is` and `out/fixed`.

## Walkthrough

### Step 0: The model

`model.yaml` (304 lines) describes the same checkout as project 79. Each data asset has a confidentiality, integrity and availability rating with a reason: the card number is `strictly-confidential`. Each technical asset says what it is (`web-server`, `web-service-rest`, `database`, `mail-server`), whether it is reachable from the internet, and how its storage is encrypted. Each communication link says its protocol, authentication and authorization, and which data assets travel each way. Three trust boundaries group the assets: the DMZ with the web app, the internal network with the payment service, the database and the mailer, and the payment provider's cloud with the card processor.

The model of today's system is honest: the web app takes requests straight from the internet, the web app calls the payment service over plain HTTP with no authentication, the mailer is called the same way, the database connection is not encrypted, and the volumes are not encrypted either.

### Step 1: Today's system

Threagile writes `risks.json`, `stats.json`, `report.pdf` (1.3 MB) and the two diagrams. 36 risks, all `unchecked`: 15 elevated, 18 medium, 3 low.

| Rule | Risks | Severity |
|---|---|---|
| `missing-cloud-hardening`, `server-side-request-forgery` | 3 each | elevated |
| `missing-authentication`, `missing-hardening`, `unguarded-access-from-internet` | 2 each | elevated |
| `cross-site-scripting`, `sql-nosql-injection`, `unencrypted-communication` | 1 each | elevated |
| `container-baseimage-backdooring`, `unencrypted-asset` | 4 each | medium |
| `missing-waf`, `unencrypted-communication` | 2 each | medium |
| `cross-site-request-forgery`, `missing-authentication-second-factor`, `missing-build-infrastructure`, `missing-hardening`, `missing-identity-store`, `missing-vault` | 1 each | medium |
| `dos-risky-access-across-trust-boundary` | 2 | low |
| `missing-network-segmentation` | 1 | low |

The elevated `unencrypted-communication` is the link that carries card numbers over HTTP; the medium ones carry less sensitive data. `missing-vault` fires because services hold credentials and there is no vault in the model.

### Step 2: The review

`model-fixed.yaml` marks 14 lines with `REVIEW`. Some change the system:

- a WAF in front of the web app, and the web app no longer reachable from the internet;
- HTTPS with a client certificate from the web app to the payment service, IP-filtered to the web app's address;
- TLS to PostgreSQL, and HTTPS with a service token to the mailer;
- encrypted volumes and encryption at rest;
- a `service-secrets` data asset (the database password and the card processor's token) kept in an OpenBao vault, as in project 68, in a trust boundary of its own.

The rest is decided in `risk_tracking`, 15 entries, each with a status, a justification, a ticket, a date and who checked it:

```yaml
risk_tracking:
  container-baseimage-backdooring@*:
    status: mitigated
    justification: Base images are pinned by digest, minimal and signed; only signed images run (projects 56, 66)
    ticket: SEC-101
    date: 2026-12-18
    checked_by: Platform team
```

Several justifications point to the project that implements the control, so the threat model and the labs check each other.

### Step 3: The reviewed system

32 risks, and none `unchecked`: 19 mitigated, 6 accepted, 5 in progress, 2 false positives. The total barely moves, because the new WAF and vault are assets too and some rules fire for them, but every risk now has an owner and a decision.

Four rules no longer fire at all, because the model changed: `unencrypted-communication`, `missing-authentication`, `missing-vault` and `unencrypted-asset`. The rules still found, each with its decision: `cross-site-scripting` and `missing-cloud-hardening` are in progress; `missing-waf` on the payment service, `missing-identity-propagation`, `missing-authentication-second-factor` and `dos-risky-access-across-trust-boundary` are accepted; `missing-build-infrastructure` and `missing-identity-store` are false positives for this model; the rest are mitigated by controls outside the model.

## Results

- 36 risks on today's model, all unchecked, with a PDF report and diagrams to discuss in a review.
- 32 risks on the reviewed model, none unchecked: four rules closed by changing the design, and a recorded decision for each of the rest.
- About 40 seconds; both analyses in `out/as-is` and `out/fixed`.

## How this makes you safer

- The threat model is a file in the repository, so it changes with the system and is reviewed like code.
- Rules over the model find the same classes of problems every time, and the questions a reviewer must answer are the risks left `unchecked`.
- Every accepted risk has a reason, a ticket, a date and a name, so "we knew about it" becomes something you can show.

## Try this next

1. Add the receipt mailer's SMTP link to an external mail provider and see which rules fire for it.
2. Change `business_criticality` to `important` and compare the severities.
3. Fail a pipeline when `risks.json` has any `unchecked` risk, the way project 78 gates on findings.
4. Compare with [project 79](../79-pytm-threat-model): which of pytm's findings have a Threagile rule, and which do not?
