# 36 · Secrets Scanner Shootout

> Five secret scanners run on the same zoo: 13 real-looking secrets, from an AWS key pair to a GitHub token split into two strings, and 8 decoys, from AWS's documented example key to a base64 font. A scorecard shows what each scanner finds, misses and wrongly flags. No single scanner finds all 13; together they do. The lab ends with the pair that covers the most with the fewest false alarms.

| | |
|---|---|
| Tools | Gitleaks 8.30.1, TruffleHog 3.100.2, detect-secrets 1.5.0, Semgrep (`p/secrets`), Kingfisher 2.23.0 |
| Run | `./36-secrets-shootout/run.sh` |
| Builds on | Practical DevSecOps CDP 5.12 to 5.14 |
| Result | 11 checks |

## Did you know?

- Kingfisher is MongoDB's secret scanner, written in Rust and open-sourced in June 2025. Like TruffleHog, it can check whether a found secret still works.
- Gitleaks, TruffleHog and Kingfisher decode base64 before they match, so a token inside a Kubernetes Secret is still named as a GitHub token.
- An entropy check finds secrets with no known format, but it cannot say what they are, and it also fires on hashes and digests.
- Pattern scanners cannot tell a made-up token in a unit test from a real one. Only validation can (project 33).
- Semgrep's free `p/secrets` ruleset covers a few formats. Semgrep Secrets, with more rules and validation, is a paid product.

## The idea

| Step | What happens |
|---|---|
| 0 | `make_zoo.py` writes 21 cases, one per folder; `cases.tsv` holds the ground truth |
| 1 | The five scanners run on the zoo, with validation off for a fair comparison |
| 2 | The scorecard: real secrets found and decoys flagged, per scanner |
| 3 | How each scanner found the hard cases, and which rule it used |
| 4 | The best pairs, and which tool to run where |

## Files

- `make_zoo.py`: writes the zoo to a temporary folder outside the repository. Values come from a fixed random seed at run time, so every run gets the same fake secrets and none is stored in the repository.
- `cases.tsv`: the 21 cases, each marked real or decoy.
- `score.py`: turns the findings into the scorecard and `score.json`.
- `run.sh`: runs the scanners and the checks. Gitleaks runs from its pinned image; detect-secrets uses the image from project 34; TruffleHog and Kingfisher are installed by `setup/install-series2.sh`; Semgrep comes from the Series 1 tools.

## The zoo

| Case | Real secret | Case | Decoy |
|---|---|---|---|
| c01 | AWS key pair in a `.env` file | d01 | AWS's documented example keys (`AKIAIOSFODNN7EXAMPLE`) |
| c02 | GitHub classic token (`ghp_`) in a shell script | d02 | sha512 integrity hashes in `package-lock.json` |
| c03 | GitHub fine-grained token (`github_pat_`) in a CI file | d03 | Placeholders: `os.environ[...]`, `${API_KEY}`, `<your-token-here>`, `changeme` |
| c04 | Slack bot token (`xoxb-`) | d04 | An SSH public key |
| c05 | Stripe live secret key (`sk_live_`) | d05 | A Git commit SHA and an image digest |
| c06 | RSA private key in PEM format | d06 | UUIDs |
| c07 | A database password with no known format | d07 | A made-up `ghp_` token in a unit test |
| c08 | Google API key (`AIza`) in a web page | d08 | A base64 font in a CSS `data:` URI |
| c09 | npm access token in `.npmrc` | | |
| c10 | SendGrid API key (`SG.`) | | |
| c11 | GitHub token, base64-encoded in a Kubernetes Secret | | |
| c12 | Password inside a PostgreSQL connection URL | | |
| c13 | GitHub token split into two strings and joined at run time | | |

## Walkthrough

### Step 1: Run the five scanners

Each scanner writes JSON, and the script maps every finding to its case by folder. TruffleHog runs with `--no-verification`, Kingfisher with `--no-validate` and detect-secrets with `--no-verify`, so all five are scored on detection alone, and the run makes no network calls apart from Semgrep fetching its rules.

### Step 2: The scorecard

| | Gitleaks | TruffleHog | detect-secrets | Semgrep | Kingfisher |
|---|---|---|---|---|---|
| Real secrets found (of 13) | 11 | 10 | 11 | 5 | 11 |
| Decoys flagged (of 8) | 1 | 1 | 4 | 0 | 1 |

- **Gitleaks** misses the PostgreSQL URL and the split token.
- **TruffleHog** misses the formatless password, the Google API key and the split token.
- **detect-secrets** misses the Stripe key and the Google API key, and flags AWS's example key, the placeholders and the commit SHA.
- **Semgrep** `p/secrets` finds the AWS keys, the Stripe key, the private key, the npm token and the Kubernetes Secret, with no false alarms.
- **Kingfisher** misses the formatless password and the split token.

Semgrep's numbers come from the live registry, so they can change over time; the check for it is a minimum.

### Step 3: The hard cases

- **c07, the formatless password**: Gitleaks finds it with its generic API key rule and detect-secrets with its keyword plugin. The others have no pattern for it.
- **c11, base64 in a Kubernetes Secret**: Gitleaks, TruffleHog and Kingfisher decode it and report a GitHub token. detect-secrets only reports a high-entropy string.
- **c12, the connection URL**: TruffleHog has a Postgres detector, Kingfisher a credential URI rule, and detect-secrets a basic-auth plugin.
- **c13, the split token**: only detect-secrets reports it, as a high-entropy string, and nobody recognises it as a GitHub token.
- **d07, the made-up token**: four scanners flag it. Only validation would show that it is not live.

### Step 4: Which pair to run

Gitleaks with detect-secrets, or detect-secrets with Kingfisher, find all 13, but they flag 4 decoys. Gitleaks with TruffleHog find 12 with 1 false alarm. A practical split:

- A fast pattern scanner, such as Gitleaks, at commit time (project 35).
- A verifying scanner, such as TruffleHog or Kingfisher, in CI, which gates on live secrets (project 33).
- detect-secrets with a reviewed baseline, for the secrets that no rule knows (project 34).

## Results

- A scorecard of five scanners on 21 cases, with the rule behind every finding in `out/hits.tsv`.
- No single scanner finds all 13 real secrets; together they find all 13.
- The scanner that finds the most formatless secrets also raises the most false alarms.

## How this makes you safer

- You choose scanners from evidence on cases like your own, not from a feature list.
- You know the blind spots of the scanner you run, such as split tokens and formatless passwords, and can cover them with review or a second tool.
- Measured false alarms help you set where each tool blocks and where it only reports.

## Try this next

1. Run TruffleHog and Kingfisher again with validation on, and see how they label the decoy in d07.
2. Add a case of your own to `make_zoo.py` and `cases.tsv`, for example a Twilio key or a token in a Jupyter notebook output.
3. Write a Gitleaks custom rule (`.gitleaks.toml`) for the PostgreSQL URL in c12 and run the shootout again.
4. Scan a copy of one of your own repositories with all five, and compare the overlap.
