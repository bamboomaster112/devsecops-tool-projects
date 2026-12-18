# 40 · ZAP Baseline on Juice Shop, with a Rules File

> A passive ZAP scan of OWASP Juice Shop runs as a CI gate. The team's rules file, in the format `zap-baseline.py` reads, marks each kind of alert as FAIL, WARN or IGNORE. The first scan fails on a missing Content Security Policy and a CORS wildcard. A reverse proxy fixes both, but brings new alerts of its own, and the gate fails again. The second version of the proxy passes, with two accepted warnings left in plain sight.

| | |
|---|---|
| Tools | ZAP 2.17.1 (Automation Framework), OWASP Juice Shop 20.5.0 |
| Run | `./40-zap-baseline-rules/run.sh` (about 4 minutes: three scans) |
| Builds on | Practical DevSecOps CDP 6.5, 6.22 and 6.23 |
| Result | 7 checks |

## Did you know?

- A baseline scan only spiders the site and inspects the traffic. It sends no attacks, so it is safe to run against production.
- `zap-baseline.py` reads a rules file with `-c`: one line per rule ID with FAIL, WARN or IGNORE. A rule that is not in the file is treated as WARN, so a new kind of alert is visible without breaking the build.
- ZAP's "bare" image is about 950 MB; the "stable" image is about 3.5 GB. This lab uses the bare image plus the beta passive rules, which is enough for a passive scan.
- Juice Shop is built to be insecure, with more than 100 hacking challenges, which makes it a good target for scanners.

## The idea

| Step | What happens |
|---|---|
| 0 | Juice Shop, ZAP and the rules file |
| 1 | Scan as it is: CSP missing and `Access-Control-Allow-Origin: *` are FAIL; gate exit code 1 |
| 2 | A reverse proxy adds a CSP and drops the wildcard; its version banner is FAIL; exit code 1 again |
| 3 | The proxy without its banner and with a fuller CSP: no FAIL alerts; exit code 2 (warnings only) |

## Files

- `plan.yaml`: the ZAP Automation Framework plan: spider for up to 2 minutes, wait for the passive scan, write a JSON report. The target comes from the `TARGET` environment variable.
- `rules.conf`: the team's rules file, with a reason next to each decision.
- `zap_gate.py`: applies the rules file to ZAP's JSON report and exits like `zap-baseline.py`: 0 clean, 1 FAIL, 2 WARN only.
- `proxy-v1.conf` and `proxy-v2.conf`: the two versions of the reverse proxy.
- `zap.Dockerfile`: ZAP's bare image, pinned by digest, plus the `pscanrulesBeta` add-on, checked by its SHA-256.

## Walkthrough

### Step 0: The rules file

| Rule | Action | Why |
|---|---|---|
| 10038 | FAIL | Content Security Policy header not set |
| 10098 | FAIL | Cross-domain misconfiguration (`Access-Control-Allow-Origin: *`) |
| 10036 | FAIL | Server leaks its version in the `Server` header |
| 20020 | FAIL | Web server version with known vulnerabilities |
| 10055 | WARN | CSP weaknesses; `style-src 'unsafe-inline'` is accepted for Angular Material (SEC-311) |
| 10110 | IGNORE | Dangerous JS functions in minified vendor bundles; our own code is checked by SAST |
| 10109, 10049 | IGNORE | Informational |

### Step 1: Juice Shop as it is

The spider finds 133 URLs, and the passive scan raises six kinds of alert. Two are FAIL: CSP not set and the CORS wildcard. The cross-origin isolation headers (90004) are not in the rules file, so they are WARN and marked "not in rules". The gate exits 1.

### Step 2: First fix

An nginx reverse proxy in front of Juice Shop adds a Content Security Policy and `Cross-Origin-Opener-Policy`, and hides `Access-Control-Allow-Origin` from responses. The two FAIL alerts are gone, but the proxy brought new ones: its `Server` header shows `nginx/1.28.3`, which also triggers ZAP's known-vulnerable-version rule, and the new CSP has no `form-action`, a directive that does not fall back to `default-src`. The gate exits 1 again.

### Step 3: Second fix

`server_tokens off` and a CSP with `form-action` and `base-uri`. No FAIL alerts remain. Two WARN alerts stay in the output: `style-src 'unsafe-inline'` (accepted, SEC-311) and the cross-origin isolation headers, which the team has not decided on yet. The gate exits 2, which CI treats as a pass with warnings.

The known-vulnerable-version alert disappeared because ZAP can no longer see the version, not because nginx changed. Patching nginx is still the fix for that.

## Results

- Three scans: exit codes 1, 1 and 2.
- The rules file is the team's written policy, and every IGNORE and WARN has a reason next to it.
- JSON reports and ZAP logs for each scan in `out/`.

## How this makes you safer

- Every build gets a passive scan, and only the alerts the team agreed on can stop it.
- A fix is checked by the same scan, which also catches the new problems the fix introduces.
- New kinds of alerts show up as warnings instead of being silently ignored or breaking the build.

## Try this next

1. Add `90004 WARN` with a reason to `rules.conf` and see the "not in rules" marker disappear.
2. Change `10055` to FAIL and see which policy change the gate now asks for.
3. Add a `spiderAjax` job to the plan (it needs the stable image, which has a browser) and compare the URL count.
4. Run the same plan in a Gitea Actions job (project 13) and upload the JSON report as an artifact.
