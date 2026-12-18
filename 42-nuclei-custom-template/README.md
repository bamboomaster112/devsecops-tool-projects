# 42 · Nuclei: Write a Template for Your Own Bug

> A pentest found that the orders service has a debug endpoint that returns its config, `SECRET_KEY` included. A short Nuclei template turns that one finding into a check for every service. The first, naive version flags a single-page app that answers 200 to every path; the real template needs three matchers to agree, reports only the vulnerable service with its version, and goes quiet once the route is removed.

| | |
|---|---|
| Tool | Nuclei 3.11.1 |
| Run | `./42-nuclei-custom-template/run.sh` |
| Builds on | Practical DevSecOps CDP 6.10 and 6.18 |
| Result | 7 checks |

## Did you know?

- Nuclei is by ProjectDiscovery. Its public library has thousands of community templates, but a template for your own bug is often the most useful one you run.
- A template is a request plus matchers. The matchers decide what counts as a finding, so they also decide the false positives.
- Many single-page apps answer 200 with `index.html` for every path, so "the URL answers 200" proves nothing on them.
- Nuclei reads targets from stdin when stdin is not a terminal. In scripts, give it `</dev/null`, or it can wait for input that never comes.

## The idea

| Step | What happens |
|---|---|
| 0 | Three services: orders (the bug), billing (already fixed) and storefront (a single-page app) |
| 1 | `nuclei -validate` checks both templates |
| 2 | The naive template (status 200 only) flags orders and, wrongly, storefront |
| 3 | The real template (status, content type and two words) flags only orders, with `orders 2.4.1` extracted |
| 4 | orders is redeployed without the route; the same template finds nothing |

## Files

- `templates/naive-debug-endpoint.yaml`: a first try that matches on status 200 only.
- `templates/debug-config-exposed.yaml`: the template for the real bug, with its description, remediation, tags and a JSON extractor.
- `app.py`: the three services, from one small Python file; `VARIANT` picks the behaviour.
- `run.sh`: starts the services on the lab network `kbx-lab42`, writes their addresses to `out/targets.txt`, and runs Nuclei with a private home folder so it loads only these two templates.

## Walkthrough

### Step 0: Three services

| Service | Behaviour |
|---|---|
| orders | `/internal/debug/config` returns JSON with the service name, version, `"debug": true`, `SECRET_KEY` and the database URL (fake values, made at run time) |
| billing | the debug route returns 404 |
| storefront | every path returns `index.html` with 200 |

### Step 1: Validate

`nuclei -validate -t templates/` parses both templates and checks their structure before any request is sent.

### Step 2: The naive template

It requests `/internal/debug/config` and matches on status 200. It flags orders and storefront. The storefront finding is a false positive: the page is the app's `index.html`.

### Step 3: The real template

`debug-config-exposed.yaml` uses `matchers-condition: and` with three matchers: status 200, `application/json` in the headers, and both `"SECRET_KEY"` and `"debug": true` in the body. A JSON extractor reads `.service + " " + .version`. Only orders matches, and the finding reads `orders 2.4.1`.

### Step 4: After the fix

orders is redeployed without the debug route. The script rebuilds the target list, because a new container can get a new address, and checks that the route now returns 404. The template finds nothing. Kept in CI, it is a regression test: if the route ever comes back, on any service, the build fails.

## Results

- Naive template: 2 findings, 1 of them false. Real template: 1 finding, with the version extracted.
- After the fix: 0 findings.
- JSONL results in `out/`, one line per finding, ready for a CI gate.

## How this makes you safer

- A pentest finding becomes a check that runs on every service and every deploy, not a line in a PDF.
- Precise matchers keep the check quiet on sites that answer 200 to everything, so people keep trusting it.
- The extractor tells you which service and version are affected, which is what the fix needs.

## Try this next

1. Add `-tags kbx -severity high` to the scan and see how tags and severity select templates.
2. Add a second path to the template, such as `/debug/config`, and use `stop-at-first-match: true`.
3. Use a `dsl` matcher to require a response under 2,000 bytes, and see how it changes the results.
4. Point the same template at a staging environment list with `-l` and save the JSONL as a build artifact.
