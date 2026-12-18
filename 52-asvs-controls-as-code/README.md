# 52 · ASVS Controls as Code: Cookies and Security Headers

> A shop's security requirements say "OWASP ASVS level 2". This project turns ten of them, the cookie and browser header requirements from ASVS 5.0, into a CinC Auditor profile and runs it against the live shop over HTTPS. The legacy shop fails all ten. A first fix passes the cookie and CORS requirements but misses the headers on error pages, because the 404 page is built by a different code path. The real fix adds the headers in one place, and every requirement passes.

| | |
|---|---|
| Tool | CinC Auditor 7.3.4 (`http` resource), OWASP ASVS 5.0.0 |
| Run | `./52-asvs-controls-as-code/run.sh` |
| Builds on | Practical DevSecOps CDP 8.10; [project 50](../50-cinc-auditor-profile) |
| Result | 10 checks |

## Did you know?

- ASVS 5.0.0 came out in May 2025 and renumbered the standard. The cookie requirements that were 3.4.x in ASVS 4 are now 3.3.x in chapter V3, Web Frontend Security, and the headers are 3.4.x.
- ASVS 5.0 calls `X-Frame-Options` obsolete. Clickjacking protection now means the CSP `frame-ancestors` directive (3.4.6).
- A cookie named `__Host-...` is only accepted by the browser if it is `Secure`, has `Path=/` and has no `Domain`, so no subdomain can set or overwrite it.
- "Every response" includes errors. Many frameworks and proxies build error pages on a separate path that skips the headers; nginx's `add_header` skips error responses unless you add `always`.

## The idea

| Step | What happens |
|---|---|
| 0 | `kbx-asvs-v3`: 10 controls tagged with ASVS ID, level and CWE; a certificate for this run; the shop in `legacy` mode on a private network |
| 1 | Level 1 (`--input asvs_level=1`): 3 of 3 L1 requirements fail, 7 skipped; level 2: 10 of 10 fail |
| 2 | The failures on the wire: a cookie with no flags, the session token in the login body, CORS that echoes any Origin |
| 3 | `partial` mode: cookies and CORS pass; the headers are missing on the 404 page, and HSTS lasts a day |
| 4 | `fixed` mode: headers added in `end_headers()`; 0 of 10 fail, exit code 0 |

## Files

- `kbx-asvs-v3/inspec.yml`: inputs for the base URL, the ASVS level, the paths to test (one of them a 404) and an untrusted Origin.
- `kbx-asvs-v3/controls/v3_3_cookies.rb`: ASVS 3.3.1 to 3.3.4, tested on the cookie the login sets and on the login response body.
- `kbx-asvs-v3/controls/v3_4_headers.rb`: ASVS 3.4.1 to 3.4.6, tested on every path; 3.4.2 sends `Origin: https://evil.example`.
- `app/app.py`: the shop (Python standard library, HTTPS) in three modes: `legacy`, `partial` and `fixed`.
- `app/peek.py`: prints the status and security headers of one request, with the token replaced by `<token>`.
- `asvs_report.py`: one line per requirement from the JSON report, with the paths where it failed.
- `run.sh`: makes the certificate, starts the shop, runs the profile four times and saves the JSON reports in `out/`.

## Walkthrough

### Step 0: Requirements as code

Each control is one ASVS requirement, with the ASVS ID, level and CWE as tags and a `desc` that says what goes wrong without it. Level 2 controls have `only_if { level >= 2 }`, so the same profile serves an L1 and an L2 target. The certificate is made for this run with the auditor image's own `openssl`, and the auditor trusts it through `SSL_CERT_FILE`, so TLS is checked, not switched off.

| Requirement | Level | What the control tests |
|---|---|---|
| 3.3.1 | 1 | `Secure` and a `__Host-` or `__Secure-` prefix on the login cookie |
| 3.3.2 | 2 | `SameSite=Lax` or `Strict` |
| 3.3.3 | 2 | The `__Host-` prefix and no `Domain` |
| 3.3.4 | 2 | `HttpOnly`, and the token not in the response body |
| 3.4.1 | 1 | HSTS with `max-age` of at least 31,536,000 seconds on every path (`includeSubDomains` at L2) |
| 3.4.2 | 1 | `/api/me` does not return `Access-Control-Allow-Origin: https://evil.example` |
| 3.4.3 | 2 | CSP with `object-src 'none'` and `base-uri 'none'` on every path |
| 3.4.4 | 2 | `X-Content-Type-Options: nosniff` on every path |
| 3.4.5 | 2 | A `Referrer-Policy` that does not send full URLs to other sites |
| 3.4.6 | 2 | CSP `frame-ancestors` on every path |

### Step 1: The legacy shop

At level 1 the three L1 requirements fail and the other seven are skipped. At level 2 all ten fail. Exit code 100 both times.

### Step 2: On the wire

| Request | What comes back |
|---|---|
| `POST /login` | `Set-Cookie: session=<token>; Path=/` and `{"ok": true, "user": "alice", "token": "<token>"}` |
| `GET /api/me` with `Origin: https://evil.example` | `Access-Control-Allow-Origin: https://evil.example` and `Access-Control-Allow-Credentials: true` |
| `GET /` | `X-Frame-Options: DENY`, and nothing else |

The token in the body undoes `HttpOnly` before it is even set: a script can read it from the login response. The CORS answer lets any website the user visits read `/api/me` with the user's cookie.

### Step 3: The partial fix

The cookie becomes `__Host-session=<token>; Path=/; Secure; HttpOnly; SameSite=Lax`, the token leaves the body, and CORS answers only `https://admin.kbx52.test`. A page helper adds the security headers, so pages have them, but `/no-such-page` returns a 404 with none of them. HSTS is `max-age=86400`, one day, so 3.4.1 fails on every path.

| Requirement | Failing paths |
|---|---|
| 3.4.1 | `/`, `/static/app.js`, `/api/me`, `/no-such-page` |
| 3.4.3, 3.4.4, 3.4.5, 3.4.6 | `/no-such-page` |

### Step 4: One place for the headers

The fixed shop adds the headers in `end_headers()`, which every response goes through, the 404 included, with HSTS for a year and `includeSubDomains`. All ten requirements pass and the auditor exits 0.

## Results

- Ten ASVS 5.0 requirements as code, with ASVS ID, level and CWE on each control.
- Legacy shop: 3 of 3 L1 and 10 of 10 L2 requirements fail. Partial fix: 5 fail, 4 of them only on the 404 page. Fixed shop: 0.
- JSON reports for every run in `out/`.

## How this makes you safer

- "ASVS level 2" becomes a test that runs against the deployed app, not a line in a requirements document.
- Testing an error page as well as the happy path catches headers that are set in one code path and missed in another.
- The same profile gates every release: a header dropped by a framework upgrade fails the build.

## Try this next

1. Add ASVS 3.4.8: `Cross-Origin-Opener-Policy: same-origin` on HTML responses, as a level 3 control.
2. Add `/login` with a `GET` (a 405 or 501 error) to the `paths` input and see whether the partial shop sets the headers there.
3. Point `base_url` at an app of your own with `--input base_url=https://...` and see which of the ten it meets.
4. Add a waiver for 3.4.5 with an expiry date, as in [project 51](../51-cis-docker-waivers).
