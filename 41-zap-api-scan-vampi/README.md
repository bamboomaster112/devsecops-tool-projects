# 41 · ZAP API Scan from an OpenAPI File

> VAmPI is a REST API with known bugs. ZAP imports its OpenAPI file, learns all 14 operations and attacks each one, and finds the SQL injection in `/users/v1/{username}`. The lab then proves the injection by reading the admin's password, and shows two flaws that the scan cannot see: mass assignment and a debug endpoint that returns every password. In VAmPI's secure mode the injection and the mass assignment are gone; the debug endpoint is still there.

| | |
|---|---|
| Tools | ZAP 2.17.1 (Automation Framework, OpenAPI add-on), VAmPI |
| Run | `./41-zap-api-scan-vampi/run.sh` (about 2 minutes) |
| Builds on | Practical DevSecOps CDP 6.5 and 6.7 |
| Result | 6 checks |

## Did you know?

- VAmPI was built to test API security tools. Starting it with `vulnerable=0` switches most of its bugs off.
- REST APIs put names and IDs in the URL path, such as `/users/v1/{username}`. ZAP does not inject into path segments by default; `-config scanner.injectable=19` adds them to the query string and the body.
- An OpenAPI file with an empty `servers` URL makes ZAP resolve every path against the spec's own URL, so it scans `/openapi.json/users/v1/...` and misses the API.
- Scanners find injection and misconfiguration. They cannot tell that a normal user should not be allowed to make themselves an admin: that is a logic flaw, and it needs a test that knows the rules.

## The idea

| Step | What happens |
|---|---|
| 0 | VAmPI in vulnerable mode; its spec has 12 paths and 14 operations, and an empty server URL that the lab corrects |
| 1 | ZAP imports the spec and actively scans every operation: SQL injection (High) and more |
| 2 | Proofs: the injection reads the admin's password; mass assignment and `/_debug` are not in the report |
| 3 | Secure mode and the same scan: the injection and the mass assignment are gone; `/_debug` stays |

## Files

- `plan.yaml`: the Automation Framework plan: `openapi` import, `passiveScan-wait`, `activeScan` (up to 8 minutes, 2 per rule) and a JSON report. `run.sh` fills in the target.
- `run.sh`: starts VAmPI on the lab network `kbx-lab41`, fixes the spec's server URL, runs ZAP twice and the proofs with curl. ZAP is the image from project 40.

## Walkthrough

### Step 0: The API and its spec

VAmPI serves its spec at `/openapi.json`: users (list, register, login, read, delete, change email or password), books (list, add, read), `/me`, `/createdb` and `/users/v1/_debug`. Its `servers` entry is `[{"url": ""}]`. The lab writes `http://vampi:5000` into a copy of the spec, which ZAP imports from a file.

### Step 1: Import and attack

The `openapi` job adds 14 URLs, filling path parameters with the spec's examples, such as `name1`. The active scan takes about 40 seconds and reports SQL injection (rule 40018) on `GET /users/v1/{username}`, along with header and disclosure findings. The exact list of lower-risk alerts can change between runs, because the scan itself calls operations such as `DELETE /users/v1/name1`.

### Step 2: Proofs, and what the report does not say

- **SQL injection.** `GET /users/v1/x' UNION SELECT 1,password,3,username,5 FROM users WHERE username='admin` returns `{"username": "pass1", "email": "admin"}`: the admin's password in the username field.
- **Mass assignment.** Registering with `"admin": true` in the body creates an admin: `GET /me` as the new user shows `"admin": true`.
- **Excessive data exposure.** `GET /users/v1/_debug` returns every user with their password.

ZAP reports neither of the last two. Nothing in the responses looks wrong to a scanner; only someone who knows the rules of the API can see that they are.

### Step 3: Secure mode

With `vulnerable=0`, the same scan has no SQL injection alert, the injection request returns "User not found", and the `admin` field from the request is ignored. `/users/v1/_debug` still answers with HTTP 200: VAmPI's secure mode keeps it, and only removing the route fixes it.

## Results

- 14 operations imported and scanned; SQL injection found and proved.
- Two logic flaws that no scan reported, shown with plain requests.
- JSON reports and logs for both scans, and the corrected spec, in `out/`.

## How this makes you safer

- Every operation in the spec gets tested, including the ones nobody clicks on in a browser.
- The spec makes the scan repeatable in CI: a new endpoint in the spec is scanned in the next build.
- Knowing what the scanner cannot see tells you which tests to write by hand: authorization, mass assignment and data exposure.

## Try this next

1. Scan again without `-config scanner.injectable=19` and see whether ZAP still finds the injection.
2. Log in first and add an `Authorization: Bearer` header with a `replacer` job, so the scan reaches the book endpoints.
3. Write a request that reads another user's book through `/books/v1/{book_title}` (broken object level authorization), and check whether any alert covers it.
4. Remove `/users/v1/_debug` from the spec and see whether ZAP still finds it.
