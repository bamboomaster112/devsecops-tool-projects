# 27 · njsscan: Node.js and Express Pitfalls

> A small CI dashboard written in Express has six handlers and a classic Node.js mistake in each: HTML built from a query string, `child_process.exec` with a URL, `sendFile` with a joined path, `eval` for a calculator, an unchecked redirect and a hard-coded JWT secret. njsscan finds them, and the lab then exploits five of them against the running app. After the fixes, a `.njsscan` file records the two decisions the team made, njsscan reports nothing, and the same five attacks fail.

| | |
|---|---|
| Tool | njsscan 1.0.2 (container, with the Semgrep version it pins) |
| Run | `./27-njsscan-express/run.sh` |
| Builds on | Practical DevSecOps CDP 5.34 |
| Result | 9 checks |

## Did you know?

- njsscan is written by Ajin Abraham, who also created MobSF. Its rules are Semgrep and libsast patterns written for Node.js, Express and template engines.
- `--missing-controls` turns the question around and reports what is absent: Helmet headers, rate limiting and CSRF protection.
- A `.njsscan` file in the project sets which paths to skip, which rules to leave out and which severities to report, and an inline `// njsscan-ignore: <rule>` comment silences one line.
- `eval()` and `child_process.exec()` both pass a string to an interpreter, JavaScript or a shell. In a request handler, whoever sends the request writes part of that string.

## The idea

| Step | What happens |
|---|---|
| 0 | The dashboard: `/hello`, `/repo-check`, `/reports/:name`, `/calc`, `/login/done`, `/token`, and an MD5 password hash |
| 1 | njsscan: 14 rules matched, 5 errors, exit code 1 |
| 2 | The app runs on 127.0.0.1; XSS, command injection, path traversal, code injection and open redirect all work |
| 3 | `--missing-controls`: no Helmet headers, no rate limit, no CSRF protection |
| 4 | The fixes, a `.njsscan` file and one justified inline suppression; 0 findings, exit code 0 |
| 5 | The same five attacks against the fixed app: all blocked |

## Files

- `app/server.js`, `package.json`, `package-lock.json`, `files/build-412.md`: the vulnerable dashboard.
- `app-fixed/server.js`, `package.json`, `package-lock.json`, `.njsscan`: the fixed dashboard and its njsscan settings.
- `njsscan.Dockerfile`: `python:3.12-slim` with njsscan 1.0.2.
- `run.sh`: the six steps. Both apps run in the lab's Node image on `127.0.0.1:3027` only, one at a time, and are removed at the end.

## Walkthrough

### Step 0: The dashboard

`/hello` greets a user by name, `/repo-check` lists a repository's branches with `git ls-remote`, `/reports/:name` serves a build report, `/calc` estimates build times with `eval`, `/login/done` sends the user on after login, and `/token` signs an API token. Passwords are hashed with MD5.

### Step 1: njsscan

`njsscan --json` matches 14 rules. Five are errors: `express_xss`, `generic_os_command_exec`, `eval_nodejs`, `express_open_redirect` and `hardcoded_jwt_secret`. Two are warnings: `join_resolve_path_traversal` and `node_md5`. Seven more look at the session cookie (not `secure`, not `httpOnly`, no `sameSite`, default name and so on) and are folded into one line of the table. The exit code is 1.

### Step 2: Proof

The step starts the app and sends one request per bug with `curl`. `<script>alert(1)</script>` comes back in the HTML. `url=x; id` runs `id`. `/reports/..%2Fserver.js` returns the app's own source, hard-coded JWT secret included. `expr=require('child_process').execSync('id')` runs `id` again, this time through `eval`. And `next=https://evil.example/login` sends the browser to another site.

### Step 3: What is missing

`--missing-controls` adds 14 rules: 12 for Helmet headers (including the `X-Powered-By` header that announces Express), one for rate limiting and one for CSRF protection. These are not bugs in a line of code; they are protections nobody added.

### Step 4: The fixes

The name is HTML-escaped and returned as plain text. `execFile("git", [..., url])` runs git without a shell, after checking the URL. `sendFile(name, { root })` refuses paths that leave the reports folder. `/calc` takes two numbers and an operator from a table of four. The redirect follows only paths that start with a single `/`. The JWT and session secrets come from the environment, and passwords use scrypt with a salt. `helmet()`, `express-rate-limit` and a `secure`, `httpOnly`, `SameSite=strict` cookie cover the missing controls.

Two decisions are written down instead of hidden. `.njsscan` leaves out `anti_csrf_control`, with the reason in a comment: the cookie is `SameSite=strict`, the only POST takes JSON, and `csurf`, the package the rule looks for, is deprecated. It also reports only warnings and errors, because the remaining INFO rules ask for Helmet options `helmet()` already sets or for obsolete headers. And one line in `server.js` carries `// njsscan-ignore: express_open_redirect` with the reason. With that, njsscan reports 0 findings and exits 0.

### Step 5: Proof again

The fixed app returns the escaped name, `https URL required`, `not found`, `bad input`, and a redirect to `/`. All five attacks are blocked. A SARIF file of the final scan is written for code-scanning dashboards.

## Results

- 14 rules matched in the vulnerable app, 0 in the fixed one with `--missing-controls` on.
- 5 attacks worked against the vulnerable app and 5 were blocked by the fixed one.
- Every exception is written down: one rule in `.njsscan` and one inline suppression, each with its reason.
- JSON reports and a SARIF file in `out/`.

## How this makes you safer

- Node.js-specific sinks such as `exec`, `eval`, `sendFile` and `redirect` are found before review.
- Missing controls show up, not only bad lines.
- Proof against the running app turns "possible" into "confirmed", and shows the fix holds.
- Suppressions live in the repository with their reasons, where reviewers can challenge them.

## Try this next

1. Run `njsscan --html -o report.html` on `out/app` and open the report.
2. Replace `/hello` with a Handlebars template that uses `{{{name}}}` and see which rule catches it.
3. Take the JWT secret leaked in step 2 and sign a token for `admin` with `jsonwebtoken`.

## Sources

- [njsscan](https://github.com/ajinabraham/njsscan) and [libsast](https://github.com/ajinabraham/libsast).
- [Express security best practices](https://expressjs.com/en/advanced/best-practice-security.html).
- [Helmet](https://helmetjs.github.io/) and [express-rate-limit](https://github.com/express-rate-limit/express-rate-limit).
- [Node.js `child_process.execFile`](https://nodejs.org/api/child_process.html#child_processexecfilefile-args-options-callback).
