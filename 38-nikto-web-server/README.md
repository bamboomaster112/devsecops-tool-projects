# 38 · Nikto: The Web Server's Loose Ends

> A shop's deploy copied its whole working folder into nginx's web root. The server now shows its version, lists a folder, and serves a `.env` file, a database dump and the `.git` folder. Nikto finds all of them in about 8,000 requests. The fix deploys only the built site and hardens the nginx config, and the same scan comes back with nothing to report.

| | |
|---|---|
| Tool | Nikto 2.6.1 |
| Run | `./38-nikto-web-server/run.sh` |
| Builds on | Practical DevSecOps CDP 6.1 |
| Result | 10 checks |

## Did you know?

- Nikto has scanned web servers since 2001. Version 2.6.1 has 7,240 tests in its database and 32 plugins.
- Nikto makes no attempt to be quiet: one scan here sends about 8,000 requests, and every one of them is in the server's access log.
- A readable `/.git/` folder is enough to rebuild a site's source code with tools such as git-dumper.
- Nikto test 007342 fires when `X-Frame-Options` is missing, although its message says the header is deprecated. Sending it next to CSP `frame-ancestors` covers old and new browsers.

## The idea

| Step | What happens |
|---|---|
| 0 | nginx serves a web root with `.env`, `db.sql` and `.git`, and lists `/files/` |
| 1 | Nikto reports 13 items, from missing headers to the `.env` file; the access log grows by about 8,000 lines |
| 2 | Fetching `/.env` and `/.git/config` shows what an attacker gets |
| 3 | Deploy only the built site, harden nginx, scan again: 0 items |

## Files

- `run.sh`: builds the two web roots in `out/`, starts nginx on the lab network `kbx-lab38`, and runs Nikto from a container.
- `nginx-before.conf` and `nginx-after.conf`: the server block as found and as fixed.
- `nikto.Dockerfile`: Nikto from its 2.6.1 Git tag, checked against the tag's commit, on Alpine's Perl.

## Walkthrough

### Step 0: The web server, as deployed

The web root has the shop's `index.html` and a `files/` folder, plus three things the deploy should never have copied: `.env` with an app key and a database password (generated at run time), `db.sql`, and `.git/` with `HEAD` and `config`. The nginx config turns on `autoindex` for `/files/` and leaves `server_tokens` at its default, which shows the version.

### Step 1: Nikto, as found

`nikto -h http://kbx38-web/ -Format json` reports 13 items:

- Five missing security headers, and the `X-Content-Type-Options` and `X-Frame-Options` checks.
- `nginx/1.28.3 appears to be outdated`. Nikto compares with the newest version in its own database. 1.28 is nginx's stable branch, so the useful message is that the exact version is visible to anyone.
- Directory indexing on `/files/`.
- `/db.sql`, `/.git/HEAD` and `/.env`.

The scan takes about 8,000 requests and 7 seconds, and nginx's access log grows by the same number of lines.

### Step 2: What an attacker gets

`GET /.env` returns the app key and the database password; the script cuts each value after a few characters. `GET /.git/config` returns the remote URL. With `/.git/` readable, the whole repository can be downloaded object by object.

### Step 3: The fix

The deploy now copies only the built site. The nginx config:

- `server_tokens off` and `autoindex off`.
- Content-Security-Policy with `frame-ancestors 'none'`, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy and Strict-Transport-Security. Production serves the site behind TLS; browsers ignore HSTS on plain HTTP.
- A 404 for any dotfile and for dump or backup extensions, in case one is deployed by mistake later.

Nikto reports 0 items, and `/.env` returns nothing.

## Results

- 13 items before the fix, 0 after.
- The access log shows what a Nikto scan looks like from the server's side.
- JSON and text reports for both scans in `out/`.

## How this makes you safer

- Files that should never be public are found before someone else finds them.
- The fix is in the deploy, not only in the server config, so the next forgotten file does not reach the web root.
- The headers and banner settings become a config you can review and test in CI.

## Try this next

1. Run Nikto with `-Tuning 2` (misconfiguration only) and compare the request count and run time.
2. Add `-useragent` and look at how the access log entries change.
3. Run Nikto with `-maxtime 60s` against a slower server and see what it skips.
4. Add the Nikto scan to a CI job that fails when the JSON report has any item.
