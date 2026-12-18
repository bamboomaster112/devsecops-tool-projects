# 17 · pip-audit: One Requirements File, Two Databases

> A requirements file frozen in 2021, audited against PyPI's advisories and against OSV. Then the part most tutorials skip: the "fixed" file pip-audit writes no longer installs, and the resolver has to produce a fix that does.

| | |
|---|---|
| Tool | pip-audit 2.10.1 |
| Run | `./17-pip-audit-two-databases/run.sh` |
| Builds on | Practical DevSecOps CDP 4.1, 4.5, 4.9 and 4.10 (Safety and pip-audit) |
| Result | 7 checks |

## Did you know?

- pip-audit was built by Trail of Bits with support from Google and lives in the [Python Packaging Authority's GitHub](https://github.com/pypa/pip-audit). By default it reads vulnerability data from PyPI; `-s osv` switches to [OSV.dev](https://osv.dev).
- Safety, the scanner the course starts with, [asks you to log in](https://pypi.org/project/safety/3.0.1) since Safety CLI 3, and its free plan is for a single user. This lab uses pip-audit alone, with no account.
- The same advisory often has two IDs: a `PYSEC` ID from the Python advisory database and a `GHSA` ID from GitHub. Counting raw entries roughly doubles the number of real problems.

## The idea

| Step | What happens |
|---|---|
| 1 | PyPI's data: 93 entries in 9 of 13 packages |
| 2 | OSV's data: matched by ID or alias, the two agree on 52 advisories; OSV has one more |
| 3 | `pip-audit --fix` raises every vulnerable pin, and the audit comes back clean |
| 4 | But Flask 3 needs newer click, itsdangerous and MarkupSafe than the file pins: it cannot install |
| 5 | Minimum safe versions go in, pip's resolver picks a consistent set, and the audit is still clean |

## Files

- `app/requirements.txt`: the frozen pins of an order service.
- `app/app.py`: the service itself (not run; it shows why these packages are there).
- `check_pins.py`: reads each pinned release's own requirements from PyPI and reports the ones the other pins break, which is what pip's resolver checks.
- `run.sh`: the five steps.

## Walkthrough

### Step 0: The requirements file

Thirteen pins from early 2021: requests, Flask and its friends, PyYAML and cryptography.

### Step 1: Audit against PyPI's vulnerability data

`pip-audit --no-deps --disable-pip -r requirements.txt` checks each pin without installing anything. It reports 93 entries across 9 packages and exits 1, which is what makes it a CI gate. The last column is the version each package must reach to clear all of its advisories.

### Step 2: The same file against OSV

The run with `-s osv` reports 97 entries. Grouping IDs that are aliases of each other shows that PyPI's 93 entries are 52 distinct advisories, OSV's 97 are 53, and the only difference is one certifi advisory. Both databases draw on the same open data, so pick one and know which.

### Step 3: pip-audit --fix

`--fix` rewrites each vulnerable pin to its fix version, and a second audit finds nothing. Several of these are major upgrades: Flask 1 to 3, urllib3 1 to 2, cryptography 3 to 50.

### Step 4: Does the fixed file still install?

`check_pins.py` reads each new pin's requirements from PyPI. Flask 3.1.3 needs newer click, itsdangerous and MarkupSafe than the file pins, and it needs blinker, which the file does not list. With `--no-deps`, pip-audit judges each pin on its own, so it cannot see this.

### Step 5: Let the resolver do it

The script writes `requirements.in` with a minimum (`>=`) for each vulnerable package and the other names unpinned, and asks pip to resolve it with `--dry-run --report`. The result is a consistent lock with blinker, charset-normalizer, cffi and pycparser added, and pip-audit finds nothing in it.

## How this makes you safer

- Known-vulnerable dependencies fail the build, with the version that fixes each one.
- Knowing where the data comes from avoids double-counting and explains differences between tools.
- A fix is only done when it resolves, installs and passes the tests, not when the scanner goes quiet.

## Try this next

1. Generate the lock with `pip-compile --generate-hashes` and audit it without `--no-deps`.
2. Add `--ignore-vuln <ID>` for an advisory that does not apply, with the reason in a comment.
3. Run `pip-audit -f cyclonedx-json` and open the SBOM it writes.

## Sources

- [pip-audit on GitHub](https://github.com/pypa/pip-audit) and [OSV.dev](https://osv.dev).
- [Safety CLI 3 on PyPI](https://pypi.org/project/safety/3.0.1): log in or register before the first scan.
- [pip's dependency resolution](https://pip.pypa.io/en/stable/topics/dependency-resolution/).
