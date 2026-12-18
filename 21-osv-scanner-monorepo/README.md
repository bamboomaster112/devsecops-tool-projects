# 21 · OSV-Scanner: Five Ecosystems, One Scan, Guided Fixes

> A small platform repository with five services in five languages: Python, Java, Ruby, Node.js and Go. One OSV-Scanner run reads all five manifests, merges duplicate advisories, tells you which Go advisories the worker can actually reach, and then proposes the smallest set of upgrades for npm and Maven.

| | |
|---|---|
| Tool | OSV-Scanner 2.8.0 |
| Run | `./21-osv-scanner-monorepo/run.sh` |
| Builds on | Practical DevSecOps CDP 4.35 and 4.38 |
| Result | 12 checks |

## Did you know?

- OSV is an open vulnerability format that Google introduced in 2021. GitHub's advisory database, PyPI, the Go vulnerability database and RustSec publish in it, and [osv.dev](https://osv.dev) collects them in one place.
- An OSV record lists affected versions as ranges of events, such as `introduced=0, fixed=2.2.5`. Some records also give the Git commits that fixed the bug.
- OSV-Scanner was released in December 2022. Version 2, in March 2025, moved it onto the OSV-SCALIBR library and added guided remediation for Maven, next to the npm support that came the year before.
- For Go, OSV-Scanner can run call analysis: it builds the call graph of your program and marks which advisories are in functions your code actually reaches.

## The idea

| Step | What happens |
|---|---|
| 0 | Five services: `requirements.txt`, `pom.xml`, `Gemfile.lock`, `package-lock.json` and `go.mod` |
| 1 | One scan: about 220 distinct advisories across the five; transitive Python and Maven dependencies are resolved |
| 2 | One Flask bug appears as a GitHub record and a PyPI record; OSV-Scanner merges them |
| 3 | Go call analysis: 12 of 38 advisories are in code the worker reaches |
| 4 | `osv-scanner fix --strategy=relax` for npm: 5 dependency changes fix 67 of 68 advisories |
| 5 | `osv-scanner fix --strategy=override` for Maven: 5 overrides fix all 25 |
| 6 | Rescan: Maven is clean; npm has a few dev-only findings left |

## Files

- `app/api/requirements.txt`: Python orders API (Flask, requests, PyYAML).
- `app/billing/pom.xml`: Java billing service (Log4j, Commons Text, Jackson).
- `app/legacy/Gemfile` and `Gemfile.lock`: Ruby legacy API (Sinatra, Rack, Puma).
- `app/web/package.json` and `package-lock.json`: Node.js storefront (Express, axios, jsonwebtoken, lodash, mocha).
- `app/worker/main.go`, `go.mod` and `go.sum`: Go worker (gin, golang.org/x/net, dgrijalva/jwt-go).
- `run.sh`: the seven steps. OSV-Scanner is installed by `setup/install-series2.sh` and runs inside the Go 1.27 image (for call analysis) or the lab's Node image (for the npm fix). The repository is copied to `out/app`, so the fixes never touch the originals.

## Walkthrough

### Step 0: Five services, five ecosystems

Each service keeps its dependencies in the file its own tools use. Two of them, `requirements.txt` and `pom.xml`, name only direct dependencies; the other three are full lockfiles.

### Step 1: One scan

`osv-scanner scan source -r . --call-analysis=go` walks the repository and reads every manifest it recognises. The table shows, for each file, how many packages it lists, how many packages are vulnerable (transitive ones included), how many distinct advisories affect them and the worst CVSS score. For `requirements.txt` and `pom.xml` it resolved the missing transitive dependencies from PyPI and Maven Central, which is how idna, jackson-core and commons-lang3 show up. The exit code is 1.

### Step 2: One problem, many names

Flask 2.0.1 is affected by CVE-2023-30861. GitHub publishes it as GHSA-m2qf-hxjv-5gpq and the Python advisory database as PYSEC-2023-62. The step fetches both records from the OSV API and prints their ranges: GitHub's uses version numbers, PyPI's adds the fixing Git commits. OSV-Scanner lists them as one group with all their aliases, which is why the raw count of about 270 entries drops to about 220 problems.

### Step 3: Which Go advisories does the worker reach?

Call analysis compiles the module's call graph from `main.go`. Of 38 advisories in the worker's modules, 12 are in functions the worker calls, mostly in `golang.org/x/net/html`, because the worker calls `html.Parse`. The `jwt-go` advisory is about audience checks the worker never makes. Reachable advisories go first in the queue; the rest still need fixing, but less urgently.

### Step 4: Guided fix for npm

`osv-scanner fix -M package.json -L package-lock.json --strategy=relax` looks for the smallest changes to `package.json` that remove the most advisories, then re-locks with npm. It proposes 5 changes that fix 67 of 68: axios stays on 0.x, Express stays on 4.x, and only jsonwebtoken and mocha need a new major version.

### Step 5: Guided fix for Maven

`--strategy=override` changes the versions of the three direct dependencies in `pom.xml` and adds a `<dependencyManagement>` section for the two transitive ones, log4j-api and commons-lang3. All 25 advisories are fixed, with the lowest versions that do it: Commons Text 1.10.0, Log4j 2.25.4, Jackson 2.18.11.

### Step 6: Scan again

The billing service is clean. The storefront has a few findings left in `glob` and `minimatch`, and the step checks `package-lock.json` to confirm they are only pulled in by the test runner, so they never ship. Python, Ruby and Go are unchanged: guided remediation does not cover them yet, and labs 17 and 20 show how to fix the first two.

## Results

- About 220 distinct advisories in five ecosystems, from one command.
- Duplicate records for the same bug merged into one finding.
- Go: 12 of 38 advisories reachable from the worker's code.
- npm: 67 of 68 advisories fixed by changing 5 dependencies; Maven: 25 of 25 fixed by 5 overrides.
- Results in `out/before.json` and `out/after.json`, fix reports in `out/fix-npm.txt` and `out/fix-maven.txt`.

## How this makes you safer

- One tool and one data source cover every language in the repository, so nothing is skipped because it uses a different package manager.
- Reachability tells you which findings to fix first.
- Guided fixes propose small, reviewable changes instead of "upgrade everything".
- Transitive dependencies are checked even when the project has no lockfile.

## Try this next

1. Add `--format html --output report.html` to the scan and open the interactive report.
2. Create `osv-scanner.toml` with an `[[IgnoredVulns]]` entry, an `ignoreUntil` date and a `reason`, and scan again.
3. Run `osv-scanner fix --interactive` in `web/` to pick the upgrades yourself.

## Sources

- [OSV-Scanner documentation](https://google.github.io/osv-scanner/) and [OSV.dev](https://osv.dev).
- [Announcing OSV-Scanner V2](https://security.googleblog.com/2025/03/announcing-osv-scanner-v2-vulnerability.html) (Google Security Blog, March 2025).
- [OSV schema](https://ossf.github.io/osv-schema/).
- [GHSA-m2qf-hxjv-5gpq](https://osv.dev/vulnerability/GHSA-m2qf-hxjv-5gpq) and [PYSEC-2023-62](https://osv.dev/vulnerability/PYSEC-2023-62).
