# 18 · RetireJS: The jQuery npm audit Never Sees

> A small shop runs on Express, which npm manages, and on jQuery and Bootstrap files that someone copied into the static folder years ago. npm audit reports eight problems and misses both libraries completely. RetireJS finds them by their contents, even renamed and stripped of their banner.

| | |
|---|---|
| Tools | RetireJS 5.2.5, npm audit |
| Run | `./18-retirejs-vendored-js/run.sh` |
| Builds on | Practical DevSecOps CDP 4.2 and 4.23 (RetireJS and npm audit) |
| Result | 12 checks |

## Did you know?

- npm audit arrived with npm 6 in April 2018, shortly after npm acquired ^Lift Security and its Node Security Platform. It reads `package-lock.json`, so it only knows about packages that npm installed.
- RetireJS was started in 2013 by Erlend Oftedal. Its README says it was written for JavaScript libraries that were "downloaded and put in source control", which is exactly the case npm cannot see.
- RetireJS recognises a library by its file name or URL, by a hash of the file, and by patterns in the file's contents. The content patterns are why renaming a file does not hide it.
- Bootstrap 3 reached end of life on 24 July 2019. Its last release, 3.4.1, still has open XSS advisories, and there will never be a 3.x release that fixes them.

## The idea

| Step | What happens |
|---|---|
| 0 | The shop: `package.json` lists Express and lodash; `static/js` holds jQuery 1.8.1 and Bootstrap 3.3.7 |
| 1 | npm audit: 8 vulnerable packages (5 high, 3 low), none of them jQuery or Bootstrap |
| 2 | RetireJS on `static/js`: jQuery 1.8.1 and Bootstrap 3.3.7, 7 advisories each, exit code 13 |
| 3 | A renamed copy and a copy without its banner comment are still found, by file content |
| 4 | Upgrades: npm audit is clean, jQuery 3.7.1 is clean, and Bootstrap 3.4.1 still has 3 findings |
| 5 | Two honest ways out: a recorded, justified exception, or the migration to Bootstrap 5 |

## Files

- `app/package.json`: Express 4.17.1 and lodash 4.17.15, the server's dependencies.
- `app/server.js`: the shop's server, which serves `static/`.
- `app/static/index.html`: the page that loads the two copied libraries.
- `app/vendor.txt`: where each library file comes from and its SHA-256. The files are downloaded at run time and checked, so no third-party code is committed.
- `run.sh`: the six steps. Node tools run in the lab's job image (`kbx-ci:1`), so nothing is installed on the box.

## Walkthrough

### Step 0: The shop

The script copies the app into `out/site`, downloads the four library files listed in `vendor.txt` and checks each one against its recorded SHA-256. The first check passes only if every download matches. This is the same idea as a lock file: you know exactly which bytes you are scanning.

### Step 1: npm audit

`npm install --package-lock-only` writes a lock file without installing anything, and `npm audit --json` checks it. The table shows eight vulnerable packages. Express and lodash are direct dependencies; the rest (body-parser, cookie, path-to-regexp, qs, send, serve-static) come in through Express. The last check confirms that neither jQuery nor Bootstrap appears anywhere in the report: they are not in the lock file, so npm has no way to know they exist.

### Step 2: RetireJS on the static folder

`retire --path static` scans the JavaScript files themselves. It reports jQuery 1.8.1 and Bootstrap 3.3.7 with seven advisories each, and exits with code 13. That exit code is what makes it a pipeline gate: any value other than 0 fails the job.

### Step 3: Renamed and stripped

Two copies of the old jQuery go into a `hidden` folder: one renamed `vendor-bundle.js`, and one renamed `app.js` with its first line (the `/*! jQuery v1.8.1 ... */` banner) removed. RetireJS reports both as jQuery 1.8.1 and says it detected them by `filecontent`. A file name tells you nothing about what a file contains.

### Step 4: Fix both sides

On the npm side, `npm install express@4 lodash@4 --package-lock-only` moves both to their latest 4.x versions, and npm audit returns zero findings. On the static side, the script swaps in jQuery 3.7.1 and Bootstrap 3.4.1, the last Bootstrap 3 release. jQuery is clean. Bootstrap 3.4.1 still reports three findings: two XSS advisories (CVE-2024-6485 and CVE-2025-1647) and a notice that Bootstrap before 4.0.0 is no longer maintained.

### Step 5: Migrate, or record the risk

There is no Bootstrap 3 release that fixes these, so "upgrade the patch version" is not an option. The step shows the two honest choices:

1. **Accept the risk, in writing.** `.retireignore.json` names the component and version and carries a justification with a ticket and a date. RetireJS then exits 0. Because the exception is in the repository, it is reviewed like code and can be found and removed later.
2. **Migrate.** With Bootstrap 5.3.9 in place and the exception file deleted, RetireJS exits 0 without any exception.

An exception without a reason, an owner and a date is just a way to hide a finding. In a real project, Bootstrap 5 also needs template changes, which is why the ticket exists.

## Results

- npm audit: 8 vulnerable packages before, 0 after updating Express and lodash.
- RetireJS: jQuery 1.8.1 and Bootstrap 3.3.7 found (7 advisories each), including a renamed copy and a copy without its banner.
- jQuery 3.7.1 is clean; Bootstrap 3.4.1 is not, because Bootstrap 3 is end of life.
- Both ways out end with exit code 0: a recorded exception, and the migration to Bootstrap 5.3.9.
- Reports in `out/`: `npm-audit.json`, `npm-audit-fixed.json` and one `retire-*.json` per scan.

## How this makes you safer

- Libraries copied into a repository are found, not only the ones a package manager installed.
- Renaming or minifying a file does not hide it from the scan.
- End-of-life libraries show up as a risk to plan for, instead of a silent gap.
- Exceptions are written down with a reason and a deadline, so they get revisited.

## Try this next

1. Run `retire --path static --outputformat cyclonedx` and open the SBOM it writes.
2. Add `--severity high` and see which findings still fail the build.
3. Point RetireJS at a site you build with a bundler, using `--path dist`, to check what actually ships.

## Sources

- [RetireJS on GitHub](https://github.com/RetireJS/retire.js): history, detection methods and the ignore file format.
- [npm blog: npm@6 with npm audit](https://blog.npmjs.org/post/173719309445/npm-audit-identify-and-fix-insecure).
- [Bootstrap: Long Term Support plan](https://blog.getbootstrap.com/2019/07/24/lts-plan/) (Bootstrap 3 end of life, 24 July 2019).
- [CVE-2024-6485](https://nvd.nist.gov/vuln/detail/CVE-2024-6485) and [CVE-2025-1647](https://nvd.nist.gov/vuln/detail/CVE-2025-1647).
