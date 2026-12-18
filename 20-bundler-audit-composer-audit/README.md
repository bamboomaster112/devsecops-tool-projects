# 20 · bundler-audit and Composer audit: Ruby and PHP Lockfiles

> Two small apps, one in Ruby and one in PHP, with lockfiles that were never updated. bundler-audit and Composer audit read the lockfiles, report 66 and 41 advisories, and show where those advisories come from. Then Composer, since version 2.9, refuses outright to resolve a vulnerable version, and both apps are fixed until both audits come back clean.

| | |
|---|---|
| Tools | bundler-audit 0.9.3, Composer 2.11.4 (`composer audit`) |
| Run | `./20-bundler-audit-composer-audit/run.sh` |
| Builds on | Practical DevSecOps CDP 4.26 and 4.30 |
| Result | 11 checks |

## Did you know?

- bundler-audit is part of the rubysec project. It checks `Gemfile.lock` against the Ruby Advisory Database, a Git repository with one YAML file per advisory, so you can read, diff and review every advisory like code.
- It also flags gem sources that use `http://` or `git://`, because gems fetched without TLS can be replaced on the way.
- `composer audit` arrived in Composer 2.4 (August 2022). Packagist merges advisories from the GitHub Advisory Database, from the packages' own GitHub repositories, and from the community FriendsOfPHP database, and gives each one a Packagist ID that starts with `PKSA-`.
- Composer 2.9 (November 2025) went further: `composer update` and `composer require` now refuse versions with known advisories. Installing from an existing `composer.lock` is deliberately not blocked, so auditing the lock in CI still matters.

## The idea

| Step | What happens |
|---|---|
| 0 | A Sinatra API pinned to 2020-2022 gems, fetched from `http://rubygems.org`; a PHP mailer with Guzzle 7.4.0, Twig 3.4.2 and SwiftMailer |
| 1 | bundler-audit: 66 advisories in 5 gems, plus the insecure gem source |
| 2 | One advisory file from the Ruby Advisory Database, and how `patched_versions` works |
| 3 | Composer audit: 41 advisories in Guzzle and Twig, and SwiftMailer reported as abandoned |
| 4 | The sources behind the PHP advisories, counted |
| 5 | Composer refuses `guzzlehttp/guzzle:7.4.0`; installing from the old lock still works |
| 6 | Both apps updated; both audits exit 0 |

## Files

- `app/ruby/Gemfile`, `Gemfile.lock` and `app.rb`: the invoice API.
- `app/php/composer.json`, `composer.lock` and `send-invoice.php`: the invoice mailer.
- `bundler-audit.Dockerfile`: a small Ruby image with bundler-audit; the advisory database is cloned to `~/.kbx/cache/ruby-advisory-db` and mounted read-only.
- `run.sh`: the seven steps. Composer runs from the official `composer:2.11.4` image.

## Walkthrough

### Step 0: Two apps, two lockfiles

The Ruby lockfile pins Sinatra 2.1.0, Rack 2.2.3, Puma 5.6.2 and REXML 3.2.4, and its gem source is `http://rubygems.org/`. The PHP lockfile holds Guzzle 7.4.0, Twig 3.4.2 and SwiftMailer 6.3.0, 19 packages with their dependencies. Nothing is installed: both tools only need the lockfile.

### Step 1: bundler-audit

The script clones the Ruby Advisory Database (or pulls the latest changes) and runs `bundle-audit check --database /db --format json`. The table shows each vulnerable gem with its number of advisories, the worst criticality and the date of its newest advisory. Rack 2.2.3 alone has 39. The insecure source is reported separately, and the exit code is 1, so a pipeline stops here.

### Step 2: Where Ruby advisories come from

`gems/rack/CVE-2022-30123.yml` has the gem name, CVE and GHSA IDs, a title, a date, a CVSS score and `patched_versions`. Each entry in `patched_versions` covers one release line, so Rack 2.2.3 is fixed by 2.2.3.1, a patch release. bundler-audit simply compares the locked version with these lines.

### Step 3: Composer audit

`composer audit --locked --format=json` checks the lock file against Packagist's advisory API. Guzzle has 20 advisories and Twig 21, the worst of them critical. SwiftMailer is listed as abandoned, with symfony/mailer as its replacement: no new advisories will ever be fixed in it. The exit code is 1.

### Step 4: Where PHP advisories come from

Each advisory lists its sources. The step counts them: the GitHub Advisory Database, advisories published in the package's own GitHub repository, and FriendsOfPHP/security-advisories. Most advisories have more than one source, and a few have no CVE at all, which is why Packagist gives every advisory its own `PKSA-` ID.

### Step 5: Composer says no

In a scratch project, `composer require guzzlehttp/guzzle:7.4.0` fails: Composer reports that the version "was not loaded, because it is affected by security advisories" and lists their IDs. The same step shows that `composer install` from the old lock still succeeds. The block protects updates; the audit protects what is already locked.

### Step 6: Fix both

For Ruby, the Gemfile moves to an `https://` source and to Sinatra 4.2, Puma 8 and REXML 3.4, and `bundle lock` resolves Rack 3.2. For PHP, the constraints become `^7.4` for Guzzle and `^3.4` for Twig, and SwiftMailer is replaced by symfony/mailer. Because Composer now skips vulnerable versions, `composer update` picks safe ones inside the same major version. Both audits report nothing and exit 0.

## Results

- bundler-audit: 66 advisories and an insecure gem source before, none after.
- Composer audit: 41 advisories and one abandoned package before, none after.
- Composer 2.11 refuses a vulnerable version during `require`, but still installs an existing lock, so the audit stays in CI.
- Reports in `out/`: `bundler-audit.json`, `composer-audit.json`, and the logs of the lock and update runs.

## How this makes you safer

- Ruby and PHP dependencies are checked from their lockfiles, with no install step.
- Gems fetched over plain HTTP are caught.
- Abandoned packages show up before they become a problem nobody can fix.
- Knowing the advisory sources explains why tools differ and where to look when they do.

## Try this next

1. Add `--ignore CVE-2022-30123` to `bundle-audit check` and see how an accepted advisory is recorded.
2. Run `composer audit --locked --abandoned=fail` and compare the exit code.
3. Set `"policy": {"advisories": {"ignore-id": {"PKSA-...": "reason"}}}` in a scratch `composer.json` and retry the blocked `require`.

## Sources

- [bundler-audit](https://github.com/rubysec/bundler-audit) and the [Ruby Advisory Database](https://github.com/rubysec/ruby-advisory-db).
- [Composer 2.4 changelog](https://getcomposer.org/changelog/2.4.0-RC1) (the `audit` command).
- [Composer 2.9 release](https://blog.packagist.com/composer-2-9/) and [2.9.0-RC1 changelog](https://getcomposer.org/changelog/2.9.0-RC1) (blocking insecure versions).
- [Composer 2.10 release](https://blog.packagist.com/composer-2-10-release/) (the `policy` settings).
- [FriendsOfPHP/security-advisories](https://github.com/FriendsOfPHP/security-advisories).
