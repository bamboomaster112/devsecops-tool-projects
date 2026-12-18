# 74 · Dependency Confusion with a Private Registry

> A company publishes `acme-billing-utils` 1.2.0 to its own npm registry, which also proxies the public one so builds can fetch everything from one place. An attacker learns the name from a leaked `package.json` and publishes 1.99.0 publicly. The next clean build installs the attacker's version, and its install script runs on the build machine. This project plays it out on two Verdaccio registries on an isolated Docker network, then fixes it three ways: a per-name proxy rule, a purge of what was already cached, and a scope pinned to the internal registry.

| | |
|---|---|
| Tool | Verdaccio 6.11.5 (twice: a public stand-in and the internal registry), npm in `node:22.22-alpine3.22` |
| Run | `./74-dependency-confusion/run.sh` |
| Builds on | New in Series 2; malicious install scripts in [project 73](../73-guarddog-malicious-packages) |
| Result | 10 checks |

## Did you know?

- In 2021 Alex Birsan reached internal builds at Apple, Microsoft, PayPal and more than 30 other companies by publishing their internal package names on the public registries, with harmless install scripts that only reported back.
- npm installs the highest version that matches the range. A registry that merges internal and public versions of a name lets the higher public one win.
- A lockfile's `resolved` URL names the registry the client talked to, not the registry the tarball came from. Behind a proxy, a public package looks internal in the lockfile.
- On the real npm, only the owner of a scope can publish under it, so `@acme/...` cannot be squatted once Acme owns `@acme`.

## The idea

| Step | What happens |
|---|---|
| 0 | `kbx74-public` (any account publishes any free name) and `kbx74-internal` (proxies the public one for every name) on a Docker network with no route out; `acme-billing-utils` 1.2.0 published internally |
| 1 | `invoice-service` depends on `^1.2.0` and installs 1.2.0 from the internal registry |
| 2 | Mallory publishes 1.99.0 publicly. A clean CI install without a lockfile gets 1.99.0 through the internal registry, and its `preinstall` script runs |
| 3 | `npm ci` with day 1's lockfile still installs 1.2.0: lockfiles protect builds that already have them, nothing more |
| 4 | Fix 1: `@acme/*` and `acme-*` are never proxied; the cached 1.99.0 is unpublished; a clean install gets 1.2.0 |
| 5 | Fix 2: `@acme/billing-utils` with `@acme:registry=` pinned on a laptop whose default is the public registry: 1.2.0, while the unscoped name on the same laptop still gets the attacker's 1.99.0 |

## Files

- `verdaccio/public.yaml`: the public stand-in: open registration, anyone may publish.
- `verdaccio/internal-before.yaml`: the internal registry as many companies run it: `'**'` proxies the public registry.
- `verdaccio/internal-after.yaml`: `'@acme/*'` and `'acme-*'` with no proxy, then `'**'` proxying everything else.
- `packages/internal`, `packages/scoped`: the real `acme-billing-utils` and `@acme/billing-utils` 1.2.0.
- `packages/attacker`, `packages/attacker-scoped`: version 1.99.0 with a `preinstall` script (`collect.js`) that only writes `CONFUSED.txt` next to the project's `package.json`, naming the registry it came from and the host.
- `app/package.json`: `invoice-service`, which depends on `acme-billing-utils@^1.2.0`.
- `run.sh`: starts both registries on an `--internal` Docker network, creates the publishers' accounts, runs every npm command in a Node container on that network, and keeps storage, installs and lockfiles in `out/`.

## Walkthrough

### Step 0: An isolated stage

Both registries run on a Docker network created with `--internal`, so no request can reach the real npm, whatever a package does. Accounts are made for the run with generated passwords, and npm authenticates with an `.npmrc` per publisher.

### Step 1 and 2: Day 1, and the attack

On day 1 the install resolves `http://kbx74-internal:4873/acme-billing-utils/-/acme-billing-utils-1.2.0.tgz`. Then mallory publishes 1.99.0 to `kbx74-public`. Asked for the package, the internal registry now offers `["1.2.0","1.99.0"]`, merged from both sides. A clean CI checkout without a lockfile installs 1.99.0, and `CONFUSED.txt` appears: the attacker's `preinstall` ran as `node` on the build container. The lockfile written for this install names the internal registry, because that is where the tarball was fetched.

### Step 3: The lockfile is not the fix

`npm ci` with day 1's lockfile installs 1.2.0, because the lock pins version and integrity hash. That protects existing builds only: adding a dependency, running `npm update` or regenerating the lockfile resolves again and can pick 1.99.0.

### Step 4: Per-name rules, and a purge

`internal-after.yaml` stops proxying `@acme/*` and `acme-*`. The internal registry still offers 1.99.0: it cached the tarball on day 2. The project unpublishes `acme-billing-utils@1.99.0` there, and a clean install gets 1.2.0 with no `CONFUSED.txt`. Changing the config without the purge would have left the attacker's version in place.

### Step 5: A scope, pinned on the client

`@acme/billing-utils` 1.2.0 is published internally. A developer laptop uses the public registry by default, with one extra line in `.npmrc`:

```ini
@acme:registry=http://kbx74-internal:4873/
```

The stand-in lets mallory publish `@acme/billing-utils` 1.99.0 publicly too, which the real npm would refuse, to show that the client-side pin holds anyway: the laptop installs 1.2.0 from the internal registry. The unscoped `acme-billing-utils` on the same laptop still installs 1.99.0 straight from the attacker, which is why internal packages belong in a scope.

## Results

- The attack reproduced end to end: a public package wins a build through the company's own registry, and its install script runs.
- Three fixes, each shown working: per-name proxy rules, a purge of the cached version, and a pinned scope.
- About 5 minutes on the KodeBox; storage, installs and lockfiles in `out/`.

## How this makes you safer

- Internal names never resolve from the public registry, so a squatted name cannot reach a build.
- Knowing that a lockfile's `resolved` URL can hide where a package came from avoids false comfort.
- A scope with a pinned registry protects laptops and CI jobs that bypass the company registry.

## Try this next

1. Register the `acme` scope (or your company's) on npmjs.com before anyone else does.
2. Add `npm install --ignore-scripts` to the CI job and see what the attack does then.
3. Try the same with pip: `--extra-index-url` merges indexes the way the old Verdaccio config did; `--index-url` with one internal index that proxies does not, if it has per-name rules.
4. Scan the internal registry's storage with GuardDog ([project 73](../73-guarddog-malicious-packages)) to find packages that came from upstream with install scripts.
