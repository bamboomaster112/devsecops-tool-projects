# 22 · cdxgen and Syft: The Source SBOM and the Image SBOM

> A small Node.js badge service gets two SBOMs: one from its repository with cdxgen, one from its container image with Syft. They agree on the app's own dependencies and disagree on almost everything else. Scanning both with Grype shows that most of the risk lives in the parts only the image SBOM can see: the base image, the Node runtime and a helper binary copied in years ago.

| | |
|---|---|
| Tools | cdxgen 12.9.3, Syft and Grype (from Series 1) |
| Run | `./22-cdxgen-source-vs-image/run.sh` |
| Builds on | Practical DevSecOps CDP 4.37 and 4.45 |
| Result | 13 checks |

## Did you know?

- cdxgen is the CycloneDX project's own SBOM generator. It reads source trees in many ecosystems and records a dependency graph, so you can see who pulled each package in.
- It marks npm dev dependencies with the property `cdx:npm:package:development=true`, which is how this lab tells test tools from shipped code.
- Syft inspects files, not manifests. It finds Alpine packages from the package database, Go modules and the Go version inside compiled binaries, and the Node.js version inside the `node` executable.
- The official Node images carry npm, corepack and yarn, with their own dependencies, in every runtime image unless you remove them.

## The idea

| Step | What happens |
|---|---|
| 0 | The app: Express, qrcode and helmet, with eslint and mocha for development; built on `node:18.20.4-alpine3.20` with `gosu` copied in |
| 1 | cdxgen reads the source: 231 components, 132 of them dev dependencies |
| 2 | Syft reads the image: Alpine packages, the Node 18 binary, gosu's Go modules, and 300+ npm packages |
| 3 | Compared by package URL: what both see, what only the source sees, what only the image sees |
| 4 | Grype on both SBOMs: 33 findings from the source, about 350 from the image, and where they live |
| 5 | The source SBOM's dependency graph shows how qs got into the app |
| 6 | A fixed Dockerfile: about 350 findings down to about 20 |

## Files

- `app/package.json`, `package-lock.json` and `src/server.js`: the badge service.
- `app/Dockerfile`: the original build, on Node 18 with `gosu` copied in.
- `app/Dockerfile.fixed`: current Node 24 on Alpine 3.25, no gosu, and npm, corepack and yarn removed from the runtime image.
- `run.sh`: the seven steps. `gosu` 1.14 is downloaded at run time and checked against its SHA-256; cdxgen runs with `npx` in the lab's Node image, with its npm cache kept in `~/.kbx/cache/npm`.

## Walkthrough

### Step 0: The badge service

CI installs the production dependencies with `npm ci --omit=dev` and the Dockerfile copies them in, a common pattern. The image is built on `node:18.20.4-alpine3.20` and includes `gosu`, a small privilege-dropping tool that someone added once and nobody removed. The image does not need it: `USER node` already drops root.

### Step 1: Source SBOM with cdxgen

`cdxgen -t js -o bom-source.json .` reads `package-lock.json` and writes a CycloneDX 1.7 SBOM with 231 components and a dependency graph. 132 components carry the dev-dependency property: eslint, mocha and everything they pull in.

### Step 2: Image SBOM with Syft

`syft docker:kbx-badges:1.3.0 -o cyclonedx-json` lists 16 Alpine packages, 4 Go modules, the Node.js binary and over 300 npm packages. Two of the findings come from inspecting binaries: Node 18.20.4 from the `node` executable and Go 1.16.7 from `gosu`. About two thirds of the npm packages belong to npm, corepack and yarn, which ship inside the Node image, not to the app.

### Step 3: Compare the inventories

Both SBOMs use package URLs, so they can be compared directly. 111 packages are in both, mostly the app's production dependencies. 120 are only in the source SBOM, and the step checks that every one of them is a dev dependency. 197 are only in the image: Alpine packages, the Node runtime, gosu and the bundled package managers.

### Step 4: Scan both with Grype

`grype sbom:<file>` scans an SBOM without the image or the source. The table splits the findings by where the code lives. The source SBOM finds 15 in the production dependencies and 18 in dev tools that never ship. The image SBOM finds the same 15, plus about 330 more: gosu's old Go runtime, Alpine 3.20's packages, Node 18 (end of life since April 2025) and the package managers bundled with it.

### Step 5: Why is qs here?

The source SBOM's dependency graph records which package depends on which. A short walk through it prints `kbx-badges -> express 4.18.2 -> qs 6.11.0`, so a finding in qs points straight at the Express upgrade that fixes it. The image SBOM has no such graph for the app.

### Step 6: Fix the image

`Dockerfile.fixed` moves to `node:24.24.0-alpine3.25`, drops gosu, and deletes npm, corepack and yarn from the runtime image. The rebuilt image has about 20 findings instead of about 350: the Express tree, which is an npm fix like labs 18 and 21, and a few Alpine findings that the next base image rebuild will pick up. The step also checks that the app's modules still load.

## Results

- Source SBOM: 231 components, 132 dev-only; image SBOM: about 340 packages, including OS packages and binaries.
- Grype: 33 findings from the source SBOM, about 350 from the image SBOM.
- About 330 findings were invisible from the repository: base image, runtime, a copied-in binary and bundled tools.
- After the image fix: about 20 findings, all with a known next step.
- SBOMs in `out/app/bom-source.json`, `out/bom-image.json` and `out/bom-image-fixed.json`; Grype results next to them.

## How this makes you safer

- You know what actually ships, not just what the manifest asked for.
- Dev tools are separated from production code, so their findings do not drown out the real ones.
- Binaries copied into images and outdated runtimes show up, even with no package manager record.
- The dependency graph turns a finding in a transitive package into a concrete upgrade.

## Try this next

1. Run `cdxgen -t docker kbx-badges:1.3.0` and compare cdxgen's own image SBOM with Syft's.
2. Add `--required-only` to the cdxgen run and see what disappears.
3. Upgrade Express in `package.json`, rebuild with `Dockerfile.fixed`, and get the image to only the Alpine findings.

## Sources

- [cdxgen](https://github.com/CycloneDX/cdxgen) and the [CycloneDX specification](https://cyclonedx.org/specification/overview/).
- [Syft](https://github.com/anchore/syft) and [Grype](https://github.com/anchore/grype).
- [Node.js release schedule](https://nodejs.org/en/about/previous-releases) (Node 18 end of life).
- [gosu](https://github.com/tianon/gosu).
