# 24 · License Gate: A Copyleft Dependency in a Closed-Source Product

> Two services, one in Python and one in Node.js, and a written license policy. The Python service quietly depends on PyMuPDF (AGPL-3.0) and html2text (GPL-3.0). The Node.js service is fine until someone upgrades TinyMCE to version 7, which changed its license to GPL-2.0-or-later. pip-licenses and license-checker find both, fail the build, and once the packages are replaced, produce the license notices you are required to ship.

| | |
|---|---|
| Tools | pip-licenses 6.0.2, license-checker 25.0.1 |
| Run | `./24-license-gate/run.sh` |
| Builds on | Practical DevSecOps CDP 4.48 and 4.49 |
| Result | 10 checks |

## Did you know?

- AGPL-3.0 adds a network clause to the GPL: if you run a modified version as a service, the people who use it over the network are entitled to its source code.
- TinyMCE, one of the most used rich text editors, moved from MIT to GPL-2.0-or-later with version 7 in March 2024, and its open source version 6 stopped getting security fixes on 31 October 2024. HugeRTE is an MIT-licensed fork of TinyMCE 6.
- Python packages describe their license in several places (classifiers, a free-text field, and now SPDX `License-Expression`), so the same license appears under many spellings.
- Permissive licenses are not "no obligations": MIT, BSD and Apache-2.0 all require you to keep the copyright notice and license text when you distribute the software.

## The idea

| Step | What happens |
|---|---|
| 0 | `license-policy.env`: the approved licenses for Python and npm, with the reasons in comments |
| 1 | pip-licenses lists 14 Python packages; two are strong copyleft (PyMuPDF, html2text), one weak (certifi, MPL-2.0) |
| 2 | `pip-licenses --allow-only` fails on PyMuPDF |
| 3 | license-checker passes with TinyMCE 6.8.6, then fails after the upgrade to 7.9.3 |
| 4 | Decisions: pypdf, markdownify and HugeRTE replace the three; both gates pass |
| 5 | Notices for distribution: license texts for the Python packages, a CSV for the npm packages |

## Files

- `app/license-policy.env`: the two allowlists and the policy behind them.
- `app/invoices/requirements.txt` and `app.py`: the Python invoice service (Flask, requests, PyMuPDF, html2text).
- `app/cms/package.json`, `package-lock.json`, `server.js` and `public/index.html`: the Node.js content editor (Express, DOMPurify, TinyMCE).
- `run.sh`: the six steps. Python packages are installed into a throwaway virtual environment inside `python:3.12-slim`, and npm runs in the lab's Node image, so nothing is installed on the box.

## Walkthrough

### Step 0: A written policy

`license-policy.env` holds two allowlists. Permissive licenses are approved; MPL-2.0 is approved for libraries used unmodified, because its copyleft only covers changed files; GPL, AGPL and anything unknown need a decision first. The comments name the review ticket, so the next person knows why the list looks the way it does.

### Step 1: The Python inventory

pip-licenses needs the packages installed to read their metadata, so the step installs `requirements.txt` into a fresh virtual environment and lists every package with its license and a category. Two packages are strong copyleft: PyMuPDF ("Dual Licensed - GNU AFFERO GPL 3.0 or Artifex Commercial License") and html2text (GPL-3.0-or-later). certifi is MPL-2.0, which the policy allows. The table also shows three spellings of BSD and two of Apache, which is why the Python allowlist matches on parts of names.

### Step 2: The Python gate

`pip-licenses --partial-match --allow-only="$PY_ALLOW"` exits 1 and names PyMuPDF. It stops at the first offender, which is why the full inventory in step 1 matters: fixing only PyMuPDF would just move the failure to html2text.

### Step 3: The Node.js gate and a routine upgrade

license-checker summarises 72 npm packages: MIT, ISC, BSD-3-Clause and DOMPurify's `(MPL-2.0 OR Apache-2.0)`, which passes because you may choose Apache-2.0. With TinyMCE 6.8.6 the gate passes. Because TinyMCE 6 no longer gets open source security fixes, the step upgrades it to 7.9.3, and the gate fails: TinyMCE 7 is GPL-2.0-or-later. Nothing in the code changed, only a version number.

### Step 4: Decide, record, fix

Each finding gets a recorded decision. PyMuPDF becomes pypdf (BSD-3-Clause), html2text becomes markdownify (MIT), and TinyMCE becomes HugeRTE (MIT). Buying a commercial license is the other valid answer for PyMuPDF and TinyMCE; then the decision goes into the policy as an exception with the contract reference. Both gates now exit 0.

### Step 5: Keep the notices you owe

`pip-licenses --format=plain-vertical --with-license-file` writes each Python package's name, version, license and full license text to `out/THIRD-PARTY-python.txt`. `license-checker --csv` writes the npm packages with their licenses and repositories to `out/THIRD-PARTY-npm.csv`. These are the files that ship with the product, or appear on its "open source licenses" page.

## Results

- Python: 2 strong copyleft packages found and replaced; the gate goes from exit 1 to exit 0.
- Node.js: a version upgrade that changed the license was blocked; HugeRTE replaces TinyMCE and the gate passes.
- Notices for every shipped package, in `out/THIRD-PARTY-python.txt` and `out/THIRD-PARTY-npm.csv`.
- Inventories and gate output in `out/`.

## How this makes you safer

- Copyleft code cannot slip into a closed-source product unnoticed, including through an upgrade.
- The policy is written down, versioned and explained, so the gate enforces a decision instead of one person's memory.
- Decisions are recorded per package, with the alternative chosen.
- The attribution files are generated from what is actually installed, so they stay accurate.

## Try this next

1. Add `chardet==5.2.0` to `requirements.txt`: it is LGPL-2.1, so decide whether the policy should allow LGPL for unmodified libraries.
2. Run `npx license-checker --production --failOn "GPL-2.0-or-later;AGPL-3.0"` and compare a denylist with the allowlist.
3. Generate an SBOM with licenses (`cdxgen` from lab 22) and check the licenses from the SBOM instead of the installed packages.

## Sources

- [pip-licenses](https://pypi.org/project/pip-licenses/) and [license-checker](https://www.npmjs.com/package/license-checker).
- [GNU Affero General Public License v3](https://www.gnu.org/licenses/agpl-3.0.html).
- [TinyMCE 7.0 release notes](https://www.tiny.cloud/docs/tinymce/7/7.0-release-notes/) and [TinyMCE 6 open source end of life](https://github.com/tinymce/tinymce/discussions/9609).
- [HugeRTE](https://github.com/hugerte/hugerte) and [PyMuPDF licensing](https://pymupdf.readthedocs.io/en/latest/about.html#license-and-copyright).
