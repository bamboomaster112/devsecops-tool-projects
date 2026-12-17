# 02 · Grype: fix what attackers actually use

> A legacy image has hundreds of findings. Sort them by severity and you get a long list of
> "Critical" items nobody exploits. Sort them by exploitation evidence and Log4Shell, the
> Equifax bug and Spring4Shell jump to the top.

**Tool:** Grype 0.120.1 · **Time:** 20 minutes · **Run:** `./02-grype-risk-triage/run.sh`

## Did you know?

- Only a small fraction of published vulnerabilities is ever exploited. NIST cites a study
  that puts it at about **5 percent**; a 2024 Cyentia and FIRST study puts it near 6 percent.
- **CISA's Known Exploited Vulnerabilities (KEV) catalog** started on 3 November 2021 with
  about 290 entries and requires US federal agencies to patch them by a deadline.
- **EPSS** (from FIRST) estimates the probability that a CVE is exploited in the next 30
  days. Grype shows the EPSS score and percentile, flags KEV entries, combines both with
  severity into a **risk** score, and sorts its table by that risk by default.
- **Equifax, 2017:** the Apache Struts fix (CVE-2017-5638) shipped on 7 March. Attackers came
  in through the unpatched portal and stayed from mid-May to July. 143 million people were
  affected.

## The idea

`run.sh` builds two images:

| Image | Base | Java libraries (decoy jars: metadata only, no code) |
|---|---|---|
| `kbx/billing:1.0` | python:3.8-slim | Log4j 2.14.1, Spring 5.3.17, Struts 2.5.10, Commons Text 1.9, Jackson 2.9.8 |
| `kbx/billing:1.1` | python:3.13-slim | the 2024 releases of the same libraries |

`triage.py` then prints two "top 10" lists side by side: sorted by **severity** (what many
teams do) and sorted by Grype's **risk** (severity + EPSS + KEV), and counts how many
known-exploited bugs each list contains. The gate in `triage.py gate` blocks only what is
**on KEV and fixable**, and prints the exact upgrades that unblock it.

## What you will see (measured on the KodeBox, 17 December 2026)

| | kbx/billing:1.0 | kbx/billing:1.1 |
|---|---|---|
| Findings | 834 (52 Critical, 294 High) | 314 |
| On CISA KEV | 6 | 0 |
| EPSS of 10% or more | 35 | 0 |
| Gate (KEV and fixable) | **blocked**: 6 upgrades listed | passes |

- **Top 10 by severity:** 1 of the 10 is known to be exploited. Seven of them are Jackson
  deserialization CVEs with EPSS scores between 4 and 11 percent.
- **Top 10 by Grype's risk score:** 6 of the 10 are known to be exploited: Log4Shell
  (CVE-2021-44228 and CVE-2021-45046), the Equifax Struts bug (CVE-2017-5638), Spring4Shell
  (CVE-2022-22965) and two more Struts bugs. Three carry CISA's "known ransomware use" flag.
- The `wont-fix` ignore rule hides 125 findings that the distribution has decided not to patch.

Numbers move as the vulnerability database changes; the shape of the result does not.

## How this makes you safer

- Your first hours go to the bugs attackers are using **right now**.
- The gate is strict where it matters and quiet everywhere else, so people keep trusting it.
- Findings with no fix yet are tracked, not used to block every release (`grype-ignore.yaml`
  shows an ignore rule for `wont-fix`, with the reason as a comment).

## Run it

```bash
./02-grype-risk-triage/run.sh
python3 02-grype-risk-triage/triage.py report 02-grype-risk-triage/out/billing-1.0.json
```

## Try this next

1. `grype kbx/billing:1.0 --sort-by severity` and `--sort-by epss`: compare the first screens.
2. Add `--fail-on critical` and see how many builds a severity-only gate would block.
3. Scan an SBOM instead of an image: `syft kbx/billing:1.0 -o syft-json=b.json && grype sbom:b.json`.

## Sources

- NIST CSWP 41, [Likely Exploited Vulnerabilities](https://nvlpubs.nist.gov/nistpubs/CSWP/NIST.CSWP.41.pdf) (5 percent figure)
- Cyentia and FIRST, as summarised by [Tenable](https://tenable.com/blog/epss-shows-strong-performance-in-predicting-exploits-says-study-from-cyentia-and-first) (about 6 percent)
- CISA [BOD 22-01 fact sheet](https://www.cisa.gov/sites/default/files/publications/Reducing_the_Significant_Risk_of_Known_Exploited_Vulnerabilities_211103.pdf)
- Anchore, [Understanding Grype results](https://oss.anchore.com/docs/guides/vulnerability/interpreting-results/) (EPSS, KEV, risk)
- Apache, [Equifax and Struts media alert](https://blogsarchive.apache.org/foundation/entry/media-alert-the-apache-software)
