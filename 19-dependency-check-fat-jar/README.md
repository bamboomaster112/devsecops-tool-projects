# 19 · OWASP Dependency-Check: Log4Shell Inside a Fat JAR

> An order service ships as one JAR file with seven libraries packed inside it, the way Spring Boot builds them. There is no pom.xml to read. Dependency-Check opens the JAR, finds Log4Shell and Text4Shell, and also reports advisories that belong to other Log4j modules. This lab separates the two with a suppression file you could defend in an audit, gates the build, and fixes it.

| | |
|---|---|
| Tool | OWASP Dependency-Check 13.1.0 (container image) |
| Run | `./19-dependency-check-fat-jar/run.sh` |
| Builds on | Practical DevSecOps CDP 4.14 (OWASP Dependency-Check) |
| Result | 11 checks |

## Did you know?

- Dependency-Check was started by Jeremy Long in September 2012 and is an OWASP Flagship project. It was one of the first software composition analysis tools.
- It matches libraries to CVEs through CPE names, the identifiers the NVD uses. A CPE often names a whole project rather than one module, which is where most false positives come from.
- Since version 9 it reads the NVD through its API, and its own README warns that updates are "extremely slow" without an API key. This lab uses the NVD's yearly JSON 2.0 feed files instead: no key, and the first update took about two and a half minutes in testing.
- The report flags CVEs that are on CISA's Known Exploited Vulnerabilities list. Log4Shell was added on 10 December 2021, the day it was published.

## The idea

| Step | What happens |
|---|---|
| 0 | Seven libraries from Maven Central, checked against their SHA-256, packed into `orders-service.jar` |
| 1 | The vulnerability database is filled from the NVD's JSON 2.0 feeds and cached in `~/.kbx/dependency-check` |
| 2 | 21 findings in 6 libraries, including Log4Shell, Text4Shell and SnakeYAML; 2 are on the CISA KEV list |
| 3 | Triage: 3 of the log4j-api findings name three different Log4j modules; 5 findings are suppressed with reasons |
| 4 | `--failOnCVSS 7` blocks 4 libraries and exits with code 15 |
| 5 | Current versions of all seven libraries: 0 findings, and the gate passes |

## Files

- `app/libs.txt`: the two sets of libraries (`v1`, from 2021, and `v2`, current), each with its Maven Central path and SHA-256.
- `app/application.properties`: the service's configuration, packed into the JAR.
- `app/suppression.xml`: four suppressions, each with the reason, a reviewer and a ticket; one expires.
- `run.sh`: the six steps. Downloads are cached in `~/.kbx/cache/maven` and checked on every run.

## Walkthrough

### Step 0: One JAR, seven libraries

The script downloads Log4j Core and API 2.14.1, Commons Text 1.9, Jackson Databind 2.9.10.8 and Jackson Core, SnakeYAML 1.33 and Commons Lang 3.11, checks each one against `libs.txt`, and packs them into `BOOT-INF/lib` inside `orders-service.jar`. That is how a Spring Boot fat JAR looks: the build file stays in the source repository, and only the JAR reaches production.

### Step 1: Fill the database without an API key

`dependency-check --updateonly --nvdDatafeed 'https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-{0}.json.gz'` downloads one compressed file per year from 2002, plus a file of recent changes, and the CISA KEV list. The database is about 250 MB and lives in `~/.kbx/dependency-check`, so later runs only fetch what changed. In a pipeline you would cache this folder, or run one central update job, rather than download it in every build.

### Step 2: Scan the JAR

`--scan orders-service.jar` opens the archive and analyses each library inside it. The table shows each vulnerable library, its number of findings, the highest CVSS score and how many are on the KEV list. Log4j Core 2.14.1 has 9 findings with a top score of 10.0, and two of them, CVE-2021-44228 and CVE-2021-45046, are known to be exploited. Commons Text 1.9 has Text4Shell (CVE-2022-42889) and SnakeYAML 1.33 has CVE-2022-1471, both 9.8. Reports are written as HTML, JSON and SARIF.

### Step 3: Triage before you suppress

log4j-api has three findings, and each advisory names a different module: one is in the Log4j 1 bridge (`log4j-1.2-api`), one in Log4j Core's network appenders, and only one in Log4j API itself. They all match because the NVD's CPE, `cpe:2.3:a:apache:log4j`, names the whole Log4j project. `suppression.xml` removes exactly those matches:

- each entry names one CVE and one package, matched by its package URL, never a whole jar;
- each entry has notes with the reason, a reviewer and a ticket;
- the disputed Jackson advisory CVE-2023-35116 is accepted only `until="2027-06-30Z"`, after which it comes back.

The rescan goes from 21 to 16 findings. The 5 suppressed findings are still listed in the report's suppressed section, so a reviewer can see them. Log4Shell is still reported, and log4j-api keeps its one real finding, CVE-2026-49844.

### Step 4: The gate

`--failOnCVSS 7` makes Dependency-Check exit with code 15 when any remaining finding scores 7.0 or higher. Four libraries are blocked: Commons Text, Jackson Databind, Log4j Core and SnakeYAML.

### Step 5: The fix

The `v2` set has current versions: Log4j 2.26.1, Commons Text 1.15.0, Jackson 2.23.1, SnakeYAML 2.7 and Commons Lang 3.22.0. The rebuilt JAR has no findings and the same gate exits 0. The suppressions stay in the file; they no longer match anything.

## Results

- 21 findings in the 2021 build, 2 of them on the CISA KEV list.
- 5 false or disputed matches suppressed with reasons; 16 findings left, including every real one.
- The CVSS 7 gate fails with exit code 15, then passes after the upgrade with 0 findings.
- Reports in `out/report-v1`, `out/report-v1-triaged`, `out/report-v1-gate` and `out/report-v2`, each in HTML, JSON and SARIF.

## How this makes you safer

- Libraries hidden inside an archive are found, even when no build file ships with it.
- Known exploited vulnerabilities stand out from the rest of the list.
- Suppressions are specific, explained and reviewed, and a temporary one expires on its own.
- The build fails on serious findings, so a vulnerable JAR does not reach production unnoticed.

## Try this next

1. Get a free NVD API key, put it in `~/.env` as `NVD_API_KEY`, and compare an update through the API with the feed update.
2. Add `--failOnCVSS 9` and see which libraries still block the build.
3. Open `out/report-v1/dependency-check-report.html` and use "suppress" on a finding to generate an entry, then add your notes to it.

## Sources

- [OWASP Dependency-Check](https://owasp.org/www-project-dependency-check/) and the [project README](https://github.com/dependency-check/DependencyCheck) (NVD API key, OSS Index credentials).
- [Jeremy Long, OWASP Board candidate statement 2025](https://owasp.org/board/elections/2025/jeremy_long) (founded in 2012).
- [Dependency-Check suppression file format](https://dependency-check.github.io/DependencyCheck/general/suppression.html).
- [NVD data feeds](https://nvd.nist.gov/vuln/data-feeds) and the [CISA Known Exploited Vulnerabilities Catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog).
- [CVE-2021-44228](https://nvd.nist.gov/vuln/detail/CVE-2021-44228), [CVE-2022-42889](https://nvd.nist.gov/vuln/detail/CVE-2022-42889), [CVE-2023-35116](https://nvd.nist.gov/vuln/detail/CVE-2023-35116).
