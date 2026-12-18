# 28 · SpotBugs and FindSecBugs: Bugs in Compiled Java

> A small Java billing library has eight classic security mistakes, from SQL built by string concatenation to DES in ECB mode with a hard-coded key. SpotBugs on its own finds two of them. With the FindSecBugs plugin it finds all of them, and it still finds them in a JAR compiled without debug information. Four are then exploited with a small proof program, the library is fixed, and the one finding the team accepts is written into an exclude file with its reason.

| | |
|---|---|
| Tools | SpotBugs 4.10.5, FindSecBugs 1.14.0, Java 21 |
| Run | `./28-spotbugs-findsecbugs/run.sh` |
| Builds on | Practical DevSecOps CDP 5.32 and 5.33 |
| Result | 8 checks |

## Did you know?

- SpotBugs is the successor of FindBugs, which came out of the University of Maryland in 2006. It analyses compiled `.class` files, so it works on any JVM bytecode, including JARs you have no source for.
- FindSecBugs is a SpotBugs plugin with more than 140 security bug patterns, each with a description and a CWE.
- SpotBugs reports each finding with a category (`SECURITY`, `BAD_PRACTICE`, `CORRECTNESS` and so on) and a priority, and can write XML, SARIF or HTML.
- An exclude filter file matches findings by class, method and bug pattern, and XML comments in it are a natural place to record why each one is accepted.

## The idea

| Step | What happens |
|---|---|
| 0 | Four classes compiled into `billing.jar`, and again with `javac -g:none` into `billing-nodebug.jar` |
| 1 | SpotBugs alone: 5 findings, 2 of them security |
| 2 | With FindSecBugs: 15 security findings |
| 3 | The JAR without debug information: the same 15, without line numbers |
| 4 | Proof: SQL injection, XXE, path traversal and command injection all work |
| 5 | The fixed library: 0 findings after one reviewed exclusion, and all four attacks blocked |

## Files

- `app/src/com/kbx/billing/*.java`: `InvoiceRepository`, `InvoiceImporter`, `TokenService` and `ReportService` as written.
- `app-fixed/src/com/kbx/billing/*.java` and `app-fixed/spotbugs-exclude.xml`: the fixed classes and the reviewed exclusion.
- `proof/com/kbx/proof/Proofs.java`: four attacks that print `EXPLOITED` or `BLOCKED`; the same file runs against both builds.
- `run.sh`: the six steps. Everything runs in `eclipse-temurin:21-jdk-alpine`. SpotBugs comes from its GitHub release, FindSecBugs and the H2 database (for the SQL proof) from Maven Central; all three are checked against their SHA-256 and cached in `~/.kbx/cache/spotbugs`.

## Walkthrough

### Step 0: The billing library

`InvoiceRepository` builds SQL by concatenating the customer name and connects with a hard-coded password. `InvoiceImporter` parses partners' XML with a default `DocumentBuilderFactory`. `TokenService` makes reset tokens with `java.util.Random`, hashes passwords with MD5 and encrypts card references with DES in ECB mode under a hard-coded key. `ReportService` opens files with `new File(baseDir, name)`, runs `sh -c "pdftotext " + name`, and loads settings with `ObjectInputStream`. Both JARs are about 8 KB.

### Step 1: SpotBugs alone

Without plugins, SpotBugs reports 5 findings. Two are security patterns it has always had: a non-constant string passed to `executeQuery`, and a constant database password. The others are general bugs: a `Random` used once, and a `Statement` and `ResultSet` that are never closed.

### Step 2: With FindSecBugs

`-pluginList findsecbugs-plugin-1.14.0.jar` raises the count to 15 security findings: `XXE_DOCUMENT`, `SQL_INJECTION_JDBC`, `COMMAND_INJECTION`, `PATH_TRAVERSAL_IN` twice, `OBJECT_DESERIALIZATION`, `PREDICTABLE_RANDOM`, `WEAK_MESSAGE_DIGEST_MD5`, `DES_USAGE`, `ECB_MODE`, `CIPHER_INTEGRITY`, `HARD_CODE_KEY`, `HARD_CODE_PASSWORD`, plus the two from step 1.

### Step 3: No source, no line numbers

The JAR compiled with `-g:none` has no line numbers and no variable names, as some release builds ship. SpotBugs still reports the same 15 security findings; they point to a class and method, such as `InvoiceImporter.importNote()`, instead of a line. That makes it useful for checking a vendor's JAR or an old build.

### Step 4: Proof

`Proofs.java` runs four attacks. A customer name of `nobody' OR '1'='1` returns all three invoices from an in-memory H2 database. An XML invoice with an external entity copies a local file into the invoice note. `read("../db-password.txt")` returns a file outside the reports folder. And `toText("x.pdf; id")` runs `id` through the shell.

### Step 5: The fixed library

The fixes use a `PreparedStatement`, an XML parser with `disallow-doctype-decl`, a resolved and normalized path that must stay inside the reports folder (in a `final` class), `ProcessBuilder` with the path as one argument, a properties file instead of Java deserialization, and `SecureRandom`, PBKDF2 with a salt and AES-GCM with a key from the environment. FindSecBugs still flags the `ProcessBuilder`, because the path comes from a parameter. The team reviewed it and accepted it in `spotbugs-exclude.xml`, with the reason and the reviewer in a comment next to the match. With that filter, SpotBugs reports 0 findings, and all four attacks are blocked.

## Results

- 2 security findings from SpotBugs alone, 15 with FindSecBugs, 0 in the fixed library.
- The same 15 findings in a JAR without debug information.
- 4 attacks proven against the vulnerable build and blocked by the fixed one.
- One reviewed exclusion, recorded with its reason.
- SpotBugs XML reports in `out/`.

## How this makes you safer

- Java code is checked from what actually ships, the bytecode, even without the source.
- Weak cryptography and unsafe parser defaults are caught, not only injection bugs.
- Proof programs settle which findings matter and confirm the fixes.
- Accepted findings are visible, explained and easy to review.

## Try this next

1. Add `-sarif -output spotbugs.sarif` and load the file into a code-scanning dashboard.
2. Run SpotBugs with FindSecBugs on a JAR you use, for example `h2-2.5.252.jar` in `~/.kbx/cache/spotbugs`.
3. Use `-excludeBugs findsecbugs.xml` to report only findings that are new since that report.

## Sources

- [SpotBugs](https://spotbugs.github.io/) and its [filter file format](https://spotbugs.readthedocs.io/en/latest/filter.html).
- [Find Security Bugs](https://find-sec-bugs.github.io/) and its [bug patterns](https://find-sec-bugs.github.io/bugs.htm).
- [OWASP XML External Entity Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/XML_External_Entity_Prevention_Cheat_Sheet.html).
- [H2 Database](https://h2database.com/).
