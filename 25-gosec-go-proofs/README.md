# 25 · gosec: Go's Sharp Edges, With Proof

> A small Go docs service has five common mistakes: SQL built with `fmt.Sprintf`, reset tokens from a clock-seeded `math/rand`, a path joined from user input, ignored errors, and a TLS client that skips certificate checks. gosec reports seven findings, and a test suite proves four of the problems can be exploited. One of the proven bugs, the SQL injection, gets no gosec finding at all, so the lab closes that gap with a small Semgrep rule before fixing everything.

| | |
|---|---|
| Tools | gosec 2.30.0, Go 1.27, Semgrep (from Series 1) |
| Run | `./25-gosec-go-proofs/run.sh` |
| Builds on | Practical DevSecOps CDP 5.19 to 5.21 |
| Result | 10 checks |

## Did you know?

- gosec reads Go code through its syntax tree and type information. Each rule has an ID and a CWE: G404 is weak random numbers (CWE-338), G304 is file inclusion (CWE-22), G104 is unhandled errors (CWE-703).
- A `// #nosec G404 -- reason` comment suppresses one rule on one line, and `-track-suppressions` keeps suppressed findings in the report with their reasons, so reviewers can see them.
- Go 1.24 added `os.Root`, which confines file access to one directory and refuses `..` and symlinks that lead out, and `crypto/rand.Text`, which returns a random token in one call.
- A `math/rand` generator seeded with `time.Now().Unix()` has only one possible seed per second, so anyone who knows roughly when a token was made can rebuild it.

## The idea

| Step | What happens |
|---|---|
| 0 | `vulnerable/` and `fixed/` hold the same five functions; `proof_test.go` is identical in both |
| 1 | gosec on `vulnerable/`: 7 findings (G104, G114, G304 twice, G402, G404 twice) and exit code 1 |
| 2 | The proofs: SQL injection, token rebuilt from the clock, `../` read, and authentication turned off by a typo |
| 3 | gosec reports nothing in `store.go`; a 15-line Semgrep rule finds the SQL injection |
| 4 | The fixes; gosec on `fixed/` reports 0, with 3 suppressions that each give a reason |
| 5 | The same proofs against `fixed/`: all four blocked |

## Files

- `app/vulnerable/*.go`: the service as written: `store.go`, `token.go`, `files.go`, `config.go`, `client.go`.
- `app/fixed/*.go`: the same functions written safely.
- `app/*/proof_test.go`: four tests that try each attack and print `EXPLOITED` or `BLOCKED`; `helpers_test.go` adapts one function signature.
- `app/go.mod`, `go.sum`: one module with an in-memory SQLite driver (`modernc.org/sqlite`, pure Go) for the SQL proof.
- `rules/sql-sprintf.yml`: the Semgrep rule for SQL passed straight from `fmt.Sprintf`.
- `run.sh`: the six steps. Go runs in `golang:1.27-bookworm` with gosec mounted in; modules and build results are cached in `~/.kbx/cache`.

## Walkthrough

### Step 0: Five habits that hurt

`FindUser` builds its query with `fmt.Sprintf`. `NewResetToken` seeds `math/rand` with the current second. `ReadDoc` joins a user-supplied name onto the docs folder. `LoadConfig` ignores the errors from reading and parsing its file, and `RequireAuth` defaults to false. The CRM client sets `InsecureSkipVerify`, and the server has no timeouts.

### Step 1: gosec

`gosec -track-suppressions -fmt=json ./vulnerable/...` reports 7 findings and exits 1: G104 (unhandled error), G114 (no server timeouts), G304 twice (file paths from variables), G402 (`InsecureSkipVerify`) and G404 twice (`math/rand`). The jitter in `Backoff` also uses `math/rand`, but carries `#nosec G404 -- jitter, not a secret`, so it is counted as suppressed instead.

### Step 2: Proof

`go test -run Proof` runs four attacks. A search for `nobody' OR '1'='1` returns all three users' e-mail addresses. The reset token is rebuilt by trying the last few seconds as seeds, usually in one or two guesses. `ReadDoc(docs, "../db-password.txt")` returns a file from outside the docs folder. And a single trailing comma in `config.json` makes `LoadConfig` return defaults, which turns admin authentication off.

### Step 3: What gosec did not report

There is no gosec finding in `store.go`, even though the SQL injection proof succeeded. In gosec 2.30.0, rule G201 flags SQL built with `Sprintf` into a variable, but not the same call written inline inside `db.Query(...)`. A Semgrep rule with five patterns covers the inline form and finds `vulnerable/store.go:10`. One scanner is a safety net, not a guarantee; tests and a second tool catch what it misses.

### Step 4: The fixes

The query uses a `?` parameter, the token comes from `crypto/rand.Text()`, files are read through `os.OpenRoot(base).ReadFile(name)`, `LoadConfig` returns its errors and starts from `RequireAuth: true`, the client uses normal certificate checks with TLS 1.2 or newer, and the server sets `ReadHeaderTimeout`. gosec on `fixed/` reports 0 findings. Three lines are suppressed, and each `#nosec` says why after `--`.

### Step 5: Proof again

The same four tests run against `fixed/` and all four are blocked: the quote is just part of a name, 302 guessed seeds rebuild nothing, `os.Root` refuses the path ("path escapes from parent"), and the broken config is an error while authentication stays on.

## Results

- 7 gosec findings in the vulnerable package, 0 in the fixed one.
- 4 exploits proven against the vulnerable package, 4 blocked by the fixed one.
- 1 real bug with no gosec finding, caught by a custom Semgrep rule.
- gosec JSON, Semgrep JSON and the proof output in `out/`.

## How this makes you safer

- A test that exploits a finding settles whether it is real, and keeps it fixed.
- Suppressions are allowed only with a reason, and stay visible in the report.
- Modern standard library APIs (`os.Root`, `crypto/rand.Text`) remove whole classes of mistakes.
- A second, simple rule covers a known gap in the main scanner.

## Try this next

1. Move the `Sprintf` in `vulnerable/store.go` into a variable and run gosec again: G201 appears.
2. Run `gosec -fmt=sarif -out=gosec.sarif ./...` and load the SARIF file into the lab 78 backlog later in this series.
3. Add a sixth proof for `G402`: start an HTTPS server with a self-signed certificate and show the vulnerable client accepts it.

## Sources

- [gosec](https://github.com/securego/gosec) and its [rule list](https://github.com/securego/gosec#available-rules).
- [Go 1.24 release notes](https://go.dev/doc/go1.24) (`os.Root`, `crypto/rand.Text`) and [Go 1.25 release notes](https://go.dev/doc/go1.25) (`Root.ReadFile`).
- [modernc.org/sqlite](https://pkg.go.dev/modernc.org/sqlite).
- [CWE-89](https://cwe.mitre.org/data/definitions/89.html), [CWE-338](https://cwe.mitre.org/data/definitions/338.html), [CWE-22](https://cwe.mitre.org/data/definitions/22.html).
