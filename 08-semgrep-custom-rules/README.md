# 08 · Semgrep: rules you write, test and trust

> grep finds text. Semgrep understands code. Five custom rules in YAML: two follow user input
> through the program (taint mode), two repair the code they flag (autofix), and every rule
> has a unit test that proves it catches the bad case and stays quiet on the good one.

**Tool:** Semgrep 1.186.0 · **Time:** 25 minutes · **Run:** `./08-semgrep-custom-rules/run.sh`

## Did you know?

- Semgrep began as **sgrep**, written at Facebook in 2009 by Yoann Padioleau and used there to
  enforce nearly 1,000 rules. r2c (now Semgrep, Inc.) forked it and renamed it in 2020.
- Its pattern syntax comes from **Coccinelle**, a C code-transformation tool from research at
  Inria, where Padioleau did his PhD.

## The idea

`app/views.py` has four SQL queries. Only one is injectable:

| Query | grep `.execute(` | grep `execute(f"` | Semgrep taint rule |
|---|---|---|---|
| f-string with `request.args` | hit | hit | **finding** |
| f-string with a constant | hit | hit | quiet |
| parameterised `?` with user input | hit | | quiet |
| `%d` with `int(...)` | hit | | quiet (sanitiser) |

The five rules in `rules/`:

| Rule | Mode | Catches | Autofix |
|---|---|---|---|
| kbx-sqli-taint | taint | request data in the SQL text | |
| kbx-shell-injection-taint | taint | request data in a `shell=True` command | |
| kbx-requests-no-tls-verify | pattern | `requests.*(..., verify=False)` | `verify=True` |
| kbx-jwt-no-signature-check | pattern | `jwt.decode(..., verify_signature: False)` | |
| kbx-flask-debug | pattern | `app.run(..., debug=True)` | `debug=False` |

Each `rules/<id>.yaml` sits next to `rules/<id>.py`, annotated with `# ruleid:` (must match)
and `# ok:` (must not). Autofix rules also have `rules/<id>.fixed.py`, the expected result.
`semgrep --test rules/` runs all of them.

## How this makes you safer

- Findings people can trust: taint mode cuts the false alarms that make teams mute scanners.
- Your own rules encode your own past incidents and conventions.
- Tests stop a rule edit from silently going blind; autofix turns findings into commits.

## Run it

```bash
./08-semgrep-custom-rules/run.sh
semgrep --test --metrics=off 08-semgrep-custom-rules/rules/
```

## Try this next

1. Add a source: treat `request.headers.get(...)` as tainted and add a test case for it.
2. Write a rule for something your team keeps getting wrong, with its test file.
3. In CI: `semgrep scan --config rules/ --error --sarif -o semgrep.sarif`.

## Sources

- [Semgrep blog: a static analysis journey](https://semgrep.dev/blog/2021/semgrep-a-static-analysis-journey) and [Stop grepping code](https://semgrep.dev/blog/2020/semgrep-stop-grepping-code)
- [Semgrep docs: testing rules](https://semgrep.dev/docs/writing-rules/testing-rules)
