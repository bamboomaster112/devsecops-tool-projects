# 10 · Bandit: Python's sharp edges, with proof

> Scanner findings are easy to dismiss ("we'd never be attacked like that"). So every Bandit
> finding here comes with a ten-line proof that the risk is real, then the fix.

**Tool:** Bandit 1.9.4 · **Time:** 25 minutes · **Run:** `./10-bandit-python-sharp-edges/run.sh`

## Did you know?

- Bandit began inside the **OpenStack Security Project** and later moved to PyCQA.
- Python's own documentation opens the pickle page with: "The pickle module **is not secure**.
  Only unpickle data you trust."
- Python's `random` is a Mersenne Twister. Its outputs can be "untempered" back into its
  internal state: 624 consecutive 32-bit outputs are enough to predict all future ones.

## The proofs

| Bandit | The mistake in `app/service.py` | Proof in `proofs/` | Fix in `app_fixed/service.py` |
|---|---|---|---|
| B301 | `pickle.loads(cookie)` | a crafted cookie makes `pickle.loads` call `print` | `json.loads` |
| B506 | `yaml.load(..., Loader=yaml.Loader)` | a YAML document calls a function | `yaml.safe_load` |
| B602 | `subprocess.run(f"echo checking {host}", shell=True)` | `host = "x; echo INJECTED..."` runs | a list of arguments |
| B311 | reset tokens from `random.getrandbits` | 624 tokens predict the victim's next one | `secrets.token_hex` |
| B324 | `hashlib.md5(password)` | cracked from a 10-word list; MD5 vs scrypt guesses per second | `hashlib.scrypt` with salt |
| B101 | `assert user["is_admin"]` | under `python -O` the check disappears | `if not ...: raise` |
| B307 | `eval(expression)` | the "calculator" runs an OS call | parse what you accept |

Also flagged and fixed: B105 (hard-coded password), B501 (TLS off) and B113 (no timeout).
Three low-severity findings in the fixed code are suppressed with `# nosec <ID> - <reason>`,
so every exception explains itself.

**Legacy code:** `bandit -b baseline.json` reports only issues that are new since the
baseline. Step 4 adds an `exec()` to a copy of the app and Bandit reports exactly that one.

## How this makes you safer

- Developers see the attack, so the fix is not a chore, it is obvious.
- A baseline lets an old codebase adopt Bandit today without fixing everything first.
- `bandit -r -ll` as a CI gate blocks medium and high severity issues.

## Run it

```bash
./10-bandit-python-sharp-edges/run.sh
~/.venvs/devsecops/bin/python 10-bandit-python-sharp-edges/proofs/p4_random.py
```

## Try this next

1. Run Bandit on a Python project you know: `bandit -r . -ll`.
2. Write a proof for B113: what happens to a worker pool when one URL never answers?
3. Combine with project 08: Semgrep taint rules for your own frameworks, Bandit for the classics.

## Sources

- [Bandit on GitHub](https://github.com/PyCQA/bandit) (OpenStack origin)
- [Python docs: pickle](https://docs.python.org/3/library/pickle.html)
- [Werkzeug docs: the debugger](https://werkzeug.palletsprojects.com/en/stable/debug/) (never in production)
