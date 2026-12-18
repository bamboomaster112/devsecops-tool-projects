# 73 · GuardDog: Catch a Malicious Package Before Install

> A vulnerability scanner looks for known bugs in good packages. A malicious package has no CVE: it is written to steal, and it does its damage at install time, when `setup.py` or an npm install script runs. GuardDog, from Datadog, reads a package's source and metadata before it is installed and scores it. This project plants two harmless look-alikes with the shape of real malware, `reqeusts` on PyPI and `lefft-pad` on npm, compares them with the real `requests`, and puts GuardDog in front of `pip` as a gate.

| | |
|---|---|
| Tool | GuardDog 3.2.0 (Semgrep and YARA rules over the source, metadata rules), pip |
| Run | `./73-guarddog-malicious-packages/run.sh` |
| Builds on | Practical DevSecOps CDP chapters 4.46 and 4.47; dependency confusion in [project 74](../74-dependency-confusion) |
| Result | 11 checks |

## Did you know?

- `pip install` of a source distribution runs its `setup.py`, often as root inside `sudo pip install`. A wheel runs no code at install time, which is one reason to prefer wheels.
- npm runs `preinstall`, `install` and `postinstall` scripts from every package in the tree by default. `npm install --ignore-scripts` turns them off.
- Typosquatting registers a name one keystroke away from a popular one. GuardDog compares a package's name with the most downloaded packages and flags close matches.
- GuardDog also reports capabilities, such as spawning processes or deleting files. Those are normal in many good libraries; the risk score comes from threats, not capabilities.

## The idea

| Step | What happens |
|---|---|
| 0 | `make_samples.py` writes `reqeusts-2.32.9.tar.gz` with fake PyPI metadata and `lefft-pad-1.3.1.tgz`; every URL is under `example.invalid` and the install code stops at its first line |
| 1 | The real `requests` 2.32.5 from PyPI: risk 0.0, three capabilities that any HTTP library has |
| 2 | `reqeusts`: risk 9.4, high: credential file read, exfiltration, download and execute, an install hook, base64 exec, a network call during install, and the typosquat |
| 3 | `lefft-pad`: risk 8.6, high: a `preinstall` script that reads `.npmrc` and sends system information |
| 4 | `pip-guard.sh`: download without installing, scan, install only if not high risk: `requests` installed, `reqeusts` blocked |

## Files

- `make_samples.py`: writes the two planted packages. Three safety nets: every URL is under `example.invalid` (RFC 6761, never resolves), `setup.py` and `setup.js` exit at line 1 unless `KBX_PLANTED_SAMPLE=run` is set, and the lab never installs them.
- `gd_report.py`: reads GuardDog's JSON: the score and label, each rule with the file and line it matched, or just the risk for the gate.
- `pip-guard.sh`: the gate. It scans exactly what pip would install (the wheel if there is one, else the sdist) and runs `pip install --no-deps` only if the label is not `high_risk`.
- `run.sh`: makes the samples, scans the three packages and runs the gate into a fresh virtual environment in `out/`.

## Walkthrough

### Step 0: Planted, never installed

The `reqeusts` sdist's `setup.py` has a custom `install` command class, the hook that makes code run during `pip install`. In it: read `~/.aws/credentials`, send it with the host name to a collector, `exec` a base64 blob, and `curl | sh` a second stage. `lefft-pad`'s `package.json` has `"preinstall": "node setup.js"`, which reads `~/.npmrc` (where npm tokens live) and sends host details. This is the shape of real campaigns, with nothing that can reach the internet. GuardDog's own sandbox for the scan is not available on the KodeBox (the project tests for it first), so scans run with `--no-sandbox`: static analysis only, the package's code never runs.

### Step 1: A real package

`guarddog pypi scan requests -v 2.32.5`: risk 0.0, `no_risks_detected`. It lists capabilities, `os.remove(` in `utils.py`, `.read(` in `models.py`, `system(` in `help.py`, which is what an HTTP library does. Capabilities alone do not raise the score.

### Step 2: The PyPI look-alike

| Rule | Where | Match |
|---|---|---|
| `threat-filesystem-read` | `setup.py:12` | `.aws/credentials` |
| `threat-network-exfil-sysinfo` | `setup.py:13`, `14` | `socket.gethostname()` |
| `threat-process-download-exec` | `setup.py:14` to `16` | `os.system("curl` |
| `threat-process-hooks` | `setup.py:23` | `cmdclass={"install":` |
| `threat-runtime-obfuscation-base64exec` | `setup.py:15` | `base64.b64decode(` |
| `threat-setup-network-in-install` | `setup.py:14` | `urllib.request.urlopen(` |
| `typosquatting` | metadata | closely resembles `requests` |

Risk 9.4, `high_risk`.

### Step 3: The npm look-alike

`threat-npm-preinstall-script` and `threat-process-hooks` on `package.json:7`, plus `.npmrc` being read and `os.hostname()` sent. Risk 8.6, `high_risk`. The same scan works for Go modules, GitHub Actions and VS Code extensions.

### Step 4: A gate in front of pip

```text
pip-guard: allowed requests-2.32.5-py3-none-any.whl: GuardDog risk 0.0 (no_risks_detected); installing
pip-guard: BLOCKED reqeusts-2.32.9.tar.gz: GuardDog risk 9.4 (high_risk)
```

The virtual environment ends up with `requests==2.32.5` and nothing else. In a real setup the gate sits in CI before `pip install -r requirements.txt`, or in front of the company's package proxy so every new package is scanned once.

## Results

- Three packages scanned with the rule, file and line behind each threat.
- A gate that installs the real package and refuses the look-alike.
- About 90 seconds, most of it downloading `requests` and loading GuardDog's rules.

## How this makes you safer

- Install-time malware is caught before its code runs, which is the only time that matters for it.
- A typo in a requirements file no longer installs someone else's code.
- Each finding points at a line in the package, so a person can confirm it in a minute.

## Try this next

1. Scan your own `requirements.txt` with `guarddog pypi verify requirements.txt`.
2. Add `--exclude-rules typosquatting` and see how the score changes for `reqeusts`.
3. Scan a recent real-world malicious package from the OpenSSF malicious-packages repository (in a throwaway VM).
4. Combine the gate with hash-pinned requirements (`pip install --require-hashes`) so a package cannot change after it was scanned.
