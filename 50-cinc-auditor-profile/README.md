# 50 · CinC Auditor: Your First Compliance Profile

> A team writes its Linux server baseline as code: six controls for SSH settings, accounts, file permissions and packages, each with an impact score and references to NIST 800-53 and CIS. CinC Auditor runs the profile against a server container and fails all six. Four small fixes later, the same profile passes, and the impact-weighted score goes from 0% to 100%.

| | |
|---|---|
| Tool | CinC Auditor 7.3.4 (the community build of Chef InSpec) |
| Run | `./50-cinc-auditor-profile/run.sh` |
| Builds on | Practical DevSecOps CDP 8.1 to 8.8 |
| Result | 5 checks |

## Did you know?

- CinC Auditor is built from the same source code as Chef InSpec and is free to use under the Apache 2.0 licence. Profiles work in both.
- A control's `impact` runs from 0.0 to 1.0: 0.7 and above is high, 0.4 to 0.69 medium, below 0.4 low. Reports and dashboards sort by it.
- CinC Auditor reaches a container through the Docker API (`-t docker://<name>`), a server over SSH (`-t ssh://`) and a cloud account through its API. The same profile works on all of them.
- Exit code 100 means at least one control failed; 101 means some were skipped and none failed; 0 means everything passed.

## The idea

| Step | What happens |
|---|---|
| 0 | `kbx-baseline/`: `inspec.yml` and two control files; a server container with loose SSH settings, a second UID 0 account, a readable `/etc/shadow` and telnet |
| 1 | `cinc-auditor exec`: 6 of 6 controls fail; exit code 100; score 0% |
| 2 | The failure messages, one per control |
| 3 | Four fixes on the server; the same profile passes; exit code 0; score 100% |

## Files

- `kbx-baseline/inspec.yml`: the profile's name, version and supported platforms.
- `kbx-baseline/controls/ssh.rb`: `PermitRootLogin no` (impact 1.0), `PasswordAuthentication no` (0.7), `X11Forwarding no` (0.3).
- `kbx-baseline/controls/accounts.rb`: only root has UID 0 (1.0), `/etc/shadow` not readable by others (0.7), telnet not installed (0.5).
- `target.Dockerfile`: Ubuntu 24.04 with OpenSSH, set up with all six problems.
- `run.sh`: runs CinC Auditor from its image with the Docker socket mounted, so it can inspect the server container, and saves JSON reports in `out/`.

## Walkthrough

### Step 0: The profile

Each control has an ID, an impact, a title, a description that says why it matters, tags with NIST and CIS references, and one `describe` block that tests the server. `cinc-auditor check` validates the profile before it runs.

### Step 1: Audit

`cinc-auditor exec /profile -t docker://kbx50-server --reporter json` fails all six controls and exits 100. The script also works out an impact-weighted score, the share of total impact in passing controls: 0%.

### Step 2: The failures

Each failure reads like a sentence: "SSHD Configuration PermitRootLogin is expected to cmp == "no"", "/etc/passwd with uid == 0 users is expected to cmp == ["root"]", "System Package telnet is expected not to be installed". That is what goes into a ticket.

### Step 3: Fix and audit again

- `/etc/ssh/sshd_config`: `PermitRootLogin no`, `PasswordAuthentication no`, `X11Forwarding no`.
- The extra UID 0 account `svc-backup` is removed.
- `/etc/shadow` becomes `0640 root:shadow`.
- telnet is purged.

The same profile passes all six controls, exits 0 and scores 100%.

## Results

- A baseline written once and run anywhere: 6 controls, 0% before, 100% after.
- JSON reports with each control's result, impact and tags in `out/`.

## How this makes you safer

- The baseline is code that is reviewed and versioned, not a wiki page that drifts.
- Impact scores tell you what to fix first, and tags map each control to the standard an auditor asks about.
- Running the profile after every change shows that the server still meets the baseline.

## Try this next

1. Add a control that checks the `nginx` package is at least a given version with `package('nginx').version`.
2. Run only the SSH controls with `--controls kbx-ssh-01 kbx-ssh-02 kbx-ssh-03`.
3. Add `--reporter html2:/out/report.html` (inside the container) and open the HTML report.
4. Make an input for the allowed UID 0 users in `inspec.yml`, and pass a different list with `--input`.
