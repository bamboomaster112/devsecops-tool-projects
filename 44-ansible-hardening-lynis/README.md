# 44 · Ansible Hardening, Measured

> An Ubuntu 24.04 server is scored by Lynis. Ansible then applies the DevSec `os_hardening` role over SSH: password ageing and hashing rounds, a stricter umask, no core dumps, PAM password checks and lockout, unused kernel modules blocked, fewer SUID binaries. Lynis scores the server again, and the suggestions the role resolved are listed by test ID. A second run of the role changes nothing, which is what makes it safe to run on a schedule.

| | |
|---|---|
| Tools | Ansible 15.1.0 (ansible-core 2.22.1), DevSec hardening collection (tag 11.0.0), Lynis 3.1.7 |
| Run | `./44-ansible-hardening-lynis/run.sh` (about 4 minutes: Lynis takes a minute per audit) |
| Builds on | Practical DevSecOps CDP 7.1 to 7.6 |
| Result | 6 checks |

## Did you know?

- The DevSec project publishes hardening roles for Linux, SSH, nginx, MySQL and Windows, and InSpec profiles that test the same baselines.
- Lynis has audited Unix systems since 2007. Its hardening index is a score out of 100 for the controls it finds in place; it is a trend to watch, not a pass mark.
- Ansible roles describe a state. A second run on a server that is already in that state reports `changed=0`, so the same playbook both fixes and checks for drift.
- A container shares the host's kernel and mounts. auditd, kernel parameters and mount options belong to the host, so this lab turns those parts of the role off. On a virtual machine, leave them on.

## The idea

| Step | What happens |
|---|---|
| 0 | An Ubuntu 24.04 server with OpenSSH and Lynis, and an Ansible controller with a key made for this run |
| 1 | Lynis before: hardening index 60, 42 suggestions |
| 2 | `ansible-playbook` with `devsec.hardening.os_hardening`: about 19 changed tasks, 0 failed |
| 3 | What changed on the server: login.defs, core dumps, kernel modules, SUID binaries |
| 4 | Lynis after: a higher index, and the suggestions the role resolved |
| 5 | The role again: `changed=0` |

## Files

- `playbook.yml`: one play that applies `os_hardening`, with the two container exceptions explained.
- `inventory.ini`: the server, reached as root with the run's SSH key.
- `target.Dockerfile`: Ubuntu 24.04 with OpenSSH, Python and `python3-apt` for Ansible, and Lynis from its 3.1.7 Git tag.
- `controller.Dockerfile`: Python 3.13, Ansible 15.1.0 and the DevSec collection from its 11.0.0 tag, checked against the tag's commit. (The collection's `galaxy.yml` in that tag still says 10.6.0.)
- `run.sh`: starts the server on the lab network `kbx-lab44`, runs Lynis and the playbook twice, and copies the Lynis reports to `out/`.

## Walkthrough

### Step 1: Lynis, before

`lynis audit system --quick` runs 234 tests. The server scores 60, with 2 warnings and 42 suggestions, such as password hashing rounds and ageing in `/etc/login.defs` (AUTH-9230, AUTH-9286), a PAM password strength module, and blocking USB storage drivers.

### Step 2: The role

The controller runs `ansible-playbook -i inventory.ini playbook.yml` over SSH. About 19 tasks change something, including:

- `/etc/login.defs`: password ageing, hashing rounds and `UMASK 027`.
- `/etc/security/limits.d/10.hardcore.conf`: no core dumps for any user.
- PAM: `passwdqc` for password strength and `faillock` for lockout after failed logins.
- `/etc/modprobe.d/dev-sec.conf`: unused filesystems and network protocols blocked.
- cron file permissions, and SUID bits removed from binaries that do not need them.

### Step 3: What is different

The script reads the results from the server: `PASS_MAX_DAYS 60` and `UMASK 027` in `login.defs`, `* hard core 0` in the limits file, 12 modules set to `/bin/true`, and one SUID binary fewer.

### Step 4: Lynis, after

The index rises from 60 to about 65 and the suggestions drop from 42 to about 32. The script lists the resolved test IDs, such as AUTH-9230 (hashing rounds), AUTH-9262 (password strength module), AUTH-9328 (umask), KRNL-5820 (core dumps), NETW-3200 (unused protocols) and STRG-1846 (FireWire storage). On a virtual machine, with auditd, kernel parameters and mount options on, the rise is larger.

### Step 5: Run it again

The second run reports `changed=0`. The role describes a state, and the server is already in it. Run it from CI or on a schedule, and any `changed` task means something drifted.

## Results

- Lynis hardening index 60 before and about 65 after, with the resolved suggestions listed by ID.
- About 19 changed tasks on the first run, 0 on the second.
- Both Lynis reports (`lynis-*.dat`) and the Ansible output in `out/`.

## How this makes you safer

- Server hardening becomes code that is reviewed, versioned and applied the same way everywhere.
- A score before and after shows what the hardening bought, and a falling score shows drift.
- A second run that changes nothing is the evidence that the server still matches the baseline.

## Try this next

1. Compare `out/lynis-before.dat` and `out/lynis-after.dat` for the `warning[]` lines, and look up their test IDs with `lynis show details <ID>`.
2. Set `os_security_kernel_enable_core_dump: true` in the playbook, run it, and see what the role puts back.
3. Run the play with `--check --diff` on a fresh server to see every change before it is made.
4. On a virtual machine, run the same playbook with `os_auditd_enabled` and `os_minimize_access_enabled` back on, and compare the Lynis index.
