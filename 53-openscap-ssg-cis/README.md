# 53 · OpenSCAP and the SCAP Security Guide: CIS on a Web Image

> A web image was handed over with Apache and a handful of tools left in "for debugging" by an old VM build script. OpenSCAP scans it against the CIS Ubuntu 24.04 Level 1 Server profile from the SCAP Security Guide: 15 rules fail and the score is 85.5. One finding is the image's whole purpose (Apache), so a tailoring file unselects it, with the reason written next to it. oscap then writes a fix script for exactly the 14 rules that failed, the image is rebuilt with it, and the rescan scores 100 with Apache still there.

| | |
|---|---|
| Tool | OpenSCAP 1.3.9 (`oscap`), SCAP Security Guide 0.1.83 |
| Run | `./53-openscap-ssg-cis/run.sh` |
| Builds on | New in this series; [project 50](../50-cinc-auditor-profile) for compliance as code |
| Result | 11 checks |

## Did you know?

- The SCAP Security Guide is built by the ComplianceAsCode project. One rule source produces SCAP data streams, Bash scripts, Ansible playbooks and HTML guides for CIS, STIG and other profiles on many Linux distributions.
- `oscap xccdf generate fix` reads a results file and writes remediation only for the rules that failed. The same content can produce an Ansible playbook with `--fix-type ansible`.
- Rules that need a real machine, such as GRUB, kernel modules, mount options, sysctl, services and the SSH server, report `notapplicable` inside a container. That is 270 rules here, so an image scan does not replace a scan of the host it runs on.
- A tailoring file extends a profile instead of editing it: it can unselect rules and change values, and the SSG content stays untouched when you upgrade it.
- `oscap` exit codes: 0 when every rule passes, 2 when at least one fails, 1 for an error.

## The idea

| Step | What happens |
|---|---|
| 0 | `kbx53-web:legacy` (Ubuntu 24.04, Apache and the extras); `kbx53-scan:legacy` adds the scanner in a throwaway layer; the data stream lists five profiles |
| 1 | CIS Level 1 Server: 123 pass, 15 fail, 270 notapplicable, score 85.5; HTML report |
| 2 | `tailoring.xml` unselects `package_httpd_removed` with a reason: 14 fail |
| 3 | `oscap xccdf generate fix` writes 14 fixes; `fix.Dockerfile` rebuilds the image with them |
| 4 | The hardened image: 137 pass, 0 fail, score 100, exit code 0; Apache still installed |

## Files

- `web.Dockerfile`: the image as handed over: Apache, plus openssh-server, sudo, cron, rsync, telnet, ftp, talk and nis.
- `scan.Dockerfile`: the image under test plus `openscap-scanner`. Only this throwaway image contains the scanner.
- `tailoring.xml`: a profile that extends `cis_level1_server`, unselects one rule and says why.
- `fix.Dockerfile`: builds the hardened image from the legacy one with the generated `fix.sh` as a single `RUN` step.
- `ssg_summary.py`: counts, score and failing rules with severity from an XCCDF results file.
- `run.sh`: builds the images, runs three scans and saves results, HTML reports and `fix.sh` in `out/`.
- `setup/install-series2.sh` downloads the SSG 0.1.83 release, checks its SHA-512 and keeps only `ssg-ubuntu2404-ds.xml`.

## Walkthrough

### Step 0: Content and images

The Ubuntu 24.04 data stream in SSG 0.1.83 has five profiles: CIS Level 1 and Level 2, each for servers and workstations, and the Canonical Ubuntu 24.04 STIG. The scanner is installed in a separate image built `FROM` the web image, so the scan sees the web image's packages and files, and the image that ships stays free of the scanner.

### Step 1: The first scan

`oscap xccdf eval --profile cis_level1_server` checks 408 rules: 123 pass, 15 fail, 270 are not applicable in a container. The failures:

| Severity | Rules |
|---|---|
| high | `package_ypserv_removed` (the NIS server) |
| medium | `package_rsync_removed`, `package_talk_removed`, `package_pam_pwquality_installed`, `use_pam_wheel_group_for_su`, `accounts_umask_etc_bashrc`, `accounts_umask_etc_profile`, `file_permission_user_init_files`, `permissions_local_var_log` |
| low | `package_telnet_removed`, `package_inetutils-telnet_removed`, `package_ftp_removed`, `package_tnftp_removed`, `package_nis_removed` |
| unknown | `package_httpd_removed` |

The score is 85.5 and the HTML report in `out/legacy.html` explains each rule with its CIS reference.

### Step 2: Tailoring

CIS asks to remove a server package unless it is required, and this is a web image. The tailoring file defines `xccdf_kbx53_profile_cis_level1_server_web`, which extends the CIS profile and sets `package_httpd_removed` to `selected="false"`, with the reason and a review ticket in the description. The rescan reports the rule as `notselected` and 14 failures.

### Step 3: Generate the fix

`oscap xccdf generate fix --fix-type bash --tailoring-file ... --result-id ...` reads the tailored results and writes `fix.sh` with 14 fixes, one per failed rule. Each fix checks that it applies, for example that PAM is installed before it installs `libpam-pwquality`. `fix.Dockerfile` runs it in one build step, so the hardened image comes from code, not from changes made by hand in a running container.

### Step 4: The rescan

The hardened image passes all 137 applicable rules: score 100, exit code 0. Apache is still installed, because the tailored profile never asked for it to go; telnet, ftp, talk, nis and rsync are gone.

## Results

- CIS Ubuntu 24.04 Level 1 Server on an image: 15 failures → 14 after a reviewed exception → 0, score 85.5 → 100.
- A fix script generated from the results, applied in a Dockerfile.
- HTML reports before and after in `out/`.

## How this makes you safer

- The benchmark is run by a tool, against the image that ships, with content maintained upstream.
- Exceptions live in a tailoring file next to the code, with their reasons, so they are reviewed like any change.
- Fixes are generated for what failed and baked into the build, so a rebuild cannot drift back.

## Try this next

1. Scan with `cis_level2_server` and compare the number of failures.
2. Generate an Ansible playbook from the same results with `--fix-type ansible`.
3. Add `<xccdf:set-value idref="xccdf_org.ssgproject.content_value_var_accounts_user_umask">077</xccdf:set-value>` to the tailoring file and rescan.
4. Run the same scan on an Ubuntu 24.04 VM, outside a container, and see how many of the 270 rules apply there.
