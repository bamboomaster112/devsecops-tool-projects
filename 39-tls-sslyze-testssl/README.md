# 39 · Grade a Bad TLS Setup: SSLyze and testssl.sh

> A shop's HTTPS server still runs a config from an old blog post: TLS 1.0 and 1.1, CBC ciphers without forward secrecy, and a certificate that expired on 1 January 2025. SSLyze checks it against the TLSRef "intermediate" profile and lists every failure; testssl.sh runs its full test and gives it a T. The fix follows the profile, adds a fresh ECDSA certificate, HSTS and a hybrid post-quantum key exchange, and both tools come back green: compliant, and an A+.

| | |
|---|---|
| Tools | SSLyze 7.0.1, testssl.sh 3.2.5 |
| Run | `./39-tls-sslyze-testssl/run.sh` (about 5 minutes: testssl.sh runs its full test twice) |
| Builds on | Practical DevSecOps CDP 6.2 and 6.26 |
| Result | 9 checks |

## Did you know?

- Mozilla's Server Side TLS guidelines, with their "modern" and "intermediate" profiles, are now maintained by TLSRef, a community project. SSLyze 7 checks a server against those profiles with `--tls_config`.
- testssl.sh is one Bash script. It ships its own OpenSSL build, so it can still test protocols and ciphers that current OpenSSL no longer supports.
- testssl.sh grades a server with SSL Labs' rating guide. Some problems cap the grade: an untrusted or expired certificate caps it at T, and TLS 1.0 or 1.1 cap it at B.
- OpenSSL 3.5 supports the hybrid key exchange group X25519MLKEM768, which protects recorded traffic from being decrypted later by a quantum computer. SSLyze 7 reports whether a server offers it.

## The idea

| Step | What happens |
|---|---|
| 0 | A lab CA, an expired RSA certificate and a valid ECDSA certificate; nginx with the old config |
| 1 | SSLyze: not compliant, for the certificate, TLS versions, ciphers and curves |
| 2 | testssl.sh: TLS 1.0 and 1.1, BEAST and LUCKY13 warnings, no HSTS, grade T |
| 3 | The intermediate profile, the new certificate and HSTS: SSLyze compliant, testssl.sh A+ |

## Files

- `make-certs.sh`: makes the lab CA and the two certificates with OpenSSL 3.5, which can set a certificate's dates directly (`-not_before`, `-not_after`).
- `nginx-before.conf` and `nginx-after.conf`: the server as found and as fixed.
- `sslyze.Dockerfile` and `certs.Dockerfile`: SSLyze, and Alpine's OpenSSL 3.5.
- `run.sh`: starts nginx on the lab network `kbx-lab39` and runs both tools. testssl.sh runs from its official image, pinned by digest. Both tools trust the lab CA (`--certinfo_ca_file`, `--add-ca`), so the certificate is judged on its dates and contents.

## Walkthrough

### Step 0: The server as found

`make-certs.sh` creates a lab CA (ECDSA P-256), `old.pem` (RSA 2048, valid from 1 January 2024 to 1 January 2025) and `new.pem` (ECDSA P-256, valid for 90 days from today). nginx starts with `old.pem`, `ssl_protocols TLSv1 TLSv1.1 TLSv1.2`, and four ciphers: two with plain RSA key exchange, one ECDHE with CBC, and one ECDHE with GCM. `@SECLEVEL=0` is what lets OpenSSL 3 offer TLS 1.0 at all.

### Step 1: SSLyze

`sslyze --tls_config intermediate` scans the server and checks the results against the profile. It reports "Not compliant" and exits 1:

- `certificate_path_validation`: the certificate expired.
- `tls_versions`: TLS 1.0 and 1.1 are offered.
- `ciphers`: the RSA key exchange and CBC suites are offered.
- `tls_curves`: secp521r1 and X448 are offered; the profile lists X25519, P-256 and P-384.

### Step 2: testssl.sh

The full default run takes about two minutes. The summary from its JSON report:

- TLS 1.0 and 1.1 offered, TLS 1.3 not offered.
- Certificate expired and chain of trust failed.
- No HSTS.
- BEAST on TLS 1.0 (likely mitigated, because newer protocols are offered) and LUCKY13 (CBC ciphers).
- Grade **T**, capped by the expired certificate; TLS 1.0 and 1.1 would cap it at B anyway.

### Step 3: The fix

`nginx-after.conf` follows the intermediate profile: TLS 1.2 and 1.3 only, ECDHE with AES-GCM or ChaCha20-Poly1305, the profile's curves with X25519MLKEM768 first, no session tickets, and HSTS for two years. It uses `new.pem`.

SSLyze reports "Compliant" and exits 0, and adds that the server offers a post-quantum hybrid group. testssl.sh shows TLS 1.0 and 1.1 not offered, the certificate valid with its chain trusted, HSTS set, and grade **A+**.

## Results

- SSLyze: 4 profile failures before, compliant after.
- testssl.sh: grade T before, A+ after.
- Text and JSON reports for every run in `out/`.

## How this makes you safer

- Clients can no longer be pushed down to TLS 1.0 or to ciphers without forward secrecy.
- An expired certificate is caught by a scan, not by a customer's browser warning.
- SSLyze's exit code makes the profile a CI gate; testssl.sh's grade is a quick report for people.
- The post-quantum hybrid group protects traffic that someone records today against decryption later.

## Try this next

1. Run `sslyze --tls_config modern` on the fixed server and see what the modern profile also rejects.
2. Remove HSTS from `nginx-after.conf` and see how the testssl.sh grade changes.
3. Run testssl.sh with `--severity HIGH` to show only serious findings, for a short CI log.
4. Add a weekly job that runs SSLyze's certificate check and fails 30 days before a certificate expires.
