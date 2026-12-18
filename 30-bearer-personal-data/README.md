# 30 · Bearer: Where Does Personal Data Flow?

> A clinic's booking API takes a patient's name, e-mail, phone number, date of birth and allergies, and then sends them on: into the log, to Segment, to Sentry, into a JWT, into a cookie and into a URL. Bearer's privacy report lists which personal data the code handles and where it goes, and its security report flags the flows that should not happen. The fixed version keeps patient data in the booking, pseudonymises what analytics needs, and records the one accepted flow with its approval.

| | |
|---|---|
| Tool | Bearer CLI 2.1.3 |
| Run | `./30-bearer-personal-data/run.sh` |
| Builds on | Practical DevSecOps CDP 5.38 |
| Result | 8 checks |

## Did you know?

- Bearer classifies data by the names used in the code. Fields such as `email`, `dateOfBirth` and `allergies` become data types like Email Address, Date of birth and Health Records. A field called `condition` is not recognised, so names matter.
- It has three reports: `security` (rule findings), `privacy` (data types and the services they reach) and `dataflow` (where each data type appears in the code).
- The privacy report is a practical starting point for a GDPR record of processing activities: what personal data, about whom, going where.
- A JWT is signed, not encrypted. Anyone who holds the token can base64-decode the payload and read it.

## The idea

| Step | What happens |
|---|---|
| 0 | `POST /appointments` sends patient data to six places |
| 1 | Privacy report: 6 data types, including Health Records |
| 2 | Security report: personal data in a JWT, a log and Segment, no Helmet; exit code 1 |
| 3 | Three flows Bearer did not flag: Sentry, a cookie and a URL |
| 4 | The fix, a severity policy and one accepted flow in `bearer.ignore`; 0 findings at medium or above |
| 5 | Privacy report after: 1 data type left, the accepted pseudonymous Segment id |

## Files

- `app/src/patients.js` and `app/src/server.js`: the booking API as written.
- `app-fixed/src/server.js`, `package.json` and `bearer.ignore`: the fixed API and the recorded exception.
- `run.sh`: the six steps. Bearer is installed by `setup/install-series2.sh`. Bearer scans the files Git tracks when it runs inside a Git repository, so the script scans copies in a temporary folder and writes the reports to `out/`.

## Walkthrough

### Step 0: Where the data goes

The booking handler logs the patient's name, e-mail and allergies, sends the e-mail as Segment's `userId` with allergies and date of birth as properties, gives Sentry the e-mail and name, puts e-mail, phone and allergies into a JWT, sets the e-mail as a cookie, and builds a "manage booking" URL with the e-mail in the query string.

### Step 1: The privacy report

`bearer scan --report privacy` finds 6 data types: Date of birth, Email Address, Fullname, Health Records, Username and Telephone Number. For each it shows how many places use it and how many rules it fails. Health Records fails one high and two medium rules. Sentry appears as a third party because it is in `package.json`.

### Step 2: The security report

`bearer scan` reports five findings and exits 1: sensitive data in a JWT (high), sensitive data in a log message, sensitive data sent to Segment, no Helmet, and no step to hide the server's identity (all medium).

### Step 3: What Bearer did not flag

The step checks three more lines: `Sentry.setUser` with the e-mail and name, the e-mail cookie, and the e-mail in the manage URL. None has a finding. Bearer knows many libraries and patterns, but not all of them, so its report is a strong start for a privacy review, not the whole review.

### Step 4: The fix

The fixed handler logs a random booking id only, sends Segment an HMAC of the e-mail with a key Segment never sees and no health data, gives Sentry only the booking id with `sendDefaultPii: false`, signs a JWT with just the booking id, drops the cookie, uses the booking id in the manage URL, and adds `helmet()`.

The team's policy fails the build on critical, high and medium findings and reviews low ones by hand. One medium finding remains: the pseudonymous id still derives from personal data and still goes to Segment. It is accepted in `bearer.ignore`, with the author and the DPO's approval ticket. With that, Bearer reports 0 findings at medium or above and exits 0. The one low finding flags any variable in a log line, and here the variable is a random UUID.

### Step 5: The privacy report, after

The privacy report drops from 6 data types in flows to 1: the e-mail, pseudonymised, going to Segment. It stays in the report on purpose, because accepted processing is still processing and belongs in the record.

## Results

- 6 personal data types found, including health data, and 5 security findings.
- 3 flows that need a human review.
- After the fix: 0 findings at medium or above, 1 reviewed low finding, and 1 accepted flow recorded with its approval.
- Privacy and security reports in `out/` as JSON.

## How this makes you safer

- You know which personal data your code handles and where it leaves your system.
- Personal data stops reaching logs, tokens and third-party tools by default.
- Accepted flows are documented with an owner and an approval, which is what an auditor asks for.
- The review effort goes to the flows a tool cannot see.

## Try this next

1. Run `bearer scan app --report dataflow` and look at where each data type appears.
2. Rename `allergies` to `condition` in `patients.js` and `server.js`, scan again, and see the health data disappear from the privacy report.
3. Write a custom Bearer rule that flags `res.cookie(...)` with an e-mail, and run it with `--external-rule-dir`.

## Sources

- [Bearer CLI documentation](https://docs.bearer.com/), [reports](https://docs.bearer.com/explanations/reports/) and [ignoring findings](https://docs.bearer.com/guides/bearer-ignore/).
- [Bearer CLI on GitHub](https://github.com/Bearer/bearer).
- [GDPR Article 30, records of processing activities](https://gdpr-info.eu/art-30-gdpr/).
- [RFC 7519, JSON Web Token](https://www.rfc-editor.org/rfc/rfc7519).
