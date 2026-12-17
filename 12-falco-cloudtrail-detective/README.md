# 12 · Falco: the CloudTrail detective

> Falco is famous for watching Linux system calls. Its plugin system lets the same rule
> engine read other event streams. Here it reads a day of AWS CloudTrail logs and rebuilds a
> five-minute intrusion: six alerts, one per attacker step, and zero alerts for normal work.

**Tool:** Falco 0.45.2 with the cloudtrail and json plugins · **Time:** 25 minutes · **Run:** `./12-falco-cloudtrail-detective/run.sh`

## Did you know?

- Falco was created by **Sysdig in 2016**, joined the CNCF sandbox in 2018 as its first
  runtime security project, and **graduated on 29 February 2024**.
- The **plugin system** (2021) added event sources beyond system calls, starting with AWS
  CloudTrail. Rules for those sources use the same syntax as syscall rules.
- `falcoctl`, which installs the plugins in `setup/install-extras.sh`, verifies each plugin's
  signature before installing it.

## The idea

`make_trail.py` writes CloudTrail files in the real format (`{"Records": [...]}`, gzipped),
for a fake account with IPs from the ranges reserved for documentation:

| Time (UTC) | Event | Alert |
|---|---|---|
| day 1, 09:02 to 15:20 | six normal events from the office IP | none |
| day 2, 02:10 | root console login, **MFA: No**, from a new IP | CRITICAL |
| 02:10 | DescribeInstances | none (reading is normal) |
| 02:11 | CreateAccessKey for `backup-svc` | WARNING |
| 02:11 | GetSecretValue from outside the office | ERROR |
| 02:12 | PutBucketAcl `public-read` on the customer reports bucket | CRITICAL |
| 02:13 | security group opened to 0.0.0.0/0 on port 22 | ERROR |
| 02:14 | StopLogging on the org trail | CRITICAL |

`rules/kbx_cloudtrail_rules.yaml` uses `ct.*` fields from the cloudtrail plugin and
`json.value[/path]` from the json plugin to read any part of a record.

This Falco runs with `engine.kind: nodriver`, no privileges and no network: it reads files
and exits. It cannot interfere with the KodeBox platform's own Falco.

## How this makes you safer

- The most damaging cloud moves (persistence, exposure, covering tracks) become alerts.
- Rules target changes, not reads, so alerts stay few and worth waking up for.
- The same approach works on your real trail: point the plugin at an S3 bucket or SQS queue.

## Run it

```bash
./12-falco-cloudtrail-detective/run.sh
jq . 12-falco-cloudtrail-detective/out/alerts.clean.jsonl | less
```

## Try this next

1. Add a rule for `DeleteBucketPolicy` or `PutBucketPolicy` with a `"Principal": "*"`.
2. Add a daytime event that should alert (for example a login without MFA by `asha`) and
   check that exactly one more alert appears.
3. Load the official ruleset too: `falcoctl artifact install cloudtrail-rules`.

## Sources

- [CNCF: Falco graduation](https://cncf.io/announcements/2024/02/29/cloud-native-computing-foundation-announces-falco-graduation) and [Sysdig press release](https://www.sysdig.com/press-releases/sysdig-falco-graduates-cncf)
- [Sysdig: Falco adds AWS cloud security monitoring (plugins, 2021)](https://sysdig.com/press-releases/falco-open-source-adds-aws-cloud-security-monitoring)
- [Falco docs: CloudTrail events](https://v0-33.falco.org/docs/event-sources/cloudtrail/)
- [RFC 5737: IPv4 address blocks reserved for documentation](https://www.rfc-editor.org/rfc/rfc5737)
