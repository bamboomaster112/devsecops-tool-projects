#!/usr/bin/env python3
"""Write a synthetic day of AWS CloudTrail logs, with an intrusion hidden in it.

    make_trail.py <out-dir>

The account (123456789012), the names and the IP addresses are fake. The IPs come from the
ranges reserved for documentation (RFC 5737), so they can never belong to anyone. The files
use CloudTrail's real layout ({"Records": [...]}, gzip) so Falco's cloudtrail plugin reads
them exactly like logs downloaded from S3.
"""
from __future__ import annotations

import gzip
import json
import sys
import uuid
from pathlib import Path

ACCOUNT = "123456789012"
OFFICE_IP = "198.51.100.10"      # the company's office NAT address
ATTACKER_IP = "203.0.113.50"     # somewhere else entirely


def event(time: str,  # "YYYY-MM-DDTHH:MM:SS" (UTC)
          name: str, source: str, identity: dict, ip: str, *,
          readonly: bool = False, request: dict | None = None,
          response: dict | None = None, extra: dict | None = None,
          event_type: str = "AwsApiCall") -> dict:
    rec = {
        "eventVersion": "1.09",
        "userIdentity": {"accountId": ACCOUNT, **identity},
        "eventTime": f"{time}Z",
        "eventSource": source,
        "eventName": name,
        "awsRegion": "ap-south-1",
        "sourceIPAddress": ip,
        "userAgent": "aws-cli/2.17.0 Python/3.12 Linux/6.8" if event_type == "AwsApiCall" else "Mozilla/5.0",
        "requestParameters": request,
        "responseElements": response,
        "eventID": str(uuid.uuid5(uuid.NAMESPACE_URL, f"{time}-{name}-{ip}")),
        "readOnly": readonly,
        "eventType": event_type,
        "managementEvent": True,
        "recipientAccountId": ACCOUNT,
        "eventCategory": "Management",
    }
    if extra:
        rec["additionalEventData"] = extra
    return rec


ROOT = {"type": "Root", "principalId": ACCOUNT, "arn": f"arn:aws:iam::{ACCOUNT}:root"}
ASHA = {"type": "IAMUser", "principalId": "AIDAEXAMPLEASHA00001", "userName": "asha",
        "arn": f"arn:aws:iam::{ACCOUNT}:user/asha"}
RAVI = {"type": "IAMUser", "principalId": "AIDAEXAMPLERAVI00002", "userName": "ravi",
        "arn": f"arn:aws:iam::{ACCOUNT}:user/ravi"}


def sg_rule(cidr: str, port: int = 22) -> dict:
    return {"groupId": "sg-0a1b2c3d4e5f60718", "ipPermissions": {"items": [{
        "ipProtocol": "tcp", "fromPort": port, "toPort": port,
        "ipRanges": {"items": [{"cidrIp": cidr}]}}]}}


# Ordinary work: none of this should raise an alert.
DAYTIME = [
    event("2026-12-16T09:02:11", "ConsoleLogin", "signin.amazonaws.com", ASHA, OFFICE_IP, event_type="AwsConsoleSignIn",
          response={"ConsoleLogin": "Success"}, extra={"MFAUsed": "Yes", "LoginTo": "https://console.aws.amazon.com"}),
    event("2026-12-16T09:05:40", "DescribeInstances", "ec2.amazonaws.com", ASHA, OFFICE_IP, readonly=True),
    event("2026-12-16T09:30:02", "GetSecretValue", "secretsmanager.amazonaws.com", RAVI, OFFICE_IP, readonly=True,
          request={"secretId": "prod/orders/db"}),
    event("2026-12-16T10:14:55", "PutBucketAcl", "s3.amazonaws.com", RAVI, OFFICE_IP,
          request={"bucketName": "kbx-build-cache", "x-amz-acl": ["private"]}),
    event("2026-12-16T11:47:21", "AuthorizeSecurityGroupIngress", "ec2.amazonaws.com", ASHA, OFFICE_IP,
          request=sg_rule("10.20.0.0/16")),
    event("2026-12-16T15:20:09", "ListBuckets", "s3.amazonaws.com", RAVI, OFFICE_IP, readonly=True),
]

# 02:10 the next night: someone with the root password, from somewhere new.
NIGHT = [
    event("2026-12-17T02:10:03", "ConsoleLogin", "signin.amazonaws.com", ROOT, ATTACKER_IP, event_type="AwsConsoleSignIn",
          response={"ConsoleLogin": "Success"}, extra={"MFAUsed": "No", "LoginTo": "https://console.aws.amazon.com"}),
    event("2026-12-17T02:10:41", "DescribeInstances", "ec2.amazonaws.com", ROOT, ATTACKER_IP, readonly=True),
    event("2026-12-17T02:11:17", "CreateAccessKey", "iam.amazonaws.com", ROOT, ATTACKER_IP,
          request={"userName": "backup-svc"}),
    event("2026-12-17T02:11:58", "GetSecretValue", "secretsmanager.amazonaws.com", ROOT, ATTACKER_IP, readonly=True,
          request={"secretId": "prod/orders/db"}),
    event("2026-12-17T02:12:30", "PutBucketAcl", "s3.amazonaws.com", ROOT, ATTACKER_IP,
          request={"bucketName": "kbx-customer-reports", "x-amz-acl": ["public-read"]}),
    event("2026-12-17T02:13:02", "AuthorizeSecurityGroupIngress", "ec2.amazonaws.com", ROOT, ATTACKER_IP,
          request=sg_rule("0.0.0.0/0")),
    event("2026-12-17T02:14:45", "StopLogging", "cloudtrail.amazonaws.com", ROOT, ATTACKER_IP,
          request={"name": f"arn:aws:cloudtrail:ap-south-1:{ACCOUNT}:trail/org-trail"}),
]


def write(path: Path, records: list[dict]) -> None:
    with gzip.open(path, "wt", encoding="utf-8") as fh:
        json.dump({"Records": records}, fh)


def main(argv: list[str]) -> int:
    out = Path(argv[1]) if len(argv) > 1 else Path("logs")
    out.mkdir(parents=True, exist_ok=True)
    prefix = f"{ACCOUNT}_CloudTrail_ap-south-1_"
    write(out / f"{prefix}20261216T0900Z_day.json.gz", DAYTIME)
    write(out / f"{prefix}20261217T0210Z_night.json.gz", NIGHT)
    print(f"    wrote {len(DAYTIME)} daytime and {len(NIGHT)} night-time events to {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
