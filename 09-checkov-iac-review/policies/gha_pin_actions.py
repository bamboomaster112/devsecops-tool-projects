"""Custom Checkov check: third-party actions must be pinned to a full commit SHA.

A tag such as @v4 can be moved to different code at any time. On 19 March 2026 attackers
force-pushed 75 of 76 version tags of aquasecurity/trivy-action to malicious commits;
workflows pinned to a commit SHA kept running the code they had reviewed.
"""
from __future__ import annotations

import re
from typing import Any

from checkov.common.models.enums import CheckResult
from checkov.github_actions.checks.base_github_action_check import BaseGithubActionsCheck
from checkov.yaml_doc.enums import BlockType

FULL_SHA = re.compile(r"@[0-9a-f]{40}$")


class PinActionsBySha(BaseGithubActionsCheck):
    def __init__(self) -> None:
        super().__init__(
            name="Ensure actions are pinned to a full commit SHA, not a tag or branch",
            id="CKV_KBX_102",
            block_type=BlockType.ARRAY,
            supported_entities=("jobs", "jobs.*.steps[]"),
        )

    def scan_conf(self, conf: dict[str, Any]) -> tuple[CheckResult, dict[str, Any]]:
        if not isinstance(conf, dict) or "uses" not in conf:
            return CheckResult.PASSED, conf
        uses = str(conf["uses"])
        if uses.startswith(("./", "docker://")) or FULL_SHA.search(uses):
            return CheckResult.PASSED, conf
        return CheckResult.FAILED, conf


check = PinActionsBySha()
