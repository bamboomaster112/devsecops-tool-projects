"""Custom Checkov check: a workflow step checks out the pull request's own code.

Combined with the pull_request_target trigger (which runs with the base repository's
secrets and a write token), this is the "pwn request" pattern: any fork can run code in
your pipeline. In March 2026 the Trivy supply-chain compromise started with a
pull_request_target workflow being abused to steal a token.
"""
from __future__ import annotations

from typing import Any

from checkov.common.models.enums import CheckResult
from checkov.github_actions.checks.base_github_action_check import BaseGithubActionsCheck
from checkov.yaml_doc.enums import BlockType


class UntrustedCheckout(BaseGithubActionsCheck):
    def __init__(self) -> None:
        super().__init__(
            name="Ensure workflows do not check out pull request code (pwn request risk)",
            id="CKV_KBX_101",
            block_type=BlockType.ARRAY,
            supported_entities=("jobs", "jobs.*.steps[]"),
        )

    def scan_conf(self, conf: dict[str, Any]) -> tuple[CheckResult, dict[str, Any]]:
        if not isinstance(conf, dict) or not str(conf.get("uses", "")).startswith("actions/checkout"):
            return CheckResult.PASSED, conf
        ref = str((conf.get("with") or {}).get("ref", ""))
        if "github.event.pull_request.head" in ref or "github.head_ref" in ref:
            return CheckResult.FAILED, conf
        return CheckResult.PASSED, conf


check = UntrustedCheckout()
