from __future__ import annotations

from dataclasses import dataclass

from .models import Severity


@dataclass(frozen=True)
class Rule:
    rule_id: str
    title: str
    severity: Severity
    category: str
    description: str


RULES: tuple[Rule, ...] = (
    Rule(
        "GHA001",
        "Workflow permissions are not declared",
        "medium",
        "GitHub Actions",
        "A workflow without explicit permissions may inherit broader token access than intended.",
    ),
    Rule(
        "GHA002",
        "Workflow or job requests write-all permissions",
        "high",
        "GitHub Actions",
        "write-all gives the workflow token broad write access across repository scopes.",
    ),
    Rule(
        "GHA003",
        "pull_request_target workflow trigger is used",
        "high",
        "GitHub Actions",
        "pull_request_target can expose privileged tokens or secrets to unsafe pull request logic.",
    ),
    Rule(
        "GHA004",
        "Action reference is not pinned to a commit SHA",
        "medium",
        "GitHub Actions",
        "Mutable action tags can change without review and should be pinned for sensitive workflows.",
    ),
    Rule(
        "GHA005",
        "Shell command pipes remote code to an interpreter",
        "medium",
        "GitHub Actions",
        "curl or wget piped into a shell bypasses reviewable dependency pinning.",
    ),
    Rule(
        "SEC001",
        "Private key material may be committed",
        "high",
        "Secrets",
        "Private key blocks should not be stored in source repositories.",
    ),
    Rule(
        "SEC002",
        "Cloud access key may be committed",
        "high",
        "Secrets",
        "Cloud access keys in source control can grant access to production resources.",
    ),
    Rule(
        "SEC003",
        "Token-like assignment may contain a secret",
        "medium",
        "Secrets",
        "Long token, password, or API key assignments deserve manual review.",
    ),
    Rule(
        "OSS001",
        "Security policy is missing",
        "medium",
        "Repository hygiene",
        "Maintainers should publish a SECURITY.md with vulnerability reporting instructions.",
    ),
    Rule(
        "OSS002",
        "License file is missing",
        "medium",
        "Repository hygiene",
        "A license file clarifies how others may use and contribute to the project.",
    ),
    Rule(
        "OSS003",
        "Changelog is missing",
        "low",
        "Release hygiene",
        "A changelog helps users evaluate upgrades and security-relevant changes.",
    ),
    Rule(
        "OSS004",
        "Issue templates are missing",
        "low",
        "Contributor workflow",
        "Issue templates help maintainers collect useful reports and reduce triage load.",
    ),
    Rule(
        "OSS005",
        "Contributing guide is missing",
        "low",
        "Contributor workflow",
        "A contributing guide sets expectations for community patches and review.",
    ),
)


RULES_BY_ID = {rule.rule_id: rule for rule in RULES}
