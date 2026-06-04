from __future__ import annotations

from pathlib import Path

from repo_risk_radar.models import Finding


def scan_repository_hygiene(root: Path) -> list[Finding]:
    findings: list[Finding] = []

    if not _exists_any(root, ["SECURITY.md", ".github/SECURITY.md", "docs/SECURITY.md"]):
        findings.append(
            Finding(
                rule_id="OSS001",
                title="Security policy is missing",
                severity="medium",
                message="No SECURITY.md file was found.",
                recommendation="Add SECURITY.md with supported versions and a private vulnerability reporting path.",
            )
        )

    if not _exists_any(root, ["LICENSE", "LICENSE.md", "COPYING"]):
        findings.append(
            Finding(
                rule_id="OSS002",
                title="License file is missing",
                severity="medium",
                message="No common license file was found.",
                recommendation="Add a license file so users and contributors understand reuse terms.",
            )
        )

    if not _exists_any(root, ["CHANGELOG.md", "CHANGES.md", "RELEASES.md", "docs/CHANGELOG.md"]):
        findings.append(
            Finding(
                rule_id="OSS003",
                title="Changelog is missing",
                severity="low",
                message="No changelog or release notes file was found.",
                recommendation="Add a changelog so users can evaluate upgrades and security-relevant fixes.",
            )
        )

    if not (root / ".github" / "ISSUE_TEMPLATE").exists():
        findings.append(
            Finding(
                rule_id="OSS004",
                title="Issue templates are missing",
                severity="low",
                message="No GitHub issue template directory was found.",
                recommendation="Add issue templates for bugs, feature requests, and security rule reports.",
            )
        )

    if not _exists_any(root, ["CONTRIBUTING.md", ".github/CONTRIBUTING.md", "docs/CONTRIBUTING.md"]):
        findings.append(
            Finding(
                rule_id="OSS005",
                title="Contributing guide is missing",
                severity="low",
                message="No contributing guide was found.",
                recommendation="Add CONTRIBUTING.md with setup, testing, and review expectations.",
            )
        )

    return findings


def _exists_any(root: Path, candidates: list[str]) -> bool:
    return any((root / candidate).exists() for candidate in candidates)
