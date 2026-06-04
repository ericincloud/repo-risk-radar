from __future__ import annotations

from pathlib import Path

from .models import Finding, SEVERITY_ORDER
from .scanners.actions import scan_github_actions
from .scanners.repository import scan_repository_hygiene
from .scanners.secrets import scan_for_secrets


def scan_repository(path: str | Path) -> list[Finding]:
    root = Path(path).expanduser().resolve()
    if not root.exists():
        raise FileNotFoundError(f"Repository path does not exist: {root}")
    if not root.is_dir():
        raise NotADirectoryError(f"Repository path is not a directory: {root}")

    findings: list[Finding] = []
    findings.extend(scan_github_actions(root))
    findings.extend(scan_for_secrets(root))
    findings.extend(scan_repository_hygiene(root))
    return sorted(
        findings,
        key=lambda item: (
            SEVERITY_ORDER[item.severity],
            item.path or "",
            item.line or 0,
            item.rule_id,
        ),
    )
