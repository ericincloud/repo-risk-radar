from __future__ import annotations

import json
from collections import Counter
from pathlib import Path

from rich.console import Console
from rich.table import Table

from .models import Finding
from .rules import RULES


def findings_json(root: Path, findings: list[Finding]) -> str:
    payload = {
        "path": str(root),
        "findings": [finding.to_dict() for finding in findings],
        "summary": dict(Counter(finding.severity for finding in findings)),
    }
    return json.dumps(payload, indent=2, sort_keys=True)


def print_findings(root: Path, findings: list[Finding], console: Console | None = None) -> None:
    console = console or Console()
    console.print(f"[bold]repo-risk-radar[/bold] scan: {root}")

    if not findings:
        console.print("[green]No findings detected.[/green]")
        return

    counts = Counter(finding.severity for finding in findings)
    console.print(
        "Findings: "
        + ", ".join(f"{severity}={count}" for severity, count in sorted(counts.items()))
    )

    table = Table(show_header=True, header_style="bold")
    table.add_column("Severity", no_wrap=True)
    table.add_column("Rule", no_wrap=True)
    table.add_column("Location")
    table.add_column("Finding")
    table.add_column("Suggested fix")

    for finding in findings:
        location = finding.path or "-"
        if finding.line is not None:
            location = f"{location}:{finding.line}"
        table.add_row(
            finding.severity.upper(),
            finding.rule_id,
            location,
            finding.message,
            finding.recommendation,
        )

    console.print(table)


def print_rules(console: Console | None = None) -> None:
    console = console or Console()
    table = Table(show_header=True, header_style="bold")
    table.add_column("Rule", no_wrap=True)
    table.add_column("Severity", no_wrap=True)
    table.add_column("Category")
    table.add_column("Description")

    for rule in RULES:
        table.add_row(rule.rule_id, rule.severity.upper(), rule.category, rule.description)

    console.print(table)
