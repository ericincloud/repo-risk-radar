from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import Annotated

from rich.console import Console

from .formatters import findings_json, print_findings, print_rules
from .scanner import scan_repository

try:
    import typer
except ImportError:  # pragma: no cover - exercised in environments without Typer.
    typer = None

console = Console()
error_console = Console(stderr=True)


if typer is not None:
    app = typer.Typer(
        help="Scan repositories for practical security risks that affect OSS maintainers.",
        no_args_is_help=True,
    )

    @app.command()
    def scan(
        path: Annotated[Path, typer.Argument(help="Repository path to scan.")],
        output_format: Annotated[
            str,
            typer.Option("--format", "-f", help="Output format: text or json."),
        ] = "text",
    ) -> None:
        _scan_command(path, output_format)

    @app.command()
    def rules() -> None:
        print_rules(console)

else:
    app = None


def main(argv: list[str] | None = None) -> None:
    if typer is not None and argv is None:
        app()
        return
    _argparse_main(sys.argv[1:] if argv is None else argv)


def _argparse_main(argv: list[str]) -> None:
    parser = argparse.ArgumentParser(
        prog="repo-risk-radar",
        description="Scan repositories for practical OSS security risks.",
    )
    subcommands = parser.add_subparsers(dest="command", required=True)

    scan_parser = subcommands.add_parser("scan", help="Scan a repository path.")
    scan_parser.add_argument("path", type=Path)
    scan_parser.add_argument("--format", "-f", default="text", choices=["text", "json"])

    subcommands.add_parser("rules", help="List available scanner rules.")

    args = parser.parse_args(argv)
    if args.command == "scan":
        _scan_command(args.path, args.format)
    elif args.command == "rules":
        print_rules(console)


def _scan_command(path: Path, output_format: str) -> None:
    if output_format not in {"text", "json"}:
        raise SystemExit("Unsupported format. Use 'text' or 'json'.")

    try:
        findings = scan_repository(path)
    except (FileNotFoundError, NotADirectoryError) as exc:
        error_console.print(f"[red]{exc}[/red]")
        raise SystemExit(2) from exc

    root = path.expanduser().resolve()
    if output_format == "json":
        print(findings_json(root, findings))
    else:
        print_findings(root, findings, console)
