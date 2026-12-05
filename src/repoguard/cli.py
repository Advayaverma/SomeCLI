"""Typer CLI entry point for RepoGuard."""

from enum import StrEnum
from pathlib import Path
from typing import Annotated

import typer
from rich.console import Console
from rich.table import Table

from repoguard import __version__
from repoguard.models import ScanResult, Severity
from repoguard.walker import walk_repository

app = typer.Typer(
    name="repoguard",
    help="Inspect repository structure and detect SWE and security discrepancies.",
    no_args_is_help=True,
)

stdout_console = Console()
stderr_console = Console(stderr=True)


class OutputFormat(StrEnum):
    """Supported CLI output formats."""

    TEXT = "text"
    JSON = "json"


def _version_callback(value: bool) -> None:
    if value:
        typer.echo(f"repoguard {__version__}")
        raise typer.Exit(code=0)


@app.callback()
def main(
    version: Annotated[
        bool,
        typer.Option(
            "--version",
            "-V",
            help="Show the RepoGuard version and exit.",
            callback=_version_callback,
            is_eager=True,
        ),
    ] = False,
) -> None:
    """RepoGuard CLI root."""


def _render_text_report(result: ScanResult) -> None:
    """Render a human-readable repository summary to stdout."""
    profile = result.profile
    table = Table(title=f"Repository Profile: {profile.root}")
    table.add_column("Metric", style="cyan", no_wrap=True)
    table.add_column("Value", style="white")

    table.add_row("Total Files", str(profile.total_files))
    table.add_row("Total Directories", str(profile.total_dirs))
    table.add_row("Git Initialized", "Yes" if profile.has_git else "No")
    table.add_row("CI Configured", "Yes" if profile.has_ci else "No")
    table.add_row(
        "Languages",
        ", ".join(f"{lang} ({count})" for lang, count in profile.languages.items()) or "None",
    )
    table.add_row("Manifests", ", ".join(profile.manifests) or "None")
    table.add_row("Lockfiles", ", ".join(profile.lockfiles) or "None")
    table.add_row("Findings", str(len(result.findings)))

    stdout_console.print(table)


@app.command()
def scan(
    path: Annotated[
        Path,
        typer.Argument(help="Path to the repository to scan."),
    ] = Path("."),
    output_format: Annotated[
        OutputFormat,
        typer.Option("--format", "-f", help="Output format (text or json)."),
    ] = OutputFormat.TEXT,
    fail_on: Annotated[
        Severity,
        typer.Option(
            "--fail-on",
            help="Exit with code 1 if findings meet or exceed this severity.",
        ),
    ] = Severity.HIGH,
) -> None:
    """Scan a repository for structural, SWE, and security discrepancies."""
    try:
        profile = walk_repository(path)
    except (NotADirectoryError, OSError) as exc:
        stderr_console.print(f"[red]Error:[/red] {exc}")
        raise typer.Exit(code=2) from exc

    result = ScanResult(profile=profile, findings=[])

    if output_format == OutputFormat.JSON:
        typer.echo(result.model_dump_json(indent=2))
    else:
        _render_text_report(result)

    if result.has_findings_at_or_above(fail_on):
        raise typer.Exit(code=1)


@app.command()
def explain(
    rule_id: Annotated[str, typer.Argument(help="Rule ID to explain (e.g. RG-HYG-001).")],
) -> None:
    """Display documentation and remediation guidance for a rule ID."""
    stderr_console.print(f"[yellow]Unknown rule ID:[/yellow] {rule_id}")
    raise typer.Exit(code=2)
