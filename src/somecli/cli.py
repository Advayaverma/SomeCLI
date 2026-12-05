"""Typer CLI entry point for someCLI."""

from enum import StrEnum
from pathlib import Path
from typing import Annotated

import typer
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from somecli import __version__
from somecli.adapters import run_external_adapters
from somecli.analyzers import (
    analyze_hygiene,
    analyze_iac,
    analyze_sast,
    analyze_sca,
    analyze_secrets,
    analyze_structure,
)
from somecli.config import filter_findings, load_config
from somecli.models import ScanResult, Severity
from somecli.rules import get_rule
from somecli.sarif import to_sarif
from somecli.walker import walk_repository

app = typer.Typer(
    name="somecli",
    help="Inspect repository structure and detect SWE and security discrepancies.",
    no_args_is_help=True,
)

stdout_console = Console()
stderr_console = Console(stderr=True)

_SEVERITY_STYLES: dict[Severity, str] = {
    Severity.CRITICAL: "bold red",
    Severity.HIGH: "red",
    Severity.MEDIUM: "yellow",
    Severity.LOW: "cyan",
    Severity.INFO: "dim",
}


class OutputFormat(StrEnum):
    """Supported CLI output formats."""

    TEXT = "text"
    JSON = "json"
    SARIF = "sarif"


def _version_callback(value: bool) -> None:
    if value:
        typer.echo(f"somecli {__version__}")
        raise typer.Exit(code=0)


@app.callback()
def main(
    version: Annotated[
        bool,
        typer.Option(
            "--version",
            "-V",
            help="Show the someCLI version and exit.",
            callback=_version_callback,
            is_eager=True,
        ),
    ] = False,
) -> None:
    """someCLI root."""


def _render_text_report(result: ScanResult) -> None:
    """Render a human-readable repository summary and findings table to stdout."""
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

    if not result.findings:
        return

    findings_table = Table(title="Discrepancies & Findings")
    findings_table.add_column("Severity", no_wrap=True)
    findings_table.add_column("Rule ID", style="bold", no_wrap=True)
    findings_table.add_column("Location", style="dim")
    findings_table.add_column("Message")

    for finding in result.findings:
        style = _SEVERITY_STYLES[finding.severity]
        location = finding.file_path or "<repo>"
        if finding.file_path and finding.line is not None:
            location = f"{finding.file_path}:{finding.line}"
        findings_table.add_row(
            f"[{style}]{finding.severity.upper()}[/{style}]",
            finding.rule_id,
            location,
            finding.message,
        )

    stdout_console.print(findings_table)


@app.command()
def scan(
    path: Annotated[
        Path,
        typer.Argument(help="Path to the repository to scan."),
    ] = Path("."),
    output_format: Annotated[
        OutputFormat,
        typer.Option("--format", "-f", help="Output format (text, json, or sarif)."),
    ] = OutputFormat.TEXT,
    fail_on: Annotated[
        Severity | None,
        typer.Option(
            "--fail-on",
            help="Exit with code 1 if findings meet or exceed this severity (default: high).",
        ),
    ] = None,
    offline: Annotated[
        bool,
        typer.Option(
            "--offline",
            help="Skip network-based OSV.dev vulnerability lookups.",
        ),
    ] = False,
    include_external: Annotated[
        bool,
        typer.Option(
            "--include-external",
            help="Run detected external scanners (gitleaks, semgrep, trivy) if installed.",
        ),
    ] = False,
) -> None:
    """Scan a repository for structural, SWE, and security discrepancies."""
    try:
        profile = walk_repository(path)
    except (NotADirectoryError, OSError) as exc:
        stderr_console.print(f"[red]Error:[/red] {exc}")
        raise typer.Exit(code=2) from exc

    config = load_config(path)
    effective_fail_on = fail_on or config.fail_on or Severity.HIGH

    raw_findings = [
        *analyze_hygiene(profile),
        *analyze_structure(profile, path),
        *analyze_secrets(profile, path),
        *analyze_sast(profile, path),
        *analyze_iac(profile, path),
        *analyze_sca(profile, path, offline=offline),
    ]
    if include_external:
        raw_findings.extend(run_external_adapters(path))
    filtered = filter_findings(raw_findings, config, path)
    unsorted_result = ScanResult(profile=profile, findings=filtered)
    result = ScanResult(profile=profile, findings=unsorted_result.sorted_findings())

    if output_format == OutputFormat.JSON:
        typer.echo(result.model_dump_json(indent=2))
    elif output_format == OutputFormat.SARIF:
        typer.echo(to_sarif(result))
    else:
        _render_text_report(result)

    if result.has_findings_at_or_above(effective_fail_on):
        raise typer.Exit(code=1)


@app.command()
def explain(
    rule_id: Annotated[str, typer.Argument(help="Rule ID to explain (e.g. SC-HYG-001).")],
) -> None:
    """Display documentation and remediation guidance for a rule ID."""
    spec = get_rule(rule_id)
    if spec is None:
        stderr_console.print(f"[yellow]Unknown rule ID:[/yellow] {rule_id}")
        raise typer.Exit(code=2)

    lines = [
        f"[bold]Title:[/bold] {spec.title}",
        f"[bold]Severity:[/bold] {spec.severity.upper()}",
        f"[bold]Category:[/bold] {spec.category.value}",
    ]
    if spec.cwe_id is not None:
        lines.append(f"[bold]CWE:[/bold] {spec.cwe_id}")
    lines.extend(
        [
            "",
            f"[bold]Description:[/bold] {spec.description}",
            f"[bold]Remediation:[/bold] {spec.remediation}",
        ]
    )
    stdout_console.print(Panel("\n".join(lines), title=spec.rule_id, expand=False))
