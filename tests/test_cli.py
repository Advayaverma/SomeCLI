"""Unit tests for the someCLI Typer CLI."""

import json
from pathlib import Path

from typer.testing import CliRunner

from somecli import __version__
from somecli.cli import app

runner = CliRunner()


def test_cli_version() -> None:
    result = runner.invoke(app, ["--version"])
    assert result.exit_code == 0
    assert f"somecli {__version__}" in result.stdout


def test_cli_scan_json_with_findings_and_fail_on(tmp_path: Path) -> None:
    (tmp_path / "main.py").write_text("print('ok')\n", encoding="utf-8")

    # Default --fail-on is high; hygiene/structure findings here are medium/low -> exit 0
    result = runner.invoke(app, ["scan", str(tmp_path), "--format", "json"])
    assert result.exit_code == 0
    payload = json.loads(result.stdout)
    assert payload["profile"]["total_files"] == 1
    assert payload["profile"]["languages"] == {"Python": 1}
    assert len(payload["findings"]) > 0

    # With --fail-on medium -> exit 1
    fail_result = runner.invoke(
        app,
        ["scan", str(tmp_path), "--format", "json", "--fail-on", "medium"],
    )
    assert fail_result.exit_code == 1


def test_cli_scan_invalid_path(tmp_path: Path) -> None:
    missing = tmp_path / "does_not_exist"
    result = runner.invoke(app, ["scan", str(missing)])
    assert result.exit_code == 2


def test_cli_explain_known_and_unknown_rule() -> None:
    ok_result = runner.invoke(app, ["explain", "SC-HYG-001"])
    assert ok_result.exit_code == 0
    assert "Missing README" in ok_result.stdout

    bad_result = runner.invoke(app, ["explain", "SC-UNKNOWN-999"])
    assert bad_result.exit_code == 2
