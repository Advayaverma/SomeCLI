"""Unit tests for the RepoGuard Typer CLI."""

import json
from pathlib import Path

from typer.testing import CliRunner

from repoguard import __version__
from repoguard.cli import app

runner = CliRunner()


def test_cli_version() -> None:
    result = runner.invoke(app, ["--version"])
    assert result.exit_code == 0
    assert f"repoguard {__version__}" in result.stdout


def test_cli_scan_json(tmp_path: Path) -> None:
    (tmp_path / "main.py").write_text("print('ok')\n", encoding="utf-8")
    result = runner.invoke(app, ["scan", str(tmp_path), "--format", "json"])

    assert result.exit_code == 0
    payload = json.loads(result.stdout)
    assert payload["profile"]["total_files"] == 1
    assert payload["profile"]["languages"] == {"Python": 1}
    assert payload["findings"] == []


def test_cli_scan_invalid_path(tmp_path: Path) -> None:
    missing = tmp_path / "does_not_exist"
    result = runner.invoke(app, ["scan", str(missing)])
    assert result.exit_code == 2


def test_cli_explain_unknown_rule() -> None:
    result = runner.invoke(app, ["explain", "RG-UNKNOWN-999"])
    assert result.exit_code == 2
