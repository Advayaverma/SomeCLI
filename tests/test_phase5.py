"""Unit tests for Phase 5: SARIF 2.1.0, .somecli.toml config, and inline suppressions."""

import json
from pathlib import Path

from typer.testing import CliRunner

from somecli.cli import app
from somecli.config import filter_findings, load_config
from somecli.models import Category, Finding, RepoProfile, ScanResult, Severity
from somecli.sarif import to_sarif

runner = CliRunner()


def test_to_sarif_produces_valid_2_1_0_structure() -> None:
    profile = RepoProfile(root="/tmp/demo", total_files=1, total_dirs=0)
    finding = Finding(
        rule_id="SC-SAST-001",
        title="Dangerous code or shell execution",
        severity=Severity.HIGH,
        category=Category.SAST,
        message="Use of eval() can lead to arbitrary code execution.",
        file_path="app.py",
        line=10,
        cwe_id="CWE-78",
    )
    sarif_raw = to_sarif(ScanResult(profile=profile, findings=[finding]))
    doc = json.loads(sarif_raw)

    assert doc["version"] == "2.1.0"
    run = doc["runs"][0]
    assert run["tool"]["driver"]["name"] == "someCLI"
    assert run["tool"]["driver"]["rules"][0]["id"] == "SC-SAST-001"
    assert run["results"][0]["level"] == "error"
    assert run["results"][0]["locations"][0]["physicalLocation"]["region"]["startLine"] == 10


def test_config_and_inline_suppression_filter_findings(tmp_path: Path) -> None:
    (tmp_path / ".somecli.toml").write_text(
        'ignore_rules = ["SC-HYG-004"]\nexclude_paths = ["ignored/*"]\nfail_on = "medium"\n',
        encoding="utf-8",
    )
    (tmp_path / "app.py").write_text(
        "eval('x')  # somecli: ignore SC-SAST-001\n",
        encoding="utf-8",
    )

    config = load_config(tmp_path)
    assert config.fail_on == Severity.MEDIUM

    findings = [
        Finding(
            rule_id="SC-HYG-004",
            title="Missing SECURITY.md",
            severity=Severity.LOW,
            category=Category.HYGIENE,
            message="Missing SECURITY.md",
        ),
        Finding(
            rule_id="SC-SAST-001",
            title="Dangerous execution",
            severity=Severity.HIGH,
            category=Category.SAST,
            message="eval()",
            file_path="ignored/demo.py",
            line=1,
        ),
        Finding(
            rule_id="SC-SAST-001",
            title="Dangerous execution",
            severity=Severity.HIGH,
            category=Category.SAST,
            message="eval()",
            file_path="app.py",
            line=1,
        ),
    ]

    assert filter_findings(findings, config, tmp_path) == []


def test_cli_sarif_output(tmp_path: Path) -> None:
    (tmp_path / "main.py").write_text("print('hi')\n", encoding="utf-8")
    result = runner.invoke(app, ["scan", str(tmp_path), "--format", "sarif", "--offline"])

    assert result.exit_code == 0
    doc = json.loads(result.stdout)
    assert doc["version"] == "2.1.0"
    assert len(doc["runs"][0]["results"]) > 0
