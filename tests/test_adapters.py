"""Unit tests for external scanner output adapters."""

import json

from somecli.adapters import (
    parse_gitleaks_json,
    parse_semgrep_json,
    parse_trivy_json,
)
from somecli.models import Category, Severity


def test_parse_gitleaks_json() -> None:
    raw = json.dumps(
        [
            {
                "RuleID": "aws-access-token",
                "Description": "AWS Access Token",
                "File": "src/config.py",
                "StartLine": 12,
            }
        ]
    )
    findings = parse_gitleaks_json(raw)
    assert len(findings) == 1
    assert findings[0].rule_id == "EXT-GITLEAKS-aws-access-token"
    assert findings[0].category == Category.SECRET
    assert findings[0].file_path == "src/config.py"
    assert findings[0].line == 12


def test_parse_semgrep_json() -> None:
    raw = json.dumps(
        {
            "results": [
                {
                    "check_id": "python.lang.security.audit.exec-detected",
                    "path": "app.py",
                    "start": {"line": 42},
                    "extra": {
                        "message": "Detected use of exec()",
                        "severity": "ERROR",
                    },
                }
            ]
        }
    )
    findings = parse_semgrep_json(raw)
    assert len(findings) == 1
    assert findings[0].severity == Severity.HIGH
    assert findings[0].category == Category.SAST
    assert findings[0].line == 42


def test_parse_trivy_json() -> None:
    raw = json.dumps(
        {
            "Results": [
                {
                    "Target": "uv.lock",
                    "Vulnerabilities": [
                        {
                            "VulnerabilityID": "CVE-2024-0001",
                            "PkgName": "urllib3",
                            "InstalledVersion": "1.26.0",
                            "FixedVersion": "1.26.18",
                            "Severity": "MEDIUM",
                            "Title": "Cookie leak",
                        }
                    ],
                },
                {
                    "Target": "Dockerfile",
                    "Misconfigurations": [
                        {
                            "ID": "DS002",
                            "Title": "Image user should not be 'root'",
                            "Severity": "HIGH",
                            "Resolution": "Add USER nonroot",
                        }
                    ],
                },
            ]
        }
    )
    findings = parse_trivy_json(raw)
    assert len(findings) == 2
    assert findings[0].category == Category.SCA
    assert findings[0].severity == Severity.MEDIUM
    assert findings[1].category == Category.IAC
    assert findings[1].severity == Severity.HIGH
