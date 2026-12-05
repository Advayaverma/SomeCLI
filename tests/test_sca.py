"""Unit tests for lockfile parsing and OSV.dev SCA analyzer."""

import json
from pathlib import Path

import httpx

from somecli.analyzers.sca import analyze_sca, extract_packages
from somecli.models import Severity
from somecli.walker import walk_repository


def test_extract_packages_from_supported_lockfiles(tmp_path: Path) -> None:
    (tmp_path / "requirements.txt").write_text("requests==2.31.0\n# comment\n", encoding="utf-8")
    (tmp_path / "uv.lock").write_text(
        '[[package]]\nname = "typer"\nversion = "0.12.0"\n',
        encoding="utf-8",
    )
    (tmp_path / "package-lock.json").write_text(
        json.dumps(
            {"packages": {"": {"version": "1.0.0"}, "node_modules/lodash": {"version": "4.17.21"}}}
        ),
        encoding="utf-8",
    )
    (tmp_path / "Cargo.lock").write_text(
        '[[package]]\nname = "serde"\nversion = "1.0.197"\n',
        encoding="utf-8",
    )
    (tmp_path / "go.sum").write_text(
        "github.com/gin-gonic/gin v1.9.1 h1:abc\n",
        encoding="utf-8",
    )

    profile = walk_repository(tmp_path)
    pkgs = extract_packages(profile, tmp_path)
    tuples = {(p.ecosystem, p.name, p.version) for p in pkgs}

    assert ("PyPI", "requests", "2.31.0") in tuples
    assert ("PyPI", "typer", "0.12.0") in tuples
    assert ("npm", "lodash", "4.17.21") in tuples
    assert ("crates.io", "serde", "1.0.197") in tuples
    assert ("Go", "github.com/gin-gonic/gin", "1.9.1") in tuples


def test_analyze_sca_offline_skips_network(tmp_path: Path) -> None:
    (tmp_path / "requirements.txt").write_text("requests==2.31.0\n", encoding="utf-8")
    profile = walk_repository(tmp_path)
    assert analyze_sca(profile, tmp_path, offline=True) == []


def test_analyze_sca_with_mocked_osv_response(tmp_path: Path) -> None:
    (tmp_path / "requirements.txt").write_text("lodash==4.17.20\n", encoding="utf-8")
    profile = walk_repository(tmp_path)

    def handler(request: httpx.Request) -> httpx.Response:
        assert str(request.url) == "https://api.osv.dev/v1/querybatch"
        return httpx.Response(
            200,
            json={
                "results": [
                    {
                        "vulns": [
                            {
                                "id": "GHSA-xxxx-yyyy",
                                "summary": "Prototype pollution",
                                "database_specific": {"severity": "CRITICAL"},
                            }
                        ]
                    }
                ]
            },
        )

    transport = httpx.MockTransport(handler)
    with httpx.Client(transport=transport) as client:
        findings = analyze_sca(profile, tmp_path, client=client)

    assert len(findings) == 1
    assert findings[0].rule_id == "SC-SCA-001"
    assert findings[0].severity == Severity.CRITICAL
    assert "GHSA-xxxx-yyyy" in findings[0].message
