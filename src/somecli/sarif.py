"""SARIF 2.1.0 formatter for someCLI scan results."""

import json
from typing import Any

from somecli import __version__
from somecli.models import Finding, ScanResult, Severity
from somecli.rules import get_rule

SARIF_SCHEMA_URL = (
    "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/"
    "sarif-2.1/schema/sarif-schema-2.1.0.json"
)

_SARIF_LEVEL_MAP: dict[Severity, str] = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
    Severity.INFO: "note",
}


def _build_driver_rules(findings: list[Finding]) -> list[dict[str, Any]]:
    seen: set[str] = set()
    rules: list[dict[str, Any]] = []
    for finding in findings:
        if finding.rule_id in seen:
            continue
        seen.add(finding.rule_id)
        spec = get_rule(finding.rule_id)
        rule_entry: dict[str, Any] = {
            "id": finding.rule_id,
            "name": finding.title,
            "shortDescription": {"text": finding.title},
            "defaultConfiguration": {"level": _SARIF_LEVEL_MAP[finding.severity]},
        }
        if spec is not None:
            rule_entry["fullDescription"] = {"text": spec.description}
            rule_entry["help"] = {"text": spec.remediation}
        if finding.cwe_id is not None:
            rule_entry["properties"] = {"tags": [finding.cwe_id, finding.category.value]}
        rules.append(rule_entry)
    return rules


def _build_result_entry(finding: Finding) -> dict[str, Any]:
    entry: dict[str, Any] = {
        "ruleId": finding.rule_id,
        "level": _SARIF_LEVEL_MAP[finding.severity],
        "message": {"text": finding.message},
    }
    if finding.file_path is not None:
        physical: dict[str, Any] = {
            "artifactLocation": {"uri": finding.file_path},
        }
        if finding.line is not None and finding.line >= 1:
            physical["region"] = {"startLine": finding.line}
        entry["locations"] = [{"physicalLocation": physical}]
    return entry


def to_sarif(result: ScanResult) -> str:
    """Serialize a ScanResult into a SARIF 2.1.0 JSON string."""
    findings = result.sorted_findings()
    sarif_doc: dict[str, Any] = {
        "$schema": SARIF_SCHEMA_URL,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "someCLI",
                        "version": __version__,
                        "rules": _build_driver_rules(findings),
                    }
                },
                "results": [_build_result_entry(f) for f in findings],
            }
        ],
    }
    return json.dumps(sarif_doc, indent=2)
