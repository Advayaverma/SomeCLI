"""Hybrid external tool adapters (gitleaks, semgrep, trivy)."""

import json
import shutil
import subprocess
from pathlib import Path
from typing import Any

from somecli.models import Category, Finding, Severity

SUPPORTED_EXTERNAL_TOOLS: tuple[str, ...] = ("gitleaks", "semgrep", "trivy")


def detect_available_tools() -> list[str]:
    """Return supported external scanners found on PATH."""
    return [tool for tool in SUPPORTED_EXTERNAL_TOOLS if shutil.which(tool) is not None]


def _normalize_severity(raw: str) -> Severity:
    upper = raw.strip().upper()
    if upper == "CRITICAL":
        return Severity.CRITICAL
    if upper in {"HIGH", "ERROR"}:
        return Severity.HIGH
    if upper in {"MEDIUM", "MODERATE", "WARNING"}:
        return Severity.MEDIUM
    if upper in {"LOW", "INFO", "NOTE"}:
        return Severity.LOW
    return Severity.MEDIUM


def parse_gitleaks_json(raw_json: str) -> list[Finding]:
    """Normalize gitleaks JSON output into someCLI Finding objects."""
    if not raw_json.strip():
        return []
    try:
        items = json.loads(raw_json)
    except json.JSONDecodeError:
        return []
    if not isinstance(items, list):
        return []

    findings: list[Finding] = []
    for item in items:
        if not isinstance(item, dict):
            continue
        rule_id = str(item.get("RuleID", "gitleaks"))
        desc = str(item.get("Description", "Secret detected by gitleaks"))
        file_path = item.get("File")
        line = item.get("StartLine")
        findings.append(
            Finding(
                rule_id=f"EXT-GITLEAKS-{rule_id}",
                title=f"gitleaks: {rule_id}",
                severity=Severity.HIGH,
                category=Category.SECRET,
                message=desc,
                file_path=str(file_path) if isinstance(file_path, str) else None,
                line=int(line) if isinstance(line, int) else None,
                cwe_id="CWE-798",
                remediation="Revoke the exposed secret and remove it from repository history.",
            )
        )
    return findings


def parse_semgrep_json(raw_json: str) -> list[Finding]:
    """Normalize semgrep --json output into someCLI Finding objects."""
    if not raw_json.strip():
        return []
    try:
        data = json.loads(raw_json)
    except json.JSONDecodeError:
        return []
    if not isinstance(data, dict):
        return []

    results = data.get("results", [])
    if not isinstance(results, list):
        return []

    findings: list[Finding] = []
    for item in results:
        if not isinstance(item, dict):
            continue
        check_id = str(item.get("check_id", "semgrep-rule"))
        raw_extra = item.get("extra")
        extra: dict[str, Any] = raw_extra if isinstance(raw_extra, dict) else {}
        message = str(extra.get("message", "Pattern matched by semgrep"))
        severity = _normalize_severity(str(extra.get("severity", "WARNING")))
        raw_start = item.get("start")
        start: dict[str, Any] = raw_start if isinstance(raw_start, dict) else {}
        line = start.get("line")
        file_path = item.get("path")
        findings.append(
            Finding(
                rule_id=f"EXT-SEMGREP-{check_id}",
                title=f"semgrep: {check_id}",
                severity=severity,
                category=Category.SAST,
                message=message,
                file_path=str(file_path) if isinstance(file_path, str) else None,
                line=int(line) if isinstance(line, int) else None,
            )
        )
    return findings


def parse_trivy_json(raw_json: str) -> list[Finding]:
    """Normalize trivy fs --format json output into someCLI Finding objects."""
    if not raw_json.strip():
        return []
    try:
        data = json.loads(raw_json)
    except json.JSONDecodeError:
        return []
    if not isinstance(data, dict):
        return []

    results = data.get("Results", [])
    if not isinstance(results, list):
        return []

    findings: list[Finding] = []
    for res in results:
        if not isinstance(res, dict):
            continue
        target = str(res.get("Target", ""))
        _collect_trivy_vulns(res.get("Vulnerabilities"), target, findings)
        _collect_trivy_misconfigs(res.get("Misconfigurations"), target, findings)
    return findings


def _collect_trivy_vulns(raw_vulns: Any, target: str, out: list[Finding]) -> None:
    if not isinstance(raw_vulns, list):
        return
    for vuln in raw_vulns:
        if not isinstance(vuln, dict):
            continue
        vuln_id = str(vuln.get("VulnerabilityID", "TRIVY-VULN"))
        pkg = str(vuln.get("PkgName", "package"))
        installed = str(vuln.get("InstalledVersion", ""))
        title = str(vuln.get("Title") or f"Vulnerability {vuln_id} in {pkg}")
        fixed = vuln.get("FixedVersion")
        remediation = f"Upgrade {pkg} to {fixed}." if isinstance(fixed, str) and fixed else None
        out.append(
            Finding(
                rule_id=f"EXT-TRIVY-{vuln_id}",
                title=title,
                severity=_normalize_severity(str(vuln.get("Severity", "HIGH"))),
                category=Category.SCA,
                message=f"{pkg} {installed}: {title}",
                file_path=target or None,
                line=1,
                remediation=remediation,
            )
        )


def _collect_trivy_misconfigs(raw_misc: Any, target: str, out: list[Finding]) -> None:
    if not isinstance(raw_misc, list):
        return
    for misc in raw_misc:
        if not isinstance(misc, dict):
            continue
        misc_id = str(misc.get("ID", "TRIVY-IAC"))
        title = str(misc.get("Title") or "Misconfiguration detected by trivy")
        msg = str(misc.get("Message") or title)
        resolution = misc.get("Resolution")
        out.append(
            Finding(
                rule_id=f"EXT-TRIVY-{misc_id}",
                title=title,
                severity=_normalize_severity(str(misc.get("Severity", "MEDIUM"))),
                category=Category.IAC,
                message=msg,
                file_path=target or None,
                line=1,
                remediation=str(resolution) if isinstance(resolution, str) else None,
            )
        )


def run_external_adapters(root: Path, tools: list[str] | None = None) -> list[Finding]:
    """Run available external scanners and return normalized findings."""
    resolved_root = root.resolve()
    available = detect_available_tools()
    selected = [t for t in available if tools is None or t in tools]
    findings: list[Finding] = []

    for tool in selected:
        if tool == "gitleaks":
            proc = subprocess.run(
                [
                    "gitleaks",
                    "detect",
                    "--source",
                    str(resolved_root),
                    "--no-git",
                    "--report-format",
                    "json",
                    "--report-path",
                    "-",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            findings.extend(parse_gitleaks_json(proc.stdout))
        elif tool == "semgrep":
            proc = subprocess.run(
                ["semgrep", "scan", "--json", "--quiet", str(resolved_root)],
                capture_output=True,
                text=True,
                check=False,
            )
            findings.extend(parse_semgrep_json(proc.stdout))
        elif tool == "trivy":
            proc = subprocess.run(
                ["trivy", "fs", "--format", "json", "--quiet", str(resolved_root)],
                capture_output=True,
                text=True,
                check=False,
            )
            findings.extend(parse_trivy_json(proc.stdout))

    return findings
