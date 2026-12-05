"""Software Composition Analysis (SCA) via lockfile parsing and OSV.dev."""

import json
import re
import tomllib
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Any

import httpx

from somecli.models import Category, Finding, RepoProfile, Severity

OSV_BATCH_URL = "https://api.osv.dev/v1/querybatch"
_BATCH_SIZE = 100
_REQ_PIN_RE = re.compile(r"^\s*([A-Za-z0-9_.-]+)\s*==\s*([A-Za-z0-9_.+-]+)")


@dataclass(frozen=True)
class PackageRef:
    """A pinned package extracted from a manifest or lockfile."""

    ecosystem: str
    name: str
    version: str
    manifest_path: str


def _parse_uv_or_cargo_lock(rel_path: str, content: str, ecosystem: str) -> list[PackageRef]:
    try:
        data = tomllib.loads(content)
    except tomllib.TOMLDecodeError:
        return []
    packages: list[PackageRef] = []
    raw_pkgs = data.get("package", [])
    if not isinstance(raw_pkgs, list):
        return []
    for item in raw_pkgs:
        if not isinstance(item, dict):
            continue
        name = item.get("name")
        version = item.get("version")
        if isinstance(name, str) and isinstance(version, str) and name and version:
            packages.append(
                PackageRef(
                    ecosystem=ecosystem,
                    name=name,
                    version=version,
                    manifest_path=rel_path,
                )
            )
    return packages


def _parse_requirements_txt(rel_path: str, content: str) -> list[PackageRef]:
    packages: list[PackageRef] = []
    for raw_line in content.splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line:
            continue
        match = _REQ_PIN_RE.match(line)
        if match:
            packages.append(
                PackageRef(
                    ecosystem="PyPI",
                    name=match.group(1),
                    version=match.group(2),
                    manifest_path=rel_path,
                )
            )
    return packages


def _parse_package_lock_json(rel_path: str, content: str) -> list[PackageRef]:
    try:
        data = json.loads(content)
    except json.JSONDecodeError:
        return []
    if not isinstance(data, dict):
        return []

    packages: list[PackageRef] = []
    raw_packages = data.get("packages")
    if isinstance(raw_packages, dict):
        for pkg_path, meta in raw_packages.items():
            if not pkg_path or not isinstance(meta, dict):
                continue
            version = meta.get("version")
            if not isinstance(version, str) or not version:
                continue
            name = pkg_path.split("node_modules/")[-1]
            if name:
                packages.append(
                    PackageRef(
                        ecosystem="npm",
                        name=name,
                        version=version,
                        manifest_path=rel_path,
                    )
                )
    return packages


def _parse_go_sum(rel_path: str, content: str) -> list[PackageRef]:
    seen: set[tuple[str, str]] = set()
    packages: list[PackageRef] = []
    for line in content.splitlines():
        parts = line.split()
        if len(parts) < 2:
            continue
        module = parts[0]
        version = parts[1].removesuffix("/go.mod").lstrip("v")
        key = (module, version)
        if module and version and key not in seen:
            seen.add(key)
            packages.append(
                PackageRef(
                    ecosystem="Go",
                    name=module,
                    version=version,
                    manifest_path=rel_path,
                )
            )
    return packages


def extract_packages(profile: RepoProfile, root: Path) -> list[PackageRef]:
    """Extract pinned packages from supported lockfiles and manifests."""
    resolved_root = root.resolve()
    packages: list[PackageRef] = []
    targets = set(profile.lockfiles) | {
        m for m in profile.manifests if PurePosixPath(m).name == "requirements.txt"
    }

    for rel_path in sorted(targets):
        full_path = resolved_root / rel_path
        try:
            content = full_path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue

        name = PurePosixPath(rel_path).name
        if name == "uv.lock":
            packages.extend(_parse_uv_or_cargo_lock(rel_path, content, "PyPI"))
        elif name == "Cargo.lock":
            packages.extend(_parse_uv_or_cargo_lock(rel_path, content, "crates.io"))
        elif name == "requirements.txt":
            packages.extend(_parse_requirements_txt(rel_path, content))
        elif name == "package-lock.json":
            packages.extend(_parse_package_lock_json(rel_path, content))
        elif name == "go.sum":
            packages.extend(_parse_go_sum(rel_path, content))

    return packages


def _map_osv_severity(vuln: dict[str, Any]) -> Severity:
    db_specific = vuln.get("database_specific")
    if isinstance(db_specific, dict):
        sev_str = str(db_specific.get("severity", "")).upper()
        if sev_str == "CRITICAL":
            return Severity.CRITICAL
        if sev_str == "HIGH":
            return Severity.HIGH
        if sev_str in {"MODERATE", "MEDIUM"}:
            return Severity.MEDIUM
        if sev_str == "LOW":
            return Severity.LOW
    return Severity.HIGH


def _query_osv_batch(
    packages: list[PackageRef],
    client: httpx.Client,
) -> list[list[dict[str, Any]]]:
    results: list[list[dict[str, Any]]] = []
    for idx in range(0, len(packages), _BATCH_SIZE):
        chunk = packages[idx : idx + _BATCH_SIZE]
        payload = {
            "queries": [
                {
                    "package": {"name": pkg.name, "ecosystem": pkg.ecosystem},
                    "version": pkg.version,
                }
                for pkg in chunk
            ]
        }
        response = client.post(OSV_BATCH_URL, json=payload, timeout=15.0)
        response.raise_for_status()
        body = response.json()
        raw_results = body.get("results", [])
        if isinstance(raw_results, list):
            for entry in raw_results:
                vulns = entry.get("vulns", []) if isinstance(entry, dict) else []
                results.append(vulns if isinstance(vulns, list) else [])
    return results


def analyze_sca(
    profile: RepoProfile,
    root: Path,
    *,
    offline: bool = False,
    client: httpx.Client | None = None,
) -> list[Finding]:
    """Check locked dependencies against OSV.dev unless offline mode is enabled."""
    if offline:
        return []

    packages = extract_packages(profile, root)
    if not packages:
        return []

    try:
        if client is not None:
            batch_vulns = _query_osv_batch(packages, client)
        else:
            with httpx.Client() as owned_client:
                batch_vulns = _query_osv_batch(packages, owned_client)
    except httpx.HTTPError:
        return []

    findings: list[Finding] = []
    for pkg, vulns in zip(packages, batch_vulns, strict=False):
        for vuln in vulns:
            vuln_id = str(vuln.get("id", "OSV-UNKNOWN"))
            summary = str(vuln.get("summary") or f"Known vulnerability {vuln_id}")
            findings.append(
                Finding(
                    rule_id="SC-SCA-001",
                    title=f"Vulnerable dependency: {pkg.name}",
                    severity=_map_osv_severity(vuln),
                    category=Category.SCA,
                    message=f"{pkg.name}=={pkg.version} ({pkg.ecosystem}): {vuln_id} - {summary}",
                    file_path=pkg.manifest_path,
                    line=1,
                    cwe_id="CWE-1395",
                    remediation=(
                        f"Upgrade {pkg.name} to a patched version and regenerate "
                        f"{pkg.manifest_path}."
                    ),
                )
            )
    return findings
