"""Repository configuration (.somecli.toml) and inline suppression handling."""

import fnmatch
import re
import tomllib
from pathlib import Path
from typing import Any

from pydantic import BaseModel, Field

from somecli.models import Finding, Severity

_INLINE_IGNORE_RE = re.compile(r"somecli:\s*ignore(?:\s+([A-Za-z0-9_,-]+))?", re.IGNORECASE)


class RepoConfig(BaseModel):
    """Repository-level configuration for someCLI."""

    ignore_rules: list[str] = Field(default_factory=list)
    exclude_paths: list[str] = Field(default_factory=list)
    fail_on: Severity | None = None


def _parse_config_dict(raw: dict[str, Any]) -> RepoConfig:
    ignore_rules = raw.get("ignore_rules", [])
    exclude_paths = raw.get("exclude_paths", [])
    fail_on_raw = raw.get("fail_on")

    parsed_fail_on: Severity | None = None
    if isinstance(fail_on_raw, str):
        try:
            parsed_fail_on = Severity(fail_on_raw.lower())
        except ValueError:
            parsed_fail_on = None

    return RepoConfig(
        ignore_rules=[str(r).upper() for r in ignore_rules if isinstance(r, str)],
        exclude_paths=[str(p) for p in exclude_paths if isinstance(p, str)],
        fail_on=parsed_fail_on,
    )


def load_config(root: Path) -> RepoConfig:
    """Load configuration from .somecli.toml or pyproject.toml [tool.somecli]."""
    resolved_root = root.resolve()
    dot_config = resolved_root / ".somecli.toml"
    if dot_config.is_file():
        try:
            data = tomllib.loads(dot_config.read_text(encoding="utf-8", errors="replace"))
        except tomllib.TOMLDecodeError:
            return RepoConfig()
        return _parse_config_dict(data)

    pyproject = resolved_root / "pyproject.toml"
    if pyproject.is_file():
        try:
            data = tomllib.loads(pyproject.read_text(encoding="utf-8", errors="replace"))
        except tomllib.TOMLDecodeError:
            return RepoConfig()
        tool_section = data.get("tool")
        if isinstance(tool_section, dict):
            somecli_section = tool_section.get("somecli")
            if isinstance(somecli_section, dict):
                return _parse_config_dict(somecli_section)

    return RepoConfig()


def _is_excluded_path(file_path: str | None, patterns: list[str]) -> bool:
    if file_path is None or not patterns:
        return False
    return any(fnmatch.fnmatch(file_path, pat) for pat in patterns)


def _is_suppressed_inline(
    finding: Finding,
    resolved_root: Path,
    line_cache: dict[str, list[str]],
) -> bool:
    if finding.file_path is None or finding.line is None or finding.line < 1:
        return False

    lines = line_cache.get(finding.file_path)
    if lines is None:
        full_path = resolved_root / finding.file_path
        try:
            lines = full_path.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            lines = []
        line_cache[finding.file_path] = lines

    if finding.line > len(lines):
        return False

    target_line = lines[finding.line - 1]
    match = _INLINE_IGNORE_RE.search(target_line)
    if not match:
        return False

    rule_group = match.group(1)
    if rule_group is None:
        return True
    ignored_ids = {token.strip().upper() for token in rule_group.split(",") if token.strip()}
    return finding.rule_id.upper() in ignored_ids


def filter_findings(
    findings: list[Finding],
    config: RepoConfig,
    root: Path,
) -> list[Finding]:
    """Filter findings by configured ignored rules, excluded paths, and inline comments."""
    resolved_root = root.resolve()
    ignored_rules = {r.upper() for r in config.ignore_rules}
    line_cache: dict[str, list[str]] = {}
    kept: list[Finding] = []

    for finding in findings:
        if finding.rule_id.upper() in ignored_rules:
            continue
        if _is_excluded_path(finding.file_path, config.exclude_paths):
            continue
        if _is_suppressed_inline(finding, resolved_root, line_cache):
            continue
        kept.append(finding)

    return kept
