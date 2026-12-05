"""Central rule registry and finding factory for someCLI."""

from dataclasses import dataclass

from somecli.models import Category, Finding, Severity


@dataclass(frozen=True)
class RuleSpec:
    """Metadata and remediation guidance for a single analysis rule."""

    rule_id: str
    title: str
    severity: Severity
    category: Category
    description: str
    remediation: str
    cwe_id: str | None = None


RULES: dict[str, RuleSpec] = {
    "SC-HYG-001": RuleSpec(
        rule_id="SC-HYG-001",
        title="Missing README",
        severity=Severity.MEDIUM,
        category=Category.HYGIENE,
        description="Repository does not contain a root README file.",
        remediation="Add a README.md at the repository root documenting purpose, setup, and usage.",
    ),
    "SC-HYG-002": RuleSpec(
        rule_id="SC-HYG-002",
        title="Missing LICENSE",
        severity=Severity.LOW,
        category=Category.HYGIENE,
        description="Repository does not contain a LICENSE file.",
        remediation="Add a LICENSE (or LICENSE.md) file clarifying usage and distribution terms.",
    ),
    "SC-HYG-003": RuleSpec(
        rule_id="SC-HYG-003",
        title="Missing .gitignore",
        severity=Severity.MEDIUM,
        category=Category.HYGIENE,
        description="Repository does not contain a .gitignore file.",
        remediation="Add a .gitignore to prevent committing build artifacts, caches, and secrets.",
    ),
    "SC-HYG-004": RuleSpec(
        rule_id="SC-HYG-004",
        title="Missing SECURITY.md",
        severity=Severity.LOW,
        category=Category.HYGIENE,
        description="Repository does not provide a SECURITY.md disclosure policy.",
        remediation="Add a SECURITY.md describing how vulnerabilities should be reported.",
    ),
    "SC-HYG-005": RuleSpec(
        rule_id="SC-HYG-005",
        title="Missing CI/CD configuration",
        severity=Severity.LOW,
        category=Category.HYGIENE,
        description=(
            "No CI/CD workflow configuration (.github/workflows, .gitlab-ci.yml, etc.) found."
        ),
        remediation="Add a CI pipeline to run linting, type checks, and tests on every change.",
    ),
    "SC-HYG-006": RuleSpec(
        rule_id="SC-HYG-006",
        title="Manifest missing lockfile",
        severity=Severity.MEDIUM,
        category=Category.HYGIENE,
        description="A package manifest is present without a corresponding lockfile.",
        remediation=(
            "Generate and commit a lockfile (e.g., uv.lock, package-lock.json, Cargo.lock) "
            "for reproducible builds."
        ),
    ),
    "SC-STR-001": RuleSpec(
        rule_id="SC-STR-001",
        title="Excessive directory nesting",
        severity=Severity.LOW,
        category=Category.STRUCTURE,
        description="Files are nested deeper than 6 directory levels, hurting navigability.",
        remediation="Flatten deeply nested package or module hierarchies where practical.",
    ),
    "SC-STR-002": RuleSpec(
        rule_id="SC-STR-002",
        title="Oversized source file",
        severity=Severity.MEDIUM,
        category=Category.STRUCTURE,
        description="A source file exceeds 500 lines, indicating low cohesion or a god module.",
        remediation="Split large source files into smaller, focused modules.",
    ),
    "SC-STR-003": RuleSpec(
        rule_id="SC-STR-003",
        title="Missing test suite",
        severity=Severity.LOW,
        category=Category.STRUCTURE,
        description="Source code is present, but no test directory or test files were detected.",
        remediation="Add a tests/ directory with unit and integration tests for core behavior.",
    ),
}


def get_rule(rule_id: str) -> RuleSpec | None:
    """Look up a rule specification by its ID."""
    return RULES.get(rule_id.upper())


def make_finding(
    rule_id: str,
    message: str,
    file_path: str | None = None,
    line: int | None = None,
) -> Finding:
    """Construct a Finding from a registered rule specification."""
    spec = RULES[rule_id]
    return Finding(
        rule_id=spec.rule_id,
        title=spec.title,
        severity=spec.severity,
        category=spec.category,
        message=message,
        file_path=file_path,
        line=line,
        cwe_id=spec.cwe_id,
        remediation=spec.remediation,
    )
