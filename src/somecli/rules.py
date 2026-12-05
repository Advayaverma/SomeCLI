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
    "SC-SEC-001": RuleSpec(
        rule_id="SC-SEC-001",
        title="Sensitive credential file committed",
        severity=Severity.HIGH,
        category=Category.SECRET,
        cwe_id="CWE-798",
        description="An environment or key file (.env, .pem, .key, id_rsa) is present in the repo.",
        remediation=(
            "Remove sensitive files from version control, rotate exposed credentials, "
            "and add the pattern to .gitignore."
        ),
    ),
    "SC-SEC-002": RuleSpec(
        rule_id="SC-SEC-002",
        title="Hardcoded provider secret or private key",
        severity=Severity.CRITICAL,
        category=Category.SECRET,
        cwe_id="CWE-798",
        description="A known API key, token, or private key header was detected in source.",
        remediation=(
            "Revoke and rotate the exposed credential immediately, and load secrets "
            "from environment variables or a secret manager."
        ),
    ),
    "SC-SEC-003": RuleSpec(
        rule_id="SC-SEC-003",
        title="High-entropy secret assignment",
        severity=Severity.HIGH,
        category=Category.SECRET,
        cwe_id="CWE-798",
        description="A sensitive variable name is assigned a high-entropy string literal.",
        remediation=(
            "Move secret values out of source code into environment variables or a vault."
        ),
    ),
    "SC-SAST-001": RuleSpec(
        rule_id="SC-SAST-001",
        title="Dangerous code or shell execution",
        severity=Severity.HIGH,
        category=Category.SAST,
        cwe_id="CWE-78",
        description=(
            "Use of eval(), exec(), os.system(), or shell=True risks code/command injection."
        ),
        remediation=(
            "Avoid eval/exec and shell=True; pass argument lists to subprocess.run "
            "or use safe parsing alternatives."
        ),
    ),
    "SC-SAST-002": RuleSpec(
        rule_id="SC-SAST-002",
        title="Unsafe deserialization",
        severity=Severity.HIGH,
        category=Category.SAST,
        cwe_id="CWE-502",
        description="Deserializing untrusted data with pickle or unsafe yaml.load enables RCE.",
        remediation=("Use json or yaml.safe_load() instead of pickle or unrestricted yaml.load()."),
    ),
    "SC-SAST-003": RuleSpec(
        rule_id="SC-SAST-003",
        title="Weak cryptographic hash",
        severity=Severity.MEDIUM,
        category=Category.SAST,
        cwe_id="CWE-328",
        description="MD5 and SHA-1 are cryptographically broken for integrity or password hashing.",
        remediation="Use SHA-256/SHA-512 for integrity or Argon2/bcrypt/scrypt for passwords.",
    ),
    "SC-SAST-004": RuleSpec(
        rule_id="SC-SAST-004",
        title="TLS certificate verification disabled",
        severity=Severity.HIGH,
        category=Category.SAST,
        cwe_id="CWE-295",
        description="Disabling TLS verification exposes connections to MITM attacks.",
        remediation=(
            "Remove verify=False / rejectUnauthorized: false and configure proper CA certs."
        ),
    ),
    "SC-IAC-001": RuleSpec(
        rule_id="SC-IAC-001",
        title="Container runs as root",
        severity=Severity.MEDIUM,
        category=Category.IAC,
        cwe_id="CWE-250",
        description="Dockerfile does not switch to a non-root USER before running.",
        remediation="Create and switch to a non-root USER in the Dockerfile.",
    ),
    "SC-IAC-002": RuleSpec(
        rule_id="SC-IAC-002",
        title="Unpinned container base image",
        severity=Severity.LOW,
        category=Category.IAC,
        cwe_id="CWE-1104",
        description="Dockerfile FROM uses :latest or omits a version tag/digest.",
        remediation="Pin base images to an explicit version tag or immutable SHA256 digest.",
    ),
    "SC-IAC-003": RuleSpec(
        rule_id="SC-IAC-003",
        title="Unpinned GitHub Actions reference",
        severity=Severity.MEDIUM,
        category=Category.IAC,
        cwe_id="CWE-1104",
        description="A third-party GitHub Action is not pinned to a full 40-character commit SHA.",
        remediation=(
            "Pin third-party actions to a full commit SHA (e.g., uses: actions/checkout@<sha>)."
        ),
    ),
    "SC-IAC-004": RuleSpec(
        rule_id="SC-IAC-004",
        title="GitHub Actions workflow injection or unsafe trigger",
        severity=Severity.HIGH,
        category=Category.IAC,
        cwe_id="CWE-94",
        description=(
            "Workflow uses pull_request_target or interpolates untrusted github.event.* "
            "expressions directly inside a run: shell script."
        ),
        remediation=(
            "Pass event fields via env: variables instead of inline ${{ github.event.* }} "
            "and avoid checking out untrusted PR code under pull_request_target."
        ),
    ),
    "SC-SCA-001": RuleSpec(
        rule_id="SC-SCA-001",
        title="Vulnerable dependency",
        severity=Severity.HIGH,
        category=Category.SCA,
        cwe_id="CWE-1395",
        description="A locked dependency version has a known vulnerability in OSV.dev.",
        remediation=(
            "Upgrade the affected package to a patched version and regenerate the lockfile."
        ),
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
