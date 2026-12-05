"""Core typed data models for RepoGuard findings and repository profiles."""

from enum import StrEnum

from pydantic import BaseModel, Field


class Severity(StrEnum):
    """Normalized finding severity levels."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"

    def rank(self) -> int:
        """Return numeric rank for threshold comparisons (higher is more severe)."""
        return _SEVERITY_RANK[self]


_SEVERITY_RANK: dict[Severity, int] = {
    Severity.INFO: 0,
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
    Severity.CRITICAL: 4,
}


class Category(StrEnum):
    """Finding classification categories."""

    STRUCTURE = "structure"
    HYGIENE = "hygiene"
    SECRET = "secret"
    SAST = "sast"
    IAC = "iac"
    SCA = "sca"


class Finding(BaseModel):
    """A single SWE or security discrepancy detected in a repository."""

    rule_id: str
    title: str
    severity: Severity
    category: Category
    message: str
    file_path: str | None = None
    line: int | None = None
    cwe_id: str | None = None
    remediation: str | None = None


class FileEntry(BaseModel):
    """Metadata for a discovered file inside the repository."""

    relative_path: str
    size_bytes: int
    extension: str
    language: str | None = None


class RepoProfile(BaseModel):
    """Structural summary of a scanned repository."""

    root: str
    total_files: int
    total_dirs: int
    languages: dict[str, int] = Field(default_factory=dict)
    manifests: list[str] = Field(default_factory=list)
    lockfiles: list[str] = Field(default_factory=list)
    has_git: bool = False
    has_ci: bool = False
    files: list[FileEntry] = Field(default_factory=list)


class ScanResult(BaseModel):
    """Complete output of a repository scan."""

    profile: RepoProfile
    findings: list[Finding] = Field(default_factory=list)

    def sorted_findings(self) -> list[Finding]:
        """Return findings in deterministic order (file, line, rule_id)."""
        return sorted(
            self.findings,
            key=lambda f: (f.file_path or "", f.line or 0, f.rule_id),
        )

    def has_findings_at_or_above(self, threshold: Severity) -> bool:
        """Check whether any finding meets or exceeds the given severity threshold."""
        min_rank = threshold.rank()
        return any(f.severity.rank() >= min_rank for f in self.findings)
