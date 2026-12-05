"""Unit tests for RepoGuard core data models."""

from repoguard.models import Category, Finding, RepoProfile, ScanResult, Severity


def _make_finding(rule_id: str, severity: Severity, file_path: str, line: int) -> Finding:
    return Finding(
        rule_id=rule_id,
        title="Test finding",
        severity=severity,
        category=Category.HYGIENE,
        message="Test message",
        file_path=file_path,
        line=line,
    )


class TestScanResult:
    def test_sorted_findings_order(self) -> None:
        profile = RepoProfile(root="/tmp/repo", total_files=2, total_dirs=0)
        f1 = _make_finding("RG-002", Severity.LOW, "b.py", 10)
        f2 = _make_finding("RG-001", Severity.HIGH, "a.py", 20)
        f3 = _make_finding("RG-003", Severity.MEDIUM, "a.py", 5)

        result = ScanResult(profile=profile, findings=[f1, f2, f3])
        ordered = result.sorted_findings()

        assert [f.rule_id for f in ordered] == ["RG-003", "RG-001", "RG-002"]

    def test_has_findings_at_or_above(self) -> None:
        profile = RepoProfile(root="/tmp/repo", total_files=1, total_dirs=0)
        result = ScanResult(
            profile=profile,
            findings=[_make_finding("RG-001", Severity.MEDIUM, "a.py", 1)],
        )

        assert result.has_findings_at_or_above(Severity.LOW) is True
        assert result.has_findings_at_or_above(Severity.MEDIUM) is True
        assert result.has_findings_at_or_above(Severity.HIGH) is False
        assert result.has_findings_at_or_above(Severity.CRITICAL) is False
