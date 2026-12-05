"""Repository structural smells analyzer (nesting depth, file size, test presence)."""

from pathlib import Path, PurePosixPath

from somecli.models import Finding, RepoProfile
from somecli.rules import make_finding

MAX_DIR_DEPTH = 6
MAX_SOURCE_LINES = 500

CODE_LANGUAGES: frozenset[str] = frozenset(
    {
        "C",
        "C++",
        "C#",
        "Go",
        "Java",
        "JavaScript",
        "Kotlin",
        "PHP",
        "Python",
        "Ruby",
        "Rust",
        "Shell",
        "TypeScript",
    }
)

TEST_DIR_NAMES: frozenset[str] = frozenset({"tests", "test", "__tests__", "spec", "specs"})


def _is_test_file(rel_path: str) -> bool:
    """Heuristically determine whether a file path represents a test file."""
    path = PurePosixPath(rel_path)
    if any(part.lower() in TEST_DIR_NAMES for part in path.parts[:-1]):
        return True
    name_lower = path.name.lower()
    return (
        name_lower.startswith("test_")
        or "_test." in name_lower
        or ".test." in name_lower
        or ".spec." in name_lower
        or name_lower.endswith("test.java")
    )


def analyze_structure(profile: RepoProfile, root: Path) -> list[Finding]:
    """Analyze repository structure for nesting, oversized files, and test coverage presence."""
    findings: list[Finding] = []
    resolved_root = root.resolve()
    has_code_files = False
    has_test_files = False

    for entry in profile.files:
        parts = PurePosixPath(entry.relative_path).parts
        dir_depth = len(parts) - 1
        if dir_depth > MAX_DIR_DEPTH:
            findings.append(
                make_finding(
                    "SC-STR-001",
                    f"File is nested {dir_depth} directories deep (max {MAX_DIR_DEPTH}).",
                    file_path=entry.relative_path,
                    line=1,
                )
            )

        if entry.language in CODE_LANGUAGES:
            has_code_files = True
            if _is_test_file(entry.relative_path):
                has_test_files = True

            full_path = resolved_root / entry.relative_path
            try:
                line_count = len(
                    full_path.read_text(encoding="utf-8", errors="replace").splitlines()
                )
            except OSError:
                continue

            if line_count > MAX_SOURCE_LINES:
                findings.append(
                    make_finding(
                        "SC-STR-002",
                        f"Source file has {line_count} lines (max {MAX_SOURCE_LINES}).",
                        file_path=entry.relative_path,
                        line=MAX_SOURCE_LINES + 1,
                    )
                )

    if has_code_files and not has_test_files:
        findings.append(
            make_finding(
                "SC-STR-003",
                "Source code files detected, but no test directory or test files were found.",
            )
        )

    return findings
