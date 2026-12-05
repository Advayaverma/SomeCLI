"""Fixture-repo tests for hygiene and structural analyzers."""

from pathlib import Path

from somecli.analyzers import analyze_hygiene, analyze_structure
from somecli.walker import walk_repository


def _create_clean_repo(root: Path) -> None:
    (root / ".git").mkdir()
    (root / "README.md").write_text("# Demo\n", encoding="utf-8")
    (root / "LICENSE").write_text("MIT\n", encoding="utf-8")
    (root / ".gitignore").write_text("__pycache__/\n", encoding="utf-8")
    (root / "SECURITY.md").write_text("# Security\n", encoding="utf-8")
    (root / ".github" / "workflows").mkdir(parents=True)
    (root / ".github" / "workflows" / "ci.yml").write_text("name: CI\n", encoding="utf-8")
    (root / "pyproject.toml").write_text("[project]\nname='demo'\n", encoding="utf-8")
    (root / "uv.lock").write_text("version = 1\n", encoding="utf-8")
    (root / "src").mkdir()
    (root / "src" / "app.py").write_text("def hello() -> str:\n    return 'hi'\n", encoding="utf-8")
    (root / "tests").mkdir()
    (root / "tests" / "test_app.py").write_text(
        "def test_ok() -> None:\n    assert True\n",
        encoding="utf-8",
    )


def test_clean_repo_has_zero_hygiene_and_structure_findings(tmp_path: Path) -> None:
    _create_clean_repo(tmp_path)
    profile = walk_repository(tmp_path)

    findings = [*analyze_hygiene(profile), *analyze_structure(profile, tmp_path)]
    assert findings == []


def test_hygiene_detects_missing_essentials_and_lockfile(tmp_path: Path) -> None:
    (tmp_path / "package.json").write_text('{"name": "demo"}\n', encoding="utf-8")
    profile = walk_repository(tmp_path)

    rule_ids = {f.rule_id for f in analyze_hygiene(profile)}
    assert rule_ids == {
        "SC-HYG-001",
        "SC-HYG-002",
        "SC-HYG-003",
        "SC-HYG-004",
        "SC-HYG-005",
        "SC-HYG-006",
    }


def test_structure_detects_deep_nesting_oversized_file_and_missing_tests(
    tmp_path: Path,
) -> None:
    deep_dir = tmp_path / "a" / "b" / "c" / "d" / "e" / "f" / "g"
    deep_dir.mkdir(parents=True)
    (deep_dir / "nested.py").write_text("x = 1\n", encoding="utf-8")
    (tmp_path / "big.py").write_text("x = 1\n" * 505, encoding="utf-8")

    profile = walk_repository(tmp_path)
    rule_ids = {f.rule_id for f in analyze_structure(profile, tmp_path)}

    assert "SC-STR-001" in rule_ids
    assert "SC-STR-002" in rule_ids
    assert "SC-STR-003" in rule_ids
