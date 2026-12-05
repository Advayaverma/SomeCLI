"""Unit tests for the .gitignore-aware repository walker."""

from pathlib import Path

import pytest

from repoguard.walker import walk_repository


def test_walk_repository_detects_languages_manifests_and_respects_gitignore(
    tmp_path: Path,
) -> None:
    (tmp_path / ".git").mkdir()
    (tmp_path / ".gitignore").write_text("ignored_dir/\n*.log\n", encoding="utf-8")
    (tmp_path / "ignored_dir").mkdir()
    (tmp_path / "ignored_dir" / "secret.py").write_text("x = 1\n", encoding="utf-8")
    (tmp_path / "debug.log").write_text("log line\n", encoding="utf-8")

    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "app.py").write_text("print('hello')\n", encoding="utf-8")
    (tmp_path / "pyproject.toml").write_text("[project]\nname='demo'\n", encoding="utf-8")
    (tmp_path / "uv.lock").write_text("version = 1\n", encoding="utf-8")
    (tmp_path / ".github" / "workflows").mkdir(parents=True)
    (tmp_path / ".github" / "workflows" / "ci.yml").write_text("name: CI\n", encoding="utf-8")

    profile = walk_repository(tmp_path)

    assert profile.has_git is True
    assert profile.has_ci is True
    assert profile.manifests == ["pyproject.toml"]
    assert profile.lockfiles == ["uv.lock"]
    assert profile.languages["Python"] == 1
    assert profile.languages["TOML"] == 1
    assert profile.languages["YAML"] == 1

    rel_paths = [f.relative_path for f in profile.files]
    assert "src/app.py" in rel_paths
    assert "ignored_dir/secret.py" not in rel_paths
    assert "debug.log" not in rel_paths


def test_walk_repository_raises_for_non_directory(tmp_path: Path) -> None:
    file_path = tmp_path / "file.txt"
    file_path.write_text("hello", encoding="utf-8")

    with pytest.raises(NotADirectoryError):
        walk_repository(file_path)
