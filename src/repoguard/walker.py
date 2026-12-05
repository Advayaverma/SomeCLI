"""Repository discovery and .gitignore-aware file walking."""

import os
from collections import Counter
from pathlib import Path
from typing import Any

import pathspec

from repoguard.models import FileEntry, RepoProfile

DEFAULT_SKIP_DIRS: frozenset[str] = frozenset(
    {
        ".git",
        ".gravitas",
        ".planning",
        ".mypy_cache",
        ".pytest_cache",
        ".ruff_cache",
        ".tox",
        ".venv",
        "__pycache__",
        "build",
        "dist",
        "graphify-out",
        "node_modules",
        "target",
        "venv",
    }
)

EXTENSION_LANGUAGE_MAP: dict[str, str] = {
    ".c": "C",
    ".cc": "C++",
    ".cpp": "C++",
    ".cs": "C#",
    ".css": "CSS",
    ".go": "Go",
    ".h": "C/C++",
    ".html": "HTML",
    ".java": "Java",
    ".js": "JavaScript",
    ".json": "JSON",
    ".jsx": "JavaScript",
    ".kt": "Kotlin",
    ".md": "Markdown",
    ".php": "PHP",
    ".py": "Python",
    ".rb": "Ruby",
    ".rs": "Rust",
    ".sh": "Shell",
    ".sql": "SQL",
    ".tf": "Terraform",
    ".toml": "TOML",
    ".ts": "TypeScript",
    ".tsx": "TypeScript",
    ".yaml": "YAML",
    ".yml": "YAML",
}

MANIFEST_FILES: frozenset[str] = frozenset(
    {
        "Cargo.toml",
        "Gemfile",
        "build.gradle",
        "build.gradle.kts",
        "composer.json",
        "go.mod",
        "package.json",
        "pom.xml",
        "pyproject.toml",
        "requirements.txt",
        "setup.cfg",
        "setup.py",
    }
)

LOCKFILE_NAMES: frozenset[str] = frozenset(
    {
        "Cargo.lock",
        "Gemfile.lock",
        "Pipfile.lock",
        "composer.lock",
        "go.sum",
        "package-lock.json",
        "pnpm-lock.yaml",
        "poetry.lock",
        "uv.lock",
        "yarn.lock",
    }
)


def _load_gitignore(root: Path) -> pathspec.PathSpec[Any] | None:
    """Load root .gitignore patterns if present."""
    gitignore_path = root / ".gitignore"
    if not gitignore_path.is_file():
        return None
    lines = gitignore_path.read_text(encoding="utf-8", errors="replace").splitlines()
    return pathspec.PathSpec.from_lines("gitignore", lines)


def _detect_language(path: Path) -> str | None:
    """Infer programming/config language from filename or extension."""
    if path.name == "Dockerfile" or path.name.startswith("Dockerfile."):
        return "Dockerfile"
    if path.name == "Makefile":
        return "Makefile"
    return EXTENSION_LANGUAGE_MAP.get(path.suffix.lower())


def walk_repository(root: Path) -> RepoProfile:
    """Walk a repository directory while respecting .gitignore and default skip rules."""
    resolved_root = root.resolve()
    if not resolved_root.is_dir():
        raise NotADirectoryError(f"Target path is not a directory: {root}")

    spec = _load_gitignore(resolved_root)
    files: list[FileEntry] = []
    manifests: list[str] = []
    lockfiles: list[str] = []
    language_counts: Counter[str] = Counter()
    dir_count = 0
    has_ci = False

    for current_root, dir_names, file_names in os.walk(resolved_root, followlinks=False):
        current_path = Path(current_root)
        rel_dir = current_path.relative_to(resolved_root)

        # Prune skipped and gitignored directories in-place before descending
        kept_dirs: list[str] = []
        for d_name in sorted(dir_names):
            if d_name in DEFAULT_SKIP_DIRS:
                continue
            rel_subdir = (rel_dir / d_name).as_posix() + "/"
            if spec is not None and spec.match_file(rel_subdir):
                continue
            kept_dirs.append(d_name)
            dir_count += 1
        dir_names[:] = kept_dirs

        for f_name in sorted(file_names):
            file_path = current_path / f_name
            if file_path.is_symlink():
                continue
            rel_path = (rel_dir / f_name).as_posix()
            if rel_path.startswith("./"):
                rel_path = rel_path[2:]

            if spec is not None and spec.match_file(rel_path):
                continue

            if rel_path.startswith(".github/workflows/") or rel_path in {
                ".gitlab-ci.yml",
                ".circleci/config.yml",
            }:
                has_ci = True

            language = _detect_language(file_path)
            if language is not None:
                language_counts[language] += 1

            if f_name in MANIFEST_FILES:
                manifests.append(rel_path)
            if f_name in LOCKFILE_NAMES:
                lockfiles.append(rel_path)

            files.append(
                FileEntry(
                    relative_path=rel_path,
                    size_bytes=file_path.stat().st_size,
                    extension=file_path.suffix.lower(),
                    language=language,
                )
            )

    return RepoProfile(
        root=str(resolved_root),
        total_files=len(files),
        total_dirs=dir_count,
        languages=dict(sorted(language_counts.items())),
        manifests=sorted(manifests),
        lockfiles=sorted(lockfiles),
        has_git=(resolved_root / ".git").is_dir(),
        has_ci=has_ci,
        files=files,
    )
