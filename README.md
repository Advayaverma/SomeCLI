# RepoGuard

A polyglot Python CLI to inspect repository structure and detect software engineering (SWE) quality discrepancies and security vulnerabilities, built for both local developer workflows and CI/CD gates.

## Features

- **`.gitignore`-aware discovery:** Walks repositories while respecting `.gitignore` rules and skipping build/cache/dependency directories.
- **Stack & structure profiling:** Detects programming languages, package manifests, lockfiles, Git initialization, and CI/CD configurations.
- **CI-ready output & exit codes:** Supports `--format text` (Rich terminal tables) and `--format json`, with `--fail-on <severity>` (`0` clean, `1` findings at/above threshold, `2` error).

## Installation

Requires Python 3.12+ and [`uv`](https://docs.astral.sh/uv/).

```bash
git clone <your-repo-url>
cd someCLI
uv sync --extra dev
```

## Usage

```bash
# Scan the current repository
uv run repoguard scan .

# Output JSON for CI/tooling
uv run repoguard scan . --format json

# Fail with exit code 1 if findings meet or exceed medium severity
uv run repoguard scan . --fail-on medium

# Show version
uv run repoguard --version
```

## Development

Run the full verification chain:

```bash
uv run mypy . --strict
uv run ruff check .
uv run ruff format --check .
uv run pytest -v --tb=short
```

## Roadmap

1. **Phase 1 (Complete):** Project scaffolding, typed models, `.gitignore`-aware walker, and Typer CLI.
2. **Phase 2 (Next):** Rule registry, `explain <rule_id>`, repo hygiene checks, and structural metrics.
3. **Phase 3:** Built-in secret scanning, Tree-sitter SAST rules, and Dockerfile/GitHub Actions checks.
4. **Phase 4:** Lockfile SCA via OSV.dev and optional external adapters (`gitleaks`, `semgrep`, `trivy`).
5. **Phase 5:** SARIF 2.1.0 output, `.repoguard.toml` config, and inline suppressions.
