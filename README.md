# someCLI

A polyglot Python CLI to inspect repository structure and detect software engineering (SWE) quality discrepancies and security vulnerabilities, built for both local developer workflows and CI/CD gates.

## Features

- **`.gitignore`-aware discovery:** Walks repositories while respecting `.gitignore` rules and skipping build/cache/dependency directories.
- **Stack & structure profiling:** Detects programming languages, package manifests, lockfiles, Git initialization, and CI/CD configurations.
- **SWE & structure hygiene:** Checks for `README`, `LICENSE`, `.gitignore`, `SECURITY.md`, CI workflows, manifest/lockfile pairing, deep nesting, oversized files, and missing test suites.
- **Built-in security analyzers:**
  - **Secrets:** Committed credential files (`.env`, `.pem`, `.key`), provider token regexes, and Shannon-entropy secret assignments.
  - **SAST:** Python AST and JS/TS checks for dangerous execution, unsafe deserialization, weak hashes, and TLS verification bypass.
  - **IaC & CI/CD:** Dockerfile `root`/`:latest` checks and GitHub Actions unpinned actions / injection hazards.
  - **SCA (OSV.dev):** Lockfile parsing (`uv.lock`, `requirements.txt`, `package-lock.json`, `Cargo.lock`, `go.sum`) with OSV.dev advisory lookups (`--offline` supported).
- **Hybrid external adapters:** Optionally runs `gitleaks`, `semgrep`, and `trivy` when installed on `PATH` (`--include-external`) and normalizes findings.
- **CI-ready output & exit codes:** Supports `--format text` (Rich terminal tables) and `--format json`, `--fail-on <severity>` (`0` clean, `1` threshold exceeded, `2` error), and `explain <rule-id>`.

## Installation

Requires Python 3.12+ and [`uv`](https://docs.astral.sh/uv/).

```bash
git clone https://github.com/Advayaverma/SomeCLI.git
cd SomeCLI
uv sync --extra dev
```

## Usage

```bash
# Scan the current repository
uv run somecli scan .

# Skip network-based OSV.dev lookups
uv run somecli scan . --offline

# Include external scanners (gitleaks, semgrep, trivy) if installed
uv run somecli scan . --include-external

# Output JSON for CI/tooling
uv run somecli scan . --format json

# Fail with exit code 1 if findings meet or exceed medium severity
uv run somecli scan . --fail-on medium

# Explain a rule ID
uv run somecli explain SC-HYG-001

# Show version
uv run somecli --version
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
2. **Phase 2 (Complete):** Rule registry, `explain <rule_id>`, repo hygiene checks, and structural metrics.
3. **Phase 3 (Complete):** Built-in secret scanning, AST/pattern SAST rules, and Dockerfile/GitHub Actions checks.
4. **Phase 4 (Complete):** Lockfile SCA via OSV.dev (`--offline`) and hybrid external adapters (`--include-external`).
5. **Phase 5 (Next):** SARIF 2.1.0 output, `.somecli.toml` config, and inline suppressions.
