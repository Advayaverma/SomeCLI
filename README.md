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
- **Configuration & suppressions:** Supports `.somecli.toml` or `pyproject.toml` `[tool.somecli]` (`ignore_rules`, `exclude_paths`, `fail_on`) and inline `# somecli: ignore <RULE-ID>` comments.
- **CI-ready output & exit codes:** Supports `--format text`, `--format json`, and `--format sarif` (SARIF 2.1.0), `--fail-on <severity>`, and `explain <rule-id>`.

## Installation

Requires Python 3.12+ and [`uv`](https://docs.astral.sh/uv/).

```bash
git clone https://github.com/Advayaverma/SomeCLI.git
cd SomeCLI
uv sync --extra dev
```

## How to Use

### 1. Scan a Repository
Point `somecli scan` at the current directory or any local repository path:

```bash
uv run somecli scan .
uv run somecli scan /path/to/your/repo
```

### 2. Choose an Output Format
Use `--format` (`-f`) to switch between terminal tables, JSON, and SARIF 2.1.0:

```bash
uv run somecli scan . --format text
uv run somecli scan . --format json
uv run somecli scan . --format sarif > results.sarif
```

### 3. Gate CI/CD Pipelines with `--fail-on`
Set the minimum severity that causes exit code `1` (`critical`, `high`, `medium`, `low`, or `info`; default is `high`):

```bash
uv run somecli scan . --fail-on medium
```

Exit codes:
- `0`: No findings at or above the `--fail-on` threshold
- `1`: One or more findings meet or exceed the threshold
- `2`: Invalid path, unknown rule ID, or runtime error

### 4. Offline & Hybrid External Scanning
Skip OSV.dev network calls with `--offline`, or include `gitleaks`, `semgrep`, and `trivy` (when installed on `PATH`) with `--include-external`:

```bash
uv run somecli scan . --offline
uv run somecli scan . --include-external
```

### 5. Explain a Rule
Look up the description, CWE mapping, and remediation steps for any rule ID:

```bash
uv run somecli explain SC-HYG-001
uv run somecli explain SC-SAST-001
```

### 6. Configure Ignores & Inline Suppressions
Create `.somecli.toml` at your repository root (or add `[tool.somecli]` to `pyproject.toml`):

```toml
ignore_rules = ["SC-HYG-004"]
exclude_paths = ["examples/*", "legacy/**"]
fail_on = "high"
```

Suppress individual lines with `# somecli: ignore SC-SAST-001` (or `// somecli: ignore` for all rules on that line).

## Development

Run the full verification chain:

```bash
uv run mypy . --strict
uv run ruff check .
uv run ruff format --check .
uv run pytest -v --tb=short
```
