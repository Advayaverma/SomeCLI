"""Repository hygiene analyzer (documentation, licensing, CI, lockfiles)."""

from pathlib import PurePosixPath

from somecli.models import Finding, RepoProfile
from somecli.rules import make_finding

MANIFEST_LOCKFILE_PAIRS: dict[str, frozenset[str]] = {
    "package.json": frozenset({"package-lock.json", "pnpm-lock.yaml", "yarn.lock", "bun.lockb"}),
    "pyproject.toml": frozenset({"uv.lock", "poetry.lock", "Pipfile.lock", "pdm.lock"}),
    "Cargo.toml": frozenset({"Cargo.lock"}),
    "go.mod": frozenset({"go.sum"}),
    "Gemfile": frozenset({"Gemfile.lock"}),
    "composer.json": frozenset({"composer.lock"}),
}


def analyze_hygiene(profile: RepoProfile) -> list[Finding]:
    """Check repository hygiene essentials and manifest/lockfile pairing."""
    findings: list[Finding] = []
    rel_paths = {f.relative_path for f in profile.files}
    root_names_lower = {PurePosixPath(p).name.lower() for p in rel_paths if "/" not in p}

    has_readme = any(name == "readme" or name.startswith("readme.") for name in root_names_lower)
    if not has_readme:
        findings.append(
            make_finding(
                "SC-HYG-001",
                "No README file found at the repository root.",
            )
        )

    has_license = any(
        name in {"license", "copying"} or name.startswith("license.") for name in root_names_lower
    )
    if not has_license:
        findings.append(
            make_finding(
                "SC-HYG-002",
                "No LICENSE file found at the repository root.",
            )
        )

    if ".gitignore" not in rel_paths:
        findings.append(
            make_finding(
                "SC-HYG-003",
                "No .gitignore file found at the repository root.",
            )
        )

    has_security = "security.md" in root_names_lower or ".github/security.md" in {
        p.lower() for p in rel_paths
    }
    if not has_security:
        findings.append(
            make_finding(
                "SC-HYG-004",
                "No SECURITY.md vulnerability disclosure policy found.",
            )
        )

    if not profile.has_ci:
        findings.append(
            make_finding(
                "SC-HYG-005",
                "No CI/CD workflow configuration detected.",
            )
        )

    lockfile_set = set(profile.lockfiles)
    root_lockfiles = {PurePosixPath(lf).name for lf in lockfile_set if "/" not in lf}

    for manifest_rel in profile.manifests:
        manifest_path = PurePosixPath(manifest_rel)
        expected_locks = MANIFEST_LOCKFILE_PAIRS.get(manifest_path.name)
        if expected_locks is None:
            continue

        parent = manifest_path.parent
        sibling_locks = {
            (parent / lock_name).as_posix() if str(parent) != "." else lock_name
            for lock_name in expected_locks
        }
        has_local_lock = bool(sibling_locks & lockfile_set)
        has_root_lock = bool(expected_locks & root_lockfiles)
        if not (has_local_lock or has_root_lock):
            expected_str = ", ".join(sorted(expected_locks))
            findings.append(
                make_finding(
                    "SC-HYG-006",
                    f"Manifest '{manifest_rel}' has no lockfile (expected one of: {expected_str}).",
                    file_path=manifest_rel,
                    line=1,
                )
            )

    return findings
