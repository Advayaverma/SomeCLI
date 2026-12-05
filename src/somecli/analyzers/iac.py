"""Infrastructure-as-Code and CI/CD security analyzer (Dockerfiles, GitHub Actions)."""

import re
from pathlib import Path

from somecli.models import Finding, RepoProfile
from somecli.rules import make_finding

_SHA_PIN_RE = re.compile(r"@[0-9a-fA-F]{40}\b")
_USES_RE = re.compile(r"^\s*-?\s*uses:\s*([^\s#]+)")
_EVENT_INTERP_RE = re.compile(r"\$\{\{\s*github\.event\.[^}]+\}\}")


def _scan_dockerfile(rel_path: str, content: str) -> list[Finding]:
    """Check Dockerfile for root user execution and unpinned base images."""
    findings: list[Finding] = []
    last_user: str | None = None
    last_user_line = 1

    for line_no, raw_line in enumerate(content.splitlines(), start=1):
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue

        upper = line.upper()
        if upper.startswith("FROM "):
            image_part = line.split()[1] if len(line.split()) > 1 else ""
            image_lower = image_part.lower()
            if (
                image_lower != "scratch"
                and "@sha256:" not in image_lower
                and (image_lower.endswith(":latest") or ":" not in image_lower)
            ):
                findings.append(
                    make_finding(
                        "SC-IAC-002",
                        f"Base image '{image_part}' is unpinned or uses :latest.",
                        file_path=rel_path,
                        line=line_no,
                    )
                )
        elif upper.startswith("USER "):
            parts = line.split()
            if len(parts) > 1:
                last_user = parts[1]
                last_user_line = line_no

    if last_user is None:
        findings.append(
            make_finding(
                "SC-IAC-001",
                "Dockerfile has no USER instruction and defaults to root.",
                file_path=rel_path,
                line=1,
            )
        )
    elif last_user.lower() in {"root", "0"}:
        findings.append(
            make_finding(
                "SC-IAC-001",
                f"Dockerfile final USER is '{last_user}' (root).",
                file_path=rel_path,
                line=last_user_line,
            )
        )

    return findings


def _scan_github_workflow(rel_path: str, content: str) -> list[Finding]:
    """Check GitHub Actions workflow for unpinned actions and script injection risks."""
    findings: list[Finding] = []

    for line_no, raw_line in enumerate(content.splitlines(), start=1):
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue

        uses_match = _USES_RE.match(raw_line)
        if uses_match:
            action_ref = uses_match.group(1).strip("\"'")
            if not action_ref.startswith("./") and not _SHA_PIN_RE.search(action_ref):
                findings.append(
                    make_finding(
                        "SC-IAC-003",
                        f"Action '{action_ref}' is not pinned to a 40-char commit SHA.",
                        file_path=rel_path,
                        line=line_no,
                    )
                )

        if "pull_request_target" in stripped:
            findings.append(
                make_finding(
                    "SC-IAC-004",
                    "Workflow uses pull_request_target; verify PR code is never checked out.",
                    file_path=rel_path,
                    line=line_no,
                )
            )
        elif _EVENT_INTERP_RE.search(raw_line):
            findings.append(
                make_finding(
                    "SC-IAC-004",
                    "Direct ${{ github.event.* }} interpolation can allow workflow injection.",
                    file_path=rel_path,
                    line=line_no,
                )
            )

    return findings


def analyze_iac(profile: RepoProfile, root: Path) -> list[Finding]:
    """Analyze Dockerfiles and GitHub Actions workflows for security misconfigurations."""
    findings: list[Finding] = []
    resolved_root = root.resolve()

    for entry in profile.files:
        is_dockerfile = entry.language == "Dockerfile"
        is_gh_workflow = entry.relative_path.startswith(".github/workflows/") and (
            entry.extension in {".yml", ".yaml"}
        )
        if not (is_dockerfile or is_gh_workflow):
            continue

        full_path = resolved_root / entry.relative_path
        try:
            content = full_path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue

        if is_dockerfile:
            findings.extend(_scan_dockerfile(entry.relative_path, content))
        else:
            findings.extend(_scan_github_workflow(entry.relative_path, content))

    return findings
