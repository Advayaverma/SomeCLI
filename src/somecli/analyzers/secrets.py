"""Secret and credential scanner (sensitive files, provider regexes, Shannon entropy)."""

import math
import re
from collections import Counter
from pathlib import Path, PurePosixPath

from somecli.models import Finding, RepoProfile
from somecli.rules import make_finding

MAX_SCAN_BYTES = 1_048_576
MIN_ENTROPY_LEN = 20
MIN_SHANNON_ENTROPY = 3.8

SENSITIVE_FILENAMES: frozenset[str] = frozenset(
    {
        ".env",
        ".env.local",
        ".env.production",
        ".env.staging",
        "id_rsa",
        "id_ed25519",
        "id_dsa",
        "credentials.json",
    }
)

SENSITIVE_EXTENSIONS: frozenset[str] = frozenset({".pem", ".key", ".p12", ".pfx"})

PROVIDER_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("AWS Access Key ID", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("GitHub Personal Access Token", re.compile(r"\bghp_[A-Za-z0-9]{36}\b")),
    ("GitHub Fine-Grained Token", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{22,}\b")),
    ("Stripe Live Secret Key", re.compile(r"\bsk_live_[0-9A-Za-z]{24,}\b")),
    ("Slack Token", re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b")),
    (
        "Private Key Header",
        re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----"),
    ),
)

ASSIGNMENT_PATTERN = re.compile(
    r"""(?i)\b(?:api_?key|secret(?:_?key)?|password|passwd|auth_?token|access_?token|private_?key)\b\s*[:=]\s*["']([^"'\s]{20,})["']"""
)

PLACEHOLDER_SUBSTRINGS: frozenset[str] = frozenset(
    {
        "changeme",
        "dummy",
        "example",
        "placeholder",
        "replace_me",
        "sample",
        "your_",
        "xxxx",
    }
)

SKIP_TEXT_EXTENSIONS: frozenset[str] = frozenset(
    {".lock", ".png", ".jpg", ".jpeg", ".gif", ".ico", ".woff", ".woff2", ".pdf", ".zip"}
)


def _shannon_entropy(value: str) -> float:
    """Calculate Shannon entropy in bits per character."""
    if not value:
        return 0.0
    counts = Counter(value)
    length = len(value)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def _is_placeholder(value: str) -> bool:
    lowered = value.lower()
    return any(token in lowered for token in PLACEHOLDER_SUBSTRINGS)


def analyze_secrets(profile: RepoProfile, root: Path) -> list[Finding]:
    """Scan repository files for committed credential files, provider tokens, and secrets."""
    findings: list[Finding] = []
    resolved_root = root.resolve()

    for entry in profile.files:
        name = PurePosixPath(entry.relative_path).name
        name_lower = name.lower()

        if name_lower in SENSITIVE_FILENAMES or entry.extension in SENSITIVE_EXTENSIONS:
            findings.append(
                make_finding(
                    "SC-SEC-001",
                    f"Sensitive file '{entry.relative_path}' should not be committed.",
                    file_path=entry.relative_path,
                    line=1,
                )
            )
            continue

        if entry.size_bytes > MAX_SCAN_BYTES or entry.extension in SKIP_TEXT_EXTENSIONS:
            continue
        if name in {"uv.lock", "package-lock.json", "yarn.lock", "pnpm-lock.yaml", "Cargo.lock"}:
            continue

        full_path = resolved_root / entry.relative_path
        try:
            content = full_path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue

        for line_no, line in enumerate(content.splitlines(), start=1):
            matched_provider = False
            for label, pattern in PROVIDER_PATTERNS:
                if pattern.search(line):
                    findings.append(
                        make_finding(
                            "SC-SEC-002",
                            f"Potential {label} detected.",
                            file_path=entry.relative_path,
                            line=line_no,
                        )
                    )
                    matched_provider = True
                    break

            if matched_provider:
                continue

            for match in ASSIGNMENT_PATTERN.finditer(line):
                candidate = match.group(1)
                if len(candidate) < MIN_ENTROPY_LEN or _is_placeholder(candidate):
                    continue
                if _shannon_entropy(candidate) >= MIN_SHANNON_ENTROPY:
                    findings.append(
                        make_finding(
                            "SC-SEC-003",
                            "High-entropy secret literal assigned to sensitive variable.",
                            file_path=entry.relative_path,
                            line=line_no,
                        )
                    )
                    break

    return findings
