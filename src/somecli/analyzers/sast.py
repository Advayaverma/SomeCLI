"""Static Application Security Testing (SAST) analyzer."""

import ast
import re
from pathlib import Path

from somecli.models import Finding, RepoProfile
from somecli.rules import make_finding

MAX_SAST_BYTES = 1_048_576

JS_TS_PATTERNS: tuple[tuple[str, re.Pattern[str], str], ...] = (
    (
        "SC-SAST-001",
        re.compile(r"\b(?:eval|child_process\.exec)\s*\("),
        "Dangerous dynamic execution or shell call detected.",
    ),
    (
        "SC-SAST-003",
        re.compile(r"\bcreateHash\s*\(\s*['\"](?:md5|sha1)['\"]\s*\)"),
        "Weak cryptographic hash (MD5/SHA-1) used in createHash().",
    ),
    (
        "SC-SAST-004",
        re.compile(
            r"(?:rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['\"]0['\"])"
        ),
        "TLS certificate verification disabled.",
    ),
)


def _call_name(node: ast.expr) -> str:
    """Extract dotted call name from an AST Call.func node."""
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name):
        return f"{node.value.id}.{node.attr}"
    return ""


def _has_keyword_true(call: ast.Call, kw_name: str) -> bool:
    return any(
        kw.arg == kw_name and isinstance(kw.value, ast.Constant) and kw.value.value is True
        for kw in call.keywords
    )


def _has_keyword_false(call: ast.Call, kw_name: str) -> bool:
    return any(
        kw.arg == kw_name and isinstance(kw.value, ast.Constant) and kw.value.value is False
        for kw in call.keywords
    )


def _has_safe_yaml_loader(call: ast.Call) -> bool:
    for kw in call.keywords:
        if kw.arg == "Loader":
            loader_name = _call_name(kw.value)
            if "SafeLoader" in loader_name or "CSafeLoader" in loader_name:
                return True
            if isinstance(kw.value, ast.Name) and kw.value.id in {"SafeLoader", "CSafeLoader"}:
                return True
    return False


def _scan_python_ast(rel_path: str, source: str) -> list[Finding]:
    """Scan Python source using AST to avoid false positives in comments/strings."""
    try:
        tree = ast.parse(source, filename=rel_path)
    except SyntaxError:
        return []

    findings: list[Finding] = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        name = _call_name(node.func)
        line = node.lineno

        if name in {"eval", "exec", "os.system"}:
            findings.append(
                make_finding(
                    "SC-SAST-001",
                    f"Use of {name}() can lead to arbitrary code or command execution.",
                    file_path=rel_path,
                    line=line,
                )
            )
        elif name.startswith("subprocess.") and _has_keyword_true(node, "shell"):
            findings.append(
                make_finding(
                    "SC-SAST-001",
                    f"{name}() called with shell=True risks command injection.",
                    file_path=rel_path,
                    line=line,
                )
            )
        elif name in {"pickle.load", "pickle.loads"}:
            findings.append(
                make_finding(
                    "SC-SAST-002",
                    f"{name}() deserialization of untrusted data can execute arbitrary code.",
                    file_path=rel_path,
                    line=line,
                )
            )
        elif name == "yaml.load" and not _has_safe_yaml_loader(node):
            findings.append(
                make_finding(
                    "SC-SAST-002",
                    "yaml.load() called without SafeLoader; use yaml.safe_load() instead.",
                    file_path=rel_path,
                    line=line,
                )
            )
        elif name in {"hashlib.md5", "hashlib.sha1"}:
            findings.append(
                make_finding(
                    "SC-SAST-003",
                    f"Weak hash algorithm {name}() used.",
                    file_path=rel_path,
                    line=line,
                )
            )
        elif _has_keyword_false(node, "verify") and name.startswith(("requests.", "httpx.")):
            findings.append(
                make_finding(
                    "SC-SAST-004",
                    f"{name}() called with verify=False disables TLS verification.",
                    file_path=rel_path,
                    line=line,
                )
            )

    return findings


def _scan_js_ts(rel_path: str, source: str) -> list[Finding]:
    """Scan JavaScript/TypeScript source for common SAST anti-patterns."""
    findings: list[Finding] = []
    for line_no, line in enumerate(source.splitlines(), start=1):
        stripped = line.lstrip()
        if stripped.startswith("//") or stripped.startswith("/*"):
            continue
        for rule_id, pattern, message in JS_TS_PATTERNS:
            if pattern.search(line):
                findings.append(make_finding(rule_id, message, file_path=rel_path, line=line_no))
    return findings


def analyze_sast(profile: RepoProfile, root: Path) -> list[Finding]:
    """Run static security checks across supported source files."""
    findings: list[Finding] = []
    resolved_root = root.resolve()

    for entry in profile.files:
        if entry.size_bytes > MAX_SAST_BYTES:
            continue
        if entry.language not in {"Python", "JavaScript", "TypeScript"}:
            continue

        full_path = resolved_root / entry.relative_path
        try:
            source = full_path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue

        if entry.language == "Python":
            findings.extend(_scan_python_ast(entry.relative_path, source))
        else:
            findings.extend(_scan_js_ts(entry.relative_path, source))

    return findings
