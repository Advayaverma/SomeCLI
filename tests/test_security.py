"""Unit tests for Phase 3 security analyzers (secrets, SAST, IaC)."""

from pathlib import Path

from somecli.analyzers import analyze_iac, analyze_sast, analyze_secrets
from somecli.walker import walk_repository


class TestSecretsAnalyzer:
    def test_detects_sensitive_files_provider_keys_and_entropy(self, tmp_path: Path) -> None:
        (tmp_path / ".env").write_text("PORT=8000\n", encoding="utf-8")
        # Construct tokens dynamically so this test file itself never triggers secret regexes
        aws_key = "AKIA" + "IOSFODNN7EXAMPLE"
        high_entropy_val = "x9K!mP2qL8vR4zW7nB5cT1yH6jD3fG"
        (tmp_path / "config.py").write_text(
            f'AWS_KEY = "{aws_key}"\napi_key = "{high_entropy_val}"\n',
            encoding="utf-8",
        )

        profile = walk_repository(tmp_path)
        rule_ids = {f.rule_id for f in analyze_secrets(profile, tmp_path)}
        assert "SC-SEC-001" in rule_ids
        assert "SC-SEC-002" in rule_ids
        assert "SC-SEC-003" in rule_ids

    def test_ignores_placeholders(self, tmp_path: Path) -> None:
        (tmp_path / "settings.py").write_text(
            'api_key = "your_example_placeholder_key_here"\n',
            encoding="utf-8",
        )
        profile = walk_repository(tmp_path)
        assert analyze_secrets(profile, tmp_path) == []


class TestSastAnalyzer:
    def test_python_ast_detects_vulnerabilities_and_ignores_comments(self, tmp_path: Path) -> None:
        (tmp_path / "vuln.py").write_text(
            "\n".join(
                [
                    "import hashlib, pickle, subprocess, yaml, requests",
                    "# eval('ignored comment')",
                    "def bad(user_input: str) -> None:",
                    "    eval(user_input)",
                    "    subprocess.run(user_input, shell=True)",
                    "    pickle.loads(b'123')",
                    "    yaml.load(user_input)",
                    "    hashlib.md5(b'abc')",
                    "    requests.get('https://example.com', verify=False)",
                ]
            )
            + "\n",
            encoding="utf-8",
        )

        profile = walk_repository(tmp_path)
        rule_ids = {f.rule_id for f in analyze_sast(profile, tmp_path)}
        assert rule_ids == {"SC-SAST-001", "SC-SAST-002", "SC-SAST-003", "SC-SAST-004"}

    def test_python_safe_yaml_and_subprocess_do_not_trigger(self, tmp_path: Path) -> None:
        (tmp_path / "safe.py").write_text(
            "\n".join(
                [
                    "import hashlib, subprocess, yaml",
                    "yaml.load('a: 1', Loader=yaml.SafeLoader)",
                    "subprocess.run(['echo', 'ok'], shell=False)",
                    "hashlib.sha256(b'abc')",
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        profile = walk_repository(tmp_path)
        assert analyze_sast(profile, tmp_path) == []

    def test_js_sast_patterns(self, tmp_path: Path) -> None:
        (tmp_path / "app.js").write_text(
            'const h = crypto.createHash("md5");\nchild_process.exec(cmd);\n',
            encoding="utf-8",
        )
        profile = walk_repository(tmp_path)
        rule_ids = {f.rule_id for f in analyze_sast(profile, tmp_path)}
        assert rule_ids == {"SC-SAST-001", "SC-SAST-003"}


class TestIacAnalyzer:
    def test_dockerfile_and_github_workflow_findings(self, tmp_path: Path) -> None:
        (tmp_path / "Dockerfile").write_text(
            "FROM python:latest\nRUN pip install flask\n",
            encoding="utf-8",
        )
        wf_dir = tmp_path / ".github" / "workflows"
        wf_dir.mkdir(parents=True)
        (wf_dir / "ci.yml").write_text(
            "\n".join(
                [
                    "on: pull_request_target",
                    "jobs:",
                    "  build:",
                    "    steps:",
                    "      - uses: actions/checkout@v4",
                    "      - run: echo ${{ github.event.pull_request.title }}",
                ]
            )
            + "\n",
            encoding="utf-8",
        )

        profile = walk_repository(tmp_path)
        rule_ids = {f.rule_id for f in analyze_iac(profile, tmp_path)}
        assert rule_ids == {"SC-IAC-001", "SC-IAC-002", "SC-IAC-003", "SC-IAC-004"}

    def test_hardened_dockerfile_and_sha_pinned_workflow_pass(self, tmp_path: Path) -> None:
        (tmp_path / "Dockerfile").write_text(
            "FROM python:3.12-slim\nUSER appuser\n",
            encoding="utf-8",
        )
        wf_dir = tmp_path / ".github" / "workflows"
        wf_dir.mkdir(parents=True)
        (wf_dir / "ci.yml").write_text(
            "on: push\njobs:\n  test:\n    steps:\n"
            "      - uses: actions/checkout@b4ffde65f46336ab88eb53be808477a3936bae11\n",
            encoding="utf-8",
        )

        profile = walk_repository(tmp_path)
        assert analyze_iac(profile, tmp_path) == []
