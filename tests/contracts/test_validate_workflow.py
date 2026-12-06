"""Contract checks for .github/workflows/validate.yml.

Pinned policy (Pick-Your-AI/.github CONTRIBUTING.md, UAD-E17-WP02-T01):
- Only GitHub-owned actions (actions/*), SHA-pinned.
- Pull-request validation is unprivileged: contents read-only, no credentials.
"""
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
WORKFLOW = ROOT / ".github" / "workflows" / "validate.yml"

ALLOWED_ACTIONS = {"actions/checkout", "actions/setup-python"}


def workflow_text() -> str:
    return WORKFLOW.read_text(encoding="utf-8")


def test_workflow_file_exists():
    assert WORKFLOW.is_file(), WORKFLOW


def test_only_sha_pinned_github_owned_actions():
    uses_lines = [
        line for line in workflow_text().splitlines() if re.search(r"uses:\s*\S", line)
    ]
    assert uses_lines, "expected at least one pinned action"
    for line in uses_lines:
        match = re.search(r"uses:\s*([^@\s#]+)@([0-9a-f]{40})", line)
        assert match, f"action is not SHA-pinned: {line.strip()}"
        action, sha = match.groups()
        assert action in ALLOWED_ACTIONS, f"action outside actions/* allowlist: {action}"
        assert re.fullmatch(r"[0-9a-f]{40}", sha)


def test_python_3_12_pin():
    text = workflow_text()
    versions = re.findall(r"python-version:\s*([^\s#]+)", text)
    assert versions, "setup-python must declare python-version"
    assert all(value.strip("'\"") == "3.12" for value in versions), versions


def test_permissions_are_read_only():
    text = workflow_text()
    assert re.search(r"^permissions:\s*$", text, re.M), "top-level permissions missing"
    assert re.search(r"^\s*contents: read\s*$", text, re.M), "contents: read missing"
    assert "write-all" not in text
    assert not re.search(r"^\s*contents: write\s*$", text, re.M)


def test_runs_required_validation_commands():
    text = workflow_text()
    assert "git diff --check" in text
    assert "python3 -B scripts/validation/validate_artifacts.py" in text
    assert "pytest -q" in text


def test_postgres_verify_job_with_pinned_service():
    text = workflow_text()
    assert re.search(r"^  postgres-verify:\s*$", text, re.M), "postgres-verify job missing"
    assert "image: postgres:16.8-alpine" in text
    assert "database/verify_postgres.py" in text
    assert "hashFiles" in text, "verify script must run only when present"


def test_no_credentials_or_secrets():
    text = workflow_text()
    assert "secrets" not in text
    assert not re.search(r"\$\{\{\s*secrets\.", text)
    assert not re.search(r"(?i)(token|password)\s*:\s*\$", text)
