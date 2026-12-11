"""Contract checks for .github/workflows/postgres-verify.yml.

Ensures the pin-safe PostgreSQL 16 verification workflow stays unprivileged,
uses only SHA-pinned GitHub-owned actions, runs Python 3.12 + postgres:16.8-alpine,
and leaves .github/workflows/validate.yml unmodified.
"""
import hashlib
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
PG_WORKFLOW = ROOT / ".github" / "workflows" / "postgres-verify.yml"
VALIDATE_WORKFLOW = ROOT / ".github" / "workflows" / "validate.yml"

ALLOWED_ACTIONS = {"actions/checkout", "actions/setup-python"}
PINNED_VALIDATE_SHA256 = "cf12622d0f7615dec6264a0b3ca6b87eb70a1e9d3e3add40062d8808b9715056"


def _workflow_text() -> str:
    return PG_WORKFLOW.read_text(encoding="utf-8")


def test_postgres_verify_workflow_exists_and_validate_unchanged() -> None:
    assert PG_WORKFLOW.is_file(), PG_WORKFLOW
    actual_validate = hashlib.sha256(VALIDATE_WORKFLOW.read_bytes()).hexdigest()
    assert actual_validate == PINNED_VALIDATE_SHA256


def test_only_sha_pinned_github_owned_actions() -> None:
    uses_lines = [
        line for line in _workflow_text().splitlines() if re.search(r"uses:\s*\S", line)
    ]
    assert len(uses_lines) == 2
    for line in uses_lines:
        match = re.search(r"uses:\s*([^@\s#]+)@([0-9a-f]{40})", line)
        assert match, f"action is not SHA-pinned: {line.strip()}"
        action, sha = match.groups()
        assert action in ALLOWED_ACTIONS, f"action outside allowlist: {action}"
        assert re.fullmatch(r"[0-9a-f]{40}", sha)


def test_permissions_python_and_postgres_pins() -> None:
    text = _workflow_text()
    assert re.search(r"^permissions:\s*$", text, re.M)
    assert len(re.findall(r"^\s*contents:\s*read\s*$", text, re.M)) >= 2
    assert "write-all" not in text
    assert not re.search(r"^\s*contents:\s*write\s*$", text, re.M)

    versions = re.findall(r"python-version:\s*([^\s#]+)", text)
    assert versions and all(v.strip("'\"") == "3.12" for v in versions), versions
    assert "image: postgres:16.8-alpine" in text
    assert "UAD_TEST_PG_DSN:" in text
    assert "python3 -B database/verify_postgres.py" in text
    assert "python3 -B database/architecture/storage/verify_storage.py" in text
    assert "PYTHONPATH=packages pytest -q database/" in text


def test_no_credentials_or_secrets() -> None:
    text = _workflow_text()
    assert "secrets" not in text
    assert not re.search(r"\$\{\{\s*secrets\.", text)
    assert not re.search(r"(?i)(token|password)\s*:\s*\$", text)


def test_live_postgres_tests_outside_database_run_in_ci() -> None:
    """Tests that read UAD_TEST_PG_DSN skip without it, so this step is their only CI run."""
    text = _workflow_text()
    assert "name: Run live PostgreSQL 16 tests outside database/" in text
    assert "grep -rlE 'UAD_TEST_PG_DSN|admin_from_env' tests migrations deploy --include='test_*.py'" in text
    assert 'test "${#live_tests[@]}" -gt 0' in text
    assert 'PYTHONPATH=packages pytest -q "${live_tests[@]}"' in text
