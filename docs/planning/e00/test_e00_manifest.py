"""Offline manifest contract validation for docs/planning/e00/manifest.md (#166).

Validates synthetic desired-state manifests against the fixed schema and
renders a human-readable planned-versus-observed diff. Verifies the hard
gates: duplicate stable keys rejected, wrong repo rejected, live_mode
never defaulted, secret markers rejected, approvals required, and the
diff lines carry match/drift dispositions. Standard library only
(Python 3.12+); no network calls, no tokens. ZERO __init__.py in
docs/planning/e00/.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any, Mapping

ROOT = Path(__file__).resolve().parents[3]  # docs/planning/e00 -> repo root
assert (ROOT / "packages").is_dir(), "repo root marker missing (off-by-one?)"

MANIFEST_DOC = ROOT / "docs" / "planning" / "e00" / "manifest.md"
FIXTURE = ROOT / "tests" / "fixtures" / "planning" / "e00" / "manifest.json"
LIVE_MANIFEST = ROOT / "project" / "manifest.yaml"

SCHEMA_VERSION = "1.0.0"
TOP_LEVEL_KEYS = {"schema_version", "repo", "project_id", "live_mode", "planned", "approvals"}
SECRET_MARKERS = ("ghp_", "github_pat_", "BEGIN PRIVATE KEY", "token", "secret", "password")


class ManifestError(Exception):
    def __init__(self, disposition: str) -> None:
        self.disposition = disposition
        super().__init__(disposition)


def validate_manifest(manifest: Mapping[str, Any], declared_repository: str) -> list[str]:
    """Validate a manifest against the fixed schema; returns error codes."""
    errors: list[str] = []
    for key in manifest:
        if key not in TOP_LEVEL_KEYS:
            errors.append("unknown_key")
    if manifest.get("schema_version") != SCHEMA_VERSION:
        errors.append("invalid_schema_version")
    if manifest.get("repo") != declared_repository:
        errors.append("wrong_repo")
    if "live_mode" not in manifest:
        errors.append("explicit_live_mode_required")  # never a default
    planned = manifest.get("planned")
    if isinstance(planned, list):
        keys = [entry.get("key") for entry in planned]
        if len(keys) != len(set(keys)):
            errors.append("duplicate_stable_key")
    elif isinstance(planned, Mapping):
        # mapping keys are inherently unique; duplicate detection applies to
        # list-form manifests, which the fixture exercises
        pass
    for value in _all_values(manifest):
        if isinstance(value, str) and any(marker in value for marker in SECRET_MARKERS):
            errors.append("secret_marker")
            break
    approvals = manifest.get("approvals")
    if not approvals:
        errors.append("approvals_required")
    return errors


def _all_values(value: Any) -> list[Any]:
    values: list[Any] = []
    if isinstance(value, Mapping):
        for key, child in value.items():
            values.append(key)
            values.extend(_all_values(child))
    elif isinstance(value, (list, tuple)):
        for child in value:
            values.extend(_all_values(child))
    else:
        values.append(value)
    return values


def render_diff(planned: Mapping[str, Any], observed: Mapping[str, Any]) -> dict[str, Any]:
    """Render a human-readable planned-versus-observed diff."""
    lines: list[str] = []
    match_count = 0
    drift_count = 0
    for key in sorted(planned):
        planned_value = planned[key]
        observed_value = observed.get(key, "<missing>")
        if observed_value == planned_value:
            disposition = "match"
            match_count += 1
        else:
            disposition = "drift"
            drift_count += 1
        lines.append(
            f'key={key}: planned="{planned_value}" observed="{observed_value}" -> {disposition}'
        )
    observed_only = sorted(set(observed) - set(planned))
    return {
        "diff_lines": lines,
        "match_count": match_count,
        "drift_count": drift_count,
        "observed_only": observed_only,
    }


def _fixture() -> dict:
    return json.loads(FIXTURE.read_text(encoding="utf-8"))


# ------------------------------------------------------------------- fixture

def test_fixture_metadata_and_cases() -> None:
    fixture = _fixture()
    assert fixture.get("synthetic_only") is True
    assert fixture.get("contains_real_pii_or_serials") is False
    assert fixture["schema_version"] == SCHEMA_VERSION
    assert len(fixture["cases"]) == 7


def test_fixture_commits_no_secrets() -> None:
    rendered = json.dumps(_fixture())
    for marker in ("ghp_", "github_pat_", "BEGIN PRIVATE KEY"):
        assert marker not in rendered, marker


# -------------------------------------------------------------------- cases

def test_every_fixture_case() -> None:
    fixture = _fixture()
    declared_repository = fixture["declared_repository"]
    for case in fixture["cases"]:
        expected = case["expected"]
        errors = validate_manifest(case["manifest"], declared_repository)
        assert errors == expected["errors"], case["case_id"]
        if "diff_lines" in expected:
            diff = render_diff(case["manifest"]["planned"], case["observed"])
            assert len(diff["diff_lines"]) == expected["diff_lines"], case["case_id"]
            assert diff["match_count"] == expected["match_count"], case["case_id"]
            assert diff["drift_count"] == expected["drift_count"], case["case_id"]
            assert diff["observed_only"] == expected["observed_only"], case["case_id"]
            for line in diff["diff_lines"]:
                assert "->" in line and ("match" in line or "drift" in line), case["case_id"]


def test_duplicate_stable_keys_rejected() -> None:
    fixture = _fixture()
    case = next(c for c in fixture["cases"] if c["case_id"] == "MANIFEST-002-DUPLICATE-STABLE-KEYS-REJECTED")
    errors = validate_manifest(case["manifest"], fixture["declared_repository"])
    assert "duplicate_stable_key" in errors


def test_wrong_repo_rejected() -> None:
    fixture = _fixture()
    case = next(c for c in fixture["cases"] if c["case_id"] == "MANIFEST-003-WRONG-REPO-REJECTED")
    errors = validate_manifest(case["manifest"], fixture["declared_repository"])
    assert "wrong_repo" in errors


def test_live_mode_never_defaulted() -> None:
    fixture = _fixture()
    case = next(c for c in fixture["cases"] if c["case_id"] == "MANIFEST-004-LIVE-MODE-NEVER-DEFAULTED")
    errors = validate_manifest(case["manifest"], fixture["declared_repository"])
    assert "explicit_live_mode_required" in errors


def test_diff_rendering_is_human_readable() -> None:
    fixture = _fixture()
    case = next(c for c in fixture["cases"] if c["case_id"] == "MANIFEST-006-PLANNED-VS-OBSERVED-DIFF-RENDERED")
    diff = render_diff(case["manifest"]["planned"], case["observed"])
    expected_lines = {
        'key=title: planned="Universal Asset & Computational Discovery" observed="Universal Asset & Computational Discovery" -> match',
        'key=visibility: planned="private" observed="private" -> match',
        'key=invented_field: planned="not-in-observed" observed="<missing>" -> drift',
    }
    assert set(diff["diff_lines"]) == expected_lines


def test_live_manifest_is_machine_readable_and_secret_free() -> None:
    text = LIME_MANIFEST_READ()
    assert '"repository"' in text
    assert '"id"' in text
    for marker in ("ghp_", "github_pat_", "BEGIN PRIVATE KEY"):
        assert marker not in text, marker


def LIME_MANIFEST_READ() -> str:
    return LIVE_MANIFEST.read_text(encoding="utf-8")


# ---------------------------------------------------------------- doc sync

def _doc() -> str:
    return MANIFEST_DOC.read_text(encoding="utf-8")


def test_doc_shape_and_gates() -> None:
    doc = _doc()
    shape = doc.split("<!-- BEGIN shape -->", 1)[1].split("<!-- END shape -->", 1)[0]
    for phrase in ("schema_version", "repo", "project_id", "live_mode", "planned", "approvals"):
        assert phrase in shape, phrase
    gates = doc.split("<!-- BEGIN gates -->", 1)[1].split("<!-- END gates -->", 1)[0]
    for phrase in ("duplicate_stable_key", "wrong_repo", "explicit_live_mode_required",
                   "secret_marker", "approvals_required", "unknown_key"):
        assert phrase in gates, phrase
    diff = doc.split("<!-- BEGIN diff -->", 1)[1].split("<!-- END diff -->", 1)[0]
    for phrase in ("match | drift", "<missing>", "observed_only"):
        assert phrase in diff, phrase


def test_doc_links_resolve_and_commit_no_secrets() -> None:
    doc = _doc()
    for match in re.finditer(r"\[[^\]]*\]\(([^)]+)\)", doc):
        target = match.group(1).strip()
        if target.startswith("http"):
            continue
        resolved = (MANIFEST_DOC.parent / target.split("#", 1)[0]).resolve()
        assert resolved.exists(), target
        assert str(resolved).startswith(str(ROOT)), target
    for marker in ("BEGIN PRIVATE KEY", "ghp_", "github_pat_"):
        assert marker not in doc, marker
