"""Offline stdlib-only contract tests for UAD-E19-WP18-T01 (#1427).

Verifies docs/agents/prompts/subtask.md against
tests/fixtures/agents/e19-wp18-subtask.json and the executable verifier
tests/contracts/e19_wp18_draft_focused_independently_runn.py:

  - Doc-to-fixture parity across all five normative markdown tables and the
    Mermaid subtask contract diagram.
  - All relative markdown links resolve inside the repository with zero local
    home paths or secrets, and all pinned SHA-256 source inputs match disk.
  - Separation of target_artifact, fixture_inputs, non_goals,
    expected_observations, and unavailable_cases.
  - Rendering a read-only verifier and one owned fixture writer, verifying that
    the two roles differ and neither can write parent files.
  - Local verification subtask execution without clarifying scope and with zero
    parent-file writes.
  - Stop behavior modeling for fixture_not_found and insufficient_permission
    without replacing missing data and without fallback external access.
  - Golden output parity for success, skip, and refusal states.
  - Three-collection (user_data vs hardware_catalog/software_catalog), source
    payload lineage, and passive-only / separate compute opt-in boundaries.

100% offline, Python 3.12+ stdlib + pytest only, synthetic fixtures only.
"""

from __future__ import annotations

import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import shutil
import sys

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"

DOC_PATH = ROOT / "docs" / "agents" / "prompts" / "subtask.md"
FIXTURE_PATH = ROOT / "tests" / "fixtures" / "agents" / "e19-wp18-subtask.json"
VERIFIER_PATH = ROOT / "tests" / "contracts" / "e19_wp18_draft_focused_independently_runn.py"
DUAL_SOURCE_PATH = ROOT / "tests" / "fixtures" / "observations" / "dual-source.json"
OBS_SCHEMA_PATH = ROOT / "schemas" / "observations" / "v1.json"

LOCAL_PATH_RE = re.compile(
    r"(?i)(?:/Users/[A-Za-z0-9._-]+/|/home/[A-Za-z0-9._-]+/|C:\\\\?Users\\\\?[A-Za-z0-9._-]+\\\\?)"
)
SECRET_PATTERNS = (
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"),
    re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"),
    re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
)


def _load_verifier():
    spec = importlib.util.spec_from_file_location(
        "e19_wp18_draft_focused_independently_runn",
        VERIFIER_PATH,
    )
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


v = _load_verifier()
DOC_TEXT = DOC_PATH.read_text(encoding="utf-8")
FIXTURE_TEXT = FIXTURE_PATH.read_text(encoding="utf-8")
FIXTURE = json.loads(FIXTURE_TEXT)
DUAL_SOURCE = json.loads(DUAL_SOURCE_PATH.read_text(encoding="utf-8"))
OBS_SCHEMA = json.loads(OBS_SCHEMA_PATH.read_text(encoding="utf-8"))
PARENT_FILES = set(FIXTURE["parent_protected_files"])
ROLES_BY_ID = {role["role_id"]: role for role in FIXTURE["roles"]}


# --- 1. Doc parity, links, pinned inputs, and repo hygiene -------------------


def test_doc_parity_diagram_labels_and_pinned_inputs() -> None:
    assert FIXTURE["synthetic_only"] is True
    assert FIXTURE["contains_real_pii_or_serials"] is False
    assert FIXTURE["passive_discovery_only"] is True
    assert FIXTURE["compute_opt_in_default"] is False
    assert FIXTURE["fallback_external_access_allowed"] is False
    assert v.verify_doc_parity(DOC_TEXT, FIXTURE) == []
    assert v.verify_pinned_inputs(ROOT, FIXTURE) == []


def test_all_relative_links_resolve_inside_repo_and_hygiene_holds() -> None:
    links = [
        match.group(1).strip()
        for match in re.finditer(r"\[[^\]]+\]\(([^)]+)\)", DOC_TEXT)
        if not match.group(1).strip().startswith(("http://", "https://"))
    ]
    assert links, "expected relative links in docs/agents/prompts/subtask.md"
    for target in links:
        resolved = (DOC_PATH.parent / target).resolve()
        assert resolved.exists(), f"broken relative link: {target}"
        assert str(resolved).startswith(str(ROOT)), f"link escapes repo root: {target}"

    for text in (DOC_TEXT, FIXTURE_TEXT):
        assert LOCAL_PATH_RE.search(text) is None
        for rx in SECRET_PATTERNS:
            assert rx.search(text) is None


def test_diagram_and_pinned_digest_negative_mutations_fail_closed() -> None:
    stripped = DOC_TEXT.replace("Read-Only Verifier", "Generic Reviewer")
    violations = v.verify_diagram_labels(stripped, FIXTURE["diagram_required_labels"])
    assert any(item.startswith("missing_diagram_label:read_only_verifier:") for item in violations)

    bad_pin = copy.deepcopy(FIXTURE)
    bad_pin["pinned_inputs"][0]["sha256"] = "sha256:" + "0" * 64
    pin_errors = v.verify_pinned_inputs(ROOT, bad_pin)
    assert any(item.startswith("pinned_digest_mismatch:") for item in pin_errors)


# --- 2. Separated subtask sections & negative validation --------------------


def test_subtask_examples_validate_all_five_separated_sections() -> None:
    for key in ("read_only_verifier_subtask", "owned_fixture_writer_subtask"):
        subtask = FIXTURE["subtask_examples"][key]
        assert v.validate_subtask_definition(subtask, PARENT_FILES) == []


@pytest.mark.parametrize(
    ("mutator", "expected_error"),
    [
        (lambda s: s.pop("non_goals"), "missing_section:non_goals"),
        (lambda s: s.__setitem__("clarification_required", True), "clarification_must_not_be_required"),
        (
            lambda s: s["target_artifact"].__setitem__("owned_paths", ["docs/agents/orchestration.md"]),
            "parent_artifact_overlap:docs/agents/orchestration.md",
        ),
        (
            lambda s: s["target_artifact"].__setitem__("parent_files_written", ["docs/agents/orchestration.md"]),
            "parent_files_written_must_be_empty",
        ),
        (
            lambda s: s["fixture_inputs"][0].__setitem__("sha256", "not-pinned"),
            "missing_or_invalid_pin:schemas/observations/v1.json",
        ),
        (
            lambda s: s["fixture_inputs"][0].__setitem__("path", "https://example.invalid/obs.json"),
            "non_repo_fixture_path:https://example.invalid/obs.json",
        ),
        (
            lambda s: s["expected_observations"].__setitem__("unverified_fields", []),
            "unverified_fields_must_be_explicit",
        ),
        (
            lambda s: s["unavailable_cases"][0].__setitem__("replace_missing_data", True),
            "unavailable_case_must_not_replace_data:UC-FIXTURE-NOT-FOUND",
        ),
        (
            lambda s: s["unavailable_cases"][0].__setitem__("fallback_external_access", True),
            "unavailable_case_must_not_fallback:UC-FIXTURE-NOT-FOUND",
        ),
        (
            lambda s: s.__setitem__(
                "unavailable_cases",
                [c for c in s["unavailable_cases"] if c["reason"] != "fixture_not_found"],
            ),
            "missing_unavailable_case:fixture_not_found",
        ),
    ],
)
def test_subtask_definition_negative_mutations_fail_closed(mutator, expected_error: str) -> None:
    subtask = copy.deepcopy(FIXTURE["subtask_examples"]["owned_fixture_writer_subtask"])
    mutator(subtask)
    errors = v.validate_subtask_definition(subtask, PARENT_FILES)
    assert expected_error in errors


# --- 3. Read-only verifier vs owned fixture writer role rendering -----------


def test_render_read_only_verifier_and_owned_fixture_writer_roles_differ() -> None:
    ro_subtask = FIXTURE["subtask_examples"]["read_only_verifier_subtask"]
    wr_subtask = FIXTURE["subtask_examples"]["owned_fixture_writer_subtask"]

    ro_render = v.render_subtask_prompt(
        ro_subtask, ROLES_BY_ID["subtask-verifier-ro"], PARENT_FILES
    )
    wr_render = v.render_subtask_prompt(
        wr_subtask, ROLES_BY_ID["subtask-fixture-writer"], PARENT_FILES
    )

    assert v.verify_rendered_roles_differ(ro_render, wr_render) == []
    assert ro_render["role_id"] == "subtask-verifier-ro"
    assert ro_render["permission_ceiling"] == "read_only"
    assert ro_render["writable_paths"] == []
    assert ro_render["can_write_fixtures"] is False
    assert ro_render["can_write_parent"] is False

    assert wr_render["role_id"] == "subtask-fixture-writer"
    assert wr_render["permission_ceiling"] == "write_scoped_artifact"
    assert wr_render["writable_paths"] == ["tests/fixtures/agents/synthetic-subtask-sample.json"]
    assert wr_render["can_write_fixtures"] is True
    assert wr_render["can_write_parent"] is False

    for header in (
        "[1. TARGET ARTIFACT]",
        "[2. FIXTURE INPUTS]",
        "[3. NON-GOALS]",
        "[4. EXPECTED OBSERVATIONS]",
        "[5. UNAVAILABLE CASES]",
    ):
        assert header in ro_render["rendered_text"]
        assert header in wr_render["rendered_text"]
        assert header in DOC_TEXT


def test_render_role_negative_boundaries_fail_closed() -> None:
    ro_subtask = copy.deepcopy(FIXTURE["subtask_examples"]["read_only_verifier_subtask"])
    with pytest.raises(ValueError, match="Role mismatch"):
        v.render_subtask_prompt(ro_subtask, ROLES_BY_ID["subtask-fixture-writer"], PARENT_FILES)

    bad_role = copy.deepcopy(ROLES_BY_ID["subtask-verifier-ro"])
    bad_role["can_write_parent"] = True
    with pytest.raises(ValueError, match="never write parent files"):
        v.render_subtask_prompt(ro_subtask, bad_role, PARENT_FILES)


# --- 4. Local run, stop behaviors (ST01), and golden output parity ----------


def test_local_verification_subtask_runs_without_clarification_and_matches_golden_success() -> None:
    ro_subtask = FIXTURE["subtask_examples"]["read_only_verifier_subtask"]
    ro_role = ROLES_BY_ID["subtask-verifier-ro"]

    parent_hashes_before = {
        p: hashlib.sha256((ROOT / p).read_bytes()).hexdigest()
        for p in PARENT_FILES
        if (ROOT / p).is_file()
    }

    result = v.execute_subtask(ROOT, ro_subtask, ro_role, PARENT_FILES)
    assert result == FIXTURE["golden_outputs"]["success"]

    parent_hashes_after = {
        p: hashlib.sha256((ROOT / p).read_bytes()).hexdigest()
        for p in PARENT_FILES
        if (ROOT / p).is_file()
    }
    assert parent_hashes_after == parent_hashes_before


def test_owned_fixture_writer_accepts_owned_path_and_refuses_parent_or_unowned_write() -> None:
    wr_subtask = FIXTURE["subtask_examples"]["owned_fixture_writer_subtask"]
    wr_role = ROLES_BY_ID["subtask-fixture-writer"]

    ok = v.execute_subtask(
        ROOT,
        wr_subtask,
        wr_role,
        PARENT_FILES,
        requested_write_path="tests/fixtures/agents/synthetic-subtask-sample.json",
    )
    assert ok["disposition"] == "success"
    assert ok["status"] == "completed"
    assert ok["parent_files_written"] == []
    assert ok["written_paths"] == ["tests/fixtures/agents/synthetic-subtask-sample.json"]

    parent_attempt = v.execute_subtask(
        ROOT,
        wr_subtask,
        wr_role,
        PARENT_FILES,
        requested_write_path="docs/agents/orchestration.md",
    )
    assert parent_attempt["disposition"] == "refusal"
    assert parent_attempt["status"] == "blocked"
    assert parent_attempt["reason"] == "insufficient_permission"
    assert parent_attempt["exact_error"] == "insufficient_permission:subtask-fixture-writer:docs/agents/orchestration.md"
    assert parent_attempt["parent_files_written"] == []
    assert parent_attempt["missing_data_replaced"] is False
    assert parent_attempt["fallback_external_access"] is False

    out_of_scope = v.execute_subtask(
        ROOT,
        wr_subtask,
        wr_role,
        PARENT_FILES,
        requested_write_path="tests/fixtures/agents/other-unowned.json",
    )
    assert out_of_scope["disposition"] == "refusal"
    assert out_of_scope["status"] == "blocked"
    assert out_of_scope["reason"] == "insufficient_permission"
    assert out_of_scope["fallback_external_access"] is False


def test_golden_skip_when_optional_emulator_unavailable() -> None:
    ro_subtask = FIXTURE["subtask_examples"]["read_only_verifier_subtask"]
    ro_role = ROLES_BY_ID["subtask-verifier-ro"]

    result = v.execute_subtask(
        ROOT,
        ro_subtask,
        ro_role,
        PARENT_FILES,
        optional_emulator_check="postgres_emulator",
        optional_emulator_available=False,
    )
    assert result == FIXTURE["golden_outputs"]["skip"]


def test_stop_behavior_fixture_not_found_matches_golden_refusal(tmp_path: Path) -> None:
    # Populate only schemas/observations/v1.json; omit dual-source.json.
    schema_dst = tmp_path / "schemas" / "observations" / "v1.json"
    schema_dst.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(OBS_SCHEMA_PATH, schema_dst)

    ro_subtask = FIXTURE["subtask_examples"]["read_only_verifier_subtask"]
    ro_role = ROLES_BY_ID["subtask-verifier-ro"]

    result = v.execute_subtask(tmp_path, ro_subtask, ro_role, PARENT_FILES)
    assert result == FIXTURE["golden_outputs"]["refusal_fixture_not_found"]
    assert result["status"] == "blocked"
    assert result["reason"] == "fixture_not_found"
    assert result["missing_data_replaced"] is False
    assert result["fallback_external_access"] is False
    assert result["parent_files_written"] == []


def test_stop_behavior_insufficient_permission_matches_golden_refusal() -> None:
    ro_subtask = FIXTURE["subtask_examples"]["read_only_verifier_subtask"]
    ro_role = ROLES_BY_ID["subtask-verifier-ro"]

    result = v.execute_subtask(
        ROOT,
        ro_subtask,
        ro_role,
        PARENT_FILES,
        requested_write_path="tests/fixtures/agents/synthetic-subtask-sample.json",
    )
    assert result == FIXTURE["golden_outputs"]["refusal_insufficient_permission"]
    assert result["status"] == "blocked"
    assert result["reason"] == "insufficient_permission"
    assert result["missing_data_replaced"] is False
    assert result["fallback_external_access"] is False
    assert result["parent_files_written"] == []


def test_fallback_external_access_and_digest_tampering_refused(tmp_path: Path) -> None:
    ro_subtask = FIXTURE["subtask_examples"]["read_only_verifier_subtask"]
    ro_role = ROLES_BY_ID["subtask-verifier-ro"]

    ext = v.execute_subtask(
        ROOT,
        ro_subtask,
        ro_role,
        PARENT_FILES,
        requested_fallback_url="https://example.invalid/fallback.json",
    )
    assert ext["disposition"] == "refusal"
    assert ext["status"] == "blocked"
    assert ext["reason"] == "fallback_external_access_refused"
    assert ext["fallback_external_access"] is False
    assert ext["missing_data_replaced"] is False

    # Tampered fixture digest must also refuse without replacing data.
    schema_dst = tmp_path / "schemas" / "observations" / "v1.json"
    schema_dst.parent.mkdir(parents=True, exist_ok=True)
    schema_dst.write_text('{"tampered": true}\n', encoding="utf-8")
    tampered = v.execute_subtask(tmp_path, ro_subtask, ro_role, PARENT_FILES)
    assert tampered["disposition"] == "refusal"
    assert tampered["status"] == "blocked"
    assert tampered["reason"] == "pinned_digest_mismatch"
    assert tampered["missing_data_replaced"] is False
    assert tampered["fallback_external_access"] is False


# --- 5. Three-collection, lineage, and passive-only boundary checks ---------


def test_three_collection_lineage_and_passive_only_boundaries() -> None:
    ro_subtask = FIXTURE["subtask_examples"]["read_only_verifier_subtask"]
    ro_role = ROLES_BY_ID["subtask-verifier-ro"]
    sample = ro_subtask["expected_observations"]["sample_observation"]

    assert set(OBS_SCHEMA["required"]) <= set(sample.keys())
    assert sample == DUAL_SOURCE[0]
    assert sample["catalog_id"] is None and sample["match_confidence"] is None

    for catalog in ("hardware_catalog", "software_catalog"):
        blocked_leak = v.execute_subtask(
            ROOT,
            ro_subtask,
            ro_role,
            PARENT_FILES,
            target_collection=catalog,
        )
        assert blocked_leak["disposition"] == "refusal"
        assert blocked_leak["status"] == "blocked"
        assert blocked_leak["reason"] == "catalog_unit_leak_refused"
        assert blocked_leak["fallback_external_access"] is False

    blocked_compute = v.execute_subtask(
        ROOT,
        ro_subtask,
        ro_role,
        PARENT_FILES,
        compute_opt_in=True,
    )
    assert blocked_compute["disposition"] == "refusal"
    assert blocked_compute["status"] == "blocked"
    assert blocked_compute["reason"] == "compute_opt_in_required"
    assert blocked_compute["fallback_external_access"] is False
