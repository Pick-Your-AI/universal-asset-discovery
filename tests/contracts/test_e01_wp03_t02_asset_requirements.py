"""Contract tests for E01 asset-requirements synthetic acceptance evidence (UAD-E01-WP03-T02, #181).

Covers UAD-E01-WP03-T02 (#181), UAD-E01-WP03-T02-ST01 (#208), and parent
contract UAD-E01-WP03-T01 (#180 / docs/planning/e01/asset-requirements.md):
- Validates tests/fixtures/planning/e01/asset-requirements.json preconditions,
  separate input/expected/observed outcomes, and explicit failure_state records
  with zero credentials, zero device/user telemetry, and zero live operations.
- Replays all primary cases and all boundary/negative acceptance cases through
  the parent contract module (docs/planning/e01/test_e01_asset_requirements.py)
  and verifies parity between replayed resolution, expected, and observed data.
- Enforces the core invariants:
  * Conflicting duplicate observations (same-source, reversed-order, and
    cross-source) resolve to present_conflicting and NEVER collapse
    accessibility into absent.
  * Permission denials (inaccessible) and unsupported platforms (unsupported)
    never collapse into absent and respect resolution precedence.
  * Freshness boundaries (exact limit vs limit + 1) transition cleanly from
    present to stale, never absent, and stale absent_confirmed yields stale.
  * Installed claims (installed_declared) stay distinct from observed evidence.
  * Three-collections schema boundaries (user_data vs hardware_catalog and
    software_catalog) and separate compute opt-in remain explicit.

Python stdlib only (>= 3.12); 100% offline.
"""

from __future__ import annotations

import importlib.util
import json
import re
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing (off-by-one?)"

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e01" / "asset-requirements.json"
PARENT_CONTRACT_PATH = ROOT / "docs" / "planning" / "e01" / "test_e01_asset_requirements.py"
ASSET_DOC_PATH = ROOT / "docs" / "planning" / "e01" / "asset-requirements.md"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"

ALLOWED_STATES = frozenset(
    {"present", "absent", "inaccessible", "stale", "unsupported", "present_conflicting"}
)
ALLOWED_KINDS = frozenset({"positive", "negative", "boundary"})
OBSERVED_NOTE = "synthetic_offline_replay_only_not_live_pass"

FORBIDDEN_KEYS = frozenset(
    {
        "token",
        "access_token",
        "auth_token",
        "password",
        "client_secret",
        "api_key",
        "private_key",
        "serial_number",
        "mac_address",
        "ip_address",
        "user_email",
        "hostname",
        "device_uuid",
    }
)

FORBIDDEN_SECRET_PATTERNS = (
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"),
    re.compile(r"github_pat_[A-Za-z0-9_]+"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
)


def _load_parent_contract() -> Any:
    """Load the parent T01 asset-requirements contract with sys.modules registered first."""
    module_name = "uad_e01_wp03_t01_asset_requirements"
    if module_name in sys.modules:
        return sys.modules[module_name]
    spec = importlib.util.spec_from_file_location(module_name, PARENT_CONTRACT_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


PARENT = _load_parent_contract()


def _load_fixture() -> dict[str, Any]:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def _walk_keys_and_strings(node: Any) -> tuple[list[str], list[str]]:
    keys: list[str] = []
    strings: list[str] = []
    if isinstance(node, dict):
        for k, v in node.items():
            keys.append(str(k).lower())
            sub_k, sub_s = _walk_keys_and_strings(v)
            keys.extend(sub_k)
            strings.extend(sub_s)
    elif isinstance(node, list):
        for item in node:
            sub_k, sub_s = _walk_keys_and_strings(item)
            keys.extend(sub_k)
            strings.extend(sub_s)
    elif isinstance(node, str):
        strings.append(node)
    return keys, strings


def _case_observations(case: dict[str, Any]) -> list[dict[str, Any]]:
    if "observations" in case:
        return list(case["observations"])
    if "observation" in case:
        return [case["observation"]]
    return list(case["input"]["observations"])


def test_fixture_metadata_preconditions_and_synthetic_hygiene() -> None:
    """Fixture records synthetic preconditions, schema isolation, and zero secrets/telemetry."""
    raw_text = FIXTURE_PATH.read_text(encoding="utf-8")
    fixture = json.loads(raw_text)

    assert fixture["fixture_id"] == "asset-requirements.v1"
    assert fixture["schema_version"] == "1.0.0"
    assert fixture["issue"] == "UAD-E01-WP03-T02"
    assert fixture["subtask"] == "UAD-E01-WP03-T02-ST01"
    assert fixture["synthetic_only"] is True
    assert fixture["contains_real_pii_or_serials"] is False
    assert fixture["contains_credentials_or_telemetry"] is False

    preconditions = fixture["preconditions"]
    assert preconditions["offline_replay_only"] is True
    assert preconditions["live_operations"] is False
    assert preconditions["live_pass"] is False
    assert preconditions["passive_read_only_discovery"] is True
    assert preconditions["credentials_committed"] is False
    assert preconditions["device_or_user_telemetry"] is False
    assert preconditions["compute_participation_opt_in_separate"] is True
    assert preconditions["preserve_source_payload_lineage"] is True
    assert preconditions["unverified_fields_explicit"] is True
    assert preconditions["schema_isolation"] == {
        "unit_records_schema": "user_data",
        "catalog_schemas": ["hardware_catalog", "software_catalog"],
    }
    assert len(preconditions["unsupported_or_blocked_conditions"]) >= 4

    keys, strings = _walk_keys_and_strings(fixture)
    for forbidden in FORBIDDEN_KEYS:
        assert forbidden not in keys, f"forbidden telemetry/secret key found: {forbidden}"
    for text in strings:
        for pattern in FORBIDDEN_SECRET_PATTERNS:
            assert not pattern.search(text), f"secret-like pattern matched: {pattern.pattern}"


def test_primary_cases_record_input_expected_and_observed_separately() -> None:
    """All 7 T01 cases preserve exact T01 shape and record separate observed outcomes."""
    fixture = _load_fixture()
    cases = fixture["cases"]
    assert len(cases) == 7

    for case in cases:
        assert case["kind"] in ALLOWED_KINDS, case["case_id"]
        assert "expected" in case and "observed" in case, case["case_id"]
        assert case["observed"]["status_note"] == OBSERVED_NOTE, case["case_id"]

        observations = _case_observations(case)
        replayed = PARENT.resolve_state(fixture, observations)
        expected = case["expected"]
        observed = case["observed"]

        if "state" in expected:
            assert expected["state"] in ALLOWED_STATES
            assert replayed["state"] == expected["state"] == observed["state"], case["case_id"]
        if "types" in expected:
            assert replayed["types"] == expected["types"] == observed["types"], case["case_id"]
        if case["kind"] == "negative":
            assert observed["collapsed_to_absent"] is False, case["case_id"]
            assert "failure_state" in case, case["case_id"]


def test_boundary_and_negative_cases_replay_with_exact_parity() -> None:
    """Boundary and negative acceptance cases replay identically against parent resolve_state."""
    fixture = _load_fixture()
    cases = fixture["acceptance_evidence"]["boundary_and_negative_cases"]
    assert len(cases) >= 9

    case_ids = [case["case_id"] for case in cases]
    assert len(case_ids) == len(set(case_ids)), "duplicate boundary/negative case_id"
    assert {"boundary", "negative"} <= {case["kind"] for case in cases}

    for case in cases:
        assert case["kind"] in ALLOWED_KINDS, case["case_id"]
        assert {"case_id", "kind", "description", "input", "expected", "observed"} <= case.keys()
        assert case["observed"]["status_note"] == OBSERVED_NOTE, case["case_id"]

        observations = _case_observations(case)
        replayed = PARENT.resolve_state(fixture, observations)
        assert replayed["state"] == case["expected"]["state"] == case["observed"]["state"], case["case_id"]
        assert case["expected"]["collapsed_to_absent"] is False, case["case_id"]
        assert case["observed"]["collapsed_to_absent"] is False, case["case_id"]


def test_conflicting_duplicate_observations_never_collapse_to_absent() -> None:
    """Same-source, reversed-order, and cross-source conflicts stay present_conflicting."""
    fixture = _load_fixture()
    primary_conflict = next(
        c for c in fixture["cases"] if c["case_id"] == "ASSET-006-CONFLICTING-DUPLICATES-NEVER-ABSENT"
    )
    boundary_cases = {
        c["case_id"]: c for c in fixture["acceptance_evidence"]["boundary_and_negative_cases"]
    }

    conflict_cases = [
        primary_conflict,
        boundary_cases["ASSET-BOUNDARY-003-CONFLICTING-DUPLICATES-REVERSED-ORDER"],
        boundary_cases["ASSET-BOUNDARY-004-CONFLICTING-CROSS-SOURCE"],
    ]

    for case in conflict_cases:
        observations = _case_observations(case)
        replayed = PARENT.resolve_state(fixture, observations)
        assert replayed["state"] == "present_conflicting", case["case_id"]
        assert replayed["state"] != "absent", case["case_id"]
        assert case["observed"]["accessibility_preserved"] is True, case["case_id"]
        assert case["observed"]["collapsed_to_absent"] is False, case["case_id"]


def test_freshness_boundary_and_precedence_invariants() -> None:
    """Verify exact freshness boundary (600s vs 601s) and precedence over staleness/absence."""
    fixture = _load_fixture()
    boundary_cases = {
        c["case_id"]: c for c in fixture["acceptance_evidence"]["boundary_and_negative_cases"]
    }

    exact_limit = boundary_cases["ASSET-BOUNDARY-001-FRESHNESS-EXACT-LIMIT"]
    exceeded = boundary_cases["ASSET-BOUNDARY-002-FRESHNESS-EXCEEDED-BY-ONE"]
    unsupported_first = boundary_cases["ASSET-BOUNDARY-005-UNSUPPORTED-PRECEDES-DENIAL-AND-STALENESS"]
    inaccessible_first = boundary_cases["ASSET-BOUNDARY-006-INACCESSIBLE-PRECEDES-STALENESS"]
    stale_over_absent = boundary_cases["ASSET-BOUNDARY-007-STALE-PRECEDES-AUTHORITATIVE-ABSENT"]

    assert PARENT.resolve_state(fixture, _case_observations(exact_limit))["state"] == "present"
    assert PARENT.resolve_state(fixture, _case_observations(exceeded))["state"] == "stale"
    assert PARENT.resolve_state(fixture, _case_observations(unsupported_first))["state"] == "unsupported"
    assert PARENT.resolve_state(fixture, _case_observations(inaccessible_first))["state"] == "inaccessible"
    assert PARENT.resolve_state(fixture, _case_observations(stale_over_absent))["state"] == "stale"


def test_failure_and_refusal_states_match_expectations_and_case_refs() -> None:
    """Failure/refusal catalog covers every referenced failure_state and verifies parity."""
    fixture = _load_fixture()
    failures = fixture["acceptance_evidence"]["failure_and_refusal_states"]
    failures_by_id = {entry["failure_id"]: entry for entry in failures}
    assert len(failures_by_id) == len(failures), "duplicate failure_id"

    required_failures = {
        "permission_denied_refusal",
        "unsupported_platform_refusal",
        "conflicting_duplicate_preservation",
        "stale_evidence_refusal",
        "live_operation_and_telemetry_refused",
    }
    assert required_failures <= set(failures_by_id)

    all_case_ids = {c["case_id"] for c in fixture["cases"]} | {
        c["case_id"] for c in fixture["acceptance_evidence"]["boundary_and_negative_cases"]
    }
    for entry in failures:
        assert entry["case_ref"] in all_case_ids or entry["case_ref"] == "PRECONDITIONS"
        assert entry["expected"] == entry["observed"], entry["failure_id"]

    for case in [*fixture["cases"], *fixture["acceptance_evidence"]["boundary_and_negative_cases"]]:
        if "failure_state" in case:
            assert case["failure_state"] in failures_by_id, case["case_id"]


def test_installed_vs_observable_and_doc_contract_alignment() -> None:
    """Installed vs observable stay distinct and fixture aligns with planning and architecture docs."""
    fixture = _load_fixture()
    installed_case = next(
        c for c in fixture["cases"] if c["case_id"] == "ASSET-007-INSTALLED-VS-OBSERVABLE-DISTINCT"
    )
    replayed = PARENT.resolve_state(fixture, _case_observations(installed_case))
    assert replayed["types"] == ["installed_declared", "observed"]
    assert installed_case["expected"]["states"] == ["present", "present"]
    assert installed_case["observed"]["types_kept_distinct"] is True

    asset_doc = ASSET_DOC_PATH.read_text(encoding="utf-8")
    for state in ALLOWED_STATES:
        assert state in asset_doc, state
    for source in fixture["sources"]:
        assert source["source_id"] in asset_doc, source["source_id"]

    three_collections = THREE_COLLECTIONS_PATH.read_text(encoding="utf-8")
    isolation = fixture["preconditions"]["schema_isolation"]
    assert isolation["unit_records_schema"] in three_collections
    for catalog_schema in isolation["catalog_schemas"]:
        assert catalog_schema in three_collections, catalog_schema
