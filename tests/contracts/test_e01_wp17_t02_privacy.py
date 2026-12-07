"""Offline contract tests for UAD-E01-WP17-T02 (#230) and UAD-E01-WP17-T02-ST01 (#265).

Validates the synthetic acceptance evidence fixture at
`tests/fixtures/planning/e01/privacy.json` against the privacy contract
(`docs/planning/e01/privacy.md` and parent module
`docs/planning/e01/test_e01_privacy.py`):
- Preserved T01 field classification, retention windows, allowlist, seeded
  sensitive values, and core cases (PRIV-001..PRIV-008)
- Minimization refusal on non-allowlisted and unclassified fields (never
  silently dropped)
- Purpose limitation (cross-purpose refused with purpose_mismatch; same
  purpose accepted)
- Separate per-source consent revocation and revoke/delete tombstone flow
- Export exclusion of private fields while legal decision awaits owner_review
- Hard leak gate: synthetic seeded account identifiers, secrets, and serials
  never appear in hardware_catalog, software_catalog, or logs
- Architectural boundaries: PostgreSQL three collections (user_data,
  hardware_catalog, software_catalog), source payload lineage, explicit
  unverified fields, and separate compute opt-in gate
- Separate recording of input preconditions, expected outcomes, failure states,
  and observed outcomes with live_pass=False and zero real telemetry/credentials

Standard library only (Python 3.12+); 100% offline, read-only, synthetic data.
"""

from __future__ import annotations

import importlib.util
import json
import re
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e01" / "privacy.json"
DOC_PATH = ROOT / "docs" / "planning" / "e01" / "privacy.md"
PARENT_TEST_PATH = ROOT / "docs" / "planning" / "e01" / "test_e01_privacy.py"

_FORBIDDEN_SECRET_PATTERNS = (
    "BEGIN PRIVATE KEY",
    "ghp_",
    "github_pat_",
    "AKIA",
    "xoxb-",
    "sk_live_",
    "AIza",
)

_PLACEHOLDER_MARKERS = (
    "synthetic",
    "example",
    "placeholder",
    "fake",
    "test",
)


def _load_parent_module() -> Any:
    """Load the parent T01 contract module with sys.modules registered pre-exec."""
    mod_name = "e01_wp17_t01_privacy"
    if mod_name in sys.modules:
        return sys.modules[mod_name]
    spec = importlib.util.spec_from_file_location(mod_name, PARENT_TEST_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


t01 = _load_parent_module()


def _load_fixture() -> dict[str, Any]:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def _core_case(fixture: dict[str, Any], case_id: str) -> dict[str, Any]:
    return next(c for c in fixture["cases"] if c["case_id"] == case_id)


def _boundary_case(fixture: dict[str, Any], case_id: str) -> dict[str, Any]:
    return next(c for c in fixture["boundary_cases"] if c["case_id"] == case_id)


def _walk_strings(node: Any) -> list[str]:
    strings: list[str] = []
    if isinstance(node, dict):
        for val in node.values():
            strings.extend(_walk_strings(val))
    elif isinstance(node, list):
        for item in node:
            strings.extend(_walk_strings(item))
    elif isinstance(node, str):
        strings.append(node)
    return strings


def _find_leaks(seeded: dict[str, str], text: str) -> list[str]:
    return [key for key, val in seeded.items() if val in text]


# ------------------------------------------------------------------ layout & safety


def test_deliverable_paths_and_no_package_init_files() -> None:
    assert FIXTURE_PATH.is_file()
    assert DOC_PATH.is_file()
    assert PARENT_TEST_PATH.is_file()
    for directory in (
        ROOT / "tests" / "contracts",
        ROOT / "tests" / "fixtures" / "planning" / "e01",
        ROOT / "docs" / "planning" / "e01",
    ):
        assert not (directory / "__init__.py").exists(), directory


def test_fixture_metadata_preconditions_and_synthetic_safety() -> None:
    fixture = _load_fixture()
    assert fixture["fixture_id"] == "privacy.v1"
    assert fixture["schema_version"] == "1.0.0"
    assert fixture["synthetic_only"] is True
    assert fixture["contains_real_pii_or_serials"] is False
    assert fixture["contains_credentials_or_telemetry"] is False
    assert fixture["live_operations"] is False
    assert fixture["work_item"] == "UAD-E01-WP17-T02"
    assert fixture["issue"] == 230
    assert fixture["parent"] == {"id": "UAD-E01-WP17", "issue": 74}
    assert fixture["subtask"] == {"id": "UAD-E01-WP17-T02-ST01", "issue": 265}

    pre = fixture["preconditions"]
    assert pre["network_access"] == "disabled"
    assert pre["live_operations_allowed"] is False
    assert pre["live_pass"] is False
    assert pre["offline_replay_only"] is True
    assert pre["telemetry_present"] is False
    assert pre["credentials_present"] is False
    assert pre["legal_review_status"] == "owner_review"

    boundaries = pre["collection_boundaries"]
    assert boundaries["independent_schemas"] == [
        "user_data",
        "hardware_catalog",
        "software_catalog",
    ]
    assert boundaries["unit_specific_schema"] == "user_data"
    assert boundaries["catalog_schemas"] == ["hardware_catalog", "software_catalog"]
    assert boundaries["preserve_source_payload_lineage"] is True
    assert boundaries["unverified_fields_explicit"] is True
    assert boundaries["separate_compute_opt_in_required"] is True
    assert boundaries["compute_opt_in_granted"] is False

    unsupported = pre["unsupported_platforms_or_permissions"]
    assert unsupported["live_endpoint_telemetry"] == "unsupported_offline_only"
    assert "owner_review" in unsupported["private_field_export_without_owner_review"]
    assert "purpose_mismatch" in unsupported["cross_purpose_reprocessing"]
    assert "minimization_refusal" in unsupported["non_allowlisted_ingestion"]
    assert "separate_opt_in" in unsupported["compute_participation_without_separate_opt_in"]

    for key, value in fixture["seeded_sensitive_values"].items():
        lowered = value.lower()
        assert any(marker in lowered for marker in _PLACEHOLDER_MARKERS), (key, value)

    raw_text = FIXTURE_PATH.read_text(encoding="utf-8")
    for marker in _FORBIDDEN_SECRET_PATTERNS:
        assert marker not in raw_text, marker
    assert not re.search(
        r"(password|token|client_secret|api_key)\s*[:=]\s*\S+",
        raw_text,
        re.IGNORECASE,
    )
    for text_val in _walk_strings(fixture):
        assert "http://" not in text_val.lower(), text_val
        assert "https://" not in text_val.lower(), text_val


# ------------------------------------------------------------------ T01 preservation & doc sync


def test_t01_cases_and_doc_sync_preserved() -> None:
    fixture = _load_fixture()
    assert len(fixture["cases"]) == 8

    doc = DOC_PATH.read_text(encoding="utf-8")
    classification_block = doc.split("<!-- BEGIN classification -->", 1)[1].split(
        "<!-- END classification -->", 1
    )[0]
    controls_block = doc.split("<!-- BEGIN controls -->", 1)[1].split(
        "<!-- END controls -->", 1
    )[0]

    for field, field_class in fixture["field_classification"].items():
        assert field in classification_block, field
        assert field_class in classification_block, field_class

    assert str(fixture["retention_days"]["private"]) in classification_block
    assert str(fixture["retention_days"]["public"]) in classification_block

    for phrase in (
        "minimization_refusal",
        "purpose_mismatch",
        "per-source consent",
        "legal_pending: owner_review",
        "tombstone",
    ):
        assert phrase in controls_block, phrase

    # Verify allowlist excludes every private/sensitive field.
    private_fields = {
        k for k, v in fixture["field_classification"].items() if v == "private"
    }
    assert set(fixture["allowlisted_fields"]).isdisjoint(private_fields)
    assert "secret" not in fixture["allowlisted_fields"]


def test_replay_t01_core_privacy_cases() -> None:
    fixture = _load_fixture()

    c1 = _core_case(fixture, "PRIV-001-CLASSIFICATION-PUBLISHED")
    assert sorted(
        k for k, v in fixture["field_classification"].items() if v == "private"
    ) == sorted(c1["expected"]["private_fields"])
    assert sorted(
        k for k, v in fixture["field_classification"].items() if v == "public"
    ) == sorted(c1["expected"]["public_fields"])

    c2 = _core_case(fixture, "PRIV-002-MINIMIZATION-REFUSES-NON-ALLOWLISTED")
    try:
        t01.ingest(fixture, c2["ingest"]["fields"])
    except t01.PrivacyError as exc:
        assert exc.disposition == c2["expected"]["disposition"] == "minimization_refusal"
    else:
        raise AssertionError("non-allowlisted field was admitted")

    c3 = _core_case(fixture, "PRIV-003-PURPOSE-LIMITATION")
    try:
        t01.use_for(fixture, c3["admitted_for"], c3["requested_use"])
    except t01.PrivacyError as exc:
        assert exc.disposition == c3["expected"]["disposition"] == "purpose_mismatch"
    else:
        raise AssertionError("cross-purpose use was allowed")

    c4 = _core_case(fixture, "PRIV-004-PER-SOURCE-CONSENT-SEPARATE")
    consents = dict(c4["consents"])
    consents[c4["revoke"]] = "revoked"
    assert consents == c4["expected"]

    c5 = _core_case(fixture, "PRIV-005-RETENTION-EXPLICIT-LEGAL-PENDING")
    assert fixture["retention_days"]["private"] == c5["expected"]["private_days"]
    assert fixture["retention_days"]["public"] == c5["expected"]["public_days"]
    assert fixture["preconditions"]["legal_review_status"] == c5["expected"]["legal_pending"]

    c6 = _core_case(fixture, "PRIV-006-EXPORT-EXCLUDES-PRIVATE")
    assert t01.export(fixture, c6["export_request"]["fields"]) == c6["expected"]

    c7 = _core_case(fixture, "PRIV-007-REVOKE-DELETE-FLOW")
    assert t01.delete_flow(fixture, c7["delete"]["device_uuid"]) == c7["expected"]


# ------------------------------------------------------------------ T02 negative & boundary cases


def test_boundary_case_same_purpose_and_unclassified_minimization() -> None:
    fixture = _load_fixture()

    c9 = _boundary_case(fixture, "PRIV-009-SAME-PURPOSE-ACCEPTED")
    t01.use_for(fixture, c9["input"]["admitted_for"], c9["input"]["requested_use"])
    admitted = t01.ingest(fixture, c9["input"]["fields"])
    assert admitted == c9["expected"]["ingested_fields"]
    assert c9["failure_state"]["rejected"] is False
    assert c9["observed_outcome"]["disposition"] == c9["expected"]["disposition"]
    assert c9["observed_outcome"]["live_pass"] is False

    c11 = _boundary_case(fixture, "PRIV-011-UNCLASSIFIED-FIELD-MINIMIZATION-REFUSAL")
    try:
        t01.ingest(fixture, c11["input"]["ingest"]["fields"])
    except t01.PrivacyError as exc:
        assert exc.disposition == c11["expected"]["disposition"] == "minimization_refusal"
    else:
        raise AssertionError("unclassified field was silently dropped or admitted")
    assert c11["failure_state"]["rejected"] is True
    assert c11["expected"]["silently_dropped"] is False
    assert c11["observed_outcome"]["actions_executed"] == []
    assert c11["observed_outcome"]["live_pass"] is False


def test_boundary_case_private_export_pending_owner_review() -> None:
    fixture = _load_fixture()
    c10 = _boundary_case(fixture, "PRIV-010-PRIVATE-EXPORT-PENDING-OWNER-REVIEW")

    req = c10["input"]["export_request"]
    assert req["owner_reviewed_legal_decision"] is False
    exported = t01.export(fixture, req["fields"])
    assert exported["exported"] == c10["expected"]["exported"]
    assert exported["excluded"] == c10["expected"]["excluded"]
    assert exported["disposition"] == c10["expected"]["disposition"] == "private_excluded"
    assert c10["failure_state"]["private_export_blocked"] is True
    assert c10["failure_state"]["reason"] == "owner_review_required"
    assert c10["observed_outcome"]["legal_pending"] == "owner_review"
    assert c10["observed_outcome"]["live_pass"] is False


def test_boundary_case_seeded_sensitive_values_never_leak_into_catalog_or_logs() -> None:
    fixture = _load_fixture()
    seeded = fixture["seeded_sensitive_values"]

    c8 = _core_case(fixture, "PRIV-008-SEEDED-IDENTIFIERS-NEVER-LEAK")
    c12 = _boundary_case(fixture, "PRIV-012-SEEDED-SENSITIVE-VALUES-ISOLATED-NO-LEAK")

    user_record = c12["input"]["synthetic_user_data_record"]
    assert user_record["account_id"] == seeded["account_id"]
    assert user_record["serial_number"] == seeded["serial_number"]
    assert user_record["auth_placeholder"] == seeded["secret"]

    catalog_text = json.dumps(c12["input"]["projected_catalog_output"], sort_keys=True)
    logs_text = "\n".join(c12["input"]["projected_logs"])

    leaks_in_catalog = _find_leaks(seeded, catalog_text)
    leaks_in_logs = _find_leaks(seeded, logs_text)

    assert leaks_in_catalog == c8["expected"]["leaks_in_catalog"] == []
    assert leaks_in_logs == c8["expected"]["leaks_in_logs"] == []
    assert leaks_in_catalog == c12["expected"]["leaks_in_catalog"]
    assert leaks_in_logs == c12["expected"]["leaks_in_logs"]
    assert c12["expected"]["catalog_contains_unit_records"] is False
    assert c12["observed_outcome"]["live_pass"] is False

    # Verify the leak detector itself catches a synthetic leak when injected in memory.
    for key, val in seeded.items():
        assert key in _find_leaks(seeded, json.dumps({"leaked": val}))


def test_boundary_case_three_collections_and_compute_opt_in() -> None:
    fixture = _load_fixture()
    c13 = _boundary_case(
        fixture, "PRIV-013-THREE-COLLECTIONS-AND-COMPUTE-OPT-IN-BOUNDARY"
    )
    assert c13["preconditions"]["separate_compute_opt_in_required"] is True
    assert c13["preconditions"]["compute_opt_in_granted"] is False
    assert c13["input"]["target_observation_schema"] == "user_data"
    assert c13["input"]["catalog_schemas"] == ["hardware_catalog", "software_catalog"]
    assert c13["input"]["raw_payload_lineage_preserved"] is True
    assert c13["input"]["unverified_fields_explicit"] is True
    assert c13["input"]["compute_opt_in"] is False
    assert c13["input"]["unit_keys_in_catalog"] == []
    assert c13["expected"]["unit_records_isolated_to_user_data"] is True
    assert c13["expected"]["catalog_unit_keys_count"] == 0
    assert c13["expected"]["compute_workload_allowed"] is False
    assert c13["failure_state"]["rejected"] is True
    assert c13["failure_state"]["reason"] == "compute_opt_in_required"
    assert c13["observed_outcome"]["live_pass"] is False


def test_boundary_case_unsupported_platform_and_live_telemetry_refused() -> None:
    fixture = _load_fixture()
    c14 = _boundary_case(
        fixture, "PRIV-014-UNSUPPORTED-PLATFORM-AND-LIVE-TELEMETRY-REFUSED"
    )
    assert c14["preconditions"]["offline_only"] is True
    assert c14["preconditions"]["live_operations_allowed"] is False
    assert c14["input"]["consent_granted"] is False
    assert c14["expected"]["refused"] is True
    assert c14["expected"]["actions_executed"] == []
    assert c14["expected"]["live_pass"] is False
    assert c14["failure_state"]["rejected"] is True
    assert c14["failure_state"]["not_a_live_pass"] is True
    assert c14["failure_state"]["mutation_applied"] is False
    assert c14["observed_outcome"]["refused"] is True
    assert c14["observed_outcome"]["actions_executed"] == []
    assert c14["observed_outcome"]["live_pass"] is False


# ------------------------------------------------------------------ ST01 acceptance evidence


def test_acceptance_evidence_records_input_expected_failure_and_observed_separately() -> None:
    fixture = _load_fixture()
    ev = fixture["acceptance_evidence"]
    assert ev["work_item"] == "UAD-E01-WP17-T02"
    assert ev["issue"] == 230
    assert ev["subtask"] == {"id": "UAD-E01-WP17-T02-ST01", "issue": 265}
    assert ev["live_pass"] is False
    assert ev["synthetic_replay_only"] is True
    assert ev["telemetry_present"] is False
    assert ev["credentials_present"] is False
    assert ev["separate_compute_opt_in_required"] is True
    assert set(ev["three_collections_separation"]) == {
        "user_data",
        "hardware_catalog",
        "software_catalog",
    }

    core_ids = [c["case_id"] for c in fixture["cases"]]
    boundary_ids = [c["case_id"] for c in fixture["boundary_cases"]]
    all_ids = core_ids + boundary_ids
    assert len(all_ids) == len(set(all_ids)), "duplicate case_id across fixture"

    observations = ev["case_observations"]
    obs_ids = [o["case_id"] for o in observations]
    assert len(obs_ids) == len(set(obs_ids)), "duplicate case_id in case_observations"
    assert set(obs_ids) == set(all_ids)

    expected_by_id = {
        c["case_id"]: c["expected"]
        for c in (fixture["cases"] + fixture["boundary_cases"])
    }
    for obs in observations:
        assert obs["classification"] in {"positive", "negative", "boundary"}, obs["case_id"]
        for section in (
            "input_preconditions",
            "expected_outcome",
            "failure_state",
            "observed_outcome",
        ):
            assert isinstance(obs[section], dict) and obs[section], (obs["case_id"], section)
        assert obs["observed_outcome"].get("live_pass") is False, obs["case_id"]
        assert obs["expected_outcome"] == expected_by_id[obs["case_id"]], obs["case_id"]


def test_no_network_imports_in_this_test_file() -> None:
    test_text = Path(__file__).read_text(encoding="utf-8")
    for line in test_text.splitlines():
        stripped = line.strip()
        if stripped.startswith(("import ", "from ")):
            for banned in ("socket", "urllib", "requests", "httpx", "http.client"):
                assert banned not in stripped, stripped
