"""Offline contract tests for UAD-E03-WP16-T02 (#345) and UAD-E03-WP16-T02-ST01 (#386).

Validates the synthetic acceptance evidence fixture at
`tests/fixtures/planning/e03/versions.json` against the collector version
management contract (`packages/uad_collector_version_management/collector_version_management.py`,
`docs/planning/e03/versions.md`, and `docs/architecture/three-collections.md`):
- Synthetic-only metadata, zero credentials or real device/user telemetry,
  explicit `live_pass=False` / `not_a_live_pass=True`, and unsupported platform
  and permission boundaries
- Startup registrations and per-observation records carry collector semver,
  immutable `build_id`, schema range / `schema_version`, `source_contract_version`,
  and provenance
- Compatibility matrix evaluation for `compatible`, `upgrade`, `fallback`, and
  explicit `quarantine` (`unknown_collector`, `unknown_version`, `unknown_schema`,
  `version_outside_schema_window`, `no_fallback_reader`)
- Two plugin versions collecting the same synthetic fixture preserve their
  provenance chains without mixing schemas in any bucket
- Inclusive schema-window boundaries, multi-collector isolation, highest
  fallback reader selection, fail-closed `VersionError` guards, and
  PostgreSQL three-collection separation (`user_data` only; raw payload lineage
  and explicit unverified fields preserved; separate compute opt-in enforced)

Standard library only (Python >= 3.12); 100% offline, read-only, synthetic data.
"""

from __future__ import annotations

import importlib.util
import json
import re
import sys
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e03" / "versions.json"
T01_FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e03" / "e03-collector-versions.json"
PARENT_MODULE_PATH = (
    ROOT / "packages" / "uad_collector_version_management" / "collector_version_management.py"
)
PARENT_TEST_PATH = (
    ROOT
    / "packages"
    / "uad_collector_version_management"
    / "tests"
    / "test_collector_version_management.py"
)
PLANNING_DOC_PATH = ROOT / "docs" / "planning" / "e03" / "versions.md"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"

EXPECTED_CASE_IDS = (
    "VER-T02-001-STARTUP-AND-COMPATIBLE-OBSERVATION",
    "VER-T02-002-TWO-PLUGIN-VERSIONS-PRESERVE-PROVENANCE",
    "VER-T02-003-UPGRADE-DERIVATION-PRESERVES-ORIGINAL",
    "VER-T02-004-FALLBACK-READER-VERSION",
    "VER-T02-005-UNKNOWN-VERSION-QUARANTINED",
    "VER-T02-006-UNKNOWN-COLLECTOR-AND-UNKNOWN-SCHEMA-QUARANTINED",
    "VER-T02-007-VERSION-OUTSIDE-SCHEMA-WINDOW-QUARANTINED",
    "VER-T02-008-NO-FALLBACK-READER-QUARANTINED",
    "VER-T02-009-MALFORMED-AND-NON-UPGRADABLE-FAIL-CLOSED",
    "VER-T02-010-SCHEMA-WINDOW-INCLUSIVE-BOUNDARIES",
    "VER-T02-011-MULTI-COLLECTOR-ISOLATION-AND-MULTI-FALLBACK-SELECTION",
    "VER-T02-012-THREE-COLLECTIONS-AND-UNSUPPORTED-PLATFORM-BOUNDARY",
)

ALLOWED_CLASSIFICATIONS = frozenset({"positive", "negative", "boundary"})

FORBIDDEN_SECRET_PATTERNS = (
    "BEGIN PRIVATE KEY",
    "ghp_",
    "github_pat_",
    "AKIA",
    "xoxb-",
    "sk_live_",
    "rk_live_",
    "AIza",
    "ssh-rsa ",
    "ssh-ed25519 ",
)

FORBIDDEN_CREDENTIAL_OR_TELEMETRY_KEYS = frozenset(
    {
        "password",
        "passwd",
        "token",
        "access_token",
        "auth_token",
        "refresh_token",
        "client_secret",
        "api_key",
        "private_key",
        "user_email",
        "mac_address",
        "ip_address",
        "hardware_serial",
        "serial_number",
    }
)

UNDASHED_HEX_RE = re.compile(r"\b(?:[0-9a-fA-F]{32}|[0-9a-fA-F]{40}|[0-9a-fA-F]{64})\b")


def _load_parent_module() -> Any:
    """Load the parent T01 collector_version_management module cleanly."""
    mod_name = "uad_e03_wp16_t01_collector_version_management"
    if mod_name in sys.modules:
        return sys.modules[mod_name]
    spec = importlib.util.spec_from_file_location(mod_name, PARENT_MODULE_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


cvm = _load_parent_module()


def _load_fixture() -> dict[str, Any]:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def _case_by_id(fixture: dict[str, Any], case_id: str) -> dict[str, Any]:
    for case in fixture["cases"]:
        if case["case_id"] == case_id:
            return case
    raise KeyError(f"missing case {case_id}")


def _resolve_matrix(fixture: dict[str, Any], ref: str) -> dict[str, Any]:
    node: Any = fixture
    for part in ref.split("."):
        node = node[part]
    assert isinstance(node, dict), ref
    return node


def _to_record(entry: dict[str, Any]) -> Any:
    return cvm.CollectorRecord(**entry)


def _walk_strings_and_keys(node: Any) -> tuple[set[str], list[str]]:
    keys: set[str] = set()
    strings: list[str] = []
    if isinstance(node, dict):
        for k, v in node.items():
            keys.add(str(k).lower())
            sub_keys, sub_strings = _walk_strings_and_keys(v)
            keys.update(sub_keys)
            strings.extend(sub_strings)
    elif isinstance(node, list):
        for item in node:
            sub_keys, sub_strings = _walk_strings_and_keys(item)
            keys.update(sub_keys)
            strings.extend(sub_strings)
    elif isinstance(node, str):
        strings.append(node)
    return keys, strings


# ------------------------------------------------------------------ layout & hygiene


def test_deliverable_paths_and_no_unwanted_init_files() -> None:
    assert FIXTURE_PATH.is_file()
    assert T01_FIXTURE_PATH.is_file()
    assert PARENT_MODULE_PATH.is_file()
    assert PARENT_TEST_PATH.is_file()
    assert PLANNING_DOC_PATH.is_file()
    assert THREE_COLLECTIONS_PATH.is_file()
    for directory in (
        ROOT / "tests" / "contracts",
        ROOT / "tests" / "fixtures" / "planning" / "e03",
        ROOT / "docs" / "planning" / "e03",
    ):
        assert not (directory / "__init__.py").exists(), directory


def test_fixture_metadata_is_synthetic_offline_and_secret_free() -> None:
    raw = FIXTURE_PATH.read_text(encoding="utf-8")
    for pattern in FORBIDDEN_SECRET_PATTERNS:
        assert pattern not in raw, pattern
    assert not UNDASHED_HEX_RE.search(raw)

    fixture = _load_fixture()
    assert fixture["fixture_id"] == "uad.e03.versions.v1"
    assert fixture["contract_version"] == cvm.CONTRACT_VERSION_STR
    assert fixture["work_item"] == "UAD-E03-WP16-T02"
    assert fixture["issue"] == 345
    assert fixture["parent"] == {"id": "UAD-E03-WP16", "issue": 110}
    assert fixture["subtask"] == {"id": "UAD-E03-WP16-T02-ST01", "issue": 386}
    assert fixture["collection"] == "user_data"
    assert fixture["synthetic"] is True
    assert fixture["synthetic_only"] is True
    assert fixture["live_operations"] is False
    assert fixture["contains_real_pii_or_serials"] is False
    assert fixture["contains_credentials_or_telemetry"] is False

    keys, strings = _walk_strings_and_keys(fixture)
    overlap = keys & FORBIDDEN_CREDENTIAL_OR_TELEMETRY_KEYS
    assert not overlap, f"forbidden credential/telemetry keys found: {sorted(overlap)}"
    for text in strings:
        lower = text.lower()
        assert "password" not in lower
        assert "private_key" not in lower


def test_architectural_constraints_and_unsupported_boundaries() -> None:
    fixture = _load_fixture()
    pre = fixture["preconditions"]
    assert pre["synthetic_only"] is True
    assert pre["live_operations_allowed"] is False
    assert pre["live_pass"] is False
    assert pre["not_a_live_pass"] is True
    assert pre["network_access"] == "disabled"
    assert pre["separate_compute_opt_in_required"] is True
    assert pre["compute_opt_in_granted"] is False

    arch = fixture["architectural_constraints"]
    assert arch["three_collections"] == [
        "user_data",
        "hardware_catalog",
        "software_catalog",
    ]
    assert arch["unit_records_schema"] == "user_data"
    assert arch["catalog_schemas"] == ["hardware_catalog", "software_catalog"]
    assert arch["source_payload_lineage_preserved"] is True
    assert arch["unverified_fields_explicit"] is True
    assert arch["passive_discovery_separate_compute_opt_in"] is True
    assert arch["compute_opt_in_granted"] is False

    three_collections_doc = THREE_COLLECTIONS_PATH.read_text(encoding="utf-8")
    for schema_name in arch["three_collections"]:
        assert schema_name in three_collections_doc

    unsupported = fixture["unsupported_platforms_or_permissions"]
    expected_keys = {
        "live_collector_startup_telemetry",
        "live_device_or_user_telemetry",
        "unprivileged_collector_host",
        "unsupported_host_collector_platform",
        "compute_participation_without_separate_opt_in",
    }
    assert expected_keys <= set(unsupported.keys())
    for key in expected_keys:
        assert isinstance(unsupported[key], str) and unsupported[key], key


def test_compatibility_matrix_snapshot_and_startup_registrations() -> None:
    fixture = _load_fixture()
    assert fixture["compatibility_matrix"] == cvm.COMPATIBILITY_MATRIX

    required_startup = set(fixture["preconditions"]["startup_metadata_required_fields"])
    registrations = fixture["startup_registrations"]
    assert len(registrations) >= 3
    for reg in registrations:
        assert required_startup <= set(reg.keys())
        assert cvm.Version.parse(reg["collector_version"]) is not None
        assert cvm.Version.parse(reg["source_contract_version"]) is not None
        assert isinstance(reg["build_id"], str) and "synthetic" in reg["build_id"]
        assert reg["target_collection"] == "user_data"
        assert reg["passive_only"] is True
        assert reg["compute_opt_in_granted"] is False

        matrix_entry = cvm.COMPATIBILITY_MATRIX[reg["collector_name"]]
        schema_range = reg["schema_range"]
        native = schema_range["native"]
        assert cvm.Version.parse(native) is not None
        assert native in matrix_entry["schemas"]


def test_all_cases_record_separate_input_expected_failure_and_observed() -> None:
    fixture = _load_fixture()
    cases = fixture["cases"]
    assert tuple(c["case_id"] for c in cases) == EXPECTED_CASE_IDS
    assert {c["classification"] for c in cases} == ALLOWED_CLASSIFICATIONS

    required_keys = {
        "case_id",
        "classification",
        "description",
        "input_preconditions",
        "expected_outcome",
        "failure_state",
        "observed_outcome",
    }
    for case in cases:
        cid = case["case_id"]
        assert required_keys <= set(case.keys()), cid
        pre = case["input_preconditions"]
        assert pre["synthetic_only"] is True, cid
        assert pre["live_operations"] is False, cid
        assert pre["live_pass"] is False, cid
        assert pre["not_a_live_pass"] is True, cid
        assert case["observed_outcome"]["live_pass"] is False, cid


# ------------------------------------------------------------------ case replay


def test_case_001_startup_and_compatible_observation() -> None:
    fixture = _load_fixture()
    case = _case_by_id(fixture, "VER-T02-001-STARTUP-AND-COMPATIBLE-OBSERVATION")
    pre = case["input_preconditions"]
    exp = case["expected_outcome"]
    obs = case["observed_outcome"]

    required_obs_fields = set(fixture["preconditions"]["observation_required_fields"])
    for raw_record in pre["records"]:
        assert required_obs_fields <= set(raw_record.keys())
        assert raw_record["payload"]["collection"] == "user_data"
        assert raw_record["payload"]["verification_status"] == "unverified"
        assert raw_record["payload"]["catalog_id"] is None
        assert raw_record["payload"]["match_confidence"] is None

    matrix = _resolve_matrix(fixture, pre["matrix_ref"])
    ledger = cvm.CollectorLedger(matrix=matrix)
    assessments = [ledger.ingest(_to_record(entry)) for entry in pre["records"]]

    assert [a.verdict for a in assessments] == exp["verdicts"] == obs["verdicts"]
    assert ledger.quarantine() == ()
    assert len(ledger.quarantine()) == obs["quarantine_count"]

    bastet_buckets = {k: len(v) for k, v in ledger.buckets("bastet-collector").items()}
    http_buckets = {k: len(v) for k, v in ledger.buckets("generic-http-collector").items()}
    assert bastet_buckets == exp["bastet_buckets"]
    assert http_buckets == exp["generic_http_buckets"]
    assert {
        "bastet-collector": bastet_buckets,
        "generic-http-collector": http_buckets,
    } == obs["buckets_by_collector"]

    bastet_rec = ledger.records("bastet-collector", "2.0.0")[0]
    reg_0 = fixture["startup_registrations"][pre["startup_indices"][0]]
    assert bastet_rec.collector_version == reg_0["collector_version"]
    assert bastet_rec.build_id == reg_0["build_id"]
    assert bastet_rec.source_contract_version == reg_0["source_contract_version"]


def test_case_002_two_plugin_versions_preserve_provenance_without_mixed_schema() -> None:
    fixture = _load_fixture()
    case = _case_by_id(fixture, "VER-T02-002-TWO-PLUGIN-VERSIONS-PRESERVE-PROVENANCE")
    pre = case["input_preconditions"]
    exp = case["expected_outcome"]
    obs = case["observed_outcome"]

    matrix = _resolve_matrix(fixture, pre["matrix_ref"])
    ledger = cvm.CollectorLedger(matrix=matrix)
    assessments = [ledger.ingest(_to_record(entry)) for entry in pre["records"]]

    assert [a.verdict for a in assessments] == exp["verdicts"] == obs["verdicts"]
    assert ledger.quarantine() == ()

    schema_1_before = ledger.records("bastet-collector", "1.0.0")
    schema_2_before = ledger.records("bastet-collector", "2.0.0")
    assert [list(r.provenance) for r in schema_1_before] == exp["schema_1_provenance"]
    assert len(schema_2_before) == 1

    derived = ledger.upgrade_record(schema_1_before[0])
    assert derived.schema_version == "2.0.0"

    buckets = ledger.buckets("bastet-collector")
    assert sorted(buckets.keys()) == exp["bucket_keys"]
    assert len(buckets["1.0.0"]) == obs["schema_1_bucket_size"]
    assert len(buckets["2.0.0"]) == obs["schema_2_bucket_size_after_upgrade"]

    # Every bucket strictly holds a single schema_version; provenance is never merged.
    for schema_key, records in buckets.items():
        assert {r.schema_version for r in records} == {schema_key}
    assert [list(r.provenance) for r in buckets["1.0.0"]] == exp["schema_1_provenance"]
    assert [list(r.provenance) for r in buckets["2.0.0"]] == exp["schema_2_provenance_after_upgrade"]
    assert exp["mixed_schema_in_any_bucket"] is False


def test_case_003_upgrade_derivation_preserves_original_bucket() -> None:
    fixture = _load_fixture()
    case = _case_by_id(fixture, "VER-T02-003-UPGRADE-DERIVATION-PRESERVES-ORIGINAL")
    pre = case["input_preconditions"]
    exp = case["expected_outcome"]
    obs = case["observed_outcome"]

    ledger = cvm.CollectorLedger(_resolve_matrix(fixture, pre["matrix_ref"]))
    assessments = [ledger.ingest(_to_record(entry)) for entry in pre["records"]]
    assert [a.verdict for a in assessments] == exp["verdicts"] == obs["verdicts"]

    original = ledger.records("bastet-collector", "1.0.0")[0]
    derived = ledger.upgrade_record(original)
    assert derived.schema_version == exp["derived_schema_version"]
    assert list(derived.provenance) == exp["derived_provenance"]
    assert derived.build_id == original.build_id
    assert derived.source_contract_version == original.source_contract_version
    assert derived.payload == original.payload

    assert ledger.records("bastet-collector", "1.0.0") == (original,)
    assert ledger.records("bastet-collector", "2.0.0") == (derived,)
    assert len(ledger.records("bastet-collector", "1.0.0")) == obs["schema_1_bucket_size"]
    assert len(ledger.records("bastet-collector", "2.0.0")) == obs["schema_2_bucket_size_after_upgrade"]


def test_case_004_fallback_reader_version() -> None:
    fixture = _load_fixture()
    case = _case_by_id(fixture, "VER-T02-004-FALLBACK-READER-VERSION")
    pre = case["input_preconditions"]
    exp = case["expected_outcome"]
    obs = case["observed_outcome"]

    ledger = cvm.CollectorLedger(_resolve_matrix(fixture, pre["matrix_ref"]))
    assessments = [ledger.ingest(_to_record(entry)) for entry in pre["records"]]

    assert [a.verdict for a in assessments] == exp["verdicts"] == obs["verdicts"]
    assert [a.fallback_version for a in assessments] == exp["fallback_versions"]
    assert ledger.quarantine() == ()
    assert list(ledger.buckets("bastet-collector").keys()) == exp["bucket_keys"]
    assert len(ledger.records("bastet-collector", "3.0.0")) == obs["schema_3_bucket_size"]


def test_case_005_unknown_versions_quarantined_explicitly() -> None:
    fixture = _load_fixture()
    case = _case_by_id(fixture, "VER-T02-005-UNKNOWN-VERSION-QUARANTINED")
    pre = case["input_preconditions"]
    exp = case["expected_outcome"]
    obs = case["observed_outcome"]

    ledger = cvm.CollectorLedger(_resolve_matrix(fixture, pre["matrix_ref"]))
    assessments = [ledger.ingest(_to_record(entry)) for entry in pre["records"]]

    assert [a.verdict for a in assessments] == exp["verdicts"] == obs["verdicts"]
    assert [q.reason for q in ledger.quarantine()] == exp["quarantine_reasons"]
    assert len(ledger.quarantine()) == obs["quarantine_count"]
    assert ledger.records("bastet-collector") == ()
    assert case["failure_state"]["guessed_version"] is False


def test_case_006_unknown_collector_and_unknown_schema_quarantined() -> None:
    fixture = _load_fixture()
    case = _case_by_id(fixture, "VER-T02-006-UNKNOWN-COLLECTOR-AND-UNKNOWN-SCHEMA-QUARANTINED")
    pre = case["input_preconditions"]
    exp = case["expected_outcome"]
    obs = case["observed_outcome"]

    ledger = cvm.CollectorLedger(_resolve_matrix(fixture, pre["matrix_ref"]))
    assessments = [ledger.ingest(_to_record(entry)) for entry in pre["records"]]

    assert [a.verdict for a in assessments] == exp["verdicts"] == obs["verdicts"]
    assert [q.reason for q in ledger.quarantine()] == exp["quarantine_reasons"]
    assert len(ledger.quarantine()) == obs["quarantine_count"]
    for name in ("synthetic-unknown-collector", "bastet-collector", "generic-http-collector"):
        assert ledger.records(name) == ()


def test_case_007_version_outside_schema_window_quarantined() -> None:
    fixture = _load_fixture()
    case = _case_by_id(fixture, "VER-T02-007-VERSION-OUTSIDE-SCHEMA-WINDOW-QUARANTINED")
    pre = case["input_preconditions"]
    exp = case["expected_outcome"]
    obs = case["observed_outcome"]

    ledger = cvm.CollectorLedger(_resolve_matrix(fixture, pre["matrix_ref"]))
    assessments = [ledger.ingest(_to_record(entry)) for entry in pre["records"]]

    assert [a.verdict for a in assessments] == exp["verdicts"] == obs["verdicts"]
    assert [q.reason for q in ledger.quarantine()] == exp["quarantine_reasons"]
    assert len(ledger.quarantine()) == obs["quarantine_count"]
    assert ledger.records("bastet-collector") == ()


def test_case_008_no_fallback_reader_quarantined() -> None:
    fixture = _load_fixture()
    case = _case_by_id(fixture, "VER-T02-008-NO-FALLBACK-READER-QUARANTINED")
    pre = case["input_preconditions"]
    exp = case["expected_outcome"]
    obs = case["observed_outcome"]

    matrix = _resolve_matrix(fixture, pre["matrix_ref"])
    ledger = cvm.CollectorLedger(matrix=matrix)
    assessments = [ledger.ingest(_to_record(entry)) for entry in pre["records"]]

    assert [a.verdict for a in assessments] == exp["verdicts"] == obs["verdicts"]
    assert [q.reason for q in ledger.quarantine()] == exp["quarantine_reasons"]
    assert len(ledger.quarantine()) == obs["quarantine_count"]
    assert ledger.records("synthetic-no-fallback-collector") == ()


def test_case_009_malformed_and_non_upgradable_fail_closed() -> None:
    fixture = _load_fixture()
    case = _case_by_id(fixture, "VER-T02-009-MALFORMED-AND-NON-UPGRADABLE-FAIL-CLOSED")
    pre = case["input_preconditions"]

    ledger = cvm.CollectorLedger(_resolve_matrix(fixture, pre["matrix_ref"]))
    for bad in pre["malformed_inputs"]:
        with pytest.raises(cvm.VersionError, match="must be a CollectorRecord"):
            ledger.ingest(bad)
        with pytest.raises(cvm.VersionError, match="must be a CollectorRecord"):
            ledger.upgrade_record(bad)

    for entry in pre["non_upgradable_records"]:
        rec = _to_record(entry)
        with pytest.raises(cvm.VersionError, match="not upgradable"):
            ledger.upgrade_record(rec)

    assert ledger.records("bastet-collector") == ()
    assert ledger.quarantine() == ()


def test_case_010_schema_window_inclusive_boundaries() -> None:
    fixture = _load_fixture()
    case = _case_by_id(fixture, "VER-T02-010-SCHEMA-WINDOW-INCLUSIVE-BOUNDARIES")
    pre = case["input_preconditions"]
    exp = case["expected_outcome"]
    obs = case["observed_outcome"]

    ledger = cvm.CollectorLedger(_resolve_matrix(fixture, pre["matrix_ref"]))
    assessments = [ledger.ingest(_to_record(entry)) for entry in pre["records"]]

    assert [a.verdict for a in assessments] == exp["verdicts"] == obs["verdicts"]
    assert assessments[3].fallback_version == exp["fallback_version_at_3_0_0"]
    assert ledger.quarantine() == ()
    assert len(ledger.quarantine()) == obs["quarantine_count"]


def test_case_011_multi_collector_isolation_and_multi_fallback_selection() -> None:
    fixture = _load_fixture()
    case = _case_by_id(fixture, "VER-T02-011-MULTI-COLLECTOR-ISOLATION-AND-MULTI-FALLBACK-SELECTION")
    pre = case["input_preconditions"]
    exp = case["expected_outcome"]
    obs = case["observed_outcome"]

    ledger = cvm.CollectorLedger(_resolve_matrix(fixture, pre["matrix_ref"]))
    assessments = [ledger.ingest(_to_record(entry)) for entry in pre["records"]]
    assert [a.verdict for a in assessments] == exp["verdicts"]
    assert len(ledger.records("bastet-collector", "1.0.0")) == exp["bastet_schema_1_count"]
    assert len(ledger.records("generic-http-collector", "1.0.0")) == exp["generic_http_schema_1_count"]
    assert ledger.buckets("bastet-collector").keys() == {"1.0.0"}
    assert ledger.buckets("generic-http-collector").keys() == {"1.0.0"}

    multi_matrix = _resolve_matrix(fixture, pre["multi_fallback_matrix_ref"])
    multi_rec = _to_record(pre["multi_fallback_record"])
    multi_assessment = cvm.assess_record(multi_matrix, multi_rec)
    assert multi_assessment.verdict == exp["multi_fallback_verdict"]
    assert multi_assessment.fallback_version == exp["multi_fallback_selected_reader"]
    assert multi_assessment.fallback_version == obs["multi_fallback_selected_reader"]


def test_case_012_three_collections_and_unsupported_platform_boundary() -> None:
    fixture = _load_fixture()
    case = _case_by_id(fixture, "VER-T02-012-THREE-COLLECTIONS-AND-UNSUPPORTED-PLATFORM-BOUNDARY")
    pre = case["input_preconditions"]
    exp = case["expected_outcome"]
    fail = case["failure_state"]
    obs = case["observed_outcome"]

    record = _to_record(pre["record"])
    payload = record.payload
    assert payload["collection"] == pre["allowed_unit_collection"] == exp["unit_collection"]
    assert payload["collection"] not in pre["forbidden_unit_collections"]
    assert payload["catalog_id"] is None
    assert payload["match_confidence"] is None
    assert payload["verification_status"] == "unverified"
    assert payload["compute_opt_in_granted"] is False
    assert payload["raw_lineage"] == {
        "source_id": payload["source_id"],
        "source_record_id": payload["source_record_id"],
    }

    unsupported = fixture["unsupported_platforms_or_permissions"]
    for key in pre["unsupported_conditions"]:
        assert key in unsupported and unsupported[key]

    assert fail["forbidden_collection_error"] == "forbidden_target_collection"
    assert fail["compute_opt_in_error"] == "refused_requires_separate_opt_in"
    assert fail["live_telemetry_blocked"] is True

    ledger = cvm.CollectorLedger()
    assessment = ledger.ingest(record)
    assert assessment.verdict == obs["verdict"]
    assert obs["live_pass"] is False


# ------------------------------------------------------------------ cross-check T01 & negative controls


def test_parent_t01_fixture_cases_remain_valid() -> None:
    t01_fixture = json.loads(T01_FIXTURE_PATH.read_text(encoding="utf-8"))
    for case in t01_fixture["cases"]:
        ledger = cvm.CollectorLedger()
        assessments = [ledger.ingest(_to_record(r)) for r in case["records"]]
        assert [a.verdict for a in assessments] == case["expected"]["verdicts"], case["case_id"]
        assert [q.reason for q in ledger.quarantine()] == case["expected"]["quarantine_reasons"], case["case_id"]


def test_negative_controls_semver_and_native_schema_edge_cases() -> None:
    assert cvm.native_schema({"current": "unknown", "schemas": {}}) is None
    assert cvm.native_schema({"current": "9.9.9", "schemas": {"1.0.0": {"since": "1.0.0", "until": "1.9.9"}}}) is None

    # A matrix entry whose current version resolves to None quarantines cleanly.
    bad_matrix = {
        "broken-collector": {
            "current": "unknown",
            "schemas": {"1.0.0": {"since": "1.0.0"}},
        }
    }
    res = cvm.assess(bad_matrix, "broken-collector", "1.0.0", "1.0.0")
    assert res.verdict == "quarantine"
    assert res.reason == "unknown_version"

    # A schema window without a valid 'since' quarantines as unknown_schema.
    bad_since = {
        "broken-collector": {
            "current": "1.0.0",
            "schemas": {"1.0.0": {"since": "bad"}},
        }
    }
    res2 = cvm.assess(bad_since, "broken-collector", "1.0.0", "1.0.0")
    assert res2.verdict == "quarantine"
    assert res2.reason == "unknown_schema"
