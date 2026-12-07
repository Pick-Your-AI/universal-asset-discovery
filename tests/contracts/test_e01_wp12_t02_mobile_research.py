"""Offline contract tests for UAD-E01-WP12-T02 (#220) and UAD-E01-WP12-T02-ST01 (#260).

Validates the synthetic acceptance evidence fixture at
`tests/fixtures/planning/e01/mobile-research.json` against the mobile platform
research contract (`docs/planning/e01/mobile-research.md` and parent module
`docs/planning/e01/test_e01_mobile_research.py`):
- Preserved T01 cases and compatibility with `classify_mobile_inventory`
- Explicit differentiation of denied package visibility, privacy-limited iOS
  sandbox application data, unsupported device types, and unsupported platforms
- Attestation (Apple DeviceCheck / Android Play Integrity) is never inventory
- Architectural boundaries (PostgreSQL three collections: `user_data`,
  `hardware_catalog`, `software_catalog`; source payload lineage; explicit
  unverified fields; separate compute opt-in)
- Separate recording of input preconditions, expected outcomes, failure states,
  and observed outcomes with `live_pass=False` and zero telemetry/credentials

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

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e01" / "mobile-research.json"
DOC_PATH = ROOT / "docs" / "planning" / "e01" / "mobile-research.md"
PARENT_TEST_PATH = ROOT / "docs" / "planning" / "e01" / "test_e01_mobile_research.py"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"

_FORBIDDEN_SECRET_PATTERNS = (
    "BEGIN PRIVATE KEY",
    "ghp_",
    "github_pat_",
    "AKIA",
    "xoxb-",
    "sk_live_",
    "token:",
    "password",
)
_FORBIDDEN_TELEMETRY_KEYS = frozenset(
    {
        "serial_number",
        "hardware_serial",
        "mac_address",
        "hostname",
        "ip_address",
        "user_email",
        "imei",
        "imsi",
        "udid",
    }
)
_SYNTHETIC_MARKERS = ("synthetic", "example", "placeholder", "fake", "test")


def _load_parent_module() -> Any:
    """Load the parent T01 contract module with sys.modules registered pre-exec."""
    mod_name = "e01_wp12_t01_mobile_research"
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


def _boundary_case(fixture: dict[str, Any], case_id: str) -> dict[str, Any]:
    return next(c for c in fixture["boundary_cases"] if c["case_id"] == case_id)


def _walk_items(node: Any) -> list[tuple[str, Any]]:
    items: list[tuple[str, Any]] = []
    if isinstance(node, dict):
        for k, v in node.items():
            items.append((str(k), v))
            items.extend(_walk_items(v))
    elif isinstance(node, list):
        for elem in node:
            items.extend(_walk_items(elem))
    return items


# ------------------------------------------------------------------ layout & safety


def test_deliverable_paths_and_no_package_init_files() -> None:
    assert FIXTURE_PATH.is_file()
    assert DOC_PATH.is_file()
    assert PARENT_TEST_PATH.is_file()
    assert THREE_COLLECTIONS_PATH.is_file()
    for directory in (
        ROOT / "tests" / "contracts",
        ROOT / "tests" / "fixtures" / "planning" / "e01",
        ROOT / "docs" / "planning" / "e01",
        ROOT / "docs",
        ROOT / "schemas",
        ROOT / "collectors",
        ROOT / "apps",
    ):
        assert not (directory / "__init__.py").exists(), directory


def test_fixture_metadata_preconditions_and_synthetic_safety() -> None:
    fixture = _load_fixture()
    assert fixture["contract_version"] == "1.0.0"
    assert fixture["fixture_id"] == "mobile-research.v1"
    assert fixture["schema_version"] == "1.0.0"
    assert fixture["synthetic_only"] is True
    assert fixture["contains_real_pii_or_serials"] is False
    assert fixture["contains_credentials_or_telemetry"] is False
    assert fixture["live_operations"] is False
    assert fixture["work_item"] == "UAD-E01-WP12-T02"
    assert fixture["issue"] == 220
    assert fixture["subtask"] == {"id": "UAD-E01-WP12-T02-ST01", "issue": 260}

    pre = fixture["preconditions"]
    assert pre["network_access"] == "disabled"
    assert pre["live_operations_allowed"] is False
    assert pre["live_pass"] is False
    assert set(pre["supported_device_types"]) == set(t01.SUPPORTED_DEVICE_TYPES)
    assert set(pre["supported_platforms"]) == {"android", "ios"}
    assert pre["attestation_is_inventory"] is False
    assert pre["app_visibility_assumed"] is False

    boundaries = pre["collection_boundaries"]
    assert boundaries["independent_schemas"] == [
        "user_data",
        "hardware_catalog",
        "software_catalog",
    ]
    assert boundaries["unit_specific_schema"] == "user_data"
    assert boundaries["preserve_source_payload_lineage"] is True
    assert boundaries["unverified_fields_explicit"] is True
    assert boundaries["separate_compute_opt_in_required"] is True
    assert boundaries["compute_opt_in_granted"] is False

    unsupported = pre["unsupported_platforms_or_permissions"]
    assert unsupported["live_device_probe"] == "unsupported_offline_only"
    assert "denied" in unsupported["denied_package_visibility"]
    assert "privacy_limited" in unsupported["ios_sandbox_cross_app_data"]
    assert "unsupported" in unsupported["unsupported_device_type"]
    assert "unsupported" in unsupported["unsupported_platform"]
    assert "not_inventory" in unsupported["device_attestation_as_inventory"]

    raw_text = FIXTURE_PATH.read_text(encoding="utf-8")
    for marker in _FORBIDDEN_SECRET_PATTERNS:
        assert marker not in raw_text, marker
    assert not re.search(
        r"(client_secret|api_key|access_token|auth_token|private_key)\s*[:=]\s*\S+",
        raw_text,
        re.IGNORECASE,
    )

    items = _walk_items(fixture)
    dict_keys = {k for k, _ in items}
    assert dict_keys.isdisjoint(_FORBIDDEN_TELEMETRY_KEYS), (
        dict_keys & _FORBIDDEN_TELEMETRY_KEYS
    )
    for k, v in items:
        if k in {"device_uuid", "source_id", "source_record_id", "attestation_signal"}:
            assert any(m in str(v).lower() for m in _SYNTHETIC_MARKERS), (k, v)


# ------------------------------------------------------------------ T01 preservation & doc sync


def test_t01_core_cases_preserved_and_replayed() -> None:
    fixture = _load_fixture()
    core_cases = fixture["cases"]
    assert [c["case_id"] for c in core_cases] == [
        "android_scoped_inventory",
        "denied_package_visibility",
        "ios_sandbox_privacy_limited",
        "ios_managed_device",
        "unsupported_device_type",
    ]
    for case in core_cases:
        result = t01.classify_mobile_inventory(case["device"])
        for key, value in case["expected"].items():
            assert result.get(key) == value, (case["case_id"], key, result.get(key), value)

    doc = DOC_PATH.read_text(encoding="utf-8")
    for phrase in (
        "OS version",
        "permissions",
        "managed enrollment",
        "store policy",
        "attestation is not inventory",
        "denied_package_visibility",
        "unsupported_device_type",
        "sandbox",
    ):
        assert phrase.lower() in doc.lower(), phrase


# ------------------------------------------------------------------ differentiation & boundary cases


def test_three_outcome_categories_are_strictly_differentiated() -> None:
    """Denied package visibility, privacy-limited app data, and unsupported device types must never conflate."""
    fixture = _load_fixture()

    denied_case = _boundary_case(fixture, "MOB-008-ANDROID-DENIED-PACKAGE-VISIBILITY")
    denied_res = t01.classify_mobile_inventory(denied_case["input"]["device"])
    assert denied_res == {"disposition": "denied", "reason": "denied_package_visibility"}
    assert "scope" not in denied_res and "requirements" not in denied_res
    assert denied_case["expected"]["conflated_with_unsupported"] is False
    assert denied_case["failure_state"]["unsupported"] is False
    assert denied_case["failure_state"]["privacy_limited_sandbox"] is False

    sandbox_case = _boundary_case(fixture, "MOB-009-IOS-SANDBOX-PRIVACY-LIMITED")
    sandbox_res = t01.classify_mobile_inventory(sandbox_case["input"]["device"])
    assert sandbox_res["disposition"] == "scoped"
    assert sandbox_res["platform"] == "ios"
    assert sandbox_res["scope"] == "sandbox"
    assert sandbox_res["requirements"]["managed_enrollment"] is False
    assert sandbox_res["attestation"] == "not_inventory"
    assert sandbox_case["expected"]["privacy_limited"] is True
    assert sandbox_case["expected"]["cross_app_inventory_allowed"] is False
    assert sandbox_case["failure_state"]["denied"] is False
    assert sandbox_case["failure_state"]["unsupported"] is False

    unsupported_case = _boundary_case(fixture, "MOB-011-UNSUPPORTED-DEVICE-TYPE-FEATURE-PHONE")
    unsupported_res = t01.classify_mobile_inventory(unsupported_case["input"]["device"])
    assert unsupported_res == {"disposition": "unsupported", "reason": "unsupported_device_type"}
    assert unsupported_case["expected"]["conflated_with_denied_visibility"] is False
    assert unsupported_case["expected"]["conflated_with_privacy_limited_sandbox"] is False
    assert unsupported_case["failure_state"]["denied"] is False
    assert unsupported_case["failure_state"]["privacy_limited_sandbox"] is False

    # Pairwise distinctness of dispositions/reasons/categories.
    dispositions = {
        denied_res["disposition"],
        sandbox_res["disposition"],
        unsupported_res["disposition"],
    }
    assert dispositions == {"denied", "scoped", "unsupported"}


def test_boundary_cases_android_scoped_and_default_permissions() -> None:
    fixture = _load_fixture()

    c_pos = _boundary_case(fixture, "MOB-006-ANDROID-SCOPED-INVENTORY-PASSIVE")
    res_pos = t01.classify_mobile_inventory(c_pos["input"]["device"])
    assert res_pos["disposition"] == c_pos["expected"]["disposition"] == "scoped"
    assert res_pos["platform"] == c_pos["expected"]["platform"] == "android"
    assert res_pos["requirements"] == c_pos["expected"]["requirements"]
    assert res_pos["attestation"] == c_pos["expected"]["attestation"] == "not_inventory"
    assert c_pos["expected"]["passive_workload_starts"] == 0
    assert c_pos["observed_outcome"]["live_pass"] is False

    c_def = _boundary_case(fixture, "MOB-007-ANDROID-DEFAULT-VISIBILITY-NO-QUERY-ALL-PACKAGES")
    res_def = t01.classify_mobile_inventory(c_def["input"]["device"])
    assert res_def["disposition"] == "scoped"
    assert res_def["requirements"] == c_def["expected"]["requirements"]
    assert res_def["requirements"]["permissions"] == []
    assert res_def["attestation"] == "not_inventory"
    assert c_def["expected"]["query_all_packages_default"] is False
    assert c_def["failure_state"]["broad_package_visibility_assumed"] is False
    assert c_def["observed_outcome"]["live_pass"] is False


def test_boundary_cases_ios_managed_and_unsupported_platform() -> None:
    fixture = _load_fixture()

    c_mdm = _boundary_case(fixture, "MOB-010-IOS-MANAGED-DEVICE-MDM")
    res_mdm = t01.classify_mobile_inventory(c_mdm["input"]["device"])
    assert res_mdm["disposition"] == "scoped"
    assert res_mdm["platform"] == "ios"
    assert res_mdm["scope"] == "managed"
    assert res_mdm["requirements"] == c_mdm["expected"]["requirements"]
    assert res_mdm["attestation"] == "not_inventory"
    assert c_mdm["observed_outcome"]["live_pass"] is False

    c_plat = _boundary_case(fixture, "MOB-012-UNSUPPORTED-PLATFORM-KAIOS")
    res_plat = t01.classify_mobile_inventory(c_plat["input"]["device"])
    assert res_plat == {"disposition": "unsupported", "reason": "unsupported_platform"}
    assert c_plat["expected"]["disposition"] == res_plat["disposition"]
    assert c_plat["expected"]["reason"] == res_plat["reason"]
    assert c_plat["failure_state"]["unsupported"] is True
    assert c_plat["observed_outcome"]["live_pass"] is False


def test_attestation_is_never_inventory_and_never_overrides_limits() -> None:
    fixture = _load_fixture()
    case = _boundary_case(fixture, "MOB-013-ATTESTATION-NOT-INVENTORY-GUARD")

    ios_res = t01.classify_mobile_inventory(case["input"]["ios_device"])
    android_res = t01.classify_mobile_inventory(case["input"]["android_denied_device"])

    assert ios_res["disposition"] == case["expected"]["ios_disposition"] == "scoped"
    assert ios_res["scope"] == case["expected"]["ios_scope"] == "sandbox"
    assert ios_res["attestation"] == case["expected"]["ios_attestation"] == "not_inventory"

    assert android_res["disposition"] == case["expected"]["android_disposition"] == "denied"
    assert android_res["reason"] == case["expected"]["android_reason"] == "denied_package_visibility"

    assert case["expected"]["inventory_derived_from_attestation"] is False
    assert case["failure_state"]["attestation_promotes_inventory"] is False
    assert case["failure_state"]["attestation_overrides_denied_visibility"] is False
    assert case["failure_state"]["attestation_overrides_sandbox"] is False
    assert case["observed_outcome"]["live_pass"] is False


def test_three_collections_lineage_and_compute_opt_in_boundary() -> None:
    fixture = _load_fixture()
    case = _boundary_case(fixture, "MOB-014-THREE-COLLECTIONS-AND-COMPUTE-OPT-IN")

    res = t01.classify_mobile_inventory(case["input"]["device"])
    assert res["disposition"] == "scoped"
    assert res["attestation"] == "not_inventory"

    env = case["input"]["observation_envelope"]
    for required_key in (
        "source_id",
        "source_record_id",
        "device_uuid",
        "observed_at",
        "ingested_at",
        "collector_version",
        "schema_version",
        "raw_value",
        "normalized_value",
        "unverified_fields",
    ):
        assert required_key in env, required_key
    assert env["unverified_fields"], "unverified_fields must remain explicit"

    assert case["input"]["target_observation_schema"] == "user_data"
    assert case["input"]["catalog_schemas"] == ["hardware_catalog", "software_catalog"]
    assert case["input"]["unit_keys_in_catalog"] == []
    assert case["input"]["compute_opt_in"] is False
    assert case["expected"]["unit_records_written_to"] == "user_data"
    assert case["expected"]["catalog_unit_keys_count"] == 0
    assert case["expected"]["passive_workload_starts"] == 0
    assert case["failure_state"]["catalog_contamination"] is False
    assert case["failure_state"]["compute_started_without_opt_in"] is False
    assert case["observed_outcome"]["live_pass"] is False


def test_all_boundary_cases_have_isolated_no_live_pass_evidence() -> None:
    fixture = _load_fixture()
    for bc in fixture["boundary_cases"]:
        assert bc["kind"] in {"positive", "negative", "boundary"}, bc["case_id"]
        assert bc["preconditions"]["offline_only"] is True, bc["case_id"]
        assert bc["preconditions"]["live_operations_allowed"] is False, bc["case_id"]
        assert bc["preconditions"]["synthetic_only"] is True, bc["case_id"]
        assert bc["observed_outcome"]["live_pass"] is False, bc["case_id"]
        assert bc["observed_outcome"]["telemetry_present"] is False, bc["case_id"]
        assert bc["observed_outcome"]["credentials_present"] is False, bc["case_id"]


# ------------------------------------------------------------------ ST01 acceptance evidence


def test_acceptance_evidence_records_inputs_expected_failure_and_observed_separately() -> None:
    fixture = _load_fixture()
    ev = fixture["acceptance_evidence"]
    assert ev["work_item"] == "UAD-E01-WP12-T02"
    assert ev["issue"] == 220
    assert ev["subtask"] == {"id": "UAD-E01-WP12-T02-ST01", "issue": 260}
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

    boundary_by_id = {c["case_id"]: c for c in fixture["boundary_cases"]}
    core_by_id = {c["case_id"]: c for c in fixture["cases"]}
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
        if obs["case_id"] in boundary_by_id:
            assert obs["expected_outcome"] == boundary_by_id[obs["case_id"]]["expected"], obs["case_id"]
        elif obs["case_id"] in core_by_id:
            assert obs["expected_outcome"] == core_by_id[obs["case_id"]]["expected"], obs["case_id"]
