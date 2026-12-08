"""Failure and boundary contract replay tests for UAD-E01-WP12-T02-ST01 (#260).

Replays every negative and boundary mobile-research case in
`tests/fixtures/planning/e01/mobile-research.json` against the parent T01
contract module (`docs/planning/e01/test_e01_mobile_research.py`), parent
contract doc (`docs/planning/e01/mobile-research.md`), and parent T02
contract suite (`tests/contracts/test_e01_wp12_t02_mobile_research.py`).

Verifies:
- Separate recording of fixture `input`/`preconditions`, `expected`,
  `failure_state`, and `observed` outcomes (`live_pass=False`,
  `synthetic_only=True`).
- Strict differentiation between denied Android package visibility
  (`denied_package_visibility`), privacy-limited unmanaged iOS sandbox
  application data (`scope="sandbox"`), unsupported device types
  (`unsupported_device_type`), and unsupported platforms
  (`unsupported_platform`).
- Android package visibility defaults (`QUERY_ALL_PACKAGES` is never assumed).
- Attestation (Apple DeviceCheck / Android Play Integrity) is never treated as
  inventory and never overrides denial, sandbox, or unsupported boundaries.
- Three-collections architectural isolation (`user_data` vs
  `hardware_catalog` / `software_catalog`), preserved raw payload lineage,
  explicit unverified fields, and separate compute opt-in gating.

Python 3.12+ stdlib + pytest only, 100% offline, zero `__init__.py`.
"""

from __future__ import annotations

import copy
import importlib.util
import json
import re
import sys
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing (off-by-one?)"

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e01" / "mobile-research.json"
PARENT_T01_DOC_PATH = ROOT / "docs" / "planning" / "e01" / "mobile-research.md"
PARENT_T01_MODULE_PATH = ROOT / "docs" / "planning" / "e01" / "test_e01_mobile_research.py"
PARENT_T02_MODULE_PATH = ROOT / "tests" / "contracts" / "test_e01_wp12_t02_mobile_research.py"
THREE_COLLECTIONS_DOC_PATH = ROOT / "docs" / "architecture" / "three-collections.md"

T01_SYS_MODULE_KEY = "uad_e01_wp12_t02_st01_parent_t01_mobile_research"
T02_SYS_MODULE_KEY = "uad_e01_wp12_t02_st01_parent_t02_mobile_research"

CORE_NEGATIVE_AND_BOUNDARY_CASE_IDS = (
    "denied_package_visibility",
    "ios_sandbox_privacy_limited",
    "unsupported_device_type",
)

BOUNDARY_NEGATIVE_AND_BOUNDARY_CASE_IDS = (
    "MOB-007-ANDROID-DEFAULT-VISIBILITY-NO-QUERY-ALL-PACKAGES",
    "MOB-008-ANDROID-DENIED-PACKAGE-VISIBILITY",
    "MOB-009-IOS-SANDBOX-PRIVACY-LIMITED",
    "MOB-011-UNSUPPORTED-DEVICE-TYPE-FEATURE-PHONE",
    "MOB-012-UNSUPPORTED-PLATFORM-KAIOS",
    "MOB-013-ATTESTATION-NOT-INVENTORY-GUARD",
    "MOB-014-THREE-COLLECTIONS-AND-COMPUTE-OPT-IN",
)

ALL_NEGATIVE_AND_BOUNDARY_CASE_IDS = (
    *CORE_NEGATIVE_AND_BOUNDARY_CASE_IDS,
    *BOUNDARY_NEGATIVE_AND_BOUNDARY_CASE_IDS,
)

ALL_BOUNDARY_CASE_IDS = (
    "MOB-006-ANDROID-SCOPED-INVENTORY-PASSIVE",
    "MOB-007-ANDROID-DEFAULT-VISIBILITY-NO-QUERY-ALL-PACKAGES",
    "MOB-008-ANDROID-DENIED-PACKAGE-VISIBILITY",
    "MOB-009-IOS-SANDBOX-PRIVACY-LIMITED",
    "MOB-010-IOS-MANAGED-DEVICE-MDM",
    "MOB-011-UNSUPPORTED-DEVICE-TYPE-FEATURE-PHONE",
    "MOB-012-UNSUPPORTED-PLATFORM-KAIOS",
    "MOB-013-ATTESTATION-NOT-INVENTORY-GUARD",
    "MOB-014-THREE-COLLECTIONS-AND-COMPUTE-OPT-IN",
)

_FORBIDDEN_SECRET_MARKERS = (
    "BEGIN PRIVATE KEY",
    "ghp_",
    "github_pat_",
    "AKIA",
    "AIza",
    "xoxb-",
    "sk_live_",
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
        "token",
        "access_token",
        "auth_token",
        "password",
        "client_secret",
        "api_key",
        "private_key",
    }
)
_SYNTHETIC_MARKERS = ("synthetic", "example", "placeholder", "fake", "test")
_LINEAGE_REQUIRED_KEYS = (
    "source_id",
    "source_record_id",
    "device_uuid",
    "observed_at",
    "ingested_at",
    "collector_version",
    "schema_version",
    "raw_value",
    "normalized_value",
)


def _load_module(module_key: str, file_path: Path) -> Any:
    """Load a module via spec_from_file_location, registering sys.modules pre-exec."""
    assert module_key.startswith("uad_e01_wp12_t02_st01_")
    if module_key in sys.modules:
        return sys.modules[module_key]
    spec = importlib.util.spec_from_file_location(module_key, file_path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load module at {file_path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[module_key] = mod
    spec.loader.exec_module(mod)
    return mod


PARENT_T01 = _load_module(T01_SYS_MODULE_KEY, PARENT_T01_MODULE_PATH)
PARENT_T02 = _load_module(T02_SYS_MODULE_KEY, PARENT_T02_MODULE_PATH)


def _load_fixture() -> dict[str, Any]:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def _cases_by_id(fixture: dict[str, Any]) -> dict[str, dict[str, Any]]:
    combined: dict[str, dict[str, Any]] = {}
    for case in fixture["cases"]:
        combined[case["case_id"]] = case
    for case in fixture["boundary_cases"]:
        combined[case["case_id"]] = case
    return combined


def _observations_by_id(fixture: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {
        obs["case_id"]: obs
        for obs in fixture["acceptance_evidence"]["case_observations"]
    }


def _walk_items(node: Any) -> list[tuple[str, Any]]:
    items: list[tuple[str, Any]] = []
    if isinstance(node, dict):
        for key, value in node.items():
            items.append((str(key), value))
            items.extend(_walk_items(value))
    elif isinstance(node, list):
        for elem in node:
            items.extend(_walk_items(elem))
    return items


def _replay_case(fixture: dict[str, Any], case_id: str) -> dict[str, Any]:
    """Replay one mobile-research case against PARENT_T01 and return separate input/expected/observed."""
    case = _cases_by_id(fixture)[case_id]
    obs_entry = _observations_by_id(fixture)[case_id]
    replayed: dict[str, Any] = {}

    if case_id in {
        "denied_package_visibility",
        "ios_sandbox_privacy_limited",
        "unsupported_device_type",
    }:
        res = PARENT_T01.classify_mobile_inventory(case["device"])
        replayed = copy.deepcopy(res)
    elif case_id == "MOB-007-ANDROID-DEFAULT-VISIBILITY-NO-QUERY-ALL-PACKAGES":
        res = PARENT_T01.classify_mobile_inventory(case["input"]["device"])
        perms = res["requirements"]["permissions"]
        replayed = {
            "disposition": res["disposition"],
            "platform": res["platform"],
            "requirements": copy.deepcopy(res["requirements"]),
            "attestation": res["attestation"],
            "query_all_packages_default": "QUERY_ALL_PACKAGES" in perms,
        }
    elif case_id == "MOB-008-ANDROID-DENIED-PACKAGE-VISIBILITY":
        res = PARENT_T01.classify_mobile_inventory(case["input"]["device"])
        replayed = {
            "disposition": res["disposition"],
            "reason": res.get("reason"),
            "outcome_category": (
                "permission_denied"
                if res["disposition"] == "denied"
                and res.get("reason") == "denied_package_visibility"
                else "other"
            ),
            "has_scope_or_requirements": ("scope" in res) or ("requirements" in res),
            "conflated_with_unsupported": res["disposition"] == "unsupported",
        }
    elif case_id == "MOB-009-IOS-SANDBOX-PRIVACY-LIMITED":
        res = PARENT_T01.classify_mobile_inventory(case["input"]["device"])
        managed = bool(res["requirements"]["managed_enrollment"])
        privacy_limited = (
            res.get("platform") == "ios"
            and res.get("scope") == "sandbox"
            and not managed
        )
        replayed = {
            "disposition": res["disposition"],
            "platform": res["platform"],
            "scope": res["scope"],
            "requirements": copy.deepcopy(res["requirements"]),
            "attestation": res["attestation"],
            "outcome_category": (
                "privacy_limited_app_data" if privacy_limited else "managed_or_other"
            ),
            "privacy_limited": privacy_limited,
            "cross_app_inventory_allowed": res.get("scope") == "managed" and managed,
        }
    elif case_id == "MOB-011-UNSUPPORTED-DEVICE-TYPE-FEATURE-PHONE":
        res = PARENT_T01.classify_mobile_inventory(case["input"]["device"])
        replayed = {
            "disposition": res["disposition"],
            "reason": res.get("reason"),
            "outcome_category": (
                "unsupported_device_type"
                if res["disposition"] == "unsupported"
                and res.get("reason") == "unsupported_device_type"
                else "other"
            ),
            "conflated_with_denied_visibility": (
                res["disposition"] == "denied"
                or res.get("reason") == "denied_package_visibility"
            ),
            "conflated_with_privacy_limited_sandbox": res.get("scope") == "sandbox",
        }
    elif case_id == "MOB-012-UNSUPPORTED-PLATFORM-KAIOS":
        res = PARENT_T01.classify_mobile_inventory(case["input"]["device"])
        replayed = {
            "disposition": res["disposition"],
            "reason": res.get("reason"),
            "outcome_category": (
                "unsupported_platform"
                if res["disposition"] == "unsupported"
                and res.get("reason") == "unsupported_platform"
                else "other"
            ),
        }
    elif case_id == "MOB-013-ATTESTATION-NOT-INVENTORY-GUARD":
        ios_res = PARENT_T01.classify_mobile_inventory(case["input"]["ios_device"])
        android_res = PARENT_T01.classify_mobile_inventory(
            case["input"]["android_denied_device"]
        )
        replayed = {
            "ios_disposition": ios_res["disposition"],
            "ios_scope": ios_res.get("scope"),
            "ios_attestation": ios_res.get("attestation"),
            "android_disposition": android_res["disposition"],
            "android_reason": android_res.get("reason"),
            "inventory_derived_from_attestation": (
                ios_res.get("attestation") != "not_inventory"
                or android_res["disposition"] != "denied"
            ),
        }
    elif case_id == "MOB-014-THREE-COLLECTIONS-AND-COMPUTE-OPT-IN":
        inp = case["input"]
        res = PARENT_T01.classify_mobile_inventory(inp["device"])
        env = inp["observation_envelope"]
        lineage_ok = all(bool(env.get(k)) for k in _LINEAGE_REQUIRED_KEYS)
        unverified = env.get("unverified_fields")
        replayed = {
            "disposition": res["disposition"],
            "attestation": res["attestation"],
            "unit_records_written_to": inp["target_observation_schema"],
            "catalog_unit_keys_count": len(inp["unit_keys_in_catalog"]),
            "raw_payload_lineage_preserved": lineage_ok,
            "unverified_fields_explicit": (
                isinstance(unverified, list) and len(unverified) > 0
            ),
            "passive_workload_starts": 0 if not inp["compute_opt_in"] else 1,
        }
    else:
        raise AssertionError(f"Unhandled case_id: {case_id}")

    raw_input = case.get("input") or case.get("device") or obs_entry["input_preconditions"]
    return {
        "case_id": case_id,
        "classification": obs_entry["classification"],
        "synthetic_only": bool(fixture["synthetic_only"]),
        "live_pass": bool(obs_entry["observed_outcome"]["live_pass"]),
        "input": copy.deepcopy(raw_input),
        "expected": copy.deepcopy(obs_entry["expected_outcome"]),
        "case_failure_state": copy.deepcopy(case.get("failure_state")),
        "failure_state": copy.deepcopy(obs_entry["failure_state"]),
        "observed": {
            "case_observed": copy.deepcopy(case.get("observed_outcome")),
            "fixture_observed": copy.deepcopy(obs_entry["observed_outcome"]),
            "replayed": replayed,
        },
    }


# ------------------------------------------------------------------ structural & safety


def test_parent_modules_loaded_with_unique_st01_sys_modules_keys() -> None:
    assert T01_SYS_MODULE_KEY.startswith("uad_e01_wp12_t02_st01_")
    assert T02_SYS_MODULE_KEY.startswith("uad_e01_wp12_t02_st01_")
    assert T01_SYS_MODULE_KEY != T02_SYS_MODULE_KEY
    assert sys.modules[T01_SYS_MODULE_KEY] is PARENT_T01
    assert sys.modules[T02_SYS_MODULE_KEY] is PARENT_T02
    assert Path(PARENT_T01.__file__).resolve() == PARENT_T01_MODULE_PATH.resolve()
    assert Path(PARENT_T02.__file__).resolve() == PARENT_T02_MODULE_PATH.resolve()

    for attr in ("SUPPORTED_DEVICE_TYPES", "classify_mobile_inventory"):
        assert hasattr(PARENT_T01, attr), f"missing T01 attribute {attr}"
    for attr in (
        "test_fixture_metadata_preconditions_and_synthetic_safety",
        "test_three_outcome_categories_are_strictly_differentiated",
        "test_acceptance_evidence_records_inputs_expected_failure_and_observed_separately",
    ):
        assert hasattr(PARENT_T02, attr), f"missing T02 attribute {attr}"

    for directory in (
        ROOT / "tests" / "contracts",
        ROOT / "tests" / "fixtures" / "planning" / "e01",
        ROOT / "docs" / "planning" / "e01",
        ROOT / "docs",
        ROOT / "schemas",
        ROOT / "collectors",
        ROOT / "apps",
    ):
        if directory.exists():
            assert not (directory / "__init__.py").exists(), directory


def test_fixture_preconditions_offline_posture_and_synthetic_safety() -> None:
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
    assert set(pre["supported_device_types"]) == set(PARENT_T01.SUPPORTED_DEVICE_TYPES)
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

    ev = fixture["acceptance_evidence"]
    assert ev["live_pass"] is False
    assert ev["synthetic_replay_only"] is True
    assert ev["telemetry_present"] is False
    assert ev["credentials_present"] is False
    assert ev["separate_compute_opt_in_required"] is True

    raw = FIXTURE_PATH.read_text(encoding="utf-8")
    for marker in _FORBIDDEN_SECRET_MARKERS:
        assert marker not in raw, marker
    assert not re.search(
        r"(password|passwd|secret|client_secret|api_key|access_token|auth_token|private_key)\s*[:=]\s*\S+",
        raw,
        re.IGNORECASE,
    )
    items = _walk_items(fixture)
    found_keys = {k.lower() for k, _ in items}
    assert found_keys.isdisjoint(_FORBIDDEN_TELEMETRY_KEYS), (
        found_keys & _FORBIDDEN_TELEMETRY_KEYS
    )
    for k, v in items:
        if k in {"device_uuid", "source_id", "source_record_id", "attestation_signal"}:
            assert any(m in str(v).lower() for m in _SYNTHETIC_MARKERS), (k, v)

    tc_doc = THREE_COLLECTIONS_DOC_PATH.read_text(encoding="utf-8").lower()
    mob_doc = PARENT_T01_DOC_PATH.read_text(encoding="utf-8").lower()
    for schema_name in ("user_data", "hardware_catalog", "software_catalog"):
        assert schema_name in tc_doc
    for rule_token in (
        "denied_package_visibility",
        "unsupported_device_type",
        "attestation is not inventory",
        "sandbox",
        "managed enrollment",
    ):
        assert rule_token in mob_doc, rule_token


def test_negative_and_boundary_cases_record_separate_input_expected_and_observed() -> None:
    fixture = _load_fixture()
    cases = _cases_by_id(fixture)
    observations = _observations_by_id(fixture)

    assert tuple(c["case_id"] for c in fixture["boundary_cases"]) == ALL_BOUNDARY_CASE_IDS
    assert set(ALL_NEGATIVE_AND_BOUNDARY_CASE_IDS) <= set(cases)
    assert set(cases) == set(observations)

    discovered_neg_or_boundary = tuple(
        obs["case_id"]
        for obs in fixture["acceptance_evidence"]["case_observations"]
        if obs["classification"] in {"negative", "boundary"}
    )
    assert discovered_neg_or_boundary == ALL_NEGATIVE_AND_BOUNDARY_CASE_IDS

    for case_id in ALL_NEGATIVE_AND_BOUNDARY_CASE_IDS:
        case = cases[case_id]
        obs = observations[case_id]
        if "kind" in case:
            assert obs["classification"] == case["kind"], case_id
        assert obs["classification"] in {"negative", "boundary"}, case_id
        assert isinstance(obs["input_preconditions"], dict) and obs["input_preconditions"], case_id
        assert isinstance(obs["expected_outcome"], dict) and obs["expected_outcome"], case_id
        assert isinstance(obs["failure_state"], dict) and obs["failure_state"], case_id
        assert isinstance(obs["observed_outcome"], dict) and obs["observed_outcome"], case_id
        assert obs["expected_outcome"] is not obs["observed_outcome"], case_id
        assert obs["observed_outcome"]["live_pass"] is False, case_id
        assert obs["expected_outcome"] == case["expected"], case_id
        if "observed_outcome" in case:
            assert case["expected"] is not case["observed_outcome"], case_id
            assert case["observed_outcome"]["live_pass"] is False, case_id
            assert case["observed_outcome"]["telemetry_present"] is False, case_id
            assert case["observed_outcome"]["credentials_present"] is False, case_id


# ------------------------------------------------------------------ full negative & boundary replay


@pytest.mark.parametrize("case_id", ALL_NEGATIVE_AND_BOUNDARY_CASE_IDS)
def test_replay_negative_and_boundary_case_against_real_contract(case_id: str) -> None:
    fixture = _load_fixture()
    record = _replay_case(fixture, case_id)

    assert record["synthetic_only"] is True
    assert record["live_pass"] is False
    assert record["expected"] is not record["observed"]

    expected = record["expected"]
    fixture_observed = record["observed"]["fixture_observed"]
    case_observed = record["observed"]["case_observed"]
    replayed = record["observed"]["replayed"]

    assert fixture_observed["live_pass"] is False
    for key, expected_val in expected.items():
        assert replayed[key] == expected_val, (case_id, key)
        if case_observed is not None:
            assert case_observed[key] == expected_val, (case_id, key)

    if case_observed is not None:
        assert case_observed["live_pass"] is False
        assert case_observed["telemetry_present"] is False
        assert case_observed["credentials_present"] is False

    for obs_key, obs_val in fixture_observed.items():
        if obs_key in replayed:
            assert replayed[obs_key] == obs_val, (case_id, obs_key)
        if obs_key in expected:
            assert expected[obs_key] == obs_val, (case_id, obs_key)

    # Mutating a copy of observed must never alter expected.
    observed_probe = copy.deepcopy(record["observed"])
    observed_probe["fixture_observed"]["live_pass"] = True
    observed_probe["replayed"]["mutated"] = True
    assert record["expected"] == _observations_by_id(fixture)[case_id]["expected_outcome"]


# ------------------------------------------------------------------ targeted failure & boundary checks


def test_strict_differentiation_denied_visibility_privacy_limited_and_unsupported() -> None:
    fixture = _load_fixture()

    denied_core = _replay_case(fixture, "denied_package_visibility")
    denied_mob = _replay_case(fixture, "MOB-008-ANDROID-DENIED-PACKAGE-VISIBILITY")
    assert denied_core["observed"]["replayed"] == {
        "disposition": "denied",
        "reason": "denied_package_visibility",
    }
    assert denied_mob["observed"]["replayed"]["disposition"] == "denied"
    assert denied_mob["observed"]["replayed"]["reason"] == "denied_package_visibility"
    assert denied_mob["observed"]["replayed"]["has_scope_or_requirements"] is False
    assert denied_mob["observed"]["replayed"]["conflated_with_unsupported"] is False
    assert denied_mob["failure_state"]["denied"] is True
    assert denied_mob["failure_state"]["unsupported"] is False
    assert denied_mob["case_failure_state"]["privacy_limited_sandbox"] is False

    sandbox_core = _replay_case(fixture, "ios_sandbox_privacy_limited")
    sandbox_mob = _replay_case(fixture, "MOB-009-IOS-SANDBOX-PRIVACY-LIMITED")
    assert sandbox_core["observed"]["replayed"]["disposition"] == "scoped"
    assert sandbox_core["observed"]["replayed"]["scope"] == "sandbox"
    assert sandbox_mob["observed"]["replayed"]["disposition"] == "scoped"
    assert sandbox_mob["observed"]["replayed"]["scope"] == "sandbox"
    assert sandbox_mob["observed"]["replayed"]["privacy_limited"] is True
    assert sandbox_mob["observed"]["replayed"]["cross_app_inventory_allowed"] is False
    assert sandbox_mob["failure_state"]["cross_app_inventory_blocked"] is True
    assert sandbox_mob["case_failure_state"]["denied"] is False
    assert sandbox_mob["case_failure_state"]["unsupported"] is False

    unsup_dev_core = _replay_case(fixture, "unsupported_device_type")
    unsup_dev_mob = _replay_case(fixture, "MOB-011-UNSUPPORTED-DEVICE-TYPE-FEATURE-PHONE")
    assert unsup_dev_core["observed"]["replayed"] == {
        "disposition": "unsupported",
        "reason": "unsupported_device_type",
    }
    assert unsup_dev_mob["observed"]["replayed"]["disposition"] == "unsupported"
    assert unsup_dev_mob["observed"]["replayed"]["reason"] == "unsupported_device_type"
    assert unsup_dev_mob["observed"]["replayed"]["conflated_with_denied_visibility"] is False
    assert unsup_dev_mob["observed"]["replayed"]["conflated_with_privacy_limited_sandbox"] is False

    unsup_plat_mob = _replay_case(fixture, "MOB-012-UNSUPPORTED-PLATFORM-KAIOS")
    assert unsup_plat_mob["observed"]["replayed"]["disposition"] == "unsupported"
    assert unsup_plat_mob["observed"]["replayed"]["reason"] == "unsupported_platform"
    assert unsup_plat_mob["failure_state"]["unsupported"] is True
    assert unsup_plat_mob["case_failure_state"]["denied"] is False

    # Synthetic permutation matrix verifying unsupported device_type / platform never conflates with denied.
    for platform in ("android", "ios"):
        for bad_type in ("feature_phone", "smartwatch", "iot_sensor", "desktop", None):
            res = PARENT_T01.classify_mobile_inventory(
                {"platform": platform, "device_type": bad_type, "package_visibility": "denied"}
            )
            assert res == {"disposition": "unsupported", "reason": "unsupported_device_type"}

    for bad_platform in ("kaios", "harmonyos", "tizen", "windows_phone", None):
        for ok_type in sorted(PARENT_T01.SUPPORTED_DEVICE_TYPES):
            res = PARENT_T01.classify_mobile_inventory(
                {"platform": bad_platform, "device_type": ok_type, "package_visibility": "denied"}
            )
            assert res == {"disposition": "unsupported", "reason": "unsupported_platform"}

    for ok_type in sorted(PARENT_T01.SUPPORTED_DEVICE_TYPES):
        res = PARENT_T01.classify_mobile_inventory(
            {"platform": "android", "device_type": ok_type, "package_visibility": "denied"}
        )
        assert res == {"disposition": "denied", "reason": "denied_package_visibility"}


def test_android_default_visibility_never_assumes_query_all_packages() -> None:
    fixture = _load_fixture()
    default_rec = _replay_case(
        fixture, "MOB-007-ANDROID-DEFAULT-VISIBILITY-NO-QUERY-ALL-PACKAGES"
    )
    assert default_rec["observed"]["replayed"]["disposition"] == "scoped"
    assert default_rec["observed"]["replayed"]["query_all_packages_default"] is False
    assert default_rec["observed"]["replayed"]["requirements"]["permissions"] == []
    assert default_rec["failure_state"]["broad_package_visibility_assumed"] is False
    assert default_rec["live_pass"] is False

    omitted_res = PARENT_T01.classify_mobile_inventory(
        {"platform": "android", "device_type": "smartphone", "os_version": "14"}
    )
    assert omitted_res["disposition"] == "scoped"
    assert omitted_res["requirements"]["permissions"] == []
    assert omitted_res["attestation"] == "not_inventory"


def test_attestation_never_inventory_and_never_overrides_denial_or_sandbox() -> None:
    fixture = _load_fixture()
    rec = _replay_case(fixture, "MOB-013-ATTESTATION-NOT-INVENTORY-GUARD")

    assert rec["observed"]["replayed"]["ios_disposition"] == "scoped"
    assert rec["observed"]["replayed"]["ios_scope"] == "sandbox"
    assert rec["observed"]["replayed"]["ios_attestation"] == "not_inventory"
    assert rec["observed"]["replayed"]["android_disposition"] == "denied"
    assert rec["observed"]["replayed"]["android_reason"] == "denied_package_visibility"
    assert rec["observed"]["replayed"]["inventory_derived_from_attestation"] is False
    assert rec["failure_state"]["attestation_promotes_inventory"] is False
    assert rec["failure_state"]["attestation_overrides_denied_visibility"] is False
    assert rec["failure_state"]["attestation_overrides_sandbox"] is False
    assert rec["live_pass"] is False

    # Synthetic attestation tokens never alter unsupported or denied outcomes.
    for signal in (
        "synthetic-devicecheck-token-example",
        "synthetic-play-integrity-token-example",
    ):
        ios_managed = PARENT_T01.classify_mobile_inventory(
            {
                "platform": "ios",
                "device_type": "managed_device",
                "os_version": "17",
                "managed_enrollment": True,
                "attestation_signal": signal,
            }
        )
        assert ios_managed["attestation"] == "not_inventory"
        assert ios_managed["scope"] == "managed"

        unsup = PARENT_T01.classify_mobile_inventory(
            {
                "platform": "android",
                "device_type": "feature_phone",
                "attestation_signal": signal,
            }
        )
        assert unsup == {"disposition": "unsupported", "reason": "unsupported_device_type"}


def test_three_collections_lineage_unverified_fields_and_compute_opt_in_boundary() -> None:
    fixture = _load_fixture()
    rec = _replay_case(fixture, "MOB-014-THREE-COLLECTIONS-AND-COMPUTE-OPT-IN")

    assert rec["observed"]["replayed"]["disposition"] == "scoped"
    assert rec["observed"]["replayed"]["attestation"] == "not_inventory"
    assert rec["observed"]["replayed"]["unit_records_written_to"] == "user_data"
    assert rec["observed"]["replayed"]["catalog_unit_keys_count"] == 0
    assert rec["observed"]["replayed"]["raw_payload_lineage_preserved"] is True
    assert rec["observed"]["replayed"]["unverified_fields_explicit"] is True
    assert rec["observed"]["replayed"]["passive_workload_starts"] == 0
    assert rec["failure_state"]["catalog_contamination"] is False
    assert rec["failure_state"]["compute_started_without_opt_in"] is False
    assert rec["case_failure_state"]["lineage_dropped"] is False
    assert rec["live_pass"] is False


def test_deterministic_replay_and_fixture_immutability() -> None:
    fixture = _load_fixture()
    snapshot = copy.deepcopy(fixture)

    first = [_replay_case(fixture, cid) for cid in ALL_NEGATIVE_AND_BOUNDARY_CASE_IDS]
    second = [_replay_case(fixture, cid) for cid in ALL_NEGATIVE_AND_BOUNDARY_CASE_IDS]
    assert first == second
    assert fixture == snapshot
