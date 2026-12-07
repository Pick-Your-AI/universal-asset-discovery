"""Offline contract tests for UAD-E03-WP17-T02 (#347) and UAD-E03-WP17-T02-ST01 (#387).

Validates the synthetic acceptance evidence fixture at
`tests/fixtures/planning/e03/registration.json` against the capability
registration contract (`packages/uad_capability_registration/capability_registration.py`,
`docs/planning/e03/registration.md`, and `docs/architecture/three-collections.md`):
- Records fixture inputs/preconditions, expected outcomes, failure states, and
  observed outcomes separately (`live_pass=False`, `not_a_live_pass=True`)
- Synthetic-only metadata, zero credentials or real device/user telemetry, and
  no unwanted `__init__.py` files
- PostgreSQL three-collection separation (`user_data`, `hardware_catalog`,
  `software_catalog`), explicit `unverified` fields, source contract lineage,
  and separate compute opt-in (workload/compute capabilities never registered
  by implication)
- Approved passive registration and static+runtime states (`supported`,
  `unsupported`, `unknown`)
- Update rules (same plugin version replaces, distinct compatible version keeps
  and unions) and preservation of prior grants on failed re-registration
- Version window boundary edges (inclusive `since`, exclusive `until`)
- Read denial, unsigned descriptor, opt-out/revoked/pending/missing consent,
  unapproved collector/capability, unknown version, and malformed manifests all
  fail closed and create zero false supported capabilities
- Fail-closed validation precedence order, consent revocation dropping only
  matching grants, document serialization round-trip, and negative controls

Standard library only (Python >= 3.12); 100% offline, read-only, synthetic data.
"""

from __future__ import annotations

import copy
import importlib.util
import json
import re
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e03" / "registration.json"
T01_FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e03" / "capability-registration.json"
PARENT_MODULE_PATH = ROOT / "packages" / "uad_capability_registration" / "capability_registration.py"
PARENT_TEST_PATH = (
    ROOT / "packages" / "uad_capability_registration" / "tests" / "test_capability_registration.py"
)
PLANNING_DOC_PATH = ROOT / "docs" / "planning" / "e03" / "registration.md"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"

EXPECTED_CASE_IDS = (
    "REG-T02-001-APPROVED-PASSIVE-REGISTRATION",
    "REG-T02-002-UPDATE-RULES-SAME-AND-OTHER-VERSIONS",
    "REG-T02-003-VERSION-WINDOW-BOUNDARY-EDGES",
    "REG-T02-004-READ-DENIAL-NO-FALSE-CAPABILITY",
    "REG-T02-005-UNSIGNED-DESCRIPTOR-NO-FALSE-CAPABILITY",
    "REG-T02-006-OPT-OUT-AND-NON-ACTIVE-CONSENT",
    "REG-T02-007-WORKLOAD-BY-IMPLICATION-REFUSED",
    "REG-T02-008-UNAPPROVED-COLLECTOR-AND-CAPABILITY",
    "REG-T02-009-UNKNOWN-VERSION-AND-MALFORMED-MANIFEST",
    "REG-T02-010-FAIL-CLOSED-PRECEDENCE-ORDER",
    "REG-T02-011-CONSENT-REVOCATION-AND-FAILED-UPDATE",
    "REG-T02-012-DOCUMENT-ROUND-TRIP-AND-COLLECTION-BOUNDARY",
)

FORBIDDEN_SECRET_PATTERNS = (
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"),
    re.compile(r"github_pat_[A-Za-z0-9_]+"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"),
    re.compile(r"sk[-_]live_[A-Za-z0-9]{10,}"),
    re.compile(r"rk[-_]live_[A-Za-z0-9]{10,}"),
    re.compile(r"AIza[0-9A-Za-z_-]{20,}"),
)

FORBIDDEN_CREDENTIAL_AND_TELEMETRY_KEYS = frozenset(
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
        "hostname",
        "hardware_serial",
        "serial_number",
    }
)

UNDASHED_HEX_RE = re.compile(r"\b(?:[0-9a-fA-F]{32}|[0-9a-fA-F]{40}|[0-9a-fA-F]{64})\b")


def _load_parent_module() -> Any:
    """Load the parent T01 capability_registration module with sys.modules registered pre-exec."""
    mod_name = "uad_e03_wp17_t01_capability_registration"
    if mod_name in sys.modules:
        return sys.modules[mod_name]
    spec = importlib.util.spec_from_file_location(mod_name, PARENT_MODULE_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


reg_mod = _load_parent_module()


def _load_fixture() -> dict[str, Any]:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def _case_by_id(fixture: dict[str, Any], case_id: str) -> dict[str, Any]:
    for case in fixture["cases"]:
        if case["case_id"] == case_id:
            return case
    raise KeyError(f"missing case {case_id}")


def _new_registry(fixture: dict[str, Any]) -> Any:
    return reg_mod.CapabilityRegistry(
        consent_states=copy.deepcopy(fixture["preconditions"]["consent_states"])
    )


def _walk_keys_and_strings(node: Any) -> tuple[set[str], list[str]]:
    keys: set[str] = set()
    strings: list[str] = []
    if isinstance(node, dict):
        for key, value in node.items():
            keys.add(str(key).lower())
            sub_keys, sub_strings = _walk_keys_and_strings(value)
            keys.update(sub_keys)
            strings.extend(sub_strings)
    elif isinstance(node, list):
        for item in node:
            sub_keys, sub_strings = _walk_keys_and_strings(item)
            keys.update(sub_keys)
            strings.extend(sub_strings)
    elif isinstance(node, str):
        strings.append(node)
    return keys, strings


def _assert_manifest_is_synthetic_and_unverified(manifest_dict: dict[str, Any]) -> None:
    assert manifest_dict.get("unverified") is True
    assert manifest_dict.get("source_contract_version") == reg_mod.CONTRACT_VERSION_STR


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
        ROOT / "schemas",
        ROOT / "collectors",
    ):
        assert not (directory / "__init__.py").exists(), directory


def test_fixture_metadata_is_synthetic_offline_and_secret_free() -> None:
    raw = FIXTURE_PATH.read_text(encoding="utf-8")
    for pattern in FORBIDDEN_SECRET_PATTERNS:
        assert not pattern.search(raw), pattern.pattern
    assert not UNDASHED_HEX_RE.search(raw)

    fixture = _load_fixture()
    assert fixture["fixture_id"] == "uad.e03.registration.v1"
    assert fixture["contract_version"] == reg_mod.CONTRACT_VERSION_STR
    assert fixture["work_item"] == "UAD-E03-WP17-T02"
    assert fixture["issue"] == 347
    assert fixture["parent"] == {"id": "UAD-E03-WP17", "issue": 111}
    assert fixture["subtask"] == {"id": "UAD-E03-WP17-T02-ST01", "issue": 387}
    assert fixture["collection"] == "user_data"
    assert fixture["synthetic"] is True
    assert fixture["synthetic_only"] is True
    assert fixture["live_operations"] is False
    assert fixture["contains_real_pii_or_serials"] is False
    assert fixture["contains_credentials_or_telemetry"] is False

    keys, strings = _walk_keys_and_strings(fixture)
    overlap = keys & FORBIDDEN_CREDENTIAL_AND_TELEMETRY_KEYS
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
    assert arch["workload_capability_by_implication_forbidden"] is True

    three_collections_doc = THREE_COLLECTIONS_PATH.read_text(encoding="utf-8")
    for schema_name in arch["three_collections"]:
        assert schema_name in three_collections_doc

    unsupported = fixture["unsupported_platforms_or_permissions"]
    expected_keys = {
        "live_collector_scheduling",
        "live_device_or_user_telemetry",
        "missing_read_permission",
        "unsigned_capability_descriptor",
        "revoked_or_opted_out_consent",
        "unapproved_or_incompatible_plugin",
        "workload_capability_without_separate_opt_in",
    }
    assert expected_keys <= set(unsupported.keys())
    for key in expected_keys:
        assert isinstance(unsupported[key], str) and unsupported[key], key


def test_all_cases_record_separate_input_expected_failure_and_observed() -> None:
    fixture = _load_fixture()
    cases = fixture["cases"]
    case_ids = tuple(case["case_id"] for case in cases)
    assert case_ids == EXPECTED_CASE_IDS
    assert {case["classification"] for case in cases} == {"positive", "negative", "boundary"}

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
        assert case["input_preconditions"]["synthetic_only"] is True, cid
        assert case["input_preconditions"]["live_operations"] is False, cid
        assert case["input_preconditions"]["collection"] == "user_data", cid
        assert case["failure_state"]["not_a_live_pass"] is True, cid
        assert case["observed_outcome"]["offline_verification"] is True, cid
        assert case["observed_outcome"]["live_pass"] is False, cid


# ------------------------------------------------------------------ acceptance replay


def test_case_001_approved_passive_registration() -> None:
    fixture = _load_fixture()
    case = _case_by_id(fixture, "REG-T02-001-APPROVED-PASSIVE-REGISTRATION")
    manifest_dict = case["input_preconditions"]["manifest"]
    _assert_manifest_is_synthetic_and_unverified(manifest_dict)

    registry = _new_registry(fixture)
    outcome = registry.register(reg_mod.CapabilityManifest(**manifest_dict))
    granted_caps = list(registry.granted_capabilities(manifest_dict["collector_name"]))
    states = registry.capability_states(manifest_dict["collector_name"])

    for record in (case["expected_outcome"], case["observed_outcome"]):
        assert outcome.registered is record["registered"]
        assert outcome.reason == record["reason"]
        assert list(outcome.granted) == record["granted"]
        assert granted_caps == record["granted_capabilities"]
        assert states == record["states"]


def test_case_002_update_rules_same_and_other_versions() -> None:
    fixture = _load_fixture()
    case = _case_by_id(fixture, "REG-T02-002-UPDATE-RULES-SAME-AND-OTHER-VERSIONS")
    registry = _new_registry(fixture)

    observed_steps: list[dict[str, Any]] = []
    for step in case["input_preconditions"]["steps"]:
        manifest_dict = step["manifest"]
        _assert_manifest_is_synthetic_and_unverified(manifest_dict)
        outcome = registry.register(reg_mod.CapabilityManifest(**manifest_dict))
        collector = manifest_dict["collector_name"]
        observed_steps.append(
            {
                "step_id": step["step_id"],
                "registered": outcome.registered,
                "granted": list(outcome.granted),
                "registrations_count": len(registry.registrations(collector)),
                "granted_capabilities": list(registry.granted_capabilities(collector)),
                "states": registry.capability_states(collector),
            }
        )

    for record in (case["expected_outcome"], case["observed_outcome"]):
        assert observed_steps == record["step_results"]


def test_case_003_version_window_boundary_edges() -> None:
    fixture = _load_fixture()
    case = _case_by_id(fixture, "REG-T02-003-VERSION-WINDOW-BOUNDARY-EDGES")

    observed_probes: list[dict[str, Any]] = []
    for probe in case["input_preconditions"]["probes"]:
        registry = _new_registry(fixture)
        manifest_dict = probe["manifest"]
        _assert_manifest_is_synthetic_and_unverified(manifest_dict)
        outcome = registry.register(reg_mod.CapabilityManifest(**manifest_dict))
        observed_probes.append(
            {
                "probe_id": probe["probe_id"],
                "registered": outcome.registered,
                "reason": outcome.reason,
                "granted": list(outcome.granted),
                "states": registry.capability_states(manifest_dict["collector_name"]),
            }
        )

    for record in (case["expected_outcome"], case["observed_outcome"]):
        assert observed_probes == record["probe_results"]


def test_case_004_read_denial_creates_no_false_supported_capability() -> None:
    fixture = _load_fixture()
    case = _case_by_id(fixture, "REG-T02-004-READ-DENIAL-NO-FALSE-CAPABILITY")
    manifest_dict = case["input_preconditions"]["manifest"]
    _assert_manifest_is_synthetic_and_unverified(manifest_dict)

    registry = _new_registry(fixture)
    outcome = registry.register(reg_mod.CapabilityManifest(**manifest_dict))
    collector = manifest_dict["collector_name"]
    states = registry.capability_states(collector)
    granted_caps = list(registry.granted_capabilities(collector))

    assert case["failure_state"]["no_false_supported_capability"] is True
    assert all(state != reg_mod.SUPPORTED for state in states.values())

    for record in (case["expected_outcome"], case["observed_outcome"]):
        assert outcome.registered is record["registered"]
        assert outcome.reason == record["reason"]
        assert list(outcome.granted) == record["granted"]
        assert granted_caps == record["granted_capabilities"]
        assert states == record["states"]


def test_case_005_unsigned_descriptor_creates_no_false_supported_capability() -> None:
    fixture = _load_fixture()
    case = _case_by_id(fixture, "REG-T02-005-UNSIGNED-DESCRIPTOR-NO-FALSE-CAPABILITY")
    manifest_dict = case["input_preconditions"]["manifest"]
    _assert_manifest_is_synthetic_and_unverified(manifest_dict)

    registry = _new_registry(fixture)
    outcome = registry.register(reg_mod.CapabilityManifest(**manifest_dict))
    collector = manifest_dict["collector_name"]
    states = registry.capability_states(collector)
    granted_caps = list(registry.granted_capabilities(collector))

    assert case["failure_state"]["no_false_supported_capability"] is True
    assert all(state != reg_mod.SUPPORTED for state in states.values())

    for record in (case["expected_outcome"], case["observed_outcome"]):
        assert outcome.registered is record["registered"]
        assert outcome.reason == record["reason"]
        assert list(outcome.granted) == record["granted"]
        assert granted_caps == record["granted_capabilities"]
        assert states == record["states"]


def test_case_006_opt_out_and_non_active_consent_create_no_false_capability() -> None:
    fixture = _load_fixture()
    case = _case_by_id(fixture, "REG-T02-006-OPT-OUT-AND-NON-ACTIVE-CONSENT")

    observed_probes: list[dict[str, Any]] = []
    for probe in case["input_preconditions"]["probes"]:
        registry = _new_registry(fixture)
        manifest_dict = probe["manifest"]
        _assert_manifest_is_synthetic_and_unverified(manifest_dict)
        outcome = registry.register(reg_mod.CapabilityManifest(**manifest_dict))
        states = registry.capability_states(manifest_dict["collector_name"])
        assert all(state != reg_mod.SUPPORTED for state in states.values())
        assert registry.granted_capabilities(manifest_dict["collector_name"]) == ()
        observed_probes.append(
            {
                "probe_id": probe["probe_id"],
                "registered": outcome.registered,
                "reason": outcome.reason,
                "granted": list(outcome.granted),
                "states": states,
            }
        )

    assert case["failure_state"]["no_false_supported_capability"] is True
    for record in (case["expected_outcome"], case["observed_outcome"]):
        assert observed_probes == record["probe_results"]


def test_case_007_workload_by_implication_refused_atomically() -> None:
    fixture = _load_fixture()
    case = _case_by_id(fixture, "REG-T02-007-WORKLOAD-BY-IMPLICATION-REFUSED")

    observed_probes: list[dict[str, Any]] = []
    for probe in case["input_preconditions"]["probes"]:
        registry = _new_registry(fixture)
        manifest_dict = probe["manifest"]
        _assert_manifest_is_synthetic_and_unverified(manifest_dict)
        outcome = registry.register(reg_mod.CapabilityManifest(**manifest_dict))
        collector = manifest_dict["collector_name"]
        states = registry.capability_states(collector)
        granted_caps = list(registry.granted_capabilities(collector))
        assert all(state != reg_mod.SUPPORTED for state in states.values())
        observed_probes.append(
            {
                "probe_id": probe["probe_id"],
                "registered": outcome.registered,
                "reason": outcome.reason,
                "granted": list(outcome.granted),
                "granted_capabilities": granted_caps,
                "states": states,
            }
        )

    assert case["failure_state"]["no_false_supported_capability"] is True
    for record in (case["expected_outcome"], case["observed_outcome"]):
        assert observed_probes == record["probe_results"]


def test_case_008_unapproved_collector_and_capability_refused() -> None:
    fixture = _load_fixture()
    case = _case_by_id(fixture, "REG-T02-008-UNAPPROVED-COLLECTOR-AND-CAPABILITY")

    observed_probes: list[dict[str, Any]] = []
    for probe in case["input_preconditions"]["probes"]:
        registry = _new_registry(fixture)
        manifest_dict = probe["manifest"]
        _assert_manifest_is_synthetic_and_unverified(manifest_dict)
        outcome = registry.register(reg_mod.CapabilityManifest(**manifest_dict))
        states = registry.capability_states(manifest_dict["collector_name"])
        assert all(state != reg_mod.SUPPORTED for state in states.values())
        observed_probes.append(
            {
                "probe_id": probe["probe_id"],
                "registered": outcome.registered,
                "reason": outcome.reason,
                "granted": list(outcome.granted),
                "states": states,
            }
        )

    assert case["failure_state"]["no_false_supported_capability"] is True
    for record in (case["expected_outcome"], case["observed_outcome"]):
        assert observed_probes == record["probe_results"]


def test_case_009_unknown_version_and_malformed_manifests_fail_closed() -> None:
    fixture = _load_fixture()
    case = _case_by_id(fixture, "REG-T02-009-UNKNOWN-VERSION-AND-MALFORMED-MANIFEST")
    pre = case["input_preconditions"]

    for token in pre["unknown_version_tokens"]:
        registry = _new_registry(fixture)
        outcome = registry.register(
            reg_mod.CapabilityManifest(
                collector_name="bastet-collector",
                collector_version=token,
                platform="darwin",
                capabilities=["passive.cpu"],
                consent_event_id="syn-consent-active-001",
                source_contract_version="1.0.0",
                permissions=["read:passive"],
                signed=True,
                signature_ref="synthetic-sig-bastet-unknown",
                unverified=True,
            )
        )
        assert outcome.registered is False
        assert outcome.granted == ()
        for record in (case["expected_outcome"], case["observed_outcome"]):
            assert outcome.reason == record["unknown_version_reason"]

    observed_malformed: dict[str, str | None] = {}
    for probe in pre["malformed_manifests"]:
        registry = _new_registry(fixture)
        manifest_dict = probe["manifest"]
        _assert_manifest_is_synthetic_and_unverified(manifest_dict)
        outcome = registry.register(reg_mod.CapabilityManifest(**manifest_dict))
        assert outcome.registered is False
        assert outcome.granted == ()
        observed_malformed[probe["probe_id"]] = outcome.reason

    for record in (case["expected_outcome"], case["observed_outcome"]):
        assert observed_malformed == record["malformed_reasons"]


def test_case_010_fail_closed_precedence_order() -> None:
    fixture = _load_fixture()
    case = _case_by_id(fixture, "REG-T02-010-FAIL-CLOSED-PRECEDENCE-ORDER")

    observed_reasons: dict[str, str | None] = {}
    for probe in case["input_preconditions"]["probes"]:
        registry = _new_registry(fixture)
        manifest_dict = probe["manifest"]
        _assert_manifest_is_synthetic_and_unverified(manifest_dict)
        outcome = registry.register(reg_mod.CapabilityManifest(**manifest_dict))
        assert outcome.registered is False
        assert outcome.granted == ()
        observed_reasons[probe["probe_id"]] = outcome.reason

    for record in (case["expected_outcome"], case["observed_outcome"]):
        assert observed_reasons == record["probe_reasons"]


def test_case_011_consent_revocation_and_failed_update_preservation() -> None:
    fixture = _load_fixture()
    case = _case_by_id(fixture, "REG-T02-011-CONSENT-REVOCATION-AND-FAILED-UPDATE")
    pre = case["input_preconditions"]
    registry = _new_registry(fixture)

    assert registry.register(reg_mod.CapabilityManifest(**pre["initial_bastet"])).registered is True
    assert registry.register(reg_mod.CapabilityManifest(**pre["initial_http"])).registered is True

    unsigned_res = registry.register(reg_mod.CapabilityManifest(**pre["failed_unsigned_update"]))
    denial_res = registry.register(reg_mod.CapabilityManifest(**pre["failed_read_denial_update"]))
    assert unsigned_res.registered is False
    assert denial_res.registered is False

    post_failed_bastet_granted = list(registry.granted_capabilities("bastet-collector"))
    post_failed_bastet_states = registry.capability_states("bastet-collector")

    registry.revoke_consent(pre["revoked_consent_event_id"])
    post_revocation_bastet_granted = list(registry.granted_capabilities("bastet-collector"))
    post_revocation_bastet_states = registry.capability_states("bastet-collector")
    post_revocation_http_granted = list(registry.granted_capabilities("generic-http-collector"))

    reregister_res = registry.register(reg_mod.CapabilityManifest(**pre["initial_bastet"]))
    assert reregister_res.registered is False

    for record in (case["expected_outcome"], case["observed_outcome"]):
        assert unsigned_res.reason == record["unsigned_update_reason"]
        assert denial_res.reason == record["read_denial_update_reason"]
        assert post_failed_bastet_granted == record["post_failed_update_bastet_granted"]
        assert post_failed_bastet_states == record["post_failed_update_bastet_states"]
        assert post_revocation_bastet_granted == record["post_revocation_bastet_granted"]
        assert post_revocation_bastet_states == record["post_revocation_bastet_states"]
        assert post_revocation_http_granted == record["post_revocation_http_granted"]
        assert reregister_res.reason == record["reregister_after_revocation_reason"]


def test_case_012_document_round_trip_and_invalid_document_rejection() -> None:
    fixture = _load_fixture()
    case = _case_by_id(fixture, "REG-T02-012-DOCUMENT-ROUND-TRIP-AND-COLLECTION-BOUNDARY")
    pre = case["input_preconditions"]
    _assert_manifest_is_synthetic_and_unverified(pre["manifest"])

    registry = _new_registry(fixture)
    assert registry.register(reg_mod.CapabilityManifest(**pre["manifest"])).registered is True

    document = registry.to_document()
    problems = reg_mod.validate_document(document)
    rebuilt = reg_mod.load_document(copy.deepcopy(document))
    round_trip_equal = rebuilt.to_document() == document

    all_invalid_rejected = True
    for bad in pre["invalid_documents"]:
        if not reg_mod.validate_document(bad["document"]):
            all_invalid_rejected = False
        try:
            reg_mod.load_document(bad["document"])
            all_invalid_rejected = False
        except reg_mod.CapabilityRegistrationError:
            pass

    for record in (case["expected_outcome"], case["observed_outcome"]):
        assert document["schema_version"] == record["schema_version"]
        assert round_trip_equal is record["round_trip_equal"]
        assert len(problems) == record["validation_errors_count"]
        assert all_invalid_rejected is record["invalid_documents_rejected"]


# ------------------------------------------------------------------ doc & negative controls


def test_planning_doc_and_t01_fixture_alignment() -> None:
    doc = PLANNING_DOC_PATH.read_text(encoding="utf-8")
    for phrase in (
        "incomplete_manifest",
        "no_capabilities_declared",
        "consent_missing",
        "version_unknown",
        "unapproved_collector",
        "version_incompatible",
        "unsigned_descriptor",
        "consent_not_active",
        "permission_denied",
        "capability_not_approved",
        "supported",
        "unsupported",
        "unknown",
        "revoke_consent",
    ):
        assert phrase in doc, phrase

    t01_fixture = json.loads(T01_FIXTURE_PATH.read_text(encoding="utf-8"))
    assert t01_fixture["schema_version"] == reg_mod.CONTRACT_VERSION_STR
    assert len(t01_fixture["cases"]) >= 9


def test_negative_controls_catch_weakened_registration_invariants() -> None:
    fixture = _load_fixture()
    denial_case = _case_by_id(fixture, "REG-T02-004-READ-DENIAL-NO-FALSE-CAPABILITY")
    unsigned_case = _case_by_id(fixture, "REG-T02-005-UNSIGNED-DESCRIPTOR-NO-FALSE-CAPABILITY")
    workload_case = _case_by_id(fixture, "REG-T02-007-WORKLOAD-BY-IMPLICATION-REFUSED")

    # 1. Weakening APPROVED_COLLECTORS to drop required_permissions must fail REG-T02-004
    weakened_approved = copy.deepcopy(reg_mod.APPROVED_COLLECTORS)
    weakened_approved["bastet-collector"]["required_permissions"] = ()
    weak_reg = reg_mod.CapabilityRegistry(
        approved=weakened_approved,
        consent_states=copy.deepcopy(fixture["preconditions"]["consent_states"]),
    )
    denial_outcome = weak_reg.register(
        reg_mod.CapabilityManifest(**denial_case["input_preconditions"]["manifest"])
    )
    assert denial_outcome.registered is not denial_case["expected_outcome"]["registered"]

    # 2. Mutating an unsigned manifest to signed=True flips REG-T02-005
    mutated_unsigned = dict(unsigned_case["input_preconditions"]["manifest"])
    mutated_unsigned["signed"] = True
    mutated_unsigned["signature_ref"] = "synthetic-tampered-sig"
    tampered_reg = _new_registry(fixture)
    tampered_outcome = tampered_reg.register(reg_mod.CapabilityManifest(**mutated_unsigned))
    assert tampered_outcome.registered is not unsigned_case["expected_outcome"]["registered"]

    # 3. Stripping workload capability from mixed manifest flips REG-T02-007
    mixed_manifest = dict(workload_case["input_preconditions"]["probes"][1]["manifest"])
    mixed_manifest["capabilities"] = ["passive.cpu"]
    passive_only_reg = _new_registry(fixture)
    passive_only_outcome = passive_only_reg.register(reg_mod.CapabilityManifest(**mixed_manifest))
    assert passive_only_outcome.registered is True
    assert (
        passive_only_outcome.registered
        is not workload_case["expected_outcome"]["probe_results"][1]["registered"]
    )
