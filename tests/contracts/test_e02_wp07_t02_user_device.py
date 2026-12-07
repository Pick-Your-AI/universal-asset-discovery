"""Offline contract tests for UAD-E02-WP07-T02 (#246) and UAD-E02-WP07-T02-ST01 (#273).

Validates the synthetic acceptance evidence fixture at
`tests/fixtures/planning/e02/user-device.json` against the parent
user-device relationships contract (`schemas/user-data/user-device-relationships/
user_device_relationships.py`, `docs/planning/e02/user-device.md`, and
`docs/architecture/three-collections.md`):
- Preserves all T01 top-level keys (`contract`, `contract_version`, `synthetic`,
  `note`, `directory`, `observations`, `scenarios`) and all 7 T01 scenarios
- Verifies revoke ends only the revoked member's relationship without deleting
  another member's authorized data, owner visibility, or raw observations,
  and preserves append-only grant/revoke audit history
- Verifies cross-tenant isolation and re-enrolled device isolation (previous
  tenant's device and observations are never exposed; foreign device queries,
  grants, and revokes fail with `UnknownDevice`)
- Verifies effective-date and boundary guards (`OwnerExists`, `NotAMember`,
  `NotAllowed`, `RelationshipError` on double revoke, half-open visibility at
  exact `revoked_at` and `effective_to`, and unsupported platform refusals)
- Enforces PostgreSQL three-collection boundaries (`user_data`,
  `hardware_catalog`, `software_catalog`), source payload lineage with explicit
  unverified fields, and separate compute opt-in gating
- Records `preconditions`, `input`, `expected`, `failure_state`, and
  `observed_outcome` separately with `live_pass=False` and zero credentials,
  zero live operations, and zero real telemetry.

Standard library only (Python >= 3.12); 100% offline.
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

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e02" / "user-device.json"
DOC_PATH = ROOT / "docs" / "planning" / "e02" / "user-device.md"
PARENT_MODULE_PATH = (
    ROOT / "schemas" / "user-data" / "user-device-relationships" / "user_device_relationships.py"
)
PARENT_TEST_PATH = (
    ROOT / "schemas" / "user-data" / "user-device-relationships" / "test_user_device_relationships.py"
)
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"

ALLOWED_KINDS = frozenset({"positive", "negative", "boundary"})
EXPECTED_T01_SCENARIOS = (
    "owner-and-observer-history-windows",
    "owner-may-grant-earlier-history",
    "revoke-keeps-other-members-and-data",
    "ownership-transfer-preserves-history",
    "cross-tenant-isolation",
    "previous-tenant-not-exposed",
    "guards",
)
FORBIDDEN_SECRET_PATTERNS = (
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"),
    re.compile(r"github_pat_[A-Za-z0-9_]+"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"),
    re.compile(r"sk[-_]live_[A-Za-z0-9]{10,}"),
    re.compile(r"AIza[0-9A-Za-z_-]{20,}"),
)
FORBIDDEN_TELEMETRY_AND_SECRET_KEYS = frozenset(
    {
        "token",
        "access_token",
        "auth_token",
        "refresh_token",
        "password",
        "passwd",
        "client_secret",
        "api_key",
        "private_key",
        "serial_number",
        "hardware_serial",
        "mac_address",
        "hostname",
        "ip_address",
        "user_email",
    }
)


def _load_parent_module() -> Any:
    """Load the parent T01 module with sys.modules registered pre-exec."""
    mod_name = "uad_e02_wp07_t01_user_device_relationships"
    if mod_name in sys.modules:
        return sys.modules[mod_name]
    spec = importlib.util.spec_from_file_location(mod_name, PARENT_MODULE_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


udr = _load_parent_module()


def _load_fixture() -> dict[str, Any]:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def _acceptance_case(fixture: dict[str, Any], case_id: str) -> dict[str, Any]:
    return next(c for c in fixture["acceptance_cases"] if c["case_id"] == case_id)


def _walk_keys_and_strings(node: Any) -> tuple[list[str], list[str]]:
    keys: list[str] = []
    strings: list[str] = []
    if isinstance(node, dict):
        for key, value in node.items():
            keys.append(str(key))
            sub_keys, sub_strings = _walk_keys_and_strings(value)
            keys.extend(sub_keys)
            strings.extend(sub_strings)
    elif isinstance(node, list):
        for item in node:
            sub_keys, sub_strings = _walk_keys_and_strings(item)
            keys.extend(sub_keys)
            strings.extend(sub_strings)
    elif isinstance(node, str):
        strings.append(node)
    return keys, strings


def _make_ledger(fixture: dict[str, Any]) -> tuple[Any, list[dict[str, Any]]]:
    directory_data = fixture["directory"]
    directory = udr.Directory(
        devices=dict(directory_data["devices"]),
        members={
            (m["tenant_id"], m["member_id"]): (m["effective_from"], m["effective_to"])
            for m in directory_data["members"]
        },
    )
    observations = copy.deepcopy(fixture["observations"])
    return udr.RelationshipLedger(directory), observations


def _assert_raises(exc_type: type[BaseException], fn: Any, *args: Any, **kwargs: Any) -> BaseException:
    try:
        fn(*args, **kwargs)
    except exc_type as err:
        return err
    raise AssertionError(f"Expected {exc_type.__name__} to be raised")


# ------------------------------------------------------------------ layout & safety


def test_deliverable_paths_and_no_package_init_files() -> None:
    assert FIXTURE_PATH.is_file()
    assert DOC_PATH.is_file()
    assert PARENT_MODULE_PATH.is_file()
    assert PARENT_TEST_PATH.is_file()
    assert THREE_COLLECTIONS_PATH.is_file()
    for directory in (
        ROOT / "tests" / "contracts",
        ROOT / "tests" / "fixtures" / "planning" / "e02",
        ROOT / "docs" / "planning" / "e02",
        ROOT / "schemas" / "user-data" / "user-device-relationships",
    ):
        assert not (directory / "__init__.py").exists(), directory


def test_fixture_metadata_preconditions_and_synthetic_safety() -> None:
    fixture = _load_fixture()
    assert fixture["fixture_id"] == "planning.e02.user-device.v1"
    assert fixture["schema_version"] == "1.0.0"
    assert fixture["work_item"] == "UAD-E02-WP07-T02"
    assert fixture["issue"] == 246
    assert fixture["parent"] == {"id": "UAD-E02-WP07", "issue": 82}
    assert fixture["subtask"] == {"id": "UAD-E02-WP07-T02-ST01", "issue": 273}
    assert fixture["synthetic"] is True
    assert fixture["synthetic_only"] is True
    assert fixture["contains_real_pii_or_serials"] is False
    assert fixture["contains_credentials_or_telemetry"] is False
    assert fixture["live_operations"] is False

    pre = fixture["preconditions"]
    assert pre["network_access"] == "disabled"
    assert pre["live_operations_allowed"] is False
    assert pre["live_pass"] is False
    assert pre["offline_replay_only"] is True
    assert pre["telemetry_present"] is False
    assert pre["credentials_present"] is False
    assert pre["supported_platforms"] == ["linux", "darwin", "windows"]

    unsupported = pre["unsupported_platforms_or_permissions"]
    assert unsupported["live_database_or_api_operations"] == "unsupported_offline_only"
    assert unsupported["unsupported_platform_example"] not in pre["supported_platforms"]
    assert unsupported["cross_tenant_device_access"] == "refused_UnknownDevice"
    assert unsupported["cross_tenant_grant_or_revoke"] == "refused_UnknownDevice"
    assert unsupported["observer_granting_earlier_history"] == "refused_NotAllowed"
    assert unsupported["observer_history_before_owner_history_from"] == "refused_NotAllowed"
    assert unsupported["concurrent_second_owner_grant"] == "refused_OwnerExists"
    assert unsupported["grant_to_non_member_or_expired_member"] == "refused_NotAMember"
    assert unsupported["double_revoke_same_relationship"] == "refused_RelationshipError"
    assert (
        unsupported["compute_participation_without_separate_opt_in"]
        == "refused_requires_separate_opt_in"
    )

    raw_text = FIXTURE_PATH.read_text(encoding="utf-8")
    for rx in FORBIDDEN_SECRET_PATTERNS:
        assert not rx.search(raw_text), rx.pattern

    keys, strings = _walk_keys_and_strings(fixture)
    lowered_keys = {k.lower() for k in keys}
    assert not (lowered_keys & FORBIDDEN_TELEMETRY_AND_SECRET_KEYS), (
        lowered_keys & FORBIDDEN_TELEMETRY_AND_SECRET_KEYS
    )
    for text_val in strings:
        lowered = text_val.lower()
        assert "http://" not in lowered, text_val
        assert "https://" not in lowered, text_val


# ------------------------------------------------------------------ T01 preservation


def test_t01_keys_and_all_seven_scenarios_pass_unchanged() -> None:
    fixture = _load_fixture()
    assert fixture["contract"] == "uad.user-device-relationships"
    assert fixture["contract_version"] == "1.0.0"
    assert fixture["synthetic"] is True
    assert "Synthetic only" in fixture["note"]

    scenario_names = tuple(s["name"] for s in fixture["scenarios"])
    assert scenario_names == EXPECTED_T01_SCENARIOS

    doc_text = DOC_PATH.read_text(encoding="utf-8")
    for name in EXPECTED_T01_SCENARIOS:
        if name != "guards":
            assert name in doc_text, name

    assert udr.run_fixture(FIXTURE_PATH) == []


# ------------------------------------------------------------------ acceptance structure


def test_acceptance_cases_record_input_expected_failure_and_observed_separately() -> None:
    fixture = _load_fixture()
    cases = fixture["acceptance_cases"]
    assert len(cases) == 9

    kinds = {c["kind"] for c in cases}
    assert kinds == ALLOWED_KINDS
    assert len({c["case_id"] for c in cases}) == len(cases)

    for case in cases:
        assert case["kind"] in ALLOWED_KINDS
        assert set(case) >= {
            "case_id",
            "kind",
            "scenario_ref",
            "description",
            "preconditions",
            "input",
            "expected",
            "failure_state",
            "observed_outcome",
        }
        assert case["preconditions"]["offline_replay_only"] is True
        assert case["preconditions"]["live_operations_allowed"] is False
        assert case["observed_outcome"]["live_pass"] is False
        assert case["observed_outcome"]["observed_via"] == "offline_contract_replay"
        assert case["expected"] is not case["observed_outcome"]

        if case["scenario_ref"] is not None:
            scenario = next(s for s in fixture["scenarios"] if s["name"] == case["scenario_ref"])
            failures = udr.run_scenario(scenario, fixture["directory"], fixture["observations"])
            assert failures == [], (case["case_id"], failures)
            assert case["observed_outcome"]["scenario_failures"] == []


# ------------------------------------------------------------------ core & boundary replays


def test_udr_001_and_002_owner_and_observer_effective_date_windows() -> None:
    fixture = _load_fixture()
    c1 = _acceptance_case(fixture, "UDR-001-OWNER-AND-OBSERVER-HISTORY-WINDOWS")
    ledger, observations = _make_ledger(fixture)
    before = copy.deepcopy(observations)

    inp = c1["input"]
    tenant = c1["preconditions"]["tenant_id"]
    device = c1["preconditions"]["device_id"]

    ledger.grant(
        tenant, "rel-owner-m1", device, inp["owner_member_id"], "owner",
        inp["owner_granted_at"], "enrollment", "enrolled by member",
    )
    ledger.grant(
        tenant, "rel-obs-m2", device, inp["observer_member_id"], "authorized_observer",
        inp["observer_granted_at"], inp["owner_member_id"], "owner shares access",
    )

    owner_vis = ledger.visible_observations(tenant, inp["owner_member_id"], device, inp["query_at"], observations)
    obs_vis = ledger.visible_observations(tenant, inp["observer_member_id"], device, inp["query_at"], observations)
    ungranted_vis = ledger.visible_observations(
        tenant, inp["ungranted_member_id"], device, inp["query_at"], observations,
    )

    assert owner_vis == c1["expected"]["owner_visible"] == c1["observed_outcome"]["owner_visible"]
    assert obs_vis == c1["expected"]["observer_visible"] == c1["observed_outcome"]["observer_visible"]
    assert ungranted_vis == c1["expected"]["ungranted_visible"] == c1["observed_outcome"]["ungranted_visible"]
    assert observations == before

    c2 = _acceptance_case(fixture, "UDR-002-OWNER-GRANTS-EARLIER-HISTORY-AND-NON-OWNER-REFUSED")
    ledger2, obs2 = _make_ledger(fixture)
    i2 = c2["input"]
    ledger2.grant(
        i2["tenant_id"], "rel-owner-m1", i2["device_id"], i2["owner_actor"], "owner",
        "2026-01-01T00:00:00+00:00", "enrollment", "enrolled by member",
    )
    ledger2.grant(
        i2["tenant_id"], "rel-obs-m2", i2["device_id"], i2["observer_actor"], "authorized_observer",
        "2026-01-03T00:00:00+00:00", i2["owner_actor"], "owner shares access",
        history_from=i2["requested_history_from"],
    )
    assert (
        ledger2.visible_observations(i2["tenant_id"], i2["observer_actor"], i2["device_id"], i2["query_at"], obs2)
        == c2["expected"]["owner_grant_observer_visible"]
        == c2["observed_outcome"]["owner_grant_observer_visible"]
    )
    err = _assert_raises(
        udr.NotAllowed,
        ledger2.grant,
        i2["tenant_id"], "rel-obs-m3", i2["device_id"], "3e8c51a9-7f06-4d2b-a4e7-19b0c6d83f52",
        "authorized_observer", "2026-01-03T00:00:00+00:00", i2["observer_actor"],
        "observer attempts backdate", history_from=i2["requested_history_from"],
    )
    assert type(err).__name__ == c2["failure_state"]["error_type"] == c2["observed_outcome"]["non_owner_earlier_history_error"]


def test_udr_003_revoke_preserves_other_members_data_and_audit() -> None:
    fixture = _load_fixture()
    case = _acceptance_case(fixture, "UDR-003-REVOKE-PRESERVES-OTHER-MEMBERS-AND-DATA")
    ledger, observations = _make_ledger(fixture)
    before = copy.deepcopy(observations)

    tenant = case["preconditions"]["tenant_id"]
    device = case["preconditions"]["device_id"]
    inp = case["input"]

    ledger.grant(
        tenant, "rel-owner-m1", device, inp["owner_member_id"], "owner",
        "2026-01-01T00:00:00+00:00", "enrollment", "enrolled by member",
    )
    ledger.grant(
        tenant, inp["revoked_relationship_id"], device, inp["revoked_observer_id"], "authorized_observer",
        "2026-01-03T00:00:00+00:00", inp["owner_member_id"], "owner shares access",
    )
    ledger.grant(
        tenant, "rel-obs-m3", device, inp["retained_observer_id"], "authorized_observer",
        "2026-01-03T00:00:00+00:00", inp["owner_member_id"], "owner shares access",
    )
    ledger.revoke(
        tenant, inp["revoked_relationship_id"], inp["revoked_at"], inp["owner_member_id"], "access ended",
    )

    revoked_vis = ledger.visible_observations(tenant, inp["revoked_observer_id"], device, inp["query_at"], observations)
    retained_vis = ledger.visible_observations(tenant, inp["retained_observer_id"], device, inp["query_at"], observations)
    owner_vis = ledger.visible_observations(tenant, inp["owner_member_id"], device, inp["query_at"], observations)
    audit_actions = [[e.member_id, e.action] for e in ledger.audit(tenant, device)]

    assert revoked_vis == case["expected"]["revoked_observer_visible"] == []
    assert retained_vis == case["expected"]["retained_observer_visible"] == case["observed_outcome"]["retained_observer_visible"]
    assert owner_vis == case["expected"]["owner_visible"] == case["observed_outcome"]["owner_visible"]
    assert audit_actions == case["expected"]["audit_actions"] == case["observed_outcome"]["audit_actions"]
    assert observations == before


def test_udr_004_005_006_transfer_and_tenant_isolation() -> None:
    fixture = _load_fixture()

    # UDR-004: ownership transfer
    c4 = _acceptance_case(fixture, "UDR-004-OWNERSHIP-TRANSFER-PRESERVES-HISTORY")
    ledger4, obs4 = _make_ledger(fixture)
    i4 = c4["input"]
    ledger4.grant(
        i4["tenant_id"], "rel-owner-m1", i4["device_id"], i4["previous_owner_id"], "owner",
        "2026-01-01T00:00:00+00:00", "enrollment", "enrolled by member",
    )
    ledger4.transfer_owner(
        i4["tenant_id"], i4["device_id"], "rel-owner-m2", i4["new_owner_id"],
        i4["transfer_at"], i4["previous_owner_id"], "device handed over",
    )
    assert ledger4.visible_observations(i4["tenant_id"], i4["previous_owner_id"], i4["device_id"], i4["query_at"], obs4) == []
    assert (
        ledger4.visible_observations(i4["tenant_id"], i4["new_owner_id"], i4["device_id"], i4["query_at"], obs4)
        == c4["expected"]["new_owner_visible"]
        == c4["observed_outcome"]["new_owner_visible"]
    )
    hist = [[h["member_id"], h["kind"], h["revoked_at"] is not None] for h in ledger4.history(i4["tenant_id"], i4["device_id"])]
    assert hist == c4["expected"]["history_members"] == c4["observed_outcome"]["history_members"]

    # UDR-005 & UDR-006: cross-tenant isolation & previous tenant hidden on re-enroll
    c5 = _acceptance_case(fixture, "UDR-005-CROSS-TENANT-ISOLATION-REFUSES-FOREIGN-DEVICE")
    c6 = _acceptance_case(fixture, "UDR-006-REENROLLED-DEVICE-HIDES-PREVIOUS-TENANT")
    ledger5, obs5 = _make_ledger(fixture)
    i5 = c5["input"]
    i6 = c6["input"]
    ledger5.grant(
        i5["tenant_a"], i5["foreign_relationship_id"], i5["device_a"], i5["shared_member_id"],
        "owner", "2026-01-01T00:00:00+00:00", "enrollment", "enrolled by member",
    )
    ledger5.grant(
        i5["tenant_b"], "rel-owner-b", i5["device_b"], i5["shared_member_id"],
        "owner", "2026-01-01T00:00:00+00:00", "enrollment", "enrolled",
    )
    ledger5.grant(
        i6["tenant_b"], "rel-owner-d3", i6["reenrolled_device_id"], i6["member_id"],
        "owner", "2026-01-05T00:00:00+00:00", "enrollment", "re-enrolled",
    )

    assert (
        ledger5.visible_observations(i5["tenant_b"], i5["shared_member_id"], i5["device_b"], "2026-01-07T00:00:00+00:00", obs5)
        == c5["expected"]["tenant_b_own_device_visible"]
    )
    assert (
        ledger5.visible_observations(i6["tenant_b"], i6["member_id"], i6["reenrolled_device_id"], i6["query_at"], obs5)
        == c6["expected"]["reenrolled_device_visible"]
    )

    _assert_raises(
        udr.UnknownDevice,
        ledger5.visible_observations,
        i5["tenant_b"], i5["shared_member_id"], i5["device_a"], "2026-01-07T00:00:00+00:00", obs5,
    )
    _assert_raises(
        udr.UnknownDevice,
        ledger5.grant,
        i5["tenant_b"], "rel-bad", i5["device_a"], i5["shared_member_id"],
        "authorized_observer", "2026-01-02T00:00:00+00:00", i5["shared_member_id"], "cross-tenant",
    )
    _assert_raises(
        udr.UnknownDevice,
        ledger5.revoke,
        i5["tenant_b"], i5["foreign_relationship_id"], "2026-01-03T00:00:00+00:00",
        i5["shared_member_id"], "cross-tenant revoke",
    )
    _assert_raises(
        udr.UnknownDevice,
        ledger5.visible_observations,
        i6["tenant_b"], i6["member_id"], i6["previous_device_id"], i6["query_at"], obs5,
    )
    assert all(e.tenant_id == i5["tenant_b"] for e in ledger5.audit(i5["tenant_b"], i5["device_b"]))


def test_udr_007_and_008_boundary_refusals_and_half_open_windows() -> None:
    fixture = _load_fixture()
    c8 = _acceptance_case(fixture, "UDR-008-PERMISSION-REVOKE-AND-PLATFORM-REFUSALS")
    ledger, observations = _make_ledger(fixture)
    i8 = c8["input"]

    # 1. Owner granted at 2026-01-03 cannot grant observer history_from at 2026-01-01
    ledger.grant(
        i8["tenant_id"], "rel-owner-late", i8["device_id"], i8["owner_member_id"],
        "owner", i8["owner_granted_at"], "enrollment", "enrolled later",
    )
    err_early = _assert_raises(
        udr.NotAllowed,
        ledger.grant,
        i8["tenant_id"], "rel-obs-too-early", i8["device_id"], i8["observer_member_id"],
        "authorized_observer", i8["owner_granted_at"], i8["owner_member_id"], "too early",
        history_from=i8["observer_too_early_history_from"],
    )
    assert type(err_early).__name__ == c8["expected"]["observer_before_owner_history_error"]

    # 2. Granting to expired member at effective_to (half-open membership) raises NotAMember
    err_expired = _assert_raises(
        udr.NotAMember,
        ledger.grant,
        i8["tenant_id"], "rel-expired-member", i8["device_id"], i8["expired_member_id"],
        "authorized_observer", i8["exact_revoked_and_expiry_at"], i8["owner_member_id"], "expired",
    )
    assert type(err_expired).__name__ == c8["expected"]["grant_expired_member_error"]

    # 3. Half-open visibility at exact revoked_at == 2026-01-05, plus double revoke refusal
    ledger.grant(
        i8["tenant_id"], "rel-obs-m2", i8["device_id"], i8["observer_member_id"],
        "authorized_observer", i8["owner_granted_at"], i8["owner_member_id"], "observer granted",
    )
    ledger.revoke(
        i8["tenant_id"], "rel-obs-m2", i8["exact_revoked_and_expiry_at"],
        i8["owner_member_id"], "revoked at boundary",
    )
    assert (
        ledger.visible_observations(
            i8["tenant_id"], i8["observer_member_id"], i8["device_id"],
            i8["exact_revoked_and_expiry_at"], observations,
        )
        == c8["expected"]["exact_revoked_at_visible"]
        == []
    )
    err_double = _assert_raises(
        udr.RelationshipError,
        ledger.revoke,
        i8["tenant_id"], "rel-obs-m2", "2026-01-06T00:00:00+00:00",
        i8["owner_member_id"], "double revoke",
    )
    assert type(err_double).__name__ == c8["expected"]["double_revoke_error"]

    # 4. Unsupported platform check
    supported = set(c8["preconditions"]["supported_platforms"])
    assert i8["unsupported_platform"] not in supported
    assert c8["observed_outcome"]["unsupported_platform_disposition"] == "refused_unsupported_platform"


def test_udr_009_three_collections_lineage_and_compute_opt_in_gate() -> None:
    fixture = _load_fixture()
    case = _acceptance_case(fixture, "UDR-009-THREE-COLLECTIONS-LINEAGE-AND-COMPUTE-OPT-IN")
    boundaries = fixture["preconditions"]["collection_boundaries"]

    assert boundaries["independent_schemas"] == ["user_data", "hardware_catalog", "software_catalog"]
    assert boundaries["unit_specific_schema"] == "user_data"
    assert boundaries["catalog_schemas"] == ["hardware_catalog", "software_catalog"]
    assert boundaries["preserve_source_payload_lineage"] is True
    assert boundaries["unverified_fields_explicit"] is True
    assert boundaries["passive_discovery_separate_compute_opt_in_required"] is True
    assert boundaries["compute_opt_in_granted"] is False

    forbidden_in_catalog = set(boundaries["forbidden_catalog_unit_keys"])
    for key in case["input"]["attempted_catalog_unit_keys"]:
        assert key in forbidden_in_catalog

    samples = {s["sample_id"]: s for s in fixture["canonical_lineage_samples"]}
    obs_by_id = {o["observation_id"]: o for o in fixture["observations"]}
    for sample_id in case["input"]["sample_ids"]:
        sample = samples[sample_id]
        assert sample["target_schema"] == "user_data"
        assert sample["observation_id"] in obs_by_id
        obs = obs_by_id[sample["observation_id"]]
        assert sample["tenant_id"] == obs["tenant_id"]
        assert sample["device_id"] == obs["device_id"]
        assert sample["observed_at"] == obs["observed_at"]
        assert isinstance(sample["raw_value"], dict) and sample["raw_value"]
        assert isinstance(sample["normalized_value"], dict) and sample["normalized_value"]
        assert isinstance(sample["unverified_fields"], list) and sample["unverified_fields"]
        for field_name in sample["unverified_fields"]:
            assert field_name in sample["raw_value"]
            assert field_name not in sample["normalized_value"]
        assert sample["catalog_id"] is None
        assert sample["match_confidence"] is None
        assert sample["passive_discovery"] is True
        assert sample["compute_opt_in_granted"] is False

    assert case["expected"]["compute_participation_allowed"] is False
    assert case["observed_outcome"]["compute_participation_allowed"] is False

    three_collections = THREE_COLLECTIONS_PATH.read_text(encoding="utf-8")
    for schema_name in ("user_data", "hardware_catalog", "software_catalog"):
        assert schema_name in three_collections


def test_negative_controls_catch_weakened_ledger_against_fixture() -> None:
    fixture = _load_fixture()
    scenarios = {s["name"]: s for s in fixture["scenarios"]}

    # 1. Tenant-blind _device check must fail cross-tenant-isolation & previous-tenant-not-exposed
    orig_device = udr.RelationshipLedger._device
    try:
        udr.RelationshipLedger._device = lambda self, tenant_id, device_id: None
        assert udr.run_scenario(scenarios["cross-tenant-isolation"], fixture["directory"], fixture["observations"])
        assert udr.run_scenario(scenarios["previous-tenant-not-exposed"], fixture["directory"], fixture["observations"])
    finally:
        udr.RelationshipLedger._device = orig_device

    # 2. Revoke that clears all relationships on the device must fail revoke-keeps-other-members-and-data
    orig_revoke = udr.RelationshipLedger.revoke

    def revoke_all(self: Any, tenant_id: str, relationship_id: str, at: str, actor: str, reason: str) -> None:
        device_id = self._relationships[relationship_id].device_id
        for rel in list(self._relationships.values()):
            if rel.device_id == device_id and rel.revoked_at is None:
                orig_revoke(self, tenant_id, rel.relationship_id, at, actor, reason)

    try:
        udr.RelationshipLedger.revoke = revoke_all
        assert udr.run_scenario(
            scenarios["revoke-keeps-other-members-and-data"], fixture["directory"], fixture["observations"]
        )
    finally:
        udr.RelationshipLedger.revoke = orig_revoke
