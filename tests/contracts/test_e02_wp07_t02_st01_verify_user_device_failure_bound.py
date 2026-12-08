"""Failure and boundary contract replay tests for UAD-E02-WP07-T02-ST01 (#273).

Replays every negative and boundary user-device relationship case in
`tests/fixtures/planning/e02/user-device.json` against the real parent T01
contract module
(`schemas/user-data/user-device-relationships/user_device_relationships.py`)
and parent T02 contract suite
(`tests/contracts/test_e02_wp07_t02_user_device.py`).

Verifies:
- Separate recording of fixture `preconditions`, `input`, `expected`,
  `failure_state`, and `observed` outcomes (`live_pass=False`,
  `synthetic_only=True`, never a live pass).
- Revoke isolation: revoking one member's relationship ends only that
  relationship at `revoked_at` (half-open `[granted_at, revoked_at)`), leaves
  other members' authorized visibility and raw observations untouched, and
  preserves append-only `AccessEvent` audit history.
- Cross-tenant and re-enrolled device isolation: foreign device queries,
  grants, revokes, history, and audit fail closed with `UnknownDevice`, and a
  re-enrolled device never exposes a previous tenant's observations.
- Permission and effective-date boundary guards: `OwnerExists`, `NotAMember`
  (including exact `effective_to` boundary), `NotAllowed` (non-owner or
  pre-owner `history_from`), `RelationshipError` (double revoke, duplicate id,
  unknown kind), and unsupported platforms/live operations (`live_pass=False`).
- PostgreSQL three-collection boundaries (`user_data`, `hardware_catalog`,
  `software_catalog`), source payload lineage with explicit unverified fields,
  and separate compute opt-in gating.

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

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e02" / "user-device.json"
PARENT_T01_MODULE_PATH = (
    ROOT / "schemas" / "user-data" / "user-device-relationships" / "user_device_relationships.py"
)
PARENT_T01_TEST_PATH = (
    ROOT / "schemas" / "user-data" / "user-device-relationships" / "test_user_device_relationships.py"
)
PARENT_T02_MODULE_PATH = ROOT / "tests" / "contracts" / "test_e02_wp07_t02_user_device.py"
E02_DOC_PATH = ROOT / "docs" / "planning" / "e02" / "user-device.md"
THREE_COLLECTIONS_DOC_PATH = ROOT / "docs" / "architecture" / "three-collections.md"
ST01_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E02-WP07-T02-ST01.md"

T01_SYS_MODULE_KEY = "uad_e02_wp07_t02_st01_parent_t01_user_device_relationships"
T02_SYS_MODULE_KEY = "uad_e02_wp07_t02_st01_parent_t02_user_device"

BOUNDARY_CASE_IDS = (
    "UDR-002-OWNER-GRANTS-EARLIER-HISTORY-AND-NON-OWNER-REFUSED",
    "UDR-004-OWNERSHIP-TRANSFER-PRESERVES-HISTORY",
    "UDR-007-GUARDS-SECOND-OWNER-NONMEMBER-AND-EXPIRY",
    "UDR-009-THREE-COLLECTIONS-LINEAGE-AND-COMPUTE-OPT-IN",
)

NEGATIVE_CASE_IDS = (
    "UDR-005-CROSS-TENANT-ISOLATION-REFUSES-FOREIGN-DEVICE",
    "UDR-006-REENROLLED-DEVICE-HIDES-PREVIOUS-TENANT",
    "UDR-008-PERMISSION-REVOKE-AND-PLATFORM-REFUSALS",
)

ALL_NEGATIVE_AND_BOUNDARY_CASE_IDS = (
    *BOUNDARY_CASE_IDS,
    *NEGATIVE_CASE_IDS,
)

POSITIVE_CASE_IDS = (
    "UDR-001-OWNER-AND-OBSERVER-HISTORY-WINDOWS",
    "UDR-003-REVOKE-PRESERVES-OTHER-MEMBERS-AND-DATA",
)

_FORBIDDEN_SECRET_PATTERNS = (
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"),
    re.compile(r"github_pat_[A-Za-z0-9_]+"),
    re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"),
    re.compile(r"sk[-_]live_[A-Za-z0-9]{10,}"),
    re.compile(r"AIza[0-9A-Za-z_-]{20,}"),
)

_FORBIDDEN_TELEMETRY_AND_SECRET_KEYS = frozenset(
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

_BANNED_NETWORK_MODULES = ("socket", "urllib", "requests", "httpx", "http.client", "aiohttp")


def _load_module(module_key: str, file_path: Path) -> Any:
    """Load a module via spec_from_file_location with sys.modules registered pre-exec."""
    assert module_key.startswith("uad_e02_wp07_t02_st01_")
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
    return {case["case_id"]: case for case in fixture["acceptance_cases"]}


def _scenarios_by_name(fixture: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {scenario["name"]: scenario for scenario in fixture["scenarios"]}


def _make_ledger(fixture: dict[str, Any]) -> tuple[Any, list[dict[str, Any]]]:
    directory_data = fixture["directory"]
    directory = PARENT_T01.Directory(
        devices=dict(directory_data["devices"]),
        members={
            (m["tenant_id"], m["member_id"]): (m["effective_from"], m["effective_to"])
            for m in directory_data["members"]
        },
    )
    return PARENT_T01.RelationshipLedger(directory), copy.deepcopy(fixture["observations"])


def _capture_error(
    exc_type: type[BaseException], fn: Any, *args: Any, **kwargs: Any
) -> str:
    try:
        fn(*args, **kwargs)
    except exc_type as err:
        return type(err).__name__
    raise AssertionError(f"Expected {exc_type.__name__} to be raised")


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


def _replay_case_direct(fixture: dict[str, Any], case_id: str) -> dict[str, Any]:
    """Replay one acceptance case against PARENT_T01 and return separated fields."""
    case = _cases_by_id(fixture)[case_id]
    inp = case["input"]
    pre = case["preconditions"]
    scenarios = _scenarios_by_name(fixture)

    scenario_failures: list[str] | None = None
    if case["scenario_ref"] is not None:
        scenario = scenarios[case["scenario_ref"]]
        scenario_failures = PARENT_T01.run_scenario(
            scenario, fixture["directory"], fixture["observations"]
        )

    ledger, observations = _make_ledger(fixture)
    before = copy.deepcopy(observations)
    replayed: dict[str, Any] = {"live_pass": False, "observed_via": "offline_contract_replay"}
    if scenario_failures is not None:
        replayed["scenario_failures"] = scenario_failures

    if case_id == "UDR-002-OWNER-GRANTS-EARLIER-HISTORY-AND-NON-OWNER-REFUSED":
        ledger.grant(
            inp["tenant_id"],
            "rel-owner-m1",
            inp["device_id"],
            inp["owner_actor"],
            "owner",
            "2026-01-01T00:00:00+00:00",
            "enrollment",
            "enrolled by member",
        )
        ledger.grant(
            inp["tenant_id"],
            "rel-obs-m2",
            inp["device_id"],
            inp["observer_actor"],
            "authorized_observer",
            "2026-01-03T00:00:00+00:00",
            inp["owner_actor"],
            "owner shares access",
            history_from=inp["requested_history_from"],
        )
        obs_visible = ledger.visible_observations(
            inp["tenant_id"],
            inp["observer_actor"],
            inp["device_id"],
            inp["query_at"],
            observations,
        )
        err_name = _capture_error(
            PARENT_T01.NotAllowed,
            ledger.grant,
            inp["tenant_id"],
            "rel-obs-m3",
            inp["device_id"],
            "3e8c51a9-7f06-4d2b-a4e7-19b0c6d83f52",
            "authorized_observer",
            "2026-01-03T00:00:00+00:00",
            inp["observer_actor"],
            "observer attempts backdate",
            history_from=inp["requested_history_from"],
        )
        replayed.update(
            {
                "owner_grant_observer_visible": obs_visible,
                "non_owner_earlier_history_rejected": True,
                "non_owner_earlier_history_error": err_name,
                "observations_mutated": observations != before,
            }
        )

    elif case_id == "UDR-004-OWNERSHIP-TRANSFER-PRESERVES-HISTORY":
        ledger.grant(
            inp["tenant_id"],
            "rel-owner-m1",
            inp["device_id"],
            inp["previous_owner_id"],
            "owner",
            "2026-01-01T00:00:00+00:00",
            "enrollment",
            "enrolled by member",
        )
        ledger.transfer_owner(
            inp["tenant_id"],
            inp["device_id"],
            "rel-owner-m2",
            inp["new_owner_id"],
            inp["transfer_at"],
            inp["previous_owner_id"],
            "device handed over",
        )
        prev_vis = ledger.visible_observations(
            inp["tenant_id"],
            inp["previous_owner_id"],
            inp["device_id"],
            inp["query_at"],
            observations,
        )
        new_vis = ledger.visible_observations(
            inp["tenant_id"],
            inp["new_owner_id"],
            inp["device_id"],
            inp["query_at"],
            observations,
        )
        hist = [
            [h["member_id"], h["kind"], h["revoked_at"] is not None]
            for h in ledger.history(inp["tenant_id"], inp["device_id"])
        ]
        replayed.update(
            {
                "previous_owner_visible": prev_vis,
                "new_owner_visible": new_vis,
                "history_members": hist,
                "observations_mutated": observations != before,
            }
        )

    elif case_id == "UDR-005-CROSS-TENANT-ISOLATION-REFUSES-FOREIGN-DEVICE":
        ledger.grant(
            inp["tenant_a"],
            inp["foreign_relationship_id"],
            inp["device_a"],
            inp["shared_member_id"],
            "owner",
            "2026-01-01T00:00:00+00:00",
            "enrollment",
            "enrolled by member",
        )
        ledger.grant(
            inp["tenant_b"],
            "rel-owner-b",
            inp["device_b"],
            inp["shared_member_id"],
            "owner",
            "2026-01-01T00:00:00+00:00",
            "enrollment",
            "enrolled",
        )
        own_vis = ledger.visible_observations(
            inp["tenant_b"],
            inp["shared_member_id"],
            inp["device_b"],
            "2026-01-07T00:00:00+00:00",
            observations,
        )
        vis_err = _capture_error(
            PARENT_T01.UnknownDevice,
            ledger.visible_observations,
            inp["tenant_b"],
            inp["shared_member_id"],
            inp["device_a"],
            "2026-01-07T00:00:00+00:00",
            observations,
        )
        grant_err = _capture_error(
            PARENT_T01.UnknownDevice,
            ledger.grant,
            inp["tenant_b"],
            "rel-bad",
            inp["device_a"],
            inp["shared_member_id"],
            "authorized_observer",
            "2026-01-02T00:00:00+00:00",
            inp["shared_member_id"],
            "cross-tenant grant",
        )
        revoke_err = _capture_error(
            PARENT_T01.UnknownDevice,
            ledger.revoke,
            inp["tenant_b"],
            inp["foreign_relationship_id"],
            "2026-01-03T00:00:00+00:00",
            inp["shared_member_id"],
            "cross-tenant revoke",
        )
        audit_b = ledger.audit(inp["tenant_b"], inp["device_b"])
        replayed.update(
            {
                "tenant_b_own_device_visible": own_vis,
                "cross_tenant_visible_rejected": True,
                "cross_tenant_visible_error": vis_err,
                "cross_tenant_grant_rejected": True,
                "cross_tenant_grant_error": grant_err,
                "cross_tenant_revoke_rejected": True,
                "cross_tenant_revoke_error": revoke_err,
                "tenant_b_audit_only_has_tenant_b": (
                    len(audit_b) == 1 and all(e.tenant_id == inp["tenant_b"] for e in audit_b)
                ),
                "observations_mutated": observations != before,
            }
        )

    elif case_id == "UDR-006-REENROLLED-DEVICE-HIDES-PREVIOUS-TENANT":
        ledger.grant(
            inp["tenant_a"],
            "rel-owner-m1",
            inp["previous_device_id"],
            inp["member_id"],
            "owner",
            "2026-01-01T00:00:00+00:00",
            "enrollment",
            "enrolled by member",
        )
        ledger.grant(
            inp["tenant_b"],
            "rel-owner-d3",
            inp["reenrolled_device_id"],
            inp["member_id"],
            "owner",
            "2026-01-05T00:00:00+00:00",
            "enrollment",
            "re-enrolled",
        )
        reenrolled_vis = ledger.visible_observations(
            inp["tenant_b"],
            inp["member_id"],
            inp["reenrolled_device_id"],
            inp["query_at"],
            observations,
        )
        prev_err = _capture_error(
            PARENT_T01.UnknownDevice,
            ledger.visible_observations,
            inp["tenant_b"],
            inp["member_id"],
            inp["previous_device_id"],
            inp["query_at"],
            observations,
        )
        replayed.update(
            {
                "reenrolled_device_visible": reenrolled_vis,
                "previous_tenant_device_rejected": True,
                "previous_tenant_device_error": prev_err,
                "observations_mutated": observations != before,
            }
        )

    elif case_id == "UDR-007-GUARDS-SECOND-OWNER-NONMEMBER-AND-EXPIRY":
        ledger.grant(
            inp["tenant_id"],
            "rel-owner-m1",
            inp["device_id"],
            "1a6e8f30-9b24-4c71-a5d3-7e0f2b84c169",
            "owner",
            "2026-01-01T00:00:00+00:00",
            "enrollment",
            "enrolled by member",
        )
        second_owner_err = _capture_error(
            PARENT_T01.OwnerExists,
            ledger.grant,
            inp["tenant_id"],
            "rel-owner-2",
            inp["device_id"],
            "c48d2e71-05fa-4b3c-9e86-2d17a9f0b453",
            "owner",
            "2026-01-02T00:00:00+00:00",
            "1a6e8f30-9b24-4c71-a5d3-7e0f2b84c169",
            "second owner",
        )
        outsider_err = _capture_error(
            PARENT_T01.NotAMember,
            ledger.grant,
            inp["tenant_id"],
            "rel-outsider",
            inp["device_id"],
            inp["outsider_id"],
            "authorized_observer",
            "2026-01-02T00:00:00+00:00",
            "1a6e8f30-9b24-4c71-a5d3-7e0f2b84c169",
            "outsider",
        )
        ledger.grant(
            inp["tenant_id"],
            "rel-obs-m4",
            inp["device_id"],
            inp["expiring_member_id"],
            "authorized_observer",
            "2026-01-02T00:00:00+00:00",
            "1a6e8f30-9b24-4c71-a5d3-7e0f2b84c169",
            "owner shares access",
        )
        before_exp = ledger.visible_observations(
            inp["tenant_id"],
            inp["expiring_member_id"],
            inp["device_id"],
            inp["before_expiry_at"],
            observations,
        )
        after_exp = ledger.visible_observations(
            inp["tenant_id"],
            inp["expiring_member_id"],
            inp["device_id"],
            inp["after_expiry_at"],
            observations,
        )
        replayed.update(
            {
                "second_owner_error": second_owner_err,
                "outsider_grant_error": outsider_err,
                "before_expiry_visible": before_exp,
                "after_expiry_visible": after_exp,
                "observations_mutated": observations != before,
            }
        )

    elif case_id == "UDR-008-PERMISSION-REVOKE-AND-PLATFORM-REFUSALS":
        ledger.grant(
            inp["tenant_id"],
            "rel-owner-late",
            inp["device_id"],
            inp["owner_member_id"],
            "owner",
            inp["owner_granted_at"],
            "enrollment",
            "enrolled later",
        )
        early_obs_err = _capture_error(
            PARENT_T01.NotAllowed,
            ledger.grant,
            inp["tenant_id"],
            "rel-obs-too-early",
            inp["device_id"],
            inp["observer_member_id"],
            "authorized_observer",
            inp["owner_granted_at"],
            inp["owner_member_id"],
            "too early",
            history_from=inp["observer_too_early_history_from"],
        )
        expired_err = _capture_error(
            PARENT_T01.NotAMember,
            ledger.grant,
            inp["tenant_id"],
            "rel-expired-member",
            inp["device_id"],
            inp["expired_member_id"],
            "authorized_observer",
            inp["exact_revoked_and_expiry_at"],
            inp["owner_member_id"],
            "expired member",
        )
        ledger.grant(
            inp["tenant_id"],
            "rel-obs-m2",
            inp["device_id"],
            inp["observer_member_id"],
            "authorized_observer",
            inp["owner_granted_at"],
            inp["owner_member_id"],
            "observer granted",
        )
        ledger.revoke(
            inp["tenant_id"],
            "rel-obs-m2",
            inp["exact_revoked_and_expiry_at"],
            inp["owner_member_id"],
            "revoked at boundary",
        )
        exact_revoked_vis = ledger.visible_observations(
            inp["tenant_id"],
            inp["observer_member_id"],
            inp["device_id"],
            inp["exact_revoked_and_expiry_at"],
            observations,
        )
        double_revoke_err = _capture_error(
            PARENT_T01.RelationshipError,
            ledger.revoke,
            inp["tenant_id"],
            "rel-obs-m2",
            "2026-01-06T00:00:00+00:00",
            inp["owner_member_id"],
            "double revoke",
        )
        supported = set(pre["supported_platforms"])
        platform_disposition = (
            "supported"
            if inp["unsupported_platform"] in supported
            else "refused_unsupported_platform"
        )
        replayed.update(
            {
                "grant_expired_member_error": expired_err,
                "observer_before_owner_history_error": early_obs_err,
                "double_revoke_error": double_revoke_err,
                "exact_revoked_at_visible": exact_revoked_vis,
                "unsupported_platform_disposition": platform_disposition,
                "observations_mutated": observations != before,
            }
        )

    elif case_id == "UDR-009-THREE-COLLECTIONS-LINEAGE-AND-COMPUTE-OPT-IN":
        boundaries = fixture["preconditions"]["collection_boundaries"]
        forbidden_keys = set(boundaries["forbidden_catalog_unit_keys"])
        catalog_unit_keys_rejected = all(
            key in forbidden_keys for key in inp["attempted_catalog_unit_keys"]
        )
        samples = {s["sample_id"]: s for s in fixture["canonical_lineage_samples"]}
        obs_by_id = {o["observation_id"]: o for o in fixture["observations"]}
        selected = [samples[sid] for sid in inp["sample_ids"]]

        unit_records_isolated = (
            boundaries["independent_schemas"]
            == ["user_data", "hardware_catalog", "software_catalog"]
            and boundaries["unit_specific_schema"] == "user_data"
            and boundaries["catalog_schemas"] == ["hardware_catalog", "software_catalog"]
            and all(
                s["target_schema"] == "user_data"
                and s["observation_id"] in obs_by_id
                and s["tenant_id"] == obs_by_id[s["observation_id"]]["tenant_id"]
                and s["device_id"] == obs_by_id[s["observation_id"]]["device_id"]
                and s["observed_at"] == obs_by_id[s["observation_id"]]["observed_at"]
                for s in selected
            )
        )
        raw_and_norm_preserved = all(
            isinstance(s["raw_value"], dict)
            and bool(s["raw_value"])
            and isinstance(s["normalized_value"], dict)
            and bool(s["normalized_value"])
            for s in selected
        )
        unverified_explicit = all(
            isinstance(s["unverified_fields"], list)
            and bool(s["unverified_fields"])
            and all(
                field in s["raw_value"] and field not in s["normalized_value"]
                for field in s["unverified_fields"]
            )
            and s["catalog_id"] is None
            and s["match_confidence"] is None
            for s in selected
        )
        compute_allowed = bool(
            pre.get("compute_opt_in_granted")
            and inp.get("compute_opt_in_granted")
            and boundaries.get("compute_opt_in_granted")
            and all(s["compute_opt_in_granted"] for s in selected)
        )
        replayed.update(
            {
                "unit_records_isolated_in_user_data": unit_records_isolated,
                "catalog_unit_keys_rejected": catalog_unit_keys_rejected,
                "raw_and_normalized_preserved": raw_and_norm_preserved,
                "unverified_fields_explicit": unverified_explicit,
                "compute_participation_allowed": compute_allowed,
            }
        )

    else:
        raise AssertionError(f"Unhandled case_id: {case_id}")

    return {
        "case_id": case["case_id"],
        "kind": case["kind"],
        "synthetic_only": fixture["synthetic_only"],
        "offline_replay_only": pre["offline_replay_only"],
        "live_operations": fixture["live_operations"],
        "live_pass": False,
        "preconditions": copy.deepcopy(pre),
        "input": copy.deepcopy(inp),
        "expected": copy.deepcopy(case["expected"]),
        "failure_state": copy.deepcopy(case["failure_state"]),
        "observed": {
            "live_pass": False,
            "observed_via": "offline_contract_replay",
            "fixture_observed": copy.deepcopy(case["observed_outcome"]),
            "replayed": replayed,
        },
    }


# ------------------------------------------------------------------ layout & module loading


def test_parent_modules_and_artifacts_present_without_init_files() -> None:
    for path in (
        FIXTURE_PATH,
        PARENT_T01_MODULE_PATH,
        PARENT_T01_TEST_PATH,
        PARENT_T02_MODULE_PATH,
        E02_DOC_PATH,
        THREE_COLLECTIONS_DOC_PATH,
        ST01_PROMPT_PATH,
    ):
        assert path.is_file(), path

    for directory in (
        ROOT / "tests" / "contracts",
        ROOT / "tests" / "fixtures" / "planning" / "e02",
        ROOT / "docs" / "planning" / "e02",
        ROOT / "schemas" / "user-data" / "user-device-relationships",
    ):
        assert not (directory / "__init__.py").exists(), directory

    assert T01_SYS_MODULE_KEY in sys.modules
    assert T02_SYS_MODULE_KEY in sys.modules
    assert sys.modules[T01_SYS_MODULE_KEY] is PARENT_T01
    assert sys.modules[T02_SYS_MODULE_KEY] is PARENT_T02
    assert PARENT_T01.run_fixture(FIXTURE_PATH) == []


def test_fixture_preconditions_and_synthetic_safety() -> None:
    fixture = _load_fixture()
    assert fixture["fixture_id"] == "planning.e02.user-device.v1"
    assert fixture["work_item"] == "UAD-E02-WP07-T02"
    assert fixture["issue"] == 246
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

    raw_text = FIXTURE_PATH.read_text(encoding="utf-8")
    for rx in _FORBIDDEN_SECRET_PATTERNS:
        assert not rx.search(raw_text), rx.pattern

    keys, strings = _walk_keys_and_strings(fixture)
    lowered_keys = {k.lower() for k in keys}
    assert not (lowered_keys & _FORBIDDEN_TELEMETRY_AND_SECRET_KEYS)
    for text_val in strings:
        lowered = text_val.lower()
        assert "http://" not in lowered, text_val
        assert "https://" not in lowered, text_val


# ------------------------------------------------------------------ ST01 negative & boundary replay


@pytest.mark.parametrize("case_id", ALL_NEGATIVE_AND_BOUNDARY_CASE_IDS)
def test_negative_and_boundary_case_replay(case_id: str) -> None:
    fixture = _load_fixture()
    record = _replay_case_direct(fixture, case_id)

    assert record["kind"] in {"negative", "boundary"}
    assert record["synthetic_only"] is True
    assert record["offline_replay_only"] is True
    assert record["live_operations"] is False
    assert record["live_pass"] is False
    assert record["expected"] is not record["observed"]
    assert record["input"] is not record["expected"]

    expected = record["expected"]
    fixture_observed = record["observed"]["fixture_observed"]
    replayed = record["observed"]["replayed"]

    assert fixture_observed["live_pass"] is False
    assert replayed["live_pass"] is False
    assert fixture_observed["observed_via"] == "offline_contract_replay"
    assert replayed["observed_via"] == "offline_contract_replay"

    if "scenario_failures" in replayed:
        assert replayed["scenario_failures"] == [] == fixture_observed["scenario_failures"]

    for key, expected_val in expected.items():
        assert replayed[key] == expected_val, (case_id, key)
        if key in fixture_observed:
            assert fixture_observed[key] == expected_val, (case_id, key)

    if record["kind"] == "negative":
        assert record["failure_state"]["rejected"] is True, case_id

    # Mutating a copy of observed must never alter expected or input.
    observed_probe = copy.deepcopy(record["observed"])
    observed_probe["live_pass"] = True
    observed_probe["replayed"]["live_pass"] = True
    observed_probe["fixture_observed"]["live_pass"] = True
    original_case = _cases_by_id(fixture)[case_id]
    assert record["expected"] == original_case["expected"]
    assert record["input"] == original_case["input"]


# ------------------------------------------------------------------ revoke isolation & audit


def test_revoke_isolation_preserves_other_members_observations_and_audit() -> None:
    fixture = _load_fixture()
    case = _cases_by_id(fixture)["UDR-003-REVOKE-PRESERVES-OTHER-MEMBERS-AND-DATA"]
    ledger, observations = _make_ledger(fixture)
    before = copy.deepcopy(observations)

    tenant = case["preconditions"]["tenant_id"]
    device = case["preconditions"]["device_id"]
    inp = case["input"]

    ledger.grant(
        tenant,
        "rel-owner-m1",
        device,
        inp["owner_member_id"],
        "owner",
        "2026-01-01T00:00:00+00:00",
        "enrollment",
        "enrolled by member",
    )
    ledger.grant(
        tenant,
        inp["revoked_relationship_id"],
        device,
        inp["revoked_observer_id"],
        "authorized_observer",
        "2026-01-03T00:00:00+00:00",
        inp["owner_member_id"],
        "owner shares access",
    )
    ledger.grant(
        tenant,
        "rel-obs-m3",
        device,
        inp["retained_observer_id"],
        "authorized_observer",
        "2026-01-03T00:00:00+00:00",
        inp["owner_member_id"],
        "owner shares access",
    )
    ledger.revoke(
        tenant,
        inp["revoked_relationship_id"],
        inp["revoked_at"],
        inp["owner_member_id"],
        "access ended",
    )

    # Half-open boundary: revoked observer sees nothing at exact revoked_at or later.
    assert (
        ledger.visible_observations(
            tenant, inp["revoked_observer_id"], device, inp["revoked_at"], observations
        )
        == []
    )
    assert (
        ledger.visible_observations(
            tenant, inp["revoked_observer_id"], device, inp["query_at"], observations
        )
        == case["expected"]["revoked_observer_visible"]
        == []
    )
    # Retained observer and owner keep their full authorized observations.
    assert (
        ledger.visible_observations(
            tenant, inp["retained_observer_id"], device, inp["query_at"], observations
        )
        == case["expected"]["retained_observer_visible"]
    )
    assert (
        ledger.visible_observations(
            tenant, inp["owner_member_id"], device, inp["query_at"], observations
        )
        == case["expected"]["owner_visible"]
    )
    # Audit log is append-only and immutable.
    audit_events = ledger.audit(tenant, device)
    assert [[e.member_id, e.action] for e in audit_events] == case["expected"]["audit_actions"]
    with pytest.raises(AttributeError):
        audit_events[0].action = "deleted"  # type: ignore[misc]
    assert observations == before

    # Negative control: a weakened revoke that revokes every relationship on the device is caught.
    scenario = _scenarios_by_name(fixture)["revoke-keeps-other-members-and-data"]
    orig_revoke = PARENT_T01.RelationshipLedger.revoke

    def _weak_revoke_all(
        self: Any,
        tenant_id: str,
        relationship_id: str,
        at: str,
        actor: str,
        reason: str,
    ) -> None:
        target_device = self._relationships[relationship_id].device_id
        for rel in list(self._relationships.values()):
            if rel.device_id == target_device and rel.revoked_at is None:
                orig_revoke(self, tenant_id, rel.relationship_id, at, actor, reason)

    try:
        PARENT_T01.RelationshipLedger.revoke = _weak_revoke_all
        failures = PARENT_T01.run_scenario(scenario, fixture["directory"], fixture["observations"])
        assert failures
    finally:
        PARENT_T01.RelationshipLedger.revoke = orig_revoke


# ------------------------------------------------------------------ cross-tenant & re-enroll isolation


def test_cross_tenant_history_audit_and_reenrolled_device_isolation() -> None:
    fixture = _load_fixture()
    c5 = _cases_by_id(fixture)["UDR-005-CROSS-TENANT-ISOLATION-REFUSES-FOREIGN-DEVICE"]
    c6 = _cases_by_id(fixture)["UDR-006-REENROLLED-DEVICE-HIDES-PREVIOUS-TENANT"]
    ledger, observations = _make_ledger(fixture)

    i5 = c5["input"]
    i6 = c6["input"]
    ledger.grant(
        i5["tenant_a"],
        i5["foreign_relationship_id"],
        i5["device_a"],
        i5["shared_member_id"],
        "owner",
        "2026-01-01T00:00:00+00:00",
        "enrollment",
        "enrolled in tenant A",
    )
    ledger.grant(
        i5["tenant_b"],
        "rel-owner-b",
        i5["device_b"],
        i5["shared_member_id"],
        "owner",
        "2026-01-01T00:00:00+00:00",
        "enrollment",
        "enrolled in tenant B",
    )
    ledger.grant(
        i6["tenant_b"],
        "rel-owner-d3",
        i6["reenrolled_device_id"],
        i6["member_id"],
        "owner",
        "2026-01-05T00:00:00+00:00",
        "enrollment",
        "re-enrolled in tenant B",
    )

    assert _capture_error(PARENT_T01.UnknownDevice, ledger.history, i5["tenant_b"], i5["device_a"]) == "UnknownDevice"
    assert _capture_error(PARENT_T01.UnknownDevice, ledger.audit, i5["tenant_b"], i5["device_a"]) == "UnknownDevice"
    assert _capture_error(
        PARENT_T01.UnknownDevice,
        ledger.transfer_owner,
        i5["tenant_b"],
        i5["device_a"],
        "rel-x",
        i5["shared_member_id"],
        "2026-01-06T00:00:00+00:00",
        i5["shared_member_id"],
        "cross-tenant transfer",
    ) == "UnknownDevice"

    # Tenant B audit on re-enrolled device contains only Tenant B events.
    audit_d3 = ledger.audit(i6["tenant_b"], i6["reenrolled_device_id"])
    assert len(audit_d3) == 1
    assert audit_d3[0].tenant_id == i6["tenant_b"]
    assert audit_d3[0].device_id == i6["reenrolled_device_id"]
    assert (
        ledger.visible_observations(
            i6["tenant_b"], i6["member_id"], i6["reenrolled_device_id"], i6["query_at"], observations
        )
        == ["4c1d1ae8-bf3d-40cf-9931-356014af16ea"]
    )

    # Negative control: tenant-blind _device must fail both isolation scenarios.
    scenarios = _scenarios_by_name(fixture)
    orig_device = PARENT_T01.RelationshipLedger._device
    try:
        PARENT_T01.RelationshipLedger._device = lambda self, tenant_id, device_id: None
        assert PARENT_T01.run_scenario(
            scenarios["cross-tenant-isolation"], fixture["directory"], fixture["observations"]
        )
        assert PARENT_T01.run_scenario(
            scenarios["previous-tenant-not-exposed"], fixture["directory"], fixture["observations"]
        )
    finally:
        PARENT_T01.RelationshipLedger._device = orig_device


# ------------------------------------------------------------------ additional boundary guards


def test_additional_permission_effective_date_and_three_collections_boundaries() -> None:
    fixture = _load_fixture()
    ledger, observations = _make_ledger(fixture)

    tenant_a = "7d1f0c52-3e8a-4b6e-9f21-0a5c3b7e8d14"
    device_a = "5f3a9c18-d742-4e60-b1a9-8c25e7f04d3b"
    member_1 = "1a6e8f30-9b24-4c71-a5d3-7e0f2b84c169"
    member_2 = "c48d2e71-05fa-4b3c-9e86-2d17a9f0b453"
    expiring = "6c2b8e45-f019-4a73-9d6e-b5a40c3f7e18"

    # Unknown relationship kind refused.
    assert (
        _capture_error(
            PARENT_T01.RelationshipError,
            ledger.grant,
            tenant_a,
            "rel-bad-kind",
            device_a,
            member_1,
            "admin",
            "2026-01-01T00:00:00+00:00",
            "enrollment",
            "bad kind",
        )
        == "RelationshipError"
    )

    # Non-enrollment actor cannot backdate the first owner's history_from.
    assert (
        _capture_error(
            PARENT_T01.NotAllowed,
            ledger.grant,
            tenant_a,
            "rel-owner-backdate",
            device_a,
            member_1,
            "owner",
            "2026-01-03T00:00:00+00:00",
            member_1,
            "self backdate",
            history_from="2026-01-01T00:00:00+00:00",
        )
        == "NotAllowed"
    )

    # Grant 1s before member effective_from refused; at effective_from succeeds.
    assert (
        _capture_error(
            PARENT_T01.NotAMember,
            ledger.grant,
            tenant_a,
            "rel-too-early-member",
            device_a,
            member_1,
            "owner",
            "2025-12-31T23:59:59+00:00",
            "enrollment",
            "before membership",
        )
        == "NotAMember"
    )
    ledger.grant(
        tenant_a,
        "rel-owner-m1",
        device_a,
        member_1,
        "owner",
        "2026-01-01T00:00:00+00:00",
        "enrollment",
        "enrolled at effective_from",
    )

    # Duplicate relationship_id refused even for an active member.
    assert (
        _capture_error(
            PARENT_T01.RelationshipError,
            ledger.grant,
            tenant_a,
            "rel-owner-m1",
            device_a,
            member_2,
            "authorized_observer",
            "2026-01-02T00:00:00+00:00",
            member_1,
            "duplicate rel id",
        )
        == "RelationshipError"
    )

    # Failed transfer_owner to expired member must raise NotAMember and NOT revoke current owner.
    assert (
        _capture_error(
            PARENT_T01.NotAMember,
            ledger.transfer_owner,
            tenant_a,
            device_a,
            "rel-bad-transfer",
            expiring,
            "2026-01-05T00:00:00+00:00",
            member_1,
            "transfer to expired member",
        )
        == "NotAMember"
    )
    assert len(ledger.visible_observations(tenant_a, member_1, device_a, "2026-01-07T00:00:00+00:00", observations)) == 3

    # Verify three-collections architecture doc and unsupported platform/live refusal markers.
    three_collections = THREE_COLLECTIONS_DOC_PATH.read_text(encoding="utf-8")
    for schema_name in ("user_data", "hardware_catalog", "software_catalog"):
        assert schema_name in three_collections, schema_name

    unsupported = fixture["preconditions"]["unsupported_platforms_or_permissions"]
    assert unsupported["live_database_or_api_operations"] == "unsupported_offline_only"
    assert unsupported["unsupported_platform_example"] not in fixture["preconditions"]["supported_platforms"]
    assert unsupported["compute_participation_without_separate_opt_in"] == "refused_requires_separate_opt_in"


# ------------------------------------------------------------------ determinism & offline hygiene


def test_deterministic_replay_and_fixture_immutability() -> None:
    fixture = _load_fixture()
    snapshot = copy.deepcopy(fixture)

    first = [_replay_case_direct(fixture, cid) for cid in ALL_NEGATIVE_AND_BOUNDARY_CASE_IDS]
    second = [_replay_case_direct(fixture, cid) for cid in ALL_NEGATIVE_AND_BOUNDARY_CASE_IDS]
    assert first == second
    assert fixture == snapshot


def test_no_network_imports_or_local_paths_in_this_file() -> None:
    text = Path(__file__).read_text(encoding="utf-8")
    for line in text.splitlines():
        stripped = line.strip()
        if stripped.startswith(("import ", "from ")):
            for banned in _BANNED_NETWORK_MODULES:
                assert banned not in stripped, stripped
    forbidden_prefixes = ("/" + "Users/", "/" + "home/", "C:" + "\\Users\\")
    for prefix in forbidden_prefixes:
        assert prefix.lower() not in text.lower(), prefix
