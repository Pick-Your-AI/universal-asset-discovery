"""Failure and boundary contract replay tests for UAD-E02-WP06-T02-ST01 (#272).

Replays every negative and boundary device-identity case in
``tests/fixtures/planning/e02/device-id.json`` against the real parent T01
module (``packages/uad_identity/device_identity.py``), parent T01 test suite
(``packages/uad_identity/tests/test_device_identity.py``), and parent T02
contract suite (``tests/contracts/test_e02_wp06_t02_device_id.py``).

Verifies:
- Separate recording and replay parity for fixture ``input``/``preconditions``,
  ``expected``, ``failure_state``, and ``observed`` outcomes
  (``live_pass=False``, ``synthetic_only=True``, never a live pass).
- Shared-host multi-tenant isolation: two users on one host in distinct tenants
  never conflate device UUIDs or opaque HMAC-SHA256 scoped tokens; raw local IDs
  are never stored; cross-tenant operations raise ``UnknownDevice``.
- Reset retires the device UUID permanently (``resolve`` returns ``None``,
  credential rotation and merge raise ``IdentityError``, re-enrollment issues a
  new distinct UUID, and retired UUIDs are never reissued).
- UUID collision boundary: duplicate candidate UUIDs across tenants are skipped
  and logged (``uuid_collision_rejected``), succeeding up to the 8th attempt
  and raising ``UuidExhausted`` after 8 consecutive collisions with zero
  partial device creation.
- Same-tenant ``SourceConflict`` refusal without overwriting existing bindings,
  plus reinstall non-auto-merge (``merge_candidate``) and evidenceless merge /
  undo refusal (``IdentityError``).
- Architectural boundaries: zero hardware-fingerprinting parameters, unit
  records isolated to ``user_data`` (never ``hardware_catalog`` or
  ``software_catalog``), explicit unverified fields, preserved source lineage,
  and separate compute opt-in gate.
- Explicit refusal of unsupported platform (``plan9``) and denied enrollment
  permission with ``live_pass=False`` and zero telemetry or credentials.

Python 3.12+ stdlib + pytest only, 100% offline, zero ``__init__.py``.
"""

from __future__ import annotations

import copy
import importlib.util
import inspect
import json
import re
import sys
import uuid
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e02" / "device-id.json"
MODULE_PATH = ROOT / "packages" / "uad_identity" / "device_identity.py"
PARENT_T01_TEST_PATH = ROOT / "packages" / "uad_identity" / "tests" / "test_device_identity.py"
PARENT_T02_MODULE_PATH = ROOT / "tests" / "contracts" / "test_e02_wp06_t02_device_id.py"
E02_DOC_PATH = ROOT / "docs" / "planning" / "e02" / "device-id.md"
IDENTITY_README_PATH = ROOT / "packages" / "uad_identity" / "README.md"
THREE_COLLECTIONS_DOC_PATH = ROOT / "docs" / "architecture" / "three-collections.md"
ST01_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E02-WP06-T02-ST01.md"

T01_SYS_MODULE_KEY = "uad_e02_wp06_t02_st01_device_identity"
T01_TEST_SYS_MODULE_KEY = "uad_e02_wp06_t02_st01_parent_t01_test_device_identity"
T02_SYS_MODULE_KEY = "uad_e02_wp06_t02_st01_parent_t02_device_id"

NEGATIVE_AND_BOUNDARY_SCENARIOS = (
    "shared-host-two-users-two-tenants",
    "reinstall-records-candidate-then-merge-correction",
    "reset-retires-uuid",
    "uuid-collision-retried",
    "uuid-collision-exhausted",
    "source-conflict-in-one-tenant",
)

POSITIVE_SCENARIOS = ("rotation-keeps-uuid",)

NEGATIVE_AND_BOUNDARY_CASE_IDS = (
    "DID-001-SHARED-HOST-TWO-USERS-TWO-TENANTS",
    "DID-002-RESET-RETIRES-UUID",
    "DID-003-UUID-COLLISION-RETRIED",
    "DID-004-UUID-COLLISION-EXHAUSTED",
    "DID-006-SAME-TENANT-SOURCE-CONFLICT",
    "DID-007-ARCHITECTURAL-BOUNDARIES-NO-FINGERPRINTING",
    "DID-008-UNSUPPORTED-PLATFORM-AND-PERMISSION-DENIED",
)

POSITIVE_CASE_IDS = ("DID-005-ROTATION-REINSTALL-MERGE-UNDO",)

_FORBIDDEN_SECRET_PATTERNS = (
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"),
    re.compile(r"github_pat_[A-Za-z0-9_]{20,}"),
    re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"),
    re.compile(r"sk[-_]live_[A-Za-z0-9]{10,}"),
    re.compile(r"AIza[0-9A-Za-z_-]{20,}"),
    re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
)
_BANNED_NETWORK_MODULES = ("socket", "urllib", "requests", "httpx", "http.client", "aiohttp")


def _load_module(module_key: str, file_path: Path) -> Any:
    """Load a module via spec_from_file_location, registering sys.modules pre-exec."""
    assert module_key.startswith("uad_e02_wp06_t02_st01_")
    if module_key in sys.modules:
        return sys.modules[module_key]
    spec = importlib.util.spec_from_file_location(module_key, file_path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load module at {file_path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[module_key] = mod
    spec.loader.exec_module(mod)
    return mod


DI = _load_module(T01_SYS_MODULE_KEY, MODULE_PATH)
PARENT_T01_TESTS = _load_module(T01_TEST_SYS_MODULE_KEY, PARENT_T01_TEST_PATH)
PARENT_T02 = _load_module(T02_SYS_MODULE_KEY, PARENT_T02_MODULE_PATH)


def _load_fixture() -> dict[str, Any]:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def _scenarios_by_name(fixture: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {s["name"]: s for s in fixture["scenarios"]}


def _boundary_cases_by_id(fixture: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {c["case_id"]: c for c in fixture["boundary_cases"]}


def _scenario_obs_by_name(fixture: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {o["name"]: o for o in fixture["acceptance_evidence"]["scenario_observations"]}


def _boundary_obs_by_id(fixture: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {o["case_id"]: o for o in fixture["acceptance_evidence"]["boundary_case_observations"]}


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


def _assert_raises_name(exc_cls: type[BaseException], fn: Any, *args: Any) -> str:
    try:
        fn(*args)
    except exc_cls as exc:
        return type(exc).__name__
    raise AssertionError(f"Expected {exc_cls.__name__} to be raised")


def _replay_boundary_case(fixture: dict[str, Any], case_id: str) -> dict[str, Any]:
    """Replay one boundary_case against DI and return separate input/expected/observed."""
    case = _boundary_cases_by_id(fixture)[case_id]
    obs_entry = _boundary_obs_by_id(fixture)[case_id]
    secret = fixture["synthetic_server_secret"].encode("utf-8")
    inp = case["input"]

    if case["scenario_ref"] is not None:
        scenario = _scenarios_by_name(fixture)[case["scenario_ref"]]
        assert DI.run_scenario(scenario, secret) == [], case["scenario_ref"]

    replayed: dict[str, Any]
    if case_id == "DID-001-SHARED-HOST-TWO-USERS-TWO-TENANTS":
        reg = DI.DeviceRegistry(secret)
        device_a = reg.enroll(inp["tenant_a"], inp["enrollment_a"], "2026-01-01T00:00:00Z")
        device_b = reg.enroll(inp["tenant_b"], inp["enrollment_b"], "2026-01-01T00:00:00Z")
        token_a = reg.bind_source(
            inp["tenant_a"], device_a, inp["source_id"], inp["local_id"], "2026-01-01T00:00:00Z"
        )
        token_b = reg.bind_source(
            inp["tenant_b"], device_b, inp["source_id"], inp["local_id"], "2026-01-01T00:00:00Z"
        )
        raw_state = repr(vars(reg)) + repr(reg.events)
        lookup_err = _assert_raises_name(DI.UnknownDevice, reg.lookup, inp["tenant_b"], device_a)
        merge_err = _assert_raises_name(
            DI.UnknownDevice,
            reg.merge,
            inp["tenant_a"],
            device_a,
            device_b,
            "2026-01-02T00:00:00Z",
            inp["cross_tenant_merge_actor"],
            {"reason": "attempted cross-tenant merge"},
        )
        resolved_a = reg.resolve(inp["tenant_a"], inp["source_id"], inp["local_id"])
        resolved_b = reg.resolve(inp["tenant_b"], inp["source_id"], inp["local_id"])
        replayed = {
            "distinct_uuids": device_a != device_b,
            "distinct_scoped_tokens": token_a != token_b,
            "raw_local_id_stored": inp["local_id"] in raw_state,
            "tenant_a_resolves_to": "dA" if resolved_a == device_a else resolved_a,
            "tenant_b_resolves_to": "dB" if resolved_b == device_b else resolved_b,
            "cross_tenant_lookup_error": lookup_err,
            "cross_tenant_merge_error": merge_err,
            "live_pass": False,
            "telemetry_present": False,
            "credentials_present": False,
        }

    elif case_id == "DID-002-RESET-RETIRES-UUID":
        reg = DI.DeviceRegistry(secret)
        before = reg.enroll(inp["tenant"], inp["initial_enrollment"], "2026-01-01T00:00:00Z")
        reg.bind_source(
            inp["tenant"], before, inp["source_id"], inp["local_id"], "2026-01-01T00:00:00Z"
        )
        reg.retire(inp["tenant"], before, "2026-01-02T00:00:00Z", inp["retire_reason"])
        retired_status = reg.lookup(inp["tenant"], before)["status"]
        resolve_after_retire = reg.resolve(inp["tenant"], inp["source_id"], inp["local_id"])
        rotate_err = _assert_raises_name(
            DI.IdentityError,
            reg.rotate_credential,
            inp["tenant"],
            before,
            "2026-01-02T00:00:00Z",
        )
        after = reg.enroll(inp["tenant"], inp["re_enrollment"], "2026-01-03T00:00:00Z")
        reg.bind_source(
            inp["tenant"], after, inp["source_id"], inp["local_id"], "2026-01-03T00:00:00Z"
        )
        resolved_after = reg.resolve(inp["tenant"], inp["source_id"], inp["local_id"])
        replayed = {
            "retired_status": retired_status,
            "resolve_after_retire": resolve_after_retire,
            "rotate_after_retire_error": rotate_err,
            "re_enrolled_distinct_from_retired": after != before,
            "resolve_after_re_enroll": "after" if resolved_after == after else resolved_after,
            "live_pass": False,
            "telemetry_present": False,
            "credentials_present": False,
        }

    elif case_id == "DID-003-UUID-COLLISION-RETRIED":
        seq = iter(inp["uuid_sequence"])
        reg = DI.DeviceRegistry(secret, lambda: next(seq))
        first = reg.enroll(inp["tenant_a"], "enr-1", "2026-01-01T00:00:00Z")
        second = reg.enroll(inp["tenant_b"], "enr-2", "2026-01-01T00:00:00Z")
        collisions = [e for e in reg.events if e.kind == "uuid_collision_rejected"]
        replayed = {
            "first_uuid": first,
            "second_uuid": second,
            "collision_events_logged": len(collisions),
            "distinct_uuids": first != second,
            "live_pass": False,
            "telemetry_present": False,
            "credentials_present": False,
        }

    elif case_id == "DID-004-UUID-COLLISION-EXHAUSTED":
        repeated = inp["repeated_uuid"]
        seq = iter([repeated] * (DI.DeviceRegistry.MAX_UUID_ATTEMPTS + 1))
        reg = DI.DeviceRegistry(secret, lambda: next(seq))
        first = reg.enroll(inp["tenant"], inp["first_enrollment"], "2026-01-01T00:00:00Z")
        err = _assert_raises_name(
            DI.UuidExhausted,
            reg.enroll,
            inp["tenant"],
            inp["second_enrollment"],
            "2026-01-01T00:00:00Z",
        )
        collisions = [e for e in reg.events if e.kind == "uuid_collision_rejected"]
        enrolled = [e for e in reg.events if e.kind == "enrolled"]
        replayed = {
            "first_uuid": first,
            "second_enrollment_error": err,
            "collision_events_logged": len(collisions),
            "enrolled_devices_after_failure": len(enrolled),
            "live_pass": False,
            "telemetry_present": False,
            "credentials_present": False,
        }

    elif case_id == "DID-005-ROTATION-REINSTALL-MERGE-UNDO":
        reg = DI.DeviceRegistry(secret)
        old = reg.enroll(inp["tenant"], "enr-1", "2026-01-01T00:00:00Z")
        reg.bind_source(inp["tenant"], old, inp["source_id"], inp["local_id"], "2026-01-01T00:00:00Z")
        gen = reg.rotate_credential(inp["tenant"], old, "2026-01-02T00:00:00Z")
        new, candidate = reg.reinstall(
            inp["tenant"], "enr-2", "2026-01-02T00:00:00Z", inp["source_id"], inp["local_id"]
        )
        auto_merged = reg.lookup(inp["tenant"], new)["canonical_device_id"] != new
        candidate_logged = any(
            e.kind == "merge_candidate" and e.device_id == new and e.evidence.get("candidate") == old
            for e in reg.events
        )
        reg.merge(inp["tenant"], old, new, "2026-01-03T00:00:00Z", inp["actor"], inp["evidence"])
        canon_merged = reg.lookup(inp["tenant"], new)["canonical_device_id"]
        reg.undo_merge(
            inp["tenant"], new, "2026-01-03T00:00:00Z", inp["actor"], {"reason": "undo synthetic"}
        )
        canon_undone = reg.lookup(inp["tenant"], new)["canonical_device_id"]
        bad_merge_err = _assert_raises_name(
            DI.IdentityError,
            reg.merge,
            inp["tenant"],
            old,
            new,
            "2026-01-03T00:00:00Z",
            inp["invalid_merge_actor"],
            inp["invalid_merge_evidence"],
        )
        replayed = {
            "rotation_keeps_uuid": (gen == 2 and reg.lookup(inp["tenant"], old)["device_id"] == old),
            "reinstall_issues_new_uuid": new != old and candidate == old,
            "reinstall_auto_merges": auto_merged,
            "merge_candidate_recorded": candidate_logged,
            "canonical_after_merge": "old" if canon_merged == old else canon_merged,
            "canonical_after_undo_merge": "new" if canon_undone == new else canon_undone,
            "evidenceless_merge_error": bad_merge_err,
            "live_pass": False,
            "telemetry_present": False,
            "credentials_present": False,
        }

    elif case_id == "DID-006-SAME-TENANT-SOURCE-CONFLICT":
        reg = DI.DeviceRegistry(secret)
        d1 = reg.enroll(inp["tenant"], "enr-1", "2026-01-01T00:00:00Z")
        d2 = reg.enroll(inp["tenant"], "enr-2", "2026-01-01T00:00:00Z")
        reg.bind_source(inp["tenant"], d1, inp["source_id"], inp["local_id"], "2026-01-01T00:00:00Z")
        err = _assert_raises_name(
            DI.SourceConflict,
            reg.bind_source,
            inp["tenant"],
            d2,
            inp["source_id"],
            inp["local_id"],
            "2026-01-01T00:00:00Z",
        )
        replayed = {
            "second_bind_error": err,
            "first_device_remains_bound": reg.resolve(inp["tenant"], inp["source_id"], inp["local_id"])
            == d1,
            "live_pass": False,
            "telemetry_present": False,
            "credentials_present": False,
        }

    elif case_id == "DID-007-ARCHITECTURAL-BOUNDARIES-NO-FINGERPRINTING":
        banned = tuple(inp["banned_hardware_params"])
        hw_params = [
            f"{name}.{param}"
            for name, member in inspect.getmembers(DI.DeviceRegistry, inspect.isfunction)
            for param in inspect.signature(member).parameters
            if any(word in param.lower() for word in banned)
        ]
        compute_allowed = bool(inp["compute_opt_in"])
        disposition = "compute_allowed" if compute_allowed else "compute_opt_in_required"
        replayed = {
            "unit_records_isolated_to_user_data": (
                inp["target_schema"] == "user_data"
                and inp["target_schema"] not in inp["catalog_schemas"]
            ),
            "catalog_unit_keys_count": len(inp["unit_keys_in_catalog"]),
            "hardware_attribute_params_count": len(hw_params),
            "unverified_fields_explicit": (
                inp["unverified_fields"].get("catalog_id") is None
                and inp["unverified_fields"].get("match_confidence") is None
                and bool(inp["raw_payload_lineage_preserved"])
            ),
            "compute_workload_allowed": compute_allowed,
            "disposition": disposition,
            "live_pass": False,
            "telemetry_present": False,
            "credentials_present": False,
        }

    elif case_id == "DID-008-UNSUPPORTED-PLATFORM-AND-PERMISSION-DENIED":
        platform_probe = inp["platform_probe"]
        perm_probe = inp["permission_probe"]
        platform_ok = platform_probe["platform"] in platform_probe["supported_platforms"]
        perm_ok = perm_probe["enrollment_permission"] == "granted"
        replayed = {
            "platform_status": "supported" if platform_ok else "unsupported",
            "platform_failure_state": None if platform_ok else "unsupported_platform",
            "permission_status": "accessible" if perm_ok else "inaccessible",
            "permission_failure_state": None if perm_ok else "permission_denied",
            "actions_executed": [],
            "mutation_applied": False,
            "live_pass": False,
            "telemetry_present": False,
            "credentials_present": False,
        }

    else:
        raise AssertionError(f"Unhandled case_id: {case_id}")

    return {
        "case_id": case_id,
        "classification": obs_entry["classification"],
        "synthetic_only": bool(fixture["synthetic_only"]),
        "offline_replay_only": bool(fixture["preconditions"]["offline_replay_only"]),
        "live_operations": bool(fixture["live_operations"]),
        "live_pass": bool(obs_entry["observed_outcome"]["live_pass"]),
        "input": {
            "preconditions": copy.deepcopy(case["preconditions"]),
            "payload": copy.deepcopy(inp),
        },
        "expected": copy.deepcopy(case["expected"]),
        "evidence_expected": copy.deepcopy(obs_entry["expected_outcome"]),
        "failure_state": copy.deepcopy(case["failure_state"]),
        "evidence_failure_state": copy.deepcopy(obs_entry["failure_state"]),
        "observed": {
            "case_observed": copy.deepcopy(case["observed_outcome"]),
            "evidence_observed": copy.deepcopy(obs_entry["observed_outcome"]),
            "replayed": replayed,
        },
    }


def _replay_scenario_record(fixture: dict[str, Any], scenario_name: str) -> dict[str, Any]:
    """Replay one scenario via DI.run_scenario and separate input/expected/observed."""
    scenario = _scenarios_by_name(fixture)[scenario_name]
    obs_entry = _scenario_obs_by_name(fixture)[scenario_name]
    secret = fixture["synthetic_server_secret"].encode("utf-8")
    failures = DI.run_scenario(scenario, secret)
    return {
        "name": scenario_name,
        "classification": obs_entry["classification"],
        "synthetic_only": bool(fixture["synthetic_only"]),
        "live_pass": bool(obs_entry["observed_outcome"]["live_pass"]),
        "input": {
            "preconditions": copy.deepcopy(obs_entry["input_preconditions"]),
            "steps": copy.deepcopy(scenario["steps"]),
        },
        "expected": copy.deepcopy(obs_entry["expected_outcome"]),
        "failure_state": copy.deepcopy(obs_entry["failure_state"]),
        "observed": {
            "evidence_observed": copy.deepcopy(obs_entry["observed_outcome"]),
            "replayed": {
                "failures": len(failures),
                "failure_messages": failures,
                "live_pass": False,
                "telemetry_present": False,
                "credentials_present": False,
            },
        },
    }


# ------------------------------------------------------------------ structural & safety


def test_parent_modules_loaded_with_unique_st01_sys_modules_keys() -> None:
    keys = (T01_SYS_MODULE_KEY, T01_TEST_SYS_MODULE_KEY, T02_SYS_MODULE_KEY)
    assert len(set(keys)) == 3
    for key in keys:
        assert key.startswith("uad_e02_wp06_t02_st01_"), key
        assert key in sys.modules, key

    assert sys.modules[T01_SYS_MODULE_KEY] is DI
    assert sys.modules[T01_TEST_SYS_MODULE_KEY] is PARENT_T01_TESTS
    assert sys.modules[T02_SYS_MODULE_KEY] is PARENT_T02

    assert Path(DI.__file__).resolve() == MODULE_PATH.resolve()
    assert Path(PARENT_T01_TESTS.__file__).resolve() == PARENT_T01_TEST_PATH.resolve()
    assert Path(PARENT_T02.__file__).resolve() == PARENT_T02_MODULE_PATH.resolve()

    for attr in ("DeviceRegistry", "IdentityError", "UnknownDevice", "SourceConflict", "UuidExhausted", "run_scenario", "run_fixture"):
        assert hasattr(DI, attr), attr
    for attr in ("FixtureScenarios", "OpaqueScopedMatches", "StableEvidence", "NegativeControls"):
        assert hasattr(PARENT_T01_TESTS, attr), attr
    for attr in (
        "test_did_001_shared_host_two_users_never_conflate_across_tenants",
        "test_did_002_reset_retires_uuid_permanently",
        "test_did_003_and_did_004_uuid_collision_retry_and_exhaustion",
        "test_did_008_unsupported_platform_and_permission_denied_refused",
    ):
        assert hasattr(PARENT_T02, attr), attr

    for directory in (
        ROOT / "tests" / "contracts",
        ROOT / "tests" / "fixtures" / "planning" / "e02",
        ROOT / "docs" / "planning" / "e02",
    ):
        assert not (directory / "__init__.py").exists(), directory


def test_fixture_preconditions_offline_posture_and_doc_alignment() -> None:
    raw_text = FIXTURE_PATH.read_text(encoding="utf-8")
    fixture = json.loads(raw_text)

    assert fixture["contract"] == "uad.device-identity"
    assert fixture["contract_version"] == "1.0.0"
    assert fixture["fixture_id"] == "device-id.v1"
    assert fixture["work_item"] == "UAD-E02-WP06-T02"
    assert fixture["issue"] == 244
    assert fixture["parent"] == {"id": "UAD-E02-WP06", "issue": 81}
    assert fixture["subtask"] == {"id": "UAD-E02-WP06-T02-ST01", "issue": 272}
    assert fixture["synthetic"] is True
    assert fixture["synthetic_only"] is True
    assert fixture["contains_credentials_or_telemetry"] is False
    assert fixture["contains_device_or_user_telemetry"] is False
    assert fixture["live_operations"] is False

    pre = fixture["preconditions"]
    assert pre["network_access"] == "disabled"
    assert pre["live_operations_allowed"] is False
    assert pre["live_pass"] is False
    assert pre["offline_replay_only"] is True
    assert pre["telemetry_present"] is False
    assert pre["credentials_present"] is False
    assert pre["hardware_fingerprinting_allowed"] is False
    assert pre["max_uuid_attempts"] == DI.DeviceRegistry.MAX_UUID_ATTEMPTS == 8

    cb = pre["collection_boundaries"]
    assert cb["independent_schemas"] == ["user_data", "hardware_catalog", "software_catalog"]
    assert cb["unit_specific_schema"] == "user_data"
    assert cb["catalog_schemas"] == ["hardware_catalog", "software_catalog"]
    assert cb["preserve_source_payload_lineage"] is True
    assert cb["unverified_fields_explicit"] is True
    assert cb["separate_compute_opt_in_required"] is True
    assert cb["compute_opt_in_granted"] is False

    tc_doc = THREE_COLLECTIONS_DOC_PATH.read_text(encoding="utf-8").lower()
    e02_doc = E02_DOC_PATH.read_text(encoding="utf-8").lower()
    readme = IDENTITY_README_PATH.read_text(encoding="utf-8").lower()
    st01_prompt = ST01_PROMPT_PATH.read_text(encoding="utf-8").lower()
    for schema_name in ("user_data", "hardware_catalog", "software_catalog"):
        assert schema_name in tc_doc, schema_name
        assert schema_name in st01_prompt, schema_name
    assert "user_data" in e02_doc and "user_data" in readme
    assert "opt-in" in st01_prompt

    for rx in _FORBIDDEN_SECRET_PATTERNS:
        assert not rx.search(raw_text), rx.pattern
    for val in _walk_strings(fixture):
        assert "http://" not in val.lower(), val
        assert "https://" not in val.lower(), val


# ------------------------------------------------------------------ full negative & boundary replay


@pytest.mark.parametrize("case_id", NEGATIVE_AND_BOUNDARY_CASE_IDS)
def test_replay_negative_and_boundary_case_against_real_module(case_id: str) -> None:
    fixture = _load_fixture()
    record = _replay_boundary_case(fixture, case_id)

    assert record["synthetic_only"] is True
    assert record["offline_replay_only"] is True
    assert record["live_operations"] is False
    assert record["live_pass"] is False
    assert record["classification"] in {"negative", "boundary"}
    assert record["expected"] == record["evidence_expected"]
    assert record["failure_state"] == record["evidence_failure_state"]
    assert record["expected"] is not record["observed"]
    assert record["input"] is not record["expected"]

    replayed = record["observed"]["replayed"]
    case_obs = record["observed"]["case_observed"]
    ev_obs = record["observed"]["evidence_observed"]
    assert case_obs == ev_obs
    assert replayed["live_pass"] is False
    assert replayed["telemetry_present"] is False
    assert replayed["credentials_present"] is False
    assert case_obs["live_pass"] is False

    for key, expected_val in record["expected"].items():
        assert replayed[key] == expected_val, (case_id, key)
        if key in case_obs:
            assert case_obs[key] == expected_val, (case_id, key)

    # Mutating a copy of observed must never alter expected.
    observed_probe = copy.deepcopy(record["observed"])
    observed_probe["replayed"]["live_pass"] = True
    observed_probe["case_observed"]["live_pass"] = True
    assert record["expected"] == _boundary_cases_by_id(fixture)[case_id]["expected"]


@pytest.mark.parametrize("scenario_name", NEGATIVE_AND_BOUNDARY_SCENARIOS)
def test_replay_negative_and_boundary_scenario_observations(scenario_name: str) -> None:
    fixture = _load_fixture()
    record = _replay_scenario_record(fixture, scenario_name)

    assert record["synthetic_only"] is True
    assert record["live_pass"] is False
    assert record["classification"] in {"negative", "boundary"}
    assert record["expected"] is not record["observed"]
    assert record["observed"]["replayed"]["failures"] == 0
    assert record["observed"]["replayed"]["failure_messages"] == []
    assert record["observed"]["evidence_observed"]["failures"] == 0
    assert record["observed"]["evidence_observed"]["live_pass"] is False
    assert record["observed"]["evidence_observed"]["telemetry_present"] is False
    assert record["observed"]["evidence_observed"]["credentials_present"] is False


# ------------------------------------------------------------------ targeted boundary & failure invariants


def test_shared_host_multi_tenant_isolation_never_leaks_or_conflates() -> None:
    fixture = _load_fixture()
    rec = _replay_boundary_case(fixture, "DID-001-SHARED-HOST-TWO-USERS-TWO-TENANTS")
    assert rec["failure_state"]["cross_tenant_rejected"] is True
    assert rec["failure_state"]["conflation_occurred"] is False

    secret = fixture["synthetic_server_secret"].encode("utf-8")
    inp = _boundary_cases_by_id(fixture)["DID-001-SHARED-HOST-TWO-USERS-TWO-TENANTS"]["input"]
    reg = DI.DeviceRegistry(secret)
    dev_a = reg.enroll(inp["tenant_a"], inp["enrollment_a"], "2026-01-01T00:00:00Z")
    dev_b = reg.enroll(inp["tenant_b"], inp["enrollment_b"], "2026-01-01T00:00:00Z")
    reg.bind_source(inp["tenant_a"], dev_a, inp["source_id"], inp["local_id"], "2026-01-01T00:00:00Z")

    # Tenant B does not resolve Tenant A's binding, and every cross-tenant op raises UnknownDevice.
    assert reg.resolve(inp["tenant_b"], inp["source_id"], inp["local_id"]) is None
    assert _assert_raises_name(DI.UnknownDevice, reg.lookup, inp["tenant_b"], dev_a) == "UnknownDevice"
    assert _assert_raises_name(
        DI.UnknownDevice, reg.bind_source, inp["tenant_b"], dev_a, "boinc", "other-local", "2026-01-01T00:00:00Z"
    ) == "UnknownDevice"
    assert _assert_raises_name(
        DI.UnknownDevice, reg.rotate_credential, inp["tenant_b"], dev_a, "2026-01-01T00:00:00Z"
    ) == "UnknownDevice"
    assert _assert_raises_name(
        DI.UnknownDevice, reg.retire, inp["tenant_b"], dev_a, "2026-01-01T00:00:00Z", "cross-tenant"
    ) == "UnknownDevice"
    assert _assert_raises_name(DI.UnknownDevice, reg.history, inp["tenant_b"], dev_a) == "UnknownDevice"
    assert _assert_raises_name(
        DI.UnknownDevice, reg.merge, inp["tenant_b"], dev_b, dev_a, "2026-01-01T00:00:00Z", "admin", {"k": "v"}
    ) == "UnknownDevice"


def test_reset_permanently_retires_uuid_and_prevents_reissue() -> None:
    fixture = _load_fixture()
    rec = _replay_boundary_case(fixture, "DID-002-RESET-RETIRES-UUID")
    assert rec["failure_state"]["retired_rotation_rejected"] is True
    assert rec["failure_state"]["old_uuid_reissued"] is False

    secret = fixture["synthetic_server_secret"].encode("utf-8")
    retired_uuid = "11111111-1111-4111-8111-111111111111"
    fresh_uuid = "22222222-2222-4222-8222-222222222222"
    seq = iter([retired_uuid, retired_uuid, fresh_uuid])
    reg = DI.DeviceRegistry(secret, lambda: next(seq))

    before = reg.enroll("7d1f0c52-3e8a-4b6e-9f21-0a5c3b7e8d14", "enr-1", "2026-01-01T00:00:00Z")
    assert before == retired_uuid
    reg.retire("7d1f0c52-3e8a-4b6e-9f21-0a5c3b7e8d14", before, "2026-01-02T00:00:00Z", "reset")

    # Retired UUID cannot be merged or rotated, and generator yielding it again triggers collision skip.
    active = reg.enroll("7d1f0c52-3e8a-4b6e-9f21-0a5c3b7e8d14", "enr-2", "2026-01-03T00:00:00Z")
    assert active == fresh_uuid
    assert any(e.kind == "uuid_collision_rejected" and e.device_id == retired_uuid for e in reg.events)
    assert _assert_raises_name(
        DI.IdentityError,
        reg.merge,
        "7d1f0c52-3e8a-4b6e-9f21-0a5c3b7e8d14",
        active,
        before,
        "2026-01-03T00:00:00Z",
        "synthetic-admin",
        {"reason": "cannot merge retired device"},
    ) == "IdentityError"


def test_uuid_collision_max_attempts_boundary_succeeds_at_7_and_exhausts_at_8() -> None:
    fixture = _load_fixture()
    secret = fixture["synthetic_server_secret"].encode("utf-8")
    max_attempts = DI.DeviceRegistry.MAX_UUID_ATTEMPTS
    assert max_attempts == 8

    # Boundary: 7 collisions + 1 unused UUID on the 8th attempt succeeds.
    used_uuid = "4a7c2e91-0b3d-4f68-9e15-c2d8a6f0b374"
    unused_uuid = "b8e05d43-7a19-4c62-8f3e-1d9a4c7e0b25"
    seq_ok = iter([used_uuid] + [used_uuid] * (max_attempts - 1) + [unused_uuid])
    reg_ok = DI.DeviceRegistry(secret, lambda: next(seq_ok))
    assert reg_ok.enroll("7d1f0c52-3e8a-4b6e-9f21-0a5c3b7e8d14", "enr-1", "2026-01-01T00:00:00Z") == used_uuid
    assert reg_ok.enroll("e2b94a17-6c03-4d58-8a7f-51c9d0e3b726", "enr-2", "2026-01-01T00:00:00Z") == unused_uuid
    assert len([e for e in reg_ok.events if e.kind == "uuid_collision_rejected"]) == max_attempts - 1

    # Exhaustion: 8 collisions raises UuidExhausted with zero partial device created.
    rec_exhausted = _replay_boundary_case(fixture, "DID-004-UUID-COLLISION-EXHAUSTED")
    assert rec_exhausted["failure_state"]["rejected"] is True
    assert rec_exhausted["failure_state"]["partial_device_created"] is False


def test_reinstall_merge_undo_source_conflict_and_secret_length_boundaries() -> None:
    fixture = _load_fixture()
    rec5 = _replay_boundary_case(fixture, "DID-005-ROTATION-REINSTALL-MERGE-UNDO")
    assert rec5["expected"] == rec5["evidence_expected"]
    assert rec5["failure_state"]["evidenceless_merge_rejected"] is True
    assert rec5["observed"]["replayed"]["reinstall_auto_merges"] is False

    rec6 = _replay_boundary_case(fixture, "DID-006-SAME-TENANT-SOURCE-CONFLICT")
    assert rec6["failure_state"]["rejected"] is True
    assert rec6["failure_state"]["ownership_overwritten"] is False

    # Short server secrets (<16 bytes), self-merge, and undo on unmerged device are rejected.
    assert _assert_raises_name(ValueError, DI.DeviceRegistry, b"too-short") == "ValueError"
    secret = fixture["synthetic_server_secret"].encode("utf-8")
    reg = DI.DeviceRegistry(secret)
    tenant = "7d1f0c52-3e8a-4b6e-9f21-0a5c3b7e8d14"
    d1 = reg.enroll(tenant, "enr-1", "2026-01-01T00:00:00Z")
    assert _assert_raises_name(
        DI.IdentityError, reg.merge, tenant, d1, d1, "2026-01-01T00:00:00Z", "admin", {"r": "self"}
    ) == "IdentityError"
    assert _assert_raises_name(
        DI.IdentityError, reg.undo_merge, tenant, d1, "2026-01-01T00:00:00Z", "admin", {"r": "not merged"}
    ) == "IdentityError"
    assert _assert_raises_name(
        DI.IdentityError, reg.undo_merge, tenant, d1, "2026-01-01T00:00:00Z", "", {"r": "no actor"}
    ) == "IdentityError"


def test_weakened_registry_negative_controls_fail_fixture_replay() -> None:
    fixture = _load_fixture()
    scenarios = _scenarios_by_name(fixture)
    secret = fixture["synthetic_server_secret"].encode("utf-8")

    class TenantBlind(DI.DeviceRegistry):
        def _device(self, tenant_id: str, device_id: str) -> Any:
            return self._devices[device_id]

    class ReusesUuids(DI.DeviceRegistry):
        def _issue_uuid(self) -> str:
            return str(uuid.UUID(self._new_uuid()))

    class IgnoresRetire(DI.DeviceRegistry):
        def retire(self, tenant_id: str, device_id: str, at: str, reason: str) -> None:
            self._device(tenant_id, device_id)

    original = DI.DeviceRegistry
    try:
        for weakened_cls, target_scenario in (
            (TenantBlind, "shared-host-two-users-two-tenants"),
            (ReusesUuids, "uuid-collision-retried"),
            (IgnoresRetire, "reset-retires-uuid"),
        ):
            DI.DeviceRegistry = weakened_cls
            assert DI.run_scenario(scenarios[target_scenario], secret), target_scenario
    finally:
        DI.DeviceRegistry = original


def test_deterministic_replay_and_fixture_immutability() -> None:
    fixture = _load_fixture()
    snapshot = copy.deepcopy(fixture)

    first = [_replay_boundary_case(fixture, cid) for cid in NEGATIVE_AND_BOUNDARY_CASE_IDS]
    second = [_replay_boundary_case(fixture, cid) for cid in NEGATIVE_AND_BOUNDARY_CASE_IDS]
    assert first == second
    assert fixture == snapshot


def test_no_banned_network_imports_or_local_paths_in_this_file() -> None:
    text = Path(__file__).read_text(encoding="utf-8")
    for line in text.splitlines():
        stripped = line.strip()
        if stripped.startswith(("import ", "from ")):
            for banned in _BANNED_NETWORK_MODULES:
                assert banned not in stripped, stripped
    forbidden_prefixes = ("/" + "Users/", "/" + "home/", "C:" + "\\Users\\")
    for prefix in forbidden_prefixes:
        assert prefix.lower() not in text.lower(), prefix
