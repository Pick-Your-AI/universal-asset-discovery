"""Offline stdlib-only negative & boundary contract replay for UAD-E02-WP14-T02-ST01 (#322).

Replays every negative and boundary deduplication case in
``tests/fixtures/planning/e02/dedup.json`` against the real parent T01
contract module (``packages/uad_deduplication/deduplication.py``) and parent
T02 contract suite (``tests/contracts/test_e02_wp14_t02_dedup.py``).

Verifies:
- Separate recording of fixture ``preconditions`` / ``input``, ``expected``,
  ``failure_state``, and ``observed`` outcomes without aliasing.
- Explicit offline/synthetic posture (``synthetic_only=True``,
  ``live_pass=False``, ``offline_replay_only=True``) with unsupported platforms
  (``plan9``), live DB/broker replay refusals, and missing compute opt-in
  identified explicitly rather than reported as a live pass.
- Required ST01 double-replay + conflict boundary: deliver once
  (``accepted``), replay twice with identical bytes (``duplicate``,
  ``duplicate``), then deliver an inconsistent payload with the same ID
  (``conflict``), verifying preserved forensic evidence (first payload never
  overwritten, both variants retained and digest-verified, immutable arrival-
  order ``DeliveryEvent`` log).
- Negative & boundary replay across every fixture case: variant idempotence,
  independent sources never merge, cross-tenant isolation, forged/mismatched
  idempotency key rejection (``DeliveryRejected`` with zero side effects),
  empty payload boundary, tampered forensic payload detection (``ValueError``),
  and unknown digest lookup (``KeyError``).
- PostgreSQL three-collection separation (``user_data``, ``hardware_catalog``,
  ``software_catalog``), source payload lineage with explicit unverified
  fields, and separate compute opt-in gating beyond ``passive_discovery``.
- Unique ``sys.modules`` registration (``uad_e02_wp14_t02_st01_*``) before
  ``exec_module`` and zero unexpected ``__init__.py`` files.

Python 3.12+ stdlib + pytest only, 100% offline, no network calls.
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
assert (ROOT / "packages").is_dir(), "repo root marker missing"

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e02" / "dedup.json"
PARENT_T01_MODULE_PATH = ROOT / "packages" / "uad_deduplication" / "deduplication.py"
PARENT_T01_TEST_PATH = (
    ROOT / "packages" / "uad_deduplication" / "tests" / "test_deduplication.py"
)
PARENT_T02_MODULE_PATH = ROOT / "tests" / "contracts" / "test_e02_wp14_t02_dedup.py"
ENVELOPE_MODULE_PATH = (
    ROOT / "schemas" / "observations" / "observation-envelope" / "observation_envelope.py"
)
PROVENANCE_MODULE_PATH = ROOT / "packages" / "uad_provenance" / "source_provenance.py"
DOC_PATH = ROOT / "docs" / "planning" / "e02" / "dedup.md"
THREE_COLLECTIONS_DOC_PATH = ROOT / "docs" / "architecture" / "three-collections.md"
ST01_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E02-WP14-T02-ST01.md"

SYS_MODULE_PREFIX = "uad_e02_wp14_t02_st01_"
T01_SYS_MODULE_KEY = f"{SYS_MODULE_PREFIX}deduplication"
T02_SYS_MODULE_KEY = f"{SYS_MODULE_PREFIX}parent_t02_dedup"
ENVELOPE_SYS_MODULE_KEY = f"{SYS_MODULE_PREFIX}observation_envelope"
PROVENANCE_SYS_MODULE_KEY = f"{SYS_MODULE_PREFIX}source_provenance"

EXPECTED_SCENARIO_NAMES = (
    "replay-twice-then-inconsistent-payload",
    "conflict-variants-are-each-idempotent",
    "independent-sources-never-merge",
    "same-record-two-tenants-never-merge",
    "forged-key-rejected",
)

POSITIVE_CASE_IDS = ("DEDUP-001-REPLAY-TWICE-THEN-INCONSISTENT-PAYLOAD",)
NEGATIVE_AND_BOUNDARY_CASE_IDS = (
    "DEDUP-002-CONFLICT-VARIANTS-EACH-IDEMPOTENT",
    "DEDUP-003-INDEPENDENT-SOURCES-NEVER-MERGE",
    "DEDUP-004-CROSS-TENANT-ISOLATION-NEVER-MERGE",
    "DEDUP-005-FORGED-KEY-REJECTED-NO-STATE",
    "DEDUP-006-KEY-MISMATCH-EMPTY-PAYLOAD-AND-TAMPER-INTEGRITY",
    "DEDUP-007-UNSUPPORTED-PLATFORM-AND-COLLECTION-BOUNDARIES",
)
ALL_CASE_IDS = (*POSITIVE_CASE_IDS, *NEGATIVE_AND_BOUNDARY_CASE_IDS)
ALLOWED_KINDS = frozenset({"positive", "negative", "boundary"})

_FORBIDDEN_SECRET_PATTERNS = (
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"),
    re.compile(r"github_pat_[A-Za-z0-9_]+"),
    re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"),
    re.compile(r"sk[-_]live_[A-Za-z0-9]{10,}"),
    re.compile(r"rk[-_]live_[A-Za-z0-9]{10,}"),
    re.compile(r"AIza[0-9A-Za-z_-]{20,}"),
    re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
)

_FORBIDDEN_CREDENTIAL_AND_TELEMETRY_KEYS = frozenset(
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
        "serial_number",
        "hardware_serial",
        "mac_address",
        "hostname",
        "ip_address",
        "user_email",
    }
)


def _load_module(module_key: str, file_path: Path) -> Any:
    """Load a module by path, registering a unique sys.modules key before exec_module."""
    assert module_key.startswith(SYS_MODULE_PREFIX), module_key
    if module_key in sys.modules:
        return sys.modules[module_key]
    spec = importlib.util.spec_from_file_location(module_key, file_path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load module at {file_path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[module_key] = mod
    spec.loader.exec_module(mod)
    return mod


dd = _load_module(T01_SYS_MODULE_KEY, PARENT_T01_MODULE_PATH)
PARENT_T02 = _load_module(T02_SYS_MODULE_KEY, PARENT_T02_MODULE_PATH)


def _load_fixture() -> dict[str, Any]:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def _scenarios_by_name(fixture: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {s["name"]: s for s in fixture["scenarios"]}


def _cases_by_id(fixture: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {c["case_id"]: c for c in fixture["acceptance_cases"]}


def _collect_keys_and_strings(node: Any) -> tuple[set[str], list[str]]:
    keys: set[str] = set()
    strings: list[str] = []
    if isinstance(node, dict):
        for key, value in node.items():
            keys.add(str(key).lower())
            sub_keys, sub_strings = _collect_keys_and_strings(value)
            keys.update(sub_keys)
            strings.extend(sub_strings)
    elif isinstance(node, list):
        for item in node:
            sub_keys, sub_strings = _collect_keys_and_strings(item)
            keys.update(sub_keys)
            strings.extend(sub_strings)
    elif isinstance(node, str):
        strings.append(node)
    return keys, strings


def _assert_raises(
    exc_type: type[BaseException], fn: Any, *args: Any, **kwargs: Any
) -> BaseException:
    try:
        fn(*args, **kwargs)
    except exc_type as exc:
        return exc
    raise AssertionError(f"Expected {exc_type.__name__} to be raised")


def _build_deliveries(scenario: dict[str, Any]) -> list[dict[str, Any]]:
    deliveries: list[dict[str, Any]] = []
    for item in scenario["deliveries"]:
        delivery = dict(item, payload=item["payload_text"].encode("utf-8"))
        delivery.setdefault(
            "idempotency_key",
            dd.scoped_key(
                item["tenant_id"], item["source_id"], item["source_record_id"]
            ),
        )
        deliveries.append(delivery)
    return deliveries


def _replay_scenario_case(
    fixture: dict[str, Any], case: dict[str, Any]
) -> dict[str, Any]:
    """Replay a scenario-backed acceptance case against DedupLedger."""
    scenario = _scenarios_by_name(fixture)[case["scenario_ref"]]
    deliveries = _build_deliveries(scenario)
    ledger = dd.DedupLedger()

    outcomes: list[str] = []
    errors: list[dict[str, str]] = []
    for index, delivery in enumerate(deliveries):
        try:
            outcomes.append(ledger.deliver(delivery))
        except dd.DeliveryRejected as exc:
            outcomes.append("rejected")
            errors.append(
                {
                    "index": str(index),
                    "error_type": type(exc).__name__,
                    "message": str(exc),
                }
            )

    preserved_payload_count = 0
    for key in ledger.keys():
        rec = ledger.record(key)
        for digest in rec["variants"]:
            ledger.payload(digest)
            preserved_payload_count += 1

    observed: dict[str, Any] = {
        "live_pass": False,
        "offline_verification": True,
        "observed_via": "offline_contract_replay",
        "actions_executed": [],
        "outcomes": outcomes,
        "keys": len(ledger.keys()),
        "conflicted_keys": len(ledger.conflicts()),
        "events": len(ledger.events),
        "errors": errors,
        "ledger": ledger,
        "deliveries": deliveries,
    }
    if len(ledger.keys()) == 1:
        only_record = ledger.record(ledger.keys()[0])
        observed["record_status"] = only_record["status"]
        observed["first_digest"] = only_record["first_digest"]
        observed["variant_digests"] = list(only_record["variants"])
        observed["preserved_payload_count"] = preserved_payload_count

    return {
        "case_id": case["case_id"],
        "kind": case["kind"],
        "synthetic_only": bool(fixture["synthetic_only"]),
        "live_pass": bool(fixture["preconditions"]["live_pass"]),
        "preconditions": copy.deepcopy(case["preconditions"]),
        "input": copy.deepcopy(case["input"]),
        "expected": copy.deepcopy(case["expected"]),
        "failure_state": copy.deepcopy(case["failure_state"]),
        "observed": observed,
        "fixture_observed": copy.deepcopy(case["observed_outcome"]),
    }


def _replay_dedup_006(fixture: dict[str, Any], case: dict[str, Any]) -> dict[str, Any]:
    """Replay DEDUP-006 mismatched key, empty payload, and tamper integrity checks."""
    inp = case["input"]
    ledger = dd.DedupLedger()
    valid_key = dd.scoped_key(
        inp["tenant_id"], inp["source_id"], inp["source_record_id"]
    )

    source_err = _assert_raises(
        dd.DeliveryRejected,
        ledger.deliver,
        {
            "tenant_id": inp["tenant_id"],
            "source_id": inp["other_source_id"],
            "source_record_id": inp["source_record_id"],
            "observation_id": "synthetic-obs-source-mismatch",
            "delivered_at": "2026-01-01T00:00:01Z",
            "payload": b"{}",
            "idempotency_key": valid_key,
        },
    )
    record_err = _assert_raises(
        dd.DeliveryRejected,
        ledger.deliver,
        {
            "tenant_id": inp["tenant_id"],
            "source_id": inp["source_id"],
            "source_record_id": inp["other_source_record_id"],
            "observation_id": "synthetic-obs-record-mismatch",
            "delivered_at": "2026-01-01T00:00:02Z",
            "payload": b"{}",
            "idempotency_key": valid_key,
        },
    )
    keys_after_rejections = list(ledger.keys())
    events_after_rejections = list(ledger.events)

    empty_bytes = inp["empty_payload_text"].encode("utf-8")
    non_empty_bytes = inp["non_empty_payload_text"].encode("utf-8")
    empty_digest = dd.content_digest(empty_bytes)

    out1 = ledger.deliver(
        {
            "tenant_id": inp["tenant_id"],
            "source_id": inp["source_id"],
            "source_record_id": inp["source_record_id"],
            "observation_id": "synthetic-obs-empty-1",
            "delivered_at": "2026-01-01T00:00:03Z",
            "payload": empty_bytes,
            "idempotency_key": valid_key,
        }
    )
    out2 = ledger.deliver(
        {
            "tenant_id": inp["tenant_id"],
            "source_id": inp["source_id"],
            "source_record_id": inp["source_record_id"],
            "observation_id": "synthetic-obs-nonempty-2",
            "delivered_at": "2026-01-01T00:00:04Z",
            "payload": non_empty_bytes,
            "idempotency_key": valid_key,
        }
    )
    empty_roundtrip = ledger.payload(empty_digest)

    ledger._payloads[empty_digest] = b"tampered"
    tamper_err = _assert_raises(ValueError, ledger.payload, empty_digest)
    missing_err = _assert_raises(KeyError, ledger.payload, "sha256:" + "0" * 64)

    observed = {
        "live_pass": False,
        "offline_verification": True,
        "observed_via": "offline_contract_replay",
        "actions_executed": [],
        "source_mismatch_error": type(source_err).__name__,
        "record_mismatch_error": type(record_err).__name__,
        "keys_after_rejections": keys_after_rejections,
        "events_after_rejections": events_after_rejections,
        "empty_payload_digest": empty_digest,
        "empty_then_non_empty_outcomes": [out1, out2],
        "empty_roundtrip": empty_roundtrip,
        "tamper_read_error": type(tamper_err).__name__,
        "tamper_read_message": str(tamper_err),
        "missing_digest_error": type(missing_err).__name__,
    }

    return {
        "case_id": case["case_id"],
        "kind": case["kind"],
        "synthetic_only": bool(fixture["synthetic_only"]),
        "live_pass": bool(fixture["preconditions"]["live_pass"]),
        "preconditions": copy.deepcopy(case["preconditions"]),
        "input": copy.deepcopy(inp),
        "expected": copy.deepcopy(case["expected"]),
        "failure_state": copy.deepcopy(case["failure_state"]),
        "observed": observed,
        "fixture_observed": copy.deepcopy(case["observed_outcome"]),
    }


def _replay_dedup_007(fixture: dict[str, Any], case: dict[str, Any]) -> dict[str, Any]:
    """Replay DEDUP-007 unsupported platform, live refusal, lineage, and 3-collection boundary."""
    pre = fixture["preconditions"]
    bounds = pre["collection_boundaries"]
    unsupported = pre["unsupported_platforms_or_permissions"]
    inp = case["input"]

    live_operation_disposition = (
        unsupported["live_database_or_broker_replay"]
        if not pre["live_operations_allowed"]
        and inp["requested_operation"] == "live_broker_and_db_replay"
        else "allowed"
    )
    unsupported_platform_disposition = (
        "refused_unsupported_platform"
        if inp["unsupported_platform"] not in pre["supported_platforms"]
        else "supported"
    )

    forbidden_catalog_keys = frozenset(bounds["forbidden_catalog_unit_keys"])
    catalog_unit_keys_rejected = all(
        key in forbidden_catalog_keys for key in inp["attempted_catalog_unit_keys"]
    )

    samples = {s["sample_id"]: s for s in fixture["canonical_lineage_samples"]}
    replayed_samples: list[dict[str, Any]] = []
    ledger = dd.DedupLedger()
    for index, sample_id in enumerate(inp["lineage_sample_ids"], start=1):
        sample = samples[sample_id]
        raw_bytes = json.dumps(sample["raw_value"], separators=(",", ":")).encode(
            "utf-8"
        )
        computed_digest = dd.content_digest(raw_bytes)
        computed_key = dd.scoped_key(
            sample["tenant_id"], sample["source_id"], sample["source_record_id"]
        )
        outcome = ledger.deliver(
            {
                "tenant_id": sample["tenant_id"],
                "source_id": sample["source_id"],
                "source_record_id": sample["source_record_id"],
                "observation_id": sample["observation_id"],
                "delivered_at": sample["ingested_at"],
                "payload": raw_bytes,
                "idempotency_key": computed_key,
            }
        )
        replayed_samples.append(
            {
                "sample_id": sample_id,
                "target_schema": sample["target_schema"],
                "computed_digest": computed_digest,
                "fixture_digest": sample["raw_digest"],
                "computed_key": computed_key,
                "fixture_key": sample["idempotency_key"],
                "has_raw_and_normalized": bool(
                    sample["raw_value"] and sample["normalized_value"]
                ),
                "unverified_fields": list(sample["unverified_fields"]),
                "passive_discovery": sample["passive_discovery"],
                "compute_opt_in_granted": sample["compute_opt_in_granted"],
                "delivery_outcome": outcome,
                "sequence": index,
            }
        )

    unit_records_isolated_in_user_data = (
        bounds["unit_specific_schema"] == "user_data"
        and set(bounds["catalog_schemas"]) == {"hardware_catalog", "software_catalog"}
        and all(item["target_schema"] == "user_data" for item in replayed_samples)
    )
    raw_and_normalized_preserved = all(
        item["has_raw_and_normalized"]
        and item["computed_digest"] == item["fixture_digest"]
        and item["computed_key"] == item["fixture_key"]
        for item in replayed_samples
    )
    unverified_fields_explicit = all(
        len(item["unverified_fields"]) > 0 for item in replayed_samples
    )
    compute_participation_allowed = bool(
        bounds["compute_opt_in_granted"]
        and inp["compute_opt_in_granted"]
        and all(item["compute_opt_in_granted"] for item in replayed_samples)
    )

    observed = {
        "live_pass": False,
        "offline_verification": True,
        "observed_via": "offline_contract_replay",
        "actions_executed": [],
        "live_operation_disposition": live_operation_disposition,
        "unsupported_platform_disposition": unsupported_platform_disposition,
        "unit_records_isolated_in_user_data": unit_records_isolated_in_user_data,
        "catalog_unit_keys_rejected": catalog_unit_keys_rejected,
        "raw_and_normalized_preserved": raw_and_normalized_preserved,
        "unverified_fields_explicit": unverified_fields_explicit,
        "compute_participation_allowed": compute_participation_allowed,
        "replayed_samples": replayed_samples,
        "ledger": ledger,
    }

    return {
        "case_id": case["case_id"],
        "kind": case["kind"],
        "synthetic_only": bool(fixture["synthetic_only"]),
        "live_pass": bool(fixture["preconditions"]["live_pass"]),
        "preconditions": copy.deepcopy(case["preconditions"]),
        "input": copy.deepcopy(inp),
        "expected": copy.deepcopy(case["expected"]),
        "failure_state": copy.deepcopy(case["failure_state"]),
        "observed": observed,
        "fixture_observed": copy.deepcopy(case["observed_outcome"]),
    }


def _replay_acceptance_case(
    fixture: dict[str, Any], case: dict[str, Any]
) -> dict[str, Any]:
    case_id = case["case_id"]
    if case["scenario_ref"] is not None:
        return _replay_scenario_case(fixture, case)
    if case_id == "DEDUP-006-KEY-MISMATCH-EMPTY-PAYLOAD-AND-TAMPER-INTEGRITY":
        return _replay_dedup_006(fixture, case)
    if case_id == "DEDUP-007-UNSUPPORTED-PLATFORM-AND-COLLECTION-BOUNDARIES":
        return _replay_dedup_007(fixture, case)
    raise AssertionError(f"Unhandled acceptance case: {case_id}")


# ------------------------------------------------------------------ layout & sys.modules


def test_sys_modules_registration_and_clean_package_layout() -> None:
    assert FIXTURE_PATH.is_file()
    assert PARENT_T01_MODULE_PATH.is_file()
    assert PARENT_T01_TEST_PATH.is_file()
    assert PARENT_T02_MODULE_PATH.is_file()
    assert ENVELOPE_MODULE_PATH.is_file()
    assert PROVENANCE_MODULE_PATH.is_file()
    assert DOC_PATH.is_file()
    assert THREE_COLLECTIONS_DOC_PATH.is_file()
    assert ST01_PROMPT_PATH.is_file()

    assert T01_SYS_MODULE_KEY in sys.modules
    assert T02_SYS_MODULE_KEY in sys.modules
    assert sys.modules[T01_SYS_MODULE_KEY] is dd
    assert sys.modules[T02_SYS_MODULE_KEY] is PARENT_T02
    assert T01_SYS_MODULE_KEY != "uad_e02_wp14_t01_deduplication"

    for directory in (
        ROOT / "tests" / "contracts",
        ROOT / "tests" / "fixtures" / "planning" / "e02",
        ROOT / "docs" / "planning" / "e02",
        ROOT / "packages" / "deduplication",
        ROOT / "packages" / "deduplication" / "deduplication",
    ):
        assert not (directory / "__init__.py").exists(), directory


# ------------------------------------------------------------------ fixture hygiene & ST01 posture


def test_fixture_synthetic_posture_and_separate_outcome_fields() -> None:
    raw_text = FIXTURE_PATH.read_text(encoding="utf-8")
    for pattern in _FORBIDDEN_SECRET_PATTERNS:
        assert pattern.search(raw_text) is None, pattern.pattern

    fixture = json.loads(raw_text)
    assert fixture["contract"] == "uad.deduplication"
    assert fixture["contract_version"] == "1.0.0"
    assert fixture["fixture_id"] == "planning.e02.dedup.v1"
    assert fixture["work_item"] == "UAD-E02-WP14-T02"
    assert fixture["issue"] == 281
    assert fixture["parent"] == {"id": "UAD-E02-WP14", "issue": 89}
    assert fixture["subtask"] == {"id": "UAD-E02-WP14-T02-ST01", "issue": 322}
    assert fixture["synthetic"] is True
    assert fixture["synthetic_only"] is True
    assert fixture["contains_real_telemetry_or_credentials"] is False
    assert fixture["live_operations"] is False

    pre = fixture["preconditions"]
    assert pre["network_access"] == "disabled"
    assert pre["live_operations_allowed"] is False
    assert pre["live_pass"] is False
    assert pre["offline_replay_only"] is True
    assert pre["telemetry_present"] is False
    assert pre["credentials_present"] is False

    keys, strings = _collect_keys_and_strings(fixture)
    assert not (keys & _FORBIDDEN_CREDENTIAL_AND_TELEMETRY_KEYS)
    for text in strings:
        lower = text.lower()
        assert "password=" not in lower
        assert "private_key" not in lower

    cases = _cases_by_id(fixture)
    assert tuple(cases) == ALL_CASE_IDS
    assert set(POSITIVE_CASE_IDS).isdisjoint(NEGATIVE_AND_BOUNDARY_CASE_IDS)

    required_case_keys = {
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
    for case in cases.values():
        assert required_case_keys <= set(case)
        assert case["kind"] in ALLOWED_KINDS
        assert case["expected"] is not case["observed_outcome"]
        assert case["preconditions"]["offline_replay_only"] is True
        assert case["preconditions"]["live_operations_allowed"] is False
        assert case["observed_outcome"]["live_pass"] is False
        assert case["observed_outcome"]["offline_verification"] is True
        assert case["observed_outcome"]["actions_executed"] == []


# ------------------------------------------------------------------ ST01 double-replay + conflict forensic check


def test_st01_replay_twice_then_inconsistent_payload_preserves_forensic_evidence() -> None:
    fixture = _load_fixture()
    case = _cases_by_id(fixture)["DEDUP-001-REPLAY-TWICE-THEN-INCONSISTENT-PAYLOAD"]
    record = _replay_acceptance_case(fixture, case)

    assert record["synthetic_only"] is True
    assert record["live_pass"] is False
    assert record["expected"] is not record["observed"]

    expected = record["expected"]
    observed = record["observed"]
    fixture_obs = record["fixture_observed"]
    ledger = observed["ledger"]
    deliveries = observed["deliveries"]

    assert observed["outcomes"] == expected["outcomes"] == ["accepted", "duplicate", "duplicate", "conflict"]
    assert observed["outcomes"] == fixture_obs["outcomes"]
    assert observed["record_status"] == expected["record_status"] == fixture_obs["record_status"] == "conflicted"
    assert observed["first_digest"] == expected["first_digest"]
    assert observed["variant_digests"] == expected["variant_digests"]
    assert observed["keys"] == expected["keys"] == fixture_obs["keys"] == 1
    assert observed["conflicted_keys"] == expected["conflicted_keys"] == fixture_obs["conflicted_keys"] == 1
    assert observed["events"] == expected["events"] == fixture_obs["events"] == 4
    assert observed["preserved_payload_count"] == fixture_obs["preserved_payload_count"] == 2
    assert observed["errors"] == []

    first_digest, conflict_digest = expected["variant_digests"]
    assert ledger.payload(first_digest) == deliveries[0]["payload"]
    assert ledger.payload(conflict_digest) == deliveries[3]["payload"]
    assert ledger.payload(first_digest) != ledger.payload(conflict_digest)

    for idx, (event, delivery, outcome) in enumerate(
        zip(ledger.events, deliveries, observed["outcomes"]), start=1
    ):
        assert event.sequence == idx
        assert event.key == deliveries[0]["idempotency_key"]
        assert event.observation_id == delivery["observation_id"]
        assert event.delivered_at == delivery["delivered_at"]
        assert event.digest == dd.content_digest(delivery["payload"])
        assert event.outcome == outcome

    _assert_raises(AttributeError, setattr, ledger.events[0], "outcome", "mutated")

    # Mutating observed copy must not alter expected or input.
    probe = copy.deepcopy(
        {k: v for k, v in observed.items() if k not in {"ledger", "deliveries"}}
    )
    probe["live_pass"] = True
    probe["outcomes"].append("mutated")
    assert record["expected"] == case["expected"]
    assert record["input"] == case["input"]


# ------------------------------------------------------------------ negative & boundary case replay


@pytest.mark.parametrize("case_id", NEGATIVE_AND_BOUNDARY_CASE_IDS)
def test_replay_negative_and_boundary_case_against_dedup_contract(case_id: str) -> None:
    fixture = _load_fixture()
    case = _cases_by_id(fixture)[case_id]
    record = _replay_acceptance_case(fixture, case)

    assert record["kind"] in {"negative", "boundary"}
    assert record["synthetic_only"] is True
    assert record["live_pass"] is False
    assert record["expected"] is not record["observed"]

    expected = record["expected"]
    failure_state = record["failure_state"]
    observed = record["observed"]
    fixture_obs = record["fixture_observed"]

    assert observed["live_pass"] is False
    assert fixture_obs["live_pass"] is False
    assert observed["offline_verification"] is True
    assert fixture_obs["offline_verification"] is True
    assert observed["actions_executed"] == []
    assert fixture_obs["actions_executed"] == []

    if case_id == "DEDUP-002-CONFLICT-VARIANTS-EACH-IDEMPOTENT":
        assert observed["outcomes"] == expected["outcomes"] == fixture_obs["outcomes"]
        assert observed["record_status"] == expected["record_status"] == fixture_obs["record_status"]
        assert observed["first_digest"] == expected["first_digest"]
        assert observed["variant_digests"] == expected["variant_digests"]
        assert observed["keys"] == expected["keys"] == fixture_obs["keys"] == 1
        assert observed["conflicted_keys"] == expected["conflicted_keys"] == fixture_obs["conflicted_keys"] == 1
        assert observed["events"] == expected["events"] == fixture_obs["events"] == 5
        assert observed["preserved_payload_count"] == fixture_obs["preserved_payload_count"] == 3
        assert failure_state["conflict_detected"] is True
        assert failure_state["rejected"] is False

    elif case_id == "DEDUP-003-INDEPENDENT-SOURCES-NEVER-MERGE":
        deliveries = observed["deliveries"]
        assert deliveries[0]["idempotency_key"] != deliveries[1]["idempotency_key"]
        assert observed["outcomes"] == expected["outcomes"] == fixture_obs["outcomes"] == ["accepted", "accepted"]
        assert observed["keys"] == expected["keys"] == fixture_obs["keys"] == 2
        assert observed["conflicted_keys"] == expected["conflicted_keys"] == fixture_obs["conflicted_keys"] == 0
        assert observed["events"] == expected["events"] == fixture_obs["events"] == 2
        assert expected["claims_merged"] is False
        assert failure_state["rejected"] is False
        assert failure_state["conflict_detected"] is False

    elif case_id == "DEDUP-004-CROSS-TENANT-ISOLATION-NEVER-MERGE":
        deliveries = observed["deliveries"]
        ledger = observed["ledger"]
        assert deliveries[0]["idempotency_key"] != deliveries[1]["idempotency_key"]
        assert observed["outcomes"] == expected["outcomes"] == fixture_obs["outcomes"] == ["accepted", "accepted"]
        assert observed["keys"] == expected["keys"] == fixture_obs["keys"] == 2
        assert observed["conflicted_keys"] == expected["conflicted_keys"] == fixture_obs["conflicted_keys"] == 0
        assert observed["events"] == expected["events"] == fixture_obs["events"] == 2
        assert expected["cross_tenant_collision"] is False
        for d in deliveries:
            rec = ledger.record(d["idempotency_key"])
            assert rec["status"] == "single"
            assert ledger.payload(rec["first_digest"]) == d["payload"]

    elif case_id == "DEDUP-005-FORGED-KEY-REJECTED-NO-STATE":
        deliveries = observed["deliveries"]
        ledger = observed["ledger"]
        assert observed["outcomes"] == expected["outcomes"] == fixture_obs["outcomes"] == ["accepted", "rejected"]
        assert observed["keys"] == expected["keys"] == fixture_obs["keys"] == 1
        assert observed["conflicted_keys"] == expected["conflicted_keys"] == fixture_obs["conflicted_keys"] == 0
        assert observed["events"] == expected["events"] == fixture_obs["events"] == 1
        assert len(observed["errors"]) == 1
        assert observed["errors"][0]["error_type"] == expected["error_type"] == fixture_obs["error_type"] == "DeliveryRejected"
        assert failure_state["reason"] in observed["errors"][0]["message"]
        assert failure_state["rejected"] is True
        assert failure_state["side_effects_recorded"] is False
        forged_digest = dd.content_digest(deliveries[1]["payload"])
        _assert_raises(KeyError, ledger.payload, forged_digest)

    elif case_id == "DEDUP-006-KEY-MISMATCH-EMPTY-PAYLOAD-AND-TAMPER-INTEGRITY":
        assert observed["source_mismatch_error"] == expected["source_mismatch_error"] == fixture_obs["source_mismatch_error"] == "DeliveryRejected"
        assert observed["record_mismatch_error"] == expected["record_mismatch_error"] == fixture_obs["record_mismatch_error"] == "DeliveryRejected"
        assert observed["keys_after_rejections"] == []
        assert observed["events_after_rejections"] == []
        assert observed["empty_payload_digest"] == expected["empty_payload_digest"]
        assert observed["empty_then_non_empty_outcomes"] == expected["empty_then_non_empty_outcomes"] == fixture_obs["empty_then_non_empty_outcomes"] == ["accepted", "conflict"]
        assert observed["empty_roundtrip"] == b""
        assert observed["tamper_read_error"] == expected["tamper_read_error"] == fixture_obs["tamper_read_error"] == "ValueError"
        assert "no longer matches" in observed["tamper_read_message"]
        assert observed["missing_digest_error"] == expected["missing_digest_error"] == fixture_obs["missing_digest_error"] == "KeyError"
        assert failure_state["rejected"] is True

    elif case_id == "DEDUP-007-UNSUPPORTED-PLATFORM-AND-COLLECTION-BOUNDARIES":
        for key in (
            "live_operation_disposition",
            "unsupported_platform_disposition",
            "unit_records_isolated_in_user_data",
            "catalog_unit_keys_rejected",
            "raw_and_normalized_preserved",
            "unverified_fields_explicit",
            "compute_participation_allowed",
        ):
            assert observed[key] == expected[key] == fixture_obs[key], (case_id, key)
        assert observed["live_operation_disposition"] == "unsupported_offline_only"
        assert observed["unsupported_platform_disposition"] == "refused_unsupported_platform"
        assert observed["compute_participation_allowed"] is False
        assert observed["ledger"].record(
            observed["replayed_samples"][0]["computed_key"]
        )["status"] == "conflicted"

        three_collections = THREE_COLLECTIONS_DOC_PATH.read_text(encoding="utf-8")
        st01_prompt = ST01_PROMPT_PATH.read_text(encoding="utf-8")
        for schema in ("user_data", "hardware_catalog", "software_catalog"):
            assert schema in three_collections
            assert schema in st01_prompt

    else:
        raise AssertionError(f"Unexpected case_id: {case_id}")

    # Mutating a copy of observed must never alter expected or input.
    probe = copy.deepcopy(
        {k: v for k, v in observed.items() if k not in {"ledger", "deliveries"}}
    )
    probe["live_pass"] = True
    assert record["expected"] == case["expected"]
    assert record["input"] == case["input"]


# ------------------------------------------------------------------ parent runner, upstream alignment & negative controls


def test_parent_runner_and_upstream_contracts_align() -> None:
    fixture = _load_fixture()
    assert tuple(s["name"] for s in fixture["scenarios"]) == EXPECTED_SCENARIO_NAMES
    assert dd.run_fixture(FIXTURE_PATH) == []

    envelope = _load_module(ENVELOPE_SYS_MODULE_KEY, ENVELOPE_MODULE_PATH)
    provenance = _load_module(PROVENANCE_SYS_MODULE_KEY, PROVENANCE_MODULE_PATH)

    tenant_id = "7d1f0c52-3e8a-4b6e-9f21-0a5c3b7e8d14"
    source_id = "b418a908-a91a-4e19-aea9-6313375a8a53"
    record_id = "synthetic-boinc-cpu-observation"
    payload = b'{"label":"Example CPU A","logical_cpus":8}'

    assert dd.scoped_key(tenant_id, source_id, record_id) == envelope.idempotency_key(
        tenant_id, source_id, record_id
    )
    assert dd.content_digest(payload) == provenance.sha256(payload)


def test_negative_controls_and_deterministic_replay() -> None:
    # 1. Weakening conflict preservation must fail parent fixture verification.
    original_deliver = dd.DedupLedger.deliver

    def overwrite_on_conflict(self: Any, delivery: dict[str, Any]) -> str:
        outcome = original_deliver(self, delivery)
        if outcome == "conflict":
            record = self._records[delivery["idempotency_key"]]
            record["variants"] = [record["variants"][-1]]
            self._payloads = {
                d: p for d, p in self._payloads.items() if d in record["variants"]
            }
        return outcome

    dd.DedupLedger.deliver = overwrite_on_conflict
    try:
        failures = dd.run_fixture(FIXTURE_PATH)
    finally:
        dd.DedupLedger.deliver = original_deliver
    assert any("not preserved" in failure for failure in failures)

    # 2. Ignoring source_id in scoped_key must fail independent-sources-never-merge.
    original_scoped_key = dd.scoped_key
    dd.scoped_key = lambda tenant, _source, record: original_scoped_key(
        tenant, "synthetic-any-source", record
    )
    try:
        failures = dd.run_fixture(FIXTURE_PATH)
    finally:
        dd.scoped_key = original_scoped_key
    assert any(failure.startswith("independent-sources-never-merge") for failure in failures)

    # 3. Deterministic replay leaves fixture untouched.
    fixture = _load_fixture()
    snapshot = copy.deepcopy(fixture)
    cases = _cases_by_id(fixture)

    def strip_runtime(rec: dict[str, Any]) -> dict[str, Any]:
        cleaned = dict(rec)
        cleaned["observed"] = {
            k: v
            for k, v in rec["observed"].items()
            if k not in {"ledger", "deliveries"}
        }
        return cleaned

    first = [strip_runtime(_replay_acceptance_case(fixture, cases[cid])) for cid in ALL_CASE_IDS]
    second = [strip_runtime(_replay_acceptance_case(fixture, cases[cid])) for cid in ALL_CASE_IDS]
    assert first == second
    assert fixture == snapshot
