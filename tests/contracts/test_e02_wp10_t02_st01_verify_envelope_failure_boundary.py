"""Offline stdlib-only failure and boundary contract replay tests for UAD-E02-WP10-T02-ST01 (#276).

Replays every negative and boundary observation-envelope case in
``tests/fixtures/planning/e02/envelope.json`` against the real contract module
(``schemas/observations/observation-envelope/observation_envelope.py``), JSON
schemas (``schemas/observations/observation-envelope/envelope.schema.json`` and
``schemas/observations/v1.json``), and parent T02 contract test suite
(``tests/contracts/test_e02_wp10_t02_envelope.py``).

Verifies:
- Separate recording and replay parity for fixture ``input_preconditions``,
  ``expected_outcome``, ``failure_state``, and ``observed_outcome`` with
  ``synthetic_only=True``, ``live_pass=False``, ``telemetry_present=False``,
  ``credentials_present=False``, and ``not_a_live_pass=True``.
- Out-of-order arrival ordering by ``(observed_at, ingested_at)`` without
  mutating input envelopes or inventing missing timestamps (``observed_at=null``
  remains ``null`` in ``unordered`` in arrival order; absent ``observed_at`` is
  rejected).
- Oversized ``raw_ref`` (above 16 MiB) and oversized inline ``raw_value``
  (above 64 KiB) refusals versus exact boundary acceptance, plus raw-lineage
  exclusivity (``raw_value`` xor ``raw_ref``) and ``raw-store://`` scheme checks.
- Clock coherence (``synchronized`` vs ``unsynchronized`` vs ``missing``),
  RFC 3339 offset enforcement, ``schema_version=2.0.0`` enforcement,
  ``catalog_id=null -> match_confidence=null``, tenant-qualified idempotency
  keys, and conflict reporting without overwrite.
- Explicit identification of unsupported platforms/permissions and architectural
  constraints (three collections, ``user_data`` unit isolation, preserved raw
  lineage, explicit unverified fields, separate compute opt-in), never counted
  as a live pass.

Python 3.12+ stdlib + pytest only; 100% offline; zero ``__init__.py``.
"""

from __future__ import annotations

import copy
import importlib.util
import json
import re
import socket
import subprocess
import sys
import unittest.mock
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing (off-by-one?)"

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e02" / "envelope.json"
PARENT_T01_MODULE_PATH = (
    ROOT / "schemas" / "observations" / "observation-envelope" / "observation_envelope.py"
)
PARENT_T02_MODULE_PATH = ROOT / "tests" / "contracts" / "test_e02_wp10_t02_envelope.py"
SCHEMA_PATH = ROOT / "schemas" / "observations" / "observation-envelope" / "envelope.schema.json"
V1_SCHEMA_PATH = ROOT / "schemas" / "observations" / "v1.json"
PLANNING_DOC_PATH = ROOT / "docs" / "planning" / "e02" / "envelope.md"
THREE_COLLECTIONS_DOC_PATH = ROOT / "docs" / "architecture" / "three-collections.md"
T02_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E02-WP10-T02.md"
ST01_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E02-WP10-T02-ST01.md"

T01_SYS_MODULE_KEY = "uad_e02_wp10_t02_st01_parent_t01_observation_envelope"
T02_SYS_MODULE_KEY = "uad_e02_wp10_t02_st01_parent_t02_envelope"

NEGATIVE_CASE_IDS = (
    "ENV-006-OVERSIZED-RAW-REF-REJECTED",
    "ENV-008-RAW-REF-NOT-RAW-STORE",
    "ENV-009-RAW-VALUE-AND-RAW-REF-CONFLICT",
    "ENV-010-NEITHER-RAW-VALUE-NOR-RAW-REF",
    "ENV-011-OBSERVED-AT-ABSENT-REJECTED",
    "ENV-012-MISSING-TIME-CLAIMS-SYNCHRONIZED",
    "ENV-013-CLOCK-MISSING-WITH-OBSERVED-AT",
    "ENV-014-SYNCHRONIZED-CLOCK-AFTER-INGEST",
    "ENV-015-TIME-WITHOUT-OFFSET",
    "ENV-016-IDEMPOTENCY-KEY-OTHER-TENANT",
    "ENV-017-CONFIDENCE-WITHOUT-CATALOG-MATCH",
    "ENV-018-V1-SCHEMA-VERSION-REJECTED",
)

BOUNDARY_CASE_IDS = (
    "ENV-003-MISSING-OBSERVED-AT-KEPT-NULL",
    "ENV-004-DEVICE-CLOCK-AHEAD-UNSYNCHRONIZED",
    "ENV-007-RAW-REF-EXACT-MAX-LIMIT",
    "ENV-019-OUT-OF-ORDER-ARRIVAL-RETRY-AND-CONFLICT",
    "ENV-020-MULTIPLE-MISSING-TIMESTAMPS-ARRIVAL-ORDER",
    "ENV-021-UNSUPPORTED-PLATFORM-OFFLINE-NO-LIVE-PASS",
)

ALL_NEGATIVE_AND_BOUNDARY_CASE_IDS = NEGATIVE_CASE_IDS + BOUNDARY_CASE_IDS

_FORBIDDEN_SECRET_PATTERNS = (
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"),
    re.compile(r"github_pat_[A-Za-z0-9_]{20,}"),
    re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"),
    re.compile(r"sk[-_]live_[A-Za-z0-9]{10,}"),
    re.compile(r"rk[-_]live_[A-Za-z0-9]{10,}"),
    re.compile(r"AIza[0-9A-Za-z_-]{20,}"),
    re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
)

_FORBIDDEN_CREDENTIAL_KEYS = frozenset(
    {
        "password",
        "passwd",
        "secret",
        "access_token",
        "auth_token",
        "refresh_token",
        "client_secret",
        "api_key",
        "private_key",
    }
)


def _load_module(module_key: str, file_path: Path) -> Any:
    """Load a module via spec_from_file_location with sys.modules registered pre-exec."""
    assert module_key.startswith("uad_e02_wp10_t02_st01_")
    existing = sys.modules.get(module_key)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(module_key, file_path)
    assert spec is not None and spec.loader is not None, f"cannot load {file_path}"
    mod = importlib.util.module_from_spec(spec)
    sys.modules[module_key] = mod
    spec.loader.exec_module(mod)
    return mod


PARENT_T01 = _load_module(T01_SYS_MODULE_KEY, PARENT_T01_MODULE_PATH)
PARENT_T02 = _load_module(T02_SYS_MODULE_KEY, PARENT_T02_MODULE_PATH)

FIXTURE: dict[str, Any] = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
OBSERVATIONS_BY_ID: dict[str, dict[str, Any]] = {
    obs["case_id"]: obs for obs in FIXTURE["case_observations"]
}
NEGATIVE_AND_BOUNDARY_OBSERVATIONS: list[dict[str, Any]] = [
    obs
    for obs in FIXTURE["case_observations"]
    if obs["classification"] in ("negative", "boundary")
]


def _offline_guard() -> Any:
    """Block socket connections and subprocess execution during offline replay."""

    class _Guard:
        def __enter__(self) -> None:
            self._sock_patch = unittest.mock.patch.object(
                socket,
                "create_connection",
                side_effect=AssertionError("offline contract test: network access forbidden"),
            )
            self._subproc_patch = unittest.mock.patch.object(
                subprocess,
                "run",
                side_effect=AssertionError("offline contract test: subprocess forbidden"),
            )
            self._sock_patch.__enter__()
            self._subproc_patch.__enter__()

        def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
            self._subproc_patch.__exit__(exc_type, exc, tb)
            self._sock_patch.__exit__(exc_type, exc, tb)

    return _Guard()


def _walk_keys_and_strings(node: Any) -> tuple[list[str], list[str]]:
    keys: list[str] = []
    strings: list[str] = []
    if isinstance(node, dict):
        for key, value in node.items():
            keys.append(str(key))
            sub_k, sub_s = _walk_keys_and_strings(value)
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


def _resolve_target(fixture: dict[str, Any], obs: dict[str, Any]) -> tuple[str, dict[str, Any]]:
    target_type = obs["target_type"]
    target_name = obs["target_name"]
    if target_type == "case":
        mapping = {c["name"]: c for c in fixture["cases"]}
        return target_type, mapping[target_name]
    if target_type == "boundary_case":
        mapping = {c["name"]: c for c in fixture["boundary_cases"]}
        return target_type, mapping[target_name]
    if target_type == "batch":
        mapping = {b["name"]: b for b in fixture["batches"]}
        return target_type, mapping[target_name]
    if target_type == "boundary_batch":
        mapping = {b["name"]: b for b in fixture["boundary_batches"]}
        return target_type, mapping[target_name]
    raise AssertionError(f"Unknown target_type: {target_type!r}")


def _replay_observation_offline(
    fixture: dict[str, Any], obs: dict[str, Any]
) -> dict[str, Any]:
    """Replay one case_observation entry against PARENT_T01 with input immutability checks."""
    target_type, target = _resolve_target(fixture, obs)
    before = copy.deepcopy(target)

    with _offline_guard():
        if target_type in ("case", "boundary_case"):
            envelope = copy.deepcopy(target["envelope"])
            errors = PARENT_T01.validate(envelope)
            assert envelope == target["envelope"]
            replayed: dict[str, Any] = {
                "target_type": target_type,
                "accepted": errors == [],
                "errors": errors,
                "expect": target["expect"],
                "expect_error": target.get("expect_error"),
                "observed_at": envelope.get("observed_at"),
                "observed_at_key_present": "observed_at" in envelope,
                "catalog_id": envelope.get("catalog_id"),
                "match_confidence": envelope.get("match_confidence"),
                "quality_state": envelope.get("quality", {}).get("state"),
                "has_raw_value": "raw_value" in envelope,
                "has_raw_ref": "raw_ref" in envelope,
                "live_pass": False,
            }
        else:
            arrival = copy.deepcopy(PARENT_T02._resolve_boundary_arrival(fixture, target))
            arrival_before = copy.deepcopy(arrival)
            ingest_result = PARENT_T01.ingest_batch(arrival)
            accepted_envs = [
                env for env in arrival if env["observation_id"] in ingest_result["accepted"]
            ]
            history_order, unordered = PARENT_T01.order_for_history(accepted_envs)
            assert arrival == arrival_before
            untimed_ids = [
                env["observation_id"] for env in accepted_envs if env["observed_at"] is None
            ]
            replayed = {
                "target_type": target_type,
                "history_order": history_order,
                "unordered": unordered,
                "duplicates": ingest_result["duplicates"],
                "conflicts": ingest_result["conflicts"],
                "rejected": ingest_result["rejected"],
                "times_invented": sum(
                    1
                    for env in accepted_envs
                    if env["observation_id"] in unordered and env["observed_at"] is not None
                ),
                "arrival_untimed_order": untimed_ids,
                "live_pass": False,
            }

    assert target == before

    return {
        "case_id": obs["case_id"],
        "classification": obs["classification"],
        "synthetic_only": bool(fixture["synthetic_only"]),
        "live_pass": bool(obs["observed_outcome"]["live_pass"]),
        "input_preconditions": copy.deepcopy(obs["input_preconditions"]),
        "expected": copy.deepcopy(obs["expected_outcome"]),
        "failure_state": copy.deepcopy(obs["failure_state"]),
        "observed": {
            "fixture_observed": copy.deepcopy(obs["observed_outcome"]),
            "replayed": replayed,
        },
    }


# ------------------------------------------------------------------ structural & safety


def test_unique_sys_modules_registration_and_no_contracts_init() -> None:
    """Modules register under unique uad_e02_wp10_t02_st01_* keys without __init__.py."""
    keys = (T01_SYS_MODULE_KEY, T02_SYS_MODULE_KEY)
    assert len(set(keys)) == len(keys)
    for key in keys:
        assert key.startswith("uad_e02_wp10_t02_st01_")
        assert key in sys.modules

    assert sys.modules[T01_SYS_MODULE_KEY] is PARENT_T01
    assert sys.modules[T02_SYS_MODULE_KEY] is PARENT_T02
    assert Path(PARENT_T01.__file__).resolve() == PARENT_T01_MODULE_PATH.resolve()
    assert Path(PARENT_T02.__file__).resolve() == PARENT_T02_MODULE_PATH.resolve()

    for attr in (
        "MAX_INLINE_RAW_BYTES",
        "MAX_RAW_REF_BYTES",
        "idempotency_key",
        "schema_errors",
        "semantic_errors",
        "validate",
        "ingest_batch",
        "order_for_history",
        "resolve_arrival",
        "run_fixture",
    ):
        assert hasattr(PARENT_T01, attr), f"missing T01 attribute: {attr}"

    for attr in (
        "_resolve_boundary_arrival",
        "test_all_boundary_cases_validate_as_declared",
        "test_architectural_constraints_and_st01_observation_ledger",
    ):
        assert hasattr(PARENT_T02, attr), f"missing T02 attribute: {attr}"

    for directory in (
        ROOT / "tests" / "contracts",
        ROOT / "tests" / "fixtures" / "planning" / "e02",
        ROOT / "docs" / "planning" / "e02",
        ROOT / "docs",
    ):
        if directory.exists():
            assert not (directory / "__init__.py").exists(), directory


def test_fixture_synthetic_only_non_live_and_architectural_constraints() -> None:
    """Fixture enforces synthetic_only=True, no secrets/telemetry, and E02 constraints."""
    for path in (
        FIXTURE_PATH,
        PARENT_T01_MODULE_PATH,
        PARENT_T02_MODULE_PATH,
        SCHEMA_PATH,
        V1_SCHEMA_PATH,
        PLANNING_DOC_PATH,
        THREE_COLLECTIONS_DOC_PATH,
        T02_PROMPT_PATH,
        ST01_PROMPT_PATH,
    ):
        assert path.is_file(), path

    raw_text = FIXTURE_PATH.read_text(encoding="utf-8")
    for pattern in _FORBIDDEN_SECRET_PATTERNS:
        assert not pattern.search(raw_text), pattern.pattern

    assert FIXTURE["contract"] == "uad.observation-envelope"
    assert FIXTURE["contract_version"] == "2.0.0"
    assert FIXTURE["work_item"] == "UAD-E02-WP10-T02"
    assert FIXTURE["subtask"] == "UAD-E02-WP10-T02-ST01"
    assert FIXTURE["synthetic"] is True
    assert FIXTURE["synthetic_only"] is True
    assert FIXTURE["contains_real_telemetry_or_credentials"] is False

    keys, strings = _walk_keys_and_strings(FIXTURE)
    assert {k.lower() for k in keys}.isdisjoint(_FORBIDDEN_CREDENTIAL_KEYS)
    assert any("synthetic" in s.lower() or "example" in s.lower() for s in strings)

    arch = FIXTURE["architectural_constraints"]
    assert arch["three_collections"] == ["user_data", "hardware_catalog", "software_catalog"]
    assert arch["unit_records_schema"] == "user_data"
    assert arch["hardware_catalog_unit_records"] is False
    assert arch["software_catalog_unit_records"] is False
    assert arch["source_payload_lineage_preserved"] is True
    assert arch["unverified_fields_explicit"] is True
    assert arch["passive_discovery_separate_compute_opt_in"] is True
    assert arch["compute_opt_in_granted"] is False
    assert arch["never_invent_missing_timestamps"] is True

    unsupported = FIXTURE["unsupported_platforms_or_permissions"]
    expected_unsupported = {
        "live_host_or_collector_ingestion": "unsupported_offline_synthetic_only",
        "live_raw_store_blob_access": "unsupported_offline_synthetic_only",
        "postgresql_storage_persistence": "unsupported_offline_in_memory_only",
        "unsupported_platform_collector": "unsupported_platform_metadata_only_no_live_pass",
        "compute_participation_without_separate_opt_in": "refused_requires_separate_opt_in",
        "cross_tenant_idempotency_replay": "isolated_distinct_tenant_prefix",
    }
    assert unsupported == expected_unsupported

    for envelope in (
        *(c["envelope"] for c in FIXTURE["cases"]),
        *(c["envelope"] for c in FIXTURE["boundary_cases"]),
    ):
        assert envelope["consent"]["purpose"] == "passive_discovery"

    st01_prompt = ST01_PROMPT_PATH.read_text(encoding="utf-8").lower()
    tc_doc = THREE_COLLECTIONS_DOC_PATH.read_text(encoding="utf-8").lower()
    for schema_name in ("user_data", "hardware_catalog", "software_catalog"):
        assert schema_name in st01_prompt
        assert schema_name in tc_doc


def test_negative_and_boundary_ledger_separates_input_expected_and_observed() -> None:
    """Every negative/boundary case records input, expected, failure_state, and observed separately."""
    assert len(FIXTURE["case_observations"]) == len(OBSERVATIONS_BY_ID) == 21
    discovered_ids = tuple(obs["case_id"] for obs in NEGATIVE_AND_BOUNDARY_OBSERVATIONS)
    assert set(discovered_ids) == set(ALL_NEGATIVE_AND_BOUNDARY_CASE_IDS)
    assert len(discovered_ids) == len(ALL_NEGATIVE_AND_BOUNDARY_CASE_IDS) == 18

    discovered_neg = tuple(
        obs["case_id"]
        for obs in FIXTURE["case_observations"]
        if obs["classification"] == "negative"
    )
    discovered_boundary = tuple(
        obs["case_id"]
        for obs in FIXTURE["case_observations"]
        if obs["classification"] == "boundary"
    )
    assert discovered_neg == NEGATIVE_CASE_IDS
    assert discovered_boundary == BOUNDARY_CASE_IDS

    for case_id in ALL_NEGATIVE_AND_BOUNDARY_CASE_IDS:
        obs = OBSERVATIONS_BY_ID[case_id]
        pre = obs["input_preconditions"]
        expected = obs["expected_outcome"]
        failure = obs["failure_state"]
        observed = obs["observed_outcome"]

        assert isinstance(pre, dict) and pre["offline_replay_only"] is True, case_id
        assert isinstance(expected, dict) and expected, case_id
        assert isinstance(failure, dict) and failure["not_a_live_pass"] is True, case_id
        assert isinstance(observed, dict) and observed, case_id

        assert pre is not expected, case_id
        assert expected is not observed, case_id
        assert pre is not observed, case_id
        assert set(expected.keys()) != set(observed.keys()), case_id
        assert observed["live_pass"] is False, case_id
        assert observed["telemetry_present"] is False, case_id
        assert observed["credentials_present"] is False, case_id


# ------------------------------------------------------------------ full negative & boundary replay


@pytest.mark.parametrize(
    "case_id",
    ALL_NEGATIVE_AND_BOUNDARY_CASE_IDS,
)
def test_replay_negative_and_boundary_case_matches_expected_and_observed(
    case_id: str,
) -> None:
    """Replay every negative/boundary case offline against PARENT_T01 with separate outcome checks."""
    obs = OBSERVATIONS_BY_ID[case_id]
    record = _replay_observation_offline(FIXTURE, obs)

    assert record["synthetic_only"] is True
    assert record["live_pass"] is False
    assert record["input_preconditions"] is not record["expected"]
    assert record["expected"] is not record["observed"]

    expected = record["expected"]
    fixture_observed = record["observed"]["fixture_observed"]
    replayed = record["observed"]["replayed"]

    assert fixture_observed["live_pass"] is False
    assert replayed["live_pass"] is False

    if replayed["target_type"] in ("case", "boundary_case"):
        assert replayed["accepted"] == expected["accepted"] == fixture_observed["accepted"]
        if expected["accepted"]:
            assert replayed["errors"] == []
            assert replayed["expect"] == "accept"
            assert record["failure_state"]["rejected"] is False
            if "observed_at" in expected:
                assert replayed["observed_at"] == expected["observed_at"] == fixture_observed["observed_at"]
            if expected.get("observed_at_stays_null") is True:
                assert replayed["observed_at"] is None
                assert fixture_observed["observed_at_stays_null"] is True
                assert fixture_observed["time_invented"] is False
            if "observed_at_preserved_as_reported" in expected:
                assert (
                    replayed["observed_at"]
                    == expected["observed_at_preserved_as_reported"]
                    == fixture_observed["observed_at_preserved_as_reported"]
                )
            if "catalog_id" in expected:
                assert replayed["catalog_id"] == expected["catalog_id"] == fixture_observed["catalog_id"]
            if "match_confidence" in expected:
                assert (
                    replayed["match_confidence"]
                    == expected["match_confidence"]
                    == fixture_observed["match_confidence"]
                )
            if "quality_state" in expected:
                assert (
                    replayed["quality_state"]
                    == expected["quality_state"]
                    == fixture_observed["quality_state"]
                )
        else:
            assert replayed["expect"] == "reject"
            assert replayed["errors"], case_id
            assert record["failure_state"]["rejected"] is True
            assert isinstance(record["failure_state"]["reason"], str)
            assert record["failure_state"]["reason"]
            if "error_code" in expected:
                code = expected["error_code"]
                assert code == fixture_observed["error_code"]
                assert code in replayed["errors"]
            if "error_substring" in expected:
                substr = expected["error_substring"]
                assert substr == fixture_observed["error_substring"]
                assert any(substr in err for err in replayed["errors"])
    else:
        assert replayed["history_order"] == expected["history_order"] == fixture_observed["history_order"]
        assert replayed["unordered"] == expected["unordered"] == fixture_observed["unordered"]
        assert replayed["times_invented"] == 0
        if "duplicates" in expected:
            assert replayed["duplicates"] == expected["duplicates"] == fixture_observed["duplicates"]
            assert replayed["conflicts"] == expected["conflicts"] == fixture_observed["conflicts"]
            assert replayed["rejected"] == expected["rejected"] == fixture_observed["rejected"]

    # Mutating a copy of observed must never alter expected or input_preconditions.
    observed_probe = copy.deepcopy(record["observed"])
    observed_probe["fixture_observed"]["live_pass"] = True
    observed_probe["replayed"]["live_pass"] = True
    assert record["expected"] == obs["expected_outcome"]
    assert record["input_preconditions"] == obs["input_preconditions"]


def test_parent_t01_run_fixture_offline_has_zero_failures() -> None:
    """Parent observation_envelope.run_fixture passes across all fixture cases and batches offline."""
    with _offline_guard():
        failures = PARENT_T01.run_fixture(FIXTURE_PATH)
    assert failures == []


# ------------------------------------------------------------------ domain & boundary invariants


def test_timestamp_missing_absent_and_out_of_order_never_invent_times() -> None:
    """Out-of-order arrival, missing observed_at=null, and absent observed_at obey timing invariants."""
    cases = {c["name"]: c["envelope"] for c in FIXTURE["cases"]}
    boundary_cases = {c["name"]: c["envelope"] for c in FIXTURE["boundary_cases"]}

    # Missing observed_at stays null, never invented, and requires clock origin=none, quality=missing.
    missing_env = copy.deepcopy(cases["missing-observed-at-kept-null"])
    assert missing_env["observed_at"] is None
    assert PARENT_T01.validate(missing_env) == []
    assert missing_env["observed_at"] is None

    # Absent observed_at key fails schema validation rather than defaulting.
    absent_env = cases["negative-observed-at-absent"]
    assert "observed_at" not in absent_env
    assert any("missing observed_at" in err for err in PARENT_T01.validate(absent_env))

    # Synchronized clock ahead of ingest is refused; unsynchronized clock ahead of ingest is preserved.
    assert PARENT_T01.validate(cases["negative-synchronized-clock-after-ingest"]) == [
        "synchronized_clock_after_ingest"
    ]
    unsync_env = cases["device-clock-ahead-unsynchronized"]
    assert PARENT_T01.validate(unsync_env) == []
    assert unsync_env["observed_at"] > unsync_env["ingested_at"]

    # Mutating missing-time envelope to claim synchronized clock or non-null time fails closed.
    bad_claim = copy.deepcopy(missing_env)
    bad_claim["clock"] = {"origin": "device", "quality": "synchronized", "skew_ms": 0}
    assert PARENT_T01.validate(bad_claim) == ["missing_time_needs_clock_missing"]

    bad_clock_missing = copy.deepcopy(boundary_cases["negative-clock-missing-with-observed-at"])
    assert PARENT_T01.validate(bad_clock_missing) == ["clock_missing_but_time_present"]

    # Out-of-order batch + retry duplicate + conflicting content + multiple untimed arrivals.
    for batch in FIXTURE["batches"] + FIXTURE["boundary_batches"]:
        arrival = PARENT_T02._resolve_boundary_arrival(FIXTURE, batch)
        res = PARENT_T01.ingest_batch(arrival)
        assert res["rejected"] == []
        accepted = [e for e in arrival if e["observation_id"] in res["accepted"]]
        ordered, unordered = PARENT_T01.order_for_history(accepted)
        assert ordered == batch["expect_history_order"]
        assert unordered == batch["expect_unordered"]
        assert res["duplicates"] == batch["expect_duplicates"]
        assert res["conflicts"] == batch["expect_conflicts"]
        for env in accepted:
            if env["observation_id"] in unordered:
                assert env["observed_at"] is None


def test_raw_reference_and_inline_raw_size_and_lineage_boundaries() -> None:
    """Size bounds (1..16 MiB raw_ref, <=64 KiB raw_value) and lineage exclusivity hold at exact limits."""
    cases = {c["name"]: c["envelope"] for c in FIXTURE["cases"]}
    boundary_cases = {c["name"]: c["envelope"] for c in FIXTURE["boundary_cases"]}

    exact_ref = copy.deepcopy(boundary_cases["boundary-raw-ref-exact-limit"])
    assert exact_ref["raw_ref"]["size_bytes"] == PARENT_T01.MAX_RAW_REF_BYTES == 16777216
    assert PARENT_T01.validate(exact_ref) == []

    over_ref = copy.deepcopy(cases["negative-oversized-raw-ref"])
    assert over_ref["raw_ref"]["size_bytes"] == PARENT_T01.MAX_RAW_REF_BYTES + 1
    over_ref_errors = PARENT_T01.validate(over_ref)
    assert any("raw_ref.size_bytes: above" in err for err in over_ref_errors)

    # Confirm semantic_errors also catches oversized raw_ref if schema check is bypassed.
    assert PARENT_T01.semantic_errors(over_ref) == ["raw_ref_oversized"]

    below_min_ref = copy.deepcopy(exact_ref)
    below_min_ref["raw_ref"]["size_bytes"] = 0
    assert any("raw_ref.size_bytes: below" in err for err in PARENT_T01.validate(below_min_ref))

    # Inline raw_value exact 64 KiB vs 64 KiB + 1 byte boundary.
    base_inline = copy.deepcopy(cases["inline-raw-synchronized"])
    overhead = len(json.dumps({"blob": ""}, separators=(",", ":")).encode("utf-8"))
    exact_payload_len = PARENT_T01.MAX_INLINE_RAW_BYTES - overhead
    base_inline["raw_value"] = {"blob": "x" * exact_payload_len}
    assert (
        len(json.dumps(base_inline["raw_value"], separators=(",", ":")).encode("utf-8"))
        == PARENT_T01.MAX_INLINE_RAW_BYTES
    )
    assert PARENT_T01.validate(base_inline) == []

    over_inline = copy.deepcopy(base_inline)
    over_inline["raw_value"] = {"blob": "x" * (exact_payload_len + 1)}
    assert (
        len(json.dumps(over_inline["raw_value"], separators=(",", ":")).encode("utf-8"))
        == PARENT_T01.MAX_INLINE_RAW_BYTES + 1
    )
    assert PARENT_T01.validate(over_inline) == ["raw_inline_too_large"]

    # Lineage exclusivity: both present or neither present fail closed.
    assert PARENT_T01.validate(cases["negative-raw-value-and-raw-ref"]) == [
        "raw_evidence_needs_exactly_one_of_value_or_ref"
    ]
    assert PARENT_T01.validate(boundary_cases["negative-neither-raw-value-nor-raw-ref"]) == [
        "raw_evidence_needs_exactly_one_of_value_or_ref"
    ]


def test_unsupported_platform_v1_rejection_and_tenant_isolation_controls() -> None:
    """Unsupported platform remains non-live with explicit unknowns; tenant keys and v1 fail closed."""
    unsup_obs = OBSERVATIONS_BY_ID["ENV-021-UNSUPPORTED-PLATFORM-OFFLINE-NO-LIVE-PASS"]
    unsup_replay = _replay_observation_offline(FIXTURE, unsup_obs)
    assert unsup_replay["failure_state"]["unsupported_platform_identified"] is True
    assert unsup_replay["failure_state"]["reason"] == "unsupported_platform_offline_only"
    assert unsup_replay["observed"]["replayed"]["accepted"] is True
    assert unsup_replay["observed"]["replayed"]["catalog_id"] is None
    assert unsup_replay["observed"]["replayed"]["match_confidence"] is None
    assert unsup_replay["observed"]["replayed"]["observed_at"] is None
    assert unsup_replay["observed"]["replayed"]["quality_state"] == "unknown"
    assert unsup_replay["live_pass"] is False

    # v1 schema_version 1.0.0 is rejected by v2 schema while v1 properties stay a subset of v2.
    v1_schema = json.loads(V1_SCHEMA_PATH.read_text(encoding="utf-8"))
    v2_schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    assert set(v1_schema["properties"]) <= set(v2_schema["properties"])
    v1_obs = OBSERVATIONS_BY_ID["ENV-018-V1-SCHEMA-VERSION-REJECTED"]
    v1_replay = _replay_observation_offline(FIXTURE, v1_obs)
    assert v1_replay["observed"]["replayed"]["accepted"] is False
    assert any("schema_version: must equal '2.0.0'" in e for e in v1_replay["observed"]["replayed"]["errors"])

    # Cross-tenant replay produces distinct idempotency keys and never deduplicates across tenants.
    cases = {c["name"]: c["envelope"] for c in FIXTURE["cases"]}
    env_a = cases["inline-raw-synchronized"]
    env_b = cases["same-source-record-other-tenant"]
    assert env_a["tenant_id"] != env_b["tenant_id"]
    assert env_a["source_id"] == env_b["source_id"]
    assert env_a["source_record_id"] == env_b["source_record_id"]
    assert env_a["idempotency_key"] != env_b["idempotency_key"]

    cross_res = PARENT_T01.ingest_batch([env_a, env_b])
    assert cross_res["accepted"] == [env_a["observation_id"], env_b["observation_id"]]
    assert cross_res["duplicates"] == []
    assert cross_res["conflicts"] == []

    # Spoofed tenant idempotency key is rejected.
    assert PARENT_T01.validate(cases["negative-idempotency-key-other-tenant"]) == [
        "idempotency_key_mismatch"
    ]

    # Weakened semantic_errors or arrival-order sort must be caught by run_fixture.
    orig_semantic = PARENT_T01.semantic_errors
    PARENT_T01.semantic_errors = lambda envelope: []
    try:
        semantic_failures = PARENT_T01.run_fixture(FIXTURE_PATH)
    finally:
        PARENT_T01.semantic_errors = orig_semantic
    assert any("negative-raw-value-and-raw-ref" in f for f in semantic_failures)
    assert any("negative-idempotency-key-other-tenant" in f for f in semantic_failures)

    orig_order = PARENT_T01.order_for_history
    PARENT_T01.order_for_history = lambda envs: (
        [e["observation_id"] for e in envs if e["observed_at"] is not None],
        [e["observation_id"] for e in envs if e["observed_at"] is None],
    )
    try:
        order_failures = PARENT_T01.run_fixture(FIXTURE_PATH)
    finally:
        PARENT_T01.order_for_history = orig_order
    assert any("history order" in f for f in order_failures)


def test_deterministic_replay_and_fixture_immutability() -> None:
    """Repeated offline replay produces identical results and leaves fixture untouched."""
    snapshot = copy.deepcopy(FIXTURE)
    first = [
        _replay_observation_offline(FIXTURE, OBSERVATIONS_BY_ID[cid])
        for cid in ALL_NEGATIVE_AND_BOUNDARY_CASE_IDS
    ]
    second = [
        _replay_observation_offline(FIXTURE, OBSERVATIONS_BY_ID[cid])
        for cid in ALL_NEGATIVE_AND_BOUNDARY_CASE_IDS
    ]
    assert first == second
    assert FIXTURE == snapshot


def test_no_network_imports_in_this_test_file() -> None:
    """This test file remains 100% offline with zero HTTP/network client imports."""
    content = Path(__file__).read_text(encoding="utf-8")
    for line in content.splitlines():
        stripped = line.strip()
        if stripped.startswith(("import ", "from ")):
            for banned in ("urllib", "requests", "httpx", "http.client", "aiohttp"):
                assert banned not in stripped, stripped
