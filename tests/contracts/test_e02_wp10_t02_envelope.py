"""Offline contract tests for UAD-E02-WP10-T02 (#252) and UAD-E02-WP10-T02-ST01 (#276).

Validates the synthetic acceptance evidence fixture at
`tests/fixtures/planning/e02/envelope.json` against the observation envelope v2
contract (`schemas/observations/observation-envelope/observation_envelope.py`,
`schemas/observations/observation-envelope/envelope.schema.json`,
`schemas/observations/v1.json`, and `docs/planning/e02/envelope.md`):
- Preserves all T01 `cases` (5 valid, 9 invalid) and `batches` unchanged and passing
- Out-of-order arrival orders history by `(observed_at, ingested_at)` without
  mutating input envelopes or conflating arrival order with observation time
- Missing timestamps (`observed_at: null`) stay `null` in `unordered` in arrival
  order and never invent default timestamps; absent `observed_at` is rejected
- Oversized `raw_ref` (> 16 MiB) and oversized inline `raw_value` (> 64 KiB)
  are rejected while exact boundary sizes (16 MiB / 64 KiB) are accepted
- Clock coherence (`synchronized` vs `unsynchronized` vs `missing`), RFC 3339
  offset enforcement, raw lineage exclusivity (`raw_value` xor `raw_ref`),
  `raw-store://` scheme, `catalog_id=null -> match_confidence=null`, and
  tenant-qualified idempotency keys + conflict reporting without overwrite
- Architectural boundaries (PostgreSQL three collections, source payload lineage,
  explicit unverified fields, separate compute opt-in) and ST01 separate
  input/expected/failure/observed evidence with `live_pass=False`

Standard library + pytest only (Python 3.12+); 100% offline, read-only, synthetic data.
"""

from __future__ import annotations

import copy
import importlib.util
import json
import sys
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e02" / "envelope.json"
PLANNING_DOC_PATH = ROOT / "docs" / "planning" / "e02" / "envelope.md"
PARENT_MOD_PATH = (
    ROOT / "schemas" / "observations" / "observation-envelope" / "observation_envelope.py"
)
SCHEMA_PATH = ROOT / "schemas" / "observations" / "observation-envelope" / "envelope.schema.json"
V1_SCHEMA_PATH = ROOT / "schemas" / "observations" / "v1.json"

TENANT_A = "7d1f0c52-3e8a-4b6e-9f21-0a5c3b7e8d14"
TENANT_B = "e2b94a17-6c03-4d58-8a7f-51c9d0e3b726"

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

FORBIDDEN_CREDENTIAL_KEYS = frozenset(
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


def _load_parent_module() -> Any:
    """Load the parent T01 observation_envelope module with sys.modules registered pre-exec."""
    mod_name = "uad_e02_wp10_t01_observation_envelope"
    if mod_name in sys.modules:
        return sys.modules[mod_name]
    spec = importlib.util.spec_from_file_location(mod_name, PARENT_MOD_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


oe = _load_parent_module()


def _load_fixture() -> dict[str, Any]:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def _case_map(fixture: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {c["name"]: c for c in fixture["cases"]}


def _boundary_case_map(fixture: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {c["name"]: c for c in fixture["boundary_cases"]}


def _observation_map(fixture: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {c["case_id"]: c for c in fixture["case_observations"]}


def _resolve_boundary_arrival(fixture: dict[str, Any], batch: dict[str, Any]) -> list[dict[str, Any]]:
    cases = {c["name"]: c["envelope"] for c in fixture["cases"]}
    boundary_cases = {c["name"]: c["envelope"] for c in fixture["boundary_cases"]}
    resolved: list[dict[str, Any]] = []
    for item in batch["arrival"]:
        if "case" in item:
            resolved.append(cases[item["case"]])
        elif "boundary_case" in item:
            resolved.append(boundary_cases[item["boundary_case"]])
        else:
            resolved.append(item)
    return resolved


def _walk_keys_and_strings(node: Any) -> tuple[list[str], list[str]]:
    keys: list[str] = []
    strings: list[str] = []
    if isinstance(node, dict):
        for k, v in node.items():
            keys.append(str(k))
            sub_k, sub_s = _walk_keys_and_strings(v)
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


def test_fixture_exists_synthetic_and_free_of_secrets_or_telemetry() -> None:
    assert FIXTURE_PATH.is_file()
    assert PLANNING_DOC_PATH.is_file()
    assert PARENT_MOD_PATH.is_file()
    assert SCHEMA_PATH.is_file()
    assert V1_SCHEMA_PATH.is_file()

    raw_text = FIXTURE_PATH.read_text(encoding="utf-8")
    for marker in FORBIDDEN_SECRET_PATTERNS:
        assert marker not in raw_text

    fixture = _load_fixture()
    assert fixture["contract"] == "uad.observation-envelope"
    assert fixture["contract_version"] == "2.0.0"
    assert fixture["work_item"] == "UAD-E02-WP10-T02"
    assert fixture["subtask"] == "UAD-E02-WP10-T02-ST01"
    assert fixture["synthetic"] is True
    assert fixture["synthetic_only"] is True
    assert fixture["contains_real_telemetry_or_credentials"] is False

    keys, strings = _walk_keys_and_strings(fixture)
    lower_keys = {k.lower() for k in keys}
    assert lower_keys.isdisjoint(FORBIDDEN_CREDENTIAL_KEYS)
    assert any("synthetic" in s.lower() or "example" in s.lower() for s in strings)


def test_parent_t01_cases_and_batches_preserved_and_pass() -> None:
    fixture = _load_fixture()
    assert len(fixture["cases"]) == 14
    assert sum(1 for c in fixture["cases"] if c["expect"] == "accept") == 5
    assert sum(1 for c in fixture["cases"] if c["expect"] == "reject") == 9
    assert len(fixture["batches"]) == 1
    assert oe.run_fixture(FIXTURE_PATH) == []

    v1 = json.loads(V1_SCHEMA_PATH.read_text(encoding="utf-8"))
    v2 = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    assert set(v1["properties"]) <= set(v2["properties"])


@pytest.mark.parametrize(
    "case_name",
    [
        "boundary-raw-ref-exact-limit",
        "negative-neither-raw-value-nor-raw-ref",
        "negative-clock-missing-with-observed-at",
        "negative-v1-schema-version-rejected",
        "boundary-unsupported-platform-offline-only",
    ],
)
def test_all_boundary_cases_validate_as_declared(case_name: str) -> None:
    fixture = _load_fixture()
    cases = _boundary_case_map(fixture)
    case = cases[case_name]
    before = copy.deepcopy(case["envelope"])
    found = oe.validate(case["envelope"])
    assert case["envelope"] == before

    if case["expect"] == "accept":
        assert found == []
    else:
        assert found
        assert any(case["expect_error"] in err for err in found)


def test_out_of_order_arrival_missing_timestamps_and_conflict_batch() -> None:
    fixture = _load_fixture()
    batch = fixture["batches"][0]
    assert batch["name"] == "out-of-order-arrival-with-retry-and-conflict"

    arrival = _resolve_boundary_arrival(fixture, batch)
    before = copy.deepcopy(arrival)
    result = oe.ingest_batch(arrival)

    assert result["duplicates"] == batch["expect_duplicates"]
    assert result["conflicts"] == batch["expect_conflicts"]
    assert result["rejected"] == []

    accepted = [e for e in arrival if e["observation_id"] in result["accepted"]]
    ordered, unordered = oe.order_for_history(accepted)
    assert ordered == batch["expect_history_order"]
    assert unordered == batch["expect_unordered"]

    # Confirm arrival order differed from history order and untimed envelopes kept observed_at=None.
    arrival_timed_ids = [e["observation_id"] for e in accepted if e["observed_at"] is not None]
    assert arrival_timed_ids != ordered
    for env in arrival:
        if env["observation_id"] in unordered:
            assert env["observed_at"] is None
    assert arrival == before


def test_multiple_missing_timestamps_preserve_arrival_order_and_tie_break() -> None:
    fixture = _load_fixture()
    batch = fixture["boundary_batches"][0]
    assert batch["name"] == "multiple-missing-timestamps-and-tie-break-order"

    arrival = _resolve_boundary_arrival(fixture, batch)
    before = copy.deepcopy(arrival)
    result = oe.ingest_batch(arrival)

    assert result["duplicates"] == batch["expect_duplicates"]
    assert result["conflicts"] == batch["expect_conflicts"]
    assert result["rejected"] == []
    assert len(result["accepted"]) == 4

    accepted = [e for e in arrival if e["observation_id"] in result["accepted"]]
    ordered, unordered = oe.order_for_history(accepted)
    assert ordered == batch["expect_history_order"]
    assert unordered == batch["expect_unordered"]

    for env in accepted:
        if env["observation_id"] in unordered:
            assert env["observed_at"] is None
    assert arrival == before


def test_raw_ref_and_inline_raw_byte_boundaries() -> None:
    fixture = _load_fixture()
    cases = _case_map(fixture)
    boundary = _boundary_case_map(fixture)

    exact_ref = boundary["boundary-raw-ref-exact-limit"]["envelope"]
    assert exact_ref["raw_ref"]["size_bytes"] == oe.MAX_RAW_REF_BYTES
    assert oe.validate(exact_ref) == []

    oversized_ref = cases["negative-oversized-raw-ref"]["envelope"]
    assert oversized_ref["raw_ref"]["size_bytes"] == oe.MAX_RAW_REF_BYTES + 1
    assert any("raw_ref.size_bytes: above" in err for err in oe.validate(oversized_ref))

    zero_ref = copy.deepcopy(exact_ref)
    zero_ref["raw_ref"]["size_bytes"] = 0
    assert any("raw_ref.size_bytes: below" in err for err in oe.validate(zero_ref))

    base = copy.deepcopy(cases["inline-raw-synchronized"]["envelope"])
    overhead = len(json.dumps({"blob": ""}, separators=(",", ":")).encode("utf-8"))
    exact_inline_len = oe.MAX_INLINE_RAW_BYTES - overhead
    base["raw_value"] = {"blob": "x" * exact_inline_len}
    assert len(json.dumps(base["raw_value"], separators=(",", ":")).encode("utf-8")) == oe.MAX_INLINE_RAW_BYTES
    assert oe.validate(base) == []

    over_inline = copy.deepcopy(base)
    over_inline["raw_value"] = {"blob": "x" * (exact_inline_len + 1)}
    assert len(json.dumps(over_inline["raw_value"], separators=(",", ":")).encode("utf-8")) == oe.MAX_INLINE_RAW_BYTES + 1
    assert oe.validate(over_inline) == ["raw_inline_too_large"]


def test_clock_coherence_timestamp_and_lineage_invariants() -> None:
    fixture = _load_fixture()
    cases = _case_map(fixture)
    boundary = _boundary_case_map(fixture)

    # Missing observed_at stays null, never invented, and requires clock origin=none, quality=missing.
    missing_env = cases["missing-observed-at-kept-null"]["envelope"]
    before = copy.deepcopy(missing_env)
    assert oe.validate(missing_env) == []
    assert missing_env == before
    assert missing_env["observed_at"] is None

    # Unsynchronized clock ahead of ingest is accepted and preserved verbatim.
    ahead_unsync = cases["device-clock-ahead-unsynchronized"]["envelope"]
    assert oe.validate(ahead_unsync) == []
    assert ahead_unsync["observed_at"] > ahead_unsync["ingested_at"]

    # Synchronized clock ahead of ingest is rejected.
    ahead_sync = cases["negative-synchronized-clock-after-ingest"]["envelope"]
    assert oe.validate(ahead_sync) == ["synchronized_clock_after_ingest"]

    # Absent observed_at key is rejected at schema level.
    absent_time = cases["negative-observed-at-absent"]["envelope"]
    assert any("missing observed_at" in err for err in oe.validate(absent_time))

    # Naive datetime without offset is rejected.
    naive_time = cases["negative-time-without-offset"]["envelope"]
    assert any("observed_at: not an RFC 3339" in err for err in oe.validate(naive_time))

    # Clock missing with non-null time, and null time with synchronized clock, are both rejected.
    assert oe.validate(boundary["negative-clock-missing-with-observed-at"]["envelope"]) == [
        "clock_missing_but_time_present"
    ]
    assert oe.validate(cases["negative-missing-time-claims-synchronized"]["envelope"]) == [
        "missing_time_needs_clock_missing"
    ]

    # Tenant-qualified idempotency keys never cross tenants.
    key_a = oe.idempotency_key(TENANT_A, cases["inline-raw-synchronized"]["envelope"]["source_id"], "rec-1")
    key_b = oe.idempotency_key(TENANT_B, cases["inline-raw-synchronized"]["envelope"]["source_id"], "rec-1")
    assert key_a != key_b
    assert key_a.startswith(f"uad-idem-v1/{TENANT_A}/")
    assert key_b.startswith(f"uad-idem-v1/{TENANT_B}/")
    assert oe.validate(cases["negative-idempotency-key-other-tenant"]["envelope"]) == ["idempotency_key_mismatch"]


def test_architectural_constraints_and_st01_observation_ledger() -> None:
    fixture = _load_fixture()
    arch = fixture["architectural_constraints"]
    assert arch["three_collections"] == ["user_data", "hardware_catalog", "software_catalog"]
    assert arch["unit_records_schema"] == "user_data"
    assert arch["hardware_catalog_unit_records"] is False
    assert arch["software_catalog_unit_records"] is False
    assert arch["source_payload_lineage_preserved"] is True
    assert arch["unverified_fields_explicit"] is True
    assert arch["passive_discovery_separate_compute_opt_in"] is True
    assert arch["compute_opt_in_granted"] is False
    assert arch["never_invent_missing_timestamps"] is True

    unsupported = fixture["unsupported_platforms_or_permissions"]
    for key in (
        "live_host_or_collector_ingestion",
        "live_raw_store_blob_access",
        "postgresql_storage_persistence",
        "unsupported_platform_collector",
        "compute_participation_without_separate_opt_in",
        "cross_tenant_idempotency_replay",
    ):
        assert key in unsupported and isinstance(unsupported[key], str) and unsupported[key]

    cases = _case_map(fixture)
    batches = {b["name"]: b for b in fixture["batches"]}
    boundary_cases = _boundary_case_map(fixture)
    boundary_batches = {b["name"]: b for b in fixture["boundary_batches"]}

    observations = fixture["case_observations"]
    assert len(observations) == 21
    assert {c["classification"] for c in observations} == {"positive", "negative", "boundary"}

    for obs in observations:
        assert isinstance(obs["input_preconditions"], dict) and obs["input_preconditions"]
        assert isinstance(obs["expected_outcome"], dict) and obs["expected_outcome"]
        assert isinstance(obs["failure_state"], dict)
        assert obs["failure_state"]["not_a_live_pass"] is True
        assert isinstance(obs["observed_outcome"], dict)
        assert obs["observed_outcome"]["live_pass"] is False
        assert obs["observed_outcome"]["telemetry_present"] is False
        assert obs["observed_outcome"]["credentials_present"] is False

        target_type = obs["target_type"]
        target_name = obs["target_name"]
        if target_type == "case":
            target = cases[target_name]
            errors = oe.validate(target["envelope"])
            assert (errors == []) == obs["observed_outcome"]["accepted"]
        elif target_type == "boundary_case":
            target = boundary_cases[target_name]
            errors = oe.validate(target["envelope"])
            assert (errors == []) == obs["observed_outcome"]["accepted"]
        elif target_type == "batch":
            target = batches[target_name]
            arrival = _resolve_boundary_arrival(fixture, target)
            res = oe.ingest_batch(arrival)
            accepted = [e for e in arrival if e["observation_id"] in res["accepted"]]
            ordered, unordered = oe.order_for_history(accepted)
            assert ordered == obs["observed_outcome"]["history_order"]
            assert unordered == obs["observed_outcome"]["unordered"]
            assert res["duplicates"] == obs["observed_outcome"]["duplicates"]
            assert res["conflicts"] == obs["observed_outcome"]["conflicts"]
        elif target_type == "boundary_batch":
            target = boundary_batches[target_name]
            arrival = _resolve_boundary_arrival(fixture, target)
            res = oe.ingest_batch(arrival)
            accepted = [e for e in arrival if e["observation_id"] in res["accepted"]]
            ordered, unordered = oe.order_for_history(accepted)
            assert ordered == obs["observed_outcome"]["history_order"]
            assert unordered == obs["observed_outcome"]["unordered"]
        else:
            pytest.fail(f"Unknown target_type: {target_type}")

    obs_by_id = _observation_map(fixture)
    unsupported_obs = obs_by_id["ENV-021-UNSUPPORTED-PLATFORM-OFFLINE-NO-LIVE-PASS"]
    assert unsupported_obs["failure_state"]["unsupported_platform_identified"] is True
    assert unsupported_obs["observed_outcome"]["catalog_id"] is None
    assert unsupported_obs["observed_outcome"]["observed_at"] is None
    assert unsupported_obs["observed_outcome"]["live_pass"] is False


def test_negative_controls_catch_weakened_invariants() -> None:
    orig_semantic = oe.semantic_errors
    oe.semantic_errors = lambda envelope: []
    try:
        failures = oe.run_fixture(FIXTURE_PATH)
    finally:
        oe.semantic_errors = orig_semantic
    for name in (
        "negative-raw-value-and-raw-ref",
        "negative-missing-time-claims-synchronized",
        "negative-synchronized-clock-after-ingest",
        "negative-idempotency-key-other-tenant",
    ):
        assert any(name in failure for failure in failures)

    orig_order = oe.order_for_history
    oe.order_for_history = lambda envs: (
        [e["observation_id"] for e in envs if e["observed_at"] is not None],
        [e["observation_id"] for e in envs if e["observed_at"] is None],
    )
    try:
        failures = oe.run_fixture(FIXTURE_PATH)
    finally:
        oe.order_for_history = orig_order
    assert any("history order" in failure for failure in failures)
