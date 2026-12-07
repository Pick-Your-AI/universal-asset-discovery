"""Offline contract tests for UAD-E03-WP02-T02 (#295) and UAD-E03-WP02-T02-ST01 (#329).

Validates the synthetic acceptance evidence fixture at
`tests/fixtures/planning/e03/interface.json` against the common collector
interface contract (`packages/uad_collector_interface/`, `docs/planning/e03/interface.md`,
`schemas/observations/v1.json`, and `docs/architecture/three-collections.md`):
- Preserves all T01 top-level keys (`contract_version`, `package`, `operations`,
  `result_statuses`, `timeout_vs_unsupported`, `bounds`, `cases`) and all 8 T01
  baseline cases unchanged
- Exercises `probe`, `collect`, `cancel`, and `health` via `StubCollector`
  against all 10 `acceptance_cases` (`E03-WP02-IF-001` through `E03-WP02-IF-010`)
- Enforces side-effect-free `probe` (including rejection of `side_effects=True`
  with `CollectorContractError`)
- Enforces crisp `timeout` (retryable `CollectorTimeoutError`, subclass of
  `TimeoutError`) vs `unsupported` (non-retryable `UnsupportedOperationError`,
  not a `TimeoutError`) distinction and precedence
- Exercises bounded `collect` (`PARTIAL` + `truncated=True`, exact bounds,
  negative bounds `ValueError`), `BACKPRESSURE`, idempotent `cancel()`,
  `CollectorContext` deadline/cancellation helpers, and `health()` lifecycle states
- Enforces PostgreSQL three-collection separation, canonical observation lineage
  with explicit `unverified_fields`, separate compute opt-in gating, and ST01
  separated `preconditions`/`input`/`expected`/`failure_state`/`observed_outcome`
  with `live_pass=False` and zero credentials or real telemetry.

Standard library only (Python >= 3.12); 100% offline.
"""

from __future__ import annotations

from dataclasses import FrozenInstanceError
import json
import re
import sys
import time
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"

PACKAGES_DIR = ROOT / "packages"
if str(PACKAGES_DIR) not in sys.path:
    sys.path.insert(0, str(PACKAGES_DIR))

from uad_collector_interface import (  # noqa: E402
    CONTRACT_VERSION,
    CONTRACT_VERSION_STR,
    DEFAULT_MAX_PAYLOAD_BYTES,
    DEFAULT_MAX_RECORDS,
    BackpressureError,
    Bounds,
    CancelResult,
    CollectResult,
    Collector,
    CollectorCancelledError,
    CollectorContext,
    CollectorContractError,
    CollectorState,
    CollectorTimeoutError,
    HealthResult,
    OperationStatus,
    ProbeResult,
    StubCollector,
    UnsupportedOperationError,
    raise_for_status,
)

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e03" / "interface.json"
DOC_PATH = ROOT / "docs" / "planning" / "e03" / "interface.md"
OBS_SCHEMA_PATH = ROOT / "schemas" / "observations" / "v1.json"
PARENT_TEST_PATH = (
    ROOT / "packages" / "uad_collector_interface" / "tests" / "test_collector_interface.py"
)
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"

EXPECTED_T01_CASES = [
    {
        "case_id": "probe_is_side_effect_free",
        "expected_status": "ok",
        "expected_side_effects": False,
    },
    {
        "case_id": "collect_ok",
        "expected_status": "ok",
        "expected_partial": False,
        "expected_truncated": False,
    },
    {
        "case_id": "collect_partial",
        "expected_status": "partial",
        "expected_partial": True,
        "expected_truncated": True,
    },
    {
        "case_id": "collect_timeout",
        "expected_status": "timeout",
    },
    {
        "case_id": "collect_unsupported",
        "expected_status": "unsupported",
    },
    {
        "case_id": "collect_backpressure",
        "expected_status": "backpressure",
    },
    {
        "case_id": "collect_cancelled",
        "expected_status": "cancelled",
    },
    {
        "case_id": "health_reports_state",
        "expected_status": "ok",
    },
]

EXPECTED_ACCEPTANCE_IDS = (
    "E03-WP02-IF-001-PROBE-SIDE-EFFECT-FREE",
    "E03-WP02-IF-002-PROBE-REJECTS-SIDE-EFFECTS-FLAG",
    "E03-WP02-IF-003-COLLECT-OK-WITHIN-BOUNDS",
    "E03-WP02-IF-004-COLLECT-PARTIAL-EXCEEDING-BOUNDS",
    "E03-WP02-IF-005-COLLECT-TIMEOUT-RETRYABLE",
    "E03-WP02-IF-006-COLLECT-UNSUPPORTED-NON-RETRYABLE",
    "E03-WP02-IF-007-TIMEOUT-VS-UNSUPPORTED-DISTINCTION",
    "E03-WP02-IF-008-COLLECT-BACKPRESSURE-AND-UNHEALTHY",
    "E03-WP02-IF-009-COLLECT-CANCELLED-AND-IDEMPOTENT-CANCEL",
    "E03-WP02-IF-010-HEALTH-STATE-AND-UNSUPPORTED-PLATFORM-BOUNDARY",
)

ALLOWED_KINDS = frozenset({"positive", "negative", "boundary"})
UUID_RE = re.compile(r"^[\da-f]{8}-(?:[\da-f]{4}-){3}[\da-f]{12}$")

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


def _load_fixture() -> dict[str, Any]:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def _acceptance_map(fixture: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {case["case_id"]: case for case in fixture["acceptance_cases"]}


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


def _assert_raises(exc_type: type[BaseException], fn: Any, *args: Any, **kwargs: Any) -> BaseException:
    try:
        fn(*args, **kwargs)
    except exc_type as exc:
        return exc
    raise AssertionError(f"Expected {exc_type.__name__} to be raised")


# ------------------------------------------------------------------ layout & safety


def test_deliverable_paths_and_no_package_init_files() -> None:
    assert FIXTURE_PATH.is_file()
    assert DOC_PATH.is_file()
    assert OBS_SCHEMA_PATH.is_file()
    assert PARENT_TEST_PATH.is_file()
    assert THREE_COLLECTIONS_PATH.is_file()
    for directory in (
        ROOT / "tests" / "contracts",
        ROOT / "tests" / "fixtures" / "planning" / "e03",
        ROOT / "docs" / "planning" / "e03",
        ROOT / "docs" / "architecture",
        ROOT / "schemas",
    ):
        assert not (directory / "__init__.py").exists(), directory


def test_fixture_metadata_preconditions_and_synthetic_safety() -> None:
    raw = FIXTURE_PATH.read_text(encoding="utf-8")
    for pattern in FORBIDDEN_SECRET_PATTERNS:
        assert not pattern.search(raw), pattern.pattern

    fixture = json.loads(raw)
    assert fixture["fixture_id"] == "uad.common-collector-interface.v1"
    assert fixture["schema_version"] == "1.0.0"
    assert fixture["work_item"] == "UAD-E03-WP02-T02"
    assert fixture["issue"] == 295
    assert fixture["parent"] == {"id": "UAD-E03-WP02", "issue": 96}
    assert fixture["subtask"] == {"id": "UAD-E03-WP02-T02-ST01", "issue": 329}
    assert fixture["synthetic"] is True
    assert fixture["synthetic_only"] is True
    assert fixture["contains_real_pii_or_serials"] is False
    assert fixture["contains_credentials_or_telemetry"] is False
    assert fixture["live_operations"] is False

    keys, strings = _walk_keys_and_strings(fixture)
    lower_keys = {k.lower() for k in keys}
    assert not (lower_keys & FORBIDDEN_CREDENTIAL_AND_TELEMETRY_KEYS)
    for text in strings:
        for pattern in FORBIDDEN_SECRET_PATTERNS:
            assert not pattern.search(text), text

    pre = fixture["preconditions"]
    assert pre["network_access"] == "disabled"
    assert pre["live_operations_allowed"] is False
    assert pre["live_pass"] is False
    assert pre["offline_replay_only"] is True
    assert pre["telemetry_present"] is False
    assert pre["credentials_present"] is False
    assert pre["supported_platforms"] == ["linux", "darwin", "windows"]


# ------------------------------------------------------------------ T01 preservation


def test_t01_top_level_contract_and_baseline_cases_preserved() -> None:
    fixture = _load_fixture()
    assert fixture["contract_version"] == CONTRACT_VERSION_STR
    assert CONTRACT_VERSION == (1, 0, 0)
    assert fixture["package"] == "uad_collector_interface"
    assert fixture["operations"] == ["probe", "collect", "cancel", "health"]
    assert set(fixture["result_statuses"]) == {s.value for s in OperationStatus}
    assert set(fixture["timeout_vs_unsupported"]) == {"timeout", "unsupported"}
    assert fixture["bounds"] == {
        "max_records": DEFAULT_MAX_RECORDS,
        "max_payload_bytes": DEFAULT_MAX_PAYLOAD_BYTES,
    }
    assert fixture["cases"] == EXPECTED_T01_CASES


# ------------------------------------------------------------------ probe & side-effect guards


def test_probe_is_side_effect_free_and_rejects_side_effect_flag() -> None:
    acc = _acceptance_map(_load_fixture())
    case1 = acc["E03-WP02-IF-001-PROBE-SIDE-EFFECT-FREE"]
    case2 = acc["E03-WP02-IF-002-PROBE-REJECTS-SIDE-EFFECTS-FLAG"]

    target_state: list[str] = []
    stub = StubCollector(
        supported=tuple(case1["input"]["supported"]),
        unsupported=tuple(case1["input"]["unsupported"]),
    )
    assert isinstance(stub, Collector)

    first = stub.probe()
    second = stub.probe(CollectorContext.with_deadline(10.0))

    for result in (first, second):
        assert isinstance(result, ProbeResult)
        assert result.status.value == case1["expected"]["status"]
        assert result.side_effects is case1["expected"]["side_effects"]
        assert list(result.supported) == case1["expected"]["supported"]
        assert list(result.unsupported) == case1["expected"]["unsupported"]

    assert target_state == case1["expected"]["target_state_after"]
    assert stub.health().state.value == case1["expected"]["health_state_after"]
    _assert_raises(FrozenInstanceError, setattr, first, "status", OperationStatus.ERROR)

    exc = _assert_raises(
        CollectorContractError,
        ProbeResult,
        status=OperationStatus.OK,
        side_effects=case2["input"]["probe_result_args"]["side_effects"],
    )
    assert case2["expected"]["message_contains"] in str(exc)
    _assert_raises(
        CollectorContractError,
        ProbeResult,
        status=OperationStatus.PARTIAL,
        side_effects=True,
    )


# ------------------------------------------------------------------ bounded collect & partial


def test_collect_within_bounds_and_partial_truncation_boundary() -> None:
    fixture = _load_fixture()
    acc = _acceptance_map(fixture)
    case_ok = acc["E03-WP02-IF-003-COLLECT-OK-WITHIN-BOUNDS"]
    case_partial = acc["E03-WP02-IF-004-COLLECT-PARTIAL-EXCEEDING-BOUNDS"]

    user_sample = next(
        s for s in fixture["canonical_lineage_samples"] if s["target_schema"] == "user_data"
    )
    records_ok = (user_sample, dict(user_sample, source_record_id="synthetic-interface-rec-002"))
    stub_ok = StubCollector(records=records_ok)
    bounds_ok = Bounds(
        max_records=case_ok["input"]["bounds"]["max_records"],
        max_payload_bytes=case_ok["input"]["bounds"]["max_payload_bytes"],
    )
    res_ok = stub_ok.collect(ctx=CollectorContext.with_deadline(30.0), bounds=bounds_ok)
    assert isinstance(res_ok, CollectResult)
    assert res_ok.status.value == case_ok["expected"]["status"]
    assert res_ok.partial is case_ok["expected"]["partial"]
    assert res_ok.truncated is case_ok["expected"]["truncated"]
    assert res_ok.record_count == case_ok["expected"]["record_count"]

    available = tuple(
        {"source_record_id": f"synthetic-bounded-{i}"}
        for i in range(case_partial["input"]["available_records"])
    )
    stub_partial = StubCollector(records=available)
    res_partial = stub_partial.collect(
        bounds=Bounds(max_records=case_partial["input"]["bounds"]["max_records"])
    )
    assert res_partial.status.value == case_partial["expected"]["status"]
    assert res_partial.partial is case_partial["expected"]["partial"]
    assert res_partial.truncated is case_partial["expected"]["truncated"]
    assert res_partial.record_count == case_partial["expected"]["record_count"]
    assert res_partial.records == available[:2]

    # Exact ceiling does not truncate; zero ceiling truncates only when records exist.
    exact = stub_partial.collect(bounds=Bounds(max_records=len(available)))
    assert exact.status.value == case_partial["expected"]["exact_boundary_status"]
    assert exact.partial is False
    assert exact.truncated is False

    zero_nonempty = stub_partial.collect(bounds=Bounds(max_records=0))
    assert zero_nonempty.status is OperationStatus.PARTIAL
    assert zero_nonempty.truncated is True
    assert zero_nonempty.record_count == 0

    zero_empty = StubCollector(records=()).collect(bounds=Bounds(max_records=0))
    assert zero_empty.status is OperationStatus.OK
    assert zero_empty.truncated is False

    _assert_raises(
        ValueError,
        Bounds,
        max_records=case_partial["input"]["invalid_negative_max_records"],
    )
    _assert_raises(ValueError, Bounds, max_payload_bytes=-1)


# ------------------------------------------------------------------ timeout vs unsupported


def test_timeout_and_unsupported_distinction_and_precedence() -> None:
    acc = _acceptance_map(_load_fixture())
    case_to = acc["E03-WP02-IF-005-COLLECT-TIMEOUT-RETRYABLE"]
    case_unsup = acc["E03-WP02-IF-006-COLLECT-UNSUPPORTED-NON-RETRYABLE"]
    case_dist = acc["E03-WP02-IF-007-TIMEOUT-VS-UNSUPPORTED-DISTINCTION"]

    expired_ctx = CollectorContext.with_deadline(case_to["input"]["timeout_seconds"])
    assert expired_ctx.expired is True
    res_to = StubCollector(records=({"id": "synthetic-1"},)).collect(ctx=expired_ctx)
    assert res_to.status.value == case_to["expected"]["status"]
    assert res_to.record_count == case_to["expected"]["record_count"]
    assert issubclass(CollectorTimeoutError, TimeoutError) is case_to["expected"]["is_timeout_error_subclass"]
    _assert_raises(CollectorTimeoutError, raise_for_status, OperationStatus.TIMEOUT)

    res_unsup = StubCollector(collect_status=OperationStatus.UNSUPPORTED).collect()
    assert res_unsup.status.value == case_unsup["expected"]["status"]
    assert res_unsup.record_count == case_unsup["expected"]["record_count"]
    assert issubclass(UnsupportedOperationError, TimeoutError) is case_unsup["expected"]["is_timeout_error_subclass"]
    assert issubclass(UnsupportedOperationError, CollectorContractError)
    _assert_raises(UnsupportedOperationError, raise_for_status, OperationStatus.UNSUPPORTED)

    assert (res_to.status is not res_unsup.status) is case_dist["expected"]["statuses_distinct"]
    assert not issubclass(CollectorTimeoutError, UnsupportedOperationError)
    assert not issubclass(UnsupportedOperationError, CollectorTimeoutError)
    assert not issubclass(CollectorTimeoutError, CollectorContractError)

    # Permanent capability gap takes precedence even when deadline has expired.
    unsup_with_expired = StubCollector(collect_status=OperationStatus.UNSUPPORTED).collect(
        ctx=CollectorContext(deadline=time.monotonic() - 5.0)
    )
    assert unsup_with_expired.status.value == case_dist["expected"]["unsupported_precedence_with_expired_deadline"]


# ------------------------------------------------------------------ backpressure, cancel, health


def test_backpressure_cancellation_context_and_health_states() -> None:
    acc = _acceptance_map(_load_fixture())
    case_bp = acc["E03-WP02-IF-008-COLLECT-BACKPRESSURE-AND-UNHEALTHY"]
    case_cancel = acc["E03-WP02-IF-009-COLLECT-CANCELLED-AND-IDEMPOTENT-CANCEL"]
    case_health = acc["E03-WP02-IF-010-HEALTH-STATE-AND-UNSUPPORTED-PLATFORM-BOUNDARY"]

    # Backpressure
    bp_stub = StubCollector(backpressure=case_bp["input"]["backpressure"])
    bp_res = bp_stub.collect()
    assert bp_res.status.value == case_bp["expected"]["status"]
    _assert_raises(BackpressureError, raise_for_status, OperationStatus.BACKPRESSURE)
    bp_health = bp_stub.health()
    assert isinstance(bp_health, HealthResult)
    assert bp_health.state.value == case_bp["expected"]["health_state"]
    assert bp_health.status.value == case_bp["expected"]["health_status"]
    assert bp_health.detail == case_bp["expected"]["health_detail"]

    # Cancellation via context and idempotent cancel()
    ctx_cancelled = CollectorContext(cancelled=case_cancel["input"]["context_cancelled"])
    _assert_raises(CollectorCancelledError, ctx_cancelled.raise_if_cancelled)
    assert StubCollector().collect(ctx=ctx_cancelled).status.value == case_cancel["expected"]["collect_status"]
    _assert_raises(CollectorCancelledError, raise_for_status, OperationStatus.CANCELLED)

    cancel_stub = StubCollector()
    ack1 = cancel_stub.cancel()
    ack2 = cancel_stub.cancel()
    for ack in (ack1, ack2):
        assert isinstance(ack, CancelResult)
        assert ack.status.value == case_cancel["expected"]["cancel_ack_status"]
        assert ack.acknowledged is case_cancel["expected"]["cancel_acknowledged"]
    assert cancel_stub.collect().status.value == case_cancel["expected"]["collect_status"]
    assert cancel_stub.health().state.value == case_cancel["expected"]["health_state_after_cancel"]

    # Health states, context deadline math, and raise_for_status coverage
    idle_health = StubCollector().health()
    assert idle_health.state.value == case_health["expected"]["idle_health_state"]
    assert idle_health.status.value == case_health["expected"]["idle_health_status"]
    assert {s.value for s in CollectorState} == {"idle", "probing", "collecting", "cancelled", "unhealthy"}

    assert raise_for_status(OperationStatus.OK) is None
    assert raise_for_status(OperationStatus.PARTIAL) is None
    _assert_raises(CollectorContractError, raise_for_status, OperationStatus.ERROR)

    no_deadline = CollectorContext.with_deadline(None)
    assert no_deadline.remaining() is None
    assert no_deadline.expired is False
    fixed = CollectorContext.with_deadline(5.0, now=100.0)
    assert fixed.remaining(now=102.5) == 2.5
    assert fixed.remaining(now=110.0) == 0.0
    _assert_raises(ValueError, CollectorContext.with_deadline, -0.5)


# ------------------------------------------------------------------ architectural & ST01 evidence


def test_three_collections_lineage_and_compute_opt_in_boundaries() -> None:
    fixture = _load_fixture()
    boundaries = fixture["preconditions"]["collection_boundaries"]
    assert boundaries["independent_schemas"] == [
        "user_data",
        "hardware_catalog",
        "software_catalog",
    ]
    assert boundaries["unit_specific_schema"] == "user_data"
    assert boundaries["catalog_schemas"] == ["hardware_catalog", "software_catalog"]
    assert boundaries["preserve_source_payload_lineage"] is True
    assert boundaries["unverified_fields_explicit"] is True
    assert boundaries["passive_discovery_separate_compute_opt_in_required"] is True
    assert boundaries["compute_opt_in_granted"] is False

    obs_schema = json.loads(OBS_SCHEMA_PATH.read_text(encoding="utf-8"))
    samples = fixture["canonical_lineage_samples"]
    assert {s["target_schema"] for s in samples} == {
        "user_data",
        "hardware_catalog",
        "software_catalog",
    }

    for sample in samples:
        for key in (
            "source_id",
            "source_record_id",
            "observed_at",
            "ingested_at",
            "collector_version",
            "schema_version",
            "raw_value",
            "normalized_value",
            "unverified_fields",
            "catalog_id",
            "match_confidence",
        ):
            assert key in sample
        assert isinstance(sample["unverified_fields"], list) and sample["unverified_fields"]
        assert UUID_RE.fullmatch(sample["source_id"])

        if sample["target_schema"] == "user_data":
            envelope_fields = {
                k: sample[k]
                for k in obs_schema["properties"]
                if k in sample
            }
            assert set(obs_schema["required"]) <= set(envelope_fields)
            assert UUID_RE.fullmatch(sample["device_id"])
            assert UUID_RE.fullmatch(sample["observation_id"])
            assert sample["tenant_id"]
            assert sample["passive_discovery"] is True
            assert sample["compute_opt_in_granted"] is False
        else:
            assert sample["contains_tenant_or_unit_identifiers"] is False
            assert "tenant_id" not in sample
            assert "device_id" not in sample


def test_st01_acceptance_cases_record_separated_evidence() -> None:
    fixture = _load_fixture()
    t01_case_ids = {c["case_id"] for c in fixture["cases"]}
    acceptance = fixture["acceptance_cases"]
    assert tuple(c["case_id"] for c in acceptance) == EXPECTED_ACCEPTANCE_IDS

    kinds_seen: set[str] = set()
    for entry in acceptance:
        assert {
            "case_id",
            "kind",
            "case_ref",
            "description",
            "preconditions",
            "input",
            "expected",
            "failure_state",
            "observed_outcome",
        }.issubset(entry)
        assert entry["kind"] in ALLOWED_KINDS
        kinds_seen.add(entry["kind"])
        assert entry["preconditions"]["offline_replay_only"] is True
        assert entry["preconditions"]["live_operations_allowed"] is False
        assert entry["observed_outcome"]["live_pass"] is False
        assert entry["observed_outcome"]["observed_via"] == "offline_contract_replay"
        if entry["case_ref"] is not None:
            assert entry["case_ref"] in t01_case_ids

    assert kinds_seen == ALLOWED_KINDS

    unsup = fixture["preconditions"]["unsupported_platforms_or_permissions"]
    assert unsup["unsupported_platform_example"] == "plan9"
    assert unsup["missing_permission_example"] == "privileged_kernel_probe_denied"
    assert unsup["unsupported_capability_probe_or_collect"] == "unsupported_non_retryable"
    assert unsup["expired_deadline_collect"] == "timeout_retryable"
    assert unsup["compute_participation_without_separate_opt_in"] == "refused_requires_separate_opt_in"
