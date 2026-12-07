"""Offline contract tests for UAD-E02-WP14-T02 (#281) and UAD-E02-WP14-T02-ST01 (#322).

Validates the synthetic acceptance evidence fixture at
`tests/fixtures/planning/e02/dedup.json` against the parent retry deduplication
contract (`packages/uad_deduplication/deduplication.py`,
`docs/planning/e02/dedup.md`, and `docs/architecture/three-collections.md`):
- Preserves all T01 top-level keys and all 5 T01 scenarios unchanged
- Required #281 case: delivers once (`accepted`), replays twice with identical
  bytes (`duplicate`, `duplicate`), then delivers an inconsistent payload with
  the same ID (`conflict`), verifying preserved forensic evidence (first payload
  never overwritten, both variants stored and digest-checked, immutable arrival-
  order `DeliveryEvent` ledger)
- Variant idempotence across multiple conflicting payloads
- Independent claims from different sources or different tenants never merge
- Forged or mismatched idempotency keys (`tenant_id`, `source_id`, or
  `source_record_id` mismatch) raise `DeliveryRejected` with zero side effects
- Boundary checks: empty payload bytes, tampered forensic payload detection
  (`ValueError`), and unknown digest lookup (`KeyError`)
- Cross-check of `scoped_key` and `content_digest` against merged upstream
  contracts (`observation_envelope.py` and `source_provenance.py`)
- ST01 separate recording of `preconditions`, `input`, `expected`,
  `failure_state`, and `observed_outcome` (`live_pass=False`), unsupported
  platform/live-operation refusals, PostgreSQL three-collection separation,
  source payload lineage with explicit unverified fields, and separate compute
  opt-in gating

Standard library only (Python >= 3.12); 100% offline, read-only, synthetic data.
"""

from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e02" / "dedup.json"
DOC_PATH = ROOT / "docs" / "planning" / "e02" / "dedup.md"
PARENT_MODULE_PATH = ROOT / "packages" / "uad_deduplication" / "deduplication.py"
PARENT_TEST_PATH = ROOT / "packages" / "uad_deduplication" / "tests" / "test_deduplication.py"
ENVELOPE_MODULE_PATH = ROOT / "schemas" / "observations" / "observation-envelope" / "observation_envelope.py"
PROVENANCE_MODULE_PATH = ROOT / "packages" / "uad_provenance" / "source_provenance.py"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"

EXPECTED_T01_SCENARIOS = (
    "replay-twice-then-inconsistent-payload",
    "conflict-variants-are-each-idempotent",
    "independent-sources-never-merge",
    "same-record-two-tenants-never-merge",
    "forged-key-rejected",
)

ALLOWED_KINDS = frozenset({"positive", "negative", "boundary"})

_FORBIDDEN_SECRET_PATTERNS = (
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


def _load_module(mod_name: str, path: Path) -> Any:
    """Load a module by file path with sys.modules registered pre-exec."""
    if mod_name in sys.modules:
        return sys.modules[mod_name]
    spec = importlib.util.spec_from_file_location(mod_name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


dd = _load_module("uad_e02_wp14_t01_deduplication", PARENT_MODULE_PATH)


def _load_fixture() -> dict[str, Any]:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def _scenario(fixture: dict[str, Any], name: str) -> dict[str, Any]:
    return next(s for s in fixture["scenarios"] if s["name"] == name)


def _acceptance_case(fixture: dict[str, Any], case_id: str) -> dict[str, Any]:
    return next(c for c in fixture["acceptance_cases"] if c["case_id"] == case_id)


def _build_deliveries(scenario: dict[str, Any]) -> list[dict[str, Any]]:
    deliveries = []
    for item in scenario["deliveries"]:
        delivery = dict(item, payload=item["payload_text"].encode("utf-8"))
        delivery.setdefault(
            "idempotency_key",
            dd.scoped_key(item["tenant_id"], item["source_id"], item["source_record_id"]),
        )
        deliveries.append(delivery)
    return deliveries


def _collect_keys(node: Any) -> set[str]:
    keys: set[str] = set()
    if isinstance(node, dict):
        for key, value in node.items():
            keys.add(str(key).lower())
            keys.update(_collect_keys(value))
    elif isinstance(node, list):
        for item in node:
            keys.update(_collect_keys(item))
    return keys


# ------------------------------------------------------------------ layout & safety


def test_deliverable_paths_and_no_unwanted_init_files() -> None:
    assert FIXTURE_PATH.is_file()
    assert DOC_PATH.is_file()
    assert PARENT_MODULE_PATH.is_file()
    assert PARENT_TEST_PATH.is_file()
    assert ENVELOPE_MODULE_PATH.is_file()
    assert PROVENANCE_MODULE_PATH.is_file()
    assert THREE_COLLECTIONS_PATH.is_file()

    for directory in (
        ROOT / "tests" / "contracts",
        ROOT / "tests" / "fixtures" / "planning" / "e02",
        ROOT / "docs" / "planning" / "e02",
        ROOT / "packages" / "deduplication",
        ROOT / "packages" / "deduplication" / "deduplication",
    ):
        assert not (directory / "__init__.py").exists(), directory


def test_fixture_is_synthetic_offline_and_free_of_secrets() -> None:
    raw = FIXTURE_PATH.read_text(encoding="utf-8")
    for pattern in _FORBIDDEN_SECRET_PATTERNS:
        assert pattern not in raw, pattern

    fixture = json.loads(raw)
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

    assert not (_collect_keys(fixture) & _FORBIDDEN_CREDENTIAL_AND_TELEMETRY_KEYS)


# ------------------------------------------------------------------ parent T01 preservation & replay


def test_t01_scenarios_preserved_and_pass_parent_runner() -> None:
    fixture = _load_fixture()
    scenario_names = [s["name"] for s in fixture["scenarios"]]
    for expected_name in EXPECTED_T01_SCENARIOS:
        assert expected_name in scenario_names

    failures = dd.run_fixture(FIXTURE_PATH)
    assert failures == [], failures


# ------------------------------------------------------------------ required & core acceptance cases


def test_dedup_001_replay_twice_then_inconsistent_payload_preserves_forensic_evidence() -> None:
    fixture = _load_fixture()
    case = _acceptance_case(fixture, "DEDUP-001-REPLAY-TWICE-THEN-INCONSISTENT-PAYLOAD")
    scenario = _scenario(fixture, case["scenario_ref"])
    deliveries = _build_deliveries(scenario)

    ledger = dd.DedupLedger()
    outcomes = [ledger.deliver(d) for d in deliveries]
    assert outcomes == case["expected"]["outcomes"]
    assert outcomes == ["accepted", "duplicate", "duplicate", "conflict"]

    key = deliveries[0]["idempotency_key"]
    assert key == case["input"]["idempotency_key"]
    assert len(ledger.keys()) == case["expected"]["keys"] == 1
    assert len(ledger.conflicts()) == case["expected"]["conflicted_keys"] == 1

    record = ledger.record(key)
    first_digest = dd.content_digest(deliveries[0]["payload"])
    conflict_digest = dd.content_digest(deliveries[3]["payload"])
    assert record["status"] == case["expected"]["record_status"] == "conflicted"
    assert record["first_digest"] == case["expected"]["first_digest"] == first_digest
    assert record["variants"] == case["expected"]["variant_digests"] == [first_digest, conflict_digest]
    assert record["deliveries"] == [1, 2, 3, 4]

    # Both exact payloads are retained and digest-verified on read; first payload is never overwritten.
    assert ledger.payload(first_digest) == deliveries[0]["payload"]
    assert ledger.payload(conflict_digest) == deliveries[3]["payload"]
    assert ledger.payload(first_digest) != ledger.payload(conflict_digest)

    # Forensic arrival-order event log is complete and immutable.
    assert len(ledger.events) == case["expected"]["events"] == 4
    for idx, (event, delivery, outcome) in enumerate(zip(ledger.events, deliveries, outcomes), start=1):
        assert event.sequence == idx
        assert event.key == key
        assert event.observation_id == delivery["observation_id"]
        assert event.delivered_at == delivery["delivered_at"]
        assert event.digest == dd.content_digest(delivery["payload"])
        assert event.outcome == outcome

    try:
        ledger.events[0].outcome = "mutated"
    except AttributeError:
        pass
    else:
        raise AssertionError("DeliveryEvent must be frozen/immutable")


def test_dedup_002_conflict_variants_are_each_idempotent() -> None:
    fixture = _load_fixture()
    case = _acceptance_case(fixture, "DEDUP-002-CONFLICT-VARIANTS-EACH-IDEMPOTENT")
    scenario = _scenario(fixture, case["scenario_ref"])
    deliveries = _build_deliveries(scenario)

    ledger = dd.DedupLedger()
    outcomes = [ledger.deliver(d) for d in deliveries]
    assert outcomes == case["expected"]["outcomes"]

    record = ledger.record(deliveries[0]["idempotency_key"])
    assert record["status"] == "conflicted"
    assert record["first_digest"] == case["expected"]["first_digest"]
    assert record["variants"] == case["expected"]["variant_digests"]
    assert len(ledger.keys()) == case["expected"]["keys"]
    assert len(ledger.conflicts()) == case["expected"]["conflicted_keys"]
    assert len(ledger.events) == case["expected"]["events"]
    for variant_digest, delivery in zip(
        record["variants"],
        (deliveries[0], deliveries[1], deliveries[3]),
    ):
        assert ledger.payload(variant_digest) == delivery["payload"]


def test_dedup_003_independent_sources_never_merge() -> None:
    fixture = _load_fixture()
    case = _acceptance_case(fixture, "DEDUP-003-INDEPENDENT-SOURCES-NEVER-MERGE")
    scenario = _scenario(fixture, case["scenario_ref"])
    deliveries = _build_deliveries(scenario)

    ledger = dd.DedupLedger()
    outcomes = [ledger.deliver(d) for d in deliveries]
    assert outcomes == case["expected"]["outcomes"] == ["accepted", "accepted"]
    assert len(ledger.keys()) == case["expected"]["keys"] == 2
    assert len(ledger.conflicts()) == case["expected"]["conflicted_keys"] == 0
    assert len(ledger.events) == case["expected"]["events"] == 2
    assert deliveries[0]["idempotency_key"] != deliveries[1]["idempotency_key"]


def test_dedup_004_cross_tenant_isolation_never_merges() -> None:
    fixture = _load_fixture()
    case = _acceptance_case(fixture, "DEDUP-004-CROSS-TENANT-ISOLATION-NEVER-MERGE")
    scenario = _scenario(fixture, case["scenario_ref"])
    deliveries = _build_deliveries(scenario)

    ledger = dd.DedupLedger()
    outcomes = [ledger.deliver(d) for d in deliveries]
    assert outcomes == case["expected"]["outcomes"] == ["accepted", "accepted"]
    assert len(ledger.keys()) == case["expected"]["keys"] == 2
    assert len(ledger.conflicts()) == case["expected"]["conflicted_keys"] == 0
    assert len(ledger.events) == case["expected"]["events"] == 2
    for d in deliveries:
        rec = ledger.record(d["idempotency_key"])
        assert rec["status"] == "single"
        assert ledger.payload(rec["first_digest"]) == d["payload"]


def test_dedup_005_forged_key_rejected_without_side_effects() -> None:
    fixture = _load_fixture()
    case = _acceptance_case(fixture, "DEDUP-005-FORGED-KEY-REJECTED-NO-STATE")
    scenario = _scenario(fixture, case["scenario_ref"])
    deliveries = _build_deliveries(scenario)

    ledger = dd.DedupLedger()
    assert ledger.deliver(deliveries[0]) == "accepted"

    try:
        ledger.deliver(deliveries[1])
    except dd.DeliveryRejected as exc:
        assert case["failure_state"]["reason"] in str(exc)
    else:
        raise AssertionError("forged tenant key must raise DeliveryRejected")

    assert len(ledger.keys()) == case["expected"]["keys"] == 1
    assert len(ledger.conflicts()) == case["expected"]["conflicted_keys"] == 0
    assert len(ledger.events) == case["expected"]["events"] == 1

    forged_digest = dd.content_digest(deliveries[1]["payload"])
    try:
        ledger.payload(forged_digest)
    except KeyError:
        pass
    else:
        raise AssertionError("rejected forged delivery must not persist payload")


def test_dedup_006_key_mismatches_empty_payload_and_tamper_detection() -> None:
    fixture = _load_fixture()
    case = _acceptance_case(fixture, "DEDUP-006-KEY-MISMATCH-EMPTY-PAYLOAD-AND-TAMPER-INTEGRITY")
    inp = case["input"]
    exp = case["expected"]

    ledger = dd.DedupLedger()
    valid_key = dd.scoped_key(inp["tenant_id"], inp["source_id"], inp["source_record_id"])

    # Source mismatch with supplied key raises DeliveryRejected and writes nothing.
    try:
        ledger.deliver(
            {
                "tenant_id": inp["tenant_id"],
                "source_id": inp["other_source_id"],
                "source_record_id": inp["source_record_id"],
                "observation_id": "synthetic-obs-source-mismatch",
                "delivered_at": "2026-01-01T00:00:01Z",
                "payload": b"{}",
                "idempotency_key": valid_key,
            }
        )
    except dd.DeliveryRejected:
        pass
    else:
        raise AssertionError("source_id mismatch must raise DeliveryRejected")

    # source_record_id mismatch with supplied key raises DeliveryRejected and writes nothing.
    try:
        ledger.deliver(
            {
                "tenant_id": inp["tenant_id"],
                "source_id": inp["source_id"],
                "source_record_id": inp["other_source_record_id"],
                "observation_id": "synthetic-obs-record-mismatch",
                "delivered_at": "2026-01-01T00:00:02Z",
                "payload": b"{}",
                "idempotency_key": valid_key,
            }
        )
    except dd.DeliveryRejected:
        pass
    else:
        raise AssertionError("source_record_id mismatch must raise DeliveryRejected")

    assert ledger.keys() == []
    assert ledger.events == []

    # Empty payload boundary is accepted and distinct from non-empty payload.
    empty_bytes = inp["empty_payload_text"].encode("utf-8")
    non_empty_bytes = inp["non_empty_payload_text"].encode("utf-8")
    assert dd.content_digest(empty_bytes) == exp["empty_payload_digest"]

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
    assert [out1, out2] == exp["empty_then_non_empty_outcomes"] == ["accepted", "conflict"]
    assert ledger.payload(exp["empty_payload_digest"]) == b""

    # Tampering with stored forensic bytes is caught by digest verification on read.
    ledger._payloads[exp["empty_payload_digest"]] = b"tampered"
    try:
        ledger.payload(exp["empty_payload_digest"])
    except ValueError as exc:
        assert "no longer matches" in str(exc)
    else:
        raise AssertionError("tampered forensic payload must raise ValueError")

    # Looking up an unseen digest raises KeyError.
    try:
        ledger.payload("sha256:" + "0" * 64)
    except KeyError:
        pass
    else:
        raise AssertionError("unknown digest must raise KeyError")


# ------------------------------------------------------------------ ST01 & architectural boundaries


def test_acceptance_cases_record_input_expected_failure_and_observed_separately() -> None:
    fixture = _load_fixture()
    cases = fixture["acceptance_cases"]
    assert len(cases) == 7

    required_keys = {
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
    for case in cases:
        assert required_keys <= set(case.keys()), case.get("case_id")
        assert case["kind"] in ALLOWED_KINDS, case["case_id"]
        assert case["preconditions"]["offline_replay_only"] is True
        assert case["preconditions"]["live_operations_allowed"] is False
        assert case["observed_outcome"]["live_pass"] is False
        assert case["observed_outcome"]["offline_verification"] is True
        assert case["observed_outcome"]["actions_executed"] == []


def test_dedup_007_architectural_boundaries_lineage_and_unsupported_platform() -> None:
    fixture = _load_fixture()
    case = _acceptance_case(fixture, "DEDUP-007-UNSUPPORTED-PLATFORM-AND-COLLECTION-BOUNDARIES")
    bounds = fixture["preconditions"]["collection_boundaries"]
    unsupported = fixture["preconditions"]["unsupported_platforms_or_permissions"]

    assert bounds["independent_schemas"] == ["user_data", "hardware_catalog", "software_catalog"]
    assert bounds["unit_specific_schema"] == "user_data"
    assert bounds["catalog_schemas"] == ["hardware_catalog", "software_catalog"]
    assert bounds["preserve_source_payload_lineage"] is True
    assert bounds["unverified_fields_explicit"] is True
    assert bounds["passive_discovery_separate_compute_opt_in_required"] is True
    assert bounds["compute_opt_in_granted"] is False

    assert unsupported["live_database_or_broker_replay"] == case["expected"]["live_operation_disposition"]
    assert case["input"]["unsupported_platform"] not in fixture["preconditions"]["supported_platforms"]
    assert case["expected"]["unsupported_platform_disposition"] == "refused_unsupported_platform"
    assert case["expected"]["compute_participation_allowed"] is False

    three_collections = THREE_COLLECTIONS_PATH.read_text(encoding="utf-8")
    for schema in ("user_data", "hardware_catalog", "software_catalog"):
        assert schema in three_collections

    samples = {s["sample_id"]: s for s in fixture["canonical_lineage_samples"]}
    for sample_id in case["input"]["lineage_sample_ids"]:
        sample = samples[sample_id]
        assert sample["target_schema"] == "user_data"
        assert sample["source_id"]
        assert sample["source_record_id"]
        assert sample["observation_id"]
        assert sample["raw_digest"].startswith("sha256:")
        assert sample["raw_value"]
        assert sample["normalized_value"]
        assert sample["unverified_fields"]
        assert sample["passive_discovery"] is True
        assert sample["compute_opt_in_granted"] is False
        raw_bytes = json.dumps(sample["raw_value"], separators=(",", ":")).encode("utf-8")
        assert dd.content_digest(raw_bytes) == sample["raw_digest"]
        assert dd.scoped_key(sample["tenant_id"], sample["source_id"], sample["source_record_id"]) == sample["idempotency_key"]


# ------------------------------------------------------------------ upstream contracts & negative controls


def test_key_and_digest_align_with_envelope_and_provenance_contracts() -> None:
    envelope = _load_module("uad_e02_wp10_t01_envelope_for_wp14_t02", ENVELOPE_MODULE_PATH)
    provenance = _load_module("uad_e02_wp11_t01_provenance_for_wp14_t02", PROVENANCE_MODULE_PATH)

    tenant_id = "7d1f0c52-3e8a-4b6e-9f21-0a5c3b7e8d14"
    source_id = "b418a908-a91a-4e19-aea9-6313375a8a53"
    record_id = "synthetic-boinc-cpu-observation"
    payload = b'{"label":"Example CPU A","logical_cpus":8}'

    assert dd.scoped_key(tenant_id, source_id, record_id) == envelope.idempotency_key(tenant_id, source_id, record_id)
    assert dd.content_digest(payload) == provenance.sha256(payload)


def test_negative_controls_catch_overwrite_source_merge_and_unchecked_key() -> None:
    # 1. Overwriting first payload on conflict must fail the fixture.
    original_deliver = dd.DedupLedger.deliver

    def overwrite_on_conflict(self: Any, delivery: dict[str, Any]) -> str:
        outcome = original_deliver(self, delivery)
        if outcome == "conflict":
            record = self._records[delivery["idempotency_key"]]
            record["variants"] = [record["variants"][-1]]
            self._payloads = {d: p for d, p in self._payloads.items() if d in record["variants"]}
        return outcome

    dd.DedupLedger.deliver = overwrite_on_conflict
    try:
        failures = dd.run_fixture(FIXTURE_PATH)
    finally:
        dd.DedupLedger.deliver = original_deliver
    assert any("not preserved" in failure for failure in failures)

    # 2. Ignoring source_id in scoped_key must fail independent-sources-never-merge.
    original_scoped_key = dd.scoped_key
    dd.scoped_key = lambda tenant, source, record: original_scoped_key(tenant, "synthetic-any-source", record)
    try:
        failures = dd.run_fixture(FIXTURE_PATH)
    finally:
        dd.scoped_key = original_scoped_key
    assert any(failure.startswith("independent-sources-never-merge") for failure in failures)

    # 3. Skipping key verification allows tenant B's forged delivery into tenant A's record.
    dd.scoped_key = lambda tenant, source, record: "synthetic-unchecked-key"
    try:
        fixture = _load_fixture()
        deliveries = _build_deliveries(_scenario(fixture, "forged-key-rejected"))
        ledger = dd.DedupLedger()
        ledger.deliver(dict(deliveries[0], idempotency_key="synthetic-unchecked-key"))
        forged_outcome = ledger.deliver(dict(deliveries[1], idempotency_key="synthetic-unchecked-key"))
    finally:
        dd.scoped_key = original_scoped_key
    assert forged_outcome == "conflict"
