"""Offline contract tests for UAD-E18-WP22-T01 (#1408).

Verifies defect-linked synthetic regressions across:
  - identity (including duplicate source IDs on distinct tenants)
  - stale snapshots (including daylight-transition spring-forward/fall-back)
  - passive sources (discovery-only gate, control-key refusal, explicit unverified)
  - consent changes (withdrawal at DST boundary, passive-vs-compute isolation, notice revision)

Also verifies PostgreSQL three-collection separation, golden fixture replay
before/after scoped edits, explicit unsupported-input recording, deterministic
seeded reruns, and sanitized failure receipts without hosted state or secrets.

100% offline, Python 3.12+ stdlib + pytest only, synthetic fixtures only.
"""
from __future__ import annotations

import copy
import importlib.util
import json
from pathlib import Path
import re
import socket
import subprocess
import sys
from typing import Any
import urllib.request

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"

VERIFIER_PATH = ROOT / "tests" / "contracts" / "e18_wp22_preserve_defect_linked_inventory.py"
FIXTURE_PATH = (
    ROOT / "tests" / "fixtures" / "observations" / "e18-wp22-defect-linked-inventory.json"
)

LOCAL_PATH_RE = re.compile(
    r"(?i)(?:/Users/[A-Za-z0-9._-]+/|/home/[A-Za-z0-9._-]+/|C:\\\\?Users\\\\?[A-Za-z0-9._-]+\\\\?)"
)


def _load_verifier() -> Any:
    name = "e18_wp22_preserve_defect_linked_inventory"
    if name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(name, VERIFIER_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


v = _load_verifier()
FIXTURE_TEXT = FIXTURE_PATH.read_text(encoding="utf-8")
FIXTURE: dict[str, Any] = json.loads(FIXTURE_TEXT)


def _fresh_verifier(
    *,
    fixture: dict[str, Any] | None = None,
    execution_grade: str = "offline-synthetic",
) -> Any:
    return v.DefectLinkedInventoryVerifier(
        fixture=fixture if fixture is not None else FIXTURE,
        execution_grade=execution_grade,
    )


# ---------------------------------------------------------------------------
# 1. Fixture hygiene, tracked links, and repository invariants
# ---------------------------------------------------------------------------


def test_fixture_hygiene_and_repo_invariants() -> None:
    assert FIXTURE["work_item"] == "UAD-E18-WP22-T01"
    assert FIXTURE["issue"] == 1408
    assert FIXTURE["parent_work_item"] == "UAD-E18-WP22"
    assert FIXTURE["parent_issue"] == 1386
    assert FIXTURE["synthetic_only"] is True
    assert FIXTURE["live_evidence"] is False
    assert FIXTURE["contains_real_pii_or_serials"] is False
    assert FIXTURE["passive_discovery_only"] is True
    assert FIXTURE["compute_opt_in_granted"] is False
    assert set(FIXTURE["allowed_execution_grades"]) == set(v.ALLOWED_EXECUTION_GRADES)

    assert not (ROOT / "db").exists()
    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()
    assert LOCAL_PATH_RE.search(FIXTURE_TEXT) is None
    assert LOCAL_PATH_RE.search(VERIFIER_PATH.read_text(encoding="utf-8")) is None
    assert v.find_sensitive_leaks(FIXTURE) == []

    verifier = _fresh_verifier()
    verifier.validate_fixture_metadata()
    revision = verifier.source_revision_manifest()
    assert len(revision["pinned_contract_digests"]) == len(FIXTURE["pinned_contract_paths"])
    for digest in revision["pinned_contract_digests"].values():
        assert digest.startswith("sha256:")


def test_all_four_regression_categories_and_tracked_links_present() -> None:
    categories = {r["category"] for r in FIXTURE["regressions"]}
    assert categories == set(v.REGRESSION_CATEGORIES)
    for entry in FIXTURE["regressions"]:
        assert entry["tracked_issue"].strip()
        assert (ROOT / entry["tracked_decision"]).is_file()
        assert entry["synthetic_only"] is True
        assert entry["live_evidence"] is False
        assert isinstance(entry["seed"], int)


# ---------------------------------------------------------------------------
# 2. Offline I/O guard blocks network and subprocess attempts
# ---------------------------------------------------------------------------


def test_offline_io_guard_blocks_external_network_and_subprocesses() -> None:
    with v.OfflineIoGuard() as guard:
        with pytest.raises(PermissionError, match="external network disabled"):
            socket.create_connection(("192.0.2.10", 443), timeout=1)
        with pytest.raises(PermissionError, match="external network disabled"):
            urllib.request.urlopen("https://prod.example.invalid/v1/inventory")
        with pytest.raises(PermissionError, match="subprocess execution disabled"):
            subprocess.run(["echo", "synthetic"], check=False)

    assert guard.external_io_count == 3
    assert len(guard.network_attempts) == 2
    assert len(guard.subprocess_attempts) == 1


# ---------------------------------------------------------------------------
# 3. Parametrized defect-linked regressions (all 4 domains)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "entry",
    FIXTURE["regressions"],
    ids=[r["regression_id"] for r in FIXTURE["regressions"]],
)
def test_defect_linked_regression_passes_deterministically(entry: dict[str, Any]) -> None:
    verifier = _fresh_verifier()
    outcome = verifier.run_regression(entry)
    assert outcome.passed is True, outcome.failing_assertion
    assert outcome.failing_assertion is None
    assert outcome.output_digest.startswith("sha256:")


# ---------------------------------------------------------------------------
# 4. Duplicate source IDs on distinct tenants (identity & provenance isolation)
# ---------------------------------------------------------------------------


def test_duplicate_source_ids_on_distinct_tenants_never_collide_or_leak() -> None:
    id_reg = next(r for r in FIXTURE["regressions"] if r["regression_id"] == "REG-E18-WP22-ID-001")
    inp = id_reg["fixed_input"]

    verifier = _fresh_verifier()
    outcome = verifier.run_regression(id_reg)
    assert outcome.passed is True
    assert outcome.details["tokens_distinct"] is True
    assert outcome.details["dedup_keys_distinct"] is True
    assert outcome.details["resolved_a"] != outcome.details["resolved_b"]
    assert outcome.details["cross_tenant_provenance_blocked"] is True

    # Direct negative check: same local_id + source_id across tenants never returns wrong tenant device.
    secret = b"synthetic-e18-wp22-unit-test-key"
    reg = v.DeviceRegistry(secret=secret)
    dev_a = reg.enroll(inp["tenant_a"], "e-alpha", inp["at"])
    reg.bind_source(inp["tenant_a"], dev_a, inp["source_id"], inp["local_id"], inp["at"])
    assert reg.resolve(inp["tenant_b"], inp["source_id"], inp["local_id"]) is None
    with pytest.raises(v.UnknownDevice):
        reg.rotate_credential(inp["tenant_b"], dev_a, inp["at"])


# ---------------------------------------------------------------------------
# 5. Daylight-transition timestamps & golden fixture replay before/after edits
# ---------------------------------------------------------------------------


def test_daylight_transition_timestamps_and_naive_rejection() -> None:
    # Spring-forward: 01:59:59-05:00 -> 03:00:01-04:00 are 2 seconds apart in UTC.
    spring_before = v.parse_iso_utc("2026-03-08T01:59:59-05:00")
    spring_after = v.parse_iso_utc("2026-03-08T03:00:01-04:00")
    assert (spring_after - spring_before).total_seconds() == 2

    # Fall-back: identical local wall clock 01:30:00 in -04:00 vs -05:00 are 1 hour apart in UTC.
    fall_first = v.parse_iso_utc("2026-11-01T01:30:00-04:00")
    fall_second = v.parse_iso_utc("2026-11-01T01:30:00-05:00")
    assert (fall_second - fall_first).total_seconds() == 3600

    # Naive timestamp lacking explicit offset must fail closed rather than guessing DST fold.
    with pytest.raises(v.DefectRegressionError) as exc_info:
        v.parse_iso_utc("2026-11-01T01:30:00")
    assert exc_info.value.code == "naive_timestamp_unsupported"
    assert exc_info.value.unverified_fields == ["timestamp_timezone_offset"]


def test_golden_replay_before_and_after_scoped_edits(tmp_path: Path) -> None:
    dst_reg = next(r for r in FIXTURE["regressions"] if r["regression_id"] == "REG-E18-WP22-STALE-002")
    golden = dst_reg["fixed_input"]["golden_replay"]
    items = golden["items"]
    spec_raw = golden["spec"]
    pinned_input_digest = v.replay_history.input_digest(items)
    assert pinned_input_digest == dst_reg["expected_output"]["replay_input_digest"]

    def _make_spec(version: str, batch_size: int) -> Any:
        return v.replay_history.ReplaySpec(
            tenant_id=spec_raw["tenant_id"],
            window_start=spec_raw["window_start"],
            window_end=spec_raw["window_end"],
            input_digest=pinned_input_digest,
            normalizer_version=spec_raw["normalizer_version"],
            schema_versions=tuple(spec_raw["schema_versions"]),
            projection_version=version,
            batch_size=batch_size,
            approvals=tuple(spec_raw["approvals"]),
        )

    store = v.replay_history.ProjectionStore(tmp_path / "golden-replay.sqlite")
    try:
        before = v.replay_history.replay(_make_spec("replay-e18-wp22-before", 2), items, store)
        after = v.replay_history.replay(
            _make_spec("replay-e18-wp22-after", 1),
            list(reversed(items)),
            store,
        )
        assert before["output_digest"] == dst_reg["expected_output"]["replay_output_digest"]
        assert after["output_digest"] == before["output_digest"]
        assert store.rows("replay-e18-wp22-before") == store.rows("replay-e18-wp22-after")

        # Scoped mutation after pinning must fail closed (`input_not_pinned`).
        tampered = copy.deepcopy(items)
        tampered[0]["envelope"]["raw_value"]["p_ncpus"] = 64
        with pytest.raises(v.replay_history.ReplayRefused) as refused:
            v.replay_history.replay(_make_spec("replay-e18-wp22-tampered", 2), tampered, store)
        assert refused.value.reason == "input_not_pinned"
    finally:
        store.close()


# ---------------------------------------------------------------------------
# 6. Three-collection separation, execution grade, and unsupported inputs
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("collection", ["hardware_catalog", "software_catalog"])
@pytest.mark.parametrize(
    "unit_key",
    ["device_id", "tenant_id", "serial_number", "mac_address", "raw_payload"],
)
def test_catalog_collections_reject_unit_identifiers(collection: str, unit_key: str) -> None:
    record = {"catalog_id": "cat-synthetic-wp22", unit_key: "synthetic-unit-value"}
    with pytest.raises(v.DefectRegressionError) as exc_info:
        v.validate_collection_boundary(collection, record)
    assert exc_info.value.code == "catalog_unit_identifier_prohibited"


def test_user_data_collection_accepts_unit_records_and_unknown_collection_rejected() -> None:
    v.validate_collection_boundary(
        "user_data",
        {"tenant_id": "aaaa0001-0000-4000-8000-000000000001", "device_id": "11111111-1111-4111-8111-111111111101"},
    )
    with pytest.raises(v.DefectRegressionError) as exc_info:
        v.validate_collection_boundary("mixed_collection", {})
    assert exc_info.value.code == "unknown_collection"


@pytest.mark.parametrize(
    "bad_grade",
    ["live-production", "live-device", "unapproved-runner"],
)
def test_live_or_unapproved_execution_grades_fail_closed(bad_grade: str) -> None:
    with pytest.raises(v.DefectRegressionError) as exc_info:
        _fresh_verifier(execution_grade=bad_grade)
    assert exc_info.value.code == "unsupported_execution_grade_or_live_evidence"
    assert exc_info.value.unverified_fields == ["execution_grade_attestation"]


def test_missing_tracked_link_in_regression_fails_validation() -> None:
    broken = copy.deepcopy(FIXTURE)
    broken["regressions"][0]["tracked_decision"] = ""
    verifier = _fresh_verifier(fixture=broken)
    with pytest.raises(v.DefectRegressionError) as exc_info:
        verifier.validate_fixture_metadata()
    assert exc_info.value.code == "missing_tracked_link"


def test_unsupported_inputs_are_explicitly_recorded() -> None:
    verifier = _fresh_verifier()
    summary = verifier.replay_all()
    assert summary["unsupported_inputs_recorded"] == len(FIXTURE["unsupported_inputs"])
    for rec, expected in zip(verifier.unsupported_records, FIXTURE["unsupported_inputs"]):
        assert rec.input_id == expected["input_id"]
        assert rec.disposition == "unsupported"
        assert rec.accepted is False
        assert rec.reason_code == expected["expected_reason"]
        assert list(rec.unverified_fields) == expected["unverified_fields"]


# ---------------------------------------------------------------------------
# 7. Deterministic seeded reruns & sanitized failure receipts
# ---------------------------------------------------------------------------


def test_two_isolated_reruns_reproduce_identical_outputs() -> None:
    run_one = _fresh_verifier(execution_grade="offline-synthetic").replay_all()
    run_two = _fresh_verifier(execution_grade="approved-isolated-runner").replay_all()

    assert run_one["valid"] is True and run_two["valid"] is True
    assert run_one["summary_digest"] == run_two["summary_digest"]
    assert [
        (o.regression_id, o.seed, o.output_digest) for o in run_one["outcomes"]
    ] == [
        (o.regression_id, o.seed, o.output_digest) for o in run_two["outcomes"]
    ]


def test_failure_receipt_records_seed_revision_assertion_and_scrubs_secrets() -> None:
    # Simulate a failing regression and inject synthetic secret-like evidence to verify redaction.
    mutated = copy.deepcopy(FIXTURE)
    mutated["regressions"][0]["expected_output"]["dedup_total_keys"] = 999

    run_a = _fresh_verifier(fixture=mutated).replay_all(fail_on_regression_mismatch=False)
    run_b = _fresh_verifier(fixture=mutated).replay_all(fail_on_regression_mismatch=False)

    assert run_a["valid"] is False
    assert len(run_a["failure_receipts"]) == 1
    receipt_a = run_a["failure_receipts"][0]
    receipt_b = run_b["failure_receipts"][0]
    assert receipt_a == receipt_b
    assert receipt_a["regression_id"] == "REG-E18-WP22-ID-001"
    assert receipt_a["seed"] == mutated["regressions"][0]["seed"]
    assert receipt_a["hosted_state_required"] is False
    assert receipt_a["synthetic_only"] is True
    assert receipt_a["source_revision"]["pinned_contract_digests"]
    assert "expected" in receipt_a["failing_assertion"]
    assert v.find_sensitive_leaks(receipt_a) == []

    # Verify explicit secret/path redaction in standalone failure receipts.
    synthetic_token = "ghp_" + "syntheticTestOnly0000000000001"
    tainted_receipt = v.build_failure_receipt(
        regression_id="REG-E18-WP22-ID-001",
        seed=220140801,
        source_revision=receipt_a["source_revision"],
        failing_assertion="dedup_total_keys mismatch",
        evidence={
            "api_key": "example-secret-value-redacted",
            "diagnostic": f"prefix {synthetic_token} suffix",
            "path_note": "/Users/example/worktree/item.json",
        },
    )
    rendered = json.dumps(tainted_receipt)
    assert synthetic_token not in rendered
    assert "example-secret-value-redacted" not in rendered
    assert tainted_receipt["evidence"]["api_key"] == "[REDACTED]"
    assert tainted_receipt["evidence"]["diagnostic"] == "[REDACTED]"
    assert v.find_sensitive_leaks(tainted_receipt) == []
