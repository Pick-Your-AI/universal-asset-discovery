"""Contract and rolling-handoff tests for deploy/api/rollout.yaml.

Covers UAD-E17-WP11 (#1267), UAD-E17-WP11-T01 (#1288), and
UAD-E17-WP11-T01-ST01 (#1311). 100% offline, Python 3.12+ stdlib only,
synthetic fixtures only.
"""
from __future__ import annotations

import copy
import importlib.util
import json
from pathlib import Path
import sys
import threading

import pytest

ROOT = Path(__file__).resolve().parents[2]
MOD_PATH = ROOT / "deploy" / "api" / "e17_wp11_stage_a_compatible_api_rollout.py"
_SPEC = importlib.util.spec_from_file_location(
    "e17_wp11_stage_a_compatible_api_rollout", MOD_PATH
)
assert _SPEC is not None and _SPEC.loader is not None
rollout = importlib.util.module_from_spec(_SPEC)
sys.modules[_SPEC.name] = rollout
_SPEC.loader.exec_module(rollout)

ROLLOUT_YAML = ROOT / "deploy" / "api" / "rollout.yaml"
DOC_PATH = ROOT / "docs" / "release" / "stage-a-compatible-api-rollout.md"


def _ready_state() -> rollout.SchemaState:
    return rollout.SchemaState(
        current_revision="0002",
        pending_migrations=(),
        applied_phase="expand",
        active_readers=(1, 2),
        ledger_checksum_valid=True,
        database_reachable=True,
    )


# ---------------------------------------------------------------------------
# 1. Deliverables, manifest contract, and cross-artifact alignment
# ---------------------------------------------------------------------------


def test_deliverables_exist_and_align_with_image_and_expand_contracts() -> None:
    assert ROLLOUT_YAML.is_file()
    assert DOC_PATH.is_file()
    doc_text = DOC_PATH.read_text(encoding="utf-8")
    assert "deploy/api/rollout.yaml" in doc_text
    assert "UAD-E17-WP11-T01" in doc_text

    manifest = rollout.load_rollout_manifest(ROLLOUT_YAML)
    validated = rollout.validate_rollout_manifest(manifest)
    assert validated["metadata"]["service"] == "uad-api"
    assert validated["schema_compatibility"]["supported_expand_window"]["allowed_revisions"] == ["0002"]
    assert validated["schema_compatibility"]["supported_expand_window"]["required_readers"] == [1, 2]
    assert validated["schema_compatibility"]["supported_expand_window"]["supported_api_versions"] == [
        "1.0.0",
        "1.1.0",
    ]


@pytest.mark.parametrize(
    ("mutator", "expected_code"),
    [
        (
            lambda m: m["image"].__setitem__("pinned_digest", "latest"),
            "unpinned_image",
        ),
        (
            lambda m: m["image"].__setitem__("run_as_uid", 0),
            "root_user_forbidden",
        ),
        (
            lambda m: m["image"].__setitem__("read_only_root_filesystem", False),
            "writable_rootfs_forbidden",
        ),
        (
            lambda m: m["image"].__setitem__("local_bind_host", "0.0.0.0"),
            "non_loopback_bind",
        ),
        (
            lambda m: m["schema_compatibility"]["supported_expand_window"].__setitem__(
                "allowed_revisions", ["0001"]
            ),
            "invalid_expand_window",
        ),
        (
            lambda m: m["schema_compatibility"]["supported_expand_window"].__setitem__(
                "blocked_revisions", ["0003"]
            ),
            "invalid_expand_window",
        ),
        (
            lambda m: m["rolling_strategy"].__setitem__("max_unavailable", 1),
            "invalid_strategy",
        ),
        (
            lambda m: m["rolling_strategy"]["drain"].__setitem__("drain_deadline_ms", 0),
            "invalid_drain_policy",
        ),
        (
            lambda m: m["rolling_strategy"]["drain"].__setitem__(
                "graceful_shutdown_timeout_ms", 100
            ),
            "invalid_drain_policy",
        ),
        (
            lambda m: m["idempotency"].__setitem__("storage_schema", "hardware_catalog"),
            "invalid_idempotency_policy",
        ),
        (
            lambda m: m["idempotency"].__setitem__("preserve_on_retry", False),
            "invalid_idempotency_policy",
        ),
        (
            lambda m: m["architectural_constraints"].__setitem__("passive_discovery_only", False),
            "invalid_architecture",
        ),
        (
            lambda m: m["architectural_constraints"].__setitem__("compute_opt_in_default", True),
            "invalid_architecture",
        ),
    ],
)
def test_manifest_validation_rejects_policy_violations(mutator, expected_code: str) -> None:
    manifest = copy.deepcopy(rollout.load_rollout_manifest(ROLLOUT_YAML))
    mutator(manifest)
    with pytest.raises(rollout.RolloutConfigError) as excinfo:
        rollout.validate_rollout_manifest(manifest)
    assert excinfo.value.code == expected_code


@pytest.mark.parametrize(
    "bad_yaml",
    [
        "",
        "a: 1\na: 2\n",
        "\ta: 1\n",
        "- item_only\n",
    ],
)
def test_yaml_parser_rejects_malformed_inputs(bad_yaml: str) -> None:
    with pytest.raises(rollout.RolloutConfigError) as excinfo:
        rollout.parse_yaml_mapping(bad_yaml)
    assert excinfo.value.code == "invalid_yaml"


# ---------------------------------------------------------------------------
# 2. Schema readiness gating (#1288, #1311)
# ---------------------------------------------------------------------------


def test_readiness_allows_expand_window_and_blocks_old_missing_or_pending() -> None:
    manifest = rollout.load_rollout_manifest(ROLLOUT_YAML)

    ok = rollout.evaluate_schema_readiness(_ready_state(), manifest)
    assert ok.ready is True
    assert ok.status_code == 200
    assert ok.reason == "ready"

    blocked_cases = [
        (rollout.SchemaState(current_revision=None), "missing_schema_revision"),
        (rollout.SchemaState(current_revision=""), "missing_schema_revision"),
        (rollout.SchemaState(current_revision="0001", active_readers=(1,)), "old_schema_revision"),
        (rollout.SchemaState(current_revision="0003", applied_phase="contract", active_readers=(2,)), "schema_revision_blocked"),
        (rollout.SchemaState(current_revision="0099"), "schema_revision_blocked"),
        (
            rollout.SchemaState(
                current_revision="0002",
                pending_migrations=("0003_drop_label_contract",),
            ),
            "pending_migrations",
        ),
        (rollout.SchemaState(current_revision="0002", ledger_checksum_valid=False), "ledger_checksum_mismatch"),
        (rollout.SchemaState(current_revision="0002", active_readers=(2,)), "schema_window_mismatch"),
        (rollout.SchemaState(current_revision="0002", applied_phase="contract"), "schema_window_mismatch"),
        (rollout.SchemaState(current_revision="0002", database_reachable=False), "database_unavailable"),
    ]
    for state, expected_reason in blocked_cases:
        dec = rollout.evaluate_schema_readiness(state, manifest)
        assert dec.ready is False
        assert dec.status_code == 503
        assert dec.reason == expected_reason

    draining_dec = rollout.evaluate_schema_readiness(_ready_state(), manifest, draining=True)
    assert draining_dec.ready is False
    assert draining_dec.status_code == 503
    assert draining_dec.reason == "instance_draining"


def test_unready_candidate_receives_zero_routed_traffic_and_fails_closed_directly() -> None:
    manifest = rollout.validate_rollout_manifest(rollout.load_rollout_manifest(ROLLOUT_YAML))
    store = rollout.ThreeCollectionRolloutStore()
    candidate = rollout.LocalAPIInstance(
        instance_id="api-candidate-unready",
        api_version="1.1.0",
        manifest=manifest,
        store=store,
        schema_state=rollout.SchemaState(
            current_revision="0001",
            pending_migrations=("0002_display_name_expand",),
            active_readers=(1,),
        ),
    )
    active = rollout.LocalAPIInstance(
        instance_id="api-active",
        api_version="1.0.0",
        manifest=manifest,
        store=store,
        schema_state=_ready_state(),
    )
    try:
        router = rollout.RollingHandoffRouter([candidate, active])
        status, _, body = router.submit_ingest(
            idempotency_key="uad-idem-synthetic-route-01",
            batch=rollout.build_synthetic_batch(),
        )
        assert status == 202
        assert body["served_by"] == "api-active"
        assert candidate.ingest_requests_received == 0
        assert router.routed_by_instance["api-candidate-unready"] == 0
        assert router.blocked_unready_probes["api-candidate-unready"] == 1

        # Even if called directly bypassing the router, candidate fails closed with 503.
        direct_status, direct_hdrs, direct_body = rollout.http_call_instance(
            candidate,
            "POST",
            "/v1/observations:batch",
            headers={"Idempotency-Key": "uad-idem-synthetic-direct-01"},
            json_body=rollout.build_synthetic_batch(
                batch_id="00000000-0000-4000-8000-00000000b099",
                observation_id="00000000-0000-4000-8000-000000000499",
                source_record_id="synthetic-boinc-host-099",
            ),
        )
        assert direct_status == 503
        assert direct_hdrs.get("retry-after") == "2"
        assert direct_body["error"] == "old_schema_revision"
        assert direct_body["retryable"] is True
        assert candidate.rejected_unready_count == 1
        assert store.counters()["commit_count"] == 1
    finally:
        candidate.stop()
        active.stop()
        store.close()


# ---------------------------------------------------------------------------
# 3. Local two-instance rolling handoff with held ingest + idempotency retry
# ---------------------------------------------------------------------------


def test_local_rolling_handoff_graceful_complete_yields_single_receipt_and_record() -> None:
    report = rollout.run_local_rolling_handoff(drain_mode="graceful_complete")

    assert report["unready_candidate_probe"]["status_code"] == 503
    assert report["unready_candidate_probe"]["ingest_requests_before_ready"] == 0
    assert report["ready_candidate_probe"]["status_code"] == 200

    assert report["drain_result"]["completed"] is True
    assert report["drain_result"]["reason"] == "drained_cleanly"
    assert report["drain_result"]["remaining_in_flight"] == 0

    held = report["held_request"]
    assert held["status"] == 202
    assert held["body"]["outcome"] == "accepted"
    assert held["body"]["served_by"] == "api-old-a"
    assert held["body"]["committed_now"] is True

    # New requests arriving while Instance A is draining fail closed with retryable 503.
    drain_rej = report["draining_rejection"]
    assert drain_rej["status_code"] == 503
    assert drain_rej["headers"]["retry-after"] == "2"
    assert drain_rej["body"]["error"] == "instance_draining"
    assert drain_rej["body"]["retryable"] is True

    # Retried synthetic batch with the same idempotency key hits Candidate B and replays exact receipt.
    retry = report["retry_request"]
    assert retry["status_code"] == 202
    assert retry["body"]["outcome"] == "duplicate"
    assert retry["body"]["served_by"] == "api-candidate-b"
    assert retry["body"]["committed_now"] is False
    assert retry["body"]["receipt_id"] == held["body"]["receipt_id"]
    assert retry["body"]["logical_record_id"] == held["body"]["logical_record_id"]
    assert retry["body"]["observation_ids"] == held["body"]["observation_ids"]

    counters = report["store_counters"]
    assert counters["commit_count"] == 1
    assert counters["receipt_count"] == 1
    assert counters["duplicate_replay_count"] == 1
    assert counters["aborted_in_flight_count"] == 0
    assert counters["table_rows"] == {
        "hardware_catalog.hardware_products": 0,
        "software_catalog.software_releases": 0,
        "user_data.idempotency_receipts": 1,
        "user_data.observations": 1,
        "user_data.raw_envelopes": 1,
    }
    assert len(report["receipts"]) == 1
    assert report["instance_a_counters"]["committed_requests_count"] == 1
    assert report["instance_a_counters"]["rejected_draining_count"] == 1
    assert report["instance_b_counters"]["duplicate_replays_count"] == 1


def test_local_rolling_handoff_drain_deadline_exceeded_aborts_cleanly_and_commits_on_retry() -> None:
    report = rollout.run_local_rolling_handoff(
        drain_mode="deadline_exceeded",
        drain_deadline_ms=40,
    )

    assert report["drain_result"]["completed"] is False
    assert report["drain_result"]["reason"] == "drain_deadline_exceeded"
    assert report["drain_result"]["remaining_in_flight"] == 0

    held = report["held_request"]
    assert held["status"] == 503
    assert held["headers"]["retry-after"] == "1"
    assert held["body"]["error"] == "drain_deadline_exceeded"
    assert held["body"]["retryable"] is True
    assert held["body"]["committed"] is False

    # Retry with the same idempotency key reaches ready Candidate B and commits once.
    retry = report["retry_request"]
    assert retry["status_code"] == 202
    assert retry["body"]["outcome"] == "accepted"
    assert retry["body"]["served_by"] == "api-candidate-b"
    assert retry["body"]["committed_now"] is True

    counters = report["store_counters"]
    assert counters["aborted_in_flight_count"] == 1
    assert counters["commit_count"] == 1
    assert counters["receipt_count"] == 1
    assert counters["duplicate_replay_count"] == 0
    assert counters["table_rows"]["user_data.idempotency_receipts"] == 1
    assert counters["table_rows"]["user_data.observations"] == 1
    assert report["instance_a_counters"]["aborted_in_flight_count"] == 1
    assert report["instance_a_counters"]["committed_requests_count"] == 0
    assert report["instance_b_counters"]["committed_requests_count"] == 1


def test_concurrent_retries_across_two_ready_instances_yield_one_commit() -> None:
    manifest = rollout.validate_rollout_manifest(rollout.load_rollout_manifest(ROLLOUT_YAML))
    store = rollout.ThreeCollectionRolloutStore()
    inst_a = rollout.LocalAPIInstance(
        instance_id="api-a",
        api_version="1.0.0",
        manifest=manifest,
        store=store,
        schema_state=_ready_state(),
    )
    inst_b = rollout.LocalAPIInstance(
        instance_id="api-b",
        api_version="1.1.0",
        manifest=manifest,
        store=store,
        schema_state=_ready_state(),
    )
    try:
        batch = rollout.build_synthetic_batch(include_additive_label=True)
        idem_key = "uad-idem-synthetic-concurrent-01"
        barrier = threading.Barrier(2)
        results: list[dict] = []
        lock = threading.Lock()

        def _submit(inst: rollout.LocalAPIInstance) -> None:
            barrier.wait(timeout=3.0)
            st, _, body = rollout.http_call_instance(
                inst,
                "POST",
                "/v1/observations:batch",
                headers={"Idempotency-Key": idem_key},
                json_body=batch,
            )
            with lock:
                results.append({"status": st, "body": body})

        t1 = threading.Thread(target=_submit, args=(inst_a,))
        t2 = threading.Thread(target=_submit, args=(inst_b,))
        t1.start()
        t2.start()
        t1.join(timeout=5.0)
        t2.join(timeout=5.0)

        assert len(results) == 2
        assert all(r["status"] == 202 for r in results)
        outcomes = sorted(r["body"]["outcome"] for r in results)
        assert outcomes == ["accepted", "duplicate"]
        assert results[0]["body"]["receipt_id"] == results[1]["body"]["receipt_id"]
        assert results[0]["body"]["logical_record_id"] == results[1]["body"]["logical_record_id"]

        counters = store.counters()
        assert counters["commit_count"] == 1
        assert counters["receipt_count"] == 1
        assert counters["duplicate_replay_count"] == 1
    finally:
        inst_a.stop()
        inst_b.stop()
        store.close()


# ---------------------------------------------------------------------------
# 4. Idempotency conflicts, tenant/three-collection isolation, passive-only
# ---------------------------------------------------------------------------


def test_idempotency_conflict_and_cross_tenant_isolation() -> None:
    manifest = rollout.validate_rollout_manifest(rollout.load_rollout_manifest(ROLLOUT_YAML))
    store = rollout.ThreeCollectionRolloutStore()
    inst = rollout.LocalAPIInstance(
        instance_id="api-single",
        api_version="1.1.0",
        manifest=manifest,
        store=store,
        schema_state=_ready_state(),
    )
    try:
        batch_a = rollout.build_synthetic_batch()
        st1, _, body1 = rollout.http_call_instance(
            inst,
            "POST",
            "/v1/observations:batch",
            headers={"Idempotency-Key": "uad-idem-synthetic-conflict-01"},
            json_body=batch_a,
        )
        assert st1 == 202 and body1["outcome"] == "accepted"

        # Missing Idempotency-Key fails closed.
        st_missing, _, body_missing = rollout.http_call_instance(
            inst,
            "POST",
            "/v1/observations:batch",
            headers={},
            json_body=batch_a,
        )
        assert st_missing == 400 and body_missing["error"] == "missing_idempotency_key"

        # Same key + modified payload -> 409 conflict without overwriting original receipt.
        mutated_batch = copy.deepcopy(batch_a)
        mutated_batch["observations"][0]["raw_value"]["host_alias"] = "example-host-mutated"
        st_conflict, _, body_conflict = rollout.http_call_instance(
            inst,
            "POST",
            "/v1/observations:batch",
            headers={"Idempotency-Key": "uad-idem-synthetic-conflict-01"},
            json_body=mutated_batch,
        )
        assert st_conflict == 409 and body_conflict["error"] == "idempotency_conflict"

        # Different tenant with the same idempotency key remains isolated and succeeds.
        tenant_b_batch = rollout.build_synthetic_batch(
            tenant_id="00000000-0000-4000-8000-000000000002",
            device_id="00000000-0000-4000-8000-000000000102",
            observation_id="00000000-0000-4000-8000-000000000402",
            source_record_id="synthetic-boinc-host-tenant-b",
        )
        st_b, _, body_b = rollout.http_call_instance(
            inst,
            "POST",
            "/v1/observations:batch",
            headers={"Idempotency-Key": "uad-idem-synthetic-conflict-01"},
            json_body=tenant_b_batch,
        )
        assert st_b == 202 and body_b["outcome"] == "accepted"
        assert body_b["receipt_id"] != body1["receipt_id"]

        counters = store.counters()
        assert counters["commit_count"] == 2
        assert counters["receipt_count"] == 2
        assert counters["conflict_count"] == 1
    finally:
        inst.stop()
        store.close()


def test_passive_discovery_lineage_and_catalog_isolation_guards() -> None:
    manifest = rollout.validate_rollout_manifest(rollout.load_rollout_manifest(ROLLOUT_YAML))
    store = rollout.ThreeCollectionRolloutStore()
    inst = rollout.LocalAPIInstance(
        instance_id="api-guards",
        api_version="1.1.0",
        manifest=manifest,
        store=store,
        schema_state=_ready_state(),
    )
    try:
        # Reject compute/workload keys in passive discovery ingest.
        bad_workload = rollout.build_synthetic_batch()
        bad_workload["observations"][0]["raw_value"]["start_compute"] = True
        st_wk, _, body_wk = rollout.http_call_instance(
            inst,
            "POST",
            "/v1/observations:batch",
            headers={"Idempotency-Key": "uad-idem-synthetic-wk-01"},
            json_body=bad_workload,
        )
        assert st_wk == 400 and body_wk["error"] == "passive_discovery_violation"

        # Reject implicit catalog match or missing unverified flag.
        bad_unverified = rollout.build_synthetic_batch()
        bad_unverified["observations"][0]["catalog_id"] = "00000000-0000-4000-8000-000000000501"
        st_cat, _, body_cat = rollout.http_call_instance(
            inst,
            "POST",
            "/v1/observations:batch",
            headers={"Idempotency-Key": "uad-idem-synthetic-cat-01"},
            json_body=bad_unverified,
        )
        assert st_cat == 400 and body_cat["error"] == "unmatched_catalog_must_be_null"

        # Reject catalog entries carrying unit/serial/device/tenant/raw fields.
        store.insert_catalog_record(
            "hardware_catalog",
            {
                "product_id": "00000000-0000-4000-8000-000000000501",
                "manufacturer": "Synthetic Hardware Co",
                "model_name": "Example Node 100",
                "specs": {"cores": 8},
            },
        )
        with pytest.raises(rollout.CatalogIsolationError):
            store.insert_catalog_record(
                "hardware_catalog",
                {
                    "product_id": "00000000-0000-4000-8000-000000000502",
                    "manufacturer": "Synthetic Hardware Co",
                    "model_name": "Example Node 200",
                    "specs": {"nested": {"serial_number": "SYNTHETIC-EXAMPLE-001"}},
                },
            )
        with pytest.raises(rollout.CatalogIsolationError):
            store.insert_catalog_record(
                "software_catalog",
                {
                    "release_id": "00000000-0000-4000-8000-000000000601",
                    "publisher": "Example Publisher",
                    "product_name": "Synthetic Client",
                    "version": "1.0.0",
                    "metadata": {"device_id": "00000000-0000-4000-8000-000000000101"},
                },
            )
        assert store.counters()["commit_count"] == 0
    finally:
        inst.stop()
        store.close()


def test_liveness_metadata_and_cli_entrypoints(capsys, tmp_path: Path) -> None:
    manifest = rollout.validate_rollout_manifest(rollout.load_rollout_manifest(ROLLOUT_YAML))
    store = rollout.ThreeCollectionRolloutStore()
    inst = rollout.LocalAPIInstance(
        instance_id="api-meta",
        api_version="1.1.0",
        manifest=manifest,
        store=store,
        schema_state=_ready_state(),
    )
    try:
        st_h, _, body_h = rollout.http_call_instance(inst, "GET", "/healthz")
        assert st_h == 200 and body_h["status"] == "ok"

        st_m, _, body_m = rollout.http_call_instance(inst, "GET", "/api/v1/meta")
        assert st_m == 200
        assert body_m["schemas"] == ["user_data", "hardware_catalog", "software_catalog"]
        assert body_m["passive_discovery_only"] is True
        assert body_m["schema_revision"] == "0002"
    finally:
        inst.stop()
        store.close()

    assert rollout.main(["--check-only"]) == 0
    out_check = json.loads(capsys.readouterr().out)
    assert out_check["valid"] is True

    assert rollout.main(["--simulate-handoff", "graceful_complete"]) == 0
    out_graceful = json.loads(capsys.readouterr().out)
    assert out_graceful["store_counters"]["commit_count"] == 1
    assert out_graceful["retry_request"]["body"]["outcome"] == "duplicate"

    assert rollout.main(["--simulate-handoff", "deadline_exceeded"]) == 0
    out_deadline = json.loads(capsys.readouterr().out)
    assert out_deadline["store_counters"]["aborted_in_flight_count"] == 1
    assert out_deadline["store_counters"]["commit_count"] == 1

    assert rollout.main(["--manifest", str(tmp_path / "missing.yaml")]) == 1
    out_err = json.loads(capsys.readouterr().out)
    assert out_err["valid"] is False
