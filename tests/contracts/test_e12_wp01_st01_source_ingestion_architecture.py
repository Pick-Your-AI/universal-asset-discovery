"""Offline contract tests for UAD-E12-WP01-T01-ST01 (#871).

Loads every synthetic fixture under tests/fixtures/uad/e12/architecture/pipeline/
and verifies tabletop crash recovery (before/after raw persist, queue publish,
and normalize), positive lineage/idempotency/conflict scenarios, and negative
controls against the parent T01 model at
services/ingest/architecture/pipeline/pipeline.py.
"""
from __future__ import annotations

import copy
import importlib.util
import json
from pathlib import Path
import re
import socket
import sys
from typing import Any
import unittest.mock

import pytest

ROOT = Path(__file__).resolve().parents[2]
FIXTURE_DIR = ROOT / "tests" / "fixtures" / "uad" / "e12" / "architecture" / "pipeline"
CRASH_FIXTURE_PATH = FIXTURE_DIR / "pipeline-tabletop-crash-cases.json"
ENVELOPE_FIXTURE_PATH = FIXTURE_DIR / "pipeline-envelope-and-negative-controls.json"
PIPELINE_PATH = ROOT / "services" / "ingest" / "architecture" / "pipeline" / "pipeline.py"
CONTRACT_DOC_PATH = ROOT / "docs" / "architecture" / "contracts" / "e12-01-architecture-pipeline.md"
OBSERVATION_SCHEMA_PATH = ROOT / "schemas" / "observations" / "v1.json"


def _load_pipeline_module() -> Any:
    module_name = "uad_e12_wp01_pipeline"
    if module_name in sys.modules:
        return sys.modules[module_name]
    spec = importlib.util.spec_from_file_location(module_name, PIPELINE_PATH)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load pipeline module from {PIPELINE_PATH}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


p = _load_pipeline_module()
CRASH_FIXTURE: dict[str, Any] = json.loads(CRASH_FIXTURE_PATH.read_text(encoding="utf-8"))
ENVELOPE_FIXTURE: dict[str, Any] = json.loads(ENVELOPE_FIXTURE_PATH.read_text(encoding="utf-8"))
CONTRACT_DOC: str = CONTRACT_DOC_PATH.read_text(encoding="utf-8")
OBSERVATION_SCHEMA: dict[str, Any] = json.loads(OBSERVATION_SCHEMA_PATH.read_text(encoding="utf-8"))


def _build_sources(raw_sources: list[dict[str, Any]]) -> list[Any]:
    return [
        p.Source(
            source_id=src["source_id"],
            namespace=src["namespace"],
            allowlist=frozenset(src["allowlist"]),
            passive=src["passive"],
        )
        for src in raw_sources
    ]


def _build_credentials(raw_creds: list[dict[str, Any]]) -> list[Any]:
    return [
        p.Credential(
            credential_id=cred["credential_id"],
            tenant_id=cred["tenant_id"],
            device_id=cred["device_id"],
            revoked=cred.get("revoked", False),
        )
        for cred in raw_creds
    ]


def _encode_envelope(base_env: dict[str, Any], overrides: dict[str, Any] | None = None) -> bytes:
    env = copy.deepcopy(base_env)
    if overrides:
        env.update(copy.deepcopy(overrides))
    return json.dumps(env).encode("utf-8")


# --- 1. Fixture inventory, synthetic labeling, and contract alignment -------


def test_all_fixture_files_are_explicitly_labeled_synthetic_and_loaded() -> None:
    discovered = sorted(FIXTURE_DIR.glob("*.json"))
    assert discovered == sorted([CRASH_FIXTURE_PATH, ENVELOPE_FIXTURE_PATH])

    for path in discovered:
        payload = json.loads(path.read_text(encoding="utf-8"))
        assert payload.get("synthetic") is True, f"{path.name} must be labeled synthetic=true"
        assert payload.get("contract") == "uad.e12.architecture.pipeline"
        assert payload.get("contract_version") == p.PIPELINE_VERSION
        assert payload.get("work_item") == "UAD-E12-WP01-T01-ST01"
        assert payload.get("issue") == 871
        assert "synthetic" in str(payload.get("note", "")).lower()

    for case in CRASH_FIXTURE["cases"]:
        assert case.get("synthetic") is True
        assert "at_crash_expect" in case and "after_recovery_expect" in case

    for case in ENVELOPE_FIXTURE["positive_cases"]:
        assert case.get("synthetic") is True
        assert "expect" in case

    for case in ENVELOPE_FIXTURE["negative_controls"]:
        assert case.get("synthetic") is True
        assert "expect" in case


def test_fixtures_cover_every_fault_point_and_match_contract_diagram() -> None:
    fixture_fault_points = {case["fault_point"] for case in CRASH_FIXTURE["cases"]}
    assert fixture_fault_points == set(p.FAULT_POINTS)
    assert len(CRASH_FIXTURE["cases"]) == len(p.FAULT_POINTS)

    assert f"Contract version: `{p.PIPELINE_VERSION}`" in CONTRACT_DOC
    diagram_match = re.search(r"```mermaid\n(.*?)```", CONTRACT_DOC, re.S)
    assert diagram_match is not None
    diagram = diagram_match.group(1)
    positions = [diagram.index(stage) for stage in p.STAGES]
    assert positions == sorted(positions)

    for stage in p.STAGES:
        assert f"| `{stage}` |" in CONTRACT_DOC, stage
    for point in p.FAULT_POINTS:
        assert f"`{point}`" in CONTRACT_DOC, point

    public_methods = {name for name in dir(p.Pipeline) if not name.startswith("_")}
    assert public_methods == {"submit", "relay", "consume_one", "run_until_idle"}


def test_fixture_envelopes_conform_to_observation_v1_schema_and_three_collections() -> None:
    envelopes = [
        CRASH_FIXTURE["context"]["baseline_envelope"],
        *ENVELOPE_FIXTURE["context"]["envelopes"].values(),
    ]
    uuid_rx = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
    for env in envelopes:
        assert set(OBSERVATION_SCHEMA["required"]) <= set(env.keys())
        assert set(env.keys()) <= set(OBSERVATION_SCHEMA["properties"].keys())
        assert env["schema_version"] == OBSERVATION_SCHEMA["properties"]["schema_version"]["const"]
        for uuid_field in ("source_id", "device_id", "observation_id"):
            assert uuid_rx.fullmatch(env[uuid_field]), uuid_field
        assert env["catalog_id"] is None
        assert env["match_confidence"] is None


# --- 2. Tabletop crash fixtures (before/after raw persist, queue publish, normalize) ---


@pytest.mark.parametrize("case", CRASH_FIXTURE["cases"], ids=lambda c: c["name"])
def test_tabletop_crash_fixture_case(case: dict[str, Any]) -> None:
    ctx = CRASH_FIXTURE["context"]
    sources = _build_sources(ctx["sources"])
    creds = [
        p.Credential(
            credential_id=ctx["credential_id"],
            tenant_id=ctx["tenant_id"],
            device_id=ctx["device_id"],
        )
    ]
    body = _encode_envelope(ctx["baseline_envelope"])
    durable = p.Durable()
    faults = p.Faults(case["fault_point"])

    with unittest.mock.patch.object(
        socket, "create_connection", side_effect=AssertionError("no live network allowed")
    ):
        pipe = p.Pipeline(durable, sources, creds, faults=faults)
        phase = case["phase_with_fault"]
        submitted_receipt = None

        if phase == "submit":
            with pytest.raises(p.SimulatedCrash) as exc_info:
                pipe.submit(ctx["credential_id"], body)
        elif phase == "relay":
            submitted_receipt = pipe.submit(ctx["credential_id"], body)
            with pytest.raises(p.SimulatedCrash) as exc_info:
                pipe.relay()
        elif phase == "consume_one":
            submitted_receipt = pipe.submit(ctx["credential_id"], body)
            pipe.relay()
            with pytest.raises(p.SimulatedCrash) as exc_info:
                pipe.consume_one()
        else:
            raise AssertionError(f"Unsupported phase_with_fault: {phase}")

        assert exc_info.value.args[0] == case["fault_point"]

        at_crash = case["at_crash_expect"]
        assert len(durable.raw) == at_crash["raw_count"]
        assert list(durable.outbox.values()) == at_crash["outbox_states"]
        assert len(durable.queue.published) == at_crash["queue_published_count"]
        assert len(durable.queue.pending) == at_crash["queue_pending_count"]
        assert len(durable.queue.inflight) == at_crash["queue_inflight_count"]
        assert len(durable.observations) == at_crash["observations_count"]
        assert len(durable.projections) == at_crash["projections_count"]

        existing_envelope_id = next(iter(durable.raw), None)

        # Restart: new Pipeline instance over the surviving Durable state.
        restarted = p.Pipeline(durable, sources, creds)
        after = case["after_recovery_expect"]
        if case["recovery"]["retry_submit"]:
            retry_receipt = restarted.submit(ctx["credential_id"], body)
            assert retry_receipt.status == after["retry_receipt_status"]
            if after.get("retry_preserves_envelope_id"):
                assert existing_envelope_id is not None
                assert retry_receipt.envelope_id == existing_envelope_id
        elif submitted_receipt is not None and existing_envelope_id is not None:
            assert submitted_receipt.envelope_id == existing_envelope_id

        if case["recovery"]["run_until_idle"]:
            restarted.run_until_idle()

    assert len(durable.raw) == after["raw_count"]
    assert list(durable.outbox.values()) == after["outbox_states"]
    assert len(durable.queue.published) == after["queue_published_count"]
    assert len(durable.queue.pending) == after["queue_pending_count"]
    assert len(durable.queue.inflight) == after["queue_inflight_count"]
    assert len(durable.observations) == after["observations_count"]
    assert len(durable.projections) == after["projection_count"]

    projection = next(iter(durable.projections.values()))
    assert len(projection["observations"]) == after["projection_observation_count"]
    assert projection["state"] == after["projection_state"]

    envelope_id = next(iter(durable.raw))
    sealed = durable.raw[envelope_id]
    message = next(m for m in durable.queue.published if m["envelope_id"] == envelope_id)
    observation = durable.observations[envelope_id]

    for stage_record in (vars(sealed), message, observation):
        assert stage_record["tenant_id"] == after["preserved_tenant_id"]
        assert stage_record["device_id"] == after["preserved_device_id"]
        assert stage_record["source_namespace"] == after["preserved_source_namespace"]
    assert "raw_value" not in message


# --- 3. Positive ingestion scenarios ----------------------------------------


@pytest.mark.parametrize("case", ENVELOPE_FIXTURE["positive_cases"], ids=lambda c: c["name"])
def test_positive_ingestion_fixture_case(case: dict[str, Any]) -> None:
    ctx = ENVELOPE_FIXTURE["context"]
    sources = _build_sources(ctx["sources"])
    creds = _build_credentials(ctx["credentials"])
    durable = p.Durable()

    with unittest.mock.patch.object(
        socket, "create_connection", side_effect=AssertionError("no live network allowed")
    ):
        pipe = p.Pipeline(durable, sources, creds)
        receipts = []
        raw_payloads = []
        for sub in case["submissions"]:
            template = ctx["envelopes"][sub["template"]]
            overrides = sub.get("overrides")
            merged = copy.deepcopy(template)
            if overrides:
                merged.update(copy.deepcopy(overrides))
            raw_payloads.append(merged["raw_value"])
            receipts.append(
                pipe.submit(
                    sub["credential_id"],
                    _encode_envelope(template, overrides),
                )
            )
        pipe.run_until_idle()

    expect = case["expect"]
    assert [r.status for r in receipts] == expect["receipt_statuses"]
    assert len(durable.raw) == expect["raw_count"]
    assert len(durable.observations) == expect["observations_count"]

    if "queue_published_count" in expect:
        assert len(durable.queue.published) == expect["queue_published_count"]
    if "queue_message_kind" in expect:
        assert {m["kind"] for m in durable.queue.published} == {expect["queue_message_kind"]}
    if expect.get("queue_forbids_raw_value"):
        assert all("raw_value" not in m for m in durable.queue.published)
    if "outbox_states" in expect:
        assert list(durable.outbox.values()) == expect["outbox_states"]

    if expect.get("same_envelope_id") is True:
        assert receipts[0].envelope_id == receipts[1].envelope_id
    elif expect.get("same_envelope_id") is False:
        assert receipts[0].envelope_id != receipts[1].envelope_id

    if "second_revision" in expect:
        second_env = durable.raw[receipts[1].envelope_id]
        assert second_env.revision == expect["second_revision"]
        assert second_env.conflict is expect["second_conflict"]
        if expect.get("second_supersedes_first"):
            assert second_env.supersedes == receipts[0].envelope_id

    if "projection_count" in expect:
        assert len(durable.projections) == expect["projection_count"]
        projection = next(iter(durable.projections.values()))
        assert len(projection["observations"]) == expect["projection_observation_count"]
        assert projection["state"] == expect["projection_state"]

    if "namespaces" in expect:
        observed_namespaces = [durable.raw[r.envelope_id].source_namespace for r in receipts]
        assert observed_namespaces == expect["namespaces"]
    if "preserved_tenant_id" in expect:
        assert all(env.tenant_id == expect["preserved_tenant_id"] for env in durable.raw.values())
    if "preserved_device_id" in expect:
        assert all(env.device_id == expect["preserved_device_id"] for env in durable.raw.values())

    if "expected_unresolved" in expect:
        obs = durable.observations[receipts[0].envelope_id]
        assert obs["unresolved"] == expect["expected_unresolved"]
        for key in expect["expected_null_normalized_keys"]:
            assert obs["normalized_value"][key] is None

    # Allowlisted canonical SHA-256 digest matches every stored raw envelope.
    for receipt, raw_val in zip(receipts, raw_payloads):
        assert durable.raw[receipt.envelope_id].raw_sha256 == p.canonical_sha256(raw_val)


# --- 4. Negative controls (rejections & passive-only boundary violations) ---


@pytest.mark.parametrize("case", ENVELOPE_FIXTURE["negative_controls"], ids=lambda c: c["name"])
def test_negative_control_fixture_case(case: dict[str, Any]) -> None:
    ctx = ENVELOPE_FIXTURE["context"]
    sources = _build_sources(ctx["sources"])
    creds = _build_credentials(ctx["credentials"])
    durable = p.Durable()
    expect = case["expect"]
    exc_cls = getattr(p, expect["exception"])
    kind = case["kind"]

    with unittest.mock.patch.object(
        socket, "create_connection", side_effect=AssertionError("no live network allowed")
    ):
        if kind == "register_source":
            bad_source = p.Source(
                source_id=case["source"]["source_id"],
                namespace=case["source"]["namespace"],
                allowlist=frozenset(case["source"]["allowlist"]),
                passive=case["source"]["passive"],
            )
            with pytest.raises(exc_cls) as exc_info:
                p.Pipeline(durable, [bad_source], creds)
            assert exc_info.value.stage == expect["stage"]
            assert expect["reason_contains"] in exc_info.value.reason
            return

        pipe = p.Pipeline(durable, sources, creds)

        if kind == "consume_message":
            durable.queue.publish(copy.deepcopy(case["message"]))
            with pytest.raises(exc_cls) as exc_info:
                pipe.consume_one()
            assert exc_info.value.stage == expect["stage"]
            assert expect["reason_contains"] in exc_info.value.reason
            assert len(durable.observations) == 0
            assert len(durable.projections) == 0
            return

        if kind == "submit":
            mode = case.get("raw_payload_mode", "template")
            if mode == "oversized_bytes":
                payload = b"{" + b"x" * (p.MAX_ENVELOPE_BYTES - 1 + case["oversize_delta_bytes"])
            elif mode == "literal_text":
                payload = case["raw_payload_text"].encode("utf-8")
            else:
                template = ctx["envelopes"][case["template"]]
                payload = _encode_envelope(template, case.get("overrides"))

            with pytest.raises(exc_cls) as exc_info:
                pipe.submit(case["credential_id"], payload)

            assert exc_info.value.stage == expect["stage"]
            assert expect["reason_contains"] in exc_info.value.reason
            assert len(durable.raw) == expect["raw_count"]
            assert len(durable.outbox) == expect["outbox_count"]
            assert durable.queue.published == []
            return

    raise AssertionError(f"Unsupported negative control kind: {kind}")
