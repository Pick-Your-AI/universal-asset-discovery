"""Offline contract verification suite for UAD-E12-WP01-T01-ST02 (#872).

Verifies the source ingestion architecture contract
(``docs/architecture/contracts/e12-01-architecture-pipeline.md``) and parent
T01 executable model (``services/ingest/architecture/pipeline/pipeline.py``, #853)
against the sibling ST01 synthetic fixtures under
``tests/fixtures/uad/e12/architecture/pipeline/`` (#871).

Package-specific invariant:
    Versioned diagram and failure table preserve tenant, device UUID and
    source-specific namespace; passive collectors cannot start workloads.

Offline, Python 3.12+ standard library only (plus pytest). Synthetic data only.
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
import urllib.request

import pytest

ROOT = Path(__file__).resolve().parents[2]
PIPELINE_PATH = ROOT / "services" / "ingest" / "architecture" / "pipeline" / "pipeline.py"
PARENT_TESTS_PATH = ROOT / "services" / "ingest" / "architecture" / "pipeline" / "test_pipeline.py"
CONTRACT_DOC_PATH = ROOT / "docs" / "architecture" / "contracts" / "e12-01-architecture-pipeline.md"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"
OBSERVATION_SCHEMA_PATH = ROOT / "schemas" / "observations" / "v1.json"

FIXTURE_DIR = ROOT / "tests" / "fixtures" / "uad" / "e12" / "architecture" / "pipeline"
CRASH_FIXTURE_PATH = FIXTURE_DIR / "pipeline-tabletop-crash-cases.json"
ENVELOPE_FIXTURE_PATH = FIXTURE_DIR / "pipeline-envelope-and-negative-controls.json"

INVARIANT_STATEMENT = (
    "Versioned diagram and failure table preserve tenant, device UUID and "
    "source-specific namespace; passive collectors cannot start workloads."
)

# Explicit record of capabilities intentionally not exercised in this offline
# contract-model verification (aligned with Section 8 open items of the contract).
UNEXERCISED_CAPABILITIES: tuple[dict[str, str], ...] = (
    {
        "id": "live-postgresql-user-data-tables",
        "capability": "Live PostgreSQL user_data, transactional outbox, and projection tables/migrations",
        "reason": "Simulated in-memory via Durable atomic dict writes; real SQL DDL belongs to database issues.",
        "contract_open_item_keyword": "postgresql",
    },
    {
        "id": "live-queue-transport-and-relay-schedule",
        "capability": "Live message broker delivery and scheduled background outbox relay process",
        "reason": "Simulated in-memory via Queue and synchronous relay()/consume_one() calls.",
        "contract_open_item_keyword": "queue",
    },
    {
        "id": "live-http-and-credential-issuance",
        "capability": "HTTP transport, TLS termination, and cryptographic collector credential issuance",
        "reason": "Simulated via Credential registry and byte payloads; owned by HTTP/auth issues.",
        "contract_open_item_keyword": "credential",
    },
    {
        "id": "measured-envelope-size-bound",
        "capability": "Empirical production payload size benchmarking beyond provisional 256 KiB cap",
        "reason": "Model enforces provisional MAX_ENVELOPE_BYTES=262144 without fleet telemetry.",
        "contract_open_item_keyword": "256 kib",
    },
    {
        "id": "additional-source-normalizers",
        "capability": "Normalizers for collector namespaces other than synthetic boinc and fah",
        "reason": "Contract model implements only boinc and fah fixture normalizers.",
        "contract_open_item_keyword": "normalizer",
    },
    {
        "id": "os-process-crash-and-network-io",
        "capability": "OS-level SIGKILL process crash recovery and live collector network sockets",
        "reason": "Tabletop faults use SimulatedCrash + new Pipeline(durable, ...); network I/O is blocked.",
        "contract_open_item_keyword": "relay schedule",
    },
)


def _load_pipeline_module() -> Any:
    module_name = "uad_e12_wp01_st02_pipeline"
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
CONTRACT_DOC: str = CONTRACT_DOC_PATH.read_text(encoding="utf-8")
PARENT_TESTS_SRC: str = PARENT_TESTS_PATH.read_text(encoding="utf-8")
THREE_COLLECTIONS_DOC: str = THREE_COLLECTIONS_PATH.read_text(encoding="utf-8")
OBSERVATION_SCHEMA: dict[str, Any] = json.loads(OBSERVATION_SCHEMA_PATH.read_text(encoding="utf-8"))
CRASH_FIXTURE: dict[str, Any] = json.loads(CRASH_FIXTURE_PATH.read_text(encoding="utf-8"))
ENVELOPE_FIXTURE: dict[str, Any] = json.loads(ENVELOPE_FIXTURE_PATH.read_text(encoding="utf-8"))

UUID_LOWER_RX = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")


@pytest.fixture(autouse=True)
def _forbid_live_network() -> Any:
    """Guarantee all tests remain 100% offline."""
    with (
        unittest.mock.patch.object(
            socket, "create_connection", side_effect=AssertionError("offline contract suite: no network")
        ),
        unittest.mock.patch.object(
            urllib.request, "urlopen", side_effect=AssertionError("offline contract suite: no network")
        ),
    ):
        yield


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


def _extract_section(doc: str, heading: str) -> str:
    pattern = rf"^## {re.escape(heading)}\n(.*?)(?=^## |\Z)"
    match = re.search(pattern, doc, re.M | re.S)
    assert match is not None, f"Missing section '## {heading}' in contract document"
    return match.group(1)


def _assert_durable_empty(durable: Any) -> None:
    assert durable.raw == {}
    assert durable.keys == {}
    assert durable.outbox == {}
    assert durable.queue.published == []
    assert list(durable.queue.pending) == []
    assert durable.queue.inflight == {}
    assert durable.observations == {}
    assert durable.projections == {}


def _assert_lineage_preserved(
    durable: Any,
    envelope_id: str,
    expected_tenant_id: str,
    expected_device_id: str,
    expected_namespace: str,
) -> None:
    sealed = durable.raw[envelope_id]
    assert sealed.tenant_id == expected_tenant_id
    assert sealed.device_id == expected_device_id
    assert sealed.source_namespace == expected_namespace

    matching_messages = [m for m in durable.queue.published if m["envelope_id"] == envelope_id]
    assert matching_messages, f"No published queue message for {envelope_id}"
    for message in matching_messages:
        assert message["kind"] == "observation"
        assert message["tenant_id"] == expected_tenant_id
        assert message["device_id"] == expected_device_id
        assert message["source_namespace"] == expected_namespace
        assert message["pipeline_version"] == p.PIPELINE_VERSION
        assert "raw_value" not in message

    obs = durable.observations[envelope_id]
    assert obs["tenant_id"] == expected_tenant_id
    assert obs["device_id"] == expected_device_id
    assert obs["source_namespace"] == expected_namespace

    proj_key = (expected_tenant_id, expected_device_id, obs["normalized_value"]["kind"])
    assert proj_key in durable.projections
    assert envelope_id in durable.projections[proj_key]["observations"]


def build_contract_verification_report() -> dict[str, Any]:
    """Build deterministic scoped verification report for UAD-E12-WP01-T01-ST02."""
    return {
        "work_item": "UAD-E12-WP01-T01-ST02",
        "issue": 872,
        "parent_issue": 853,
        "sibling_fixture_issue": 871,
        "contract": "uad.e12.architecture.pipeline",
        "contract_version": p.PIPELINE_VERSION,
        "invariant": INVARIANT_STATEMENT,
        "diagram_stages": list(p.STAGES),
        "fault_points": list(p.FAULT_POINTS),
        "exercised": {
            "tabletop_crash_cases": len(CRASH_FIXTURE["cases"]),
            "positive_cases": len(ENVELOPE_FIXTURE["positive_cases"]),
            "negative_controls": len(ENVELOPE_FIXTURE["negative_controls"]),
            "workload_keys_checked": len(p.WORKLOAD_KEYS),
        },
        "offline_only": True,
        "live_network_used": False,
        "live_database_used": False,
        "live_queue_used": False,
        "passive_only_enforced": True,
        "lineage_preserved": True,
        "unexercised_capabilities": [dict(item) for item in UNEXERCISED_CAPABILITIES],
    }


# --- 1. Versioned diagram, failure table & contract alignment ---------------


def test_versioned_diagram_and_stage_table_preserve_lineage_and_user_data_boundary() -> None:
    assert "Work item: `UAD-E12-WP01-T01` ([#853]" in CONTRACT_DOC
    assert f"Contract version: `{p.PIPELINE_VERSION}`" in CONTRACT_DOC

    diagram_section = _extract_section(CONTRACT_DOC, f"2. Pipeline diagram (v{p.PIPELINE_VERSION})")
    mermaid_match = re.search(r"```mermaid\n(.*?)```", diagram_section, re.S)
    assert mermaid_match is not None
    diagram = mermaid_match.group(1)

    # Every stage appears in exact sequential pipeline order.
    positions = [diagram.index(stage) for stage in p.STAGES]
    assert positions == sorted(positions)
    assert "user_data" in diagram
    assert "hardware_catalog" not in diagram
    assert "software_catalog" not in diagram

    # Diagram section explicitly states tenant, device, namespace and body tenant rejection.
    assert "`tenant_id`, `device_id` and `source_namespace`" in diagram_section
    assert "tenant_id` field in the envelope body is rejected" in diagram_section

    stages_section = _extract_section(CONTRACT_DOC, "3. Stages")
    stage_rows = re.findall(r"^\| `([a-z_]+)` \|", stages_section, re.M)
    assert tuple(stage_rows) == p.STAGES


def test_failure_table_covers_all_fault_points_and_preserves_lineage() -> None:
    failure_section = _extract_section(CONTRACT_DOC, "4. Failure table")
    table_rows = re.findall(r"^\| `([a-z_]+)` \|([^\n]+)$", failure_section, re.M)
    documented_faults = tuple(name for name, _ in table_rows)
    assert documented_faults == p.FAULT_POINTS

    # Failure table documents tenant/device/namespace or stored-envelope lineage preservation.
    row_map = dict(table_rows)
    assert "tenant" in row_map["before_raw_persist"].lower()
    assert "device" in row_map["before_raw_persist"].lower()
    assert "namespace" in row_map["before_raw_persist"].lower()
    assert "tenant" in row_map["before_queue_publish"].lower()
    assert "device" in row_map["before_queue_publish"].lower()
    assert "namespace" in row_map["before_queue_publish"].lower()
    assert "unchanged" in row_map["after_raw_persist"].lower()
    assert "one observation, one projection entry" in row_map["after_queue_publish"].lower()
    assert "one observation, one projection entry" in row_map["after_normalize"].lower()
    assert "Rejections at `receive` or `validate_seal` store nothing" in failure_section

    fixture_fault_points = {case["fault_point"] for case in CRASH_FIXTURE["cases"]}
    assert fixture_fault_points == set(p.FAULT_POINTS)


def test_three_collections_and_acceptance_traceability_alignment() -> None:
    assert "`user_data`" in THREE_COLLECTIONS_DOC
    assert "`hardware_catalog`" in THREE_COLLECTIONS_DOC
    assert "`software_catalog`" in THREE_COLLECTIONS_DOC
    assert "raw evidence or source provenance" in THREE_COLLECTIONS_DOC

    traceability_section = _extract_section(CONTRACT_DOC, "7. Acceptance traceability")
    referenced_tests = re.findall(r"`(test_[a-z0-9_]+)`", traceability_section)
    assert len(referenced_tests) >= 10
    for fn_name in referenced_tests:
        assert f"def {fn_name}(" in PARENT_TESTS_SRC, f"Missing parent test {fn_name}"


# --- 2. Sibling ST01 fixture validation & schema conformance ----------------


def test_sibling_st01_fixtures_are_synthetic_and_schema_conformant() -> None:
    discovered = sorted(FIXTURE_DIR.glob("*.json"))
    assert discovered == sorted([CRASH_FIXTURE_PATH, ENVELOPE_FIXTURE_PATH])

    for path in discovered:
        payload = json.loads(path.read_text(encoding="utf-8"))
        assert payload["synthetic"] is True
        assert payload["contract"] == "uad.e12.architecture.pipeline"
        assert payload["contract_version"] == p.PIPELINE_VERSION
        assert payload["work_item"] == "UAD-E12-WP01-T01-ST01"
        assert payload["issue"] == 871
        assert payload["parent_issue"] == 853
        assert "synthetic" in payload["note"].lower()

    envelopes = [
        CRASH_FIXTURE["context"]["baseline_envelope"],
        *ENVELOPE_FIXTURE["context"]["envelopes"].values(),
    ]
    allowed_quality = set(OBSERVATION_SCHEMA["properties"]["quality"]["properties"]["state"]["enum"])
    for env in envelopes:
        assert set(OBSERVATION_SCHEMA["required"]) <= set(env)
        assert set(env) <= set(OBSERVATION_SCHEMA["properties"])
        assert env["schema_version"] == OBSERVATION_SCHEMA["properties"]["schema_version"]["const"]
        for uuid_field in ("source_id", "device_id", "observation_id"):
            assert UUID_LOWER_RX.fullmatch(env[uuid_field]), uuid_field
        assert env["catalog_id"] is None
        assert env["match_confidence"] is None
        if "quality" in env:
            assert env["quality"]["state"] in allowed_quality


# --- 3. Tabletop crash recovery against ST01 fixtures -----------------------


@pytest.mark.parametrize("case", CRASH_FIXTURE["cases"], ids=lambda c: c["name"])
def test_tabletop_crash_recovery_preserves_lineage_invariant(case: dict[str, Any]) -> None:
    assert case["synthetic"] is True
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
    pipe = p.Pipeline(durable, sources, creds, faults=p.Faults(case["fault_point"]))

    phase = case["phase_with_fault"]
    pre_crash_receipt = None
    if phase == "submit":
        with pytest.raises(p.SimulatedCrash) as exc_info:
            pipe.submit(ctx["credential_id"], body)
    elif phase == "relay":
        pre_crash_receipt = pipe.submit(ctx["credential_id"], body)
        with pytest.raises(p.SimulatedCrash) as exc_info:
            pipe.relay()
    elif phase == "consume_one":
        pre_crash_receipt = pipe.submit(ctx["credential_id"], body)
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

    persisted_id_before_crash = next(iter(durable.raw), None)

    # Restart process with a fresh Pipeline instance over the surviving Durable store.
    restarted = p.Pipeline(durable, sources, creds)
    after = case["after_recovery_expect"]
    if case["recovery"]["retry_submit"]:
        retry_receipt = restarted.submit(ctx["credential_id"], body)
        assert retry_receipt.status == after["retry_receipt_status"]
        if after.get("retry_preserves_envelope_id"):
            assert retry_receipt.envelope_id == persisted_id_before_crash
    elif pre_crash_receipt is not None:
        assert pre_crash_receipt.envelope_id == persisted_id_before_crash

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
    _assert_lineage_preserved(
        durable,
        envelope_id=envelope_id,
        expected_tenant_id=after["preserved_tenant_id"],
        expected_device_id=after["preserved_device_id"],
        expected_namespace=after["preserved_source_namespace"],
    )
    assert durable.raw[envelope_id].raw_sha256 == p.canonical_sha256(
        ctx["baseline_envelope"]["raw_value"]
    )


def test_unknown_fault_point_raises_value_error() -> None:
    with pytest.raises(ValueError, match="unknown fault points"):
        p.Faults("synthetic_unknown_fault")


# --- 4. Positive fixture execution & architectural invariants ---------------


@pytest.mark.parametrize("case", ENVELOPE_FIXTURE["positive_cases"], ids=lambda c: c["name"])
def test_positive_fixture_cases_and_lineage(case: dict[str, Any]) -> None:
    assert case["synthetic"] is True
    ctx = ENVELOPE_FIXTURE["context"]
    sources = _build_sources(ctx["sources"])
    creds = _build_credentials(ctx["credentials"])
    source_ns_by_id = {s.source_id: s.namespace for s in sources}
    cred_by_id = {c.credential_id: c for c in creds}

    durable = p.Durable()
    pipe = p.Pipeline(durable, sources, creds)
    receipts = []
    submitted_meta = []

    for sub in case["submissions"]:
        template = ctx["envelopes"][sub["template"]]
        overrides = sub.get("overrides")
        merged = copy.deepcopy(template)
        if overrides:
            merged.update(copy.deepcopy(overrides))
        receipt = pipe.submit(sub["credential_id"], _encode_envelope(template, overrides))
        receipts.append(receipt)
        cred = cred_by_id[sub["credential_id"]]
        submitted_meta.append(
            (
                receipt.envelope_id,
                cred.tenant_id,
                cred.device_id,
                source_ns_by_id[merged["source_id"]],
                merged["raw_value"],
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
        assert [durable.raw[r.envelope_id].source_namespace for r in receipts] == expect["namespaces"]
    if "preserved_tenant_id" in expect:
        assert all(env.tenant_id == expect["preserved_tenant_id"] for env in durable.raw.values())
    if "preserved_device_id" in expect:
        assert all(env.device_id == expect["preserved_device_id"] for env in durable.raw.values())

    if "expected_unresolved" in expect:
        obs = durable.observations[receipts[0].envelope_id]
        assert obs["unresolved"] == expect["expected_unresolved"]
        for key in expect["expected_null_normalized_keys"]:
            assert obs["normalized_value"][key] is None

    for envelope_id, tenant_id, device_id, namespace, raw_val in submitted_meta:
        _assert_lineage_preserved(durable, envelope_id, tenant_id, device_id, namespace)
        assert durable.raw[envelope_id].raw_sha256 == p.canonical_sha256(raw_val)


def test_multi_tenant_and_multi_device_isolation_preserves_lineage() -> None:
    ctx = ENVELOPE_FIXTURE["context"]
    sources = _build_sources(ctx["sources"])
    tenant_a = "00000000-0000-4000-8000-000000000a01"
    tenant_b = "00000000-0000-4000-8000-000000000b02"
    device_1 = ctx["device_id"]
    device_2 = ctx["other_device_id"]
    creds = [
        p.Credential("synthetic-cred-ta-d1", tenant_a, device_1),
        p.Credential("synthetic-cred-tb-d1", tenant_b, device_1),
        p.Credential("synthetic-cred-ta-d2", tenant_a, device_2),
    ]
    base_boinc = ctx["envelopes"]["boinc"]

    durable = p.Durable()
    pipe = p.Pipeline(durable, sources, creds)
    r_ta_d1 = pipe.submit("synthetic-cred-ta-d1", _encode_envelope(base_boinc))
    r_tb_d1 = pipe.submit("synthetic-cred-tb-d1", _encode_envelope(base_boinc))
    r_ta_d2 = pipe.submit(
        "synthetic-cred-ta-d2",
        _encode_envelope(
            base_boinc,
            {
                "device_id": device_2,
                "source_record_id": "synthetic-boinc-cpu-observation-device-2",
            },
        ),
    )
    pipe.run_until_idle()

    assert [r.status for r in (r_ta_d1, r_tb_d1, r_ta_d2)] == ["stored", "stored", "stored"]
    assert len({r_ta_d1.envelope_id, r_tb_d1.envelope_id, r_ta_d2.envelope_id}) == 3
    assert len(durable.projections) == 3

    _assert_lineage_preserved(durable, r_ta_d1.envelope_id, tenant_a, device_1, "boinc")
    _assert_lineage_preserved(durable, r_tb_d1.envelope_id, tenant_b, device_1, "boinc")
    _assert_lineage_preserved(durable, r_ta_d2.envelope_id, tenant_a, device_2, "boinc")


def test_multi_revision_conflict_chain_and_earlier_revision_idempotency() -> None:
    ctx = ENVELOPE_FIXTURE["context"]
    sources = _build_sources(ctx["sources"])
    creds = _build_credentials(ctx["credentials"])
    base_boinc = ctx["envelopes"]["boinc"]

    durable = p.Durable()
    pipe = p.Pipeline(durable, sources, creds)

    r1 = pipe.submit("synthetic-cred-active-01", _encode_envelope(base_boinc))
    r2 = pipe.submit(
        "synthetic-cred-active-01",
        _encode_envelope(
            base_boinc,
            {"raw_value": {"label": "Example Synthetic CPU A", "logical_cpus": 16}},
        ),
    )
    r3 = pipe.submit(
        "synthetic-cred-active-01",
        _encode_envelope(
            base_boinc,
            {"raw_value": {"label": "Example Synthetic CPU A", "logical_cpus": 32}},
        ),
    )
    # Replaying revision 1 or revision 3 returns duplicate without overwriting any revision.
    r1_dup = pipe.submit("synthetic-cred-active-01", _encode_envelope(base_boinc))
    r3_dup = pipe.submit(
        "synthetic-cred-active-01",
        _encode_envelope(
            base_boinc,
            {"raw_value": {"label": "Example Synthetic CPU A", "logical_cpus": 32}},
        ),
    )
    pipe.run_until_idle()

    assert (r1.status, r2.status, r3.status) == ("stored", "conflict_preserved", "conflict_preserved")
    assert r1_dup == p.Receipt(r1.envelope_id, "duplicate")
    assert r3_dup == p.Receipt(r3.envelope_id, "duplicate")

    e1, e2, e3 = durable.raw[r1.envelope_id], durable.raw[r2.envelope_id], durable.raw[r3.envelope_id]
    assert (e1.revision, e1.supersedes, e1.conflict) == (1, None, False)
    assert (e2.revision, e2.supersedes, e2.conflict) == (2, r1.envelope_id, True)
    assert (e3.revision, e3.supersedes, e3.conflict) == (3, r2.envelope_id, True)

    proj = next(iter(durable.projections.values()))
    assert len(proj["observations"]) == 3
    assert proj["state"] == "consistent"
    latest_id = next(iter(proj["latest_by_source"].values()))
    assert latest_id == r3.envelope_id


def test_envelope_size_source_record_id_and_utf8_boundaries() -> None:
    ctx = ENVELOPE_FIXTURE["context"]
    sources = _build_sources(ctx["sources"])
    creds = _build_credentials(ctx["credentials"])
    base_boinc = ctx["envelopes"]["boinc"]

    durable = p.Durable()
    pipe = p.Pipeline(durable, sources, creds)

    # Exact MAX_ENVELOPE_BYTES succeeds; +1 byte rejects at receive.
    probe = _encode_envelope(base_boinc, {"raw_value": {"label": ""}})
    pad_len = p.MAX_ENVELOPE_BYTES - len(probe)
    exact_payload = _encode_envelope(base_boinc, {"raw_value": {"label": "x" * pad_len}})
    assert len(exact_payload) == p.MAX_ENVELOPE_BYTES
    exact_receipt = pipe.submit("synthetic-cred-active-01", exact_payload)
    assert exact_receipt.status == "stored"

    too_big = _encode_envelope(base_boinc, {"raw_value": {"label": "x" * (pad_len + 1)}})
    assert len(too_big) == p.MAX_ENVELOPE_BYTES + 1
    with pytest.raises(p.Rejected) as exc_big:
        pipe.submit("synthetic-cred-active-01", too_big)
    assert exc_big.value.stage == "receive"

    # Invalid UTF-8 rejected at receive.
    with pytest.raises(p.Rejected) as exc_utf8:
        pipe.submit("synthetic-cred-active-01", b"\xff\xfe\xfd")
    assert exc_utf8.value.stage == "receive"

    # source_record_id length 1 and 256 accepted; 257 rejected at validate_seal.
    assert pipe.submit("synthetic-cred-active-01", _encode_envelope(base_boinc, {"source_record_id": "a"})).status == "stored"
    assert pipe.submit("synthetic-cred-active-01", _encode_envelope(base_boinc, {"source_record_id": "s" * 256})).status == "stored"
    with pytest.raises(p.Rejected) as exc_srid:
        pipe.submit("synthetic-cred-active-01", _encode_envelope(base_boinc, {"source_record_id": "s" * 257}))
    assert exc_srid.value.stage == "validate_seal"


# --- 5. Negative controls & passive-only boundary enforcement ---------------


@pytest.mark.parametrize("case", ENVELOPE_FIXTURE["negative_controls"], ids=lambda c: c["name"])
def test_negative_control_fixture_cases(case: dict[str, Any]) -> None:
    assert case["synthetic"] is True
    ctx = ENVELOPE_FIXTURE["context"]
    sources = _build_sources(ctx["sources"])
    creds = _build_credentials(ctx["credentials"])
    durable = p.Durable()
    expect = case["expect"]
    exc_cls = getattr(p, expect["exception"])
    kind = case["kind"]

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
        _assert_durable_empty(durable)
        return

    pipe = p.Pipeline(durable, sources, creds)

    if kind == "consume_message":
        durable.queue.publish(copy.deepcopy(case["message"]))
        with pytest.raises(exc_cls) as exc_info:
            pipe.consume_one()
        assert exc_info.value.stage == expect["stage"]
        assert expect["reason_contains"] in exc_info.value.reason
        assert durable.observations == {}
        assert durable.projections == {}
        return

    if kind == "submit":
        mode = case.get("raw_payload_mode", "template")
        if mode == "oversized_bytes":
            payload = b"{" + b"x" * (p.MAX_ENVELOPE_BYTES - 1 + case["oversize_delta_bytes"])
        elif mode == "literal_text":
            payload = case["raw_payload_text"].encode("utf-8")
        else:
            payload = _encode_envelope(ctx["envelopes"][case["template"]], case.get("overrides"))

        with pytest.raises(exc_cls) as exc_info:
            pipe.submit(case["credential_id"], payload)
        assert exc_info.value.stage == expect["stage"]
        assert expect["reason_contains"] in exc_info.value.reason
        assert len(durable.raw) == expect["raw_count"]
        assert len(durable.outbox) == expect["outbox_count"]
        _assert_durable_empty(durable)
        return

    raise AssertionError(f"Unsupported negative control kind: {kind}")


@pytest.mark.parametrize("workload_key", sorted(p.WORKLOAD_KEYS))
def test_every_workload_key_rejected_at_any_depth_without_durable_writes(workload_key: str) -> None:
    ctx = ENVELOPE_FIXTURE["context"]
    sources = _build_sources(ctx["sources"])
    creds = _build_credentials(ctx["credentials"])
    base_boinc = ctx["envelopes"]["boinc"]

    variants = [
        {"raw_value": {"label": "Example Synthetic CPU A", workload_key: "synthetic-blocked"}},
        {"raw_value": {"label": [{"nested": {workload_key: True}}], "logical_cpus": 8}},
        {"normalized_value": {"kind": "cpu", "nested": [{workload_key: "synthetic-blocked"}]}},
    ]
    for overrides in variants:
        durable = p.Durable()
        pipe = p.Pipeline(durable, sources, creds)
        with pytest.raises(p.PassiveBoundaryViolation) as exc_info:
            pipe.submit("synthetic-cred-active-01", _encode_envelope(base_boinc, overrides))
        assert exc_info.value.stage == "validate_seal"
        assert workload_key in exc_info.value.reason
        _assert_durable_empty(durable)


@pytest.mark.parametrize("bad_kind", ["start_workload", "execute", "attach_project", None])
def test_passive_only_surface_and_non_observation_queue_rejection(bad_kind: str | None) -> None:
    assert {m for m in dir(p.Pipeline) if not m.startswith("_")} == {
        "submit",
        "relay",
        "consume_one",
        "run_until_idle",
    }
    for cls in (p.Pipeline, p.Durable, p.Queue, p.Source, p.Credential, p.SealedEnvelope, p.Receipt):
        public_attrs = {m for m in dir(cls) if not m.startswith("_")}
        assert not (p.WORKLOAD_KEYS & public_attrs), f"{cls.__name__} exposes workload-like attribute"

    ctx = ENVELOPE_FIXTURE["context"]
    durable = p.Durable()
    pipe = p.Pipeline(durable, _build_sources(ctx["sources"]), _build_credentials(ctx["credentials"]))
    durable.queue.publish({"kind": bad_kind, "envelope_id": "synthetic-env-id"})
    with pytest.raises(p.PassiveBoundaryViolation) as exc_info:
        pipe.consume_one()
    assert exc_info.value.stage == "normalize"
    assert durable.observations == {}
    assert durable.projections == {}
    assert len(durable.queue.inflight) == 1


# --- 6. Scoped report & explicit unexercised capabilities ------------------


def test_scoped_verification_report_and_unexercised_capabilities() -> None:
    report = build_contract_verification_report()
    assert report["work_item"] == "UAD-E12-WP01-T01-ST02"
    assert report["issue"] == 872
    assert report["parent_issue"] == 853
    assert report["sibling_fixture_issue"] == 871
    assert report["contract_version"] == p.PIPELINE_VERSION
    assert report["invariant"] == INVARIANT_STATEMENT
    assert tuple(report["diagram_stages"]) == p.STAGES
    assert tuple(report["fault_points"]) == p.FAULT_POINTS

    assert report["offline_only"] is True
    assert report["live_network_used"] is False
    assert report["live_database_used"] is False
    assert report["live_queue_used"] is False
    assert report["passive_only_enforced"] is True
    assert report["lineage_preserved"] is True

    assert report["exercised"] == {
        "tabletop_crash_cases": 5,
        "positive_cases": 5,
        "negative_controls": 19,
        "workload_keys_checked": len(p.WORKLOAD_KEYS),
    }

    open_items_section = _extract_section(CONTRACT_DOC, "8. Open items").lower()
    unexercised = report["unexercised_capabilities"]
    assert len(unexercised) >= 5
    for item in unexercised:
        assert item["id"]
        assert item["capability"]
        assert item["reason"]
        assert item["contract_open_item_keyword"] in open_items_section
