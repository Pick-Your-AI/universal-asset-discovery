"""Tabletop tests for the six-stage ingest pipeline. Synthetic fixtures only.

Required by #853: synthetic crash before/after raw persist and queue publish.
A crash raises SimulatedCrash; the restart is a new Pipeline over the same
Durable state, so anything held only in process memory is lost.
"""
import copy
import importlib.util
import json
from pathlib import Path
import re

import pytest

HERE = Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location("pipeline", HERE / "pipeline.py")
p = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(p)

ROOT = p.ROOT
FIXTURE = json.loads((ROOT / "tests/fixtures/observations/dual-source.json").read_text())
BOINC, FAH = FIXTURE  # dual-source: same synthetic device, two sources
TENANT = "00000000-0000-4000-8000-00000000000a"
OTHER_DEVICE = "00000000-0000-4000-8000-000000000d02"
SOURCES = [p.Source(BOINC["source_id"], "boinc", frozenset({"label", "logical_cpus"})),
           p.Source(FAH["source_id"], "fah", frozenset({"label", "threads"}))]
CREDS = [p.Credential("cred-1", TENANT, BOINC["device_id"]),
         p.Credential("cred-revoked", TENANT, BOINC["device_id"], revoked=True)]
CONTRACT = (ROOT / "docs/architecture/contracts/e12-01-architecture-pipeline.md").read_text()


def body(record=BOINC, **changes):
    env = copy.deepcopy(record)
    env.update(changes)
    return json.dumps(env).encode()


def start(durable=None, *faults):
    durable = durable if durable is not None else p.Durable()
    return durable, p.Pipeline(durable, SOURCES, CREDS, p.Faults(*faults))


def restart(durable):
    return p.Pipeline(durable, SOURCES, CREDS)


def single_projection(durable):
    assert len(durable.projections) == 1
    return next(iter(durable.projections.values()))


# --- end to end -------------------------------------------------------------
def test_dual_source_keeps_tenant_device_and_namespace_through_every_stage():
    d, pipe = start()
    receipts = [pipe.submit("cred-1", body(BOINC)), pipe.submit("cred-1", body(FAH))]
    assert [r.status for r in receipts] == ["stored", "stored"]
    pipe.run_until_idle()
    for receipt, record, namespace in zip(receipts, FIXTURE, ("boinc", "fah")):
        env = d.raw[receipt.envelope_id]
        message = next(m for m in d.queue.published if m["envelope_id"] == receipt.envelope_id)
        obs = d.observations[receipt.envelope_id]
        for stage in (vars(env), message, obs):
            assert (stage["tenant_id"], stage["device_id"], stage["source_namespace"]) == \
                   (TENANT, record["device_id"], namespace)
        assert (env.source_id, env.source_record_id, env.observed_at, env.ingested_at,
                env.collector_version, env.schema_version, env.raw_value) == \
               (record["source_id"], record["source_record_id"], record["observed_at"],
                record["ingested_at"], record["collector_version"], record["schema_version"],
                record["raw_value"])
        assert obs["normalized_value"] == record["normalized_value"]
        assert "raw_value" not in message  # the queue carries identifiers only
    proj = single_projection(d)
    assert proj["state"] == "consistent" and len(proj["observations"]) == 2
    assert all(state == "published" for state in d.outbox.values())
    assert not d.queue.pending and not d.queue.inflight


# --- required: tabletop crashes ---------------------------------------------
def test_crash_before_raw_persist_stores_nothing_and_retry_stores_once():
    d, pipe = start(None, "before_raw_persist")
    with pytest.raises(p.SimulatedCrash):
        pipe.submit("cred-1", body())
    assert d.raw == {} and d.outbox == {} and d.queue.published == []
    pipe = restart(d)
    assert pipe.submit("cred-1", body()).status == "stored"  # collector retries: no ack was sent
    pipe.run_until_idle()
    assert len(d.raw) == 1 and len(d.observations) == 1


def test_crash_after_raw_persist_retry_is_a_duplicate_and_relay_still_publishes():
    d, pipe = start(None, "after_raw_persist")
    with pytest.raises(p.SimulatedCrash):
        pipe.submit("cred-1", body())
    assert len(d.raw) == 1 and list(d.outbox.values()) == ["pending"]  # atomic write survived
    stored_id = next(iter(d.raw))
    pipe = restart(d)
    assert pipe.submit("cred-1", body()) == p.Receipt(stored_id, "duplicate")  # retry without the ack
    pipe.run_until_idle()
    assert len(d.raw) == 1 and len(d.queue.published) == 1 and list(d.observations) == [stored_id]


def test_crash_before_queue_publish_relay_publishes_after_restart():
    d, pipe = start(None, "before_queue_publish")
    pipe.submit("cred-1", body())
    with pytest.raises(p.SimulatedCrash):
        pipe.relay()
    assert d.queue.published == [] and list(d.outbox.values()) == ["pending"]
    restart(d).run_until_idle()
    assert len(d.queue.published) == 1 and len(d.observations) == 1
    assert list(d.outbox.values()) == ["published"]


def test_crash_after_queue_publish_duplicate_message_is_absorbed():
    d, pipe = start(None, "after_queue_publish")
    pipe.submit("cred-1", body())
    with pytest.raises(p.SimulatedCrash):
        pipe.relay()
    assert len(d.queue.published) == 1 and list(d.outbox.values()) == ["pending"]
    restart(d).run_until_idle()
    assert len(d.queue.published) == 2  # at-least-once: published again
    assert len(d.observations) == 1 and len(single_projection(d)["observations"]) == 1
    assert not d.queue.pending and not d.queue.inflight


def test_crash_after_normalize_redelivers_and_projects_once():
    d, pipe = start(None, "after_normalize")
    pipe.submit("cred-1", body())
    pipe.relay()
    with pytest.raises(p.SimulatedCrash):
        pipe.consume_one()
    assert len(d.observations) == 1 and d.projections == {} and len(d.queue.inflight) == 1
    restart(d).run_until_idle()  # restart returns the unacknowledged message to the queue
    assert len(single_projection(d)["observations"]) == 1 and not d.queue.inflight


def test_every_fault_point_has_a_failure_table_row_and_a_test():
    source = Path(__file__).read_text()
    for point in p.FAULT_POINTS:
        assert f"`{point}`" in CONTRACT, point
        assert f'"{point}"' in source.split("def test_every_fault_point")[0], point


# --- idempotency and conflict preservation ----------------------------------
def test_identical_resubmission_is_idempotent():
    d, pipe = start()
    first = pipe.submit("cred-1", body())
    assert pipe.submit("cred-1", body()) == p.Receipt(first.envelope_id, "duplicate")
    pipe.run_until_idle()
    assert len(d.raw) == 1 and len(d.queue.published) == 1


def test_changed_payload_for_same_source_record_is_kept_as_a_conflicting_revision():
    d, pipe = start()
    first = pipe.submit("cred-1", body())
    changed = body(raw_value={"label": "Example CPU A", "logical_cpus": 16})
    second = pipe.submit("cred-1", changed)
    assert second.status == "conflict_preserved"
    env = d.raw[second.envelope_id]
    assert (env.revision, env.supersedes, env.conflict) == (2, first.envelope_id, True)
    assert d.raw[first.envelope_id].raw_value == BOINC["raw_value"]  # first revision kept
    pipe.run_until_idle()
    proj = single_projection(d)
    assert len(proj["observations"]) == 2 and proj["state"] == "consistent"  # one source, latest revision


def test_disagreeing_sources_are_both_kept_and_marked_conflicting():
    d, pipe = start()
    pipe.submit("cred-1", body(BOINC))
    pipe.submit("cred-1", body(FAH, raw_value={"label": "Example CPU A", "threads": 16}))
    pipe.run_until_idle()
    proj = single_projection(d)
    assert proj["state"] == "conflicting" and len(proj["observations"]) == 2


def test_missing_raw_field_stays_explicitly_unresolved():
    d, pipe = start()
    receipt = pipe.submit("cred-1", body(raw_value={"label": "Example CPU A"}))
    pipe.run_until_idle()
    obs = d.observations[receipt.envelope_id]
    assert obs["normalized_value"]["logical_processors"] is None and obs["unresolved"] == ["logical_processors"]


# --- passive-only boundary ----------------------------------------------------
@pytest.mark.parametrize("raw", [
    {"label": "Example CPU A", "logical_cpus": 8, "start_workload": True},
    {"label": {"command": "synthetic"}, "logical_cpus": 8},
])
def test_workload_keys_are_rejected_before_anything_is_stored(raw):
    d, pipe = start()
    with pytest.raises(p.PassiveBoundaryViolation):
        pipe.submit("cred-1", body(raw_value=raw))
    assert d.raw == {}


def test_non_passive_source_cannot_be_registered():
    with pytest.raises(p.PassiveBoundaryViolation):
        p.Pipeline(p.Durable(), [p.Source(BOINC["source_id"], "boinc", frozenset({"label"}), passive=False)], CREDS)


def test_pipeline_emits_observations_only_and_has_no_workload_interface():
    d, pipe = start()
    pipe.submit("cred-1", body(BOINC))
    pipe.submit("cred-1", body(FAH))
    pipe.run_until_idle()
    assert {m["kind"] for m in d.queue.published} == {"observation"}
    public = {name for name in dir(p.Pipeline) if not name.startswith("_")}
    assert public == {"submit", "relay", "consume_one", "run_until_idle"}
    d.queue.publish({"kind": "start_workload", "envelope_id": "x"})
    with pytest.raises(p.PassiveBoundaryViolation):
        pipe.consume_one()


# --- receive and validate_seal ------------------------------------------------
@pytest.mark.parametrize("credential, payload, stage", [
    ("cred-revoked", body(), "receive"),
    ("cred-unknown", body(), "receive"),
    ("cred-1", b"\xff" * (p.MAX_ENVELOPE_BYTES + 1), "receive"),
    ("cred-1", b"[1, 2]", "receive"),
    ("cred-1", body(device_id=OTHER_DEVICE), "validate_seal"),
    ("cred-1", body(schema_version="2.0.0"), "validate_seal"),
    ("cred-1", body(source_id="00000000-0000-4000-8000-0000000000ff"), "validate_seal"),
    ("cred-1", body(raw_value={"label": "x", "serial_number": "SYNTHETIC-0001"}), "validate_seal"),
    ("cred-1", body(tenant_id=TENANT), "validate_seal"),  # tenant comes from the credential, not the body
])
def test_rejections_store_nothing(credential, payload, stage):
    d, pipe = start()
    with pytest.raises(p.Rejected) as error:
        pipe.submit(credential, payload)
    assert error.value.stage == stage and d.raw == {} and d.outbox == {}


def test_digest_is_over_the_allowlisted_raw_value():
    d, pipe = start()
    receipt = pipe.submit("cred-1", body())
    assert d.raw[receipt.envelope_id].raw_sha256 == p.canonical_sha256(BOINC["raw_value"])


# --- contract document --------------------------------------------------------
def test_contract_version_and_stage_order_match_the_code():
    assert f"Contract version: `{p.PIPELINE_VERSION}`" in CONTRACT
    diagram = re.search(r"```mermaid\n(.*?)```", CONTRACT, re.S).group(1)
    positions = [diagram.index(stage) for stage in p.STAGES]
    assert positions == sorted(positions)
    for stage in p.STAGES:
        assert f"| `{stage}` |" in CONTRACT, stage
