"""Offline contract tests for UAD-E03-WP09-T02 (#309) and UAD-E03-WP09-T02-ST01 (#336).

Validates the synthetic acceptance evidence fixture at
`tests/fixtures/planning/e03/buffer.json` against the local observation
buffering contract (`packages/uad_buffer/observation_buffer.py`,
`docs/planning/e03/buffer.md`, and `docs/architecture/three-collections.md`):
- Preserves all T01 top-level keys (`contract_version`, `package`, `collection`,
  `synthetic_only`, `operations`, `cases`) and all 11 T01 cases (`BUF-001`
  through `BUF-011`) unchanged, while replaying all 14 `cases` cleanly
- Exercises bounded queue backpressure (`buffer_full`), full disk (`ENOSPC` ->
  `buffer_write_failed` with prior records preserved), atomic journal writes
  (crash before `os.replace` leaves prior journal untouched), truncated/missing
  payload and corrupt envelope quarantine (`payload_fingerprint_mismatch` /
  `truncated_record`), and crash during dequeue without blind loss
  (`in_flight` -> `ready` restoration and exact redelivery)
- Verifies deterministic UUIDv5 observation IDs, deduplication (`already_buffered`),
  ack semantics (`accepted` vs `unknown_ack`), minimized raw storage (shared
  fingerprint side-store, journal omits `raw_value`, dequeue reassembles), and
  payload-free logging
- Enforces PostgreSQL three-collection separation (`user_data` only;
  `hardware_catalog` and `software_catalog` refused with
  `forbidden_target_collection`), source payload lineage with explicit
  `unverified_fields`, separate compute opt-in gating, and ST01 separated
  `preconditions`/`input`/`expected`/`failure_state`/`observed_outcome` with
  explicit unsupported platform/permission posture, `live_pass=False`, and zero
  credentials or real telemetry.

Standard library only (Python >= 3.12); 100% offline.
"""

from __future__ import annotations

import importlib.util
import json
import re
import sys
import tempfile
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e03" / "buffer.json"
DOC_PATH = ROOT / "docs" / "planning" / "e03" / "buffer.md"
PARENT_MODULE_PATH = ROOT / "packages" / "uad_buffer" / "observation_buffer.py"
PARENT_TEST_PATH = (
    ROOT / "packages" / "uad_buffer" / "tests" / "test_local_observation_buffering.py"
)
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"

EXPECTED_T01_OPERATIONS = [
    "append_sequence",
    "bounded_fill",
    "full_disk_append",
    "atomic_write_crash",
    "truncate_and_recover",
    "dequeue_crash_recover",
    "ack_flow",
    "minimized_raw",
    "no_payload_logs",
    "invalid_record",
    "already_buffered",
]

EXPECTED_T01_CASE_IDS = (
    "BUF-001-APPEND-STABLE-IDS",
    "BUF-002-BOUNDED-FULL",
    "BUF-003-FULL-DISK",
    "BUF-004-ATOMIC-WRITE",
    "BUF-005-TRUNCATED-RECORD",
    "BUF-006-CRASH-DURING-DEQUEUE",
    "BUF-007-ACK-FLOW",
    "BUF-008-MINIMIZED-RAW",
    "BUF-009-NO-PAYLOAD-LOGS",
    "BUF-010-INVALID-RECORD",
    "BUF-011-ALREADY-BUFFERED",
)

EXPECTED_T02_CASE_IDS = (
    "BUF-012-FORBIDDEN-HARDWARE-CATALOG",
    "BUF-013-FORBIDDEN-SOFTWARE-CATALOG",
    "BUF-014-UNKNOWN-OPERATION",
)

ALLOWED_KINDS = frozenset({"positive", "negative", "boundary"})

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


def _load_parent_module() -> Any:
    """Load uad_buffer.observation_buffer with sys.modules registered pre-exec."""
    mod_name = "uad_e03_wp09_t01_observation_buffer"
    if mod_name in sys.modules:
        return sys.modules[mod_name]
    spec = importlib.util.spec_from_file_location(mod_name, PARENT_MODULE_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


ob = _load_parent_module()


def _load_fixture() -> dict[str, Any]:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def _case_map(fixture: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {case["case_id"]: case for case in fixture["cases"]}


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


def _synthetic_envelope(
    source_record_id: str,
    raw_value: str = "EXAMPLE-SYNTH-PAYLOAD",
    *,
    unverified_fields: list[str] | None = None,
) -> dict[str, Any]:
    env: dict[str, Any] = {
        "source_id": "11111111-1111-4111-8111-111111111111",
        "source_record_id": source_record_id,
        "device_id": "22222222-2222-4222-8222-222222222222",
        "observed_at": "2026-02-01T00:00:00Z",
        "ingested_at": "2026-02-01T00:00:01Z",
        "collector_version": "0.1.0",
        "schema_version": "1.0.0",
        "raw_value": raw_value,
        "normalized_value": {"kind": "synthetic"},
        "catalog_id": None,
        "match_confidence": None,
    }
    if unverified_fields is not None:
        env["unverified_fields"] = unverified_fields
    return env


# ------------------------------------------------------------------ layout & safety


def test_deliverable_paths_and_no_package_init_files() -> None:
    assert FIXTURE_PATH.is_file()
    assert DOC_PATH.is_file()
    assert PARENT_MODULE_PATH.is_file()
    assert PARENT_TEST_PATH.is_file()
    assert THREE_COLLECTIONS_PATH.is_file()
    for directory in (
        ROOT / "tests" / "contracts",
        ROOT / "tests" / "fixtures" / "planning" / "e03",
        ROOT / "tests" / "integration",
        ROOT / "docs",
        ROOT / "docs" / "planning" / "e03",
        ROOT / "schemas",
        ROOT / "collectors",
        ROOT / "apps",
    ):
        assert not (directory / "__init__.py").exists(), directory


def test_fixture_metadata_preconditions_and_synthetic_safety() -> None:
    raw = FIXTURE_PATH.read_text(encoding="utf-8")
    for pattern in FORBIDDEN_SECRET_PATTERNS:
        assert not pattern.search(raw), pattern.pattern

    fixture = json.loads(raw)
    assert fixture["contract_version"] == ob.CONTRACT_VERSION_STR
    assert fixture["package"] == "uad_buffer"
    assert fixture["collection"] == "user_data"
    assert fixture["synthetic_only"] is True
    assert fixture["operations"] == EXPECTED_T01_OPERATIONS
    assert fixture["work_item"] == "UAD-E03-WP09-T02"
    assert fixture["issue"] == 309
    assert fixture["parent"] == {"id": "UAD-E03-WP09", "issue": 103}
    assert fixture["subtask"] == {"id": "UAD-E03-WP09-T02-ST01", "issue": 336}
    assert fixture["synthetic"] is True
    assert fixture["contains_credentials_or_telemetry"] is False
    assert fixture["live_operations"] is False

    keys, strings = _walk_keys_and_strings(fixture)
    lower_keys = {k.lower() for k in keys}
    assert not (lower_keys & FORBIDDEN_CREDENTIAL_AND_TELEMETRY_KEYS)
    for text in strings:
        for pattern in FORBIDDEN_SECRET_PATTERNS:
            assert not pattern.search(text), text

    pre = fixture["preconditions"]
    assert pre["offline_replay_only"] is True
    assert pre["live_operations_allowed"] is False
    assert pre["live_pass"] is False
    assert pre["network_access"] == "disabled"
    assert pre["telemetry_present"] is False
    assert pre["credentials_present"] is False
    assert "unmanaged_no_hw_keystore" in pre["unsupported_platforms"]
    assert "os_keystore_seal_permission" in pre["permission_requirements"]


# ------------------------------------------------------------------ T01 preservation & full replay


def test_t01_cases_preserved_and_all_fixture_cases_replay() -> None:
    fixture = _load_fixture()
    case_ids = [case["case_id"] for case in fixture["cases"]]
    assert tuple(case_ids[: len(EXPECTED_T01_CASE_IDS)]) == EXPECTED_T01_CASE_IDS
    for expected_id in EXPECTED_T02_CASE_IDS:
        assert expected_id in case_ids

    for case in fixture["cases"]:
        case_id = case["case_id"]
        expected = case["expected"]
        result = ob.apply(case["input"])
        assert result["disposition"] == expected["disposition"], case_id
        assert result["reason"] == expected["reason"], case_id
        if expected["disposition"] == "refused":
            continue

        fields = result["record"]["buffer_result"]
        assert result["record"]["collection"] == "user_data", case_id
        assert result["record"]["contract_version"] == ob.CONTRACT_VERSION_STR, case_id
        for key, value in expected.get("fields", {}).items():
            if key == "redelivered_matches_dequeued":
                continue
            assert fields[key] == value, f"{case_id}: {key}"
        if expected.get("fields", {}).get("redelivered_matches_dequeued") is True:
            assert fields["redelivered_id"] == fields["dequeued_id"], case_id


# ------------------------------------------------------------------ failure & recovery behaviors


def test_full_disk_refuses_append_and_preserves_prior_records() -> None:
    cases = _case_map(_load_fixture())
    replay = ob.apply(cases["BUF-003-FULL-DISK"]["input"])
    fields = replay["record"]["buffer_result"]
    assert fields["disposition"] == "refused"
    assert fields["reason"] == "buffer_write_failed"
    assert fields["size_after"] == 1
    assert fields["prior_size"] == 1

    with tempfile.TemporaryDirectory() as tmp:
        store = ob.BufferStore(Path(tmp))
        buf = ob.ObservationBuffer(store)
        first = buf.append(_synthetic_envelope("fd-direct-1", "EXAMPLE-PRIOR"))
        assert first.disposition == "accepted"

        store.disk_full = True
        failed = buf.append(_synthetic_envelope("fd-direct-2", "EXAMPLE-NEW"))
        assert failed == ob.AppendResult("refused", "buffer_write_failed")
        assert buf.size() == 1

        # Clearing full-disk condition leaves the prior record intact and deliverable.
        store.disk_full = False
        reloaded = ob.ObservationBuffer(ob.BufferStore(Path(tmp)))
        assert reloaded.size() == 1
        dequeued = reloaded.dequeue()
        assert dequeued.disposition == "accepted"
        assert dequeued.observation_id == first.observation_id
        assert dequeued.envelope is not None
        assert dequeued.envelope["raw_value"] == "EXAMPLE-PRIOR"


def test_atomic_write_crash_leaves_prior_journal_unchanged() -> None:
    cases = _case_map(_load_fixture())
    replay = ob.apply(cases["BUF-004-ATOMIC-WRITE"]["input"])
    fields = replay["record"]["buffer_result"]
    assert fields["disposition"] == "refused"
    assert fields["reason"] == "buffer_write_failed"
    assert fields["size_after_reload"] == 1
    assert fields["prior_size"] == 1

    with tempfile.TemporaryDirectory() as tmp:
        store = ob.BufferStore(Path(tmp))
        buf = ob.ObservationBuffer(store)
        first = buf.append(_synthetic_envelope("aw-direct-1", "EXAMPLE-AW-1"))
        assert first.disposition == "accepted"
        prior_journal = store.journal_path.read_text(encoding="utf-8")

        store.journal_replace_crash = True
        crashed = buf.append(_synthetic_envelope("aw-direct-2", "EXAMPLE-AW-2"))
        assert crashed == ob.AppendResult("refused", "buffer_write_failed")
        assert store.journal_path.read_text(encoding="utf-8") == prior_journal
        assert (Path(tmp) / "journal.json.tmp").is_file()

        reloaded = ob.ObservationBuffer(ob.BufferStore(Path(tmp)))
        assert reloaded.size() == 1
        assert [e["observation_id"] for e in reloaded.entries] == [first.observation_id]


def test_truncated_missing_and_corrupt_records_quarantined_without_dropping_healthy() -> None:
    cases = _case_map(_load_fixture())
    replay = ob.apply(cases["BUF-005-TRUNCATED-RECORD"]["input"])
    fields = replay["record"]["buffer_result"]
    assert fields["restored_in_flight"] == 0
    assert fields["quarantined"] == 1
    assert fields["ready_count"] == 1
    assert fields["quarantine_reasons"] == ["payload_fingerprint_mismatch"]

    with tempfile.TemporaryDirectory() as tmp:
        store = ob.BufferStore(Path(tmp))
        buf = ob.ObservationBuffer(store)
        ok_res = buf.append(_synthetic_envelope("tr-direct-ok", "EXAMPLE-HEALTHY"))
        missing_res = buf.append(_synthetic_envelope("tr-direct-missing", "EXAMPLE-MISSING"))
        corrupt_res = buf.append(_synthetic_envelope("tr-direct-corrupt", "EXAMPLE-CORRUPT"))
        assert ok_res.disposition == "accepted"
        assert missing_res.disposition == "accepted"
        assert corrupt_res.disposition == "accepted"

        # Remove second record's payload file and corrupt third record's journal envelope.
        missing_fp = buf.entries[1]["payload_fingerprint"]
        (store.payload_dir / missing_fp).unlink()
        journal = store.load_journal()
        journal[2]["envelope"] = "not-a-dict"
        store.save_journal(journal)

        recovered = ob.ObservationBuffer(ob.BufferStore(Path(tmp)))
        report = recovered.recover()
        assert report.restored_in_flight == 0
        assert report.quarantined == 2
        assert report.ready_count == 1
        assert report.quarantine_reasons == ("truncated_record", "truncated_record")
        assert [q["observation_id"] for q in recovered.quarantine()] == [
            missing_res.observation_id,
            corrupt_res.observation_id,
        ]
        # Only the healthy record remains queued and dequeuable.
        dequeued = recovered.dequeue()
        assert dequeued.observation_id == ok_res.observation_id
        assert recovered.dequeue().disposition == "empty"


def test_crash_during_dequeue_recovers_without_blind_loss() -> None:
    cases = _case_map(_load_fixture())
    replay = ob.apply(cases["BUF-006-CRASH-DURING-DEQUEUE"]["input"])
    fields = replay["record"]["buffer_result"]
    assert fields["restored_in_flight"] == 1
    assert fields["redelivered_envelope_has_raw"] is True
    assert fields["redelivered_id"] == fields["dequeued_id"]

    with tempfile.TemporaryDirectory() as tmp:
        store = ob.BufferStore(Path(tmp))
        buf = ob.ObservationBuffer(store)
        env = _synthetic_envelope("dq-direct-1", "EXAMPLE-DEQUEUE-PAYLOAD")
        appended = buf.append(env)
        assert appended.disposition == "accepted"

        first_out = buf.dequeue()
        assert first_out.disposition == "accepted"
        assert first_out.ack_token == f"ack-{first_out.observation_id}"
        assert buf.store.load_journal()[0]["status"] == "in_flight"

        # Ack before dequeue on a separate ready record would be refused; here crash occurs before ack.
        crashed = ob.ObservationBuffer(ob.BufferStore(Path(tmp)))
        assert crashed.dequeue().disposition == "empty"
        report = crashed.recover()
        assert report.restored_in_flight == 1
        assert report.quarantined == 0
        assert report.ready_count == 1

        redelivered = crashed.dequeue()
        assert redelivered.disposition == "accepted"
        assert redelivered.observation_id == first_out.observation_id
        assert redelivered.envelope == first_out.envelope
        assert crashed.ack(redelivered.observation_id or "") == ob.AckResult("accepted", "ok")
        assert crashed.size() == 0


# ------------------------------------------------------------------ boundedness, IDs, storage & logs


def test_bounded_queue_stable_ids_dedupe_ack_and_invalid_record_guards() -> None:
    cases = _case_map(_load_fixture())

    # Bounded queue refuses at capacity without dropping prior records
    bounded = ob.apply(cases["BUF-002-BOUNDED-FULL"]["input"])["record"]["buffer_result"]
    assert bounded["size"] == 2
    assert bounded["results"][2] == {"disposition": "refused", "reason": "buffer_full"}

    # Stable deterministic UUIDv5 IDs independent of dict insertion order
    env_a = _synthetic_envelope("id-order-1", "EXAMPLE-ORDER")
    env_b = {k: env_a[k] for k in reversed(list(env_a.keys()))}
    assert ob.stable_observation_id(env_a) == ob.stable_observation_id(env_b)

    # Duplicate append refused with already_buffered
    dup = ob.apply(cases["BUF-011-ALREADY-BUFFERED"]["input"])["record"]["buffer_result"]
    assert dup["first"]["disposition"] == "accepted"
    assert dup["second"]["disposition"] == "refused"
    assert dup["first"]["observation_id"] == dup["second"]["observation_id"]
    assert dup["size"] == 1

    # Invalid records (non-object or non-string raw_value) refused cleanly
    invalid = ob.apply(cases["BUF-010-INVALID-RECORD"]["input"])["record"]["buffer_result"]
    assert invalid == {"disposition": "refused", "reason": "invalid_observation_record"}

    with tempfile.TemporaryDirectory() as tmp:
        buf = ob.ObservationBuffer(ob.BufferStore(Path(tmp)), max_records=1)
        bad_raw = _synthetic_envelope("bad-raw-1", "EXAMPLE")
        bad_raw["raw_value"] = 12345
        assert buf.append(bad_raw) == ob.AppendResult("refused", "invalid_observation_record")
        assert buf.size() == 0

        # Ready record cannot be acked prior to dequeue
        ok = buf.append(_synthetic_envelope("ready-ack-1", "EXAMPLE-READY"))
        assert ok.disposition == "accepted"
        assert buf.ack(ok.observation_id or "") == ob.AckResult("refused", "unknown_ack")
        assert buf.size() == 1


def test_minimized_raw_storage_lineage_and_payload_free_logs() -> None:
    cases = _case_map(_load_fixture())
    minimized = ob.apply(cases["BUF-008-MINIMIZED-RAW"]["input"])["record"]["buffer_result"]
    assert minimized["distinct_fingerprints"] == 1
    assert minimized["payload_file_count"] == 1
    assert minimized["journal_has_raw_value"] is False
    assert minimized["dequeued_has_raw"] is True

    # Source payload lineage and explicit unverified_fields survive minimize + reassemble
    with tempfile.TemporaryDirectory() as tmp:
        store = ob.BufferStore(Path(tmp))
        log = ob.BufferLogSink()
        buf = ob.ObservationBuffer(store, log=log)
        marker = "EXAMPLE-TEST-SECRET-MARKER-99"
        env = _synthetic_envelope("lin-1", marker, unverified_fields=["collector_hint"])
        res = buf.append(env)
        assert res.disposition == "accepted"

        journal_entry = store.load_journal()[0]
        assert "raw_value" not in journal_entry["envelope"]
        assert journal_entry["envelope"]["unverified_fields"] == ["collector_hint"]
        assert journal_entry["envelope"]["source_id"] == env["source_id"]
        assert journal_entry["envelope"]["source_record_id"] == "lin-1"

        dequeued = buf.dequeue()
        assert dequeued.envelope is not None
        assert dequeued.envelope["raw_value"] == marker
        assert dequeued.envelope["unverified_fields"] == ["collector_hint"]
        buf.recover()
        assert not any(marker in line for line in buf.log_lines())

    log_replay = ob.apply(cases["BUF-009-NO-PAYLOAD-LOGS"]["input"])["record"]["buffer_result"]
    assert log_replay["log_contains_payload"] is False


# ------------------------------------------------------------------ architecture & ST01 evidence


def test_three_collections_boundaries_and_compute_opt_in_gating() -> None:
    fixture = _load_fixture()
    boundaries = fixture["preconditions"]["collection_boundaries"]
    assert boundaries["independent_schemas"] == [
        "user_data",
        "hardware_catalog",
        "software_catalog",
    ]
    assert boundaries["unit_specific_schema"] == "user_data"
    assert boundaries["catalog_schemas"] == ["hardware_catalog", "software_catalog"]
    assert boundaries["buffer_allowed_collection"] == "user_data"
    assert boundaries["preserve_source_payload_lineage"] is True
    assert boundaries["unverified_fields_explicit"] is True
    assert boundaries["passive_discovery_separate_compute_opt_in_required"] is True
    assert boundaries["compute_opt_in_granted"] is False

    cases = _case_map(fixture)
    for cid in ("BUF-012-FORBIDDEN-HARDWARE-CATALOG", "BUF-013-FORBIDDEN-SOFTWARE-CATALOG"):
        refused = ob.apply(cases[cid]["input"])
        assert refused == {"disposition": "refused", "reason": "forbidden_target_collection"}


def test_st01_acceptance_cases_record_separated_evidence_and_unsupported_boundary() -> None:
    fixture = _load_fixture()
    cases_by_id = _case_map(fixture)
    acceptance = fixture["acceptance_cases"]
    assert len(acceptance) >= 14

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
            assert entry["case_ref"] in cases_by_id

    assert kinds_seen == ALLOWED_KINDS

    acc = _acceptance_map(fixture)
    unsupported = acc["E03-WP09-BUF-014-UNSUPPORTED-PLATFORM-AND-PERMISSIONS"]
    assert unsupported["preconditions"]["unsupported_platform"] == "unmanaged_no_hw_keystore"
    assert unsupported["preconditions"]["missing_permission"] == "os_keystore_seal_permission"
    assert unsupported["expected"]["durable_spool_admitted"] is False
    assert unsupported["expected"]["plaintext_fallback_allowed"] is False
    assert unsupported["expected"]["live_pass"] is False
    assert unsupported["failure_state"] == {
        "rejected": True,
        "reason": "not_admitted_fail_closed_refuse_durable_spool",
    }
    assert unsupported["observed_outcome"]["live_pass"] is False
    assert unsupported["observed_outcome"]["durable_spool_admitted"] is False
