"""Offline negative & boundary contract replay tests for UAD-E03-WP09-T02-ST01 (#336).

Replays every negative and boundary case in
``tests/fixtures/planning/e03/buffer.json`` against the real local observation
buffering contract (``packages/uad_buffer/observation_buffer.py``), its T01
unit suite (``packages/uad_buffer/tests/test_local_observation_buffering.py``),
and the parent T02 contract suite (``tests/contracts/test_e03_wp09_t02_buffer.py``):

- Registers unique ``sys.modules`` keys (``uad_e03_wp09_t02_st01_*``) before
  ``exec_module`` and verifies zero ``__init__.py`` files in contract/fixture dirs.
- Asserts separate ``preconditions``, ``input``, ``expected``, ``failure_state``,
  and ``observed_outcome`` records with ``synthetic_only=True``,
  ``live_operations=False``, and ``live_pass=False`` (never counted as a live pass).
- Identifies unsupported platforms (``unmanaged_no_hw_keystore``,
  ``ephemeral_container_without_os_keystore``) and missing permissions
  (``local_spool_dir_rw``, ``os_keystore_seal_permission``) failing closed
  without plaintext fallback.
- Simulates full disk (``ENOSPC`` -> ``buffer_write_failed``), atomic journal
  write crash before ``os.replace``, truncated/missing payloads and corrupt
  envelopes quarantined without dropping healthy entries, and crash during
  dequeue without blind loss (``in_flight`` -> ``ready`` restoration and exact
  redelivery).
- Enforces bounded queue backpressure (``max_records`` including ``in_flight``),
  ack safety (``unknown_ack``), payload-free logging, and PostgreSQL
  three-collection isolation (``user_data`` only).

Standard library + pytest only (Python >= 3.12); 100% offline; synthetic only.
"""

from __future__ import annotations

from copy import deepcopy
import importlib.util
import json
from pathlib import Path
import re
import socket
import subprocess
import sys
import tempfile
from typing import Any
import unittest.mock

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e03" / "buffer.json"
PARENT_MODULE_PATH = ROOT / "packages" / "uad_buffer" / "observation_buffer.py"
PARENT_T01_TEST_PATH = (
    ROOT / "packages" / "uad_buffer" / "tests" / "test_local_observation_buffering.py"
)
PARENT_T02_MODULE_PATH = ROOT / "tests" / "contracts" / "test_e03_wp09_t02_buffer.py"
DOC_PATH = ROOT / "docs" / "planning" / "e03" / "buffer.md"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"
ST01_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E03-WP09-T02-ST01.md"

MODULE_KEY_PREFIX = "uad_e03_wp09_t02_st01_"
BUFFER_MODULE_KEY = f"{MODULE_KEY_PREFIX}observation_buffer"
PARENT_T01_MODULE_KEY = f"{MODULE_KEY_PREFIX}parent_t01_buffer"
PARENT_T02_MODULE_KEY = f"{MODULE_KEY_PREFIX}parent_t02_buffer"

ALLOWED_KINDS = frozenset({"positive", "negative", "boundary"})

EXPECTED_CASE_IDS = (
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
    "BUF-012-FORBIDDEN-HARDWARE-CATALOG",
    "BUF-013-FORBIDDEN-SOFTWARE-CATALOG",
    "BUF-014-UNKNOWN-OPERATION",
)

NEGATIVE_AND_BOUNDARY_ACCEPTANCE_IDS = (
    "E03-WP09-BUF-002-BOUNDED-QUEUE-BACKPRESSURE",
    "E03-WP09-BUF-003-FULL-DISK-PRESERVES-PRIOR",
    "E03-WP09-BUF-004-ATOMIC-WRITE-CRASH",
    "E03-WP09-BUF-005-TRUNCATED-PAYLOAD-QUARANTINED",
    "E03-WP09-BUF-006-MISSING-PAYLOAD-AND-CORRUPT-ENVELOPE",
    "E03-WP09-BUF-007-CRASH-DURING-DEQUEUE-NO-BLIND-LOSS",
    "E03-WP09-BUF-011-INVALID-AND-DUPLICATE-RECORDS",
    "E03-WP09-BUF-012-THREE-COLLECTIONS-AND-COMPUTE-OPT-IN",
    "E03-WP09-BUF-013-UNKNOWN-OPERATION-REFUSED",
    "E03-WP09-BUF-014-UNSUPPORTED-PLATFORM-AND-PERMISSIONS",
)

POSITIVE_ACCEPTANCE_IDS = (
    "E03-WP09-BUF-001-APPEND-STABLE-IDS",
    "E03-WP09-BUF-008-ACK-FLOW-AND-UNKNOWN-ACK",
    "E03-WP09-BUF-009-MINIMIZED-RAW-STORAGE",
    "E03-WP09-BUF-010-NO-PAYLOAD-IN-LOGS",
)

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


def _load_module(module_key: str, file_path: Path) -> Any:
    """Load a repo module via spec_from_file_location, registering sys.modules pre-exec."""
    assert module_key.startswith(MODULE_KEY_PREFIX), module_key
    existing = sys.modules.get(module_key)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(module_key, file_path)
    assert spec is not None and spec.loader is not None, f"cannot load {file_path}"
    mod = importlib.util.module_from_spec(spec)
    sys.modules[module_key] = mod
    spec.loader.exec_module(mod)
    return mod


OB = _load_module(BUFFER_MODULE_KEY, PARENT_MODULE_PATH)
PARENT_T01_TESTS = _load_module(PARENT_T01_MODULE_KEY, PARENT_T01_TEST_PATH)
PARENT_T02 = _load_module(PARENT_T02_MODULE_KEY, PARENT_T02_MODULE_PATH)


def _load_fixture() -> dict[str, Any]:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


FIXTURE: dict[str, Any] = _load_fixture()


def _offline_guard() -> Any:
    """Block network socket connections and subprocess calls during offline replay."""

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


def _cases_by_id(fixture: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {case["case_id"]: case for case in fixture["cases"]}


def _acceptance_by_id(fixture: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {case["case_id"]: case for case in fixture["acceptance_cases"]}


def _negative_and_boundary_acceptance_cases() -> list[dict[str, Any]]:
    by_id = _acceptance_by_id(FIXTURE)
    return [by_id[cid] for cid in NEGATIVE_AND_BOUNDARY_ACCEPTANCE_IDS]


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


def _walk_keys_and_strings(node: Any) -> tuple[set[str], list[str]]:
    keys: set[str] = set()
    strings: list[str] = []
    if isinstance(node, dict):
        for key, value in node.items():
            keys.add(str(key).lower())
            sub_keys, sub_strings = _walk_keys_and_strings(value)
            keys.update(sub_keys)
            strings.extend(sub_strings)
    elif isinstance(node, list):
        for item in node:
            sub_keys, sub_strings = _walk_keys_and_strings(item)
            keys.update(sub_keys)
            strings.extend(sub_strings)
    elif isinstance(node, str):
        strings.append(node)
    return keys, strings


def _apply_isolated(raw_input: dict[str, Any]) -> tuple[dict[str, Any], dict[str, Any]]:
    """Run OB.apply inside an isolated TemporaryDirectory without mutating caller input."""
    payload = deepcopy(raw_input)
    with tempfile.TemporaryDirectory() as tmp:
        payload["directory"] = tmp
        with _offline_guard():
            result = OB.apply(payload)
    return payload, result


# ------------------------------------------------------------------ layout & isolation


def test_unique_sys_modules_keys_and_no_forbidden_init_files() -> None:
    assert BUFFER_MODULE_KEY in sys.modules
    assert sys.modules[BUFFER_MODULE_KEY] is OB
    assert PARENT_T01_MODULE_KEY in sys.modules
    assert sys.modules[PARENT_T01_MODULE_KEY] is PARENT_T01_TESTS
    assert PARENT_T02_MODULE_KEY in sys.modules
    assert sys.modules[PARENT_T02_MODULE_KEY] is PARENT_T02
    assert PARENT_T02.ob is not OB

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


def test_supporting_docs_and_parent_contract_align() -> None:
    for path in (
        FIXTURE_PATH,
        PARENT_MODULE_PATH,
        PARENT_T01_TEST_PATH,
        PARENT_T02_MODULE_PATH,
        DOC_PATH,
        THREE_COLLECTIONS_PATH,
        ST01_PROMPT_PATH,
    ):
        assert path.is_file(), path.name

    prompt_text = ST01_PROMPT_PATH.read_text(encoding="utf-8")
    assert "UAD-E03-WP09-T02-ST01" in prompt_text
    assert "Simulate full disk, truncated record and crash during dequeue without blind loss" in prompt_text

    doc_text = DOC_PATH.read_text(encoding="utf-8")
    for token in (
        "user_data",
        "buffer_full",
        "buffer_write_failed",
        "truncated_record",
        "payload_fingerprint_mismatch",
        "already_buffered",
        "unknown_ack",
        "forbidden_target_collection",
    ):
        assert token in doc_text, token

    collections_text = THREE_COLLECTIONS_PATH.read_text(encoding="utf-8")
    for schema in ("user_data", "hardware_catalog", "software_catalog"):
        assert schema in collections_text, schema

    assert PARENT_T01_TESTS.CONTRACT_VERSION_STR == OB.CONTRACT_VERSION_STR
    assert PARENT_T02.ob.CONTRACT_VERSION_STR == OB.CONTRACT_VERSION_STR


def test_fixture_synthetic_metadata_unsupported_boundaries_and_hygiene() -> None:
    raw = FIXTURE_PATH.read_text(encoding="utf-8")
    for pattern in FORBIDDEN_SECRET_PATTERNS:
        assert not pattern.search(raw), pattern.pattern

    fixture = json.loads(raw)
    assert fixture["contract_version"] == OB.CONTRACT_VERSION_STR
    assert fixture["package"] == "uad_buffer"
    assert fixture["collection"] == "user_data"
    assert fixture["synthetic_only"] is True
    assert fixture["synthetic"] is True
    assert fixture["contains_credentials_or_telemetry"] is False
    assert fixture["live_operations"] is False
    assert fixture["work_item"] == "UAD-E03-WP09-T02"
    assert fixture["issue"] == 309
    assert fixture["parent"] == {"id": "UAD-E03-WP09", "issue": 103}
    assert fixture["subtask"] == {"id": "UAD-E03-WP09-T02-ST01", "issue": 336}

    keys, strings = _walk_keys_and_strings(fixture)
    assert not (keys & FORBIDDEN_CREDENTIAL_AND_TELEMETRY_KEYS)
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
    assert set(pre["unsupported_platforms"]) == {
        "unmanaged_no_hw_keystore",
        "ephemeral_container_without_os_keystore",
    }
    assert set(pre["permission_requirements"]) == {
        "local_spool_dir_rw",
        "os_keystore_seal_permission",
    }

    boundaries = pre["collection_boundaries"]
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


def test_acceptance_and_case_inventory_is_complete() -> None:
    cases = FIXTURE["cases"]
    assert tuple(c["case_id"] for c in cases) == EXPECTED_CASE_IDS

    acceptance = FIXTURE["acceptance_cases"]
    acc_ids = [c["case_id"] for c in acceptance]
    assert len(acc_ids) == len(set(acc_ids)) == 14
    assert set(acc_ids) == set(NEGATIVE_AND_BOUNDARY_ACCEPTANCE_IDS) | set(
        POSITIVE_ACCEPTANCE_IDS
    )

    kinds = {c["kind"] for c in acceptance}
    assert kinds == ALLOWED_KINDS


# ------------------------------------------------------------------ full fixture case replay


@pytest.mark.parametrize("case", FIXTURE["cases"], ids=[c["case_id"] for c in FIXTURE["cases"]])
def test_replay_fixture_case_input_expected_vs_observed(case: dict[str, Any]) -> None:
    cid = case["case_id"]
    raw_input = case["input"]
    expected = case["expected"]

    input_copy = deepcopy(raw_input)
    _, result = _apply_isolated(input_copy)
    assert input_copy == raw_input, cid

    assert result["disposition"] == expected["disposition"], cid
    assert result["reason"] == expected["reason"], cid
    if expected["disposition"] == "refused":
        assert "record" not in result, cid
        return

    record = result["record"]
    assert record["collection"] == "user_data", cid
    assert record["contract_version"] == OB.CONTRACT_VERSION_STR, cid
    observed = record["buffer_result"]
    assert expected is not observed, cid
    for key, value in expected.get("fields", {}).items():
        if key == "redelivered_matches_dequeued":
            continue
        assert observed[key] == value, f"{cid}: {key}"
    if expected.get("fields", {}).get("redelivered_matches_dequeued") is True:
        assert observed["redelivered_id"] == observed["dequeued_id"], cid


# ------------------------------------------------------------------ ST01 negative & boundary replay


@pytest.mark.parametrize(
    "acc_case",
    _negative_and_boundary_acceptance_cases(),
    ids=[c["case_id"] for c in _negative_and_boundary_acceptance_cases()],
)
def test_replay_st01_negative_and_boundary_acceptance_case(
    acc_case: dict[str, Any],
) -> None:
    cid = acc_case["case_id"]
    preconditions = acc_case["preconditions"]
    inp = acc_case["input"]
    expected = acc_case["expected"]
    failure_state = acc_case["failure_state"]
    observed_recorded = acc_case["observed_outcome"]

    assert acc_case["kind"] in {"negative", "boundary"}, cid
    assert isinstance(preconditions, dict), cid
    assert isinstance(inp, dict), cid
    assert isinstance(expected, dict), cid
    assert isinstance(failure_state, dict), cid
    assert isinstance(observed_recorded, dict), cid
    assert expected is not observed_recorded, cid
    assert set(expected) != set(observed_recorded), cid

    assert preconditions["offline_replay_only"] is True, cid
    assert preconditions["live_operations_allowed"] is False, cid
    assert observed_recorded["live_pass"] is False, cid
    assert observed_recorded["observed_via"] == "offline_contract_replay", cid

    cases_by_id = _cases_by_id(FIXTURE)

    if cid == "E03-WP09-BUF-002-BOUNDED-QUEUE-BACKPRESSURE":
        _, result = _apply_isolated(cases_by_id[acc_case["case_ref"]]["input"])
        fields = result["record"]["buffer_result"]
        replayed = {
            "size": fields["size"],
            "third_disposition": fields["results"][2]["disposition"],
            "third_reason": fields["results"][2]["reason"],
        }
        assert fields["max_records"] == expected["max_records"]
        assert replayed["size"] == expected["size"] == observed_recorded["size"]
        assert (
            replayed["third_disposition"]
            == expected["third_disposition"]
            == observed_recorded["third_disposition"]
        )
        assert (
            replayed["third_reason"]
            == expected["third_reason"]
            == observed_recorded["third_reason"]
            == failure_state["reason"]
        )
        assert failure_state["rejected"] is True

    elif cid == "E03-WP09-BUF-003-FULL-DISK-PRESERVES-PRIOR":
        _, result = _apply_isolated(cases_by_id[acc_case["case_ref"]]["input"])
        fields = result["record"]["buffer_result"]
        assert (
            fields["disposition"]
            == expected["append_disposition"]
            == observed_recorded["append_disposition"]
        )
        assert (
            fields["reason"]
            == expected["append_reason"]
            == observed_recorded["append_reason"]
            == failure_state["reason"]
        )
        assert fields["size_after"] == expected["size_after"] == observed_recorded["size_after"]
        assert fields["prior_size"] == expected["prior_size"]
        assert failure_state["rejected"] is True

        # Direct store replay verifies prior record survives ENOSPC and stays deliverable.
        with tempfile.TemporaryDirectory() as tmp:
            store = OB.BufferStore(Path(tmp))
            buf = OB.ObservationBuffer(store)
            first = buf.append(_synthetic_envelope(inp["prior_source_record_id"], "EXAMPLE-PRIOR"))
            assert first.disposition == "accepted"
            store.disk_full = True
            failed = buf.append(_synthetic_envelope(inp["failed_source_record_id"], "EXAMPLE-NEW"))
            assert failed == OB.AppendResult("refused", "buffer_write_failed")
            store.disk_full = False
            reloaded = OB.ObservationBuffer(OB.BufferStore(Path(tmp)))
            dequeued = reloaded.dequeue()
            assert dequeued.disposition == "accepted"
            assert dequeued.observation_id == first.observation_id
            assert expected["prior_record_recoverable"] is True
            assert observed_recorded["prior_record_recoverable"] is True

    elif cid == "E03-WP09-BUF-004-ATOMIC-WRITE-CRASH":
        _, result = _apply_isolated(cases_by_id[acc_case["case_ref"]]["input"])
        fields = result["record"]["buffer_result"]
        assert (
            fields["disposition"]
            == expected["append_disposition"]
            == observed_recorded["append_disposition"]
        )
        assert (
            fields["reason"]
            == expected["append_reason"]
            == observed_recorded["append_reason"]
            == failure_state["reason"]
        )
        assert (
            fields["size_after_reload"]
            == expected["size_after_reload"]
            == observed_recorded["size_after_reload"]
        )
        assert fields["prior_size"] == expected["prior_size"]
        assert failure_state["rejected"] is True

        # Direct store replay verifies journal.json is unchanged and .tmp is not promoted.
        with tempfile.TemporaryDirectory() as tmp:
            store = OB.BufferStore(Path(tmp))
            buf = OB.ObservationBuffer(store)
            first = buf.append(_synthetic_envelope(inp["prior_source_record_id"], "EXAMPLE-AW-1"))
            assert first.disposition == "accepted"
            prior_journal = store.journal_path.read_text(encoding="utf-8")
            store.journal_replace_crash = True
            crashed = buf.append(
                _synthetic_envelope(inp["crashed_source_record_id"], "EXAMPLE-AW-2")
            )
            assert crashed == OB.AppendResult("refused", "buffer_write_failed")
            assert store.journal_path.read_text(encoding="utf-8") == prior_journal
            assert (Path(tmp) / "journal.json.tmp").is_file()
            assert expected["temp_journal_leftover_promoted"] is False
            reloaded = OB.ObservationBuffer(OB.BufferStore(Path(tmp)))
            assert reloaded.size() == 1
            assert [e["observation_id"] for e in reloaded.entries] == [first.observation_id]

    elif cid == "E03-WP09-BUF-005-TRUNCATED-PAYLOAD-QUARANTINED":
        _, result = _apply_isolated(cases_by_id[acc_case["case_ref"]]["input"])
        fields = result["record"]["buffer_result"]
        for key in ("restored_in_flight", "quarantined", "ready_count", "quarantine_reasons"):
            assert fields[key] == expected[key] == observed_recorded[key], key
        assert failure_state["rejected"] is True
        assert failure_state["reason"] == fields["quarantine_reasons"][0]

    elif cid == "E03-WP09-BUF-006-MISSING-PAYLOAD-AND-CORRUPT-ENVELOPE":
        with tempfile.TemporaryDirectory() as tmp, _offline_guard():
            store = OB.BufferStore(Path(tmp))
            buf = OB.ObservationBuffer(store)
            ok_res = buf.append(
                _synthetic_envelope(inp["healthy_source_record_id"], "EXAMPLE-HEALTHY")
            )
            missing_res = buf.append(
                _synthetic_envelope(inp["missing_payload_source_record_id"], "EXAMPLE-MISSING")
            )
            corrupt_res = buf.append(
                _synthetic_envelope(inp["corrupt_envelope_source_record_id"], "EXAMPLE-CORRUPT")
            )
            assert ok_res.disposition == "accepted"
            assert missing_res.disposition == "accepted"
            assert corrupt_res.disposition == "accepted"

            missing_fp = buf.entries[1]["payload_fingerprint"]
            (store.payload_dir / missing_fp).unlink()
            journal = store.load_journal()
            journal[2]["envelope"] = "corrupt-non-dict"
            store.save_journal(journal)

            recovered = OB.ObservationBuffer(OB.BufferStore(Path(tmp)))
            report = recovered.recover()
            assert report.quarantined == expected["quarantined"] == observed_recorded["quarantined"]
            assert report.ready_count == expected["ready_count"] == observed_recorded["ready_count"]
            assert (
                list(report.quarantine_reasons)
                == expected["quarantine_reasons"]
                == observed_recorded["quarantine_reasons"]
            )
            assert failure_state == {"rejected": True, "reason": "truncated_record"}
            assert [q["observation_id"] for q in recovered.quarantine()] == [
                missing_res.observation_id,
                corrupt_res.observation_id,
            ]
            assert recovered.dequeue().observation_id == ok_res.observation_id
            assert recovered.dequeue().disposition == "empty"

    elif cid == "E03-WP09-BUF-007-CRASH-DURING-DEQUEUE-NO-BLIND-LOSS":
        _, result = _apply_isolated(cases_by_id[acc_case["case_ref"]]["input"])
        fields = result["record"]["buffer_result"]
        assert (
            fields["restored_in_flight"]
            == expected["restored_in_flight"]
            == observed_recorded["restored_in_flight"]
        )
        assert (
            fields["redelivered_envelope_has_raw"]
            == expected["redelivered_envelope_has_raw"]
            == observed_recorded["redelivered_envelope_has_raw"]
        )
        assert fields["redelivered_id"] == fields["dequeued_id"]
        assert expected["redelivered_matches_dequeued"] is True
        assert observed_recorded["redelivered_matches_dequeued"] is True
        assert failure_state == {
            "rejected": False,
            "reason": "in_flight_recovered_no_blind_loss",
        }

    elif cid == "E03-WP09-BUF-011-INVALID-AND-DUPLICATE-RECORDS":
        _, invalid_res = _apply_isolated(cases_by_id[acc_case["case_ref"]]["input"])
        inv_fields = invalid_res["record"]["buffer_result"]
        _, dup_res = _apply_isolated(cases_by_id[inp["duplicate_case_ref"]]["input"])
        dup_fields = dup_res["record"]["buffer_result"]

        assert (
            inv_fields["disposition"]
            == expected["invalid_disposition"]
            == observed_recorded["invalid_disposition"]
        )
        assert (
            inv_fields["reason"]
            == expected["invalid_reason"]
            == observed_recorded["invalid_reason"]
            == failure_state["reason"]
        )
        assert (
            dup_fields["second"]["disposition"]
            == expected["duplicate_disposition"]
            == observed_recorded["duplicate_disposition"]
        )
        assert dup_fields["size"] == expected["duplicate_size_after"] == observed_recorded["duplicate_size_after"]

        with tempfile.TemporaryDirectory() as tmp, _offline_guard():
            buf = OB.ObservationBuffer(OB.BufferStore(Path(tmp)))
            dup_env = _synthetic_envelope("dup-replay-1", "EXAMPLE-DUP")
            first = buf.append(dup_env)
            second = buf.append(dict(dup_env))
            assert first.disposition == "accepted"
            assert second.disposition == expected["duplicate_disposition"]
            assert second.reason == expected["duplicate_reason"] == observed_recorded["duplicate_reason"]
            assert second.observation_id == first.observation_id
            assert buf.size() == 1

    elif cid == "E03-WP09-BUF-012-THREE-COLLECTIONS-AND-COMPUTE-OPT-IN":
        hw_case = cases_by_id["BUF-012-FORBIDDEN-HARDWARE-CATALOG"]
        sw_case = cases_by_id["BUF-013-FORBIDDEN-SOFTWARE-CATALOG"]
        _, hw_res = _apply_isolated(hw_case["input"])
        _, sw_res = _apply_isolated(sw_case["input"])
        assert hw_res == {"disposition": "refused", "reason": expected["hardware_catalog_reason"]}
        assert sw_res == {"disposition": "refused", "reason": expected["software_catalog_reason"]}
        assert observed_recorded["hardware_catalog_reason"] == hw_res["reason"]
        assert observed_recorded["software_catalog_reason"] == sw_res["reason"]
        assert expected["compute_participation_allowed"] is False
        assert observed_recorded["compute_participation_allowed"] is False
        assert preconditions["compute_opt_in_granted"] is False
        assert failure_state == {"rejected": True, "reason": "forbidden_target_collection"}

    elif cid == "E03-WP09-BUF-013-UNKNOWN-OPERATION-REFUSED":
        _, result = _apply_isolated(cases_by_id[acc_case["case_ref"]]["input"])
        assert result["disposition"] == expected["disposition"] == observed_recorded["disposition"]
        assert (
            result["reason"]
            == expected["reason"]
            == observed_recorded["reason"]
            == failure_state["reason"]
        )
        assert failure_state["rejected"] is True

    elif cid == "E03-WP09-BUF-014-UNSUPPORTED-PLATFORM-AND-PERMISSIONS":
        assert preconditions["unsupported_platform"] in FIXTURE["preconditions"]["unsupported_platforms"]
        assert preconditions["missing_permission"] in FIXTURE["preconditions"]["permission_requirements"]
        assert inp["platform"] == preconditions["unsupported_platform"]
        assert inp["local_spool_dir_rw"] is False
        assert inp["os_keystore_seal_permission"] is False
        assert expected["durable_spool_admitted"] is False
        assert expected["plaintext_fallback_allowed"] is False
        assert expected["live_pass"] is False
        assert (
            expected["unsupported_disposition"]
            == observed_recorded["unsupported_disposition"]
            == failure_state["reason"]
        )
        assert observed_recorded["durable_spool_admitted"] is False
        assert observed_recorded["plaintext_fallback_allowed"] is False
        assert observed_recorded["live_pass"] is False
        assert failure_state["rejected"] is True

    else:
        pytest.fail(f"Unhandled ST01 acceptance case {cid!r}")


@pytest.mark.parametrize("cid", POSITIVE_ACCEPTANCE_IDS)
def test_positive_acceptance_cases_remain_offline_and_not_live_pass(cid: str) -> None:
    acc_case = _acceptance_by_id(FIXTURE)[cid]
    assert acc_case["kind"] == "positive"
    assert acc_case["preconditions"]["offline_replay_only"] is True
    assert acc_case["preconditions"]["live_operations_allowed"] is False
    assert acc_case["observed_outcome"]["live_pass"] is False
    assert acc_case["observed_outcome"]["observed_via"] == "offline_contract_replay"
    assert acc_case["failure_state"] == {"rejected": False, "reason": None}

    case_ref = acc_case["case_ref"]
    assert case_ref is not None
    _, result = _apply_isolated(_cases_by_id(FIXTURE)[case_ref]["input"])
    assert result["disposition"] == "accepted"
    assert result["reason"] == "ok"


# ------------------------------------------------------------------ additional boundary & failure checks


def test_boundary_max_records_counts_in_flight_and_rejects_invalid_capacity() -> None:
    with tempfile.TemporaryDirectory() as tmp, _offline_guard():
        store = OB.BufferStore(Path(tmp))
        with pytest.raises(ValueError):
            OB.ObservationBuffer(store, max_records=0)
        with pytest.raises(ValueError):
            OB.ObservationBuffer(store, max_records=-3)

        buf = OB.ObservationBuffer(store, max_records=1)
        first = buf.append(_synthetic_envelope("cap-1", "EXAMPLE-CAP-1"))
        assert first.disposition == "accepted"

        # Dequeued entry moves to in_flight and still counts toward max_records=1.
        dequeued = buf.dequeue()
        assert dequeued.disposition == "accepted"
        assert dequeued.observation_id == first.observation_id
        assert buf.dequeue().disposition == "empty"

        blocked = buf.append(_synthetic_envelope("cap-2", "EXAMPLE-CAP-2"))
        assert blocked == OB.AppendResult("refused", "buffer_full")

        # Ready-state vs in-flight ack boundary, then slot frees after valid ack.
        assert buf.ack("00000000-0000-4000-8000-000000000000") == OB.AckResult(
            "refused", "unknown_ack"
        )
        assert buf.ack(dequeued.observation_id or "") == OB.AckResult("accepted", "ok")
        assert buf.ack(dequeued.observation_id or "") == OB.AckResult("refused", "unknown_ack")
        assert buf.size() == 0

        second = buf.append(_synthetic_envelope("cap-2", "EXAMPLE-CAP-2"))
        assert second.disposition == "accepted"


def test_permission_denied_spool_write_fails_closed_without_blind_drop() -> None:
    with tempfile.TemporaryDirectory() as tmp, _offline_guard():
        store = OB.BufferStore(Path(tmp))
        buf = OB.ObservationBuffer(store)
        prior = buf.append(_synthetic_envelope("perm-prior", "EXAMPLE-PERM-PRIOR"))
        assert prior.disposition == "accepted"
        prior_journal = store.journal_path.read_text(encoding="utf-8")

        # Simulated spool write permission error raises BufferWriteError via store
        # or fails closed cleanly via atomic_write without corrupting prior state.
        with unittest.mock.patch.object(
            store,
            "write_payload",
            side_effect=OB.BufferWriteError("[Errno 13] Permission denied"),
        ):
            refused = buf.append(_synthetic_envelope("perm-denied-1", "EXAMPLE-PERM-NEW"))
        assert refused == OB.AppendResult("refused", "buffer_write_failed")
        assert store.journal_path.read_text(encoding="utf-8") == prior_journal
        assert buf.size() == 1

        # Simulated atomic_write failure during dequeue leaves journal intact on disk.
        with unittest.mock.patch.object(
            store,
            "atomic_write",
            side_effect=OB.BufferWriteError("[Errno 13] Permission denied"),
        ):
            with pytest.raises(OB.BufferWriteError):
                buf.dequeue()
        reloaded = OB.ObservationBuffer(OB.BufferStore(Path(tmp)))
        assert reloaded.size() == 1
        assert reloaded.entries[0]["status"] == "ready"
        assert reloaded.dequeue().observation_id == prior.observation_id


def test_recovery_quarantines_non_string_fingerprint_and_preserves_lineage() -> None:
    with tempfile.TemporaryDirectory() as tmp, _offline_guard():
        store = OB.BufferStore(Path(tmp))
        log = OB.BufferLogSink()
        buf = OB.ObservationBuffer(store, log=log)

        marker = "EXAMPLE-ST01-LINEAGE-MARKER"
        healthy = buf.append(
            _synthetic_envelope(
                "rec-healthy",
                marker,
                unverified_fields=["collector_hint", "os_build_guess"],
            )
        )
        broken = buf.append(_synthetic_envelope("rec-broken-fp", "EXAMPLE-BROKEN-FP"))
        assert healthy.disposition == "accepted"
        assert broken.disposition == "accepted"

        journal = store.load_journal()
        journal[1]["payload_fingerprint"] = None
        store.save_journal(journal)

        recovered = OB.ObservationBuffer(OB.BufferStore(Path(tmp)), log=log)
        report = recovered.recover()
        assert report.restored_in_flight == 0
        assert report.quarantined == 1
        assert report.ready_count == 1
        assert report.quarantine_reasons == ("truncated_record",)

        dequeued = recovered.dequeue()
        assert dequeued.observation_id == healthy.observation_id
        assert dequeued.envelope is not None
        assert dequeued.envelope["raw_value"] == marker
        assert dequeued.envelope["unverified_fields"] == ["collector_hint", "os_build_guess"]
        assert dequeued.envelope["source_id"] == "11111111-1111-4111-8111-111111111111"
        assert dequeued.envelope["source_record_id"] == "rec-healthy"
        assert not any(marker in line for line in log.lines)
