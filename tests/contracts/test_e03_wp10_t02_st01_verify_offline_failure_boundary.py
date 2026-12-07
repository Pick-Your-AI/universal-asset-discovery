"""Offline negative & boundary contract replay tests for UAD-E03-WP10-T02-ST01 (#337).

Replays every negative and boundary case (plus interrupted-reconnect and
positive parity checks) in ``tests/fixtures/planning/e03/offline.json`` against
the real offline operation contract module
(``packages/uad_offline_operation/offline_operation.py``) and the parent T02
contract suite (``tests/contracts/test_e03_wp10_t02_offline.py``):
- Registers unique ``sys.modules`` keys (``uad_e03_wp10_t02_st01_*``) before
  ``exec_module`` and verifies zero ``__init__.py`` files in contract/fixture dirs.
- Verifies separate recording of ``input_preconditions``, ``expected_outcome``,
  ``failure_state``, and ``observed_outcome`` with ``synthetic_only=True``,
  ``live_operations=False``, ``live_pass=False``, and ``not_a_live_pass=True``.
- Verifies explicit documentation of unsupported platforms and permissions plus
  three-collections architectural constraints (``user_data``, ``hardware_catalog``,
  ``software_catalog``, raw payload lineage, explicit unverified fields, and
  separate compute opt-in).
- Replays all negative and boundary cases under an offline guard blocking
  network sockets and subprocesses, confirming network refusal and interrupted
  reconnects preserve FIFO order, dedup, and revocation.
- Exercises envelope validation guards, retry backoff bounds, batch caps,
  stop-flow isolation, and negative controls verifying weakened invariants fail.

100% offline; Python 3.12+ standard library + pytest only; synthetic data only.
"""

from __future__ import annotations

import copy
import importlib.util
import json
import re
import socket
import subprocess
import sys
import unittest.mock
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e03" / "offline.json"
T01_FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e03" / "offline-operation.json"
PARENT_MODULE_PATH = ROOT / "packages" / "uad_offline_operation" / "offline_operation.py"
PARENT_T01_TEST_PATH = (
    ROOT / "packages" / "uad_offline_operation" / "tests" / "test_offline_operation.py"
)
PARENT_T02_MODULE_PATH = ROOT / "tests" / "contracts" / "test_e03_wp10_t02_offline.py"
PLANNING_DOC_PATH = ROOT / "docs" / "planning" / "e03" / "offline.md"
THREE_COLLECTIONS_DOC_PATH = ROOT / "docs" / "architecture" / "three-collections.md"
ST01_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E03-WP10-T02-ST01.md"

MODULE_KEY_PREFIX = "uad_e03_wp10_t02_st01_"
OFFLINE_MODULE_KEY = f"{MODULE_KEY_PREFIX}offline_operation"
PARENT_T02_MODULE_KEY = f"{MODULE_KEY_PREFIX}parent_t02_offline"

POSITIVE_CASE_IDS = (
    "OFF-T02-001-PASSIVE-COLLECTION-STALE-METADATA",
    "OFF-T02-002-RECONNECT-REPLAYS-OLDEST-FIRST",
    "OFF-T02-004-INTERRUPTED-RECONNECT-PRESERVES-ORDER-AND-DEDUP",
)

NEGATIVE_CASE_IDS = (
    "OFF-T02-003-NETWORK-REFUSAL-STOPS-PRESERVING-ORDER",
    "OFF-T02-005-REVOCATION-RESPECTED-ON-REPLAY",
    "OFF-T02-006-INTERRUPTED-RECONNECT-PRESERVES-ORDER-DEDUP-AND-REVOCATION",
    "OFF-T02-007-CONSENT-RECHECK-DROPS-WITHDRAWN-CONSENT",
    "OFF-T02-008-COMPATIBILITY-RECHECK-STOPS-IN-PLACE",
    "OFF-T02-009-UPLOAD-REJECTION-STOPS-IN-PLACE",
)

BOUNDARY_CASE_IDS = (
    "OFF-T02-010-STOP-FLOW-PRESERVES-ORDER",
    "OFF-T02-011-RETRY-BACKOFF-BOUNDED-AND-CAPPED",
    "OFF-T02-012-BOUNDARY-BATCH-CAP-AND-ENVELOPE-GUARDS",
)

NEGATIVE_AND_BOUNDARY_CASE_IDS = (*NEGATIVE_CASE_IDS, *BOUNDARY_CASE_IDS)

EXPECTED_UNSUPPORTED_KEYS = frozenset(
    {
        "live_network_upload",
        "live_device_or_user_telemetry",
        "unprivileged_collector_host",
        "unsupported_host_collector_platform",
        "compute_participation_without_separate_opt_in",
    }
)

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

FORBIDDEN_CREDENTIAL_OR_TELEMETRY_KEYS = frozenset(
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
        "user_email",
        "mac_address",
        "ip_address",
        "hardware_serial",
        "serial_number",
    }
)

UNDASHED_HEX_RE = re.compile(r"\b(?:[0-9a-fA-F]{32}|[0-9a-fA-F]{40}|[0-9a-fA-F]{64})\b")


def _load_module(module_key: str, file_path: Path) -> Any:
    """Load a module via spec_from_file_location, registering sys.modules pre-exec."""
    assert module_key.startswith(MODULE_KEY_PREFIX), module_key
    existing = sys.modules.get(module_key)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(module_key, file_path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load module spec for {file_path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[module_key] = mod
    spec.loader.exec_module(mod)
    return mod


OFFLINE_MOD = _load_module(OFFLINE_MODULE_KEY, PARENT_MODULE_PATH)
PARENT_T02 = _load_module(PARENT_T02_MODULE_KEY, PARENT_T02_MODULE_PATH)


def _load_fixture() -> dict[str, Any]:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


FIXTURE: dict[str, Any] = _load_fixture()


def _offline_guard() -> Any:
    """Block socket connections and subprocess calls during offline replay."""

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


def _envelope_map(fixture: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {env["envelope_alias"]: copy.deepcopy(env) for env in fixture["envelopes"]}


def _negative_and_boundary_cases() -> list[dict[str, Any]]:
    return [
        case
        for case in FIXTURE["cases"]
        if case["classification"] in {"negative", "boundary"}
    ]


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


def _seed_controller(
    fixture: dict[str, Any],
    aliases: list[str],
    *,
    max_replay_batch: int = 100,
) -> tuple[Any, list[Any]]:
    envs = _envelope_map(fixture)
    stale_meta = copy.deepcopy(fixture["preconditions"]["stale_metadata"])
    controller = OFFLINE_MOD.OfflineController(max_replay_batch=max_replay_batch)
    results = []
    for alias in aliases:
        env_copy = copy.deepcopy(envs[alias])
        res = controller.collect(env_copy, server_metadata=stale_meta)
        # collect() must not mutate the caller's observation mapping
        assert env_copy == envs[alias], alias
        results.append(res)
    return controller, results


# ------------------------------------------------------------------ layout & hygiene


def test_unique_sys_modules_keys_and_no_forbidden_init_files() -> None:
    assert OFFLINE_MODULE_KEY in sys.modules
    assert sys.modules[OFFLINE_MODULE_KEY] is OFFLINE_MOD
    assert PARENT_T02_MODULE_KEY in sys.modules
    assert sys.modules[PARENT_T02_MODULE_KEY] is PARENT_T02
    assert PARENT_T02.offline_mod is not OFFLINE_MOD

    for directory in (
        ROOT / "tests" / "contracts",
        ROOT / "tests" / "fixtures" / "planning" / "e03",
        ROOT / "docs" / "planning" / "e03",
    ):
        assert not (directory / "__init__.py").exists(), directory


def test_supporting_docs_and_parent_contract_align() -> None:
    for path in (
        FIXTURE_PATH,
        T01_FIXTURE_PATH,
        PARENT_MODULE_PATH,
        PARENT_T01_TEST_PATH,
        PARENT_T02_MODULE_PATH,
        PLANNING_DOC_PATH,
        THREE_COLLECTIONS_DOC_PATH,
        ST01_PROMPT_PATH,
    ):
        assert path.is_file(), f"missing required artifact: {path.name}"

    prompt_text = ST01_PROMPT_PATH.read_text(encoding="utf-8")
    assert "UAD-E03-WP10-T02-ST01" in prompt_text
    assert "Network refusal and interrupted reconnect preserve order, dedup and revocation." in prompt_text
    assert "tests/fixtures/planning/e03/offline.json" in prompt_text

    doc_text = PLANNING_DOC_PATH.read_text(encoding="utf-8")
    flows_block = doc_text.split("<!-- BEGIN flows -->", 1)[1].split("<!-- END flows -->", 1)[0]
    for phrase in (
        "stale: true",
        "oldest first",
        "consent recheck",
        "compatibility recheck",
        "revocation",
        "dedup",
        "stop",
    ):
        assert phrase in flows_block, phrase

    order_block = doc_text.split("<!-- BEGIN order -->", 1)[1].split("<!-- END order -->", 1)[0]
    for phrase in ("oldest-first", "stops the replay at that envelope", "OLDEST remaining", "dedup"):
        assert phrase in order_block, phrase

    collections_text = THREE_COLLECTIONS_DOC_PATH.read_text(encoding="utf-8")
    for schema in ("user_data", "hardware_catalog", "software_catalog"):
        assert schema in collections_text


def test_fixture_synthetic_metadata_unsupported_boundaries_and_hygiene() -> None:
    raw_text = FIXTURE_PATH.read_text(encoding="utf-8")
    for pattern in FORBIDDEN_SECRET_PATTERNS:
        assert pattern not in raw_text, pattern
    assert not UNDASHED_HEX_RE.search(raw_text)

    fixture = _load_fixture()
    OFFLINE_MOD.check_fixture_metadata(fixture)
    assert fixture["fixture_id"] == "uad.e03.offline.v1"
    assert fixture["contract_version"] == OFFLINE_MOD.CONTRACT_VERSION
    assert fixture["work_item"] == "UAD-E03-WP10-T02"
    assert fixture["issue"] == 311
    assert fixture["parent"] == {"id": "UAD-E03-WP10", "issue": 104}
    assert fixture["subtask"] == {"id": "UAD-E03-WP10-T02-ST01", "issue": 337}
    assert fixture["collection"] == "user_data"
    assert fixture["synthetic"] is True
    assert fixture["synthetic_only"] is True
    assert fixture["live_operations"] is False
    assert fixture["contains_real_pii_or_serials"] is False
    assert fixture["contains_credentials_or_telemetry"] is False

    pre = fixture["preconditions"]
    assert pre["synthetic_only"] is True
    assert pre["live_operations_allowed"] is False
    assert pre["live_pass"] is False
    assert pre["network_access"] == "disabled"
    assert pre["separate_compute_opt_in_required"] is True
    assert pre["compute_opt_in_granted"] is False
    assert pre["retry_policy"] == OFFLINE_MOD.DEFAULT_RETRY

    arch = fixture["architectural_constraints"]
    assert arch["three_collections"] == ["user_data", "hardware_catalog", "software_catalog"]
    assert arch["unit_records_schema"] == "user_data"
    assert arch["catalog_schemas"] == ["hardware_catalog", "software_catalog"]
    assert arch["source_payload_lineage_preserved"] is True
    assert arch["unverified_fields_explicit"] is True
    assert arch["passive_discovery_separate_compute_opt_in"] is True
    assert arch["compute_opt_in_granted"] is False

    for env in fixture["envelopes"]:
        assert env["collection"] == "user_data"
        payload = env["payload"]
        assert payload["catalog_id"] is None
        assert payload["match_confidence"] is None
        assert payload["verification_status"] == "unverified"
        assert payload["raw_lineage"] == {
            "source_id": env["source_id"],
            "source_record_id": env["source_record_id"],
        }

    unsupported = fixture["unsupported_platforms_or_permissions"]
    assert set(unsupported) == EXPECTED_UNSUPPORTED_KEYS
    for key in (
        "live_network_upload",
        "live_device_or_user_telemetry",
        "unprivileged_collector_host",
        "unsupported_host_collector_platform",
    ):
        assert isinstance(unsupported[key], str) and "not_a_live_pass" in unsupported[key], key
    assert "requires_separate_opt_in" in unsupported["compute_participation_without_separate_opt_in"]

    keys, strings = _walk_keys_and_strings(fixture)
    assert not (keys & FORBIDDEN_CREDENTIAL_OR_TELEMETRY_KEYS)
    for text in strings:
        lower = text.lower()
        assert "password" not in lower
        assert "private_key" not in lower


# ------------------------------------------------------------------ case inventory


def test_negative_and_boundary_case_inventory_and_separate_records() -> None:
    fixture = _load_fixture()
    cases = fixture["cases"]
    case_ids = [case["case_id"] for case in cases]
    assert len(case_ids) == len(set(case_ids)) == 12

    by_id = _cases_by_id(fixture)
    positive_ids = [c["case_id"] for c in cases if c["classification"] == "positive"]
    negative_ids = [c["case_id"] for c in cases if c["classification"] == "negative"]
    boundary_ids = [c["case_id"] for c in cases if c["classification"] == "boundary"]

    assert set(positive_ids) == set(POSITIVE_CASE_IDS)
    assert set(negative_ids) == set(NEGATIVE_CASE_IDS)
    assert set(boundary_ids) == set(BOUNDARY_CASE_IDS)
    assert len(negative_ids) + len(boundary_ids) == 9

    for case in cases:
        cid = case["case_id"]
        pre = case["input_preconditions"]
        expected = case["expected_outcome"]
        failure_state = case["failure_state"]
        observed = case["observed_outcome"]

        assert isinstance(pre, dict), cid
        assert isinstance(expected, dict), cid
        assert isinstance(failure_state, dict), cid
        assert isinstance(observed, dict), cid
        assert expected is not observed, cid
        assert set(expected) != set(observed), cid

        assert pre["synthetic_only"] is True, cid
        assert pre["live_operations"] is False, cid
        assert failure_state["not_a_live_pass"] is True, cid
        assert observed["offline_verification"] is True, cid
        assert observed["live_pass"] is False, cid

    for cid in NEGATIVE_AND_BOUNDARY_CASE_IDS:
        assert by_id[cid]["classification"] in {"negative", "boundary"}, cid


# ------------------------------------------------------------------ replay helpers


def _replay_case_to_observed(fixture: dict[str, Any], case: dict[str, Any]) -> dict[str, Any]:
    """Execute one fixture case against OfflineController under _offline_guard()."""
    cid = case["case_id"]
    pre = copy.deepcopy(case["input_preconditions"])
    envs = _envelope_map(fixture)

    if cid == "OFF-T02-001-PASSIVE-COLLECTION-STALE-METADATA":
        ctrl, results = _seed_controller(fixture, pre["envelope_aliases"])
        stale_meta = ctrl.stale_metadata()
        return {
            "collect_statuses": [r.status for r in results],
            "stale_metadata": stale_meta["stale"],
            "last_server_contact": stale_meta["last_server_contact"],
            "pending_order": [e["envelope_key"] for e in ctrl.pending()],
        }

    if cid == "OFF-T02-002-RECONNECT-REPLAYS-OLDEST-FIRST":
        ctrl, _ = _seed_controller(fixture, pre["envelope_aliases"])
        ctrl.connectivity_changed(True)
        held: set[str] = set()
        compat = set(pre["compatible_versions"])

        def upload_ack(env: dict[str, Any]) -> str:
            held.add(env["envelope_key"])
            return "ack"

        res = ctrl.replay_oldest(
            upload_ack,
            server_has=lambda key: key in held,
            consent=lambda t, d: True,
            compatible=lambda v: v in compat,
        )
        return {
            "uploaded_order": list(res.uploaded),
            "skipped_dedup": list(res.skipped_dedup),
            "dropped_revoked": list(res.dropped_revoked),
            "stopped": res.stopped,
            "reason": res.reason,
            "remaining_order": [e["envelope_key"] for e in ctrl.pending()],
        }

    if cid == "OFF-T02-003-NETWORK-REFUSAL-STOPS-PRESERVING-ORDER":
        ctrl, _ = _seed_controller(fixture, pre["envelope_aliases"])
        ctrl.connectivity_changed(True)
        held: set[str] = set()
        refuse_after = pre["refuse_after_uploads"]

        def upload_refuse(env: dict[str, Any]) -> str:
            if len(held) >= refuse_after:
                raise OSError("synthetic_network_refusal")
            held.add(env["envelope_key"])
            return "ack"

        res = ctrl.replay_oldest(
            upload_refuse,
            server_has=lambda key: key in held,
            consent=lambda t, d: True,
            compatible=lambda v: v == "1.0.0",
        )
        return {
            "uploaded": list(res.uploaded),
            "stopped": res.stopped,
            "reason": res.reason,
            "remaining_order": [e["envelope_key"] for e in ctrl.pending()],
        }

    if cid == "OFF-T02-004-INTERRUPTED-RECONNECT-PRESERVES-ORDER-AND-DEDUP":
        ctrl, _ = _seed_controller(fixture, pre["envelope_aliases"])
        ctrl.connectivity_changed(True)
        held: set[str] = set()
        upload_counts: dict[str, int] = {}
        refuse_after = pre["refuse_after_uploads"]

        def first_upload(env: dict[str, Any]) -> str:
            if len(held) >= refuse_after:
                raise OSError("synthetic_network_refusal")
            key = env["envelope_key"]
            upload_counts[key] = upload_counts.get(key, 0) + 1
            held.add(key)
            return "ack"

        first = ctrl.replay_oldest(
            first_upload,
            server_has=lambda key: key in held,
            consent=lambda t, d: True,
            compatible=lambda v: v == "1.0.0",
        )
        ctrl.connectivity_changed(False)
        ctrl.connectivity_changed(True)

        def resumed_upload(env: dict[str, Any]) -> str:
            key = env["envelope_key"]
            upload_counts[key] = upload_counts.get(key, 0) + 1
            held.add(key)
            return "ack"

        second = ctrl.replay_oldest(
            resumed_upload,
            server_has=lambda key: key in held,
            consent=lambda t, d: True,
            compatible=lambda v: v == "1.0.0",
        )
        duplicates = sum(max(0, count - 1) for count in upload_counts.values())
        return {
            "first_uploaded": list(first.uploaded),
            "first_reason": first.reason,
            "resumed_uploaded": list(second.uploaded),
            "duplicate_uploads": duplicates,
            "remaining_order": [e["envelope_key"] for e in ctrl.pending()],
        }

    if cid == "OFF-T02-005-REVOCATION-RESPECTED-ON-REPLAY":
        ctrl, _ = _seed_controller(fixture, pre["envelope_aliases"])
        for device_uuid in pre["revoked_device_uuids"]:
            ctrl.revoke(device_uuid)
        ctrl.connectivity_changed(True)
        held: set[str] = set()

        def upload_ack(env: dict[str, Any]) -> str:
            held.add(env["envelope_key"])
            return "ack"

        res = ctrl.replay_oldest(
            upload_ack,
            server_has=lambda key: key in held,
            consent=lambda t, d: True,
            compatible=lambda v: v == "1.0.0",
        )
        return {
            "dropped_revoked": list(res.dropped_revoked),
            "uploaded": list(res.uploaded),
            "stopped": res.stopped,
            "reason": res.reason,
            "remaining_order": [e["envelope_key"] for e in ctrl.pending()],
        }

    if cid == "OFF-T02-006-INTERRUPTED-RECONNECT-PRESERVES-ORDER-DEDUP-AND-REVOCATION":
        ctrl, _ = _seed_controller(fixture, pre["envelope_aliases"])
        for device_uuid in pre["revoked_device_uuids"]:
            ctrl.revoke(device_uuid)
        ctrl.connectivity_changed(True)
        held = set(pre["server_preheld_keys"])
        upload_counts: dict[str, int] = {}

        def refuse_first(env: dict[str, Any]) -> str:
            raise OSError("synthetic_refusal_after_dedup_and_revocation")

        first = ctrl.replay_oldest(
            refuse_first,
            server_has=lambda key: key in held,
            consent=lambda t, d: True,
            compatible=lambda v: v == "1.0.0",
        )
        first_remaining = [e["envelope_key"] for e in ctrl.pending()]

        ctrl.connectivity_changed(False)
        ctrl.connectivity_changed(True)

        def ack_upload(env: dict[str, Any]) -> str:
            key = env["envelope_key"]
            upload_counts[key] = upload_counts.get(key, 0) + 1
            held.add(key)
            return "ack"

        second = ctrl.replay_oldest(
            ack_upload,
            server_has=lambda key: key in held,
            consent=lambda t, d: True,
            compatible=lambda v: v == "1.0.0",
        )
        duplicates = sum(max(0, count - 1) for count in upload_counts.values())
        return {
            "first_skipped_dedup": list(first.skipped_dedup),
            "first_dropped_revoked": list(first.dropped_revoked),
            "first_uploaded": list(first.uploaded),
            "first_stopped": first.stopped,
            "first_reason": first.reason,
            "first_remaining_order": first_remaining,
            "resumed_uploaded": list(second.uploaded),
            "resumed_dropped_revoked": list(second.dropped_revoked),
            "resumed_skipped_dedup": list(second.skipped_dedup),
            "duplicate_uploads": duplicates,
            "remaining_order": [e["envelope_key"] for e in ctrl.pending()],
        }

    if cid == "OFF-T02-007-CONSENT-RECHECK-DROPS-WITHDRAWN-CONSENT":
        ctrl, _ = _seed_controller(fixture, pre["envelope_aliases"])
        ctrl.connectivity_changed(True)
        denied = set(pre["denied_consent_devices"])
        res = ctrl.replay_oldest(
            lambda env: "ack",
            server_has=lambda key: False,
            consent=lambda t, d: d not in denied,
            compatible=lambda v: v == "1.0.0",
        )
        return {
            "dropped_revoked": list(res.dropped_revoked),
            "uploaded": list(res.uploaded),
            "stopped": res.stopped,
            "reason": res.reason,
            "remaining_order": [e["envelope_key"] for e in ctrl.pending()],
        }

    if cid == "OFF-T02-008-COMPATIBILITY-RECHECK-STOPS-IN-PLACE":
        ctrl, _ = _seed_controller(fixture, pre["envelope_aliases"])
        ctrl.connectivity_changed(True)
        compat = set(pre["compatible_versions"])
        res = ctrl.replay_oldest(
            lambda env: "ack",
            server_has=lambda key: False,
            consent=lambda t, d: True,
            compatible=lambda v: v in compat,
        )
        return {
            "uploaded": list(res.uploaded),
            "stopped": res.stopped,
            "reason": res.reason,
            "remaining_order": [e["envelope_key"] for e in ctrl.pending()],
        }

    if cid == "OFF-T02-009-UPLOAD-REJECTION-STOPS-IN-PLACE":
        ctrl, _ = _seed_controller(fixture, pre["envelope_aliases"])
        ctrl.connectivity_changed(True)
        calls = 0

        def reject_second(env: dict[str, Any]) -> str:
            nonlocal calls
            calls += 1
            if calls == 2:
                return pre["reject_on_second_upload_with"]
            return "ack"

        res = ctrl.replay_oldest(
            reject_second,
            server_has=lambda key: False,
            consent=lambda t, d: True,
            compatible=lambda v: v == "1.0.0",
        )
        return {
            "uploaded": list(res.uploaded),
            "stopped": res.stopped,
            "reason": res.reason,
            "remaining_order": [e["envelope_key"] for e in ctrl.pending()],
        }

    if cid == "OFF-T02-010-STOP-FLOW-PRESERVES-ORDER":
        ctrl, _ = _seed_controller(fixture, pre["envelope_aliases"])
        ctrl.connectivity_changed(True)
        ctrl.stop()
        res = ctrl.replay_oldest(
            lambda env: "ack",
            server_has=lambda key: False,
            consent=lambda t, d: True,
            compatible=lambda v: v == "1.0.0",
        )
        return {
            "uploaded": list(res.uploaded),
            "stopped": res.stopped,
            "reason": res.reason,
            "remaining_order": [e["envelope_key"] for e in ctrl.pending()],
        }

    if cid == "OFF-T02-011-RETRY-BACKOFF-BOUNDED-AND-CAPPED":
        default_ctrl = OFFLINE_MOD.OfflineController()
        capped = pre["capped_policy"]
        capped_ctrl = OFFLINE_MOD.OfflineController(
            base_backoff_seconds=capped["base_seconds"],
            max_retry_attempts=capped["max_attempts"],
            max_backoff_seconds=capped["max_backoff_seconds"],
        )
        attempts = pre["default_attempts"]
        return {
            "default_delays": [default_ctrl.retry_delay(a) for a in attempts[:4]],
            "budget_exhausted_delay": default_ctrl.retry_delay(attempts[4]),
            "capped_delays": [capped_ctrl.retry_delay(a) for a in attempts[:4]],
        }

    if cid == "OFF-T02-012-BOUNDARY-BATCH-CAP-AND-ENVELOPE-GUARDS":
        ctrl, _ = _seed_controller(
            fixture,
            pre["envelope_aliases"],
            max_replay_batch=pre["max_replay_batch"],
        )
        offline_res = ctrl.replay_oldest(
            lambda env: "ack",
            server_has=lambda key: False,
            consent=lambda t, d: True,
            compatible=lambda v: v == "1.0.0",
        )
        stale_meta = copy.deepcopy(fixture["preconditions"]["stale_metadata"])

        with pytest.raises(OFFLINE_MOD.OfflineOperationError) as dup_exc:
            ctrl.collect(envs[pre["duplicate_alias"]], server_metadata=stale_meta)

        invalid_copy = copy.deepcopy(pre["invalid_envelope"])
        with pytest.raises(OFFLINE_MOD.OfflineOperationError) as inv_exc:
            ctrl.collect(invalid_copy, server_metadata=stale_meta)
        assert invalid_copy == pre["invalid_envelope"]

        ctrl.connectivity_changed(True)
        batch_res = ctrl.replay_oldest(
            lambda env: "ack",
            server_has=lambda key: False,
            consent=lambda t, d: True,
            compatible=lambda v: v == "1.0.0",
        )
        return {
            "offline_replay_reason": offline_res.reason,
            "duplicate_disposition": dup_exc.value.disposition,
            "invalid_disposition": inv_exc.value.disposition,
            "batch_uploaded": list(batch_res.uploaded),
            "batch_remaining_order": [e["envelope_key"] for e in ctrl.pending()],
        }

    raise AssertionError(f"Unhandled case_id: {cid}")


# ------------------------------------------------------------------ parametrized ST01 replay


@pytest.mark.parametrize(
    "case",
    _negative_and_boundary_cases(),
    ids=[case["case_id"] for case in _negative_and_boundary_cases()],
)
def test_replay_negative_and_boundary_case_expected_vs_observed(
    case: dict[str, Any],
) -> None:
    cid = case["case_id"]
    pre = case["input_preconditions"]
    expected = case["expected_outcome"]
    failure_state = case["failure_state"]
    recorded_observed = case["observed_outcome"]

    assert pre["synthetic_only"] is True, cid
    assert pre["live_operations"] is False, cid
    assert failure_state["not_a_live_pass"] is True, cid
    assert recorded_observed["offline_verification"] is True, cid
    assert recorded_observed["live_pass"] is False, cid

    with _offline_guard():
        live_observed = _replay_case_to_observed(FIXTURE, case)

    assert live_observed == expected, cid
    for key, val in live_observed.items():
        assert recorded_observed[key] == val, (cid, key)


def test_positive_and_interrupted_reconnect_cases_replay_cleanly() -> None:
    by_id = _cases_by_id(FIXTURE)
    for cid in POSITIVE_CASE_IDS:
        case = by_id[cid]
        expected = case["expected_outcome"]
        failure_state = case["failure_state"]
        recorded_observed = case["observed_outcome"]

        assert failure_state["not_a_live_pass"] is True, cid
        assert recorded_observed["offline_verification"] is True, cid
        assert recorded_observed["live_pass"] is False, cid

        with _offline_guard():
            live_observed = _replay_case_to_observed(FIXTURE, case)

        assert live_observed == expected, cid
        for key, val in live_observed.items():
            assert recorded_observed[key] == val, (cid, key)

    # OFF-T02-004 includes an intermediate failure that recovers on reconnect
    c004 = by_id["OFF-T02-004-INTERRUPTED-RECONNECT-PRESERVES-ORDER-AND-DEDUP"]
    assert c004["failure_state"]["failed"] is True
    assert c004["failure_state"]["intermediate_reason"] == "network_refusal"
    assert c004["failure_state"]["recovered_on_reconnect"] is True


# ------------------------------------------------------------------ boundary & negative controls


@pytest.mark.parametrize(
    "missing_field",
    ("tenant_id", "device_uuid", "source_id", "source_record_id", "payload"),
)
@pytest.mark.parametrize("bad_value", (None, "", "__MISSING__"))
def test_envelope_validation_rejects_missing_or_empty_required_fields(
    missing_field: str,
    bad_value: Any,
) -> None:
    base_env = _envelope_map(FIXTURE)["env_1"]
    if bad_value == "__MISSING__":
        base_env.pop(missing_field)
    else:
        base_env[missing_field] = bad_value

    ctrl = OFFLINE_MOD.OfflineController()
    stale_meta = copy.deepcopy(FIXTURE["preconditions"]["stale_metadata"])
    with _offline_guard():
        with pytest.raises(OFFLINE_MOD.OfflineOperationError) as exc_info:
            ctrl.collect(base_env, server_metadata=stale_meta)

    assert exc_info.value.disposition == "invalid_envelope"
    assert exc_info.value.audit_reason == f"missing:{missing_field}"
    assert ctrl.pending() == []
    assert ctrl.stale_metadata() == {"stale": True}


def test_offline_and_stop_boundaries_do_not_invoke_callbacks_or_mutate_queue() -> None:
    ctrl, _ = _seed_controller(FIXTURE, ["env_1", "env_2", "env_3"])
    initial_order = [e["envelope_key"] for e in ctrl.pending()]

    def _forbidden_cb(*_args: Any, **_kwargs: Any) -> Any:
        raise AssertionError("callback must not execute while offline or stopped")

    with _offline_guard():
        offline_res = ctrl.replay_oldest(
            _forbidden_cb,
            server_has=_forbidden_cb,
            consent=_forbidden_cb,
            compatible=_forbidden_cb,
        )
    assert offline_res == OFFLINE_MOD.ReplayResult((), (), (), False, "offline")
    assert [e["envelope_key"] for e in ctrl.pending()] == initial_order

    ctrl.connectivity_changed(True)
    ctrl.stop()
    with _offline_guard():
        stopped_res = ctrl.replay_oldest(
            _forbidden_cb,
            server_has=_forbidden_cb,
            consent=_forbidden_cb,
            compatible=_forbidden_cb,
        )
    assert stopped_res == OFFLINE_MOD.ReplayResult((), (), (), False, "stopped")
    assert [e["envelope_key"] for e in ctrl.pending()] == initial_order


def test_retry_backoff_and_batch_cap_edge_boundaries() -> None:
    ctrl = OFFLINE_MOD.OfflineController()
    assert ctrl.retry_delay(0) == 2.0
    assert ctrl.retry_delay(3) == 16.0
    for exhausted_attempt in (4, 5, 100):
        assert ctrl.retry_delay(exhausted_attempt) == -1.0

    zero_budget = OFFLINE_MOD.OfflineController(max_retry_attempts=0)
    assert zero_budget.retry_delay(0) == -1.0

    zero_batch_ctrl, _ = _seed_controller(FIXTURE, ["env_1", "env_2"], max_replay_batch=0)
    zero_batch_ctrl.connectivity_changed(True)
    res = zero_batch_ctrl.replay_oldest(
        lambda env: "ack",
        server_has=lambda key: False,
        consent=lambda t, d: True,
        compatible=lambda v: True,
    )
    assert res == OFFLINE_MOD.ReplayResult((), (), (), False, "ok")
    assert len(zero_batch_ctrl.pending()) == 2


def test_online_collection_dedup_and_attempt_counter_boundaries() -> None:
    envs = _envelope_map(FIXTURE)
    stale_meta = copy.deepcopy(FIXTURE["preconditions"]["stale_metadata"])
    ctrl = OFFLINE_MOD.OfflineController()

    # Network refusal increments internal attempt counter; reconnect resets it.
    ctrl.collect(envs["env_1"], server_metadata=stale_meta)
    ctrl.collect(envs["env_2"], server_metadata=stale_meta)
    ctrl.connectivity_changed(True)
    ctrl.replay_oldest(
        lambda env: (_ for _ in ()).throw(OSError("synthetic_refusal")),
        server_has=lambda key: False,
        consent=lambda t, d: True,
        compatible=lambda v: True,
    )
    assert ctrl._attempts == 1
    ctrl.connectivity_changed(False)
    assert ctrl._attempts == 0

    # Online collection skips local buffer and keeps dedup identity.
    ctrl.connectivity_changed(True)
    online_res = ctrl.collect(envs["env_3"], server_metadata=stale_meta)
    assert online_res.status == "collected_online"
    assert online_res.stale_metadata is False
    assert ctrl.stale_metadata()["stale"] is False
    assert len(ctrl.pending()) == 2  # env_1 and env_2 only

    with pytest.raises(OFFLINE_MOD.OfflineOperationError) as dup_err:
        ctrl.collect(envs["env_3"], server_metadata=stale_meta)
    assert dup_err.value.disposition == "duplicate_envelope"


def test_negative_controls_catch_weakened_invariants() -> None:
    by_id = _cases_by_id(FIXTURE)

    # 1. Weakening revocation to a no-op breaks OFF-T02-005.
    case_005 = by_id["OFF-T02-005-REVOCATION-RESPECTED-ON-REPLAY"]
    orig_revoke = OFFLINE_MOD.OfflineController.revoke
    OFFLINE_MOD.OfflineController.revoke = lambda self, device_uuid: None
    try:
        assert _replay_case_to_observed(FIXTURE, case_005) != case_005["expected_outcome"]
    finally:
        OFFLINE_MOD.OfflineController.revoke = orig_revoke

    # 2. Ignoring FIFO order (LIFO pop) breaks OFF-T02-003.
    case_003 = by_id["OFF-T02-003-NETWORK-REFUSAL-STOPS-PRESERVING-ORDER"]
    ctrl, _ = _seed_controller(FIXTURE, case_003["input_preconditions"]["envelope_aliases"])
    ctrl.connectivity_changed(True)
    ctrl.envelopes.reverse()
    held: set[str] = set()

    def upload_once(env: dict[str, Any]) -> str:
        if len(held) >= 1:
            raise OSError("synthetic_network_refusal")
        held.add(env["envelope_key"])
        return "ack"

    lifo_res = ctrl.replay_oldest(
        upload_once,
        server_has=lambda key: key in held,
        consent=lambda t, d: True,
        compatible=lambda v: v == "1.0.0",
    )
    assert list(lifo_res.uploaded) != case_003["expected_outcome"]["uploaded"]

    # 3. Disabling server-side dedup in OFF-T02-006 causes a duplicate upload.
    case_006 = by_id["OFF-T02-006-INTERRUPTED-RECONNECT-PRESERVES-ORDER-DEDUP-AND-REVOCATION"]
    pre_006 = case_006["input_preconditions"]
    ctrl_006, _ = _seed_controller(FIXTURE, pre_006["envelope_aliases"])
    for device_uuid in pre_006["revoked_device_uuids"]:
        ctrl_006.revoke(device_uuid)
    ctrl_006.connectivity_changed(True)
    no_dedup_res = ctrl_006.replay_oldest(
        lambda env: "ack",
        server_has=lambda key: False,  # weakened dedup
        consent=lambda t, d: True,
        compatible=lambda v: v == "1.0.0",
    )
    assert list(no_dedup_res.skipped_dedup) != case_006["expected_outcome"]["first_skipped_dedup"]

    # 4. Disabling consent recheck breaks OFF-T02-007.
    case_007 = by_id["OFF-T02-007-CONSENT-RECHECK-DROPS-WITHDRAWN-CONSENT"]
    ctrl_007, _ = _seed_controller(
        FIXTURE, case_007["input_preconditions"]["envelope_aliases"]
    )
    ctrl_007.connectivity_changed(True)
    no_consent_res = ctrl_007.replay_oldest(
        lambda env: "ack",
        server_has=lambda key: False,
        consent=lambda t, d: True,  # weakened consent check
        compatible=lambda v: v == "1.0.0",
    )
    assert list(no_consent_res.dropped_revoked) != case_007["expected_outcome"]["dropped_revoked"]

    # 5. Disabling compatibility recheck breaks OFF-T02-008.
    case_008 = by_id["OFF-T02-008-COMPATIBILITY-RECHECK-STOPS-IN-PLACE"]
    ctrl_008, _ = _seed_controller(
        FIXTURE, case_008["input_preconditions"]["envelope_aliases"]
    )
    ctrl_008.connectivity_changed(True)
    no_compat_res = ctrl_008.replay_oldest(
        lambda env: "ack",
        server_has=lambda key: False,
        consent=lambda t, d: True,
        compatible=lambda v: True,  # weakened compatibility check
    )
    assert no_compat_res.stopped is not case_008["expected_outcome"]["stopped"]
