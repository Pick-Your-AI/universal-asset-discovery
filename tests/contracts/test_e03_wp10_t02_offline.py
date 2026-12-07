"""Offline contract tests for UAD-E03-WP10-T02 (#311) and UAD-E03-WP10-T02-ST01 (#337).

Validates the synthetic acceptance evidence fixture at
`tests/fixtures/planning/e03/offline.json` against the offline operation
contract (`packages/uad_offline_operation/offline_operation.py` and
`docs/planning/e03/offline.md`):
- Synthetic-only metadata, zero credentials/device telemetry, explicit
  `live_pass=False` and `not_a_live_pass=True`, and architectural constraints
  (`user_data`, `hardware_catalog`, `software_catalog`, raw payload lineage,
  explicit unverified fields, separate compute opt-in)
- Ordinary passive collection offline buffers FIFO with stale metadata shown
- Reconnect replays oldest eligible envelopes first (FIFO)
- Network refusal and interrupted reconnects preserve FIFO order, dedup, and
  revocation (including combined mid-queue revocation + server-held dedup +
  connectivity flicker)
- Consent recheck, compatibility recheck, upload rejection, stop flow, bounded
  retry backoff, batch caps, and duplicate/invalid envelope guards
- Negative controls verifying weakened invariants are caught

Standard library only (Python 3.12+); 100% offline, read-only, synthetic data.
"""

from __future__ import annotations

import importlib.util
import json
import re
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e03" / "offline.json"
T01_FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e03" / "offline-operation.json"
PARENT_MODULE_PATH = ROOT / "packages" / "uad_offline_operation" / "offline_operation.py"
PARENT_TEST_PATH = ROOT / "packages" / "uad_offline_operation" / "tests" / "test_offline_operation.py"
PLANNING_DOC_PATH = ROOT / "docs" / "planning" / "e03" / "offline.md"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"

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


def _load_parent_module() -> Any:
    """Load the parent T01 offline_operation module with sys.modules registered pre-exec."""
    mod_name = "uad_e03_wp10_t01_offline_operation"
    if mod_name in sys.modules:
        return sys.modules[mod_name]
    spec = importlib.util.spec_from_file_location(mod_name, PARENT_MODULE_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


offline_mod = _load_parent_module()


def _load_fixture() -> dict[str, Any]:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def _envelope_map(fixture: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {env["envelope_alias"]: dict(env) for env in fixture["envelopes"]}


def _case_by_id(fixture: dict[str, Any], case_id: str) -> dict[str, Any]:
    for case in fixture["cases"]:
        if case["case_id"] == case_id:
            return case
    raise KeyError(f"missing case {case_id}")


def _walk_strings_and_keys(node: Any) -> tuple[set[str], list[str]]:
    keys: set[str] = set()
    strings: list[str] = []
    if isinstance(node, dict):
        for k, v in node.items():
            keys.add(str(k).lower())
            sub_keys, sub_strings = _walk_strings_and_keys(v)
            keys.update(sub_keys)
            strings.extend(sub_strings)
    elif isinstance(node, list):
        for item in node:
            sub_keys, sub_strings = _walk_strings_and_keys(item)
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
    stale_meta = fixture["preconditions"]["stale_metadata"]
    controller = offline_mod.OfflineController(max_replay_batch=max_replay_batch)
    results = [
        controller.collect(envs[alias], server_metadata=stale_meta) for alias in aliases
    ]
    return controller, results


# ------------------------------------------------------------------ layout & hygiene


def test_deliverable_paths_and_no_unwanted_init_files() -> None:
    assert FIXTURE_PATH.is_file()
    assert T01_FIXTURE_PATH.is_file()
    assert PARENT_MODULE_PATH.is_file()
    assert PARENT_TEST_PATH.is_file()
    assert PLANNING_DOC_PATH.is_file()
    assert THREE_COLLECTIONS_PATH.is_file()
    for directory in (
        ROOT / "tests" / "contracts",
        ROOT / "tests" / "fixtures" / "planning" / "e03",
        ROOT / "docs" / "planning" / "e03",
    ):
        assert not (directory / "__init__.py").exists(), directory


def test_fixture_metadata_is_synthetic_offline_and_secret_free() -> None:
    raw = FIXTURE_PATH.read_text(encoding="utf-8")
    for pattern in FORBIDDEN_SECRET_PATTERNS:
        assert pattern not in raw, pattern
    assert not UNDASHED_HEX_RE.search(raw)

    fixture = _load_fixture()
    offline_mod.check_fixture_metadata(fixture)
    assert fixture["fixture_id"] == "uad.e03.offline.v1"
    assert fixture["contract_version"] == offline_mod.CONTRACT_VERSION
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

    keys, strings = _walk_strings_and_keys(fixture)
    overlap = keys & FORBIDDEN_CREDENTIAL_OR_TELEMETRY_KEYS
    assert not overlap, f"forbidden credential/telemetry keys found: {sorted(overlap)}"
    for text in strings:
        lower = text.lower()
        assert "password" not in lower
        assert "private_key" not in lower


def test_architectural_constraints_and_unsupported_boundaries() -> None:
    fixture = _load_fixture()
    pre = fixture["preconditions"]
    assert pre["synthetic_only"] is True
    assert pre["live_operations_allowed"] is False
    assert pre["live_pass"] is False
    assert pre["network_access"] == "disabled"
    assert pre["separate_compute_opt_in_required"] is True
    assert pre["compute_opt_in_granted"] is False
    assert pre["retry_policy"] == offline_mod.DEFAULT_RETRY

    arch = fixture["architectural_constraints"]
    assert arch["three_collections"] == [
        "user_data",
        "hardware_catalog",
        "software_catalog",
    ]
    assert arch["unit_records_schema"] == "user_data"
    assert arch["catalog_schemas"] == ["hardware_catalog", "software_catalog"]
    assert arch["source_payload_lineage_preserved"] is True
    assert arch["unverified_fields_explicit"] is True
    assert arch["passive_discovery_separate_compute_opt_in"] is True
    assert arch["compute_opt_in_granted"] is False

    three_collections_doc = THREE_COLLECTIONS_PATH.read_text(encoding="utf-8")
    for schema_name in arch["three_collections"]:
        assert schema_name in three_collections_doc

    for env in fixture["envelopes"]:
        assert env["collection"] == "user_data"
        payload = env["payload"]
        assert payload["catalog_id"] is None
        assert payload["match_confidence"] is None
        assert payload["verification_status"] == "unverified"
        assert payload["raw_lineage"]["source_id"] == env["source_id"]
        assert payload["raw_lineage"]["source_record_id"] == env["source_record_id"]

    unsupported = fixture["unsupported_platforms_or_permissions"]
    expected_keys = {
        "live_network_upload",
        "live_device_or_user_telemetry",
        "unprivileged_collector_host",
        "unsupported_host_collector_platform",
        "compute_participation_without_separate_opt_in",
    }
    assert expected_keys <= set(unsupported.keys())
    for key in expected_keys:
        assert isinstance(unsupported[key], str) and unsupported[key], key


def test_all_cases_record_separate_input_expected_failure_and_observed() -> None:
    fixture = _load_fixture()
    cases = fixture["cases"]
    assert len(cases) == 12
    case_ids = [c["case_id"] for c in cases]
    assert len(case_ids) == len(set(case_ids)), "duplicate case_id"
    assert {c["classification"] for c in cases} == {"positive", "negative", "boundary"}

    required_keys = {
        "case_id",
        "classification",
        "description",
        "input_preconditions",
        "expected_outcome",
        "failure_state",
        "observed_outcome",
    }
    for case in cases:
        cid = case["case_id"]
        assert required_keys <= set(case.keys()), cid
        assert case["input_preconditions"]["synthetic_only"] is True, cid
        assert case["input_preconditions"]["live_operations"] is False, cid
        assert case["failure_state"]["not_a_live_pass"] is True, cid
        assert case["observed_outcome"]["offline_verification"] is True, cid
        assert case["observed_outcome"]["live_pass"] is False, cid


# ------------------------------------------------------------------ acceptance replay


def test_case_001_offline_collection_with_stale_metadata() -> None:
    fixture = _load_fixture()
    case = _case_by_id(fixture, "OFF-T02-001-PASSIVE-COLLECTION-STALE-METADATA")
    controller, results = _seed_controller(
        fixture, case["input_preconditions"]["envelope_aliases"]
    )
    statuses = [r.status for r in results]
    pending = [e["envelope_key"] for e in controller.pending()]
    stale_meta = controller.stale_metadata()

    for outcome in (case["expected_outcome"], case["observed_outcome"]):
        assert statuses == outcome["collect_statuses"]
        assert stale_meta["stale"] is outcome["stale_metadata"]
        assert stale_meta["last_server_contact"] == outcome["last_server_contact"]
        assert pending == outcome["pending_order"]


def test_case_002_reconnect_replays_oldest_first() -> None:
    fixture = _load_fixture()
    case = _case_by_id(fixture, "OFF-T02-002-RECONNECT-REPLAYS-OLDEST-FIRST")
    controller, _ = _seed_controller(
        fixture, case["input_preconditions"]["envelope_aliases"]
    )
    controller.connectivity_changed(True)
    held: set[str] = set()

    def upload(env: dict[str, Any]) -> str:
        held.add(env["envelope_key"])
        return "ack"

    result = controller.replay_oldest(
        upload,
        server_has=lambda key: key in held,
        consent=lambda t, d: True,
        compatible=lambda v: v in case["input_preconditions"]["compatible_versions"],
    )
    remaining = [e["envelope_key"] for e in controller.pending()]
    for outcome in (case["expected_outcome"], case["observed_outcome"]):
        assert list(result.uploaded) == outcome["uploaded_order"]
        assert list(result.skipped_dedup) == outcome["skipped_dedup"]
        assert list(result.dropped_revoked) == outcome["dropped_revoked"]
        assert result.stopped is outcome["stopped"]
        assert result.reason == outcome["reason"]
        assert remaining == outcome["remaining_order"]


def test_case_003_network_refusal_stops_preserving_order() -> None:
    fixture = _load_fixture()
    case = _case_by_id(fixture, "OFF-T02-003-NETWORK-REFUSAL-STOPS-PRESERVING-ORDER")
    controller, _ = _seed_controller(
        fixture, case["input_preconditions"]["envelope_aliases"]
    )
    controller.connectivity_changed(True)
    refuse_after = case["input_preconditions"]["refuse_after_uploads"]
    held: set[str] = set()

    def upload(env: dict[str, Any]) -> str:
        if len(held) >= refuse_after:
            raise OSError("synthetic_network_refusal")
        held.add(env["envelope_key"])
        return "ack"

    result = controller.replay_oldest(
        upload,
        server_has=lambda key: key in held,
        consent=lambda t, d: True,
        compatible=lambda v: v == "1.0.0",
    )
    remaining = [e["envelope_key"] for e in controller.pending()]
    for outcome in (case["expected_outcome"], case["observed_outcome"]):
        assert list(result.uploaded) == outcome["uploaded"]
        assert result.stopped is outcome["stopped"]
        assert result.reason == outcome["reason"]
        assert remaining == outcome["remaining_order"]


def test_case_004_interrupted_reconnect_preserves_order_and_dedup() -> None:
    fixture = _load_fixture()
    case = _case_by_id(
        fixture, "OFF-T02-004-INTERRUPTED-RECONNECT-PRESERVES-ORDER-AND-DEDUP"
    )
    controller, _ = _seed_controller(
        fixture, case["input_preconditions"]["envelope_aliases"]
    )
    controller.connectivity_changed(True)
    held: set[str] = set()
    upload_counts: dict[str, int] = {}

    def failing_upload(env: dict[str, Any]) -> str:
        if len(held) >= case["input_preconditions"]["refuse_after_uploads"]:
            raise OSError("synthetic_network_refusal")
        key = env["envelope_key"]
        upload_counts[key] = upload_counts.get(key, 0) + 1
        held.add(key)
        return "ack"

    first = controller.replay_oldest(
        failing_upload,
        server_has=lambda key: key in held,
        consent=lambda t, d: True,
        compatible=lambda v: v == "1.0.0",
    )
    controller.connectivity_changed(False)
    controller.connectivity_changed(True)

    def ack_upload(env: dict[str, Any]) -> str:
        key = env["envelope_key"]
        upload_counts[key] = upload_counts.get(key, 0) + 1
        held.add(key)
        return "ack"

    second = controller.replay_oldest(
        ack_upload,
        server_has=lambda key: key in held,
        consent=lambda t, d: True,
        compatible=lambda v: v == "1.0.0",
    )
    duplicates = sum(max(0, count - 1) for count in upload_counts.values())
    remaining = [e["envelope_key"] for e in controller.pending()]

    for outcome in (case["expected_outcome"], case["observed_outcome"]):
        assert list(first.uploaded) == outcome["first_uploaded"]
        assert first.reason == outcome["first_reason"]
        assert list(second.uploaded) == outcome["resumed_uploaded"]
        assert duplicates == outcome["duplicate_uploads"]
        assert remaining == outcome["remaining_order"]


def test_case_005_revocation_respected_on_replay() -> None:
    fixture = _load_fixture()
    case = _case_by_id(fixture, "OFF-T02-005-REVOCATION-RESPECTED-ON-REPLAY")
    controller, _ = _seed_controller(
        fixture, case["input_preconditions"]["envelope_aliases"]
    )
    for device_uuid in case["input_preconditions"]["revoked_device_uuids"]:
        controller.revoke(device_uuid)
    controller.connectivity_changed(True)
    held: set[str] = set()

    def upload(env: dict[str, Any]) -> str:
        held.add(env["envelope_key"])
        return "ack"

    result = controller.replay_oldest(
        upload,
        server_has=lambda key: key in held,
        consent=lambda t, d: True,
        compatible=lambda v: v == "1.0.0",
    )
    remaining = [e["envelope_key"] for e in controller.pending()]
    for outcome in (case["expected_outcome"], case["observed_outcome"]):
        assert list(result.dropped_revoked) == outcome["dropped_revoked"]
        assert list(result.uploaded) == outcome["uploaded"]
        assert result.stopped is outcome["stopped"]
        assert result.reason == outcome["reason"]
        assert remaining == outcome["remaining_order"]


def test_case_006_combined_interrupted_reconnect_preserves_order_dedup_and_revocation() -> None:
    fixture = _load_fixture()
    case = _case_by_id(
        fixture,
        "OFF-T02-006-INTERRUPTED-RECONNECT-PRESERVES-ORDER-DEDUP-AND-REVOCATION",
    )
    pre = case["input_preconditions"]
    controller, _ = _seed_controller(fixture, pre["envelope_aliases"])
    for device_uuid in pre["revoked_device_uuids"]:
        controller.revoke(device_uuid)
    controller.connectivity_changed(True)

    held = set(pre["server_preheld_keys"])
    upload_counts: dict[str, int] = {}

    def refuse_first_upload(env: dict[str, Any]) -> str:
        raise OSError("synthetic_refusal_after_dedup_and_revocation")

    first = controller.replay_oldest(
        refuse_first_upload,
        server_has=lambda key: key in held,
        consent=lambda t, d: True,
        compatible=lambda v: v == "1.0.0",
    )
    first_remaining = [e["envelope_key"] for e in controller.pending()]

    controller.connectivity_changed(False)
    controller.connectivity_changed(True)

    def ack_upload(env: dict[str, Any]) -> str:
        key = env["envelope_key"]
        upload_counts[key] = upload_counts.get(key, 0) + 1
        held.add(key)
        return "ack"

    second = controller.replay_oldest(
        ack_upload,
        server_has=lambda key: key in held,
        consent=lambda t, d: True,
        compatible=lambda v: v == "1.0.0",
    )
    duplicates = sum(max(0, count - 1) for count in upload_counts.values())
    remaining = [e["envelope_key"] for e in controller.pending()]

    for outcome in (case["expected_outcome"], case["observed_outcome"]):
        assert list(first.skipped_dedup) == outcome["first_skipped_dedup"]
        assert list(first.dropped_revoked) == outcome["first_dropped_revoked"]
        assert list(first.uploaded) == outcome["first_uploaded"]
        assert first.stopped is outcome["first_stopped"]
        assert first.reason == outcome["first_reason"]
        assert first_remaining == outcome["first_remaining_order"]
        assert list(second.uploaded) == outcome["resumed_uploaded"]
        assert list(second.dropped_revoked) == outcome["resumed_dropped_revoked"]
        assert list(second.skipped_dedup) == outcome["resumed_skipped_dedup"]
        assert duplicates == outcome["duplicate_uploads"]
        assert remaining == outcome["remaining_order"]


def test_case_007_consent_recheck_drops_withdrawn_consent() -> None:
    fixture = _load_fixture()
    case = _case_by_id(fixture, "OFF-T02-007-CONSENT-RECHECK-DROPS-WITHDRAWN-CONSENT")
    pre = case["input_preconditions"]
    controller, _ = _seed_controller(fixture, pre["envelope_aliases"])
    controller.connectivity_changed(True)
    denied = set(pre["denied_consent_devices"])

    result = controller.replay_oldest(
        lambda env: "ack",
        server_has=lambda key: False,
        consent=lambda t, d: d not in denied,
        compatible=lambda v: v == "1.0.0",
    )
    remaining = [e["envelope_key"] for e in controller.pending()]
    for outcome in (case["expected_outcome"], case["observed_outcome"]):
        assert list(result.dropped_revoked) == outcome["dropped_revoked"]
        assert list(result.uploaded) == outcome["uploaded"]
        assert result.stopped is outcome["stopped"]
        assert result.reason == outcome["reason"]
        assert remaining == outcome["remaining_order"]


def test_case_008_compatibility_recheck_stops_in_place() -> None:
    fixture = _load_fixture()
    case = _case_by_id(fixture, "OFF-T02-008-COMPATIBILITY-RECHECK-STOPS-IN-PLACE")
    pre = case["input_preconditions"]
    controller, _ = _seed_controller(fixture, pre["envelope_aliases"])
    controller.connectivity_changed(True)
    compatible_versions = set(pre["compatible_versions"])

    result = controller.replay_oldest(
        lambda env: "ack",
        server_has=lambda key: False,
        consent=lambda t, d: True,
        compatible=lambda v: v in compatible_versions,
    )
    remaining = [e["envelope_key"] for e in controller.pending()]
    for outcome in (case["expected_outcome"], case["observed_outcome"]):
        assert list(result.uploaded) == outcome["uploaded"]
        assert result.stopped is outcome["stopped"]
        assert result.reason == outcome["reason"]
        assert remaining == outcome["remaining_order"]


def test_case_009_upload_rejection_stops_in_place() -> None:
    fixture = _load_fixture()
    case = _case_by_id(fixture, "OFF-T02-009-UPLOAD-REJECTION-STOPS-IN-PLACE")
    pre = case["input_preconditions"]
    controller, _ = _seed_controller(fixture, pre["envelope_aliases"])
    controller.connectivity_changed(True)
    calls = 0

    def upload(env: dict[str, Any]) -> str:
        nonlocal calls
        calls += 1
        if calls == 2:
            return pre["reject_on_second_upload_with"]
        return "ack"

    result = controller.replay_oldest(
        upload,
        server_has=lambda key: False,
        consent=lambda t, d: True,
        compatible=lambda v: v == "1.0.0",
    )
    remaining = [e["envelope_key"] for e in controller.pending()]
    for outcome in (case["expected_outcome"], case["observed_outcome"]):
        assert list(result.uploaded) == outcome["uploaded"]
        assert result.stopped is outcome["stopped"]
        assert result.reason == outcome["reason"]
        assert remaining == outcome["remaining_order"]


def test_case_010_stop_flow_blocks_uploads_and_preserves_order() -> None:
    fixture = _load_fixture()
    case = _case_by_id(fixture, "OFF-T02-010-STOP-FLOW-PRESERVES-ORDER")
    controller, _ = _seed_controller(
        fixture, case["input_preconditions"]["envelope_aliases"]
    )
    controller.connectivity_changed(True)
    controller.stop()

    result = controller.replay_oldest(
        lambda env: "ack",
        server_has=lambda key: False,
        consent=lambda t, d: True,
        compatible=lambda v: v == "1.0.0",
    )
    remaining = [e["envelope_key"] for e in controller.pending()]
    for outcome in (case["expected_outcome"], case["observed_outcome"]):
        assert list(result.uploaded) == outcome["uploaded"]
        assert result.stopped is outcome["stopped"]
        assert result.reason == outcome["reason"]
        assert remaining == outcome["remaining_order"]


def test_case_011_retry_backoff_bounded_and_capped() -> None:
    fixture = _load_fixture()
    case = _case_by_id(fixture, "OFF-T02-011-RETRY-BACKOFF-BOUNDED-AND-CAPPED")
    pre = case["input_preconditions"]
    default_ctrl = offline_mod.OfflineController()
    capped = pre["capped_policy"]
    capped_ctrl = offline_mod.OfflineController(
        base_backoff_seconds=capped["base_seconds"],
        max_retry_attempts=capped["max_attempts"],
        max_backoff_seconds=capped["max_backoff_seconds"],
    )

    default_delays = [default_ctrl.retry_delay(a) for a in pre["default_attempts"][:4]]
    exhausted = default_ctrl.retry_delay(pre["default_attempts"][4])
    capped_delays = [capped_ctrl.retry_delay(a) for a in pre["default_attempts"][:4]]

    for outcome in (case["expected_outcome"], case["observed_outcome"]):
        assert default_delays == outcome["default_delays"]
        assert exhausted == outcome["budget_exhausted_delay"]
        assert capped_delays == outcome["capped_delays"]


def test_case_012_boundary_batch_cap_and_envelope_guards() -> None:
    fixture = _load_fixture()
    case = _case_by_id(fixture, "OFF-T02-012-BOUNDARY-BATCH-CAP-AND-ENVELOPE-GUARDS")
    pre = case["input_preconditions"]
    envs = _envelope_map(fixture)
    controller, _ = _seed_controller(
        fixture,
        pre["envelope_aliases"],
        max_replay_batch=pre["max_replay_batch"],
    )

    offline_res = controller.replay_oldest(
        lambda env: "ack",
        server_has=lambda key: False,
        consent=lambda t, d: True,
        compatible=lambda v: v == "1.0.0",
    )

    dup_disposition = None
    try:
        controller.collect(
            envs[pre["duplicate_alias"]],
            server_metadata=fixture["preconditions"]["stale_metadata"],
        )
    except offline_mod.OfflineOperationError as exc:
        dup_disposition = exc.disposition

    invalid_disposition = None
    try:
        controller.collect(
            pre["invalid_envelope"],
            server_metadata=fixture["preconditions"]["stale_metadata"],
        )
    except offline_mod.OfflineOperationError as exc:
        invalid_disposition = exc.disposition

    controller.connectivity_changed(True)
    batch_res = controller.replay_oldest(
        lambda env: "ack",
        server_has=lambda key: False,
        consent=lambda t, d: True,
        compatible=lambda v: v == "1.0.0",
    )
    batch_remaining = [e["envelope_key"] for e in controller.pending()]

    for outcome in (case["expected_outcome"], case["observed_outcome"]):
        assert offline_res.reason == outcome["offline_replay_reason"]
        assert dup_disposition == outcome["duplicate_disposition"]
        assert invalid_disposition == outcome["invalid_disposition"]
        assert list(batch_res.uploaded) == outcome["batch_uploaded"]
        assert batch_remaining == outcome["batch_remaining_order"]


# ------------------------------------------------------------------ doc & negative controls


def test_doc_contract_blocks_cover_offline_invariants() -> None:
    doc = PLANNING_DOC_PATH.read_text(encoding="utf-8")
    flows_block = doc.split("<!-- BEGIN flows -->", 1)[1].split("<!-- END flows -->", 1)[0]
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

    order_block = doc.split("<!-- BEGIN order -->", 1)[1].split("<!-- END order -->", 1)[0]
    for phrase in ("oldest-first", "stops the replay at that envelope", "OLDEST remaining", "dedup"):
        assert phrase in order_block, phrase


def test_negative_controls_catch_weakened_offline_invariants() -> None:
    fixture = _load_fixture()
    case_005 = _case_by_id(fixture, "OFF-T02-005-REVOCATION-RESPECTED-ON-REPLAY")
    case_003 = _case_by_id(fixture, "OFF-T02-003-NETWORK-REFUSAL-STOPS-PRESERVING-ORDER")

    # 1. Weakening revocation to a no-op must fail OFF-T02-005
    orig_revoke = offline_mod.OfflineController.revoke
    offline_mod.OfflineController.revoke = lambda self, device_uuid: None
    try:
        ctrl, _ = _seed_controller(fixture, case_005["input_preconditions"]["envelope_aliases"])
        for device_uuid in case_005["input_preconditions"]["revoked_device_uuids"]:
            ctrl.revoke(device_uuid)
        ctrl.connectivity_changed(True)
        res = ctrl.replay_oldest(
            lambda env: "ack",
            server_has=lambda key: False,
            consent=lambda t, d: True,
            compatible=lambda v: v == "1.0.0",
        )
        assert list(res.dropped_revoked) != case_005["expected_outcome"]["dropped_revoked"]
    finally:
        offline_mod.OfflineController.revoke = orig_revoke

    # 2. Ignoring FIFO order (LIFO pop) must fail OFF-T02-003
    ctrl, _ = _seed_controller(fixture, case_003["input_preconditions"]["envelope_aliases"])
    ctrl.connectivity_changed(True)
    # Reverse queue to simulate LIFO defect
    ctrl.envelopes.reverse()
    held: set[str] = set()

    def upload_once(env: dict[str, Any]) -> str:
        if len(held) >= 1:
            raise OSError("synthetic_network_refusal")
        held.add(env["envelope_key"])
        return "ack"

    res_lifo = ctrl.replay_oldest(
        upload_once,
        server_has=lambda key: key in held,
        consent=lambda t, d: True,
        compatible=lambda v: v == "1.0.0",
    )
    assert list(res_lifo.uploaded) != case_003["expected_outcome"]["uploaded"]
