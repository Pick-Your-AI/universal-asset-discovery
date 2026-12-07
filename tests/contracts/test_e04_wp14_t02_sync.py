"""Offline contract tests for UAD-E04-WP14-T02 (#375) and UAD-E04-WP14-T02-ST01 (#401).

Validates the synthetic acceptance evidence fixture at
``tests/fixtures/planning/e04/sync.json`` against the BOINC UAD-store
synchronization contract (``collectors/boinc/synchronization/boinc_sync.py``,
``collectors/boinc/synchronization/test_boinc_sync.py``,
``tests/fixtures/planning/e04/boinc-sync.json``, ``docs/planning/e04/sync.md``,
and ``docs/architecture/three-collections.md``):
- Verifies deliverable paths, absence of unwanted ``__init__.py`` files,
  synthetic-only metadata, zero credentials/device telemetry, explicit
  ``live_pass=False`` / ``not_a_live_pass=True``, and PostgreSQL three-collection
  separation (``user_data``, ``hardware_catalog``, ``software_catalog``) with
  separate compute opt-in
- Verifies contract parity with ``boinc_sync.py`` (``CONTRACT_VERSION_STR``,
  ``DEFAULT_NAMESPACE``, ``DEFAULT_MAX_BATCH``, ``FORBIDDEN_OPERATIONS``) and
  replays all parent ``boinc-sync.json`` cases unchanged
- Replays all 7 positive, boundary, and negative acceptance cases
  (``SYNC-T02-001`` through ``SYNC-T02-007``):
  * Duplicated reply idempotency within a pass and on replay over checkpoint
  * Late offline data synced when un-ACKed across ``snapshot()`` / ``restore()``
  * Opt-out and missing-consent entries skipped before upload, never ACKed
  * Bounded batch ceiling (exact fit, overflow truncation, drain, zero ceiling)
  * Source namespace isolation across independent ``SyncCheckpoint`` instances
  * Passive boundary enforcement (``FORBIDDEN_OPERATIONS`` never invoked,
    ``contacted_projects == ()``, ``user_data`` target, no compute opt-in)
  * Fail-closed rejection on malformed observations missing ``observation_id``
    or non-mapping inputs without mutating checkpoint state
- Validates ``acceptance_evidence.case_observations`` records separate
  ``input_preconditions``, ``expected_outcome``, ``failure_state``, and
  ``observed_outcome`` for every acceptance case

Standard library only (Python >= 3.12); 100% offline, synthetic data only.
"""

from __future__ import annotations

import importlib.util
import json
import re
import sys
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e04" / "sync.json"
PARENT_FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e04" / "boinc-sync.json"
SYNC_MOD_PATH = ROOT / "collectors" / "boinc" / "synchronization" / "boinc_sync.py"
SYNC_TEST_PATH = ROOT / "collectors" / "boinc" / "synchronization" / "test_boinc_sync.py"
DOC_PATH = ROOT / "docs" / "planning" / "e04" / "sync.md"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"


def _load_module(mod_name: str, path: Path) -> Any:
    """Load a module from path with sys.modules registered before exec_module."""
    if mod_name in sys.modules:
        return sys.modules[mod_name]
    spec = importlib.util.spec_from_file_location(mod_name, path)
    assert spec is not None and spec.loader is not None, f"cannot load {path}"
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


sync_mod = _load_module("uad_e04_wp14_t01_boinc_sync", SYNC_MOD_PATH)

EXPECTED_CASE_IDS = (
    "SYNC-T02-001-DUPLICATED-REPLY-IDEMPOTENT",
    "SYNC-T02-002-LATE-OFFLINE-DATA-CHECKPOINT-REPLAY",
    "SYNC-T02-003-OPT-OUT-BEFORE-UPLOAD-REFUSED",
    "SYNC-T02-004-BOUNDED-BATCH-CEILING-AND-EXACT-BOUNDARY",
    "SYNC-T02-005-NAMESPACE-ISOLATION-AND-SNAPSHOT-RESTORE",
    "SYNC-T02-006-FORBIDDEN-BOINC-OPERATIONS-AND-COMPUTE-OPT-IN-GATE",
    "SYNC-T02-007-MALFORMED-OBSERVATION-MISSING-ID-REJECTED",
)

ALLOWED_CLASSIFICATIONS = frozenset({"positive", "boundary", "negative"})

FORBIDDEN_SECRET_PATTERNS = (
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"),
    re.compile(r"github_pat_[A-Za-z0-9_]+"),
    re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"),
    re.compile(r"sk[-_]live_[A-Za-z0-9]{10,}"),
    re.compile(r"rk[-_]live_[A-Za-z0-9]{10,}"),
    re.compile(r"AIza[0-9A-Za-z_-]{20,}"),
    re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
    re.compile(r"ssh-(?:rsa|ed25519|ecdsa) AAAA[0-9A-Za-z+/=]{20,}"),
)

FORBIDDEN_CREDENTIAL_AND_TELEMETRY_KEYS = frozenset(
    {
        "password",
        "passwd",
        "pwd",
        "secret",
        "client_secret",
        "api_key",
        "apikey",
        "access_token",
        "auth_token",
        "refresh_token",
        "private_key",
        "user_email",
        "mac_address",
        "hardware_serial",
        "serial_number",
        "host_cpid",
        "gui_rpc_auth",
    }
)


def _load_fixture(path: Path = FIXTURE_PATH) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def _case_by_id(fixture: dict[str, Any], case_id: str) -> dict[str, Any]:
    for case in fixture["acceptance_cases"]:
        if case["case_id"] == case_id:
            return case
    raise KeyError(f"missing acceptance case {case_id}")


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


def _resolve_ref(fixture: dict[str, Any], ref: str) -> Any:
    """Resolve a dotted/indexed ref such as 'acceptance_cases[0].input_preconditions'."""
    node: Any = fixture
    for part in ref.split("."):
        match = re.fullmatch(r"([A-Za-z0-9_]+)(?:\[(\d+)\])?", part)
        assert match is not None, f"invalid ref segment: {part}"
        node = node[match.group(1)]
        if match.group(2) is not None:
            node = node[int(match.group(2))]
    return node


# ------------------------------------------------------------------ layout & safety


def test_deliverable_paths_and_no_unwanted_init_files() -> None:
    assert FIXTURE_PATH.is_file()
    assert PARENT_FIXTURE_PATH.is_file()
    assert SYNC_MOD_PATH.is_file()
    assert SYNC_TEST_PATH.is_file()
    assert DOC_PATH.is_file()
    assert THREE_COLLECTIONS_PATH.is_file()

    for directory in (
        ROOT / "tests" / "contracts",
        ROOT / "tests" / "fixtures" / "planning" / "e04",
        ROOT / "docs",
        ROOT / "docs" / "planning" / "e04",
        ROOT / "schemas",
        ROOT / "collectors",
        ROOT / "apps",
        ROOT / "tests" / "integration",
    ):
        if directory.exists():
            assert not (directory / "__init__.py").exists(), directory


def test_fixture_metadata_preconditions_and_synthetic_safety() -> None:
    fixture = _load_fixture()
    assert fixture["fixture_id"] == "uad.e04.sync.v1"
    assert fixture["schema_version"] == "1.0.0"
    assert fixture["contract_version"] == sync_mod.CONTRACT_VERSION_STR == "1.0.0"
    assert fixture["work_item"] == "UAD-E04-WP14-T02"
    assert fixture["issue"] == 375
    assert fixture["parent"] == {"id": "UAD-E04-WP14", "issue": 126}
    assert fixture["subtask"] == {"id": "UAD-E04-WP14-T02-ST01", "issue": 401}
    assert fixture["source"] == "boinc"
    assert fixture["namespace"] == sync_mod.DEFAULT_NAMESPACE == "boinc"
    assert fixture["default_max_batch"] == sync_mod.DEFAULT_MAX_BATCH == 100
    assert set(fixture["forbidden_operations"]) == sync_mod.FORBIDDEN_OPERATIONS
    assert fixture["synthetic_only"] is True
    assert fixture["live_operations"] is False
    assert fixture["contains_real_pii_or_serials"] is False
    assert fixture["contains_credentials_or_telemetry"] is False

    pre = fixture["preconditions"]
    assert pre["synthetic_only"] is True
    assert pre["live_operations_allowed"] is False
    assert pre["live_pass"] is False
    assert pre["boinc_client_command_runs"] is False
    assert pre["network_access"] == "disabled"
    assert pre["uad_store_only"] is True
    assert pre["explicit_ack_required"] is True
    assert pre["separate_compute_opt_in_required"] is True
    assert pre["compute_opt_in_granted"] is False
    assert pre["unverified_fields_explicit"] is True

    constraints = fixture["architectural_constraints"]
    assert constraints["three_collections"] == [
        "user_data",
        "hardware_catalog",
        "software_catalog",
    ]
    assert constraints["unit_records_schema"] == "user_data"
    assert constraints["catalog_schemas"] == ["hardware_catalog", "software_catalog"]
    assert constraints["source_payload_lineage_preserved"] is True
    assert constraints["unverified_fields_explicit"] is True
    assert constraints["passive_discovery_separate_compute_opt_in"] is True
    assert constraints["compute_opt_in_granted"] is False

    unsupported = fixture["unsupported_platforms_or_permissions"]
    assert unsupported["live_boinc_project_contact"].startswith("unsupported")
    assert unsupported["live_boinc_client_state_sync"].startswith("unsupported")
    assert unsupported["live_device_or_user_telemetry"].startswith("unsupported")
    assert unsupported["opt_out_or_missing_consent_upload"] == "refused_skipped_before_upload"
    assert unsupported["forbidden_boinc_operation"] == "refused_never_invoked_passive_boundary"
    assert unsupported["batch_ceiling_exceeded"] == "bounded_deferred_to_next_pass"
    assert unsupported["cross_namespace_checkpoint_bleed"] == "isolated_by_source_namespace"
    assert unsupported["malformed_observation_missing_id"] == "rejected_missing_observation_id"

    raw_text = FIXTURE_PATH.read_text(encoding="utf-8")
    for pattern in FORBIDDEN_SECRET_PATTERNS:
        assert not pattern.search(raw_text), pattern.pattern

    keys = _collect_keys(fixture)
    assert keys.isdisjoint(FORBIDDEN_CREDENTIAL_AND_TELEMETRY_KEYS), (
        keys & FORBIDDEN_CREDENTIAL_AND_TELEMETRY_KEYS
    )


# ------------------------------------------------------------------ T01 parity & docs


def test_t01_parent_contract_and_docs_aligned() -> None:
    parent_fixture = _load_fixture(PARENT_FIXTURE_PATH)
    assert parent_fixture["contract_version"] == sync_mod.CONTRACT_VERSION_STR
    assert parent_fixture["namespace"] == sync_mod.DEFAULT_NAMESPACE
    assert parent_fixture["default_max_batch"] == sync_mod.DEFAULT_MAX_BATCH
    assert set(parent_fixture["forbidden_operations"]) == sync_mod.FORBIDDEN_OPERATIONS

    for case in parent_fixture["cases"]:
        checkpoint = sync_mod.SyncCheckpoint(
            namespace=parent_fixture["namespace"],
            acked=set(case["checkpoint_acked"]),
        )
        result = sync_mod.sync_observations(
            case["observations"],
            checkpoint=checkpoint,
            consent=case["consent"],
            max_batch=case.get("max_batch", sync_mod.DEFAULT_MAX_BATCH),
        )
        expected = case["expected"]
        assert result.synced == tuple(expected["synced"]), case["case_id"]
        assert result.skipped == tuple(expected["skipped"]), case["case_id"]
        assert result.duplicates == tuple(expected["duplicates"]), case["case_id"]
        assert result.bounded is expected["bounded"], case["case_id"]
        assert result.contacted_projects == (), case["case_id"]

    doc = DOC_PATH.read_text(encoding="utf-8")
    assert "SyncCheckpoint" in doc
    assert "sync_observations()" in doc
    assert "FORBIDDEN_OPERATIONS" in doc
    assert "boinc-sync.json" in doc

    three_collections = THREE_COLLECTIONS_PATH.read_text(encoding="utf-8")
    for collection in ("user_data", "hardware_catalog", "software_catalog"):
        assert collection in three_collections


# ------------------------------------------------------------------ ST01 evidence structure


def test_acceptance_cases_and_evidence_record_outcomes_separately() -> None:
    fixture = _load_fixture()
    cases = fixture["acceptance_cases"]
    assert tuple(case["case_id"] for case in cases) == EXPECTED_CASE_IDS

    classifications = {case["classification"] for case in cases}
    assert classifications == ALLOWED_CLASSIFICATIONS

    for case in cases:
        for section in (
            "input_preconditions",
            "expected_outcome",
            "failure_state",
            "observed_outcome",
        ):
            assert isinstance(case[section], dict), f"{case['case_id']} missing {section}"
        assert case["input_preconditions"]["synthetic_only"] is True
        assert case["input_preconditions"]["live_operations"] is False
        assert case["observed_outcome"]["live_pass"] is False
        assert case["observed_outcome"]["not_a_live_pass"] is True
        assert case["observed_outcome"]["boinc_client_command_runs"] is False

    evidence = fixture["acceptance_evidence"]
    assert evidence["work_item"] == "UAD-E04-WP14-T02"
    assert evidence["issue"] == 375
    assert evidence["subtask"] == {"id": "UAD-E04-WP14-T02-ST01", "issue": 401}
    assert evidence["live_pass"] is False
    assert evidence["not_a_live_pass"] is True
    assert evidence["synthetic_replay_only"] is True
    assert evidence["boinc_client_command_runs"] is False
    assert evidence["telemetry_present"] is False
    assert evidence["credentials_present"] is False
    assert evidence["separate_compute_opt_in_required"] is True
    assert evidence["three_collections_separation"] == [
        "user_data",
        "hardware_catalog",
        "software_catalog",
    ]

    observations = evidence["case_observations"]
    assert len(observations) == len(cases)
    for case, obs in zip(cases, observations, strict=True):
        assert obs["case_id"] == case["case_id"]
        assert obs["classification"] == case["classification"]
        assert _resolve_ref(fixture, obs["input_preconditions_ref"]) == case["input_preconditions"]
        assert _resolve_ref(fixture, obs["expected_outcome_ref"]) == case["expected_outcome"]
        assert _resolve_ref(fixture, obs["failure_state_ref"]) == case["failure_state"]
        assert obs["observed_outcome"] == case["observed_outcome"]


# ------------------------------------------------------------------ positive cases


def test_sync_t02_001_duplicated_reply_idempotent_and_replay() -> None:
    fixture = _load_fixture()
    case = _case_by_id(fixture, "SYNC-T02-001-DUPLICATED-REPLY-IDEMPOTENT")
    pre = case["input_preconditions"]
    exp = case["expected_outcome"]
    fail = case["failure_state"]

    assert pre["target_schema"] == exp["target_schema"] == "user_data"
    assert all(obs["unverified"] is True for obs in pre["observations"])
    assert fail["expected_error"] is None
    assert fail["re_upload_allowed"] is False

    checkpoint = sync_mod.SyncCheckpoint(
        namespace=pre["namespace"],
        acked=set(pre["checkpoint_acked"]),
    )
    first = sync_mod.sync_observations(
        pre["observations"],
        checkpoint=checkpoint,
        consent=pre["consent"],
        max_batch=pre["max_batch"],
    )
    assert first.synced == tuple(exp["synced"])
    assert first.skipped == tuple(exp["skipped"])
    assert first.duplicates == tuple(exp["duplicates"])
    assert first.bounded is exp["bounded"]
    assert first.contacted_projects == tuple(exp["contacted_projects"])
    assert sorted(checkpoint.acked) == exp["checkpoint_acked_after"]

    replay = sync_mod.sync_observations(
        pre["observations"],
        checkpoint=checkpoint,
        consent=pre["consent"],
        max_batch=pre["max_batch"],
    )
    assert replay.synced == tuple(exp["replay_synced"])
    assert replay.duplicates == tuple(exp["replay_duplicates"])
    assert replay.contacted_projects == ()


def test_sync_t02_002_late_offline_data_across_checkpoint_restore() -> None:
    fixture = _load_fixture()
    case = _case_by_id(fixture, "SYNC-T02-002-LATE-OFFLINE-DATA-CHECKPOINT-REPLAY")
    pre = case["input_preconditions"]
    exp = case["expected_outcome"]
    fail = case["failure_state"]

    assert fail["expected_error"] is None
    assert fail["prior_acked_reupload"] is False

    checkpoint = sync_mod.SyncCheckpoint.restore(pre["checkpoint_snapshot"])
    assert checkpoint.namespace == pre["namespace"]
    assert sorted(checkpoint.acked) == pre["checkpoint_acked"]

    result = sync_mod.sync_observations(
        pre["observations"],
        checkpoint=checkpoint,
        consent=pre["consent"],
        max_batch=pre["max_batch"],
    )
    assert result.synced == tuple(exp["synced"])
    assert result.skipped == tuple(exp["skipped"])
    assert result.duplicates == tuple(exp["duplicates"])
    assert result.bounded is exp["bounded"]
    assert result.contacted_projects == tuple(exp["contacted_projects"])
    assert sorted(checkpoint.acked) == exp["checkpoint_acked_after"]

    snapshot = checkpoint.snapshot()
    assert snapshot == exp["restored_snapshot"]
    rehydrated = sync_mod.SyncCheckpoint.restore(snapshot)
    assert rehydrated.namespace == exp["restored_snapshot"]["namespace"]
    assert sorted(rehydrated.acked) == exp["restored_snapshot"]["acked"]


# ------------------------------------------------------------------ negative & boundary cases


def test_sync_t02_003_opt_out_before_upload_skipped_and_never_acked() -> None:
    fixture = _load_fixture()
    case = _case_by_id(fixture, "SYNC-T02-003-OPT-OUT-BEFORE-UPLOAD-REFUSED")
    pre = case["input_preconditions"]
    exp = case["expected_outcome"]
    fail = case["failure_state"]

    assert fail["disposition"] == "opt_out_before_upload_skipped"
    assert fail["upload_refused"] is True

    checkpoint = sync_mod.SyncCheckpoint(
        namespace=pre["namespace"],
        acked=set(pre["checkpoint_acked"]),
    )
    result = sync_mod.sync_observations(
        pre["observations"],
        checkpoint=checkpoint,
        consent=pre["consent"],
        max_batch=pre["max_batch"],
    )
    assert result.synced == tuple(exp["synced"])
    assert result.skipped == tuple(exp["skipped"])
    assert result.duplicates == tuple(exp["duplicates"])
    assert result.bounded is exp["bounded"]
    assert result.contacted_projects == tuple(exp["contacted_projects"])
    assert sorted(checkpoint.acked) == exp["checkpoint_acked_after"]

    for refused_id in fail["acked_must_not_contain"]:
        assert not checkpoint.contains(refused_id)


def test_sync_t02_004_bounded_batch_ceiling_exact_overflow_drain_and_zero() -> None:
    fixture = _load_fixture()
    case = _case_by_id(fixture, "SYNC-T02-004-BOUNDED-BATCH-CEILING-AND-EXACT-BOUNDARY")
    pre = case["input_preconditions"]
    exp = case["expected_outcome"]
    fail = case["failure_state"]

    assert fail["disposition"] == "bounded_deferred_to_next_pass"

    # 1. Exact fit: len(observations) == max_batch -> bounded is False
    exact_cp = sync_mod.SyncCheckpoint(namespace=pre["namespace"])
    exact_res = sync_mod.sync_observations(
        pre["exact_observations"],
        checkpoint=exact_cp,
        consent=pre["consent"],
        max_batch=pre["max_batch"],
    )
    exact_exp = exp["exact_fit"]
    assert exact_res.synced == tuple(exact_exp["synced"])
    assert exact_res.skipped == tuple(exact_exp["skipped"])
    assert exact_res.duplicates == tuple(exact_exp["duplicates"])
    assert exact_res.bounded is exact_exp["bounded"]
    assert exact_res.contacted_projects == tuple(exact_exp["contacted_projects"])

    # 2. Overflow: len(observations) > max_batch -> truncates with bounded=True
    overflow_cp = sync_mod.SyncCheckpoint(namespace=pre["namespace"])
    overflow_res = sync_mod.sync_observations(
        pre["observations"],
        checkpoint=overflow_cp,
        consent=pre["consent"],
        max_batch=pre["max_batch"],
    )
    overflow_exp = exp["overflow_pass"]
    assert overflow_res.synced == tuple(overflow_exp["synced"])
    assert overflow_res.skipped == tuple(overflow_exp["skipped"])
    assert overflow_res.duplicates == tuple(overflow_exp["duplicates"])
    assert overflow_res.bounded is overflow_exp["bounded"]
    assert overflow_res.contacted_projects == tuple(overflow_exp["contacted_projects"])
    assert sorted(overflow_cp.acked) == overflow_exp["checkpoint_acked_after"]

    # 3. Drain deferred items on next pass
    deferred_obs = [
        obs for obs in pre["observations"] if obs["observation_id"] in fail["deferred_observations"]
    ]
    drain_res = sync_mod.sync_observations(
        deferred_obs,
        checkpoint=overflow_cp,
        consent=pre["consent"],
        max_batch=pre["max_batch"],
    )
    drain_exp = exp["deferred_drain_pass"]
    assert drain_res.synced == tuple(drain_exp["synced"])
    assert drain_res.skipped == tuple(drain_exp["skipped"])
    assert drain_res.duplicates == tuple(drain_exp["duplicates"])
    assert drain_res.bounded is drain_exp["bounded"]
    assert sorted(overflow_cp.acked) == drain_exp["checkpoint_acked_after"]

    # 4. Zero ceiling: truncates immediately with bounded=True and zero ACKs
    zero_cp = sync_mod.SyncCheckpoint(namespace=pre["namespace"])
    zero_res = sync_mod.sync_observations(
        pre["observations"],
        checkpoint=zero_cp,
        consent=pre["consent"],
        max_batch=pre["zero_max_batch"],
    )
    zero_exp = exp["zero_ceiling_pass"]
    assert zero_res.synced == tuple(zero_exp["synced"])
    assert zero_res.skipped == tuple(zero_exp["skipped"])
    assert zero_res.duplicates == tuple(zero_exp["duplicates"])
    assert zero_res.bounded is zero_exp["bounded"]
    assert sorted(zero_cp.acked) == zero_exp["checkpoint_acked_after"]


def test_sync_t02_005_namespace_isolation_and_snapshot_restore() -> None:
    fixture = _load_fixture()
    case = _case_by_id(fixture, "SYNC-T02-005-NAMESPACE-ISOLATION-AND-SNAPSHOT-RESTORE")
    pre = case["input_preconditions"]
    exp = case["expected_outcome"]
    fail = case["failure_state"]

    assert fail["disposition"] == "namespace_checkpoint_isolated"
    assert fail["cross_namespace_bleed"] is False

    primary_cp = sync_mod.SyncCheckpoint(namespace=pre["primary_namespace"])
    secondary_cp = sync_mod.SyncCheckpoint(namespace=pre["secondary_namespace"])

    primary_first = sync_mod.sync_observations(
        pre["observations"],
        checkpoint=primary_cp,
        consent=pre["consent"],
    )
    assert primary_first.synced == tuple(exp["primary_first_pass"]["synced"])
    assert primary_first.duplicates == tuple(exp["primary_first_pass"]["duplicates"])
    assert primary_first.bounded is exp["primary_first_pass"]["bounded"]

    # Same observation_id in another namespace is NOT suppressed by primary_cp.
    assert not secondary_cp.contains(pre["observations"][0]["observation_id"])
    secondary_first = sync_mod.sync_observations(
        pre["observations"],
        checkpoint=secondary_cp,
        consent=pre["consent"],
    )
    assert secondary_first.synced == tuple(exp["secondary_first_pass"]["synced"])
    assert secondary_first.duplicates == tuple(exp["secondary_first_pass"]["duplicates"])
    assert secondary_first.bounded is exp["secondary_first_pass"]["bounded"]

    # Snapshot/restore preserves each namespace independently.
    restored_primary = sync_mod.SyncCheckpoint.restore(primary_cp.snapshot())
    assert restored_primary.namespace == exp["primary_restored_replay"]["namespace"]
    assert sorted(restored_primary.acked) == exp["primary_restored_replay"]["acked"]

    replay_primary = sync_mod.sync_observations(
        pre["observations"],
        checkpoint=restored_primary,
        consent=pre["consent"],
    )
    assert replay_primary.synced == tuple(exp["primary_restored_replay"]["synced"])
    assert replay_primary.duplicates == tuple(exp["primary_restored_replay"]["duplicates"])
    assert secondary_cp.snapshot() == exp["secondary_snapshot"]


def test_sync_t02_006_forbidden_boinc_operations_and_compute_opt_in_gate() -> None:
    fixture = _load_fixture()
    case = _case_by_id(
        fixture, "SYNC-T02-006-FORBIDDEN-BOINC-OPERATIONS-AND-COMPUTE-OPT-IN-GATE"
    )
    pre = case["input_preconditions"]
    exp = case["expected_outcome"]
    fail = case["failure_state"]

    assert set(pre["requested_forbidden_operations"]) == sync_mod.FORBIDDEN_OPERATIONS
    assert pre["compute_opt_in_granted"] is False
    assert exp["compute_participation_allowed"] is False
    assert pre["target_schema"] == exp["target_schema"] == "user_data"
    assert pre["forbidden_catalog_targets"] == ["hardware_catalog", "software_catalog"]
    assert fail["not_a_live_pass"] is True

    checkpoint = sync_mod.SyncCheckpoint(namespace="boinc")
    result = sync_mod.sync_observations(
        pre["observations"],
        checkpoint=checkpoint,
        consent=pre["consent"],
    )
    assert result.synced == tuple(exp["synced"])
    assert result.contacted_projects == tuple(exp["contacted_projects"]) == ()
    assert exp["forbidden_operations_invoked"] == []
    assert exp["catalog_exports_emitted"] == 0

    for forbidden_op in sync_mod.FORBIDDEN_OPERATIONS:
        assert not hasattr(sync_mod, forbidden_op)


def test_sync_t02_007_malformed_observation_missing_id_rejected() -> None:
    fixture = _load_fixture()
    case = _case_by_id(fixture, "SYNC-T02-007-MALFORMED-OBSERVATION-MISSING-ID-REJECTED")
    pre = case["input_preconditions"]
    exp = case["expected_outcome"]
    fail = case["failure_state"]

    assert exp["fabricated_ids_allowed"] is False
    assert fail["expected_error"] == "KeyError"
    assert fail["disposition"] == "rejected_missing_observation_id"
    assert fail["not_a_live_pass"] is True

    checkpoint_missing = sync_mod.SyncCheckpoint(
        namespace=pre["namespace"],
        acked=set(pre["checkpoint_acked"]),
    )
    with pytest.raises(KeyError, match="observation_id"):
        sync_mod.sync_observations(
            pre["missing_id_observations"],
            checkpoint=checkpoint_missing,
            consent=pre["consent"],
        )
    assert sorted(checkpoint_missing.acked) == exp["checkpoint_acked_after"]

    checkpoint_non_dict = sync_mod.SyncCheckpoint(
        namespace=pre["namespace"],
        acked=set(pre["checkpoint_acked"]),
    )
    with pytest.raises(TypeError):
        sync_mod.sync_observations(
            pre["non_dict_observations"],
            checkpoint=checkpoint_non_dict,
            consent=pre["consent"],
        )
    assert sorted(checkpoint_non_dict.acked) == exp["checkpoint_acked_after"]
