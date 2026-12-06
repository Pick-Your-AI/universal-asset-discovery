"""Offline tests for the BOINC UAD-store synchronization contract (#374)."""

from __future__ import annotations

import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

from boinc_sync import (  # noqa: E402
    DEFAULT_MAX_BATCH,
    DEFAULT_NAMESPACE,
    FORBIDDEN_OPERATIONS,
    SyncCheckpoint,
    sync_observations,
)

REPO_ROOT = Path(__file__).resolve().parents[3]
FIXTURE_PATH = REPO_ROOT / "tests" / "fixtures" / "planning" / "e04" / "boinc-sync.json"


def _load_fixture() -> dict:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def test_fixture_metadata_matches_contract() -> None:
    fixture = _load_fixture()
    assert fixture["contract_version"] == "1.0.0"
    assert fixture["source"] == "boinc"
    assert fixture["namespace"] == DEFAULT_NAMESPACE
    assert fixture["default_max_batch"] == DEFAULT_MAX_BATCH
    assert FORBIDDEN_OPERATIONS == set(fixture["forbidden_operations"])


def test_each_fixture_case() -> None:
    fixture = _load_fixture()
    for case in fixture["cases"]:
        checkpoint = SyncCheckpoint(namespace="boinc", acked=set(case["checkpoint_acked"]))
        result = sync_observations(
            case["observations"],
            checkpoint=checkpoint,
            consent=case["consent"],
            max_batch=case.get("max_batch", DEFAULT_MAX_BATCH),
        )
        expected = case["expected"]
        assert result.synced == tuple(expected["synced"]), case["case_id"]
        assert result.skipped == tuple(expected["skipped"]), case["case_id"]
        assert result.duplicates == tuple(expected["duplicates"]), case["case_id"]
        assert result.bounded is expected["bounded"], case["case_id"]


def test_replay_is_idempotent() -> None:
    checkpoint = SyncCheckpoint(namespace="boinc")
    observations = [{"observation_id": "obs-1"}]
    consent = {"obs-1": True}

    first = sync_observations(observations, checkpoint=checkpoint, consent=consent)
    assert first.synced == ("obs-1",)

    second = sync_observations(observations, checkpoint=checkpoint, consent=consent)
    assert second.synced == ()
    assert second.duplicates == ("obs-1",)


def test_checkpoint_snapshot_restore_roundtrip() -> None:
    checkpoint = SyncCheckpoint(namespace="boinc", acked={"obs-1", "obs-2"})
    restored = SyncCheckpoint.restore(checkpoint.snapshot())
    assert restored.namespace == "boinc"
    assert restored.acked == {"obs-1", "obs-2"}


def test_no_project_contact_or_client_state_sync() -> None:
    checkpoint = SyncCheckpoint()
    result = sync_observations(
        [{"observation_id": "obs-1"}], checkpoint=checkpoint, consent={"obs-1": True}
    )
    assert result.contacted_projects == ()
    assert "contact_project" in FORBIDDEN_OPERATIONS
    assert "sync_client_state" in FORBIDDEN_OPERATIONS
