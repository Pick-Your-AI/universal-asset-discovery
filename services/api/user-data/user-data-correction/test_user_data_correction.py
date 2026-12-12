"""Tests for the authorized user_data correction contract (UAD-E07-WP16-T01).

Flat layout: no __init__.py anywhere under services/api/user-data/. The module
is imported flat by inserting its directory into sys.path. Standard library
only; Python 3.12+.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

REPO_ROOT = HERE.parents[3]  # services/api/user-data/user-data-correction -> repo root
assert (REPO_ROOT / "services" / "api" / "user-data").is_dir(), "repo root resolution is off"

from user_data_correction import CorrectionStore  # noqa: E402

FIXTURE_PATH = (
    REPO_ROOT / "tests" / "fixtures" / "uad" / "tenant-device" / "user-data-correction.json"
)


def test_fixture_cases_replay() -> None:
    fixture = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
    assert fixture["collection"] == "user_data"
    assert fixture["synthetic_only"] is True

    for case in fixture["cases"]:
        case_id = case["name"]
        store = CorrectionStore()
        for position, operation in enumerate(case["ops"]):
            result = store.apply(operation)
            expect = case["expects"][position]
            assert result["disposition"] == expect["disposition"], f"{case_id} op[{position}]"
            assert result["reason"] == expect.get("reason", "ok"), f"{case_id} op[{position}]"
            if result["disposition"] == "refused":
                continue
            if "new_version" in expect:
                assert result["correction"]["new_version"] == expect["new_version"], case_id
            if "corrected_value" in expect:
                assert result["correction"]["corrected_value"] == expect["corrected_value"], case_id
            if "rollback_of" in expect:
                assert result["correction"]["rollback_of"] == expect["rollback_of"], case_id
            if "value" in expect and "record" in result:
                assert result["record"]["value"] == expect["value"], case_id
            if "version" in expect and "record" in result:
                assert result["record"]["version"] == expect["version"], case_id
        if "final" in case:
            observation_id = None
            for op in reversed(case["ops"]):
                if op.get("observation_id") is not None:
                    observation_id = str(op["observation_id"])
                    break
            if observation_id is None and case["ops"]:
                seed = case["ops"][0].get("observation") or {}
                observation_id = str(seed.get("observation_id") or "")
            assert isinstance(observation_id, str) and observation_id, case_id
            record = store.observations[observation_id]
            assert record["value"] == case["final"]["value"], case_id
            assert record["version"] == case["final"]["version"], case_id


def test_original_observation_is_never_overwritten() -> None:
    store = CorrectionStore()
    store.apply({"operation": "seed_observation", "observation": {
        "observation_id": "obs-imm-1", "tenant_id": "tenant-a", "device_uuid": "dev-a",
        "subject": "os_name", "value": "Original", "observed_at": "2026-01-01T00:00:00Z",
    }})
    original = dict(store.observations["obs-imm-1"])
    store.apply({
        "operation": "correct_observation",
        "claim": {"tenant_id": "tenant-a", "role": "owner"},
        "observation_id": "obs-imm-1", "correction_id": "corr-imm-1", "field": "value",
        "corrected_value": "Corrected", "base_version": 1, "actor": "owner-a",
        "reason": "fix", "evidence": [{"source_id": "synthetic:ticket", "recorded_at": "2026-01-05T00:00:00Z"}],
        "corrected_at": "2026-01-05T00:00:00Z",
    })
    # The observation record now holds the corrected value (current view),
    # while the correction entry preserves the original as previous_value.
    correction = store.corrections["corr-imm-1"]
    assert correction["previous_value"] == "Original"
    assert correction["corrected_value"] == "Corrected"
    # The original seeding metadata is retained on the record.
    assert store.observations["obs-imm-1"]["observed_at"] == original["observed_at"]
    assert store.observations["obs-imm-1"]["device_uuid"] == "dev-a"


def test_cross_tenant_and_unknown_give_identical_refusals() -> None:
    store = CorrectionStore()
    store.apply({"operation": "seed_observation", "observation": {
        "observation_id": "obs-x-1", "tenant_id": "tenant-a", "device_uuid": "dev-a",
        "subject": "os_name", "value": "X", "observed_at": "2026-01-01T00:00:00Z",
    }})
    cross = store.apply({
        "operation": "correct_observation",
        "claim": {"tenant_id": "tenant-b", "role": "owner"},
        "observation_id": "obs-x-1", "correction_id": "corr-x-1", "field": "value",
        "corrected_value": "Y", "base_version": 1, "actor": "owner-b", "reason": "wanted",
        "evidence": [{"source_id": "synthetic:ticket", "recorded_at": "2026-01-05T00:00:00Z"}],
        "corrected_at": "2026-01-05T00:00:00Z",
    })
    unknown = store.apply({
        "operation": "view_observation",
        "claim": {"tenant_id": "tenant-a", "role": "owner"},
        "observation_id": "obs-x-ghost",
    })
    assert cross == {"disposition": "refused", "reason": "cross_tenant_or_unknown"}
    assert unknown == {"disposition": "refused", "reason": "cross_tenant_or_unknown"}


def test_concurrent_corrections_never_overwrite() -> None:
    store = CorrectionStore()
    store.apply({"operation": "seed_observation", "observation": {
        "observation_id": "obs-c-1", "tenant_id": "tenant-a", "device_uuid": "dev-a",
        "subject": "os_name", "value": "V1", "observed_at": "2026-01-01T00:00:00Z",
    }})
    base = {
        "operation": "correct_observation",
        "claim": {"tenant_id": "tenant-a", "role": "operator"},
        "observation_id": "obs-c-1", "field": "value", "corrected_value": "V2",
        "base_version": 1, "actor": "op-a", "reason": "first",
        "evidence": [{"source_id": "synthetic:ticket", "recorded_at": "2026-01-05T00:00:00Z"}],
        "corrected_at": "2026-01-05T00:00:00Z",
    }
    first = store.apply({**base, "correction_id": "corr-c-1a"})
    second = store.apply({**base, "correction_id": "corr-c-1b", "actor": "op-b"})
    assert first["disposition"] == "accepted"
    assert second["disposition"] == "refused"
    assert second["reason"] == "stale_version"
    assert store.observations["obs-c-1"]["value"] == "V2"


def _rollback_store() -> tuple[CorrectionStore, dict]:
    store = CorrectionStore()
    store.apply({"operation": "seed_observation", "observation": {
        "observation_id": "obs-r-1", "tenant_id": "tenant-a", "device_uuid": "dev-a",
        "subject": "os_name", "value": "orig", "observed_at": "2026-01-01T00:00:00Z",
    }})
    base = {
        "operation": "correct_observation",
        "claim": {"tenant_id": "tenant-a", "role": "owner"},
        "observation_id": "obs-r-1", "field": "value", "actor": "owner-a",
        "reason": "fix",
        "evidence": [{"source_id": "synthetic:ticket", "recorded_at": "2026-01-05T00:00:00Z"}],
        "corrected_at": "2026-01-05T00:00:00Z",
    }
    rollback = {
        "operation": "rollback_correction",
        "claim": {"tenant_id": "tenant-a", "role": "owner"},
        "actor": "owner-a", "reason": "undo", "rolled_back_at": "2026-01-07T00:00:00Z",
    }
    assert store.apply({**base, "correction_id": "corr-r-1", "corrected_value": "A",
                        "base_version": 1})["disposition"] == "accepted"
    return store, {"base": base, "rollback": rollback}


def test_rollback_of_superseded_correction_is_refused() -> None:
    store, ops = _rollback_store()
    second = store.apply({**ops["base"], "correction_id": "corr-r-2", "corrected_value": "B",
                          "base_version": 2, "corrected_at": "2026-01-06T00:00:00Z"})
    assert second["disposition"] == "accepted"
    stale = store.apply({**ops["rollback"], "correction_id": "corr-r-1"})
    assert stale == {"disposition": "refused", "reason": "stale_version"}
    # The later correction is not silently discarded.
    assert store.observations["obs-r-1"]["value"] == "B"
    assert store.observations["obs-r-1"]["version"] == 3
    # Rolling back the current correction still works.
    latest = store.apply({**ops["rollback"], "correction_id": "corr-r-2"})
    assert latest["disposition"] == "accepted"
    assert store.observations["obs-r-1"]["value"] == "A"


def test_rollback_of_older_correction_after_newer_was_rolled_back_is_refused() -> None:
    store, ops = _rollback_store()
    obs = store.observations["obs-r-1"]
    c2 = store.apply({**ops["base"], "correction_id": "corr-r-2", "corrected_value": "B",
                      "base_version": 2, "corrected_at": "2026-01-06T00:00:00Z"})
    assert c2["correction"]["new_version"] == 3
    assert store.apply({**ops["rollback"], "correction_id": "corr-r-1"}) == {
        "disposition": "refused", "reason": "stale_version"}
    rb2 = store.apply({**ops["rollback"], "correction_id": "corr-r-2", "rollback_id": "rb-2"})
    assert rb2["disposition"] == "accepted"
    assert rb2["correction"]["new_version"] == 4
    assert (obs["value"], obs["version"]) == ("A", 4)
    # The version only ever grows, so it can never equal an older correction's
    # new_version again: rolling back corr-r-1 must still be refused.
    again = store.apply({**ops["rollback"], "correction_id": "corr-r-1", "rollback_id": "rb-1"})
    assert again == {"disposition": "refused", "reason": "stale_version"}
    assert (obs["value"], obs["version"]) == ("A", 4)
    assert "rb-1" not in store.corrections


def test_correction_cannot_be_rolled_back_twice() -> None:
    store, ops = _rollback_store()
    first = store.apply({**ops["rollback"], "correction_id": "corr-r-1", "rollback_id": "rb-1"})
    assert first["disposition"] == "accepted"
    again = store.apply({**ops["rollback"], "correction_id": "corr-r-1", "rollback_id": "rb-2"})
    assert again == {"disposition": "refused", "reason": "already_rolled_back"}
    assert store.observations["obs-r-1"]["value"] == "orig"
    assert store.observations["obs-r-1"]["version"] == 3
    assert "rb-2" not in store.corrections


def test_shared_catalog_records_are_never_touched() -> None:
    store = CorrectionStore()
    for op_type in ("correct_catalog_record", "mutate_hardware_catalog", "delete_software_release"):
        result = store.apply({
            "operation": op_type,
            "claim": {"tenant_id": "tenant-a", "role": "owner"},
        })
        assert result["disposition"] == "refused"
        assert result["reason"] == "unknown_operation"
    assert store.observations == {}
    assert store.corrections == {}


def test_flat_layout_has_no_init_files() -> None:
    # The convention forbids __init__.py under services/api/user-data/ only;
    # services/api/__init__.py pre-exists in the repo and is out of scope.
    assert not (HERE / "__init__.py").exists()
    assert not (HERE.parent / "__init__.py").exists()
    for child in HERE.parent.iterdir():
        if child.is_dir() and child.name != "user-data-correction":
            assert not (child / "__init__.py").exists(), child.name
