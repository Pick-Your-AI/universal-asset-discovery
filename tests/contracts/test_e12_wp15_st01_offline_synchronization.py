"""Offline contract tests for UAD-E12-WP15-T01-ST01 (#931).

Exercises every synthetic case and negative control at
``tests/fixtures/uad/e12/sync/offline/`` against the parent T01 module
(``services/ingest/sync/offline/offline_sync.py``). Covers offline restart,
wall-clock jump preservation, capacity exhaustion (max_records and
max_spool_bytes), revoked upload policies (discard and block), idempotent
reconnect drain, and encrypted-at-rest negative controls.

Python 3.12+ stdlib only, 100% offline, synthetic data only.
"""
from __future__ import annotations

import base64
import copy
import importlib.util
import json
from pathlib import Path
import sys

import pytest

ROOT = Path(__file__).resolve().parents[2]
FIXTURE_DIR = ROOT / "tests" / "fixtures" / "uad" / "e12" / "sync" / "offline"
CASES_PATH = FIXTURE_DIR / "cases.json"
CONTROLS_PATH = FIXTURE_DIR / "negative-controls.json"
README_PATH = FIXTURE_DIR / "README.md"
OFFLINE_SYNC_PATH = ROOT / "services" / "ingest" / "sync" / "offline" / "offline_sync.py"
CONTRACT_DOC_PATH = ROOT / "docs" / "architecture" / "contracts" / "e12-15-sync-offline.md"


def _load_module(path: Path, name: str):
    """Load a module via spec_from_file_location with sys.modules registered first."""
    if name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


offline_sync = _load_module(OFFLINE_SYNC_PATH, "e12_wp15_st01_offline_sync")

CASES_DATA = json.loads(CASES_PATH.read_text(encoding="utf-8"))
CONTROLS_DATA = json.loads(CONTROLS_PATH.read_text(encoding="utf-8"))
SYNTHETIC_OBS = CASES_DATA["synthetic_observations"]
CASES = CASES_DATA["cases"]
CONTROLS = CONTROLS_DATA["controls"]


def _make_spool(policy: dict) -> offline_sync.OfflineSpool:
    return offline_sync.OfflineSpool(
        max_records=policy["max_records"],
        max_spool_bytes=policy["max_spool_bytes"],
        revocation_action=policy["revocation_action"],
    )


def _make_server(initial_held: dict[tuple[str, ...], str] | None = None):
    held: dict[tuple[str, ...], str] = dict(initial_held or {})
    uploaded_envelopes: list[dict] = []

    def upload(envelope: dict) -> str:
        uploaded_envelopes.append(envelope)
        key = offline_sync.spool_idempotency_key(envelope)
        held[key] = envelope.get("payload_digest", "")
        return "ack"

    def server_has(key: tuple[str, ...], digest: str) -> bool:
        return held.get(key) == digest

    return upload, server_has, held, uploaded_envelopes


def test_fixture_layout_and_synthetic_labeling() -> None:
    assert FIXTURE_DIR.is_dir()
    assert CASES_PATH.is_file()
    assert CONTROLS_PATH.is_file()
    assert README_PATH.is_file()
    assert CONTRACT_DOC_PATH.is_file()
    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()
    assert not (FIXTURE_DIR / "__init__.py").exists()

    for data in (CASES_DATA, CONTROLS_DATA):
        offline_sync.check_fixture_metadata(data)
        assert data["issue"] == 931
        assert data["work_item"] == "UAD-E12-WP15-T01-ST01"
        assert data["parent_work_item"] == "UAD-E12-WP15-T01"
        assert data["synthetic"] is True
        assert data["synthetic_only"] is True
        assert data["contains_real_pii_or_serials"] is False

    assert set(CASES_DATA["bounds"]["revocation_policies"]) == offline_sync.REVOCATION_ACTIONS

    required_categories = {
        "offline_restart",
        "clock_jump",
        "capacity_exhaustion",
        "revoked_upload",
        "idempotent_drain",
    }
    assert required_categories <= {case["category"] for case in CASES}
    assert all(case.get("synthetic") is True for case in CASES)
    assert all(ctrl.get("synthetic") is True for ctrl in CONTROLS)
    assert len({case["case_id"] for case in CASES}) == len(CASES)
    assert len({ctrl["control_id"] for ctrl in CONTROLS}) == len(CONTROLS)


def test_contract_doc_matches_module_policies() -> None:
    doc = CONTRACT_DOC_PATH.read_text(encoding="utf-8")
    for action in offline_sync.REVOCATION_ACTIONS:
        assert action in doc
    assert "spool_full" in doc
    assert "device_uuid" in doc
    assert "observed_at" in doc
    assert "sequence" in doc


@pytest.mark.parametrize("case", CASES, ids=[c["case_id"] for c in CASES])
def test_offline_sync_fixture_cases(case: dict) -> None:
    operation = case["operation"]
    expected = case["expected"]
    spool = _make_spool(case["policy"])

    if operation == "offline_restart_snapshot_continue":
        for idx in case["pre_restart_indices"]:
            res = spool.write(SYNTHETIC_OBS[idx])
            assert res.disposition == "spooled"
        snap = spool.snapshot()
        assert snap["policy_version"] == expected["snapshot_policy_version"]
        assert snap["next_sequence"] == expected["snapshot_next_sequence"]

        restarted = _make_spool(case["policy"])
        restarted.restore(snap)
        assert [rec.sequence for rec in restarted.pending()] == expected["pending_sequences_after_restore"]

        for idx in case["post_restart_indices"]:
            res = restarted.write(SYNTHETIC_OBS[idx])
            assert res.disposition == "spooled"
        assert [rec.sequence for rec in restarted.pending()] == expected["pending_sequences_after_post_write"]

        upload, server_has, _, envelopes = _make_server()
        drained = restarted.drain(upload, server_has=server_has)
        assert list(drained.uploaded) == expected["uploaded_sequences"]
        assert list(drained.remaining) == expected["remaining_sequences"]
        assert drained.failure is None
        assert [env["device_uuid"] for env in envelopes] == expected["expected_device_uuids"]
        assert [env["observed_at"] for env in envelopes] == expected["expected_observed_at"]

    elif operation == "offline_restart_partial_drain":
        for idx in case["observation_indices"]:
            assert spool.write(SYNTHETIC_OBS[idx]).disposition == "spooled"

        held: dict[tuple[str, ...], str] = {}

        def partial_upload(envelope: dict) -> str:
            if envelope["observation_id"] == case["fail_on_observation_id"]:
                return case["failure_response"]
            held[offline_sync.spool_idempotency_key(envelope)] = envelope["payload_digest"]
            return "ack"

        first = spool.drain(partial_upload, server_has=lambda k, d: held.get(k) == d)
        assert list(first.uploaded) == expected["first_drain_uploaded"]
        assert list(first.remaining) == expected["first_drain_remaining"]
        assert first.failure == expected["first_drain_failure"]

        snap = spool.snapshot()
        assert snap["next_sequence"] == expected["snapshot_next_sequence_after_partial"]

        restarted = _make_spool(case["policy"])
        restarted.restore(snap)
        upload, server_has, held_after, _ = _make_server(held)
        second = restarted.drain(upload, server_has=server_has)
        assert list(second.uploaded) == expected["second_drain_uploaded"]
        assert list(second.remaining) == expected["second_drain_remaining"]
        assert second.failure is None
        assert len(held_after) == expected["server_held_count"]

    elif operation == "offline_restart_with_revocation":
        for idx in case["observation_indices"]:
            assert spool.write(SYNTHETIC_OBS[idx]).disposition == "spooled"
        spool.revoke(case["revoked_device_uuid"])
        snap = spool.snapshot()

        restarted = _make_spool(case["policy"])
        restarted.restore(snap)
        assert [rec.revoked for rec in restarted.pending()] == expected["restored_revoked_flags"]

        upload, server_has, _, _ = _make_server()
        drained = restarted.drain(upload, server_has=server_has)
        assert list(drained.uploaded) == expected["uploaded_sequences"]
        assert list(drained.blocked_revoked) == expected["blocked_revoked_sequences"]
        assert list(drained.remaining) == expected["remaining_sequences"]

    elif operation == "clock_jump_preservation":
        for obs in case["observations"]:
            assert spool.write(obs).disposition == "spooled"

        snap = spool.snapshot()
        restarted = _make_spool(case["policy"])
        restarted.restore(snap)
        assert [rec.sequence for rec in restarted.pending()] == expected["sequences"]

        upload, server_has, _, envelopes = _make_server()
        drained = restarted.drain(upload, server_has=server_has)
        assert list(drained.uploaded) == expected["sequences"]
        assert list(drained.remaining) == expected["remaining_sequences"]
        assert [env["observation_id"] for env in envelopes] == expected["uploaded_observation_ids"]
        assert [env["observed_at"] for env in envelopes] == expected["uploaded_observed_at"]

    elif operation == "capacity_max_records":
        written_seqs = [spool.write(SYNTHETIC_OBS[idx]).sequence for idx in case["fill_indices"]]
        assert written_seqs == expected["filled_sequences"]

        with pytest.raises(offline_sync.SpoolFullError) as exc_info:
            spool.write(SYNTHETIC_OBS[case["overflow_index"]])
        assert exc_info.value.disposition == expected["overflow_disposition"]
        assert exc_info.value.audit_reason == expected["overflow_audit_reason"]
        assert [rec.sequence for rec in spool.pending()] == expected["pending_after_overflow"]

        upload, server_has, _, _ = _make_server()
        drained = spool.drain(upload, server_has=server_has)
        assert drained.remaining == ()

        post_res = spool.write(SYNTHETIC_OBS[case["overflow_index"]])
        assert post_res.disposition == expected["post_drain_write_disposition"]
        assert post_res.sequence == expected["post_drain_write_sequence"]

    elif operation == "capacity_max_bytes":
        fit_res = spool.write(case["fitting_observation"])
        assert fit_res.sequence == expected["fitting_sequence"]

        with pytest.raises(offline_sync.SpoolFullError) as exc_info:
            spool.write(case["overflow_observation"])
        assert exc_info.value.disposition == expected["overflow_disposition"]
        assert exc_info.value.audit_reason == expected["overflow_audit_reason"]
        assert [rec.observation_id for rec in spool.pending()] == expected["pending_observation_ids"]

    elif operation == "revoked_upload_policy":
        for idx in case["observation_indices"]:
            assert spool.write(SYNTHETIC_OBS[idx]).disposition == "spooled"
        spool.revoke(case["revoked_device_uuid"])

        upload, server_has, _, envelopes = _make_server()
        drained = spool.drain(upload, server_has=server_has)
        assert list(drained.uploaded) == expected["uploaded_sequences"]
        assert list(drained.discarded_revoked) == expected["discarded_revoked"]
        assert list(drained.blocked_revoked) == expected["blocked_revoked"]
        assert list(drained.remaining) == expected["remaining_sequences"]
        assert [env["observation_id"] for env in envelopes] == expected["uploaded_observation_ids"]

    elif operation == "idempotent_replay":
        initial_obs = SYNTHETIC_OBS[case["initial_observation_index"]]
        assert spool.write(initial_obs).disposition == "spooled"
        upload, server_has, held, envelopes = _make_server()

        first = spool.drain(upload, server_has=server_has)
        assert list(first.uploaded) == expected["first_drain_uploaded"]

        assert spool.write(initial_obs).disposition == "spooled"
        replay = spool.drain(upload, server_has=server_has)
        assert list(replay.skipped_idempotent) == expected["replay_skipped_idempotent"]
        assert list(replay.uploaded) == expected["replay_uploaded"]

        assert spool.write(case["updated_digest_observation"]).disposition == "spooled"
        updated = spool.drain(upload, server_has=server_has)
        assert list(updated.uploaded) == expected["updated_drain_uploaded"]
        assert list(updated.remaining) == expected["final_remaining"]
        assert len(envelopes) == expected["total_upload_calls"]
        assert len(held) == 1

    else:
        pytest.fail(f"Unhandled case operation: {operation!r}")


@pytest.mark.parametrize("control", CONTROLS, ids=[c["control_id"] for c in CONTROLS])
def test_offline_sync_negative_controls(control: dict) -> None:
    operation = control["operation"]
    expected = control["expected"]

    if operation == "invalid_revocation_action":
        for bad_action in control["bad_actions"]:
            with pytest.raises(offline_sync.SpoolError) as exc_info:
                offline_sync.OfflineSpool(
                    max_records=3,
                    max_spool_bytes=262144,
                    revocation_action=bad_action,
                )
            assert exc_info.value.disposition == expected["disposition"]
            assert exc_info.value.audit_reason == expected["audit_reason"]

    elif operation == "reject_missing_or_empty_fields":
        spool = offline_sync.OfflineSpool(
            max_records=3,
            max_spool_bytes=262144,
            revocation_action="discard",
        )
        for key in control["required_keys"]:
            missing_obs = copy.deepcopy(control["base_observation"])
            missing_obs.pop(key)
            res_missing = spool.write(missing_obs)
            assert res_missing.disposition == expected["disposition"]
            assert res_missing.reason == f"{expected['reason_prefix']}{key}"
            assert res_missing.sequence is expected["sequence"]

            for empty_val in (None, ""):
                empty_obs = copy.deepcopy(control["base_observation"])
                empty_obs[key] = empty_val
                res_empty = spool.write(empty_obs)
                assert res_empty.disposition == expected["disposition"]
                assert res_empty.reason == f"{expected['reason_prefix']}{key}"
                assert res_empty.sequence is expected["sequence"]

        assert len(spool.pending()) == expected["pending_count_after"]
        assert spool.snapshot()["next_sequence"] == expected["next_sequence_after"]

    elif operation == "capacity_exhaustion_no_eviction":
        obs = control["observations"]
        rec_spool = offline_sync.OfflineSpool(
            max_records=control["record_cap"],
            max_spool_bytes=262144,
            revocation_action="discard",
        )
        for item in obs[: control["record_cap"]]:
            assert rec_spool.write(item).disposition == "spooled"
        seq_before = rec_spool.snapshot()["next_sequence"]
        with pytest.raises(offline_sync.SpoolFullError) as rec_err:
            rec_spool.write(obs[2])
        assert rec_err.value.disposition == expected["disposition"]
        assert rec_err.value.audit_reason == expected["audit_reason"]
        assert [r.observation_id for r in rec_spool.pending()] == expected["preserved_ids_record_cap"]
        assert rec_spool.snapshot()["next_sequence"] == seq_before

        byte_spool = offline_sync.OfflineSpool(
            max_records=10,
            max_spool_bytes=control["byte_cap"],
            revocation_action="discard",
        )
        assert byte_spool.write(obs[0]).disposition == "spooled"
        byte_seq_before = byte_spool.snapshot()["next_sequence"]
        with pytest.raises(offline_sync.SpoolFullError) as byte_err:
            byte_spool.write(obs[2])
        assert byte_err.value.disposition == expected["disposition"]
        assert byte_err.value.audit_reason == expected["audit_reason"]
        assert [r.observation_id for r in byte_spool.pending()] == expected["preserved_ids_byte_cap"]
        assert byte_spool.snapshot()["next_sequence"] == byte_seq_before

    elif operation == "revoked_never_uploaded":
        for policy in control["policies"]:
            spool = offline_sync.OfflineSpool(
                max_records=5,
                max_spool_bytes=262144,
                revocation_action=policy,
            )
            for obs in control["observations"]:
                assert spool.write(obs).disposition == "spooled"
            spool.revoke(control["revoked_device_uuid"])

            restored = offline_sync.OfflineSpool(
                max_records=5,
                max_spool_bytes=262144,
                revocation_action=policy,
            )
            restored.restore(spool.snapshot())

            upload, server_has, _, envelopes = _make_server()
            restored.drain(upload, server_has=server_has)
            assert [env["observation_id"] for env in envelopes] == expected["uploaded_observation_ids"]
            assert all(
                env["device_uuid"] != expected["forbidden_uploaded_device"]
                for env in envelopes
            )

    elif operation == "uplink_failure_halts_drain":
        exc_spool = offline_sync.OfflineSpool(
            max_records=5,
            max_spool_bytes=262144,
            revocation_action="discard",
        )
        for obs in control["observations"]:
            assert exc_spool.write(obs).disposition == "spooled"

        def raising_upload(envelope: dict) -> str:
            raise OSError("synthetic uplink timeout")

        exc_result = exc_spool.drain(raising_upload, server_has=lambda k, d: False)
        assert list(exc_result.uploaded) == expected["exception_mode_uploaded"]
        assert list(exc_result.remaining) == expected["exception_mode_remaining"]
        assert exc_result.failure == expected["exception_mode_failure"]

        nack_spool = offline_sync.OfflineSpool(
            max_records=5,
            max_spool_bytes=262144,
            revocation_action="discard",
        )
        for obs in control["observations"]:
            assert nack_spool.write(obs).disposition == "spooled"

        def nack_on_second(envelope: dict) -> str:
            if envelope["observation_id"] == control["observations"][1]["observation_id"]:
                return "nack_retry_later"
            return "ack"

        nack_result = nack_spool.drain(nack_on_second, server_has=lambda k, d: False)
        assert list(nack_result.uploaded) == expected["non_ack_mode_uploaded"]
        assert list(nack_result.remaining) == expected["non_ack_mode_remaining"]
        assert nack_result.failure == expected["non_ack_mode_failure"]

    elif operation == "encrypted_at_rest_and_no_secret_markers":
        spool = offline_sync.OfflineSpool(
            max_records=3,
            max_spool_bytes=262144,
            revocation_action="discard",
        )
        assert spool.write(control["observation"]).disposition == "spooled"
        rec = spool.pending()[0]
        raw_ciphertext = base64.b64decode(rec.payload_ciphertext)
        snap_text = json.dumps(spool.snapshot())

        for forbidden in expected["forbidden_at_rest_substrings"]:
            assert forbidden.encode("utf-8") not in raw_ciphertext
            assert forbidden not in snap_text

        decrypted = json.loads(offline_sync.synthetic_decrypt(raw_ciphertext).decode("utf-8"))
        assert decrypted == control["observation"]["payload"]

        assert expected["require_zero_key_exposure"] is True
        fixture_blob = (
            CASES_PATH.read_text(encoding="utf-8")
            + CONTROLS_PATH.read_text(encoding="utf-8")
            + README_PATH.read_text(encoding="utf-8")
        )
        key_text = offline_sync.SYNTHETIC_CIPHER_KEY.decode("utf-8")
        assert key_text not in fixture_blob
        assert key_text not in snap_text
        assert "SYNTHETIC_CIPHER_KEY" not in fixture_blob
        for marker in ("BEGIN PRIVATE KEY", "ghp_", "github_pat_", "AKIA", "xoxb-"):
            assert marker not in fixture_blob
            assert marker not in snap_text

    else:
        pytest.fail(f"Unhandled negative control operation: {operation!r}")
