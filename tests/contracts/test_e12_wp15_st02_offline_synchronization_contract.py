"""Offline stdlib-only contract verification suite for UAD-E12-WP15-T01-ST02 (#932).

Executes all contract checks for ``docs/architecture/contracts/e12-15-sync-offline.md``
against the sibling ST01 synthetic fixtures (``tests/fixtures/uad/e12/sync/offline/``,
#931), the parent T01 module (``services/ingest/sync/offline/offline_sync.py``, #907),
and the parent T01 fixtures (``services/ingest/sync/offline/sync-offline-fixtures.json``).

Package-specific invariant:
  Preserve device UUID, observed time and batch order; replay idempotently;
  revocation discards or blocks according to policy.

Testing requirements:
  Offline restart, clock jump, capacity exhaustion and revoked upload.

Python 3.12+ standard library only (plus pytest test runner), 100% offline,
zero network, synthetic data only. Records explicit unexercised capabilities
without mutating existing parent code or fixtures.
"""

from __future__ import annotations

import ast
import base64
import copy
import dataclasses
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import socket
import subprocess
import sys
from typing import Any
import unittest.mock

import pytest

ROOT = Path(__file__).resolve().parents[2]
ST01_FIXTURE_DIR = ROOT / "tests" / "fixtures" / "uad" / "e12" / "sync" / "offline"
ST01_CASES_PATH = ST01_FIXTURE_DIR / "cases.json"
ST01_CONTROLS_PATH = ST01_FIXTURE_DIR / "negative-controls.json"
ST01_README_PATH = ST01_FIXTURE_DIR / "README.md"

PARENT_DIR = ROOT / "services" / "ingest" / "sync" / "offline"
PARENT_MODULE_PATH = PARENT_DIR / "offline_sync.py"
PARENT_INIT_PATH = PARENT_DIR / "__init__.py"
PARENT_FIXTURE_PATH = PARENT_DIR / "sync-offline-fixtures.json"
PARENT_TEST_PATH = PARENT_DIR / "test_ingest_sync_offline.py"
ST01_TEST_PATH = ROOT / "tests" / "contracts" / "test_e12_wp15_st01_offline_synchronization.py"

CONTRACT_DOC_PATH = ROOT / "docs" / "architecture" / "contracts" / "e12-15-sync-offline.md"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"

SECRET_PATTERNS = (
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"),
    re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"),
    re.compile(r"sk[-_]live_[A-Za-z0-9]{10,}"),
    re.compile(r"rk[-_]live_[A-Za-z0-9]{10,}"),
    re.compile(r"AIza[0-9A-Za-z_-]{20,}"),
    re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
)

UNEXERCISED_CAPABILITIES: tuple[dict[str, Any], ...] = (
    {
        "capability_id": "UNEXERCISED-DISK-BACKED-SPOOL-AND-ATOMIC-FSYNC",
        "area": "OfflineSpool storage backend & crash recovery on local disk",
        "verified_offline": False,
        "detail": (
            "offline_sync.OfflineSpool holds spooled records in an in-memory dict and relies on "
            "caller-persisted snapshot()/restore() dicts; real filesystem journaling, fsync, "
            "file permission locking, and truncated-disk-file recovery are unexercised."
        ),
    },
    {
        "capability_id": "UNEXERCISED-PRODUCTION-AEAD-CIPHER-AND-KMS-ROTATION",
        "area": "Injected production cipher & key lifecycle",
        "verified_offline": False,
        "detail": (
            "ST01 and T01 default to the test-only repeating XOR cipher (SYNTHETIC_CIPHER_KEY); "
            "authenticated encryption (AEAD nonce/tag verification), tamper detection, and "
            "multi-key rotation across snapshots are unexercised by ST01 fixtures."
        ),
    },
    {
        "capability_id": "UNEXERCISED-POSTGRES-USER-DATA-AND-LIVE-UPLINK-TRANSPORT",
        "area": "user_data PostgreSQL persistence & authenticated HTTP/TLS uplink",
        "verified_offline": False,
        "detail": (
            "ST01/T01 run 100% offline with an in-memory callable server mock; live HTTP/TLS "
            "reconnect, collector auth (E12-03), and PostgreSQL user_data writes/RLS isolation "
            "are unexercised."
        ),
    },
    {
        "capability_id": "UNEXERCISED-SNAPSHOT-INTEGRITY-AND-POLICY-VERSION-VALIDATION",
        "area": "OfflineSpool.restore(snapshot)",
        "verified_offline": False,
        "detail": (
            "restore() does not validate snapshot schema/HMAC integrity, reject mismatched "
            "policy_version values, or enforce max_records/max_spool_bytes bounds on restored data."
        ),
    },
    {
        "capability_id": "UNEXERCISED-FUTURE-WRITE-REVOCATION-AND-UNREVOKE",
        "area": "OfflineSpool.revoke(device_uuid)",
        "verified_offline": False,
        "detail": (
            "revoke() marks only currently spooled records for device_uuid; there is no persistent "
            "device revocation registry for subsequent write() calls and no unrevoke() transition."
        ),
    },
    {
        "capability_id": "UNEXERCISED-ST01-CUSTOM-CIPHER-AND-POST-DRAIN-BYTE-RECOVERY",
        "area": "tests/fixtures/uad/e12/sync/offline/cases.json",
        "verified_offline": False,
        "detail": (
            "ST01 fixtures do not exercise non-default injectable encrypt/decrypt callables, "
            "canonical JSON key-order payload invariance, or post-drain recovery after "
            "max_spool_bytes exhaustion (probed separately in ST02)."
        ),
    },
)


def _load_module(path: Path, module_name: str) -> Any:
    """Load a module via spec_from_file_location with sys.modules pre-registered."""
    existing = sys.modules.get(module_name)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(module_name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


offline_sync = _load_module(PARENT_MODULE_PATH, "e12_wp15_st02_offline_sync")

ST01_CASES_DATA: dict[str, Any] = json.loads(ST01_CASES_PATH.read_text(encoding="utf-8"))
ST01_CONTROLS_DATA: dict[str, Any] = json.loads(ST01_CONTROLS_PATH.read_text(encoding="utf-8"))
PARENT_FIXTURE_DATA: dict[str, Any] = json.loads(PARENT_FIXTURE_PATH.read_text(encoding="utf-8"))

ST01_OBS: list[dict[str, Any]] = ST01_CASES_DATA["synthetic_observations"]
ST01_CASES: list[dict[str, Any]] = ST01_CASES_DATA["cases"]
ST01_CONTROLS: list[dict[str, Any]] = ST01_CONTROLS_DATA["controls"]
PARENT_OBS: list[dict[str, Any]] = PARENT_FIXTURE_DATA["observations"]
PARENT_CASES: list[dict[str, Any]] = PARENT_FIXTURE_DATA["failure_cases"]


def _offline_guard():
    return (
        unittest.mock.patch.object(
            socket, "socket", side_effect=AssertionError("offline-only: sockets forbidden")
        ),
        unittest.mock.patch.object(
            socket, "create_connection", side_effect=AssertionError("offline-only: network forbidden")
        ),
        unittest.mock.patch.object(
            subprocess, "Popen", side_effect=AssertionError("offline-only: subprocess forbidden")
        ),
        unittest.mock.patch.object(
            subprocess, "run", side_effect=AssertionError("offline-only: subprocess forbidden")
        ),
    )


def _make_spool(
    policy: dict[str, Any],
    *,
    encrypt: Any = None,
    decrypt: Any = None,
) -> Any:
    kwargs: dict[str, Any] = {
        "max_records": policy["max_records"],
        "max_spool_bytes": policy["max_spool_bytes"],
        "revocation_action": policy["revocation_action"],
    }
    if encrypt is not None:
        kwargs["encrypt"] = encrypt
    if decrypt is not None:
        kwargs["decrypt"] = decrypt
    return offline_sync.OfflineSpool(**kwargs)


def _make_server(initial_held: dict[tuple[str, ...], str] | None = None):
    held: dict[tuple[str, ...], str] = dict(initial_held or {})
    uploaded_envelopes: list[dict[str, Any]] = []

    def upload(envelope: dict[str, Any]) -> str:
        uploaded_envelopes.append(copy.deepcopy(envelope))
        key = offline_sync.spool_idempotency_key(envelope)
        held[key] = envelope.get("payload_digest", "")
        return "ack"

    def server_has(key: tuple[str, ...], digest: str) -> bool:
        return held.get(key) == digest

    return upload, server_has, held, uploaded_envelopes


def _top_level_imports(path: Path) -> set[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"))
    modules: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                modules.add(alias.name.split(".", 1)[0])
        elif isinstance(node, ast.ImportFrom) and node.module is not None:
            modules.add(node.module.split(".", 1)[0])
    return modules


def build_contract_verification_report() -> dict[str, Any]:
    """Return a structured ST02 contract verification summary with explicit unexercised items."""
    return {
        "work_item": "UAD-E12-WP15-T01-ST02",
        "issue": 932,
        "parent_issue": 907,
        "fixture_issue": 931,
        "contract_doc": str(CONTRACT_DOC_PATH.relative_to(ROOT)),
        "policy_version": offline_sync.POLICY_VERSION,
        "offline_only": True,
        "synthetic_only": True,
        "exercised_invariants": [
            "preserve_device_uuid_verbatim",
            "preserve_observed_at_across_clock_jumps",
            "preserve_ascending_batch_sequence_order",
            "replay_idempotently_via_key_and_payload_digest",
            "revocation_discards_or_blocks_according_to_policy",
            "bounded_encrypted_spool_fails_closed_without_eviction",
            "offline_restart_json_snapshot_restores_state_and_revocations",
        ],
        "unexercised_capabilities": list(UNEXERCISED_CAPABILITIES),
    }


def test_st02_deliverables_layout_stdlib_only_and_synthetic_boundaries() -> None:
    """Verify artifact layout, stdlib-only imports, doc contract sections, and zero real secrets."""
    for path in (
        ST01_FIXTURE_DIR,
        ST01_CASES_PATH,
        ST01_CONTROLS_PATH,
        ST01_README_PATH,
        PARENT_DIR,
        PARENT_MODULE_PATH,
        PARENT_INIT_PATH,
        PARENT_FIXTURE_PATH,
        PARENT_TEST_PATH,
        ST01_TEST_PATH,
        CONTRACT_DOC_PATH,
        THREE_COLLECTIONS_PATH,
    ):
        assert path.exists(), f"Missing required artifact: {path}"

    # Repo directory conventions: no __init__.py in tests/contracts or tests/fixtures/...
    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()
    assert not (ST01_FIXTURE_DIR / "__init__.py").exists()

    # Stdlib-only verification via AST on parent module and this ST02 contract suite.
    stdlib_names = sys.stdlib_module_names | {"__future__"}
    parent_imports = _top_level_imports(PARENT_MODULE_PATH)
    assert parent_imports <= stdlib_names, f"Non-stdlib import in parent: {parent_imports - stdlib_names}"

    st02_imports = _top_level_imports(Path(__file__).resolve())
    assert st02_imports <= (stdlib_names | {"pytest"}), (
        f"Unexpected non-stdlib import in ST02 suite: {st02_imports - stdlib_names - {'pytest'}}"
    )

    # Parent __init__.py mirrors expected public API.
    init_mod = _load_module(PARENT_INIT_PATH, "e12_wp15_st02_parent_init")
    expected_exports = (
        "POLICY_VERSION",
        "REVOCATION_ACTIONS",
        "DrainResult",
        "OfflineSpool",
        "SpoolError",
        "SpoolFullError",
        "SpooledRecord",
        "WriteResult",
        "check_fixture_metadata",
        "spool_idempotency_key",
        "synthetic_decrypt",
        "synthetic_encrypt",
    )
    assert set(expected_exports) <= set(init_mod.__all__)
    for export_name in expected_exports:
        assert hasattr(init_mod, export_name), f"Missing export {export_name} in __init__.py"
    assert init_mod.POLICY_VERSION == offline_sync.POLICY_VERSION
    assert init_mod.REVOCATION_ACTIONS == offline_sync.REVOCATION_ACTIONS

    # Fixture metadata and synthetic-only markers.
    offline_sync.check_fixture_metadata(PARENT_FIXTURE_DATA)
    for data in (ST01_CASES_DATA, ST01_CONTROLS_DATA):
        offline_sync.check_fixture_metadata(data)
        assert data["issue"] == 931
        assert data["work_item"] == "UAD-E12-WP15-T01-ST01"
        assert data["parent_work_item"] == "UAD-E12-WP15-T01"
        assert data["synthetic"] is True
        assert data["synthetic_only"] is True
        assert data["contains_real_pii_or_serials"] is False

    assert set(ST01_CASES_DATA["bounds"]["revocation_policies"]) == offline_sync.REVOCATION_ACTIONS
    assert set(PARENT_FIXTURE_DATA["revocation_policies"]) == offline_sync.REVOCATION_ACTIONS
    assert all(c.get("synthetic") is True for c in ST01_CASES)
    assert all(c.get("synthetic") is True for c in ST01_CONTROLS)

    # Contract doc markers and link integrity.
    doc_text = CONTRACT_DOC_PATH.read_text(encoding="utf-8")
    bounds = doc_text.split("<!-- BEGIN bounds -->", 1)[1].split("<!-- END bounds -->", 1)[0]
    assert "`262144`" in bounds and "injectable cipher" in bounds
    preservation = doc_text.split("<!-- BEGIN preservation -->", 1)[1].split("<!-- END preservation -->", 1)[0]
    for phrase in ("device_uuid", "observed_at", "sequence", "wall-clock jump"):
        assert phrase in preservation, phrase
    drain = doc_text.split("<!-- BEGIN drain -->", 1)[1].split("<!-- END drain -->", 1)[0]
    for phrase in ("sequence order", "Idempotency", "discard", "block", "spool_full"):
        assert phrase in drain, phrase

    for match in re.finditer(r"\[[^\]]*\]\(([^)]+)\)", doc_text):
        target = match.group(1).strip()
        if target.startswith("http"):
            continue
        resolved = (CONTRACT_DOC_PATH.parent / target.split("#", 1)[0]).resolve()
        assert resolved.exists(), f"Broken relative link in contract doc: {target}"
        assert str(resolved).startswith(str(ROOT)), f"Link escapes repo root: {target}"

    # Zero key or secret material leaked across fixtures or contract doc.
    key_str = offline_sync.SYNTHETIC_CIPHER_KEY.decode("utf-8")
    assert b"synthetic" in offline_sync.SYNTHETIC_CIPHER_KEY
    for artifact in (ST01_CASES_PATH, ST01_CONTROLS_PATH, ST01_README_PATH, PARENT_FIXTURE_PATH, CONTRACT_DOC_PATH):
        text = artifact.read_text(encoding="utf-8")
        assert key_str not in text, f"SYNTHETIC_CIPHER_KEY leaked in {artifact}"
        assert "SYNTHETIC_CIPHER_KEY" not in text, f"Key symbol leaked in {artifact}"
        for pattern in SECRET_PATTERNS:
            assert not pattern.search(text), f"Secret-like pattern {pattern.pattern} matched in {artifact}"


@pytest.mark.parametrize("case", PARENT_CASES, ids=[c["case_id"] for c in PARENT_CASES])
def test_parent_t01_fixture_cases_contract(case: dict[str, Any]) -> None:
    """Execute all parent T01 fixture cases to verify baseline contract continuity."""
    cid = case["case_id"]
    bounds = PARENT_FIXTURE_DATA["bounds"]

    if cid == "spool_offline_restart_restores_records_and_order":
        spool = _make_spool({**bounds, "revocation_action": "discard"})
        for obs in PARENT_OBS[:2]:
            assert spool.write(obs).disposition == "spooled"
        snap_json = json.dumps(spool.snapshot())
        restarted = _make_spool({**bounds, "revocation_action": "discard"})
        restarted.restore(json.loads(snap_json))
        pending = restarted.pending()
        assert [r.sequence for r in pending] == [1, 2]
        assert [r.device_uuid for r in pending] == [obs["device_uuid"] for obs in PARENT_OBS[:2]]
        assert [r.observed_at for r in pending] == [obs["observed_at"] for obs in PARENT_OBS[:2]]
        assert case["expected"]["preserved"] is True

    elif cid == "spool_clock_jump_never_reorders_or_rewrites":
        spool = _make_spool({**bounds, "revocation_action": "discard"})
        for obs in PARENT_OBS[:3]:
            assert spool.write(obs).disposition == "spooled"
        upload, server_has, _, envelopes = _make_server()
        drained = spool.drain(upload, server_has=server_has)
        assert drained.uploaded == (1, 2, 3)
        assert [e["observed_at"] for e in envelopes] == [o["observed_at"] for o in PARENT_OBS[:3]]
        assert case["expected"]["preserved"] is True

    elif cid == "spool_capacity_exhaustion_fails_closed":
        spool = _make_spool({**bounds, "revocation_action": "discard"})
        for obs in PARENT_OBS[:3]:
            assert spool.write(obs).disposition == "spooled"
        with pytest.raises(offline_sync.SpoolFullError) as exc_info:
            spool.write(PARENT_OBS[3])
        assert exc_info.value.disposition == case["expected"]["disposition"]
        assert len(spool.pending()) == 3

    elif cid == "spool_revoked_upload_discard":
        spool = _make_spool({**bounds, "revocation_action": "discard"})
        spool.write(PARENT_OBS[2])
        spool.revoke(PARENT_OBS[2]["device_uuid"])
        upload, server_has, _, _ = _make_server()
        drained = spool.drain(upload, server_has=server_has)
        assert len(drained.discarded_revoked) == case["expected"]["discarded_revoked_count"]
        assert len(drained.uploaded) == case["expected"]["uploaded_count"]

    elif cid == "spool_revoked_upload_block":
        spool = _make_spool({**bounds, "revocation_action": "block"})
        spool.write(PARENT_OBS[2])
        spool.revoke(PARENT_OBS[2]["device_uuid"])
        upload, server_has, _, _ = _make_server()
        drained = spool.drain(upload, server_has=server_has)
        assert len(drained.blocked_revoked) == case["expected"]["blocked_revoked_count"]
        assert len(drained.uploaded) == case["expected"]["uploaded_count"]

    elif cid == "spool_drain_idempotent_after_reconnect":
        spool = _make_spool({**bounds, "revocation_action": "discard"})
        spool.write(PARENT_OBS[0])
        upload, server_has, _, _ = _make_server()
        assert len(spool.drain(upload, server_has=server_has).uploaded) == 1
        spool.write(PARENT_OBS[0])
        replay = spool.drain(upload, server_has=server_has)
        assert len(replay.skipped_idempotent) == case["expected"]["skipped_idempotent_count"]
        assert len(replay.uploaded) == case["expected"]["uploaded_count"]

    else:  # pragma: no cover - defensive
        pytest.fail(f"Unhandled parent fixture case_id: {cid!r}")


@pytest.mark.parametrize("case", ST01_CASES, ids=[c["case_id"] for c in ST01_CASES])
def test_st01_positive_cases_contract_offline(case: dict[str, Any]) -> None:
    """Execute every ST01 fixture case against OfflineSpool with JSON restart and network guards."""
    operation = case["operation"]
    expected = case["expected"]
    p1, p2, p3, p4 = _offline_guard()

    with p1, p2, p3, p4:
        spool = _make_spool(case["policy"])

        if operation == "offline_restart_snapshot_continue":
            for idx in case["pre_restart_indices"]:
                res = spool.write(ST01_OBS[idx])
                assert res.disposition == "spooled"
            # Serialize/deserialize snapshot through JSON to verify true process-restart fidelity.
            snap = json.loads(json.dumps(spool.snapshot()))
            assert snap["policy_version"] == expected["snapshot_policy_version"]
            assert snap["next_sequence"] == expected["snapshot_next_sequence"]

            restarted = _make_spool(case["policy"])
            restarted.restore(snap)
            assert [r.sequence for r in restarted.pending()] == expected["pending_sequences_after_restore"]

            for idx in case["post_restart_indices"]:
                assert restarted.write(ST01_OBS[idx]).disposition == "spooled"
            assert [r.sequence for r in restarted.pending()] == expected["pending_sequences_after_post_write"]

            upload, server_has, _, envelopes = _make_server()
            drained = restarted.drain(upload, server_has=server_has)
            assert list(drained.uploaded) == expected["uploaded_sequences"]
            assert list(drained.remaining) == expected["remaining_sequences"]
            assert drained.failure is None
            assert [e["device_uuid"] for e in envelopes] == expected["expected_device_uuids"]
            assert [e["observed_at"] for e in envelopes] == expected["expected_observed_at"]

        elif operation == "offline_restart_partial_drain":
            for idx in case["observation_indices"]:
                assert spool.write(ST01_OBS[idx]).disposition == "spooled"
            held: dict[tuple[str, ...], str] = {}

            def partial_upload(envelope: dict[str, Any]) -> str:
                if envelope["observation_id"] == case["fail_on_observation_id"]:
                    return case["failure_response"]
                held[offline_sync.spool_idempotency_key(envelope)] = envelope["payload_digest"]
                return "ack"

            first = spool.drain(partial_upload, server_has=lambda k, d: held.get(k) == d)
            assert list(first.uploaded) == expected["first_drain_uploaded"]
            assert list(first.remaining) == expected["first_drain_remaining"]
            assert first.failure == expected["first_drain_failure"]

            snap = json.loads(json.dumps(spool.snapshot()))
            assert snap["next_sequence"] == expected["snapshot_next_sequence_after_partial"]

            restarted = _make_spool(case["policy"])
            restarted.restore(snap)
            upload, server_has, held_after, envelopes = _make_server(held)
            second = restarted.drain(upload, server_has=server_has)
            assert list(second.uploaded) == expected["second_drain_uploaded"]
            assert list(second.remaining) == expected["second_drain_remaining"]
            assert second.failure is None
            assert len(held_after) == expected["server_held_count"]
            assert len(envelopes) == len(expected["second_drain_uploaded"])

        elif operation == "offline_restart_with_revocation":
            for idx in case["observation_indices"]:
                assert spool.write(ST01_OBS[idx]).disposition == "spooled"
            spool.revoke(case["revoked_device_uuid"])
            snap = json.loads(json.dumps(spool.snapshot()))

            restarted = _make_spool(case["policy"])
            restarted.restore(snap)
            assert [r.revoked for r in restarted.pending()] == expected["restored_revoked_flags"]

            upload, server_has, _, envelopes = _make_server()
            drained = restarted.drain(upload, server_has=server_has)
            assert list(drained.uploaded) == expected["uploaded_sequences"]
            assert list(drained.blocked_revoked) == expected["blocked_revoked_sequences"]
            assert list(drained.remaining) == expected["remaining_sequences"]
            assert all(e["device_uuid"] != case["revoked_device_uuid"] for e in envelopes)

        elif operation == "clock_jump_preservation":
            before = copy.deepcopy(case["observations"])
            for obs in case["observations"]:
                assert spool.write(obs).disposition == "spooled"
            snap = json.loads(json.dumps(spool.snapshot()))
            restarted = _make_spool(case["policy"])
            restarted.restore(snap)
            assert [r.sequence for r in restarted.pending()] == expected["sequences"]

            upload, server_has, _, envelopes = _make_server()
            drained = restarted.drain(upload, server_has=server_has)
            assert list(drained.uploaded) == expected["sequences"]
            assert list(drained.remaining) == expected["remaining_sequences"]
            assert [e["observation_id"] for e in envelopes] == expected["uploaded_observation_ids"]
            assert [e["observed_at"] for e in envelopes] == expected["uploaded_observed_at"]
            assert case["observations"] == before

        elif operation == "capacity_max_records":
            written = [spool.write(ST01_OBS[idx]).sequence for idx in case["fill_indices"]]
            assert written == expected["filled_sequences"]

            with pytest.raises(offline_sync.SpoolFullError) as exc_info:
                spool.write(ST01_OBS[case["overflow_index"]])
            assert exc_info.value.disposition == expected["overflow_disposition"]
            assert exc_info.value.audit_reason == expected["overflow_audit_reason"]
            assert [r.sequence for r in spool.pending()] == expected["pending_after_overflow"]

            upload, server_has, _, _ = _make_server()
            drained = spool.drain(upload, server_has=server_has)
            assert drained.remaining == ()

            post_res = spool.write(ST01_OBS[case["overflow_index"]])
            assert post_res.disposition == expected["post_drain_write_disposition"]
            assert post_res.sequence == expected["post_drain_write_sequence"]

        elif operation == "capacity_max_bytes":
            fit_res = spool.write(case["fitting_observation"])
            assert fit_res.sequence == expected["fitting_sequence"]

            with pytest.raises(offline_sync.SpoolFullError) as exc_info:
                spool.write(case["overflow_observation"])
            assert exc_info.value.disposition == expected["overflow_disposition"]
            assert exc_info.value.audit_reason == expected["overflow_audit_reason"]
            assert [r.observation_id for r in spool.pending()] == expected["pending_observation_ids"]

        elif operation == "revoked_upload_policy":
            for idx in case["observation_indices"]:
                assert spool.write(ST01_OBS[idx]).disposition == "spooled"
            spool.revoke(case["revoked_device_uuid"])

            upload, server_has, _, envelopes = _make_server()
            drained = spool.drain(upload, server_has=server_has)
            assert list(drained.uploaded) == expected["uploaded_sequences"]
            assert list(drained.discarded_revoked) == expected["discarded_revoked"]
            assert list(drained.blocked_revoked) == expected["blocked_revoked"]
            assert list(drained.remaining) == expected["remaining_sequences"]
            assert [e["observation_id"] for e in envelopes] == expected["uploaded_observation_ids"]

        elif operation == "idempotent_replay":
            initial_obs = ST01_OBS[case["initial_observation_index"]]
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

        else:  # pragma: no cover - defensive
            pytest.fail(f"Unhandled ST01 case operation: {operation!r}")


@pytest.mark.parametrize("control", ST01_CONTROLS, ids=[c["control_id"] for c in ST01_CONTROLS])
def test_st01_negative_controls_contract_offline(control: dict[str, Any]) -> None:
    """Execute every ST01 negative control against OfflineSpool and verify fail-closed bounds."""
    operation = control["operation"]
    expected = control["expected"]
    p1, p2, p3, p4 = _offline_guard()

    with p1, p2, p3, p4:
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
                missing = copy.deepcopy(control["base_observation"])
                missing.pop(key)
                res_missing = spool.write(missing)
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
                restored.restore(json.loads(json.dumps(spool.snapshot())))

                upload, server_has, _, envelopes = _make_server()
                restored.drain(upload, server_has=server_has)
                assert [e["observation_id"] for e in envelopes] == expected["uploaded_observation_ids"]
                assert all(
                    e["device_uuid"] != expected["forbidden_uploaded_device"]
                    for e in envelopes
                )

        elif operation == "uplink_failure_halts_drain":
            exc_spool = offline_sync.OfflineSpool(
                max_records=5,
                max_spool_bytes=262144,
                revocation_action="discard",
            )
            for obs in control["observations"]:
                assert exc_spool.write(obs).disposition == "spooled"

            def raising_upload(_: dict[str, Any]) -> str:
                raise OSError("synthetic uplink timeout")

            exc_result = exc_spool.drain(raising_upload, server_has=lambda _k, _d: False)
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

            def nack_on_second(envelope: dict[str, Any]) -> str:
                if envelope["observation_id"] == control["observations"][1]["observation_id"]:
                    return "nack_retry_later"
                return "ack"

            nack_result = nack_spool.drain(nack_on_second, server_has=lambda _k, _d: False)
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

        else:  # pragma: no cover - defensive
            pytest.fail(f"Unhandled ST01 control operation: {operation!r}")


def test_invariant_preserve_device_uuid_observed_time_and_batch_order() -> None:
    """Verify device_uuid, observed_at, and ascending sequence order survive jumps, restarts, and failures."""
    spool = offline_sync.OfflineSpool(
        max_records=6,
        max_spool_bytes=262144,
        revocation_action="discard",
    )
    devices = (
        "11111111-1111-4111-8111-111111111111",
        "22222222-2222-4222-8222-222222222222",
        "33333333-3333-4333-8333-333333333333",
    )
    # Intentionally non-monotonic wall-clock timestamps (forward, backward, duplicate).
    timestamps = (
        "2026-06-01T14:00:00Z",
        "2026-05-31T23:59:59Z",
        "2026-06-01T14:00:00Z",
        "2025-01-01T00:00:00Z",
    )
    batch: list[dict[str, Any]] = []
    for index, ts in enumerate(timestamps, start=1):
        payload = {"step": index, "label": f"synthetic-order-{index}"}
        digest = hashlib.sha256(
            json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        ).hexdigest()
        obs = {
            "observation_id": f"obs-synthetic-inv-{index}",
            "device_uuid": devices[(index - 1) % len(devices)],
            "observed_at": ts,
            "source_namespace": "boinc",
            "source_id": "synthetic-boinc-order",
            "source_record_id": f"src-synthetic-inv-{index}",
            "payload": payload,
            "payload_digest": digest,
        }
        batch.append(obs)
        res = spool.write(obs)
        assert res.disposition == "spooled"
        assert res.sequence == index

    # Verify pending() preserves ascending sequence even if internal dict insertion order were scrambled.
    snap = spool.snapshot()
    reversed_snap = copy.deepcopy(snap)
    reversed_snap["records"] = list(reversed(reversed_snap["records"]))
    restarted = offline_sync.OfflineSpool(
        max_records=6,
        max_spool_bytes=262144,
        revocation_action="discard",
    )
    restarted.restore(json.loads(json.dumps(reversed_snap)))

    pending = restarted.pending()
    assert [r.sequence for r in pending] == [1, 2, 3, 4]
    assert [r.device_uuid for r in pending] == [o["device_uuid"] for o in batch]
    assert [r.observed_at for r in pending] == [o["observed_at"] for o in batch]

    # Partial failure on seq 3 keeps 3 and 4 spooled in order; reconnect drains 3 then 4.
    held: dict[tuple[str, ...], str] = {}
    uploaded_seq_order: list[tuple[str, str, str]] = []

    def fail_on_third(envelope: dict[str, Any]) -> str:
        if envelope["observation_id"] == "obs-synthetic-inv-3":
            raise ConnectionResetError("synthetic transient drop")
        held[offline_sync.spool_idempotency_key(envelope)] = envelope["payload_digest"]
        uploaded_seq_order.append(
            (envelope["observation_id"], envelope["device_uuid"], envelope["observed_at"])
        )
        return "ack"

    first_drain = restarted.drain(fail_on_third, server_has=lambda k, d: held.get(k) == d)
    assert first_drain.uploaded == (1, 2)
    assert first_drain.remaining == (3, 4)
    assert first_drain.failure == "ConnectionResetError"

    upload, server_has, _, remaining_envelopes = _make_server(held)
    second_drain = restarted.drain(upload, server_has=server_has)
    assert second_drain.uploaded == (3, 4)
    assert second_drain.remaining == ()
    assert second_drain.failure is None

    for env in remaining_envelopes:
        uploaded_seq_order.append((env["observation_id"], env["device_uuid"], env["observed_at"]))

    assert uploaded_seq_order == [
        (o["observation_id"], o["device_uuid"], o["observed_at"]) for o in batch
    ]


def test_invariant_idempotent_replay_and_canonical_payload_serialization() -> None:
    """Verify key-order-invariant canonical payload encryption and idempotent replay across spools."""
    spool_a = offline_sync.OfflineSpool(
        max_records=4,
        max_spool_bytes=262144,
        revocation_action="discard",
    )
    spool_b = offline_sync.OfflineSpool(
        max_records=4,
        max_spool_bytes=262144,
        revocation_action="discard",
    )
    obs_a = copy.deepcopy(ST01_OBS[0])
    obs_a["payload"] = {"cpus": 8, "tag": "synthetic-sample", "nested": {"b": 2, "a": 1}}

    obs_b = copy.deepcopy(obs_a)
    obs_b["observation_id"] = "obs-synthetic-replay-reordered"
    obs_b["payload"] = {"nested": {"a": 1, "b": 2}, "tag": "synthetic-sample", "cpus": 8}

    assert spool_a.write(obs_a).disposition == "spooled"
    assert spool_b.write(obs_b).disposition == "spooled"
    assert spool_a.pending()[0].payload_ciphertext == spool_b.pending()[0].payload_ciphertext

    upload, server_has, held, envelopes = _make_server()
    res_a = spool_a.drain(upload, server_has=server_has)
    res_b = spool_b.drain(upload, server_has=server_has)
    assert res_a.uploaded == (1,)
    assert res_b.skipped_idempotent == (1,)
    assert res_b.uploaded == ()
    assert res_b.remaining == ()
    assert len(envelopes) == 1
    assert len(held) == 1


def test_invariant_revocation_policy_and_boundary_behaviors() -> None:
    """Verify discard vs block policies, restore policy preservation, and revoke-existing-only boundary."""
    # Discard frees capacity so new observations can be spooled after drain.
    discard_spool = offline_sync.OfflineSpool(
        max_records=2,
        max_spool_bytes=262144,
        revocation_action="discard",
    )
    discard_spool.write(ST01_OBS[0])  # device 1111...
    discard_spool.write(ST01_OBS[2])  # device 2222...
    discard_spool.revoke(ST01_OBS[2]["device_uuid"])

    upload, server_has, _, envelopes = _make_server()
    discard_res = discard_spool.drain(upload, server_has=server_has)
    assert discard_res.uploaded == (1,)
    assert discard_res.discarded_revoked == (2,)
    assert discard_res.remaining == ()
    assert [e["device_uuid"] for e in envelopes] == [ST01_OBS[0]["device_uuid"]]
    # Both slots are now free; next sequence is monotonic (3).
    post_write = discard_spool.write(ST01_OBS[1])
    assert post_write.disposition == "spooled"
    assert post_write.sequence == 3

    # Block retains revoked records in spool across repeated drains and across snapshot/restore.
    block_spool = offline_sync.OfflineSpool(
        max_records=2,
        max_spool_bytes=262144,
        revocation_action="block",
    )
    block_spool.write(ST01_OBS[2])  # revoked device 2222...
    block_spool.write(ST01_OBS[0])  # active device 1111...
    block_spool.revoke(ST01_OBS[2]["device_uuid"])

    upload2, server_has2, _, envelopes2 = _make_server()
    block_res = block_spool.drain(upload2, server_has=server_has2)
    assert block_res.blocked_revoked == (1,)
    assert block_res.uploaded == (2,)
    assert block_res.remaining == (1,)
    assert [e["device_uuid"] for e in envelopes2] == [ST01_OBS[0]["device_uuid"]]

    # Restoring a block snapshot into a spool initialized with discard preserves snapshot's policy.
    restored = offline_sync.OfflineSpool(
        max_records=2,
        max_spool_bytes=262144,
        revocation_action="discard",
    )
    restored.restore(json.loads(json.dumps(block_spool.snapshot())))
    second_res = restored.drain(upload2, server_has=server_has2)
    assert second_res.blocked_revoked == (1,)
    assert second_res.remaining == (1,)

    # Documented boundary: revoke() only marks already-spooled records, not subsequent writes.
    subsequent = restored.write(ST01_OBS[2])
    assert subsequent.disposition == "spooled"
    assert restored.pending()[-1].revoked is False


def test_isolated_synthetic_probes_custom_cipher_byte_recovery_and_immutability() -> None:
    """Probe injectable cipher, max_spool_bytes post-drain recovery, and frozen dataclass immutability."""
    encrypt_calls = 0
    decrypt_calls = 0

    def custom_encrypt(data: bytes) -> bytes:
        nonlocal encrypt_calls
        encrypt_calls += 1
        return bytes((b + 17) % 256 for b in data[::-1])

    def custom_decrypt(data: bytes) -> bytes:
        nonlocal decrypt_calls
        decrypt_calls += 1
        return bytes((b - 17) % 256 for b in data)[::-1]

    # 1. Custom injectable cipher handles write -> snapshot -> restore -> drain without SYNTHETIC_CIPHER_KEY.
    spool = _make_spool(
        {"max_records": 5, "max_spool_bytes": 64, "revocation_action": "discard"},
        encrypt=custom_encrypt,
        decrypt=custom_decrypt,
    )
    obs_small = {
        "observation_id": "obs-synthetic-probe-01",
        "device_uuid": "44444444-4444-4444-8444-444444444444",
        "observed_at": "2026-06-01T11:00:00Z",
        "source_namespace": "foldingathome",
        "source_id": "synthetic-probe-collector",
        "source_record_id": "src-synthetic-probe-01",
        "payload": {"cpus": 4, "tag": "synthetic-probe"},
        "payload_digest": "c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0",
    }
    obs_large = {
        "observation_id": "obs-synthetic-probe-02",
        "device_uuid": "44444444-4444-4444-8444-444444444444",
        "observed_at": "2026-06-01T11:05:00Z",
        "source_namespace": "foldingathome",
        "source_id": "synthetic-probe-collector",
        "source_record_id": "src-synthetic-probe-02",
        "payload": {"cpus": 64, "note": "synthetic-exceeds-64-byte-cap-when-combined"},
        "payload_digest": "d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0",
    }

    write_res = spool.write(obs_small)
    assert write_res.disposition == "spooled"
    assert encrypt_calls == 1

    # Frozen dataclass immutability on WriteResult and SpooledRecord.
    with pytest.raises(dataclasses.FrozenInstanceError):
        write_res.disposition = "tampered"  # type: ignore[misc]
    rec = spool.pending()[0]
    with pytest.raises(dataclasses.FrozenInstanceError):
        rec.device_uuid = "00000000-0000-4000-8000-000000000000"  # type: ignore[misc]

    # Byte exhaustion fails closed, then draining frees byte budget for obs_large.
    with pytest.raises(offline_sync.SpoolFullError) as err:
        spool.write(obs_large)
    assert err.value.disposition == "spool_full"

    restored = _make_spool(
        {"max_records": 5, "max_spool_bytes": 64, "revocation_action": "discard"},
        encrypt=custom_encrypt,
        decrypt=custom_decrypt,
    )
    restored.restore(json.loads(json.dumps(spool.snapshot())))
    upload, server_has, _, envelopes = _make_server()
    drain_res = restored.drain(upload, server_has=server_has)
    assert drain_res.uploaded == (1,)
    assert decrypt_calls == 1
    assert envelopes[0]["payload"] == obs_small["payload"]

    with pytest.raises(dataclasses.FrozenInstanceError):
        drain_res.failure = "tampered"  # type: ignore[misc]

    # Post-drain byte recovery succeeds with monotonic sequence 2.
    post_res = restored.write(obs_large)
    assert post_res.disposition == "spooled"
    assert post_res.sequence == 2


def test_verification_report_and_unexercised_capabilities_are_explicit() -> None:
    """Verify ST02 verification report structure and explicit unexercised capability inventory."""
    report = build_contract_verification_report()
    assert report["work_item"] == "UAD-E12-WP15-T01-ST02"
    assert report["issue"] == 932
    assert report["parent_issue"] == 907
    assert report["fixture_issue"] == 931
    assert report["policy_version"] == "1.0.0"
    assert report["offline_only"] is True
    assert report["synthetic_only"] is True
    assert len(report["exercised_invariants"]) == 7

    unexercised = report["unexercised_capabilities"]
    assert len(unexercised) == len(UNEXERCISED_CAPABILITIES)
    assert len({entry["capability_id"] for entry in unexercised}) == len(unexercised)
    expected_ids = {
        "UNEXERCISED-DISK-BACKED-SPOOL-AND-ATOMIC-FSYNC",
        "UNEXERCISED-PRODUCTION-AEAD-CIPHER-AND-KMS-ROTATION",
        "UNEXERCISED-POSTGRES-USER-DATA-AND-LIVE-UPLINK-TRANSPORT",
        "UNEXERCISED-SNAPSHOT-INTEGRITY-AND-POLICY-VERSION-VALIDATION",
        "UNEXERCISED-FUTURE-WRITE-REVOCATION-AND-UNREVOKE",
        "UNEXERCISED-ST01-CUSTOM-CIPHER-AND-POST-DRAIN-BYTE-RECOVERY",
    }
    assert {entry["capability_id"] for entry in unexercised} == expected_ids
    for entry in unexercised:
        assert entry["verified_offline"] is False
        assert entry["area"]
        assert entry["detail"]
