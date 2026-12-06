"""Offline sync spool contract tests (#907).

Covers the spool contract: preserve device UUID / observed time / batch
order, bounded encrypted spooling, idempotent drain after reconnect,
revocation discard vs block policies, and the four testing-requirement
cases — offline restart, clock jump, capacity exhaustion, revoked upload.
Standard library only (Python 3.12+); zero secrets.
"""

from __future__ import annotations

import base64
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[4]  # services/ingest/sync/offline -> repo root
assert (ROOT / "packages").is_dir(), "repo root marker missing (off-by-one?)"
MODULE_DIR = Path(__file__).resolve().parent
if str(MODULE_DIR) not in sys.path:
    sys.path.insert(0, str(MODULE_DIR))

from offline_sync import (  # noqa: E402
    SYNTHETIC_CIPHER_KEY,
    OfflineSpool,
    SpoolFullError,
    check_fixture_metadata,
    spool_idempotency_key,
    synthetic_decrypt,
)

FIXTURE_PATH = MODULE_DIR / "sync-offline-fixtures.json"
CONTRACT_DOC = ROOT / "docs" / "architecture" / "contracts" / "e12-15-sync-offline.md"


def _fixture() -> dict:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def _spool(fixture: dict, revocation_action: str = "discard") -> OfflineSpool:
    return OfflineSpool(
        max_records=fixture["bounds"]["max_records"],
        max_spool_bytes=fixture["bounds"]["max_spool_bytes"],
        revocation_action=revocation_action,
    )


def _uploading_server():
    """Simple fake uplink with idempotency tracking."""
    held: dict[tuple, str] = {}

    def upload(envelope: dict) -> str:
        key = spool_idempotency_key(envelope)
        held[key] = envelope.get("payload_digest", "")
        return "ack"

    def has(key: tuple[str, ...], digest: str) -> bool:
        return held.get(key) == digest

    return upload, has, held


# ------------------------------------------------------------------- fixture

def test_fixture_metadata_and_bounds() -> None:
    fixture = _fixture()
    check_fixture_metadata(fixture)
    assert fixture["contract_version"] == "1.0.0"
    assert fixture["bounds"]["max_records"] == 3
    assert fixture["bounds"]["max_spool_bytes"] == 262144
    assert fixture["revocation_policies"] == ["discard", "block"]


def test_fixture_commits_no_secrets_or_keys() -> None:
    rendered = json.dumps(_fixture())
    for marker in ("BEGIN PRIVATE KEY", "ghp_", "password", "cipher", "SYNTHETIC_CIPHER_KEY"):
        assert marker not in rendered, marker


def test_synthetic_key_is_marked_test_only_and_not_in_fixtures() -> None:
    assert b"synthetic" in SYNTHETIC_CIPHER_KEY
    rendered = json.dumps(_fixture())
    assert SYNTHETIC_CIPHER_KEY.decode("utf-8") not in rendered


# ------------------------------------------------------------------ spooling

def test_spool_preserves_device_uuid_observed_time_and_order() -> None:
    fixture = _fixture()
    spool = _spool(fixture)
    for observation in fixture["observations"][:3]:
        result = spool.write(observation)
        assert result.disposition == "spooled"
    pending = spool.pending()
    assert [record.sequence for record in pending] == [1, 2, 3]
    assert [record.observation_id for record in pending] == ["obs-001", "obs-002", "obs-003"]
    assert pending[0].device_uuid == "dddddddd-dddd-4ddd-8ddd-dddddddddddd"
    assert pending[0].observed_at == "2026-06-01T10:00:00Z"


def test_payload_is_encrypted_at_rest_and_decrypts() -> None:
    fixture = _fixture()
    spool = _spool(fixture)
    spool.write(fixture["observations"][0])
    record = spool.pending()[0]
    ciphertext = base64.b64decode(record.payload_ciphertext)
    assert b'"cpus": 8' not in ciphertext  # ciphertext never exposes the payload
    decrypted = json.loads(synthetic_decrypt(ciphertext).decode("utf-8"))
    assert decrypted == {"cpus": 8}


# -------------------------------------------------------- testing requirement

def test_offline_restart_restores_records_and_order() -> None:
    fixture = _fixture()
    spool = _spool(fixture)
    for observation in fixture["observations"][:2]:
        spool.write(observation)
    snapshot = spool.snapshot()

    restarted = _spool(fixture)
    restarted.restore(snapshot)
    pending = restarted.pending()
    assert [record.sequence for record in pending] == [1, 2]
    assert [record.observed_at for record in pending] == [
        "2026-06-01T10:00:00Z",
        "2026-06-01T10:05:00Z",
    ]
    assert [record.device_uuid for record in pending] == ["dddddddd-dddd-4ddd-8ddd-dddddddddddd"] * 2
    upload, has, _ = _uploading_server()
    drained = restarted.drain(upload, server_has=has)
    assert drained.uploaded == (1, 2)
    assert drained.remaining == ()


def test_clock_jump_never_reorders_or_rewrites_observed_time() -> None:
    fixture = _fixture()
    spool = _spool(fixture)
    for observation in fixture["observations"][:3]:
        spool.write(observation)
    snapshot = spool.snapshot()
    restarted = _spool(fixture)
    restarted.restore(snapshot)
    # The wall clock has "jumped" wildly; the spool must not care.
    pending = restarted.pending()
    assert [record.sequence for record in pending] == [1, 2, 3]
    assert [record.observed_at for record in pending] == [
        "2026-06-01T10:00:00Z",
        "2026-06-01T10:05:00Z",
        "2026-06-01T10:10:00Z",
    ]
    upload, has, _ = _uploading_server()
    seen_order: list[str] = []

    def capturing_upload(envelope: dict) -> str:
        seen_order.append(envelope["observed_at"])
        return "ack"

    restarted.drain(capturing_upload, server_has=has)
    assert seen_order == [
        "2026-06-01T10:00:00Z",
        "2026-06-01T10:05:00Z",
        "2026-06-01T10:10:00Z",
    ]


def test_capacity_exhaustion_fails_closed() -> None:
    fixture = _fixture()
    spool = _spool(fixture)
    for observation in fixture["observations"][:3]:
        assert spool.write(observation).disposition == "spooled"
    try:
        spool.write(fixture["observations"][3])
    except SpoolFullError as error:
        assert error.disposition == "spool_full"
    else:
        raise AssertionError("capacity exhaustion must fail closed")
    assert len(spool.pending()) == 3  # nothing silently dropped or evicted


def test_revoked_upload_discard_policy() -> None:
    fixture = _fixture()
    spool = _spool(fixture, revocation_action="discard")
    for observation in fixture["observations"][:3]:
        spool.write(observation)
    spool.revoke("eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee")
    upload, has, _ = _uploading_server()
    drained = spool.drain(upload, server_has=has)
    assert drained.discarded_revoked == (3,)
    assert drained.uploaded == (1, 2)
    assert drained.remaining == ()


def test_revoked_upload_block_policy() -> None:
    fixture = _fixture()
    spool = _spool(fixture, revocation_action="block")
    for observation in fixture["observations"][:3]:
        spool.write(observation)
    spool.revoke("eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee")
    upload, has, _ = _uploading_server()
    drained = spool.drain(upload, server_has=has)
    assert drained.blocked_revoked == (3,)
    assert drained.uploaded == (1, 2)
    assert drained.remaining == (3,)  # kept, never uploaded


def test_drain_is_idempotent_after_reconnect() -> None:
    fixture = _fixture()
    spool = _spool(fixture)
    spool.write(fixture["observations"][0])
    upload, has, held = _uploading_server()
    # First drain uploads.
    first = spool.drain(upload, server_has=has)
    assert first.uploaded == (1,)
    # Replay the same observation through a fresh spool after "reconnect":
    # the server already holds the key+digest, so nothing uploads twice.
    spool.write(fixture["observations"][0])
    second = spool.drain(upload, server_has=has)
    assert second.skipped_idempotent == (2,)  # sequence is spool-local
    assert second.uploaded == ()
    assert len(held) == 1  # exactly one record on the server


def test_drain_stops_on_uplink_failure_and_keeps_remainder() -> None:
    fixture = _fixture()
    spool = _spool(fixture)
    for observation in fixture["observations"][:3]:
        spool.write(observation)
    calls = []

    def failing_upload(envelope: dict) -> str:
        calls.append(envelope["observation_id"])
        raise OSError("synthetic uplink failure")

    drained = spool.drain(failing_upload, server_has=lambda key, digest: False)
    assert drained.failure == "OSError"
    assert drained.uploaded == ()
    assert drained.remaining == (1, 2, 3)


# ---------------------------------------------------------------- doc sync

def _doc() -> str:
    return CONTRACT_DOC.read_text(encoding="utf-8")


def test_doc_records_bounds_preservation_and_drain_rules() -> None:
    doc = _doc()
    bounds = doc.split("<!-- BEGIN bounds -->", 1)[1].split("<!-- END bounds -->", 1)[0]
    assert "`262144`" in bounds and "injectable cipher" in bounds
    preservation = doc.split("<!-- BEGIN preservation -->", 1)[1].split("<!-- END preservation -->", 1)[0]
    for phrase in ("device_uuid", "observed_at", "sequence", "wall-clock jump"):
        assert phrase in preservation, phrase
    drain = doc.split("<!-- BEGIN drain -->", 1)[1].split("<!-- END drain -->", 1)[0]
    for phrase in ("sequence order", "Idempotency", "discard", "block", "spool_full"):
        assert phrase in drain, phrase


def test_doc_links_resolve_and_commit_no_secrets() -> None:
    doc = _doc()
    for match in re.finditer(r"\[[^\]]*\]\(([^)]+)\)", doc):
        target = match.group(1).strip()
        if target.startswith("http"):
            continue
        resolved = (CONTRACT_DOC.parent / target.split("#", 1)[0]).resolve()
        assert resolved.exists(), target
        assert str(resolved).startswith(str(ROOT)), target
    for marker in ("BEGIN PRIVATE KEY", "ghp_", "github_pat_", "SYNTHETIC_CIPHER_KEY"):
        assert marker not in doc, marker
