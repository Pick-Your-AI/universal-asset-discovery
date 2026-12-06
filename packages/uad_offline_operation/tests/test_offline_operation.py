"""Offline tests for the offline operation contract (#310).

Covers offline collection with stale metadata, oldest-first reconnect
replay, network refusal and interrupted reconnects preserving order /
dedup / revocation, consent and compatibility rechecks, retry backoff,
and the stop flow. Standard library only (Python 3.12+); zero secrets.
Run with PYTHONPATH=packages.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]  # packages/uad_offline_operation/tests -> repo root
assert (ROOT / "packages").is_dir(), "repo root marker missing (off-by-one?)"

from uad_offline_operation import OfflineController, check_fixture_metadata, envelope_id  # noqa: E402

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e03" / "offline-operation.json"
OFFLINE_DOC = ROOT / "docs" / "planning" / "e03" / "offline.md"


def _fixture() -> dict:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def _controller(fixture: dict) -> OfflineController:
    controller = OfflineController()
    for envelope in fixture["envelopes"]:
        controller.collect(envelope, server_metadata=fixture["stale_metadata"])
    return controller


def _consent_ok(tenant_id: str, device_uuid: str) -> bool:
    return True


def _compatible_ok(version: str) -> bool:
    return version == "1.0.0"


def _ack_upload():
    return lambda envelope: "ack"


# ------------------------------------------------------------------- fixture

def test_fixture_metadata_and_envelopes() -> None:
    fixture = _fixture()
    check_fixture_metadata(fixture)
    assert fixture["schema_version"] == "1.0.0"
    assert len(fixture["envelopes"]) == 3
    assert fixture["stale_metadata"]["collector_version"] == "1.0.0"


def test_fixture_commits_no_secrets() -> None:
    rendered = json.dumps(_fixture())
    for marker in ("BEGIN PRIVATE KEY", "ghp_", "password"):
        assert marker not in rendered, marker


# ------------------------------------------------------------- collection

def test_offline_collection_shows_stale_metadata() -> None:
    fixture = _fixture()
    controller = OfflineController()
    result = controller.collect(
        fixture["envelopes"][0], server_metadata=fixture["stale_metadata"]
    )
    assert result.status == "collected_offline"
    assert result.stale_metadata is True
    metadata = controller.stale_metadata()
    assert metadata["stale"] is True
    assert metadata["last_server_contact"] == "2026-06-15T08:00:00Z"


def test_online_collection_skips_buffer_and_is_fresh() -> None:
    fixture = _fixture()
    controller = OfflineController()
    controller.online = True
    result = controller.collect(
        fixture["envelopes"][0], server_metadata=fixture["stale_metadata"]
    )
    assert result.status == "collected_online"
    assert result.stale_metadata is False
    assert controller.pending() == []


# ---------------------------------------------------------------- replay

def test_reconnect_replays_oldest_first() -> None:
    fixture = _fixture()
    controller = _controller(fixture)
    controller.connectivity_changed(True)
    held: set[str] = set()
    uploads: list[str] = []

    def upload(envelope: dict) -> str:
        uploads.append(envelope["envelope_key"])
        held.add(envelope["envelope_key"])
        return "ack"

    result = controller.replay_oldest(
        upload,
        server_has=lambda key: key in held,
        consent=_consent_ok,
        compatible=_compatible_ok,
    )
    assert result.stopped is False
    assert uploads == fixture["cases"][1]["expected"]["uploaded_order"]
    assert controller.pending() == []


def test_network_refusal_stops_preserving_order() -> None:
    fixture = _fixture()
    controller = _controller(fixture)
    controller.connectivity_changed(True)
    expected = fixture["cases"][2]["expected"]
    held: set[str] = set()

    def failing_upload(envelope: dict) -> str:
        if len(held) >= 1:
            raise OSError("synthetic network refusal")
        held.add(envelope["envelope_key"])
        return "ack"

    result = controller.replay_oldest(
        failing_upload,
        server_has=lambda key: key in held,
        consent=_consent_ok,
        compatible=_compatible_ok,
    )
    assert result.uploaded == tuple(expected["uploaded"])
    assert result.stopped is True
    assert result.reason == "network_refusal"
    assert [e["envelope_key"] for e in controller.pending()] == expected["remaining_order"]


def test_interrupted_reconnect_preserves_order_and_dedup() -> None:
    fixture = _fixture()
    controller = _controller(fixture)
    controller.connectivity_changed(True)
    expected = fixture["cases"][3]["expected"]
    held: set[str] = set()
    uploads: list[str] = []

    def failing_upload(envelope: dict) -> str:
        if len(held) >= 1:
            raise OSError("synthetic refusal")
        uploads.append(envelope["envelope_key"])
        held.add(envelope["envelope_key"])
        return "ack"

    first = controller.replay_oldest(
        failing_upload,
        server_has=lambda key: key in held,
        consent=_consent_ok,
        compatible=_compatible_ok,
    )
    assert first.uploaded == tuple(expected["first_uploaded"])
    assert first.reason == "network_refusal"

    # Connectivity flickers and returns; the resumed replay uploads the two
    # remaining envelopes in order and never re-uploads the held first one.
    controller.connectivity_changed(False)
    controller.connectivity_changed(True)
    resumed_uploads: list[str] = []

    def ack_upload(envelope: dict) -> str:
        resumed_uploads.append(envelope["envelope_key"])
        held.add(envelope["envelope_key"])
        return "ack"

    second = controller.replay_oldest(
        ack_upload,
        server_has=lambda key: key in held,
        consent=_consent_ok,
        compatible=_compatible_ok,
    )
    assert resumed_uploads == expected["resumed_uploaded"]
    assert second.skipped_dedup == ()  # nothing was replayed twice
    assert controller.pending() == []


def test_revocation_is_respected_during_replay() -> None:
    fixture = _fixture()
    controller = _controller(fixture)
    controller.connectivity_changed(True)
    controller.revoke("eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee")
    expected = fixture["cases"][4]["expected"]
    held: set[str] = set()

    def upload(envelope: dict) -> str:
        held.add(envelope["envelope_key"])
        return "ack"

    result = controller.replay_oldest(
        upload,
        server_has=lambda key: key in held,
        consent=_consent_ok,
        compatible=_compatible_ok,
    )
    assert result.dropped_revoked == tuple(expected["dropped_revoked"])
    assert result.uploaded == tuple(expected["uploaded"])


def test_consent_recheck_drops_revoked_consent_envelopes() -> None:
    fixture = _fixture()
    controller = _controller(fixture)
    controller.connectivity_changed(True)

    def consent(tenant_id: str, device_uuid: str) -> bool:
        return device_uuid != "eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee"

    result = controller.replay_oldest(
        _ack_upload(),
        server_has=lambda key: False,
        consent=consent,
        compatible=_compatible_ok,
    )
    dropped_keys = [e for e in fixture["envelopes"] if e["device_uuid"] == "eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee"]
    assert result.dropped_revoked == tuple(
        envelope_id(e["tenant_id"], e["device_uuid"], e["source_id"], e["source_record_id"])
        for e in dropped_keys
    )


def test_compatibility_recheck_stops_replay() -> None:
    fixture = _fixture()
    controller = _controller(fixture)
    controller.connectivity_changed(True)

    result = controller.replay_oldest(
        _ack_upload(),
        server_has=lambda key: False,
        consent=_consent_ok,
        compatible=lambda version: False,  # collector version incompatible
    )
    assert result.stopped is True
    assert result.reason == "incompatible"
    assert controller.pending()  # envelopes preserved in order


# ------------------------------------------------------------------- flows

def test_retry_backoff_is_bounded() -> None:
    fixture = _fixture()
    controller = OfflineController()
    expected = fixture["cases"][5]["expected"]
    delays = [controller.retry_delay(attempt) for attempt in range(4)]
    assert delays == expected["delays"]
    assert controller.retry_delay(expected["budget_exhausted_at"]) == -1.0


def test_stop_flow_blocks_uploads_and_preserves_order() -> None:
    fixture = _fixture()
    controller = _controller(fixture)
    controller.connectivity_changed(True)
    controller.stop()
    result = controller.replay_oldest(
        _ack_upload(),
        server_has=lambda key: False,
        consent=_consent_ok,
        compatible=_compatible_ok,
    )
    assert result.reason == "stopped"
    assert controller.pending()  # nothing dropped


# ---------------------------------------------------------------- doc sync

def _doc() -> str:
    return OFFLINE_DOC.read_text(encoding="utf-8")


def test_doc_flows_table_covers_flows() -> None:
    doc = _doc()
    block = doc.split("<!-- BEGIN flows -->", 1)[1].split("<!-- END flows -->", 1)[0]
    for phrase in ("stale: true", "oldest first", "consent recheck", "compatibility recheck",
                   "revocation", "dedup", "stop"):
        assert phrase in block, phrase


def test_doc_order_guarantees() -> None:
    doc = _doc()
    block = doc.split("<!-- BEGIN order -->", 1)[1].split("<!-- END order -->", 1)[0]
    for phrase in ("oldest-first", "stops the replay at that envelope", "OLDEST remaining", "dedup"):
        assert phrase in block, phrase


def test_doc_links_resolve_and_commit_no_secrets() -> None:
    doc = _doc()
    for match in re.finditer(r"\[[^\]]*\]\(([^)]+)\)", doc):
        target = match.group(1).strip()
        if target.startswith("http"):
            continue
        resolved = (OFFLINE_DOC.parent / target.split("#", 1)[0]).resolve()
        assert resolved.exists(), target
        assert str(resolved).startswith(str(ROOT)), target
    for marker in ("BEGIN PRIVATE KEY", "ghp_", "github_pat_"):
        assert marker not in doc, marker
