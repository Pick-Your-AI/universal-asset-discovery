"""Tests for the signed agent update contract (UAD-E03-WP13-T01).

Standard library only; compatible with Python 3.12+. The package is imported
by dotted name (pytest runs with PYTHONPATH=packages).
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

from uad_agent_updates.agent_updates import (
    AGENT_SCOPE,
    AgentUpdateStore,
    parse_version,
    run_fixture,
    sign_manifest,
    verify_signature,
)

REPO_ROOT = Path(__file__).resolve().parents[3]
assert (REPO_ROOT / "packages" / "uad_agent_updates").is_dir(), "repo root resolution is off"

FIXTURE_PATH = REPO_ROOT / "tests" / "fixtures" / "planning" / "e03" / "agent-updates.json"


def test_fixture_cases_replay() -> None:
    fixture = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
    assert fixture["synthetic_only"] is True
    failures = run_fixture(fixture)
    assert not failures, "\n".join(failures)


def test_signature_verification_is_deterministic_and_tamper_evident() -> None:
    manifest = {
        "manifest_id": "man-det",
        "agent_scope": AGENT_SCOPE,
        "version": "1.1.0",
        "schema_version": 2,
        "channel": "stable",
        "artifact_digest": "a" * 64,
        "artifact_size": 4096,
    }
    signature = sign_manifest(manifest, "key-det")
    signed = {**manifest, "key_id": "key-det", "signature": signature}
    assert verify_signature(signed) is True
    assert sign_manifest(manifest, "key-det") == signature
    tampered = dict(signed)
    tampered["version"] = "9.9.9"
    assert verify_signature(tampered) is False
    wrong_key = dict(signed)
    wrong_key["key_id"] = "key-other"
    assert verify_signature(wrong_key) is False


def test_tampered_fixture_and_backwards_schema_keep_prior_version() -> None:
    store = AgentUpdateStore()
    digest = hashlib.sha256(b"recoverable-artifact").hexdigest()
    manifest = {
        "manifest_id": "man-rec",
        "agent_scope": AGENT_SCOPE,
        "version": "1.2.0",
        "schema_version": 2,
        "channel": "stable",
        "artifact_digest": digest,
        "artifact_size": 1024,
    }
    signature = sign_manifest(manifest, "key-rec")
    submitted = store.apply({
        "operation": "submit_manifest",
        "manifest": {**manifest, "key_id": "key-rec", "signature": signature},
    })
    assert submitted["disposition"] == "accepted"
    staged = store.apply({
        "operation": "stage_update",
        "manifest_id": "man-rec",
        "artifact_bytes": "recoverable-artifact",
    })
    assert staged["disposition"] == "accepted"
    store.apply({"operation": "tamper_staged", "artifact_bytes": "evil-replacement"})
    tampered_commit = store.apply({"operation": "commit_update"})
    assert tampered_commit["reason"] == "tampered_artifact"
    status = store.apply({"operation": "status"})["status"]
    assert status["current_version"] == "1.0.0"
    recovered = store.apply({"operation": "recover_interrupted"})
    assert recovered["outcome"] == "discarded_tampered_stage"

    # Backwards schema is rejected and the prior version remains active.
    backwards = {
        "manifest_id": "man-back",
        "agent_scope": AGENT_SCOPE,
        "version": "2.0.0",
        "schema_version": 1,
        "channel": "stable",
        "artifact_digest": digest,
        "artifact_size": 1024,
    }
    signature_back = sign_manifest(backwards, "key-rec")
    store.apply({
        "operation": "submit_manifest",
        "manifest": {**backwards, "key_id": "key-rec", "signature": signature_back},
    })
    refused = store.apply({
        "operation": "stage_update",
        "manifest_id": "man-back",
        "artifact_bytes": "recoverable-artifact",
        "current": {"version": [1, 5, 0], "schema_version": 3, "channel": "stable"},
    })
    assert refused["reason"] == "backwards_schema_rejected"
    assert store.apply({"operation": "status"})["status"]["current_version"] == "1.0.0"


def test_no_automatic_policy_widening() -> None:
    store = AgentUpdateStore()
    digest = hashlib.sha256(b"beta-artifact").hexdigest()
    manifest = {
        "manifest_id": "man-beta",
        "agent_scope": AGENT_SCOPE,
        "version": "1.1.0",
        "schema_version": 2,
        "channel": "beta",
        "artifact_digest": digest,
        "artifact_size": 1024,
    }
    signature = sign_manifest(manifest, "key-widen")
    store.apply({
        "operation": "submit_manifest",
        "manifest": {**manifest, "key_id": "key-widen", "signature": signature},
    })
    refused = store.apply({
        "operation": "stage_update",
        "manifest_id": "man-beta",
        "artifact_bytes": "beta-artifact",
    })
    assert refused["reason"] == "channel_gate_refused"
    status = store.apply({"operation": "status"})["status"]
    assert status["current_channel"] == "stable"
    assert status["staged_manifest_id"] is None


def test_version_parser_is_strict() -> None:
    assert parse_version("1.2.3") == (1, 2, 3)
    assert parse_version("1.0.0") == (1, 0, 0)
    assert parse_version("01.2.3") is None
    assert parse_version("1.2") == (1, 2)
    assert parse_version("1.2.x") is None
    assert parse_version("") is None
    assert parse_version(None) is None
