"""Signed agent update contract (UAD-E03-WP13-T01, #316).

Defines signed artifact verification, staged installation, version/channel
gates and interrupted-update recovery, scoped to UAD agent software only —
never upstream client upgrades. Standard library only; Python 3.12+.

Rules:

* Every manifest is agent-scoped (``agent_scope: "uad_agent"``); artifacts
  for upstream clients (Folding@home, BOINC, ...) are refused
  (``out_of_scope_artifact``).
* A manifest carries an artifact digest and an HMAC-SHA256 signature over the
  canonical manifest body bound to a registered key id. Synthetic keys are
  derived deterministically from the key id — no key material lives in
  fixtures or manifests.
* Staged installation: ``stage_update`` verifies version, schema and channel
  gates plus the artifact hash before anything is staged; the current agent
  version stays active until a successful ``commit_update``.
* Version/channel gates: an older or equal version is refused
  (``version_not_newer_refused``); a manifest schema lower than the current
  schema is refused (``backwards_schema_rejected``); a stable agent never
  accepts a beta manifest (``channel_gate_refused``). Channels never widen
  automatically.
* Interrupted updates: a tampered staged artifact fails the commit with
  ``tampered_artifact`` and is discarded by ``recover_interrupted``; the
  prior version remains active and recoverable throughout.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import hashlib
import hmac
import json
from typing import Any

CONTRACT_VERSION = "1.0.0"
AGENT_SCOPE = "uad_agent"
VALID_CHANNELS = ("stable", "beta")

SIGNED_FIELDS = (
    "manifest_id",
    "agent_scope",
    "version",
    "schema_version",
    "channel",
    "artifact_digest",
    "artifact_size",
    "key_id",
)


def _key_bytes(key_id: str) -> bytes:
    """Deterministic synthetic key material; never stored in fixtures."""
    return hashlib.sha256(f"synth-key:{key_id}".encode("utf-8")).digest()


def _canonical_body(manifest: dict[str, Any]) -> bytes:
    body = {field: manifest.get(field) for field in SIGNED_FIELDS}
    return json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")


def sign_manifest(manifest: dict[str, Any], key_id: str) -> str:
    """Compute the HMAC-SHA256 signature over the canonical manifest body."""
    signed = dict(manifest)
    signed["key_id"] = key_id
    signed.pop("signature", None)
    return hmac.new(_key_bytes(key_id), _canonical_body(signed), hashlib.sha256).hexdigest()


def verify_signature(manifest: dict[str, Any]) -> bool:
    """Verify the manifest signature against the key id it claims."""
    key_id = manifest.get("key_id")
    signature = manifest.get("signature")
    if not isinstance(key_id, str) or not key_id:
        return False
    if not isinstance(signature, str) or not signature:
        return False
    expected = sign_manifest(manifest, key_id)
    return hmac.compare_digest(expected, signature)


def parse_version(version: Any) -> tuple[int, ...] | None:
    if not isinstance(version, str):
        return None
    parts = version.split(".")
    if not parts or not all(part.isdigit() and not (len(part) > 1 and part.startswith("0")) for part in parts):
        return None
    return tuple(int(part) for part in parts)


def _sha256(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


@dataclass
class AgentUpdateStore:
    """In-memory reference store for signed agent updates."""

    manifests: dict[str, dict[str, Any]] = field(default_factory=dict)
    staged: dict[str, Any] | None = None
    current: dict[str, Any] = field(default_factory=lambda: {
        "version": (1, 0, 0),
        "schema_version": 1,
        "channel": "stable",
    })

    # -- manifest submission ---------------------------------------------------

    def submit_manifest(self, operation: dict[str, Any]) -> dict[str, Any]:
        manifest = operation.get("manifest")
        if not isinstance(manifest, dict):
            return {"disposition": "refused", "reason": "invalid_manifest_shape"}
        manifest_id = str(manifest.get("manifest_id") or "")
        if not manifest_id:
            return {"disposition": "refused", "reason": "invalid_manifest_shape"}
        if manifest_id in self.manifests:
            return {"disposition": "refused", "reason": "duplicate_manifest"}
        if manifest.get("agent_scope") != AGENT_SCOPE:
            return {"disposition": "refused", "reason": "out_of_scope_artifact"}
        channel = manifest.get("channel")
        if channel not in VALID_CHANNELS:
            return {"disposition": "refused", "reason": "invalid_channel"}
        version = parse_version(manifest.get("version"))
        if version is None:
            return {"disposition": "refused", "reason": "invalid_version_format"}
        schema_version = manifest.get("schema_version")
        if not isinstance(schema_version, int) or schema_version < 1:
            return {"disposition": "refused", "reason": "invalid_schema_version"}
        digest = manifest.get("artifact_digest")
        if not isinstance(digest, str) or len(digest) != 64 or any(
            c not in "0123456789abcdef" for c in digest
        ):
            return {"disposition": "refused", "reason": "invalid_digest_shape"}
        if not isinstance(manifest.get("artifact_size"), int) or manifest["artifact_size"] <= 0:
            return {"disposition": "refused", "reason": "invalid_manifest_shape"}
        if not verify_signature(manifest):
            return {"disposition": "refused", "reason": "invalid_signature"}

        record = {
            "contract_version": CONTRACT_VERSION,
            "manifest": {
                **{field: manifest.get(field) for field in SIGNED_FIELDS},
                "version_tuple": list(version),
                "signature": manifest["signature"],
                "status": "verified",
            },
        }
        self.manifests[manifest_id] = record
        return {"disposition": "accepted", "reason": "ok", "record": record}

    # -- staged installation ---------------------------------------------------

    def stage_update(self, operation: dict[str, Any]) -> dict[str, Any]:
        manifest_id = str(operation.get("manifest_id") or "")
        record = self.manifests.get(manifest_id)
        if record is None:
            return {"disposition": "refused", "reason": "unknown_manifest"}
        manifest = record["manifest"]
        current = operation.get("current") or self.current

        version = tuple(manifest["version_tuple"])
        if version <= tuple(current["version"]):
            return {"disposition": "refused", "reason": "version_not_newer_refused"}
        if manifest["schema_version"] < current["schema_version"]:
            return {"disposition": "refused", "reason": "backwards_schema_rejected"}
        if current["channel"] == "stable" and manifest["channel"] != "stable":
            return {"disposition": "refused", "reason": "channel_gate_refused"}

        artifact_bytes = operation.get("artifact_bytes")
        if not isinstance(artifact_bytes, str) or not artifact_bytes:
            return {"disposition": "refused", "reason": "invalid_artifact_bytes"}
        if _sha256(artifact_bytes) != manifest["artifact_digest"]:
            return {"disposition": "refused", "reason": "tampered_artifact"}

        self.staged = {
            "manifest_id": manifest_id,
            "artifact_bytes": artifact_bytes,
            "digest": manifest["artifact_digest"],
        }
        return {
            "disposition": "accepted",
            "reason": "ok",
            "staged": {"manifest_id": manifest_id, "digest": manifest["artifact_digest"]},
        }

    def commit_update(self, operation: dict[str, Any] | None = None) -> dict[str, Any]:
        if self.staged is None:
            return {"disposition": "refused", "reason": "nothing_staged"}
        record = self.manifests.get(self.staged["manifest_id"])
        if record is None:
            self.staged = None
            return {"disposition": "refused", "reason": "unknown_manifest"}
        manifest = record["manifest"]
        if _sha256(self.staged["artifact_bytes"]) != manifest["artifact_digest"]:
            return {"disposition": "refused", "reason": "tampered_artifact"}
        self.current = {
            "version": tuple(manifest["version_tuple"]),
            "schema_version": manifest["schema_version"],
            "channel": manifest["channel"],
        }
        self.staged = None
        return {
            "disposition": "accepted",
            "reason": "ok",
            "current": {
                "version": ".".join(str(part) for part in self.current["version"]),
                "schema_version": self.current["schema_version"],
                "channel": self.current["channel"],
            },
        }

    def tamper_staged(self, operation: dict[str, Any]) -> dict[str, Any]:
        """Simulate an attacker replacing the staged artifact bytes."""
        if self.staged is None:
            return {"disposition": "refused", "reason": "nothing_staged"}
        artifact_bytes = operation.get("artifact_bytes")
        if not isinstance(artifact_bytes, str) or not artifact_bytes:
            return {"disposition": "refused", "reason": "invalid_artifact_bytes"}
        self.staged["artifact_bytes"] = artifact_bytes
        return {"disposition": "accepted", "reason": "ok"}

    def recover_interrupted(self) -> dict[str, Any]:
        """Validate or discard a staged artifact after an interrupted update."""
        if self.staged is None:
            return {"disposition": "accepted", "reason": "ok", "outcome": "nothing_staged"}
        record = self.manifests.get(self.staged["manifest_id"])
        if record is None or _sha256(self.staged["artifact_bytes"]) != record["manifest"]["artifact_digest"]:
            self.staged = None
            return {
                "disposition": "accepted",
                "reason": "ok",
                "outcome": "discarded_tampered_stage",
            }
        return {
            "disposition": "accepted",
            "reason": "ok",
            "outcome": "recoverable",
            "manifest_id": self.staged["manifest_id"],
        }

    def status(self) -> dict[str, Any]:
        return {
            "disposition": "accepted",
            "reason": "ok",
            "status": {
                "current_version": ".".join(str(part) for part in self.current["version"]),
                "current_schema_version": self.current["schema_version"],
                "current_channel": self.current["channel"],
                "staged_manifest_id": self.staged["manifest_id"] if self.staged else None,
            },
        }

    def apply(self, operation: dict[str, Any]) -> dict[str, Any]:
        op_type = operation.get("operation", "submit_manifest")
        if op_type == "submit_manifest":
            return self.submit_manifest(operation)
        if op_type == "stage_update":
            return self.stage_update(operation)
        if op_type == "commit_update":
            return self.commit_update()
        if op_type == "tamper_staged":
            return self.tamper_staged(operation)
        if op_type == "recover_interrupted":
            return self.recover_interrupted()
        if op_type == "status":
            return self.status()
        return {"disposition": "refused", "reason": "unknown_operation"}


def run_fixture(fixture: dict[str, Any]) -> list[str]:
    """Replay an agent-updates fixture case list against one store per case."""
    failures: list[str] = []
    for case in fixture["cases"]:
        store = AgentUpdateStore()
        if "initial_current" in case:
            store.current = {
                "version": tuple(case["initial_current"]["version"]),
                "schema_version": case["initial_current"]["schema_version"],
                "channel": case["initial_current"]["channel"],
            }
        default_bytes = case.get("artifact_bytes")
        for position, operation in enumerate(case["ops"]):
            payload = dict(operation)
            payload.pop("operation", None)
            if payload.get("auto_digest") is True:
                payload.pop("auto_digest")
                manifest = payload.setdefault("manifest", {})
                manifest["artifact_digest"] = _sha256(str(default_bytes))
            if payload.get("sign_with") is not None:
                key_id = payload.pop("sign_with")
                manifest = payload.setdefault("manifest", {})
                manifest["key_id"] = key_id
                manifest["signature"] = sign_manifest(manifest, key_id)
            if operation.get("operation") == "stage_update" and "artifact_bytes" not in payload:
                payload["artifact_bytes"] = default_bytes
            result = store.apply({"operation": operation.get("operation"), **payload})
            expect = case["expects"][position]
            if result["disposition"] != expect["disposition"]:
                failures.append(
                    f"{case['name']} op[{position}]: expected {expect['disposition']}, got {result['disposition']} ({result.get('reason')})"
                )
                continue
            if result["disposition"] == "refused" and result["reason"] != expect.get("reason"):
                failures.append(
                    f"{case['name']} op[{position}]: expected reason {expect.get('reason')}, got {result['reason']}"
                )
            if expect.get("outcome") is not None and result.get("outcome") != expect["outcome"]:
                failures.append(
                    f"{case['name']} op[{position}]: expected outcome {expect['outcome']}, got {result.get('outcome')}"
                )
        if "final_status" in case:
            actual = store.status()["status"]
            for key, value in case["final_status"].items():
                if actual.get(key) != value:
                    failures.append(
                        f"{case['name']}: expected status {key}={value}, got {actual.get(key)}"
                    )
    return failures
