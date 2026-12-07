#!/usr/bin/env python3
"""Compatible API rollout verifier and local rolling handoff harness.

Covers UAD-E17-WP11 (#1267), UAD-E17-WP11-T01 (#1288), and
UAD-E17-WP11-T01-ST01 (#1311).

Python 3.12+ standard library only; 100% offline; synthetic fixtures only.
"""
from __future__ import annotations

import argparse
from dataclasses import dataclass
import hashlib
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import re
import socket
import sqlite3
import sys
import threading
import time
from typing import Any
import uuid

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parents[1]
DEFAULT_ROLLOUT_PATH = HERE / "rollout.yaml"
DEFAULT_IMAGE_MANIFEST = REPO_ROOT / "deploy" / "images" / "image-manifest.json"
DEFAULT_EXPAND_MANIFEST = (
    REPO_ROOT
    / "database"
    / "migrate"
    / "releases"
    / "synthetic"
    / "0002_display_name_expand"
    / "manifest.json"
)

THREE_COLLECTIONS: tuple[str, ...] = (
    "user_data",
    "hardware_catalog",
    "software_catalog",
)
FORBIDDEN_CATALOG_KEYS: frozenset[str] = frozenset(
    {"serial_number", "device_id", "tenant_id", "raw_payload", "raw_value"}
)
FORBIDDEN_WORKLOAD_KEYS: frozenset[str] = frozenset(
    {
        "workload_started",
        "benchmark",
        "control",
        "start_compute",
        "project_attach",
        "fold_slot_start",
    }
)
REQUIRED_OBSERVATION_FIELDS: tuple[str, ...] = (
    "tenant_id",
    "device_id",
    "observation_id",
    "source_id",
    "source_record_id",
    "observed_at",
    "ingested_at",
    "collector_version",
    "schema_version",
    "raw_value",
    "normalized_value",
)
UUID_RE = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$",
    re.IGNORECASE,
)
SHA256_PIN_RE = re.compile(r"^sha256:[0-9a-f]{64}$")


class RolloutConfigError(ValueError):
    """Fail-closed rollout manifest validation error."""

    def __init__(self, code: str, message: str) -> None:
        self.code = code
        super().__init__(f"{code}: {message}")


class IngestValidationError(ValueError):
    """Fail-closed synthetic observation batch validation error."""

    def __init__(self, code: str, message: str, status_code: int = 400) -> None:
        self.code = code
        self.status_code = status_code
        super().__init__(f"{code}: {message}")


class CatalogIsolationError(ValueError):
    """Raised when unit-specific data attempts to enter a catalog collection."""


class IdempotencyConflictError(Exception):
    """Raised when the same idempotency key is reused with different payload."""

    def __init__(self, idempotency_key: str, existing_digest: str, new_digest: str) -> None:
        self.idempotency_key = idempotency_key
        self.existing_digest = existing_digest
        self.new_digest = new_digest
        super().__init__(
            f"idempotency_conflict for {idempotency_key}: "
            f"existing={existing_digest[:12]} new={new_digest[:12]}"
        )


class DrainAbortedError(RuntimeError):
    """Raised when an uncommitted in-flight request is aborted on drain deadline."""


# ---------------------------------------------------------------------------
# Pure-stdlib YAML subset parser for deploy/api/rollout.yaml
# ---------------------------------------------------------------------------


def _strip_yaml_comment(line: str) -> str:
    in_single = False
    in_double = False
    for idx, ch in enumerate(line):
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == "#" and not in_single and not in_double:
            if idx == 0 or line[idx - 1].isspace():
                return line[:idx].rstrip()
    return line.rstrip()


def _parse_scalar(raw: str) -> Any:
    val = raw.strip()
    if val == "":
        return ""
    if (val.startswith('"') and val.endswith('"')) or (
        val.startswith("'") and val.endswith("'")
    ):
        if len(val) >= 2:
            return val[1:-1]
    low = val.lower()
    if low == "true":
        return True
    if low == "false":
        return False
    if low in {"null", "~"}:
        return None
    if val.startswith("[") and val.endswith("]"):
        inner = val[1:-1].strip()
        if not inner:
            return []
        return [_parse_scalar(part) for part in inner.split(",")]
    if re.fullmatch(r"-?[0-9]+", val):
        return int(val)
    if re.fullmatch(r"-?[0-9]+\.[0-9]+", val):
        return float(val)
    return val


def _split_key_value(text: str, lineno: int) -> tuple[str, str]:
    in_single = False
    in_double = False
    for idx, ch in enumerate(text):
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == ":" and not in_single and not in_double:
            if idx + 1 == len(text) or text[idx + 1].isspace():
                key = text[:idx].strip().strip("\"'")
                rest = text[idx + 1 :].strip()
                if not key:
                    raise RolloutConfigError("invalid_yaml", f"line {lineno}: empty mapping key")
                return key, rest
    raise RolloutConfigError("invalid_yaml", f"line {lineno}: expected 'key: value'")


def parse_yaml_mapping(text: str) -> dict[str, Any]:
    """Parse an indentation-based YAML mapping using Python stdlib only."""
    tokens: list[tuple[int, int, str]] = []
    for lineno, raw_line in enumerate(text.splitlines(), 1):
        if "\t" in raw_line[: len(raw_line) - len(raw_line.lstrip(" \t"))]:
            raise RolloutConfigError("invalid_yaml", f"line {lineno}: tab indentation forbidden")
        cleaned = _strip_yaml_comment(raw_line)
        if not cleaned.strip():
            continue
        indent = len(cleaned) - len(cleaned.lstrip(" "))
        tokens.append((lineno, indent, cleaned.strip()))

    if not tokens:
        raise RolloutConfigError("invalid_yaml", "YAML document is empty")

    def _parse_block(index: int, expected_indent: int) -> tuple[Any, int]:
        _, indent, content = tokens[index]
        if indent != expected_indent:
            raise RolloutConfigError(
                "invalid_yaml",
                f"line {tokens[index][0]}: unexpected indent {indent}, expected {expected_indent}",
            )
        if content.startswith("- ") or content == "-":
            items: list[Any] = []
            while index < len(tokens):
                lineno, cur_indent, cur = tokens[index]
                if cur_indent < expected_indent:
                    break
                if cur_indent != expected_indent:
                    raise RolloutConfigError(
                        "invalid_yaml", f"line {lineno}: misaligned list item"
                    )
                if not (cur.startswith("- ") or cur == "-"):
                    break
                rest = cur[1:].strip()
                index += 1
                if not rest:
                    if index >= len(tokens) or tokens[index][1] <= expected_indent:
                        items.append(None)
                    else:
                        nested, index = _parse_block(index, tokens[index][1])
                        items.append(nested)
                elif ":" in rest and not rest.startswith(('"', "'", "[")):
                    # Inline mapping item under list entry.
                    k, v = _split_key_value(rest, lineno)
                    entry: dict[str, Any] = {k: _parse_scalar(v) if v else {}}
                    if not v and index < len(tokens) and tokens[index][1] > expected_indent:
                        nested, index = _parse_block(index, tokens[index][1])
                        entry[k] = nested
                    if index < len(tokens) and tokens[index][1] > expected_indent:
                        extra, index = _parse_block(index, tokens[index][1])
                        if not isinstance(extra, dict):
                            raise RolloutConfigError(
                                "invalid_yaml", f"line {lineno}: expected mapping continuation"
                            )
                        entry.update(extra)
                    items.append(entry)
                else:
                    items.append(_parse_scalar(rest))
            return items, index

        mapping: dict[str, Any] = {}
        while index < len(tokens):
            lineno, cur_indent, cur = tokens[index]
            if cur_indent < expected_indent:
                break
            if cur_indent > expected_indent:
                raise RolloutConfigError(
                    "invalid_yaml", f"line {lineno}: unexpected indentation {cur_indent}"
                )
            if cur.startswith("- ") or cur == "-":
                break
            key, rest = _split_key_value(cur, lineno)
            if key in mapping:
                raise RolloutConfigError("invalid_yaml", f"line {lineno}: duplicate key {key!r}")
            index += 1
            if rest:
                mapping[key] = _parse_scalar(rest)
            else:
                if index >= len(tokens) or tokens[index][1] <= expected_indent:
                    mapping[key] = {}
                else:
                    child, index = _parse_block(index, tokens[index][1])
                    mapping[key] = child
        return mapping, index

    parsed, next_idx = _parse_block(0, tokens[0][1])
    if next_idx != len(tokens):
        raise RolloutConfigError(
            "invalid_yaml", f"line {tokens[next_idx][0]}: trailing unparsed content"
        )
    if not isinstance(parsed, dict):
        raise RolloutConfigError("invalid_yaml", "top-level YAML value must be a mapping")
    return parsed


# ---------------------------------------------------------------------------
# Manifest loading and fail-closed contract validation
# ---------------------------------------------------------------------------


def load_rollout_manifest(path: Path = DEFAULT_ROLLOUT_PATH) -> dict[str, Any]:
    """Load and parse deploy/api/rollout.yaml."""
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise RolloutConfigError("missing_manifest", f"cannot read {path}: {exc}") from exc
    return parse_yaml_mapping(text)


def _require_dict(parent: dict[str, Any], key: str, prefix: str) -> dict[str, Any]:
    val = parent.get(key)
    if not isinstance(val, dict):
        raise RolloutConfigError("invalid_manifest", f"{prefix}.{key} must be a mapping")
    return val


def validate_rollout_manifest(
    manifest: dict[str, Any],
    *,
    image_manifest_path: Path = DEFAULT_IMAGE_MANIFEST,
    expand_manifest_path: Path = DEFAULT_EXPAND_MANIFEST,
) -> dict[str, Any]:
    """Validate all rollout, readiness, drain, idempotency, and isolation invariants."""
    if manifest.get("kind") != "APIRolloutManifest":
        raise RolloutConfigError("invalid_manifest", "kind must be APIRolloutManifest")
    if manifest.get("rollout_schema_version") != "1.0.0":
        raise RolloutConfigError("invalid_manifest", "rollout_schema_version must be '1.0.0'")

    meta = _require_dict(manifest, "metadata", "root")
    if meta.get("service") != "uad-api":
        raise RolloutConfigError("invalid_manifest", "metadata.service must be 'uad-api'")
    if meta.get("non_production_fixtures_only") is not True:
        raise RolloutConfigError(
            "invalid_manifest", "metadata.non_production_fixtures_only must be true"
        )

    image = _require_dict(manifest, "image", "root")
    if image.get("name") != "uad-api":
        raise RolloutConfigError("invalid_image", "image.name must be 'uad-api'")
    digest = str(image.get("pinned_digest", ""))
    if not SHA256_PIN_RE.fullmatch(digest):
        raise RolloutConfigError("unpinned_image", f"image.pinned_digest must be sha256-pinned: {digest!r}")
    uid = image.get("run_as_uid")
    gid = image.get("run_as_gid")
    if not isinstance(uid, int) or isinstance(uid, bool) or uid <= 0:
        raise RolloutConfigError("root_user_forbidden", "image.run_as_uid must be positive non-root int")
    if not isinstance(gid, int) or isinstance(gid, bool) or gid <= 0:
        raise RolloutConfigError("root_user_forbidden", "image.run_as_gid must be positive non-root int")
    if image.get("read_only_root_filesystem") is not True:
        raise RolloutConfigError("writable_rootfs_forbidden", "image.read_only_root_filesystem must be true")
    if image.get("port") != 8080:
        raise RolloutConfigError("invalid_port", "image.port must equal documented API port 8080")
    if image.get("local_bind_host") not in {"127.0.0.1", "localhost", "::1"}:
        raise RolloutConfigError("non_loopback_bind", "image.local_bind_host must be loopback")
    if image.get("writable_mounts") != ["/tmp", "/run/uad-api"]:
        raise RolloutConfigError("invalid_mounts", "image.writable_mounts must be ['/tmp', '/run/uad-api']")

    if image_manifest_path.is_file():
        img_spec = json.loads(image_manifest_path.read_text(encoding="utf-8"))["images"]["api"]
        if img_spec["user"]["uid"] != uid or img_spec["user"]["gid"] != gid:
            raise RolloutConfigError("image_manifest_mismatch", "UID/GID differs from image-manifest.json")
        if img_spec["stages"][-1]["digest"] != digest:
            raise RolloutConfigError("image_manifest_mismatch", "pinned_digest differs from runtime stage digest")

    schema_compat = _require_dict(manifest, "schema_compatibility", "root")
    if schema_compat.get("migration_ledger_table") != "public.uad_migration_ledger":
        raise RolloutConfigError("invalid_schema_compat", "migration_ledger_table must be public.uad_migration_ledger")
    if schema_compat.get("require_ledger_checksum_match") is not True:
        raise RolloutConfigError("invalid_schema_compat", "require_ledger_checksum_match must be true")

    window = _require_dict(schema_compat, "supported_expand_window", "schema_compatibility")
    allowed_revs = window.get("allowed_revisions")
    if allowed_revs != ["0002"]:
        raise RolloutConfigError(
            "invalid_expand_window", f"allowed_revisions must be ['0002'], got {allowed_revs!r}"
        )
    if window.get("required_phase") != "expand":
        raise RolloutConfigError("invalid_expand_window", "required_phase must be 'expand'")
    if window.get("required_readers") != [1, 2]:
        raise RolloutConfigError("invalid_expand_window", "required_readers must be [1, 2]")
    if window.get("supported_api_versions") != ["1.0.0", "1.1.0"]:
        raise RolloutConfigError("invalid_expand_window", "supported_api_versions must be ['1.0.0', '1.1.0']")
    blocked = set(window.get("blocked_revisions") or [])
    if not {"0001", "0003"} <= blocked:
        raise RolloutConfigError("invalid_expand_window", "blocked_revisions must include '0001' and '0003'")
    if window.get("block_missing_revision") is not True or window.get("block_pending_migrations") is not True:
        raise RolloutConfigError("invalid_expand_window", "missing revisions and pending migrations must block readiness")

    if expand_manifest_path.is_file():
        expand_spec = json.loads(expand_manifest_path.read_text(encoding="utf-8"))
        if expand_spec["phase"] != window["required_phase"] or expand_spec["readers"] != window["required_readers"]:
            raise RolloutConfigError("expand_manifest_mismatch", "expand window disagrees with 0002_display_name_expand")

    probes = _require_dict(manifest, "probes", "root")
    liveness = _require_dict(probes, "liveness", "probes")
    readiness = _require_dict(probes, "readiness", "probes")
    ingest = _require_dict(probes, "ingest", "probes")
    if liveness.get("path") != "/healthz" or liveness.get("expected_status") != 200:
        raise RolloutConfigError("invalid_probes", "liveness probe must target GET /healthz expecting 200")
    if readiness.get("path") != "/readyz" or readiness.get("expected_status") != 200 or readiness.get("blocked_status") != 503:
        raise RolloutConfigError("invalid_probes", "readiness probe must target GET /readyz (200 ready / 503 blocked)")
    if readiness.get("require_schema_in_window") is not True or readiness.get("require_no_pending_migrations") is not True or readiness.get("require_not_draining") is not True:
        raise RolloutConfigError("invalid_probes", "readiness must gate on schema window, pending migrations, and drain state")
    if ingest.get("path") != "/v1/observations:batch" or ingest.get("method") != "POST":
        raise RolloutConfigError("invalid_probes", "ingest route must be POST /v1/observations:batch")

    strategy = _require_dict(manifest, "rolling_strategy", "root")
    if strategy.get("max_unavailable") != 0:
        raise RolloutConfigError("invalid_strategy", "rolling_strategy.max_unavailable must be 0")
    if not isinstance(strategy.get("max_surge"), int) or strategy["max_surge"] < 1:
        raise RolloutConfigError("invalid_strategy", "rolling_strategy.max_surge must be >= 1")
    if strategy.get("block_unready_candidate_traffic") is not True:
        raise RolloutConfigError("invalid_strategy", "block_unready_candidate_traffic must be true")

    drain = _require_dict(strategy, "drain", "rolling_strategy")
    if drain.get("stop_accepting_new_requests") is not True or drain.get("reject_new_requests_status") != 503:
        raise RolloutConfigError("invalid_drain_policy", "drain must reject new requests with HTTP 503")
    deadline_ms = drain.get("drain_deadline_ms")
    shutdown_ms = drain.get("graceful_shutdown_timeout_ms")
    if not isinstance(deadline_ms, int) or deadline_ms <= 0:
        raise RolloutConfigError("invalid_drain_policy", "drain_deadline_ms must be > 0")
    if not isinstance(shutdown_ms, int) or shutdown_ms < deadline_ms:
        raise RolloutConfigError("invalid_drain_policy", "graceful_shutdown_timeout_ms must be >= drain_deadline_ms")
    if drain.get("on_deadline_exceeded") != "return_retryable_status" or drain.get("retryable_status") != 503:
        raise RolloutConfigError("invalid_drain_policy", "drain deadline exceeded must return retryable HTTP 503")
    if drain.get("abort_uncommitted_on_deadline") is not True or drain.get("preserve_committed_on_drain") is not True:
        raise RolloutConfigError("invalid_drain_policy", "drain must abort uncommitted work and preserve committed state")

    idem = _require_dict(manifest, "idempotency", "root")
    if idem.get("require_idempotency_key") is not True or idem.get("preserve_on_retry") is not True:
        raise RolloutConfigError("invalid_idempotency_policy", "idempotency key must be required and preserved on retry")
    if idem.get("yield_single_receipt_and_record") is not True:
        raise RolloutConfigError("invalid_idempotency_policy", "yield_single_receipt_and_record must be true")
    if idem.get("storage_schema") != "user_data":
        raise RolloutConfigError("invalid_idempotency_policy", "idempotency records must live in user_data schema")
    if idem.get("scope_fields") != ["tenant_id", "source_id", "source_record_id"]:
        raise RolloutConfigError("invalid_idempotency_policy", "scope_fields must match canonical lineage tuple")

    arch = _require_dict(manifest, "architectural_constraints", "root")
    if tuple(arch.get("independent_schemas") or ()) != THREE_COLLECTIONS:
        raise RolloutConfigError("invalid_architecture", f"independent_schemas must be {list(THREE_COLLECTIONS)}")
    if arch.get("unit_records_schema") != "user_data" or arch.get("ingest_writes_schema") != "user_data":
        raise RolloutConfigError("invalid_architecture", "unit records and ingest writes must target user_data")
    if arch.get("preserve_source_lineage") is not True or arch.get("keep_unverified_fields_explicit") is not True:
        raise RolloutConfigError("invalid_architecture", "source lineage and explicit unverified markers must be preserved")
    if arch.get("passive_discovery_only") is not True or arch.get("compute_opt_in_default") is not False:
        raise RolloutConfigError("invalid_architecture", "passive_discovery_only must be true and compute_opt_in_default false")

    return manifest


# ---------------------------------------------------------------------------
# Expand-schema readiness evaluation
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class SchemaState:
    """Observed migration ledger and schema compatibility state for one API instance."""

    current_revision: str | None
    pending_migrations: tuple[str, ...] = ()
    applied_phase: str = "expand"
    active_readers: tuple[int, ...] = (1, 2)
    ledger_checksum_valid: bool = True
    database_reachable: bool = True


@dataclass(frozen=True)
class ReadinessDecision:
    """Result of probing /readyz against the expand-schema rollout contract."""

    ready: bool
    status_code: int
    reason: str
    current_revision: str | None
    pending_migrations: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "ready": self.ready,
            "status_code": self.status_code,
            "reason": self.reason,
            "current_revision": self.current_revision,
            "pending_migrations": list(self.pending_migrations),
        }


def evaluate_schema_readiness(
    schema_state: SchemaState,
    manifest: dict[str, Any],
    *,
    draining: bool = False,
) -> ReadinessDecision:
    """Evaluate readiness fail-closed against the declared expand-schema window."""
    if draining:
        return ReadinessDecision(
            ready=False,
            status_code=503,
            reason="instance_draining",
            current_revision=schema_state.current_revision,
            pending_migrations=schema_state.pending_migrations,
        )
    if not schema_state.database_reachable:
        return ReadinessDecision(
            ready=False,
            status_code=503,
            reason="database_unavailable",
            current_revision=schema_state.current_revision,
            pending_migrations=schema_state.pending_migrations,
        )

    window = manifest["schema_compatibility"]["supported_expand_window"]
    rev = schema_state.current_revision
    if rev is None or not str(rev).strip():
        return ReadinessDecision(
            ready=False,
            status_code=503,
            reason="missing_schema_revision",
            current_revision=schema_state.current_revision,
            pending_migrations=schema_state.pending_migrations,
        )
    if not schema_state.ledger_checksum_valid:
        return ReadinessDecision(
            ready=False,
            status_code=503,
            reason="ledger_checksum_mismatch",
            current_revision=rev,
            pending_migrations=schema_state.pending_migrations,
        )

    min_rev = str(window["min_schema_revision"])
    allowed = set(window["allowed_revisions"])
    blocked = set(window["blocked_revisions"])

    if rev in blocked or rev not in allowed:
        reason = "old_schema_revision" if rev < min_rev else "schema_revision_blocked"
        return ReadinessDecision(
            ready=False,
            status_code=503,
            reason=reason,
            current_revision=rev,
            pending_migrations=schema_state.pending_migrations,
        )

    if schema_state.pending_migrations and window.get("block_pending_migrations", True):
        return ReadinessDecision(
            ready=False,
            status_code=503,
            reason="pending_migrations",
            current_revision=rev,
            pending_migrations=schema_state.pending_migrations,
        )

    required_readers = set(window["required_readers"])
    if schema_state.applied_phase != window["required_phase"] or not (
        required_readers <= set(schema_state.active_readers)
    ):
        return ReadinessDecision(
            ready=False,
            status_code=503,
            reason="schema_window_mismatch",
            current_revision=rev,
            pending_migrations=schema_state.pending_migrations,
        )

    return ReadinessDecision(
        ready=True,
        status_code=200,
        reason="ready",
        current_revision=rev,
        pending_migrations=(),
    )


# ---------------------------------------------------------------------------
# Three-collection durable store with idempotency preservation
# ---------------------------------------------------------------------------


def _canonical_json(payload: Any) -> str:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"))


def _sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _find_key_at_any_depth(obj: Any, forbidden: frozenset[str]) -> str | None:
    if isinstance(obj, dict):
        for key, value in obj.items():
            if str(key) in forbidden:
                return str(key)
            nested = _find_key_at_any_depth(value, forbidden)
            if nested is not None:
                return nested
    elif isinstance(obj, list):
        for item in obj:
            nested = _find_key_at_any_depth(item, forbidden)
            if nested is not None:
                return nested
    return None


def validate_synthetic_batch(batch: Any) -> tuple[str, list[dict[str, Any]], str]:
    """Validate an observation batch and return (batch_id, observations, batch_digest)."""
    if not isinstance(batch, dict):
        raise IngestValidationError("malformed_batch", "batch body must be a JSON object")
    if batch.get("batch_version") != "1.0.0":
        raise IngestValidationError("unsupported_batch_version", "batch_version must be '1.0.0'")
    batch_id = batch.get("batch_id")
    if not isinstance(batch_id, str) or not UUID_RE.fullmatch(batch_id):
        raise IngestValidationError("malformed_batch", "batch_id must be a valid UUID")
    observations = batch.get("observations")
    if not isinstance(observations, list) or not observations:
        raise IngestValidationError("empty_batch", "observations must be a non-empty list")

    tenants: set[str] = set()
    devices: set[str] = set()
    for idx, obs in enumerate(observations):
        if not isinstance(obs, dict):
            raise IngestValidationError("malformed_observation", f"observation[{idx}] must be an object")
        missing = [field for field in REQUIRED_OBSERVATION_FIELDS if field not in obs]
        if missing:
            raise IngestValidationError(
                "missing_lineage_fields", f"observation[{idx}] missing {missing}"
            )
        for uuid_field in ("tenant_id", "device_id", "observation_id", "source_id"):
            if not isinstance(obs[uuid_field], str) or not UUID_RE.fullmatch(obs[uuid_field]):
                raise IngestValidationError(
                    "invalid_uuid", f"observation[{idx}].{uuid_field} must be a UUID"
                )
        tenants.add(obs["tenant_id"])
        devices.add(obs["device_id"])
        if len(tenants) > 1 or len(devices) > 1:
            raise IngestValidationError(
                "mixed_tenant_or_device",
                "batch must scope to one tenant_id and one device_id",
                status_code=403,
            )
        if obs["observed_at"] > obs["ingested_at"]:
            raise IngestValidationError(
                "invalid_timestamps", f"observation[{idx}] observed_at > ingested_at"
            )
        for key_container in ("raw_value", "normalized_value"):
            bad_wk = _find_key_at_any_depth(obs[key_container], FORBIDDEN_WORKLOAD_KEYS)
            if bad_wk is not None:
                raise IngestValidationError(
                    "passive_discovery_violation",
                    f"forbidden compute/workload key {bad_wk!r} in {key_container}",
                )
        norm = obs["normalized_value"]
        if not isinstance(norm, dict):
            raise IngestValidationError("invalid_normalized_value", "normalized_value must be a mapping")
        if norm.get("passive_only") is not True or norm.get("compute_opt_in") is not False:
            raise IngestValidationError(
                "passive_discovery_violation",
                "normalized_value must declare passive_only=true and compute_opt_in=false",
            )
        if norm.get("unverified") is not True:
            raise IngestValidationError(
                "unverified_flag_required",
                "normalized_value.unverified must remain explicitly true",
            )
        if obs.get("catalog_id") is not None or obs.get("match_confidence") is not None:
            raise IngestValidationError(
                "unmatched_catalog_must_be_null",
                "unverified observation must keep catalog_id=null and match_confidence=null",
            )

    digest = _sha256_text(_canonical_json(observations))
    return batch_id, observations, digest


@dataclass(frozen=True)
class IngestCommitResult:
    """Outcome of committing or replaying a synthetic ingest batch."""

    status_code: int
    outcome: str
    idempotency_key: str
    receipt_id: str
    logical_record_id: str
    observation_ids: tuple[str, ...]
    payload_sha256: str
    committed_now: bool

    def to_dict(self) -> dict[str, Any]:
        return {
            "status_code": self.status_code,
            "outcome": self.outcome,
            "idempotency_key": self.idempotency_key,
            "receipt_id": self.receipt_id,
            "logical_record_id": self.logical_record_id,
            "observation_ids": list(self.observation_ids),
            "payload_sha256": self.payload_sha256,
            "committed_now": self.committed_now,
        }


class ThreeCollectionRolloutStore:
    """Shared SQLite-backed store enforcing three-schema isolation and idempotency."""

    def __init__(self, db_path: str | Path = ":memory:") -> None:
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(
            str(db_path),
            isolation_level=None,
            check_same_thread=False,
        )
        self._init_schema()
        self.commit_count = 0
        self.receipt_count = 0
        self.duplicate_replay_count = 0
        self.conflict_count = 0
        self.aborted_in_flight_count = 0

    def _init_schema(self) -> None:
        with self._lock:
            self._conn.executescript(
                """
                PRAGMA foreign_keys = ON;
                CREATE TABLE IF NOT EXISTS user_data_raw_envelopes (
                    envelope_id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    device_id TEXT NOT NULL,
                    source_id TEXT NOT NULL,
                    source_record_id TEXT NOT NULL,
                    idempotency_key TEXT NOT NULL,
                    observed_at TEXT NOT NULL,
                    ingested_at TEXT NOT NULL,
                    collector_version TEXT NOT NULL,
                    schema_version TEXT NOT NULL,
                    raw_value_json TEXT NOT NULL,
                    payload_sha256 TEXT NOT NULL,
                    UNIQUE (tenant_id, source_id, source_record_id)
                );
                CREATE TABLE IF NOT EXISTS user_data_observations (
                    observation_id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    device_id TEXT NOT NULL,
                    envelope_id TEXT NOT NULL UNIQUE REFERENCES user_data_raw_envelopes(envelope_id),
                    source_id TEXT NOT NULL,
                    source_record_id TEXT NOT NULL,
                    observed_at TEXT NOT NULL,
                    ingested_at TEXT NOT NULL,
                    collector_version TEXT NOT NULL,
                    schema_version TEXT NOT NULL,
                    normalized_value_json TEXT NOT NULL,
                    catalog_id TEXT NULL,
                    match_confidence REAL NULL,
                    unverified INTEGER NOT NULL CHECK (unverified = 1),
                    passive_only INTEGER NOT NULL CHECK (passive_only = 1),
                    compute_opt_in INTEGER NOT NULL CHECK (compute_opt_in = 0)
                );
                CREATE TABLE IF NOT EXISTS user_data_idempotency_receipts (
                    tenant_id TEXT NOT NULL,
                    idempotency_key TEXT NOT NULL,
                    batch_id TEXT NOT NULL,
                    payload_sha256 TEXT NOT NULL,
                    receipt_id TEXT NOT NULL UNIQUE,
                    logical_record_id TEXT NOT NULL UNIQUE,
                    observation_ids_json TEXT NOT NULL,
                    committed_by_instance TEXT NOT NULL,
                    PRIMARY KEY (tenant_id, idempotency_key)
                );
                CREATE TABLE IF NOT EXISTS hardware_catalog_products (
                    product_id TEXT PRIMARY KEY,
                    manufacturer TEXT NOT NULL,
                    model_name TEXT NOT NULL,
                    specs_json TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS software_catalog_releases (
                    release_id TEXT PRIMARY KEY,
                    publisher TEXT NOT NULL,
                    product_name TEXT NOT NULL,
                    version TEXT NOT NULL,
                    metadata_json TEXT NOT NULL
                );
                """
            )

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def insert_catalog_record(self, schema_name: str, record: dict[str, Any]) -> None:
        """Insert a product record into hardware_catalog or software_catalog; reject unit data."""
        if schema_name not in {"hardware_catalog", "software_catalog"}:
            raise CatalogIsolationError(
                f"catalog insert requires hardware_catalog or software_catalog, got {schema_name!r}"
            )
        forbidden = _find_key_at_any_depth(record, FORBIDDEN_CATALOG_KEYS)
        if forbidden is not None:
            raise CatalogIsolationError(
                f"unit-specific field {forbidden!r} is forbidden inside {schema_name}"
            )
        with self._lock:
            if schema_name == "hardware_catalog":
                self._conn.execute(
                    "INSERT OR REPLACE INTO hardware_catalog_products VALUES (?, ?, ?, ?)",
                    (
                        str(record["product_id"]),
                        str(record["manufacturer"]),
                        str(record["model_name"]),
                        _canonical_json(record.get("specs", {})),
                    ),
                )
            else:
                self._conn.execute(
                    "INSERT OR REPLACE INTO software_catalog_releases VALUES (?, ?, ?, ?, ?)",
                    (
                        str(record["release_id"]),
                        str(record["publisher"]),
                        str(record["product_name"]),
                        str(record["version"]),
                        _canonical_json(record.get("metadata", {})),
                    ),
                )

    def commit_batch(
        self,
        *,
        instance_id: str,
        idempotency_key: str,
        batch: dict[str, Any],
        abort_event: threading.Event | None = None,
        hold_event: threading.Event | None = None,
        in_flight_entered: threading.Event | None = None,
    ) -> IngestCommitResult:
        """Persist a validated observation batch once; replay identical retries cleanly."""
        if not isinstance(idempotency_key, str) or not idempotency_key.strip():
            raise IngestValidationError("missing_idempotency_key", "Idempotency-Key header is required")
        normalized_key = idempotency_key.strip()
        batch_id, observations, payload_digest = validate_synthetic_batch(batch)
        tenant_id = observations[0]["tenant_id"]

        if hold_event is not None:
            if in_flight_entered is not None:
                in_flight_entered.set()
            while not hold_event.is_set():
                if abort_event is not None and abort_event.is_set():
                    with self._lock:
                        self.aborted_in_flight_count += 1
                    raise DrainAbortedError("drain_deadline_exceeded")
                time.sleep(0.005)

        if abort_event is not None and abort_event.is_set():
            with self._lock:
                self.aborted_in_flight_count += 1
            raise DrainAbortedError("drain_deadline_exceeded")

        with self._lock:
            existing = self._conn.execute(
                """
                SELECT payload_sha256, receipt_id, logical_record_id, observation_ids_json
                FROM user_data_idempotency_receipts
                WHERE tenant_id = ? AND idempotency_key = ?
                """,
                (tenant_id, normalized_key),
            ).fetchone()
            if existing is not None:
                prior_digest, receipt_id, logical_record_id, obs_ids_json = existing
                if prior_digest != payload_digest:
                    self.conflict_count += 1
                    raise IdempotencyConflictError(normalized_key, prior_digest, payload_digest)
                self.duplicate_replay_count += 1
                return IngestCommitResult(
                    status_code=202,
                    outcome="duplicate",
                    idempotency_key=normalized_key,
                    receipt_id=receipt_id,
                    logical_record_id=logical_record_id,
                    observation_ids=tuple(json.loads(obs_ids_json)),
                    payload_sha256=prior_digest,
                    committed_now=False,
                )

            receipt_id = "uad-receipt-v1/" + _sha256_text(
                f"{tenant_id}\x1f{normalized_key}\x1f{payload_digest}"
            )
            logical_record_id = "uad-logical-v1/" + _sha256_text(
                f"logical\x1f{tenant_id}\x1f{normalized_key}\x1f{payload_digest}"
            )
            obs_ids: list[str] = []

            self._conn.execute("BEGIN IMMEDIATE")
            try:
                for obs in observations:
                    envelope_id = str(
                        uuid.uuid5(
                            uuid.NAMESPACE_URL,
                            f"uad:env:{tenant_id}:{obs['source_id']}:{obs['source_record_id']}",
                        )
                    )
                    obs_id = str(
                        uuid.uuid5(
                            uuid.NAMESPACE_URL,
                            f"uad:obs:{tenant_id}:{obs['source_id']}:{obs['source_record_id']}",
                        )
                    )
                    raw_json = _canonical_json(obs["raw_value"])
                    norm_json = _canonical_json(obs["normalized_value"])
                    obs_sha = _sha256_text(raw_json)
                    self._conn.execute(
                        """
                        INSERT INTO user_data_raw_envelopes (
                            envelope_id, tenant_id, device_id, source_id, source_record_id,
                            idempotency_key, observed_at, ingested_at, collector_version,
                            schema_version, raw_value_json, payload_sha256
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            envelope_id,
                            obs["tenant_id"],
                            obs["device_id"],
                            obs["source_id"],
                            obs["source_record_id"],
                            normalized_key,
                            obs["observed_at"],
                            obs["ingested_at"],
                            obs["collector_version"],
                            obs["schema_version"],
                            raw_json,
                            obs_sha,
                        ),
                    )
                    self._conn.execute(
                        """
                        INSERT INTO user_data_observations (
                            observation_id, tenant_id, device_id, envelope_id, source_id,
                            source_record_id, observed_at, ingested_at, collector_version,
                            schema_version, normalized_value_json, catalog_id,
                            match_confidence, unverified, passive_only, compute_opt_in
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, NULL, 1, 1, 0)
                        """,
                        (
                            obs_id,
                            obs["tenant_id"],
                            obs["device_id"],
                            envelope_id,
                            obs["source_id"],
                            obs["source_record_id"],
                            obs["observed_at"],
                            obs["ingested_at"],
                            obs["collector_version"],
                            obs["schema_version"],
                            norm_json,
                        ),
                    )
                    obs_ids.append(obs_id)

                self._conn.execute(
                    """
                    INSERT INTO user_data_idempotency_receipts (
                        tenant_id, idempotency_key, batch_id, payload_sha256,
                        receipt_id, logical_record_id, observation_ids_json,
                        committed_by_instance
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        tenant_id,
                        normalized_key,
                        batch_id,
                        payload_digest,
                        receipt_id,
                        logical_record_id,
                        _canonical_json(obs_ids),
                        instance_id,
                    ),
                )
                self._conn.execute("COMMIT")
            except BaseException:
                self._conn.execute("ROLLBACK")
                raise

            self.commit_count += 1
            self.receipt_count += 1
            return IngestCommitResult(
                status_code=202,
                outcome="accepted",
                idempotency_key=normalized_key,
                receipt_id=receipt_id,
                logical_record_id=logical_record_id,
                observation_ids=tuple(obs_ids),
                payload_sha256=payload_digest,
                committed_now=True,
            )

    def counters(self) -> dict[str, Any]:
        with self._lock:
            env_cnt = self._conn.execute("SELECT COUNT(*) FROM user_data_raw_envelopes").fetchone()[0]
            obs_cnt = self._conn.execute("SELECT COUNT(*) FROM user_data_observations").fetchone()[0]
            rcpt_cnt = self._conn.execute("SELECT COUNT(*) FROM user_data_idempotency_receipts").fetchone()[0]
            hw_cnt = self._conn.execute("SELECT COUNT(*) FROM hardware_catalog_products").fetchone()[0]
            sw_cnt = self._conn.execute("SELECT COUNT(*) FROM software_catalog_releases").fetchone()[0]
            return {
                "commit_count": self.commit_count,
                "receipt_count": self.receipt_count,
                "duplicate_replay_count": self.duplicate_replay_count,
                "conflict_count": self.conflict_count,
                "aborted_in_flight_count": self.aborted_in_flight_count,
                "table_rows": {
                    "user_data.raw_envelopes": env_cnt,
                    "user_data.observations": obs_cnt,
                    "user_data.idempotency_receipts": rcpt_cnt,
                    "hardware_catalog.hardware_products": hw_cnt,
                    "software_catalog.software_releases": sw_cnt,
                },
            }

    def fetch_receipts(self) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT tenant_id, idempotency_key, batch_id, payload_sha256,
                       receipt_id, logical_record_id, observation_ids_json,
                       committed_by_instance
                FROM user_data_idempotency_receipts
                ORDER BY receipt_id
                """
            ).fetchall()
            return [
                {
                    "tenant_id": row[0],
                    "idempotency_key": row[1],
                    "batch_id": row[2],
                    "payload_sha256": row[3],
                    "receipt_id": row[4],
                    "logical_record_id": row[5],
                    "observation_ids": json.loads(row[6]),
                    "committed_by_instance": row[7],
                }
                for row in rows
            ]


# ---------------------------------------------------------------------------
# Local HTTP/1.1 API instance and two-instance rolling handoff harness
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class DrainResult:
    completed: bool
    reason: str
    remaining_in_flight: int
    aborted_in_flight: int
    rejected_during_drain: int


class _SocketPairHTTPConnection(http.client.HTTPConnection):
    """HTTP/1.1 client bound to one end of an AF_UNIX socketpair."""

    def __init__(self, client_sock: socket.socket) -> None:
        super().__init__("127.0.0.1", 8080, timeout=5)
        self._preconnected = client_sock

    def connect(self) -> None:
        self.sock = self._preconnected


class LocalAPIInstance:
    """One local uad-api instance serving /healthz, /readyz, /api/v1/meta, and ingest."""

    def __init__(
        self,
        *,
        instance_id: str,
        api_version: str,
        manifest: dict[str, Any],
        store: ThreeCollectionRolloutStore,
        schema_state: SchemaState,
        bind_host: str = "127.0.0.1",
        port: int = 0,
    ) -> None:
        self.instance_id = instance_id
        self.api_version = api_version
        self.manifest = manifest
        self.store = store
        self._schema_state = schema_state
        self._lock = threading.RLock()
        self._draining = False
        self._in_flight = 0
        self._in_flight_zero = threading.Condition(self._lock)
        self._abort_event = threading.Event()
        self._hold_gates: dict[str, tuple[threading.Event, threading.Event]] = {}

        self.requests_received = 0
        self.ingest_requests_received = 0
        self.rejected_unready_count = 0
        self.rejected_draining_count = 0
        self.aborted_in_flight_count = 0
        self.committed_requests_count = 0
        self.duplicate_replays_count = 0

        self._handler_cls = self._build_handler()
        self._server: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None
        self.host = bind_host
        self.port = port

    @property
    def schema_state(self) -> SchemaState:
        with self._lock:
            return self._schema_state

    def set_schema_state(self, state: SchemaState) -> None:
        with self._lock:
            self._schema_state = state

    def arm_hold(
        self, idempotency_key: str
    ) -> tuple[threading.Event, threading.Event]:
        """Hold the next ingest request with ``idempotency_key`` until released or aborted."""
        release_evt = threading.Event()
        entered_evt = threading.Event()
        with self._lock:
            self._hold_gates[idempotency_key] = (release_evt, entered_evt)
        return release_evt, entered_evt

    def readiness(self) -> ReadinessDecision:
        with self._lock:
            return evaluate_schema_readiness(
                self._schema_state, self.manifest, draining=self._draining
            )

    def start(self) -> tuple[str, int]:
        if self._server is not None:
            return self.host, self.port
        self._server = ThreadingHTTPServer((self.host, self.port), self._handler_cls)
        self.host, self.port = self._server.server_address[:2]
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()
        return self.host, self.port

    def stop(self) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
            self._server = None
        if self._thread is not None:
            self._thread.join(timeout=2)
            self._thread = None

    def begin_drain(self, *, deadline_ms: int | None = None) -> DrainResult:
        """Stop accepting new requests and wait up to deadline_ms for in-flight work."""
        effective_ms = (
            deadline_ms
            if deadline_ms is not None
            else int(self.manifest["rolling_strategy"]["drain"]["drain_deadline_ms"])
        )
        with self._lock:
            self._draining = True
            self._in_flight_zero.wait_for(
                lambda: self._in_flight == 0,
                timeout=effective_ms / 1000.0,
            )
            remaining = self._in_flight
            if remaining == 0:
                return DrainResult(
                    completed=True,
                    reason="drained_cleanly",
                    remaining_in_flight=0,
                    aborted_in_flight=self.aborted_in_flight_count,
                    rejected_during_drain=self.rejected_draining_count,
                )
            self._abort_event.set()
            self._in_flight_zero.wait_for(lambda: self._in_flight == 0, timeout=1.0)
            return DrainResult(
                completed=False,
                reason="drain_deadline_exceeded",
                remaining_in_flight=self._in_flight,
                aborted_in_flight=self.aborted_in_flight_count,
                rejected_during_drain=self.rejected_draining_count,
            )

    def counters(self) -> dict[str, Any]:
        with self._lock:
            return {
                "instance_id": self.instance_id,
                "api_version": self.api_version,
                "draining": self._draining,
                "in_flight": self._in_flight,
                "requests_received": self.requests_received,
                "ingest_requests_received": self.ingest_requests_received,
                "rejected_unready_count": self.rejected_unready_count,
                "rejected_draining_count": self.rejected_draining_count,
                "aborted_in_flight_count": self.aborted_in_flight_count,
                "committed_requests_count": self.committed_requests_count,
                "duplicate_replays_count": self.duplicate_replays_count,
            }

    def _build_handler(self) -> type[BaseHTTPRequestHandler]:
        instance = self

        class RolloutAPIHandler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format: str, *args: object) -> None:  # noqa: A002
                return

            def _send_json(
                self,
                status: int,
                payload: dict[str, Any],
                extra_headers: dict[str, str] | None = None,
            ) -> None:
                raw = (json.dumps(payload, sort_keys=True) + "\n").encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Length", str(len(raw)))
                self.send_header("Connection", "close")
                if extra_headers:
                    for k, v in extra_headers.items():
                        self.send_header(k, v)
                self.end_headers()
                self.wfile.write(raw)

            def do_GET(self) -> None:  # noqa: N802
                with instance._lock:
                    instance.requests_received += 1
                if self.path == "/healthz":
                    self._send_json(
                        200,
                        {
                            "status": "ok",
                            "instance_id": instance.instance_id,
                            "api_version": instance.api_version,
                        },
                    )
                    return
                if self.path == "/readyz":
                    decision = instance.readiness()
                    self._send_json(decision.status_code, decision.to_dict())
                    return
                if self.path == "/api/v1/meta":
                    self._send_json(
                        200,
                        {
                            "instance_id": instance.instance_id,
                            "api_version": instance.api_version,
                            "schemas": list(THREE_COLLECTIONS),
                            "passive_discovery_only": True,
                            "schema_revision": instance.schema_state.current_revision,
                        },
                    )
                    return
                self._send_json(404, {"error": "not_found", "path": self.path})

            def do_POST(self) -> None:  # noqa: N802
                if self.path != "/v1/observations:batch":
                    self._send_json(404, {"error": "not_found", "path": self.path})
                    return

                length = int(self.headers.get("Content-Length", "0") or "0")
                raw_body = self.rfile.read(length)
                idem_key = (self.headers.get("Idempotency-Key") or "").strip()

                with instance._lock:
                    instance.requests_received += 1
                    instance.ingest_requests_received += 1
                    if instance._draining:
                        instance.rejected_draining_count += 1
                        self._send_json(
                            503,
                            {
                                "error": "instance_draining",
                                "retryable": True,
                                "idempotency_key": idem_key or None,
                                "instance_id": instance.instance_id,
                            },
                            extra_headers={"Retry-After": "2"},
                        )
                        return
                    decision = evaluate_schema_readiness(
                        instance._schema_state, instance.manifest, draining=False
                    )
                    if not decision.ready:
                        instance.rejected_unready_count += 1
                        self._send_json(
                            503,
                            {
                                "error": decision.reason,
                                "retryable": True,
                                "instance_id": instance.instance_id,
                                "current_revision": decision.current_revision,
                            },
                            extra_headers={"Retry-After": "2"},
                        )
                        return
                    instance._in_flight += 1
                    hold_pair = instance._hold_gates.pop(idem_key, None)

                hold_evt = hold_pair[0] if hold_pair else None
                entered_evt = hold_pair[1] if hold_pair else None
                try:
                    batch = json.loads(raw_body.decode("utf-8"))
                    result = instance.store.commit_batch(
                        instance_id=instance.instance_id,
                        idempotency_key=idem_key,
                        batch=batch,
                        abort_event=instance._abort_event,
                        hold_event=hold_evt,
                        in_flight_entered=entered_evt,
                    )
                    with instance._lock:
                        if result.committed_now:
                            instance.committed_requests_count += 1
                        else:
                            instance.duplicate_replays_count += 1
                    body = result.to_dict()
                    body["served_by"] = instance.instance_id
                    body["api_version"] = instance.api_version
                    self._send_json(result.status_code, body)
                except DrainAbortedError as exc:
                    with instance._lock:
                        instance.aborted_in_flight_count += 1
                    self._send_json(
                        503,
                        {
                            "error": str(exc),
                            "retryable": True,
                            "committed": False,
                            "idempotency_key": idem_key,
                            "instance_id": instance.instance_id,
                        },
                        extra_headers={"Retry-After": "1"},
                    )
                except IdempotencyConflictError as exc:
                    self._send_json(
                        409,
                        {
                            "error": "idempotency_conflict",
                            "retryable": False,
                            "idempotency_key": exc.idempotency_key,
                            "detail": str(exc),
                        },
                    )
                except (UnicodeDecodeError, json.JSONDecodeError):
                    self._send_json(400, {"error": "malformed_json"})
                except IngestValidationError as exc:
                    self._send_json(exc.status_code, {"error": exc.code, "detail": str(exc)})
                finally:
                    with instance._lock:
                        instance._in_flight -= 1
                        if instance._in_flight == 0:
                            instance._in_flight_zero.notify_all()

        return RolloutAPIHandler

    def serve_single_socketpair_request(
        self, method: str, path: str, headers: dict[str, str] | None = None, body: bytes = b""
    ) -> tuple[int, dict[str, str], dict[str, Any]]:
        """Execute one real HTTP/1.1 request over an AF_UNIX socketpair."""
        srv_sock, cli_sock = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)

        def _serve() -> None:
            try:
                self._handler_cls(srv_sock, ("127.0.0.1", 0), None)
            finally:
                try:
                    srv_sock.close()
                except OSError:
                    pass

        worker = threading.Thread(target=_serve, daemon=True)
        worker.start()
        conn = _SocketPairHTTPConnection(cli_sock)
        try:
            conn.request(method, path, body=body if body else None, headers=headers or {})
            resp = conn.getresponse()
            resp_headers = {k.lower(): v for k, v in resp.getheaders()}
            raw = resp.read().decode("utf-8")
            return resp.status, resp_headers, json.loads(raw)
        finally:
            conn.close()
            worker.join(timeout=5)


def http_call_instance(
    instance: LocalAPIInstance,
    method: str,
    path: str,
    *,
    headers: dict[str, str] | None = None,
    json_body: dict[str, Any] | None = None,
) -> tuple[int, dict[str, str], dict[str, Any]]:
    """Send HTTP/1.1 request over loopback TCP, falling back to AF_UNIX socketpair in sandboxes."""
    body = (
        json.dumps(json_body, sort_keys=True).encode("utf-8")
        if json_body is not None
        else b""
    )
    req_headers = dict(headers or {})
    if json_body is not None:
        req_headers.setdefault("Content-Type", "application/json")
        req_headers.setdefault("Content-Length", str(len(body)))

    if instance._server is not None:
        conn = http.client.HTTPConnection(instance.host, instance.port, timeout=5)
        try:
            conn.request(method, path, body=body if body else None, headers=req_headers)
            resp = conn.getresponse()
            resp_headers = {k.lower(): v for k, v in resp.getheaders()}
            payload = json.loads(resp.read().decode("utf-8"))
            return resp.status, resp_headers, payload
        except OSError:
            pass
        finally:
            conn.close()

    return instance.serve_single_socketpair_request(method, path, req_headers, body)


class RollingHandoffRouter:
    """Readiness-gated router that never forwards traffic to unready instances."""

    def __init__(self, instances: list[LocalAPIInstance]) -> None:
        self._instances = list(instances)
        self.routed_by_instance: dict[str, int] = {inst.instance_id: 0 for inst in instances}
        self.blocked_unready_probes: dict[str, int] = {inst.instance_id: 0 for inst in instances}

    def select_ready_instance(self) -> LocalAPIInstance | None:
        for inst in self._instances:
            status, _, _ = http_call_instance(inst, "GET", "/readyz")
            if status == 200:
                return inst
            self.blocked_unready_probes[inst.instance_id] += 1
        return None

    def submit_ingest(
        self,
        *,
        idempotency_key: str,
        batch: dict[str, Any],
    ) -> tuple[int, dict[str, str], dict[str, Any]]:
        target = self.select_ready_instance()
        if target is None:
            return 503, {"retry-after": "2"}, {"error": "no_ready_instance", "retryable": True}
        self.routed_by_instance[target.instance_id] += 1
        return http_call_instance(
            target,
            "POST",
            "/v1/observations:batch",
            headers={"Idempotency-Key": idempotency_key},
            json_body=batch,
        )


def build_synthetic_batch(
    *,
    batch_id: str = "00000000-0000-4000-8000-00000000b001",
    tenant_id: str = "00000000-0000-4000-8000-000000000001",
    device_id: str = "00000000-0000-4000-8000-000000000101",
    source_id: str = "00000000-0000-4000-8000-000000000201",
    observation_id: str = "00000000-0000-4000-8000-000000000401",
    source_record_id: str = "synthetic-boinc-host-001",
    include_additive_label: bool = False,
) -> dict[str, Any]:
    """Build one sanitized synthetic observation batch preserving lineage & passive-only markers."""
    normalized: dict[str, Any] = {
        "device_name": "synthetic-example-node-01",
        "passive_only": True,
        "compute_opt_in": False,
        "unverified": True,
    }
    if include_additive_label:
        normalized["device_label"] = "synthetic-label-01"
    return {
        "batch_version": "1.0.0",
        "batch_id": batch_id,
        "observations": [
            {
                "tenant_id": tenant_id,
                "device_id": device_id,
                "observation_id": observation_id,
                "source_id": source_id,
                "source_record_id": source_record_id,
                "observed_at": "2026-01-01T00:00:00Z",
                "ingested_at": "2026-01-01T00:00:05Z",
                "collector_version": "1.1.0-synthetic",
                "schema_version": "1.0.0",
                "raw_value": {
                    "source": "boinc",
                    "synthetic": True,
                    "host_alias": "example-host-01",
                },
                "normalized_value": normalized,
                "catalog_id": None,
                "match_confidence": None,
            }
        ],
    }


def run_local_rolling_handoff(
    *,
    manifest: dict[str, Any] | None = None,
    drain_mode: str = "graceful_complete",
    drain_deadline_ms: int = 120,
) -> dict[str, Any]:
    """Execute a two-instance local rolling handoff with an in-flight held request and retry."""
    cfg = validate_rollout_manifest(manifest or load_rollout_manifest())
    store = ThreeCollectionRolloutStore()
    ready_expand = SchemaState(
        current_revision="0002",
        pending_migrations=(),
        applied_phase="expand",
        active_readers=(1, 2),
        ledger_checksum_valid=True,
    )
    pending_candidate = SchemaState(
        current_revision="0001",
        pending_migrations=("0002_display_name_expand",),
        applied_phase="expand",
        active_readers=(1,),
        ledger_checksum_valid=True,
    )

    inst_a = LocalAPIInstance(
        instance_id="api-old-a",
        api_version="1.0.0",
        manifest=cfg,
        store=store,
        schema_state=ready_expand,
    )
    inst_b = LocalAPIInstance(
        instance_id="api-candidate-b",
        api_version="1.1.0",
        manifest=cfg,
        store=store,
        schema_state=pending_candidate,
    )
    try:
        try:
            inst_a.start()
            inst_b.start()
        except OSError:
            pass

        # 1. Candidate B starts unready with pending migration; router prefers B first to prove no traffic reaches it.
        router = RollingHandoffRouter([inst_b, inst_a])
        b_probe_status, _, b_probe_body = http_call_instance(inst_b, "GET", "/readyz")
        assert b_probe_status == 503 and not b_probe_body["ready"]

        # Verify router does not route any traffic to unready candidate B.
        pre_probe_selected = router.select_ready_instance()
        assert pre_probe_selected is inst_a
        b_ingest_before_ready = inst_b.ingest_requests_received
        assert b_ingest_before_ready == 0

        # 2. Hold an in-flight ingest request on active instance A with a synthetic idempotency key.
        idem_key = "uad-idem-synthetic-rollout-001"
        batch = build_synthetic_batch()
        release_evt, entered_evt = inst_a.arm_hold(idem_key)

        held_result: dict[str, Any] = {}

        def _run_held() -> None:
            st, hdrs, body = router.submit_ingest(idempotency_key=idem_key, batch=batch)
            held_result["status"] = st
            held_result["headers"] = hdrs
            held_result["body"] = body

        held_thread = threading.Thread(target=_run_held, daemon=True)
        held_thread.start()
        assert entered_evt.wait(timeout=3.0), "held request did not enter Instance A"

        # 3. Promote Candidate B onto expand-schema window 0002 and verify /readyz turns 200.
        inst_b.set_schema_state(ready_expand)
        b_ready_status, _, b_ready_body = http_call_instance(inst_b, "GET", "/readyz")
        assert b_ready_status == 200 and b_ready_body["ready"] is True

        # 4. Begin draining A while held request is in flight.
        if drain_mode == "graceful_complete":
            def _release_soon() -> None:
                time.sleep(0.03)
                release_evt.set()

            threading.Thread(target=_release_soon, daemon=True).start()
            drain_res = inst_a.begin_drain(deadline_ms=max(drain_deadline_ms, 500))
        elif drain_mode == "deadline_exceeded":
            drain_res = inst_a.begin_drain(deadline_ms=min(drain_deadline_ms, 60))
        else:
            raise ValueError(f"unsupported drain_mode: {drain_mode!r}")

        held_thread.join(timeout=3.0)
        assert not held_thread.is_alive()

        # New request directly hitting draining Instance A must get retryable 503.
        drain_reject_status, drain_reject_headers, drain_reject_body = http_call_instance(
            inst_a,
            "POST",
            "/v1/observations:batch",
            headers={"Idempotency-Key": "uad-idem-synthetic-during-drain"},
            json_body=build_synthetic_batch(
                batch_id="00000000-0000-4000-8000-00000000b002",
                observation_id="00000000-0000-4000-8000-000000000402",
                source_record_id="synthetic-boinc-host-002",
            ),
        )

        # 5. Retry with the exact same idempotency key through the router (now serving Candidate B).
        retry_status, retry_headers, retry_body = router.submit_ingest(
            idempotency_key=idem_key, batch=batch
        )

        return {
            "drain_mode": drain_mode,
            "unready_candidate_probe": {
                "status_code": b_probe_status,
                "body": b_probe_body,
                "ingest_requests_before_ready": b_ingest_before_ready,
            },
            "ready_candidate_probe": {
                "status_code": b_ready_status,
                "body": b_ready_body,
            },
            "held_request": held_result,
            "drain_result": {
                "completed": drain_res.completed,
                "reason": drain_res.reason,
                "remaining_in_flight": drain_res.remaining_in_flight,
            },
            "draining_rejection": {
                "status_code": drain_reject_status,
                "headers": drain_reject_headers,
                "body": drain_reject_body,
            },
            "retry_request": {
                "status_code": retry_status,
                "headers": retry_headers,
                "body": retry_body,
            },
            "store_counters": store.counters(),
            "receipts": store.fetch_receipts(),
            "instance_a_counters": inst_a.counters(),
            "instance_b_counters": inst_b.counters(),
            "router_blocked_unready_probes": dict(router.blocked_unready_probes),
        }
    finally:
        inst_a.stop()
        inst_b.stop()
        store.close()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--manifest", type=Path, default=DEFAULT_ROLLOUT_PATH)
    parser.add_argument(
        "--check-only",
        action="store_true",
        help="Validate deploy/api/rollout.yaml and print JSON summary",
    )
    parser.add_argument(
        "--simulate-handoff",
        choices=("graceful_complete", "deadline_exceeded"),
        default=None,
        help="Run a local two-instance rolling handoff rehearsal",
    )
    args = parser.parse_args(argv)

    try:
        manifest = validate_rollout_manifest(load_rollout_manifest(args.manifest))
    except RolloutConfigError as exc:
        print(json.dumps({"valid": False, "error": str(exc)}, sort_keys=True))
        return 1

    if args.simulate_handoff is not None:
        report = run_local_rolling_handoff(
            manifest=manifest,
            drain_mode=args.simulate_handoff,
        )
        print(json.dumps(report, indent=2, sort_keys=True))
        return 0

    print(
        json.dumps(
            {
                "valid": True,
                "manifest": str(args.manifest),
                "service": manifest["metadata"]["service"],
                "allowed_revisions": manifest["schema_compatibility"]["supported_expand_window"][
                    "allowed_revisions"
                ],
                "supported_api_versions": manifest["schema_compatibility"][
                    "supported_expand_window"
                ]["supported_api_versions"],
            },
            indent=2,
            sort_keys=True,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
