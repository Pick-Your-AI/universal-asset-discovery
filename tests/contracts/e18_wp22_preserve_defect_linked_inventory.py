"""Defect-linked inventory fixture preservation & replay verifier (UAD-E18-WP22-T01, #1408).

Maintains and verifies defect-linked synthetic regressions across four tracked
domains:
  1. ``identity``: scoped tenant source tokens, duplicate source IDs across
     distinct tenants, reinstall merge-candidate tracking, retirement, and
     three-collection boundary checks.
  2. ``stale_snapshots``: deterministic snapshot freshness classification, late
     out-of-order evidence retention, missing observed_at refusal, and
     daylight-transition (spring-forward / fall-back) UTC timestamp ordering
     plus isolated golden replay verification.
  3. ``passive_sources``: passive-only discovery gate enforcement, rejection of
     workload/control keys, explicit unverified/unknown fields, and zero
     outbound network/process I/O.
  4. ``consent_changes``: passive-vs-compute separation, effective/withdrawn
     boundary semantics (including DST offset transitions), revised policy
     notice fail-closed behavior, and strict tenant isolation.

Also provides deterministic seeded replay and sanitized failure-receipt
generation (referencing UAD-E18-WP22-T01-ST01 / #1429 context) without live
device data, hosted state, or embedded secrets.

100% offline, Python 3.12+ stdlib only, synthetic fixtures only.
"""
from __future__ import annotations

import copy
from dataclasses import dataclass, field
from datetime import datetime, timezone
import importlib.util
import json
from pathlib import Path
import random
import re
import socket
import subprocess
import sys
from typing import Any
import urllib.request

ROOT = Path(__file__).resolve().parents[2]
PACKAGES_DIR = ROOT / "packages"
for _p in (str(ROOT), str(PACKAGES_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from uad_deduplication.deduplication import DedupLedger, content_digest, scoped_key  # noqa: E402
from uad_identity.device_identity import (  # noqa: E402
    DeviceRegistry,
    SourceConflict,
    UnknownDevice,
)
from uad_provenance.source_provenance import (  # noqa: E402
    EvidenceInaccessible,
    ProvenanceStore,
    canonical,
    sha256,
)

DEFAULT_FIXTURE_PATH = (
    ROOT / "tests" / "fixtures" / "observations" / "e18-wp22-defect-linked-inventory.json"
)

ALLOWED_EXECUTION_GRADES = frozenset(
    {"offline-synthetic", "approved-isolated-runner"}
)

REGRESSION_CATEGORIES = frozenset(
    {"identity", "stale_snapshots", "passive_sources", "consent_changes"}
)

THREE_COLLECTIONS = frozenset({"user_data", "hardware_catalog", "software_catalog"})

FORBIDDEN_CATALOG_UNIT_KEYS = frozenset(
    {
        "device_id",
        "device_uuid",
        "tenant_id",
        "user_id",
        "owner_subject_id",
        "enrollment_id",
        "observation_id",
        "installation_id",
        "serial_number",
        "unit_serial",
        "cpid",
        "host_cpid",
        "mac_address",
        "raw_value",
        "raw_payload",
    }
)

SENSITIVE_RECEIPT_KEYS = frozenset(
    {
        "api_key",
        "apikey",
        "client_secret",
        "password",
        "passwd",
        "pwd",
        "private_key",
        "secret",
        "token",
        "access_token",
        "auth_token",
        "refresh_token",
        "bearer",
        "authorization",
        "passkey",
        "credential",
        "pem",
        "serial_number",
        "unit_serial",
        "raw_payload",
    }
)

INLINE_SECRET_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"), "private_key_block"),
    (re.compile(r"AKIA[0-9A-Z]{16}"), "aws_access_key"),
    (re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"), "github_token"),
    (re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"), "slack_token"),
    (re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"), "jwt"),
)

LOCAL_HOME_PATH_RE = re.compile(
    r"(?i)(?:/Users/[A-Za-z0-9._-]+/|/home/[A-Za-z0-9._-]+/|C:\\\\?Users\\\\?[A-Za-z0-9._-]+\\\\?)"
)


def _load_repo_module(mod_name: str, relative_path: str) -> Any:
    """Load a repository module by path, registering sys.modules before exec_module."""
    existing = sys.modules.get(mod_name)
    if existing is not None:
        return existing
    target = ROOT / relative_path
    spec = importlib.util.spec_from_file_location(mod_name, target)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load module at {relative_path}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


envelope_validator = _load_repo_module(
    "e18_wp22_dep_envelope_validator",
    "services/ingest/validate/envelope/envelope_validator.py",
)
canonical_normalizer = _load_repo_module(
    "e18_wp22_dep_canonical_normalizer",
    "services/ingest/normalize/canonical/canonical_normalizer.py",
)
ingest_lineage = _load_repo_module(
    "e18_wp22_dep_ingest_lineage",
    "services/ingest/provenance/lineage/ingest_lineage.py",
)
replay_history = _load_repo_module(
    "e18_wp22_dep_replay_history",
    "services/ingest/replay/history/replay_history.py",
)
quality_rules = _load_repo_module(
    "e18_wp22_dep_quality_rules",
    "services/ingest/quality/rules/quality_rules.py",
)
consent_mod = _load_repo_module(
    "e18_wp22_dep_consent_management",
    "services/api/user-data/consent-management/consent_management.py",
)
fah_gate = _load_repo_module(
    "e18_wp22_dep_fah_discovery_gate",
    "collectors/foldingathome/discovery-only-operation/discovery_gate.py",
)


class DefectRegressionError(ValueError):
    """Fail-closed contract violation for defect-linked regression checks."""

    def __init__(self, code: str, detail: str, *, unverified_fields: list[str] | None = None) -> None:
        super().__init__(f"{code}: {detail}")
        self.code = code
        self.detail = detail
        self.unverified_fields = list(unverified_fields or [])


@dataclass(frozen=True)
class UnsupportedInputRecord:
    """Explicitly recorded rejection for an unsupported or unverified input."""

    input_id: str
    disposition: str
    accepted: bool
    reason_code: str
    unverified_fields: tuple[str, ...]


@dataclass(frozen=True)
class RegressionOutcome:
    """Deterministic outcome of executing one defect-linked regression."""

    regression_id: str
    category: str
    tracked_issue: str
    tracked_decision: str
    seed: int
    passed: bool
    failing_assertion: str | None
    output_digest: str
    details: dict[str, Any]


@dataclass
class OfflineIoGuard:
    """Blocks and counts any outbound network or subprocess attempts during replay."""

    network_attempts: list[str] = field(default_factory=list)
    subprocess_attempts: list[str] = field(default_factory=list)
    _orig_connect: Any = None
    _orig_create_conn: Any = None
    _orig_urlopen: Any = None
    _orig_sub_run: Any = None
    _orig_sub_popen: Any = None

    def __enter__(self) -> "OfflineIoGuard":
        guard = self
        self._orig_connect = socket.socket.connect
        self._orig_create_conn = socket.create_connection
        self._orig_urlopen = urllib.request.urlopen
        self._orig_sub_run = subprocess.run
        self._orig_sub_popen = subprocess.Popen

        def _block_connect(sock_self: Any, address: Any) -> None:
            guard.network_attempts.append(f"socket.connect:{address}")
            raise PermissionError("external network disabled in defect-linked regression suite")

        def _block_create_connection(address: Any, *args: Any, **kwargs: Any) -> Any:
            del args, kwargs
            guard.network_attempts.append(f"socket.create_connection:{address}")
            raise PermissionError("external network disabled in defect-linked regression suite")

        def _block_urlopen(url: Any, *args: Any, **kwargs: Any) -> Any:
            del args, kwargs
            guard.network_attempts.append(f"urllib.urlopen:{url}")
            raise PermissionError("external network disabled in defect-linked regression suite")

        def _block_run(cmd: Any, *args: Any, **kwargs: Any) -> Any:
            del args, kwargs
            guard.subprocess_attempts.append(f"subprocess.run:{cmd}")
            raise PermissionError("subprocess execution disabled in defect-linked regression suite")

        def _block_popen(cmd: Any, *args: Any, **kwargs: Any) -> Any:
            del args, kwargs
            guard.subprocess_attempts.append(f"subprocess.Popen:{cmd}")
            raise PermissionError("subprocess execution disabled in defect-linked regression suite")

        socket.socket.connect = _block_connect  # type: ignore[method-assign]
        socket.create_connection = _block_create_connection  # type: ignore[assignment]
        urllib.request.urlopen = _block_urlopen  # type: ignore[assignment]
        subprocess.run = _block_run  # type: ignore[assignment]
        subprocess.Popen = _block_popen  # type: ignore[assignment]
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        del exc_type, exc, tb
        socket.socket.connect = self._orig_connect  # type: ignore[method-assign]
        socket.create_connection = self._orig_create_conn  # type: ignore[assignment]
        urllib.request.urlopen = self._orig_urlopen  # type: ignore[assignment]
        subprocess.run = self._orig_sub_run  # type: ignore[assignment]
        subprocess.Popen = self._orig_sub_popen  # type: ignore[assignment]

    @property
    def external_io_count(self) -> int:
        return len(self.network_attempts) + len(self.subprocess_attempts)


def parse_iso_utc(value: str) -> datetime:
    """Parse an ISO-8601 timestamp with explicit offset or Z into UTC datetime."""
    if not isinstance(value, str) or not value.strip():
        raise DefectRegressionError(
            "invalid_timestamp",
            "timestamp must be a non-empty ISO-8601 string",
            unverified_fields=["timestamp"],
        )
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        raise DefectRegressionError(
            "naive_timestamp_unsupported",
            f"naive timestamp {value!r} lacks explicit timezone offset",
            unverified_fields=["timestamp_timezone_offset"],
        )
    return parsed.astimezone(timezone.utc)


def sanitize_receipt_payload(payload: Any) -> Any:
    """Recursively redact sensitive keys, inline secret shapes, and local paths."""
    if isinstance(payload, dict):
        cleaned: dict[str, Any] = {}
        for key, value in payload.items():
            if str(key).lower() in SENSITIVE_RECEIPT_KEYS:
                cleaned[key] = "[REDACTED]"
            else:
                cleaned[key] = sanitize_receipt_payload(value)
        return cleaned
    if isinstance(payload, list):
        return [sanitize_receipt_payload(item) for item in payload]
    if isinstance(payload, str):
        for rx, _label in INLINE_SECRET_PATTERNS:
            if rx.search(payload):
                return "[REDACTED]"
        if LOCAL_HOME_PATH_RE.search(payload):
            return LOCAL_HOME_PATH_RE.sub("<home>/", payload)
    return payload


def find_sensitive_leaks(payload: Any, path: str = "") -> list[str]:
    """Return any unredacted sensitive keys, inline secrets, or local paths."""
    findings: list[str] = []
    if isinstance(payload, dict):
        for key, value in payload.items():
            child_path = f"{path}.{key}" if path else str(key)
            if str(key).lower() in SENSITIVE_RECEIPT_KEYS and value != "[REDACTED]":
                findings.append(f"sensitive_key:{child_path}")
            findings.extend(find_sensitive_leaks(value, child_path))
    elif isinstance(payload, list):
        for idx, item in enumerate(payload):
            findings.extend(find_sensitive_leaks(item, f"{path}[{idx}]"))
    elif isinstance(payload, str):
        for rx, label in INLINE_SECRET_PATTERNS:
            if rx.search(payload):
                findings.append(f"inline_secret:{label}:{path}")
        if LOCAL_HOME_PATH_RE.search(payload):
            findings.append(f"local_home_path:{path}")
    return findings


def validate_collection_boundary(collection: str, record: dict[str, Any]) -> None:
    """Enforce PostgreSQL three-collection separation (user_data vs catalogs)."""
    if collection not in THREE_COLLECTIONS:
        raise DefectRegressionError(
            "unknown_collection",
            f"collection {collection!r} is not one of {sorted(THREE_COLLECTIONS)}",
            unverified_fields=["collection_schema"],
        )
    if collection in ("hardware_catalog", "software_catalog"):
        leaked = sorted(
            str(k) for k in record.keys() if str(k).lower() in FORBIDDEN_CATALOG_UNIT_KEYS
        )
        if leaked:
            raise DefectRegressionError(
                "catalog_unit_identifier_prohibited",
                f"{collection} must never hold unit identifiers: {leaked}",
                unverified_fields=["catalog_projection_redaction"],
            )


def classify_snapshot_freshness(
    *,
    observed_at: str | None,
    ingested_at: str | None,
    reference_now_utc: str,
    max_age_seconds: int,
) -> dict[str, Any]:
    """Classify snapshot freshness without mutating or inventing timestamps."""
    if observed_at is None:
        return {
            "status": "missing_observed_at",
            "stale": True,
            "age_seconds": None,
            "observed_at_utc": None,
            "ingested_at_utc": None,
        }
    obs_dt = parse_iso_utc(observed_at)
    ing_dt = parse_iso_utc(ingested_at) if ingested_at is not None else None
    now_dt = parse_iso_utc(reference_now_utc)
    age_seconds = int((now_dt - obs_dt).total_seconds())
    if ing_dt is not None and ing_dt < obs_dt:
        return {
            "status": "timestamp_skew",
            "stale": age_seconds > max_age_seconds,
            "age_seconds": age_seconds,
            "observed_at_utc": obs_dt.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "ingested_at_utc": ing_dt.strftime("%Y-%m-%dT%H:%M:%SZ"),
        }
    status = "stale_snapshot" if age_seconds > max_age_seconds else "fresh"
    return {
        "status": status,
        "stale": age_seconds > max_age_seconds,
        "age_seconds": age_seconds,
        "observed_at_utc": obs_dt.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "ingested_at_utc": ing_dt.strftime("%Y-%m-%dT%H:%M:%SZ") if ing_dt else None,
    }


def deterministic_replay_order(
    seed: int, items: list[dict[str, Any]]
) -> list[dict[str, Any]]:
    """Shuffle with a deterministic seed then return canonical replay order.

    Demonstrates that seeded input permutations converge to the identical total
    order over (ingested_at_utc, source_id, source_record_id, raw_sha256, canonical_item).
    """
    shuffled = copy.deepcopy(items)
    rng = random.Random(seed)
    rng.shuffle(shuffled)

    def _sort_key(item: dict[str, Any]) -> tuple[str, str, str, str, str]:
        env = item["envelope"]
        ing_utc = parse_iso_utc(env["ingested_at"]).strftime("%Y-%m-%dT%H:%M:%SZ")
        raw = env.get("raw_value")
        raw_dig = sha256(canonical(raw)) if isinstance(raw, dict) else ""
        return (
            ing_utc,
            str(env.get("source_id", "")),
            str(env.get("source_record_id", "")),
            raw_dig,
            canonical(item).decode("utf-8"),
        )

    return sorted(shuffled, key=_sort_key)


def build_failure_receipt(
    *,
    regression_id: str,
    seed: int,
    source_revision: dict[str, Any],
    failing_assertion: str,
    evidence: dict[str, Any],
) -> dict[str, Any]:
    """Create a sanitized, deterministic failure receipt for offline replay."""
    sanitized_evidence = sanitize_receipt_payload(evidence)
    body = {
        "contract_version": "1.0.0",
        "regression_id": regression_id,
        "seed": seed,
        "source_revision": copy.deepcopy(source_revision),
        "failing_assertion": failing_assertion,
        "evidence": sanitized_evidence,
        "hosted_state_required": False,
        "synthetic_only": True,
    }
    receipt_digest = sha256(canonical(body))
    return {**body, "receipt_digest": receipt_digest}


class DefectLinkedInventoryVerifier:
    """Offline verifier & replay harness for defect-linked inventory regressions."""

    def __init__(
        self,
        *,
        fixture: dict[str, Any] | None = None,
        execution_grade: str = "offline-synthetic",
    ) -> None:
        if execution_grade not in ALLOWED_EXECUTION_GRADES:
            raise DefectRegressionError(
                "unsupported_execution_grade_or_live_evidence",
                f"Execution grade {execution_grade!r} is not allowed; only synthetic/isolated runner allowed",
                unverified_fields=["execution_grade_attestation"],
            )
        self.execution_grade = execution_grade
        self.fixture = copy.deepcopy(
            fixture if fixture is not None else json.loads(DEFAULT_FIXTURE_PATH.read_text(encoding="utf-8"))
        )
        self.unsupported_records: list[UnsupportedInputRecord] = []

    def source_revision_manifest(self) -> dict[str, Any]:
        """Return pinned SHA-256 digests of the repository contracts exercised."""
        pinned_paths = self.fixture.get("pinned_contract_paths", [])
        digests: dict[str, str] = {}
        for rel in pinned_paths:
            target = ROOT / rel
            if not target.is_file():
                raise DefectRegressionError(
                    "missing_pinned_contract",
                    f"Pinned contract path missing: {rel}",
                    unverified_fields=["source_revision"],
                )
            digests[rel] = sha256(target.read_bytes())
        return {
            "work_item": self.fixture["work_item"],
            "fixture_schema_version": self.fixture["schema_version"],
            "pinned_contract_digests": digests,
        }

    def validate_fixture_metadata(self) -> None:
        """Enforce synthetic-only hygiene, tracked links, and zero live evidence."""
        if self.fixture.get("synthetic_only") is not True:
            raise DefectRegressionError("non_synthetic_fixture", "synthetic_only must be True")
        if self.fixture.get("live_evidence") is not False:
            raise DefectRegressionError("live_evidence_prohibited", "live_evidence must be False")
        if self.fixture.get("contains_real_pii_or_serials") is not False:
            raise DefectRegressionError("pii_or_serials_prohibited", "contains_real_pii_or_serials must be False")
        if self.fixture.get("passive_discovery_only") is not True:
            raise DefectRegressionError("passive_boundary_violation", "passive_discovery_only must be True")
        if self.fixture.get("compute_opt_in_granted") is not False:
            raise DefectRegressionError("compute_opt_in_must_be_false", "compute_opt_in_granted must be False")

        leaks = find_sensitive_leaks(self.fixture)
        if leaks:
            raise DefectRegressionError("fixture_sensitive_leak", f"sensitive markers in fixture: {leaks}")

        regressions = self.fixture.get("regressions", [])
        if not regressions:
            raise DefectRegressionError("empty_regressions", "fixture must define defect-linked regressions")

        seen_ids: set[str] = set()
        for entry in regressions:
            reg_id = entry.get("regression_id", "")
            if not reg_id or reg_id in seen_ids:
                raise DefectRegressionError("duplicate_or_missing_regression_id", f"invalid id: {reg_id!r}")
            seen_ids.add(reg_id)
            if entry.get("category") not in REGRESSION_CATEGORIES:
                raise DefectRegressionError("unknown_regression_category", f"{reg_id}: {entry.get('category')!r}")
            if not entry.get("tracked_issue") or not entry.get("tracked_decision"):
                raise DefectRegressionError(
                    "missing_tracked_link",
                    f"{reg_id} must link to both a tracked issue and tracked decision",
                    unverified_fields=["tracked_issue", "tracked_decision"],
                )
            decision_path = ROOT / entry["tracked_decision"]
            if not decision_path.is_file():
                raise DefectRegressionError(
                    "missing_tracked_decision_file",
                    f"{reg_id}: decision doc not found: {entry['tracked_decision']}",
                )
            if entry.get("live_evidence") is not False or entry.get("synthetic_only") is not True:
                raise DefectRegressionError("live_evidence_in_regression", f"{reg_id} must use synthetic data only")
            if "fixed_input" not in entry or "expected_output" not in entry:
                raise DefectRegressionError("missing_fixed_io", f"{reg_id} requires fixed_input and expected_output")
            if not isinstance(entry.get("seed"), int):
                raise DefectRegressionError("missing_deterministic_seed", f"{reg_id} requires integer seed")

    def _run_identity_regression(self, entry: dict[str, Any]) -> dict[str, Any]:
        reg_id = entry["regression_id"]
        inp = entry["fixed_input"]

        if reg_id == "REG-E18-WP22-ID-001":
            # Duplicate source_id + local_id on distinct tenants remain isolated across identity, dedup, provenance.
            secret = b"synthetic-e18-wp22-identity-key"
            counter = iter(inp["uuids"])
            registry = DeviceRegistry(secret=secret, uuid_factory=lambda: next(counter))
            tenant_a = inp["tenant_a"]
            tenant_b = inp["tenant_b"]
            source_id = inp["source_id"]
            local_id = inp["local_id"]

            dev_a = registry.enroll(tenant_a, inp["enrollment_a"], inp["at"])
            dev_b = registry.enroll(tenant_b, inp["enrollment_b"], inp["at"])
            tok_a = registry.bind_source(tenant_a, dev_a, source_id, local_id, inp["at"])
            tok_b = registry.bind_source(tenant_b, dev_b, source_id, local_id, inp["at"])

            # Distinct scoped tokens + distinct resolved devices; cross-tenant read raises UnknownDevice.
            resolved_a = registry.resolve(tenant_a, source_id, local_id)
            resolved_b = registry.resolve(tenant_b, source_id, local_id)

            ledger = DedupLedger()
            key_a = scoped_key(tenant_a, source_id, inp["source_record_id"])
            key_b = scoped_key(tenant_b, source_id, inp["source_record_id"])
            payload_bytes = json.dumps(inp["payload"], sort_keys=True).encode("utf-8")
            out_a = ledger.deliver(
                {
                    "tenant_id": tenant_a,
                    "source_id": source_id,
                    "source_record_id": inp["source_record_id"],
                    "idempotency_key": key_a,
                    "observation_id": inp["observation_a"],
                    "delivered_at": inp["at"],
                    "payload": payload_bytes,
                }
            )
            out_b = ledger.deliver(
                {
                    "tenant_id": tenant_b,
                    "source_id": source_id,
                    "source_record_id": inp["source_record_id"],
                    "idempotency_key": key_b,
                    "observation_id": inp["observation_b"],
                    "delivered_at": inp["at"],
                    "payload": payload_bytes,
                }
            )

            prov = ProvenanceStore()
            origin_a = {
                "kind": "device_local",
                "tenant_id": tenant_a,
                "device_id": dev_a,
                "collector": "boinc",
                "locator": "synthetic-host-state.xml",
            }
            ref_a = prov.put_raw(
                tenant_a,
                source_id,
                inp["source_record_id"],
                origin_a,
                payload_bytes,
                {"tenant_id": tenant_a, "purpose": "passive_discovery", "allowed_roles": ["tenant_reader"]},
                retain=True,
            )
            cross_tenant_blocked = False
            try:
                prov.project(
                    tenant_b,
                    ref_a,
                    {"id": "boinc", "version": "1.0.0"},
                    inp["payload"],
                    [],
                    {"tenant_id": tenant_b, "purpose": "passive_discovery", "allowed_roles": ["tenant_reader"]},
                )
            except EvidenceInaccessible:
                cross_tenant_blocked = True

            return {
                "tokens_distinct": tok_a != tok_b,
                "dedup_keys_distinct": key_a != key_b,
                "resolved_a": resolved_a,
                "resolved_b": resolved_b,
                "dedup_outcomes": [out_a, out_b],
                "dedup_total_keys": len(ledger.keys()),
                "cross_tenant_provenance_blocked": cross_tenant_blocked,
            }

        if reg_id == "REG-E18-WP22-ID-002":
            # Reinstall generates new UUID with merge_candidate event; source conflict fails closed; retire stops resolution.
            secret = b"synthetic-e18-wp22-identity-key"
            counter = iter(inp["uuids"])
            registry = DeviceRegistry(secret=secret, uuid_factory=lambda: next(counter))
            tenant_id = inp["tenant_id"]
            source_id = inp["source_id"]
            local_id = inp["local_id"]

            first_id = registry.enroll(tenant_id, "enroll-01", inp["at_enroll"])
            registry.bind_source(tenant_id, first_id, source_id, local_id, inp["at_enroll"])
            reinstall_id, candidate_id = registry.reinstall(
                tenant_id, "enroll-02", inp["at_reinstall"], source_id, local_id
            )
            conflict_raised = False
            try:
                registry.bind_source(tenant_id, reinstall_id, source_id, local_id, inp["at_reinstall"])
            except SourceConflict:
                conflict_raised = True

            registry.retire(tenant_id, first_id, inp["at_retire"], "synthetic_reset")
            resolved_after_retire = registry.resolve(tenant_id, source_id, local_id)
            unknown_cross_tenant = False
            try:
                registry.rotate_credential(inp["foreign_tenant_id"], reinstall_id, inp["at_retire"])
            except UnknownDevice:
                unknown_cross_tenant = True

            return {
                "first_device_id": first_id,
                "reinstalled_device_id": reinstall_id,
                "distinct_uuids": first_id != reinstall_id,
                "merge_candidate_recorded": candidate_id == first_id,
                "source_conflict_raised": conflict_raised,
                "resolved_after_retire": resolved_after_retire,
                "foreign_rotate_raises_unknown": unknown_cross_tenant,
                "event_kinds": [ev.kind for ev in registry.events],
            }

        raise DefectRegressionError("unknown_regression_id", f"Unhandled identity regression: {reg_id}")

    def _run_stale_snapshots_regression(self, entry: dict[str, Any]) -> dict[str, Any]:
        reg_id = entry["regression_id"]
        inp = entry["fixed_input"]

        if reg_id == "REG-E18-WP22-STALE-001":
            # Stale vs fresh snapshot classification + missing observed_at refusal + late evidence retention.
            classifications = [
                {
                    "snapshot_id": snap["snapshot_id"],
                    **classify_snapshot_freshness(
                        observed_at=snap["observed_at"],
                        ingested_at=snap["ingested_at"],
                        reference_now_utc=inp["reference_now_utc"],
                        max_age_seconds=inp["max_age_seconds"],
                    ),
                }
                for snap in inp["snapshots"]
            ]

            missing_obs_code = None
            try:
                ingest_lineage.build_lineage(inp["missing_observed_at_envelope"])
            except ingest_lineage.LineageError as err:
                missing_obs_code = err.code

            quality_report = quality_rules.publish_report(
                [inp["missing_observed_at_envelope"], *inp["quality_observations"]]
            )
            bucket = next(iter(quality_report["by_source_version"].values()))

            return {
                "classifications": [
                    {"snapshot_id": c["snapshot_id"], "status": c["status"], "stale": c["stale"]}
                    for c in classifications
                ],
                "missing_observed_at_code": missing_obs_code,
                "quality_missing_times": bucket["missing_times"],
                "quality_evidence_dropped": bucket["evidence_dropped"],
            }

        if reg_id == "REG-E18-WP22-STALE-002":
            # Daylight-transition timestamps (spring-forward & fall-back) + deterministic golden replay.
            dst_checks: list[dict[str, Any]] = []
            for item in inp["dst_events"]:
                val_res = envelope_validator.validate_observation(item["envelope"], source="boinc")
                utc_dt = parse_iso_utc(item["local_offset_timestamp"])
                dst_checks.append(
                    {
                        "label": item["label"],
                        "utc_instant": utc_dt.strftime("%Y-%m-%dT%H:%M:%SZ"),
                        "envelope_valid": val_res["valid"],
                        "envelope_error_codes": [e["code"] for e in val_res["errors"]],
                    }
                )

            non_utc_res = envelope_validator.validate_observation(
                inp["non_utc_offset_envelope"], source="boinc"
            )

            replay_items = inp["golden_replay"]["items"]
            spec_raw = inp["golden_replay"]["spec"]
            computed_input_digest = replay_history.input_digest(replay_items)
            spec = replay_history.ReplaySpec(
                tenant_id=spec_raw["tenant_id"],
                window_start=spec_raw["window_start"],
                window_end=spec_raw["window_end"],
                input_digest=computed_input_digest,
                normalizer_version=spec_raw["normalizer_version"],
                schema_versions=tuple(spec_raw["schema_versions"]),
                projection_version=spec_raw["projection_version"],
                batch_size=spec_raw["batch_size"],
                approvals=tuple(spec_raw["approvals"]),
            )
            statuses_fwd, rows_fwd = replay_history.plan(spec, replay_items)
            statuses_rev, rows_rev = replay_history.plan(spec, list(reversed(replay_items)))
            seeded_order = deterministic_replay_order(entry["seed"], replay_items)
            statuses_seed, rows_seed = replay_history.plan(spec, seeded_order)

            digest_fwd = replay_history.output_digest(rows_fwd)
            digest_rev = replay_history.output_digest(rows_rev)
            digest_seed = replay_history.output_digest(rows_seed)

            return {
                "dst_checks": dst_checks,
                "dst_fallback_chronological": (
                    dst_checks[1]["utc_instant"] < dst_checks[2]["utc_instant"]
                ),
                "non_utc_rejected_codes": [e["code"] for e in non_utc_res["errors"]],
                "replay_input_digest": computed_input_digest,
                "replay_output_digest": digest_fwd,
                "order_invariant": digest_fwd == digest_rev == digest_seed,
                "replay_statuses": [
                    {"key": s["key"], "status": s["status"]} for s in statuses_fwd
                ],
                "projected_row_count": len(rows_fwd),
                "catalog_leaks": sum(
                    len(canonical_normalizer.projection_leaks_unit_identity(r["catalog_projection"]))
                    for r in rows_fwd
                ),
            }

        raise DefectRegressionError("unknown_regression_id", f"Unhandled stale_snapshots regression: {reg_id}")

    def _run_passive_sources_regression(self, entry: dict[str, Any]) -> dict[str, Any]:
        reg_id = entry["regression_id"]
        inp = entry["fixed_input"]

        if reg_id == "REG-E18-WP22-PASSIVE-001":
            # Discovery gate classification + envelope control-key rejection + replay passive_only block.
            transport = fah_gate.MockTransport()
            gate_decisions: list[dict[str, str]] = []
            for op in inp["operations"]:
                policy = transport.attempt(op)
                gate_decisions.append({"operation": op, "policy": policy.value})

            assert_raises = False
            try:
                fah_gate.assert_discovery_only(inp["forbidden_operation"])
            except fah_gate.DiscoveryGateError:
                assert_raises = True

            control_res = envelope_validator.validate_observation(
                inp["control_key_envelope"], source="boinc"
            )
            passive_false_res = envelope_validator.validate_observation(
                inp["passive_false_envelope"], source="foldingathome"
            )

            replay_items = [
                {
                    "source_class": "raw",
                    "approval_id": None,
                    "envelope": {**inp["control_key_envelope"], "tenant_id": inp["tenant_id"]},
                }
            ]
            spec = replay_history.ReplaySpec(
                tenant_id=inp["tenant_id"],
                window_start=inp["window_start"],
                window_end=inp["window_end"],
                input_digest=replay_history.input_digest(replay_items),
                normalizer_version="1.0.0",
                schema_versions=("1.0.0",),
                projection_version="replay-e18-wp22-passive",
                batch_size=10,
            )
            statuses, rows = replay_history.plan(spec, replay_items)

            return {
                "gate_decisions": gate_decisions,
                "forbidden_raises": assert_raises,
                "control_key_error_codes": [e["code"] for e in control_res["errors"]],
                "passive_false_error_codes": [e["code"] for e in passive_false_res["errors"]],
                "replay_status": statuses[0]["status"],
                "replay_projected_rows": len(rows),
            }

        if reg_id == "REG-E18-WP22-PASSIVE-002":
            # Explicit unverified/unknown fields & locale numeric preservation without coercion.
            unknown_val_res = envelope_validator.validate_observation(
                inp["unknown_non_null_envelope"], source="boinc"
            )
            norm_unknown = canonical_normalizer.normalize_record(inp["valid_unknown_envelope"])
            norm_locale = canonical_normalizer.normalize_record(inp["locale_numeric_envelope"])

            return {
                "unknown_non_null_codes": [e["code"] for e in unknown_val_res["errors"]],
                "valid_unknown_verification": norm_unknown["observation"]["verification_state"],
                "valid_unknown_value": norm_unknown["observation"]["typed_value"]["value"],
                "locale_verification": norm_locale["observation"]["verification_state"],
                "locale_unverified_reason": norm_locale["observation"]["typed_value"].get(
                    "unverified_reason"
                ),
                "locale_numeric_interpretation": norm_locale["observation"]["typed_value"].get(
                    "numeric_interpretation"
                ),
            }

        raise DefectRegressionError("unknown_regression_id", f"Unhandled passive_sources regression: {reg_id}")

    def _run_consent_changes_regression(self, entry: dict[str, Any]) -> dict[str, Any]:
        reg_id = entry["regression_id"]
        inp = entry["fixed_input"]

        if reg_id == "REG-E18-WP22-CONSENT-001":
            registry = consent_mod.ConsentRegistry(
                [consent_mod.grant_from_dict(g) for g in inp["grants"]]
            )
            evaluations: list[dict[str, Any]] = []
            for step in inp["steps"]:
                if step.get("action") == "withdraw":
                    registry.withdraw(step["grant_id"], step["at"])
                    retained = registry.history(step["grant_id"])
                    evaluations.append(
                        {
                            "step_id": step["step_id"],
                            "action": "withdraw",
                            "retained_withdrawn_at": retained.withdrawn_at if retained else None,
                        }
                    )
                    continue
                if step.get("action") == "grant":
                    registry.add_grant(consent_mod.grant_from_dict(step["grant"]))
                    evaluations.append({"step_id": step["step_id"], "action": "grant"})
                    continue

                ev = registry.evaluate(consent_mod.EvaluationRequest(**step["request"]))
                evaluations.append(
                    {
                        "step_id": step["step_id"],
                        "decision": ev.decision,
                        "reason": ev.reason,
                        "matching_grant_ids": ev.evidence["matching_grant_ids"],
                    }
                )
            return {"steps": evaluations}

        raise DefectRegressionError("unknown_regression_id", f"Unhandled consent_changes regression: {reg_id}")

    def run_regression(self, entry: dict[str, Any]) -> RegressionOutcome:
        """Execute a single defect-linked regression entry under the offline I/O guard."""
        category = entry["category"]
        with OfflineIoGuard() as guard:
            if category == "identity":
                actual = self._run_identity_regression(entry)
            elif category == "stale_snapshots":
                actual = self._run_stale_snapshots_regression(entry)
            elif category == "passive_sources":
                actual = self._run_passive_sources_regression(entry)
            elif category == "consent_changes":
                actual = self._run_consent_changes_regression(entry)
            else:
                raise DefectRegressionError("unknown_regression_category", f"unsupported category: {category!r}")

        if guard.external_io_count != 0:
            raise DefectRegressionError(
                "outbound_io_detected",
                f"{entry['regression_id']} attempted external I/O: {guard.external_io_count}",
            )

        expected = entry["expected_output"]
        failing_assertion: str | None = None
        if actual != expected:
            failing_assertion = f"expected {canonical(expected).decode()} != actual {canonical(actual).decode()}"

        out_digest = sha256(canonical({"regression_id": entry["regression_id"], "seed": entry["seed"], "actual": actual}))
        return RegressionOutcome(
            regression_id=entry["regression_id"],
            category=category,
            tracked_issue=entry["tracked_issue"],
            tracked_decision=entry["tracked_decision"],
            seed=entry["seed"],
            passed=(failing_assertion is None),
            failing_assertion=failing_assertion,
            output_digest=out_digest,
            details=actual,
        )

    def record_unsupported_input(self, entry: dict[str, Any]) -> UnsupportedInputRecord:
        """Explicitly record an unsupported or out-of-scope input without executing it."""
        rec = UnsupportedInputRecord(
            input_id=str(entry["input_id"]),
            disposition="unsupported",
            accepted=False,
            reason_code=str(entry["expected_reason"]),
            unverified_fields=tuple(entry.get("unverified_fields", [])),
        )
        self.unsupported_records.append(rec)
        return rec

    def replay_all(self, *, fail_on_regression_mismatch: bool = True) -> dict[str, Any]:
        """Validate fixture metadata and run all defect-linked regressions deterministically."""
        self.validate_fixture_metadata()
        revision = self.source_revision_manifest()
        outcomes: list[RegressionOutcome] = []
        receipts: list[dict[str, Any]] = []

        for entry in self.fixture["regressions"]:
            outcome = self.run_regression(entry)
            outcomes.append(outcome)
            if not outcome.passed:
                receipt = build_failure_receipt(
                    regression_id=outcome.regression_id,
                    seed=outcome.seed,
                    source_revision=revision,
                    failing_assertion=outcome.failing_assertion or "assertion_failed",
                    evidence={"category": outcome.category, "actual": outcome.details},
                )
                receipts.append(receipt)
                if fail_on_regression_mismatch:
                    raise DefectRegressionError(
                        "regression_mismatch",
                        f"{outcome.regression_id}: {outcome.failing_assertion}",
                    )

        unsupported = [
            self.record_unsupported_input(u) for u in self.fixture.get("unsupported_inputs", [])
        ]
        summary_digest = sha256(
            canonical(
                [
                    {
                        "regression_id": o.regression_id,
                        "output_digest": o.output_digest,
                        "passed": o.passed,
                    }
                    for o in outcomes
                ]
            )
        )
        return {
            "valid": all(o.passed for o in outcomes),
            "execution_grade": self.execution_grade,
            "regressions_verified": len(outcomes),
            "categories": sorted({o.category for o in outcomes}),
            "unsupported_inputs_recorded": len(unsupported),
            "failure_receipts": receipts,
            "summary_digest": summary_digest,
            "outcomes": outcomes,
        }
