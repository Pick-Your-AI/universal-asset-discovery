"""Executable ingest integrity verifier (UAD-E18-WP10-T01 #1352, ST01 #1374).

Verifies immutable evidence digests, observed/ingested timestamp separation,
retry idempotency, append-only provenance, out-of-order clock-boundary
handling, and corruption rejection without promoting tampered or unsupported
inputs into accepted provenance.

Python 3.12+ standard library only, exercising the repository's existing
provenance, lineage, idempotency, validator, normalizer, pipeline, replay, and
raw-observation contracts offline with synthetic fixtures.
"""
from __future__ import annotations

import copy
from dataclasses import dataclass
from datetime import datetime
import importlib.util
import json
from pathlib import Path
import sys
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
PACKAGES_DIR = ROOT / "packages"
if str(PACKAGES_DIR) not in sys.path:
    sys.path.insert(0, str(PACKAGES_DIR))

from uad_deduplication.deduplication import DedupLedger, content_digest, scoped_key  # noqa: E402
from uad_provenance.source_provenance import (  # noqa: E402
    EvidenceInaccessible,
    LineageMismatch,
    ProvenanceStore,
    canonical,
    sha256,
)

ALLOWED_EXECUTION_GRADES = frozenset(
    {"offline-synthetic", "offline-replay", "approved-isolated-runner"}
)


def _load_repo_module(name: str, relative_path: str) -> Any:
    """Load a repository module by path, registering sys.modules prior to exec."""
    if name in sys.modules:
        return sys.modules[name]
    target = ROOT / relative_path
    spec = importlib.util.spec_from_file_location(name, target)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load module at {relative_path}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


envelope_validator = _load_repo_module(
    "e18_wp10_dep_envelope_validator",
    "services/ingest/validate/envelope/envelope_validator.py",
)
canonical_normalizer = _load_repo_module(
    "e18_wp10_dep_canonical_normalizer",
    "services/ingest/normalize/canonical/canonical_normalizer.py",
)
ingest_lineage = _load_repo_module(
    "e18_wp10_dep_ingest_lineage",
    "services/ingest/provenance/lineage/ingest_lineage.py",
)
ingest_idempotency = _load_repo_module(
    "e18_wp10_dep_ingest_idempotency",
    "services/ingest/dedup/idempotency/ingest_idempotency.py",
)
ingest_pipeline = _load_repo_module(
    "e18_wp10_dep_pipeline",
    "services/ingest/architecture/pipeline/pipeline.py",
)
replay_history = _load_repo_module(
    "e18_wp10_dep_replay_history",
    "services/ingest/replay/history/replay_history.py",
)
raw_observations = _load_repo_module(
    "e18_wp10_dep_raw_observations",
    "database/raw_observations/raw_observations.py",
)


class EvidenceIntegrityError(Exception):
    """Base typed error for ingest evidence, timestamp, and provenance integrity."""

    def __init__(self, code: str, detail: str, *, record_key: str | None = None) -> None:
        super().__init__(f"{code}: {detail}")
        self.code = code
        self.detail = detail
        self.record_key = record_key


class DigestMismatchIntegrityError(EvidenceIntegrityError):
    """Raised when a recomputed evidence digest differs from the supplied or stored digest."""

    def __init__(
        self,
        expected_digest: str,
        actual_digest: str,
        *,
        record_key: str | None = None,
        detail: str | None = None,
    ) -> None:
        self.expected_digest = expected_digest
        self.actual_digest = actual_digest
        msg = detail or f"expected {expected_digest!r}, recomputed {actual_digest!r}"
        super().__init__("digest_mismatch", msg, record_key=record_key)


class TimestampIntegrityError(EvidenceIntegrityError):
    """Raised for missing, non-UTC, malformed, or skewed observed/ingested timestamps."""


class AppendOnlyViolationError(EvidenceIntegrityError):
    """Raised when an operation attempts to overwrite or delete accepted provenance."""


class UnsupportedInputError(EvidenceIntegrityError):
    """Raised and explicitly recorded when an input or execution grade is unsupported."""


@dataclass(frozen=True)
class AcceptedProvenanceEntry:
    """Immutable append-only provenance entry kept inside user_data."""

    sequence: int
    tenant_id: str
    source: str
    source_id: str
    source_record_id: str
    device_id: str
    observation_id: str
    observed_at: str
    ingested_at: str
    raw_sha256: str
    projection_digest: str
    receipt_id: str
    idempotency_key: str
    variant_index: int
    lineage: dict[str, Any]
    observation: dict[str, Any]
    catalog_projection: dict[str, Any]
    raw_value: dict[str, Any]


@dataclass(frozen=True)
class IngestOutcome:
    """Result returned by IngestIntegrityVerifier.ingest_event."""

    status: str  # "accepted" | "duplicate" | "conflict_preserved"
    receipt_id: str
    idempotency_key: str
    raw_sha256: str
    projection_digest: str
    promoted_to_accepted_provenance: bool
    variant_count: int


def parse_utc_timestamp(value: Any) -> datetime | None:
    """Parse an ISO-8601 UTC timestamp strictly; returns None if missing or non-UTC."""
    if not isinstance(value, str) or not value.strip():
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        return None
    if parsed.utcoffset().total_seconds() != 0:
        return None
    return parsed


def verify_raw_digest(
    raw_payload: dict[str, Any] | bytes,
    expected_digest: str,
    *,
    record_key: str | None = None,
) -> str:
    """Recompute canonical SHA-256 digest and raise DigestMismatchIntegrityError on mismatch."""
    if isinstance(raw_payload, (bytes, bytearray)):
        recomputed = content_digest(bytes(raw_payload))
    elif isinstance(raw_payload, dict):
        recomputed = sha256(canonical(raw_payload))
    else:
        raise UnsupportedInputError(
            "invalid_payload_type",
            "raw_payload must be a dict or bytes",
            record_key=record_key,
        )
    if recomputed != expected_digest:
        raise DigestMismatchIntegrityError(
            expected_digest=expected_digest,
            actual_digest=recomputed,
            record_key=record_key,
        )
    return recomputed


class IngestIntegrityVerifier:
    """Offline verifier enforcing digest, timestamp, idempotency, and append-only invariants."""

    def __init__(self, *, execution_grade: str = "offline-synthetic") -> None:
        self.execution_grade = execution_grade
        self._idempotency_store = ingest_idempotency.IngestIdempotencyStore()
        self._provenance_store = ProvenanceStore()
        self._dedup_ledger = DedupLedger()
        # Append-only accepted provenance stored in user_data (never mutated/overwritten).
        self._accepted_provenance: list[AcceptedProvenanceEntry] = []
        self._provenance_by_receipt: dict[str, AcceptedProvenanceEntry] = {}
        # Unit-redacted catalog projections keyed by (source_id, source_record_id, raw_sha256).
        self._catalog_projections: dict[tuple[str, str, str], dict[str, Any]] = {}
        # Audit logs for explicitly recorded unsupported inputs and integrity failures.
        self._unsupported_inputs: list[dict[str, Any]] = []
        self._integrity_failures: list[dict[str, Any]] = []

    @property
    def accepted_provenance(self) -> tuple[AcceptedProvenanceEntry, ...]:
        return tuple(self._accepted_provenance)

    @property
    def unsupported_inputs(self) -> tuple[dict[str, Any], ...]:
        return tuple(self._unsupported_inputs)

    @property
    def integrity_failures(self) -> tuple[dict[str, Any], ...]:
        return tuple(self._integrity_failures)

    def _record_unsupported(self, code: str, detail: str, record_key: str | None) -> UnsupportedInputError:
        err = UnsupportedInputError(code, detail, record_key=record_key)
        self._unsupported_inputs.append(
            {"code": code, "detail": detail, "record_key": record_key}
        )
        return err

    def _record_integrity_failure(
        self,
        err: EvidenceIntegrityError,
    ) -> EvidenceIntegrityError:
        self._integrity_failures.append(
            {"code": err.code, "detail": err.detail, "record_key": err.record_key}
        )
        return err

    def _validate_execution_and_passive_boundaries(
        self,
        *,
        envelope: Any,
        source: str,
        evidence_grade: str | None,
        compute_opt_in_granted: bool,
        record_key: str | None,
    ) -> None:
        active_grade = evidence_grade if evidence_grade is not None else self.execution_grade
        if active_grade not in ALLOWED_EXECUTION_GRADES:
            raise self._record_unsupported(
                "unsupported_execution_grade",
                f"grade {active_grade!r} is not synthetic or approved isolated runner",
                record_key,
            )
        if compute_opt_in_granted:
            raise self._record_unsupported(
                "passive_boundary_violation",
                "passive discovery forbids active compute participation without separate opt-in",
                record_key,
            )
        if not isinstance(envelope, dict):
            raise self._record_unsupported(
                "invalid_type",
                "envelope must be an object",
                record_key,
            )
        if envelope.get("schema_version") not in envelope_validator.SUPPORTED_SCHEMA_VERSIONS:
            raise self._record_unsupported(
                "unsupported_schema_version",
                f"schema_version {envelope.get('schema_version')!r} is unsupported",
                record_key,
            )
        if source not in envelope_validator.SOURCE_PAYLOAD_SCHEMAS:
            raise self._record_unsupported(
                "unsupported_source",
                f"source {source!r} is unsupported",
                record_key,
            )

    def _validate_timestamps_and_envelope(
        self,
        envelope: dict[str, Any],
        *,
        source: str,
        record_key: str | None,
    ) -> None:
        if "observed_at" not in envelope or envelope.get("observed_at") is None:
            err = TimestampIntegrityError(
                "missing_observed_at",
                "observed_at is required and is never invented",
                record_key=record_key,
            )
            self._record_integrity_failure(err)
            raise err
        if "ingested_at" not in envelope or envelope.get("ingested_at") is None:
            err = TimestampIntegrityError(
                "missing_ingested_at",
                "ingested_at is required and is never invented",
                record_key=record_key,
            )
            self._record_integrity_failure(err)
            raise err

        observed_dt = parse_utc_timestamp(envelope["observed_at"])
        if observed_dt is None:
            err = TimestampIntegrityError(
                "invalid_timestamp",
                f"observed_at {envelope['observed_at']!r} must be ISO-8601 UTC",
                record_key=record_key,
            )
            self._record_integrity_failure(err)
            raise err

        ingested_dt = parse_utc_timestamp(envelope["ingested_at"])
        if ingested_dt is None:
            err = TimestampIntegrityError(
                "invalid_timestamp",
                f"ingested_at {envelope['ingested_at']!r} must be ISO-8601 UTC",
                record_key=record_key,
            )
            self._record_integrity_failure(err)
            raise err

        if ingested_dt < observed_dt:
            err = TimestampIntegrityError(
                "timestamp_skew",
                "ingested_at precedes observed_at",
                record_key=record_key,
            )
            self._record_integrity_failure(err)
            raise err

        envelope_for_schema = (
            {k: val for k, val in envelope.items() if k != "payload_sha256"}
            if "payload_sha256" in envelope
            else envelope
        )
        validation = envelope_validator.validate_observation(envelope_for_schema, source=source)
        if not validation["valid"]:
            codes = [e["code"] for e in validation["errors"]]
            if "passive_phase1_violation" in codes:
                raise self._record_unsupported(
                    "passive_phase1_violation",
                    f"passive-only boundary violated: {validation['errors']}",
                    record_key,
                )
            raise self._record_unsupported(
                codes[0],
                f"envelope validation failed: {validation['errors']}",
                record_key,
            )

    def ingest_event(
        self,
        *,
        tenant_id: str,
        source: str,
        envelope: dict[str, Any],
        expected_digest: str | None = None,
        evidence_grade: str | None = None,
        compute_opt_in_granted: bool = False,
    ) -> IngestOutcome:
        """Verify, bind, and append one synthetic observation without overwriting predecessors.

        Any digest mismatch, timestamp error, or unsupported input fails closed
        before any state mutation, ensuring zero promotion to accepted provenance.
        """
        record_key = (
            f"{tenant_id}/{envelope.get('source_id')}/{envelope.get('source_record_id')}"
            if isinstance(envelope, dict)
            else None
        )
        self._validate_execution_and_passive_boundaries(
            envelope=envelope,
            source=source,
            evidence_grade=evidence_grade,
            compute_opt_in_granted=compute_opt_in_granted,
            record_key=record_key,
        )
        self._validate_timestamps_and_envelope(
            envelope,
            source=source,
            record_key=record_key,
        )

        # Build lineage via repo contract (validates UTC + skew + optional payload_sha256).
        try:
            lineage_rec = ingest_lineage.build_lineage(
                envelope,
                raw_reference=f"user_data:raw/{tenant_id}/{envelope['source_record_id']}",
            )
        except ingest_lineage.DigestMismatch as exc:
            err = DigestMismatchIntegrityError(
                expected_digest=exc.recorded,
                actual_digest=exc.expected,
                record_key=record_key,
            )
            self._record_integrity_failure(err)
            raise err from exc
        except ingest_lineage.LineageError as exc:
            err = EvidenceIntegrityError(exc.code, exc.detail, record_key=record_key)
            self._record_integrity_failure(err)
            raise err from exc

        recomputed_raw_digest = lineage_rec.raw_sha256
        if expected_digest is not None:
            try:
                verify_raw_digest(
                    envelope["raw_value"],
                    expected_digest,
                    record_key=record_key,
                )
            except DigestMismatchIntegrityError as exc:
                self._record_integrity_failure(exc)
                raise

        norm_result = canonical_normalizer.normalize_record(envelope)
        if not norm_result["ok"]:
            raise self._record_unsupported(
                "normalization_failed",
                f"canonical normalization failed: {norm_result['errors']}",
                record_key,
            )

        projection = dict(
            copy.deepcopy(norm_result["catalog_projection"]),
            provenance=lineage_rec.projection_lineage(),
        )
        leaks = canonical_normalizer.projection_leaks_unit_identity(projection)
        if leaks:
            raise EvidenceIntegrityError(
                "collection_boundary_leak",
                f"unit identity leaked into catalog projection: {leaks}",
                record_key=record_key,
            )

        # Bind idempotency strictly on authenticated tenant/source namespace + canonical digest.
        ns = ingest_idempotency.AuthenticatedNamespace(tenant_id, envelope["source_id"])
        binding = ingest_idempotency.bind(
            ns,
            envelope["source_record_id"],
            envelope["raw_value"],
        )
        assert binding.payload_digest == recomputed_raw_digest

        # Compute deterministic projection digest via uad_provenance before mutating stores.
        perm = {
            "tenant_id": tenant_id,
            "purpose": "passive_discovery",
            "allowed_roles": ["provenance_auditor"],
        }
        origin = {
            "kind": "device_local",
            "tenant_id": tenant_id,
            "device_id": envelope["device_id"],
            "collector": source,
            "locator": f"{source}/{envelope['source_record_id']}.json",
        }
        raw_bytes = canonical(envelope["raw_value"])
        raw_ref = self._provenance_store.put_raw(
            tenant_id,
            envelope["source_id"],
            envelope["source_record_id"],
            origin,
            raw_bytes,
            perm,
            retain=True,
        )
        prov_proj = self._provenance_store.project(
            tenant_id,
            raw_ref,
            {"id": "canonical_normalizer", "version": canonical_normalizer.NORMALIZER_VERSION},
            projection,
            redact=[],
            permission=perm,
        )

        # Deliver into idempotency store and dedup ledger.
        receipt = self._idempotency_store.deliver(binding)
        self._dedup_ledger.deliver(
            {
                "tenant_id": tenant_id,
                "source_id": envelope["source_id"],
                "source_record_id": envelope["source_record_id"],
                "idempotency_key": binding.idempotency_key,
                "observation_id": envelope["observation_id"],
                "delivered_at": envelope["ingested_at"],
                "payload": raw_bytes,
            }
        )

        if receipt.outcome == ingest_idempotency.DUPLICATE:
            existing = self._provenance_by_receipt[receipt.receipt_id]
            return IngestOutcome(
                status="duplicate",
                receipt_id=receipt.receipt_id,
                idempotency_key=binding.idempotency_key,
                raw_sha256=recomputed_raw_digest,
                projection_digest=existing.projection_digest,
                promoted_to_accepted_provenance=False,
                variant_count=len(receipt.variants),
            )

        if receipt.receipt_id in self._provenance_by_receipt:
            raise AppendOnlyViolationError(
                "append_only_violation",
                f"receipt {receipt.receipt_id} already exists in accepted provenance",
                record_key=record_key,
            )

        status = (
            "accepted"
            if receipt.outcome == ingest_idempotency.ACCEPTED
            else "conflict_preserved"
        )
        entry = AcceptedProvenanceEntry(
            sequence=len(self._accepted_provenance) + 1,
            tenant_id=tenant_id,
            source=source,
            source_id=envelope["source_id"],
            source_record_id=envelope["source_record_id"],
            device_id=envelope["device_id"],
            observation_id=envelope["observation_id"],
            observed_at=envelope["observed_at"],
            ingested_at=envelope["ingested_at"],
            raw_sha256=recomputed_raw_digest,
            projection_digest=prov_proj["projection_digest"],
            receipt_id=receipt.receipt_id,
            idempotency_key=binding.idempotency_key,
            variant_index=len(receipt.variants),
            lineage=copy.deepcopy(lineage_rec.to_dict()),
            observation=copy.deepcopy(norm_result["observation"]),
            catalog_projection=projection,
            raw_value=copy.deepcopy(envelope["raw_value"]),
        )
        self._accepted_provenance.append(entry)
        self._provenance_by_receipt[receipt.receipt_id] = entry
        proj_key = (entry.source_id, entry.source_record_id, entry.raw_sha256)
        self._catalog_projections[proj_key] = copy.deepcopy(projection)

        return IngestOutcome(
            status=status,
            receipt_id=receipt.receipt_id,
            idempotency_key=binding.idempotency_key,
            raw_sha256=recomputed_raw_digest,
            projection_digest=prov_proj["projection_digest"],
            promoted_to_accepted_provenance=True,
            variant_count=len(receipt.variants),
        )

    def chronological_history(self, *, device_id: str | None = None) -> list[AcceptedProvenanceEntry]:
        """Return observation history ordered deterministically by observed_at UTC."""
        items = [
            entry
            for entry in self._accepted_provenance
            if device_id is None or entry.device_id == device_id
        ]
        return sorted(
            items,
            key=lambda e: (
                parse_utc_timestamp(e.observed_at),
                parse_utc_timestamp(e.ingested_at),
                e.source_id,
                e.source_record_id,
                e.raw_sha256,
            ),
        )

    def arrival_history(self, *, device_id: str | None = None) -> list[AcceptedProvenanceEntry]:
        """Return observation history in append-only arrival/ingest sequence order."""
        return [
            entry
            for entry in self._accepted_provenance
            if device_id is None or entry.device_id == device_id
        ]

    def projections(self) -> list[dict[str, Any]]:
        """Return unit-redacted catalog projections."""
        return [copy.deepcopy(v) for v in self._catalog_projections.values()]

    def verify_stored_evidence(self, receipt_id: str, expected_digest: str) -> bool:
        """Verify a stored accepted entry against an externally supplied or scratch digest."""
        if receipt_id not in self._provenance_by_receipt:
            raise EvidenceInaccessible(f"receipt {receipt_id} not in accepted provenance")
        entry = self._provenance_by_receipt[receipt_id]
        recomputed = verify_raw_digest(
            entry.raw_value,
            expected_digest,
            record_key=entry.source_record_id,
        )
        if recomputed != entry.raw_sha256:
            raise DigestMismatchIntegrityError(
                expected_digest=entry.raw_sha256,
                actual_digest=recomputed,
                record_key=entry.source_record_id,
            )
        return True

    def tamper_stored_raw_for_test(self, receipt_id: str, new_raw_value: dict[str, Any]) -> None:
        """Test-only helper that simulates storage corruption to prove fail-closed detection."""
        entry = self._provenance_by_receipt[receipt_id]
        entry.raw_value.clear()
        entry.raw_value.update(new_raw_value)
        blob_id = f"blob/uad-match-v1/{entry.tenant_id}/{self._match_hash(entry)}"
        if blob_id in self._provenance_store._blobs:
            self._provenance_store._blobs[blob_id]["bytes"] = canonical(new_raw_value)

    @staticmethod
    def _match_hash(entry: AcceptedProvenanceEntry) -> str:
        import hashlib

        body = "\x1f".join(
            (entry.tenant_id, entry.source_id, entry.source_record_id, entry.raw_sha256)
        ).encode("utf-8")
        return hashlib.sha256(body).hexdigest()

    def audit_all_accepted_digests(self) -> None:
        """Recompute digests of every accepted provenance entry and projection; fail on tamper."""
        for entry in self._accepted_provenance:
            recomputed = sha256(canonical(entry.raw_value))
            if recomputed != entry.raw_sha256:
                raise DigestMismatchIntegrityError(
                    expected_digest=entry.raw_sha256,
                    actual_digest=recomputed,
                    record_key=entry.source_record_id,
                )
            proj_key = (entry.source_id, entry.source_record_id, entry.raw_sha256)
            proj = self._catalog_projections[proj_key]
            if proj["lineage"]["raw_digest"] != entry.raw_sha256:
                raise DigestMismatchIntegrityError(
                    expected_digest=entry.raw_sha256,
                    actual_digest=proj["lineage"]["raw_digest"],
                    record_key=entry.source_record_id,
                )
            if proj["provenance"]["observed_at"] != entry.observed_at:
                raise TimestampIntegrityError(
                    "timestamp_mutation",
                    "projection observed_at drifted from accepted entry",
                    record_key=entry.source_record_id,
                )
            if proj["provenance"]["ingested_at"] != entry.ingested_at:
                raise TimestampIntegrityError(
                    "timestamp_mutation",
                    "projection ingested_at drifted from accepted entry",
                    record_key=entry.source_record_id,
                )
