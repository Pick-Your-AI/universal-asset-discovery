"""Pure stdlib-only exercise harness for inventory normalization, timestamp parsing,
and consent-decision primitives (UAD-E18-WP02-T01 #1344, ST01 #1366).

Exercises existing repository contracts completely offline with zero database,
network, or host probes:
  - ``services/ingest/validate/envelope/envelope_validator.py``
  - ``services/ingest/normalize/canonical/canonical_normalizer.py``
  - ``services/api/history/as-of/history_as_of.py``
  - ``services/api/user-data/consent-management/consent_management.py``
  - ``docs/security/e16_wp07_bind_collection_and_execution_to_explicit_consen.py``
  - ``packages/uad_identity/device_identity.py``
  - ``collectors/fleet/hardware-inventory/e09_wp06_hardware_inventory_policy.py``

Guarantees:
  - Preserves explicit UTC offset conversion without mutating or inventing times.
  - Distinguishes numeric zero (``0``, ``0.0``) from explicit ``unknown`` (``None``)
    and empty values without silent coercion.
  - Keeps source-owned identifiers (``source_record_id``, ``local_id``) opaque
    while validating/canonicalizing RFC-4122 UUIDs.
  - Evaluates consent decisions with an injectable ``FrozenClock``; produces
    identical canonical result bytes across repeated runs.
"""
from __future__ import annotations

import argparse
import copy
from datetime import datetime, timedelta, timezone
import hashlib
import importlib.util
import json
from pathlib import Path
import sys
from typing import Any
import uuid

ROOT = Path(__file__).resolve().parents[2]
FIXTURE_DEFAULT_PATH = ROOT / "tests" / "fixtures" / "quality" / "e18-wp02-inventory-primitives.json"
MAX_OPAQUE_ID_LENGTH = 256


def _load_module(module_name: str, file_path: Path) -> Any:
    """Load a repo module via spec_from_file_location, registering sys.modules first."""
    existing = sys.modules.get(module_name)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(module_name, file_path)
    if spec is None or spec.loader is None:
        raise ImportError(f"cannot load module {module_name} from {file_path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


if str(ROOT / "packages") not in sys.path:
    sys.path.insert(0, str(ROOT / "packages"))

envelope_validator = _load_module(
    "uad_e18_wp02_envelope_validator",
    ROOT / "services" / "ingest" / "validate" / "envelope" / "envelope_validator.py",
)
canonical_normalizer = _load_module(
    "uad_e18_wp02_canonical_normalizer",
    ROOT / "services" / "ingest" / "normalize" / "canonical" / "canonical_normalizer.py",
)
history_as_of = _load_module(
    "uad_e18_wp02_history_as_of",
    ROOT / "services" / "api" / "history" / "as-of" / "history_as_of.py",
)
consent_management = _load_module(
    "uad_e18_wp02_consent_management",
    ROOT / "services" / "api" / "user-data" / "consent-management" / "consent_management.py",
)
explicit_consent = _load_module(
    "uad_e18_wp02_explicit_consent",
    ROOT / "docs" / "security" / "e16_wp07_bind_collection_and_execution_to_explicit_consen.py",
)
device_identity = _load_module(
    "uad_e18_wp02_device_identity",
    ROOT / "packages" / "uad_identity" / "device_identity.py",
)
hw_inventory_policy = _load_module(
    "uad_e18_wp02_hw_inventory_policy",
    ROOT / "collectors" / "fleet" / "hardware-inventory" / "e09_wp06_hardware_inventory_policy.py",
)


def canonical_bytes(value: Any) -> bytes:
    """Serialize value deterministically to canonical UTF-8 JSON bytes."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")


def canonical_sha256(value: Any) -> str:
    """Return prefixed SHA-256 digest of canonical JSON bytes."""
    return "sha256:" + hashlib.sha256(canonical_bytes(value)).hexdigest()


def parse_utc_offset_timestamp(value: Any, *, field: str = "timestamp") -> dict[str, Any]:
    """Parse an explicit-offset ISO-8601 timestamp and convert to UTC.

    Unsupported inputs (empty, wrong type, missing offset, impossible date/offset,
    out of supported range) are recorded explicitly without inventing timestamps.
    """
    if value is None:
        return {"valid": False, "utc_iso": None, "offset_seconds": None, "error_code": "empty_value"}
    if isinstance(value, bool) or not isinstance(value, str):
        return {"valid": False, "utc_iso": None, "offset_seconds": None, "error_code": "invalid_type"}
    if not value.strip():
        return {"valid": False, "utc_iso": None, "offset_seconds": None, "error_code": "empty_value"}

    try:
        moment = history_as_of.parse_instant(value, field)
    except history_as_of.TimeRejected as exc:
        reason = exc.reason
        if reason.endswith("_not_explicit_offset"):
            code = "missing_offset"
        elif reason.endswith("_out_of_range"):
            code = "out_of_range"
        else:
            code = "invalid_timestamp"
        return {"valid": False, "utc_iso": None, "offset_seconds": None, "error_code": code}

    raw_parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    offset_delta = raw_parsed.utcoffset()
    offset_seconds = int(offset_delta.total_seconds()) if offset_delta is not None else 0
    return {
        "valid": True,
        "utc_iso": history_as_of.utc(moment),
        "offset_seconds": offset_seconds,
        "error_code": None,
    }


class FrozenClock:
    """Injectable deterministic clock that never calls wall-clock time."""

    def __init__(self, instant_iso: str) -> None:
        parsed = parse_utc_offset_timestamp(instant_iso, field="clock")
        if not parsed["valid"]:
            raise ValueError(f"unsupported frozen clock {instant_iso!r}: {parsed['error_code']}")
        self._original_iso = instant_iso
        self._utc_iso = str(parsed["utc_iso"])
        self._offset_seconds = int(parsed["offset_seconds"])
        self._utc_dt = datetime.fromisoformat(self._utc_iso.replace("Z", "+00:00"))

    def now_utc(self) -> datetime:
        return self._utc_dt

    def __call__(self) -> datetime:
        return self._utc_dt

    def iso_utc(self) -> str:
        return self._utc_iso

    def iso_original(self) -> str:
        return self._original_iso

    def offset_seconds(self) -> int:
        return self._offset_seconds

    def advance(self, seconds: int) -> "FrozenClock":
        shifted_utc = self._utc_dt + timedelta(seconds=seconds)
        offset_tz = timezone(timedelta(seconds=self._offset_seconds))
        shifted_local = shifted_utc.astimezone(offset_tz)
        text = shifted_local.isoformat(timespec="seconds").replace("+00:00", "Z")
        return FrozenClock(text)


def build_synthetic_envelope(
    *,
    field_name: str = "gpu_vram_mb",
    value: Any = 0,
    value_state: str = "observed",
    permission_state: str = "granted",
    specificity: str = "structured_attribute",
    observed_at: str = "2026-06-15T12:00:00Z",
    ingested_at: str = "2026-06-15T12:00:01Z",
    device_id: str = "15941709-aeca-49bd-bad5-7bda6f21a620",
    source_id: str = "b418a908-a91a-4e19-aea9-6313375a8a53",
    source_record_id: str = "synth-rec-0001",
    observation_id: str = "a0000000-0000-4000-8000-000000000001",
    raw_value: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Build a synthetic v1 observation envelope strictly scoped to user_data."""
    return {
        "source_id": source_id,
        "source_record_id": source_record_id,
        "device_id": device_id,
        "observation_id": observation_id,
        "observed_at": observed_at,
        "ingested_at": ingested_at,
        "collector_version": "boinc-passive-synthetic-1a",
        "schema_version": "1.0.0",
        "raw_value": {"gpu_ram": value} if raw_value is None else copy.deepcopy(raw_value),
        "normalized_value": {
            "field_name": field_name,
            "value": value,
            "value_state": value_state,
            "specificity": specificity,
            "permission_state": permission_state,
            "lineage_group": "boinc-native",
            "derived_from_record_id": None,
            "passive_only": True,
        },
        "catalog_id": None,
        "match_confidence": None,
    }


def check_timestamp_pair(
    observed_at: Any,
    ingested_at: Any,
    *,
    source: str = "boinc",
) -> dict[str, Any]:
    """Compare observed_at vs ingested_at across arbitrary offsets via UTC conversion."""
    obs = parse_utc_offset_timestamp(observed_at, field="observed_at")
    ing = parse_utc_offset_timestamp(ingested_at, field="ingested_at")
    if not obs["valid"] or not ing["valid"]:
        codes = [r["error_code"] for r in (obs, ing) if not r["valid"]]
        return {
            "valid": False,
            "observed_utc": obs["utc_iso"],
            "ingested_utc": ing["utc_iso"],
            "skew_seconds": None,
            "error_codes": codes,
        }

    obs_dt = datetime.fromisoformat(obs["utc_iso"].replace("Z", "+00:00"))
    ing_dt = datetime.fromisoformat(ing["utc_iso"].replace("Z", "+00:00"))
    skew_seconds = int((ing_dt - obs_dt).total_seconds())

    envelope = build_synthetic_envelope(
        observed_at=obs["utc_iso"],
        ingested_at=ing["utc_iso"],
    )
    validation = envelope_validator.validate_observation(envelope, source=source)
    error_codes = [err["code"] for err in validation["errors"]]
    return {
        "valid": validation["valid"],
        "observed_utc": obs["utc_iso"],
        "ingested_utc": ing["utc_iso"],
        "skew_seconds": skew_seconds,
        "error_codes": error_codes,
    }


def classify_normalized_value(typed_value: dict[str, Any], *, ok: bool) -> str:
    """Classify typed output explicitly (zero vs unknown vs empty vs unsupported)."""
    if not ok:
        return "unsupported_input"
    vtype = typed_value.get("value_type")
    val = typed_value.get("value")
    if vtype == "null":
        return "explicit_unknown"
    if vtype == "boolean":
        return "boolean"
    if vtype == "number":
        return "numeric_zero" if val == 0 else "number"
    if vtype == "string":
        if typed_value.get("unverified_reason") == "locale_separator_unparsed":
            return "locale_unparsed"
        if val == "":
            return "empty_string"
        if isinstance(val, str) and not val.strip():
            return "whitespace_only"
        return "string"
    if vtype == "unrecognized" and val in ([], {}):
        return "empty_collection"
    return "unsupported_input"


def exercise_normalization_case(case: dict[str, Any]) -> dict[str, Any]:
    """Exercise canonical normalization + envelope validation on one table-driven case."""
    envelope = build_synthetic_envelope(
        field_name=case["field_name"],
        value=case["value"],
        value_state=case["value_state"],
        permission_state=case["permission_state"],
        specificity=case["specificity"],
    )
    before = copy.deepcopy(envelope)
    norm = canonical_normalizer.normalize_record(envelope)
    assert envelope == before, "normalize_record must never mutate input"

    val_result = envelope_validator.validate_observation(envelope, source="boinc")
    assert envelope == before, "validate_observation must never mutate input"

    if not norm["ok"]:
        return {
            "ok": False,
            "envelope_valid": val_result["valid"],
            "envelope_errors": [e["code"] for e in val_result["errors"]],
            "typed_value": None,
            "value_type": None,
            "unit": None,
            "unit_original": None,
            "verification_state": None,
            "classification": "unsupported_input",
            "catalog_leaks": [],
        }

    obs = norm["observation"]
    typed = obs["typed_value"]
    leaks = canonical_normalizer.projection_leaks_unit_identity(norm["catalog_projection"])
    return {
        "ok": True,
        "envelope_valid": val_result["valid"],
        "envelope_errors": [e["code"] for e in val_result["errors"]],
        "typed_value": typed["value"],
        "value_type": typed["value_type"],
        "unit": typed.get("unit"),
        "unit_original": typed.get("unit_original"),
        "verification_state": obs["verification_state"],
        "classification": classify_normalized_value(typed, ok=True),
        "catalog_leaks": leaks,
    }


def exercise_identity_and_uuid_case(
    case: dict[str, Any],
    *,
    secret: bytes,
    tenant_alpha: str,
    tenant_beta: str,
    source_id: str,
) -> dict[str, Any]:
    """Exercise UUID case canonicalization and opaque source-owned ID preservation."""
    raw_uuid = case["device_id"]
    raw_opaque = case["source_record_id"]

    uuid_valid = isinstance(raw_uuid, str) and bool(raw_uuid.strip()) and envelope_validator._is_uuid(raw_uuid)
    canonical_uuid = str(uuid.UUID(raw_uuid)) if uuid_valid else None

    opaque_valid = (
        isinstance(raw_opaque, str)
        and bool(raw_opaque.strip())
        and len(raw_opaque) <= MAX_OPAQUE_ID_LENGTH
    )
    preserved_opaque = raw_opaque if opaque_valid else None

    registry = device_identity.DeviceRegistry(secret)
    token_alpha = (
        registry.scoped_token(tenant_alpha, source_id, raw_opaque)
        if opaque_valid
        else None
    )
    token_beta = (
        registry.scoped_token(tenant_beta, source_id, raw_opaque)
        if opaque_valid
        else None
    )

    return {
        "uuid_valid": uuid_valid,
        "canonical_uuid": canonical_uuid,
        "opaque_id_valid": opaque_valid,
        "opaque_id": preserved_opaque,
        "cross_tenant_tokens_isolated": (
            token_alpha is not None and token_beta is not None and token_alpha != token_beta
        ),
    }


def exercise_consent_case(
    case: dict[str, Any],
    *,
    grants: list[dict[str, Any]],
) -> dict[str, Any]:
    """Evaluate one consent-decision case with an injected FrozenClock."""
    clock_input = case["clock_iso"]
    parsed_clock = parse_utc_offset_timestamp(clock_input, field="clock")
    if not parsed_clock["valid"]:
        return {
            "decision": "unsupported",
            "reason": parsed_clock["error_code"],
            "clock_utc": None,
            "matching_grant_ids": [],
        }

    clock = FrozenClock(clock_input)
    registry = consent_management.ConsentRegistry(
        [consent_management.grant_from_dict(g) for g in grants]
    )
    request = consent_management.EvaluationRequest(
        tenant_id=case["tenant_id"],
        purpose=case["purpose"],
        category=case["category"],
        policy_version=case["policy_version"],
        at=clock.iso_original(),
        device_id=case.get("device_id"),
    )
    evaluation = registry.evaluate(request)
    return {
        "decision": evaluation.decision,
        "reason": evaluation.reason,
        "clock_utc": clock.iso_utc(),
        "matching_grant_ids": list(evaluation.evidence.get("matching_grant_ids", [])),
    }


def run_frozen_clock_suite(
    fixture: dict[str, Any],
    *,
    clock_iso: str,
) -> dict[str, Any]:
    """Execute the full pure primitive suite under an injected FrozenClock."""
    clock = FrozenClock(clock_iso)
    secret = fixture["synthetic_hmac_secret"].encode("utf-8")
    tenant_alpha = fixture["tenants"]["tenant_alpha"]
    tenant_beta = fixture["tenants"]["tenant_beta"]
    source_id = fixture["sources"]["boinc"]

    timestamp_results = [
        {
            "case_id": c["case_id"],
            **parse_utc_offset_timestamp(c["input"]),
        }
        for c in fixture["timestamp_cases"]
    ]
    pair_results = [
        {
            "case_id": c["case_id"],
            **check_timestamp_pair(c["observed_at"], c["ingested_at"]),
        }
        for c in fixture["conflicting_offset_pairs"]
    ]
    normalization_results = [
        {
            "case_id": c["case_id"],
            **exercise_normalization_case(c),
        }
        for c in fixture["normalization_cases"]
    ]
    identity_results = [
        {
            "case_id": c["case_id"],
            **exercise_identity_and_uuid_case(
                c,
                secret=secret,
                tenant_alpha=tenant_alpha,
                tenant_beta=tenant_beta,
                source_id=source_id,
            ),
        }
        for c in fixture["identity_and_uuid_cases"]
    ]
    consent_results = [
        {
            "case_id": c["case_id"],
            **exercise_consent_case(c, grants=fixture["consent_grants"]),
        }
        for c in fixture["consent_cases"]
    ]

    # Also evaluate consent at the suite-level injected FrozenClock for both purposes.
    suite_clock_consent = {
        "passive_discovery": exercise_consent_case(
            {
                "tenant_id": tenant_alpha,
                "device_id": fixture["devices"]["device_alpha"],
                "purpose": "passive_discovery",
                "category": "hardware",
                "policy_version": "2026.06",
                "clock_iso": clock.iso_original(),
            },
            grants=fixture["consent_grants"],
        ),
        "compute_participation": exercise_consent_case(
            {
                "tenant_id": tenant_alpha,
                "device_id": fixture["devices"]["device_alpha"],
                "purpose": "compute_participation",
                "category": "compute",
                "policy_version": "2026.06",
                "clock_iso": clock.iso_original(),
            },
            grants=fixture["consent_grants"],
        ),
    }

    payload = {
        "work_item": fixture["work_item"],
        "subtask_work_item": fixture["subtask_work_item"],
        "injected_clock_original": clock.iso_original(),
        "injected_clock_utc": clock.iso_utc(),
        "injected_clock_offset_seconds": clock.offset_seconds(),
        "timestamp_results": timestamp_results,
        "pair_results": pair_results,
        "normalization_results": normalization_results,
        "identity_results": identity_results,
        "consent_results": consent_results,
        "suite_clock_consent": suite_clock_consent,
    }
    return {
        "payload": payload,
        "canonical_sha256": canonical_sha256(payload),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Run pure inventory normalization and consent primitives with an injected frozen clock."
    )
    parser.add_argument("--fixture", type=Path, default=FIXTURE_DEFAULT_PATH)
    parser.add_argument("--clock", default="2026-06-15T23:30:00-04:00")
    args = parser.parse_args(argv)

    fixture = json.loads(args.fixture.read_text(encoding="utf-8"))
    result = run_frozen_clock_suite(fixture, clock_iso=args.clock)
    sys.stdout.buffer.write(canonical_bytes(result))
    sys.stdout.buffer.write(b"\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
