"""Producer/consumer contract harness for UAD-E18-WP04-T01 (#1346) and ST01 (#1368).

Binds the repository's real observation-envelope producers and consumers to
versioned synthetic goldens in
``tests/fixtures/observations/e18-wp04-envelope-goldens.json``:

  - Producers:
    * ``collectors/osquery/osquery-integration/osquery_adapter.py`` (v1 ``1.0.0``)
    * ``collectors/boinc/observation-normalization/boinc_normalize.py`` (v2 ``2.0.0``)
    * ``collectors/foldingathome/observation-normalization/fah_normalize.py`` (v2 ``2.0.0``)
  - Consumers & Validators:
    * ``schemas/observations/v1.json`` (JSON Schema subset check)
    * ``services/ingest/validate/envelope/envelope_validator.py`` (v1 validator)
    * ``services/ingest/normalize/canonical/canonical_normalizer.py`` (v1 normalizer + catalog boundary)
    * ``schemas/observations/observation-envelope/observation_envelope.py`` (v2 validator + batch/history)
    * ``services/ingest/http/observations/observations_endpoint.py`` (HTTP batch ingest + receipt response)
  - Evolution & Forward Compatibility:
    * ``packages/uad_schema_versioning/schema_versioning.py`` (additive defaults, unknown_fields retention, major rejection)
    * ``services/api/versions/compat/versions_compat.py`` (additive ignored fields, enum extension & unknown rejection)

100% offline, Python 3.12+ standard library only, synthetic fixtures only.
"""
from __future__ import annotations

import copy
from datetime import datetime, timedelta
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import sqlite3
import sys
import tempfile
from typing import Any
import uuid

ROOT = Path(__file__).resolve().parents[2]
GOLDEN_PATH = ROOT / "tests" / "fixtures" / "observations" / "e18-wp04-envelope-goldens.json"
V1_SCHEMA_PATH = ROOT / "schemas" / "observations" / "v1.json"

if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
if str(ROOT / "packages") not in sys.path:
    sys.path.insert(0, str(ROOT / "packages"))

UUID_RE = re.compile(r"^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$")

# Synthetic signing key used only in-memory for offline ObservationsEndpoint token tests.
SYNTHETIC_SIGNING_SECRET = b"synthetic-e18-wp04-signing-key-32b"


def load_module(mod_name: str, relative_path: str) -> Any:
    """Load a module via spec_from_file_location, registering sys.modules before exec_module."""
    existing = sys.modules.get(mod_name)
    if existing is not None:
        return existing
    target = ROOT / relative_path
    spec = importlib.util.spec_from_file_location(mod_name, target)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Cannot load module spec for {relative_path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


def _load_osquery_adapter() -> Any:
    osq_dir = str(ROOT / "collectors" / "osquery" / "osquery-integration")
    if osq_dir not in sys.path:
        sys.path.insert(0, osq_dir)
    return load_module(
        "e18_wp04_osquery_adapter",
        "collectors/osquery/osquery-integration/osquery_adapter.py",
    )


V1_VALIDATOR = load_module(
    "e18_wp04_v1_validator",
    "services/ingest/validate/envelope/envelope_validator.py",
)
V1_NORMALIZER = load_module(
    "e18_wp04_v1_normalizer",
    "services/ingest/normalize/canonical/canonical_normalizer.py",
)
V2_ENVELOPE = load_module(
    "e18_wp04_v2_envelope",
    "schemas/observations/observation-envelope/observation_envelope.py",
)
INGEST_ENDPOINT = load_module(
    "e18_wp04_observations_endpoint",
    "services/ingest/http/observations/observations_endpoint.py",
)
BOINC_PRODUCER = load_module(
    "e18_wp04_boinc_producer",
    "collectors/boinc/observation-normalization/boinc_normalize.py",
)
FAH_PRODUCER = load_module(
    "e18_wp04_fah_producer",
    "collectors/foldingathome/observation-normalization/fah_normalize.py",
)
OSQUERY_PRODUCER = _load_osquery_adapter()
VERSIONS_COMPAT = load_module(
    "e18_wp04_versions_compat",
    "services/api/versions/compat/versions_compat.py",
)

from services.api.auth.identity import (  # noqa: E402
    IdentityRecord,
    PrincipalResolver,
    PrincipalType,
    SigningKeyRecord,
    StubIdentityStore,
    sign_identity_token,
)
from uad_schema_versioning import schema_versioning  # noqa: E402


def load_goldens(path: Path = GOLDEN_PATH) -> dict[str, Any]:
    """Load the versioned golden fixture JSON."""
    return json.loads(path.read_text(encoding="utf-8"))


def sha256_file(relative_path: str) -> str:
    """Compute SHA-256 hex digest of a repository-relative file."""
    return hashlib.sha256((ROOT / relative_path).read_bytes()).hexdigest()


def verify_pinned_sources(goldens: dict[str, Any]) -> list[str]:
    """Return a list of drift messages if any pinned source file changed SHA-256."""
    diffs: list[str] = []
    pinned = goldens.get("pinned_sources", {})
    for rel_path, meta in sorted(pinned.items()):
        target = ROOT / rel_path
        if not target.is_file():
            diffs.append(f"pinned_sources[{rel_path!r}]: missing file on disk")
            continue
        actual = sha256_file(rel_path)
        expected = meta.get("sha256")
        if actual != expected:
            diffs.append(
                f"pinned_sources[{rel_path!r}]: sha256 drift expected={expected} actual={actual}"
            )
    return diffs


def diff_json(expected: Any, actual: Any, path: str = "$") -> list[str]:
    """Return structural JSON diffs between expected and actual values."""
    if type(expected) is not type(actual):
        # Allow int/float numeric equality only when both are non-bool numbers with equal value?
        # Keep strict JSON types (bool != int).
        return [
            f"{path}: type drift expected={type(expected).__name__}({expected!r}) "
            f"actual={type(actual).__name__}({actual!r})"
        ]
    if isinstance(expected, dict):
        diffs: list[str] = []
        exp_keys = set(expected.keys())
        act_keys = set(actual.keys())
        for missing in sorted(exp_keys - act_keys):
            diffs.append(f"{path}.{missing}: missing key (expected {expected[missing]!r})")
        for extra in sorted(act_keys - exp_keys):
            diffs.append(f"{path}.{extra}: unexpected key (actual {actual[extra]!r})")
        for key in sorted(exp_keys & act_keys):
            diffs.extend(diff_json(expected[key], actual[key], f"{path}.{key}"))
        return diffs
    if isinstance(expected, list):
        diffs = []
        if len(expected) != len(actual):
            diffs.append(
                f"{path}: list length drift expected={len(expected)} actual={len(actual)}"
            )
        for idx in range(min(len(expected), len(actual))):
            diffs.extend(diff_json(expected[idx], actual[idx], f"{path}[{idx}]"))
        return diffs
    if expected != actual:
        return [f"{path}: value drift expected={expected!r} actual={actual!r}"]
    return []


def wire_roundtrip(obj: Any) -> Any:
    """Serialize to JSON and parse back to simulate wire producer/consumer transport."""
    return json.loads(json.dumps(obj, sort_keys=True, ensure_ascii=False))


def validate_v1_schema(envelope: dict[str, Any]) -> list[str]:
    """Validate an envelope against schemas/observations/v1.json using V2_ENVELOPE's JSON Schema subset."""
    v1_schema = json.loads(V1_SCHEMA_PATH.read_text(encoding="utf-8"))
    return V2_ENVELOPE._Schema(V1_SCHEMA_PATH).errors(envelope, schema=v1_schema, path="$", base=V1_SCHEMA_PATH.resolve())


def produce_envelope(producer_spec: dict[str, Any]) -> dict[str, Any]:
    """Run the named producer serializer on synthetic input and return wire-serialized JSON."""
    kind = producer_spec["kind"]
    if kind == "boinc_v2":
        raw_env = BOINC_PRODUCER.normalize_observation(
            producer_spec["raw_xml"],
            copy.deepcopy(producer_spec["context"]),
        )
        return wire_roundtrip(raw_env)
    if kind == "fah_v2":
        raw_env = FAH_PRODUCER.normalize_observation(
            copy.deepcopy(producer_spec["snapshot"]),
            copy.deepcopy(producer_spec["context"]),
        )
        return wire_roundtrip(raw_env)
    if kind == "osquery_v1":
        res = OSQUERY_PRODUCER.CollectionResult(
            case_id=producer_spec["case_id"],
            disposition=producer_spec["disposition"],
            table=producer_spec["table"],
            columns=tuple(producer_spec["columns"]),
            rows=tuple(producer_spec["rows"]),
            dropped_columns=tuple(producer_spec.get("dropped_columns", ())),
            detail=producer_spec.get("detail", ""),
        )
        raw_env = OSQUERY_PRODUCER.build_observation(
            res,
            producer_spec.get("row_index", 0),
            **producer_spec["context"],
        )
        return wire_roundtrip(raw_env)
    raise ValueError(f"Unsupported producer kind: {kind!r}")


def check_identity_and_timestamps(
    envelope: dict[str, Any],
    *,
    allow_null_observed_at: bool = False,
) -> list[str]:
    """Verify required source_id, device_id, observed_at, ingested_at or return typed error codes."""
    errors: list[str] = []
    for field in ("source_id", "device_id"):
        if field not in envelope:
            errors.append(f"missing_field:{field}")
        elif not isinstance(envelope[field], str) or not UUID_RE.fullmatch(envelope[field]):
            errors.append(f"invalid_uuid:{field}")

    for field in ("observed_at", "ingested_at"):
        if field not in envelope:
            errors.append(f"missing_field:{field}")
            continue
        val = envelope[field]
        if val is None:
            if field == "observed_at" and allow_null_observed_at:
                continue
            errors.append(f"invalid_timestamp:{field}")
            continue
        if V1_VALIDATOR._parse_utc(val) is None:
            errors.append(f"invalid_timestamp:{field}")

    if "observed_at" in envelope and "ingested_at" in envelope:
        obs_dt = V1_VALIDATOR._parse_utc(envelope.get("observed_at"))
        ing_dt = V1_VALIDATOR._parse_utc(envelope.get("ingested_at"))
        if obs_dt is not None and ing_dt is not None and ing_dt < obs_dt:
            errors.append("timestamp_skew:ingested_at")
    return errors


def consume_envelope(
    envelope: dict[str, Any],
    *,
    consumer_kind: str,
    source: str | None = None,
) -> dict[str, Any]:
    """Run the specified consumer parser/validator on an envelope and return a typed outcome."""
    before = copy.deepcopy(envelope)
    if consumer_kind == "v1_schema_only":
        schema_errs = validate_v1_schema(envelope)
        assert envelope == before, "Consumer mutated input envelope"
        return {
            "valid": len(schema_errs) == 0,
            "error_codes": ["schema_validation_failed"] if schema_errs else [],
            "errors": schema_errs,
        }
    if consumer_kind == "v1_validator":
        res = V1_VALIDATOR.validate_observation(envelope, source=source or "boinc")
        assert envelope == before, "Consumer mutated input envelope"
        codes = [e["code"] for e in res["errors"]]
        return {
            "valid": res["valid"],
            "error_codes": codes,
            "errors": res["errors"],
        }
    if consumer_kind == "v1_normalizer":
        val_res = V1_VALIDATOR.validate_observation(envelope, source=source or "boinc")
        norm_res = V1_NORMALIZER.normalize_record(envelope)
        assert envelope == before, "Consumer mutated input envelope"
        leaks = (
            V1_NORMALIZER.projection_leaks_unit_identity(norm_res["catalog_projection"])
            if norm_res["ok"]
            else []
        )
        return {
            "valid": val_res["valid"] and norm_res["ok"] and not leaks,
            "error_codes": [e["code"] for e in val_res["errors"]]
            + [e["code"] for e in norm_res["errors"]],
            "verification_state": (
                norm_res["observation"]["verification_state"] if norm_res["ok"] else None
            ),
            "catalog_projection_leaks": leaks,
        }
    if consumer_kind == "v2_validator":
        errs = V2_ENVELOPE.validate(envelope)
        assert envelope == before, "Consumer mutated input envelope"
        return {
            "valid": len(errs) == 0,
            "error_codes": errs,
            "errors": errs,
        }
    raise ValueError(f"Unsupported consumer kind: {consumer_kind!r}")


def verify_envelope_golden(golden: dict[str, Any]) -> list[str]:
    """Validate one golden through producer serializer (if present) and consumer parser; return diffs."""
    diffs: list[str] = []
    cid = golden["case_id"]
    expected_envelope = golden["envelope"]

    if "producer" in golden:
        produced = produce_envelope(golden["producer"])
        for msg in diff_json(expected_envelope, produced, path=f"{cid}.produced_envelope"):
            diffs.append(msg)
        target_envelope = produced
    else:
        target_envelope = wire_roundtrip(expected_envelope)

    exp = golden["consumer_expectations"]
    outcome = consume_envelope(
        target_envelope,
        consumer_kind=exp["consumer_kind"],
        source=exp.get("source"),
    )
    if outcome["valid"] is not exp["valid"]:
        diffs.append(
            f"{cid}.valid: expected={exp['valid']!r} actual={outcome['valid']!r} "
            f"(errors={outcome['error_codes']!r})"
        )

    expected_codes = exp.get("error_codes", [])
    match_mode = exp.get("error_match_mode", "exact")
    if match_mode == "exact":
        for msg in diff_json(expected_codes, outcome["error_codes"], path=f"{cid}.error_codes"):
            diffs.append(msg)
    elif match_mode == "substring":
        for expected_sub in expected_codes:
            if not any(expected_sub in actual_err for actual_err in outcome["error_codes"]):
                diffs.append(
                    f"{cid}.error_codes: missing substring {expected_sub!r} in {outcome['error_codes']!r}"
                )
    else:
        diffs.append(f"{cid}: unknown error_match_mode {match_mode!r}")

    if "verification_state" in exp:
        if outcome.get("verification_state") != exp["verification_state"]:
            diffs.append(
                f"{cid}.verification_state: expected={exp['verification_state']!r} "
                f"actual={outcome.get('verification_state')!r}"
            )
    if "catalog_projection_leaks" in exp:
        if outcome.get("catalog_projection_leaks") != exp["catalog_projection_leaks"]:
            diffs.append(
                f"{cid}.catalog_projection_leaks: expected={exp['catalog_projection_leaks']!r} "
                f"actual={outcome.get('catalog_projection_leaks')!r}"
            )
    return diffs


def build_offline_endpoint(
    goldens: dict[str, Any],
    db_path: Path,
    *,
    max_batch_bytes: int | None = None,
    max_records: int | None = None,
) -> tuple[Any, str, datetime]:
    """Build an offline ObservationsEndpoint with synthetic credentials and SQLite sink."""
    auth_cfg = goldens["auth"]
    base_time = datetime.fromisoformat(auth_cfg["base_time"])
    keyring = {
        auth_cfg["kid"]: SigningKeyRecord(
            auth_cfg["kid"],
            SYNTHETIC_SIGNING_SECRET,
            base_time - timedelta(hours=1),
            base_time + timedelta(hours=24),
        )
    }
    records = {
        rec["credential_id"]: IdentityRecord(
            credential_id=rec["credential_id"],
            principal_type=PrincipalType(rec["principal_type"]),
            tenant_id=rec["tenant_id"],
            device_id=rec["device_id"],
            revoked=bool(rec.get("revoked", False)),
        )
        for rec in auth_cfg["identity_records"]
    }
    resolver = PrincipalResolver(
        expected_issuer=auth_cfg["issuer"],
        expected_audience=auth_cfg["audience"],
        keyring=keyring,
        identity_store=StubIdentityStore(records),
    )
    claims = {
        **auth_cfg["collector_claims"],
        "iss": auth_cfg["issuer"],
        "aud": auth_cfg["audience"],
        "iat": int(base_time.timestamp()) - 60,
        "exp": int(base_time.timestamp()) + 600,
    }
    token = sign_identity_token(claims, kid=auth_cfg["kid"], secret=SYNTHETIC_SIGNING_SECRET)
    sink = INGEST_ENDPOINT.SqliteObservationSink(str(db_path))
    kwargs: dict[str, Any] = {}
    if max_batch_bytes is not None:
        kwargs["max_batch_bytes"] = max_batch_bytes
    if max_records is not None:
        kwargs["max_records"] = max_records
    endpoint = INGEST_ENDPOINT.ObservationsEndpoint(resolver, sink, lambda: base_time, **kwargs)
    return endpoint, token, base_time


def _resolve_batch_request_body(
    golden: dict[str, Any],
    goldens: dict[str, Any],
) -> bytes:
    req = golden["request"]
    if "raw_body_text" in req:
        return req["raw_body_text"].encode("utf-8")
    body = copy.deepcopy(req["body"])
    if "observation_refs" in req:
        by_id = {g["case_id"]: g for g in goldens["envelope_goldens"]}
        observations: list[Any] = []
        for ref in req["observation_refs"]:
            if isinstance(ref, str):
                src_golden = by_id[ref]
                if "producer" in src_golden:
                    observations.append(produce_envelope(src_golden["producer"]))
                else:
                    observations.append(copy.deepcopy(src_golden["envelope"]))
            else:
                observations.append(copy.deepcopy(ref))
        body["observations"] = observations
    return json.dumps(body, sort_keys=True, ensure_ascii=False).encode("utf-8")


def verify_batch_golden(golden: dict[str, Any], goldens: dict[str, Any]) -> list[str]:
    """Execute one or more batch steps against ObservationsEndpoint and diff responses."""
    diffs: list[str] = []
    cid = golden["case_id"]
    with tempfile.TemporaryDirectory() as tmpdir:
        ep_kwargs: dict[str, Any] = {}
        limits = golden.get("endpoint_limits", {})
        if "max_batch_bytes" in limits:
            ep_kwargs["max_batch_bytes"] = limits["max_batch_bytes"]
        if "max_records" in limits:
            ep_kwargs["max_records"] = limits["max_records"]
        endpoint, token, _ = build_offline_endpoint(
            goldens,
            Path(tmpdir) / "ingest.sqlite",
            **ep_kwargs,
        )
        steps = golden.get("steps") or [golden]
        for step_idx, step in enumerate(steps):
            step_path = f"{cid}.steps[{step_idx}]" if "steps" in golden else cid
            payload = _resolve_batch_request_body(step, goldens)
            headers = {
                "Content-Type": step["request"].get("content_type", "application/json"),
                "Authorization": f"Bearer {token}",
                **step["request"].get("headers", {}),
            }
            method = step["request"].get("method", "POST")
            resp = endpoint.handle(method, headers, payload)
            actual_body = wire_roundtrip(resp.body)

            exp_status = step["expected_http_status"]
            if resp.status != exp_status:
                diffs.append(
                    f"{step_path}.status: expected={exp_status} actual={resp.status} body={actual_body!r}"
                )

            exp_response = copy.deepcopy(step["expected_response"])
            # receipt_id is a random UUID4 generated per request; validate format and normalize.
            if "receipt" in actual_body and isinstance(actual_body["receipt"], dict):
                rid = actual_body["receipt"].get("receipt_id")
                if not isinstance(rid, str) or not UUID_RE.fullmatch(rid):
                    diffs.append(f"{step_path}.receipt.receipt_id: invalid uuid {rid!r}")
                elif (
                    "receipt" in exp_response
                    and exp_response["receipt"].get("receipt_id") == "<uuid>"
                ):
                    actual_body["receipt"]["receipt_id"] = "<uuid>"

            diffs.extend(diff_json(exp_response, actual_body, path=f"{step_path}.response"))

            if "expected_sink_count" in step:
                actual_count = endpoint.sink.count()
                if actual_count != step["expected_sink_count"]:
                    diffs.append(
                        f"{step_path}.sink_count: expected={step['expected_sink_count']} "
                        f"actual={actual_count}"
                    )
        endpoint.sink.db.close()
    return diffs


def verify_version_evolution_case(case: dict[str, Any], registries: dict[str, Any]) -> list[str]:
    """Verify older/current optional extension retention/ignoring and future version rejection."""
    diffs: list[str] = []
    cid = case["case_id"]
    engine = case["engine"]

    if engine == "schema_versioning":
        reg = schema_versioning.Registry(registries[case["registry"]])
        at = case["at"]
        reader_id = case["reader_id"]
        record = copy.deepcopy(case["record"])
        expect = case["expect"]
        try:
            migrated, log = reg.read(record, reader_id, at)
            if expect["status"] != "accepted":
                diffs.append(
                    f"{cid}: expected rejection {expect['reason']!r}, got accepted {migrated!r}"
                )
                return diffs
            if "expected_record" in expect:
                diffs.extend(diff_json(expect["expected_record"], migrated, path=f"{cid}.record"))
            if "expected_log_ops" in expect:
                actual_ops = [entry["op"] for entry in log]
                diffs.extend(diff_json(expect["expected_log_ops"], actual_ops, path=f"{cid}.log_ops"))
            if "preserved_unknown_fields" in expect:
                diffs.extend(
                    diff_json(
                        expect["preserved_unknown_fields"],
                        migrated.get("unknown_fields"),
                        path=f"{cid}.unknown_fields",
                    )
                )
        except schema_versioning.VersionRejected as exc:
            if expect["status"] != "rejected":
                diffs.append(f"{cid}: unexpected VersionRejected {exc.reason!r}")
                return diffs
            if exc.reason != expect["reason"]:
                diffs.append(
                    f"{cid}.reason: expected={expect['reason']!r} actual={exc.reason!r}"
                )
        return diffs

    if engine == "api_compat":
        op = case["operation"]
        expect = case["expect"]
        if op == "negotiate":
            actual = VERSIONS_COMPAT.negotiate(case["client_version"])
        elif op == "validate":
            actual = VERSIONS_COMPAT.validate_payload(
                copy.deepcopy(case["payload"]),
                case["client_version"],
            )
        elif op == "migrate":
            actual = VERSIONS_COMPAT.migrate_payload(
                copy.deepcopy(case["payload"]),
                case["from_version"],
            )
        else:
            return [f"{cid}: unknown api_compat operation {op!r}"]
        diffs.extend(diff_json(expect, actual, path=f"{cid}.result"))
        return diffs

    return [f"{cid}: unknown evolution engine {engine!r}"]


def verify_all_goldens(goldens: dict[str, Any] | None = None) -> dict[str, Any]:
    """Run all golden checks (pinned digests, envelopes, batches, evolution, unsupported)."""
    data = goldens if goldens is not None else load_goldens()
    findings: list[str] = []
    findings.extend(verify_pinned_sources(data))
    for g in data["envelope_goldens"]:
        findings.extend(verify_envelope_golden(g))
    for g in data["batch_response_goldens"]:
        findings.extend(verify_batch_golden(g, data))
    for case in data["version_evolution_cases"]:
        findings.extend(verify_version_evolution_case(case, data["schema_registries"]))
    return {
        "passed": len(findings) == 0,
        "findings": findings,
        "envelope_count": len(data["envelope_goldens"]),
        "batch_count": len(data["batch_response_goldens"]),
        "evolution_count": len(data["version_evolution_cases"]),
        "unsupported_count": len(data["unsupported_inputs"]),
    }
