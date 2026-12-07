"""Offline contract tests for UAD-E18-WP04-T01 (#1346) and ST01 (#1368).

Binds observation-envelope producers and consumers to versioned synthetic
goldens in ``tests/fixtures/observations/e18-wp04-envelope-goldens.json`` via
``tests/contracts/e18_wp04_bind_envelope_producers_consumer.py``:

  - Every golden validates through both producer serializer and consumer parser,
    with structural path-indexed diff reporting on any drift.
  - Every fixture carries ``source_id``, ``device_id`` (UUID), ``observed_at``,
    and ``ingested_at`` or receives a stable typed validation error.
  - Compares valid older and current inputs, checks forward-compatible optional
    extensions are retained/ignored as specified, and verifies future
    incompatible versions are explicitly rejected.
  - Exercises HTTP ingestion batch request/response goldens (202 accepted,
    duplicate retry, conflict preservation, mixed accepted+rejected, 400/403/413
    refusals with zero durable side effects).
  - Enforces three-collection separation (``user_data`` vs catalog projections),
    unverified claim preservation, passive-only discovery, and explicit
    recording of unsupported inputs.

100% offline, Python 3.12+ standard library + pytest only, synthetic data only.
"""
from __future__ import annotations

import copy
import importlib.util
import io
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
HARNESS_PATH = ROOT / "tests" / "contracts" / "e18_wp04_bind_envelope_producers_consumer.py"


def _load_harness() -> Any:
    name = "e18_wp04_bind_envelope_producers_consumer"
    existing = sys.modules.get(name)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(name, HARNESS_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


H = _load_harness()
GOLDENS: dict[str, Any] = H.load_goldens()
LOCAL_PATH_RE = re.compile(
    r"(?i)(?:/Users/[A-Za-z0-9._-]+/|/home/[A-Za-z0-9._-]+/|C:\\\\?Users\\\\?[A-Za-z0-9._-]+\\\\?)"
)


def _offline_call(fn: Any, *args: Any, **kwargs: Any) -> Any:
    """Execute fn with network sockets and subprocesses blocked."""
    with (
        unittest.mock.patch.object(
            socket,
            "create_connection",
            side_effect=AssertionError("offline contract test: network access forbidden"),
        ),
        unittest.mock.patch.object(
            subprocess,
            "run",
            side_effect=AssertionError("offline contract test: subprocess forbidden"),
        ),
    ):
        return fn(*args, **kwargs)


# ---------------------------------------------------------------------------
# 1. Golden metadata, pinned source digests, and repo hygiene
# ---------------------------------------------------------------------------


def test_golden_metadata_pinned_sources_and_synthetic_hygiene() -> None:
    assert GOLDENS["contract"] == "uad.e18.wp04.envelope_producer_consumer_goldens"
    assert GOLDENS["contract_version"] == "1.0.0"
    assert GOLDENS["work_item"] == "UAD-E18-WP04-T01"
    assert GOLDENS["subtask"] == "UAD-E18-WP04-T01-ST01"
    assert GOLDENS["issue"] == 1346
    assert GOLDENS["subtask_issue"] == 1368
    assert GOLDENS["synthetic"] is True
    assert GOLDENS["contains_real_pii_or_serials"] is False
    assert GOLDENS["operational_approval_granted"] is False
    assert GOLDENS["passive_discovery_only"] is True
    assert GOLDENS["compute_opt_in_granted"] is False

    assert H.verify_pinned_sources(GOLDENS) == []
    assert not (ROOT / "db").exists()
    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()

    for path in (HARNESS_PATH, H.GOLDEN_PATH, Path(__file__)):
        text = path.read_text(encoding="utf-8")
        assert not LOCAL_PATH_RE.search(text), f"local machine path leaked in {path.name}"


# ---------------------------------------------------------------------------
# 2. Envelope goldens: producer serializer -> consumer parser binding
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "golden",
    GOLDENS["envelope_goldens"],
    ids=[g["case_id"] for g in GOLDENS["envelope_goldens"]],
)
def test_envelope_golden_producer_and_consumer_binding(golden: dict[str, Any]) -> None:
    diffs = _offline_call(H.verify_envelope_golden, golden)
    assert diffs == [], f"Envelope golden drift in {golden['case_id']}: {diffs}"


# ---------------------------------------------------------------------------
# 3. Acceptance criterion: source ID, device UUID, observed_at, ingested_at
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "golden",
    GOLDENS["envelope_goldens"],
    ids=[g["case_id"] for g in GOLDENS["envelope_goldens"]],
)
def test_every_fixture_carries_identity_and_timestamps_or_typed_error(
    golden: dict[str, Any],
) -> None:
    env = golden["envelope"]
    exp = golden["consumer_expectations"]
    allow_null_obs = golden["protocol_version"] == "2.0.0"
    identity_errors = H.check_identity_and_timestamps(
        env,
        allow_null_observed_at=allow_null_obs,
    )
    if exp["valid"]:
        assert identity_errors == [], f"{golden['case_id']}: {identity_errors}"
        assert H.UUID_RE.fullmatch(env["source_id"])
        assert H.UUID_RE.fullmatch(env["device_id"])
        assert H.V1_VALIDATOR._parse_utc(env["ingested_at"]) is not None
        if env["observed_at"] is None:
            assert env["clock"]["quality"] == "missing"
        else:
            assert H.V1_VALIDATOR._parse_utc(env["observed_at"]) is not None
    else:
        assert identity_errors or exp["error_codes"], (
            f"{golden['case_id']} failed without a typed validation error"
        )


@pytest.mark.parametrize(
    "field,mutation,expected_v1_code",
    [
        ("source_id", "delete", "missing_field"),
        ("source_id", "bad-uuid", "invalid_uuid"),
        ("device_id", "delete", "missing_field"),
        ("device_id", "bad-uuid", "invalid_uuid"),
        ("observed_at", "delete", "missing_field"),
        ("observed_at", "not-a-timestamp", "invalid_timestamp"),
        ("ingested_at", "delete", "missing_field"),
        ("ingested_at", "not-a-timestamp", "invalid_timestamp"),
    ],
)
def test_missing_or_malformed_core_fields_produce_stable_typed_errors_v1_and_v2(
    field: str,
    mutation: str,
    expected_v1_code: str,
) -> None:
    v1_base = copy.deepcopy(
        next(g["envelope"] for g in GOLDENS["envelope_goldens"] if g["case_id"] == "ENV-V1-BOINC-VALID")
    )
    v2_base = copy.deepcopy(
        next(g["envelope"] for g in GOLDENS["envelope_goldens"] if g["case_id"] == "ENV-V2-BOINC-PRODUCED")
    )
    for target in (v1_base, v2_base):
        if mutation == "delete":
            del target[field]
        else:
            target[field] = mutation

    v1_res = H.V1_VALIDATOR.validate_observation(v1_base, source="boinc")
    assert v1_res["valid"] is False
    assert any(
        e["code"] == expected_v1_code and e["path"] == field for e in v1_res["errors"]
    ), v1_res["errors"]
    # Missing/invalid fields are never invented or repaired in-place.
    if mutation == "delete":
        assert field not in v1_base
    else:
        assert v1_base[field] == mutation

    v2_errs = H.V2_ENVELOPE.validate(v2_base)
    assert v2_errs, f"v2 must reject {field}={mutation}"
    assert any(field in err for err in v2_errs), v2_errs


# ---------------------------------------------------------------------------
# 4. Ingestion batch request/response goldens & WSGI roundtrip
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "golden",
    GOLDENS["batch_response_goldens"],
    ids=[g["case_id"] for g in GOLDENS["batch_response_goldens"]],
)
def test_batch_response_goldens_producer_to_consumer(golden: dict[str, Any]) -> None:
    diffs = _offline_call(H.verify_batch_golden, golden, GOLDENS)
    assert diffs == [], f"Batch golden drift in {golden['case_id']}: {diffs}"


def test_wsgi_ingestion_roundtrip_matches_golden_receipt(tmp_path: Path) -> None:
    batch_golden = next(
        g for g in GOLDENS["batch_response_goldens"] if g["case_id"] == "BATCH-202-BOINC-FAH-ACCEPTED"
    )
    endpoint, token, _ = H.build_offline_endpoint(GOLDENS, tmp_path / "wsgi.sqlite")
    try:
        app = H.INGEST_ENDPOINT.as_wsgi(endpoint)
        payload = H._resolve_batch_request_body(batch_golden, GOLDENS)
        seen: dict[str, str] = {}
        environ = {
            "REQUEST_METHOD": "POST",
            "PATH_INFO": H.INGEST_ENDPOINT.ROUTE,
            "CONTENT_TYPE": "application/json",
            "CONTENT_LENGTH": str(len(payload)),
            "HTTP_AUTHORIZATION": f"Bearer {token}",
            "wsgi.input": io.BytesIO(payload),
        }
        raw_out = b"".join(app(environ, lambda status, headers: seen.update(status=status)))
        assert seen["status"] == "202 Accepted"
        body = json.loads(raw_out.decode("utf-8"))
        assert body["receipt"]["batch_version"] == batch_golden["protocol_version"]["batch_version"]
        assert body["receipt"]["counts"] == batch_golden["expected_response"]["receipt"]["counts"]
        assert [r["observation_id"] for r in body["records"]] == [
            r["observation_id"] for r in batch_golden["expected_response"]["records"]
        ]
    finally:
        endpoint.sink.db.close()


# ---------------------------------------------------------------------------
# 5. Older vs current, forward-compatible optional extensions, future rejection
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "case",
    GOLDENS["version_evolution_cases"],
    ids=[c["case_id"] for c in GOLDENS["version_evolution_cases"]],
)
def test_version_evolution_and_forward_compatibility(case: dict[str, Any]) -> None:
    diffs = _offline_call(
        H.verify_version_evolution_case,
        case,
        GOLDENS["schema_registries"],
    )
    assert diffs == [], f"Version evolution drift in {case['case_id']}: {diffs}"


def test_compare_older_and_current_v1_inputs_and_process_queue_mixed_versions() -> None:
    older_v1 = next(
        g["envelope"] for g in GOLDENS["envelope_goldens"] if g["case_id"] == "ENV-V1-BOINC-VALID"
    )
    current_v1 = next(
        g["envelope"]
        for g in GOLDENS["envelope_goldens"]
        if g["case_id"] == "ENV-V1-BOINC-WITH-QUALITY"
    )
    assert "quality" not in older_v1
    assert "quality" in current_v1
    assert H.validate_v1_schema(older_v1) == []
    assert H.validate_v1_schema(current_v1) == []
    assert H.V1_VALIDATOR.validate_observation(older_v1, source="boinc")["valid"] is True
    assert H.V1_VALIDATOR.validate_observation(current_v1, source="boinc")["valid"] is True

    # Mixed queue replay via uad_schema_versioning.process_queue:
    # - 1.0.0 older input gets default quality
    # - 1.2.0 newer same-major input retains forward-compatible optional extension in unknown_fields
    # - 99.0.0 future incompatible major version is parked unchanged with reason incompatible_version
    registry = H.schema_versioning.Registry(
        GOLDENS["schema_registries"]["uad_observation_evolution"]
    )
    evo_cases = {c["case_id"]: c for c in GOLDENS["version_evolution_cases"]}
    queue = [
        {"envelope_id": "env-older", "payload": copy.deepcopy(evo_cases["EVO-SCHEMA-OLDER-TO-CURRENT"]["record"])},
        {
            "envelope_id": "env-newer-ext",
            "payload": copy.deepcopy(
                evo_cases["EVO-SCHEMA-NEWER-SAME-MAJOR-RETAINS-EXTENSION"]["record"]
            ),
        },
        {
            "envelope_id": "env-future-v99",
            "payload": copy.deepcopy(
                evo_cases["EVO-SCHEMA-FUTURE-INCOMPATIBLE-MAJOR-REJECTED"]["record"]
            ),
        },
    ]
    res = H.schema_versioning.process_queue(
        queue, registry, "uad.observation@1.1.0", "2026-06-01T12:00:00Z"
    )
    assert [a["envelope_id"] for a in res["accepted"]] == ["env-older", "env-newer-ext"]
    assert res["accepted"][0]["record"]["quality"] == {"state": "observed", "reasons": []}
    assert res["accepted"][1]["record"]["unknown_fields"] == {
        "collector_extensions": {"synthetic_note": "forward-compatible-optional-field"}
    }
    assert len(res["parked"]) == 1
    assert res["parked"][0]["envelope_id"] == "env-future-v99"
    assert res["parked"][0]["reason"] == "incompatible_version"
    assert res["parked"][0]["envelope"] == queue[2]  # parked untouched


def test_strict_wire_validators_flag_undeclared_extensions_without_dropping() -> None:
    v1_ext = copy.deepcopy(
        next(g["envelope"] for g in GOLDENS["envelope_goldens"] if g["case_id"] == "ENV-V1-BOINC-VALID")
    )
    v1_ext["unexpected_wire_field"] = {"note": "synthetic"}
    v1_res = H.V1_VALIDATOR.validate_observation(v1_ext, source="boinc")
    assert v1_res["valid"] is False
    assert [e["code"] for e in v1_res["errors"]] == ["unknown_extension"]
    assert v1_ext["unexpected_wire_field"] == {"note": "synthetic"}

    v2_ext = copy.deepcopy(
        next(g["envelope"] for g in GOLDENS["envelope_goldens"] if g["case_id"] == "ENV-V2-BOINC-PRODUCED")
    )
    v2_ext["unexpected_wire_field"] = {"note": "synthetic"}
    v2_errs = H.V2_ENVELOPE.validate(v2_ext)
    assert any("unexpected unexpected_wire_field" in e for e in v2_errs), v2_errs


# ---------------------------------------------------------------------------
# 6. Drift detection negative controls
# ---------------------------------------------------------------------------


def test_drift_detection_reports_exact_path_diffs() -> None:
    boinc_golden = copy.deepcopy(
        next(g for g in GOLDENS["envelope_goldens"] if g["case_id"] == "ENV-V2-BOINC-PRODUCED")
    )
    boinc_golden["envelope"]["normalized_value"]["cpu"]["logical_processors"]["value"] = 999
    env_diffs = H.verify_envelope_golden(boinc_golden)
    assert any(
        "ENV-V2-BOINC-PRODUCED.produced_envelope.normalized_value.cpu.logical_processors.value" in d
        for d in env_diffs
    ), env_diffs

    batch_golden = copy.deepcopy(
        next(g for g in GOLDENS["batch_response_goldens"] if g["case_id"] == "BATCH-202-BOINC-FAH-ACCEPTED")
    )
    batch_golden["expected_response"]["receipt"]["counts"]["accepted"] = 99
    batch_diffs = H.verify_batch_golden(batch_golden, GOLDENS)
    assert any(
        "BATCH-202-BOINC-FAH-ACCEPTED.response.receipt.counts.accepted" in d
        for d in batch_diffs
    ), batch_diffs

    bad_pins = copy.deepcopy(GOLDENS)
    bad_pins["pinned_sources"]["schemas/observations/v1.json"]["sha256"] = "0" * 64
    pin_diffs = H.verify_pinned_sources(bad_pins)
    assert any("schemas/observations/v1.json" in d and "sha256 drift" in d for d in pin_diffs), pin_diffs


# ---------------------------------------------------------------------------
# 7. Three collections, passive-only, and explicit unsupported inputs
# ---------------------------------------------------------------------------


def test_three_collections_passive_only_and_unsupported_inputs() -> None:
    # Catalog projection from v1 normalizer never leaks user_data identifiers.
    v1_obs = next(
        g["envelope"] for g in GOLDENS["envelope_goldens"] if g["case_id"] == "ENV-V1-BOINC-VALID"
    )
    norm = H.V1_NORMALIZER.normalize_record(v1_obs)
    assert norm["ok"] is True
    assert H.V1_NORMALIZER.projection_leaks_unit_identity(norm["catalog_projection"]) == []
    assert norm["catalog_projection"]["record_kind"] == "hardware_product"

    # Producer v2 outputs keep claims unverified, catalog_id null, and passive_discovery consent.
    for cid in ("ENV-V2-BOINC-PRODUCED", "ENV-V2-FAH-PRODUCED"):
        env = next(g["envelope"] for g in GOLDENS["envelope_goldens"] if g["case_id"] == cid)
        assert env["catalog_id"] is None
        assert env["match_confidence"] is None
        assert env["consent"]["purpose"] == "passive_discovery"
        assert env["normalized_value"]["cpu"]["logical_processors"]["unverified"] is True

    # Explicit unsupported inputs ledger: never marked pass, not_run carries reason + next_action.
    unsupported = GOLDENS["unsupported_inputs"]
    assert len(unsupported) >= 2
    for entry in unsupported:
        assert entry["disposition"] in {"unsupported", "not_run"}
        assert entry["disposition"] != "pass"
        assert entry["reason"].strip()
        if entry["disposition"] == "not_run":
            assert entry["next_action"].strip()

    # Unregistered source is rejected explicitly as unsupported_source.
    unsup_golden = next(
        g for g in GOLDENS["envelope_goldens"] if g["case_id"] == "ENV-V1-UNSUPPORTED-SOURCE"
    )
    res = H.V1_VALIDATOR.validate_observation(
        unsup_golden["envelope"],
        source=unsup_golden["consumer_expectations"]["source"],
    )
    assert res["valid"] is False
    assert [e["code"] for e in res["errors"]] == ["unsupported_source"]


# ---------------------------------------------------------------------------
# 8. Nullable observed_at preservation and history ordering
# ---------------------------------------------------------------------------


def test_nullable_observed_at_and_history_ordering() -> None:
    timed = copy.deepcopy(
        next(g["envelope"] for g in GOLDENS["envelope_goldens"] if g["case_id"] == "ENV-V2-BOINC-PRODUCED")
    )
    untimed = copy.deepcopy(
        next(
            g["envelope"]
            for g in GOLDENS["envelope_goldens"]
            if g["case_id"] == "ENV-V2-NULL-OBSERVED-AT-RETAINED"
        )
    )
    assert untimed["observed_at"] is None
    assert H.V2_ENVELOPE.validate(untimed) == []

    batch_result = H.V2_ENVELOPE.ingest_batch([untimed, timed])
    assert batch_result["accepted"] == [untimed["observation_id"], timed["observation_id"]]
    assert batch_result["rejected"] == []

    ordered, unordered = H.V2_ENVELOPE.order_for_history([untimed, timed])
    assert ordered == [timed["observation_id"]]
    assert unordered == [untimed["observation_id"]]
    assert untimed["observed_at"] is None  # never invented from ingested_at
