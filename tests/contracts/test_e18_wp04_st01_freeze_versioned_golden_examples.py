"""Offline ST01 contract tests for freezing versioned golden examples
(UAD-E18-WP04-T01-ST01, #1368).

Exercises the parent T01 producer/consumer harness
(`tests/contracts/e18_wp04_bind_envelope_producers_consumer.py`) against the
ST01 frozen golden suite in
`tests/fixtures/quality/e18-wp04-st01/freeze_versioned_golden_examples.json`:
  - Validates every frozen golden through both producer serializer (when
    present) and consumer parser, verifying canonical sorted JSON SHA-256,
    protocol version, expected error code, and consumer expectations, and
    reporting exact structural diffs on drift.
  - Verifies HTTP batch request/response goldens with an injected frozen UTC
    clock (`2026-01-15T12:00:00Z`) and logical tick counter (zero `time.sleep`
    or wall-clock thresholds).
  - Verifies deterministic fixed-seed PRNG (`136801`) canonical serialization
    and server idempotency-ID invariance.
  - Enforces PostgreSQL three-collection separation (`user_data`,
    `hardware_catalog`, `software_catalog`), preserved source payload lineage
    with explicit `unverified: true` claims, passive-only discovery invariants,
    and fail-closed drift negative controls.

100% offline, Python 3.12+ standard library + pytest only, synthetic fixtures only.
"""
from __future__ import annotations

import copy
from datetime import datetime, timedelta, timezone
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import random
import re
import socket
import subprocess
import sys
import tempfile
from typing import Any
import unittest.mock

import pytest

ROOT = Path(__file__).resolve().parents[2]
PARENT_HARNESS_PATH = ROOT / "tests" / "contracts" / "e18_wp04_bind_envelope_producers_consumer.py"
ST01_FIXTURE_PATH = (
    ROOT / "tests" / "fixtures" / "quality" / "e18-wp04-st01" / "freeze_versioned_golden_examples.json"
)
LOCAL_PATH_RE = re.compile(
    r"(?i)(?:/Users/[A-Za-z0-9._-]+/|/home/[A-Za-z0-9._-]+/|C:\\\\?Users\\\\?[A-Za-z0-9._-]+\\\\?)"
)


def _load_parent_harness() -> Any:
    """Load parent T01 harness via spec_from_file_location with unique sys.modules key first."""
    mod_name = "e18_wp04_st01_parent_harness"
    existing = sys.modules.get(mod_name)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(mod_name, PARENT_HARNESS_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


H = _load_parent_harness()
FIXTURE: dict[str, Any] = json.loads(ST01_FIXTURE_PATH.read_text(encoding="utf-8"))


def _canonical_json_bytes(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _canonical_sha256(obj: Any) -> str:
    return hashlib.sha256(_canonical_json_bytes(obj)).hexdigest()


def _offline_call(fn: Any, *args: Any, **kwargs: Any) -> Any:
    """Execute fn with socket and subprocess spies that fail closed on any call."""
    with (
        unittest.mock.patch.object(
            socket,
            "create_connection",
            side_effect=AssertionError("offline ST01 test: socket.create_connection forbidden"),
        ) as sock_spy,
        unittest.mock.patch.object(
            subprocess,
            "run",
            side_effect=AssertionError("offline ST01 test: subprocess.run forbidden"),
        ) as proc_spy,
    ):
        result = fn(*args, **kwargs)
        assert sock_spy.call_count == 0
        assert proc_spy.call_count == 0
        return result


def _validate_st01_envelope_record(golden: dict[str, Any]) -> list[str]:
    """Validate one frozen envelope golden through producer, consumer, digest, version, and error code."""
    diffs = H.verify_envelope_golden(golden)
    cid = golden["case_id"]
    env = golden["envelope"]

    actual_sha = _canonical_sha256(env)
    if actual_sha != golden.get("canonical_sha256"):
        diffs.append(
            f"{cid}.canonical_sha256: expected={golden.get('canonical_sha256')} actual={actual_sha}"
        )

    if env.get("schema_version") != golden.get("protocol_version"):
        diffs.append(
            f"{cid}.protocol_version: golden={golden.get('protocol_version')!r} "
            f"envelope={env.get('schema_version')!r}"
        )

    exp = golden["consumer_expectations"]
    outcome = H.consume_envelope(
        H.wire_roundtrip(env),
        consumer_kind=exp["consumer_kind"],
        source=exp.get("source"),
    )
    expected_code = golden.get("expected_error_code")
    if exp["valid"]:
        if expected_code is not None:
            diffs.append(f"{cid}.expected_error_code: expected None for valid golden, got {expected_code!r}")
    else:
        if expected_code is None or expected_code not in outcome["error_codes"]:
            diffs.append(
                f"{cid}.expected_error_code: expected {expected_code!r} in {outcome['error_codes']!r}"
            )
    return diffs


def _validate_st01_metadata_hygiene(data: dict[str, Any]) -> list[str]:
    """Return violations if ST01 synthetic/approval/passive-only metadata invariants are broken."""
    issues: list[str] = []
    if data.get("synthetic_only") is not True:
        issues.append("synthetic_only must be True")
    if data.get("contains_real_pii_or_serials") is not False:
        issues.append("contains_real_pii_or_serials must be False")
    if data.get("operational_approval_granted") is not False:
        issues.append("operational_approval_granted must be False")
    if data.get("passive_discovery_only") is not True:
        issues.append("passive_discovery_only must be True")
    if data.get("compute_opt_in_granted") is not False:
        issues.append("compute_opt_in_granted must be False")
    return issues


# ---------------------------------------------------------------------------
# 1. ST01 metadata, frozen clock, pinned sources, and repo hygiene
# ---------------------------------------------------------------------------


def test_st01_metadata_pinned_sources_and_synthetic_hygiene() -> None:
    assert PARENT_HARNESS_PATH.is_file(), PARENT_HARNESS_PATH
    assert ST01_FIXTURE_PATH.is_file(), ST01_FIXTURE_PATH
    assert not (ROOT / "db").exists()
    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()

    assert FIXTURE["contract"] == "uad.e18.wp04.st01.freeze_versioned_golden_examples"
    assert FIXTURE["contract_version"] == "1.0.0"
    assert FIXTURE["work_item"] == "UAD-E18-WP04-T01-ST01"
    assert FIXTURE["parent_work_item"] == "UAD-E18-WP04-T01"
    assert FIXTURE["issue"] == 1368
    assert FIXTURE["parent_issue"] == 1346
    assert FIXTURE["frozen_clock_utc"] == "2026-01-15T12:00:00Z"
    assert FIXTURE["prng_seed"] == 136801
    assert FIXTURE["three_collections"] == ["user_data", "hardware_catalog", "software_catalog"]
    assert _validate_st01_metadata_hygiene(FIXTURE) == []

    assert H.verify_pinned_sources(FIXTURE) == []

    for path in (ST01_FIXTURE_PATH, Path(__file__)):
        text = path.read_text(encoding="utf-8")
        assert not LOCAL_PATH_RE.search(text), f"local machine path leaked in {path.name}"


# ---------------------------------------------------------------------------
# 2. Frozen envelope goldens: producer serializer + consumer parser + digest
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "golden",
    FIXTURE["frozen_envelope_goldens"],
    ids=[g["case_id"] for g in FIXTURE["frozen_envelope_goldens"]],
)
def test_st01_frozen_envelope_goldens_producer_consumer_and_digest(golden: dict[str, Any]) -> None:
    diffs = _offline_call(_validate_st01_envelope_record, golden)
    assert diffs == [], f"Frozen golden drift in {golden['case_id']}: {diffs}"
    assert golden["collection_scope"] == "user_data"

    env = golden["envelope"]
    allow_null_obs = golden["protocol_version"] == "2.0.0"
    identity_errs = H.check_identity_and_timestamps(env, allow_null_observed_at=allow_null_obs)
    if golden["consumer_expectations"]["valid"]:
        assert identity_errs == []
    else:
        assert golden["expected_error_code"] is not None


# ---------------------------------------------------------------------------
# 3. Frozen HTTP batch goldens with frozen UTC clock & logical tick counter
# ---------------------------------------------------------------------------


def _resolve_st01_batch_body(step: dict[str, Any], goldens_by_id: dict[str, dict[str, Any]]) -> bytes:
    req = step["request"]
    if "raw_body_text" in req:
        return req["raw_body_text"].encode("utf-8")
    body = copy.deepcopy(req["body"])
    if "observation_refs" in req:
        observations: list[Any] = []
        for ref in req["observation_refs"]:
            src = goldens_by_id[ref]
            if "producer" in src:
                observations.append(H.produce_envelope(src["producer"]))
            else:
                observations.append(copy.deepcopy(src["envelope"]))
        body["observations"] = observations
    return json.dumps(body, sort_keys=True, ensure_ascii=False).encode("utf-8")


def _run_st01_batch_golden(golden: dict[str, Any]) -> list[str]:
    diffs: list[str] = []
    cid = golden["case_id"]
    goldens_by_id = {g["case_id"]: g for g in FIXTURE["frozen_envelope_goldens"]}
    limits = golden.get("endpoint_limits", {})
    ep_kwargs: dict[str, Any] = {}
    if "max_batch_bytes" in limits:
        ep_kwargs["max_batch_bytes"] = limits["max_batch_bytes"]
    if "max_records" in limits:
        ep_kwargs["max_records"] = limits["max_records"]

    with tempfile.TemporaryDirectory() as tmpdir:
        endpoint, token, _ = H.build_offline_endpoint(
            FIXTURE, Path(tmpdir) / "st01_ingest.sqlite", **ep_kwargs
        )
        try:
            steps = golden.get("steps") or [golden]
            for idx, step in enumerate(steps):
                step_path = f"{cid}.steps[{idx}]" if "steps" in golden else cid
                payload = _resolve_st01_batch_body(step, goldens_by_id)
                headers = {
                    "Content-Type": step["request"].get("content_type", "application/json"),
                    "Authorization": f"Bearer {token}",
                    **step["request"].get("headers", {}),
                }
                method = step["request"].get("method", "POST")
                resp = endpoint.handle(method, headers, payload)
                actual_body = H.wire_roundtrip(resp.body)

                if resp.status != step["expected_http_status"]:
                    diffs.append(
                        f"{step_path}.status: expected={step['expected_http_status']} actual={resp.status}"
                    )

                exp_resp = copy.deepcopy(step["expected_response"])
                if "receipt" in actual_body and isinstance(actual_body["receipt"], dict):
                    rid = actual_body["receipt"].get("receipt_id")
                    if not isinstance(rid, str) or not H.UUID_RE.fullmatch(rid):
                        diffs.append(f"{step_path}.receipt.receipt_id: invalid uuid {rid!r}")
                    elif "receipt" in exp_resp and exp_resp["receipt"].get("receipt_id") == "<uuid>":
                        actual_body["receipt"]["receipt_id"] = "<uuid>"

                diffs.extend(H.diff_json(exp_resp, actual_body, path=f"{step_path}.response"))

                actual_sha = _canonical_sha256(actual_body)
                if actual_sha != step["response_canonical_sha256"]:
                    diffs.append(
                        f"{step_path}.response_canonical_sha256: "
                        f"expected={step['response_canonical_sha256']} actual={actual_sha}"
                    )

                if endpoint.sink.count() != step["expected_sink_count"]:
                    diffs.append(
                        f"{step_path}.sink_count: expected={step['expected_sink_count']} "
                        f"actual={endpoint.sink.count()}"
                    )

                exp_err = step.get("expected_error_code")
                if resp.status != 202 and exp_err is not None:
                    actual_err = actual_body.get("error", {}).get("code")
                    if actual_err != exp_err:
                        diffs.append(f"{step_path}.error.code: expected={exp_err!r} actual={actual_err!r}")
                elif resp.status == 202 and exp_err is not None:
                    rejected_errs = [
                        err
                        for rec in actual_body.get("records", [])
                        if rec.get("status") == "rejected"
                        for err in rec.get("errors", [])
                    ]
                    if exp_err not in rejected_errs:
                        diffs.append(
                            f"{step_path}.rejected_error: expected={exp_err!r} in {rejected_errs!r}"
                        )
        finally:
            endpoint.sink.db.close()
    return diffs


@pytest.mark.parametrize(
    "golden",
    FIXTURE["frozen_batch_goldens"],
    ids=[g["case_id"] for g in FIXTURE["frozen_batch_goldens"]],
)
def test_st01_frozen_batch_goldens_request_response_and_error_codes(golden: dict[str, Any]) -> None:
    diffs = _offline_call(_run_st01_batch_golden, golden)
    assert diffs == [], f"Frozen batch golden drift in {golden['case_id']}: {diffs}"


def test_st01_logical_tick_clock_and_wsgi_frozen_timestamp(tmp_path: Path) -> None:
    """Verify sequential requests advance via a deterministic logical tick counter, never wall clock."""
    base_dt = datetime(2026, 1, 15, 12, 0, 0, tzinfo=timezone.utc)
    tick_state = {"ticks": 0}

    def tick_clock() -> datetime:
        current = base_dt + timedelta(seconds=tick_state["ticks"])
        tick_state["ticks"] += 1
        return current

    endpoint, token, _ = H.build_offline_endpoint(FIXTURE, tmp_path / "tick_ingest.sqlite")
    endpoint.clock = tick_clock
    try:
        app = H.INGEST_ENDPOINT.as_wsgi(endpoint)
        goldens_by_id = {g["case_id"]: g for g in FIXTURE["frozen_envelope_goldens"]}
        batch_golden = next(
            g for g in FIXTURE["frozen_batch_goldens"] if g["case_id"] == "ST01-BATCH-202-FROZEN-BOINC-FAH"
        )
        payload = _resolve_st01_batch_body(batch_golden, goldens_by_id)

        seen_statuses: list[str] = []
        received_ats: list[str] = []
        for _ in range(2):
            seen: dict[str, str] = {}
            environ = {
                "REQUEST_METHOD": "POST",
                "PATH_INFO": H.INGEST_ENDPOINT.ROUTE,
                "CONTENT_TYPE": "application/json",
                "CONTENT_LENGTH": str(len(payload)),
                "HTTP_AUTHORIZATION": f"Bearer {token}",
                "wsgi.input": io.BytesIO(payload),
            }
            raw_out = _offline_call(
                lambda: b"".join(app(environ, lambda status, _headers: seen.update(status=status)))
            )
            seen_statuses.append(seen["status"])
            body = json.loads(raw_out.decode("utf-8"))
            received_ats.append(body["receipt"]["received_at"])

        assert seen_statuses == ["202 Accepted", "202 Accepted"]
        # Endpoint invokes self.clock() twice per accepted request (auth + receipt),
        # producing strictly monotonic deterministic timestamps at +1s and +3s.
        assert received_ats == ["2026-01-15T12:00:01+00:00", "2026-01-15T12:00:03+00:00"]
        assert tick_state["ticks"] == 4
        assert endpoint.sink.count() == 2
    finally:
        endpoint.sink.db.close()


# ---------------------------------------------------------------------------
# 4. Frozen version evolution & seeded canonical PRNG invariance
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "case",
    FIXTURE["frozen_evolution_goldens"],
    ids=[c["case_id"] for c in FIXTURE["frozen_evolution_goldens"]],
)
def test_st01_frozen_version_evolution_goldens(case: dict[str, Any]) -> None:
    diffs = _offline_call(H.verify_version_evolution_case, case, FIXTURE["schema_registries"])
    assert diffs == [], f"Frozen evolution drift in {case['case_id']}: {diffs}"


def test_st01_fixed_seed_prng_canonical_sorted_json_and_idempotency_invariance() -> None:
    rng = random.Random(FIXTURE["prng_seed"])
    goldens_by_id = {g["case_id"]: g for g in FIXTURE["frozen_envelope_goldens"]}

    for cid in ("ST01-ENV-V1-OSQUERY-FROZEN", "ST01-ENV-V2-BOINC-FROZEN", "ST01-ENV-V2-FAH-FROZEN"):
        golden = goldens_by_id[cid]
        produced = _offline_call(H.produce_envelope, golden["producer"])
        keys = list(produced.keys())
        rng.shuffle(keys)
        permuted = {k: produced[k] for k in keys}
        assert _canonical_sha256(permuted) == golden["canonical_sha256"]

    # Shuffling batch observation order preserves server observation_id mapping per record.
    boinc = copy.deepcopy(goldens_by_id["ST01-ENV-V2-BOINC-FROZEN"]["envelope"])
    fah = copy.deepcopy(goldens_by_id["ST01-ENV-V2-FAH-FROZEN"]["envelope"])
    expected_ids = {
        boinc["observation_id"]: H.INGEST_ENDPOINT.stable_observation_id(boinc["idempotency_key"]),
        fah["observation_id"]: H.INGEST_ENDPOINT.stable_observation_id(fah["idempotency_key"]),
    }
    pair = [boinc, fah]
    rng.shuffle(pair)
    with tempfile.TemporaryDirectory() as tmpdir:
        ep, token, _ = H.build_offline_endpoint(FIXTURE, Path(tmpdir) / "seeded.sqlite")
        try:
            payload = json.dumps(
                {
                    "batch_version": "1.0.0",
                    "batch_id": "00000000-0000-4000-8000-0000000b0399",
                    "observations": pair,
                },
                sort_keys=True,
            ).encode("utf-8")
            resp = _offline_call(
                ep.handle,
                "POST",
                {"Content-Type": "application/json", "Authorization": f"Bearer {token}"},
                payload,
            )
            assert resp.status == 202
            observed_map = {
                rec["collector_observation_id"]: rec["observation_id"]
                for rec in resp.body["records"]
            }
            assert observed_map == expected_ids
        finally:
            ep.sink.db.close()


# ---------------------------------------------------------------------------
# 5. Three-collection isolation, source lineage, and unverified claims
# ---------------------------------------------------------------------------


def test_st01_three_collections_lineage_and_unverified_claims_preserved() -> None:
    goldens_by_id = {g["case_id"]: g for g in FIXTURE["frozen_envelope_goldens"]}

    v1_env = goldens_by_id["ST01-ENV-V1-BOINC-NORMALIZED-FROZEN"]["envelope"]
    norm = H.V1_NORMALIZER.normalize_record(v1_env)
    assert norm["ok"] is True
    assert norm["catalog_projection"]["record_kind"] == "hardware_product"
    assert H.V1_NORMALIZER.projection_leaks_unit_identity(norm["catalog_projection"]) == []

    for cid in ("ST01-ENV-V2-BOINC-FROZEN", "ST01-ENV-V2-FAH-FROZEN", "ST01-ENV-V2-NULL-TIME-FROZEN"):
        env = goldens_by_id[cid]["envelope"]
        assert env["catalog_id"] is None
        assert env["match_confidence"] is None
        assert env["consent"]["purpose"] == "passive_discovery"
        assert env["raw_value"], f"{cid} missing raw_value lineage"
        assert env["normalized_value"]["cpu"]["logical_processors"]["unverified"] is True
        assert env["normalized_value"]["cpu"]["logical_processors"]["source_field"]


# ---------------------------------------------------------------------------
# 6. Fail-closed drift & negative-control suite
# ---------------------------------------------------------------------------


def test_st01_drift_negative_controls_fail_closed_with_exact_diffs() -> None:
    controls = {nc["id"]: nc for nc in FIXTURE["drift_negative_controls"]}
    assert len(controls) == 8
    goldens_by_id = {g["case_id"]: g for g in FIXTURE["frozen_envelope_goldens"]}

    # 1. Producer value drift
    nc1 = controls["DRIFT-NC-PRODUCER-FIELD"]
    g1 = copy.deepcopy(goldens_by_id[nc1["target_case_id"]])
    g1["envelope"]["normalized_value"]["cpu"]["logical_processors"]["value"] = 64
    diffs1 = _validate_st01_envelope_record(g1)
    assert any(nc1["expected_diff_substring"] in d for d in diffs1), diffs1

    # 2. Protocol version drift
    nc2 = controls["DRIFT-NC-PROTOCOL-VERSION"]
    g2 = copy.deepcopy(goldens_by_id[nc2["target_case_id"]])
    g2["protocol_version"] = "1.0.0"
    diffs2 = _validate_st01_envelope_record(g2)
    assert any(nc2["expected_diff_substring"] in d for d in diffs2), diffs2

    # 3. Expected error code drift
    nc3 = controls["DRIFT-NC-EXPECTED-ERROR-CODE"]
    g3 = copy.deepcopy(goldens_by_id[nc3["target_case_id"]])
    g3["expected_error_code"] = "wrong_error_code"
    diffs3 = _validate_st01_envelope_record(g3)
    assert any(nc3["expected_diff_substring"] in d for d in diffs3), diffs3

    # 4. Canonical SHA-256 drift
    nc4 = controls["DRIFT-NC-CANONICAL-SHA256"]
    g4 = copy.deepcopy(goldens_by_id[nc4["target_case_id"]])
    g4["canonical_sha256"] = "0" * 64
    diffs4 = _validate_st01_envelope_record(g4)
    assert any(nc4["expected_diff_substring"] in d for d in diffs4), diffs4

    # 5. Batch response counts drift
    nc5 = controls["DRIFT-NC-BATCH-RESPONSE-COUNTS"]
    b5 = copy.deepcopy(
        next(b for b in FIXTURE["frozen_batch_goldens"] if b["case_id"] == nc5["target_case_id"])
    )
    b5["expected_response"]["receipt"]["counts"]["accepted"] = 99
    diffs5 = _run_st01_batch_golden(b5)
    assert any(nc5["expected_diff_substring"] in d for d in diffs5), diffs5

    # 6. Pinned source SHA-256 drift
    nc6 = controls["DRIFT-NC-PINNED-SOURCE-DIGEST"]
    bad_pins = copy.deepcopy(FIXTURE)
    bad_pins["pinned_sources"][nc6["target_path"]]["sha256"] = "0" * 64
    diffs6 = H.verify_pinned_sources(bad_pins)
    assert any(nc6["expected_diff_substring"] in d for d in diffs6), diffs6

    # 7. Catalog projection unit-identity leak
    nc7 = controls["DRIFT-NC-CATALOG-LEAK"]
    v1_env = goldens_by_id[nc7["target_case_id"]]["envelope"]
    proj = copy.deepcopy(H.V1_NORMALIZER.normalize_record(v1_env)["catalog_projection"])
    proj["device_id"] = v1_env["device_id"]
    leaks = H.V1_NORMALIZER.projection_leaks_unit_identity(proj)
    assert any(nc7["expected_diff_substring"] in leak for leak in leaks), leaks

    # 8. Non-synthetic or operational approval mutation
    nc8 = controls["DRIFT-NC-NON-SYNTHETIC-APPROVAL"]
    bad_meta = copy.deepcopy(FIXTURE)
    bad_meta["synthetic_only"] = False
    bad_meta["operational_approval_granted"] = True
    meta_issues = _validate_st01_metadata_hygiene(bad_meta)
    assert any(nc8["expected_diff_substring"] in m for m in meta_issues), meta_issues
