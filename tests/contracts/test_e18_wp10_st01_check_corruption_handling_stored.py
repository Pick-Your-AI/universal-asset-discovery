"""Offline ST01 contract tests for stored evidence corruption handling
(UAD-E18-WP10-T01-ST01, #1374).

Verifies the parent T01 ingest integrity verifier
(`tests/contracts/e18_wp10_verify_immutable_evidence_timest.py`) and underlying
provenance / raw-observation contracts against the ST01 fixture and negative-
control catalog at
`tests/fixtures/quality/e18-wp10-st01/check_corruption_handling_stored.json`:
  - Recomputing a fixture digest in test scratch (`tmp_path`) from a valid vs.
    tampered payload and delivering a mismatching digest to the verifier raises
    a typed integrity error (`DigestMismatchIntegrityError`) with zero
    promotion to `accepted_provenance` or `projections()`.
  - Stored synthetic evidence corruption (raw payload tampering, projection
    lineage digest tampering, observed/ingested timestamp drift, and AEAD
    ciphertext / tag bit flips) fails closed with typed integrity errors
    (`DigestMismatchIntegrityError`, `TimestampIntegrityError`,
    `LineageMismatch`, `IntegrityError`, `EvidenceInaccessible`).
  - Deterministic execution using an injected frozen UTC clock
    (`2026-01-15T12:00:00Z`), monotonic logical tick counters, fixed integer
    PRNG seed (`20260115`), canonical sorted JSON digests, and mocked
    `socket`/`subprocess`/`os.system`/`urllib`/`time.sleep` spies.
  - Three-collection boundaries (`user_data` isolation, explicit unverified
    fields, passive-only enforcement, and synthetic hygiene flags).

100% offline, Python 3.12+ stdlib + pytest only, synthetic fixtures only.
"""
from __future__ import annotations

import copy
from datetime import datetime, timedelta, timezone
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import random
import socket
import subprocess
import sys
import time
from typing import Any, Mapping
import urllib.request

import pytest

ROOT = Path(__file__).resolve().parents[2]
PARENT_VERIFIER_PATH = ROOT / "tests" / "contracts" / "e18_wp10_verify_immutable_evidence_timest.py"
PARENT_FIXTURE_PATH = ROOT / "tests" / "fixtures" / "observations" / "e18-wp10-ingest-integrity.json"
ST01_FIXTURE_PATH = (
    ROOT
    / "tests"
    / "fixtures"
    / "quality"
    / "e18-wp10-st01"
    / "check_corruption_handling_stored.json"
)
SPEC_PATH = ROOT / "prompts" / "work-items" / "UAD-E18-WP10-T01-ST01.md"


def _load_parent_verifier() -> Any:
    """Load parent T01 verifier, registering sys.modules key before exec_module."""
    mod_name = "e18_wp10_st01_parent_verifier"
    existing = sys.modules.get(mod_name)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(mod_name, PARENT_VERIFIER_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


v = _load_parent_verifier()
ST01_FIXTURE: dict[str, Any] = json.loads(ST01_FIXTURE_PATH.read_text(encoding="utf-8"))
PARENT_FIXTURE: dict[str, Any] = json.loads(PARENT_FIXTURE_PATH.read_text(encoding="utf-8"))
FROZEN_CLOCK_UTC: str = ST01_FIXTURE["frozen_clock_utc"]
POSITIVE_BY_ID: dict[str, dict[str, Any]] = {
    case["case_id"]: case for case in ST01_FIXTURE["positive_stored_evidence_cases"]
}


class _LogicalFrozenClock:
    """Injected frozen UTC clock with deterministic logical tick counter."""

    def __init__(self, initial_utc_iso: str, start_tick: int = 0) -> None:
        parsed = v.parse_utc_timestamp(initial_utc_iso)
        assert parsed is not None, f"Invalid frozen clock UTC ISO: {initial_utc_iso!r}"
        self._dt = parsed.astimezone(timezone.utc)
        self._tick = start_tick

    @property
    def tick(self) -> int:
        return self._tick

    @property
    def now_utc(self) -> str:
        return self._dt.strftime("%Y-%m-%dT%H:%M:%SZ")

    def advance(self, seconds: int = 1) -> tuple[int, str]:
        if seconds < 0:
            raise ValueError("logical clock cannot move backwards")
        self._tick += 1
        self._dt = self._dt + timedelta(seconds=seconds)
        return self._tick, self.now_utc


def _canonical_json(payload: Any) -> str:
    """Serialize payload as deterministic canonical sorted JSON."""
    return json.dumps(payload, sort_keys=True, separators=(",", ":"))


def _canonical_sha256(payload: Any) -> str:
    """Compute canonical SHA-256 digest matching repo provenance format."""
    return "sha256:" + hashlib.sha256(_canonical_json(payload).encode("utf-8")).hexdigest()


def _scratch_digest(tmp_path: Path, filename: str, payload: Any) -> str:
    """Write canonical sorted JSON into scratch file and recompute its SHA-256 digest."""
    scratch_file = tmp_path / filename
    scratch_file.write_bytes(_canonical_json(payload).encode("utf-8"))
    return "sha256:" + hashlib.sha256(scratch_file.read_bytes()).hexdigest()


def _verify_st01_fixture_hygiene(fixture: Mapping[str, Any]) -> list[str]:
    """Validate synthetic-only, operational-approval, and three-collection invariants."""
    errors: list[str] = []
    if fixture.get("synthetic_only") is not True:
        errors.append("synthetic_only must be true")
    if fixture.get("contains_real_pii_or_serials") is not False:
        errors.append("contains_real_pii_or_serials must be false")
    if fixture.get("operational_approval_granted") is not False:
        errors.append("operational_approval_granted must be false")
    if fixture.get("passive_discovery_only") is not True:
        errors.append("passive_discovery_only must be true")
    if fixture.get("compute_opt_in_granted") is not False:
        errors.append("compute_opt_in_granted must be false")
    if fixture.get("evidence_grade") not in v.ALLOWED_EXECUTION_GRADES:
        errors.append("evidence_grade must be an allowed synthetic grade")
    boundaries = fixture.get("collection_boundaries", {})
    if boundaries.get("unit_observations_schema") != "user_data":
        errors.append("unit_observations_schema must be user_data")
    if boundaries.get("hardware_catalog_accepts_unit_records") is not False:
        errors.append("hardware_catalog must not accept unit records")
    if boundaries.get("software_catalog_accepts_unit_records") is not False:
        errors.append("software_catalog must not accept unit records")
    if boundaries.get("unverified_fields_explicit") is not True:
        errors.append("unverified_fields_explicit must be true")
    return errors


def _fresh_verifier() -> Any:
    return v.IngestIntegrityVerifier(execution_grade="offline-synthetic")


def _seed_positive_cases(verifier: Any) -> dict[str, Any]:
    outcomes: dict[str, Any] = {}
    for case in ST01_FIXTURE["positive_stored_evidence_cases"]:
        outcomes[case["case_id"]] = verifier.ingest_event(
            tenant_id=case["tenant_id"],
            source=case["source"],
            envelope=copy.deepcopy(case["envelope"]),
            expected_digest=case["raw_sha256"],
        )
    return outcomes


def _build_raw_observation_store(fixture: Mapping[str, Any]) -> tuple[Any, Any]:
    key_material = fixture["synthetic_aead_key_utf8"].encode("utf-8")
    cipher = v.raw_observations.InsecureTestCipher(
        {fixture["synthetic_aead_key_label"]: key_material}
    )
    blobs = v.raw_observations.InlineBlobStore()
    boinc_allow = frozenset(v.envelope_validator.SOURCE_PAYLOAD_SCHEMAS["boinc"]["raw_value"])
    fah_allow = frozenset(v.envelope_validator.SOURCE_PAYLOAD_SCHEMAS["foldingathome"]["raw_value"])
    store = v.raw_observations.RawObservationStore(
        cipher=cipher,
        key_id=fixture["synthetic_aead_key_label"],
        blobs=blobs,
        allowlists={
            fixture["identities"]["boinc_source_id"]: boinc_allow,
            fixture["identities"]["fah_source_id"]: fah_allow,
        },
    )
    return store, blobs


@pytest.fixture(autouse=True)
def _no_live_exec_network_or_sleep(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """Mocked socket/process/sleep spy that fails closed on any live boundary call."""
    attempted: list[str] = []

    def _trap(label: str):
        def _blocked(*_args: Any, **_kwargs: Any) -> Any:
            attempted.append(label)
            raise AssertionError(f"forbidden offline boundary call: {label}")

        return _blocked

    for attr in ("run", "Popen", "call", "check_call", "check_output"):
        monkeypatch.setattr(subprocess, attr, _trap(f"subprocess.{attr}"))
    monkeypatch.setattr(os, "system", _trap("os.system"))
    monkeypatch.setattr(socket, "create_connection", _trap("socket.create_connection"))
    monkeypatch.setattr(socket, "socket", _trap("socket.socket"))
    monkeypatch.setattr(urllib.request, "urlopen", _trap("urllib.request.urlopen"))
    monkeypatch.setattr(time, "sleep", _trap("time.sleep"))
    return attempted


# ---------------------------------------------------------------------------
# 1. Deliverables, synthetic hygiene, and ST01 metadata alignment
# ---------------------------------------------------------------------------


def test_st01_deliverables_hygiene_and_repo_invariants() -> None:
    assert PARENT_VERIFIER_PATH.is_file()
    assert PARENT_FIXTURE_PATH.is_file()
    assert ST01_FIXTURE_PATH.is_file()
    assert SPEC_PATH.is_file()
    assert not (ROOT / "db").exists()
    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()
    assert not (ROOT / "tests" / "fixtures" / "quality" / "__init__.py").exists()

    assert ST01_FIXTURE["work_item"] == "UAD-E18-WP10-T01-ST01"
    assert ST01_FIXTURE["parent_work_item"] == "UAD-E18-WP10-T01"
    assert ST01_FIXTURE["issue"] == 1374
    assert ST01_FIXTURE["parent_issue"] == 1352
    assert ST01_FIXTURE["frozen_clock_utc"] == "2026-01-15T12:00:00Z"
    assert isinstance(ST01_FIXTURE["prng_seed"], int)
    assert _verify_st01_fixture_hygiene(ST01_FIXTURE) == []

    # Verify every precomputed digest in the ST01 fixture matches canonical SHA-256.
    for case in ST01_FIXTURE["positive_stored_evidence_cases"]:
        assert case["raw_sha256"] == _canonical_sha256(case["envelope"]["raw_value"])
    conflict = ST01_FIXTURE["conflict_preserve_event"]
    assert conflict["raw_sha256"] == _canonical_sha256(conflict["envelope"]["raw_value"])
    artifacts = ST01_FIXTURE["scratch_tamper_artifacts"]
    assert artifacts["boinc_tamper_sha256"] == _canonical_sha256(artifacts["boinc_tamper_payload"])
    assert artifacts["fah_tamper_sha256"] == _canonical_sha256(artifacts["fah_tamper_payload"])


# ---------------------------------------------------------------------------
# 2. Positive controls: scratch digest match, stored verification, provenance
# ---------------------------------------------------------------------------


def test_st01_positive_scratch_recomputation_and_stored_evidence_verification(
    tmp_path: Path,
    _no_live_exec_network_or_sleep: list[str],
) -> None:
    clock = _LogicalFrozenClock(FROZEN_CLOCK_UTC, ST01_FIXTURE["logical_tick_start"])
    verifier = _fresh_verifier()
    outcomes = _seed_positive_cases(verifier)

    assert len(verifier.accepted_provenance) == len(ST01_FIXTURE["positive_stored_evidence_cases"])
    assert len(verifier.projections()) == len(ST01_FIXTURE["positive_stored_evidence_cases"])
    assert verifier.integrity_failures == ()

    for idx, case in enumerate(ST01_FIXTURE["positive_stored_evidence_cases"]):
        tick, tick_utc = clock.advance(1)
        assert tick == case["logical_tick"]
        out = outcomes[case["case_id"]]
        assert out.status == case["expected_status"]
        assert out.promoted_to_accepted_provenance is case["expected_promoted"]

        # Recompute canonical fixture digest in test scratch (tmp_path) for positive control.
        recomputed_scratch = _scratch_digest(
            tmp_path,
            f"positive-{idx}-{case['case_id']}.json",
            case["envelope"]["raw_value"],
        )
        assert recomputed_scratch == case["raw_sha256"] == out.raw_sha256
        assert verifier.verify_stored_evidence(out.receipt_id, recomputed_scratch) is True
        assert tick_utc > FROZEN_CLOCK_UTC

    # Audit all accepted digests + check ProvenanceStore claim->trace integrity.
    verifier.audit_all_accepted_digests()
    first_entry = verifier.accepted_provenance[0]
    proj_id = f"projection/{first_entry.projection_digest}"
    claim_id = verifier._provenance_store.claim(first_entry.tenant_id, proj_id, "field_name")
    trace_info = verifier._provenance_store.trace(first_entry.tenant_id, claim_id)
    assert trace_info["raw_digest"] == first_entry.raw_sha256
    assert trace_info["raw_retained"] is True

    # Explicit unverified event remains null/unknown (never coerced to false or 0).
    unverified_entry = verifier.accepted_provenance[2]
    assert unverified_entry.observation["verification_state"] == "unknown"
    assert unverified_entry.observation["typed_value"]["value"] is None
    assert unverified_entry.observation["typed_value"]["value"] is not False
    assert _no_live_exec_network_or_sleep == []


def test_st01_conflict_preserved_and_tampered_third_attempt_blocks_promotion(
    tmp_path: Path,
) -> None:
    verifier = _fresh_verifier()
    _seed_positive_cases(verifier)
    baseline_first = copy.deepcopy(verifier.accepted_provenance[0])

    # Legitimate new payload for same source_record_id is preserved as conflict_preserved.
    conflict = copy.deepcopy(ST01_FIXTURE["conflict_preserve_event"])
    conflict_out = verifier.ingest_event(
        tenant_id=conflict["tenant_id"],
        source=conflict["source"],
        envelope=conflict["envelope"],
        expected_digest=conflict["raw_sha256"],
    )
    assert conflict_out.status == "conflict_preserved"
    assert conflict_out.promoted_to_accepted_provenance is True
    assert conflict_out.variant_count == 2
    assert len(verifier.accepted_provenance) == 4
    assert verifier.accepted_provenance[0] == baseline_first

    # Delivering a tampered digest for a 3rd candidate raises DigestMismatchIntegrityError
    # and does NOT promote a 3rd variant or alter existing entries.
    mismatch_digest = _scratch_digest(
        tmp_path,
        "tamper-conflict-variant.json",
        ST01_FIXTURE["scratch_tamper_artifacts"]["boinc_tamper_payload"],
    )
    with pytest.raises(v.DigestMismatchIntegrityError) as excinfo:
        verifier.ingest_event(
            tenant_id=conflict["tenant_id"],
            source=conflict["source"],
            envelope=copy.deepcopy(conflict["envelope"]),
            expected_digest=mismatch_digest,
        )
    assert excinfo.value.code == "digest_mismatch"
    assert len(verifier.accepted_provenance) == 4
    assert len(verifier.projections()) == 4
    assert verifier.accepted_provenance[0] == baseline_first
    verifier.audit_all_accepted_digests()


# ---------------------------------------------------------------------------
# 3. ST01 Core: Recomputed scratch digest mismatch & stored corruption controls
# ---------------------------------------------------------------------------


def _run_negative_control(control: Mapping[str, Any], tmp_path: Path) -> dict[str, Any]:
    """Execute one fail-closed corruption control and return canonical audit summary."""
    verifier = _fresh_verifier()
    outcomes = _seed_positive_cases(verifier)
    baseline_provenance = copy.deepcopy(verifier.accepted_provenance)
    baseline_proj_count = len(verifier.projections())
    mode = control["mode"]

    if mode == "scratch_mismatch_ingest":
        source_case = copy.deepcopy(POSITIVE_BY_ID[control["source_case_id"]])
        # Remove baseline case by testing on a fresh verifier for pure zero-promotion check,
        # while also proving an already-seeded verifier does not grow.
        fresh = _fresh_verifier()
        tamper_payload = ST01_FIXTURE["scratch_tamper_artifacts"][control["tamper_artifact_key"]]
        mismatch_digest = _scratch_digest(tmp_path, f"{control['control_id']}.json", tamper_payload)

        with pytest.raises(v.DigestMismatchIntegrityError) as exc_fresh:
            fresh.ingest_event(
                tenant_id=source_case["tenant_id"],
                source=source_case["source"],
                envelope=copy.deepcopy(source_case["envelope"]),
                expected_digest=mismatch_digest,
            )
        assert exc_fresh.value.code == control["expected_error_code"]
        assert exc_fresh.value.expected_digest == mismatch_digest
        assert exc_fresh.value.actual_digest == source_case["raw_sha256"]
        assert len(fresh.accepted_provenance) == 0
        assert len(fresh.projections()) == 0
        assert len(fresh.integrity_failures) == 1

        # Also check on seeded verifier with a distinct synthetic source_record_id.
        candidate = copy.deepcopy(source_case)
        candidate["envelope"]["source_record_id"] = f"{candidate['envelope']['source_record_id']}-new"
        with pytest.raises(v.DigestMismatchIntegrityError) as exc_seeded:
            verifier.ingest_event(
                tenant_id=candidate["tenant_id"],
                source=candidate["source"],
                envelope=candidate["envelope"],
                expected_digest=mismatch_digest,
            )
        assert exc_seeded.value.code == control["expected_error_code"]
        assert verifier.accepted_provenance == baseline_provenance
        assert len(verifier.projections()) == baseline_proj_count
        return {
            "control_id": control["control_id"],
            "error_class": type(exc_seeded.value).__name__,
            "error_code": exc_seeded.value.code,
            "promoted": False,
        }

    if mode == "scratch_mismatch_stored":
        source_case = POSITIVE_BY_ID[control["source_case_id"]]
        out = outcomes[control["source_case_id"]]
        tamper_payload = ST01_FIXTURE["scratch_tamper_artifacts"][control["tamper_artifact_key"]]
        mismatch_digest = _scratch_digest(tmp_path, f"{control['control_id']}.json", tamper_payload)

        with pytest.raises(v.DigestMismatchIntegrityError) as excinfo:
            verifier.verify_stored_evidence(out.receipt_id, mismatch_digest)
        assert excinfo.value.code == control["expected_error_code"]
        assert excinfo.value.expected_digest == mismatch_digest
        assert excinfo.value.actual_digest == source_case["raw_sha256"]
        # Stored evidence remains intact and still verifies against its authentic digest.
        assert verifier.accepted_provenance == baseline_provenance
        assert verifier.verify_stored_evidence(out.receipt_id, source_case["raw_sha256"]) is True
        return {
            "control_id": control["control_id"],
            "error_class": type(excinfo.value).__name__,
            "error_code": excinfo.value.code,
            "promoted": False,
        }

    if mode == "embedded_payload_sha256_mismatch":
        fresh = _fresh_verifier()
        source_case = copy.deepcopy(POSITIVE_BY_ID[control["source_case_id"]])
        tamper_payload = ST01_FIXTURE["scratch_tamper_artifacts"][control["tamper_artifact_key"]]
        mismatch_digest = _scratch_digest(tmp_path, f"{control['control_id']}.json", tamper_payload)
        source_case["envelope"]["payload_sha256"] = mismatch_digest

        with pytest.raises(v.DigestMismatchIntegrityError) as excinfo:
            fresh.ingest_event(
                tenant_id=source_case["tenant_id"],
                source=source_case["source"],
                envelope=source_case["envelope"],
            )
        assert excinfo.value.code == control["expected_error_code"]
        assert len(fresh.accepted_provenance) == 0
        assert len(fresh.projections()) == 0
        assert len(fresh.integrity_failures) == 1
        return {
            "control_id": control["control_id"],
            "error_class": type(excinfo.value).__name__,
            "error_code": excinfo.value.code,
            "promoted": False,
        }

    if mode == "stored_raw_tamper":
        source_case = POSITIVE_BY_ID[control["source_case_id"]]
        out = outcomes[control["source_case_id"]]
        tamper_payload = ST01_FIXTURE["scratch_tamper_artifacts"][control["tamper_artifact_key"]]

        # Create a ProvenanceStore claim BEFORE storage corruption.
        entry = verifier._provenance_by_receipt[out.receipt_id]
        claim_id = verifier._provenance_store.claim(
            entry.tenant_id,
            f"projection/{entry.projection_digest}",
            "field_name",
        )
        verifier.tamper_stored_raw_for_test(out.receipt_id, tamper_payload)

        with pytest.raises(v.DigestMismatchIntegrityError) as exc_verify:
            verifier.verify_stored_evidence(out.receipt_id, source_case["raw_sha256"])
        assert exc_verify.value.code == control["expected_error_code"]

        with pytest.raises(v.DigestMismatchIntegrityError) as exc_audit:
            verifier.audit_all_accepted_digests()
        assert exc_audit.value.code == control["expected_error_code"]

        with pytest.raises(v.LineageMismatch) as exc_trace:
            verifier._provenance_store.trace(entry.tenant_id, claim_id)
        return {
            "control_id": control["control_id"],
            "error_class": type(exc_audit.value).__name__,
            "error_code": exc_audit.value.code,
            "provenance_error_class": type(exc_trace.value).__name__,
        }

    if mode == "stored_projection_lineage_tamper":
        source_case = POSITIVE_BY_ID[control["source_case_id"]]
        out = outcomes[control["source_case_id"]]
        entry = verifier._provenance_by_receipt[out.receipt_id]
        proj_key = (entry.source_id, entry.source_record_id, entry.raw_sha256)
        tampered_digest = ST01_FIXTURE["scratch_tamper_artifacts"][control["tampered_digest_key"]]
        verifier._catalog_projections[proj_key]["lineage"]["raw_digest"] = tampered_digest

        with pytest.raises(v.DigestMismatchIntegrityError) as excinfo:
            verifier.audit_all_accepted_digests()
        assert excinfo.value.code == control["expected_error_code"]
        assert excinfo.value.expected_digest == source_case["raw_sha256"]
        assert excinfo.value.actual_digest == tampered_digest
        return {
            "control_id": control["control_id"],
            "error_class": type(excinfo.value).__name__,
            "error_code": excinfo.value.code,
        }

    if mode == "stored_projection_timestamp_drift":
        out = outcomes[control["source_case_id"]]
        entry = verifier._provenance_by_receipt[out.receipt_id]
        proj_key = (entry.source_id, entry.source_record_id, entry.raw_sha256)
        verifier._catalog_projections[proj_key]["provenance"]["observed_at"] = control["drifted_observed_at"]

        with pytest.raises(v.TimestampIntegrityError) as excinfo:
            verifier.audit_all_accepted_digests()
        assert excinfo.value.code == control["expected_error_code"]
        return {
            "control_id": control["control_id"],
            "error_class": type(excinfo.value).__name__,
            "error_code": excinfo.value.code,
        }

    if mode == "raw_observation_ciphertext_flip":
        source_case = POSITIVE_BY_ID[control["source_case_id"]]
        env = source_case["envelope"]
        raw_store, blobs = _build_raw_observation_store(ST01_FIXTURE)
        binding = v.raw_observations.SourceBinding(
            tenant_id=source_case["tenant_id"],
            device_id=env["device_id"],
            source_id=env["source_id"],
            source_record_id=env["source_record_id"],
            observed_at=v.parse_utc_timestamp(env["observed_at"]),
            ingested_at=v.parse_utc_timestamp(env["ingested_at"]),
            collector_version=env["collector_version"],
            schema_version=env["schema_version"],
        )
        canonical_bytes = v.canonical(env["raw_value"])
        sealed = raw_store.append(binding, canonical_bytes)
        grant = v.raw_observations.ReadGrant(
            "grant-st01-audit", source_case["tenant_id"], "integrity_audit"
        )
        assert raw_store.read(sealed.envelope_id, grant) == canonical_bytes

        corrupted = bytearray(blobs.blobs[sealed.locator])
        corrupted[control["flip_offset"]] ^= control["flip_mask"]
        blobs.blobs[sealed.locator] = bytes(corrupted)
        with pytest.raises(v.raw_observations.IntegrityError) as excinfo:
            raw_store.read(sealed.envelope_id, grant)
        return {
            "control_id": control["control_id"],
            "error_class": type(excinfo.value).__name__,
        }

    if mode == "missing_receipt_verify":
        with pytest.raises(v.EvidenceInaccessible) as excinfo:
            verifier.verify_stored_evidence(
                control["receipt_id"],
                POSITIVE_BY_ID["pos-boinc-stored-baseline"]["raw_sha256"],
            )
        # Cross-tenant ProvenanceStore access also fails closed identically.
        entry = verifier.accepted_provenance[0]
        blob_id = f"blob/uad-match-v1/{entry.tenant_id}/{verifier._match_hash(entry)}"
        with pytest.raises(v.EvidenceInaccessible):
            verifier._provenance_store.get_raw(
                ST01_FIXTURE["identities"]["tenant_b"],
                "provenance_auditor",
                blob_id,
            )
        return {
            "control_id": control["control_id"],
            "error_class": type(excinfo.value).__name__,
        }

    raise AssertionError(f"Unhandled control mode: {mode}")


@pytest.mark.parametrize(
    "control",
    ST01_FIXTURE["negative_corruption_controls"],
    ids=[c["control_id"] for c in ST01_FIXTURE["negative_corruption_controls"]],
)
def test_st01_negative_corruption_controls_fail_closed(
    control: Mapping[str, Any],
    tmp_path: Path,
    _no_live_exec_network_or_sleep: list[str],
) -> None:
    summary = _run_negative_control(control, tmp_path)
    assert summary["error_class"] == control["expected_error_class"]
    if "expected_error_code" in control:
        assert summary["error_code"] == control["expected_error_code"]
    if "expect_provenance_error_class" in control:
        assert summary["provenance_error_class"] == control["expect_provenance_error_class"]
    assert _no_live_exec_network_or_sleep == []


# ---------------------------------------------------------------------------
# 4. Fixed-seed PRNG sweep, double-run canonical determinism, & logical ticks
# ---------------------------------------------------------------------------


def test_st01_seeded_corruption_sweep_double_run_canonical_determinism(
    tmp_path: Path,
    _no_live_exec_network_or_sleep: list[str],
) -> None:
    seed = ST01_FIXTURE["prng_seed"]
    controls = list(ST01_FIXTURE["negative_corruption_controls"])

    def _execute_seeded_sweep(run_label: str) -> tuple[str, str]:
        rng = random.Random(seed)
        shuffled = copy.deepcopy(controls)
        rng.shuffle(shuffled)

        clock = _LogicalFrozenClock(FROZEN_CLOCK_UTC, ST01_FIXTURE["logical_tick_start"])
        run_dir = tmp_path / run_label
        run_dir.mkdir(parents=True, exist_ok=True)
        records: list[dict[str, Any]] = []
        for ctrl in shuffled:
            tick, tick_utc = clock.advance(1)
            summary = _run_negative_control(ctrl, run_dir)
            summary["logical_tick"] = tick
            summary["clock_utc"] = tick_utc
            records.append(summary)
        # Canonical sorted JSON normalized by control_id is order-invariant & byte-identical.
        normalized = sorted(records, key=lambda item: item["control_id"])
        canonical_str = _canonical_json(normalized)
        digest = _canonical_sha256(normalized)
        return canonical_str, digest

    run_a_json, run_a_digest = _execute_seeded_sweep("sweep-a")
    run_b_json, run_b_digest = _execute_seeded_sweep("sweep-b")
    assert run_a_json == run_b_json
    assert run_a_digest == run_b_digest

    # Also verify unshuffled vs. seeded shuffled normalized results match identically.
    clock_ref = _LogicalFrozenClock(FROZEN_CLOCK_UTC, ST01_FIXTURE["logical_tick_start"])
    ref_dir = tmp_path / "sweep-ref"
    ref_dir.mkdir(parents=True, exist_ok=True)
    ref_records = []
    for ctrl in controls:
        clock_ref.advance(1)
        ref_records.append(_run_negative_control(ctrl, ref_dir))
    ref_stripped = [
        {k: val for k, val in item.items() if k not in ("logical_tick", "clock_utc")}
        for item in sorted(ref_records, key=lambda x: x["control_id"])
    ]
    run_a_stripped = [
        {k: val for k, val in item.items() if k not in ("logical_tick", "clock_utc")}
        for item in json.loads(run_a_json)
    ]
    assert _canonical_json(run_a_stripped) == _canonical_json(ref_stripped)
    assert _no_live_exec_network_or_sleep == []


# ---------------------------------------------------------------------------
# 5. Hygiene, passive-only, and three-collection boundary negative controls
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "control",
    ST01_FIXTURE["hygiene_and_boundary_controls"],
    ids=[c["control_id"] for c in ST01_FIXTURE["hygiene_and_boundary_controls"]],
)
def test_st01_hygiene_and_three_collection_boundary_controls_fail_closed(
    control: Mapping[str, Any],
) -> None:
    mutated = copy.deepcopy(ST01_FIXTURE)
    parts = control["field"].split(".")
    target: Any = mutated
    for part in parts[:-1]:
        target = target[part]
    target[parts[-1]] = control["bad_value"]

    errors = _verify_st01_fixture_hygiene(mutated)
    assert any(control["expected_reason"] in err for err in errors)


def test_st01_three_collection_unit_leak_and_passive_boundary_reject_promotion() -> None:
    verifier = _fresh_verifier()
    base = copy.deepcopy(POSITIVE_BY_ID["pos-boinc-stored-baseline"])

    # 1) Passive-only boundary violation (compute opt-in without separate opt-in) fails closed.
    with pytest.raises(v.UnsupportedInputError) as exc_opt:
        verifier.ingest_event(
            tenant_id=base["tenant_id"],
            source=base["source"],
            envelope=copy.deepcopy(base["envelope"]),
            compute_opt_in_granted=True,
        )
    assert exc_opt.value.code == "passive_boundary_violation"
    assert len(verifier.accepted_provenance) == 0

    # 2) Unit identity leak detection into catalog projection rejects promotion.
    norm_res = v.canonical_normalizer.normalize_record(base["envelope"])
    leaking_proj = copy.deepcopy(norm_res["catalog_projection"])
    leaking_proj["device_id"] = base["envelope"]["device_id"]
    leaks = v.canonical_normalizer.projection_leaks_unit_identity(leaking_proj)
    assert "device_id" in leaks
    assert len(verifier.projections()) == 0
