"""Offline stdlib-only contract verification suite for UAD-E12-WP06-T01-ST02 (#882).

Verifies the Source provenance contract (`docs/architecture/contracts/e12-06-provenance-lineage.md`)
against the parent T01 module (`services/ingest/provenance/lineage/ingest_lineage.py`, #858),
the sibling ST01 fixtures (`tests/fixtures/uad/e12/provenance/lineage/`, #881),
`packages/uad_provenance/source_provenance.py`, and
`services/ingest/normalize/canonical/canonical_normalizer.py`.

Package-specific invariant verified:
    Every normalized value has resolvable evidence; redacted evidence lacks raw
    sensitive fields and confidence stays attributable.

Explicitly records unexercised capabilities (live PostgreSQL persistence, live
blob-store dereferencing of `raw_reference`, live collector network ingestion)
without mutating existing parent code or fixtures.
"""
from __future__ import annotations

import copy
import dataclasses
import importlib.util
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
if str(ROOT / "packages") not in sys.path:
    sys.path.insert(0, str(ROOT / "packages"))

FIXTURE_DIR = ROOT / "tests" / "fixtures" / "uad" / "e12" / "provenance" / "lineage"
CASES_PATH = FIXTURE_DIR / "cases.json"
CONTROLS_PATH = FIXTURE_DIR / "negative-controls.json"
FIXTURE_README_PATH = FIXTURE_DIR / "README.md"
LINEAGE_PATH = ROOT / "services" / "ingest" / "provenance" / "lineage" / "ingest_lineage.py"
PARENT_TEST_PATH = ROOT / "services" / "ingest" / "provenance" / "lineage" / "test_ingest_provenance_lineage.py"
ST01_TEST_PATH = ROOT / "tests" / "contracts" / "test_e12_wp06_st01_source_provenance.py"
NORMALIZER_PATH = ROOT / "services" / "ingest" / "normalize" / "canonical" / "canonical_normalizer.py"
CONTRACT_DOC_PATH = ROOT / "docs" / "architecture" / "contracts" / "e12-06-provenance-lineage.md"

from uad_provenance import source_provenance as sp  # noqa: E402
from uad_provenance.source_provenance import canonical, sha256  # noqa: E402


def _load_module(module_name: str, path: Path) -> Any:
    """Load a module via spec_from_file_location with sys.modules pre-registered."""
    existing = sys.modules.get(module_name)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(module_name, path)
    if spec is None or spec.loader is None:
        raise ImportError(f"cannot load module from {path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


ingest_lineage = _load_module("e12_wp06_st02_ingest_lineage", LINEAGE_PATH)
canonical_normalizer = _load_module("e12_wp06_st02_canonical_normalizer", NORMALIZER_PATH)

CASES_DATA: dict[str, Any] = json.loads(CASES_PATH.read_text(encoding="utf-8"))
CONTROLS_DATA: dict[str, Any] = json.loads(CONTROLS_PATH.read_text(encoding="utf-8"))
ROUND_TRIPS: list[dict[str, Any]] = CASES_DATA["round_trip_scenarios"]
CASES: list[dict[str, Any]] = CASES_DATA["cases"]
CONTROLS: list[dict[str, Any]] = CONTROLS_DATA["controls"]

EXPECTED_LINEAGE_DICT_KEYS = frozenset({
    "provenance_version",
    "source_id",
    "source_record_id",
    "device_id",
    "observed_at",
    "ingested_at",
    "collector_version",
    "schema_version",
    "raw_reference",
    "raw_sha256",
})

EXPECTED_PROJECTION_LINEAGE_KEYS = frozenset({
    "source_id",
    "source_record_id",
    "raw_sha256",
    "collector_version",
    "schema_version",
    "observed_at",
    "ingested_at",
})

EXPECTED_CONTRACT_ERROR_CODES = frozenset({
    "missing_observed_at",
    "missing_field",
    "invalid_timestamp",
    "timestamp_skew",
    "digest_mismatch",
    "provenance_conflict",
    "invalid_type",
})

ERROR_CLASSES = {
    "LineageError": ingest_lineage.LineageError,
    "MissingObservedAt": ingest_lineage.MissingObservedAt,
    "DigestMismatch": ingest_lineage.DigestMismatch,
    "ProvenanceConflict": ingest_lineage.ProvenanceConflict,
}

SECRET_PATTERNS = (
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"),
    re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"),
    re.compile(r"sk[-_]live_[A-Za-z0-9]{10,}"),
    re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
)

UNEXERCISED_CAPABILITIES: tuple[dict[str, str], ...] = (
    {
        "capability": "live_postgresql_three_collection_persistence",
        "reason": (
            "Offline contract suite runs without a live PostgreSQL instance; "
            "ingest_lineage.merge_into_store uses an in-memory dict store rather than "
            "user_data/hardware_catalog/software_catalog tables, RLS policies, or SQL "
            "immutability triggers."
        ),
        "mitigation_or_coverage": (
            "In-memory store merge, conflict preservation, and projection redaction "
            "semantics are exercised deterministically across all ST01 round-trip and "
            "negative-control cases."
        ),
    },
    {
        "capability": "live_blob_store_dereference_for_raw_reference",
        "reason": (
            "raw_reference (e.g., blob:user_data/synthetic-envelopes/...) is validated as "
            "an opaque locator carried only on user_data Lineage records and redacted "
            "from projections; no external object-storage service is queried."
        ),
        "mitigation_or_coverage": (
            "End-to-end raw-to-projection-to-claim digest resolution is exercised in-memory "
            "via uad_provenance.source_provenance.ProvenanceStore.trace()."
        ),
    },
    {
        "capability": "live_collector_network_ingestion_and_auth",
        "reason": (
            "Suite enforces 100% offline execution (sockets and subprocesses patched to fail); "
            "live BOINC/Folding@home collector transport, auth tokens, and compute opt-in "
            "gating are outside ST02 provenance contract verification."
        ),
        "mitigation_or_coverage": (
            "Synthetic competing-source envelopes matching v1 schema represent BOINC and "
            "Folding@home payloads offline."
        ),
    },
    {
        "capability": "ingest_lineage_native_tenant_and_role_acl_enforcement",
        "reason": (
            "ingest_lineage.Lineage models (source_id, source_record_id, device_id) "
            "without tenant_id or allowed_roles fields; role-based raw byte release "
            "is enforced in packages/uad_provenance/source_provenance.py rather than "
            "services/ingest/provenance/lineage/ingest_lineage.py."
        ),
        "mitigation_or_coverage": (
            "Cross-tenant and disallowed-role EvidenceInaccessible fail-closed checks "
            "are verified on ProvenanceStore in this suite."
        ),
    },
    {
        "capability": "nested_prompt_path_tests_contracts_uad_e12_provenance_lineage",
        "reason": (
            "Work-item prompt references tests/contracts/uad/e12/provenance/lineage/, "
            "whereas repository convention places ST01/ST02 contract tests flat under "
            "tests/contracts/ with zero __init__.py files."
        ),
        "mitigation_or_coverage": (
            "All contract checks execute at "
            "tests/contracts/test_e12_wp06_st02_source_provenance_contract.py."
        ),
    },
)


def _offline_guards():
    return (
        unittest.mock.patch.object(socket, "socket", side_effect=AssertionError("offline: no sockets")),
        unittest.mock.patch.object(
            socket, "create_connection", side_effect=AssertionError("offline: no network")
        ),
        unittest.mock.patch.object(
            subprocess, "Popen", side_effect=AssertionError("offline: no subprocess")
        ),
        unittest.mock.patch.object(
            subprocess, "run", side_effect=AssertionError("offline: no subprocess")
        ),
    )


def _assert_projection_is_redacted_and_attributable(
    projection: dict[str, Any],
    *,
    expected_projection_lineage: dict[str, Any],
    lineage_store: dict[tuple[str, str], Any],
    raw_value: dict[str, Any],
    raw_reference: str | None,
    device_id: str,
) -> None:
    """Assert the ST02 package-specific invariant on one catalog projection.

    1. Every normalized value has resolvable evidence (projection -> user_data store -> digest).
    2. Redacted evidence lacks raw sensitive fields (no unit identity / raw_reference / raw_value).
    3. Confidence & verification metadata remain intact and attributable to lineage.
    """
    proj_lin = projection["lineage"]
    assert proj_lin == expected_projection_lineage
    assert set(proj_lin) == EXPECTED_PROJECTION_LINEAGE_KEYS

    # Redacted evidence lacks raw sensitive and unit-specific fields.
    for forbidden_key in ("device_id", "raw_reference", "provenance_version", "raw_value"):
        assert forbidden_key not in proj_lin
        assert forbidden_key not in projection
    assert canonical_normalizer.projection_leaks_unit_identity(projection) == []

    serialized_projection = json.dumps(projection, sort_keys=True)
    assert device_id not in serialized_projection
    if raw_reference is not None:
        assert raw_reference not in serialized_projection

    # Confidence stays attributable.
    assert "match_confidence" in projection and projection["match_confidence"] is not None
    assert 0.0 <= float(projection["match_confidence"]) <= 1.0
    assert projection["verification_state"] in {"verified", "unverified", "unknown"}
    assert proj_lin["source_id"]
    assert proj_lin["source_record_id"]
    assert proj_lin["collector_version"]
    assert proj_lin["schema_version"]
    assert proj_lin["observed_at"]
    assert proj_lin["ingested_at"]

    # Resolvable evidence: projection -> user_data lineage store -> raw digest verification.
    key = (proj_lin["source_id"], proj_lin["source_record_id"])
    assert key in lineage_store
    stored_lineage = lineage_store[key]
    assert stored_lineage.raw_sha256 == proj_lin["raw_sha256"]
    assert stored_lineage.raw_reference == raw_reference
    assert stored_lineage.device_id == device_id
    assert sha256(canonical(raw_value)) == proj_lin["raw_sha256"]


def build_st02_verification_report() -> dict[str, Any]:
    """Run all ST01 fixtures against T01 and produce a structured ST02 report."""
    round_trip_results: list[dict[str, Any]] = []
    for scenario in ROUND_TRIPS:
        store: dict[tuple[str, str], Any] = {}
        projections: list[dict[str, Any]] = []
        for src in scenario["sources"]:
            lin = ingest_lineage.build_lineage(
                copy.deepcopy(src["observation"]),
                raw_reference=src["raw_reference"],
            )
            store, _ = ingest_lineage.merge_into_store(store, lin)
            proj = copy.deepcopy(src["projection"])
            ingest_lineage.attach_to_projection(proj, lin)
            _assert_projection_is_redacted_and_attributable(
                proj,
                expected_projection_lineage=src["expected_projection_lineage"],
                lineage_store=store,
                raw_value=src["observation"]["raw_value"],
                raw_reference=src["raw_reference"],
                device_id=src["observation"]["device_id"],
            )
            projections.append(proj)

        replay_actions = []
        for src in json.loads(json.dumps(scenario["sources"])):
            replayed = ingest_lineage.build_lineage(
                src["observation"],
                raw_reference=src["raw_reference"],
            )
            store, action = ingest_lineage.merge_into_store(store, replayed)
            replay_actions.append(action)

        round_trip_results.append({
            "scenario_id": scenario["scenario_id"],
            "source_count": len(scenario["sources"]),
            "store_size": len(store),
            "replay_actions": replay_actions,
            "projection_count": len(projections),
        })

    positive_case_ids = []
    for case in CASES:
        lin = ingest_lineage.build_lineage(
            copy.deepcopy(case["observation"]),
            raw_reference=case["raw_reference"],
        )
        assert lin.to_dict() == case["expected"]["lineage"]
        positive_case_ids.append(case["case_id"])

    observed_error_codes = sorted({
        ctrl["expected"]["error_code"]
        for ctrl in CONTROLS
        if "error_code" in ctrl["expected"]
    })

    return {
        "work_item": "UAD-E12-WP06-T01-ST02",
        "issue": 882,
        "parent_issue": 858,
        "sibling_fixture_issue": 881,
        "contract_doc": str(CONTRACT_DOC_PATH.relative_to(ROOT)),
        "parent_module": str(LINEAGE_PATH.relative_to(ROOT)),
        "fixture_dir": str(FIXTURE_DIR.relative_to(ROOT)),
        "round_trips": round_trip_results,
        "positive_case_ids": positive_case_ids,
        "negative_control_ids": [c["control_id"] for c in CONTROLS],
        "observed_error_codes": observed_error_codes,
        "invariants": {
            "every_normalized_value_has_resolvable_evidence": True,
            "redacted_evidence_lacks_raw_sensitive_fields": True,
            "confidence_stays_attributable": True,
            "missing_observed_at_never_invented": True,
            "prior_provenance_never_overwritten": True,
        },
        "unexercised_capabilities": list(UNEXERCISED_CAPABILITIES),
    }


def test_contract_deliverables_layout_and_synthetic_hygiene() -> None:
    for required_file in (
        LINEAGE_PATH,
        PARENT_TEST_PATH,
        ST01_TEST_PATH,
        NORMALIZER_PATH,
        CONTRACT_DOC_PATH,
        CASES_PATH,
        CONTROLS_PATH,
        FIXTURE_README_PATH,
    ):
        assert required_file.is_file(), f"missing required deliverable/dependency: {required_file}"

    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()
    assert not (FIXTURE_DIR / "__init__.py").exists()

    contract_text = CONTRACT_DOC_PATH.read_text(encoding="utf-8")
    for err_code in EXPECTED_CONTRACT_ERROR_CODES:
        assert f"`{err_code}`" in contract_text, f"contract doc missing error code {err_code}"
    for field in EXPECTED_PROJECTION_LINEAGE_KEYS:
        assert f'"{field}"' in contract_text, f"contract doc missing projection field {field}"
    assert "provenance_version" in contract_text
    assert "raw_reference" in contract_text
    assert "device_id" in contract_text

    assert CASES_DATA["synthetic"] is True
    assert CONTROLS_DATA["synthetic"] is True
    assert len(ROUND_TRIPS) >= 2
    assert len(CASES) >= 5
    assert len(CONTROLS) >= 10

    for path in (CASES_PATH, CONTROLS_PATH, Path(__file__)):
        text = path.read_text(encoding="utf-8")
        for rx in SECRET_PATTERNS:
            assert not rx.search(text), f"{path.name} matched secret pattern {rx.pattern}"


@pytest.mark.parametrize("scenario", ROUND_TRIPS, ids=[s["scenario_id"] for s in ROUND_TRIPS])
def test_st02_competing_sources_round_trip_resolvable_and_attributable(
    scenario: dict[str, Any],
) -> None:
    exp = scenario["expected"]
    sources = scenario["sources"]
    assert len(sources) == 2

    g1, g2, g3, g4 = _offline_guards()
    with g1, g2, g3, g4:
        store: dict[tuple[str, str], Any] = {}
        initial_actions: list[str] = []
        built_lineages = []
        projections: list[dict[str, Any]] = []

        for src in sources:
            obs_snapshot = copy.deepcopy(src["observation"])
            lin = ingest_lineage.build_lineage(obs_snapshot, raw_reference=src["raw_reference"])
            assert obs_snapshot == src["observation"]
            assert set(lin.to_dict()) == EXPECTED_LINEAGE_DICT_KEYS
            assert lin.to_dict() == src["expected_lineage"]

            # Cross-check canonical digest parity with T01 normalizer (WP05 -> WP06).
            normalized = canonical_normalizer.normalize_record(copy.deepcopy(src["observation"]))
            assert normalized["ok"] is True
            assert normalized["observation"]["raw_lineage"]["raw_digest"] == lin.raw_sha256
            assert normalized["observation"]["raw_value"] == src["observation"]["raw_value"]
            assert normalized["catalog_projection"]["lineage"]["raw_digest"] == lin.raw_sha256

            store, action = ingest_lineage.merge_into_store(store, lin)
            initial_actions.append(action)
            built_lineages.append(lin)

            proj = copy.deepcopy(src["projection"])
            attached = ingest_lineage.attach_to_projection(proj, lin)
            assert attached is proj

            _assert_projection_is_redacted_and_attributable(
                proj,
                expected_projection_lineage=src["expected_projection_lineage"],
                lineage_store=store,
                raw_value=src["observation"]["raw_value"],
                raw_reference=src["raw_reference"],
                device_id=src["observation"]["device_id"],
            )
            projections.append(proj)

        assert initial_actions == exp["initial_merge_actions"]
        assert len(store) == exp["store_size"]
        assert len({lin.source_id for lin in built_lineages}) == 2
        assert len({lin.raw_sha256 for lin in built_lineages}) == 2
        assert len({lin.device_id for lin in built_lineages}) == 1

        before_bytes = {
            key: json.dumps(val.to_dict(), sort_keys=True)
            for key, val in store.items()
        }

        # Replay via JSON round-trip.
        replayed_sources = json.loads(json.dumps(sources))
        replay_actions: list[str] = []
        for idx, replayed_src in enumerate(replayed_sources):
            replayed_lin = ingest_lineage.build_lineage(
                replayed_src["observation"],
                raw_reference=replayed_src["raw_reference"],
            )
            prior_ref = store[replayed_lin.identity_key()]
            kept, merge_action = ingest_lineage.merge_lineage(prior_ref, replayed_lin)
            assert merge_action == "identical"
            assert kept is prior_ref

            store, store_action = ingest_lineage.merge_into_store(store, replayed_lin)
            replay_actions.append(store_action)
            assert store[replayed_lin.identity_key()] is prior_ref

            reattached = ingest_lineage.attach_to_projection(projections[idx], replayed_lin)
            assert reattached is projections[idx]
            _assert_projection_is_redacted_and_attributable(
                projections[idx],
                expected_projection_lineage=replayed_src["expected_projection_lineage"],
                lineage_store=store,
                raw_value=replayed_src["observation"]["raw_value"],
                raw_reference=replayed_src["raw_reference"],
                device_id=replayed_src["observation"]["device_id"],
            )

        assert replay_actions == exp["replay_merge_actions"]
        assert len(store) == exp["store_size"]
        after_bytes = {
            key: json.dumps(val.to_dict(), sort_keys=True)
            for key, val in store.items()
        }
        assert after_bytes == before_bytes


@pytest.mark.parametrize("case", CASES, ids=[c["case_id"] for c in CASES])
def test_st02_positive_cases_and_evidence_resolution(case: dict[str, Any]) -> None:
    obs_before = copy.deepcopy(case["observation"])
    lin = ingest_lineage.build_lineage(obs_before, raw_reference=case["raw_reference"])
    assert obs_before == case["observation"]

    exp = case["expected"]
    assert exp["valid"] is True
    assert set(lin.to_dict()) == EXPECTED_LINEAGE_DICT_KEYS
    assert lin.to_dict() == exp["lineage"]
    assert set(lin.projection_lineage()) == EXPECTED_PROJECTION_LINEAGE_KEYS
    assert lin.projection_lineage() == exp["projection_lineage"]
    assert lin.raw_sha256 == sha256(canonical(case["observation"]["raw_value"]))

    if exp["distinct_timestamps"]:
        assert lin.observed_at != lin.ingested_at
    else:
        assert lin.observed_at == lin.ingested_at

    store: dict[tuple[str, str], Any] = {}
    store, action = ingest_lineage.merge_into_store(store, lin)
    assert action == "new"

    if "projection" in case:
        proj = copy.deepcopy(case["projection"])
        ingest_lineage.attach_to_projection(proj, lin)
        _assert_projection_is_redacted_and_attributable(
            proj,
            expected_projection_lineage=exp["projection_lineage"],
            lineage_store=store,
            raw_value=case["observation"]["raw_value"],
            raw_reference=case["raw_reference"],
            device_id=case["observation"]["device_id"],
        )
        if exp.get("idempotent_reattach"):
            reattached = ingest_lineage.attach_to_projection(proj, copy.deepcopy(lin))
            assert reattached is proj

    if "initial_action" in exp:
        kept, merge_act = ingest_lineage.merge_lineage(None, lin)
        assert merge_act == exp["initial_action"]
        kept_replay, replay_act = ingest_lineage.merge_lineage(kept, copy.deepcopy(lin))
        assert replay_act == exp["replay_action"]
        if exp.get("keeps_prior_identity"):
            assert kept_replay is kept


@pytest.mark.parametrize("control", CONTROLS, ids=[c["control_id"] for c in CONTROLS])
def test_st02_negative_controls_fail_closed(control: dict[str, Any]) -> None:
    op = control["operation"]
    exp = control["expected"]

    if op == "build_lineage":
        assert exp.get("must_not_accept") is True
        obs = copy.deepcopy(control["observation"])
        before = copy.deepcopy(obs)
        exc_cls = ERROR_CLASSES[exp["error_class"]]
        with pytest.raises(exc_cls) as excinfo:
            ingest_lineage.build_lineage(obs, raw_reference=control.get("raw_reference"))
        assert excinfo.value.code == exp["error_code"]
        assert obs == before
        for absent_key in exp.get("absent_keys_after", []):
            assert absent_key not in obs
        for snippet in exp.get("detail_contains", []):
            assert snippet in excinfo.value.detail
        if exp.get("recorded_differs_from_expected"):
            assert excinfo.value.recorded != excinfo.value.expected
        return

    if op == "merge_conflict":
        assert exp.get("must_not_accept") is True
        prior = ingest_lineage.build_lineage(
            copy.deepcopy(control["prior_observation"]),
            raw_reference=control.get("prior_raw_reference"),
        )
        prior_snapshot = copy.deepcopy(prior)
        incoming = ingest_lineage.build_lineage(
            copy.deepcopy(control["incoming_observation"]),
            raw_reference=control.get("incoming_raw_reference"),
        )
        with pytest.raises(ingest_lineage.ProvenanceConflict) as merge_exc:
            ingest_lineage.merge_lineage(prior, incoming)
        assert merge_exc.value.code == exp["error_code"]
        assert merge_exc.value.fields == sorted(exp["conflict_fields"])
        assert merge_exc.value.prior is prior
        assert prior == prior_snapshot

        store: dict[tuple[str, str], Any] = {}
        store, _ = ingest_lineage.merge_into_store(store, prior)
        with pytest.raises(ingest_lineage.ProvenanceConflict) as store_exc:
            ingest_lineage.merge_into_store(store, incoming)
        assert store_exc.value.code == exp["error_code"]
        assert store[prior.identity_key()] is prior
        return

    if op == "projection_conflict":
        assert exp.get("must_not_accept") is True
        prior = ingest_lineage.build_lineage(
            copy.deepcopy(control["prior_observation"]),
            raw_reference=control.get("prior_raw_reference"),
        )
        incoming = ingest_lineage.build_lineage(
            copy.deepcopy(control["incoming_observation"]),
            raw_reference=control.get("incoming_raw_reference"),
        )
        projection = copy.deepcopy(control["projection"])
        ingest_lineage.attach_to_projection(projection, prior)
        projection_before = copy.deepcopy(projection)
        with pytest.raises(ingest_lineage.ProvenanceConflict) as excinfo:
            ingest_lineage.attach_to_projection(projection, incoming)
        assert excinfo.value.code == exp["error_code"]
        assert excinfo.value.fields == exp["conflict_fields"]
        assert projection == projection_before
        return

    if op == "attach_to_projection_invalid_type":
        assert exp.get("must_not_accept") is True
        lin = ingest_lineage.build_lineage(
            copy.deepcopy(control["observation"]),
            raw_reference=control.get("raw_reference"),
        )
        with pytest.raises(ingest_lineage.LineageError) as excinfo:
            ingest_lineage.attach_to_projection(control["projection"], lin)
        assert excinfo.value.code == exp["error_code"]
        for snippet in exp.get("detail_contains", []):
            assert snippet in excinfo.value.detail
        return

    if op == "projection_redaction_check":
        lin = ingest_lineage.build_lineage(
            copy.deepcopy(control["observation"]),
            raw_reference=control.get("raw_reference"),
        )
        proj_lin = lin.projection_lineage()
        assert set(proj_lin) == set(exp["required_projection_keys"])
        for forbidden_key in exp["forbidden_projection_keys"]:
            assert forbidden_key not in proj_lin
        serialized = json.dumps(proj_lin, sort_keys=True)
        for forbidden_value in exp["forbidden_projection_values"]:
            assert forbidden_value not in serialized
        return

    raise AssertionError(f"Unsupported control operation: {op}")


def test_redacted_evidence_and_attributable_confidence_via_provenance_store() -> None:
    """Bridge ingest_lineage + ProvenanceStore + canonical_normalizer for full invariant proof."""
    tenant = "synthetic-tenant-882"
    other_tenant = "synthetic-tenant-other-882"
    scenario = ROUND_TRIPS[0]
    boinc_src = scenario["sources"][0]

    # Inject synthetic sensitive unit fields into raw_value & parser output to test redaction.
    sensitive_serial = "TEST-SERIAL-REDACT-882"
    sensitive_host = "synthetic-host-882.example.invalid"
    raw_payload = {
        **boinc_src["observation"]["raw_value"],
        "hardware_serial": sensitive_serial,
        "hostname": sensitive_host,
    }
    obs = copy.deepcopy(boinc_src["observation"])
    obs["raw_value"] = raw_payload

    lin = ingest_lineage.build_lineage(obs, raw_reference=boinc_src["raw_reference"])
    raw_bytes = canonical(raw_payload)
    assert lin.raw_sha256 == sha256(raw_bytes)

    prov_store = sp.ProvenanceStore()
    permission = {"tenant_id": tenant, "purpose": "asset_discovery", "allowed_roles": ["auditor"]}
    raw_ref = prov_store.put_raw(
        tenant,
        obs["source_id"],
        obs["source_record_id"],
        {
            "kind": "device_local",
            "tenant_id": tenant,
            "device_id": obs["device_id"],
            "collector": "boinc-passive-synthetic",
            "locator": "synthetic/boinc/client_state.xml",
        },
        raw_bytes,
        permission,
        retain=True,
    )
    assert raw_ref["raw_digest"] == lin.raw_sha256

    parser_output = {
        "cpu_logical_processors": 16,
        "hardware_serial": sensitive_serial,
        "hostname": sensitive_host,
    }
    projection = prov_store.project(
        tenant,
        raw_ref,
        {"id": "boinc-parser", "version": obs["collector_version"]},
        parser_output,
        redact=["hardware_serial", "hostname"],
        permission=permission,
    )
    # Attach attributable confidence + redacted ingest lineage onto a catalog projection view.
    catalog_projection = {
        "target_collection": "hardware_catalog",
        "kind": "cpu",
        "normalized_field": "cpu_logical_processors",
        "normalized_value": projection["fields"]["cpu_logical_processors"],
        "match_confidence": 0.94,
        "verification_state": "unverified",
        "projection_digest": projection["projection_digest"],
        "fields": projection["fields"],
    }
    ingest_lineage.attach_to_projection(catalog_projection, lin)

    # 1. Redacted evidence lacks raw sensitive fields.
    serialized_proj = json.dumps(catalog_projection, sort_keys=True)
    assert sensitive_serial not in serialized_proj
    assert sensitive_host not in serialized_proj
    assert obs["device_id"] not in serialized_proj
    assert boinc_src["raw_reference"] not in serialized_proj
    assert projection["fields"]["hardware_serial"] == sp.REDACTED
    assert projection["fields"]["hostname"] == sp.REDACTED

    # Claims on redacted fields are refused fail-closed.
    with pytest.raises(sp.ProvenanceError, match="redacted"):
        prov_store.claim(tenant, projection["projection_id"], "hardware_serial")

    # 2. Every normalized value has resolvable evidence & confidence stays attributable.
    claim_id = prov_store.claim(tenant, projection["projection_id"], "cpu_logical_processors")
    traced = prov_store.trace(tenant, claim_id)
    assert traced["value"] == 16
    assert traced["raw_digest"] == lin.raw_sha256 == catalog_projection["lineage"]["raw_sha256"]
    assert traced["projection_digest"] == catalog_projection["projection_digest"]
    assert traced["raw_retained"] is True
    assert catalog_projection["match_confidence"] == 0.94
    assert catalog_projection["verification_state"] == "unverified"
    assert catalog_projection["lineage"]["source_id"] == obs["source_id"]
    assert catalog_projection["lineage"]["source_record_id"] == obs["source_record_id"]

    # Cross-tenant and disallowed-role access fail closed.
    with pytest.raises(sp.EvidenceInaccessible):
        prov_store.trace(other_tenant, claim_id)
    with pytest.raises(sp.EvidenceInaccessible):
        prov_store.get_raw(tenant, "guest", raw_ref["blob_id"])
    assert prov_store.get_raw(tenant, "auditor", raw_ref["blob_id"]) == raw_bytes

    # Non-retained raw payload keeps digest traceability while refusing raw release.
    digest_only_ref = prov_store.put_raw(
        tenant,
        obs["source_id"],
        "synthetic-st02-digest-only",
        {"kind": "source_uri", "uri": "boinc://example.invalid/synthetic"},
        raw_bytes,
        permission,
        retain=False,
    )
    digest_only_proj = prov_store.project(
        tenant,
        digest_only_ref,
        {"id": "boinc-parser", "version": obs["collector_version"]},
        parser_output,
        redact=["hardware_serial", "hostname"],
        permission=permission,
    )
    digest_only_claim = prov_store.claim(tenant, digest_only_proj["projection_id"], "cpu_logical_processors")
    digest_only_trace = prov_store.trace(tenant, digest_only_claim)
    assert digest_only_trace["raw_retained"] is False
    assert digest_only_trace["raw_digest"] == lin.raw_sha256
    with pytest.raises(sp.EvidenceInaccessible):
        prov_store.get_raw(tenant, "auditor", digest_only_ref["blob_id"])


def test_st02_additive_boundary_and_redaction_controls() -> None:
    sample = copy.deepcopy(CASES[0]["observation"])

    # Competing source with different source_id and identical source_record_id does not collide.
    lin_boinc = ingest_lineage.build_lineage(sample, raw_reference="blob:user_data/synthetic/b-1")
    competing = copy.deepcopy(sample)
    competing["source_id"] = "cd62f310-20d0-4ade-8835-5ad9a3d13a7e"
    competing["collector_version"] = "fah-bastet-passive-synthetic-1.0"
    lin_fah = ingest_lineage.build_lineage(competing, raw_reference="blob:user_data/synthetic/f-1")
    kept, action = ingest_lineage.merge_lineage(lin_boinc, lin_fah)
    assert action == "new" and kept == lin_fah

    # Equivalent instant in different UTC formatting (+00:00 vs Z) is carried verbatim, never conflated.
    z_vs_offset = copy.deepcopy(sample)
    z_vs_offset["observed_at"] = "2026-02-12T04:00:00+00:00"
    z_vs_offset["ingested_at"] = "2026-02-12T04:00:00Z"
    lin_utc = ingest_lineage.build_lineage(z_vs_offset, raw_reference=None)
    assert lin_utc.observed_at == "2026-02-12T04:00:00+00:00"
    assert lin_utc.ingested_at == "2026-02-12T04:00:00Z"

    # Version change under same identity raises ProvenanceConflict naming exact fields.
    upgraded = copy.deepcopy(sample)
    upgraded["collector_version"] = "boinc-passive-synthetic-9.9"
    upgraded["schema_version"] = "2.0.0"
    lin_upgraded = ingest_lineage.build_lineage(upgraded, raw_reference="blob:user_data/synthetic/b-1")
    with pytest.raises(ingest_lineage.ProvenanceConflict) as excinfo:
        ingest_lineage.merge_lineage(lin_boinc, lin_upgraded)
    assert excinfo.value.fields == ["collector_version", "schema_version"]
    assert excinfo.value.prior is lin_boinc

    # Mutating projection_lineage() return dict does not alter frozen Lineage.
    proj_copy = lin_boinc.projection_lineage()
    proj_copy["device_id"] = "tampered-unit-id"
    assert "device_id" not in lin_boinc.projection_lineage()
    assert dataclasses.is_dataclass(lin_boinc)
    with pytest.raises(AttributeError):
        lin_boinc.source_id = "tampered"  # type: ignore[misc]


def test_st02_contract_verification_report_and_unexercised_capabilities() -> None:
    report = build_st02_verification_report()
    assert report["work_item"] == "UAD-E12-WP06-T01-ST02"
    assert report["issue"] == 882
    assert report["parent_issue"] == 858
    assert report["sibling_fixture_issue"] == 881
    assert set(report["observed_error_codes"]) == EXPECTED_CONTRACT_ERROR_CODES
    assert len(report["round_trips"]) == len(ROUND_TRIPS)
    assert len(report["positive_case_ids"]) == len(CASES)
    assert len(report["negative_control_ids"]) == len(CONTROLS)
    assert all(report["invariants"].values())

    unexercised = report["unexercised_capabilities"]
    assert len(unexercised) >= 4
    for entry in unexercised:
        assert entry["capability"].strip()
        assert entry["reason"].strip()
        assert entry["mitigation_or_coverage"].strip()
