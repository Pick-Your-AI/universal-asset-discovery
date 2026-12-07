"""Offline stdlib-only contract tests for UAD-E12-WP06-T01-ST01 (#881).

Exercises every synthetic competing-source round-trip scenario, single-record
case, and negative control in ``tests/fixtures/uad/e12/provenance/lineage/``
against the parent T01 module ``services/ingest/provenance/lineage/ingest_lineage.py``
(#858) and ``packages/uad_provenance/source_provenance.py``.
"""
from __future__ import annotations

import copy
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
README_PATH = FIXTURE_DIR / "README.md"
LINEAGE_PATH = ROOT / "services" / "ingest" / "provenance" / "lineage" / "ingest_lineage.py"
CONTRACT_DOC_PATH = ROOT / "docs" / "architecture" / "contracts" / "e12-06-provenance-lineage.md"

from uad_provenance.source_provenance import canonical, sha256  # noqa: E402


def _load_lineage_module() -> Any:
    """Load ingest_lineage via spec_from_file_location with sys.modules pre-registered."""
    module_name = "e12_wp06_st01_ingest_lineage"
    existing = sys.modules.get(module_name)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(module_name, LINEAGE_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


ingest_lineage = _load_lineage_module()

CASES_DATA = json.loads(CASES_PATH.read_text(encoding="utf-8"))
CONTROLS_DATA = json.loads(CONTROLS_PATH.read_text(encoding="utf-8"))
ROUND_TRIPS = CASES_DATA["round_trip_scenarios"]
CASES = CASES_DATA["cases"]
CONTROLS = CONTROLS_DATA["controls"]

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


def test_fixture_layout_synthetic_labeling_and_cleanliness() -> None:
    assert FIXTURE_DIR.is_dir()
    assert CASES_PATH.is_file()
    assert CONTROLS_PATH.is_file()
    assert README_PATH.is_file()
    assert CONTRACT_DOC_PATH.is_file()
    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()
    assert not (FIXTURE_DIR / "__init__.py").exists()

    assert CASES_DATA["synthetic"] is True
    assert CONTROLS_DATA["synthetic"] is True
    assert CASES_DATA["issue"] == 881
    assert CONTROLS_DATA["issue"] == 881
    assert CASES_DATA["parent_issue"] == 858
    assert CONTROLS_DATA["parent_issue"] == 858

    assert len(ROUND_TRIPS) >= 2
    assert all(s.get("synthetic") is True for s in ROUND_TRIPS)
    assert all(c.get("synthetic") is True for c in CASES)
    assert all(c.get("synthetic") is True for c in CONTROLS)
    assert len({s["scenario_id"] for s in ROUND_TRIPS}) == len(ROUND_TRIPS)
    assert len({c["case_id"] for c in CASES}) == len(CASES)
    assert len({c["control_id"] for c in CONTROLS}) == len(CONTROLS)

    for path in (CASES_PATH, CONTROLS_PATH):
        raw = path.read_text(encoding="utf-8")
        for rx in SECRET_PATTERNS:
            assert not rx.search(raw), f"{path.name}: matched {rx.pattern}"


@pytest.mark.parametrize("scenario", ROUND_TRIPS, ids=[s["scenario_id"] for s in ROUND_TRIPS])
def test_competing_sources_round_trip_and_replay_offline(scenario: dict[str, Any]) -> None:
    exp = scenario["expected"]
    sources = scenario["sources"]
    assert len(sources) == 2

    with (
        unittest.mock.patch.object(socket, "socket", side_effect=AssertionError("no sockets")),
        unittest.mock.patch.object(socket, "create_connection", side_effect=AssertionError("no network")),
        unittest.mock.patch.object(subprocess, "Popen", side_effect=AssertionError("no subprocess")),
        unittest.mock.patch.object(subprocess, "run", side_effect=AssertionError("no subprocess")),
    ):
        store: dict[tuple[str, str], Any] = {}
        initial_actions: list[str] = []
        built_lineages = []
        projections = []

        for src in sources:
            obs_copy = copy.deepcopy(src["observation"])
            lin = ingest_lineage.build_lineage(obs_copy, raw_reference=src["raw_reference"])
            assert obs_copy == src["observation"], "build_lineage must not mutate input"
            assert lin.to_dict() == src["expected_lineage"]
            assert lin.raw_sha256 == sha256(canonical(src["observation"]["raw_value"]))
            assert lin.projection_lineage() == src["expected_projection_lineage"]

            store, action = ingest_lineage.merge_into_store(store, lin)
            initial_actions.append(action)
            built_lineages.append(lin)

            proj = copy.deepcopy(src["projection"])
            attached = ingest_lineage.attach_to_projection(proj, lin)
            assert attached is proj
            assert proj["lineage"] == src["expected_projection_lineage"]
            for redacted_field in exp["redacted_projection_fields"]:
                assert redacted_field not in proj["lineage"]
            assert proj["match_confidence"] == src["projection"]["match_confidence"]
            assert proj["verification_state"] == src["projection"]["verification_state"]
            projections.append(proj)

        assert initial_actions == exp["initial_merge_actions"]
        assert len(store) == exp["store_size"]
        if exp["same_device_id"]:
            assert len({lin.device_id for lin in built_lineages}) == 1
        if exp["distinct_source_ids"]:
            assert len({lin.source_id for lin in built_lineages}) == len(sources)
        if exp["distinct_raw_sha256"]:
            assert len({lin.raw_sha256 for lin in built_lineages}) == len(sources)

        before_replay_bytes = {
            key: json.dumps(val.to_dict(), sort_keys=True)
            for key, val in store.items()
        }

        # Round-trip inputs through JSON serialization and replay into the same store.
        replay_payload = json.loads(json.dumps(sources))
        replay_actions: list[str] = []
        for idx, replayed_src in enumerate(replay_payload):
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

            # Re-attaching replayed lineage to projection is an idempotent no-op.
            reattached = ingest_lineage.attach_to_projection(projections[idx], replayed_lin)
            assert reattached is projections[idx]
            assert projections[idx]["lineage"] == replayed_src["expected_projection_lineage"]

        assert replay_actions == exp["replay_merge_actions"]
        assert len(store) == exp["store_size"]

        if exp["byte_stable_after_replay"]:
            after_replay_bytes = {
                key: json.dumps(val.to_dict(), sort_keys=True)
                for key, val in store.items()
            }
            assert after_replay_bytes == before_replay_bytes


@pytest.mark.parametrize("case", CASES, ids=[c["case_id"] for c in CASES])
def test_single_record_and_projection_cases(case: dict[str, Any]) -> None:
    obs_before = copy.deepcopy(case["observation"])
    lin = ingest_lineage.build_lineage(obs_before, raw_reference=case["raw_reference"])
    assert obs_before == case["observation"]

    exp = case["expected"]
    assert exp["valid"] is True
    assert lin.to_dict() == exp["lineage"]
    assert lin.projection_lineage() == exp["projection_lineage"]
    assert "device_id" not in lin.projection_lineage()
    assert "raw_reference" not in lin.projection_lineage()

    if exp["distinct_timestamps"]:
        assert lin.observed_at != lin.ingested_at
    else:
        assert lin.observed_at == lin.ingested_at

    if "projection" in case:
        proj = copy.deepcopy(case["projection"])
        attached = ingest_lineage.attach_to_projection(proj, lin)
        assert attached["lineage"] == exp["projection_lineage"]
        if exp.get("idempotent_reattach"):
            reattached = ingest_lineage.attach_to_projection(attached, copy.deepcopy(lin))
            assert reattached is attached
            assert attached["lineage"] == exp["projection_lineage"]

    if "initial_action" in exp:
        kept, action = ingest_lineage.merge_lineage(None, lin)
        assert action == exp["initial_action"]
        assert kept == lin
        kept_replay, replay_action = ingest_lineage.merge_lineage(kept, copy.deepcopy(lin))
        assert replay_action == exp["replay_action"]
        if exp.get("keeps_prior_identity"):
            assert kept_replay is kept


@pytest.mark.parametrize("control", CONTROLS, ids=[c["control_id"] for c in CONTROLS])
def test_negative_controls_fail_closed_and_preserve_prior(control: dict[str, Any]) -> None:
    op = control["operation"]
    exp = control["expected"]

    if op == "build_lineage":
        assert exp.get("must_not_accept") is True
        obs = copy.deepcopy(control["observation"])
        before = copy.deepcopy(obs)
        exc_cls = ERROR_CLASSES[exp["error_class"]]
        with pytest.raises(exc_cls) as excinfo:
            ingest_lineage.build_lineage(obs, raw_reference=control.get("raw_reference"))

        assert excinfo.value.code == exp["error_code"], control["control_id"]
        assert obs == before, f"{control['control_id']}: input observation was mutated"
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
        store, first_action = ingest_lineage.merge_into_store(store, prior)
        assert first_action == "new"
        with pytest.raises(ingest_lineage.ProvenanceConflict) as store_exc:
            ingest_lineage.merge_into_store(store, incoming)
        assert store_exc.value.code == exp["error_code"]
        assert store_exc.value.fields == sorted(exp["conflict_fields"])
        assert store[prior.identity_key()] is prior
        assert store[prior.identity_key()] == prior_snapshot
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


def test_contract_error_code_coverage_and_immutability() -> None:
    observed_codes = {
        ctrl["expected"]["error_code"]
        for ctrl in CONTROLS
        if "error_code" in ctrl["expected"]
    }
    expected_contract_codes = {
        "missing_observed_at",
        "missing_field",
        "invalid_timestamp",
        "timestamp_skew",
        "digest_mismatch",
        "provenance_conflict",
        "invalid_type",
    }
    assert expected_contract_codes <= observed_codes

    sample = CASES[0]
    lin = ingest_lineage.build_lineage(
        copy.deepcopy(sample["observation"]),
        raw_reference=sample["raw_reference"],
    )
    with pytest.raises(AttributeError):
        lin.raw_sha256 = "sha256:" + ("0" * 64)  # type: ignore[misc]
