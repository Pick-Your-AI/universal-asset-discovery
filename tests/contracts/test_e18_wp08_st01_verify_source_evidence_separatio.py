"""Offline ST01 contract tests for source evidence separation
(UAD-E18-WP08-T01-ST01, #1372).

Exercises the parent T01 hardware matching, catalog, alias, and revision
confidence contracts alongside the repository's ingest lineage, provenance,
and semantic deduplication contracts against the synthetic ST01 fixture at:
  `tests/fixtures/quality/e18-wp08-st01/verify_source_evidence_separatio.json`

Verification guarantees:
  - Two observations with distinct source labels, source IDs, raw evidence,
    match methods/confidences, and `observed_at` timestamps resolve to the exact
    same `hardware_catalog` revision entry (`catalog_id`) without overwriting
    either source's match record or observed timestamp.
  - Device UUIDs (`device_id`) and unit serials remain strictly inside
    `user_data` records and never leak into `hardware_catalog` queries or
    redacted catalog projections.
  - Injected frozen UTC clock (`2026-01-15T12:00:00Z`), monotonic logical tick
    counters, fixed integer PRNG seed (`20260115`), and canonical sorted JSON
    SHA-256 identity (zero `time.sleep()` or raw wall-clock thresholds).
  - Mocked `socket`, `subprocess`, `os.system`, and `time.sleep` spies enforce
    zero live network or process launches during offline verification.
  - Fail-closed negative controls cover provenance overwrite conflicts,
    digest mismatches, missing `observed_at`, device UUID / unit serial leaks,
    correlated upstream source groups, cross-tenant / redacted provenance
    access, wrong target collections, and synthetic/passive hygiene gates.

100% offline, Python 3.12+ stdlib + pytest only, synthetic fixtures only.
"""
from __future__ import annotations

import copy
from datetime import datetime, timezone
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import random
import re
import socket
import subprocess
import sys
import time
from typing import Any
import uuid

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"

if str(ROOT / "packages") not in sys.path:
    sys.path.insert(0, str(ROOT / "packages"))

PARENT_TEST_PATH = ROOT / "tests" / "contracts" / "test_e18_wp08_verify_product_revision_matching.py"
PARENT_FIXTURE_PATH = (
    ROOT / "tests" / "fixtures" / "matching" / "e18-wp08-verify-product-revision-matching.json"
)
ST01_FIXTURE_PATH = (
    ROOT
    / "tests"
    / "fixtures"
    / "quality"
    / "e18-wp08-st01"
    / "verify_source_evidence_separatio.json"
)
OBS_SCHEMA_PATH = ROOT / "schemas" / "observations" / "v1.json"
DUAL_SOURCE_OBS_PATH = ROOT / "tests" / "fixtures" / "observations" / "dual-source.json"
SPEC_PATH = ROOT / "prompts" / "work-items" / "UAD-E18-WP08-T01-ST01.md"

UUID_RE = re.compile(r"[\da-f]{8}-(?:[\da-f]{4}-){3}[\da-f]{12}")
LOCAL_PATH_RE = re.compile(
    r"(?i)(?:/Users/[A-Za-z0-9._-]+/|/home/[A-Za-z0-9._-]+/|C:\\\\?Users\\\\?[A-Za-z0-9._-]+\\\\?)"
)


def _load_module(mod_name: str, path: Path) -> Any:
    """Load a module via spec_from_file_location, registering sys.modules first."""
    existing = sys.modules.get(mod_name)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(mod_name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


HW_CATALOG_MODEL = _load_module(
    "uad_e18_wp08_st01_hw_catalog_model",
    ROOT / "schemas" / "hardware-catalog" / "universal-hardware-catalog-model" / "hardware_catalog.py",
)
HW_MATCHING = _load_module(
    "uad_e18_wp08_st01_hw_matching",
    ROOT / "packages" / "uad_hardware_catalog_matching" / "hardware_catalog_matching.py",
)
REV_CONFIDENCE = _load_module(
    "uad_e18_wp08_st01_rev_confidence",
    ROOT / "packages" / "uad_hardware_revision_confidence" / "e08_wp23_revision_confidence.py",
)
INGEST_MATCHING = _load_module(
    "uad_e18_wp08_st01_ingest_matching",
    ROOT / "services" / "ingest" / "matching" / "hardware" / "matching_hardware.py",
)
INGEST_LINEAGE = _load_module(
    "uad_e18_wp08_st01_ingest_lineage",
    ROOT / "services" / "ingest" / "provenance" / "lineage" / "ingest_lineage.py",
)
DEDUP_SIMILARITY = _load_module(
    "uad_e18_wp08_st01_dedup_similarity",
    ROOT / "services" / "ingest" / "dedup" / "similarity" / "dedup_similarity.py",
)
UAD_PROVENANCE = _load_module(
    "uad_e18_wp08_st01_uad_provenance",
    ROOT / "packages" / "uad_provenance" / "source_provenance.py",
)

PARENT_FIXTURE = json.loads(PARENT_FIXTURE_PATH.read_text(encoding="utf-8"))
ST01_FIXTURE = json.loads(ST01_FIXTURE_PATH.read_text(encoding="utf-8"))
OBS_SCHEMA = json.loads(OBS_SCHEMA_PATH.read_text(encoding="utf-8"))
DUAL_SOURCE_OBS = json.loads(DUAL_SOURCE_OBS_PATH.read_text(encoding="utf-8"))

FROZEN_CLOCK_UTC = ST01_FIXTURE["frozen_clock_utc"]
PRNG_SEED = ST01_FIXTURE["prng_seed"]
SEPARATION_PAIRS = ST01_FIXTURE["source_separation_pairs"]
NEGATIVE_CONTROLS = ST01_FIXTURE["negative_controls"]


class FrozenClock:
    """Deterministic injected UTC clock + monotonic logical tick counter."""

    def __init__(self, iso_utc: str = FROZEN_CLOCK_UTC, start_tick: int = 0) -> None:
        parsed = datetime.fromisoformat(iso_utc.replace("Z", "+00:00"))
        if parsed.tzinfo is None or parsed.utcoffset().total_seconds() != 0:
            raise ValueError(f"frozen clock must be UTC: {iso_utc!r}")
        self._dt = parsed.astimezone(timezone.utc)
        self._tick = start_tick

    def now_iso(self) -> str:
        return self._dt.strftime("%Y-%m-%dT%H:%M:%SZ")

    @property
    def tick(self) -> int:
        return self._tick

    def advance_tick(self, target_tick: int) -> int:
        if target_tick <= self._tick:
            raise AssertionError(f"logical tick must advance strictly: {target_tick} <= {self._tick}")
        self._tick = target_tick
        return self._tick


def _canonical_json(payload: Any) -> str:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _canonical_sha256(payload: Any) -> str:
    return hashlib.sha256(_canonical_json(payload).encode("utf-8")).hexdigest()


def _permute_dict(obj: Any, rng: random.Random) -> Any:
    if isinstance(obj, dict):
        keys = list(obj.keys())
        rng.shuffle(keys)
        return {k: _permute_dict(obj[k], rng) for k in keys}
    if isinstance(obj, list):
        return [_permute_dict(item, rng) for item in obj]
    return obj


def _validate_st01_hygiene(fixture: dict[str, Any]) -> list[str]:
    """Fail-closed hygiene checks for ST01 synthetic fixtures."""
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
    if fixture.get("frozen_clock_utc") != "2026-01-15T12:00:00Z":
        errors.append("frozen_clock_utc must equal 2026-01-15T12:00:00Z")
    if not isinstance(fixture.get("prng_seed"), int):
        errors.append("prng_seed must be an int")
    text = _canonical_json(fixture)
    if LOCAL_PATH_RE.search(text):
        errors.append("local home path detected in fixture")
    for forbidden_compute in ("start_workload", "benchmark", "project_attach"):
        if forbidden_compute in text.lower():
            errors.append(f"forbidden compute token {forbidden_compute!r} in fixture")
    return errors


def _build_user_data_envelope(
    obs: dict[str, Any],
    matched: dict[str, Any],
    lineage: Any,
    logical_tick: int,
) -> dict[str, Any]:
    """Build a schema-valid user_data observation envelope retaining match + lineage."""
    return {
        "schema_record": {
            "source_id": obs["source_id"],
            "source_record_id": obs["source_record_id"],
            "device_id": obs["device_id"],
            "observation_id": obs["observation_id"],
            "observed_at": obs["observed_at"],
            "ingested_at": obs["ingested_at"],
            "collector_version": obs["collector_version"],
            "schema_version": obs["schema_version"],
            "raw_value": obs["raw_value"],
            "normalized_value": obs["product"],
            "catalog_id": matched["catalog_id"],
            "match_confidence": matched["match_confidence"],
            "quality": {
                "state": matched["quality_state"],
                "reasons": matched["quality_reasons"],
            },
        },
        "source_label": obs["source_label"],
        "tenant_id": obs["tenant_id"],
        "unit_identifiers": matched["unit_identifiers"],
        "match_method": matched["match"]["method"],
        "candidates": matched["match"]["candidates"],
        "candidate_products": matched["match"]["candidate_products"],
        "raw_sha256": lineage.raw_sha256,
        "logical_tick": logical_tick,
    }


def _execute_separation_pair(
    pair: dict[str, Any],
    *,
    reverse_order: bool = False,
    rng: random.Random | None = None,
) -> dict[str, Any]:
    """Run one dual-source pair through ingest matching, lineage, and similarity stores."""
    clock = FrozenClock(FROZEN_CLOCK_UTC, start_tick=ST01_FIXTURE["logical_tick_start"])
    matcher = INGEST_MATCHING.build_from_fixture(PARENT_FIXTURE)
    lineage_store: dict[tuple[str, str], Any] = {}
    user_data_observations: dict[tuple[str, str], dict[str, Any]] = {}
    similarity = DEDUP_SIMILARITY.SimilarityIngest()
    provenance_store = UAD_PROVENANCE.ProvenanceStore()

    obs_sequence = list(pair["observations"])
    if reverse_order:
        obs_sequence.reverse()

    for obs in obs_sequence:
        work_obs = _permute_dict(copy.deepcopy(obs), rng) if rng is not None else copy.deepcopy(obs)
        # Advance logical tick monotonically for ordered fixture runs; reversed runs use monotonic counter.
        tick = clock.advance_tick(clock.tick + 1)

        matched = matcher.match(copy.deepcopy(work_obs))
        lineage = INGEST_LINEAGE.build_lineage(
            work_obs,
            raw_reference=f"user_data/raw/{work_obs['source_id']}/{work_obs['source_record_id']}",
        )
        _, merge_action = INGEST_LINEAGE.merge_into_store(lineage_store, lineage)
        assert merge_action == "new"

        sim_payload = {
            "device_id": work_obs["device_id"],
            "subject": "hardware.board",
            "observed_at": work_obs["observed_at"],
            "normalized_value": {
                "catalog_id": matched["catalog_id"],
                "product_id": pair["target_product_id"],
            },
            "raw_value": work_obs["raw_value"],
        }
        sim_result = similarity.ingest(
            work_obs["tenant_id"],
            work_obs["source_id"],
            work_obs["source_record_id"],
            sim_payload,
        )

        permission = {
            "tenant_id": work_obs["tenant_id"],
            "purpose": "passive_discovery",
            "allowed_roles": ["uad_tenant_reader"],
        }
        raw_bytes = _canonical_json(work_obs["raw_value"]).encode("utf-8")
        raw_ref = provenance_store.put_raw(
            work_obs["tenant_id"],
            work_obs["source_id"],
            work_obs["source_record_id"],
            work_obs["origin"],
            raw_bytes,
            permission,
            retain=True,
        )
        proj = provenance_store.project(
            work_obs["tenant_id"],
            raw_ref,
            {"id": work_obs["source_label"], "version": work_obs["collector_version"]},
            {
                "catalog_id": matched["catalog_id"],
                "observed_at": work_obs["observed_at"],
                "unit_serial": work_obs["unit"]["serial_number"],
            },
            redact=["unit_serial"],
            permission=permission,
        )
        claim_id = provenance_store.claim(work_obs["tenant_id"], proj["projection_id"], "catalog_id")
        traced = provenance_store.trace(work_obs["tenant_id"], claim_id)

        envelope = _build_user_data_envelope(work_obs, matched, lineage, tick)
        envelope["similarity"] = sim_result
        envelope["provenance_trace"] = traced
        envelope["projection_lineage"] = lineage.projection_lineage()
        envelope["evaluated_clock_utc"] = clock.now_iso()

        key = (work_obs["source_id"], work_obs["source_record_id"])
        assert key not in user_data_observations, "duplicate (source_id, source_record_id) in pair"
        user_data_observations[key] = envelope

    ordered_records = {
        f"{src_id}::{rec_id}": user_data_observations[(src_id, rec_id)]
        for src_id, rec_id in sorted(user_data_observations)
    }
    return {
        "pair_id": pair["pair_id"],
        "evaluated_clock_utc": clock.now_iso(),
        "records_by_source": ordered_records,
        "catalog_queries": matcher.queries,
        "similarity_count": len(similarity.records),
        "independent_sources": similarity.independent_sources(
            pair["tenant_id"],
            pair["device_id"],
            "hardware.board",
            {"catalog_id": pair["target_catalog_id"], "product_id": pair["target_product_id"]},
        ),
    }


@pytest.fixture(autouse=True)
def _forbid_network_process_and_sleep(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """Mocked socket/subprocess/sleep spies failing closed on any offline boundary escape."""
    attempted: list[str] = []

    def _trap(label: str):
        def _blocked(*args: Any, **kwargs: Any) -> Any:
            attempted.append(label)
            raise AssertionError(f"forbidden offline boundary call: {label}")

        return _blocked

    for attr in ("run", "Popen", "call", "check_call", "check_output"):
        monkeypatch.setattr(subprocess, attr, _trap(f"subprocess.{attr}"))
    monkeypatch.setattr(os, "system", _trap("os.system"))
    monkeypatch.setattr(socket, "socket", _trap("socket.socket"))
    monkeypatch.setattr(socket, "create_connection", _trap("socket.create_connection"))
    monkeypatch.setattr(time, "sleep", _trap("time.sleep"))
    return attempted


# ---------------------------------------------------------------------------
# 1. Deliverables, synthetic hygiene, and repository layout boundaries
# ---------------------------------------------------------------------------


def test_st01_deliverables_hygiene_and_parent_alignment() -> None:
    assert PARENT_TEST_PATH.is_file(), PARENT_TEST_PATH
    assert PARENT_FIXTURE_PATH.is_file(), PARENT_FIXTURE_PATH
    assert ST01_FIXTURE_PATH.is_file(), ST01_FIXTURE_PATH
    assert OBS_SCHEMA_PATH.is_file(), OBS_SCHEMA_PATH
    assert DUAL_SOURCE_OBS_PATH.is_file(), DUAL_SOURCE_OBS_PATH
    assert SPEC_PATH.is_file(), SPEC_PATH

    assert not (ROOT / "db").exists()
    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()
    assert not (ST01_FIXTURE_PATH.parent / "__init__.py").exists()

    # Ensure unique basename across repository and zero local machine paths.
    matches = [p for p in ROOT.rglob(Path(__file__).name) if ".git" not in p.parts]
    assert len(matches) == 1, matches
    for path in (Path(__file__), ST01_FIXTURE_PATH):
        text = path.read_text(encoding="utf-8")
        assert not LOCAL_PATH_RE.search(text), f"local path leaked in {path}"

    assert ST01_FIXTURE["work_item"] == "UAD-E18-WP08-T01-ST01"
    assert ST01_FIXTURE["parent_work_item"] == "UAD-E18-WP08-T01"
    assert ST01_FIXTURE["epic_work_item"] == "UAD-E18-WP08"
    assert ST01_FIXTURE["issue"] == 1372
    assert ST01_FIXTURE["parent_issue"] == 1350
    assert ST01_FIXTURE["epic_issue"] == 1329
    assert ST01_FIXTURE["collections"] == ["user_data", "hardware_catalog", "software_catalog"]
    assert ST01_FIXTURE["collection_boundaries"] == {
        "unit_observations_schema": "user_data",
        "hardware_catalog_accepts_unit_records": False,
        "software_catalog_accepts_unit_records": False,
        "unverified_fields_explicit": True,
    }
    assert _validate_st01_hygiene(ST01_FIXTURE) == []

    # Validate parent catalog dataset remains compliant with universal hardware catalog model.
    assert HW_CATALOG_MODEL.validate(PARENT_FIXTURE["catalog_dataset"]) == []


# ---------------------------------------------------------------------------
# 2. Core acceptance criterion: Two observations with distinct source labels
#    and evidence resolve to the same catalog entry without overwriting match
#    or observed_at, and device UUIDs remain in user_data
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "pair",
    SEPARATION_PAIRS,
    ids=[p["pair_id"] for p in SEPARATION_PAIRS],
)
def test_dual_source_observations_preserve_matches_timestamps_and_user_data_isolation(
    pair: dict[str, Any],
) -> None:
    assert pair.get("synthetic") is True
    assert len(pair["observations"]) == 2

    outcome = _execute_separation_pair(pair)
    records = list(outcome["records_by_source"].values())
    assert len(records) == 2

    obs_a, obs_b = pair["observations"][0], pair["observations"][1]
    key_a = f"{obs_a['source_id']}::{obs_a['source_record_id']}"
    key_b = f"{obs_b['source_id']}::{obs_b['source_record_id']}"
    rec_a = outcome["records_by_source"][key_a]
    rec_b = outcome["records_by_source"][key_b]

    # Both resolve to the exact same hardware_catalog entry.
    assert rec_a["schema_record"]["catalog_id"] == pair["target_catalog_id"]
    assert rec_b["schema_record"]["catalog_id"] == pair["target_catalog_id"]
    assert rec_a["candidate_products"] == [pair["target_product_id"]]
    assert rec_b["candidate_products"] == [pair["target_product_id"]]

    # Distinct source labels, IDs, raw evidence digests, and observed_at timestamps are never overwritten.
    assert rec_a["source_label"] != rec_b["source_label"]
    assert rec_a["schema_record"]["source_id"] != rec_b["schema_record"]["source_id"]
    assert rec_a["schema_record"]["source_record_id"] != rec_b["schema_record"]["source_record_id"]
    assert rec_a["schema_record"]["observation_id"] != rec_b["schema_record"]["observation_id"]
    assert rec_a["schema_record"]["observed_at"] == obs_a["observed_at"]
    assert rec_b["schema_record"]["observed_at"] == obs_b["observed_at"]
    assert rec_a["schema_record"]["observed_at"] != rec_b["schema_record"]["observed_at"]
    assert rec_a["schema_record"]["observed_at"] != FROZEN_CLOCK_UTC
    assert rec_b["schema_record"]["observed_at"] != FROZEN_CLOCK_UTC
    assert rec_a["raw_sha256"] != rec_b["raw_sha256"]

    # Per-source match method and match_confidence stay preserved without overwriting.
    for obs, rec in ((obs_a, rec_a), (obs_b, rec_b)):
        expected = obs["expected"]
        assert rec["schema_record"]["catalog_id"] == expected["catalog_id"]
        assert rec["schema_record"]["match_confidence"] == expected["match_confidence"]
        assert rec["match_method"] == expected["method"]
        assert rec["candidates"] == expected["candidates"]
        assert rec["candidate_products"] == expected["candidate_products"]
        assert rec["schema_record"]["quality"]["state"] == expected["quality_state"]
        assert rec["schema_record"]["quality"]["reasons"] == expected["quality_reasons"]

        # Conforms to schemas/observations/v1.json required envelope contract.
        assert set(OBS_SCHEMA["required"]) <= set(rec["schema_record"].keys())
        for uuid_field in ("source_id", "device_id", "observation_id", "catalog_id"):
            assert UUID_RE.fullmatch(rec["schema_record"][uuid_field]), uuid_field

    # Similarity and provenance stores retain both independent records.
    assert outcome["similarity_count"] == 2
    assert outcome["independent_sources"] == 2
    assert rec_a["similarity"]["classification"] == "new_observation"
    assert rec_b["similarity"]["classification"] == "corroboration"
    assert rec_b["similarity"]["confidence_effect"] == "independent_corroboration"
    assert rec_a["provenance_trace"]["match_id"] != rec_b["provenance_trace"]["match_id"]
    assert rec_a["provenance_trace"]["raw_digest"] != rec_b["provenance_trace"]["raw_digest"]

    # Device UUID and unit serials remain strictly inside user_data and never enter catalog queries or projections.
    assert rec_a["schema_record"]["device_id"] == pair["device_id"]
    assert rec_b["schema_record"]["device_id"] == pair["device_id"]
    assert rec_a["unit_identifiers"] == obs_a["unit"]
    assert rec_b["unit_identifiers"] == obs_b["unit"]

    sent_queries_json = _canonical_json(outcome["catalog_queries"])
    assert pair["device_id"].casefold() not in sent_queries_json.casefold()
    assert pair["tenant_id"].casefold() not in sent_queries_json.casefold()
    for obs in (obs_a, obs_b):
        for unit_val in obs["unit"].values():
            assert str(unit_val).casefold() not in sent_queries_json.casefold()
    for query in outcome["catalog_queries"]:
        assert HW_MATCHING.find_forbidden_keys(query) == []
    for rec in (rec_a, rec_b):
        assert "device_id" not in rec["projection_lineage"]
        assert "tenant_id" not in rec["projection_lineage"]


def test_cross_method_pair_preserves_distinct_confidence_and_method() -> None:
    """Explicitly assert confidence 1.0 (PCI+SMBIOS) and 0.5 (alias) coexist without overwrite."""
    pair = SEPARATION_PAIRS[0]
    outcome = _execute_separation_pair(pair)
    dmi_rec = outcome["records_by_source"][
        "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaa11::synthetic-dmi-board-001"
    ]
    oem_rec = outcome["records_by_source"][
        "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbb22::synthetic-oem-alias-002"
    ]

    assert dmi_rec["schema_record"]["catalog_id"] == oem_rec["schema_record"]["catalog_id"]
    assert dmi_rec["match_method"] == "identifier_exact+board_revision"
    assert dmi_rec["schema_record"]["match_confidence"] == 1.0
    assert oem_rec["match_method"] == "alias"
    assert oem_rec["schema_record"]["match_confidence"] == 0.5


def test_parent_and_repo_dual_source_fixtures_also_preserve_separation() -> None:
    """Verify parent T01 dual_source_observations and repo dual-source.json align with ST01."""
    matcher = INGEST_MATCHING.build_from_fixture(PARENT_FIXTURE)
    parent_dual = copy.deepcopy(PARENT_FIXTURE["dual_source_observations"])
    assert len(parent_dual) == 2

    lineage_store: dict[tuple[str, str], Any] = {}
    matched_records = []
    for obs in parent_dual:
        res = matcher.match(copy.deepcopy(obs))
        lin = INGEST_LINEAGE.build_lineage(obs)
        _, action = INGEST_LINEAGE.merge_into_store(lineage_store, lin)
        assert action == "new"
        matched_records.append((obs, res, lin))

    assert matched_records[0][1]["catalog_id"] == matched_records[1][1]["catalog_id"]
    assert matched_records[0][2].observed_at != matched_records[1][2].observed_at
    assert matched_records[0][2].raw_sha256 != matched_records[1][2].raw_sha256
    assert len(lineage_store) == 2

    # Repo-wide canonical dual-source fixture keeps distinct sources on one device_id.
    assert len(DUAL_SOURCE_OBS) == 2
    assert DUAL_SOURCE_OBS[0]["device_id"] == DUAL_SOURCE_OBS[1]["device_id"]
    assert DUAL_SOURCE_OBS[0]["source_id"] != DUAL_SOURCE_OBS[1]["source_id"]
    assert DUAL_SOURCE_OBS[0]["source_record_id"] != DUAL_SOURCE_OBS[1]["source_record_id"]
    assert DUAL_SOURCE_OBS[0]["raw_value"] != DUAL_SOURCE_OBS[1]["raw_value"]


# ---------------------------------------------------------------------------
# 3. Deterministic canonical JSON, double-run, and fixed-seed permutation
# ---------------------------------------------------------------------------


def _normalize_for_order_invariance(outcome: dict[str, Any]) -> dict[str, Any]:
    """Extract order-invariant per-source evidence and match state (excluding arrival classification)."""
    per_source = {}
    for key, rec in outcome["records_by_source"].items():
        per_source[key] = {
            "source_label": rec["source_label"],
            "schema_record": rec["schema_record"],
            "match_method": rec["match_method"],
            "candidates": rec["candidates"],
            "candidate_products": rec["candidate_products"],
            "unit_identifiers": rec["unit_identifiers"],
            "raw_sha256": rec["raw_sha256"],
            "projection_lineage": rec["projection_lineage"],
            "provenance_raw_digest": rec["provenance_trace"]["raw_digest"],
            "provenance_match_id": rec["provenance_trace"]["match_id"],
            "evaluated_clock_utc": rec["evaluated_clock_utc"],
        }
    return {
        "pair_id": outcome["pair_id"],
        "independent_sources": outcome["independent_sources"],
        "per_source": per_source,
    }


def test_double_run_and_fixed_seed_permutation_produce_identical_canonical_sha256() -> None:
    rng = random.Random(PRNG_SEED)
    for pair in SEPARATION_PAIRS:
        run_one = _execute_separation_pair(pair)
        run_two = _execute_separation_pair(pair)
        assert _canonical_json(run_one) == _canonical_json(run_two)
        assert _canonical_sha256(run_one) == _canonical_sha256(run_two)

        baseline_norm = _normalize_for_order_invariance(run_one)
        baseline_sha = _canonical_sha256(baseline_norm)

        # Reversing observation arrival order + shuffling dict keys with fixed seed preserves outcome.
        reversed_run = _execute_separation_pair(pair, reverse_order=True, rng=rng)
        assert _canonical_sha256(_normalize_for_order_invariance(reversed_run)) == baseline_sha

        for _ in range(4):
            shuffled_run = _execute_separation_pair(pair, reverse_order=bool(rng.randint(0, 1)), rng=rng)
            assert _canonical_sha256(_normalize_for_order_invariance(shuffled_run)) == baseline_sha


def test_revision_confidence_preserves_multi_source_provenance_claims() -> None:
    spec = ST01_FIXTURE["revision_confidence_multi_source"]
    rng = random.Random(PRNG_SEED)

    snapshots = []
    for run_idx in range(4):
        claims = copy.deepcopy(spec["claims"])
        if run_idx == 1:
            claims.reverse()
        elif run_idx > 1:
            rng.shuffle(claims)

        engine = REV_CONFIDENCE.RevisionConfidenceEngine()
        assert engine.apply({
            "target_collection": "hardware_catalog",
            "operation": "register_model",
            "model": copy.deepcopy(spec["model"]),
        })["disposition"] == "accepted"
        assert engine.apply({
            "target_collection": "hardware_catalog",
            "operation": "register_revision",
            "revision": copy.deepcopy(spec["revision"]),
        })["disposition"] == "accepted"
        for claim in claims:
            assert engine.apply({
                "target_collection": "hardware_catalog",
                "operation": "record_provenance",
                "claim": claim,
            })["disposition"] == "accepted"

        res = engine.apply({
            "target_collection": "hardware_catalog",
            "operation": "evaluate_revision_confidence",
            "observation": copy.deepcopy(spec["observation"]),
        })
        snapshots.append(res)

    first = snapshots[0]
    assert first["revision_match"]["outcome"] == "resolved"
    assert first["revision_match"]["confidence"] == 1.0
    assert first["revision_match"]["confidence_tier"] == "verified"
    sources = first["revision_match"]["provenance_sources"]
    assert len(sources) == 2
    assert all(c["independent"] is True for c in sources)
    assert {c["source_id"] for c in sources} == {
        "synthetic:vendor-alpha-datasheet",
        "synthetic:independent-dmi-corroboration",
    }
    assert {c["source_claim_id"] for c in sources} == {
        "claim-st01-alpha-1",
        "claim-st01-dmi-2",
    }
    for snap in snapshots[1:]:
        assert _canonical_sha256(snap) == _canonical_sha256(first)


# ---------------------------------------------------------------------------
# 4. Fail-closed negative controls
# ---------------------------------------------------------------------------


def test_negative_control_overwrite_provenance_conflict_and_divergent_payload() -> None:
    control = next(
        c for c in NEGATIVE_CONTROLS if c["control_id"] == "NC-ST01-OVERWRITE-PROVENANCE-CONFLICT"
    )
    prior_obs = copy.deepcopy(control["prior_observation"])
    mutated_obs = copy.deepcopy(control["mutated_observation"])

    prior_lineage = INGEST_LINEAGE.build_lineage(prior_obs)
    mutated_lineage = INGEST_LINEAGE.build_lineage(mutated_obs)
    store: dict[tuple[str, str], Any] = {}
    INGEST_LINEAGE.merge_into_store(store, prior_lineage)

    with pytest.raises(INGEST_LINEAGE.ProvenanceConflict) as exc_info:
        INGEST_LINEAGE.merge_into_store(store, mutated_lineage)
    assert exc_info.value.fields == control["expected"]["conflict_fields"]
    # Prior lineage remains intact and un-overwritten.
    assert store[prior_lineage.identity_key()] == prior_lineage

    # SimilarityIngest marks same-key mutation as divergent_payload and keeps first variant.
    sim = DEDUP_SIMILARITY.SimilarityIngest()
    first = sim.ingest(
        prior_obs["tenant_id"],
        prior_obs["source_id"],
        prior_obs["source_record_id"],
        prior_obs,
    )
    second = sim.ingest(
        mutated_obs["tenant_id"],
        mutated_obs["source_id"],
        mutated_obs["source_record_id"],
        mutated_obs,
    )
    assert first["classification"] == "new_observation"
    assert second["classification"] == control["expected"]["similarity_classification"]
    assert second["counts_as_observation"] is control["expected"]["similarity_counts_as_observation"]
    assert sim.records[0]["observed_at"] == prior_obs["observed_at"]


def test_negative_control_digest_mismatch_and_missing_observed_at() -> None:
    digest_ctrl = next(c for c in NEGATIVE_CONTROLS if c["control_id"] == "NC-ST01-DIGEST-MISMATCH")
    with pytest.raises(INGEST_LINEAGE.DigestMismatch) as exc_digest:
        INGEST_LINEAGE.build_lineage(copy.deepcopy(digest_ctrl["observation"]))
    assert exc_digest.value.code == digest_ctrl["expected"]["lineage_error"]

    missing_ts_ctrl = next(c for c in NEGATIVE_CONTROLS if c["control_id"] == "NC-ST01-MISSING-OBSERVED-AT")
    with pytest.raises(INGEST_LINEAGE.MissingObservedAt) as exc_ts:
        INGEST_LINEAGE.build_lineage(copy.deepcopy(missing_ts_ctrl["observation"]))
    assert exc_ts.value.code == missing_ts_ctrl["expected"]["lineage_error"]

    matcher = INGEST_MATCHING.build_from_fixture(PARENT_FIXTURE)
    with pytest.raises(INGEST_MATCHING.ObservationRefused) as exc_ingest:
        matcher.match(copy.deepcopy(missing_ts_ctrl["observation"]))
    assert missing_ts_ctrl["expected"]["ingest_missing_field"] in str(exc_ingest.value)
    assert matcher.queries == []


@pytest.mark.parametrize(
    "control_id",
    [
        "NC-ST01-DEVICE-UUID-IN-PRODUCT-FIELD",
        "NC-ST01-UNIT-SERIAL-IN-SMBIOS-PRODUCT",
    ],
)
def test_negative_control_unit_and_device_uuid_leaks_blocked_pre_query(control_id: str) -> None:
    control = next(c for c in NEGATIVE_CONTROLS if c["control_id"] == control_id)
    matcher = INGEST_MATCHING.build_from_fixture(PARENT_FIXTURE)
    record = matcher.match(copy.deepcopy(control["observation"]))
    expected = control["expected"]

    assert len(matcher.queries) == expected["queries_sent"] == 0
    assert record["catalog_id"] is None
    assert record["match_confidence"] is None
    assert record["quality_state"] == expected["quality_state"]
    assert record["quality_reasons"] == expected["quality_reasons"]


def test_negative_control_correlated_upstream_group_does_not_inflate_independence() -> None:
    control = next(
        c for c in NEGATIVE_CONTROLS if c["control_id"] == "NC-ST01-CORRELATED-UPSTREAM-GROUP-NO-INFLATION"
    )
    pair = SEPARATION_PAIRS[1]
    sim = DEDUP_SIMILARITY.SimilarityIngest(upstream_groups=control["upstream_groups"])
    results = []
    for obs in pair["observations"]:
        res = sim.ingest(
            obs["tenant_id"],
            obs["source_id"],
            obs["source_record_id"],
            {
                "device_id": obs["device_id"],
                "subject": "hardware.board",
                "observed_at": obs["observed_at"],
                "normalized_value": {
                    "catalog_id": pair["target_catalog_id"],
                    "product_id": pair["target_product_id"],
                },
                "raw_value": obs["raw_value"],
            },
        )
        results.append(res)

    expected = control["expected"]
    assert len(sim.records) == expected["stored_records"]
    assert results[1]["classification"] == expected["second_classification"]
    assert results[1]["confidence_effect"] == expected["second_confidence_effect"]
    assert (
        sim.independent_sources(
            control["tenant_id"],
            control["device_id"],
            "hardware.board",
            {"catalog_id": pair["target_catalog_id"], "product_id": pair["target_product_id"]},
        )
        == expected["independent_sources"]
    )


def test_negative_control_catalog_rejects_device_uuid_and_wrong_collection() -> None:
    control = next(
        c for c in NEGATIVE_CONTROLS if c["control_id"] == "NC-ST01-CATALOG-REJECTS-DEVICE-UUID-AND-TENANT"
    )
    hw_matcher = HW_MATCHING.HardwareCatalogMatcher()
    rev_engine = REV_CONFIDENCE.RevisionConfidenceEngine()
    expected = control["expected"]

    for item in control["forbidden_pairs"]:
        key, val = item["key"], item["value"]
        res_hw = hw_matcher.apply({
            "target_collection": "hardware_catalog",
            "operation": "register_model",
            "model": {"model_id": "model-st01-leak", "name": "Leak Test", key: val},
        })
        assert res_hw["disposition"] == "refused"
        assert res_hw["reason"] == expected["catalog_reason"]

        res_rev = rev_engine.apply({
            "target_collection": "hardware_catalog",
            "operation": "evaluate_revision_confidence",
            "observation": {"observation_id": "obs-st01-leak", "scope": "board", key: val},
        })
        assert res_rev["disposition"] == "refused"
        assert res_rev["reason"] == expected["catalog_reason"]

        mutated_catalog = copy.deepcopy(PARENT_FIXTURE["catalog_dataset"])
        mutated_catalog["products"][0][key] = val
        errors = HW_CATALOG_MODEL.validate(mutated_catalog)
        assert any(err.startswith("leak:") for err in errors), (key, errors)

    assert hw_matcher.apply({"target_collection": "user_data", "operation": "resolve_observation"}) == {
        "disposition": "refused",
        "reason": expected["wrong_collection_reason"],
    }
    assert rev_engine.apply({
        "target_collection": "hardware_catalog",
        "operation": "evaluate_revision_confidence",
        "observation": {
            "observation_id": "obs-st01-raw-bytes",
            "scope": "board",
            "raw_source_bytes": "c3ludGhldGljLXN0MDE=",
        },
    }) == {
        "disposition": "refused",
        "reason": expected["raw_bytes_reason"],
    }


def test_negative_control_provenance_cross_tenant_and_redacted_claim() -> None:
    control = next(
        c for c in NEGATIVE_CONTROLS if c["control_id"] == "NC-ST01-PROVENANCE-CROSS-TENANT-AND-REDACTION"
    )
    store = UAD_PROVENANCE.ProvenanceStore()
    perm = {
        "tenant_id": control["owning_tenant"],
        "purpose": "passive_discovery",
        "allowed_roles": ["uad_tenant_reader"],
    }
    origin = {
        "kind": "device_local",
        "tenant_id": control["owning_tenant"],
        "device_id": control["device_id"],
        "collector": "synthetic-dmi-probe",
        "locator": "var/dmi/board-m100.json",
    }
    raw_ref = store.put_raw(
        control["owning_tenant"],
        control["source_id"],
        control["source_record_id"],
        origin,
        b'{"board":"M100"}',
        perm,
        retain=True,
    )
    proj = store.project(
        control["owning_tenant"],
        raw_ref,
        control["parser"],
        control["parser_output"],
        control["redact"],
        perm,
    )

    with pytest.raises(UAD_PROVENANCE.ProvenanceError):
        store.claim(control["owning_tenant"], proj["projection_id"], "unit_serial")

    claim_id = store.claim(control["owning_tenant"], proj["projection_id"], "product")
    with pytest.raises(UAD_PROVENANCE.EvidenceInaccessible):
        store.trace(control["other_tenant"], claim_id)
    with pytest.raises(UAD_PROVENANCE.EvidenceInaccessible):
        store.get_raw(control["other_tenant"], "uad_tenant_reader", raw_ref["blob_id"])


def test_negative_control_hygiene_rejects_unapproved_or_non_synthetic_mutations() -> None:
    for field, bad_value in (
        ("synthetic_only", False),
        ("contains_real_pii_or_serials", True),
        ("operational_approval_granted", True),
        ("passive_discovery_only", False),
        ("compute_opt_in_granted", True),
        ("frozen_clock_utc", "2026-04-01T00:00:00Z"),
    ):
        mutated = copy.deepcopy(ST01_FIXTURE)
        mutated[field] = bad_value
        assert _validate_st01_hygiene(mutated), f"expected hygiene failure for {field}={bad_value!r}"


def test_negative_control_offline_spies_block_network_exec_and_sleep() -> None:
    with pytest.raises(AssertionError, match="socket.socket"):
        socket.socket()
    with pytest.raises(AssertionError, match="subprocess.run"):
        subprocess.run(["echo", "forbidden"], check=False)
    with pytest.raises(AssertionError, match="time.sleep"):
        time.sleep(0.001)
