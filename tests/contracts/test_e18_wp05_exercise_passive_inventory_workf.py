"""Offline E2E contract tests for passive inventory workflow (UAD-E18-WP05-T01, #1347).

Covers:
  - UAD-E18-WP05 (#1326): End-to-end testing from synthetic BOINC and Folding@home
    passive discovery through ingest, catalog resolution, and user-scoped dashboard.
  - UAD-E18-WP05-T01 (#1347): Two-tenant local fixture journey with a mocked
    process-launch recorder, zero live accounts, explicit unknown/unsupported
    capability preservation, three-collection isolation, and zero workload starts.
  - UAD-E18-WP05-T01-ST01 (#1369): Permission-revoked journey revoking the
    synthetic collection grant between observations and verifying typed denied
    status, zero subsequent collection, zero workload-control dispatch, and the
    documented resulting dashboard state.

100% offline, Python 3.12+ stdlib + pytest only, synthetic data only.
"""
from __future__ import annotations

import copy
import importlib.util
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
import tempfile
from typing import Any
import uuid

import pytest

ROOT = Path(__file__).resolve().parents[2]
HARNESS_PATH = (
    ROOT / "tests" / "contracts" / "e18_wp05_exercise_passive_inventory_workf.py"
)
FIXTURE_PATH = (
    ROOT / "tests" / "fixtures" / "quality" / "e18-wp05-passive-inventory-journey.json"
)


def _load_harness() -> Any:
    name = "e18_wp05_exercise_passive_inventory_workf"
    if name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(name, HARNESS_PATH)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load harness from {HARNESS_PATH}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


h = _load_harness()
FIXTURE = h.load_fixture(FIXTURE_PATH)


@pytest.fixture
def process_launch_recorder(monkeypatch: pytest.MonkeyPatch) -> Any:
    """Mocked process-launch recorder that traps any subprocess or os.system launch."""
    recorder = h.ProcessLaunchRecorder()

    def _trap(target: str):
        def _blocked(*args: Any, **kwargs: Any) -> Any:
            recorder.record_launch(target, args=repr(args), kwargs=repr(kwargs))
            raise AssertionError(f"forbidden process launch via {target}: {args!r}")

        return _blocked

    for attr in ("run", "Popen", "call", "check_call", "check_output"):
        monkeypatch.setattr(subprocess, attr, _trap(f"subprocess.{attr}"))
    monkeypatch.setattr(os, "system", _trap("os.system"))
    return recorder


# ---------------------------------------------------------------------------
# 1. Deliverables, repository layout, and synthetic-only hygiene
# ---------------------------------------------------------------------------


def test_deliverables_layout_and_synthetic_hygiene() -> None:
    assert HARNESS_PATH.is_file(), HARNESS_PATH
    assert FIXTURE_PATH.is_file(), FIXTURE_PATH
    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()
    assert not (ROOT / "tests" / "fixtures" / "__init__.py").exists()
    assert not (ROOT / "docs" / "__init__.py").exists()
    assert not (ROOT / "schemas" / "__init__.py").exists()
    assert not (ROOT / "db").exists()

    assert FIXTURE["work_item"] == "UAD-E18-WP05-T01"
    assert FIXTURE["parent_work_item"] == "UAD-E18-WP05"
    assert FIXTURE["subtask_work_item"] == "UAD-E18-WP05-T01-ST01"
    assert FIXTURE["issue"] == 1347
    assert FIXTURE["parent_issue"] == 1326
    assert FIXTURE["subtask_issue"] == 1369
    assert FIXTURE["synthetic_only"] is True
    assert FIXTURE["contains_real_pii_or_serials"] is False
    assert FIXTURE["live_accounts_used"] is False
    assert FIXTURE["passive_discovery_only"] is True
    assert FIXTURE["compute_opt_in_granted"] is False
    assert FIXTURE["pinned_revisions"]["boinc"] == h.boinc_rpc.PINNED_REVISION
    assert set(FIXTURE["tenants"]) == {"tenant_a", "tenant_b"}


# ---------------------------------------------------------------------------
# 2. Complete two-tenant E2E journey with mocked process-launch recorder
# ---------------------------------------------------------------------------


def test_two_tenant_e2e_passive_discovery_journey_from_ingest_to_dashboard(
    process_launch_recorder: Any,
) -> None:
    report = h.run_passive_inventory_journey(
        FIXTURE,
        process_recorder=process_launch_recorder,
        revoke_tenant_a_between_observations=False,
    )

    assert report["synthetic_only"] is True
    assert report["live_accounts_used"] is False
    assert report["workload_start_counter"] == 0
    assert report["process_launch_calls"] == []
    assert report["control_dispatch_calls"] == []
    assert process_launch_recorder.workload_start_counter == 0
    assert process_launch_recorder.launch_calls == []

    # Both passive adapters exercised offline without side effects.
    for tenant_key in ("tenant_a", "tenant_b"):
        t_cfg = FIXTURE["tenants"][tenant_key]
        probe = report["probes"][tenant_key]
        assert probe["boinc"]["connected_to"] == ("127.0.0.1", 31416)
        assert probe["boinc"]["sent_frame_count"] == 2
        assert probe["foldingathome"]["discovery_state"] == "ready"
        assert probe["foldingathome"]["side_effects"] == []
        assert probe["foldingathome"]["compute_control_plane_calls"] == 0

        # HTTP batch intake accepted all records on first submit and marked duplicates on retry.
        ingest = report["http_ingest"][tenant_key]
        expected_count = len(probe["v2_envelopes"])
        assert ingest["initial"]["receipt"]["counts"] == {
            "accepted": expected_count,
            "duplicate": 0,
            "conflict": 0,
            "rejected": 0,
        }
        assert ingest["retry"]["receipt"]["counts"] == {
            "accepted": 0,
            "duplicate": expected_count,
            "conflict": 0,
            "rejected": 0,
        }

        # Read APIs return tenant-scoped installations and observations with redacted raw evidence.
        view = report["tenant_views"][tenant_key]
        api_obs_items = view["api_observations"]["items"]
        assert {item["device_id"] for item in api_obs_items} == {t_cfg["device_id"]}
        assert {item["source"]["source_namespace"] for item in api_obs_items} == {
            "boinc",
            "foldingathome",
        }
        assert all(item["raw_evidence"]["disposition"] == "redacted" for item in api_obs_items)
        for item in api_obs_items:
            assert item["source"]["source_id"]
            assert item["source"]["source_record_id"]
            assert item["source"]["collector_version"]
            assert item["timestamps"]["ingested_at"]

        api_inst_items = view["api_installations"]["items"]
        assert len(api_inst_items) == 2
        assert {item["software"]["name"] for item in api_inst_items} == {
            "BOINC Client",
            "Folding@home Client",
        }
        assert all(item["state"] == "observed" for item in api_inst_items)

        # Dashboard overview, installations, evidence, and consent views match tenant scope.
        overview = view["dashboard_overview"]
        assert overview["scope"]["tenant_id"] == t_cfg["tenant_id"]
        assert overview["scope"]["plane"] == "private_user_device"
        assert overview["status"] == "ready"
        assert overview["coverage_summary"]["implied_full_inventory"] is False

        inst_dash = view["dashboard_installations"]
        assert inst_dash["access"]["status"] == "authorized"
        assert inst_dash["capabilities"] == {"read_only": True, "actions": []}
        assert inst_dash["content"]["summary"]["implied_full_inventory"] is False
        sw_names = {item["software"]["name"] for item in inst_dash["content"]["installations"]}
        assert {"BOINC Client", "Folding@home Client"} <= sw_names

        ev_dash = view["dashboard_evidence"]
        assert ev_dash["access"]["status"] == "authorized"
        assert ev_dash["capabilities"]["passive_only"] is True
        assert ev_dash["capabilities"]["actions"] == []
        assert ev_dash["content"]["panel"]["summary"]["raw_payload_returned"] is False

        consent_dash = view["dashboard_consent"]
        assert consent_dash["access"]["allowed"] is True
        assert consent_dash["workload_dispatch"]["emitted_count"] == 0
        assert consent_dash["items"][0]["status"] == "active"
        assert consent_dash["items"][0]["authorizes_work_execution"] is False

    # Six-stage pipeline processed all 4 v1 observations across 2 tenants consistently.
    assert report["pipeline_durable"]["raw_count"] == 4
    assert report["pipeline_durable"]["observations_count"] == 4
    assert report["pipeline_durable"]["outbox_states"] == ["published"]
    assert set(report["pipeline_durable"]["projection_states"].values()) == {"consistent"}

    # Nullable observed_at for tenant_a stays unknown and is never copied from ingested_at.
    tenant_a_obs = report["tenant_views"]["tenant_a"]["api_observations"]["items"]
    null_time_obs = [
        o for o in tenant_a_obs
        if o["source"]["source_record_id"] == FIXTURE["tenants"]["tenant_a"]["null_observed_at_record"]["source_record_id"]
    ]
    assert len(null_time_obs) == 1
    assert null_time_obs[0]["timestamps"]["observed_at"] is None
    assert null_time_obs[0]["timestamps"]["observed_at_status"] == "unknown"
    assert null_time_obs[0]["timestamps"]["ingested_at"] is not None

    tenant_a_ev = report["tenant_views"]["tenant_a"]["dashboard_evidence"]
    fah_claims = [
        c
        for f in tenant_a_ev["content"]["panel"]["details"]["fields"]
        for c in f["claims"]
        if c["source_kind"] == "foldingathome"
    ]
    assert len(fah_claims) == 1
    assert fah_claims[0]["timestamps"]["observed_at"] is None
    assert fah_claims[0]["timestamps"]["observed_time_status"] == "unknown"
    assert "unknown_observed_time" in fah_claims[0]["uncertainty"]["labels"]


# ---------------------------------------------------------------------------
# 3. Unrecognized capabilities & unsupported inputs stay unknown/unsupported
# ---------------------------------------------------------------------------


def test_unrecognized_capability_and_unsupported_inputs_stay_unknown(
    process_launch_recorder: Any,
) -> None:
    report = h.run_passive_inventory_journey(
        FIXTURE,
        process_recorder=process_launch_recorder,
        revoke_tenant_a_between_observations=False,
    )

    for tenant_key in ("tenant_a", "tenant_b"):
        expected_field = FIXTURE["tenants"][tenant_key]["unrecognized_capability"]["field_name"]
        norm = report["normalizer_outputs"][tenant_key]["normalized"]
        assert norm["observation"]["verification_state"] == "unknown"
        assert norm["observation"]["unrecognized_label"] == expected_field
        assert norm["observation"]["typed_value"]["value"] is None
        assert norm["observation"]["typed_value"]["value_type"] == "null"
        assert report["normalizer_outputs"][tenant_key]["projection_unit_leaks"] == []

        # Hardware & software catalog resolution leaves unrecognized items unmatched/unknown.
        hw_unrec = report["catalog_resolutions"][tenant_key]["hw_unrecognized"]
        assert hw_unrec["catalog_id"] is None
        assert hw_unrec["match_confidence"] is None
        assert hw_unrec["quality_state"] == "unknown"

        sw_unrec = report["catalog_resolutions"][tenant_key]["sw_unrecognized"]
        assert sw_unrec["product_id"] is None
        assert sw_unrec["version_id"] is None

        # Dashboard installations view keeps unrecognized software unmatched & state unknown.
        inst_items = report["tenant_views"][tenant_key]["dashboard_installations"]["content"]["installations"]
        unrec_items = [i for i in inst_items if i["software"]["catalog_status"] == "unmatched"]
        assert len(unrec_items) == 1
        assert unrec_items[0]["state"] == "unknown"
        assert unrec_items[0]["software"]["catalog_id"] is None
        assert unrec_items[0]["software"]["match_confidence"] is None
        assert unrec_items[0]["uncertainty"]["removal_implied"] is False

    # Tenant B's ambiguous hardware (missing board revision) stays partial/null, never guessed.
    hw_b_fah = report["catalog_resolutions"]["tenant_b"]["sw_fah"]
    assert hw_b_fah["license_state"] == "unconfirmed"  # preserved, never forced

    # Coercing an unknown capability to 0 or False fails fail-closed validation.
    coerced_v1 = {
        "source_id": FIXTURE["tenants"]["tenant_a"]["boinc"]["source_id"],
        "source_record_id": "synthetic-coerced-unknown-001",
        "device_id": FIXTURE["tenants"]["tenant_a"]["device_id"],
        "observation_id": "9a000000-0000-4000-8000-000000000999",
        "observed_at": "2026-03-01T11:55:00Z",
        "ingested_at": "2026-03-01T11:55:02Z",
        "collector_version": "boinc-passive-synthetic-1.0.0",
        "schema_version": "1.0.0",
        "raw_value": {"p_ncpus": 8},
        "normalized_value": {
            "field_name": "quantum_coprocessor_slots",
            "value": 0,
            "value_state": "unknown",
            "permission_state": "granted",
            "specificity": "heuristic_label",
            "passive_only": True,
        },
        "catalog_id": None,
        "match_confidence": None,
    }
    coerced_res = h.env_validator.validate_observation(coerced_v1, source="boinc")
    assert coerced_res["valid"] is False
    assert any(err["code"] == "explicit_unknown_requires_null" for err in coerced_res["errors"])

    # Unsupported inputs are explicitly recorded as rejected/unsupported.
    unsupported = {u["id"]: u for u in report["unsupported_inputs"]}
    assert unsupported["boinc-mutating-rpc"]["status"] == "rejected"
    assert unsupported["boinc-mutating-rpc"]["sent_frames"] == 0
    assert unsupported["fah-legacy-v7-client"]["status"] == "unsupported"
    assert unsupported["fah-legacy-v7-client"]["side_effects"] == []
    assert unsupported["fah-unknown-read-route"]["status"] == "unsupported"
    assert "unsupported_schema_version" in unsupported["unsupported-envelope-schema-version"]["errors"]
    assert "unsupported_source" in unsupported["unregistered-source-adapter"]["errors"]
    assert report["workload_start_counter"] == 0


# ---------------------------------------------------------------------------
# 4. Three-collection isolation & shared catalog boundary checks
# ---------------------------------------------------------------------------


def test_three_collection_isolation_and_catalog_plane_boundaries(
    process_launch_recorder: Any,
) -> None:
    report = h.run_passive_inventory_journey(
        FIXTURE,
        process_recorder=process_launch_recorder,
        revoke_tenant_a_between_observations=False,
    )
    assert report["hw_catalog_query_leaks"] == []
    assert report["sw_catalog_query_leaks"] == []
    assert report["shared_catalog_api"]["hardware_status"] == 200
    assert report["shared_catalog_api"]["software_status"] == 200

    # Unit identifier embedded in product name is intercepted before touching hardware_catalog.
    hw_fixture = h.hw_matcher_mod.load_fixture(h.HW_MATCHING_FIXTURE_PATH)
    hw_matcher = h.hw_matcher_mod.build_from_fixture(hw_fixture)
    leaked_obs = {
        "tenant_id": FIXTURE["tenants"]["tenant_a"]["tenant_id"],
        "device_id": FIXTURE["tenants"]["tenant_a"]["device_id"],
        "observation_id": "9a000000-0000-4000-8000-000000000888",
        "unit": FIXTURE["tenants"]["tenant_a"]["unit"],
        "product": {"name": f"Board {FIXTURE['tenants']['tenant_a']['unit']['hostname']}"},
        "observed_at": "2026-03-01T11:55:00Z",
    }
    leaked_res = hw_matcher.match(leaked_obs)
    assert leaked_res["catalog_id"] is None
    assert leaked_res["quality_reasons"] == ["unit_identifier_in_product_field"]
    assert hw_matcher.queries == []

    # Shared catalog APIs fail closed if any tenant_id is present in context or query.
    sw_store = h.sw_catalog_api.SoftwareCatalogStore(
        h.sw_catalog_api.load_fixture(h.SW_CATALOG_API_FIXTURE_PATH)["catalog"]
    )
    hw_store = h.hw_catalog_api.HardwareCatalogStore(
        h.hw_catalog_api.load_fixture(h.HW_CATALOG_API_FIXTURE_PATH)["catalog"]
    )
    cursor_secret = secrets.token_bytes(32)
    priv_ctx = h.RequestContext(
        request_id="req-e18-wp05-cat-leak",
        plane=h.Plane.PRIVATE_USER_DEVICE,
        tenant_id=FIXTURE["tenants"]["tenant_a"]["tenant_id"],
    )
    hw_denied = h.hw_catalog_api.serve(
        hw_store,
        method="GET",
        path="/api/v1/hardware/catalog/products",
        context=priv_ctx,
        principal_kind=h.PrincipalKind.INTERACTIVE_USER,
        scopes={"catalog:read"},
        secret=cursor_secret,
        now=FIXTURE["now_epoch"],
    )
    sw_denied = h.sw_catalog_api.serve(
        sw_store,
        method="GET",
        path="/api/v1/software/catalog/products",
        context=h.RequestContext(request_id="req-e18-wp05-sw-leak", plane=h.Plane.SHARED_CATALOG),
        principal_kind=h.PrincipalKind.INTERACTIVE_USER,
        scopes={"catalog:read"},
        secret=cursor_secret,
        query={"tenant_id": FIXTURE["tenants"]["tenant_a"]["tenant_id"]},
        now=FIXTURE["now_epoch"],
    )
    assert hw_denied.http_status == 403
    assert hw_denied.document["code"] == "UAD_AUTH_TENANT_MISMATCH"
    assert sw_denied.http_status == 403
    assert sw_denied.document["code"] == "UAD_AUTH_TENANT_MISMATCH"


# ---------------------------------------------------------------------------
# 5. Cross-tenant isolation & passive boundary negative controls
# ---------------------------------------------------------------------------


def test_cross_tenant_isolation_across_ingest_api_and_dashboard(
    process_launch_recorder: Any,
) -> None:
    report = h.run_passive_inventory_journey(
        FIXTURE,
        process_recorder=process_launch_recorder,
        revoke_tenant_a_between_observations=False,
    )
    ta = FIXTURE["tenants"]["tenant_a"]
    tb = FIXTURE["tenants"]["tenant_b"]

    # Cross-tenant HTTP ingest fails closed with 403 mixed_tenant and writes zero rows.
    signing_secret = secrets.token_bytes(32)
    now_dt = h.datetime.fromtimestamp(FIXTURE["now_epoch"], tz=h.timezone.utc)
    id_store = h.StubIdentityStore()
    id_store.register(
        h.IdentityRecord(
            "cred-b-cross",
            h.PrincipalType.COLLECTOR_SERVICE,
            tb["tenant_id"],
            device_id=tb["device_id"],
        )
    )
    resolver = h.PrincipalResolver(
        expected_issuer=h.ISSUER,
        expected_audience=h.AUDIENCE,
        keyring={
            "kid-cross": h.SigningKeyRecord(
                "kid-cross",
                signing_secret,
                h.datetime(2026, 1, 1, tzinfo=h.timezone.utc),
                h.datetime(2027, 1, 1, tzinfo=h.timezone.utc),
            )
        },
        identity_store=id_store,
    )
    token_b = h.sign_identity_token(
        {
            "iss": h.ISSUER,
            "aud": h.AUDIENCE,
            "iat": FIXTURE["now_epoch"] - 60,
            "exp": FIXTURE["now_epoch"] + 3600,
            "principal_type": "collector_service",
            "tenant_id": tb["tenant_id"],
            "device_id": tb["device_id"],
            "collector_id": "collector-b",
            "credential_id": "cred-b-cross",
            "collector_type": "boinc",
            "scopes": ["ingest:write"],
        },
        kid="kid-cross",
        secret=signing_secret,
    )
    with tempfile.TemporaryDirectory(prefix="uad-e18-wp05-cross-") as tmp_str:
        sink = h.ingest_http.SqliteObservationSink(str(Path(tmp_str) / "cross.sqlite3"))
        try:
            ep = h.ingest_http.ObservationsEndpoint(resolver, sink, lambda: now_dt)
            spoofed_env = copy.deepcopy(report["probes"]["tenant_a"]["v2_envelopes"][0])
            batch = {
                "batch_version": "1.0.0",
                "batch_id": str(uuid.uuid4()),
                "observations": [spoofed_env],
            }
            resp = ep.handle(
                "POST",
                {"Content-Type": "application/json", "Authorization": f"Bearer {token_b}"},
                json.dumps(batch).encode("utf-8"),
            )
            assert resp.status == 403
            assert resp.body["error"]["code"] == "mixed_tenant"
            assert sink.count() == 0
        finally:
            sink.db.close()

    # Cross-tenant dashboard views fail closed (Overview/Installations/Consent).
    with pytest.raises(h.overview_mod.OverviewSecurityError):
        h.overview_mod.build_overview(
            {
                "tenant_id": ta["tenant_id"],
                "generated_at": FIXTURE["now_iso"],
                "sections": {
                    "devices": {"source": "s", "refreshed_at": FIXTURE["now_iso"], "status": "ok", "count": 0, "sources": {"reported": 1, "expected": 1}, "items": []},
                    "software_installs": {"source": "s", "refreshed_at": FIXTURE["now_iso"], "status": "ok", "count": 0, "sources": {"reported": 1, "expected": 1}, "items": []},
                    "observations": {"source": "s", "refreshed_at": FIXTURE["now_iso"], "status": "ok", "count": 0, "sources": {"reported": 1, "expected": 1}, "items": []},
                },
            },
            current_tenant_id=tb["tenant_id"],
            now=FIXTURE["now_epoch"],
        )

    cross_inst = h.installations_mod.build_installations_list(
        {
            "membership": {"status": "active", "tenant_id": tb["tenant_id"]},
            "device": {
                "selection_key": ta["selection_key"],
                "tenant_id": ta["tenant_id"],
                "device_id": ta["device_id"],
                "display_name": ta["device_display_name"],
                "platform": ta["platform"],
            },
            "sources": {},
            "profiles": [],
            "installations": [],
        },
        path=f"/devices/{ta['selection_key']}/installations",
        current_tenant_id=tb["tenant_id"],
        now=FIXTURE["now_epoch"],
    )
    assert cross_inst["access"]["status"] == "denied"
    assert cross_inst["content"]["installations"] == []
    assert report["cross_tenant_api_checks"] == {
        "cross_path_status": 403,
        "cross_path_code": "UAD_AUTH_TENANT_MISMATCH",
        "cross_obs_obj_status": 404,
        "cross_obs_obj_code": "UAD_RESOURCE_NOT_FOUND",
        "cross_inst_obj_status": 404,
        "cross_inst_obj_code": "UAD_RESOURCE_NOT_FOUND",
    }
    assert process_launch_recorder.workload_start_counter == 0


def test_conflicting_sources_and_raw_payload_redaction_in_dashboard(
    process_launch_recorder: Any,
) -> None:
    ta = FIXTURE["tenants"]["tenant_a"]
    boinc_cfg = ta["boinc"]
    fah_cfg = ta["foldingathome"]

    # Pipeline keeps conflicting values from BOINC (8) vs FAH (16) without silent coercion.
    durable = h.pipeline_mod.Durable()
    pipe = h.pipeline_mod.Pipeline(
        durable,
        sources=[
            h.pipeline_mod.Source(boinc_cfg["source_id"], "boinc", frozenset({"label", "logical_cpus"}), True),
            h.pipeline_mod.Source(fah_cfg["source_id"], "fah", frozenset({"label", "threads"}), True),
        ],
        credentials=[h.pipeline_mod.Credential("cred-conflict", ta["tenant_id"], ta["device_id"])],
    )
    pipe.submit(
        "cred-conflict",
        json.dumps(
            {
                "source_id": boinc_cfg["source_id"],
                "source_record_id": "synthetic-conflict-boinc",
                "device_id": ta["device_id"],
                "observation_id": "9a000000-0000-4000-8000-000000000501",
                "observed_at": boinc_cfg["observed_at"],
                "ingested_at": boinc_cfg["ingested_at"],
                "collector_version": boinc_cfg["collector_version"],
                "schema_version": "1.0.0",
                "raw_value": {"label": "Example CPU X100", "logical_cpus": 8},
                "normalized_value": {"kind": "cpu", "logical_processors": 8},
                "catalog_id": None,
                "match_confidence": None,
            }
        ).encode("utf-8"),
    )
    pipe.submit(
        "cred-conflict",
        json.dumps(
            {
                "source_id": fah_cfg["source_id"],
                "source_record_id": "synthetic-conflict-fah",
                "device_id": ta["device_id"],
                "observation_id": "9a000000-0000-4000-8000-000000000502",
                "observed_at": fah_cfg["observed_at"],
                "ingested_at": fah_cfg["ingested_at"],
                "collector_version": fah_cfg["collector_version"],
                "schema_version": "1.0.0",
                "raw_value": {"label": "Example CPU X100", "threads": 16},
                "normalized_value": {"kind": "cpu", "logical_processors": 16},
                "catalog_id": None,
                "match_confidence": None,
            }
        ).encode("utf-8"),
    )
    pipe.run_until_idle()
    proj = durable.projections[(ta["tenant_id"], ta["device_id"], "cpu")]
    assert proj["state"] == "conflicting"
    assert len(proj["observations"]) == 2

    # Evidence panel keeps both claims, sets display_value=None, and strips raw_excerpt/serial_number.
    ev_view = h.evidence_mod.build_source_evidence_panel(
        {
            "membership": {"status": "active", "tenant_id": ta["tenant_id"], "scopes": ["tenant:read"]},
            "device": {
                "selection_key": ta["selection_key"],
                "tenant_id": ta["tenant_id"],
                "sources": {
                    "boinc": {"source_kind": "boinc", "source_type": "passive_rpc", "status": "ok", "refreshed_at": boinc_cfg["ingested_at"], "expected": True},
                    "foldingathome": {"source_kind": "foldingathome", "source_type": "passive_websocket", "status": "ok", "refreshed_at": fah_cfg["ingested_at"], "expected": True},
                },
                "claims": [
                    {
                        "claim_id": "c-conflict-boinc",
                        "field": "cpu.cores",
                        "value": 8,
                        "source_id": "boinc",
                        "source_record_id": "synthetic-conflict-boinc",
                        "observed_at": boinc_cfg["observed_at"],
                        "ingested_at": boinc_cfg["ingested_at"],
                        "confidence_tier": "evidence_backed",
                        "precision": "exact",
                        "serial_number": "SYNTHETIC-HIDDEN-SN-01",
                        "evidence": {
                            "raw_ref_id": "ref-syn-boinc-conflict",
                            "expires_at": "2026-06-01T00:00:00Z",
                            "collector_version": boinc_cfg["collector_version"],
                            "schema_version": "1.0.0",
                            "raw_excerpt": "SYNTHETIC-HIDDEN-RAW-XML",
                        },
                    },
                    {
                        "claim_id": "c-conflict-fah",
                        "field": "cpu.cores",
                        "value": 16,
                        "source_id": "foldingathome",
                        "source_record_id": "synthetic-conflict-fah",
                        "observed_at": fah_cfg["observed_at"],
                        "ingested_at": fah_cfg["ingested_at"],
                        "confidence_tier": "evidence_backed",
                        "precision": "exact",
                        "evidence": {
                            "raw_ref_id": "ref-syn-fah-conflict",
                            "expires_at": "2026-06-01T00:00:00Z",
                            "collector_version": fah_cfg["collector_version"],
                            "schema_version": "1.0.0",
                        },
                    },
                ],
            },
        },
        path=f"/devices/{ta['selection_key']}/evidence/source?panel=open",
        current_tenant_id=ta["tenant_id"],
        now=FIXTURE["now_epoch"],
    )
    cpu_field = ev_view["content"]["panel"]["details"]["fields"][0]
    assert cpu_field["conflict"]["has_conflict"] is True
    assert cpu_field["conflict"]["coerced"] is False
    assert cpu_field["display_value"] is None
    assert len(cpu_field["claims"]) == 2
    assert cpu_field["withheld_fields"] == ["raw_excerpt", "serial_number"]
    serialized = json.dumps(ev_view)
    assert "SYNTHETIC-HIDDEN-SN-01" not in serialized
    assert "SYNTHETIC-HIDDEN-RAW-XML" not in serialized
    assert process_launch_recorder.workload_start_counter == 0


def test_passive_boundary_and_workload_key_negative_controls(
    process_launch_recorder: Any,
) -> None:
    ta = FIXTURE["tenants"]["tenant_a"]

    # Pipeline rejects workload keys and non-passive source registration.
    durable = h.pipeline_mod.Durable()
    with pytest.raises(h.pipeline_mod.PassiveBoundaryViolation):
        h.pipeline_mod.Pipeline(
            durable,
            sources=[
                h.pipeline_mod.Source(
                    source_id=ta["boinc"]["source_id"],
                    namespace="boinc",
                    allowlist=frozenset({"label"}),
                    passive=False,
                )
            ],
            credentials=[],
        )

    pipe = h.pipeline_mod.Pipeline(
        durable,
        sources=[
            h.pipeline_mod.Source(
                source_id=ta["boinc"]["source_id"],
                namespace="boinc",
                allowlist=frozenset({"label", "logical_cpus", "enable_compute"}),
                passive=True,
            )
        ],
        credentials=[
            h.pipeline_mod.Credential("cred-a", ta["tenant_id"], ta["device_id"])
        ],
    )
    bad_env = {
        "source_id": ta["boinc"]["source_id"],
        "source_record_id": "synthetic-workload-key-attack",
        "device_id": ta["device_id"],
        "observation_id": "9a000000-0000-4000-8000-000000000777",
        "observed_at": ta["boinc"]["observed_at"],
        "ingested_at": ta["boinc"]["ingested_at"],
        "collector_version": ta["boinc"]["collector_version"],
        "schema_version": "1.0.0",
        "raw_value": {"label": "Example CPU", "enable_compute": True},
        "normalized_value": {"kind": "cpu", "logical_processors": 8},
        "catalog_id": None,
        "match_confidence": None,
    }
    with pytest.raises(h.pipeline_mod.PassiveBoundaryViolation):
        pipe.submit("cred-a", json.dumps(bad_env).encode("utf-8"))

    # FAH passive frame guard rejects command frames.
    with pytest.raises(h.fah_client.BoundaryError):
        h.fah_client.assert_passive_frame({"cmd": "state", "action": "fold"})

    # Rollout controller blocks compute_participation consent via passive path.
    ctrl = h.rollout_mod.PassiveCollectorRolloutController(h.rollout_mod.load_manifest())
    ctrl.register_device(ta["tenant_id"], ta["device_id"], ta["platform"], tenant_enabled=True)
    blocked = ctrl.grant_consent(
        ta["tenant_id"], ta["device_id"], "boinc", capability="compute_participation"
    )
    assert blocked["accepted"] is False
    assert blocked["status"] == h.rollout_mod.STATUS_COMPUTE_OPT_IN_BLOCKED
    assert process_launch_recorder.workload_start_counter == 0


# ---------------------------------------------------------------------------
# 6. ST01 (#1369): Permission-revoked journey between observations
# ---------------------------------------------------------------------------


def test_st01_permission_revoked_between_observations_and_dashboard_state(
    process_launch_recorder: Any,
) -> None:
    report = h.run_passive_inventory_journey(
        FIXTURE,
        process_recorder=process_launch_recorder,
        revoke_tenant_a_between_observations=True,
    )

    # Zero workload starts or process launches anywhere in the revocation journey.
    assert report["workload_start_counter"] == 0
    assert report["process_launch_calls"] == []
    assert report["control_dispatch_calls"] == []
    assert process_launch_recorder.workload_start_counter == 0

    # Observation 1 (before revocation) succeeded passively.
    obs1 = report["collection_gates"]["tenant_a"]["observation_1"]
    assert obs1["boinc"]["status"] == h.rollout_mod.STATUS_ALLOWED
    assert obs1["boinc"]["read_attempts"] == 1
    assert obs1["boinc"]["jobs_launched"] == 0
    assert obs1["foldingathome"]["status"] == h.rollout_mod.STATUS_ALLOWED
    assert obs1["foldingathome"]["read_attempts"] == 1
    assert obs1["foldingathome"]["jobs_launched"] == 0

    # Revocation & Observation 2 (after revocation) produce typed denied status,
    # zero subsequent collection, and zero workload-control dispatch.
    rev_out = report["revocation_outcomes"]["tenant_a"]
    assert rev_out["revoke_actions"]["boinc"]["status"] == h.rollout_mod.STATUS_CONSENT_REVOKED
    assert rev_out["revoke_actions"]["boinc"]["jobs_launched"] == 0
    assert rev_out["revoke_actions"]["boinc"]["prompt_suppressed"] is True

    obs2 = rev_out["observation_2_attempt"]
    assert obs2["boinc"]["status"] == h.rollout_mod.STATUS_CONSENT_REVOKED
    assert obs2["boinc"]["read_attempts"] == 0
    assert obs2["boinc"]["transmission_attempts"] == 0
    assert obs2["boinc"]["jobs_launched"] == 0
    assert obs2["boinc"]["prompt_emitted"] is False
    assert obs2["foldingathome"]["status"] == h.rollout_mod.STATUS_CONSENT_REVOKED
    assert obs2["foldingathome"]["read_attempts"] == 0
    assert obs2["foldingathome"]["transmission_attempts"] == 0
    assert obs2["foldingathome"]["jobs_launched"] == 0
    assert obs2["foldingathome"]["prompt_emitted"] is False
    assert obs2["transmissions_sent"] == 0

    # Consent revocation & workload-control dispatch gate fail closed.
    assert rev_out["consent_revocation"]["history_retained"] is True
    assert rev_out["consent_revocation"]["workload_requests_emitted"] == 0
    assert rev_out["consent_revocation"]["record"]["status"] == "revoked"
    assert rev_out["consent_revocation"]["record"]["authorized"] is False
    assert rev_out["workload_dispatch_gate"]["allowed"] is False

    # Documented resulting dashboard state for tenant_a:
    ta_views = report["tenant_views"]["tenant_a"]

    # (a) Consent dashboard: revoked status, zero dispatch, historical record retained.
    consent_dash = ta_views["dashboard_consent"]
    assert consent_dash["workload_dispatch"]["emitted_count"] == 0
    assert len(consent_dash["items"]) == 1
    assert consent_dash["items"][0]["status"] == "revoked"
    assert consent_dash["items"][0]["authorized"] is False
    assert consent_dash["items"][0]["authorizes_work_execution"] is False

    # (b) Home overview: observations section shows typed denied status with 0 items.
    overview_dash = ta_views["dashboard_overview"]
    assert overview_dash["status"] == "partial"
    assert overview_dash["coverage_summary"]["denied_sections"] == 1
    obs_section = next(s for s in overview_dash["sections"] if s["section"] == "observations")
    assert obs_section["status"] == "denied"
    assert obs_section["count"] == 0
    assert obs_section["items"] == []

    # (c) Installations dashboard: permission_lost=True, visibility=denied, and
    # Folding@home does NOT silently infer "removed" after permission revocation.
    inst_dash = ta_views["dashboard_installations"]
    assert inst_dash["content"]["visibility"]["status"] == "denied"
    assert inst_dash["content"]["visibility"]["permission_lost"] is True
    assert inst_dash["capabilities"] == {"read_only": True, "actions": []}
    caveat_codes = {c["code"] for c in inst_dash["content"]["caveats"]}
    assert "permission_lost:boinc" in caveat_codes
    assert "permission_lost:foldingathome" in caveat_codes
    fah_inst = next(
        i
        for i in inst_dash["content"]["installations"]
        if i["software"]["name"] == "Folding@home Client"
    )
    assert fah_inst["state"] == "unknown"
    assert fah_inst["uncertainty"]["removal_implied"] is False
    assert "observation_permission_lost" in fah_inst["uncertainty"]["reasons"]

    # (d) Evidence dashboard: degraded/denied source caveats preserved, raw withheld, no actions.
    ev_dash = ta_views["dashboard_evidence"]
    ev_caveats = {c["code"] for c in ev_dash["content"]["caveats"]}
    assert "denied_source:boinc" in ev_caveats
    assert "denied_source:foldingathome" in ev_caveats
    assert ev_dash["content"]["panel"]["summary"]["raw_payload_returned"] is False
    assert ev_dash["capabilities"]["actions"] == []

    # Tenant B (which was NOT revoked) remains unaffected, authorized, and without permission loss.
    tb_views = report["tenant_views"]["tenant_b"]
    assert tb_views["dashboard_overview"]["status"] == "ready"
    assert tb_views["dashboard_consent"]["items"][0]["status"] == "active"
    assert tb_views["dashboard_installations"]["content"]["visibility"]["permission_lost"] is False
    assert tb_views["dashboard_installations"]["content"]["visibility"]["status"] != "denied"
