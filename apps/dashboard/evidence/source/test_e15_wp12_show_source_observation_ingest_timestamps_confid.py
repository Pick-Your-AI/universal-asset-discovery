"""Offline tests for the on-demand source attribution & evidence panel (E15-12, UAD-E15-WP12-T01, #1145).

Stdlib-only (Python 3.12+); runs completely offline with synthetic fixtures.
Covers every acceptance criterion and testing requirement:
- on-demand disclosure (closed by default; expanded only on demand)
- synthetic hidden raw excerpt & forbidden identity/raw fields never returned
- multiple sources (conflicts without silent coercion, policy_decision, ties, agreement)
- inaccessible retention tombstones (raw_data & projected_history, expired_ttl & expired_consent)
- expired raw references (withholding raw_ref_id while preserving lineage)
- retained uncertainty labels when authorized (unverified, unknown confidence, unknown observed_at,
  imprecise value, degraded source, unresolved catalog match, unknown revision)
- source, observation, and ingest timestamp preservation & UTC normalization
- fail-closed tenant access denials, URL/query safety, WCAG 2.2 AA semantics,
  passive-only boundaries, malformed payload rejection, and contract document sync.
"""

from __future__ import annotations

import copy
import importlib.util
import json
from pathlib import Path
import random
import sys
import tempfile

import pytest

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[3]
PACKAGES_DIR = ROOT / "packages"
for _p in (str(ROOT), str(PACKAGES_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

MODULE_NAME = "e15_wp12_show_source_observation_ingest_timestamps_confid_model"
MODULE_PATH = HERE / f"{MODULE_NAME}.py"


def _load_model():
    spec = importlib.util.spec_from_file_location(MODULE_NAME, MODULE_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


model = _load_model()

from apps.dashboard.architecture.shell import dashboard_a11y as shell_a11y  # noqa: E402
from apps.dashboard.architecture.shell import dashboard_security as shell_security  # noqa: E402

FIXTURE_PATH = HERE / "fixtures.json"
DOC_PATH = ROOT / "docs/architecture/contracts/e15-12-evidence-source.md"


def _fixture():
    return model.load_fixture(FIXTURE_PATH)


def _payload(fixture, case):
    return model.apply_patch(copy.deepcopy(fixture["base"]), case["patch"])


def _case(fixture, case_id):
    return next(c for c in fixture["cases"] if c["id"] == case_id)


def _build(fixture, case, *, path=None, on_demand=None):
    raw_path = path or case.get("path") or "/devices/{selection_key}/evidence/source?panel=open"
    resolved_path = raw_path.replace("{selection_key}", fixture["selection_key"])
    return model.build_source_evidence_panel(
        _payload(fixture, case),
        path=resolved_path,
        current_tenant_id=fixture["tenants"]["tenant_a"],
        now=fixture["now"],
        on_demand=on_demand,
    )


def _field(document, field_name):
    details = document["content"]["panel"]["details"]
    assert details is not None
    return next(f for f in details["fields"] if f["field"] == field_name)


def _caveat_codes(document):
    return [c["code"] for c in document["content"]["caveats"]]


def _block(text, name):
    begin, end = f"<!-- BEGIN {name} -->", f"<!-- END {name} -->"
    assert text.count(begin) == 1 and text.count(end) == 1, name
    return text.split(begin, 1)[1].split(end, 1)[0].strip("\n")


def test_fixture_cases():
    fixture = _fixture()
    for case in fixture["cases"]:
        doc = _build(fixture, case)
        expected = case["expected"]
        assert doc["access"]["status"] == expected["access"], case["id"]
        assert doc["content"]["state"] == expected["state"], case["id"]

        codes = _caveat_codes(doc)
        for code in expected.get("caveats", []):
            assert code in codes, (case["id"], code, codes)

        serialized = json.dumps(doc)
        for forbidden in expected.get("forbidden_substrings", []):
            assert forbidden not in serialized, (case["id"], forbidden)

        if expected["access"] == "authorized":
            panel = doc["content"]["panel"]
            assert panel["expanded"] is expected["expanded"], case["id"]
            assert panel["rendered_on_demand"] is expected["expanded"], case["id"]
            assert panel["raw_evidence_policy"]["raw_payload_returned"] is False
            assert panel["summary"]["raw_payload_returned"] is False

            if expected["expanded"]:
                details = panel["details"]
                assert details is not None, case["id"]
                conflicting = [
                    f["field"]
                    for f in details["fields"]
                    if f["conflict"]["has_conflict"]
                ]
                assert conflicting == expected["conflicting_fields"], case["id"]

                all_uncertainty = {
                    lbl
                    for f in details["fields"]
                    for lbl in f["uncertainty"]["labels"]
                }
                for lbl in expected.get("uncertainty_labels", []):
                    assert lbl in all_uncertainty, (case["id"], lbl, all_uncertainty)

                all_withheld = {
                    w
                    for f in details["fields"]
                    for w in f["withheld_fields"]
                }
                for w in expected.get("withheld_fields", []):
                    assert w in all_withheld, (case["id"], w, all_withheld)
            else:
                assert panel["details"] is None, case["id"]
        else:
            assert doc["content"]["panel"] is None, case["id"]
            assert doc["content"]["fields"] == [], case["id"]
            assert doc["content"]["sources"] == [], case["id"]


def test_on_demand_disclosure_toggle():
    fixture = _fixture()
    case = _case(fixture, "on-demand-closed-by-default")

    closed_doc = _build(fixture, case)
    panel_closed = closed_doc["content"]["panel"]
    assert panel_closed["expanded"] is False
    assert panel_closed["rendered_on_demand"] is False
    assert panel_closed["trigger"]["aria_expanded"] is False
    assert panel_closed["trigger"]["aria_controls"] == model.PANEL_ID
    assert panel_closed["details"] is None
    assert len(closed_doc["content"]["fields"]) == 1

    opened_via_query = _build(
        fixture,
        case,
        path=f"/devices/{fixture['selection_key']}/evidence/source?panel=open",
    )
    panel_open = opened_via_query["content"]["panel"]
    assert panel_open["expanded"] is True
    assert panel_open["rendered_on_demand"] is True
    assert panel_open["trigger"]["aria_expanded"] is True
    assert panel_open["details"] is not None
    assert len(panel_open["details"]["fields"]) == 1

    opened_via_arg = _build(fixture, case, on_demand=True)
    assert opened_via_arg["content"]["panel"]["expanded"] is True
    assert opened_via_arg["content"]["panel"]["details"] is not None

    # Synthetic hidden raw excerpt must never appear in either closed or open states.
    assert "SYNTHETIC-EXAMPLE-HIDDEN-RAW-EXCERPT-DEFAULT" not in json.dumps(closed_doc)
    assert "SYNTHETIC-EXAMPLE-HIDDEN-RAW-EXCERPT-DEFAULT" not in json.dumps(opened_via_query)


def test_hidden_raw_excerpt_and_forbidden_identity_fields_never_returned():
    fixture = _fixture()
    case = _case(fixture, "hidden-raw-excerpt")
    payload = _payload(fixture, case)
    payload["device"]["claims"][0]["mac_addr"] = "00:11:22:33:44:55"
    payload["device"]["claims"][0]["ip_addr"] = "192.0.2.99"
    payload["device"]["claims"][0]["hostname"] = "example-host-01.invalid"
    payload["device"]["claims"][0]["device_id"] = "cccccccc-cccc-4ccc-8ccc-cccccccccccc"

    doc = model.build_source_evidence_panel(
        payload,
        path=f"/devices/{fixture['selection_key']}/evidence/source?panel=open",
        current_tenant_id=fixture["tenants"]["tenant_a"],
        now=fixture["now"],
    )
    field_doc = _field(doc, "cpu.cores")
    claim_doc = field_doc["claims"][0]

    assert claim_doc["evidence"]["raw_returned"] is False
    assert claim_doc["evidence"]["raw_excerpt_hidden"] is True
    assert claim_doc["evidence"]["disposition"] == "redacted"
    assert set(claim_doc["withheld_fields"]) >= {
        "device_id",
        "hostname",
        "ip_addr",
        "mac_addr",
        "raw_excerpt",
        "raw_payload",
        "serial_number",
    }

    serialized = json.dumps(doc)
    for secret in (
        "SYNTHETIC-EXAMPLE-HIDDEN-RAW-EXCERPT-SMBIOS-0001",
        "SYNTHETIC-TEST-PLACEHOLDER-PAYLOAD",
        "SYNTHETIC-EXAMPLE-SERIAL-0001",
        "00:11:22:33:44:55",
        "192.0.2.99",
        "example-host-01.invalid",
        "cccccccc-cccc-4ccc-8ccc-cccccccccccc",
    ):
        assert secret not in serialized

    shell_security.assert_no_private_keys(doc["content"], "content")


def test_multiple_sources_conflict_and_policy_tie():
    fixture = _fixture()
    doc = _build(fixture, _case(fixture, "multi-source-conflict"))
    field_doc = _field(doc, "os_version")

    assert field_doc["display_value"] is None
    assert field_doc["source_count"] == 2
    assert field_doc["claim_count"] == 2
    assert field_doc["conflict"]["has_conflict"] is True
    assert field_doc["conflict"]["status"] == "conflicting"
    assert field_doc["conflict"]["coerced"] is False
    assert [v["value"] for v in field_doc["conflict"]["distinct_values"]] == [
        "26.0.1",
        "26.1.0",
    ]
    assert field_doc["policy_decision"]["advisory_only_when_conflicting"] is True
    assert field_doc["policy_decision"]["preferred_claim_id"] == "c_os_osquery"
    assert field_doc["policy_decision"]["decided_by"] == "confidence_tier"
    assert "source_conflict" in field_doc["uncertainty"]["labels"]
    assert "unverified_claim" in field_doc["uncertainty"]["labels"]

    claims = field_doc["claims"]
    assert [c["source_id"] for c in claims] == ["fleet", "osquery"]
    assert claims[0]["timestamps"]["observed_at"] == "2026-03-09T09:00:00Z"
    assert claims[0]["timestamps"]["ingested_at"] == "2026-03-09T09:01:00Z"
    assert claims[0]["timestamps"]["ingest_lag_seconds"] == 60
    assert claims[1]["timestamps"]["observed_at"] == "2026-03-09T09:05:00Z"

    # Full policy tie when confidence, authority, precision, and observed_at all match.
    tie_payload = copy.deepcopy(fixture["base"])
    tie_payload["device"]["claims"] = [
        {
            "claim_id": "c_tie_b",
            "field": "model",
            "value": "Model B",
            "source_id": "osquery",
            "source_record_id": "osq-tie-b",
            "observed_at": "2026-03-09T10:00:00Z",
            "ingested_at": "2026-03-09T10:00:05Z",
            "confidence_tier": "evidence_backed",
            "precision": "exact",
            "evidence": {
                "raw_ref_id": None,
                "expires_at": None,
                "collector_version": "osquery-synthetic-1.0.0",
                "schema_version": "1.0.0",
            },
        },
        {
            "claim_id": "c_tie_a",
            "field": "model",
            "value": "Model A",
            "source_id": "fleet",
            "source_record_id": "flt-tie-a",
            "observed_at": "2026-03-09T10:00:00Z",
            "ingested_at": "2026-03-09T10:00:05Z",
            "confidence_tier": "evidence_backed",
            "precision": "exact",
            "evidence": {
                "raw_ref_id": None,
                "expires_at": None,
                "collector_version": "fleet-synthetic-1.0.0",
                "schema_version": "1.0.0",
            },
        },
    ]
    tie_doc = model.build_source_evidence_panel(
        tie_payload,
        path=f"/devices/{fixture['selection_key']}/evidence/source?panel=open",
        current_tenant_id=fixture["tenants"]["tenant_a"],
        now=fixture["now"],
    )
    tie_field = _field(tie_doc, "model")
    assert tie_field["display_value"] is None
    assert tie_field["policy_decision"]["tie"] is True
    assert tie_field["policy_decision"]["decided_by"] == "tie_break"
    assert tie_field["policy_decision"]["preferred_claim_id"] == "c_tie_a"
    assert "policy_tie" in tie_field["uncertainty"]["labels"]
    assert "policy_tie:model" in _caveat_codes(tie_doc)


def test_inaccessible_retention_tombstones_and_expired_evidence():
    fixture = _fixture()

    raw_tomb_doc = _build(
        fixture, _case(fixture, "inaccessible-retention-tombstone-raw")
    )
    raw_field = _field(raw_tomb_doc, "cpu.cores")
    raw_ev = raw_field["claims"][0]["evidence"]
    assert raw_ev["disposition"] == "tombstoned"
    assert raw_ev["raw_ref_status"] == "tombstoned"
    assert raw_ev["raw_ref_id"] is None
    assert raw_ev["inaccessible"] is True
    assert raw_ev["raw_returned"] is False
    assert raw_ev["lineage_preserved"] is True
    assert raw_ev["collector_version"] == "fleet-synthetic-1.0.0"
    assert raw_ev["payload_sha256"] == "sha256:synthetic-example-cpu-1"
    assert raw_ev["tombstone"] == {
        "present": True,
        "tombstone_id": "tomb-synthetic-raw-001",
        "record_class": "raw_data",
        "reason": "expired_ttl",
        "effective_at": "2026-03-08T00:00:00Z",
        "accessible": False,
        "status_label": "Inaccessible (retention tombstone)",
    }
    assert "inaccessible_tombstone" in raw_field["uncertainty"]["labels"]
    assert "retention_tombstone:c_cpu_1" in _caveat_codes(raw_tomb_doc)

    proj_tomb_doc = _build(
        fixture, _case(fixture, "inaccessible-retention-tombstone-projected")
    )
    proj_field = _field(proj_tomb_doc, "cpu.cores")
    assert proj_field["display_value"] is None
    assert proj_field["conflict"]["status"] == "inaccessible"
    assert proj_field["claims"][0]["value"] is None
    assert proj_field["claims"][0]["value_accessible"] is False
    assert proj_field["claims"][0]["evidence"]["tombstone"]["reason"] == "expired_consent"
    assert "ref_synthetic_cpu_1" not in json.dumps(proj_tomb_doc)

    exp_doc = _build(fixture, _case(fixture, "expired-raw-evidence"))
    exp_ev = _field(exp_doc, "cpu.cores")["claims"][0]["evidence"]
    assert exp_ev["raw_ref_status"] == "expired"
    assert exp_ev["raw_ref_id"] is None
    assert exp_ev["expired"] is True
    assert exp_ev["inaccessible"] is True
    assert exp_ev["lineage_preserved"] is True
    assert "ref_synthetic_cpu_1" not in json.dumps(exp_doc)


def test_authorized_panel_retains_uncertainty_and_timestamps():
    fixture = _fixture()

    unc_doc = _build(fixture, _case(fixture, "unverified-and-unknown-confidence"))
    cpu_field = _field(unc_doc, "cpu.cores")
    assert cpu_field["confidence"]["tier"] == "evidence_backed"
    assert cpu_field["confidence"]["verification_state"] == "unverified"
    assert cpu_field["uncertainty"]["is_uncertain"] is True
    assert cpu_field["uncertainty"]["retained_when_authorized"] is True
    assert "unverified_claim" in cpu_field["uncertainty"]["labels"]

    gpu_field = _field(unc_doc, "gpu.model")
    assert gpu_field["confidence"]["tier"] == "unknown"
    assert gpu_field["confidence"]["verification_state"] == "unknown"
    assert set(gpu_field["uncertainty"]["labels"]) >= {
        "unknown_confidence",
        "imprecise_value",
    }

    tz_doc = _build(fixture, _case(fixture, "unknown-observed-time-and-timezone"))
    unknown_ts = _field(tz_doc, "cpu.cores")["claims"][0]["timestamps"]
    assert unknown_ts["observed_at"] is None
    assert unknown_ts["observed_time_status"] == "unknown"
    assert unknown_ts["ingested_at"] == "2026-03-09T10:00:15Z"
    assert unknown_ts["ingest_lag_seconds"] is None

    tz_claim = _field(tz_doc, "memory.bytes")["claims"][0]
    assert tz_claim["timestamps"]["observed_at"] == "2026-03-09T10:00:00Z"
    assert tz_claim["timestamps"]["recorded_at"] == "2026-03-09T10:00:00Z"
    assert tz_claim["timestamps"]["ingested_at"] == "2026-03-09T12:30:00Z"
    assert tz_claim["timestamps"]["ingest_lag_seconds"] == 9000
    assert tz_claim["timestamps"]["late_arrival"] is True

    cat_doc = _build(fixture, _case(fixture, "unresolved-catalog-and-unknown-revision"))
    cat_field = _field(cat_doc, "cpu.cores")
    cm = cat_field["claims"][0]["catalog_match"]
    assert cm["status"] == "unresolved"
    assert cm["revision_status"] == "unknown"
    assert cm["revision_label"] is None
    assert set(cat_field["uncertainty"]["labels"]) >= {
        "unresolved_catalog_match",
        "unknown_revision",
    }

    # Stale/partial source and unsupported attribute retain explicit uncertainty labels.
    degraded_payload = copy.deepcopy(fixture["base"])
    degraded_payload["device"]["sources"]["fleet"]["status"] = "partial"
    degraded_payload["device"]["sources"]["fleet"]["refreshed_at"] = "2026-03-01T00:00:00Z"
    degraded_payload["device"]["claims"][0]["unsupported"] = True
    degraded_payload["device"]["claims"][0]["value"] = None
    degraded_doc = model.build_source_evidence_panel(
        degraded_payload,
        path=f"/devices/{fixture['selection_key']}/evidence/source?panel=open",
        current_tenant_id=fixture["tenants"]["tenant_a"],
        now=fixture["now"],
    )
    degraded_field = _field(degraded_doc, "cpu.cores")
    assert degraded_field["conflict"]["status"] == "unsupported"
    assert degraded_field["display_value"] is None
    assert set(degraded_field["uncertainty"]["labels"]) >= {
        "degraded_source",
        "unsupported_attribute",
    }
    assert "partial_source:fleet" in _caveat_codes(degraded_doc)
    assert "stale_source:fleet" in _caveat_codes(degraded_doc)


def test_field_and_conflicts_only_query_filters():
    fixture = _fixture()
    case = _case(fixture, "multi-source-conflict")
    payload = _payload(fixture, case)
    payload["device"]["claims"].append(copy.deepcopy(fixture["base"]["device"]["claims"][0]))

    filtered_doc = model.build_source_evidence_panel(
        payload,
        path=f"/devices/{fixture['selection_key']}/evidence/source?field=os_version&panel=open&conflicts_only=true",
        current_tenant_id=fixture["tenants"]["tenant_a"],
        now=fixture["now"],
    )
    assert filtered_doc["route"]["query"] == "conflicts_only=true&field=os_version&panel=open"
    assert [f["field"] for f in filtered_doc["content"]["panel"]["details"]["fields"]] == [
        "os_version"
    ]

    empty_conflicts = model.build_source_evidence_panel(
        fixture["base"],
        path=f"/devices/{fixture['selection_key']}/evidence/source?panel=open&conflicts_only=true",
        current_tenant_id=fixture["tenants"]["tenant_a"],
        now=fixture["now"],
    )
    assert empty_conflicts["content"]["state"] == "empty"
    assert empty_conflicts["boundary"]["status"] == "empty"


def test_input_order_independence():
    fixture = _fixture()
    case = _case(fixture, "multi-source-conflict")
    payload = _payload(fixture, case)
    payload["device"]["claims"].append(copy.deepcopy(fixture["base"]["device"]["claims"][0]))

    baseline = model.build_source_evidence_panel(
        payload,
        path=f"/devices/{fixture['selection_key']}/evidence/source?panel=open",
        current_tenant_id=fixture["tenants"]["tenant_a"],
        now=fixture["now"],
    )
    shuffled = copy.deepcopy(payload)
    random.Random(1145).shuffle(shuffled["device"]["claims"])
    rebuilt = model.build_source_evidence_panel(
        shuffled,
        path=f"/devices/{fixture['selection_key']}/evidence/source?panel=open",
        current_tenant_id=fixture["tenants"]["tenant_a"],
        now=fixture["now"],
    )
    assert rebuilt == baseline


def test_routes_and_boundary_states():
    fixture = _fixture()
    for entry in fixture["routes"]:
        path = entry["path"].replace("{selection_key}", fixture["selection_key"])
        exp = entry["expected"]
        if exp["valid"]:
            route = model.parse_evidence_route(path)
            assert route.canonical_query() == exp["canonical_query"], entry["id"]
        else:
            expected_exc = (
                model.EvidenceSecurityError
                if exp.get("security_error")
                else model.EvidenceContractError
            )
            with pytest.raises(expected_exc):
                model.parse_evidence_route(path)

    for entry in fixture["states"]:
        result = model.classify_boundary_state(**entry["input"])
        exp = entry["expected"]
        assert result["status"] == exp["status"], entry["id"]
        assert result["aria"]["aria_live"] == exp["politeness"], entry["id"]
        assert result["aria_busy"] is exp["aria_busy"], entry["id"]
        assert result["aria"]["aria_atomic"] is True, entry["id"]


def test_cross_tenant_claim_and_denial_isolation():
    fixture = _fixture()
    bad_payload = copy.deepcopy(fixture["base"])
    bad_payload["device"]["claims"][0]["tenant_id"] = fixture["tenants"]["tenant_b"]
    with pytest.raises(model.EvidenceSecurityError):
        model.build_source_evidence_panel(
            bad_payload,
            path=f"/devices/{fixture['selection_key']}/evidence/source?panel=open",
            current_tenant_id=fixture["tenants"]["tenant_a"],
            now=fixture["now"],
        )

    for denial_id in (
        "revoked-membership",
        "expired-membership",
        "missing-membership",
        "missing-scope",
        "tenant-mismatch",
        "selection-mismatch",
    ):
        case = _case(fixture, denial_id)
        doc = _build(fixture, case)
        assert doc["access"]["status"] == "denied"
        assert doc["access"]["aria"]["role"] == "alert"
        assert doc["access"]["aria"]["aria_live"] == "assertive"
        assert doc["content"]["panel"] is None
        assert doc["content"]["fields"] == []
        assert doc["content"]["sources"] == []
        serialized = json.dumps(doc)
        assert fixture["tenants"]["tenant_a"] not in serialized
        assert fixture["tenants"]["tenant_b"] not in serialized
        assert "ref_synthetic_cpu_1" not in serialized


def test_wcag_and_passive_three_collections_boundaries():
    fixture = _fixture()
    doc = _build(fixture, _case(fixture, "multi-source-agreed"))

    assert doc["plane"] == "private_user_device"
    assert doc["collection_boundary"] == {
        "unit_records_collection": "user_data",
        "catalog_references_read_only": True,
        "raw_copied_to_catalog": False,
    }
    assert doc["capabilities"] == {
        "read_only": True,
        "passive_only": True,
        "compute_opt_in_required": True,
        "raw_export_allowed": False,
        "actions": [],
    }
    serialized = json.dumps(doc)
    for forbidden_action in ("mdm_command", "execute", "install", "wipe"):
        assert forbidden_action not in serialized

    assert doc["page"]["landmarks"] == [dict(item) for item in shell_a11y.LANDMARKS]
    assert doc["page"]["skip_link"] == dict(shell_a11y.SKIP_LINK)
    assert doc["wcag"]["target_size_px"] == 44
    assert doc["wcag"]["breakpoints_px"] == {"mobile": 640, "tablet": 1024}
    assert doc["wcag"]["disclosure_control"] is True
    assert doc["wcag"]["status_text_not_color_only"] is True
    assert shell_a11y.validate_a11y_contract(shell_a11y.a11y_contract()) == ()


def test_malformed_payloads_and_fixture_validation():
    fixture = _fixture()
    path = f"/devices/{fixture['selection_key']}/evidence/source?panel=open"

    with pytest.raises(model.EvidenceContractError):
        model.build_source_evidence_panel(
            "not-a-dict",
            path=path,
            current_tenant_id=fixture["tenants"]["tenant_a"],
            now=fixture["now"],
        )

    naive_time = copy.deepcopy(fixture["base"])
    naive_time["device"]["claims"][0]["observed_at"] = "2026-03-09T10:00:00"
    with pytest.raises(model.EvidenceContractError):
        model.build_source_evidence_panel(
            naive_time,
            path=path,
            current_tenant_id=fixture["tenants"]["tenant_a"],
            now=fixture["now"],
        )

    bad_tombstone = copy.deepcopy(fixture["base"])
    bad_tombstone["device"]["claims"][0]["retention_tombstone"] = {
        "tombstone_id": "tomb-1",
        "record_class": "raw_data",
        "reason": "expired_ttl",
        "effective_at": "2026-03-08T00:00:00Z",
        "accessible": True,
    }
    with pytest.raises(model.EvidenceContractError):
        model.build_source_evidence_panel(
            bad_tombstone,
            path=path,
            current_tenant_id=fixture["tenants"]["tenant_a"],
            now=fixture["now"],
        )

    bad_rev = copy.deepcopy(fixture["base"])
    bad_rev["device"]["claims"][0]["catalog_match"]["revision_label"] = None
    with pytest.raises(model.EvidenceContractError):
        model.build_source_evidence_panel(
            bad_rev,
            path=path,
            current_tenant_id=fixture["tenants"]["tenant_a"],
            now=fixture["now"],
        )

    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as tmp:
        tmp.write('{"synthetic": false}')
        tmp_path = Path(tmp.name)
    try:
        with pytest.raises(model.EvidenceContractError):
            model.load_fixture(tmp_path)
    finally:
        tmp_path.unlink(missing_ok=True)


def test_contract_document_tables_in_sync():
    fixture = _fixture()
    doc_text = DOC_PATH.read_text(encoding="utf-8")
    assert _block(doc_text, "FIELD TABLE") == model.render_field_table()
    assert _block(doc_text, "UNCERTAINTY TABLE") == model.render_uncertainty_table()
    assert _block(doc_text, "BOUNDARY TABLE") == model.render_boundary_table()
    assert _block(doc_text, "CASE TABLE") == model.render_case_table(fixture)
