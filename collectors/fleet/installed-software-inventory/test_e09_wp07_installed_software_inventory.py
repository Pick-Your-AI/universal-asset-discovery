"""Offline unit and contract tests for UAD-E09-WP07-T01 (#654 / #676).

Stdlib-only offline suite: zero network calls, zero host scans, zero live
osquery/Fleet execution, and zero extra file opens during replay.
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
import unittest.mock

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]

MODULE_PATH = HERE / "e09_wp07_installed_software_inventory.py"
SPEC = importlib.util.spec_from_file_location(
    "e09_wp07_installed_software_inventory", MODULE_PATH
)
assert SPEC is not None and SPEC.loader is not None
isi = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = isi
SPEC.loader.exec_module(isi)

FIXTURE = ROOT / "tests/fixtures/uad/fleet-osquery/installed-software-inventory.json"
DOC = ROOT / "docs/planning/fleet-osquery/installed-software-inventory.md"
OBSERVATION_SCHEMA = ROOT / "schemas/observations/v1.json"

_UUID_RE = re.compile(r"^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$")


def _fixture() -> dict:
    return isi.load_fixture(FIXTURE)


def _document() -> dict:
    return json.loads(FIXTURE.read_text(encoding="utf-8"))


def _block(text: str, name: str) -> str:
    begin, end = f"<!-- BEGIN {name} -->", f"<!-- END {name} -->"
    assert text.count(begin) == 1 and text.count(end) == 1, name
    return text.split(begin, 1)[1].split(end, 1)[0].strip("\n")


def _expect_fixture_error(doc: dict) -> str:
    try:
        isi.validate_fixture(doc)
    except isi.SoftwareInventoryError as exc:
        return str(exc)
    raise AssertionError("expected SoftwareInventoryError")


def test_fixture_is_synthetic_pinned_and_unvendored():
    fx = _fixture()
    assert fx["synthetic"] is True
    assert fx["pins"] == {"fleet": "fleet-v4.62.0", "osquery": "5.14.1"}
    assert fx["license"]["selected_route"] is None
    assert fx["license"]["vendored_upstream_source"] is False
    assert isi.SELECTED_LICENSE_ROUTE is None
    assert isi.VENDORS_UPSTREAM_SOURCE is False


def test_required_replay_tags_covered():
    fx = _fixture()
    seen = {tag for case in fx["cases"] for tag in case["tags"]}
    assert isi.REQUIRED_TAGS <= seen


def test_all_fixture_cases_replay_matching_expected():
    fx = _fixture()
    results = isi.replay(fx)
    assert len(results) == len(fx["cases"])
    by_id = {res.case_id: res for res in results}
    for case in fx["cases"]:
        res = by_id[case["id"]]
        exp = case["expected"]
        assert res.disposition == exp["disposition"], (case["id"], res.detail)
        assert res.completeness == exp["completeness"], case["id"]
        assert res.absence_inferred is exp["absence_inferred"], case["id"]
        assert len(res.records) == exp["record_count"], case["id"]
        assert list(res.dropped_fields) == exp["dropped_fields"], case["id"]
        assert isi.project_result_records(res) == exp["records"], case["id"]


def test_same_name_rpm_and_flatpak_remain_distinct():
    fx = _fixture()
    by_id = {res.case_id: res for res in isi.replay(fx)}
    res = by_id["same-name-rpm-and-flatpak-host"]
    assert res.disposition == isi.ACCEPTED
    assert len(res.records) == 2

    rpm_rec, flatpak_rec = res.records
    assert rpm_rec["name"] == flatpak_rec["name"] == "example-studio"
    assert rpm_rec["ecosystem"] == "rpm"
    assert flatpak_rec["ecosystem"] == "flatpak"
    assert rpm_rec["source"] == "rpm_packages"
    assert flatpak_rec["source"] == "flatpak_packages"
    assert rpm_rec["package_identity"] != flatpak_rec["package_identity"]
    assert rpm_rec["installation_key"] != flatpak_rec["installation_key"]

    cmp_cross = isi.compare_installed_versions(rpm_rec, flatpak_rec)
    assert cmp_cross["comparable"] is False
    assert cmp_cross["differ_by"] == "ecosystem"
    assert cmp_cross["result"] is None


def test_versions_differing_by_epoch_remain_distinct_and_order_correctly():
    fx = _fixture()
    by_id = {res.case_id: res for res in isi.replay(fx)}

    rpm_res = by_id["rpm-versions-differing-by-epoch"]
    assert rpm_res.disposition == isi.ACCEPTED
    r_e1, r_e2, r_none = rpm_res.records
    assert r_e1["version_components"]["epoch"] == 1
    assert r_e1["version_components"]["epoch_explicit"] is True
    assert r_e2["version_components"]["epoch"] == 2
    assert r_none["version_components"]["epoch"] is None
    assert r_none["version_components"]["epoch_explicit"] is False
    assert len({r["installation_key"] for r in rpm_res.records}) == 3

    cmp_1_2 = isi.compare_installed_versions(r_e1, r_e2)
    assert cmp_1_2 == {"comparable": True, "differ_by": "epoch", "result": -1}
    cmp_2_1 = isi.compare_installed_versions(r_e2, r_e1)
    assert cmp_2_1 == {"comparable": True, "differ_by": "epoch", "result": 1}
    cmp_none_1 = isi.compare_installed_versions(r_none, r_e1)
    assert cmp_none_1 == {"comparable": True, "differ_by": "epoch", "result": -1}

    deb_res = by_id["deb-versions-differing-by-epoch"]
    d_none, d_e1 = deb_res.records
    assert d_none["version_components"]["epoch"] is None
    assert d_e1["version_components"]["epoch"] == 1
    assert d_none["installation_key"] != d_e1["installation_key"]
    assert isi.compare_installed_versions(d_none, d_e1) == {
        "comparable": True,
        "differ_by": "epoch",
        "result": -1,
    }


def test_epoch_edge_cases_and_explicit_zero():
    case = {
        "id": "rpm-explicit-zero-vs-invalid",
        "kind": "recorded-osquery",
        "request": {
            "tenant_id": "tenant-approved-example",
            "collection_category": "installed_software_inventory",
            "phase1_passed": True,
            "os": "linux",
            "osquery_version": "5.14.1",
            "permission_scope": "unprivileged",
            "query": "SELECT name, version, release, epoch, arch FROM rpm_packages;",
        },
        "recorded": {
            "status": 0,
            "rows": [
                {
                    "name": "example-pkg",
                    "version": "1.0.0",
                    "release": "1.el9",
                    "epoch": "0",
                    "arch": "x86_64",
                }
            ],
        },
    }
    res = isi.collect(case, approved_tenants=["tenant-approved-example"])
    assert res.disposition == isi.ACCEPTED
    assert res.records[0]["version_components"]["epoch"] == 0
    assert res.records[0]["version_components"]["epoch_explicit"] is True
    assert res.records[0]["installed_version"] == "0:1.0.0-1.el9"

    # Conflicting epoch between explicit column and version prefix must fail closed.
    bad_epoch = copy.deepcopy(case)
    bad_epoch["recorded"]["rows"][0]["version"] = "2:1.0.0"
    bad_epoch["recorded"]["rows"][0]["epoch"] = "1"
    bad_res = isi.collect(bad_epoch, approved_tenants=["tenant-approved-example"])
    assert bad_res.disposition == isi.REJECTED_UNEXPECTED_RESULT

    # Negative epoch fails closed.
    neg_epoch = copy.deepcopy(case)
    neg_epoch["recorded"]["rows"][0]["epoch"] = -1
    assert (
        isi.collect(neg_epoch, approved_tenants=["tenant-approved-example"]).disposition
        == isi.REJECTED_UNEXPECTED_RESULT
    )


def test_per_user_path_bait_never_collected_or_leaked():
    fx = _fixture()
    by_id = {res.case_id: res for res in isi.replay(fx)}

    # 1. Query bait
    assert by_id["per-user-path-bait-sql-apps"].disposition == isi.REJECTED_RESTRICTED_COLUMN
    assert by_id["per-user-path-bait-sql-programs"].disposition == isi.REJECTED_RESTRICTED_COLUMN

    # 2. Payload bait stripped before normalization and never leaked in observations
    stripped = by_id["per-user-path-bait-payload-stripped"]
    assert stripped.disposition == isi.ACCEPTED_PARTIAL
    assert stripped.dropped_fields == ("installed_paths", "path", "token", "username")
    bait_secrets = (
        "/Users/example-alice/Applications/ExampleEditor.app",
        "example-alice",
        "example-fake-token-placeholder",
    )
    serialized_records = json.dumps(list(stripped.records))
    for secret in bait_secrets:
        assert secret not in serialized_records
        assert secret not in stripped.detail

    obs = isi.build_observations(
        stripped,
        source_id="aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
        device_id="11111111-1111-4111-8111-111111111111",
        observed_at="2026-06-15T12:00:00Z",
        ingested_at="2026-06-15T12:00:01Z",
    )
    serialized_obs = json.dumps(obs)
    for secret in bait_secrets:
        assert secret not in serialized_obs

    # 3. Identity bait rejected
    id_bait = by_id["per-user-path-bait-in-identity"]
    assert id_bait.disposition == isi.REJECTED_UNEXPECTED_RESULT
    assert id_bait.records == ()
    assert "/home/example-bob" not in id_bait.detail

    # Additional Windows and tilde user path bait in name/version
    for bait_name in ("C:\\Users\\example-carol\\tool.exe", "~/bin/example-tool", "/Users/example-dave/app"):
        case = {
            "id": "bait-check",
            "kind": "recorded-osquery",
            "request": {
                "tenant_id": "tenant-approved-example",
                "collection_category": "installed_software_inventory",
                "phase1_passed": True,
                "os": "linux",
                "osquery_version": "5.14.1",
                "permission_scope": "unprivileged",
                "query": "SELECT name, version FROM deb_packages;",
            },
            "recorded": {"status": 0, "rows": [{"name": bait_name, "version": "1.0.0"}]},
        }
        res = isi.collect(case, approved_tenants=["tenant-approved-example"])
        assert res.disposition == isi.REJECTED_UNEXPECTED_RESULT
        assert res.records == ()


def test_missing_architecture_stays_null_never_guessed():
    fx = _fixture()
    by_id = {res.case_id: res for res in isi.replay(fx)}

    win = by_id["missing-architecture-windows-programs"]
    assert win.disposition == isi.ACCEPTED_PARTIAL
    assert win.records[0]["architecture"] is None
    assert win.records[0]["field_status"]["architecture"] == "omitted"
    assert win.records[0]["quality_state"] == "partial"

    deb = by_id["missing-architecture-null-vs-all-deb"]
    assert deb.disposition == isi.ACCEPTED_PARTIAL
    null_arch, all_arch = deb.records
    assert null_arch["architecture"] is None
    assert null_arch["field_status"]["architecture"] == "null"
    assert null_arch["quality_state"] == "partial"
    assert all_arch["architecture"] == "all"
    assert all_arch["field_status"]["architecture"] == "present"
    assert all_arch["quality_state"] == "observed"

    # Empty string and incompatible type architecture
    edge_case = {
        "id": "arch-empty-and-int",
        "kind": "recorded-osquery",
        "request": {
            "tenant_id": "tenant-approved-example",
            "collection_category": "installed_software_inventory",
            "phase1_passed": True,
            "os": "linux",
            "osquery_version": "5.14.1",
            "permission_scope": "unprivileged",
            "query": "SELECT name, version, arch FROM deb_packages;",
        },
        "recorded": {
            "status": 0,
            "rows": [
                {"name": "example-a", "version": "1.0", "arch": "  "},
                {"name": "example-b", "version": "1.0", "arch": 64},
            ],
        },
    }
    res = isi.collect(edge_case, approved_tenants=["tenant-approved-example"])
    assert res.disposition == isi.ACCEPTED_PARTIAL
    assert res.records[0]["architecture"] is None
    assert res.records[0]["field_status"]["architecture"] == "empty"
    assert res.records[1]["architecture"] is None
    assert res.records[1]["field_status"]["architecture"] == "incompatible"


def test_partial_and_empty_reads_never_mark_software_absent():
    fx = _fixture()
    by_id = {res.case_id: res for res in isi.replay(fx)}

    prior = [
        {"ecosystem": "rpm", "installation_key": "rpm|rpm:example-agent|1.8.0-1.el9|x86_64"},
        {"ecosystem": "rpm", "installation_key": "rpm|rpm:example-other|2.0.0-1.el9|x86_64"},
        {"ecosystem": "flatpak", "installation_key": "flatpak|flatpak:org.example.Studio|2.4.0|x86_64"},
    ]

    for case_id in (
        "partial-read-mid-pagination-503",
        "partial-read-truncated-cursor",
        "empty-read-never-marks-absent",
        "phase1-gate-not-passed",
        "permission-denied-fleet-403",
    ):
        res = by_id[case_id]
        assert res.absence_inferred is False
        reconciled = isi.reconcile_prior_inventory(prior, res, queried_ecosystem="rpm")
        assert reconciled["absence_inferred"] is False
        assert reconciled["absent_keys"] == ()
        assert len(reconciled["preserved_keys"]) == len(prior)

    # Complete single-ecosystem read preserves installations in other ecosystems.
    rpm_complete = by_id["rpm-versions-differing-by-epoch"]
    reconciled_rpm = isi.reconcile_prior_inventory(prior, rpm_complete, queried_ecosystem="rpm")
    assert "flatpak|flatpak:org.example.Studio|2.4.0|x86_64" in reconciled_rpm["preserved_keys"]
    assert "flatpak|flatpak:org.example.Studio|2.4.0|x86_64" not in reconciled_rpm["absent_keys"]


def test_three_collection_separation_and_observation_schema():
    schema = json.loads(OBSERVATION_SCHEMA.read_text(encoding="utf-8"))
    fx = _fixture()
    by_id = {res.case_id: res for res in isi.replay(fx)}

    # user_data observations validate against schemas/observations/v1.json
    host_res = by_id["same-name-rpm-and-flatpak-host"]
    observations = isi.build_observations(
        host_res,
        source_id="aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
        device_id="11111111-1111-4111-8111-111111111111",
        observed_at="2026-06-15T12:00:00Z",
        ingested_at="2026-06-15T12:00:01Z",
    )
    assert len(observations) == 2
    for obs in observations:
        assert set(obs.keys()) <= set(schema["properties"].keys())
        assert set(schema["required"]) <= set(obs.keys())
        assert obs["schema_version"] == "1.0.0"
        assert obs["catalog_id"] is None
        assert obs["match_confidence"] is None
        assert _UUID_RE.fullmatch(obs["observation_id"])
        assert obs["normalized_value"]["collection_target"] == "user_data"
        assert obs["quality"]["state"] == "observed"

    # software_catalog records are excluded from user_data observations
    cat_res = by_id["software-catalog-global-versions"]
    assert isi.build_observations(
        cat_res,
        source_id="aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
        device_id="11111111-1111-4111-8111-111111111111",
        observed_at="2026-06-15T12:00:00Z",
        ingested_at="2026-06-15T12:00:01Z",
    ) == []
    catalog_candidates = isi.build_catalog_candidates(cat_res)
    assert len(catalog_candidates) == 2
    for cand in catalog_candidates:
        assert cand["collection_target"] == "software_catalog"
        assert "device_id" not in cand
        assert "tenant_id" not in cand

    # Refused/empty results cannot emit observations
    try:
        isi.build_observations(
            by_id["empty-read-never-marks-absent"],
            source_id="aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
            device_id="11111111-1111-4111-8111-111111111111",
            observed_at="2026-06-15T12:00:00Z",
            ingested_at="2026-06-15T12:00:01Z",
        )
    except isi.SoftwareInventoryError:
        pass
    else:
        raise AssertionError("expected SoftwareInventoryError for empty result")


def test_offline_isolation_no_network_subprocess_or_file_opens():
    fx = _fixture()
    with (
        unittest.mock.patch.object(socket, "socket", side_effect=AssertionError("socket blocked")),
        unittest.mock.patch.object(
            socket, "create_connection", side_effect=AssertionError("network blocked")
        ),
        unittest.mock.patch.object(
            subprocess, "run", side_effect=AssertionError("subprocess blocked")
        ),
        unittest.mock.patch("builtins.open", side_effect=AssertionError("file open blocked")),
    ):
        results = isi.replay(fx)
    assert len(results) == len(fx["cases"])


def test_negative_gates_and_rest_boundaries():
    base_rest = {
        "id": "rest-check",
        "kind": "mock-fleet-rest",
        "request": {
            "tenant_id": "tenant-approved-example",
            "org_id": "org-example-1",
            "collection_category": "installed_software_inventory",
            "phase1_passed": True,
            "os": "linux",
            "fleet_version": "fleet-v4.62.0",
            "fleet_edition": "free",
            "method": "GET",
            "path": "/api/v1/fleet/hosts/101",
        },
        "recorded": {
            "me": {"api_only": True, "global_role": "observer", "org_id": "org-example-1"},
            "pages": [{"status": 200, "body": {"host": {"id": 101, "software": []}}}],
        },
    }

    # Redirect 302 refused
    redir = copy.deepcopy(base_rest)
    redir["recorded"]["pages"] = [{"status": 302}]
    assert isi.collect(redir, approved_tenants=["tenant-approved-example"]).disposition == isi.REJECTED_REDIRECT

    # 401 refused
    auth401 = copy.deepcopy(base_rest)
    auth401["recorded"]["pages"] = [{"status": 401}]
    assert isi.collect(auth401, approved_tenants=["tenant-approved-example"]).disposition == isi.REJECTED_AUTH

    # 429 rate-limited
    rl429 = copy.deepcopy(base_rest)
    rl429["recorded"]["pages"] = [{"status": 429}]
    assert isi.collect(rl429, approved_tenants=["tenant-approved-example"]).disposition == isi.RETRYABLE_RATE_LIMITED

    # Non-observer identity refused
    non_ro = copy.deepcopy(base_rest)
    non_ro["recorded"]["me"]["global_role"] = "admin"
    assert (
        isi.collect(non_ro, approved_tenants=["tenant-approved-example"]).disposition
        == isi.REJECTED_NON_READONLY_IDENTITY
    )

    # Compute category refused
    compute = copy.deepcopy(base_rest)
    compute["request"]["collection_category"] = "compute_participation"
    assert (
        isi.collect(compute, approved_tenants=["tenant-approved-example"]).disposition
        == isi.REJECTED_UNAPPROVED_CATEGORY
    )

    # SQL shape negative boundaries
    for bad_sql in (
        "SELECT name FROM rpm_packages UNION SELECT name FROM deb_packages;",
        "SELECT name FROM rpm_packages WHERE name = 'x';",
        "SELECT name FROM rpm_packages -- comment",
        "SELECT name FROM rpm_packages; SELECT name FROM deb_packages;",
        "SELECT name FROM rpm_packages LIMIT 0;",
        "SELECT name FROM rpm_packages LIMIT 5000;",
        "SELECT name FROM flatpak_packages;",
    ):
        disp, _, _, _ = isi.evaluate_osquery_sql(bad_sql, "linux")
        assert disp == isi.REJECTED_QUERY_SHAPE, bad_sql


def test_validate_fixture_fails_closed_on_mutations():
    doc = _document()
    assert isi.validate_fixture(doc)["schema_version"] == "1.0.0"

    bad_synth = copy.deepcopy(doc)
    bad_synth["synthetic"] = False
    assert "synthetic" in _expect_fixture_error(bad_synth)

    bad_pin = copy.deepcopy(doc)
    bad_pin["pins"]["osquery"] = "5.0.0"
    assert "pins" in _expect_fixture_error(bad_pin)

    bad_lic = copy.deepcopy(doc)
    bad_lic["license"]["selected_route"] = "GPL-2.0-only"
    assert "license" in _expect_fixture_error(bad_lic)

    bad_caps = copy.deepcopy(doc)
    bad_caps["capabilities"]["collects_user_file_paths"] = True
    assert "capabilities" in _expect_fixture_error(bad_caps)

    bad_absence = copy.deepcopy(doc)
    bad_absence["cases"][0]["expected"]["completeness"] = "partial"
    bad_absence["cases"][0]["expected"]["absence_inferred"] = True
    assert "absence_inferred" in _expect_fixture_error(bad_absence)

    dup_id = copy.deepcopy(doc)
    dup_id["cases"].append(copy.deepcopy(doc["cases"][0]))
    assert "duplicate" in _expect_fixture_error(dup_id)

    missing_tag = copy.deepcopy(doc)
    missing_tag["cases"] = [c for c in doc["cases"] if "duplicate-cursor" not in c["tags"]]
    assert "missing required replay coverage tags" in _expect_fixture_error(missing_tag)


def test_spec_doc_matches_capabilities_cases_and_digest():
    doc_text = DOC.read_text(encoding="utf-8")
    fx = _fixture()
    assert _block(doc_text, "CAPABILITY TABLE") == isi.render_capability_table()
    assert _block(doc_text, "CASE TABLE") == isi.render_case_table(fx)
    assert _block(doc_text, "FIXTURE DIGEST") == f"sha256: {isi.fixture_digest(FIXTURE)}"
