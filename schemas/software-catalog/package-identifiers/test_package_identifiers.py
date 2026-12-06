"""Tests for the UAD Package Identifiers schema, purl parser, version comparators, and fixtures."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path
import sys

_HERE = Path(__file__).resolve().parent
ROOT = _HERE.parents[2]
if str(_HERE) not in sys.path:
    sys.path.insert(0, str(_HERE))


def _load_validator():
    mod_name = "uad_package_identifiers_validator"
    spec = importlib.util.spec_from_file_location(mod_name, _HERE / "validator.py")
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[mod_name] = mod
    spec.loader.exec_module(mod)
    return mod


PackageIdentifierStore = _load_validator().PackageIdentifierStore

SCHEMA_PATH = Path(__file__).resolve().parent / "schema.v1.json"
FIXTURE_PATH = ROOT / "tests/fixtures/uad/software-catalog/package-identifiers.json"


def test_package_identifiers_schema_contract() -> None:
    schema = json.loads(SCHEMA_PATH.read_text())
    assert schema["$schema"] == "https://json-schema.org/draft/2020-12/schema"
    assert schema["properties"]["collection"]["const"] == "software_catalog"
    pkg_props = schema["properties"]["package"]["properties"]
    assert set(pkg_props["version_state"]["enum"]) == {"comparable", "opaque", "unparseable"}
    assert set(pkg_props["ecosystem_qualifier"]["enum"]) == {
        "deb",
        "rpm",
        "pep440",
        "semver",
        "msi",
        "brew",
        "macos_bundle",
    }
    assert set(pkg_props["claims"]["items"]["properties"]["claim_origin"]["enum"]) == {
        "submitted",
        "observed",
        "inferred",
    }


def test_package_identifiers_fixture_cases() -> None:
    fixture = json.loads(FIXTURE_PATH.read_text())
    assert fixture["collection"] == "software_catalog"
    assert fixture["synthetic_only"] is True
    assert fixture["pinned_purl_spec_commit"] == "18fd3e395dda53c00bc8b11fe481666dc7b3807a"

    store = PackageIdentifierStore()
    results_by_case: dict[str, dict] = {}

    for case in fixture["cases"]:
        case_id = case["case_id"]
        expected = case["expected"]
        res = store.apply(case["input"])
        results_by_case[case_id] = res

        assert res["disposition"] == expected["disposition"], case_id
        assert res["reason"] == expected["reason"], case_id

        if expected["disposition"] == "refused":
            if "forbidden_fields" in expected:
                assert res.get("forbidden_fields") == expected["forbidden_fields"], case_id
            continue

        rec = res["record"]
        assert rec["collection"] == "software_catalog", case_id

        if "purl_type" in expected:
            assert rec["type"] == expected["purl_type"], case_id
        if "namespace" in expected:
            assert rec["namespace"] == expected["namespace"], case_id
        if "name" in expected:
            assert rec["name"] == expected["name"], case_id
        if "version" in expected:
            assert rec["version"] == expected["version"], case_id
        if "qualifiers" in expected:
            assert rec["qualifiers"] == expected["qualifiers"], case_id
        if "subpath" in expected:
            assert rec["subpath"] == expected["subpath"], case_id
        if "canonical_purl" in expected:
            actual = rec["canonical_purl"] if "canonical_purl" in rec else rec["package"]["canonical_purl"]
            assert actual == expected["canonical_purl"], case_id
        if expected.get("round_trip"):
            assert rec["round_trip"] is True, case_id
        if "version_state" in expected:
            actual = rec["version_state"] if "version_state" in rec else rec["package"]["version_state"]
            assert actual == expected["version_state"], case_id
        if "result" in expected:
            assert rec["result"] == expected["result"], case_id
        if "ecosystem_qualifier" in expected:
            pkg = rec["package"]
            assert pkg["ecosystem_qualifier"] == expected["ecosystem_qualifier"], case_id
        if "claim_origins" in expected:
            pkg = rec["package"]
            assert [c["claim_origin"] for c in pkg["claims"]] == expected["claim_origins"], case_id

    # Missing qualifiers stay unknown: the qualifier-free package parsed AFTER a
    # qualified one still reports an empty qualifier map (no copying across packages).
    plain = results_by_case["PKG-007-MISSING-QUALIFIERS-STAY-UNKNOWN"]["record"]
    assert plain["qualifiers"] == {}
    deb = results_by_case["PKG-002-DEB-NAMESPACE-EPOCH"]["record"]
    assert deb["qualifiers"] == {"arch": "amd64"}


def test_negative_controls_reject_serials_installs_and_tenants() -> None:
    store = PackageIdentifierStore()
    base = {
        "target_collection": "software_catalog",
        "operation": "store_package",
        "purl": "pkg:deb/debian/neg-test@1.0",
        "ecosystem_qualifier": "deb",
        "raw_version": "1.0",
        "claims": [],
    }
    for forbidden_key, dummy_value in (
        ("serial_number", "SYNTH-SN-NEG"),
        ("unit_serial", "SYNTH-UNIT-SN-NEG"),
        ("device_uuid", "15941709-aeca-49bd-bad5-7bda6f21a620"),
        ("device_id", "15941709-aeca-49bd-bad5-7bda6f21a620"),
        ("tenant_id", "11111111-1111-4111-8111-111111111111"),
        ("installed_at", "2026-02-01T00:00:00Z"),
    ):
        res = store.apply({**base, forbidden_key: dummy_value})
        assert res["disposition"] == "refused", forbidden_key
        assert res["reason"] == "forbidden_unit_or_tenant_identifier", forbidden_key
        assert forbidden_key in res["forbidden_fields"], forbidden_key

    wrong_col = store.apply({**base, "target_collection": "hardware_catalog"})
    assert wrong_col["disposition"] == "refused"
    assert wrong_col["reason"] == "forbidden_target_collection"
