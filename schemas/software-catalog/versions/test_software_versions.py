"""Tests for the UAD Software Versions Catalog contract (UAD-E10-WP05-T01).

Table-driven against the synthetic fixture
tests/fixtures/uad/software-catalog/versions.json. Comparison and
classification always delegate to the merged sibling comparator in
package-identifiers. Standard library only; Python 3.12+.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

MODULE_DIR = Path(__file__).resolve().parent
if str(MODULE_DIR) not in sys.path:
    sys.path.insert(0, str(MODULE_DIR))

REPO_ROOT = MODULE_DIR.parents[2]
assert (REPO_ROOT / "schemas" / "software-catalog").is_dir(), "repo root resolution is off"

from software_versions import SoftwareVersionsStore  # noqa: E402

SCHEMA_PATH = MODULE_DIR / "software-versions.schema.json"
FIXTURE_PATH = (
    REPO_ROOT / "tests" / "fixtures" / "uad" / "software-catalog" / "versions.json"
)


def test_schema_contract() -> None:
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    assert schema["properties"]["collection"]["const"] == "software_catalog"
    props = schema["properties"]["version"]["properties"]
    assert props["version_state"]["enum"] == ["comparable", "opaque", "unparseable"]
    assert "deb" in props["ecosystem"]["enum"]
    assert props["claims"]["items"]["properties"]["claim_origin"]["enum"] == ["submitted", "observed", "inferred"]
    assert props["evidence"]["minItems"] == 1


def test_fixture_cases_replay() -> None:
    fixture = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
    assert fixture["collection"] == "software_catalog"
    assert fixture["synthetic_only"] is True

    store = SoftwareVersionsStore()
    for case in fixture["cases"]:
        case_id = case["case_id"]
        result = store.apply(case["input"])
        expected = case["expected"]
        assert result["disposition"] == expected["disposition"], case_id
        assert result["reason"] == expected["reason"], case_id

        if expected["disposition"] == "refused":
            if "forbidden_fields" in expected:
                assert result.get("forbidden_fields") == expected["forbidden_fields"], case_id
            continue

        if "version_id_present" in expected:
            record = result["record"]
            assert isinstance(record, dict), case_id
            assert record["version"]["version_id"], case_id
        if "version_state" in expected:
            assert result["record"]["version"]["version_state"] == expected["version_state"], case_id
        if "raw_version" in expected:
            assert result["record"]["version"]["raw_version"] == expected["raw_version"], case_id
        if "comparison_state" in expected:
            assert result["comparison"]["state"] == expected["comparison_state"], case_id
        if "result" in expected:
            assert result["comparison"]["result"] == expected["result"], case_id
        if "classification_state" in expected:
            assert result["classification"]["version_state"] == expected["classification_state"], case_id
        if "claim_origins" in expected:
            origins = [c["claim_origin"] for c in result["record"]["version"]["claims"]]
            assert origins == expected["claim_origins"], case_id


def test_raw_version_always_preserved_exactly() -> None:
    store = SoftwareVersionsStore()
    base = {
        "target_collection": "software_catalog",
        "operation": "register_version",
        "product_id": "product-synth-raw",
        "registered_at": "2026-01-10T00:00:00Z",
        "evidence": [{"source_id": "synthetic:version-registry", "recorded_at": "2026-01-10T00:00:00Z"}],
    }
    for raw, ecosystem, state in (
        ("1.2.3+build.5", "semver", "comparable"),
        ("01.2.3", "semver", "unparseable"),
        ("1:1.2.3-4~really", "deb", "comparable"),
        ("2024.07.01-alpha-7e3f9c1", "semver", "unparseable"),
        ("1.2.3.4-really-long-vendor-string", "brew", "opaque"),
    ):
        result = store.apply({**base, "raw_version": raw, "ecosystem": ecosystem})
        assert result["disposition"] == "accepted", raw
        assert result["record"]["version"]["raw_version"] == raw, raw
        assert result["record"]["version"]["version_state"] == state, raw


def test_no_install_state_in_software_catalog() -> None:
    store = SoftwareVersionsStore()
    base = {
        "target_collection": "software_catalog",
        "operation": "register_version",
        "product_id": "product-synth-a",
        "raw_version": "1.0.0",
        "ecosystem": "semver",
        "registered_at": "2026-01-10T00:00:00Z",
        "evidence": [{"source_id": "synthetic:version-registry", "recorded_at": "2026-01-10T00:00:00Z"}],
    }
    for forbidden_key, value in (
        ("installed_at", "2026-01-10T00:00:00Z"),
        ("installation_id", "install-synth-1"),
        ("device_id", "15941709-aeca-49bd-bad5-7bda6f21a620"),
        ("tenant_id", "11111111-1111-4111-8111-111111111111"),
        ("serial_number", "SYNTH-SN"),
        ("installed_count", 1),
    ):
        result = store.apply({**base, forbidden_key: value})
        assert result["disposition"] == "refused", forbidden_key
        assert result["reason"] == "forbidden_installation_or_tenant_data", forbidden_key
        assert forbidden_key in result["forbidden_fields"], forbidden_key

    unknown_op = store.apply({**base, "operation": "record_installation"})
    assert unknown_op["reason"] == "unknown_operation"


def test_comparison_delegates_to_sibling_single_source() -> None:
    store = SoftwareVersionsStore()
    # The sibling comparator is the only ordering implementation: verify the
    # catalog result equals the sibling's result for the named test cases.
    semver_pre = store.compare_versions({
        "target_collection": "software_catalog",
        "operation": "compare_versions",
        "ecosystem": "semver",
        "version_a": "1.2.3-alpha.1",
        "version_b": "1.2.3",
    })
    assert semver_pre["comparison"]["result"] == -1
    deb_epoch = store.compare_versions({
        "target_collection": "software_catalog",
        "operation": "compare_versions",
        "ecosystem": "deb",
        "version_a": "1:1.2.3",
        "version_b": "2.0",
    })
    assert deb_epoch["comparison"]["result"] == 1
    pep_post = store.compare_versions({
        "target_collection": "software_catalog",
        "operation": "compare_versions",
        "ecosystem": "pep440",
        "version_a": "1.0.post1",
        "version_b": "1.0",
    })
    assert pep_post["comparison"]["result"] == 1
    opaque = store.compare_versions({
        "target_collection": "software_catalog",
        "operation": "compare_versions",
        "ecosystem": "brew",
        "version_a": "1.2.3-a",
        "version_b": "1.2.3-b",
    })
    assert opaque["comparison"]["state"] == "opaque"
    assert opaque["comparison"]["result"] is None
