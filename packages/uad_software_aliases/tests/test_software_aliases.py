"""Tests for the software aliases contract (UAD-E10-WP15-T01).

Standard library only; compatible with Python 3.12+. The package is imported
by dotted name (pytest runs with PYTHONPATH=packages).
"""

from __future__ import annotations

import json
from pathlib import Path

from uad_software_aliases.software_aliases import (
    SoftwareAliasRegistry,
    normalize_display_name,
)

REPO_ROOT = Path(__file__).resolve().parents[3]
assert (REPO_ROOT / "packages" / "uad_software_aliases").is_dir(), "repo root resolution is off"

FIXTURE_PATH = (
    REPO_ROOT / "tests" / "fixtures" / "uad" / "software-catalog" / "software-aliases.json"
)


def test_fixture_cases_replay() -> None:
    fixture = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
    assert fixture["collection"] == "software_catalog"
    assert fixture["synthetic_only"] is True

    registry = SoftwareAliasRegistry()
    for case in fixture["cases"]:
        case_id = case["case_id"]
        result = registry.apply(case["input"])
        expected = case["expected"]
        assert result["disposition"] == expected["disposition"], case_id
        assert result["reason"] == expected["reason"], case_id

        if expected["disposition"] == "refused":
            if "forbidden_fields" in expected:
                assert result.get("forbidden_fields") == expected["forbidden_fields"], case_id
            continue

        if "alias_id_present" in expected:
            record = result["record"]
            assert isinstance(record, dict), case_id
            assert record["alias"]["alias_id"], case_id
        if "normalized_name" in expected and "record" in result:
            assert result["record"]["alias"]["normalized_name"] == expected["normalized_name"], case_id
        if "scope" in expected and "record" in result:
            assert result["record"]["alias"]["scope"] == expected["scope"], case_id
        if "match" in result and ("outcome" in expected or "candidates" in expected or "conflict" in expected):
            match = result["match"]
            if "outcome" in expected:
                assert match["outcome"] == expected["outcome"], case_id
            if "product_id" in expected:
                assert match["product_id"] == expected["product_id"], case_id
            if "candidates" in expected:
                assert match["candidates"] == expected["candidates"], case_id
            if "conflict" in expected:
                assert match["conflict"] == expected["conflict"], case_id


def test_normalization_is_whitespace_and_case_only() -> None:
    assert normalize_display_name("  ACME   Editor ") == "acme editor"
    assert normalize_display_name("acme\teditor") == "acme editor"
    assert normalize_display_name("Acme-Editor") == "acme-editor"
    assert normalize_display_name("Acme.Editor") == "acme.editor"


def test_alias_only_matches_with_conflicting_publishers_never_link() -> None:
    registry = SoftwareAliasRegistry()
    base = {
        "target_collection": "software_catalog",
        "operation": "register_alias",
        "alias": "conflicted-package",
        "scope": "package",
        "claim_origin": "observed",
        "source_id": "synthetic:package-index",
        "recorded_at": "2026-01-10T00:00:00Z",
    }
    registry.apply({**base, "product_id": "prod-a", "publisher_id": "pub-a"})
    registry.apply({**base, "product_id": "prod-b", "publisher_id": "pub-b"})
    match = registry.apply({
        "target_collection": "software_catalog",
        "operation": "match_alias",
        "alias": "conflicted-package",
        "scope": "package",
    })
    assert match["match"]["outcome"] == "candidates"
    assert match["match"]["candidates"] == ["prod-a", "prod-b"]
    assert match["match"]["conflict"] is True
    assert "product_id" not in match["match"]
    # No automatic link record was created anywhere.
    assert "link" not in match["match"]


def test_ambiguity_is_preserved_not_merged() -> None:
    registry = SoftwareAliasRegistry()
    base = {
        "target_collection": "software_catalog",
        "operation": "register_alias",
        "alias": "shared-name",
        "scope": "product",
        "claim_origin": "observed",
        "source_id": "synthetic:package-index",
        "recorded_at": "2026-01-10T00:00:00Z",
    }
    registry.apply({**base, "product_id": "prod-x", "publisher_id": "pub-x"})
    registry.apply({**base, "product_id": "prod-y", "publisher_id": "pub-y"})
    assert len(registry.aliases) == 2
    both = [entry["alias"]["product_id"] for entry in registry.aliases.values()]
    assert sorted(both) == ["prod-x", "prod-y"]


def test_no_install_or_tenant_keys_in_software_catalog() -> None:
    registry = SoftwareAliasRegistry()
    base = {
        "target_collection": "software_catalog",
        "operation": "register_alias",
        "product_id": "prod-a",
        "alias": "install-probe",
        "source_id": "synthetic:package-index",
        "recorded_at": "2026-01-10T00:00:00Z",
    }
    for forbidden_key, value in (
        ("installed_at", "2026-01-10T00:00:00Z"),
        ("installation_id", "install-synth-1"),
        ("device_id", "15941709-aeca-49bd-bad5-7bda6f21a620"),
        ("tenant_id", "11111111-1111-4111-8111-111111111111"),
        ("serial_number", "SYNTH-SN"),
        ("installed_count", 1),
    ):
        result = registry.apply({**base, forbidden_key: value})
        assert result["disposition"] == "refused", forbidden_key
        assert result["reason"] == "forbidden_installation_or_tenant_data", forbidden_key
        assert forbidden_key in result["forbidden_fields"], forbidden_key

    unknown_op = registry.apply({**base, "operation": "auto_link_alias"})
    assert unknown_op["reason"] == "unknown_operation"
