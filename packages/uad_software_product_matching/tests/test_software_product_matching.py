"""Tests for the software product matching contract (UAD-E10-WP16-T01).

Standard library only; compatible with Python 3.12+. The package is imported
by dotted name (pytest runs with PYTHONPATH=packages).
"""

from __future__ import annotations

import json
from pathlib import Path

from uad_software_product_matching.software_product_matching import (
    MATCH_REVISION,
    SoftwareProductMatcher,
)

REPO_ROOT = Path(__file__).resolve().parents[3]
assert (REPO_ROOT / "packages" / "uad_software_product_matching").is_dir(), "repo root resolution is off"

FIXTURE_PATH = (
    REPO_ROOT / "tests" / "fixtures" / "uad" / "software-catalog" / "product-matching.json"
)


def test_fixture_cases_replay() -> None:
    fixture = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
    assert fixture["collection"] == "software_catalog"
    assert fixture["synthetic_only"] is True

    matcher = SoftwareProductMatcher()
    for case in fixture["cases"]:
        case_id = case["name"]
        for position, operation in enumerate(case["ops"]):
            result = matcher.apply(operation)
            expect = case["expects"][position]
            assert result["disposition"] == expect["disposition"], f"{case_id} op[{position}]"
            assert result["reason"] == expect.get("reason", "ok"), f"{case_id} op[{position}]"
            if result["disposition"] == "refused":
                continue
            if "match" not in result:
                continue
            match = result["match"]
            if "outcome" in expect:
                assert match["outcome"] == expect["outcome"], f"{case_id} op[{position}]"
            if "product_id" in expect:
                assert match["product_id"] == expect["product_id"], f"{case_id} op[{position}]"
            if "candidates" in expect:
                assert match["candidates"] == expect["candidates"], f"{case_id} op[{position}]"
            if "confidence" in expect:
                assert match["confidence"] == expect["confidence"], f"{case_id} op[{position}]"
            if "method" in expect:
                assert match["alternatives"][0]["method"] == expect["method"], f"{case_id} op[{position}]"
            assert match["match_revision"] == MATCH_REVISION, f"{case_id} op[{position}]"
            assert isinstance(match["explanation"], str) and match["explanation"], f"{case_id} op[{position}]"


def test_matching_never_mutates_catalog_records() -> None:
    matcher = SoftwareProductMatcher()
    matcher.apply({
        "target_collection": "software_catalog",
        "operation": "register_product",
        "product": {"product_id": "prod-readonly", "publisher_id": "pub-ro", "title": "Readonly Tool",
                    "identity_keys": [{"ecosystem": "npm", "key": "readonly-tool"}]},
    })
    matcher.apply({
        "target_collection": "software_catalog",
        "operation": "register_alias",
        "product_id": "prod-readonly", "alias": "readonly tool", "scope": "product",
        "claim_origin": "observed", "source_id": "synthetic:package-index",
        "recorded_at": "2026-01-10T00:00:00Z",
    })
    products_before = {pid: dict(product) for pid, product in matcher.products.items()}
    aliases_before = dict(matcher.alias_registry.aliases)

    results = [
        matcher.apply({"target_collection": "software_catalog", "operation": "resolve_installation",
                       "installation": {"title": "Readonly Tool", "ecosystem": "npm",
                                        "identity_keys": [{"ecosystem": "npm", "key": "readonly-tool"}]}}),
        matcher.apply({"target_collection": "software_catalog", "operation": "resolve_installation",
                       "installation": {"title": "Unknown Tool"}}),
    ]
    assert results[0]["match"]["outcome"] == "matched"
    assert results[1]["match"]["outcome"] == "unmatched"
    assert matcher.products == products_before
    assert matcher.alias_registry.aliases == aliases_before


def test_unmatched_installation_never_invents_a_product() -> None:
    matcher = SoftwareProductMatcher()
    result = matcher.apply({
        "target_collection": "software_catalog",
        "operation": "resolve_installation",
        "installation": {"title": "Not In Catalog", "ecosystem": "npm"},
    })
    assert result["match"]["outcome"] == "unmatched"
    assert result["match"]["product_id"] is None
    assert result["match"]["candidates"] == []
    assert result["match"]["confidence"] == "none"
    assert matcher.products == {}


def test_explanations_are_stable_across_replays() -> None:
    matcher = SoftwareProductMatcher()
    matcher.apply({
        "target_collection": "software_catalog",
        "operation": "register_product",
        "product": {"product_id": "prod-stable", "publisher_id": "pub-stable", "title": "Stable Tool",
                    "identity_keys": [{"ecosystem": "npm", "key": "stable-tool"}]},
    })
    operation = {
        "target_collection": "software_catalog",
        "operation": "resolve_installation",
        "installation": {"title": "Stable Tool", "ecosystem": "npm",
                        "identity_keys": [{"ecosystem": "npm", "key": "stable-tool"}]},
    }
    first = matcher.apply(operation)
    second = matcher.apply(operation)
    assert first["match"]["explanation"] == second["match"]["explanation"]
    assert first["match"]["explanation"].startswith("identity_exact:")


def test_installation_and_tenant_keys_are_refused() -> None:
    matcher = SoftwareProductMatcher()
    base = {
        "target_collection": "software_catalog",
        "operation": "resolve_installation",
        "installation": {"title": "Probe Tool"},
    }
    for forbidden_key, value in (
        ("installed_at", "2026-01-10T00:00:00Z"),
        ("installation_id", "install-synth-1"),
        ("device_id", "15941709-aeca-49bd-bad5-7bda6f21a620"),
        ("tenant_id", "11111111-1111-4111-8111-111111111111"),
        ("serial_number", "SYNTH-SN"),
        ("installed_count", 1),
    ):
        payload = dict(base)
        payload["installation"] = {**base["installation"], forbidden_key: value}
        result = matcher.apply(payload)
        assert result["disposition"] == "refused", forbidden_key
        assert result["reason"] == "forbidden_installation_or_tenant_data", forbidden_key
        assert forbidden_key in result["forbidden_fields"], forbidden_key
