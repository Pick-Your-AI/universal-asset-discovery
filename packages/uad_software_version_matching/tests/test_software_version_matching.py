"""Tests for the software version matching contract (UAD-E10-WP17-T01).

Standard library only; compatible with Python 3.12+. The package is imported
by dotted name (pytest runs with PYTHONPATH=packages).
"""

from __future__ import annotations

import json
from pathlib import Path

from uad_software_version_matching.software_version_matching import (
    MATCH_REVISION,
    SoftwareVersionMatcher,
)

REPO_ROOT = Path(__file__).resolve().parents[3]
assert (REPO_ROOT / "packages" / "uad_software_version_matching").is_dir(), "repo root resolution is off"

FIXTURE_PATH = (
    REPO_ROOT / "tests" / "fixtures" / "uad" / "software-catalog" / "version-matching.json"
)


def test_fixture_cases_replay() -> None:
    fixture = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
    assert fixture["collection"] == "software_catalog"
    assert fixture["synthetic_only"] is True

    for case in fixture["cases"]:
        case_id = case["name"]
        matcher = SoftwareVersionMatcher()
        explanations: list[str | None] = []
        for position, operation in enumerate(case["ops"]):
            result = matcher.apply(operation)
            expect = case["expects"][position]
            assert result["disposition"] == expect["disposition"], f"{case_id} op[{position}]"
            assert result["reason"] == expect.get("reason", "ok"), f"{case_id} op[{position}]"
            if result["disposition"] == "refused":
                explanations.append(None)
                continue
            if "match" not in result:
                explanations.append(None)
                continue
            match = result["match"]
            if "outcome" in expect:
                assert match["outcome"] == expect["outcome"], f"{case_id} op[{position}]"
            if "version_id" in expect:
                assert match["version_id"] == expect["version_id"], f"{case_id} op[{position}]"
            if "build_id" in expect:
                assert match["build_id"] == expect["build_id"], f"{case_id} op[{position}]"
            if "candidate_builds" in expect:
                assert match["candidate_builds"] == expect["candidate_builds"], f"{case_id} op[{position}]"
            if "method" in expect:
                assert match["method"] == expect["method"], f"{case_id} op[{position}]"
            if "same_explanation_as" in expect:
                assert match["explanation"] == explanations[expect["same_explanation_as"]], f"{case_id} op[{position}]"
            assert match["match_revision"] == MATCH_REVISION, f"{case_id} op[{position}]"
            assert isinstance(match["explanation"], str) and match["explanation"], f"{case_id} op[{position}]"
            explanations.append(match["explanation"])


def test_matched_version_never_implies_build_or_edition() -> None:
    matcher = SoftwareVersionMatcher()
    matcher.apply({
        "target_collection": "software_catalog",
        "operation": "register_version",
        "version_id": "ver-noimpl", "product_id": "prod-a", "raw_version": "1.0.0", "ecosystem": "semver",
    })
    matcher.apply({
        "target_collection": "software_catalog",
        "operation": "register_build",
        "build_id": "build-a", "version_id": "ver-noimpl", "architecture": "x86_64",
    })
    matcher.apply({
        "target_collection": "software_catalog",
        "operation": "register_build",
        "build_id": "build-b", "version_id": "ver-noimpl", "architecture": "arm64",
    })
    result = matcher.apply({
        "target_collection": "software_catalog",
        "operation": "resolve_version",
        "observation": {"observed_version": "1.0.0", "ecosystem": "semver"},
    })
    assert result["match"]["version_id"] == "ver-noimpl"
    assert result["match"]["build_id"] is None
    assert result["match"]["candidate_builds"] == ["build-a", "build-b"]
    assert "edition" not in result["match"]


def test_matching_never_mutates_or_invents_catalog_records() -> None:
    matcher = SoftwareVersionMatcher()
    matcher.apply({
        "target_collection": "software_catalog",
        "operation": "register_version",
        "version_id": "ver-ro", "product_id": "prod-a", "raw_version": "2.0.0", "ecosystem": "semver",
    })
    versions_before = {vid: dict(v) for vid, v in matcher.versions.items()}
    builds_before = dict(matcher.builds)
    resolved = matcher.apply({
        "target_collection": "software_catalog",
        "operation": "resolve_version",
        "observation": {"observed_version": "2.0.0", "ecosystem": "semver"},
    })
    unmatched = matcher.apply({
        "target_collection": "software_catalog",
        "operation": "resolve_version",
        "observation": {"observed_version": "3.0.0", "ecosystem": "semver"},
    })
    assert resolved["match"]["outcome"] == "matched"
    assert unmatched["match"]["outcome"] == "unmatched"
    assert unmatched["match"]["version_id"] is None
    assert matcher.versions == versions_before
    assert matcher.builds == builds_before


def test_opaque_and_unparseable_strings_never_coerce() -> None:
    matcher = SoftwareVersionMatcher()
    matcher.apply({
        "target_collection": "software_catalog",
        "operation": "register_version",
        "version_id": "ver-opaque", "product_id": "prod-a", "raw_version": "7.1.2-brew", "ecosystem": "brew",
    })
    different = matcher.apply({
        "target_collection": "software_catalog",
        "operation": "resolve_version",
        "observation": {"observed_version": "7.1.2-other", "ecosystem": "brew"},
    })
    assert different["match"]["outcome"] == "unmatched_opaque"
    assert different["match"]["version_id"] is None
    unparseable = matcher.apply({
        "target_collection": "software_catalog",
        "operation": "resolve_version",
        "observation": {"observed_version": "2024.07.01-alpha-x", "ecosystem": "semver"},
    })
    assert unparseable["match"]["outcome"] == "unmatched"


def test_installation_and_tenant_keys_refused() -> None:
    matcher = SoftwareVersionMatcher()
    base = {
        "target_collection": "software_catalog",
        "operation": "resolve_version",
        "observation": {"observed_version": "1.0.0", "ecosystem": "semver"},
    }
    for forbidden_key, value in (
        ("installed_at", "2026-01-05T00:00:00Z"),
        ("installation_id", "install-synth-1"),
        ("device_id", "15941709-aeca-49bd-bad5-7bda6f21a620"),
        ("tenant_id", "11111111-1111-4111-8111-111111111111"),
        ("serial_number", "SYNTH-SN"),
        ("installed_count", 1),
    ):
        payload = dict(base)
        payload["observation"] = {**base["observation"], forbidden_key: value}
        result = matcher.apply(payload)
        assert result["disposition"] == "refused", forbidden_key
        assert result["reason"] == "forbidden_installation_or_tenant_data", forbidden_key
        assert forbidden_key in result["forbidden_fields"], forbidden_key

    unknown_op = matcher.apply({**base, "operation": "invent_build"})
    assert unknown_op["reason"] == "unknown_operation"
